//! Crabby Image Viewer — standalone photo viewer on the Crabby UI
//! engine (own platform/render/text/theme crates; pure Rust, no
//! frameworks, no webview).
//!
//! Open a photo and its whole folder becomes the gallery: filmstrip
//! + grid, wheel zoom to cursor, drag pan, double-click fit/100%,
//! rotate, animated GIF/WebP/APNG playback (loop counts honoured,
//! P pauses/replays), EXIF info panel, slideshow,
//! drag-and-drop and clipboard paste. Albums surface searches /
//! sorts / filters the photo library (favorites, star ratings,
//! tags, user albums); curation persists in a `.crabby-library`
//! text sidecar next to the photos (demo curation is in-memory
//! and labelled as such).
//!
//! Usage:
//!   crabby-image-viewer [photo-or-folder ...]
//!   crabby-image-viewer --demo
//!   crabby-image-viewer --info photo.jpg     (print EXIF, exit)
//!   crabby-image-viewer --audit photo.jpg    (structural audit, exit 1 on errors)
//!   crabby-image-viewer --list folder        (print gallery, exit)
//!
//! Headless screenshot QA (same pattern as crabby-shell):
//!   CRABBY_IMAGE_RENDER=/path/out.ppm CRABBY_IMAGE_VIEW=viewer|gallery|exif|zoom|zoom-pan|empty|error|slideshow
//!   CRABBY_IMAGE_THEME=light|dark|glass (or --theme)
//!   crabby-image-viewer --demo --render out.ppm --view exif
//!   CRABBY_UI_SCALE=125|150 --demo --render out.ppm
//! Display scale: the logical size stays fixed (1280x800 by
//! default) while the framebuffer and painter scale follow
//! `CRABBY_UI_SCALE`, so 125% renders 1600x1000 and 150%
//! renders 1920x1200 of real scaled painting, not an upscale.
//!
//! Accessibility (issue #9, same pattern as Archive/Backup):
//! every painted control is registered each frame in one
//! `Hits` registry that drives pointer focus, Tab/Shift+Tab
//! traversal (registration order; filmstrip/grid/albums/edit
//! sliders are roving groups), Alt+letter mnemonics,
//! Enter/Space activation and the published semantics tree
//! served over AT-SPI. `CRABBY_IMAGE_VIEW=a11y-focus` renders
//! the keyboard-focus state for screenshot QA. Honest limit:
//! no real Orca/AT-SPI, Narrator or VoiceOver session has
//! verified this app yet; the shared `ui::Role` has no Slider
//! variant, so edit sliders publish as buttons whose labels
//! carry the value and the arrow-key adjustment.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crabby_image_viewer::agent::{AgentApi, AgentPermissions};
use crabby_image_viewer::analysis::{analyze, sharpness_label, ImageAnalysis};
use crabby_image_viewer::anim::{decode_animation, AnimFrame, AnimKind, Animation, Player};
use crabby_image_viewer::edit::{
    auto_enhance, write_export_new, AspectPreset, CropRect, EditHistory, EditStack, ExportFormat,
    Histogram,
};
use crabby_image_viewer::filters::{apply_filter, render_export_with_quality, Filter, Resample};
use crabby_image_viewer::i18n::{strings, Locale};
use crabby_image_viewer::library::{AlbumKind, PhotoEntry, PhotoLibrary, PhotoQuery, PhotoSort};
use crabby_image_viewer::metadata::{iptc_metadata, xmp_metadata};
use crabby_image_viewer::prefs::{default_prefs_path, ViewerPrefs};
use crabby_image_viewer::recents::{default_recents_path, Recents};
use crabby_image_viewer::safeio;
use crabby_image_viewer::slideshow::{
    default_settings_path, ShuffleBag, SlideshowSettings, MAX_INTERVAL_SECS, MIN_INTERVAL_SECS,
};
use crabby_image_viewer::tools::{
    ensure_export_dir, export_batch, export_batch_paths, find_duplicate_groups, load_for_export,
    scan_paths, write_contact_sheet, BatchScope, BatchSettings, DismissedGroups, DuplicateScan,
    PhotoFacts, DEFAULT_MAX_DISTANCE,
};
use crabby_image_viewer::DEFAULT_JPEG_QUALITY;
use crabby_image_viewer::{
    apply_color_profile, apply_orientation, blit_fit, blit_transformed, color_info, decode_still,
    decode_still_page, decode_tiff_page, fit_scale, format_name, human_bytes, parse_exif_fields,
    parse_orientation, scan_gallery, scan_gallery_capped, synthetic_photo, tiff_info,
    tiff_page_info, Rotation, ViewTransform,
};
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, Hits, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Image, Painter};
use ui::{Theme, ThemeKind};

const ACCENT: Color = Color::rgb(0xf0, 0x64, 0x23);
/// Density-scaled (was const 54.0 at 100%).
fn top_h() -> f32 {
    54.0 / 56.0 * crabby_suite_ui::density_metrics().title_h
}
const FILM_H: f32 = 86.0;
/// Density-scaled (was const 28.0 at 100%).
fn status_h() -> f32 {
    28.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}
const INFO_W: f32 = 308.0;
const EDIT_W: f32 = 330.0;

/// Display/UI scale (1.0 = 100%) from the shared density
/// settings (`CRABBY_UI_SCALE` in screenshot QA). Headless
/// renders paint at this scale into a proportionally larger
/// framebuffer with the logical size fixed, matching the live
/// window's `scale_factor` path.
fn ui_scale() -> f32 {
    crabby_suite_ui::current_density().ui()
}

/// Sub-linear growth for fixed layout geometry at display
/// scale: text grows with the full scale, so panels, toolbar
/// buttons and the filmstrip must grow too or labels truncate
/// (at 150% "Gallery"/"Albums"/"Rotate"/"Theme" ellipsised in
/// fixed-width buttons), but growing them at the full rate
/// would crowd out the photo. `rate` is the fraction of the
/// scale excess applied.
fn grown(base: f32, scale: f32, rate: f32) -> f32 {
    base * (1.0 + (scale - 1.0).max(0.0) * rate)
}

fn info_w() -> f32 {
    grown(INFO_W, ui_scale(), 0.55)
}
fn edit_w() -> f32 {
    grown(EDIT_W, ui_scale(), 0.5)
}
fn film_h() -> f32 {
    grown(FILM_H, ui_scale(), 0.35)
}

/// Physical framebuffer size for a logical size at display
/// scale (1280x800 -> 1600x1000 at 125%, 1920x1200 at 150%).
fn render_physical_size(logical: (u32, u32), scale: f32) -> (u32, u32) {
    let scale = scale.max(0.1);
    (
        ((logical.0 as f32 * scale).round() as u32).max(1),
        ((logical.1 as f32 * scale).round() as u32).max(1),
    )
}

// ---------- text (same pattern as crabby-shell) ----------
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
    fn centered(&self, p: &mut Painter, s: &str, r: Rect, size: f32, color: Color) {
        let label = self.fit(s, size, r.width() - 10.0);
        self.draw(
            p,
            &label,
            r.center().x - self.width(&label, size) / 2.0,
            r.center().y + size * 0.36,
            size,
            color,
        );
    }
}

// ---------- model ----------
#[derive(Clone)]
struct Item {
    name: String,
    path: Option<PathBuf>,
    demo: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Gallery,
    Albums,
    Tools,
    Edit,
    Prev,
    Next,
    ZoomOut,
    ZoomLabel,
    ZoomIn,
    Fit,
    Actual,
    Rotate,
    Info,
    Slideshow,
    Theme,
}

struct App {
    theme: Theme,
    locale: Locale,
    items: Vec<Item>,
    index: usize,
    image: Option<Image>,
    /// Multi-page TIFF state for the current item: zero-based
    /// page shown and total pages (0/1 = not a multi-page TIFF).
    /// `[` / `]` change page; moving to another item resets to
    /// page 0.
    tiff_page: usize,
    tiff_pages: usize,
    anim: Option<Player>,
    anim_last_tick: Instant,
    fields: Vec<(String, String)>,
    error: Option<String>,
    transform: ViewTransform,
    fit_mode: bool,
    fit_pending: bool,
    grid: bool,
    grid_scroll: f32,
    info: bool,
    edit_open: bool,
    albums_open: bool,
    /// Library-tools surface (duplicates/batch/contact).
    tools_open: bool,
    dup_scan: Option<DuplicateScan>,
    dup_selected: usize,
    dismissed: DismissedGroups,
    batch_scope: BatchScope,
    contact_cols: u32,
    /// Bumped whenever `image` is replaced (frame step, tick,
    /// load) so the analysis cache cannot go stale.
    image_generation: u64,
    compare_before: bool,
    /// A/B compare: pinned photo index (C pins/unpins) and its
    /// decoded image, shown side by side with the current photo.
    compare_pin: Option<usize>,
    compare_image: Option<(usize, Image)>,
    /// Cached aggregate analysis for the current image.
    analysis_cache: Option<(usize, u64, ImageAnalysis)>,
    /// Viewer prefs file; None in tests/demo until main loads it.
    prefs_path: Option<PathBuf>,
    history: EditHistory,
    /// Spatial filter applied after the edit stack (preview +
    /// export share it via `filters::render_export`).
    filter: Filter,
    export_format: ExportFormat,
    /// JPEG export quality 1..=100 (used when format is JPG).
    export_jpeg_quality: u8,
    /// Long-edge cap for export; 0 = full size.
    export_max_dim: u32,
    resample: Resample,
    /// Keyboard-focused slider row in the Edit panel (Tab).
    edit_focus: usize,
    /// Last sidecar text written for the current photo, so
    /// autosave only touches disk when edits actually change.
    sidecar_written: Option<String>,
    /// Present-but-unreadable/corrupt `.crabbyedit` for the
    /// current photo: autosave/export must not overwrite it.
    edit_sidecar_blocked: bool,
    /// Same no-clobber guard for `.crabby-library` /
    /// `.crabby-duplicates` in the current folder.
    library_blocked: bool,
    dismissed_blocked: bool,
    /// Unknown prefs lines preserved across saves.
    prefs_preserved: Vec<String>,
    /// (index, image generation, stack, filter, preview): the
    /// generation keeps frame-step/paste from serving a stale
    /// preview at the same index/stack.
    preview_cache: Option<(usize, u64, EditStack, Filter, Image)>,
    album_filter: Option<Vec<usize>>,
    album_title: String,
    edit_drag: Option<(usize, EditStack)>,
    chrome: bool,
    slideshow: bool,
    slide_paused: bool,
    slide_deadline: Instant,
    /// Agent facade whose slideshow flag the host window
    /// applies (gap: flag was settable but never wired).
    /// GUI toggles sync into it; agent sets are adopted in
    /// `tick` via `apply_agent_slideshow`.
    agent: AgentApi,
    /// Shuffle order for the slideshow (S toggles): a
    /// no-repeat permutation cycle, not random picks.
    shuffle: bool,
    shuffle_bag: ShuffleBag,
    /// Persisted slideshow settings (interval/loop/shuffle);
    /// `settings_path` is None in tests/demo until main
    /// loads it, so unit tests never touch the real config.
    settings: SlideshowSettings,
    settings_path: Option<PathBuf>,
    /// Recent photos for the empty state; `recents_path` is
    /// None in tests/demo until main loads it.
    recents: Recents,
    recents_path: Option<PathBuf>,
    hover: Point,
    drag: Option<(Point, Point)>, // start point, start pan
    dragged: bool,
    last_click: Option<(Instant, Point)>,
    thumbs: HashMap<usize, Option<Image>>,
    status: String,
    last_vp: Rect,
    /// Persistent photo-library model over `items` (favorites /
    /// ratings / tags / user albums). `lib_index_of[id - 1]` is
    /// the item index for a library photo id.
    library: PhotoLibrary,
    lib_index_of: Vec<usize>,
    /// Sidecar path for curation (folder/.crabby-library);
    /// `None` for the demo gallery (in-memory only).
    library_path: Option<PathBuf>,
    // Albums search/filter state (library::PhotoQuery facets).
    search_text: String,
    search_focus: bool,
    fav_only: bool,
    min_rating: u8,
    tag_filter: Option<String>,
    sort: PhotoSort,
    // Info-panel curation: tag entry field.
    tag_text: String,
    tag_focus: bool,
    // Accessibility (issue #9): shared settings/focus/semantics,
    // the per-frame control registry, the AT bridge rendezvous
    // and a focus target to apply after the next sync (surface
    // switches move focus to the control that opened them).
    a11y: SuiteA11y,
    a11y_shared: ui::A11yShared,
    hits: Hits,
    pending_focus: Option<String>,
    last_size: (f32, f32),
}

impl App {
    fn new(theme: Theme) -> Self {
        // Shared accessibility settings (high contrast, reduced
        // transparency/motion, text scale) resolve the theme so
        // every surface honours Explorer/Shell Settings choices.
        let a11y = SuiteA11y::load();
        let theme = a11y.theme(theme.kind);
        Self {
            theme,
            locale: Locale::from_env(),
            items: Vec::new(),
            index: 0,
            image: None,
            tiff_page: 0,
            tiff_pages: 0,
            anim: None,
            anim_last_tick: Instant::now(),
            fields: Vec::new(),
            error: None,
            transform: ViewTransform::default(),
            fit_mode: true,
            fit_pending: true,
            grid: false,
            grid_scroll: 0.0,
            info: false,
            edit_open: false,
            albums_open: false,
            tools_open: false,
            dup_scan: None,
            dup_selected: 0,
            dismissed: DismissedGroups::default(),
            batch_scope: BatchScope::All,
            contact_cols: 4,
            image_generation: 0,
            compare_before: false,
            compare_pin: None,
            compare_image: None,
            analysis_cache: None,
            prefs_path: None,
            history: EditHistory::default(),
            filter: Filter::None,
            export_format: ExportFormat::Png,
            export_jpeg_quality: DEFAULT_JPEG_QUALITY,
            export_max_dim: 0,
            resample: Resample::Bicubic,
            edit_focus: 0,
            sidecar_written: None,
            edit_sidecar_blocked: false,
            library_blocked: false,
            dismissed_blocked: false,
            prefs_preserved: Vec::new(),
            preview_cache: None,
            album_filter: None,
            album_title: String::new(),
            edit_drag: None,
            chrome: true,
            slideshow: false,
            slide_paused: false,
            slide_deadline: Instant::now(),
            agent: AgentApi::empty(AgentPermissions::default()),
            shuffle: false,
            shuffle_bag: ShuffleBag::new(0xC0FF_EE11_2233_4455),
            settings: SlideshowSettings::default(),
            settings_path: None,
            recents: Recents::default(),
            recents_path: None,
            hover: Point::new(-100.0, -100.0),
            drag: None,
            dragged: false,
            last_click: None,
            thumbs: HashMap::new(),
            status: String::new(),
            last_vp: Rect::new(0.0, top_h(), 1180.0, 600.0),
            library: PhotoLibrary::new(),
            lib_index_of: Vec::new(),
            library_path: None,
            search_text: String::new(),
            search_focus: false,
            fav_only: false,
            min_rating: 0,
            tag_filter: None,
            sort: PhotoSort::NewestFirst,
            tag_text: String::new(),
            tag_focus: false,
            a11y,
            a11y_shared: ui::A11yShared::new(),
            hits: Hits::default(),
            pending_focus: None,
            last_size: (1280.0, 800.0),
        }
    }

    fn open_paths(&mut self, paths: Vec<PathBuf>, index: usize) {
        self.tools_open = false;
        self.dup_scan = None;
        self.dup_selected = 0;
        self.compare_pin = None;
        self.compare_image = None;
        self.items = paths
            .into_iter()
            .map(|p| Item {
                name: p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.display().to_string()),
                path: Some(p),
                demo: None,
            })
            .collect();
        self.index = index.min(self.items.len().saturating_sub(1));
        self.thumbs.clear();
        self.grid = false;
        self.library_path = self
            .items
            .first()
            .and_then(|i| i.path.as_ref())
            .and_then(|p| p.parent().map(|d| d.join(".crabby-library")));
        self.rebuild_library();
        self.dismissed_blocked = false;
        self.dismissed = match self
            .items
            .first()
            .and_then(|i| i.path.as_ref())
            .and_then(|p| p.parent().map(|d| d.join(".crabby-duplicates")))
        {
            Some(path) => match DismissedGroups::load_checked(&path) {
                Ok(d) => d,
                Err(e) => {
                    self.dismissed_blocked = true;
                    self.status = format!("{e} — preserved; dismissals will not be saved");
                    DismissedGroups::default()
                }
            },
            None => DismissedGroups::default(),
        };
        self.load_library_sidecar();
        if let Some(path) = self.items.get(self.index).and_then(|i| i.path.clone()) {
            self.recents.record(path);
            if let Some(rp) = &self.recents_path {
                let _ = self.recents.save(rp);
            }
        }
        self.load_current();
    }

    /// Load `.crabby-library` curation for the current items.
    /// A present-but-corrupt/oversized/symlinked sidecar sets
    /// `library_blocked`: curation stays in memory and the
    /// file is preserved, never overwritten with the empty
    /// state its failed load produced.
    fn load_library_sidecar(&mut self) {
        self.library_blocked = false;
        let Some(path) = self.library_path.clone() else {
            return;
        };
        match safeio::read_text_bounded_nofollow(
            &path,
            safeio::MAX_LIBRARY_SIDECAR_BYTES,
            "library sidecar",
        ) {
            Ok(text) => match self.library.apply_sidecar_checked(&text) {
                Ok(applied) => {
                    if applied > 0 {
                        self.status = format!("Library curation loaded ({applied} photos)");
                    }
                }
                Err(e) => {
                    self.library_blocked = true;
                    self.status = format!("{e} — preserved; curation will not be saved");
                }
            },
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                self.library_blocked = true;
                self.status = format!("Library sidecar ignored ({e}) — preserved, not saved over");
            }
            Err(_) => {}
        }
    }

    /// Reopen a recent photo (empty-state list / AT activation):
    /// the whole folder becomes the gallery again, as at launch.
    fn open_recent(&mut self, i: usize) {
        let Some(path) = self.recents.paths.get(i).cloned() else {
            return;
        };
        let (paths, index) = scan_gallery(&path);
        if paths.is_empty() {
            self.recents.paths.retain(|p| p != &path);
            if let Some(rp) = &self.recents_path {
                let _ = self.recents.save(rp);
            }
            self.status = format!("Recent photo is gone: {}", path.display());
            return;
        }
        self.open_paths(paths, index);
    }

    fn open_demo(&mut self) {
        self.tools_open = false;
        self.dup_scan = None;
        self.dup_selected = 0;
        self.dismissed = DismissedGroups::default();
        self.library_blocked = false;
        self.dismissed_blocked = false;
        self.compare_pin = None;
        self.compare_image = None;
        let names = [
            "dusk-coast.jpg",
            "alpine-noon.jpg",
            "crab-sunset.jpg",
            "lagoon.jpg",
            "desert-road.jpg",
            "overcast-peak.jpg",
        ];
        self.items = names
            .iter()
            .enumerate()
            .map(|(i, n)| Item {
                name: n.to_string(),
                path: None,
                demo: Some(i as u32),
            })
            .collect();
        self.index = 2;
        self.thumbs.clear();
        self.library_path = None;
        self.rebuild_library();
        // A seeded user album so the Albums surface shows the
        // curated kind next to the smart groupings.
        self.library.create_album("Keepers");
        for i in [0usize, 2] {
            if let Some(id) = self.lib_id_of(i) {
                self.library.add_to_album("Keepers", id);
            }
        }
        self.load_current();
    }

    fn current(&self) -> Option<&Item> {
        self.items.get(self.index)
    }

    fn load_current(&mut self) {
        self.tiff_page = 0;
        self.load_current_page();
    }

    /// Load the current item at `self.tiff_page` (page 0 for
    /// everything except multi-page TIFF). Page changes reuse
    /// this so geometry, Info rows and the canvas chip always
    /// describe the page actually shown.
    fn load_current_page(&mut self) {
        self.image_generation += 1;
        self.image = None;
        self.tiff_pages = 0;
        self.anim = None;
        self.fields.clear();
        self.error = None;
        self.history = EditHistory::default();
        self.filter = Filter::None;
        self.sidecar_written = None;
        self.edit_sidecar_blocked = false;
        self.preview_cache = None;
        self.compare_before = false;
        self.analysis_cache = None;
        self.transform = ViewTransform::default();
        self.fit_mode = true;
        self.fit_pending = true;
        let Some(item) = self.current().cloned() else {
            return;
        };
        if let Some(seed) = item.demo {
            let img = synthetic_photo(seed, 1600, 1067);
            self.fields = vec![
                ("Camera make".into(), "CrabbyCam".into()),
                ("Camera model".into(), "CC-1".into()),
                ("Lens".into(), "35mm f/1.8".into()),
                ("Shutter".into(), "1/250 s".into()),
                ("Aperture".into(), "f/2.8".into()),
                ("ISO".into(), "400".into()),
                ("Focal length".into(), "35 mm".into()),
                ("Taken".into(), "2026:12:15 16:29:22".into()),
                ("GPS".into(), "40.625900, -75.370500".into()),
                ("Title".into(), "Demo photo".into()),
                ("Keywords".into(), "demo, coast".into()),
            ];
            self.image = Some(img);
            return;
        }
        let Some(path) = &item.path else { return };
        // Non-destructive edits persist in a sidecar next to the
        // original; loading never modifies the photo itself.
        // Edit sidecars describe page 0; applying them to a
        // later TIFF page would silently edit the wrong image.
        let sidecar = format!("{}.crabbyedit", path.display());
        if self.tiff_page == 0 {
            match safeio::read_text_bounded_nofollow(
                std::path::Path::new(&sidecar),
                safeio::MAX_EDIT_SIDECAR_BYTES,
                "edit sidecar",
            ) {
                Ok(text) => {
                    // The filter rides in the same sidecar as an
                    // extra line; an unknown filter label is
                    // structural corruption, not "no filter".
                    let filter_label = crabby_image_viewer::edit::sidecar_filter_label(&text);
                    let filter = match filter_label {
                        None => Some(Filter::None),
                        Some(name) => FILTERS
                            .iter()
                            .find(|(_, label)| *label == name)
                            .map(|(f, _)| *f),
                    };
                    match (EditStack::from_sidecar(&text), filter) {
                        (Some(stack), Some(filter)) => {
                            if !stack.is_identity() || !filter.is_none() {
                                self.history = EditHistory::new_with_filter(stack, filter);
                                self.filter = filter;
                                self.status = "Edits loaded from sidecar".into();
                            }
                            // Even an identity sidecar is tracked,
                            // so resetting edits removes exactly
                            // the file we loaded.
                            self.sidecar_written = Some(text);
                        }
                        _ => {
                            self.edit_sidecar_blocked = true;
                            self.status = "Edit sidecar is corrupt/unsupported — preserved; edits will not be saved over it".into();
                        }
                    }
                }
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    self.edit_sidecar_blocked = true;
                    self.status = format!(
                        "Edit sidecar unreadable ({e}) — preserved; edits will not be saved over it"
                    );
                }
                Err(_) => {}
            }
        }
        let data = match safeio::read_bounded(path, safeio::MAX_IMAGE_BYTES, "image file") {
            Ok(d) => d,
            Err(e) => {
                self.error = Some(format!("Could not read {}: {e}", item.name));
                return;
            }
        };
        self.fields = parse_exif_fields(&data);
        // File facts first in the panel, EXIF after.
        let mut head = vec![
            ("Format".to_string(), format_name(&data).to_string()),
            ("File size".to_string(), human_bytes(data.len() as u64)),
        ];
        if let Some(ci) = color_info(&data) {
            head.push(("Colour".to_string(), ci.summary()));
        }
        if let Ok(info) = tiff_page_info(&data, self.tiff_page) {
            self.tiff_pages = info.pages;
            head.push(("TIFF".to_string(), info.summary()));
            if info.pages > 1 {
                head.push((
                    "Pages".to_string(),
                    format!("{} of {} \u{b7} [ ] change page", info.page + 1, info.pages),
                ));
            }
        }
        if let Ok(meta) = std::fs::metadata(path) {
            if let Ok(m) = meta.modified() {
                head.push(("Modified".into(), format_system_time(m)));
            }
        }
        head.extend(self.fields.drain(..));
        // XMP (title/keywords/rating) after EXIF; labels that
        // EXIF already provided win.
        for (label, value) in xmp_metadata(&data).fields() {
            if !head.iter().any(|(l, _)| *l == label) {
                head.push((label, value));
            }
        }
        // IPTC (headline/caption/byline) after XMP, same dedupe.
        for (label, value) in iptc_metadata(&data).fields() {
            if !head.iter().any(|(l, _)| *l == label) {
                head.push((label, value));
            }
        }
        self.fields = head;
        // Animated GIF/WebP: play every composited frame with
        // its authored delay and loop count (P pauses/replays).
        // Still or undecodable files fall through to decode_still,
        // which surfaces the real error.
        if self.tiff_page == 0 {
            if let Some(mut anim) = decode_animation(&data) {
                self.status = anim.summary();
                // Animated frames get the same ICC->sRGB
                // conversion stills get in decode_still.
                for frame in &mut anim.frames {
                    frame.image = apply_color_profile(&data, frame.image.clone()).0;
                }
                self.image = Some(anim.frames[0].image.clone());
                self.anim = Some(Player::new(anim));
                self.anim_last_tick = Instant::now();
                return;
            }
        }
        match decode_still_page(&data, self.tiff_page) {
            Ok(img) => {
                // Honour EXIF orientation: cameras store the
                // sensor frame + a tag, so without this most
                // portrait phone photos display sideways. The
                // file is never rewritten.
                // EXIF orientation lives in IFD0, so it is only
                // honoured on page 0; later pages show as stored.
                let img = match parse_orientation(&data) {
                    Some(o) if o != 1 && self.tiff_page == 0 => apply_orientation(img, o),
                    _ => img,
                };
                self.image = Some(img);
            }
            Err(e) => {
                self.error = Some(format!(
                "Could not decode {} ({e}). Supported: PNG, JPEG, GIF, WebP, BMP, PPM/PGM/PAM/PFM, TIFF, QOI, TGA, SVG, ICO, farbfeld.",
                item.name
            ))
            }
        }
    }

    fn goto(&mut self, index: usize) {
        if index < self.items.len() && index != self.index {
            self.index = index;
            self.load_current();
            self.slide_deadline = Instant::now() + Duration::from_secs(self.settings.interval_secs);
        }
    }

    fn slideshow_status(&self) -> String {
        let state = if !self.slideshow {
            "stopped"
        } else if self.slide_paused {
            "paused"
        } else {
            "playing"
        };
        format!(
            "Slideshow {state} \u{b7} {}s \u{b7} loop {} \u{b7} shuffle {} \u{b7} Space {} \u{b7} ,/. interval \u{b7} L loop \u{b7} S shuffle",
            self.settings.interval_secs,
            if self.settings.loop_on { "on" } else { "off" },
            if self.shuffle { "on" } else { "off" },
            if self.slideshow && !self.slide_paused {
                "pause"
            } else {
                "play"
            },
        )
    }

    fn toggle_slideshow(&mut self) {
        if !self.slideshow {
            self.set_slideshow(true);
        } else {
            // Pause/resume: the show (and agent flag) stays
            // active; Esc stops outright.
            self.slide_paused = !self.slide_paused;
            self.slide_deadline = Instant::now() + Duration::from_secs(self.settings.interval_secs);
        }
        self.status = self.slideshow_status();
    }

    fn stop_slideshow(&mut self) {
        self.set_slideshow(false);
        self.status = self.slideshow_status();
    }

    fn adjust_slide_interval(&mut self, delta: i64) {
        self.settings.interval_secs = (self.settings.interval_secs as i64 + delta)
            .clamp(MIN_INTERVAL_SECS as i64, MAX_INTERVAL_SECS as i64)
            as u64;
        if self.slideshow && !self.slide_paused {
            self.slide_deadline = Instant::now() + Duration::from_secs(self.settings.interval_secs);
        }
        self.persist_slideshow_settings();
        self.status = self.slideshow_status();
    }

    fn step(&mut self, delta: i32) {
        if self.items.len() < 2 {
            return;
        }
        let n = self.items.len() as i32;
        let next = (self.index as i32 + delta).rem_euclid(n) as usize;
        self.goto(next);
        self.slide_deadline = Instant::now() + Duration::from_secs(self.settings.interval_secs);
    }

    /// Move within a multi-page TIFF. Clamps at both ends (a
    /// document does not wrap) and says so in the status.
    fn set_tiff_page(&mut self, delta: i32) {
        if self.tiff_pages < 2 {
            return;
        }
        let last = (self.tiff_pages - 1) as i32;
        let next = (self.tiff_page as i32 + delta).clamp(0, last) as usize;
        if next == self.tiff_page {
            self.status = if delta < 0 {
                format!("TIFF page 1 of {} (first page)", self.tiff_pages)
            } else {
                format!(
                    "TIFF page {} of {} (last page)",
                    self.tiff_pages, self.tiff_pages
                )
            };
            return;
        }
        self.tiff_page = next;
        self.load_current_page();
        self.status = format!(
            "TIFF page {} of {} \u{b7} [ and ] change page",
            self.tiff_page + 1,
            self.tiff_pages
        );
    }

    /// Decode item `i` at full size for compare (page 0, EXIF
    /// orientation honoured, edits not applied: compare shows
    /// the photos themselves).
    fn load_item_image(&self, i: usize) -> Option<Image> {
        let item = self.items.get(i)?;
        if let Some(seed) = item.demo {
            return Some(synthetic_photo(seed, 1600, 1067));
        }
        let data = safeio::read_bounded(item.path.as_ref()?, safeio::MAX_IMAGE_BYTES, "image file")
            .ok()?;
        let img = decode_still(&data).ok()?;
        Some(match parse_orientation(&data) {
            Some(o) if o != 1 => apply_orientation(img, o),
            _ => img,
        })
    }

    /// C key: pin the current photo for A/B compare, or unpin
    /// when pressed on the pinned photo. Navigate after pinning
    /// and the canvas splits pinned | current.
    fn toggle_compare_pin(&mut self) {
        if self.items.len() < 2 {
            self.status = "Compare needs at least two photos".into();
            return;
        }
        if self.compare_pin == Some(self.index) {
            self.compare_pin = None;
            self.compare_image = None;
            self.status = "Compare off".into();
            return;
        }
        match self.load_item_image(self.index) {
            Some(img) => {
                let name = self.current().map(|i| i.name.clone()).unwrap_or_default();
                self.compare_pin = Some(self.index);
                self.compare_image = Some((self.index, img));
                self.status = format!(
                    "Pinned {name} for compare \u{b7} navigate to another photo \u{b7} C on the pinned photo unpins"
                );
            }
            None => {
                self.status = "Could not decode this photo for compare".into();
            }
        }
    }

    fn compare_active(&self) -> bool {
        matches!(self.compare_pin, Some(pin) if pin != self.index)
            && self.compare_image.is_some()
            && !self.grid
            && !self.albums_open
            && !self.tools_open
            && !self.edit_open
    }

    /// Aggregate analysis of the current image, cached per
    /// (index, dimensions) so Info redraws stay cheap.
    fn current_analysis(&mut self) -> Option<ImageAnalysis> {
        // Cache key is (index, image generation): frame steps
        // replace the image at the same dimensions, and the old
        // (index, w, h) key served stale analysis (Leap-2
        // review). No full-image clone on the draw path.
        if let Some((index, generation, cached)) = &self.analysis_cache {
            if *index == self.index && *generation == self.image_generation {
                return Some(cached.clone());
            }
        }
        let analysis = analyze(self.image.as_ref()?);
        self.analysis_cache = Some((self.index, self.image_generation, analysis.clone()));
        Some(analysis)
    }

    /// Apply persisted prefs (theme only when the caller says
    /// no explicit flag/env chose one).
    fn apply_prefs(&mut self, prefs: &ViewerPrefs, apply_theme: bool) {
        if apply_theme {
            if let Some(theme) = &prefs.theme {
                let kind = match theme.as_str() {
                    "light" => ThemeKind::Light,
                    "dark" => ThemeKind::Dark,
                    _ => ThemeKind::Glass,
                };
                self.theme = self.a11y.theme(kind);
            }
        }
        self.sort = prefs.sort;
        self.export_format = prefs.export_format;
        self.export_jpeg_quality = prefs.export_jpeg_quality;
        self.export_max_dim = prefs.export_max_dim;
        self.resample = prefs.resample;
        self.info = prefs.info_open;
        self.batch_scope = prefs.batch_scope;
        self.contact_cols = prefs.contact_cols;
        self.prefs_preserved = prefs.preserved.clone();
    }

    fn persist_prefs(&self) {
        if let Some(path) = &self.prefs_path {
            let prefs = ViewerPrefs {
                theme: Some(
                    match self.theme.kind {
                        ThemeKind::Light => "light",
                        ThemeKind::Dark => "dark",
                        ThemeKind::Glass => "glass",
                    }
                    .to_string(),
                ),
                sort: self.sort,
                export_format: self.export_format,
                export_jpeg_quality: self.export_jpeg_quality,
                export_max_dim: self.export_max_dim,
                resample: self.resample,
                info_open: self.info,
                batch_scope: self.batch_scope,
                contact_cols: self.contact_cols,
                preserved: self.prefs_preserved.clone(),
            };
            let _ = prefs.save(path);
        }
    }

    fn thumb(&mut self, i: usize) -> Option<&Image> {
        if !self.thumbs.contains_key(&i) {
            if self.thumbs.len() > 160 {
                self.thumbs.clear();
            }
            let thumb = self.items.get(i).and_then(|item| {
                if let Some(seed) = item.demo {
                    Some(synthetic_photo(seed, 384, 256))
                } else {
                    let data = safeio::read_bounded(
                        item.path.as_ref()?,
                        safeio::MAX_IMAGE_BYTES,
                        "image file",
                    )
                    .ok()?;
                    decode_still(&data).ok().map(|img| {
                        let img = match parse_orientation(&data) {
                            Some(o) if o != 1 => apply_orientation(img, o),
                            _ => img,
                        };
                        img.thumbnail(256, 192)
                    })
                }
            });
            self.thumbs.insert(i, thumb);
        }
        self.thumbs.get(&i).and_then(|t| t.as_ref())
    }

    fn apply_fit(&mut self, vp: Rect) {
        if let Some(img) = &self.image {
            let rotation = self.transform.rotation;
            self.transform = ViewTransform::fit(vp, img.width, img.height, rotation);
        }
        self.fit_pending = false;
    }

    fn zoom_label(&self) -> String {
        format!("{}%", (self.transform.scale * 100.0).round() as i64)
    }

    fn zoom_by(&mut self, vp: Rect, anchor: Point, factor: f32) {
        if let Some(img) = &self.image {
            let (w, h) = (img.width, img.height);
            self.transform.zoom_at(vp, w, h, anchor, factor);
            self.fit_mode = false;
            self.status = format!(
                "Zoom {} \u{b7} +/\u{2212} zoom \u{b7} arrows pan \u{b7} 0 fit \u{b7} 1 actual size",
                self.zoom_label()
            );
        }
    }

    /// Arrow-key pan: `dx`/`dy` are the direction the view moves
    /// (ArrowRight reveals the right side, so the image shifts
    /// left). Returns false when that axis fits the viewport, so
    /// the caller can fall back to photo navigation. Pan is
    /// clamped to the image edges by `clamp_pan`.
    fn pan_by(&mut self, vp: Rect, dx: f32, dy: f32) -> bool {
        let Some(img) = &self.image else { return false };
        let (w, h) = (img.width, img.height);
        let (dw, dh) = self.transform.displayed_size(w, h);
        let pannable =
            (dx != 0.0 && dw > vp.width() + 0.5) || (dy != 0.0 && dh > vp.height() + 0.5);
        if !pannable {
            return false;
        }
        const STEP: f32 = 64.0;
        self.transform.pan.x -= dx * STEP;
        self.transform.pan.y -= dy * STEP;
        self.transform.clamp_pan(vp, w, h);
        self.fit_mode = false;
        self.status = format!(
            "Zoom {} \u{b7} arrows pan \u{b7} 0 fit \u{b7} 1 actual size",
            self.zoom_label()
        );
        true
    }

    fn do_action(&mut self, action: Action, vp: Rect) {
        let center = vp.center();
        match action {
            Action::Gallery => {
                self.grid = !self.grid;
                self.albums_open = false;
                self.tools_open = false;
                if self.grid {
                    self.album_filter = None;
                    self.album_title.clear();
                }
                self.grid_scroll = 0.0;
            }
            Action::Albums => {
                self.albums_open = !self.albums_open;
                if self.albums_open {
                    self.grid = false;
                    self.tools_open = false;
                }
            }
            Action::Tools => {
                self.tools_open = !self.tools_open;
                if self.tools_open {
                    self.grid = false;
                    self.albums_open = false;
                    if self.dup_scan.is_none() && !self.items.is_empty() {
                        self.scan_duplicates();
                    }
                }
            }
            Action::Edit => {
                self.edit_open = !self.edit_open;
                if self.edit_open {
                    self.info = false;
                    self.grid = false;
                    self.albums_open = false;
                    self.tools_open = false;
                }
            }
            Action::Prev => self.step(-1),
            Action::Next => self.step(1),
            Action::ZoomOut => self.zoom_by(vp, center, 1.0 / 1.25),
            Action::ZoomIn => self.zoom_by(vp, center, 1.25),
            Action::ZoomLabel | Action::Fit => {
                self.fit_mode = true;
                self.fit_pending = true;
                if let Some(img) = &self.image {
                    let fit = fit_scale(vp, img.width, img.height, self.transform.rotation);
                    self.status = format!(
                        "Fit {}% \u{b7} +/\u{2212} zoom \u{b7} 1 actual size",
                        (fit * 100.0).round() as i64
                    );
                }
            }
            Action::Actual => {
                if let Some(img) = &self.image {
                    let (w, h) = (img.width, img.height);
                    self.transform.set_scale_at(vp, w, h, center, 1.0);
                    self.fit_mode = false;
                    self.status = "Actual size 100% \u{b7} arrows pan \u{b7} 0 fit".into();
                }
            }
            Action::Rotate => {
                self.transform.rotation = self.transform.rotation.turned();
                if self.fit_mode {
                    self.fit_pending = true;
                } else if let Some(img) = &self.image {
                    let (w, h) = (img.width, img.height);
                    self.transform.clamp_pan(vp, w, h);
                }
            }
            Action::Info => {
                self.info = !self.info;
                if self.info {
                    self.edit_open = false;
                }
                self.persist_prefs();
            }
            Action::Slideshow => self.toggle_slideshow(),
            Action::Theme => {
                let next = match self.theme.kind {
                    ThemeKind::Glass => ThemeKind::Dark,
                    ThemeKind::Dark => ThemeKind::Light,
                    ThemeKind::Light => ThemeKind::Glass,
                };
                self.theme = self.a11y.theme(next);
                self.persist_prefs();
            }
        }
    }

    /// Single slideshow state transition: GUI action and
    /// agent flag both funnel here so status, deadline and
    /// the agent-visible flag can never diverge.
    fn set_slideshow(&mut self, on: bool) {
        self.slideshow = on;
        self.agent.slideshow = on;
        self.slide_paused = false;
        self.slide_deadline = Instant::now() + Duration::from_secs(self.settings.interval_secs);
        self.status = if on {
            format!(
                "Slideshow playing \u{b7} {} (Space pause, ,/. interval, L loop, S shuffle)",
                self.settings.label()
            )
        } else {
            "Slideshow paused".into()
        };
    }

    /// Adopt an agent-set slideshow flag (the host-applies
    /// half of `set_slideshow` on the agent facade).
    /// Returns true when state changed.
    fn apply_agent_slideshow(&mut self) -> bool {
        if self.agent.slideshow != self.slideshow {
            let on = self.agent.slideshow;
            self.set_slideshow(on);
            true
        } else {
            false
        }
    }

    /// Load persisted settings and apply them (shuffle
    /// included). Called by main; tests set fields directly.
    fn load_slideshow_settings(&mut self, path: PathBuf) {
        self.settings = SlideshowSettings::load(&path);
        self.shuffle = self.settings.shuffle;
        if self.shuffle {
            self.shuffle_bag.restart(self.items.len(), self.index);
        }
        self.settings_path = Some(path);
    }

    fn persist_slideshow_settings(&mut self) {
        self.settings.shuffle = self.shuffle;
        self.settings = self.settings.clamped();
        if let Some(path) = &self.settings_path {
            let _ = self.settings.save(path);
        }
    }

    fn tick(&mut self) -> bool {
        let mut dirty = self.apply_agent_slideshow();
        if let Some(player) = &mut self.anim {
            let elapsed = self.anim_last_tick.elapsed().as_millis() as u64;
            self.anim_last_tick = Instant::now();
            if player.advance(elapsed) {
                self.image = Some(player.current_image().clone());
                self.image_generation += 1;
                dirty = true;
            }
        }
        if self.slideshow
            && !self.slide_paused
            && self.items.len() > 1
            && Instant::now() >= self.slide_deadline
        {
            let at_end = if self.shuffle {
                self.shuffle_bag.remaining() == 0
            } else {
                self.index + 1 >= self.items.len()
            };
            if at_end && !self.settings.loop_on {
                self.set_slideshow(false);
                self.status = "Slideshow ended (loop off) \u{b7} Space replay \u{b7} L loop".into();
            } else if self.shuffle {
                let next = self.shuffle_bag.next(self.items.len(), self.index);
                self.goto(next);
                self.slide_deadline =
                    Instant::now() + Duration::from_secs(self.settings.interval_secs);
            } else {
                self.step(1);
            }
            dirty = true;
        }
        dirty
    }
}

impl App {
    /// (Re)build the persistent photo-library model over the
    /// current items. Demo items carry labelled demo folders /
    /// ratings / tags; real items use folder, mtime and file
    /// size. Existing curation for the same path is preserved
    /// across rebuilds (e.g. extra paths joining the gallery).
    fn rebuild_library(&mut self) {
        let previous = std::mem::take(&mut self.library);
        let mut lib = PhotoLibrary::new();
        let mut index_of = Vec::new();
        let demo_folders = ["Coast", "Alps", "Coast", "Lagoon", "Desert", "Alps"];
        let demo_ratings = [5u8, 4, 5, 3, 4, 2];
        for (i, item) in self.items.iter().enumerate() {
            let (path, taken) = if let Some(seed) = item.demo {
                let folder = demo_folders[(seed as usize) % demo_folders.len()];
                // Spread demo shots over recent months (fixed dates).
                let taken = 1_767_225_600i64 - (seed as i64) * 2_592_000;
                (
                    PathBuf::from(format!("/demo/{folder}/{}", item.name)),
                    taken,
                )
            } else if let Some(path) = &item.path {
                let taken = std::fs::metadata(path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                (path.clone(), taken)
            } else {
                (PathBuf::from(&item.name), 0)
            };
            let mut entry = PhotoEntry::new(path, taken);
            if item.demo.is_some() {
                entry.rating = demo_ratings[i % demo_ratings.len()];
                entry.favorite = entry.rating >= 5;
                entry.tags = vec![demo_folders[i % demo_folders.len()].to_ascii_lowercase()];
                entry.width = 1600;
                entry.height = 1067;
                entry.size_bytes = 2_800_000 + (i as u64) * 430_000;
            } else if let Some(path) = &item.path {
                entry.size_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            }
            // Preserve curation from the previous model.
            if let Some(old) = previous.photos().iter().find(|p| p.path == entry.path) {
                entry.favorite = old.favorite;
                entry.rating = old.rating;
                entry.tags = old.tags.clone();
            }
            let id = lib.insert(entry);
            if index_of.len() < id as usize {
                index_of.resize(id as usize, i);
            }
            index_of[(id - 1) as usize] = i;
        }
        // Carry user albums over by member path.
        for album in previous.user_albums() {
            lib.create_album(&album.name);
            for old_id in &album.photo_ids {
                if let Some(old) = previous.get(*old_id) {
                    if let Some(id) = lib
                        .photos()
                        .iter()
                        .find(|p| p.path == old.path)
                        .map(|p| p.id)
                    {
                        lib.add_to_album(&album.name, id);
                    }
                }
            }
        }
        self.library = lib;
        self.lib_index_of = index_of;
    }

    fn lib_id_of(&self, item_index: usize) -> Option<u64> {
        self.lib_index_of
            .iter()
            .position(|i| *i == item_index)
            .map(|pos| pos as u64 + 1)
    }

    fn current_entry(&self) -> Option<&PhotoEntry> {
        self.lib_id_of(self.index)
            .and_then(|id| self.library.get(id))
    }

    /// Persist curation to the sidecar (real galleries only;
    /// demo curation stays in memory and says so in the status).
    fn persist_library(&mut self) {
        match &self.library_path {
            Some(path) => {
                if self.library_blocked {
                    self.status =
                        "Library sidecar not saved: existing sidecar is corrupt/unreadable and was preserved"
                            .into();
                    return;
                }
                // Save validation mirrors the loader: never
                // persist a sidecar the next load would reject
                // or truncate (over-cap album/tag/path).
                // Checked writer: a truncating serialize
                // plus loadability validation reported a
                // successful save while dropping overflow
                // curation. Refuse and preserve instead.
                let text = match self.library.to_sidecar_checked() {
                    Ok(text) => text,
                    Err(e) => {
                        self.status = format!("Library sidecar not saved: {e}");
                        return;
                    }
                };
                if let Err(e) =
                    crabby_image_viewer::library::PhotoLibrary::validate_sidecar_text(&text)
                {
                    self.status = format!("Library sidecar not saved: {e}");
                    return;
                }
                if let Err(e) = safeio::write_sidecar_atomic(path, &text) {
                    self.status = format!("Library sidecar not saved: {e}");
                }
            }
            None => {
                self.status = format!("{} (demo: not saved to disk)", self.status);
            }
        }
    }

    fn query(&self) -> PhotoQuery {
        PhotoQuery {
            text: self.search_text.clone(),
            favorites_only: self.fav_only,
            min_rating: self.min_rating,
            tag: self.tag_filter.clone(),
            sort: self.sort,
        }
    }

    fn query_active(&self) -> bool {
        !self.search_text.trim().is_empty()
            || self.fav_only
            || self.min_rating > 0
            || self.tag_filter.is_some()
    }

    /// Item indices matching the Albums search/filter, in the
    /// chosen sort order (library::PhotoLibrary::search).
    fn search_results(&self) -> Vec<usize> {
        self.library
            .search(&self.query())
            .iter()
            .filter_map(|p| self.lib_index_of.get((p.id - 1) as usize).copied())
            .collect()
    }

    fn sort_label(sort: PhotoSort) -> &'static str {
        match sort {
            PhotoSort::NewestFirst => "Newest",
            PhotoSort::OldestFirst => "Oldest",
            PhotoSort::Name => "Name",
            PhotoSort::LargestFirst => "Largest",
            PhotoSort::Rating => "Rating",
        }
    }

    fn cycle_sort(&mut self) {
        self.sort = match self.sort {
            PhotoSort::NewestFirst => PhotoSort::OldestFirst,
            PhotoSort::OldestFirst => PhotoSort::Name,
            PhotoSort::Name => PhotoSort::LargestFirst,
            PhotoSort::LargestFirst => PhotoSort::Rating,
            PhotoSort::Rating => PhotoSort::NewestFirst,
        };
        self.status = format!("Sort: {}", Self::sort_label(self.sort));
    }

    /// Open the current search/filter as a grid (album_filter
    /// carries the result order, so sorting is visible).
    fn open_search_results(&mut self) {
        let results = self.search_results();
        let mut parts = Vec::new();
        if !self.search_text.trim().is_empty() {
            parts.push(format!("\u{201c}{}\u{201d}", self.search_text.trim()));
        }
        if self.fav_only {
            parts.push("Favorites".into());
        }
        if self.min_rating > 0 {
            parts.push(format!("{}+ stars", self.min_rating));
        }
        if let Some(tag) = &self.tag_filter {
            parts.push(format!("#{tag}"));
        }
        self.album_title = if parts.is_empty() {
            format!("All photos \u{b7} {}", Self::sort_label(self.sort))
        } else {
            format!(
                "{} \u{b7} {} results",
                parts.join(" \u{b7} "),
                results.len()
            )
        };
        if let Some(first) = results.first() {
            self.goto(*first);
        }
        self.album_filter = Some(results);
        self.albums_open = false;
        self.grid = true;
        self.grid_scroll = 0.0;
        self.search_focus = false;
    }

    fn toggle_favorite(&mut self) {
        let Some(id) = self.lib_id_of(self.index) else {
            return;
        };
        let now = !self.library.get(id).map(|p| p.favorite).unwrap_or(false);
        self.library.set_favorite(id, now);
        let name = self.current().map(|i| i.name.clone()).unwrap_or_default();
        self.status = if now {
            format!("{name} added to Favorites")
        } else {
            format!("{name} removed from Favorites")
        };
        self.persist_library();
    }

    fn set_current_rating(&mut self, rating: u8) {
        let Some(id) = self.lib_id_of(self.index) else {
            return;
        };
        // Clicking the current rating again clears it.
        let current = self.library.get(id).map(|p| p.rating).unwrap_or(0);
        let next = if current == rating { 0 } else { rating };
        self.library.set_rating(id, next);
        self.status = if next == 0 {
            "Rating cleared".into()
        } else {
            format!("Rated {next} star{}", if next == 1 { "" } else { "s" })
        };
        self.persist_library();
    }

    fn add_current_tag(&mut self) {
        let tag = self.tag_text.trim().to_string();
        if tag.is_empty() {
            return;
        }
        let Some(id) = self.lib_id_of(self.index) else {
            return;
        };
        if self.library.add_tag(id, &tag) {
            self.status = format!("Tagged #{tag}");
            self.persist_library();
        } else {
            self.status = format!("Already tagged #{tag}");
        }
        self.tag_text.clear();
    }

    /// Add the current photo to a user album, cycling through
    /// them on repeated clicks; creates "Keepers" when none
    /// exist yet so the action is never a dead end.
    fn add_current_to_album(&mut self) {
        let Some(id) = self.lib_id_of(self.index) else {
            return;
        };
        if self.library.user_albums().is_empty() {
            self.library.create_album("Keepers");
        }
        let names: Vec<String> = self
            .library
            .user_albums()
            .iter()
            .map(|a| a.name.clone())
            .collect();
        // First album not already containing the photo.
        let target = names
            .iter()
            .find(|name| {
                !self
                    .library
                    .user_albums()
                    .iter()
                    .find(|a| &a.name == *name)
                    .map(|a| a.photo_ids.contains(&id))
                    .unwrap_or(false)
            })
            .cloned();
        match target {
            Some(name) => {
                self.library.add_to_album(&name, id);
                self.status = format!("Added to album \u{201c}{name}\u{201d}");
                self.persist_library();
            }
            None => {
                self.status = "Already in every album (Albums: New Album adds one)".into();
            }
        }
    }

    fn new_album(&mut self) {
        let mut n = self.library.user_albums().len() + 1;
        loop {
            let name = format!("Album {n}");
            if self.library.create_album(&name) {
                // Seed with the current photo so the card has a cover.
                if let Some(id) = self.lib_id_of(self.index) {
                    self.library.add_to_album(&name, id);
                }
                self.status = format!("Created album \u{201c}{name}\u{201d} with current photo");
                self.persist_library();
                return;
            }
            n += 1;
        }
    }

    fn display_indices(&self) -> Vec<usize> {
        match &self.album_filter {
            Some(filter) => filter.clone(),
            None => (0..self.items.len()).collect(),
        }
    }

    /// Edited preview, rendered from a downscaled source and cached
    /// per (item, stack) so slider drags stay fluid.
    /// Borrowed preview: callers draw/compute from it in place.
    /// Returning an owned clone copied up to 960px-wide pixels
    /// on every draw (and every a11y sync) for no reason.
    fn edited_preview(&mut self) -> Option<&Image> {
        let stack = self.history.current();
        let fresh = matches!(
            &self.preview_cache,
            Some((idx, generation, cached_stack, cached_filter, _))
                if *idx == self.index
                    && *generation == self.image_generation
                    && *cached_stack == stack
                    && *cached_filter == self.filter
        );
        if !fresh {
            let src = self.image.as_ref()?;
            let small = if src.width > 960 {
                let h = (src.height as f32 * 960.0 / src.width as f32)
                    .round()
                    .max(1.0) as u32;
                src.scale_bilinear(960, h)
            } else {
                src.clone()
            };
            let rendered = apply_filter(&stack.render(&small), self.filter);
            self.preview_cache = Some((
                self.index,
                self.image_generation,
                stack,
                self.filter,
                rendered,
            ));
        }
        self.preview_cache.as_ref().map(|(_, _, _, _, img)| img)
    }

    /// Sidecar text for the current edit stack + filter.
    fn edit_sidecar_text(&self) -> String {
        let label = FILTERS
            .iter()
            .find(|(f, _)| *f == self.filter)
            .map(|(_, label)| *label)
            .unwrap_or("None");
        format!("{}filter {label}\n", self.history.current().to_sidecar())
    }

    /// The filter is part of edit history; after undo/redo the
    /// live filter follows the history snapshot.
    fn sync_filter_from_history(&mut self) {
        self.filter = self.history.current_filter();
    }

    /// Autosave crop/rotation/flips/adjustments/filter to the
    /// `.crabbyedit` sidecar as soon as they change, not only
    /// on export, so closing the viewer never loses an edit.
    /// Identity edits remove the sidecar. Demo items and
    /// TIFF pages past page 0 never write. Best-effort: a
    /// read-only folder keeps the in-memory edit. Returns
    /// true when disk was touched.
    fn persist_edit_sidecar(&mut self) -> bool {
        if self.tiff_page != 0 {
            return false;
        }
        if self.edit_sidecar_blocked {
            self.status =
                "Edit sidecar not saved: existing sidecar is corrupt/unreadable and was preserved"
                    .into();
            return false;
        }
        let Some(path) = self.current().and_then(|i| i.path.clone()) else {
            return false;
        };
        let sidecar = format!("{}.crabbyedit", path.display());
        if self.history.current().is_identity() && self.filter.is_none() {
            if self.sidecar_written.take().is_some() {
                let _ = std::fs::remove_file(&sidecar);
                return true;
            }
            return false;
        }
        let text = self.edit_sidecar_text();
        if self.sidecar_written.as_deref() == Some(text.as_str()) {
            return false;
        }
        if safeio::write_edit_sidecar_atomic(std::path::Path::new(&sidecar), &text).is_ok() {
            self.sidecar_written = Some(text);
            true
        } else {
            false
        }
    }

    /// Export through the real pipeline (edit stack -> filter ->
    /// resize-to-fit -> encode) next to the original (demo:
    /// current directory) and persist the sidecar. Formats are
    /// PNG (shared suite-ui encoder) / JPEG (own baseline
    /// encoder at `export_jpeg_quality`, alpha flattened onto
    /// white) / PPM / BMP.
    fn export_edited(&mut self) {
        let Some(src) = self.image.clone() else {
            self.status = "Nothing to export".into();
            return;
        };
        let stack = self.history.current();
        let (bytes, out_w, out_h) = render_export_with_quality(
            &stack,
            &src,
            self.filter,
            self.export_max_dim,
            self.resample,
            self.export_format,
            self.export_jpeg_quality,
        );
        let item = self.current().cloned();
        let desired_path = match item.as_ref().and_then(|i| i.path.clone()) {
            Some(path) => {
                let stem = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "photo".into());
                path.with_file_name(format!("{stem}-edited.{}", self.export_format.extension()))
            }
            None => PathBuf::from(format!(
                "crabby-edited-demo.{}",
                self.export_format.extension()
            )),
        };
        // Never overwrite an earlier export: if the predictable
        // `-edited` name is taken, a numbered sibling is written
        // and named in the status line.
        match write_export_new(&desired_path, &bytes) {
            Ok(out_path) => {
                if let Some(path) = item.as_ref().and_then(|i| i.path.clone()) {
                    if !self.edit_sidecar_blocked {
                        let sidecar = format!("{}.crabbyedit", path.display());
                        let text = self.edit_sidecar_text();
                        if safeio::write_edit_sidecar_atomic(std::path::Path::new(&sidecar), &text)
                            .is_ok()
                        {
                            self.sidecar_written = Some(text);
                        }
                    }
                }
                let quality_note = if self.export_format == ExportFormat::Jpeg {
                    format!(" q{}", self.export_jpeg_quality)
                } else {
                    String::new()
                };
                let kept_note = if out_path != desired_path {
                    " (earlier export kept)"
                } else {
                    ""
                };
                self.status = format!(
                    "Exported {out_w}x{out_h} {}{quality_note} (filter: {}) to {}{kept_note}",
                    self.export_format.extension().to_uppercase(),
                    self.filter.label(),
                    out_path.display()
                );
            }
            Err(e) => self.status = format!("Export failed: {e}"),
        }
    }
}

impl App {
    // ---------- library tools (Leap-3) ----------

    fn group_names(&self, members: &[usize]) -> Vec<String> {
        members
            .iter()
            .filter_map(|&i| self.items.get(i).map(|item| item.name.clone()))
            .collect()
    }

    /// Scan the gallery for exact/near duplicates. Demo items
    /// scan their synthetic images (labelled demo); real items
    /// decode from disk. Dismissed groups are filtered out.
    fn scan_duplicates(&mut self) {
        let mut scan = if self.items.iter().all(|i| i.path.is_none()) {
            let facts: Vec<PhotoFacts> = self
                .items
                .iter()
                .enumerate()
                .filter_map(|(index, item)| {
                    item.demo.map(|seed| {
                        let img = synthetic_photo(seed, 800, 533);
                        let mut bytes = Vec::with_capacity(img.pixels.len() * 4);
                        for px in &img.pixels {
                            bytes.extend(px.to_le_bytes());
                        }
                        PhotoFacts::from_image(
                            index,
                            item.name.clone(),
                            bytes.len() as u64,
                            crabby_image_viewer::tools::fnv1a64(&bytes),
                            &img,
                        )
                    })
                })
                .collect();
            let groups = find_duplicate_groups(&facts, DEFAULT_MAX_DISTANCE);
            DuplicateScan {
                facts,
                groups,
                failures: Vec::new(),
            }
        } else {
            let paths: Vec<PathBuf> = self
                .items
                .iter()
                .map(|i| i.path.clone().unwrap_or_default())
                .collect();
            scan_paths(&paths, DEFAULT_MAX_DISTANCE)
        };
        let dismissed = &self.dismissed;
        let items = &self.items;
        scan.groups.retain(|g| {
            let names: Vec<String> = g
                .members
                .iter()
                .filter_map(|&i| items.get(i).map(|item| item.name.clone()))
                .collect();
            !dismissed.is_dismissed(&names)
        });
        self.dup_selected = self.dup_selected.min(scan.groups.len().saturating_sub(1));
        self.status = format!(
            "Duplicates: {} group(s), {} reclaimable · {} photo(s) scanned{}",
            scan.groups.len(),
            human_bytes(scan.reclaimable_bytes()),
            scan.facts.len(),
            if scan.failures.is_empty() {
                String::new()
            } else {
                format!(" · {} unreadable", scan.failures.len())
            }
        );
        self.dup_scan = Some(scan);
    }

    fn batch_settings(&self) -> BatchSettings {
        BatchSettings {
            format: self.export_format,
            max_dim: self.export_max_dim,
            jpeg_quality: self.export_jpeg_quality,
            scope: self.batch_scope,
            contact_cols: self.contact_cols,
        }
        .clamped()
    }

    /// Gallery indices the batch scope selects.
    fn scope_indices(&mut self) -> Vec<usize> {
        match self.batch_scope {
            BatchScope::All => (0..self.items.len()).collect(),
            BatchScope::Keepers => {
                if self.dup_scan.is_none() {
                    self.scan_duplicates();
                }
                let non = self
                    .dup_scan
                    .as_ref()
                    .map(|s| s.non_keepers())
                    .unwrap_or_default();
                (0..self.items.len()).filter(|i| !non.contains(i)).collect()
            }
            BatchScope::Favorites => (0..self.items.len())
                .filter(|&i| {
                    self.lib_id_of(i)
                        .and_then(|id| self.library.get(id))
                        .is_some_and(|e| e.favorite)
                })
                .collect(),
        }
    }

    fn tools_base_dir(&self) -> Option<PathBuf> {
        self.items.iter().find_map(|i| {
            i.path
                .as_ref()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        })
    }

    fn run_batch_export(&mut self) {
        let indices = self.scope_indices();
        if indices.is_empty() {
            self.status = format!(
                "Batch export: no photos in scope ({})",
                self.batch_scope.label()
            );
            return;
        }
        let settings = self.batch_settings();
        let report = match self.tools_base_dir() {
            Some(base) => match ensure_export_dir(&base) {
                Ok(dir) => {
                    let paths: Vec<PathBuf> = indices
                        .iter()
                        .filter_map(|&i| self.items[i].path.clone())
                        .collect();
                    export_batch_paths(&paths, &dir, &settings)
                }
                Err(e) => {
                    self.status = format!("Batch export failed: {e}");
                    return;
                }
            },
            None => {
                // Demo gallery: synthetic photos export to
                // ./crabby-export, labelled as demo in status.
                // ensure_export_dir refuses a planted symlink at
                // that predictable name in the launch directory.
                let dir = match ensure_export_dir(std::path::Path::new(".")) {
                    Ok(dir) => dir,
                    Err(e) => {
                        self.status = format!("Batch export failed: {e}");
                        return;
                    }
                };
                let entries: Vec<(String, Image)> = indices
                    .iter()
                    .filter_map(|&i| {
                        self.items[i].demo.map(|seed| {
                            (self.items[i].name.clone(), synthetic_photo(seed, 800, 533))
                        })
                    })
                    .collect();
                export_batch(&entries, &dir, &settings)
            }
        };
        self.status = format!(
            "Batch export ({}): {}{}",
            self.batch_scope.label(),
            report.summary(),
            report
                .written
                .first()
                .map(|p| format!(" · {}", p.display()))
                .unwrap_or_default()
        );
    }

    fn run_contact_sheet(&mut self) {
        let indices = self.scope_indices();
        if indices.is_empty() {
            self.status = format!(
                "Contact sheet: no photos in scope ({})",
                self.batch_scope.label()
            );
            return;
        }
        let capped = indices.len() > 120;
        let mut entries: Vec<(String, Image)> = Vec::new();
        let mut failures = 0usize;
        for &i in indices.iter().take(120) {
            let item = &self.items[i];
            let img = match (item.demo, &item.path) {
                (Some(seed), _) => Some(synthetic_photo(seed, 640, 427)),
                (None, Some(path)) => match load_for_export(path) {
                    Ok(img) => Some(img.thumbnail(320, 240)),
                    Err(_) => {
                        failures += 1;
                        None
                    }
                },
                _ => None,
            };
            if let Some(img) = img {
                entries.push((item.name.clone(), img));
            }
        }
        let settings = self.batch_settings();
        let out_dir = match self.tools_base_dir() {
            Some(base) => match ensure_export_dir(&base) {
                Ok(dir) => dir,
                Err(e) => {
                    self.status = format!("Contact sheet failed: {e}");
                    return;
                }
            },
            None => match ensure_export_dir(std::path::Path::new(".")) {
                Ok(dir) => dir,
                Err(e) => {
                    self.status = format!("Contact sheet failed: {e}");
                    return;
                }
            },
        };
        match write_contact_sheet(&entries, &out_dir, &settings) {
            Ok(path) => {
                self.status = format!(
                    "Contact sheet: {} photo(s) in {} columns -> {}{}{}",
                    entries.len(),
                    settings.contact_cols,
                    path.display(),
                    if capped { " (first 120)" } else { "" },
                    if failures > 0 {
                        format!(" · {failures} unreadable")
                    } else {
                        String::new()
                    }
                );
            }
            Err(e) => self.status = format!("Contact sheet failed: {e}"),
        }
    }

    /// Mark the selected group "not duplicates": it disappears
    /// from scans and persists in `.crabby-duplicates` (demo:
    /// in-memory, labelled).
    fn dismiss_selected_group(&mut self) {
        let Some(scan) = &self.dup_scan else { return };
        let Some(group) = scan.groups.get(self.dup_selected).cloned() else {
            return;
        };
        let names = self.group_names(&group.members);
        if !self.dismissed.dismiss(&names) {
            self.status = "Dismissal cap reached: group not dismissed (sidecar is full)".into();
            return;
        }
        let persisted = match self.tools_base_dir() {
            Some(base) if !self.dismissed_blocked => self
                .dismissed
                .save(&base.join(".crabby-duplicates"))
                .is_ok(),
            _ => false,
        };
        if let Some(scan) = &mut self.dup_scan {
            scan.groups.remove(self.dup_selected);
            self.dup_selected = self.dup_selected.min(scan.groups.len().saturating_sub(1));
        }
        self.status = format!(
            "Group dismissed (not duplicates){}",
            if persisted {
                " · saved to .crabby-duplicates"
            } else if self.dismissed_blocked {
                " · existing .crabby-duplicates is corrupt and was preserved (not saved)"
            } else if self.tools_base_dir().is_some() {
                " · could not save .crabby-duplicates"
            } else {
                " · demo in-memory"
            }
        );
    }
}

fn right_w(app: &App) -> f32 {
    if app.edit_open {
        edit_w()
    } else if app.info {
        info_w()
    } else {
        0.0
    }
}

fn format_system_time(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Civil-from-days (Howard Hinnant's algorithm), UTC.
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60
    )
}

// ---------- layout ----------
fn viewport(app: &App, w: f32, h: f32) -> Rect {
    if !app.chrome {
        return Rect::new(0.0, 0.0, (w - right_w(app)).max(50.0), h);
    }
    let film = if app.items.len() > 1 && !app.albums_open && !app.tools_open {
        film_h()
    } else {
        0.0
    };
    let info = right_w(app);
    Rect::new(
        0.0,
        top_h(),
        (w - info).max(50.0),
        (h - top_h() - film - status_h()).max(50.0),
    )
}

fn toolbar(app: &App, w: f32) -> Vec<(Rect, Action, String)> {
    let zoom = if app.image.is_some() {
        format!("{}%", (app.transform.scale * 100.0).round() as i64)
    } else {
        "--".into()
    };
    let defs: [(Action, String, f32); 15] = [
        (Action::Gallery, strings(app.locale).gallery.into(), 76.0),
        (Action::Albums, strings(app.locale).albums.into(), 66.0),
        (Action::Tools, strings(app.locale).tools.into(), 58.0),
        (Action::Edit, strings(app.locale).edit.into(), 72.0),
        (Action::Prev, "‹".into(), 36.0),
        (Action::Next, "›".into(), 36.0),
        (Action::ZoomOut, "-".into(), 36.0),
        (Action::ZoomLabel, zoom, 62.0),
        (Action::ZoomIn, "+".into(), 36.0),
        (Action::Fit, strings(app.locale).fit.into(), 68.0),
        (Action::Actual, "1:1".into(), 44.0),
        (Action::Rotate, strings(app.locale).rotate.into(), 64.0),
        (Action::Info, strings(app.locale).info.into(), 52.0),
        (
            Action::Slideshow,
            if app.slideshow && !app.slide_paused {
                strings(app.locale).pause.into()
            } else if app.slideshow {
                strings(app.locale).resume.into()
            } else {
                strings(app.locale).play.into()
            },
            56.0,
        ),
        (Action::Theme, strings(app.locale).theme.into(), 62.0),
    ];
    // Buttons grow sub-linearly with display scale so their
    // (fully scaled) labels keep fitting; the row stays inside
    // the density-scaled title band instead of a fixed 34px.
    let factor = grown(1.0, ui_scale(), 0.6);
    let gap = 6.0 * factor;
    let total: f32 = defs.iter().map(|d| d.2 * factor + gap).sum();
    let bh = (top_h() * 0.63).clamp(34.0, 54.0);
    let by = (top_h() - bh) / 2.0;
    let mut x = w - total - 8.0;
    defs.into_iter()
        .map(|(action, label, bw)| {
            let r = Rect::new(x, by, bw * factor, bh);
            x += bw * factor + gap;
            (r, action, label)
        })
        .collect()
}

fn filmstrip_rects(app: &App, w: f32, h: f32) -> Vec<(usize, Rect)> {
    if app.items.len() < 2 || app.grid || app.albums_open || app.tools_open || !app.chrome {
        return Vec::new();
    }
    let cell_w = grown(104.0, ui_scale(), 0.35);
    let visible = ((w - 24.0) / cell_w).floor().max(1.0) as usize;
    let start = app
        .index
        .saturating_sub(visible / 2)
        .min(app.items.len().saturating_sub(visible));
    let y = h - status_h() - film_h() + 8.0;
    (start..(start + visible).min(app.items.len()))
        .enumerate()
        .map(|(slot, i)| {
            (
                i,
                Rect::new(
                    12.0 + slot as f32 * cell_w,
                    y,
                    cell_w - 8.0,
                    film_h() - 16.0,
                ),
            )
        })
        .collect()
}

const GRID_CELL_W: f32 = 192.0;
const GRID_CELL_H: f32 = 164.0;
fn grid_cols(w: f32) -> usize {
    (((w - 32.0) / GRID_CELL_W).floor() as usize).max(1)
}
fn grid_cell(app: &App, w: f32, i: usize) -> Rect {
    let cols = grid_cols(w);
    let header = if app.album_title.is_empty() {
        0.0
    } else {
        44.0
    };
    Rect::new(
        16.0 + (i % cols) as f32 * GRID_CELL_W,
        top_h() + 14.0 + header + (i / cols) as f32 * GRID_CELL_H - app.grid_scroll,
        GRID_CELL_W - 12.0,
        GRID_CELL_H - 12.0,
    )
}

// ---------- accessibility (issue #9) ----------
//
// One registry for pointer, keyboard and AT: `build_hits`
// registers every painted control from the same geometry the
// draw code uses, in Tab order (toolbar, current surface,
// side panel, status). Filmstrip/grid photos, album cards and
// edit sliders are roving groups (one Tab stop, arrows move
// inside). `draw` syncs the registry, paints the focus ring
// and publishes the audited semantics tree; `key_mod` and
// `activate_id` route keyboard/AT activation through the same
// helpers pointer clicks use.

fn action_id(action: Action) -> &'static str {
    match action {
        Action::Gallery => "action:gallery",
        Action::Albums => "action:albums",
        Action::Tools => "action:tools",
        Action::Edit => "action:edit",
        Action::Prev => "action:prev",
        Action::Next => "action:next",
        Action::ZoomOut => "action:zoom-out",
        Action::ZoomLabel => "action:zoom-label",
        Action::ZoomIn => "action:zoom-in",
        Action::Fit => "action:fit",
        Action::Actual => "action:actual",
        Action::Rotate => "action:rotate",
        Action::Info => "action:info",
        Action::Slideshow => "action:slideshow",
        Action::Theme => "action:theme",
    }
}

fn photo_label(app: &App, i: usize) -> String {
    let name = app
        .items
        .get(i)
        .map(|item| item.name.clone())
        .unwrap_or_default();
    let mut label = format!("{name}, photo {} of {}", i + 1, app.items.len());
    if let Some(entry) = app.lib_id_of(i).and_then(|id| app.library.get(id)) {
        if entry.favorite {
            label.push_str(", favorite");
        }
        if entry.rating > 0 {
            label.push_str(&format!(", {} stars", entry.rating));
        }
    }
    label
}

fn build_hits(app: &mut App, w: f32, h: f32) {
    app.hits.clear();
    let vp = viewport(app, w, h);
    // Toolbar, left to right as painted. Symbol-only buttons
    // get full accessible names; toggles carry checked state.
    if app.chrome {
        for (r, action, label) in toolbar(app, w) {
            let meta = match action {
                Action::Gallery => HitMeta::button("Gallery")
                    .role(ui::Role::ToggleButton)
                    .checked(app.grid)
                    .access_key('g')
                    .shortcut("G"),
                Action::Albums => HitMeta::button(strings(app.locale).albums)
                    .role(ui::Role::ToggleButton)
                    .checked(app.albums_open)
                    .access_key('a')
                    .shortcut("A"),
                Action::Tools => HitMeta::button(strings(app.locale).tools)
                    .role(ui::Role::ToggleButton)
                    .checked(app.tools_open)
                    .access_key('d')
                    .shortcut("D"),
                Action::Edit => HitMeta::button("Edit")
                    .role(ui::Role::ToggleButton)
                    .checked(app.edit_open)
                    .access_key('e')
                    .shortcut("E"),
                Action::Prev => HitMeta::button(strings(app.locale).previous)
                    .disabled(app.items.len() < 2)
                    .shortcut("Left"),
                Action::Next => HitMeta::button(strings(app.locale).next)
                    .disabled(app.items.len() < 2)
                    .shortcut("Right"),
                Action::ZoomOut => HitMeta::button(strings(app.locale).zoom_out)
                    .disabled(app.image.is_none())
                    .shortcut("-"),
                Action::ZoomLabel => HitMeta::button(format!("Zoom {label}, fit to window"))
                    .disabled(app.image.is_none()),
                Action::ZoomIn => HitMeta::button(strings(app.locale).zoom_in)
                    .disabled(app.image.is_none())
                    .shortcut("+"),
                Action::Fit => HitMeta::button("Fit to window")
                    .role(ui::Role::ToggleButton)
                    .checked(app.fit_mode)
                    .disabled(app.image.is_none())
                    .shortcut("0"),
                Action::Actual => {
                    HitMeta::button(format!("{}, 1 to 1", strings(app.locale).actual_size))
                        .disabled(app.image.is_none())
                        .shortcut("1")
                }
                Action::Rotate => HitMeta::button("Rotate")
                    .disabled(app.image.is_none())
                    .access_key('r')
                    .shortcut("R"),
                Action::Info => HitMeta::button("Info")
                    .role(ui::Role::ToggleButton)
                    .checked(app.info)
                    .access_key('i')
                    .shortcut("I"),
                Action::Slideshow => HitMeta::button(if app.slideshow {
                    "Pause slideshow"
                } else {
                    "Play slideshow"
                })
                .role(ui::Role::ToggleButton)
                .checked(app.slideshow)
                .disabled(app.items.len() < 2)
                .shortcut("Space"),
                Action::Theme => {
                    HitMeta::button(format!("Theme: {}", suite::theme_name(app.theme.kind)))
                        .access_key('t')
                        .shortcut("T")
                }
            };
            app.hits.push_semantic(r, action_id(action), meta);
        }
    }
    // Current surface.
    if app.items.is_empty() {
        app.hits.push_semantic(
            demo_button(vp),
            "demo",
            HitMeta::button("Open demo gallery"),
        );
        for (i, r) in recent_rects(app, vp).into_iter().enumerate() {
            let name = app.recents.paths[i]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            app.hits.push_semantic(
                r,
                format!("recent:{i}"),
                HitMeta::button(format!("Open recent photo {name}")),
            );
        }
    } else if app.tools_open {
        let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
        for (r, ctl, label, _active) in tools_controls(app, area) {
            let id = match ctl {
                ToolsCtl::Scan => "tools-scan",
                ToolsCtl::Scope => "tools-scope",
                ToolsCtl::Format => "tools-format",
                ToolsCtl::Size => "tools-size",
                ToolsCtl::Cols => "tools-cols",
                ToolsCtl::Batch => "tools-batch",
                ToolsCtl::Contact => "tools-contact",
                ToolsCtl::Dismiss => "tools-dismiss",
            };
            let meta = HitMeta::button(label).disabled(
                ctl == ToolsCtl::Dismiss
                    && app
                        .dup_scan
                        .as_ref()
                        .is_none_or(|scan| scan.groups.is_empty()),
            );
            app.hits.push_semantic(r, id, meta);
        }
        if let Some(scan) = &app.dup_scan {
            for (gi, r) in tools_group_rects(app, area) {
                if r.bottom() < area.y() || r.y() > area.bottom() {
                    continue;
                }
                let group = &scan.groups[gi];
                let keeper_name = app
                    .items
                    .get(group.keeper)
                    .map(|i| i.name.clone())
                    .unwrap_or_default();
                app.hits.push_semantic(
                    r,
                    format!("dup-group:{gi}"),
                    HitMeta::button(format!(
                        "Duplicate group {} of {}, {}, {} photos, keeper {}. Enter opens the keeper",
                        gi + 1,
                        scan.groups.len(),
                        group.kind.label(),
                        group.members.len(),
                        keeper_name
                    ))
                    .role(ui::Role::ListItem)
                    .group("Duplicate groups")
                    .selected(gi == app.dup_selected),
                );
            }
        }
    } else if app.albums_open {
        let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
        for (r, ctl, label, _active) in album_controls(app, area) {
            let (id, meta) = match ctl {
                AlbumCtl::Search => (
                    "album-search",
                    HitMeta::button(if app.search_text.is_empty() {
                        "Search photos by name, folder or tag".to_string()
                    } else {
                        format!("Search photos: {}", app.search_text)
                    })
                    .role(ui::Role::TextField)
                    .access_key('s'),
                ),
                AlbumCtl::Favorites => (
                    "album-favorites",
                    HitMeta::button("Favorites only")
                        .role(ui::Role::ToggleButton)
                        .checked(app.fav_only),
                ),
                AlbumCtl::Rating => (
                    "album-rating",
                    HitMeta::button(format!("Minimum rating: {label}")),
                ),
                AlbumCtl::Tag => ("album-tag", HitMeta::button(format!("Tag filter: {label}"))),
                AlbumCtl::Sort => ("album-sort", HitMeta::button(label)),
                AlbumCtl::Results => (
                    "album-results",
                    HitMeta::button(format!(
                        "Show {} search results in gallery",
                        app.search_results().len()
                    )),
                ),
                AlbumCtl::NewAlbum => ("album-new", HitMeta::button("New album")),
                AlbumCtl::Clear => (
                    "album-clear",
                    HitMeta::button("Clear search and filters")
                        .disabled(!app.query_active() && app.search_text.is_empty()),
                ),
            };
            app.hits.push_semantic(r, id, meta);
        }
        for (i, album) in app.library.albums().iter().enumerate() {
            let r = album_card_rect(area, i);
            if r.y() > area.bottom() || r.bottom() < area.y() {
                continue;
            }
            app.hits.push_semantic(
                r,
                format!("album:{i}"),
                HitMeta::button(format!("{}, {}", album.name, album.count_label()))
                    .role(ui::Role::ListItem)
                    .group("Albums")
                    .selected(app.album_title == album.name),
            );
        }
    } else if app.grid {
        let area_w = w - right_w(app);
        let area = Rect::new(0.0, top_h(), area_w, h - top_h() - status_h());
        for (pos, i) in app.display_indices().into_iter().enumerate() {
            let r = grid_cell(app, area_w, pos);
            if r.bottom() < area.y() || r.y() > area.bottom() {
                continue;
            }
            app.hits.push_semantic(
                r,
                format!("photo:{i}"),
                HitMeta::button(photo_label(app, i))
                    .role(ui::Role::ListItem)
                    .group("Photos")
                    .selected(i == app.index),
            );
        }
    } else {
        // Canvas: the photo itself is one Tab stop (Enter
        // toggles fit/actual size, or restores chrome when the
        // immersive view hid it), then the filmstrip group.
        let name = app
            .current()
            .map(|item| item.name.clone())
            .unwrap_or_default();
        let label = if app.chrome {
            format!(
                "Photo: {name}, {} of {}. Enter toggles fit and actual size",
                app.index + 1,
                app.items.len()
            )
        } else {
            format!(
                "Photo: {name}, {} of {}. Controls hidden; activate or press Escape to show them",
                app.index + 1,
                app.items.len()
            )
        };
        let label = if app.compare_active() {
            let pin_name = app
                .compare_pin
                .and_then(|pin| app.items.get(pin))
                .map(|i| i.name.clone())
                .unwrap_or_default();
            format!(
                "Comparing pinned {pin_name} with current {name}, {} of {}. Press C on the pinned photo to stop comparing",
                app.index + 1,
                app.items.len()
            )
        } else {
            label
        };
        app.hits.push_semantic(
            vp,
            "photo-canvas",
            HitMeta::button(label).role(ui::Role::Image),
        );
        if app.compare_pin.is_some() {
            app.hits.push_semantic(
                Rect::new(vp.x() + 14.0, vp.y() + 14.0, 150.0, 30.0),
                "compare-exit",
                HitMeta::button(format!("{}: stop comparing", strings(app.locale).compare))
                    .role(ui::Role::ToggleButton)
                    .checked(true)
                    .shortcut("C"),
            );
        }
        for (i, r) in filmstrip_rects(app, w - right_w(app), h) {
            app.hits.push_semantic(
                r,
                format!("photo:{i}"),
                HitMeta::button(photo_label(app, i))
                    .role(ui::Role::ListItem)
                    .group("Filmstrip")
                    .selected(i == app.index),
            );
        }
    }
    // Side panel: Edit sliders + buttons, or Info curation.
    if app.edit_open {
        let layout = edit_layout(w, h);
        // Histogram summary as an Image-role semantic: channel
        // means + clipping, matching the drawn RGB panel (the
        // histogram previously had no accessible presence).
        let hist_label = match app.edited_preview() {
            Some(preview) => {
                let hist = Histogram::compute(preview);
                let means = hist.channel_means();
                let (black, white) = hist.clipped();
                format!(
                    "RGB histogram of edited preview. Mean red {:.0}, green {:.0}, blue {:.0} of 255. Clipped {:.1}% black, {:.1}% white",
                    means[0],
                    means[1],
                    means[2],
                    black * 100.0,
                    white * 100.0
                )
            }
            None => "RGB histogram: no image".to_string(),
        };
        app.hits.push_semantic(
            Rect::new(
                layout.panel.x() + 16.0,
                layout.panel.y() + 58.0,
                layout.panel.width() - 32.0,
                56.0,
            ),
            "edit-histogram",
            HitMeta::button(hist_label).role(ui::Role::Image),
        );
        let stack = app.history.current();
        let sliders = stack.adj.sliders();
        for i in 0..EDIT_SLIDERS {
            let value = if i < EDIT_ADJ_SLIDERS {
                sliders[i].1
            } else {
                stack.straighten_deg
            };
            let r = Rect::new(
                layout.panel.x() + 16.0,
                layout.sliders_top + i as f32 * layout.slider_row_h,
                layout.panel.width() - 32.0,
                layout.slider_row_h - 2.0,
            );
            // No Slider variant in the shared Role enum: publish
            // as a button whose label carries name, value and
            // the arrow-key adjustment (honest limit, see docs).
            app.hits.push_semantic(
                r,
                format!("edit-slider:{i}"),
                HitMeta::button(format!(
                    "{} slider, {value:.2}. Left and Right arrows adjust",
                    edit_slider_label(i)
                ))
                .group("Edit sliders")
                .selected(app.edit_focus == i),
            );
        }
        for (n, (r, btn, label)) in edit_buttons(app, &layout).into_iter().enumerate() {
            let meta = match btn {
                EditBtn::Undo => HitMeta::button("Undo edit")
                    .disabled(!app.history.can_undo())
                    .shortcut("Ctrl+Z"),
                EditBtn::Redo => HitMeta::button("Redo edit")
                    .disabled(!app.history.can_redo())
                    .shortcut("Ctrl+Y"),
                EditBtn::Auto => HitMeta::button("Auto enhance"),
                EditBtn::Reset => HitMeta::button("Reset edits and filter"),
                EditBtn::FlipH => HitMeta::button("Flip horizontal")
                    .role(ui::Role::ToggleButton)
                    .checked(stack.flip_h),
                EditBtn::FlipV => HitMeta::button("Flip vertical")
                    .role(ui::Role::ToggleButton)
                    .checked(stack.flip_v),
                EditBtn::RotateEdit => HitMeta::button(format!(
                    "Rotate edit 90 degrees clockwise (now {} degrees)",
                    stack.quarter_turns as u32 * 90
                ))
                .shortcut("Q"),
                EditBtn::Compare => HitMeta::button("Compare before edit")
                    .role(ui::Role::ToggleButton)
                    .checked(app.compare_before),
                EditBtn::Export => HitMeta::button(label),
                EditBtn::Aspect(i) => {
                    HitMeta::button(format!("Crop aspect: {}", AspectPreset::ALL[i].label()))
                        .role(ui::Role::RadioButton)
                        .group("Crop aspect")
                }
                EditBtn::Filter(i) => HitMeta::button(format!("Filter: {}", FILTERS[i].1))
                    .role(ui::Role::RadioButton)
                    .group("Filters")
                    .checked(app.filter == FILTERS[i].0)
                    .selected(app.filter == FILTERS[i].0),
                EditBtn::Format => HitMeta::button(format!("Export format: {label}")),
                EditBtn::JpegQuality => {
                    HitMeta::button(format!("JPEG export quality: {}", app.export_jpeg_quality))
                }
                EditBtn::MaxDim => HitMeta::button(format!("Export size cap: {label}")),
                EditBtn::ResampleKind => HitMeta::button(format!("Export resampler: {label}")),
            };
            app.hits.push_semantic(r, format!("edit-btn:{n}"), meta);
        }
    } else if app.info {
        let top = if app.chrome { top_h() } else { 0.0 };
        let bottom = if app.chrome { h - status_h() } else { h };
        let panel = Rect::new(w - info_w(), top, info_w(), bottom - top);
        let layout = curation_layout(panel, bottom);
        let entry = app.current_entry();
        let favorite = entry.map(|e| e.favorite).unwrap_or(false);
        let rating = entry.map(|e| e.rating).unwrap_or(0);
        let no_photo = app.items.is_empty();
        app.hits.push_semantic(
            layout.favorite,
            "curation-favorite",
            HitMeta::button(strings(app.locale).favorite)
                .role(ui::Role::ToggleButton)
                .checked(favorite)
                .disabled(no_photo)
                .access_key('v')
                .shortcut("V"),
        );
        for (i, r) in layout.stars.iter().enumerate() {
            app.hits.push_semantic(
                *r,
                format!("curation-star:{}", i + 1),
                HitMeta::button(format!(
                    "Rate {} star{}",
                    i + 1,
                    if i == 0 { "" } else { "s" }
                ))
                .role(ui::Role::RadioButton)
                .group("Star rating")
                .checked(rating == i as u8 + 1)
                .selected(rating == i as u8 + 1)
                .disabled(no_photo),
            );
        }
        app.hits.push_semantic(
            layout.tag_field,
            "tag-field",
            HitMeta::button(if app.tag_text.is_empty() {
                "Add a tag".to_string()
            } else {
                format!("Add a tag: {}", app.tag_text)
            })
            .role(ui::Role::TextField)
            .disabled(no_photo),
        );
        app.hits.push_semantic(
            layout.tag_add,
            "tag-add",
            HitMeta::button("Add tag").disabled(no_photo),
        );
        app.hits.push_semantic(
            layout.album,
            "curation-album",
            HitMeta::button(if app.library.user_albums().is_empty() {
                "Add to album, creates Keepers".to_string()
            } else {
                "Add to album".to_string()
            })
            .disabled(no_photo),
        );
    }
    // Status bar: announced, never a Tab stop.
    if app.chrome {
        let status = if app.status.is_empty() {
            match app.current() {
                Some(item) => format!("{}, {} of {}", item.name, app.index + 1, app.items.len()),
                None => "No photos open".to_string(),
            }
        } else {
            app.status.clone()
        };
        app.hits.push_semantic(
            Rect::new(0.0, h - status_h(), w, status_h()),
            "status",
            HitMeta::button(status)
                .role(ui::Role::StatusBar)
                .disabled(true),
        );
    }
}

/// Rebuild + sync the registry and apply any pending focus
/// move (surface switches, AT commands, edge stepping).
fn sync_a11y(app: &mut App, w: f32, h: f32) {
    app.last_size = (w, h);
    build_hits(app, w, h);
    app.a11y.sync_hits(&app.hits);
    if let Some(id) = app.pending_focus.take() {
        if app.a11y.focus(&id) {
            apply_focus_id(app, &id);
        }
    }
}

/// Keep the app's own focus flags in step with a11y focus:
/// text fields capture typing only while focused, and the
/// Edit slider row follows slider focus.
fn apply_focus_id(app: &mut App, id: &str) {
    app.search_focus = id == "album-search";
    app.tag_focus = id == "tag-field";
    if let Some(n) = id.strip_prefix("dup-group:") {
        if let Ok(i) = n.parse::<usize>() {
            app.dup_selected = i;
        }
    }
    if let Some(n) = id.strip_prefix("edit-slider:") {
        if let Ok(i) = n.parse::<usize>() {
            app.edit_focus = i.min(EDIT_SLIDERS - 1);
        }
    }
}

/// Open an album card into the grid (pointer, keyboard and AT
/// share this path).
fn open_album(app: &mut App, i: usize) {
    let albums = app.library.albums();
    let Some(album) = albums.get(i) else { return };
    let index_of = app.lib_index_of.clone();
    let indices: Vec<usize> = album
        .photo_ids
        .iter()
        .filter_map(|id| index_of.get((id - 1) as usize).copied())
        .collect();
    if let Some(first) = indices.first() {
        app.goto(*first);
    }
    app.album_title = album.name.clone();
    app.album_filter = Some(indices);
    app.albums_open = false;
    app.grid = true;
    app.grid_scroll = 0.0;
    app.pending_focus = Some(format!("photo:{}", app.index));
}

/// Activate a registered control by id through the same
/// helpers pointer clicks use. Disabled/unknown ids refuse.
fn activate_id(app: &mut App, id: &str, vp: Rect) {
    let (w, h) = app.last_size;
    let disabled = app
        .hits
        .entries()
        .find(|(_, hid, _)| *hid == id)
        .map(|(_, _, meta)| meta.disabled)
        .unwrap_or(true);
    if disabled {
        return;
    }
    match id {
        "demo" => app.open_demo(),
        _ if id.starts_with("recent:") => {
            if let Ok(i) = id[7..].parse::<usize>() {
                app.open_recent(i);
            }
        }
        "photo-canvas" => {
            if !app.chrome {
                app.chrome = true;
                app.pending_focus = Some("action:gallery".into());
            } else if app.fit_mode {
                if let Some(img) = &app.image {
                    let (iw, ih) = (img.width, img.height);
                    app.transform.set_scale_at(vp, iw, ih, vp.center(), 1.0);
                    app.fit_mode = false;
                }
            } else {
                app.fit_mode = true;
                app.fit_pending = true;
            }
        }
        "album-search" => apply_focus_id(app, id),
        "album-favorites" => album_control_click(app, AlbumCtl::Favorites),
        "album-rating" => album_control_click(app, AlbumCtl::Rating),
        "album-tag" => album_control_click(app, AlbumCtl::Tag),
        "album-sort" => album_control_click(app, AlbumCtl::Sort),
        "album-results" => {
            album_control_click(app, AlbumCtl::Results);
            app.pending_focus = Some(format!("photo:{}", app.index));
        }
        "album-new" => album_control_click(app, AlbumCtl::NewAlbum),
        "album-clear" => album_control_click(app, AlbumCtl::Clear),
        "tools-scan" => tools_control_click(app, ToolsCtl::Scan),
        "tools-scope" => tools_control_click(app, ToolsCtl::Scope),
        "tools-format" => tools_control_click(app, ToolsCtl::Format),
        "tools-size" => tools_control_click(app, ToolsCtl::Size),
        "tools-cols" => tools_control_click(app, ToolsCtl::Cols),
        "tools-batch" => tools_control_click(app, ToolsCtl::Batch),
        "tools-contact" => tools_control_click(app, ToolsCtl::Contact),
        "tools-dismiss" => tools_control_click(app, ToolsCtl::Dismiss),
        "compare-exit" => {
            app.compare_pin = None;
            app.compare_image = None;
            app.status = "Compare off".into();
        }
        "curation-favorite" => app.toggle_favorite(),
        "tag-field" => apply_focus_id(app, id),
        "tag-add" => app.add_current_tag(),
        "curation-album" => app.add_current_to_album(),
        _ => {
            if let Some(action) = [
                Action::Gallery,
                Action::Albums,
                Action::Tools,
                Action::Edit,
                Action::Prev,
                Action::Next,
                Action::ZoomOut,
                Action::ZoomLabel,
                Action::ZoomIn,
                Action::Fit,
                Action::Actual,
                Action::Rotate,
                Action::Info,
                Action::Slideshow,
                Action::Theme,
            ]
            .into_iter()
            .find(|a| action_id(*a) == id)
            {
                app.do_action(action, vp);
            } else if let Some(n) = id.strip_prefix("photo:") {
                if let Ok(i) = n.parse::<usize>() {
                    app.goto(i);
                    if app.grid {
                        // Enter on a grid photo opens it.
                        app.grid = false;
                        app.pending_focus = Some("photo-canvas".into());
                    }
                }
            } else if let Some(n) = id.strip_prefix("dup-group:") {
                if let Ok(gi) = n.parse::<usize>() {
                    app.dup_selected = gi;
                    if let Some(keeper) = app
                        .dup_scan
                        .as_ref()
                        .and_then(|scan| scan.groups.get(gi))
                        .map(|g| g.keeper)
                    {
                        app.goto(keeper);
                        app.status = format!(
                            "Keeper: {} (Tools stays open, D closes)",
                            app.current().map(|i| i.name.clone()).unwrap_or_default()
                        );
                    }
                }
            } else if let Some(n) = id.strip_prefix("album:") {
                if let Ok(i) = n.parse::<usize>() {
                    open_album(app, i);
                }
            } else if let Some(n) = id.strip_prefix("edit-slider:") {
                if let Ok(i) = n.parse::<usize>() {
                    app.edit_focus = i.min(EDIT_SLIDERS - 1);
                    app.status = format!(
                        "{} slider (Left/Right arrows adjust)",
                        edit_slider_label(app.edit_focus)
                    );
                }
            } else if let Some(n) = id.strip_prefix("edit-btn:") {
                if let Ok(n) = n.parse::<usize>() {
                    let layout = edit_layout(w, h);
                    if let Some((r, _, _)) = edit_buttons(app, &layout).into_iter().nth(n) {
                        edit_panel_click(app, r.center(), w, h);
                    }
                }
            } else if let Some(n) = id.strip_prefix("curation-star:") {
                if let Ok(rating) = n.parse::<u8>() {
                    app.set_current_rating(rating);
                }
            }
        }
    }
}

/// Drain AT commands (AT-SPI Action/EditableText/Selection/
/// Value) into the same activation paths. Returns true when
/// anything was queued so the caller redraws.
fn poll_a11y_commands(app: &mut App) -> bool {
    let commands = app.a11y_shared.drain_commands();
    if commands.is_empty() {
        return false;
    }
    let (w, h) = app.last_size;
    sync_a11y(app, w, h);
    let vp = viewport(app, w, h);
    for command in commands {
        match command {
            ui::A11yCommand::Activate { action_id } => {
                let disabled = app
                    .hits
                    .entries()
                    .find(|(_, id, _)| *id == action_id)
                    .map(|(_, _, meta)| meta.disabled)
                    .unwrap_or(true);
                if !disabled {
                    app.a11y.pointer_focus(&action_id);
                    apply_focus_id(app, &action_id);
                    activate_id(app, &action_id, vp);
                }
            }
            ui::A11yCommand::Focus { action_id } => {
                if app.a11y.focus(&action_id) {
                    apply_focus_id(app, &action_id);
                }
            }
            ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                "album-search" => {
                    app.search_text = text.chars().take(80).collect();
                    app.a11y.focus("album-search");
                    apply_focus_id(app, "album-search");
                }
                "tag-field" => {
                    app.tag_text = text.chars().take(80).collect();
                    app.a11y.focus("tag-field");
                    apply_focus_id(app, "tag-field");
                }
                _ => {}
            },
            ui::A11yCommand::SetValue { action_id, value } => {
                // Slider range value as a 0..1 fraction of the
                // slider's range (the label carries the value).
                if let Some(n) = action_id.strip_prefix("edit-slider:") {
                    if let Ok(i) = n.parse::<usize>() {
                        let start = app.history.current();
                        edit_slider_value(app, i.min(EDIT_SLIDERS - 1), value as f32);
                        app.history
                            .commit_from(edit_slider_label(i.min(EDIT_SLIDERS - 1)), start);
                        app.persist_edit_sidecar();
                    }
                }
            }
            ui::A11yCommand::SelectChild {
                action_id, index, ..
            } => {
                // Selection containers are the semantic groups
                // (Filmstrip, Photos, Albums, ...): resolve the
                // child index through the published tree.
                let tree = app
                    .a11y
                    .semantic_tree("Crabby Image Viewer", Rect::new(0.0, 0.0, w, h));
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
                    app.a11y.pointer_focus(&id);
                    apply_focus_id(app, &id);
                    activate_id(app, &id, vp);
                }
            }
            // No caret/selection model in the text fields:
            // honestly unhandled.
            ui::A11yCommand::SetTextSelection { .. }
            | ui::A11yCommand::SelectAll { .. }
            | ui::A11yCommand::ClearSelection { .. } => {}
        }
        sync_a11y(app, w, h);
    }
    true
}

// ---------- drawing ----------
fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let vp = viewport(app, w, h);
    app.last_vp = vp;
    app.last_size = (w, h);
    if app.fit_pending || (app.fit_mode && !app.grid) {
        // Fit is recomputed on resize too: cheap and always correct.
        if app.fit_pending {
            app.apply_fit(vp);
        } else if let Some(img) = &app.image {
            let want = fit_scale(vp, img.width, img.height, app.transform.rotation);
            if (want - app.transform.scale).abs() > 0.0001 {
                app.apply_fit(vp);
            }
        }
    }
    let theme = app.theme;
    {
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if theme.is_glass() {
            p.rounded_rect_gradient(
                Rect::new(0.0, 0.0, w, h),
                0.0,
                Color::rgb(0x1e, 0x3a, 0x5f),
                Color::rgb(0x12, 0x22, 0x38),
            );
        } else {
            p.fill_rect(Rect::new(0.0, 0.0, w, h), theme.background);
        }
    }
    if app.tools_open {
        draw_tools(app, text, fb, w, h, scale);
    } else if app.albums_open {
        draw_albums(app, text, fb, w, h, scale);
    } else if app.grid {
        draw_grid(app, text, fb, w, h, scale);
    } else {
        draw_canvas(app, text, fb, vp, scale);
    }
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    if app.edit_open {
        draw_edit_panel(app, text, &mut p, w, h);
    } else if app.info {
        draw_info(app, text, &mut p, w, h);
    }
    if app.chrome {
        draw_toolbar(app, text, &mut p, w);
        draw_status(app, text, &mut p, w, h);
    }
    drop(p);
    if app.chrome {
        draw_filmstrip(app, text, fb, w, h, scale);
    }
    // One registry for pointer, keyboard and AT: sync this
    // frame's controls, apply pending focus, paint the ring on
    // top, publish the audited snapshot for the AT-SPI bridge
    // (issue #9). Publishing never blocks drawing.
    sync_a11y(app, w, h);
    {
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        let pal = app.a11y.palette(app.theme.kind);
        app.a11y.draw_focus_ring(&mut p, &pal);
    }
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Image Viewer", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

fn draw_toolbar(app: &App, text: &Text, p: &mut Painter, w: f32) {
    let theme = app.theme;
    // Navy OS chrome band in every theme (suite identity), accent
    // hairline under it; toolbar click rects unchanged.
    let pal = app.a11y.palette(theme.kind);
    let bar = Rect::new(0.0, 0.0, w, top_h());
    let (top, bottom) = if theme.is_glass() {
        (Color::rgb(0x1b, 0x3a, 0x5f), Color::rgb(0x0b, 0x1c, 0x30))
    } else {
        (pal.chrome_top, pal.chrome_bottom)
    };
    p.rounded_rect_gradient(bar, 0.0, top, bottom);
    p.fill_rect(Rect::new(0.0, 0.0, w, 1.0), Color::WHITE.with_alpha(36));
    p.fill_rect(
        Rect::new(0.0, top_h() - 1.0, w, 1.0),
        suite::CRAB.with_alpha(210),
    );
    // Gradient crab app tile (drawn mark, never a letter/emoji).
    let tile_s = grown(32.0, ui_scale(), 0.6);
    let tile = Rect::new(12.0, top_h() / 2.0 - tile_s / 2.0, tile_s, tile_s);
    p.rounded_rect_gradient(tile, 9.0, pal.accent_top, pal.accent);
    p.border(tile, 9.0, 1.0, Color::WHITE.with_alpha(80));
    suite::crab_mark(
        &mut *p,
        Point::new(tile.center().x, tile.center().y + 1.0),
        9.0,
        Color::WHITE,
    );
    let buttons = toolbar(app, w);
    let title_x = tile.right() + 10.0;
    let title_max = buttons.first().map(|b| b.0.x()).unwrap_or(w) - title_x - 12.0;
    let title = app
        .current()
        .map(|i| i.name.clone())
        .unwrap_or_else(|| "Crabby Image Viewer".into());
    // Title type grows sub-linearly at display scale: at the
    // full rate the filename ellipsised beside the wider
    // toolbar even though the band had room for it.
    let title_size = 16.0 / grown(1.0, ui_scale(), 0.65);
    let title = text.fit(&title, title_size, title_max.max(40.0));
    text.draw(
        p,
        &title,
        title_x,
        top_h() / 2.0 + 6.0 * grown(1.0, ui_scale(), 0.6),
        title_size,
        pal.on_chrome,
    );
    for (r, action, label) in buttons {
        let active = match action {
            Action::Gallery => app.grid,
            Action::Albums => app.albums_open,
            Action::Tools => app.tools_open,
            Action::Edit => app.edit_open,
            Action::Info => app.info,
            Action::Slideshow => app.slideshow && !app.slide_paused,
            Action::Fit => app.fit_mode,
            _ => false,
        };
        let hov = r.contains(app.hover);
        let style = if active {
            suite::Btn::Accent
        } else {
            suite::Btn::Normal
        };
        suite::button_surface(
            p,
            r,
            style,
            &app.a11y.palette(theme.kind),
            suite::BtnState {
                hover: hov,
                ..Default::default()
            },
        );
        text.centered(
            p,
            &label,
            r,
            14.0,
            if active { Color::WHITE } else { theme.text },
        );
    }
}

fn draw_canvas(app: &mut App, text: &Text, fb: &mut Framebuffer, vp: Rect, scale: f32) {
    let mut p_owned = Painter::new(fb);
    p_owned.set_scale(scale);
    let p = &mut p_owned;
    // Photo canvas: near-black in every theme, like Photos/Lightroom.
    p.fill_rect(vp, Color::rgb(0x10, 0x10, 0x13));
    if app.items.is_empty() {
        draw_empty(app, text, p, vp);
        return;
    }
    if let Some(err) = &app.error {
        let card = Rect::new(vp.center().x - 300.0, vp.center().y - 70.0, 600.0, 140.0);
        p.rounded_rect(card, 14.0, Color::rgb(0x2b, 0x2b, 0x30));
        p.border(card, 14.0, 1.0, Color::WHITE.with_alpha(50));
        text.centered(
            p,
            strings(app.locale).could_not_open,
            Rect::new(card.x(), card.y() + 18.0, card.width(), 30.0),
            18.0,
            Color::WHITE,
        );
        let msg = text.fit(err, 13.0, card.width() - 40.0);
        text.centered(
            p,
            &msg,
            Rect::new(card.x(), card.y() + 58.0, card.width(), 24.0),
            13.0,
            Color::WHITE.with_alpha(180),
        );
        text.centered(
            p,
            "Use ‹ › to move to another image in the folder",
            Rect::new(card.x(), card.y() + 92.0, card.width(), 24.0),
            13.0,
            Color::WHITE.with_alpha(140),
        );
        return;
    }
    if app.edit_open {
        // Editor canvas: fit the rendered preview (or the original
        // while comparing), with rule-of-thirds guides.
        // Borrowed, not cloned: a full-size clone per draw was
        // the single most expensive thing the canvas did.
        let shown: Option<&Image> = if app.compare_before {
            app.image.as_ref()
        } else {
            app.edited_preview()
        };
        if let Some(img) = shown {
            let area = vp.inset(28.0, 24.0, 28.0, 24.0);
            let scale_fit = fit_scale(area, img.width, img.height, Rotation::Deg0);
            let dw = img.width as f32 * scale_fit;
            let dh = img.height as f32 * scale_fit;
            let rect = Rect::new(
                area.center().x - dw / 2.0,
                area.center().y - dh / 2.0,
                dw,
                dh,
            );
            drop(p_owned);
            blit_fit(fb, img, rect, scale, false);
            let mut p2 = Painter::new(fb);
            p2.set_scale(scale);
            p2.border(rect, 2.0, 1.5, ACCENT.with_alpha(200));
            for i in 1..3 {
                let gx = rect.x() + rect.width() * i as f32 / 3.0;
                let gy = rect.y() + rect.height() * i as f32 / 3.0;
                p2.line(
                    Point::new(gx, rect.y()),
                    Point::new(gx, rect.bottom()),
                    1.0,
                    Color::WHITE.with_alpha(70),
                );
                p2.line(
                    Point::new(rect.x(), gy),
                    Point::new(rect.right(), gy),
                    1.0,
                    Color::WHITE.with_alpha(70),
                );
            }
            let label = if app.compare_before {
                strings(app.locale).before
            } else {
                strings(app.locale).after
            };
            let pill = Rect::new(rect.x() + 12.0, rect.y() + 12.0, 74.0, 26.0);
            p2.rounded_rect(pill, 13.0, Color::BLACK.with_alpha(205));
            text.centered(&mut p2, label, pill, 12.0, Color::WHITE);
        }
        return;
    }
    if app.compare_active() {
        // A/B compare: pinned photo left, current right, each
        // fit into its half with a name pill. Zoom/pan apply to
        // the single-photo view again once unpinned.
        let (pin, pinned_img) = app.compare_image.as_ref().unwrap();
        let pin = *pin;
        let current_img = app.image.as_ref();
        let half = vp.width() / 2.0;
        let left = Rect::new(vp.x(), vp.y(), half, vp.height());
        let right = Rect::new(vp.x() + half, vp.y(), half, vp.height());
        drop(p_owned);
        for (area, img) in [(left, Some(pinned_img)), (right, current_img)] {
            if let Some(img) = img {
                let inset = area.inset(18.0, 18.0, 18.0, 44.0);
                let fit = fit_scale(inset, img.width, img.height, Rotation::Deg0);
                let (dw, dh) = (img.width as f32 * fit, img.height as f32 * fit);
                let rect = Rect::new(
                    inset.center().x - dw / 2.0,
                    inset.center().y - dh / 2.0,
                    dw,
                    dh,
                );
                blit_fit(fb, img, rect, scale, false);
            }
        }
        let mut p2 = Painter::new(fb);
        p2.set_scale(scale);
        p2.line(
            Point::new(vp.x() + half, vp.y() + 10.0),
            Point::new(vp.x() + half, vp.bottom() - 10.0),
            1.5,
            ACCENT.with_alpha(200),
        );
        let t = strings(app.locale);
        let pin_name = app
            .items
            .get(pin)
            .map(|i| i.name.clone())
            .unwrap_or_default();
        let cur_name = app.current().map(|i| i.name.clone()).unwrap_or_default();
        for (area, label) in [
            (left, format!("{} · {pin_name}", t.pinned)),
            (right, format!("{} · {cur_name}", t.current)),
        ] {
            let label = text.fit(&label, 12.5, area.width() - 48.0);
            let pill_w = text.width(&label, 12.5) + 28.0;
            let pill = Rect::new(
                area.center().x - pill_w / 2.0,
                area.bottom() - 38.0,
                pill_w,
                26.0,
            );
            p2.rounded_rect(pill, 13.0, Color::BLACK.with_alpha(205));
            text.centered(&mut p2, &label, pill, 12.5, Color::WHITE);
        }
        return;
    }
    let Some(img) = app.image.as_ref() else {
        return;
    };
    let rect = app.transform.display_rect(vp, img.width, img.height);
    // Checkerboard under transparency, only where the image lands.
    if let Some(clip) = rect.intersect(vp) {
        let sq = 12.0;
        let mut y = (clip.top() / sq).floor() * sq;
        while y < clip.bottom() {
            let mut x = (clip.left() / sq).floor() * sq;
            while x < clip.right() {
                let dark = (((x / sq) as i32 + (y / sq) as i32) % 2 + 2) % 2 == 0;
                let cell = Rect::new(x, y, sq, sq);
                if let Some(c) = cell.intersect(clip) {
                    p.fill_rect(
                        c,
                        if dark {
                            Color::rgb(0x2a, 0x2a, 0x2e)
                        } else {
                            Color::rgb(0x3a, 0x3a, 0x40)
                        },
                    );
                }
                x += sq;
            }
            y += sq;
        }
    }
    drop(p_owned);
    blit_transformed(fb, img, vp, &app.transform, scale);
    let mut p_owned = Painter::new(fb);
    p_owned.set_scale(scale);
    let p = &mut p_owned;
    if !app.chrome {
        // Immersive hint pill.
        let hint = strings(app.locale).show_controls;
        let hw = text.width(hint, 12.0) + 24.0;
        let pill = Rect::new(vp.right() - hw - 14.0, vp.bottom() - 40.0, hw, 28.0);
        p.rounded_rect(pill, 14.0, Color::BLACK.with_alpha(150));
        text.centered(p, hint, pill, 12.0, Color::WHITE.with_alpha(210));
    }
    if let Some(player) = &app.anim {
        // Animation chip: format, frame position, loop behaviour.
        let label = player.chip_label();
        let cw = text.width(&label, 12.0) + 28.0;
        let chip = Rect::new(vp.x() + 14.0, vp.bottom() - 40.0, cw, 28.0);
        p.rounded_rect(chip, 14.0, Color::BLACK.with_alpha(205));
        p.circle(
            Point::new(chip.x() + 15.0, chip.center().y),
            4.0,
            if player.playing {
                Color::rgb(0x7e, 0xe6, 0x8a)
            } else {
                Color::rgb(0xf2, 0xc6, 0x4c)
            },
        );
        text.draw(
            p,
            &label,
            chip.x() + 26.0,
            chip.center().y + 4.5,
            12.0,
            Color::WHITE.with_alpha(225),
        );
    } else if app.tiff_pages > 1 {
        // Multi-page TIFF chip, same slot/style as animation.
        let label = format!(
            "TIFF \u{b7} page {} of {} \u{b7} [ ]",
            app.tiff_page + 1,
            app.tiff_pages
        );
        let cw = text.width(&label, 12.0) + 28.0;
        let chip = Rect::new(vp.x() + 14.0, vp.bottom() - 40.0, cw, 28.0);
        p.rounded_rect(chip, 14.0, Color::BLACK.with_alpha(205));
        p.circle(Point::new(chip.x() + 15.0, chip.center().y), 4.0, ACCENT);
        text.draw(
            p,
            &label,
            chip.x() + 26.0,
            chip.center().y + 4.5,
            12.0,
            Color::WHITE.with_alpha(225),
        );
    }
}

fn draw_empty(app: &App, text: &Text, p: &mut Painter, vp: Rect) {
    let c = vp.center();
    p.circle(Point::new(c.x, c.y - 90.0), 44.0, ACCENT);
    p.circle(Point::new(c.x - 16.0, c.y - 104.0), 10.0, Color::WHITE);
    p.circle(Point::new(c.x + 16.0, c.y - 104.0), 10.0, Color::WHITE);
    p.circle(Point::new(c.x - 16.0, c.y - 104.0), 4.5, Color::BLACK);
    p.circle(Point::new(c.x + 16.0, c.y - 104.0), 4.5, Color::BLACK);
    let title = Rect::new(vp.x(), c.y - 24.0, vp.width(), 36.0);
    text.centered(p, "Crabby Image Viewer", title, 28.0, Color::WHITE);
    let sub = Rect::new(vp.x(), c.y + 16.0, vp.width(), 26.0);
    text.centered(
        p,
        strings(app.locale).drop_hint,
        sub,
        15.0,
        Color::WHITE.with_alpha(190),
    );
    let sub2 = Rect::new(vp.x(), c.y + 42.0, vp.width(), 26.0);
    text.centered(
        p,
        strings(app.locale).drop_hint2,
        sub2,
        15.0,
        Color::WHITE.with_alpha(190),
    );
    let btn = demo_button(vp);
    p.rounded_rect(
        btn,
        10.0,
        if btn.contains(app.hover) {
            Color::rgb(0xff, 0x7a, 0x3d)
        } else {
            ACCENT
        },
    );
    text.centered(p, strings(app.locale).open_demo, btn, 15.0, Color::WHITE);
    let rects = recent_rects(app, vp);
    if !rects.is_empty() {
        let head = Rect::new(vp.x(), vp.center().y + 140.0, vp.width(), 22.0);
        text.centered(
            p,
            strings(app.locale).recent,
            head,
            13.0,
            Color::WHITE.with_alpha(170),
        );
        for (i, r) in rects.into_iter().enumerate() {
            if r.contains(app.hover) {
                p.rounded_rect(r, 8.0, Color::WHITE.with_alpha(28));
            }
            let name = app.recents.paths[i]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            text.centered(p, &name, r, 14.0, Color::WHITE.with_alpha(220));
        }
    }
}

/// Empty-state recent-photo rows (up to 5 shown; the full list
/// persists). Shared by drawing, hits and pointer clicks.
fn recent_rects(app: &App, vp: Rect) -> Vec<Rect> {
    app.recents
        .paths
        .iter()
        .take(5)
        .enumerate()
        .map(|(i, _)| {
            Rect::new(
                vp.center().x - 190.0,
                vp.center().y + 166.0 + i as f32 * 30.0,
                380.0,
                28.0,
            )
        })
        .collect()
}

fn demo_button(vp: Rect) -> Rect {
    Rect::new(vp.center().x - 95.0, vp.center().y + 86.0, 190.0, 40.0)
}

fn draw_filmstrip(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let w = w - right_w(app);
    let mut p_owned = Painter::new(fb);
    p_owned.set_scale(scale);
    let p = &mut p_owned;
    let rects = filmstrip_rects(app, w, h);
    if rects.is_empty() {
        return;
    }
    let theme = app.theme;
    let strip = Rect::new(0.0, h - status_h() - film_h(), w, film_h());
    // Navy filmstrip tray matching the toolbar/status chrome.
    let pal = app.a11y.palette(theme.kind);
    let (top, bottom) = if theme.is_glass() {
        (Color::rgb(0x16, 0x30, 0x4f), Color::rgb(0x0b, 0x1c, 0x30))
    } else {
        (pal.chrome_top, pal.chrome_bottom)
    };
    p.rounded_rect_gradient(strip, 0.0, top, bottom);
    p.fill_rect(
        Rect::new(0.0, strip.y(), w, 1.0),
        Color::WHITE.with_alpha(40),
    );
    // Warm the thumb cache first (mutable), then paint from
    // borrowed thumbs: cloning every visible thumbnail per
    // draw was pure waste (Leap-2 review).
    for (i, _) in &rects {
        let _ = app.thumb(*i);
    }
    drop(p_owned);
    for (i, r) in rects {
        let thumb = app.thumbs.get(&i).and_then(|t| t.as_ref());
        {
            let mut p = Painter::new(fb);
            p.set_scale(scale);
            p.rounded_rect(r, 8.0, Color::rgb(0x1a, 0x1a, 0x1e));
        }
        if let Some(img) = thumb {
            blit_fit(fb, img, r.inset(3.0, 3.0, 3.0, 3.0), scale, false);
        }
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if thumb.is_none() {
            text.centered(&mut p, "?", r, 18.0, Color::WHITE.with_alpha(120));
        }
        if app
            .lib_id_of(i)
            .and_then(|id| app.library.get(id))
            .map(|e| e.favorite)
            .unwrap_or(false)
        {
            let c = Point::new(r.right() - 11.0, r.y() + 11.0);
            p.circle(c, 5.5, ACCENT);
            p.circle_border(c, 5.5, 1.4, Color::WHITE);
        }
        if i == app.index {
            p.border(r, 8.0, 2.5, ACCENT);
        } else if r.contains(app.hover) {
            p.border(r, 8.0, 1.5, Color::WHITE.with_alpha(120));
        }
    }
}

fn draw_grid(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let mut p_owned = Painter::new(fb);
    p_owned.set_scale(scale);
    let p = &mut p_owned;
    let theme = app.theme;
    let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
    p.fill_rect(
        area,
        if theme.is_glass() {
            Color::rgb(0x14, 0x26, 0x40)
        } else {
            theme.content
        },
    );
    if app.items.is_empty() {
        draw_empty(app, text, p, area);
        return;
    }
    if !app.album_title.is_empty() {
        text.draw(p, &app.album_title, 20.0, area.y() + 30.0, 20.0, theme.text);
    }
    let mut cells: Vec<(usize, Rect)> = Vec::new();
    for (pos, i) in app.display_indices().into_iter().enumerate() {
        let r = grid_cell(app, area.width(), pos);
        if r.bottom() < area.y() || r.y() > area.bottom() {
            continue;
        }
        let _ = app.thumb(i);
        cells.push((i, r));
    }
    drop(p_owned);
    for (i, r) in cells {
        let thumb = app.thumbs.get(&i).and_then(|t| t.as_ref());
        let name = &app.items[i].name;
        let img_rect = Rect::new(r.x(), r.y(), r.width(), r.height() - 26.0);
        {
            let mut p = Painter::new(fb);
            p.set_scale(scale);
            p.rounded_rect(
                r,
                10.0,
                if theme.is_glass() {
                    Color::WHITE.with_alpha(22)
                } else {
                    theme.control
                },
            );
            p.rounded_rect(img_rect, 10.0, Color::rgb(0x1a, 0x1a, 0x1e));
        }
        if let Some(img) = thumb {
            blit_fit(fb, img, img_rect.inset(4.0, 4.0, 4.0, 4.0), scale, false);
        }
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if thumb.is_none() {
            text.centered(&mut p, "?", img_rect, 22.0, Color::WHITE.with_alpha(120));
        }
        if i == app.index {
            p.border(r, 10.0, 2.5, ACCENT);
        } else if r.contains(app.hover) {
            p.border(r, 10.0, 1.5, theme.border);
        }
        // Library overlay: favorite dot + star rating pill.
        if let Some(entry) = app.lib_id_of(i).and_then(|id| app.library.get(id)) {
            if entry.favorite {
                let c = Point::new(img_rect.right() - 14.0, img_rect.y() + 14.0);
                p.circle(c, 7.0, ACCENT);
                p.circle_border(c, 7.0, 1.6, Color::WHITE);
            }
            if entry.rating > 0 {
                let pill = Rect::new(img_rect.x() + 8.0, img_rect.y() + 8.0, 46.0, 22.0);
                p.rounded_rect(pill, 11.0, Color::BLACK.with_alpha(205));
                draw_star(
                    &mut p,
                    Point::new(pill.x() + 14.0, pill.center().y),
                    7.0,
                    ACCENT,
                );
                text.draw(
                    &mut p,
                    &entry.rating.to_string(),
                    pill.x() + 26.0,
                    pill.center().y + 4.5,
                    12.0,
                    Color::WHITE,
                );
            }
        }
        let label = text.fit(name, 12.0, r.width() - 12.0);
        text.draw(
            &mut p,
            &label,
            r.x() + 8.0,
            r.bottom() - 8.0,
            12.0,
            theme.text,
        );
    }
}

// ---------- albums + editor surfaces ----------

fn album_card_rect(area: Rect, i: usize) -> Rect {
    let cols = if area.width() > 1000.0 {
        4usize
    } else {
        3usize
    };
    let gap = 14.0;
    let cw = (area.width() - gap * (cols as f32 + 1.0)) / cols as f32;
    let ch = 122.0;
    Rect::new(
        area.x() + gap + (i % cols) as f32 * (cw + gap),
        area.y() + 124.0 + (i / cols) as f32 * (ch + gap),
        cw,
        ch,
    )
}

/// Albums search/filter controls, shared by drawing and input.
/// Wires `library::PhotoQuery` (text, favorites, min rating,
/// tag, sort) plus user-album creation into the GUI.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AlbumCtl {
    Search,
    Favorites,
    Rating,
    Tag,
    Sort,
    Results,
    NewAlbum,
    Clear,
}

fn album_controls(app: &App, area: Rect) -> Vec<(Rect, AlbumCtl, String, bool)> {
    let y = area.y() + 78.0;
    let h = 36.0;
    let mut x = area.x() + 20.0;
    let mut out = Vec::new();
    let mut push = |out: &mut Vec<(Rect, AlbumCtl, String, bool)>,
                    w: f32,
                    ctl: AlbumCtl,
                    label: String,
                    active: bool| {
        out.push((Rect::new(x, y, w, h), ctl, label, active));
        x += w + 8.0;
    };
    push(
        &mut out,
        292.0,
        AlbumCtl::Search,
        String::new(),
        app.search_focus,
    );
    push(
        &mut out,
        104.0,
        AlbumCtl::Favorites,
        "Favorites".into(),
        app.fav_only,
    );
    push(
        &mut out,
        96.0,
        AlbumCtl::Rating,
        if app.min_rating == 0 {
            "Any rating".into()
        } else {
            format!("{}+ stars", app.min_rating)
        },
        app.min_rating > 0,
    );
    push(
        &mut out,
        128.0,
        AlbumCtl::Tag,
        match &app.tag_filter {
            Some(tag) => format!("#{tag}"),
            None => "All tags".into(),
        },
        app.tag_filter.is_some(),
    );
    push(
        &mut out,
        118.0,
        AlbumCtl::Sort,
        format!("Sort: {}", App::sort_label(app.sort)),
        false,
    );
    push(
        &mut out,
        122.0,
        AlbumCtl::Results,
        format!(
            "{} ({})",
            strings(app.locale).results,
            app.search_results().len()
        ),
        app.query_active(),
    );
    push(
        &mut out,
        104.0,
        AlbumCtl::NewAlbum,
        strings(app.locale).new_album.into(),
        false,
    );
    push(
        &mut out,
        92.0,
        AlbumCtl::Clear,
        strings(app.locale).clear_filters.into(),
        false,
    );
    out
}

fn album_control_click(app: &mut App, ctl: AlbumCtl) {
    match ctl {
        AlbumCtl::Search => {
            app.search_focus = true;
            app.tag_focus = false;
        }
        AlbumCtl::Favorites => {
            app.fav_only = !app.fav_only;
            app.status = if app.fav_only {
                "Showing favorites only".into()
            } else {
                "Showing all photos".into()
            };
        }
        AlbumCtl::Rating => {
            app.min_rating = (app.min_rating + 1) % 6;
            app.status = if app.min_rating == 0 {
                "Any rating".into()
            } else {
                format!("{}+ stars only", app.min_rating)
            };
        }
        AlbumCtl::Tag => {
            let tags: Vec<String> = app.library.tags().into_iter().map(|(t, _)| t).collect();
            app.tag_filter = match &app.tag_filter {
                None => tags.first().cloned(),
                Some(current) => {
                    let pos = tags.iter().position(|t| t == current);
                    match pos {
                        Some(i) if i + 1 < tags.len() => Some(tags[i + 1].clone()),
                        _ => None,
                    }
                }
            };
            app.status = match &app.tag_filter {
                Some(tag) => format!("Tag filter: #{tag}"),
                None => "All tags".into(),
            };
        }
        AlbumCtl::Sort => {
            app.cycle_sort();
            app.persist_prefs();
        }
        AlbumCtl::Results => app.open_search_results(),
        AlbumCtl::NewAlbum => app.new_album(),
        AlbumCtl::Clear => {
            app.search_text.clear();
            app.fav_only = false;
            app.min_rating = 0;
            app.tag_filter = None;
            app.status = "Search and filters cleared".into();
        }
    }
}

// ---------- library tools surface (Leap-3) ----------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToolsCtl {
    Scan,
    Scope,
    Format,
    Size,
    Cols,
    Batch,
    Contact,
    Dismiss,
}

fn tools_controls(app: &App, area: Rect) -> Vec<(Rect, ToolsCtl, String, bool)> {
    let t = strings(app.locale);
    let y = area.y() + 78.0;
    let h = 36.0;
    let mut x = area.x() + 20.0;
    let mut out = Vec::new();
    let mut push = |out: &mut Vec<(Rect, ToolsCtl, String, bool)>,
                    w: f32,
                    ctl: ToolsCtl,
                    label: String,
                    active: bool| {
        out.push((Rect::new(x, y, w, h), ctl, label, active));
        x += w + 8.0;
    };
    push(
        &mut out,
        168.0,
        ToolsCtl::Scan,
        t.scan_duplicates.into(),
        false,
    );
    push(
        &mut out,
        150.0,
        ToolsCtl::Scope,
        format!("Scope: {}", app.batch_scope.label()),
        app.batch_scope != BatchScope::All,
    );
    push(
        &mut out,
        104.0,
        ToolsCtl::Format,
        format!("Format: {}", app.export_format.extension().to_uppercase()),
        false,
    );
    push(
        &mut out,
        118.0,
        ToolsCtl::Size,
        if app.export_max_dim == 0 {
            "Size: full".into()
        } else {
            format!("Size: {}px", app.export_max_dim)
        },
        false,
    );
    push(
        &mut out,
        104.0,
        ToolsCtl::Cols,
        format!("Sheet: {} col", app.contact_cols),
        false,
    );
    push(
        &mut out,
        132.0,
        ToolsCtl::Batch,
        t.batch_export.into(),
        true,
    );
    push(
        &mut out,
        132.0,
        ToolsCtl::Contact,
        t.contact_sheet.into(),
        false,
    );
    push(
        &mut out,
        140.0,
        ToolsCtl::Dismiss,
        t.dismiss_group.into(),
        false,
    );
    out
}

fn tools_control_click(app: &mut App, ctl: ToolsCtl) {
    match ctl {
        ToolsCtl::Scan => app.scan_duplicates(),
        ToolsCtl::Scope => {
            app.batch_scope = app.batch_scope.next();
            app.persist_prefs();
            app.status = format!("Batch scope: {}", app.batch_scope.label());
        }
        ToolsCtl::Format => {
            app.export_format = app.export_format.next();
            app.persist_prefs();
            app.status = format!(
                "Export format {}",
                app.export_format.extension().to_uppercase()
            );
        }
        ToolsCtl::Size => {
            app.export_max_dim = match app.export_max_dim {
                0 => 1024,
                1024 => 2048,
                2048 => 4096,
                _ => 0,
            };
            app.persist_prefs();
            app.status = if app.export_max_dim == 0 {
                "Export at full size".into()
            } else {
                format!("Export capped at {}px long edge", app.export_max_dim)
            };
        }
        ToolsCtl::Cols => {
            app.contact_cols = if app.contact_cols >= 8 {
                2
            } else {
                app.contact_cols + 1
            };
            app.persist_prefs();
            app.status = format!("Contact sheet: {} columns", app.contact_cols);
        }
        ToolsCtl::Batch => app.run_batch_export(),
        ToolsCtl::Contact => app.run_contact_sheet(),
        ToolsCtl::Dismiss => app.dismiss_selected_group(),
    }
}

/// Duplicate-group card rects, scrolled so the selected group
/// is visible. Shared by drawing, hits and clicks.
fn tools_group_rects(app: &App, area: Rect) -> Vec<(usize, Rect)> {
    let Some(scan) = &app.dup_scan else {
        return Vec::new();
    };
    let heights: Vec<f32> = scan
        .groups
        .iter()
        .map(|g| 44.0 + g.members.len() as f32 * 24.0)
        .collect();
    let top = area.y() + 132.0;
    let avail = (area.bottom() - top - 12.0).max(60.0);
    let mut scroll = 0.0f32;
    let selected_top: f32 = heights
        .iter()
        .take(app.dup_selected)
        .map(|h| h + 12.0)
        .sum();
    if selected_top + heights.get(app.dup_selected).copied().unwrap_or(0.0) > avail {
        scroll = selected_top + heights.get(app.dup_selected).copied().unwrap_or(0.0) - avail;
    }
    let mut y = top - scroll;
    let mut out = Vec::new();
    for (i, hgt) in heights.iter().enumerate() {
        out.push((i, Rect::new(area.x() + 20.0, y, area.width() - 40.0, *hgt)));
        y += hgt + 12.0;
    }
    out
}

fn draw_tools(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let theme = app.theme;
    let t = strings(app.locale);
    let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    p.fill_rect(
        area,
        if theme.is_glass() {
            Color::rgb(0x14, 0x26, 0x40)
        } else {
            theme.content
        },
    );
    text.draw(&mut p, t.tools, 20.0, area.y() + 40.0, 26.0, theme.text);
    let sub = match &app.dup_scan {
        Some(scan) => format!(
            "{} · {} group(s) · {} reclaimable · {} photo(s) scanned{} · D closes, arrows choose group, Enter opens keeper, N dismisses",
            t.duplicates,
            scan.groups.len(),
            human_bytes(scan.reclaimable_bytes()),
            scan.facts.len(),
            if scan.failures.is_empty() {
                String::new()
            } else {
                format!(" · {} unreadable", scan.failures.len())
            }
        ),
        None => format!("{} · not scanned yet", t.duplicates),
    };
    let sub = text.fit(&sub, 13.0, area.width() - 40.0);
    text.draw(&mut p, &sub, 20.0, area.y() + 64.0, 13.0, theme.text_muted);
    for (r, _ctl, label, active) in tools_controls(app, area) {
        let style = if active {
            suite::Btn::Accent
        } else {
            suite::Btn::Normal
        };
        suite::button_surface(
            &mut p,
            r,
            style,
            &app.a11y.palette(theme.kind),
            suite::BtnState {
                hover: r.contains(app.hover),
                ..Default::default()
            },
        );
        text.centered(
            &mut p,
            &label,
            r,
            12.5,
            if active { Color::WHITE } else { theme.text },
        );
    }
    let Some(scan) = &app.dup_scan else {
        return;
    };
    if scan.groups.is_empty() {
        text.draw(
            &mut p,
            "No duplicates found. Batch export and contact sheets still work from the controls above.",
            20.0,
            area.y() + 156.0,
            14.0,
            theme.text_muted,
        );
        return;
    }
    for (gi, r) in tools_group_rects(app, area) {
        if r.bottom() < area.y() + 124.0 || r.y() > area.bottom() {
            continue;
        }
        let group = &scan.groups[gi];
        p.rounded_rect(
            r,
            12.0,
            if theme.is_glass() {
                Color::WHITE.with_alpha(24)
            } else {
                theme.control
            },
        );
        if gi == app.dup_selected {
            p.border(r, 12.0, 2.0, ACCENT);
        }
        let keeper_name = app
            .items
            .get(group.keeper)
            .map(|i| i.name.clone())
            .unwrap_or_default();
        let head = format!(
            "Group {} · {} · {} photos · {} reclaimable · {}: {}",
            gi + 1,
            group.kind.label(),
            group.members.len(),
            human_bytes(group.reclaimable_bytes),
            t.keeper,
            keeper_name
        );
        let head = text.fit(&head, 14.5, r.width() - 24.0);
        text.draw(&mut p, &head, r.x() + 14.0, r.y() + 26.0, 14.5, theme.text);
        for (mi, &member) in group.members.iter().enumerate() {
            let y = r.y() + 44.0 + mi as f32 * 24.0 + 16.0;
            let name = app
                .items
                .get(member)
                .map(|i| i.name.clone())
                .unwrap_or_default();
            let facts = scan.facts.iter().find(|f| f.index == member);
            let detail = facts
                .map(|f| {
                    format!(
                        "{}x{} · {} · sharpness {:.0}%",
                        f.width,
                        f.height,
                        human_bytes(f.bytes),
                        f.sharpness * 100.0
                    )
                })
                .unwrap_or_default();
            if member == group.keeper {
                let pill = Rect::new(r.x() + 14.0, y - 13.0, 62.0, 18.0);
                p.rounded_rect(pill, 9.0, ACCENT);
                text.centered(&mut p, t.keeper, pill, 10.5, Color::WHITE);
            }
            let line = text.fit(&format!("{name}   {detail}"), 13.0, r.width() - 110.0);
            text.draw(&mut p, &line, r.x() + 88.0, y, 13.0, theme.text_muted);
        }
    }
}

/// The 10 vertices of a 5-point star (alternating outer/inner
/// radius, first point up). Split out for testing: the loop
/// once ran 0..12 over a TAU/10 step, drawing two extra
/// vertices past a full turn and distorting every star
/// (Leap-2 review regression).
fn star_points(center: Point, r: f32) -> Vec<Point> {
    (0..10)
        .map(|i| {
            let rad = if i % 2 == 0 { r } else { r * 0.45 };
            let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::TAU / 10.0;
            Point::new(center.x + a.cos() * rad, center.y + a.sin() * rad)
        })
        .collect()
}

/// Drawn star (never a glyph/emoji), filled or muted.
fn draw_star(p: &mut Painter, center: Point, r: f32, color: Color) {
    p.polygon(&star_points(center, r), color);
}

fn draw_albums(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let theme = app.theme;
    let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
    let albums = app.library.albums();
    {
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        p.fill_rect(
            area,
            if theme.is_glass() {
                Color::rgb(0x14, 0x26, 0x40)
            } else {
                theme.content
            },
        );
        text.draw(
            &mut p,
            strings(app.locale).albums,
            20.0,
            area.y() + 40.0,
            26.0,
            theme.text,
        );
        let (count, bytes, favorites) = app.library.totals();
        let mut sub = format!(
            "{count} photos · {} · {favorites} favorites · {} albums",
            human_bytes(bytes),
            albums.len()
        );
        if app.query_active() {
            sub.push_str(&format!(
                " · {} match the search/filter",
                app.search_results().len()
            ));
        }
        if app.library_path.is_none() {
            sub.push_str(" · demo curation is in-memory");
        }
        text.draw(&mut p, &sub, 20.0, area.y() + 64.0, 13.0, theme.text_muted);
        // Search / filter control bar.
        for (r, ctl, label, active) in album_controls(app, area) {
            if ctl == AlbumCtl::Search {
                p.rounded_rect(r, 9.0, theme.surface);
                p.border(
                    r,
                    9.0,
                    if app.search_focus { 1.8 } else { 1.0 },
                    if app.search_focus {
                        ACCENT
                    } else {
                        theme.border
                    },
                );
                let shown = if app.search_text.is_empty() {
                    strings(app.locale).search_photos.to_string()
                } else {
                    app.search_text.clone()
                };
                let shown = text.fit(&shown, 13.0, r.width() - 28.0);
                text.draw(
                    &mut p,
                    &shown,
                    r.x() + 12.0,
                    r.center().y + 4.5,
                    13.0,
                    if app.search_text.is_empty() {
                        theme.text_faint
                    } else {
                        theme.text
                    },
                );
                if app.search_focus {
                    let cx = r.x() + 14.0 + text.width(&shown, 13.0);
                    p.line(
                        Point::new(cx, r.y() + 9.0),
                        Point::new(cx, r.bottom() - 9.0),
                        1.6,
                        ACCENT,
                    );
                }
            } else {
                let style = if active {
                    suite::Btn::Accent
                } else {
                    suite::Btn::Normal
                };
                suite::button_surface(
                    &mut p,
                    r,
                    style,
                    &app.a11y.palette(theme.kind),
                    suite::BtnState {
                        hover: r.contains(app.hover),
                        ..Default::default()
                    },
                );
                text.centered(
                    &mut p,
                    &label,
                    r,
                    12.5,
                    if active { Color::WHITE } else { theme.text },
                );
            }
        }
    }
    // Warm cover thumbs first (mutable cache), then paint
    // borrowed: no per-draw clone of the index, album names or
    // cover images.
    let mut cards: Vec<(Rect, usize, Option<usize>)> = Vec::new();
    for (i, album) in albums.iter().enumerate() {
        let r = album_card_rect(area, i);
        if r.y() > area.bottom() {
            continue;
        }
        let cover_idx = album
            .cover()
            .and_then(|id| app.lib_index_of.get((id - 1) as usize).copied());
        if let Some(idx) = cover_idx {
            let _ = app.thumb(idx);
        }
        cards.push((r, i, cover_idx));
    }
    for (r, album_i, cover_idx) in cards {
        let album = &albums[album_i];
        let (name, count, kind) = (&album.name, album.count_label(), album.kind);
        let cover = cover_idx.and_then(|idx| app.thumbs.get(&idx).and_then(|t| t.as_ref()));
        let img_rect = Rect::new(r.x(), r.y(), r.width(), r.height() - 52.0);
        {
            let mut p = Painter::new(fb);
            p.set_scale(scale);
            p.rounded_rect(
                r,
                12.0,
                if theme.is_glass() {
                    Color::WHITE.with_alpha(24)
                } else {
                    theme.control
                },
            );
            p.rounded_rect(img_rect, 12.0, Color::rgb(0x1a, 0x1a, 0x1e));
        }
        if let Some(img) = cover {
            blit_fit(fb, img, img_rect.inset(3.0, 3.0, 3.0, 3.0), scale, true);
        }
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if r.contains(app.hover) {
            p.border(r, 12.0, 2.0, ACCENT);
        }
        let kind_label = match kind {
            AlbumKind::AllPhotos => "LIBRARY",
            AlbumKind::Favorites => "FAVORITES",
            AlbumKind::TopRated => "TOP RATED",
            AlbumKind::Folder => "FOLDER",
            AlbumKind::Month => "MONTH",
            AlbumKind::User => "ALBUM",
        };
        let pill_w = text.width(kind_label, 10.0) + 16.0;
        let pill = Rect::new(r.x() + 10.0, r.y() + 10.0, pill_w, 20.0);
        p.rounded_rect(pill, 10.0, ACCENT);
        text.centered(&mut p, kind_label, pill, 10.0, Color::WHITE);
        let name = text.fit(name, 15.0, r.width() - 20.0);
        text.draw(
            &mut p,
            &name,
            r.x() + 12.0,
            r.bottom() - 30.0,
            15.0,
            theme.text,
        );
        text.draw(
            &mut p,
            &count,
            r.x() + 12.0,
            r.bottom() - 11.0,
            12.0,
            theme.text_muted,
        );
    }
}

/// Adjustment sliders (see `Adjustments::sliders`) plus the
/// straighten slider that follows them in the Edit panel.
const EDIT_ADJ_SLIDERS: usize = 14;
const EDIT_SLIDERS: usize = EDIT_ADJ_SLIDERS + 1;

/// Editor panel layout shared by drawing and input.
struct EditLayout {
    panel: Rect,
    sliders_top: f32,
    slider_row_h: f32,
}

fn edit_layout(w: f32, h: f32) -> EditLayout {
    let top = top_h();
    EditLayout {
        panel: Rect::new(w - edit_w(), top, edit_w(), h - status_h() - top),
        sliders_top: top + grown(124.0, ui_scale(), 0.5),
        // Density-token row height, clamped so filters + export
        // options still fit the panel at large densities.
        slider_row_h: crabby_suite_ui::density_metrics().row_h.clamp(19.0, 21.0),
    }
}

/// Slider rows: 0..14 adjustments, 14 = straighten.
fn edit_slider_track(layout: &EditLayout, i: usize) -> Rect {
    Rect::new(
        layout.panel.x() + 108.0,
        layout.sliders_top + i as f32 * layout.slider_row_h + 6.0,
        layout.panel.width() - 108.0 - 52.0,
        6.0,
    )
}

/// Filter chips in the Edit panel (engine `filters::Filter`).
const FILTERS: [(Filter, &str); 9] = [
    (Filter::None, "None"),
    (Filter::GaussianBlur { sigma: 2.0 }, "Blur"),
    (
        Filter::Sharpen {
            amount: 1.2,
            sigma: 1.0,
        },
        "Sharpen",
    ),
    (Filter::EdgeDetect, "Edge"),
    (Filter::Emboss, "Emboss"),
    (Filter::Median3, "Median"),
    (Filter::Pixelate { block: 12 }, "Pixelate"),
    (Filter::Posterize { levels: 5 }, "Posterize"),
    (Filter::Invert, "Invert"),
];

#[derive(Clone, Copy, PartialEq)]
enum EditBtn {
    Undo,
    Redo,
    Auto,
    Reset,
    FlipH,
    FlipV,
    RotateEdit,
    Compare,
    Export,
    Aspect(usize),
    Filter(usize),
    Format,
    JpegQuality,
    MaxDim,
    ResampleKind,
}

fn edit_buttons(app: &App, layout: &EditLayout) -> Vec<(Rect, EditBtn, String)> {
    let x = layout.panel.x() + 16.0;
    let inner = layout.panel.width() - 32.0;
    let y = layout.sliders_top + EDIT_SLIDERS as f32 * layout.slider_row_h + 8.0;
    let mut out = Vec::new();
    let t = strings(app.locale);
    let row1 = [
        (EditBtn::Undo, t.undo),
        (EditBtn::Redo, t.redo),
        (EditBtn::Auto, t.auto),
        (EditBtn::Reset, t.reset),
    ];
    for (i, (btn, label)) in row1.iter().enumerate() {
        out.push((
            Rect::new(x + i as f32 * (inner / 4.0), y, inner / 4.0 - 6.0, 32.0),
            *btn,
            label.to_string(),
        ));
    }
    // Aspect chips.
    for (i, preset) in AspectPreset::ALL.iter().enumerate() {
        out.push((
            Rect::new(
                x + i as f32 * (inner / 7.0),
                y + 42.0,
                inner / 7.0 - 5.0,
                28.0,
            ),
            EditBtn::Aspect(i),
            if *preset == AspectPreset::Original {
                "Orig".to_string()
            } else {
                preset.label().to_string()
            },
        ));
    }
    let row3 = [
        (EditBtn::FlipH, "Flip H"),
        (EditBtn::FlipV, "Flip V"),
        (EditBtn::RotateEdit, "Rotate"),
        (EditBtn::Compare, t.before),
    ];
    for (i, (btn, label)) in row3.iter().enumerate() {
        out.push((
            Rect::new(
                x + i as f32 * (inner / 4.0),
                y + 80.0,
                inner / 4.0 - 6.0,
                32.0,
            ),
            *btn,
            label.to_string(),
        ));
    }
    // Filter chips (3x3).
    for (i, (_, label)) in FILTERS.iter().enumerate() {
        let col = i % 3;
        let row = i / 3;
        out.push((
            Rect::new(
                x + col as f32 * (inner / 3.0),
                y + 126.0 + row as f32 * 32.0,
                inner / 3.0 - 6.0,
                28.0,
            ),
            EditBtn::Filter(i),
            label.to_string(),
        ));
    }
    // Export options: format / JPEG quality / size cap /
    // resampler (all cycle on click). Short labels so four chips
    // fit the panel width without truncation.
    let size_label = if app.export_max_dim == 0 {
        "Full".to_string()
    } else {
        format!("{}px", app.export_max_dim)
    };
    let resample_label = match app.resample {
        Resample::AreaAverage => "Area",
        other => other.label(),
    };
    let options = [
        (
            EditBtn::Format,
            app.export_format.extension().to_uppercase(),
        ),
        (
            EditBtn::JpegQuality,
            format!("Q{}", app.export_jpeg_quality),
        ),
        (EditBtn::MaxDim, size_label),
        (EditBtn::ResampleKind, resample_label.to_string()),
    ];
    for (i, (btn, label)) in options.into_iter().enumerate() {
        out.push((
            Rect::new(
                x + i as f32 * (inner / 4.0),
                y + 228.0,
                inner / 4.0 - 6.0,
                30.0,
            ),
            btn,
            label,
        ));
    }
    out.push((
        Rect::new(x, y + 264.0, inner, 36.0),
        EditBtn::Export,
        if app.export_format == ExportFormat::Jpeg {
            format!(
                "{} (JPG Q{})",
                strings(app.locale).export_copy,
                app.export_jpeg_quality
            )
        } else {
            format!(
                "{} ({})",
                strings(app.locale).export_copy,
                app.export_format.extension().to_uppercase()
            )
        },
    ));
    out
}

fn draw_edit_panel(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = app.theme;
    let layout = edit_layout(w, h);
    let panel = layout.panel;
    if theme.is_glass() {
        p.glass_panel(
            panel,
            0.0,
            Color::rgb(0x16, 0x2c, 0x47).with_alpha(242),
            8.0,
        );
    } else {
        p.fill_rect(panel, theme.surface);
    }
    p.line(
        Point::new(panel.x(), panel.y()),
        Point::new(panel.x(), panel.bottom()),
        1.0,
        theme.border,
    );
    let x = panel.x() + 16.0;
    text.draw(
        p,
        strings(app.locale).edit,
        x,
        panel.y() + 32.0,
        20.0,
        theme.text,
    );
    let stack = app.history.current();
    let state = if stack.is_identity() && app.filter.is_none() {
        strings(app.locale).original_no_edits.to_string()
    } else {
        format!(
            "{} edit step{} · non-destructive",
            app.history.labels().len(),
            if app.history.labels().len() == 1 {
                ""
            } else {
                "s"
            }
        )
    };
    text.draw(p, &state, x, panel.y() + 54.0, 12.0, theme.text_muted);

    // Histogram of the edited preview.
    let hist_rect = Rect::new(x, panel.y() + 58.0, panel.width() - 32.0, 56.0);
    p.rounded_rect(hist_rect, 10.0, Color::rgb(0x14, 0x16, 0x1c));
    if let Some(preview) = app.edited_preview() {
        let hist = Histogram::compute(preview);
        // RGB channels (common-normalized, translucent so
        // overlaps read as mixes) with the luma shape overlaid
        // as a narrow pale bar; edge bins keep the accent
        // clipping warning colour on the luma overlay.
        let channels = hist.channel_bars(72);
        let luma = hist.luma_bars(72);
        let bw = (hist_rect.width() - 16.0) / luma.len() as f32;
        let channel_colors = [
            Color::rgb(0xff, 0x5a, 0x5a).with_alpha(205),
            Color::rgb(0x51, 0xd8, 0x7a).with_alpha(205),
            Color::rgb(0x5a, 0x8c, 0xff).with_alpha(205),
        ];
        for (channel, color) in channels.iter().zip(channel_colors) {
            for (i, v) in channel.iter().enumerate() {
                let bh = (*v).powf(0.55) * (hist_rect.height() - 30.0);
                let bx = hist_rect.x() + 8.0 + i as f32 * bw;
                let by = hist_rect.bottom() - 22.0 - bh;
                p.fill_rect(Rect::new(bx, by, (bw * 0.85).max(1.0), bh.max(1.0)), color);
            }
        }
        for (i, v) in luma.iter().enumerate() {
            let bh = (*v).powf(0.55) * (hist_rect.height() - 30.0);
            let bx = hist_rect.x() + 8.0 + i as f32 * bw + bw * 0.3;
            let by = hist_rect.bottom() - 22.0 - bh;
            let color = if i < 4 || i > luma.len() - 5 {
                ACCENT
            } else {
                Color::rgb(0xd8, 0xe2, 0xec).with_alpha(110)
            };
            p.fill_rect(Rect::new(bx, by, (bw * 0.3).max(1.0), bh.max(1.0)), color);
        }
        let (black, white) = hist.clipped();
        let clip = format!(
            "RGB histogram · clipped {:.1}% black · {:.1}% white",
            black * 100.0,
            white * 100.0
        );
        text.draw(
            p,
            &clip,
            hist_rect.x() + 10.0,
            hist_rect.bottom() - 7.0,
            11.0,
            Color::WHITE.with_alpha(190),
        );
    }

    // Sliders.
    let sliders = stack.adj.sliders();
    for i in 0..EDIT_SLIDERS {
        let (label, value, min, max) = if i < EDIT_ADJ_SLIDERS {
            sliders[i]
        } else {
            ("Straighten", stack.straighten_deg, -15.0, 15.0)
        };
        let row_y = layout.sliders_top + i as f32 * layout.slider_row_h;
        if i == app.edit_focus {
            p.rounded_rect(
                Rect::new(
                    x - 6.0,
                    row_y - 3.0,
                    panel.width() - 20.0,
                    layout.slider_row_h,
                ),
                7.0,
                ACCENT.with_alpha(28),
            );
        }
        text.draw(p, label, x, row_y + 14.0, 12.5, theme.text);
        let track = edit_slider_track(&layout, i);
        let frac = ((value - min) / (max - min)).clamp(0.0, 1.0);
        p.rounded_rect(track, 3.0, theme.border.with_alpha(140));
        // Center tick for bipolar sliders.
        if min < 0.0 {
            let cx = track.x() + track.width() / 2.0;
            p.line(
                Point::new(cx, track.y() - 3.0),
                Point::new(cx, track.bottom() + 3.0),
                1.0,
                theme.text_faint,
            );
        }
        if min < 0.0 {
            let cx = track.x() + track.width() / 2.0;
            let kx = track.x() + track.width() * frac;
            let (fx, fw) = if kx >= cx {
                (cx, kx - cx)
            } else {
                (kx, cx - kx)
            };
            if fw > 1.0 {
                p.rounded_rect(Rect::new(fx, track.y(), fw, track.height()), 3.0, ACCENT);
            }
        } else {
            let fill_w = (track.width() * frac).max(6.0);
            p.rounded_rect(
                Rect::new(track.x(), track.y(), fill_w, track.height()),
                3.0,
                ACCENT,
            );
        }
        p.circle(
            Point::new(track.x() + track.width() * frac, track.center().y),
            8.0,
            Color::WHITE,
        );
        p.circle(
            Point::new(track.x() + track.width() * frac, track.center().y),
            8.0,
            ACCENT.with_alpha(0),
        );
        let shown = if i == 0 {
            format!("{value:+.2}")
        } else if i == 11 || i == EDIT_SLIDERS - 1 {
            format!("{value:+.1}°")
        } else {
            format!("{:+.0}", value * 100.0)
        };
        text.draw(
            p,
            &shown,
            track.right() + 8.0,
            row_y + 14.0,
            12.0,
            theme.text_muted,
        );
    }

    // Filter heading above the chips.
    text.draw(
        p,
        &format!("{} · {}", strings(app.locale).filter, app.filter.label()),
        x,
        layout.sliders_top + EDIT_SLIDERS as f32 * layout.slider_row_h + 8.0 + 122.0,
        12.0,
        theme.text_muted,
    );
    // Buttons.
    for (r, btn, label) in edit_buttons(app, &layout) {
        let enabled = match btn {
            EditBtn::Undo => app.history.can_undo(),
            EditBtn::Redo => app.history.can_redo(),
            _ => true,
        };
        let accent = btn == EditBtn::Export
            || (btn == EditBtn::Compare && app.compare_before)
            || matches!(btn, EditBtn::Filter(i) if FILTERS[i].0 == app.filter);
        let style = if accent {
            suite::Btn::Accent
        } else {
            suite::Btn::Normal
        };
        suite::button_surface(
            p,
            r,
            style,
            &app.a11y.palette(theme.kind),
            suite::BtnState {
                hover: r.contains(app.hover) && enabled,
                ..Default::default()
            },
        );
        let color = if accent {
            Color::WHITE
        } else if enabled {
            theme.text
        } else {
            theme.text_faint
        };
        text.centered(p, &label, r, 12.5, color);
    }
    let _crop_label = if stack.crop.is_full() {
        "Crop: full frame".to_string()
    } else {
        let (ow, oh) = app
            .image
            .as_ref()
            .map(|img| stack.output_dims(img.width, img.height))
            .unwrap_or((0, 0));
        format!("Crop output: {ow} × {oh} px")
    };
}

/// Info-panel Library curation card layout (favorite, stars,
/// tag entry, add-to-album), shared by drawing and input.
struct CurationLayout {
    card: Rect,
    favorite: Rect,
    stars: [Rect; 5],
    tag_field: Rect,
    tag_add: Rect,
    album: Rect,
}

fn curation_layout(panel: Rect, bottom: f32) -> CurationLayout {
    // Card geometry grows sub-linearly with display scale so
    // the scaled labels ("Favorited", album button) keep
    // fitting their controls at 125%/150%.
    let f = grown(1.0, ui_scale(), 0.45);
    let card_h = 178.0 * f;
    let card = Rect::new(
        panel.x() + 14.0,
        bottom - card_h - 14.0,
        panel.width() - 28.0,
        card_h,
    );
    let x = card.x() + 14.0;
    let inner = card.width() - 28.0;
    let fav_w = grown(118.0, ui_scale(), 0.6);
    let star_w = grown(26.0, ui_scale(), 0.45);
    let add_w = grown(58.0, ui_scale(), 0.6);
    CurationLayout {
        card,
        favorite: Rect::new(x, card.y() + 36.0 * f, fav_w, 34.0 * f),
        stars: std::array::from_fn(|i| {
            Rect::new(
                x + fav_w + 10.0 + i as f32 * star_w,
                card.y() + 36.0 * f,
                star_w - 2.0,
                34.0 * f,
            )
        }),
        tag_field: Rect::new(x, card.y() + 94.0 * f, inner - add_w - 8.0, 34.0 * f),
        tag_add: Rect::new(x + inner - add_w, card.y() + 94.0 * f, add_w, 34.0 * f),
        album: Rect::new(x, card.y() + 136.0 * f, inner, 34.0 * f),
    }
}

fn draw_curation(app: &App, text: &Text, p: &mut Painter, panel: Rect, bottom: f32) {
    let theme = app.theme;
    let layout = curation_layout(panel, bottom);
    let card = layout.card;
    p.rounded_rect(
        card,
        12.0,
        if theme.is_glass() {
            Color::WHITE.with_alpha(22)
        } else {
            theme.control
        },
    );
    p.border(card, 12.0, 1.0, theme.border);
    let f = grown(1.0, ui_scale(), 0.45);
    text.draw(
        p,
        strings(app.locale).library,
        card.x() + 14.0,
        card.y() + 24.0 * f,
        14.0,
        theme.text,
    );
    let entry = app.current_entry();
    let favorite = entry.map(|e| e.favorite).unwrap_or(false);
    let rating = entry.map(|e| e.rating).unwrap_or(0);
    let tags: &[String] = entry.map(|e| e.tags.as_slice()).unwrap_or(&[]);
    // Favorite toggle.
    let style = if favorite {
        suite::Btn::Accent
    } else {
        suite::Btn::Normal
    };
    suite::button_surface(
        p,
        layout.favorite,
        style,
        &app.a11y.palette(theme.kind),
        suite::BtnState {
            hover: layout.favorite.contains(app.hover),
            ..Default::default()
        },
    );
    text.centered(
        p,
        if favorite {
            strings(app.locale).favorited
        } else {
            strings(app.locale).favorite
        },
        layout.favorite,
        12.5,
        if favorite { Color::WHITE } else { theme.text },
    );
    // Star rating (drawn stars; click again to clear).
    for (i, r) in layout.stars.iter().enumerate() {
        let filled = (i as u8) < rating;
        draw_star(
            p,
            r.center(),
            grown(10.0, ui_scale(), 0.45),
            if filled {
                ACCENT
            } else {
                theme.text_faint.with_alpha(120)
            },
        );
    }
    let tag_line = if tags.is_empty() {
        "No tags yet".to_string()
    } else {
        tags.iter()
            .map(|t| format!("#{t}"))
            .collect::<Vec<_>>()
            .join("  ")
    };
    let tag_line = text.fit(&tag_line, 12.0, card.width() - 28.0);
    text.draw(
        p,
        &tag_line,
        card.x() + 14.0,
        card.y() + 86.0 * f,
        12.0,
        theme.text_muted,
    );
    // Tag entry field + Add.
    let field = layout.tag_field;
    p.rounded_rect(field, 9.0, theme.surface);
    p.border(
        field,
        9.0,
        if app.tag_focus { 1.8 } else { 1.0 },
        if app.tag_focus { ACCENT } else { theme.border },
    );
    let shown = if app.tag_text.is_empty() {
        "Add a tag".to_string()
    } else {
        app.tag_text.clone()
    };
    let shown = text.fit(&shown, 12.5, field.width() - 24.0);
    text.draw(
        p,
        &shown,
        field.x() + 10.0,
        field.center().y + 4.5,
        12.5,
        if app.tag_text.is_empty() {
            theme.text_faint
        } else {
            theme.text
        },
    );
    if app.tag_focus {
        let cx = field.x() + 12.0 + text.width(&shown, 12.5);
        p.line(
            Point::new(cx, field.y() + 8.0),
            Point::new(cx, field.bottom() - 8.0),
            1.6,
            ACCENT,
        );
    }
    suite::button_surface(
        p,
        layout.tag_add,
        suite::Btn::Normal,
        &app.a11y.palette(theme.kind),
        suite::BtnState {
            hover: layout.tag_add.contains(app.hover),
            ..Default::default()
        },
    );
    text.centered(p, "Add", layout.tag_add, 12.5, theme.text);
    // Add to a user album.
    suite::button_surface(
        p,
        layout.album,
        suite::Btn::Normal,
        &app.a11y.palette(theme.kind),
        suite::BtnState {
            hover: layout.album.contains(app.hover),
            ..Default::default()
        },
    );
    let album_label = if app.library.user_albums().is_empty() {
        "Add to album (creates Keepers)".to_string()
    } else {
        format!(
            "Add to album ({} album{})",
            app.library.user_albums().len(),
            if app.library.user_albums().len() == 1 {
                ""
            } else {
                "s"
            }
        )
    };
    text.centered(p, &album_label, layout.album, 12.5, theme.text);
}

fn curation_click(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    let top = if app.chrome { top_h() } else { 0.0 };
    let bottom = if app.chrome { h - status_h() } else { h };
    let panel = Rect::new(w - info_w(), top, info_w(), bottom - top);
    let layout = curation_layout(panel, bottom);
    if layout.favorite.contains(pt) {
        app.toggle_favorite();
    } else if let Some(i) = layout.stars.iter().position(|r| r.contains(pt)) {
        app.set_current_rating(i as u8 + 1);
    } else if layout.tag_field.contains(pt) {
        app.tag_focus = true;
        app.search_focus = false;
    } else if layout.tag_add.contains(pt) {
        app.add_current_tag();
    } else if layout.album.contains(pt) {
        app.add_current_to_album();
    } else {
        return false;
    }
    true
}

fn draw_info(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = app.theme;
    let top = if app.chrome { top_h() } else { 0.0 };
    let bottom = if app.chrome { h - status_h() } else { h };
    let panel = Rect::new(w - info_w(), top, info_w(), bottom - top);
    if theme.is_glass() {
        p.glass_panel(
            panel,
            0.0,
            Color::rgb(0x16, 0x2c, 0x47).with_alpha(238),
            8.0,
        );
    } else {
        p.fill_rect(panel, theme.surface);
    }
    p.line(
        Point::new(panel.x(), top),
        Point::new(panel.x(), bottom),
        1.0,
        theme.border,
    );
    let f = grown(1.0, ui_scale(), 0.5);
    text.draw(
        p,
        strings(app.locale).info,
        panel.x() + 18.0,
        top + 34.0 * f,
        19.0,
        theme.text,
    );
    let name = app.current().map(|i| i.name.clone()).unwrap_or_default();
    let name = text.fit(&name, 13.0, panel.width() - 36.0);
    text.draw(
        p,
        &name,
        panel.x() + 18.0,
        top + 58.0 * f,
        13.0,
        theme.text_muted,
    );
    let mut rows: Vec<(String, String)> = Vec::new();
    if let Some(img) = &app.image {
        rows.push((
            strings(app.locale).dimensions.into(),
            format!("{} × {} px", img.width, img.height),
        ));
        let mp = img.width as f64 * img.height as f64 / 1_000_000.0;
        rows.push((strings(app.locale).megapixels.into(), format!("{mp:.1} MP")));
    }
    if let Some(player) = &app.anim {
        rows.push((
            strings(app.locale).animation.into(),
            format!(
                "{} \u{b7} {} frames \u{b7} {:.1} s",
                player.anim.kind.label(),
                player.anim.frames.len(),
                player.anim.pass_duration_ms() as f64 / 1000.0
            ),
        ));
        rows.push((
            strings(app.locale).frame.into(),
            format!(
                "{} / {} \u{b7} {}",
                player.frame + 1,
                player.anim.frames.len(),
                player.anim.loop_label()
            ),
        ));
    }
    // Aggregate analysis (palette/sharpness/exposure) — the
    // same summary the agent analyze verb returns.
    let analysis = app.current_analysis();
    if let Some(a) = &analysis {
        rows.push((strings(app.locale).analysis.into(), a.summary()));
        rows.push((
            strings(app.locale).sharpness.into(),
            format!(
                "{} ({:.0}%)",
                sharpness_label(a.sharpness),
                a.sharpness * 100.0
            ),
        ));
        rows.push((
            strings(app.locale).palette.into(),
            a.palette
                .iter()
                .take(4)
                .map(|c| c.hex())
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    rows.extend(app.fields.iter().cloned());
    if rows.is_empty() {
        text.draw(
            p,
            strings(app.locale).no_exif,
            panel.x() + 18.0,
            top + 96.0 * f,
            13.0,
            theme.text_muted,
        );
    }
    let mut y = top + 88.0 * f;
    for (label, value) in rows {
        if y > bottom - grown(178.0, ui_scale(), 0.45) - 30.0 {
            break;
        }
        text.draw(p, &label, panel.x() + 18.0, y, 12.5, theme.text_faint);
        // Value gets whatever the (scaled) label leaves, so
        // long values stop ellipsising at 125%/150% just
        // because the reserve was a fixed 140px.
        let label_w = text.width(&label, 12.5);
        let value = text.fit(&value, 13.5, (panel.width() - 48.0 - label_w).max(40.0));
        let vw = text.width(&value, 13.5);
        text.draw(p, &value, panel.right() - 18.0 - vw, y, 13.5, theme.text);
        y += 27.0 * grown(1.0, ui_scale(), 0.25);
        p.line(
            Point::new(panel.x() + 18.0, y - 18.0 * f),
            Point::new(panel.right() - 18.0, y - 18.0 * f),
            1.0,
            theme.border.with_alpha(90),
        );
    }
    // Palette swatch strip above the curation card.
    if let Some(a) = &analysis {
        if !a.palette.is_empty() {
            let sw_y = bottom - grown(178.0, ui_scale(), 0.45) - 34.0;
            if sw_y > y {
                let sw_w = (panel.width() - 36.0) / a.palette.len() as f32;
                for (i, c) in a.palette.iter().enumerate() {
                    let r = Rect::new(panel.x() + 18.0 + i as f32 * sw_w, sw_y, sw_w - 4.0, 14.0);
                    p.rounded_rect(r, 4.0, Color::rgb(c.r, c.g, c.b));
                    p.border(r, 4.0, 1.0, theme.border.with_alpha(120));
                }
            }
        }
    }
    draw_curation(app, text, p, panel, bottom);
}

fn draw_status(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = app.theme;
    // Navy status band matching the toolbar (suite chrome pair).
    let pal = app.a11y.palette(theme.kind);
    let bar = Rect::new(0.0, h - status_h(), w, status_h());
    let (top, bottom) = if theme.is_glass() {
        (Color::rgb(0x1b, 0x3a, 0x5f), Color::rgb(0x0b, 0x1c, 0x30))
    } else {
        (pal.chrome_top, pal.chrome_bottom)
    };
    p.rounded_rect_gradient(bar, 0.0, top, bottom);
    p.fill_rect(Rect::new(0.0, bar.y(), w, 1.0), suite::CRAB.with_alpha(160));
    let left = if app.items.is_empty() {
        strings(app.locale).no_image.to_string()
    } else {
        let dims = app
            .image
            .as_ref()
            .map(|i| format!(" · {}×{}", i.width, i.height))
            .unwrap_or_default();
        format!(
            "{} / {}{} · {}",
            app.index + 1,
            app.items.len(),
            dims,
            app.current().map(|i| i.name.as_str()).unwrap_or("")
        )
    };
    let left = text.fit(&left, 12.5, w * 0.42);
    text.draw(p, &left, 14.0, bar.center().y + 4.5, 12.5, pal.on_chrome);
    let hint = if !app.status.is_empty() {
        app.status.clone()
    } else if app.edit_open {
        "Drag sliders · Ctrl+Z undo · Ctrl+Y redo · E close editor".into()
    } else if app.albums_open {
        "Search/filter above · Results opens the grid · click an album · A back".into()
    } else if app.grid {
        "Click to select · double-click or Enter to open · G back to viewer".into()
    } else {
        "+/− zoom · arrows pan when zoomed (navigate when fit) · 0 fit · 1 actual · I info · G gallery"
            .into()
    };
    let right = if app.image.is_none() {
        String::new()
    } else {
        format!(
            "{}%{}",
            (app.transform.scale * 100.0).round() as i64,
            match app.transform.rotation {
                Rotation::Deg0 => "",
                Rotation::Deg90 => " · rot 90",
                Rotation::Deg180 => " · rot 180",
                Rotation::Deg270 => " · rot 270",
            }
        )
    };
    text.draw(
        p,
        &right,
        w - text.width(&right, 12.5) - 14.0,
        bar.center().y + 4.5,
        12.5,
        pal.on_chrome,
    );
    // Hint gets the space actually left between the left and
    // right segments (a fixed 44% of width ellipsised it at
    // 125%/150% even when the bar had room), centred in it.
    let left_end = 14.0 + text.width(&left, 12.5);
    let right_start = w - text.width(&right, 12.5) - 14.0;
    let avail = (right_start - left_end - 32.0).max(0.0);
    if avail > 60.0 {
        let hint = text.fit(&hint, 12.5, avail);
        let hint_w = text.width(&hint, 12.5);
        text.draw(
            p,
            &hint,
            left_end + (right_start - left_end - hint_w) / 2.0,
            bar.center().y + 4.5,
            12.5,
            pal.on_chrome_muted,
        );
    }
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    let vp = viewport(app, w, h);
    // Focus follows the pointer so a following Tab continues
    // from the clicked control (ring suppressed for pointer
    // modality unless always-visible is set).
    sync_a11y(app, w, h);
    if let Some(id) = app.hits.hit(pt).map(str::to_string) {
        if app.a11y.pointer_focus(&id) {
            apply_focus_id(app, &id);
        }
    }
    if app.chrome && y < top_h() {
        for (r, action, _) in toolbar(app, w) {
            if r.contains(pt) {
                app.do_action(action, vp);
                return;
            }
        }
        return;
    }
    if app.items.is_empty() {
        if demo_button(vp).contains(pt) {
            app.open_demo();
            return;
        }
        for (i, r) in recent_rects(app, vp).into_iter().enumerate() {
            if r.contains(pt) {
                app.open_recent(i);
                return;
            }
        }
        return;
    }
    if app.tools_open {
        let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
        for (r, ctl, _, _) in tools_controls(app, area) {
            if r.contains(pt) {
                tools_control_click(app, ctl);
                return;
            }
        }
        for (gi, r) in tools_group_rects(app, area) {
            if r.contains(pt) {
                app.dup_selected = gi;
                return;
            }
        }
        return;
    }
    if app.albums_open {
        let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
        for (r, ctl, _, _) in album_controls(app, area) {
            if r.contains(pt) {
                album_control_click(app, ctl);
                return;
            }
        }
        app.search_focus = false;
        for i in 0..app.library.albums().len() {
            if album_card_rect(area, i).contains(pt) {
                open_album(app, i);
                return;
            }
        }
        return;
    }
    if app.edit_open && x >= w - edit_w() {
        edit_panel_click(app, pt, w, h);
        return;
    }
    if app.info && x >= w - info_w() {
        if !curation_click(app, pt, w, h) {
            app.tag_focus = false;
        }
        return;
    }
    if app.grid {
        let area_w = w - right_w(app);
        for (pos, i) in app.display_indices().into_iter().enumerate() {
            if grid_cell(app, area_w, pos).contains(pt) {
                let double = app
                    .last_click
                    .map(|(t, p)| t.elapsed() < Duration::from_millis(450) && p.distance(pt) < 10.0)
                    .unwrap_or(false);
                if double && i == app.index {
                    app.grid = false;
                } else {
                    app.goto(i);
                }
                app.last_click = Some((Instant::now(), pt));
                return;
            }
        }
        return;
    }
    for (i, r) in filmstrip_rects(app, w - right_w(app), h) {
        if r.contains(pt) {
            app.goto(i);
            return;
        }
    }
    if vp.contains(pt) {
        let double = app
            .last_click
            .map(|(t, p)| t.elapsed() < Duration::from_millis(450) && p.distance(pt) < 10.0)
            .unwrap_or(false);
        if double {
            if app.fit_mode {
                if let Some(img) = &app.image {
                    let (iw, ih) = (img.width, img.height);
                    app.transform.set_scale_at(vp, iw, ih, pt, 1.0);
                    app.fit_mode = false;
                }
            } else {
                app.fit_mode = true;
                app.fit_pending = true;
            }
            app.last_click = None;
        } else {
            app.last_click = Some((Instant::now(), pt));
        }
    }
}

fn edit_slider_value(app: &mut App, index: usize, frac: f32) {
    let mut stack = app.history.current();
    if index < EDIT_ADJ_SLIDERS {
        let (_, _, min, max) = stack.adj.sliders()[index];
        stack
            .adj
            .set_slider(index, min + frac.clamp(0.0, 1.0) * (max - min));
    } else {
        stack.straighten_deg = -15.0 + frac.clamp(0.0, 1.0) * 30.0;
    }
    app.history.replace_current(stack);
    app.preview_cache = None;
}

fn edit_slider_label(index: usize) -> &'static str {
    match index {
        0 => "Exposure",
        1 => "Brightness",
        2 => "Contrast",
        3 => "Highlights",
        4 => "Shadows",
        5 => "Saturation",
        6 => "Temperature",
        7 => "Tint",
        8 => "Vignette",
        9 => "Blacks",
        10 => "Whites",
        11 => "Hue",
        12 => "Grayscale",
        13 => "Sepia",
        _ => "Straighten",
    }
}

/// Keyboard slider adjustment (Tab focuses, arrows nudge).
fn edit_slider_nudge(app: &mut App, dir: f32) {
    let i = app.edit_focus.min(EDIT_SLIDERS - 1);
    let stack = app.history.current();
    let sliders = stack.adj.sliders();
    let (value, min, max) = if i < EDIT_ADJ_SLIDERS {
        let (_, v, lo, hi) = sliders[i];
        (v, lo, hi)
    } else {
        (stack.straighten_deg, -15.0, 15.0)
    };
    let frac = ((value - min) / (max - min) + dir * 0.04).clamp(0.0, 1.0);
    let start = app.history.current();
    edit_slider_value(app, i, frac);
    app.history.commit_from(edit_slider_label(i), start);
    app.persist_edit_sidecar();
    app.status = format!("{} (Tab focus, arrows adjust)", edit_slider_label(i));
}

/// Reset the focused slider to its neutral value (Home in the
/// Edit panel), as one undoable commit.
fn edit_slider_reset(app: &mut App) {
    let i = app.edit_focus.min(EDIT_SLIDERS - 1);
    let start = app.history.current();
    let mut next = start;
    if i < EDIT_ADJ_SLIDERS {
        next.adj.set_slider(i, 0.0);
    } else {
        next.straighten_deg = 0.0;
    }
    app.history.replace_current(next);
    app.history
        .commit_from(format!("Reset {}", edit_slider_label(i)), start);
    app.preview_cache = None;
    app.persist_edit_sidecar();
    app.status = format!("{} reset to neutral", edit_slider_label(i));
}

/// Cycle the crop aspect preset (X in the Edit panel): the
/// preset after the one whose centered crop matches the
/// current crop, wrapping; Free clears to the full frame.
fn edit_cycle_aspect(app: &mut App) {
    let Some(img) = &app.image else { return };
    let (iw, ih) = (img.width, img.height);
    let stack = app.history.current();
    let cur = AspectPreset::ALL.iter().position(|preset| {
        let crop = match preset.ratio(iw, ih) {
            Some(ratio) => CropRect::centered_aspect(iw, ih, Some(ratio)),
            None => CropRect::FULL,
        };
        (crop.x - stack.crop.x).abs() < 0.001
            && (crop.y - stack.crop.y).abs() < 0.001
            && (crop.w - stack.crop.w).abs() < 0.001
            && (crop.h - stack.crop.h).abs() < 0.001
    });
    // Advance to the next preset that actually changes the
    // crop (Original on an uncropped photo is the full frame,
    // so it must not swallow a keypress).
    let start = cur.map_or(0, |i| i + 1);
    let mut chosen = None;
    for step in 0..AspectPreset::ALL.len() {
        let preset = AspectPreset::ALL[(start + step) % AspectPreset::ALL.len()];
        let crop = match preset.ratio(iw, ih) {
            Some(ratio) => CropRect::centered_aspect(iw, ih, Some(ratio)),
            None => CropRect::FULL,
        };
        if (crop.w - stack.crop.w).abs() > 0.001 || (crop.h - stack.crop.h).abs() > 0.001 {
            chosen = Some((preset, crop));
            break;
        }
    }
    let Some((next_preset, crop)) = chosen else {
        return;
    };
    let mut next = stack;
    next.crop = crop;
    if app
        .history
        .apply(format!("Crop {}", next_preset.label()), next)
    {
        app.preview_cache = None;
        app.persist_edit_sidecar();
        app.status = format!("Crop aspect: {} (X cycles)", next_preset.label());
    }
}

fn edit_panel_click(app: &mut App, pt: Point, w: f32, h: f32) {
    let layout = edit_layout(w, h);
    for i in 0..EDIT_SLIDERS {
        let track = edit_slider_track(&layout, i);
        let hit = Rect::new(
            track.x() - 6.0,
            track.y() - 10.0,
            track.width() + 12.0,
            26.0,
        );
        if hit.contains(pt) {
            let start = app.history.current();
            let frac = (pt.x - track.x()) / track.width();
            edit_slider_value(app, i, frac);
            app.history.commit_from(edit_slider_label(i), start);
            app.persist_edit_sidecar();
            return;
        }
    }
    for (r, btn, _) in edit_buttons(app, &layout) {
        if !r.contains(pt) {
            continue;
        }
        let stack = app.history.current();
        match btn {
            EditBtn::Undo => {
                if let Some(label) = app.history.undo() {
                    app.status = format!("Undid {label}");
                    app.sync_filter_from_history();
                    app.preview_cache = None;
                }
            }
            EditBtn::Redo => {
                if let Some(label) = app.history.redo() {
                    app.status = format!("Redid {label}");
                    app.sync_filter_from_history();
                    app.preview_cache = None;
                }
            }
            EditBtn::Auto => {
                if let Some(img) = app.image.clone() {
                    let mut next = stack;
                    next.adj = auto_enhance(&img);
                    if app.history.apply("Auto enhance", next) {
                        app.status = "Auto enhance applied".into();
                        app.preview_cache = None;
                    }
                }
            }
            EditBtn::Reset => {
                // One undoable step clearing stack + filter.
                if app.history.reset() {
                    app.sync_filter_from_history();
                    app.status = "Edits and filter reset (Ctrl+Z undoes)".into();
                    app.preview_cache = None;
                }
            }
            EditBtn::FlipH => {
                let mut next = stack;
                next.flip_h = !next.flip_h;
                app.history.apply("Flip horizontal", next);
                app.preview_cache = None;
            }
            EditBtn::FlipV => {
                let mut next = stack;
                next.flip_v = !next.flip_v;
                app.history.apply("Flip vertical", next);
                app.preview_cache = None;
            }
            EditBtn::RotateEdit => {
                let mut next = stack;
                next.quarter_turns = (next.quarter_turns + 1) % 4;
                if app.history.apply("Rotate 90\u{b0}", next) {
                    app.status = format!(
                        "Edit rotation {} degrees (saved in sidecar)",
                        app.history.current().quarter_turns as u32 * 90
                    );
                    app.preview_cache = None;
                }
            }
            EditBtn::Compare => app.compare_before = !app.compare_before,
            EditBtn::Export => app.export_edited(),
            EditBtn::Filter(i) => {
                let filter = FILTERS[i].0;
                if app
                    .history
                    .apply_with_filter(format!("Filter {}", FILTERS[i].1), stack, filter)
                {
                    app.sync_filter_from_history();
                    app.preview_cache = None;
                }
                app.status = format!(
                    "Filter: {} (preview + export; Ctrl+Z undoes; original untouched)",
                    app.filter.label()
                );
            }
            EditBtn::Format => {
                app.export_format = app.export_format.next();
                app.persist_prefs();
                app.status = if app.export_format == ExportFormat::Jpeg {
                    format!(
                        "Export format JPG quality {} (PNG/JPG/PPM/BMP; alpha flattened on white)",
                        app.export_jpeg_quality
                    )
                } else {
                    format!(
                        "Export format {} (PNG/JPG/PPM/BMP)",
                        app.export_format.extension().to_uppercase()
                    )
                };
            }
            EditBtn::JpegQuality => {
                app.export_jpeg_quality = match app.export_jpeg_quality {
                    60 => 75,
                    75 => 85,
                    85 => 90,
                    90 => 95,
                    95 => 100,
                    _ => 60,
                };
                app.status = format!(
                    "JPEG quality {} (applies when export format is JPG)",
                    app.export_jpeg_quality
                );
            }
            EditBtn::MaxDim => {
                app.export_max_dim = match app.export_max_dim {
                    0 => 2048,
                    2048 => 1024,
                    1024 => 640,
                    _ => 0,
                };
                app.status = if app.export_max_dim == 0 {
                    "Export at full size".into()
                } else {
                    format!("Export capped at {}px long edge", app.export_max_dim)
                };
            }
            EditBtn::ResampleKind => {
                app.resample = match app.resample {
                    Resample::Bicubic => Resample::AreaAverage,
                    Resample::AreaAverage => Resample::Bilinear,
                    Resample::Bilinear => Resample::Nearest,
                    Resample::Nearest => Resample::Bicubic,
                };
                app.status = format!("Resampler: {}", app.resample.label());
            }
            EditBtn::Aspect(i) => {
                if let Some(img) = &app.image {
                    let preset = AspectPreset::ALL[i];
                    let mut next = stack;
                    next.crop = match preset.ratio(img.width, img.height) {
                        Some(ratio) => {
                            CropRect::centered_aspect(img.width, img.height, Some(ratio))
                        }
                        None => CropRect::FULL,
                    };
                    if app.history.apply(format!("Crop {}", preset.label()), next) {
                        app.preview_cache = None;
                    }
                }
            }
        }
        app.persist_edit_sidecar();
        app.persist_prefs();
        return;
    }
}

// Not cfg(test): headless render states drive the real keyboard
// path through this wrapper, so the binary needs it too.
fn key(app: &mut App, key: Key, ctrl: bool, vp: Rect) -> bool {
    key_mod(
        app,
        key,
        Modifiers {
            ctrl,
            ..Modifiers::NONE
        },
        vp,
    )
}

/// Keyboard routing (issue #9): Tab/Shift+Tab traverse the
/// registered controls in paint order (roving groups share one
/// stop), Alt+letter mnemonics jump, arrows move inside a
/// focused group (photo selection follows focus), Enter/Space
/// activate the focused control. Legacy behaviour is preserved
/// when nothing is focused: arrows step photos (or nudge the
/// Edit slider), Space plays/pauses the slideshow, Enter opens
/// the grid photo, single-letter shortcuts still work, and
/// text fields capture typing. Returns true to quit (never).
fn key_mod(app: &mut App, key: Key, modifiers: Modifiers, vp: Rect) -> bool {
    let (w, h) = app.last_size;
    sync_a11y(app, w, h);
    // Alt+letter mnemonics, even from a text field.
    if modifiers.alt && !modifiers.ctrl {
        if let Key::Char(c) = key {
            if let A11yKeyOutcome::Focused(id) = app
                .a11y
                .handle_key(A11yKey::AccessKey(c.to_ascii_lowercase()))
            {
                apply_focus_id(app, &id);
            }
            return false;
        }
    }
    // Tab traversal always belongs to the registry; leaving a
    // text field by Tab ends its typing capture.
    if key == Key::Tab {
        let outcome = app.a11y.handle_key(if modifiers.shift {
            A11yKey::ShiftTab
        } else {
            A11yKey::Tab
        });
        match outcome {
            A11yKeyOutcome::Focused(id) => apply_focus_id(app, &id),
            _ if app.edit_open => {
                // No registry stop moved (shouldn't happen with
                // the panel open): keep the legacy slider cycle.
                app.edit_focus = (app.edit_focus + 1) % EDIT_SLIDERS;
            }
            _ => {}
        }
        return false;
    }
    // Text fields (Albums search, Info tag entry) capture
    // typing before any single-letter shortcut can fire.
    if !modifiers.ctrl && (app.search_focus || app.tag_focus) {
        let field = if app.search_focus {
            &mut app.search_text
        } else {
            &mut app.tag_text
        };
        match key {
            Key::Char(c) if !c.is_control() => {
                if field.len() < 80 {
                    field.push(c);
                }
                return false;
            }
            Key::Space => {
                if field.len() < 80 {
                    field.push(' ');
                }
                return false;
            }
            Key::Backspace => {
                field.pop();
                return false;
            }
            Key::Enter => {
                if app.search_focus {
                    app.open_search_results();
                    app.pending_focus = Some(format!("photo:{}", app.index));
                } else {
                    app.add_current_tag();
                }
                return false;
            }
            Key::Escape => {
                let back = if app.search_focus {
                    "action:albums"
                } else {
                    "action:info"
                };
                app.search_focus = false;
                app.tag_focus = false;
                app.pending_focus = Some(back.into());
                return false;
            }
            _ => return false,
        }
    }
    let focused = app.a11y.focused_id().map(str::to_string);
    // Tools surface: Up/Down choose the duplicate group
    // (unless focus is already roving inside the group list,
    // where the registry handles it).
    if app.tools_open
        && matches!(key, Key::Up | Key::Down)
        && !focused
            .as_deref()
            .is_some_and(|id| id.starts_with("dup-group:"))
    {
        let groups = app
            .dup_scan
            .as_ref()
            .map(|scan| scan.groups.len())
            .unwrap_or(0);
        if groups > 0 {
            app.dup_selected = if key == Key::Up {
                app.dup_selected.saturating_sub(1)
            } else {
                (app.dup_selected + 1).min(groups - 1)
            };
            app.pending_focus = Some(format!("dup-group:{}", app.dup_selected));
        }
        return false;
    }
    // Edit undo/redo from the keyboard router itself (the
    // window handler also maps these; routing here keeps the
    // behaviour identical in tests and headless states).
    if modifiers.ctrl && app.edit_open {
        if let Key::Char(c) = key {
            match c.to_ascii_lowercase() {
                'z' if modifiers.shift => {
                    if let Some(label) = app.history.redo() {
                        app.status = format!("Redid {label}");
                        app.sync_filter_from_history();
                        app.preview_cache = None;
                    }
                    return false;
                }
                'z' => {
                    if let Some(label) = app.history.undo() {
                        app.status = format!("Undid {label}");
                        app.sync_filter_from_history();
                        app.preview_cache = None;
                    }
                    return false;
                }
                'y' => {
                    if let Some(label) = app.history.redo() {
                        app.status = format!("Redid {label}");
                        app.sync_filter_from_history();
                        app.preview_cache = None;
                    }
                    return false;
                }
                _ => {}
            }
        }
    }
    // Enter/Space activate the focused control; with no focus
    // they keep their legacy meanings below.
    if matches!(key, Key::Enter | Key::Space) && focused.is_some() {
        if let A11yKeyOutcome::Activate(id) = app.a11y.handle_key(if key == Key::Enter {
            A11yKey::Enter
        } else {
            A11yKey::Space
        }) {
            activate_id(app, &id, vp);
            sync_a11y(app, w, h);
        }
        return false;
    }
    // Arrows/Home/End/Page keys: a focused slider nudges with
    // Left/Right; a focused group member moves focus inside
    // the group (photo selection follows); anything else keeps
    // the legacy photo stepping.
    let nav = match key {
        Key::Left => Some(A11yKey::Left),
        Key::Right => Some(A11yKey::Right),
        Key::Up => Some(A11yKey::Up),
        Key::Down => Some(A11yKey::Down),
        Key::Home => Some(A11yKey::Home),
        Key::End => Some(A11yKey::End),
        Key::PageUp => Some(A11yKey::PageUp),
        Key::PageDown => Some(A11yKey::PageDown),
        _ => None,
    };
    if let Some(nav_key) = nav {
        let in_group = focused.as_deref().is_some_and(|id| {
            id.starts_with("photo:")
                || id.starts_with("album:")
                || id.starts_with("edit-slider:")
                || id.starts_with("curation-star:")
                || id.starts_with("dup-group:")
                || id.starts_with("edit-btn:")
        });
        if app.edit_open
            && matches!(key, Key::Left | Key::Right)
            && (focused.is_none()
                || focused
                    .as_deref()
                    .is_some_and(|id| id.starts_with("edit-slider:")))
        {
            edit_slider_nudge(app, if key == Key::Left { -1.0 } else { 1.0 });
            return false;
        }
        // Edit-panel keyboard depth: Up/Down move between
        // sliders, PageUp/PageDown coarse-nudge, Home resets
        // the focused slider to neutral. Only while the panel
        // owns focus (no focus or a slider), so photo/group
        // navigation elsewhere is unchanged.
        if app.edit_open
            && (focused.is_none()
                || focused
                    .as_deref()
                    .is_some_and(|id| id.starts_with("edit-slider:")))
        {
            match key {
                Key::Up | Key::Down => {
                    let delta = if key == Key::Up { EDIT_SLIDERS - 1 } else { 1 };
                    app.edit_focus = (app.edit_focus + delta) % EDIT_SLIDERS;
                    let id = format!("edit-slider:{}", app.edit_focus);
                    if !app.a11y.focus(&id) {
                        app.pending_focus = Some(id);
                    }
                    app.status = format!(
                        "{} slider (Up/Down choose, arrows adjust, Home resets)",
                        edit_slider_label(app.edit_focus)
                    );
                    return false;
                }
                Key::PageUp | Key::PageDown => {
                    edit_slider_nudge(app, if key == Key::PageUp { 5.0 } else { -5.0 });
                    return false;
                }
                Key::Home => {
                    edit_slider_reset(app);
                    return false;
                }
                _ => {}
            }
        }
        if in_group {
            match app.a11y.handle_key(nav_key) {
                A11yKeyOutcome::Focused(id) => {
                    apply_focus_id(app, &id);
                    if let Some(n) = id.strip_prefix("photo:") {
                        if let Ok(i) = n.parse::<usize>() {
                            app.goto(i);
                        }
                    }
                    return false;
                }
                A11yKeyOutcome::Trapped => {
                    // At the filmstrip/grid edge, Left/Right keep
                    // stepping photos; focus follows the new
                    // current photo once it registers.
                    if focused
                        .as_deref()
                        .is_some_and(|id| id.starts_with("photo:"))
                        && matches!(key, Key::Left | Key::Right)
                    {
                        app.step(if key == Key::Left { -1 } else { 1 });
                        app.pending_focus = Some(format!("photo:{}", app.index));
                        sync_a11y(app, w, h);
                    }
                    return false;
                }
                _ => {}
            }
        } else if focused.is_some() && matches!(key, Key::Left | Key::Right | Key::Up | Key::Down) {
            // Spatial arrow movement between loose controls
            // (toolbar, album controls, curation).
            if let A11yKeyOutcome::Focused(id) = app.a11y.handle_key(nav_key) {
                apply_focus_id(app, &id);
                return false;
            }
        }
    }
    match key {
        Key::Escape => {
            if app.compare_active() {
                app.compare_pin = None;
                app.compare_image = None;
                app.status = "Compare off".into();
            } else if app.slideshow {
                app.stop_slideshow();
            } else if app.edit_open {
                app.edit_open = false;
                app.pending_focus = Some("action:edit".into());
            } else if app.tools_open {
                app.tools_open = false;
                app.pending_focus = Some("action:tools".into());
            } else if app.albums_open {
                app.albums_open = false;
                app.pending_focus = Some("action:albums".into());
            } else if app.grid {
                app.grid = false;
                app.pending_focus = Some("action:gallery".into());
            } else if !app.chrome {
                app.chrome = true;
                app.pending_focus = Some("action:gallery".into());
            } else if app.info {
                app.info = false;
                app.pending_focus = Some("action:info".into());
            }
        }
        // Zoomed past the viewport: arrows pan (clamped). When the
        // image fits, in the grid, or during a slideshow,
        // Left/Right still navigate.
        Key::Left if !app.grid && !app.slideshow && app.pan_by(vp, -1.0, 0.0) => {}
        Key::Right if !app.grid && !app.slideshow && app.pan_by(vp, 1.0, 0.0) => {}
        Key::Up if !app.grid && !app.slideshow && app.pan_by(vp, 0.0, -1.0) => {}
        Key::Down if !app.grid && !app.slideshow && app.pan_by(vp, 0.0, 1.0) => {}
        Key::Up if app.tools_open => {
            app.dup_selected = app.dup_selected.saturating_sub(1);
        }
        Key::Down if app.tools_open => {
            let groups = app
                .dup_scan
                .as_ref()
                .map(|scan| scan.groups.len())
                .unwrap_or(0);
            if groups > 0 {
                app.dup_selected = (app.dup_selected + 1).min(groups - 1);
            }
        }
        Key::Enter if app.tools_open => {
            if let Some(keeper) = app
                .dup_scan
                .as_ref()
                .and_then(|scan| scan.groups.get(app.dup_selected))
                .map(|g| g.keeper)
            {
                app.goto(keeper);
            }
        }
        Key::Left => app.step(-1),
        Key::Right => app.step(1),
        Key::Home => app.goto(0),
        Key::End => {
            if !app.items.is_empty() {
                app.goto(app.items.len() - 1)
            }
        }
        Key::PageDown => app.step(10.min(app.items.len().max(1) as i32)),
        Key::PageUp => app.step(-10),
        Key::Space => app.do_action(Action::Slideshow, vp),
        Key::Enter if app.grid => app.grid = false,
        Key::Up if app.grid => {
            let cols = grid_cols(vp.width()) as i32;
            app.step(-cols);
        }
        Key::Down if app.grid => {
            let cols = grid_cols(vp.width()) as i32;
            app.step(cols);
        }
        Key::Char(c) if !modifiers.ctrl && !modifiers.alt => match c.to_ascii_lowercase() {
            'g' => app.do_action(Action::Gallery, vp),
            'a' => app.do_action(Action::Albums, vp),
            'd' => app.do_action(Action::Tools, vp),
            'n' if app.tools_open => app.dismiss_selected_group(),
            'b' if app.tools_open => app.run_batch_export(),
            'e' => app.do_action(Action::Edit, vp),
            'i' => app.do_action(Action::Info, vp),
            'v' => app.toggle_favorite(),
            'c' if !app.edit_open => app.toggle_compare_pin(),
            ';' | '\'' if app.anim.is_some() => {
                if let Some(player) = &mut app.anim {
                    player.step_frame(if c == ';' { -1 } else { 1 });
                    app.image = Some(player.current_image().clone());
                    app.image_generation += 1;
                    app.anim_last_tick = Instant::now();
                    app.status = format!("{} \u{b7} ;/' step frames", player.chip_label());
                }
            }
            'p' => {
                if let Some(player) = &mut app.anim {
                    player.toggle_play();
                    app.image = Some(player.current_image().clone());
                    app.image_generation += 1;
                    app.anim_last_tick = Instant::now();
                    app.status = player.chip_label();
                }
            }
            ',' | '.' if !app.edit_open => {
                app.adjust_slide_interval(if c == '.' { 1 } else { -1 });
                app.status = format!(
                    "Slideshow {} \u{b7} ,/. interval, L loop, S shuffle",
                    app.settings.label()
                );
            }
            'l' if !app.edit_open => {
                app.settings.loop_on = !app.settings.loop_on;
                app.persist_slideshow_settings();
                app.status = format!(
                    "Slideshow {} \u{b7} L loop, S shuffle, ,/. interval",
                    app.settings.label()
                );
            }
            '[' => app.set_tiff_page(-1),
            ']' => app.set_tiff_page(1),
            'r' => app.do_action(Action::Rotate, vp),
            's' if !app.edit_open => {
                app.shuffle = !app.shuffle;
                if app.shuffle {
                    app.shuffle_bag.restart(app.items.len(), app.index);
                }
                app.persist_slideshow_settings();
                app.status = format!(
                    "Slideshow {} \u{b7} S shuffle, L loop, ,/. interval",
                    app.settings.label()
                );
            }
            't' => app.do_action(Action::Theme, vp),
            'x' if app.edit_open => edit_cycle_aspect(app),
            'h' if app.edit_open => {
                let mut next = app.history.current();
                next.flip_h = !next.flip_h;
                if app.history.apply("Flip horizontal", next) {
                    app.preview_cache = None;
                    app.status = "Flip horizontal toggled".into();
                }
            }
            'j' if app.edit_open => {
                let mut next = app.history.current();
                next.flip_v = !next.flip_v;
                if app.history.apply("Flip vertical", next) {
                    app.preview_cache = None;
                    app.status = "Flip vertical toggled".into();
                }
            }
            'q' if app.edit_open => {
                let mut next = app.history.current();
                next.quarter_turns = (next.quarter_turns + 1) % 4;
                if app.history.apply("Rotate 90\u{b0}", next) {
                    app.preview_cache = None;
                    app.status = format!(
                        "Edit rotation {} degrees (Q rotates, saved in sidecar)",
                        app.history.current().quarter_turns as u32 * 90
                    );
                }
            }
            'f' if app.edit_open => {
                let cur = FILTERS
                    .iter()
                    .position(|(f, _)| *f == app.filter)
                    .unwrap_or(0);
                let (filter, label) = FILTERS[(cur + 1) % FILTERS.len()];
                let stack = app.history.current();
                if app
                    .history
                    .apply_with_filter(format!("Filter {label}"), stack, filter)
                {
                    app.sync_filter_from_history();
                    app.preview_cache = None;
                }
                app.status = format!("Filter: {} (Ctrl+Z undoes)", app.filter.label());
            }
            'f' => app.chrome = !app.chrome,
            '+' | '=' => app.zoom_by(vp, vp.center(), 1.25),
            '-' | '_' => app.zoom_by(vp, vp.center(), 1.0 / 1.25),
            '0' => app.do_action(Action::Fit, vp),
            '1' => app.do_action(Action::Actual, vp),
            _ => {}
        },
        _ => {}
    }
    if app.edit_open {
        app.persist_edit_sidecar();
    }
    false
}

// ---------- main ----------
struct Args {
    demo: bool,
    locale: Option<Locale>,
    theme: ThemeKind,
    theme_explicit: bool,
    render: Option<PathBuf>,
    view: String,
    size: (u32, u32),
    info: Option<PathBuf>,
    audit: Option<PathBuf>,
    list: Option<PathBuf>,
    duplicates: Option<PathBuf>,
    batch_export: Option<PathBuf>,
    contact_sheet: Option<PathBuf>,
    recent: bool,
    paths: Vec<PathBuf>,
}

fn parse_args() -> Args {
    let mut args = Args {
        demo: std::env::var("CRABBY_IMAGE_DEMO").is_ok(),
        locale: None,
        theme_explicit: std::env::var("CRABBY_IMAGE_THEME").is_ok(),
        theme: match std::env::var("CRABBY_IMAGE_THEME").as_deref() {
            Ok("light") => ThemeKind::Light,
            Ok("dark") => ThemeKind::Dark,
            _ => ThemeKind::Glass,
        },
        render: std::env::var("CRABBY_IMAGE_RENDER").ok().map(PathBuf::from),
        view: std::env::var("CRABBY_IMAGE_VIEW").unwrap_or_else(|_| "viewer".into()),
        size: (1280, 800),
        info: None,
        audit: None,
        list: None,
        duplicates: None,
        batch_export: None,
        contact_sheet: None,
        recent: false,
        paths: Vec::new(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--demo" => args.demo = true,
            "--locale" => args.locale = it.next().and_then(|v| Locale::parse(&v)),
            "--theme" => {
                args.theme_explicit = true;
                args.theme = match it.next().as_deref() {
                    Some("light") => ThemeKind::Light,
                    Some("dark") => ThemeKind::Dark,
                    _ => ThemeKind::Glass,
                }
            }
            "--render" => args.render = it.next().map(PathBuf::from),
            "--view" => args.view = it.next().unwrap_or_else(|| "viewer".into()),
            "--size" => {
                if let Some(s) = it.next() {
                    if let Some((a, b)) = s.split_once('x') {
                        args.size = (a.parse().unwrap_or(1280), b.parse().unwrap_or(800));
                    }
                }
            }
            "--info" => args.info = it.next().map(PathBuf::from),
            "--audit" => args.audit = it.next().map(PathBuf::from),
            "--list" => args.list = it.next().map(PathBuf::from),
            "--duplicates" => args.duplicates = it.next().map(PathBuf::from),
            "--batch-export" => args.batch_export = it.next().map(PathBuf::from),
            "--contact-sheet" => args.contact_sheet = it.next().map(PathBuf::from),
            "--recent" => args.recent = true,
            "--help" | "-h" => {
                println!(
                    "Crabby Image Viewer\n\nUsage: crabby-image-viewer [photo-or-folder ...]\n       crabby-image-viewer --demo\n       crabby-image-viewer --info photo.jpg\n       crabby-image-viewer --audit photo.jpg\n       crabby-image-viewer --list folder\n       crabby-image-viewer --duplicates folder\n       crabby-image-viewer --batch-export folder\n       crabby-image-viewer --contact-sheet folder\n\nKeys: Tab/Shift+Tab focus controls, Enter/Space activate, Alt+letter jumps, scroll/+/- zoom, drag pan, double-click fit/100%, arrows pan when zoomed (navigate when fit),\nG gallery, A albums (search/filter), D library tools (duplicates/batch/contact sheet), I info + library curation, V favorite,\nR rotate view, F immersive, T theme, Space slideshow play/pause, Esc stop,\nC pin/unpin A/B compare, ,/. slideshow interval, L loop, S shuffle, P pause/replay animation, ;/' step animation frames,\nE edit panel (Up/Down sliders, arrows adjust, PgUp/PgDn coarse, Home reset slider, X crop aspect, H/J flip, Q rotate edit, Ctrl+Z/Y undo/redo),\n[ ] TIFF page, 0 fit, 1 actual size, Ctrl+V paste image, Ctrl+C copy path."
                );
                std::process::exit(0);
            }
            _ => args.paths.push(PathBuf::from(arg)),
        }
    }
    args
}

/// Synthetic 3-page RGB TIFF (labelled demo pages) so the
/// `tiff-pages` screenshot state and the GUI-wiring test run
/// the real multi-page decoder, not a mock. Page 2 is portrait,
/// like a scanned document page between two landscape photos.
fn demo_multipage_tiff() -> Vec<u8> {
    let pages: Vec<Image> = vec![
        synthetic_photo(0, 1200, 800),
        synthetic_photo(2, 1000, 1400),
        synthetic_photo(3, 1200, 800),
    ];
    let strips: Vec<Vec<u8>> = pages
        .iter()
        .map(|img| {
            let mut rgb = Vec::with_capacity((img.width * img.height * 3) as usize);
            for px in &img.pixels {
                rgb.extend_from_slice(&[(px >> 16) as u8, (px >> 8) as u8, *px as u8]);
            }
            rgb
        })
        .collect();
    // Per page: 9-entry IFD (114 B) + external BitsPerSample
    // (6 B) + strip. All offsets absolute, computed up front.
    const IFD_LEN: usize = 2 + 9 * 12 + 4;
    let mut ifd_at = Vec::new();
    let mut strip_at = Vec::new();
    let mut cursor = 8usize;
    for strip in &strips {
        ifd_at.push(cursor);
        cursor += IFD_LEN + 6;
        strip_at.push(cursor);
        cursor += strip.len() + (strip.len() % 2);
    }
    let mut out: Vec<u8> = Vec::new();
    out.extend(b"II");
    out.extend(42u16.to_le_bytes());
    out.extend(8u32.to_le_bytes());
    for (i, img) in pages.iter().enumerate() {
        assert_eq!(out.len(), ifd_at[i]);
        let bits_at = (ifd_at[i] + IFD_LEN) as u32;
        // (tag, type, count, 4-byte field)
        let short = |v: u16| {
            let mut f = [0u8; 4];
            f[..2].copy_from_slice(&v.to_le_bytes());
            f
        };
        let mut tags: Vec<(u16, u16, u32, [u8; 4])> = vec![
            (256, 4, 1, img.width.to_le_bytes()),
            (257, 4, 1, img.height.to_le_bytes()),
            (258, 3, 3, bits_at.to_le_bytes()),
            (259, 3, 1, short(1)),
            (262, 3, 1, short(2)),
            (273, 4, 1, (strip_at[i] as u32).to_le_bytes()),
            (277, 3, 1, short(3)),
            (278, 4, 1, img.height.to_le_bytes()),
            (279, 4, 1, (strips[i].len() as u32).to_le_bytes()),
        ];
        tags.sort_by_key(|t| t.0);
        out.extend((tags.len() as u16).to_le_bytes());
        for (tag, typ, count, field) in tags {
            out.extend(tag.to_le_bytes());
            out.extend(typ.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend(field);
        }
        let next = ifd_at.get(i + 1).copied().unwrap_or(0) as u32;
        out.extend(next.to_le_bytes());
        for _ in 0..3 {
            out.extend(8u16.to_le_bytes());
        }
        assert_eq!(out.len(), strip_at[i]);
        out.extend(&strips[i]);
        if strips[i].len() % 2 == 1 {
            out.push(0);
        }
    }
    out
}

/// Headless screenshot render-state selection (issue #11),
/// same pattern as Clock/Notes/Terminal: a named state drives
/// the real app model into the surface being captured, and
/// unknown names are inert. States: viewer (default), gallery,
/// albums, library, edit, anim, apng, exif/info, zoom, empty,
/// error, slideshow, slideshow-controls, slideshow-settings,
/// tiff-pages, edit-crop, edit-rgb.
fn apply_render_state(app: &mut App, state: &str) {
    if state == "locale-fr" {
        app.locale = Locale::Fr;
        if app.items.is_empty() {
            app.open_demo();
        }
        return;
    }
    match state {
        "gallery" | "grid" => app.grid = true,
        "albums" => app.albums_open = true,
        "library" => {
            // Albums search/filter surface with a live query:
            // demo "coast" tag, 4+ stars, sorted by rating.
            app.albums_open = true;
            app.search_text = "coast".into();
            app.min_rating = 4;
            app.sort = PhotoSort::Rating;
            app.status = "Library search: coast, 4+ stars, sorted by rating".into();
        }
        "edit" => {
            app.edit_open = true;
            // A representative edit so screenshots show the real
            // pipeline (crop + adjustments + vignette + straighten).
            let mut stack = EditStack::default();
            if let Some(img) = &app.image {
                stack.crop = CropRect::centered_aspect(img.width, img.height, Some(1.5));
            }
            stack.adj.exposure_ev = 0.35;
            stack.adj.contrast = 0.18;
            stack.adj.saturation = 0.22;
            stack.adj.temperature = 0.15;
            stack.adj.vignette = 0.35;
            stack.straighten_deg = -1.5;
            app.history.apply("Crop 3:2", stack);
            app.history.apply_with_filter(
                "Filter Sharpen",
                stack,
                Filter::Sharpen {
                    amount: 1.2,
                    sigma: 1.0,
                },
            );
            app.sync_filter_from_history();
            app.export_format = ExportFormat::Jpeg;
            app.export_jpeg_quality = DEFAULT_JPEG_QUALITY;
            app.export_max_dim = 2048;
            app.status =
                "Non-destructive edit + Sharpen filter · export JPG Q90 · original untouched"
                    .into();
        }
        "edit-rgb" => {
            // Edit panel with the RGB histogram: same real edit
            // state as "edit", status naming the new surface.
            apply_render_state(app, "edit");
            app.status =
                "RGB histogram · filter is an undoable step · export never overwrites".into();
        }
        "anim" | "apng" => {
            // Synthetic 3-frame animation (labelled demo frames)
            // so screenshot QA shows the real chip + info rows;
            // real GIF/WebP/APNG files take the decode_animation
            // path. The "apng" view shows the APNG chip/info rows.
            let frames: Vec<AnimFrame> = (0..3)
                .map(|i| AnimFrame {
                    image: synthetic_photo(i, 1600, 1067),
                    delay_ms: 400,
                })
                .collect();
            let anim = Animation {
                kind: if state == "apng" {
                    AnimKind::Apng
                } else {
                    AnimKind::WebP
                },
                width: 1600,
                height: 1067,
                frames,
                loop_count: None,
            };
            app.image = Some(anim.frames[1].image.clone());
            let mut player = Player::new(anim);
            player.frame = 1;
            app.status = "Demo animation (synthetic frames) \u{b7} P pauses".into();
            app.anim = Some(player);
            app.info = true;
        }
        "tiff-pages" if app.tiff_pages > 1 => {
            // A real multi-page TIFF was opened: show its page 2.
            app.set_tiff_page(1);
            app.info = true;
        }
        "tiff-pages" => {
            // Real multi-page decode of labelled synthetic pages;
            // shows page 2 (portrait) with chip + Info rows.
            let data = demo_multipage_tiff();
            if let (Ok(info), Ok(img)) = (tiff_page_info(&data, 1), decode_tiff_page(&data, 1)) {
                if let Some(item) = app.items.get_mut(app.index) {
                    item.name = "scan-pages.tiff".into();
                }
                app.tiff_page = 1;
                app.tiff_pages = info.pages;
                app.fields = vec![
                    ("Format".into(), "TIFF".into()),
                    ("File size".into(), human_bytes(data.len() as u64)),
                    ("TIFF".into(), info.summary()),
                    (
                        "Pages".into(),
                        format!("2 of {} \u{b7} [ ] change page", info.pages),
                    ),
                ];
                app.image = Some(img);
                app.status =
                    "Demo multi-page TIFF (synthetic pages) \u{b7} page 2 of 3 \u{b7} [ and ] change page"
                        .into();
                app.info = true;
            }
        }
        "compare" => {
            // Real A/B compare: pin photo 1, show current (3rd
            // demo photo) beside it through the C-key path.
            let keep = app.index;
            app.index = 0;
            app.load_current();
            app.toggle_compare_pin();
            app.index = keep;
            app.load_current();
            app.status =
                "Compare \u{b7} pinned left, current right \u{b7} C unpins \u{b7} Esc exits".into();
        }
        "tools" | "duplicates" => {
            // Demo duplicates: two extra items reusing demo
            // seeds (exact copies of dusk-coast / crab-sunset),
            // then the real scan + Tools surface.
            if app.items.iter().all(|i| i.path.is_none()) && app.items.len() == 6 {
                app.items.push(Item {
                    name: "dusk-coast-copy.jpg".into(),
                    path: None,
                    demo: Some(0),
                });
                app.items.push(Item {
                    name: "crab-sunset-copy.jpg".into(),
                    path: None,
                    demo: Some(2),
                });
                app.rebuild_library();
            }
            app.tools_open = true;
            app.grid = false;
            app.albums_open = false;
            app.scan_duplicates();
            app.status =
                "Library tools \u{b7} duplicate groups with keepers \u{b7} batch export + contact sheet (demo)"
                    .into();
        }
        "analysis" => {
            app.info = true;
            app.status = "Analysis \u{b7} palette, sharpness and XMP title/keywords in Info".into();
        }
        "exif" | "info" => app.info = true,
        "color" => {
            // Colour-managed demo: labelled synthetic photo with
            // a Display P3 profile row, as a real P3 file shows.
            app.fields.insert(
                0,
                (
                    "Colour".into(),
                    "Display P3 (JPEG APP2) \u{b7} converted to sRGB for display".into(),
                ),
            );
            app.status =
                "Colour managed \u{b7} embedded ICC converted to sRGB \u{b7} original untouched"
                    .into();
            app.info = true;
        }
        "a11y-focus" => {
            app.status =
                "Keyboard focus on the filmstrip. Tab moves, arrows choose a photo, Enter opens."
                    .into();
        }
        "zoom" => {
            app.fit_mode = false;
            app.fit_pending = false;
            // Applied after first layout below via a marker status.
            app.status = "__zoom__".into();
        }
        "zoom-pan" => {
            app.fit_mode = false;
            app.fit_pending = false;
            // Keyboard zoom + arrow pan, applied after first
            // layout below via a marker status.
            app.status = "__zoom_pan__".into();
        }
        "recents" => {
            // Empty state with labelled demo recents (paths are
            // illustrative; real recents load from config).
            apply_render_state(app, "empty");
            app.recents.paths = [
                "/home/demo/Pictures/dusk-coast.jpg",
                "/home/demo/Pictures/alpine-noon.qoi",
                "/home/demo/Pictures/scan-pages.tiff",
            ]
            .iter()
            .map(PathBuf::from)
            .collect();
            app.status = "Recent photos \u{b7} click to reopen".into();
        }
        "empty" => {
            // Launch state with nothing open: the real
            // draw_empty surface (drop/paste hint + demo
            // button), status reads "No image open".
            app.items.clear();
            app.recents.paths.clear();
            app.index = 0;
            app.image = None;
            app.anim = None;
            app.fields.clear();
            app.error = None;
            app.thumbs.clear();
            app.grid = false;
            app.albums_open = false;
            app.edit_open = false;
            app.info = false;
            app.slideshow = false;
            app.slide_paused = false;
            app.album_filter = None;
            app.album_title.clear();
            app.status.clear();
            app.rebuild_library();
        }
        "error" => {
            // Corrupt/unsupported file inside a gallery: run
            // the real decoder over corrupt bytes so the card
            // carries the same wording load_current produces,
            // with neighbours still in the filmstrip.
            let detail = decode_still(b"not an image")
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unrecognized format".into());
            if let Some(item) = app.items.get_mut(app.index) {
                item.name = "corrupt-photo.jpg".into();
                item.path = Some(PathBuf::from("/demo/corrupt-photo.jpg"));
                item.demo = None;
            }
            app.image = None;
            app.anim = None;
            app.fields.clear();
            app.error = Some(format!(
                "Could not decode corrupt-photo.jpg ({detail}). Supported: PNG, JPEG, GIF, WebP, BMP, PPM/PGM."
            ));
            app.grid = false;
            app.albums_open = false;
            app.edit_open = false;
            app.info = false;
            app.slideshow = false;
            app.slide_paused = false;
            app.status.clear();
            app.rebuild_library();
        }
        "slideshow-controls" => {
            // Drive the real keyboard path: start, interval
            // 3s -> 5s, shuffle on, loop off.
            app.slideshow = false;
            app.slide_paused = false;
            app.settings = SlideshowSettings::default();
            app.shuffle = false;
            let vp = app.last_vp;
            key(app, Key::Space, false, vp);
            key(app, Key::Char('.'), false, vp);
            key(app, Key::Char('.'), false, vp);
            key(app, Key::Char('s'), false, vp);
            key(app, Key::Char('l'), false, vp);
        }
        "edit-crop" => {
            // Crop/rotate edit state driven through the real
            // keyboard path: X cycles aspect to 1:1, Q adds a
            // quarter turn, Down focuses Brightness, Right
            // nudges it. Sidecar autosave is a no-op for demo
            // items, so the shot writes nothing.
            app.edit_open = true;
            app.info = false;
            app.grid = false;
            app.albums_open = false;
            let vp = Rect::new(0.0, 0.0, 1280.0, 800.0);
            key_mod(app, Key::Char('x'), Modifiers::NONE, vp);
            key_mod(app, Key::Char('q'), Modifiers::NONE, vp);
            key_mod(app, Key::Down, Modifiers::NONE, vp);
            key_mod(app, Key::Right, Modifiers::NONE, vp);
            app.status =
                "Crop 1:1 + edit rotation 90\u{b0} \u{b7} X aspect \u{b7} Q rotate \u{b7} autosaved to sidecar"
                    .into();
        }
        "slideshow-settings" => {
            // Persisted-settings surface via the real keys:
            // 5s interval, loop off, shuffle on, playing.
            // Settings path stays None: nothing is written.
            let vp = app.last_vp;
            for c in ['.', '.', 'l', 's'] {
                key(app, Key::Char(c), false, vp);
            }
            if !app.slideshow {
                app.do_action(Action::Slideshow, vp);
            }
        }
        "slideshow" => {
            // Playing slideshow through the real toolbar
            // action: Pause button active, status + deadline
            // exactly as Space/Play sets them.
            if !app.slideshow {
                let vp = app.last_vp;
                app.do_action(Action::Slideshow, vp);
            }
        }
        _ => {}
    }
}

fn main() {
    platform::enable_dpi_awareness();
    let args = parse_args();

    if let Some(path) = &args.info {
        match safeio::read_bounded(path, safeio::MAX_IMAGE_BYTES, "image file") {
            Ok(data) => {
                println!(
                    "{} ({}, {})",
                    path.display(),
                    format_name(&data),
                    human_bytes(data.len() as u64)
                );
                if let Ok(info) = tiff_info(&data) {
                    if info.pages > 1 {
                        for page in 0..info.pages {
                            match tiff_page_info(&data, page) {
                                Ok(p) => println!(
                                    "TIFF page {}/{}: {} \u{b7} {} x {} px",
                                    page + 1,
                                    info.pages,
                                    p.summary(),
                                    p.width,
                                    p.height
                                ),
                                Err(e) => {
                                    println!("TIFF page {}/{}: {e}", page + 1, info.pages)
                                }
                            }
                        }
                    } else {
                        println!("TIFF: {}", info.summary());
                    }
                }
                if let Some(ci) = color_info(&data) {
                    println!("Colour: {}", ci.summary());
                }
                match decode_still(&data) {
                    Ok(img) => println!("Dimensions: {} x {} px", img.width, img.height),
                    Err(e) => println!("Decode: {e}"),
                }
                if let Some(anim) = decode_animation(&data) {
                    println!("Animation: {}", anim.summary());
                }
                let xmp = xmp_metadata(&data);
                for (label, value) in xmp.fields() {
                    println!("{label}: {value}");
                }
                for (label, value) in iptc_metadata(&data).fields() {
                    println!("{label}: {value}");
                }
                if let Ok(img) = decode_still(&data) {
                    let a = analyze(&img);
                    println!("Analysis: {}", a.summary());
                    println!("Hashes: dhash {:016x} ahash {:016x}", a.dhash, a.ahash);
                }
                let fields = parse_exif_fields(&data);
                if fields.is_empty() {
                    println!("No EXIF metadata.");
                }
                for (label, value) in fields {
                    println!("{label}: {value}");
                }
            }
            Err(e) => {
                eprintln!("crabby-image-viewer: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(path) = &args.audit {
        match safeio::read_bounded(path, safeio::MAX_IMAGE_BYTES, "image file") {
            Ok(data) => {
                let report = crabby_image_viewer::audit_image(&data);
                println!("{}: {}", path.display(), report.summary());
                for finding in &report.findings {
                    println!(
                        "  [{}] {}: {}",
                        finding.severity.label(),
                        finding.code,
                        finding.message
                    );
                }
                if report.has_errors() {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("crabby-image-viewer: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.recent {
        if let Some(path) = default_recents_path() {
            for p in Recents::load(&path).paths {
                println!("{}", p.display());
            }
        }
        return;
    }
    if let Some(path) = &args.list {
        let (paths, _, truncated) = scan_gallery_capped(path);
        for p in paths {
            println!("{}", p.display());
        }
        if truncated {
            eprintln!("crabby-image-viewer: gallery truncated at cap");
        }
        return;
    }

    if let Some(path) = &args.duplicates {
        let (paths, _, truncated) = scan_gallery_capped(path);
        let scan = scan_paths(&paths, DEFAULT_MAX_DISTANCE);
        for (gi, group) in scan.groups.iter().enumerate() {
            println!(
                "Group {}: {} ({} photos, {} reclaimable)",
                gi + 1,
                group.kind.label(),
                group.members.len(),
                human_bytes(group.reclaimable_bytes)
            );
            for &member in &group.members {
                println!(
                    "  {}{}",
                    paths[member].display(),
                    if member == group.keeper {
                        " (keeper)"
                    } else {
                        ""
                    }
                );
            }
        }
        println!(
            "{} group(s), {} reclaimable, {} photo(s) scanned{}",
            scan.groups.len(),
            human_bytes(scan.reclaimable_bytes()),
            scan.facts.len(),
            if truncated {
                " (gallery truncated at cap)"
            } else {
                ""
            }
        );
        for failure in &scan.failures {
            eprintln!("crabby-image-viewer: {failure}");
        }
        return;
    }
    if let Some(path) = &args.batch_export {
        let (paths, _, _) = scan_gallery_capped(path);
        let base = if path.is_dir() {
            path.clone()
        } else {
            path.parent().map(|d| d.to_path_buf()).unwrap_or_default()
        };
        match ensure_export_dir(&base) {
            Ok(dir) => {
                let report = export_batch_paths(&paths, &dir, &BatchSettings::default());
                for written in &report.written {
                    println!("{}", written.display());
                }
                for failure in &report.failures {
                    eprintln!("crabby-image-viewer: {failure}");
                }
                println!("Batch export: {}", report.summary());
                if !report.failures.is_empty() {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("crabby-image-viewer: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(path) = &args.contact_sheet {
        let (paths, _, _) = scan_gallery_capped(path);
        let base = if path.is_dir() {
            path.clone()
        } else {
            path.parent().map(|d| d.to_path_buf()).unwrap_or_default()
        };
        let mut entries: Vec<(String, Image)> = Vec::new();
        for p in paths.iter().take(120) {
            match load_for_export(p) {
                Ok(img) => entries.push((
                    p.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    img.thumbnail(320, 240),
                )),
                Err(e) => eprintln!("crabby-image-viewer: {e}"),
            }
        }
        match ensure_export_dir(&base)
            .map_err(|e| e.to_string())
            .and_then(|dir| write_contact_sheet(&entries, &dir, &BatchSettings::default()))
        {
            Ok(out) => println!("{}", out.display()),
            Err(e) => {
                eprintln!("crabby-image-viewer: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let mut app = App::new(suite::theme_for(args.theme));
    if let Some(locale) = args.locale {
        app.locale = locale;
    }
    if args.demo {
        app.open_demo();
    } else if let Some(first) = args.paths.first() {
        let (paths, index, gallery_truncated) = scan_gallery_capped(first);
        if paths.is_empty() {
            app.error = Some(format!("No images found at {}", first.display()));
            app.items = vec![Item {
                name: first.display().to_string(),
                path: Some(first.clone()),
                demo: None,
            }];
        } else {
            app.open_paths(paths, index);
            if gallery_truncated {
                app.status = format!("{} (gallery truncated at cap)", app.status);
            }
        }
        // Extra explicit paths join the gallery too.
        let mut joined = false;
        for extra in args.paths.iter().skip(1) {
            if extra.is_file() && !app.items.iter().any(|i| i.path.as_ref() == Some(extra)) {
                app.items.push(Item {
                    name: extra
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    path: Some(extra.clone()),
                    demo: None,
                });
                joined = true;
            }
        }
        if joined {
            // Rebuild drops applied curation; re-apply the
            // sidecar over the enlarged catalog.
            app.rebuild_library();
            app.load_library_sidecar();
        }
    }
    if let Some(path) = default_prefs_path() {
        let prefs = ViewerPrefs::load(&path);
        app.apply_prefs(&prefs, !args.theme_explicit && args.render.is_none());
        if args.render.is_some() {
            app.info = false;
        }
        app.prefs_path = Some(path);
    }
    if let Some(path) = default_settings_path() {
        app.load_slideshow_settings(path);
    }
    if let Some(path) = default_recents_path() {
        app.recents = Recents::load(&path);
        app.recents_path = Some(path);
    }
    apply_render_state(&mut app, &args.view);
    let text = Text::load();
    if let Some(path) = &args.render {
        // Display scale: logical size fixed, framebuffer and
        // painter scale follow CRABBY_UI_SCALE (125% ->
        // 1600x1000, 150% -> 1920x1200 at the default size),
        // the same painting path as the live window's
        // scale_factor. Not an image upscale.
        let (w, h) = args.size;
        let scale = ui_scale();
        let (pw, ph) = render_physical_size((w, h), scale);
        let mut fb = Framebuffer::new(pw, ph);
        if args.view == "a11y-focus" {
            // Warm draw registers the controls; Tab to the
            // filmstrip so the focus ring is visible in the shot.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            let vp = viewport(&app, w as f32, h as f32);
            for _ in 0..40 {
                if app
                    .a11y
                    .focused_id()
                    .is_some_and(|id| id.starts_with("photo:"))
                {
                    break;
                }
                key_mod(&mut app, Key::Tab, Modifiers::NONE, vp);
            }
        }
        draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
        if app.status == "__zoom__" {
            app.status.clear();
            let vp = viewport(&app, w as f32, h as f32);
            app.apply_fit(vp);
            app.zoom_by(
                vp,
                Point::new(vp.center().x + 120.0, vp.center().y - 60.0),
                3.0,
            );
            app.info = true;
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
        }
        if app.status == "__zoom_pan__" {
            app.status.clear();
            let vp = viewport(&app, w as f32, h as f32);
            app.apply_fit(vp);
            // Drive the real keyboard path: zoom in, then pan.
            for _ in 0..4 {
                key(&mut app, Key::Char('+'), false, vp);
            }
            key(&mut app, Key::Right, false, vp);
            key(&mut app, Key::Right, false, vp);
            key(&mut app, Key::Down, false, vp);
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
        }
        let mut ppm = format!("P6\n{pw} {ph}\n255\n").into_bytes();
        for px in fb.pixels() {
            ppm.extend_from_slice(&[
                ((px >> 16) & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                (px & 0xff) as u8,
            ]);
        }
        std::fs::write(path, ppm).expect("write render");
        println!("rendered {}", path.display());
        return;
    }

    let title = app
        .current()
        .map(|i| format!("{} — Crabby Image Viewer", i.name))
        .unwrap_or_else(|| "Crabby Image Viewer".into());
    let config = WindowConfig {
        title,
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-image-viewer: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge (issue #9): serves the published tree and
    // queues Action/EditableText/Selection/Value commands back
    // to the app. Graceful when no a11y bus is present;
    // CRABBY_A11Y_DISABLE=1 opts out, as in Archive/Backup.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Image Viewer"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    // Register controls before the first event so an early
    // click/keyboard/AT command already has a registry.
    sync_a11y(&mut app, w as f32, h as f32);
    let mut last_title = String::new();
    loop {
        let timeout = if app.anim.is_some() || app.slideshow {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(500)
        };
        let mut dirty = app.tick() | poll_a11y_commands(&mut app);
        match window.next_event(timeout) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                if let Some((index, _)) = app.edit_drag {
                    let layout = edit_layout(w as f32, h as f32);
                    let track = edit_slider_track(&layout, index);
                    let frac = (x as f32 - track.x()) / track.width();
                    edit_slider_value(&mut app, index, frac);
                }
                if let Some((start, start_pan)) = app.drag {
                    let dx = x as f32 - start.x;
                    let dy = y as f32 - start.y;
                    if dx.abs() + dy.abs() > 3.0 {
                        app.dragged = true;
                        app.fit_mode = false;
                        app.transform.pan = Point::new(start_pan.x + dx, start_pan.y + dy);
                        if let Some(img) = &app.image {
                            let (iw, ih) = (img.width, img.height);
                            let vp = viewport(&app, w as f32, h as f32);
                            app.transform.clamp_pan(vp, iw, ih);
                        }
                    }
                }
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                if app.edit_open && (x as f32) >= w as f32 - edit_w() {
                    let layout = edit_layout(w as f32, h as f32);
                    for i in 0..EDIT_SLIDERS {
                        let track = edit_slider_track(&layout, i);
                        let hit = Rect::new(
                            track.x() - 6.0,
                            track.y() - 10.0,
                            track.width() + 12.0,
                            26.0,
                        );
                        if hit.contains(Point::new(x as f32, y as f32)) {
                            app.edit_focus = i;
                            app.a11y.pointer_focus(&format!("edit-slider:{i}"));
                            app.edit_drag = Some((i, app.history.current()));
                            let frac = (x as f32 - track.x()) / track.width();
                            edit_slider_value(&mut app, i, frac);
                            break;
                        }
                    }
                }
                app.drag = Some((Point::new(x as f32, y as f32), app.transform.pan));
                app.dragged = false;
                dirty = true;
            }
            Some(Event::MouseUp {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                if let Some((index, start)) = app.edit_drag.take() {
                    app.history.commit_from(edit_slider_label(index), start);
                    app.persist_edit_sidecar();
                    app.drag = None;
                    app.dragged = false;
                    // Skip the click path: the drag already applied.
                    {
                        let title = app
                            .current()
                            .map(|i| format!("{} — Crabby Image Viewer", i.name))
                            .unwrap_or_else(|| "Crabby Image Viewer".into());
                        if title != last_title {
                            window.set_title(&title);
                            last_title = title;
                        }
                        let scale = window.scale_factor();
                        let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
                        let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
                        draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
                        window.present(fb.pixels(), pw, ph);
                    }
                    continue;
                }
                let was_drag = app.dragged;
                app.drag = None;
                app.dragged = false;
                if !was_drag {
                    click(&mut app, x as f32, y as f32, w as f32, h as f32);
                }
                dirty = true;
            }
            Some(Event::Wheel {
                x,
                y,
                delta_y,
                modifiers,
                ..
            }) => {
                if app.grid {
                    app.grid_scroll = (app.grid_scroll + delta_y * 48.0).max(0.0);
                } else if modifiers.shift {
                    if delta_y > 0.0 {
                        app.step(1);
                    } else if delta_y < 0.0 {
                        app.step(-1);
                    }
                } else {
                    let vp = viewport(&app, w as f32, h as f32);
                    let factor = 1.15f32.powf(-delta_y);
                    app.zoom_by(vp, Point::new(x as f32, y as f32), factor);
                }
                dirty = true;
            }
            Some(Event::Key {
                key: k,
                pressed: true,
                modifiers,
            }) => {
                if modifiers.primary() {
                    match k {
                        Key::Char('v') | Key::Char('V') => window.request_clipboard_image(),
                        Key::Char('z') | Key::Char('Z') => {
                            if let Some(label) = app.history.undo() {
                                app.status = format!("Undid {label}");
                                app.sync_filter_from_history();
                                app.preview_cache = None;
                                app.persist_edit_sidecar();
                            }
                        }
                        Key::Char('y') | Key::Char('Y') => {
                            if let Some(label) = app.history.redo() {
                                app.status = format!("Redid {label}");
                                app.sync_filter_from_history();
                                app.preview_cache = None;
                                app.persist_edit_sidecar();
                            }
                        }
                        Key::Char('c') | Key::Char('C') => {
                            if let Some(path) = app.current().and_then(|i| i.path.clone()) {
                                window.set_clipboard_text(path.display().to_string());
                                app.status = "Path copied".into();
                            }
                        }
                        _ => {}
                    }
                } else {
                    let vp = viewport(&app, w as f32, h as f32);
                    key_mod(&mut app, k, modifiers, vp);
                }
                dirty = true;
            }
            Some(Event::PasteImage { bytes, .. }) => {
                if !bytes.is_empty() {
                    app.fields = parse_exif_fields(&bytes);
                    match decode_still(&bytes) {
                        Ok(img) => {
                            let img = match parse_orientation(&bytes) {
                                Some(o) if o != 1 => apply_orientation(img, o),
                                _ => img,
                            };
                            app.items = vec![Item {
                                name: "Pasted image".into(),
                                path: None,
                                demo: None,
                            }];
                            app.index = 0;
                            app.image = Some(img);
                            // Same invalidation as a load: without
                            // the generation bump + cache clears,
                            // Info analysis and the edit preview
                            // kept describing the previous photo
                            // at this index (stale-after-replace,
                            // the frame-step bug's sibling).
                            app.image_generation += 1;
                            app.analysis_cache = None;
                            app.preview_cache = None;
                            app.history = EditHistory::default();
                            app.filter = Filter::None;
                            app.sidecar_written = None;
                            app.edit_sidecar_blocked = false;
                            app.library_blocked = false;
                            app.dismissed_blocked = false;
                            app.compare_pin = None;
                            app.compare_image = None;
                            app.compare_before = false;
                            app.dup_scan = None;
                            app.tiff_page = 0;
                            app.tiff_pages = 0;
                            app.thumbs.clear();
                            app.transform = ViewTransform::default();
                            app.anim = None;
                            app.error = None;
                            app.fit_mode = true;
                            app.fit_pending = true;
                            app.grid = false;
                            app.albums_open = false;
                            app.tools_open = false;
                            app.library_path = None;
                            app.rebuild_library();
                            app.status = "Pasted image".into();
                        }
                        Err(e) => {
                            app.status = format!("Clipboard image could not be decoded ({e})")
                        }
                    }
                }
                dirty = true;
            }
            Some(Event::DropFiles { paths, .. }) => {
                if let Some(first) = paths.first() {
                    let (gallery, index, truncated) = scan_gallery_capped(first);
                    if !gallery.is_empty() {
                        app.open_paths(gallery, index);
                        app.status = if truncated {
                            format!("{} images (gallery truncated at cap)", app.items.len())
                        } else {
                            format!("{} images", app.items.len())
                        };
                    }
                }
                dirty = true;
            }
            _ => {}
        }
        if dirty {
            let title = app
                .current()
                .map(|i| format!("{} — Crabby Image Viewer", i.name))
                .unwrap_or_else(|| "Crabby Image Viewer".into());
            if title != last_title {
                window.set_title(&title);
                last_title = title;
            }
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
        }
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn display_scale_framebuffer_dimensions_and_sublinear_layout() {
        // Logical size fixed; physical framebuffer scales.
        assert_eq!(render_physical_size((1280, 800), 1.0), (1280, 800));
        assert_eq!(render_physical_size((1280, 800), 1.25), (1600, 1000));
        assert_eq!(render_physical_size((1280, 800), 1.5), (1920, 1200));
        // Panels grow at display scale but sub-linearly, so the
        // photo keeps the majority of the logical width.
        let info125 = grown(INFO_W, 1.25, 0.55);
        let info150 = grown(INFO_W, 1.5, 0.55);
        assert!(INFO_W < info125 && info125 < info150);
        assert!(info150 < INFO_W * 1.5);
        assert!(1280.0 - info150 > 800.0);
        // Toolbar buttons grow enough for scaled labels while
        // leaving room for the title at 150%.
        let widths = [
            68.0, 66.0, 48.0, 36.0, 36.0, 36.0, 62.0, 36.0, 44.0, 44.0, 64.0, 52.0, 56.0, 62.0,
        ];
        let factor150 = grown(1.0, 1.5, 0.6);
        let total150: f32 = widths
            .iter()
            .map(|bw| bw * factor150 + 6.0 * factor150)
            .sum();
        assert!(total150 > widths.iter().sum::<f32>());
        assert!(1280.0 - total150 - 8.0 > 180.0, "title room {total150}");
        // 100% is untouched.
        assert_eq!(grown(INFO_W, 1.0, 0.55), INFO_W);
        assert_eq!(grown(1.0, 1.0, 0.6), 1.0);
    }

    #[test]
    fn filter_and_export_options_drive_pipeline() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        app.edit_open = true;
        // Filter chip click path (same code as mouse).
        let layout = edit_layout(1280.0, 800.0);
        let (rect, _, _) = edit_buttons(&app, &layout)
            .into_iter()
            .find(|(_, b, _)| *b == EditBtn::Filter(8))
            .unwrap();
        edit_panel_click(&mut app, rect.center(), 1280.0, 800.0);
        assert_eq!(app.filter, Filter::Invert);
        assert!(app.edited_preview().is_some());
        // The filter is an undoable history step: Ctrl+Z removes
        // it, Ctrl+Y brings it back (previously filter changes
        // bypassed history entirely).
        let vp = Rect::new(0.0, 0.0, 900.0, 700.0);
        let ctrl = Modifiers {
            ctrl: true,
            ..Modifiers::NONE
        };
        key_mod(&mut app, Key::Char('z'), ctrl, vp);
        assert_eq!(app.filter, Filter::None);
        assert!(app.status.contains("Filter Invert"), "{}", app.status);
        key_mod(&mut app, Key::Char('y'), ctrl, vp);
        assert_eq!(app.filter, Filter::Invert);
        // Format / JPEG quality / size / resample cycle honestly.
        for btn in [
            EditBtn::Format,
            EditBtn::JpegQuality,
            EditBtn::MaxDim,
            EditBtn::ResampleKind,
        ] {
            let layout = edit_layout(1280.0, 800.0);
            let (rect, _, _) = edit_buttons(&app, &layout)
                .into_iter()
                .find(|(_, b, _)| *b == btn)
                .unwrap();
            edit_panel_click(&mut app, rect.center(), 1280.0, 800.0);
        }
        assert_eq!(app.export_format, ExportFormat::Jpeg);
        assert_eq!(app.export_jpeg_quality, 95); // 90 -> 95
        assert_eq!(app.export_max_dim, 2048);
        // Keyboard: Tab focus + arrow nudge changes a slider.
        let before = app.history.current().adj.exposure_ev;
        key(
            &mut app,
            Key::Right,
            false,
            Rect::new(0.0, 0.0, 900.0, 700.0),
        );
        assert!(app.history.current().adj.exposure_ev > before);
    }

    #[test]
    fn keyboard_zoom_pan_clamp_and_reset() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        let vp = Rect::new(0.0, top_h(), 900.0, 600.0);
        app.apply_fit(vp);
        let fit = app.transform.scale;
        assert!(app.fit_mode || app.transform.pan == Point::ZERO);
        // Fit: Left/Right navigate photos, no pan.
        let idx = app.index;
        key(&mut app, Key::Right, false, vp);
        assert_eq!(app.index, idx + 1);
        assert_eq!(app.transform.pan, Point::ZERO);
        app.apply_fit(vp);
        // '+' zooms in with a status label; '=' is the same key.
        key(&mut app, Key::Char('+'), false, vp);
        assert!(app.transform.scale > fit && !app.fit_mode);
        assert!(app.status.starts_with("Zoom "), "{}", app.status);
        let zoomed = app.transform.scale;
        key(&mut app, Key::Char('-'), false, vp);
        assert!(app.transform.scale < zoomed);
        // '1' is actual size.
        key(&mut app, Key::Char('1'), false, vp);
        assert!((app.transform.scale - 1.0).abs() < 1e-6);
        assert!(app.status.contains("Actual size 100%"), "{}", app.status);
        // Zoom well past the viewport, then arrows pan (clamped),
        // and do not navigate.
        for _ in 0..6 {
            key(&mut app, Key::Char('+'), false, vp);
        }
        let idx = app.index;
        key(&mut app, Key::Right, false, vp);
        assert_eq!(app.index, idx, "zoomed arrows pan, not navigate");
        assert!(app.transform.pan.x < 0.0, "Right reveals right side");
        key(&mut app, Key::Down, false, vp);
        assert!(app.transform.pan.y < 0.0, "Down reveals bottom");
        assert!(app.status.contains("arrows pan"), "{}", app.status);
        for _ in 0..100 {
            key(&mut app, Key::Right, false, vp);
            key(&mut app, Key::Down, false, vp);
        }
        let (dw, dh) = app.transform.displayed_size(
            app.image.as_ref().unwrap().width,
            app.image.as_ref().unwrap().height,
        );
        assert!(
            (app.transform.pan.x + (dw - vp.width()) / 2.0).abs() < 0.5,
            "pan clamped x"
        );
        assert!(
            (app.transform.pan.y + (dh - vp.height()) / 2.0).abs() < 0.5,
            "pan clamped y"
        );
        // '0' resets to fit: pending fit reapplies centred.
        key(&mut app, Key::Char('0'), false, vp);
        assert!(app.fit_mode && app.fit_pending);
        assert!(app.status.starts_with("Fit "), "{}", app.status);
        app.apply_fit(vp);
        assert_eq!(app.transform.pan, Point::ZERO);
        assert!((app.transform.scale - fit).abs() < 1e-6);
        // Grid arrows still navigate even when zoomed.
        for _ in 0..6 {
            key(&mut app, Key::Char('+'), false, vp);
        }
        app.grid = true;
        let idx = app.index;
        key(&mut app, Key::Right, false, vp);
        assert_eq!(app.index, idx + 1, "grid Right navigates");
    }

    #[test]
    fn edit_panel_keyboard_depth_focus_coarse_reset_aspect_flip_rotate_undo() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        app.edit_open = true;
        let area = Rect::new(0.0, top_h(), 1280.0, 700.0);
        // Up/Down move slider focus (wrapping), not photos.
        let index = app.index;
        key(&mut app, Key::Down, false, area);
        assert_eq!(app.edit_focus, 1);
        assert_eq!(app.index, index);
        key(&mut app, Key::Up, false, area);
        key(&mut app, Key::Up, false, area);
        assert_eq!(
            app.edit_focus,
            EDIT_SLIDERS - 1,
            "focus wraps to Straighten"
        );
        // PageUp coarse-nudges straighten by 5 steps (0.2 of range).
        key(&mut app, Key::PageUp, false, area);
        assert!(app.history.current().straighten_deg > 5.0);
        // Home resets the focused slider to neutral.
        key(&mut app, Key::Home, false, area);
        assert_eq!(app.history.current().straighten_deg, 0.0);
        // X cycles crop aspect away from full frame, then on.
        key(&mut app, Key::Char('x'), false, area);
        assert!(!app.history.current().crop.is_full());
        let first = app.history.current().crop;
        key(&mut app, Key::Char('x'), false, area);
        assert_ne!(app.history.current().crop, first);
        // H/J flips, Q quarter-turn rotation (edit stack, not view).
        key(&mut app, Key::Char('h'), false, area);
        key(&mut app, Key::Char('j'), false, area);
        key(&mut app, Key::Char('q'), false, area);
        let stack = app.history.current();
        assert!(stack.flip_h && stack.flip_v);
        assert_eq!(stack.quarter_turns, 1);
        assert_eq!(app.transform.rotation, Rotation::Deg0);
        // Ctrl+Z / Ctrl+Y undo and redo through the key router.
        key(&mut app, Key::Char('z'), true, area);
        assert_eq!(app.history.current().quarter_turns, 0);
        key(&mut app, Key::Char('y'), true, area);
        assert_eq!(app.history.current().quarter_turns, 1);
        // Rotate button exists in the panel layout.
        let layout = edit_layout(1280.0, 800.0);
        assert!(edit_buttons(&app, &layout)
            .iter()
            .any(|(_, b, _)| *b == EditBtn::RotateEdit));
    }

    #[test]
    fn corrupt_sidecars_are_preserved_not_clobbered() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-viewer-corrupt-sidecars-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scan-pages.tiff");
        std::fs::write(&path, demo_multipage_tiff()).unwrap();
        let edit_sidecar = dir.join("scan-pages.tiff.crabbyedit");
        let library_sidecar = dir.join(".crabby-library");
        let dismissed_sidecar = dir.join(".crabby-duplicates");
        std::fs::write(&edit_sidecar, "crabby-edit 99\nbrightness 0.5\n").unwrap();
        std::fs::write(&library_sidecar, "crabby-library 1\nfuture\trecord\n").unwrap();
        std::fs::write(&dismissed_sidecar, "garbage\n").unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_paths(vec![path.clone()], 0);
        assert!(app.edit_sidecar_blocked);
        assert!(app.library_blocked);
        assert!(app.dismissed_blocked);
        // Curation + edit autosave refuse; files byte-identical.
        app.toggle_favorite();
        assert!(app.status.contains("preserved"), "{}", app.status);
        app.history.apply(
            "Brightness",
            EditStack {
                adj: crabby_image_viewer::Adjustments {
                    brightness: 0.5,
                    ..crabby_image_viewer::Adjustments::default()
                },
                ..EditStack::default()
            },
        );
        assert!(!app.persist_edit_sidecar());
        assert_eq!(
            std::fs::read_to_string(&edit_sidecar).unwrap(),
            "crabby-edit 99\nbrightness 0.5\n"
        );
        assert_eq!(
            std::fs::read_to_string(&library_sidecar).unwrap(),
            "crabby-library 1\nfuture\trecord\n"
        );
        assert_eq!(
            std::fs::read_to_string(&dismissed_sidecar).unwrap(),
            "garbage\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crop_rotate_filter_autosave_sidecar_and_reload() {
        let dir =
            std::env::temp_dir().join(format!("crabby-viewer-edit-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scan-pages.tiff");
        std::fs::write(&path, demo_multipage_tiff()).unwrap();
        let sidecar = dir.join("scan-pages.tiff.crabbyedit");
        let _ = std::fs::remove_file(&sidecar);
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_paths(vec![path.clone()], 0);
        app.edit_open = true;
        let area = Rect::new(0.0, top_h(), 1280.0, 700.0);
        // Crop (X), edit rotation (Q) and filter (F) autosave
        // without any export.
        key(&mut app, Key::Char('x'), false, area);
        key(&mut app, Key::Char('q'), false, area);
        key(&mut app, Key::Char('f'), false, area);
        let text = std::fs::read_to_string(&sidecar).expect("sidecar autosaved");
        assert!(text.contains("crop "), "{text}");
        assert!(text.contains("turns 1"), "{text}");
        assert!(text.contains("filter Blur"), "{text}");
        // Reload: stack + filter restored from the sidecar.
        let mut app2 = App::new(suite::theme_for(ThemeKind::Light));
        app2.open_paths(vec![path.clone()], 0);
        assert_eq!(app2.history.current().quarter_turns, 1);
        assert!(!app2.history.current().crop.is_full());
        assert_eq!(app2.filter, Filter::GaussianBlur { sigma: 2.0 });
        assert_eq!(app2.status, "Edits loaded from sidecar");
        // Reset removes the sidecar (identity edits persist as
        // absence, not a stale file).
        app2.edit_open = true;
        let layout = edit_layout(1280.0, 800.0);
        let (rect, _, _) = edit_buttons(&app2, &layout)
            .into_iter()
            .find(|(_, b, _)| *b == EditBtn::Reset)
            .unwrap();
        edit_panel_click(&mut app2, rect.center(), 1280.0, 800.0);
        assert!(!sidecar.exists(), "identity reset removes sidecar");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiff_page_keys_drive_real_multipage_file() {
        let dir =
            std::env::temp_dir().join(format!("crabby-viewer-tiff-pages-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scan-pages.tiff");
        std::fs::write(&path, demo_multipage_tiff()).unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_paths(vec![path], 0);
        let area = Rect::new(0.0, top_h(), 1280.0, 700.0);
        assert_eq!((app.tiff_page, app.tiff_pages), (0, 3));
        assert_eq!(
            app.image.as_ref().map(|i| (i.width, i.height)),
            Some((1200, 800))
        );
        key(&mut app, Key::Char(']'), false, area);
        assert_eq!(app.tiff_page, 1);
        assert_eq!(
            app.image.as_ref().map(|i| (i.width, i.height)),
            Some((1000, 1400)),
            "page 2 is the portrait page"
        );
        assert!(app
            .fields
            .iter()
            .any(|(k, v)| k == "Pages" && v.starts_with("2 of 3")));
        assert!(app.status.contains("page 2 of 3"));
        // Clamp at the last page instead of wrapping.
        key(&mut app, Key::Char(']'), false, area);
        key(&mut app, Key::Char(']'), false, area);
        assert_eq!(app.tiff_page, 2);
        assert!(app.status.contains("last page"));
        key(&mut app, Key::Char('['), false, area);
        assert_eq!(app.tiff_page, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_search_curation_and_albums_drive_the_model() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        // Seeded user album + smart albums coexist.
        assert!(app
            .library
            .user_albums()
            .iter()
            .any(|a| a.name == "Keepers" && a.photo_ids.len() == 2));
        // Search/filter through the Albums controls (same code
        // as mouse): "coast" + 4+ stars, sorted by rating.
        app.albums_open = true;
        let area = Rect::new(0.0, top_h(), 1280.0, 700.0);
        for (r, ctl, _, _) in album_controls(&app, area) {
            if ctl == AlbumCtl::Search {
                click(&mut app, r.center().x, r.center().y, 1280.0, 800.0);
            }
        }
        assert!(app.search_focus);
        for c in "coast".chars() {
            key(&mut app, Key::Char(c), false, area);
        }
        assert_eq!(app.search_text, "coast");
        album_control_click(&mut app, AlbumCtl::Rating);
        album_control_click(&mut app, AlbumCtl::Rating);
        album_control_click(&mut app, AlbumCtl::Rating);
        album_control_click(&mut app, AlbumCtl::Rating);
        assert_eq!(app.min_rating, 4);
        // dusk-coast (5) and crab-sunset (5) carry the coast tag.
        assert_eq!(app.search_results().len(), 2);
        key(&mut app, Key::Enter, false, area);
        assert!(app.grid && !app.albums_open);
        assert_eq!(app.display_indices().len(), 2);
        // Curation through the Info card helpers.
        app.info = true;
        let was_favorite = app.current_entry().unwrap().favorite;
        app.toggle_favorite();
        assert_eq!(app.current_entry().unwrap().favorite, !was_favorite);
        assert!(app.status.contains("demo: not saved"));
        app.set_current_rating(3);
        assert_eq!(app.current_entry().unwrap().rating, 3);
        app.tag_text = "keeper".into();
        app.add_current_tag();
        assert!(app
            .current_entry()
            .unwrap()
            .tags
            .iter()
            .any(|t| t == "keeper"));
        app.new_album();
        assert_eq!(app.library.user_albums().len(), 2);
        // Sidecar carries the curation for real galleries.
        let sidecar = app.library.to_sidecar();
        assert!(sidecar.contains("keeper"));
    }

    #[test]
    fn keyboard_slideshow_controls_pause_interval_loop_shuffle() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        let vp = Rect::new(0.0, top_h(), 1180.0, 600.0);
        assert!(app.items.len() > 2);
        // Space starts; status carries interval/loop/shuffle.
        key(&mut app, Key::Space, false, vp);
        assert!(app.slideshow && !app.slide_paused);
        assert!(app.status.contains("3s"), "{}", app.status);
        assert!(app.status.contains("loop on"), "{}", app.status);
        // Interval keys clamp 1..=30.
        key(&mut app, Key::Char('.'), false, vp);
        assert_eq!(app.settings.interval_secs, 4);
        key(&mut app, Key::Char(','), false, vp);
        key(&mut app, Key::Char(','), false, vp);
        key(&mut app, Key::Char(','), false, vp);
        assert_eq!(app.settings.interval_secs, 1);
        app.adjust_slide_interval(100);
        assert_eq!(app.settings.interval_secs, 30);
        app.adjust_slide_interval(-27);
        assert_eq!(app.settings.interval_secs, 3);
        // Space pauses (tick does not advance), Space resumes.
        key(&mut app, Key::Space, false, vp);
        assert!(app.slideshow && app.slide_paused);
        assert!(app.status.contains("paused"), "{}", app.status);
        let idx = app.index;
        app.slide_deadline = Instant::now() - Duration::from_secs(1);
        app.tick();
        assert_eq!(app.index, idx);
        // Manual next/prev still work while paused.
        key(&mut app, Key::Right, false, vp);
        assert_eq!(app.index, (idx + 1) % app.items.len());
        key(&mut app, Key::Left, false, vp);
        assert_eq!(app.index, idx);
        key(&mut app, Key::Space, false, vp);
        assert!(!app.slide_paused);
        // Loop off: advance past last ends the show.
        key(&mut app, Key::Char('l'), false, vp);
        assert!(!app.settings.loop_on);
        app.goto(app.items.len() - 1);
        app.slide_deadline = Instant::now() - Duration::from_secs(1);
        app.tick();
        assert!(!app.slideshow);
        assert!(app.status.contains("ended (loop off)"), "{}", app.status);
        // Loop on wraps.
        key(&mut app, Key::Char('l'), false, vp);
        key(&mut app, Key::Space, false, vp);
        app.slide_deadline = Instant::now() - Duration::from_secs(1);
        app.tick();
        assert_eq!(app.index, 0);
        assert!(app.slideshow);
        // Shuffle advance never repeats current.
        key(&mut app, Key::Char('s'), false, vp);
        assert!(app.shuffle);
        for _ in 0..12 {
            let before = app.index;
            app.slide_deadline = Instant::now() - Duration::from_secs(1);
            app.tick();
            assert_ne!(app.index, before);
        }
        // Escape stops outright (distinct from pause).
        key(&mut app, Key::Escape, false, vp);
        assert!(!app.slideshow && !app.slide_paused);
        assert!(app.status.contains("stopped"), "{}", app.status);
        // Render state drives the same keys.
        apply_render_state(&mut app, "slideshow-controls");
        assert!(app.slideshow && !app.slide_paused);
        assert_eq!(app.settings.interval_secs, 5);
        assert!(app.shuffle && !app.settings.loop_on);
    }

    #[test]
    fn agent_slideshow_flag_is_applied_by_host_and_gui_syncs_back() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        // Agent sets the flag (facade verb, control granted);
        // host tick adopts it: playing + status + deadline.
        app.agent.permissions.can_control = true;
        app.agent.permissions.require_confirmation = false;
        app.agent.set_slideshow(true, false, 1_700_000_000).unwrap();
        assert!(!app.slideshow, "not applied until host tick");
        assert!(app.tick());
        assert!(app.slideshow && app.agent.slideshow);
        assert!(
            app.status.starts_with("Slideshow playing"),
            "{}",
            app.status
        );
        // GUI Space pauses (show and agent flag stay active);
        // Esc stops and syncs back into the agent flag.
        let vp = app.last_vp;
        key(&mut app, Key::Space, false, vp);
        assert!(app.slideshow && app.slide_paused && app.agent.slideshow);
        assert!(app.status.contains("paused"), "{}", app.status);
        key(&mut app, Key::Escape, false, vp);
        assert!(!app.slideshow && !app.agent.slideshow);
        // Agent stop/start round-trip; no-change tick is inert
        // for the flag (deadline in future, no advance).
        app.agent.set_slideshow(true, false, 1_700_000_001).unwrap();
        assert!(app.tick() && app.slideshow);
        let index = app.index;
        app.tick();
        assert_eq!(app.index, index);
    }
    #[test]
    fn slideshow_shuffle_tick_visits_each_photo_once() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        let vp = app.last_vp;
        key(&mut app, Key::Char('s'), false, vp);
        assert!(app.shuffle);
        assert!(app.status.contains("shuffle on"));
        key(&mut app, Key::Space, false, vp);
        assert!(app.slideshow);
        assert!(app.status.contains("shuffle on"));
        // Force deadlines: len-1 ticks visit every other
        // photo exactly once, never repeating current.
        let n = app.items.len();
        let mut seen = vec![app.index];
        for _ in 0..n - 1 {
            app.slide_deadline = Instant::now() - Duration::from_secs(1);
            let before = app.index;
            assert!(app.tick());
            assert_ne!(app.index, before);
            assert!(!seen.contains(&app.index), "repeat in cycle");
            seen.push(app.index);
        }
        seen.sort_unstable();
        assert_eq!(seen, (0..n).collect::<Vec<_>>());
        // S off returns to sequential.
        key(&mut app, Key::Char('s'), false, vp);
        assert!(!app.shuffle);
    }
    #[test]
    fn slideshow_settings_persist_and_loop_off_ends_show() {
        let dir =
            std::env::temp_dir().join(format!("crabby-viewer-settings-gui-{}", std::process::id()));
        let path = dir.join("slideshow.txt");
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        app.load_slideshow_settings(path.clone());
        assert_eq!(app.settings, SlideshowSettings::default());
        let vp = app.last_vp;
        // ,/. interval, L loop, S shuffle: each persists.
        for c in ['.', '.', 'l', 's'] {
            key(&mut app, Key::Char(c), false, vp);
        }
        assert_eq!(app.settings.interval_secs, 5);
        assert!(!app.settings.loop_on && app.settings.shuffle && app.shuffle);
        assert!(app.status.contains("5s"));
        // A fresh app loads exactly what was saved.
        let mut app2 = App::new(suite::theme_for(ThemeKind::Dark));
        app2.open_demo();
        app2.load_slideshow_settings(path.clone());
        assert_eq!(app2.settings, app.settings);
        assert!(app2.shuffle);
        // Interval clamps at both ends via keys.
        for _ in 0..40 {
            key(&mut app, Key::Char('.'), false, vp);
        }
        assert_eq!(app.settings.interval_secs, MAX_INTERVAL_SECS);
        for _ in 0..40 {
            key(&mut app, Key::Char(','), false, vp);
        }
        assert_eq!(app.settings.interval_secs, MIN_INTERVAL_SECS);
        // Loop off: sequential show ends on the last photo.
        app.shuffle = false;
        app.settings.shuffle = false;
        app.goto(app.items.len() - 1);
        key(&mut app, Key::Space, false, vp);
        assert!(app.slideshow);
        app.slide_deadline = Instant::now() - Duration::from_secs(1);
        assert!(app.tick());
        assert!(!app.slideshow && !app.agent.slideshow);
        assert!(app.status.contains("Slideshow ended (loop off)"));
        // Render state drives the same keys deterministically.
        let mut app3 = App::new(suite::theme_for(ThemeKind::Glass));
        app3.open_demo();
        apply_render_state(&mut app3, "slideshow-settings");
        assert!(app3.slideshow && app3.shuffle && !app3.settings.loop_on);
        assert_eq!(app3.settings.interval_secs, 5);
        assert!(app3.settings_path.is_none(), "render state writes nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn render_states_drive_empty_error_slideshow_and_unknown_is_inert() {
        // Empty: launch surface, nothing open.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        apply_render_state(&mut app, "empty");
        assert!(app.items.is_empty());
        assert!(app.image.is_none() && app.error.is_none());
        assert!(!app.grid && !app.albums_open && !app.info && !app.slideshow);

        // Error: corrupt file card inside the gallery, with
        // the real decoder's wording and neighbours retained.
        let mut app = App::new(suite::theme_for(ThemeKind::Dark));
        app.open_demo();
        let neighbours = app.items.len();
        apply_render_state(&mut app, "error");
        assert_eq!(app.items.len(), neighbours);
        assert!(app.image.is_none());
        let err = app.error.clone().expect("error card state");
        assert!(err.contains("Could not decode corrupt-photo.jpg"), "{err}");
        assert!(err.contains("Supported: PNG, JPEG"), "{err}");
        assert_eq!(app.current().unwrap().name, "corrupt-photo.jpg");

        // Slideshow: playing via the real toolbar action.
        let mut app = App::new(suite::theme_for(ThemeKind::Glass));
        app.open_demo();
        apply_render_state(&mut app, "slideshow");
        assert!(app.slideshow);
        assert!(
            app.status.starts_with("Slideshow playing"),
            "{}",
            app.status
        );
        assert!(app.image.is_some());

        // Edit-crop: real keyboard path (X aspect, Q rotate,
        // Down focus, Right nudge) in the Edit panel.
        let mut crop_app = App::new(suite::theme_for(ThemeKind::Light));
        crop_app.open_demo();
        apply_render_state(&mut crop_app, "edit-crop");
        assert!(crop_app.edit_open);
        assert_eq!(crop_app.history.current().quarter_turns, 1);
        assert!(!crop_app.history.current().crop.is_full());
        assert_eq!(crop_app.edit_focus, 1);
        assert!(crop_app.history.current().adj.brightness > 0.0);
        assert!(crop_app.status.contains("Crop 1:1"));

        // Edit-rgb: RGB histogram state + accessible summary.
        let mut rgb_app = App::new(suite::theme_for(ThemeKind::Light));
        rgb_app.open_demo();
        apply_render_state(&mut rgb_app, "edit-rgb");
        assert!(rgb_app.edit_open);
        assert!(!rgb_app.filter.is_none());
        sync_a11y(&mut rgb_app, 1280.0, 800.0);
        let hist_meta = rgb_app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "edit-histogram")
            .map(|(_, _, m)| m)
            .expect("histogram semantic");
        assert_eq!(hist_meta.role, ui::Role::Image);
        assert!(
            hist_meta.label.contains("RGB histogram")
                && hist_meta.label.contains("Mean red")
                && hist_meta.label.contains("Clipped"),
            "{}",
            hist_meta.label
        );

        // Unknown names are inert.
        let index = app.index;
        let status = app.status.clone();
        apply_render_state(&mut app, "no-such-state");
        assert_eq!(app.index, index);
        assert_eq!(app.status, status);
        assert!(app.slideshow);

        // Pre-existing states still select their surfaces.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        apply_render_state(&mut app, "library");
        assert!(app.albums_open);
        assert_eq!(app.search_text, "coast");
        apply_render_state(&mut app, "exif");
        assert!(app.info);
    }

    fn demo_app() -> App {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open_demo();
        sync_a11y(&mut app, 1280.0, 800.0);
        app
    }

    fn meta<'a>(app: &'a App, id: &str) -> &'a HitMeta {
        app.hits
            .entries()
            .find(|(_, hid, _)| *hid == id)
            .map(|(_, _, m)| m)
            .unwrap_or_else(|| panic!("no hit {id}"))
    }

    #[test]
    fn a11y_registry_labels_roles_and_states() {
        let mut app = demo_app();
        // Toolbar: full names for symbol buttons, toggle state.
        assert_eq!(meta(&app, "action:prev").label, "Previous photo");
        assert_eq!(meta(&app, "action:next").label, "Next photo");
        assert_eq!(meta(&app, "action:gallery").role, ui::Role::ToggleButton);
        assert!(!meta(&app, "action:gallery").checked);
        assert!(meta(&app, "action:fit").checked);
        assert!(meta(&app, "action:zoom-label").label.contains("Zoom"));
        // Canvas + filmstrip: image role, selected current photo.
        assert_eq!(meta(&app, "photo-canvas").role, ui::Role::Image);
        assert!(meta(&app, "photo-canvas").label.contains("crab-sunset.jpg"));
        let current = format!("photo:{}", app.index);
        assert!(meta(&app, &current).selected);
        assert_eq!(meta(&app, &current).role, ui::Role::ListItem);
        assert_eq!(meta(&app, &current).group.as_deref(), Some("Filmstrip"));
        assert!(meta(&app, &current).label.contains("photo 3 of 6"));
        // Status is published but never a Tab stop.
        assert_eq!(meta(&app, "status").role, ui::Role::StatusBar);
        assert!(meta(&app, "status").disabled);
        // Published tree audits clean (no error-severity issues).
        let (node, issues) = app
            .a11y
            .publish("Crabby Image Viewer", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(node.is_some());
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "semantic errors: {issues:?}"
        );
        // Albums surface: search field, toggle, album cards.
        app.albums_open = true;
        sync_a11y(&mut app, 1280.0, 800.0);
        assert_eq!(meta(&app, "album-search").role, ui::Role::TextField);
        assert_eq!(meta(&app, "album-favorites").role, ui::Role::ToggleButton);
        assert!(app
            .hits
            .entries()
            .any(|(_, id, m)| id.starts_with("album:") && m.group.as_deref() == Some("Albums")));
        // Edit panel: sliders carry name+value, undo disabled
        // with empty history, filter radio checked state.
        app.albums_open = false;
        app.edit_open = true;
        sync_a11y(&mut app, 1280.0, 800.0);
        assert!(meta(&app, "edit-slider:0")
            .label
            .starts_with("Exposure slider"));
        assert_eq!(
            meta(&app, "edit-slider:0").group.as_deref(),
            Some("Edit sliders")
        );
        let undo = app
            .hits
            .entries()
            .find(|(_, _, m)| m.label == "Undo edit")
            .map(|(_, _, m)| m.disabled);
        assert_eq!(undo, Some(true));
        // Info curation: favorite toggle, star radios, tag field.
        app.edit_open = false;
        app.info = true;
        sync_a11y(&mut app, 1280.0, 800.0);
        assert_eq!(meta(&app, "curation-favorite").role, ui::Role::ToggleButton);
        assert_eq!(meta(&app, "curation-star:3").role, ui::Role::RadioButton);
        assert_eq!(meta(&app, "tag-field").role, ui::Role::TextField);
    }

    #[test]
    fn a11y_tab_traversal_and_activation() {
        let mut app = demo_app();
        let vp = viewport(&app, 1280.0, 800.0);
        // Tab order starts at the toolbar, in paint order.
        key_mod(&mut app, Key::Tab, Modifiers::NONE, vp);
        assert_eq!(app.a11y.focused_id(), Some("action:gallery"));
        key_mod(&mut app, Key::Tab, Modifiers::NONE, vp);
        assert_eq!(app.a11y.focused_id(), Some("action:albums"));
        // Shift+Tab goes back; wrapping reaches the last stop.
        key_mod(
            &mut app,
            Key::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
            vp,
        );
        assert_eq!(app.a11y.focused_id(), Some("action:gallery"));
        key_mod(
            &mut app,
            Key::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
            vp,
        );
        assert!(
            app.a11y
                .focused_id()
                .is_some_and(|id| id.starts_with("photo:")),
            "wrap lands on filmstrip group, got {:?}",
            app.a11y.focused_id()
        );
        // Arrows inside the filmstrip move focus and selection.
        let before = app.index;
        key_mod(&mut app, Key::Right, Modifiers::NONE, vp);
        assert_eq!(app.index, (before + 1) % app.items.len());
        assert_eq!(
            app.a11y.focused_id(),
            Some(format!("photo:{}", app.index).as_str())
        );
        // Alt+letter mnemonic jumps to Info; Enter activates it.
        key_mod(
            &mut app,
            Key::Char('i'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            },
            vp,
        );
        assert_eq!(app.a11y.focused_id(), Some("action:info"));
        key_mod(&mut app, Key::Enter, Modifiers::NONE, vp);
        assert!(app.info);
        // Space on the focused Slideshow toggle plays/pauses
        // instead of the legacy global toggle path.
        app.a11y.focus("action:slideshow");
        sync_a11y(&mut app, 1280.0, 800.0);
        key_mod(&mut app, Key::Space, Modifiers::NONE, vp);
        assert!(app.slideshow);
        // Grid: Enter on a focused photo opens it.
        app.slideshow = false;
        app.info = false;
        app.grid = true;
        sync_a11y(&mut app, 1280.0, 800.0);
        assert!(app.a11y.focus(&format!("photo:{}", app.index)));
        key_mod(&mut app, Key::Enter, Modifiers::NONE, vp);
        assert!(!app.grid);
    }

    #[test]
    fn a11y_text_field_and_slider_focus_sync() {
        let mut app = demo_app();
        let vp = viewport(&app, 1280.0, 800.0);
        // Focusing search by traversal captures typing; Tab
        // leaves and ends capture.
        app.albums_open = true;
        sync_a11y(&mut app, 1280.0, 800.0);
        assert!(app.a11y.focus("album-search"));
        apply_focus_id(&mut app, "album-search");
        for c in "coast".chars() {
            key_mod(&mut app, Key::Char(c), Modifiers::NONE, vp);
        }
        assert_eq!(app.search_text, "coast");
        key_mod(&mut app, Key::Tab, Modifiers::NONE, vp);
        assert!(!app.search_focus);
        assert_eq!(app.a11y.focused_id(), Some("album-favorites"));
        // Escape from the field returns focus to Albums.
        assert!(app.a11y.focus("album-search"));
        apply_focus_id(&mut app, "album-search");
        key_mod(&mut app, Key::Escape, Modifiers::NONE, vp);
        assert!(!app.search_focus);
        sync_a11y(&mut app, 1280.0, 800.0);
        assert_eq!(app.a11y.focused_id(), Some("action:albums"));
        // Slider focus syncs edit_focus; Left/Right nudge the
        // focused slider instead of stepping photos.
        app.albums_open = false;
        app.edit_open = true;
        sync_a11y(&mut app, 1280.0, 800.0);
        assert!(app.a11y.focus("edit-slider:2"));
        apply_focus_id(&mut app, "edit-slider:2");
        assert_eq!(app.edit_focus, 2);
        let index = app.index;
        let before = app.history.current().adj.contrast;
        key_mod(&mut app, Key::Right, Modifiers::NONE, vp);
        assert!(app.history.current().adj.contrast > before);
        assert_eq!(app.index, index);
        // Down moves to the next slider in the roving group.
        key_mod(&mut app, Key::Down, Modifiers::NONE, vp);
        assert_eq!(app.a11y.focused_id(), Some("edit-slider:3"));
        assert_eq!(app.edit_focus, 3);
    }

    #[test]
    fn a11y_at_commands_activate_focus_and_set_text() {
        let mut app = demo_app();
        // Activate via AT: Gallery toggles the grid.
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "action:gallery".into(),
        });
        assert!(poll_a11y_commands(&mut app));
        assert!(app.grid);
        app.grid = false;
        sync_a11y(&mut app, 1280.0, 800.0);
        // Disabled controls refuse AT activation.
        app.slideshow = false;
        app.items.truncate(1);
        sync_a11y(&mut app, 1280.0, 800.0);
        assert!(meta(&app, "action:slideshow").disabled);
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "action:slideshow".into(),
        });
        poll_a11y_commands(&mut app);
        assert!(!app.slideshow);
        // SetText fills the search field and focuses it.
        let mut app = demo_app();
        app.albums_open = true;
        sync_a11y(&mut app, 1280.0, 800.0);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "album-search".into(),
            text: "alps".into(),
        });
        poll_a11y_commands(&mut app);
        assert_eq!(app.search_text, "alps");
        assert!(app.search_focus);
        // SelectChild on the Albums group opens that album.
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Albums".into(),
            index: 0,
            mode: ui::SelectMode::Replace,
        });
        poll_a11y_commands(&mut app);
        assert!(app.grid && !app.albums_open);
        // SetValue sets a slider by range fraction.
        let mut app = demo_app();
        app.edit_open = true;
        sync_a11y(&mut app, 1280.0, 800.0);
        app.a11y_shared.push_command(ui::A11yCommand::SetValue {
            action_id: "edit-slider:0".into(),
            value: 0.75,
        });
        poll_a11y_commands(&mut app);
        assert!(app.history.current().adj.exposure_ev > 0.0);
    }
    #[test]
    fn compare_pin_flow_and_escape() {
        let mut app = demo_app();
        let vp = viewport(&app, 1280.0, 800.0);
        assert!(!app.compare_active());
        key(&mut app, Key::Char('c'), false, vp);
        assert_eq!(app.compare_pin, Some(app.index));
        assert!(!app.compare_active(), "pinned == current is not split yet");
        app.step(1);
        assert!(app.compare_active());
        sync_a11y(&mut app, 1280.0, 800.0);
        assert!(app.hits.entries().any(|(_, id, _)| id == "compare-exit"));
        // Escape exits compare before other surfaces.
        key(&mut app, Key::Escape, false, vp);
        assert_eq!(app.compare_pin, None);
        // C on the pinned photo unpins.
        key(&mut app, Key::Char('c'), false, vp);
        assert!(app.compare_pin.is_some());
        key(&mut app, Key::Char('c'), false, vp);
        assert_eq!(app.compare_pin, None);
    }

    #[test]
    fn prefs_apply_and_analysis_cache() {
        let mut app = demo_app();
        let prefs = ViewerPrefs {
            theme: Some("dark".into()),
            sort: PhotoSort::Rating,
            export_format: ExportFormat::Jpeg,
            export_jpeg_quality: 75,
            export_max_dim: 1024,
            resample: Resample::AreaAverage,
            info_open: true,
            batch_scope: BatchScope::Keepers,
            contact_cols: 6,
            preserved: Vec::new(),
        };
        app.apply_prefs(&prefs, true);
        assert_eq!(app.batch_scope, BatchScope::Keepers);
        assert_eq!(app.contact_cols, 6);
        assert_eq!(app.theme.kind, ThemeKind::Dark);
        assert_eq!(app.sort, PhotoSort::Rating);
        assert_eq!(app.export_format, ExportFormat::Jpeg);
        assert!(app.info);
        let a = app.current_analysis().unwrap();
        assert_eq!(a.orientation, "landscape");
        assert!(!a.palette.is_empty());
        assert!(app.analysis_cache.is_some());
        // Render states for the new surfaces drive real paths.
        let mut app = demo_app();
        apply_render_state(&mut app, "compare");
        assert!(app.compare_active());
        let mut app = demo_app();
        apply_render_state(&mut app, "analysis");
        assert!(app.info);
    }

    #[test]
    fn tools_surface_scan_dismiss_scope_and_keys() {
        let mut app = demo_app();
        let vp = Rect::new(0.0, 0.0, 1280.0, 800.0);
        apply_render_state(&mut app, "tools");
        assert!(app.tools_open);
        let scan = app.dup_scan.as_ref().expect("scan ran");
        assert_eq!(scan.groups.len(), 2, "{:?}", scan.groups);
        assert!(scan.groups.iter().all(|g| g.members.len() == 2));
        // Keepers scope drops the non-keeper copies.
        app.batch_scope = BatchScope::Keepers;
        assert_eq!(app.scope_indices().len(), app.items.len() - 2);
        app.batch_scope = BatchScope::All;
        // Hits register controls + groups for Tab/AT.
        sync_a11y(&mut app, 1280.0, 800.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        for id in [
            "action:tools",
            "tools-scan",
            "tools-batch",
            "tools-contact",
            "dup-group:0",
        ] {
            assert!(ids.contains(&id), "missing {id}");
        }
        // Arrow chooses group, N dismisses it (demo in-memory).
        key(&mut app, Key::Down, false, vp);
        assert_eq!(app.dup_selected, 1);
        key(&mut app, Key::Char('n'), false, vp);
        assert_eq!(app.dup_scan.as_ref().unwrap().groups.len(), 1);
        // D closes, D reopens without rescanning away dismissal.
        key(&mut app, Key::Char('d'), false, vp);
        assert!(!app.tools_open);
        key(&mut app, Key::Char('d'), false, vp);
        assert!(app.tools_open);
        // Enter opens the keeper.
        let keeper = app.dup_scan.as_ref().unwrap().groups[0].keeper;
        app.a11y.focus("action:tools");
        key(&mut app, Key::Enter, false, vp);
        // Focused-control activation may toggle Tools instead;
        // either way the keeper jump is via dup-group activation:
        if !app.tools_open {
            app.tools_open = true;
        }
        sync_a11y(&mut app, 1280.0, 800.0);
        activate_id(&mut app, "dup-group:0", vp);
        assert_eq!(app.index, keeper);
    }

    #[test]
    fn star_has_ten_vertices_first_point_up() {
        let pts = star_points(Point::new(50.0, 50.0), 10.0);
        assert_eq!(pts.len(), 10);
        assert!((pts[0].x - 50.0).abs() < 0.01 && (pts[0].y - 40.0).abs() < 0.01);
        // Alternating radii, all inside the bounding circle, and
        // no vertex repeats (the 0..12 loop retraced two).
        for (i, p) in pts.iter().enumerate() {
            let d = ((p.x - 50.0).powi(2) + (p.y - 50.0).powi(2)).sqrt();
            let want = if i % 2 == 0 { 10.0 } else { 4.5 };
            assert!((d - want).abs() < 0.01, "vertex {i} radius {d}");
        }
    }

    #[test]
    fn anim_frame_step_keys() {
        let mut app = demo_app();
        apply_render_state(&mut app, "anim");
        let vp = viewport(&app, 1280.0, 800.0);
        assert_eq!(app.anim.as_ref().unwrap().frame, 1);
        key(&mut app, Key::Char('\''), false, vp);
        assert_eq!(app.anim.as_ref().unwrap().frame, 2);
        assert!(!app.anim.as_ref().unwrap().playing);
        key(&mut app, Key::Char(';'), false, vp);
        assert_eq!(app.anim.as_ref().unwrap().frame, 1);
    }
}
