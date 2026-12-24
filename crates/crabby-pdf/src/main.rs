//! Crabby PDF — standalone PDF reader / editor-lite on the
//! Crabby UI engine (own platform/render/text/theme crates, no
//! frameworks, no C, no webview). Page rendering reuses
//! `render::PdfDocument` through the `crabby_pdf` library.
//!
//! Usage: crabby-pdf [file.pdf] [--theme light|dark|glass] [--locale en|fr|de|es]
//! No file opens the generated sample document. Drag and drop
//! a PDF onto the window to open it.
//! Keys: PageUp/PageDown/arrows navigate, Ctrl+F search
//! (Aa case / W whole-word toggles in the search bar),
//! Ctrl+plus/minus/0 zoom, Ctrl+P print setup, Ctrl+S save
//! annotations sidecar, Ctrl+B bake annotations into a copy of
//! the PDF (<name>.annotated.pdf, original untouched),
//! Ctrl+Z / Ctrl+Y annotation undo/redo, Ctrl+I document
//! properties, Ctrl+E organize pages (reorder/delete/
//! duplicate/rotate-in-file/insert blank, saved as an
//! .organized.pdf copy; original untouched), Ctrl+H/U/K/T
//! highlight/underline/strikeout/free-text tools (also in the
//! Notes tab tool row), R rotate, Ctrl+L
//! Layers tab (Tab traverses controls incl. sidebar tabs;
//! in Layers, Up/Down
//! move between layer toggles in the selected
//! configuration's /Order display-tree order -- headings
//! shown indented and collapse/expand with Space/Enter or
//! Left/Right when focused, unlisted layers appended --
//! Space/Enter flips the focused layer for this session
//! only, and Left/Right on a layer switch between the
//! default configuration and any alternate /Configs
//! configurations). The sidebar
//! Document tools card wires Forms (fill, save filled copy +
//! XFDF export), Files, Properties (Info/XMP metadata, page
//! labels, link counts), text
//! and notes export, rotate and undo/redo. Link annotations
//! are drawn on the page and are Tab stops with the Link
//! role: internal destinations navigate, URI/remote/action
//! targets are reported in the status line and never opened
//! or executed. Page numbers honour /PageLabels everywhere
//! (toolbar, outline, thumbnails, semantics). Recent files
//! restore page, zoom, rotation and sidebar tab.
//! Keyboard / assistive tech (issue #9): Tab and Shift+Tab move
//! through every control (toolbar, sidebar tabs, the visible
//! outline/page/annotation rows as roving groups, document
//! tools, page view, search bar) with a visible focus ring;
//! arrows/Home/End move within groups, Alt+letter mnemonics
//! jump to toolbar controls, Enter or Space activates the
//! focused control. Controls register accessible
//! names/roles/states via `push_semantic`, so the same registry
//! serves pointer, keyboard and the semantics tree published
//! to the AT-SPI bridge on Unix. Dialogs (print/note/open/
//! forms/password/organize) are modal in the registry: only their own
//! controls are reachable while open, focus lands inside on
//! open and returns on close. The password field's accessible
//! name carries only a character count — the password itself
//! never reaches the tree, a status string, or a log. Not yet
//! verified with a real screen reader (Orca/Accerciser pass
//! still owed).
//! Password-protected PDFs (non-empty user password) raise a
//! masked modal prompt: wrong passwords retry in place with
//! an attempt count, Cancel leaves the current document
//! untouched, and the password is used for that one open
//! only - never retained, logged, or persisted, so reopening
//! the same file prompts again. Owner-restricted files with
//! an empty user password open directly, decrypted in memory.
//! QA hooks: CRABBY_PDF_RENDER=/path/out.ppm renders headless
//! and exits; CRABBY_PDF_DEMO=1 seeds annotations, fills the
//! sample form and opens search;
//! CRABBY_PDF_DIALOG=forms|print|open|password|password-error
//! opens a dialog (password states open the locked sample so
//! the real prompt shows, with a dummy masked value / a real
//! rejected attempt, for screenshot QA only);
//! CRABBY_PDF_RENDER_STATE=demo|forms|print|print-setup|open|
//! password|password-error|search-no-matches|notes|attachments|
//! links|properties|organize
//! selects a
//! screenshot-QA state through `apply_render_state` (unknown
//! names are inert);
//! CRABBY_PDF_THEME=light|dark|glass;
//! CRABBY_PDF_RENDER_STATE=a11y-focus renders the keyboard-
//! focus state for screenshots;
//! CRABBY_PDF_SAMPLE=objstm|hybrid|encrypted|locked|linearized|layers|context|outline|attachments|links
//! opens the object-stream/xref-stream, hybrid-reference
//! (table + /XRefStm stream), owner-restricted encrypted,
//! password-protected (prompt), linearized, layered
//! (optional-content), or context-managed-layers sample
//! instead of the plain one;
//! CRABBY_PDF_LAYER_ZOOM=<factor> sets the Zoom /AS context
//! (and view zoom) through the real panel path;
//! CRABBY_PDF_LAYER_LANG=<tag> selects the Language /AS
//! locale through the real panel path (the Language context
//! otherwise defaults to the detected OS locale -- POSIX
//! LC_ALL/LANGUAGE/LC_MESSAGES/LANG -- until the reader
//! enters one by hand; CRABBY_PDF_OS_LOCALE=<posix value>
//! overrides the detected value for screenshot QA, parsed
//! through the same POSIX conversion);
//! CRABBY_PDF_LAYER_USER=<name> or <Ind|Title|Org>:<name>
//! selects the User /AS identity through the real path;
//! CRABBY_PDF_LAYER_EDIT=language|user[:<draft>] opens the
//! free-text locale/identity editor in the Layers panel
//! (clicking the Language/User row does the same: type any
//! locale tag or identity, Tab cycles the document's own
//! choices into the draft, Enter applies, Esc cancels,
//! empty clears to document default / no identity);
//! CRABBY_PDF_TOOL=highlight|underline|strikeout|freetext|note
//! picks the annotation tool and opens the Notes tab (with
//! CRABBY_PDF_DEMO=1 the seeded markup shows; search closes);
//! CRABBY_PDF_OUTLINE_COLLAPSE=<title> collapses that outline
//! parent through the real toggle path (outline sample);
//! CRABBY_PDF_TAB=outline|pages|notes|layers picks the
//! sidebar tab; CRABBY_PDF_LAYERS_DEMO=1 opens the layered
//! sample with the Layers tab up and the draft layer toggled
//! on through the real toggle path, for screenshot QA;
//! CRABBY_PDF_LAYERS_CONFIG=<index|name> selects that layer
//! configuration through the real selector path.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crabby_pdf::annotations::{backup_corrupt_sidecar, sidecar_path, AnnotationKind};
use crabby_pdf::password_prompt::{
    password_rejected, password_required, scrub_password, PasswordPrompt,
};
use crabby_pdf::print::{ColorMode, Duplex, PageRange, PaperSize};
use crabby_pdf::recent::default_recent_path;
use crabby_pdf::{
    atomic_write, atomic_write_new, bake_annotations, breadcrumb, collapse_key, organize_pages,
    outline_rows, read_file_capped, section_progress, visible_rows, write_form_values,
    AnnotationStore, BakeMode, Document, EditHistory, FieldKind, HighlightColor, PageEntry,
    PagePlan, PageRect, PrintSettings, RecentFiles, SearchOptions, SearchSession, ViewState,
    ZoomMode, MAX_PDF_BYTES,
};
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, Hits, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Image, Painter};
use ui::{Role, Theme, ThemeKind};

// Brand: navy / crab orange / paper.
const NAVY: Color = Color::rgb(0x12, 0x22, 0x38);
const NAVY_DEEP: Color = Color::rgb(0x0b, 0x17, 0x28);
const CRAB: Color = Color::rgb(0xf0, 0x64, 0x23);
const PAPER: Color = Color::rgb(0xf7, 0xf3, 0xea);

/// Density-scaled (was const 54.0 at 100%).
fn toolbar_h() -> f32 {
    54.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 28.0 at 100%).
fn status_h() -> f32 {
    28.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}
const SIDEBAR_W: f32 = 254.0;

// ---------- text (same pattern as crabby-terminal) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), AlphaBitmap>>,
}
impl Text {
    fn load() -> Self {
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Text {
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
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if self.width(&out, size) + self.width("...", size) > max {
                break;
            }
            out.push(ch);
        }
        out.push_str("...");
        out
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let mut pen = x;
        for ch in s.chars() {
            let adv = font.advance(font.glyph_id(ch)) * size / font.units_per_em() as f32;
            let ds = size * k;
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                cache.insert(key, font.rasterize(font.glyph_id(ch), ds));
            }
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
    fn draw_centered(&self, p: &mut Painter, s: &str, rect: Rect, size: f32, color: Color) {
        let w = self.width(s, size);
        self.draw(
            p,
            s,
            rect.x() + (rect.width() - w) / 2.0,
            rect.center().y + size * 0.36,
            size,
            color,
        );
    }
}

// ---------- app state ----------
#[derive(Clone, Copy, PartialEq, Eq)]
enum SidebarTab {
    Outline,
    Pages,
    Notes,
    Layers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tool {
    Select,
    Highlight,
    Underline,
    Strikeout,
    FreeText,
    Note,
}

impl Tool {
    fn label(self) -> &'static str {
        match self {
            Tool::Select => "Select",
            Tool::Highlight => "Highlight",
            Tool::Underline => "Underline",
            Tool::Strikeout => "Strikeout",
            Tool::FreeText => "Free text",
            Tool::Note => "Note",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Dialog {
    None,
    Print,
    Note(u64),
    OpenRecent,
    Forms,
    Attachments,
    Properties,
    Organize,
    MergeSplit,
}

/// Sidebar Document-tools actions (backend features that have
/// no room on the toolbar: forms, exports, rotate, undo/redo).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ToolAction {
    Forms,
    Files,
    Properties,
    Organize,
    MergeSplit,
    ExportText,
    ExportNotes,
    Rotate,
    Undo,
    Redo,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Open,
    Prev,
    Next,
    ZoomOut,
    ZoomIn,
    FitPage,
    FitWidth,
    Search,
    HighlightTool,
    NoteTool,
    Save,
    Bake,
    Print,
    ThemeCycle,
}

/// Open waiting on the password prompt. Carries everything
/// needed to retry after a wrong password and to report a
/// cancel honestly; never carries the password itself. The
/// bytes form is the in-memory QA sample (a user file is
/// re-read from its path on each attempt).
#[derive(Clone)]
enum PendingOpen {
    Path(PathBuf),
    Bytes { name: String, bytes: Vec<u8> },
}

impl PendingOpen {
    fn display_name(&self) -> String {
        match self {
            PendingOpen::Path(path) => path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string()),
            PendingOpen::Bytes { name, .. } => name.clone(),
        }
    }
    fn display_path(&self) -> String {
        match self {
            PendingOpen::Path(path) => path.display().to_string(),
            PendingOpen::Bytes { name, .. } => name.clone(),
        }
    }
}

struct App {
    theme: Theme,
    locale: crabby_pdf::UiLocale,
    doc: Document,
    view: ViewState,
    annotations: AnnotationStore,
    annotations_dirty: bool,
    /// The sidecar failed to load for the open document: the
    /// in-memory store started empty, so saving must first
    /// preserve the unreadable file (see
    /// `backup_corrupt_sidecar`) instead of clobbering it.
    annotations_load_failed: bool,
    history: EditHistory,
    search_options: SearchOptions,
    form_selected: usize,
    attachment_selected: usize,
    /// Page-organizer plan being edited in the dialog
    /// (identity until the reader changes it; reset on open).
    organize_plan: PagePlan,
    organize_selected: usize,
    recent: RecentFiles,
    search: SearchSession,
    search_open: bool,
    search_query: String,
    tab: SidebarTab,
    tool: Tool,
    dialog: Dialog,
    print: PrintSettings,
    print_range_text: String,
    note_draft: String,
    /// Merge/Split dialog fields: split ranges text and the
    /// other PDF path to append after this document.
    merge_ranges: String,
    merge_other_path: String,
    hover: Point,
    status: String,
    /// Modal password prompt, when a protected PDF is waiting
    /// to open. While set, it owns keyboard/clicks/drops.
    prompt: Option<PasswordPrompt<PendingOpen>>,
    sidebar_scroll: f32,
    /// Focused row in the Outline tab (index into visible
    /// outline rows; keyboard navigation target).
    outline_focus: usize,
    /// Collapsed outline parents by collapse key (session
    /// only; cleared on open).
    collapsed_outline: std::collections::BTreeSet<String>,
    /// Focused row in the Layers tab (keyboard toggle target).
    layer_focus: usize,
    /// Focused /Order heading (collapse target), when the
    /// keyboard focus is on a heading rather than a layer.
    layer_heading_focus: Option<String>,
    /// Collapsed /Order headings by heading key (session
    /// only; cleared on open/configuration switch/reset).
    collapsed_layer_headings: std::collections::HashSet<String>,
    /// Inline free-text editor for the Language/User
    /// runtime-context row, while it is being typed into.
    /// Owns Text/keyboard input until Enter/Esc.
    layer_context_edit: Option<LayerContextEdit>,
    /// Detected OS locale for Language `/AS` context, when
    /// the environment publishes one. Applied to each opened
    /// document until the reader enters a locale by hand.
    os_layer_language: Option<String>,
    /// Hand-entered Language context (`Some(None)` = reader
    /// explicitly cleared to document default). Wins over OS
    /// detection and carries across documents.
    layer_language_choice: Option<Option<String>>,
    /// True while the live Language value came from OS
    /// detection (the panel row shows an `(OS)` suffix).
    layer_language_from_os: bool,
    drag_start: Option<Point>,
    drag_now: Option<Point>,
    page_cache: Option<(usize, i32, u16, Image)>,
    thumbs: Vec<Option<Image>>,
    /// Semantic hit registry rebuilt each frame in Tab order:
    /// the single source for pointer, keyboard and AT.
    hits: Hits,
    /// Keyboard focus / semantics / high-contrast wiring over
    /// the shared hit registry (see `crabby_suite_ui::a11y`).
    a11y: SuiteA11y,
    /// Bridge rendezvous: published tree snapshot + AT command
    /// queue for the AT-SPI server thread.
    a11y_shared: ui::A11yShared,
    /// Focus to restore when a modal dialog closes, and focus
    /// to apply once its control registers next frame.
    return_focus: Option<String>,
    pending_focus: Option<String>,
    /// Reading state captured from the recent entry during
    /// open, applied once the fresh ViewState exists.
    restored_zoom: Option<ZoomMode>,
    restored_rotation: u16,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl App {
    fn new(theme: Theme, doc: Document) -> App {
        let page_count = doc.page_count();
        let a11y = SuiteA11y::load();
        // Accessibility settings (high contrast, reduced
        // transparency) resolve through SuiteA11y, not beside it.
        let theme = a11y.theme(theme.kind);
        // Keyboard focus starts on the first layer in
        // /Order display order, not registration order.
        let layer_focus = doc
            .optional_content()
            .display_group_order()
            .first()
            .copied()
            .unwrap_or(0);
        App {
            theme,
            locale: crabby_pdf::UiLocale::from_env(),
            view: ViewState::new(page_count),
            thumbs: (0..page_count).map(|_| None).collect(),
            doc,
            annotations: AnnotationStore::new(),
            annotations_dirty: false,
            annotations_load_failed: false,
            history: EditHistory::new(),
            search_options: SearchOptions::default(),
            form_selected: 0,
            attachment_selected: 0,
            organize_plan: PagePlan::identity(page_count),
            organize_selected: 0,
            recent: RecentFiles::load(&default_recent_path()),
            search: SearchSession::default(),
            search_open: false,
            search_query: String::new(),
            tab: SidebarTab::Outline,
            tool: Tool::Select,
            dialog: Dialog::None,
            print: PrintSettings::default(),
            print_range_text: String::new(),
            note_draft: String::new(),
            merge_ranges: "1".into(),
            merge_other_path: String::new(),
            hover: Point::new(-100.0, -100.0),
            status: String::new(),
            prompt: None,
            sidebar_scroll: 0.0,
            outline_focus: 0,
            collapsed_outline: std::collections::BTreeSet::new(),
            layer_focus,
            layer_heading_focus: None,
            collapsed_layer_headings: std::collections::HashSet::new(),
            layer_context_edit: None,
            os_layer_language: None,
            layer_language_choice: None,
            layer_language_from_os: false,
            drag_start: None,
            drag_now: None,
            page_cache: None,
            hits: Hits::default(),
            a11y,
            a11y_shared: ui::A11yShared::new(),
            return_focus: None,
            pending_focus: None,
            restored_zoom: None,
            restored_rotation: 0,
        }
    }

    fn open_document(&mut self, doc: Document) {
        let page_count = doc.page_count();
        let mut start_page = 0;
        self.annotations = AnnotationStore::new();
        self.annotations_load_failed = false;
        if let Some(path) = &doc.path {
            match AnnotationStore::load(&sidecar_path(path)) {
                Ok(mut store) => {
                    let dropped = store.prune_beyond(page_count);
                    if dropped > 0 {
                        self.status = format!("Dropped {dropped} annotation(s) past the last page");
                    }
                    self.annotations = store;
                }
                Err(e) => {
                    self.annotations_load_failed = true;
                    self.status = format!(
                        "Annotations sidecar unreadable: {e}. Saving will first \
                         back it up as .corrupt-<time>, never overwrite it silently."
                    );
                }
            }
            if let Some(entry) = self.recent.entries.iter().find(|e| &e.path == path) {
                start_page = entry.last_page.min(page_count.saturating_sub(1));
                if let Some(zoom) = entry.zoom {
                    self.restored_zoom = Some(zoom);
                }
                self.restored_rotation = entry.rotation;
                if let Some(tab) = &entry.tab {
                    self.tab = match tab.as_str() {
                        "pages" => SidebarTab::Pages,
                        "notes" => SidebarTab::Notes,
                        "layers" => SidebarTab::Layers,
                        _ => SidebarTab::Outline,
                    };
                }
            }
            self.recent
                .record(path.clone(), doc.title.clone(), start_page, now_unix());
            let _ = self.recent.save(&default_recent_path());
        }
        self.doc = doc;
        self.view = ViewState::new(page_count);
        if let Some(zoom) = self.restored_zoom.take() {
            self.view.zoom = zoom;
        }
        self.view.rotation = self.restored_rotation % 360;
        self.restored_rotation = 0;
        self.view.goto(start_page);
        self.thumbs = (0..page_count).map(|_| None).collect();
        self.page_cache = None;
        self.search.clear();
        self.search_query.clear();
        self.annotations_dirty = false;
        self.history = EditHistory::new();
        self.form_selected = 0;
        self.organize_plan = PagePlan::identity(page_count);
        self.organize_selected = 0;
        self.outline_focus = 0;
        self.collapsed_outline.clear();
        self.sidebar_scroll = 0.0;
        self.layer_heading_focus = None;
        self.collapsed_layer_headings.clear();
        self.layer_context_edit = None;
        // Reader language state carries across documents: a
        // hand-entered locale wins, else the detected OS
        // locale applies to the newly opened document.
        match &self.layer_language_choice {
            Some(choice) => {
                let choice = choice.clone();
                self.doc.set_layer_language(choice.as_deref());
                self.layer_language_from_os = false;
            }
            None => {
                let os = self.os_layer_language.clone();
                self.doc.set_layer_language(os.as_deref());
                self.layer_language_from_os = os.is_some();
            }
        }
        self.layer_focus = self
            .doc
            .optional_content()
            .display_group_order()
            .first()
            .copied()
            .unwrap_or(0);
        if self.status.is_empty() {
            self.status = self.doc.summary();
        }
    }

    fn open_path(&mut self, path: PathBuf) {
        if self.prompt.is_some() {
            self.status = "Finish or cancel the password prompt before opening another PDF.".into();
            return;
        }
        match Document::open_path(&path) {
            Ok(doc) => {
                self.status.clear();
                self.open_document(doc);
            }
            Err(e) if password_required(&e) => {
                self.show_prompt(PendingOpen::Path(path));
            }
            Err(e) => self.status = format!("{}: {e}", path.display()),
        }
    }

    /// Open in-memory bytes under a display name (the locked
    /// QA sample; user files go through `open_path`). Same
    /// prompt contract as a file open.
    /// Returns true when the document actually opened (false
    /// when the prompt is showing or the open failed).
    fn open_bytes_named(&mut self, name: String, bytes: Vec<u8>) -> bool {
        if self.prompt.is_some() {
            self.status = "Finish or cancel the password prompt before opening another PDF.".into();
            return false;
        }
        match Document::open_bytes(&bytes) {
            Ok(doc) => {
                self.status.clear();
                self.open_document(doc);
                true
            }
            Err(e) if password_required(&e) => {
                self.show_prompt(PendingOpen::Bytes { name, bytes });
                false
            }
            Err(e) => {
                self.status = format!("{name}: {e}");
                false
            }
        }
    }

    /// Show the modal password prompt for `pending`. The
    /// password is used for that one open only and is never
    /// retained, logged, or persisted (recents record the
    /// path/title/page only, as for any document).
    fn show_prompt(&mut self, pending: PendingOpen) {
        self.dialog = Dialog::None;
        self.search_open = false;
        self.drag_start = None;
        self.drag_now = None;
        let detail = format!(
            "{} {}",
            pending.display_name(),
            crabby_pdf::tr_chrome(self.locale, "password_protected_detail")
        );
        self.prompt = Some(PasswordPrompt::new(
            pending,
            crabby_pdf::tr_chrome(self.locale, "password_required"),
            detail,
        ));
        self.status = crabby_pdf::tr_chrome(self.locale, "password_status").into();
    }

    /// Enter / Unlock button: retry the pending open with the
    /// typed password exactly once, scrub our copy, then close
    /// on success, keep the prompt (error state, empty field,
    /// attempt counted) on a rejected password, or close and
    /// report any other failure honestly. The current
    /// document is only replaced on success.
    fn submit_prompt(&mut self) {
        let Some(prompt) = &mut self.prompt else {
            return;
        };
        let pending = prompt.action().clone();
        let mut password = prompt.take_password();
        let result = match &pending {
            PendingOpen::Path(path) => Document::open_path_with_password(path, &password),
            PendingOpen::Bytes { bytes, .. } => {
                Document::open_bytes_with_password(bytes, &password)
            }
        };
        scrub_password(&mut password);
        match result {
            Ok(doc) => {
                self.prompt = None;
                self.status.clear();
                self.open_document(doc);
            }
            Err(e) if password_rejected(&e) => {
                if let Some(prompt) = &mut self.prompt {
                    let next = prompt.attempts() + 1;
                    let attempts = prompt.reject(format!(
                        "{} ({} {next}). {}",
                        crabby_pdf::tr_chrome(self.locale, "wrong_password"),
                        crabby_pdf::tr_chrome(self.locale, "attempt"),
                        crabby_pdf::tr_chrome(self.locale, "try_again_or_cancel")
                    ));
                    self.status = format!(
                        "Password rejected (attempt {attempts}). Nothing was opened; prompt kept open for retry."
                    );
                }
            }
            Err(e) => {
                self.prompt = None;
                self.status = format!(
                    "Could not open {}: {e}; current document unchanged.",
                    pending.display_path()
                );
            }
        }
    }

    /// Esc / Cancel button: discard the typed password and
    /// say plainly what did not happen.
    fn cancel_prompt(&mut self) {
        let Some(prompt) = self.prompt.take() else {
            return;
        };
        let pending = prompt.cancel();
        self.status = format!(
            "Open cancelled - {} was not opened; current document unchanged.",
            pending.display_path()
        );
    }

    fn goto_page(&mut self, page: usize) {
        if self.view.goto(page) {
            self.persist_reading_state();
        }
    }

    /// Remember page + zoom + rotation + sidebar tab for
    /// this file (recent-files JSON), so reopening restores
    /// the reading state, not just the page.
    fn persist_reading_state(&mut self) {
        if let Some(path) = self.doc.path.clone() {
            self.recent.set_last_page(&path, self.view.page);
            let tab = match self.tab {
                SidebarTab::Outline => "outline",
                SidebarTab::Pages => "pages",
                SidebarTab::Notes => "notes",
                SidebarTab::Layers => "layers",
            };
            self.recent.set_reading_state(
                &path,
                self.view.zoom,
                self.view.rotation,
                Some(tab.into()),
            );
            let _ = self.recent.save(&default_recent_path());
        }
    }

    /// Toolbar/status page text honouring `/PageLabels`:
    /// "Page iii of 4" (physical count stays visible).
    fn page_display_label(&self) -> String {
        if self.doc.page_count() == 0 {
            return "No pages".into();
        }
        format!(
            "{} {} of {}",
            crabby_pdf::tr_chrome(self.locale, "page"),
            self.doc.page_label(self.view.page),
            self.doc.page_count()
        )
    }

    /// Follow a link annotation by index. Internal targets
    /// navigate; external/action targets are shown in the
    /// status line and never opened or executed.
    fn follow_link(&mut self, index: usize) {
        let labels = self.doc.page_labels();
        let Some(link) = self.doc.links().get(index).cloned() else {
            return;
        };
        match &link.target {
            crabby_pdf::LinkTarget::Page(page) => {
                let page = *page;
                self.goto_page(page);
                self.status = format!("Link to {}", link.target.describe(&labels));
            }
            crabby_pdf::LinkTarget::Uri(uri) => {
                self.status = format!("Web link (not opened automatically): {uri}");
            }
            other => {
                self.status = format!("Link: {}", other.describe(&labels));
            }
        }
    }

    fn save_annotations(&mut self) {
        match &self.doc.path {
            Some(path) => {
                let sidecar = sidecar_path(path);
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                // A sidecar that failed to load is preserved
                // byte-for-byte before anything overwrites it;
                // if the backup cannot be written, refuse the
                // save rather than destroy the only copy.
                let mut backup_note = String::new();
                let mut create_only = false;
                if !self.annotations_load_failed {
                    // The sidecar may have become unreadable
                    // after opening (another tool, a sync
                    // conflict): probe before overwriting, as
                    // the agent save does. First Ctrl+S refuses
                    // and warns; the flag makes the next one
                    // back the unreadable file up first.
                    match AnnotationStore::load_if_present(&sidecar) {
                        Ok(Some(_)) => {}
                        Ok(None) => create_only = true,
                        Err(e) => {
                            self.annotations_load_failed = true;
                            self.status = format!(
                                "Annotations sidecar is now unreadable ({e}); \
                                 nothing was saved and it was left untouched. \
                                 Save again to preserve it as .corrupt-<time> \
                                 before writing."
                            );
                            return;
                        }
                    }
                }
                if self.annotations_load_failed {
                    match backup_corrupt_sidecar(&sidecar, now_unix()) {
                        Ok(Some(backup)) => {
                            backup_note = format!(
                                " Unreadable original preserved as {}.",
                                backup
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default()
                            );
                        }
                        Ok(None) => {
                            backup_note = " Unreadable sidecar had already been removed.".into();
                        }
                        Err(e) => {
                            self.status = format!(
                                "Refusing to overwrite unreadable annotations \
                                 sidecar: backup failed ({e}). Nothing was saved."
                            );
                            return;
                        }
                    }
                }
                let save_result = if create_only {
                    self.annotations.save_new(&sidecar, &name)
                } else {
                    self.annotations.save(&sidecar, &name)
                };
                match save_result {
                    Ok(()) => {
                        self.annotations_dirty = false;
                        self.annotations_load_failed = false;
                        self.status = format!(
                            "Saved {} annotation(s) to {}{backup_note}",
                            self.annotations.items.len(),
                            sidecar
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default()
                        );
                    }
                    Err(e) => self.status = format!("Could not save annotations: {e}{backup_note}"),
                }
            }
            None => self.status =
                "Sample document: annotations stay in memory. Open a PDF file to save a sidecar."
                    .into(),
        }
    }

    /// Bake annotations into `<name>.annotated.pdf` next to the
    /// original (incremental update; original bytes untouched).
    fn bake_annotations(&mut self) {
        let Some(path) = self.doc.path.clone() else {
            self.status =
                "Sample document: open a PDF file to bake annotations into a copy.".into();
            return;
        };
        if self.annotations.items.is_empty() {
            self.status = "No annotations to bake yet.".into();
            return;
        }
        let result = read_file_capped(&path, MAX_PDF_BYTES)
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                bake_annotations(&bytes, &self.annotations, BakeMode::Append)
                    .map_err(|e| e.to_string())
            })
            .and_then(|baked| {
                let stem = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "document".into());
                let out = path.with_file_name(format!("{stem}.annotated.pdf"));
                // Atomic write: a planted symlink at the output
                // path is replaced, never followed.
                atomic_write(&out, &baked).map_err(|e| e.to_string())?;
                Ok(out)
            });
        self.status = match result {
            Ok(out) => format!(
                "Baked {} annotation(s) into {} (original untouched)",
                self.annotations.items.len(),
                out.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ),
            Err(e) => format!("Bake failed: {e}"),
        };
    }

    /// Record pre-edit annotation state for undo. Called before
    /// every GUI mutation (highlight, note add/edit/delete).
    fn checkpoint(&mut self) {
        self.history.checkpoint(&self.annotations);
    }

    fn undo_annotations(&mut self) {
        if let Some(prev) = self.history.undo(&self.annotations) {
            self.annotations = prev;
            self.annotations_dirty = true;
            self.status = "Annotation edit undone (Ctrl+S writes the sidecar)".into();
        } else {
            self.status = "Nothing to undo.".into();
        }
    }

    fn redo_annotations(&mut self) {
        if let Some(next) = self.history.redo(&self.annotations) {
            self.annotations = next;
            self.annotations_dirty = true;
            self.status = "Annotation edit redone (Ctrl+S writes the sidecar)".into();
        } else {
            self.status = "Nothing to redo.".into();
        }
    }

    /// Export destination next to the PDF (or the working
    /// directory for the sample document).
    fn export_path(&self, suffix: &str) -> PathBuf {
        match &self.doc.path {
            Some(path) => {
                let stem = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "document".into());
                path.with_file_name(format!("{stem}{suffix}"))
            }
            None => std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(format!("crabby-pdf-sample{suffix}")),
        }
    }

    fn export_text(&mut self) {
        let out = self.export_path(".txt");
        let body = self.doc.export_text();
        self.status = match atomic_write(&out, body.as_bytes()) {
            Ok(()) => format!(
                "Exported text from {} page(s) to {}",
                self.doc.searchable_pages(),
                out.display()
            ),
            Err(e) => format!("Text export failed: {e}"),
        };
    }

    fn export_notes(&mut self) {
        if self.annotations.items.is_empty() {
            self.status = "No annotations to export yet.".into();
            return;
        }
        let out = self.export_path(".notes.md");
        let body = self.annotations.export_markdown(&self.doc.title);
        self.status = match atomic_write(&out, body.as_bytes()) {
            Ok(()) => format!(
                "Exported {} annotation(s) to {}",
                self.annotations.items.len(),
                out.display()
            ),
            Err(e) => format!("Notes export failed: {e}"),
        };
    }

    /// Bytes of the open document from disk. The generated
    /// sample has no file, so merge/split honestly refuse it
    /// instead of inventing a source.
    fn current_pdf_bytes(&self) -> Result<Vec<u8>, String> {
        let Some(path) = &self.doc.path else {
            return Err(
                "Open a PDF file first: the sample document has no file to merge or split.".into(),
            );
        };
        if self.doc.encryption.is_some() {
            return Err(
                "This PDF is encrypted; merge/split of the encrypted original is refused.".into(),
            );
        }
        // Same bounded regular-file read as open: the path may
        // have been swapped for a FIFO/device/oversize file
        // since the document was opened.
        read_file_capped(path, MAX_PDF_BYTES)
            .map_err(|e| format!("reading {}: {e}", path.display()))
    }

    fn write_new_pdf(&self, suffix: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        // No-clobber by construction (hard-link into place,
        // suffix retry): an exists()-then-create check races,
        // treats a dangling symlink as absent and then fails
        // instead of trying the next name, and a plain
        // create+write leaves a truncated file behind on
        // error that later runs refuse to overwrite.
        for n in 0..1000 {
            let out = if n == 0 {
                self.export_path(suffix)
            } else {
                self.export_path(&format!("{}-{n}.pdf", suffix.trim_end_matches(".pdf")))
            };
            match atomic_write_new(&out, bytes) {
                Ok(()) => return Ok(out),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("{}: {e}", out.display())),
            }
        }
        Err("no free output name (1000 suffixes taken)".into())
    }

    /// Merge/Split dialog: split by the ranges field, or every
    /// page when `every` is set. Outputs are new files next to
    /// the source; the source is never modified.
    fn split_current(&mut self, every: bool) {
        let result = (|| -> Result<String, String> {
            let data = self.current_pdf_bytes()?;
            let outcome = if every {
                crabby_pdf::split_every_page(&data)
            } else {
                crabby_pdf::split_pdf(&data, self.merge_ranges.trim())
            }
            .map_err(|e| e.to_string())?;
            let mut written = Vec::new();
            for (i, bytes) in outcome.outputs.iter().enumerate() {
                written.push(self.write_new_pdf(&format!("-split-{}.pdf", i + 1), bytes)?);
            }
            Ok(format!(
                "Split into {} file(s): {}",
                written.len(),
                written
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })();
        match result {
            Ok(msg) => {
                self.status = msg;
                self.dialog = Dialog::None;
            }
            Err(e) => self.status = format!("Split failed: {e}"),
        }
    }

    /// Merge/Split dialog: append the PDF named in the path
    /// field after this document, into a new `-merged.pdf`.
    fn merge_current(&mut self) {
        let other = self.merge_other_path.trim().to_string();
        let result = (|| -> Result<String, String> {
            if other.is_empty() {
                return Err("type the path of the PDF to append".into());
            }
            let mine = self.current_pdf_bytes()?;
            let theirs = read_file_capped(std::path::Path::new(&other), MAX_PDF_BYTES)
                .map_err(|e| format!("reading {other}: {e}"))?;
            let outcome = crabby_pdf::merge_pdfs(&[&mine, &theirs]).map_err(|e| e.to_string())?;
            let out = self.write_new_pdf("-merged.pdf", &outcome.bytes)?;
            let mut msg = format!(
                "Merged {} documents, {} pages -> {}",
                outcome.documents,
                outcome.pages,
                out.display()
            );
            for warning in &outcome.warnings {
                msg.push_str(&format!("; note: {warning}"));
            }
            Ok(msg)
        })();
        match result {
            Ok(msg) => {
                self.status = msg;
                self.dialog = Dialog::None;
            }
            Err(e) => self.status = format!("Merge failed: {e}"),
        }
    }

    /// Save one embedded file next to the PDF (or the
    /// current directory for samples). The name is made
    /// filesystem-safe and an existing file is never
    /// overwritten: a numeric suffix is added instead, and
    /// a planted symlink at the target counts as existing.
    fn export_attachment(&mut self, index: usize) {
        let Some(file) = self.doc.embedded_files().get(index).cloned() else {
            self.status = "That attachment no longer exists.".into();
            return;
        };
        if let Some(error) = &file.error {
            self.status = format!("Cannot save {}: {error}", file.name);
            return;
        }
        let dir = self
            .doc
            .path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let safe = crabby_pdf::document::safe_attachment_name(&file.name);
        let (stem, ext) = match safe.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
            _ => (safe.clone(), String::new()),
        };
        // No-clobber by construction: `atomic_write_new`
        // fails if the destination appeared (or was planted)
        // since we looked, and we move to the next suffix
        // instead of overwriting it.
        let mut status = "Attachment save failed: too many name collisions".to_string();
        for n in 1..=1000 {
            let out = if n == 1 {
                dir.join(&safe)
            } else {
                dir.join(format!("{stem} ({n}){ext}"))
            };
            match atomic_write_new(&out, &file.data) {
                Ok(()) => {
                    status = format!(
                        "Saved attachment {} ({} bytes) to {}",
                        file.name,
                        file.data.len(),
                        out.display()
                    );
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    status = format!("Attachment save failed: {e}");
                    break;
                }
            }
        }
        self.status = status;
    }

    fn export_xfdf(&mut self) {
        let missing = self.doc.form.missing_required();
        let out = self.export_path(".xfdf");
        let body = self.doc.form.export_xfdf();
        self.status = match atomic_write(&out, body.as_bytes()) {
            Ok(()) if missing.is_empty() => {
                format!("Exported form values to {}", out.display())
            }
            Ok(()) => format!(
                "Exported form values to {} - still missing required: {}",
                out.display(),
                missing.join(", ")
            ),
            Err(e) => format!("XFDF export failed: {e}"),
        };
    }

    /// Write filled form values into `<name>.filled.pdf` next
    /// to the original (incremental update with regenerated
    /// appearances; original bytes untouched).
    fn save_filled_form(&mut self) {
        let Some(path) = self.doc.path.clone() else {
            self.status = "Sample document: open a PDF file to save a filled copy.".into();
            return;
        };
        if self.doc.form.fields.is_empty() {
            self.status = "This document has no fillable form fields.".into();
            return;
        }
        let missing = self.doc.form.missing_required();
        let result = read_file_capped(&path, MAX_PDF_BYTES)
            .map_err(|e| e.to_string())
            .and_then(|bytes| write_form_values(&bytes, &self.doc.form).map_err(|e| e.to_string()))
            .and_then(|filled| {
                let stem = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "document".into());
                let out = path.with_file_name(format!("{stem}.filled.pdf"));
                atomic_write(&out, &filled).map_err(|e| e.to_string())?;
                Ok(out)
            });
        self.status = match result {
            Ok(out) if missing.is_empty() => format!(
                "Saved filled form to {} (original untouched)",
                out.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ),
            Ok(out) => format!(
                "Saved filled form to {} - still missing required: {}",
                out.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                missing.join(", ")
            ),
            Err(e) => format!("Save filled form failed: {e}"),
        };
    }

    /// Open the page organizer on the current page.
    fn open_organize(&mut self) {
        if self.organize_plan.entries.len() != self.doc.page_count()
            && self.organize_plan.validate(self.doc.page_count()).is_err()
        {
            self.organize_plan = PagePlan::identity(self.doc.page_count());
        }
        self.organize_selected = self
            .view
            .page
            .min(self.organize_plan.entries.len().saturating_sub(1));
        self.dialog = Dialog::Organize;
        self.status =
            "Organize pages: move, rotate, duplicate, delete or insert blank pages, then Save copy. The original is never modified."
                .into();
    }

    /// One organizer edit by semantic id suffix; shared by
    /// pointer, keyboard and AT activation.
    fn organize_action(&mut self, action: &str) {
        let sel = self.organize_selected;
        let n = self.organize_plan.entries.len();
        match action {
            "up" => {
                if let Some(at) = self.organize_plan.move_entry(sel, -1) {
                    self.organize_selected = at;
                }
            }
            "down" => {
                if let Some(at) = self.organize_plan.move_entry(sel, 1) {
                    self.organize_selected = at;
                }
            }
            "rotate" => {
                self.organize_plan.rotate_entry(sel, 90);
            }
            "duplicate" => {
                if let Some(at) = self.organize_plan.duplicate_entry(sel) {
                    self.organize_selected = at;
                }
            }
            "blank" => {
                let (w, h) = match self.organize_plan.entries.get(sel) {
                    Some(PageEntry::Source { page, .. }) => {
                        self.doc.page_size(*page).unwrap_or((612.0, 792.0))
                    }
                    Some(PageEntry::Blank { width, height, .. }) => (*width, *height),
                    None => (612.0, 792.0),
                };
                if let Some(at) = self.organize_plan.insert_blank_after(sel, w, h) {
                    self.organize_selected = at;
                }
            }
            "delete" => {
                if self.organize_plan.remove_entry(sel) {
                    self.organize_selected =
                        sel.min(self.organize_plan.entries.len().saturating_sub(1));
                } else if n <= 1 {
                    self.status = "A document needs at least one page.".into();
                    return;
                }
            }
            "reset" => {
                self.organize_plan = PagePlan::identity(self.doc.page_count());
                self.organize_selected =
                    self.view.page.min(self.doc.page_count().saturating_sub(1));
            }
            "save" => {
                self.save_organized();
                return;
            }
            _ => return,
        }
        let s = self.organize_plan.summary(self.doc.page_count());
        self.status = format!(
            "Plan: {} page(s) - {} kept, {} removed, {} duplicate(s), {} blank, {} rotated. Save copy writes .organized.pdf; original untouched.",
            s.output_pages, s.kept, s.removed, s.duplicates, s.blanks, s.rotated
        );
    }

    /// Write the organized copy next to the original
    /// (incremental update; original bytes untouched) plus a
    /// remapped annotation sidecar when annotations exist.
    fn save_organized(&mut self) {
        let Some(path) = self.doc.path.clone() else {
            self.status = "Sample document: open a PDF file to save an organized copy.".into();
            return;
        };
        if self.organize_plan.is_identity(self.doc.page_count()) {
            self.status = "Page plan is unchanged; nothing to save.".into();
            return;
        }
        let plan = self.organize_plan.clone();
        let result = read_file_capped(&path, MAX_PDF_BYTES)
            .map_err(|e| e.to_string())
            .and_then(|bytes| organize_pages(&bytes, &plan).map_err(|e| e.to_string()))
            .and_then(|outcome| {
                let stem = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "document".into());
                let out = path.with_file_name(format!("{stem}.organized.pdf"));
                atomic_write(&out, &outcome.bytes).map_err(|e| e.to_string())?;
                Ok((out, outcome))
            });
        match result {
            Ok((out, outcome)) => {
                let mut notes = outcome.warnings;
                if !self.annotations.items.is_empty() {
                    let (remapped, dropped) = plan.remap_annotations(&self.annotations);
                    let sidecar = sidecar_path(&out);
                    // Same no-clobber rule as Ctrl+S: an
                    // unreadable sidecar at the copy's path is
                    // preserved and reported, never replaced.
                    let save_result = match AnnotationStore::load_if_present(&sidecar) {
                        Ok(Some(_)) => remapped.save(&sidecar, &self.doc.title),
                        Ok(None) => remapped.save_new(&sidecar, &self.doc.title),
                        Err(e) => Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "existing sidecar {} is unreadable ({e}) and was preserved untouched",
                                sidecar
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default()
                            ),
                        )),
                    };
                    match save_result {
                        Ok(()) => notes.push(format!(
                            "annotations remapped to {} ({dropped} on removed pages dropped)",
                            sidecar
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default()
                        )),
                        Err(e) => notes.push(format!("annotation sidecar failed: {e}")),
                    }
                }
                self.dialog = Dialog::None;
                self.status = format!(
                    "Saved organized copy {} ({} pages, original untouched){}",
                    out.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    outcome.summary.output_pages,
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!(" - {}", notes.join("; "))
                    }
                );
            }
            Err(e) => self.status = format!("Organize failed: {e}"),
        }
    }

    fn run_search(&mut self) {
        let texts: Vec<String> = self.doc.page_texts().to_vec();
        self.search
            .run(&texts, &self.search_query, self.search_options);
        if let Some(hit) = self.search.current_hit() {
            let page = hit.page;
            self.goto_page(page);
        }
    }

    fn search_step(&mut self, forward: bool) {
        let hit = if forward {
            self.search.next()
        } else {
            self.search.prev()
        };
        if let Some(hit) = hit {
            let page = hit.page;
            self.goto_page(page);
        }
    }

    fn cycle_theme(&mut self) {
        let next = match self.theme.kind {
            ThemeKind::Light => ThemeKind::Dark,
            ThemeKind::Dark => ThemeKind::Glass,
            ThemeKind::Glass => ThemeKind::Light,
        };
        self.theme = self.a11y.theme(next);
    }

    fn theme_label(&self) -> &'static str {
        match self.theme.kind {
            ThemeKind::Light => "Light",
            ThemeKind::Dark => "Dark",
            ThemeKind::Glass => "Glass",
        }
    }

    /// Flip one layer through the document model and refresh
    /// everything derived from visibility: page render,
    /// thumbnails and (when open) search results.
    fn toggle_layer(&mut self, index: usize) {
        let Some(group) = self.doc.optional_content().groups().get(index).cloned() else {
            return;
        };
        self.layer_focus = index;
        self.layer_heading_focus = None;
        let name = layer_display_name(&group);
        if group.locked {
            self.status =
                format!("Layer '{name}' is locked by the document and cannot be toggled.");
            return;
        }
        if !self.doc.optional_content().is_toggleable(&group) {
            self.status = format!(
                "Layer '{name}' has {} intent, so it stays visible in the viewing context.",
                group.intents.join("/")
            );
            return;
        }
        let now_visible = !self.doc.optional_content().effective_visible(&group);
        if self.doc.set_layer_visible(group.object, now_visible) {
            self.page_cache = None;
            self.thumbs = (0..self.doc.page_count()).map(|_| None).collect();
            if self.search_open {
                self.run_search();
            }
            self.status = format!(
                "Layer '{name}' {} (this session only; Reset restores the document default)",
                if now_visible { "shown" } else { "hidden" }
            );
        }
    }

    /// Collapse/expand one /Order heading (session only):
    /// its descendant rows leave the panel until expanded;
    /// layer visibility itself is untouched.
    fn toggle_layer_heading(&mut self, key: &str, label: &str) {
        self.layer_heading_focus = Some(key.to_string());
        if self.collapsed_layer_headings.remove(key) {
            self.status = format!("Layer group '{label}' expanded.");
        } else {
            self.collapsed_layer_headings.insert(key.to_string());
            self.status =
                format!("Layer group '{label}' collapsed (layers unchanged; expand to show them).");
        }
    }

    fn reset_layers(&mut self) {
        self.collapsed_layer_headings.clear();
        self.layer_heading_focus = None;
        if self.doc.reset_layers() {
            self.page_cache = None;
            self.thumbs = (0..self.doc.page_count()).map(|_| None).collect();
            if self.search_open {
                self.run_search();
            }
            self.status = "Layers reset to the document's default configuration.".into();
        }
    }

    /// Refresh everything derived from layer visibility
    /// after a context change that flipped a group.
    fn refresh_layer_context(&mut self) {
        self.page_cache = None;
        self.thumbs = (0..self.doc.page_count()).map(|_| None).collect();
        if self.search_open {
            self.run_search();
        }
    }

    /// Report the effective view scale as the Zoom /AS
    /// context, so zoom-managed layers follow the reader's
    /// actual zoom (toolbar, keys and fit modes alike).
    fn sync_layer_zoom(&mut self, w: f32, h: f32) {
        if !self.doc.optional_content().has_zoom_applications() {
            return;
        }
        let canvas = canvas_rect(w, h);
        let (pw, ph) = self.doc.page_size(self.view.page).unwrap_or((612.0, 792.0));
        let eff = self
            .view
            .effective_scale(canvas.width(), canvas.height(), pw, ph, 56.0);
        if self.doc.set_layer_zoom(eff as f64) {
            self.refresh_layer_context();
            self.status = format!(
                "Zoom {}%: zoom-managed layers re-evaluated ({} visible)",
                (eff * 100.0).round() as i32,
                self.doc
                    .optional_content()
                    .groups()
                    .iter()
                    .filter(|g| self.doc.optional_content().effective_visible(g))
                    .count()
            );
        }
    }

    /// Layers-panel zoom input: cycle the view zoom through
    /// preset levels (the same Custom zoom the toolbar
    /// ladder uses), re-evaluating zoom-managed layers.
    fn cycle_layer_zoom(&mut self) {
        const PRESETS: [f64; 8] = [0.5, 0.75, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0];
        let current = self.doc.optional_content().usage_context().zoom;
        let next = PRESETS
            .iter()
            .copied()
            .find(|preset| *preset > current + 0.01)
            .unwrap_or(PRESETS[0]);
        self.set_layer_zoom_preset(next);
    }

    fn set_layer_zoom_preset(&mut self, zoom: f64) {
        self.view.zoom = ZoomMode::Custom(zoom as f32);
        self.view.scroll_x = 0.0;
        self.view.scroll_y = 0.0;
        let changed = self.doc.set_layer_zoom(zoom);
        if changed {
            self.refresh_layer_context();
        }
        self.status = format!(
            "Zoom {}%{}",
            (zoom * 100.0).round() as i64,
            if changed {
                ": zoom-managed layers re-evaluated"
            } else {
                ""
            }
        );
    }

    /// Begin free-text editing of the Language or User
    /// runtime-context row, seeded with the current value
    /// (empty for document default / no identity). Any value
    /// may be typed -- the document's own choices are Tab
    /// suggestions, not a closed list -- and is validated on
    /// Enter; Esc cancels without touching the context.
    fn begin_layer_context_edit(&mut self, kind: LayerContextKind) {
        let context = self.doc.optional_content().usage_context();
        let draft = match kind {
            LayerContextKind::Language => context.language.unwrap_or_default(),
            LayerContextKind::User => context
                .user
                .map(|u| format!("{}:{}", u.user_type.name(), u.name))
                .unwrap_or_default(),
            LayerContextKind::Zoom => return,
        };
        self.begin_layer_context_edit_with(kind, draft);
    }

    fn begin_layer_context_edit_with(&mut self, kind: LayerContextKind, draft: String) {
        self.layer_context_edit = Some(LayerContextEdit { kind, draft });
        self.status = match kind {
            LayerContextKind::Language => "Layer language: type a locale tag (e.g. fr-CA),                  Tab cycles document choices, Enter applies, Esc cancels, empty = document default"
                .into(),
            LayerContextKind::User => "Layer user: type a name or Ind:/Title:/Org: name,                  Tab cycles document choices, Enter applies, Esc cancels, empty = no identity"
                .into(),
            LayerContextKind::Zoom => return,
        };
    }

    /// Append typed text to the context-editor draft
    /// (control characters dropped, draft capped).
    fn push_layer_context_text(&mut self, text: &str) {
        if let Some(edit) = &mut self.layer_context_edit {
            for ch in text.chars() {
                if !ch.is_control() && edit.draft.chars().count() < 160 {
                    edit.draft.push(ch);
                }
            }
        }
    }

    /// Tab while editing: cycle the draft through the
    /// choices the document itself names (plus empty =
    /// default/none), so the old click-to-cycle behaviour
    /// survives as suggestions inside free-text entry.
    fn cycle_layer_context_suggestion(&mut self, backwards: bool) {
        let Some(edit) = &self.layer_context_edit else {
            return;
        };
        let mut choices: Vec<String> = vec![String::new()];
        match edit.kind {
            LayerContextKind::Language => {
                choices.extend(self.doc.optional_content().available_languages());
            }
            LayerContextKind::User => {
                choices.extend(
                    self.doc
                        .optional_content()
                        .available_users()
                        .iter()
                        .map(|u| format!("{}:{}", u.user_type.name(), u.name)),
                );
            }
            LayerContextKind::Zoom => return,
        }
        if choices.len() < 2 {
            return;
        }
        let current = edit.draft.trim().to_string();
        let pos = choices
            .iter()
            .position(|c| c.eq_ignore_ascii_case(&current));
        let next = match pos {
            Some(i) if backwards => choices[(i + choices.len() - 1) % choices.len()].clone(),
            Some(i) => choices[(i + 1) % choices.len()].clone(),
            None if backwards => choices[choices.len() - 1].clone(),
            None => choices[1].clone(),
        };
        if let Some(edit) = &mut self.layer_context_edit {
            edit.draft = next;
        }
    }

    /// Enter while editing: validate and apply the draft.
    /// An invalid draft stays in the editor with the reason
    /// in the status line; the live context is untouched.
    /// Returns true when the editor closed.
    fn commit_layer_context_edit(&mut self) -> bool {
        let Some(edit) = self.layer_context_edit.clone() else {
            return true;
        };
        match edit.kind {
            LayerContextKind::Language => {
                match crabby_pdf::parse_layer_language_input(&edit.draft) {
                    Ok(language) => {
                        self.layer_context_edit = None;
                        self.set_layer_language(language.as_deref());
                        true
                    }
                    Err(reason) => {
                        self.status = format!("Layer language not applied: {reason}");
                        false
                    }
                }
            }
            LayerContextKind::User => match crabby_pdf::parse_layer_identity_input(&edit.draft) {
                Ok(user) => {
                    self.layer_context_edit = None;
                    self.set_layer_user(user);
                    true
                }
                Err(reason) => {
                    self.status = format!("Layer user not applied: {reason}");
                    false
                }
            },
            LayerContextKind::Zoom => {
                self.layer_context_edit = None;
                true
            }
        }
    }

    fn cancel_layer_context_edit(&mut self) {
        if self.layer_context_edit.take().is_some() {
            self.status = "Layer context edit cancelled; value unchanged.".into();
        }
    }

    /// Record the detected OS locale and apply it to the
    /// current document, unless the reader has already
    /// entered a locale by hand (hand entry always wins).
    fn apply_os_layer_language(&mut self, locale: Option<String>) {
        self.os_layer_language = locale;
        if self.layer_language_choice.is_some() {
            return;
        }
        let changed = self
            .doc
            .set_layer_language(self.os_layer_language.as_deref());
        self.layer_language_from_os = self.os_layer_language.is_some();
        if changed {
            self.refresh_layer_context();
        }
        if let Some(tag) = &self.os_layer_language {
            if self.doc.optional_content().has_language_applications() {
                self.status =
                    format!("Layer language: {tag} (OS locale; click Language to enter another)");
            }
        }
    }

    fn set_layer_language(&mut self, language: Option<&str>) {
        // Hand entry (panel editor or QA hook): wins over OS
        // detection for the rest of the session, including
        // an explicit clear to document default.
        self.layer_language_choice = Some(language.map(str::to_string));
        self.layer_language_from_os = false;
        let changed = self.doc.set_layer_language(language);
        if changed {
            self.refresh_layer_context();
        }
        self.status = format!(
            "Layer language: {}{}",
            language.unwrap_or("document default"),
            if changed {
                " (language-managed layers re-evaluated)"
            } else {
                ""
            }
        );
    }

    fn set_layer_user(&mut self, user: Option<crabby_pdf::LayerUser>) {
        let label = user
            .as_ref()
            .map(|u| u.display())
            .unwrap_or_else(|| "none".into());
        let changed = self.doc.set_layer_user(user);
        if changed {
            self.refresh_layer_context();
        }
        self.status = format!(
            "Layer user: {label}{}",
            if changed {
                " (user-managed layers re-evaluated)"
            } else {
                ""
            }
        );
    }

    /// Switch the layer configuration (default or an
    /// alternate `/Configs` entry) through the document
    /// model and refresh everything derived from visibility.
    fn select_layer_configuration(&mut self, index: usize) {
        let Some(config) = self
            .doc
            .optional_content()
            .configurations()
            .get(index)
            .cloned()
        else {
            return;
        };
        if self.doc.select_layer_configuration(index) {
            self.collapsed_layer_headings.clear();
            self.layer_heading_focus = None;
            self.page_cache = None;
            self.thumbs = (0..self.doc.page_count()).map(|_| None).collect();
            if self.search_open {
                self.run_search();
            }
            // Keep focus on a group the new /Order lists
            // (every registered group is listed exactly
            // once, so the focused index stays valid).
            if self.layer_focus >= self.doc.optional_content().groups().len() {
                self.layer_focus = self
                    .doc
                    .optional_content()
                    .display_group_order()
                    .first()
                    .copied()
                    .unwrap_or(0);
            }
            self.status = format!(
                "Layer configuration '{}'{} applied (this session only; Reset restores the document default)",
                config.display_name,
                if config.is_default { " (default)" } else { "" }
            );
        }
    }

    fn seed_annotations(&mut self) {
        // Screenshot QA: a real highlight + note through the
        // same model the tools use.
        self.annotations.add_highlight(
            0,
            vec![PageRect::new(56.0, 258.0, 500.0, 64.0)],
            HighlightColor::Yellow,
            Some("Highlighted passage".into()),
            now_unix(),
        );
        self.annotations.add_note(
            0,
            (540.0, 150.0),
            "Remember to check print setup".into(),
            now_unix(),
        );
        self.annotations.add_markup(
            0,
            AnnotationKind::Underline {
                rects: vec![PageRect::new(72.0, 380.0, 118.0, 16.0)],
                color: HighlightColor::Blue,
            },
            Some("Underlined passage".into()),
            now_unix(),
        );
        self.annotations.add_freetext(
            0,
            PageRect::new(392.0, 470.0, 164.0, 44.0),
            "Margin thought".into(),
            HighlightColor::Pink,
            now_unix(),
        );
        self.annotations_dirty = false;
    }

    fn seed_demo(&mut self) {
        self.seed_annotations();
        // Fill the sample AcroForm through the validated model.
        let _ = self.doc.form.set_value("full_name", "Sample User");
        let _ = self.doc.form.set_value("agree", "Yes");
        let _ = self.doc.form.set_value("color", "blue");
        self.search_open = true;
        self.search_query = "crabby".into();
        self.run_search();
        self.goto_page(0);
        self.status = self.doc.summary();
    }
}

// ---------- layout ----------
fn toolbar_buttons(w: f32, app: &App) -> Vec<(Rect, Action, String, bool, bool)> {
    // (rect, action, label, enabled, active)
    let mut out = Vec::new();
    let y = 11.0;
    let h = 32.0;
    let mut x = 196.0;
    macro_rules! push {
        ($width:expr, $action:expr, $label:expr, $enabled:expr, $active:expr $(,)?) => {{
            let label: String = $label.into();
            // Localized labels widen their button instead of
            // overflowing it (English widths unchanged).
            let width = ($width as f32).max(label.chars().count() as f32 * 7.0 + 16.0);
            out.push((Rect::new(x, y, width, h), $action, label, $enabled, $active));
            x += width + 6.0;
        }};
    }
    push!(
        62.0,
        Action::Open,
        crabby_pdf::tr_chrome(app.locale, "open"),
        true,
        false
    );
    push!(34.0, Action::Prev, "<", app.view.can_prev(), false,);
    push!(34.0, Action::Next, ">", app.view.can_next(), false,);
    // Page label occupies the next slot (drawn, not a button).
    x += 92.0;
    push!(34.0, Action::ZoomOut, "-", true, false);
    x += 58.0; // zoom % label
    push!(34.0, Action::ZoomIn, "+", true, false);
    push!(
        74.0,
        Action::FitPage,
        crabby_pdf::tr_chrome(app.locale, "fit_page"),
        true,
        app.view.zoom == ZoomMode::FitPage,
    );
    push!(
        78.0,
        Action::FitWidth,
        crabby_pdf::tr_chrome(app.locale, "fit_width"),
        true,
        app.view.zoom == ZoomMode::FitWidth,
    );
    push!(
        66.0,
        Action::Search,
        crabby_pdf::tr_chrome(app.locale, "search"),
        true,
        app.search_open,
    );
    push!(
        84.0,
        Action::HighlightTool,
        crabby_pdf::tr_chrome(app.locale, "highlight"),
        true,
        app.tool == Tool::Highlight,
    );
    push!(
        56.0,
        Action::NoteTool,
        crabby_pdf::tr_chrome(app.locale, "note"),
        true,
        app.tool == Tool::Note,
    );
    push!(
        56.0,
        Action::Save,
        crabby_pdf::tr_chrome(app.locale, "save"),
        app.annotations_dirty,
        false,
    );
    push!(
        52.0,
        Action::Bake,
        crabby_pdf::tr_chrome(app.locale, "bake"),
        !app.annotations.items.is_empty(),
        false,
    );
    push!(
        58.0,
        Action::Print,
        crabby_pdf::tr_chrome(app.locale, "print"),
        true,
        false
    );
    let _ = x;
    // Theme button pinned right.
    out.push((
        Rect::new(w - 92.0, y, 80.0, h),
        Action::ThemeCycle,
        app.theme_label().into(),
        true,
        false,
    ));
    out
}

fn page_label_rect() -> Rect {
    Rect::new(
        196.0 + 62.0 + 6.0 + 34.0 + 6.0 + 34.0 + 6.0,
        11.0,
        86.0,
        32.0,
    )
}
fn zoom_label_rect() -> Rect {
    // After Open/Prev/Next/page/ZoomOut.
    Rect::new(
        page_label_rect().right() + 6.0 + 34.0 + 6.0,
        11.0,
        52.0,
        32.0,
    )
}

fn sidebar_tabs() -> [(Rect, SidebarTab, &'static str); 4] {
    let y = toolbar_h() + 10.0;
    let w = (SIDEBAR_W - 24.0) / 4.0;
    [
        (Rect::new(12.0, y, w, 30.0), SidebarTab::Outline, "Outline"),
        (Rect::new(12.0 + w, y, w, 30.0), SidebarTab::Pages, "Pages"),
        (
            Rect::new(12.0 + w * 2.0, y, w, 30.0),
            SidebarTab::Notes,
            "Notes",
        ),
        (
            Rect::new(12.0 + w * 3.0, y, w, 30.0),
            SidebarTab::Layers,
            "Layers",
        ),
    ]
}

/// Display name for a layer row (unnamed groups fall back to
/// their object number rather than a blank row).
fn layer_display_name(group: &crabby_pdf::OptionalContentGroup) -> String {
    if group.name.trim().is_empty() {
        format!("Layer {} 0 R", group.object)
    } else {
        group.name.clone()
    }
}

struct LayerRow {
    rect: Rect,
    /// Group index for toggle rows; `None` for `/Order`
    /// heading rows (presentation only, never toggleable).
    index: Option<usize>,
    name: String,
    /// Indentation level from the `/Order` tree.
    depth: usize,
    /// Heading/parent labels above this row, outermost
    /// first, for accessible names.
    path: Vec<String>,
    visible: bool,
    /// Heading identity for collapse state; `None` on
    /// toggle rows.
    heading_key: Option<String>,
    collapsed: bool,
    /// Descendant group count under a heading.
    child_count: usize,
    toggleable: bool,
    locked: bool,
    intents: Vec<String>,
    modified: bool,
}

/// Configuration selector rows at the top of the Layers
/// tab, present only when the document carries alternate
/// `/Configs` configurations: one radio row per
/// configuration (default first), shared by drawing,
/// pointer clicks and the semantic registry. Returns
/// (rect, configuration index, name, is_default, selected).
fn layer_config_rows(app: &App) -> Vec<(Rect, usize, String, bool, bool)> {
    let oc = app.doc.optional_content();
    let configs = oc.configurations();
    if configs.len() < 2 {
        return Vec::new();
    }
    let top = toolbar_h() + 50.0;
    // Below the "CONFIGURATION" label.
    let mut y = top + 48.0 - app.sidebar_scroll;
    let mut rows = Vec::new();
    for (index, config) in configs.into_iter().enumerate() {
        rows.push((
            Rect::new(8.0, y, SIDEBAR_W - 16.0, 28.0),
            index,
            config.display_name,
            config.is_default,
            index == oc.selected_configuration(),
        ));
        y += 32.0;
    }
    rows
}

/// Vertical space the configuration selector occupies above
/// the layer rows (label + radio rows), 0 without alternates.
fn layer_config_block_h(app: &App) -> f32 {
    let rows = layer_config_rows(app).len();
    if rows == 0 {
        0.0
    } else {
        18.0 + rows as f32 * 32.0 + 6.0
    }
}

/// Which runtime-context control a Layers-panel row is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum LayerContextKind {
    Zoom,
    Language,
    User,
}

struct LayerContextRow {
    rect: Rect,
    kind: LayerContextKind,
    label: String,
    value: String,
    /// True while this row is the free-text editor target;
    /// `value` then shows the draft plus a caret.
    editing: bool,
}

/// Inline free-text draft for a Language/User context row.
#[derive(Clone)]
struct LayerContextEdit {
    kind: LayerContextKind,
    draft: String,
}

/// Runtime-context controls above the layer rows, present
/// only when the selected configuration actually carries
/// that kind of `/AS` application: clicking Zoom cycles
/// presets; clicking Language/User opens free-text entry.
/// Shared by drawing, pointer and semantics.
fn layer_context_rows(app: &App) -> Vec<LayerContextRow> {
    let oc = app.doc.optional_content();
    let top = toolbar_h() + 50.0;
    // Below the "AUTOMATIC (DOCUMENT-MANAGED)" label.
    let mut y = top + 48.0 + layer_config_block_h(app) - app.sidebar_scroll;
    let mut rows = Vec::new();
    if oc.has_zoom_applications() {
        rows.push(LayerContextRow {
            rect: Rect::new(8.0, y, SIDEBAR_W - 16.0, 28.0),
            kind: LayerContextKind::Zoom,
            label: "Zoom".into(),
            value: format!("{}%", (oc.usage_context().zoom * 100.0).round() as i64),
            editing: false,
        });
        y += 32.0;
    }
    if oc.has_language_applications() {
        let edit = app
            .layer_context_edit
            .as_ref()
            .filter(|e| e.kind == LayerContextKind::Language);
        rows.push(LayerContextRow {
            rect: Rect::new(8.0, y, SIDEBAR_W - 16.0, 28.0),
            kind: LayerContextKind::Language,
            label: "Language".into(),
            value: match edit {
                Some(edit) => format!("{}|", edit.draft),
                None => match oc.usage_context().language {
                    Some(tag) if app.layer_language_from_os => format!("{tag} (OS)"),
                    Some(tag) => tag,
                    None => "Default".into(),
                },
            },
            editing: edit.is_some(),
        });
        y += 32.0;
    }
    if oc.has_user_applications() {
        let edit = app
            .layer_context_edit
            .as_ref()
            .filter(|e| e.kind == LayerContextKind::User);
        rows.push(LayerContextRow {
            rect: Rect::new(8.0, y, SIDEBAR_W - 16.0, 28.0),
            kind: LayerContextKind::User,
            label: "User".into(),
            value: match edit {
                Some(edit) => format!("{}|", edit.draft),
                None => oc
                    .usage_context()
                    .user
                    .map(|u| u.display())
                    .unwrap_or_else(|| "None".into()),
            },
            editing: edit.is_some(),
        });
        y += 32.0;
    }
    let _ = y;
    rows
}

fn layer_context_block_h(app: &App) -> f32 {
    let rows = layer_context_rows(app).len();
    if rows == 0 {
        0.0
    } else {
        18.0 + rows as f32 * 32.0 + 2.0
    }
}

/// Stable identity of an /Order heading within one
/// configuration's display tree.
fn layer_heading_key(depth: usize, path: &[String], label: &str) -> String {
    format!("{depth}|{}|{label}", path.join(" > "))
}

/// Layers-tab row geometry + state, shared by drawing,
/// pointer clicks, keyboard focus and the semantic registry
/// so all four see the same controls. Rows follow the
/// selected configuration's `/Order` display tree: headings
/// are short label rows, groups are toggle rows indented by
/// nesting depth, and groups `/Order` omitted trail in
/// registration order.
fn layer_rows(app: &App) -> Vec<LayerRow> {
    let oc = app.doc.optional_content();
    let top = toolbar_h() + 50.0;
    let mut y =
        top + 30.0 + layer_config_block_h(app) + layer_context_block_h(app) - app.sidebar_scroll;
    let mut rows = Vec::new();
    let display = oc.display_rows();
    // Depth of a collapsed heading whose descendants are
    // being skipped, until a row at or above it appears.
    let mut skip_below: Option<usize> = None;
    for (position, row) in display.iter().enumerate() {
        if let Some(depth) = skip_below {
            if row.depth() > depth {
                continue;
            }
            skip_below = None;
        }
        let indent = row.depth().min(6) as f32 * 14.0;
        match row {
            crabby_pdf::LayerDisplayRow::Heading { label, depth, path } => {
                let key = layer_heading_key(*depth, path, label);
                let collapsed = app.collapsed_layer_headings.contains(&key);
                let child_count = display[position + 1..]
                    .iter()
                    .take_while(|next| next.depth() > *depth)
                    .filter(|next| next.group_index().is_some())
                    .count();
                rows.push(LayerRow {
                    rect: Rect::new(8.0 + indent, y, SIDEBAR_W - 16.0 - indent, 24.0),
                    index: None,
                    name: label.clone(),
                    depth: *depth,
                    path: path.clone(),
                    visible: false,
                    heading_key: Some(key),
                    collapsed,
                    child_count,
                    toggleable: false,
                    locked: false,
                    intents: Vec::new(),
                    modified: false,
                });
                y += 28.0;
                if collapsed {
                    skip_below = Some(*depth);
                }
            }
            crabby_pdf::LayerDisplayRow::Group { index, depth, path } => {
                let group = &oc.groups()[*index];
                rows.push(LayerRow {
                    rect: Rect::new(8.0 + indent, y, SIDEBAR_W - 16.0 - indent, 44.0),
                    index: Some(*index),
                    name: layer_display_name(group),
                    depth: *depth,
                    path: path.clone(),
                    visible: oc.effective_visible(group),
                    heading_key: None,
                    collapsed: false,
                    child_count: 0,
                    toggleable: oc.is_toggleable(group),
                    locked: group.locked,
                    intents: group.intents.clone(),
                    modified: oc.override_for(group.object).is_some(),
                });
                y += 48.0;
            }
        }
    }
    rows
}

/// "Reset to document defaults" button under the layer rows,
/// present while a session toggle or an alternate
/// configuration is in effect.
fn layer_reset_rect(app: &App) -> Option<Rect> {
    let oc = app.doc.optional_content();
    if !oc.has_overrides() && oc.selected_configuration() == 0 {
        return None;
    }
    let rows = layer_rows(app);
    let bottom = rows
        .last()
        .map(|row| row.rect.bottom())
        .unwrap_or_else(|| toolbar_h() + 80.0 - app.sidebar_scroll);
    Some(Rect::new(8.0, bottom + 8.0, SIDEBAR_W - 16.0, 32.0))
}

/// Semantic registry entries for the Layers tab: each
/// configuration is a RadioButton (checked = in effect) in
/// one "Layer configurations" group, and each toggle
/// is a CheckBox (checked = visible, disabled = locked or
/// intent-exempt) in one roving "Layers" group, so keyboard
/// and assistive technology see the same controls the
/// pointer hits. `/Order` headings are Group entries, and a
/// toggle nested under headings names its group path, so
/// the tree structure survives without the indentation.
/// (App-wide AT-SPI publishing is a separate slice; these
/// entries are registry-ready.)
fn layer_semantics(app: &App) -> Vec<(Rect, String, suite::HitMeta)> {
    let mut out: Vec<(Rect, String, suite::HitMeta)> = layer_config_rows(app)
        .into_iter()
        .map(|(rect, index, name, is_default, selected)| {
            let label = if is_default {
                format!("Layer configuration {name} (default)")
            } else {
                format!("Layer configuration {name}")
            };
            let meta = suite::HitMeta::button(label)
                .role(Role::RadioButton)
                .checked(selected)
                .group("Layer configurations");
            (rect, format!("layer-config-{index}"), meta)
        })
        .collect();
    out.extend(layer_context_rows(app).into_iter().map(|row| {
        let (id, label) = match row.kind {
            LayerContextKind::Zoom => (
                "layer-context-zoom",
                format!(
                    "Zoom for zoom-managed layers, currently {}; activate to change zoom",
                    row.value
                ),
            ),
            LayerContextKind::Language if row.editing => (
                "layer-context-language",
                format!(
                    "Editing language for language-managed layers, draft {}; type a locale tag, Tab cycles document choices, Enter applies, Escape cancels",
                    row.value.trim_end_matches('|')
                ),
            ),
            LayerContextKind::Language => (
                "layer-context-language",
                format!(
                    "Language for language-managed layers, currently {}{}; activate to type a locale tag",
                    row.value,
                    if row.value.ends_with("(OS)") {
                        ", from the operating system locale"
                    } else {
                        ""
                    }
                ),
            ),
            LayerContextKind::User if row.editing => (
                "layer-context-user",
                format!(
                    "Editing user identity for user-managed layers, draft {}; type a name or Ind, Title or Org prefixed name, Tab cycles document choices, Enter applies, Escape cancels",
                    row.value.trim_end_matches('|')
                ),
            ),
            LayerContextKind::User => (
                "layer-context-user",
                format!(
                    "User identity for user-managed layers, currently {}; activate to type an identity",
                    row.value
                ),
            ),
        };
        (
            row.rect,
            id.into(),
            suite::HitMeta::button(label).group("Layer context"),
        )
    }));
    out.extend(
        layer_rows(app)
            .into_iter()
            .enumerate()
            .map(|(position, row)| match row.index {
                None => {
                    let state = if row.collapsed {
                        "collapsed"
                    } else {
                        "expanded"
                    };
                    let label = if row.path.is_empty() {
                        format!(
                            "Layer group {}, {state}, {} layers",
                            row.name, row.child_count
                        )
                    } else {
                        format!(
                            "Layer group {}, in {}, {state}, {} layers",
                            row.name,
                            row.path.join(" > "),
                            row.child_count
                        )
                    };
                    let meta = suite::HitMeta::button(label)
                        .role(Role::ToggleButton)
                        .checked(!row.collapsed)
                        .group("Layers");
                    (row.rect, format!("layer-heading-{position}"), meta)
                }
                Some(index) => {
                    let state = if row.locked {
                        "locked by the document"
                    } else if !row.toggleable {
                        "always visible in the viewing context"
                    } else if row.visible {
                        "visible"
                    } else {
                        "hidden"
                    };
                    let label = if row.path.is_empty() {
                        format!("Layer {}, {state}", row.name)
                    } else {
                        format!("Layer {}, in {}, {state}", row.name, row.path.join(" > "))
                    };
                    let meta = suite::HitMeta::button(label)
                        .role(Role::CheckBox)
                        .checked(row.visible)
                        .disabled(!row.toggleable)
                        .group("Layers");
                    (row.rect, format!("layer-{index}"), meta)
                }
            }),
    );
    if let Some(rect) = layer_reset_rect(app) {
        out.push((
            rect,
            "layer-reset".into(),
            suite::HitMeta::button("Reset layers to document defaults").group("Layers"),
        ));
    }
    out
}

/// Document-tools card pinned to the sidebar bottom: Forms,
/// exports, rotate, undo/redo in a 2x3 grid.
/// Visible outline rows (collapsed parents hide their
/// descendants), shared by drawing, pointer, keyboard and
/// semantics so all four see the same tree.
fn outline_visible_rows(app: &App) -> Vec<crabby_pdf::OutlineRow> {
    let rows = outline_rows(app.doc.outline(), app.doc.page_count());
    visible_rows(&rows, &app.collapsed_outline)
        .into_iter()
        .cloned()
        .collect()
}

fn outline_row_rect(index: usize, scroll: f32) -> Rect {
    let top = toolbar_h() + 50.0;
    Rect::new(
        8.0,
        top + 4.0 + index as f32 * 34.0 - scroll,
        SIDEBAR_W - 16.0,
        32.0,
    )
}

/// Semantic registry entries for the Outline tab: TreeItems
/// naming level, expanded/collapsed state and destination
/// page, selected = current page section.
fn outline_semantics(app: &App) -> Vec<(Rect, String, suite::HitMeta)> {
    outline_visible_rows(app)
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let collapsed = app.collapsed_outline.contains(&collapse_key(row));
            let state = if row.has_children {
                if collapsed {
                    ", collapsed"
                } else {
                    ", expanded"
                }
            } else {
                ""
            };
            let dest = match row.page {
                Some(page) => format!(", page {}", app.doc.page_label(page)),
                None => ", no destination".to_string(),
            };
            let meta = suite::HitMeta::button(format!(
                "{}, level {}{}{}",
                row.path.join(" > "),
                row.depth + 1,
                state,
                dest
            ))
            .role(Role::TreeItem)
            .checked(row.has_children && !collapsed)
            .selected(row.page == Some(app.view.page))
            .group("Outline");
            (
                outline_row_rect(i, app.sidebar_scroll),
                format!("outline-{i}"),
                meta,
            )
        })
        .collect()
}

fn toggle_outline_row(app: &mut App, row: &crabby_pdf::OutlineRow) {
    if !row.has_children {
        return;
    }
    let key = collapse_key(row);
    if app.collapsed_outline.remove(&key) {
        app.status = format!("Outline: {} expanded", row.title);
    } else {
        app.collapsed_outline.insert(key);
        app.status = format!("Outline: {} collapsed", row.title);
    }
}

/// Annotation tool row at the top of the Notes tab: every
/// markup kind the model/bake layer supports is creatable
/// from the GUI, not just highlight + note. Shared by
/// drawing, pointer clicks and the semantic registry.
fn note_tool_buttons() -> Vec<(Rect, Tool, &'static str)> {
    let top = toolbar_h() + 50.0;
    // Two rows so full labels fit the sidebar width.
    let rows: [[(Tool, &'static str); 3]; 2] = [
        [
            (Tool::Highlight, "Highlight"),
            (Tool::Underline, "Underline"),
            (Tool::Strikeout, "Strikeout"),
        ],
        [
            (Tool::FreeText, "Free text"),
            (Tool::Note, "Note"),
            (Tool::Select, "Select"),
        ],
    ];
    let bw = (SIDEBAR_W - 16.0 - 2.0 * 4.0) / 3.0;
    rows.iter()
        .enumerate()
        .flat_map(|(row, tools)| {
            tools.iter().enumerate().map(move |(i, (tool, label))| {
                (
                    Rect::new(
                        8.0 + i as f32 * (bw + 4.0),
                        top + 4.0 + row as f32 * 32.0,
                        bw,
                        28.0,
                    ),
                    *tool,
                    *label,
                )
            })
        })
        .collect()
}

/// Semantic registry entries for the Notes-tab tool row:
/// toggle buttons, checked = active tool, one roving group.
fn note_tool_semantics(app: &App) -> Vec<(Rect, String, suite::HitMeta)> {
    note_tool_buttons()
        .into_iter()
        .map(|(rect, tool, _)| {
            let hint = match tool {
                Tool::Select => "click a note pin to open it",
                Tool::Note => "click a spot on the page to add a note",
                Tool::FreeText => "drag a box on the page, then type the text",
                _ => "drag over the page to mark it up",
            };
            let meta = suite::HitMeta::button(format!("{} annotation tool, {hint}", tool.label()))
                .role(Role::ToggleButton)
                .checked(app.tool == tool)
                .group("Annotation tools");
            (rect, format!("note-tool-{}", tool.label()), meta)
        })
        .collect()
}

fn set_tool(app: &mut App, tool: Tool) {
    app.tool = if app.tool == tool { Tool::Select } else { tool };
    app.status = match app.tool {
        Tool::Select => "Select tool".into(),
        Tool::Note => "Note tool: click a spot on the page".into(),
        Tool::FreeText => "Free text tool: drag a box on the page".into(),
        t => format!("{} tool: drag over the page", t.label()),
    };
}

fn sidebar_tools(h: f32, app: &App) -> Vec<(Rect, ToolAction, String, bool, bool)> {
    // (rect, action, label, enabled, active)
    let card_y = h - status_h() - 204.0;
    let bw = (SIDEBAR_W - 32.0) / 2.0;
    let items: [(ToolAction, String, bool, bool); 10] = [
        (
            ToolAction::Forms,
            if app.doc.has_form() {
                format!("Forms ({})", app.doc.form.fields.len())
            } else {
                "Forms".into()
            },
            true,
            app.dialog == Dialog::Forms,
        ),
        (
            ToolAction::Files,
            if app.doc.embedded_files().is_empty() {
                crabby_pdf::tr_chrome(app.locale, "files").into()
            } else {
                format!(
                    "{} ({})",
                    crabby_pdf::tr_chrome(app.locale, "files"),
                    app.doc.embedded_files().len()
                )
            },
            true,
            app.dialog == Dialog::Attachments,
        ),
        (
            ToolAction::Properties,
            crabby_pdf::tr_chrome(app.locale, "properties").into(),
            true,
            app.dialog == Dialog::Properties,
        ),
        (
            ToolAction::Organize,
            crabby_pdf::tr_chrome(app.locale, "organize").into(),
            app.doc.page_count() > 0,
            app.dialog == Dialog::Organize,
        ),
        (
            ToolAction::MergeSplit,
            "Merge/Split".into(),
            app.doc.page_count() > 0,
            app.dialog == Dialog::MergeSplit,
        ),
        (
            ToolAction::ExportText,
            crabby_pdf::tr_chrome(app.locale, "export_text").into(),
            true,
            false,
        ),
        (
            ToolAction::ExportNotes,
            "Notes .md".into(),
            !app.annotations.items.is_empty(),
            false,
        ),
        (
            ToolAction::Rotate,
            format!(
                "{} {}°",
                crabby_pdf::tr_chrome(app.locale, "rotate"),
                app.view.rotation
            ),
            true,
            false,
        ),
        (
            ToolAction::Undo,
            crabby_pdf::tr_chrome(app.locale, "undo").into(),
            app.history.can_undo(),
            false,
        ),
        (
            ToolAction::Redo,
            crabby_pdf::tr_chrome(app.locale, "redo").into(),
            app.history.can_redo(),
            false,
        ),
    ];
    items
        .into_iter()
        .enumerate()
        .map(|(i, (action, label, enabled, active))| {
            let col = (i % 2) as f32;
            let row = (i / 2) as f32;
            (
                Rect::new(
                    12.0 + col * (bw + 8.0),
                    card_y + 26.0 + row * 34.0,
                    bw,
                    30.0,
                ),
                action,
                label,
                enabled,
                active,
            )
        })
        .collect()
}

fn canvas_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        SIDEBAR_W,
        toolbar_h(),
        (w - SIDEBAR_W).max(50.0),
        (h - toolbar_h() - status_h()).max(50.0),
    )
}

/// Display rect + scale for the current page.
fn page_display(app: &App, w: f32, h: f32) -> (Rect, f32, (f32, f32)) {
    let canvas = canvas_rect(w, h);
    let (pw, ph) = app.doc.page_size(app.view.page).unwrap_or((612.0, 792.0));
    let scale = app
        .view
        .effective_scale(canvas.width(), canvas.height(), pw, ph, 56.0);
    let (rw, rh) = app.view.rotated_size(pw, ph);
    let disp_w = rw * scale;
    let disp_h = rh * scale;
    let x = canvas.x() + ((canvas.width() - disp_w) / 2.0).max(14.0) - app.view.scroll_x;
    let y = canvas.y() + ((canvas.height() - disp_h) / 2.0).max(14.0) - app.view.scroll_y;
    (Rect::new(x, y, disp_w, disp_h), scale, (pw, ph))
}

/// Page-points rect -> rotated display-points rect.
fn rotate_rect(r: PageRect, pw: f32, ph: f32, rotation: u16) -> PageRect {
    match rotation % 360 {
        90 => PageRect::new(ph - (r.y + r.h), r.x, r.h, r.w),
        180 => PageRect::new(pw - (r.x + r.w), ph - (r.y + r.h), r.w, r.h),
        270 => PageRect::new(r.y, pw - (r.x + r.w), r.h, r.w),
        _ => r,
    }
}

/// Rotated display point (points) -> page point.
fn unrotate_point(x: f32, y: f32, pw: f32, ph: f32, rotation: u16) -> (f32, f32) {
    match rotation % 360 {
        90 => (y, ph - x),
        180 => (pw - x, ph - y),
        270 => (pw - y, x),
        _ => (x, y),
    }
}

fn rotate_image(img: &Image, rotation: u16) -> Image {
    match rotation % 360 {
        0 => Image::new(img.width, img.height, img.pixels.clone()),
        180 => {
            let mut px = img.pixels.clone();
            px.reverse();
            Image::new(img.width, img.height, px)
        }
        90 | 270 => {
            let (w, h) = (img.width as usize, img.height as usize);
            let mut px = vec![0u32; w * h];
            for y in 0..h {
                for x in 0..w {
                    let (dx, dy) = if rotation % 360 == 90 {
                        (h - 1 - y, x)
                    } else {
                        (y, w - 1 - x)
                    };
                    px[dy * h + dx] = img.pixels[y * w + x];
                }
            }
            Image::new(img.height, img.width, px)
        }
        _ => Image::new(img.width, img.height, img.pixels.clone()),
    }
}

// ---------- accessibility registry (issue #9) ----------
// One registry for pointer, keyboard and AT: build_hits
// registers every visible control with its accessible
// name/role/state in Tab order each frame; modal dialogs
// register only their own controls, so traversal is trapped
// inside while open. Activation by id is the single path
// shared by pointer clicks, Enter/Space and AT commands.

fn action_id(action: Action) -> &'static str {
    match action {
        Action::Open => "action:open",
        Action::Prev => "action:prev-page",
        Action::Next => "action:next-page",
        Action::ZoomOut => "action:zoom-out",
        Action::ZoomIn => "action:zoom-in",
        Action::FitPage => "action:fit-page",
        Action::FitWidth => "action:fit-width",
        Action::Search => "action:search",
        Action::HighlightTool => "action:highlight-tool",
        Action::NoteTool => "action:note-tool",
        Action::Save => "action:save",
        Action::Bake => "action:bake",
        Action::Print => "action:print",
        Action::ThemeCycle => "action:theme",
    }
}

fn tool_action_id(action: ToolAction) -> &'static str {
    match action {
        ToolAction::Forms => "tool:forms",
        ToolAction::Files => "tool:files",
        ToolAction::Properties => "tool:properties",
        ToolAction::Organize => "tool:organize",
        ToolAction::MergeSplit => "tool:merge-split",
        ToolAction::ExportText => "tool:export-text",
        ToolAction::ExportNotes => "tool:export-notes",
        ToolAction::Rotate => "tool:rotate",
        ToolAction::Undo => "tool:undo",
        ToolAction::Redo => "tool:redo",
    }
}

fn build_hits(app: &mut App, w: f32, h: f32) {
    app.hits.clear();
    // Modal password prompt: only its own controls exist.
    if let Some(prompt) = &app.prompt {
        let (_, field, unlock, cancel) = prompt_rects(w, h, prompt.error().is_some());
        // Character count only: the password itself never
        // reaches the semantics tree.
        app.hits.push_semantic(
            field,
            "password-field",
            HitMeta::button(format!(
                "{}, {} {}",
                crabby_pdf::tr_chrome(app.locale, "password"),
                prompt.char_count(),
                crabby_pdf::tr_chrome(app.locale, "characters_entered")
            ))
            .role(ui::Role::TextField),
        );
        app.hits.push_semantic(
            cancel,
            "password-cancel",
            HitMeta::button(crabby_pdf::tr_chrome(app.locale, "close"))
                .access_key('c')
                .shortcut("Esc"),
        );
        app.hits.push_semantic(
            unlock,
            "password-unlock",
            HitMeta::button(crabby_pdf::tr_chrome(app.locale, "unlock"))
                .access_key('u')
                .shortcut("Enter"),
        );
        return;
    }
    match &app.dialog {
        Dialog::Print => {
            let rect = print_dialog_rect(w, h);
            let value_x = rect.right() - 222.0;
            let rows_y = rect.y() + 66.0;
            let row = |i: usize| Rect::new(value_x, rows_y + i as f32 * 44.0, 200.0, 32.0);
            let orientation = match app.print.orientation {
                crabby_pdf::print::Orientation::Portrait => "Portrait",
                crabby_pdf::print::Orientation::Landscape => "Landscape",
                crabby_pdf::print::Orientation::Auto => "Auto",
            };
            let range = match &app.print.range {
                PageRange::All => "All pages".to_string(),
                PageRange::Current(pg) => format!("Current page ({})", pg + 1),
                PageRange::Custom(s) if s.is_empty() => "Custom, type a range".to_string(),
                PageRange::Custom(s) => format!("Custom: {s}"),
            };
            let scale = match app.print.scale {
                crabby_pdf::print::PrintScale::FitToPage => "Fit to page",
                crabby_pdf::print::PrintScale::ActualSize => "Actual size",
                crabby_pdf::print::PrintScale::Custom(_) => "Custom",
            };
            let color = match app.print.color {
                ColorMode::Color => "Color",
                ColorMode::Grayscale => "Grayscale",
            };
            let sides = match app.print.duplex {
                Duplex::OneSided => "One sided",
                Duplex::LongEdge => "Two sided, long edge",
                Duplex::ShortEdge => "Two sided, short edge",
            };
            for (i, id, label) in [
                (
                    0,
                    "print:paper",
                    format!("Paper: {}", app.print.paper.label()),
                ),
                (
                    1,
                    "print:orientation",
                    format!("Orientation: {orientation}"),
                ),
                (3, "print:pages", format!("Pages: {range}")),
                (4, "print:scale", format!("Scale: {scale}")),
                (5, "print:color", format!("Color: {color}")),
                (6, "print:sides", format!("Sides: {sides}")),
            ] {
                app.hits
                    .push_semantic(row(i), id, HitMeta::button(label).group("Print setup"));
            }
            app.hits.push_semantic(
                Rect::new(value_x, rows_y + 88.0, 36.0, 32.0),
                "print:copies-minus",
                HitMeta::button(format!("Copies: {}, fewer", app.print.copies))
                    .group("Print setup"),
            );
            app.hits.push_semantic(
                Rect::new(rect.right() - 58.0, rows_y + 88.0, 36.0, 32.0),
                "print:copies-plus",
                HitMeta::button(format!("Copies: {}, more", app.print.copies)).group("Print setup"),
            );
            app.hits.push_semantic(
                Rect::new(rect.right() - 222.0, rect.bottom() - 52.0, 96.0, 36.0),
                "print:cancel",
                HitMeta::button("Cancel").shortcut("Esc"),
            );
            app.hits.push_semantic(
                Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0),
                "print:print",
                HitMeta::button("Print"),
            );
            return;
        }
        Dialog::Note(_) => {
            let rect = Rect::new((w - 440.0) / 2.0, (h - 240.0) / 2.0, 440.0, 240.0);
            let field = Rect::new(rect.x() + 22.0, rect.y() + 58.0, rect.width() - 44.0, 96.0);
            app.hits.push_semantic(
                field,
                "note-field",
                HitMeta::button(format!("Note text: {}", app.note_draft)).role(ui::Role::TextField),
            );
            app.hits.push_semantic(
                Rect::new(rect.x() + 22.0, rect.bottom() - 52.0, 96.0, 36.0),
                "note:delete",
                HitMeta::button("Delete note"),
            );
            app.hits.push_semantic(
                Rect::new(rect.right() - 222.0, rect.bottom() - 52.0, 96.0, 36.0),
                "note:cancel",
                HitMeta::button("Cancel").shortcut("Esc"),
            );
            app.hits.push_semantic(
                Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0),
                "note:save",
                HitMeta::button("Save note").shortcut("Enter"),
            );
            return;
        }
        Dialog::OpenRecent => {
            let rect = Rect::new((w - 520.0) / 2.0, (h - 420.0) / 2.0, 520.0, 420.0);
            let x = rect.x() + 22.0;
            let mut y = rect.y() + 78.0;
            app.hits.push_semantic(
                Rect::new(x, y, rect.width() - 44.0, 40.0),
                "recent:sample",
                HitMeta::button("Crabby PDF Sample, generated sample document")
                    .role(ui::Role::ListItem)
                    .group("Recent files"),
            );
            y += 46.0;
            for (i, entry) in app.recent.entries.iter().enumerate() {
                if y > rect.bottom() - 90.0 {
                    break;
                }
                app.hits.push_semantic(
                    Rect::new(x, y, rect.width() - 44.0, 40.0),
                    format!("recent:{i}"),
                    HitMeta::button(format!(
                        "{}, page {}",
                        entry.display_name(),
                        entry.last_page + 1
                    ))
                    .role(ui::Role::ListItem)
                    .group("Recent files"),
                );
                y += 46.0;
            }
            app.hits.push_semantic(
                Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0),
                "recent:close",
                HitMeta::button("Close").shortcut("Esc"),
            );
            return;
        }
        Dialog::Forms => {
            let rect = forms_dialog_rect(app, w, h);
            for (idx, row) in form_rows(app, w, h) {
                let field = &app.doc.form.fields[idx];
                let raw = field.value.as_text();
                // Password form fields publish a count only.
                let shown = if field.password && !raw.is_empty() {
                    format!("{} characters entered", raw.chars().count())
                } else if raw.is_empty() {
                    match field.kind {
                        FieldKind::Button => "Off".to_string(),
                        FieldKind::Signature => "Not signed".to_string(),
                        FieldKind::PushButton => "Push button".to_string(),
                        _ => "Empty".to_string(),
                    }
                } else {
                    raw
                };
                let mut label = field.label();
                if field.required {
                    label.push_str(", required");
                }
                let meta = HitMeta::button(format!("{label}: {shown}"))
                    .group("Form fields")
                    .selected(idx == app.form_selected);
                let meta = match field.kind {
                    FieldKind::Text => meta.role(ui::Role::TextField),
                    FieldKind::Button => meta.role(ui::Role::CheckBox).checked(
                        !field.value.as_text().is_empty()
                            && !field.value.as_text().eq_ignore_ascii_case("off"),
                    ),
                    _ => meta,
                };
                app.hits.push_semantic(row, format!("form:{idx}"), meta);
            }
            let x = rect.x() + 22.0;
            app.hits.push_semantic(
                Rect::new(x, rect.bottom() - 52.0, 96.0, 36.0),
                "forms:reset",
                HitMeta::button("Reset form").disabled(app.doc.form.fields.is_empty()),
            );
            app.hits.push_semantic(
                Rect::new(rect.right() - 222.0, rect.bottom() - 52.0, 96.0, 36.0),
                "forms:close",
                HitMeta::button("Close").shortcut("Esc"),
            );
            app.hits.push_semantic(
                Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 104.0, 36.0),
                "forms:export",
                HitMeta::button("Export XFDF"),
            );
            return;
        }
        Dialog::Attachments => {
            let rect = attachments_dialog_rect(app, w, h);
            for (idx, row) in attachment_rows(app, w, h) {
                let file = &app.doc.embedded_files()[idx];
                let detail = match &file.error {
                    Some(error) => format!("cannot save: {error}"),
                    None => format!(
                        "{} bytes{}",
                        file.data.len(),
                        file.mime
                            .as_ref()
                            .map(|m| format!(", {m}"))
                            .unwrap_or_default()
                    ),
                };
                app.hits.push_semantic(
                    row,
                    format!("file:{idx}"),
                    HitMeta::button(format!("Save attachment {}: {detail}", file.name))
                        .group("Embedded files")
                        .role(ui::Role::ListItem)
                        .selected(idx == app.attachment_selected)
                        .disabled(file.error.is_some()),
                );
            }
            app.hits.push_semantic(
                Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0),
                "files:close",
                HitMeta::button("Close").shortcut("Esc"),
            );
            return;
        }
        Dialog::Organize => {
            let rect = organize_dialog_rect(w, h);
            for (idx, row) in organize_rows(app, w, h) {
                app.hits.push_semantic(
                    row,
                    format!("organize:row:{idx}"),
                    HitMeta::button(organize_row_label(app, idx))
                        .group("Organized pages")
                        .role(ui::Role::ListItem)
                        .selected(idx == app.organize_selected),
                );
            }
            for (id, label, enabled, brow) in organize_buttons(app, w, h) {
                app.hits.push_semantic(
                    brow,
                    id,
                    HitMeta::button(label)
                        .group("Page organizer")
                        .disabled(!enabled),
                );
            }
            let _ = rect;
            return;
        }
        Dialog::MergeSplit => {
            let (ranges, other) = merge_split_fields(w, h);
            app.hits.push_semantic(
                ranges,
                "merge:ranges",
                HitMeta::button(format!("Split ranges: {}", app.merge_ranges))
                    .group("Merge or split")
                    .role(ui::Role::TextField),
            );
            app.hits.push_semantic(
                other,
                "merge:other",
                HitMeta::button(format!("PDF to append: {}", app.merge_other_path))
                    .group("Merge or split")
                    .role(ui::Role::TextField),
            );
            for (id, label, brow) in merge_split_buttons(w, h) {
                app.hits
                    .push_semantic(brow, id, HitMeta::button(label).group("Merge or split"));
            }
            return;
        }
        Dialog::Properties => {
            let rect = properties_dialog_rect(w, h);
            app.hits.push_semantic(
                Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0),
                "properties:close",
                HitMeta::button("Close document properties").shortcut("Esc"),
            );
            return;
        }
        Dialog::None => {}
    }

    // Toolbar (one roving Tab stop, arrows move inside).
    for (rect, action, _label, enabled, active) in toolbar_buttons(w, app) {
        let (name, key, shortcut): (String, Option<char>, Option<&str>) = match action {
            Action::Open => ("Open recent files".into(), Some('o'), None),
            Action::Prev => ("Previous page".into(), None, Some("PageUp")),
            Action::Next => ("Next page".into(), None, Some("PageDown")),
            Action::ZoomOut => ("Zoom out".into(), None, Some("Ctrl+-")),
            Action::ZoomIn => ("Zoom in".into(), None, Some("Ctrl++")),
            Action::FitPage => ("Fit page".into(), Some('f'), None),
            Action::FitWidth => ("Fit width".into(), Some('w'), None),
            Action::Search => ("Search".into(), Some('s'), Some("Ctrl+F")),
            Action::HighlightTool => ("Highlight tool".into(), Some('h'), None),
            Action::NoteTool => ("Note tool".into(), Some('n'), None),
            Action::Save => ("Save annotations".into(), Some('v'), Some("Ctrl+S")),
            Action::Bake => (
                "Bake annotations into a copy".into(),
                Some('b'),
                Some("Ctrl+B"),
            ),
            Action::Print => ("Print".into(), Some('p'), Some("Ctrl+P")),
            Action::ThemeCycle => (format!("Theme: {}", app.theme_label()), Some('t'), None),
        };
        let toggle = matches!(
            action,
            Action::FitPage
                | Action::FitWidth
                | Action::Search
                | Action::HighlightTool
                | Action::NoteTool
        );
        let mut meta = HitMeta::button(name)
            .group("Toolbar")
            .disabled(!enabled)
            .selected(active)
            .checked(active);
        if toggle {
            meta = meta.role(ui::Role::ToggleButton);
        }
        if let Some(k) = key {
            meta = meta.access_key(k);
        }
        if let Some(sc) = shortcut {
            meta = meta.shortcut(sc);
        }
        app.hits.push_semantic(rect, action_id(action), meta);
    }
    // Sidebar tabs (roving group).
    for (rect, tab, label) in sidebar_tabs() {
        app.hits.push_semantic(
            rect,
            format!("tab:{}", label.to_ascii_lowercase()),
            HitMeta::button(label)
                .role(ui::Role::Tab)
                .group("Sidebar")
                .selected(app.tab == tab),
        );
    }
    // Visible sidebar rows (roving group per tab).
    let top = toolbar_h() + 50.0;
    let bottom = h - status_h() - 212.0;
    let visible = |rect: Rect| rect.bottom() > top && rect.y() < bottom;
    match app.tab {
        SidebarTab::Outline => {
            let mut flat = Vec::new();
            crabby_pdf::OutlineItem::flatten(app.doc.outline(), &mut flat);
            let mut y = top + 4.0 - app.sidebar_scroll;
            for (i, item) in flat.iter().enumerate() {
                let rect = Rect::new(8.0, y, SIDEBAR_W - 16.0, 32.0);
                if visible(rect) {
                    let label = match item.page {
                        Some(page) => {
                            format!("{}, page {}", item.title, app.doc.page_label(page))
                        }
                        None => item.title.clone(),
                    };
                    app.hits.push_semantic(
                        rect,
                        format!("outline:{i}"),
                        HitMeta::button(label)
                            .role(ui::Role::ListItem)
                            .group("Outline")
                            .selected(item.page == Some(app.view.page))
                            .disabled(item.page.is_none()),
                    );
                }
                y += 34.0;
            }
        }
        SidebarTab::Pages => {
            let mut y = top + 6.0 - app.sidebar_scroll;
            for page in 0..app.doc.page_count() {
                let card = Rect::new(52.0, y, 150.0, 168.0);
                if visible(card) {
                    app.hits.push_semantic(
                        card,
                        format!("page-thumb:{page}"),
                        HitMeta::button(format!(
                            "Page {} of {}",
                            app.doc.page_label(page),
                            app.doc.page_count()
                        ))
                        .role(ui::Role::ListItem)
                        .group("Pages")
                        .selected(page == app.view.page),
                    );
                }
                y += 144.0;
            }
        }
        SidebarTab::Layers => {
            for (rect, id, meta) in layer_semantics(app) {
                if visible(rect) {
                    app.hits.push_semantic(rect, id, meta);
                }
            }
        }
        SidebarTab::Notes => {
            let mut y = top + 4.0 - app.sidebar_scroll;
            for item in app.annotations.sorted() {
                let rect = Rect::new(8.0, y, SIDEBAR_W - 16.0, 44.0);
                if visible(rect) {
                    app.hits.push_semantic(
                        rect,
                        format!("annotation:{}", item.id),
                        HitMeta::button(format!(
                            "{}: {}, page {}",
                            item.kind.name(),
                            item.label(),
                            app.doc.page_label(item.page)
                        ))
                        .role(ui::Role::ListItem)
                        .group("Annotations")
                        .selected(item.page == app.view.page),
                    );
                }
                y += 48.0;
            }
        }
    }
    // Document tools card (roving group).
    for (rect, action, label, enabled, active) in sidebar_tools(h, app) {
        let name = match action {
            ToolAction::Forms => format!("Form fields, {}", label),
            ToolAction::Files => format!("Embedded files, {}", label),
            ToolAction::Rotate => format!("Rotate view, currently {} degrees", app.view.rotation),
            ToolAction::Organize => "Organize pages".into(),
            ToolAction::MergeSplit => "Merge or split PDF".into(),
            _ => label,
        };
        app.hits.push_semantic(
            rect,
            tool_action_id(action),
            HitMeta::button(name)
                .group("Document tools")
                .disabled(!enabled)
                .selected(active),
        );
    }
    // Page view: one Tab stop naming the current page.
    let (disp, _, _) = page_display(app, w, h);
    app.hits.push_semantic(
        disp,
        "page",
        HitMeta::button(format!(
            "Page {} of {}: {}",
            app.doc.page_label(app.view.page),
            app.doc.page_count(),
            app.doc.title
        ))
        .role(ui::Role::Image),
    );
    // Link annotations on this page: real Link-role stops
    // after the page, topmost for pointer hit-testing.
    {
        let labels = app.doc.page_labels();
        for (index, link) in app.doc.links().iter().enumerate() {
            if link.page != app.view.page {
                continue;
            }
            let rect = link_screen_rect(app, link, w, h);
            app.hits.push_semantic(
                rect,
                format!("link:{index}"),
                HitMeta::button(link.label(&labels))
                    .role(ui::Role::Link)
                    .group("Links"),
            );
        }
    }
    // Search bar (after page so Tab reaches it last; opening
    // search moves focus into the field explicitly).
    if app.search_open {
        let rect = search_bar_rect(w);
        let field = Rect::new(rect.x() + 10.0, rect.y() + 7.0, 200.0, 30.0);
        app.hits.push_semantic(
            field,
            "search-field",
            HitMeta::button(format!(
                "Search document: {}, {}",
                app.search_query,
                app.search.status_label()
            ))
            .role(ui::Role::TextField)
            .shortcut("Ctrl+F"),
        );
        let names = [
            "Match case",
            "Whole word",
            "Previous match",
            "Next match",
            "Close search",
        ];
        let ids = [
            "search:case",
            "search:whole-word",
            "search:prev",
            "search:next",
            "search:close",
        ];
        let actives = [
            app.search_options.case_sensitive,
            app.search_options.whole_word,
            false,
            false,
            false,
        ];
        for (i, b) in search_bar_buttons(w).iter().enumerate() {
            let mut meta = HitMeta::button(names[i])
                .group("Search options")
                .selected(actives[i])
                .checked(actives[i]);
            if i < 2 {
                meta = meta.role(ui::Role::ToggleButton);
            }
            app.hits.push_semantic(*b, ids[i], meta);
        }
    }
}

/// First control of the open modal, if any (focus lands here).
fn modal_first_id(app: &App) -> Option<String> {
    if app.prompt.is_some() {
        return Some("password-field".into());
    }
    match &app.dialog {
        Dialog::Print => Some("print:paper".into()),
        Dialog::Note(_) => Some("note-field".into()),
        Dialog::OpenRecent => Some("recent:sample".into()),
        Dialog::Forms => {
            if app.doc.form.fields.is_empty() {
                Some("forms:close".into())
            } else {
                Some(format!("form:{}", app.form_selected))
            }
        }
        Dialog::Attachments => {
            if app.doc.embedded_files().is_empty() {
                Some("files:close".into())
            } else {
                Some(format!("file:{}", app.attachment_selected))
            }
        }
        Dialog::Properties => Some("properties:close".into()),
        Dialog::Organize => Some(format!("organize:row:{}", app.organize_selected)),
        Dialog::MergeSplit => Some("merge:ranges".into()),
        Dialog::None => None,
    }
}

fn handle_tool_action(app: &mut App, action: ToolAction) {
    match action {
        ToolAction::Forms => app.dialog = Dialog::Forms,
        ToolAction::Files => app.dialog = Dialog::Attachments,
        ToolAction::Properties => app.dialog = Dialog::Properties,
        ToolAction::Organize => app.open_organize(),
        ToolAction::MergeSplit => app.dialog = Dialog::MergeSplit,
        ToolAction::ExportText => app.export_text(),
        ToolAction::ExportNotes => app.export_notes(),
        ToolAction::Rotate => {
            app.view.rotate_clockwise();
            app.page_cache = None;
            app.status = format!("View rotated to {} degrees", app.view.rotation);
            app.persist_reading_state();
        }
        ToolAction::Undo => app.undo_annotations(),
        ToolAction::Redo => app.redo_annotations(),
    }
}

/// Activate a control by semantic id: the one path shared by
/// pointer, Enter/Space and AT commands.
fn activate_id(app: &mut App, id: &str, w: f32, h: f32) {
    // Dialog row controls reuse the geometry click handlers at
    // the registered rect centre, so pointer/keyboard/AT can
    // never drift apart.
    let centre = app
        .hits
        .entries()
        .find(|(_, hid, _)| *hid == id)
        .map(|(r, _, _)| r.center());
    match id {
        "password-field" | "note-field" | "search-field" | "page" => {}
        "password-unlock" => app.submit_prompt(),
        "password-cancel" => app.cancel_prompt(),
        "print:cancel" => app.dialog = Dialog::None,
        "note:save" => {
            if let Dialog::Note(note_id) = app.dialog {
                let draft = app.note_draft.clone();
                app.checkpoint();
                app.annotations.update_note_text(note_id, draft);
                app.annotations_dirty = true;
                app.dialog = Dialog::None;
                app.status = "Note saved (Ctrl+S writes the sidecar)".into();
            }
        }
        "note:delete" => {
            if let Dialog::Note(note_id) = app.dialog {
                app.checkpoint();
                app.annotations.remove(note_id);
                app.annotations_dirty = true;
                app.dialog = Dialog::None;
            }
        }
        "note:cancel" => app.dialog = Dialog::None,
        "recent:sample" => {
            app.dialog = Dialog::None;
            app.status.clear();
            app.open_document(Document::sample());
        }
        "merge:ranges" | "merge:other" => {}
        "merge:split" => app.split_current(false),
        "merge:split-every" => app.split_current(true),
        "merge:append" => app.merge_current(),
        "recent:close" | "forms:close" | "files:close" | "properties:close" | "organize:close"
        | "merge:close" => app.dialog = Dialog::None,
        "search:case" => {
            app.search_options.case_sensitive = !app.search_options.case_sensitive;
            app.run_search();
        }
        "search:whole-word" => {
            app.search_options.whole_word = !app.search_options.whole_word;
            app.run_search();
        }
        "search:prev" => app.search_step(false),
        "search:next" => app.search_step(true),
        "search:close" => {
            app.search_open = false;
            app.pending_focus = Some("action:search".into());
        }
        _ => {
            if let Some(action) = [
                Action::Open,
                Action::Prev,
                Action::Next,
                Action::ZoomOut,
                Action::ZoomIn,
                Action::FitPage,
                Action::FitWidth,
                Action::Search,
                Action::HighlightTool,
                Action::NoteTool,
                Action::Save,
                Action::Bake,
                Action::Print,
                Action::ThemeCycle,
            ]
            .into_iter()
            .find(|a| action_id(*a) == id)
            {
                handle_action(app, action, w, h);
                if action == Action::Search && app.search_open {
                    app.pending_focus = Some("search-field".into());
                }
            } else if let Some(action) = [
                ToolAction::Forms,
                ToolAction::Files,
                ToolAction::Properties,
                ToolAction::Organize,
                ToolAction::MergeSplit,
                ToolAction::ExportText,
                ToolAction::ExportNotes,
                ToolAction::Rotate,
                ToolAction::Undo,
                ToolAction::Redo,
            ]
            .into_iter()
            .find(|a| tool_action_id(*a) == id)
            {
                handle_tool_action(app, action);
            } else if let Some(tab) = id.strip_prefix("tab:") {
                app.tab = match tab {
                    "pages" => SidebarTab::Pages,
                    "notes" => SidebarTab::Notes,
                    "layers" => SidebarTab::Layers,
                    _ => SidebarTab::Outline,
                };
                app.sidebar_scroll = 0.0;
                app.persist_reading_state();
            } else if let Some(rest) = id.strip_prefix("outline:") {
                if let Ok(i) = rest.parse::<usize>() {
                    let mut flat = Vec::new();
                    crabby_pdf::OutlineItem::flatten(app.doc.outline(), &mut flat);
                    if let Some(page) = flat.get(i).and_then(|item| item.page) {
                        app.goto_page(page);
                    }
                }
            } else if let Some(rest) = id.strip_prefix("page-thumb:") {
                if let Ok(page) = rest.parse::<usize>() {
                    app.goto_page(page);
                }
            } else if let Some(rest) = id.strip_prefix("annotation:") {
                if let Ok(ann_id) = rest.parse::<u64>() {
                    if let Some(item) = app
                        .annotations
                        .sorted()
                        .into_iter()
                        .find(|a| a.id == ann_id)
                    {
                        app.goto_page(item.page);
                    }
                }
            } else if let Some(rest) = id.strip_prefix("recent:") {
                if let Ok(i) = rest.parse::<usize>() {
                    if let Some(entry) = app.recent.entries.get(i) {
                        let path = entry.path.clone();
                        app.dialog = Dialog::None;
                        app.open_path(path);
                    }
                }
            } else if let Some(rest) = id.strip_prefix("link:") {
                if let Ok(index) = rest.parse::<usize>() {
                    app.follow_link(index);
                }
            } else if id.starts_with("layer-") {
                activate_layer_id(app, id);
            } else if id.starts_with("print:") {
                if let Some(pt) = centre {
                    print_dialog_click(app, pt, w, h);
                }
            } else if id.starts_with("form:") || id.starts_with("forms:") {
                if let Some(pt) = centre {
                    forms_dialog_click(app, pt, w, h);
                }
            } else if let Some(rest) = id.strip_prefix("organize:row:") {
                if let Ok(idx) = rest.parse::<usize>() {
                    if idx < app.organize_plan.entries.len() {
                        app.organize_selected = idx;
                    }
                }
            } else if let Some(rest) = id.strip_prefix("organize:") {
                app.organize_action(rest);
            } else if id.starts_with("file:") {
                if let Some(pt) = centre {
                    attachments_dialog_click(app, pt, w, h);
                }
            }
        }
    }
}

/// After keyboard/AT focus moves: form selection follows focus
/// in the forms dialog, layer row focus follows the Layers
/// roving group.
fn after_focus_move(app: &mut App, outcome: &A11yKeyOutcome) {
    if let A11yKeyOutcome::Focused(id) = outcome {
        if let Some(rest) = id.strip_prefix("form:") {
            if let Ok(idx) = rest.parse::<usize>() {
                if idx < app.doc.form.fields.len() {
                    app.form_selected = idx;
                }
            }
        }
        if let Some(rest) = id.strip_prefix("organize:row:") {
            if let Ok(idx) = rest.parse::<usize>() {
                if idx < app.organize_plan.entries.len() {
                    app.organize_selected = idx;
                }
            }
        }
        if let Some(rest) = id.strip_prefix("file:") {
            if let Ok(idx) = rest.parse::<usize>() {
                if idx < app.doc.embedded_files().len() {
                    app.attachment_selected = idx;
                }
            }
        }
        // Layers roving-group focus and the panel's own row
        // focus are one state: sync so Space/Enter and the
        // focus ring act on the row AT/keyboard landed on.
        if let Some(position) = id
            .strip_prefix("layer-heading-")
            .and_then(|n| n.parse::<usize>().ok())
        {
            if let Some(key) = layer_rows(app)
                .get(position)
                .and_then(|row| row.heading_key.clone())
            {
                app.layer_heading_focus = Some(key);
            }
        } else if let Some(index) = id
            .strip_prefix("layer-")
            .and_then(|n| n.parse::<usize>().ok())
        {
            app.layer_heading_focus = None;
            app.layer_focus = index;
        }
    }
}

/// Drain AT commands queued by the bridge through the same
/// activation paths as keyboard input. Password/form-password
/// text is accepted into the masked buffers only and never
/// published back. Returns true when anything changed.
fn poll_a11y_commands(app: &mut App, w: f32, h: f32) -> bool {
    let commands = app.a11y_shared.drain_commands();
    if commands.is_empty() {
        return false;
    }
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
                    activate_id(app, &action_id, w, h);
                }
            }
            ui::A11yCommand::Focus { action_id } => {
                if app.a11y.focus(&action_id) {
                    after_focus_move(app, &A11yKeyOutcome::Focused(action_id));
                }
            }
            ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                "search-field" => {
                    app.search_query = text.chars().take(256).collect();
                    app.run_search();
                }
                "note-field" => app.note_draft = text,
                "merge:ranges" => app.merge_ranges = text.chars().take(256).collect(),
                "merge:other" => app.merge_other_path = text.chars().take(1024).collect(),
                "password-field" => {
                    if let Some(prompt) = &mut app.prompt {
                        while !prompt.is_empty() {
                            prompt.backspace();
                        }
                        prompt.push_str(&text);
                    }
                }
                "print:pages" => {
                    app.print_range_text = text
                        .chars()
                        .filter(|c| c.is_ascii_digit() || *c == '-' || *c == ',' || *c == ' ')
                        .collect();
                    app.print.range = PageRange::Custom(app.print_range_text.clone());
                }
                _ => {
                    if let Some(rest) = action_id.strip_prefix("form:") {
                        if let Ok(idx) = rest.parse::<usize>() {
                            if let Some(field) = app.doc.form.fields.get(idx).cloned() {
                                if field.kind == FieldKind::Text {
                                    if let Err(e) = app.doc.form.set_value(&field.name, &text) {
                                        app.status = e.to_string();
                                    }
                                }
                            }
                        }
                    }
                }
            },
            ui::A11yCommand::SelectChild {
                action_id, index, ..
            } => {
                let tree = app
                    .a11y
                    .semantic_tree("Crabby PDF", Rect::new(0.0, 0.0, w, h));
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
                    activate_id(app, &id, w, h);
                }
            }
            // No range values, multi-selection or caret control
            // in PDF: honestly unhandled.
            ui::A11yCommand::SetTextSelection { .. }
            | ui::A11yCommand::SetValue { .. }
            | ui::A11yCommand::SelectAll { .. }
            | ui::A11yCommand::ClearSelection { .. } => {}
        }
    }
    true
}

// ---------- drawing ----------
fn button(
    p: &mut Painter,
    text: &Text,
    theme: &Theme,
    rect: Rect,
    label: &str,
    enabled: bool,
    active: bool,
    hover: Point,
) {
    let hov = rect.contains(hover) && enabled;
    let pal = suite::palette(theme.kind);
    let style = if !enabled {
        suite::Btn::Disabled
    } else if active {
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
            hover: hov,
            ..Default::default()
        },
    );
    // Disabled buttons sit on navy chrome: faint ink would vanish.
    let color = if enabled {
        color
    } else {
        Color::rgb(0xb9, 0xc7, 0xda)
    };
    text.draw_centered(p, label, rect, 13.0, color);
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    // Register this frame's controls (Tab order) before
    // painting; modal dialogs register only their own.
    build_hits(app, w, h);
    let theme = app.theme.clone();
    let t = &theme;
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    let dark_chrome = t.is_dark();
    // Chrome background: paper in light, navy in dark/glass.
    let chrome_bg = match t.kind {
        ThemeKind::Light => PAPER,
        ThemeKind::Dark => NAVY_DEEP,
        ThemeKind::Glass => NAVY,
    };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), chrome_bg);
    if t.is_glass() {
        p.glass_panel(Rect::new(0.0, 0.0, w, toolbar_h()), 0.0, t.surface, 18.0);
        p.glass_panel(
            Rect::new(0.0, toolbar_h(), SIDEBAR_W, h - toolbar_h()),
            0.0,
            t.content,
            18.0,
        );
    } else {
        suite::panel_gradient(
            &mut p,
            Rect::new(0.0, 0.0, w, toolbar_h()),
            suite::palette(t.kind).chrome_top,
            suite::palette(t.kind).chrome_bottom,
            t.is_glass(),
        );
        p.fill_rect(
            Rect::new(0.0, toolbar_h(), SIDEBAR_W, h - toolbar_h()),
            t.surface,
        );
    }
    p.fill_rect(Rect::new(0.0, toolbar_h() - 1.0, w, 1.0), t.border);
    p.fill_rect(
        Rect::new(SIDEBAR_W - 1.0, toolbar_h(), 1.0, h - toolbar_h()),
        t.border,
    );

    // Brand mark: navy rounded square, crab-orange dot pair.
    let mark = Rect::new(14.0, 11.0, 32.0, 32.0);
    suite::button_surface(
        &mut p,
        mark,
        suite::Btn::Accent,
        &suite::palette(t.kind),
        suite::BtnState::default(),
    );
    p.circle(
        Point::new(mark.x() + 11.0, mark.center().y - 2.0),
        5.0,
        CRAB,
    );
    p.circle(
        Point::new(mark.x() + 21.0, mark.center().y - 2.0),
        5.0,
        CRAB,
    );
    p.rounded_rect(
        Rect::new(mark.x() + 9.0, mark.center().y + 5.0, 14.0, 4.0),
        2.0,
        PAPER,
    );
    text.draw(&mut p, "Crabby PDF", 54.0, 30.0, 16.0, t.text);
    let subtitle = text.fit(&app.doc.title, 11.5, 132.0);
    text.draw(&mut p, &subtitle, 54.0, 46.0, 11.5, t.text_muted);

    for (rect, _action, label, enabled, active) in toolbar_buttons(w, app) {
        button(&mut p, text, t, rect, &label, enabled, active, app.hover);
    }
    text.draw_centered(
        &mut p,
        &app.page_display_label(),
        page_label_rect(),
        13.0,
        t.text,
    );
    let canvas = canvas_rect(w, h);
    let (pw0, ph0) = app.doc.page_size(app.view.page).unwrap_or((612.0, 792.0));
    let eff = app
        .view
        .effective_scale(canvas.width(), canvas.height(), pw0, ph0, 56.0);
    text.draw_centered(
        &mut p,
        &format!("{}%", (eff * 100.0).round() as i32),
        zoom_label_rect(),
        13.0,
        t.text,
    );

    draw_sidebar(app, text, &mut p, h);
    draw_page(app, text, &mut p, w, h, dark_chrome);
    if app.search_open {
        draw_search_bar(app, text, &mut p, w);
    }

    // Status bar.
    let status_rect = Rect::new(0.0, h - status_h(), w, status_h());
    p.fill_rect(status_rect, t.surface);
    p.fill_rect(Rect::new(0.0, h - status_h(), w, 1.0), t.border);
    let left = if app.status.is_empty() {
        app.doc.summary()
    } else {
        app.status.clone()
    };
    let left = text.fit(&left, 12.0, (w - 700.0).max(80.0));
    text.draw(&mut p, &left, 12.0, h - 9.0, 12.0, t.text_muted);
    // Outline breadcrumb for the current page (section path +
    // progress inside the section), centred in the status bar.
    {
        let rows = outline_rows(app.doc.outline(), app.doc.page_count());
        if let Some(crumb) = breadcrumb(&rows, app.view.page) {
            let mut label = crumb;
            if let Some((at, total)) = section_progress(&rows, app.view.page) {
                if total > 1 {
                    label += &format!("  ·  {at} of {total} in section");
                }
            }
            let label = text.fit(&label, 12.0, 340.0);
            let lw = text.width(&label, 12.0);
            let cx = (w - lw) / 2.0;
            p.circle(Point::new(cx - 12.0, h - status_h() / 2.0), 3.5, CRAB);
            text.draw(&mut p, &label, cx, h - 9.0, 12.0, t.text);
        }
    }
    let right = format!(
        "{} - {} annotation(s){} - {}",
        app.view.zoom.label(),
        app.annotations.items.len(),
        if app.annotations_dirty {
            " (unsaved)"
        } else {
            ""
        },
        app.theme_label()
    );
    let rw = text.width(&right, 12.0);
    text.draw(&mut p, &right, w - rw - 14.0, h - 9.0, 12.0, t.text_faint);

    match &app.dialog {
        Dialog::Print => draw_print_dialog(app, text, &mut p, w, h),
        Dialog::Note(id) => draw_note_dialog(app, text, &mut p, w, h, *id),
        Dialog::OpenRecent => draw_recent_dialog(app, text, &mut p, w, h),
        Dialog::Forms => draw_forms_dialog(app, text, &mut p, w, h),
        Dialog::Attachments => draw_attachments_dialog(app, text, &mut p, w, h),
        Dialog::Properties => draw_properties_dialog(app, text, &mut p, w, h),
        Dialog::Organize => draw_organize_dialog(app, text, &mut p, w, h),
        Dialog::MergeSplit => draw_merge_split_dialog(app, text, &mut p, w, h),
        Dialog::None => {}
    }
    if app.prompt.is_some() {
        draw_password_prompt(app, text, &mut p, w, h);
    }
    // Sync focus with this frame's registry, land focus inside
    // a modal on open, restore it on close, paint the ring on
    // top and publish the audited snapshot for the AT-SPI
    // bridge. Publishing never blocks drawing.
    // Capture the pre-modal focus before sync drops it.
    if modal_first_id(app).is_some() && app.return_focus.is_none() {
        if let Some(id) = app.a11y.focused_id() {
            if !app.hits.entries().any(|(_, hid, _)| hid == id) {
                app.return_focus = Some(id.to_string());
            }
        }
    }
    app.a11y.sync_hits(&app.hits);
    if let Some(id) = app.pending_focus.take() {
        app.a11y.focus(&id);
    }
    match modal_first_id(app) {
        Some(first) => {
            let inside = app
                .a11y
                .focused_id()
                .map(|id| app.hits.entries().any(|(_, hid, _)| hid == id))
                .unwrap_or(false);
            if !inside {
                if app.return_focus.is_none() {
                    app.return_focus = app.a11y.focused_id().map(str::to_string);
                }
                app.a11y.focus(&first);
            }
        }
        None => {
            if app.a11y.focused_id().is_none() {
                if let Some(id) = app.return_focus.take() {
                    app.a11y.focus(&id);
                }
            } else {
                app.return_focus = None;
            }
        }
    }
    let pal = app.a11y.palette(t.kind);
    app.a11y.draw_focus_ring(&mut p, &pal);
    if let (Some(node), _issues) = app.a11y.publish("Crabby PDF", Rect::new(0.0, 0.0, w, h)) {
        app.a11y_shared.set(node);
    }
}

/// Wrap to at most two lines, ellipsizing dropped words
/// (dialog detail / error text; same helper as Archive).
fn wrap_two(text: &Text, s: &str, size: f32, max_w: f32) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        let candidate = if cur.is_empty() {
            word.to_string()
        } else {
            format!("{cur} {word}")
        };
        if text.width(&candidate, size) > max_w && !cur.is_empty() {
            lines.push(cur);
            cur = word.to_string();
            if lines.len() == 2 {
                break;
            }
        } else {
            cur = candidate;
        }
    }
    if lines.len() < 2 && !cur.is_empty() {
        lines.push(cur);
    }
    let dropped = lines.join(" ").split_whitespace().count() < s.split_whitespace().count();
    if let Some(last) = lines.last_mut() {
        if dropped {
            *last = text.fit(&format!("{last} ..."), size, max_w);
        } else {
            *last = text.fit(last, size, max_w);
        }
    }
    lines
}

/// Password dialog geometry shared by draw + click:
/// (dialog, password field, Unlock button, Cancel button).
fn prompt_rects(w: f32, h: f32, has_error: bool) -> (Rect, Rect, Rect, Rect) {
    let dw = (w - 80.0).clamp(360.0, 540.0);
    let dh = if has_error { 344.0 } else { 292.0 };
    let d = Rect::new((w - dw) / 2.0, ((h - dh) / 2.0).max(16.0), dw, dh);
    let field = Rect::new(d.x() + 24.0, d.y() + 154.0, dw - 48.0, 40.0);
    let unlock = Rect::new(d.right() - 24.0 - 130.0, d.bottom() - 58.0, 130.0, 38.0);
    let cancel = Rect::new(unlock.x() - 10.0 - 110.0, d.bottom() - 58.0, 110.0, 38.0);
    (d, field, unlock, cancel)
}

fn draw_lock(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    // Shackle: rounded border whose lower half the body covers.
    p.border(Rect::new(cx - 7.0, cy - 13.0, 14.0, 16.0), 7.0, 3.0, color);
    // Body + keyhole.
    p.rounded_rect(Rect::new(cx - 11.0, cy - 2.0, 22.0, 16.0), 3.5, color);
    p.circle(Point::new(cx, cy + 4.0), 3.0, Color::WHITE);
    p.fill_rect(Rect::new(cx - 1.2, cy + 5.0, 2.4, 5.0), Color::WHITE);
}

fn draw_password_prompt(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let Some(prompt) = &app.prompt else {
        return;
    };
    let t = &app.theme;
    let pal = suite::palette(t.kind);
    // Modal password prompt: opaque panel over a dim backdrop
    // in every theme (Glass included), matching the other
    // dialogs and the Archive prompt.
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::rgba(0x08, 0x12, 0x20, 140),
    );
    let (d, field, unlock, cancel) = prompt_rects(w, h, prompt.error().is_some());
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 8.0),
        22.0,
        Color::rgba(0, 0, 0, 110),
    );
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    p.fill_rect(Rect::new(d.x() + 16.0, d.y(), d.width() - 32.0, 4.0), CRAB);
    // Lock tile + title.
    let tile = Rect::new(d.x() + 24.0, d.y() + 24.0, 44.0, 44.0);
    p.rounded_rect(tile, 11.0, pal.accent_soft);
    draw_lock(p, tile.center().x, tile.center().y + 1.0, CRAB);
    text.draw(
        p,
        &text.fit(&prompt.title, 19.0, d.width() - 190.0),
        d.x() + 84.0,
        d.y() + 46.0,
        19.0,
        pal.ink,
    );
    text.draw(
        p,
        crabby_pdf::tr_chrome(app.locale, "encrypted_pdf"),
        d.x() + 84.0,
        d.y() + 66.0,
        12.0,
        pal.muted,
    );
    if prompt.attempts() > 0 {
        let chip_label = format!(
            "{} {}",
            crabby_pdf::tr_chrome(app.locale, "attempt"),
            prompt.attempts() + 1
        );
        let chip_w = text.width(&chip_label, 11.5) + 20.0;
        let chip = Rect::new(d.right() - 24.0 - chip_w, d.y() + 28.0, chip_w, 24.0);
        p.rounded_rect(chip, 12.0, pal.chip);
        p.border(chip, 12.0, 1.0, pal.border);
        text.draw(
            p,
            &chip_label,
            chip.x() + 10.0,
            chip.center().y + 4.0,
            11.5,
            pal.muted,
        );
    }
    // What is protected / what will happen (never the password).
    let mut ly = d.y() + 98.0;
    for line in wrap_two(text, &prompt.detail, 13.0, d.width() - 48.0) {
        text.draw(p, &line, d.x() + 24.0, ly, 13.0, pal.ink);
        ly += 20.0;
    }
    text.draw(
        p,
        crabby_pdf::tr_chrome(app.locale, "password"),
        d.x() + 24.0,
        d.y() + 146.0,
        12.0,
        pal.muted,
    );
    // Masked field: bullets only, tail shown when long.
    p.rounded_rect(field, 9.0, pal.field);
    p.border(field, 9.0, 1.5, CRAB);
    if prompt.is_empty() {
        text.draw(
            p,
            crabby_pdf::tr_chrome(app.locale, "pdf_password"),
            field.x() + 22.0,
            field.center().y + 5.0,
            13.5,
            pal.faint,
        );
        p.fill_rect(
            Rect::new(field.x() + 14.0, field.center().y - 9.0, 1.6, 18.0),
            CRAB,
        );
    } else {
        let bullet_w = text.width("\u{2022}", 15.0).max(6.0);
        let max_bullets = (((field.width() - 36.0) / bullet_w).floor() as usize).max(1);
        let shown = prompt.char_count().min(max_bullets);
        let masked = "\u{2022}".repeat(shown);
        text.draw(
            p,
            &masked,
            field.x() + 14.0,
            field.center().y + 5.5,
            15.0,
            pal.ink,
        );
        let caret_x = field.x() + 16.0 + text.width(&masked, 15.0);
        p.fill_rect(Rect::new(caret_x, field.center().y - 9.0, 1.6, 18.0), CRAB);
    }
    // Wrong-password error banner with retry guidance.
    let mut note_y = d.y() + 220.0;
    if let Some(error) = prompt.error() {
        let banner = Rect::new(d.x() + 24.0, d.y() + 206.0, d.width() - 48.0, 46.0);
        p.rounded_rect(banner, 9.0, pal.danger.with_alpha(28));
        p.border(banner, 9.0, 1.0, pal.danger.with_alpha(120));
        p.circle(
            Point::new(banner.x() + 20.0, banner.center().y),
            9.0,
            pal.danger,
        );
        text.draw(
            p,
            "!",
            banner.x() + 17.5,
            banner.center().y + 4.5,
            13.0,
            Color::WHITE,
        );
        let mut ey = banner.y() + 19.0;
        for line in wrap_two(text, error, 12.5, banner.width() - 52.0) {
            text.draw(p, &line, banner.x() + 38.0, ey, 12.5, pal.ink);
            ey += 17.0;
        }
        note_y = d.y() + 272.0;
    }
    // Dropped input (controls / over the cap) is said out
    // loud: the submitted password is not what was pasted.
    let note = if prompt.dropped_input() > 0 {
        format!(
            "{} character(s) were dropped (control characters or over the length limit).",
            prompt.dropped_input()
        )
    } else {
        crabby_pdf::tr_chrome(app.locale, "password_never_stored").to_string()
    };
    text.draw(p, &note, d.x() + 24.0, note_y, 11.5, pal.faint);
    button(
        p,
        text,
        t,
        cancel,
        crabby_pdf::tr_chrome(app.locale, "cancel"),
        true,
        false,
        app.hover,
    );
    button(
        p,
        text,
        t,
        unlock,
        crabby_pdf::tr_chrome(app.locale, "unlock"),
        true,
        true,
        app.hover,
    );
    text.draw(
        p,
        &text.fit(
            crabby_pdf::tr_chrome(app.locale, "enter_unlock_esc_cancel"),
            11.5,
            cancel.x() - d.x() - 36.0,
        ),
        d.x() + 24.0,
        d.bottom() - 34.0,
        11.5,
        pal.faint,
    );
}

fn draw_sidebar(app: &mut App, text: &Text, p: &mut Painter, h: f32) {
    let t = app.theme.clone();
    for (rect, tab, label) in sidebar_tabs() {
        let active = app.tab == tab;
        suite::list_row(
            p,
            rect,
            &suite::palette(t.kind),
            rect.contains(app.hover),
            active,
        );
        text.draw_centered(
            p,
            label,
            rect,
            13.0,
            if active { t.text } else { t.text_muted },
        );
        if active {
            p.fill_rect(
                Rect::new(
                    rect.x() + 10.0,
                    rect.bottom() - 3.0,
                    rect.width() - 20.0,
                    3.0,
                ),
                CRAB,
            );
        }
    }
    let top = toolbar_h() + 50.0;
    let bottom = h - status_h() - 212.0;
    p.push_clip(Rect::new(0.0, top, SIDEBAR_W, bottom - top));
    match app.tab {
        SidebarTab::Outline => {
            let rows = outline_visible_rows(app);
            if rows.is_empty() {
                let msg = if app.doc.scan_complete() {
                    "This document has no outline."
                } else {
                    "Outline unavailable: the document structure could not be fully read (see status). Rendering still works."
                };
                wrap_text(
                    text,
                    p,
                    msg,
                    16.0,
                    top + 18.0,
                    SIDEBAR_W - 32.0,
                    12.5,
                    t.text_muted,
                );
            }
            for (i, item) in rows.iter().enumerate() {
                let rect = outline_row_rect(i, app.sidebar_scroll);
                let current = item.page == Some(app.view.page);
                suite::list_row(
                    p,
                    rect,
                    &suite::palette(t.kind),
                    rect.contains(app.hover),
                    current,
                );
                if i == app.outline_focus {
                    p.border(rect, 6.0, 1.5, CRAB);
                }
                let indent = 12.0 + item.depth as f32 * 16.0;
                if item.has_children {
                    let collapsed = app.collapsed_outline.contains(&collapse_key(item));
                    text.draw(
                        p,
                        if collapsed { ">" } else { "v" },
                        rect.x() + indent - 2.0,
                        rect.center().y + 5.0,
                        11.0,
                        t.text_muted,
                    );
                }
                let label = text.fit(&item.title, 13.0, SIDEBAR_W - indent - 64.0);
                text.draw(
                    p,
                    &label,
                    rect.x() + indent + 12.0,
                    rect.center().y + 5.0,
                    13.0,
                    t.text,
                );
                if let Some(page) = item.page {
                    let num = app.doc.page_label(page);
                    let nw = text.width(&num, 12.0);
                    text.draw(
                        p,
                        &num,
                        rect.right() - nw - 10.0,
                        rect.center().y + 5.0,
                        12.0,
                        t.text_faint,
                    );
                }
            }
        }
        SidebarTab::Pages => {
            let mut y = top + 6.0 - app.sidebar_scroll;
            for page in 0..app.doc.page_count() {
                if y > bottom {
                    break;
                }
                if y + 168.0 > top {
                    if app.thumbs[page].is_none() {
                        app.thumbs[page] = app.doc.render_page_fit(page, 150, 194).ok();
                    }
                    let card = Rect::new(52.0, y, 150.0, 168.0);
                    let current = page == app.view.page;
                    p.rounded_rect(
                        card,
                        8.0,
                        if current {
                            t.surface_selected
                        } else {
                            t.control
                        },
                    );
                    if current {
                        p.border(card, 8.0, 2.0, CRAB);
                    }
                    if let Some(thumb) = &app.thumbs[page] {
                        p.image_scaled(thumb, card.x() + 14.0, card.y() + 8.0, 122.0, 132.0);
                    }
                    text.draw_centered(
                        p,
                        &format!("Page {}", app.doc.page_label(page)),
                        Rect::new(card.x(), card.bottom() - 26.0, card.width(), 20.0),
                        12.0,
                        t.text_muted,
                    );
                }
                y += 144.0;
            }
        }
        SidebarTab::Notes => {
            for (rect, tool, label) in note_tool_buttons() {
                button(p, text, &t, rect, label, true, app.tool == tool, app.hover);
            }
            let items = app.annotations.sorted();
            if items.is_empty() {
                wrap_text(
                    text,
                    p,
                    "No annotations yet. Pick a tool above and drag over the page, or Note and click a spot.",
                    16.0,
                    top + 86.0,
                    SIDEBAR_W - 32.0,
                    12.5,
                    t.text_muted,
                );
            }
            let mut y = top + 72.0 - app.sidebar_scroll;
            for item in items {
                let rect = Rect::new(8.0, y, SIDEBAR_W - 16.0, 44.0);
                if rect.contains(app.hover) {
                    p.rounded_rect(rect, 6.0, t.surface_hover);
                }
                let (dot, kind_label) = match item.kind.color() {
                    Some(color) => {
                        let (r, g, b) = color.rgb();
                        (Color::rgb(r, g, b), item.kind.name())
                    }
                    None => (CRAB, item.kind.name()),
                };
                p.circle(Point::new(rect.x() + 14.0, rect.y() + 16.0), 6.0, dot);
                let label = text.fit(&item.label(), 13.0, SIDEBAR_W - 48.0);
                text.draw(p, &label, rect.x() + 28.0, rect.y() + 20.0, 13.0, t.text);
                text.draw(
                    p,
                    &format!("{kind_label} - page {}", app.doc.page_label(item.page)),
                    rect.x() + 28.0,
                    rect.y() + 38.0,
                    11.5,
                    t.text_faint,
                );
                y += 48.0;
            }
        }
        SidebarTab::Layers => {
            let oc = app.doc.optional_content();
            if oc.groups().is_empty() {
                wrap_text(
                    text,
                    p,
                    "This document has no layers (optional content). Layered PDFs list their groups here with visibility toggles.",
                    16.0,
                    top + 18.0,
                    SIDEBAR_W - 32.0,
                    12.5,
                    t.text_muted,
                );
            } else {
                let visible = oc
                    .groups()
                    .iter()
                    .filter(|g| oc.effective_visible(g))
                    .count();
                text.draw(
                    p,
                    &format!(
                        "{} layer{} - {visible} visible",
                        oc.groups().len(),
                        if oc.groups().len() == 1 { "" } else { "s" }
                    ),
                    16.0,
                    top + 18.0,
                    12.5,
                    t.text_muted,
                );
                let config_rows = layer_config_rows(app);
                if !config_rows.is_empty() {
                    text.draw(
                        p,
                        "CONFIGURATION",
                        16.0,
                        top + 44.0 - app.sidebar_scroll,
                        11.0,
                        t.text_muted,
                    );
                    for (rect, _index, name, is_default, selected) in &config_rows {
                        let rect = *rect;
                        suite::list_row(
                            p,
                            rect,
                            &suite::palette(t.kind),
                            rect.contains(app.hover),
                            *selected,
                        );
                        // Radio: ring, filled centre when in
                        // effect.
                        let centre = Point::new(rect.x() + 21.0, rect.center().y);
                        p.circle(centre, 9.0, t.control);
                        p.border(
                            Rect::new(centre.x - 9.0, centre.y - 9.0, 18.0, 18.0),
                            9.0,
                            1.5,
                            if *selected { CRAB } else { t.text_faint },
                        );
                        if *selected {
                            p.circle(centre, 5.0, CRAB);
                        }
                        let label = if *is_default {
                            format!("{name} (default)")
                        } else {
                            name.clone()
                        };
                        let label = text.fit(&label, 13.0, rect.width() - 52.0);
                        text.draw(
                            p,
                            &label,
                            rect.x() + 40.0,
                            rect.y() + 19.0,
                            13.0,
                            if *selected { t.text } else { t.text_muted },
                        );
                    }
                }
                let context_rows = layer_context_rows(app);
                if !context_rows.is_empty() {
                    text.draw(
                        p,
                        "AUTOMATIC (DOCUMENT-MANAGED)",
                        16.0,
                        top + 44.0 + layer_config_block_h(app) - app.sidebar_scroll,
                        11.0,
                        t.text_muted,
                    );
                    for row in &context_rows {
                        suite::list_row(
                            p,
                            row.rect,
                            &suite::palette(t.kind),
                            row.rect.contains(app.hover),
                            row.editing,
                        );
                        if row.editing {
                            p.border(row.rect, 6.0, 2.0, CRAB);
                        }
                        text.draw(
                            p,
                            &row.label,
                            row.rect.x() + 12.0,
                            row.rect.y() + 19.0,
                            13.0,
                            t.text,
                        );
                        let value = text.fit(&row.value, 13.0, row.rect.width() - 110.0);
                        let vw = text.width(&value, 13.0);
                        text.draw(
                            p,
                            &value,
                            row.rect.right() - 28.0 - vw,
                            row.rect.y() + 19.0,
                            13.0,
                            if row.editing { t.text } else { t.text_muted },
                        );
                        if !row.editing {
                            text.draw(
                                p,
                                ">",
                                row.rect.right() - 20.0,
                                row.rect.y() + 19.0,
                                13.0,
                                t.text_faint,
                            );
                        }
                    }
                }
                for row in layer_rows(app) {
                    if row.depth > 0 {
                        // Faint tree guide at the parent
                        // level, so nesting reads at a glance.
                        let guide_x = row.rect.x() - 7.0;
                        p.line(
                            Point::new(guide_x, row.rect.y() - 2.0),
                            Point::new(guide_x, row.rect.bottom() + 2.0),
                            1.0,
                            t.border,
                        );
                    }
                    if row.index.is_none() {
                        // /Order heading: collapse triangle +
                        // small-caps label with a rule,
                        // indented by depth; collapsed shows
                        // the hidden layer count.
                        if app.layer_heading_focus.as_deref() == row.heading_key.as_deref() {
                            p.border(row.rect, 6.0, 2.0, CRAB);
                        }
                        text.draw(
                            p,
                            if row.collapsed { ">" } else { "v" },
                            row.rect.x() + 2.0,
                            row.rect.y() + 16.0,
                            11.0,
                            t.text_muted,
                        );
                        let heading = if row.collapsed {
                            format!("{} ({})", row.name.to_uppercase(), row.child_count)
                        } else {
                            row.name.to_uppercase()
                        };
                        let label = text.fit(&heading, 11.0, row.rect.width() - 36.0);
                        text.draw(
                            p,
                            &label,
                            row.rect.x() + 16.0,
                            row.rect.y() + 16.0,
                            11.0,
                            t.text_muted,
                        );
                        let rule_x = row.rect.x() + 24.0 + text.width(&label, 11.0);
                        if rule_x < row.rect.right() - 8.0 {
                            p.line(
                                Point::new(rule_x, row.rect.y() + 12.0),
                                Point::new(row.rect.right() - 8.0, row.rect.y() + 12.0),
                                1.0,
                                t.border,
                            );
                        }
                        continue;
                    }
                    let focused = row.index == Some(app.layer_focus);
                    suite::list_row(
                        p,
                        row.rect,
                        &suite::palette(t.kind),
                        row.rect.contains(app.hover),
                        focused,
                    );
                    if focused {
                        p.border(row.rect, 6.0, 2.0, CRAB);
                    }
                    // Checkbox: filled + check when visible.
                    let box_rect = Rect::new(row.rect.x() + 12.0, row.rect.y() + 13.0, 18.0, 18.0);
                    if row.visible {
                        p.rounded_rect(
                            box_rect,
                            4.0,
                            if row.toggleable { CRAB } else { t.text_faint },
                        );
                        let c = box_rect.center();
                        p.line(
                            Point::new(c.x - 5.0, c.y),
                            Point::new(c.x - 1.5, c.y + 4.0),
                            2.0,
                            Color::WHITE,
                        );
                        p.line(
                            Point::new(c.x - 1.5, c.y + 4.0),
                            Point::new(c.x + 5.5, c.y - 4.5),
                            2.0,
                            Color::WHITE,
                        );
                    } else {
                        p.border(box_rect, 4.0, 1.5, t.text_faint);
                    }
                    let ink = if row.toggleable { t.text } else { t.text_muted };
                    let label = text.fit(&row.name, 13.0, row.rect.width() - 52.0);
                    text.draw(
                        p,
                        &label,
                        row.rect.x() + 40.0,
                        row.rect.y() + 20.0,
                        13.0,
                        ink,
                    );
                    let sub = if row.locked {
                        "Locked by document".to_string()
                    } else if !row.toggleable {
                        format!("{} intent - always shown", row.intents.join("/"))
                    } else if row.modified {
                        format!(
                            "{} - changed this session",
                            if row.visible { "Visible" } else { "Hidden" }
                        )
                    } else {
                        if row.visible { "Visible" } else { "Hidden" }.to_string()
                    };
                    text.draw(
                        p,
                        &sub,
                        row.rect.x() + 40.0,
                        row.rect.y() + 37.0,
                        11.5,
                        t.text_faint,
                    );
                }
                if let Some(rect) = layer_reset_rect(app) {
                    let pal = suite::palette(t.kind);
                    let (color, _) = suite::button_surface(
                        p,
                        rect,
                        suite::Btn::Normal,
                        &pal,
                        suite::BtnState {
                            hover: rect.contains(app.hover),
                            ..Default::default()
                        },
                    );
                    text.draw_centered(p, "Reset to document defaults", rect, 12.5, color);
                }
            }
        }
    }
    p.pop_clip();

    // Document tools card (always visible, every tab).
    let card = Rect::new(8.0, h - status_h() - 204.0, SIDEBAR_W - 16.0, 196.0);
    p.rounded_rect(card, 10.0, t.control);
    p.border(card, 10.0, 1.0, t.border);
    p.fill_rect(
        Rect::new(card.x(), card.y() + 10.0, 3.0, card.height() - 20.0),
        CRAB,
    );
    text.draw(
        p,
        "DOCUMENT TOOLS",
        card.x() + 14.0,
        card.y() + 20.0,
        11.0,
        t.text_faint,
    );
    for (rect, _action, label, enabled, active) in sidebar_tools(h, app) {
        // Sidebar buttons sit on the surface, not navy chrome:
        // disabled ink from the toolbar helper would vanish in
        // Light, so dim with the theme's faint ink instead.
        let pal = suite::palette(t.kind);
        let style = if !enabled {
            suite::Btn::Disabled
        } else if active {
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
                hover: rect.contains(app.hover) && enabled,
                ..Default::default()
            },
        );
        let color = if enabled { color } else { t.text_faint };
        text.draw_centered(p, &label, rect, 12.5, color);
    }
}

fn wrap_text(
    text: &Text,
    p: &mut Painter,
    s: &str,
    x: f32,
    mut baseline: f32,
    max_w: f32,
    size: f32,
    color: Color,
) {
    let mut line = String::new();
    for word in s.split_whitespace() {
        let candidate = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if text.width(&candidate, size) > max_w && !line.is_empty() {
            text.draw(p, &line, x, baseline, size, color);
            baseline += size + 5.0;
            line = word.to_string();
        } else {
            line = candidate;
        }
    }
    if !line.is_empty() {
        text.draw(p, &line, x, baseline, size, color);
    }
}

fn draw_page(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, _dark: bool) {
    let t = app.theme.clone();
    let canvas = canvas_rect(w, h);
    // Canvas backdrop: deep navy in dark/glass, warm gray-paper in light.
    let backdrop = match t.kind {
        ThemeKind::Light => Color::rgb(0xe8, 0xe2, 0xd4),
        ThemeKind::Dark => Color::rgb(0x16, 0x24, 0x38),
        ThemeKind::Glass => Color::rgb(0x0e, 0x1c, 0x30),
    };
    p.fill_rect(canvas, backdrop);
    let (disp, scale, (pw, ph)) = page_display(app, w, h);

    // Render (cached) at a bit above display scale for crispness.
    let render_scale = (scale * 1.5).clamp(0.2, 4.0);
    let key = (render_scale * 100.0) as i32;
    let need = match &app.page_cache {
        Some((page, k, rot, _)) => *page != app.view.page || *k != key || *rot != app.view.rotation,
        None => true,
    };
    if need {
        if let Ok(img) = app.doc.render_page(app.view.page, render_scale) {
            let img = rotate_image(&img, app.view.rotation);
            app.page_cache = Some((app.view.page, key, app.view.rotation, img));
        }
    }
    p.shadow(
        disp,
        4.0,
        Point::new(0.0, 6.0),
        18.0,
        Color::rgba(0, 0, 0, 90),
    );
    p.fill_rect(disp, Color::WHITE);
    if let Some((_, _, _, img)) = &app.page_cache {
        p.image_scaled(img, disp.x(), disp.y(), disp.width(), disp.height());
    }
    p.border(disp, 2.0, 1.0, Color::rgba(0x12, 0x22, 0x38, 70));

    // Annotation overlays for this page.
    for ann in app.annotations.for_page(app.view.page) {
        match &ann.kind {
            AnnotationKind::Highlight { rects, color } => {
                let (r, g, b) = color.rgb();
                for rect in rects {
                    let rr = rotate_rect(*rect, pw, ph, app.view.rotation);
                    let screen = Rect::new(
                        disp.x() + rr.x * scale,
                        disp.y() + rr.y * scale,
                        rr.w * scale,
                        rr.h * scale,
                    );
                    p.fill_rect(screen, Color::rgba(r, g, b, 110));
                    p.border(screen, 2.0, 1.0, Color::rgba(r, g, b, 200));
                }
            }
            AnnotationKind::Underline { rects, color }
            | AnnotationKind::Strikeout { rects, color } => {
                let (r, g, b) = color.rgb();
                let strike = matches!(ann.kind, AnnotationKind::Strikeout { .. });
                for rect in rects {
                    let rr = rotate_rect(*rect, pw, ph, app.view.rotation);
                    let sx = disp.x() + rr.x * scale;
                    let sy = disp.y() + rr.y * scale;
                    let line_y = if strike {
                        sy + rr.h * scale * 0.55
                    } else {
                        sy + rr.h * scale - 1.5
                    };
                    p.fill_rect(
                        Rect::new(sx, line_y, rr.w * scale, 2.0),
                        Color::rgba(r, g, b, 230),
                    );
                }
            }
            AnnotationKind::FreeText {
                rect,
                text: box_text,
                color,
            } => {
                let (r, g, b) = color.rgb();
                let rr = rotate_rect(*rect, pw, ph, app.view.rotation);
                let screen = Rect::new(
                    disp.x() + rr.x * scale,
                    disp.y() + rr.y * scale,
                    rr.w * scale,
                    rr.h * scale,
                );
                p.fill_rect(screen, Color::rgba(r, g, b, 60));
                p.border(screen, 4.0, 1.2, Color::rgba(r, g, b, 220));
                let label = text.fit(box_text, 12.0, (screen.width() - 12.0).max(10.0));
                text.draw(p, &label, screen.x() + 6.0, screen.y() + 17.0, 12.0, t.text);
            }
            AnnotationKind::Note { at, .. } => {
                let rr = rotate_rect(
                    PageRect::new(at.0, at.1, 0.0, 0.0),
                    pw,
                    ph,
                    app.view.rotation,
                );
                let cx = disp.x() + rr.x * scale;
                let cy = disp.y() + rr.y * scale;
                p.circle(Point::new(cx, cy), 10.0, CRAB);
                p.circle_border(Point::new(cx, cy), 10.0, 2.0, Color::WHITE);
                text.draw_centered(
                    p,
                    "!",
                    Rect::new(cx - 10.0, cy - 10.0, 20.0, 20.0),
                    13.0,
                    Color::WHITE,
                );
            }
        }
    }

    // Link annotations: subtle blue underline + border so
    // clickable areas are discoverable without covering the
    // producer's own styling; hover strengthens it.
    for link in app.doc.links_on_page(app.view.page) {
        let screen = link_screen_rect(app, link, w, h);
        let hovered = screen.contains(app.hover);
        if hovered {
            p.fill_rect(screen, Color::rgba(0x2f, 0x6f, 0xed, 36));
        }
        p.border(
            screen,
            2.0,
            if hovered { 1.6 } else { 1.0 },
            Color::rgba(0x2f, 0x6f, 0xed, if hovered { 230 } else { 150 }),
        );
        p.fill_rect(
            Rect::new(screen.x(), screen.bottom() - 2.0, screen.width(), 2.0),
            Color::rgba(0x2f, 0x6f, 0xed, 200),
        );
    }

    // Search match rectangles on this page: all matches
    // pale, the current match (by hit order on the page)
    // stronger with a border. Rectangles are proportional
    // within extraction runs, so they can sit a glyph or
    // two off on proportional fonts -- honest approximation,
    // never a fake exact glyph box.
    if app.search_open && !app.search_query.trim().is_empty() {
        let rects: Vec<_> = app
            .doc
            .search_match_rects(&app.search_query, app.search_options)
            .into_iter()
            .filter(|r| r.page == app.view.page)
            .collect();
        let current_on_page = app.search.current.and_then(|cur| {
            let hit = app.search.hits.get(cur)?;
            if hit.page != app.view.page {
                return None;
            }
            Some(
                app.search.hits[..cur]
                    .iter()
                    .filter(|h| h.page == hit.page)
                    .count(),
            )
        });
        for (i, r) in rects.iter().enumerate() {
            let rr = rotate_rect(PageRect::new(r.x, r.y, r.w, r.h), pw, ph, app.view.rotation);
            let screen = Rect::new(
                disp.x() + rr.x * scale,
                disp.y() + rr.y * scale,
                rr.w * scale,
                rr.h * scale,
            );
            if Some(i) == current_on_page {
                p.fill_rect(screen, Color::rgba(0xfa, 0x9e, 0x2d, 150));
                p.border(screen, 2.0, 1.6, CRAB);
            } else {
                p.fill_rect(screen, Color::rgba(0xfa, 0xd9, 0x4d, 90));
            }
        }
    }

    // In-progress highlight drag.
    if let (Some(a), Some(b)) = (app.drag_start, app.drag_now) {
        let rect = Rect::new(
            a.x.min(b.x),
            a.y.min(b.y),
            (a.x - b.x).abs(),
            (a.y - b.y).abs(),
        );
        p.fill_rect(rect, Color::rgba(0xfa, 0xd9, 0x4d, 90));
        p.border(rect, 2.0, 1.0, CRAB);
    }

    if app.tool != Tool::Select && app.dialog == Dialog::None {
        let hint = match app.tool {
            Tool::Highlight => "Drag over the page to highlight",
            Tool::Underline => "Drag over the page to underline",
            Tool::Strikeout => "Drag over the page to strike out",
            Tool::FreeText => "Drag a box on the page for free text",
            Tool::Note => "Click a spot on the page to add a note",
            Tool::Select => "",
        };
        let hw = text.width(hint, 12.5) + 24.0;
        let rect = Rect::new(
            canvas.x() + (canvas.width() - hw) / 2.0,
            canvas.bottom() - 40.0,
            hw,
            28.0,
        );
        p.rounded_rect(rect, 14.0, NAVY.with_alpha(225));
        text.draw_centered(p, hint, rect, 12.5, PAPER);
    }
}

fn search_bar_rect(w: f32) -> Rect {
    Rect::new(w - 536.0, toolbar_h() + 12.0, 520.0, 44.0)
}

/// Search-bar buttons: Aa (case), W (whole word), prev, next, close.
fn search_bar_buttons(w: f32) -> [Rect; 5] {
    let rect = search_bar_rect(w);
    let mut out = [Rect::new(0.0, 0.0, 0.0, 0.0); 5];
    for (i, b) in out.iter_mut().enumerate() {
        *b = Rect::new(
            rect.right() - 188.0 + i as f32 * 38.0,
            rect.y() + 7.0,
            34.0,
            30.0,
        );
    }
    out
}

fn draw_search_bar(app: &App, text: &Text, p: &mut Painter, w: f32) {
    let t = &app.theme;
    let rect = search_bar_rect(w);
    p.shadow(
        rect,
        10.0,
        Point::new(0.0, 4.0),
        14.0,
        Color::rgba(0, 0, 0, 70),
    );
    // Opaque even in Glass: search text must stay readable.
    p.rounded_rect(rect, 10.0, t.dialog_surface());
    p.border(rect, 10.0, 1.0, t.border);
    let field = Rect::new(rect.x() + 10.0, rect.y() + 7.0, 200.0, 30.0);
    p.rounded_rect(field, 6.0, t.control);
    p.border(field, 6.0, 1.0, CRAB);
    let shown = if app.search_query.is_empty() {
        "Search document".to_string()
    } else {
        format!("{}|", app.search_query)
    };
    let color = if app.search_query.is_empty() {
        t.text_faint
    } else {
        t.text
    };
    text.draw(
        p,
        &text.fit(&shown, 13.0, field.width() - 16.0),
        field.x() + 8.0,
        field.center().y + 5.0,
        13.0,
        color,
    );
    let status = app.search.status_label();
    text.draw(
        p,
        &status,
        field.right() + 10.0,
        rect.center().y + 5.0,
        12.5,
        t.text_muted,
    );
    let labels = ["Aa", "W", "<", ">", "x"];
    let actives = [
        app.search_options.case_sensitive,
        app.search_options.whole_word,
        false,
        false,
        false,
    ];
    for (i, b) in search_bar_buttons(w).iter().enumerate() {
        button(p, text, t, *b, labels[i], true, actives[i], app.hover);
    }
}

// ---------- dialogs (always opaque) ----------
fn dialog_frame(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    dw: f32,
    dh: f32,
    title: &str,
) -> Rect {
    let t = &app.theme;
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::rgba(0x08, 0x12, 0x20, 120),
    );
    let rect = Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh);
    p.shadow(
        rect,
        14.0,
        Point::new(0.0, 8.0),
        24.0,
        Color::rgba(0, 0, 0, 110),
    );
    p.rounded_rect(rect, 14.0, t.dialog_surface());
    p.border(rect, 14.0, 1.0, t.border);
    p.fill_rect(Rect::new(rect.x(), rect.y(), rect.width(), 4.0), CRAB);
    text.draw(p, title, rect.x() + 22.0, rect.y() + 38.0, 17.0, t.text);
    rect
}

fn print_dialog_rect(w: f32, h: f32) -> Rect {
    Rect::new((w - 480.0) / 2.0, (h - 430.0) / 2.0, 480.0, 430.0)
}

fn draw_print_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme.clone();
    let rect = dialog_frame(app, text, p, w, h, 480.0, 430.0, "Print");
    let x = rect.x() + 22.0;
    let mut y = rect.y() + 66.0;
    let row = |p: &mut Painter, label: &str, value: &str, y: f32| {
        text.draw(p, label, x, y + 20.0, 13.0, t.text_muted);
        let b = Rect::new(rect.right() - 222.0, y, 200.0, 32.0);
        button(p, text, &t, b, value, true, false, app.hover);
    };
    row(p, "Paper", app.print.paper.label(), y);
    y += 44.0;
    row(
        p,
        "Orientation",
        match app.print.orientation {
            crabby_pdf::print::Orientation::Portrait => "Portrait",
            crabby_pdf::print::Orientation::Landscape => "Landscape",
            crabby_pdf::print::Orientation::Auto => "Auto",
        },
        y,
    );
    y += 44.0;
    text.draw(p, "Copies", x, y + 20.0, 13.0, t.text_muted);
    let minus = Rect::new(rect.right() - 222.0, y, 36.0, 32.0);
    let plus = Rect::new(rect.right() - 58.0, y, 36.0, 32.0);
    button(p, text, &t, minus, "-", true, false, app.hover);
    text.draw_centered(
        p,
        &format!("{}", app.print.copies),
        Rect::new(minus.right(), y, plus.x() - minus.right(), 32.0),
        14.0,
        t.text,
    );
    button(p, text, &t, plus, "+", true, false, app.hover);
    y += 44.0;
    let range_label = match &app.print.range {
        PageRange::All => "All pages".to_string(),
        PageRange::Current(pg) => format!("Current page ({})", pg + 1),
        PageRange::Custom(s) => {
            if s.is_empty() {
                "Custom: type 1-3,5".into()
            } else {
                format!("Custom: {s}|")
            }
        }
    };
    row(p, "Pages", &range_label, y);
    y += 44.0;
    row(
        p,
        "Scale",
        match app.print.scale {
            crabby_pdf::print::PrintScale::FitToPage => "Fit to page",
            crabby_pdf::print::PrintScale::ActualSize => "Actual size",
            crabby_pdf::print::PrintScale::Custom(_) => "Custom",
        },
        y,
    );
    y += 44.0;
    row(
        p,
        "Color",
        match app.print.color {
            ColorMode::Color => "Color",
            ColorMode::Grayscale => "Grayscale",
        },
        y,
    );
    y += 44.0;
    row(
        p,
        "Sides",
        match app.print.duplex {
            Duplex::OneSided => "One sided",
            Duplex::LongEdge => "Two sided, long edge",
            Duplex::ShortEdge => "Two sided, short edge",
        },
        y,
    );
    y += 52.0;
    let summary = app.print.summary(app.doc.page_count());
    text.draw(p, &summary, x, y, 13.0, t.text);
    let note = if app
        .doc
        .optional_content()
        .event_changes_states(crabby_pdf::LayerEvent::Print)
    {
        "Layers: Print /AS states apply when printing (screen toggles do not carry over). OS spooler output lands in a later platform slice."
    } else {
        "P1 prepares print setup; OS spooler output lands in a later platform slice."
    };
    wrap_text(
        text,
        p,
        note,
        x,
        y + 22.0,
        rect.width() - 44.0,
        11.5,
        t.text_faint,
    );
    let cancel = Rect::new(rect.right() - 222.0, rect.bottom() - 52.0, 96.0, 36.0);
    let print = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
    button(p, text, &t, cancel, "Cancel", true, false, app.hover);
    p.rounded_rect(print, 7.0, CRAB);
    text.draw_centered(p, "Print", print, 13.5, Color::WHITE);
}

fn draw_note_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, _id: u64) {
    let t = app.theme.clone();
    let rect = dialog_frame(app, text, p, w, h, 440.0, 240.0, "Note");
    let field = Rect::new(rect.x() + 22.0, rect.y() + 58.0, rect.width() - 44.0, 96.0);
    p.rounded_rect(field, 8.0, t.control);
    p.border(field, 8.0, 1.0, CRAB);
    let shown = format!("{}|", app.note_draft);
    wrap_text(
        text,
        p,
        &shown,
        field.x() + 12.0,
        field.y() + 26.0,
        field.width() - 24.0,
        14.0,
        t.text,
    );
    let delete = Rect::new(rect.x() + 22.0, rect.bottom() - 52.0, 96.0, 36.0);
    let cancel = Rect::new(rect.right() - 222.0, rect.bottom() - 52.0, 96.0, 36.0);
    let save = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
    button(p, text, &t, delete, "Delete", true, false, app.hover);
    button(p, text, &t, cancel, "Cancel", true, false, app.hover);
    p.rounded_rect(save, 7.0, CRAB);
    text.draw_centered(p, "Save note", save, 13.5, Color::WHITE);
}

fn draw_recent_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme.clone();
    let rect = dialog_frame(app, text, p, w, h, 520.0, 420.0, "Open");
    let x = rect.x() + 22.0;
    text.draw(
        p,
        "Recent files (or drag a PDF onto the window, or pass a path on the command line)",
        x,
        rect.y() + 62.0,
        12.0,
        t.text_muted,
    );
    let mut y = rect.y() + 78.0;
    // Sample row first.
    let sample = Rect::new(x, y, rect.width() - 44.0, 40.0);
    if sample.contains(app.hover) {
        p.rounded_rect(sample, 7.0, t.surface_hover);
    }
    text.draw(p, "Crabby PDF Sample", x + 12.0, y + 18.0, 13.5, t.text);
    text.draw(
        p,
        "Generated sample document",
        x + 12.0,
        y + 34.0,
        11.5,
        t.text_faint,
    );
    y += 46.0;
    if app.recent.entries.is_empty() {
        text.draw(
            p,
            "No recent files yet.",
            x + 12.0,
            y + 18.0,
            13.0,
            t.text_muted,
        );
    }
    for entry in &app.recent.entries {
        if y > rect.bottom() - 90.0 {
            break;
        }
        let row = Rect::new(x, y, rect.width() - 44.0, 40.0);
        if row.contains(app.hover) {
            p.rounded_rect(row, 7.0, t.surface_hover);
        }
        let name = text.fit(&entry.display_name(), 13.5, row.width() - 110.0);
        text.draw(p, &name, x + 12.0, y + 18.0, 13.5, t.text);
        let path = text.fit(&entry.path.display().to_string(), 11.5, row.width() - 110.0);
        text.draw(p, &path, x + 12.0, y + 34.0, 11.5, t.text_faint);
        text.draw(
            p,
            &format!("page {}", entry.last_page + 1),
            row.right() - 62.0,
            y + 24.0,
            12.0,
            t.text_muted,
        );
        y += 46.0;
    }
    let close = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
    button(p, text, &t, close, "Close", true, false, app.hover);
}

fn forms_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    let rows = app.doc.form.fields.len().min(7) as f32;
    let dh = (228.0 + rows * 44.0).clamp(320.0, 480.0);
    Rect::new((w - 560.0) / 2.0, (h - dh) / 2.0, 560.0, dh)
}

/// Visible form-field rows: (field index, row rect). At most 7
/// rows; the selected field is kept in view by windowing.
fn form_rows(app: &App, w: f32, h: f32) -> Vec<(usize, Rect)> {
    let rect = forms_dialog_rect(app, w, h);
    let total = app.doc.form.fields.len();
    let start = if app.form_selected >= 7 {
        app.form_selected - 6
    } else {
        0
    };
    (start..total.min(start + 7))
        .enumerate()
        .map(|(vi, idx)| {
            (
                idx,
                Rect::new(
                    rect.x() + 22.0,
                    rect.y() + 104.0 + vi as f32 * 44.0,
                    rect.width() - 44.0,
                    38.0,
                ),
            )
        })
        .collect()
}

fn draw_forms_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme.clone();
    let frame = forms_dialog_rect(app, w, h);
    let rect = dialog_frame(
        app,
        text,
        p,
        w,
        h,
        frame.width(),
        frame.height(),
        "Form fields",
    );
    let x = rect.x() + 22.0;
    let form = &app.doc.form;
    let intro = if form.has_xfa {
        "This document uses XFA forms, which Crabby PDF detects but does not fill yet."
    } else if form.fields.is_empty() {
        "This document has no fillable AcroForm fields."
    } else {
        "Click a field, then type. Checkboxes and choices cycle on click. Save filled writes values + appearances into a copy of the PDF; XFDF exports values for other readers."
    };
    wrap_text(
        text,
        p,
        intro,
        x,
        rect.y() + 62.0,
        rect.width() - 44.0,
        12.0,
        t.text_muted,
    );
    for (idx, row) in form_rows(app, w, h) {
        let field = &form.fields[idx];
        let selected = idx == app.form_selected;
        if selected {
            p.rounded_rect(row, 8.0, t.surface_selected);
            p.border(row, 8.0, 1.5, CRAB);
        } else if row.contains(app.hover) {
            p.rounded_rect(row, 8.0, t.surface_hover);
        }
        let kind = match field.kind {
            FieldKind::Text => "Text",
            FieldKind::Button => "Checkbox",
            FieldKind::Choice => "Choice",
            FieldKind::PushButton => "Button",
            FieldKind::Signature => "Signature",
            FieldKind::Unknown => "Field",
        };
        let mut label = field.label();
        if field.required {
            label.push_str(" *");
        }
        let label = text.fit(&label, 13.0, 190.0);
        text.draw(
            p,
            &label,
            row.x() + 12.0,
            row.center().y + 5.0,
            13.0,
            t.text,
        );
        // Value box.
        let value_box = Rect::new(row.right() - 252.0, row.y() + 4.0, 180.0, 30.0);
        p.rounded_rect(value_box, 6.0, t.control);
        p.border(value_box, 6.0, 1.0, if selected { CRAB } else { t.border });
        let raw = field.value.as_text();
        let shown = if field.password && !raw.is_empty() {
            "*".repeat(raw.chars().count().min(24))
        } else if raw.is_empty() {
            match field.kind {
                FieldKind::Button => "Off".to_string(),
                FieldKind::Signature => "Not signed".to_string(),
                FieldKind::PushButton => "-".to_string(),
                _ => "Empty".to_string(),
            }
        } else {
            raw.clone()
        };
        let shown = if selected && field.kind == FieldKind::Text {
            format!("{shown}|")
        } else {
            shown
        };
        let color = if raw.is_empty() { t.text_faint } else { t.text };
        text.draw(
            p,
            &text.fit(&shown, 12.5, value_box.width() - 16.0),
            value_box.x() + 8.0,
            value_box.center().y + 5.0,
            12.5,
            color,
        );
        text.draw(
            p,
            kind,
            row.right() - 62.0,
            row.center().y + 5.0,
            11.5,
            t.text_faint,
        );
    }
    if form.fields.len() > 7 {
        text.draw(
            p,
            &format!(
                "Field {} of {} - Tab moves to the next",
                app.form_selected + 1,
                form.fields.len()
            ),
            x,
            rect.bottom() - 66.0,
            11.5,
            t.text_faint,
        );
    }
    let missing = form.missing_required();
    if !missing.is_empty() {
        text.draw(
            p,
            &text.fit(
                &format!("Required still empty: {}", missing.join(", ")),
                12.0,
                rect.width() - 44.0,
            ),
            x,
            rect.bottom() - 66.0,
            12.0,
            t.danger,
        );
    }
    let reset = Rect::new(x, rect.bottom() - 52.0, 96.0, 36.0);
    let close = Rect::new(rect.right() - 338.0, rect.bottom() - 52.0, 96.0, 36.0);
    let save = Rect::new(rect.right() - 234.0, rect.bottom() - 52.0, 108.0, 36.0);
    let export = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 104.0, 36.0);
    button(
        p,
        text,
        &t,
        reset,
        "Reset",
        !form.fields.is_empty(),
        false,
        app.hover,
    );
    button(p, text, &t, close, "Close", true, false, app.hover);
    button(
        p,
        text,
        &t,
        save,
        "Save filled",
        !form.fields.is_empty() && !form.has_xfa,
        false,
        app.hover,
    );
    p.rounded_rect(export, 7.0, CRAB);
    text.draw_centered(p, "Export XFDF", export, 13.0, Color::WHITE);
}

fn forms_dialog_click(app: &mut App, pt: Point, w: f32, h: f32) {
    let rect = forms_dialog_rect(app, w, h);
    let reset = Rect::new(rect.x() + 22.0, rect.bottom() - 52.0, 96.0, 36.0);
    let close = Rect::new(rect.right() - 338.0, rect.bottom() - 52.0, 96.0, 36.0);
    let save = Rect::new(rect.right() - 234.0, rect.bottom() - 52.0, 108.0, 36.0);
    let export = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 104.0, 36.0);
    if save.contains(pt) {
        app.save_filled_form();
        return;
    }
    if close.contains(pt) {
        app.dialog = Dialog::None;
        return;
    }
    if reset.contains(pt) {
        app.doc.form.reset();
        app.status = "Form reset to default values.".into();
        return;
    }
    if export.contains(pt) {
        app.export_xfdf();
        return;
    }
    for (idx, row) in form_rows(app, w, h) {
        if !row.contains(pt) {
            continue;
        }
        app.form_selected = idx;
        let field = app.doc.form.fields[idx].clone();
        match field.kind {
            FieldKind::Button => {
                let cur = field.value.as_text();
                let next = if cur.is_empty() || cur.eq_ignore_ascii_case("off") {
                    "Yes"
                } else {
                    "Off"
                };
                match app.doc.form.set_value(&field.name, next) {
                    Ok(()) => {
                        app.status = format!("{}: {next}", field.label());
                    }
                    Err(e) => app.status = e.to_string(),
                }
            }
            FieldKind::Choice => {
                if field.options.is_empty() {
                    app.status = format!("{} has no options to choose from.", field.label());
                } else {
                    let cur = field.value.as_text();
                    let pos = field.options.iter().position(|o| *o == cur);
                    let next = match pos {
                        Some(i) if i + 1 < field.options.len() => field.options[i + 1].clone(),
                        Some(_) => String::new(),
                        None => field.options[0].clone(),
                    };
                    match app.doc.form.set_value(&field.name, &next) {
                        Ok(()) => {
                            app.status = if next.is_empty() {
                                format!("{} cleared", field.label())
                            } else {
                                format!("{}: {next}", field.label())
                            };
                        }
                        Err(e) => app.status = e.to_string(),
                    }
                }
            }
            FieldKind::Signature => {
                app.status =
                    "Signature fields are shown for reference; signing is not supported yet."
                        .into();
            }
            FieldKind::PushButton => {
                app.status =
                    "Push buttons run document actions, which Crabby PDF does not execute.".into();
            }
            _ => {}
        }
        return;
    }
}

fn attachments_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    let rows = app.doc.embedded_files().len().min(7) as f32;
    let dh = (210.0 + rows * 48.0).clamp(300.0, 520.0);
    Rect::new((w - 560.0) / 2.0, (h - dh) / 2.0, 560.0, dh)
}

/// Visible attachment rows: (file index, row rect), at most
/// 7, windowed to keep the selection in view.
fn attachment_rows(app: &App, w: f32, h: f32) -> Vec<(usize, Rect)> {
    let rect = attachments_dialog_rect(app, w, h);
    let total = app.doc.embedded_files().len();
    let start = if app.attachment_selected >= 7 {
        app.attachment_selected - 6
    } else {
        0
    };
    (start..total.min(start + 7))
        .enumerate()
        .map(|(vi, idx)| {
            (
                idx,
                Rect::new(
                    rect.x() + 22.0,
                    rect.y() + 96.0 + vi as f32 * 48.0,
                    rect.width() - 44.0,
                    42.0,
                ),
            )
        })
        .collect()
}

fn draw_attachments_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme.clone();
    let frame = attachments_dialog_rect(app, w, h);
    let rect = dialog_frame(
        app,
        text,
        p,
        w,
        h,
        frame.width(),
        frame.height(),
        "Embedded files",
    );
    let x = rect.x() + 22.0;
    let files = app.doc.embedded_files();
    let intro = if files.is_empty() {
        "This document carries no embedded-file attachments."
    } else {
        "Files carried inside this PDF. Click one to save a copy next to the document; existing files are never overwritten."
    };
    wrap_text(
        text,
        p,
        intro,
        x,
        rect.y() + 62.0,
        rect.width() - 44.0,
        12.0,
        t.text_muted,
    );
    for (idx, row) in attachment_rows(app, w, h) {
        let file = &files[idx];
        let selected = idx == app.attachment_selected;
        if selected {
            p.rounded_rect(row, 8.0, t.surface_selected);
            p.border(row, 8.0, 1.5, CRAB);
        } else if row.contains(app.hover) && file.error.is_none() {
            p.rounded_rect(row, 8.0, t.surface_hover);
        }
        let name_color = if file.error.is_some() {
            t.text_faint
        } else {
            t.text
        };
        text.draw(
            p,
            &text.fit(&file.name, 13.5, row.width() - 170.0),
            row.x() + 12.0,
            row.y() + 19.0,
            13.5,
            name_color,
        );
        let detail = match &file.error {
            Some(error) => error.clone(),
            None => {
                let mut parts = vec![format!("{} bytes", file.data.len())];
                if let Some(mime) = &file.mime {
                    parts.push(mime.clone());
                }
                if let Some(desc) = &file.description {
                    parts.push(desc.clone());
                }
                parts.join(" - ")
            }
        };
        text.draw(
            p,
            &text.fit(&detail, 11.5, row.width() - 24.0),
            row.x() + 12.0,
            row.y() + 36.0,
            11.5,
            t.text_faint,
        );
        if file.error.is_none() {
            let save = "Save";
            let sw = text.width(save, 12.5);
            text.draw(
                p,
                save,
                row.right() - sw - 14.0,
                row.center().y + 5.0,
                12.5,
                CRAB,
            );
        }
    }
    if files.len() > 7 {
        text.draw(
            p,
            &format!(
                "File {} of {} - Tab moves to the next",
                app.attachment_selected + 1,
                files.len()
            ),
            x,
            rect.bottom() - 66.0,
            11.5,
            t.text_faint,
        );
    }
    let close = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
    button(p, text, &t, close, "Close", true, false, app.hover);
}

/// Screen rect for a link annotation on the current page
/// (PDF bottom-left rect -> top-left page rect -> rotated
/// display rect). Shared by drawing, pointer and semantics.
fn link_screen_rect(app: &App, link: &crabby_pdf::LinkAnnotation, w: f32, h: f32) -> Rect {
    let (disp, scale, (pw, ph)) = page_display(app, w, h);
    let page_rect = PageRect::new(
        link.rect[0],
        ph - link.rect[3],
        (link.rect[2] - link.rect[0]).max(0.0),
        (link.rect[3] - link.rect[1]).max(0.0),
    );
    let rr = rotate_rect(page_rect, pw, ph, app.view.rotation);
    Rect::new(
        disp.x() + rr.x * scale,
        disp.y() + rr.y * scale,
        (rr.w * scale).max(6.0),
        (rr.h * scale).max(6.0),
    )
}

fn properties_dialog_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        (w - 560.0) / 2.0,
        ((h - 640.0) / 2.0).max(12.0),
        560.0,
        640.0_f32.min(h - 24.0),
    )
}

/// Document properties dialog: Info dictionary, catalog
/// facts and the XMP packet, each labelled with its source
/// so conflicting producer claims stay visible instead of
/// being silently merged. Missing values are omitted, never
/// invented. Opaque in every theme (dialog_frame).
fn draw_properties_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme.clone();
    let title = crabby_pdf::tr_chrome(app.locale, "properties");
    let frame = properties_dialog_rect(w, h);
    let rect = dialog_frame(app, text, p, w, h, frame.width(), frame.height(), title);
    let x = rect.x() + 22.0;
    let label_w = 150.0;
    let mut y = rect.y() + 66.0;
    let mut row = |p: &mut Painter, label: &str, value: &str| {
        if y > rect.bottom() - 84.0 {
            return;
        }
        text.draw(p, label, x, y + 14.0, 12.5, t.text_muted);
        let shown = text.fit(value, 12.5, rect.width() - 44.0 - label_w);
        text.draw(p, &shown, x + label_w, y + 14.0, 12.5, t.text);
        y += 22.0;
    };
    let props = app.doc.properties().clone();
    let tr = |key: &'static str| crabby_pdf::tr_chrome(app.locale, key);
    row(p, tr("title"), &app.doc.title);
    if let Some(v) = &props.author {
        row(p, tr("author"), v);
    }
    if let Some(v) = &props.subject {
        row(p, tr("subject"), v);
    }
    if let Some(v) = &props.keywords {
        row(p, tr("keywords"), v);
    }
    if let Some(v) = &props.creator {
        row(p, tr("creator"), v);
    }
    if let Some(v) = &props.producer {
        row(p, tr("producer"), v);
    }
    if let Some(v) = &props.creation_date {
        row(p, tr("created"), v);
    }
    if let Some(v) = &props.modification_date {
        row(p, tr("modified"), v);
    }
    if let Some(v) = &props.language {
        row(p, tr("language"), v);
    }
    row(p, tr("format"), &format!("PDF {}", app.doc.version));
    row(
        p,
        tr("pages"),
        &format!(
            "{} ({} .. {})",
            app.doc.page_count(),
            app.doc.page_label(0),
            app.doc.page_label(app.doc.page_count().saturating_sub(1))
        ),
    );
    row(
        p,
        tr("file_size"),
        &crabby_pdf::document::human_size(app.doc.file_size),
    );
    row(
        p,
        tr("links"),
        &format!(
            "{} ({} named destination(s))",
            app.doc.links().len(),
            app.doc.named_destinations().len()
        ),
    );
    if let Some(enc) = &app.doc.encryption {
        row(p, "Encryption", &enc.label());
    }
    if let Some(xmp) = &props.xmp {
        row(p, "", "");
        row(p, "XMP", "");
        if let Some(v) = &xmp.title {
            row(p, tr("title"), v);
        }
        if !xmp.creators.is_empty() {
            row(p, tr("creator"), &xmp.creators.join(", "));
        }
        if let Some(v) = &xmp.description {
            row(p, tr("subject"), v);
        }
        if let Some(v) = &xmp.keywords {
            row(p, tr("keywords"), v);
        }
        if let Some(v) = &xmp.producer {
            row(p, tr("producer"), v);
        }
        if let Some(v) = &xmp.create_date {
            row(p, tr("created"), v);
        }
        if let Some(v) = &xmp.modify_date {
            row(p, tr("modified"), v);
        }
    }
    let close = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
    button(
        p,
        text,
        &t,
        close,
        crabby_pdf::tr_chrome(app.locale, "close"),
        true,
        false,
        app.hover,
    );
}

// ---------- merge/split dialog ----------

fn merge_split_dialog_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        (w - 560.0) / 2.0,
        ((h - 380.0) / 2.0).max(12.0),
        560.0,
        380.0_f32.min(h - 24.0),
    )
}

/// (ranges field, other-path field) rects.
fn merge_split_fields(w: f32, h: f32) -> (Rect, Rect) {
    let rect = merge_split_dialog_rect(w, h);
    (
        Rect::new(rect.x() + 22.0, rect.y() + 92.0, rect.width() - 44.0, 36.0),
        Rect::new(rect.x() + 22.0, rect.y() + 196.0, rect.width() - 44.0, 36.0),
    )
}

fn merge_split_buttons(w: f32, h: f32) -> Vec<(&'static str, &'static str, Rect)> {
    let rect = merge_split_dialog_rect(w, h);
    let y = rect.bottom() - 52.0;
    vec![
        (
            "merge:split",
            "Split ranges",
            Rect::new(rect.x() + 22.0, y, 116.0, 36.0),
        ),
        (
            "merge:split-every",
            "Split every page",
            Rect::new(rect.x() + 146.0, y, 140.0, 36.0),
        ),
        (
            "merge:append",
            "Merge append",
            Rect::new(rect.x() + 294.0, y, 116.0, 36.0),
        ),
        (
            "merge:close",
            "Close",
            Rect::new(rect.right() - 118.0, y, 96.0, 36.0),
        ),
    ]
}

/// Merge/Split dialog (merge.rs in the window, not only the
/// CLI): split this document by page ranges or every page,
/// or append another PDF after it. Outputs are new files
/// next to the source and never overwrite; failures land in
/// the status line with the dialog left open.
fn draw_merge_split_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme.clone();
    let frame = merge_split_dialog_rect(w, h);
    let rect = dialog_frame(
        app,
        text,
        p,
        w,
        h,
        frame.width(),
        frame.height(),
        "Merge / Split",
    );
    let x = rect.x() + 22.0;
    text.draw(
        p,
        "Split this document by page ranges (for example 1-3, 5):",
        x,
        rect.y() + 82.0,
        12.5,
        t.text_muted,
    );
    text.draw(
        p,
        "Or append another PDF after this one (full path):",
        x,
        rect.y() + 186.0,
        12.5,
        t.text_muted,
    );
    text.draw(
        p,
        "Outputs are new files next to this PDF; nothing is overwritten.",
        x,
        rect.y() + 262.0,
        12.5,
        t.text_muted,
    );
    let (ranges, other) = merge_split_fields(w, h);
    for (field, value) in [(ranges, &app.merge_ranges), (other, &app.merge_other_path)] {
        p.rounded_rect(field, 6.0, t.surface);
        p.border(field, 6.0, 1.0, t.border);
        let shown = text.fit(&format!("{value}|"), 13.0, field.width() - 16.0);
        text.draw(p, &shown, field.x() + 8.0, field.y() + 23.0, 13.0, t.text);
    }
    for (_id, label, brow) in merge_split_buttons(w, h) {
        button(p, text, &t, brow, label, true, false, app.hover);
    }
}

// ---------- page organizer dialog (Leap-3) ----------

fn organize_dialog_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        (w - 620.0) / 2.0,
        ((h - 640.0) / 2.0).max(12.0),
        620.0,
        640.0_f32.min(h - 24.0),
    )
}

/// Visible plan rows: (plan index, row rect), at most 8,
/// windowed to keep the selection in view.
fn organize_rows(app: &App, w: f32, h: f32) -> Vec<(usize, Rect)> {
    let rect = organize_dialog_rect(w, h);
    let total = app.organize_plan.entries.len();
    let start = if app.organize_selected >= 8 {
        app.organize_selected - 7
    } else {
        0
    };
    (start..total.min(start + 8))
        .enumerate()
        .map(|(vi, idx)| {
            (
                idx,
                Rect::new(
                    rect.x() + 22.0,
                    rect.y() + 96.0 + vi as f32 * 42.0,
                    rect.width() - 44.0,
                    38.0,
                ),
            )
        })
        .collect()
}

fn organize_row_label(app: &App, idx: usize) -> String {
    let entry = app.organize_plan.entries[idx];
    let rot = entry.rotation();
    let rot_part = if rot == 0 {
        String::new()
    } else {
        format!(", rotated {rot} degrees")
    };
    match entry {
        PageEntry::Source { page, .. } => {
            let (pw, ph) = app.doc.page_size(page).unwrap_or((0.0, 0.0));
            format!(
                "Position {}: page {} of {}, {:.0} by {:.0} points{rot_part}",
                idx + 1,
                app.doc.page_label(page),
                app.doc.page_count(),
                pw,
                ph
            )
        }
        PageEntry::Blank { width, height, .. } => format!(
            "Position {}: blank page, {:.0} by {:.0} points{rot_part}",
            idx + 1,
            width,
            height
        ),
    }
}

/// Organizer buttons: (semantic id, label, enabled, rect).
/// One geometry source for drawing, pointer and semantics.
fn organize_buttons(app: &App, w: f32, h: f32) -> Vec<(&'static str, String, bool, Rect)> {
    let rect = organize_dialog_rect(w, h);
    let tr = |key: &'static str| crabby_pdf::tr_chrome(app.locale, key).to_string();
    let sel = app.organize_selected;
    let n = app.organize_plan.entries.len();
    let changed = !app.organize_plan.is_identity(app.doc.page_count());
    let x = rect.x() + 22.0;
    let bw = (rect.width() - 44.0 - 3.0 * 8.0) / 4.0;
    let row1_y = rect.bottom() - 156.0;
    let row2_y = rect.bottom() - 112.0;
    let cell = |col: usize, y: f32| Rect::new(x + col as f32 * (bw + 8.0), y, bw, 36.0);
    vec![
        ("organize:up", tr("move_up"), sel > 0, cell(0, row1_y)),
        (
            "organize:down",
            tr("move_down"),
            sel + 1 < n,
            cell(1, row1_y),
        ),
        ("organize:rotate", tr("rotate"), n > 0, cell(2, row1_y)),
        (
            "organize:duplicate",
            tr("duplicate"),
            n > 0,
            cell(3, row1_y),
        ),
        ("organize:blank", tr("insert_blank"), n > 0, cell(0, row2_y)),
        ("organize:delete", tr("delete"), n > 1, cell(1, row2_y)),
        ("organize:reset", tr("reset"), changed, cell(2, row2_y)),
        (
            "organize:close",
            tr("close"),
            true,
            Rect::new(rect.right() - 222.0, rect.bottom() - 52.0, 96.0, 36.0),
        ),
        (
            "organize:save",
            tr("save_copy"),
            changed,
            Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 104.0, 36.0),
        ),
    ]
}

/// Page organizer: the plan as an ordered list with move /
/// rotate / duplicate / blank / delete / reset edits and a
/// Save-copy write. Opaque in every theme (dialog_frame).
fn draw_organize_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme.clone();
    let title = crabby_pdf::tr_chrome(app.locale, "organize_pages");
    let frame = organize_dialog_rect(w, h);
    let rect = dialog_frame(app, text, p, w, h, frame.width(), frame.height(), title);
    let x = rect.x() + 22.0;
    wrap_text(
        text,
        p,
        "Reorder, rotate, duplicate or delete pages, or insert blanks. Save copy writes an .organized.pdf next to the original - the original is never modified, and annotations are remapped into the copy's sidecar.",
        x,
        rect.y() + 62.0,
        rect.width() - 44.0,
        12.0,
        t.text_muted,
    );
    for (idx, row) in organize_rows(app, w, h) {
        let selected = idx == app.organize_selected;
        if selected {
            p.rounded_rect(row, 8.0, t.surface_selected);
            p.border(row, 8.0, 1.5, CRAB);
        } else if row.contains(app.hover) {
            p.rounded_rect(row, 8.0, t.surface_hover);
        }
        let entry = app.organize_plan.entries[idx];
        let (main, detail) = match entry {
            PageEntry::Source { page, .. } => {
                let (pw, ph) = app.doc.page_size(page).unwrap_or((0.0, 0.0));
                (
                    format!(
                        "{}. {} {}",
                        idx + 1,
                        crabby_pdf::tr_chrome(app.locale, "page"),
                        app.doc.page_label(page)
                    ),
                    format!("{pw:.0} x {ph:.0} pt"),
                )
            }
            PageEntry::Blank { width, height, .. } => (
                format!(
                    "{}. {}",
                    idx + 1,
                    crabby_pdf::tr_chrome(app.locale, "blank_page")
                ),
                format!("{width:.0} x {height:.0} pt"),
            ),
        };
        text.draw(p, &main, row.x() + 12.0, row.y() + 24.0, 13.5, t.text);
        let rot = entry.rotation();
        let detail = if rot == 0 {
            detail
        } else {
            format!("{detail} - {rot}°")
        };
        let dw = text.width(&detail, 11.5);
        text.draw(
            p,
            &detail,
            row.right() - dw - 12.0,
            row.y() + 24.0,
            11.5,
            t.text_faint,
        );
    }
    let total = app.organize_plan.entries.len();
    if total > 8 {
        text.draw(
            p,
            &format!(
                "Page {} of {total} in plan - Tab moves to the next",
                app.organize_selected + 1
            ),
            x,
            rect.bottom() - 170.0,
            11.5,
            t.text_faint,
        );
    }
    for (_id, label, enabled, brow) in organize_buttons(app, w, h) {
        button(p, text, &t, brow, &label, enabled, false, app.hover);
    }
    // Plan summary, left of Close/Save.
    let s = app.organize_plan.summary(app.doc.page_count());
    let summary = if app.organize_plan.is_identity(app.doc.page_count()) {
        "Unchanged".to_string()
    } else {
        format!(
            "{} pages: {} removed, {} dup, {} blank, {} rotated",
            s.output_pages, s.removed, s.duplicates, s.blanks, s.rotated
        )
    };
    text.draw(
        p,
        &text.fit(&summary, 12.0, rect.width() - 280.0),
        x,
        rect.bottom() - 30.0,
        12.0,
        t.text_muted,
    );
}

fn organize_dialog_click(app: &mut App, pt: Point, w: f32, h: f32) {
    for (idx, row) in organize_rows(app, w, h) {
        if row.contains(pt) {
            app.organize_selected = idx;
            return;
        }
    }
    for (id, _label, enabled, brow) in organize_buttons(app, w, h) {
        if enabled && brow.contains(pt) {
            if id == "organize:close" {
                app.dialog = Dialog::None;
            } else if let Some(rest) = id.strip_prefix("organize:") {
                app.organize_action(rest);
            }
            return;
        }
    }
}

fn attachments_dialog_click(app: &mut App, pt: Point, w: f32, h: f32) {
    let rect = attachments_dialog_rect(app, w, h);
    let close = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
    if close.contains(pt) {
        app.dialog = Dialog::None;
        return;
    }
    for (idx, row) in attachment_rows(app, w, h) {
        if row.contains(pt) {
            app.attachment_selected = idx;
            app.export_attachment(idx);
            return;
        }
    }
}

// ---------- interaction ----------
fn handle_action(app: &mut App, action: Action, w: f32, h: f32) {
    let canvas = canvas_rect(w, h);
    let (pw, ph) = app.doc.page_size(app.view.page).unwrap_or((612.0, 792.0));
    let eff = app
        .view
        .effective_scale(canvas.width(), canvas.height(), pw, ph, 56.0);
    match action {
        Action::Open => app.dialog = Dialog::OpenRecent,
        Action::Prev => {
            let page = app.view.page.saturating_sub(1);
            app.goto_page(page);
        }
        Action::Next => {
            let page = app.view.page + 1;
            app.goto_page(page);
        }
        Action::ZoomOut => app.view.zoom_out(eff),
        Action::ZoomIn => app.view.zoom_in(eff),
        Action::FitPage => {
            app.view.zoom = ZoomMode::FitPage;
            app.view.scroll_x = 0.0;
            app.view.scroll_y = 0.0;
        }
        Action::FitWidth => app.view.zoom = ZoomMode::FitWidth,
        Action::Search => {
            app.search_open = !app.search_open;
            if app.search_open {
                app.run_search();
            }
        }
        Action::HighlightTool => {
            app.tool = if app.tool == Tool::Highlight {
                Tool::Select
            } else {
                Tool::Highlight
            }
        }
        Action::NoteTool => {
            app.tool = if app.tool == Tool::Note {
                Tool::Select
            } else {
                Tool::Note
            }
        }
        Action::Save => app.save_annotations(),
        Action::Bake => app.bake_annotations(),
        Action::Print => app.dialog = Dialog::Print,
        Action::ThemeCycle => app.cycle_theme(),
    }
    if matches!(
        action,
        Action::ZoomIn | Action::ZoomOut | Action::FitPage | Action::FitWidth
    ) {
        app.persist_reading_state();
    }
    app.sync_layer_zoom(w, h);
}

fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    // Registry-first: the last drawn frame's controls are the
    // single source for pointer, keyboard and AT. Disabled
    // controls ignore clicks; text fields take focus only;
    // the page view falls through so note pins and highlight
    // dragging keep their geometry. With no registry yet
    // (unit tests calling click directly) the geometry path
    // below still applies.
    if let Some(id) = app.hits.hit(pt).map(str::to_string) {
        let disabled = app
            .hits
            .entries()
            .find(|(_, hid, _)| *hid == id)
            .map(|(_, _, meta)| meta.disabled)
            .unwrap_or(false);
        if disabled {
            return;
        }
        app.a11y.pointer_focus(&id);
        match id.as_str() {
            "page" => {}
            "password-field" | "note-field" | "search-field" => return,
            _ => {
                activate_id(app, &id, w, h);
                return;
            }
        }
    }
    if let Some(prompt) = &app.prompt {
        // Modal: only Unlock/Cancel respond; clicks elsewhere
        // (including the backdrop) never dismiss or leak through.
        let (_, _, unlock, cancel) = prompt_rects(w, h, prompt.error().is_some());
        if unlock.contains(pt) {
            app.submit_prompt();
        } else if cancel.contains(pt) {
            app.cancel_prompt();
        }
        return;
    }
    match app.dialog.clone() {
        Dialog::Print => {
            print_dialog_click(app, pt, w, h);
            return;
        }
        Dialog::Note(id) => {
            let rect = Rect::new((w - 440.0) / 2.0, (h - 240.0) / 2.0, 440.0, 240.0);
            let delete = Rect::new(rect.x() + 22.0, rect.bottom() - 52.0, 96.0, 36.0);
            let cancel = Rect::new(rect.right() - 222.0, rect.bottom() - 52.0, 96.0, 36.0);
            let save = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
            if save.contains(pt) {
                let draft = app.note_draft.clone();
                app.checkpoint();
                app.annotations.update_note_text(id, draft);
                app.annotations_dirty = true;
                app.dialog = Dialog::None;
                app.status = "Note saved (Ctrl+S writes the sidecar)".into();
            } else if delete.contains(pt) {
                app.checkpoint();
                app.annotations.remove(id);
                app.annotations_dirty = true;
                app.dialog = Dialog::None;
            } else if cancel.contains(pt) {
                app.dialog = Dialog::None;
            }
            return;
        }
        Dialog::OpenRecent => {
            let rect = Rect::new((w - 520.0) / 2.0, (h - 420.0) / 2.0, 520.0, 420.0);
            let close = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
            if close.contains(pt) {
                app.dialog = Dialog::None;
                return;
            }
            let mut ry = rect.y() + 78.0;
            let sample = Rect::new(rect.x() + 22.0, ry, rect.width() - 44.0, 40.0);
            if sample.contains(pt) {
                app.dialog = Dialog::None;
                app.status.clear();
                app.open_document(Document::sample());
                return;
            }
            ry += 46.0;
            let paths: Vec<PathBuf> = app.recent.entries.iter().map(|e| e.path.clone()).collect();
            for path in paths {
                let row = Rect::new(rect.x() + 22.0, ry, rect.width() - 44.0, 40.0);
                if row.contains(pt) {
                    app.dialog = Dialog::None;
                    app.open_path(path);
                    return;
                }
                ry += 46.0;
            }
            return;
        }
        Dialog::Forms => {
            forms_dialog_click(app, pt, w, h);
            return;
        }
        Dialog::Attachments => {
            attachments_dialog_click(app, pt, w, h);
            return;
        }
        Dialog::Properties => {
            let rect = properties_dialog_rect(w, h);
            let close = Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0);
            if close.contains(pt) {
                app.dialog = Dialog::None;
            }
            return;
        }
        Dialog::Organize => {
            organize_dialog_click(app, pt, w, h);
            return;
        }
        Dialog::MergeSplit => {
            for (id, _label, brow) in merge_split_buttons(w, h) {
                if brow.contains(pt) {
                    activate_id(app, id, w, h);
                    break;
                }
            }
            return;
        }
        Dialog::None => {}
    }

    for (rect, action, _, enabled, _) in toolbar_buttons(w, app) {
        if enabled && rect.contains(pt) {
            handle_action(app, action, w, h);
            return;
        }
    }
    for (rect, tab, _) in sidebar_tabs() {
        if rect.contains(pt) {
            app.tab = tab;
            app.sidebar_scroll = 0.0;
            return;
        }
    }
    if app.search_open {
        let rect = search_bar_rect(w);
        for (i, b) in search_bar_buttons(w).iter().enumerate() {
            if b.contains(pt) {
                match i {
                    0 => {
                        app.search_options.case_sensitive = !app.search_options.case_sensitive;
                        app.run_search();
                    }
                    1 => {
                        app.search_options.whole_word = !app.search_options.whole_word;
                        app.run_search();
                    }
                    2 => app.search_step(false),
                    3 => app.search_step(true),
                    _ => app.search_open = false,
                }
                return;
            }
        }
        if rect.contains(pt) {
            return;
        }
    }
    // Document tools card.
    for (rect, action, _, enabled, _) in sidebar_tools(h, app) {
        if enabled && rect.contains(pt) {
            match action {
                ToolAction::Forms => app.dialog = Dialog::Forms,
                ToolAction::Files => app.dialog = Dialog::Attachments,
                ToolAction::Properties => app.dialog = Dialog::Properties,
                ToolAction::Organize => app.open_organize(),
                ToolAction::MergeSplit => app.dialog = Dialog::MergeSplit,
                ToolAction::ExportText => app.export_text(),
                ToolAction::ExportNotes => app.export_notes(),
                ToolAction::Rotate => {
                    app.view.rotate_clockwise();
                    app.page_cache = None;
                    app.status = format!("View rotated to {} degrees", app.view.rotation);
                }
                ToolAction::Undo => app.undo_annotations(),
                ToolAction::Redo => app.redo_annotations(),
            }
            return;
        }
    }
    // Sidebar rows.
    if x < SIDEBAR_W && y > toolbar_h() + 44.0 {
        sidebar_click(app, pt, h);
        return;
    }
    // Page canvas.
    let (disp, scale, (pw, ph)) = page_display(app, w, h);
    if disp.contains(pt) {
        let rx = (x - disp.x()) / scale;
        let ry = (y - disp.y()) / scale;
        let (px, py) = unrotate_point(rx, ry, pw, ph, app.view.rotation);
        match app.tool {
            Tool::Note => {
                app.checkpoint();
                let id = app.annotations.add_note(
                    app.view.page,
                    (px.clamp(0.0, pw), py.clamp(0.0, ph)),
                    String::new(),
                    now_unix(),
                );
                app.annotations_dirty = true;
                app.note_draft.clear();
                app.dialog = Dialog::Note(id);
                app.tool = Tool::Select;
            }
            Tool::Highlight | Tool::Underline | Tool::Strikeout | Tool::FreeText => {
                app.drag_start = Some(pt);
                app.drag_now = Some(pt);
            }
            Tool::Select => {
                // Clicking a note pin opens it.
                let mut open_id = None;
                for ann in app.annotations.for_page(app.view.page) {
                    if let AnnotationKind::Note { at, .. } = &ann.kind {
                        if (at.0 - px).abs() < 14.0 / scale.max(0.2)
                            && (at.1 - py).abs() < 14.0 / scale.max(0.2)
                        {
                            open_id = Some((
                                ann.id,
                                match &ann.kind {
                                    AnnotationKind::Note { text, .. } => text.clone(),
                                    _ => String::new(),
                                },
                            ));
                        }
                    }
                }
                if let Some((id, text)) = open_id {
                    app.note_draft = text;
                    app.dialog = Dialog::Note(id);
                }
            }
        }
    }
}

/// Activate one Layers-panel semantic id. Shared by pointer
/// clicks, keyboard Enter/Space on a focused row, and AT
/// Activate commands so the three paths cannot drift.
fn activate_layer_id(app: &mut App, id: &str) {
    if id == "layer-context-zoom" {
        if app.commit_layer_context_edit() {
            app.cycle_layer_zoom();
        }
    } else if id == "layer-context-language" {
        // Click/activate opens free-text entry; activating
        // the row again applies the draft.
        if app
            .layer_context_edit
            .as_ref()
            .is_some_and(|e| e.kind == LayerContextKind::Language)
        {
            app.commit_layer_context_edit();
        } else if app.commit_layer_context_edit() {
            app.begin_layer_context_edit(LayerContextKind::Language);
        }
    } else if id == "layer-context-user" {
        if app
            .layer_context_edit
            .as_ref()
            .is_some_and(|e| e.kind == LayerContextKind::User)
        {
            app.commit_layer_context_edit();
        } else if app.commit_layer_context_edit() {
            app.begin_layer_context_edit(LayerContextKind::User);
        }
    } else if id == "layer-reset" {
        app.reset_layers();
    } else if let Some(position) = id
        .strip_prefix("layer-heading-")
        .and_then(|n| n.parse::<usize>().ok())
    {
        if let Some(row) = layer_rows(app).get(position) {
            if let Some(key) = row.heading_key.clone() {
                let label = row.name.clone();
                app.toggle_layer_heading(&key, &label);
            }
        }
    } else if let Some(index) = id
        .strip_prefix("layer-config-")
        .and_then(|n| n.parse::<usize>().ok())
    {
        app.select_layer_configuration(index);
    } else if let Some(index) = id
        .strip_prefix("layer-")
        .and_then(|n| n.parse::<usize>().ok())
    {
        app.toggle_layer(index);
    }
}

fn sidebar_click(app: &mut App, pt: Point, h: f32) {
    let top = toolbar_h() + 50.0;
    let _ = h;
    match app.tab {
        SidebarTab::Outline => {
            let rows = outline_visible_rows(app);
            for (i, (rect, _id, _meta)) in outline_semantics(app).into_iter().enumerate() {
                if rect.contains(pt) {
                    app.outline_focus = i;
                    let row = rows[i].clone();
                    // Chevron zone toggles collapse; the rest
                    // of the row jumps to the destination.
                    let chevron_x = rect.x() + 12.0 + row.depth as f32 * 16.0 + 10.0;
                    if row.has_children && pt.x < chevron_x {
                        toggle_outline_row(app, &row);
                    } else if let Some(page) = row.page {
                        app.goto_page(page);
                    }
                    return;
                }
            }
        }
        SidebarTab::Pages => {
            let mut y = top + 6.0 - app.sidebar_scroll;
            for page in 0..app.doc.page_count() {
                let card = Rect::new(52.0, y, 150.0, 168.0);
                if card.contains(pt) {
                    app.goto_page(page);
                    return;
                }
                y += 144.0;
            }
        }
        SidebarTab::Layers => {
            // Pointer goes through the same semantic registry
            // keyboard/AT see, never a parallel geometry.
            for (rect, id, _meta) in layer_semantics(app) {
                if rect.contains(pt) {
                    activate_layer_id(app, &id);
                    return;
                }
            }
        }
        SidebarTab::Notes => {
            // Pointer goes through the semantic registry,
            // same geometry keyboard/AT see.
            for (rect, id, _meta) in note_tool_semantics(app) {
                if rect.contains(pt) {
                    if let Some((_, tool, _)) = note_tool_buttons()
                        .into_iter()
                        .find(|(_, t, _)| format!("note-tool-{}", t.label()) == id)
                    {
                        set_tool(app, tool);
                    }
                    return;
                }
            }
            let items: Vec<(u64, usize)> = app
                .annotations
                .sorted()
                .iter()
                .map(|a| (a.id, a.page))
                .collect();
            let mut y = top + 72.0 - app.sidebar_scroll;
            for (_id, page) in items {
                let rect = Rect::new(8.0, y, SIDEBAR_W - 16.0, 44.0);
                if rect.contains(pt) {
                    app.goto_page(page);
                    return;
                }
                y += 48.0;
            }
        }
    }
}

fn print_dialog_click(app: &mut App, pt: Point, w: f32, h: f32) {
    let rect = print_dialog_rect(w, h);
    let value_x = rect.right() - 222.0;
    let rows_y = rect.y() + 66.0;
    let row_rect = |i: usize| Rect::new(value_x, rows_y + i as f32 * 44.0, 200.0, 32.0);
    if row_rect(0).contains(pt) {
        let all = PaperSize::all();
        let idx = all.iter().position(|p| *p == app.print.paper).unwrap_or(0);
        app.print.paper = all[(idx + 1) % all.len()];
    } else if row_rect(1).contains(pt) {
        use crabby_pdf::print::Orientation::*;
        app.print.orientation = match app.print.orientation {
            Auto => Portrait,
            Portrait => Landscape,
            Landscape => Auto,
        };
    } else if Rect::new(value_x, rows_y + 88.0, 36.0, 32.0).contains(pt) {
        app.print.set_copies(app.print.copies.saturating_sub(1));
    } else if Rect::new(rect.right() - 58.0, rows_y + 88.0, 36.0, 32.0).contains(pt) {
        app.print.set_copies(app.print.copies + 1);
    } else if row_rect(3).contains(pt) {
        app.print.range = match &app.print.range {
            PageRange::All => PageRange::Current(app.view.page),
            PageRange::Current(_) => PageRange::Custom(app.print_range_text.clone()),
            PageRange::Custom(_) => PageRange::All,
        };
    } else if row_rect(4).contains(pt) {
        use crabby_pdf::print::PrintScale::*;
        app.print.scale = match app.print.scale {
            FitToPage => ActualSize,
            ActualSize => Custom(1.0),
            Custom(_) => FitToPage,
        };
    } else if row_rect(5).contains(pt) {
        app.print.color = match app.print.color {
            ColorMode::Color => ColorMode::Grayscale,
            ColorMode::Grayscale => ColorMode::Color,
        };
    } else if row_rect(6).contains(pt) {
        app.print.duplex = match app.print.duplex {
            Duplex::OneSided => Duplex::LongEdge,
            Duplex::LongEdge => Duplex::ShortEdge,
            Duplex::ShortEdge => Duplex::OneSided,
        };
    } else if Rect::new(rect.right() - 222.0, rect.bottom() - 52.0, 96.0, 36.0).contains(pt) {
        app.dialog = Dialog::None;
    } else if Rect::new(rect.right() - 118.0, rect.bottom() - 52.0, 96.0, 36.0).contains(pt) {
        // Ready means validate() agrees, not just that
        // pages expand: booklet one-sided / bad N-up /
        // over-cap jobs must not read as print-ready.
        if let Some(problem) = app.print.validate(app.doc.page_count()).into_iter().next() {
            app.status = problem;
        } else {
            match app.print.pages_to_print(app.doc.page_count()) {
                Ok(pages) => {
                    app.status = format!(
                        "Print setup ready: {} ({} page(s) queued in model; OS spooler lands in a later slice)",
                        app.print.summary(app.doc.page_count()),
                        pages.len()
                    );
                    app.dialog = Dialog::None;
                }
                Err(e) => app.status = e,
            }
        }
    }
}

fn mouse_up(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    if app.prompt.is_some() {
        app.drag_start = None;
        app.drag_now = None;
        return;
    }
    if let Some(start) = app.drag_start.take() {
        app.drag_now = None;
        let (disp, scale, (pw, ph)) = page_display(app, w, h);
        let to_page = |pt: Point| {
            let rx = (pt.x - disp.x()) / scale;
            let ry = (pt.y - disp.y()) / scale;
            unrotate_point(rx, ry, pw, ph, app.view.rotation)
        };
        let (x1, y1) = to_page(start);
        let (x2, y2) = to_page(Point::new(x, y));
        let rect = PageRect::from_corners(
            x1.clamp(0.0, pw),
            y1.clamp(0.0, ph),
            x2.clamp(0.0, pw),
            y2.clamp(0.0, ph),
        );
        if rect.w > 4.0 && rect.h > 4.0 {
            app.checkpoint();
            let page = app.view.page;
            match app.tool {
                Tool::Underline | Tool::Strikeout => {
                    let kind = if app.tool == Tool::Underline {
                        AnnotationKind::Underline {
                            rects: vec![rect],
                            color: HighlightColor::Blue,
                        }
                    } else {
                        AnnotationKind::Strikeout {
                            rects: vec![rect],
                            color: HighlightColor::Pink,
                        }
                    };
                    app.annotations.add_markup(page, kind, None, now_unix());
                    app.annotations_dirty = true;
                    app.status = format!("{} added (Ctrl+S writes the sidecar)", app.tool.label());
                }
                Tool::FreeText => {
                    let id = app.annotations.add_freetext(
                        page,
                        rect,
                        String::new(),
                        HighlightColor::Pink,
                        now_unix(),
                    );
                    app.annotations_dirty = true;
                    app.note_draft.clear();
                    app.dialog = Dialog::Note(id);
                    app.tool = Tool::Select;
                    app.status = "Type the free-text annotation, Enter saves".into();
                }
                _ => {
                    app.annotations.add_highlight(
                        page,
                        vec![rect],
                        HighlightColor::Yellow,
                        None,
                        now_unix(),
                    );
                    app.annotations_dirty = true;
                    app.status = "Highlight added (Ctrl+S writes the sidecar)".into();
                }
            }
        }
    }
}

/// Screenshot-QA states (issue #11), driving the same fields
/// and model calls the toolbar, dialogs, search bar and
/// sidebar tabs use. The pre-existing demo/dialog states keep
/// their exact behaviour; print-setup, search-no-matches and
/// notes are the new trios. Unknown names change nothing.
fn apply_render_state(app: &mut App, state: Option<&str>) -> bool {
    match state {
        Some("demo") => {
            app.seed_demo();
            true
        }
        Some("forms") => {
            app.dialog = Dialog::Forms;
            app.search_open = false;
            true
        }
        Some("attachments") => {
            if app.doc.embedded_files().is_empty() {
                app.open_bytes_named(
                    "attachments-sample.pdf".into(),
                    crabby_pdf::sample::attachments_sample_pdf(),
                );
            }
            app.dialog = Dialog::Attachments;
            app.search_open = false;
            true
        }
        Some("print") => {
            app.dialog = Dialog::Print;
            true
        }
        Some("print-setup") => {
            // Print dialog with a real non-default setup:
            // custom range, two copies, two-sided, grayscale.
            app.print.copies = 2;
            app.print.range = PageRange::Custom("1-2".into());
            app.print_range_text = "1-2".into();
            app.print.duplex = Duplex::LongEdge;
            app.print.color = ColorMode::Grayscale;
            app.dialog = Dialog::Print;
            app.search_open = false;
            true
        }
        Some("open") => {
            app.dialog = Dialog::OpenRecent;
            true
        }
        Some(name @ ("password" | "password-error")) => {
            // Screenshot QA: open the locked sample so the
            // real prompt shows, then a dummy masked value
            // (or a real rejected attempt, then retry typing)
            // so the masked/error states can be reviewed
            // headless. The dummy is not a credential.
            if app.prompt.is_none() {
                app.open_bytes_named(
                    "locked-sample.pdf".into(),
                    crabby_pdf::sample::password_sample_pdf(),
                );
            }
            if name == "password-error" {
                if let Some(prompt) = &mut app.prompt {
                    prompt.push_str("qa-dummy-password");
                }
                app.submit_prompt();
            }
            if let Some(prompt) = &mut app.prompt {
                prompt.push_str("qa-dummy-password");
            }
            true
        }
        Some("search-no-matches") => {
            app.dialog = Dialog::None;
            app.search_open = true;
            app.search_query = "zzz-no-match".into();
            app.run_search();
            true
        }
        Some("locale-fr") => {
            app.locale = crabby_pdf::UiLocale::Fr;
            app.dialog = Dialog::None;
            true
        }
        Some("properties") => {
            if app.doc.links().is_empty() {
                app.open_bytes_named(
                    "links-sample.pdf".into(),
                    crabby_pdf::sample::links_sample_pdf(),
                );
            }
            app.dialog = Dialog::Properties;
            app.search_open = false;
            true
        }
        Some("links") => {
            if app.doc.links().is_empty() {
                app.open_bytes_named(
                    "links-sample.pdf".into(),
                    crabby_pdf::sample::links_sample_pdf(),
                );
            }
            app.dialog = Dialog::None;
            app.search_open = false;
            app.goto_page(0);
            app.status = format!(
                "{} link(s) on this document - Tab reaches them, Enter follows",
                app.doc.links().len()
            );
            true
        }
        Some("organize") => {
            // Screenshot QA through the real plan-edit path:
            // last page first, a blank after it, page 1
            // rotated in-file, selection on the rotated page.
            app.open_organize();
            let last = app.organize_plan.entries.len().saturating_sub(1);
            app.organize_selected = last;
            while app.organize_selected > 0 {
                app.organize_action("up");
            }
            app.organize_action("blank");
            app.organize_selected = 2.min(app.organize_plan.entries.len() - 1);
            app.organize_action("rotate");
            app.search_open = false;
            true
        }
        Some("notes") => {
            app.seed_annotations();
            app.tab = SidebarTab::Notes;
            app.dialog = Dialog::None;
            app.search_open = false;
            app.goto_page(0);
            app.status = format!("{} annotation(s) - Notes tab", app.annotations.items.len());
            true
        }
        _ => false,
    }
}

// ---------- main ----------
const USAGE: &str = "Crabby PDF - reader and editor-lite on the Crabby engine\n\
     Usage: crabby-pdf [file.pdf] [--theme light|dark|glass] [--locale en|fr|de|es]\n\
     crabby-pdf --merge <out.pdf> <in1.pdf> <in2.pdf> [...]\n\
     crabby-pdf --split <in.pdf> <1-3,5> <out-prefix>\n\
     crabby-pdf --split-every <in.pdf> <out-prefix>";

/// Strict GUI argument parsing. Unknown flags, missing or
/// invalid option values, and a second positional file are
/// errors (exit 2 with usage), never silently ignored in
/// favour of defaults or the last file named: a mistyped
/// invocation must not open a different document than the
/// one asked for. `--` ends option parsing so a file whose
/// name starts with `-` can be opened. Arguments are
/// `OsString`s: `env::args()` panics on a non-UTF-8 path.
fn parse_args() -> (Option<PathBuf>, Theme) {
    let mut theme = match std::env::var("CRABBY_PDF_THEME").as_deref() {
        Ok("dark") => suite::theme_for(ThemeKind::Dark),
        Ok("glass") => suite::theme_for(ThemeKind::Glass),
        _ => suite::theme_for(ThemeKind::Light),
    };
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    match parse_gui_args(&args) {
        Ok(parsed) => {
            if let Some(kind) = parsed.theme {
                theme = suite::theme_for(kind);
            }
            if let Some(locale) = parsed.locale {
                std::env::set_var("CRABBY_PDF_LOCALE", locale);
            }
            (parsed.file, theme)
        }
        Err(GuiArgsError::Help) => {
            println!("{USAGE}");
            std::process::exit(0);
        }
        Err(GuiArgsError::Bad(msg)) => {
            eprintln!("crabby-pdf: {msg}\n{USAGE}");
            std::process::exit(2);
        }
    }
}

#[derive(Debug, PartialEq)]
struct GuiArgs {
    file: Option<PathBuf>,
    theme: Option<ThemeKind>,
    locale: Option<String>,
}

#[derive(Debug, PartialEq)]
enum GuiArgsError {
    Help,
    Bad(String),
}

fn parse_gui_args(args: &[std::ffi::OsString]) -> Result<GuiArgs, GuiArgsError> {
    let mut out = GuiArgs {
        file: None,
        theme: None,
        locale: None,
    };
    let mut positional_only = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        i += 1;
        if positional_only {
            set_file(&mut out, arg)?;
            continue;
        }
        match arg.to_str() {
            Some("--") => positional_only = true,
            Some("--help" | "-h") => return Err(GuiArgsError::Help),
            Some("--theme") => {
                if out.theme.is_some() {
                    return Err(GuiArgsError::Bad("--theme given twice".into()));
                }
                let value = args
                    .get(i)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| GuiArgsError::Bad("--theme needs a value".into()))?;
                i += 1;
                out.theme = Some(match value {
                    "light" => ThemeKind::Light,
                    "dark" => ThemeKind::Dark,
                    "glass" => ThemeKind::Glass,
                    other => {
                        return Err(GuiArgsError::Bad(format!(
                            "unknown --theme {other:?} (light|dark|glass)"
                        )))
                    }
                });
            }
            Some("--locale") => {
                if out.locale.is_some() {
                    return Err(GuiArgsError::Bad("--locale given twice".into()));
                }
                let value = args
                    .get(i)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| GuiArgsError::Bad("--locale needs a value".into()))?;
                i += 1;
                if !matches!(value, "en" | "fr" | "de" | "es") {
                    return Err(GuiArgsError::Bad(format!(
                        "unknown --locale {value:?} (en|fr|de|es)"
                    )));
                }
                out.locale = Some(value.to_string());
            }
            Some(other) if other.starts_with('-') && other.len() > 1 => {
                return Err(GuiArgsError::Bad(format!("unknown option {other:?}")));
            }
            _ => set_file(&mut out, arg)?,
        }
    }
    Ok(out)
}

fn set_file(out: &mut GuiArgs, arg: &std::ffi::OsString) -> Result<(), GuiArgsError> {
    if out.file.is_some() {
        return Err(GuiArgsError::Bad(format!(
            "more than one file given ({:?} after {:?})",
            arg,
            out.file
                .as_deref()
                .unwrap_or_else(|| std::path::Path::new(""))
        )));
    }
    out.file = Some(PathBuf::from(arg));
    Ok(())
}

/// Headless merge/split (merge.rs):
///   --merge <out.pdf> <in1.pdf> <in2.pdf> [...]
///   --split <in.pdf> <ranges like 1-3,5> <out-prefix>
///   --split-every <in.pdf> <out-prefix>
/// Outputs are new files; sources are never modified, and an
/// existing output is never overwritten.
fn merge_split_cli(args: &[String]) -> Option<i32> {
    let mode = args.first()?.as_str();
    if !matches!(mode, "--merge" | "--split" | "--split-every") {
        return None;
    }
    // Atomic no-clobber write (0600, hard-link into place):
    // a plain create+write leaves a truncated output behind
    // on error, which then blocks every retry.
    let write_new = |path: &std::path::Path, bytes: &[u8]| -> Result<(), String> {
        atomic_write_new(path, bytes).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("{}: already exists (refusing to overwrite)", path.display())
            } else {
                format!("{}: {e}", path.display())
            }
        })
    };
    // Bounded regular-file read: a FIFO/device input must
    // refuse, not block or stream forever, and an oversize
    // input must refuse before it is read whole.
    let read_input = |input: &str| -> Result<Vec<u8>, String> {
        read_file_capped(std::path::Path::new(input), MAX_PDF_BYTES)
            .map_err(|e| format!("reading {input}: {e}"))
    };
    let result: Result<String, String> = (|| match mode {
        "--merge" => {
            let out = args.get(1).ok_or("usage: --merge <out.pdf> <in.pdf>...")?;
            let inputs = &args[2..];
            if inputs.len() < 2 {
                return Err("--merge needs at least two input PDFs".into());
            }
            // Cap before reading: merge_pdfs enforces the same
            // limit, but only after every input was read whole.
            if inputs.len() > crabby_pdf::MAX_MERGE_DOCUMENTS {
                return Err(format!(
                    "--merge takes at most {} input PDFs",
                    crabby_pdf::MAX_MERGE_DOCUMENTS
                ));
            }
            let mut docs: Vec<Vec<u8>> = Vec::new();
            for input in inputs {
                docs.push(read_input(input)?);
            }
            let refs: Vec<&[u8]> = docs.iter().map(|d| d.as_slice()).collect();
            let outcome = crabby_pdf::merge_pdfs(&refs).map_err(|e| e.to_string())?;
            write_new(std::path::Path::new(out), &outcome.bytes)?;
            let mut msg = format!(
                "merged {} documents, {} pages -> {out}",
                outcome.documents, outcome.pages
            );
            for warning in &outcome.warnings {
                msg.push_str(&format!("\nnote: {warning}"));
            }
            Ok(msg)
        }
        _ => {
            let input = args
                .get(1)
                .ok_or("usage: --split <in.pdf> <ranges> <prefix>")?;
            let data = read_input(input)?;
            let (outcome, prefix) = if mode == "--split-every" {
                if args.len() != 3 {
                    return Err("usage: --split-every <in.pdf> <prefix>".into());
                }
                let prefix = args
                    .get(2)
                    .ok_or("usage: --split-every <in.pdf> <prefix>")?;
                (
                    crabby_pdf::split_every_page(&data).map_err(|e| e.to_string())?,
                    prefix,
                )
            } else {
                if args.len() != 4 {
                    return Err("usage: --split <in.pdf> <ranges> <prefix>".into());
                }
                let ranges = args
                    .get(2)
                    .ok_or("usage: --split <in.pdf> <ranges> <prefix>")?;
                let prefix = args
                    .get(3)
                    .ok_or("usage: --split <in.pdf> <ranges> <prefix>")?;
                (
                    crabby_pdf::split_pdf(&data, ranges).map_err(|e| e.to_string())?,
                    prefix,
                )
            };
            // Preflight every destination before writing any:
            // discovering an existing output halfway leaves a
            // partial split that looks like a complete one.
            // (atomic_write_new still guards the race.)
            for i in 0..outcome.outputs.len() {
                let path = format!("{prefix}-{}.pdf", i + 1);
                if std::fs::symlink_metadata(&path).is_ok() {
                    return Err(format!("{path}: already exists (refusing to overwrite)"));
                }
            }
            for (i, bytes) in outcome.outputs.iter().enumerate() {
                let path = format!("{prefix}-{}.pdf", i + 1);
                write_new(std::path::Path::new(&path), bytes)?;
                println!("wrote {path}");
            }
            Ok(format!("split into {} files", outcome.outputs.len()))
        }
    })();
    match result {
        Ok(msg) => {
            println!("{msg}");
            Some(0)
        }
        Err(e) => {
            eprintln!("crabby-pdf: {e}");
            Some(1)
        }
    }
}

fn main() {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = merge_split_cli(&cli_args) {
        std::process::exit(code);
    }
    let (file, theme) = parse_args();
    let text = Text::load();
    let mut app = App::new(theme, Document::sample());
    // Language /AS context defaults to the OS locale until
    // the reader enters one by hand. The QA override feeds a
    // POSIX value through the same conversion detection uses.
    let os_locale = match std::env::var("CRABBY_PDF_OS_LOCALE") {
        Ok(value) => crabby_pdf::parse_posix_locale(&value),
        Err(_) => crabby_pdf::detect_os_locale(),
    };
    app.apply_os_layer_language(os_locale);
    let mut sample_attempted = false;
    if file.is_none() {
        let sample = match std::env::var("CRABBY_PDF_SAMPLE").as_deref() {
            Ok("objstm") => Some(("sample.pdf", crabby_pdf::sample::compressed_sample_pdf())),
            Ok("hybrid") => Some(("sample.pdf", crabby_pdf::sample::hybrid_sample_pdf())),
            Ok("encrypted") => Some(("sample.pdf", crabby_pdf::sample::encrypted_sample_pdf())),
            Ok("locked") => Some((
                "locked-sample.pdf",
                crabby_pdf::sample::password_sample_pdf(),
            )),
            Ok("linearized") => Some(("sample.pdf", crabby_pdf::sample::linearized_sample_pdf())),
            Ok("layers") => Some((
                "layers-sample.pdf",
                crabby_pdf::sample::layered_sample_pdf(),
            )),
            Ok("attachments") => Some((
                "attachments-sample.pdf",
                crabby_pdf::sample::attachments_sample_pdf(),
            )),
            Ok("context") => Some((
                "context-sample.pdf",
                crabby_pdf::sample::context_sample_pdf(),
            )),
            Ok("outline") => Some((
                "outline-sample.pdf",
                crabby_pdf::sample::outline_sample_pdf(),
            )),
            Ok("links") => Some(("links-sample.pdf", crabby_pdf::sample::links_sample_pdf())),
            _ => None,
        };
        if let Some((name, bytes)) = sample {
            sample_attempted = true;
            // The locked sample raises the real password
            // prompt here; the others open directly. A failed
            // sample keeps its honest error status.
            if app.open_bytes_named(name.into(), bytes) {
                app.status = format!("{} - sample document", app.doc.summary());
            }
        }
    }
    match file {
        Some(path) => app.open_path(path),
        None => {
            if !sample_attempted {
                app.status = format!("{} - sample document", app.doc.summary());
            }
        }
    }
    if std::env::var_os("CRABBY_PDF_DEMO").is_some() {
        apply_render_state(&mut app, Some("demo"));
    }
    // Pre-existing dialog hook, same states as before; only
    // the five historical names are honoured here.
    if let Ok(dialog) = std::env::var("CRABBY_PDF_DIALOG") {
        if matches!(
            dialog.as_str(),
            "forms" | "print" | "open" | "password" | "password-error"
        ) {
            apply_render_state(&mut app, Some(&dialog));
        }
    }
    apply_render_state(
        &mut app,
        std::env::var("CRABBY_PDF_RENDER_STATE").ok().as_deref(),
    );
    match std::env::var("CRABBY_PDF_TAB").as_deref() {
        Ok("pages") => app.tab = SidebarTab::Pages,
        Ok("notes") => app.tab = SidebarTab::Notes,
        Ok("layers") => app.tab = SidebarTab::Layers,
        _ => {}
    }
    if let Ok(want) = std::env::var("CRABBY_PDF_TOOL") {
        // Screenshot QA: pick the annotation tool through the
        // real set_tool path, Notes tab up, search closed.
        let tool = match want.trim().to_ascii_lowercase().as_str() {
            "highlight" => Some(Tool::Highlight),
            "underline" => Some(Tool::Underline),
            "strikeout" | "strike" => Some(Tool::Strikeout),
            "freetext" | "free-text" | "text" => Some(Tool::FreeText),
            "note" => Some(Tool::Note),
            _ => None,
        };
        if let Some(tool) = tool {
            app.tab = SidebarTab::Notes;
            app.search_open = false;
            if app.tool != tool {
                set_tool(&mut app, tool);
            }
        }
    }
    if let Ok(want) = std::env::var("CRABBY_PDF_OUTLINE_COLLAPSE") {
        // Screenshot QA: nested-outline sample, collapse the
        // named parent through the real toggle path.
        app.open_bytes_named(
            "outline-sample.pdf".into(),
            crabby_pdf::sample::outline_sample_pdf(),
        );
        app.tab = SidebarTab::Outline;
        if let Some(row) = outline_visible_rows(&app)
            .into_iter()
            .find(|r| r.has_children && r.title.eq_ignore_ascii_case(want.trim()))
        {
            toggle_outline_row(&mut app, &row);
        }
    }
    if std::env::var_os("CRABBY_PDF_LAYERS_DEMO").is_some() {
        // Screenshot QA: layered sample, Layers tab up, draft
        // layer toggled on through the real toggle path.
        if app.doc.optional_content().groups().is_empty() {
            app.open_bytes_named(
                "layers-sample.pdf".into(),
                crabby_pdf::sample::layered_sample_pdf(),
            );
        }
        app.tab = SidebarTab::Layers;
        if let Some(index) = app
            .doc
            .optional_content()
            .groups()
            .iter()
            .position(|g| g.name == "Draft watermark")
        {
            app.toggle_layer(index);
        }
    }
    if let Ok(want) = std::env::var("CRABBY_PDF_LAYERS_CONFIG") {
        // Screenshot QA: select a layer configuration by
        // index or name through the real selector path.
        if app.doc.optional_content().groups().is_empty() {
            app.open_bytes_named(
                "layers-sample.pdf".into(),
                crabby_pdf::sample::layered_sample_pdf(),
            );
        }
        app.tab = SidebarTab::Layers;
        let configs = app.doc.optional_content().configurations();
        let index = want
            .parse::<usize>()
            .ok()
            .filter(|i| *i < configs.len())
            .or_else(|| {
                configs.iter().position(|c| {
                    c.display_name.eq_ignore_ascii_case(want.trim())
                        || c.name.eq_ignore_ascii_case(want.trim())
                })
            });
        if let Some(index) = index {
            app.select_layer_configuration(index);
        }
    }
    if let Ok(want) = std::env::var("CRABBY_PDF_LAYERS_COLLAPSE") {
        // Screenshot QA: collapse an /Order heading by label
        // through the real toggle path.
        if app.doc.optional_content().groups().is_empty() {
            app.open_bytes_named(
                "layers-sample.pdf".into(),
                crabby_pdf::sample::layered_sample_pdf(),
            );
        }
        app.tab = SidebarTab::Layers;
        if let Some(row) = layer_rows(&app)
            .into_iter()
            .find(|r| r.heading_key.is_some() && r.name.eq_ignore_ascii_case(want.trim()))
        {
            if let Some(key) = row.heading_key.clone() {
                let label = row.name.clone();
                app.toggle_layer_heading(&key, &label);
            }
        }
    }
    if let Ok(zoom) = std::env::var("CRABBY_PDF_LAYER_ZOOM") {
        // Screenshot QA: set the Zoom /AS context through
        // the real panel preset path.
        if app.doc.optional_content().groups().is_empty() {
            app.open_bytes_named(
                "context-sample.pdf".into(),
                crabby_pdf::sample::context_sample_pdf(),
            );
        }
        app.tab = SidebarTab::Layers;
        if let Ok(zoom) = zoom.parse::<f64>() {
            app.set_layer_zoom_preset(zoom);
        }
    }
    if let Ok(lang) = std::env::var("CRABBY_PDF_LAYER_LANG") {
        if app.doc.optional_content().groups().is_empty() {
            app.open_bytes_named(
                "context-sample.pdf".into(),
                crabby_pdf::sample::context_sample_pdf(),
            );
        }
        app.tab = SidebarTab::Layers;
        app.set_layer_language(Some(lang.trim()));
    }
    if let Ok(want) = std::env::var("CRABBY_PDF_LAYER_USER") {
        if app.doc.optional_content().groups().is_empty() {
            app.open_bytes_named(
                "context-sample.pdf".into(),
                crabby_pdf::sample::context_sample_pdf(),
            );
        }
        app.tab = SidebarTab::Layers;
        let (user_type, name) = match want.split_once(':') {
            Some((kind, name)) => (
                match kind.trim() {
                    "Title" => crabby_pdf::LayerUserType::Title,
                    "Org" => crabby_pdf::LayerUserType::Organization,
                    _ => crabby_pdf::LayerUserType::Individual,
                },
                name.trim().to_string(),
            ),
            None => (
                crabby_pdf::LayerUserType::Individual,
                want.trim().to_string(),
            ),
        };
        app.set_layer_user(Some(crabby_pdf::LayerUser { user_type, name }));
    }
    if let Ok(want) = std::env::var("CRABBY_PDF_LAYER_EDIT") {
        // Screenshot QA: open the free-text locale/identity
        // editor through the real begin-edit path, optionally
        // with a draft (`language:fr-CA`, `user:Title:Manager`).
        if app.doc.optional_content().groups().is_empty() {
            app.open_bytes_named(
                "context-sample.pdf".into(),
                crabby_pdf::sample::context_sample_pdf(),
            );
        }
        app.tab = SidebarTab::Layers;
        let (kind, draft) = match want.split_once(':') {
            Some((kind, draft)) => (kind.trim().to_ascii_lowercase(), Some(draft.to_string())),
            None => (want.trim().to_ascii_lowercase(), None),
        };
        let kind = match kind.as_str() {
            "language" | "lang" => Some(LayerContextKind::Language),
            "user" | "identity" => Some(LayerContextKind::User),
            _ => None,
        };
        if let Some(kind) = kind {
            match draft {
                Some(draft) => app.begin_layer_context_edit_with(kind, draft),
                None => app.begin_layer_context_edit(kind),
            }
        }
    }
    if let Ok(page) = std::env::var("CRABBY_PDF_PAGE") {
        if let Ok(n) = page.parse::<usize>() {
            app.goto_page(n.saturating_sub(1));
        }
    }

    if let Ok(path) = std::env::var("CRABBY_PDF_RENDER") {
        let (w, h) = (1280u32, 800u32);
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_PDF_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            app.dialog = Dialog::None;
            app.status = "Keyboard focus on Search. Tab moves, Enter or Space activates.".into();
            // Warm draw registers the controls; Tab to Search so
            // the focus ring is visible in the shot.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            for _ in 0..24 {
                if app.a11y.focused_id() == Some("action:search") {
                    break;
                }
                // Toolbar is one roving Tab stop: Tab into it,
                // then arrow across to Search.
                let in_toolbar = app
                    .a11y
                    .focused_id()
                    .map(|id| id.starts_with("action:"))
                    .unwrap_or(false);
                let key = if in_toolbar { Key::Right } else { Key::Tab };
                handle_key(&mut app, key, false, false, false, w as f32, h as f32);
            }
        }
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
        for px in fb.pixels() {
            ppm.extend_from_slice(&[
                ((px >> 16) & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                (px & 0xff) as u8,
            ]);
        }
        std::fs::write(&path, ppm).expect("write render");
        println!("rendered {path}");
        return;
    }

    let config = WindowConfig {
        title: "Crabby PDF".into(),
        width: 1280,
        height: 800,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-pdf: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge (issue #9): serves the published tree and
    // queues Action/EditableText/Selection commands back to
    // the app. Graceful when no a11y bus is present;
    // CRABBY_A11Y_DISABLE=1 opts out, as in Archive.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby PDF"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    // Register controls before the first event so an early
    // click/keyboard/AT command already has a registry.
    build_hits(&mut app, w as f32, h as f32);
    app.a11y.sync_hits(&app.hits);
    let mut dirty = true;
    loop {
        match window.next_event(Duration::from_millis(50)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                if app.drag_start.is_some() {
                    app.drag_now = Some(app.hover);
                }
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                click(&mut app, x as f32, y as f32, w as f32, h as f32);
                dirty = true;
            }
            Some(Event::MouseUp {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                mouse_up(&mut app, x as f32, y as f32, w as f32, h as f32);
                dirty = true;
            }
            Some(Event::Wheel {
                x,
                delta_y,
                modifiers,
                ..
            }) => {
                if app.prompt.is_some() {
                    // Modal prompt: page does not scroll/zoom behind it.
                } else if (x as f32) < SIDEBAR_W {
                    app.sidebar_scroll = (app.sidebar_scroll + delta_y * 36.0).max(0.0);
                } else if modifiers.ctrl {
                    let canvas = canvas_rect(w as f32, h as f32);
                    let (pw, ph) = app.doc.page_size(app.view.page).unwrap_or((612.0, 792.0));
                    let eff =
                        app.view
                            .effective_scale(canvas.width(), canvas.height(), pw, ph, 56.0);
                    if delta_y > 0.0 {
                        app.view.zoom_out(eff);
                    } else if delta_y < 0.0 {
                        app.view.zoom_in(eff);
                    }
                } else {
                    let (disp, _, _) = page_display(&app, w as f32, h as f32);
                    let canvas = canvas_rect(w as f32, h as f32);
                    app.view.scroll_y += delta_y * 48.0;
                    app.view.clamp_scroll(
                        canvas.width(),
                        canvas.height(),
                        disp.width() + 28.0,
                        disp.height() + 28.0,
                    );
                }
                dirty = true;
            }
            Some(Event::DropFiles { paths, .. }) => {
                if app.prompt.is_some() {
                    app.status =
                        "Finish or cancel the password prompt before dropping files.".into();
                } else if let Some(path) = paths
                    .iter()
                    .find(|p| {
                        p.extension()
                            .map(|e| e.eq_ignore_ascii_case("pdf"))
                            .unwrap_or(false)
                    })
                    .or_else(|| paths.first())
                {
                    app.open_path(path.clone());
                }
                dirty = true;
            }
            Some(Event::Text(s)) => {
                // Text goes to the focused field (or the modal's
                // field when nothing is focused yet), never to a
                // field behind a focused button.
                let focus = app.a11y.focused_id().map(str::to_string);
                let field_focused = |id: &str| focus.is_none() || focus.as_deref() == Some(id);
                if app.prompt.is_some() {
                    if field_focused("password-field") {
                        if let Some(prompt) = &mut app.prompt {
                            prompt.push_str(&s);
                        }
                    }
                } else if app.layer_context_edit.is_some() {
                    app.push_layer_context_text(&s);
                } else {
                    match &app.dialog {
                        Dialog::Note(_) if field_focused("note-field") => {
                            app.note_draft.push_str(&s)
                        }
                        Dialog::MergeSplit if field_focused("merge:ranges") => {
                            for ch in s.chars() {
                                if ch.is_ascii_digit() || matches!(ch, '-' | ',' | ' ') {
                                    app.merge_ranges.push(ch);
                                }
                            }
                        }
                        Dialog::MergeSplit if field_focused("merge:other") => {
                            app.merge_other_path.push_str(&s)
                        }
                        Dialog::Print if field_focused("print:pages") => {
                            if matches!(app.print.range, PageRange::Custom(_)) {
                                for ch in s.chars() {
                                    if ch.is_ascii_digit() || ch == '-' || ch == ',' || ch == ' ' {
                                        app.print_range_text.push(ch);
                                    }
                                }
                                app.print.range = PageRange::Custom(app.print_range_text.clone());
                            }
                        }
                        Dialog::Forms
                            if focus.is_none()
                                || focus.as_deref()
                                    == Some(format!("form:{}", app.form_selected).as_str()) =>
                        {
                            if let Some(field) = app.doc.form.fields.get(app.form_selected).cloned()
                            {
                                if field.kind == FieldKind::Text {
                                    let next = format!("{}{}", field.value.as_text(), s);
                                    if let Err(e) = app.doc.form.set_value(&field.name, &next) {
                                        app.status = e.to_string();
                                    }
                                }
                            }
                        }
                        Dialog::None if app.search_open && field_focused("search-field") => {
                            app.search_query.push_str(&s);
                            app.run_search();
                        }
                        _ => {}
                    }
                }
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                handle_key(
                    &mut app,
                    key,
                    modifiers.ctrl,
                    modifiers.shift,
                    modifiers.alt,
                    w as f32,
                    h as f32,
                );
                dirty = true;
            }
            _ => {}
        }
        if poll_a11y_commands(&mut app, w as f32, h as f32) {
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
}

/// Route a navigation key through the shared focus model.
/// Returns true when the key was consumed (focus moved,
/// activation fired, or traversal trapped in a modal).
fn a11y_nav(app: &mut App, key: Key, shift: bool, w: f32, h: f32) -> bool {
    let akey = match key {
        Key::Tab if shift => A11yKey::ShiftTab,
        Key::Tab => A11yKey::Tab,
        Key::Left => A11yKey::Left,
        Key::Right => A11yKey::Right,
        Key::Up => A11yKey::Up,
        Key::Down => A11yKey::Down,
        Key::Home => A11yKey::Home,
        Key::End => A11yKey::End,
        Key::PageUp => A11yKey::PageUp,
        Key::PageDown => A11yKey::PageDown,
        _ => return false,
    };
    match app.a11y.handle_key(akey) {
        A11yKeyOutcome::Focused(id) => {
            after_focus_move(app, &A11yKeyOutcome::Focused(id));
            true
        }
        A11yKeyOutcome::Activate(id) => {
            activate_id(app, &id, w, h);
            true
        }
        A11yKeyOutcome::Trapped => true,
        A11yKeyOutcome::Unhandled => false,
    }
}

/// Enter/Space on the focused control, if it is an activatable
/// (non-text-field, non-page) control.
fn activate_focused(app: &mut App, w: f32, h: f32) -> bool {
    let Some(id) = app.a11y.focused_id().map(str::to_string) else {
        return false;
    };
    if matches!(
        id.as_str(),
        "page" | "search-field" | "note-field" | "password-field"
    ) {
        return false;
    }
    activate_id(app, &id, w, h);
    true
}

fn focused_is(app: &App, id: &str) -> bool {
    app.a11y.focused_id() == Some(id)
}

fn handle_key(app: &mut App, key: Key, ctrl: bool, shift: bool, alt: bool, w: f32, h: f32) {
    // Modal password prompt owns the keyboard: Tab traverses
    // field/Cancel/Unlock, Enter unlocks (or cancels when
    // Cancel is focused), Esc cancels, Backspace edits the
    // field; every other key (Ctrl shortcuts included) is
    // swallowed so nothing acts on the document behind it.
    if app.prompt.is_some() {
        match key {
            Key::Escape => app.cancel_prompt(),
            Key::Tab => {
                a11y_nav(app, key, shift, w, h);
            }
            Key::Enter | Key::Space => {
                if focused_is(app, "password-cancel") {
                    app.cancel_prompt();
                } else if key == Key::Enter || focused_is(app, "password-unlock") {
                    app.submit_prompt();
                }
                // Space in the field is password text (Text event).
            }
            Key::Backspace => {
                if app.a11y.focused_id().is_none() || focused_is(app, "password-field") {
                    if let Some(prompt) = &mut app.prompt {
                        prompt.backspace();
                    }
                }
            }
            Key::Left | Key::Right | Key::Up | Key::Down | Key::Home | Key::End => {
                a11y_nav(app, key, shift, w, h);
            }
            Key::Char(c) if alt => {
                if let A11yKeyOutcome::Activate(id) = app.a11y.handle_key(A11yKey::AccessKey(c)) {
                    activate_id(app, &id, w, h);
                }
            }
            _ => {}
        }
        return;
    }
    // Free-text layer-context editor owns the keyboard:
    // Enter applies (invalid drafts stay open with the
    // reason in the status line), Esc cancels, Tab cycles
    // the document's own choices into the draft.
    if app.layer_context_edit.is_some() {
        match key {
            Key::Escape => app.cancel_layer_context_edit(),
            Key::Enter => {
                app.commit_layer_context_edit();
            }
            Key::Backspace => {
                if let Some(edit) = &mut app.layer_context_edit {
                    edit.draft.pop();
                }
            }
            Key::Tab => app.cycle_layer_context_suggestion(shift),
            _ => {}
        }
        return;
    }
    // Dialog text editing first.
    // Dialogs are modal in the registry: Tab/arrows traverse
    // only dialog controls, Enter/Space activates the focused
    // one, Esc closes, text editing stays focus-aware.
    match &app.dialog {
        Dialog::Note(_) => {
            match key {
                Key::Escape => app.dialog = Dialog::None,
                Key::Tab => {
                    a11y_nav(app, key, shift, w, h);
                }
                Key::Enter => {
                    if !activate_focused(app, w, h) {
                        activate_id(app, "note:save", w, h);
                    }
                }
                Key::Space => {
                    activate_focused(app, w, h);
                }
                Key::Backspace => {
                    if app.a11y.focused_id().is_none() || focused_is(app, "note-field") {
                        app.note_draft.pop();
                    }
                }
                _ => {}
            }
            return;
        }
        Dialog::MergeSplit => {
            match key {
                Key::Escape => app.dialog = Dialog::None,
                Key::Tab => {
                    a11y_nav(app, key, shift, w, h);
                }
                Key::Enter | Key::Space => {
                    activate_focused(app, w, h);
                }
                Key::Backspace => {
                    if focused_is(app, "merge:other") {
                        app.merge_other_path.pop();
                    } else if app.a11y.focused_id().is_none() || focused_is(app, "merge:ranges") {
                        app.merge_ranges.pop();
                    }
                }
                _ => {}
            }
            return;
        }
        Dialog::Print => {
            match key {
                Key::Escape => app.dialog = Dialog::None,
                Key::Tab
                | Key::Left
                | Key::Right
                | Key::Up
                | Key::Down
                | Key::Home
                | Key::End
                | Key::PageUp
                | Key::PageDown => {
                    a11y_nav(app, key, shift, w, h);
                }
                Key::Enter | Key::Space => {
                    activate_focused(app, w, h);
                }
                Key::Backspace => {
                    if app.a11y.focused_id().is_none() || focused_is(app, "print:pages") {
                        app.print_range_text.pop();
                        if matches!(app.print.range, PageRange::Custom(_)) {
                            app.print.range = PageRange::Custom(app.print_range_text.clone());
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        Dialog::OpenRecent => {
            match key {
                Key::Escape => app.dialog = Dialog::None,
                Key::Tab
                | Key::Left
                | Key::Right
                | Key::Up
                | Key::Down
                | Key::Home
                | Key::End
                | Key::PageUp
                | Key::PageDown => {
                    a11y_nav(app, key, shift, w, h);
                }
                Key::Enter | Key::Space => {
                    activate_focused(app, w, h);
                }
                _ => {}
            }
            return;
        }
        Dialog::Forms => {
            let count = app.doc.form.fields.len();
            match key {
                Key::Escape => app.dialog = Dialog::None,
                Key::Tab => {
                    // Registry traversal (fields, then buttons);
                    // fall back to field cycling with no registry.
                    if !a11y_nav(app, key, shift, w, h) && count > 0 {
                        app.form_selected = if shift {
                            (app.form_selected + count - 1) % count
                        } else {
                            (app.form_selected + 1) % count
                        };
                    }
                }
                Key::Down | Key::Up | Key::Home | Key::End | Key::PageUp | Key::PageDown => {
                    if !a11y_nav(app, key, shift, w, h) && count > 0 {
                        app.form_selected = match key {
                            Key::Up => (app.form_selected + count - 1) % count,
                            Key::Home => 0,
                            Key::End => count - 1,
                            _ => (app.form_selected + 1) % count,
                        };
                    }
                }
                Key::Enter | Key::Space => {
                    activate_focused(app, w, h);
                }
                Key::Backspace => {
                    let editing = app.a11y.focused_id().is_none()
                        || app
                            .a11y
                            .focused_id()
                            .map(|id| id == format!("form:{}", app.form_selected))
                            .unwrap_or(false);
                    if editing {
                        if let Some(field) = app.doc.form.fields.get(app.form_selected).cloned() {
                            if field.kind == FieldKind::Text {
                                let mut value = field.value.as_text();
                                value.pop();
                                if let Err(e) = app.doc.form.set_value(&field.name, &value) {
                                    app.status = e.to_string();
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        Dialog::Attachments | Dialog::Properties | Dialog::Organize => {
            match key {
                Key::Escape => app.dialog = Dialog::None,
                Key::Tab
                | Key::Left
                | Key::Right
                | Key::Up
                | Key::Down
                | Key::Home
                | Key::End
                | Key::PageUp
                | Key::PageDown => {
                    a11y_nav(app, key, shift, w, h);
                }
                Key::Enter | Key::Space => {
                    activate_focused(app, w, h);
                }
                _ => {}
            }
            return;
        }
        Dialog::None => {}
    }

    if ctrl {
        match key {
            Key::Char(c) if c.eq_ignore_ascii_case(&'f') => {
                app.search_open = true;
                app.run_search();
                app.pending_focus = Some("search-field".into());
            }
            Key::Char(c) if c.eq_ignore_ascii_case(&'p') => app.dialog = Dialog::Print,
            Key::Char(c) if c.eq_ignore_ascii_case(&'i') => app.dialog = Dialog::Properties,
            Key::Char(c) if c.eq_ignore_ascii_case(&'e') => app.open_organize(),
            Key::Char(c) if c.eq_ignore_ascii_case(&'l') => {
                app.tab = SidebarTab::Layers;
                app.sidebar_scroll = 0.0;
            }
            Key::Char(c) if c.eq_ignore_ascii_case(&'s') => app.save_annotations(),
            Key::Char(c) if c.eq_ignore_ascii_case(&'b') => app.bake_annotations(),
            Key::Char(c) if c.eq_ignore_ascii_case(&'h') => set_tool(app, Tool::Highlight),
            Key::Char(c) if c.eq_ignore_ascii_case(&'u') => set_tool(app, Tool::Underline),
            Key::Char(c) if c.eq_ignore_ascii_case(&'k') => set_tool(app, Tool::Strikeout),
            Key::Char(c) if c.eq_ignore_ascii_case(&'t') => set_tool(app, Tool::FreeText),
            Key::Char(c) if c.eq_ignore_ascii_case(&'z') && shift => app.redo_annotations(),
            Key::Char(c) if c.eq_ignore_ascii_case(&'z') => app.undo_annotations(),
            Key::Char(c) if c.eq_ignore_ascii_case(&'y') => app.redo_annotations(),
            Key::Char('+') | Key::Char('=') => handle_action(app, Action::ZoomIn, w, h),
            Key::Char('-') => handle_action(app, Action::ZoomOut, w, h),
            Key::Char('0') => {
                app.view.zoom = ZoomMode::ActualSize;
                app.sync_layer_zoom(w, h);
            }
            _ => {}
        }
        return;
    }

    // Alt+letter mnemonics jump to / activate toolbar controls.
    if alt {
        if let Key::Char(c) = key {
            match app.a11y.handle_key(A11yKey::AccessKey(c)) {
                A11yKeyOutcome::Activate(id) => activate_id(app, &id, w, h),
                outcome => after_focus_move(app, &outcome),
            }
        }
        return;
    }

    // Tab traversal over the whole window.
    if key == Key::Tab {
        a11y_nav(app, key, shift, w, h);
        return;
    }

    if app.search_open && (app.a11y.focused_id().is_none() || focused_is(app, "search-field")) {
        match key {
            Key::Escape => {
                app.search_open = false;
                app.pending_focus = Some("action:search".into());
                return;
            }
            Key::Enter => {
                app.search_step(!shift);
                return;
            }
            Key::Backspace => {
                app.search_query.pop();
                app.run_search();
                return;
            }
            // Typing (including Space and 'r') belongs to the
            // query via Text events, never to page shortcuts.
            Key::Char(_) | Key::Space => return,
            _ => {}
        }
    }

    // Arrows/Home/End/PageUp/PageDown move within a focused
    // roving group; on the page view (or with no focus) they
    // keep their legacy page-navigation meaning.
    let in_group = app
        .a11y
        .focused_id()
        .and_then(|id| {
            app.hits
                .entries()
                .find(|(_, hid, _)| *hid == id)
                .map(|(_, _, meta)| meta.group.is_some())
        })
        .unwrap_or(false);
    if in_group
        && matches!(
            key,
            Key::Left
                | Key::Right
                | Key::Up
                | Key::Down
                | Key::Home
                | Key::End
                | Key::PageUp
                | Key::PageDown
        )
        && a11y_nav(app, key, shift, w, h)
    {
        return;
    }

    // Outline keyboard nav only when focus is not on a
    // toolbar/tab control (Enter there must activate it).
    let outline_keys = app
        .a11y
        .focused_id()
        .is_none_or(|id| id.starts_with("outline:"));
    if app.tab == SidebarTab::Outline && !app.search_open && outline_keys {
        let rows = outline_visible_rows(app);
        if !rows.is_empty() {
            app.outline_focus = app.outline_focus.min(rows.len() - 1);
            match key {
                Key::Down => {
                    app.outline_focus = (app.outline_focus + 1).min(rows.len() - 1);
                    return;
                }
                Key::Up => {
                    app.outline_focus = app.outline_focus.saturating_sub(1);
                    return;
                }
                Key::Enter | Key::Space => {
                    let row = rows[app.outline_focus].clone();
                    if let Some(page) = row.page {
                        app.goto_page(page);
                    } else {
                        toggle_outline_row(app, &row);
                    }
                    return;
                }
                Key::Left | Key::Right => {
                    let row = rows[app.outline_focus].clone();
                    if row.has_children {
                        let collapsed = app.collapsed_outline.contains(&collapse_key(&row));
                        if (key == Key::Left && !collapsed) || (key == Key::Right && collapsed) {
                            toggle_outline_row(app, &row);
                        }
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    // Layers row keys only when focus is in the Layers panel
    // (or nowhere, the legacy path): with a toolbar/page
    // control focused, arrows/Space/Enter keep their normal
    // page-navigation / activation meaning.
    let layers_focused = match app.a11y.focused_id() {
        None => true,
        Some(id) => id == "tab:layers" || id.starts_with("layer-"),
    };
    if app.tab == SidebarTab::Layers && !app.search_open && layers_focused {
        // Traversal follows the visible /Order rows
        // (headings included, collapsed descendants hidden).
        let rows = layer_rows(app);
        if !rows.is_empty() {
            let position = rows.iter().position(|row| match &row.heading_key {
                Some(key) => app.layer_heading_focus.as_deref() == Some(key.as_str()),
                None => app.layer_heading_focus.is_none() && row.index == Some(app.layer_focus),
            });
            let focus_row = |app: &mut App, row: &LayerRow| match (&row.heading_key, row.index) {
                (Some(key), _) => app.layer_heading_focus = Some(key.clone()),
                (None, Some(index)) => {
                    app.layer_heading_focus = None;
                    app.layer_focus = index;
                }
                _ => {}
            };
            match key {
                Key::Down => {
                    let next = position.map_or(0, |pos| (pos + 1).min(rows.len() - 1));
                    focus_row(app, &rows[next]);
                    return;
                }
                Key::Up => {
                    let prev = position.map_or(0, |pos| pos.saturating_sub(1));
                    focus_row(app, &rows[prev]);
                    return;
                }
                Key::Space | Key::Enter => {
                    if let Some(row) = position.map(|pos| &rows[pos]) {
                        match (&row.heading_key, row.index) {
                            (Some(key), _) => {
                                let (key, label) = (key.clone(), row.name.clone());
                                app.toggle_layer_heading(&key, &label);
                            }
                            (None, Some(index)) => app.toggle_layer(index),
                            _ => {}
                        }
                    }
                    return;
                }
                Key::Left | Key::Right => {
                    // On a heading: Left collapses, Right
                    // expands. On a layer: cycle
                    // configurations (wrapping); without
                    // alternates Left/Right keep paging.
                    if let Some(row) = position.map(|pos| &rows[pos]) {
                        if let Some(hkey) = &row.heading_key {
                            let collapsed = app.collapsed_layer_headings.contains(hkey);
                            if (key == Key::Left && !collapsed) || (key == Key::Right && collapsed)
                            {
                                let (hkey, label) = (hkey.clone(), row.name.clone());
                                app.toggle_layer_heading(&hkey, &label);
                            }
                            return;
                        }
                    }
                    if app.doc.optional_content().configurations().len() > 1 {
                        let count = app.doc.optional_content().configurations().len();
                        let selected = app.doc.optional_content().selected_configuration();
                        let next = if key == Key::Right {
                            (selected + 1) % count
                        } else {
                            (selected + count - 1) % count
                        };
                        app.select_layer_configuration(next);
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    match key {
        Key::Enter => {
            activate_focused(app, w, h);
        }
        Key::Space => {
            if !activate_focused(app, w, h) {
                let page = app.view.page + 1;
                app.goto_page(page);
            }
        }
        Key::PageDown | Key::Down | Key::Right => {
            let page = app.view.page + 1;
            app.goto_page(page);
        }
        Key::PageUp | Key::Up | Key::Left => {
            let page = app.view.page.saturating_sub(1);
            app.goto_page(page);
        }
        Key::Home => app.goto_page(0),
        Key::End => {
            let last = app.doc.page_count().saturating_sub(1);
            app.goto_page(last);
        }
        Key::Char(c) if c.eq_ignore_ascii_case(&'r') => {
            app.view.rotate_clockwise();
            app.page_cache = None;
        }
        Key::Escape => {
            app.tool = Tool::Select;
            app.search_open = false;
        }
        _ => {}
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    fn app() -> App {
        App::new(suite::theme_for(ThemeKind::Light), Document::sample())
    }

    #[test]
    fn document_tools_cover_forms_exports_rotate_undo() {
        let mut app = app();
        let labels: Vec<String> = sidebar_tools(800.0, &app)
            .iter()
            .map(|(_, _, label, _, _)| label.clone())
            .collect();
        assert!(
            labels.iter().any(|l| l.starts_with("Forms (3)")),
            "{labels:?}"
        );
        assert!(labels.iter().any(|l| l == "Export text"));
        assert!(labels.iter().any(|l| l == "Undo"));
        // Undo/redo round-trip through the GUI model.
        app.checkpoint();
        app.annotations.add_note(0, (10.0, 10.0), "hi".into(), 0);
        assert_eq!(app.annotations.items.len(), 1);
        app.undo_annotations();
        assert!(app.annotations.items.is_empty());
        app.redo_annotations();
        assert_eq!(app.annotations.items.len(), 1);
    }

    #[test]
    fn notes_tab_markup_tools_create_underline_strikeout_freetext() {
        let mut app = app();
        // Tool row semantics: six toggle buttons, none checked.
        let sem = note_tool_semantics(&app);
        assert_eq!(sem.len(), 6);
        assert!(sem.iter().all(|(_, id, _)| id.starts_with("note-tool-")));
        // Click Underline in the Notes tab, drag on the page.
        app.tab = SidebarTab::Notes;
        let (rect, tool, _) = note_tool_buttons()
            .into_iter()
            .find(|(_, t, _)| *t == Tool::Underline)
            .unwrap();
        sidebar_click(
            &mut app,
            Point::new(rect.center().x, rect.center().y),
            800.0,
        );
        assert_eq!(app.tool, Tool::Underline);
        let _ = tool;
        let (disp, scale, _) = page_display(&app, 1280.0, 800.0);
        let start = Point::new(disp.x() + 60.0 * scale, disp.y() + 100.0 * scale);
        let end = Point::new(disp.x() + 220.0 * scale, disp.y() + 116.0 * scale);
        app.drag_start = Some(start);
        mouse_up(&mut app, end.x, end.y, 1280.0, 800.0);
        assert_eq!(app.annotations.items.len(), 1);
        assert!(matches!(
            app.annotations.items[0].kind,
            AnnotationKind::Underline { .. }
        ));
        // Free text: drag opens the editor; Enter saves text.
        set_tool(&mut app, Tool::FreeText);
        app.drag_start = Some(start);
        mouse_up(&mut app, end.x, end.y + 30.0, 1280.0, 800.0);
        assert_eq!(app.annotations.items.len(), 2);
        let id = app.annotations.items[1].id;
        assert_eq!(app.dialog, Dialog::Note(id));
        app.note_draft = "Margin thought".into();
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(matches!(
            &app.annotations.items[1].kind,
            AnnotationKind::FreeText { text, .. } if text == "Margin thought"
        ));
        // Strikeout via Ctrl+K.
        handle_key(&mut app, Key::Char('k'), true, false, false, 1280.0, 800.0);
        assert_eq!(app.tool, Tool::Strikeout);
        app.drag_start = Some(start);
        mouse_up(&mut app, end.x, end.y, 1280.0, 800.0);
        assert!(matches!(
            app.annotations.items[2].kind,
            AnnotationKind::Strikeout { .. }
        ));
        // Undo covers the new kinds too.
        app.undo_annotations();
        assert_eq!(app.annotations.items.len(), 2);
    }

    #[test]
    fn outline_tree_collapse_keyboard_and_semantics() {
        let mut app = app();
        assert!(app.open_bytes_named(
            "outline-sample.pdf".into(),
            crabby_pdf::sample::outline_sample_pdf(),
        ));
        app.tab = SidebarTab::Outline;
        let rows = outline_visible_rows(&app);
        assert_eq!(rows.len(), 5, "{rows:?}");
        assert_eq!(rows[0].title, "Welcome");
        assert!(rows[0].has_children);
        assert_eq!(rows[1].depth, 1);
        // Semantics name level + expanded state.
        let sem = outline_semantics(&app);
        assert_eq!(sem.len(), 5);
        assert_eq!(sem[0].1, "outline-0");
        // Keyboard: Down to child, Up back, Left collapses.
        handle_key(&mut app, Key::Down, false, false, false, 1280.0, 800.0);
        assert_eq!(app.outline_focus, 1);
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert_eq!(app.view.page, 0);
        handle_key(&mut app, Key::Up, false, false, false, 1280.0, 800.0);
        handle_key(&mut app, Key::Left, false, false, false, 1280.0, 800.0);
        assert_eq!(outline_visible_rows(&app).len(), 3);
        // Right re-expands; chevron click collapses again.
        handle_key(&mut app, Key::Right, false, false, false, 1280.0, 800.0);
        assert_eq!(outline_visible_rows(&app).len(), 5);
        let rect = outline_row_rect(0, app.sidebar_scroll);
        sidebar_click(
            &mut app,
            Point::new(rect.x() + 14.0, rect.center().y),
            800.0,
        );
        assert_eq!(outline_visible_rows(&app).len(), 3);
        // Row-body click jumps to the destination page.
        let rect = outline_row_rect(1, app.sidebar_scroll);
        sidebar_click(
            &mut app,
            Point::new(rect.center().x, rect.center().y),
            800.0,
        );
        assert_eq!(app.view.page, 1);
    }

    #[test]
    fn forms_dialog_rows_and_fill() {
        let mut app = app();
        assert_eq!(app.doc.form.fields.len(), 3);
        assert_eq!(form_rows(&app, 1280.0, 800.0).len(), 3);
        // Clicking the checkbox row toggles it via the model.
        let rows = form_rows(&app, 1280.0, 800.0);
        let agree = rows
            .iter()
            .find(|(idx, _)| app.doc.form.fields[*idx].name == "agree")
            .map(|(_, r)| *r)
            .unwrap();
        forms_dialog_click(
            &mut app,
            Point::new(agree.center().x, agree.center().y),
            1280.0,
            800.0,
        );
        assert_eq!(app.doc.form.field("agree").unwrap().value.as_text(), "Yes");
        // Choice cycles green -> blue.
        let rows = form_rows(&app, 1280.0, 800.0);
        let color = rows
            .iter()
            .find(|(idx, _)| app.doc.form.fields[*idx].name == "color")
            .map(|(_, r)| *r)
            .unwrap();
        forms_dialog_click(
            &mut app,
            Point::new(color.center().x, color.center().y),
            1280.0,
            800.0,
        );
        assert_eq!(app.doc.form.field("color").unwrap().value.as_text(), "blue");
    }

    #[test]
    fn password_prompt_wrong_retry_then_unlock() {
        let mut app = app();
        let before = app.doc.title.clone();
        app.open_bytes_named(
            "locked-sample.pdf".into(),
            crabby_pdf::sample::password_sample_pdf(),
        );
        assert!(app.prompt.is_some(), "locked PDF must prompt");
        assert_eq!(app.doc.title, before, "current document untouched");
        // Empty submission is a rejected attempt, not a cancel.
        app.submit_prompt();
        let prompt = app.prompt.as_ref().expect("retry prompt kept open");
        assert_eq!(prompt.attempts(), 1);
        assert!(prompt.error().unwrap().contains("attempt 1"));
        assert!(app.status.contains("attempt 1"), "{}", app.status);
        // Wrong password: prompt stays, masked, empty field,
        // password nowhere in status.
        app.prompt.as_mut().unwrap().push_str("wrong-password");
        assert_eq!(app.prompt.as_ref().unwrap().masked(), "\u{2022}".repeat(14));
        app.submit_prompt();
        let prompt = app.prompt.as_ref().expect("retry prompt kept open");
        assert_eq!(prompt.attempts(), 2);
        assert!(prompt.is_empty(), "retry starts empty");
        assert_eq!(app.doc.title, before);
        assert!(!app.status.contains("wrong-password"), "{}", app.status);
        // Correct password on retry opens the decrypted doc.
        app.prompt.as_mut().unwrap().push_str("crabby-user");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        assert_eq!(app.doc.title, "Password-protected Crabby PDF");
        assert!(
            app.status.contains("decrypted (RC4-128, R3)"),
            "{}",
            app.status
        );
        assert!(!app.status.contains("crabby-user"));
        // No retention: opening the same locked bytes again
        // prompts again instead of reusing the password.
        app.open_bytes_named(
            "locked-sample.pdf".into(),
            crabby_pdf::sample::password_sample_pdf(),
        );
        assert!(app.prompt.is_some(), "password must not be retained");
        app.cancel_prompt();
        assert!(app.prompt.is_none());
    }

    #[test]
    fn password_prompt_cancel_and_path_open() {
        let mut app = app();
        let before = app.doc.title.clone();
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-gui-locked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("locked.pdf");
        std::fs::write(&path, crabby_pdf::sample::password_sample_pdf()).unwrap();
        app.open_path(path.clone());
        assert!(app.prompt.is_some(), "locked file must prompt");
        assert!(
            app.prompt.as_ref().unwrap().detail.contains("locked.pdf"),
            "{}",
            app.prompt.as_ref().unwrap().detail
        );
        app.prompt.as_mut().unwrap().push_str("never-used");
        app.cancel_prompt();
        assert!(app.prompt.is_none());
        assert_eq!(app.doc.title, before, "cancel keeps current document");
        assert!(app.status.contains("Open cancelled"), "{}", app.status);
        assert!(app.status.contains("was not opened"), "{}", app.status);
        assert!(!app.status.contains("never-used"));
        // A file removed while the prompt is open fails
        // honestly on submit (not as a wrong password) and
        // closes the prompt, document unchanged.
        app.open_path(path.clone());
        assert!(app.prompt.is_some());
        std::fs::remove_file(&path).unwrap();
        app.prompt.as_mut().unwrap().push_str("crabby-user");
        app.submit_prompt();
        assert!(app.prompt.is_none(), "non-password failure closes prompt");
        assert_eq!(app.doc.title, before);
        assert!(app.status.contains("Could not open"), "{}", app.status);
        assert!(
            app.status.contains("current document unchanged"),
            "{}",
            app.status
        );
        assert!(!app.status.contains("crabby-user"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_prompt_clicks_and_keys_are_modal() {
        let mut app = app();
        app.open_bytes_named(
            "locked-sample.pdf".into(),
            crabby_pdf::sample::password_sample_pdf(),
        );
        assert!(app.prompt.is_some());
        // Backdrop / toolbar clicks never dismiss or leak.
        click(&mut app, 10.0, 10.0, 1280.0, 800.0);
        click(&mut app, 640.0, 100.0, 1280.0, 800.0);
        assert!(app.prompt.is_some());
        assert!(app.dialog == Dialog::None);
        // Keys behind the modal do nothing; Backspace edits.
        app.prompt.as_mut().unwrap().push_str("abc");
        handle_key(&mut app, Key::Backspace, false, false, false, 1280.0, 800.0);
        assert_eq!(app.prompt.as_ref().unwrap().char_count(), 2);
        handle_key(&mut app, Key::PageDown, false, false, false, 1280.0, 800.0);
        assert_eq!(app.view.page, 0);
        handle_key(&mut app, Key::Char('p'), true, false, false, 1280.0, 800.0);
        assert!(app.dialog == Dialog::None, "Ctrl+P swallowed by modal");
        assert!(app.prompt.is_some());
        // Unlock button submits (wrong here: retry state).
        let (_, _, unlock, _) = prompt_rects(1280.0, 800.0, false);
        click(
            &mut app,
            unlock.center().x,
            unlock.center().y,
            1280.0,
            800.0,
        );
        assert!(app.prompt.is_some(), "wrong password keeps prompt");
        assert_eq!(app.prompt.as_ref().unwrap().attempts(), 1);
        // Cancel button (error-state geometry) cancels.
        let (_, _, _, cancel) = prompt_rects(1280.0, 800.0, true);
        click(
            &mut app,
            cancel.center().x,
            cancel.center().y,
            1280.0,
            800.0,
        );
        assert!(app.prompt.is_none());
        assert!(app.status.contains("Open cancelled"), "{}", app.status);
        // Esc cancels too.
        app.open_bytes_named(
            "locked-sample.pdf".into(),
            crabby_pdf::sample::password_sample_pdf(),
        );
        handle_key(&mut app, Key::Escape, false, false, false, 1280.0, 800.0);
        assert!(app.prompt.is_none());
    }

    #[test]
    fn render_states_drive_print_setup_search_no_matches_notes_and_unknown_is_inert() {
        // Print setup: real non-default settings in the dialog.
        let mut app = app();
        assert!(apply_render_state(&mut app, Some("print-setup")));
        assert!(app.dialog == Dialog::Print);
        assert_eq!(app.print.copies, 2);
        assert_eq!(app.print.range, PageRange::Custom("1-2".into()));
        assert_eq!(app.print.duplex, Duplex::LongEdge);
        assert_eq!(app.print.color, ColorMode::Grayscale);
        assert!(
            app.print
                .summary(app.doc.page_count())
                .contains("x 2 copies"),
            "{}",
            app.print.summary(app.doc.page_count())
        );
        // Search with no matches: bar open, honest label.
        let mut app = App::new(suite::theme_for(ThemeKind::Light), Document::sample());
        assert!(apply_render_state(&mut app, Some("search-no-matches")));
        assert!(app.search_open);
        assert!(app.search.hits.is_empty());
        assert_eq!(app.search.status_label(), "No results");
        // Notes tab: seeded annotations listed, search closed.
        let mut app = App::new(suite::theme_for(ThemeKind::Light), Document::sample());
        assert!(apply_render_state(&mut app, Some("notes")));
        assert!(app.tab == SidebarTab::Notes);
        assert_eq!(app.annotations.items.len(), 4);
        assert!(!app.search_open);
        assert!(app.dialog == Dialog::None);
        // Pre-existing states preserved.
        let mut app = App::new(suite::theme_for(ThemeKind::Light), Document::sample());
        assert!(apply_render_state(&mut app, Some("forms")));
        assert!(app.dialog == Dialog::Forms);
        let mut app = App::new(suite::theme_for(ThemeKind::Light), Document::sample());
        assert!(apply_render_state(&mut app, Some("demo")));
        assert!(app.search_open);
        assert_eq!(app.search_query, "crabby");
        assert!(!app.search.hits.is_empty());
        assert_eq!(app.annotations.items.len(), 4);
        let mut app = App::new(suite::theme_for(ThemeKind::Light), Document::sample());
        assert!(apply_render_state(&mut app, Some("print")));
        assert!(app.dialog == Dialog::Print);
        assert_eq!(app.print.copies, 1, "plain print keeps defaults");
        // Unknown / absent names change nothing.
        let mut app = App::new(suite::theme_for(ThemeKind::Light), Document::sample());
        let status = app.status.clone();
        assert!(!apply_render_state(&mut app, Some("bogus")));
        assert!(!apply_render_state(&mut app, None));
        assert!(app.dialog == Dialog::None);
        assert!(!app.search_open);
        assert!(app.annotations.items.is_empty());
        assert_eq!(app.status, status);
    }

    #[test]
    fn layers_context_zoom_row_cycles_and_syncs_view_zoom() {
        let doc = Document::open_bytes(&crabby_pdf::sample::context_sample_pdf()).unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light), doc);
        app.tab = SidebarTab::Layers;
        let rows = layer_context_rows(&app);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].label, "Zoom");
        assert_eq!(rows[0].value, "100%");
        assert_eq!(rows[1].label, "Language");
        assert_eq!(rows[1].value, "Default");
        assert_eq!(rows[2].label, "User");
        assert_eq!(rows[2].value, "None");
        assert!(!app.doc.page_text(0).contains("Zoom detail"));
        let sem = layer_semantics(&app);
        assert!(sem.iter().any(|(_, id, meta)| {
            id == "layer-context-zoom" && meta.label.contains("currently 100%")
        }));
        // Clicking the row cycles presets: 100 -> 125 -> 150,
        // where the detail layer appears.
        let rect = rows[0].rect;
        sidebar_click(&mut app, rect.center(), 800.0);
        assert_eq!(app.doc.optional_content().usage_context().zoom, 1.25);
        assert!(!app.doc.page_text(0).contains("Zoom detail"));
        sidebar_click(&mut app, rect.center(), 800.0);
        assert_eq!(app.doc.optional_content().usage_context().zoom, 1.5);
        assert!(app.doc.page_text(0).contains("Zoom detail"));
        assert_eq!(app.view.zoom, ZoomMode::Custom(1.5));
        // Toolbar zoom-out syncs the context back below the
        // range and the layer hides again.
        handle_action(&mut app, Action::ZoomOut, 1280.0, 800.0);
        assert!(app.doc.optional_content().usage_context().zoom < 1.5);
        assert!(!app.doc.page_text(0).contains("Zoom detail"));
        // Language row opens free-text entry: Tab cycles the
        // document's own choices (empty -> fr), Enter applies.
        let lang_rect = layer_context_rows(&app)[1].rect;
        sidebar_click(&mut app, lang_rect.center(), 800.0);
        assert!(layer_context_rows(&app)[1].editing);
        assert_eq!(layer_context_rows(&app)[1].value, "|");
        handle_key(&mut app, Key::Tab, false, false, false, 1280.0, 800.0);
        assert_eq!(layer_context_rows(&app)[1].value, "fr|");
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert_eq!(
            app.doc
                .optional_content()
                .usage_context()
                .language
                .as_deref(),
            Some("fr")
        );
        assert!(app.doc.page_text(0).contains("French layer"));
        // Free text the document does not name: fr-CA is
        // normalised and still matches the fr group by
        // primary subtag; de matches nothing and hides it.
        sidebar_click(&mut app, lang_rect.center(), 800.0);
        assert_eq!(layer_context_rows(&app)[1].value, "fr|");
        app.layer_context_edit.as_mut().unwrap().draft.clear();
        app.push_layer_context_text("fr_ca");
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert_eq!(
            app.doc
                .optional_content()
                .usage_context()
                .language
                .as_deref(),
            Some("fr-CA")
        );
        assert!(app.doc.page_text(0).contains("French layer"));
        sidebar_click(&mut app, lang_rect.center(), 800.0);
        app.layer_context_edit.as_mut().unwrap().draft = "de".into();
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(!app.doc.page_text(0).contains("French layer"));
        // An invalid tag stays in the editor, context
        // untouched; Esc cancels back to the live value.
        sidebar_click(&mut app, lang_rect.center(), 800.0);
        app.layer_context_edit.as_mut().unwrap().draft = "not a locale".into();
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(app.layer_context_edit.is_some(), "invalid draft stays open");
        assert!(app.status.contains("not applied"), "{}", app.status);
        assert_eq!(
            app.doc
                .optional_content()
                .usage_context()
                .language
                .as_deref(),
            Some("de")
        );
        handle_key(&mut app, Key::Escape, false, false, false, 1280.0, 800.0);
        assert!(app.layer_context_edit.is_none());
        assert_eq!(layer_context_rows(&app)[1].value, "de");
        // Empty draft clears to the document default.
        sidebar_click(&mut app, lang_rect.center(), 800.0);
        app.layer_context_edit.as_mut().unwrap().draft.clear();
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().usage_context().language, None);

        // User row: Tab suggestions are the named identities;
        // free text can enter an unnamed identity (matches
        // nothing) or the same name under the wrong /Type.
        let user_rect = layer_context_rows(&app)[2].rect;
        sidebar_click(&mut app, user_rect.center(), 800.0);
        handle_key(&mut app, Key::Tab, false, false, false, 1280.0, 800.0);
        assert_eq!(layer_context_rows(&app)[2].value, "Ind:Ada Lovelace|");
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(app.doc.page_text(0).contains("Reviewer layer"));
        assert_eq!(
            app.doc
                .optional_content()
                .usage_context()
                .user
                .map(|u| u.display()),
            Some("Ada Lovelace (Ind)".into())
        );
        sidebar_click(&mut app, user_rect.center(), 800.0);
        app.layer_context_edit.as_mut().unwrap().draft = "Title:Grace Hopper".into();
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(
            !app.doc.page_text(0).contains("Reviewer layer"),
            "right name, wrong type hides"
        );
        sidebar_click(&mut app, user_rect.center(), 800.0);
        app.layer_context_edit.as_mut().unwrap().draft = "Grace Hopper".into();
        // Clicking the row again applies the draft.
        sidebar_click(&mut app, user_rect.center(), 800.0);
        assert!(app.layer_context_edit.is_none());
        assert!(app.doc.page_text(0).contains("Reviewer layer"));
        sidebar_click(&mut app, user_rect.center(), 800.0);
        app.layer_context_edit.as_mut().unwrap().draft = "Robot:R2".into();
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(app.layer_context_edit.is_some());
        assert!(app.status.contains("Ind, Title or Org"), "{}", app.status);
        handle_key(&mut app, Key::Escape, false, false, false, 1280.0, 800.0);
        assert!(app.doc.page_text(0).contains("Reviewer layer"));
    }

    #[test]
    fn os_locale_defaults_language_context_until_hand_entry() {
        let doc = Document::open_bytes(&crabby_pdf::sample::context_sample_pdf()).unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light), doc);
        app.tab = SidebarTab::Layers;
        assert!(!app.doc.page_text(0).contains("French layer"));
        // Detected OS locale applies and is labelled as such.
        app.apply_os_layer_language(crabby_pdf::parse_posix_locale("fr_CA.UTF-8"));
        assert_eq!(layer_context_rows(&app)[1].value, "fr-CA (OS)");
        assert!(app.doc.page_text(0).contains("French layer"));
        assert!(app.status.contains("OS locale"), "{}", app.status);
        let sem = layer_semantics(&app);
        assert!(sem.iter().any(|(_, id, meta)| {
            id == "layer-context-language" && meta.label.contains("operating system locale")
        }));
        // Reopening a document reapplies the OS locale.
        let doc = Document::open_bytes(&crabby_pdf::sample::context_sample_pdf()).unwrap();
        app.open_document(doc);
        assert_eq!(layer_context_rows(&app)[1].value, "fr-CA (OS)");
        assert!(app.doc.page_text(0).contains("French layer"));
        // Hand entry wins over detection, carries across
        // documents, and a later detection does not override.
        app.set_layer_language(Some("de"));
        assert_eq!(layer_context_rows(&app)[1].value, "de");
        assert!(!app.doc.page_text(0).contains("French layer"));
        app.apply_os_layer_language(Some("fr".into()));
        assert_eq!(layer_context_rows(&app)[1].value, "de");
        let doc = Document::open_bytes(&crabby_pdf::sample::context_sample_pdf()).unwrap();
        app.open_document(doc);
        assert_eq!(layer_context_rows(&app)[1].value, "de");
        // Explicitly clearing to document default also wins:
        // the OS locale does not come back on reopen.
        app.set_layer_language(None);
        let doc = Document::open_bytes(&crabby_pdf::sample::context_sample_pdf()).unwrap();
        app.open_document(doc);
        assert_eq!(layer_context_rows(&app)[1].value, "Default");
        assert!(!app.doc.page_text(0).contains("French layer"));
    }

    #[test]
    fn layers_tab_toggles_click_keyboard_and_semantics() {
        let doc = Document::open_bytes(&crabby_pdf::sample::layered_sample_pdf()).unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light), doc);
        app.tab = SidebarTab::Layers;
        assert_eq!(sidebar_tabs().len(), 4);
        // /Order tree: Artwork heading, Base, Review
        // heading, Annotations, Draft, Locked, then Print
        // marks appended (unlisted in /Order).
        let rows = layer_rows(&app);
        assert_eq!(rows.len(), 7);
        let shape: Vec<(&str, usize)> = rows.iter().map(|r| (r.name.as_str(), r.depth)).collect();
        assert_eq!(
            shape,
            [
                ("Artwork", 0),
                ("Base artwork", 1),
                ("Review", 1),
                ("Annotations", 2),
                ("Draft watermark", 2),
                ("Locked frame", 0),
                ("Print marks", 0),
            ]
        );
        assert!(
            rows[0].index.is_none() && rows[2].index.is_none(),
            "headings"
        );
        assert!(
            rows[3].rect.x() > rows[1].rect.x() && rows[1].rect.x() > rows[5].rect.x(),
            "indentation follows nesting"
        );
        assert_eq!(app.layer_focus, 0, "first display group");
        assert!(!app.doc.page_text(0).contains("Draft layer secret"));

        // Semantics: CheckBox role, checked/disabled honest.
        let sem = layer_semantics(&app);
        assert_eq!(
            sem.len(),
            11,
            "4 configuration radios + 5 toggles + 2 headings, no reset yet"
        );
        let config = sem
            .iter()
            .find(|(_, id, _)| id == "layer-config-0")
            .unwrap();
        assert_eq!(config.2.role, Role::RadioButton);
        assert!(config.2.checked);
        assert_eq!(config.2.group.as_deref(), Some("Layer configurations"));
        assert_eq!(config.2.label, "Layer configuration Working view (default)");
        let heading = sem
            .iter()
            .find(|(_, id, _)| id.starts_with("layer-heading-"))
            .unwrap();
        assert_eq!(heading.2.role, Role::ToggleButton);
        assert!(heading.2.checked, "expanded");
        assert_eq!(heading.2.label, "Layer group Artwork, expanded, 3 layers");
        let draft = sem.iter().find(|(_, id, _)| id == "layer-2").unwrap();
        assert_eq!(draft.2.role, Role::CheckBox);
        assert!(!draft.2.checked && !draft.2.disabled);
        assert_eq!(draft.2.group.as_deref(), Some("Layers"));
        assert_eq!(
            draft.2.label, "Layer Draft watermark, in Artwork > Review, hidden",
            "accessible name carries the /Order group path"
        );
        let locked = sem.iter().find(|(_, id, _)| id == "layer-3").unwrap();
        assert!(locked.2.checked && locked.2.disabled);
        let marks = sem.iter().find(|(_, id, _)| id == "layer-4").unwrap();
        assert!(marks.2.checked && marks.2.disabled, "intent-exempt");

        // Clicking a heading collapses it: descendants
        // leave the panel, visibility is untouched.
        let rows = layer_rows(&app);
        click(
            &mut app,
            rows[0].rect.center().x,
            rows[0].rect.center().y,
            1280.0,
            800.0,
        );
        assert!(!app.doc.optional_content().has_overrides());
        let rows = layer_rows(&app);
        assert_eq!(
            rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["Artwork", "Locked frame", "Print marks"],
            "collapsed Artwork hides Base/Review/Annotations/Draft"
        );
        assert!(rows[0].collapsed && rows[0].child_count == 3);
        assert!(app.status.contains("collapsed"), "{}", app.status);
        // Click again expands back to the full tree.
        click(
            &mut app,
            rows[0].rect.center().x,
            rows[0].rect.center().y,
            1280.0,
            800.0,
        );
        assert_eq!(layer_rows(&app).len(), 7);

        // Click the draft row: layer shows, text follows,
        // reset entry appears in the registry.
        let rows = layer_rows(&app);
        let draft_row = rows.iter().find(|r| r.index == Some(2)).unwrap();
        click(
            &mut app,
            draft_row.rect.center().x,
            draft_row.rect.center().y,
            1280.0,
            800.0,
        );
        assert!(app.doc.page_text(0).contains("Draft layer secret"));
        assert!(app.status.contains("shown"), "{}", app.status);
        assert_eq!(app.layer_focus, 2);
        assert!(layer_semantics(&app)
            .iter()
            .any(|(_, id, _)| id == "layer-reset"));

        // Locked row click explains, changes nothing.
        let rows = layer_rows(&app);
        let locked_row = rows.iter().find(|r| r.index == Some(3)).unwrap();
        click(
            &mut app,
            locked_row.rect.center().x,
            locked_row.rect.center().y,
            1280.0,
            800.0,
        );
        assert!(app.status.contains("locked"), "{}", app.status);
        assert!(app.doc.page_text(0).contains("Locked frame"));

        // Keyboard: Up to Draft, Up to Annotations, Space
        // hides it; Down back to Draft, Enter hides it.
        handle_key(&mut app, Key::Up, false, false, false, 1280.0, 800.0);
        assert_eq!(app.layer_focus, 2, "focus was on locked row 3");
        handle_key(&mut app, Key::Up, false, false, false, 1280.0, 800.0);
        assert_eq!(app.layer_focus, 1);
        handle_key(&mut app, Key::Space, false, false, false, 1280.0, 800.0);
        assert!(!app.doc.page_text(0).contains("Annotation layer"));
        assert_eq!(app.view.page, 0, "Space toggles, never pages");
        handle_key(&mut app, Key::Down, false, false, false, 1280.0, 800.0);
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(!app.doc.page_text(0).contains("Draft layer secret"));

        // Reset button restores defaults.
        let rect = layer_reset_rect(&app).expect("reset offered");
        click(&mut app, rect.center().x, rect.center().y, 1280.0, 800.0);
        assert!(app.doc.page_text(0).contains("Annotation layer"));
        assert!(!app.doc.optional_content().has_overrides());
        assert_eq!(app.doc.optional_content().selected_configuration(), 0);
        assert!(layer_reset_rect(&app).is_none());

        // Keyboard heading collapse: Up from Base reaches
        // the Artwork heading; Left collapses, Right
        // expands, Space toggles.
        app.layer_focus = 0;
        app.layer_heading_focus = None;
        handle_key(&mut app, Key::Up, false, false, false, 1280.0, 800.0);
        assert!(app.layer_heading_focus.is_some(), "heading focused");
        handle_key(&mut app, Key::Left, false, false, false, 1280.0, 800.0);
        assert_eq!(layer_rows(&app).len(), 3, "collapsed via Left");
        handle_key(&mut app, Key::Right, false, false, false, 1280.0, 800.0);
        assert_eq!(layer_rows(&app).len(), 7, "expanded via Right");
        handle_key(&mut app, Key::Space, false, false, false, 1280.0, 800.0);
        assert_eq!(layer_rows(&app).len(), 3, "collapsed via Space");
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert_eq!(layer_rows(&app).len(), 7, "expanded via Enter");

        // Ctrl+L lands on Layers. (Tab is a11y traversal on
        // current main, not tab cycling.)
        app.tab = SidebarTab::Outline;
        handle_key(&mut app, Key::Char('l'), true, false, false, 1280.0, 800.0);
        assert!(app.tab == SidebarTab::Layers);
    }

    #[test]
    fn layers_a11y_activation_dispatch_and_focus_gate() {
        // Remy #153 follow-ups: tab:layers must select the
        // Layers tab (not fall back to Outline), layer-* ids
        // must dispatch through activate_id (AT/keyboard),
        // and Layers row keys must not steal arrows/Space
        // when focus is outside the panel.
        let doc = Document::open_bytes(&crabby_pdf::sample::layered_sample_pdf()).unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light), doc);
        activate_id(&mut app, "tab:layers", 1280.0, 800.0);
        assert!(app.tab == SidebarTab::Layers);
        // AT activation toggles the Draft layer (index 2).
        assert!(!app.doc.page_text(0).contains("Draft layer secret"));
        activate_id(&mut app, "layer-2", 1280.0, 800.0);
        assert!(app.doc.page_text(0).contains("Draft layer secret"));
        // Heading + config + reset dispatch.
        activate_id(&mut app, "layer-heading-0", 1280.0, 800.0);
        assert_eq!(layer_rows(&app).len(), 3, "heading collapsed via AT");
        activate_id(&mut app, "layer-heading-0", 1280.0, 800.0);
        assert_eq!(layer_rows(&app).len(), 7);
        activate_id(&mut app, "layer-config-1", 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().selected_configuration(), 1);
        activate_id(&mut app, "layer-reset", 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().selected_configuration(), 0);
        assert!(!app.doc.optional_content().has_overrides());
        // Focus outside the panel: Down pages instead of
        // moving layer focus; Space pages too.
        warm(&mut app);
        assert!(app.a11y.pointer_focus("action:zoom-in"));
        let focus_before = app.layer_focus;
        let page_before = app.view.page;
        handle_key(&mut app, Key::Down, false, false, false, 1280.0, 800.0);
        assert_eq!(app.layer_focus, focus_before, "Down not stolen by Layers");
        assert_eq!(app.view.page, page_before);
        // Space activates the focused toolbar control, never
        // a layer toggle.
        warm(&mut app);
        assert!(app.a11y.pointer_focus("action:zoom-in"));
        handle_key(&mut app, Key::Space, false, false, false, 1280.0, 800.0);
        assert!(!app.doc.optional_content().has_overrides());
        // Focus inside the panel: Down moves layer focus.
        warm(&mut app);
        assert!(app.a11y.pointer_focus("layer-0"));
        app.layer_focus = 0;
        app.layer_heading_focus = None;
        handle_key(&mut app, Key::Down, false, false, false, 1280.0, 800.0);
        assert_eq!(app.view.page, page_before, "Down stayed in panel");
        assert!(
            app.layer_focus != 0 || app.layer_heading_focus.is_some(),
            "layer focus moved"
        );
    }

    #[test]
    fn layers_tab_configuration_selector_click_keyboard_and_semantics() {
        let doc = Document::open_bytes(&crabby_pdf::sample::layered_sample_pdf()).unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light), doc);
        app.tab = SidebarTab::Layers;
        let config_rows = layer_config_rows(&app);
        assert_eq!(config_rows.len(), 4);
        assert!(config_rows[0].4 && !config_rows[1].4, "default selected");
        // Selector sits above the layer rows without overlap.
        let rows = layer_rows(&app);
        assert!(config_rows[3].0.bottom() <= rows[0].rect.y());

        // Click "Print proof": annotations hide, status and
        // semantics follow, reset is offered.
        let rect = config_rows[1].0;
        click(&mut app, rect.center().x, rect.center().y, 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().selected_configuration(), 1);
        assert!(!app.doc.page_text(0).contains("Annotation layer"));
        assert!(app.status.contains("Print proof"), "{}", app.status);
        let sem = layer_semantics(&app);
        let proof = sem
            .iter()
            .find(|(_, id, _)| id == "layer-config-1")
            .unwrap();
        assert_eq!(proof.2.role, Role::RadioButton);
        assert!(proof.2.checked);
        assert_eq!(
            proof.2.label,
            "Layer configuration Print proof \u{2014} Crabby suite"
        );
        // /Order follows the configuration: Proof heading,
        // Print marks first.
        let rows = layer_rows(&app);
        assert_eq!(rows[0].name, "Proof");
        assert_eq!(rows[1].name, "Print marks");
        assert!(
            layer_reset_rect(&app).is_some(),
            "reset offered under alternate"
        );

        // Right cycles to Review only (draft shows), Right
        // to the duplicate Print proof, Right wraps to the
        // default, Left wraps back to the duplicate.
        handle_key(&mut app, Key::Right, false, false, false, 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().selected_configuration(), 2);
        assert!(app.doc.page_text(0).contains("Draft layer secret"));
        handle_key(&mut app, Key::Right, false, false, false, 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().selected_configuration(), 3);
        assert!(app.status.contains("Acme CAD"), "{}", app.status);
        handle_key(&mut app, Key::Right, false, false, false, 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().selected_configuration(), 0);
        assert!(app.doc.page_text(0).contains("Annotation layer"));
        assert_eq!(app.view.page, 0, "Left/Right switch configs, never page");
        handle_key(&mut app, Key::Left, false, false, false, 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().selected_configuration(), 3);

        // Reset button returns to the default configuration.
        let rect = layer_reset_rect(&app).expect("reset offered");
        click(&mut app, rect.center().x, rect.center().y, 1280.0, 800.0);
        assert_eq!(app.doc.optional_content().selected_configuration(), 0);
        assert!(layer_reset_rect(&app).is_none());
    }

    #[test]
    fn search_options_reach_the_session() {
        let mut app = app();
        app.search_query = "CRABBY".into();
        app.search_options = SearchOptions {
            case_sensitive: true,
            whole_word: false,
        };
        app.run_search();
        let sensitive = app.search.hits.len();
        app.search_options.case_sensitive = false;
        app.run_search();
        assert!(app.search.hits.len() > sensitive);
    }

    fn warm(app: &mut App) {
        build_hits(app, 1280.0, 800.0);
        app.a11y.sync_hits(&app.hits);
    }

    fn meta<'a>(app: &'a App, id: &str) -> &'a HitMeta {
        app.hits
            .entries()
            .find(|(_, hid, _)| *hid == id)
            .map(|(_, _, meta)| meta)
            .unwrap_or_else(|| panic!("no control {id}"))
    }

    #[test]
    fn a11y_registry_roles_labels_states_and_audit() {
        let mut app = app();
        app.seed_demo();
        warm(&mut app);
        assert_eq!(meta(&app, "action:search").label, "Search");
        assert_eq!(meta(&app, "action:search").role, ui::Role::ToggleButton);
        assert!(meta(&app, "action:search").checked, "demo search open");
        assert_eq!(meta(&app, "tab:outline").role, ui::Role::Tab);
        assert!(meta(&app, "tab:outline").selected);
        assert_eq!(meta(&app, "page").role, ui::Role::Image);
        assert!(
            meta(&app, "page").label.starts_with("Page 1 of "),
            "{}",
            meta(&app, "page").label
        );
        assert_eq!(meta(&app, "search-field").role, ui::Role::TextField);
        assert!(meta(&app, "search:case").label.contains("Match case"));
        assert!(meta(&app, "tool:forms").label.starts_with("Form fields"));
        // Outline rows are tree items naming their page.
        let outline = app
            .hits
            .entries()
            .find(|(_, id, _)| id.starts_with("outline:"))
            .expect("outline row");
        assert_eq!(outline.2.role, ui::Role::ListItem);
        assert!(outline.2.label.contains("page"), "{}", outline.2.label);
        // Published tree audits clean.
        let (node, issues) = app
            .a11y
            .publish("Crabby PDF", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(node.is_some());
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn a11y_tab_traversal_groups_and_activation() {
        let mut app = app();
        warm(&mut app);
        // Tab enters the toolbar roving group at its selected
        // member; Home/arrows move inside it without leaving.
        handle_key(&mut app, Key::Tab, false, false, false, 1280.0, 800.0);
        assert_eq!(app.a11y.focused_id(), Some("action:fit-page"));
        handle_key(&mut app, Key::Home, false, false, false, 1280.0, 800.0);
        assert_eq!(app.a11y.focused_id(), Some("action:open"));
        // Right skips disabled Previous page on page 1.
        handle_key(&mut app, Key::Right, false, false, false, 1280.0, 800.0);
        assert_eq!(app.a11y.focused_id(), Some("action:next-page"));
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert_eq!(app.view.page, 1);
        // Tab moves on to the sidebar tab list; arrows + Enter
        // switch tabs.
        handle_key(&mut app, Key::Tab, false, false, false, 1280.0, 800.0);
        assert_eq!(app.a11y.focused_id(), Some("tab:outline"));
        handle_key(&mut app, Key::Right, false, false, false, 1280.0, 800.0);
        assert_eq!(app.a11y.focused_id(), Some("tab:pages"));
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(matches!(app.tab, SidebarTab::Pages));
        // Shift+Tab walks back to the toolbar group.
        handle_key(&mut app, Key::Tab, false, true, false, 1280.0, 800.0);
        assert!(
            app.a11y
                .focused_id()
                .map(|id| id.starts_with("action:"))
                .unwrap_or(false),
            "{:?}",
            app.a11y.focused_id()
        );
    }

    #[test]
    fn a11y_alt_mnemonic_and_disabled_skipped() {
        let mut app = app();
        warm(&mut app);
        // Alt+S mnemonic focuses Search (landed pattern);
        // Enter then opens the search bar.
        handle_key(&mut app, Key::Char('s'), false, false, true, 1280.0, 800.0);
        assert_eq!(app.a11y.focused_id(), Some("action:search"));
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(app.search_open);
        // Save is disabled with no dirty annotations: pointer
        // and AT activation are both ignored.
        assert!(meta(&app, "action:save").disabled);
        activate_id(&mut app, "action:save", 1280.0, 800.0);
        assert!(!app.annotations_dirty);
    }

    #[test]
    fn a11y_page_focus_keeps_legacy_navigation() {
        let mut app = app();
        warm(&mut app);
        assert!(app.a11y.focus("page"));
        handle_key(&mut app, Key::Down, false, false, false, 1280.0, 800.0);
        assert_eq!(app.view.page, 1);
        handle_key(&mut app, Key::Space, false, false, false, 1280.0, 800.0);
        assert_eq!(app.view.page, 2);
        handle_key(&mut app, Key::Home, false, false, false, 1280.0, 800.0);
        assert_eq!(app.view.page, 0);
    }

    #[test]
    fn a11y_dialogs_are_modal_in_registry() {
        let mut app = app();
        app.dialog = Dialog::Print;
        warm(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.iter().all(|id| id.starts_with("print:")), "{ids:?}");
        assert!(meta(&app, "print:paper").label.starts_with("Paper:"));
        // Tab stays inside the dialog; Enter on Cancel closes.
        handle_key(&mut app, Key::Tab, false, false, false, 1280.0, 800.0);
        assert!(app
            .a11y
            .focused_id()
            .map(|id| id.starts_with("print:"))
            .unwrap_or(false));
        assert!(app.a11y.focus("print:cancel"));
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(matches!(app.dialog, Dialog::None));
        // Forms dialog: only form controls, selection follows
        // focus, Space toggles a checkbox field.
        app.dialog = Dialog::Forms;
        warm(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(
            ids.iter()
                .all(|id| id.starts_with("form:") || id.starts_with("forms:")),
            "{ids:?}"
        );
        if app.doc.form.fields.len() > 1 {
            assert!(app.a11y.focus("form:1"));
            handle_key(&mut app, Key::Down, false, false, false, 1280.0, 800.0);
            assert_eq!(
                app.a11y.focused_id(),
                Some(format!("form:{}", app.form_selected).as_str())
            );
        }
    }

    #[test]
    fn a11y_password_prompt_trap_and_nonleak() {
        let mut app = app();
        app.open_bytes_named(
            "locked-sample.pdf".into(),
            crabby_pdf::sample::password_sample_pdf(),
        );
        assert!(app.prompt.is_some());
        if let Some(prompt) = &mut app.prompt {
            prompt.push_str("hunter2-secret");
        }
        warm(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert_eq!(
            ids,
            ["password-field", "password-cancel", "password-unlock"]
        );
        let label = &meta(&app, "password-field").label;
        assert!(label.contains("14 characters"), "{label}");
        assert!(!label.contains("hunter2"), "password leaked: {label}");
        let (node, issues) = app
            .a11y
            .publish("Crabby PDF", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(node.is_some() && issues.is_empty(), "{issues:?}");
        // Tab cycles inside the prompt only; Enter on Cancel
        // cancels instead of submitting.
        assert!(app.a11y.focus("password-cancel"));
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        assert!(app.prompt.is_none(), "cancelled, not submitted");
    }

    #[test]
    fn a11y_search_field_focus_and_typing_guard() {
        let mut app = app();
        app.search_open = true;
        app.search_query = "crabby".into();
        app.run_search();
        warm(&mut app);
        assert!(app.a11y.focus("search-field"));
        // 'r' while editing must not rotate the page.
        let rotation = app.view.rotation;
        handle_key(&mut app, Key::Char('r'), false, false, false, 1280.0, 800.0);
        assert_eq!(app.view.rotation, rotation);
        // Enter steps hits; Esc closes and queues focus return.
        handle_key(&mut app, Key::Enter, false, false, false, 1280.0, 800.0);
        handle_key(&mut app, Key::Escape, false, false, false, 1280.0, 800.0);
        assert!(!app.search_open);
        assert_eq!(app.pending_focus.as_deref(), Some("action:search"));
    }

    #[test]
    fn a11y_at_commands_route_through_activation() {
        let mut app = app();
        warm(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "action:next-page".into(),
        });
        assert!(poll_a11y_commands(&mut app, 1280.0, 800.0));
        assert_eq!(app.view.page, 1);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "search-field".into(),
            text: "crabby".into(),
        });
        assert!(poll_a11y_commands(&mut app, 1280.0, 800.0));
        assert_eq!(app.search_query, "crabby");
        assert!(!poll_a11y_commands(&mut app, 1280.0, 800.0), "drained");
    }

    #[test]
    fn a11y_pointer_click_focuses_and_activates() {
        let mut app = app();
        warm(&mut app);
        let (rect, _, _) = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "action:next-page")
            .map(|(r, id, m)| (r, id.to_string(), m.clone()))
            .unwrap();
        let c = rect.center();
        click(&mut app, c.x, c.y, 1280.0, 800.0);
        assert_eq!(app.view.page, 1);
        assert_eq!(app.a11y.focused_id(), Some("action:next-page"));
    }

    #[test]
    fn attachments_dialog_activation_and_safe_export() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light), Document::sample());
        app.open_bytes_named(
            "attachments-sample.pdf".into(),
            crabby_pdf::sample::attachments_sample_pdf(),
        );
        assert_eq!(app.doc.embedded_files().len(), 3);
        // Tool opens the dialog; registry exposes rows.
        activate_id(&mut app, "tool:files", 1280.0, 800.0);
        assert!(app.dialog == Dialog::Attachments);
        build_hits(&mut app, 1280.0, 800.0);
        assert!(app.hits.entries().any(|(_, id, _)| id == "file:0"));
        assert!(app.hits.entries().any(|(_, id, _)| id == "files:close"));
        assert_eq!(modal_first_id(&app).as_deref(), Some("file:0"));
        // Export lands in cwd for a sample (no path); use a
        // temp cwd-free check via export_attachment status.
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-attach-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        app.doc.path = Some(dir.join("doc.pdf"));
        app.export_attachment(0);
        assert!(app.status.contains("Saved attachment"), "{}", app.status);
        let saved: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
        assert_eq!(saved.len(), 1, "{saved:?}");
        // Second save never overwrites: suffixed copy.
        app.export_attachment(0);
        let saved2: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(saved2.len(), 2);
        std::fs::remove_dir_all(&dir).ok();
        activate_id(&mut app, "files:close", 1280.0, 800.0);
        assert!(app.dialog == Dialog::None);
    }

    #[test]
    fn corrupt_sidecar_backed_up_before_save_never_clobbered() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-pdf-main-corrupt-sidecar-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pdf = dir.join("doc.pdf");
        std::fs::write(&pdf, crabby_pdf::sample::sample_pdf()).unwrap();
        let sidecar = sidecar_path(&pdf);
        let corrupt: &[u8] = b"{corrupt sidecar, do not lose me";
        std::fs::write(&sidecar, corrupt).unwrap();

        let mut app = app();
        app.open_path(pdf.clone());
        assert!(app.annotations_load_failed);
        assert!(app.annotations.items.is_empty());
        assert!(app.status.contains("unreadable"), "{}", app.status);
        // The corrupt file is untouched by opening.
        assert_eq!(std::fs::read(&sidecar).unwrap(), corrupt);

        app.annotations
            .add_note(0, (10.0, 10.0), "fresh note".into(), 0);
        app.annotations_dirty = true;
        app.save_annotations();
        assert!(!app.annotations_load_failed);
        assert!(!app.annotations_dirty);
        assert!(app.status.contains("preserved as"), "{}", app.status);
        assert!(app.status.contains(".corrupt-"), "{}", app.status);
        // Sidecar is now the valid new store...
        let loaded = AnnotationStore::load(&sidecar).unwrap();
        assert_eq!(loaded.items.len(), 1);
        // ...and exactly one backup holds the corrupt original
        // byte-for-byte.
        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1, "{backups:?}");
        assert_eq!(std::fs::read(&backups[0]).unwrap(), corrupt);
        // A second save is an ordinary save: no new backup.
        app.save_annotations();
        let backups2: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(backups2.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_corrupted_after_open_is_not_clobbered_by_save_or_organize() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-pdf-main-corrupt-after-open-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pdf = dir.join("doc.pdf");
        std::fs::write(&pdf, crabby_pdf::sample::sample_pdf()).unwrap();
        let mut app = app();
        app.open_path(pdf.clone());
        assert!(!app.annotations_load_failed);
        app.annotations
            .add_note(0, (10.0, 10.0), "fresh note".into(), 0);
        app.annotations_dirty = true;
        // Another tool corrupts the sidecar after opening.
        let sidecar = sidecar_path(&pdf);
        let corrupt: &[u8] = b"{sync conflict garbage";
        std::fs::write(&sidecar, corrupt).unwrap();
        app.save_annotations();
        assert_eq!(
            std::fs::read(&sidecar).unwrap(),
            corrupt,
            "first save refuses and preserves"
        );
        assert!(app.annotations_dirty, "still unsaved");
        assert!(app.status.contains("unreadable"), "{}", app.status);
        // Second save backs the unreadable file up, then saves.
        app.save_annotations();
        assert!(!app.annotations_dirty);
        assert_eq!(AnnotationStore::load(&sidecar).unwrap().items.len(), 1);
        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1, "{backups:?}");
        assert_eq!(std::fs::read(&backups[0]).unwrap(), corrupt);

        // Organize: a corrupt sidecar at the copy's path is
        // preserved and reported, copy still written.
        let out = dir.join("doc.organized.pdf");
        let out_sidecar = sidecar_path(&out);
        std::fs::write(&out_sidecar, corrupt).unwrap();
        app.organize_plan = PagePlan {
            entries: vec![
                PageEntry::Source {
                    page: 2,
                    rotate_delta: 0,
                },
                PageEntry::Source {
                    page: 0,
                    rotate_delta: 0,
                },
            ],
        };
        app.save_organized();
        assert!(out.exists(), "organized copy written");
        assert_eq!(std::fs::read(&out_sidecar).unwrap(), corrupt);
        assert!(app.status.contains("preserved untouched"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn dangling_symlink_sidecar_is_refused_not_replaced() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-pdf-main-dangling-sidecar-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pdf = dir.join("doc.pdf");
        std::fs::write(&pdf, crabby_pdf::sample::sample_pdf()).unwrap();
        let sidecar = sidecar_path(&pdf);
        let target = dir.join("gone.json");
        std::os::unix::fs::symlink(&target, &sidecar).unwrap();
        let mut app = app();
        app.open_path(pdf.clone());
        assert!(app.annotations_load_failed);
        assert!(app.status.contains("dangling symlink"), "{}", app.status);
        app.annotations
            .add_note(0, (10.0, 10.0), "fresh note".into(), 0);
        app.annotations_dirty = true;
        app.save_annotations();
        // No bytes to back up, so the save refuses honestly
        // and the link is left exactly as found.
        assert!(app.annotations_dirty, "still unsaved");
        assert!(
            app.status.contains("Refusing to overwrite"),
            "{}",
            app.status
        );
        assert!(app.status.contains("dangling symlink"), "{}", app.status);
        assert_eq!(std::fs::read_link(&sidecar).unwrap(), target);
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn links_follow_internal_report_external_and_carry_link_role() {
        let mut app = app();
        app.open_bytes_named(
            "links-sample.pdf".into(),
            crabby_pdf::sample::links_sample_pdf(),
        );
        assert_eq!(app.page_display_label(), "Page i of 4");
        warm(&mut app);
        let link = meta(&app, "link:0");
        assert_eq!(link.role, ui::Role::Link);
        assert!(link.label.contains("Jump to chapter one"), "{}", link.label);
        // Pointer path: click centre of the internal link.
        let rect = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "link:0")
            .map(|(r, _, _)| r)
            .unwrap();
        click(&mut app, rect.center().x, rect.center().y, 1280.0, 800.0);
        assert_eq!(app.view.page, 2, "internal link navigates");
        assert_eq!(app.page_display_label(), "Page 1 of 4");
        // External/script links report, never navigate/open.
        app.goto_page(0);
        app.follow_link(1);
        assert_eq!(app.view.page, 0);
        assert!(
            app.status.contains("not opened automatically"),
            "{}",
            app.status
        );
        app.follow_link(3);
        assert!(app.status.contains("JavaScript"), "{}", app.status);
        app.follow_link(4);
        assert!(app.status.contains("no-such-place"), "{}", app.status);
    }

    #[test]
    fn properties_dialog_is_modal_and_ctrl_i_opens_it() {
        let mut app = app();
        app.open_bytes_named(
            "links-sample.pdf".into(),
            crabby_pdf::sample::links_sample_pdf(),
        );
        handle_key(&mut app, Key::Char('i'), true, false, false, 1280.0, 800.0);
        assert!(matches!(app.dialog, Dialog::Properties));
        warm(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert_eq!(ids, ["properties:close"]);
        handle_key(&mut app, Key::Escape, false, false, false, 1280.0, 800.0);
        assert!(matches!(app.dialog, Dialog::None));
        // Tools card carries Properties too.
        let labels: Vec<String> = sidebar_tools(800.0, &app)
            .iter()
            .map(|(_, _, label, _, _)| label.clone())
            .collect();
        assert!(labels.iter().any(|l| l == "Properties"), "{labels:?}");
    }

    #[test]
    fn organize_dialog_is_modal_edits_plan_and_saves_copy() {
        let dir = std::env::temp_dir().join(format!("crabby-pdf-organize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pdf = dir.join("doc.pdf");
        std::fs::write(&pdf, crabby_pdf::sample::sample_pdf()).unwrap();
        let mut app = app();
        app.open_path(pdf.clone());
        handle_key(&mut app, Key::Char('e'), true, false, false, 1280.0, 800.0);
        assert!(matches!(app.dialog, Dialog::Organize));
        warm(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"organize:row:0"), "{ids:?}");
        assert!(ids.contains(&"organize:save"), "{ids:?}");
        assert!(!ids.contains(&"action:search"), "modal: {ids:?}");
        // Edit through the semantic activation path: last page
        // first, blank after it, rotate page 1 in-file.
        activate_id(&mut app, "organize:row:2", 1280.0, 800.0);
        activate_id(&mut app, "organize:up", 1280.0, 800.0);
        activate_id(&mut app, "organize:up", 1280.0, 800.0);
        activate_id(&mut app, "organize:blank", 1280.0, 800.0);
        activate_id(&mut app, "organize:row:2", 1280.0, 800.0);
        activate_id(&mut app, "organize:rotate", 1280.0, 800.0);
        assert_eq!(app.organize_plan.entries.len(), 4);
        // Save copy: organized file appears, original untouched,
        // dialog closes with the summary in the status line.
        let original = std::fs::read(&pdf).unwrap();
        activate_id(&mut app, "organize:save", 1280.0, 800.0);
        assert!(matches!(app.dialog, Dialog::None), "{}", app.status);
        assert!(app.status.contains("organized copy"), "{}", app.status);
        assert_eq!(std::fs::read(&pdf).unwrap(), original);
        let organized = dir.join("doc.organized.pdf");
        let doc = Document::open_path(&organized).unwrap();
        assert_eq!(doc.page_count(), 4);
        assert!(doc.page_text(1).trim().is_empty(), "blank page");
        let (w, h) = doc.page_size(2).unwrap();
        assert!(w > h, "rotated in file: {w}x{h}");
        // Tools card carries Organize too.
        let labels: Vec<String> = sidebar_tools(800.0, &app)
            .iter()
            .map(|(_, _, label, _, _)| label.clone())
            .collect();
        assert!(labels.iter().any(|l| l == "Organize"), "{labels:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reading_state_restores_on_reopen() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-reading-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pdf = dir.join("links.pdf");
        std::fs::write(&pdf, crabby_pdf::sample::links_sample_pdf()).unwrap();
        let mut app = app();
        app.recent.record(pdf.clone(), "Links".into(), 1, 10);
        app.recent
            .set_reading_state(&pdf, ZoomMode::Custom(1.5), 90, Some("notes".into()));
        app.open_path(pdf.clone());
        assert_eq!(app.view.page, 1);
        assert_eq!(app.view.zoom, ZoomMode::Custom(1.5));
        assert_eq!(app.view.rotation, 90);
        assert!(matches!(app.tab, SidebarTab::Notes));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_split_dialog_writes_new_files_never_overwrites() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-mergesplit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pdf = dir.join("doc.pdf");
        std::fs::write(&pdf, crabby_pdf::sample::sample_pdf()).unwrap();
        let other = dir.join("other.pdf");
        std::fs::write(&other, crabby_pdf::sample::sample_pdf()).unwrap();
        let mut app = app();
        app.open_path(pdf.clone());
        let pages = app.doc.page_count();
        assert!(pages >= 2, "sample pages {pages}");
        // Tool button opens the dialog; fields/buttons register.
        handle_tool_action(&mut app, ToolAction::MergeSplit);
        assert_eq!(app.dialog, Dialog::MergeSplit);
        warm(&mut app);
        assert_eq!(meta(&app, "merge:ranges").role, ui::Role::TextField);
        assert!(meta(&app, "merge:split").label.contains("Split"));
        // Split page 1 out through the activate path.
        app.merge_ranges = "1".into();
        activate_id(&mut app, "merge:split", 1280.0, 800.0);
        assert_eq!(app.dialog, Dialog::None, "{}", app.status);
        let split = dir.join("doc-split-1.pdf");
        assert!(split.exists(), "{}", app.status);
        let split_doc = Document::open_path(&split).unwrap();
        assert_eq!(split_doc.page_count(), 1);
        // Re-running never overwrites: a suffixed sibling appears.
        app.dialog = Dialog::MergeSplit;
        activate_id(&mut app, "merge:split", 1280.0, 800.0);
        assert!(dir.join("doc-split-1-1.pdf").exists(), "{}", app.status);
        // Merge appends the other document.
        app.dialog = Dialog::MergeSplit;
        app.merge_other_path = other.display().to_string();
        activate_id(&mut app, "merge:append", 1280.0, 800.0);
        assert_eq!(app.dialog, Dialog::None, "{}", app.status);
        let merged = Document::open_path(&dir.join("doc-merged.pdf")).unwrap();
        assert_eq!(merged.page_count(), pages * 2);
        // Bad ranges fail honestly and keep the dialog open.
        app.dialog = Dialog::MergeSplit;
        app.merge_ranges = "999".into();
        activate_id(&mut app, "merge:split", 1280.0, 800.0);
        assert_eq!(app.dialog, Dialog::MergeSplit);
        assert!(app.status.contains("Split failed"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_args_are_strict() {
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        let ok = parse_gui_args(&os(&["a.pdf", "--theme", "dark", "--locale", "fr"])).unwrap();
        assert_eq!(ok.file.as_deref(), Some(std::path::Path::new("a.pdf")));
        assert_eq!(ok.theme, Some(ThemeKind::Dark));
        assert_eq!(ok.locale.as_deref(), Some("fr"));
        // `--` lets a dash-named file open.
        let ok = parse_gui_args(&os(&["--", "-odd.pdf"])).unwrap();
        assert_eq!(ok.file.as_deref(), Some(std::path::Path::new("-odd.pdf")));
        for bad in [
            vec!["--bogus"],
            vec!["a.pdf", "b.pdf"],
            vec!["--theme"],
            vec!["--theme", "neon"],
            vec!["--theme", "dark", "--theme", "light"],
            vec!["--locale", "xx"],
            vec!["--locale"],
        ] {
            assert!(
                matches!(parse_gui_args(&os(&bad)), Err(GuiArgsError::Bad(_))),
                "accepted {bad:?}"
            );
        }
        assert_eq!(parse_gui_args(&os(&["--help"])), Err(GuiArgsError::Help));
    }

    #[test]
    fn merge_split_cli_strict_arity_and_no_partial_split() {
        let dir = std::env::temp_dir().join(format!("crabby-pdf-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("in.pdf");
        std::fs::write(&input, crabby_pdf::sample::sample_pdf()).unwrap();
        let input = input.to_string_lossy().into_owned();
        let prefix = dir.join("out").to_string_lossy().into_owned();
        // Extra argument: refused, nothing written.
        let args = vec![
            "--split-every".into(),
            input.clone(),
            prefix.clone(),
            "extra".into(),
        ];
        assert_eq!(merge_split_cli(&args), Some(1));
        assert!(!dir.join("out-1.pdf").exists());
        // Existing second output: preflight refuses before the
        // first output is written (no partial split).
        std::fs::write(dir.join("out-2.pdf"), b"planted").unwrap();
        let args = vec!["--split-every".into(), input.clone(), prefix.clone()];
        assert_eq!(merge_split_cli(&args), Some(1));
        assert!(!dir.join("out-1.pdf").exists(), "partial split written");
        assert_eq!(std::fs::read(dir.join("out-2.pdf")).unwrap(), b"planted");
        // FIFO input refuses instead of blocking (unix).
        #[cfg(unix)]
        {
            let fifo = dir.join("fifo.pdf");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());
            let args = vec![
                "--split-every".into(),
                fifo.to_string_lossy().into_owned(),
                dir.join("fifo-out").to_string_lossy().into_owned(),
            ];
            assert_eq!(merge_split_cli(&args), Some(1));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
