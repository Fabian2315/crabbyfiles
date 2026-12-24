//! Crabby Paint — lightweight raster drawing on the Crabby UI
//! engine (own platform/render/text/theme crates, no
//! frameworks, no new dependencies, no emojis: icons are drawn
//! vector shapes).
//!
//!   crabby-paint [--theme light|dark|glass] [--demo]
//!                [--open PATH] [--locale en|es|fr|de]
//!   crabby-paint --render out.png   (headless screenshot)
//! Env equivalents: CRABBY_PAINT_THEME / _RENDER. Chrome
//! locale: --locale > CRABBY_PAINT_LOCALE > CRABBY_LOCALE
//! > CRABBY_LANG > LC_ALL > LANG > en (regional tags like
//! fr_FR.UTF-8 accepted; --locale is strict, env lenient).
//! The chosen text font family persists across sessions in
//! the per-OS config dir (crabby-paint/settings.txt);
//! CRABBY_PAINT_SETTINGS=<path> relocates it and
//! CRABBY_PAINT_SETTINGS=off disables persistence. Demo and
//! render modes never read or write it.
//!
//! Layers with opacity/blend modes and paintable layer masks,
//! a text tool (click, type, Ctrl+Enter commits a retained,
//! re-editable text object on the active layer; click text to
//! select it, drag to move, double-click to re-edit, Delete
//! removes it; Enter is a new line, Esc cancels) with a
//! font picker over the system family catalog (search, live
//! preview in the chosen face, synthetic bold) and IME
//! composition (platform preedit shown underlined at the
//! entry caret with the converting clause highlighted, a
//! candidate popup where the backend supplies one, commit
//! inserts and cancel discards only the preedit),
//! rectangular selection with copy/cut/paste/crop and
//! content transforms (flip/rotate/scale/nudge and
//! eight-handle drag scaling, Shift keeps aspect, on the
//! active layer, refused rather than clipped at the
//! canvas edge), non-destructive adjustment layers (Adjust
//! panel "As layer" toggle: invert/gray/sepia/bright/
//! contrast/saturate/hue/posterize/threshold as a layer
//! over the composite
//! beneath, gated by visibility/opacity/mask, retuned by
//! clicking another kind while it is active, baked by
//! merge-down), spray,
//! linear/radial gradient and shape tools. The Brush panel
//! (toolbar / D) wires paint_ops brush dynamics (opacity,
//! velocity thinning, taper, stabilizer, spacing) plus fill
//! tolerance and gradient angle into the live stroke path.
//! Save Project writes a layered `.crabbypaint` file that
//! reopens with layers/masks/blend and editable text intact.
//! Honest limits, labelled in the window: text bold is
//! synthetic, IME composition sits at the entry caret in
//! the single chosen face (no mid-text caret, no per-glyph
//! fallback; the path/hex/font-search fields take committed
//! text only), colour-bitmap
//! fonts are omitted from the picker because they rasterize
//! empty, brush/eraser paint beneath text objects and
//! destructive adjustments do not affect them (an adjustment
//! layer above text does adjust its glyphs in the composite;
//! merge-down bakes text into pixels), every Adjust kind
//! (incl. blur/sharpen/emboss/edge/pixelate and histogram
//! auto-levels, recomputed over the composite beneath)
//! works as a non-destructive adjustment layer whose blend
//! mode, opacity and mask gate the effect, PNG/BMP
//! export flattens layers via the shared suite-ui encoder,
//! mouse pressure is 1.0 (no stylus pressure from platform).
//! Zoomed canvas pans with Space+drag, middle-drag, the
//! mouse wheel over the canvas, or the edge scrollbars that
//! appear while it overflows; Fit/New/Open recentre it.
//!
//! Keyboard / assistive tech: Tab and Shift+Tab move through
//! every control (theme, toolbar, tools, canvas, colour,
//! layers and adjustments) with a visible focus ring; arrows
//! move within roving groups (tools, colours, layers) and on
//! the canvas move the drawing cursor; Enter or Space
//! activates the focused control or applies the tool at the
//! canvas cursor. Controls register accessible
//! names/roles/states via `push_semantic`, and the semantics
//! tree is published to the AT-SPI bridge on Unix (issue #9)
//! so AT can browse roles and invoke actions. Canvas pixels
//! and text-object contents are not exposed as a text/image
//! object beyond the named canvas; not yet verified with a
//! real screen reader.

use crabby_suite_ui::chrome;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, SuiteA11y};

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_paint::canonical::{
    is_format_control, is_invisible_name_char, parse_canonical_bool, parse_canonical_f32,
    parse_canonical_hex_color, parse_canonical_u64,
};
use crabby_paint::canvas::{
    decode_to_canvas, demo_artwork, encode_bmp, harmonies, Canvas, SelectionTransform,
};
use crabby_paint::document::{Adjustment, DocHistory, Document, Selection, SelectionHandle};
use crabby_paint::encode_png_argb;
use crabby_paint::font_picker::{FontCatalog, FontPicker};
use crabby_paint::paint_ops::{
    gradient_fill, stroke_dynamic, BrushDynamics, GradientKind, Stabilizer, StrokePoint,
};
use crabby_paint::png::encode_png_rgba;
use crabby_paint::project::{decode_project, is_project, save_project_file, PROJECT_EXTENSION};
use crabby_paint::text_tool::{
    clamp_text_size, entry_from_object, make_text_object, make_text_object_ui_font, CandidateList,
    CompositionState, TextEntry, TEXT_MAX_CHARS, TEXT_SIZE_MAX, TEXT_SIZE_MIN,
};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{
    create_window, Candidates, Composition, Event, Key as PKey, Modifiers, MouseButton,
    WindowConfig,
};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tool {
    Pencil,
    Brush,
    Spray,
    Eraser,
    Fill,
    Gradient,
    Line,
    Rect,
    Rounded,
    Ellipse,
    Triangle,
    Star,
    Select,
    Picker,
    Text,
}

impl Tool {
    fn label(self) -> &'static str {
        match self {
            Tool::Pencil => "Pencil",
            Tool::Brush => "Brush",
            Tool::Spray => "Spray",
            Tool::Eraser => "Eraser",
            Tool::Fill => "Fill",
            Tool::Gradient => "Gradient",
            Tool::Line => "Line",
            Tool::Rect => "Rectangle",
            Tool::Rounded => "Rounded",
            Tool::Ellipse => "Ellipse",
            Tool::Triangle => "Triangle",
            Tool::Star => "Star",
            Tool::Select => "Select",
            Tool::Picker => "Picker",
            Tool::Text => "Text",
        }
    }
    fn label_i18n(self, lang: &str) -> &'static str {
        let key = match self {
            Tool::Pencil => "tool_pencil",
            Tool::Brush => "tool_brush",
            Tool::Spray => "tool_spray",
            Tool::Eraser => "tool_eraser",
            Tool::Fill => "tool_fill",
            Tool::Gradient => "tool_gradient",
            Tool::Line => "tool_line",
            Tool::Rect => "tool_rect",
            Tool::Rounded => "tool_rounded",
            Tool::Ellipse => "tool_ellipse",
            Tool::Triangle => "tool_triangle",
            Tool::Star => "tool_star",
            Tool::Select => "tool_select",
            Tool::Picker => "tool_picker",
            Tool::Text => "tool_text",
        };
        crabby_paint::strings::tr(lang, key)
    }
    fn is_shape(self) -> bool {
        matches!(
            self,
            Tool::Line
                | Tool::Rect
                | Tool::Rounded
                | Tool::Ellipse
                | Tool::Triangle
                | Tool::Star
                | Tool::Gradient
                | Tool::Select
        )
    }
}

const TOOLS: [Tool; 15] = [
    Tool::Pencil,
    Tool::Brush,
    Tool::Spray,
    Tool::Eraser,
    Tool::Fill,
    Tool::Gradient,
    Tool::Line,
    Tool::Rect,
    Tool::Rounded,
    Tool::Ellipse,
    Tool::Triangle,
    Tool::Star,
    Tool::Select,
    Tool::Picker,
    Tool::Text,
];

const PALETTE: [u32; 30] = [
    0xff00_0000,
    0xff3a_3a3a,
    0xff6b_7280,
    0xffb6_bec9,
    0xffe5_e7eb,
    0xffff_ffff,
    0xff7f_1d1d,
    0xffc0_392b,
    0xffe4_572e,
    0xfff0_6423,
    0xfff2_a541,
    0xfff2_c14e,
    0xff7a_4a2b,
    0xffb0_7d4f,
    0xffe3_d3ae,
    0xfff3_e5cf,
    0xffd1_66,
    0xfff7_c948,
    0xff1f_7a4d,
    0xff3e_7c4f,
    0xff7f_b069,
    0xffa7_c957,
    0xff2e_6f6a,
    0xff17_a398,
    0xff10_243e,
    0xff1d_4e89,
    0xff2e_86ab,
    0xff6f_b7d6,
    0xffbf_e3f0,
    0xff7c_3aed,
];

const SIZES: [(u32, u32); 5] = [
    (960, 640),
    (1280, 720),
    (800, 600),
    (640, 640),
    (1024, 1024),
];
const BACKGROUND: u32 = 0xffff_ffff;
/// Family rows visible in the font picker list.
const FONT_PICKER_ROWS: usize = 8;
/// Rasterized glyphs keyed by (family index or `usize::MAX`
/// for the chosen face, char, scaled size bucket), with the
/// logical advance width.
type GlyphCache = std::collections::HashMap<(usize, char, u32), (AlphaBitmap, f32)>;

/// Drag-move state for a selected text object. The pre-drag
/// document snapshot becomes the single undo step if the
/// object actually moved.
struct TextDrag {
    layer: usize,
    id: u64,
    start_x: f32,
    start_y: f32,
    obj_x: f32,
    obj_y: f32,
    snapshot: Document,
    moved: bool,
}

/// In-progress selection drag-handle scale. Preview only:
/// the document is untouched until pointer-up commits the
/// target rectangle as one undo step (Esc cancels). The
/// grab offset keeps the handle from jumping to the pointer
/// when the press lands within the hit tolerance.
struct SelectionDrag {
    handle: SelectionHandle,
    original: Selection,
    target: Selection,
    grab_dx: i32,
    grab_dy: i32,
}

/// In-progress pan of the zoomed canvas: Space+left-drag or
/// middle-drag moves the view with the pointer; dragging an
/// edge scrollbar maps the pointer along its track.
#[derive(Clone, Copy)]
enum PanDrag {
    Grab { start: Point, pan: (f32, f32) },
    HBar,
    VBar,
}

struct App {
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    a11y: SuiteA11y,
    a11y_shared: ui::A11yShared,
    status: String,
    demo: bool,
    doc: Document,
    /// Flattened composite of `doc`, refreshed after every edit;
    /// this is what the canvas area blits and export writes.
    canvas: Canvas,
    history: DocHistory,
    tool: Tool,
    color: u32,
    color2: u32,
    selection: Option<Selection>,
    /// In-progress drag-handle scale of `selection`
    /// (preview rectangle only; see `SelectionDrag`).
    selection_drag: Option<SelectionDrag>,
    clipboard: Option<Canvas>,
    spray_seed: u64,
    recent: Vec<u32>,
    brush_radius: f32,
    soft_brush: bool,
    /// Mask painting: `None` paints pixels; `Some(0)` brush
    /// strokes hide, `Some(255)` strokes reveal (layer mask).
    mask_paint: Option<u8>,
    /// Adjust panel mode: false = destructive on the active
    /// layer, true = add/retune an adjustment layer.
    adjust_as_layer: bool,
    gradient_radial: bool,
    fill_shapes: bool,
    zoom: f32, // multiplier on fit scale
    /// Pan offset (logical px) of the zoomed canvas from its
    /// centred position; clamped so an overflowing canvas
    /// always covers the viewport, and forced to zero while
    /// the canvas fits (see `clamp_pan_axis`).
    pan: (f32, f32),
    /// Space held (and not typing / activating a focused
    /// control): left-drag pans instead of drawing.
    space_held: bool,
    pan_drag: Option<PanDrag>,
    path: String,
    focus_path: bool,
    focus_hex: bool,
    hex_text: String,
    size_index: usize,
    // Pointer state (canvas coordinates).
    drawing: bool,
    last_point: Option<(f32, f32)>,
    shape_start: Option<(f32, f32)>,
    shape_end: Option<(f32, f32)>,
    cursor_canvas: Option<(i32, i32)>,
    // Last drawn canvas destination, for pointer mapping.
    canvas_dest: Rect,
    /// Visible part of the canvas card above the zoom
    /// controls. Zoomed canvas/selection rendering and
    /// pointer mapping are clipped to this rect so they
    /// never paint over (or hit through) the chrome.
    canvas_viewport: Rect,
    /// Centred (unpanned) canvas origin from the last frame;
    /// `canvas_dest` origin is this plus `pan`.
    canvas_home: Point,
    /// Edge scrollbar tracks from the last frame, present
    /// only while the zoomed canvas overflows that axis.
    pan_hbar: Option<Rect>,
    pan_vbar: Option<Rect>,
    canvas_scale: f32,
    /// Brush dynamics panel (paint_ops) + live stroke state.
    dynamics_open: bool,
    dynamics: BrushDynamics,
    stabilizer_smoothing: f32,
    fill_tolerance: u8,
    gradient_angle: f32,
    dyn_slider_rects: Vec<(Rect, usize)>,
    stroke_snapshot: Option<Canvas>,
    stroke_points: Vec<StrokePoint>,
    stroke_stabilizer: Stabilizer,
    stroke_last_time: Option<Instant>,
    stroke_raw_last: Option<(f32, f32)>,
    /// Text tool: size (canvas px), synthetic-bold toggle, the
    /// in-progress entry (not yet rasterized), and the size
    /// slider's track rect from the last frame.
    text_size: f32,
    text_bold: bool,
    text_entry: Option<TextEntry>,
    text_slider_rect: Option<Rect>,
    /// Entry-box rect from the last frame, reported to the
    /// platform as the IME text-input rect (candidate-window
    /// placement; enables text-input-v3 / XIM focus while a
    /// text entry is open). `None` outside an entry.
    ime_anchor: Option<Rect>,
    /// Font picker: chosen family (`None` = suite UI font,
    /// the pre-picker default) and its loaded face, cached so
    /// preview/commit rasterize with exactly that face. The
    /// choice persists across entries, tool switches and
    /// sessions: confirming the picker writes the family name
    /// to `settings_path`, and startup restores the name
    /// (face resolved lazily on first text entry, so launch
    /// never waits on the catalog scan; a family that is no
    /// longer installed falls back with a status message).
    text_family: Option<String>,
    text_font: Option<Font>,
    /// Settings file for the persisted font family; `None`
    /// in demo/render/tests and when persistence is off.
    settings_path: Option<PathBuf>,
    /// System family catalog, scanned lazily on first picker
    /// open (probing thousands of faces takes seconds) and
    /// cached for the session.
    font_catalog: Option<FontCatalog>,
    font_picker: FontPicker,
    font_picker_open: bool,
    /// Selected retained text object `(layer index, id)`:
    /// click selects, drag moves, double-click / Edit
    /// re-opens it, Delete removes it.
    selected_text: Option<(usize, u64)>,
    /// Text object currently being re-edited; it is excluded
    /// from the composite while the entry preview is open.
    editing_text: Option<(usize, u64)>,
    /// In-progress drag-move of a selected text object.
    text_drag: Option<TextDrag>,
    /// Last click on a text object, for double-click-to-edit
    /// (the platform layer reports no click count).
    last_text_click: Option<(Instant, (usize, u64), f32, f32)>,
    /// Embedded fallback face, loaded once for preview rows.
    embedded_font: Option<Font>,
    /// Unsaved-changes tracking: set by every history push
    /// (i.e. every undoable edit) and undo/redo, cleared by
    /// Save Project / Open / New. Export does not clear it
    /// (the layered project is still unsaved). New/Open over
    /// a dirty document need a confirming second click.
    /// Chrome language (primary subtag) from CRABBY_LANG/LANG.
    lang: String,
    dirty: bool,
    /// Pending two-step confirmation: "new", "open",
    /// "recent-file:<i>" or "overwrite:<path>".
    pending_confirm: Option<String>,
    /// Recently opened/saved file paths (persisted, cap 8).
    recent_files: Vec<String>,
    /// Image panel overlay: canvas resize, layer rename,
    /// recent files.
    image_open: bool,
    resize_w: u32,
    resize_h: u32,
    resize_centre: bool,
    rename_text: String,
    dynamics_panel_rect: Option<Rect>,
    image_panel_rect: Option<Rect>,
    layer_scroll: usize,
    focus_rename: bool,
    /// Rasterized glyphs for picker rows/sample/entry
    /// preview, keyed by (family index or `usize::MAX` for
    /// the chosen face, char, scaled size bucket).
    glyph_cache: GlyphCache,
}

/// Bound + de-control text interpolated into the status line
/// or picker chrome (family names and search queries come
/// from font files / paste / AT SetText, so they can carry
/// bidi overrides, zero-width marks and control characters
/// that would spoof the status text). UNION with
/// remy/paint-font-picker-depth: the catalog sanitizes family
/// names there; this display-side guard stays harmless.
fn status_safe(text: &str, max_chars: usize) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| {
            !c.is_control() && !is_invisible_name_char(*c) && !matches!(c, '\u{200c}' | '\u{200d}')
        })
        .take(max_chars)
        .collect();
    if text.chars().count() > max_chars {
        out.push('\u{2026}');
    }
    out
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Picker-open status: family/face counts plus what was left
/// out, so omission is never silent. UNION with
/// remy/paint-font-picker-depth: add `catalog.dropped_faces`
/// here (and in the picker footer note) alongside
/// `omitted_color_families`, e.g. "N faces dropped
/// (unreadable or over the catalog cap)".
fn font_catalog_status(families: usize, faces: usize, omitted_color: usize) -> String {
    let mut status = format!(
        "Font: {} from {}.",
        plural(families, "family", "families"),
        plural(faces, "face", "faces")
    );
    if omitted_color > 0 {
        status.push_str(&format!(
            " {} omitted (colour-bitmap only, rasterize empty).",
            plural(omitted_color, "family", "families")
        ));
    }
    status.push_str(" Type to search, arrows to browse, Enter to use.");
    status
}

/// Search status after a query edit: match count, or an
/// explicit no-match line naming the (de-controlled) query.
fn font_match_status(query: &str, matches: usize, total: usize) -> String {
    let query = query.trim();
    if query.is_empty() {
        return format!(
            "Font: {} to browse. Enter to use, Esc cancels.",
            plural(total, "family", "families")
        );
    }
    if matches == 0 {
        format!(
            "No families match \"{}\". Backspace edits the search, Esc cancels.",
            status_safe(query, 48)
        )
    } else {
        format!(
            "{} match \"{}\". Enter to use, Esc cancels.",
            plural(matches, "family", "families"),
            status_safe(query, 48)
        )
    }
}

impl App {
    fn new(kind: ThemeKind, demo: bool) -> Self {
        let mut app = Self {
            kind,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            a11y: SuiteA11y::load(),
            a11y_shared: ui::A11yShared::new(),
            status: if demo {
                "Demo artwork drawn with the canvas primitives. Pick a tool and draw.".into()
            } else {
                "Blank canvas. Pick a tool and draw; Save PNG writes the path on the right.".into()
            },
            demo,
            doc: Document::new(960, 640, BACKGROUND),
            canvas: Canvas::new(960, 640, BACKGROUND),
            history: DocHistory::default(),
            tool: Tool::Brush,
            color: 0xfff0_6423,
            color2: 0xff1d_4e89,
            selection: None,
            selection_drag: None,
            clipboard: None,
            spray_seed: 0x1234_5678_9abc_def0,
            recent: Vec::new(),
            brush_radius: 7.0,
            soft_brush: true,
            mask_paint: None,
            adjust_as_layer: false,
            gradient_radial: false,
            fill_shapes: false,
            zoom: 1.0,
            pan: (0.0, 0.0),
            space_held: false,
            pan_drag: None,
            path: "crabby-paint.png".into(),
            focus_path: false,
            focus_hex: false,
            hex_text: String::new(),
            size_index: 0,
            drawing: false,
            last_point: None,
            shape_start: None,
            shape_end: None,
            cursor_canvas: None,
            canvas_dest: Rect::ZERO,
            canvas_viewport: Rect::ZERO,
            canvas_home: Point::ZERO,
            pan_hbar: None,
            pan_vbar: None,
            canvas_scale: 1.0,
            dynamics_open: false,
            dynamics: BrushDynamics::default(),
            stabilizer_smoothing: 0.0,
            fill_tolerance: 24,
            gradient_angle: 0.0,
            dyn_slider_rects: Vec::new(),
            stroke_snapshot: None,
            stroke_points: Vec::new(),
            stroke_stabilizer: Stabilizer::new(0.0),
            stroke_last_time: None,
            stroke_raw_last: None,
            text_size: 40.0,
            text_bold: false,
            text_entry: None,
            text_slider_rect: None,
            ime_anchor: None,
            text_family: None,
            text_font: None,
            settings_path: None,
            font_catalog: None,
            font_picker: FontPicker::default(),
            font_picker_open: false,
            selected_text: None,
            editing_text: None,
            text_drag: None,
            last_text_click: None,
            embedded_font: None,
            lang: crabby_paint::strings::session_language(),
            dirty: false,
            pending_confirm: None,
            recent_files: Vec::new(),
            image_open: false,
            resize_w: 960,
            resize_h: 640,
            resize_centre: true,
            rename_text: String::new(),
            dynamics_panel_rect: None,
            image_panel_rect: None,
            layer_scroll: 0,
            focus_rename: false,
            glyph_cache: std::collections::HashMap::new(),
        };
        if demo {
            app.doc = Document::from_canvas(demo_artwork(), "Background");
            app.doc.add_layer();
            app.doc.layers[1].name = "Highlights".into();
            let layer = app.doc.active_canvas_mut();
            layer.star_shape(812, 196, 892, 276, 3.0, 0xfff7_c948, true);
            for (x0, y0, x1, y1) in [
                (790.0, 34.0, 790.0, 56.0),
                (724.0, 62.0, 740.0, 78.0),
                (856.0, 62.0, 840.0, 78.0),
                (712.0, 120.0, 734.0, 120.0),
                (868.0, 120.0, 846.0, 120.0),
            ] {
                layer.line_shape(x0, y0, x1, y1, 7.0, 0xfff7_c948);
            }
            // Seed a real layer mask on Highlights: soft hide
            // stamps fade the star's lower-left, proving masks
            // composite (Mask panel on the right edits it).
            app.doc.layers[1].add_mask(255);
            for (mx, my) in [(806.0, 262.0), (830.0, 248.0), (852.0, 262.0)] {
                app.doc.layers[1].paint_mask_stamp(mx, my, 34.0, 0, 0.85);
            }
            // Sample text as retained editable objects on
            // Highlights, through the same make-object path
            // the Text tool commits with: double-click the
            // title to re-edit it.
            let mut title = TextEntry::new(34.0, 24.0, 54.0, true, 0xff10_243e);
            title.insert("Crabby Paint");
            if let Some(obj) = make_text_object_ui_font(&title, app.doc.width, app.doc.height) {
                app.doc.add_text_object(obj);
            }
            let mut subtitle = TextEntry::new(37.0, 92.0, 25.0, false, 0xff1d_4e89);
            subtitle.insert("editable text: double-click to re-edit, drag to move");
            if let Some(obj) = make_text_object_ui_font(&subtitle, app.doc.width, app.doc.height) {
                app.doc.add_text_object(obj);
            }
            app.selection = Some(Selection::from_corners(388, 468, 604, 606));
            app.status =
                "Demo: title is editable text on Highlights (Text tool, T: double-click to re-edit); the layer also carries a mask."
                    .into();
        }
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        // While a text object is being re-edited its old glyphs
        // are hidden; the entry preview replaces them. Export
        // uses plain flatten (see save_path).
        self.canvas = self.doc.flatten_excluding(self.editing_text);
    }

    fn set_color(&mut self, color: u32) {
        self.color = color;
        self.recent.retain(|c| *c != color);
        self.recent.insert(0, color);
        self.recent.truncate(8);
    }

    fn to_canvas(&self, pt: Point) -> Option<(f32, f32)> {
        if !self.canvas_viewport.contains(pt)
            || !self.canvas_dest.contains(pt)
            || self.canvas_scale <= 0.0
        {
            return None;
        }
        Some((
            (pt.x - self.canvas_dest.x()) / self.canvas_scale,
            (pt.y - self.canvas_dest.y()) / self.canvas_scale,
        ))
    }

    /// Re-clamp `pan` against the last frame's geometry and
    /// move `canvas_dest` with it, so pointer mapping is
    /// consistent even before the next draw.
    fn clamp_pan(&mut self) {
        self.pan = (
            clamp_pan_axis(
                self.pan.0,
                self.canvas_home.x,
                self.canvas_dest.width(),
                self.canvas_viewport.x(),
                self.canvas_viewport.width(),
            ),
            clamp_pan_axis(
                self.pan.1,
                self.canvas_home.y,
                self.canvas_dest.height(),
                self.canvas_viewport.y(),
                self.canvas_viewport.height(),
            ),
        );
        self.canvas_dest = Rect::new(
            self.canvas_home.x + self.pan.0,
            self.canvas_home.y + self.pan.1,
            self.canvas_dest.width(),
            self.canvas_dest.height(),
        );
    }

    fn pan_by(&mut self, dx: f32, dy: f32) {
        self.pan.0 += dx;
        self.pan.1 += dy;
        self.clamp_pan();
    }

    fn reset_view(&mut self) {
        self.zoom = 1.0;
        self.pan = (0.0, 0.0);
        self.pan_drag = None;
    }

    /// Mouse wheel over the canvas viewport pans the zoomed
    /// view (positive delta_y scrolls down: content moves
    /// up). Returns false outside the viewport / modal, so
    /// the caller can leave other wheel uses alone.
    fn wheel_pan(&mut self, pt: Point, delta_x: f32, delta_y: f32) -> bool {
        if self.font_picker_open || !self.canvas_viewport.contains(pt) {
            return false;
        }
        const LINE_PX: f32 = 48.0;
        self.pan_by(-delta_x * LINE_PX, -delta_y * LINE_PX);
        true
    }

    /// Scrollbar drag: pointer fraction along the track maps
    /// to the same fraction of the pan range on that axis.
    fn pan_scrollbar_to(&mut self, vertical: bool, pt: Point) {
        let (track, home, dest_len, vp_origin, vp_len) = if vertical {
            (
                self.pan_vbar,
                self.canvas_home.y,
                self.canvas_dest.height(),
                self.canvas_viewport.y(),
                self.canvas_viewport.height(),
            )
        } else {
            (
                self.pan_hbar,
                self.canvas_home.x,
                self.canvas_dest.width(),
                self.canvas_viewport.x(),
                self.canvas_viewport.width(),
            )
        };
        let Some(track) = track else { return };
        let overflow = dest_len - vp_len;
        if overflow <= 0.0 {
            return;
        }
        // Thumb fraction/pos mirror draw_scrollbar: pos 0 =
        // canvas start edge at the viewport start edge.
        let frac = (vp_len / dest_len).clamp(0.05, 1.0);
        let (along, track_len) = if vertical {
            (pt.y - track.y(), track.height())
        } else {
            (pt.x - track.x(), track.width())
        };
        let thumb = (track_len * frac).max(28.0);
        let pos = ((along - thumb / 2.0) / (track_len - thumb).max(1.0)).clamp(0.0, 1.0);
        let pan = (vp_origin - home) - pos * overflow;
        if vertical {
            self.pan.1 = pan;
        } else {
            self.pan.0 = pan;
        }
        self.clamp_pan();
    }

    /// True when any dynamics control differs from the plain
    /// fixed brush, so Brush/Pencil take the stroke_dynamic path.
    fn dynamics_active(&self) -> bool {
        let d = &self.dynamics;
        d.opacity < 0.999
            || d.velocity_thinning > 0.001
            || d.taper_in > 0.001
            || d.taper_out > 0.001
            || self.stabilizer_smoothing > 0.001
    }

    fn apply_dynamics_preset(&mut self, name: &str) {
        let mut d = BrushDynamics::default();
        match name {
            "ink" => {
                d.velocity_thinning = 0.7;
                d.taper_in = 0.18;
                d.taper_out = 0.25;
                d.spacing = 0.18;
                self.stabilizer_smoothing = 0.45;
            }
            "marker" => {
                d.opacity = 0.55;
                d.velocity_thinning = 0.25;
                d.spacing = 0.35;
                self.stabilizer_smoothing = 0.2;
            }
            "calligraphy" => {
                d.velocity_thinning = 0.9;
                d.taper_in = 0.3;
                d.taper_out = 0.4;
                d.spacing = 0.12;
                self.stabilizer_smoothing = 0.65;
            }
            _ => {
                self.stabilizer_smoothing = 0.0;
            }
        }
        self.dynamics = d;
        self.status = format!(
            "Brush preset: {} (velocity/taper/stabilizer live; mouse pressure 1.0)",
            match name {
                "ink" => "Ink",
                "marker" => "Marker",
                "calligraphy" => "Calligraphy",
                _ => "Plain",
            }
        );
    }

    /// Slider rows of the Brush panel: (label, value, min, max).
    fn dynamics_sliders(&self) -> [(&'static str, f32, f32, f32); 8] {
        let tr = |key: &str| crabby_paint::strings::tr(&self.lang, key);
        [
            (tr("opacity"), self.dynamics.opacity, 0.05, 1.0),
            (
                tr("velocity_thin"),
                self.dynamics.velocity_thinning,
                0.0,
                1.0,
            ),
            (tr("taper_in"), self.dynamics.taper_in, 0.0, 0.5),
            (tr("taper_out"), self.dynamics.taper_out, 0.0, 0.5),
            (tr("stabilizer"), self.stabilizer_smoothing, 0.0, 0.9),
            (tr("spacing"), self.dynamics.spacing, 0.05, 0.8),
            (tr("fill_tolerance"), self.fill_tolerance as f32, 0.0, 96.0),
            (tr("gradient_angle"), self.gradient_angle, 0.0, 360.0),
        ]
    }

    fn set_dynamics_slider(&mut self, index: usize, frac: f32) {
        if index >= 8 || !frac.is_finite() {
            return;
        }
        let (_, _, min, max) = self.dynamics_sliders()[index];
        let value = min + frac.clamp(0.0, 1.0) * (max - min);
        match index {
            0 => self.dynamics.opacity = value,
            1 => self.dynamics.velocity_thinning = value,
            2 => self.dynamics.taper_in = value,
            3 => self.dynamics.taper_out = value,
            4 => self.stabilizer_smoothing = value,
            5 => self.dynamics.spacing = value,
            6 => self.fill_tolerance = value.round() as u8,
            _ => self.gradient_angle = value,
        }
        let (label, shown, _, _) = self.dynamics_sliders()[index];
        self.status = if index >= 6 {
            format!("{label}: {shown:.0}")
        } else {
            format!("{label}: {:.0}%", shown * 100.0)
        };
    }

    /// Re-render the in-progress dynamic stroke from its snapshot
    /// so taper/velocity see the whole arc, not one segment.
    fn render_dynamic_stroke(&mut self) {
        let Some(snapshot) = self.stroke_snapshot.clone() else {
            return;
        };
        let mut dynamics = self.dynamics;
        dynamics.radius = if self.tool == Tool::Pencil {
            1.6
        } else {
            self.brush_radius
        };
        dynamics.hardness = if self.soft_brush { 0.25 } else { 0.95 };
        let color = self.color;
        let points = self.stroke_points.clone();
        let canvas = self.doc.active_canvas_mut();
        *canvas = snapshot;
        stroke_dynamic(canvas, &points, color, dynamics);
        self.refresh();
    }

    fn begin_dynamic_stroke(&mut self, cx: f32, cy: f32) {
        self.stroke_snapshot = Some(self.doc.active_canvas().clone());
        self.stroke_stabilizer = Stabilizer::new(self.stabilizer_smoothing);
        let (sx, sy) = self.stroke_stabilizer.push(cx, cy);
        self.stroke_points = vec![StrokePoint::new(sx, sy)];
        self.stroke_last_time = Some(Instant::now());
        self.stroke_raw_last = Some((cx, cy));
        self.render_dynamic_stroke();
    }

    fn extend_dynamic_stroke(&mut self, cx: f32, cy: f32) {
        let now = Instant::now();
        let dt = self
            .stroke_last_time
            .map(|t| now.duration_since(t).as_secs_f32() * 1000.0)
            .unwrap_or(0.0);
        self.stroke_last_time = Some(now);
        self.stroke_raw_last = Some((cx, cy));
        let (sx, sy) = self.stroke_stabilizer.push(cx, cy);
        self.stroke_points
            .push(StrokePoint::with_pressure(sx, sy, 1.0, dt));
        self.render_dynamic_stroke();
    }

    fn finish_dynamic_stroke(&mut self) {
        if self.stroke_snapshot.is_none() {
            return;
        }
        if let Some((cx, cy)) = self.stroke_raw_last {
            for (sx, sy) in self.stroke_stabilizer.finish(cx, cy) {
                self.stroke_points.push(StrokePoint::new(sx, sy));
            }
            self.render_dynamic_stroke();
        }
        self.stroke_snapshot = None;
        self.stroke_points.clear();
        self.stroke_last_time = None;
        self.stroke_raw_last = None;
    }

    /// Start a new in-canvas text entry at a canvas point.
    /// Any previous entry is committed first, like clicking
    /// away in classic Paint; false means that commit failed
    /// and the old entry is still open.
    fn start_text_entry(&mut self, cx: f32, cy: f32) -> bool {
        if self.text_entry.is_some() && !self.commit_text_entry() {
            return false;
        }
        if self.doc.active_layer().is_adjustment() {
            self.status =
                "Adjustment layers hold no text. Select a pixel layer to add text.".into();
            return false;
        }
        self.focus_path = false;
        self.focus_hex = false;
        self.selected_text = None;
        self.editing_text = None;
        // A family restored from settings has no face loaded
        // yet (startup must not scan the catalog); resolve it
        // now so preview/commit use the real face, and say so
        // when it is no longer installed.
        let mut note = String::new();
        if self.text_font.is_none() {
            if let Some(family) = self.text_family.clone() {
                match self.resolve_text_family(&family) {
                    Some(true) => {
                        note = format!(
                            "{family} is not installed here, using {} instead. ",
                            self.text_family_label()
                        );
                    }
                    None => {
                        note = "No font could be loaded; using the UI font. ".into();
                        self.text_family = None;
                    }
                    Some(false) => {}
                }
            }
        }
        let mut entry = TextEntry::new(cx, cy, self.text_size, self.text_bold, self.color);
        entry.family = self.text_family.clone().unwrap_or_default();
        self.text_entry = Some(entry);
        self.status = format!(
            "{note}Text: type, Enter = new line, Ctrl+Enter commits editable text, Esc cancels."
        );
        true
    }

    /// Resolve `family` to a loaded face in `text_font`
    /// (empty family = UI font). Returns `Some(fell_back)` on
    /// success — true when the requested family could not be
    /// loaded and a fallback face is in use, so the status
    /// line can say so — or `None` when no font loads at all.
    /// Scanning the catalog happens at most once per session.
    fn resolve_text_family(&mut self, family: &str) -> Option<bool> {
        if family.is_empty() {
            self.text_family = None;
            self.text_font = None;
            return Some(false);
        }
        if self.text_family.as_deref() == Some(family) && self.text_font.is_some() {
            return Some(false);
        }
        self.ensure_font_catalog();
        let catalog = self.font_catalog.as_ref()?;
        let resolved = catalog.resolve(Some(family))?;
        let fell_back = resolved.fell_back;
        self.text_family = Some(resolved.family);
        self.text_font = Some(resolved.font);
        self.glyph_cache.retain(|(key, _, _), _| *key != usize::MAX);
        Some(fell_back)
    }

    /// Re-open an existing text object for editing
    /// (double-click / Edit button / Enter on a selection):
    /// the entry carries its content and style, the controls
    /// adopt its size/bold/colour/family, and the object is
    /// hidden from the composite until commit/cancel.
    fn start_edit_text(&mut self, layer: usize, id: u64) -> bool {
        if self.text_entry.is_some() && !self.commit_text_entry() {
            return false;
        }
        let Some(obj) = self.doc.text_object(layer, id).cloned() else {
            return false;
        };
        self.doc.active = layer;
        self.selected_text = Some((layer, id));
        self.text_size = clamp_text_size(obj.size);
        self.text_bold = obj.bold;
        self.color = obj.color;
        let fell_back = self.resolve_text_family(&obj.family);
        self.editing_text = Some((layer, id));
        self.text_entry = Some(entry_from_object(&obj));
        self.focus_path = false;
        self.focus_hex = false;
        self.refresh();
        self.status = match fell_back {
            Some(true) => format!(
                "Editing text on {}: {} is not installed here, preview uses {}; Ctrl+Enter commits, Esc cancels.",
                self.doc.layers[layer].name,
                obj.family,
                self.text_family_label()
            ),
            _ => format!(
                "Editing text on {}: Ctrl+Enter commits, Esc cancels, empty text deletes it.",
                self.doc.layers[layer].name
            ),
        };
        true
    }

    /// Commit the in-progress entry as a retained text object
    /// (new, or replacing the object being re-edited) as one
    /// undo step. Size/bold/colour/family are read live from
    /// the controls. A blank new entry commits nothing and
    /// adds no undo step; blanking an existing object deletes
    /// it (undoable). A render failure keeps the entry open.
    fn commit_text_entry(&mut self) -> bool {
        let Some(mut entry) = self.text_entry.clone() else {
            return false;
        };
        // Clicking away / Ctrl+Enter mid-composition commits
        // the committed text only; the unconverted preedit is
        // discarded, never baked into the object.
        let discarded_preedit = entry.cancel_composition();
        let editing = self.editing_text;
        if entry.is_blank() {
            self.text_entry = None;
            self.editing_text = None;
            if let Some((layer, id)) = editing {
                self.dirty = true;
                self.history.push(&self.doc);
                self.doc.remove_text_object(layer, id);
                self.selected_text = None;
                self.refresh();
                self.status = "Text deleted (undoable).".into();
                return true;
            }
            self.refresh();
            self.status = "Empty text discarded; nothing committed.".into();
            return true;
        }
        entry.size = self.text_size;
        entry.bold = self.text_bold;
        entry.color = self.color;
        entry.family = self.text_family.clone().unwrap_or_default();
        // Render from the model first: only a successful
        // render earns an undo step.
        let fell_back = match self.resolve_text_family(&entry.family.clone()) {
            Some(f) => f,
            None => {
                self.status = "No font could be loaded; text entry kept open.".into();
                return false;
            }
        };
        entry.family = self.text_family.clone().unwrap_or_default();
        let object = match &self.text_font {
            Some(font) => make_text_object(&entry, font, self.doc.width, self.doc.height),
            None => make_text_object_ui_font(&entry, self.doc.width, self.doc.height),
        };
        let Some(object) = object else {
            self.status =
                "Text could not be rendered (off-canvas?); entry kept open, Esc cancels.".into();
            return false;
        };
        self.dirty = true;
        self.history.push(&self.doc);
        let (layer, id) = match editing {
            Some((layer, id)) if self.doc.replace_text_object(layer, id, object.clone()) => {
                (layer, id)
            }
            // New text, or the edited object vanished under us
            // (layer deleted mid-edit): land on the active layer.
            _ => {
                let layer = self.doc.active;
                match self.doc.add_text_object(object) {
                    Some(id) => (layer, id),
                    None => {
                        self.history.undo(&mut self.doc);
                        self.refresh();
                        self.status = "Text could not be stored; entry kept open.".into();
                        return false;
                    }
                }
            }
        };
        self.text_entry = None;
        self.editing_text = None;
        self.selected_text = Some((layer, id));
        self.refresh();
        let layer_name = self.doc.layers[layer].name.clone();
        self.status = if fell_back {
            format!(
                "Editable text saved on {layer_name} in {} (requested family unavailable). Double-click to re-edit, drag to move.",
                self.text_family_label()
            )
        } else {
            match &self.text_family {
                Some(family) => format!(
                    "Editable text saved on {layer_name} in {family}. Double-click to re-edit, drag to move, Delete removes."
                ),
                None => format!(
                    "Editable text saved on {layer_name}. Double-click to re-edit, drag to move, Delete removes."
                ),
            }
        };
        if discarded_preedit {
            self.status
                .push_str(" Uncommitted IME preedit was discarded.");
        }
        true
    }

    /// Discard the in-progress entry. A re-edited object
    /// reappears unchanged; a new entry was never stored.
    fn cancel_text_entry(&mut self) -> bool {
        if self.text_entry.take().is_some() {
            let was_editing = self.editing_text.take().is_some();
            self.refresh();
            self.status = if was_editing {
                "Text edit cancelled; original text restored.".into()
            } else {
                "Text entry cancelled; canvas unchanged.".into()
            };
            true
        } else {
            false
        }
    }

    /// Platform IME preedit event. Only the canvas text
    /// entry composes; with no entry open (or the font
    /// picker up) the composition is dropped, so a stale
    /// preedit can never appear in a later entry. The
    /// commit itself arrives separately as text input.
    fn handle_preedit(&mut self, composition: Option<Composition>) {
        if self.font_picker_open {
            return;
        }
        let Some(entry) = &mut self.text_entry else {
            return;
        };
        let was_composing = entry.is_composing();
        let next = composition
            .map(|c| CompositionState::new(&c.text, c.cursor, c.selection, TEXT_MAX_CHARS));
        entry.set_composition(next);
        if entry.is_composing() && !was_composing {
            self.status =
                "IME composing: preedit is underlined; commit inserts it, Esc cancels the composition only."
                    .into();
        }
    }

    /// Platform IME candidate list (Windows IMM supplies
    /// one; other IMEs draw their own candidate window and
    /// never send this). Rendered as a popup under the
    /// entry box; selection is the IME's, not clickable.
    fn handle_candidates(&mut self, candidates: Option<Candidates>) {
        if self.font_picker_open {
            return;
        }
        let Some(entry) = &mut self.text_entry else {
            return;
        };
        entry.set_candidates(
            candidates.map(|c| CandidateList::new(c.items, c.selected, c.page_start, c.page_size)),
        );
    }

    /// Wayland `delete_surrounding_text` from the IME.
    fn handle_delete_surrounding(&mut self, before: u32, after: u32) {
        if let Some(entry) = &mut self.text_entry {
            entry.delete_surrounding(before, after);
        }
    }

    /// Committed text input (keyboard or IME commit),
    /// routed to whichever field owns typing. An IME commit
    /// into the text entry clears the preedit in the same
    /// step, whatever order the backend sends the clear in.
    fn handle_text_input(&mut self, s: &str) {
        if self.font_picker_open {
            // Typed text searches the family list.
            let mut query = self.font_picker.query.clone();
            for c in s.chars() {
                if !c.is_control() && !is_format_control(c) && query.chars().count() < 48 {
                    query.push(c);
                }
            }
            self.set_font_query(query);
        } else if let Some(entry) = &mut self.text_entry {
            entry.commit_text(s);
        } else if self.focus_rename {
            for c in s.chars() {
                if !c.is_control() && !is_invisible_name_char(c) && self.rename_text.len() < 256 {
                    self.rename_text.push(c);
                }
            }
        } else if self.focus_path {
            for c in s.chars() {
                if !c.is_control() && !is_format_control(c) && self.path.len() < 240 {
                    self.path.push(c);
                }
            }
        } else if self.focus_hex {
            for c in s.chars() {
                if (c.is_ascii_hexdigit() || c == '#') && self.hex_text.len() < 7 {
                    self.hex_text.push(c);
                }
            }
        }
    }

    /// True while the text entry has an IME composition in
    /// progress (the IME owns Enter/Backspace then).
    fn is_composing(&self) -> bool {
        self.text_entry.as_ref().is_some_and(|e| e.is_composing())
    }

    /// Delete the selected text object (Delete key / panel
    /// button), one undo step.
    fn delete_selected_text(&mut self) -> bool {
        if self.text_entry.is_some() {
            return false;
        }
        let Some((layer, id)) = self.selected_text else {
            return false;
        };
        self.dirty = true;
        self.history.push(&self.doc);
        if self.doc.remove_text_object(layer, id).is_none() {
            self.history.undo(&mut self.doc);
            self.selected_text = None;
            return false;
        }
        self.selected_text = None;
        self.refresh();
        self.status = "Text deleted (undoable).".into();
        true
    }

    fn set_text_size_frac(&mut self, frac: f32) {
        self.text_size =
            clamp_text_size(TEXT_SIZE_MIN + frac.clamp(0.0, 1.0) * (TEXT_SIZE_MAX - TEXT_SIZE_MIN));
        self.status = format!("Text size: {:.0} px", self.text_size);
    }

    /// Label for the font button: the chosen family, or the
    /// pre-picker default.
    fn text_family_label(&self) -> &str {
        self.text_family.as_deref().unwrap_or("UI font")
    }

    /// Scan the system catalog once, on first picker open.
    fn ensure_font_catalog(&mut self) {
        if self.font_catalog.is_none() {
            let catalog = FontCatalog::system();
            self.font_picker.selected = self
                .text_family
                .as_deref()
                .and_then(|name| catalog.find(name))
                .unwrap_or_else(|| catalog.default_family());
            self.font_catalog = Some(catalog);
        }
    }

    /// True when the highlighted family is among the current
    /// search matches. False covers the no-match search (the
    /// model keeps a stale selection there) and, after union
    /// with remy/paint-font-picker-depth, its NO_SELECTION
    /// sentinel — either way Enter must not confirm a family
    /// the user cannot see in the list.
    fn font_picker_has_match(&self) -> bool {
        self.font_catalog.as_ref().is_some_and(|catalog| {
            self.font_picker
                .visible(catalog.families())
                .contains(&self.font_picker.selected)
        })
    }

    /// Set the picker search query (typing, Backspace, AT
    /// SetText) and report the match count honestly. Query is
    /// capped so a pasted/AT-supplied string cannot grow the
    /// status line or the search field without bound.
    fn set_font_query(&mut self, query: String) {
        let query: String = query.chars().take(128).collect();
        if let Some(catalog) = &self.font_catalog {
            let families = catalog.families().to_vec();
            self.font_picker.set_query(&families, query);
            let matches = self.font_picker.visible(&families).len();
            self.status = font_match_status(&self.font_picker.query, matches, families.len());
        } else {
            self.font_picker.query = query;
        }
    }

    fn open_font_picker(&mut self) {
        self.ensure_font_catalog();
        if let Some(catalog) = &self.font_catalog {
            self.font_picker.query.clear();
            self.font_picker.selected = self
                .text_family
                .as_deref()
                .and_then(|name| catalog.find(name))
                .unwrap_or_else(|| catalog.default_family());
            let families = catalog.families();
            self.font_picker.ensure_visible(families, FONT_PICKER_ROWS);
            self.status = font_catalog_status(
                families.len(),
                catalog.face_total,
                catalog.omitted_color_families,
            );
        }
        self.font_picker_open = true;
    }

    /// Confirm (`true`) or cancel the picker. Confirm loads
    /// the chosen face and caches it for preview/commit; a
    /// face that fails to load falls back to the UI font and
    /// the status line says so rather than mislabelling.
    fn close_font_picker(&mut self, confirm: bool) {
        if !confirm {
            self.font_picker_open = false;
            self.status = format!("Font unchanged: {}.", self.text_family_label());
            return;
        }
        // No matching family (or a stale selection outside the
        // matches): confirming would silently apply a hidden
        // family, and closing silently would look like the
        // keypress was swallowed. Stay open and say so.
        if !self.font_picker_has_match() {
            let query = self.font_picker.query.trim().to_string();
            self.status = if query.is_empty() {
                format!(
                    "No family is selected; font unchanged: {}. Esc cancels.",
                    self.text_family_label()
                )
            } else {
                format!(
                    "No families match \"{}\"; font unchanged: {}. Backspace edits the search, Esc cancels.",
                    status_safe(&query, 48),
                    self.text_family_label()
                )
            };
            return;
        }
        self.font_picker_open = false;
        let Some(catalog) = &self.font_catalog else {
            self.status = format!(
                "Font catalog unavailable; font unchanged: {}.",
                self.text_family_label()
            );
            return;
        };
        let Some(family) = catalog.families().get(self.font_picker.selected) else {
            self.status = format!(
                "Selected family is no longer in the catalog; font unchanged: {}.",
                self.text_family_label()
            );
            return;
        };
        let requested = family.name.clone();
        match catalog.resolve(Some(&requested)) {
            Some(resolved) => {
                self.text_family = Some(resolved.family.clone());
                self.text_font = Some(resolved.font);
                self.glyph_cache.retain(|(key, _, _), _| *key != usize::MAX);
                self.status = if resolved.fell_back {
                    format!(
                        "{} could not be loaded; using {} instead.",
                        status_safe(&requested, 64),
                        status_safe(&resolved.family, 64)
                    )
                } else {
                    format!(
                        "Font: {}. Preview and commit use this face; bold is synthetic.",
                        status_safe(&resolved.family, 64)
                    )
                };
                // Persist the explicit choice for next session;
                // a failed write is reported, not hidden.
                if let Some(path) = self.settings_path.clone() {
                    if let Err(e) = save_settings(&path, &resolved.family) {
                        self.status.push_str(&format!(
                            " (Could not save the font choice for next time: {e}.)"
                        ));
                    }
                }
            }
            None => {
                self.status = format!(
                    "No font could be loaded; font unchanged: {}.",
                    self.text_family_label()
                );
            }
        }
    }

    /// Middle-drag pans from anywhere on the canvas viewport.
    fn pan_pointer_down(&mut self, pt: Point) {
        if self.font_picker_open || !self.canvas_viewport.contains(pt) {
            return;
        }
        self.a11y.pointer_focus("canvas");
        self.pan_drag = Some(PanDrag::Grab {
            start: pt,
            pan: self.pan,
        });
    }

    fn pointer_down(&mut self, pt: Point) {
        // The font picker is modal: clicks land on its
        // controls or nowhere (never through to the canvas).
        if self.font_picker_open {
            if let Some(id) = self.hits.hit(pt).map(str::to_string) {
                if id.starts_with("font") {
                    self.a11y.pointer_focus(&id);
                    self.activate(&id);
                }
            }
            return;
        }
        // Edge scrollbars sit over the canvas: they win over
        // drawing (and over Space-pan, which they refine).
        if let Some(track) = self.pan_vbar {
            if track.inflate(4.0).contains(pt) {
                self.a11y.pointer_focus("pan-v");
                self.pan_drag = Some(PanDrag::VBar);
                self.pan_scrollbar_to(true, pt);
                return;
            }
        }
        if let Some(track) = self.pan_hbar {
            if track.inflate(4.0).contains(pt) {
                self.a11y.pointer_focus("pan-h");
                self.pan_drag = Some(PanDrag::HBar);
                self.pan_scrollbar_to(false, pt);
                return;
            }
        }
        // Space+drag pans the zoomed canvas instead of drawing.
        if self.space_held && self.canvas_viewport.contains(pt) {
            self.a11y.pointer_focus("canvas");
            self.pan_drag = Some(PanDrag::Grab {
                start: pt,
                pan: self.pan,
            });
            return;
        }
        // Brush panel sliders sit over the canvas: they win.
        if self.dynamics_open {
            for (rect, index) in self.dyn_slider_rects.clone() {
                let hit = Rect::new(rect.x() - 6.0, rect.y() - 10.0, rect.width() + 12.0, 26.0);
                if hit.contains(pt) {
                    let frac = (pt.x - rect.x()) / rect.width();
                    self.a11y.pointer_focus(&format!("dyn-slider:{index}"));
                    self.set_dynamics_slider(index, frac);
                    return;
                }
            }
        }
        // Text size slider sits in the tools panel: it wins
        // over the canvas hit test below.
        if self.tool == Tool::Text {
            if let Some(rect) = self.text_slider_rect {
                let hit = Rect::new(rect.x() - 6.0, rect.y() - 10.0, rect.width() + 12.0, 26.0);
                if hit.contains(pt) {
                    self.a11y.pointer_focus("text-size-slider");
                    self.set_text_size_frac((pt.x - rect.x()) / rect.width());
                    return;
                }
            }
        }
        for panel in [self.dynamics_panel_rect, self.image_panel_rect]
            .into_iter()
            .flatten()
        {
            if panel.contains(pt) {
                if let Some(id) = self.hits.hit(pt).map(str::to_string) {
                    if id != "canvas" {
                        self.a11y.pointer_focus(&id);
                        self.activate(&id);
                    }
                }
                return;
            }
        }
        if let Some((cx, cy)) = self.to_canvas(pt) {
            // Adjustment layers hold no pixels: painting tools
            // refuse honestly instead of painting a placeholder
            // nobody sees. Mask painting still works (the mask
            // gates the effect), as do Select/Picker/Text
            // hit-testing of layers beneath.
            if self.doc.active_layer().is_adjustment()
                && self.mask_paint.is_none()
                && !matches!(self.tool, Tool::Select | Tool::Picker | Tool::Text)
            {
                self.status = format!(
                    "{} is an adjustment layer: paint its mask (M), tune it in Adjust, or select a pixel layer to draw.",
                    self.doc.active_layer().name
                );
                return;
            }
            self.a11y.pointer_focus("canvas");
            self.focus_path = false;
            self.focus_hex = false;
            match self.tool {
                Tool::Text => {
                    // Clicking existing text selects it (drag
                    // moves it, a second click within 450 ms
                    // re-edits it); clicking empty canvas
                    // starts a new entry. An open entry commits
                    // first either way.
                    if self.text_entry.is_some() && !self.commit_text_entry() {
                        return;
                    }
                    match self.doc.find_text_at(cx, cy) {
                        Some((layer, id)) => {
                            let now = Instant::now();
                            let double = self.last_text_click.is_some_and(|(t, hit, lx, ly)| {
                                hit == (layer, id)
                                    && now.duration_since(t) < Duration::from_millis(450)
                                    && (cx - lx).abs() < 8.0
                                    && (cy - ly).abs() < 8.0
                            });
                            if double {
                                self.last_text_click = None;
                                self.start_edit_text(layer, id);
                            } else {
                                self.last_text_click = Some((now, (layer, id), cx, cy));
                                self.selected_text = Some((layer, id));
                                self.doc.active = layer;
                                if let Some(obj) = self.doc.text_object(layer, id) {
                                    self.text_drag = Some(TextDrag {
                                        layer,
                                        id,
                                        start_x: cx,
                                        start_y: cy,
                                        obj_x: obj.x,
                                        obj_y: obj.y,
                                        snapshot: self.doc.clone(),
                                        moved: false,
                                    });
                                }
                                self.status = format!(
                                    "Text selected on {}. Drag to move, double-click to re-edit, Delete removes.",
                                    self.doc.layers[layer].name
                                );
                            }
                        }
                        None => {
                            self.last_text_click = None;
                            self.start_text_entry(cx, cy);
                        }
                    }
                }
                Tool::Picker => {
                    if let Some(px) = self.canvas.get(cx as i32, cy as i32) {
                        self.set_color(px | 0xff00_0000);
                        self.status = format!("Picked #{:06x}.", px & 0xffffff);
                    }
                }
                Tool::Fill => {
                    self.dirty = true;
                    self.history.push(&self.doc);
                    let color = self.color;
                    let changed = self.doc.active_canvas_mut().flood_fill(
                        cx as i32,
                        cy as i32,
                        color,
                        self.fill_tolerance,
                    );
                    self.refresh();
                    self.status = format!("Filled {changed} pixels on the active layer.");
                }
                Tool::Pencil | Tool::Brush | Tool::Spray | Tool::Eraser => {
                    self.dirty = true;
                    self.history.push(&self.doc);
                    self.drawing = true;
                    self.last_point = Some((cx, cy));
                    if self.mask_paint.is_none()
                        && matches!(self.tool, Tool::Pencil | Tool::Brush)
                        && self.dynamics_active()
                    {
                        self.begin_dynamic_stroke(cx, cy);
                    } else {
                        self.stamp_at(cx, cy);
                        self.refresh();
                    }
                }
                Tool::Select => {
                    // A press on a selection handle starts a
                    // drag-handle scale (preview only, commit
                    // on release); anywhere else starts a new
                    // marquee selection, as before. Tolerance
                    // is in screen pixels so handles stay
                    // grabbable at any zoom.
                    let tol = (5.0 / self.canvas_scale.max(0.01)).ceil() as i32;
                    let grabbed = self.selection.and_then(|sel| {
                        SelectionHandle::hit_test(sel, cx as i32, cy as i32, tol)
                            .map(|handle| (sel, handle))
                    });
                    match grabbed {
                        Some((sel, handle)) => {
                            let (hx, hy) = handle.position(sel);
                            self.selection_drag = Some(SelectionDrag {
                                handle,
                                original: sel,
                                target: sel,
                                grab_dx: cx as i32 - hx,
                                grab_dy: cy as i32 - hy,
                            });
                            self.status = format!(
                                "Scaling selection {} x {} px: drag, Shift keeps aspect, Esc cancels.",
                                sel.width, sel.height
                            );
                        }
                        None => {
                            self.drawing = true;
                            self.shape_start = Some((cx, cy));
                            self.shape_end = Some((cx, cy));
                        }
                    }
                }
                Tool::Line
                | Tool::Rect
                | Tool::Rounded
                | Tool::Ellipse
                | Tool::Triangle
                | Tool::Star
                | Tool::Gradient => {
                    self.drawing = true;
                    self.shape_start = Some((cx, cy));
                    self.shape_end = Some((cx, cy));
                }
            }
            return;
        }
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            self.focus_path = false;
            self.focus_hex = false;
            return;
        };
        self.a11y.pointer_focus(&id);
        self.activate(&id);
    }

    fn stamp_at(&mut self, cx: f32, cy: f32) {
        if let Some(value) = self.mask_paint {
            let radius = self.brush_radius;
            self.doc
                .active_layer_mut()
                .paint_mask_stamp(cx, cy, radius, value, 0.55);
            return;
        }
        let (tool, color, radius, soft) =
            (self.tool, self.color, self.brush_radius, self.soft_brush);
        let on_background = self.doc.active == 0;
        match tool {
            Tool::Pencil => self.doc.active_canvas_mut().stamp(cx, cy, 1.2, color, 1.0),
            Tool::Spray => {
                let density = (radius * 2.2) as u32 + 8;
                let mut seed = self.spray_seed;
                self.doc
                    .active_canvas_mut()
                    .spray(cx, cy, radius * 1.6, color, density, &mut seed);
                self.spray_seed = seed;
            }
            Tool::Eraser => {
                if on_background {
                    self.doc
                        .active_canvas_mut()
                        .stamp(cx, cy, radius, BACKGROUND, 1.0);
                } else {
                    // Upper layers erase to real transparency.
                    self.doc
                        .active_canvas_mut()
                        .erase_stamp(cx, cy, radius, 1.0);
                }
            }
            _ => self.doc.active_canvas_mut().stamp(
                cx,
                cy,
                radius,
                color,
                if soft { 0.25 } else { 0.95 },
            ),
        }
    }

    fn pointer_move(&mut self, pt: Point, modifiers: Modifiers) {
        self.hover = pt;
        if let Some(drag) = self.pan_drag {
            match drag {
                PanDrag::Grab { start, pan } => {
                    self.pan = (pan.0 + pt.x - start.x, pan.1 + pt.y - start.y);
                    self.clamp_pan();
                }
                PanDrag::HBar => self.pan_scrollbar_to(false, pt),
                PanDrag::VBar => self.pan_scrollbar_to(true, pt),
            }
            self.cursor_canvas = self.to_canvas(pt).map(|(x, y)| (x as i32, y as i32));
            return;
        }
        self.cursor_canvas = self.to_canvas(pt).map(|(x, y)| (x as i32, y as i32));
        if self.selection_drag.is_some() {
            // Drag-handle scale preview: update the target
            // rectangle only; pixels commit on release, so
            // there is no cumulative resampling degradation.
            // Releasing outside the canvas commits the
            // clamped target (drag_target clamps inside).
            let cx = ((pt.x - self.canvas_dest.x()) / self.canvas_scale)
                .clamp(0.0, self.doc.width as f32 - 1.0);
            let cy = ((pt.y - self.canvas_dest.y()) / self.canvas_scale)
                .clamp(0.0, self.doc.height as f32 - 1.0);
            let (doc_w, doc_h) = (self.doc.width, self.doc.height);
            let drag = self.selection_drag.as_mut().unwrap();
            drag.target = drag.handle.drag_target(
                drag.original,
                cx as i32 - drag.grab_dx,
                cy as i32 - drag.grab_dy,
                doc_w,
                doc_h,
                modifiers.shift,
            );
            let target = drag.target;
            self.status = format!(
                "Scaling selection to {} x {} px{}: release to apply, Esc cancels.",
                target.width,
                target.height,
                if modifiers.shift {
                    " (aspect kept)"
                } else {
                    ""
                }
            );
            return;
        }
        if self.text_drag.is_some() {
            // Drag-move a selected text object (clamped like
            // drawing, so it cannot be lost off-canvas).
            let pt = self.canvas_viewport.clamp_point(pt);
            let cx = ((pt.x - self.canvas_dest.x()) / self.canvas_scale)
                .clamp(0.0, self.doc.width as f32 - 1.0);
            let cy = ((pt.y - self.canvas_dest.y()) / self.canvas_scale)
                .clamp(0.0, self.doc.height as f32 - 1.0);
            let (layer, id, nx, ny, moved) = {
                let drag = self.text_drag.as_mut().unwrap();
                let nx = drag.obj_x + (cx - drag.start_x);
                let ny = drag.obj_y + (cy - drag.start_y);
                if (nx - drag.obj_x).abs() > 0.5 || (ny - drag.obj_y).abs() > 0.5 {
                    drag.moved = true;
                }
                (drag.layer, drag.id, nx, ny, drag.moved)
            };
            if moved {
                self.doc.move_text_object(layer, id, nx, ny);
                self.refresh();
            }
            return;
        }
        if !self.drawing {
            return;
        }
        // Allow drawing slightly outside the dest rect by clamping.
        let pt = self.canvas_viewport.clamp_point(pt);
        let cx = ((pt.x - self.canvas_dest.x()) / self.canvas_scale)
            .clamp(0.0, self.doc.width as f32 - 1.0);
        let cy = ((pt.y - self.canvas_dest.y()) / self.canvas_scale)
            .clamp(0.0, self.doc.height as f32 - 1.0);
        if self.mask_paint.is_some()
            && matches!(self.tool, Tool::Pencil | Tool::Brush | Tool::Eraser)
        {
            // Interpolate mask stamps along the stroke.
            if let Some((lx, ly)) = self.last_point {
                let steps = (((cx - lx).powi(2) + (cy - ly).powi(2)).sqrt()
                    / (self.brush_radius * 0.4).max(1.0))
                .ceil()
                .clamp(1.0, 64.0) as i32;
                for i in 1..=steps {
                    let t = i as f32 / steps as f32;
                    self.stamp_at(lx + (cx - lx) * t, ly + (cy - ly) * t);
                }
            } else {
                self.stamp_at(cx, cy);
            }
            self.refresh();
            self.last_point = Some((cx, cy));
            return;
        }
        if self.stroke_snapshot.is_some() {
            self.extend_dynamic_stroke(cx, cy);
            self.last_point = Some((cx, cy));
            return;
        }
        match self.tool {
            Tool::Pencil | Tool::Brush | Tool::Spray | Tool::Eraser => {
                if let Some((lx, ly)) = self.last_point {
                    let (tool, color, radius, soft) =
                        (self.tool, self.color, self.brush_radius, self.soft_brush);
                    let on_background = self.doc.active == 0;
                    match tool {
                        Tool::Pencil => self
                            .doc
                            .active_canvas_mut()
                            .stroke(lx, ly, cx, cy, 1.2, color, 1.0),
                        Tool::Spray => self.stamp_at(cx, cy),
                        Tool::Eraser => {
                            if on_background {
                                self.doc
                                    .active_canvas_mut()
                                    .stroke(lx, ly, cx, cy, radius, BACKGROUND, 1.0);
                            } else {
                                self.doc
                                    .active_canvas_mut()
                                    .erase_stroke(lx, ly, cx, cy, radius);
                            }
                        }
                        _ => self.doc.active_canvas_mut().stroke(
                            lx,
                            ly,
                            cx,
                            cy,
                            radius,
                            color,
                            if soft { 0.25 } else { 0.95 },
                        ),
                    }
                    self.refresh();
                }
                self.last_point = Some((cx, cy));
            }
            t if t.is_shape() => {
                self.shape_end = Some((cx, cy));
            }
            _ => {}
        }
    }

    /// Cancel an in-progress drag-handle scale (Esc). The
    /// document was never touched, so there is nothing to
    /// roll back. Returns true when a drag was cancelled.
    fn cancel_selection_drag(&mut self) -> bool {
        if self.selection_drag.take().is_some() {
            self.status = "Selection scaling cancelled; nothing changed.".into();
            true
        } else {
            false
        }
    }

    fn pointer_up(&mut self) {
        if let Some(drag) = self.selection_drag.take() {
            if drag.target == drag.original {
                self.status = format!(
                    "Selection unchanged ({} x {} px). Drag a handle to scale it.",
                    drag.original.width, drag.original.height
                );
            } else {
                // One commit, one undo step; a refusal (the
                // target is clamped inside the canvas, so
                // this is only a backstop) pushes no history.
                self.selection_transform(
                    SelectionTransform::ScaleTo(drag.target),
                    "Selection scaled by drag handle",
                );
            }
            return;
        }
        if self.pan_drag.take().is_some() {
            self.status = "Panned zoomed view. Fit recentres it.".into();
            return;
        }
        if let Some(drag) = self.text_drag.take() {
            if drag.moved {
                // One undo step for the whole drag.
                self.dirty = true;
                self.history.push(&drag.snapshot);
                self.status = "Text moved (undoable). Double-click to re-edit.".into();
            }
            return;
        }
        self.finish_dynamic_stroke();
        if self.drawing && self.tool.is_shape() {
            if let (Some((sx, sy)), Some((ex, ey))) = (self.shape_start, self.shape_end) {
                if self.tool == Tool::Select {
                    self.selection = Some(Selection::from_corners(
                        sx as i32, sy as i32, ex as i32, ey as i32,
                    ));
                    let sel = self.selection.unwrap();
                    self.status = format!(
                        "Selected {} x {} px. Drag a handle to scale (Shift keeps aspect), or copy, cut, paste, crop or delete from the left panel.",
                        sel.width, sel.height
                    );
                } else {
                    self.dirty = true;
                    self.history.push(&self.doc);
                    let width = (self.brush_radius * 0.7).max(1.5);
                    let (color, color2, filled) = (self.color, self.color2, self.fill_shapes);
                    let c = self.doc.active_canvas_mut();
                    match self.tool {
                        Tool::Line => c.line_shape(sx, sy, ex, ey, width, color),
                        Tool::Rect => c.rect_shape(
                            sx as i32, sy as i32, ex as i32, ey as i32, width, color, filled,
                        ),
                        Tool::Rounded => c.rounded_rect_shape(
                            sx as i32, sy as i32, ex as i32, ey as i32, width, color, filled,
                        ),
                        Tool::Ellipse => c.ellipse_shape(
                            sx as i32, sy as i32, ex as i32, ey as i32, width, color, filled,
                        ),
                        Tool::Triangle => c.triangle_shape(
                            sx as i32, sy as i32, ex as i32, ey as i32, width, color, filled,
                        ),
                        Tool::Star => c.star_shape(
                            sx as i32, sy as i32, ex as i32, ey as i32, width, color, filled,
                        ),
                        Tool::Gradient => {
                            let sel =
                                Selection::from_corners(sx as i32, sy as i32, ex as i32, ey as i32);
                            let kind = if self.gradient_radial {
                                GradientKind::Radial
                            } else {
                                GradientKind::Linear {
                                    angle_deg: self.gradient_angle,
                                }
                            };
                            gradient_fill(c, Some(sel), &[(0.0, color), (1.0, color2)], kind);
                        }
                        _ => {}
                    }
                    self.refresh();
                    self.status = format!(
                        "{} drawn on {}.",
                        self.tool.label(),
                        self.doc.active_layer().name
                    );
                }
            }
        }
        self.drawing = false;
        self.last_point = None;
        self.shape_start = None;
        self.shape_end = None;
    }

    /// Keyboard routing over the semantic registry. Tab always
    /// traverses; arrows select within roving groups, adjust a
    /// focused slider, or move the canvas cursor; Enter/Space
    /// activates. Text entry / path / hex editing and the font
    /// picker's list keys keep priority in the main loop.
    fn handle_a11y_key(&mut self, key: PKey, modifiers: Modifiers) -> bool {
        if modifiers.alt {
            if let PKey::Char(c) = key {
                let outcome = self.a11y.handle_key(A11yKey::AccessKey(c));
                return matches!(outcome, A11yKeyOutcome::Focused(_));
            }
            return false;
        }
        match key {
            PKey::Tab => {
                let _ = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                true
            }
            PKey::Left
            | PKey::Right
            | PKey::Up
            | PKey::Down
            | PKey::Home
            | PKey::End
            | PKey::PageUp
            | PKey::PageDown => {
                if self.font_picker_open
                    && matches!(key, PKey::Up | PKey::Down | PKey::PageUp | PKey::PageDown)
                {
                    return false; // picker list keys in main loop
                }
                if self.a11y.focused_id() == Some("canvas")
                    && matches!(key, PKey::Left | PKey::Right | PKey::Up | PKey::Down)
                {
                    let step = if modifiers.shift { 1 } else { 10 };
                    let (mut cx, mut cy) = self
                        .cursor_canvas
                        .unwrap_or((self.canvas.width as i32 / 2, self.canvas.height as i32 / 2));
                    match key {
                        PKey::Left => cx -= step,
                        PKey::Right => cx += step,
                        PKey::Up => cy -= step,
                        _ => cy += step,
                    }
                    cx = cx.clamp(0, self.canvas.width.saturating_sub(1) as i32);
                    cy = cy.clamp(0, self.canvas.height.saturating_sub(1) as i32);
                    self.cursor_canvas = Some((cx, cy));
                    self.status = format!(
                        "Canvas cursor {cx}, {cy}. Enter applies {}.",
                        self.tool.label()
                    );
                    return true;
                }
                if matches!(key, PKey::Left | PKey::Right) {
                    if let Some(id) = self.a11y.focused_id().map(str::to_string) {
                        if self.adjust_slider(&id, key == PKey::Right) {
                            return true;
                        }
                    }
                }
                if self.text_entry.is_some() && self.a11y.focused_id().is_none() {
                    return false;
                }
                let nav = match key {
                    PKey::Left => A11yKey::Left,
                    PKey::Right => A11yKey::Right,
                    PKey::Up => A11yKey::Up,
                    PKey::Down => A11yKey::Down,
                    PKey::Home => A11yKey::Home,
                    PKey::End => A11yKey::End,
                    PKey::PageUp => A11yKey::PageUp,
                    _ => A11yKey::PageDown,
                };
                let outcome = self.a11y.handle_key(nav);
                if let A11yKeyOutcome::Focused(id) = outcome {
                    // Selection follows focus in roving groups.
                    if id.starts_with("tool:")
                        || id.starts_with("color:")
                        || id.starts_with("brush:")
                        || id.starts_with("layer:select:")
                        || id.starts_with("font:")
                    {
                        self.activate(&id);
                    }
                    true
                } else {
                    matches!(outcome, A11yKeyOutcome::Trapped)
                }
            }
            PKey::Enter | PKey::Space => {
                if self.font_picker_open
                    || self.text_entry.is_some()
                    || self.focus_path
                    || self.focus_hex
                    || self.focus_rename
                {
                    return false;
                }
                match self.a11y.handle_key(if key == PKey::Enter {
                    A11yKey::Enter
                } else {
                    A11yKey::Space
                }) {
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

    fn adjust_slider(&mut self, id: &str, increase: bool) -> bool {
        let dir = if increase { 1.0 } else { -1.0 };
        // Edge scrollbars: Right/Down reveals more of the
        // canvas end (content moves left/up), like scrolling.
        if id == "pan-h" {
            self.pan_by(-dir * 48.0, 0.0);
            self.status = "Panned zoomed view. Fit recentres it.".into();
            return true;
        }
        if id == "pan-v" {
            self.pan_by(0.0, -dir * 48.0);
            self.status = "Panned zoomed view. Fit recentres it.".into();
            return true;
        }
        if id == "text-size-slider" {
            self.text_size = clamp_text_size(self.text_size + dir * 4.0);
            self.status = format!("Text size: {:.0} px", self.text_size);
            return true;
        }
        if let Some(n) = id.strip_prefix("dyn-slider:") {
            if let Ok(i) = n.parse::<usize>() {
                let sliders = self.dynamics_sliders();
                if let Some((_, value, min, max)) = sliders.get(i) {
                    let frac = ((value - min) / (max - min) + dir * 0.05).clamp(0.0, 1.0);
                    self.set_dynamics_slider(i, frac);
                    return true;
                }
            }
        }
        false
    }

    /// While the font picker modal is open, AT commands may
    /// only address font-picker controls. Activate/SelectChild
    /// already enforced this; Focus/SetText/SetValue did not,
    /// so an AT client could retarget the path field, apply a
    /// hex colour, or move sliders behind the modal (proof 6).
    fn a11y_blocked_by_font_picker(&self, action_id: &str) -> bool {
        self.font_picker_open && !action_id.starts_with("font")
    }

    /// Drain AT commands and route through the same paths as
    /// keyboard/pointer. Range/caret/multi-selection honestly
    /// unhandled beyond slider SetValue (fraction 0..1).
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    if self.a11y_blocked_by_font_picker(&action_id) {
                        continue;
                    }
                    self.a11y.pointer_focus(&action_id);
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y_blocked_by_font_picker(&action_id) {
                        continue;
                    }
                    let _ = self.a11y.focus(&action_id);
                }
                ui::A11yCommand::SetText { action_id, text } => {
                    if self.a11y_blocked_by_font_picker(&action_id) {
                        continue;
                    }
                    match action_id.as_str() {
                        "path-field" => self.path = text.chars().take(512).collect(),
                        "hex-field" => {
                            self.hex_text = text.chars().take(16).collect();
                            self.apply_hex();
                        }
                        "font-search" if self.font_picker_open => {
                            self.set_font_query(text);
                        }
                        _ => {}
                    }
                }
                ui::A11yCommand::SetValue { action_id, value } => {
                    if self.a11y_blocked_by_font_picker(&action_id) {
                        continue;
                    }
                    let frac = value.clamp(0.0, 1.0) as f32;
                    if action_id == "text-size-slider" {
                        self.set_text_size_frac(frac);
                    } else if let Some(n) = action_id.strip_prefix("dyn-slider:") {
                        if let Ok(i) = n.parse::<usize>() {
                            self.set_dynamics_slider(i, frac);
                        }
                    }
                }
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Paint", Rect::new(0.0, 0.0, 1280.0, 820.0));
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
                        if self.a11y_blocked_by_font_picker(&id) {
                            continue;
                        }
                        self.a11y.pointer_focus(&id);
                        self.activate(&id);
                    }
                }
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    /// Apply the current tool at the keyboard canvas cursor.
    fn apply_at_cursor(&mut self) {
        let (cx, cy) = self
            .cursor_canvas
            .map(|(x, y)| (x as f32, y as f32))
            .unwrap_or((
                self.canvas.width as f32 / 2.0,
                self.canvas.height as f32 / 2.0,
            ));
        self.cursor_canvas = Some((cx as i32, cy as i32));
        if self.doc.active_layer().is_adjustment()
            && self.mask_paint.is_none()
            && !matches!(self.tool, Tool::Select | Tool::Picker | Tool::Text)
        {
            self.status = format!(
                "{} is an adjustment layer: paint its mask (M), tune it in Adjust, or select a pixel layer to draw.",
                self.doc.active_layer().name
            );
            return;
        }
        match self.tool {
            Tool::Picker => {
                if let Some(px) = self.canvas.get(cx as i32, cy as i32) {
                    self.set_color(px | 0xff00_0000);
                    self.status = format!("Picked #{:06x}.", px & 0xffffff);
                }
            }
            Tool::Fill => {
                let snapshot = self.doc.clone();
                let changed = self.doc.active_canvas_mut().flood_fill(
                    cx as i32,
                    cy as i32,
                    self.color,
                    self.fill_tolerance,
                );
                if changed > 0 {
                    self.dirty = true;
                    self.history.push(&snapshot);
                }
                self.refresh();
                self.status = format!("Filled {changed} pixels on the active layer.");
            }
            Tool::Text => {
                if let Some((layer, id)) = self.doc.find_text_at(cx, cy) {
                    self.selected_text = Some((layer, id));
                    self.doc.active = layer;
                    self.status = "Text selected. Enter in the tools panel edits it.".into();
                } else {
                    self.start_text_entry(cx, cy);
                }
            }
            Tool::Pencil | Tool::Brush | Tool::Spray | Tool::Eraser => {
                self.dirty = true;
                self.history.push(&self.doc);
                self.stamp_at(cx, cy);
                self.refresh();
                self.status = format!(
                    "{} stamped at {}, {}.",
                    self.tool.label(),
                    cx as i32,
                    cy as i32
                );
            }
            _ if self.tool.is_shape() => {
                if self.shape_start.is_none() {
                    self.shape_start = Some((cx, cy));
                    self.shape_end = Some((cx, cy));
                    self.drawing = true;
                    self.status = "Shape start set. Move with arrows, Enter completes.".into();
                } else {
                    self.shape_end = Some((cx, cy));
                    self.pointer_up();
                }
            }
            _ => {}
        }
    }

    /// Entry point for every control activation: unsaved-
    /// changes guard for New/Open/recent, then the action,
    /// then settings persistence (tool/colours/brush/text/
    /// recent files survive sessions).
    fn activate(&mut self, id: &str) {
        let guarded = id == "new" || id == "open" || id.starts_with("recent-file:");
        if guarded && self.dirty && self.pending_confirm.as_deref() != Some(id) {
            self.pending_confirm = Some(id.to_string());
            self.status =
                "Unsaved changes. Save Project first, or click again to discard them (undo can still restore the old document)."
                    .into();
            return;
        }
        if self.pending_confirm.as_deref() == Some(id) {
            self.pending_confirm = None;
        } else if !id.starts_with("overwrite:") {
            // Any other action abandons a pending confirm,
            // except the overwrite flow which manages its own.
            if !matches!(id, "save-png" | "save-bmp" | "save-project") {
                self.pending_confirm = None;
            }
        }
        self.activate_inner(id);
        self.persist_settings();
    }

    fn activate_inner(&mut self, id: &str) {
        if id == "canvas" {
            self.apply_at_cursor();
            return;
        }
        if id == "text-size-slider" || id.starts_with("dyn-slider:") {
            self.adjust_slider(id, true);
            return;
        }
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(n) = id.strip_prefix("tool:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(tool) = TOOLS.get(i) {
                    let was_gradient = self.tool == Tool::Gradient;
                    if *tool != Tool::Text && self.text_entry.is_some() {
                        // Switching tools commits typed text
                        // (blank entries are discarded).
                        self.commit_text_entry();
                    }
                    self.tool = *tool;
                    let _ = was_gradient;
                    self.status = match tool {
                        Tool::Eraser => {
                            "Eraser: transparency on upper layers, background colour on Background."
                                .into()
                        }
                        Tool::Fill => "Fill: click a region to flood-fill it.".into(),
                        Tool::Gradient => {
                            if was_gradient {
                                self.gradient_radial = !self.gradient_radial;
                            }
                            if self.gradient_radial {
                                "Radial gradient: drag a box; click Gradient again for linear."
                                    .into()
                            } else {
                                "Linear gradient: drag a box; click Gradient again for radial."
                                    .into()
                            }
                        }
                        Tool::Select => {
                            "Select: drag a rectangle, drag its handles to scale (Shift keeps aspect), then copy, cut, paste, crop or delete."
                                .into()
                        }
                        Tool::Spray => "Spray: airbrush speckle; drag to build it up.".into(),
                        Tool::Picker => "Picker: click the canvas to sample a colour.".into(),
                        Tool::Text => {
                            "Text: click and type, or click existing text to select/drag; double-click re-edits."
                                .into()
                        }
                        _ => format!("{} tool.", tool.label()),
                    };
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("color:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(c) = PALETTE.get(i) {
                    self.set_color(*c);
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("recent:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(c) = self.recent.get(i).copied() {
                    self.set_color(c);
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("harmony:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(c) = harmonies(self.color).get(i).copied() {
                    self.set_color(c);
                }
            }
            return;
        }
        if let Some(rest) = id.strip_prefix("layer:") {
            self.layer_action(rest);
            return;
        }
        if let Some(n) = id.strip_prefix("brush:") {
            if let Ok(r) = n.parse::<f32>() {
                if r.is_finite() {
                    self.brush_radius = r.clamp(1.0, 48.0);
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("font:") {
            if let Ok(i) = n.parse::<usize>() {
                // Only families in the current match list can be
                // highlighted; a stale id must not select a
                // family the search is hiding.
                let visible = self
                    .font_catalog
                    .as_ref()
                    .is_some_and(|c| self.font_picker.visible(c.families()).contains(&i));
                if visible {
                    self.font_picker.selected = i;
                    if let Some(family) =
                        self.font_catalog.as_ref().and_then(|c| c.families().get(i))
                    {
                        self.status = format!(
                            "Previewing {}. Enter or Use font to apply.",
                            status_safe(&family.name, 64)
                        );
                    }
                } else if self.font_picker_open {
                    self.status =
                        "That family is not in the current search matches; selection unchanged."
                            .into();
                }
            }
            return;
        }
        match id {
            "font-open" => {
                self.open_font_picker();
            }
            "font-use" => {
                self.close_font_picker(true);
            }
            "font-cancel" | "font-close" => {
                self.close_font_picker(false);
            }
            "font-scroll-up" | "font-scroll-down" => {
                if let Some(catalog) = &self.font_catalog {
                    let delta = if id.ends_with("up") {
                        -(FONT_PICKER_ROWS as i32)
                    } else {
                        FONT_PICKER_ROWS as i32
                    };
                    let families = catalog.families();
                    self.font_picker
                        .scroll_by(families, delta, FONT_PICKER_ROWS);
                }
            }
            "font-search" => {
                self.status = "Type to search families; Backspace edits.".into();
            }
            "text-bold" => {
                self.text_bold = !self.text_bold;
                self.status = if self.text_bold {
                    "Text bold on (synthetic bold, as in suite chrome).".into()
                } else {
                    "Text bold off.".into()
                };
            }
            "text-size-down" => {
                self.text_size = clamp_text_size(self.text_size - 4.0);
                self.status = format!("Text size: {:.0} px", self.text_size);
            }
            "text-size-up" => {
                self.text_size = clamp_text_size(self.text_size + 4.0);
                self.status = format!("Text size: {:.0} px", self.text_size);
            }
            "text-commit" => {
                self.commit_text_entry();
            }
            "text-cancel" => {
                self.cancel_text_entry();
            }
            "text-edit" => {
                if let Some((layer, id)) = self.selected_text {
                    self.start_edit_text(layer, id);
                }
            }
            "text-delete" => {
                self.delete_selected_text();
            }
            "gradient-kind" => {
                self.gradient_radial = !self.gradient_radial;
                self.status = if self.gradient_radial {
                    "Gradient kind: radial (Gradient tool drag).".into()
                } else {
                    "Gradient kind: linear (Gradient tool drag).".into()
                };
            }
            "soft-toggle" => {
                self.soft_brush = !self.soft_brush;
                self.status = if self.soft_brush {
                    "Soft brush edge.".into()
                } else {
                    "Hard brush edge.".into()
                };
            }
            "fill-toggle" => {
                self.fill_shapes = !self.fill_shapes;
                self.status = if self.fill_shapes {
                    "Shapes will be filled.".into()
                } else {
                    "Shapes will be outlines.".into()
                };
            }
            "undo" => {
                // Undo while typing cancels the entry first
                // (restoring a re-edited object), rather than
                // rewinding the document under the preview.
                if self.text_entry.is_some() {
                    self.cancel_text_entry();
                } else if self.history.undo(&mut self.doc) {
                    self.dirty = true;
                    self.selected_text = None;
                    self.refresh();
                    self.status = "Undone.".into();
                } else {
                    self.status = "Nothing to undo.".into();
                }
            }
            "redo" => {
                if self.text_entry.is_some() {
                    self.cancel_text_entry();
                } else if self.history.redo(&mut self.doc) {
                    self.dirty = true;
                    self.selected_text = None;
                    self.refresh();
                    self.status = "Redone.".into();
                } else {
                    self.status = "Nothing to redo.".into();
                }
            }
            "new" => {
                self.cancel_text_entry();
                self.selected_text = None;
                self.size_index = (self.size_index + 1) % SIZES.len();
                let (w, h) = SIZES[self.size_index];
                self.dirty = true;
                self.history.push(&self.doc);
                self.doc = Document::new(w, h, BACKGROUND);
                self.path = "crabby-paint.png".into();
                self.mask_paint = None;
                self.layer_scroll = 0;
                self.selection = None;
                self.refresh();
                self.reset_view();
                self.dirty = false;
                self.status = format!("New blank canvas {w} x {h} (undo restores the old one).");
            }
            "clear" => {
                if self.doc.active_layer().is_adjustment() {
                    self.status =
                        "Adjustment layers have no pixels to clear. Delete the layer to remove the effect."
                            .into();
                    return;
                }
                self.cancel_text_entry();
                self.dirty = true;
                self.history.push(&self.doc);
                let fill = if self.doc.active == 0 { BACKGROUND } else { 0 };
                self.doc.active_canvas_mut().clear(fill);
                // Clearing a layer clears its text objects too.
                self.doc.active_layer_mut().text_objects.clear();
                self.selected_text = None;
                self.refresh();
                self.status = "Active layer cleared, including its text (undoable).".into();
            }
            "flip-h" => self.doc_filter("Flipped horizontally", |d| d.flip_horizontal()),
            "flip-v" => self.doc_filter("Flipped vertically", |d| d.flip_vertical()),
            "rotate" => self.doc_filter("Rotated 90 degrees", |d| d.rotate_90_cw()),
            "adjust-as-layer" => {
                self.adjust_as_layer = !self.adjust_as_layer;
                self.status = if self.adjust_as_layer {
                    "Adjust as layer: every Adjust button adds a non-destructive adjustment layer (or retunes the active one); blend mode, opacity and mask gate the effect."
                        .into()
                } else {
                    "Adjust destructive: buttons rewrite the active layer's pixels (undoable)."
                        .into()
                };
            }
            "invert" => {
                self.adjust_or_layer(Adjustment::Invert, "Colours inverted", |c| c.invert())
            }
            "gray" => self.adjust_or_layer(Adjustment::Grayscale, "Converted to grayscale", |c| {
                c.grayscale()
            }),
            "blur" => self.adjust_or_layer(Adjustment::Blur, "Blur applied", |c| c.blur()),
            "sepia" => self.adjust_or_layer(Adjustment::Sepia, "Sepia applied", |c| c.sepia()),
            "sharpen" => {
                self.adjust_or_layer(Adjustment::Sharpen, "Sharpen applied", |c| c.sharpen())
            }
            "bright" => self.adjust_or_layer(
                Adjustment::BrightnessContrast {
                    brightness: 0.08,
                    contrast: 1.0,
                },
                "Brightness raised",
                |c| c.adjust_brightness_contrast(0.08, 1.0),
            ),
            "contrast" => self.adjust_or_layer(
                Adjustment::BrightnessContrast {
                    brightness: 0.0,
                    contrast: 1.15,
                },
                "Contrast raised",
                |c| c.adjust_brightness_contrast(0.0, 1.15),
            ),
            "saturate" => self.adjust_or_layer(
                Adjustment::Saturation { scale: 1.25 },
                "Saturation raised",
                |c| c.adjust_saturation(1.25),
            ),
            "hue" => self.adjust_or_layer(
                Adjustment::HueShift { degrees: 30.0 },
                "Hue shifted 30 degrees",
                |c| {
                    // No destructive Canvas hue op: reuse the
                    // adjustment math so both paths agree.
                    Adjustment::HueShift { degrees: 30.0 }.apply_to_canvas(c)
                },
            ),
            "posterize" => self.adjust_or_layer(
                Adjustment::Posterize { levels: 4 },
                "Posterized to 4 levels per channel",
                |c| c.posterize(4),
            ),
            "threshold" => self.adjust_or_layer(
                Adjustment::Threshold { level: 128 },
                "Thresholded at luma 128",
                |c| c.threshold(128),
            ),
            "emboss" => self.adjust_or_layer(Adjustment::Emboss, "Emboss applied", |c| c.emboss()),
            "edge" => self.adjust_or_layer(Adjustment::EdgeDetect, "Edge detect applied", |c| {
                c.edge_detect()
            }),
            "pixelate" => {
                self.adjust_or_layer(Adjustment::Pixelate { block: 8 }, "Pixelate applied", |c| {
                    c.pixelate(8)
                })
            }
            "auto-levels" => self.auto_levels(),
            "swap-colors" => {
                std::mem::swap(&mut self.color, &mut self.color2);
                self.status = "Primary and secondary colours swapped.".into();
            }
            "set-secondary" => {
                self.color2 = self.color;
                self.status = "Secondary colour set from primary (gradient end).".into();
            }
            "sel-copy" => self.selection_action("copy"),
            "sel-cut" => self.selection_action("cut"),
            "sel-paste" => self.selection_action("paste"),
            "sel-delete" => self.selection_action("delete"),
            "sel-crop" => self.selection_action("crop"),
            "sel-all" => self.selection_action("all"),
            "sel-flip-h" => self.selection_transform(
                SelectionTransform::FlipHorizontal,
                "Selection flipped horizontally",
            ),
            "sel-flip-v" => self.selection_transform(
                SelectionTransform::FlipVertical,
                "Selection flipped vertically",
            ),
            "sel-rot-cw" => self.selection_transform(
                SelectionTransform::Rotate90Cw,
                "Selection rotated 90 degrees clockwise",
            ),
            "sel-rot-ccw" => self.selection_transform(
                SelectionTransform::Rotate90Ccw,
                "Selection rotated 90 degrees counter-clockwise",
            ),
            "sel-scale-half" => {
                self.selection_transform(SelectionTransform::Scale(0.5), "Selection scaled to 50%")
            }
            "sel-scale-double" => {
                self.selection_transform(SelectionTransform::Scale(2.0), "Selection scaled to 200%")
            }
            "sel-rot-cw15" => self.selection_transform(
                SelectionTransform::Rotate(15.0),
                "Selection rotated 15 degrees clockwise",
            ),
            "sel-rot-ccw15" => self.selection_transform(
                SelectionTransform::Rotate(-15.0),
                "Selection rotated 15 degrees counter-clockwise",
            ),
            "sel-skew-h" => self.selection_transform(
                SelectionTransform::SkewHorizontal(15.0),
                "Selection skewed horizontally 15 degrees",
            ),
            "sel-skew-v" => self.selection_transform(
                SelectionTransform::SkewVertical(15.0),
                "Selection skewed vertically 15 degrees",
            ),
            "sel-none" => {
                self.selection = None;
                self.status = "Selection cleared.".into();
            }
            "image" => {
                self.image_open = !self.image_open;
                if self.image_open {
                    self.dynamics_open = false;
                    self.resize_w = self.doc.width;
                    self.resize_h = self.doc.height;
                    self.rename_text = self.doc.active_layer().name.clone();
                    self.status = "Image panel: canvas size, layer name, recent files.".into();
                } else {
                    self.focus_rename = false;
                    self.status = "Image panel closed".into();
                }
            }
            "resize-w-minus" => self.resize_w = self.resize_w.saturating_sub(10).max(1),
            "resize-w-plus" => self.resize_w = (self.resize_w + 10).min(8192),
            "resize-h-minus" => self.resize_h = self.resize_h.saturating_sub(10).max(1),
            "resize-h-plus" => self.resize_h = (self.resize_h + 10).min(8192),
            "resize-anchor" => {
                self.resize_centre = !self.resize_centre;
                self.status = if self.resize_centre {
                    "Resize anchor: centre (image stays centred).".into()
                } else {
                    "Resize anchor: top-left (image stays at top-left).".into()
                };
            }
            "resize-apply" => self.apply_resize(),
            "rename-field" => {
                self.focus_rename = true;
                self.focus_path = false;
                self.focus_hex = false;
                self.status = "Type the layer name, Enter renames, Esc cancels.".into();
            }
            "rename-apply" => self.apply_rename(),
            _ if id.starts_with("recent-file:") => {
                if let Ok(i) = id["recent-file:".len()..].parse::<usize>() {
                    if let Some(path) = self.recent_files.get(i).cloned() {
                        self.path = path;
                        self.image_open = false;
                        self.open_path();
                    }
                }
            }
            "dynamics" => {
                self.dynamics_open = !self.dynamics_open;
                self.status = if self.dynamics_open {
                    "Brush panel: dynamics, fill tolerance, gradient angle (D closes)".into()
                } else {
                    "Brush panel closed".into()
                };
            }
            "dyn-preset:plain" => self.apply_dynamics_preset("plain"),
            "dyn-preset:ink" => self.apply_dynamics_preset("ink"),
            "dyn-preset:marker" => self.apply_dynamics_preset("marker"),
            "dyn-preset:calligraphy" => self.apply_dynamics_preset("calligraphy"),
            "save-project" => self.save_project(),
            "open" => self.open_path(),
            "save-png" => self.save_path("png"),
            "save-bmp" => self.save_path("bmp"),
            "zoom-in" => self.zoom = (self.zoom * 1.25).min(8.0),
            "zoom-out" => self.zoom = (self.zoom / 1.25).max(0.1),
            "zoom-fit" => {
                self.reset_view();
                self.status = "Zoom to fit; view recentred.".into();
            }
            "path-field" => {
                self.focus_path = true;
                self.focus_hex = false;
            }
            "hex-field" => {
                self.focus_hex = true;
                self.focus_path = false;
                self.hex_text = format!("#{:06x}", self.color & 0xffffff);
            }
            _ => {}
        }
    }

    fn filter(&mut self, done: &str, f: impl FnOnce(&mut Canvas)) {
        if self.doc.active_layer().is_adjustment() {
            self.status =
                "Adjustment layers have no pixels to rewrite. Use Adjust with As layer on to retune the effect."
                    .into();
            return;
        }
        self.dirty = true;
        self.history.push(&self.doc);
        f(self.doc.active_canvas_mut());
        self.refresh();
        self.status = format!("{done} on active layer (undoable).");
    }

    /// One Adjust button, two modes: destructive on the active
    /// pixel layer, or (As layer on) a non-destructive
    /// adjustment layer added above it / retuning the active
    /// adjustment layer in place. One undo step either way.
    fn adjust_or_layer(&mut self, adjustment: Adjustment, done: &str, f: impl FnOnce(&mut Canvas)) {
        if !self.adjust_as_layer {
            self.filter(done, f);
            return;
        }
        if self.text_entry.is_some() && !self.commit_text_entry() {
            return;
        }
        self.dirty = true;
        self.history.push(&self.doc);
        if self.doc.active_layer().is_adjustment() {
            self.doc.set_active_adjustment(adjustment);
            self.refresh();
            self.status = format!(
                "Adjustment layer retuned to {} (undoable). Opacity/mask gate the effect.",
                adjustment.label()
            );
        } else if self.doc.add_adjustment_layer(adjustment) {
            self.selected_text = None;
            self.refresh();
            self.status = format!(
                "{} added above the active layer: hide, mask, reorder or delete it without touching pixels below (undoable).",
                self.doc.active_layer().name
            );
        } else {
            self.status = "Layer limit reached; no adjustment layer added.".into();
        }
    }

    /// Auto levels: destructive mode reads the active layer's
    /// histogram and honestly declines a flat, empty or
    /// already-full-range layer (no undo step). As-layer mode
    /// adds/retunes an Auto Levels adjustment layer whose
    /// stretch is recomputed over the composite beneath at
    /// every flatten, so nothing is baked in.
    fn auto_levels(&mut self) {
        if self.adjust_as_layer {
            self.adjust_or_layer(
                Adjustment::AutoLevels { clip_fraction: 0.0 },
                "Auto levels applied",
                |c| {
                    let _ = c.auto_levels(0.0);
                },
            );
            return;
        }
        if self.doc.active_layer().is_adjustment() {
            self.status =
                "Adjustment layers have no pixels to rewrite. Use Adjust with As layer on to retune the effect."
                    .into();
            return;
        }
        match self.doc.active_canvas().histogram().luma_range() {
            None => {
                self.status = "Auto levels: the active layer has no visible pixels.".into();
            }
            Some((lo, hi)) if lo >= hi => {
                self.status = format!(
                    "Auto levels: the active layer is a flat luma {lo}; nothing to stretch."
                );
            }
            Some((0, 255)) => {
                self.status =
                    "Auto levels: the active layer already spans the full luma range.".into();
            }
            Some(_) => {
                self.dirty = true;
                self.history.push(&self.doc);
                // Clip 0: the pre-check above read the full
                // luma range, so the stretch must use that
                // same range (a tail clip could collapse a
                // lone outlier and strand a phantom undo).
                let used = self.doc.active_canvas_mut().auto_levels(0.0);
                self.refresh();
                self.status = match used {
                    Some((lo, hi)) => format!(
                        "Auto levels stretched luma {lo}..{hi} to full range on active layer (undoable)."
                    ),
                    None => "Auto levels: nothing to stretch.".into(),
                };
            }
        }
    }

    fn doc_filter(&mut self, done: &str, f: impl FnOnce(&mut Document)) {
        // Commit typed text first so transforms reposition the
        // stored object, not a stale entry preview.
        if self.text_entry.is_some() && !self.commit_text_entry() {
            return;
        }
        self.dirty = true;
        self.history.push(&self.doc);
        f(&mut self.doc);
        self.refresh();
        self.status = format!("{done}, all layers (undoable).");
    }

    fn layer_action(&mut self, rest: &str) {
        let mut parts = rest.splitn(2, ':');
        let action = parts.next().unwrap_or("");
        let index: Option<usize> = parts.next().and_then(|v| v.parse().ok());
        // Structural layer ops shift layer indices: commit any
        // open entry and drop the text selection rather than
        // letting it point at the wrong layer afterwards.
        if matches!(action, "add" | "dup" | "del" | "up" | "down" | "merge") {
            if self.text_entry.is_some() && !self.commit_text_entry() {
                return;
            }
            self.selected_text = None;
        }
        match action {
            "scroll" => {
                let total = self.doc.layers.len();
                let max_rows = 4usize;
                if self.layer_scroll + max_rows < total {
                    self.layer_scroll += max_rows;
                } else {
                    self.layer_scroll = 0;
                }
                // Keep active visible check in draw from
                // snapping back: select top of new window.
                let idx = total.saturating_sub(1 + self.layer_scroll);
                self.doc.active = idx;
                self.status = format!("Active layer: {}.", self.doc.layers[idx].name);
            }
            "select" => {
                if let Some(i) = index.filter(|i| *i < self.doc.layers.len()) {
                    self.doc.active = i;
                    self.status = format!("Active layer: {}.", self.doc.layers[i].name);
                }
            }
            "eye" => {
                if let Some(i) = index.filter(|i| *i < self.doc.layers.len()) {
                    let snapshot = self.doc.clone();
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.doc.layers[i].visible = !self.doc.layers[i].visible;
                    if !self.doc.layers[i].visible
                        && self.selected_text.is_some_and(|(l, _)| l == i)
                    {
                        self.selected_text = None;
                    }
                    self.refresh();
                    self.status = format!(
                        "{} {}.",
                        self.doc.layers[i].name,
                        if self.doc.layers[i].visible {
                            "shown"
                        } else {
                            "hidden"
                        }
                    );
                }
            }
            "blend" => {
                if let Some(i) = index.filter(|i| *i < self.doc.layers.len()) {
                    let snapshot = self.doc.clone();
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.doc.layers[i].blend = self.doc.layers[i].blend.next();
                    self.refresh();
                    self.status = format!(
                        "{} blend: {}.",
                        self.doc.layers[i].name,
                        self.doc.layers[i].blend.label()
                    );
                }
            }
            "add" => {
                let snapshot = self.doc.clone();
                if self.doc.add_layer() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.refresh();
                    self.status = format!("Added {}.", self.doc.active_layer().name);
                } else {
                    self.status = "Layer limit reached.".into();
                }
            }
            "dup" => {
                let snapshot = self.doc.clone();
                if self.doc.duplicate_active() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.refresh();
                    self.status = format!("Duplicated as {}.", self.doc.active_layer().name);
                }
            }
            "del" => {
                let snapshot = self.doc.clone();
                if self.doc.delete_active() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.refresh();
                    self.status = "Layer deleted (undoable).".into();
                } else {
                    self.status = "The last layer cannot be deleted.".into();
                }
            }
            "up" => {
                let snapshot = self.doc.clone();
                if self.doc.move_active_up() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.refresh();
                    self.status = format!("{} moved up (undoable).", self.doc.active_layer().name);
                } else {
                    self.status = "Active layer is already on top.".into();
                }
            }
            "down" => {
                let snapshot = self.doc.clone();
                if self.doc.move_active_down() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.refresh();
                    self.status =
                        format!("{} moved down (undoable).", self.doc.active_layer().name);
                } else {
                    self.status = "Active layer is already at the bottom.".into();
                }
            }
            "merge" => {
                let had_text = self.doc.text_object_count() > 0;
                let snapshot = self.doc.clone();
                if self.doc.merge_down() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.refresh();
                    self.status = if had_text {
                        "Merged into the layer below; text on merged layers is now pixels (undoable)."
                            .into()
                    } else {
                        "Merged into the layer below (undoable).".into()
                    };
                } else {
                    self.status = self
                        .doc
                        .merge_down_refusal()
                        .unwrap_or("Nothing below to merge into.")
                        .into();
                }
            }
            "mask-add" => {
                self.dirty = true;
                self.history.push(&self.doc);
                self.doc.active_layer_mut().add_mask(255);
                self.refresh();
                self.status = format!(
                    "Reveal-all mask added to {}. Paint mask: Hide to fade areas out.",
                    self.doc.active_layer().name
                );
            }
            "mask-invert" => {
                let snapshot = self.doc.clone();
                if self.doc.active_layer_mut().invert_mask() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.refresh();
                    self.status = "Mask inverted (undoable).".into();
                } else {
                    self.status = "No mask on the active layer to invert. Add one first.".into();
                }
            }
            "mask-apply" => {
                let snapshot = self.doc.clone();
                if self.doc.apply_active_mask() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.mask_paint = None;
                    self.refresh();
                    self.status = "Mask applied into layer alpha and removed (undoable).".into();
                } else if self.doc.active_layer().is_adjustment() {
                    self.status =
                        "An adjustment layer's mask gates the effect and stays live; it cannot be applied into alpha."
                            .into();
                } else {
                    self.status = "No mask on the active layer to apply.".into();
                }
            }
            "mask-remove" => {
                let snapshot = self.doc.clone();
                if self.doc.active_layer_mut().remove_mask() {
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.mask_paint = None;
                    self.refresh();
                    self.status = "Mask removed; layer fully shown (undoable).".into();
                } else {
                    self.status = "No mask on the active layer to remove.".into();
                }
            }
            "mask-paint" => {
                self.mask_paint = match self.mask_paint {
                    None => Some(0),
                    Some(0) => Some(255),
                    _ => None,
                };
                if self.mask_paint.is_some() && !self.doc.active_layer().has_mask() {
                    self.dirty = true;
                    self.history.push(&self.doc);
                    self.doc.active_layer_mut().add_mask(255);
                }
                self.status = match self.mask_paint {
                    Some(0) => {
                        "Paint mask: Hide. Brush strokes fade the active layer out (M cycles)."
                            .into()
                    }
                    Some(_) => {
                        "Paint mask: Reveal. Brush strokes bring the active layer back (M cycles)."
                            .into()
                    }
                    None => "Paint mask off. Brush paints pixels again.".into(),
                };
                self.refresh();
            }
            "opacity-down" | "opacity-up" => {
                let delta = if action == "opacity-up" { 0.1 } else { -0.1 };
                let before = self.doc.active_layer().opacity;
                let after = (before + delta).clamp(0.0, 1.0);
                if (after - before).abs() > f32::EPSILON {
                    let snapshot = self.doc.clone();
                    self.dirty = true;
                    self.history.push(&snapshot);
                    self.doc.active_layer_mut().opacity = after;
                }
                let pct = (after * 100.0).round() as i32;
                self.refresh();
                self.status = format!("Active layer opacity {pct}% (undoable).");
            }
            _ => {}
        }
    }

    /// Flip/rotate/scale/nudge the selection's contents on
    /// the active layer. One undo step on success; a refused
    /// transform (its bounding box would leave the canvas)
    /// changes nothing and pushes no history. The layer mask
    /// and text objects fully inside the selection transform
    /// with the pixels (see `Layer::transform_selection`).
    fn selection_transform(&mut self, transform: SelectionTransform, done: &str) {
        let Some(sel) = self.selection else {
            self.status = "Select a region first (Select tool).".into();
            return;
        };
        let snapshot = self.doc.clone();
        let clear = if self.doc.active == 0 { BACKGROUND } else { 0 };
        match self
            .doc
            .active_layer_mut()
            .transform_selection(sel, transform, clear)
        {
            Some(dest) => {
                self.dirty = true;
                self.history.push(&snapshot);
                self.selection = Some(dest);
                self.refresh();
                self.status = format!(
                    "{done} on {} ({} x {} px, undoable).",
                    self.doc.active_layer().name,
                    dest.width,
                    dest.height
                );
            }
            None => {
                self.status = if self.doc.active_layer().is_adjustment() {
                    "Adjustment layers have no selection contents to transform; paint the mask instead."
                        .into()
                } else {
                    "Transform refused: the result would leave the canvas; nothing changed.".into()
                };
            }
        }
    }

    fn selection_action(&mut self, action: &str) {
        if self.doc.active_layer().is_adjustment()
            && matches!(action, "copy" | "cut" | "paste" | "delete")
        {
            self.status =
                "Adjustment layers hold no pixels to copy/cut/paste/delete. Select a pixel layer first."
                    .into();
            return;
        }
        match action {
            "all" => {
                self.selection = Some(Selection {
                    x: 0,
                    y: 0,
                    width: self.doc.width,
                    height: self.doc.height,
                });
                self.status = format!(
                    "Selected the whole canvas ({} x {} px).",
                    self.doc.width, self.doc.height
                );
            }
            "copy" | "cut" => {
                let Some(sel) = self.selection else {
                    self.status = "Select a region first (Select tool).".into();
                    return;
                };
                match self.doc.active_canvas().copy_region(sel) {
                    Some(frag) => {
                        self.status = format!(
                            "Copied {} x {} px from {}.",
                            frag.width,
                            frag.height,
                            self.doc.active_layer().name
                        );
                        self.clipboard = Some(frag);
                        if action == "cut" {
                            self.dirty = true;
                            self.history.push(&self.doc);
                            let fill = if self.doc.active == 0 { BACKGROUND } else { 0 };
                            self.doc.active_canvas_mut().fill_region(sel, fill);
                            self.refresh();
                            self.status = "Cut selection (undoable). Paste to place it.".into();
                        }
                    }
                    None => self.status = "Selection is outside the canvas.".into(),
                }
            }
            "paste" => {
                let Some(frag) = self.clipboard.clone() else {
                    self.status = "Nothing copied yet.".into();
                    return;
                };
                self.dirty = true;
                self.history.push(&self.doc);
                let (x, y) = self
                    .selection
                    .map(|s| (s.x + 16, s.y + 16))
                    .unwrap_or((24, 24));
                self.doc.active_canvas_mut().paste(&frag, x, y);
                self.selection = Some(Selection {
                    x,
                    y,
                    width: frag.width,
                    height: frag.height,
                });
                self.refresh();
                self.status = "Pasted onto the active layer (undoable).".into();
            }
            "delete" => {
                let Some(sel) = self.selection else {
                    self.status = "Select a region first (Select tool).".into();
                    return;
                };
                self.dirty = true;
                self.history.push(&self.doc);
                let fill = if self.doc.active == 0 { BACKGROUND } else { 0 };
                self.doc.active_canvas_mut().fill_region(sel, fill);
                self.refresh();
                self.status = "Selection deleted (undoable).".into();
            }
            "crop" => {
                let Some(sel) = self.selection else {
                    self.status = "Select a region first (Select tool).".into();
                    return;
                };
                let Some(clipped) = sel.clipped(self.doc.width, self.doc.height) else {
                    self.status = "Selection is outside the canvas.".into();
                    return;
                };
                if self.text_entry.is_some() && !self.commit_text_entry() {
                    return;
                }
                self.dirty = true;
                self.history.push(&self.doc);
                self.doc.crop(clipped);
                self.selection = None;
                self.refresh();
                self.status = format!(
                    "Cropped to {} x {} px, all layers.",
                    clipped.width, clipped.height
                );
            }
            _ => {}
        }
    }

    fn apply_resize(&mut self) {
        if self.text_entry.is_some() && !self.commit_text_entry() {
            return;
        }
        let (ow, oh) = (self.doc.width, self.doc.height);
        let (ox, oy) = if self.resize_centre {
            (
                (self.resize_w as i32 - ow as i32) / 2,
                (self.resize_h as i32 - oh as i32) / 2,
            )
        } else {
            (0, 0)
        };
        let snapshot = self.doc.clone();
        if self
            .doc
            .resize_canvas(self.resize_w, self.resize_h, ox, oy, BACKGROUND)
        {
            self.dirty = true;
            self.history.push(&snapshot);
            self.selection = None;
            self.selected_text = None;
            self.refresh();
            self.reset_view();
            self.status = format!(
                "Canvas resized {ow} x {oh} to {} x {} ({} anchored, undoable).",
                self.resize_w,
                self.resize_h,
                if self.resize_centre {
                    "centre"
                } else {
                    "top-left"
                }
            );
        } else {
            self.status =
                "Resize refused: size unchanged or past the canvas/project budget; nothing changed."
                    .into();
        }
    }

    fn apply_rename(&mut self) {
        let snapshot = self.doc.clone();
        let index = self.doc.active;
        if self.doc.rename_layer(index, &self.rename_text.clone()) {
            self.dirty = true;
            self.history.push(&snapshot);
            self.rename_text = self.doc.layers[index].name.clone();
            self.focus_rename = false;
            self.status = format!("Layer renamed to {}.", self.doc.layers[index].name);
        } else {
            self.status =
                "Rename refused: name is empty after removing control characters, or unchanged."
                    .into();
        }
    }

    fn note_recent_file(&mut self, path: &str) {
        self.recent_files.retain(|p| p != path);
        self.recent_files.insert(0, path.to_string());
        self.recent_files.truncate(8);
    }

    fn save_project(&mut self) {
        if self.path.trim().is_empty() {
            self.status = "Type a file path first; nothing saved.".into();
            return;
        }
        // Typed-but-uncommitted text is part of what the user
        // sees; commit it so the project contains it.
        if self.text_entry.is_some() && !self.commit_text_entry() {
            return; // status already explains; do not save without the text
        }
        let mut path = PathBuf::from(self.path.trim());
        path.set_extension(PROJECT_EXTENSION);
        // Same two-step overwrite confirm as PNG/BMP
        // export (proof round 10): Save Project used to
        // replace an existing project in one click.
        // symlink_metadata, not exists(): a broken symlink
        // at the target is still something to destroy.
        if std::fs::symlink_metadata(&path).is_ok()
            && self.pending_confirm.as_deref() != Some(&format!("overwrite:{}", path.display()))
        {
            self.pending_confirm = Some(format!("overwrite:{}", path.display()));
            self.status = format!(
                "{} already exists. Click Save Project again to overwrite it (atomic replace).",
                path.display()
            );
            return;
        }
        self.pending_confirm = None;
        // Checked + atomic: an unsavable document or a failed
        // write leaves any previous project file untouched.
        match save_project_file(&path, &self.doc) {
            Ok(bytes) => {
                self.path = path.display().to_string();
                self.dirty = false;
                self.note_recent_file(&self.path.clone());
                self.status = format!(
                    "Saved project {} ({} layers, {} editable text, masks/blend preserved, {} KB)",
                    path.display(),
                    self.doc.layers.len(),
                    self.doc.text_object_count(),
                    bytes / 1024
                );
            }
            Err(e) => {
                self.status = format!("Save project failed: {e}");
            }
        }
    }

    fn open_path(&mut self) {
        if self.path.trim().is_empty() {
            self.status = "Type a file path first; nothing opened.".into();
            return;
        }
        let path = PathBuf::from(self.path.trim());
        match read_open_file(&path) {
            Ok(bytes) if is_project(&bytes) => match decode_project(&bytes) {
                Ok(doc) => {
                    self.cancel_text_entry();
                    self.selected_text = None;
                    self.dirty = true;
                    self.history.push(&self.doc);
                    self.status = format!(
                        "Opened project {} ({} x {}, {} layers)",
                        path.display(),
                        doc.width,
                        doc.height,
                        doc.layers.len()
                    );
                    self.doc = doc;
                    self.dirty = false;
                    self.note_recent_file(&path.display().to_string());
                    self.selection = None;
                    self.mask_paint = None;
                    self.refresh();
                    self.reset_view();
                }
                Err(e) => self.status = format!("Open project failed: {e}"),
            },
            Ok(bytes) => match decode_to_canvas(&bytes) {
                Ok(canvas) => {
                    self.cancel_text_entry();
                    self.selected_text = None;
                    self.dirty = true;
                    self.history.push(&self.doc);
                    self.status = format!(
                        "Opened {} ({} x {}).",
                        path.display(),
                        canvas.width,
                        canvas.height
                    );
                    self.doc = Document::from_canvas(canvas, "Background");
                    self.mask_paint = None;
                    self.layer_scroll = 0;
                    self.dirty = false;
                    self.note_recent_file(&path.display().to_string());
                    self.selection = None;
                    self.refresh();
                    self.reset_view();
                }
                Err(e) => self.status = format!("Open failed: {e}"),
            },
            Err(e) => self.status = format!("Open failed: cannot read {}: {e}", path.display()),
        }
    }

    fn save_path(&mut self, ext: &str) {
        if self.path.trim().is_empty() {
            self.status = "Type a file path first; nothing saved.".into();
            return;
        }
        if self.text_entry.is_some() && !self.commit_text_entry() {
            return; // status already explains; do not export without the text
        }
        // Export is the flattened composite (text objects
        // baked in), never the edit-preview exclusion.
        self.canvas = self.doc.flatten();
        let mut path = PathBuf::from(self.path.trim());
        path.set_extension(ext);
        let bytes = if ext == "png" {
            encode_png_rgba(&self.canvas.pixels, self.canvas.width, self.canvas.height)
        } else {
            encode_bmp(&self.canvas)
        };
        if std::fs::symlink_metadata(&path).is_ok()
            && self.pending_confirm.as_deref() != Some(&format!("overwrite:{}", path.display()))
        {
            self.pending_confirm = Some(format!("overwrite:{}", path.display()));
            self.status = format!(
                "{} already exists. Click Save again to overwrite it (atomic replace).",
                path.display()
            );
            return;
        }
        self.pending_confirm = None;
        match write_atomic(&path, &bytes) {
            Ok(()) => {
                self.path = path.display().to_string();
                self.note_recent_file(&self.path.clone());
                self.status = if ext == "png" {
                    format!("Saved {} ({} KB PNG).", path.display(), bytes.len() / 1024)
                } else {
                    format!("Saved {} ({} KB).", path.display(), bytes.len() / 1024)
                };
            }
            Err(e) => self.status = format!("Save failed: cannot write {}: {e}", path.display()),
        }
    }

    fn apply_hex(&mut self) {
        let text = self.hex_text.trim().trim_start_matches('#').to_string();
        if text.len() == 6 {
            if let Ok(v) = u32::from_str_radix(&text, 16) {
                self.set_color(0xff00_0000 | v);
                self.status = format!("Colour #{text}.");
                return;
            }
        }
        self.status = "Hex colour needs 6 digits, e.g. #f06423.".into();
    }
}

// ---------- drawing ----------

fn tool_icon(p: &mut Painter, tool: Tool, c: Point, color: Color) {
    let (x, y) = (c.x, c.y);
    match tool {
        Tool::Pencil => {
            p.line(
                Point::new(x - 7.0, y + 7.0),
                Point::new(x + 5.0, y - 5.0),
                3.5,
                color,
            );
            p.polygon(
                &[
                    Point::new(x + 3.0, y - 8.0),
                    Point::new(x + 8.0, y - 3.0),
                    Point::new(x + 5.0, y - 5.0),
                ],
                color,
            );
            p.circle(Point::new(x - 7.0, y + 7.0), 1.8, color);
        }
        Tool::Brush => {
            p.line(
                Point::new(x + 7.0, y - 8.0),
                Point::new(x - 2.0, y + 1.0),
                4.0,
                color,
            );
            p.polygon(
                &[
                    Point::new(x - 2.0, y + 1.0),
                    Point::new(x - 8.0, y + 8.0),
                    Point::new(x + 1.0, y + 6.0),
                ],
                color,
            );
        }
        Tool::Eraser => {
            p.polygon(
                &[
                    Point::new(x - 8.0, y + 3.0),
                    Point::new(x + 1.0, y - 7.0),
                    Point::new(x + 8.0, y - 1.0),
                    Point::new(x + 2.0, y + 6.0),
                    Point::new(x - 4.0, y + 6.0),
                ],
                color,
            );
            p.line(
                Point::new(x - 8.0, y + 9.0),
                Point::new(x + 8.0, y + 9.0),
                2.0,
                color,
            );
        }
        Tool::Fill => {
            p.polygon(
                &[
                    Point::new(x - 8.0, y - 2.0),
                    Point::new(x - 1.0, y - 8.0),
                    Point::new(x + 6.0, y - 1.0),
                    Point::new(x - 1.0, y + 6.0),
                ],
                color,
            );
            p.circle(Point::new(x + 6.0, y + 6.0), 3.0, color);
        }
        Tool::Line => {
            p.line(
                Point::new(x - 8.0, y + 8.0),
                Point::new(x + 8.0, y - 8.0),
                3.0,
                color,
            );
            p.circle(Point::new(x - 8.0, y + 8.0), 2.4, color);
            p.circle(Point::new(x + 8.0, y - 8.0), 2.4, color);
        }
        Tool::Rect => {
            p.border(Rect::new(x - 8.0, y - 6.0, 16.0, 12.0), 1.0, 2.6, color);
        }
        Tool::Ellipse => {
            p.circle_border(c, 8.0, 2.6, color);
        }
        Tool::Spray => {
            p.border(Rect::new(x - 3.0, y - 9.0, 7.0, 13.0), 2.0, 2.4, color);
            for (dx, dy) in [(8.0, -7.0), (10.0, -2.0), (8.0, 3.0), (5.0, -10.0)] {
                p.circle(Point::new(x + dx, y + dy), 1.5, color);
            }
            p.line(
                Point::new(x - 3.0, y + 4.0),
                Point::new(x - 3.0, y + 9.0),
                2.4,
                color,
            );
        }
        Tool::Gradient => {
            for i in 0..4 {
                let a = 70 + i * 60;
                p.fill_rect(
                    Rect::new(x - 9.0 + i as f32 * 4.5, y - 7.0, 4.5, 14.0),
                    color.with_alpha(a as u8),
                );
            }
            p.border(Rect::new(x - 9.0, y - 7.0, 18.0, 14.0), 1.0, 1.8, color);
        }
        Tool::Rounded => {
            p.border(Rect::new(x - 8.0, y - 6.0, 16.0, 12.0), 5.0, 2.6, color);
        }
        Tool::Triangle => {
            p.line(
                Point::new(x, y - 8.0),
                Point::new(x - 8.0, y + 7.0),
                2.6,
                color,
            );
            p.line(
                Point::new(x - 8.0, y + 7.0),
                Point::new(x + 8.0, y + 7.0),
                2.6,
                color,
            );
            p.line(
                Point::new(x + 8.0, y + 7.0),
                Point::new(x, y - 8.0),
                2.6,
                color,
            );
        }
        Tool::Star => {
            let mut pts = Vec::new();
            for i in 0..10 {
                let r = if i % 2 == 0 { 9.0 } else { 4.0 };
                let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::TAU / 10.0;
                pts.push(Point::new(x + a.cos() * r, y + a.sin() * r));
            }
            p.polygon(&pts, color);
        }
        Tool::Select => {
            // Dashed rectangle.
            for i in 0..3 {
                let dx = -9.0 + i as f32 * 7.0;
                p.line(
                    Point::new(x + dx, y - 7.0),
                    Point::new(x + dx + 4.0, y - 7.0),
                    2.2,
                    color,
                );
                p.line(
                    Point::new(x + dx, y + 7.0),
                    Point::new(x + dx + 4.0, y + 7.0),
                    2.2,
                    color,
                );
            }
            for i in 0..2 {
                let dy = -7.0 + i as f32 * 8.0;
                p.line(
                    Point::new(x - 9.0, y + dy),
                    Point::new(x - 9.0, y + dy + 4.0),
                    2.2,
                    color,
                );
                p.line(
                    Point::new(x + 9.0, y + dy),
                    Point::new(x + 9.0, y + dy + 4.0),
                    2.2,
                    color,
                );
            }
        }
        Tool::Text => {
            // Serif-style capital A drawn from strokes, over a
            // baseline rule: reads as "text" at toolbar size.
            p.line(
                Point::new(x, y - 8.0),
                Point::new(x - 6.0, y + 4.0),
                3.0,
                color,
            );
            p.line(
                Point::new(x, y - 8.0),
                Point::new(x + 6.0, y + 4.0),
                3.0,
                color,
            );
            p.line(
                Point::new(x - 3.6, y + 0.0),
                Point::new(x + 3.6, y + 0.0),
                2.6,
                color,
            );
            p.line(
                Point::new(x - 8.0, y + 7.5),
                Point::new(x + 8.0, y + 7.5),
                2.0,
                color,
            );
        }
        Tool::Picker => {
            p.line(
                Point::new(x + 6.0, y - 8.0),
                Point::new(x - 3.0, y + 3.0),
                4.5,
                color,
            );
            p.line(
                Point::new(x - 3.0, y + 3.0),
                Point::new(x - 7.0, y + 8.0),
                2.2,
                color,
            );
            p.circle(Point::new(x + 7.0, y - 7.0), 3.2, color);
        }
    }
}

/// Clamp one pan axis: while the canvas fits the viewport
/// the pan is zero (centred); once it overflows, the pan
/// range is exactly the range where the canvas still covers
/// the whole viewport (no gap at either edge).
fn clamp_pan_axis(pan: f32, home: f32, dest_len: f32, vp_origin: f32, vp_len: f32) -> f32 {
    if !pan.is_finite() || dest_len <= vp_len {
        return 0.0;
    }
    let lo = vp_origin + vp_len - dest_len - home;
    let hi = vp_origin - home;
    pan.clamp(lo, hi)
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = app.a11y.palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();

    // Layout regions.
    let toolbar_y = chrome::title_h() + 10.0;
    let content_y = toolbar_y + 50.0;
    let content_h = h - chrome::status_h() - content_y - 12.0;
    let tools_w = 156.0;
    let palette_w = 236.0;
    let canvas_area = Rect::new(
        16.0 + tools_w + 12.0,
        content_y,
        w - 32.0 - tools_w - palette_w - 24.0,
        content_h,
    );
    // Canvas viewport: inside the card, above the zoom
    // controls row (40px tall at the card bottom).
    let canvas_viewport = Rect::new(
        canvas_area.x() + 1.0,
        canvas_area.y() + 1.0,
        (canvas_area.width() - 2.0).max(0.0),
        (canvas_area.height() - 50.0).max(0.0),
    );
    app.canvas_viewport = canvas_viewport;

    {
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        chrome::draw_background(&mut p, w, h, app.kind, &pal);
        chrome::draw_titlebar(
            text,
            &mut p,
            w,
            "Crabby Paint",
            "Layered raster drawing",
            app.kind,
            &pal,
            &mut app.hits,
        );
        draw_toolbar(app, text, &mut p, toolbar_y, w, &pal);
        app.hits.push_semantic(
            canvas_viewport,
            "canvas",
            HitMeta::button(format!(
                "Canvas {} by {} pixels, {} tool, layer {}",
                app.canvas.width,
                app.canvas.height,
                app.tool.label(),
                app.doc.active_layer().name
            ))
            .role(ui::Role::Image),
        );
        draw_tools(
            app, text, &mut p, 16.0, content_y, tools_w, content_h, &pal, glass,
        );
        draw_palette(
            app,
            text,
            &mut p,
            w - 16.0 - palette_w,
            content_y,
            palette_w,
            content_h,
            &pal,
            glass,
        );
        // Canvas backdrop panel + checkerboard (transparency).
        chrome::card(&mut p, canvas_area, &pal, glass);
        let fit = (canvas_area.width() - 32.0) / app.canvas.width as f32;
        let fit = fit.min((canvas_area.height() - 64.0) / app.canvas.height as f32);
        let cs = (fit * app.zoom).max(0.02);
        let dest_w = app.canvas.width as f32 * cs;
        let dest_h = app.canvas.height as f32 * cs;
        let home = Point::new(
            canvas_area.x() + (canvas_area.width() - dest_w) / 2.0,
            canvas_area.y() + (canvas_area.height() - 36.0 - dest_h) / 2.0,
        );
        app.canvas_home = home;
        app.canvas_dest = Rect::new(home.x, home.y, dest_w, dest_h);
        app.clamp_pan();
        let dest = app.canvas_dest;
        app.canvas_scale = cs;
        p.push_clip(canvas_viewport);
        p.shadow(
            dest,
            4.0,
            Point::new(0.0, 3.0),
            10.0,
            Color::BLACK.with_alpha(50),
        );
        // Checkerboard under the canvas.
        let cell: f32 = 12.0;
        let mut yy = dest.y();
        let mut row = 0;
        while yy < dest.y() + dest.height() {
            let mut xx = dest.x();
            let mut col = 0;
            while xx < dest.x() + dest.width() {
                let shade = if (row + col) % 2 == 0 {
                    Color::WHITE
                } else {
                    chrome::hex(0xd8dee6)
                };
                p.fill_rect(
                    Rect::new(
                        xx,
                        yy,
                        cell.min(dest.x() + dest.width() - xx),
                        cell.min(dest.y() + dest.height() - yy),
                    ),
                    shade,
                );
                xx += cell;
                col += 1;
            }
            yy += cell;
            row += 1;
        }
        p.pop_clip();
    }

    // Blit canvas pixels (nearest neighbour, alpha over checker).
    blit_canvas(app, fb, scale);

    {
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        // Canvas overlays (border, shape preview, brush ring,
        // selection/text handles, text entry) clip to the
        // viewport; the IME candidate popup and everything
        // after it draw unclipped.
        p.push_clip(canvas_viewport);
        let mut canvas_clipped = true;
        p.border(app.canvas_dest, 2.0, 1.0, pal.border);
        // Shape preview.
        if app.drawing && app.tool.is_shape() {
            if let (Some((sx, sy)), Some((ex, ey))) = (app.shape_start, app.shape_end) {
                let to_dest = |cx: f32, cy: f32| {
                    Point::new(
                        app.canvas_dest.x() + cx * app.canvas_scale,
                        app.canvas_dest.y() + cy * app.canvas_scale,
                    )
                };
                let a = to_dest(sx, sy);
                let b = to_dest(ex, ey);
                let preview = Color::from_argb_u32(app.color).with_alpha(190);
                match app.tool {
                    Tool::Line => p.line(a, b, 2.5, preview),
                    Tool::Rect => {
                        let r = Rect::from_corners(a, b);
                        if app.fill_shapes {
                            p.fill_rect(r, preview);
                        } else {
                            p.border(r, 0.0, 2.5, preview);
                        }
                    }
                    Tool::Triangle => {
                        let apex = Point::new((a.x + b.x) / 2.0, a.y.min(b.y));
                        p.line(apex, Point::new(a.x.min(b.x), a.y.max(b.y)), 2.5, preview);
                        p.line(
                            Point::new(a.x.min(b.x), a.y.max(b.y)),
                            Point::new(a.x.max(b.x), a.y.max(b.y)),
                            2.5,
                            preview,
                        );
                        p.line(Point::new(a.x.max(b.x), a.y.max(b.y)), apex, 2.5, preview);
                    }
                    Tool::Rounded | Tool::Star | Tool::Gradient | Tool::Select => {
                        let r = Rect::from_corners(a, b);
                        if app.tool == Tool::Gradient {
                            p.fill_rect(r, preview.with_alpha(110));
                        }
                        p.border(
                            r,
                            if app.tool == Tool::Rounded { 10.0 } else { 0.0 },
                            2.5,
                            preview,
                        );
                    }
                    Tool::Ellipse => {
                        let center = Point::new((a.x + b.x) / 2.0, (a.y + b.y) / 2.0);
                        let rx = (a.x - b.x).abs() / 2.0;
                        let ry = (a.y - b.y).abs() / 2.0;
                        if app.fill_shapes {
                            // Approximate with stacked lines.
                            let steps = (ry * 2.0).ceil().max(1.0) as i32;
                            for i in 0..=steps {
                                let t = i as f32 / steps as f32 * 2.0 - 1.0;
                                let half = rx * (1.0 - t * t).max(0.0).sqrt();
                                p.line(
                                    Point::new(center.x - half, center.y + t * ry),
                                    Point::new(center.x + half, center.y + t * ry),
                                    1.6,
                                    preview,
                                );
                            }
                        } else {
                            let steps = 64;
                            let mut prev: Option<Point> = None;
                            for i in 0..=steps {
                                let ang = i as f32 / steps as f32 * std::f32::consts::TAU;
                                let pt = Point::new(
                                    center.x + ang.cos() * rx,
                                    center.y + ang.sin() * ry,
                                );
                                if let Some(prev) = prev {
                                    p.line(prev, pt, 2.5, preview);
                                }
                                prev = Some(pt);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // Brush cursor ring.
        if let Some((cx, cy)) = app.cursor_canvas {
            if matches!(app.tool, Tool::Brush | Tool::Eraser | Tool::Spray) {
                let center = Point::new(
                    app.canvas_dest.x() + (cx as f32 + 0.5) * app.canvas_scale,
                    app.canvas_dest.y() + (cy as f32 + 0.5) * app.canvas_scale,
                );
                p.circle_border(
                    center,
                    (app.brush_radius * app.canvas_scale).max(2.0),
                    1.4,
                    CRAB.with_alpha(200),
                );
            }
        }
        // Selection outline (dashed, with eight drag
        // handles). During a drag-handle scale the outline
        // previews the target rectangle; the pixels commit
        // on release.
        if let Some(sel) = app
            .selection_drag
            .as_ref()
            .map(|drag| drag.target)
            .or(app.selection)
        {
            let x0 = app.canvas_dest.x() + sel.x as f32 * app.canvas_scale;
            let y0 = app.canvas_dest.y() + sel.y as f32 * app.canvas_scale;
            let x1 = x0 + sel.width as f32 * app.canvas_scale;
            let y1 = y0 + sel.height as f32 * app.canvas_scale;
            let dash = |p: &mut Painter, a: Point, b: Point| {
                let len = ((b.x - a.x).powi(2) + (b.y - a.y).powi(2)).sqrt();
                let steps = (len / 7.0).ceil().max(1.0) as i32;
                for i in 0..steps {
                    if i % 2 == 0 {
                        let t0 = i as f32 / steps as f32;
                        let t1 = ((i + 1) as f32 / steps as f32).min(1.0);
                        p.line(
                            Point::new(a.x + (b.x - a.x) * t0, a.y + (b.y - a.y) * t0),
                            Point::new(a.x + (b.x - a.x) * t1, a.y + (b.y - a.y) * t1),
                            1.8,
                            CRAB,
                        );
                    }
                }
            };
            dash(&mut p, Point::new(x0, y0), Point::new(x1, y0));
            dash(&mut p, Point::new(x1, y0), Point::new(x1, y1));
            dash(&mut p, Point::new(x1, y1), Point::new(x0, y1));
            dash(&mut p, Point::new(x0, y1), Point::new(x0, y0));
            // Eight handles at constant screen size: corners
            // and edge midpoints, matching SelectionHandle.
            let (mx, my) = ((x0 + x1) / 2.0, (y0 + y1) / 2.0);
            for (hx, hy) in [
                (x0, y0),
                (mx, y0),
                (x1, y0),
                (x1, my),
                (x1, y1),
                (mx, y1),
                (x0, y1),
                (x0, my),
            ] {
                p.fill_rect(Rect::new(hx - 3.5, hy - 3.5, 7.0, 7.0), CRAB);
                p.border(
                    Rect::new(hx - 3.5, hy - 3.5, 7.0, 7.0),
                    0.0,
                    1.0,
                    Color::WHITE,
                );
            }
        }
        // Selected text object: dashed outline + corner
        // handles (same language as the rectangular
        // selection), only in the Text tool and not while
        // that object is being re-edited (the entry box
        // already frames it).
        if app.tool == Tool::Text && app.text_entry.is_none() {
            if let Some((layer, id)) = app.selected_text {
                if let Some(obj) = app.doc.text_object(layer, id) {
                    let cs = app.canvas_scale;
                    let x0 = app.canvas_dest.x() + obj.x * cs - 6.0;
                    let y0 = app.canvas_dest.y() + obj.y * cs - 6.0;
                    let x1 = app.canvas_dest.x() + (obj.x + obj.width) * cs + 6.0;
                    let y1 = app.canvas_dest.y() + (obj.y + obj.height) * cs + 6.0;
                    let dash = |p: &mut Painter, a: Point, b: Point| {
                        let len = ((b.x - a.x).powi(2) + (b.y - a.y).powi(2)).sqrt();
                        let steps = (len / 7.0).ceil().max(1.0) as i32;
                        for i in 0..steps {
                            if i % 2 == 0 {
                                let t0 = i as f32 / steps as f32;
                                let t1 = ((i + 1) as f32 / steps as f32).min(1.0);
                                p.line(
                                    Point::new(a.x + (b.x - a.x) * t0, a.y + (b.y - a.y) * t0),
                                    Point::new(a.x + (b.x - a.x) * t1, a.y + (b.y - a.y) * t1),
                                    1.8,
                                    CRAB,
                                );
                            }
                        }
                    };
                    dash(&mut p, Point::new(x0, y0), Point::new(x1, y0));
                    dash(&mut p, Point::new(x1, y0), Point::new(x1, y1));
                    dash(&mut p, Point::new(x1, y1), Point::new(x0, y1));
                    dash(&mut p, Point::new(x0, y1), Point::new(x0, y0));
                    for (hx, hy) in [(x0, y0), (x1, y0), (x1, y1), (x0, y1)] {
                        p.fill_rect(Rect::new(hx - 3.5, hy - 3.5, 7.0, 7.0), CRAB);
                        p.border(
                            Rect::new(hx - 3.5, hy - 3.5, 7.0, 7.0),
                            0.0,
                            1.0,
                            Color::WHITE,
                        );
                    }
                }
            }
        }
        // In-progress text entry: dashed box, live preview in
        // the foreground colour, caret after the last line.
        // An IME composition rides at the end of the last
        // line: preedit underlined, the converting clause
        // highlighted with a thicker underline, caret at the
        // composition cursor, and the candidate list (when
        // the backend supplies one) as a popup under the box.
        // Preview size tracks canvas zoom; commit rasterizes
        // at exact canvas pixels, committed text only.
        app.ime_anchor = None;
        if let Some(entry) = &app.text_entry {
            let cs = app.canvas_scale;
            let disp_size = (app.text_size * cs).max(6.0);
            // Clone the small display model so the painter can
            // borrow the glyph cache / chosen face freely.
            let display = entry.display_text();
            let committed_last = entry.text.rsplit('\n').next().unwrap_or("").to_string();
            let composition = entry.composition.clone().filter(|c| !c.is_empty());
            let candidates = entry.candidates.clone().filter(|c| !c.is_empty());
            let entry_blank = entry.is_blank() && composition.is_none();
            let (entry_x, entry_y) = (entry.x, entry.y);
            let lines: Vec<&str> = display.split('\n').collect();
            // Live preview measures/draws in the chosen face
            // when one is picked — the same glyphs commit
            // will rasterize, not a UI-font stand-in.
            let measure = |l: &str| match &app.text_font {
                Some(font) => font.measure(l, disp_size),
                None => text.width(l, disp_size),
            };
            let text_w = lines.iter().map(|l| measure(l)).fold(0.0f32, f32::max);
            let line_h = app.text_size * 1.25 * cs;
            let box_w = (text_w + 16.0).max(150.0 * cs).max(90.0);
            let box_h = line_h * lines.len() as f32 + 12.0;
            let bx = app.canvas_dest.x() + entry_x * cs - 8.0;
            let by = app.canvas_dest.y() + entry_y * cs - 6.0;
            let r = Rect::new(bx, by, box_w, box_h);
            app.ime_anchor = Some(r);
            p.fill_rect(r, Color::WHITE.with_alpha(52));
            // Dashed CRAB border (same language as selection).
            let dash_edge = |p: &mut Painter, a: Point, b: Point| {
                let len = ((b.x - a.x).powi(2) + (b.y - a.y).powi(2)).sqrt();
                let steps = (len / 7.0).ceil().max(1.0) as i32;
                for i in 0..steps {
                    if i % 2 == 0 {
                        let t0 = i as f32 / steps as f32;
                        let t1 = ((i + 1) as f32 / steps as f32).min(1.0);
                        p.line(
                            Point::new(a.x + (b.x - a.x) * t0, a.y + (b.y - a.y) * t0),
                            Point::new(a.x + (b.x - a.x) * t1, a.y + (b.y - a.y) * t1),
                            1.8,
                            CRAB,
                        );
                    }
                }
            };
            let (x0, y0, x1, y1) = (r.x(), r.y(), r.x() + r.width(), r.y() + r.height());
            dash_edge(&mut p, Point::new(x0, y0), Point::new(x1, y0));
            dash_edge(&mut p, Point::new(x1, y0), Point::new(x1, y1));
            dash_edge(&mut p, Point::new(x1, y1), Point::new(x0, y1));
            dash_edge(&mut p, Point::new(x0, y1), Point::new(x0, y0));
            let ink = Color::from_argb_u32(app.color);
            let last_baseline = by + 6.0 + disp_size * 0.92 + (lines.len() - 1) as f32 * line_h;
            // Converting-clause highlight behind the glyphs.
            if let Some(comp) = &composition {
                if let Some((sel_start, sel_end)) = comp.selection {
                    let prefix_w = measure(&committed_last) + measure(&comp.text[..sel_start]);
                    let sel_w = measure(&comp.text[sel_start..sel_end]);
                    let top = by + 6.0 + (lines.len() - 1) as f32 * line_h;
                    p.fill_rect(
                        Rect::new(bx + 8.0 + prefix_w, top + 2.0, sel_w, line_h - 4.0),
                        CRAB.with_alpha(64),
                    );
                }
            }
            for (i, line) in lines.iter().enumerate() {
                let baseline = by + 6.0 + disp_size * 0.92 + i as f32 * line_h;
                match &app.text_font {
                    Some(font) => {
                        // Clone-free split borrow: cache and
                        // chosen face are disjoint fields.
                        let (cache, font) = (&mut app.glyph_cache, font);
                        draw_face_text(
                            &mut p,
                            cache,
                            usize::MAX,
                            font,
                            line,
                            bx + 8.0,
                            baseline,
                            disp_size,
                            ink,
                            app.text_bold,
                            f32::MAX,
                        );
                    }
                    None if app.text_bold => {
                        text.draw_bold(&mut p, line, bx + 8.0, baseline, disp_size, ink)
                    }
                    None => text.draw(&mut p, line, bx + 8.0, baseline, disp_size, ink),
                }
            }
            // Composition underline under the preedit span,
            // thicker under the converting clause.
            if let Some(comp) = &composition {
                let start_x = bx + 8.0 + measure(&committed_last);
                let underline_y = last_baseline + (disp_size * 0.12).max(3.0);
                p.fill_rect(
                    Rect::new(
                        start_x,
                        underline_y,
                        measure(&comp.text),
                        (disp_size * 0.045).max(1.6),
                    ),
                    CRAB,
                );
                if let Some((sel_start, sel_end)) = comp.selection {
                    p.fill_rect(
                        Rect::new(
                            start_x + measure(&comp.text[..sel_start]),
                            underline_y,
                            measure(&comp.text[sel_start..sel_end]),
                            (disp_size * 0.09).max(3.0),
                        ),
                        CRAB,
                    );
                }
            }
            // Caret: at the composition cursor while composing,
            // else at the end of the last line.
            let caret_w = match &composition {
                Some(comp) => {
                    measure(&committed_last)
                        + measure(&comp.text[..comp.cursor.min(comp.text.len())])
                }
                None => measure(lines.last().copied().unwrap_or("")),
            };
            let caret_x = bx + 8.0 + caret_w + 2.0;
            let caret_top = by + 6.0 + (lines.len() - 1) as f32 * line_h;
            p.line(
                Point::new(caret_x, caret_top + 2.0),
                Point::new(caret_x, caret_top + line_h - 2.0),
                2.0,
                CRAB,
            );
            if entry_blank {
                text.draw(
                    &mut p,
                    "Type here",
                    bx + 14.0,
                    by + 6.0 + disp_size.min(16.0) * 0.92,
                    disp_size.min(16.0),
                    pal.muted,
                );
            }
            // Candidate popup under the entry box (flipped
            // above it when it would leave the window). Rows
            // are numbered like IME candidate windows; the
            // highlight is the IME's selection. Candidate
            // glyphs use the chosen face when one is picked,
            // so a CJK family shows real candidates.
            if let Some(candidates) = &candidates {
                let page = candidates.page();
                if !page.is_empty() {
                    let row_h = 30.0;
                    let cand_size = 17.0;
                    let measure_cand = |l: &str| match &app.text_font {
                        Some(font) => font.measure(l, cand_size),
                        None => text.width(l, cand_size),
                    };
                    let content_w = page
                        .iter()
                        .map(|(_, item, _)| measure_cand(item))
                        .fold(0.0f32, f32::max);
                    let popup_w = (content_w + 56.0).clamp(170.0, 420.0);
                    let popup_h = page.len() as f32 * row_h + 10.0;
                    let px = bx.min((w - popup_w - 8.0).max(8.0));
                    let mut py = by + box_h + 6.0;
                    if py + popup_h > h - chrome::status_h() - 8.0 {
                        py = (by - popup_h - 6.0).max(8.0);
                    }
                    let popup = Rect::new(px, py, popup_w, popup_h);
                    if canvas_clipped {
                        p.pop_clip();
                        canvas_clipped = false;
                    }
                    p.shadow(
                        popup,
                        8.0,
                        Point::new(0.0, 4.0),
                        16.0,
                        Color::rgba(0, 0, 0, 90),
                    );
                    p.rounded_rect(popup, 8.0, pal.card);
                    p.border(popup, 8.0, 1.0, pal.border_strong);
                    for (row, (_index, item, selected)) in page.into_iter().enumerate() {
                        let ry = py + 5.0 + row as f32 * row_h;
                        if selected {
                            p.rounded_rect(
                                Rect::new(px + 5.0, ry, popup_w - 10.0, row_h),
                                6.0,
                                CRAB.with_alpha(52),
                            );
                        }
                        text.draw(
                            &mut p,
                            &(row + 1).to_string(),
                            px + 14.0,
                            ry + row_h / 2.0 + 5.0,
                            12.0,
                            pal.muted,
                        );
                        match &app.text_font {
                            Some(font) => {
                                let (cache, font) = (&mut app.glyph_cache, font);
                                draw_face_text(
                                    &mut p,
                                    cache,
                                    usize::MAX,
                                    font,
                                    item,
                                    px + 38.0,
                                    ry + row_h / 2.0 + 6.0,
                                    cand_size,
                                    pal.ink,
                                    false,
                                    popup_w - 48.0,
                                );
                            }
                            None => text.draw(
                                &mut p,
                                item,
                                px + 38.0,
                                ry + row_h / 2.0 + 6.0,
                                cand_size,
                                pal.ink,
                            ),
                        }
                    }
                }
            }
        }
        if canvas_clipped {
            p.pop_clip();
        }
        // Edge scrollbars while the zoomed canvas overflows
        // the viewport: draggable, and keyboard/AT adjustable
        // (Left/Right) via adjust_slider.
        app.pan_hbar = None;
        app.pan_vbar = None;
        let dest = app.canvas_dest;
        if dest.width() > canvas_viewport.width() + 0.5 {
            let track = Rect::new(
                canvas_viewport.x() + 6.0,
                canvas_viewport.y() + canvas_viewport.height() - 12.0,
                (canvas_viewport.width() - 24.0).max(0.0),
                8.0,
            );
            let pos = (canvas_viewport.x() - dest.x()) / (dest.width() - canvas_viewport.width());
            chrome::draw_scrollbar(
                &mut p,
                track,
                &pal,
                canvas_viewport.width() / dest.width(),
                pos,
                false,
            );
            app.hits.push_semantic(
                track.inflate(4.0),
                "pan-h",
                HitMeta::button(format!(
                    "Pan canvas horizontally, {:.0}% across",
                    pos.clamp(0.0, 1.0) * 100.0
                ))
                .role(ui::Role::ScrollBar)
                .group("Zoom"),
            );
            app.pan_hbar = Some(track);
        }
        if dest.height() > canvas_viewport.height() + 0.5 {
            let track = Rect::new(
                canvas_viewport.x() + canvas_viewport.width() - 12.0,
                canvas_viewport.y() + 6.0,
                8.0,
                (canvas_viewport.height() - 24.0).max(0.0),
            );
            let pos = (canvas_viewport.y() - dest.y()) / (dest.height() - canvas_viewport.height());
            chrome::draw_scrollbar(
                &mut p,
                track,
                &pal,
                canvas_viewport.height() / dest.height(),
                pos,
                true,
            );
            app.hits.push_semantic(
                track.inflate(4.0),
                "pan-v",
                HitMeta::button(format!(
                    "Pan canvas vertically, {:.0}% down",
                    pos.clamp(0.0, 1.0) * 100.0
                ))
                .role(ui::Role::ScrollBar)
                .group("Zoom"),
            );
            app.pan_vbar = Some(track);
        }
        // Zoom controls under the canvas.
        let zy = canvas_area.y() + canvas_area.height() - 40.0;
        let mut zx = canvas_area.x() + 14.0;
        let fit_label = crabby_paint::strings::tr(&app.lang, "fit");
        for (label, id) in [("-", "zoom-out"), (fit_label, "zoom-fit"), ("+", "zoom-in")] {
            let a11y_label = match id {
                "zoom-out" => "Zoom out",
                "zoom-in" => "Zoom in",
                _ => "Zoom to fit",
            };
            // Fit label widens with its translation
            // (Ajustar/Ajuster/Einpassen), never truncates.
            let bw = if id == "zoom-fit" {
                (text.width(label, 11.5) + 24.0).max(52.0)
            } else {
                40.0
            };
            let r = Rect::new(zx, zy, bw, 32.0);
            small_button(
                text,
                &mut p,
                r,
                label,
                Btn::Normal,
                &pal,
                r.contains(app.hover),
            );
            app.hits
                .push_semantic(r, id, HitMeta::button(a11y_label).group("Zoom"));
            zx += bw + 8.0;
        }
        let pct = format!("{:.0}%", app.canvas_scale * 100.0);
        text.draw(&mut p, &pct, zx + 4.0, zy + 20.0, 13.0, pal.muted);
        let dims = format!("{} x {} px", app.canvas.width, app.canvas.height);
        text.draw_right(
            &mut p,
            &dims,
            canvas_area.x() + canvas_area.width() - 14.0,
            zy + 20.0,
            13.0,
            pal.muted,
            false,
        );
        if app.demo {
            let label = crabby_paint::strings::tr(&app.lang, "demo_artwork");
            let cw = text.width(label, 11.0) + 18.0;
            let r = Rect::new(canvas_area.x() + 14.0, canvas_area.y() + 12.0, cw, 22.0);
            p.rounded_rect(r, 11.0, CRAB.with_alpha(40));
            p.border(r, 11.0, 1.0, CRAB.with_alpha(160));
            text.draw_center(
                &mut p,
                label,
                r.x() + cw / 2.0,
                canvas_area.y() + 27.0,
                11.0,
                CRAB,
                true,
            );
        }
        let cursor = app
            .cursor_canvas
            .map(|(x, y)| format!("  ·  {x}, {y}"))
            .unwrap_or_default();
        let right = format!(
            "{}{}  ·  {}{}  ·  #{:06x}{}",
            if app.dirty { "Unsaved  ·  " } else { "" },
            app.tool.label(),
            app.doc.active_layer().name,
            match app.mask_paint {
                Some(0) => " · mask Hide",
                Some(_) => " · mask Reveal",
                None => "",
            },
            app.color & 0xffffff,
            cursor
        );
        draw_dynamics_panel(app, text, &mut p, canvas_area, &pal, glass);
        draw_image_panel(app, text, &mut p, canvas_area, &pal, glass);
        draw_font_picker(app, text, &mut p, w, h, &pal);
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
        if app.font_picker_open {
            // Modal: keyboard/AT see only dialog controls.
            app.hits.retain_id_prefix("font");
        }
        app.a11y.sync_hits(&app.hits);
        app.a11y.draw_focus_ring(&mut p, &pal);
        if let (Some(node), _issues) = app.a11y.publish("Crabby Paint", Rect::new(0.0, 0.0, w, h)) {
            app.a11y_shared.set(node);
        }
    }
}

fn blit_canvas(app: &App, fb: &mut Framebuffer, scale: f32) {
    let dest = app.canvas_dest;
    // Only the part inside the canvas viewport is visible;
    // a zoomed dest rect extends past the chrome.
    let Some(visible) = dest.intersect(app.canvas_viewport) else {
        return;
    };
    let (fb_w, fb_h) = (fb.width() as i32, fb.height() as i32);
    let x0 = (visible.x() * scale).ceil() as i32;
    let y0 = (visible.y() * scale).ceil() as i32;
    let x1 = ((visible.x() + visible.width()) * scale).floor() as i32;
    let y1 = ((visible.y() + visible.height()) * scale).floor() as i32;
    let pixels = fb.pixels_mut();
    for dy in y0.max(0)..y1.min(fb_h) {
        let cy = (((dy as f32 / scale) - dest.y()) / app.canvas_scale) as i32;
        if cy < 0 || cy >= app.canvas.height as i32 {
            continue;
        }
        for dx in x0.max(0)..x1.min(fb_w) {
            let cx = (((dx as f32 / scale) - dest.x()) / app.canvas_scale) as i32;
            if cx < 0 || cx >= app.canvas.width as i32 {
                continue;
            }
            let src = app.canvas.pixels[(cy as u32 * app.canvas.width + cx as u32) as usize];
            let i = (dy * fb_w + dx) as usize;
            pixels[i] = crabby_paint::blend_over(pixels[i], src);
        }
    }
}

/// Compact button for dense grids: chrome::button fits labels
/// inside 16px-per-side padding, which truncates short labels in
/// narrow cells ("Add" -> "..."). This draws the same visual
/// language with the label centred at full width.
fn small_button(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    hover: bool,
) {
    let (fill, ink) = match style {
        Btn::Accent => (CRAB, Color::WHITE),
        Btn::Selected => (pal.card_sel, pal.ink),
        Btn::Disabled => (pal.key.with_alpha(110), pal.faint),
        Btn::Ghost => (if hover { pal.chip } else { Color::TRANSPARENT }, pal.muted),
        _ => (if hover { pal.card_sel } else { pal.key }, pal.ink),
    };
    if style != Btn::Ghost || hover {
        p.rounded_rect(r, 8.0, fill);
        p.border(r, 8.0, 1.0, pal.border);
    }
    // Shrink long (translated) labels to fit the cell
    // instead of truncating/overflowing it; 8pt floor
    // keeps dense-grid abbreviations legible.
    let label_w = text.width(label, 11.5);
    let size = if label_w > r.width() - 4.0 {
        (11.5 * (r.width() - 4.0) / label_w).clamp(8.0, 10.0)
    } else {
        11.5
    };
    text.draw_center(
        p,
        label,
        r.x() + r.width() / 2.0,
        r.y() + r.height() / 2.0 + 4.0,
        size,
        ink,
        style == Btn::Accent,
    );
}

/// Brush dynamics panel: overlay card over the canvas wiring
/// paint_ops (opacity / velocity thinning / taper / stabilizer /
/// spacing) plus fill tolerance and gradient angle. Sliders are
/// click-to-set; preset chips set coherent combinations.
fn draw_dynamics_panel(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    canvas_area: Rect,
    pal: &Pal,
    glass: bool,
) {
    app.dyn_slider_rects.clear();
    app.dynamics_panel_rect = None;
    if !app.dynamics_open {
        return;
    }
    let w = 308.0;
    let h: f32 = 452.0;
    let panel = Rect::new(
        canvas_area.x() + canvas_area.width() - w - 12.0,
        canvas_area.y() + 12.0,
        w,
        h.min(canvas_area.height() - 56.0),
    );
    app.dynamics_panel_rect = Some(panel);
    p.shadow(
        panel,
        14.0,
        Point::new(0.0, 4.0),
        16.0,
        Color::BLACK.with_alpha(70),
    );
    chrome::card(p, panel, pal, glass);
    p.border(panel, 14.0, 1.0, pal.border);
    chrome::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "brush_dynamics"),
        panel.x() + 16.0,
        panel.y() + 28.0,
        pal,
    );
    text.draw(
        p,
        "Applies to Brush and Pencil strokes",
        panel.x() + 16.0,
        panel.y() + 48.0,
        11.5,
        pal.muted,
    );
    // Preset chips.
    let presets: [(&str, &str); 4] = [
        ("Plain", "dyn-preset:plain"),
        ("Ink", "dyn-preset:ink"),
        ("Marker", "dyn-preset:marker"),
        ("Calligraphy", "dyn-preset:calligraphy"),
    ];
    let mut px = panel.x() + 16.0;
    for (label, id) in presets {
        let bw = text.width(label, 11.5) + 22.0;
        let r = Rect::new(px, panel.y() + 58.0, bw, 28.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(format!("{label} brush preset")).group("Brush presets"),
        );
        px += bw + 6.0;
    }
    // Sliders.
    let sliders = app.dynamics_sliders();
    for (i, (label, value, min, max)) in sliders.iter().enumerate() {
        let row_y = panel.y() + 102.0 + i as f32 * 38.0;
        text.draw(p, label, panel.x() + 16.0, row_y + 4.0, 12.0, pal.ink);
        let shown = if i >= 6 {
            format!("{value:.0}")
        } else if i == 5 {
            format!("{:.0}%", value * 100.0)
        } else {
            format!("{:.0}%", value * 100.0)
        };
        text.draw_right(
            p,
            &shown,
            panel.x() + panel.width() - 16.0,
            row_y + 4.0,
            12.0,
            pal.muted,
            false,
        );
        let track = Rect::new(panel.x() + 16.0, row_y + 12.0, panel.width() - 32.0, 6.0);
        let frac = ((value - min) / (max - min)).clamp(0.0, 1.0);
        p.rounded_rect(track, 3.0, pal.border.with_alpha(150));
        if frac > 0.01 {
            p.rounded_rect(
                Rect::new(track.x(), track.y(), track.width() * frac, track.height()),
                3.0,
                CRAB,
            );
        }
        let knob_x = (track.x() + track.width() * frac).clamp(track.x() + 8.0, track.right() - 8.0);
        p.circle(Point::new(knob_x, track.center().y), 8.0, Color::WHITE);
        p.circle_border(Point::new(knob_x, track.center().y), 8.0, 1.6, CRAB);
        app.dyn_slider_rects.push((track, i));
        app.hits.push_semantic(
            Rect::new(track.x(), track.y() - 8.0, track.width(), 22.0),
            format!("dyn-slider:{i}"),
            HitMeta::button(format!("{label} {shown}"))
                .role(ui::Role::ScrollBar)
                .group("Brush dynamics"),
        );
    }
    let note_y = panel.y() + 102.0 + 8.0 * 38.0 + 8.0;
    text.draw(
        p,
        "Mouse pressure is 1.0; velocity, taper",
        panel.x() + 16.0,
        note_y,
        11.0,
        pal.faint,
    );
    text.draw(
        p,
        "and stabilizer are live. D closes.",
        panel.x() + 16.0,
        note_y + 16.0,
        11.0,
        pal.faint,
    );
}

/// Image panel: canvas resize (steppers + anchor + apply),
/// active-layer rename field, recent files. Overlay card
/// like the Brush dynamics panel.
fn draw_image_panel(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    canvas_area: Rect,
    pal: &Pal,
    glass: bool,
) {
    app.image_panel_rect = None;
    if !app.image_open {
        return;
    }
    let w = 308.0;
    let h: f32 = 452.0;
    let panel = Rect::new(
        canvas_area.x() + canvas_area.width() - w - 12.0,
        canvas_area.y() + 12.0,
        w,
        h.min(canvas_area.height() - 56.0),
    );
    app.image_panel_rect = Some(panel);
    p.shadow(
        panel,
        14.0,
        Point::new(0.0, 4.0),
        16.0,
        Color::BLACK.with_alpha(70),
    );
    chrome::card(p, panel, pal, glass);
    p.border(panel, 14.0, 1.0, pal.border);
    chrome::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "image"),
        panel.x() + 16.0,
        panel.y() + 28.0,
        pal,
    );
    text.draw(
        p,
        &format!(
            "{} {} x {} px{}",
            crabby_paint::strings::tr(&app.lang, "canvas"),
            app.doc.width,
            app.doc.height,
            if app.dirty {
                format!(" · {}", crabby_paint::strings::tr(&app.lang, "unsaved"))
            } else {
                String::new()
            }
        ),
        panel.x() + 16.0,
        panel.y() + 48.0,
        11.5,
        pal.muted,
    );
    // Resize steppers: label, -, value, + per axis.
    for (row, (label, value, minus, plus)) in [
        (
            crabby_paint::strings::tr(&app.lang, "width"),
            app.resize_w,
            "resize-w-minus",
            "resize-w-plus",
        ),
        (
            crabby_paint::strings::tr(&app.lang, "height"),
            app.resize_h,
            "resize-h-minus",
            "resize-h-plus",
        ),
    ]
    .iter()
    .enumerate()
    {
        let y = panel.y() + 62.0 + row as f32 * 40.0;
        text.draw(p, label, panel.x() + 16.0, y + 20.0, 12.5, pal.ink);
        for (i, (btn, id)) in [("-", *minus), ("+", *plus)].iter().enumerate() {
            let r = Rect::new(panel.x() + 150.0 + i as f32 * 92.0, y, 40.0, 30.0);
            small_button(text, p, r, btn, Btn::Normal, pal, r.contains(app.hover));
            app.hits.push_semantic(
                r,
                *id,
                HitMeta::button(format!(
                    "{} canvas {} by 10 pixels",
                    if *btn == "-" { "Decrease" } else { "Increase" },
                    if *minus == "resize-w-minus" {
                        "width"
                    } else {
                        "height"
                    }
                ))
                .group("Canvas size"),
            );
        }
        text.draw_center(
            p,
            &value.to_string(),
            panel.x() + 216.0,
            y + 20.0,
            13.0,
            pal.ink,
            true,
        );
    }
    let y = panel.y() + 146.0;
    for (i, (label, id, selected)) in [
        (
            crabby_paint::strings::tr(
                &app.lang,
                if app.resize_centre {
                    "anchor_centre"
                } else {
                    "anchor_top_left"
                },
            ),
            "resize-anchor",
            app.resize_centre,
        ),
        (
            crabby_paint::strings::tr(&app.lang, "apply_resize"),
            "resize-apply",
            false,
        ),
    ]
    .iter()
    .enumerate()
    {
        let r = Rect::new(panel.x() + 16.0 + i as f32 * 142.0, y, 134.0, 30.0);
        small_button(
            text,
            p,
            r,
            label,
            if *selected {
                Btn::Selected
            } else if *id == "resize-apply" {
                Btn::Accent
            } else {
                Btn::Normal
            },
            pal,
            r.contains(app.hover),
        );
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(*label)
                .role(if *id == "resize-anchor" {
                    ui::Role::ToggleButton
                } else {
                    ui::Role::Button
                })
                .checked(*selected)
                .group("Canvas size"),
        );
    }
    // Layer rename.
    let y = panel.y() + 196.0;
    chrome::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "layer_name"),
        panel.x() + 16.0,
        y,
        pal,
    );
    let field = Rect::new(panel.x() + 16.0, y + 10.0, w - 32.0 - 76.0, 32.0);
    p.rounded_rect(field, 8.0, pal.field);
    p.border(
        field,
        8.0,
        if app.focus_rename { 1.8 } else { 1.0 },
        if app.focus_rename { CRAB } else { pal.border },
    );
    let shown = text.fit(&app.rename_text.clone(), 12.5, field.width() - 20.0);
    text.draw(p, &shown, field.x() + 10.0, y + 31.0, 12.5, pal.ink);
    app.hits.push_semantic(
        field,
        "rename-field",
        HitMeta::button(format!("Layer name {}", app.rename_text)).role(ui::Role::TextField),
    );
    let r = Rect::new(panel.x() + w - 16.0 - 68.0, y + 10.0, 68.0, 32.0);
    small_button(
        text,
        p,
        r,
        crabby_paint::strings::tr(&app.lang, "rename"),
        Btn::Normal,
        pal,
        r.contains(app.hover),
    );
    app.hits.push_semantic(
        r,
        "rename-apply",
        HitMeta::button("Rename active layer").group("Layer name"),
    );
    // Recent files.
    let y = panel.y() + 262.0;
    chrome::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "recent_files"),
        panel.x() + 16.0,
        y,
        pal,
    );
    if app.recent_files.is_empty() {
        text.draw(
            p,
            "No recent files yet. Open or save one.",
            panel.x() + 16.0,
            y + 22.0,
            11.5,
            pal.faint,
        );
    }
    for (i, path) in app.recent_files.iter().take(5).enumerate() {
        let r = Rect::new(panel.x() + 16.0, y + 10.0 + i as f32 * 34.0, w - 32.0, 30.0);
        chrome::list_row(p, r, pal, r.contains(app.hover), false);
        let shown = text.fit(path, 12.0, r.width() - 20.0);
        text.draw(p, &shown, r.x() + 10.0, r.y() + 20.0, 12.0, pal.ink);
        app.hits.push_semantic(
            r,
            format!("recent-file:{i}"),
            HitMeta::button(format!("Open recent file {path}")).group("Recent files"),
        );
    }
}

fn draw_toolbar(app: &mut App, text: &Text, p: &mut Painter, y: f32, w: f32, pal: &Pal) {
    // Ribbon-style groups: File | Edit. Image adjustments live in
    // the right panel so labels never truncate here. Button width
    // is text + 36 (chrome pads 16px per side) — the old +24
    // clipped every label to "N...", "O...", "S...".
    let lang = app.lang.clone();
    let tr = |key: &str| crabby_paint::strings::tr(&lang, key);
    let buttons: [(&str, &str, Btn); 9] = [
        (tr("new"), "new", Btn::Normal),
        (tr("open"), "open", Btn::Normal),
        (tr("save_png"), "save-png", Btn::Accent),
        (tr("save_bmp"), "save-bmp", Btn::Normal),
        (tr("save_project"), "save-project", Btn::Normal),
        (tr("brush"), "dynamics", Btn::Normal),
        (tr("image"), "image", Btn::Normal),
        (tr("undo"), "undo", Btn::Normal),
        (tr("redo"), "redo", Btn::Normal),
    ];
    let mut x = 16.0;
    for (i, (label, id, style)) in buttons.iter().enumerate() {
        if i == 7 {
            // Group separator.
            p.line(
                Point::new(x + 2.0, y + 6.0),
                Point::new(x + 2.0, y + 32.0),
                1.0,
                pal.border,
            );
            x += 12.0;
        }
        let bw = text.width(label, 13.5) + 36.0;
        let r = Rect::new(x, y, bw, 38.0);
        let style = match *id {
            "undo" if !app.history.can_undo() => Btn::Disabled,
            "redo" if !app.history.can_redo() => Btn::Disabled,
            "dynamics" if app.dynamics_open => Btn::Selected,
            "image" if app.image_open => Btn::Selected,
            _ => *style,
        };
        chrome::button(text, p, r, label, style, pal, r.contains(app.hover), 13.5);
        let mut meta = HitMeta::button(if *id == "dynamics" {
            "Brush dynamics panel".to_string()
        } else if *id == "image" {
            "Image panel: canvas size, layer name, recent files".to_string()
        } else {
            label.to_string()
        })
        .group("Toolbar");
        if *id == "dynamics" {
            meta = meta.role(ui::Role::ToggleButton).checked(app.dynamics_open);
        }
        if *id == "image" {
            meta = meta.role(ui::Role::ToggleButton).checked(app.image_open);
        }
        if matches!(*id, "undo" if !app.history.can_undo())
            || matches!(*id, "redo" if !app.history.can_redo())
        {
            meta = meta.disabled(true);
        }
        meta = match *id {
            "new" => meta.access_key('n'),
            "open" => meta.access_key('o').shortcut("Ctrl+O"),
            "save-png" => meta.access_key('s').shortcut("Ctrl+S"),
            "undo" => meta.shortcut("Ctrl+Z"),
            "redo" => meta.shortcut("Ctrl+Y"),
            _ => meta,
        };
        app.hits.push_semantic(r, *id, meta);
        x += bw + 8.0;
    }
    // Path field fills the rest.
    let field = Rect::new(x + 6.0, y, (w - 16.0 - x - 6.0).max(80.0), 38.0);
    p.rounded_rect(field, 9.0, pal.field);
    p.border(
        field,
        9.0,
        if app.focus_path { 1.8 } else { 1.0 },
        if app.focus_path { CRAB } else { pal.border },
    );
    let shown = text.fit(&app.path.clone(), 13.0, field.width() - 24.0);
    text.draw(p, &shown, field.x() + 12.0, y + 24.0, 13.0, pal.ink);
    app.hits.push_semantic(
        field,
        "path-field",
        HitMeta::button(format!("File path {}", app.path)).role(ui::Role::TextField),
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_tools(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let panel = Rect::new(x, y, w, h);
    chrome::card(p, panel, pal, glass);
    chrome::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "tools"),
        x + 14.0,
        y + 26.0,
        pal,
    );
    // Two-column tool grid, icon over label. Cells are a touch
    // tighter than the original 14-tool grid so all 15 tools
    // plus the contextual controls below fit the panel.
    let mut cy = y + 36.0;
    let cell_w = (w - 28.0 - 8.0) / 2.0;
    for (i, tool) in TOOLS.iter().enumerate() {
        let col = i % 2;
        let row = i / 2;
        let r = Rect::new(
            x + 14.0 + col as f32 * (cell_w + 8.0),
            cy + row as f32 * 42.0,
            cell_w,
            40.0,
        );
        let active = *tool == app.tool;
        chrome::list_row(p, r, pal, r.contains(app.hover), active);
        tool_icon(
            p,
            *tool,
            Point::new(r.x() + cell_w / 2.0, r.y() + 14.0),
            if active { CRAB } else { pal.muted },
        );
        // Long tool names (Seleccionar/Sélectionner/
        // Cuentagotas) shrink to the cell instead of
        // spilling into the neighbouring tool.
        let tool_label = tool.label_i18n(&app.lang);
        let tool_w = text.width(tool_label, 11.0);
        let tool_size = if tool_w > cell_w - 4.0 {
            (11.0 * (cell_w - 4.0) / tool_w).clamp(8.0, 11.0)
        } else {
            11.0
        };
        text.draw_center(
            p,
            tool_label,
            r.x() + cell_w / 2.0,
            r.y() + 34.0,
            tool_size,
            if active { pal.ink } else { pal.muted },
            active,
        );
        let shortcut = match tool {
            Tool::Pencil => Some("P"),
            Tool::Brush => Some("B"),
            Tool::Spray => Some("A"),
            Tool::Eraser => Some("E"),
            Tool::Fill => Some("G"),
            Tool::Line => Some("L"),
            Tool::Rect => Some("R"),
            Tool::Ellipse => Some("O"),
            Tool::Select => Some("S"),
            Tool::Picker => Some("I"),
            Tool::Text => Some("T"),
            _ => None,
        };
        let mut meta = HitMeta::button(format!("{} tool", tool.label()))
            .role(ui::Role::RadioButton)
            .selected(active)
            .checked(active)
            .group("Tools");
        if let Some(sc) = shortcut {
            meta = meta.shortcut(sc);
        }
        app.hits.push_semantic(r, format!("tool:{i}"), meta);
    }
    cy += 8.0 * 42.0 + 4.0;
    // Fill/soft toggles side by side (small_button: chrome
    // button padding would truncate these half-width labels).
    for (i, (label, id, on)) in [
        (
            crabby_paint::strings::tr(&app.lang, "fill_shapes"),
            "fill-toggle",
            app.fill_shapes,
        ),
        (
            crabby_paint::strings::tr(&app.lang, "soft_brush"),
            "soft-toggle",
            app.soft_brush,
        ),
    ]
    .iter()
    .enumerate()
    {
        let r = Rect::new(x + 14.0 + i as f32 * (cell_w + 8.0), cy, cell_w, 30.0);
        small_button(
            text,
            p,
            r,
            label,
            if *on { Btn::Selected } else { Btn::Normal },
            pal,
            r.contains(app.hover),
        );
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(*label)
                .role(ui::Role::ToggleButton)
                .checked(*on),
        );
    }
    cy += 37.0;
    app.text_slider_rect = None;
    if app.tool == Tool::Text {
        draw_text_controls(app, text, p, x, cy, w, pal);
        return;
    }
    // Brush size presets. The Select tool swaps this block
    // for the Transform controls below (contextual, like the
    // Text tool's controls), so both fit the panel.
    if app.tool != Tool::Select {
        text.draw(
            p,
            crabby_paint::strings::tr(&app.lang, "brush_size"),
            x + 14.0,
            cy + 14.0,
            12.0,
            pal.muted,
        );
        text.draw_right(
            p,
            &format!("{} px", (app.brush_radius * 2.0) as i32),
            x + w - 14.0,
            cy + 14.0,
            12.0,
            pal.muted,
            false,
        );
        cy += 24.0;
        for (i, radius) in [2.0f32, 4.0, 7.0, 12.0, 20.0, 32.0].iter().enumerate() {
            let col = i % 3;
            let row = i / 3;
            let cell = (w - 28.0 - 16.0) / 3.0;
            let r = Rect::new(
                x + 14.0 + col as f32 * (cell + 8.0),
                cy + row as f32 * 37.0,
                cell,
                32.0,
            );
            let active = (app.brush_radius - radius).abs() < 0.1;
            chrome::list_row(p, r, pal, r.contains(app.hover), active);
            p.circle(
                Point::new(r.x() + cell / 2.0, r.y() + 17.0),
                (radius * 0.42).clamp(1.5, 13.0),
                if active { CRAB } else { pal.muted },
            );
            app.hits.push_semantic(
                r,
                format!("brush:{radius}"),
                HitMeta::button(format!("Brush diameter {} pixels", (radius * 2.0) as i32))
                    .role(ui::Role::RadioButton)
                    .selected(active)
                    .checked(active)
                    .group("Brush size"),
            );
        }
        cy += 80.0;
    }
    // Selection actions.
    if cy + 96.0 < y + h {
        chrome::heading(
            text,
            p,
            crabby_paint::strings::tr(&app.lang, "selection"),
            x + 14.0,
            cy + 14.0,
            pal,
        );
        cy += 24.0;
        let tr = |key: &str| crabby_paint::strings::tr(&app.lang, key);
        let actions: [(&str, &str); 6] = [
            (tr("sel_copy"), "sel-copy"),
            (tr("sel_cut"), "sel-cut"),
            (tr("sel_paste"), "sel-paste"),
            (tr("sel_delete"), "sel-delete"),
            (tr("sel_crop"), "sel-crop"),
            (tr("sel_clear"), "sel-none"),
        ];
        for (i, (label, id)) in actions.iter().enumerate() {
            let col = i % 3;
            let row = i / 3;
            let cell = (w - 28.0 - 16.0) / 3.0;
            let r = Rect::new(
                x + 14.0 + col as f32 * (cell + 8.0),
                cy + row as f32 * 33.0,
                cell,
                28.0,
            );
            let enabled = app.selection.is_some() || *id == "sel-paste" && app.clipboard.is_some();
            small_button(
                text,
                p,
                r,
                label,
                if enabled { Btn::Normal } else { Btn::Disabled },
                pal,
                r.contains(app.hover),
            );
            app.hits.push_semantic(
                r,
                *id,
                HitMeta::button(format!("Selection {}", label.to_ascii_lowercase()))
                    .group("Selection")
                    .disabled(!enabled),
            );
        }
        cy += 66.0;
    }
    // Transform controls, contextual to the Select tool
    // (they take the brush-size block's space). They act on
    // the selection's contents on the active layer.
    if app.tool == Tool::Select && cy + 96.0 < y + h {
        chrome::heading(
            text,
            p,
            crabby_paint::strings::tr(&app.lang, "transform"),
            x + 14.0,
            cy + 14.0,
            pal,
        );
        cy += 24.0;
        let actions: [(&str, &str); 10] = [
            ("Flip H", "sel-flip-h"),
            ("Flip V", "sel-flip-v"),
            ("CW 90", "sel-rot-cw"),
            ("CCW 90", "sel-rot-ccw"),
            ("CW 15", "sel-rot-cw15"),
            ("CCW 15", "sel-rot-ccw15"),
            ("50%", "sel-scale-half"),
            ("200%", "sel-scale-double"),
            ("Skew H", "sel-skew-h"),
            ("Skew V", "sel-skew-v"),
        ];
        for (i, (label, id)) in actions.iter().enumerate() {
            let col = i % 3;
            let row = i / 3;
            let cell = (w - 28.0 - 16.0) / 3.0;
            let r = Rect::new(
                x + 14.0 + col as f32 * (cell + 8.0),
                cy + row as f32 * 33.0,
                cell,
                28.0,
            );
            let enabled = app.selection.is_some();
            small_button(
                text,
                p,
                r,
                label,
                if enabled { Btn::Normal } else { Btn::Disabled },
                pal,
                r.contains(app.hover),
            );
            app.hits.push_semantic(
                r,
                *id,
                HitMeta::button(format!("Selection transform {label}"))
                    .group("Transform")
                    .disabled(!enabled),
            );
        }
        cy += 132.0;
        if cy + 28.0 < y + h {
            text.draw(
                p,
                "Drag handles to scale",
                x + 14.0,
                cy + 10.0,
                10.5,
                pal.faint,
            );
            text.draw(
                p,
                "Shift aspect, arrows nudge",
                x + 14.0,
                cy + 24.0,
                10.5,
                pal.faint,
            );
        }
    }
}

/// Contextual Text-tool controls in the tools panel: size
/// slider (12-96 px, click-to-set like the Brush panel),
/// synthetic-bold toggle, steppers, and commit/cancel while
/// an entry is open. Colour is the primary colour (right
/// panel), read live at commit.
fn draw_text_controls(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    mut cy: f32,
    w: f32,
    pal: &Pal,
) {
    chrome::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "tool_text"),
        x + 14.0,
        cy + 14.0,
        pal,
    );
    text.draw_right(
        p,
        &format!("{:.0} px", app.text_size),
        x + w - 14.0,
        cy + 14.0,
        12.0,
        pal.muted,
        false,
    );
    cy += 22.0;
    // Font family button: opens the picker dialog. Shows the
    // chosen family (or the UI-font default) with a chevron,
    // Windows combo-box style.
    let font_r = Rect::new(x + 14.0, cy, w - 28.0, 34.0);
    chrome::field_surface(p, font_r, pal, app.font_picker_open);
    text.draw(p, "Aa", font_r.x() + 10.0, font_r.y() + 23.0, 15.0, CRAB);
    let label = text.fit(app.text_family_label(), 12.5, font_r.width() - 58.0);
    text.draw(
        p,
        &label,
        font_r.x() + 34.0,
        font_r.y() + 22.0,
        12.5,
        pal.ink,
    );
    let chev = Point::new(font_r.right() - 14.0, font_r.y() + 13.0);
    p.line(chev, Point::new(chev.x + 5.0, chev.y + 6.0), 1.8, pal.muted);
    p.line(
        Point::new(chev.x + 5.0, chev.y + 6.0),
        Point::new(chev.x + 10.0, chev.y),
        1.8,
        pal.muted,
    );
    app.hits.push_semantic(
        font_r,
        "font-open",
        HitMeta::button(format!("Font family {}", app.text_family_label())),
    );
    cy += 42.0;
    // Size slider, same visual language as Brush dynamics.
    let track = Rect::new(x + 14.0, cy + 6.0, w - 28.0, 6.0);
    let frac = ((app.text_size - TEXT_SIZE_MIN) / (TEXT_SIZE_MAX - TEXT_SIZE_MIN)).clamp(0.0, 1.0);
    p.rounded_rect(track, 3.0, pal.border.with_alpha(150));
    if frac > 0.01 {
        p.rounded_rect(
            Rect::new(track.x(), track.y(), track.width() * frac, track.height()),
            3.0,
            CRAB,
        );
    }
    let knob_x = (track.x() + track.width() * frac).clamp(track.x() + 8.0, track.right() - 8.0);
    p.circle(Point::new(knob_x, track.center().y), 8.0, Color::WHITE);
    p.circle_border(Point::new(knob_x, track.center().y), 8.0, 1.6, CRAB);
    app.text_slider_rect = Some(track);
    app.hits.push_semantic(
        Rect::new(track.x(), track.y() - 8.0, track.width(), 22.0),
        "text-size-slider",
        HitMeta::button(format!("Text size {:.0} pixels", app.text_size)).role(ui::Role::ScrollBar),
    );
    text.draw(p, "12", x + 14.0, cy + 28.0, 10.0, pal.faint);
    text.draw_right(p, "96", x + w - 14.0, cy + 28.0, 10.0, pal.faint, false);
    cy += 36.0;
    // Bold toggle + size steppers.
    let bold_r = Rect::new(x + 14.0, cy, 56.0, 30.0);
    small_button(
        text,
        p,
        bold_r,
        crabby_paint::strings::tr(&app.lang, "bold"),
        if app.text_bold {
            Btn::Selected
        } else {
            Btn::Normal
        },
        pal,
        bold_r.contains(app.hover),
    );
    app.hits.push_semantic(
        bold_r,
        "text-bold",
        HitMeta::button("Bold text")
            .role(ui::Role::ToggleButton)
            .checked(app.text_bold),
    );
    for (i, (label, id)) in [("-", "text-size-down"), ("+", "text-size-up")]
        .iter()
        .enumerate()
    {
        let r = Rect::new(x + 78.0 + i as f32 * 38.0, cy, 32.0, 30.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(if *id == "text-size-down" {
                "Decrease text size"
            } else {
                "Increase text size"
            }),
        );
    }
    cy += 38.0;
    // Commit / cancel while typing; Edit / Delete for a
    // selected object; honest hints otherwise.
    let tr = |key: &str| crabby_paint::strings::tr(&app.lang, key);
    let actions: Option<[(&str, &str, Btn); 2]> = if app.text_entry.is_some() {
        Some([
            (tr("commit"), "text-commit", Btn::Accent),
            (tr("cancel"), "text-cancel", Btn::Normal),
        ])
    } else if app.selected_text.is_some() {
        Some([
            (tr("edit"), "text-edit", Btn::Accent),
            (tr("sel_delete"), "text-delete", Btn::Normal),
        ])
    } else {
        None
    };
    if let Some(actions) = actions {
        let half = (w - 28.0 - 8.0) / 2.0;
        for (i, (label, id, style)) in actions.iter().enumerate() {
            let r = Rect::new(x + 14.0 + i as f32 * (half + 8.0), cy, half, 30.0);
            small_button(text, p, r, label, *style, pal, r.contains(app.hover));
            app.hits
                .push_semantic(r, *id, HitMeta::button(format!("{label} text")));
        }
        cy += 38.0;
    }
    let hints: [&str; 3] = if app.is_composing() {
        [
            "IME composing:",
            "preedit underlined,",
            "Esc cancels composition.",
        ]
    } else if app.text_entry.is_some() {
        ["Ctrl+Enter commits", "editable text,", "Esc cancels."]
    } else if app.selected_text.is_some() {
        [
            "Drag to move.",
            "Double-click re-edits.",
            "Delete key removes.",
        ]
    } else {
        [
            "Click canvas, type.",
            "Click text to select,",
            "double-click to re-edit.",
        ]
    };
    for line in hints {
        text.draw(p, line, x + 14.0, cy + 12.0, 11.0, pal.faint);
        cy += 15.0;
    }
}

/// Draw `s` in a specific face (picker rows, sample pane,
/// live entry preview): glyphs rasterized from that face via
/// the text engine, cached per family/char/size. Truncates
/// with "..." to `max_w`. Returns (drawn width, any ink
/// rasterized). This is
/// the honest preview — the same rasterizer commit uses.
#[allow(clippy::too_many_arguments)]
fn draw_face_text(
    p: &mut Painter,
    cache: &mut GlyphCache,
    key: usize,
    font: &Font,
    s: &str,
    x: f32,
    baseline: f32,
    size: f32,
    color: Color,
    bold: bool,
    max_w: f32,
) -> (f32, bool) {
    if cache.len() > 4096 {
        cache.clear();
    }
    let mut shown = s.to_string();
    if font.measure(&shown, size) > max_w {
        while !shown.is_empty() && font.measure(&format!("{shown}..."), size) > max_w {
            shown.pop();
        }
        shown.push_str("...");
    }
    let scale = p.scale();
    let ds = size * scale;
    let bucket = (ds * 16.0).round() as u32;
    let mut pen = x;
    let mut has_ink = false;
    for ch in shown.chars() {
        if ch == '\n' {
            continue;
        }
        let entry = cache.entry((key, ch, bucket)).or_insert_with(|| {
            let gid = font.glyph_id(ch);
            (font.rasterize(gid, ds), font.advance_px(gid, size))
        });
        let (bmp, adv) = (&entry.0, entry.1);
        has_ink |= bmp.data.iter().any(|&a| a > 0);
        p.glyph_at(
            bmp,
            pen + bmp.left as f32 / scale,
            baseline - bmp.top as f32 / scale,
            color,
        );
        if bold {
            let dx = (size * 0.035).round().max(1.0);
            p.glyph_at(
                bmp,
                pen + dx + bmp.left as f32 / scale,
                baseline - bmp.top as f32 / scale,
                color,
            );
        }
        pen += adv;
    }
    (pen - x, has_ink)
}

/// Font picker dialog: modal card over the window — search
/// field, family list (each Latin-covering family named in
/// its own face), true-raster sample pane, Use/Cancel.
/// Selection previews live; only Use font applies it.
fn draw_font_picker(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    if !app.font_picker_open {
        return;
    }
    let Some(catalog) = &app.font_catalog else {
        return;
    };
    let families = catalog.families().to_vec();
    let omitted = catalog.omitted_color_families;
    let face_total = catalog.face_total;
    let visible = app.font_picker.ensure_visible(&families, FONT_PICKER_ROWS);
    let scroll = app.font_picker.scroll;
    let selected = app.font_picker.selected;
    // A stale selection outside the matches (no-match search)
    // must not preview as if it were chosen.
    let has_match = visible.contains(&selected);
    let query = app.font_picker.query.clone();
    let confirmed = app.text_family.clone();
    let hover = app.hover;
    let entry_sample = app
        .text_entry
        .as_ref()
        .map(|e| e.text.split('\n').next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty());

    // Modal backdrop + opaque dialog panel (Glass rule:
    // dialogs carry reading material, never translucent).
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(138));
    let d = chrome::dialog_rect(w, h, 580.0, 624.0);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        26.0,
        Color::BLACK.with_alpha(90),
    );
    let top = if pal.card_top.a < 255 {
        pal.paper.lerp(Color::WHITE, 0.07)
    } else {
        pal.card_top
    };
    p.rounded_rect_gradient(d, 16.0, top, pal.paper);
    p.border(d, 16.0, 1.0, pal.border_strong);

    let pad = 22.0;
    let ix = d.x() + pad;
    let iw = d.width() - pad * 2.0;
    chrome::crab_mark(p, Point::new(ix + 13.0, d.y() + 30.0), 13.0, CRAB);
    text.draw(p, "Font", ix + 36.0, d.y() + 38.0, 19.0, pal.ink);
    text.draw(
        p,
        &format!(
            "Text tool typeface · {} from {}",
            plural(families.len(), "family", "families"),
            plural(face_total, "face", "faces")
        ),
        ix + 36.0,
        d.y() + 57.0,
        11.5,
        pal.muted,
    );
    // Close (cancel) button.
    let close_r = Rect::new(d.right() - pad - 32.0, d.y() + 16.0, 32.0, 32.0);
    if close_r.contains(hover) {
        p.rounded_rect(close_r, 8.0, pal.card_sel);
    }
    let c = close_r.center();
    p.line(
        Point::new(c.x - 5.0, c.y - 5.0),
        Point::new(c.x + 5.0, c.y + 5.0),
        1.8,
        pal.muted,
    );
    p.line(
        Point::new(c.x + 5.0, c.y - 5.0),
        Point::new(c.x - 5.0, c.y + 5.0),
        1.8,
        pal.muted,
    );
    app.hits
        .push_semantic(close_r, "font-close", HitMeta::button("Close font picker"));

    // Search field.
    let search_r = Rect::new(ix, d.y() + 70.0, iw, 38.0);
    chrome::search_bar(
        text,
        p,
        search_r,
        &query,
        "Search families",
        true,
        pal,
        38.0,
    );
    let mag = Point::new(search_r.x() + 18.0, search_r.center().y - 1.0);
    p.circle_border(mag, 6.0, 1.8, pal.muted);
    p.line(
        Point::new(mag.x + 4.5, mag.y + 4.5),
        Point::new(mag.x + 9.0, mag.y + 9.0),
        1.8,
        pal.muted,
    );
    app.hits.push_semantic(
        search_r,
        "font-search",
        HitMeta::button(format!("Search font families {query}")).role(ui::Role::TextField),
    );

    // Family list.
    let list_y = d.y() + 122.0;
    let row_h = 40.0;
    let list_h = FONT_PICKER_ROWS as f32 * row_h + 12.0;
    let list_r = Rect::new(ix, list_y, iw, list_h);
    p.rounded_rect(list_r, 12.0, pal.field);
    p.border(list_r, 12.0, 1.0, pal.border);
    if app.embedded_font.is_none() {
        app.embedded_font = crabby_text::embedded_fallback_font();
    }
    let rows_w = iw - 12.0 - 34.0;
    if visible.is_empty() {
        text.draw_center(
            p,
            &format!("No families match \"{}\"", status_safe(query.trim(), 48)),
            list_r.center().x,
            list_r.center().y,
            13.0,
            pal.muted,
            false,
        );
    }
    for (slot, &fi) in visible
        .iter()
        .skip(scroll)
        .take(FONT_PICKER_ROWS)
        .enumerate()
    {
        let family = &families[fi];
        let r = Rect::new(
            ix + 6.0,
            list_y + 6.0 + slot as f32 * row_h,
            rows_w,
            row_h - 2.0,
        );
        let is_selected = fi == selected;
        if is_selected {
            p.rounded_rect(r, 9.0, pal.card_sel);
            p.rounded_rect(
                Rect::new(r.x(), r.y() + 7.0, 4.0, r.height() - 14.0),
                2.0,
                CRAB,
            );
        } else if r.contains(hover) {
            p.rounded_rect(r, 9.0, pal.hover);
        }
        // Dot marks the family currently in effect.
        if confirmed.as_deref() == Some(family.name.as_str()) {
            p.circle(Point::new(r.x() + 14.0, r.center().y), 4.0, CRAB);
        }
        let meta = if family.embedded {
            "embedded".to_string()
        } else if !family.covers_latin {
            "no Latin".to_string()
        } else if family.face_count > 1 {
            format!("{} faces", family.face_count)
        } else {
            "1 face".to_string()
        };
        let meta_w = text.width(&meta, 11.0);
        text.draw_right(
            p,
            &meta,
            r.right() - 12.0,
            r.center().y + 4.0,
            11.0,
            pal.faint,
            false,
        );
        let name_x = r.x() + 26.0;
        let name_max = r.width() - 26.0 - meta_w - 24.0;
        let baseline = r.center().y + 6.0;
        if family.covers_latin {
            // Name in its own face — the Windows picker
            // behaviour, and a real rasterization proof.
            let (catalog, cache, embedded) = (
                &mut app.font_catalog,
                &mut app.glyph_cache,
                &app.embedded_font,
            );
            let font = if family.embedded {
                embedded.as_ref()
            } else {
                catalog.as_mut().and_then(|c| c.preview_face(fi))
            };
            match font {
                Some(font) => {
                    let (_, has_ink) = draw_face_text(
                        p,
                        cache,
                        fi,
                        font,
                        &family.name,
                        name_x,
                        baseline,
                        17.0,
                        pal.ink,
                        false,
                        name_max,
                    );
                    if !has_ink {
                        // Symbol/math faces can map the name
                        // to blank glyphs; label it readably.
                        let shown = text.fit(&family.name, 14.5, name_max);
                        text.draw(p, &shown, name_x, baseline, 14.5, pal.ink);
                    }
                }
                None => {
                    let shown = text.fit(&family.name, 14.5, name_max);
                    text.draw(p, &shown, name_x, baseline, 14.5, pal.ink);
                }
            }
        } else {
            // No Latin glyphs: the name itself is Latin, so
            // the UI font labels it (flagged "no Latin").
            let shown = text.fit(&family.name, 14.5, name_max);
            text.draw(p, &shown, name_x, baseline, 14.5, pal.ink);
        }
        app.hits.push_semantic(
            r,
            format!("font:{fi}"),
            HitMeta::button(format!("Font {}", family.name))
                .role(ui::Role::ListItem)
                .selected(is_selected)
                .group("Font families"),
        );
    }
    // Scroll buttons + scrollbar in the list's right rail.
    let rail_x = ix + iw - 36.0;
    for (id, ry, up) in [
        ("font-scroll-up", list_y + 6.0, true),
        ("font-scroll-down", list_y + list_h - 30.0, false),
    ] {
        let r = Rect::new(rail_x, ry, 24.0, 24.0);
        if r.contains(hover) {
            p.rounded_rect(r, 7.0, pal.card_sel);
        }
        let c = r.center();
        let (a, b, cc) = if up {
            (
                Point::new(c.x - 5.0, c.y + 3.0),
                Point::new(c.x, c.y - 3.0),
                Point::new(c.x + 5.0, c.y + 3.0),
            )
        } else {
            (
                Point::new(c.x - 5.0, c.y - 3.0),
                Point::new(c.x, c.y + 3.0),
                Point::new(c.x + 5.0, c.y - 3.0),
            )
        };
        p.line(a, b, 1.8, pal.muted);
        p.line(b, cc, 1.8, pal.muted);
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(if up {
                "Scroll font list up"
            } else {
                "Scroll font list down"
            }),
        );
    }
    let track = Rect::new(rail_x + 8.0, list_y + 36.0, 8.0, list_h - 72.0);
    let frac = if visible.is_empty() {
        1.0
    } else {
        FONT_PICKER_ROWS as f32 / visible.len() as f32
    };
    let pos = if visible.len() > FONT_PICKER_ROWS {
        scroll as f32 / (visible.len() - FONT_PICKER_ROWS) as f32
    } else {
        0.0
    };
    chrome::draw_scrollbar(p, track, pal, frac, pos, true);

    // Sample pane: true rasterization of the highlighted
    // family (entry text when typing, else a fixed sample).
    let sample_y = list_y + list_h + 14.0;
    let sample_r = Rect::new(ix, sample_y, iw, 94.0);
    p.rounded_rect(sample_r, 12.0, pal.field);
    p.border(sample_r, 12.0, 1.0, pal.border);
    text.draw(p, "PREVIEW", ix + 14.0, sample_y + 20.0, 10.0, pal.faint);
    if !has_match {
        text.draw(
            p,
            "No family selected. Edit the search or press Esc to cancel.",
            ix + 14.0,
            sample_y + 58.0,
            14.5,
            pal.muted,
        );
    } else if let Some(family) = families.get(selected) {
        text.draw_right(
            p,
            &text.fit(&family.name, 11.5, iw * 0.55),
            ix + iw - 14.0,
            sample_y + 20.0,
            11.5,
            pal.muted,
            false,
        );
        let (catalog, cache, embedded) = (
            &mut app.font_catalog,
            &mut app.glyph_cache,
            &app.embedded_font,
        );
        let font = if family.embedded {
            embedded.as_ref()
        } else {
            catalog.as_mut().and_then(|c| c.preview_face(selected))
        };
        match font {
            Some(font) => {
                draw_face_text(
                    p,
                    cache,
                    selected,
                    font,
                    "AaBbCcDdEe 0123456789",
                    ix + 14.0,
                    sample_y + 58.0,
                    30.0,
                    pal.ink,
                    false,
                    iw - 28.0,
                );
                if family.covers_latin {
                    let line2 = entry_sample
                        .as_deref()
                        .unwrap_or("Crabby Paint, fresh paint!");
                    draw_face_text(
                        p,
                        cache,
                        selected,
                        font,
                        line2,
                        ix + 14.0,
                        sample_y + 86.0,
                        19.0,
                        pal.muted,
                        false,
                        iw - 28.0,
                    );
                }
            }
            None => {
                text.draw(
                    p,
                    "This face could not be loaded.",
                    ix + 14.0,
                    sample_y + 58.0,
                    14.5,
                    pal.warn,
                );
            }
        }
        if !family.covers_latin {
            text.draw(
                p,
                "No Latin glyphs in this face: boxes above are what Latin text would paint.",
                ix + 14.0,
                sample_y + 86.0,
                11.5,
                pal.warn,
            );
        }
    }

    // Footer: honest notes + Cancel / Use font.
    let foot_y = sample_y + 94.0 + 14.0;
    text.draw(
        p,
        "Preview and commit use this face; bold is synthetic.",
        ix,
        foot_y + 14.0,
        11.0,
        pal.faint,
    );
    let note2 = if omitted > 0 {
        format!("{omitted} colour-bitmap families omitted: they rasterize empty.")
    } else {
        "Applies to new text; committed text stays pixels.".to_string()
    };
    text.draw(p, &note2, ix, foot_y + 30.0, 11.0, pal.faint);
    let use_r = Rect::new(d.right() - pad - 124.0, foot_y, 124.0, 38.0);
    let cancel_r = Rect::new(use_r.x() - 104.0, foot_y, 96.0, 38.0);
    small_button(
        text,
        p,
        cancel_r,
        "Cancel",
        Btn::Normal,
        pal,
        cancel_r.contains(hover),
    );
    app.hits.push_semantic(
        cancel_r,
        "font-cancel",
        HitMeta::button("Cancel font picker"),
    );
    small_button(
        text,
        p,
        use_r,
        "Use font",
        if has_match {
            Btn::Accent
        } else {
            Btn::Disabled
        },
        pal,
        has_match && use_r.contains(hover),
    );
    app.hits.push_semantic(
        use_r,
        "font-use",
        HitMeta::button(if has_match {
            "Use selected font"
        } else {
            "Use selected font (no matching family)"
        })
        .disabled(!has_match),
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_palette(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let panel = Rect::new(x, y, w, h);
    chrome::card(p, panel, pal, glass);
    chrome::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "colour"),
        x + 16.0,
        y + 28.0,
        pal,
    );
    // Primary / secondary swatches (gradient ends) + swap.
    let swatch = Rect::new(x + 16.0, y + 36.0, 52.0, 30.0);
    p.rounded_rect(swatch, 9.0, Color::from_argb_u32(app.color));
    p.border(swatch, 9.0, 1.6, CRAB);
    let swatch2 = Rect::new(x + 76.0, y + 36.0, 52.0, 30.0);
    p.rounded_rect(swatch2, 9.0, Color::from_argb_u32(app.color2));
    p.border(swatch2, 9.0, 1.0, pal.border);
    app.hits.push_semantic(
        swatch2,
        "set-secondary",
        HitMeta::button(format!(
            "Secondary colour #{:06x}, set from primary",
            app.color2 & 0xffffff
        )),
    );
    let swap = Rect::new(x + 136.0, y + 36.0, w - 152.0, 30.0);
    // small_button (shrink-to-fit): chrome::button padding
    // would truncate Échanger/Tauschen in this width.
    small_button(
        text,
        p,
        swap,
        crabby_paint::strings::tr(&app.lang, "swap"),
        Btn::Normal,
        pal,
        swap.contains(app.hover),
    );
    app.hits.push_semantic(
        swap,
        "swap-colors",
        HitMeta::button("Swap primary and secondary colours"),
    );
    text.draw(
        p,
        crabby_paint::strings::tr(&app.lang, "primary_secondary"),
        x + 16.0,
        y + 80.0,
        11.0,
        pal.faint,
    );
    // Hex field.
    let field = Rect::new(x + 16.0, y + 86.0, w - 32.0, 30.0);
    p.rounded_rect(field, 9.0, pal.field);
    p.border(
        field,
        9.0,
        if app.focus_hex { 1.8 } else { 1.0 },
        if app.focus_hex { CRAB } else { pal.border },
    );
    let shown = if app.focus_hex {
        app.hex_text.clone()
    } else {
        format!("#{:06x}", app.color & 0xffffff)
    };
    text.draw(p, &shown, field.x() + 12.0, y + 106.0, 14.5, pal.ink);
    text.draw_right(
        p,
        crabby_paint::strings::tr(&app.lang, "click_to_type"),
        x + w - 28.0,
        y + 106.0,
        11.0,
        pal.faint,
        false,
    );
    app.hits.push_semantic(
        field,
        "hex-field",
        HitMeta::button(format!("Primary colour hex #{:06x}", app.color & 0xffffff))
            .role(ui::Role::TextField),
    );

    // Palette grid.
    let cols = 6;
    let cell = (w - 32.0 - (cols as f32 - 1.0) * 7.0) / cols as f32;
    let gy = y + 118.0;
    for (i, color) in PALETTE.iter().enumerate() {
        let col = i % cols;
        let row = i / cols;
        let r = Rect::new(
            x + 16.0 + col as f32 * (cell + 7.0),
            gy + row as f32 * 21.0,
            cell,
            19.0,
        );
        p.rounded_rect(r, 7.0, Color::from_argb_u32(*color));
        if *color == app.color {
            p.border(r, 7.0, 2.2, CRAB);
        } else {
            p.border(r, 7.0, 1.0, pal.border);
        }
        app.hits.push_semantic(
            r,
            format!("color:{i}"),
            HitMeta::button(format!("Colour #{:06x}", color & 0xffffff))
                .role(ui::Role::RadioButton)
                .selected(*color == app.color)
                .checked(*color == app.color)
                .group("Palette colours"),
        );
    }
    let mut cy = gy + 5.0 * 21.0 + 2.0;
    // Harmonies of the current colour.
    text.draw(
        p,
        crabby_paint::strings::tr(&app.lang, "harmonies"),
        x + 16.0,
        cy + 12.0,
        12.0,
        pal.muted,
    );
    for (i, color) in harmonies(app.color).iter().enumerate() {
        let r = Rect::new(x + 88.0 + i as f32 * 27.0, cy, 23.0, 20.0);
        p.rounded_rect(r, 6.0, Color::from_argb_u32(*color));
        p.border(r, 6.0, 1.0, pal.border);
        app.hits.push_semantic(
            r,
            format!("harmony:{i}"),
            HitMeta::button(format!("Harmony colour #{:06x}", color & 0xffffff))
                .group("Harmony colours"),
        );
    }
    cy += 23.0;
    // Recent colours.
    text.draw(
        p,
        crabby_paint::strings::tr(&app.lang, "recent"),
        x + 16.0,
        cy + 12.0,
        12.0,
        pal.muted,
    );
    if app.recent.is_empty() {
        text.draw(
            p,
            crabby_paint::strings::tr(&app.lang, "picked_colours_hint"),
            x + 72.0,
            cy + 12.0,
            11.5,
            pal.faint,
        );
    } else {
        for (i, color) in app.recent.iter().take(5).enumerate() {
            let r = Rect::new(x + 88.0 + i as f32 * 27.0, cy, 23.0, 20.0);
            if r.x() + cell > x + w - 12.0 {
                break;
            }
            p.rounded_rect(r, 6.0, Color::from_argb_u32(*color));
            p.border(r, 6.0, 1.0, pal.border);
            app.hits.push_semantic(
                r,
                format!("recent:{i}"),
                HitMeta::button(format!("Recent colour #{:06x}", color & 0xffffff))
                    .group("Recent colours"),
            );
        }
    }
    cy += 23.0;

    // Layers (top layer first).
    chrome::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "layers"),
        x + 16.0,
        cy + 14.0,
        pal,
    );
    let tr = |key: &str| crabby_paint::strings::tr(&app.lang, key);
    let layer_btns: [(&str, &str); 6] = [
        (tr("layer_add"), "layer:add"),
        (tr("layer_dup"), "layer:dup"),
        (tr("layer_del"), "layer:del"),
        (tr("layer_up"), "layer:up"),
        (tr("layer_down"), "layer:down"),
        (tr("layer_merge"), "layer:merge"),
    ];
    let bw = (w - 32.0 - 5.0 * 6.0) / 6.0;
    for (i, (label, id)) in layer_btns.iter().enumerate() {
        let r = Rect::new(x + 16.0 + i as f32 * (bw + 6.0), cy + 20.0, bw, 26.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        let a11y_label = match *id {
            "layer:add" => "Add layer",
            "layer:dup" => "Duplicate layer",
            "layer:del" => "Delete layer",
            "layer:up" => "Move layer up",
            "layer:down" => "Move layer down",
            _ => "Merge layer down",
        };
        app.hits
            .push_semantic(r, *id, HitMeta::button(a11y_label).group("Layer actions"));
    }
    cy += 48.0;
    // Fewer layer rows on short panels so the Adjust section
    // below (incl. the adjustment-layer toggle) stays reachable
    // instead of vanishing once a third/fourth layer exists.
    let max_rows = if h < 720.0 { 3usize } else { 4usize };
    let total = app.doc.layers.len();
    // Scrollable window over the stack (top first): every
    // layer is reachable via the More/Top button below, and
    // the window follows the active layer.
    let active_from_top = total.saturating_sub(1 + app.doc.active);
    if active_from_top < app.layer_scroll {
        app.layer_scroll = active_from_top;
    } else if active_from_top >= app.layer_scroll + max_rows {
        app.layer_scroll = active_from_top + 1 - max_rows;
    }
    app.layer_scroll = app.layer_scroll.min(total.saturating_sub(max_rows));
    for (row, idx) in (0..total)
        .rev()
        .skip(app.layer_scroll)
        .take(max_rows)
        .enumerate()
    {
        let layer = &app.doc.layers[idx];
        let r = Rect::new(x + 16.0, cy + row as f32 * 32.0, w - 32.0, 30.0);
        let active = idx == app.doc.active;
        if active {
            p.rounded_rect(r, 9.0, pal.card_sel);
            p.border(r, 9.0, 1.5, CRAB);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 9.0, pal.chip);
        }
        // Visibility eye (drawn, not a glyph).
        let eye = Rect::new(r.x() + 6.0, r.y() + 7.0, 24.0, 24.0);
        let ec = Point::new(eye.x() + 12.0, eye.y() + 12.0);
        let eye_color = if layer.visible { pal.ink } else { pal.faint };
        p.circle_border(ec, 7.0, 1.8, eye_color);
        if layer.visible {
            p.circle(ec, 3.0, CRAB);
        } else {
            p.line(
                Point::new(ec.x - 8.0, ec.y + 8.0),
                Point::new(ec.x + 8.0, ec.y - 8.0),
                2.0,
                pal.faint,
            );
        }
        let meta = format!(
            "{}%{}{}",
            (layer.opacity * 100.0).round() as i32,
            if layer.blend == crabby_paint::BlendMode::Normal {
                String::new()
            } else {
                format!(" {}", layer.blend.label())
            },
            if layer.has_mask() { " · mask" } else { "" },
        );
        let meta = if layer.is_adjustment() {
            format!("{meta} · adj")
        } else {
            meta
        };
        text.draw(
            p,
            &text.fit(
                &layer.name,
                13.0,
                (w - 90.0 - text.width(&meta, 11.5)).max(36.0),
            ),
            r.x() + 38.0,
            r.y() + 21.0,
            13.0,
            if active { pal.ink } else { pal.muted },
        );
        text.draw_right(
            p,
            &meta,
            r.x() + r.width() - 10.0,
            r.y() + 21.0,
            11.5,
            pal.muted,
            false,
        );
        app.hits.push_semantic(
            r,
            format!("layer:select:{idx}"),
            HitMeta::button(format!("Layer {} {}", layer.name, meta))
                .role(ui::Role::ListItem)
                .selected(active)
                .group("Layers"),
        );
        app.hits.push_semantic(
            eye,
            format!("layer:eye:{idx}"),
            HitMeta::button(format!(
                "{} layer {}",
                if layer.visible { "Hide" } else { "Show" },
                layer.name
            ))
            .role(ui::Role::ToggleButton)
            .checked(layer.visible),
        );
    }
    cy += max_rows.min(total) as f32 * 32.0 + 2.0;
    if total > max_rows {
        let below = total - max_rows - app.layer_scroll;
        let label = if below > 0 {
            format!("+ {below} more layers below")
        } else {
            "Show top layers".to_string()
        };
        let r = Rect::new(x + 16.0, cy, w - 32.0, 22.0);
        small_button(text, p, r, &label, Btn::Ghost, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            "layer:scroll",
            HitMeta::button(format!("Scroll layer list: {label}")).group("Layers"),
        );
        cy += 24.0;
    }
    // Opacity + blend for the active layer. Row height follows
    // the shared density tokens (clamped so the panel still fits).
    let row_h = crabby_suite_ui::density_metrics()
        .control_h
        .clamp(26.0, 28.0);
    let third = (w - 32.0 - 16.0) / 3.0;
    // Blend-mode names come from the document crate and
    // stay English for now. Adjustment layers blend too:
    // the adjusted composite blends with the backdrop.
    let blend_label = app.doc.active_layer().blend.label();
    let opacity_label = crabby_paint::strings::tr(&app.lang, "opacity");
    for (i, (label, id)) in [
        (
            format!("{opacity_label} -"),
            "layer:opacity-down".to_string(),
        ),
        (format!("{opacity_label} +"), "layer:opacity-up".to_string()),
        (
            blend_label.to_string(),
            format!("layer:blend:{}", app.doc.active),
        ),
    ]
    .iter()
    .enumerate()
    {
        let r = Rect::new(x + 16.0 + i as f32 * (third + 8.0), cy, third, row_h);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            id.clone(),
            HitMeta::button(if id.starts_with("layer:blend") {
                format!("Layer blend mode {label}")
            } else {
                label.clone()
            })
            .group("Layer properties"),
        );
    }
    cy += row_h + 6.0;
    // Layer mask panel: real mask engine (add/invert/apply/
    // remove + paint hide/reveal). Disabled states are honest:
    // invert/apply/remove need a mask on the active layer.
    let has_mask = app.doc.active_layer().has_mask();
    text.draw(
        p,
        crabby_paint::strings::tr(&app.lang, if has_mask { "mask_on" } else { "mask_none" }),
        x + 16.0,
        cy + 12.0,
        12.0,
        pal.muted,
    );
    cy += 14.0;
    let paint_label = crabby_paint::strings::tr(
        &app.lang,
        match app.mask_paint {
            None => "mask_paint_off",
            Some(0) => "mask_paint_hide",
            Some(_) => "mask_paint_reveal",
        },
    );
    let mask_btns: [(&str, &str, bool, bool); 6] = [
        (
            paint_label,
            "layer:mask-paint",
            true,
            app.mask_paint.is_some(),
        ),
        (tr("layer_add"), "layer:mask-add", true, false),
        (tr("invert"), "layer:mask-invert", has_mask, false),
        (
            tr("apply"),
            "layer:mask-apply",
            has_mask && !app.doc.active_layer().is_adjustment(),
            false,
        ),
        (tr("remove"), "layer:mask-remove", has_mask, false),
        (
            tr(if app.gradient_radial {
                "radial"
            } else {
                "linear"
            }),
            "gradient-kind",
            true,
            app.gradient_radial,
        ),
    ];
    for (i, (label, id, enabled, selected)) in mask_btns.iter().enumerate() {
        let col = i % 3;
        let row = i / 3;
        let r = Rect::new(
            x + 16.0 + col as f32 * (third + 8.0),
            cy + row as f32 * (row_h + 5.0),
            third,
            row_h,
        );
        let style = if !enabled {
            Btn::Disabled
        } else if *selected {
            Btn::Selected
        } else {
            Btn::Normal
        };
        small_button(text, p, r, label, style, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(match *id {
                "layer:mask-paint" => format!("Mask paint mode {label}"),
                "layer:mask-add" => "Add layer mask".to_string(),
                "layer:mask-invert" => "Invert layer mask".to_string(),
                "layer:mask-apply" => "Apply layer mask".to_string(),
                "layer:mask-remove" => "Remove layer mask".to_string(),
                _ => format!("Gradient kind {label}"),
            })
            .role(if matches!(*id, "layer:mask-paint" | "gradient-kind") {
                ui::Role::ToggleButton
            } else {
                ui::Role::Button
            })
            .checked(*selected)
            .disabled(!*enabled)
            .group("Layer mask"),
        );
    }
    cy += 2.0 * (row_h + 5.0) + 2.0;

    // Adjustments (active layer, or adjustment layers with
    // the As layer toggle) + whole-document transforms.
    if cy + 155.0 < y + h {
        chrome::heading(
            text,
            p,
            crabby_paint::strings::tr(&app.lang, "adjust"),
            x + 16.0,
            cy + 14.0,
            pal,
        );
        // Heading-row controls: Hue (no grid slot left) and
        // the destructive / adjustment-layer mode toggle.
        // Widths leave the heading (Anpassen/Ajuster)
        // clear; labels shrink-to-fit inside them.
        let hue_r = Rect::new(x + w - 16.0 - 128.0, cy - 4.0, 46.0, 24.0);
        small_button(
            text,
            p,
            hue_r,
            &format!("{}+30", tr("hue")),
            Btn::Ghost,
            pal,
            hue_r.contains(app.hover),
        );
        app.hits.push_semantic(
            hue_r,
            "hue",
            HitMeta::button("Adjust Hue+30").group("Adjustments"),
        );
        let toggle_r = Rect::new(x + w - 16.0 - 76.0, cy - 4.0, 76.0, 24.0);
        small_button(
            text,
            p,
            toggle_r,
            tr(if app.adjust_as_layer {
                "as_layer_on"
            } else {
                "as_layer_off"
            }),
            if app.adjust_as_layer {
                Btn::Selected
            } else {
                Btn::Normal
            },
            pal,
            toggle_r.contains(app.hover),
        );
        app.hits.push_semantic(
            toggle_r,
            "adjust-as-layer",
            HitMeta::button("Adjustments as non-destructive layers")
                .role(ui::Role::ToggleButton)
                .checked(app.adjust_as_layer)
                .group("Adjustments"),
        );
        cy += 24.0;
        // Sepia is the same word in all four locales.
        let actions: [(&str, &str); 18] = [
            (tr("invert"), "invert"),
            (tr("gray"), "gray"),
            ("Sepia", "sepia"),
            (tr("blur"), "blur"),
            (tr("sharpen"), "sharpen"),
            (tr("bright"), "bright"),
            (tr("contrast"), "contrast"),
            (tr("saturate"), "saturate"),
            (tr("flip_h"), "flip-h"),
            (tr("flip_v"), "flip-v"),
            (tr("rotate"), "rotate"),
            (tr("sel_clear"), "clear"),
            (tr("posterize"), "posterize"),
            (tr("threshold"), "threshold"),
            (tr("auto_levels"), "auto-levels"),
            (tr("emboss"), "emboss"),
            (tr("edge"), "edge"),
            (tr("pixelate"), "pixelate"),
        ];
        for (i, (label, id)) in actions.iter().enumerate() {
            let col = i % 4;
            let row = i / 4;
            let cell_w = (w - 32.0 - 18.0) / 4.0;
            let r = Rect::new(
                x + 16.0 + col as f32 * (cell_w + 6.0),
                cy + row as f32 * 27.0,
                cell_w,
                25.0,
            );
            small_button(text, p, r, label, Btn::Ghost, pal, r.contains(app.hover));
            app.hits.push_semantic(
                r,
                *id,
                HitMeta::button(format!("Adjust {label}")).group("Adjustments"),
            );
        }
    }
}

// ---------- settings (persisted font family) ----------

/// Default settings-file location (per-OS config dir, same
/// pattern as crabby-terminal / crabby-text-editor). The GUI
/// honours `CRABBY_PAINT_SETTINGS=<path>` over this, and
/// `CRABBY_PAINT_SETTINGS=off` disables persistence.
fn default_settings_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("crabby-paint/settings.txt"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("CrabbyPaint/settings.txt"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library/Application Support/CrabbyPaint/settings.txt"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/crabby-paint/settings.txt"))
    }
}

fn escape_setting(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Exact inverse of `escape_setting`: only `\\`, `\t`,
/// `\n`, `\r` escapes exist. Anything else (`\x`, a
/// trailing backslash) is a spelling the encoder never
/// emits; the record drops instead of being repaired
/// into a different value (proof round 10).
fn unescape_setting(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Settings file body: header plus escaped `key<TAB>value`
/// records. Unknown lines are ignored on load, so settings
/// stay additive; v1 files (family only) load as v2 with
/// defaults for the rest.
#[cfg(test)]
fn encode_settings(family: &str) -> String {
    format!(
        "crabby-paint settings v1\ntext-family\t{}\n",
        escape_setting(family)
    )
}

/// The persisted family name, or `None` for a missing,
/// malformed or implausible record (empty, over-long, or
/// carrying control characters — never guessed at).
#[cfg(test)]
fn decode_settings(text: &str) -> Option<String> {
    decode_settings_full(text).family
}

/// Everything Paint persists across sessions. Every field
/// is optional on disk; implausible values are dropped
/// individually, never guessed at.
#[derive(Clone, Debug, Default, PartialEq)]
struct Settings {
    family: Option<String>,
    tool: Option<usize>,
    color: Option<u32>,
    color2: Option<u32>,
    brush_radius: Option<f32>,
    soft_brush: Option<bool>,
    fill_shapes: Option<bool>,
    gradient_radial: Option<bool>,
    dynamics_opacity: Option<f32>,
    velocity_thinning: Option<f32>,
    taper_in: Option<f32>,
    taper_out: Option<f32>,
    spacing: Option<f32>,
    stabilizer: Option<f32>,
    fill_tolerance: Option<u8>,
    gradient_angle: Option<f32>,
    text_size: Option<f32>,
    text_bold: Option<bool>,
    recent_colors: Vec<u32>,
    recent_files: Vec<String>,
}

fn encode_settings_full(st: &Settings) -> String {
    let mut out = String::from("crabby-paint settings v2\n");
    let mut kv = |k: &str, v: String| {
        out.push_str(k);
        out.push('\t');
        out.push_str(&escape_setting(&v));
        out.push('\n');
    };
    if let Some(f) = &st.family {
        kv("text-family", f.clone());
    }
    if let Some(v) = st.tool {
        kv("tool", v.to_string());
    }
    if let Some(v) = st.color {
        kv("color", format!("{v:08x}"));
    }
    if let Some(v) = st.color2 {
        kv("color2", format!("{v:08x}"));
    }
    if let Some(v) = st.brush_radius {
        kv("brush-radius", v.to_string());
    }
    if let Some(v) = st.soft_brush {
        kv("soft-brush", (v as u8).to_string());
    }
    if let Some(v) = st.fill_shapes {
        kv("fill-shapes", (v as u8).to_string());
    }
    if let Some(v) = st.gradient_radial {
        kv("gradient-radial", (v as u8).to_string());
    }
    if let Some(v) = st.dynamics_opacity {
        kv("dyn-opacity", v.to_string());
    }
    if let Some(v) = st.velocity_thinning {
        kv("dyn-velocity", v.to_string());
    }
    if let Some(v) = st.taper_in {
        kv("dyn-taper-in", v.to_string());
    }
    if let Some(v) = st.taper_out {
        kv("dyn-taper-out", v.to_string());
    }
    if let Some(v) = st.spacing {
        kv("dyn-spacing", v.to_string());
    }
    if let Some(v) = st.stabilizer {
        kv("stabilizer", v.to_string());
    }
    if let Some(v) = st.fill_tolerance {
        kv("fill-tolerance", v.to_string());
    }
    if let Some(v) = st.gradient_angle {
        kv("gradient-angle", v.to_string());
    }
    if let Some(v) = st.text_size {
        kv("text-size", v.to_string());
    }
    if let Some(v) = st.text_bold {
        kv("text-bold", (v as u8).to_string());
    }
    for c in &st.recent_colors {
        kv("recent-color", format!("{c:08x}"));
    }
    for f in &st.recent_files {
        kv("recent-file", f.clone());
    }
    out
}

fn decode_settings_full(text: &str) -> Settings {
    let mut st = Settings::default();
    // The encoder emits LF only (a literal CR in a value
    // is escaped as `\r`): a raw CR anywhere is a CRLF
    // file no encoder wrote, not line endings to repair
    // (proof round 11).
    if text.contains('\r') {
        return st;
    }
    // The header is the version gate (proof round 10):
    // no header, a future version, or a respelled header
    // must not be reinterpreted as v2 records. A v1 file
    // carries only the family record.
    let mut lines = text.lines();
    let version = match lines.next() {
        Some("crabby-paint settings v1") => 1,
        Some("crabby-paint settings v2") => 2,
        _ => return st,
    };
    // Canonical spelling only (proof round 9): settings
    // is Paint's own format, so `+1`/`01`/`1e1`/`-0`/`2`/
    // short or upper-case hex are dropped, never
    // reinterpreted as the value they resemble.
    let f32_in =
        |v: &str, lo: f32, hi: f32| parse_canonical_f32(v).filter(|x| *x >= lo && *x <= hi);
    // Collect records first: a duplicated singleton key
    // drops the key entirely (last-wins displayed one
    // value and applied another; an invalid later value
    // silently erased a valid earlier one).
    const SINGLETON_KEYS: [&str; 18] = [
        "text-family",
        "tool",
        "color",
        "color2",
        "brush-radius",
        "soft-brush",
        "fill-shapes",
        "gradient-radial",
        "dyn-opacity",
        "dyn-velocity",
        "dyn-taper-in",
        "dyn-taper-out",
        "dyn-spacing",
        "stabilizer",
        "fill-tolerance",
        "gradient-angle",
        "text-size",
        "text-bold",
    ];
    let mut records: Vec<(&str, String)> = Vec::new();
    for line in lines {
        let Some((key, raw)) = line.split_once('\t') else {
            continue;
        };
        if version == 1 && key != "text-family" {
            continue;
        }
        let Some(value) = unescape_setting(raw) else {
            // A malformed escape still counts as the key
            // being present for duplicate purposes.
            records.push((key, String::new()));
            continue;
        };
        records.push((key, value));
    }
    // Count once (the per-record rescan was quadratic in
    // record count). A case/space variant of a known key
    // poisons the key like a duplicate: the file displays
    // one value and would apply another (proof 11).
    let mut key_counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (k, _) in &records {
        *key_counts.entry(k).or_insert(0) += 1;
    }
    let poisoned: Vec<&str> = SINGLETON_KEYS
        .iter()
        .copied()
        .filter(|key| {
            key_counts.get(key).copied().unwrap_or(0) > 1
                || records
                    .iter()
                    .any(|(k, _)| *k != *key && k.trim().eq_ignore_ascii_case(key))
        })
        .collect();
    let duplicated = |key: &str| poisoned.contains(&key);
    // Recents are collected whole and refused whole past
    // the cap or on duplicates, never truncated/deduped
    // into a different history (proof round 11).
    let mut recent_colors: Vec<u32> = Vec::new();
    let mut recent_files: Vec<String> = Vec::new();
    // An invalid recent entry, or a case/space variant of
    // a recent key, poisons the whole list (proof round
    // 12): dropping just the bad entry let 9 entries with
    // one invalid load as a clean 8, and the next persist
    // rewrote that different history as truth.
    let mut recent_colors_poisoned = records
        .iter()
        .any(|(k, _)| *k != "recent-color" && k.trim().eq_ignore_ascii_case("recent-color"));
    let mut recent_files_poisoned = records
        .iter()
        .any(|(k, _)| *k != "recent-file" && k.trim().eq_ignore_ascii_case("recent-file"));
    for (key, value) in &records {
        if duplicated(key) {
            continue;
        }
        let value: &str = value;
        match *key {
            "text-family" => {
                // Exact value: padding is not trim-repaired
                // into a different family name.
                if !value.is_empty()
                    && value.trim() == value
                    && value.chars().count() <= 256
                    && !value
                        .chars()
                        .any(|c| c.is_control() || is_invisible_name_char(c))
                {
                    st.family = Some(value.to_string());
                }
            }
            "tool" => {
                st.tool = parse_canonical_u64(&value)
                    .and_then(|i| usize::try_from(i).ok())
                    .filter(|i| *i < TOOLS.len())
            }
            "color" => st.color = parse_canonical_hex_color(&value),
            "color2" => st.color2 = parse_canonical_hex_color(&value),
            "brush-radius" => st.brush_radius = f32_in(&value, 1.0, 48.0),
            "soft-brush" => st.soft_brush = parse_canonical_bool(&value),
            "fill-shapes" => st.fill_shapes = parse_canonical_bool(&value),
            "gradient-radial" => st.gradient_radial = parse_canonical_bool(&value),
            "dyn-opacity" => st.dynamics_opacity = f32_in(&value, 0.05, 1.0),
            "dyn-velocity" => st.velocity_thinning = f32_in(&value, 0.0, 1.0),
            "dyn-taper-in" => st.taper_in = f32_in(&value, 0.0, 0.5),
            "dyn-taper-out" => st.taper_out = f32_in(&value, 0.0, 0.5),
            "dyn-spacing" => st.spacing = f32_in(&value, 0.05, 1.0),
            "stabilizer" => st.stabilizer = f32_in(&value, 0.0, 0.95),
            "fill-tolerance" => {
                st.fill_tolerance = parse_canonical_u64(&value).and_then(|v| u8::try_from(v).ok())
            }
            "gradient-angle" => st.gradient_angle = f32_in(&value, -360.0, 360.0),
            "text-size" => st.text_size = f32_in(&value, 12.0, 96.0),
            "text-bold" => st.text_bold = parse_canonical_bool(&value),
            "recent-color" => match parse_canonical_hex_color(&value) {
                Some(c) => recent_colors.push(c),
                None => recent_colors_poisoned = true,
            },
            "recent-file" => {
                // Exact path: leading/trailing spaces are
                // part of the path, never trimmed into a
                // different file.
                let path = value.to_string();
                if !path.is_empty()
                    && path.len() <= 1024
                    && !path.chars().any(|c| c.is_control() || is_format_control(c))
                {
                    recent_files.push(path);
                } else {
                    recent_files_poisoned = true;
                }
            }
            _ => {}
        }
    }
    let distinct = |items: &[String]| {
        items
            .iter()
            .enumerate()
            .all(|(i, x)| !items[..i].contains(x))
    };
    if !recent_colors_poisoned
        && recent_colors.len() <= 8
        && recent_colors
            .iter()
            .enumerate()
            .all(|(i, c)| !recent_colors[..i].contains(c))
    {
        st.recent_colors = recent_colors;
    }
    if !recent_files_poisoned && recent_files.len() <= 8 && distinct(&recent_files) {
        st.recent_files = recent_files;
    }
    st
}

/// Atomic file replace: write a create-new temp file beside
/// the destination, sync, rename over it. A crash or error
/// leaves the previous file untouched and no partial file
/// at the destination.
fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "paint".into());
    for attempt in 0..100u32 {
        let tmp_name = format!(".{name}.tmp-{}-{attempt}", std::process::id());
        let tmp = match dir {
            Some(d) => d.join(&tmp_name),
            None => PathBuf::from(&tmp_name),
        };
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(mut file) => {
                let result = file
                    .write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .and_then(|()| std::fs::rename(&tmp, path));
                if result.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                return result;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not create a temporary file beside the destination",
    ))
}

/// Largest file Open will read: the project pixel budget
/// (256M px) at 4 bytes plus format overhead, rounded down
/// to a hard cap so a hostile multi-GB file is refused by
/// metadata size before any allocation.
const MAX_OPEN_BYTES: u64 = 512 * 1024 * 1024;

fn read_open_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > MAX_OPEN_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "file is {} MB; Paint opens at most {} MB",
                meta.len() / (1024 * 1024),
                MAX_OPEN_BYTES / (1024 * 1024)
            ),
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    std::fs::File::open(path)?
        .take(MAX_OPEN_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_OPEN_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file grew past the open size limit while reading",
        ));
    }
    Ok(bytes)
}

fn save_settings(path: &std::path::Path, family: &str) -> std::io::Result<()> {
    // Preserve any other persisted settings: merge the new
    // family into the existing file instead of clobbering
    // tool/colours/recents written by persist_settings.
    let mut st = load_settings_full(path).unwrap_or_default();
    st.family = Some(family.to_string());
    write_atomic(path, encode_settings_full(&st).as_bytes())
}

#[cfg(test)]
fn load_settings(path: &std::path::Path) -> Option<String> {
    load_settings_full(path).and_then(|st| st.family)
}

fn load_settings_full(path: &std::path::Path) -> Option<Settings> {
    // A settings file is tiny; refuse to slurp anything huge.
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return None;
    }
    Some(decode_settings_full(&std::fs::read_to_string(path).ok()?))
}

impl App {
    /// Restore persisted settings at startup: tool, colours,
    /// brush, dynamics, text size/bold, recent colours and
    /// files, and the font family name (face resolves lazily
    /// on first text entry or picker open).
    fn restore_settings(&mut self, path: Option<PathBuf>) {
        self.settings_path = path;
        let Some(st) = self.settings_path.as_deref().and_then(load_settings_full) else {
            return;
        };
        if let Some(family) = st.family {
            self.text_family = Some(family);
            self.text_font = None;
        }
        if let Some(i) = st.tool {
            self.tool = TOOLS[i];
        }
        if let Some(c) = st.color {
            self.color = c;
        }
        if let Some(c) = st.color2 {
            self.color2 = c;
        }
        if let Some(v) = st.brush_radius {
            self.brush_radius = v;
        }
        if let Some(v) = st.soft_brush {
            self.soft_brush = v;
        }
        if let Some(v) = st.fill_shapes {
            self.fill_shapes = v;
        }
        if let Some(v) = st.gradient_radial {
            self.gradient_radial = v;
        }
        if let Some(v) = st.dynamics_opacity {
            self.dynamics.opacity = v;
        }
        if let Some(v) = st.velocity_thinning {
            self.dynamics.velocity_thinning = v;
        }
        if let Some(v) = st.taper_in {
            self.dynamics.taper_in = v;
        }
        if let Some(v) = st.taper_out {
            self.dynamics.taper_out = v;
        }
        if let Some(v) = st.spacing {
            self.dynamics.spacing = v;
        }
        if let Some(v) = st.stabilizer {
            self.stabilizer_smoothing = v;
        }
        if let Some(v) = st.fill_tolerance {
            self.fill_tolerance = v;
        }
        if let Some(v) = st.gradient_angle {
            self.gradient_angle = v;
        }
        if let Some(v) = st.text_size {
            self.text_size = v;
        }
        if let Some(v) = st.text_bold {
            self.text_bold = v;
        }
        self.recent = st.recent_colors;
        self.recent_files = st.recent_files;
    }

    /// Persist current settings atomically. No-op in
    /// demo/render/tests (settings_path is None there).
    fn persist_settings(&self) {
        let Some(path) = &self.settings_path else {
            return;
        };
        let st = Settings {
            family: self.text_family.clone(),
            tool: TOOLS.iter().position(|t| *t == self.tool),
            color: Some(self.color),
            color2: Some(self.color2),
            brush_radius: Some(self.brush_radius),
            soft_brush: Some(self.soft_brush),
            fill_shapes: Some(self.fill_shapes),
            gradient_radial: Some(self.gradient_radial),
            dynamics_opacity: Some(self.dynamics.opacity),
            velocity_thinning: Some(self.dynamics.velocity_thinning),
            taper_in: Some(self.dynamics.taper_in),
            taper_out: Some(self.dynamics.taper_out),
            spacing: Some(self.dynamics.spacing),
            stabilizer: Some(self.stabilizer_smoothing),
            fill_tolerance: Some(self.fill_tolerance),
            gradient_angle: Some(self.gradient_angle),
            text_size: Some(self.text_size),
            text_bold: Some(self.text_bold),
            recent_colors: self.recent.clone(),
            recent_files: self.recent_files.clone(),
        };
        let _ = write_atomic(path, encode_settings_full(&st).as_bytes());
    }
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    open: Option<String>,
    view: String,
    /// Resolved chrome language from an explicit
    /// `--locale` (strictly validated in `parse_args`);
    /// `None` leaves the environment chain in charge.
    locale: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(
        std::env::args().skip(1),
        std::env::var("CRABBY_PAINT_VIEW").unwrap_or_default(),
    )
}

fn parse_args_from<I: IntoIterator<Item = String>>(args: I, view: String) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        help: false,
        open: None,
        view,
        locale: None,
    };
    let mut seen_view = false;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        // `--` ends flag parsing: the rest are positional
        // paths even when they look like flags, so a file
        // named `-odd.png` can be opened (proof 11).
        if arg == "--" {
            let mut any = false;
            for path in it.by_ref() {
                any = true;
                if path.is_empty() || a.open.is_some() {
                    return Err(format!(
                        "multiple files given ({path:?}); open one at a time (try --help)"
                    ));
                }
                a.open = Some(path);
            }
            if !any {
                return Err("-- needs a file after it (try --help)".into());
            }
            break;
        }
        if arg.is_empty() {
            return Err("empty argument (try --help)".into());
        }
        // Only `--flag=value` splits on '=': a positional
        // path may itself contain '=' (photo=final.png) and
        // must reach the opener whole, not truncated at it.
        let (key, inline) = if arg.starts_with("--") {
            match arg.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (arg.clone(), None),
            }
        } else {
            (arg.clone(), None)
        };
        let value = |it: &mut I::IntoIter, name: &str| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                // Inline values may start with '-' (a real
                // path); only emptiness refuses.
                if v.is_empty() {
                    return Err(format!("{name} needs a value"));
                }
                return Ok(v);
            }
            match it.next() {
                // A flag where a value belongs is a missing
                // value, not a file named "--demo"
                // (proof round 11).
                Some(v) if v.len() > 1 && v.starts_with('-') => Err(format!(
                    "{name} needs a value (got flag {v:?}; use {name}=<value> for a value starting with '-')"
                )),
                Some(v) if !v.is_empty() => Ok(v),
                _ => Err(format!("{name} needs a value")),
            }
        };
        // Boolean flags take no value: `--demo=false`
        // must not enable the demo (proof round 10).
        if matches!(key.as_str(), "--help" | "-h" | "--demo") && inline.is_some() {
            return Err(format!("{key} takes no value (try --help)"));
        }
        // Boolean flags do not repeat either (proof round
        // 12), matching the scalar rule below: a repeated
        // flag is a scripting error, not emphasis.
        if matches!(key.as_str(), "--help" | "-h") && a.help {
            return Err(format!("{key} given more than once (try --help)"));
        }
        if key == "--demo" && a.demo {
            return Err("--demo given more than once (try --help)".into());
        }
        // Scalar flags do not repeat: last-wins silently
        // discarded the first value, unlike duplicate
        // --open which already refuses.
        let scalar = match key.as_str() {
            "--theme" => Some(("--theme", a.theme.is_some())),
            "--render" => Some(("--render", a.render.is_some())),
            "--view" => Some(("--view", seen_view)),
            "--locale" => Some(("--locale", a.locale.is_some())),
            _ => None,
        };
        if let Some((name, true)) = scalar {
            return Err(format!("{name} given more than once (try --help)"));
        }
        match key.as_str() {
            "--help" | "-h" => a.help = true,
            "--demo" => a.demo = true,
            "--theme" => {
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => a.render = Some(value(&mut it, "--render")?),
            "--open" => {
                let path = value(&mut it, "--open")?;
                // Same one-file guard as the positional arm,
                // in either order: `a.png --open b.png` must
                // not silently overwrite the first file.
                if a.open.is_some() {
                    return Err(format!(
                        "multiple files given ({path:?}); open one at a time (try --help)"
                    ));
                }
                a.open = Some(path);
            }
            "--view" => {
                seen_view = true;
                let v = value(&mut it, "--view")?;
                // An explicit --view is strict like
                // --theme/--locale (proof round 12): a typo
                // silently rendered the default view and
                // reported success. The env-supplied view
                // stays lenient. The list is every view
                // apply_screenshot_view / main implements.
                const VIEWS: [&str; 23] = [
                    "dynamics",
                    "text",
                    "text-edit",
                    "text-selected",
                    "text-ime",
                    "font",
                    "font-no-match",
                    "gradient",
                    "shapes",
                    "selection",
                    "rotate",
                    "a11y-focus",
                    "zoom",
                    "pan",
                    "i18n-es",
                    "locale-fr",
                    "skew",
                    "image",
                    "adjustment",
                    "layers",
                    "picker",
                    "blank",
                    "rotate-doc",
                ];
                if !VIEWS.contains(&v.as_str()) {
                    return Err(format!("unknown view {v:?} (try --help)"));
                }
                a.view = v;
            }
            "--locale" => {
                // Strict: missing value (value() errors) or
                // an unsupported/malformed tag exits 2 via
                // main's parse_args error path. Regional
                // tags (fr_FR.UTF-8) resolve to their
                // primary subtag. Env sources stay lenient.
                let v = value(&mut it, "--locale")?;
                a.locale = Some(crabby_paint::strings::resolve_language(Some(&v), |_| None)?);
            }
            other if !other.starts_with('-') => {
                // Positional path: desktop-entry %F open.
                if a.open.is_some() {
                    return Err(format!(
                        "multiple files given ({other:?}); open one at a time (try --help)"
                    ));
                }
                a.open = Some(other.to_string());
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

#[cfg(test)]
mod parse_args_tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, String> {
        parse_args_from(args.iter().map(|s| s.to_string()), String::new())
    }

    #[test]
    fn positional_path_with_equals_is_not_truncated() {
        // Only `--flag=value` splits on '='; a bare path is
        // passed to the opener whole.
        let a = parse(&["photo=final.png"]).unwrap();
        assert_eq!(a.open.as_deref(), Some("photo=final.png"));
        let a = parse(&["/tmp/a=b/c=d.png"]).unwrap();
        assert_eq!(a.open.as_deref(), Some("/tmp/a=b/c=d.png"));
        // `--open` values keep their '=' too, inline or not.
        let a = parse(&["--open=photo=final.png"]).unwrap();
        assert_eq!(a.open.as_deref(), Some("photo=final.png"));
        let a = parse(&["--open", "photo=final.png"]).unwrap();
        assert_eq!(a.open.as_deref(), Some("photo=final.png"));
    }

    #[test]
    fn duplicate_open_refused_in_either_order() {
        for args in [
            vec!["a.png", "--open", "b.png"],
            vec!["--open", "a.png", "b.png"],
            vec!["--open=a.png", "--open=b.png"],
            vec!["a.png", "b.png"],
        ] {
            let err = parse(&args).err().expect("second file must be refused");
            assert!(err.contains("multiple files"), "{args:?}: {err}");
        }
    }

    #[test]
    fn boolean_flags_take_no_value_and_scalars_do_not_repeat() {
        // Proof round 10: `--demo=false` must not enable
        // the demo, and a repeated scalar flag must not
        // silently take the last value (duplicate --open
        // already refuses).
        for args in [
            vec!["--demo=false"],
            vec!["--demo=true"],
            vec!["--help=banana"],
            vec!["-h=x"],
            vec!["--theme", "dark", "--theme", "light"],
            vec!["--locale", "fr", "--locale", "de"],
            vec!["--render", "a.png", "--render", "b.png"],
            vec!["--view", "font", "--view", "zoom"],
            vec!["--theme="],
            vec!["--open="],
            vec!["--render="],
        ] {
            assert!(parse(&args).is_err(), "args accepted: {args:?}");
        }
        assert!(parse(&["--demo", "--help"]).is_ok());
    }

    #[test]
    fn proof11_flag_values_are_not_flags_and_dashdash_works() {
        // A flag where a value belongs is a missing
        // value, not a file literally named "--demo"
        // (proof round 11): `--open --demo` opened a
        // file called --demo and never enabled the demo.
        for args in [
            vec!["--open", "--demo"],
            vec!["--render", "--demo"],
            vec!["--view", "--demo"],
            vec!["--theme", "--demo"],
            vec!["--locale", "--demo"],
            vec!["--open", "-h"],
        ] {
            assert!(parse(&args).is_err(), "args accepted: {args:?}");
        }
        // Inline values may still start with '-' (a real
        // path), and `--` ends flag parsing so a file
        // named like a flag can be opened positionally.
        let a = parse(&["--open=-odd.png"]).unwrap();
        assert_eq!(a.open.as_deref(), Some("-odd.png"));
        let a = parse(&["--", "-odd.png"]).unwrap();
        assert_eq!(a.open.as_deref(), Some("-odd.png"));
        assert!(parse(&["--"]).is_err(), "bare -- accepted");
        assert!(parse(&["--", "a.png", "b.png"]).is_err());
    }

    #[test]
    fn proof12_unknown_view_and_duplicate_bools_refuse() {
        // An explicit --view typo silently rendered the
        // default view and reported success (unlike
        // --theme/--locale, which refuse unknown values);
        // duplicate boolean flags were accepted while
        // duplicate scalars refuse.
        for args in [
            vec!["--view", "dynmaics"],
            vec!["--view=banana"],
            vec!["--view", "Dynamics"],
            vec!["--demo", "--demo"],
            vec!["--help", "--help"],
            vec!["-h", "--help"],
        ] {
            assert!(parse(&args).is_err(), "args accepted: {args:?}");
        }
        // Every documented/implemented view still parses,
        // and an env-supplied view stays lenient (only an
        // explicit --view is strict, like --locale).
        for view in [
            "dynamics",
            "text",
            "text-edit",
            "text-selected",
            "text-ime",
            "font",
            "font-no-match",
            "gradient",
            "shapes",
            "selection",
            "rotate",
            "a11y-focus",
            "zoom",
            "pan",
            "i18n-es",
            "locale-fr",
            "skew",
            "image",
            "adjustment",
            "layers",
            "picker",
            "blank",
            "rotate-doc",
        ] {
            assert!(parse(&["--view", view]).is_ok(), "view {view} refused");
        }
        let a = parse_args_from(Vec::<String>::new(), "banana".to_string()).unwrap();
        assert_eq!(a.view, "banana");
    }

    #[test]
    fn flag_equals_values_still_parse() {
        let a = parse(&["--theme=dark", "--render=out=1.png", "--locale=fr"]).unwrap();
        assert_eq!(a.theme, Some(ThemeKind::Dark));
        assert_eq!(a.render.as_deref(), Some("out=1.png"));
        assert_eq!(a.locale.as_deref(), Some("fr"));
        assert_eq!(a.open, None);
    }
}

const HELP: &str = "\
Crabby Paint — lightweight raster drawing

Usage: crabby-paint [--theme light|dark|glass] [--demo]
                     [--open PATH | PATH] [--locale en|es|fr|de]
                     [--view dynamics|text|text-edit|text-selected|text-ime|font|font-no-match|gradient|shapes|selection|rotate|a11y-focus|zoom|pan|i18n-es|locale-fr]
                    [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_PAINT_THEME works too)
  --demo           Seeded demo artwork, labelled
  --open <path>    Open an image file (PNG/JPEG/GIF/WebP/BMP
                   via the engine decoder) or .crabbypaint
                   project; a bare positional PATH does the
                   same (desktop-entry %F)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo artwork; env CRABBY_PAINT_RENDER too)
  --locale <tag>   Chrome language en|es|fr|de; regional
                   tags accepted (fr_FR.UTF-8 = fr).
                   Unsupported/malformed values exit 2.
                   Precedence: --locale >
                   CRABBY_PAINT_LOCALE > CRABBY_LOCALE >
                   CRABBY_LANG > LC_ALL > LANG > en
                   (env values lenient: unknown falls
                   through to the next source, then en)
  --help           This text

The chosen text font family persists across sessions
(per-OS config dir, crabby-paint/settings.txt;
CRABBY_PAINT_SETTINGS=<path> relocates it, =off disables;
demo/render never read or write it).

Tools: pencil, brush, spray, eraser, fill, gradient, line,
rectangle, rounded, ellipse, triangle, star, select, picker,
text (T: click canvas, type, Enter = new line, Ctrl+Enter
commits a retained editable text object on the active
layer, Esc cancels; click text to select it, drag to move,
double-click or Enter to re-edit, Delete removes it; font
picker, size 12-96 px and synthetic bold in the tools
panel, primary colour). IME composition: preedit shows
underlined at the entry caret (converting clause
highlighted, candidate popup where the platform supplies
one); the IME commit inserts, Esc cancels the composition
only, and preedit is never saved into the text object.
Layers with opacity/blend/merge and paintable masks (M cycles
paint-hide/reveal/off); selection copy/cut/paste/crop
plus transforms of the selection's contents on the active
layer (Select tool panel: flip H/V, rotate 90 CW/CCW,
free-angle rotate 15 CW/CCW, skew H/V 15 degrees,
scale 50%/200% about the
centre, arrow keys nudge 1px, Shift 10px, Ctrl+A selects
all; a transform whose result would leave the canvas is
refused, never clipped; the layer mask and text objects
fully inside the selection transform with the pixels).
Brush panel (D): dynamics presets/sliders, fill tolerance,
gradient angle. Image panel: canvas resize (centre/top-left
anchor), layer rename, recent files. Unsaved changes guard
New/Open; export over an existing file confirms first.
Settings (tool/colours/brush/text/recents/font family)
persist atomically; chrome labels follow --locale /
CRABBY_PAINT_LOCALE / CRABBY_LOCALE / CRABBY_LANG /
LC_ALL / LANG (en/es/fr/de; status copy, blend-mode and
preset names and font-picker copy stay English).
Save Project writes
layered .crabbypaint;
Open reads it back (or PNG/JPEG/GIF/WebP/BMP images).
Zoom (+/-/Fit under the canvas) pans with Space+drag,
middle-drag, the wheel over the canvas, or the edge
scrollbars; Fit/New/Open recentre.
Ctrl+Z undo, Ctrl+Y redo, Ctrl+S save PNG, [ ] brush/text size.
Honest limits: text bold is synthetic, IME composition
sits at the entry caret in the chosen face only (no
mid-text caret or per-glyph fallback; path/hex/font-search
fields take committed text only), colour-bitmap fonts
omitted from the picker,
brush/eraser paint beneath text objects and destructive
adjustments do not affect them (merge-down bakes text into
pixels). Adjust panel As layer adds non-destructive
adjustment layers over everything beneath (blend mode,
opacity and mask gate them; blur/sharpen/emboss/edge/
pixelate/auto-levels included),
PNG/BMP export flattens layers (text included), mouse
pressure is 1.0.
";

/// Headless screenshot states (issue #11) distinct from the
/// gradient/shapes/text-selected set: layer stack with a hidden
/// Background, a copied selection, and the colour picker.
/// Returns false for unknown names (inert).
fn apply_screenshot_view(app: &mut App, view: &str) -> bool {
    match view {
        "skew" => {
            // Selection skewed through the same Skew H button
            // path a user takes, Transform panel visible.
            app.tool = Tool::Select;
            app.doc.active = 0;
            app.selection = Some(Selection::from_corners(120, 330, 340, 560));
            app.activate("sel-skew-h");
            app.activate("sel-skew-h");
            true
        }
        "image" => {
            // Image panel: resize steppers, rename field,
            // recent files seeded as after real saves.
            app.note_recent_file("crabby-paint.crabbypaint");
            app.note_recent_file("artwork.png");
            app.dirty = true;
            app.activate("image");
            true
        }
        "i18n-es" => {
            // Spanish chrome (toolbar/tools/headings) with the
            // Image panel open; status copy stays English.
            app.lang = "es".into();
            app.note_recent_file("obra.crabbypaint");
            app.activate("image");
            true
        }
        "locale-fr" => {
            // French chrome (toolbar/tools/panels) with the
            // Image panel open, mirroring i18n-es; status
            // copy stays English. An explicit --locale
            // still wins over this screenshot state.
            app.lang = "fr".into();
            app.note_recent_file("oeuvre.crabbypaint");
            app.activate("image");
            true
        }
        "adjustment" => {
            // Sepia adjustment layer added through the same
            // Adjust-panel path a user takes (As layer toggle
            // on, then Sepia), at 85% so the layer meta and
            // partial effect both show.
            app.adjust_as_layer = true;
            app.activate("sepia");
            app.doc.active_layer_mut().opacity = 0.85;
            app.refresh();
            app.status =
                "Sepia adjustment layer at 85%: pixels below untouched, hide/mask/delete to undo the effect."
                    .into();
            true
        }
        "layers" => {
            app.doc.add_layer();
            let top = app.doc.active;
            app.doc.layers[top].name = "Sketch".into();
            app.doc.layers[top].opacity = 0.6;
            app.doc.layers[top].blend = crabby_paint::BlendMode::Multiply;
            app.doc.layers[0].visible = false;
            app.doc.active = 1;
            app.refresh();
            app.status =
                "Layers: Background hidden, Sketch at 60% Multiply, Highlights active.".into();
            true
        }
        "selection" => {
            app.tool = Tool::Select;
            app.selection = Some(Selection::from_corners(388, 468, 604, 606));
            app.selection_action("copy");
            true
        }
        "rotate" => {
            // Free-angle rotation through the same path the
            // CW 15 button uses, on the house/path region.
            app.tool = Tool::Select;
            app.doc.active = 0;
            app.selection = Some(Selection::from_corners(120, 330, 340, 560));
            app.activate("sel-rot-cw15");
            true
        }
        "zoom" => {
            app.tool = Tool::Select;
            app.zoom = 3.0;
            app.selection = Some(Selection::from_corners(300, 200, 660, 440));
            app.status = "Zoom 300%: canvas and selection clipped to the canvas viewport.".into();
            true
        }
        "font-no-match" => {
            // Picker with a search that matches nothing, after
            // an Enter that must refuse honestly and stay open.
            // Embedded-only catalog: deterministic everywhere.
            app.tool = Tool::Text;
            app.font_catalog = Some(FontCatalog::from_database(crabby_text::FontDatabase::new()));
            app.open_font_picker();
            app.set_font_query("zzzz-no-match".into());
            app.close_font_picker(true);
            true
        }
        "pan" => {
            // Zoomed in and panned toward the lower-right
            // (house/path/selection region): edge scrollbars
            // show, canvas clipped to the viewport.
            app.tool = Tool::Select;
            app.zoom = 2.5;
            app.pan = (-520.0, -300.0);
            app.status =
                "Zoomed and panned: Space+drag, middle-drag, wheel or scrollbars pan; Fit recentres."
                    .into();
            true
        }
        "picker" => {
            app.tool = Tool::Picker;
            app.set_color(0xfff7_c948);
            app.status = "Picker: sampled the demo star colour; recent colours updated.".into();
            true
        }
        "blank" => {
            // New blank canvas through the same New-button path
            // a user takes (size cycles, undo restores demo).
            // The blank canvas is not demo artwork, so the demo
            // label is dropped for this state.
            app.activate("new");
            app.demo = false;
            true
        }
        "rotate-doc" => {
            // Document rotated 90 degrees via the real Rotate
            // control (portrait canvas, text glyphs upright).
            // Named rotate-doc because "rotate" is main's
            // free-angle selection-rotation state.
            app.activate("rotate");
            true
        }
        "mask-paint" => {
            // Mask painting in Hide mode via the real M-cycle
            // control; the demo Highlights layer already
            // carries a mask, so strokes would fade it out.
            app.tool = Tool::Brush;
            app.activate("layer:mask-paint");
            true
        }
        _ => false,
    }
}

fn main() {
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-paint: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_PAINT_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_PAINT_RENDER").ok());
    let demo = (args.demo || render.is_some()) && args.open.is_none();
    let mut app = App::new(kind, demo);
    if !demo && render.is_none() {
        let settings = match std::env::var("CRABBY_PAINT_SETTINGS").as_deref() {
            Ok("off") => None,
            Ok(path) if !path.is_empty() => Some(PathBuf::from(path)),
            _ => default_settings_path(),
        };
        app.restore_settings(settings);
    }
    apply_screenshot_view(&mut app, &args.view);
    if let Some(locale) = &args.locale {
        app.lang = locale.clone();
    }
    if args.view == "dynamics" {
        // Brush panel open with the Ink preset and a real dynamic
        // stroke on the demo Highlights layer, so screenshots
        // show the panel and its effect together.
        app.dynamics_open = true;
        app.apply_dynamics_preset("ink");
        app.brush_radius = 13.0;
        let points: Vec<StrokePoint> = (0..=40)
            .map(|i| {
                let t = i as f32 / 40.0;
                StrokePoint::with_pressure(
                    120.0 + t * 560.0,
                    520.0 - (t * std::f32::consts::PI).sin() * 130.0,
                    1.0,
                    16.0,
                )
            })
            .collect();
        let mut dynamics = app.dynamics;
        dynamics.radius = app.brush_radius;
        dynamics.hardness = 0.4;
        stroke_dynamic(app.doc.active_canvas_mut(), &points, 0xff1d_4e89, dynamics);
        app.refresh();
        app.status =
            "Brush dynamics: Ink preset stroke (velocity thin + taper + stabilizer)".into();
    }
    if args.view == "font" {
        // Font picker open over the demo, a serif family
        // highlighted so the sample pane shows a face that is
        // visibly not the UI font. Falls back to the default
        // family when no serif is installed.
        app.tool = Tool::Text;
        app.text_size = 44.0;
        app.color = 0xfff7_c948;
        app.start_text_entry(628.0, 540.0);
        if let Some(entry) = &mut app.text_entry {
            entry.insert("fresh paint");
        }
        app.open_font_picker();
        if let Some(catalog) = &app.font_catalog {
            let families = catalog.families().to_vec();
            for name in [
                "DejaVu Serif",
                "Liberation Serif",
                "Noto Serif",
                "Georgia",
                "Times New Roman",
            ] {
                if app.font_picker.select_name(&families, name) {
                    break;
                }
            }
            app.font_picker.ensure_visible(&families, FONT_PICKER_ROWS);
        }
        app.status =
            "Font picker: search, browse, preview in the chosen face, Enter to use.".into();
    }
    if args.view == "text" {
        // Text tool selected, controls visible, an entry in
        // progress over the grass; the title in the sky is the
        // retained editable sample text from the demo seed.
        app.tool = Tool::Text;
        app.text_size = 44.0;
        app.text_bold = true;
        app.color = 0xfff7_c948;
        app.start_text_entry(628.0, 540.0);
        if let Some(entry) = &mut app.text_entry {
            entry.insert("fresh paint");
        }
        app.status =
            "Text tool: typing in progress (Ctrl+Enter commits editable text, Esc cancels).".into();
    }
    if args.view == "text-edit" {
        // Re-editing the demo title object: entry box over the
        // title with its content/style loaded, Edit/Delete
        // controls replaced by Commit/Cancel, subtitle object
        // still rendered beneath.
        app.tool = Tool::Text;
        if let Some((layer, id)) = app.doc.find_text_at(60.0, 50.0) {
            app.start_edit_text(layer, id);
        }
        app.status =
            "Editing text on Highlights: Ctrl+Enter commits, Esc cancels, empty text deletes it."
                .into();
    }
    if args.view == "text-selected" {
        // Demo title object selected (outline + handles,
        // Edit/Delete panel controls), not being edited.
        app.tool = Tool::Text;
        app.selected_text = app.doc.find_text_at(60.0, 50.0);
        if let Some((layer, _)) = app.selected_text {
            app.doc.active = layer;
        }
        app.status =
            "Text selected on Highlights. Drag to move, double-click to re-edit, Delete removes."
                .into();
    }
    if args.view == "text-ime" {
        // IME composition in progress over the grass: a
        // committed prefix, underlined preedit with the
        // converting clause highlighted, and the candidate
        // popup (the Windows-IMM shape; other IMEs draw
        // their own). A CJK family is resolved when installed
        // so the preedit/candidates show real glyphs in the
        // chosen face, exactly as a user composing Japanese
        // would pick it in the font picker.
        app.tool = Tool::Text;
        app.text_size = 44.0;
        app.color = 0xfff7_c948;
        for family in [
            "Noto Sans CJK JP",
            "Noto Serif CJK JP",
            "Noto Sans CJK SC",
            "Hiragino Sans",
            "Yu Gothic",
            "Microsoft YaHei",
        ] {
            if app.resolve_text_family(family) == Some(false) {
                break;
            }
        }
        app.start_text_entry(560.0, 500.0);
        app.handle_text_input("fresh ");
        app.handle_preedit(Some(Composition {
            text: "にほんご".into(),
            cursor: 12,
            selection: Some((0, 6)),
        }));
        app.handle_candidates(Some(Candidates {
            items: vec!["日本語".into(), "にほんご".into(), "日本".into()],
            selected: 0,
            page_start: 0,
            page_size: 0,
        }));
        app.status =
            "IME composing: preedit underlined, clause highlighted, candidates below; commit inserts, Esc cancels composition."
                .into();
    }
    if args.view == "gradient" {
        // Radial gradient applied through the same
        // gradient_fill path a Gradient-tool drag commits,
        // primary to secondary colour over the sky.
        app.tool = Tool::Gradient;
        app.gradient_radial = true;
        app.color = 0xfff7_c948;
        app.color2 = 0xff1d_4e89;
        let sel = Selection::from_corners(84, 176, 452, 348);
        gradient_fill(
            app.doc.active_canvas_mut(),
            Some(sel),
            &[(0.0, app.color), (1.0, app.color2)],
            GradientKind::Radial,
        );
        app.refresh();
        app.status = "Radial gradient: drag a box; click Gradient again for linear.".into();
    }
    if args.view == "shapes" {
        // Filled shape tools through the same canvas shape
        // primitives a drag commits, Fill shapes on.
        app.tool = Tool::Star;
        app.fill_shapes = true;
        let c = app.doc.active_canvas_mut();
        c.rounded_rect_shape(84, 196, 224, 292, 3.0, 0xff2a_9d8f, true);
        c.ellipse_shape(256, 196, 396, 292, 3.0, 0xff6d_4c9f, true);
        c.triangle_shape(428, 196, 568, 292, 3.0, 0xffe0_6f2a, true);
        c.star_shape(600, 196, 720, 292, 3.0, 0xffc9_2a4a, true);
        app.refresh();
        app.status = "Star drawn on Highlights.".into();
    }
    if args.view == "selection" {
        // Select tool with its Transform controls, after a
        // real horizontal flip of the house/path region on
        // Background through the same path the Flip H button
        // uses (selection outline + status show the result).
        app.tool = Tool::Select;
        app.doc.active = 0;
        app.selection = Some(Selection::from_corners(90, 300, 380, 630));
        app.activate("sel-flip-h");
    }
    if args.view == "a11y-focus" {
        app.status =
            "Keyboard focus on the Brush tool. Tab moves, arrows choose tools, Enter activates."
                .into();
    }
    if let Some(open) = &args.open {
        app.path = open.clone();
        app.open_path();
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        if args.view == "a11y-focus" {
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            for _ in 0..40 {
                if app.a11y.focused_id() == Some("tool:1") {
                    break;
                }
                app.handle_a11y_key(PKey::Tab, Modifiers::NONE);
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
        title: "Crabby Paint".into(),
        width: 1220,
        height: 800,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-paint: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Paint"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    let mut dirty = true;
    loop {
        match window.next_event(Duration::from_millis(120)) {
            Some(Event::Close) => {
                if app.dirty && app.pending_confirm.as_deref() != Some("close") {
                    app.pending_confirm = Some("close".into());
                    app.status =
                        "Unsaved changes. Save Project first, or close again to discard them."
                            .into();
                    dirty = true;
                } else {
                    break;
                }
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, modifiers }) => {
                app.pointer_move(Point::new(x as f32, y as f32), modifiers);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.pointer_down(Point::new(x as f32, y as f32));
                dirty = true;
            }
            Some(Event::MouseUp {
                button: MouseButton::Left,
                ..
            }) => {
                app.pointer_up();
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Middle,
                ..
            }) => {
                app.pan_pointer_down(Point::new(x as f32, y as f32));
                dirty = true;
            }
            Some(Event::MouseUp {
                button: MouseButton::Middle,
                ..
            }) => {
                if app.pan_drag.is_some() {
                    app.pointer_up();
                }
                dirty = true;
            }
            Some(Event::Wheel {
                x,
                y,
                delta_x,
                delta_y,
                ..
            }) => {
                if app.wheel_pan(Point::new(x as f32, y as f32), delta_x, delta_y) {
                    dirty = true;
                }
            }
            Some(Event::Key {
                key: PKey::Space,
                pressed: false,
                ..
            }) => {
                app.space_held = false;
            }
            Some(Event::Text(s)) => {
                app.handle_text_input(&s);
                dirty = true;
            }
            Some(Event::Preedit(composition)) => {
                app.handle_preedit(composition);
                dirty = true;
            }
            Some(Event::Candidates(candidates)) => {
                app.handle_candidates(candidates);
                dirty = true;
            }
            Some(Event::DeleteSurrounding { before, after }) => {
                app.handle_delete_surrounding(before, after);
                dirty = true;
            }
            Some(Event::Focus(false)) => {
                // Focus loss ends any composition locally;
                // backends also send a preedit-clear, and
                // either order leaves committed text intact.
                if let Some(entry) = &mut app.text_entry {
                    entry.cancel_composition();
                }
                app.space_held = false;
                app.pan_drag = None;
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let primary = modifiers.primary();
                // Space held over the canvas pans (Space+drag);
                // with a control focused it still activates it,
                // and while typing it stays text.
                let space_pan = key == PKey::Space
                    && !app.font_picker_open
                    && app.text_entry.is_none()
                    && !app.focus_path
                    && !app.focus_hex
                    && !app.focus_rename
                    && matches!(app.a11y.focused_id(), None | Some("canvas"));
                if space_pan {
                    app.space_held = true;
                } else if app.handle_a11y_key(key, modifiers) {
                    // consumed; redraw below
                } else if app.font_picker_open {
                    match key {
                        PKey::Escape => app.close_font_picker(false),
                        PKey::Enter => app.close_font_picker(true),
                        PKey::Backspace => {
                            let mut query = app.font_picker.query.clone();
                            query.pop();
                            app.set_font_query(query);
                        }
                        PKey::Up | PKey::Down | PKey::PageUp | PKey::PageDown => {
                            let delta = match key {
                                PKey::Up => -1,
                                PKey::Down => 1,
                                PKey::PageUp => -(FONT_PICKER_ROWS as i32),
                                _ => FONT_PICKER_ROWS as i32,
                            };
                            if let Some(catalog) = &app.font_catalog {
                                let families = catalog.families().to_vec();
                                app.font_picker.move_selection(&families, delta);
                                app.font_picker.ensure_visible(&families, FONT_PICKER_ROWS);
                            }
                        }
                        _ => {}
                    }
                } else {
                    match key {
                        PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'z') => {
                            app.activate("undo")
                        }
                        PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'y') => {
                            app.activate("redo")
                        }
                        PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'n') => {
                            app.activate("new")
                        }
                        PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'s') => {
                            if app
                                .path
                                .trim()
                                .to_ascii_lowercase()
                                .ends_with(".crabbypaint")
                            {
                                app.activate("save-project")
                            } else {
                                app.activate("save-png")
                            }
                        }
                        PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'o') => {
                            app.activate("open")
                        }
                        PKey::Char(c)
                            if primary
                                && c.eq_ignore_ascii_case(&'a')
                                && app.text_entry.is_none()
                                && !app.focus_path
                                && !app.focus_hex
                                && !app.focus_rename =>
                        {
                            app.activate("sel-all")
                        }
                        // Arrow keys nudge the selection's
                        // contents on the active layer (Shift =
                        // 10 px). Not while typing, editing a
                        // field, or with a text object selected.
                        PKey::Left | PKey::Right | PKey::Up | PKey::Down
                            if app.selection.is_some()
                                && app.text_entry.is_none()
                                && app.selected_text.is_none()
                                && !app.focus_path
                                && !app.focus_hex
                                && !app.focus_rename =>
                        {
                            let step = if modifiers.shift { 10 } else { 1 };
                            let (dx, dy) = match key {
                                PKey::Left => (-step, 0),
                                PKey::Right => (step, 0),
                                PKey::Up => (0, -step),
                                _ => (0, step),
                            };
                            app.selection_transform(
                                SelectionTransform::Move(dx, dy),
                                "Selection nudged",
                            );
                        }
                        PKey::Delete
                            if app.tool == Tool::Text
                                && app.text_entry.is_none()
                                && app.selected_text.is_some()
                                && !app.focus_path
                                && !app.focus_hex
                                && !app.focus_rename =>
                        {
                            app.delete_selected_text();
                        }
                        PKey::Enter
                            if app.tool == Tool::Text
                                && app.text_entry.is_none()
                                && app.selected_text.is_some()
                                && !app.focus_path
                                && !app.focus_hex
                                && !app.focus_rename =>
                        {
                            if let Some((layer, id)) = app.selected_text {
                                app.start_edit_text(layer, id);
                            }
                        }
                        // While composing, the IME owns
                        // Backspace/Enter (they edit/convert
                        // the preedit); if a backend still
                        // delivers them, they must not edit
                        // the committed text underneath.
                        PKey::Backspace if app.text_entry.is_some() && !app.is_composing() => {
                            if let Some(entry) = &mut app.text_entry {
                                entry.backspace();
                            }
                        }
                        PKey::Enter
                            if app.text_entry.is_some() && primary && !app.is_composing() =>
                        {
                            app.commit_text_entry();
                        }
                        PKey::Enter if app.text_entry.is_some() && !app.is_composing() => {
                            if let Some(entry) = &mut app.text_entry {
                                entry.newline();
                            }
                        }
                        PKey::Backspace if app.focus_rename => {
                            app.rename_text.pop();
                        }
                        PKey::Enter if app.focus_rename => {
                            app.activate("rename-apply");
                        }
                        PKey::Backspace if app.focus_path => {
                            app.path.pop();
                        }
                        PKey::Backspace if app.focus_hex => {
                            app.hex_text.pop();
                        }
                        PKey::Enter if app.focus_hex => {
                            app.apply_hex();
                            app.focus_hex = false;
                        }
                        PKey::Enter if app.focus_path => {
                            app.focus_path = false;
                            app.activate("open");
                        }
                        PKey::Escape => {
                            // Esc cancels an in-progress
                            // drag-handle scale first.
                            if app.cancel_selection_drag() {
                                // Preview discarded; redraw below.
                            } else {
                                // Esc while composing cancels the
                                // composition only; a second Esc
                                // cancels the entry.
                                let cancelled_composition = app
                                    .text_entry
                                    .as_mut()
                                    .is_some_and(|entry| entry.cancel_composition());
                                if cancelled_composition {
                                    app.status =
                                        "IME composition cancelled; typed text kept.".into();
                                } else if !app.cancel_text_entry() {
                                    app.focus_path = false;
                                    app.focus_hex = false;
                                    app.focus_rename = false;
                                    app.pending_confirm = None;
                                }
                            }
                        }
                        PKey::Char('[')
                            if !app.focus_path
                                && !app.focus_hex
                                && !app.focus_rename
                                && app.text_entry.is_none() =>
                        {
                            if app.tool == Tool::Text {
                                app.text_size = clamp_text_size(app.text_size - 4.0);
                                app.status = format!("Text size: {:.0} px", app.text_size);
                            } else {
                                app.brush_radius = (app.brush_radius / 1.4).max(1.0);
                            }
                        }
                        PKey::Char(']')
                            if !app.focus_path
                                && !app.focus_hex
                                && !app.focus_rename
                                && app.text_entry.is_none() =>
                        {
                            if app.tool == Tool::Text {
                                app.text_size = clamp_text_size(app.text_size + 4.0);
                                app.status = format!("Text size: {:.0} px", app.text_size);
                            } else {
                                app.brush_radius = (app.brush_radius * 1.4).min(48.0);
                            }
                        }
                        PKey::Char(c)
                            if !app.focus_path
                                && !app.focus_hex
                                && !app.focus_rename
                                && app.text_entry.is_none()
                                && !primary =>
                        {
                            let tool = match c.to_ascii_lowercase() {
                                'p' => Some(Tool::Pencil),
                                'b' => Some(Tool::Brush),
                                'e' => Some(Tool::Eraser),
                                'g' => Some(Tool::Fill),
                                's' => Some(Tool::Select),
                                'a' => Some(Tool::Spray),
                                'l' => Some(Tool::Line),
                                'r' => Some(Tool::Rect),
                                'o' => Some(Tool::Ellipse),
                                'i' => Some(Tool::Picker),
                                't' => Some(Tool::Text),
                                'm' => {
                                    app.activate("layer:mask-paint");
                                    None
                                }
                                'd' => {
                                    app.activate("dynamics");
                                    None
                                }
                                _ => None,
                            };
                            if let Some(tool) = tool {
                                app.tool = tool;
                                app.status = if tool == Tool::Text {
                                    "Text: click and type, or click existing text to select/drag; double-click re-edits."
                                    .into()
                                } else if tool == Tool::Select {
                                    "Select: drag a rectangle, drag its handles to scale (Shift keeps aspect)."
                                    .into()
                                } else {
                                    format!("{} tool.", tool.label())
                                };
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
            // Tell the IME where the text entry is (enables
            // text-input-v3 / XIM focus and places the
            // candidate window); `None` outside an entry so
            // tool shortcuts are not intercepted.
            window.set_text_input_rect(
                app.ime_anchor
                    .map(|r| (r.x(), r.y(), r.width(), r.height())),
            );
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn font_picker_modal_blocks_non_font_a11y_commands() {
        // Proof round 6: every AT command kind (Activate,
        // Focus, SetText, SetValue, SelectChild) routes
        // through this predicate while the modal is open.
        let mut app = App::new(ThemeKind::Light, false);
        assert!(!app.a11y_blocked_by_font_picker("path-field"));
        app.font_picker_open = true;
        for id in [
            "path-field",
            "hex-field",
            "text-size-slider",
            "dyn-slider:0",
            "save",
        ] {
            assert!(app.a11y_blocked_by_font_picker(id), "{id}");
        }
        for id in ["font-search", "font-close", "font-family:0"] {
            assert!(!app.a11y_blocked_by_font_picker(id), "{id}");
        }
    }

    #[test]
    fn mask_panel_actions_drive_the_mask_engine() {
        let mut app = App::new(ThemeKind::Light, false);
        app.activate("layer:add");
        // Honest unavailable state before a mask exists.
        app.activate("layer:mask-invert");
        assert!(app.status.contains("No mask"), "{}", app.status);
        app.activate("layer:mask-add");
        assert!(app.doc.active_layer().has_mask());
        // Paint-hide stamps really hide pixels in the composite.
        app.activate("layer:mask-paint");
        assert_eq!(app.mask_paint, Some(0));
        app.doc.active_canvas_mut().clear(0xfff0_6423);
        app.stamp_at(100.0, 100.0);
        app.refresh();
        let px = app.canvas.get(100, 100).unwrap();
        // Composite over the white background: hidden orange
        // fades toward white (green channel rises well past 0x64).
        assert!((px >> 8) & 0xff > 0xa0, "mask hide faded pixel: {px:08x}");
        // Cycle to reveal, then off.
        app.activate("layer:mask-paint");
        assert_eq!(app.mask_paint, Some(255));
        app.activate("layer:mask-paint");
        assert_eq!(app.mask_paint, None);
        // Invert + apply bake and drop the mask.
        app.activate("layer:mask-invert");
        assert_eq!(app.doc.active_layer().mask_at(400, 400), 0);
        app.activate("layer:mask-apply");
        assert!(!app.doc.active_layer().has_mask());
        app.activate("layer:mask-remove");
        assert!(app.status.contains("No mask"), "{}", app.status);
    }

    #[test]
    fn blend_button_cycles_and_gradient_kind_toggles() {
        let mut app = App::new(ThemeKind::Dark, true);
        let before = app.doc.active_layer().blend.label();
        app.activate(&format!("layer:blend:{}", app.doc.active));
        assert_ne!(app.doc.active_layer().blend.label(), before);
        assert!(app.status.contains("blend"), "{}", app.status);
        assert!(!app.gradient_radial);
        app.activate("gradient-kind");
        assert!(app.gradient_radial);
        // Demo seeds a mask on Highlights.
        assert!(app.doc.layers[1].has_mask());
    }

    #[test]
    fn selection_transforms_via_panel_ids_undo_and_refusal() {
        let mut app = App::new(ThemeKind::Light, false);
        // Paint an asymmetric mark, select it, flip it through
        // the same hit id the Transform panel pushes.
        app.doc.active_canvas_mut().pixels[10 * 960 + 10] = 0xffff_0000;
        app.refresh();
        app.selection = Some(Selection {
            x: 10,
            y: 10,
            width: 4,
            height: 2,
        });
        let depth = app.history.undo_depth();
        app.activate("sel-flip-h");
        assert_eq!(app.history.undo_depth(), depth + 1);
        assert_eq!(app.canvas.get(13, 10), Some(0xffff_0000));
        assert_eq!(app.canvas.get(10, 10), Some(BACKGROUND));
        assert!(
            app.status.contains("flipped horizontally"),
            "{}",
            app.status
        );
        // Undo restores, redo reapplies.
        app.activate("undo");
        assert_eq!(app.canvas.get(10, 10), Some(0xffff_0000));
        app.activate("redo");
        assert_eq!(app.canvas.get(13, 10), Some(0xffff_0000));
        // Rotate swaps the rectangle; scale halves it.
        app.activate("sel-rot-cw");
        assert_eq!(
            app.selection,
            Some(Selection {
                x: 11,
                y: 9,
                width: 2,
                height: 4
            })
        );
        app.activate("sel-scale-half");
        assert_eq!(
            app.selection,
            Some(Selection {
                x: 11,
                y: 10,
                width: 1,
                height: 2
            })
        );
        // A nudge off the canvas is refused: no mutation, no
        // undo step, status says so.
        app.selection = Some(Selection {
            x: 0,
            y: 0,
            width: 4,
            height: 4,
        });
        let before = app.canvas.pixels.clone();
        let depth = app.history.undo_depth();
        app.selection_transform(SelectionTransform::Move(-1, 0), "Selection nudged");
        assert_eq!(app.canvas.pixels, before);
        assert_eq!(app.history.undo_depth(), depth);
        assert!(app.status.contains("refused"), "{}", app.status);
        // Ctrl+A path selects the whole canvas.
        app.activate("sel-all");
        assert_eq!(
            app.selection,
            Some(Selection {
                x: 0,
                y: 0,
                width: 960,
                height: 640
            })
        );
    }

    #[test]
    fn selection_drag_handle_scales_preview_commit_and_cancel() {
        let mut app = App::new(ThemeKind::Light, false);
        app.tool = Tool::Select;
        app.canvas_dest = Rect::new(0.0, 0.0, 960.0, 640.0);
        app.canvas_viewport = app.canvas_dest;
        app.canvas_scale = 1.0;
        // Solid 40x20 block selected exactly.
        app.doc
            .active_canvas_mut()
            .rect_shape(100, 100, 139, 119, 1.0, 0xffff_0000, true);
        app.refresh();
        app.selection = Some(Selection {
            x: 100,
            y: 100,
            width: 40,
            height: 20,
        });
        let depth = app.history.undo_depth();
        // Press the SE handle (139,119) and drag to (179,159):
        // preview only, document and history untouched.
        app.pointer_down(Point::new(139.0, 119.0));
        assert!(app.selection_drag.is_some(), "handle press starts drag");
        app.pointer_move(Point::new(179.0, 159.0), Modifiers::NONE);
        assert_eq!(
            app.selection_drag.as_ref().unwrap().target,
            Selection {
                x: 100,
                y: 100,
                width: 80,
                height: 60
            }
        );
        assert_eq!(app.canvas.get(170, 150), Some(BACKGROUND), "preview only");
        assert_eq!(app.history.undo_depth(), depth);
        // Release commits once: contents scaled into the
        // target, selection follows, one undo step.
        app.pointer_up();
        assert!(app.selection_drag.is_none());
        assert_eq!(
            app.selection,
            Some(Selection {
                x: 100,
                y: 100,
                width: 80,
                height: 60
            })
        );
        assert_eq!(app.canvas.get(170, 150), Some(0xffff_0000));
        assert_eq!(app.history.undo_depth(), depth + 1);
        assert!(app.status.contains("drag handle"), "{}", app.status);
        app.activate("undo");
        assert_eq!(app.canvas.get(170, 150), Some(BACKGROUND));
        app.activate("redo");
        assert_eq!(app.canvas.get(170, 150), Some(0xffff_0000));

        // Esc cancels a drag without mutating or recording.
        let before = app.canvas.pixels.clone();
        let depth = app.history.undo_depth();
        app.pointer_down(Point::new(179.0, 159.0));
        app.pointer_move(Point::new(300.0, 300.0), Modifiers::NONE);
        assert!(app.cancel_selection_drag());
        app.pointer_up();
        assert_eq!(app.canvas.pixels, before);
        assert_eq!(app.history.undo_depth(), depth);

        // Shift keeps the aspect ratio on a corner drag:
        // 80x60 dragged wider scales uniformly.
        app.pointer_down(Point::new(179.0, 159.0));
        let shift = Modifiers {
            shift: true,
            ..Modifiers::NONE
        };
        app.pointer_move(Point::new(259.0, 169.0), shift);
        let target = app.selection_drag.as_ref().unwrap().target;
        assert_eq!((target.width, target.height), (160, 120));
        assert!(app.cancel_selection_drag());

        // A press away from handles starts a marquee instead.
        app.pointer_down(Point::new(500.0, 400.0));
        assert!(app.selection_drag.is_none());
        assert!(app.drawing);
        app.pointer_move(Point::new(540.0, 430.0), Modifiers::NONE);
        app.pointer_up();
        assert_eq!(
            app.selection,
            Some(Selection::from_corners(500, 400, 540, 430))
        );
    }

    #[test]
    fn dynamics_panel_and_stroke_drive_paint_ops() {
        let mut app = App::new(ThemeKind::Light, false);
        assert!(!app.dynamics_active());
        app.activate("dynamics");
        assert!(app.dynamics_open);
        app.activate("dyn-preset:ink");
        assert!(app.dynamics_active());
        assert!(app.dynamics.velocity_thinning > 0.5);
        // Slider click path (same setter the panel uses).
        app.set_dynamics_slider(6, 0.5);
        assert_eq!(app.fill_tolerance, 48);
        app.set_dynamics_slider(7, 0.25);
        assert!((app.gradient_angle - 90.0).abs() < 0.01);
        // A dynamic stroke really paints, tapered at the ends.
        app.canvas_dest = Rect::new(0.0, 0.0, 960.0, 640.0);
        app.canvas_viewport = app.canvas_dest;
        app.canvas_scale = 1.0;
        app.brush_radius = 12.0;
        app.pointer_down(Point::new(100.0, 320.0));
        for i in 1..=20 {
            app.pointer_move(Point::new(100.0 + i as f32 * 20.0, 320.0), Modifiers::NONE);
        }
        app.pointer_up();
        let mid = app.canvas.get(300, 320).unwrap();
        assert_ne!(mid & 0xffffff, 0xffffff, "stroke painted: {mid:08x}");
        assert!(app.stroke_snapshot.is_none());
    }

    #[test]
    fn text_tool_commit_undo_cancel_and_empty() {
        let mut app = App::new(ThemeKind::Light, false);
        app.canvas_dest = Rect::new(0.0, 0.0, 960.0, 640.0);
        app.canvas_viewport = app.canvas_dest;
        app.canvas_scale = 1.0;
        // Select Text via the same hit id the grid pushes.
        let text_idx = TOOLS.iter().position(|t| *t == Tool::Text).unwrap();
        app.activate(&format!("tool:{text_idx}"));
        assert_eq!(app.tool, Tool::Text);
        assert!(
            app.status.contains("double-click re-edits"),
            "{}",
            app.status
        );
        // Click places an entry; typing + Enter + more typing.
        app.pointer_down(Point::new(60.0, 60.0));
        assert!(app.text_entry.is_some());
        app.text_entry.as_mut().unwrap().insert("Crabby");
        app.text_entry.as_mut().unwrap().newline();
        app.text_entry.as_mut().unwrap().insert("Paint");
        // Preview is not rasterized yet.
        assert!(app.canvas.pixels.iter().all(|px| *px == BACKGROUND));
        app.text_size = 48.0;
        app.color = 0xff10_243e;
        assert!(app.commit_text_entry());
        assert!(app.text_entry.is_none());
        let ink = app
            .canvas
            .pixels
            .iter()
            .filter(|px| **px == 0xff10_243e)
            .count();
        assert!(ink > 200, "committed ink pixels: {ink}");
        // One undo step removes the whole entry; redo restores.
        app.activate("undo");
        assert!(app.canvas.pixels.iter().all(|px| *px == BACKGROUND));
        app.activate("redo");
        assert!(app.canvas.pixels.contains(&0xff10_243e));

        // Esc-cancel leaves the canvas byte-identical.
        let before = app.canvas.pixels.clone();
        app.pointer_down(Point::new(300.0, 300.0));
        app.text_entry.as_mut().unwrap().insert("discard me");
        assert!(app.cancel_text_entry());
        assert_eq!(app.canvas.pixels, before);

        // Empty commit: no pixels, no undo step.
        let depth = app.history.undo_depth();
        app.pointer_down(Point::new(300.0, 300.0));
        assert!(app.commit_text_entry(), "blank entry discarded cleanly");
        assert_eq!(app.history.undo_depth(), depth);
        assert_eq!(app.canvas.pixels, before);

        // Switching tools commits typed text.
        app.pointer_down(Point::new(60.0, 400.0));
        app.text_entry.as_mut().unwrap().insert("kept");
        app.activate("tool:1"); // Brush
        assert!(app.text_entry.is_none());
        assert_ne!(app.canvas.pixels, before);

        // Slider fraction maps onto 12..=96 and clamps.
        app.set_text_size_frac(0.0);
        assert_eq!(app.text_size, TEXT_SIZE_MIN);
        app.set_text_size_frac(1.0);
        assert_eq!(app.text_size, TEXT_SIZE_MAX);
        app.activate("text-bold");
        assert!(app.text_bold);
    }

    #[test]
    fn font_picker_select_confirm_cancel_and_commit() {
        let mut app = App::new(ThemeKind::Light, false);
        app.canvas_dest = Rect::new(0.0, 0.0, 960.0, 640.0);
        app.canvas_viewport = app.canvas_dest;
        app.canvas_scale = 1.0;
        // Inject an embedded-only catalog so the test never
        // scans the host's font directories.
        app.font_catalog = Some(FontCatalog::from_database(crabby_text::FontDatabase::new()));
        let embedded = app.font_catalog.as_ref().unwrap().families()[0]
            .name
            .clone();
        assert_eq!(app.text_family_label(), "UI font");

        // Open via the same hit id the font button pushes,
        // select the only family, confirm with Use font.
        app.activate("font-open");
        assert!(app.font_picker_open);
        assert!(app.status.contains("1 family from"), "{}", app.status);
        app.activate("font:0");
        assert_eq!(app.font_picker.selected, 0);
        app.activate("font-use");
        assert!(!app.font_picker_open);
        assert_eq!(app.text_family.as_deref(), Some(embedded.as_str()));
        assert!(app.text_font.is_some(), "chosen face cached for commit");
        assert!(app.status.contains(&embedded), "{}", app.status);

        // The choice persists across entries/tool switches
        // and commit rasterizes in the chosen face.
        app.tool = Tool::Text;
        app.pointer_down(Point::new(60.0, 60.0));
        app.text_entry.as_mut().unwrap().insert("Crabby");
        assert_eq!(
            app.text_entry.as_ref().unwrap().family,
            embedded,
            "entry carries the chosen family"
        );
        app.text_size = 48.0;
        app.color = 0xff10_243e;
        assert!(app.commit_text_entry());
        assert!(app.status.contains(&embedded), "{}", app.status);
        let ink = app
            .canvas
            .pixels
            .iter()
            .filter(|px| **px == 0xff10_243e)
            .count();
        assert!(ink > 200, "committed ink in chosen face: {ink}");

        // Cancel leaves the confirmed choice untouched, and
        // the modal picker swallows canvas clicks.
        app.activate("font-open");
        assert!(app.font_picker_open);
        app.pointer_down(Point::new(200.0, 200.0));
        assert!(app.text_entry.is_none(), "modal click must not start entry");
        app.activate("font-cancel");
        assert!(!app.font_picker_open);
        assert_eq!(app.text_family.as_deref(), Some(embedded.as_str()));
        assert!(app.status.contains("unchanged"), "{}", app.status);
    }

    #[test]
    fn settings_encode_decode_round_trip_and_refusals() {
        assert_eq!(
            decode_settings(&encode_settings("DejaVu Serif")).as_deref(),
            Some("DejaVu Serif")
        );
        // Escaped separators survive the round trip.
        let odd = "Odd\\Family Name";
        assert_eq!(decode_settings(&encode_settings(odd)).as_deref(), Some(odd));
        // Unknown/future lines are ignored, not fatal.
        assert_eq!(
            decode_settings("crabby-paint settings v1\nfuture-key\tx\ntext-family\tSerif\n")
                .as_deref(),
            Some("Serif")
        );
        // Malformed/implausible records are refused whole.
        assert_eq!(decode_settings(""), None);
        assert_eq!(decode_settings("text-family\t\n"), None);
        assert_eq!(decode_settings("text-family\t   \n"), None);
        assert_eq!(
            decode_settings(&format!("text-family\t{}\n", "x".repeat(257))),
            None
        );
        assert_eq!(decode_settings("text-family\tBad\u{7}Name\n"), None);
    }

    #[test]
    fn settings_decode_refuses_noncanonical_spellings() {
        // Proof round 9: settings is Paint's own format;
        // only spellings the encoder emits decode. Anything
        // else is dropped, never reinterpreted (`2` is not
        // `true`, `FF0000` is not an 8-digit colour, `1e1`
        // is not a radius spelling, format chars in a
        // family/path refuse the record).
        let good = decode_settings_full(
            "crabby-paint settings v2\ntool\t1\ncolor\tffff0000\nsoft-brush\t1\nbrush-radius\t12.5\nfill-tolerance\t7\nrecent-color\tff00ff00\n",
        );
        assert_eq!(good.tool, Some(1));
        assert_eq!(good.color, Some(0xffff_0000));
        assert_eq!(good.soft_brush, Some(true));
        assert_eq!(good.brush_radius, Some(12.5));
        assert_eq!(good.fill_tolerance, Some(7));
        assert_eq!(good.recent_colors, vec![0xff00_ff00]);
        for bad in [
            "tool\t01\n",
            "tool\t+1\n",
            "color\tFF0000\n",
            "color\tffff000\n",
            "color\t+fff0000\n",
            "soft-brush\t2\n",
            "soft-brush\t01\n",
            "text-bold\t+1\n",
            "brush-radius\t1e1\n",
            "brush-radius\t012.5\n",
            "gradient-angle\t-0\n",
            "fill-tolerance\t07\n",
            "recent-color\tFF00FF00\n",
        ] {
            let st = decode_settings_full(&format!("crabby-paint settings v2\n{bad}"));
            assert_eq!(st, Settings::default(), "settings accepted {bad:?}");
        }
        assert_eq!(
            decode_settings("text-family\tBad\u{13430}Name\n"),
            None,
            "egyptian format char in family"
        );
        assert_eq!(
            decode_settings("text-family\tBad\u{fdd0}Name\n"),
            None,
            "noncharacter in family"
        );
        let st =
            decode_settings_full("crabby-paint settings v2\nrecent-file\t/tmp/a\u{fff0}b.png\n");
        assert!(st.recent_files.is_empty(), "format char in recent file");
    }

    #[test]
    fn settings_header_escapes_and_duplicates_are_honest() {
        // Proof round 10: the header is the version gate.
        // A future/no header must not be reinterpreted as
        // v2 records, a v1 file carries only the family,
        // duplicate singleton keys drop the key instead of
        // last-wins / invalid-erases-valid, and escapes the
        // encoder never emits drop the record.
        for text in [
            "tool\t1\n",
            "crabby-paint settings v99\ntool\t1\n",
            "crabby-paint settings v2 \ntool\t1\n",
            "crabby-paint settings v02\ntool\t1\n",
            "\ncrabby-paint settings v2\ntool\t1\n",
        ] {
            assert_eq!(
                decode_settings_full(text),
                Settings::default(),
                "settings accepted {text:?}"
            );
        }
        let v1 = decode_settings_full("crabby-paint settings v1\ntext-family\tSerif\ntool\t1\n");
        assert_eq!(v1.family.as_deref(), Some("Serif"));
        assert_eq!(v1.tool, None, "v1 file applied a v2 record");
        for text in [
            "crabby-paint settings v2\ntool\t1\ntool\t2\n",
            "crabby-paint settings v2\ncolor\tff000000\ncolor\tjunk\n",
            "crabby-paint settings v2\ntext-family\tSerif\\x\n",
            "crabby-paint settings v2\ntext-family\tSerif\\\n",
            "crabby-paint settings v2\ntext-family\t Serif \n",
        ] {
            assert_eq!(
                decode_settings_full(text),
                Settings::default(),
                "settings accepted {text:?}"
            );
        }
        // A recent-file path is exact: leading/trailing
        // spaces are part of the path, never trimmed into
        // a different file.
        let st = decode_settings_full("crabby-paint settings v2\nrecent-file\t /tmp/a.png \n");
        assert_eq!(st.recent_files, vec![" /tmp/a.png ".to_string()]);
    }

    #[test]
    fn proof11_settings_case_variant_crlf_and_recents_are_honest() {
        // A case-variant of a known key poisons the key
        // like a duplicate: the file displays one tool
        // and would apply another (proof round 11).
        let st = decode_settings_full("crabby-paint settings v2\ntool\t1\nTool\t2\n");
        assert_eq!(st.tool, None, "case-variant key ignored beside canonical");
        let st = decode_settings_full("crabby-paint settings v2\nTOOL\t2\n");
        assert_eq!(st.tool, None);
        // The encoder emits LF only; a CRLF file is a
        // spelling no encoder wrote and must not be
        // line-ending-repaired into settings.
        let st = decode_settings_full("crabby-paint settings v2\r\ntool\t1\r\n");
        assert_eq!(st, Settings::default(), "CRLF settings repaired");
        // Recents past the cap, or duplicated, refuse the
        // list whole instead of silently truncating /
        // deduping into a different history that the
        // next persist would write back as truth.
        let mut text = String::from("crabby-paint settings v2\n");
        for i in 0..9 {
            text.push_str(&format!("recent-file\t/tmp/f{i}.png\n"));
        }
        assert!(
            decode_settings_full(&text).recent_files.is_empty(),
            "over-cap recents truncated"
        );
        let st = decode_settings_full(
            "crabby-paint settings v2\nrecent-color\tff000000\nrecent-color\tff000000\n",
        );
        assert!(st.recent_colors.is_empty(), "duplicate recents deduped");
        // Eight distinct recents still load.
        let mut text = String::from("crabby-paint settings v2\n");
        for i in 0..8 {
            text.push_str(&format!("recent-file\t/tmp/f{i}.png\n"));
        }
        assert_eq!(decode_settings_full(&text).recent_files.len(), 8);
    }

    #[test]
    fn proof12_settings_recents_invalid_entry_refuses_whole_list() {
        // Round 11 refused recents whole past the cap or
        // on duplicates, but an invalid entry was silently
        // dropped first: 9 entries with one invalid loaded
        // as a clean 8, and a case-variant recent key was
        // ignored beside the canonical list. Either way
        // the next persist rewrites a different history
        // as truth.
        let mut text = String::from("crabby-paint settings v2\ntool\t1\n");
        for i in 0..8 {
            text.push_str(&format!("recent-file\t/tmp/f{i}.png\n"));
        }
        text.push_str("recent-file\t/tmp/bad\u{7}.png\n");
        let st = decode_settings_full(&text);
        assert!(
            st.recent_files.is_empty(),
            "invalid recent dropped, list kept"
        );
        assert_eq!(st.tool, Some(1), "unrelated settings must survive");
        let st = decode_settings_full(
            "crabby-paint settings v2\nrecent-color\tff000000\nrecent-color\tjunk\n",
        );
        assert!(st.recent_colors.is_empty(), "invalid recent colour dropped");
        let st = decode_settings_full(
            "crabby-paint settings v2\nrecent-file\t/tmp/a.png\nRecent-File\t/tmp/b.png\n",
        );
        assert!(
            st.recent_files.is_empty(),
            "case-variant recent key ignored"
        );
        let st = decode_settings_full(
            "crabby-paint settings v2\nrecent-color\tff000000\nRECENT-COLOR\tffffffff\n",
        );
        assert!(
            st.recent_colors.is_empty(),
            "case-variant recent key ignored"
        );
        // A clean list still loads whole.
        let st = decode_settings_full(
            "crabby-paint settings v2\nrecent-file\t/tmp/a.png\nrecent-color\tff000000\n",
        );
        assert_eq!(st.recent_files.len(), 1);
        assert_eq!(st.recent_colors.len(), 1);
    }

    #[test]
    fn font_family_persists_across_sessions_via_settings_file() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("target/crabby-paint-settings-test");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested/settings.txt");

        // Session 1: confirm a family in the picker; the
        // choice is written to the settings file.
        let mut app = App::new(ThemeKind::Light, false);
        app.restore_settings(Some(path.clone()));
        assert_eq!(app.text_family, None, "no file yet, UI font default");
        app.font_catalog = Some(FontCatalog::from_database(crabby_text::FontDatabase::new()));
        let embedded = app.font_catalog.as_ref().unwrap().families()[0]
            .name
            .clone();
        app.activate("font-open");
        app.activate("font:0");
        app.activate("font-use");
        assert_eq!(load_settings(&path).as_deref(), Some(embedded.as_str()));

        // Session 2: a fresh App restores the name only (no
        // catalog scan, no face loaded yet), then first text
        // entry resolves it and carries it into the entry.
        let mut app = App::new(ThemeKind::Light, false);
        app.restore_settings(Some(path.clone()));
        assert_eq!(app.text_family.as_deref(), Some(embedded.as_str()));
        assert!(app.text_font.is_none(), "face resolves lazily");
        assert!(app.font_catalog.is_none(), "startup does not scan");
        app.font_catalog = Some(FontCatalog::from_database(crabby_text::FontDatabase::new()));
        app.tool = Tool::Text;
        assert!(app.start_text_entry(60.0, 60.0));
        assert!(app.text_font.is_some(), "resolved on first entry");
        assert_eq!(app.text_entry.as_ref().unwrap().family, embedded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restored_missing_family_falls_back_with_status_on_first_entry() {
        let mut app = App::new(ThemeKind::Light, false);
        app.font_catalog = Some(FontCatalog::from_database(crabby_text::FontDatabase::new()));
        let embedded = app.font_catalog.as_ref().unwrap().families()[0]
            .name
            .clone();
        // As restored from settings on a machine without it.
        app.text_family = Some("No Such Family XYZ".into());
        app.text_font = None;
        app.tool = Tool::Text;
        assert!(app.start_text_entry(60.0, 60.0));
        // Falls back to the UI font when one loads, else the
        // embedded face — either way not the missing name,
        // and the status says which face is in use.
        let label = app.text_family_label().to_string();
        assert_ne!(label, "No Such Family XYZ");
        assert_eq!(app.text_entry.as_ref().unwrap().family, label);
        assert!(
            app.status
                .contains("No Such Family XYZ is not installed here"),
            "{}",
            app.status
        );
        assert!(app.status.contains(&label), "{}", app.status);
        let _ = embedded;
    }

    #[test]
    fn font_picker_no_match_enter_refuses_and_stays_open() {
        let mut app = App::new(ThemeKind::Light, false);
        app.font_catalog = Some(FontCatalog::from_database(crabby_text::FontDatabase::new()));
        app.activate("font-open");
        assert!(app.status.contains("1 family from"), "{}", app.status);
        // Search that matches nothing: status says so, Enter /
        // Use font refuse instead of confirming the hidden
        // stale selection or closing silently.
        app.set_font_query("zzzz-no-match".into());
        assert!(app.status.contains("No families match"), "{}", app.status);
        assert!(!app.font_picker_has_match());
        app.activate("font-use");
        assert!(app.font_picker_open, "picker stays open on no-match Enter");
        assert!(app.text_family.is_none(), "hidden family not applied");
        assert!(app.status.contains("font unchanged"), "{}", app.status);
        // A stale row id cannot select outside the matches.
        app.activate("font:0");
        assert!(
            app.status.contains("not in the current search matches"),
            "{}",
            app.status
        );
        // Clearing the search restores a confirmable selection.
        app.set_font_query(String::new());
        assert!(app.font_picker_has_match());
        app.activate("font-use");
        assert!(!app.font_picker_open);
        assert!(app.text_family.is_some());
    }

    #[test]
    fn status_helpers_are_honest_and_de_controlled() {
        assert_eq!(
            font_catalog_status(3, 9, 2),
            "Font: 3 families from 9 faces. 2 families omitted \
             (colour-bitmap only, rasterize empty). Type to search, \
             arrows to browse, Enter to use."
        );
        assert!(font_catalog_status(1, 1, 0).starts_with("Font: 1 family from 1 face."));
        assert!(font_match_status("serif", 2, 10).contains("2 families match"));
        assert!(font_match_status("serif", 0, 10).contains("No families match"));
        // Bidi/control spoofing is stripped, length bounded.
        let spoof = status_safe("a\u{202e}b\u{200b}c\u{0007}", 48);
        assert_eq!(spoof, "abc");
        assert_eq!(status_safe(&"x".repeat(100), 10).chars().count(), 11);
    }

    #[test]
    fn empty_undo_redo_and_empty_path_say_so() {
        let mut app = App::new(ThemeKind::Light, false);
        app.activate("undo");
        assert_eq!(app.status, "Nothing to undo.");
        app.activate("redo");
        assert_eq!(app.status, "Nothing to redo.");
        app.path = "  ".into();
        app.activate("save-png");
        assert!(app.status.contains("nothing saved"), "{}", app.status);
        app.open_path();
        assert!(app.status.contains("nothing opened"), "{}", app.status);
    }

    #[test]
    fn demo_seed_contains_committed_title_text() {
        let app = App::new(ThemeKind::Dark, true);
        // Title ink (dark navy) present in the sky region.
        let mut ink = 0;
        for y in 20..90 {
            for x in 30..420 {
                if app.canvas.get(x, y) == Some(0xff10_243e) {
                    ink += 1;
                }
            }
        }
        assert!(ink > 300, "demo title ink pixels: {ink}");
    }

    #[test]
    fn project_save_and_open_round_trip_through_app() {
        let mut app = App::new(ThemeKind::Dark, true);
        let dir = std::env::current_dir()
            .unwrap()
            .join("target/crabby-paint-project-test");
        std::fs::create_dir_all(&dir).unwrap();
        app.path = dir.join("roundtrip.png").display().to_string();
        app.activate("save-project");
        assert!(app.path.ends_with(".crabbypaint"), "{}", app.path);
        assert!(app.status.contains("layers"), "{}", app.status);
        let layers_before = app.doc.layers.len();
        let saved_path = app.path.clone();
        // Wipe and reopen: layers + mask come back. New
        // resets the path (Ctrl+S must not overwrite the
        // project with a blank canvas), so restore it.
        app.activate("new");
        assert_eq!(app.doc.layers.len(), 1);
        assert_eq!(app.path, "crabby-paint.png");
        app.path = saved_path;
        app.open_path();
        assert_eq!(app.doc.layers.len(), layers_before);
        assert!(app.doc.layers[1].has_mask());
        // Demo title + subtitle survive as editable objects.
        assert_eq!(app.doc.text_object_count(), 2);
        assert!(app.status.contains("Opened project"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn editable_text_select_drag_double_click_edit_and_delete() {
        let mut app = App::new(ThemeKind::Light, false);
        app.canvas_dest = Rect::new(0.0, 0.0, 960.0, 640.0);
        app.canvas_viewport = app.canvas_dest;
        app.canvas_scale = 1.0;
        app.tool = Tool::Text;
        // Commit creates a retained object, not layer pixels.
        app.pointer_down(Point::new(60.0, 60.0));
        app.text_entry.as_mut().unwrap().insert("Crabby");
        app.text_size = 48.0;
        app.color = 0xff10_243e;
        assert!(app.commit_text_entry());
        assert_eq!(app.doc.text_object_count(), 1);
        assert!(app.doc.layers[0]
            .canvas
            .pixels
            .iter()
            .all(|px| *px == BACKGROUND));
        let (layer, id) = app.selected_text.expect("committed text is selected");
        assert!(app.canvas.pixels.contains(&0xff10_243e));

        // Click selects (no new entry); drag moves as one
        // undo step.
        app.selected_text = None;
        app.pointer_down(Point::new(80.0, 80.0));
        assert_eq!(app.selected_text, Some((layer, id)));
        assert!(
            app.text_entry.is_none(),
            "click on text must not start an entry"
        );
        app.pointer_move(Point::new(180.0, 160.0), Modifiers::NONE);
        app.pointer_up();
        let obj = app.doc.text_object(layer, id).unwrap();
        assert!(
            (obj.x - 160.0).abs() < 1.0 && (obj.y - 140.0).abs() < 1.0,
            "moved to {},{}",
            obj.x,
            obj.y
        );
        app.activate("undo");
        let obj = app.doc.text_object(layer, id).unwrap();
        assert!((obj.x - 60.0).abs() < 1.0, "undo un-moves");
        app.activate("redo");
        assert!((app.doc.text_object(layer, id).unwrap().x - 160.0).abs() < 1.0);

        // Double-click re-opens the object: old glyphs hidden
        // while editing, content/style loaded.
        app.pointer_down(Point::new(200.0, 170.0));
        app.pointer_up();
        app.pointer_down(Point::new(200.0, 170.0));
        assert_eq!(app.editing_text, Some((layer, id)));
        assert_eq!(app.text_entry.as_ref().unwrap().text, "Crabby");
        assert!(
            app.canvas.pixels.iter().all(|px| *px == BACKGROUND),
            "old glyphs hidden under the edit preview"
        );
        // Cancel restores the original exactly.
        assert!(app.cancel_text_entry());
        assert!(app.canvas.pixels.contains(&0xff10_243e));

        // Edit via the panel action, change text + colour,
        // commit: export pixels change, no old ink remains.
        app.selected_text = Some((layer, id));
        app.activate("text-edit");
        assert_eq!(app.editing_text, Some((layer, id)));
        app.text_entry.as_mut().unwrap().text = "Hi".into();
        app.color = 0xffc0_392b;
        let before = app.doc.flatten().pixels;
        assert!(app.commit_text_entry());
        assert_eq!(app.doc.text_object(layer, id).unwrap().text, "Hi");
        assert_ne!(app.doc.flatten().pixels, before);
        assert!(app.canvas.pixels.iter().all(|px| *px != 0xff10_243e));
        assert!(app.canvas.pixels.contains(&0xffc0_392b));
        // Undo restores the pre-edit object.
        app.activate("undo");
        assert_eq!(app.doc.text_object(layer, id).unwrap().text, "Crabby");
        app.activate("redo");
        assert_eq!(app.doc.text_object(layer, id).unwrap().text, "Hi");

        // Delete via panel action, undoable.
        app.selected_text = Some((layer, id));
        app.activate("text-delete");
        assert_eq!(app.doc.text_object_count(), 0);
        assert!(app.canvas.pixels.iter().all(|px| *px == BACKGROUND));
        app.activate("undo");
        assert_eq!(app.doc.text_object_count(), 1);

        // Blanking an object in the editor deletes it.
        app.selected_text = Some((layer, id));
        app.activate("text-edit");
        app.text_entry.as_mut().unwrap().text = "   ".into();
        assert!(app.commit_text_entry());
        assert_eq!(app.doc.text_object_count(), 0);
        assert!(app.status.contains("deleted"), "{}", app.status);
    }
    #[test]
    fn ime_composition_commit_cancel_candidates_and_reedit() {
        let mut app = App::new(ThemeKind::Light, false);
        app.tool = Tool::Text;
        // Preedit with no entry open is dropped, not queued
        // into the next entry.
        app.handle_preedit(Some(Composition {
            text: "にほ".into(),
            cursor: 6,
            selection: None,
        }));
        assert!(app.start_text_entry(80.0, 80.0));
        assert!(!app.is_composing());
        app.handle_text_input("fresh ");
        app.handle_preedit(Some(Composition {
            text: "にほんご".into(),
            cursor: 12,
            selection: Some((0, 6)),
        }));
        assert!(app.is_composing());
        assert!(app.status.contains("IME composing"), "{}", app.status);
        app.handle_candidates(Some(Candidates {
            items: vec!["日本語".into(), "にほんご".into()],
            selected: 0,
            page_start: 0,
            page_size: 0,
        }));
        let entry = app.text_entry.as_ref().unwrap();
        assert_eq!(entry.text, "fresh ", "preedit is not committed text");
        assert_eq!(entry.display_text(), "fresh にほんご");
        assert_eq!(entry.candidates.as_ref().unwrap().items.len(), 2);
        // IME commit inserts and clears preedit + candidates.
        app.handle_text_input("日本語");
        assert!(!app.is_composing());
        assert_eq!(app.text_entry.as_ref().unwrap().text, "fresh 日本語");
        assert!(app.text_entry.as_ref().unwrap().candidates.is_none());
        // Backend preedit-clear after the commit is a no-op.
        app.handle_preedit(None);
        assert_eq!(app.text_entry.as_ref().unwrap().text, "fresh 日本語");
        // Cancel path: composition goes, entry + text stay.
        app.handle_preedit(Some(Composition {
            text: "かんじ".into(),
            cursor: 9,
            selection: None,
        }));
        assert!(app.is_composing());
        assert!(app.text_entry.as_mut().unwrap().cancel_composition());
        assert_eq!(app.text_entry.as_ref().unwrap().text, "fresh 日本語");
        // Delete-surrounding bites committed text before the
        // caret only.
        app.handle_delete_surrounding(3, 50);
        assert_eq!(app.text_entry.as_ref().unwrap().text, "fresh 日本");
        // Committing the entry mid-composition stores the
        // committed text only and says the preedit went away.
        app.handle_preedit(Some(Composition {
            text: "ご".into(),
            cursor: 3,
            selection: None,
        }));
        assert!(app.commit_text_entry());
        assert!(
            app.status.contains("preedit was discarded"),
            "{}",
            app.status
        );
        let (layer, id) = app.selected_text.expect("committed object selected");
        assert_eq!(app.doc.text_object(layer, id).unwrap().text, "fresh 日本");
        // Re-editing the object composes the same way, and
        // cancelling the composition keeps the edit open.
        assert!(app.start_edit_text(layer, id));
        app.handle_preedit(Some(Composition {
            text: "ご".into(),
            cursor: 3,
            selection: None,
        }));
        assert!(app.is_composing());
        assert_eq!(
            app.text_entry.as_ref().unwrap().display_text(),
            "fresh 日本ご"
        );
        app.handle_text_input("語");
        assert_eq!(app.text_entry.as_ref().unwrap().text, "fresh 日本語");
        assert!(app.commit_text_entry());
        assert_eq!(app.doc.text_object(layer, id).unwrap().text, "fresh 日本語");
        // Font picker open: preedit does not leak into the
        // entry behind the dialog.
        assert!(app.start_text_entry(80.0, 200.0));
        app.font_picker_open = true;
        app.handle_preedit(Some(Composition {
            text: "にほ".into(),
            cursor: 6,
            selection: None,
        }));
        assert!(!app.is_composing());
    }

    fn drawn_paint() -> App {
        let mut app = App::new(ThemeKind::Light, true);
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        app
    }

    #[test]
    fn keyboard_traversal_activation_and_roving_tools() {
        let mut app = drawn_paint();
        let text = Text::load();
        let mut seen = Vec::new();
        for _ in 0..40 {
            assert!(app.handle_a11y_key(PKey::Tab, Modifiers::NONE));
            let mut fb = Framebuffer::new(1280, 820);
            draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
            if let Some(id) = app.a11y.focused_id() {
                seen.push(id.to_string());
            }
            if app.a11y.focused_id() == Some("tool:1") {
                break;
            }
        }
        assert_eq!(app.a11y.focused_id(), Some("tool:1"), "{seen:?}");
        assert!(seen.iter().any(|id| id.starts_with("theme:")), "{seen:?}");
        // Arrow inside Tools roving group selects the tool.
        assert!(app.handle_a11y_key(PKey::Right, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("tool:2"));
        assert_eq!(app.tool, Tool::Spray);
        // Alt+S focuses Save PNG; Enter activates (status changes
        // or file written under the demo path name in cwd-free
        // status text — assert focus + consumption only).
        assert!(app.handle_a11y_key(
            PKey::Char('s'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            }
        ));
        assert_eq!(app.a11y.focused_id(), Some("save-png"));
    }

    #[test]
    fn canvas_cursor_keyboard_drawing() {
        let mut app = drawn_paint();
        assert!(app.a11y.focus("canvas"));
        app.cursor_canvas = Some((100, 100));
        assert!(app.handle_a11y_key(PKey::Right, Modifiers::NONE));
        assert_eq!(app.cursor_canvas, Some((110, 100)));
        let before = app.canvas.get(110, 100).unwrap();
        assert!(app.handle_a11y_key(PKey::Enter, Modifiers::NONE));
        assert_ne!(app.canvas.get(110, 100).unwrap(), before);
    }

    #[test]
    fn atspi_tree_roles_names_audit_and_commands() {
        let mut app = drawn_paint();
        for (_rect, id, meta) in app.hits.entries() {
            assert_ne!(meta.label, id, "unnamed control {id}");
            assert!(!meta.label.trim().is_empty(), "{id}");
        }
        let mut ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), app.hits.len(), "duplicate control ids");
        let (node, issues) = app
            .a11y
            .publish("Crabby Paint", Rect::new(0.0, 0.0, 1280.0, 820.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("published tree");
        let role_name = |id: &str| {
            let n = node
                .find_by_action_id(id)
                .unwrap_or_else(|| panic!("missing node {id}"));
            (
                ui::atspi::AtspiRole::from_role(n.role).name(),
                n.name.clone(),
                n.state.selected,
                n.state.checked,
            )
        };
        assert_eq!(role_name("tool:1").0, "radio button");
        assert!(role_name("tool:1").2 && role_name("tool:1").3);
        assert!(role_name("tool:1").1.contains("Brush"));
        assert_eq!(role_name("canvas").0, "image");
        assert_eq!(role_name("path-field").0, "entry");
        assert_eq!(role_name("fill-toggle").0, "toggle button");
        // AT commands route through activation / set-text / selection.
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "tool:4".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tool, Tool::Fill);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "hex-field".into(),
            text: "#112233".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.color & 0xffffff, 0x112233);
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Tools".into(),
            index: 0,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tool, Tool::Pencil);
        assert!(!app.poll_a11y_commands());
    }

    #[test]
    fn font_picker_modal_semantics_only_dialog_controls() {
        let mut app = drawn_paint();
        app.tool = Tool::Text;
        app.open_font_picker();
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        assert!(app.hits.len() > 3);
        assert!(
            app.hits.entries().all(|(_, id, _)| id.starts_with("font")),
            "modal leaked underlying controls"
        );
        let (_node, issues) = app
            .a11y
            .publish("Crabby Paint", Rect::new(0.0, 0.0, 1280.0, 820.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
    }

    #[test]
    fn zoomed_canvas_clips_to_viewport_and_hit_testing() {
        let mut app = App::new(ThemeKind::Dark, true);
        assert!(apply_screenshot_view(&mut app, "zoom"));
        // Solid canvas so overflow pixels are unmistakable.
        for px in app.canvas.pixels.iter_mut() {
            *px = 0xffff00ff;
        }
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        let vp = app.canvas_viewport;
        // Zoomed dest extends well past the viewport...
        assert!(app.canvas_dest.x() < vp.x());
        assert!(app.canvas_dest.right() > vp.right());
        assert!(app.canvas_dest.y() < vp.y());
        assert!(app.canvas_dest.bottom() > vp.bottom());
        // ...but magenta only paints inside it.
        let magenta = 0xff00ff;
        let inside = fb.pixels()[(vp.center().y as usize) * 1280 + vp.center().x as usize];
        assert_eq!(inside & 0xffffff, magenta);
        for (x, y) in [(8usize, 400usize), (1200, 400), (640, 30), (640, 800)] {
            assert_ne!(
                fb.pixels()[y * 1280 + x] & 0xffffff,
                magenta,
                "canvas leaked to ({x},{y})"
            );
        }
        // Hit-testing matches: chrome points inside the dest
        // rect but outside the viewport are not canvas.
        assert!(app.to_canvas(Point::new(60.0, 400.0)).is_none());
        assert!(app.to_canvas(Point::new(1200.0, 400.0)).is_none());
        assert!(app.to_canvas(Point::new(640.0, 30.0)).is_none());
        assert!(app.to_canvas(vp.center()).is_some());
    }

    #[test]
    fn screenshot_views_drive_real_state() {
        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_screenshot_view(&mut app, "zoom"));
        assert_eq!(app.zoom, 3.0);
        assert_eq!(app.tool, Tool::Select);
        assert!(app.selection.is_some());
        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_screenshot_view(&mut app, "layers"));
        assert_eq!(app.doc.layers.len(), 3);
        assert!(!app.doc.layers[0].visible);
        assert_eq!(app.doc.layers[2].name, "Sketch");
        assert!((app.doc.layers[2].opacity - 0.6).abs() < 0.001);

        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_screenshot_view(&mut app, "selection"));
        assert!(matches!(app.tool, Tool::Select));
        assert!(app.clipboard.is_some());
        assert!(app.status.contains("Copied"), "{}", app.status);

        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_screenshot_view(&mut app, "picker"));
        assert!(matches!(app.tool, Tool::Picker));
        assert_eq!(app.recent.first(), Some(&0xfff7_c948));
        assert!(!apply_screenshot_view(&mut app, "nope"));
        assert!(apply_screenshot_view(&mut app, "font-no-match"));
        assert!(app.font_picker_open && !app.font_picker_has_match());

        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_screenshot_view(&mut app, "rotate"));
        assert!(matches!(app.tool, Tool::Select));
        assert!(
            app.status.contains("rotated 15 degrees clockwise"),
            "{}",
            app.status
        );
        // The rotated selection is the grown bounding box,
        // and CCW 15 through the panel path succeeds too.
        let sel = app.selection.unwrap();
        assert!(sel.width > 221 && sel.height > 231, "{sel:?}");
        app.activate("sel-rot-ccw15");
        assert!(app.status.contains("counter-clockwise"), "{}", app.status);

        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_screenshot_view(&mut app, "adjustment"));
        assert!(app.adjust_as_layer);
        assert!(app.doc.active_layer().is_adjustment());
        assert_eq!(app.doc.active_layer().name, "Sepia adjustment");

        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_screenshot_view(&mut app, "blank"));
        assert_eq!(app.doc.layers.len(), 1);
        assert!(!app.demo);
        assert!(app.status.contains("New blank canvas"), "{}", app.status);

        let mut app = App::new(ThemeKind::Light, true);
        let (w, h) = (app.doc.width, app.doc.height);
        assert!(apply_screenshot_view(&mut app, "rotate-doc"));
        assert_eq!((app.doc.width, app.doc.height), (h, w));
        assert!(app.status.contains("Rotated"), "{}", app.status);

        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_screenshot_view(&mut app, "mask-paint"));
        assert!(matches!(app.tool, Tool::Brush));
        assert_eq!(app.mask_paint, Some(0));
        assert!(app.doc.active_layer().has_mask());
        assert!(app.status.contains("Paint mask: Hide"), "{}", app.status);
    }

    #[test]
    fn adjustment_layer_panel_flow_and_refusals() {
        let mut app = App::new(ThemeKind::Light, true);
        let layers_before = app.doc.layers.len();
        let below_before = app.doc.layers[app.doc.active].canvas.pixels.clone();
        // As layer on, then Invert: a new adjustment layer,
        // pixels below untouched, composite inverted.
        app.activate("adjust-as-layer");
        assert!(app.adjust_as_layer);
        app.activate("invert");
        assert_eq!(app.doc.layers.len(), layers_before + 1);
        assert!(app.doc.active_layer().is_adjustment());
        assert_eq!(app.doc.active_layer().name, "Invert adjustment");
        assert_eq!(
            app.doc.layers[app.doc.active - 1].canvas.pixels,
            below_before
        );
        // Clicking another kind retunes in place, no new layer.
        app.activate("sepia");
        assert_eq!(app.doc.layers.len(), layers_before + 1);
        assert_eq!(app.doc.active_layer().name, "Sepia adjustment");
        assert!(app.status.contains("retuned"), "{}", app.status);
        // Blur retunes in place as a neighbourhood adjustment.
        app.activate("blur");
        assert_eq!(app.doc.layers.len(), layers_before + 1);
        assert_eq!(app.doc.active_layer().name, "Blur adjustment");
        assert!(app.status.contains("retuned"), "{}", app.status);
        app.activate("sepia");
        // Destructive mode on an adjustment layer refuses
        // instead of rewriting its placeholder pixels.
        app.activate("adjust-as-layer");
        assert!(!app.adjust_as_layer);
        app.activate("invert");
        assert!(
            app.status.contains("no pixels to rewrite"),
            "{}",
            app.status
        );
        assert_eq!(app.doc.active_layer().name, "Sepia adjustment");
        // Clear / selection copy refuse honestly too.
        app.activate("clear");
        assert!(app.status.contains("no pixels to clear"), "{}", app.status);
        app.selection = Some(Selection::from_corners(0, 0, 10, 10));
        app.activate("sel-copy");
        assert!(app.clipboard.is_none());
        assert!(app.status.contains("no pixels"), "{}", app.status);
        // Text entry refuses to start on the adjustment layer.
        assert!(!app.start_text_entry(50.0, 50.0));
        assert!(app.text_entry.is_none());
        // Merge down into Highlights would not be
        // flatten-equivalent (the adjustment also affects
        // Background showing through, and Highlights is
        // masked): refused honestly, nothing changes.
        app.activate("layer:merge");
        assert_eq!(app.doc.layers.len(), layers_before + 1);
        assert!(app.status.contains("Cannot merge"), "{}", app.status);
        // Move it above Background and merge there: bakes
        // into the bottom layer, adjustment gone, undoable.
        app.activate("layer:down");
        app.activate("layer:merge");
        assert_eq!(app.doc.layers.len(), layers_before);
        assert!(!app.doc.active_layer().is_adjustment());
        app.activate("undo");
        assert_eq!(app.doc.layers.len(), layers_before + 1);
        app.activate("layer:up");
        assert!(app.doc.active_layer().is_adjustment());
        // Hue works in both modes through the same math.
        app.activate("adjust-as-layer");
        app.activate("hue");
        assert_eq!(app.doc.active_layer().name, "Hue Shift adjustment");
    }

    #[test]
    fn pan_clamps_to_viewport_and_resets_on_fit_and_new() {
        // Fits (or non-finite): no pan. Overflows: pan range
        // is exactly where the canvas still covers the viewport.
        assert_eq!(clamp_pan_axis(50.0, 10.0, 300.0, 0.0, 400.0), 0.0);
        assert_eq!(clamp_pan_axis(f32::NAN, 0.0, 800.0, 100.0, 400.0), 0.0);
        assert_eq!(clamp_pan_axis(999.0, 0.0, 800.0, 100.0, 400.0), 100.0);
        assert_eq!(clamp_pan_axis(-999.0, 0.0, 800.0, 100.0, 400.0), -300.0);
        assert_eq!(clamp_pan_axis(-50.0, 0.0, 800.0, 100.0, 400.0), -50.0);

        let mut app = App::new(ThemeKind::Light, false);
        app.canvas_viewport = Rect::new(100.0, 100.0, 400.0, 300.0);
        app.canvas_home = Point::new(0.0, 0.0);
        app.canvas_dest = Rect::new(0.0, 0.0, 800.0, 600.0);
        app.canvas_scale = 800.0 / 960.0;
        app.zoom = 2.0;
        app.pan_by(-9999.0, 9999.0);
        assert_eq!(app.pan, (-300.0, 100.0));
        // Dest moved with the pan: hit-testing stays consistent.
        assert_eq!((app.canvas_dest.x(), app.canvas_dest.y()), (-300.0, 100.0));
        // Wheel pans only over the viewport, scroll-down = content up.
        assert!(!app.wheel_pan(Point::new(50.0, 50.0), 0.0, 1.0));
        assert!(app.wheel_pan(Point::new(200.0, 200.0), 0.0, -1.0));
        assert_eq!(app.pan.1, 100.0); // already at the clamp
        assert!(app.wheel_pan(Point::new(200.0, 200.0), -1.0, 1.0));
        assert_eq!(app.pan, (-252.0, 52.0));
        // Fit and New both recentre.
        app.activate("zoom-fit");
        assert_eq!((app.zoom, app.pan), (1.0, (0.0, 0.0)));
        app.zoom = 3.0;
        app.pan = (-100.0, -80.0);
        app.activate("new");
        assert_eq!((app.zoom, app.pan), (1.0, (0.0, 0.0)));
    }

    #[test]
    fn space_middle_and_scrollbar_drag_pan_without_drawing() {
        let mut app = App::new(ThemeKind::Light, false);
        app.canvas_viewport = Rect::new(100.0, 100.0, 400.0, 300.0);
        app.canvas_home = Point::new(0.0, 0.0);
        app.canvas_dest = Rect::new(0.0, 0.0, 800.0, 600.0);
        app.canvas_scale = 800.0 / 960.0;
        let pixels_before = app.canvas.pixels.clone();
        // Space+drag pans, does not draw.
        app.space_held = true;
        app.pointer_down(Point::new(200.0, 200.0));
        app.pointer_move(Point::new(150.0, 170.0), Modifiers::NONE);
        assert_eq!(app.pan, (-50.0, -30.0));
        assert!(!app.drawing);
        app.pointer_up();
        assert!(app.pan_drag.is_none());
        assert!(app.status.contains("Fit recentres"), "{}", app.status);
        app.space_held = false;
        // Middle-drag pans from the viewport, clamps at edges.
        app.pan_pointer_down(Point::new(200.0, 200.0));
        app.pointer_move(Point::new(2000.0, -2000.0), Modifiers::NONE);
        assert_eq!(app.pan, (100.0, -200.0));
        app.pointer_up();
        // Outside the viewport middle-drag does nothing.
        app.pan_pointer_down(Point::new(20.0, 20.0));
        assert!(app.pan_drag.is_none());
        // Scrollbar drag maps track fraction to pan range.
        app.pan_hbar = Some(Rect::new(106.0, 388.0, 376.0, 8.0));
        app.pointer_down(Point::new(478.0, 392.0));
        assert!(matches!(app.pan_drag, Some(PanDrag::HBar)));
        assert_eq!(app.pan.0, -300.0);
        app.pointer_move(Point::new(110.0, 392.0), Modifiers::NONE);
        assert_eq!(app.pan.0, 100.0);
        app.pointer_up();
        // Keyboard/AT adjustment on both scrollbar ids.
        assert!(app.adjust_slider("pan-h", true));
        assert_eq!(app.pan.0, 52.0);
        assert!(app.adjust_slider("pan-v", false));
        assert_eq!(app.pan.1, -152.0);
        assert_eq!(app.canvas.pixels, pixels_before);
    }

    #[test]
    fn pan_view_draws_scrollbars_and_hit_testing_follows_pan() {
        let mut app = App::new(ThemeKind::Dark, true);
        assert!(apply_screenshot_view(&mut app, "pan"));
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        let vp = app.canvas_viewport;
        let dest = app.canvas_dest;
        // Zoomed dest overflows and still covers the viewport.
        assert!(dest.width() > vp.width() && dest.height() > vp.height());
        assert!(dest.x() <= vp.x() && dest.y() <= vp.y());
        assert!(dest.x() + dest.width() >= vp.x() + vp.width());
        assert!(dest.y() + dest.height() >= vp.y() + vp.height());
        assert_ne!(app.pan, (0.0, 0.0));
        // Both scrollbars present and hit-testable.
        let hbar = app.pan_hbar.expect("horizontal scrollbar");
        let vbar = app.pan_vbar.expect("vertical scrollbar");
        assert_eq!(app.hits.hit(hbar.center()), Some("pan-h"));
        assert_eq!(app.hits.hit(vbar.center()), Some("pan-v"));
        // Pointer mapping follows the panned dest, and points
        // over the chrome are not canvas.
        let centre = vp.center();
        let (cx, cy) = app.to_canvas(centre).expect("viewport centre is canvas");
        assert!((cx - (centre.x - dest.x()) / app.canvas_scale).abs() < 0.01);
        assert!((cy - (centre.y - dest.y()) / app.canvas_scale).abs() < 0.01);
        assert!(app.to_canvas(Point::new(20.0, 200.0)).is_none());
        // Fit recentres and the scrollbars go away.
        app.activate("zoom-fit");
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        assert_eq!(app.pan, (0.0, 0.0));
        assert!(app.pan_hbar.is_none() && app.pan_vbar.is_none());
    }
    #[test]
    fn settings_v2_round_trip_and_v1_upgrade() {
        let st = Settings {
            family: Some("DejaVu Serif".into()),
            tool: Some(14),
            color: Some(0xff11_2233),
            color2: Some(0xff44_5566),
            brush_radius: Some(12.0),
            soft_brush: Some(false),
            fill_shapes: Some(true),
            gradient_radial: Some(true),
            dynamics_opacity: Some(0.5),
            velocity_thinning: Some(0.25),
            taper_in: Some(0.1),
            taper_out: Some(0.2),
            spacing: Some(0.3),
            stabilizer: Some(0.4),
            fill_tolerance: Some(42),
            gradient_angle: Some(45.0),
            text_size: Some(24.0),
            text_bold: Some(true),
            recent_colors: vec![0xffff_0000, 0xff00_ff00],
            recent_files: vec!["/tmp/a b.crabbypaint".into(), "rel.png".into()],
        };
        assert_eq!(decode_settings_full(&encode_settings_full(&st)), st);
        // v1 file: family only, rest defaults.
        let v1 = decode_settings_full(&encode_settings("Serif"));
        assert_eq!(v1.family.as_deref(), Some("Serif"));
        assert_eq!(v1.tool, None);
        // Implausible values dropped individually; a
        // duplicated key drops entirely (proof round 10).
        let bad = decode_settings_full(
            "crabby-paint settings v2\ntool\t99\nbrush-radius\tNaN\nbrush-radius\t12\nrecent-file\tbad\u{7}path\n",
        );
        assert_eq!(bad.tool, None);
        assert_eq!(bad.brush_radius, None);
        assert!(bad.recent_files.is_empty());
    }

    #[test]
    fn dirty_guard_and_layer_ops_are_undoable() {
        let mut app = App::new(ThemeKind::Light, false);
        assert!(!app.dirty);
        app.activate("layer:add");
        assert!(app.dirty, "edit marks dirty");
        assert_eq!(app.doc.layers.len(), 2);
        // New over dirty needs a confirming second click.
        app.activate("new");
        assert_eq!(app.doc.layers.len(), 2, "guarded");
        assert!(app.status.contains("Unsaved changes"), "{}", app.status);
        app.activate("new");
        assert_eq!(app.doc.layers.len(), 1);
        assert!(!app.dirty);
        // Layer reorder/visibility/opacity/blend are undoable.
        app.activate("layer:add");
        let depth = app.history.undo_depth();
        app.activate("layer:down");
        assert_eq!(app.history.undo_depth(), depth + 1);
        app.activate("undo");
        app.activate("layer:eye:1");
        assert!(!app.doc.layers[1].visible);
        app.activate("undo");
        assert!(app.doc.layers[1].visible);
        app.activate("layer:opacity-down");
        assert!(app.doc.active_layer().opacity < 1.0);
        app.activate("undo");
        assert_eq!(app.doc.active_layer().opacity, 1.0);
        // Failed layer op pushes no phantom undo step.
        let mut app = App::new(ThemeKind::Light, false);
        let depth = app.history.undo_depth();
        app.activate("layer:del");
        assert_eq!(app.history.undo_depth(), depth);
        assert!(!app.dirty);
    }

    #[test]
    fn image_panel_resize_rename_and_recent() {
        let mut app = App::new(ThemeKind::Light, false);
        app.activate("image");
        assert!(app.image_open);
        app.resize_w = 1000;
        app.resize_h = 700;
        app.activate("resize-apply");
        assert_eq!((app.doc.width, app.doc.height), (1000, 700));
        assert!(app.dirty);
        app.activate("undo");
        assert_eq!((app.doc.width, app.doc.height), (960, 640));
        app.rename_text = "  Sky\u{202e} ".into();
        app.activate("rename-apply");
        assert_eq!(app.doc.active_layer().name, "Sky");
        app.note_recent_file("/tmp/x.png");
        app.note_recent_file("/tmp/y.png");
        app.note_recent_file("/tmp/x.png");
        assert_eq!(app.recent_files, vec!["/tmp/x.png", "/tmp/y.png"]);
    }

    #[test]
    fn export_overwrite_confirm_and_bounded_open() {
        let dir = std::env::temp_dir().join(format!("crabby-paint-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.png");
        std::fs::write(&target, b"old").unwrap();
        let mut app = App::new(ThemeKind::Light, false);
        app.path = target.display().to_string();
        app.activate("save-png");
        assert_eq!(std::fs::read(&target).unwrap(), b"old", "confirm first");
        assert!(app.status.contains("already exists"), "{}", app.status);
        app.activate("save-png");
        assert_ne!(std::fs::read(&target).unwrap(), b"old", "atomic overwrite");
        assert_eq!(
            app.recent_files.first().map(String::as_str),
            Some(target.display().to_string().as_str())
        );
        // Oversized file refused by metadata, not slurped.
        let big = dir.join("big.crabbypaint");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_OPEN_BYTES + 1).unwrap();
        drop(f);
        let err = read_open_file(&big).unwrap_err();
        assert!(err.to_string().contains("at most"), "{err}");
        // Directory refused.
        assert!(read_open_file(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_project_overwrite_needs_the_same_confirm_as_export() {
        // Proof round 10: Save Project replaced an existing
        // project in one click while Save PNG/BMP required
        // the two-step overwrite confirm; a broken symlink
        // at the target was likewise replaced silently
        // (path.exists() follows links).
        let dir = std::env::temp_dir().join(format!("crabby-paint-proj-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("art.crabbypaint");
        std::fs::write(&target, b"old project").unwrap();
        let mut app = App::new(ThemeKind::Light, false);
        app.path = target.display().to_string();
        app.activate("save-project");
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"old project",
            "project overwritten without confirm"
        );
        assert!(app.status.contains("already exists"), "{}", app.status);
        app.activate("save-project");
        assert_ne!(std::fs::read(&target).unwrap(), b"old project");
        #[cfg(unix)]
        {
            let link = dir.join("link.png");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(dir.join("missing-target"), &link).unwrap();
            app.path = link.display().to_string();
            app.activate("save-png");
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "broken symlink replaced without confirm"
            );
            assert!(app.status.contains("already exists"), "{}", app.status);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tone_effects_panel_flow_and_refusals() {
        let mut app = App::new(ThemeKind::Light, true);
        // Posterize/Threshold/Emboss/AutoLv/Edge/Pixel all
        // honour As layer (neighbourhood + histogram kinds
        // included).
        app.activate("adjust-as-layer");
        let layers_before = app.doc.layers.len();
        app.activate("posterize");
        assert_eq!(app.doc.layers.len(), layers_before + 1);
        assert_eq!(app.doc.active_layer().name, "Posterize adjustment");
        app.activate("threshold");
        assert_eq!(app.doc.layers.len(), layers_before + 1);
        assert_eq!(app.doc.active_layer().name, "Threshold adjustment");
        app.activate("emboss");
        assert_eq!(app.doc.active_layer().name, "Emboss adjustment");
        app.activate("auto-levels");
        assert_eq!(app.doc.active_layer().name, "Auto Levels adjustment");
        app.activate("edge");
        assert_eq!(app.doc.active_layer().name, "Edge Detect adjustment");
        app.activate("pixelate");
        assert_eq!(app.doc.active_layer().name, "Pixelate adjustment");
        assert_eq!(app.doc.layers.len(), layers_before + 1);
        // Destructive mode on a pixel layer: emboss and
        // posterize rewrite pixels, auto-levels reports the
        // stretch (or honestly declines a flat/full layer).
        app.activate("adjust-as-layer");
        app.doc.active = 0;
        let before = app.doc.active_canvas().pixels.clone();
        app.activate("posterize");
        assert!(app.status.contains("Posterized"), "{}", app.status);
        assert_ne!(app.doc.active_canvas().pixels, before);
        app.activate("emboss");
        assert!(app.status.contains("Emboss applied"), "{}", app.status);
        // Flat layer: auto-levels declines, no undo step.
        app.doc.active_canvas_mut().clear(0xff40_4040);
        let undo_before = app.history.undo_depth();
        app.activate("auto-levels");
        assert!(app.status.contains("flat"), "{}", app.status);
        assert_eq!(app.history.undo_depth(), undo_before);
        // Narrow-range layer stretches and says the range.
        app.doc.active_canvas_mut().clear(0xff40_4040);
        app.doc.active_canvas_mut().set(0, 0, 0xff80_8080);
        app.activate("auto-levels");
        assert!(app.status.contains("64..128"), "{}", app.status);
    }
}
