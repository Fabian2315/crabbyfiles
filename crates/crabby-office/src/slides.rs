//! Crabby Slides model: a deck of slides, each an ordered list
//! of shapes (z-order = list order) on a 1280x720 logical
//! canvas, with layouts, speaker notes, bar-chart shapes,
//! outline export and own-format (`CRABDECK 1`) IO.
//! Read-only .pptx/.odp import lives in `crate::import`;
//! `.pptx`/`.odp` writing lives in `crate::export` (see
//! `GAPS.md`).

use crate::{
    esc, own_color, own_decimal, own_flag, own_line_ok, own_seal, own_unseal, split_fields,
};

pub const CANVAS_W: f32 = 1280.0;
pub const CANVAS_H: f32 = 720.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShapeKind {
    TextBox,
    Rect,
    RoundedRect,
    Ellipse,
    Triangle,
    Line,
    Arrow,
    BarChart,
}

impl ShapeKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::TextBox => "TextBox",
            Self::Rect => "Rect",
            Self::RoundedRect => "RoundedRect",
            Self::Ellipse => "Ellipse",
            Self::Triangle => "Triangle",
            Self::Line => "Line",
            Self::Arrow => "Arrow",
            Self::BarChart => "BarChart",
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "TextBox" => Self::TextBox,
            "Rect" => Self::Rect,
            "RoundedRect" => Self::RoundedRect,
            "Ellipse" => Self::Ellipse,
            "Triangle" => Self::Triangle,
            "Line" => Self::Line,
            "Arrow" => Self::Arrow,
            "BarChart" => Self::BarChart,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Shape {
    pub id: u64,
    pub kind: ShapeKind,
    /// Canvas coordinates (1280x720 logical space).
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    /// 0xRRGGBB; `None` = no fill (text boxes, lines).
    pub fill: Option<u32>,
    pub stroke: Option<u32>,
    pub stroke_w: f32,
    pub text: String,
    pub font_pt: f32,
    pub bold: bool,
    pub align: TextAlign,
    /// Text colour 0xRRGGBB, `None` = theme ink.
    pub ink: Option<u32>,
    /// Bar-chart data (only for `BarChart`): (label, value).
    pub chart: Vec<(String, f64)>,
}

impl Shape {
    pub fn text_box(
        id: u64,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        text: impl Into<String>,
        font_pt: f32,
        bold: bool,
    ) -> Self {
        Self {
            id,
            kind: ShapeKind::TextBox,
            x,
            y,
            w,
            h,
            fill: None,
            stroke: None,
            stroke_w: 1.5,
            text: text.into(),
            font_pt,
            bold,
            align: TextAlign::Left,
            ink: None,
            chart: Vec::new(),
        }
    }
    pub fn shape(id: u64, kind: ShapeKind, x: f32, y: f32, w: f32, h: f32, fill: u32) -> Self {
        Self {
            id,
            kind,
            x,
            y,
            w,
            h,
            fill: Some(fill),
            stroke: None,
            stroke_w: 1.5,
            text: String::new(),
            font_pt: 18.0,
            bold: false,
            align: TextAlign::Center,
            ink: None,
            chart: Vec::new(),
        }
    }
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && x <= self.x + self.w && y >= self.y && y <= self.y + self.h
    }
    /// Clamp the shape inside the canvas (min size 8x8).
    pub fn clamp_to_canvas(&mut self) {
        self.w = self.w.clamp(8.0, CANVAS_W);
        self.h = self.h.clamp(8.0, CANVAS_H);
        self.x = self.x.clamp(0.0, CANVAS_W - self.w);
        self.y = self.y.clamp(0.0, CANVAS_H - self.h);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Title,
    TitleContent,
    TwoColumn,
    Section,
    Blank,
}

impl Layout {
    pub fn name(self) -> &'static str {
        match self {
            Self::Title => "Title",
            Self::TitleContent => "Title + Content",
            Self::TwoColumn => "Two Column",
            Self::Section => "Section",
            Self::Blank => "Blank",
        }
    }
    pub const ALL: [Layout; 5] = [
        Self::Title,
        Self::TitleContent,
        Self::TwoColumn,
        Self::Section,
        Self::Blank,
    ];
}

#[derive(Clone, Debug, PartialEq)]
pub struct Slide {
    pub layout: Layout,
    /// Background 0xRRGGBB, `None` = theme paper.
    pub background: Option<u32>,
    pub shapes: Vec<Shape>,
    pub notes: String,
}

impl Slide {
    pub fn new(layout: Layout) -> Self {
        Self {
            layout,
            background: None,
            shapes: Vec::new(),
            notes: String::new(),
        }
    }
    /// First large bold text box, treated as the slide title.
    pub fn title(&self) -> String {
        self.shapes
            .iter()
            .filter(|s| s.kind == ShapeKind::TextBox && !s.text.trim().is_empty())
            .max_by(|a, b| {
                a.font_pt
                    .partial_cmp(&b.font_pt)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|s| s.text.lines().next().unwrap_or("").to_string())
            .unwrap_or_else(|| "Untitled slide".into())
    }
    /// Topmost shape at a canvas point.
    pub fn shape_at(&self, x: f32, y: f32) -> Option<u64> {
        self.shapes
            .iter()
            .rev()
            .find(|s| s.contains(x, y))
            .map(|s| s.id)
    }
}

const UNDO_CAP: usize = 100;

/// One row of [`Deck::timing_plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideTiming {
    pub slide: usize,
    pub title: String,
    pub notes_words: usize,
    pub slide_words: usize,
    pub speak_secs: u32,
    pub total_secs: u32,
    pub has_notes: bool,
}

/// Non-overlapping case-insensitive char-offset hits, using
/// per-char lowercase comparison (offset-safe for characters
/// whose lowercase form changes char count).
fn find_ci(haystack: &str, needle: &str) -> Vec<(usize, usize)> {
    let hay: Vec<char> = haystack.chars().collect();
    let needle_c: Vec<char> = needle.chars().collect();
    if needle_c.is_empty() || hay.len() < needle_c.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut i = 0usize;
    while i + needle_c.len() <= hay.len() {
        if hay[i..i + needle_c.len()]
            .iter()
            .zip(needle_c.iter())
            .all(|(h, n)| h.to_lowercase().eq(n.to_lowercase()))
        {
            hits.push((i, i + needle_c.len()));
            i += needle_c.len();
        } else {
            i += 1;
        }
    }
    hits
}

#[derive(Clone, Debug)]
pub struct Deck {
    pub title: String,
    pub slides: Vec<Slide>,
    pub current: usize,
    pub dirty: bool,
    next_id: u64,
    undo: Vec<Vec<Slide>>,
    redo: Vec<Vec<Slide>>,
}

impl Default for Deck {
    fn default() -> Self {
        Self::new("Untitled deck")
    }
}

impl Deck {
    pub fn new(title: impl Into<String>) -> Self {
        let mut deck = Self {
            title: title.into(),
            slides: Vec::new(),
            current: 0,
            dirty: false,
            next_id: 1,
            undo: Vec::new(),
            redo: Vec::new(),
        };
        let first = deck.make_slide(Layout::Title, "Untitled deck", "Add a subtitle");
        deck.slides.push(first);
        deck
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Build a deck from imported slides (OOXML/ODF import), keeping
    /// the id allocator ahead of every imported shape id.
    pub(crate) fn from_imported(title: String, slides: Vec<Slide>) -> Self {
        let next_id = slides
            .iter()
            .flat_map(|s| s.shapes.iter().map(|sh| sh.id))
            .max()
            .unwrap_or(0)
            + 1;
        Self {
            title,
            slides,
            current: 0,
            dirty: false,
            next_id,
            undo: Vec::new(),
            redo: Vec::new(),
        }
    }
    fn checkpoint(&mut self) {
        self.undo.push(self.slides.clone());
        if self.undo.len() > UNDO_CAP {
            self.undo.remove(0);
        }
        self.redo.clear();
        self.dirty = true;
    }
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn undo(&mut self) -> bool {
        match self.undo.pop() {
            Some(prev) => {
                self.redo.push(std::mem::replace(&mut self.slides, prev));
                self.current = self.current.min(self.slides.len().saturating_sub(1));
                true
            }
            None => false,
        }
    }
    pub fn redo(&mut self) -> bool {
        match self.redo.pop() {
            Some(next) => {
                self.undo.push(std::mem::replace(&mut self.slides, next));
                self.current = self.current.min(self.slides.len().saturating_sub(1));
                true
            }
            None => false,
        }
    }

    /// Build a slide with placeholder shapes for a layout.
    pub fn make_slide(&mut self, layout: Layout, title: &str, body: &str) -> Slide {
        let mut slide = Slide::new(layout);
        match layout {
            Layout::Title => {
                slide.background = Some(0x122a47);
                let mut t = Shape::text_box(
                    self.alloc_id(),
                    90.0,
                    250.0,
                    1100.0,
                    130.0,
                    title,
                    54.0,
                    true,
                );
                t.align = TextAlign::Center;
                t.ink = Some(0xf2f6fb);
                let mut s = Shape::text_box(
                    self.alloc_id(),
                    240.0,
                    400.0,
                    800.0,
                    60.0,
                    body,
                    24.0,
                    false,
                );
                s.align = TextAlign::Center;
                s.ink = Some(0xb9c9dc);
                slide.shapes.push(Shape::shape(
                    self.alloc_id(),
                    ShapeKind::RoundedRect,
                    590.0,
                    210.0,
                    100.0,
                    10.0,
                    0xf06423,
                ));
                slide.shapes.push(t);
                slide.shapes.push(s);
            }
            Layout::TitleContent => {
                slide.shapes.push(Shape::text_box(
                    self.alloc_id(),
                    70.0,
                    48.0,
                    1140.0,
                    80.0,
                    title,
                    40.0,
                    true,
                ));
                slide.shapes.push(Shape::shape(
                    self.alloc_id(),
                    ShapeKind::RoundedRect,
                    72.0,
                    132.0,
                    120.0,
                    8.0,
                    0xf06423,
                ));
                slide.shapes.push(Shape::text_box(
                    self.alloc_id(),
                    70.0,
                    175.0,
                    1140.0,
                    460.0,
                    body,
                    24.0,
                    false,
                ));
            }
            Layout::TwoColumn => {
                slide.shapes.push(Shape::text_box(
                    self.alloc_id(),
                    70.0,
                    48.0,
                    1140.0,
                    80.0,
                    title,
                    40.0,
                    true,
                ));
                slide.shapes.push(Shape::shape(
                    self.alloc_id(),
                    ShapeKind::RoundedRect,
                    72.0,
                    132.0,
                    120.0,
                    8.0,
                    0xf06423,
                ));
                slide.shapes.push(Shape::text_box(
                    self.alloc_id(),
                    70.0,
                    175.0,
                    540.0,
                    460.0,
                    body,
                    23.0,
                    false,
                ));
                slide.shapes.push(Shape::text_box(
                    self.alloc_id(),
                    670.0,
                    175.0,
                    540.0,
                    460.0,
                    "Second column",
                    23.0,
                    false,
                ));
            }
            Layout::Section => {
                slide.background = Some(0xf06423);
                let mut t = Shape::text_box(
                    self.alloc_id(),
                    90.0,
                    300.0,
                    1100.0,
                    110.0,
                    title,
                    48.0,
                    true,
                );
                t.align = TextAlign::Center;
                t.ink = Some(0xffffff);
                slide.shapes.push(t);
            }
            Layout::Blank => {}
        }
        slide
    }

    /// Append a fully built slide (agent facade / importers),
    /// with the same undo checkpoint as interactive edits.
    pub fn append_slide(&mut self, slide: Slide) -> usize {
        self.checkpoint();
        self.slides.push(slide);
        self.slides.len() - 1
    }

    pub fn add_slide(&mut self, layout: Layout) -> usize {
        self.checkpoint();
        let slide = self.make_slide(layout, "New slide", "Click to add text");
        let at = (self.current + 1).min(self.slides.len());
        self.slides.insert(at, slide);
        self.current = at;
        at
    }
    pub fn duplicate_slide(&mut self, at: usize) -> bool {
        if at >= self.slides.len() {
            return false;
        }
        self.checkpoint();
        let mut copy = self.slides[at].clone();
        for shape in &mut copy.shapes {
            shape.id = self.alloc_id();
        }
        self.slides.insert(at + 1, copy);
        self.current = at + 1;
        true
    }
    pub fn delete_slide(&mut self, at: usize) -> bool {
        if at >= self.slides.len() || self.slides.len() <= 1 {
            return false;
        }
        self.checkpoint();
        self.slides.remove(at);
        self.current = self.current.min(self.slides.len() - 1);
        true
    }
    pub fn move_slide(&mut self, from: usize, to: usize) -> bool {
        if from >= self.slides.len() || to >= self.slides.len() || from == to {
            return false;
        }
        self.checkpoint();
        let slide = self.slides.remove(from);
        self.slides.insert(to, slide);
        self.current = to;
        true
    }
    /// Apply a layout to the current slide, preserving its title
    /// and body text, speaker notes, background choice is replaced
    /// by the layout's, and non-text shapes (charts, geometry) are
    /// kept on top. Undoable. Returns false if already that layout.
    pub fn apply_layout(&mut self, layout: Layout) -> bool {
        let Some(slide) = self.slides.get(self.current) else {
            return false;
        };
        if slide.layout == layout {
            return false;
        }
        let title = slide.title();
        // Body = every text box except the title box, in order.
        let title_id = slide
            .shapes
            .iter()
            .filter(|sh| sh.kind == ShapeKind::TextBox && !sh.text.trim().is_empty())
            .max_by(|a, b| {
                a.font_pt
                    .partial_cmp(&b.font_pt)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|sh| sh.id);
        let body = slide
            .shapes
            .iter()
            .filter(|sh| sh.kind == ShapeKind::TextBox && Some(sh.id) != title_id)
            .map(|sh| sh.text.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let notes = slide.notes.clone();
        let kept: Vec<Shape> = slide
            .shapes
            .iter()
            .filter(|sh| sh.kind != ShapeKind::TextBox)
            .cloned()
            .collect();
        self.checkpoint();
        let mut rebuilt = self.make_slide(layout, &title, &body);
        rebuilt.notes = notes;
        // Keep geometry/chart shapes, but drop the layout's own
        // decorative rule if the old slide already carries shapes
        // would double it; kept shapes go on top either way.
        rebuilt.shapes.extend(kept);
        self.slides[self.current] = rebuilt;
        true
    }

    pub fn slide(&self) -> Option<&Slide> {
        self.slides.get(self.current)
    }
    pub fn slide_mut(&mut self) -> Option<&mut Slide> {
        self.slides.get_mut(self.current)
    }

    pub fn add_shape(&mut self, mut shape: Shape) -> u64 {
        self.checkpoint();
        shape.id = self.alloc_id();
        shape.clamp_to_canvas();
        let id = shape.id;
        if let Some(slide) = self.slides.get_mut(self.current) {
            slide.shapes.push(shape);
        }
        id
    }
    pub fn delete_shape(&mut self, id: u64) -> bool {
        let exists = self
            .slide()
            .is_some_and(|s| s.shapes.iter().any(|sh| sh.id == id));
        if !exists {
            return false;
        }
        self.checkpoint();
        if let Some(slide) = self.slides.get_mut(self.current) {
            slide.shapes.retain(|sh| sh.id != id);
        }
        true
    }
    /// Move a shape one step in z-order (+1 forward, -1 back).
    pub fn reorder_shape(&mut self, id: u64, delta: i32) -> bool {
        let Some(slide) = self.slide() else {
            return false;
        };
        let Some(pos) = slide.shapes.iter().position(|s| s.id == id) else {
            return false;
        };
        let target = pos as i32 + delta;
        if target < 0 || target as usize >= slide.shapes.len() {
            return false;
        }
        self.checkpoint();
        if let Some(slide) = self.slides.get_mut(self.current) {
            slide.shapes.swap(pos, target as usize);
        }
        true
    }
    pub fn set_shape_text(&mut self, id: u64, text: impl Into<String>) -> bool {
        let exists = self
            .slide()
            .is_some_and(|s| s.shapes.iter().any(|sh| sh.id == id));
        if !exists {
            return false;
        }
        self.checkpoint();
        if let Some(shape) = self
            .slides
            .get_mut(self.current)
            .and_then(|s| s.shapes.iter_mut().find(|sh| sh.id == id))
        {
            shape.text = text.into();
        }
        true
    }
    pub fn set_notes(&mut self, at: usize, notes: impl Into<String>) -> bool {
        if at >= self.slides.len() {
            return false;
        }
        self.checkpoint();
        self.slides[at].notes = notes.into();
        true
    }

    pub fn outline(&self) -> String {
        let mut out = format!("# {}\n", self.title);
        for (i, slide) in self.slides.iter().enumerate() {
            out.push_str(&format!("\n## {}. {}\n", i + 1, slide.title()));
            for shape in &slide.shapes {
                if shape.kind == ShapeKind::TextBox && shape.text.trim() != slide.title() {
                    for line in shape.text.lines() {
                        if !line.trim().is_empty() {
                            out.push_str(&format!("- {}\n", line.trim()));
                        }
                    }
                }
                if shape.kind == ShapeKind::BarChart {
                    for (label, v) in &shape.chart {
                        out.push_str(&format!("- chart: {label} = {v}\n"));
                    }
                }
            }
            if !slide.notes.trim().is_empty() {
                out.push_str(&format!("> notes: {}\n", slide.notes.trim()));
            }
        }
        out
    }
    pub fn word_count(&self) -> usize {
        self.slides
            .iter()
            .flat_map(|s| s.shapes.iter())
            .map(|sh| sh.text.split_whitespace().count())
            .sum()
    }

    /// Case-insensitive find across shape text and speaker
    /// notes: (slide, shape id or `None` for notes, char
    /// start, char end), non-overlapping, in deck order.
    /// Chart labels are data, not prose, and are not searched.
    pub fn find(&self, needle: &str) -> Vec<(usize, Option<u64>, usize, usize)> {
        if needle.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for (si, slide) in self.slides.iter().enumerate() {
            for shape in &slide.shapes {
                for (start, end) in find_ci(&shape.text, needle) {
                    hits.push((si, Some(shape.id), start, end));
                }
            }
            for (start, end) in find_ci(&slide.notes, needle) {
                hits.push((si, None, start, end));
            }
        }
        hits
    }
    /// Replace all find hits (shape text + notes) as one undo
    /// step; returns the replacement count. No hits = no
    /// checkpoint, so undo history is not polluted.
    pub fn replace_all(&mut self, needle: &str, replacement: &str) -> usize {
        let hits = self.find(needle);
        if hits.is_empty() {
            return 0;
        }
        self.checkpoint();
        // Back-to-front per text field keeps offsets valid;
        // hits are in deck order, so reverse overall works
        // because fields never share offsets.
        for (si, shape_id, start, end) in hits.iter().rev() {
            let slide = &mut self.slides[*si];
            let text = match shape_id {
                Some(id) => match slide.shapes.iter_mut().find(|sh| sh.id == *id) {
                    Some(sh) => &mut sh.text,
                    None => continue,
                },
                None => &mut slide.notes,
            };
            let mut chars: Vec<char> = text.chars().collect();
            if *end > chars.len() {
                continue;
            }
            chars.splice(*start..*end, replacement.chars());
            *text = chars.into_iter().collect();
        }
        hits.len()
    }
    /// Per-slide presenter timing estimate: speaker-notes
    /// words at `wpm` (clamped 60..=240, default speech is
    /// ~130), plus a fixed per-slide transition allowance.
    /// Slides without notes get the transition allowance only
    /// and are flagged, so a rehearsal plan can spot them.
    /// This is an estimate from word counts, not a rehearsal
    /// recording.
    pub fn timing_plan(&self, wpm: u32, transition_secs: u32) -> Vec<SlideTiming> {
        let wpm = wpm.clamp(60, 240) as usize;
        self.slides
            .iter()
            .enumerate()
            .map(|(i, slide)| {
                let notes_words = slide.notes.split_whitespace().count();
                let slide_words: usize = slide
                    .shapes
                    .iter()
                    .map(|sh| sh.text.split_whitespace().count())
                    .sum();
                let speak_secs = if notes_words == 0 {
                    0
                } else {
                    (notes_words * 60).div_ceil(wpm) as u32
                };
                SlideTiming {
                    slide: i,
                    title: slide.title(),
                    notes_words,
                    slide_words,
                    speak_secs,
                    total_secs: speak_secs + transition_secs,
                    has_notes: notes_words > 0,
                }
            })
            .collect()
    }
    /// Total estimated talk seconds from [`Deck::timing_plan`].
    pub fn estimated_talk_secs(&self, wpm: u32, transition_secs: u32) -> u32 {
        self.timing_plan(wpm, transition_secs)
            .iter()
            .map(|t| t.total_secs)
            .sum()
    }

    // ---------- IO ----------
    pub fn to_own_format(&self) -> String {
        let mut out = format!("CRABDECK 2\ntitle|{}\n", esc(&self.title));
        for slide in &self.slides {
            out.push_str(&format!(
                "slide|{}|{}|{}\n",
                slide.layout.name(),
                slide
                    .background
                    .map(|c| format!("{c:06x}"))
                    .unwrap_or_default(),
                esc(&slide.notes)
            ));
            for sh in &slide.shapes {
                out.push_str(&format!(
                    "shape|{}|{:.0}|{:.0}|{:.0}|{:.0}|{}|{}|{:.1}|{:.1}|{}|{}|{}|{}\n",
                    sh.kind.name(),
                    sh.x,
                    sh.y,
                    sh.w,
                    sh.h,
                    sh.fill.map(|c| format!("{c:06x}")).unwrap_or_default(),
                    sh.stroke.map(|c| format!("{c:06x}")).unwrap_or_default(),
                    sh.stroke_w,
                    sh.font_pt,
                    sh.bold as u8,
                    match sh.align {
                        TextAlign::Left => "L",
                        TextAlign::Center => "C",
                        TextAlign::Right => "R",
                    },
                    sh.ink.map(|c| format!("{c:06x}")).unwrap_or_default(),
                    esc(&sh.text),
                ));
                for (label, v) in &sh.chart {
                    out.push_str(&format!("chart|{}|{}\n", esc(label), v));
                }
            }
        }
        own_seal(out)
    }
    /// Strict `CRABDECK 2` reader (legacy unsealed `CRABDECK 1` still read): the grammar is exactly
    /// what [`Deck::to_own_format`] emits. A missing/duplicated
    /// title, unknown or blank record, wrong field count,
    /// unknown layout/shape kind/alignment, non-canonical or
    /// out-of-range geometry, bad boolean, colour wider than
    /// `RRGGBB`, orphan shape/chart record, or chart data on a
    /// non-chart shape is refused whole — never defaulted,
    /// dropped, or spliced into a different deck than the
    /// file spells.
    pub fn from_own_format(s: &str) -> Result<Self, String> {
        fn bad(what: &str) -> String {
            format!("malformed CRABDECK deck: {what}")
        }
        // Raw CR is never canonical (the writer escapes it and
        // terminates records with LF only).
        if s.contains('\r') {
            return Err(bad("raw carriage return"));
        }
        let (s, _sealed) =
            own_unseal(s, "CRABDECK 1", "CRABDECK 2").map_err(|e| e.replace("file", "deck"))?;
        let mut lines = s.lines();
        lines.next(); // header, validated by own_unseal
        let mut deck = Self {
            title: "Untitled deck".into(),
            slides: Vec::new(),
            current: 0,
            dirty: false,
            next_id: 1,
            undo: Vec::new(),
            redo: Vec::new(),
        };
        let mut seen_title = false;
        for line in lines {
            if !own_line_ok(line) {
                return Err(bad("bad escape or raw control character"));
            }
            let f = split_fields(line);
            match f.first().map(|s| s.as_str()).unwrap_or("") {
                "title" => {
                    if seen_title || !deck.slides.is_empty() || f.len() != 2 {
                        return Err(bad("title must be the single first record"));
                    }
                    seen_title = true;
                    deck.title = f[1].clone();
                }
                "slide" => {
                    if !seen_title || f.len() != 4 {
                        return Err(bad("slide record"));
                    }
                    let layout = Layout::ALL
                        .iter()
                        .find(|l| l.name() == f[1])
                        .copied()
                        .ok_or_else(|| bad("unknown slide layout"))?;
                    let mut slide = Slide::new(layout);
                    slide.background =
                        own_color(&f[2]).ok_or_else(|| bad("slide background not RRGGBB"))?;
                    slide.notes = f[3].clone();
                    deck.slides.push(slide);
                }
                "shape" => {
                    if f.len() != 14 {
                        return Err(bad("shape record"));
                    }
                    let kind =
                        ShapeKind::from_name(&f[1]).ok_or_else(|| bad("unknown shape kind"))?;
                    // Canvas is 1280x720; bounds are generous
                    // for off-canvas shapes but refuse absurd
                    // or negative-size geometry outright.
                    let pos = |i: usize| {
                        own_decimal(&f[i], -10_000.0, 10_000.0)
                            .ok_or_else(|| bad("shape position not a plain decimal in range"))
                    };
                    let dim = |i: usize| {
                        own_decimal(&f[i], 0.0, 10_000.0)
                            .ok_or_else(|| bad("shape size not a plain decimal in range"))
                    };
                    let shape = Shape {
                        id: deck.alloc_id(),
                        kind,
                        x: pos(2)? as f32,
                        y: pos(3)? as f32,
                        w: dim(4)? as f32,
                        h: dim(5)? as f32,
                        fill: own_color(&f[6]).ok_or_else(|| bad("shape fill not RRGGBB"))?,
                        stroke: own_color(&f[7]).ok_or_else(|| bad("shape stroke not RRGGBB"))?,
                        stroke_w: own_decimal(&f[8], 0.0, 100.0)
                            .ok_or_else(|| bad("stroke width not a plain decimal in range"))?
                            as f32,
                        font_pt: own_decimal(&f[9], f64::MIN_POSITIVE, 512.0)
                            .ok_or_else(|| bad("font size not a plain decimal in range"))?
                            as f32,
                        bold: own_flag(&f[10]).ok_or_else(|| bad("shape bold flag not 0/1"))?,
                        align: match f[11].as_str() {
                            "L" => TextAlign::Left,
                            "C" => TextAlign::Center,
                            "R" => TextAlign::Right,
                            _ => return Err(bad("unknown shape alignment")),
                        },
                        ink: own_color(&f[12]).ok_or_else(|| bad("shape ink not RRGGBB"))?,
                        text: f[13].clone(),
                        chart: Vec::new(),
                    };
                    match deck.slides.last_mut() {
                        Some(slide) => slide.shapes.push(shape),
                        None => return Err(bad("shape without a slide")),
                    }
                }
                "chart" => {
                    if f.len() != 3 {
                        return Err(bad("chart record"));
                    }
                    let value = own_decimal(&f[2], f64::MIN, f64::MAX)
                        .ok_or_else(|| bad("chart value not a plain finite decimal"))?;
                    match deck.slides.last_mut().and_then(|s| s.shapes.last_mut()) {
                        Some(shape) if shape.kind == ShapeKind::BarChart => {
                            shape.chart.push((f[1].clone(), value));
                        }
                        _ => return Err(bad("chart data without a bar-chart shape")),
                    }
                }
                _ => return Err(bad("unknown or blank record")),
            }
        }
        if !seen_title {
            return Err(bad("missing title record"));
        }
        if deck.slides.is_empty() {
            let first = deck.make_slide(Layout::Title, "Untitled deck", "");
            deck.slides.push(first);
        }
        deck.dirty = false;
        Ok(deck)
    }

    /// Seeded demo deck (labelled DEMO DATA in the UI).
    pub fn demo() -> Self {
        let mut deck = Self::new("Crabby Office Launch");
        deck.slides.clear();
        let mut s1 = deck.make_slide(
            Layout::Title,
            "Crabby Office",
            "Writer, Sheets and Slides — native, fast, honest",
        );
        s1.notes = "Open with the three surfaces. No webview, no telemetry.".into();
        deck.slides.push(s1);

        let mut s2 = deck.make_slide(
            Layout::TitleContent,
            "Three real models",
            "• Writer: runs, styles, lists, tables, undo\n• Sheets: formulas, ranges, recalculation\n• Slides: ordered shapes, charts, notes\n• Own formats plus text, Markdown and CSV",
        );
        s2.notes = "Each bullet maps to a tested model, not a mock.".into();
        deck.slides.push(s2);

        let mut s3 = Slide::new(Layout::TitleContent);
        s3.shapes.push(Shape::text_box(
            deck.alloc_id(),
            70.0,
            48.0,
            1140.0,
            80.0,
            "Budget at a glance",
            40.0,
            true,
        ));
        s3.shapes.push(Shape::shape(
            deck.alloc_id(),
            ShapeKind::RoundedRect,
            72.0,
            132.0,
            120.0,
            8.0,
            0xf06423,
        ));
        let mut chart = Shape::shape(
            deck.alloc_id(),
            ShapeKind::BarChart,
            90.0,
            190.0,
            700.0,
            430.0,
            0xffffff,
        );
        chart.chart = vec![
            ("Design".into(), 1140.0),
            ("Formulas".into(), 2200.0),
            ("Slides".into(), 1680.0),
            ("QA".into(), 640.0),
            ("Docs".into(), 420.0),
        ];
        s3.shapes.push(chart);
        let mut callout = Shape::shape(
            deck.alloc_id(),
            ShapeKind::RoundedRect,
            850.0,
            210.0,
            340.0,
            180.0,
            0x122a47,
        );
        callout.text = "Total $6,440\nfrom Sheets D8".into();
        callout.font_pt = 26.0;
        callout.bold = true;
        callout.ink = Some(0xffffff);
        s3.shapes.push(callout);
        s3.shapes.push(Shape::shape(
            deck.alloc_id(),
            ShapeKind::Ellipse,
            1010.0,
            440.0,
            120.0,
            120.0,
            0xf06423,
        ));
        s3.shapes.push(Shape::shape(
            deck.alloc_id(),
            ShapeKind::Triangle,
            880.0,
            460.0,
            100.0,
            90.0,
            0x0e7c86,
        ));
        s3.notes = "Numbers mirror the Sheets demo total.".into();
        deck.slides.push(s3);

        let mut s4 = deck.make_slide(Layout::TwoColumn, "Honest limits", "Office files (.docx/.xlsx/.pptx,\n.odt/.ods/.odp) import read-only.\n\nExport writes .docx / .xlsx / .pptx\n(plus .odt, .ods, .odp and an outline).");
        if let Some(second) = s4.shapes.get_mut(3) {
            second.text = "Next: richer editing,\nmore functions,\nprint layout.".into();
        }
        deck.slides.push(s4);

        let mut s5 = deck.make_slide(Layout::Section, "Thank you", "");
        s5.notes = "Questions welcome.".into();
        deck.slides.push(s5);

        deck.current = 2; // chart slide shows the fullest surface
        deck.dirty = false;
        deck
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_layout_preserves_text_notes_and_shapes() {
        let mut deck = Deck::demo();
        deck.current = 2; // Budget slide with a chart
        let before_title = deck.slide().unwrap().title();
        let notes = deck.slide().unwrap().notes.clone();
        let shapes = deck.slide().unwrap().shapes.len();
        assert!(deck.apply_layout(Layout::TwoColumn));
        let slide = deck.slide().unwrap();
        assert_eq!(slide.layout, Layout::TwoColumn);
        assert_eq!(slide.title(), before_title);
        assert_eq!(slide.notes, notes);
        assert!(
            slide.shapes.iter().any(|sh| sh.kind == ShapeKind::BarChart),
            "chart kept"
        );
        assert!(slide.shapes.len() >= shapes - 2);
        assert!(!deck.apply_layout(Layout::TwoColumn), "same layout no-op");
        assert!(deck.undo());
        assert_eq!(deck.slide().unwrap().layout, Layout::TitleContent);
    }

    #[test]
    fn layouts_create_placeholders() {
        let mut deck = Deck::new("t");
        assert_eq!(deck.slides.len(), 1);
        let at = deck.add_slide(Layout::TitleContent);
        assert_eq!(at, 1);
        assert_eq!(deck.slide().unwrap().title(), "New slide");
        assert!(deck.slide().unwrap().shapes.len() >= 3);
    }

    #[test]
    fn slide_ops_and_undo() {
        let mut deck = Deck::demo();
        let n = deck.slides.len();
        assert!(deck.duplicate_slide(0));
        assert_eq!(deck.slides.len(), n + 1);
        // Duplicated shapes get fresh ids.
        let ids_a: Vec<u64> = deck.slides[0].shapes.iter().map(|s| s.id).collect();
        let ids_b: Vec<u64> = deck.slides[1].shapes.iter().map(|s| s.id).collect();
        assert!(ids_a.iter().all(|id| !ids_b.contains(id)));
        assert!(deck.move_slide(1, 3));
        assert_eq!(deck.current, 3);
        assert!(deck.delete_slide(3));
        assert_eq!(deck.slides.len(), n);
        assert!(deck.undo());
        assert_eq!(deck.slides.len(), n + 1);
    }

    #[test]
    fn shape_z_order_and_hit_test() {
        let mut deck = Deck::new("t");
        deck.current = 0;
        let a = deck.add_shape(Shape::shape(
            0,
            ShapeKind::Rect,
            0.0,
            0.0,
            200.0,
            200.0,
            0xff0000,
        ));
        let b = deck.add_shape(Shape::shape(
            0,
            ShapeKind::Ellipse,
            50.0,
            50.0,
            200.0,
            200.0,
            0x00ff00,
        ));
        assert_eq!(deck.slide().unwrap().shape_at(100.0, 100.0), Some(b));
        assert!(deck.reorder_shape(b, -1));
        assert_eq!(deck.slide().unwrap().shape_at(100.0, 100.0), Some(a));
        assert!(deck.delete_shape(a));
        assert_eq!(deck.slide().unwrap().shape_at(100.0, 100.0), Some(b));
    }

    #[test]
    fn shape_clamps_to_canvas() {
        let mut s = Shape::shape(1, ShapeKind::Rect, 5000.0, -50.0, 300.0, 300.0, 0);
        s.clamp_to_canvas();
        assert_eq!(s.x, CANVAS_W - 300.0);
        assert_eq!(s.y, 0.0);
    }

    #[test]
    fn own_format_round_trip_with_chart_and_notes() {
        let deck = Deck::demo();
        let back = Deck::from_own_format(&deck.to_own_format()).unwrap();
        assert_eq!(back.title, deck.title);
        assert_eq!(back.slides.len(), deck.slides.len());
        let chart = back.slides[2]
            .shapes
            .iter()
            .find(|s| s.kind == ShapeKind::BarChart)
            .unwrap();
        assert_eq!(chart.chart.len(), 5);
        assert_eq!(chart.chart[1], ("Formulas".to_string(), 2200.0));
        assert!(back.slides[0].notes.contains("webview"));
        assert!(Deck::from_own_format("junk").is_err());
    }

    #[test]
    fn chief0107_crabdeck_hostile_records_fail_closed() {
        let shape = "shape|BarChart|10|10|100|80|ffffff||1.5|18.0|0|L||chart\nchart|Q1|42\n";
        let good = format!("CRABDECK 1\ntitle|Deck\nslide|Blank||notes\n{shape}");
        assert!(Deck::from_own_format(&good).is_ok());
        let bad: Vec<String> = vec![
            // Title missing / duplicated / extra field / bad escape.
            format!("CRABDECK 1\nslide|Blank||\n{shape}"),
            format!("CRABDECK 1\ntitle|Deck\ntitle|Evil\nslide|Blank||\n"),
            "CRABDECK 1\ntitle|Deck|extra\nslide|Blank||\n".into(),
            "CRABDECK 1\ntitle|De\\qk\nslide|Blank||\n".into(),
            // Unknown record, unknown layout, wide colour.
            "CRABDECK 1\ntitle|D\nmacro|run-me\nslide|Blank||\n".into(),
            "CRABDECK 1\ntitle|D\nslide|Banana||\n".into(),
            "CRABDECK 1\ntitle|D\nslide|Blank|1ff0000|\n".into(),
            "CRABDECK 1\ntitle|D\nslide|Blank||notes|extra\n".into(),
            // Orphan shape/chart records are dropped today.
            format!("CRABDECK 1\ntitle|D\n{shape}"),
            "CRABDECK 1\ntitle|D\nslide|Blank||\nchart|Q1|42\n".into(),
            // Shape grammar: unknown kind/align, bad boolean,
            // non-finite or absurd geometry/font/stroke, wide
            // colour, missing text field.
            good.replace("BarChart", "Banana"),
            good.replace("|0|L|", "|0|X|"),
            good.replace("|0|L|", "|yes|L|"),
            good.replace("|10|10|", "|NaN|10|"),
            good.replace("|100|80|", "|-100|80|"),
            good.replace("|100|80|", "|999999|80|"),
            good.replace("18.0", "inf"),
            good.replace("1.5", "-1.5"),
            good.replace("ffffff", "1ffffff"),
            "CRABDECK 1\ntitle|D\nslide|Blank||\nshape|Rect|1|2|3|4||||0|L|\n".into(),
            // Chart data only on a BarChart, value a plain
            // finite decimal (no NaN/inf/grouping/exponent alias).
            good.replace("BarChart", "TextBox"),
            good.replace("chart|Q1|42", "chart|Q1|NaN"),
            good.replace("chart|Q1|42", "chart|Q1|1,000"),
            good.replace("chart|Q1|42", "chart|Q1|4.2e1"),
            good.replace("chart|Q1|42", "chart|Q1|42|extra"),
        ];
        for (i, s) in bad.iter().enumerate() {
            assert!(
                Deck::from_own_format(s).is_err(),
                "crabdeck case {i}: {s:?}"
            );
        }
    }

    #[test]
    fn outline_lists_titles_bullets_and_notes() {
        let deck = Deck::demo();
        let out = deck.outline();
        assert!(out.contains("# Crabby Office Launch"), "{out}");
        assert!(out.contains("Budget at a glance"), "{out}");
        assert!(out.contains("chart: Formulas = 2200"), "{out}");
        assert!(out.contains("notes:"), "{out}");
        assert!(deck.word_count() > 20);
    }

    #[test]
    fn set_text_and_notes() {
        let mut deck = Deck::demo();
        deck.current = 1;
        let id = deck.slide().unwrap().shapes[0].id;
        assert!(deck.set_shape_text(id, "Renamed"));
        assert_eq!(deck.slide().unwrap().title(), "Renamed");
        assert!(deck.set_notes(1, "say this"));
        assert_eq!(deck.slides[1].notes, "say this");
        assert!(!deck.set_shape_text(999_999, "x"));
    }

    #[test]
    fn find_replace_and_timing() {
        let mut deck = Deck::demo();
        let hits = deck.find("crabby");
        assert!(!hits.is_empty());
        let n = deck.replace_all("Crabby", "CrabbyFiles");
        assert_eq!(n, hits.len());
        assert!(deck.find("CrabbyFiles").len() >= n);
        assert_eq!(deck.replace_all("no-such-text-xyz", "x"), 0);
        assert!(deck.undo());
        assert_eq!(deck.find("crabby").len(), hits.len());
        // Timing: 130 notes words at 130 wpm = 60s + transition.
        let mut d = Deck::new("t");
        let idx = d.add_slide(Layout::TitleContent);
        let notes = vec!["word"; 130].join(" ");
        assert!(d.set_notes(idx, notes));
        let idx2 = d.add_slide(Layout::TitleContent);
        let _ = idx2;
        let plan = d.timing_plan(130, 5);
        let timed = plan.iter().find(|t| t.notes_words == 130).unwrap();
        assert_eq!(timed.speak_secs, 60);
        assert_eq!(timed.total_secs, 65);
        assert!(plan.iter().any(|t| !t.has_notes));
        assert_eq!(
            d.estimated_talk_secs(130, 5),
            plan.iter().map(|t| t.total_secs).sum::<u32>()
        );
        // wpm clamps instead of dividing by zero.
        assert!(!d.timing_plan(0, 0).is_empty());
    }
}
