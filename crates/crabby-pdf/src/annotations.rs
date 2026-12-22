//! Annotations model: highlights, underlines, strikeouts,
//! free-text boxes and sticky notes anchored to
//! a page + rectangle/point in PDF points (so they survive
//! zoom and rotation), persisted in a sidecar JSON file next
//! to the PDF (`report.pdf` -> `report.pdf.crabby.json`).
//!
//! The sidecar is the working source of truth and is
//! human-readable; [`crate::bake`] writes the same model into
//! the PDF as real /Annots objects (incremental update) and
//! reads existing /Annots back for editing.

use std::path::{Path, PathBuf};

use crate::json::Json;

/// Hard caps for a sidecar read from disk: a planted or corrupt
/// sidecar must not be able to make the reader materialise an
/// unbounded annotation set (the file itself is already capped
/// at 16 MiB on load). Items/rects past the cap are dropped.
pub const MAX_ANNOTATIONS: usize = 10_000;
pub const MAX_RECTS_PER_ANNOTATION: usize = 1_000;
/// Per-annotation text caps, enforced on every entry path
/// (GUI/agent add, sidecar load, PDF /Annots import): one
/// annotation must not carry megabytes of note text into the
/// sidecar, markdown export, bake appearance or undo snapshots.
pub const MAX_ANNOTATION_TEXT_CHARS: usize = 16_384;
pub const MAX_ANNOTATION_QUOTE_CHARS: usize = 4_096;
pub const MAX_ANNOTATION_AUTHOR_CHARS: usize = 512;
/// Largest id/page that round-trips exactly through f64 JSON
/// and the scanned-page cap respectively.
pub const MAX_ANNOTATION_ID: u64 = (1 << 53) - 1;
pub const MAX_ANNOTATION_PAGE: usize = 1_000_000;
/// Largest unix timestamp that round-trips exactly through
/// f64 JSON (same bound as ids): past it the sidecar reloads
/// a rounded, fabricated time.
pub const MAX_ANNOTATION_UNIX: u64 = MAX_ANNOTATION_ID;

/// A timestamp past the exact-JSON bound reads as unknown
/// (0), never as a rounded neighbour.
fn canonical_unix(v: u64) -> u64 {
    if v <= MAX_ANNOTATION_UNIX {
        v
    } else {
        0
    }
}

/// True when a coordinate survives `sanitize_coord` (and,
/// for sizes, the abs in `PageRect::sanitized`) unchanged.
fn coord_canonical(v: f32) -> bool {
    v.is_finite() && (-10_000.0..=100_000.0).contains(&v)
}
fn size_canonical(v: f32) -> bool {
    v.is_finite() && (0.0..=100_000.0).contains(&v)
}
fn rect_canonical(r: &PageRect) -> bool {
    coord_canonical(r.x) && coord_canonical(r.y) && size_canonical(r.w) && size_canonical(r.h)
}

pub(crate) fn cap_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Coordinates are producer/user floats: non-finite values
/// become 0 and magnitudes clamp to a generous page-space
/// bound, so a rect can never poison rendering, hit-testing,
/// JSON (`inf` is not JSON) or baked PDF numbers.
fn sanitize_coord(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(-10_000.0, 100_000.0)
    } else {
        0.0
    }
}

/// Rectangle in PDF points, origin top-left of the page
/// (display coordinates, y grows downward).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl PageRect {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        PageRect {
            x,
            y,
            w: w.abs(),
            h: h.abs(),
        }
    }
    /// Normalized rect from two drag corners.
    pub fn from_corners(x1: f32, y1: f32, x2: f32, y2: f32) -> Self {
        PageRect {
            x: x1.min(x2),
            y: y1.min(y2),
            w: (x2 - x1).abs(),
            h: (y2 - y1).abs(),
        }
    }
    /// Finite, magnitude-clamped copy (see `sanitize_coord`).
    pub fn sanitized(self) -> PageRect {
        PageRect {
            x: sanitize_coord(self.x),
            y: sanitize_coord(self.y),
            // Magnitude first: sanitize-then-abs clamped a
            // -200000 width to 10000 while +200000 gave 100000.
            w: sanitize_coord(self.w.abs()),
            h: sanitize_coord(self.h.abs()),
        }
    }
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && x <= self.x + self.w && y >= self.y && y <= self.y + self.h
    }
    fn to_json(&self) -> Json {
        Json::obj(vec![
            ("x", Json::Num(self.x as f64)),
            ("y", Json::Num(self.y as f64)),
            ("w", Json::Num(self.w as f64)),
            ("h", Json::Num(self.h as f64)),
        ])
    }
    fn from_json(v: &Json) -> Option<PageRect> {
        // Non-finite components are dropped, never stored: a
        // `1e999` in the sidecar parses to f64 infinity (and a
        // merely huge finite f64 overflows f32 to infinity), and
        // an infinite rect would poison rendering, hit-testing
        // and the next save.
        let finite = |key: &str| -> Option<f32> {
            let n = v.get(key)?.as_f64()? as f32;
            n.is_finite().then_some(n)
        };
        Some(PageRect::new(
            finite("x")?,
            finite("y")?,
            finite("w")?,
            finite("h")?,
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HighlightColor {
    Yellow,
    Green,
    Blue,
    Pink,
    Orange,
}

impl HighlightColor {
    pub fn name(&self) -> &'static str {
        match self {
            HighlightColor::Yellow => "yellow",
            HighlightColor::Green => "green",
            HighlightColor::Blue => "blue",
            HighlightColor::Pink => "pink",
            HighlightColor::Orange => "orange",
        }
    }
    pub fn parse(s: &str) -> HighlightColor {
        match s {
            "green" => HighlightColor::Green,
            "blue" => HighlightColor::Blue,
            "pink" => HighlightColor::Pink,
            "orange" => HighlightColor::Orange,
            _ => HighlightColor::Yellow,
        }
    }
    /// RGB for rendering (alpha applied by the painter).
    pub fn rgb(&self) -> (u8, u8, u8) {
        match self {
            HighlightColor::Yellow => (0xfa, 0xd9, 0x4d),
            HighlightColor::Green => (0x8f, 0xe3, 0x8a),
            HighlightColor::Blue => (0x8a, 0xc8, 0xf5),
            HighlightColor::Pink => (0xf5, 0xa8, 0xc8),
            HighlightColor::Orange => (0xf5, 0xb0, 0x6a),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum AnnotationKind {
    Highlight {
        rects: Vec<PageRect>,
        color: HighlightColor,
    },
    Underline {
        rects: Vec<PageRect>,
        color: HighlightColor,
    },
    Strikeout {
        rects: Vec<PageRect>,
        color: HighlightColor,
    },
    /// Text typed directly on the page inside `rect`.
    FreeText {
        rect: PageRect,
        text: String,
        color: HighlightColor,
    },
    Note {
        at: (f32, f32),
        text: String,
    },
}

impl AnnotationKind {
    pub fn name(&self) -> &'static str {
        match self {
            AnnotationKind::Highlight { .. } => "Highlight",
            AnnotationKind::Underline { .. } => "Underline",
            AnnotationKind::Strikeout { .. } => "Strikeout",
            AnnotationKind::FreeText { .. } => "Text box",
            AnnotationKind::Note { .. } => "Note",
        }
    }
    /// Markup rects for quad-based kinds (highlight/underline/
    /// strikeout); empty for notes and text boxes.
    pub fn markup_rects(&self) -> &[PageRect] {
        match self {
            AnnotationKind::Highlight { rects, .. }
            | AnnotationKind::Underline { rects, .. }
            | AnnotationKind::Strikeout { rects, .. } => rects,
            _ => &[],
        }
    }
    /// Caps/sanitization applied to every annotation entering
    /// the store, whatever the source.
    pub(crate) fn sanitized(self) -> AnnotationKind {
        let rects = |rects: Vec<PageRect>| {
            // Non-finite rects drop (same as sidecar load);
            // finite ones clamp. Zeroing an infinite rect
            // would silently move the markup to the origin.
            rects
                .into_iter()
                .filter(|r| [r.x, r.y, r.w, r.h].iter().all(|v| v.is_finite()))
                .take(MAX_RECTS_PER_ANNOTATION)
                .map(|r| r.sanitized())
                .collect()
        };
        match self {
            AnnotationKind::Highlight { rects: r, color } => AnnotationKind::Highlight {
                rects: rects(r),
                color,
            },
            AnnotationKind::Underline { rects: r, color } => AnnotationKind::Underline {
                rects: rects(r),
                color,
            },
            AnnotationKind::Strikeout { rects: r, color } => AnnotationKind::Strikeout {
                rects: rects(r),
                color,
            },
            AnnotationKind::FreeText { rect, text, color } => AnnotationKind::FreeText {
                rect: rect.sanitized(),
                text: cap_chars(&text, MAX_ANNOTATION_TEXT_CHARS),
                color,
            },
            AnnotationKind::Note { at, text } => AnnotationKind::Note {
                at: (sanitize_coord(at.0), sanitize_coord(at.1)),
                text: cap_chars(&text, MAX_ANNOTATION_TEXT_CHARS),
            },
        }
    }
    pub fn color(&self) -> Option<HighlightColor> {
        match self {
            AnnotationKind::Highlight { color, .. }
            | AnnotationKind::Underline { color, .. }
            | AnnotationKind::Strikeout { color, .. }
            | AnnotationKind::FreeText { color, .. } => Some(*color),
            AnnotationKind::Note { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Annotation {
    pub id: u64,
    /// Zero-based page index.
    pub page: usize,
    pub kind: AnnotationKind,
    /// Unix seconds when created (0 = unknown/imported).
    pub created_unix: u64,
    /// Selected text the highlight covers, when known.
    pub quote: Option<String>,
    /// Who made it (PDF `/T`); `None` for legacy sidecars.
    pub author: Option<String>,
    /// Unix seconds last edited (0 = unknown).
    pub modified_unix: u64,
    /// Review workflow: resolved annotations stay in the file
    /// but drop out of the open-comments count.
    pub resolved: bool,
}

impl Annotation {
    pub fn is_highlight(&self) -> bool {
        matches!(self.kind, AnnotationKind::Highlight { .. })
    }
    pub fn is_open(&self) -> bool {
        !self.resolved
    }
    /// Short label for the annotations sidebar.
    pub fn label(&self) -> String {
        match &self.kind {
            AnnotationKind::Highlight { .. }
            | AnnotationKind::Underline { .. }
            | AnnotationKind::Strikeout { .. } => match &self.quote {
                Some(q) if !q.trim().is_empty() => {
                    let q = q.trim();
                    if q.chars().count() > 48 {
                        format!("{}...", q.chars().take(48).collect::<String>())
                    } else {
                        q.to_string()
                    }
                }
                _ => self.kind.name().into(),
            },
            AnnotationKind::FreeText { text, .. } | AnnotationKind::Note { text, .. } => {
                let t = text.trim();
                if t.is_empty() {
                    self.kind.name().into()
                } else if t.chars().count() > 48 {
                    format!("{}...", t.chars().take(48).collect::<String>())
                } else {
                    t.to_string()
                }
            }
        }
    }

    fn to_json(&self) -> Json {
        let mut pairs = vec![
            ("id", Json::Num(self.id as f64)),
            ("page", Json::Num(self.page as f64)),
            ("created_unix", Json::Num(self.created_unix as f64)),
        ];
        if let Some(q) = &self.quote {
            pairs.push(("quote", Json::Str(q.clone())));
        }
        if let Some(a) = &self.author {
            pairs.push(("author", Json::Str(a.clone())));
        }
        if self.modified_unix > 0 {
            pairs.push(("modified_unix", Json::Num(self.modified_unix as f64)));
        }
        if self.resolved {
            pairs.push(("resolved", Json::Bool(true)));
        }
        match &self.kind {
            AnnotationKind::Highlight { rects, color } => {
                pairs.push(("kind", Json::Str("highlight".into())));
                pairs.push(("color", Json::Str(color.name().into())));
                pairs.push((
                    "rects",
                    Json::Arr(rects.iter().map(|r| r.to_json()).collect()),
                ));
            }
            AnnotationKind::Underline { rects, color }
            | AnnotationKind::Strikeout { rects, color } => {
                let kind = if matches!(self.kind, AnnotationKind::Underline { .. }) {
                    "underline"
                } else {
                    "strikeout"
                };
                pairs.push(("kind", Json::Str(kind.into())));
                pairs.push(("color", Json::Str(color.name().into())));
                pairs.push((
                    "rects",
                    Json::Arr(rects.iter().map(|r| r.to_json()).collect()),
                ));
            }
            AnnotationKind::FreeText { rect, text, color } => {
                pairs.push(("kind", Json::Str("freetext".into())));
                pairs.push(("color", Json::Str(color.name().into())));
                pairs.push(("rect", rect.to_json()));
                pairs.push(("text", Json::Str(text.clone())));
            }
            AnnotationKind::Note { at, text } => {
                pairs.push(("kind", Json::Str("note".into())));
                pairs.push(("x", Json::Num(at.0 as f64)));
                pairs.push(("y", Json::Num(at.1 as f64)));
                pairs.push(("text", Json::Str(text.clone())));
            }
        }
        Json::obj(pairs)
    }

    fn from_json(v: &Json) -> Option<Annotation> {
        let id = v.get("id")?.as_u64()?;
        if id > MAX_ANNOTATION_ID {
            return None;
        }
        let page = v.get("page")?.as_u64()? as usize;
        if page > MAX_ANNOTATION_PAGE {
            return None;
        }
        // An unknown colour is corrupt, not yellow.
        if let Some(color) = v.get("color") {
            match color.as_str() {
                Some("yellow" | "green" | "blue" | "pink" | "orange") => {}
                _ => return None,
            }
        }
        let created_unix =
            canonical_unix(v.get("created_unix").and_then(|n| n.as_u64()).unwrap_or(0));
        let quote = v
            .get("quote")
            .and_then(|q| q.as_str())
            .map(|s| cap_chars(s, MAX_ANNOTATION_QUOTE_CHARS));
        let kind = match v.get("kind")?.as_str()? {
            "highlight" => {
                let rects = v
                    .get("rects")?
                    .as_arr()?
                    .iter()
                    .filter_map(PageRect::from_json)
                    .take(MAX_RECTS_PER_ANNOTATION)
                    .collect();
                let color = HighlightColor::parse(
                    v.get("color").and_then(|c| c.as_str()).unwrap_or("yellow"),
                );
                AnnotationKind::Highlight { rects, color }
            }
            "underline" | "strikeout" => {
                let rects = v
                    .get("rects")?
                    .as_arr()?
                    .iter()
                    .filter_map(PageRect::from_json)
                    .take(MAX_RECTS_PER_ANNOTATION)
                    .collect();
                let color = HighlightColor::parse(
                    v.get("color").and_then(|c| c.as_str()).unwrap_or("yellow"),
                );
                if v.get("kind")?.as_str()? == "underline" {
                    AnnotationKind::Underline { rects, color }
                } else {
                    AnnotationKind::Strikeout { rects, color }
                }
            }
            "freetext" => AnnotationKind::FreeText {
                rect: PageRect::from_json(v.get("rect")?)?,
                text: v
                    .get("text")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string(),
                color: HighlightColor::parse(
                    v.get("color").and_then(|c| c.as_str()).unwrap_or("yellow"),
                ),
            },
            "note" => {
                let x = v.get("x")?.as_f64()? as f32;
                let y = v.get("y")?.as_f64()? as f32;
                if !x.is_finite() || !y.is_finite() {
                    return None;
                }
                AnnotationKind::Note {
                    at: (x, y),
                    text: cap_chars(
                        v.get("text").and_then(|t| t.as_str()).unwrap_or(""),
                        MAX_ANNOTATION_TEXT_CHARS,
                    ),
                }
            }
            _ => return None,
        };
        if id == 0 {
            return None; // 0 is the refused-add sentinel
        }
        Some(Annotation {
            id,
            page,
            kind: kind.sanitized(),
            created_unix: canonical_unix(created_unix),
            quote,
            author: v
                .get("author")
                .and_then(|a| a.as_str())
                .map(|s| cap_chars(s, MAX_ANNOTATION_AUTHOR_CHARS)),
            modified_unix: canonical_unix(
                v.get("modified_unix").and_then(|n| n.as_u64()).unwrap_or(0),
            ),
            resolved: v.get("resolved").and_then(|b| b.as_bool()).unwrap_or(false),
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AnnotationStore {
    pub items: Vec<Annotation>,
    next_id: u64,
}

impl AnnotationStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Next id, or `None` when the store is at
    /// [`MAX_ANNOTATIONS`] or the id space is exhausted (a
    /// sidecar can carry `u64::MAX` as an id). Callers surface
    /// the refusal as id 0 / `None`, never a wrapped duplicate.
    fn alloc_id(&mut self) -> Option<u64> {
        if self.items.len() >= MAX_ANNOTATIONS {
            return None;
        }
        if self.next_id >= MAX_ANNOTATION_ID {
            return None;
        }
        self.next_id = self.next_id.checked_add(1)?;
        Some(self.next_id)
    }

    /// True when no further annotation can be added.
    pub fn is_full(&self) -> bool {
        // Id-space exhaustion (planted sidecar carrying the
        // maximum id) also refuses adds; reporting not-full
        // let callers claim an id-0 annotation was added.
        self.items.len() >= MAX_ANNOTATIONS || self.next_id >= MAX_ANNOTATION_ID
    }

    pub fn add_highlight(
        &mut self,
        page: usize,
        rects: Vec<PageRect>,
        color: HighlightColor,
        quote: Option<String>,
        created_unix: u64,
    ) -> u64 {
        let Some(id) = self.alloc_id() else {
            return 0;
        };
        self.items.push(Annotation {
            id,
            page,
            kind: AnnotationKind::Highlight { rects, color }.sanitized(),
            created_unix: canonical_unix(created_unix),
            quote: quote.map(|q| cap_chars(&q, MAX_ANNOTATION_QUOTE_CHARS)),
            author: None,
            modified_unix: canonical_unix(created_unix),
            resolved: false,
        });
        id
    }

    pub fn add_note(
        &mut self,
        page: usize,
        at: (f32, f32),
        text: String,
        created_unix: u64,
    ) -> u64 {
        let Some(id) = self.alloc_id() else {
            return 0;
        };
        self.items.push(Annotation {
            id,
            page,
            kind: AnnotationKind::Note { at, text }.sanitized(),
            created_unix: canonical_unix(created_unix),
            quote: None,
            author: None,
            modified_unix: canonical_unix(created_unix),
            resolved: false,
        });
        id
    }

    pub fn add_markup(
        &mut self,
        page: usize,
        kind: AnnotationKind,
        quote: Option<String>,
        created_unix: u64,
    ) -> u64 {
        let Some(id) = self.alloc_id() else {
            return 0;
        };
        self.items.push(Annotation {
            id,
            page,
            kind: kind.sanitized(),
            created_unix: canonical_unix(created_unix),
            quote: quote.map(|q| cap_chars(&q, MAX_ANNOTATION_QUOTE_CHARS)),
            author: None,
            modified_unix: canonical_unix(created_unix),
            resolved: false,
        });
        id
    }

    pub fn add_freetext(
        &mut self,
        page: usize,
        rect: PageRect,
        text: String,
        color: HighlightColor,
        created_unix: u64,
    ) -> u64 {
        self.add_markup(
            page,
            AnnotationKind::FreeText { rect, text, color },
            None,
            created_unix,
        )
    }

    pub fn set_resolved(&mut self, id: u64, resolved: bool, now_unix: u64) -> bool {
        match self.items.iter_mut().find(|a| a.id == id) {
            Some(item) => {
                item.resolved = resolved;
                item.modified_unix = canonical_unix(now_unix);
                true
            }
            None => false,
        }
    }

    pub fn set_author(&mut self, id: u64, author: Option<String>) -> bool {
        match self.items.iter_mut().find(|a| a.id == id) {
            Some(item) => {
                item.author = author
                    .filter(|a| !a.trim().is_empty())
                    .map(|a| cap_chars(&a, MAX_ANNOTATION_AUTHOR_CHARS));
                true
            }
            None => false,
        }
    }

    /// Open (unresolved) count, optionally for one page.
    pub fn open_count(&self, page: Option<usize>) -> usize {
        self.items
            .iter()
            .filter(|a| a.is_open() && page.is_none_or(|p| a.page == p))
            .count()
    }

    /// Markdown export of the annotation list (review hand-off):
    /// grouped by page, quote + note text, resolved marked.
    pub fn export_markdown(&self, document_name: &str) -> String {
        // Single-line fields (document name, author, label) are
        // newline-flattened: an embedded newline in a quote or
        // author name must not be able to forge headings, list
        // items or whole fake annotations in the export.
        let mut out = format!("# Annotations: {}\n", flatten_line(document_name));
        let mut current_page: Option<usize> = None;
        for ann in self.sorted().into_iter().take(MAX_ANNOTATIONS) {
            if current_page != Some(ann.page) {
                current_page = Some(ann.page);
                out.push_str(&format!("\n## Page {}\n\n", ann.page.saturating_add(1)));
            }
            let state = if ann.resolved { " [resolved]" } else { "" };
            let author = ann
                .author
                .as_deref()
                .map(|a| format!(" ({})", flatten_line(a)))
                .unwrap_or_default();
            out.push_str(&format!(
                "- **{}**{state}{author}: {}\n",
                ann.kind.name(),
                flatten_line(&ann.label())
            ));
            if let AnnotationKind::Note { text, .. } | AnnotationKind::FreeText { text, .. } =
                &ann.kind
            {
                if !text.trim().is_empty() && text.trim() != ann.label() {
                    // Every line stays inside the blockquote, so
                    // note text cannot break out into headings
                    // or list items of its own.
                    for line in text.trim().lines() {
                        out.push_str(&format!("  > {}\n", line.trim_end()));
                    }
                }
            }
        }
        if self.items.len() > MAX_ANNOTATIONS {
            // `items` is public, so an over-cap store is
            // reachable: never present the capped export as
            // the complete annotation list.
            out.push_str(&format!(
                "\n> Export truncated at cap: showing {} of {} annotations; {} omitted.\n",
                MAX_ANNOTATIONS,
                self.items.len(),
                self.items.len() - MAX_ANNOTATIONS
            ));
        }
        out
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|a| a.id != id);
        self.items.len() != before
    }

    /// Edit the text of a note or free-text annotation (the
    /// two kinds that carry editable text).
    pub fn update_note_text(&mut self, id: u64, text: String) -> bool {
        for item in &mut self.items {
            if item.id == id {
                match &mut item.kind {
                    AnnotationKind::Note { text: t, .. }
                    | AnnotationKind::FreeText { text: t, .. } => {
                        *t = cap_chars(&text, MAX_ANNOTATION_TEXT_CHARS);
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        false
    }

    pub fn for_page(&self, page: usize) -> Vec<&Annotation> {
        self.items.iter().filter(|a| a.page == page).collect()
    }

    /// Sidebar order: by page, then creation.
    pub fn sorted(&self) -> Vec<&Annotation> {
        let mut v: Vec<&Annotation> = self.items.iter().collect();
        v.sort_by_key(|a| (a.page, a.id));
        v
    }

    /// Drop annotations pointing past the document (e.g. the
    /// PDF was replaced by a shorter one). Returns drop count.
    pub fn prune_beyond(&mut self, page_count: usize) -> usize {
        let before = self.items.len();
        self.items.retain(|a| a.page < page_count);
        before - self.items.len()
    }

    /// Adopt existing items (page-organizer remap): the id
    /// counter continues past the largest adopted id, so later
    /// additions cannot collide with remapped annotations.
    pub fn from_items(items: Vec<Annotation>) -> AnnotationStore {
        let mut seen = std::collections::HashSet::new();
        let items: Vec<Annotation> = items
            .into_iter()
            .filter(|a| {
                a.id != 0
                    && a.id <= MAX_ANNOTATION_ID
                    && a.page <= MAX_ANNOTATION_PAGE
                    && seen.insert(a.id)
            })
            .take(MAX_ANNOTATIONS)
            .map(|mut a| {
                a.created_unix = canonical_unix(a.created_unix);
                a.modified_unix = canonical_unix(a.modified_unix);
                a.kind = a.kind.sanitized();
                a.quote = a.quote.map(|q| cap_chars(&q, MAX_ANNOTATION_QUOTE_CHARS));
                a.author = a.author.map(|x| cap_chars(&x, MAX_ANNOTATION_AUTHOR_CHARS));
                a
            })
            .collect();
        let next_id = items.iter().map(|a| a.id).max().unwrap_or(0);
        AnnotationStore { items, next_id }
    }

    pub fn to_json(&self, document_name: &str) -> Json {
        Json::obj(vec![
            ("app", Json::Str("crabby-pdf".into())),
            ("version", Json::Num(1.0)),
            ("document", Json::Str(document_name.into())),
            (
                "annotations",
                Json::Arr(
                    self.items
                        .iter()
                        .take(MAX_ANNOTATIONS)
                        .map(|a| a.to_json())
                        .collect(),
                ),
            ),
        ])
    }

    pub fn from_json(v: &Json) -> AnnotationStore {
        // Same gate as the sidecar load path: another app's
        // file or a newer version is not half-read here either
        // (missing fields are legacy and accepted).
        if let Some(app) = v.get("app") {
            if app.as_str() != Some("crabby-pdf") {
                return AnnotationStore::new();
            }
        }
        if let Some(version) = v.get("version") {
            if version.as_f64() != Some(1.0) {
                return AnnotationStore::new();
            }
        }
        let mut store = AnnotationStore::new();
        // Duplicate ids in a planted sidecar would make
        // remove/edit act on several annotations at once; the
        // first occurrence wins.
        let mut seen = std::collections::HashSet::new();
        if let Some(arr) = v.get("annotations").and_then(|a| a.as_arr()) {
            for item in arr {
                if store.items.len() >= MAX_ANNOTATIONS {
                    break;
                }
                if let Some(a) = Annotation::from_json(item) {
                    if seen.insert(a.id) {
                        store.next_id = store.next_id.max(a.id);
                        store.items.push(a);
                    }
                }
            }
        }
        store
    }

    /// Refuse to persist an over-cap store: `to_json` caps
    /// at [`MAX_ANNOTATIONS`], so saving would silently
    /// destroy the excess annotations on disk.
    fn check_saveable(&self) -> std::io::Result<()> {
        if self.items.len() > MAX_ANNOTATIONS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "annotation store holds {} items (cap {MAX_ANNOTATIONS}); refusing to save a truncated sidecar",
                    self.items.len()
                ),
            ));
        }
        // `items` is public: a forged store can hold entries
        // load would drop or cap (overlong text, duplicate or
        // unrepresentable ids, forged page, rect flood).
        // Refuse the save instead of writing a sidecar that
        // silently loses them on reload.
        let mut seen = std::collections::HashSet::new();
        let unloadable = self.items.iter().any(|a| {
            a.id == 0
                || a.id > MAX_ANNOTATION_ID
                || a.created_unix > MAX_ANNOTATION_UNIX
                || a.modified_unix > MAX_ANNOTATION_UNIX
                || !seen.insert(a.id)
                || a.page > MAX_ANNOTATION_PAGE
                || a.quote
                    .as_ref()
                    .is_some_and(|q| q.chars().count() > MAX_ANNOTATION_QUOTE_CHARS)
                || a.author
                    .as_ref()
                    .is_some_and(|x| x.chars().count() > MAX_ANNOTATION_AUTHOR_CHARS)
                || match &a.kind {
                    AnnotationKind::Highlight { rects, .. }
                    | AnnotationKind::Underline { rects, .. }
                    | AnnotationKind::Strikeout { rects, .. } => {
                        rects.len() > MAX_RECTS_PER_ANNOTATION
                            || rects.iter().any(|r| !rect_canonical(r))
                    }
                    AnnotationKind::FreeText { rect, text, .. } => {
                        text.chars().count() > MAX_ANNOTATION_TEXT_CHARS || !rect_canonical(rect)
                    }
                    AnnotationKind::Note { at, text } => {
                        text.chars().count() > MAX_ANNOTATION_TEXT_CHARS
                            || !coord_canonical(at.0)
                            || !coord_canonical(at.1)
                    }
                }
        });
        if unloadable {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "annotation store holds entries load would drop or cap; refusing to save a truncated sidecar",
            ));
        }
        Ok(())
    }

    pub fn save(&self, sidecar: &Path, document_name: &str) -> std::io::Result<()> {
        self.check_saveable()?;
        crate::atomic_write(sidecar, self.to_json(document_name).to_pretty().as_bytes())
    }

    /// Like [`save`](Self::save), but never replaces anything
    /// already at `sidecar` (`AlreadyExists`, left untouched).
    /// For the create case after a probe found no sidecar: a
    /// file planted between probe and write is preserved and
    /// reported instead of clobbered.
    pub fn save_new(&self, sidecar: &Path, document_name: &str) -> std::io::Result<()> {
        self.check_saveable()?;
        crate::atomic_write_new(sidecar, self.to_json(document_name).to_pretty().as_bytes())
    }

    /// Load a sidecar; a missing file is an empty store, a
    /// corrupt file is an error the caller can surface (never
    /// silently discard someone's notes).
    pub fn load(sidecar: &Path) -> Result<AnnotationStore, String> {
        Ok(Self::load_if_present(sidecar)?.unwrap_or_default())
    }

    /// Like [`load`](Self::load), but distinguishes "no sidecar
    /// yet" (`Ok(None)`) from "a sidecar exists and parsed"
    /// (`Ok(Some(_))`), so a saver can create-without-clobber
    /// in the first case and refuse an unreadable existing
    /// file in the second. Valid JSON that is not a sidecar
    /// (not an object, no `annotations` array, another app's
    /// marker, a newer format version, an entry that does not
    /// parse as an annotation) is corrupt for this purpose:
    /// treating it as an empty or partial store would let the
    /// next save silently destroy whatever it actually was.
    /// A dangling symlink at the sidecar path is likewise
    /// present-but-unreadable, not absent: reporting `None`
    /// would send the saver down the create path and either
    /// fail with a bare `AlreadyExists` or, after a host
    /// load-failed acknowledgement, rename over the link.
    pub fn load_if_present(sidecar: &Path) -> Result<Option<AnnotationStore>, String> {
        match crate::read_text_capped(sidecar, 16 * 1024 * 1024) {
            Ok(Some(text)) => {
                let json = Json::parse(&text).map_err(|e| e.to_string())?;
                validate_sidecar_json(&json)?;
                Ok(Some(Self::from_json(&json)))
            }
            // `read_text_capped` follows symlinks, so a
            // dangling link reads as missing. Only a path
            // that is itself absent counts as "no sidecar".
            Ok(None) => match std::fs::symlink_metadata(sidecar) {
                Ok(_) => Err("annotations sidecar exists but its target is missing \
                     (dangling symlink)"
                    .into()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.to_string()),
            },
            Err(e) => Err(e.to_string()),
        }
    }

    // ----- editing (move / recolor / duplicate / undo) -----

    /// Move a note, or every rect of a highlight, by (dx, dy)
    /// points. Positions clamp at the page origin; the caller
    /// clamps to page bounds when it knows them.
    pub fn move_annotation(&mut self, id: u64, dx: f32, dy: f32) -> bool {
        if !dx.is_finite() || !dy.is_finite() {
            return false;
        }
        let Some(item) = self.items.iter_mut().find(|a| a.id == id) else {
            return false;
        };
        match &mut item.kind {
            AnnotationKind::Note { at, .. } => {
                at.0 = sanitize_coord(at.0 + dx).max(0.0);
                at.1 = sanitize_coord(at.1 + dy).max(0.0);
            }
            AnnotationKind::Highlight { rects, .. }
            | AnnotationKind::Underline { rects, .. }
            | AnnotationKind::Strikeout { rects, .. } => {
                for r in rects {
                    r.x = sanitize_coord(r.x + dx).max(0.0);
                    r.y = sanitize_coord(r.y + dy).max(0.0);
                }
            }
            AnnotationKind::FreeText { rect, .. } => {
                rect.x = sanitize_coord(rect.x + dx).max(0.0);
                rect.y = sanitize_coord(rect.y + dy).max(0.0);
            }
        }
        true
    }

    pub fn set_highlight_color(&mut self, id: u64, color: HighlightColor) -> bool {
        let Some(item) = self.items.iter_mut().find(|a| a.id == id) else {
            return false;
        };
        match &mut item.kind {
            AnnotationKind::Highlight { color: c, .. }
            | AnnotationKind::Underline { color: c, .. }
            | AnnotationKind::Strikeout { color: c, .. }
            | AnnotationKind::FreeText { color: c, .. } => {
                *c = color;
                true
            }
            AnnotationKind::Note { .. } => false,
        }
    }

    pub fn set_quote(&mut self, id: u64, quote: Option<String>) -> bool {
        let Some(item) = self.items.iter_mut().find(|a| a.id == id) else {
            return false;
        };
        item.quote = quote
            .filter(|q| !q.trim().is_empty())
            .map(|q| cap_chars(&q, MAX_ANNOTATION_QUOTE_CHARS));
        true
    }

    /// Duplicate offset by (12, 12) so the copy is visible.
    pub fn duplicate(&mut self, id: u64, created_unix: u64) -> Option<u64> {
        let mut copy = self.items.iter().find(|a| a.id == id)?.clone();
        copy.id = self.alloc_id()?;
        copy.created_unix = canonical_unix(created_unix);
        match &mut copy.kind {
            AnnotationKind::Note { at, .. } => {
                at.0 += 12.0;
                at.1 += 12.0;
            }
            AnnotationKind::Highlight { rects, .. }
            | AnnotationKind::Underline { rects, .. }
            | AnnotationKind::Strikeout { rects, .. } => {
                for r in rects {
                    r.x += 12.0;
                    r.y += 12.0;
                }
            }
            AnnotationKind::FreeText { rect, .. } => {
                rect.x += 12.0;
                rect.y += 12.0;
            }
        }
        copy.kind = copy.kind.sanitized();
        copy.resolved = false;
        let new_id = copy.id;
        self.items.push(copy);
        Some(new_id)
    }
}

/// Structural check for a parsed sidecar document. Legacy
/// sidecars carry only `annotations`; `app`/`version` are
/// checked when present so a foreign or newer-format file at
/// the sidecar path is refused, never read as empty and then
/// overwritten by the next save. Entries are checked too:
/// [`AnnotationStore::from_json`] is deliberately lenient
/// (it skips what it cannot read), so without this an
/// unknown-kind, duplicate-id or bad-rect entry would load
/// as a partial store and the next save would destroy the
/// skipped data. Refusing here routes the file through the
/// corrupt-sidecar backup path instead, byte-for-byte.
fn validate_sidecar_json(v: &Json) -> Result<(), String> {
    let Json::Obj(top) = v else {
        return Err("annotations sidecar is not a JSON object".into());
    };
    // Unknown fields would be dropped by the load and
    // destroyed by the next save: refuse the file whole
    // (corrupt-sidecar backup path) instead.
    if top
        .keys()
        .any(|k| !matches!(k.as_str(), "app" | "version" | "document" | "annotations"))
    {
        return Err("annotations sidecar has unknown top-level fields".into());
    }
    if let Some(document) = v.get("document") {
        if document.as_str().is_none() {
            return Err("annotations sidecar has an unreadable document name".into());
        }
    }
    if let Some(app) = v.get("app") {
        if app.as_str() != Some("crabby-pdf") {
            return Err("annotations sidecar belongs to another app".into());
        }
    }
    if let Some(version) = v.get("version") {
        match version.as_f64() {
            Some(n) if n == 1.0 => {}
            Some(n) if n > 1.0 => {
                return Err(format!(
                    "annotations sidecar format version {n} is newer than this build understands"
                ));
            }
            _ => return Err("annotations sidecar has an invalid format version".into()),
        }
    }
    let arr = match v.get("annotations") {
        Some(Json::Arr(arr)) => arr,
        Some(_) => {
            return Err("annotations sidecar: \"annotations\" is not an array".into());
        }
        None => return Err("annotations sidecar has no \"annotations\" array".into()),
    };
    if arr.len() > MAX_ANNOTATIONS {
        return Err(format!(
            "annotations sidecar has {} entries, over the {MAX_ANNOTATIONS} cap; \
             refusing to load a truncated store",
            arr.len()
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for (index, item) in arr.iter().enumerate() {
        let Some(annotation) = Annotation::from_json(item) else {
            return Err(format!(
                "annotations sidecar entry {index} is not a readable annotation"
            ));
        };
        if !seen.insert(annotation.id) {
            return Err(format!(
                "annotations sidecar entry {index} duplicates annotation id {}",
                annotation.id
            ));
        }
        // `from_json` is lenient (caps text, clamps coords,
        // defaults wrong-typed optionals, rounds imprecise
        // timestamps); any of those would alter the entry
        // and the next save would cement the alteration.
        let altered = |what: &str| {
            format!(
                "annotations sidecar entry {index} has {what}; \
                 refusing to load an altered store"
            )
        };
        // Unknown or kind-irrelevant fields are dropped by
        // `from_json`; missing kind fields are defaulted
        // (yellow, empty text). Either alters the entry.
        let kind = item.get("kind").and_then(|k| k.as_str()).unwrap_or("");
        let (extra, required): (&[&str], &[&str]) = match kind {
            "highlight" | "underline" | "strikeout" => (&["color", "rects"], &["color", "rects"]),
            "freetext" => (&["color", "rect", "text"], &["color", "rect", "text"]),
            "note" => (&["x", "y", "text"], &["x", "y", "text"]),
            _ => (&[], &[]),
        };
        if let Json::Obj(fields) = item {
            let common = [
                "id",
                "page",
                "created_unix",
                "quote",
                "author",
                "modified_unix",
                "resolved",
                "kind",
            ];
            if fields
                .keys()
                .any(|k| !common.contains(&k.as_str()) && !extra.contains(&k.as_str()))
            {
                return Err(altered("unknown or kind-irrelevant fields"));
            }
        }
        if required.iter().any(|k| item.get(k).is_none()) {
            return Err(altered("missing kind fields"));
        }
        for (key, cap) in [
            ("quote", MAX_ANNOTATION_QUOTE_CHARS),
            ("author", MAX_ANNOTATION_AUTHOR_CHARS),
            ("text", MAX_ANNOTATION_TEXT_CHARS),
        ] {
            if let Some(v) = item.get(key) {
                match v.as_str() {
                    Some(s) if s.chars().count() <= cap => {}
                    _ => return Err(altered(&format!("an unreadable or overlong {key}"))),
                }
            }
        }
        if let Some(v) = item.get("resolved") {
            if v.as_bool().is_none() {
                return Err(altered("a non-boolean resolved flag"));
            }
        }
        for key in ["created_unix", "modified_unix"] {
            if let Some(v) = item.get(key) {
                match v.as_u64() {
                    Some(n) if n <= MAX_ANNOTATION_UNIX => {}
                    _ => return Err(altered(&format!("an unreadable {key}"))),
                }
            }
        }
        let rect_json_canonical = |r: &Json| {
            // Exact f32 round-trip: a coordinate the store
            // would round is altered data, not a rect.
            let get = |k: &str| {
                r.get(k)
                    .and_then(|n| n.as_f64())
                    .filter(|n| *n == (*n as f32) as f64)
                    .map(|n| n as f32)
            };
            let keys_ok = match r {
                Json::Obj(fields) => fields
                    .keys()
                    .all(|k| matches!(k.as_str(), "x" | "y" | "w" | "h")),
                _ => false,
            };
            match (get("x"), get("y"), get("w"), get("h")) {
                (Some(x), Some(y), Some(w), Some(h)) => {
                    keys_ok
                        && coord_canonical(x)
                        && coord_canonical(y)
                        && size_canonical(w)
                        && size_canonical(h)
                }
                _ => false,
            }
        };
        if let Some(rect) = item.get("rect") {
            if !rect_json_canonical(rect) {
                return Err(altered("an out-of-range rect"));
            }
        }
        if item.get("kind").and_then(|k| k.as_str()) == Some("note") {
            let get = |k: &str| {
                item.get(k)
                    .and_then(|n| n.as_f64())
                    .filter(|n| *n == (*n as f32) as f64)
                    .map(|n| n as f32)
            };
            match (get("x"), get("y")) {
                (Some(x), Some(y)) if coord_canonical(x) && coord_canonical(y) => {}
                _ => return Err(altered("an out-of-range note position")),
            }
        }
        // `from_json` drops unreadable rects and truncates
        // past the cap; either would lose markup on save.
        if let Some(rects) = item.get("rects").and_then(|r| r.as_arr()) {
            if rects.is_empty() {
                return Err(altered("an empty rect list (invisible markup)"));
            }
            if rects.len() > MAX_RECTS_PER_ANNOTATION {
                return Err(format!(
                    "annotations sidecar entry {index} has {} rects, over the \
                     {MAX_RECTS_PER_ANNOTATION} cap; refusing to load a truncated store",
                    rects.len()
                ));
            }
            if rects
                .iter()
                .any(|r| PageRect::from_json(r).is_none() || !rect_json_canonical(r))
            {
                return Err(format!(
                    "annotations sidecar entry {index} has an unreadable rect"
                ));
            }
        }
    }
    Ok(())
}

/// Undo/redo over whole-store snapshots. Annotation sets are small
/// (hundreds at most), so snapshot undo is exact and simple where
/// inverse-operation undo would be a bug farm. Cap keeps memory
/// bounded; the oldest state drops first.
#[derive(Clone, Debug, Default)]
pub struct EditHistory {
    undo: Vec<AnnotationStore>,
    redo: Vec<AnnotationStore>,
}

pub const MAX_UNDO_STEPS: usize = 100;
/// Total estimated bytes of undo+redo snapshots. Step count
/// alone does not bound memory when the store itself is large
/// (10k annotations x 100 snapshots); oldest snapshots drop
/// first past this budget.
pub const MAX_HISTORY_BYTES: usize = 32 * 1024 * 1024;

fn store_estimated_bytes(store: &AnnotationStore) -> usize {
    store
        .items
        .iter()
        .map(|a| {
            let text = match &a.kind {
                AnnotationKind::Note { text, .. } | AnnotationKind::FreeText { text, .. } => {
                    text.len()
                }
                AnnotationKind::Highlight { rects, .. }
                | AnnotationKind::Underline { rects, .. }
                | AnnotationKind::Strikeout { rects, .. } => {
                    rects.len() * std::mem::size_of::<PageRect>()
                }
            };
            128 + text
                + a.quote.as_ref().map_or(0, |q| q.len())
                + a.author.as_ref().map_or(0, |x| x.len())
        })
        .sum()
}

impl EditHistory {
    pub fn new() -> Self {
        Self::default()
    }
    fn trim(&mut self) {
        while self.undo.len() > MAX_UNDO_STEPS {
            self.undo.remove(0);
        }
        while self.redo.len() > MAX_UNDO_STEPS {
            self.redo.remove(0);
        }
        let total =
            |stack: &[AnnotationStore]| -> usize { stack.iter().map(store_estimated_bytes).sum() };
        while total(&self.undo) + total(&self.redo) > MAX_HISTORY_BYTES {
            // Drop the oldest snapshot from the larger stack,
            // keeping at least the newest step on each side.
            if self.undo.len() > 1 && total(&self.undo) >= total(&self.redo) {
                self.undo.remove(0);
            } else if self.redo.len() > 1 {
                self.redo.remove(0);
            } else {
                break;
            }
        }
    }
    /// Record the state *before* an edit. Clears redo.
    pub fn checkpoint(&mut self, before: &AnnotationStore) {
        self.undo.push(before.clone());
        self.redo.clear();
        self.trim();
    }
    pub fn undo(&mut self, current: &AnnotationStore) -> Option<AnnotationStore> {
        let prev = self.undo.pop()?;
        self.redo.push(current.clone());
        self.trim();
        Some(prev)
    }
    pub fn redo(&mut self, current: &AnnotationStore) -> Option<AnnotationStore> {
        let next = self.redo.pop()?;
        self.undo.push(current.clone());
        self.trim();
        Some(next)
    }
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
}

/// Collapse every newline run to one space (markdown
/// single-line fields).
fn flatten_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_newline = false;
    for c in s.chars() {
        if c == '\n' || c == '\r' {
            if !in_newline {
                out.push(' ');
            }
            in_newline = true;
        } else {
            out.push(c);
            in_newline = false;
        }
    }
    out
}

/// Preserve a sidecar that failed to load before anything
/// overwrites it: copy it byte-for-byte to
/// `<sidecar>.corrupt-<unix_seconds>` (suffixed `-1`, `-2`, ...
/// on collision, never clobbering an earlier backup) and
/// return the backup path. `Ok(None)` = the sidecar path
/// itself no longer exists, so there is nothing to preserve
/// (a dangling symlink still exists as a link, has no bytes
/// to copy, and is refused rather than renamed over).
/// The original is left untouched; the caller only proceeds
/// to save after this succeeds, so a corrupt-but-recoverable sidecar
/// is never silently destroyed by the next Ctrl+S.
pub fn backup_corrupt_sidecar(
    sidecar: &Path,
    unix_seconds: u64,
) -> std::io::Result<Option<PathBuf>> {
    // Streamed copy, not a whole-file read: a sidecar that
    // failed to load for exceeding the size cap must not be
    // slurped into memory here either. Non-regular files are
    // refused from metadata before opening (a planted FIFO
    // symlink would block the open, a device such as
    // /dev/zero would stream until the disk fills), and the
    // copy itself is capped: past the cap the backup fails,
    // the partial backup is removed and the caller refuses
    // the save, so the original is still never destroyed.
    const MAX_BACKUP_BYTES: u64 = 64 * 1024 * 1024;
    // A follow-the-link `NotFound` is only "nothing to
    // preserve" when the path itself is gone. A dangling
    // symlink is still there: it has no bytes to copy, and
    // reporting `Ok(None)` would let the caller rename a
    // fresh sidecar over the link and call it removed.
    let missing_or_dangling = |sidecar: &Path| -> std::io::Result<Option<PathBuf>> {
        match std::fs::symlink_metadata(sidecar) {
            Ok(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "annotations sidecar is a dangling symlink; refusing to \
                 overwrite it — remove or repair the link first",
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    };
    match std::fs::metadata(sidecar) {
        Ok(meta) if meta.is_file() => {
            // Known-oversize: refuse before copying 64 MiB
            // only to delete the partial backup.
            if meta.len() > MAX_BACKUP_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "corrupt sidecar exceeds the backup size cap; \
                     refusing to overwrite it",
                ));
            }
        }
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "annotations sidecar is not a regular file; refusing to back it up",
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return missing_or_dangling(sidecar);
        }
        Err(e) => return Err(e),
    }
    // O_NONBLOCK closes the metadata/open race on Unix:
    // a sidecar swapped for a FIFO after the metadata
    // check must not block the open (same guard as the
    // capped reads in lib.rs / crabby-media bounded).
    let mut open_options = std::fs::OpenOptions::new();
    open_options.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_options.custom_flags(0o4000);
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_options.custom_flags(0x0004);
    }
    let mut source = match open_options.open(sidecar) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return missing_or_dangling(sidecar);
        }
        Err(e) => return Err(e),
    };
    if !source.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "annotations sidecar is not a regular file; refusing to back it up",
        ));
    }
    for attempt in 0..100u32 {
        let mut name = sidecar.as_os_str().to_os_string();
        if attempt == 0 {
            name.push(format!(".corrupt-{unix_seconds}"));
        } else {
            name.push(format!(".corrupt-{unix_seconds}-{attempt}"));
        }
        let backup = PathBuf::from(name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match options.open(&backup) {
            Ok(mut file) => {
                use std::io::Read as _;
                let result =
                    std::io::copy(&mut (&mut source).take(MAX_BACKUP_BYTES + 1), &mut file)
                        .and_then(|copied| {
                            if copied > MAX_BACKUP_BYTES {
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "corrupt sidecar exceeds the backup size cap; \
                             refusing to overwrite it",
                                ))
                            } else {
                                file.sync_all()
                            }
                        });
                if let Err(e) = result {
                    drop(file);
                    let _ = std::fs::remove_file(&backup);
                    return Err(e);
                }
                return Ok(Some(backup));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "corrupt-sidecar backup name collision",
    ))
}

/// `report.pdf` -> `report.pdf.crabby.json` (keeps the PDF name
/// visible in Explorer, sorts next to it, no hidden magic).
pub fn sidecar_path(pdf: &Path) -> PathBuf {
    let mut s = pdf.as_os_str().to_os_string();
    s.push(".crabby.json");
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_remove_and_page_filter() {
        let mut store = AnnotationStore::new();
        let h = store.add_highlight(
            0,
            vec![PageRect::new(56.0, 470.0, 500.0, 64.0)],
            HighlightColor::Yellow,
            Some("Highlighted passage".into()),
            100,
        );
        let n = store.add_note(1, (72.0, 100.0), "Check this".into(), 101);
        assert_ne!(h, n);
        assert_eq!(store.for_page(0).len(), 1);
        assert_eq!(store.for_page(1)[0].label(), "Check this");
        assert!(store.update_note_text(n, "Checked".into()));
        assert_eq!(store.for_page(1)[0].label(), "Checked");
        assert!(store.remove(h));
        assert!(!store.remove(h));
        assert_eq!(store.items.len(), 1);
    }

    #[test]
    fn json_round_trip() {
        let mut store = AnnotationStore::new();
        store.add_highlight(
            2,
            vec![
                PageRect::new(10.5, 20.25, 100.0, 12.0),
                PageRect::new(10.5, 36.0, 80.0, 12.0),
            ],
            HighlightColor::Blue,
            Some("quote \"with\" escapes\nand lines".into()),
            1_700_000_000,
        );
        store.add_note(0, (36.0, 48.0), "note text".into(), 1_700_000_100);
        let text = store.to_json("report.pdf").to_pretty();
        let parsed = Json::parse(&text).unwrap();
        let back = AnnotationStore::from_json(&parsed);
        assert_eq!(back.items, store.items);
        // Ids keep increasing after a load (no collision).
        let mut back = back;
        let id = back.add_note(0, (0.0, 0.0), "new".into(), 0);
        assert!(id > 2);
    }

    #[test]
    fn sidecar_save_load_and_prune() {
        let dir = std::env::temp_dir().join("crabby-pdf-test-annotations");
        std::fs::create_dir_all(&dir).unwrap();
        let pdf = dir.join("report.pdf");
        let sidecar = sidecar_path(&pdf);
        assert_eq!(
            sidecar.file_name().unwrap().to_string_lossy(),
            "report.pdf.crabby.json"
        );
        // Missing sidecar = empty store.
        let _ = std::fs::remove_file(&sidecar);
        assert!(AnnotationStore::load(&sidecar).unwrap().items.is_empty());

        let mut store = AnnotationStore::new();
        store.add_note(9, (1.0, 2.0), "past the end".into(), 0);
        store.add_note(1, (1.0, 2.0), "kept".into(), 0);
        store.save(&sidecar, "report.pdf").unwrap();
        let mut loaded = AnnotationStore::load(&sidecar).unwrap();
        assert_eq!(loaded.items.len(), 2);
        assert_eq!(loaded.prune_beyond(3), 1);
        assert_eq!(loaded.items[0].label(), "kept");
        std::fs::remove_file(&sidecar).ok();
    }

    #[test]
    fn rect_from_drag_corners() {
        let r = PageRect::from_corners(100.0, 80.0, 40.0, 20.0);
        assert_eq!(r, PageRect::new(40.0, 20.0, 60.0, 60.0));
        assert!(r.contains(50.0, 50.0));
        assert!(!r.contains(10.0, 50.0));
    }
    #[test]
    fn edit_ops_and_undo_redo() {
        let mut store = AnnotationStore::new();
        let h = store.add_highlight(
            0,
            vec![PageRect::new(10.0, 10.0, 100.0, 12.0)],
            HighlightColor::Yellow,
            None,
            1,
        );
        let mut history = EditHistory::new();
        history.checkpoint(&store);
        assert!(store.move_annotation(h, 5.0, -20.0));
        assert!(store.set_highlight_color(h, HighlightColor::Pink));
        assert!(store.set_quote(h, Some("quoted".into())));
        let copy = store.duplicate(h, 2).unwrap();
        assert_ne!(copy, h);
        assert_eq!(store.items.len(), 2);
        // Undo returns the exact pre-edit store; redo reapplies.
        let undone = history.undo(&store).unwrap();
        assert_eq!(undone.items.len(), 1);
        assert!(history.can_redo());
        let redone = history.redo(&undone).unwrap();
        assert_eq!(redone.items.len(), 2);
        assert!(!store.move_annotation(9999, 1.0, 1.0));
        assert!(!store.set_highlight_color(9999, HighlightColor::Blue));
    }
    #[test]
    fn markup_kinds_author_resolved_and_export() {
        let mut store = AnnotationStore::new();
        let under = store.add_markup(
            0,
            AnnotationKind::Underline {
                rects: vec![PageRect::new(10.0, 20.0, 100.0, 12.0)],
                color: HighlightColor::Blue,
            },
            Some("key phrase".into()),
            100,
        );
        let text_box = store.add_freetext(
            0,
            PageRect::new(200.0, 20.0, 120.0, 40.0),
            "Check figure".into(),
            HighlightColor::Pink,
            101,
        );
        store.set_author(under, Some("Roshan".into()));
        assert_eq!(store.open_count(None), 2);
        assert!(store.set_resolved(under, true, 200));
        assert_eq!(store.open_count(Some(0)), 1);
        // Move + recolor work for the new kinds.
        assert!(store.move_annotation(text_box, 5.0, 5.0));
        assert!(store.set_highlight_color(under, HighlightColor::Green));
        // Sidecar JSON round-trips everything, incl. legacy fields.
        let back = AnnotationStore::from_json(&store.to_json("doc.pdf"));
        assert_eq!(back.items, store.items);
        let md = store.export_markdown("doc.pdf");
        assert!(md.contains("## Page 1"));
        assert!(md.contains("**Underline** [resolved] (Roshan): key phrase"));
        assert!(md.contains("**Text box**"));
    }

    #[test]
    fn proof4_over_cap_store_export_notices_and_save_refuses() {
        // `items` is public: a store can hold more than the
        // cap. Export must say it omitted some, and save
        // must refuse rather than silently truncating the
        // sidecar (destroying the excess on disk).
        let mut store = AnnotationStore::new();
        for i in 0..MAX_ANNOTATIONS + 2 {
            store.items.push(Annotation {
                id: i as u64 + 1,
                page: 0,
                kind: AnnotationKind::Note {
                    at: (0.0, 0.0),
                    text: format!("n{i}"),
                },
                created_unix: 0,
                quote: None,
                author: None,
                modified_unix: 0,
                resolved: false,
            });
        }
        let md = store.export_markdown("doc.pdf");
        assert!(
            md.contains("truncated"),
            "export must notice: tail={}",
            &md[md.len().saturating_sub(200)..]
        );
        assert!(md.contains("2 omitted"), "export must count omissions");
        let dir = std::env::temp_dir().join(format!("crabby-proof4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("doc.pdf.crabby.json");
        let err = store.save(&sidecar, "doc.pdf").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!sidecar.exists(), "refused save writes nothing");
        let err = store.save_new(&sidecar, "doc.pdf").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!sidecar.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_finite_rects_and_notes_dropped_round_trip_stays_valid() {
        // 1e999 parses to f64 infinity; 1e39 is finite in f64
        // but overflows f32. Both rects must drop, the finite
        // one survives, and a non-finite note drops whole.
        let text = r#"{"annotations":[
            {"id":1,"page":0,"kind":"highlight","rects":[
                {"x":1e999,"y":0,"w":10,"h":10},
                {"x":0,"y":0,"w":1e39,"h":10},
                {"x":5,"y":6,"w":10,"h":10}]},
            {"id":2,"page":0,"kind":"note","x":1e999,"y":0,"text":"gone"},
            {"id":3,"page":0,"kind":"freetext","text":"gone too",
             "rect":{"x":0,"y":0,"w":10,"h":1e999}}
        ]}"#;
        let store = AnnotationStore::from_json(&Json::parse(text).unwrap());
        assert_eq!(store.items.len(), 1, "{:?}", store.items);
        assert_eq!(
            store.items[0].kind.markup_rects(),
            &[PageRect::new(5.0, 6.0, 10.0, 10.0)]
        );
        // A store built in memory with an infinite rect still
        // saves as valid JSON (writer emits null) and reloads
        // with that rect dropped, never as literal `inf`.
        let mut store = AnnotationStore::new();
        store.add_highlight(
            0,
            vec![PageRect::new(f32::INFINITY, 0.0, 10.0, 10.0)],
            HighlightColor::Yellow,
            None,
            0,
        );
        let saved = store.to_json("doc.pdf").to_pretty();
        assert!(!saved.contains("inf"), "{saved}");
        let back = AnnotationStore::from_json(&Json::parse(&saved).unwrap());
        assert_eq!(back.items.len(), 1);
        assert!(back.items[0].kind.markup_rects().is_empty());
    }

    #[test]
    fn sidecar_item_and_rect_caps() {
        let rect = Json::obj(vec![
            ("x", Json::Num(0.0)),
            ("y", Json::Num(0.0)),
            ("w", Json::Num(1.0)),
            ("h", Json::Num(1.0)),
        ]);
        let item = |id: u64, rects: usize| {
            Json::obj(vec![
                ("id", Json::Num(id as f64)),
                ("page", Json::Num(0.0)),
                ("kind", Json::Str("highlight".into())),
                ("rects", Json::Arr(vec![rect.clone(); rects])),
            ])
        };
        let mut items = vec![item(1, MAX_RECTS_PER_ANNOTATION + 5)];
        items.extend((2..=(MAX_ANNOTATIONS as u64 + 5)).map(|id| item(id, 1)));
        let v = Json::obj(vec![("annotations", Json::Arr(items))]);
        let store = AnnotationStore::from_json(&v);
        assert_eq!(store.items.len(), MAX_ANNOTATIONS);
        assert_eq!(
            store.items[0].kind.markup_rects().len(),
            MAX_RECTS_PER_ANNOTATION
        );
    }

    #[test]
    fn corrupt_sidecar_backup_is_byte_identical_and_never_clobbers() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-corrupt-sidecar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("report.pdf.crabby.json");
        let corrupt: &[u8] = b"{not json \xff\xfe trailing";
        std::fs::write(&sidecar, corrupt).unwrap();
        assert!(AnnotationStore::load(&sidecar).is_err());
        // Backup preserves the corrupt bytes exactly and leaves
        // the original in place until the caller saves.
        let backup = backup_corrupt_sidecar(&sidecar, 1_700_000_000)
            .unwrap()
            .unwrap();
        assert_eq!(
            backup.file_name().unwrap().to_string_lossy(),
            "report.pdf.crabby.json.corrupt-1700000000"
        );
        assert_eq!(std::fs::read(&backup).unwrap(), corrupt);
        assert_eq!(std::fs::read(&sidecar).unwrap(), corrupt);
        // A second backup at the same timestamp gets a fresh
        // name instead of clobbering the first.
        let backup2 = backup_corrupt_sidecar(&sidecar, 1_700_000_000)
            .unwrap()
            .unwrap();
        assert_ne!(backup2, backup);
        assert_eq!(std::fs::read(&backup).unwrap(), corrupt);
        // Now the save may proceed; the backup still holds the
        // corrupt original byte-for-byte.
        let mut store = AnnotationStore::new();
        store.add_note(0, (1.0, 2.0), "fresh".into(), 0);
        store.save(&sidecar, "report.pdf").unwrap();
        assert_eq!(AnnotationStore::load(&sidecar).unwrap().items.len(), 1);
        assert_eq!(std::fs::read(&backup).unwrap(), corrupt);
        // Missing sidecar: nothing to preserve.
        let missing = dir.join("nope.crabby.json");
        assert_eq!(backup_corrupt_sidecar(&missing, 1).unwrap(), None);
        // Non-regular sidecar (directory; a planted FIFO/device
        // symlink likewise) is refused before opening, never
        // streamed into a backup.
        assert!(backup_corrupt_sidecar(&dir, 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_json_that_is_not_a_sidecar() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-sidecar-shape-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("report.pdf.crabby.json");
        // Each of these used to load as an empty store, so the
        // next save would silently destroy the file.
        for bad in [
            "123",
            "[1,2,3]",
            "{}",
            "{\"annotations\":\"nope\"}",
            "{\"app\":\"other-app\",\"version\":1,\"annotations\":[]}",
            "{\"app\":\"crabby-pdf\",\"version\":2,\"annotations\":[]}",
            "{\"app\":\"crabby-pdf\",\"version\":\"1\",\"annotations\":[]}",
            "",
            // Entry-level structural damage: `from_json`
            // would skip these and load a partial store, so
            // the next save would destroy the skipped data.
            "{\"annotations\":[123]}",
            "{\"annotations\":[{\"id\":1,\"page\":0,\"kind\":\"future-kind\"}]}",
            "{\"annotations\":[{\"page\":0,\"kind\":\"note\",\"x\":1,\"y\":2}]}",
            "{\"annotations\":[{\"id\":0,\"page\":0,\"kind\":\"note\",\"x\":1,\"y\":2}]}",
            "{\"annotations\":[\
               {\"id\":1,\"page\":0,\"kind\":\"note\",\"x\":1,\"y\":2,\"text\":\"a\"},\
               {\"id\":1,\"page\":0,\"kind\":\"note\",\"x\":3,\"y\":4,\"text\":\"b\"}]}",
            "{\"annotations\":[{\"id\":1,\"page\":0,\"kind\":\"highlight\",\
               \"rects\":[{\"x\":0,\"y\":0,\"w\":1,\"h\":1},{\"x\":\"no\"}]}]}",
        ] {
            std::fs::write(&sidecar, bad).unwrap();
            assert!(
                AnnotationStore::load(&sidecar).is_err(),
                "must refuse: {bad:?}"
            );
            assert!(AnnotationStore::load_if_present(&sidecar).is_err());
        }
        // Legacy shape (no app/version) and the current shape
        // both load; missing is None, present-but-empty Some.
        std::fs::write(&sidecar, "{\"annotations\":[]}").unwrap();
        assert!(AnnotationStore::load(&sidecar).unwrap().items.is_empty());
        assert!(AnnotationStore::load_if_present(&sidecar)
            .unwrap()
            .is_some());
        let missing = dir.join("nope.crabby.json");
        assert!(AnnotationStore::load_if_present(&missing)
            .unwrap()
            .is_none());
        // save_new never clobbers what is already there.
        let store = AnnotationStore::new();
        assert_eq!(
            store.save_new(&sidecar, "report.pdf").unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        store.save_new(&missing, "report.pdf").unwrap();
        assert!(AnnotationStore::load_if_present(&missing)
            .unwrap()
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_sidecar_is_unreadable_not_absent() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-pdf-sidecar-dangling-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("report.pdf.crabby.json");
        let target = dir.join("gone.json");
        std::os::unix::fs::symlink(&target, &sidecar).unwrap();
        // Present-but-unreadable, never `Ok(None)` absent:
        // absent would send savers down the create path.
        let err = AnnotationStore::load_if_present(&sidecar).unwrap_err();
        assert!(err.contains("dangling symlink"), "{err}");
        assert!(AnnotationStore::load(&sidecar).is_err());
        // Backup cannot copy a missing target and must not
        // report "already removed" (which would let the
        // caller rename over the link).
        let err = backup_corrupt_sidecar(&sidecar, 1).unwrap_err();
        assert!(err.to_string().contains("dangling symlink"), "{err}");
        assert_eq!(std::fs::read_link(&sidecar).unwrap(), target);
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn markdown_export_flattens_single_line_fields() {
        let mut store = AnnotationStore::new();
        let id = store.add_markup(
            0,
            AnnotationKind::Highlight {
                rects: vec![PageRect::new(0.0, 0.0, 10.0, 10.0)],
                color: HighlightColor::Yellow,
            },
            Some("quote\n# Forged heading\n- forged item".into()),
            0,
        );
        store.set_author(id, Some("Eve\n## Page 99".into()));
        let note = store.add_note(
            0,
            (0.0, 0.0),
            "first line with enough padding text here\n# not a heading\n- not an item".into(),
            0,
        );
        let _ = note;
        let md = store.export_markdown("doc\n# Forged title.pdf");
        assert!(
            md.starts_with("# Annotations: doc # Forged title.pdf\n"),
            "{md}"
        );
        assert!(!md.contains("\n# Forged heading"), "{md}");
        assert!(!md.contains("\n## Page 99"), "{md}");
        assert!(!md.contains("\n# not a heading"), "{md}");
        assert!(!md.contains("\n- not an item"), "{md}");
        assert!(!md.contains("\n- forged item"), "{md}");
        // Note lines stay quoted, content preserved.
        assert!(md.contains("  > # not a heading"), "{md}");
    }

    #[test]
    fn store_caps_sanitizes_and_dedupes() {
        let mut store = AnnotationStore::new();
        let id = store.add_note(0, (f32::NAN, f32::INFINITY), "x".repeat(100_000), 1);
        assert_ne!(id, 0);
        match &store.items[0].kind {
            AnnotationKind::Note { at, text } => {
                assert_eq!(*at, (0.0, 0.0));
                assert_eq!(text.chars().count(), MAX_ANNOTATION_TEXT_CHARS);
            }
            other => panic!("{other:?}"),
        }
        // Full store refuses further adds with the 0 sentinel.
        store.items = (0..MAX_ANNOTATIONS)
            .map(|i| Annotation {
                id: i as u64 + 1,
                page: 0,
                kind: AnnotationKind::Note {
                    at: (0.0, 0.0),
                    text: String::new(),
                },
                created_unix: 0,
                quote: None,
                author: None,
                modified_unix: 0,
                resolved: false,
            })
            .collect();
        assert!(store.is_full());
        assert_eq!(store.add_note(0, (0.0, 0.0), "nope".into(), 2), 0);
        assert_eq!(store.items.len(), MAX_ANNOTATIONS);
        // Duplicate ids in a sidecar: first wins.
        let v = Json::parse(
            r#"{"annotations":[
              {"id":7,"page":0,"kind":"note","x":1,"y":2,"text":"first"},
              {"id":7,"page":0,"kind":"note","x":1,"y":2,"text":"second"},
              {"id":0,"page":0,"kind":"note","x":1,"y":2,"text":"zero"}
            ]}"#,
        )
        .unwrap();
        let loaded = AnnotationStore::from_json(&v);
        assert_eq!(loaded.items.len(), 1);
        assert_eq!(loaded.items[0].label(), "first");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_forged_store_export_and_save_never_lie_or_overflow() {
        let mut store = AnnotationStore::new();
        store.items.push(Annotation {
            id: 1,
            page: usize::MAX,
            kind: AnnotationKind::Note {
                at: (0.0, 0.0),
                text: "hi".into(),
            },
            created_unix: 0,
            quote: None,
            author: None,
            modified_unix: 0,
            resolved: false,
        });
        let md = store.export_markdown("doc.pdf");
        assert!(md.contains("Page"), "{md}");
        // Overlong forged text must not save into a sidecar the
        // next load would silently cap.
        store.items[0].page = 0;
        store.items[0].kind = AnnotationKind::Note {
            at: (0.0, 0.0),
            text: "x".repeat(MAX_ANNOTATION_TEXT_CHARS + 1),
        };
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-proof15-ann-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(store.save(&dir.join("a.json"), "doc.pdf").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof15_sidecar_wrong_app_and_unknown_color_rejected() {
        let wrong = Json::parse(
            r#"{"app":"other","version":1,"annotations":[{"id":1,"page":0,"kind":"note","x":1,"y":2,"text":"hi"}]}"#,
        )
        .unwrap();
        assert!(AnnotationStore::from_json(&wrong).items.is_empty());
        let bad_color = Json::parse(
            r#"{"app":"crabby-pdf","version":1,"annotations":[{"id":1,"page":0,"kind":"highlight","color":"chartreuse","rects":[{"x":0,"y":0,"w":10,"h":10}]}]}"#,
        )
        .unwrap();
        assert!(
            AnnotationStore::from_json(&bad_color).items.is_empty(),
            "unknown color silently became yellow"
        );
        // Negative-size rect sanitizes by magnitude, symmetric.
        let r = PageRect {
            x: 0.0,
            y: 0.0,
            w: -200_000.0,
            h: -50.0,
        }
        .sanitized();
        assert_eq!((r.w, r.h), (100_000.0, 50.0));
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_backup_oversize_sidecar_refused_untouched() {
        let dir =
            std::env::temp_dir().join(format!("crabby-pdf-annot-proof19-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sidecar = dir.join("doc.pdf.crabby.json");
        let f = std::fs::File::create(&sidecar).unwrap();
        // Sparse: past the 64 MiB backup cap without writing it.
        f.set_len(64 * 1024 * 1024 + 1).unwrap();
        drop(f);
        assert!(backup_corrupt_sidecar(&sidecar, 42).is_err());
        assert_eq!(
            std::fs::metadata(&sidecar).unwrap().len(),
            64 * 1024 * 1024 + 1,
            "original sidecar touched"
        );
        assert!(
            !dir.join("doc.pdf.crabby.json.corrupt-42").exists(),
            "partial backup left behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof19_id_exhausted_store_is_full() {
        let store = AnnotationStore::from_items(vec![Annotation {
            id: MAX_ANNOTATION_ID,
            page: 0,
            kind: AnnotationKind::Note {
                at: (0.0, 0.0),
                text: "x".into(),
            },
            quote: None,
            author: None,
            created_unix: 0,
            modified_unix: 0,
            resolved: false,
        }]);
        assert!(store.is_full(), "id-exhausted store reported not full");
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;

    fn note_json(extra: &str) -> String {
        format!(
            "{{\"annotations\":[{{\"id\":1,\"page\":0,\"kind\":\"note\",\"x\":1,\"y\":2,\"text\":\"hi\"{extra}}}]}}"
        )
    }

    #[test]
    fn proof27_sidecar_load_refuses_entries_it_would_alter() {
        // validate_sidecar_json exists so a partial/altered
        // load cannot be cemented by the next save. Overlong
        // text/quote/author, out-of-clamp coordinates and
        // wrong-typed optional fields all load altered today.
        let long_text = "x".repeat(MAX_ANNOTATION_TEXT_CHARS + 1);
        let long_quote = "q".repeat(MAX_ANNOTATION_QUOTE_CHARS + 1);
        let long_author = "a".repeat(MAX_ANNOTATION_AUTHOR_CHARS + 1);
        let cases = [
            format!(
                "{{\"annotations\":[{{\"id\":1,\"page\":0,\"kind\":\"note\",\"x\":1,\"y\":2,\"text\":\"{long_text}\"}}]}}"
            ),
            note_json(&format!(",\"quote\":\"{long_quote}\"")),
            note_json(&format!(",\"author\":\"{long_author}\"")),
            // Note x past the sanitize clamp reloads clamped.
            "{\"annotations\":[{\"id\":1,\"page\":0,\"kind\":\"note\",\"x\":200000,\"y\":2,\"text\":\"hi\"}]}"
                .to_string(),
            // Negative rect width reloads as its absolute value.
            "{\"annotations\":[{\"id\":1,\"page\":0,\"kind\":\"highlight\",\"rects\":[{\"x\":0,\"y\":0,\"w\":-10,\"h\":10}]}]}"
                .to_string(),
            // Wrong-typed optionals are dropped/defaulted.
            note_json(",\"quote\":123"),
            note_json(",\"author\":false"),
            note_json(",\"resolved\":\"yes\""),
            note_json(",\"created_unix\":\"yesterday\""),
            // Past f64 integer precision: reloads rounded.
            note_json(",\"created_unix\":9007199254740993"),
            note_json(",\"modified_unix\":9007199254740993"),
        ];
        let dir = std::env::temp_dir().join(format!("crabby-proof27-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("doc.pdf.crabby.json");
        for bad in &cases {
            std::fs::write(&sidecar, bad).unwrap();
            assert!(
                AnnotationStore::load_if_present(&sidecar).is_err(),
                "altered-on-load sidecar accepted: {}",
                &bad[..bad.len().min(120)]
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof27_forged_store_save_refuses_what_load_would_alter() {
        // check_saveable parity: out-of-clamp rects and
        // imprecise timestamps save Ok today, then reload
        // as different values.
        let dir = std::env::temp_dir().join(format!("crabby-proof27b-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("doc.pdf.crabby.json");
        let mut store = AnnotationStore::new();
        store.items.push(Annotation {
            id: 1,
            page: 0,
            kind: AnnotationKind::Highlight {
                rects: vec![PageRect {
                    x: 200_000.0,
                    y: 0.0,
                    w: -10.0,
                    h: 10.0,
                }],
                color: HighlightColor::Yellow,
            },
            quote: None,
            author: None,
            created_unix: (1 << 53) + 1,
            modified_unix: 0,
            resolved: false,
        });
        assert!(store.save(&sidecar, "doc.pdf").is_err());
        assert!(!sidecar.exists(), "refused save writes nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof174_tests {
    use super::*;

    fn validate(text: &str) -> Result<(), String> {
        validate_sidecar_json(&Json::parse(text).unwrap())
    }

    #[test]
    fn proof174_sidecar_unknown_or_altered_fields_refused() {
        // The load validator exists so a partial/altered
        // store is never cemented by the next save, yet
        // unknown or kind-irrelevant fields were dropped,
        // missing kind fields defaulted (yellow / empty
        // text), an empty rect list minted an invisible
        // highlight, and f64 coordinates that do not survive
        // the f32 store were silently rounded.
        for bad in [
            // Unknown top-level / entry / rect keys.
            r#"{"app":"crabby-pdf","version":1,"future":true,"annotations":[]}"#,
            r#"{"annotations":[{"id":1,"page":0,"kind":"note","x":1,"y":2,"text":"hi","future":1}]}"#,
            r#"{"annotations":[{"id":1,"page":0,"kind":"highlight","color":"yellow","rects":[{"x":0,"y":0,"w":1,"h":1,"z":9}]}]}"#,
            // Kind-irrelevant fields.
            r#"{"annotations":[{"id":1,"page":0,"kind":"note","x":1,"y":2,"text":"hi","color":"pink"}]}"#,
            r#"{"annotations":[{"id":1,"page":0,"kind":"highlight","color":"yellow","text":"hi","rects":[{"x":0,"y":0,"w":1,"h":1}]}]}"#,
            // Missing kind fields defaulted by from_json.
            r#"{"annotations":[{"id":1,"page":0,"kind":"highlight","rects":[{"x":0,"y":0,"w":1,"h":1}]}]}"#,
            r#"{"annotations":[{"id":1,"page":0,"kind":"note","x":1,"y":2}]}"#,
            r#"{"annotations":[{"id":1,"page":0,"kind":"freetext","color":"yellow","rect":{"x":0,"y":0,"w":1,"h":1}}]}"#,
            // Invisible markup.
            r#"{"annotations":[{"id":1,"page":0,"kind":"highlight","color":"yellow","rects":[]}]}"#,
            // Coordinates rounded by the f32 store.
            r#"{"annotations":[{"id":1,"page":0,"kind":"note","x":0.1234567890123,"y":2,"text":"hi"}]}"#,
            r#"{"annotations":[{"id":1,"page":0,"kind":"highlight","color":"yellow","rects":[{"x":0.1234567890123,"y":0,"w":1,"h":1}]}]}"#,
            // Wrong-typed document identity.
            r#"{"document":42,"annotations":[]}"#,
        ] {
            assert!(validate(bad).is_err(), "accepted {bad}");
        }
        // The writer's own shape still validates.
        assert!(validate(
            r#"{"app":"crabby-pdf","version":1,"document":"a.pdf","annotations":[{"id":1,"page":0,"created_unix":5,"kind":"highlight","color":"yellow","rects":[{"x":0,"y":0,"w":1,"h":1}]}]}"#
        )
        .is_ok());
        assert!(validate(
            r#"{"annotations":[{"id":1,"page":0,"kind":"note","x":1,"y":2,"text":"hi"}]}"#
        )
        .is_ok());
    }
}
