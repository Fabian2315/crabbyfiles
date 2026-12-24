//! Crabby Writer document model: blocks of paragraphs (styled
//! runs) and tables, with undo/redo, find/replace and honest
//! plain-text / Markdown-subset / own-format (`CRABDOC 1`) IO.
//! OOXML/ODF import lives in `crate::import`; `.docx`/`.odt`
//! writing lives in `crate::export` (see crate `GAPS.md`).

use crate::{
    esc, own_color, own_count, own_decimal, own_flag, own_line_ok, own_seal, own_unseal,
    split_fields,
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CharStyle {
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strike: bool,
    /// Point size (logical; renderer scales to px).
    pub size_pt: f32,
    /// 0xRRGGBB, or `None` for theme ink.
    pub color: Option<u32>,
}

impl Default for CharStyle {
    fn default() -> Self {
        Self {
            bold: false,
            italic: false,
            underline: false,
            strike: false,
            size_pt: 11.0,
            color: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Run {
    pub text: String,
    pub style: CharStyle,
}

impl Run {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            style: CharStyle::default(),
        }
    }
    pub fn styled(text: impl Into<String>, style: CharStyle) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }
    pub fn bold(text: impl Into<String>) -> Self {
        Self::styled(
            text,
            CharStyle {
                bold: true,
                ..Default::default()
            },
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParaStyle {
    Normal,
    Title,
    Heading1,
    Heading2,
    Heading3,
    Quote,
    Caption,
}

impl ParaStyle {
    pub fn name(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Title => "Title",
            Self::Heading1 => "Heading 1",
            Self::Heading2 => "Heading 2",
            Self::Heading3 => "Heading 3",
            Self::Quote => "Quote",
            Self::Caption => "Caption",
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "Normal" => Self::Normal,
            "Title" => Self::Title,
            "Heading1" | "Heading 1" => Self::Heading1,
            "Heading2" | "Heading 2" => Self::Heading2,
            "Heading3" | "Heading 3" => Self::Heading3,
            "Quote" => Self::Quote,
            "Caption" => Self::Caption,
            _ => return None,
        })
    }
    /// Default point size / boldness the style implies.
    pub fn defaults(self) -> (f32, bool) {
        match self {
            Self::Title => (26.0, true),
            Self::Heading1 => (17.0, true),
            Self::Heading2 => (14.0, true),
            Self::Heading3 => (12.0, true),
            Self::Normal | Self::Quote => (11.0, false),
            Self::Caption => (9.5, false),
        }
    }
    pub const ALL: [ParaStyle; 7] = [
        Self::Normal,
        Self::Title,
        Self::Heading1,
        Self::Heading2,
        Self::Heading3,
        Self::Quote,
        Self::Caption,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Left,
    Center,
    Right,
    Justify,
}

impl Align {
    pub fn name(self) -> &'static str {
        match self {
            Self::Left => "Left",
            Self::Center => "Center",
            Self::Right => "Right",
            Self::Justify => "Justify",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    None,
    Bullet,
    Numbered,
}

/// Live field carried by a paragraph (Leap-30). The
/// paragraph's runs hold the cached rendering, so plain-text,
/// Markdown and .docx/.odt export show exactly what the last
/// refresh computed; [`Document::refresh_fields`] recomputes
/// the cache from the current headings / pagination. A field
/// paragraph is never itself a TOC entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    /// The "Contents" heading of a live TOC (excluded from
    /// TOC entries so refresh never lists itself).
    TocTitle,
    /// Cached TOC lines (one per heading up to `max_level`),
    /// dot leaders + model page numbers, newline-joined.
    Toc { max_level: u8 },
    /// Cached 1-based model page this paragraph sits on.
    PageNumber,
    /// Cached total model page count.
    NumPages,
}

impl FieldKind {
    pub fn code(self) -> String {
        match self {
            Self::TocTitle => "toc-title".into(),
            Self::Toc { max_level } => format!("toc:{max_level}"),
            Self::PageNumber => "page".into(),
            Self::NumPages => "numpages".into(),
        }
    }
    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "toc-title" => Some(Self::TocTitle),
            "page" => Some(Self::PageNumber),
            "numpages" => Some(Self::NumPages),
            _ => s
                .strip_prefix("toc:")
                .and_then(|v| v.parse::<u8>().ok())
                .filter(|v| (1..=3).contains(v))
                .map(|max_level| Self::Toc { max_level }),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::TocTitle => "Contents heading (live field)",
            Self::Toc { .. } => "Table of contents (live field)",
            Self::PageNumber => "Page number (live field)",
            Self::NumPages => "Page count (live field)",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Paragraph {
    pub runs: Vec<Run>,
    pub style: ParaStyle,
    pub align: Align,
    pub list: ListKind,
    /// List/indent level 0..=4.
    pub level: u8,
    pub space_after_pt: f32,
    /// Live field whose cached rendering is this paragraph's
    /// text (Leap-30); `None` for ordinary paragraphs.
    pub field: Option<FieldKind>,
}

impl Paragraph {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            runs: vec![Run::new(text)],
            style: ParaStyle::Normal,
            align: Align::Left,
            list: ListKind::None,
            level: 0,
            space_after_pt: 6.0,
            field: None,
        }
    }
    pub fn styled(text: impl Into<String>, style: ParaStyle) -> Self {
        let mut p = Self::new(text);
        p.style = style;
        p
    }
    pub fn from_runs(runs: Vec<Run>, style: ParaStyle) -> Self {
        Self {
            runs,
            style,
            align: Align::Left,
            list: ListKind::None,
            level: 0,
            space_after_pt: 6.0,
            field: None,
        }
    }
    pub fn text(&self) -> String {
        self.runs.iter().map(|r| r.text.as_str()).collect()
    }
    pub fn char_len(&self) -> usize {
        self.runs.iter().map(|r| r.text.chars().count()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.runs.iter().all(|r| r.text.is_empty())
    }
    /// Merge adjacent runs with identical styles; drop empty runs
    /// (keeping one empty run so the paragraph stays editable).
    pub fn normalize(&mut self) {
        let mut out: Vec<Run> = Vec::new();
        for run in self.runs.drain(..) {
            if run.text.is_empty() {
                continue;
            }
            match out.last_mut() {
                Some(last) if last.style == run.style => last.text.push_str(&run.text),
                _ => out.push(run),
            }
        }
        if out.is_empty() {
            out.push(Run::new(""));
        }
        self.runs = out;
    }
    /// Split runs at char offset `at` (0..=len). After the call a
    /// run boundary exists exactly at `at`; returns its run index.
    fn split_at(&mut self, at: usize) -> usize {
        let mut seen = 0usize;
        for i in 0..self.runs.len() {
            let len = self.runs[i].text.chars().count();
            if at == seen {
                return i;
            }
            if at < seen + len {
                let cut = at - seen;
                let text = self.runs[i].text.clone();
                let byte = text
                    .char_indices()
                    .nth(cut)
                    .map(|(b, _)| b)
                    .unwrap_or(text.len());
                let (a, b) = text.split_at(byte);
                let style = self.runs[i].style;
                self.runs[i].text = a.to_string();
                self.runs.insert(i + 1, Run::styled(b.to_string(), style));
                return i + 1;
            }
            seen += len;
        }
        self.runs.len()
    }
    /// Insert text at char offset, inheriting the style of the
    /// preceding character (or the following one at offset 0).
    pub fn insert_text(&mut self, at: usize, text: &str) {
        let at = at.min(self.char_len());
        let idx = self.split_at(at);
        let style = if idx > 0 {
            self.runs[idx - 1].style
        } else {
            self.runs.first().map(|r| r.style).unwrap_or_default()
        };
        self.runs.insert(idx, Run::styled(text.to_string(), style));
        self.normalize();
    }
    /// Delete chars `[start, end)`.
    pub fn delete_range(&mut self, start: usize, end: usize) {
        let (start, end) = (start.min(end), end.min(self.char_len()));
        if start >= end {
            return;
        }
        let lo = self.split_at(start);
        let hi = self.split_at(end);
        self.runs.drain(lo..hi);
        self.normalize();
    }
    /// Apply `f` to the style of every run overlapping `[start,end)`.
    pub fn style_range(&mut self, start: usize, end: usize, f: impl Fn(&mut CharStyle)) {
        let (start, end) = (start.min(end), end.min(self.char_len()));
        if start >= end {
            return;
        }
        let lo = self.split_at(start);
        let hi = self.split_at(end);
        for run in &mut self.runs[lo..hi] {
            f(&mut run.style);
        }
        self.normalize();
    }
    /// True when every non-empty run in `[start,end)` is bold.
    pub fn range_all_bold(&self, start: usize, end: usize) -> bool {
        let mut seen = 0usize;
        let mut any = false;
        for run in &self.runs {
            let len = run.text.chars().count();
            if seen + len > start && seen < end && len > 0 {
                any = true;
                if !run.style.bold {
                    return false;
                }
            }
            seen += len;
        }
        any
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    /// Row-major cell text. All rows are kept the same width.
    pub cells: Vec<Vec<String>>,
    pub header_row: bool,
    /// Repeat the header row at the top of every continuation
    /// page when the table splits (Leap-30 model pagination
    /// and print/PDF model). Only meaningful with
    /// `header_row`; the repeated row is drawn, never stored
    /// as a data row, and its height is reserved on each
    /// continuation page.
    pub repeat_header: bool,
    /// Relative column weights (same length as a row).
    pub col_weights: Vec<f32>,
}

impl Table {
    pub fn new(rows: usize, cols: usize) -> Self {
        Self {
            cells: vec![vec![String::new(); cols.max(1)]; rows.max(1)],
            header_row: true,
            repeat_header: true,
            col_weights: vec![1.0; cols.max(1)],
        }
    }
    pub fn rows(&self) -> usize {
        self.cells.len()
    }
    pub fn cols(&self) -> usize {
        self.cells.first().map(|r| r.len()).unwrap_or(0)
    }
    pub fn set(&mut self, r: usize, c: usize, text: impl Into<String>) -> bool {
        match self.cells.get_mut(r).and_then(|row| row.get_mut(c)) {
            Some(cell) => {
                *cell = text.into();
                true
            }
            None => false,
        }
    }
    pub fn get(&self, r: usize, c: usize) -> Option<&str> {
        self.cells
            .get(r)
            .and_then(|row| row.get(c))
            .map(|s| s.as_str())
    }
    pub fn add_row(&mut self) {
        self.cells.push(vec![String::new(); self.cols().max(1)]);
    }
    pub fn add_col(&mut self) {
        for row in &mut self.cells {
            row.push(String::new());
        }
        self.col_weights.push(1.0);
    }
    pub fn remove_row(&mut self, r: usize) -> bool {
        if r < self.cells.len() && self.cells.len() > 1 {
            self.cells.remove(r);
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Block {
    Para(Paragraph),
    Table(Table),
}

impl Block {
    pub fn plain_text(&self) -> String {
        match self {
            Block::Para(p) => p.text(),
            Block::Table(t) => t
                .cells
                .iter()
                .map(|row| row.join("\t"))
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }
}

const UNDO_CAP: usize = 100;

/// Leap-29 pagination geometry: US Letter with 1-inch margins
/// by default. Pagination is a deterministic model layout
/// (documented character-width estimates, greedy word wrap,
/// widow/orphan and heading keep-with-next rules, table rows
/// split across pages) — it is the layout TOC page numbers
/// and the Writer page count/thumbnails are computed from.
/// It is not a print renderer: a real font's metrics will
/// differ slightly, so page numbers are labelled as model
/// pagination wherever they surface.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageGeometry {
    pub text_width_pt: f32,
    pub text_height_pt: f32,
}

impl Default for PageGeometry {
    fn default() -> Self {
        // Letter 612x792pt, 72pt margins all round.
        Self {
            text_width_pt: 468.0,
            text_height_pt: 648.0,
        }
    }
}

/// One block's slice on one page (a paragraph or table that
/// splits across pages yields one span per page).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageSpan {
    pub block: usize,
    /// First line (paragraph) or row (table) of the block on
    /// this page, 0-based.
    pub first_line: usize,
    pub line_count: usize,
    /// Offset from the top of the text area, points.
    pub top_pt: f32,
    pub height_pt: f32,
    /// Table continuation page: a repeated header row is
    /// drawn above `first_line` and its height is included
    /// in `height_pt` (Leap-30). `line_count` counts data
    /// rows only, never the repeated header.
    pub repeated_header: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Pagination {
    pub geometry: PageGeometry,
    /// Spans per page, in order; always at least one page.
    pub pages: Vec<Vec<PageSpan>>,
    /// 1-based start page per block index.
    pub block_page: Vec<usize>,
}

impl Pagination {
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }
    pub fn page_of_block(&self, block: usize) -> usize {
        self.block_page.get(block).copied().unwrap_or(1)
    }
    /// First block starting on 1-based `page` (thumbnail jump).
    pub fn first_block_on_page(&self, page: usize) -> usize {
        self.pages
            .get(page.saturating_sub(1))
            .and_then(|spans| spans.first())
            .map(|span| span.block)
            .unwrap_or(0)
    }
}

/// Estimated advance width of `text` at `size_pt`. Factors are
/// average-glyph fractions of the point size (narrow/wide/
/// uppercase/digit classes); bold widens by 4%. This is the
/// documented model metric — deterministic across hosts,
/// unlike a platform font.
pub fn model_text_width_pt(text: &str, size_pt: f32, bold: bool) -> f32 {
    let mut units = 0.0f32;
    for ch in text.chars() {
        units += match ch {
            ' ' => 0.28,
            'i' | 'l' | 'j' | 't' | 'f' | '.' | ',' | ':' | ';' | '\'' | '!' | '|' | '(' | ')'
            | '[' | ']' => 0.30,
            'm' | 'w' | 'M' | 'W' => 0.85,
            'A'..='Z' => 0.68,
            '0'..='9' => 0.55,
            '-' => 0.36,
            _ => 0.50,
        };
    }
    units * size_pt * if bold { 1.04 } else { 1.0 }
}

/// Greedy word wrap under the model metric; a word wider than
/// the line is split by characters. Returns line texts.
fn model_wrap(text: &str, size_pt: f32, bold: bool, max_w: f32) -> Vec<String> {
    let max_w = max_w.max(size_pt);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in text.split(' ') {
        let candidate = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if model_text_width_pt(&candidate, size_pt, bold) <= max_w {
            line = candidate;
            continue;
        }
        if !line.is_empty() {
            lines.push(std::mem::take(&mut line));
        }
        if model_text_width_pt(word, size_pt, bold) <= max_w {
            line = word.to_string();
        } else {
            // Split an over-wide word by characters.
            let mut chunk = String::new();
            for ch in word.chars() {
                let next = format!("{chunk}{ch}");
                if model_text_width_pt(&next, size_pt, bold) > max_w && !chunk.is_empty() {
                    lines.push(std::mem::take(&mut chunk));
                    chunk = ch.to_string();
                } else {
                    chunk = next;
                }
            }
            line = chunk;
        }
    }
    lines.push(line);
    lines
}

/// Public model wrap (print/PDF model reuses the paginator's
/// exact line breaking).
pub fn model_wrap_public(text: &str, size_pt: f32, bold: bool, max_w: f32) -> Vec<String> {
    model_wrap(text, size_pt, bold, max_w)
}

/// One TOC line: indent, heading text, dot leaders to a
/// fixed column, page number. Long headings truncate the
/// leaders, never the page number.
fn toc_line(level: u8, text: &str, page: usize) -> String {
    let indent = "  ".repeat((level - 1) as usize);
    let page = page.to_string();
    let used = indent.chars().count() + text.chars().count() + 1 + page.chars().count();
    let dots = 72usize.saturating_sub(used).max(3);
    format!("{indent}{text} {} {page}", ".".repeat(dots))
}

/// Counts from [`Document::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DocumentStats {
    pub words: usize,
    pub chars: usize,
    pub chars_no_spaces: usize,
    pub sentences: usize,
    pub paragraphs: usize,
    pub headings: usize,
    pub titles: usize,
    pub list_items: usize,
    pub tables: usize,
    pub table_cells: usize,
    pub reading_minutes: usize,
    pub speaking_minutes: usize,
}

fn minutes_at_wpm(words: usize, wpm: usize) -> usize {
    if words == 0 {
        0
    } else {
        words.div_ceil(wpm).max(1)
    }
}

fn count_sentences(text: &str) -> usize {
    let chars: Vec<char> = text.chars().collect();
    let mut count = 0usize;
    let mut i = 0usize;
    let mut has_word = false;
    while i < chars.len() {
        let c = chars[i];
        if c.is_alphanumeric() {
            has_word = true;
        }
        if matches!(c, '.' | '!' | '?') {
            // Decimal points and ellipses are not boundaries
            // unless followed by space/end after the run.
            let mut j = i;
            while j < chars.len() && matches!(chars[j], '.' | '!' | '?') {
                j += 1;
            }
            let boundary = j >= chars.len() || chars[j].is_whitespace();
            let decimal = c == '.'
                && i > 0
                && chars[i - 1].is_ascii_digit()
                && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit());
            if boundary && !decimal && has_word {
                count += 1;
                has_word = false;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    if has_word {
        count += 1;
    }
    count
}

#[derive(Clone, Debug)]
pub struct Document {
    pub title: String,
    pub blocks: Vec<Block>,
    pub dirty: bool,
    undo: Vec<Vec<Block>>,
    redo: Vec<Vec<Block>>,
}

impl Default for Document {
    fn default() -> Self {
        Self::new("Untitled")
    }
}

impl Document {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            blocks: vec![Block::Para(Paragraph::new(""))],
            dirty: false,
            undo: Vec::new(),
            redo: Vec::new(),
        }
    }

    /// Snapshot before a mutation (callers inside this type do it;
    /// public so the UI can batch one gesture into one undo step).
    pub fn checkpoint(&mut self) {
        self.undo.push(self.blocks.clone());
        if self.undo.len() > UNDO_CAP {
            self.undo.remove(0);
        }
        self.redo.clear();
        self.dirty = true;
    }
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
    pub fn undo(&mut self) -> bool {
        match self.undo.pop() {
            Some(prev) => {
                self.redo.push(std::mem::replace(&mut self.blocks, prev));
                self.dirty = true;
                true
            }
            None => false,
        }
    }
    pub fn redo(&mut self) -> bool {
        match self.redo.pop() {
            Some(next) => {
                self.undo.push(std::mem::replace(&mut self.blocks, next));
                self.dirty = true;
                true
            }
            None => false,
        }
    }

    pub fn para_mut(&mut self, block: usize) -> Option<&mut Paragraph> {
        match self.blocks.get_mut(block) {
            Some(Block::Para(p)) => Some(p),
            _ => None,
        }
    }
    pub fn para(&self, block: usize) -> Option<&Paragraph> {
        match self.blocks.get(block) {
            Some(Block::Para(p)) => Some(p),
            _ => None,
        }
    }
    pub fn append_para(&mut self, p: Paragraph) {
        self.checkpoint();
        self.blocks.push(Block::Para(p));
    }
    pub fn insert_para(&mut self, at: usize, p: Paragraph) {
        self.checkpoint();
        self.blocks
            .insert(at.min(self.blocks.len()), Block::Para(p));
    }
    pub fn remove_block(&mut self, at: usize) -> bool {
        if at >= self.blocks.len() || self.blocks.len() <= 1 {
            return false;
        }
        self.checkpoint();
        self.blocks.remove(at);
        true
    }
    pub fn insert_table(&mut self, at: usize, table: Table) {
        self.checkpoint();
        self.blocks
            .insert(at.min(self.blocks.len()), Block::Table(table));
    }
    /// Insert text into paragraph block `block` at char offset.
    pub fn insert_text(&mut self, block: usize, at: usize, text: &str) -> bool {
        if self.para(block).is_none() || text.is_empty() {
            return false;
        }
        self.checkpoint();
        if let Some(p) = self.para_mut(block) {
            p.insert_text(at, text);
        }
        true
    }
    /// Split paragraph block at char offset into two paragraphs
    /// (Enter key). The tail keeps the paragraph style unless it
    /// was a heading/title, which falls back to Normal.
    pub fn split_para(&mut self, block: usize, at: usize) -> bool {
        let Some(p) = self.para(block).cloned() else {
            return false;
        };
        self.checkpoint();
        let mut head = p.clone();
        head.delete_range(at, p.char_len());
        let mut tail = p;
        tail.delete_range(0, at);
        if matches!(
            tail.style,
            ParaStyle::Title | ParaStyle::Heading1 | ParaStyle::Heading2 | ParaStyle::Heading3
        ) {
            tail.style = ParaStyle::Normal;
        }
        self.blocks[block] = Block::Para(head);
        self.blocks.insert(block + 1, Block::Para(tail));
        true
    }
    pub fn set_para_style(&mut self, block: usize, style: ParaStyle) -> bool {
        if self.para(block).is_none() {
            return false;
        }
        self.checkpoint();
        if let Some(p) = self.para_mut(block) {
            p.style = style;
        }
        true
    }
    pub fn set_align(&mut self, block: usize, align: Align) -> bool {
        if self.para(block).is_none() {
            return false;
        }
        self.checkpoint();
        if let Some(p) = self.para_mut(block) {
            p.align = align;
        }
        true
    }
    pub fn set_list(&mut self, block: usize, list: ListKind, level: u8) -> bool {
        if self.para(block).is_none() {
            return false;
        }
        self.checkpoint();
        if let Some(p) = self.para_mut(block) {
            p.list = list;
            p.level = level.min(4);
        }
        true
    }
    /// Toggle bold over a char range of one paragraph.
    pub fn toggle_bold(&mut self, block: usize, start: usize, end: usize) -> bool {
        let Some(p) = self.para(block) else {
            return false;
        };
        let target = !p.range_all_bold(start, end);
        self.checkpoint();
        if let Some(p) = self.para_mut(block) {
            p.style_range(start, end, |s| s.bold = target);
        }
        true
    }
    pub fn toggle_italic(&mut self, block: usize, start: usize, end: usize) -> bool {
        if self.para(block).is_none() {
            return false;
        }
        self.checkpoint();
        if let Some(p) = self.para_mut(block) {
            // Flip based on first overlapping run.
            let mut seen = 0usize;
            let mut cur = false;
            for run in &p.runs {
                let len = run.text.chars().count();
                if seen + len > start && seen < end {
                    cur = run.style.italic;
                    break;
                }
                seen += len;
            }
            p.style_range(start, end, |s| s.italic = !cur);
        }
        true
    }

    pub fn toggle_underline(&mut self, block: usize, start: usize, end: usize) -> bool {
        self.toggle_char_flag(block, start, end, |s| &mut s.underline)
    }
    pub fn toggle_strike(&mut self, block: usize, start: usize, end: usize) -> bool {
        self.toggle_char_flag(block, start, end, |s| &mut s.strike)
    }
    fn toggle_char_flag(
        &mut self,
        block: usize,
        start: usize,
        end: usize,
        flag: impl Fn(&mut CharStyle) -> &mut bool,
    ) -> bool {
        if self.para(block).is_none() || start >= end {
            return false;
        }
        self.checkpoint();
        if let Some(p) = self.para_mut(block) {
            // Flip based on first overlapping run, as italic does.
            let mut seen = 0usize;
            let mut cur = false;
            for run in &p.runs {
                let len = run.text.chars().count();
                if seen + len > start && seen < end {
                    let mut style = run.style;
                    cur = *flag(&mut style);
                    break;
                }
                seen += len;
            }
            p.style_range(start, end, |s| *flag(s) = !cur);
        }
        true
    }

    /// Display number for a numbered-list paragraph (1-based,
    /// restarting after any non-numbered block at same/lower level).
    pub fn list_number(&self, block: usize) -> Option<usize> {
        let p = self.para(block)?;
        if p.list != ListKind::Numbered {
            return None;
        }
        let mut n = 0usize;
        for b in &self.blocks[..=block] {
            match b {
                Block::Para(q) if q.list == ListKind::Numbered && q.level == p.level => n += 1,
                Block::Para(q) if q.list == ListKind::Numbered && q.level < p.level => {}
                _ => n = 0,
            }
        }
        Some(n.max(1))
    }

    pub fn plain_text(&self) -> String {
        self.blocks
            .iter()
            .map(|b| b.plain_text())
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub fn word_count(&self) -> usize {
        self.plain_text().split_whitespace().count()
    }
    pub fn char_count(&self) -> usize {
        self.plain_text().chars().filter(|c| *c != '\n').count()
    }
    pub fn headings(&self) -> Vec<(usize, ParaStyle, String)> {
        self.blocks
            .iter()
            .enumerate()
            .filter_map(|(i, b)| match b {
                Block::Para(p)
                    if matches!(
                        p.style,
                        ParaStyle::Title
                            | ParaStyle::Heading1
                            | ParaStyle::Heading2
                            | ParaStyle::Heading3
                    ) =>
                {
                    Some((i, p.style, p.text()))
                }
                _ => None,
            })
            .collect()
    }
    /// Table of contents entries from Heading 1-3 blocks:
    /// (block, level 1-3, text). Title is the document title,
    /// not a TOC entry; empty headings are skipped (they would
    /// render as blank TOC lines) but still counted in stats.
    pub fn table_of_contents(&self) -> Vec<(usize, u8, String)> {
        self.blocks
            .iter()
            .enumerate()
            .filter_map(|(i, b)| match b {
                Block::Para(p) => {
                    if p.field.is_some() {
                        return None;
                    }
                    let level = match p.style {
                        ParaStyle::Heading1 => 1,
                        ParaStyle::Heading2 => 2,
                        ParaStyle::Heading3 => 3,
                        _ => return None,
                    };
                    let text = p.text().trim().to_string();
                    if text.is_empty() {
                        None
                    } else {
                        Some((i, level, text))
                    }
                }
                Block::Table(_) => None,
            })
            .collect()
    }
    /// Paginate under the model layout (Leap-29). Paragraphs
    /// split across pages with widow/orphan control (a split
    /// keeps at least two lines on each side when possible;
    /// a short paragraph moves whole rather than stranding
    /// one line), headings keep with
    /// the next block's first lines, and tables split by row
    /// (a repeated header row is not modelled). Space before
    /// a heading is dropped at the top of a page.
    pub fn paginate(&self, geometry: PageGeometry) -> Pagination {
        // Per-block line/row heights and space-before.
        struct BlockLayout {
            line_heights: Vec<f32>,
            space_before: f32,
            space_after: f32,
            keep_with_next: bool,
            /// Repeated-header height for a splitting table
            /// (0 when the table does not repeat its header).
            repeat_header_h: f32,
        }
        let layouts: Vec<BlockLayout> = self
            .blocks
            .iter()
            .enumerate()
            .map(|(bi, block)| match block {
                Block::Para(para) => {
                    let (base_pt, style_bold) = para.style.defaults();
                    let indent = match para.list {
                        ListKind::None => 0.0,
                        _ => 20.0 + para.level as f32 * 14.0,
                    } + if para.style == ParaStyle::Quote {
                        14.0
                    } else {
                        0.0
                    };
                    // Wrap per run-size: use the largest run
                    // size/boldness as the paragraph metric so
                    // a styled run never under-counts lines.
                    let size_pt = para
                        .runs
                        .iter()
                        .map(|r| {
                            if r.style.size_pt == 11.0 {
                                base_pt
                            } else {
                                r.style.size_pt
                            }
                        })
                        .fold(base_pt, f32::max);
                    let bold = style_bold || para.runs.iter().any(|r| r.style.bold);
                    let line_count = if matches!(para.field, Some(FieldKind::Toc { .. })) {
                        // Cached TOC lines are pre-wrapped dot
                        // leaders: one model line each, however
                        // long the heading text is.
                        para.text().lines().count().max(1)
                    } else {
                        model_wrap(&para.text(), size_pt, bold, geometry.text_width_pt - indent)
                            .len()
                    };
                    BlockLayout {
                        line_heights: vec![size_pt * 1.24; line_count],
                        repeat_header_h: 0.0,
                        space_before: if bi == 0 {
                            0.0
                        } else {
                            match para.style {
                                ParaStyle::Heading1 => 14.0,
                                ParaStyle::Heading2 => 12.0,
                                ParaStyle::Heading3 => 10.0,
                                ParaStyle::Title => 12.0,
                                _ => 0.0,
                            }
                        },
                        space_after: para.space_after_pt,
                        keep_with_next: matches!(
                            para.style,
                            ParaStyle::Title
                                | ParaStyle::Heading1
                                | ParaStyle::Heading2
                                | ParaStyle::Heading3
                        ),
                    }
                }
                Block::Table(table) => {
                    let cols = table.cols().max(1);
                    let weights: Vec<f32> = (0..cols)
                        .map(|c| table.col_weights.get(c).copied().unwrap_or(1.0).max(0.05))
                        .collect();
                    let total_weight: f32 = weights.iter().sum();
                    let row_heights: Vec<f32> = table
                        .cells
                        .iter()
                        .map(|row| {
                            let lines = row
                                .iter()
                                .enumerate()
                                .map(|(c, cell)| {
                                    let col_w =
                                        geometry.text_width_pt * weights[c] / total_weight - 12.0;
                                    model_wrap(cell, 11.0, false, col_w).len()
                                })
                                .max()
                                .unwrap_or(1);
                            lines as f32 * 11.0 * 1.24 + 8.0
                        })
                        .collect();
                    let repeat_header_h = if table.header_row && table.repeat_header {
                        row_heights.first().copied().unwrap_or(0.0)
                    } else {
                        0.0
                    };
                    BlockLayout {
                        line_heights: row_heights,
                        space_before: if bi == 0 { 0.0 } else { 6.0 },
                        space_after: 6.0,
                        keep_with_next: false,
                        repeat_header_h,
                    }
                }
            })
            .collect();

        let page_h = geometry.text_height_pt.max(48.0);
        let mut pages: Vec<Vec<PageSpan>> = vec![Vec::new()];
        let mut block_page = vec![1usize; self.blocks.len()];
        let mut y = 0.0f32; // used height on the current page
        for (bi, layout) in layouts.iter().enumerate() {
            let total_lines = layout.line_heights.len();
            let mut first = 0usize;
            let mut started = false;
            while first < total_lines {
                let space_before = if y == 0.0 { 0.0 } else { layout.space_before };
                // Heading keep-with-next: a heading that fits
                // alone at the page bottom but leaves no room
                // for the next block's first two lines (or its
                // first row) moves to the next page.
                if layout.keep_with_next && first == 0 && y > 0.0 {
                    let own: f32 =
                        layout.line_heights.iter().sum::<f32>() + space_before + layout.space_after;
                    let next_need = layouts
                        .get(bi + 1)
                        .map(|next| {
                            next.line_heights.iter().take(2).sum::<f32>() + next.space_before
                        })
                        .unwrap_or(0.0);
                    if y + own <= page_h && y + own + next_need > page_h {
                        pages.push(Vec::new());
                        y = 0.0;
                        continue;
                    }
                }
                // Continuation of a repeating-header table:
                // reserve the header height above the data
                // rows on this page.
                let repeated_h = if first > 0 {
                    layout.repeat_header_h
                } else {
                    0.0
                };
                let avail = page_h - y - space_before - repeated_h;
                // How many lines fit in the remaining space?
                let mut fit = 0usize;
                let mut used = 0.0f32;
                while first + fit < total_lines && used + layout.line_heights[first + fit] <= avail
                {
                    used += layout.line_heights[first + fit];
                    fit += 1;
                }
                if fit == 0 {
                    if y == 0.0 {
                        // A single line taller than the page:
                        // place it anyway (overflow named by
                        // the span height), never loop.
                        fit = 1;
                        used = layout.line_heights[first];
                    } else {
                        pages.push(Vec::new());
                        y = 0.0;
                        continue;
                    }
                }
                let remaining_after = total_lines - (first + fit);
                if layout.repeat_header_h > 0.0
                    && first == 0
                    && fit == 1
                    && remaining_after > 0
                    && y > 0.0
                {
                    // Never strand the header row alone at a
                    // page bottom: the whole table start moves
                    // so header + first data row stay together
                    // (when they fit on one page at all).
                    let need =
                        layout.line_heights[0] + layout.line_heights.get(1).copied().unwrap_or(0.0);
                    if need <= page_h {
                        pages.push(Vec::new());
                        y = 0.0;
                        continue;
                    }
                }
                if remaining_after > 0 && layout.repeat_header_h == 0.0 {
                    // Widow/orphan: keep >= 2 lines on each
                    // side of a split when possible.
                    if remaining_after == 1 && fit >= 3 {
                        // Widow: pull one line to the next page.
                        fit -= 1;
                        used -= layout.line_heights[first + fit];
                    } else if y > 0.0 && fit == 1 && remaining_after >= 2 {
                        // Orphan: move the whole start (or
                        // continuation) to the next page.
                        pages.push(Vec::new());
                        y = 0.0;
                        continue;
                    } else if y > 0.0 && remaining_after == 1 && fit < 3 {
                        // Short paragraph would strand a widow
                        // line: move it whole when it fits on
                        // one page.
                        let whole: f32 =
                            layout.line_heights[first..].iter().sum::<f32>() + space_before;
                        if whole <= page_h {
                            pages.push(Vec::new());
                            y = 0.0;
                            continue;
                        }
                    }
                }
                if !started {
                    block_page[bi] = pages.len();
                    started = true;
                }
                pages.last_mut().unwrap().push(PageSpan {
                    block: bi,
                    first_line: first,
                    line_count: fit,
                    top_pt: y + space_before,
                    height_pt: used + repeated_h,
                    repeated_header: repeated_h > 0.0,
                });
                y += space_before + repeated_h + used;
                first += fit;
                if first < total_lines {
                    pages.push(Vec::new());
                    y = 0.0;
                } else {
                    y += layout.space_after;
                    if y > page_h {
                        // Space-after alone overflowed: the
                        // next block starts a fresh page; do
                        // not emit a trailing blank page here.
                        y = page_h;
                    }
                }
            }
            if total_lines == 0 {
                block_page[bi] = pages.len();
            }
        }
        Pagination {
            geometry,
            pages,
            block_page,
        }
    }

    /// TOC entries with model-pagination page numbers
    /// (Leap-29): (block, level, text, 1-based page).
    pub fn table_of_contents_paged(&self) -> Vec<(usize, u8, String, usize)> {
        let pagination = self.paginate(PageGeometry::default());
        self.table_of_contents()
            .into_iter()
            .map(|(block, level, text)| {
                let page = pagination.page_of_block(block);
                (block, level, text, page)
            })
            .collect()
    }

    /// TOC as indented plain text with dot leaders and model
    /// page numbers (Letter, 1-inch margins; see
    /// [`PageGeometry`]).
    pub fn table_of_contents_text(&self) -> String {
        self.table_of_contents_paged()
            .iter()
            .map(|(_, level, text, page)| toc_line(*level, text, *page))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Insert a generated TOC (a "Contents" Heading 1 plus one
    /// Normal paragraph per entry with dot leaders and page
    /// numbers) at block `at`, as one undo step. Page numbers
    /// are iterated to a fixed point: inserting the TOC
    /// itself shifts later headings, so the entry pages are
    /// recomputed against a clone carrying the TOC until they
    /// stop moving (bounded; the last computed pages win).
    /// Returns entries inserted; 0 and no change when the
    /// document has no headings. The TOC paragraphs are
    /// ordinary text afterwards (no live field), so re-running
    /// after edits is the refresh path.
    pub fn insert_table_of_contents(&mut self, at: usize) -> usize {
        let entries = self.table_of_contents();
        if entries.is_empty() {
            return 0;
        }
        let at = at.min(self.blocks.len());
        // Fixed-point page numbers.
        let mut pages: Vec<usize> = self
            .table_of_contents_paged()
            .iter()
            .map(|(_, _, _, page)| *page)
            .collect();
        for _ in 0..8 {
            let mut probe = self.clone();
            probe.insert_toc_blocks(at, &entries, &pages);
            let pagination = probe.paginate(PageGeometry::default());
            // Headings at/after `at` shifted by the TOC size.
            let shift = entries.len() + 1;
            let next: Vec<usize> = entries
                .iter()
                .map(|(block, _, _)| {
                    let shifted = if *block >= at { block + shift } else { *block };
                    pagination.page_of_block(shifted)
                })
                .collect();
            if next == pages {
                break;
            }
            pages = next;
        }
        self.checkpoint();
        self.insert_toc_blocks(at, &entries, &pages);
        entries.len()
    }

    fn insert_toc_blocks(&mut self, at: usize, entries: &[(usize, u8, String)], pages: &[usize]) {
        let mut blocks: Vec<Block> = Vec::with_capacity(entries.len() + 1);
        blocks.push(Block::Para(Paragraph::styled(
            "Contents",
            ParaStyle::Heading1,
        )));
        for ((_, level, text), page) in entries.iter().zip(pages.iter()) {
            let mut para = Paragraph::new(toc_line(*level, text, *page));
            para.level = level - 1;
            blocks.push(Block::Para(para));
        }
        for (offset, block) in blocks.into_iter().enumerate() {
            self.blocks.insert(at + offset, block);
        }
    }
    /// Insert a live TOC field (Leap-30): a "Contents"
    /// heading plus one field paragraph whose cached lines
    /// carry dot leaders and model page numbers. Unlike
    /// [`Self::insert_table_of_contents`] (ordinary text),
    /// the field refreshes in place via
    /// [`Self::refresh_fields`] after headings move, rename
    /// or repaginate. Returns entries at insert time; 0 and
    /// no change when there are no headings at/below
    /// `max_level` (clamped 1..=3).
    pub fn insert_live_table_of_contents(&mut self, at: usize, max_level: u8) -> usize {
        let max_level = max_level.clamp(1, 3);
        let entries: Vec<_> = self
            .table_of_contents()
            .into_iter()
            .filter(|(_, level, _)| *level <= max_level)
            .collect();
        if entries.is_empty() {
            return 0;
        }
        let at = at.min(self.blocks.len());
        self.checkpoint();
        let mut title = Paragraph::styled("Contents", ParaStyle::Heading1);
        title.field = Some(FieldKind::TocTitle);
        let mut toc = Paragraph::new("");
        toc.field = Some(FieldKind::Toc { max_level });
        self.blocks.insert(at, Block::Para(title));
        self.blocks.insert(at + 1, Block::Para(toc));
        // Fill the cache (fixed point: the TOC's own height
        // shifts later headings) without another undo step.
        self.refresh_fields_inner();
        entries.len()
    }

    /// Insert a live page-number / page-count field paragraph
    /// at `at` (one undo step); cache filled immediately.
    pub fn insert_page_field(&mut self, at: usize, kind: FieldKind) -> bool {
        if !matches!(kind, FieldKind::PageNumber | FieldKind::NumPages) {
            return false;
        }
        let at = at.min(self.blocks.len());
        self.checkpoint();
        let mut para = Paragraph::new("");
        para.field = Some(kind);
        self.blocks.insert(at, Block::Para(para));
        self.refresh_fields_inner();
        true
    }

    /// True when any paragraph carries a live field.
    pub fn has_fields(&self) -> bool {
        self.blocks
            .iter()
            .any(|b| matches!(b, Block::Para(p) if p.field.is_some()))
    }

    /// Recompute every live field's cached rendering from
    /// the current headings and model pagination, as one
    /// undo step when anything changed. TOC page numbers
    /// iterate to a fixed point (the TOC height shifts the
    /// headings it lists). Returns fields whose cache
    /// changed; 0 (and no undo step) when already fresh or
    /// the document has no fields. Editing a field
    /// paragraph's text by hand is overwritten here: the
    /// field, not the cache, is the source of truth.
    pub fn refresh_fields(&mut self) -> usize {
        if !self.has_fields() {
            return 0;
        }
        let before = self.blocks.clone();
        let changed = self.refresh_fields_inner();
        if changed == 0 {
            return 0;
        }
        self.undo.push(before);
        if self.undo.len() > UNDO_CAP {
            self.undo.remove(0);
        }
        self.redo.clear();
        self.dirty = true;
        changed
    }

    fn refresh_fields_inner(&mut self) -> usize {
        let mut changed = 0usize;
        for _ in 0..8 {
            let pagination = self.paginate(PageGeometry::default());
            let entries = self.table_of_contents();
            let mut round_changed = 0usize;
            for (bi, block) in self.blocks.iter_mut().enumerate() {
                let Block::Para(para) = block else { continue };
                let Some(kind) = para.field else { continue };
                let next = match kind {
                    FieldKind::TocTitle => "Contents".to_string(),
                    FieldKind::Toc { max_level } => entries
                        .iter()
                        .filter(|(_, level, _)| *level <= max_level)
                        .map(|(block, level, text)| {
                            toc_line(*level, text, pagination.page_of_block(*block))
                        })
                        .collect::<Vec<_>>()
                        .join("\n"),
                    FieldKind::PageNumber => pagination.page_of_block(bi).to_string(),
                    FieldKind::NumPages => pagination.page_count().to_string(),
                };
                if para.text() != next {
                    let style = para.runs.first().map(|r| r.style).unwrap_or_default();
                    para.runs = vec![Run::styled(next, style)];
                    round_changed += 1;
                }
            }
            if round_changed == 0 {
                break;
            }
            changed = changed.max(round_changed);
        }
        changed
    }

    /// Document statistics for a status bar / properties panel.
    /// Sentences split on `.`/`!`/`?` runs followed by space or
    /// end (so "3.5" is not a boundary); reading time is
    /// 200 wpm, speaking time 130 wpm, both rounded up to whole
    /// minutes with 0 only for an empty document. Table cell
    /// text counts toward words/chars but not paragraphs.
    pub fn stats(&self) -> DocumentStats {
        let mut st = DocumentStats::default();
        for block in &self.blocks {
            match block {
                Block::Para(p) => {
                    st.paragraphs += 1;
                    match p.style {
                        ParaStyle::Title => st.titles += 1,
                        ParaStyle::Heading1 | ParaStyle::Heading2 | ParaStyle::Heading3 => {
                            st.headings += 1
                        }
                        _ => {}
                    }
                    if p.list != ListKind::None {
                        st.list_items += 1;
                    }
                    let text = p.text();
                    st.words += text.split_whitespace().count();
                    st.chars += text.chars().count();
                    st.chars_no_spaces += text.chars().filter(|c| !c.is_whitespace()).count();
                    st.sentences += count_sentences(&text);
                }
                Block::Table(t) => {
                    st.tables += 1;
                    st.table_cells += t.rows() * t.cols();
                    for row in &t.cells {
                        for cell in row {
                            st.words += cell.split_whitespace().count();
                            st.chars += cell.chars().count();
                            st.chars_no_spaces +=
                                cell.chars().filter(|c| !c.is_whitespace()).count();
                            st.sentences += count_sentences(cell);
                        }
                    }
                }
            }
        }
        st.reading_minutes = minutes_at_wpm(st.words, 200);
        st.speaking_minutes = minutes_at_wpm(st.words, 130);
        st
    }
    /// Case-insensitive find: (block, char_start, char_end) hits.
    /// Hits are non-overlapping (replace-all applies them
    /// back-to-front, so overlapping hits would corrupt text),
    /// and offsets index the original paragraph chars: comparing
    /// per-char lowercase forms avoids the offset shift a
    /// whole-string `to_lowercase` causes when a character's
    /// lowercase form has a different char count (e.g. `İ`).
    pub fn find(&self, needle: &str) -> Vec<(usize, usize, usize)> {
        if needle.is_empty() {
            return Vec::new();
        }
        let needle_c: Vec<char> = needle.chars().collect();
        let mut hits = Vec::new();
        for (bi, block) in self.blocks.iter().enumerate() {
            let Block::Para(p) = block else { continue };
            let hay: Vec<char> = p.text().chars().collect();
            if hay.len() < needle_c.len() {
                continue;
            }
            let mut i = 0usize;
            while i + needle_c.len() <= hay.len() {
                let matched = hay[i..i + needle_c.len()]
                    .iter()
                    .zip(needle_c.iter())
                    .all(|(h, n)| h.to_lowercase().eq(n.to_lowercase()));
                if matched {
                    hits.push((bi, i, i + needle_c.len()));
                    i += needle_c.len();
                } else {
                    i += 1;
                }
            }
        }
        hits
    }
    /// Replace all occurrences (paragraph text only; run styles of
    /// the first replaced char are kept). Returns count.
    pub fn replace_all(&mut self, needle: &str, replacement: &str) -> usize {
        let hits = self.find(needle);
        if hits.is_empty() {
            return 0;
        }
        self.checkpoint();
        // Apply back-to-front so earlier offsets stay valid.
        for (bi, start, end) in hits.iter().rev() {
            if let Some(p) = self.para_mut(*bi) {
                p.delete_range(*start, *end);
                p.insert_text(*start, replacement);
            }
        }
        hits.len()
    }

    // ---------- IO ----------
    pub fn from_plain_text(title: impl Into<String>, text: &str) -> Self {
        let mut doc = Self::new(title);
        doc.blocks = text
            .lines()
            .map(|l| Block::Para(Paragraph::new(l)))
            .collect();
        if doc.blocks.is_empty() {
            doc.blocks.push(Block::Para(Paragraph::new("")));
        }
        doc.dirty = false;
        doc
    }
    /// Markdown subset: `#`/`##`/`###`, `> ` quote, `- ` bullet,
    /// `1. ` numbered, `**bold**`, `*italic*`, pipe tables.
    pub fn from_markdown(title: impl Into<String>, md: &str) -> Self {
        let mut doc = Self::new(title);
        let mut blocks: Vec<Block> = Vec::new();
        let mut lines = md.lines().peekable();
        while let Some(line) = lines.next() {
            let t = line.trim_end();
            if t.trim().is_empty() {
                continue;
            }
            if t.starts_with('|') {
                let mut rows: Vec<Vec<String>> = Vec::new();
                let mut cur = Some(t);
                while let Some(row) = cur {
                    let cells: Vec<String> = row
                        .trim_matches('|')
                        .split('|')
                        .map(|c| c.trim().to_string())
                        .collect();
                    let is_sep = cells
                        .iter()
                        .all(|c| c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '));
                    if !is_sep {
                        rows.push(cells);
                    }
                    cur = match lines.peek() {
                        Some(next) if next.trim_start().starts_with('|') => {
                            lines.next().map(|s| s.trim_end())
                        }
                        _ => None,
                    };
                }
                let cols = rows.iter().map(|r| r.len()).max().unwrap_or(1);
                for r in &mut rows {
                    r.resize(cols, String::new());
                }
                blocks.push(Block::Table(Table {
                    cells: rows,
                    header_row: true,
                    repeat_header: true,
                    col_weights: vec![1.0; cols],
                }));
                continue;
            }
            let (style, list, body) = if let Some(b) = t.strip_prefix("# ") {
                (ParaStyle::Heading1, ListKind::None, b)
            } else if let Some(b) = t.strip_prefix("## ") {
                (ParaStyle::Heading2, ListKind::None, b)
            } else if let Some(b) = t.strip_prefix("### ") {
                (ParaStyle::Heading3, ListKind::None, b)
            } else if let Some(b) = t.strip_prefix("> ") {
                (ParaStyle::Quote, ListKind::None, b)
            } else if let Some(b) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
                (ParaStyle::Normal, ListKind::Bullet, b)
            } else if let Some(pos) = t.find(". ") {
                if pos > 0 && t[..pos].chars().all(|c| c.is_ascii_digit()) {
                    (ParaStyle::Normal, ListKind::Numbered, &t[pos + 2..])
                } else {
                    (ParaStyle::Normal, ListKind::None, t)
                }
            } else {
                (ParaStyle::Normal, ListKind::None, t)
            };
            let mut p = Paragraph::from_runs(parse_inline(body), style);
            p.list = list;
            blocks.push(Block::Para(p));
        }
        if !blocks.is_empty() {
            doc.blocks = blocks;
        }
        doc.dirty = false;
        doc
    }
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        for (i, block) in self.blocks.iter().enumerate() {
            match block {
                Block::Para(p) => {
                    let prefix = match (p.style, p.list) {
                        (ParaStyle::Title | ParaStyle::Heading1, _) => "# ",
                        (ParaStyle::Heading2, _) => "## ",
                        (ParaStyle::Heading3, _) => "### ",
                        (ParaStyle::Quote, _) => "> ",
                        (_, ListKind::Bullet) => "- ",
                        (_, ListKind::Numbered) => {
                            out.push_str(&format!("{}. ", self.list_number(i).unwrap_or(1)));
                            ""
                        }
                        _ => "",
                    };
                    out.push_str(prefix);
                    for run in &p.runs {
                        if run.text.is_empty() {
                            continue;
                        }
                        if run.style.bold && run.style.italic {
                            out.push_str(&format!("***{}***", run.text));
                        } else if run.style.bold {
                            out.push_str(&format!("**{}**", run.text));
                        } else if run.style.italic {
                            out.push_str(&format!("*{}*", run.text));
                        } else {
                            out.push_str(&run.text);
                        }
                    }
                    out.push_str("\n\n");
                }
                Block::Table(t) => {
                    for (r, row) in t.cells.iter().enumerate() {
                        out.push_str(&format!("| {} |\n", row.join(" | ")));
                        if r == 0 && t.header_row {
                            out.push_str(&format!("|{}|\n", vec![" --- "; t.cols()].join("|")));
                        }
                    }
                    out.push('\n');
                }
            }
        }
        out.trim_end().to_string() + "\n"
    }
    /// Own format `CRABDOC 1` (line-oriented, escaped fields).
    pub fn to_own_format(&self) -> String {
        let mut out = format!("CRABDOC 2\ntitle|{}\n", esc(&self.title));
        for block in &self.blocks {
            match block {
                Block::Para(p) => {
                    out.push_str(&format!(
                        "para|{}|{}|{}|{}|{:.1}|{}\n",
                        p.style.name(),
                        p.align.name(),
                        match p.list {
                            ListKind::None => "none",
                            ListKind::Bullet => "bullet",
                            ListKind::Numbered => "numbered",
                        },
                        p.level,
                        p.space_after_pt,
                        p.field.map(FieldKind::code).unwrap_or_default()
                    ));
                    for run in &p.runs {
                        out.push_str(&format!(
                            "run|{}|{}|{}|{}|{}|{:.1}|{}|{}\n",
                            run.style.bold as u8,
                            run.style.italic as u8,
                            run.style.underline as u8,
                            run.style.strike as u8,
                            0,
                            run.style.size_pt,
                            run.style
                                .color
                                .map(|c| format!("{c:06x}"))
                                .unwrap_or_default(),
                            esc(&run.text)
                        ));
                    }
                }
                Block::Table(t) => {
                    out.push_str(&format!(
                        "table|{}|{}|{}|{}\n",
                        t.rows(),
                        t.cols(),
                        t.header_row as u8,
                        t.repeat_header as u8
                    ));
                    for row in &t.cells {
                        out.push_str("row");
                        for cell in row {
                            out.push('|');
                            out.push_str(&esc(cell));
                        }
                        out.push('\n');
                    }
                }
            }
        }
        own_seal(out)
    }
    /// Strict `CRABDOC 2` reader (legacy unsealed `CRABDOC 1` still read): the grammar is exactly what
    /// [`Document::to_own_format`] emits (plus the older table
    /// record without a repeat column). A missing/duplicated
    /// title, unknown or blank record, wrong field count,
    /// unknown style/align/list/field code, non-canonical or
    /// out-of-range number, bad boolean, orphan run/row, or a
    /// table whose rows do not match its declared shape is
    /// refused whole — never defaulted, dropped, or spliced
    /// into a different document than the file spells.
    pub fn from_own_format(s: &str) -> Result<Self, String> {
        fn bad(what: &str) -> String {
            format!("malformed CRABDOC document: {what}")
        }
        // Raw CR is never canonical (the writer escapes it and
        // terminates records with LF only).
        if s.contains('\r') {
            return Err(bad("raw carriage return"));
        }
        let (s, _sealed) =
            own_unseal(s, "CRABDOC 1", "CRABDOC 2").map_err(|e| e.replace("file", "document"))?;
        let mut lines = s.lines();
        lines.next(); // header, validated by own_unseal
        let mut doc = Self::new("Untitled");
        doc.blocks.clear();
        let mut seen_title = false;
        // Declared (rows, cols) of the table still collecting
        // its `row` records; any other record (or EOF) before
        // they all arrive is a shape mismatch.
        let mut pending_table: Option<(usize, usize)> = None;
        for line in lines {
            if !own_line_ok(line) {
                return Err(bad("bad escape or raw control character"));
            }
            let f = split_fields(line);
            let record = f.first().map(|s| s.as_str()).unwrap_or("");
            if record != "row" && pending_table.is_some_and(|(rows, _)| rows > 0) {
                return Err(bad("table rows missing"));
            }
            match record {
                "title" => {
                    if seen_title || !doc.blocks.is_empty() || f.len() != 2 {
                        return Err(bad("title must be the single first record"));
                    }
                    seen_title = true;
                    doc.title = f[1].clone();
                }
                "para" => {
                    if !seen_title || f.len() != 7 {
                        return Err(bad("para record"));
                    }
                    // Canonical style names only: the writer
                    // emits `Heading 1`, never the `Heading1`
                    // alias `from_name` also accepts elsewhere.
                    let style = ParaStyle::ALL
                        .iter()
                        .find(|st| st.name() == f[1])
                        .copied()
                        .ok_or_else(|| bad("unknown paragraph style"))?;
                    let align = match f[2].as_str() {
                        "Left" => Align::Left,
                        "Center" => Align::Center,
                        "Right" => Align::Right,
                        "Justify" => Align::Justify,
                        _ => return Err(bad("unknown alignment")),
                    };
                    let list = match f[3].as_str() {
                        "none" => ListKind::None,
                        "bullet" => ListKind::Bullet,
                        "numbered" => ListKind::Numbered,
                        _ => return Err(bad("unknown list kind")),
                    };
                    let level =
                        own_count(&f[4], 4).ok_or_else(|| bad("list level out of 0..=4"))? as u8;
                    let space_after_pt = own_decimal(&f[5], 0.0, 1_000.0)
                        .ok_or_else(|| bad("space-after not a plain decimal in range"))?
                        as f32;
                    let field = if f[6].is_empty() {
                        None
                    } else {
                        // The code must round-trip exactly, so
                        // aliases like `toc:01` are refused.
                        match FieldKind::from_code(&f[6]) {
                            Some(kind) if kind.code() == f[6] => Some(kind),
                            _ => return Err(bad("unknown field code")),
                        }
                    };
                    let mut p = Paragraph::new("");
                    p.runs.clear();
                    p.style = style;
                    p.align = align;
                    p.list = list;
                    p.level = level;
                    p.space_after_pt = space_after_pt;
                    p.field = field;
                    doc.blocks.push(Block::Para(p));
                }
                "run" => {
                    if f.len() != 9 {
                        return Err(bad("run record"));
                    }
                    let flag = |i: usize| own_flag(&f[i]).ok_or_else(|| bad("run flag not 0/1"));
                    // Field 5 is reserved and always written 0.
                    if f[5] != "0" {
                        return Err(bad("run reserved field not 0"));
                    }
                    let style = CharStyle {
                        bold: flag(1)?,
                        italic: flag(2)?,
                        underline: flag(3)?,
                        strike: flag(4)?,
                        size_pt: own_decimal(&f[6], f64::MIN_POSITIVE, 512.0)
                            .ok_or_else(|| bad("run size not a plain decimal in range"))?
                            as f32,
                        color: own_color(&f[7]).ok_or_else(|| bad("run colour not RRGGBB"))?,
                    };
                    match doc.blocks.last_mut() {
                        Some(Block::Para(p)) => p.runs.push(Run::styled(f[8].clone(), style)),
                        _ => return Err(bad("run without a paragraph")),
                    }
                }
                "table" => {
                    // 5 fields today; older files have no
                    // repeat column (a header row repeats).
                    if !seen_title || !(4..=5).contains(&f.len()) {
                        return Err(bad("table record"));
                    }
                    let rows = own_count(&f[1], 10_000)
                        .filter(|v| *v >= 1)
                        .ok_or_else(|| bad("table row count"))?;
                    let cols = own_count(&f[2], 1_000)
                        .filter(|v| *v >= 1)
                        .ok_or_else(|| bad("table column count"))?;
                    if rows.checked_mul(cols).is_none_or(|n| n > 1_000_000) {
                        return Err(bad("table shape too large"));
                    }
                    let header_row = own_flag(&f[3]).ok_or_else(|| bad("table header flag"))?;
                    let repeat_header = match f.get(4) {
                        Some(v) => own_flag(v).ok_or_else(|| bad("table repeat flag"))?,
                        None => header_row,
                    };
                    doc.blocks.push(Block::Table(Table {
                        cells: Vec::new(),
                        header_row,
                        repeat_header,
                        col_weights: vec![1.0; cols],
                    }));
                    pending_table = Some((rows, cols));
                }
                "row" => {
                    let Some((rows_left, cols)) = pending_table else {
                        return Err(bad("row without a table"));
                    };
                    if rows_left == 0 || f.len() != cols + 1 {
                        return Err(bad("row does not match declared table shape"));
                    }
                    match doc.blocks.last_mut() {
                        Some(Block::Table(t)) => t.cells.push(f[1..].to_vec()),
                        _ => return Err(bad("row without a table")),
                    }
                    pending_table = Some((rows_left - 1, cols));
                }
                _ => return Err(bad("unknown or blank record")),
            }
        }
        if !seen_title {
            return Err(bad("missing title record"));
        }
        if pending_table.is_some_and(|(rows, _)| rows > 0) {
            return Err(bad("table rows missing at end of file"));
        }
        for block in &mut doc.blocks {
            if let Block::Para(p) = block {
                p.normalize();
            }
        }
        if doc.blocks.is_empty() {
            doc.blocks.push(Block::Para(Paragraph::new("")));
        }
        doc.dirty = false;
        Ok(doc)
    }

    /// Seeded demo document (labelled DEMO DATA in the UI).
    pub fn demo() -> Self {
        let mut doc = Self::new("Harbor Launch Brief");
        doc.blocks = vec![
            Block::Para(Paragraph::styled("Harbor Launch Brief", ParaStyle::Title)),
            Block::Para({
                let mut p = Paragraph::from_runs(
                    vec![
                        Run::new("Crabby Office brings "),
                        Run::bold("Writer, Sheets and Slides"),
                        Run::styled(
                            " into one fast, native suite — no webview, no telemetry.",
                            CharStyle {
                                italic: true,
                                ..Default::default()
                            },
                        ),
                    ],
                    ParaStyle::Normal,
                );
                p.space_after_pt = 8.0;
                p
            }),
            Block::Para(Paragraph::styled(
                "What ships in this build",
                ParaStyle::Heading1,
            )),
            Block::Para({
                let mut p = Paragraph::new(
                    "Rich text with styles, lists and tables, plus undo that actually undoes.",
                );
                p.list = ListKind::Bullet;
                p
            }),
            Block::Para({
                let mut p =
                    Paragraph::new("A spreadsheet engine with formulas, ranges and recalculation.");
                p.list = ListKind::Bullet;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Slides with ordered shapes, charts and speaker notes.");
                p.list = ListKind::Bullet;
                p
            }),
            Block::Para(Paragraph::styled("Milestones", ParaStyle::Heading2)),
            Block::Table({
                let mut t = Table::new(4, 3);
                t.col_weights = vec![1.6, 1.0, 1.0];
                let rows = [
                    ["Milestone", "Owner", "Status"],
                    ["Writer model + ribbon", "Office team", "Done"],
                    ["Formula engine", "Office team", "Done"],
                    ["Slide thumbnails", "Office team", "In review"],
                ];
                for (r, row) in rows.iter().enumerate() {
                    for (c, v) in row.iter().enumerate() {
                        t.set(r, c, *v);
                    }
                }
                t
            }),
            Block::Para({
                let mut p = Paragraph::styled(
                    "Honest note: .docx and .odt files import read-only; Export writes .docx and .odt, and saving uses Crabby's own format.",
                    ParaStyle::Quote,
                );
                p.space_after_pt = 4.0;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Next steps");
                p.style = ParaStyle::Heading2;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Review the three surfaces in Light, Dark and Glass.");
                p.list = ListKind::Numbered;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Try a formula such as =SUM(B2:B5) in Sheets.");
                p.list = ListKind::Numbered;
                p
            }),
            Block::Para({
                let mut p = Paragraph::styled(
                    "Figure 1 — Demo document rendered by the Crabby UI engine.",
                    ParaStyle::Caption,
                );
                p.align = Align::Center;
                p
            }),
        ];
        doc.dirty = false;
        doc
    }
}

/// Inline Markdown subset: `**bold**`, `*italic*`, `***both***`.
fn parse_inline(s: &str) -> Vec<Run> {
    let mut runs = Vec::new();
    let mut rest = s;
    while !rest.is_empty() {
        if let Some(stripped) = rest.strip_prefix("***") {
            if let Some(end) = stripped.find("***") {
                runs.push(Run::styled(
                    &stripped[..end],
                    CharStyle {
                        bold: true,
                        italic: true,
                        ..Default::default()
                    },
                ));
                rest = &stripped[end + 3..];
                continue;
            }
        }
        if let Some(stripped) = rest.strip_prefix("**") {
            if let Some(end) = stripped.find("**") {
                runs.push(Run::bold(&stripped[..end]));
                rest = &stripped[end + 2..];
                continue;
            }
        }
        if let Some(stripped) = rest.strip_prefix('*') {
            if let Some(end) = stripped.find('*') {
                runs.push(Run::styled(
                    &stripped[..end],
                    CharStyle {
                        italic: true,
                        ..Default::default()
                    },
                ));
                rest = &stripped[end + 1..];
                continue;
            }
        }
        // Plain chunk up to the next '*'.
        let next = rest[1..].find('*').map(|i| i + 1).unwrap_or(rest.len());
        runs.push(Run::new(&rest[..next]));
        rest = &rest[next..];
    }
    if runs.is_empty() {
        runs.push(Run::new(""));
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_underline_and_strike() {
        let mut d = Document::from_plain_text("t", "hello world");
        assert!(d.toggle_underline(0, 0, 5));
        assert!(d.para(0).unwrap().runs[0].style.underline);
        assert!(d.toggle_underline(0, 0, 5));
        assert!(!d.para(0).unwrap().runs[0].style.underline);
        assert!(d.toggle_strike(0, 6, 11));
        assert!(d.para(0).unwrap().runs.iter().any(|r| r.style.strike));
        assert!(!d.toggle_underline(0, 3, 3));
        assert!(!d.toggle_strike(99, 0, 1));
    }

    #[test]
    fn insert_and_delete_keep_runs_normalized() {
        let mut p = Paragraph::from_runs(
            vec![Run::new("hello "), Run::bold("world")],
            ParaStyle::Normal,
        );
        p.insert_text(5, " brave");
        assert_eq!(p.text(), "hello brave world");
        assert!(!p.runs[0].style.bold);
        p.delete_range(5, 11);
        assert_eq!(p.text(), "hello world");
        assert_eq!(p.runs.len(), 2);
    }

    #[test]
    fn style_range_splits_runs() {
        let mut doc = Document::from_plain_text("t", "abcdefghij");
        assert!(doc.toggle_bold(0, 2, 5));
        let p = doc.para(0).unwrap();
        assert_eq!(p.text(), "abcdefghij");
        assert!(p.range_all_bold(2, 5));
        assert!(!p.range_all_bold(0, 2));
        assert!(doc.toggle_bold(0, 2, 5));
        assert!(!doc.para(0).unwrap().range_all_bold(2, 5));
    }

    #[test]
    fn undo_redo_round_trip() {
        let mut doc = Document::from_plain_text("t", "one");
        doc.append_para(Paragraph::new("two"));
        assert_eq!(doc.blocks.len(), 2);
        assert!(doc.undo());
        assert_eq!(doc.blocks.len(), 1);
        assert!(doc.redo());
        assert_eq!(doc.blocks.len(), 2);
        assert!(doc.undo());
        doc.append_para(Paragraph::new("three"));
        assert!(!doc.can_redo(), "new edit clears redo");
    }

    #[test]
    fn split_para_heading_tail_becomes_normal() {
        let mut doc = Document::new("t");
        doc.blocks = vec![Block::Para(Paragraph::styled(
            "Heading tail",
            ParaStyle::Heading1,
        ))];
        assert!(doc.split_para(0, 7));
        assert_eq!(doc.para(0).unwrap().text(), "Heading");
        assert_eq!(doc.para(1).unwrap().text(), " tail");
        assert_eq!(doc.para(1).unwrap().style, ParaStyle::Normal);
    }

    #[test]
    fn numbered_list_restarts() {
        let mut doc = Document::new("t");
        let num = |s: &str| {
            let mut p = Paragraph::new(s);
            p.list = ListKind::Numbered;
            Block::Para(p)
        };
        doc.blocks = vec![
            num("a"),
            num("b"),
            Block::Para(Paragraph::new("break")),
            num("c"),
        ];
        assert_eq!(doc.list_number(0), Some(1));
        assert_eq!(doc.list_number(1), Some(2));
        assert_eq!(doc.list_number(2), None);
        assert_eq!(doc.list_number(3), Some(1));
    }

    #[test]
    fn find_and_replace_all() {
        let mut doc = Document::from_plain_text("t", "Crab crab CRAB\nno match");
        assert_eq!(doc.find("crab").len(), 3);
        assert_eq!(doc.replace_all("crab", "lobster"), 3);
        assert_eq!(doc.plain_text(), "lobster lobster lobster\nno match");
        assert!(doc.undo());
        assert!(doc.plain_text().contains("Crab"));
        // Overlapping hits must not corrupt replace-all.
        let mut doc = Document::from_plain_text("t", "aaa");
        assert_eq!(doc.find("aa").len(), 1);
        assert_eq!(doc.replace_all("aa", "b"), 1);
        assert_eq!(doc.plain_text(), "ba");
        // A char whose lowercase expands (İ) must not shift offsets.
        let mut doc = Document::from_plain_text("t", "İ crab");
        assert_eq!(doc.replace_all("crab", "lobster"), 1);
        assert_eq!(doc.plain_text(), "İ lobster");
    }

    #[test]
    fn table_ops() {
        let mut t = Table::new(2, 2);
        assert!(t.set(0, 0, "A"));
        assert!(!t.set(9, 9, "x"));
        t.add_row();
        t.add_col();
        assert_eq!((t.rows(), t.cols()), (3, 3));
        assert!(t.remove_row(2));
        assert_eq!(t.get(0, 0), Some("A"));
    }

    #[test]
    fn markdown_round_trip_subset() {
        let md = "# Title\n\nHello **bold** and *italic*.\n\n- one\n- two\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n";
        let doc = Document::from_markdown("t", md);
        assert_eq!(doc.para(0).unwrap().style, ParaStyle::Heading1);
        assert!(doc.para(1).unwrap().range_all_bold(6, 10));
        let out = doc.to_markdown();
        assert!(out.contains("# Title"), "{out}");
        assert!(out.contains("**bold**"), "{out}");
        assert!(out.contains("- one"), "{out}");
        assert!(out.contains("| 1 | 2 |"), "{out}");
    }

    #[test]
    fn own_format_round_trip_with_escapes() {
        let mut doc = Document::demo();
        doc.append_para(Paragraph::new("pipes | and \\ slashes\nnewline"));
        let s = doc.to_own_format();
        let back = Document::from_own_format(&s).unwrap();
        assert_eq!(back.title, doc.title);
        assert_eq!(back.blocks.len(), doc.blocks.len());
        assert_eq!(back.plain_text(), doc.plain_text());
        assert!(Document::from_own_format("nope").is_err());
    }

    #[test]
    fn chief0107_crabdoc_hostile_records_fail_closed() {
        // A present-but-malformed CRABDOC record must not be
        // defaulted, dropped, or spliced into a different
        // document than the file spells.
        let para = "para|Normal|Left|none|0|6.0|\nrun|0|0|0|0|0|11.0||hello\n";
        let good = format!("CRABDOC 1\ntitle|Doc\n{para}");
        assert!(Document::from_own_format(&good).is_ok());
        // Older table records have no repeat column.
        let old_table = "CRABDOC 1\ntitle|Doc\ntable|1|2|1\nrow|a|b\n";
        assert!(Document::from_own_format(old_table).is_ok());
        let bad: Vec<String> = vec![
            // Title: missing, duplicated/spliced, extra field,
            // unknown escape alias, raw control.
            format!("CRABDOC 1\n{para}"),
            format!("CRABDOC 1\ntitle|Doc\ntitle|Evil\n{para}"),
            format!("CRABDOC 1\ntitle|Doc|extra\n{para}"),
            format!("CRABDOC 1\ntitle|Do\\qc\n{para}"),
            format!("CRABDOC 1\ntitle|Do\u{1}c\n{para}"),
            // Unknown / blank records are not skipped.
            format!("CRABDOC 1\ntitle|Doc\nmacro|run-me\n{para}"),
            format!("CRABDOC 1\ntitle|Doc\n\n{para}"),
            // Paragraph grammar: unknown style/align/list,
            // level out of the documented 0..=4 or non-canonical,
            // non-finite/negative spacing, bogus field code.
            "CRABDOC 1\ntitle|D\npara|Banana|Left|none|0|6.0|\n".into(),
            "CRABDOC 1\ntitle|D\npara|Normal|Sideways|none|0|6.0|\n".into(),
            "CRABDOC 1\ntitle|D\npara|Normal|Left|checked|0|6.0|\n".into(),
            "CRABDOC 1\ntitle|D\npara|Normal|Left|none|5|6.0|\n".into(),
            "CRABDOC 1\ntitle|D\npara|Normal|Left|none|01|6.0|\n".into(),
            "CRABDOC 1\ntitle|D\npara|Normal|Left|none|0|NaN|\n".into(),
            "CRABDOC 1\ntitle|D\npara|Normal|Left|none|0|-1.0|\n".into(),
            "CRABDOC 1\ntitle|D\npara|Normal|Left|none|0|6.0|toc:01\n".into(),
            "CRABDOC 1\ntitle|D\npara|Normal|Left|none|0|6.0|page|extra\n".into(),
            // Runs: orphan (dropped today), bad booleans,
            // nonzero reserved field, non-finite/huge size,
            // colour wider than RRGGBB, missing text field.
            "CRABDOC 1\ntitle|D\nrun|0|0|0|0|0|11.0||orphan\n".into(),
            format!("CRABDOC 1\ntitle|D\n{para}").replace("run|0|", "run|2|"),
            format!("CRABDOC 1\ntitle|D\n{para}").replace("|0|11.0|", "|1|11.0|"),
            format!("CRABDOC 1\ntitle|D\n{para}").replace("11.0", "inf"),
            format!("CRABDOC 1\ntitle|D\n{para}").replace("11.0", "99999.0"),
            format!("CRABDOC 1\ntitle|D\n{para}").replace("11.0||", "11.0|1ff0000|"),
            "CRABDOC 1\ntitle|D\npara|Normal|Left|none|0|6.0|\nrun|0|0|0|0|0|11.0|\n".into(),
            // Tables: declared shape is binding. Row/cell count
            // mismatch, orphan/extra rows, bad booleans, and a
            // column count that amplifies into a huge allocation.
            "CRABDOC 1\ntitle|D\ntable|2|2|1|1\nrow|a|b\n".into(),
            "CRABDOC 1\ntitle|D\ntable|1|2|1|1\nrow|a\n".into(),
            "CRABDOC 1\ntitle|D\ntable|1|1|1|1\nrow|a\nrow|b\n".into(),
            "CRABDOC 1\ntitle|D\nrow|a\n".into(),
            "CRABDOC 1\ntitle|D\ntable|1|1|yes|1\nrow|a\n".into(),
            "CRABDOC 1\ntitle|D\ntable|1|100000|1|1\nrow|a\n".into(),
            "CRABDOC 1\ntitle|D\ntable|0|1|1|1\n".into(),
            "CRABDOC 1\ntitle|D\ntable|01|1|1|1\nrow|a\n".into(),
        ];
        for (i, s) in bad.iter().enumerate() {
            assert!(
                Document::from_own_format(s).is_err(),
                "crabdoc case {i}: {s:?}"
            );
        }
    }

    #[test]
    fn word_and_char_counts_and_headings() {
        let doc = Document::demo();
        assert!(doc.word_count() > 40);
        assert!(doc.char_count() > doc.word_count());
        let heads = doc.headings();
        assert!(heads.iter().any(|(_, s, _)| *s == ParaStyle::Title));
        assert!(heads
            .iter()
            .any(|(_, s, t)| *s == ParaStyle::Heading1 && t.contains("ships")));
    }

    #[test]
    fn unicode_offsets_are_char_based() {
        let mut p = Paragraph::new("héllo");
        p.insert_text(2, "X");
        assert_eq!(p.text(), "héXllo");
        p.delete_range(0, 2);
        assert_eq!(p.text(), "Xllo");
    }

    #[test]
    fn toc_and_stats() {
        let mut doc = Document::new("Report");
        doc.append_para(Paragraph::styled("Report", ParaStyle::Title));
        doc.append_para(Paragraph::styled("Intro", ParaStyle::Heading1));
        doc.append_para(Paragraph::new("Pi is 3.5 roughly. It ships! Really?"));
        doc.append_para(Paragraph::styled("Details", ParaStyle::Heading2));
        doc.append_para(Paragraph::styled("", ParaStyle::Heading3));
        let toc = doc.table_of_contents();
        assert_eq!(toc.len(), 2);
        assert_eq!(toc[0].1, 1);
        assert_eq!(toc[1], (4, 2, "Details".to_string()));
        let toc_text = doc.table_of_contents_text();
        assert!(toc_text.starts_with("Intro "), "{toc_text}");
        assert!(toc_text.contains("Details"), "{toc_text}");
        assert!(toc_text.trim_end().ends_with('1'), "{toc_text}");
        let st = doc.stats();
        assert_eq!(st.headings, 3);
        assert_eq!(st.titles, 1);
        assert_eq!(st.sentences, 6); // Report, Intro, 3 in body, Details
        assert!(st.words >= 10);
        assert_eq!(st.reading_minutes, 1);
        let before = doc.blocks.len();
        assert_eq!(doc.insert_table_of_contents(1), 2);
        assert_eq!(doc.blocks.len(), before + 3);
        assert_eq!(doc.para(1).unwrap().text(), "Contents");
        assert!(doc.undo());
        assert_eq!(doc.blocks.len(), before);
        let empty = Document::new("x");
        assert_eq!(empty.stats().reading_minutes, 0);
    }
    #[test]
    fn pagination_pages_toc_and_keep_rules() {
        // A long document paginates to several pages and TOC
        // page numbers match the pagination of the document
        // carrying the inserted TOC (fixed point).
        let mut doc = Document::new("Long");
        doc.append_para(Paragraph::styled("Long", ParaStyle::Title));
        for section in 0..6 {
            doc.append_para(Paragraph::styled(
                format!("Section {section}"),
                ParaStyle::Heading1,
            ));
            for _ in 0..14 {
                doc.append_para(Paragraph::new(
                    "The quick brown fox jumps over the lazy dog near the river bank. \
                     Pack my box with five dozen liquor jugs before the show starts.",
                ));
            }
        }
        let pagination = doc.paginate(PageGeometry::default());
        assert!(pagination.page_count() >= 3, "{}", pagination.page_count());
        let paged = doc.table_of_contents_paged();
        assert_eq!(paged.len(), 6);
        assert_eq!(paged[0].3, 1);
        assert!(paged.windows(2).all(|w| w[0].3 <= w[1].3));
        assert!(paged[5].3 >= 3, "{paged:?}");
        // Insert at the top: entry pages must equal the pages
        // the headings land on afterwards.
        let inserted = doc.insert_table_of_contents(1);
        assert_eq!(inserted, 6);
        let after = doc.paginate(PageGeometry::default());
        for (i, entry) in (0..6).enumerate() {
            let line = doc.para(2 + i).unwrap().text();
            let page: usize = line.rsplit(' ').next().unwrap().parse().unwrap();
            // Heading block: default empty block + Title,
            // shifted by the 7 TOC blocks, 15 blocks/section.
            let heading_block = 2 + 7 + entry * 15;
            assert_eq!(
                page,
                after.page_of_block(heading_block),
                "entry {i}: {line}"
            );
        }
        // Empty document is one page, block 0 page 1.
        let empty = Document::new("x");
        assert_eq!(empty.paginate(PageGeometry::default()).page_count(), 1);
    }

    #[test]
    fn pagination_widow_orphan_and_heading_keep() {
        // 11pt * 1.24 = 13.64pt per body line. The first
        // paragraph wraps to 7 lines (+6pt space after =
        // 101.48pt); at 141.4pt the short second paragraph
        // (3 lines) would split 2/1, stranding a widow.
        let geo = PageGeometry {
            text_width_pt: 468.0,
            text_height_pt: 13.64 * 10.0 + 5.0,
        };
        let line = "word ".repeat(12); // one model line at 468pt
        let mut doc = Document::new("W");
        doc.blocks.clear();
        // Long paragraph, then a short one that would split
        // with a stranded line: it must move whole to page 2.
        doc.blocks.push(Block::Para(Paragraph::new(
            (0..9).map(|_| line.trim()).collect::<Vec<_>>().join(" "),
        )));
        doc.blocks.push(Block::Para(Paragraph::new(
            (0..4).map(|_| line.trim()).collect::<Vec<_>>().join(" "),
        )));
        let pagination = doc.paginate(geo);
        assert_eq!(pagination.page_of_block(0), 1);
        assert_eq!(pagination.page_of_block(1), 2, "{pagination:?}");
        // Heading at a page bottom keeps with the next
        // block: at 150pt the heading fits alone after the
        // first paragraph but leaves no room for the next
        // block's first two lines, so it moves with it.
        let geo = PageGeometry {
            text_width_pt: 468.0,
            text_height_pt: 150.0,
        };
        let mut doc2 = Document::new("H");
        doc2.blocks.clear();
        doc2.blocks.push(Block::Para(Paragraph::new(
            (0..9).map(|_| line.trim()).collect::<Vec<_>>().join(" "),
        )));
        doc2.blocks.push(Block::Para(Paragraph::styled(
            "Late heading",
            ParaStyle::Heading1,
        )));
        doc2.blocks.push(Block::Para(Paragraph::new(
            (0..3).map(|_| line.trim()).collect::<Vec<_>>().join(" "),
        )));
        let pagination2 = doc2.paginate(geo);
        assert_eq!(pagination2.page_of_block(1), 2, "{pagination2:?}");
        assert_eq!(
            pagination2.page_of_block(1),
            pagination2.page_of_block(2),
            "{pagination2:?}"
        );
    }
    #[test]
    fn repeated_header_reserves_height_on_continuation_pages() {
        let mut doc = Document::new("T");
        let mut table = Table::new(90, 2);
        table.set(0, 0, "Name");
        table.set(0, 1, "State");
        for r in 1..90 {
            table.set(r, 0, format!("Item {r}"));
            table.set(r, 1, "Done");
        }
        doc.blocks = vec![Block::Table(table)];
        let pagination = doc.paginate(PageGeometry::default());
        assert!(pagination.page_count() >= 2);
        let first = &pagination.pages[0][0];
        assert!(!first.repeated_header);
        assert_eq!(first.first_line, 0);
        let second = &pagination.pages[1][0];
        assert!(second.repeated_header, "continuation repeats header");
        // Data rows are contiguous and never double-counted.
        let total: usize = pagination
            .pages
            .iter()
            .flat_map(|p| p.iter())
            .map(|span| span.line_count)
            .sum();
        assert_eq!(total, 90);
        // Turning repeat off removes the reservation.
        if let Block::Table(t) = &mut doc.blocks[0] {
            t.repeat_header = false;
        }
        let plain = doc.paginate(PageGeometry::default());
        assert!(plain
            .pages
            .iter()
            .flat_map(|p| p.iter())
            .all(|span| !span.repeated_header));
        assert!(plain.page_count() <= pagination.page_count());
    }

    #[test]
    fn live_toc_refreshes_after_rename_and_growth() {
        let mut doc = Document::new("Guide");
        doc.blocks = vec![
            Block::Para(Paragraph::styled("Guide", ParaStyle::Title)),
            Block::Para(Paragraph::styled("Start", ParaStyle::Heading1)),
            Block::Para(Paragraph::new("Hello.")),
        ];
        assert_eq!(doc.insert_live_table_of_contents(1, 3), 1);
        assert!(doc.has_fields());
        let toc_text = doc.para(2).unwrap().text();
        assert!(toc_text.contains("Start"), "{toc_text}");
        assert!(!toc_text.contains("Contents"), "never lists itself");
        // Rename + add a heading: cache is stale until refresh.
        if let Some(p) = doc.para_mut(3) {
            p.runs = vec![Run::new("Begin")];
        }
        doc.blocks
            .push(Block::Para(Paragraph::styled("Later", ParaStyle::Heading2)));
        assert!(doc.refresh_fields() >= 1);
        let toc_text = doc.para(2).unwrap().text();
        assert!(toc_text.contains("Begin"), "{toc_text}");
        assert!(toc_text.contains("Later"), "{toc_text}");
        assert_eq!(doc.refresh_fields(), 0, "fresh cache is a no-op");
        // Round-trip keeps the field kind.
        let back = Document::from_own_format(&doc.to_own_format()).unwrap();
        assert_eq!(
            back.para(2).unwrap().field,
            Some(FieldKind::Toc { max_level: 3 })
        );
        assert_eq!(back.para(1).unwrap().field, Some(FieldKind::TocTitle));
    }

    #[test]
    fn page_fields_cache_model_pages() {
        let mut doc = Document::new("Long");
        doc.blocks = (0..80)
            .map(|i| {
                Block::Para(Paragraph::new(format!(
                    "Paragraph {i} with enough words to take a model line or two of text."
                )))
            })
            .collect();
        assert!(doc.insert_page_field(0, FieldKind::NumPages));
        let pages: usize = doc.para(0).unwrap().text().parse().unwrap();
        assert!(pages >= 2, "{pages}");
        assert!(!doc.insert_page_field(0, FieldKind::TocTitle));
    }
}
