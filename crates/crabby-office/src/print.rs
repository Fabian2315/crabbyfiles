//! Print / PDF model (Leap-30): page setup, a print-preview
//! model and a minimal pure-Rust PDF writer for Writer
//! documents, built on the Leap-29 deterministic model
//! pagination (repeated table headers included).
//!
//! Honesty contract: this is a *model* print path, not a
//! printer driver and not print-fidelity layout. Line breaks
//! come from documented glyph-class width estimates, the PDF
//! uses the PDF core Helvetica family (no embedded fonts, so
//! a viewer substitutes its own metrics), characters outside
//! WinAnsi are replaced with `?` and counted, and live fields
//! print their cached rendering. Nothing here talks to a
//! printer, a print spooler or a system PDF service; the
//! preview says all of this before any file is written.

use crate::writer::{Block, Document, PageGeometry, ParaStyle};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaperSize {
    Letter,
    A4,
    Legal,
}

impl PaperSize {
    pub fn label(self) -> &'static str {
        match self {
            Self::Letter => "US Letter",
            Self::A4 => "A4",
            Self::Legal => "US Legal",
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::Letter => "letter",
            Self::A4 => "a4",
            Self::Legal => "legal",
        }
    }
    pub fn from_code(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "letter" => Some(Self::Letter),
            "a4" => Some(Self::A4),
            "legal" => Some(Self::Legal),
            _ => None,
        }
    }
    /// (width, height) in points, portrait.
    pub fn points(self) -> (f32, f32) {
        match self {
            Self::Letter => (612.0, 792.0),
            Self::A4 => (595.28, 841.89),
            Self::Legal => (612.0, 1008.0),
        }
    }
    pub const ALL: [PaperSize; 3] = [Self::Letter, Self::A4, Self::Legal];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orientation {
    Portrait,
    Landscape,
}

impl Orientation {
    pub fn label(self) -> &'static str {
        match self {
            Self::Portrait => "Portrait",
            Self::Landscape => "Landscape",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PageSetup {
    pub paper: PaperSize,
    pub orientation: Orientation,
    /// Margin on every side, points (clamped on use so the
    /// text area never vanishes).
    pub margin_pt: f32,
    /// Header/footer templates; `{page}`, `{pages}` and
    /// `{title}` substitute per page. Empty = none.
    pub header: String,
    pub footer: String,
}

impl Default for PageSetup {
    fn default() -> Self {
        Self {
            paper: PaperSize::Letter,
            orientation: Orientation::Portrait,
            margin_pt: 72.0,
            header: String::new(),
            footer: "Page {page} of {pages}".into(),
        }
    }
}

impl PageSetup {
    pub fn page_points(&self) -> (f32, f32) {
        let (w, h) = self.paper.points();
        match self.orientation {
            Orientation::Portrait => (w, h),
            Orientation::Landscape => (h, w),
        }
    }
    pub fn margin(&self) -> f32 {
        let (w, h) = self.page_points();
        self.margin_pt
            .clamp(18.0, (w.min(h) / 2.0 - 36.0).max(18.0))
    }
    pub fn geometry(&self) -> PageGeometry {
        let (w, h) = self.page_points();
        let m = self.margin();
        PageGeometry {
            text_width_pt: (w - 2.0 * m).max(72.0),
            text_height_pt: (h - 2.0 * m).max(72.0),
        }
    }
    fn fill(&self, template: &str, title: &str, page: usize, pages: usize) -> String {
        template
            .replace("{page}", &page.to_string())
            .replace("{pages}", &pages.to_string())
            .replace("{title}", title)
    }
    pub fn summary(&self) -> String {
        format!(
            "{} {}, {:.0}pt margins, model pagination (not print fidelity)",
            self.paper.label(),
            self.orientation.label().to_lowercase(),
            self.margin()
        )
    }
}

/// One drawn line in the preview/PDF model.
#[derive(Clone, Debug, PartialEq)]
pub struct PrintLine {
    pub text: String,
    pub size_pt: f32,
    pub bold: bool,
    pub italic: bool,
    /// Indent from the left margin, points.
    pub indent_pt: f32,
    /// Repeated table header row drawn on a continuation
    /// page (not a stored data row).
    pub repeated_header: bool,
    /// Table row (cells joined for display) vs paragraph.
    pub table_row: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrintPage {
    pub number: usize,
    pub header: String,
    pub footer: String,
    pub lines: Vec<PrintLine>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrintPreview {
    pub setup: PageSetup,
    pub title: String,
    pub pages: Vec<PrintPage>,
    /// Characters the PDF writer will replace with `?`
    /// (outside WinAnsi), counted before writing.
    pub replaced_chars: usize,
    /// Live fields printing their cached rendering.
    pub field_count: usize,
    pub repeated_headers: usize,
}

impl PrintPreview {
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }
    /// Honesty lines shown in the GUI / CLI / agent report
    /// before any PDF is written.
    pub fn honesty_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("Setup: {}", self.setup.summary()),
            format!(
                "{} page(s) from model pagination; real font metrics will differ",
                self.page_count()
            ),
            "PDF uses core Helvetica, no embedded fonts; no printer or spooler is contacted".into(),
        ];
        if self.repeated_headers > 0 {
            lines.push(format!(
                "{} repeated table header row(s) drawn on continuation pages",
                self.repeated_headers
            ));
        }
        if self.field_count > 0 {
            lines.push(format!(
                "{} live field(s) print their cached rendering; refresh fields first if stale",
                self.field_count
            ));
        }
        if self.replaced_chars > 0 {
            lines.push(format!(
                "{} character(s) outside WinAnsi will print as ? in the PDF",
                self.replaced_chars
            ));
        }
        lines
    }
    pub fn report_text(&self) -> String {
        let mut out = format!("print preview: {}\n", self.title);
        for line in self.honesty_lines() {
            out.push_str(&format!("  {line}\n"));
        }
        for page in &self.pages {
            out.push_str(&format!(
                "page {}: {} line(s){}\n",
                page.number,
                page.lines.len(),
                if page.footer.is_empty() {
                    String::new()
                } else {
                    format!(", footer {:?}", page.footer)
                }
            ));
        }
        out
    }
}

fn winansi_ok(c: char) -> bool {
    matches!(c, '\u{20}'..='\u{7e}' | '\u{a0}'..='\u{ff}' | '\u{2013}' | '\u{2014}' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}' | '\u{2026}' | '\u{2022}')
}

/// Build the preview model: paginate under the setup, then
/// expand each span into drawn lines (paragraph lines via
/// the same model wrap the paginator used is approximated by
/// re-wrapping the span's text; table spans draw their rows,
/// preceded by the repeated header when the span says so).
pub fn print_preview(doc: &Document, setup: &PageSetup) -> PrintPreview {
    let pagination = doc.paginate(setup.geometry());
    let pages_total = pagination.page_count();
    let mut repeated_headers = 0usize;
    let mut pages = Vec::new();
    for (pi, spans) in pagination.pages.iter().enumerate() {
        let mut lines: Vec<PrintLine> = Vec::new();
        for span in spans {
            match doc.blocks.get(span.block) {
                Some(Block::Para(para)) => {
                    let (base_pt, style_bold) = para.style.defaults();
                    let text = para.text();
                    let wrapped: Vec<String> =
                        if matches!(para.field, Some(crate::writer::FieldKind::Toc { .. })) {
                            text.lines().map(str::to_string).collect()
                        } else {
                            crate::writer::model_wrap_public(
                                &text,
                                base_pt,
                                style_bold,
                                setup.geometry().text_width_pt,
                            )
                        };
                    for line in wrapped
                        .iter()
                        .skip(span.first_line)
                        .take(span.line_count.max(1))
                    {
                        lines.push(PrintLine {
                            text: line.clone(),
                            size_pt: base_pt,
                            bold: style_bold || para.runs.iter().any(|r| r.style.bold),
                            italic: para.style == ParaStyle::Quote
                                || para.runs.iter().any(|r| r.style.italic),
                            indent_pt: para.level as f32 * 14.0
                                + if para.style == ParaStyle::Quote {
                                    14.0
                                } else {
                                    0.0
                                },
                            repeated_header: false,
                            table_row: false,
                        });
                    }
                }
                Some(Block::Table(table)) => {
                    let row_line = |row: &[String], repeated: bool| PrintLine {
                        text: row.join("  |  "),
                        size_pt: 11.0,
                        bold: table.header_row
                            && (repeated || row.as_ptr() == table.cells[0].as_ptr()),
                        italic: false,
                        indent_pt: 0.0,
                        repeated_header: repeated,
                        table_row: true,
                    };
                    if span.repeated_header {
                        if let Some(header) = table.cells.first() {
                            lines.push(row_line(header, true));
                            repeated_headers += 1;
                        }
                    }
                    for row in table
                        .cells
                        .iter()
                        .skip(span.first_line)
                        .take(span.line_count)
                    {
                        lines.push(row_line(row, false));
                    }
                }
                None => {}
            }
        }
        pages.push(PrintPage {
            number: pi + 1,
            header: setup.fill(&setup.header, &doc.title, pi + 1, pages_total),
            footer: setup.fill(&setup.footer, &doc.title, pi + 1, pages_total),
            lines,
        });
    }
    let replaced_chars = pages
        .iter()
        .flat_map(|p| p.lines.iter())
        .flat_map(|l| l.text.chars())
        .filter(|c| !winansi_ok(*c))
        .count();
    let field_count = doc
        .blocks
        .iter()
        .filter(|b| matches!(b, Block::Para(p) if p.field.is_some()))
        .count();
    PrintPreview {
        setup: setup.clone(),
        title: doc.title.clone(),
        pages,
        replaced_chars,
        field_count,
        repeated_headers,
    }
}

fn pdf_escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\u{2013}' | '\u{2014}' => out.push('-'),
            '\u{2018}' | '\u{2019}' => out.push('\''),
            '\u{201c}' | '\u{201d}' => out.push('"'),
            '\u{2026}' => out.push_str("..."),
            '\u{2022}' => out.push('-'),
            c if winansi_ok(c) && (c as u32) < 0x100 => {
                if (c as u32) < 0x80 {
                    out.push(c);
                } else {
                    out.push_str(&format!("\\{:03o}", c as u32));
                }
            }
            _ => out.push('?'),
        }
    }
    out
}

/// Render the preview as a minimal PDF 1.4 file: one core
/// Helvetica family, uncompressed content streams, correct
/// xref offsets. Deterministic for a given preview.
pub fn preview_to_pdf(preview: &PrintPreview) -> Vec<u8> {
    let (page_w, page_h) = preview.setup.page_points();
    let margin = preview.setup.margin();
    // Objects: 1 catalog, 2 pages, 3-5 fonts, then per page
    // (page, content) pairs.
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let page_obj = |i: usize| 6 + i * 2;
    let kids: Vec<String> = (0..preview.pages.len())
        .map(|i| format!("{} 0 R", page_obj(i)))
        .collect();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            preview.pages.len()
        )
        .into_bytes(),
    );
    for (name, base) in [
        ("F1", "Helvetica"),
        ("F2", "Helvetica-Bold"),
        ("F3", "Helvetica-Oblique"),
    ] {
        let _ = name;
        objects.push(
            format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>"
            )
            .into_bytes(),
        );
    }
    for page in &preview.pages {
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w:.2} {page_h:.2}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> \
                 /Contents {} 0 R >>",
                page_obj(page.number - 1) + 1
            )
            .into_bytes(),
        );
        let mut stream = String::new();
        let mut draw = |text: &str, x: f32, y: f32, size: f32, font: &str| {
            if text.is_empty() {
                return;
            }
            stream.push_str(&format!(
                "BT /{font} {size:.1} Tf {x:.1} {y:.1} Td ({}) Tj ET\n",
                pdf_escape(text)
            ));
        };
        draw(&page.header, margin, page_h - margin / 2.0, 9.5, "F3");
        let mut y = page_h - margin;
        for line in &page.lines {
            y -= line.size_pt * 1.24;
            if y < margin / 2.0 {
                break;
            }
            let font = if line.bold {
                "F2"
            } else if line.italic {
                "F3"
            } else {
                "F1"
            };
            draw(&line.text, margin + line.indent_pt, y, line.size_pt, font);
        }
        draw(&page.footer, margin, margin / 2.0, 9.5, "F1");
        let mut content = format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes();
        content.extend_from_slice(stream.as_bytes());
        content.extend_from_slice(b"endstream");
        objects.push(content);
    }
    let mut out: Vec<u8> = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

pub fn export_pdf_model(doc: &Document, setup: &PageSetup) -> (Vec<u8>, PrintPreview) {
    let preview = print_preview(doc, setup);
    let pdf = preview_to_pdf(&preview);
    (pdf, preview)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{Paragraph, Table};

    fn long_table_doc() -> Document {
        let mut doc = Document::new("Report");
        doc.blocks = vec![
            Block::Para(Paragraph::styled("Report", ParaStyle::Title)),
            Block::Para(Paragraph::styled("Data", ParaStyle::Heading1)),
        ];
        let mut table = Table::new(80, 3);
        table.set(0, 0, "Name");
        table.set(0, 1, "Owner");
        table.set(0, 2, "State");
        for r in 1..80 {
            table.set(r, 0, format!("Item {r}"));
            table.set(r, 1, "Office");
            table.set(r, 2, "Done");
        }
        doc.blocks.push(Block::Table(table));
        doc
    }

    #[test]
    fn preview_repeats_header_and_counts_pages() {
        let doc = long_table_doc();
        let preview = print_preview(&doc, &PageSetup::default());
        assert!(preview.page_count() >= 2, "{}", preview.page_count());
        assert!(preview.repeated_headers >= 1);
        // First page has the real header once, not repeated.
        assert!(!preview.pages[0].lines.iter().any(|l| l.repeated_header));
        assert!(preview.pages[1].lines.iter().any(|l| l.repeated_header));
        assert_eq!(
            preview.pages[0].footer,
            "Page 1 of ".to_string() + &preview.page_count().to_string()
        );
        assert!(preview
            .honesty_lines()
            .iter()
            .any(|l| l.contains("repeated table header")));
    }

    #[test]
    fn pdf_is_structurally_sound_and_escapes() {
        let mut doc = long_table_doc();
        doc.blocks
            .push(Block::Para(Paragraph::new("Cost (est.) \\ 100% — café ☃")));
        let (pdf, preview) = export_pdf_model(&doc, &PageSetup::default());
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.starts_with("%PDF-1.4"));
        assert!(text.contains("%%EOF"));
        assert!(text.contains("/Count "));
        assert!(text.contains("Cost \\(est.\\)"));
        assert!(preview.replaced_chars >= 1, "snowman counted");
        // xref offsets point at object headers.
        let xref_pos = text.rfind("startxref").unwrap();
        let start: usize = text[xref_pos..]
            .lines()
            .nth(1)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(text[start..].starts_with("xref"));
    }

    #[test]
    fn page_setup_presets_and_landscape() {
        let a4 = PageSetup {
            paper: PaperSize::A4,
            ..Default::default()
        };
        assert!(a4.geometry().text_height_pt > PageSetup::default().geometry().text_height_pt);
        let land = PageSetup {
            orientation: Orientation::Landscape,
            ..Default::default()
        };
        assert!(land.geometry().text_width_pt > land.geometry().text_height_pt);
        assert_eq!(PaperSize::from_code("A4"), Some(PaperSize::A4));
        assert_eq!(PaperSize::from_code("tabloid"), None);
        // Absurd margins clamp instead of vanishing text area.
        let clamped = PageSetup {
            margin_pt: 10_000.0,
            ..Default::default()
        };
        assert!(clamped.geometry().text_width_pt >= 72.0);
    }
}
