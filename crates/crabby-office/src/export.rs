//! Interchange writing: Writer documents as `.docx` (OOXML)
//! or `.odt` (ODF), Sheets workbooks as `.xlsx` (OOXML) or
//! `.ods` (ODF) and Slides decks as `.pptx` (OOXML) or
//! `.odp` (ODF), built from the same models [`crate::import`]
//! reads into. Packages
//! are real zip files (OPC content types / relationships for
//! OOXML; stored-first `mimetype`, manifest, content / styles /
//! meta / settings for ODF) written with `crabby-core`'s own
//! `ZipWriter` — pure Rust, no new dependencies.
//!
//! Honest limits (no fidelity claim): only what the Crabby
//! models hold is written. There are no images, headers /
//! footers, footnotes, comments, hyperlinks or charts.
//! Conditional formatting (Leap-20) is written to `.xlsx`
//! (`<conditionalFormatting>` + `<dxfs>`) and, since Leap-24,
//! to `.ods` as standard `style:map` conditions (cell-is /
//! between / formula) plus LibreOffice `calcext:conditional-
//! formats` for every rule kind, with data validation as ODF
//! `table:content-validations`; stop-if-true and time-period
//! anchors have no ODF carrier and are documented in GAPS.md.
//! The `.pptx`
//! writer emits one master, the five Crabby layouts and a
//! minimal theme; the `.odp`
//! writer emits one master page and a 16:9 page layout. In
//! both, bar charts become labelled shapes, not an editable
//! chart part/object, and there are no transitions,
//! animations or image shapes to write (the model has none). Merged cells and column widths are
//! written to both `.xlsx` (`<mergeCells>` after `<sheetData>`,
//! covered cells style-only) and `.ods`. XLSX formula text is
//! translated to Excel's file spellings: the Crabby-only
//! alias `AVG` becomes `AVERAGE` and post-2007 functions
//! carry the `_xlfn.` future-function prefix Excel expects
//! (bare names would show `#NAME?`); ODS formulas are
//! converted to OpenFormula
//! (`of:=SUM([.A1:.A3])`, `AVG` -> `AVERAGE`). Cached values
//! are written alongside formulas in both formats, and
//! `fullCalcOnLoad` asks Excel to recalculate. Cells past the
//! grid (column XFD / row 1048576) are dropped, and characters
//! XML 1.0 cannot represent are stripped.

use std::collections::HashMap;

use crabby_core::ZipWriter;

use crate::sheet::{
    excel_serial_ymd, recalc_workbook, CellAddr, CellFormat, CellValue, CfKind, CfOp, CfRule,
    CfStyle, CfTextOp, CfThreshold, CfThresholdKind, DvErrorStyle, DvKind, DvRule,
    DynamicFilterKind, NumFmt, Sheet,
};
use crate::writer::{Align, Block, CharStyle, Document, ListKind, ParaStyle, Paragraph, Table};

const XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const CT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const OFFICE_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const CORE_PROPS_REL: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties";

/// Escape text for XML character data, stripping characters
/// XML 1.0 cannot represent (controls other than tab / LF / CR,
/// and the non-characters U+FFFE / U+FFFF).
fn esc_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Escape text for a double-quoted XML attribute value.
fn esc_attr(s: &str) -> String {
    esc_text(s).replace('"', "&quot;")
}

fn core_props(title: &str) -> String {
    format!(
        "{XML_DECL}<cp:coreProperties \
         xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" \
         xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
         <dc:title>{}</dc:title><dc:creator>Crabby Office</dc:creator>\
         <cp:lastModifiedBy>Crabby Office</cp:lastModifiedBy></cp:coreProperties>",
        esc_text(title)
    )
}

fn content_types(overrides: &[(&str, &str)]) -> String {
    let mut out = format!(
        "{XML_DECL}<Types xmlns=\"{CT_NS}\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>"
    );
    for (part, ct) in overrides {
        out.push_str(&format!(
            "<Override PartName=\"{part}\" ContentType=\"{ct}\"/>"
        ));
    }
    out.push_str("</Types>");
    out
}

fn root_rels(main_part: &str, main_type: &str) -> String {
    format!(
        "{XML_DECL}<Relationships xmlns=\"{REL_NS}\">\
         <Relationship Id=\"rId1\" Type=\"{OFFICE_REL}/{main_type}\" Target=\"{main_part}\"/>\
         <Relationship Id=\"rId2\" Type=\"{CORE_PROPS_REL}\" Target=\"docProps/core.xml\"/>\
         </Relationships>"
    )
}

// ---------------- DOCX ----------------

fn style_id(style: ParaStyle) -> &'static str {
    match style {
        ParaStyle::Normal => "Normal",
        ParaStyle::Title => "Title",
        ParaStyle::Heading1 => "Heading1",
        ParaStyle::Heading2 => "Heading2",
        ParaStyle::Heading3 => "Heading3",
        ParaStyle::Quote => "Quote",
        ParaStyle::Caption => "Caption",
    }
}

fn on_off(tag: &str, on: bool) -> String {
    if on {
        format!("<w:{tag}/>")
    } else {
        format!("<w:{tag} w:val=\"false\"/>")
    }
}

/// Run properties in CT_RPr schema order. Bold / italic /
/// strike / underline / size are always explicit so a run
/// that differs from its paragraph style (e.g. non-bold text
/// in a heading) survives in Word and in our own importer,
/// which starts from the style defaults.
fn run_props(style: &CharStyle) -> String {
    let mut out = String::from("<w:rPr>");
    out.push_str(&on_off("b", style.bold));
    out.push_str(&on_off("i", style.italic));
    out.push_str(&on_off("strike", style.strike));
    if let Some(color) = style.color {
        out.push_str(&format!("<w:color w:val=\"{:06X}\"/>", color & 0xFF_FFFF));
    }
    let half_points = (style.size_pt.clamp(4.0, 96.0) * 2.0).round() as i64;
    out.push_str(&format!("<w:sz w:val=\"{half_points}\"/>"));
    out.push_str(if style.underline {
        "<w:u w:val=\"single\"/>"
    } else {
        "<w:u w:val=\"none\"/>"
    });
    out.push_str("</w:rPr>");
    out
}

/// One run's text, with tabs and line breaks as the Word
/// elements for them (a literal newline inside `w:t` would
/// collapse to a space in Word).
fn run_xml(text: &str, style: &CharStyle) -> String {
    let mut out = String::from("<w:r>");
    out.push_str(&run_props(style));
    let mut buf = String::new();
    let flush = |out: &mut String, buf: &mut String| {
        if !buf.is_empty() {
            out.push_str("<w:t xml:space=\"preserve\">");
            out.push_str(&esc_text(buf));
            out.push_str("</w:t>");
            buf.clear();
        }
    };
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\t' => {
                flush(&mut out, &mut buf);
                out.push_str("<w:tab/>");
            }
            '\n' | '\r' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                flush(&mut out, &mut buf);
                out.push_str("<w:br/>");
            }
            _ => buf.push(c),
        }
    }
    flush(&mut out, &mut buf);
    out.push_str("</w:r>");
    out
}

fn paragraph_xml(para: &Paragraph, num_id: Option<u32>) -> String {
    let mut out = String::from("<w:p><w:pPr>");
    if para.style != ParaStyle::Normal {
        out.push_str(&format!("<w:pStyle w:val=\"{}\"/>", style_id(para.style)));
    }
    if let Some(num_id) = num_id {
        out.push_str(&format!(
            "<w:numPr><w:ilvl w:val=\"{}\"/><w:numId w:val=\"{num_id}\"/></w:numPr>",
            para.level.min(4)
        ));
    }
    let after = (para.space_after_pt.clamp(0.0, 72.0) * 20.0).round() as i64;
    out.push_str(&format!(
        "<w:spacing w:after=\"{after}\" w:line=\"276\" w:lineRule=\"auto\"/>"
    ));
    let jc = match para.align {
        Align::Left => None,
        Align::Center => Some("center"),
        Align::Right => Some("right"),
        Align::Justify => Some("both"),
    };
    if let Some(jc) = jc {
        out.push_str(&format!("<w:jc w:val=\"{jc}\"/>"));
    }
    out.push_str("</w:pPr>");
    for run in &para.runs {
        if !run.text.is_empty() {
            out.push_str(&run_xml(&run.text, &run.style));
        }
    }
    out.push_str("</w:p>");
    out
}

fn table_xml(table: &Table) -> String {
    let cols = table.cols().max(1);
    // Column weights -> twips across a 6.5in text width.
    let total: f32 = (0..cols)
        .map(|c| table.col_weights.get(c).copied().unwrap_or(1.0).max(0.05))
        .sum();
    let widths: Vec<i64> = (0..cols)
        .map(|c| {
            let w = table.col_weights.get(c).copied().unwrap_or(1.0).max(0.05);
            ((w / total) * 9360.0).round().max(120.0) as i64
        })
        .collect();
    let borders = ["top", "left", "bottom", "right", "insideH", "insideV"]
        .iter()
        .map(|edge| {
            format!("<w:{edge} w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"B0B7C3\"/>")
        })
        .collect::<String>();
    let mut out = format!(
        "<w:tbl><w:tblPr><w:tblW w:w=\"0\" w:type=\"auto\"/>\
         <w:tblBorders>{borders}</w:tblBorders></w:tblPr><w:tblGrid>"
    );
    for w in &widths {
        out.push_str(&format!("<w:gridCol w:w=\"{w}\"/>"));
    }
    out.push_str("</w:tblGrid>");
    let rows: Vec<&Vec<String>> = if table.cells.is_empty() {
        Vec::new()
    } else {
        table.cells.iter().collect()
    };
    for (ri, row) in rows.iter().enumerate() {
        out.push_str("<w:tr>");
        if ri == 0 && table.header_row {
            out.push_str("<w:trPr><w:tblHeader/></w:trPr>");
        }
        for c in 0..cols {
            let text = row.get(c).map(|s| s.as_str()).unwrap_or("");
            out.push_str(&format!(
                "<w:tc><w:tcPr><w:tcW w:w=\"{}\" w:type=\"dxa\"/></w:tcPr>",
                widths[c]
            ));
            // Cell text is plain in the model; newlines become
            // separate cell paragraphs, header cells are bold.
            let style = CharStyle {
                bold: ri == 0 && table.header_row,
                ..Default::default()
            };
            for line in text.split('\n') {
                out.push_str("<w:p>");
                if !line.is_empty() {
                    out.push_str(&run_xml(line, &style));
                }
                out.push_str("</w:p>");
            }
            out.push_str("</w:tc>");
        }
        out.push_str("</w:tr>");
    }
    if rows.is_empty() {
        out.push_str("<w:tr><w:tc><w:p/></w:tc></w:tr>");
    }
    out.push_str("</w:tbl>");
    out
}

/// Numbering definitions: abstract 0 = bullets, abstract 1 =
/// decimal. Each contiguous numbered run in the document gets
/// its own `w:num` (ids from 2 up; 1 is the shared bullet
/// list) so numbering restarts where the model restarts it
/// instead of continuing through the whole document.
fn numbering_xml(numbered_lists: u32) -> String {
    let mut out = format!(
        "{XML_DECL}<w:numbering \
         xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
    );
    for (abstract_id, fmt, text) in [(0, "bullet", "\u{2022}"), (1, "decimal", "%1.")] {
        out.push_str(&format!(
            "<w:abstractNum w:abstractNumId=\"{abstract_id}\">"
        ));
        out.push_str(if abstract_id == 0 {
            "<w:multiLevelType w:val=\"hybridMultilevel\"/>"
        } else {
            "<w:multiLevelType w:val=\"multilevel\"/>"
        });
        for level in 0..=4u32 {
            let left = 720 * (level + 1);
            out.push_str(&format!(
                "<w:lvl w:ilvl=\"{level}\"><w:start w:val=\"1\"/>\
                 <w:numFmt w:val=\"{fmt}\"/><w:lvlText w:val=\"{}\"/>\
                 <w:lvlJc w:val=\"left\"/>\
                 <w:pPr><w:ind w:left=\"{left}\" w:hanging=\"360\"/></w:pPr></w:lvl>",
                esc_attr(text)
            ));
        }
        out.push_str("</w:abstractNum>");
    }
    out.push_str("<w:num w:numId=\"1\"><w:abstractNumId w:val=\"0\"/></w:num>");
    for i in 0..numbered_lists {
        out.push_str(&format!(
            "<w:num w:numId=\"{}\"><w:abstractNumId w:val=\"1\"/></w:num>",
            i + 2
        ));
    }
    out.push_str("</w:numbering>");
    out
}

fn docx_styles_xml() -> String {
    // (styleId, display name, size pt, bold, italic, colour,
    // outline level, space before/after in twentieths of a pt)
    let styles: &[(
        &str,
        &str,
        f32,
        bool,
        bool,
        Option<&str>,
        Option<u32>,
        i64,
        i64,
    )] = &[
        ("Normal", "Normal", 11.0, false, false, None, None, 0, 120),
        (
            "Title",
            "Title",
            26.0,
            true,
            false,
            Some("1F3864"),
            None,
            0,
            160,
        ),
        (
            "Heading1",
            "heading 1",
            17.0,
            true,
            false,
            Some("1F3864"),
            Some(0),
            360,
            120,
        ),
        (
            "Heading2",
            "heading 2",
            14.0,
            true,
            false,
            Some("2E5496"),
            Some(1),
            280,
            100,
        ),
        (
            "Heading3",
            "heading 3",
            12.0,
            true,
            false,
            Some("2E5496"),
            Some(2),
            240,
            80,
        ),
        (
            "Quote",
            "Quote",
            11.0,
            false,
            true,
            Some("404040"),
            None,
            120,
            120,
        ),
        (
            "Caption",
            "Caption",
            9.5,
            false,
            true,
            Some("595959"),
            None,
            60,
            120,
        ),
    ];
    let mut out = format!(
        "{XML_DECL}<w:styles \
         xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
         <w:docDefaults><w:rPrDefault><w:rPr>\
         <w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\"/>\
         <w:sz w:val=\"22\"/><w:szCs w:val=\"22\"/></w:rPr></w:rPrDefault>\
         <w:pPrDefault><w:pPr><w:spacing w:after=\"120\" w:line=\"276\" \
         w:lineRule=\"auto\"/></w:pPr></w:pPrDefault></w:docDefaults>"
    );
    for (id, name, size, bold, italic, color, outline, before, after) in styles {
        let default = if *id == "Normal" {
            " w:default=\"1\""
        } else {
            ""
        };
        out.push_str(&format!(
            "<w:style w:type=\"paragraph\" w:styleId=\"{id}\"{default}>\
             <w:name w:val=\"{name}\"/>"
        ));
        if *id != "Normal" {
            out.push_str("<w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/>");
        }
        out.push_str("<w:qFormat/><w:pPr>");
        if outline.is_some() || id.starts_with("Heading") || *id == "Title" {
            out.push_str("<w:keepNext/>");
        }
        out.push_str(&format!(
            "<w:spacing w:before=\"{before}\" w:after=\"{after}\"/>"
        ));
        if let Some(level) = outline {
            out.push_str(&format!("<w:outlineLvl w:val=\"{level}\"/>"));
        }
        out.push_str("</w:pPr><w:rPr>");
        if *bold {
            out.push_str("<w:b/>");
        }
        if *italic {
            out.push_str("<w:i/>");
        }
        if let Some(color) = color {
            out.push_str(&format!("<w:color w:val=\"{color}\"/>"));
        }
        let half = (size * 2.0).round() as i64;
        out.push_str(&format!(
            "<w:sz w:val=\"{half}\"/><w:szCs w:val=\"{half}\"/>"
        ));
        out.push_str("</w:rPr></w:style>");
    }
    out.push_str("</w:styles>");
    out
}

/// Export a Writer document as `.docx` bytes.
pub fn export_docx(doc: &Document) -> Vec<u8> {
    // Assign numbering ids: bullets share numId 1; each
    // contiguous numbered run gets a fresh numId so it
    // restarts at 1.
    let mut num_ids: Vec<Option<u32>> = Vec::with_capacity(doc.blocks.len());
    let mut numbered_lists = 0u32;
    let mut in_numbered = false;
    for block in &doc.blocks {
        match block {
            Block::Para(p) if p.list == ListKind::Bullet => {
                num_ids.push(Some(1));
                in_numbered = false;
            }
            Block::Para(p) if p.list == ListKind::Numbered => {
                if !in_numbered {
                    numbered_lists += 1;
                    in_numbered = true;
                }
                num_ids.push(Some(numbered_lists + 1));
            }
            _ => {
                num_ids.push(None);
                in_numbered = false;
            }
        }
    }

    let mut body = String::new();
    if doc.blocks.is_empty() {
        body.push_str("<w:p/>");
    }
    for (block, num_id) in doc.blocks.iter().zip(&num_ids) {
        match block {
            Block::Para(p) => body.push_str(&paragraph_xml(p, *num_id)),
            Block::Table(t) => body.push_str(&table_xml(t)),
        }
    }
    let document = format!(
        "{XML_DECL}<w:document \
         xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" \
         xmlns:r=\"{OFFICE_REL}\"><w:body>{body}\
         <w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/>\
         <w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\" \
         w:header=\"720\" w:footer=\"720\" w:gutter=\"0\"/></w:sectPr>\
         </w:body></w:document>"
    );
    let doc_rels = format!(
        "{XML_DECL}<Relationships xmlns=\"{REL_NS}\">\
         <Relationship Id=\"rId1\" Type=\"{OFFICE_REL}/styles\" Target=\"styles.xml\"/>\
         <Relationship Id=\"rId2\" Type=\"{OFFICE_REL}/numbering\" Target=\"numbering.xml\"/>\
         </Relationships>"
    );
    let types = content_types(&[
        (
            "/word/document.xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        ),
        (
            "/word/styles.xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml",
        ),
        (
            "/word/numbering.xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml",
        ),
        (
            "/docProps/core.xml",
            "application/vnd.openxmlformats-package.core-properties+xml",
        ),
    ]);
    let mut zip = ZipWriter::new();
    zip.add_file("[Content_Types].xml", types.as_bytes(), true);
    zip.add_file(
        "_rels/.rels",
        root_rels("word/document.xml", "officeDocument").as_bytes(),
        true,
    );
    zip.add_file("word/document.xml", document.as_bytes(), true);
    zip.add_file("word/_rels/document.xml.rels", doc_rels.as_bytes(), true);
    zip.add_file("word/styles.xml", docx_styles_xml().as_bytes(), true);
    zip.add_file(
        "word/numbering.xml",
        numbering_xml(numbered_lists).as_bytes(),
        true,
    );
    zip.add_file("docProps/core.xml", core_props(&doc.title).as_bytes(), true);
    zip.finish()
}

// ---------------- XLSX ----------------

/// Excel sheet names: at most 31 chars, none of `[]:*?/\`,
/// not blank, unique case-insensitively within the workbook.
fn sheet_names(sheets: &[Sheet]) -> Vec<String> {
    let mut used: Vec<String> = Vec::new();
    let mut names = Vec::with_capacity(sheets.len());
    for (i, sheet) in sheets.iter().enumerate() {
        let cleaned: String = sheet
            .name
            .chars()
            .map(|c| {
                if matches!(c, '[' | ']' | ':' | '*' | '?' | '/' | '\\')
                    || (c as u32) < 0x20
                    || matches!(
                        c,
                        '\u{200b}'..='\u{200f}'
                            | '\u{202a}'..='\u{202e}'
                            | '\u{2060}'
                            | '\u{feff}'
                    )
                {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let mut base: String = cleaned
            .trim()
            .trim_matches('\'')
            .trim()
            .chars()
            .take(31)
            .collect();
        if base.is_empty() || base.eq_ignore_ascii_case("History") {
            base = format!("Sheet{}", i + 1);
        }
        let mut name = base.clone();
        let mut n = 2;
        while used.iter().any(|u| u.eq_ignore_ascii_case(&name)) {
            let suffix = format!(" ({n})");
            let keep = 31usize.saturating_sub(suffix.chars().count());
            name = format!("{}{suffix}", base.chars().take(keep).collect::<String>());
            n += 1;
        }
        used.push(name.clone());
        names.push(name);
    }
    names
}

fn num_fmt_id(fmt: NumFmt) -> u32 {
    // ECMA-376 built-in ids; the importer maps them back.
    match fmt {
        NumFmt::General => 0,
        NumFmt::Fixed2 => 2,    // 0.00
        NumFmt::Thousands => 3, // #,##0
        NumFmt::Percent => 10,  // 0.00%
        NumFmt::Currency => 44, // accounting _("$"* #,##0.00_)
    }
}

/// Deduplicated style tables for `xl/styles.xml`.
#[derive(Default)]
struct XlsxStyles {
    fonts: Vec<(bool, bool, Option<u32>)>,
    fills: Vec<Option<u32>>,
    xfs: Vec<(u32, usize, usize, bool)>, // numFmtId, fontId, fillId, align_right
    /// Differential formats: colour filters (Leap-18, with a
    /// sentinel preserving explicit no-fill/automatic) and
    /// conditional formatting (Leap-20, sentinel `None`).
    dxfs: Vec<(CfStyle, Option<(Option<u32>, bool)>)>,
}

impl XlsxStyles {
    fn new() -> Self {
        // Fills 0 and 1 are reserved (none / gray125).
        Self {
            fonts: vec![(false, false, None)],
            fills: vec![None, None],
            xfs: vec![(0, 0, 0, false)],
            dxfs: Vec::new(),
        }
    }

    fn dxf_index(&mut self, colour: Option<u32>, font: bool) -> usize {
        let colour = colour.map(|c| c & 0xFF_FFFF);
        let style = if font {
            CfStyle {
                ink: colour,
                ..Default::default()
            }
        } else {
            CfStyle {
                fill: colour,
                ..Default::default()
            }
        };
        self.dxf_entry(style, Some((colour, font)))
    }

    fn cf_dxf_index(&mut self, style: CfStyle) -> usize {
        let style = CfStyle {
            fill: style.fill.map(|c| c & 0xFF_FFFF),
            ink: style.ink.map(|c| c & 0xFF_FFFF),
            ..style
        };
        self.dxf_entry(style, None)
    }

    fn dxf_entry(&mut self, style: CfStyle, sentinel: Option<(Option<u32>, bool)>) -> usize {
        let entry = (style, sentinel);
        match self.dxfs.iter().position(|d| *d == entry) {
            Some(i) => i,
            None => {
                self.dxfs.push(entry);
                self.dxfs.len() - 1
            }
        }
    }

    fn xf_index(&mut self, format: &CellFormat) -> usize {
        let font = (format.bold, format.italic, format.ink);
        let font_id = match self.fonts.iter().position(|f| *f == font) {
            Some(i) => i,
            None => {
                self.fonts.push(font);
                self.fonts.len() - 1
            }
        };
        let fill_id = match format.fill {
            None => 0,
            Some(color) => match self.fills.iter().position(|f| *f == Some(color)) {
                Some(i) => i,
                None => {
                    self.fills.push(Some(color));
                    self.fills.len() - 1
                }
            },
        };
        let xf = (
            num_fmt_id(format.num_fmt),
            font_id,
            fill_id,
            format.align_right,
        );
        match self.xfs.iter().position(|x| *x == xf) {
            Some(i) => i,
            None => {
                self.xfs.push(xf);
                self.xfs.len() - 1
            }
        }
    }

    fn xml(&self) -> String {
        let mut out = format!(
            "{XML_DECL}<styleSheet \
             xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">"
        );
        out.push_str(&format!("<fonts count=\"{}\">", self.fonts.len()));
        for (bold, italic, ink) in &self.fonts {
            out.push_str("<font>");
            if *bold {
                out.push_str("<b/>");
            }
            if *italic {
                out.push_str("<i/>");
            }
            out.push_str("<sz val=\"11\"/>");
            match ink {
                Some(color) => {
                    out.push_str(&format!("<color rgb=\"FF{:06X}\"/>", color & 0xFF_FFFF))
                }
                None => out.push_str("<color theme=\"1\"/>"),
            }
            out.push_str("<name val=\"Calibri\"/><family val=\"2\"/></font>");
        }
        out.push_str("</fonts>");
        out.push_str(&format!("<fills count=\"{}\">", self.fills.len()));
        out.push_str("<fill><patternFill patternType=\"none\"/></fill>");
        out.push_str("<fill><patternFill patternType=\"gray125\"/></fill>");
        for fill in self.fills.iter().skip(2) {
            let rgb = format!("FF{:06X}", fill.unwrap_or(0) & 0xFF_FFFF);
            out.push_str(&format!(
                "<fill><patternFill patternType=\"solid\">\
                 <fgColor rgb=\"{rgb}\"/><bgColor rgb=\"{rgb}\"/>\
                 </patternFill></fill>"
            ));
        }
        out.push_str("</fills>");
        out.push_str("<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>");
        out.push_str(
            "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>",
        );
        out.push_str(&format!("<cellXfs count=\"{}\">", self.xfs.len()));
        for (num_fmt, font_id, fill_id, align_right) in &self.xfs {
            out.push_str(&format!(
                "<xf numFmtId=\"{num_fmt}\" fontId=\"{font_id}\" fillId=\"{fill_id}\" \
                 borderId=\"0\" xfId=\"0\""
            ));
            if *num_fmt != 0 {
                out.push_str(" applyNumberFormat=\"1\"");
            }
            if *font_id != 0 {
                out.push_str(" applyFont=\"1\"");
            }
            if *fill_id != 0 {
                out.push_str(" applyFill=\"1\"");
            }
            if *align_right {
                out.push_str(" applyAlignment=\"1\"><alignment horizontal=\"right\"/></xf>");
            } else {
                out.push_str("/>");
            }
        }
        out.push_str("</cellXfs>");
        out.push_str(
            "<cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles>",
        );
        if !self.dxfs.is_empty() {
            // Differential formats (colour filters Leap-18,
            // conditional formatting Leap-20). Excel stores
            // the dxf fill colour in bgColor.
            out.push_str(&format!("<dxfs count=\"{}\">", self.dxfs.len()));
            for (style, sentinel) in &self.dxfs {
                out.push_str("<dxf>");
                if style.bold.is_some()
                    || style.italic.is_some()
                    || style.ink.is_some()
                    || *sentinel == Some((None, true))
                {
                    out.push_str("<font>");
                    if let Some(bold) = style.bold {
                        out.push_str(if bold { "<b/>" } else { "<b val=\"0\"/>" });
                    }
                    if let Some(italic) = style.italic {
                        out.push_str(if italic { "<i/>" } else { "<i val=\"0\"/>" });
                    }
                    match style.ink {
                        Some(c) => {
                            out.push_str(&format!("<color rgb=\"FF{:06X}\"/>", c & 0xFF_FFFF))
                        }
                        None if *sentinel == Some((None, true)) => {
                            out.push_str("<color auto=\"1\"/>")
                        }
                        None => {}
                    }
                    out.push_str("</font>");
                }
                match style.fill {
                    Some(c) => out.push_str(&format!(
                        "<fill><patternFill><bgColor rgb=\"FF{:06X}\"/></patternFill></fill>",
                        c & 0xFF_FFFF
                    )),
                    None if *sentinel == Some((None, false)) => {
                        out.push_str("<fill><patternFill patternType=\"none\"/></fill>")
                    }
                    None => {}
                }
                out.push_str("</dxf>");
            }
            out.push_str("</dxfs>");
        }
        out.push_str("</styleSheet>");
        out
    }
}

/// Cached `<v>` payload for a value: (t attribute, v text).
/// `None` means no value element (empty cell / empty result).
fn cached_value(
    value: &CellValue,
    shared: &mut SharedStrings,
) -> Option<(Option<&'static str>, String)> {
    match value {
        CellValue::Empty => None,
        CellValue::Number(n) if n.is_finite() => Some((None, format!("{n:?}"))),
        CellValue::Number(_) => Some((Some("e"), "#NUM!".into())),
        CellValue::Bool(b) => Some((Some("b"), if *b { "1" } else { "0" }.into())),
        CellValue::Text(s) => Some((Some("s"), shared.intern(s).to_string())),
        CellValue::Error(e) => {
            // Only Excel's own error codes are valid cached
            // values; Crabby-only codes (#CYCLE!) map to
            // #VALUE! in the cache (the formula, if any, is
            // preserved and recalculated on load).
            let code = match e.as_str() {
                "#DIV/0!" | "#VALUE!" | "#REF!" | "#NAME?" | "#NUM!" | "#N/A" | "#NULL!" => {
                    e.as_str()
                }
                _ => "#VALUE!",
            };
            Some((Some("e"), code.into()))
        }
    }
}

#[derive(Default)]
struct SharedStrings {
    map: HashMap<String, usize>,
    list: Vec<String>,
    total: usize,
}

impl SharedStrings {
    fn intern(&mut self, s: &str) -> usize {
        self.total += 1;
        if let Some(i) = self.map.get(s) {
            return *i;
        }
        let i = self.list.len();
        self.map.insert(s.to_string(), i);
        self.list.push(s.to_string());
        i
    }

    fn xml(&self) -> String {
        let mut out = format!(
            "{XML_DECL}<sst \
             xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
             count=\"{}\" uniqueCount=\"{}\">",
            self.total,
            self.list.len()
        );
        for s in &self.list {
            out.push_str("<si><t xml:space=\"preserve\">");
            out.push_str(&esc_text(s));
            out.push_str("</t></si>");
        }
        out.push_str("</sst>");
        out
    }
}

fn worksheet_xml(sheet: &Sheet, styles: &mut XlsxStyles, shared: &mut SharedStrings) -> String {
    // Recalculate a clone so cached values are present even
    // for cells inserted directly into the public map.
    let mut sheet = sheet.clone();
    sheet.recalc();

    // Merges fully inside the Excel grid; a merge reaching past
    // it is dropped rather than written invalid.
    let mut merges: Vec<(CellAddr, CellAddr)> = sheet
        .merges
        .iter()
        .copied()
        .filter(|(a, b)| a.col <= b.col && a.row <= b.row && b.col <= 16_383 && b.row <= 1_048_575)
        .collect();
    merges.sort_by_key(|(a, _)| (a.row, a.col));
    let covered = |addr: CellAddr| {
        merges.iter().any(|(a, b)| {
            addr != *a
                && addr.col >= a.col
                && addr.col <= b.col
                && addr.row >= a.row
                && addr.row <= b.row
        })
    };
    let mut cells: Vec<(CellAddr, &crate::sheet::Cell)> = sheet
        .cells
        .iter()
        .filter(|(addr, _)| addr.col <= 16_383 && addr.row <= 1_048_575)
        .map(|(addr, cell)| (*addr, cell))
        .collect();
    cells.sort_by_key(|(addr, _)| (addr.row, addr.col));

    let mut out = format!(
        "{XML_DECL}<worksheet \
         xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
         xmlns:r=\"{OFFICE_REL}\">"
    );
    {
        // Dimension spans cells and merges (a merge anchor may
        // be empty while its covered range still extends the
        // used area, as Excel writes it).
        let mut lo: Option<CellAddr> = None;
        let mut hi: Option<CellAddr> = None;
        for addr in cells
            .iter()
            .map(|(a, _)| *a)
            .chain(merges.iter().flat_map(|(a, b)| [*a, *b]))
        {
            lo = Some(match lo {
                None => addr,
                Some(l) => CellAddr::new(l.col.min(addr.col), l.row.min(addr.row)),
            });
            hi = Some(match hi {
                None => addr,
                Some(h) => CellAddr::new(h.col.max(addr.col), h.row.max(addr.row)),
            });
        }
        if let (Some(lo), Some(hi)) = (lo, hi) {
            out.push_str(&format!("<dimension ref=\"{}:{}\"/>", lo.name(), hi.name()));
        }
    }
    if sheet.freeze == (0, 0) {
        out.push_str("<sheetViews><sheetView workbookViewId=\"0\"/></sheetViews>");
    } else {
        let (fc, fr) = sheet.freeze;
        let active = match (fc > 0, fr > 0) {
            (true, true) => "bottomRight",
            (true, false) => "topRight",
            _ => "bottomLeft",
        };
        out.push_str(&format!(
            "<sheetViews><sheetView workbookViewId=\"0\">\
             <pane xSplit=\"{fc}\" ySplit=\"{fr}\" topLeftCell=\"{}\" activePane=\"{active}\" state=\"frozen\"/>\
             <selection pane=\"{active}\" activeCell=\"{}\" sqref=\"{}\"/></sheetView></sheetViews>",
            CellAddr::new(fc, fr).name(),
            CellAddr::new(fc, fr).name(),
            CellAddr::new(fc, fr).name(),
        ));
    }
    out.push_str("<sheetFormatPr defaultRowHeight=\"15\"/>");
    if !sheet.col_widths.is_empty() {
        out.push_str("<cols>");
        for (col, px) in &sheet.col_widths {
            if *col > 16_383 {
                continue;
            }
            // Inverse of the importer's px = width * 7 + 5.
            let width = ((px - 5.0) / 7.0).clamp(2.0, 80.0);
            out.push_str(&format!(
                "<col min=\"{}\" max=\"{}\" width=\"{width:.2}\" customWidth=\"1\"/>",
                col + 1,
                col + 1
            ));
        }
        out.push_str("</cols>");
    }
    out.push_str("<sheetData>");
    let mut current_row: Option<u32> = None;
    for (addr, cell) in &cells {
        if current_row != Some(addr.row) {
            if current_row.is_some() {
                out.push_str("</row>");
            }
            if sheet.row_hidden(addr.row) {
                out.push_str(&format!("<row r=\"{}\" hidden=\"1\">", addr.row + 1));
            } else {
                out.push_str(&format!("<row r=\"{}\">", addr.row + 1));
            }
            current_row = Some(addr.row);
        }
        let xf = styles.xf_index(&cell.format);
        let value = sheet.value(*addr);
        if covered(*addr) {
            // Only the merge anchor carries a value in Excel;
            // covered cells keep formatting only.
            if xf != 0 {
                out.push_str(&format!("<c r=\"{}\" s=\"{xf}\"/>", addr.name()));
            }
        } else if cell.is_formula() {
            // Formula text as typed (without the leading =),
            // plus the cached result. A text result is t="str"
            // with the literal string, not a shared string.
            let (t, v) = match &value {
                CellValue::Text(s) => (Some("str"), Some(esc_text(s))),
                other => match cached_value(other, shared) {
                    Some((t, v)) => (t, Some(v)),
                    None => (None, None),
                },
            };
            out.push_str(&format!("<c r=\"{}\" s=\"{xf}\"", addr.name()));
            if let Some(t) = t {
                out.push_str(&format!(" t=\"{t}\""));
            }
            out.push_str(&format!(
                "><f>{}</f>",
                esc_text(&xlsx_formula_text(cell.input[1..].trim()))
            ));
            if let Some(v) = v {
                out.push_str(&format!("<v>{v}</v>"));
            }
            out.push_str("</c>");
        } else {
            match cached_value(&value, shared) {
                Some((t, v)) => {
                    out.push_str(&format!("<c r=\"{}\" s=\"{xf}\"", addr.name()));
                    if let Some(t) = t {
                        out.push_str(&format!(" t=\"{t}\""));
                    }
                    out.push_str(&format!("><v>{v}</v></c>"));
                }
                None => {
                    // Style-only cell; skip entirely when it
                    // carries no formatting either.
                    if xf != 0 {
                        out.push_str(&format!("<c r=\"{}\" s=\"{xf}\"/>", addr.name()));
                    }
                }
            }
        }
    }
    if current_row.is_some() {
        out.push_str("</row>");
    }
    out.push_str("</sheetData>");
    if !merges.is_empty() {
        // CT_Worksheet sequence: mergeCells follows sheetData
        // (before conditionalFormatting etc., which we never
        // emit).
        out.push_str(&format!("<mergeCells count=\"{}\">", merges.len()));
        for (a, b) in &merges {
            out.push_str(&format!("<mergeCell ref=\"{}:{}\"/>", a.name(), b.name()));
        }
        out.push_str("</mergeCells>");
    }
    if let Some(f) = &sheet.filter {
        // CT_Worksheet: autoFilter follows mergeCells.
        out.push_str(&format!("<autoFilter ref=\"{}\">", f.reference()));
        for (col, column) in &f.criteria {
            if let Some(top) = &column.top {
                out.push_str(&format!(
                    "<filterColumn colId=\"{}\"><top10 top=\"{}\" percent=\"{}\" val=\"{}\"/></filterColumn>",
                    col - f.lo.col,
                    if top.bottom { 0 } else { 1 },
                    top.percent as u8,
                    top.count
                ));
                continue;
            }
            if let Some(colour) = &column.colour {
                let dxf = styles.dxf_index(colour.colour, colour.font);
                out.push_str(&format!(
                    "<filterColumn colId=\"{}\"><colorFilter dxfId=\"{dxf}\" cellColor=\"{}\"/></filterColumn>",
                    col - f.lo.col,
                    if colour.font { 0 } else { 1 }
                ));
                continue;
            }
            if let Some(dynamic) = &column.dynamic {
                // val/maxVal carry the computed bounds Excel
                // expects: live average for above/below, the
                // anchored day range for date kinds. Quarter/
                // month kinds carry no bounds.
                let (val, max_val) = match dynamic.kind {
                    DynamicFilterKind::AboveAverage | DynamicFilterKind::BelowAverage => {
                        let nums: Vec<f64> = ((f.lo.row + 1)..=f.hi.row)
                            .filter_map(|r| match sheet.value(CellAddr::new(*col, r)) {
                                CellValue::Number(n) if n.is_finite() => Some(n),
                                _ => None,
                            })
                            .collect();
                        if nums.is_empty() {
                            (dynamic.val, dynamic.max_val)
                        } else {
                            (Some(nums.iter().sum::<f64>() / nums.len() as f64), None)
                        }
                    }
                    _ => match dynamic.day_bounds() {
                        Some((lo, hi)) => (Some(lo as f64), Some(hi as f64)),
                        None => (dynamic.val, dynamic.max_val),
                    },
                };
                out.push_str(&format!(
                    "<filterColumn colId=\"{}\"><dynamicFilter type=\"{}\"",
                    col - f.lo.col,
                    dynamic.kind.xlsx_type()
                ));
                if let Some(v) = val {
                    out.push_str(&format!(" val=\"{v}\""));
                }
                if let Some(v) = max_val {
                    out.push_str(&format!(" maxVal=\"{v}\""));
                }
                out.push_str("/></filterColumn>");
                continue;
            }
            if column.is_custom() {
                // Excel Custom AutoFilter (Leap-17): at most
                // two criteria in the file format; the model
                // accepts more for own-format use, export
                // writes the first two (the UI prompt produces
                // at most two, matching Excel).
                out.push_str(&format!(
                    "<filterColumn colId=\"{}\"><customFilters{}>",
                    col - f.lo.col,
                    if column.custom_and && column.custom.len() > 1 {
                        " and=\"1\""
                    } else {
                        ""
                    }
                ));
                for c in column.custom.iter().take(2) {
                    out.push_str(&format!(
                        "<customFilter operator=\"{}\" val=\"{}\"/>",
                        c.op.xlsx_operator(),
                        esc_attr(&c.xlsx_value())
                    ));
                }
                out.push_str("</customFilters></filterColumn>");
                continue;
            }
            out.push_str(&format!(
                "<filterColumn colId=\"{}\"><filters{}>",
                col - f.lo.col,
                if column.include_blanks {
                    " blank=\"1\""
                } else {
                    ""
                }
            ));
            for v in &column.allowed {
                out.push_str(&format!("<filter val=\"{}\"/>", esc_attr(v)));
            }
            out.push_str("</filters></filterColumn>");
        }
        out.push_str("</autoFilter>");
    }
    // CFVO element for visual CF thresholds (Leap-21).
    fn cfvo_xml(threshold: &CfThreshold) -> String {
        match &threshold.value {
            Some(v) => format!(
                "<cfvo type=\"{}\" val=\"{}\"/>",
                threshold.kind.token(),
                esc_attr(v)
            ),
            None => format!("<cfvo type=\"{}\"/>", threshold.kind.token()),
        }
    }
    // Conditional formatting (Leap-20, visual kinds Leap-21):
    // one element per rule,
    // priority = model order. Text rules carry the formula
    // Excel itself writes for them; the model re-derives the
    // test from type/operator/text on import.
    for (i, rule) in sheet.cf_rules.iter().enumerate() {
        // Visual rules carry no dxf unless a style was also set.
        let dxf_attr = if rule.style.is_empty()
            && matches!(
                rule.kind,
                CfKind::ColorScale { .. } | CfKind::DataBar { .. } | CfKind::IconSet { .. }
            ) {
            String::new()
        } else {
            format!(" dxfId=\"{}\"", styles.cf_dxf_index(rule.style))
        };
        let stop = if rule.stop_if_true {
            " stopIfTrue=\"1\""
        } else {
            ""
        };
        let (rule_type, extra_attrs, formulas, inner): (&str, String, Vec<String>, String) =
            match &rule.kind {
                CfKind::CellIs { op, value, value2 } => (
                    "cellIs",
                    format!(" operator=\"{}\"", op.token()),
                    std::iter::once(value.clone())
                        .chain(value2.iter().cloned())
                        .collect(),
                    String::new(),
                ),
                CfKind::Text { op, text } => {
                    let quoted = format!("\"{}\"", text.replace('"', "\"\""));
                    let anchor = rule.lo.name();
                    let formula = match op {
                        CfTextOp::Contains => {
                            format!("NOT(ISERROR(SEARCH({quoted},{anchor})))")
                        }
                        CfTextOp::NotContains => {
                            format!("ISERROR(SEARCH({quoted},{anchor}))")
                        }
                        CfTextOp::BeginsWith => {
                            format!("LEFT({anchor},LEN({quoted}))={quoted}")
                        }
                        CfTextOp::EndsWith => {
                            format!("RIGHT({anchor},LEN({quoted}))={quoted}")
                        }
                        CfTextOp::Equal => format!("{anchor}={quoted}"),
                    };
                    let rule_type = match op {
                        CfTextOp::Equal => "cellIs",
                        _ => "containsText",
                    };
                    let operator = match op {
                        CfTextOp::Equal => "equal".to_string(),
                        _ => op.token().to_string(),
                    };
                    (
                        rule_type,
                        format!(" operator=\"{operator}\" text=\"{}\"", esc_attr(text)),
                        vec![formula],
                        String::new(),
                    )
                }
                CfKind::Duplicate { unique } => (
                    if *unique {
                        "uniqueValues"
                    } else {
                        "duplicateValues"
                    },
                    String::new(),
                    Vec::new(),
                    String::new(),
                ),
                CfKind::Top {
                    count,
                    percent,
                    bottom,
                } => (
                    "top10",
                    format!(
                        " rank=\"{count}\"{}{}",
                        if *percent { " percent=\"1\"" } else { "" },
                        if *bottom { " bottom=\"1\"" } else { "" }
                    ),
                    Vec::new(),
                    String::new(),
                ),
                CfKind::AboveAverage { below, equal } => (
                    "aboveAverage",
                    format!(
                        "{}{}",
                        if *below { " aboveAverage=\"0\"" } else { "" },
                        if *equal { " equalAverage=\"1\"" } else { "" }
                    ),
                    Vec::new(),
                    String::new(),
                ),
                CfKind::Formula(expr) => (
                    "expression",
                    String::new(),
                    vec![expr.clone()],
                    String::new(),
                ),
                CfKind::ColorScale { stops } => {
                    let mut inner = String::from("<colorScale>");
                    for (threshold, _) in stops {
                        inner.push_str(&cfvo_xml(threshold));
                    }
                    for (_, colour) in stops {
                        inner.push_str(&format!("<color rgb=\"FF{:06X}\"/>", colour & 0xFF_FFFF));
                    }
                    inner.push_str("</colorScale>");
                    ("colorScale", String::new(), Vec::new(), inner)
                }
                CfKind::DataBar {
                    min,
                    max,
                    colour,
                    show_value,
                } => {
                    let inner = format!(
                        "<dataBar{}>{}{}<color rgb=\"FF{:06X}\"/></dataBar>",
                        if *show_value { "" } else { " showValue=\"0\"" },
                        cfvo_xml(min),
                        cfvo_xml(max),
                        colour & 0xFF_FFFF
                    );
                    ("dataBar", String::new(), Vec::new(), inner)
                }
                CfKind::IconSet {
                    set,
                    thresholds,
                    reverse,
                    show_value,
                } => {
                    let mut inner = format!(
                        "<iconSet iconSet=\"{}\"{}{}>",
                        esc_attr(set),
                        if *show_value { "" } else { " showValue=\"0\"" },
                        if *reverse { " reverse=\"1\"" } else { "" }
                    );
                    for threshold in thresholds {
                        inner.push_str(&cfvo_xml(threshold));
                    }
                    inner.push_str("</iconSet>");
                    ("iconSet", String::new(), Vec::new(), inner)
                }
                CfKind::TimePeriod { period, .. } => (
                    "timePeriod",
                    format!(" timePeriod=\"{}\"", esc_attr(period)),
                    Vec::new(),
                    String::new(),
                ),
            };
        out.push_str(&format!(
            "<conditionalFormatting sqref=\"{}\"><cfRule type=\"{rule_type}\"{extra_attrs} priority=\"{}\"{dxf_attr}{stop}>",
            rule.reference(),
            i + 1
        ));
        for formula in &formulas {
            out.push_str(&format!(
                "<formula>{}</formula>",
                esc_text(&xlsx_formula_text(formula.trim().trim_start_matches('=')))
            ));
        }
        out.push_str(&inner);
        out.push_str("</cfRule></conditionalFormatting>");
    }
    // Data validation (Leap-22): CT_Worksheet order puts
    // dataValidations after conditionalFormatting. OOXML
    // showDropDown is inverted (1 = hide the dropdown); the
    // model keeps honest polarity, so flip here and on import.
    if !sheet.dv_rules.is_empty() {
        out.push_str(&format!(
            "<dataValidations count=\"{}\">",
            sheet.dv_rules.len()
        ));
        for rule in &sheet.dv_rules {
            let (operator, formula1, formula2): (Option<CfOp>, String, Option<String>) =
                match &rule.kind {
                    DvKind::Whole {
                        op,
                        formula1,
                        formula2,
                    }
                    | DvKind::Decimal {
                        op,
                        formula1,
                        formula2,
                    }
                    | DvKind::Time {
                        op,
                        formula1,
                        formula2,
                    }
                    | DvKind::TextLength {
                        op,
                        formula1,
                        formula2,
                    } => (Some(*op), formula1.clone(), formula2.clone()),
                    DvKind::Date {
                        op,
                        formula1,
                        formula2,
                    } => (
                        Some(*op),
                        dv_date_operand(formula1),
                        formula2.as_ref().map(|f| dv_date_operand(f)),
                    ),
                    DvKind::List { items } => (
                        None,
                        format!("\"{}\"", items.join(",").replace('"', "\"\"")),
                        None,
                    ),
                    DvKind::ListRange { lo, hi } => (
                        None,
                        format!(
                            "${}${}:${}${}",
                            CellAddr::col_letters(lo.col),
                            lo.row + 1,
                            CellAddr::col_letters(hi.col),
                            hi.row + 1
                        ),
                        None,
                    ),
                    DvKind::Custom { formula } => (None, formula.clone(), None),
                };
            out.push_str(&format!(
                "<dataValidation type=\"{}\"{} allowBlank=\"{}\" showDropDown=\"{}\" showErrorMessage=\"{}\" showInputMessage=\"{}\" errorStyle=\"{}\"",
                rule.kind.type_token(),
                operator
                    .map(|op| format!(" operator=\"{}\"", op.token()))
                    .unwrap_or_default(),
                rule.allow_blank as u8,
                (!rule.show_dropdown) as u8,
                rule.show_error as u8,
                rule.show_prompt as u8,
                rule.error_style.token(),
            ));
            if !rule.error_title.is_empty() {
                out.push_str(&format!(" errorTitle=\"{}\"", esc_attr(&rule.error_title)));
            }
            if !rule.error_message.is_empty() {
                out.push_str(&format!(" error=\"{}\"", esc_attr(&rule.error_message)));
            }
            if !rule.prompt_title.is_empty() {
                out.push_str(&format!(
                    " promptTitle=\"{}\"",
                    esc_attr(&rule.prompt_title)
                ));
            }
            if !rule.prompt_message.is_empty() {
                out.push_str(&format!(" prompt=\"{}\"", esc_attr(&rule.prompt_message)));
            }
            out.push_str(&format!(" sqref=\"{}\">", rule.reference()));
            out.push_str(&format!(
                "<formula1>{}</formula1>",
                esc_text(&xlsx_formula_text(formula1.trim().trim_start_matches('=')))
            ));
            if let Some(formula2) = &formula2 {
                out.push_str(&format!(
                    "<formula2>{}</formula2>",
                    esc_text(&xlsx_formula_text(formula2.trim().trim_start_matches('=')))
                ));
            }
            out.push_str("</dataValidation>");
        }
        out.push_str("</dataValidations>");
    }
    out.push_str("</worksheet>");
    out
}

/// XLSX date-validation operand: an ISO date in the model
/// becomes its Excel serial (formula1 must be a formula;
/// `2026-01-01` bare would parse as arithmetic in Excel).
/// Numbers, refs and formulas pass through unchanged.
fn dv_date_operand(text: &str) -> String {
    let t = text.trim();
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() == 3 && parts[0].len() == 4 {
        if let (Ok(y), Ok(m), Ok(d)) = (
            parts[0].parse::<i64>(),
            parts[1].parse::<u32>(),
            parts[2].parse::<u32>(),
        ) {
            // Days from civil (Howard Hinnant's algorithm),
            // then offset to the Excel 1900 system (serial 1 =
            // 1900-01-01, with the fictitious 1900-02-29).
            let yy = if m <= 2 { y - 1 } else { y };
            let era = yy.div_euclid(400);
            let yoe = yy.rem_euclid(400);
            let mp = ((m + 9) % 12) as i64;
            let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            let days = era * 146_097 + doe - 719_468; // since 1970-01-01
            let serial = days + 25_569; // 1970-01-01 = serial 25569
            if serial >= 1 {
                return serial.to_string();
            }
        }
    }
    text.to_string()
}

/// Formula text for an XLSX `<f>` element (also conditional-
/// formatting and data-validation formulas). Post-2007
/// functions are stored by Excel with the `_xlfn.`
/// future-function prefix (dynamic arrays `_xlfn._xlws.`);
/// writing the bare name would show `#NAME?` in Excel.
/// (COUNTIFS/SUMIFS/AVERAGEIFS are native to the format and
/// stay bare.) The Crabby-only alias `AVG` becomes Excel's
/// `AVERAGE`. The importer strips the prefixes back off.
/// Occurrences inside string literals, longer identifiers
/// (e.g. `MYXLOOKUP`) and bare defined-name references
/// (no following `(`) are left alone.
fn xlsx_formula_text(body: &str) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '"' => {
                out.push('"');
                i += 1;
                while i < chars.len() {
                    out.push(chars[i]);
                    if chars[i] == '"' {
                        i += 1;
                        if chars.get(i) == Some(&'"') {
                            out.push('"');
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '.'))
                {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                let upper = ident.to_ascii_uppercase();
                if upper == "AVG" && chars.get(i) == Some(&'(') {
                    // Crabby-only alias; Excel's name is AVERAGE
                    // (ODS conversion already did this).
                    out.push_str("AVERAGE");
                } else if matches!(
                    upper.as_str(),
                    "SORT" | "SORTBY" | "UNIQUE" | "FILTER" | "SEQUENCE"
                ) && chars.get(i) == Some(&'(')
                {
                    // Dynamic-array functions Excel stores with
                    // the _xlfn._xlws. spelling (Leap-25).
                    out.push_str("_xlfn._xlws.");
                    out.push_str(&upper);
                } else if matches!(
                    upper.as_str(),
                    "XLOOKUP"
                        | "XMATCH"
                        | "MAXIFS"
                        | "MINIFS"
                        | "TEXTJOIN"
                        | "IFS"
                        | "IFNA"
                        | "ISOWEEKNUM"
                        | "DAYS"
                        | "NETWORKDAYS.INTL"
                        | "WORKDAY.INTL"
                        | "MODE.SNGL"
                        | "MODE.MULT"
                        | "UNICHAR"
                        | "UNICODE"
                        | "PERCENTILE.INC"
                        | "PERCENTILE.EXC"
                        | "QUARTILE.INC"
                        | "QUARTILE.EXC"
                        | "RANK.EQ"
                        | "RANK.AVG"
                        | "COVARIANCE.P"
                        | "COVARIANCE.S"
                        | "STDEV.S"
                        | "STDEV.P"
                        | "VAR.S"
                        | "VAR.P"
                        | "FORECAST.LINEAR"
                        | "SWITCH"
                        | "XOR"
                        | "CEILING.MATH"
                        | "FLOOR.MATH"
                        | "ISFORMULA"
                        | "FORMULATEXT"
                        | "CONCAT"
                        | "TAKE"
                        | "DROP"
                        | "HSTACK"
                        | "VSTACK"
                        | "TOCOL"
                        | "TOROW"
                        | "WRAPROWS"
                        | "WRAPCOLS"
                        | "EXPAND"
                        | "CHOOSECOLS"
                        | "CHOOSEROWS"
                        | "TEXTSPLIT"
                        | "RANDARRAY"
                        | "TEXTBEFORE"
                        | "TEXTAFTER"
                        | "VALUETOTEXT"
                        | "ARRAYTOTEXT"
                        | "REGEXTEST"
                        | "REGEXEXTRACT"
                        | "REGEXREPLACE"
                        | "GROUPBY"
                        | "PIVOTBY"
                        | "PERCENTOF"
                        | "LET"
                        | "LAMBDA"
                        | "MAP"
                        | "REDUCE"
                        | "SCAN"
                        | "BYROW"
                        | "BYCOL"
                        | "MAKEARRAY"
                        | "ISOMITTED"
                        | "NORM.DIST"
                        | "NORM.S.DIST"
                        | "NORM.INV"
                        | "NORM.S.INV"
                        | "LOGNORM.DIST"
                        | "LOGNORM.INV"
                        | "EXPON.DIST"
                        | "WEIBULL.DIST"
                        | "BINOM.DIST"
                        | "BINOM.INV"
                        | "BINOM.DIST.RANGE"
                        | "POISSON.DIST"
                        | "HYPGEOM.DIST"
                        | "NEGBINOM.DIST"
                        | "GAMMA.DIST"
                        | "GAMMA.INV"
                        | "GAMMALN.PRECISE"
                        | "BETA.DIST"
                        | "BETA.INV"
                        | "CHISQ.DIST"
                        | "CHISQ.DIST.RT"
                        | "CHISQ.INV"
                        | "CHISQ.INV.RT"
                        | "F.DIST"
                        | "F.DIST.RT"
                        | "F.INV"
                        | "F.INV.RT"
                        | "T.DIST"
                        | "T.DIST.2T"
                        | "T.DIST.RT"
                        | "T.INV"
                        | "T.INV.2T"
                        | "CONFIDENCE.NORM"
                        | "CONFIDENCE.T"
                        | "ERF.PRECISE"
                        | "ERFC.PRECISE"
                        | "T.TEST"
                        | "F.TEST"
                        | "CHISQ.TEST"
                        | "Z.TEST"
                        // 2013 bitwise family (chief lane 4,
                        // 2026-12-23); BESSEL* are legacy and
                        // stay bare.
                        | "BITAND"
                        | "BITOR"
                        | "BITXOR"
                        | "BITLSHIFT"
                        | "BITRSHIFT"
                        | "ACOT"
                        | "ACOTH"
                        | "COT"
                        | "COTH"
                        | "CSC"
                        | "CSCH"
                        | "SEC"
                        | "SECH"
                        | "BASE"
                        | "DECIMAL"
                        | "FLOOR.PRECISE"
                        | "CEILING.PRECISE"
                        | "ISO.CEILING"
                        | "ARABIC"
                        | "COMBINA"
                        | "PERMUTATIONA"
                        | "AGGREGATE"
                        | "MUNIT"
                        // 2013 text/information names (chief
                        // lane 4, 2026-12-23); ASC/DBCS/JIS/
                        // BAHTTEXT/PHONETIC/CELL/ERROR.TYPE/
                        // INFO/ISERR/ISEVEN/ISODD are legacy
                        // and stay bare.
                        | "NUMBERVALUE"
                        | "SHEET"
                        | "SHEETS"
                ) && chars.get(i) == Some(&'(')
                {
                    out.push_str("_xlfn.");
                    out.push_str(&upper);
                } else {
                    out.push_str(&ident);
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Export a workbook (one or more sheets) as `.xlsx` bytes.
/// `active` is the initially selected tab index.
pub fn export_xlsx(sheets: &[Sheet], active: usize) -> Vec<u8> {
    let fallback;
    let sheets: &[Sheet] = if sheets.is_empty() {
        fallback = [Sheet::new("Sheet1")];
        &fallback
    } else {
        sheets
    };
    // Workbook recalc on clones so cross-sheet cached values
    // are correct even if the caller never linked the sheets.
    let mut owned: Vec<Sheet> = sheets.to_vec();
    recalc_workbook(&mut owned);
    let sheets: &[Sheet] = &owned;
    let names = sheet_names(sheets);
    let active = active.min(sheets.len() - 1);

    let mut styles = XlsxStyles::new();
    let mut shared = SharedStrings::default();
    let sheet_parts: Vec<String> = sheets
        .iter()
        .map(|sheet| worksheet_xml(sheet, &mut styles, &mut shared))
        .collect();
    let has_shared = !shared.list.is_empty();

    let mut workbook = format!(
        "{XML_DECL}<workbook \
         xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
         xmlns:r=\"{OFFICE_REL}\">\
         <bookViews><workbookView activeTab=\"{active}\"/></bookViews><sheets>"
    );
    for (i, name) in names.iter().enumerate() {
        workbook.push_str(&format!(
            "<sheet name=\"{}\" sheetId=\"{}\" r:id=\"rId{}\"/>",
            esc_attr(name),
            i + 1,
            i + 1
        ));
    }
    workbook.push_str("</sheets>");
    // Defined names (Leap-3), sheet-local scope so two sheets
    // may reuse a name; absolute refs, quoted sheet name.
    let mut defined = String::new();
    for (i, sheet) in sheets.iter().enumerate() {
        for named in sheet.defined_names() {
            let abs = |a: crate::sheet::CellAddr| {
                format!(
                    "${}${}",
                    crate::sheet::CellAddr::col_letters(a.col),
                    a.row + 1
                )
            };
            let range = if named.lo == named.hi {
                abs(named.lo)
            } else {
                format!("{}:{}", abs(named.lo), abs(named.hi))
            };
            let quoted = format!("'{}'", names[i].replace('\'', "''"));
            defined.push_str(&format!(
                "<definedName name=\"{}\" localSheetId=\"{i}\">{}\u{21}{range}</definedName>",
                esc_attr(&named.name),
                esc_text(&quoted),
            ));
        }
    }
    if !defined.is_empty() {
        workbook.push_str("<definedNames>");
        workbook.push_str(&defined);
        workbook.push_str("</definedNames>");
    }
    workbook.push_str("<calcPr calcId=\"191029\" fullCalcOnLoad=\"1\"/></workbook>");

    let mut workbook_rels = format!("{XML_DECL}<Relationships xmlns=\"{REL_NS}\">");
    for i in 0..sheets.len() {
        workbook_rels.push_str(&format!(
            "<Relationship Id=\"rId{}\" Type=\"{OFFICE_REL}/worksheet\" \
             Target=\"worksheets/sheet{}.xml\"/>",
            i + 1,
            i + 1
        ));
    }
    let mut next_rid = sheets.len() + 1;
    workbook_rels.push_str(&format!(
        "<Relationship Id=\"rId{next_rid}\" Type=\"{OFFICE_REL}/styles\" Target=\"styles.xml\"/>"
    ));
    next_rid += 1;
    if has_shared {
        workbook_rels.push_str(&format!(
            "<Relationship Id=\"rId{next_rid}\" Type=\"{OFFICE_REL}/sharedStrings\" \
             Target=\"sharedStrings.xml\"/>"
        ));
    }
    workbook_rels.push_str("</Relationships>");

    let mut overrides: Vec<(String, &'static str)> = vec![(
        "/xl/workbook.xml".into(),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    )];
    for i in 0..sheets.len() {
        overrides.push((
            format!("/xl/worksheets/sheet{}.xml", i + 1),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
        ));
    }
    overrides.push((
        "/xl/styles.xml".into(),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml",
    ));
    if has_shared {
        overrides.push((
            "/xl/sharedStrings.xml".into(),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml",
        ));
    }
    overrides.push((
        "/docProps/core.xml".into(),
        "application/vnd.openxmlformats-package.core-properties+xml",
    ));
    let override_refs: Vec<(&str, &str)> = overrides
        .iter()
        .map(|(part, ct)| (part.as_str(), *ct))
        .collect();

    let title = names.first().cloned().unwrap_or_default();
    let mut zip = ZipWriter::new();
    zip.add_file(
        "[Content_Types].xml",
        content_types(&override_refs).as_bytes(),
        true,
    );
    zip.add_file(
        "_rels/.rels",
        root_rels("xl/workbook.xml", "officeDocument").as_bytes(),
        true,
    );
    zip.add_file("xl/workbook.xml", workbook.as_bytes(), true);
    zip.add_file("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes(), true);
    for (i, part) in sheet_parts.iter().enumerate() {
        zip.add_file(
            &format!("xl/worksheets/sheet{}.xml", i + 1),
            part.as_bytes(),
            true,
        );
    }
    zip.add_file("xl/styles.xml", styles.xml().as_bytes(), true);
    if has_shared {
        zip.add_file("xl/sharedStrings.xml", shared.xml().as_bytes(), true);
    }
    zip.add_file("docProps/core.xml", core_props(&title).as_bytes(), true);
    zip.finish()
}

// ---------------- ODS ----------------

const ODS_MIME: &str = "application/vnd.oasis.opendocument.spreadsheet";
const ODF_NS: &str = "xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
    xmlns:style=\"urn:oasis:names:tc:opendocument:xmlns:style:1.0\" \
    xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\" \
    xmlns:table=\"urn:oasis:names:tc:opendocument:xmlns:table:1.0\" \
    xmlns:number=\"urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0\" \
    xmlns:fo=\"urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0\" \
    xmlns:svg=\"urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0\" \
    xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
    xmlns:meta=\"urn:oasis:names:tc:opendocument:xmlns:meta:1.0\" \
    xmlns:draw=\"urn:oasis:names:tc:opendocument:xmlns:drawing:1.0\" \
    xmlns:presentation=\"urn:oasis:names:tc:opendocument:xmlns:presentation:1.0\" \
    xmlns:of=\"urn:oasis:names:tc:opendocument:xmlns:of:1.2\" \
    xmlns:calcext=\"urn:org:documentfoundation:names:experimental:calc:xmlns:calcext:1.0\"";

/// ODF table names: none of `[]:*?/\`, not blank, unique
/// case-insensitively. Unlike Excel there is no 31-char cap.
fn ods_sheet_names(sheets: &[Sheet]) -> Vec<String> {
    let mut used: Vec<String> = Vec::new();
    let mut names = Vec::with_capacity(sheets.len());
    for (i, sheet) in sheets.iter().enumerate() {
        let cleaned: String = sheet
            .name
            .chars()
            .map(|c| {
                if matches!(c, '[' | ']' | ':' | '*' | '?' | '/' | '\\') || (c as u32) < 0x20 {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let mut base: String = cleaned.trim().chars().take(255).collect();
        if base.is_empty() {
            base = format!("Sheet{}", i + 1);
        }
        let mut name = base.clone();
        let mut n = 2;
        while used.iter().any(|u| u.eq_ignore_ascii_case(&name)) {
            name = format!("{base} ({n})");
            n += 1;
        }
        used.push(name.clone());
        names.push(name);
    }
    names
}

/// Convert a Crabby formula body (no leading `=`) to
/// OpenFormula: refs become `[.A1]` / `[.$A$1]`, ranges
/// `[.A1:.B3]`, argument separators `;`, `AVG` becomes
/// `AVERAGE`, bare `TRUE`/`FALSE` become `TRUE()`/`FALSE()`.
/// String literals pass through verbatim (both grammars escape
/// a quote by doubling it).
fn crabby_formula_to_odf(body: &str) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let read_ident = |chars: &[char], start: usize| -> (String, usize) {
        let mut j = start;
        while j < chars.len()
            && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '_' | '$' | '.'))
        {
            j += 1;
        }
        (chars[start..j].iter().collect(), j)
    };
    let is_ref = |s: &str| !s.contains(['_', '.']) && CellAddr::parse(s).is_some();
    // ODF sheet qualifier for a Crabby sheet name.
    let odf_sheet = |name: &str| -> String {
        let bare = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
            && !name.chars().next().unwrap().is_ascii_digit();
        if bare {
            format!("${name}")
        } else {
            format!("$'{}'", name.replace('\'', "''"))
        }
    };
    // Inside an array constant OpenFormula separates columns
    // with `|` and rows with `;` (Crabby/Excel: `,` and `;`),
    // and TRUE/FALSE stay bare constants, not TRUE().
    let mut array_depth = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if array_depth > 0 && c != '"' {
            match c {
                ',' => out.push('|'),
                '{' => {
                    array_depth += 1;
                    out.push(c);
                }
                '}' => {
                    array_depth -= 1;
                    out.push(c);
                }
                _ => out.push(c),
            }
            i += 1;
            continue;
        }
        match c {
            '{' => {
                array_depth += 1;
                out.push(c);
                i += 1;
            }
            '\'' => {
                // 'My Sheet'!A1[:B2] -> [$'My Sheet'.A1:.B2]
                let mut name = String::new();
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\'' {
                        if chars.get(i + 1) == Some(&'\'') {
                            name.push('\'');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    name.push(chars[i]);
                    i += 1;
                }
                if chars.get(i) == Some(&'!') {
                    let (cell, next) = read_ident(&chars, i + 1);
                    if is_ref(&cell) {
                        if chars.get(next) == Some(&':') {
                            let (end, after) = read_ident(&chars, next + 1);
                            if is_ref(&end) {
                                out.push_str(&format!(
                                    "[{}.{}:.{}]",
                                    odf_sheet(&name),
                                    cell.to_ascii_uppercase(),
                                    end.to_ascii_uppercase()
                                ));
                                i = after;
                                continue;
                            }
                        }
                        out.push_str(&format!(
                            "[{}.{}]",
                            odf_sheet(&name),
                            cell.to_ascii_uppercase()
                        ));
                        i = next;
                        continue;
                    }
                    // Sheet-qualified defined name: ODF named
                    // ranges are document-scoped; emit the bare
                    // name (documented in GAPS).
                    out.push_str(&cell);
                    i = next;
                    continue;
                }
                out.push_str(&format!("'{name}'"));
            }
            '"' => {
                out.push('"');
                i += 1;
                while i < chars.len() {
                    out.push(chars[i]);
                    if chars[i] == '"' {
                        if chars.get(i + 1) == Some(&'"') {
                            out.push('"');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            ',' => {
                out.push(';');
                i += 1;
            }
            c if c.is_ascii_alphabetic() || c == '_' || c == '$' => {
                let (ident, next) = read_ident(&chars, i);
                let upper = ident.to_ascii_uppercase();
                if chars.get(next) == Some(&'!') {
                    // Sheet!A1[:B2] / Sheet!Name
                    let (cell, after) = read_ident(&chars, next + 1);
                    if is_ref(&cell) {
                        if chars.get(after) == Some(&':') {
                            // A1:B2 or A1:Sheet!B2
                            let (mut end, mut end_after) = read_ident(&chars, after + 1);
                            if chars.get(end_after) == Some(&'!') {
                                let (e2, a2) = read_ident(&chars, end_after + 1);
                                end = e2;
                                end_after = a2;
                            }
                            if is_ref(&end) {
                                out.push_str(&format!(
                                    "[{}.{}:.{}]",
                                    odf_sheet(&ident),
                                    cell.to_ascii_uppercase(),
                                    end.to_ascii_uppercase()
                                ));
                                i = end_after;
                                continue;
                            }
                        }
                        out.push_str(&format!(
                            "[{}.{}]",
                            odf_sheet(&ident),
                            cell.to_ascii_uppercase()
                        ));
                        i = after;
                        continue;
                    }
                    out.push_str(&cell);
                    i = after;
                    continue;
                }
                if chars.get(next) == Some(&':') {
                    // 3-D Sheet1:Sheet3!A1[:B2]
                    let (second, after_second) = read_ident(&chars, next + 1);
                    if !second.is_empty() && chars.get(after_second) == Some(&'!') {
                        let (cell, after) = read_ident(&chars, after_second + 1);
                        if is_ref(&cell) {
                            let mut end = cell.clone();
                            let mut end_after = after;
                            if chars.get(after) == Some(&':') {
                                let (e, a) = read_ident(&chars, after + 1);
                                if is_ref(&e) {
                                    end = e;
                                    end_after = a;
                                }
                            }
                            out.push_str(&format!(
                                "[{}.{}:{}.{}]",
                                odf_sheet(&ident),
                                cell.to_ascii_uppercase(),
                                odf_sheet(&second),
                                end.to_ascii_uppercase()
                            ));
                            i = end_after;
                            continue;
                        }
                    }
                }
                if is_ref(&ident) {
                    // Range `A1:B3` is one bracketed reference.
                    if chars.get(next) == Some(&':') {
                        let (end, after) = read_ident(&chars, next + 1);
                        if is_ref(&end) {
                            out.push_str(&format!("[.{}:.{}]", upper, end.to_ascii_uppercase()));
                            i = after;
                            continue;
                        }
                    }
                    out.push_str(&format!("[.{upper}]"));
                    i = next;
                } else if chars.get(next) == Some(&'(') {
                    // MAXIFS/MINIFS are not in OpenFormula 1.2;
                    // LibreOffice writes (and expects) the
                    // COM.MICROSOFT. spelling, plain MAXIFS is
                    // #NAME? there (checked headless 2026-12-17).
                    out.push_str(match upper.as_str() {
                        "AVG" => "AVERAGE",
                        "MAXIFS" => "COM.MICROSOFT.MAXIFS",
                        "MINIFS" => "COM.MICROSOFT.MINIFS",
                        // 2010 statistics renames are likewise
                        // outside OpenFormula 1.2; LibreOffice
                        // spells them COM.MICROSOFT.* (unverified
                        // headless for this family, see GAPS.md).
                        "MODE.SNGL" => "COM.MICROSOFT.MODE.SNGL",
                        "MODE.MULT" => "COM.MICROSOFT.MODE.MULT",
                        "PERCENTILE.INC" => "COM.MICROSOFT.PERCENTILE.INC",
                        "PERCENTILE.EXC" => "COM.MICROSOFT.PERCENTILE.EXC",
                        "QUARTILE.INC" => "COM.MICROSOFT.QUARTILE.INC",
                        "QUARTILE.EXC" => "COM.MICROSOFT.QUARTILE.EXC",
                        "RANK.EQ" => "COM.MICROSOFT.RANK.EQ",
                        "RANK.AVG" => "COM.MICROSOFT.RANK.AVG",
                        // Leap-6 2010 spellings, same rule
                        // (LibreOffice recalculation unverified).
                        "COVARIANCE.P" => "COM.MICROSOFT.COVARIANCE.P",
                        "COVARIANCE.S" => "COM.MICROSOFT.COVARIANCE.S",
                        "STDEV.S" => "COM.MICROSOFT.STDEV.S",
                        "STDEV.P" => "COM.MICROSOFT.STDEV.P",
                        "VAR.S" => "COM.MICROSOFT.VAR.S",
                        "VAR.P" => "COM.MICROSOFT.VAR.P",
                        "FORECAST.LINEAR" => "COM.MICROSOFT.FORECAST.LINEAR",
                        // Leap-25 dynamic-array family: outside
                        // OpenFormula 1.2, LibreOffice spelling
                        // is COM.MICROSOFT.* (recalculation
                        // unverified headless for this family).
                        "SORT" => "COM.MICROSOFT.SORT",
                        "SORTBY" => "COM.MICROSOFT.SORTBY",
                        "UNIQUE" => "COM.MICROSOFT.UNIQUE",
                        "FILTER" => "COM.MICROSOFT.FILTER",
                        "SEQUENCE" => "COM.MICROSOFT.SEQUENCE",
                        "TAKE" => "COM.MICROSOFT.TAKE",
                        "DROP" => "COM.MICROSOFT.DROP",
                        "HSTACK" => "COM.MICROSOFT.HSTACK",
                        "VSTACK" => "COM.MICROSOFT.VSTACK",
                        "TOCOL" => "COM.MICROSOFT.TOCOL",
                        "TOROW" => "COM.MICROSOFT.TOROW",
                        "WRAPROWS" => "COM.MICROSOFT.WRAPROWS",
                        "WRAPCOLS" => "COM.MICROSOFT.WRAPCOLS",
                        "EXPAND" => "COM.MICROSOFT.EXPAND",
                        "CHOOSECOLS" => "COM.MICROSOFT.CHOOSECOLS",
                        "CHOOSEROWS" => "COM.MICROSOFT.CHOOSEROWS",
                        "TEXTSPLIT" => "COM.MICROSOFT.TEXTSPLIT",
                        "RANDARRAY" => "COM.MICROSOFT.RANDARRAY",
                        "TEXTBEFORE" => "COM.MICROSOFT.TEXTBEFORE",
                        "TEXTAFTER" => "COM.MICROSOFT.TEXTAFTER",
                        "VALUETOTEXT" => "COM.MICROSOFT.VALUETOTEXT",
                        "ARRAYTOTEXT" => "COM.MICROSOFT.ARRAYTOTEXT",
                        "REGEXTEST" => "COM.MICROSOFT.REGEXTEST",
                        "REGEXEXTRACT" => "COM.MICROSOFT.REGEXEXTRACT",
                        "REGEXREPLACE" => "COM.MICROSOFT.REGEXREPLACE",
                        "GROUPBY" => "COM.MICROSOFT.GROUPBY",
                        "PIVOTBY" => "COM.MICROSOFT.PIVOTBY",
                        "PERCENTOF" => "COM.MICROSOFT.PERCENTOF",
                        "LET" => "COM.MICROSOFT.LET",
                        "LAMBDA" => "COM.MICROSOFT.LAMBDA",
                        "MAP" => "COM.MICROSOFT.MAP",
                        "REDUCE" => "COM.MICROSOFT.REDUCE",
                        "SCAN" => "COM.MICROSOFT.SCAN",
                        "BYROW" => "COM.MICROSOFT.BYROW",
                        "BYCOL" => "COM.MICROSOFT.BYCOL",
                        "MAKEARRAY" => "COM.MICROSOFT.MAKEARRAY",
                        "ISOMITTED" => "COM.MICROSOFT.ISOMITTED",
                        "NORM.DIST" => "COM.MICROSOFT.NORM.DIST",
                        "NORM.S.DIST" => "COM.MICROSOFT.NORM.S.DIST",
                        "NORM.INV" => "COM.MICROSOFT.NORM.INV",
                        "NORM.S.INV" => "COM.MICROSOFT.NORM.S.INV",
                        "LOGNORM.DIST" => "COM.MICROSOFT.LOGNORM.DIST",
                        "LOGNORM.INV" => "COM.MICROSOFT.LOGNORM.INV",
                        "EXPON.DIST" => "COM.MICROSOFT.EXPON.DIST",
                        "WEIBULL.DIST" => "COM.MICROSOFT.WEIBULL.DIST",
                        "BINOM.DIST" => "COM.MICROSOFT.BINOM.DIST",
                        "BINOM.INV" => "COM.MICROSOFT.BINOM.INV",
                        "BINOM.DIST.RANGE" => "COM.MICROSOFT.BINOM.DIST.RANGE",
                        "POISSON.DIST" => "COM.MICROSOFT.POISSON.DIST",
                        "HYPGEOM.DIST" => "COM.MICROSOFT.HYPGEOM.DIST",
                        "NEGBINOM.DIST" => "COM.MICROSOFT.NEGBINOM.DIST",
                        "GAMMA.DIST" => "COM.MICROSOFT.GAMMA.DIST",
                        "GAMMA.INV" => "COM.MICROSOFT.GAMMA.INV",
                        "GAMMALN.PRECISE" => "COM.MICROSOFT.GAMMALN.PRECISE",
                        "BETA.DIST" => "COM.MICROSOFT.BETA.DIST",
                        "BETA.INV" => "COM.MICROSOFT.BETA.INV",
                        "CHISQ.DIST" => "COM.MICROSOFT.CHISQ.DIST",
                        "CHISQ.DIST.RT" => "COM.MICROSOFT.CHISQ.DIST.RT",
                        "CHISQ.INV" => "COM.MICROSOFT.CHISQ.INV",
                        "CHISQ.INV.RT" => "COM.MICROSOFT.CHISQ.INV.RT",
                        "F.DIST" => "COM.MICROSOFT.F.DIST",
                        "F.DIST.RT" => "COM.MICROSOFT.F.DIST.RT",
                        "F.INV" => "COM.MICROSOFT.F.INV",
                        "F.INV.RT" => "COM.MICROSOFT.F.INV.RT",
                        "T.DIST" => "COM.MICROSOFT.T.DIST",
                        "T.DIST.2T" => "COM.MICROSOFT.T.DIST.2T",
                        "T.DIST.RT" => "COM.MICROSOFT.T.DIST.RT",
                        "T.INV" => "COM.MICROSOFT.T.INV",
                        "T.INV.2T" => "COM.MICROSOFT.T.INV.2T",
                        "CONFIDENCE.NORM" => "COM.MICROSOFT.CONFIDENCE.NORM",
                        "CONFIDENCE.T" => "COM.MICROSOFT.CONFIDENCE.T",
                        "ERF.PRECISE" => "COM.MICROSOFT.ERF.PRECISE",
                        "ERFC.PRECISE" => "COM.MICROSOFT.ERFC.PRECISE",
                        "T.TEST" => "COM.MICROSOFT.T.TEST",
                        "F.TEST" => "COM.MICROSOFT.F.TEST",
                        "CHISQ.TEST" => "COM.MICROSOFT.CHISQ.TEST",
                        "Z.TEST" => "COM.MICROSOFT.Z.TEST",
                        // 2013 bitwise family, same rule
                        // (recalculation unverified).
                        "BITAND" => "COM.MICROSOFT.BITAND",
                        "BITOR" => "COM.MICROSOFT.BITOR",
                        "BITXOR" => "COM.MICROSOFT.BITXOR",
                        "BITLSHIFT" => "COM.MICROSOFT.BITLSHIFT",
                        "BITRSHIFT" => "COM.MICROSOFT.BITRSHIFT",
                        "ACOT" => "COM.MICROSOFT.ACOT",
                        "ACOTH" => "COM.MICROSOFT.ACOTH",
                        "COT" => "COM.MICROSOFT.COT",
                        "COTH" => "COM.MICROSOFT.COTH",
                        "CSC" => "COM.MICROSOFT.CSC",
                        "CSCH" => "COM.MICROSOFT.CSCH",
                        "SEC" => "COM.MICROSOFT.SEC",
                        "SECH" => "COM.MICROSOFT.SECH",
                        "BASE" => "COM.MICROSOFT.BASE",
                        "DECIMAL" => "COM.MICROSOFT.DECIMAL",
                        "FLOOR.PRECISE" => "COM.MICROSOFT.FLOOR.PRECISE",
                        "CEILING.PRECISE" => "COM.MICROSOFT.CEILING.PRECISE",
                        "ISO.CEILING" => "COM.MICROSOFT.ISO.CEILING",
                        "ARABIC" => "COM.MICROSOFT.ARABIC",
                        "COMBINA" => "COM.MICROSOFT.COMBINA",
                        "PERMUTATIONA" => "COM.MICROSOFT.PERMUTATIONA",
                        "AGGREGATE" => "COM.MICROSOFT.AGGREGATE",
                        "MUNIT" => "COM.MICROSOFT.MUNIT",
                        // 2013 text/information names, same
                        // rule (recalculation unverified).
                        "NUMBERVALUE" => "COM.MICROSOFT.NUMBERVALUE",
                        "SHEET" => "COM.MICROSOFT.SHEET",
                        "SHEETS" => "COM.MICROSOFT.SHEETS",
                        _ => &upper,
                    });
                    i = next;
                } else if upper == "TRUE" || upper == "FALSE" {
                    out.push_str(&format!("{upper}()"));
                    i = next;
                } else {
                    out.push_str(&ident);
                    i = next;
                }
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// One `text:p` line with ODF whitespace encoding: leading,
/// trailing and repeated spaces become `text:s`, tabs become
/// `text:tab` (a literal run would collapse in LibreOffice).
fn odf_paragraph(line: &str) -> String {
    odf_paragraph_styled(line, None)
}

fn odf_paragraph_styled(line: &str, style_name: Option<&str>) -> String {
    let mut out = match style_name {
        Some(name) => format!("<text:p text:style-name=\"{name}\">"),
        None => String::from("<text:p>"),
    };
    out.push_str(&odf_inline_text(line));
    out.push_str("</text:p>");
    out
}

fn odf_text_paragraphs(text: &str) -> String {
    text.split('\n')
        .map(|line| odf_paragraph(line.strip_suffix('\r').unwrap_or(line)))
        .collect()
}

/// One `style:map` conditional-format entry on a cell style
/// (Leap-24): condition, applied style name, base address.
type OdsStyleMap = (String, String, String);

/// Deduplicated automatic styles for `content.xml`: cell
/// styles (`ceN`) keyed by `CellFormat` plus any Leap-24
/// `style:map` conditions, column styles (`coN`) keyed by
/// width in cm, and conditional applied styles (`cfN`)
/// keyed by `CfStyle`.
#[derive(Default)]
struct OdsStyles {
    cells: Vec<(CellFormat, Vec<OdsStyleMap>)>,
    columns: Vec<String>,
    cf_styles: Vec<CfStyle>,
}

impl OdsStyles {
    fn cell_style_mapped(&mut self, format: &CellFormat, maps: Vec<OdsStyleMap>) -> Option<String> {
        if *format == CellFormat::default() && maps.is_empty() {
            return None;
        }
        let key = (*format, maps);
        let idx = match self.cells.iter().position(|c| *c == key) {
            Some(i) => i,
            None => {
                self.cells.push(key);
                self.cells.len() - 1
            }
        };
        Some(format!("ce{}", idx + 1))
    }

    /// Applied style for a CF rule (`cfN`), deduplicated.
    fn cf_style(&mut self, style: &CfStyle) -> String {
        let idx = match self.cf_styles.iter().position(|c| c == style) {
            Some(i) => i,
            None => {
                self.cf_styles.push(*style);
                self.cf_styles.len() - 1
            }
        };
        format!("cf{}", idx + 1)
    }

    fn column_style(&mut self, px: f32) -> String {
        // Model widths are px at 96 dpi; ODF wants a length.
        let cm = format!("{:.3}cm", (px.clamp(16.0, 800.0) as f64) * 2.54 / 96.0);
        let idx = match self.columns.iter().position(|w| *w == cm) {
            Some(i) => i,
            None => {
                self.columns.push(cm);
                self.columns.len() - 1
            }
        };
        format!("co{}", idx + 1)
    }

    fn automatic_styles_xml(&self) -> String {
        let mut out = String::from("<office:automatic-styles>");
        // Data styles the cell styles reference by name; the
        // importer maps them back to NumFmt.
        out.push_str(
            "<number:number-style style:name=\"NFixed2\">\
             <number:number number:decimal-places=\"2\" \
             number:min-integer-digits=\"1\"/></number:number-style>\
             <number:number-style style:name=\"NThousands\">\
             <number:number number:decimal-places=\"0\" \
             number:min-integer-digits=\"1\" number:grouping=\"true\"/>\
             </number:number-style>\
             <number:percentage-style style:name=\"NPercent\">\
             <number:number number:decimal-places=\"1\" \
             number:min-integer-digits=\"1\"/><number:text>%</number:text>\
             </number:percentage-style>\
             <number:currency-style style:name=\"NCurrency\">\
             <number:currency-symbol number:language=\"en\" \
             number:country=\"US\">$</number:currency-symbol>\
             <number:number number:decimal-places=\"2\" \
             number:min-integer-digits=\"1\" number:grouping=\"true\"/>\
             </number:currency-style>",
        );
        for (i, width) in self.columns.iter().enumerate() {
            out.push_str(&format!(
                "<style:style style:name=\"co{}\" style:family=\"table-column\">\
                 <style:table-column-properties style:column-width=\"{width}\"/>\
                 </style:style>",
                i + 1
            ));
        }
        for (i, (format, maps)) in self.cells.iter().enumerate() {
            let data_style = match format.num_fmt {
                NumFmt::General => None,
                NumFmt::Fixed2 => Some("NFixed2"),
                NumFmt::Thousands => Some("NThousands"),
                NumFmt::Percent => Some("NPercent"),
                NumFmt::Currency => Some("NCurrency"),
            };
            out.push_str(&format!(
                "<style:style style:name=\"ce{}\" style:family=\"table-cell\"",
                i + 1
            ));
            if let Some(data) = data_style {
                out.push_str(&format!(" style:data-style-name=\"{data}\""));
            }
            out.push('>');
            if let Some(fill) = format.fill {
                out.push_str(&format!(
                    "<style:table-cell-properties fo:background-color=\"#{:06X}\"/>",
                    fill & 0xFF_FFFF
                ));
            }
            if format.align_right {
                out.push_str("<style:paragraph-properties fo:text-align=\"end\"/>");
            }
            if format.bold || format.italic || format.ink.is_some() {
                out.push_str("<style:text-properties");
                if format.bold {
                    out.push_str(" fo:font-weight=\"bold\"");
                }
                if format.italic {
                    out.push_str(" fo:font-style=\"italic\"");
                }
                if let Some(ink) = format.ink {
                    out.push_str(&format!(" fo:color=\"#{:06X}\"", ink & 0xFF_FFFF));
                }
                out.push_str("/>");
            }
            for (condition, apply, base) in maps {
                out.push_str(&format!(
                    "<style:map style:condition=\"{}\" \
                     style:apply-style-name=\"{apply}\" \
                     style:base-cell-address=\"{}\"/>",
                    esc_attr(condition),
                    esc_attr(base)
                ));
            }
            out.push_str("</style:style>");
        }
        // Conditional applied styles (Leap-24): the differential
        // fill/ink/bold/italic a style:map or calcext condition
        // points at. Explicit false bold/italic is written as
        // normal so the cascade property survives.
        for (i, style) in self.cf_styles.iter().enumerate() {
            out.push_str(&format!(
                "<style:style style:name=\"cf{}\" style:family=\"table-cell\">",
                i + 1
            ));
            if let Some(fill) = style.fill {
                out.push_str(&format!(
                    "<style:table-cell-properties fo:background-color=\"#{:06X}\"/>",
                    fill & 0xFF_FFFF
                ));
            }
            if style.bold.is_some() || style.italic.is_some() || style.ink.is_some() {
                out.push_str("<style:text-properties");
                if let Some(bold) = style.bold {
                    out.push_str(if bold {
                        " fo:font-weight=\"bold\""
                    } else {
                        " fo:font-weight=\"normal\""
                    });
                }
                if let Some(italic) = style.italic {
                    out.push_str(if italic {
                        " fo:font-style=\"italic\""
                    } else {
                        " fo:font-style=\"normal\""
                    });
                }
                if let Some(ink) = style.ink {
                    out.push_str(&format!(" fo:color=\"#{:06X}\"", ink & 0xFF_FFFF));
                }
                out.push_str("/>");
            }
            out.push_str("</style:style>");
        }
        out.push_str("</office:automatic-styles>");
        out
    }
}

/// Cached-value attributes + display paragraphs for one cell.
fn ods_value_xml(value: &CellValue, format: &CellFormat) -> (String, String) {
    match value {
        CellValue::Empty => (String::new(), String::new()),
        CellValue::Number(n) if n.is_finite() => {
            let (value_type, extra) = match format.num_fmt {
                NumFmt::Percent => ("percentage", String::new()),
                NumFmt::Currency => ("currency", " office:currency=\"USD\"".to_string()),
                _ => ("float", String::new()),
            };
            (
                format!(" office:value-type=\"{value_type}\" office:value=\"{n:?}\"{extra}"),
                odf_paragraph(&format.num_fmt.format(value)),
            )
        }
        CellValue::Number(_) => ods_error_xml("#NUM!"),
        CellValue::Bool(b) => (
            format!(
                " office:value-type=\"boolean\" office:boolean-value=\"{}\"",
                if *b { "true" } else { "false" }
            ),
            odf_paragraph(if *b { "TRUE" } else { "FALSE" }),
        ),
        CellValue::Text(s) => (
            " office:value-type=\"string\"".to_string(),
            odf_text_paragraphs(s),
        ),
        CellValue::Error(e) => ods_error_xml(e),
    }
}

fn ods_error_xml(code: &str) -> (String, String) {
    // `#CYCLE!` is Crabby-only; Err:522 is the ODF circular
    // reference error and maps back on import.
    let shown = if code == "#CYCLE!" { "Err:522" } else { code };
    (
        " office:value-type=\"error\"".to_string(),
        odf_paragraph(shown),
    )
}

// ---------------- ODS conditional formatting + validation (Leap-24) ----------------
//
// Syntax grounded in LibreOffice's own ODS output (xlsx -> ods
// conversion inspected 2026-12-18): standard `style:map`
// conditions for cell-is/between/formula, `calcext:conditional-
// formats` for every kind, and `table:content-validations`
// with `of:` conditions. Stop-if-true has no carrier in
// either form (LibreOffice drops it too) and time-period
// rules lose their anchor, exactly as in .xlsx.

/// Largest CF/DV range materialised cell-by-cell in .ods
/// (style:map / content-validation-name live on cells).
/// Larger ranges still ride in calcext (CF) but their cells
/// are not individually materialised; see GAPS.md.
const ODS_MATERIALISE_MAX_CELLS: u64 = 100_000;

fn ods_range_cells(lo: CellAddr, hi: CellAddr) -> u64 {
    u64::from(hi.col.abs_diff(lo.col) + 1) * u64::from(hi.row.abs_diff(lo.row) + 1)
}

/// Sheet-qualified ODF address: `Data.A1`, `'My Sheet'.A1`.
fn ods_address(sheet: &str, addr: CellAddr) -> String {
    let bare = !sheet.is_empty()
        && sheet
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
        && !sheet.chars().next().unwrap().is_ascii_digit();
    if bare {
        format!("{sheet}.{}", addr.name())
    } else {
        format!("'{}'.{}", sheet.replace('\'', "''"), addr.name())
    }
}

fn cf_op_symbol(op: CfOp) -> &'static str {
    match op {
        CfOp::Equal => "=",
        CfOp::NotEqual => "<>",
        CfOp::GreaterThan => ">",
        CfOp::GreaterEqual => ">=",
        CfOp::LessThan => "<",
        CfOp::LessEqual => "<=",
        CfOp::Between | CfOp::NotBetween => "=",
    }
}

/// Standard ODF `style:condition` for the kinds it can carry
/// (cell-is incl. between, formula); `None` for the rest,
/// which ride in calcext only.
fn ods_style_map_condition(rule: &CfRule) -> Option<String> {
    match &rule.kind {
        CfKind::CellIs { op, value, value2 } => Some(match op {
            CfOp::Between => format!(
                "cell-content-is-between({},{})",
                crabby_formula_to_odf(value),
                crabby_formula_to_odf(value2.as_deref()?)
            ),
            CfOp::NotBetween => format!(
                "cell-content-is-not-between({},{})",
                crabby_formula_to_odf(value),
                crabby_formula_to_odf(value2.as_deref()?)
            ),
            _ => format!(
                "cell-content(){}{}",
                cf_op_symbol(*op),
                crabby_formula_to_odf(value)
            ),
        }),
        CfKind::Formula(expr) => Some(format!("is-true-formula({})", crabby_formula_to_odf(expr))),
        _ => None,
    }
}

fn ods_threshold_type(kind: CfThresholdKind) -> &'static str {
    match kind {
        CfThresholdKind::Min => "minimum",
        CfThresholdKind::Max => "maximum",
        CfThresholdKind::Num => "number",
        CfThresholdKind::Percent => "percent",
        CfThresholdKind::Percentile => "percentile",
        CfThresholdKind::Formula => "formula",
    }
}

fn ods_threshold_value(t: &CfThreshold) -> String {
    match (&t.value, t.kind) {
        (Some(v), CfThresholdKind::Formula) => crabby_formula_to_odf(v),
        (Some(v), _) => v.clone(),
        (None, _) => "0".into(),
    }
}

/// One rule as a calcext conditional-format element (exact
/// rule order preserved by emitting one element per rule).
fn ods_calcext_rule_xml(sheet: &str, rule: &CfRule, styles: &mut OdsStyles) -> String {
    let target = format!(
        "{}:{}",
        ods_address(sheet, rule.lo),
        ods_address(sheet, rule.hi)
    );
    let base = ods_address(sheet, rule.lo);
    let mut out = format!(
        "<calcext:conditional-format calcext:target-range-address=\"{}\">",
        esc_attr(&target)
    );
    let condition = |value: String, styles: &mut OdsStyles| {
        let apply = styles.cf_style(&rule.style);
        format!(
            "<calcext:condition calcext:apply-style-name=\"{apply}\" \
             calcext:value=\"{}\" calcext:base-cell-address=\"{}\"/>",
            esc_attr(&value),
            esc_attr(&base)
        )
    };
    match &rule.kind {
        CfKind::CellIs { op, value, value2 } => {
            let v = match op {
                CfOp::Between => format!(
                    "between({},{})",
                    crabby_formula_to_odf(value),
                    crabby_formula_to_odf(value2.as_deref().unwrap_or("0"))
                ),
                CfOp::NotBetween => format!(
                    "not-between({},{})",
                    crabby_formula_to_odf(value),
                    crabby_formula_to_odf(value2.as_deref().unwrap_or("0"))
                ),
                _ => format!("{}{}", cf_op_symbol(*op), crabby_formula_to_odf(value)),
            };
            out.push_str(&condition(v, styles));
        }
        CfKind::Text { op, text } => {
            let name = match op {
                CfTextOp::Contains => "contains-text",
                CfTextOp::NotContains => "not-contains-text",
                CfTextOp::BeginsWith => "begins-with",
                CfTextOp::EndsWith => "ends-with",
                CfTextOp::Equal => "equal-text",
            };
            let quoted = text.replace('"', "\"\"");
            out.push_str(&condition(format!("{name}(\"{quoted}\")"), styles));
        }
        CfKind::Duplicate { unique } => {
            out.push_str(&condition(
                if *unique { "unique" } else { "duplicate" }.into(),
                styles,
            ));
        }
        CfKind::Top {
            count,
            percent,
            bottom,
        } => {
            let name = match (bottom, percent) {
                (false, false) => "top-elements",
                (true, false) => "bottom-elements",
                (false, true) => "top-percent",
                (true, true) => "bottom-percent",
            };
            out.push_str(&condition(format!("{name}({count})"), styles));
        }
        CfKind::AboveAverage { below, equal } => {
            let name = match (below, equal) {
                (false, false) => "above-average",
                (true, false) => "below-average",
                (false, true) => "above-equal-average",
                (true, true) => "below-equal-average",
            };
            out.push_str(&condition(name.into(), styles));
        }
        CfKind::Formula(expr) => {
            out.push_str(&condition(
                format!("formula-is({})", crabby_formula_to_odf(expr)),
                styles,
            ));
        }
        CfKind::ColorScale { stops } => {
            out.push_str("<calcext:color-scale>");
            for (t, colour) in stops {
                out.push_str(&format!(
                    "<calcext:color-scale-entry calcext:value=\"{}\" \
                     calcext:type=\"{}\" calcext:color=\"#{:06x}\"/>",
                    esc_attr(&ods_threshold_value(t)),
                    ods_threshold_type(t.kind),
                    colour & 0xFF_FFFF
                ));
            }
            out.push_str("</calcext:color-scale>");
        }
        CfKind::DataBar {
            min,
            max,
            colour,
            show_value,
        } => {
            out.push_str(&format!(
                "<calcext:data-bar calcext:show-value=\"{}\" \
                 calcext:min-length=\"10\" calcext:max-length=\"90\" \
                 calcext:negative-color=\"#ff0000\" calcext:axis-position=\"none\" \
                 calcext:positive-color=\"#{:06x}\" calcext:axis-color=\"#000000\">",
                show_value,
                colour & 0xFF_FFFF
            ));
            for t in [min, max] {
                out.push_str(&format!(
                    "<calcext:formatting-entry calcext:value=\"{}\" calcext:type=\"{}\"/>",
                    esc_attr(&ods_threshold_value(t)),
                    ods_threshold_type(t.kind)
                ));
            }
            out.push_str("</calcext:data-bar>");
        }
        CfKind::IconSet {
            set,
            thresholds,
            reverse,
            show_value,
        } => {
            out.push_str(&format!(
                "<calcext:icon-set calcext:icon-set-type=\"{}\"{}>",
                esc_attr(set),
                if *reverse {
                    " calcext:reverse=\"true\""
                } else {
                    ""
                }
            ));
            for (i, t) in thresholds.iter().enumerate() {
                // LibreOffice puts show-value on the first entry.
                let show = if i == 0 {
                    format!(" calcext:show-value=\"{show_value}\"")
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "<calcext:formatting-entry{show} calcext:value=\"{}\" \
                     calcext:type=\"{}\"/>",
                    esc_attr(&ods_threshold_value(t)),
                    ods_threshold_type(t.kind)
                ));
            }
            out.push_str("</calcext:icon-set>");
        }
        CfKind::TimePeriod { period, .. } => {
            let date = match period.as_str() {
                "last7Days" => "last-7-days",
                "thisWeek" => "this-week",
                "lastWeek" => "last-week",
                "nextWeek" => "next-week",
                "thisMonth" => "this-month",
                "lastMonth" => "last-month",
                "nextMonth" => "next-month",
                other => other,
            };
            let apply = styles.cf_style(&rule.style);
            out.push_str(&format!(
                "<calcext:date-is calcext:style=\"{apply}\" calcext:date=\"{}\"/>",
                esc_attr(date)
            ));
        }
    }
    out.push_str("</calcext:conditional-format>");
    out
}

/// Date operand for an ODF validation condition: ISO text
/// becomes LibreOffice's `2026-1-1`, a numeric Excel serial
/// becomes its date, anything else is a formula operand.
fn ods_date_operand(operand: &str) -> String {
    let t = operand.trim();
    let iso: Vec<&str> = t.split('-').collect();
    if iso.len() == 3
        && iso[0].len() == 4
        && iso.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        if let (Ok(y), Ok(m), Ok(d)) = (
            iso[0].parse::<i64>(),
            iso[1].parse::<u32>(),
            iso[2].parse::<u32>(),
        ) {
            return format!("{y}-{m}-{d}");
        }
    }
    if let Ok(serial) = t.parse::<f64>() {
        if serial.is_finite() && (1.0..=2_958_465.0).contains(&serial) {
            let (y, m, d) = excel_serial_ymd(serial.floor() as i64);
            return format!("{y}-{m}-{d}");
        }
    }
    crabby_formula_to_odf(t)
}

/// Time operand: `HH:MM[:SS]` becomes `9:0[:0]`, a day
/// fraction becomes its clock time, else a formula operand.
fn ods_time_operand(operand: &str) -> String {
    let t = operand.trim();
    let parts: Vec<&str> = t.split(':').collect();
    if (2..=3).contains(&parts.len()) && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        let nums: Vec<u32> = parts.iter().filter_map(|p| p.parse().ok()).collect();
        if nums.len() == parts.len() {
            return nums
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(":");
        }
    }
    if let Ok(frac) = t.parse::<f64>() {
        if frac.is_finite() && (0.0..1.0).contains(&frac) {
            let secs = (frac * 86_400.0).round() as u32 % 86_400;
            return format!("{}:{}:{}", secs / 3600, (secs % 3600) / 60, secs % 60);
        }
    }
    crabby_formula_to_odf(t)
}

/// Comparison tail shared by whole/decimal/date/time kinds.
fn ods_dv_comparison(
    op: CfOp,
    formula1: &str,
    formula2: Option<&str>,
    operand: fn(&str) -> String,
) -> String {
    match op {
        CfOp::Between => format!(
            "cell-content-is-between({},{})",
            operand(formula1),
            operand(formula2.unwrap_or("0"))
        ),
        CfOp::NotBetween => format!(
            "cell-content-is-not-between({},{})",
            operand(formula1),
            operand(formula2.unwrap_or("0"))
        ),
        _ => format!("cell-content(){}{}", cf_op_symbol(op), operand(formula1)),
    }
}

/// ODF `table:condition` for one validation rule.
fn ods_dv_condition(rule: &DvRule) -> String {
    let plain = |s: &str| crabby_formula_to_odf(s.trim());
    let body = match &rule.kind {
        DvKind::Whole {
            op,
            formula1,
            formula2,
        } => format!(
            "cell-content-is-whole-number() and {}",
            ods_dv_comparison(*op, formula1, formula2.as_deref(), plain)
        ),
        DvKind::Decimal {
            op,
            formula1,
            formula2,
        } => format!(
            "cell-content-is-decimal-number() and {}",
            ods_dv_comparison(*op, formula1, formula2.as_deref(), plain)
        ),
        DvKind::Date {
            op,
            formula1,
            formula2,
        } => format!(
            "cell-content-is-date() and {}",
            ods_dv_comparison(*op, formula1, formula2.as_deref(), ods_date_operand)
        ),
        DvKind::Time {
            op,
            formula1,
            formula2,
        } => format!(
            "cell-content-is-time() and {}",
            ods_dv_comparison(*op, formula1, formula2.as_deref(), ods_time_operand)
        ),
        DvKind::TextLength {
            op,
            formula1,
            formula2,
        } => match op {
            CfOp::Between => format!(
                "cell-content-text-length()>={} and cell-content-text-length()<={}",
                plain(formula1),
                plain(formula2.as_deref().unwrap_or("0"))
            ),
            CfOp::NotBetween => format!(
                "cell-content-text-length()<{} or cell-content-text-length()>{}",
                plain(formula1),
                plain(formula2.as_deref().unwrap_or("0"))
            ),
            _ => format!(
                "cell-content-text-length(){}{}",
                cf_op_symbol(*op),
                plain(formula1)
            ),
        },
        DvKind::List { items } => {
            let quoted: Vec<String> = items
                .iter()
                .map(|i| format!("\"{}\"", i.replace('"', "\"\"")))
                .collect();
            format!("cell-content-is-in-list({})", quoted.join(";"))
        }
        DvKind::ListRange { lo, hi } => format!(
            "cell-content-is-in-list([.${}${}:.${}${}])",
            CellAddr::col_letters(lo.col),
            lo.row + 1,
            CellAddr::col_letters(hi.col),
            hi.row + 1
        ),
        DvKind::Custom { formula } => {
            format!("is-true-formula({})", crabby_formula_to_odf(formula))
        }
    };
    format!("of:{body}")
}

/// One `table:content-validation` element (Leap-24).
fn ods_validation_xml(name: &str, sheet: &str, rule: &DvRule) -> String {
    let display_list = match &rule.kind {
        DvKind::List { .. } | DvKind::ListRange { .. } => {
            if rule.show_dropdown {
                " table:display-list=\"unsorted\""
            } else {
                " table:display-list=\"no\""
            }
        }
        _ => "",
    };
    let mut out = format!(
        "<table:content-validation table:name=\"{name}\" \
         table:condition=\"{}\" table:allow-empty-cell=\"{}\"{} \
         table:base-cell-address=\"{}\">",
        esc_attr(&ods_dv_condition(rule)),
        rule.allow_blank,
        display_list,
        esc_attr(&ods_address(sheet, rule.lo))
    );
    if rule.show_prompt || !rule.prompt_title.is_empty() || !rule.prompt_message.is_empty() {
        out.push_str(&format!(
            "<table:help-message{} table:display=\"{}\">{}</table:help-message>",
            if rule.prompt_title.is_empty() {
                String::new()
            } else {
                format!(" table:title=\"{}\"", esc_attr(&rule.prompt_title))
            },
            rule.show_prompt,
            odf_text_paragraphs(&rule.prompt_message)
        ));
    }
    if rule.show_error || !rule.error_title.is_empty() || !rule.error_message.is_empty() {
        let kind = match rule.error_style {
            DvErrorStyle::Stop => "stop",
            DvErrorStyle::Warning => "warning",
            DvErrorStyle::Information => "information",
        };
        out.push_str(&format!(
            "<table:error-message table:message-type=\"{kind}\"{} \
             table:display=\"{}\">{}</table:error-message>",
            if rule.error_title.is_empty() {
                String::new()
            } else {
                format!(" table:title=\"{}\"", esc_attr(&rule.error_title))
            },
            rule.show_error,
            odf_text_paragraphs(&rule.error_message)
        ));
    }
    out.push_str("</table:content-validation>");
    out
}

fn ods_table_xml(
    sheet: &Sheet,
    name: &str,
    styles: &mut OdsStyles,
    validations: &[(String, DvRule)],
) -> String {
    let mut sheet = sheet.clone();
    sheet.recalc();
    // Merges clipped to the grid; anchors past it are dropped.
    let merges: Vec<(CellAddr, CellAddr)> = sheet
        .merges
        .iter()
        .filter(|(a, _)| a.col <= 16_383 && a.row <= 1_048_575)
        .map(|(a, b)| (*a, CellAddr::new(b.col.min(16_383), b.row.min(1_048_575))))
        .filter(|(a, b)| a != b)
        .collect();
    let covered = |addr: CellAddr| {
        merges.iter().any(|(a, b)| {
            addr != *a
                && addr.col >= a.col
                && addr.col <= b.col
                && addr.row >= a.row
                && addr.row <= b.row
        })
    };
    let anchor_span = |addr: CellAddr| {
        merges
            .iter()
            .find(|(a, _)| *a == addr)
            .map(|(a, b)| (b.col - a.col + 1, b.row - a.row + 1))
    };
    // Leap-24 materialisation: cells in a data-validation
    // range carry table:content-validation-name and cells in
    // a standard style:map CF range carry the map on their
    // style, so those cells are written even when empty
    // (bounded per rule; calcext still carries huge CF ranges).
    let materialised = |addr: CellAddr| {
        validations.iter().any(|(_, rule)| {
            rule.contains(addr) && ods_range_cells(rule.lo, rule.hi) <= ODS_MATERIALISE_MAX_CELLS
        }) || sheet.cf_rules.iter().any(|rule| {
            rule.contains(addr)
                && ods_style_map_condition(rule).is_some()
                && ods_range_cells(rule.lo, rule.hi) <= ODS_MATERIALISE_MAX_CELLS
        })
    };
    // A cell is written when it holds input, formatting, is
    // part of a merge (anchor or covered), or is materialised
    // for validation / conditional formatting.
    let written = |addr: CellAddr| {
        covered(addr)
            || anchor_span(addr).is_some()
            || materialised(addr)
            || sheet
                .cells
                .get(&addr)
                .is_some_and(|cell| !cell.input.is_empty() || cell.format != CellFormat::default())
    };
    let mut max_row: Option<u32> = None;
    let mut max_col: u32 = 0;
    for addr in sheet.cells.keys() {
        if addr.col <= 16_383 && addr.row <= 1_048_575 && written(*addr) {
            max_row = Some(max_row.map_or(addr.row, |r: u32| r.max(addr.row)));
            max_col = max_col.max(addr.col);
        }
    }
    for (_, b) in &merges {
        max_row = Some(max_row.map_or(b.row, |r: u32| r.max(b.row)));
        max_col = max_col.max(b.col);
    }
    // Materialised CF/DV ranges extend the written bounds.
    for rule in sheet
        .cf_rules
        .iter()
        .filter(|r| ods_style_map_condition(r).is_some())
        .map(|r| (r.lo, r.hi))
        .chain(validations.iter().map(|(_, r)| (r.lo, r.hi)))
    {
        if ods_range_cells(rule.0, rule.1) <= ODS_MATERIALISE_MAX_CELLS
            && rule.1.col <= 16_383
            && rule.1.row <= 1_048_575
        {
            max_row = Some(max_row.map_or(rule.1.row, |r: u32| r.max(rule.1.row)));
            max_col = max_col.max(rule.1.col);
        }
    }

    let mut out = format!("<table:table table:name=\"{}\">", esc_attr(name));
    // Column definitions up to the last styled/used column;
    // unstyled columns between styled ones repeat as one entry.
    let last_col = sheet
        .col_widths
        .keys()
        .filter(|c| **c <= 16_383)
        .max()
        .copied()
        .map_or(max_col, |c| c.max(max_col));
    let mut col = 0;
    while col <= last_col {
        match sheet.col_widths.get(&col) {
            Some(px) => {
                let style = styles.column_style(*px);
                out.push_str(&format!(
                    "<table:table-column table:style-name=\"{style}\"/>"
                ));
                col += 1;
            }
            None => {
                let mut run = 1;
                while col + run <= last_col && !sheet.col_widths.contains_key(&(col + run)) {
                    run += 1;
                }
                out.push_str(&format!(
                    "<table:table-column table:number-columns-repeated=\"{run}\"/>"
                ));
                col += run;
            }
        }
    }

    let Some(max_row) = max_row else {
        out.push_str("<table:table-row><table:table-cell/></table:table-row>");
        if !sheet.cf_rules.is_empty() {
            out.push_str("<calcext:conditional-formats>");
            for rule in &sheet.cf_rules {
                out.push_str(&ods_calcext_rule_xml(name, rule, styles));
            }
            out.push_str("</calcext:conditional-formats>");
        }
        out.push_str("</table:table>");
        return out;
    };
    let mut empty_rows = 0u32;
    for row in 0..=max_row {
        // Last written column in this row; trailing empties trim.
        let row_max = (0..=max_col)
            .rev()
            .find(|c| written(CellAddr::new(*c, row)));
        let Some(row_max) = row_max else {
            empty_rows += 1;
            continue;
        };
        if empty_rows > 0 {
            out.push_str(&format!(
                "<table:table-row table:number-rows-repeated=\"{empty_rows}\">\
                 <table:table-cell/></table:table-row>"
            ));
            empty_rows = 0;
        }
        out.push_str("<table:table-row>");
        let mut empty_cells = 0u32;
        for c in 0..=row_max {
            let addr = CellAddr::new(c, row);
            if !written(addr) {
                empty_cells += 1;
                continue;
            }
            if empty_cells > 0 {
                out.push_str(&format!(
                    "<table:table-cell table:number-columns-repeated=\"{empty_cells}\"/>"
                ));
                empty_cells = 0;
            }
            let format = sheet.format(addr);
            // Leap-24 style:map entries in rule priority order.
            let maps: Vec<OdsStyleMap> = sheet
                .cf_rules
                .iter()
                .filter(|rule| {
                    rule.contains(addr)
                        && ods_range_cells(rule.lo, rule.hi) <= ODS_MATERIALISE_MAX_CELLS
                })
                .filter_map(|rule| {
                    ods_style_map_condition(rule).map(|condition| {
                        (
                            condition,
                            styles.cf_style(&rule.style),
                            ods_address(name, rule.lo),
                        )
                    })
                })
                .collect();
            let style = styles.cell_style_mapped(&format, maps);
            let style_attr = style
                .map(|s| format!(" table:style-name=\"{s}\""))
                .unwrap_or_default();
            // First containing validation wins (one name per
            // cell in ODF).
            let validation_attr = validations
                .iter()
                .find(|(_, rule)| {
                    rule.contains(addr)
                        && ods_range_cells(rule.lo, rule.hi) <= ODS_MATERIALISE_MAX_CELLS
                })
                .map(|(vname, _)| format!(" table:content-validation-name=\"{vname}\""))
                .unwrap_or_default();
            if covered(addr) {
                out.push_str(&format!("<table:covered-table-cell{style_attr}/>"));
                continue;
            }
            let span_attr = anchor_span(addr)
                .map(|(cols, rows)| {
                    let mut s = String::new();
                    if cols > 1 {
                        s.push_str(&format!(" table:number-columns-spanned=\"{cols}\""));
                    }
                    if rows > 1 {
                        s.push_str(&format!(" table:number-rows-spanned=\"{rows}\""));
                    }
                    s
                })
                .unwrap_or_default();
            let value = sheet.value(addr);
            let (value_attrs, paragraphs) = ods_value_xml(&value, &format);
            let formula_attr = if sheet.is_formula(addr) {
                let body = sheet.input(addr)[1..].trim();
                format!(
                    " table:formula=\"of:={}\"",
                    esc_attr(&crabby_formula_to_odf(body))
                )
            } else {
                String::new()
            };
            if paragraphs.is_empty() && formula_attr.is_empty() {
                out.push_str(&format!(
                    "<table:table-cell{style_attr}{validation_attr}{span_attr}{value_attrs}/>"
                ));
            } else {
                out.push_str(&format!(
                    "<table:table-cell{style_attr}{validation_attr}{span_attr}{formula_attr}{value_attrs}>\
                     {paragraphs}</table:table-cell>"
                ));
            }
        }
        out.push_str("</table:table-row>");
    }
    // Leap-24 calcext conditional formats live inside the
    // table element (LibreOffice's nesting; at spreadsheet
    // level it ignores them — verified by conversion).
    if !sheet.cf_rules.is_empty() {
        out.push_str("<calcext:conditional-formats>");
        for rule in &sheet.cf_rules {
            out.push_str(&ods_calcext_rule_xml(name, rule, styles));
        }
        out.push_str("</calcext:conditional-formats>");
    }
    out.push_str("</table:table>");
    out
}

/// ODS `content.xml`. The calculation settings declare the
/// Crabby criteria semantics (case-insensitive `*`/`?`
/// wildcards, no regular expressions); without
/// `use-wildcards` LibreOffice recalcs COUNTIF "ap*" to 0
/// (checked headless 2026-12-17).
/// ODF `table:filter-condition` operator+value for one
/// custom criterion. Text tests use `match`/`not-match`
/// regular expressions with the literal value escaped, so a
/// value containing `.` or `*` cannot widen the test.
fn ods_filter_condition(c: &crate::sheet::CustomCriterion) -> (&'static str, String) {
    use crate::sheet::FilterOp;
    let regex_esc = |v: &str| {
        let mut out = String::new();
        for ch in v.chars() {
            if ".^$*+?()[]{}|\\".contains(ch) {
                out.push('\\');
            }
            out.push(ch);
        }
        out
    };
    match c.op {
        FilterOp::Equal => ("=", c.value.clone()),
        FilterOp::NotEqual => ("!=", c.value.clone()),
        FilterOp::GreaterThan => (">", c.value.clone()),
        FilterOp::GreaterOrEqual => (">=", c.value.clone()),
        FilterOp::LessThan => ("<", c.value.clone()),
        FilterOp::LessOrEqual => ("<=", c.value.clone()),
        FilterOp::Contains => ("match", format!(".*{}.*", regex_esc(&c.value))),
        FilterOp::NotContains => ("not-match", format!(".*{}.*", regex_esc(&c.value))),
        FilterOp::BeginsWith => ("match", format!("{}.*", regex_esc(&c.value))),
        FilterOp::EndsWith => ("match", format!(".*{}", regex_esc(&c.value))),
    }
}

fn ods_content_xml(sheets: &[Sheet], names: &[String]) -> String {
    let mut styles = OdsStyles::default();
    // Leap-24 validation names are document-unique (val1.. in
    // sheet/rule order); definitions precede the tables.
    let mut validations_per_sheet: Vec<Vec<(String, DvRule)>> = Vec::new();
    let mut validations_xml = String::new();
    let mut val_count = 0usize;
    for (sheet, name) in sheets.iter().zip(names) {
        let mut mine = Vec::new();
        for rule in &sheet.dv_rules {
            val_count += 1;
            let vname = format!("val{val_count}");
            validations_xml.push_str(&ods_validation_xml(&vname, name, rule));
            mine.push((vname, rule.clone()));
        }
        validations_per_sheet.push(mine);
    }
    if val_count > 0 {
        validations_xml =
            format!("<table:content-validations>{validations_xml}</table:content-validations>");
    }
    // Tables first so every referenced style is collected,
    // then assemble with the automatic-styles block.
    let tables: Vec<String> = sheets
        .iter()
        .zip(names)
        .zip(&validations_per_sheet)
        .map(|((sheet, name), validations)| ods_table_xml(sheet, name, &mut styles, validations))
        .collect();
    let mut db_ranges = String::new();
    let filtered: Vec<(&Sheet, &String)> = sheets
        .iter()
        .zip(names)
        .filter(|(sh, _)| sh.filter.is_some())
        .collect();
    if !filtered.is_empty() {
        db_ranges.push_str("<table:database-ranges>");
        for (i, (sh, name)) in filtered.iter().enumerate() {
            let f = sh.filter.as_ref().unwrap();
            let addr = |a: CellAddr| format!("{}.{}", name, a.name());
            db_ranges.push_str(&format!(
                "<table:database-range table:name=\"__Anonymous_Sheet_DB__{i}\" \
                 table:target-range-address=\"{}:{}\" \
                 table:display-filter-buttons=\"true\">",
                addr(f.lo),
                addr(f.hi)
            ));
            if !f.criteria.is_empty() {
                db_ranges.push_str("<table:filter><table:filter-and>");
                for (col, column) in &f.criteria {
                    let field = col - f.lo.col;
                    if let Some(top) = &column.top {
                        // ODF top/bottom values/percent
                        // (Leap-18).
                        let op = match (top.bottom, top.percent) {
                            (false, false) => "top values",
                            (true, false) => "bottom values",
                            (false, true) => "top percent",
                            (true, true) => "bottom percent",
                        };
                        db_ranges.push_str(&format!(
                            "<table:filter-condition table:field-number=\"{field}\" \
                             table:value=\"{}\" table:operator=\"{op}\"/>",
                            top.count
                        ));
                        continue;
                    }
                    if column.colour.is_some() || column.dynamic.is_some() {
                        // ODF database ranges have no colour
                        // or dynamic condition; the column is
                        // left unfiltered in .ods rather than
                        // approximated (GAPS.md). The .xlsx
                        // and own formats carry it exactly.
                        continue;
                    }
                    if column.is_custom() {
                        // Comparison/custom criteria (Leap-17):
                        // ODF operators =, !=, >, >=, <, <= and
                        // match/not-match (regular expressions,
                        // value regex-escaped) for text tests.
                        let wrap = if column.custom_and {
                            "filter-and"
                        } else {
                            "filter-or"
                        };
                        db_ranges.push_str(&format!("<table:{wrap}>"));
                        for c in &column.custom {
                            let (op, value) = ods_filter_condition(c);
                            db_ranges.push_str(&format!(
                                "<table:filter-condition table:field-number=\"{field}\" \
                                 table:value=\"{}\" table:operator=\"{}\"/>",
                                esc_attr(&value),
                                esc_attr(op)
                            ));
                        }
                        db_ranges.push_str(&format!("</table:{wrap}>"));
                        continue;
                    }
                    db_ranges.push_str("<table:filter-or>");
                    for v in &column.allowed {
                        db_ranges.push_str(&format!(
                            "<table:filter-condition table:field-number=\"{field}\" \
                             table:value=\"{}\" table:operator=\"=\"/>",
                            esc_attr(v)
                        ));
                    }
                    if column.include_blanks {
                        db_ranges.push_str(&format!(
                            "<table:filter-condition table:field-number=\"{field}\" \
                             table:value=\"\" table:operator=\"empty\"/>"
                        ));
                    }
                    db_ranges.push_str("</table:filter-or>");
                }
                db_ranges.push_str("</table:filter-and></table:filter>");
            }
            db_ranges.push_str("</table:database-range>");
        }
        db_ranges.push_str("</table:database-ranges>");
    }
    format!(
        "{XML_DECL}<office:document-content {ODF_NS} office:version=\"1.2\">\
         <office:scripts/>\
         <office:font-face-decls>\
         <style:font-face style:name=\"Liberation Sans\" \
         svg:font-family=\"&apos;Liberation Sans&apos;\" \
         style:font-family-generic=\"swiss\" style:font-pitch=\"variable\"/>\
         </office:font-face-decls>{}\
         <office:body><office:spreadsheet>\
         <table:calculation-settings table:case-sensitive=\"false\" \
         table:use-regular-expressions=\"false\" \
         table:use-wildcards=\"true\"/>{}{}{}</office:spreadsheet></office:body>\
         </office:document-content>",
        styles.automatic_styles_xml(),
        validations_xml,
        tables.concat(),
        db_ranges
    )
}

fn ods_styles_xml() -> String {
    format!(
        "{XML_DECL}<office:document-styles {ODF_NS} office:version=\"1.2\">\
         <office:font-face-decls>\
         <style:font-face style:name=\"Liberation Sans\" \
         svg:font-family=\"&apos;Liberation Sans&apos;\" \
         style:font-family-generic=\"swiss\" style:font-pitch=\"variable\"/>\
         </office:font-face-decls>\
         <office:styles>\
         <style:default-style style:family=\"table-cell\">\
         <style:table-cell-properties fo:padding=\"0.097cm\"/>\
         <style:paragraph-properties style:tab-stop-distance=\"1.25cm\"/>\
         <style:text-properties style:font-name=\"Liberation Sans\" \
         fo:font-size=\"10pt\"/></style:default-style>\
         <style:style style:name=\"Default\" style:family=\"table-cell\"/>\
         </office:styles>\
         <office:automatic-styles>\
         <style:page-layout style:name=\"Mpm1\">\
         <style:page-layout-properties fo:page-width=\"29.7cm\" \
         fo:page-height=\"21cm\" style:print-orientation=\"landscape\" \
         fo:margin-top=\"1cm\" fo:margin-bottom=\"1cm\" \
         fo:margin-left=\"1cm\" fo:margin-right=\"1cm\"/>\
         </style:page-layout></office:automatic-styles>\
         <office:master-styles>\
         <style:master-page style:name=\"Default\" \
         style:page-layout-name=\"Mpm1\"/></office:master-styles>\
         </office:document-styles>"
    )
}

fn odf_meta_xml(title: &str) -> String {
    format!(
        "{XML_DECL}<office:document-meta {ODF_NS} office:version=\"1.2\">\
         <office:meta><meta:generator>Crabby Office</meta:generator>\
         <dc:title>{}</dc:title><meta:initial-creator>Crabby Office</meta:initial-creator>\
         <dc:creator>Crabby Office</dc:creator></office:meta>\
         </office:document-meta>",
        esc_text(title)
    )
}

/// ODS `settings.xml`: the active table plus per-table view
/// config. Frozen panes (Leap-17) use the LibreOffice split
/// config: `HorizontalSplitMode`/`VerticalSplitMode` 2 =
/// frozen (0 none, 1 split), positions are the frozen
/// column/row counts, `ActiveSplitRange` names the scrollable
/// pane (0 top-left, 1 top-right, 2 bottom-left, 3
/// bottom-right), and Position* are the first visible
/// column/row of each pane.
fn ods_settings_xml(sheets: &[Sheet], names: &[String], active: usize) -> String {
    let mut tables = String::new();
    let frozen: Vec<(&Sheet, &String)> = sheets
        .iter()
        .zip(names)
        .filter(|(sh, _)| sh.freeze != (0, 0))
        .collect();
    if !frozen.is_empty() {
        tables.push_str("<config:config-item-map-named config:name=\"Tables\">");
        for (sheet, name) in frozen {
            let (fc, fr) = sheet.freeze;
            let active_range = match (fc > 0, fr > 0) {
                (true, true) => 3,
                (true, false) => 1,
                _ => 2,
            };
            let item = |key: &str, ty: &str, value: String| {
                format!(
                    "<config:config-item config:name=\"{key}\" \
                     config:type=\"{ty}\">{value}</config:config-item>"
                )
            };
            tables.push_str(&format!(
                "<config:config-item-map-entry config:name=\"{}\">",
                esc_attr(name)
            ));
            tables.push_str(&item("CursorPositionX", "int", fc.to_string()));
            tables.push_str(&item("CursorPositionY", "int", fr.to_string()));
            tables.push_str(&item(
                "HorizontalSplitMode",
                "short",
                if fc > 0 { "2".into() } else { "0".into() },
            ));
            tables.push_str(&item(
                "VerticalSplitMode",
                "short",
                if fr > 0 { "2".into() } else { "0".into() },
            ));
            tables.push_str(&item("HorizontalSplitPosition", "int", fc.to_string()));
            tables.push_str(&item("VerticalSplitPosition", "int", fr.to_string()));
            tables.push_str(&item("ActiveSplitRange", "short", active_range.to_string()));
            tables.push_str(&item("PositionLeft", "int", "0".into()));
            tables.push_str(&item("PositionRight", "int", fc.to_string()));
            tables.push_str(&item("PositionTop", "int", "0".into()));
            tables.push_str(&item("PositionBottom", "int", fr.to_string()));
            tables.push_str("</config:config-item-map-entry>");
        }
        tables.push_str("</config:config-item-map-named>");
    }
    format!(
        "{XML_DECL}<office:document-settings {ODF_NS} \
         xmlns:config=\"urn:oasis:names:tc:opendocument:xmlns:config:1.0\" \
         office:version=\"1.2\"><office:settings>\
         <config:config-item-set config:name=\"ooo:view-settings\">\
         <config:config-item-map-indexed config:name=\"Views\">\
         <config:config-item-map-entry>\
         <config:config-item config:name=\"ActiveTable\" \
         config:type=\"string\">{}</config:config-item>{tables}\
         </config:config-item-map-entry></config:config-item-map-indexed>\
         </config:config-item-set></office:settings>\
         </office:document-settings>",
        esc_text(&names[active])
    )
}

fn odf_manifest_xml(mime: &str) -> String {
    format!(
        "{XML_DECL}<manifest:manifest \
         xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" \
         manifest:version=\"1.2\">\
         <manifest:file-entry manifest:full-path=\"/\" \
         manifest:version=\"1.2\" manifest:media-type=\"{mime}\"/>\
         <manifest:file-entry manifest:full-path=\"content.xml\" \
         manifest:media-type=\"text/xml\"/>\
         <manifest:file-entry manifest:full-path=\"styles.xml\" \
         manifest:media-type=\"text/xml\"/>\
         <manifest:file-entry manifest:full-path=\"meta.xml\" \
         manifest:media-type=\"text/xml\"/>\
         <manifest:file-entry manifest:full-path=\"settings.xml\" \
         manifest:media-type=\"text/xml\"/>\
         </manifest:manifest>"
    )
}

/// Export a workbook (one or more sheets) as `.ods` bytes.
/// `active` is the initially selected tab index (written to
/// `settings.xml` as the view's `ActiveTable`, alongside
/// per-table frozen-pane split config).
pub fn export_ods(sheets: &[Sheet], active: usize) -> Vec<u8> {
    let fallback;
    let sheets: &[Sheet] = if sheets.is_empty() {
        fallback = [Sheet::new("Sheet1")];
        &fallback
    } else {
        sheets
    };
    let mut owned: Vec<Sheet> = sheets.to_vec();
    recalc_workbook(&mut owned);
    let sheets: &[Sheet] = &owned;
    let names = ods_sheet_names(sheets);
    let active = active.min(sheets.len() - 1);
    let title = names.first().cloned().unwrap_or_default();

    let mut zip = ZipWriter::new();
    // ODF package rule: `mimetype` first and stored
    // (uncompressed, no extra field) so the type is sniffable.
    zip.add_file("mimetype", ODS_MIME.as_bytes(), false);
    zip.add_file(
        "META-INF/manifest.xml",
        odf_manifest_xml(ODS_MIME).as_bytes(),
        true,
    );
    zip.add_file(
        "content.xml",
        ods_content_xml(sheets, &names).as_bytes(),
        true,
    );
    zip.add_file("styles.xml", ods_styles_xml().as_bytes(), true);
    zip.add_file("meta.xml", odf_meta_xml(&title).as_bytes(), true);
    zip.add_file(
        "settings.xml",
        ods_settings_xml(sheets, &names, active).as_bytes(),
        true,
    );
    zip.finish()
}

// ---------------- PPTX ----------------
//
// Real OPC package: presentation + one slide master with the
// five Crabby layouts + theme + notes master (when any slide
// has speaker notes) + one slide part per slide. Shapes are
// written in model (z) order with explicit geometry, fill,
// stroke and text; the first title/body text boxes also carry
// placeholder types matching the slide's layout so PowerPoint
// and LibreOffice see a normal deck, not a pile of text boxes.
// Bar charts are expanded into ordinary shapes (background,
// gridlines, bars, value and category labels as text): the
// data stays visible and labelled, but there is no editable
// chart part — stated in GAPS.md, not faked.

use crate::slides::{Deck, Layout, Shape, ShapeKind, Slide, TextAlign};

const P_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
/// EMU per canvas unit: 12192000 / 1280 = 6858000 / 720.
const EMU_PER_UNIT: f64 = 9525.0;
const SLIDE_CX: i64 = 12_192_000;
const SLIDE_CY: i64 = 6_858_000;

fn emu(v: f32) -> i64 {
    if v.is_finite() {
        (v as f64 * EMU_PER_UNIT).round() as i64
    } else {
        0
    }
}

fn emu_extent(v: f32) -> i64 {
    emu(v).max(EMU_PER_UNIT as i64)
}

fn srgb(color: u32) -> String {
    format!("<a:srgbClr val=\"{:06X}\"/>", color & 0xFF_FFFF)
}

fn solid_fill(color: u32) -> String {
    format!("<a:solidFill>{}</a:solidFill>", srgb(color))
}

/// Readable ink on a filled shape when the model has no
/// explicit text colour (mirrors the Slides UI's `ink_on`).
fn contrast_ink(fill: u32) -> u32 {
    let (r, g, b) = ((fill >> 16) & 0xFF, (fill >> 8) & 0xFF, fill & 0xFF);
    // Perceived luminance, 0..=255.
    let lum = (299 * r + 587 * g + 114 * b) / 1000;
    if lum > 150 {
        0x1B2430
    } else {
        0xFFFFFF
    }
}

fn rels_xml(rels: &[(&str, &str, &str)]) -> String {
    let mut out = format!("{XML_DECL}<Relationships xmlns=\"{REL_NS}\">");
    for (id, rel_type, target) in rels {
        out.push_str(&format!(
            "<Relationship Id=\"{id}\" Type=\"{OFFICE_REL}/{rel_type}\" Target=\"{}\"/>",
            esc_attr(target)
        ));
    }
    out.push_str("</Relationships>");
    out
}

fn content_types_owned(overrides: &[(String, &str)]) -> String {
    let refs: Vec<(&str, &str)> = overrides
        .iter()
        .map(|(part, ct)| (part.as_str(), *ct))
        .collect();
    content_types(&refs)
}

/// DrawingML text body: one `a:p` per model line, explicit
/// alignment/size/bold/ink on every run so layout and master
/// defaults cannot silently restyle the shape.
#[allow(clippy::too_many_arguments)]
fn pptx_text_body(
    text: &str,
    font_pt: f32,
    bold: bool,
    align: TextAlign,
    ink: Option<u32>,
    anchor: &str,
    w: f32,
    h: f32,
) -> String {
    let algn = match align {
        TextAlign::Left => "l",
        TextAlign::Center => "ctr",
        TextAlign::Right => "r",
    };
    let sz = (font_pt.clamp(4.0, 200.0) * 100.0).round() as i64;
    let b = if bold { 1 } else { 0 };
    let ink_xml = ink.map(solid_fill).unwrap_or_default();
    let l_ins = (emu(w) / 4).clamp(0, 91_440);
    let t_ins = (emu(h) / 4).clamp(0, 45_720);
    let mut out = format!(
        "<p:txBody><a:bodyPr wrap=\"square\" anchor=\"{anchor}\" lIns=\"{l_ins}\" tIns=\"{t_ins}\" rIns=\"{l_ins}\" bIns=\"{t_ins}\"><a:normAutofit/></a:bodyPr><a:lstStyle/>"
    );
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        out.push_str(&format!("<a:p><a:pPr algn=\"{algn}\"><a:buNone/></a:pPr>"));
        if !line.is_empty() {
            out.push_str(&format!(
                "<a:r><a:rPr lang=\"en-US\" sz=\"{sz}\" b=\"{b}\" dirty=\"0\">{ink_xml}<a:latin typeface=\"Calibri\"/></a:rPr><a:t>{}</a:t></a:r>",
                esc_text(line)
            ));
        }
        out.push_str(&format!(
            "<a:endParaRPr lang=\"en-US\" sz=\"{sz}\" b=\"{b}\" dirty=\"0\"/></a:p>"
        ));
    }
    out.push_str("</p:txBody>");
    out
}

struct ShapeSpec<'a> {
    name: String,
    descr: Option<&'a str>,
    prst: &'a str,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    flip_v: bool,
    fill: Option<u32>,
    stroke: Option<u32>,
    stroke_w: f32,
    text: &'a str,
    font_pt: f32,
    bold: bool,
    align: TextAlign,
    ink: Option<u32>,
    tx_box: bool,
    placeholder: Option<(&'a str, Option<u32>)>,
}

fn pptx_shape_xml(id: u32, spec: &ShapeSpec<'_>) -> String {
    let descr = spec
        .descr
        .map(|d| format!(" descr=\"{}\"", esc_attr(d)))
        .unwrap_or_default();
    let tx_box = if spec.tx_box { " txBox=\"1\"" } else { "" };
    let ph = match spec.placeholder {
        Some((ph_type, Some(idx))) => format!("<p:ph type=\"{ph_type}\" idx=\"{idx}\"/>"),
        Some((ph_type, None)) => format!("<p:ph type=\"{ph_type}\"/>"),
        None => String::new(),
    };
    let flip = if spec.flip_v { " flipV=\"1\"" } else { "" };
    let fill_xml = match spec.fill {
        Some(color) => solid_fill(color),
        None => "<a:noFill/>".to_string(),
    };
    let line_xml = match spec.stroke {
        Some(color) => {
            let w = (spec.stroke_w.clamp(0.25, 20.0) * 12_700.0).round() as i64;
            format!("<a:ln w=\"{w}\" cap=\"flat\">{}</a:ln>", solid_fill(color))
        }
        None => "<a:ln><a:noFill/></a:ln>".to_string(),
    };
    // Rounded-rect corner adjustment, matching the UI radius
    // roughly (adj is thousandths of the smaller side).
    let av_lst = if spec.prst == "roundRect" {
        "<a:avLst><a:gd name=\"adj\" fmla=\"val 12000\"/></a:avLst>"
    } else if spec.prst == "rightArrow" {
        "<a:avLst><a:gd name=\"adj1\" fmla=\"val 50000\"/><a:gd name=\"adj2\" fmla=\"val 68000\"/></a:avLst>"
    } else {
        "<a:avLst/>"
    };
    let anchor = if spec.tx_box { "t" } else { "ctr" };
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{}\"{descr}/><p:cNvSpPr{tx_box}/><p:nvPr>{ph}</p:nvPr></p:nvSpPr>\
         <p:spPr><a:xfrm{flip}><a:off x=\"{}\" y=\"{}\"/><a:ext cx=\"{}\" cy=\"{}\"/></a:xfrm>\
         <a:prstGeom prst=\"{}\">{av_lst}</a:prstGeom>{fill_xml}{line_xml}</p:spPr>{}</p:sp>",
        esc_attr(&spec.name),
        emu(spec.x),
        emu(spec.y),
        emu_extent(spec.w),
        emu_extent(spec.h),
        spec.prst,
        pptx_text_body(
            spec.text,
            spec.font_pt,
            spec.bold,
            spec.align,
            spec.ink,
            anchor,
            spec.w,
            spec.h,
        ),
    )
}

fn grp_sp_pr() -> &'static str {
    "<p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>\
     <p:grpSpPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"0\" cy=\"0\"/>\
     <a:chOff x=\"0\" y=\"0\"/><a:chExt cx=\"0\" cy=\"0\"/></a:xfrm></p:grpSpPr>"
}

/// Placeholder type for a shape, from the slide layout: the
/// largest non-empty text box is the title, following text
/// boxes fill the layout's body/subtitle slots in order.
fn placeholder_for(slide: &Slide, shape_idx: usize) -> Option<(&'static str, Option<u32>)> {
    if slide.layout == Layout::Blank {
        return None;
    }
    let mut title_idx: Option<usize> = None;
    for (i, sh) in slide.shapes.iter().enumerate() {
        if sh.kind == ShapeKind::TextBox && !sh.text.trim().is_empty() {
            let better = match title_idx {
                None => true,
                Some(t) => sh.font_pt >= slide.shapes[t].font_pt,
            };
            if better {
                title_idx = Some(i);
            }
        }
    }
    if Some(shape_idx) == title_idx {
        return Some((
            if slide.layout == Layout::Title {
                "ctrTitle"
            } else {
                "title"
            },
            None,
        ));
    }
    let shape = &slide.shapes[shape_idx];
    if shape.kind != ShapeKind::TextBox {
        return None;
    }
    // Rank among non-title text boxes, in z order.
    let rank = slide
        .shapes
        .iter()
        .enumerate()
        .filter(|(i, sh)| sh.kind == ShapeKind::TextBox && Some(*i) != title_idx)
        .position(|(i, _)| i == shape_idx)?;
    match (slide.layout, rank) {
        (Layout::Title, 0) => Some(("subTitle", Some(1))),
        (Layout::TitleContent, 0) => Some(("body", Some(1))),
        (Layout::TwoColumn, 0) => Some(("body", Some(1))),
        (Layout::TwoColumn, 1) => Some(("body", Some(2))),
        _ => None,
    }
}

fn chart_value_text(v: f64) -> String {
    if !v.is_finite() {
        return "0".to_string();
    }
    if v == v.trunc() && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        let s = format!("{v:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Expand a bar chart into ordinary shapes at its z position:
/// background, gridlines, axis, bars, value labels and
/// category labels (text). Negative values hang below the
/// baseline; an empty chart becomes a labelled fallback.
fn pptx_chart_shapes(shape: &Shape, next_id: &mut u32, out: &mut String) {
    let bg = shape.fill.unwrap_or(0xFFFFFF);
    let ink = shape.ink.unwrap_or_else(|| contrast_ink(bg));
    let mut push = |spec: ShapeSpec<'_>, out: &mut String| {
        out.push_str(&pptx_shape_xml(*next_id, &spec));
        *next_id += 1;
    };
    push(
        ShapeSpec {
            name: "Bar chart background".to_string(),
            descr: Some("Bar chart exported as shapes; category and value labels are text, there is no editable chart part"),
            prst: "roundRect",
            x: shape.x,
            y: shape.y,
            w: shape.w,
            h: shape.h,
            flip_v: false,
            fill: Some(bg),
            stroke: shape.stroke.or(Some(0xD8DEE8)),
            stroke_w: shape.stroke_w,
            text: "",
            font_pt: 12.0,
            bold: false,
            align: TextAlign::Center,
            ink: Some(ink),
            tx_box: false,
            placeholder: None,
        },
        out,
    );
    if shape.chart.is_empty() {
        push(
            ShapeSpec {
                name: "Bar chart (no data)".to_string(),
                descr: None,
                prst: "rect",
                x: shape.x,
                y: shape.y + shape.h / 2.0 - 20.0,
                w: shape.w,
                h: 40.0,
                flip_v: false,
                fill: None,
                stroke: None,
                stroke_w: 1.0,
                text: "[Bar chart: no data]",
                font_pt: 14.0,
                bold: false,
                align: TextAlign::Center,
                ink: Some(ink),
                tx_box: true,
                placeholder: None,
            },
            out,
        );
        return;
    }
    let has_title = !shape.text.trim().is_empty();
    if has_title {
        push(
            ShapeSpec {
                name: "Bar chart title".to_string(),
                descr: None,
                prst: "rect",
                x: shape.x + 16.0,
                y: shape.y + 8.0,
                w: (shape.w - 32.0).max(40.0),
                h: 32.0,
                flip_v: false,
                fill: None,
                stroke: None,
                stroke_w: 1.0,
                text: &shape.text,
                font_pt: shape.font_pt.clamp(10.0, 28.0),
                bold: true,
                align: TextAlign::Center,
                ink: Some(ink),
                tx_box: true,
                placeholder: None,
            },
            out,
        );
    }
    let pad_x = (shape.w * 0.06).clamp(10.0, 40.0);
    let top = shape.y + if has_title { 48.0 } else { 34.0 };
    let label_h = if shape.h > 110.0 { 30.0 } else { 0.0 };
    let plot_bottom = shape.y + shape.h - label_h - 6.0;
    let plot_h = (plot_bottom - top).max(20.0);
    let values: Vec<f64> = shape
        .chart
        .iter()
        .map(|(_, v)| if v.is_finite() { *v } else { 0.0 })
        .collect();
    let max_v = values.iter().copied().fold(0.0f64, f64::max);
    let min_v = values.iter().copied().fold(0.0f64, f64::min);
    let span = (max_v - min_v).max(f64::EPSILON);
    let baseline = top + (max_v / span) as f32 * plot_h;
    // Gridlines across the plot area.
    for i in 1..4 {
        let gy = top + plot_h * i as f32 / 4.0;
        push(
            ShapeSpec {
                name: "Bar chart gridline".to_string(),
                descr: None,
                prst: "line",
                x: shape.x + pad_x,
                y: gy,
                w: (shape.w - pad_x * 2.0).max(10.0),
                h: 1.0,
                flip_v: false,
                fill: None,
                stroke: Some(0xD8DEE8),
                stroke_w: 0.75,
                text: "",
                font_pt: 10.0,
                bold: false,
                align: TextAlign::Center,
                ink: Some(ink),
                tx_box: false,
                placeholder: None,
            },
            out,
        );
    }
    let colors = [
        0xF06423u32,
        0x0E7C86,
        0x122A47,
        0xE8A33D,
        0x4CC38A,
        0x7A5AF8,
    ];
    let slot = (shape.w - pad_x * 2.0).max(10.0) / shape.chart.len() as f32;
    for (i, ((label, _), v)) in shape.chart.iter().zip(&values).enumerate() {
        let bar_w = (slot * 0.68).max(2.0);
        let bx = shape.x + pad_x + i as f32 * slot + (slot - bar_w) / 2.0;
        let bar_h = ((v.abs() / span) as f32 * plot_h).max(2.0);
        let by = if *v >= 0.0 {
            baseline - bar_h
        } else {
            baseline
        };
        push(
            ShapeSpec {
                name: format!(
                    "Bar chart bar {}",
                    label.chars().take(48).collect::<String>()
                ),
                descr: None,
                prst: "roundRect",
                x: bx,
                y: by,
                w: bar_w,
                h: bar_h,
                flip_v: false,
                fill: Some(colors[i % colors.len()]),
                stroke: None,
                stroke_w: 1.0,
                text: "",
                font_pt: 10.0,
                bold: false,
                align: TextAlign::Center,
                ink: Some(ink),
                tx_box: false,
                placeholder: None,
            },
            out,
        );
        // Value label above positive bars, below negative ones.
        let value = chart_value_text(*v);
        push(
            ShapeSpec {
                name: "Bar chart value".to_string(),
                descr: None,
                prst: "rect",
                x: shape.x + pad_x + i as f32 * slot,
                y: if *v >= 0.0 {
                    (by - 24.0).max(shape.y + 2.0)
                } else {
                    (by + bar_h + 2.0).min(plot_bottom - 4.0)
                },
                w: slot,
                h: 22.0,
                flip_v: false,
                fill: None,
                stroke: None,
                stroke_w: 1.0,
                text: &value,
                font_pt: 11.0,
                bold: true,
                align: TextAlign::Center,
                ink: Some(ink),
                tx_box: true,
                placeholder: None,
            },
            out,
        );
        if label_h > 0.0 {
            push(
                ShapeSpec {
                    name: "Bar chart category".to_string(),
                    descr: None,
                    prst: "rect",
                    x: shape.x + pad_x + i as f32 * slot,
                    y: plot_bottom + 4.0,
                    w: slot,
                    h: 24.0,
                    flip_v: false,
                    fill: None,
                    stroke: None,
                    stroke_w: 1.0,
                    text: label,
                    font_pt: 11.0,
                    bold: false,
                    align: TextAlign::Center,
                    ink: Some(ink),
                    tx_box: true,
                    placeholder: None,
                },
                out,
            );
        }
    }
    // Baseline axis on top of the bars' feet.
    push(
        ShapeSpec {
            name: "Bar chart axis".to_string(),
            descr: None,
            prst: "line",
            x: shape.x + pad_x,
            y: baseline,
            w: (shape.w - pad_x * 2.0).max(10.0),
            h: 1.0,
            flip_v: false,
            fill: None,
            stroke: Some(0x9AA7B8),
            stroke_w: 1.0,
            text: "",
            font_pt: 10.0,
            bold: false,
            align: TextAlign::Center,
            ink: Some(ink),
            tx_box: false,
            placeholder: None,
        },
        out,
    );
}

fn pptx_slide_xml(slide: &Slide) -> String {
    let mut shapes = String::new();
    let mut next_id: u32 = 2;
    for (idx, shape) in slide.shapes.iter().enumerate() {
        if shape.kind == ShapeKind::BarChart {
            pptx_chart_shapes(shape, &mut next_id, &mut shapes);
            continue;
        }
        let (prst, fill, stroke) = match shape.kind {
            ShapeKind::TextBox => ("rect", shape.fill, shape.stroke),
            ShapeKind::Rect => ("rect", shape.fill, shape.stroke),
            ShapeKind::RoundedRect => ("roundRect", shape.fill, shape.stroke),
            ShapeKind::Ellipse => ("ellipse", shape.fill, shape.stroke),
            ShapeKind::Triangle => ("triangle", shape.fill, shape.stroke),
            // The UI draws a line from bottom-left to top-right,
            // which is a `line` preset with flipV.
            ShapeKind::Line => (
                "line",
                None,
                Some(shape.stroke.or(shape.fill).unwrap_or(0x1B2430)),
            ),
            ShapeKind::Arrow => ("rightArrow", shape.fill, shape.stroke),
            ShapeKind::BarChart => unreachable!("handled above"),
        };
        let ink = shape.ink.or_else(|| match (shape.kind, shape.fill) {
            (ShapeKind::TextBox, _) => None,
            (_, Some(fill)) => Some(contrast_ink(fill)),
            _ => None,
        });
        shapes.push_str(&pptx_shape_xml(
            next_id,
            &ShapeSpec {
                name: format!("{} {}", shape.kind.name(), next_id),
                descr: None,
                prst,
                x: shape.x,
                y: shape.y,
                w: shape.w,
                h: shape.h,
                flip_v: shape.kind == ShapeKind::Line,
                fill,
                stroke,
                stroke_w: shape.stroke_w,
                text: &shape.text,
                font_pt: shape.font_pt,
                bold: shape.bold,
                align: shape.align,
                ink,
                tx_box: shape.kind == ShapeKind::TextBox,
                placeholder: placeholder_for(slide, idx),
            },
        ));
        next_id += 1;
    }
    let bg = slide
        .background
        .map(|c| {
            format!(
                "<p:bg><p:bgPr>{}<a:effectLst/></p:bgPr></p:bg>",
                solid_fill(c)
            )
        })
        .unwrap_or_default();
    format!(
        "{XML_DECL}<p:sld xmlns:a=\"{A_NS}\" xmlns:r=\"{OFFICE_REL}\" xmlns:p=\"{P_NS}\">\
         <p:cSld name=\"{}\">{bg}<p:spTree>{}{shapes}</p:spTree></p:cSld>\
         <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>",
        esc_attr(&slide.title()),
        grp_sp_pr(),
    )
}

fn pptx_notes_xml(notes: &str, slide_number: usize) -> String {
    let body = pptx_shape_xml(
        3,
        &ShapeSpec {
            name: "Notes Placeholder".to_string(),
            descr: None,
            prst: "rect",
            x: 90.0,
            y: 430.0,
            w: 1100.0,
            h: 240.0,
            flip_v: false,
            fill: None,
            stroke: None,
            stroke_w: 1.0,
            text: notes,
            font_pt: 18.0,
            bold: false,
            align: TextAlign::Left,
            ink: None,
            tx_box: false,
            placeholder: Some(("body", Some(1))),
        },
    );
    let number = format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"4\" name=\"Slide Number Placeholder\"/><p:cNvSpPr/><p:nvPr><p:ph type=\"sldNum\" sz=\"quarter\" idx=\"2\"/></p:nvPr></p:nvSpPr>\
         <p:spPr><a:xfrm><a:off x=\"{}\" y=\"{}\"/><a:ext cx=\"{}\" cy=\"{}\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></p:spPr>\
         <p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:fld id=\"{{00000000-0000-0000-0000-000000000001}}\" type=\"slidenum\"><a:rPr lang=\"en-US\"/><a:pPr/><a:t>{slide_number}</a:t></a:fld><a:endParaRPr lang=\"en-US\"/></a:p></p:txBody></p:sp>",
        emu(1120.0),
        emu(660.0),
        emu(90.0),
        emu(36.0),
    );
    format!(
        "{XML_DECL}<p:notes xmlns:a=\"{A_NS}\" xmlns:r=\"{OFFICE_REL}\" xmlns:p=\"{P_NS}\">\
         <p:cSld><p:spTree>{}{body}{number}</p:spTree></p:cSld>\
         <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:notes>",
        grp_sp_pr(),
    )
}

#[allow(clippy::too_many_arguments)]
fn placeholder_shape(
    id: u32,
    ph_type: &str,
    idx: Option<u32>,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    text: &str,
    font_pt: f32,
    bold: bool,
) -> String {
    pptx_shape_xml(
        id,
        &ShapeSpec {
            name: format!("{ph_type} placeholder"),
            descr: None,
            prst: "rect",
            x,
            y,
            w,
            h,
            flip_v: false,
            fill: None,
            stroke: None,
            stroke_w: 1.0,
            text,
            font_pt,
            bold,
            align: TextAlign::Left,
            ink: None,
            tx_box: false,
            placeholder: Some((ph_type, idx)),
        },
    )
}

/// The five Crabby layouts as slideLayout parts (1-based in
/// `Layout::ALL` order), with placeholder geometry matching
/// `Deck::make_slide`.
fn pptx_layout_xml(layout: Layout) -> String {
    let (layout_type, name, shapes) = match layout {
        Layout::Title => (
            "title",
            "Title Slide",
            format!(
                "{}{}",
                placeholder_shape(
                    2,
                    "ctrTitle",
                    None,
                    90.0,
                    250.0,
                    1100.0,
                    130.0,
                    "Click to edit title",
                    54.0,
                    true
                ),
                placeholder_shape(
                    3,
                    "subTitle",
                    Some(1),
                    240.0,
                    400.0,
                    800.0,
                    60.0,
                    "Click to edit subtitle",
                    24.0,
                    false
                ),
            ),
        ),
        Layout::TitleContent => (
            "obj",
            "Title and Content",
            format!(
                "{}{}",
                placeholder_shape(
                    2,
                    "title",
                    None,
                    70.0,
                    48.0,
                    1140.0,
                    80.0,
                    "Click to edit title",
                    40.0,
                    true
                ),
                placeholder_shape(
                    3,
                    "body",
                    Some(1),
                    70.0,
                    175.0,
                    1140.0,
                    460.0,
                    "Click to edit text",
                    24.0,
                    false
                ),
            ),
        ),
        Layout::TwoColumn => (
            "twoColTx",
            "Two Column",
            format!(
                "{}{}{}",
                placeholder_shape(
                    2,
                    "title",
                    None,
                    70.0,
                    48.0,
                    1140.0,
                    80.0,
                    "Click to edit title",
                    40.0,
                    true
                ),
                placeholder_shape(
                    3,
                    "body",
                    Some(1),
                    70.0,
                    175.0,
                    540.0,
                    460.0,
                    "Click to edit text",
                    23.0,
                    false
                ),
                placeholder_shape(
                    4,
                    "body",
                    Some(2),
                    670.0,
                    175.0,
                    540.0,
                    460.0,
                    "Click to edit text",
                    23.0,
                    false
                ),
            ),
        ),
        Layout::Section => (
            "secHead",
            "Section Header",
            format!(
                "{}{}",
                placeholder_shape(
                    2,
                    "title",
                    None,
                    90.0,
                    300.0,
                    1100.0,
                    110.0,
                    "Click to edit title",
                    48.0,
                    true
                ),
                placeholder_shape(
                    3,
                    "body",
                    Some(1),
                    240.0,
                    430.0,
                    800.0,
                    60.0,
                    "Click to edit text",
                    24.0,
                    false
                ),
            ),
        ),
        Layout::Blank => ("blank", "Blank", String::new()),
    };
    format!(
        "{XML_DECL}<p:sldLayout xmlns:a=\"{A_NS}\" xmlns:r=\"{OFFICE_REL}\" xmlns:p=\"{P_NS}\" type=\"{layout_type}\" preserve=\"1\">\
         <p:cSld name=\"{name}\"><p:spTree>{}{shapes}</p:spTree></p:cSld>\
         <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>",
        grp_sp_pr(),
    )
}

fn clr_map_xml() -> &'static str {
    "<p:clrMap bg1=\"lt1\" tx1=\"dk1\" bg2=\"lt2\" tx2=\"dk2\" accent1=\"accent1\" accent2=\"accent2\" accent3=\"accent3\" accent4=\"accent4\" accent5=\"accent5\" accent6=\"accent6\" hlink=\"hlink\" folHlink=\"folHlink\"/>"
}

fn pptx_master_xml() -> String {
    let shapes = format!(
        "{}{}",
        placeholder_shape(
            2,
            "title",
            None,
            70.0,
            48.0,
            1140.0,
            80.0,
            "Click to edit title",
            40.0,
            true
        ),
        placeholder_shape(
            3,
            "body",
            Some(1),
            70.0,
            175.0,
            1140.0,
            460.0,
            "Click to edit text",
            24.0,
            false
        ),
    );
    format!(
        "{XML_DECL}<p:sldMaster xmlns:a=\"{A_NS}\" xmlns:r=\"{OFFICE_REL}\" xmlns:p=\"{P_NS}\">\
         <p:cSld><p:bg><p:bgPr>{}<a:effectLst/></p:bgPr></p:bg><p:spTree>{}{shapes}</p:spTree></p:cSld>{}\
         <p:sldLayoutIdLst>{}</p:sldLayoutIdLst>\
         <p:txStyles>\
         <p:titleStyle><a:lvl1pPr algn=\"l\"><a:defRPr sz=\"4400\" b=\"1\"><a:solidFill><a:schemeClr val=\"tx1\"/></a:solidFill><a:latin typeface=\"+mj-lt\"/></a:defRPr></a:lvl1pPr></p:titleStyle>\
         <p:bodyStyle><a:lvl1pPr><a:defRPr sz=\"2400\"><a:solidFill><a:schemeClr val=\"tx1\"/></a:solidFill><a:latin typeface=\"+mn-lt\"/></a:defRPr></a:lvl1pPr><a:lvl2pPr><a:defRPr sz=\"2000\"><a:solidFill><a:schemeClr val=\"tx1\"/></a:solidFill><a:latin typeface=\"+mn-lt\"/></a:defRPr></a:lvl2pPr></p:bodyStyle>\
         <p:otherStyle><a:lvl1pPr><a:defRPr sz=\"1800\"><a:solidFill><a:schemeClr val=\"tx1\"/></a:solidFill><a:latin typeface=\"+mn-lt\"/></a:defRPr></a:lvl1pPr></p:otherStyle>\
         </p:txStyles></p:sldMaster>",
        solid_fill(0xFFFFFF),
        grp_sp_pr(),
        clr_map_xml(),
        (1..=5)
            .map(|i| format!("<p:sldLayoutId id=\"{}\" r:id=\"rId{i}\"/>", 2_147_483_648u64 + i))
            .collect::<String>(),
    )
}

fn pptx_notes_master_xml() -> String {
    let shapes = format!(
        "{}{}{}",
        placeholder_shape(2, "sldImg", None, 290.0, 40.0, 700.0, 394.0, "", 18.0, false),
        placeholder_shape(
            3,
            "body",
            Some(1),
            90.0,
            450.0,
            1100.0,
            220.0,
            "Click to edit notes",
            18.0,
            false
        ),
        placeholder_shape(
            4,
            "sldNum",
            Some(2),
            1120.0,
            660.0,
            90.0,
            36.0,
            "",
            12.0,
            false
        ),
    );
    format!(
        "{XML_DECL}<p:notesMaster xmlns:a=\"{A_NS}\" xmlns:r=\"{OFFICE_REL}\" xmlns:p=\"{P_NS}\">\
         <p:cSld><p:spTree>{}{shapes}</p:spTree></p:cSld>{}</p:notesMaster>",
        grp_sp_pr(),
        clr_map_xml(),
    )
}

fn pptx_theme_xml() -> String {
    format!(
        "{XML_DECL}<a:theme xmlns:a=\"{A_NS}\" name=\"Crabby\"><a:themeElements>\
         <a:clrScheme name=\"Crabby\">\
         <a:dk1><a:sysClr val=\"windowText\" lastClr=\"1B2430\"/></a:dk1>\
         <a:lt1><a:sysClr val=\"window\" lastClr=\"FFFFFF\"/></a:lt1>\
         <a:dk2>{}</a:dk2><a:lt2>{}</a:lt2>\
         <a:accent1>{}</a:accent1><a:accent2>{}</a:accent2><a:accent3>{}</a:accent3>\
         <a:accent4>{}</a:accent4><a:accent5>{}</a:accent5><a:accent6>{}</a:accent6>\
         <a:hlink>{}</a:hlink><a:folHlink>{}</a:folHlink></a:clrScheme>\
         <a:fontScheme name=\"Crabby\">\
         <a:majorFont><a:latin typeface=\"Calibri\"/><a:ea typeface=\"\"/><a:cs typeface=\"\"/></a:majorFont>\
         <a:minorFont><a:latin typeface=\"Calibri\"/><a:ea typeface=\"\"/><a:cs typeface=\"\"/></a:minorFont>\
         </a:fontScheme>\
         <a:fmtScheme name=\"Crabby\">\
         <a:fillStyleLst>\
         <a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill>\
         <a:solidFill><a:schemeClr val=\"phClr\"><a:tint val=\"60000\"/></a:schemeClr></a:solidFill>\
         <a:solidFill><a:schemeClr val=\"phClr\"><a:shade val=\"80000\"/></a:schemeClr></a:solidFill>\
         </a:fillStyleLst>\
         <a:lnStyleLst>\
         <a:ln w=\"6350\" cap=\"flat\"><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill></a:ln>\
         <a:ln w=\"12700\" cap=\"flat\"><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill></a:ln>\
         <a:ln w=\"19050\" cap=\"flat\"><a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill></a:ln>\
         </a:lnStyleLst>\
         <a:effectStyleLst>\
         <a:effectStyle><a:effectLst/></a:effectStyle>\
         <a:effectStyle><a:effectLst/></a:effectStyle>\
         <a:effectStyle><a:effectLst/></a:effectStyle>\
         </a:effectStyleLst>\
         <a:bgFillStyleLst>\
         <a:solidFill><a:schemeClr val=\"phClr\"/></a:solidFill>\
         <a:solidFill><a:schemeClr val=\"phClr\"><a:tint val=\"95000\"/></a:schemeClr></a:solidFill>\
         <a:solidFill><a:schemeClr val=\"phClr\"><a:shade val=\"90000\"/></a:schemeClr></a:solidFill>\
         </a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>",
        srgb(0x122A47),
        srgb(0xF2F6FB),
        srgb(0xF06423),
        srgb(0x0E7C86),
        srgb(0x2F6DB3),
        srgb(0xE8A33D),
        srgb(0x4CC38A),
        srgb(0x7A5AF8),
        srgb(0x0563C1),
        srgb(0x954F72),
    )
}

fn layout_index(layout: Layout) -> usize {
    Layout::ALL.iter().position(|l| *l == layout).unwrap_or(4) + 1
}

/// Export a Slides deck as `.pptx` bytes (see the section
/// comment above for exactly what is and is not written).
pub fn export_pptx(deck: &Deck) -> Vec<u8> {
    let fallback;
    let slides: &[Slide] = if deck.slides.is_empty() {
        fallback = [Slide::new(Layout::Blank)];
        &fallback
    } else {
        &deck.slides
    };
    // Notes parts only for slides with speaker notes, numbered
    // in slide order.
    let mut notes_part: Vec<Option<usize>> = Vec::with_capacity(slides.len());
    let mut notes_count = 0usize;
    for slide in slides {
        if slide.notes.trim().is_empty() {
            notes_part.push(None);
        } else {
            notes_count += 1;
            notes_part.push(Some(notes_count));
        }
    }
    let has_notes = notes_count > 0;

    // Presentation part + relationships. rId1 is the master,
    // slides follow, the notes master (if any) is last.
    let mut sld_ids = String::new();
    let mut pres_rels: Vec<(String, String, String)> = vec![(
        "rId1".to_string(),
        "slideMaster".to_string(),
        "slideMasters/slideMaster1.xml".to_string(),
    )];
    for i in 0..slides.len() {
        let rid = format!("rId{}", i + 2);
        sld_ids.push_str(&format!("<p:sldId id=\"{}\" r:id=\"{rid}\"/>", 256 + i));
        pres_rels.push((
            rid,
            "slide".to_string(),
            format!("slides/slide{}.xml", i + 1),
        ));
    }
    let notes_master_lst = if has_notes {
        let rid = format!("rId{}", slides.len() + 2);
        pres_rels.push((
            rid.clone(),
            "notesMaster".to_string(),
            "notesMasters/notesMaster1.xml".to_string(),
        ));
        format!("<p:notesMasterIdLst><p:notesMasterId r:id=\"{rid}\"/></p:notesMasterIdLst>")
    } else {
        String::new()
    };
    let presentation = format!(
        "{XML_DECL}<p:presentation xmlns:a=\"{A_NS}\" xmlns:r=\"{OFFICE_REL}\" xmlns:p=\"{P_NS}\">\
         <p:sldMasterIdLst><p:sldMasterId id=\"2147483648\" r:id=\"rId1\"/></p:sldMasterIdLst>\
         {notes_master_lst}<p:sldIdLst>{sld_ids}</p:sldIdLst>\
         <p:sldSz cx=\"{SLIDE_CX}\" cy=\"{SLIDE_CY}\" type=\"screen16x9\"/>\
         <p:notesSz cx=\"6858000\" cy=\"9144000\"/>\
         <p:defaultTextStyle><a:lvl1pPr><a:defRPr sz=\"1800\"><a:latin typeface=\"+mn-lt\"/></a:defRPr></a:lvl1pPr></p:defaultTextStyle>\
         </p:presentation>"
    );
    let pres_rels_refs: Vec<(&str, &str, &str)> = pres_rels
        .iter()
        .map(|(id, t, target)| (id.as_str(), t.as_str(), target.as_str()))
        .collect();

    let mut overrides: Vec<(String, &str)> = vec![
        (
            "/ppt/presentation.xml".to_string(),
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        ),
        (
            "/ppt/slideMasters/slideMaster1.xml".to_string(),
            "application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml",
        ),
        (
            "/ppt/theme/theme1.xml".to_string(),
            "application/vnd.openxmlformats-officedocument.theme+xml",
        ),
        (
            "/docProps/core.xml".to_string(),
            "application/vnd.openxmlformats-package.core-properties+xml",
        ),
    ];
    for i in 1..=5 {
        overrides.push((
            format!("/ppt/slideLayouts/slideLayout{i}.xml"),
            "application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml",
        ));
    }
    if has_notes {
        overrides.push((
            "/ppt/notesMasters/notesMaster1.xml".to_string(),
            "application/vnd.openxmlformats-officedocument.presentationml.notesMaster+xml",
        ));
    }
    for i in 0..slides.len() {
        overrides.push((
            format!("/ppt/slides/slide{}.xml", i + 1),
            "application/vnd.openxmlformats-officedocument.presentationml.slide+xml",
        ));
    }
    for i in 1..=notes_count {
        overrides.push((
            format!("/ppt/notesSlides/notesSlide{i}.xml"),
            "application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml",
        ));
    }

    let mut zip = ZipWriter::new();
    zip.add_file(
        "[Content_Types].xml",
        content_types_owned(&overrides).as_bytes(),
        true,
    );
    zip.add_file(
        "_rels/.rels",
        root_rels("ppt/presentation.xml", "officeDocument").as_bytes(),
        true,
    );
    zip.add_file(
        "docProps/core.xml",
        core_props(&deck.title).as_bytes(),
        true,
    );
    zip.add_file("ppt/presentation.xml", presentation.as_bytes(), true);
    zip.add_file(
        "ppt/_rels/presentation.xml.rels",
        rels_xml(&pres_rels_refs).as_bytes(),
        true,
    );
    zip.add_file("ppt/theme/theme1.xml", pptx_theme_xml().as_bytes(), true);
    zip.add_file(
        "ppt/slideMasters/slideMaster1.xml",
        pptx_master_xml().as_bytes(),
        true,
    );
    let mut master_rels: Vec<(String, String, String)> = (1..=5)
        .map(|i| {
            (
                format!("rId{i}"),
                "slideLayout".to_string(),
                format!("../slideLayouts/slideLayout{i}.xml"),
            )
        })
        .collect();
    master_rels.push((
        "rId6".to_string(),
        "theme".to_string(),
        "../theme/theme1.xml".to_string(),
    ));
    let master_rels_refs: Vec<(&str, &str, &str)> = master_rels
        .iter()
        .map(|(id, t, target)| (id.as_str(), t.as_str(), target.as_str()))
        .collect();
    zip.add_file(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        rels_xml(&master_rels_refs).as_bytes(),
        true,
    );
    for (i, layout) in Layout::ALL.iter().enumerate() {
        zip.add_file(
            &format!("ppt/slideLayouts/slideLayout{}.xml", i + 1),
            pptx_layout_xml(*layout).as_bytes(),
            true,
        );
        zip.add_file(
            &format!("ppt/slideLayouts/_rels/slideLayout{}.xml.rels", i + 1),
            rels_xml(&[("rId1", "slideMaster", "../slideMasters/slideMaster1.xml")]).as_bytes(),
            true,
        );
    }
    if has_notes {
        zip.add_file(
            "ppt/notesMasters/notesMaster1.xml",
            pptx_notes_master_xml().as_bytes(),
            true,
        );
        zip.add_file(
            "ppt/notesMasters/_rels/notesMaster1.xml.rels",
            rels_xml(&[("rId1", "theme", "../theme/theme1.xml")]).as_bytes(),
            true,
        );
    }
    for (i, slide) in slides.iter().enumerate() {
        zip.add_file(
            &format!("ppt/slides/slide{}.xml", i + 1),
            pptx_slide_xml(slide).as_bytes(),
            true,
        );
        let layout_target = format!(
            "../slideLayouts/slideLayout{}.xml",
            layout_index(slide.layout)
        );
        let mut slide_rels: Vec<(&str, &str, &str)> =
            vec![("rId1", "slideLayout", layout_target.as_str())];
        let notes_target;
        if let Some(n) = notes_part[i] {
            notes_target = format!("../notesSlides/notesSlide{n}.xml");
            slide_rels.push(("rId2", "notesSlide", notes_target.as_str()));
        }
        zip.add_file(
            &format!("ppt/slides/_rels/slide{}.xml.rels", i + 1),
            rels_xml(&slide_rels).as_bytes(),
            true,
        );
    }
    for (i, slide) in slides.iter().enumerate() {
        if let Some(n) = notes_part[i] {
            zip.add_file(
                &format!("ppt/notesSlides/notesSlide{n}.xml"),
                pptx_notes_xml(&slide.notes, i + 1).as_bytes(),
                true,
            );
            let slide_target = format!("../slides/slide{}.xml", i + 1);
            zip.add_file(
                &format!("ppt/notesSlides/_rels/notesSlide{n}.xml.rels"),
                rels_xml(&[
                    ("rId1", "notesMaster", "../notesMasters/notesMaster1.xml"),
                    ("rId2", "slide", slide_target.as_str()),
                ])
                .as_bytes(),
                true,
            );
        }
    }
    zip.finish()
}

// ---------------- ODP ----------------
//
// Real ODF package (stored-first `mimetype`, manifest,
// content / styles / meta / settings) from the same Slides
// model the `.pptx` writer uses: one `draw:page` per slide on
// a 28 x 15.75 cm (16:9) page layout, shapes in model (z)
// order with explicit geometry, fill, stroke and text, title /
// subtitle / outline placeholder classes from the slide
// layout, slide backgrounds as drawing-page styles, speaker
// notes as `presentation:notes`, and bar charts expanded into
// labelled shapes exactly as in `.pptx` (no editable chart
// object — stated in GAPS.md, not faked). The Crabby layout
// name itself is not stored (ODF has no equivalent the
// importer could recover; it infers a layout, as with PPTX).

const ODP_MIME: &str = "application/vnd.oasis.opendocument.presentation";
/// Page size in cm; canvas units map linearly onto it, so
/// geometry round-trips through the importer exactly.
const ODP_PAGE_W_CM: f64 = 28.0;
const ODP_PAGE_H_CM: f64 = 15.75;

fn odp_cm(units: f32, page_cm: f64, canvas: f32) -> String {
    let v = if units.is_finite() {
        units as f64 * page_cm / canvas as f64
    } else {
        0.0
    };
    format!("{v:.4}cm")
}

fn odp_x(v: f32) -> String {
    odp_cm(v, ODP_PAGE_W_CM, crate::slides::CANVAS_W)
}

fn odp_y(v: f32) -> String {
    odp_cm(v, ODP_PAGE_H_CM, crate::slides::CANVAS_H)
}

/// Deduplicated automatic styles for `content.xml`: graphic
/// styles (`grN`) keyed by fill/stroke, paragraph styles
/// (`PpN`) keyed by alignment/size/bold/ink, drawing-page
/// styles (`dpN`) keyed by slide background.
#[derive(Default)]
struct OdpStyles {
    graphic: Vec<(Option<u32>, Option<u32>, u32)>,
    para: Vec<(TextAlign, u32, bool, Option<u32>)>,
    page: Vec<u32>,
}

impl OdpStyles {
    fn graphic_style(&mut self, fill: Option<u32>, stroke: Option<u32>, stroke_w: f32) -> String {
        let key = (
            fill.map(|c| c & 0xFF_FFFF),
            stroke.map(|c| c & 0xFF_FFFF),
            stroke_w.clamp(0.25, 20.0).to_bits(),
        );
        let idx = match self.graphic.iter().position(|k| *k == key) {
            Some(i) => i,
            None => {
                self.graphic.push(key);
                self.graphic.len() - 1
            }
        };
        format!("gr{}", idx + 1)
    }

    fn para_style(
        &mut self,
        align: TextAlign,
        font_pt: f32,
        bold: bool,
        ink: Option<u32>,
    ) -> String {
        let key = (
            align,
            font_pt.clamp(6.0, 96.0).to_bits(),
            bold,
            ink.map(|c| c & 0xFF_FFFF),
        );
        let idx = match self.para.iter().position(|k| *k == key) {
            Some(i) => i,
            None => {
                self.para.push(key);
                self.para.len() - 1
            }
        };
        format!("Pp{}", idx + 1)
    }

    fn page_style(&mut self, background: u32) -> String {
        let key = background & 0xFF_FFFF;
        let idx = match self.page.iter().position(|c| *c == key) {
            Some(i) => i,
            None => {
                self.page.push(key);
                self.page.len() - 1
            }
        };
        format!("dp{}", idx + 1)
    }

    fn automatic_styles_xml(&self) -> String {
        let mut out = String::from("<office:automatic-styles>");
        for (i, (fill, stroke, stroke_w_bits)) in self.graphic.iter().enumerate() {
            out.push_str(&format!(
                "<style:style style:name=\"gr{}\" style:family=\"graphic\">\
                 <style:graphic-properties",
                i + 1
            ));
            match fill {
                Some(c) => out.push_str(&format!(
                    " draw:fill=\"solid\" draw:fill-color=\"#{c:06X}\""
                )),
                None => out.push_str(" draw:fill=\"none\""),
            }
            match stroke {
                Some(c) => out.push_str(&format!(
                    " draw:stroke=\"solid\" svg:stroke-color=\"#{c:06X}\" \
                     svg:stroke-width=\"{:.4}cm\"",
                    f32::from_bits(*stroke_w_bits) as f64 * 2.54 / 72.0
                )),
                None => out.push_str(" draw:stroke=\"none\""),
            }
            out.push_str(
                " draw:textarea-vertical-align=\"top\" \
                 fo:padding-top=\"0.05cm\" fo:padding-bottom=\"0.05cm\" \
                 fo:padding-left=\"0.1cm\" fo:padding-right=\"0.1cm\"/>\
                 </style:style>",
            );
        }
        for (i, (align, font_bits, bold, ink)) in self.para.iter().enumerate() {
            let align = match align {
                TextAlign::Left => "start",
                TextAlign::Center => "center",
                TextAlign::Right => "end",
            };
            out.push_str(&format!(
                "<style:style style:name=\"Pp{}\" style:family=\"paragraph\">\
                 <style:paragraph-properties fo:text-align=\"{align}\"/>\
                 <style:text-properties style:font-name=\"Liberation Sans\" \
                 fo:font-size=\"{:.1}pt\" fo:font-weight=\"{}\"",
                i + 1,
                f32::from_bits(*font_bits),
                if *bold { "bold" } else { "normal" }
            ));
            if let Some(c) = ink {
                out.push_str(&format!(" fo:color=\"#{c:06X}\""));
            }
            out.push_str("/></style:style>");
        }
        for (i, background) in self.page.iter().enumerate() {
            out.push_str(&format!(
                "<style:style style:name=\"dp{}\" style:family=\"drawing-page\">\
                 <style:drawing-page-properties draw:fill=\"solid\" \
                 draw:fill-color=\"#{background:06X}\"/></style:style>",
                i + 1
            ));
        }
        out.push_str("</office:automatic-styles>");
        out
    }
}

fn odp_paragraphs(text: &str, para_style: &str) -> String {
    text.split('\n')
        .map(|line| odf_paragraph_styled(line.strip_suffix('\r').unwrap_or(line), Some(para_style)))
        .collect()
}

/// Expand a bar chart into ordinary model shapes, mirroring
/// `pptx_chart_shapes` geometry so both exports look the same:
/// background, title, gridlines, bars, value/category labels,
/// baseline; an empty chart becomes a labelled fallback.
fn odp_chart_shapes(shape: &Shape) -> Vec<Shape> {
    let bg = shape.fill.unwrap_or(0xFFFFFF);
    let ink = shape.ink.unwrap_or_else(|| contrast_ink(bg));
    let mut out: Vec<Shape> = Vec::new();
    let mut push = |kind: ShapeKind,
                    x: f32,
                    y: f32,
                    w: f32,
                    h: f32,
                    fill: Option<u32>,
                    stroke: Option<u32>,
                    stroke_w: f32,
                    text: &str,
                    font_pt: f32,
                    bold: bool| {
        let mut s = Shape::shape(0, kind, x, y, w, h, fill.unwrap_or(0));
        s.fill = fill;
        s.stroke = stroke;
        s.stroke_w = stroke_w;
        s.text = text.to_string();
        s.font_pt = font_pt;
        s.bold = bold;
        s.align = TextAlign::Center;
        s.ink = Some(ink);
        out.push(s);
    };
    push(
        ShapeKind::RoundedRect,
        shape.x,
        shape.y,
        shape.w,
        shape.h,
        Some(bg),
        shape.stroke.or(Some(0xD8DEE8)),
        shape.stroke_w,
        "",
        12.0,
        false,
    );
    if shape.chart.is_empty() {
        push(
            ShapeKind::TextBox,
            shape.x,
            shape.y + shape.h / 2.0 - 20.0,
            shape.w,
            40.0,
            None,
            None,
            1.0,
            "[Bar chart: no data]",
            14.0,
            false,
        );
        return out;
    }
    let has_title = !shape.text.trim().is_empty();
    if has_title {
        push(
            ShapeKind::TextBox,
            shape.x + 16.0,
            shape.y + 8.0,
            (shape.w - 32.0).max(40.0),
            32.0,
            None,
            None,
            1.0,
            &shape.text.clone(),
            shape.font_pt.clamp(10.0, 28.0),
            true,
        );
    }
    let pad_x = (shape.w * 0.06).clamp(10.0, 40.0);
    let top = shape.y + if has_title { 48.0 } else { 34.0 };
    let label_h = if shape.h > 110.0 { 30.0 } else { 0.0 };
    let plot_bottom = shape.y + shape.h - label_h - 6.0;
    let plot_h = (plot_bottom - top).max(20.0);
    let values: Vec<f64> = shape
        .chart
        .iter()
        .map(|(_, v)| if v.is_finite() { *v } else { 0.0 })
        .collect();
    let max_v = values.iter().copied().fold(0.0f64, f64::max);
    let min_v = values.iter().copied().fold(0.0f64, f64::min);
    let span = (max_v - min_v).max(f64::EPSILON);
    let baseline = top + (max_v / span) as f32 * plot_h;
    for i in 1..4 {
        push(
            ShapeKind::Line,
            shape.x + pad_x,
            top + plot_h * i as f32 / 4.0,
            (shape.w - pad_x * 2.0).max(10.0),
            1.0,
            None,
            Some(0xD8DEE8),
            0.75,
            "",
            10.0,
            false,
        );
    }
    let colors = [
        0xF06423u32,
        0x0E7C86,
        0x122A47,
        0xE8A33D,
        0x4CC38A,
        0x7A5AF8,
    ];
    let slot = (shape.w - pad_x * 2.0).max(10.0) / shape.chart.len() as f32;
    for (i, ((label, _), v)) in shape.chart.iter().zip(&values).enumerate() {
        let bar_w = (slot * 0.68).max(2.0);
        let bx = shape.x + pad_x + i as f32 * slot + (slot - bar_w) / 2.0;
        let bar_h = ((v.abs() / span) as f32 * plot_h).max(2.0);
        let by = if *v >= 0.0 {
            baseline - bar_h
        } else {
            baseline
        };
        push(
            ShapeKind::RoundedRect,
            bx,
            by,
            bar_w,
            bar_h,
            Some(colors[i % colors.len()]),
            None,
            1.0,
            "",
            10.0,
            false,
        );
        push(
            ShapeKind::TextBox,
            shape.x + pad_x + i as f32 * slot,
            if *v >= 0.0 {
                (by - 24.0).max(shape.y + 2.0)
            } else {
                (by + bar_h + 2.0).min(plot_bottom - 4.0)
            },
            slot,
            22.0,
            None,
            None,
            1.0,
            &chart_value_text(*v),
            11.0,
            true,
        );
        if label_h > 0.0 {
            push(
                ShapeKind::TextBox,
                shape.x + pad_x + i as f32 * slot,
                plot_bottom + 4.0,
                slot,
                24.0,
                None,
                None,
                1.0,
                &label.clone(),
                11.0,
                false,
            );
        }
    }
    push(
        ShapeKind::Line,
        shape.x + pad_x,
        baseline,
        (shape.w - pad_x * 2.0).max(10.0),
        1.0,
        None,
        Some(0x9AA7B8),
        1.0,
        "",
        10.0,
        false,
    );
    out
}

fn odp_shape_xml(shape: &Shape, placeholder_class: Option<&str>, styles: &mut OdpStyles) -> String {
    let ink = shape.ink.or_else(|| match (shape.kind, shape.fill) {
        (ShapeKind::TextBox, _) => None,
        (_, Some(fill)) => Some(contrast_ink(fill)),
        _ => None,
    });
    let para = styles.para_style(shape.align, shape.font_pt, shape.bold, ink);
    let text = if shape.text.is_empty() {
        String::new()
    } else {
        odp_paragraphs(&shape.text, &para)
    };
    let geom = format!(
        "svg:x=\"{}\" svg:y=\"{}\" svg:width=\"{}\" svg:height=\"{}\"",
        odp_x(shape.x),
        odp_y(shape.y),
        odp_x(shape.w.max(1.0)),
        odp_y(shape.h.max(1.0))
    );
    match shape.kind {
        ShapeKind::TextBox => {
            let graphic = styles.graphic_style(shape.fill, shape.stroke, shape.stroke_w);
            format!(
                "<draw:frame draw:style-name=\"{graphic}\" \
                 presentation:class=\"{}\" {geom}>\
                 <draw:text-box>{text}</draw:text-box></draw:frame>",
                placeholder_class.unwrap_or("text")
            )
        }
        ShapeKind::Line => {
            // The UI draws a line from bottom-left to top-right.
            let stroke = shape.stroke.or(shape.fill).unwrap_or(0x1B2430);
            let graphic = styles.graphic_style(None, Some(stroke), shape.stroke_w);
            let mut out = format!(
                "<draw:line draw:style-name=\"{graphic}\" \
                 svg:x1=\"{}\" svg:y1=\"{}\" svg:x2=\"{}\" svg:y2=\"{}\"/>",
                odp_x(shape.x),
                odp_y(shape.y + shape.h),
                odp_x(shape.x + shape.w),
                odp_y(shape.y)
            );
            if !shape.text.is_empty() {
                // `draw:line` carries no text in ODF; keep the
                // label as an overlay text frame at the same box.
                let frame_style = styles.graphic_style(None, None, 1.0);
                out.push_str(&format!(
                    "<draw:frame draw:style-name=\"{frame_style}\" \
                     presentation:class=\"text\" {geom}>\
                     <draw:text-box>{text}</draw:text-box></draw:frame>"
                ));
            }
            out
        }
        ShapeKind::Rect | ShapeKind::RoundedRect | ShapeKind::Ellipse => {
            let graphic = styles.graphic_style(shape.fill, shape.stroke, shape.stroke_w);
            let (tag, extra) = match shape.kind {
                ShapeKind::Ellipse => ("ellipse", String::new()),
                ShapeKind::RoundedRect => (
                    "rect",
                    format!(
                        " draw:corner-radius=\"{}\"",
                        odp_x((shape.w.min(shape.h) * 0.12).clamp(2.0, 24.0))
                    ),
                ),
                _ => ("rect", String::new()),
            };
            if text.is_empty() {
                format!("<draw:{tag} draw:style-name=\"{graphic}\" {geom}{extra}/>")
            } else {
                format!(
                    "<draw:{tag} draw:style-name=\"{graphic}\" {geom}{extra}>{text}</draw:{tag}>"
                )
            }
        }
        ShapeKind::Triangle | ShapeKind::Arrow => {
            let graphic = styles.graphic_style(shape.fill, shape.stroke, shape.stroke_w);
            // Enhanced-geometry preset + explicit path, so both
            // type-aware readers (the Crabby importer) and
            // path-rendering readers (LibreOffice) see the shape.
            let (preset, path) = if shape.kind == ShapeKind::Triangle {
                ("triangle", "M 10800 0 L 21600 21600 L 0 21600 Z N")
            } else {
                (
                    "right-arrow",
                    "M 0 6480 L 12960 6480 L 12960 0 L 21600 10800 \
                     L 12960 21600 L 12960 15120 L 0 15120 Z N",
                )
            };
            format!(
                "<draw:custom-shape draw:style-name=\"{graphic}\" {geom}>\
                 <draw:enhanced-geometry svg:viewBox=\"0 0 21600 21600\" \
                 draw:type=\"{preset}\" draw:enhanced-path=\"{path}\"/>\
                 {text}</draw:custom-shape>"
            )
        }
        ShapeKind::BarChart => unreachable!("charts are expanded before emission"),
    }
}

fn odp_content_xml(deck: &Deck, slides: &[Slide]) -> String {
    let mut styles = OdpStyles::default();
    // Pages first so every referenced style is collected, then
    // assemble with the automatic-styles block.
    let mut pages = String::new();
    for (i, slide) in slides.iter().enumerate() {
        let page_style = slide
            .background
            .map(|bg| format!(" draw:style-name=\"{}\"", styles.page_style(bg)))
            .unwrap_or_default();
        pages.push_str(&format!(
            "<draw:page draw:name=\"Slide {}\" \
             draw:master-page-name=\"Default\"{page_style}>",
            i + 1
        ));
        for (idx, shape) in slide.shapes.iter().enumerate() {
            if shape.kind == ShapeKind::BarChart {
                for expanded in odp_chart_shapes(shape) {
                    pages.push_str(&odp_shape_xml(&expanded, None, &mut styles));
                }
                continue;
            }
            let class = placeholder_for(slide, idx).map(|(ph, _)| match ph {
                "title" | "ctrTitle" => "title",
                "subTitle" => "subtitle",
                _ => "outline",
            });
            pages.push_str(&odp_shape_xml(shape, class, &mut styles));
        }
        if !slide.notes.trim().is_empty() {
            let para = styles.para_style(TextAlign::Left, 14.0, false, None);
            let graphic = styles.graphic_style(None, None, 1.0);
            pages.push_str(&format!(
                "<presentation:notes>\
                 <draw:frame draw:style-name=\"{graphic}\" \
                 presentation:class=\"notes\" svg:x=\"1.5cm\" svg:y=\"17cm\" \
                 svg:width=\"18cm\" svg:height=\"10cm\">\
                 <draw:text-box>{}</draw:text-box></draw:frame>\
                 </presentation:notes>",
                odp_paragraphs(&slide.notes, &para)
            ));
        }
        pages.push_str("</draw:page>");
    }
    let _ = deck;
    format!(
        "{XML_DECL}<office:document-content {ODF_NS} office:version=\"1.2\">\
         <office:scripts/>\
         <office:font-face-decls>\
         <style:font-face style:name=\"Liberation Sans\" \
         svg:font-family=\"&apos;Liberation Sans&apos;\" \
         style:font-family-generic=\"swiss\" style:font-pitch=\"variable\"/>\
         </office:font-face-decls>{}\
         <office:body><office:presentation>{pages}</office:presentation></office:body>\
         </office:document-content>",
        styles.automatic_styles_xml()
    )
}

fn odp_styles_xml() -> String {
    format!(
        "{XML_DECL}<office:document-styles {ODF_NS} office:version=\"1.2\">\
         <office:font-face-decls>\
         <style:font-face style:name=\"Liberation Sans\" \
         svg:font-family=\"&apos;Liberation Sans&apos;\" \
         style:font-family-generic=\"swiss\" style:font-pitch=\"variable\"/>\
         </office:font-face-decls>\
         <office:styles>\
         <style:default-style style:family=\"graphic\">\
         <style:graphic-properties draw:fill=\"none\" draw:stroke=\"none\" \
         style:font-name=\"Liberation Sans\" fo:font-size=\"18pt\"/>\
         </style:default-style>\
         <style:default-style style:family=\"paragraph\">\
         <style:text-properties style:font-name=\"Liberation Sans\" \
         fo:font-size=\"18pt\"/></style:default-style>\
         </office:styles>\
         <office:automatic-styles>\
         <style:page-layout style:name=\"PM1\">\
         <style:page-layout-properties fo:page-width=\"{ODP_PAGE_W_CM}cm\" \
         fo:page-height=\"{ODP_PAGE_H_CM}cm\" style:print-orientation=\"landscape\" \
         fo:margin-top=\"0cm\" fo:margin-bottom=\"0cm\" \
         fo:margin-left=\"0cm\" fo:margin-right=\"0cm\"/>\
         </style:page-layout></office:automatic-styles>\
         <office:master-styles>\
         <style:master-page style:name=\"Default\" style:page-layout-name=\"PM1\">\
         <style:drawing-page-properties draw:fill=\"solid\" \
         draw:fill-color=\"#FFFFFF\"/></style:master-page>\
         </office:master-styles>\
         </office:document-styles>"
    )
}

fn odf_settings_xml() -> String {
    format!(
        "{XML_DECL}<office:document-settings {ODF_NS} \
         xmlns:config=\"urn:oasis:names:tc:opendocument:xmlns:config:1.0\" \
         office:version=\"1.2\"><office:settings>\
         <config:config-item-set config:name=\"ooo:view-settings\">\
         <config:config-item-map-indexed config:name=\"Views\">\
         <config:config-item-map-entry>\
         <config:config-item config:name=\"ViewId\" \
         config:type=\"string\">view1</config:config-item>\
         </config:config-item-map-entry></config:config-item-map-indexed>\
         </config:config-item-set></office:settings>\
         </office:document-settings>"
    )
}

/// Export a Slides deck as `.odp` bytes. A deck with no slides
/// exports one blank page (an ODP with no pages is invalid).
pub fn export_odp(deck: &Deck) -> Vec<u8> {
    let fallback;
    let slides: &[Slide] = if deck.slides.is_empty() {
        fallback = [Slide::new(Layout::Blank)];
        &fallback
    } else {
        &deck.slides
    };
    let mut zip = ZipWriter::new();
    // ODF package rule: `mimetype` first and stored
    // (uncompressed, no extra field) so the type is sniffable.
    zip.add_file("mimetype", ODP_MIME.as_bytes(), false);
    zip.add_file(
        "META-INF/manifest.xml",
        odf_manifest_xml(ODP_MIME).as_bytes(),
        true,
    );
    zip.add_file(
        "content.xml",
        odp_content_xml(deck, slides).as_bytes(),
        true,
    );
    zip.add_file("styles.xml", odp_styles_xml().as_bytes(), true);
    zip.add_file("meta.xml", odf_meta_xml(&deck.title).as_bytes(), true);
    zip.add_file("settings.xml", odf_settings_xml().as_bytes(), true);
    zip.finish()
}

// ---------------- ODT ----------------
//
// Real ODF package (stored-first `mimetype`, manifest,
// content / styles / meta / settings) from the same Writer
// model the `.docx` writer uses: named paragraph styles in
// `styles.xml` (Standard / Title / Heading 1-3 / Quotations /
// Caption, Letter page layout + Default master page),
// deduplicated automatic paragraph / text / list / table
// styles in `content.xml`, headings as `text:h` with outline
// levels, bullet/numbered lists as nested `text:list` (one
// list style per contiguous group, so numbering restarts
// where the model restarts it, as in `.docx`), tables with
// column widths from the model weights and the header row in
// `table:table-header-rows`. Every run carries an explicit
// text style (bold/italic/underline/strike/size/colour, both
// on and off) so a run that differs from its paragraph style
// survives in LibreOffice and in our own importer, which
// starts from the style defaults. The model has no images,
// headers/footers, footnotes or hyperlinks, so none are
// written (stated in GAPS.md, not faked).

const ODT_MIME: &str = "application/vnd.oasis.opendocument.text";
/// Letter page (21.59cm) minus 2.54cm margins each side, the
/// same text width the `.docx` writer's section describes.
const ODT_TEXT_WIDTH_CM: f64 = 16.51;

/// Point length with trailing zeros trimmed (`11pt`, `9.5pt`).
fn odt_pt(v: f32) -> String {
    let v = if v.is_finite() { v } else { 0.0 };
    let s = format!("{v:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    format!("{s}pt")
}

/// Named style in `styles.xml` a paragraph style maps to. ODF
/// style names cannot hold spaces, so `Heading 1` is
/// `Heading_20_1` with a display name, as LibreOffice writes
/// it; Quote uses LibreOffice's own `Quotations`.
fn odt_parent_style(style: ParaStyle) -> &'static str {
    match style {
        ParaStyle::Normal => "Standard",
        ParaStyle::Title => "Title",
        ParaStyle::Heading1 => "Heading_20_1",
        ParaStyle::Heading2 => "Heading_20_2",
        ParaStyle::Heading3 => "Heading_20_3",
        ParaStyle::Quote => "Quotations",
        ParaStyle::Caption => "Caption",
    }
}

/// Inline run text with ODF whitespace encoding: leading,
/// trailing and repeated spaces become `text:s`, tabs become
/// `text:tab`, line breaks become `text:line-break` (literal
/// runs would collapse in LibreOffice).
fn odf_inline_text(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            ' ' => {
                let start = i;
                while i < chars.len() && chars[i] == ' ' {
                    i += 1;
                }
                let run = i - start;
                if run == 1 && start > 0 && i < chars.len() {
                    out.push(' ');
                } else {
                    out.push_str(&format!("<text:s text:c=\"{run}\"/>"));
                }
            }
            '\t' => {
                out.push_str("<text:tab/>");
                i += 1;
            }
            '\n' | '\r' => {
                if chars[i] == '\r' && chars.get(i + 1) == Some(&'\n') {
                    i += 1;
                }
                out.push_str("<text:line-break/>");
                i += 1;
            }
            _ => {
                let start = i;
                while i < chars.len() && !matches!(chars[i], ' ' | '\t' | '\n' | '\r') {
                    i += 1;
                }
                out.push_str(&esc_text(&chars[start..i].iter().collect::<String>()));
            }
        }
    }
    out
}

/// Deduplicated automatic styles for `content.xml`: paragraph
/// styles (`P1`..) keyed by paragraph style / alignment /
/// indent / space-after, text styles (`T1`..) keyed by the
/// full run style, list styles (`L1`..) keyed by the bullet/
/// numbered kind at each of the five levels, table column
/// styles (`Co1`..) keyed by width, and table cell styles
/// (`Ce1`..) keyed by header-or-body.
#[derive(Default)]
struct OdtStyles {
    paras: Vec<(ParaStyle, Align, u8, String)>,
    texts: Vec<(bool, bool, bool, bool, String, Option<u32>)>,
    lists: Vec<[ListKind; 5]>,
    columns: Vec<String>,
    cells: Vec<bool>,
}

impl OdtStyles {
    fn para_style(&mut self, para: &Paragraph) -> String {
        // Indent only applies outside lists (the list style
        // carries it inside one), matching the `.docx` writer.
        let indent = if para.list == ListKind::None {
            para.level.min(4)
        } else {
            0
        };
        let key = (
            para.style,
            para.align,
            indent,
            odt_pt(para.space_after_pt.clamp(0.0, 72.0)),
        );
        let idx = match self.paras.iter().position(|k| *k == key) {
            Some(i) => i,
            None => {
                self.paras.push(key);
                self.paras.len() - 1
            }
        };
        format!("P{}", idx + 1)
    }

    fn text_style(&mut self, style: &CharStyle) -> String {
        let key = (
            style.bold,
            style.italic,
            style.underline,
            style.strike,
            odt_pt(style.size_pt.clamp(4.0, 96.0)),
            style.color.map(|c| c & 0xFF_FFFF),
        );
        let idx = match self.texts.iter().position(|k| *k == key) {
            Some(i) => i,
            None => {
                self.texts.push(key);
                self.texts.len() - 1
            }
        };
        format!("T{}", idx + 1)
    }

    fn list_style(&mut self, kinds: [ListKind; 5]) -> String {
        let idx = match self.lists.iter().position(|k| *k == kinds) {
            Some(i) => i,
            None => {
                self.lists.push(kinds);
                self.lists.len() - 1
            }
        };
        format!("L{}", idx + 1)
    }

    fn column_style(&mut self, width_cm: String) -> String {
        let idx = match self.columns.iter().position(|w| *w == width_cm) {
            Some(i) => i,
            None => {
                self.columns.push(width_cm);
                self.columns.len() - 1
            }
        };
        format!("Co{}", idx + 1)
    }

    fn cell_style(&mut self, header: bool) -> String {
        let idx = match self.cells.iter().position(|h| *h == header) {
            Some(i) => i,
            None => {
                self.cells.push(header);
                self.cells.len() - 1
            }
        };
        format!("Ce{}", idx + 1)
    }

    fn automatic_styles_xml(&self) -> String {
        let mut out = String::from("<office:automatic-styles>");
        for (i, (style, align, indent, after)) in self.paras.iter().enumerate() {
            let text_align = match align {
                Align::Left => "start",
                Align::Center => "center",
                Align::Right => "end",
                Align::Justify => "justify",
            };
            out.push_str(&format!(
                "<style:style style:name=\"P{}\" style:family=\"paragraph\" \
                 style:parent-style-name=\"{}\">\
                 <style:paragraph-properties fo:text-align=\"{text_align}\" \
                 fo:margin-bottom=\"{after}\"",
                i + 1,
                odt_parent_style(*style)
            ));
            if *indent > 0 {
                out.push_str(&format!(
                    " fo:margin-left=\"{:.3}cm\"",
                    f64::from(*indent) * 0.635
                ));
            }
            out.push_str("/></style:style>");
        }
        for (i, (bold, italic, underline, strike, size, color)) in self.texts.iter().enumerate() {
            out.push_str(&format!(
                "<style:style style:name=\"T{}\" style:family=\"text\">\
                 <style:text-properties style:font-name=\"Liberation Sans\" \
                 fo:font-size=\"{size}\" fo:font-weight=\"{}\" \
                 fo:font-style=\"{}\" style:text-underline-style=\"{}\" \
                 style:text-underline-width=\"auto\" \
                 style:text-underline-color=\"font-color\" \
                 style:text-line-through-style=\"{}\"",
                i + 1,
                if *bold { "bold" } else { "normal" },
                if *italic { "italic" } else { "normal" },
                if *underline { "solid" } else { "none" },
                if *strike { "solid" } else { "none" },
            ));
            if let Some(color) = color {
                out.push_str(&format!(" fo:color=\"#{color:06X}\""));
            }
            out.push_str("/></style:style>");
        }
        for (i, kinds) in self.lists.iter().enumerate() {
            out.push_str(&format!("<text:list-style style:name=\"L{}\">", i + 1));
            for (level, kind) in kinds.iter().enumerate() {
                let n = level + 1;
                let indent_cm = 0.635 * n as f64;
                let props = format!(
                    "<style:list-level-properties \
                     text:list-level-position-and-space-mode=\"label-alignment\" \
                     text:min-label-width=\"0.635cm\">\
                     <style:list-level-label-alignment \
                     text:label-followed-by=\"listtab\" \
                     text:list-tab-stop-position=\"{indent_cm:.3}cm\" \
                     fo:text-indent=\"-0.635cm\" \
                     fo:margin-left=\"{indent_cm:.3}cm\"/>\
                     </style:list-level-properties>\
                     <style:text-properties style:font-name=\"Liberation Sans\"/>"
                );
                match kind {
                    ListKind::Numbered => out.push_str(&format!(
                        "<text:list-level-style-number text:level=\"{n}\" \
                         style:num-format=\"1\" style:num-suffix=\".\">\
                         {props}</text:list-level-style-number>"
                    )),
                    _ => out.push_str(&format!(
                        "<text:list-level-style-bullet text:level=\"{n}\" \
                         text:bullet-char=\"{}\">\
                         {props}</text:list-level-style-bullet>",
                        if level % 2 == 0 {
                            "\u{2022}"
                        } else {
                            "\u{2013}"
                        }
                    )),
                }
            }
            out.push_str("</text:list-style>");
        }
        // One table style: full text width, aligned to margins.
        out.push_str(&format!(
            "<style:style style:name=\"Ta1\" style:family=\"table\">\
             <style:table-properties style:width=\"{ODT_TEXT_WIDTH_CM}cm\" \
             table:align=\"margins\"/></style:style>"
        ));
        for (i, width) in self.columns.iter().enumerate() {
            out.push_str(&format!(
                "<style:style style:name=\"Co{}\" style:family=\"table-column\">\
                 <style:table-column-properties style:column-width=\"{width}\"/>\
                 </style:style>",
                i + 1
            ));
        }
        for (i, header) in self.cells.iter().enumerate() {
            out.push_str(&format!(
                "<style:style style:name=\"Ce{}\" style:family=\"table-cell\">\
                 <style:table-cell-properties fo:padding=\"0.097cm\" \
                 fo:border=\"0.05pt solid #b0b7c3\" style:vertical-align=\"top\"",
                i + 1
            ));
            if *header {
                out.push_str(" fo:background-color=\"#d9e2f3\"");
            }
            out.push_str("/></style:style>");
        }
        out.push_str("</office:automatic-styles>");
        out
    }
}

fn odt_runs_xml(para: &Paragraph, styles: &mut OdtStyles) -> String {
    // Effective run style, matching the Writer surface: a run
    // at the default 11pt inherits the paragraph style's size
    // (so a Title/Heading run is not exported at body size),
    // and paragraph-style boldness cannot be un-bolded.
    let (base_pt, style_bold) = para.style.defaults();
    let mut out = String::new();
    for run in &para.runs {
        if run.text.is_empty() {
            continue;
        }
        let mut effective = run.style;
        if effective.size_pt == 11.0 {
            effective.size_pt = base_pt;
        }
        effective.bold = effective.bold || style_bold;
        let name = styles.text_style(&effective);
        out.push_str(&format!(
            "<text:span text:style-name=\"{name}\">{}</text:span>",
            odf_inline_text(&run.text)
        ));
    }
    out
}

/// One paragraph. Headings outside lists are `text:h` with an
/// outline level; inside a list the paragraph style name
/// carries the heading (a `text:h` list item would lose its
/// list membership in our importer).
fn odt_paragraph_xml(para: &Paragraph, styles: &mut OdtStyles, in_list: bool) -> String {
    let name = styles.para_style(para);
    let runs = odt_runs_xml(para, styles);
    let outline = match para.style {
        ParaStyle::Heading1 => Some(1),
        ParaStyle::Heading2 => Some(2),
        ParaStyle::Heading3 => Some(3),
        _ => None,
    };
    match outline {
        Some(level) if !in_list => {
            if runs.is_empty() {
                format!("<text:h text:style-name=\"{name}\" text:outline-level=\"{level}\"/>")
            } else {
                format!(
                    "<text:h text:style-name=\"{name}\" text:outline-level=\"{level}\">\
                     {runs}</text:h>"
                )
            }
        }
        _ => {
            if runs.is_empty() {
                format!("<text:p text:style-name=\"{name}\"/>")
            } else {
                format!("<text:p text:style-name=\"{name}\">{runs}</text:p>")
            }
        }
    }
}

/// Nested `text:list` for one contiguous group of list
/// paragraphs. Levels deeper than the previous item nest
/// inside its `text:list-item`; a level jump (or a group
/// starting above level 0) nests through paragraph-less
/// wrapper items so the model level round-trips exactly
/// (LibreOffice shows those wrappers as empty bullets).
fn odt_list_xml(items: &[&Paragraph], style_name: &str, styles: &mut OdtStyles) -> String {
    fn level_of(para: &Paragraph) -> u8 {
        para.level.min(4)
    }
    fn build(
        items: &[&Paragraph],
        pos: &mut usize,
        level: u8,
        style_name: &str,
        styles: &mut OdtStyles,
        out: &mut String,
    ) {
        out.push_str(&format!("<text:list text:style-name=\"{style_name}\">"));
        while *pos < items.len() && level_of(items[*pos]) >= level {
            out.push_str("<text:list-item>");
            if level_of(items[*pos]) == level {
                out.push_str(&odt_paragraph_xml(items[*pos], styles, true));
                *pos += 1;
            }
            if *pos < items.len() && level_of(items[*pos]) > level {
                build(items, pos, level + 1, style_name, styles, out);
            }
            out.push_str("</text:list-item>");
        }
        out.push_str("</text:list>");
    }
    let mut out = String::new();
    let mut pos = 0;
    build(items, &mut pos, 0, style_name, styles, &mut out);
    out
}

fn odt_table_xml(table: &Table, index: usize, styles: &mut OdtStyles) -> String {
    let cols = table.cols().max(1);
    // Column weights -> cm across the text width.
    let total: f32 = (0..cols)
        .map(|c| table.col_weights.get(c).copied().unwrap_or(1.0).max(0.05))
        .sum();
    let mut out = format!(
        "<table:table table:name=\"Table{}\" table:style-name=\"Ta1\">",
        index + 1
    );
    for c in 0..cols {
        let w = table.col_weights.get(c).copied().unwrap_or(1.0).max(0.05);
        let cm = format!("{:.3}cm", f64::from(w / total) * ODT_TEXT_WIDTH_CM);
        let name = styles.column_style(cm);
        out.push_str(&format!(
            "<table:table-column table:style-name=\"{name}\"/>"
        ));
    }
    let row_xml = |ri: usize, row: &[String], styles: &mut OdtStyles| -> String {
        let header = ri == 0 && table.header_row;
        let cell_name = styles.cell_style(header);
        let mut out = String::from("<table:table-row>");
        for c in 0..cols {
            let text = row.get(c).map(|s| s.as_str()).unwrap_or("");
            out.push_str(&format!(
                "<table:table-cell table:style-name=\"{cell_name}\">"
            ));
            // Cell text is plain in the model; newlines become
            // separate cell paragraphs, header cells are bold.
            let style = CharStyle {
                bold: header,
                ..Default::default()
            };
            for line in text.split('\n') {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if line.is_empty() {
                    out.push_str("<text:p/>");
                } else {
                    let name = styles.text_style(&style);
                    out.push_str(&format!(
                        "<text:p><text:span text:style-name=\"{name}\">{}</text:span></text:p>",
                        odf_inline_text(line)
                    ));
                }
            }
            out.push_str("</table:table-cell>");
        }
        out.push_str("</table:table-row>");
        out
    };
    if table.cells.is_empty() {
        out.push_str(&row_xml(0, &[], styles));
    } else {
        for (ri, row) in table.cells.iter().enumerate() {
            if ri == 0 && table.header_row {
                out.push_str("<table:table-header-rows>");
                out.push_str(&row_xml(ri, row, styles));
                out.push_str("</table:table-header-rows>");
            } else {
                out.push_str(&row_xml(ri, row, styles));
            }
        }
    }
    out.push_str("</table:table>");
    out
}

fn odt_content_xml(doc: &Document) -> String {
    let mut styles = OdtStyles::default();
    // Body first so every referenced style is collected, then
    // assemble with the automatic-styles block.
    let mut body = String::new();
    let mut table_index = 0usize;
    let mut i = 0;
    while i < doc.blocks.len() {
        match &doc.blocks[i] {
            Block::Para(p) if p.list != ListKind::None => {
                // One list per contiguous group; a kind change
                // at a level the group already uses starts a
                // new list (numbering restarts, bullet ->
                // numbered transitions stay honest).
                let mut kinds = [ListKind::Bullet; 5];
                let mut seen = [false; 5];
                let mut items: Vec<&Paragraph> = Vec::new();
                while i < doc.blocks.len() {
                    let Block::Para(q) = &doc.blocks[i] else {
                        break;
                    };
                    if q.list == ListKind::None {
                        break;
                    }
                    let level = usize::from(q.level.min(4));
                    if seen[level] && kinds[level] != q.list {
                        break;
                    }
                    seen[level] = true;
                    kinds[level] = q.list;
                    items.push(q);
                    i += 1;
                }
                // Levels the group never uses inherit the
                // nearest shallower kind (bullet by default).
                for level in 1..5 {
                    if !seen[level] {
                        kinds[level] = kinds[level - 1];
                    }
                }
                let name = styles.list_style(kinds);
                body.push_str(&odt_list_xml(&items, &name, &mut styles));
            }
            Block::Para(p) => {
                body.push_str(&odt_paragraph_xml(p, &mut styles, false));
                i += 1;
            }
            Block::Table(t) => {
                body.push_str(&odt_table_xml(t, table_index, &mut styles));
                table_index += 1;
                i += 1;
            }
        }
    }
    if body.is_empty() {
        body.push_str("<text:p/>");
    }
    format!(
        "{XML_DECL}<office:document-content {ODF_NS} office:version=\"1.2\">\
         <office:scripts/>\
         <office:font-face-decls>\
         <style:font-face style:name=\"Liberation Sans\" \
         svg:font-family=\"&apos;Liberation Sans&apos;\" \
         style:font-family-generic=\"swiss\" style:font-pitch=\"variable\"/>\
         </office:font-face-decls>{}\
         <office:body><office:text>\
         <text:sequence-decls>\
         <text:sequence-decl text:display-outline-level=\"0\" text:name=\"Illustration\"/>\
         <text:sequence-decl text:display-outline-level=\"0\" text:name=\"Table\"/>\
         <text:sequence-decl text:display-outline-level=\"0\" text:name=\"Text\"/>\
         <text:sequence-decl text:display-outline-level=\"0\" text:name=\"Drawing\"/>\
         </text:sequence-decls>{body}</office:text></office:body>\
         </office:document-content>",
        styles.automatic_styles_xml()
    )
}

fn odt_styles_xml() -> String {
    // Named paragraph styles mirroring the `.docx` styles
    // (same sizes; no colour, so a run with no colour of its
    // own round-trips as none instead of inheriting one).
    format!(
        "{XML_DECL}<office:document-styles {ODF_NS} office:version=\"1.2\">\
         <office:font-face-decls>\
         <style:font-face style:name=\"Liberation Sans\" \
         svg:font-family=\"&apos;Liberation Sans&apos;\" \
         style:font-family-generic=\"swiss\" style:font-pitch=\"variable\"/>\
         </office:font-face-decls>\
         <office:styles>\
         <style:default-style style:family=\"paragraph\">\
         <style:paragraph-properties style:tab-stop-distance=\"1.25cm\"/>\
         <style:text-properties style:font-name=\"Liberation Sans\" \
         fo:font-size=\"11pt\" fo:language=\"en\" fo:country=\"US\"/>\
         </style:default-style>\
         <style:style style:name=\"Standard\" style:family=\"paragraph\" \
         style:class=\"text\"/>\
         <style:style style:name=\"Title\" style:display-name=\"Title\" \
         style:family=\"paragraph\" style:parent-style-name=\"Standard\" \
         style:next-style-name=\"Standard\" style:class=\"chapter\">\
         <style:paragraph-properties fo:margin-top=\"0cm\" \
         fo:margin-bottom=\"0.35cm\" fo:keep-with-next=\"always\"/>\
         <style:text-properties fo:font-size=\"26pt\" fo:font-weight=\"bold\"/>\
         </style:style>\
         <style:style style:name=\"Heading\" style:family=\"paragraph\" \
         style:parent-style-name=\"Standard\" \
         style:next-style-name=\"Standard\" style:class=\"text\">\
         <style:paragraph-properties fo:margin-top=\"0.42cm\" \
         fo:margin-bottom=\"0.21cm\" fo:keep-with-next=\"always\"/>\
         <style:text-properties fo:font-size=\"14pt\" fo:font-weight=\"bold\"/>\
         </style:style>\
         <style:style style:name=\"Heading_20_1\" \
         style:display-name=\"Heading 1\" style:family=\"paragraph\" \
         style:parent-style-name=\"Heading\" \
         style:next-style-name=\"Standard\" style:class=\"text\" \
         style:default-outline-level=\"1\">\
         <style:text-properties fo:font-size=\"17pt\" fo:font-weight=\"bold\"/>\
         </style:style>\
         <style:style style:name=\"Heading_20_2\" \
         style:display-name=\"Heading 2\" style:family=\"paragraph\" \
         style:parent-style-name=\"Heading\" \
         style:next-style-name=\"Standard\" style:class=\"text\" \
         style:default-outline-level=\"2\">\
         <style:text-properties fo:font-size=\"14pt\" fo:font-weight=\"bold\"/>\
         </style:style>\
         <style:style style:name=\"Heading_20_3\" \
         style:display-name=\"Heading 3\" style:family=\"paragraph\" \
         style:parent-style-name=\"Heading\" \
         style:next-style-name=\"Standard\" style:class=\"text\" \
         style:default-outline-level=\"3\">\
         <style:text-properties fo:font-size=\"12pt\" fo:font-weight=\"bold\"/>\
         </style:style>\
         <style:style style:name=\"Quotations\" \
         style:display-name=\"Quotations\" style:family=\"paragraph\" \
         style:parent-style-name=\"Standard\" \
         style:next-style-name=\"Standard\" style:class=\"text\">\
         <style:paragraph-properties fo:margin-left=\"1cm\" \
         fo:margin-right=\"1cm\" fo:margin-top=\"0.21cm\" \
         fo:margin-bottom=\"0.21cm\"/>\
         <style:text-properties fo:font-style=\"italic\"/>\
         </style:style>\
         <style:style style:name=\"Caption\" style:display-name=\"Caption\" \
         style:family=\"paragraph\" style:parent-style-name=\"Standard\" \
         style:next-style-name=\"Standard\" style:class=\"text\">\
         <style:paragraph-properties fo:margin-top=\"0.21cm\" \
         fo:margin-bottom=\"0.21cm\"/>\
         <style:text-properties fo:font-size=\"9.5pt\" fo:font-style=\"italic\"/>\
         </style:style>\
         </office:styles>\
         <office:automatic-styles>\
         <style:page-layout style:name=\"PM1\">\
         <style:page-layout-properties fo:page-width=\"21.59cm\" \
         fo:page-height=\"27.94cm\" style:print-orientation=\"portrait\" \
         fo:margin-top=\"2.54cm\" fo:margin-bottom=\"2.54cm\" \
         fo:margin-left=\"2.54cm\" fo:margin-right=\"2.54cm\"/>\
         </style:page-layout></office:automatic-styles>\
         <office:master-styles>\
         <style:master-page style:name=\"Default\" \
         style:page-layout-name=\"PM1\"/></office:master-styles>\
         </office:document-styles>"
    )
}

/// Export a Writer document as `.odt` bytes.
pub fn export_odt(doc: &Document) -> Vec<u8> {
    let mut zip = ZipWriter::new();
    // ODF package rule: `mimetype` first and stored
    // (uncompressed, no extra field) so the type is sniffable.
    zip.add_file("mimetype", ODT_MIME.as_bytes(), false);
    zip.add_file(
        "META-INF/manifest.xml",
        odf_manifest_xml(ODT_MIME).as_bytes(),
        true,
    );
    zip.add_file("content.xml", odt_content_xml(doc).as_bytes(), true);
    zip.add_file("styles.xml", odt_styles_xml().as_bytes(), true);
    zip.add_file("meta.xml", odf_meta_xml(&doc.title).as_bytes(), true);
    zip.add_file("settings.xml", odf_settings_xml().as_bytes(), true);
    zip.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::{
        detect_kind, import_docx_bytes, import_odt_bytes, import_xlsx_bytes, ImportKind,
    };
    use crate::writer::{Run, Table};

    fn part(bytes: &[u8], name: &str) -> String {
        let entries = crabby_core::list_zip(bytes).expect("valid zip");
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("part {name} missing"));
        String::from_utf8(crabby_core::read_zip_entry(bytes, entry).expect("read part"))
            .expect("utf8 part")
    }

    fn part_names(bytes: &[u8]) -> Vec<String> {
        crabby_core::list_zip(bytes)
            .expect("valid zip")
            .iter()
            .map(|e| e.name.clone())
            .collect()
    }

    #[test]
    fn docx_round_trips_through_importer() {
        let mut doc = Document::new("Quarterly <Report> & Notes");
        doc.blocks = vec![
            Block::Para(Paragraph::styled("Quarterly Report", ParaStyle::Title)),
            Block::Para(Paragraph::from_runs(
                vec![
                    Run::new("Revenue grew "),
                    Run::bold("12%"),
                    Run::styled(
                        " — see notes.\tDetails\nsecond line",
                        CharStyle {
                            italic: true,
                            underline: true,
                            color: Some(0xC00000),
                            size_pt: 10.0,
                            ..Default::default()
                        },
                    ),
                ],
                ParaStyle::Normal,
            )),
            Block::Para(Paragraph::styled("Findings", ParaStyle::Heading1)),
            Block::Para({
                let mut p = Paragraph::new("First finding");
                p.list = ListKind::Bullet;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Nested finding");
                p.list = ListKind::Bullet;
                p.level = 1;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Step one");
                p.list = ListKind::Numbered;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Step two");
                p.list = ListKind::Numbered;
                p
            }),
            Block::Para({
                let mut p = Paragraph::styled("Centered quote", ParaStyle::Quote);
                p.align = Align::Center;
                p.space_after_pt = 12.0;
                p
            }),
            Block::Table({
                let mut t = Table::new(2, 2);
                t.col_weights = vec![2.0, 1.0];
                t.set(0, 0, "Region");
                t.set(0, 1, "Sales");
                t.set(1, 0, "North\n(second line)");
                t.set(1, 1, "42");
                t
            }),
            Block::Para({
                let mut p = Paragraph::new("Restarted step");
                p.list = ListKind::Numbered;
                p
            }),
        ];

        let bytes = export_docx(&doc);
        assert_eq!(detect_kind(&bytes).unwrap(), ImportKind::Docx);
        assert_eq!(
            part_names(&bytes),
            [
                "[Content_Types].xml",
                "_rels/.rels",
                "word/document.xml",
                "word/_rels/document.xml.rels",
                "word/styles.xml",
                "word/numbering.xml",
                "docProps/core.xml",
            ]
        );
        let document = part(&bytes, "word/document.xml");
        assert!(document.contains("xml:space=\"preserve\""), "{document}");
        assert!(document.contains("<w:tab/>") && document.contains("<w:br/>"));
        // Two numbered runs -> two distinct numIds, both decimal.
        let numbering = part(&bytes, "word/numbering.xml");
        assert!(numbering.contains("w:numId=\"2\"") && numbering.contains("w:numId=\"3\""));

        let (back, report) = import_docx_bytes(&bytes).expect("reimport docx");
        assert_eq!(report.title.as_deref(), Some("Quarterly <Report> & Notes"));
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back.blocks.len(), doc.blocks.len());

        let Block::Para(title) = &back.blocks[0] else {
            panic!("title block");
        };
        assert_eq!(title.style, ParaStyle::Title);
        assert_eq!(title.text(), "Quarterly Report");

        let Block::Para(body) = &back.blocks[1] else {
            panic!("body block");
        };
        assert_eq!(
            body.text(),
            "Revenue grew 12% — see notes.\tDetails\nsecond line"
        );
        assert!(body.runs.iter().any(|r| r.text == "12%" && r.style.bold));
        let styled = body.runs.last().unwrap();
        assert!(styled.style.italic && styled.style.underline);
        assert_eq!(styled.style.color, Some(0xC00000));
        assert_eq!(styled.style.size_pt, 10.0);

        let Block::Para(heading) = &back.blocks[2] else {
            panic!("heading block");
        };
        assert_eq!(heading.style, ParaStyle::Heading1);

        let lists: Vec<(ListKind, u8)> = back.blocks[3..7]
            .iter()
            .map(|b| match b {
                Block::Para(p) => (p.list, p.level),
                _ => panic!("list block"),
            })
            .collect();
        assert_eq!(
            lists,
            [
                (ListKind::Bullet, 0),
                (ListKind::Bullet, 1),
                (ListKind::Numbered, 0),
                (ListKind::Numbered, 0),
            ]
        );

        let Block::Para(quote) = &back.blocks[7] else {
            panic!("quote block");
        };
        assert_eq!(quote.style, ParaStyle::Quote);
        assert_eq!(quote.align, Align::Center);
        assert_eq!(quote.space_after_pt, 12.0);

        let Block::Table(table) = &back.blocks[8] else {
            panic!("table block");
        };
        assert!(table.header_row);
        assert_eq!(table.get(0, 0), Some("Region"));
        assert_eq!(table.get(1, 0), Some("North\n(second line)"));
        assert_eq!(table.get(1, 1), Some("42"));
        assert!(table.col_weights[0] > table.col_weights[1]);

        let Block::Para(restarted) = &back.blocks[9] else {
            panic!("restarted block");
        };
        assert_eq!(restarted.list, ListKind::Numbered);
    }

    #[test]
    fn docx_empty_document_and_escaping() {
        let mut doc = Document::new("Empty");
        doc.blocks.clear();
        let bytes = export_docx(&doc);
        let (back, _) = import_docx_bytes(&bytes).expect("reimport empty");
        assert_eq!(back.blocks.len(), 1);

        let doc = Document::from_plain_text("Escapes", "a < b & c > d \"quoted\" \u{1}bell");
        let bytes = export_docx(&doc);
        let document = part(&bytes, "word/document.xml");
        assert!(document.contains("a &lt; b &amp; c &gt; d"), "{document}");
        assert!(!document.contains('\u{1}'), "control char stripped");
        let (back, _) = import_docx_bytes(&bytes).expect("reimport escapes");
        assert_eq!(back.plain_text(), "a < b & c > d \"quoted\" bell");
    }

    #[test]
    fn xlsx_round_trips_through_importer() {
        let mut sheet = Sheet::new("Sales 2026");
        sheet.set(CellAddr::new(0, 0), "Region");
        sheet.set(CellAddr::new(1, 0), "Amount");
        sheet.set(CellAddr::new(0, 1), "North & <South>");
        sheet.set(CellAddr::new(1, 1), "1250.5");
        sheet.set(CellAddr::new(0, 2), "0042"); // numeric-looking text stays numeric input
        sheet.set(CellAddr::new(1, 2), "'0042"); // apostrophe text marker
        sheet.set(CellAddr::new(0, 3), "TRUE");
        sheet.set(CellAddr::new(1, 3), "=SUM(B2:B3)");
        sheet.set(CellAddr::new(0, 4), "=CONCAT(A2,\"!\")");
        sheet.set(CellAddr::new(1, 4), "=1/0");
        sheet.set(CellAddr::new(0, 5), "=A6"); // self cycle -> #CYCLE!
        sheet.set_format(
            CellAddr::new(0, 0),
            CellFormat {
                bold: true,
                fill: Some(0xD9E2F3),
                ..Default::default()
            },
        );
        sheet.set_format(
            CellAddr::new(1, 1),
            CellFormat {
                num_fmt: NumFmt::Currency,
                align_right: true,
                ..Default::default()
            },
        );
        sheet.set_format(
            CellAddr::new(3, 0),
            CellFormat {
                italic: true,
                ink: Some(0xC00000),
                ..Default::default()
            },
        );
        sheet.col_widths.insert(0, 180.0);

        let mut second = Sheet::new("Notes");
        second.set(CellAddr::new(0, 0), "Second sheet");
        second.set(CellAddr::new(2, 4), "0.25");
        second.set_format(
            CellAddr::new(2, 4),
            CellFormat {
                num_fmt: NumFmt::Percent,
                ..Default::default()
            },
        );

        let bytes = export_xlsx(&[sheet, second], 1);
        assert_eq!(detect_kind(&bytes).unwrap(), ImportKind::Xlsx);
        let names = part_names(&bytes);
        for expected in [
            "[Content_Types].xml",
            "_rels/.rels",
            "xl/workbook.xml",
            "xl/_rels/workbook.xml.rels",
            "xl/worksheets/sheet1.xml",
            "xl/worksheets/sheet2.xml",
            "xl/styles.xml",
            "xl/sharedStrings.xml",
            "docProps/core.xml",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "{expected} in {names:?}"
            );
        }
        let sheet1 = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(sheet1.contains("<f>SUM(B2:B3)</f>"), "{sheet1}");
        assert!(
            sheet1.contains("t=\"str\""),
            "text formula result: {sheet1}"
        );
        assert!(sheet1.contains("#DIV/0!"), "{sheet1}");
        // Crabby-only #CYCLE! cached as a valid Excel error.
        assert!(!sheet1.contains("#CYCLE!"), "{sheet1}");
        let workbook = part(&bytes, "xl/workbook.xml");
        assert!(workbook.contains("activeTab=\"1\""), "{workbook}");
        assert!(workbook.contains("fullCalcOnLoad=\"1\""), "{workbook}");

        let (sheets, report) = import_xlsx_bytes(&bytes).expect("reimport xlsx");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(report.active_sheet, 1);
        assert_eq!(sheets.len(), 2);
        let back = &sheets[0];
        assert_eq!(back.name, "Sales 2026");
        assert_eq!(
            back.value(CellAddr::new(0, 0)),
            CellValue::Text("Region".into())
        );
        assert_eq!(
            back.value(CellAddr::new(0, 1)),
            CellValue::Text("North & <South>".into())
        );
        assert_eq!(back.value(CellAddr::new(1, 1)), CellValue::Number(1250.5));
        assert_eq!(back.value(CellAddr::new(0, 2)), CellValue::Number(42.0));
        assert_eq!(
            back.value(CellAddr::new(1, 2)),
            CellValue::Text("0042".into()),
            "apostrophe text marker round-trips as text"
        );
        assert_eq!(back.value(CellAddr::new(0, 3)), CellValue::Bool(true));
        assert_eq!(back.input(CellAddr::new(1, 3)), "=SUM(B2:B3)");
        // SUM ignores the text cell B3 ('0042), as Excel does.
        assert_eq!(back.value(CellAddr::new(1, 3)), CellValue::Number(1250.5));
        assert_eq!(back.input(CellAddr::new(0, 4)), "=CONCAT(A2,\"!\")");
        assert_eq!(
            back.value(CellAddr::new(1, 4)),
            CellValue::Error("#DIV/0!".into())
        );
        let header = back.format(CellAddr::new(0, 0));
        assert!(header.bold);
        assert_eq!(header.fill, Some(0xD9E2F3));
        let money = back.format(CellAddr::new(1, 1));
        assert_eq!(money.num_fmt, NumFmt::Currency);
        assert!(money.align_right);
        let styled_empty = back.format(CellAddr::new(3, 0));
        assert!(styled_empty.italic);
        assert_eq!(styled_empty.ink, Some(0xC00000));
        assert!(
            (back.col_width(0) - 180.0).abs() < 8.0,
            "{}",
            back.col_width(0)
        );

        let notes = &sheets[1];
        assert_eq!(notes.name, "Notes");
        assert_eq!(
            notes.value(CellAddr::new(0, 0)),
            CellValue::Text("Second sheet".into())
        );
        assert_eq!(notes.format(CellAddr::new(2, 4)).num_fmt, NumFmt::Percent);
    }

    #[test]
    fn xlsx_merges_round_trip() {
        let mut sheet = Sheet::new("Merged");
        sheet.set(CellAddr::new(0, 0), "Quarterly report");
        sheet.set(CellAddr::new(1, 0), "dropped by merge");
        sheet.set(CellAddr::new(0, 1), "Region");
        sheet.set(CellAddr::new(3, 3), "42");
        assert!(sheet.merge_cells(CellAddr::new(0, 0), CellAddr::new(2, 0)));
        // Vertical merge with a styled covered cell, and an
        // empty-anchor merge extending past the last cell.
        assert!(sheet.merge_cells(CellAddr::new(3, 1), CellAddr::new(3, 3)));
        sheet.set_format(
            CellAddr::new(3, 2),
            CellFormat {
                fill: Some(0xFFF2CC),
                ..Default::default()
            },
        );
        assert!(sheet.merge_cells(CellAddr::new(0, 5), CellAddr::new(4, 6)));
        let bytes = export_xlsx(&[sheet], 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(
            xml.contains(
                "<mergeCells count=\"3\"><mergeCell ref=\"A1:C1\"/>\
                 <mergeCell ref=\"D2:D4\"/><mergeCell ref=\"A6:E7\"/></mergeCells>"
            ),
            "{xml}"
        );
        // Schema order: mergeCells after sheetData.
        assert!(
            xml.find("</sheetData>").unwrap() < xml.find("<mergeCells").unwrap(),
            "{xml}"
        );
        // Dimension spans the empty-anchor merge.
        assert!(xml.contains("<dimension ref=\"A1:E7\"/>"), "{xml}");
        // Covered value never written; covered style kept.
        assert!(!xml.contains("dropped by merge"), "{xml}");
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport merges");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(
            back[0].merges,
            vec![
                // Model order is (col, row) sorted.
                (CellAddr::new(0, 0), CellAddr::new(2, 0)),
                (CellAddr::new(0, 5), CellAddr::new(4, 6)),
                (CellAddr::new(3, 1), CellAddr::new(3, 3)),
            ]
        );
        assert_eq!(
            back[0].value(CellAddr::new(0, 0)),
            CellValue::Text("Quarterly report".into())
        );
        assert_eq!(back[0].format(CellAddr::new(3, 2)).fill, Some(0xFFF2CC));
    }

    #[test]
    fn xlsx_defined_names_round_trip() {
        let mut sheet = Sheet::new("My Budget");
        sheet.set(CellAddr::new(0, 0), "10");
        sheet.set(CellAddr::new(0, 1), "20");
        sheet
            .define_name("Amounts", CellAddr::new(0, 0), CellAddr::new(0, 1))
            .unwrap();
        sheet.set(CellAddr::new(1, 0), "=SUM(Amounts)");
        let bytes = export_xlsx(&[sheet], 0);
        let workbook = part(&bytes, "xl/workbook.xml");
        assert!(
            workbook.contains(
                "<definedName name=\"Amounts\" localSheetId=\"0\">'My Budget'!$A$1:$A$2</definedName>"
            ),
            "{workbook}"
        );
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport defined names");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(
            back[0].named_range("Amounts").map(|n| n.reference()),
            Some("A1:A2".to_string())
        );
        assert_eq!(back[0].value(CellAddr::new(1, 0)), CellValue::Number(30.0));
    }

    #[test]
    fn xlsx_sheet_names_sanitised_and_empty_workbook() {
        let sheets = vec![
            Sheet::new("Bad/Name: [x]"),
            Sheet::new("Bad_Name_ _x_"),
            Sheet::new(""),
            Sheet::new("A very long sheet name that exceeds the limit"),
        ];
        let bytes = export_xlsx(&sheets, 99);
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport names");
        let names: Vec<&str> = back.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names[0], "Bad_Name_ _x_");
        assert_ne!(names[1], names[0], "duplicates disambiguated");
        assert_eq!(names[2], "Sheet3");
        assert!(names[3].chars().count() <= 31, "{}", names[3]);
        assert_eq!(report.active_sheet, 3, "active tab clamped");

        let bytes = export_xlsx(&[], 0);
        let (back, _) = import_xlsx_bytes(&bytes).expect("reimport empty workbook");
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, "Sheet1");
    }

    #[test]
    fn demo_models_export_and_reimport() {
        let bytes = export_docx(&Document::demo());
        let (back, report) = import_docx_bytes(&bytes).expect("demo docx");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back.title, "Harbor Launch Brief");
        assert!(back.plain_text().contains("Writer, Sheets and Slides"));

        let bytes = export_odt(&Document::demo());
        assert_odf_package(&bytes, "application/vnd.oasis.opendocument.text");
        let (back, report) = import_odt_bytes(&bytes).expect("demo odt");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back.title, "Harbor Launch Brief");
        assert_eq!(back.blocks.len(), Document::demo().blocks.len());
        assert_eq!(back.plain_text(), Document::demo().plain_text());

        let bytes = export_xlsx(&[Sheet::demo()], 0);
        let (sheets, report) = import_xlsx_bytes(&bytes).expect("demo xlsx");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(sheets.len(), 1);
        assert!(!sheets[0].cells.is_empty());
    }
    /// Independent package validation: parse the zip local
    /// headers and each XML part by hand (not via the Crabby
    /// importer), checking the ODF package rules and basic
    /// XML well-formedness (balanced tags, quoted attributes).
    fn assert_ods_package(bytes: &[u8]) {
        assert_odf_package(bytes, "application/vnd.oasis.opendocument.spreadsheet");
    }

    fn assert_odf_package(bytes: &[u8], mime: &str) {
        // First local header: mimetype, stored, no extra field.
        assert_eq!(&bytes[0..4], b"PK\x03\x04");
        let method = u16::from_le_bytes([bytes[8], bytes[9]]);
        let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
        assert_eq!(method, 0, "mimetype must be stored");
        assert_eq!(extra_len, 0, "mimetype must have no extra field");
        assert_eq!(&bytes[30..30 + name_len], b"mimetype");
        assert_eq!(
            &bytes[30 + name_len..30 + name_len + mime.len()],
            mime.as_bytes()
        );
        assert_eq!(
            part_names(bytes),
            [
                "mimetype",
                "META-INF/manifest.xml",
                "content.xml",
                "styles.xml",
                "meta.xml",
                "settings.xml",
            ]
        );
        let manifest = part(bytes, "META-INF/manifest.xml");
        for entry in ["content.xml", "styles.xml", "meta.xml", "settings.xml"] {
            assert!(
                manifest.contains(&format!("manifest:full-path=\"{entry}\"")),
                "{entry} in manifest"
            );
        }
        assert!(manifest.contains(mime), "root media type in manifest");
        for name in [
            "META-INF/manifest.xml",
            "content.xml",
            "styles.xml",
            "meta.xml",
            "settings.xml",
        ] {
            assert_xml_well_formed(&part(bytes, name), name);
        }
    }

    fn assert_xml_well_formed(xml: &str, part_name: &str) {
        let mut stack: Vec<String> = Vec::new();
        let mut rest = xml;
        while let Some(start) = rest.find('<') {
            rest = &rest[start..];
            if let Some(after) = rest.strip_prefix("<?") {
                let end = after.find("?>").expect("processing instruction");
                rest = &after[end + 2..];
                continue;
            }
            // Find the closing '>' outside quoted attributes.
            let mut in_quote = false;
            let mut end = None;
            for (i, c) in rest.char_indices().skip(1) {
                match c {
                    '"' => in_quote = !in_quote,
                    '>' if !in_quote => {
                        end = Some(i);
                        break;
                    }
                    '<' if !in_quote => panic!("{part_name}: stray '<' in tag"),
                    _ => {}
                }
            }
            let end = end.unwrap_or_else(|| panic!("{part_name}: unclosed tag"));
            let tag = &rest[1..end];
            assert!(!in_quote, "{part_name}: unclosed attribute quote");
            if let Some(name) = tag.strip_prefix('/') {
                let open = stack
                    .pop()
                    .unwrap_or_else(|| panic!("{part_name}: closing {name} with nothing open"));
                assert_eq!(open, name.trim(), "{part_name}: mismatched tags");
            } else if !tag.ends_with('/') {
                let name = tag.split_whitespace().next().unwrap_or("");
                assert!(!name.is_empty(), "{part_name}: empty tag");
                stack.push(name.to_string());
            }
            rest = &rest[end + 1..];
        }
        assert!(stack.is_empty(), "{part_name}: unclosed {stack:?}");
        // No raw ampersands outside entities.
        let mut rest = xml;
        while let Some(pos) = rest.find('&') {
            let tail = &rest[pos..];
            assert!(
                ["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"]
                    .iter()
                    .any(|e| tail.starts_with(e)),
                "{part_name}: raw & near {:?}",
                &tail[..tail.len().min(16)]
            );
            rest = &tail[1..];
        }
    }

    #[test]
    fn ods_round_trips_through_importer() {
        use crate::import::import_ods_bytes;
        let mut sheet = Sheet::new("Sales 2026");
        sheet.set(CellAddr::new(0, 0), "Region");
        sheet.set(CellAddr::new(1, 0), "Amount");
        sheet.set(CellAddr::new(0, 1), "North & <South>");
        sheet.set(CellAddr::new(1, 1), "1250.5");
        sheet.set(CellAddr::new(0, 2), "'0042"); // text marker
        sheet.set(CellAddr::new(1, 2), "0.25");
        sheet.set(CellAddr::new(0, 3), "TRUE");
        sheet.set(CellAddr::new(1, 3), "=SUM(B2:B2)+AVG(B2,B2)");
        sheet.set(CellAddr::new(0, 4), "=CONCAT(A2,\"!\")");
        sheet.set(CellAddr::new(1, 4), "=1/0");
        sheet.set(CellAddr::new(0, 5), "=A6"); // cycle -> #CYCLE!
        sheet.set(CellAddr::new(1, 5), "  padded  text\twith tab\nsecond line");
        sheet.set(CellAddr::new(0, 7), "=IF(B2>1000,\"big\",\"small\")");
        sheet.set(CellAddr::new(1, 7), "1234567");
        sheet.set_format(
            CellAddr::new(0, 0),
            CellFormat {
                bold: true,
                fill: Some(0xD9E2F3),
                ink: Some(0x1F3864),
                ..Default::default()
            },
        );
        sheet.set_format(
            CellAddr::new(1, 1),
            CellFormat {
                num_fmt: NumFmt::Currency,
                align_right: true,
                ..Default::default()
            },
        );
        sheet.set_format(
            CellAddr::new(1, 2),
            CellFormat {
                num_fmt: NumFmt::Percent,
                ..Default::default()
            },
        );
        sheet.set_format(
            CellAddr::new(1, 7),
            CellFormat {
                num_fmt: NumFmt::Thousands,
                italic: true,
                ..Default::default()
            },
        );
        sheet.set_format(
            CellAddr::new(3, 0),
            CellFormat {
                italic: true,
                ink: Some(0xC00000),
                ..Default::default()
            },
        );
        sheet.col_widths.insert(0, 180.0);
        sheet.col_widths.insert(2, 72.0);
        // Merged title block away from the data, anchor value.
        sheet.set(CellAddr::new(0, 9), "Merged title");
        assert!(sheet.merge_cells(CellAddr::new(0, 9), CellAddr::new(2, 10)));

        let mut second = Sheet::new("Notes");
        second.set(CellAddr::new(0, 0), "Second sheet");
        second.set(CellAddr::new(2, 4), "=Notes_missing_ref"); // error formula kept

        let bytes = export_ods(&[sheet, second], 1);
        assert_eq!(detect_kind(&bytes).unwrap(), ImportKind::Ods);
        assert_ods_package(&bytes);
        let content = part(&bytes, "content.xml");
        assert!(
            content.contains("xmlns:of=\"urn:oasis:names:tc:opendocument:xmlns:of:1.2\""),
            "of: namespace declared (LibreOffice Err:510 without it)"
        );
        assert!(
            content.contains("table:formula=\"of:=SUM([.B2:.B2])+AVERAGE([.B2];[.B2])\""),
            "{content}"
        );
        assert!(
            content.contains("table:number-columns-spanned=\"3\"")
                && content.contains("table:number-rows-spanned=\"2\""),
            "{content}"
        );
        assert!(content.contains("<table:covered-table-cell"), "{content}");
        assert!(
            content.contains("office:value-type=\"currency\""),
            "{content}"
        );
        assert!(
            content.contains("office:value-type=\"percentage\""),
            "{content}"
        );
        assert!(content.contains("office:value-type=\"error\""), "{content}");
        assert!(content.contains("Err:522"), "cycle cached: {content}");
        assert!(content.contains("style:column-width="), "{content}");
        let settings = part(&bytes, "settings.xml");
        assert!(settings.contains("ActiveTable"), "{settings}");
        assert!(settings.contains(">Notes<"), "{settings}");
        let meta = part(&bytes, "meta.xml");
        assert!(meta.contains("<dc:title>Sales 2026</dc:title>"), "{meta}");

        let (sheets, report) = import_ods_bytes(&bytes).expect("reimport ods");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(report.title.as_deref(), Some("Sales 2026"));
        assert_eq!(sheets.len(), 2);
        let back = &sheets[0];
        assert_eq!(back.name, "Sales 2026");
        assert_eq!(
            back.value(CellAddr::new(0, 0)),
            CellValue::Text("Region".into())
        );
        assert_eq!(
            back.value(CellAddr::new(0, 1)),
            CellValue::Text("North & <South>".into())
        );
        assert_eq!(back.value(CellAddr::new(1, 1)), CellValue::Number(1250.5));
        assert_eq!(
            back.value(CellAddr::new(0, 2)),
            CellValue::Text("0042".into())
        );
        assert_eq!(back.value(CellAddr::new(0, 3)), CellValue::Bool(true));
        assert_eq!(
            back.input(CellAddr::new(1, 3)),
            "=SUM(B2:B2)+AVERAGE(B2,B2)"
        );
        assert_eq!(back.value(CellAddr::new(1, 3)), CellValue::Number(2501.0));
        assert_eq!(back.input(CellAddr::new(0, 4)), "=CONCAT(A2,\"!\")");
        assert_eq!(
            back.value(CellAddr::new(1, 4)),
            CellValue::Error("#DIV/0!".into())
        );
        assert_eq!(
            back.value(CellAddr::new(0, 5)),
            CellValue::Error("#CYCLE!".into())
        );
        assert_eq!(
            back.value(CellAddr::new(1, 5)),
            CellValue::Text("  padded  text\twith tab\nsecond line".into())
        );
        assert_eq!(
            back.value(CellAddr::new(0, 7)),
            CellValue::Text("big".into())
        );
        let header = back.format(CellAddr::new(0, 0));
        assert!(header.bold);
        assert_eq!(header.fill, Some(0xD9E2F3));
        assert_eq!(header.ink, Some(0x1F3864));
        let money = back.format(CellAddr::new(1, 1));
        assert_eq!(money.num_fmt, NumFmt::Currency);
        assert!(money.align_right);
        assert_eq!(back.format(CellAddr::new(1, 2)).num_fmt, NumFmt::Percent);
        let thousands = back.format(CellAddr::new(1, 7));
        assert_eq!(thousands.num_fmt, NumFmt::Thousands);
        assert!(thousands.italic);
        let styled_empty = back.format(CellAddr::new(3, 0));
        assert!(styled_empty.italic);
        assert_eq!(styled_empty.ink, Some(0xC00000));
        assert!(
            (back.col_width(0) - 180.0).abs() < 2.0,
            "{}",
            back.col_width(0)
        );
        assert!(
            (back.col_width(2) - 72.0).abs() < 2.0,
            "{}",
            back.col_width(2)
        );
        assert_eq!(
            back.merges,
            vec![(CellAddr::new(0, 9), CellAddr::new(2, 10))]
        );
        assert_eq!(
            back.value(CellAddr::new(0, 9)),
            CellValue::Text("Merged title".into())
        );
        assert!(back.is_covered(CellAddr::new(1, 10)));

        let notes = &sheets[1];
        assert_eq!(notes.name, "Notes");
        assert_eq!(
            notes.value(CellAddr::new(0, 0)),
            CellValue::Text("Second sheet".into())
        );
    }

    #[test]
    fn ods_sheet_names_sanitised_and_empty_workbook() {
        use crate::import::import_ods_bytes;
        let sheets = vec![
            Sheet::new("Bad/Name: [x]"),
            Sheet::new("Bad_Name_ _x_"),
            Sheet::new(""),
            Sheet::new("A very long sheet name that exceeds the Excel limit easily"),
        ];
        let bytes = export_ods(&sheets, 99);
        assert_ods_package(&bytes);
        let (back, _) = import_ods_bytes(&bytes).expect("reimport names");
        let names: Vec<&str> = back.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names[0], "Bad_Name_ _x_");
        assert_ne!(names[1], names[0], "duplicates disambiguated");
        assert_eq!(names[2], "Sheet3");
        assert_eq!(
            names[3], "A very long sheet name that exceeds the Excel limit easily",
            "no Excel 31-char cap in ODS"
        );

        let bytes = export_ods(&[], 0);
        assert_ods_package(&bytes);
        let (back, _) = import_ods_bytes(&bytes).expect("reimport empty workbook");
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, "Sheet1");
        assert!(back[0].cells.is_empty());
    }

    #[test]
    fn ods_formula_conversion() {
        assert_eq!(
            crabby_formula_to_odf("SUM(A1:B3)+$C$4"),
            "SUM([.A1:.B3])+[.$C$4]"
        );
        assert_eq!(
            crabby_formula_to_odf("IF(A1>=2,\"x,y;z\",TRUE)"),
            "IF([.A1]>=2;\"x,y;z\";TRUE())"
        );
        assert_eq!(crabby_formula_to_odf("AVG(A1,A2)"), "AVERAGE([.A1];[.A2])");
        assert_eq!(crabby_formula_to_odf("A1&\" \"&B1"), "[.A1]&\" \"&[.B1]");
        assert_eq!(crabby_formula_to_odf("50%+1"), "50%+1");
        // Leap-23 cross-sheet / 3-D / quoted-sheet refs.
        assert_eq!(
            crabby_formula_to_odf("SUM(Data!A1:A3)"),
            "SUM([$Data.A1:.A3])"
        );
        assert_eq!(
            crabby_formula_to_odf("'My Sheet'!B2+1"),
            "[$'My Sheet'.B2]+1"
        );
        assert_eq!(
            crabby_formula_to_odf("SUM(Jan:Feb!A1)"),
            "SUM([$Jan.A1:$Feb.A1])"
        );
        assert_eq!(
            crabby_formula_to_odf("CONCAT(\"say \"\"hi\"\"\",A1)"),
            "CONCAT(\"say \"\"hi\"\"\";[.A1])"
        );
        // Array constants: OpenFormula columns split on `|`,
        // rows on `;`; argument commas still become `;`, and
        // TRUE/FALSE stay bare constants inside the braces.
        assert_eq!(
            crabby_formula_to_odf("SUM({1,2;3,4},A1)"),
            "SUM({1|2;3|4};[.A1])"
        );
        assert_eq!(
            crabby_formula_to_odf("INDEX({TRUE,FALSE},1)"),
            "INDEX({TRUE|FALSE};1)"
        );
        assert_eq!(
            crabby_formula_to_odf("CONCAT({\"a,b}c\"},A1)"),
            "CONCAT({\"a,b}c\"};[.A1])"
        );
    }

    #[test]
    fn array_constants_xlsx_and_ods_round_trip() {
        use crate::import::import_ods_bytes;
        let mut sheet = Sheet::new("t");
        sheet.set(CellAddr::parse("A1").unwrap(), "=SUM({1,2;3,4})");
        sheet.set(
            CellAddr::parse("A2").unwrap(),
            "=VLOOKUP(7,{0,\"low\";5,\"mid\"},2,TRUE)",
        );
        // XLSX stores the Excel spelling verbatim.
        let bytes = export_xlsx(&[sheet.clone()], 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(xml.contains("SUM({1,2;3,4})"), "{xml}");
        let (back, _) = import_xlsx_bytes(&bytes).expect("reimport xlsx array");
        assert_eq!(
            back[0].input(CellAddr::parse("A1").unwrap()),
            "=SUM({1,2;3,4})"
        );
        assert_eq!(
            back[0].value(CellAddr::parse("A1").unwrap()),
            CellValue::Number(10.0)
        );
        assert_eq!(
            back[0].value(CellAddr::parse("A2").unwrap()),
            CellValue::Text("mid".into())
        );
        // ODS stores the OpenFormula spelling and reads it back.
        let bytes = export_ods(&[sheet], 0);
        let (back, _) = import_ods_bytes(&bytes).expect("reimport ods array");
        assert_eq!(
            back[0].input(CellAddr::parse("A1").unwrap()),
            "=SUM({1,2;3,4})"
        );
        assert_eq!(
            back[0].value(CellAddr::parse("A1").unwrap()),
            CellValue::Number(10.0)
        );
        assert_eq!(
            back[0].value(CellAddr::parse("A2").unwrap()),
            CellValue::Text("mid".into()),
            "input {:?}",
            back[0].input(CellAddr::parse("A2").unwrap())
        );
    }

    #[test]
    fn xlsx_xlookup_written_with_future_prefix_and_round_trips() {
        // Bare XLOOKUP would be #NAME? in Excel; the file format
        // spelling is _xlfn.XLOOKUP, and our importer strips it.
        assert_eq!(
            xlsx_formula_text("XLOOKUP(A1,B1:B3,C1:C3)"),
            "_xlfn.XLOOKUP(A1,B1:B3,C1:C3)"
        );
        assert_eq!(
            xlsx_formula_text("xlookup(A1,B1:B3,C1:C3)+SUM(A1:A3)"),
            "_xlfn.XLOOKUP(A1,B1:B3,C1:C3)+SUM(A1:A3)"
        );
        // String literals and longer identifiers are untouched.
        assert_eq!(
            xlsx_formula_text("CONCAT(\"XLOOKUP(\",A1)"),
            "_xlfn.CONCAT(\"XLOOKUP(\",A1)"
        );
        assert_eq!(xlsx_formula_text("MYXLOOKUP(A1)"), "MYXLOOKUP(A1)");
        assert_eq!(
            xlsx_formula_text("XMATCH(\"pear\",A1:A3)"),
            "_xlfn.XMATCH(\"pear\",A1:A3)"
        );
        assert_eq!(xlsx_formula_text("MYXMATCH(A1)"), "MYXMATCH(A1)");
        // Leap-48 text family: post-2007 names, _xlfn. in XLSX.
        assert_eq!(
            xlsx_formula_text("TEXTBEFORE(A1,\"-\")+TEXTAFTER(A1,\"-\")"),
            "_xlfn.TEXTBEFORE(A1,\"-\")+_xlfn.TEXTAFTER(A1,\"-\")"
        );
        assert_eq!(
            xlsx_formula_text("VALUETOTEXT(A1,1)&ARRAYTOTEXT(A1:B2,1)"),
            "_xlfn.VALUETOTEXT(A1,1)&_xlfn.ARRAYTOTEXT(A1:B2,1)"
        );
        assert_eq!(xlsx_formula_text("MYTEXTBEFORE(A1)"), "MYTEXTBEFORE(A1)");
        // Regex family: post-2007 names, _xlfn. in XLSX,
        // COM.MICROSOFT.* in ODS.
        assert_eq!(
            xlsx_formula_text("REGEXTEST(A1,\"\\d+\")&REGEXEXTRACT(A1,\"\\d+\",1)&REGEXREPLACE(A1,\"\\d\",\"#\")"),
            "_xlfn.REGEXTEST(A1,\"\\d+\")&_xlfn.REGEXEXTRACT(A1,\"\\d+\",1)&_xlfn.REGEXREPLACE(A1,\"\\d\",\"#\")"
        );
        assert_eq!(xlsx_formula_text("MYREGEXTEST(A1)"), "MYREGEXTEST(A1)");
        // Securities/bond family: pre-2007 built-ins, bare
        // in both .xlsx and .ods (no _xlfn. /
        // COM.MICROSOFT. prefix).
        assert_eq!(
            xlsx_formula_text("PRICE(A1,B1,0.05,0.06,100,2)+DAYS360(A1,B1)"),
            "PRICE(A1,B1,0.05,0.06,100,2)+DAYS360(A1,B1)"
        );
        // Probability-distribution family (chief lane 4,
        // 2026-12-22 23:11 EST): dotted modern names are
        // post-2007 (_xlfn. in XLSX, COM.MICROSOFT.* in
        // ODS); legacy names (NORMSDIST, CHIDIST, ERF)
        // stay bare in both.
        assert_eq!(
            xlsx_formula_text("NORM.DIST(A1,40,1.5,TRUE)+T.DIST.2T(A1,60)+NORMSDIST(A1)+CHIDIST(A1,10)+ERF(A1)"),
            "_xlfn.NORM.DIST(A1,40,1.5,TRUE)+_xlfn.T.DIST.2T(A1,60)+NORMSDIST(A1)+CHIDIST(A1,10)+ERF(A1)"
        );
        assert_eq!(
            crabby_formula_to_odf("NORM.DIST(A1,40,1.5,1)+NORMSDIST(A1)"),
            "COM.MICROSOFT.NORM.DIST([.A1];40;1.5;1)+NORMSDIST([.A1])"
        );
        // Hypothesis-test family (chief lane 4,
        // 2026-12-23): dotted names post-2007, legacy
        // TTEST/FTEST/CHITEST/ZTEST bare in both.
        assert_eq!(
            xlsx_formula_text("T.TEST(A1:A5,B1:B5,2,1)+F.TEST(A1:A5,B1:B5)+CHISQ.TEST(A1:B2,C1:D2)+Z.TEST(A1:A5,4)+TTEST(A1:A5,B1:B5,2,1)+ZTEST(A1:A5,4)"),
            "_xlfn.T.TEST(A1:A5,B1:B5,2,1)+_xlfn.F.TEST(A1:A5,B1:B5)+_xlfn.CHISQ.TEST(A1:B2,C1:D2)+_xlfn.Z.TEST(A1:A5,4)+TTEST(A1:A5,B1:B5,2,1)+ZTEST(A1:A5,4)"
        );
        assert_eq!(
            crabby_formula_to_odf("T.TEST(A1:A5,B1:B5,2,1)+CHITEST(A1:B2,C1:D2)"),
            "COM.MICROSOFT.T.TEST([.A1:.A5];[.B1:.B5];2;1)+CHITEST([.A1:.B2];[.C1:.D2])"
        );
        assert_eq!(
            crabby_formula_to_odf("COUPNUM(A1,B1,2,1)"),
            "COUPNUM([.A1];[.B1];2;1)"
        );
        // GROUPBY/PIVOTBY/PERCENTOF family (Leap-50).
        assert_eq!(
            xlsx_formula_text("GROUPBY(A1:A6,C1:C6,SUM,3)+PIVOTBY(A1:A6,B1:B6,C1:C6,SUM)+PERCENTOF(C2,C2:C6)"),
            "_xlfn.GROUPBY(A1:A6,C1:C6,SUM,3)+_xlfn.PIVOTBY(A1:A6,B1:B6,C1:C6,SUM)+_xlfn.PERCENTOF(C2,C2:C6)"
        );
        assert_eq!(xlsx_formula_text("MYGROUPBY(A1)"), "MYGROUPBY(A1)");
        assert_eq!(
            crabby_formula_to_odf("GROUPBY(A1:A6,C1:C6,SUM,3)"),
            "COM.MICROSOFT.GROUPBY([.A1:.A6];[.C1:.C6];SUM;3)"
        );
        // Complex family: pre-2007 built-ins, bare in both
        // .xlsx and .ods (no _xlfn. / COM.MICROSOFT. prefix).
        assert_eq!(
            xlsx_formula_text("IMABS(COMPLEX(3,4))+IMREAL(A1)"),
            "IMABS(COMPLEX(3,4))+IMREAL(A1)"
        );
        assert_eq!(
            crabby_formula_to_odf("IMSUM(A1,\"1+i\")"),
            "IMSUM([.A1];\"1+i\")"
        );
        // Engineering convert family: pre-2007 built-ins,
        // bare in both .xlsx and .ods (no _xlfn. /
        // COM.MICROSOFT. prefix).
        assert_eq!(
            xlsx_formula_text("BIN2DEC(A1)+CONVERT(1,\"mi\",\"km\")"),
            "BIN2DEC(A1)+CONVERT(1,\"mi\",\"km\")"
        );
        assert_eq!(crabby_formula_to_odf("DEC2HEX(A1,4)"), "DEC2HEX([.A1];4)");
        assert_eq!(
            crabby_formula_to_odf("REGEXEXTRACT(A1,\"\\d+\")"),
            "COM.MICROSOFT.REGEXEXTRACT([.A1];\"\\d+\")"
        );
        assert_eq!(
            crabby_formula_to_odf("TEXTAFTER(A1,\"-\")&VALUETOTEXT(B1,1)"),
            "COM.MICROSOFT.TEXTAFTER([.A1];\"-\")&COM.MICROSOFT.VALUETOTEXT([.B1];1)"
        );
        // Leap-50 LET/LAMBDA family: post-2007 names,
        // _xlfn. in XLSX, COM.MICROSOFT.* in ODS.
        assert_eq!(
            xlsx_formula_text("LET(x,5,LAMBDA(y,x+y)(2))"),
            "_xlfn.LET(x,5,_xlfn.LAMBDA(y,x+y)(2))"
        );
        assert_eq!(
            xlsx_formula_text("SUM(MAP(A1:A3,LAMBDA(x,x)))+REDUCE(0,A1:A3,LAMBDA(a,v,a+v))"),
            "SUM(_xlfn.MAP(A1:A3,_xlfn.LAMBDA(x,x)))+_xlfn.REDUCE(0,A1:A3,_xlfn.LAMBDA(a,v,a+v))"
        );
        assert_eq!(
            xlsx_formula_text("SCAN(0,A1:A3,LAMBDA(a,v,a+v))+BYROW(A1:B2,LAMBDA(rw,SUM(rw)))"),
            "_xlfn.SCAN(0,A1:A3,_xlfn.LAMBDA(a,v,a+v))+_xlfn.BYROW(A1:B2,_xlfn.LAMBDA(rw,SUM(rw)))"
        );
        assert_eq!(
            xlsx_formula_text("BYCOL(A1:B2,LAMBDA(cl,SUM(cl)))+MAKEARRAY(2,2,LAMBDA(rw,cl,rw+cl))"),
            "_xlfn.BYCOL(A1:B2,_xlfn.LAMBDA(cl,SUM(cl)))+_xlfn.MAKEARRAY(2,2,_xlfn.LAMBDA(rw,cl,rw+cl))"
        );
        assert_eq!(
            xlsx_formula_text("LAMBDA([x],ISOMITTED(x))()"),
            "_xlfn.LAMBDA([x],_xlfn.ISOMITTED(x))()"
        );
        assert_eq!(xlsx_formula_text("MYLET(A1)"), "MYLET(A1)");
        assert_eq!(
            crabby_formula_to_odf("LET(x,5,x*2)"),
            "COM.MICROSOFT.LET(x;5;x*2)"
        );
        assert_eq!(
            crabby_formula_to_odf("MAP(A1:A3,LAMBDA(x,x*x))"),
            "COM.MICROSOFT.MAP([.A1:.A3];COM.MICROSOFT.LAMBDA(x;x*x))"
        );

        let mut sheet = Sheet::from_csv("t", "apple,10\npear,4\n");
        sheet.set(
            CellAddr::parse("D1").unwrap(),
            "=XLOOKUP(\"pear\",A1:A2,B1:B2)",
        );
        sheet.set(
            CellAddr::parse("D2").unwrap(),
            "=HLOOKUP(\"pear\",A1:B2,2,FALSE)",
        );
        let bytes = export_xlsx(&[sheet], 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(xml.contains("_xlfn.XLOOKUP("), "{xml}");
        assert!(xml.contains("HLOOKUP("), "{xml}");
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport xlookup");
        assert!(
            !report.warnings.iter().any(|w| w.contains("newer/external")),
            "{:?}",
            report.warnings
        );
        assert_eq!(
            back[0].input(CellAddr::parse("D1").unwrap()),
            "=XLOOKUP(\"pear\",A1:A2,B1:B2)"
        );
        assert_eq!(
            back[0].value(CellAddr::parse("D1").unwrap()),
            CellValue::Number(4.0)
        );
        // ODS carries the plain OpenFormula name.
        assert_eq!(
            crabby_formula_to_odf("XLOOKUP(A1,B1:B3,C1:C3)"),
            "XLOOKUP([.A1];[.B1:.B3];[.C1:.C3])"
        );
    }

    #[test]
    fn ifs_functions_xlsx_prefix_and_ods_round_trip() {
        use crate::import::import_ods_bytes;
        // MAXIFS/MINIFS are post-2007: _xlfn. prefix in XLSX.
        // COUNTIFS/SUMIFS/AVERAGEIFS are native and stay bare.
        assert_eq!(
            xlsx_formula_text("MAXIFS(B1:B3,A1:A3,\"x\")+MINIFS(B1:B3,A1:A3,\"x\")"),
            "_xlfn.MAXIFS(B1:B3,A1:A3,\"x\")+_xlfn.MINIFS(B1:B3,A1:A3,\"x\")"
        );
        assert_eq!(
            xlsx_formula_text("COUNTIFS(A1:A3,\"x\")+SUMIFS(B1:B3,A1:A3,\"x\")"),
            "COUNTIFS(A1:A3,\"x\")+SUMIFS(B1:B3,A1:A3,\"x\")"
        );
        assert_eq!(xlsx_formula_text("MYMAXIFS(A1)"), "MYMAXIFS(A1)");
        // Leap-5 statistics renames are 2010 functions: _xlfn.
        // in XLSX, COM.MICROSOFT. in ODS; legacy spellings bare.
        assert_eq!(
            xlsx_formula_text("PERCENTILE.INC(A1:A5,0.5)+RANK.EQ(A1,A1:A5)+MODE(A1:A5)"),
            "_xlfn.PERCENTILE.INC(A1:A5,0.5)+_xlfn.RANK.EQ(A1,A1:A5)+MODE(A1:A5)"
        );
        // Leap-6 paired statistics: 2010 dotted spellings get
        // _xlfn./COM.MICROSOFT., legacy CORREL/SLOPE/COVAR bare.
        assert_eq!(
            xlsx_formula_text(
                "COVARIANCE.S(A1:A5,B1:B5)+STDEV.P(A1:A5)+FORECAST.LINEAR(6,B1:B5,A1:A5)+CORREL(A1:A5,B1:B5)+SLOPE(B1:B5,A1:A5)"
            ),
            "_xlfn.COVARIANCE.S(A1:A5,B1:B5)+_xlfn.STDEV.P(A1:A5)+_xlfn.FORECAST.LINEAR(6,B1:B5,A1:A5)+CORREL(A1:A5,B1:B5)+SLOPE(B1:B5,A1:A5)"
        );
        assert_eq!(
            crabby_formula_to_odf("VAR.S(A1:A5)+COVAR(A1:A5,B1:B5)"),
            "COM.MICROSOFT.VAR.S([.A1:.A5])+COVAR([.A1:.A5];[.B1:.B5])"
        );
        assert_eq!(
            crabby_formula_to_odf("QUARTILE.EXC(A1:A5,1)+SUMPRODUCT(A1:A5,B1:B5)"),
            "COM.MICROSOFT.QUARTILE.EXC([.A1:.A5];1)+SUMPRODUCT([.A1:.A5];[.B1:.B5])"
        );

        let mut sheet = Sheet::from_csv("t", "apple,10\npear,4\napple,6\n");
        for (addr, formula) in [
            ("D1", "=COUNTIFS(A1:A3,\"apple\",B1:B3,\">=6\")"),
            ("D2", "=SUMIFS(B1:B3,A1:A3,\"apple\")"),
            ("D3", "=MAXIFS(B1:B3,A1:A3,\"ap*\")"),
            ("D4", "=MINIFS(B1:B3,A1:A3,\"apple\")"),
            ("D5", "=AVERAGEIFS(B1:B3,A1:A3,\"apple\")"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), formula);
        }
        let bytes = export_xlsx(&[sheet.clone()], 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(xml.contains("_xlfn.MAXIFS("), "{xml}");
        assert!(xml.contains("_xlfn.MINIFS("), "{xml}");
        assert!(
            xml.contains("COUNTIFS(") && !xml.contains("_xlfn.COUNTIFS"),
            "{xml}"
        );
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport ifs xlsx");
        assert!(
            !report.warnings.iter().any(|w| w.contains("newer/external")),
            "{:?}",
            report.warnings
        );
        for (addr, want) in [
            ("D1", 2.0),
            ("D2", 16.0),
            ("D3", 10.0),
            ("D4", 6.0),
            ("D5", 8.0),
        ] {
            assert_eq!(
                back[0].value(CellAddr::parse(addr).unwrap()),
                CellValue::Number(want),
                "{addr} input {:?}",
                back[0].input(CellAddr::parse(addr).unwrap())
            );
        }
        assert_eq!(
            back[0].input(CellAddr::parse("D3").unwrap()),
            "=MAXIFS(B1:B3,A1:A3,\"ap*\")"
        );

        // ODS carries plain OpenFormula names for
        // COUNTIFS/SUMIFS/AVERAGEIFS but the COM.MICROSOFT.
        // spelling LibreOffice expects for MAXIFS/MINIFS, and
        // declares wildcard criteria; the importer reads all
        // of them back as live formulas.
        assert_eq!(
            crabby_formula_to_odf("SUMIFS(B1:B3,A1:A3,\"apple\")"),
            "SUMIFS([.B1:.B3];[.A1:.A3];\"apple\")"
        );
        assert_eq!(
            crabby_formula_to_odf("MAXIFS(B1:B3,A1:A3,\"ap*\")"),
            "COM.MICROSOFT.MAXIFS([.B1:.B3];[.A1:.A3];\"ap*\")"
        );
        let bytes = export_ods(&[sheet], 0);
        let content = part(&bytes, "content.xml");
        assert!(content.contains("COM.MICROSOFT.MAXIFS("), "{content}");
        assert!(
            content.contains("table:use-wildcards=\"true\""),
            "{content}"
        );
        let (back, _) = import_ods_bytes(&bytes).expect("reimport ifs ods");
        for (addr, want) in [
            ("D1", 2.0),
            ("D2", 16.0),
            ("D3", 10.0),
            ("D4", 6.0),
            ("D5", 8.0),
        ] {
            assert_eq!(
                back[0].value(CellAddr::parse(addr).unwrap()),
                CellValue::Number(want),
                "ods {addr} input {:?}",
                back[0].input(CellAddr::parse(addr).unwrap())
            );
        }
    }

    #[test]
    fn avg_alias_and_mode_mult_unichar_excel_spellings_round_trip() {
        use crate::import::import_ods_bytes;
        // AVG is a Crabby-only alias: Excel has no such
        // function, so the XLSX spelling must be AVERAGE
        // (ODS conversion already did this; XLSX wrote AVG
        // verbatim and Excel showed #NAME?).
        assert_eq!(xlsx_formula_text("AVG(A1:A3)"), "AVERAGE(A1:A3)");
        assert_eq!(
            xlsx_formula_text("avg(A1,A2)+SUM(A1:A3)"),
            "AVERAGE(A1,A2)+SUM(A1:A3)"
        );
        // String literals, longer identifiers and a bare
        // defined-name reference named AVG are not calls.
        assert_eq!(
            xlsx_formula_text("CONCAT(\"AVG(\",A1)"),
            "_xlfn.CONCAT(\"AVG(\",A1)"
        );
        assert_eq!(xlsx_formula_text("MYAVG(A1)"), "MYAVG(A1)");
        assert_eq!(xlsx_formula_text("AVG+1"), "AVG+1");
        // MODE.MULT (2010) and UNICHAR/UNICODE (2013) are
        // implemented but were missing from the _xlfn. table
        // in both directions: export wrote them bare and the
        // importer refused Excel's prefixed spelling, keeping
        // only the cached value. Legacy MODE stays bare.
        assert_eq!(
            xlsx_formula_text("MODE.MULT(A1:A4)+MODE(A1:A4)"),
            "_xlfn.MODE.MULT(A1:A4)+MODE(A1:A4)"
        );
        assert_eq!(
            xlsx_formula_text("UNICHAR(65)&UNICODE(\"A\")"),
            "_xlfn.UNICHAR(65)&_xlfn.UNICODE(\"A\")"
        );
        assert_eq!(xlsx_formula_text("MYMODE.MULT(A1)"), "MYMODE.MULT(A1)");
        // ODS: MODE.MULT joins MODE.SNGL under COM.MICROSOFT.
        assert_eq!(
            crabby_formula_to_odf("MODE.MULT(A1:A4)"),
            "COM.MICROSOFT.MODE.MULT([.A1:.A4])"
        );

        let mut sheet = Sheet::from_csv("t", "10,5\n20,5\n30,9\n40,9\n");
        for (addr, formula) in [
            ("D1", "=AVG(A1:A3)"),
            ("D2", "=UNICHAR(65)"),
            ("D3", "=UNICODE(\"A\")"),
            ("D4", "=MODE.MULT(B1:B4)"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), formula);
        }
        let bytes = export_xlsx(&[sheet.clone()], 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(xml.contains("AVERAGE(A1:A3)"), "{xml}");
        assert!(!xml.contains(">AVG(") && !xml.contains("(AVG("), "{xml}");
        assert!(xml.contains("_xlfn.MODE.MULT("), "{xml}");
        assert!(xml.contains("_xlfn.UNICHAR("), "{xml}");
        assert!(xml.contains("_xlfn.UNICODE("), "{xml}");
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport spellings xlsx");
        assert!(
            !report.warnings.iter().any(|w| w.contains("newer/external")),
            "{:?}",
            report.warnings
        );
        // AVG returns as its Excel name; the rest keep theirs,
        // all as live formulas with recomputed values.
        assert_eq!(
            back[0].input(CellAddr::parse("D1").unwrap()),
            "=AVERAGE(A1:A3)"
        );
        assert_eq!(
            back[0].value(CellAddr::parse("D1").unwrap()),
            CellValue::Number(20.0)
        );
        assert_eq!(
            back[0].input(CellAddr::parse("D2").unwrap()),
            "=UNICHAR(65)"
        );
        assert_eq!(
            back[0].value(CellAddr::parse("D2").unwrap()),
            CellValue::Text("A".into())
        );
        assert_eq!(
            back[0].value(CellAddr::parse("D3").unwrap()),
            CellValue::Number(65.0)
        );
        assert_eq!(
            back[0].input(CellAddr::parse("D4").unwrap()),
            "=MODE.MULT(B1:B4)"
        );
        assert_eq!(back[0].display(CellAddr::parse("D4").unwrap()), "5");
        assert_eq!(back[0].display(CellAddr::parse("D5").unwrap()), "9");

        // ODS round-trip: COM.MICROSOFT.MODE.MULT reads back
        // as a live MODE.MULT, AVG as AVERAGE.
        let bytes = export_ods(&[sheet], 0);
        let content = part(&bytes, "content.xml");
        assert!(content.contains("COM.MICROSOFT.MODE.MULT("), "{content}");
        let (back, _) = import_ods_bytes(&bytes).expect("reimport spellings ods");
        assert_eq!(
            back[0].value(CellAddr::parse("D1").unwrap()),
            CellValue::Number(20.0),
            "ods D1 input {:?}",
            back[0].input(CellAddr::parse("D1").unwrap())
        );
        assert_eq!(
            back[0].input(CellAddr::parse("D4").unwrap()),
            "=MODE.MULT(B1:B4)"
        );
        assert_eq!(back[0].display(CellAddr::parse("D4").unwrap()), "5");
    }

    #[test]
    fn match_index_xlsx_and_ods_round_trip() {
        use crate::import::import_ods_bytes;
        // MATCH/INDEX are native to both formats: bare names in
        // XLSX (no _xlfn. prefix) and plain OpenFormula names
        // in ODS, reimported as live formulas.
        assert_eq!(
            xlsx_formula_text("INDEX(C1:C3,MATCH(\"pear\",A1:A3,0))"),
            "INDEX(C1:C3,MATCH(\"pear\",A1:A3,0))"
        );
        assert_eq!(
            crabby_formula_to_odf("INDEX(A1:C3,2,MATCH(\"qty\",A1:C1,0))"),
            "INDEX([.A1:.C3];2;MATCH(\"qty\";[.A1:.C1];0))"
        );
        let mut sheet = Sheet::from_csv("t", "item,qty,price\napple,10,2\npear,4,3\n");
        for (addr, formula) in [
            ("E1", "=MATCH(\"pear\",A2:A3,0)"),
            ("E2", "=INDEX(C2:C3,MATCH(\"pear\",A2:A3,0))"),
            ("E3", "=INDEX(A2:C3,1,MATCH(\"qty\",A1:C1,0))"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), formula);
        }
        let bytes = export_xlsx(&[sheet.clone()], 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(
            xml.contains("MATCH(") && !xml.contains("_xlfn.MATCH"),
            "{xml}"
        );
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport match/index xlsx");
        assert!(
            !report.warnings.iter().any(|w| w.contains("newer/external")),
            "{:?}",
            report.warnings
        );
        for (addr, want) in [("E1", 2.0), ("E2", 3.0), ("E3", 10.0)] {
            assert_eq!(
                back[0].value(CellAddr::parse(addr).unwrap()),
                CellValue::Number(want),
                "xlsx {addr} input {:?}",
                back[0].input(CellAddr::parse(addr).unwrap())
            );
        }
        let bytes = export_ods(&[sheet], 0);
        let (back, _) = import_ods_bytes(&bytes).expect("reimport match/index ods");
        for (addr, want) in [("E1", 2.0), ("E2", 3.0), ("E3", 10.0)] {
            assert_eq!(
                back[0].value(CellAddr::parse(addr).unwrap()),
                CellValue::Number(want),
                "ods {addr} input {:?}",
                back[0].input(CellAddr::parse(addr).unwrap())
            );
        }
        assert_eq!(
            back[0].input(CellAddr::parse("E2").unwrap()),
            "=INDEX(C2:C3,MATCH(\"pear\",A2:A3,0))"
        );
    }

    #[test]
    fn pptx_round_trips_through_importer() {
        use crate::import::import_pptx_bytes;
        use crate::slides::{Layout, Shape, ShapeKind, Slide, TextAlign};

        let mut deck = Deck::demo();
        // One slide carrying every geometry kind in a known
        // z-order, with explicit stroke/ink/alignment.
        let mut shapes_slide = Slide::new(Layout::Blank);
        shapes_slide.background = Some(0xEEF3F8);
        let mut title =
            Shape::text_box(101, 70.0, 40.0, 800.0, 70.0, "Shapes & <order>", 36.0, true);
        title.align = TextAlign::Right;
        title.ink = Some(0x122A47);
        shapes_slide.shapes.push(title);
        let mut rect = Shape::shape(102, ShapeKind::Rect, 80.0, 150.0, 180.0, 110.0, 0x2F6DB3);
        rect.text = "Rect".to_string();
        rect.stroke = Some(0x122A47);
        rect.stroke_w = 2.5;
        shapes_slide.shapes.push(rect);
        shapes_slide.shapes.push(Shape::shape(
            103,
            ShapeKind::RoundedRect,
            300.0,
            150.0,
            180.0,
            110.0,
            0xF06423,
        ));
        shapes_slide.shapes.push(Shape::shape(
            104,
            ShapeKind::Ellipse,
            520.0,
            150.0,
            150.0,
            110.0,
            0x0E7C86,
        ));
        shapes_slide.shapes.push(Shape::shape(
            105,
            ShapeKind::Triangle,
            710.0,
            150.0,
            150.0,
            110.0,
            0xE8A33D,
        ));
        let mut line = Shape::shape(106, ShapeKind::Line, 80.0, 330.0, 260.0, 90.0, 0x000000);
        line.fill = None;
        line.stroke = Some(0xC00000);
        line.stroke_w = 3.0;
        shapes_slide.shapes.push(line);
        shapes_slide.shapes.push(Shape::shape(
            107,
            ShapeKind::Arrow,
            420.0,
            350.0,
            300.0,
            70.0,
            0x4CC38A,
        ));
        shapes_slide.notes = "Geometry slide notes.\nSecond line.".to_string();
        deck.slides.push(shapes_slide);

        let bytes = export_pptx(&deck);
        assert_eq!(detect_kind(&bytes).unwrap(), ImportKind::Pptx);
        let names = part_names(&bytes);
        for expected in [
            "[Content_Types].xml",
            "_rels/.rels",
            "docProps/core.xml",
            "ppt/presentation.xml",
            "ppt/_rels/presentation.xml.rels",
            "ppt/theme/theme1.xml",
            "ppt/slideMasters/slideMaster1.xml",
            "ppt/slideMasters/_rels/slideMaster1.xml.rels",
            "ppt/slideLayouts/slideLayout1.xml",
            "ppt/slideLayouts/slideLayout5.xml",
            "ppt/notesMasters/notesMaster1.xml",
            "ppt/slides/slide1.xml",
            "ppt/slides/_rels/slide1.xml.rels",
            "ppt/notesSlides/notesSlide1.xml",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "missing {expected}: {names:?}"
            );
        }
        // Every XML/rels part is well-formed, and every content
        // type override names a part that exists.
        for name in &names {
            if name.ends_with(".xml") || name.ends_with(".rels") {
                assert_xml_well_formed(&part(&bytes, name), name);
            }
        }
        let types = part(&bytes, "[Content_Types].xml");
        for name in &names {
            if name.ends_with(".xml") && name != "[Content_Types].xml" {
                assert!(
                    types.contains(&format!("PartName=\"/{name}\"")),
                    "no content type for {name}"
                );
            }
        }
        assert!(types.contains("presentationml.presentation.main+xml"));
        assert!(types.contains("presentationml.notesSlide+xml"));
        // Layout wiring: demo slide 4 is Two Column (layout 3),
        // the appended Blank slide is layout 5; slide 1 carries
        // a ctrTitle placeholder, slide 2 a title placeholder.
        assert!(part(&bytes, "ppt/slides/_rels/slide4.xml.rels").contains("slideLayout3.xml"));
        assert!(part(&bytes, "ppt/slides/_rels/slide6.xml.rels").contains("slideLayout5.xml"));
        assert!(part(&bytes, "ppt/slides/slide1.xml").contains("<p:ph type=\"ctrTitle\"/>"));
        assert!(part(&bytes, "ppt/slides/slide2.xml").contains("<p:ph type=\"title\"/>"));
        assert!(part(&bytes, "ppt/slides/slide4.xml").contains("type=\"body\" idx=\"2\""));
        // Z-order is document order in the shape tree.
        let shapes_xml = part(&bytes, "ppt/slides/slide6.xml");
        let order: Vec<usize> = [
            "Shapes &amp; &lt;order&gt;",
            "prst=\"rect\"",
            "prst=\"roundRect\"",
            "prst=\"ellipse\"",
            "prst=\"triangle\"",
            "prst=\"line\"",
            "prst=\"rightArrow\"",
        ]
        .iter()
        .map(|needle| {
            shapes_xml
                .find(needle)
                .unwrap_or_else(|| panic!("{needle} in slide6"))
        })
        .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "z-order {order:?}");
        assert!(shapes_xml.contains("flipV=\"1\""), "line direction kept");

        let (back, report) = import_pptx_bytes(&bytes).expect("reimport pptx");
        assert_eq!(report.title.as_deref(), Some("Crabby Office Launch"));
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back.slides.len(), deck.slides.len());
        assert_eq!(back.slides[0].title(), "Crabby Office");
        assert_eq!(back.slides[0].background, Some(0x122A47));
        assert_eq!(
            back.slides[0].notes,
            "Open with the three surfaces. No webview, no telemetry."
        );
        assert_eq!(back.slides[1].title(), "Three real models");
        assert!(back.slides[1]
            .shapes
            .iter()
            .any(|s| s.text.contains("Writer: runs, styles, lists, tables, undo")));
        // Chart slide: bars become shapes, category and value
        // labels survive as text (no editable chart part).
        let chart_slide = &back.slides[2];
        for label in ["Design", "Formulas", "Slides", "QA", "Docs"] {
            assert!(
                chart_slide.shapes.iter().any(|s| s.text == label),
                "chart label {label}"
            );
        }
        for value in ["1140", "2200", "1680", "640", "420"] {
            assert!(
                chart_slide.shapes.iter().any(|s| s.text == value),
                "chart value {value}"
            );
        }
        assert!(chart_slide
            .shapes
            .iter()
            .any(|s| s.kind == ShapeKind::RoundedRect && s.fill == Some(0xF06423)));
        assert_eq!(back.slides[4].background, Some(0xF06423));
        assert_eq!(back.slides[4].notes, "Questions welcome.");
        // Geometry slide round-trips kind, order, fill, stroke.
        let geo = &back.slides[5];
        assert_eq!(geo.background, Some(0xEEF3F8));
        assert_eq!(geo.notes, "Geometry slide notes.\nSecond line.");
        let kinds: Vec<ShapeKind> = geo.shapes.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            [
                ShapeKind::TextBox,
                ShapeKind::Rect,
                ShapeKind::RoundedRect,
                ShapeKind::Ellipse,
                ShapeKind::Triangle,
                ShapeKind::Line,
                ShapeKind::Arrow,
            ]
        );
        assert_eq!(geo.shapes[0].text, "Shapes & <order>");
        assert_eq!(geo.shapes[0].align, TextAlign::Right);
        assert_eq!(geo.shapes[0].ink, Some(0x122A47));
        assert_eq!(geo.shapes[0].font_pt, 36.0);
        assert!(geo.shapes[0].bold);
        assert!((geo.shapes[1].x - 80.0).abs() < 0.5);
        assert!((geo.shapes[1].w - 180.0).abs() < 0.5);
        assert_eq!(geo.shapes[1].fill, Some(0x2F6DB3));
        assert_eq!(geo.shapes[1].stroke, Some(0x122A47));
        assert!((geo.shapes[1].stroke_w - 2.5).abs() < 0.1);
        assert_eq!(geo.shapes[5].stroke, Some(0xC00000));
        assert_eq!(geo.shapes[6].fill, Some(0x4CC38A));
    }

    #[test]
    fn pptx_empty_deck_no_notes_and_escaping() {
        use crate::import::import_pptx_bytes;
        use crate::slides::{Layout, Shape, ShapeKind, Slide};

        // No slides at all exports one blank slide, no notes
        // master/slides parts.
        let mut deck = Deck::new("Empty <deck> & co");
        deck.slides.clear();
        let bytes = export_pptx(&deck);
        let names = part_names(&bytes);
        assert!(names.iter().any(|n| n == "ppt/slides/slide1.xml"));
        assert!(!names.iter().any(|n| n.contains("notes")), "{names:?}");
        let (back, _) = import_pptx_bytes(&bytes).expect("reimport empty pptx");
        assert_eq!(back.slides.len(), 1);
        assert_eq!(back.title, "Empty <deck> & co");

        // Empty/negative chart data and control characters.
        let mut deck = Deck::new("Charts");
        deck.slides.clear();
        let mut slide = Slide::new(Layout::TitleContent);
        let mut empty_chart =
            Shape::shape(1, ShapeKind::BarChart, 70.0, 160.0, 500.0, 300.0, 0xFFFFFF);
        empty_chart.chart = Vec::new();
        slide.shapes.push(empty_chart);
        let mut signed = Shape::shape(2, ShapeKind::BarChart, 620.0, 160.0, 560.0, 300.0, 0x122A47);
        signed.chart = vec![("Up".to_string(), 12.5), ("Down".to_string(), -4.0)];
        slide.shapes.push(signed);
        slide.shapes.push(Shape::text_box(
            3,
            70.0,
            40.0,
            900.0,
            70.0,
            "Bell\u{1} & <title>",
            36.0,
            true,
        ));
        deck.slides.push(slide);
        let bytes = export_pptx(&deck);
        let slide_xml = part(&bytes, "ppt/slides/slide1.xml");
        assert!(slide_xml.contains("[Bar chart: no data]"));
        assert!(
            slide_xml.contains("Bell &amp; &lt;title&gt;"),
            "{slide_xml}"
        );
        assert!(!slide_xml.contains('\u{1}'), "control char stripped");
        let (back, _) = import_pptx_bytes(&bytes).expect("reimport chart pptx");
        let texts: Vec<&str> = back.slides[0]
            .shapes
            .iter()
            .map(|s| s.text.as_str())
            .collect();
        assert!(texts.contains(&"12.5"), "{texts:?}");
        assert!(texts.contains(&"-4"), "{texts:?}");
        assert!(
            texts.contains(&"Up") && texts.contains(&"Down"),
            "{texts:?}"
        );
    }

    /// Writes a rich `.pptx` fixture for external validation
    /// (e.g. LibreOffice headless conversion) when
    /// `CRABBY_PPTX_FIXTURE` names a path; a no-op otherwise.
    #[test]
    fn pptx_fixture_for_external_validation() {
        use crate::slides::{Shape, ShapeKind};
        let Ok(path) = std::env::var("CRABBY_PPTX_FIXTURE") else {
            return;
        };
        let mut deck = Deck::demo();
        // Line + arrow on the content slide so the fixture
        // exercises every preset geometry.
        let mut line = Shape::shape(900, ShapeKind::Line, 90.0, 600.0, 360.0, 60.0, 0x000000);
        line.fill = None;
        line.stroke = Some(0xC00000);
        line.stroke_w = 3.0;
        deck.slides[1].shapes.push(line);
        deck.slides[1].shapes.push(Shape::shape(
            901,
            ShapeKind::Arrow,
            560.0,
            600.0,
            300.0,
            56.0,
            0x0E7C86,
        ));
        std::fs::write(path, export_pptx(&deck)).expect("write pptx fixture");
    }

    #[test]
    fn odp_round_trips_through_importer() {
        use crate::import::import_odp_bytes;
        use crate::slides::{Layout, Shape, ShapeKind, Slide, TextAlign};

        let mut deck = Deck::demo();
        // One slide carrying every geometry kind in a known
        // z-order, with explicit stroke/ink/alignment.
        let mut shapes_slide = Slide::new(Layout::Blank);
        shapes_slide.background = Some(0xEEF3F8);
        let mut title =
            Shape::text_box(101, 70.0, 40.0, 800.0, 70.0, "Shapes & <order>", 36.0, true);
        title.align = TextAlign::Right;
        title.ink = Some(0x122A47);
        shapes_slide.shapes.push(title);
        let mut rect = Shape::shape(102, ShapeKind::Rect, 80.0, 150.0, 180.0, 110.0, 0x2F6DB3);
        rect.text = "Rect".to_string();
        rect.stroke = Some(0x122A47);
        rect.stroke_w = 2.5;
        shapes_slide.shapes.push(rect);
        shapes_slide.shapes.push(Shape::shape(
            103,
            ShapeKind::RoundedRect,
            300.0,
            150.0,
            180.0,
            110.0,
            0xF06423,
        ));
        shapes_slide.shapes.push(Shape::shape(
            104,
            ShapeKind::Ellipse,
            520.0,
            150.0,
            150.0,
            110.0,
            0x0E7C86,
        ));
        shapes_slide.shapes.push(Shape::shape(
            105,
            ShapeKind::Triangle,
            710.0,
            150.0,
            150.0,
            110.0,
            0xE8A33D,
        ));
        let mut line = Shape::shape(106, ShapeKind::Line, 80.0, 330.0, 260.0, 90.0, 0x000000);
        line.fill = None;
        line.stroke = Some(0xC00000);
        line.stroke_w = 3.0;
        shapes_slide.shapes.push(line);
        shapes_slide.shapes.push(Shape::shape(
            107,
            ShapeKind::Arrow,
            420.0,
            350.0,
            300.0,
            70.0,
            0x4CC38A,
        ));
        shapes_slide.notes = "Geometry slide notes.\nSecond line.".to_string();
        deck.slides.push(shapes_slide);

        let bytes = export_odp(&deck);
        assert_eq!(detect_kind(&bytes).unwrap(), ImportKind::Odp);
        assert_odf_package(&bytes, "application/vnd.oasis.opendocument.presentation");
        let content = part(&bytes, "content.xml");
        // Placeholder classes from the layouts, chart labels as
        // text, notes and page background style are all present.
        assert!(
            content.contains("presentation:class=\"title\""),
            "{content}"
        );
        assert!(
            content.contains("presentation:class=\"outline\""),
            "{content}"
        );
        assert!(
            content.contains("presentation:class=\"notes\""),
            "{content}"
        );
        assert!(content.contains("draw:fill-color=\"#EEF3F8\""), "{content}");
        assert!(content.contains("draw:corner-radius="), "{content}");
        assert!(content.contains("draw:type=\"right-arrow\""), "{content}");
        assert!(content.contains("draw:type=\"triangle\""), "{content}");

        let (back, report) = import_odp_bytes(&bytes).expect("reimport odp");
        assert_eq!(report.title.as_deref(), Some("Crabby Office Launch"));
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back.slides.len(), deck.slides.len());
        assert_eq!(back.slides[0].title(), "Crabby Office");
        assert_eq!(back.slides[0].background, Some(0x122A47));
        assert_eq!(
            back.slides[0].notes,
            "Open with the three surfaces. No webview, no telemetry."
        );
        assert_eq!(back.slides[1].title(), "Three real models");
        // Chart slide: bars become shapes, category and value
        // labels survive as text (no editable chart object).
        let chart_slide = &back.slides[2];
        for label in ["Design", "Formulas", "Slides", "QA", "Docs"] {
            assert!(
                chart_slide.shapes.iter().any(|s| s.text == label),
                "chart label {label}"
            );
        }
        for value in ["1140", "2200", "1680", "640", "420"] {
            assert!(
                chart_slide.shapes.iter().any(|s| s.text == value),
                "chart value {value}"
            );
        }
        assert!(chart_slide
            .shapes
            .iter()
            .any(|s| s.kind == ShapeKind::RoundedRect && s.fill == Some(0xF06423)));
        assert_eq!(back.slides[4].background, Some(0xF06423));
        assert_eq!(back.slides[4].notes, "Questions welcome.");
        // Geometry slide round-trips kind, order, fill, stroke.
        let geo = &back.slides[5];
        assert_eq!(geo.background, Some(0xEEF3F8));
        assert_eq!(geo.notes, "Geometry slide notes.\nSecond line.");
        let kinds: Vec<ShapeKind> = geo.shapes.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            [
                ShapeKind::TextBox,
                ShapeKind::Rect,
                ShapeKind::RoundedRect,
                ShapeKind::Ellipse,
                ShapeKind::Triangle,
                ShapeKind::Line,
                ShapeKind::Arrow,
            ]
        );
        assert_eq!(geo.shapes[0].text, "Shapes & <order>");
        assert_eq!(geo.shapes[0].align, TextAlign::Right);
        assert_eq!(geo.shapes[0].ink, Some(0x122A47));
        assert_eq!(geo.shapes[0].font_pt, 36.0);
        assert!(geo.shapes[0].bold);
        assert!((geo.shapes[1].x - 80.0).abs() < 0.5, "{}", geo.shapes[1].x);
        assert!((geo.shapes[1].w - 180.0).abs() < 0.5, "{}", geo.shapes[1].w);
        assert_eq!(geo.shapes[1].fill, Some(0x2F6DB3));
        assert_eq!(geo.shapes[1].stroke, Some(0x122A47));
        assert!((geo.shapes[1].stroke_w - 2.5).abs() < 0.1);
        // Line endpoints normalise back to the bounding box.
        assert!((geo.shapes[5].x - 80.0).abs() < 0.5, "{}", geo.shapes[5].x);
        assert!((geo.shapes[5].y - 330.0).abs() < 0.5, "{}", geo.shapes[5].y);
        assert!((geo.shapes[5].w - 260.0).abs() < 0.5, "{}", geo.shapes[5].w);
        assert_eq!(geo.shapes[5].stroke, Some(0xC00000));
        assert_eq!(geo.shapes[6].fill, Some(0x4CC38A));
    }

    #[test]
    fn odp_empty_deck_no_notes_and_escaping() {
        use crate::import::import_odp_bytes;
        use crate::slides::{Layout, Shape, ShapeKind, Slide};

        // No slides at all exports one blank page.
        let mut deck = Deck::new("Empty <deck> & co");
        deck.slides.clear();
        let bytes = export_odp(&deck);
        assert_odf_package(&bytes, "application/vnd.oasis.opendocument.presentation");
        assert!(!part(&bytes, "content.xml").contains("presentation:notes"));
        let (back, _) = import_odp_bytes(&bytes).expect("reimport empty odp");
        assert_eq!(back.slides.len(), 1);
        assert_eq!(back.title, "Empty <deck> & co");

        // Empty/negative chart data and control characters.
        let mut deck = Deck::new("Charts");
        deck.slides.clear();
        let mut slide = Slide::new(Layout::TitleContent);
        let mut empty_chart =
            Shape::shape(1, ShapeKind::BarChart, 70.0, 160.0, 500.0, 300.0, 0xFFFFFF);
        empty_chart.chart = Vec::new();
        slide.shapes.push(empty_chart);
        let mut signed = Shape::shape(2, ShapeKind::BarChart, 620.0, 160.0, 560.0, 300.0, 0x122A47);
        signed.chart = vec![("Up".to_string(), 12.5), ("Down".to_string(), -4.0)];
        slide.shapes.push(signed);
        slide.shapes.push(Shape::text_box(
            3,
            70.0,
            40.0,
            900.0,
            70.0,
            "Bell\u{1} & <title>",
            36.0,
            true,
        ));
        deck.slides.push(slide);
        let bytes = export_odp(&deck);
        let content = part(&bytes, "content.xml");
        assert!(content.contains("[Bar chart: no data]"));
        assert!(content.contains("Bell &amp; &lt;title&gt;"), "{content}");
        assert!(!content.contains('\u{1}'), "control char stripped");
        let (back, _) = import_odp_bytes(&bytes).expect("reimport chart odp");
        let texts: Vec<&str> = back.slides[0]
            .shapes
            .iter()
            .map(|s| s.text.as_str())
            .collect();
        assert!(texts.contains(&"12.5"), "{texts:?}");
        assert!(texts.contains(&"-4"), "{texts:?}");
        assert!(
            texts.contains(&"Up") && texts.contains(&"Down"),
            "{texts:?}"
        );
    }

    #[test]
    fn odt_round_trips_through_importer() {
        let mut doc = Document::new("Quarterly <Report> & Notes");
        doc.blocks = vec![
            Block::Para(Paragraph::styled("Quarterly Report", ParaStyle::Title)),
            Block::Para(Paragraph::from_runs(
                vec![
                    Run::new("Revenue grew "),
                    Run::bold("12%"),
                    Run::styled(
                        " — see notes.\tDetails\nsecond line",
                        CharStyle {
                            italic: true,
                            underline: true,
                            color: Some(0xC00000),
                            size_pt: 10.0,
                            ..Default::default()
                        },
                    ),
                    Run::styled(
                        " struck",
                        CharStyle {
                            strike: true,
                            ..Default::default()
                        },
                    ),
                ],
                ParaStyle::Normal,
            )),
            Block::Para(Paragraph::styled("Findings", ParaStyle::Heading1)),
            Block::Para(Paragraph::styled("Detail", ParaStyle::Heading2)),
            Block::Para(Paragraph::styled("Fine print", ParaStyle::Heading3)),
            Block::Para({
                let mut p = Paragraph::new("First finding");
                p.list = ListKind::Bullet;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Nested finding");
                p.list = ListKind::Bullet;
                p.level = 1;
                p
            }),
            // Bullet -> numbered at the same level starts a new
            // list, as does the restart after the table below.
            Block::Para({
                let mut p = Paragraph::new("Step one");
                p.list = ListKind::Numbered;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Step two");
                p.list = ListKind::Numbered;
                p
            }),
            Block::Para({
                let mut p = Paragraph::styled("Centered quote", ParaStyle::Quote);
                p.align = Align::Center;
                p.space_after_pt = 12.0;
                p
            }),
            Block::Table({
                let mut t = Table::new(2, 2);
                t.col_weights = vec![2.0, 1.0];
                t.set(0, 0, "Region");
                t.set(0, 1, "Sales");
                t.set(1, 0, "North\n(second line)");
                t.set(1, 1, "42");
                t
            }),
            Block::Para({
                let mut p = Paragraph::new("Restarted step");
                p.list = ListKind::Numbered;
                p
            }),
            Block::Para({
                let mut p = Paragraph::styled("Figure 1", ParaStyle::Caption);
                p.align = Align::Right;
                p
            }),
            Block::Para({
                let mut p = Paragraph::new("Justified body text.");
                p.align = Align::Justify;
                p
            }),
        ];

        let bytes = export_odt(&doc);
        assert_eq!(detect_kind(&bytes).unwrap(), ImportKind::Odt);
        assert_odf_package(&bytes, "application/vnd.oasis.opendocument.text");
        let content = part(&bytes, "content.xml");
        assert!(content.contains("<text:h "), "{content}");
        assert!(content.contains("text:outline-level=\"1\""), "{content}");
        assert!(content.contains("<text:tab/>"), "{content}");
        assert!(content.contains("<text:line-break/>"), "{content}");
        assert!(content.contains("<table:table-header-rows>"), "{content}");
        // Bullet group + numbered group + restarted numbered
        // group: two deduplicated list styles, and four list
        // elements (the bullet group nests one level).
        assert_eq!(content.matches("<text:list-style ").count(), 2, "{content}");
        assert_eq!(content.matches("<text:list ").count(), 4, "{content}");
        let styles = part(&bytes, "styles.xml");
        assert!(styles.contains("Heading_20_1"), "{styles}");
        assert!(styles.contains("Quotations"), "{styles}");

        let (back, report) = import_odt_bytes(&bytes).expect("reimport odt");
        assert_eq!(report.title.as_deref(), Some("Quarterly <Report> & Notes"));
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back.blocks.len(), doc.blocks.len());
        assert_eq!(back.plain_text(), doc.plain_text());

        let Block::Para(title) = &back.blocks[0] else {
            panic!("title block");
        };
        assert_eq!(title.style, ParaStyle::Title);
        assert_eq!(title.text(), "Quarterly Report");

        let Block::Para(body) = &back.blocks[1] else {
            panic!("body block");
        };
        assert_eq!(
            body.text(),
            "Revenue grew 12% — see notes.\tDetails\nsecond line struck"
        );
        assert!(body.runs.iter().any(|r| r.text == "12%" && r.style.bold));
        let styled = body
            .runs
            .iter()
            .find(|r| r.text.contains("see notes"))
            .unwrap();
        assert!(styled.style.italic && styled.style.underline);
        assert_eq!(styled.style.color, Some(0xC00000));
        assert_eq!(styled.style.size_pt, 10.0);
        assert!(body.runs.last().unwrap().style.strike);
        // A run with no colour of its own stays colourless.
        assert_eq!(body.runs[0].style.color, None);

        for (idx, style) in [
            (2, ParaStyle::Heading1),
            (3, ParaStyle::Heading2),
            (4, ParaStyle::Heading3),
        ] {
            let Block::Para(heading) = &back.blocks[idx] else {
                panic!("heading block {idx}");
            };
            assert_eq!(heading.style, style);
        }
        // Heading runs export at the paragraph style's size
        // and boldness (the model run itself is default 11pt),
        // so they do not render at body size in LibreOffice.
        let Block::Para(heading) = &back.blocks[2] else {
            panic!("heading block");
        };
        assert!(heading.runs[0].style.bold);
        assert_eq!(heading.runs[0].style.size_pt, 17.0);

        let lists: Vec<(ListKind, u8)> = back.blocks[5..9]
            .iter()
            .map(|b| match b {
                Block::Para(p) => (p.list, p.level),
                _ => panic!("list block"),
            })
            .collect();
        assert_eq!(
            lists,
            [
                (ListKind::Bullet, 0),
                (ListKind::Bullet, 1),
                (ListKind::Numbered, 0),
                (ListKind::Numbered, 0),
            ]
        );

        let Block::Para(quote) = &back.blocks[9] else {
            panic!("quote block");
        };
        assert_eq!(quote.style, ParaStyle::Quote);
        assert_eq!(quote.align, Align::Center);
        assert_eq!(quote.space_after_pt, 12.0);

        let Block::Table(table) = &back.blocks[10] else {
            panic!("table block");
        };
        assert!(table.header_row);
        assert_eq!(table.get(0, 0), Some("Region"));
        assert_eq!(table.get(1, 0), Some("North\n(second line)"));
        assert_eq!(table.get(1, 1), Some("42"));
        assert!(table.col_weights[0] > table.col_weights[1] * 1.9);

        let Block::Para(restarted) = &back.blocks[11] else {
            panic!("restarted block");
        };
        assert_eq!(restarted.list, ListKind::Numbered);

        let Block::Para(caption) = &back.blocks[12] else {
            panic!("caption block");
        };
        assert_eq!(caption.style, ParaStyle::Caption);
        assert_eq!(caption.align, Align::Right);

        let Block::Para(justified) = &back.blocks[13] else {
            panic!("justified block");
        };
        assert_eq!(justified.align, Align::Justify);
    }

    #[test]
    fn odt_empty_document_escaping_and_whitespace() {
        let mut doc = Document::new("Empty");
        doc.blocks.clear();
        let bytes = export_odt(&doc);
        assert_odf_package(&bytes, "application/vnd.oasis.opendocument.text");
        let (back, _) = import_odt_bytes(&bytes).expect("reimport empty");
        assert_eq!(back.blocks.len(), 1);

        // Leading/trailing/repeated spaces survive via text:s;
        // XML-illegal controls are stripped.
        let doc = Document::from_plain_text(
            "Escapes",
            "  a < b & c > d  \"quoted\" \u{1}bell\n\tindented",
        );
        let bytes = export_odt(&doc);
        let content = part(&bytes, "content.xml");
        assert!(content.contains("a &lt; b &amp; c &gt; d"), "{content}");
        assert!(content.contains("<text:s text:c=\"2\"/>"), "{content}");
        assert!(!content.contains('\u{1}'), "control char stripped");
        let (back, _) = import_odt_bytes(&bytes).expect("reimport escapes");
        assert_eq!(
            back.plain_text(),
            "  a < b & c > d  \"quoted\" bell\n\tindented"
        );
    }

    #[test]
    fn odt_list_level_jumps_and_mixed_levels() {
        let mut doc = Document::new("Lists");
        let item = |text: &str, list: ListKind, level: u8| {
            let mut p = Paragraph::new(text);
            p.list = list;
            p.level = level;
            Block::Para(p)
        };
        doc.blocks = vec![
            // Group starting above level 0, then a jump back.
            item("deep first", ListKind::Bullet, 2),
            item("shallow", ListKind::Bullet, 0),
            // Numbered parent with bullet children in one list.
            item("parent", ListKind::Numbered, 0),
            item("child", ListKind::Bullet, 1),
            item("parent two", ListKind::Numbered, 0),
        ];
        let bytes = export_odt(&doc);
        let (back, report) = import_odt_bytes(&bytes).expect("reimport lists");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let lists: Vec<(String, ListKind, u8)> = back
            .blocks
            .iter()
            .map(|b| match b {
                Block::Para(p) => (p.text(), p.list, p.level),
                _ => panic!("list block"),
            })
            .collect();
        assert_eq!(
            lists,
            [
                ("deep first".to_string(), ListKind::Bullet, 2),
                ("shallow".to_string(), ListKind::Bullet, 0),
                ("parent".to_string(), ListKind::Numbered, 0),
                ("child".to_string(), ListKind::Bullet, 1),
                ("parent two".to_string(), ListKind::Numbered, 0),
            ]
        );
    }

    /// Writes a rich `.odt` fixture for external validation
    /// (e.g. LibreOffice headless conversion) when
    /// `CRABBY_ODT_FIXTURE` names a path; a no-op otherwise.
    #[test]
    fn odt_fixture_for_external_validation() {
        let Ok(path) = std::env::var("CRABBY_ODT_FIXTURE") else {
            return;
        };
        std::fs::write(path, export_odt(&Document::demo())).expect("write odt fixture");
    }

    /// Writes a rich `.odp` fixture for external validation
    /// (e.g. LibreOffice headless conversion) when
    /// `CRABBY_ODP_FIXTURE` names a path; a no-op otherwise.
    #[test]
    fn odp_fixture_for_external_validation() {
        use crate::slides::{Shape, ShapeKind};
        let Ok(path) = std::env::var("CRABBY_ODP_FIXTURE") else {
            return;
        };
        let mut deck = Deck::demo();
        // Line + arrow + triangle on the content slide so the
        // fixture exercises every shape kind.
        let mut line = Shape::shape(900, ShapeKind::Line, 90.0, 600.0, 360.0, 60.0, 0x000000);
        line.fill = None;
        line.stroke = Some(0xC00000);
        line.stroke_w = 3.0;
        deck.slides[1].shapes.push(line);
        deck.slides[1].shapes.push(Shape::shape(
            901,
            ShapeKind::Arrow,
            560.0,
            600.0,
            300.0,
            56.0,
            0x0E7C86,
        ));
        deck.slides[1].shapes.push(Shape::shape(
            902,
            ShapeKind::Triangle,
            950.0,
            590.0,
            120.0,
            80.0,
            0xE8A33D,
        ));
        std::fs::write(path, export_odp(&deck)).expect("write odp fixture");
    }

    /// Writes a rich `.ods` fixture for external validation
    /// (e.g. LibreOffice headless conversion) when
    /// `CRABBY_ODS_FIXTURE` names a path; a no-op otherwise.
    #[test]
    fn ods_fixture_for_external_validation() {
        let Ok(path) = std::env::var("CRABBY_ODS_FIXTURE") else {
            return;
        };
        let mut sheet = Sheet::demo();
        sheet.set(CellAddr::new(0, 12), "Merged fixture title");
        assert!(sheet.merge_cells(CellAddr::new(0, 12), CellAddr::new(3, 12)));
        let bytes = export_ods(&[sheet], 0);
        std::fs::write(path, bytes).expect("write ods fixture");
    }

    #[test]
    fn freeze_and_filter_round_trip_xlsx_and_ods() {
        use crate::import::import_ods_bytes;
        use crate::sheet::AutoFilter;
        let mut sheet = Sheet::new("Data");
        for (addr, v) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("A2", "North"),
            ("B2", "10"),
            ("A3", "South"),
            ("B3", "20"),
            ("B4", "30"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), v);
        }
        sheet.set_freeze(1, 1);
        assert!(sheet.set_filter(AutoFilter {
            lo: CellAddr::parse("A1").unwrap(),
            hi: CellAddr::parse("B4").unwrap(),
            criteria: std::collections::BTreeMap::new(),
        }));
        assert!(sheet.set_filter_criterion(0, vec!["North".into()], true));

        let bytes = export_xlsx(std::slice::from_ref(&sheet), 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(xml.contains("<pane xSplit=\"1\" ySplit=\"1\""), "{xml}");
        assert!(xml.contains("state=\"frozen\""), "{xml}");
        assert!(xml.contains("<autoFilter ref=\"A1:B4\">"), "{xml}");
        assert!(
            xml.contains("<filterColumn colId=\"0\"><filters blank=\"1\"><filter val=\"North\"/>"),
            "{xml}"
        );
        assert!(xml.contains("hidden=\"1\""), "South row hidden: {xml}");
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport xlsx filter");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back[0].freeze, (1, 1));
        assert_eq!(back[0].filter, sheet.filter);
        assert_eq!(back[0].filter_counts(), (2, 3));

        let bytes = export_ods(std::slice::from_ref(&sheet), 0);
        let content = part(&bytes, "content.xml");
        assert!(content.contains("<table:database-ranges>"), "{content}");
        assert!(
            content.contains("table:target-range-address=\"Data.A1:Data.B4\""),
            "{content}"
        );
        assert!(content.contains("table:operator=\"empty\""), "{content}");
        let (back, report) = import_ods_bytes(&bytes).expect("reimport ods filter");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back[0].filter, sheet.filter);
        assert_eq!(back[0].filter_counts(), (2, 3));
        // ODS freeze round-trips through settings.xml split
        // config (Leap-17).
        let settings = part(&bytes, "settings.xml");
        assert!(
            settings.contains("HorizontalSplitMode") && settings.contains(">2<"),
            "{settings}"
        );
        assert_eq!(back[0].freeze, (1, 1));
    }

    #[test]
    fn custom_filter_round_trip_xlsx_and_ods() {
        use crate::import::import_ods_bytes;
        use crate::sheet::AutoFilter;
        let mut sheet = Sheet::new("Data");
        for (addr, v) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("A2", "North"),
            ("B2", "10"),
            ("A3", "South"),
            ("B3", "20"),
            ("A4", "Northwest"),
            ("B4", "30"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), v);
        }
        sheet.set_freeze(0, 1);
        assert!(sheet.set_filter(AutoFilter {
            lo: CellAddr::parse("A1").unwrap(),
            hi: CellAddr::parse("B4").unwrap(),
            criteria: std::collections::BTreeMap::new(),
        }));
        assert!(sheet.set_filter_column_text(0, "contains:north"));
        assert!(sheet.set_filter_column_text(1, ">=20 and <=30"));
        assert_eq!(sheet.filter_counts(), (1, 3), "Northwest/30 only");

        let bytes = export_xlsx(std::slice::from_ref(&sheet), 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(
            xml.contains("<customFilters><customFilter operator=\"equal\" val=\"*north*\"/>"),
            "{xml}"
        );
        assert!(
            xml.contains("<customFilters and=\"1\">")
                && xml.contains("operator=\"greaterThanOrEqual\" val=\"20\"")
                && xml.contains("operator=\"lessThanOrEqual\" val=\"30\""),
            "{xml}"
        );
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport xlsx custom");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back[0].filter, sheet.filter);
        assert_eq!(back[0].filter_counts(), (1, 3));

        let bytes = export_ods(std::slice::from_ref(&sheet), 0);
        let content = part(&bytes, "content.xml");
        assert!(
            content.contains("table:operator=\"match\"")
                && content.contains("table:value=\".*north.*\""),
            "{content}"
        );
        assert!(content.contains("table:operator=\"&gt;=\""), "{content}");
        let (back, report) = import_ods_bytes(&bytes).expect("reimport ods custom");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back[0].filter, sheet.filter);
        assert_eq!(back[0].freeze, (0, 1));
        assert_eq!(back[0].filter_counts(), (1, 3));
    }

    #[test]
    fn top_colour_dynamic_round_trip_xlsx_and_top_ods() {
        use crate::import::import_ods_bytes;
        use crate::sheet::{AutoFilter, CellFormat};
        let mut sheet = Sheet::new("Data");
        for (addr, v) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("C1", "When"),
            ("A2", "North"),
            ("B2", "10"),
            ("C2", "2026-12-18"),
            ("A3", "South"),
            ("B3", "20"),
            ("C3", "2026-12-17"),
            ("A4", "East"),
            ("B4", "40"),
            ("C4", "2026-11-30"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), v);
        }
        let mut fmt = CellFormat::default();
        fmt.fill = Some(0xFF0000);
        sheet.set_format(CellAddr::parse("A2").unwrap(), fmt);
        sheet.set_format(CellAddr::parse("A3").unwrap(), fmt);
        assert!(sheet.set_filter(AutoFilter {
            lo: CellAddr::parse("A1").unwrap(),
            hi: CellAddr::parse("C4").unwrap(),
            criteria: std::collections::BTreeMap::new(),
        }));
        assert!(sheet.set_filter_column_text(0, "colour:FF0000"));
        assert!(sheet.set_filter_column_text(1, "top:2"));
        assert!(sheet.set_filter_column_text(2, "dynamic:this-month@2026-12-18"));
        assert_eq!(
            sheet.filter_counts(),
            (1, 3),
            "South passes all three; North/10 fails top:2; East Nov + no fill"
        );

        let bytes = export_xlsx(std::slice::from_ref(&sheet), 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(
            xml.contains("<top10 top=\"1\" percent=\"0\" val=\"2\"/>"),
            "{xml}"
        );
        assert!(
            xml.contains("<colorFilter dxfId=\"0\" cellColor=\"1\"/>"),
            "{xml}"
        );
        assert!(xml.contains("<dynamicFilter type=\"thisMonth\""), "{xml}");
        let styles = part(&bytes, "xl/styles.xml");
        assert!(styles.contains("<dxfs count=\"1\">"), "{styles}");
        assert!(styles.contains("<bgColor rgb=\"FFFF0000\"/>"), "{styles}");
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport xlsx leap18");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        // Dynamic comes back with Excel bounds instead of a
        // reference day (documented); top/colour are exact.
        let crit = &back[0].filter.as_ref().unwrap().criteria;
        assert_eq!(crit[&0], sheet.filter.as_ref().unwrap().criteria[&0]);
        assert_eq!(crit[&1], sheet.filter.as_ref().unwrap().criteria[&1]);
        let dyn_back = crit[&2].dynamic.unwrap();
        assert_eq!(dyn_back.kind, crate::sheet::DynamicFilterKind::ThisMonth);
        assert!(dyn_back.reference_serial.is_none());
        assert!(dyn_back.val.is_some() && dyn_back.max_val.is_some());
        assert_eq!(back[0].filter_counts(), sheet.filter_counts());

        // ODS carries top values; colour/dynamic have no ODF
        // condition and are omitted, never approximated.
        let bytes = export_ods(std::slice::from_ref(&sheet), 0);
        let content = part(&bytes, "content.xml");
        assert!(
            content.contains("table:operator=\"top values\""),
            "{content}"
        );
        assert!(content.contains("table:value=\"2\""), "{content}");
        let (back, report) = import_ods_bytes(&bytes).expect("reimport ods top");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let crit = &back[0].filter.as_ref().unwrap().criteria;
        assert_eq!(crit.len(), 1, "only the top column survives ODS");
        assert_eq!(crit[&1], sheet.filter.as_ref().unwrap().criteria[&1]);
        assert_eq!(back[0].filter_counts(), (2, 3), "top:2 of 10/20/40");
    }
    #[test]
    fn leap20_conditional_formatting_round_trip_xlsx() {
        use crate::sheet::CfRule;
        let mut sheet = Sheet::new("Data");
        for (addr, v) in [
            ("A1", "10"),
            ("A2", "200"),
            ("A3", "200"),
            ("B1", "done"),
            ("B2", "pending"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), v);
        }
        let a = |x: &str| CellAddr::parse(x).unwrap();
        assert!(sheet.add_cf_rule(
            CfRule::parse(">100 fill:FFC7CE ink:9C0006 bold stop", a("A1"), a("A3")).unwrap()
        ));
        assert!(
            sheet.add_cf_rule(CfRule::parse("duplicate fill:FFEB9C", a("A1"), a("A3")).unwrap())
        );
        assert!(sheet.add_cf_rule(
            CfRule::parse("contains:done fill:C6EFCE ink:006100", a("B1"), a("B2")).unwrap()
        ));
        assert!(sheet.add_cf_rule(CfRule::parse("top:1 fill:DDEBF7", a("A1"), a("A3")).unwrap()));
        assert!(sheet
            .add_cf_rule(CfRule::parse("above-average fill:FFF2CC", a("A1"), a("A3")).unwrap()));
        assert!(sheet
            .add_cf_rule(CfRule::parse("formula:$A1>50 fill:E2EFDA", a("A1"), a("A3")).unwrap()));
        let bytes = export_xlsx(std::slice::from_ref(&sheet), 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(
            xml.contains("<conditionalFormatting sqref=\"A1:A3\">"),
            "{xml}"
        );
        assert!(
            xml.contains("type=\"cellIs\" operator=\"greaterThan\""),
            "{xml}"
        );
        assert!(xml.contains("stopIfTrue=\"1\""), "{xml}");
        assert!(xml.contains("type=\"duplicateValues\""), "{xml}");
        assert!(
            xml.contains("type=\"containsText\" operator=\"containsText\" text=\"done\""),
            "{xml}"
        );
        assert!(xml.contains("type=\"top10\" rank=\"1\""), "{xml}");
        assert!(xml.contains("type=\"aboveAverage\""), "{xml}");
        assert!(xml.contains("type=\"expression\""), "{xml}");
        let styles = part(&bytes, "xl/styles.xml");
        assert!(styles.contains("<dxfs count=\"6\">"), "{styles}");
        assert!(styles.contains("<bgColor rgb=\"FFFFC7CE\"/>"), "{styles}");
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport xlsx cf");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back[0].cf_rules, sheet.cf_rules);
        assert_eq!(back[0].effective_format(a("A2")).fill, Some(0xFFC7CE));
        assert!(back[0].effective_format(a("A2")).bold);
        assert_eq!(back[0].effective_format(a("B1")).fill, Some(0xC6EFCE));
    }

    #[test]
    fn leap21_visual_time_cf_round_trip_xlsx() {
        use crate::sheet::{CfKind, CfRule};
        let mut sheet = Sheet::new("Visual");
        for (addr, v) in [
            ("A1", "0"),
            ("A2", "50"),
            ("A3", "100"),
            ("B1", "2026-12-18"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), v);
        }
        let a = |x: &str| CellAddr::parse(x).unwrap();
        assert!(sheet
            .add_cf_rule(CfRule::parse("scale:F8696B-FFEB84-63BE7B", a("A1"), a("A3")).unwrap()));
        assert!(sheet.add_cf_rule(CfRule::parse("bar:638EC6 hidevalue", a("A1"), a("A3")).unwrap()));
        assert!(
            sheet.add_cf_rule(CfRule::parse("icons:3traffic reverse", a("A1"), a("A3")).unwrap())
        );
        assert!(sheet.add_cf_rule(
            CfRule::parse("time:this-month@2026-12-18 fill:C6EFCE", a("B1"), a("B1")).unwrap()
        ));
        let bytes = export_xlsx(std::slice::from_ref(&sheet), 0);
        let xml = part(&bytes, "xl/worksheets/sheet1.xml");
        for needle in [
            "type=\"colorScale\"",
            "<colorScale><cfvo type=\"min\"/><cfvo type=\"percentile\" val=\"50\"/><cfvo type=\"max\"/>",
            "<color rgb=\"FFF8696B\"/>",
            "type=\"dataBar\"",
            "<dataBar showValue=\"0\">",
            "<color rgb=\"FF638EC6\"/>",
            "type=\"iconSet\"",
            "<iconSet iconSet=\"3TrafficLights1\" reverse=\"1\">",
            "type=\"timePeriod\" timePeriod=\"thisMonth\"",
        ] {
            assert!(xml.contains(needle), "missing {needle}: {xml}");
        }
        let (back, report) = import_xlsx_bytes(&bytes).expect("reimport visual cf");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back[0].cf_rules.len(), 4);
        // Visual kinds round-trip exactly; time period loses
        // its anchor by design (Excel has none to carry).
        assert_eq!(back[0].cf_rules[..3], sheet.cf_rules[..3]);
        assert!(matches!(
            back[0].cf_rules[3].kind,
            CfKind::TimePeriod {
                reference_serial: None,
                ..
            }
        ));
        assert_eq!(back[0].cf_visual(a("A2")).bar.map(|b| b.0), Some(0.5));
        assert!(back[0].effective_format(a("A2")).fill.is_some());
        // Re-anchoring the imported rule makes it evaluate.
        let mut back = back;
        let serial = crate::sheet::unix_to_excel_serial(1_797_609_539, 0).unwrap();
        assert_eq!(back[0].reanchor_time_period_rules(serial), 1);
        assert_eq!(back[0].effective_format(a("B1")).fill, Some(0xC6EFCE));
    }

    #[test]
    fn leap22_xlsx_data_validation_round_trip() {
        use crate::sheet::{CellAddr, DvErrorStyle, DvRule};
        let mut sheet = Sheet::new("Data");
        sheet.set(CellAddr::parse("A1").unwrap(), "5");
        let a1 = CellAddr::parse("A1").unwrap();
        let a3 = CellAddr::parse("A3").unwrap();
        assert!(
            sheet.add_dv_rule(DvRule::parse("whole between 1 10 msg:One_to_ten", a1, a3).unwrap())
        );
        let b1 = CellAddr::parse("B1").unwrap();
        let mut list = DvRule::parse("list:Red,Green,Blue no-blank warn", b1, b1).unwrap();
        list.show_dropdown = false;
        assert!(sheet.add_dv_rule(list));
        let c1 = CellAddr::parse("C1").unwrap();
        assert!(sheet.add_dv_rule(DvRule::parse("date >=2026-01-01", c1, c1).unwrap()));
        let bytes = export_xlsx(std::slice::from_ref(&sheet), 0);
        let (back, _report) = crate::import::import_xlsx_bytes(&bytes).unwrap();
        assert_eq!(back[0].dv_rules.len(), 3, "{:?}", back[0].dv_rules);
        assert_eq!(back[0].dv_rules[0].kind, sheet.dv_rules[0].kind);
        assert_eq!(back[0].dv_rules[0].error_message, "One to ten");
        assert_eq!(back[0].dv_rules[1].kind, sheet.dv_rules[1].kind);
        assert!(!back[0].dv_rules[1].allow_blank);
        assert!(
            !back[0].dv_rules[1].show_dropdown,
            "inverted showDropDown round-trips"
        );
        assert_eq!(back[0].dv_rules[1].error_style, DvErrorStyle::Warning);
        // Date operand came back as an Excel serial formula.
        match &back[0].dv_rules[2].kind {
            crate::sheet::DvKind::Date { formula1, .. } => {
                assert_eq!(formula1, "46023", "2026-01-01 serial");
            }
            other => panic!("expected date rule, got {other:?}"),
        }
    }
    #[test]
    fn leap24_ods_conditional_formatting_round_trip() {
        use crate::import::import_ods_bytes;
        use crate::sheet::{CfKind, CfRule};
        let mut sheet = Sheet::new("Data");
        for (addr, v) in [
            ("A1", "10"),
            ("A2", "200"),
            ("A3", "200"),
            ("B1", "done"),
            ("B2", "pending"),
        ] {
            sheet.set(CellAddr::parse(addr).unwrap(), v);
        }
        let a = |x: &str| CellAddr::parse(x).unwrap();
        for (prompt, lo, hi) in [
            (">100 fill:FFC7CE ink:9C0006 bold", "A1", "A3"),
            ("between 5 50 fill:FFEB9C", "A1", "A3"),
            ("duplicate fill:FFF2CC", "A1", "A3"),
            ("contains:done fill:C6EFCE ink:006100", "B1", "B2"),
            ("top:1 fill:DDEBF7", "A1", "A3"),
            ("above-average fill:E2EFDA", "A1", "A3"),
            ("formula:$A1>50 fill:FCE4D6 italic", "B1", "B2"),
            ("scale:F8696B-FFEB84-63BE7B", "A1", "A3"),
            ("bar:638EC6 hidevalue", "A1", "A3"),
            ("icons:3traffic reverse", "A1", "A3"),
            ("time:this-month@2026-12-18 fill:C6EFCE", "B1", "B1"),
        ] {
            assert!(
                sheet.add_cf_rule(CfRule::parse(prompt, a(lo), a(hi)).unwrap()),
                "{prompt}"
            );
        }
        let bytes = export_ods(std::slice::from_ref(&sheet), 0);
        if let Ok(path) = std::env::var("CRABBY_ODS_CF_FIXTURE") {
            std::fs::write(path, &bytes).expect("write ods cf fixture");
        }
        assert_ods_package(&bytes);
        let xml = part(&bytes, "content.xml");
        for needle in [
            "style:condition=\"cell-content()&gt;100\"",
            "cell-content-is-between(5,50)",
            "is-true-formula([.$A1]&gt;50)",
            "<calcext:conditional-formats>",
            "calcext:value=\"duplicate\"",
            "calcext:value=\"contains-text(&quot;done&quot;)\"",
            "calcext:value=\"top-elements(1)\"",
            "calcext:value=\"above-average\"",
            "<calcext:color-scale>",
            "<calcext:data-bar",
            "<calcext:icon-set",
            "calcext:date=\"this-month\"",
        ] {
            assert!(xml.contains(needle), "missing {needle}: {xml}");
        }
        let (back, report) = import_ods_bytes(&bytes).expect("reimport ods cf");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back[0].cf_rules.len(), sheet.cf_rules.len());
        // Every kind round-trips; the time-period anchor is
        // the one documented loss (no ODF carrier).
        for (got, want) in back[0].cf_rules.iter().zip(&sheet.cf_rules) {
            assert_eq!((got.lo, got.hi), (want.lo, want.hi));
            assert_eq!(got.style, want.style, "{:?}", want.kind);
            if matches!(want.kind, CfKind::TimePeriod { .. }) {
                assert!(matches!(
                    got.kind,
                    CfKind::TimePeriod {
                        reference_serial: None,
                        ..
                    }
                ));
            } else {
                assert_eq!(got.kind, want.kind);
            }
        }
        assert_eq!(back[0].effective_format(a("A2")).fill, Some(0xFFC7CE));
    }

    #[test]
    fn leap24_ods_style_map_only_import() {
        // A producer writing only standard style:map (no
        // calcext block): strip calcext from our export and
        // the cell-is/between/formula rules still import,
        // grouped by the cells carrying them.
        use crate::import::import_ods_bytes;
        use crate::sheet::CfRule;
        let mut sheet = Sheet::new("Data");
        sheet.set(CellAddr::parse("A1").unwrap(), "10");
        sheet.set(CellAddr::parse("A2").unwrap(), "200");
        let a = |x: &str| CellAddr::parse(x).unwrap();
        assert!(sheet.add_cf_rule(
            CfRule::parse(">100 fill:FFC7CE ink:9C0006 bold", a("A1"), a("A2")).unwrap()
        ));
        assert!(sheet
            .add_cf_rule(CfRule::parse("formula:$A1>50 fill:C6EFCE", a("B1"), a("B2")).unwrap()));
        let bytes = export_ods(std::slice::from_ref(&sheet), 0);
        // Rebuild the package with the calcext block removed.
        let entries = crabby_core::list_zip(&bytes).unwrap();
        let mut zip = ZipWriter::new();
        for entry in &entries {
            let data = crabby_core::read_zip_entry(&bytes, entry).unwrap();
            if entry.name == "content.xml" {
                let xml = String::from_utf8(data).unwrap();
                let start = xml.find("<calcext:conditional-formats>").unwrap();
                let end = xml.find("</calcext:conditional-formats>").unwrap()
                    + "</calcext:conditional-formats>".len();
                let stripped = format!("{}{}", &xml[..start], &xml[end..]);
                zip.add_file(&entry.name, stripped.as_bytes(), true);
            } else if entry.name == "mimetype" {
                zip.add_file(&entry.name, &data, false);
            } else {
                zip.add_file(&entry.name, &data, true);
            }
        }
        let (back, report) = import_ods_bytes(&zip.finish()).expect("style:map import");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(back[0].cf_rules, sheet.cf_rules);
    }

    #[test]
    fn leap24_ods_data_validation_round_trip() {
        use crate::import::import_ods_bytes;
        use crate::sheet::{DvErrorStyle, DvKind, DvRule};
        let mut sheet = Sheet::new("Data");
        sheet.set(CellAddr::parse("A1").unwrap(), "5");
        sheet.set(CellAddr::parse("F1").unwrap(), "Red");
        sheet.set(CellAddr::parse("F2").unwrap(), "Green");
        let a = |x: &str| CellAddr::parse(x).unwrap();
        let mut whole =
            DvRule::parse("whole between 1 10 msg:One_to_ten", a("A1"), a("A3")).unwrap();
        whole.error_title = "Bad title".into();
        whole.show_prompt = true;
        whole.prompt_title = "Hint".into();
        whole.prompt_message = "Pick one".into();
        assert!(sheet.add_dv_rule(whole));
        assert!(sheet.add_dv_rule(
            DvRule::parse(
                "list:Red,Green,Blue no-blank warn no-dropdown",
                a("B1"),
                a("B2")
            )
            .unwrap()
        ));
        assert!(sheet.add_dv_rule(DvRule::parse("list:$F$1:$F$2", a("C1"), a("C1")).unwrap()));
        assert!(sheet.add_dv_rule(DvRule::parse("date >=2026-01-01", a("D1"), a("D1")).unwrap()));
        assert!(
            sheet.add_dv_rule(DvRule::parse("time between 09:00 17:00", a("E1"), a("E1")).unwrap())
        );
        assert!(sheet.add_dv_rule(DvRule::parse("textlen <=20", a("G1"), a("G1")).unwrap()));
        assert!(sheet.add_dv_rule(DvRule::parse("decimal >0.5 info", a("H1"), a("H1")).unwrap()));
        assert!(sheet.add_dv_rule(DvRule::parse("custom:$A1>0", a("I1"), a("I3")).unwrap()));
        let bytes = export_ods(std::slice::from_ref(&sheet), 0);
        if let Ok(path) = std::env::var("CRABBY_ODS_DV_FIXTURE") {
            std::fs::write(path, &bytes).expect("write ods dv fixture");
        }
        assert_ods_package(&bytes);
        let xml = part(&bytes, "content.xml");
        for needle in [
            "<table:content-validations>",
            "of:cell-content-is-whole-number() and cell-content-is-between(1,10)",
            "of:cell-content-is-in-list(&quot;Red&quot;;&quot;Green&quot;;&quot;Blue&quot;)",
            "table:display-list=\"no\"",
            "of:cell-content-is-in-list([.$F$1:.$F$2])",
            "of:cell-content-is-date() and cell-content()&gt;=2026-1-1",
            "of:cell-content-is-time() and cell-content-is-between(9:0,17:0)",
            "of:cell-content-text-length()&lt;=20",
            "of:is-true-formula([.$A1]&gt;0)",
            "table:content-validation-name=\"val1\"",
            "<table:error-message table:message-type=\"stop\"",
            "<table:help-message",
        ] {
            assert!(xml.contains(needle), "missing {needle}: {xml}");
        }
        let (back, report) = import_ods_bytes(&bytes).expect("reimport ods dv");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(
            back[0].dv_rules.len(),
            sheet.dv_rules.len(),
            "{:?}",
            back[0].dv_rules
        );
        for (got, want) in back[0].dv_rules.iter().zip(&sheet.dv_rules) {
            assert_eq!((got.lo, got.hi), (want.lo, want.hi), "{:?}", want.kind);
            assert_eq!(got.kind, want.kind);
            assert_eq!(got.allow_blank, want.allow_blank);
            assert_eq!(got.show_dropdown, want.show_dropdown);
            assert_eq!(got.error_style, want.error_style);
            assert_eq!(got.error_title, want.error_title);
            assert_eq!(got.error_message, want.error_message);
            assert_eq!(got.show_prompt, want.show_prompt);
            assert_eq!(got.prompt_title, want.prompt_title);
            assert_eq!(got.prompt_message, want.prompt_message);
        }
        assert_eq!(back[0].dv_rules[1].error_style, DvErrorStyle::Warning);
        assert!(matches!(back[0].dv_rules[2].kind, DvKind::ListRange { .. }));
    }
}
