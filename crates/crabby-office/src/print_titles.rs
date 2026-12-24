//! Print titles (Leap-42): recorded repeat rows/columns,
//! print area and page setup (margins, orientation,
//! scaling, header/footer) with a page-setup audit and a
//! print-preview page plan, shared by the Sheets panel,
//! the `--print-titles` CLI and the `sheets_print_titles`
//! / `_record` agent verbs.
//!
//! Honest scope: recorded page model over stated sheet
//! dimensions. No sheet is read, no page is rendered and
//! nothing is printed; rows/columns per page are a stated
//! estimate from paper, orientation, scale and margins.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("{what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}
pub const PRINT_TITLES_FILE: &str = "print-titles.txt";

pub const ORIENTATIONS: [&str; 2] = ["portrait", "landscape"];
pub const PAPERS: [&str; 4] = ["a4", "letter", "legal", "a3"];

fn parse_range(text: &str, what: &str) -> Result<Option<(u64, u64)>, String> {
    let text = text.trim();
    if text == "-" || text.is_empty() {
        return Ok(None);
    }
    let (a, b) = text
        .split_once(':')
        .ok_or_else(|| format!("print titles {what} {text:?} wants first:last or -"))?;
    let first = num(a, &format!("print titles {what} first"))?;
    let last = num(b, &format!("print titles {what} last"))?;
    if first == 0 || last < first {
        return Err(format!(
            "print titles {what} {text:?} is backwards or zero-based; refusing"
        ));
    }
    if last > 1_000_000 {
        return Err(format!(
            "print titles {what} {text:?} over 1000000; refusing"
        ));
    }
    Ok(Some((first, last)))
}
fn col_index(text: &str) -> Result<u64, String> {
    let text = text.trim().to_ascii_uppercase();
    if text.is_empty() || text.len() > 3 || !text.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(format!(
            "print titles column {text:?} wants letters A..ZZZ; refusing"
        ));
    }
    let mut n = 0u64;
    for c in text.chars() {
        n = n * 26 + (c as u64 - 'A' as u64 + 1);
    }
    Ok(n)
}
fn parse_cols(text: &str) -> Result<Option<(u64, u64)>, String> {
    let text = text.trim();
    if text == "-" || text.is_empty() {
        return Ok(None);
    }
    let (a, b) = text
        .split_once(':')
        .ok_or_else(|| format!("print titles repeat columns {text:?} wants A:B or -"))?;
    let (first, last) = (col_index(a)?, col_index(b)?);
    if last < first {
        return Err(format!(
            "print titles repeat columns {text:?} is backwards; refusing"
        ));
    }
    Ok(Some((first, last)))
}
fn parse_area(text: &str) -> Result<Option<(u64, u64, u64, u64)>, String> {
    let text = text.trim();
    if text == "-" || text.is_empty() {
        return Ok(None);
    }
    let (a, b) = text
        .split_once(':')
        .ok_or_else(|| format!("print area {text:?} wants A1:F40 or -"))?;
    let cell = |s: &str| -> Result<(u64, u64), String> {
        let s = s.trim().to_ascii_uppercase();
        let split = s
            .find(|c: char| c.is_ascii_digit())
            .ok_or_else(|| format!("print area cell {s:?} wants like F40"))?;
        let row: u64 = s[split..]
            .parse()
            .map_err(|_| format!("print area cell {s:?} row is malformed"))?;
        if row == 0 || row > 1_000_000 {
            return Err(format!("print area cell {s:?} row out of bounds; refusing"));
        }
        Ok((col_index(&s[..split])?, row))
    };
    let (c1, r1) = cell(a)?;
    let (c2, r2) = cell(b)?;
    if c2 < c1 || r2 < r1 {
        return Err(format!("print area {text:?} is backwards; refusing"));
    }
    Ok(Some((c1, r1, c2, r2)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrintTitlesBook {
    pub workbook: String,
    pub sheet: String,
    pub repeat_rows: Option<(u64, u64)>,
    pub repeat_cols: Option<(u64, u64)>,
    pub print_area: Option<(u64, u64, u64, u64)>,
    pub orientation: String,
    pub paper: String,
    pub scale_pct: u64,
    pub margin_mm: u64,
    pub header: String,
    pub footer: String,
    pub total_rows: u64,
    pub total_cols: u64,
}
impl Default for PrintTitlesBook {
    fn default() -> Self {
        PrintTitlesBook {
            workbook: "workbook".into(),
            sheet: "Sheet1".into(),
            repeat_rows: None,
            repeat_cols: None,
            print_area: None,
            orientation: "portrait".into(),
            paper: "a4".into(),
            scale_pct: 100,
            margin_mm: 15,
            header: String::new(),
            footer: String::new(),
            total_rows: 100,
            total_cols: 10,
        }
    }
}
impl PrintTitlesBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.workbook, "print titles workbook", 120)?;
        valid_text(&self.sheet, "print titles sheet", 80)?;
        if !ORIENTATIONS.contains(&self.orientation.as_str()) {
            return Err(format!(
                "print titles orientation {:?} wants portrait|landscape; refusing",
                self.orientation
            ));
        }
        if !PAPERS.contains(&self.paper.as_str()) {
            return Err(format!(
                "print titles paper {:?} wants {}; refusing",
                self.paper,
                PAPERS.join("|")
            ));
        }
        if !(10..=400).contains(&self.scale_pct) {
            return Err(format!(
                "print titles scale {}% outside 10..400; refusing, not clamping",
                self.scale_pct
            ));
        }
        if self.margin_mm > 50 {
            return Err(format!(
                "print titles margin {}mm over 50; refusing, not clamping",
                self.margin_mm
            ));
        }
        if !self.header.is_empty() {
            valid_text(&self.header, "print titles header", 120)?;
        }
        if !self.footer.is_empty() {
            valid_text(&self.footer, "print titles footer", 120)?;
        }
        if self.total_rows == 0
            || self.total_rows > 1_000_000
            || self.total_cols == 0
            || self.total_cols > 16_384
        {
            return Err("print titles sheet dimensions out of bounds; refusing".into());
        }
        if let Some((_, last)) = self.repeat_rows {
            if last > self.total_rows {
                return Err(format!(
                    "print titles repeat rows end {last} past {} recorded rows; refusing",
                    self.total_rows
                ));
            }
        }
        if let Some((_, last)) = self.repeat_cols {
            if last > self.total_cols {
                return Err(format!(
                    "print titles repeat columns end past {} recorded columns; refusing",
                    self.total_cols
                ));
            }
        }
        if let Some((_, _, c2, r2)) = self.print_area {
            if r2 > self.total_rows || c2 > self.total_cols {
                return Err(
                    "print area extends past the recorded sheet dimensions; refusing".into(),
                );
            }
        }
        Ok(())
    }
    /// Titles spec: `sheet|repeat-rows|repeat-cols|print-area`
    /// (ranges like 1:2, A:B, A1:F40, or -). Setup spec:
    /// `orientation|paper|scale|margin-mm|header|footer|total-rows|total-cols`.
    pub fn parse_spec(
        workbook: &str,
        titles: &str,
        setup: &str,
    ) -> Result<PrintTitlesBook, String> {
        let mut book = PrintTitlesBook {
            workbook: workbook.trim().into(),
            ..PrintTitlesBook::default()
        };
        if !setup.trim().is_empty() {
            let p: Vec<&str> = setup.split('|').collect();
            if p.len() != 8 {
                return Err(format!("print setup spec {setup:?} wants orientation|paper|scale|margin-mm|header|footer|total-rows|total-cols"));
            }
            book.orientation = p[0].trim().into();
            book.paper = p[1].trim().into();
            book.scale_pct = num(p[2], "print titles scale")?;
            book.margin_mm = num(p[3], "print titles margin")?;
            book.header = p[4].trim().into();
            book.footer = p[5].trim().into();
            book.total_rows = num(p[6], "print titles total rows")?;
            book.total_cols = num(p[7], "print titles total cols")?;
        }
        if !titles.trim().is_empty() {
            let p: Vec<&str> = titles.split('|').collect();
            if p.len() != 4 {
                return Err(format!(
                    "print titles spec {titles:?} wants sheet|repeat-rows|repeat-cols|print-area"
                ));
            }
            book.sheet = p[0].trim().into();
            book.repeat_rows = parse_range(p[1], "repeat rows")?;
            book.repeat_cols = parse_cols(p[2])?;
            book.print_area = parse_area(p[3])?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one field change: `field=value` with field
    /// repeat-rows|repeat-cols|print-area|orientation|paper|
    /// scale|margin|header|footer.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let (field, value) = spec
            .split_once('=')
            .ok_or_else(|| format!("print titles record {spec:?} wants field=value"))?;
        let mut next = self.clone();
        match field.trim() {
            "repeat-rows" => next.repeat_rows = parse_range(value, "repeat rows")?,
            "repeat-cols" => next.repeat_cols = parse_cols(value)?,
            "print-area" => next.print_area = parse_area(value)?,
            "orientation" => next.orientation = value.trim().into(),
            "paper" => next.paper = value.trim().into(),
            "scale" => next.scale_pct = num(value, "print titles scale")?,
            "margin" => next.margin_mm = num(value, "print titles margin")?,
            "header" => next.header = value.trim().into(),
            "footer" => next.footer = value.trim().into(),
            other => {
                return Err(format!(
                    "print titles field {other:?} is not recordable; refusing"
                ))
            }
        }
        next.validate()?;
        *self = next;
        Ok(vec![
            format!(
                "Recorded print setup {} for sheet {:?}.",
                spec.trim(),
                self.sheet
            ),
            "Page model only: nothing was rendered or printed.".into(),
        ])
    }
    fn printable(&self) -> (u64, u64) {
        // Stated estimate: base rows/cols per page by paper
        // and orientation at 100% / 15mm, scaled linearly.
        let (rows, cols) = match (self.paper.as_str(), self.orientation.as_str()) {
            ("a3", "landscape") => (42, 14),
            ("a3", _) => (60, 10),
            ("legal", "landscape") => (30, 14),
            ("legal", _) => (48, 9),
            ("letter", "landscape") => (32, 12),
            ("letter", _) => (46, 8),
            (_, "landscape") => (32, 12),
            _ => (46, 8),
        };
        let scale = self.scale_pct.max(1);
        let margin_factor = if self.margin_mm >= 25 { 9 } else { 10 };
        let rows = (rows * 100 / scale * margin_factor / 10).max(1);
        let cols = (cols * 100 / scale * margin_factor / 10).max(1);
        (rows, cols)
    }
    pub fn page_plan(&self) -> Vec<String> {
        let (rows_pp, cols_pp) = self.printable();
        let repeat_r = self.repeat_rows.map(|(a, b)| b - a + 1).unwrap_or(0);
        let repeat_c = self.repeat_cols.map(|(a, b)| b - a + 1).unwrap_or(0);
        let (area_rows, area_cols) = match self.print_area {
            Some((c1, r1, c2, r2)) => (r2 - r1 + 1, c2 - c1 + 1),
            None => (self.total_rows, self.total_cols),
        };
        let body_rows = rows_pp.saturating_sub(repeat_r).max(1);
        let body_cols = cols_pp.saturating_sub(repeat_c).max(1);
        let pages_down = area_rows.div_ceil(body_rows);
        let pages_across = area_cols.div_ceil(body_cols);
        vec![
            format!("Print preview plan for {:?} sheet {:?}: {} {} at {}%, {}mm margins", self.workbook, self.sheet, self.paper, self.orientation, self.scale_pct, self.margin_mm),
            format!("  repeat rows {}, repeat columns {}, print area {}",
                self.repeat_rows.map(|(a, b)| format!("{a}:{b}")).unwrap_or_else(|| "none".into()),
                self.repeat_cols.map(|(a, b)| format!("cols {a}:{b}")).unwrap_or_else(|| "none".into()),
                self.print_area.map(|(c1, r1, c2, r2)| format!("cols {c1}:{c2} rows {r1}:{r2}")).unwrap_or_else(|| "whole recorded sheet".into())),
            format!("  estimate {rows_pp} row(s) x {cols_pp} column(s) per page; {} page(s) down x {} across = {} page(s)",
                pages_down, pages_across, pages_down * pages_across),
            "Preview plan only: no page was rendered and nothing was printed.".into(),
        ]
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.repeat_rows.is_none() && self.total_rows > self.printable().0 {
            lines.push(
                "no-repeat-rows: sheet spans multiple pages with no repeated title rows".into(),
            );
        }
        if self.repeat_cols.is_none() && self.total_cols > self.printable().1 {
            lines.push(
                "no-repeat-cols: sheet spans pages across with no repeated title columns".into(),
            );
        }
        if self.scale_pct < 50 {
            lines.push(format!(
                "scaling: {}% is under 50%, text may be unreadable in print",
                self.scale_pct
            ));
        }
        if self.margin_mm > 25 {
            lines.push(format!(
                "margins: {}mm margins waste over a quarter of the page width",
                self.margin_mm
            ));
        }
        if self.header.is_empty() && self.footer.is_empty() {
            lines
                .push("header-footer: no header or footer recorded for page identification".into());
        }
        if self.orientation == "portrait" && self.total_cols > self.total_rows {
            lines.push("orientation: portrait for a wider-than-tall sheet; landscape would halve page count".into());
        }
        if lines.is_empty() {
            lines.push("Page setup audit clean: titles repeat, scaling and margins sane, header/footer set.".into());
        }
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "print titles: {:?} sheet {:?}, {} {}, {}%, repeat rows {}, repeat cols {}",
            self.workbook,
            self.sheet,
            self.paper,
            self.orientation,
            self.scale_pct,
            self.repeat_rows
                .map(|(a, b)| format!("{a}:{b}"))
                .unwrap_or_else(|| "none".into()),
            self.repeat_cols
                .map(|(a, b)| format!("{a}:{b}"))
                .unwrap_or_else(|| "none".into())
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(self.page_plan().into_iter().take(max));
        lines.extend(self.findings().into_iter().take(max));
        lines.push("Recorded page model only: no sheet was read and nothing was printed.".into());
        lines
    }
    pub fn demo() -> PrintTitlesBook {
        PrintTitlesBook::parse_spec(
            "Budget 2026",
            "Sales|1:2|A:A|A1:F120",
            "landscape|a4|85|12|Budget 2026|Page|120|6",
        )
        .expect("demo print titles book is valid")
    }
    pub fn encode(&self) -> String {
        let range = |r: Option<(u64, u64)>| {
            r.map(|(a, b)| format!("{a}:{b}"))
                .unwrap_or_else(|| "-".into())
        };
        format!(
            "crabby-office-print-titles v1\nbook: {}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            esc(&self.workbook),
            esc(&self.sheet),
            range(self.repeat_rows),
            range(self.repeat_cols),
            self.print_area
                .map(|(c1, r1, c2, r2)| format!("{c1},{r1},{c2},{r2}"))
                .unwrap_or_else(|| "-".into()),
            self.orientation,
            self.paper,
            self.scale_pct,
            self.margin_mm,
            esc(&self.header),
            esc(&self.footer),
            self.total_rows,
            self.total_cols
        )
    }
    pub fn decode(text: &str) -> Result<PrintTitlesBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-print-titles v1") {
            return Err("print titles file has an unknown header".into());
        }
        let line = lines.next().ok_or("print titles file has no book record")?;
        if lines.next().is_some() {
            return Err("print titles file has extra records".into());
        }
        let rest = line
            .strip_prefix("book: ")
            .ok_or("print titles book record is malformed")?;
        let p: Vec<&str> = rest.split('|').collect();
        if p.len() != 13 {
            return Err(format!("print titles record {line:?} is malformed"));
        }
        let range = |s: &str| -> Result<Option<(u64, u64)>, String> {
            if s == "-" {
                return Ok(None);
            }
            let (a, b) = s.split_once(':').ok_or("print titles range is malformed")?;
            Ok(Some((
                a.parse()
                    .map_err(|_| "print titles range is malformed".to_string())?,
                b.parse()
                    .map_err(|_| "print titles range is malformed".to_string())?,
            )))
        };
        let area = if p[4] == "-" {
            None
        } else {
            let v: Vec<u64> = p[4]
                .split(',')
                .map(|x| x.parse().map_err(|_| "print area is malformed".to_string()))
                .collect::<Result<_, _>>()?;
            if v.len() != 4 {
                return Err("print area is malformed".into());
            }
            Some((v[0], v[1], v[2], v[3]))
        };
        let book = PrintTitlesBook {
            workbook: unesc(p[0])?,
            sheet: unesc(p[1])?,
            repeat_rows: range(p[2])?,
            repeat_cols: range(p[3])?,
            print_area: area,
            orientation: p[5].into(),
            paper: p[6].into(),
            scale_pct: p[7]
                .parse()
                .map_err(|_| "print titles scale is malformed".to_string())?,
            margin_mm: p[8]
                .parse()
                .map_err(|_| "print titles margin is malformed".to_string())?,
            header: unesc(p[9])?,
            footer: unesc(p[10])?,
            total_rows: p[11]
                .parse()
                .map_err(|_| "print titles rows malformed".to_string())?,
            total_cols: p[12]
                .parse()
                .map_err(|_| "print titles cols malformed".to_string())?,
        };
        book.validate()?;
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of print-titles file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in print-titles file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in print-titles file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "print-titles file is not UTF-8".to_string())
}
pub fn print_titles_path(dir: &Path) -> PathBuf {
    dir.join(PRINT_TITLES_FILE)
}
pub fn load_print_titles(dir: &Path) -> Result<Option<PrintTitlesBook>, String> {
    let path = print_titles_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "print-titles {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("print-titles file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("print-titles file {} is not UTF-8", path.display()))?;
    PrintTitlesBook::decode(&text).map(Some)
}
pub fn save_print_titles(dir: &Path, book: &PrintTitlesBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = print_titles_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "print-titles {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".print-titles.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn print_plan_and_audit() {
        let book = PrintTitlesBook::demo();
        let plan = book.page_plan().join("\n");
        assert!(plan.contains("repeat rows 1:2"), "{plan}");
        assert!(plan.contains("page(s) down"), "{plan}");
        assert!(plan.contains("nothing was printed"), "{plan}");
        let bare =
            PrintTitlesBook::parse_spec("W", "S|-|-|-", "portrait|a4|40|30|||200|12").unwrap();
        let f = bare.findings().join("\n");
        assert!(f.contains("no-repeat-rows"), "{f}");
        assert!(f.contains("scaling:"), "{f}");
        assert!(f.contains("margins:"), "{f}");
    }
    #[test]
    fn print_bounds_refuse_not_clamp() {
        assert!(
            PrintTitlesBook::parse_spec("W", "S|3:1|A:A|-", "").is_err(),
            "backwards rows"
        );
        assert!(
            PrintTitlesBook::parse_spec("W", "S|1:2|B:A|-", "").is_err(),
            "backwards cols"
        );
        assert!(
            PrintTitlesBook::parse_spec("W", "S|1:2|A:A|A1:Z9", "portrait|a4|100|15|||10|6")
                .is_err(),
            "area past sheet"
        );
        assert!(PrintTitlesBook::parse_spec("W", "", "sideways|a4|100|15|||10|6").is_err());
        assert!(
            PrintTitlesBook::parse_spec("W", "", "portrait|a4|5|15|||10|6").is_err(),
            "scale floor"
        );
        let mut book = PrintTitlesBook::demo();
        book.apply_record("scale=70").unwrap();
        assert_eq!(book.scale_pct, 70);
        assert!(book.apply_record("scale=999").is_err());
        assert_eq!(book.scale_pct, 70, "refused record leaves book unchanged");
        assert!(book.apply_record("bogus=1").is_err());
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = PrintTitlesBook::demo();
        assert_eq!(PrintTitlesBook::decode(&book.encode()).unwrap(), book);
        assert!(PrintTitlesBook::decode("nope\n").is_err());
        assert!(PrintTitlesBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-print-titles-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_print_titles(&dir).unwrap(), None);
        save_print_titles(&dir, &book).unwrap();
        assert_eq!(load_print_titles(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(print_titles_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(print_titles_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, print_titles_path(&dir)).unwrap();
            assert!(load_print_titles(&dir).is_err());
            assert!(save_print_titles(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
