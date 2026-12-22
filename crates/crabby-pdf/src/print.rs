//! Print settings model (dialog state + validation + page
//! expansion + full job planning: odd/even subsets, reverse
//! order, collated copies, booklet imposition and N-up layout).
//! Honest scope: this models and validates print setup and can
//! render pages to images at print scale; it does not yet talk
//! to an OS print spooler (Windows GDI / CUPS / macOS print are
//! a later platform slice).

/// Most pages one print selection may expand to. Matches
/// the scan layer's page cap: a forged/huge `page_count`
/// must not materialise an unbounded page list (it
/// capacity-overflow panicked at `usize::MAX`).
pub const MAX_PRINT_PAGES: usize = 100_000;
/// Most sheet sides one materialised job plan may hold
/// (pages x copies, after imposition). Sheet *counting*
/// stays arithmetic and uncapped; building the plan past
/// this is refused, and `validate` says so.
pub const MAX_JOB_SIDES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaperSize {
    Letter,
    A4,
    Legal,
    A3,
}

impl PaperSize {
    pub fn label(&self) -> &'static str {
        match self {
            PaperSize::Letter => "Letter",
            PaperSize::A4 => "A4",
            PaperSize::Legal => "Legal",
            PaperSize::A3 => "A3",
        }
    }
    /// (width, height) in points, portrait.
    pub fn points(&self) -> (f32, f32) {
        match self {
            PaperSize::Letter => (612.0, 792.0),
            PaperSize::A4 => (595.0, 842.0),
            PaperSize::Legal => (612.0, 1008.0),
            PaperSize::A3 => (842.0, 1191.0),
        }
    }
    pub fn all() -> [PaperSize; 4] {
        [
            PaperSize::Letter,
            PaperSize::A4,
            PaperSize::Legal,
            PaperSize::A3,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orientation {
    Portrait,
    Landscape,
    /// Match each page's own shape.
    Auto,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PrintScale {
    FitToPage,
    ActualSize,
    Custom(f32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    Color,
    Grayscale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duplex {
    OneSided,
    LongEdge,
    ShortEdge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageRange {
    All,
    Current(usize),
    /// Verbatim user text like "1-3, 5, 8-10" (1-based).
    Custom(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrintSettings {
    pub paper: PaperSize,
    pub orientation: Orientation,
    pub copies: u32,
    pub range: PageRange,
    pub scale: PrintScale,
    pub color: ColorMode,
    pub duplex: Duplex,
    pub include_annotations: bool,
    pub subset: PageSubset,
    pub reverse_order: bool,
    /// Collate copies (1,2,3,1,2,3) vs grouped (1,1,2,2,3,3).
    pub collate: bool,
    pub layout: PrintLayout,
}

/// Which pages of the selected range actually print (1-based
/// parity, as in Acrobat's odd/even choice).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSubset {
    All,
    OddOnly,
    EvenOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrintLayout {
    /// One page per sheet side.
    Single,
    /// N pages per sheet side (2, 4, 6, 9, 16 in the dialog).
    NUp(u32),
    /// Saddle-stitch booklet: pages imposed so folded sheets
    /// read in order; requires duplex.
    Booklet,
}

impl Default for PrintSettings {
    fn default() -> Self {
        PrintSettings {
            paper: PaperSize::Letter,
            orientation: Orientation::Auto,
            copies: 1,
            range: PageRange::All,
            scale: PrintScale::FitToPage,
            color: ColorMode::Color,
            duplex: Duplex::OneSided,
            include_annotations: true,
            subset: PageSubset::All,
            reverse_order: false,
            collate: true,
            layout: PrintLayout::Single,
        }
    }
}

impl PrintSettings {
    pub fn set_copies(&mut self, copies: u32) {
        self.copies = copies.clamp(1, 99);
    }

    /// Copies actually planned: the field is public, so a
    /// forged u32::MAX must not expand into a giant plan.
    fn effective_copies(&self) -> u32 {
        self.copies.clamp(1, 99)
    }

    /// Expand the range to zero-based page indexes in print
    /// order (duplicates removed, first occurrence wins).
    /// Errors are user-facing strings for the dialog.
    pub fn pages_to_print(&self, page_count: usize) -> Result<Vec<usize>, String> {
        if page_count == 0 {
            return Err("Document has no pages".into());
        }
        // Parity is 1-based page number parity.
        let keep = |p: usize| match self.subset {
            PageSubset::All => true,
            PageSubset::OddOnly => p % 2 == 0,
            PageSubset::EvenOnly => p % 2 == 1,
        };
        let mut pages = if matches!(self.range, PageRange::All) {
            // Count the selection before expanding it: a
            // forged page_count must not force the collect.
            let selected = match self.subset {
                PageSubset::All => page_count,
                PageSubset::OddOnly => page_count.div_ceil(2),
                PageSubset::EvenOnly => page_count / 2,
            };
            if selected > MAX_PRINT_PAGES {
                return Err(format!(
                    "Print selection of {selected} pages exceeds the {MAX_PRINT_PAGES} page cap"
                ));
            }
            (0..page_count).filter(|p| keep(*p)).collect()
        } else {
            let mut pages = self.selected_pages(page_count)?;
            pages.retain(|p| keep(*p));
            pages
        };
        if pages.is_empty() {
            return Err("No pages match the odd/even subset".into());
        }
        if self.reverse_order {
            pages.reverse();
        }
        Ok(pages)
    }

    fn selected_pages(&self, page_count: usize) -> Result<Vec<usize>, String> {
        match &self.range {
            PageRange::All => {
                if page_count > MAX_PRINT_PAGES {
                    Err(format!(
                        "Print selection exceeds the {MAX_PRINT_PAGES} page cap"
                    ))
                } else {
                    Ok((0..page_count).collect())
                }
            }
            PageRange::Current(page) => {
                if *page < page_count {
                    Ok(vec![*page])
                } else {
                    Err(format!(
                        "Current page {} is out of range",
                        page.saturating_add(1)
                    ))
                }
            }
            PageRange::Custom(text) => parse_range(text, page_count),
        }
    }

    /// Printable area in points for a page, orientation applied.
    pub fn paper_points_for(&self, page_w: f32, page_h: f32) -> (f32, f32) {
        let (w, h) = self.paper.points();
        let landscape = match self.orientation {
            Orientation::Portrait => false,
            Orientation::Landscape => true,
            Orientation::Auto => page_w > page_h,
        };
        if landscape {
            (h, w)
        } else {
            (w, h)
        }
    }

    /// Scale factor mapping page points to paper points,
    /// honoring the scale mode and a uniform margin.
    pub fn scale_for(&self, page_w: f32, page_h: f32, margin_pt: f32) -> f32 {
        let (paper_w, paper_h) = self.paper_points_for(page_w, page_h);
        match self.scale {
            PrintScale::ActualSize => 1.0,
            // NaN clamp is NaN; a forged custom scale reads
            // as actual size, finite scales clamp as before.
            PrintScale::Custom(s) if s.is_finite() => s.clamp(0.1, 4.0),
            PrintScale::Custom(_) => 1.0,
            PrintScale::FitToPage => {
                if !page_w.is_finite() || !page_h.is_finite() || page_w <= 0.0 || page_h <= 0.0 {
                    return 1.0;
                }
                let margin_pt = if margin_pt.is_finite() {
                    margin_pt.max(0.0)
                } else {
                    0.0
                };
                let avail_w = (paper_w - margin_pt * 2.0).max(10.0);
                let avail_h = (paper_h - margin_pt * 2.0).max(10.0);
                // Tiny page dims would give an astronomical
                // scale; cap at the custom-scale ceiling's
                // neighbourhood for the painter.
                ((avail_w / page_w).min(avail_h / page_h)).clamp(0.01, 100.0)
            }
        }
    }

    /// Sheet sides one copy imposes to, arithmetic only.
    fn job_sides(&self, page_len: usize) -> usize {
        match self.layout {
            PrintLayout::Single => page_len,
            PrintLayout::NUp(n) if matches!(n, 2 | 4 | 6 | 9 | 16) => page_len.div_ceil(n as usize),
            PrintLayout::NUp(_) => 0,
            // Booklet pads to a multiple of 4, two sides
            // per sheet of 4 pages.
            PrintLayout::Booklet => page_len.div_ceil(4).saturating_mul(2),
        }
    }

    /// Full job plan: every sheet side in the order it comes
    /// off the printer, with the pages imposed on it. Copies,
    /// collation, duplex pairing, booklet imposition and N-up
    /// are all resolved here so the spooler slice only renders.
    pub fn job_plan(&self, page_count: usize) -> Result<Vec<SheetSide>, String> {
        // The same layout rules validate() reports: a plan
        // must not silently clamp an unsupported N-up or
        // impose a booklet one-sided into a printable-
        // looking job.
        match self.layout {
            PrintLayout::NUp(n) if !matches!(n, 2 | 4 | 6 | 9 | 16) => {
                return Err(format!("{n}-up is not a supported layout"));
            }
            PrintLayout::Booklet if self.duplex == Duplex::OneSided => {
                return Err("Booklet layout needs duplex (two-sided) printing".into());
            }
            _ => {}
        }
        let pages = self.pages_to_print(page_count)?;
        let total_sides = self
            .job_sides(pages.len())
            .saturating_mul(self.effective_copies() as usize);
        if total_sides > MAX_JOB_SIDES {
            return Err(format!(
                "Print job of {total_sides} sheet sides exceeds the {MAX_JOB_SIDES} side cap; print fewer pages or copies"
            ));
        }
        let sides: Vec<Vec<Option<usize>>> = match self.layout {
            PrintLayout::Single => pages.iter().map(|p| vec![Some(*p)]).collect(),
            PrintLayout::NUp(n) => {
                let n = n.clamp(1, 16) as usize;
                pages
                    .chunks(n)
                    .map(|chunk| {
                        let mut side: Vec<Option<usize>> = chunk.iter().map(|p| Some(*p)).collect();
                        side.resize(n, None);
                        side
                    })
                    .collect()
            }
            PrintLayout::Booklet => booklet_sides(&pages),
        };
        let sides_per_sheet = if self.duplex == Duplex::OneSided {
            1
        } else {
            2
        };
        let mut plan: Vec<SheetSide> = Vec::new();
        let copies = self.effective_copies();
        if self.collate || copies == 1 {
            for copy in 0..copies {
                for (i, side) in sides.iter().enumerate() {
                    plan.push(SheetSide {
                        copy,
                        sheet: i / sides_per_sheet,
                        back: sides_per_sheet == 2 && i % 2 == 1,
                        pages: side.clone(),
                    });
                }
            }
        } else {
            // Grouped: all copies of sheet 1, then sheet 2, ...
            let sheets = sides.len().div_ceil(sides_per_sheet);
            for sheet in 0..sheets {
                for copy in 0..copies {
                    for s in 0..sides_per_sheet {
                        let idx = sheet * sides_per_sheet + s;
                        if idx < sides.len() {
                            plan.push(SheetSide {
                                copy,
                                sheet,
                                back: s == 1,
                                pages: sides[idx].clone(),
                            });
                        }
                    }
                }
            }
        }
        Ok(plan)
    }

    /// Physical sheets the job consumes (all copies).
    /// Arithmetic, not a materialised plan: counting
    /// sheets for a 100k-page document at 99 copies must
    /// not build ~10M sheet sides (the dialog summary
    /// asks on every render).
    pub fn sheet_count(&self, page_count: usize) -> usize {
        // Mirror job_plan's layout refusal.
        match self.layout {
            PrintLayout::NUp(n) if !matches!(n, 2 | 4 | 6 | 9 | 16) => return 0,
            PrintLayout::Booklet if self.duplex == Duplex::OneSided => return 0,
            _ => {}
        }
        let Ok(pages) = self.pages_to_print(page_count) else {
            return 0;
        };
        let sides = self.job_sides(pages.len());
        let sides_per_sheet = if self.duplex == Duplex::OneSided {
            1
        } else {
            2
        };
        sides.div_ceil(sides_per_sheet) * self.effective_copies() as usize
    }

    /// Validation problems for the dialog (empty = printable).
    pub fn validate(&self, page_count: usize) -> Vec<String> {
        let mut problems = Vec::new();
        let pages = match self.pages_to_print(page_count) {
            Ok(pages) => Some(pages),
            Err(e) => {
                problems.push(e);
                None
            }
        };
        if !(1..=99).contains(&self.copies) {
            problems.push("Copies must be between 1 and 99".into());
        }
        if self.layout == PrintLayout::Booklet && self.duplex == Duplex::OneSided {
            problems.push("Booklet layout needs duplex (two-sided) printing".into());
        }
        if let PrintLayout::NUp(n) = self.layout {
            if !matches!(n, 2 | 4 | 6 | 9 | 16) {
                problems.push(format!("{n}-up is not a supported layout"));
            }
        }
        if let Some(pages) = &pages {
            let total_sides = self
                .job_sides(pages.len())
                .saturating_mul(self.effective_copies() as usize);
            if total_sides > MAX_JOB_SIDES {
                problems.push(format!(
                    "Print job of {total_sides} sheet sides exceeds the {MAX_JOB_SIDES} side cap; print fewer pages or copies"
                ));
            }
        }
        if let PrintScale::Custom(s) = self.scale {
            if !(0.1..=4.0).contains(&s) {
                problems.push("Custom scale must be between 10% and 400%".into());
            }
        }
        problems
    }

    /// One-line summary for the dialog footer / status bar.
    pub fn summary(&self, page_count: usize) -> String {
        let pages = self
            .pages_to_print(page_count)
            .map(|p| p.len())
            .unwrap_or(0);
        let sheets = self.sheet_count(page_count);
        let base = format!(
            "{} page{} x {} cop{} on {} ({} sheet{})",
            pages,
            if pages == 1 { "" } else { "s" },
            self.effective_copies(),
            if self.effective_copies() == 1 {
                "y"
            } else {
                "ies"
            },
            self.paper.label(),
            sheets,
            if sheets == 1 { "" } else { "s" },
        );
        // Never a plain ready-looking line for a job
        // validate() refuses (booklet one-sided, bad N-up,
        // forged copies, over the side cap).
        match self.validate(page_count).into_iter().next() {
            Some(problem) => format!("{base}; not printable: {problem}"),
            None => base,
        }
    }
}

/// Parse "1-3, 5, 8-10" (1-based, inclusive) into zero-based
/// indexes. Reversed ranges ("5-2") print in reverse, like
/// Acrobat. Whitespace tolerant.
/// One side of one physical sheet in a planned job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SheetSide {
    /// Zero-based copy index.
    pub copy: u32,
    /// Zero-based sheet index within the copy.
    pub sheet: usize,
    /// True for the back of a duplex sheet.
    pub back: bool,
    /// Pages imposed on this side, in reading slots
    /// (`None` = blank slot, e.g. booklet padding / N-up tail).
    pub pages: Vec<Option<usize>>,
}

/// Saddle-stitch imposition: pad to a multiple of 4, then each
/// sheet carries (last, first) on the front and (second,
/// second-last) on the back, so folding the stack reads in
/// order. Returns sides in print order, two pages per side.
pub fn booklet_sides(pages: &[usize]) -> Vec<Vec<Option<usize>>> {
    // Past the print cap there is no honest imposition to
    // return: empty (invalid), never a truncated booklet
    // that silently drops the tail pages.
    if pages.len() > MAX_PRINT_PAGES {
        return Vec::new();
    }
    let padded_len = pages.len().div_ceil(4) * 4;
    let mut padded: Vec<Option<usize>> = pages.iter().map(|p| Some(*p)).collect();
    padded.resize(padded_len, None);
    let mut sides = Vec::new();
    let sheets = padded_len / 4;
    for sheet in 0..sheets {
        sides.push(vec![padded[padded_len - 1 - sheet * 2], padded[sheet * 2]]);
        sides.push(vec![
            padded[sheet * 2 + 1],
            padded[padded_len - 2 - sheet * 2],
        ]);
    }
    sides
}

pub fn parse_range(text: &str, page_count: usize) -> Result<Vec<usize>, String> {
    /// A range typed in a dialog is short; a flood of
    /// repeated ranges must not make dedup quadratic or
    /// error messages echo unbounded input.
    const MAX_RANGE_TEXT: usize = 8192;
    if text.len() > MAX_RANGE_TEXT {
        return Err("Page range is too long".into());
    }
    if text.trim().is_empty() {
        return Err("Enter pages like 1-3, 5".into());
    }
    // Unique selection cap, plus a cap on total expanded
    // terms: repeated ranges dedupe to a small result but
    // still cost a hash insert per expanded page.
    const MAX_EXPANDED_PAGES: usize = 1_000_000;
    let mut expanded = 0usize;
    let mut pages: Vec<usize> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |p: usize, pages: &mut Vec<usize>| {
        if seen.insert(p) {
            pages.push(p);
        }
    };
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("Empty item in page range".into());
        }
        if let Some((a, b)) = part.split_once('-') {
            let a = parse_page_number(a.trim())?;
            let b = parse_page_number(b.trim())?;
            check_page(a, page_count)?;
            check_page(b, page_count)?;
            let span = a.abs_diff(b).saturating_add(1);
            if span > MAX_PRINT_PAGES {
                return Err(format!(
                    "Page range selects more than {MAX_PRINT_PAGES} pages"
                ));
            }
            expanded = expanded.saturating_add(span);
            if expanded > MAX_EXPANDED_PAGES {
                return Err("Page range is too complex".into());
            }
            if a <= b {
                for p in a..=b {
                    push(p - 1, &mut pages);
                }
            } else {
                for p in (b..=a).rev() {
                    push(p - 1, &mut pages);
                }
            }
        } else {
            let p = parse_page_number(part)?;
            check_page(p, page_count)?;
            expanded = expanded.saturating_add(1);
            if expanded > MAX_EXPANDED_PAGES {
                return Err("Page range is too complex".into());
            }
            push(p - 1, &mut pages);
        }
        if pages.len() > MAX_PRINT_PAGES {
            return Err(format!(
                "Page range selects more than {MAX_PRINT_PAGES} pages"
            ));
        }
    }
    if pages.is_empty() {
        return Err("No pages selected".into());
    }
    Ok(pages)
}

/// Digits only: Rust's `usize` parser also accepts a
/// leading `+`, which no page-range grammar admits.
fn parse_page_number(text: &str) -> Result<usize, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Bad page number in range".to_string());
    }
    text.parse()
        .map_err(|_| "Bad page number in range".to_string())
}

fn check_page(page_1based: usize, page_count: usize) -> Result<(), String> {
    if page_1based < 1 || page_1based > page_count {
        Err(format!("Page {page_1based} is outside 1-{page_count}"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parsing() {
        assert_eq!(parse_range("1-3,5", 10).unwrap(), vec![0, 1, 2, 4]);
        assert_eq!(parse_range(" 2 , 2 , 4-5 ", 10).unwrap(), vec![1, 3, 4]);
        assert_eq!(parse_range("5-3", 10).unwrap(), vec![4, 3, 2]);
        assert!(parse_range("", 10).is_err());
        assert!(parse_range("0", 10).is_err());
        assert!(parse_range("11", 10).is_err());
        assert!(parse_range("a-b", 10).is_err());
        assert!(parse_range("1,,2", 10).is_err());
    }

    #[test]
    fn settings_expansion_and_summary() {
        let mut s = PrintSettings::default();
        assert_eq!(s.pages_to_print(3).unwrap(), vec![0, 1, 2]);
        s.range = PageRange::Current(1);
        assert_eq!(s.pages_to_print(3).unwrap(), vec![1]);
        s.range = PageRange::All;
        s.set_copies(500);
        assert_eq!(s.copies, 99);
        s.set_copies(2);
        s.duplex = Duplex::LongEdge;
        assert_eq!(s.summary(3), "3 pages x 2 copies on Letter (4 sheets)");
    }

    #[test]
    fn paper_and_scale() {
        let s = PrintSettings::default();
        // Letter page on Letter paper, 36pt margins: fit < 1.
        let scale = s.scale_for(612.0, 792.0, 36.0);
        assert!(scale < 1.0 && scale > 0.85);
        // Landscape page auto-rotates the paper.
        assert_eq!(s.paper_points_for(792.0, 612.0), (792.0, 612.0));
        assert_eq!(PaperSize::A4.points(), (595.0, 842.0));
    }
    #[test]
    fn subset_reverse_and_collation() {
        let mut s = PrintSettings::default();
        s.subset = PageSubset::OddOnly;
        assert_eq!(s.pages_to_print(6).unwrap(), vec![0, 2, 4]);
        s.subset = PageSubset::EvenOnly;
        assert_eq!(s.pages_to_print(6).unwrap(), vec![1, 3, 5]);
        s.subset = PageSubset::All;
        s.reverse_order = true;
        assert_eq!(s.pages_to_print(3).unwrap(), vec![2, 1, 0]);
        s.reverse_order = false;
        s.duplex = Duplex::LongEdge;
        s.set_copies(2);
        let plan = s.job_plan(4).unwrap();
        let seq: Vec<(u32, usize, bool, usize)> = plan
            .iter()
            .map(|side| (side.copy, side.sheet, side.back, side.pages[0].unwrap()))
            .collect();
        assert_eq!(
            seq,
            vec![
                (0, 0, false, 0),
                (0, 0, true, 1),
                (0, 1, false, 2),
                (0, 1, true, 3),
                (1, 0, false, 0),
                (1, 0, true, 1),
                (1, 1, false, 2),
                (1, 1, true, 3),
            ]
        );
        assert_eq!(s.sheet_count(4), 4);
        s.collate = false;
        let plan = s.job_plan(2).unwrap();
        let copies: Vec<u32> = plan.iter().map(|side| side.copy).collect();
        assert_eq!(copies, vec![0, 0, 1, 1]);
        assert_eq!(plan[2].pages[0], Some(0), "sheet 1 again for copy 2");
    }

    #[test]
    fn booklet_imposition_and_nup() {
        let sides = booklet_sides(&(0..8).collect::<Vec<_>>());
        let one_based: Vec<Vec<Option<usize>>> = sides
            .iter()
            .map(|side| side.iter().map(|p| p.map(|p| p + 1)).collect())
            .collect();
        assert_eq!(
            one_based,
            vec![
                vec![Some(8), Some(1)],
                vec![Some(2), Some(7)],
                vec![Some(6), Some(3)],
                vec![Some(4), Some(5)],
            ]
        );
        let sides = booklet_sides(&(0..6).collect::<Vec<_>>());
        assert_eq!(sides[0], vec![None, Some(0)]);
        assert_eq!(sides[1], vec![Some(1), None]);
        let mut s = PrintSettings::default();
        s.layout = PrintLayout::NUp(4);
        let plan = s.job_plan(6).unwrap();
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[1].pages, vec![Some(4), Some(5), None, None]);
        s.layout = PrintLayout::Booklet;
        assert!(!s.validate(8).is_empty());
        s.duplex = Duplex::ShortEdge;
        assert!(s.validate(8).is_empty());
        assert_eq!(s.sheet_count(8), 2);
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    #[test]
    fn proof2_forged_copies_and_current_page() {
        let mut s = PrintSettings::default();
        s.copies = u32::MAX;
        assert_eq!(s.job_plan(1).unwrap().len(), 99);
        assert!(
            s.validate(1)
                .iter()
                .any(|p| p.to_lowercase().contains("copies")),
            "{:?}",
            s.validate(1)
        );
        assert!(s.summary(1).contains("99 copies"), "{}", s.summary(1));
        s.copies = 0;
        assert!(s
            .validate(1)
            .iter()
            .any(|p| p.to_lowercase().contains("copies")));
        let mut s = PrintSettings::default();
        s.range = PageRange::Current(usize::MAX);
        assert!(s.pages_to_print(3).is_err());
    }
    #[test]
    fn proof2_range_flood_and_scale_sanitized() {
        let flood = "1-1000,".repeat(10_000);
        let err = parse_range(&flood, 1000).unwrap_err();
        assert!(
            err.len() < 200,
            "error echoes unbounded input: {}",
            err.len()
        );
        assert_eq!(parse_range("1-3,2,5-4", 10).unwrap(), vec![0, 1, 2, 4, 3]);
        let mut s = PrintSettings::default();
        s.scale = PrintScale::Custom(f32::NAN);
        assert!((0.1..=4.0).contains(&s.scale_for(612.0, 792.0, 36.0)));
        s.scale = PrintScale::FitToPage;
        for (w, h, m) in [
            (f32::NAN, 792.0, 36.0),
            (612.0, f32::INFINITY, 36.0),
            (612.0, 792.0, f32::NAN),
            (1e-30, 1e-30, 0.0),
        ] {
            let v = s.scale_for(w, h, m);
            assert!(v.is_finite() && v > 0.0, "{w} {h} {m} -> {v}");
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_invalid_layout_has_no_job_plan() {
        // validate() already calls these unprintable; a job
        // plan must not silently clamp/ignore its way to a
        // printable-looking plan.
        let mut s = PrintSettings::default();
        s.layout = PrintLayout::NUp(3);
        assert!(s.job_plan(8).is_err(), "3-up is not supported");
        s.layout = PrintLayout::NUp(0);
        assert!(s.job_plan(8).is_err());
        s.layout = PrintLayout::Booklet;
        s.duplex = Duplex::OneSided;
        assert!(s.job_plan(8).is_err(), "booklet needs duplex");
        s.duplex = Duplex::LongEdge;
        assert!(s.job_plan(8).is_ok());
    }
    #[test]
    fn proof14_sheet_count_matches_plan_without_building_it() {
        // Arithmetic sheet count must agree with the plan
        // for every layout/duplex/collation combination.
        for layout in [
            PrintLayout::Single,
            PrintLayout::NUp(2),
            PrintLayout::NUp(4),
            PrintLayout::NUp(16),
            PrintLayout::Booklet,
        ] {
            for duplex in [Duplex::OneSided, Duplex::LongEdge] {
                if layout == PrintLayout::Booklet && duplex == Duplex::OneSided {
                    continue;
                }
                for collate in [true, false] {
                    let mut s = PrintSettings::default();
                    s.layout = layout;
                    s.duplex = duplex;
                    s.collate = collate;
                    s.set_copies(3);
                    let plan = s.job_plan(13).unwrap();
                    let sheets: std::collections::BTreeSet<_> =
                        plan.iter().map(|side| (side.copy, side.sheet)).collect();
                    assert_eq!(
                        s.sheet_count(13),
                        sheets.len(),
                        "{layout:?} {duplex:?} collate={collate}"
                    );
                }
            }
        }
        // Max-size document x max copies: counting sheets
        // must not materialise ~10M sheet sides.
        let mut s = PrintSettings::default();
        s.set_copies(99);
        assert_eq!(s.sheet_count(100_000), 9_900_000);
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    #[test]
    fn proof17_print_expansion_and_job_plan_bounded() {
        let s = PrintSettings::default();
        assert!(s.pages_to_print(usize::MAX).is_err());
        assert!(parse_range("1-1000000", 1_000_000).is_err());
        // Repeated ranges: dedup work is bounded too, not
        // just the unique result.
        assert!(parse_range(&"1-50000,".repeat(30), 50_000).is_err());
        // A subset selection at the cap still works.
        let mut odd = PrintSettings::default();
        odd.subset = PageSubset::OddOnly;
        assert_eq!(odd.pages_to_print(200_000).unwrap().len(), 100_000);
        // Max document x max copies: sheet counting stays
        // arithmetic, but a materialised job plan is refused
        // and validate() says so instead of false-ready.
        let mut big = PrintSettings::default();
        big.set_copies(99);
        assert_eq!(big.sheet_count(100_000), 9_900_000);
        assert!(big.job_plan(100_000).is_err());
        assert!(
            !big.validate(100_000).is_empty(),
            "{:?}",
            big.validate(100_000)
        );
        assert!(big.job_plan(1_000).is_ok());
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_range_signs_and_summary_false_ready() {
        // Rust's usize parser accepts a leading '+': a typed
        // range is digits, '-' and ',' only.
        assert!(parse_range("+1-3", 10).is_err());
        assert!(parse_range("1-+3", 10).is_err());
        assert_eq!(parse_range("01-03", 10).unwrap(), vec![0, 1, 2]);
        // Summary must not present an unprintable job as a
        // plain ready-looking line.
        let mut s = PrintSettings::default();
        s.layout = PrintLayout::Booklet;
        s.duplex = Duplex::OneSided;
        let summary = s.summary(8);
        assert!(
            summary.to_lowercase().contains("not printable"),
            "{summary}"
        );
        let ok = PrintSettings::default().summary(3);
        assert!(!ok.to_lowercase().contains("not printable"), "{ok}");
    }
}
