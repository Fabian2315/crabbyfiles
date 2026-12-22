//! Ribbon UI for Crabby Office: Writer / Sheets / Slides
//! surfaces on the shared `crabby-suite-ui` chrome (harbor navy,
//! crab orange, warm paper; Light/Dark/Glass). Content surfaces
//! (page, grid, slide) stay opaque in Glass. Icons are drawn
//! vector shapes or text glyphs — never emojis.

use crabby_suite_ui::chrome::{self, Btn, HitMeta, Hits, Pal, Text, CRAB};
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, SuiteA11y};
use foundation::{Color, Point, Rect};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

use crate::array_formulas::ArrayFormulasBook;
use crate::autocorrect::{AutocorrectBook, AutocorrectEntry};
use crate::bibliography::Bibliography;
use crate::cf_manager::CfManagerBook;
use crate::chart::{analyse_chart, series_from_sheet, ChartReport, ChartSpec};
use crate::consolidation::ConsolidationBook;
use crate::cross_refs::CrossRefsBook;
use crate::custom_shows::CustomShowsBook;
use crate::data_connections::DataConnectionsBook;
use crate::defined_names::DefinedNamesBook;
use crate::doc_properties::DocPropertiesBook;
use crate::dv_manager::DvManagerBook;
use crate::equations::EquationsBook;
use crate::export::{export_docx, export_odp, export_ods, export_odt, export_pptx, export_xlsx};
use crate::external_links::ExternalLinks;
use crate::figures_index::FiguresIndex;
use crate::footnote_manager::FootnoteManagerBook;
use crate::handouts::HandoutsBook;
use crate::i18n::Locale;
use crate::import::{import_path, ImportedOffice};
use crate::inspector::{DocumentInspector, InspectorCategory};
use crate::lint::{lint_deck, lint_sheets, lint_writer, LintPolicy, LintReport, LintSeverity};
use crate::mail_merge::{plan_merge, preview_record, FieldMapping, MailMergePlan, MergeSource};
use crate::master_document::MasterDocumentBook;
use crate::pdf_options::PdfOptions;
use crate::pivot::{parse_pivot_spec, pivot_from_sheet, sheet_headers, write_pivot_to_sheet};
use crate::presenter_view::PresenterViewBook;
use crate::print_titles::PrintTitlesBook;
use crate::readability::ReadabilityBook;
use crate::sheet::{
    recalc_workbook, unix_to_excel_serial, AutoFilter, CellAddr, CellValue, NumFmt, Sheet,
    SheetClipboard,
};
use crate::slide_animation::SlideAnimationBook;
use crate::slide_master::SlideMasterBook;
use crate::slide_transitions::SlideTransitionsBook;
use crate::slides::{Deck, Layout, Shape, ShapeKind, TextAlign, CANVAS_H, CANVAS_W};
use crate::solver::SolverBook;
use crate::sparklines::SparklinesBook;
use crate::subtotals::SubtotalsBook;
use crate::text_boxes::TextBoxesBook;
use crate::theme_variants::ThemeVariantsBook;
use crate::tracked_changes::TrackedChanges;
use crate::what_if::WhatIfModel;
use crate::writer::{Align, Block, CharStyle, Document, ListKind, ParaStyle};
use crate::writer_sections::WriterSectionsBook;

/// Write a save/export payload atomically: stage in a uniquely
/// named `create_new` temp beside the target, fsync, rename.
/// A plain `fs::write` truncates through a symlink planted at
/// the (predictable) save name in the working directory and
/// leaves a torn file on crash; the rename replaces a symlink
/// at the target itself, never its target. The
/// remove-then-rename fallback is for Windows, whose rename
/// does not replace an existing file.
fn write_payload_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "office".into());
    let mut staged = None;
    for _ in 0..100 {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{stem}.tmp-{}-{n}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => {
                staged = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let Some((tmp, mut f)) = staged else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not create a temp file beside the save target",
        ));
    };
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let replaceable = std::fs::symlink_metadata(path)
                .map(|m| m.is_file() || m.file_type().is_symlink())
                .unwrap_or(false);
            if replaceable && std::fs::remove_file(path).is_ok() {
                std::fs::rename(&tmp, path).inspect_err(|_| {
                    let _ = std::fs::remove_file(&tmp);
                })
            } else {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppMode {
    Writer,
    Sheets,
    Slides,
}

impl AppMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Writer => "Writer",
            Self::Sheets => "Sheets",
            Self::Slides => "Slides",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "writer" | "doc" => Some(Self::Writer),
            "sheets" | "sheet" | "spreadsheet" => Some(Self::Sheets),
            "slides" | "slide" | "presentation" => Some(Self::Slides),
            _ => None,
        }
    }
}

pub struct OfficeApp {
    pub kind: ThemeKind,
    pub mode: AppMode,
    /// UI locale for catalogued chrome strings (en/es/de/fr).
    pub locale: Locale,
    pub ribbon_tab: usize,
    pub doc: Document,
    pub sheet: Sheet,
    /// Other worksheets of the workbook, each with its original
    /// tab index. The bottom sheet tabs switch the active sheet
    /// in place (edits are kept); Save writes the whole workbook
    /// as `.crabworkbook` (single-sheet workbooks keep the older
    /// `.crabsheet`), and Export writes .xlsx and .ods.
    pub extra_sheets: Vec<(usize, Sheet)>,
    /// Tab index of the active sheet within the workbook.
    pub sheet_index: usize,
    pub deck: Deck,
    pub hover: Point,
    pub hits: Hits,
    /// Accessibility: keyboard focus + semantics over the same
    /// hit registry the pointer uses (Tab/Shift+Tab focus,
    /// Enter/Space activate the focused control, high-contrast
    /// palette, AT-SPI snapshot via `a11y_shared`). No real
    /// screen reader has verified this yet.
    pub a11y: SuiteA11y,
    pub a11y_shared: ui::A11yShared,
    /// True while keyboard focus (not pointer/document editing)
    /// owns Enter/Space.
    pub kb_focus: bool,
    pub status: String,
    pub demo: bool,
    /// In-progress cell edit (Sheets), committed on Enter.
    pub sheet_edit: Option<String>,
    pub selected_shape: Option<u64>,
    /// Writer caret block (typing appends there).
    pub writer_block: usize,
    /// File name the current surface was imported from, if any.
    /// Import is read-only: edits save to the Crabby own format,
    /// never back over the Office file.
    pub source_name: Option<String>,
    /// In-window Open prompt buffer (`Some` while the prompt is
    /// up). There is no native file dialog yet, so File > Open /
    /// Ctrl+O asks for a path in-window and imports it read-only.
    pub open_prompt: Option<String>,
    /// Last open failure, shown as an in-window error state
    /// instead of exiting; the current document is untouched.
    pub open_error: Option<String>,
    /// Unsaved edits on the current surface. New/Open ask before
    /// discarding instead of silently losing work.
    pub dirty: bool,
    /// Pending destructive action awaiting the unsaved-changes
    /// confirmation ("new" or "open").
    pub pending_confirm: Option<&'static str>,
    /// Writer Find prompt buffer (`Some` while it is up); Enter
    /// cycles matches, Esc closes.
    pub find_prompt: Option<String>,
    find_cursor: usize,
    /// Writer Replace prompt: (needle, replacement, editing the
    /// replacement field). Enter advances needle -> replacement
    /// -> replace-all; Esc closes without changing anything.
    pub replace_prompt: Option<(String, String, bool)>,
    /// Sheets AutoFilter criterion prompt (Leap-17):
    /// (column, buffer) while up; Enter applies the parsed
    /// criterion to that column, Esc cancels. The buffer is
    /// prefilled with the column's current criterion spelling.
    pub filter_prompt: Option<(u32, String)>,
    /// Sheets conditional-formatting prompt (Leap-20):
    /// (range lo, range hi, buffer) while up; Enter adds the
    /// parsed rule over that range, Esc cancels.
    pub cf_prompt: Option<(CellAddr, CellAddr, String)>,
    /// Sheets data-validation prompt (Leap-22): same shape
    /// as the conditional prompt; Enter adds the rule.
    pub dv_prompt: Option<(CellAddr, CellAddr, String)>,
    /// Sheets pivot-builder prompt (Leap-25): (source lo,
    /// source hi, spec buffer) while up; Enter builds the
    /// pivot into a new sheet tab, Esc cancels.
    pub pivot_prompt: Option<(CellAddr, CellAddr, String)>,
    /// Slides presenter view: slide fills the window content,
    /// arrows/Enter/click advance, Esc exits. Notes stay hidden
    /// from the audience surface (status line shows them to the
    /// presenter only as a count, never drawn on the slide).
    pub presenting: bool,
    /// Slides: typing goes to speaker notes while focused.
    pub notes_focus: bool,
    /// Sheets Sort direction toggles per click.
    sort_ascending: bool,
    /// Sheets range-selection anchor (Shift+click / Shift+arrow
    /// extends from here to `sheet.selected`); `None` is a
    /// single-cell selection.
    pub sheet_anchor: Option<CellAddr>,
    /// Internal Sheets clipboard (Ctrl+C / Ctrl+V). Not the
    /// system clipboard: nothing leaves the app yet.
    pub sheet_clipboard: Option<SheetClipboard>,
    /// Last document-lint report (Leap-15 GUI panel), shown
    /// as a modal overlay until closed. Read-only review of
    /// the current surface; running it never edits or dirties
    /// the document.
    pub lint_report: Option<LintReport>,
    /// Sheets data-validation dropdown picker (Leap-27 GUI
    /// wiring of the Leap-26 backend): (cell, choices,
    /// highlighted index) while up. Modal: click a choice or
    /// Up/Down + Enter applies it through `dv_apply_choice`
    /// (exact listed spelling only); Esc closes unchanged.
    pub dv_picker: Option<(CellAddr, Vec<String>, usize)>,
    /// Read-only info panel (Writer statistics / Slides
    /// timing plan): (title, lines) while up; Esc closes.
    /// Running it never edits or dirties the document.
    pub info_panel: Option<(String, Vec<String>)>,
    /// Print / PDF model preview (Leap-30): modal honesty
    /// surface over the model pagination. Paper cycles,
    /// Export PDF writes the model PDF beside Save/Export
    /// output; no printer is ever contacted.
    pub print_panel: Option<crate::print::PrintPreview>,
    /// Sheets rules manager (Leap-31): highlighted row over
    /// the combined conditional-formatting + data-validation
    /// rule list while up, plus the two-step delete arm.
    /// Modal; deleting one rule is one undo step.
    pub rules_panel: Option<(usize, bool)>,
    /// Sheets chart analytics (Leap-33): title, category
    /// labels, values, preset index and the computed
    /// report while the modal is up. Read-only; cycling
    /// the trendline recomputes from the same series and
    /// never edits the sheet.
    pub chart_panel: Option<ChartPanel>,
    /// Writer mail merge (Leap-34): template from the
    /// document, records from the sheet, preview + plan
    /// while the modal is up. Read-only; nothing is sent,
    /// printed or written.
    pub merge_panel: Option<MergePanel>,
    /// Writer tracked changes (Leap-35): redline panel
    /// with accept/reject-all over the shared model.
    /// Demo apps show a labelled fixture and refuse to
    /// apply; pending text stays original until accepted.
    pub tracked_panel: Option<TrackedChanges>,
    /// Sheets what-if analysis (Leap-36): scenario
    /// manager / goal seek / data table over the shared
    /// model. Demo apps refuse to apply a scenario.
    pub whatif_panel: Option<WhatIfModel>,
    pub whatif_view: usize,
    pub whatif_pending_apply: bool,
    /// Writer document inspector (Leap-37): hidden
    /// metadata/comments/revisions report + remove plan.
    /// Demo apps refuse to apply the remove plan.
    pub inspector_panel: Option<DocumentInspector>,
    pub inspector_pending_remove: bool,
    /// Writer external links manager (Leap-37): recorded
    /// links with break/update plans. Demo refuses apply.
    pub links_panel: Option<ExternalLinks>,
    pub links_pending_break: bool,
    /// Writer bibliography / citations manager (Leap-38):
    /// recorded sources + cite plan. Demo refuses apply.
    pub bibliography_panel: Option<Bibliography>,
    pub bibliography_pending_cite: bool,
    /// Writer PDF export options (Leap-38): range/metadata/
    /// tagged/font plans. Demo refuses to record.
    pub pdf_options_panel: Option<PdfOptions>,
    pub pdf_options_pending_record: bool,
    /// Writer table of figures + index (Leap-39): recorded
    /// captions/terms + insert plan. Demo refuses apply.
    pub figures_panel: Option<FiguresIndex>,
    pub figures_pending_insert: bool,
    /// Writer autocorrect / autotext (Leap-39): recorded
    /// entries + preview. Demo refuses to add.
    pub autocorrect_panel: Option<AutocorrectBook>,
    pub autocorrect_pending_add: bool,
    /// Writer readability + writing goals (Leap-40):
    /// recorded goal/snapshots + analysis. Demo refuses.
    pub readability_panel: Option<ReadabilityBook>,
    pub readability_pending_record: bool,
    /// Sheets subtotals + outline (Leap-40): recorded
    /// rows/groups + insert plan. Demo refuses.
    pub subtotals_panel: Option<SubtotalsBook>,
    pub subtotals_pending_add: bool,
    /// Sheets defined-names manager (Leap-41): recorded
    /// names + audit. Demo refuses to record.
    pub defined_names_panel: Option<DefinedNamesBook>,
    pub defined_names_pending_record: bool,
    /// Sheets consolidation (Leap-41): recorded source
    /// rows + write plan. Demo refuses to record.
    pub consolidation_panel: Option<ConsolidationBook>,
    pub consolidation_pending_record: bool,
    /// Slides handouts (Leap-41): recorded layout + page
    /// plan preview. Demo refuses to record.
    pub handouts_panel: Option<HandoutsBook>,
    pub handouts_pending_record: bool,
    /// Slides master editor (Leap-42): recorded layouts,
    /// theme colours/fonts + audit. Demo refuses.
    pub slide_master_panel: Option<SlideMasterBook>,
    pub slide_master_pending_record: bool,
    /// Sheets print titles (Leap-42): repeat rows/cols,
    /// print area, page setup + preview plan. Demo refuses.
    pub print_titles_panel: Option<PrintTitlesBook>,
    pub print_titles_pending_record: bool,
    /// Leap-43 theme_variants panel: recorded model +
    /// audit/plan. Demo refuses to record.
    pub theme_variants_panel: Option<ThemeVariantsBook>,
    pub theme_variants_pending_record: bool,
    /// Leap-43 cf_manager panel: recorded model +
    /// audit/plan. Demo refuses to record.
    pub cf_manager_panel: Option<CfManagerBook>,
    pub cf_manager_pending_record: bool,
    /// Leap-43 cross_refs panel: recorded model +
    /// audit/plan. Demo refuses to record.
    pub cross_refs_panel: Option<CrossRefsBook>,
    pub cross_refs_pending_record: bool,
    /// Leap-43 slide_animation panel: recorded model +
    /// audit/plan. Demo refuses to record.
    pub slide_animation_panel: Option<SlideAnimationBook>,
    pub slide_animation_pending_record: bool,
    /// Leap-44 slide_transitions panel: recorded model +
    /// audit/plan. Demo refuses to record.
    pub slide_transitions_panel: Option<SlideTransitionsBook>,
    pub slide_transitions_pending_record: bool,
    /// Leap-44 writer_sections panel: recorded model +
    /// audit/plan. Demo refuses to record.
    pub writer_sections_panel: Option<WriterSectionsBook>,
    pub writer_sections_pending_record: bool,
    /// Leap-44 footnote_manager panel: recorded model +
    /// audit/plan. Demo refuses to record.
    pub footnote_manager_panel: Option<FootnoteManagerBook>,
    pub footnote_manager_pending_record: bool,
    /// Leap-44 doc_properties panel: recorded model +
    /// audit/plan. Demo refuses to record.
    pub doc_properties_panel: Option<DocPropertiesBook>,
    pub doc_properties_pending_record: bool,
    /// Leap-45 presenter_view panel: recorded model + two-step record.
    pub presenter_view_panel: Option<PresenterViewBook>,
    pub presenter_view_pending_record: bool,
    /// Leap-45 data_connections panel: recorded model + two-step record.
    pub data_connections_panel: Option<DataConnectionsBook>,
    pub data_connections_pending_record: bool,
    /// Leap-45 dv_manager panel: recorded model + two-step record.
    pub dv_manager_panel: Option<DvManagerBook>,
    pub dv_manager_pending_record: bool,
    /// Leap-46 master_document panel: recorded model + two-step record.
    pub master_document_panel: Option<MasterDocumentBook>,
    pub master_document_pending_record: bool,
    /// Leap-46 custom_shows panel: recorded model + two-step record.
    pub custom_shows_panel: Option<CustomShowsBook>,
    pub custom_shows_pending_record: bool,
    /// Leap-46 sparklines panel: recorded model + two-step record.
    pub sparklines_panel: Option<SparklinesBook>,
    pub sparklines_pending_record: bool,
    pub array_formulas_panel: Option<ArrayFormulasBook>,
    pub array_formulas_pending_record: bool,
    pub equations_panel: Option<EquationsBook>,
    pub equations_pending_record: bool,
    pub text_boxes_panel: Option<TextBoxesBook>,
    pub text_boxes_pending_record: bool,
    pub solver_panel: Option<SolverBook>,
    pub solver_pending_record: bool,
}

/// State behind the mail-merge modal.
#[derive(Clone, Debug)]
pub struct MergePanel {
    pub template: String,
    pub source: MergeSource,
    pub mapping: FieldMapping,
    pub record: usize,
    pub plan: MailMergePlan,
}

/// State behind the chart-analytics modal.
#[derive(Clone, Debug)]
pub struct ChartPanel {
    pub title: String,
    pub labels: Vec<String>,
    pub values: Vec<f64>,
    pub preset: usize,
    pub report: ChartReport,
}

/// Trendline presets the modal cycles through.
pub const CHART_PRESETS: &[&str] = &[
    "trend:linear forecast:2 error:percent:5 labels:value",
    "trend:poly2 error:stdev:1 labels:value",
    "trend:moving:3 error:stderr labels:share",
    "trend:exp forecast:2 error:percent:10 labels:value-category",
    "trend:log error:fixed:1 labels:category",
];

impl OfficeApp {
    pub fn new(kind: ThemeKind, mode: AppMode, demo: bool) -> Self {
        let locale = Locale::from_env();
        Self {
            kind,
            mode,
            locale,
            ribbon_tab: 1, // Home
            doc: if demo {
                Document::demo()
            } else {
                Document::default()
            },
            sheet: if demo {
                Sheet::demo()
            } else {
                Sheet::default()
            },
            extra_sheets: Vec::new(),
            sheet_index: 0,
            deck: if demo { Deck::demo() } else { Deck::default() },
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            a11y: SuiteA11y::load(),
            a11y_shared: ui::A11yShared::new(),
            kb_focus: false,
            status: if demo {
                locale.t("demo.loaded").into()
            } else {
                locale.t("new.document").into()
            },
            demo,
            sheet_edit: None,
            selected_shape: None,
            writer_block: 1,
            source_name: None,
            open_prompt: None,
            open_error: None,
            dirty: false,
            pending_confirm: None,
            find_prompt: None,
            find_cursor: 0,
            replace_prompt: None,
            filter_prompt: None,
            cf_prompt: None,
            dv_prompt: None,
            pivot_prompt: None,
            presenting: false,
            notes_focus: false,
            sort_ascending: false,
            sheet_anchor: None,
            sheet_clipboard: None,
            lint_report: None,
            dv_picker: None,
            info_panel: None,
            print_panel: None,
            rules_panel: None,
            chart_panel: None,
            merge_panel: None,
            tracked_panel: None,
            whatif_panel: None,
            whatif_view: 0,
            whatif_pending_apply: false,
            inspector_panel: None,
            inspector_pending_remove: false,
            links_panel: None,
            links_pending_break: false,
            bibliography_panel: None,
            bibliography_pending_cite: false,
            pdf_options_panel: None,
            pdf_options_pending_record: false,
            figures_panel: None,
            figures_pending_insert: false,
            autocorrect_panel: None,
            autocorrect_pending_add: false,
            readability_panel: None,
            readability_pending_record: false,
            subtotals_panel: None,
            subtotals_pending_add: false,
            defined_names_panel: None,
            defined_names_pending_record: false,
            consolidation_panel: None,
            consolidation_pending_record: false,
            handouts_panel: None,
            handouts_pending_record: false,
            slide_master_panel: None,
            slide_master_pending_record: false,
            print_titles_panel: None,
            print_titles_pending_record: false,
            theme_variants_panel: None,
            theme_variants_pending_record: false,
            cf_manager_panel: None,
            cf_manager_pending_record: false,
            cross_refs_panel: None,
            cross_refs_pending_record: false,
            slide_animation_panel: None,
            slide_animation_pending_record: false,
            slide_transitions_panel: None,
            slide_transitions_pending_record: false,
            writer_sections_panel: None,
            writer_sections_pending_record: false,
            footnote_manager_panel: None,
            footnote_manager_pending_record: false,
            doc_properties_panel: None,
            doc_properties_pending_record: false,
            presenter_view_panel: None,
            presenter_view_pending_record: false,
            data_connections_panel: None,
            data_connections_pending_record: false,
            dv_manager_panel: None,
            dv_manager_pending_record: false,
            master_document_panel: None,
            master_document_pending_record: false,
            custom_shows_panel: None,
            custom_shows_pending_record: false,
            sparklines_panel: None,
            sparklines_pending_record: false,
            array_formulas_panel: None,
            array_formulas_pending_record: false,
            equations_panel: None,
            equations_pending_record: false,
            text_boxes_panel: None,
            text_boxes_pending_record: false,
            solver_panel: None,
            solver_pending_record: false,
        }
    }

    /// Load a read-only OOXML/ODF import (see `crate::import`)
    /// into the matching surface and switch to it. The status
    /// line carries the import summary, including any
    /// unsupported features that were not imported.
    pub fn load_imported(&mut self, imported: ImportedOffice, source_name: &str) {
        let summary = imported.report().summary();
        match imported {
            ImportedOffice::Writer { document, .. } => {
                self.doc = document;
                self.mode = AppMode::Writer;
                self.writer_block = 0;
            }
            ImportedOffice::Sheets { mut sheets, report } => {
                let active = report.active_sheet.min(sheets.len().saturating_sub(1));
                self.sheet = sheets.remove(active);
                self.sheet_index = active;
                self.extra_sheets = sheets
                    .into_iter()
                    .enumerate()
                    .map(|(i, sh)| (if i >= active { i + 1 } else { i }, sh))
                    .collect();
                self.mode = AppMode::Sheets;
                self.sheet_edit = None;
            }
            ImportedOffice::Slides { deck, .. } => {
                self.deck = deck;
                self.mode = AppMode::Slides;
                self.selected_shape = None;
            }
        }
        self.demo = false;
        self.dirty = false;
        self.notes_focus = false;
        self.source_name = Some(source_name.to_string());
        self.open_error = None;
        self.open_prompt = None;
        self.status = if self.extra_sheets.is_empty() {
            format!("{source_name}: {summary}")
        } else {
            format!(
                "{source_name}: {summary} {} sheet(s) on the bottom tabs; \
                 Save writes all sheets (.crabworkbook); Export writes .xlsx and .ods.",
                self.extra_sheets.len() + 1
            )
        };
    }

    /// Open an Office file from disk into the matching surface
    /// (read-only import). On failure the current document is
    /// left untouched and the error is kept for the in-window
    /// error state; returns whether the import succeeded.
    pub fn open_path(&mut self, path: &std::path::Path) -> bool {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        // Crabby own formats and plain interchange formats open
        // directly into their surface (round-trip with Save /
        // Export); OOXML/ODF goes through the read-only importer.
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            ext.as_str(),
            "crabdoc"
                | "crabsheet"
                | "crabworkbook"
                | "crabdeck"
                | "md"
                | "markdown"
                | "txt"
                | "csv"
        ) {
            return self.open_text_format(path, &name, &ext);
        }
        match import_path(path) {
            Ok(imported) => {
                self.load_imported(imported, &name);
                true
            }
            Err(e) => {
                self.open_prompt = None;
                self.status = self.locale.tf("open.failed", &[&name]);
                self.open_error = Some(format!("{name}: {e}"));
                false
            }
        }
    }

    fn open_text_format(&mut self, path: &std::path::Path, name: &str, ext: &str) -> bool {
        let fail = |app: &mut Self, e: String| {
            app.open_prompt = None;
            app.status = app.locale.tf("open.failed", &[&name]);
            app.open_error = Some(format!("{name}: {e}"));
            false
        };
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => return fail(self, e.to_string()),
        };
        let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name);
        match ext {
            "crabdoc" => match Document::from_own_format(&text) {
                Ok(doc) => {
                    self.doc = doc;
                    self.mode = AppMode::Writer;
                    self.writer_block = 0;
                }
                Err(e) => return fail(self, e),
            },
            "crabsheet" => match Sheet::from_own_format(&text) {
                Ok(sheet) => {
                    self.sheet = sheet;
                    self.extra_sheets.clear();
                    self.sheet_index = 0;
                    self.mode = AppMode::Sheets;
                }
                Err(e) => return fail(self, e),
            },
            "crabworkbook" => match Sheet::workbook_from_own_format(&text) {
                Ok((mut sheets, active)) => {
                    let active = active.min(sheets.len().saturating_sub(1));
                    self.sheet = sheets.remove(active);
                    self.sheet_index = active;
                    self.extra_sheets = sheets
                        .into_iter()
                        .enumerate()
                        .map(|(i, sh)| (if i >= active { i + 1 } else { i }, sh))
                        .collect();
                    self.mode = AppMode::Sheets;
                }
                Err(e) => return fail(self, e),
            },
            "crabdeck" => match Deck::from_own_format(&text) {
                Ok(deck) => {
                    self.deck = deck;
                    self.mode = AppMode::Slides;
                    self.selected_shape = None;
                }
                Err(e) => return fail(self, e),
            },
            "md" | "markdown" => {
                self.doc = Document::from_markdown(stem, &text);
                self.mode = AppMode::Writer;
                self.writer_block = 0;
            }
            "txt" => {
                self.doc = Document::from_plain_text(stem, &text);
                self.mode = AppMode::Writer;
                self.writer_block = 0;
            }
            "csv" => {
                self.sheet = Sheet::from_csv(stem, &text);
                self.extra_sheets.clear();
                self.sheet_index = 0;
                self.mode = AppMode::Sheets;
            }
            _ => return fail(self, "unsupported format".into()),
        }
        self.demo = false;
        self.dirty = false;
        self.notes_focus = false;
        self.source_name = Some(name.to_string());
        self.open_error = None;
        self.open_prompt = None;
        self.sheet_edit = None;
        self.status = self.locale.tf("open.done", &[name, self.mode.name()]);
        true
    }

    /// Switch the active worksheet by tab index, keeping edits
    /// on every sheet. Returns false for an unknown tab.
    pub fn switch_sheet(&mut self, index: usize) -> bool {
        if index == self.sheet_index {
            return true;
        }
        let Some(pos) = self.extra_sheets.iter().position(|(i, _)| *i == index) else {
            return false;
        };
        let (_, target) = self.extra_sheets.remove(pos);
        let old = std::mem::replace(&mut self.sheet, target);
        self.extra_sheets.push((self.sheet_index, old));
        self.extra_sheets.sort_by_key(|(i, _)| *i);
        self.sheet_index = index;
        self.sheet_edit = None;
        self.sheet_anchor = None;
        self.recalc_workbook_ui();
        self.status = format!(
            "Sheet {} of {}: {}. Save writes all sheets (.crabworkbook); Export writes .xlsx and .ods.",
            index + 1,
            self.extra_sheets.len() + 1,
            self.sheet.name
        );
        true
    }

    pub fn add_sheet(&mut self) {
        let index = self
            .extra_sheets
            .iter()
            .map(|(i, _)| *i)
            .chain([self.sheet_index])
            .max()
            .unwrap_or(0)
            + 1;
        let old = std::mem::replace(&mut self.sheet, Sheet::new(format!("Sheet{}", index + 1)));
        self.extra_sheets.push((self.sheet_index, old));
        self.extra_sheets.sort_by_key(|(i, _)| *i);
        self.sheet_index = index;
        self.sheet_edit = None;
        self.recalc_workbook_ui();
        self.status = format!("Added {}.", self.sheet.name);
    }

    /// Save button / Ctrl+S: really write the Crabby format file
    /// (the imported Office source is never overwritten).
    pub fn save_to_disk(&mut self) {
        let (name, payload) = self.save_payload();
        let result = write_payload_atomic(std::path::Path::new(&name), payload.as_bytes());
        if result.is_ok() {
            self.dirty = false;
        }
        self.status = match result {
            Ok(()) => format!(
                "Saved {name} in the working directory.{}",
                if self.mode == AppMode::Sheets && !self.extra_sheets.is_empty() {
                    " All sheets are in this workbook file."
                } else {
                    ""
                }
            ),
            Err(e) => format!("Save failed: {e}"),
        };
    }

    /// Interchange export payload: Writer `.docx`
    /// (`export_to_disk` also writes the same document as
    /// `.odt`), Sheets `.xlsx` (every worksheet tab, active
    /// tab preserved; `export_to_disk` also writes the same
    /// workbook as `.ods`), Slides `.pptx` (`export_to_disk`
    /// also writes the same deck as `.odp` and the outline
    /// text next to it).
    /// Every worksheet in tab order plus the active position.
    pub fn ordered_sheets(&self) -> (Vec<Sheet>, usize) {
        let mut ordered: Vec<(usize, Sheet)> = self.extra_sheets.clone();
        ordered.push((self.sheet_index, self.sheet.clone()));
        ordered.sort_by_key(|(i, _)| *i);
        let active = ordered
            .iter()
            .position(|(i, _)| *i == self.sheet_index)
            .unwrap_or(0);
        (ordered.into_iter().map(|(_, sh)| sh).collect(), active)
    }

    /// Workbook recalc (Leap-23 cross-sheet formulas): assemble
    /// every tab in order, recalculate, write back. Called
    /// after every Sheets edit so `Sheet2!A1` dependents on
    /// other tabs refresh immediately.
    pub fn recalc_workbook_ui(&mut self) {
        if self.extra_sheets.is_empty() {
            // Still link self so qualified self-refs and 3-D
            // single-sheet spans resolve.
            let mut one = vec![self.sheet.clone()];
            recalc_workbook(&mut one);
            self.sheet = one.into_iter().next().unwrap();
            return;
        }
        let mut ordered: Vec<(usize, Sheet)> = self.extra_sheets.clone();
        ordered.push((self.sheet_index, self.sheet.clone()));
        ordered.sort_by_key(|(i, _)| *i);
        let indices: Vec<usize> = ordered.iter().map(|(i, _)| *i).collect();
        let mut sheets: Vec<Sheet> = ordered.into_iter().map(|(_, sh)| sh).collect();
        recalc_workbook(&mut sheets);
        self.extra_sheets.clear();
        for (index, sheet) in indices.into_iter().zip(sheets) {
            if index == self.sheet_index {
                self.sheet = sheet;
            } else {
                self.extra_sheets.push((index, sheet));
            }
        }
        self.extra_sheets.sort_by_key(|(i, _)| *i);
    }

    pub fn export_payload(&self) -> (String, Vec<u8>) {
        let (name, _) = self.save_payload();
        let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(&name);
        match self.mode {
            AppMode::Writer => (format!("{stem}.docx"), export_docx(&self.doc)),
            AppMode::Sheets => {
                let mut ordered: Vec<(usize, Sheet)> = self.extra_sheets.clone();
                ordered.push((self.sheet_index, self.sheet.clone()));
                ordered.sort_by_key(|(i, _)| *i);
                let active = ordered
                    .iter()
                    .position(|(i, _)| *i == self.sheet_index)
                    .unwrap_or(0);
                let sheets: Vec<Sheet> = ordered.into_iter().map(|(_, sh)| sh).collect();
                (format!("{stem}.xlsx"), export_xlsx(&sheets, active))
            }
            AppMode::Slides => (format!("{stem}.pptx"), export_pptx(&self.deck)),
        }
    }

    pub fn export_to_disk(&mut self) {
        let (name, payload) = self.export_payload();
        // Writer export also writes the document as .odt next
        // to the .docx, Sheets export also writes the workbook
        // as .ods next to the .xlsx, and Slides export also
        // writes the deck as .odp plus the outline text next
        // to the .pptx, so both interchange forms are one
        // click away.
        let mut secondaries: Vec<(String, Vec<u8>)> = Vec::new();
        if self.mode == AppMode::Writer {
            let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(&name);
            secondaries.push((format!("{stem}.odt"), export_odt(&self.doc)));
        } else if self.mode == AppMode::Sheets {
            let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(&name);
            let mut ordered: Vec<(usize, Sheet)> = self.extra_sheets.clone();
            ordered.push((self.sheet_index, self.sheet.clone()));
            ordered.sort_by_key(|(i, _)| *i);
            let active = ordered
                .iter()
                .position(|(i, _)| *i == self.sheet_index)
                .unwrap_or(0);
            let sheets: Vec<Sheet> = ordered.into_iter().map(|(_, sh)| sh).collect();
            secondaries.push((format!("{stem}.ods"), export_ods(&sheets, active)));
        } else if self.mode == AppMode::Slides {
            let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(&name);
            secondaries.push((format!("{stem}.odp"), export_odp(&self.deck)));
            secondaries.push((
                format!("{stem}-outline.txt"),
                self.deck.outline().into_bytes(),
            ));
        }
        self.status = match write_payload_atomic(std::path::Path::new(&name), &payload) {
            Ok(()) => {
                let mut written = vec![name];
                let mut failed: Vec<String> = Vec::new();
                for (other_name, other_payload) in secondaries {
                    match write_payload_atomic(std::path::Path::new(&other_name), &other_payload) {
                        Ok(()) => written.push(other_name),
                        Err(e) => failed.push(format!("{other_name}: {e}")),
                    }
                }
                if failed.is_empty() {
                    format!("Exported {} in the working directory.", written.join(", "))
                } else {
                    format!(
                        "Exported {}; failed: {}.",
                        written.join(", "),
                        failed.join("; ")
                    )
                }
            }
            Err(e) => format!("Export failed: {e}"),
        };
    }

    /// File > Open / Ctrl+O: raise the in-window path prompt.
    pub fn begin_open(&mut self) {
        self.open_error = None;
        self.open_prompt = Some(String::new());
        self.status = self.locale.t("open.prompt").into();
    }

    /// Confirm the Open prompt (Enter while it is up).
    pub fn confirm_open(&mut self) {
        let Some(raw) = self.open_prompt.take() else {
            return;
        };
        let path = raw.trim().trim_matches('"');
        if path.is_empty() {
            self.status = self.locale.t("open.empty").into();
            return;
        }
        self.open_path(std::path::Path::new(path));
    }

    /// Esc: cancel the Open prompt or dismiss the error state.
    pub fn escape(&mut self) {
        if self.pending_confirm.take().is_some() {
            self.status = self.locale.t("cancelled.edits").into();
        } else if self.inspector_panel.take().is_some() {
            self.inspector_pending_remove = false;
            self.status = "Document inspector closed. Document unchanged.".into();
        } else if self.links_panel.take().is_some() {
            self.links_pending_break = false;
            self.status = "External links closed. Document unchanged.".into();
        } else if self.bibliography_panel.take().is_some() {
            self.bibliography_pending_cite = false;
            self.status = "Bibliography closed. Document unchanged.".into();
        } else if self.pdf_options_panel.take().is_some() {
            self.pdf_options_pending_record = false;
            self.status = "PDF export options closed. Nothing exported.".into();
        } else if self.figures_panel.take().is_some() {
            self.figures_pending_insert = false;
            self.status = "Table of figures + index closed. Document unchanged.".into();
        } else if self.autocorrect_panel.take().is_some() {
            self.autocorrect_pending_add = false;
            self.status = "Autocorrect closed. Document unchanged.".into();
        } else if self.readability_panel.take().is_some() {
            self.readability_pending_record = false;
            self.status = "Readability closed. Document unchanged.".into();
        } else if self.subtotals_panel.take().is_some() {
            self.subtotals_pending_add = false;
            self.status = "Subtotals closed. Sheet unchanged.".into();
        } else if self.defined_names_panel.take().is_some() {
            self.defined_names_pending_record = false;
            self.status = "Defined names closed. Sheet unchanged.".into();
        } else if self.consolidation_panel.take().is_some() {
            self.consolidation_pending_record = false;
            self.status = "Consolidation closed. Sheet unchanged.".into();
        } else if self.handouts_panel.take().is_some() {
            self.handouts_pending_record = false;
            self.status = "Handouts closed. Deck unchanged; nothing printed.".into();
        } else if self.slide_master_panel.take().is_some() {
            self.slide_master_pending_record = false;
            self.status = "Slide master closed. Deck unchanged; nothing exported.".into();
        } else if self.print_titles_panel.take().is_some() {
            self.print_titles_pending_record = false;
            self.status = "Print titles closed. Sheet unchanged; nothing printed.".into();
        } else if self.theme_variants_panel.take().is_some() {
            self.theme_variants_pending_record = false;
            self.status = "Theme variants closed. Document unchanged; nothing exported.".into();
        } else if self.cf_manager_panel.take().is_some() {
            self.cf_manager_pending_record = false;
            self.status = "Conditional-format manager closed. Sheet unchanged.".into();
        } else if self.cross_refs_panel.take().is_some() {
            self.cross_refs_pending_record = false;
            self.status = "Cross-references closed. Document unchanged.".into();
        } else if self.slide_animation_panel.take().is_some() {
            self.slide_animation_pending_record = false;
            self.status = "Animation closed. Deck unchanged; nothing played or exported.".into();
        } else if self.slide_transitions_panel.take().is_some() {
            self.slide_transitions_pending_record = false;
            self.status = "Transitions closed. Deck unchanged; nothing played or exported.".into();
        } else if self.writer_sections_panel.take().is_some() {
            self.writer_sections_pending_record = false;
            self.status = "Sections closed. Document unchanged.".into();
        } else if self.footnote_manager_panel.take().is_some() {
            self.footnote_manager_pending_record = false;
            self.status = "Footnotes closed. Document unchanged.".into();
        } else if self.dv_manager_panel.take().is_some() {
            self.dv_manager_pending_record = false;
        } else if self.data_connections_panel.take().is_some() {
            self.data_connections_pending_record = false;
        } else if self.presenter_view_panel.take().is_some() {
            self.presenter_view_pending_record = false;
        } else if self.master_document_panel.take().is_some() {
            self.master_document_pending_record = false;
        } else if self.custom_shows_panel.take().is_some() {
            self.custom_shows_pending_record = false;
        } else if self.solver_panel.take().is_some() {
            self.solver_pending_record = false;
        } else if self.text_boxes_panel.take().is_some() {
            self.text_boxes_pending_record = false;
        } else if self.equations_panel.take().is_some() {
            self.equations_pending_record = false;
        } else if self.array_formulas_panel.take().is_some() {
            self.array_formulas_pending_record = false;
        } else if self.sparklines_panel.take().is_some() {
            self.sparklines_pending_record = false;
        } else if self.doc_properties_panel.take().is_some() {
            self.doc_properties_pending_record = false;
            self.status =
                "Properties closed. Document unchanged; nothing written into any file.".into();
        } else if self.whatif_panel.take().is_some() {
            self.whatif_pending_apply = false;
            self.status = "What-if closed. Sheet unchanged.".into();
        } else if self.tracked_panel.take().is_some() {
            self.status = "Tracked changes closed. Document unchanged.".into();
        } else if self.merge_panel.take().is_some() {
            self.status = "Mail merge closed. Document and sheet unchanged.".into();
        } else if self.chart_panel.take().is_some() {
            self.status = "Chart analytics closed. Sheet unchanged.".into();
        } else if self.rules_panel.take().is_some() {
            self.status = self.locale.t("rules.closed").into();
        } else if self.dv_picker.take().is_some() {
            self.status = self.locale.t("dv.picker.closed").into();
        } else if self.print_panel.take().is_some() {
            self.status = "Print / PDF model closed. Document unchanged.".into();
        } else if self.info_panel.take().is_some() {
            self.status = "Panel closed. Document unchanged.".into();
        } else if self.lint_report.take().is_some() {
            self.status = "Lint panel closed. Document unchanged.".into();
        } else if self.presenting {
            self.presenting = false;
            self.status = self.locale.t("presenter.closed").into();
        } else if self.cf_prompt.take().is_some() {
            self.status = "Conditional formatting unchanged.".into();
        } else if self.dv_prompt.take().is_some() {
            self.status = "Data validation unchanged.".into();
        } else if self.pivot_prompt.take().is_some() {
            self.status = "Pivot builder cancelled; sheet unchanged.".into();
        } else if self.filter_prompt.take().is_some() {
            self.status = "Filter criterion unchanged.".into();
        } else if self.replace_prompt.take().is_some() {
            self.status = self.locale.t("replace.closed").into();
        } else if self.find_prompt.take().is_some() {
            self.status = self.locale.t("find.closed").into();
        } else if self.notes_focus {
            self.notes_focus = false;
            self.status = self.locale.t("notes.saved").into();
        } else if self.open_prompt.take().is_some() {
            self.status = self.locale.t("open.cancelled").into();
        } else if self.open_error.take().is_some() {
            self.status = self.locale.t("dismissed").into();
        }
    }

    /// Ctrl+F / Find button: in-window Find prompt (Writer).
    pub fn begin_find(&mut self) {
        if self.mode == AppMode::Sheets {
            self.status = self.locale.t("find.writer.only").into();
            return;
        }
        self.open_error = None;
        self.find_prompt = Some(String::new());
        self.find_cursor = 0;
        self.status = self.locale.t("find.prompt").into();
    }

    /// Enter in the Find prompt: jump to the next match, cycling.
    pub fn confirm_find(&mut self) {
        let Some(needle) = self.find_prompt.clone() else {
            return;
        };
        if needle.trim().is_empty() {
            self.status = self.locale.t("find.empty").into();
            return;
        }
        if self.mode == AppMode::Slides {
            // Deck-wide find (BOS refill model): cycle hits
            // across shape text and speaker notes, jumping to
            // the hit's slide.
            let hits = self.deck.find(&needle);
            if hits.is_empty() {
                self.status = self.locale.tf("find.nomatch", &[&needle]);
                return;
            }
            let idx = self.find_cursor % hits.len();
            self.deck.current = hits[idx].0;
            self.selected_shape = hits[idx].1;
            self.find_cursor = idx + 1;
            self.status = self.locale.tf(
                "find.match",
                &[&(idx + 1).to_string(), &hits.len().to_string(), &needle],
            );
            return;
        }
        let hits = self.doc.find(&needle);
        if hits.is_empty() {
            self.status = self.locale.tf("find.nomatch", &[&needle]);
            return;
        }
        let idx = self.find_cursor % hits.len();
        self.writer_block = hits[idx].0;
        self.find_cursor = idx + 1;
        self.status = self.locale.tf(
            "find.match",
            &[&(idx + 1).to_string(), &hits.len().to_string(), &needle],
        );
    }

    /// Ctrl+H / Replace button: two-field Replace prompt
    /// (Writer). The model replace-all existed without a GUI;
    /// this wires it with an honest count in the status line.
    pub fn begin_replace(&mut self) {
        if self.mode == AppMode::Sheets {
            self.status = self.locale.t("replace.writer.only").into();
            return;
        }
        self.open_error = None;
        self.find_prompt = None;
        self.replace_prompt = Some((String::new(), String::new(), false));
        self.status = self.locale.t("replace.prompt").into();
    }

    /// Enter in the Replace prompt: advance to the replacement
    /// field, then run replace-all (one undo step in the model).
    pub fn confirm_replace(&mut self) {
        let Some((needle, replacement, editing_replacement)) = self.replace_prompt.clone() else {
            return;
        };
        if !editing_replacement {
            if needle.is_empty() {
                self.status = self.locale.t("replace.empty").into();
                return;
            }
            let hits = if self.mode == AppMode::Slides {
                self.deck.find(&needle).len()
            } else {
                self.doc.find(&needle).len()
            };
            self.replace_prompt = Some((needle.clone(), replacement, true));
            self.status = self
                .locale
                .tf("replace.count", &[&needle, &hits.to_string()]);
            return;
        }
        self.replace_prompt = None;
        let n = if self.mode == AppMode::Slides {
            self.deck.replace_all(&needle, &replacement)
        } else {
            self.doc.replace_all(&needle, &replacement)
        };
        if n > 0 {
            self.dirty = true;
        }
        self.status = self.locale.tf("replace.done", &[&n.to_string(), &needle]);
    }

    /// Host clock anchor for dynamic filters (Leap-19):
    /// today's Excel serial in UTC. The model has no clock;
    /// the UI supplies it and the anchor is stored in the
    /// filter label, so `dynamic:today` in the prompt means
    /// the real today at apply time and stays auditable.
    /// UTC, not host-local: the platform layer exposes no
    /// zone here, and the label shows the exact date used.
    pub fn today_serial() -> Option<i64> {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as i64;
        unix_to_excel_serial(secs, 0)
    }

    /// Data > Re-anchor filters (Leap-19): move every
    /// date-kind dynamic filter (this sheet and the other
    /// workbook tabs) to today, so an imported or
    /// yesterday-anchored `this-month` window means this
    /// month again. Reports exact counts; no-op is said.
    pub fn reanchor_filters(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Re-anchor filters is a Sheets action.".into();
            return;
        }
        let Some(today) = Self::today_serial() else {
            self.status = "Re-anchor filters: host clock is outside the supported range.".into();
            return;
        };
        self.reanchor_filters_at(today);
    }

    /// [`Self::reanchor_filters`] with a stated anchor day
    /// (tests, host-supplied clock).
    pub fn reanchor_filters_at(&mut self, reference_serial: i64) {
        let mut total = self.sheet.reanchor_dynamic_filters(reference_serial);
        // Leap-21: time-period CF rules re-anchor with filters.
        let mut cf_changed = self.sheet.reanchor_time_period_rules(reference_serial);
        for (_, sheet) in &mut self.extra_sheets {
            let r = sheet.reanchor_dynamic_filters(reference_serial);
            total.changed += r.changed;
            total.already_current += r.already_current;
            total.from_imported_bounds += r.from_imported_bounds;
            total.not_date_kinds += r.not_date_kinds;
            cf_changed += sheet.reanchor_time_period_rules(reference_serial);
        }
        if total.changed > 0 || cf_changed > 0 {
            self.dirty = true;
        }
        let (visible, rows) = self.sheet.filter_counts();
        self.status = if total.changed == 0
            && total.already_current == 0
            && total.not_date_kinds == 0
            && cf_changed == 0
        {
            "No dynamic filters or time-period rules to re-anchor.".into()
        } else {
            format!(
                    "Re-anchored to today (UTC): {}; {cf_changed} time-period rule(s). {visible} of {rows} data rows visible.",
                    total.label()
                )
        };
    }

    /// Data > Filter (Leap-17): first press installs an
    /// AutoFilter over the used range (header row 1) when
    /// none exists; with a filter present it opens the
    /// criterion prompt for the selected column, prefilled
    /// with that column's current criterion. Values are
    /// comma-separated checkbox values (plus `(blanks)`), or
    /// a comparison/custom form: `>100`, `>=20 and <30`,
    /// `contains:foo`, `begins:`, `ends:`, `notcontains:`,
    /// or a Leap-18 form: `top:10`, `bottom:10%`,
    /// `colour:FF0000`, `fontcolour:none`, `above-average`,
    /// `dynamic:today@2026-12-18` (explicit reference date;
    /// the model has no clock). Empty clears the column.
    pub fn begin_filter(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Filter is a Sheets action.".into();
            return;
        }
        if self.sheet.filter.is_none() {
            let Some((max_col, max_row)) = self.sheet.used_range() else {
                self.status = "Filter: the sheet is empty.".into();
                return;
            };
            if max_row < 1 {
                self.status = "Filter: need a header row plus data rows.".into();
                return;
            }
            let (lo, hi) = match self.sheet_range() {
                Some((lo, hi)) if hi.row > lo.row => (lo, hi),
                _ => (CellAddr::new(0, 0), CellAddr::new(max_col, max_row)),
            };
            if self.sheet.set_filter(AutoFilter {
                lo,
                hi,
                criteria: std::collections::BTreeMap::new(),
            }) {
                self.dirty = true;
                self.status = format!(
                    "AutoFilter on {}:{} - select a column and press Filter again to set its criterion; Clear filter removes it.",
                    lo.name(),
                    hi.name()
                );
            }
            return;
        }
        let col = self.sheet.selected.col;
        let current = self
            .sheet
            .filter
            .as_ref()
            .and_then(|f| f.criteria.get(&col))
            .map(|c| c.label())
            .unwrap_or_default();
        self.open_error = None;
        self.filter_prompt = Some((col, current));
        self.status = format!(
            "Filter column {}: North,South,(blanks), >100, contains:foo, top:10, colour:FF0000, above-average, dynamic:today (anchored to today UTC) or dynamic:today@2026-12-18. Enter applies, Esc cancels.",
            CellAddr::col_letters(col)
        );
    }

    /// Enter in the filter prompt: parse + apply to the
    /// prompt's column. An unparseable criterion keeps the
    /// prompt up and says so; nothing is half-applied.
    pub fn confirm_filter(&mut self) {
        let Some((col, buf)) = self.filter_prompt.clone() else {
            return;
        };
        if self
            .sheet
            .set_filter_column_text_at(col, &buf, Self::today_serial())
        {
            self.filter_prompt = None;
            self.dirty = true;
            let (visible, total) = self.sheet.filter_counts();
            self.status = if buf.trim().is_empty() {
                format!(
                    "Filter column {} cleared - {visible} of {total} data rows visible.",
                    CellAddr::col_letters(col)
                )
            } else {
                format!(
                    "Filter column {}: {} - {visible} of {total} data rows visible.",
                    CellAddr::col_letters(col),
                    buf.trim()
                )
            };
        } else {
            self.status = format!(
                "Filter criterion not understood: {buf:?}. Use values, >100, contains:foo, top:10, colour:FF0000, above-average, or dynamic:today / dynamic:today@2026-12-18."
            );
        }
    }

    /// Data > Conditional (Leap-20): prompt for a rule over
    /// the selected range (or the used range when a single
    /// cell is selected). Enter adds it; the grid then renders
    /// effective formats live.
    pub fn begin_conditional(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Conditional formatting is a Sheets action.".into();
            return;
        }
        let (lo, hi) = match self.sheet_range() {
            Some(range) => range,
            None => match self.sheet.used_range() {
                Some((max_col, max_row)) => (CellAddr::new(0, 0), CellAddr::new(max_col, max_row)),
                None => {
                    self.status = "Conditional formatting: the sheet is empty.".into();
                    return;
                }
            },
        };
        self.open_error = None;
        self.cf_prompt = Some((lo, hi, String::new()));
        self.status = format!(
            "Conditional formatting {}:{}: >100, contains:done, duplicate, top:10, above-average, formula:$A1>50, scale:F8696B-FFEB84-63BE7B, bar:638EC6, icons:3traffic, time:this-month, with fill:FFC7CE ink:9C0006 bold stop. Enter adds, Esc cancels.",
            lo.name(),
            hi.name()
        );
    }

    /// Enter in the conditional prompt: parse + add the rule.
    /// `clear` removes rules intersecting the range instead.
    /// An unparseable rule keeps the prompt up; nothing is
    /// half-applied.
    pub fn confirm_conditional(&mut self) {
        let Some((lo, hi, buf)) = self.cf_prompt.clone() else {
            return;
        };
        if buf.trim().eq_ignore_ascii_case("clear") {
            let removed = self.sheet.clear_cf_rules_in(lo, hi);
            self.cf_prompt = None;
            if removed > 0 {
                self.dirty = true;
            }
            self.status = format!(
                "Cleared {removed} conditional rule(s) intersecting {}:{}.",
                lo.name(),
                hi.name()
            );
            return;
        }
        match crate::sheet::CfRule::parse_at(&buf, lo, hi, Self::today_serial()) {
            Some(rule) if self.sheet.add_cf_rule(rule.clone()) => {
                self.cf_prompt = None;
                self.dirty = true;
                let matches = self.sheet.cf_match_count(&rule);
                self.status = format!(
                    "Conditional rule added: {} ({matches} cell(s) match now; {} rule(s) on sheet).",
                    rule.label(),
                    self.sheet.cf_rules.len()
                );
            }
            _ => {
                self.status = format!(
                    "Conditional rule not understood: {buf:?}. Use >100, between 10 20, contains:done, duplicate, top:10, above-average, formula:$A1>50, scale:F8696B-63BE7B, bar:638EC6, icons:3traffic, time:today, or clear."
                );
            }
        }
    }

    /// Data > Clear conditional: remove rules intersecting
    /// the selection (or all rules for a single cell).
    pub fn clear_conditional(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Conditional formatting is a Sheets action.".into();
            return;
        }
        let (lo, hi) = match self.sheet_range() {
            Some(range) => range,
            None => (
                CellAddr::new(0, 0),
                CellAddr::new(u32::MAX / 2, u32::MAX / 2),
            ),
        };
        let removed = self.sheet.clear_cf_rules_in(lo, hi);
        if removed > 0 {
            self.dirty = true;
            self.status = format!("Cleared {removed} conditional rule(s).");
        } else {
            self.status = "No conditional rules to clear.".into();
        }
    }

    /// Data > Validate (Leap-22): prompt for a validation
    /// rule over the selected range (or used range).
    pub fn begin_validate(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Data validation is a Sheets action.".into();
            return;
        }
        let (lo, hi) = match self.sheet_range() {
            Some(range) => range,
            None => match self.sheet.used_range() {
                Some((max_col, max_row)) => (CellAddr::new(0, 0), CellAddr::new(max_col, max_row)),
                None => {
                    self.status = "Data validation: the sheet is empty.".into();
                    return;
                }
            },
        };
        self.open_error = None;
        self.dv_prompt = Some((lo, hi, String::new()));
        self.status = format!(
            "Data validation {}:{}: whole between 1 10, decimal >0, list:Red,Green,Blue, list:$F$1:$F$3, date >=2026-01-01, textlen <=20, custom:$A1>0, with no-blank warn info msg:<text>. Enter adds, Esc cancels.",
            lo.name(),
            hi.name()
        );
    }

    /// Enter in the validation prompt: parse + add the rule.
    /// `clear` removes rules intersecting the range instead.
    pub fn confirm_validate(&mut self) {
        let Some((lo, hi, buf)) = self.dv_prompt.clone() else {
            return;
        };
        if buf.trim().eq_ignore_ascii_case("clear") {
            let removed = self.sheet.clear_dv_rules_in(lo, hi);
            self.dv_prompt = None;
            if removed > 0 {
                self.dirty = true;
            }
            self.status = format!(
                "Cleared {removed} validation rule(s) intersecting {}:{}.",
                lo.name(),
                hi.name()
            );
            return;
        }
        match crate::sheet::DvRule::parse(&buf, lo, hi) {
            Some(rule) if self.sheet.add_dv_rule(rule.clone()) => {
                self.dv_prompt = None;
                self.dirty = true;
                let (_, invalid) = self.sheet.dv_invalid_cells(0);
                self.status = format!(
                    "Validation rule added: {} ({invalid} invalid cell(s) circled; {} rule(s) on sheet).",
                    rule.label(),
                    self.sheet.dv_rules.len()
                );
            }
            _ => {
                self.status = format!(
                    "Validation rule not understood: {buf:?}. Use whole between 1 10, decimal >0, list:Red,Green,Blue, date >=2026-01-01, textlen <=20, custom:$A1>0, or clear."
                );
            }
        }
    }

    /// Data > Clear validation.
    pub fn clear_validate(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Data validation is a Sheets action.".into();
            return;
        }
        let (lo, hi) = match self.sheet_range() {
            Some(range) => range,
            None => (
                CellAddr::new(0, 0),
                CellAddr::new(u32::MAX / 2, u32::MAX / 2),
            ),
        };
        let removed = self.sheet.clear_dv_rules_in(lo, hi);
        if removed > 0 {
            self.dirty = true;
            self.status = format!("Cleared {removed} validation rule(s).");
        } else {
            self.status = "No validation rules to clear.".into();
        }
    }

    /// Data > Pick (Leap-27): open the in-window dropdown
    /// picker for the selected cell when a list validation
    /// rule with the dropdown shown covers it. Honest refusal
    /// (status line, no picker) when there is no such rule or
    /// the list is empty right now.
    pub fn begin_dv_picker(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Data validation is a Sheets action.".into();
            return;
        }
        let addr = self.sheet.selected;
        match self.sheet.dv_dropdown_choices(addr) {
            Some(choices) if !choices.is_empty() => {
                let current = self.sheet.display(addr);
                let highlight = choices
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(&current))
                    .unwrap_or(0);
                self.open_error = None;
                self.sheet_edit = None;
                self.status = self.locale.tf(
                    "dv.picker.prompt",
                    &[&addr.name(), &choices.len().to_string()],
                );
                self.dv_picker = Some((addr, choices, highlight));
            }
            Some(_) => {
                self.status = self.locale.tf("dv.picker.empty", &[&addr.name()]);
            }
            None => {
                self.status = self.locale.tf("dv.picker.none", &[&addr.name()]);
            }
        }
    }

    /// Move the picker highlight (wraps; no-op when closed).
    pub fn dv_picker_move(&mut self, delta: i32) {
        if let Some((_, choices, highlight)) = &mut self.dv_picker {
            if !choices.is_empty() {
                let n = choices.len() as i32;
                *highlight = (*highlight as i32 + delta).rem_euclid(n) as usize;
            }
        }
    }

    /// Apply the highlighted (or clicked) picker choice.
    /// `dv_apply_choice` re-checks the exact listed spelling
    /// and every covering rule, so a stale picker cannot
    /// smuggle an unlisted value past a Stop rule; a refusal
    /// keeps the picker up and says so.
    pub fn confirm_dv_picker(&mut self, index: Option<usize>) {
        let Some((addr, choices, highlight)) = self.dv_picker.clone() else {
            return;
        };
        let Some(choice) = choices.get(index.unwrap_or(highlight)).cloned() else {
            return;
        };
        if self.sheet.dv_apply_choice(addr, &choice) {
            self.dv_picker = None;
            self.dirty = true;
            self.recalc_workbook_ui();
            self.status = self
                .locale
                .tf("dv.picker.applied", &[&addr.name(), &choice]);
        } else {
            self.status = self
                .locale
                .tf("dv.picker.refused", &[&addr.name(), &choice]);
        }
    }

    /// Combined CF + DV rule rows for the rules manager:
    /// (is_conditional, index within its list, label).
    pub fn rules_rows(&self) -> Vec<(bool, usize, String)> {
        let mut rows: Vec<(bool, usize, String)> = self
            .sheet
            .cf_rules
            .iter()
            .enumerate()
            .map(|(i, rule)| {
                (
                    true,
                    i,
                    format!(
                        "{}: {} ({} matching)",
                        self.locale.t("rules.conditional"),
                        rule.label(),
                        self.sheet.cf_match_count(rule)
                    ),
                )
            })
            .collect();
        let (_, invalid) = self.sheet.dv_invalid_cells(0);
        rows.extend(self.sheet.dv_rules.iter().enumerate().map(|(i, rule)| {
            (
                false,
                i,
                format!(
                    "{}: {} [{}{}]",
                    self.locale.t("rules.validation"),
                    rule.label(),
                    rule.error_style.token(),
                    if i == 0 && invalid > 0 {
                        format!(", {invalid} invalid cell(s) total")
                    } else {
                        String::new()
                    }
                ),
            )
        }));
        rows
    }

    /// Data > Rules (Leap-31): modal manager over every CF
    /// and DV rule on the active sheet. Opens even when
    /// empty (honest empty state, delete refused).
    pub fn begin_rules(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Rules manager is a Sheets action.".into();
            return;
        }
        self.open_error = None;
        self.sheet_edit = None;
        let n = self.sheet.cf_rules.len() + self.sheet.dv_rules.len();
        self.status = self.locale.tf(
            "rules.prompt",
            &[
                &self.sheet.cf_rules.len().to_string(),
                &self.sheet.dv_rules.len().to_string(),
            ],
        );
        let _ = n;
        self.rules_panel = Some((0, false));
    }

    pub fn rules_move(&mut self, delta: i32) {
        let rows = self.rules_rows().len();
        if let Some((highlight, armed)) = &mut self.rules_panel {
            if rows > 0 {
                *highlight = (*highlight as i32 + delta).rem_euclid(rows as i32) as usize;
            }
            *armed = false;
        }
    }

    /// Two-step delete of the highlighted rule: first press
    /// arms and names the exact rule, second removes it
    /// (one undo step). Moving the highlight disarms.
    pub fn delete_selected_rule(&mut self) {
        let Some((highlight, armed)) = self.rules_panel else {
            return;
        };
        let rows = self.rules_rows();
        let Some((is_cf, index, label)) = rows.get(highlight).cloned() else {
            self.status = self.locale.t("rules.empty").into();
            return;
        };
        if !armed {
            self.rules_panel = Some((highlight, true));
            self.status = self.locale.tf("rules.delete_arm", &[&label]);
            return;
        }
        let removed = if is_cf {
            self.sheet.remove_cf_rule(index)
        } else {
            self.sheet.remove_dv_rule(index)
        };
        if removed {
            self.dirty = true;
            let remaining = self.sheet.cf_rules.len() + self.sheet.dv_rules.len();
            self.rules_panel = Some((highlight.min(remaining.saturating_sub(1)), false));
            self.status = self.locale.tf("rules.deleted", &[&label]);
        } else {
            self.rules_panel = Some((highlight, false));
            self.status = self.locale.t("rules.empty").into();
        }
    }

    /// Data > Chart (Leap-33): trendline / error bars /
    /// data labels over the selected range (labels +
    /// values, or one numeric column; a single-cell
    /// selection uses its column's numeric block under the
    /// header). Read-only modal; the sheet never changes.
    pub fn begin_chart(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("chart.sheets_only").into();
            return;
        }
        let sel = self.sheet.selected;
        let (lo, hi) = match self.sheet_anchor {
            Some(anchor) => (
                CellAddr::new(anchor.col.min(sel.col), anchor.row.min(sel.row)),
                CellAddr::new(anchor.col.max(sel.col), anchor.row.max(sel.row)),
            ),
            None => {
                // Column block: from the header row (row 0
                // when it holds text) down while numeric.
                let col = sel.col;
                let mut last = sel.row;
                while matches!(
                    self.sheet.value(CellAddr::new(col, last + 1)),
                    CellValue::Number(_)
                ) {
                    last += 1;
                }
                let first = if sel.row > 0
                    && matches!(
                        self.sheet.value(CellAddr::new(col, sel.row - 1)),
                        CellValue::Number(_)
                    ) {
                    let mut f = sel.row;
                    while f > 0
                        && matches!(
                            self.sheet.value(CellAddr::new(col, f - 1)),
                            CellValue::Number(_)
                        )
                    {
                        f -= 1;
                    }
                    f
                } else {
                    sel.row
                };
                // Include a text header directly above and
                // the label column to the left when present.
                let header = first > 0
                    && matches!(
                        self.sheet.value(CellAddr::new(col, first - 1)),
                        CellValue::Text(_)
                    );
                let top = if header { first - 1 } else { first };
                let left = if col > 0
                    && (first..=last).all(|r| {
                        !matches!(
                            self.sheet.value(CellAddr::new(col - 1, r)),
                            CellValue::Empty
                        )
                    }) {
                    col - 1
                } else {
                    col
                };
                (CellAddr::new(left, top), CellAddr::new(col, last))
            }
        };
        match series_from_sheet(&self.sheet, lo, hi) {
            Ok((title, labels, values)) if values.len() >= 2 => {
                let spec = ChartSpec::parse(CHART_PRESETS[0]).expect("preset parses");
                match analyse_chart(&labels, &values, spec) {
                    Ok(report) => {
                        self.status =
                            format!("Chart analytics: {} (Esc closes).", report.summary());
                        self.chart_panel = Some(ChartPanel {
                            title: if title.is_empty() {
                                format!("{}:{}", lo.name(), hi.name())
                            } else {
                                title
                            },
                            labels,
                            values,
                            preset: 0,
                            report,
                        });
                    }
                    Err(e) => self.status = format!("Chart analytics refused: {e}"),
                }
            }
            Ok(_) => self.status = self.locale.t("chart.none").into(),
            Err(e) => self.status = format!("Chart analytics refused: {e}"),
        }
    }

    /// Cycle the modal's trendline preset, recomputing
    /// from the same series. A preset the series refuses
    /// (e.g. exp over non-positive values) is named and
    /// the current report stays.
    pub fn cycle_chart(&mut self) {
        let Some(panel) = self.chart_panel.clone() else {
            return;
        };
        for step in 1..=CHART_PRESETS.len() {
            let preset = (panel.preset + step) % CHART_PRESETS.len();
            let spec = ChartSpec::parse(CHART_PRESETS[preset]).expect("preset parses");
            if let Ok(report) = analyse_chart(&panel.labels, &panel.values, spec) {
                self.status = format!("Chart analytics: {}", report.summary());
                self.chart_panel = Some(ChartPanel {
                    preset,
                    report,
                    ..panel
                });
                return;
            }
        }
        self.status = "No other trendline preset fits this series.".into();
    }

    /// Writer mail merge (Leap-34): template is the
    /// document text (`{{field}}` placeholders), records
    /// come from the sheet (header row + rows). Preview +
    /// plan only; refuses by name when fields, columns or
    /// records are missing.
    pub fn begin_mail_merge(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("merge.none").into();
            return;
        }
        let template = self.doc.plain_text();
        let Some((max_col, max_row)) = self.sheet.used_range() else {
            self.status = self.locale.t("merge.none").into();
            return;
        };
        let cols = (max_col + 1).min(32);
        let rows = (max_row + 1).min(1_001);
        let mut source_rows: Vec<Vec<String>> = Vec::new();
        for row in 0..rows {
            let mut cells = Vec::new();
            for col in 0..cols {
                cells.push(self.sheet.display(CellAddr::new(col, row)));
            }
            if cells.iter().any(|c| !c.trim().is_empty()) {
                source_rows.push(cells);
            }
        }
        let result = MergeSource::from_rows(source_rows).and_then(|source| {
            let mapping = FieldMapping::resolve(&template, &source, "")?;
            let plan = plan_merge(&template, &source, &mapping, None)?;
            Ok((source, mapping, plan))
        });
        match result {
            Ok((source, mapping, plan)) => {
                self.status = format!("Mail merge: {} (Esc closes).", plan.summary());
                self.merge_panel = Some(MergePanel {
                    template,
                    source,
                    mapping,
                    record: 0,
                    plan,
                });
            }
            Err(e) => {
                self.status = format!("Mail merge refused: {e}");
            }
        }
    }

    /// Cycle the preview record; the plan is unchanged.
    pub fn next_merge_record(&mut self) {
        if let Some(panel) = &mut self.merge_panel {
            panel.record = (panel.record + 1) % panel.source.records.len().max(1);
            self.status = format!(
                "Mail merge preview record {} of {}.",
                panel.record + 1,
                panel.source.records.len()
            );
        }
    }

    /// Writer Review > Tracked changes (Leap-35): redline
    /// the document against a labelled demo revision so
    /// the review flow is visible; real revisions arrive
    /// via the CLI/agent redline over the same model.
    pub fn begin_tracked_changes(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("tracked.none").into();
            return;
        }
        let base: Vec<String> = self.doc.blocks.iter().map(|b| b.plain_text()).collect();
        if base.iter().all(|b| b.trim().is_empty()) {
            self.status = self.locale.t("tracked.none").into();
            return;
        }
        let mut revised = base.clone();
        if let Some(first) = revised.iter_mut().find(|b| !b.trim().is_empty()) {
            first.push_str(" (revised)");
        }
        revised.push("Review note: confirm figures before sending.".into());
        self.begin_tracked_changes_with(revised, "Ada");
        self.status = format!(
            "Tracked changes (demo revision): {} (Esc closes).",
            self.tracked_panel
                .as_ref()
                .map(|d| d.summary())
                .unwrap_or_default()
        );
    }

    pub fn begin_tracked_changes_with(&mut self, revised: Vec<String>, author: &str) {
        let base: Vec<String> = self.doc.blocks.iter().map(|b| b.plain_text()).collect();
        match TrackedChanges::redline(&self.doc.title, author, base, &revised, 0) {
            Ok(doc) => {
                self.status = format!("Tracked changes: {} (Esc closes).", doc.summary());
                self.tracked_panel = Some(doc);
            }
            Err(e) => self.status = format!("Tracked changes refused: {e}"),
        }
    }

    /// Accept/reject all pending changes. Demo fixtures
    /// refuse and persist/apply nothing; a real document
    /// gets the final blocks (pending kept original).
    pub fn resolve_tracked_all(&mut self, accept: bool) {
        if self.demo {
            self.status =
                "Demo tracked-changes preview (in-memory only): applying is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(panel) = &mut self.tracked_panel else {
            return;
        };
        match panel.resolve_scope(None, accept) {
            Ok(count) => {
                let final_blocks = panel.final_blocks();
                self.doc.blocks = final_blocks
                    .iter()
                    .map(|text| {
                        crate::writer::Block::Para(crate::writer::Paragraph::new(text.clone()))
                    })
                    .collect();
                if self.doc.blocks.is_empty() {
                    self.doc.blocks.push(crate::writer::Block::Para(
                        crate::writer::Paragraph::new(""),
                    ));
                }
                self.dirty = true;
                self.status = format!(
                    "{} {count} tracked change(s); document updated.",
                    if accept { "Accepted" } else { "Rejected" }
                );
            }
            Err(e) => self.status = format!("Tracked changes refused: {e}"),
        }
    }

    /// Sheets Data > What-if (Leap-36): scenario manager,
    /// goal seek and data table over the shared model. The
    /// panel seeds the labelled Margin demo model; real
    /// models arrive via the CLI/agent over the same model.
    pub fn begin_what_if(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("whatif.none").into();
            return;
        }
        self.whatif_panel = Some(WhatIfModel::demo());
        self.whatif_view = 0;
        self.whatif_pending_apply = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("whatif.title"),
            if self.demo {
                "(demo model)"
            } else {
                "(demo model; CLI/agent for real models)"
            }
        );
    }

    pub fn whatif_lines(&self) -> Vec<String> {
        let Some(model) = &self.whatif_panel else {
            return Vec::new();
        };
        match self.whatif_view % 3 {
            1 => {
                let mut lines = vec![format!(
                    "Goal seek: units for result 7800 in {} ({})",
                    model.name, model.formula
                )];
                match model.goal_seek("units", 7800.0, 0.0, 2000.0) {
                    Ok(seek) => lines.push(seek.line(7800.0)),
                    Err(e) => lines.push(format!("Goal seek refused: {e}")),
                }
                lines.push("Preview only: the goal value is not applied to the sheet.".into());
                lines
            }
            2 => model
                .data_table(
                    "units",
                    &[100.0, 200.0, 400.0, 600.0],
                    Some(("price", &[20.0, 25.0, 30.0])),
                )
                .unwrap_or_else(|e| vec![format!("Data table refused: {e}")]),
            _ => model
                .scenario_lines()
                .unwrap_or_else(|e| vec![format!("What-if refused: {e}")]),
        }
    }

    pub fn cycle_what_if(&mut self) {
        self.whatif_view = (self.whatif_view + 1) % 3;
        self.whatif_pending_apply = false;
        self.status = format!(
            "What-if view: {}",
            ["scenarios", "goal seek", "data table"][self.whatif_view]
        );
    }

    /// Two-step apply of the first scenario. Demo refuses
    /// and persists/applies nothing.
    pub fn apply_what_if(&mut self) {
        if self.demo {
            self.status =
                "Demo what-if preview (in-memory only): applying is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(model) = &mut self.whatif_panel else {
            return;
        };
        let Some(scenario) = model.scenarios.first().map(|s| s.name.clone()) else {
            self.status = "What-if: no scenario to apply.".into();
            return;
        };
        if !self.whatif_pending_apply {
            match model.apply_plan(&scenario) {
                Ok(plan) => {
                    self.whatif_pending_apply = true;
                    self.status = format!("Review: {} Then confirm.", plan.join(" "));
                }
                Err(e) => self.status = format!("What-if refused: {e}"),
            }
            return;
        }
        self.whatif_pending_apply = false;
        match model.apply_scenario(&scenario) {
            Ok(line) => {
                self.dirty = true;
                self.status = format!("What-if {line}; sheet cells unchanged.");
            }
            Err(e) => self.status = format!("What-if refused: {e}"),
        }
    }

    /// Writer Review > Inspector (Leap-37): hidden
    /// metadata/comments/revisions report over the shared
    /// model. Seeds the labelled demo findings; real
    /// findings arrive via the CLI/agent over the same model.
    pub fn begin_inspector(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("inspector.none").into();
            return;
        }
        self.inspector_panel = Some(DocumentInspector::demo());
        self.inspector_pending_remove = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("inspector.title"),
            if self.demo {
                "(demo findings)"
            } else {
                "(demo findings; CLI/agent for real findings)"
            }
        );
    }

    pub fn inspector_lines(&self) -> Vec<String> {
        match &self.inspector_panel {
            Some(inspector) => inspector.lines(12),
            None => Vec::new(),
        }
    }

    /// Two-step remove of recorded comments. Demo refuses
    /// and persists/applies nothing.
    pub fn apply_inspector_remove(&mut self) {
        if self.demo {
            self.status =
                "Demo inspector preview (in-memory only): removing is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(inspector) = &mut self.inspector_panel else {
            return;
        };
        if !self.inspector_pending_remove {
            match inspector.remove_plan(&[InspectorCategory::Comments]) {
                Ok(plan) => {
                    self.inspector_pending_remove = true;
                    self.status = format!("Review: {} Then confirm.", plan.join(" "));
                }
                Err(e) => self.status = format!("Document inspector refused: {e}"),
            }
            return;
        }
        self.inspector_pending_remove = false;
        match inspector.apply_remove(&[InspectorCategory::Comments]) {
            Ok(lines) => {
                self.status = lines.last().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Document inspector refused: {e}"),
        }
    }

    /// Writer Review > Links (Leap-37): recorded external
    /// links with break/update plans over the shared model.
    pub fn begin_links(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("links.none").into();
            return;
        }
        self.links_panel = Some(ExternalLinks::demo());
        self.links_pending_break = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("links.title"),
            if self.demo {
                "(demo links)"
            } else {
                "(demo links; CLI/agent for real links)"
            }
        );
    }

    pub fn links_lines(&self) -> Vec<String> {
        match &self.links_panel {
            Some(links) => links.lines(12),
            None => Vec::new(),
        }
    }

    /// Two-step break of the first breakable recorded link.
    /// Demo refuses and persists/applies nothing.
    pub fn apply_links_break(&mut self) {
        if self.demo {
            self.status =
                "Demo links preview (in-memory only): breaking is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(links) = &mut self.links_panel else {
            return;
        };
        let Some(name) = links
            .links
            .iter()
            .find(|l| l.state != crate::external_links::LinkState::Broken)
            .map(|l| l.name.clone())
        else {
            self.status = "External links: every recorded link is already broken.".into();
            return;
        };
        if !self.links_pending_break {
            match links.break_plan(&name) {
                Ok(plan) => {
                    self.links_pending_break = true;
                    self.status = format!("Review: {} Then confirm.", plan.join(" "));
                }
                Err(e) => self.status = format!("External links refused: {e}"),
            }
            return;
        }
        self.links_pending_break = false;
        match links.apply_break(&name) {
            Ok(lines) => {
                self.status = lines.last().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("External links refused: {e}"),
        }
    }

    /// Writer Review > Citations (Leap-38): recorded
    /// sources with style entries + uncited audit over the
    /// shared model. Seeds the labelled demo sources; real
    /// sources arrive via the CLI/agent over the same model.
    pub fn begin_bibliography(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("bibliography.none").into();
            return;
        }
        self.bibliography_panel = Some(Bibliography::demo());
        self.bibliography_pending_cite = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("bibliography.title"),
            if self.demo {
                "(demo sources)"
            } else {
                "(demo sources; CLI/agent for real sources)"
            }
        );
    }

    pub fn bibliography_lines(&self) -> Vec<String> {
        match &self.bibliography_panel {
            Some(book) => book.lines(8),
            None => Vec::new(),
        }
    }

    /// Two-step cite of the first recorded source. Demo
    /// refuses and persists/applies nothing.
    pub fn apply_bibliography_cite(&mut self) {
        if self.demo {
            self.status =
                "Demo bibliography preview (in-memory only): citing is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(book) = &mut self.bibliography_panel else {
            return;
        };
        let Some(key) = book.sources.first().map(|s| s.key.clone()) else {
            self.status = "Bibliography: no sources recorded to cite.".into();
            return;
        };
        if !self.bibliography_pending_cite {
            match book.cite_plan(&key) {
                Ok(plan) => {
                    self.bibliography_pending_cite = true;
                    self.status = format!("Review: {} Then confirm.", plan.join(" "));
                }
                Err(e) => self.status = format!("Bibliography refused: {e}"),
            }
            return;
        }
        self.bibliography_pending_cite = false;
        match book.apply_cite(&key) {
            Ok(lines) => {
                self.status = lines.last().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Bibliography refused: {e}"),
        }
    }

    /// Writer Review > PDF opts (Leap-38): export options
    /// with range/metadata/tagged/font plans over the shared
    /// model. Seeds the labelled demo options.
    pub fn begin_pdf_options(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("pdfoptions.none").into();
            return;
        }
        self.pdf_options_panel = Some(PdfOptions::demo());
        self.pdf_options_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("pdfoptions.title"),
            if self.demo {
                "(demo options)"
            } else {
                "(demo options; CLI/agent for real options)"
            }
        );
    }

    pub fn pdf_options_lines(&self) -> Vec<String> {
        match &self.pdf_options_panel {
            Some(options) => options.lines(12),
            None => Vec::new(),
        }
    }

    /// Two-step record of the shown options. Demo refuses
    /// and persists/exports nothing; recording never exports.
    pub fn apply_pdf_options_record(&mut self) {
        if self.demo {
            self.status =
                "Demo PDF options preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(options) = &self.pdf_options_panel else {
            return;
        };
        if !self.pdf_options_pending_record {
            match options.export_plan("document.pdf") {
                Ok(plan) => {
                    self.pdf_options_pending_record = true;
                    self.status = format!("Review: {} Then confirm.", plan.join(" "));
                }
                Err(e) => self.status = format!("PDF options refused: {e}"),
            }
            return;
        }
        self.pdf_options_pending_record = false;
        self.status = format!(
            "Recorded options: {} (exports nothing; no password accepted or stored)",
            options.summary()
        );
    }

    /// Writer Insert > Figures (Leap-39): table of figures
    /// + index over the shared model. Seeds the labelled
    /// demo captions/terms; real ones arrive via CLI/agent.
    pub fn begin_figures_index(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("figures.none").into();
            return;
        }
        self.figures_panel = Some(FiguresIndex::demo());
        self.figures_pending_insert = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("figures.title"),
            if self.demo {
                "(demo captions)"
            } else {
                "(demo captions; CLI/agent for real captions)"
            }
        );
    }

    pub fn figures_lines(&self) -> Vec<String> {
        match &self.figures_panel {
            Some(book) => book.lines(8),
            None => Vec::new(),
        }
    }

    /// Two-step insert of both sections into the model.
    /// Demo refuses and persists/applies nothing.
    pub fn apply_figures_insert(&mut self) {
        if self.demo {
            self.status =
                "Demo figures/index preview (in-memory only): inserting is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(book) = &mut self.figures_panel else {
            return;
        };
        if !self.figures_pending_insert {
            match book.insert_plan("both") {
                Ok(plan) => {
                    self.figures_pending_insert = true;
                    self.status = format!(
                        "Review: {} Then confirm.",
                        plan.iter()
                            .filter(|l| l.starts_with("Insert plan:"))
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(" ")
                    );
                }
                Err(e) => self.status = format!("Figures/index refused: {e}"),
            }
            return;
        }
        self.figures_pending_insert = false;
        match book.apply_insert("both") {
            Ok(lines) => {
                self.status = lines.last().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Figures/index refused: {e}"),
        }
    }

    /// Writer Proofing > Autocorrect (Leap-39): recorded
    /// entries over the shared model. Seeds labelled demo
    /// entries; real ones arrive via the CLI/agent.
    pub fn begin_autocorrect(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("autocorrect.none").into();
            return;
        }
        self.autocorrect_panel = Some(AutocorrectBook::demo());
        self.autocorrect_pending_add = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("autocorrect.title"),
            if self.demo {
                "(demo entries)"
            } else {
                "(demo entries; CLI/agent for real entries)"
            }
        );
    }

    pub fn autocorrect_lines(&self) -> Vec<String> {
        match &self.autocorrect_panel {
            Some(book) => {
                let mut lines = book.lines(6);
                if let Ok(preview) = book.preview("teh field report is ready. sig") {
                    lines.extend(preview.into_iter().take(3));
                }
                lines
            }
            None => Vec::new(),
        }
    }

    /// Two-step add of a fixed example entry. Demo refuses
    /// and persists/applies nothing; a duplicate refuses.
    pub fn apply_autocorrect_add(&mut self) {
        if self.demo {
            self.status =
                "Demo autocorrect preview (in-memory only): adding is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(book) = &mut self.autocorrect_panel else {
            return;
        };
        let entry = match AutocorrectEntry::parse_spec("crabby>CrabbyFiles:abbreviation:yes:0") {
            Ok(entry) => entry,
            Err(e) => {
                self.status = format!("Autocorrect refused: {e}");
                return;
            }
        };
        if !self.autocorrect_pending_add {
            self.autocorrect_pending_add = true;
            self.status = format!(
                "Review: record {} in profile {:?}. Then confirm.",
                entry.line(),
                book.profile
            );
            return;
        }
        self.autocorrect_pending_add = false;
        match book.apply_add(entry) {
            Ok(lines) => {
                self.status = lines.first().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Autocorrect refused: {e}"),
        }
    }

    /// Writer Proofing > Readability (Leap-40): recorded
    /// goal/snapshots over the shared model. Seeds labelled
    /// demo data; real data arrives via the CLI/agent.
    pub fn begin_readability(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("readability.none").into();
            return;
        }
        self.readability_panel = Some(ReadabilityBook::demo());
        self.readability_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("readability.title"),
            if self.demo {
                "(demo goal/snapshots)"
            } else {
                "(demo goal/snapshots; CLI/agent for real data)"
            }
        );
    }

    pub fn readability_lines(&self) -> Vec<String> {
        match &self.readability_panel {
            Some(book) => {
                let mut lines = book.lines(5);
                if let Ok(analysis) = book.analysis_lines(
                    "The field report is ready. It covers the north sites and the south sites in plain words.",
                ) {
                    lines.extend(analysis.into_iter().take(3));
                }
                lines
            }
            None => Vec::new(),
        }
    }

    /// Two-step record of a measured demo-text snapshot.
    /// Demo refuses and persists nothing; counts only.
    pub fn apply_readability_record(&mut self) {
        if self.demo {
            self.status =
                "Demo readability preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(book) = &mut self.readability_panel else {
            return;
        };
        if !self.readability_pending_record {
            self.readability_pending_record = true;
            self.status = format!(
                "Review: record snapshot \"panel-check\" (counts only) for {:?}. Then confirm.",
                book.document
            );
            return;
        }
        self.readability_pending_record = false;
        match book.apply_record_text(
            "panel-check",
            "The field report is ready. It covers the north sites and the south sites in plain words.",
        ) {
            Ok(lines) => {
                self.status = lines.first().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Readability refused: {e}"),
        }
    }

    /// Sheets Data > Subtotals (Leap-40): recorded rows
    /// and outline groups over the shared model. Seeds
    /// labelled demo data; real data via CLI/agent.
    pub fn begin_subtotals(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("subtotals.none").into();
            return;
        }
        self.subtotals_panel = Some(SubtotalsBook::demo());
        self.subtotals_pending_add = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("subtotals.title"),
            if self.demo {
                "(demo rows)"
            } else {
                "(demo rows; CLI/agent for real data)"
            }
        );
    }

    pub fn subtotals_lines(&self) -> Vec<String> {
        match &self.subtotals_panel {
            Some(book) => {
                let mut lines = book.lines(4);
                lines.extend(book.insert_plan().into_iter().take(5));
                lines
            }
            None => Vec::new(),
        }
    }

    /// Two-step add of the West outline group. Demo
    /// refuses; a duplicate refuses; no sheet rows hide.
    pub fn apply_subtotals_add(&mut self) {
        if self.demo {
            self.status =
                "Demo subtotals preview (in-memory only): adding is disabled and nothing persists"
                    .into();
            return;
        }
        let Some(book) = &mut self.subtotals_panel else {
            return;
        };
        if !self.subtotals_pending_add {
            self.subtotals_pending_add = true;
            self.status = format!(
                "Review: record outline group West at level 1 on sheet {:?}. Then confirm.",
                book.sheet
            );
            return;
        }
        self.subtotals_pending_add = false;
        match book.apply_add_outline("West:1:no") {
            Ok(lines) => {
                self.status = lines.first().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Subtotals refused: {e}"),
        }
    }

    /// Sheets Formulas > Names (Leap-41): defined-names
    /// manager over the shared recorded model. Seeds
    /// labelled demo data; real data via CLI/agent.
    pub fn begin_defined_names(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("defined_names.none").into();
            return;
        }
        self.defined_names_panel = Some(DefinedNamesBook::demo());
        self.defined_names_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("defined_names.title"),
            if self.demo {
                "(demo names)"
            } else {
                "(demo names; CLI/agent for real data)"
            }
        );
    }

    pub fn defined_names_lines(&self) -> Vec<String> {
        match &self.defined_names_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record of a WestTotal name. Demo refuses
    /// and persists nothing; duplicates refuse.
    pub fn apply_defined_names_record(&mut self) {
        if self.demo {
            self.status = "Demo defined-names preview (in-memory only): recording is disabled and nothing persists".into();
            return;
        }
        let Some(book) = &mut self.defined_names_panel else {
            return;
        };
        if !self.defined_names_pending_record {
            self.defined_names_pending_record = true;
            self.status = format!(
                "Review: record WestTotal = Sales!B14 (workbook scope) in {:?}. Then confirm.",
                book.workbook
            );
            return;
        }
        self.defined_names_pending_record = false;
        match book.apply_record("WestTotal|Sales|B14|workbook|1|panel check") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Defined names refused: {e}"),
        }
    }

    /// Sheets Formulas > Consolidate (Leap-41): recorded
    /// source rows over the shared model.
    pub fn begin_consolidation(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("consolidation.none").into();
            return;
        }
        self.consolidation_panel = Some(ConsolidationBook::demo());
        self.consolidation_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("consolidation.title"),
            if self.demo {
                "(demo rows)"
            } else {
                "(demo rows; CLI/agent for real data)"
            }
        );
    }

    pub fn consolidation_lines(&self) -> Vec<String> {
        match &self.consolidation_panel {
            Some(book) => {
                let mut lines = book.lines(4);
                lines.extend(book.write_plan().into_iter().take(4));
                lines
            }
            None => Vec::new(),
        }
    }

    /// Two-step record of the missing West Costs row.
    /// Demo refuses; duplicates refuse; nothing is written
    /// to any sheet.
    pub fn apply_consolidation_record(&mut self) {
        if self.demo {
            self.status = "Demo consolidation preview (in-memory only): recording is disabled and nothing persists".into();
            return;
        }
        let Some(book) = &mut self.consolidation_panel else {
            return;
        };
        if !self.consolidation_pending_record {
            self.consolidation_pending_record = true;
            self.status = format!(
                "Review: record West / Costs = 300 for target {:?}. Then confirm.",
                book.target
            );
            return;
        }
        self.consolidation_pending_record = false;
        match book.apply_record("West|Costs|300") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Consolidation refused: {e}"),
        }
    }

    /// Slides Show > Handouts (Leap-41): recorded layout
    /// over the shared model; preview page plan only.
    pub fn begin_handouts(&mut self) {
        if self.mode != AppMode::Slides {
            self.status = self.locale.t("handouts.none").into();
            return;
        }
        self.handouts_panel = Some(HandoutsBook::demo());
        self.handouts_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("handouts.title"),
            if self.demo {
                "(demo deck)"
            } else {
                "(demo deck; CLI/agent for real data)"
            }
        );
    }

    pub fn handouts_lines(&self) -> Vec<String> {
        match &self.handouts_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record of an Appendix slide. Demo refuses
    /// and persists/prints nothing.
    pub fn apply_handouts_record(&mut self) {
        if self.demo {
            self.status =
                "Demo handouts preview (in-memory only): recording is disabled and nothing persists or prints"
                    .into();
            return;
        }
        let Some(book) = &mut self.handouts_panel else {
            return;
        };
        if !self.handouts_pending_record {
            self.handouts_pending_record = true;
            self.status = format!(
                "Review: record slide Appendix (30 notes words) in deck {:?}. Then confirm.",
                book.deck
            );
            return;
        }
        self.handouts_pending_record = false;
        match book.apply_record("Appendix|30") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Handouts refused: {e}"),
        }
    }

    /// Slides > Master (Leap-42): recorded master layouts
    /// and theme over the shared editor model.
    pub fn begin_slide_master(&mut self) {
        if self.mode != AppMode::Slides {
            self.status = self.locale.t("slide_master.none").into();
            return;
        }
        self.slide_master_panel = Some(SlideMasterBook::demo());
        self.slide_master_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("slide_master.title"),
            if self.demo {
                "(demo master)"
            } else {
                "(demo master; CLI/agent for real data)"
            }
        );
    }

    pub fn slide_master_lines(&self) -> Vec<String> {
        match &self.slide_master_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record of a Caption layout. Demo refuses
    /// and persists/exports nothing.
    pub fn apply_slide_master_record(&mut self) {
        if self.demo {
            self.status =
                "Demo slide-master preview (in-memory only): recording is disabled and nothing persists or exports"
                    .into();
            return;
        }
        let Some(book) = &mut self.slide_master_panel else {
            return;
        };
        if !self.slide_master_pending_record {
            self.slide_master_pending_record = true;
            self.status = format!(
                "Review: record Caption layout (title, image, slide-number) in deck {:?}. Then confirm.",
                book.deck
            );
            return;
        }
        self.slide_master_pending_record = false;
        match book.apply_record("Caption|caption|title,image,slide-number|2") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Slide master refused: {e}"),
        }
    }

    /// Sheets Formulas > Print titles (Leap-42): recorded
    /// repeat rows/cols and page setup over the model.
    pub fn begin_print_titles(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("print_titles.none").into();
            return;
        }
        self.print_titles_panel = Some(PrintTitlesBook::demo());
        self.print_titles_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("print_titles.title"),
            if self.demo {
                "(demo setup)"
            } else {
                "(demo setup; CLI/agent for real data)"
            }
        );
    }

    pub fn print_titles_lines(&self) -> Vec<String> {
        match &self.print_titles_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record of scale=70. Demo refuses and
    /// persists/prints nothing.
    pub fn apply_print_titles_record(&mut self) {
        if self.demo {
            self.status =
                "Demo print-titles preview (in-memory only): recording is disabled and nothing persists or prints"
                    .into();
            return;
        }
        let Some(book) = &mut self.print_titles_panel else {
            return;
        };
        if !self.print_titles_pending_record {
            self.print_titles_pending_record = true;
            self.status = format!(
                "Review: record scale=70 for sheet {:?}. Then confirm.",
                book.sheet
            );
            return;
        }
        self.print_titles_pending_record = false;
        match book.apply_record("scale=70") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Print titles refused: {e}"),
        }
    }

    /// Leap-43 theme_variants panel over the shared model.
    pub fn begin_theme_variants(&mut self) {
        if self.mode != AppMode::Slides {
            self.status = self.locale.t("theme_variants.none").into();
            return;
        }
        self.theme_variants_panel = Some(ThemeVariantsBook::demo());
        self.theme_variants_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("theme_variants.title"),
            if self.demo {
                "(demo variants)"
            } else {
                "(demo variants; CLI/agent for real data)"
            }
        );
    }

    pub fn theme_variants_lines(&self) -> Vec<String> {
        match &self.theme_variants_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_theme_variants_record(&mut self) {
        if self.demo {
            self.status = "Demo theme-variants preview (in-memory only): recording is disabled and nothing persists, renders or exports".into();
            return;
        }
        let Some(book) = &mut self.theme_variants_panel else {
            return;
        };
        if !self.theme_variants_pending_record {
            self.theme_variants_pending_record = true;
            self.status = format!(
                "Review: record the Crabby Glass variant in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.theme_variants_pending_record = false;
        match book
            .apply_record("Crabby Glass|custom|#F8FAFC|#111827|#0F766E|Sans Bold|Sans|moderate")
        {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Theme variants refused: {e}"),
        }
    }

    /// Leap-43 cf_manager panel over the shared model.
    pub fn begin_cf_manager(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("cf_manager.none").into();
            return;
        }
        self.cf_manager_panel = Some(CfManagerBook::demo());
        self.cf_manager_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("cf_manager.title"),
            if self.demo {
                "(demo rules)"
            } else {
                "(demo rules; CLI/agent for real data)"
            }
        );
    }

    pub fn cf_manager_lines(&self) -> Vec<String> {
        match &self.cf_manager_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_cf_manager_record(&mut self) {
        if self.demo {
            self.status = "Demo cf-manager preview (in-memory only): recording is disabled and nothing persists or formats".into();
            return;
        }
        let Some(book) = &mut self.cf_manager_panel else {
            return;
        };
        if !self.cf_manager_pending_record {
            self.cf_manager_pending_record = true;
            self.status = format!(
                "Review: record the Top scores rule at priority 5 in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.cf_manager_pending_record = false;
        match book.apply_record("Top scores|E1:E9|top|3|0|5|no|green-fill") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("CF manager refused: {e}"),
        }
    }

    /// Leap-43 cross_refs panel over the shared model.
    pub fn begin_cross_refs(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("cross_refs.none").into();
            return;
        }
        self.cross_refs_panel = Some(CrossRefsBook::demo());
        self.cross_refs_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("cross_refs.title"),
            if self.demo {
                "(demo targets)"
            } else {
                "(demo targets; CLI/agent for real data)"
            }
        );
    }

    pub fn cross_refs_lines(&self) -> Vec<String> {
        match &self.cross_refs_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_cross_refs_record(&mut self) {
        if self.demo {
            self.status = "Demo cross-refs preview (in-memory only): recording is disabled and the document is unchanged".into();
            return;
        }
        let Some(book) = &mut self.cross_refs_panel else {
            return;
        };
        if !self.cross_refs_pending_record {
            self.cross_refs_pending_record = true;
            self.status = format!(
                "Review: record the Summary bookmark target in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.cross_refs_pending_record = false;
        match book.apply_record("target|bm-summary|bookmark|Summary|2") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Cross-references refused: {e}"),
        }
    }

    /// Leap-43 slide_animation panel over the shared model.
    pub fn begin_slide_animation(&mut self) {
        if self.mode != AppMode::Slides {
            self.status = self.locale.t("slide_animation.none").into();
            return;
        }
        self.slide_animation_panel = Some(SlideAnimationBook::demo());
        self.slide_animation_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("slide_animation.title"),
            if self.demo {
                "(demo animations)"
            } else {
                "(demo animations; CLI/agent for real data)"
            }
        );
    }

    pub fn slide_animation_lines(&self) -> Vec<String> {
        match &self.slide_animation_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_slide_animation_record(&mut self) {
        if self.demo {
            self.status = "Demo slide-animation preview (in-memory only): recording is disabled and nothing persists, plays or exports".into();
            return;
        }
        let Some(book) = &mut self.slide_animation_panel else {
            return;
        };
        if !self.slide_animation_pending_record {
            self.slide_animation_pending_record = true;
            self.status = format!(
                "Review: record the Closing fade on slide 3 in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.slide_animation_pending_record = false;
        match book.apply_record("3|Closing|fade|on-click|0|500|1") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Slide animation refused: {e}"),
        }
    }

    /// Leap-44 slide_transitions panel over the shared model.
    pub fn begin_slide_transitions(&mut self) {
        if self.mode != AppMode::Slides {
            self.status = self.locale.t("slide_transitions.none").into();
            return;
        }
        self.slide_transitions_panel = Some(SlideTransitionsBook::demo());
        self.slide_transitions_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("slide_transitions.title"),
            if self.demo {
                "(demo transitions)"
            } else {
                "(demo transitions; CLI/agent for real data)"
            }
        );
    }

    pub fn slide_transitions_lines(&self) -> Vec<String> {
        match &self.slide_transitions_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_slide_transitions_record(&mut self) {
        if self.demo {
            self.status = "Demo slide-transitions preview (in-memory only): recording is disabled and nothing persists, plays or exports".into();
            return;
        }
        let Some(book) = &mut self.slide_transitions_panel else {
            return;
        };
        if !self.slide_transitions_pending_record {
            self.slide_transitions_pending_record = true;
            self.status = format!(
                "Review: record the wipe transition on slide 3 in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.slide_transitions_pending_record = false;
        match book.apply_record("3|wipe|600|on-click|0|none|no") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Slide transitions refused: {e}"),
        }
    }

    /// Leap-45 dv_manager panel over the shared model.
    pub fn begin_dv_manager(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("dv_manager.none").into();
            return;
        }
        self.dv_manager_panel = Some(DvManagerBook::demo());
        self.dv_manager_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("dv_manager.title"),
            if self.demo {
                "(demo DV rules)"
            } else {
                "(demo DV rules; CLI/agent for real data)"
            }
        );
    }

    pub fn dv_manager_lines(&self) -> Vec<String> {
        match &self.dv_manager_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_dv_manager_record(&mut self) {
        if self.demo {
            self.status = "Demo dv-manager preview (in-memory only): recording is disabled and nothing persists or changes cells".into();
            return;
        }
        let Some(book) = &mut self.dv_manager_panel else {
            return;
        };
        if !self.dv_manager_pending_record {
            self.dv_manager_pending_record = true;
            self.status = format!(
                "Review: record the drop list rule in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.dv_manager_pending_record = false;
        match book.apply_record("drop|E2:E9|list|Yes,No|4|yes|stop|yes") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("DV manager refused: {e}"),
        }
    }

    /// Leap-45 data_connections panel over the shared model.
    pub fn begin_data_connections(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("data_connections.none").into();
            return;
        }
        self.data_connections_panel = Some(DataConnectionsBook::demo());
        self.data_connections_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("data_connections.title"),
            if self.demo {
                "(demo connections)"
            } else {
                "(demo connections; CLI/agent for real data)"
            }
        );
    }

    pub fn data_connections_lines(&self) -> Vec<String> {
        match &self.data_connections_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_data_connections_record(&mut self) {
        if self.demo {
            self.status = "Demo data-connections preview (in-memory only): recording is disabled and nothing persists, is fetched or contacted".into();
            return;
        }
        let Some(book) = &mut self.data_connections_panel else {
            return;
        };
        if !self.data_connections_pending_record {
            self.data_connections_pending_record = true;
            self.status = format!(
                "Review: record the rates connection in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.data_connections_pending_record = false;
        match book.apply_record("rates|csv|rates.csv|daily|ok|21010") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Data connections refused: {e}"),
        }
    }

    /// Leap-45 presenter_view panel over the shared model.
    pub fn begin_presenter_view(&mut self) {
        if self.mode != AppMode::Slides {
            self.status = self.locale.t("presenter_view.none").into();
            return;
        }
        self.presenter_view_panel = Some(PresenterViewBook::demo());
        self.presenter_view_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("presenter_view.title"),
            if self.demo {
                "(demo presenter slides)"
            } else {
                "(demo presenter slides; CLI/agent for real data)"
            }
        );
    }

    pub fn presenter_view_lines(&self) -> Vec<String> {
        match &self.presenter_view_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_presenter_view_record(&mut self) {
        if self.demo {
            self.status = "Demo presenter-view preview (in-memory only): recording is disabled and nothing persists or plays".into();
            return;
        }
        let Some(book) = &mut self.presenter_view_panel else {
            return;
        };
        if !self.presenter_view_pending_record {
            self.presenter_view_pending_record = true;
            self.status = format!(
                "Review: record presenter slide 3 in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.presenter_view_pending_record = false;
        match book.apply_record("3|60|4|40|0|ready") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Presenter view refused: {e}"),
        }
    }

    /// Leap-46 master_document panel over the shared model.
    pub fn begin_master_document(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("master_document.none").into();
            return;
        }
        self.master_document_panel = Some(MasterDocumentBook::demo());
        self.master_document_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("master_document.title"),
            if self.demo {
                "(demo subdocuments)"
            } else {
                "(demo subdocuments; CLI/agent for real data)"
            }
        );
    }

    pub fn master_document_lines(&self) -> Vec<String> {
        match &self.master_document_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_master_document_record(&mut self) {
        if self.demo {
            self.status = "Demo master-document preview (in-memory only): recording is disabled and nothing persists, is read, merged or expanded".into();
            return;
        }
        let Some(book) = &mut self.master_document_panel else {
            return;
        };
        if !self.master_document_pending_record {
            self.master_document_pending_record = true;
            self.status = format!(
                "Review: record the Index subdocument in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.master_document_pending_record = false;
        match book.apply_record("Index|index.crabdoc|5|3|1400|included") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Master document refused: {e}"),
        }
    }

    /// Leap-46 custom_shows panel over the shared model.
    pub fn begin_custom_shows(&mut self) {
        if self.mode != AppMode::Slides {
            self.status = self.locale.t("custom_shows.none").into();
            return;
        }
        self.custom_shows_panel = Some(CustomShowsBook::demo());
        self.custom_shows_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("custom_shows.title"),
            if self.demo {
                "(demo custom shows)"
            } else {
                "(demo custom shows; CLI/agent for real data)"
            }
        );
    }

    pub fn custom_shows_lines(&self) -> Vec<String> {
        match &self.custom_shows_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_custom_shows_record(&mut self) {
        if self.demo {
            self.status = "Demo custom-shows preview (in-memory only): recording is disabled and nothing persists or plays".into();
            return;
        }
        let Some(book) = &mut self.custom_shows_panel else {
            return;
        };
        if !self.custom_shows_pending_record {
            self.custom_shows_pending_record = true;
            self.status = format!(
                "Review: record the Exec short custom show in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.custom_shows_pending_record = false;
        match book.apply_record("Exec short|1.8|no|manual|ready") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Custom shows refused: {e}"),
        }
    }

    /// Leap-46 sparklines panel over the shared model.
    pub fn begin_sparklines(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("sparklines.none").into();
            return;
        }
        self.sparklines_panel = Some(SparklinesBook::demo());
        self.sparklines_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("sparklines.title"),
            if self.demo {
                "(demo sparklines)"
            } else {
                "(demo sparklines; CLI/agent for real data)"
            }
        );
    }

    pub fn sparklines_lines(&self) -> Vec<String> {
        match &self.sparklines_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_sparklines_record(&mut self) {
        if self.demo {
            self.status = "Demo sparklines preview (in-memory only): recording is disabled and nothing persists, is read or drawn".into();
            return;
        }
        let Some(book) = &mut self.sparklines_panel else {
            return;
        };
        if !self.sparklines_pending_record {
            self.sparklines_pending_record = true;
            self.status = format!(
                "Review: record the B8 sparkline in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.sparklines_pending_record = false;
        match book.apply_record("B8|line|B9:G9|2.4.3.6.5.7|yes|active") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Sparklines refused: {e}"),
        }
    }

    pub fn begin_solver(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("solver.none").into();
            return;
        }
        self.solver_panel = Some(SolverBook::demo());
        self.solver_pending_record = false;
        self.status = format!(
            "{} (demo solver; CLI/agent for real data) (Esc closes).",
            self.locale.t("solver.title")
        );
    }
    pub fn solver_lines(&self) -> Vec<String> {
        match &self.solver_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }
    pub fn apply_solver_record(&mut self) {
        if self.demo {
            self.status = "Demo solver preview (in-memory only): recording is disabled and nothing persists or is executed".into();
            return;
        }
        let Some(book) = &mut self.solver_panel else {
            return;
        };
        if !self.solver_pending_record {
            self.solver_pending_record = true;
            self.status = format!("Review: record in {}. Then confirm.", book.summary());
            return;
        }
        self.solver_pending_record = false;
        match book.apply_record("Profit2|max|0|Units|0|100|simplex|ready") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Solver refused: {e}"),
        }
    }
    pub fn begin_text_boxes(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("text_boxes.none").into();
            return;
        }
        self.text_boxes_panel = Some(TextBoxesBook::demo());
        self.text_boxes_pending_record = false;
        self.status = format!(
            "{} (demo text-boxes; CLI/agent for real data) (Esc closes).",
            self.locale.t("text_boxes.title")
        );
    }
    pub fn text_boxes_lines(&self) -> Vec<String> {
        match &self.text_boxes_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }
    pub fn apply_text_boxes_record(&mut self) {
        if self.demo {
            self.status = "Demo text-boxes preview (in-memory only): recording is disabled and nothing persists or is executed".into();
            return;
        }
        let Some(book) = &mut self.text_boxes_panel else {
            return;
        };
        if !self.text_boxes_pending_record {
            self.text_boxes_pending_record = true;
            self.status = format!("Review: record in {}. Then confirm.", book.summary());
            return;
        }
        self.text_boxes_pending_record = false;
        match book.apply_record("Caption|2|figure|240|60|square|placed") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Text boxes refused: {e}"),
        }
    }
    pub fn begin_equations(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("equations.none").into();
            return;
        }
        self.equations_panel = Some(EquationsBook::demo());
        self.equations_pending_record = false;
        self.status = format!(
            "{} (demo equations; CLI/agent for real data) (Esc closes).",
            self.locale.t("equations.title")
        );
    }
    pub fn equations_lines(&self) -> Vec<String> {
        match &self.equations_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }
    pub fn apply_equations_record(&mut self) {
        if self.demo {
            self.status = "Demo equations preview (in-memory only): recording is disabled and nothing persists or is executed".into();
            return;
        }
        let Some(book) = &mut self.equations_panel else {
            return;
        };
        if !self.equations_pending_record {
            self.equations_pending_record = true;
            self.status = format!("Review: record in {}. Then confirm.", book.summary());
            return;
        }
        self.equations_pending_record = false;
        match book.apply_record("Limit|display|lim_{x}|yes|center|ready") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Equations refused: {e}"),
        }
    }
    pub fn begin_array_formulas(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = self.locale.t("array_formulas.none").into();
            return;
        }
        self.array_formulas_panel = Some(ArrayFormulasBook::demo());
        self.array_formulas_pending_record = false;
        self.status = format!(
            "{} (demo array-formulas; CLI/agent for real data) (Esc closes).",
            self.locale.t("array_formulas.title")
        );
    }
    pub fn array_formulas_lines(&self) -> Vec<String> {
        match &self.array_formulas_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }
    pub fn apply_array_formulas_record(&mut self) {
        if self.demo {
            self.status = "Demo array-formulas preview (in-memory only): recording is disabled and nothing persists or is executed".into();
            return;
        }
        let Some(book) = &mut self.array_formulas_panel else {
            return;
        };
        if !self.array_formulas_pending_record {
            self.array_formulas_pending_record = true;
            self.status = format!("Review: record in {}. Then confirm.", book.summary());
            return;
        }
        self.array_formulas_pending_record = false;
        match book.apply_record("H2|=SORT(A1:A9)|9|1|yes|active") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Array formulas refused: {e}"),
        }
    }
    /// Leap-44 writer_sections panel over the shared model.
    pub fn begin_writer_sections(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("writer_sections.none").into();
            return;
        }
        self.writer_sections_panel = Some(WriterSectionsBook::demo());
        self.writer_sections_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("writer_sections.title"),
            if self.demo {
                "(demo sections)"
            } else {
                "(demo sections; CLI/agent for real data)"
            }
        );
    }

    pub fn writer_sections_lines(&self) -> Vec<String> {
        match &self.writer_sections_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_writer_sections_record(&mut self) {
        if self.demo {
            self.status = "Demo writer-sections preview (in-memory only): recording is disabled and nothing persists or changes the document".into();
            return;
        }
        let Some(book) = &mut self.writer_sections_panel else {
            return;
        };
        if !self.writer_sections_pending_record {
            self.writer_sections_pending_record = true;
            self.status = format!(
                "Review: record the Index section on pages 15-16 in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.writer_sections_pending_record = false;
        match book.apply_record("Index|15|16|portrait|A4|Index|Page|continue|1") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Writer sections refused: {e}"),
        }
    }

    /// Leap-44 footnote_manager panel over the shared model.
    pub fn begin_footnote_manager(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("footnote_manager.none").into();
            return;
        }
        self.footnote_manager_panel = Some(FootnoteManagerBook::demo());
        self.footnote_manager_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("footnote_manager.title"),
            if self.demo {
                "(demo notes)"
            } else {
                "(demo notes; CLI/agent for real data)"
            }
        );
    }

    pub fn footnote_manager_lines(&self) -> Vec<String> {
        match &self.footnote_manager_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_footnote_manager_record(&mut self) {
        if self.demo {
            self.status = "Demo footnote-manager preview (in-memory only): recording is disabled and nothing persists or changes the document".into();
            return;
        }
        let Some(book) = &mut self.footnote_manager_panel else {
            return;
        };
        if !self.footnote_manager_pending_record {
            self.footnote_manager_pending_record = true;
            self.status = format!(
                "Review: record footnote fn4 on page 5 in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.footnote_manager_pending_record = false;
        match book.apply_record("fn4|footnote|5|3|Checked source|active") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Footnote manager refused: {e}"),
        }
    }

    /// Leap-44 doc_properties panel over the shared model.
    pub fn begin_doc_properties(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("doc_properties.none").into();
            return;
        }
        self.doc_properties_panel = Some(DocPropertiesBook::demo());
        self.doc_properties_pending_record = false;
        self.status = format!(
            "{} {} (Esc closes).",
            self.locale.t("doc_properties.title"),
            if self.demo {
                "(demo properties)"
            } else {
                "(demo properties; CLI/agent for real data)"
            }
        );
    }

    pub fn doc_properties_lines(&self) -> Vec<String> {
        match &self.doc_properties_panel {
            Some(book) => book.lines(6),
            None => Vec::new(),
        }
    }

    /// Two-step record. Demo refuses and persists nothing.
    pub fn apply_doc_properties_record(&mut self) {
        if self.demo {
            self.status = "Demo doc-properties preview (in-memory only): recording is disabled and nothing persists or is written into any file".into();
            return;
        }
        let Some(book) = &mut self.doc_properties_panel else {
            return;
        };
        if !self.doc_properties_pending_record {
            self.doc_properties_pending_record = true;
            self.status = format!(
                "Review: record the Keywords standard property in {}. Then confirm.",
                book.summary()
            );
            return;
        }
        self.doc_properties_pending_record = false;
        match book.apply_record("Keywords|text|finance, annual|standard|yes") {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Document properties refused: {e}"),
        }
    }

    /// Writer Insert > Contents: insert a generated table of
    /// contents after the current paragraph (one undo step).
    /// No headings is an honest no-op, never an empty shell.
    pub fn insert_contents(&mut self) -> usize {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("writer.contents_writer_only").into();
            return 0;
        }
        let at = (self.writer_block + 1).min(self.doc.blocks.len());
        let n = self.doc.insert_table_of_contents(at);
        if n == 0 {
            // Action dispatch armed dirty; caller restores it
            // via was_dirty when nothing was inserted (below).
            self.status = self.locale.t("writer.contents_no_headings").into();
        } else {
            self.writer_block = at;
            self.status = self
                .locale
                .tf("writer.contents_inserted", &[&n.to_string()]);
        }
        n
    }

    /// Writer Insert > Live contents (Leap-30): live TOC
    /// field after the current paragraph.
    pub fn insert_live_contents(&mut self) -> usize {
        if self.mode != AppMode::Writer {
            self.status = self.locale.t("writer.contents_writer_only").into();
            return 0;
        }
        let at = (self.writer_block + 1).min(self.doc.blocks.len());
        let n = self.doc.insert_live_table_of_contents(at, 3);
        if n == 0 {
            self.status = self.locale.t("writer.contents_no_headings").into();
        } else {
            self.writer_block = at;
            self.status = self
                .locale
                .tf("writer.live_contents_inserted", &[&n.to_string()]);
        }
        n
    }

    /// Writer Review > Refresh fields (Leap-30).
    pub fn refresh_fields(&mut self) -> usize {
        if !self.doc.has_fields() {
            self.status = self.locale.t("writer.fields_none").into();
            return 0;
        }
        let changed = self.doc.refresh_fields();
        if changed > 0 {
            self.dirty = true;
        }
        self.status = self
            .locale
            .tf("writer.fields_refreshed", &[&changed.to_string()]);
        changed
    }

    /// Writer File/Review > Print/PDF (Leap-30): open the
    /// model preview modal. Read-only until Export PDF.
    pub fn show_print_preview(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = "Print / PDF model is a Writer action.".into();
            return;
        }
        let preview = crate::print::print_preview(&self.doc, &crate::print::PageSetup::default());
        self.status = format!(
            "Print / PDF model: {} page(s), model pagination (Esc closes).",
            preview.page_count()
        );
        self.print_panel = Some(preview);
    }

    /// Cycle Letter -> A4 -> Legal inside the print modal.
    pub fn cycle_print_paper(&mut self) {
        let Some(panel) = &self.print_panel else {
            return;
        };
        let next = match panel.setup.paper {
            crate::print::PaperSize::Letter => crate::print::PaperSize::A4,
            crate::print::PaperSize::A4 => crate::print::PaperSize::Legal,
            crate::print::PaperSize::Legal => crate::print::PaperSize::Letter,
        };
        let setup = crate::print::PageSetup {
            paper: next,
            ..panel.setup.clone()
        };
        self.print_panel = Some(crate::print::print_preview(&self.doc, &setup));
    }

    /// Export the model PDF to the working directory (same
    /// place Save/Export write). Honest status either way.
    pub fn export_print_pdf(&mut self) {
        let Some(panel) = self.print_panel.clone() else {
            return;
        };
        let stem = self
            .source_name
            .as_deref()
            .and_then(|n| n.rsplit('.').nth(1))
            .unwrap_or("crabby-office-document");
        let path = format!("{stem}-model.pdf");
        let pdf = crate::print::preview_to_pdf(&panel);
        match std::fs::write(&path, &pdf) {
            Ok(()) => {
                self.status = self.locale.tf(
                    "writer.print_exported",
                    &[&path, &panel.page_count().to_string()],
                );
            }
            Err(e) => {
                self.status = format!("Model PDF export failed for {path}: {e}");
            }
        }
    }

    /// Writer Review > Stats: document statistics panel
    /// (read-only; words/chars/sentences/reading+speaking).
    pub fn show_writer_stats(&mut self) {
        if self.mode != AppMode::Writer {
            self.status = "Statistics is a Writer action.".into();
            return;
        }
        let st = self.doc.stats();
        self.info_panel = Some((
            "Document statistics".into(),
            vec![
                format!("Words: {}", st.words),
                format!(
                    "Characters: {} ({} without spaces)",
                    st.chars, st.chars_no_spaces
                ),
                format!("Sentences: {}", st.sentences),
                format!(
                    "Paragraphs: {} ({} heading(s), {} title(s), {} list item(s))",
                    st.paragraphs, st.headings, st.titles, st.list_items
                ),
                format!("Tables: {} ({} cell(s))", st.tables, st.table_cells),
                format!(
                    "Reading time: {} min at 200 wpm; speaking: {} min at 130 wpm",
                    st.reading_minutes, st.speaking_minutes
                ),
                "Estimate from word counts; Esc closes.".into(),
            ],
        ));
        self.status = format!("{} words. Statistics panel open (Esc closes).", st.words);
    }

    /// Slides Show > Timing: presenter timing plan panel
    /// (notes words at 130 wpm + 5 s transition per slide;
    /// slides without notes are flagged, not guessed).
    pub fn show_deck_timing(&mut self) {
        if self.mode != AppMode::Slides {
            self.status = "Timing is a Slides action.".into();
            return;
        }
        let plan = self.deck.timing_plan(130, 5);
        let total = self.deck.estimated_talk_secs(130, 5);
        let mut lines: Vec<String> = plan
            .iter()
            .take(14)
            .map(|t| {
                format!(
                    "Slide {}: {} - {}s ({} notes word(s){})",
                    t.slide + 1,
                    t.title,
                    t.total_secs,
                    t.notes_words,
                    if t.has_notes { "" } else { ", no notes" }
                )
            })
            .collect();
        if plan.len() > 14 {
            lines.push(format!("... and {} more slide(s)", plan.len() - 14));
        }
        lines.push(format!(
            "Total estimate: {} min {}s at 130 wpm + 5s transitions. Esc closes.",
            total / 60,
            total % 60
        ));
        self.info_panel = Some(("Presenter timing plan".into(), lines));
        self.status = format!(
            "Timing plan: about {} min {}s for {} slide(s) (Esc closes).",
            total / 60,
            total % 60,
            plan.len()
        );
    }

    /// Data > Pivot (Leap-25): prompt for a pivot spec over
    /// the selected range (or used range; its top row is the
    /// header row). Enter materialises the table into a new
    /// sheet tab; the source sheet is never modified.
    pub fn begin_pivot(&mut self) {
        if self.mode != AppMode::Sheets {
            self.status = "Pivot builder is a Sheets action.".into();
            return;
        }
        let (lo, hi) = match self.sheet_range() {
            Some(range) if range.0.row < range.1.row => range,
            _ => match self.sheet.used_range() {
                Some((max_col, max_row)) if max_row >= 1 => {
                    (CellAddr::new(0, 0), CellAddr::new(max_col, max_row))
                }
                _ => {
                    self.status =
                        "Pivot builder: need a header row plus at least one data row.".into();
                    return;
                }
            },
        };
        let headers = sheet_headers(&self.sheet, lo.row, lo.col, hi.col);
        self.open_error = None;
        self.pivot_prompt = Some((lo, hi, String::new()));
        self.status = format!(
            "Pivot {}:{} headers [{}]: rows:Region cols:Quarter values:sum:Sales, calc:Margin=[Revenue]-[Cost], filter:Quarter=Q1|Q2, date:Date=month, sort:value-desc, top:5, percent:grand. Enter builds a new sheet; Esc cancels.",
            lo.name(),
            hi.name(),
            headers.join(", ")
        );
    }

    /// Enter in the pivot prompt: parse the spec, build, and
    /// land the table on a fresh Pivot sheet tab. A refused
    /// spec keeps the prompt up; nothing is half-built.
    pub fn confirm_pivot(&mut self) {
        let Some((lo, hi, buf)) = self.pivot_prompt.clone() else {
            return;
        };
        let headers = sheet_headers(&self.sheet, lo.row, lo.col, hi.col);
        let spec = match parse_pivot_spec(&headers, &buf) {
            Ok(spec) => spec,
            Err(e) => {
                self.status = format!("Pivot spec refused: {e}");
                return;
            }
        };
        let table = match pivot_from_sheet(&self.sheet, lo.row, lo.col, hi.col, hi.row, &spec) {
            Ok(table) => table,
            Err(e) => {
                self.status = format!("Pivot refused: {e}");
                return;
            }
        };
        // Fresh tab, unique name, source sheet untouched.
        let taken: Vec<String> = std::iter::once(self.sheet.name.clone())
            .chain(self.extra_sheets.iter().map(|(_, sh)| sh.name.clone()))
            .collect();
        let mut name = "Pivot".to_string();
        let mut n = 2;
        while taken.iter().any(|t| t.eq_ignore_ascii_case(&name)) {
            name = format!("Pivot{n}");
            n += 1;
        }
        let mut pivot_sheet = Sheet::new(name.clone());
        if let Err(e) = write_pivot_to_sheet(&table, &mut pivot_sheet, CellAddr::new(0, 0)) {
            self.status = format!("Pivot refused: {e}");
            return;
        }
        let index = self
            .extra_sheets
            .iter()
            .map(|(i, _)| *i)
            .chain([self.sheet_index])
            .max()
            .unwrap_or(0)
            + 1;
        let old = std::mem::replace(&mut self.sheet, pivot_sheet);
        self.extra_sheets.push((self.sheet_index, old));
        self.extra_sheets.sort_by_key(|(i, _)| *i);
        self.sheet_index = index;
        self.sheet_edit = None;
        self.sheet_anchor = None;
        self.pivot_prompt = None;
        self.dirty = true;
        self.recalc_workbook_ui();
        self.status = format!(
            "Pivot built on {name}: {}. Source sheet unchanged; values are materialised (rebuild after source edits).",
            table.summary()
        );
    }

    /// Review > Lint / Ctrl+L: run the Leap-14 lint planner
    /// over the current surface only (Writer document, the
    /// whole workbook in tab order, or the deck) and show
    /// the findings panel. Read-only: no edit, no dirty flag,
    /// no file written. A refused lint (over the planner
    /// caps) is a status line, never a fabricated clean bill.
    pub fn run_lint(&mut self) {
        let policy = LintPolicy::default();
        let report = match self.mode {
            AppMode::Writer => lint_writer(&self.doc, &policy),
            AppMode::Sheets => lint_sheets(&self.ordered_sheets().0, &policy),
            AppMode::Slides => lint_deck(&self.deck, &policy),
        };
        match report {
            Ok(report) => {
                self.status = format!(
                    "{}: {} (read-only; Esc closes)",
                    self.mode.name(),
                    report.summary()
                );
                self.lint_report = Some(report);
            }
            Err(e) => {
                self.lint_report = None;
                self.status = format!("Lint refused: {e}");
            }
        }
    }

    /// Presenter view on/off (Slides). Entering keeps the
    /// current slide; `from_start` jumps to slide 1 first.
    pub fn set_presenting(&mut self, on: bool, from_start: bool) {
        if self.mode != AppMode::Slides {
            // Exiting must always work, even if the mode changed
            // while presenting.
            if !on {
                self.presenting = false;
            }
            self.status = self.locale.t("presenter.slides.only").into();
            return;
        }
        if from_start {
            self.deck.current = 0;
        }
        // A stale current index (slides deleted/imported since)
        // must never reach the presenter status/draw indexing.
        self.deck.current = self
            .deck
            .current
            .min(self.deck.slides.len().saturating_sub(1));
        self.presenting = on;
        self.notes_focus = false;
        self.status = if on {
            self.locale.tf(
                "presenting",
                &[
                    &(self.deck.current + 1).to_string(),
                    &self.deck.slides.len().to_string(),
                ],
            )
        } else {
            self.locale.t("presenter.closed").into()
        };
    }

    /// Advance/retreat while presenting; returns whether the
    /// slide changed. Advancing past the end exits cleanly.
    pub fn present_step(&mut self, forward: bool) -> bool {
        if !self.presenting {
            return false;
        }
        self.deck.current = self
            .deck
            .current
            .min(self.deck.slides.len().saturating_sub(1));
        if forward {
            if self.deck.current + 1 >= self.deck.slides.len() {
                self.presenting = false;
                self.status = self.locale.t("presenter.end").into();
                return true;
            }
            self.deck.current += 1;
        } else {
            if self.deck.current == 0 {
                return false;
            }
            self.deck.current -= 1;
        }
        self.status = format!(
            "Presenting slide {} of {} — {}",
            self.deck.current + 1,
            self.deck.slides.len(),
            self.deck.slides[self.deck.current].title()
        );
        true
    }

    /// Guard a destructive action ("new"/"open") behind the
    /// unsaved-changes confirmation when there are edits.
    fn guarded(&mut self, what: &'static str) -> bool {
        if self.dirty {
            self.pending_confirm = Some(what);
            self.status = self.locale.t("unsaved.prompt").into();
            true
        } else {
            false
        }
    }

    fn do_new(&mut self) {
        match self.mode {
            AppMode::Writer => {
                self.doc = Document::default();
                self.writer_block = 0;
            }
            AppMode::Sheets => {
                self.sheet = Sheet::default();
                self.extra_sheets.clear();
                self.sheet_index = 0;
            }
            AppMode::Slides => {
                self.deck = Deck::default();
                self.selected_shape = None;
            }
        }
        self.demo = false;
        self.dirty = false;
        self.notes_focus = false;
        self.source_name = None;
        self.status = self.locale.tf("new.blank", &[self.mode.name()]);
    }

    pub fn title(&self) -> String {
        let dot = if self.dirty { " \u{2022}" } else { "" };
        let base = match self.mode {
            AppMode::Writer => format!("Crabby Writer — {}", self.doc.title),
            AppMode::Sheets => format!("Crabby Sheets — {}", self.sheet.name),
            AppMode::Slides => format!("Crabby Slides — {}", self.deck.title),
        };
        format!("{base}{dot}")
    }
    fn subtitle(&self) -> &'static str {
        match self.mode {
            AppMode::Writer => self.locale.t("writer.subtitle"),
            AppMode::Sheets => self.locale.t("sheets.subtitle"),
            AppMode::Slides => self.locale.t("slides.subtitle"),
        }
    }

    pub fn click(&mut self, pt: Point) {
        if let Some(id) = self.hits.hit(pt).map(str::to_string) {
            self.a11y.pointer_focus(&id);
            self.kb_focus = false;
            self.activate(&id);
        }
    }

    /// Tab / Shift+Tab: move keyboard focus through the
    /// registered controls. Returns true when focus moved (the
    /// status line names the focused control for sighted
    /// keyboard users too).
    pub fn a11y_tab(&mut self, shift: bool) -> bool {
        let outcome = self.a11y.handle_key(if shift {
            A11yKey::ShiftTab
        } else {
            A11yKey::Tab
        });
        if let A11yKeyOutcome::Focused(id) = outcome {
            self.kb_focus = true;
            if let Some((_, _, meta)) = self.hits.entries().find(|(_, hid, _)| *hid == id) {
                self.status = format!(
                    "Focused: {}. Enter activates, Esc returns to editing.",
                    meta.label
                );
            }
            true
        } else {
            false
        }
    }

    /// Enter/Space while keyboard focus owns them: activate the
    /// focused control through the same path as a click.
    pub fn a11y_activate_focused(&mut self) -> bool {
        if !self.kb_focus {
            return false;
        }
        match self.a11y.handle_key(A11yKey::Enter) {
            A11yKeyOutcome::Activate(id) => {
                self.activate(&id);
                true
            }
            _ => false,
        }
    }

    /// Drop keyboard-focus activation (Esc / typing): Enter
    /// returns to its document meaning.
    pub fn clear_kb_focus(&mut self) {
        self.kb_focus = false;
        if let Some(id) = self.a11y.focused_id().map(str::to_string) {
            self.a11y.pointer_focus(&id);
        }
    }

    /// Drain AT commands (activate/focus/set-text/select) queued
    /// by the bridge and route them through the same activation
    /// paths as pointer/keyboard. SetText targets the open
    /// prompt field, the cell edit, or speaker notes; anything
    /// else is honestly ignored. Returns true when handled.
    pub fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.kb_focus = false;
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id) {
                        self.kb_focus = true;
                    }
                }
                // AT-supplied text is bounded like agent text.
                ui::A11yCommand::SetText { action_id, text } if text.chars().count() <= 100_000 => {
                    match action_id.as_str() {
                        "prompt-field" => {
                            if let Some(buf) = &mut self.open_prompt {
                                *buf = text;
                            } else if let Some(buf) = &mut self.find_prompt {
                                *buf = text;
                                self.find_cursor = 0;
                            } else if let Some((_, _, buf)) = &mut self.cf_prompt {
                                *buf = text;
                            } else if let Some((_, _, buf)) = &mut self.dv_prompt {
                                *buf = text;
                            } else if let Some((_, _, buf)) = &mut self.pivot_prompt {
                                *buf = text;
                            } else if let Some((_, buf)) = &mut self.filter_prompt {
                                *buf = text;
                            } else if let Some((needle, replacement, editing)) =
                                &mut self.replace_prompt
                            {
                                if *editing {
                                    *replacement = text;
                                } else {
                                    *needle = text;
                                }
                            }
                        }
                        "notes" => {
                            let cur = self.deck.current;
                            if self.deck.set_notes(cur, text) {
                                self.dirty = true;
                            }
                        }
                        _ => {}
                    }
                }
                // Oversized AT text is honestly ignored.
                ui::A11yCommand::SetText { .. } => {}
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Office", Rect::new(0.0, 0.0, 1280.0, 820.0));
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
                        self.a11y.pointer_focus(&id);
                        self.kb_focus = false;
                        self.activate(&id);
                    }
                }
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    /// Shift+click: extend the Sheets range selection to the
    /// clicked cell (other surfaces behave as a plain click).
    pub fn click_extend(&mut self, pt: Point) {
        let id = self.hits.hit(pt).map(str::to_string);
        match id.as_deref().and_then(|i| i.strip_prefix("cell:")) {
            Some(name) if self.mode == AppMode::Sheets => {
                if let Some(addr) = CellAddr::parse(name) {
                    self.extend_selection_to(addr);
                }
            }
            _ => {
                if let Some(id) = id {
                    self.activate(&id);
                }
            }
        }
    }

    /// The selected Sheets range as normalized (lo, hi), or
    /// `None` for a single cell.
    pub fn sheet_range(&self) -> Option<(CellAddr, CellAddr)> {
        let anchor = self.sheet_anchor?;
        let sel = self.sheet.selected;
        let lo = CellAddr::new(anchor.col.min(sel.col), anchor.row.min(sel.row));
        let hi = CellAddr::new(anchor.col.max(sel.col), anchor.row.max(sel.row));
        (lo != hi).then_some((lo, hi))
    }

    fn range_status(&self) -> String {
        match self.sheet_range() {
            Some((lo, hi)) => {
                let (sum, count, avg) = self.sheet.range_stats(lo, hi);
                match avg {
                    Some(avg) => format!(
                        "{}:{} selected — sum {sum}, count {count}, average {avg:.2}. Ctrl+C copies, Ctrl+D fills down, Merge joins them.",
                        lo.name(),
                        hi.name()
                    ),
                    None => format!(
                        "{}:{} selected. Ctrl+C copies, Ctrl+D fills down, Merge joins them.",
                        lo.name(),
                        hi.name()
                    ),
                }
            }
            None => format!(
                "{}  {}",
                self.sheet.selected.name(),
                self.sheet.display(self.sheet.selected)
            ),
        }
    }

    /// Extend the range selection so its active end is `addr`.
    pub fn extend_selection_to(&mut self, addr: CellAddr) {
        if self.mode != AppMode::Sheets {
            return;
        }
        self.sheet_anchor.get_or_insert(self.sheet.selected);
        self.sheet.selected = addr;
        self.sheet_edit = None;
        self.status = self.range_status();
    }

    /// Shift+arrow: extend the range selection by one cell.
    pub fn extend_selection(&mut self, dx: i32, dy: i32) {
        if self.mode != AppMode::Sheets {
            self.move_selection(dx, dy);
            return;
        }
        let sel = self.sheet.selected;
        self.extend_selection_to(CellAddr::new(
            (sel.col as i32 + dx).clamp(0, 51) as u32,
            (sel.row as i32 + dy).clamp(0, 999) as u32,
        ));
    }

    /// The Sheets selection as a rectangle (single cell when
    /// no range is extended).
    fn selection_rect(&self) -> (CellAddr, CellAddr) {
        self.sheet_range()
            .unwrap_or((self.sheet.selected, self.sheet.selected))
    }

    /// Ctrl+C / Copy: copy the selected rectangle to the
    /// internal clipboard. Returns whether it copied.
    pub fn copy_selection(&mut self) -> bool {
        if self.mode != AppMode::Sheets {
            self.status = "Copy works in Sheets; switch apps with the top-left tabs.".into();
            return false;
        }
        let (lo, hi) = self.selection_rect();
        match self.sheet.copy_range(lo, hi) {
            Some(clip) => {
                self.status = format!(
                    "Copied {}:{} ({}x{}). Ctrl+V pastes; relative refs shift, $ refs stay.",
                    lo.name(),
                    hi.name(),
                    clip.width,
                    clip.height
                );
                self.sheet_clipboard = Some(clip);
                true
            }
            None => {
                self.status = "Copy: that range is too large to copy.".into();
                false
            }
        }
    }

    /// Ctrl+V / Paste: paste the internal clipboard at the
    /// selection's top-left, then select the pasted rectangle.
    pub fn paste_selection(&mut self) -> bool {
        if self.mode != AppMode::Sheets {
            self.status = "Paste works in Sheets; switch apps with the top-left tabs.".into();
            return false;
        }
        let Some(clip) = self.sheet_clipboard.clone() else {
            self.status = "Paste: nothing copied yet (Ctrl+C copies the selection).".into();
            return false;
        };
        let (dest, _) = self.selection_rect();
        if !self.sheet.paste(&clip, dest) {
            self.status = "Paste refused: the destination partly overlaps a merged cell.".into();
            return false;
        }
        self.recalc_workbook_ui();
        let end = CellAddr::new(dest.col + clip.width - 1, dest.row + clip.height - 1);
        self.sheet_anchor = (dest != end).then_some(dest);
        self.sheet.selected = end;
        self.sheet_edit = None;
        self.status = format!(
            "Pasted {}x{} at {}:{}. Undo reverts.",
            clip.width,
            clip.height,
            dest.name(),
            end.name()
        );
        true
    }

    /// Ctrl+D / Ctrl+R: fill the selected range down from its
    /// top row, or right from its left column.
    pub fn fill_selection(&mut self, down: bool) -> bool {
        if self.mode != AppMode::Sheets {
            self.status = "Fill works in Sheets; switch apps with the top-left tabs.".into();
            return false;
        }
        let (lo, hi) = self.selection_rect();
        let done = if down {
            self.sheet.fill_down(lo, hi)
        } else {
            self.sheet.fill_right(lo, hi)
        };
        if done {
            self.recalc_workbook_ui();
            self.sheet_edit = None;
            self.status = format!(
                "Filled {} {}:{} from its {} {}. Undo reverts.",
                if down { "down" } else { "right" },
                lo.name(),
                hi.name(),
                if down { "top row" } else { "left column" },
                if down { "(Ctrl+D)" } else { "(Ctrl+R)" }
            );
        } else {
            self.status = format!(
                "Fill {}: select a range at least two {} (Shift+click or Shift+arrows), clear of merged cells.",
                if down { "down" } else { "right" },
                if down { "rows tall" } else { "columns wide" }
            );
        }
        done
    }

    pub fn activate(&mut self, id: &str) {
        // The lint panel is modal: only its own Close (or a
        // re-run) activates while it is up, so a click through
        // the dimmed document cannot edit behind the report.
        if self.lint_report.is_some() && !matches!(id, "act:lint" | "act:lint-close") {
            return;
        }
        // Picker / info panel are modal the same way.
        if self.dv_picker.is_some()
            && !id.starts_with("dv-choice:")
            && !matches!(id, "act:dv-pick-close")
        {
            return;
        }
        if self.info_panel.is_some() && !matches!(id, "act:info-close") {
            return;
        }
        if self.chart_panel.is_some() && !matches!(id, "act:chart-close" | "act:chart-cycle") {
            return;
        }
        if self.merge_panel.is_some() && !matches!(id, "act:merge-close" | "act:merge-next") {
            return;
        }
        if self.tracked_panel.is_some()
            && !matches!(
                id,
                "act:tracked-close" | "act:tracked-accept-all" | "act:tracked-reject-all"
            )
        {
            return;
        }
        if self.whatif_panel.is_some()
            && !matches!(
                id,
                "act:whatif-close" | "act:whatif-cycle" | "act:whatif-apply"
            )
        {
            return;
        }
        if self.inspector_panel.is_some()
            && !matches!(id, "act:inspector-close" | "act:inspector-remove")
        {
            return;
        }
        if self.links_panel.is_some() && !matches!(id, "act:links-close" | "act:links-break") {
            return;
        }
        if self.bibliography_panel.is_some()
            && !matches!(id, "act:bibliography-close" | "act:bibliography-cite")
        {
            return;
        }
        if self.pdf_options_panel.is_some()
            && !matches!(id, "act:pdfoptions-close" | "act:pdfoptions-record")
        {
            return;
        }
        if self.figures_panel.is_some() && !matches!(id, "act:figures-close" | "act:figures-insert")
        {
            return;
        }
        if self.autocorrect_panel.is_some()
            && !matches!(id, "act:autocorrect-close" | "act:autocorrect-add")
        {
            return;
        }
        if self.readability_panel.is_some()
            && !matches!(id, "act:readability-close" | "act:readability-record")
        {
            return;
        }
        if self.subtotals_panel.is_some()
            && !matches!(id, "act:subtotals-close" | "act:subtotals-add")
        {
            return;
        }
        if self.defined_names_panel.is_some()
            && !matches!(id, "act:defined-names-close" | "act:defined-names-record")
        {
            return;
        }
        if self.consolidation_panel.is_some()
            && !matches!(id, "act:consolidation-close" | "act:consolidation-record")
        {
            return;
        }
        if self.handouts_panel.is_some()
            && !matches!(id, "act:handouts-close" | "act:handouts-record")
        {
            return;
        }
        if self.slide_master_panel.is_some()
            && !matches!(id, "act:slide-master-close" | "act:slide-master-record")
        {
            return;
        }
        if self.print_titles_panel.is_some()
            && !matches!(id, "act:print-titles-close" | "act:print-titles-record")
        {
            return;
        }
        if self.theme_variants_panel.is_some()
            && !matches!(id, "act:theme-variants-close" | "act:theme-variants-record")
        {
            return;
        }
        if self.cf_manager_panel.is_some()
            && !matches!(id, "act:cf-manager-close" | "act:cf-manager-record")
        {
            return;
        }
        if self.cross_refs_panel.is_some()
            && !matches!(id, "act:cross-refs-close" | "act:cross-refs-record")
        {
            return;
        }
        if self.slide_animation_panel.is_some()
            && !matches!(
                id,
                "act:slide-animation-close" | "act:slide-animation-record"
            )
        {
            return;
        }
        if self.slide_transitions_panel.is_some()
            && !matches!(
                id,
                "act:slide-transitions-close" | "act:slide-transitions-record"
            )
        {
            return;
        }
        if self.writer_sections_panel.is_some()
            && !matches!(
                id,
                "act:writer-sections-close" | "act:writer-sections-record"
            )
        {
            return;
        }
        if self.footnote_manager_panel.is_some()
            && !matches!(
                id,
                "act:footnote-manager-close" | "act:footnote-manager-record"
            )
        {
            return;
        }
        if self.dv_manager_panel.is_some()
            && !matches!(id, "act:dv-manager-close" | "act:dv-manager-record")
        {
            return;
        }
        if self.data_connections_panel.is_some()
            && !matches!(
                id,
                "act:data-connections-close" | "act:data-connections-record"
            )
        {
            return;
        }
        if self.presenter_view_panel.is_some()
            && !matches!(id, "act:presenter-view-close" | "act:presenter-view-record")
        {
            return;
        }
        if self.doc_properties_panel.is_some()
            && !matches!(id, "act:doc-properties-close" | "act:doc-properties-record")
        {
            return;
        }
        if self.master_document_panel.is_some()
            && !matches!(
                id,
                "act:master-document-close" | "act:master-document-record"
            )
        {
            return;
        }
        if self.custom_shows_panel.is_some()
            && !matches!(id, "act:custom-shows-close" | "act:custom-shows-record")
        {
            return;
        }
        if self.sparklines_panel.is_some()
            && !matches!(id, "act:sparklines-close" | "act:sparklines-record")
        {
            return;
        }
        if self.solver_panel.is_some() && !matches!(id, "act:solver-close" | "act:solver-record") {
            return;
        }
        if self.text_boxes_panel.is_some()
            && !matches!(id, "act:text-boxes-close" | "act:text-boxes-record")
        {
            return;
        }
        if self.equations_panel.is_some()
            && !matches!(id, "act:equations-close" | "act:equations-record")
        {
            return;
        }
        if self.array_formulas_panel.is_some()
            && !matches!(id, "act:array-formulas-close" | "act:array-formulas-record")
        {
            return;
        }
        if self.rules_panel.is_some()
            && !id.starts_with("rule-row:")
            && !matches!(id, "act:rules-close" | "act:rules-delete")
        {
            return;
        }
        if let Some(n) = id.strip_prefix("rule-row:") {
            if let Ok(i) = n.parse::<usize>() {
                if i < self.rules_rows().len() {
                    self.rules_panel = Some((i, false));
                }
            }
            return;
        }
        if self.print_panel.is_some()
            && !matches!(
                id,
                "act:print-close" | "act:print-paper" | "act:print-export"
            )
        {
            return;
        }
        if let Some(n) = id.strip_prefix("dv-choice:") {
            if let Ok(i) = n.parse::<usize>() {
                self.confirm_dv_picker(Some(i));
            }
            return;
        }
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(name) = id.strip_prefix("app:") {
            if let Some(m) = AppMode::from_str(name) {
                self.mode = m;
                self.status = format!("{} — {}", m.name(), self.subtitle());
            }
            return;
        }
        if let Some(n) = id.strip_prefix("ribbon:") {
            if let Ok(i) = n.parse::<usize>() {
                self.ribbon_tab = i.min(4);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("cell:") {
            if let Some(addr) = CellAddr::parse(n) {
                self.sheet.selected = addr;
                self.sheet_anchor = None;
                self.sheet_edit = None;
                let v = self.sheet.display(addr);
                self.status = if let Some(spill) = self.sheet.spill_at(addr).cloned() {
                    format!("{n} = {v} ({})", spill.summary())
                } else if self.sheet.is_formula(addr) {
                    format!("{n}  {}  =  {v}", self.sheet.input(addr))
                } else if v.is_empty() {
                    format!("{n} is empty. Type a value or =formula, then Enter.")
                } else {
                    format!("{n} = {v}")
                };
            }
            return;
        }
        if let Some(n) = id.strip_prefix("slide:") {
            if let Ok(i) = n.parse::<usize>() {
                if i < self.deck.slides.len() {
                    self.deck.current = i;
                    self.selected_shape = None;
                    self.notes_focus = false;
                    self.status = format!(
                        "Slide {} of {} — {}",
                        i + 1,
                        self.deck.slides.len(),
                        self.deck.slides[i].title()
                    );
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("shape:") {
            if let Ok(shape_id) = n.parse::<u64>() {
                self.selected_shape = Some(shape_id);
                self.status = "Shape selected. Use Arrange to change stacking order.".into();
            }
            return;
        }
        if let Some(n) = id.strip_prefix("style:") {
            if let Some(style) = ParaStyle::from_name(n) {
                let block = self
                    .writer_block
                    .min(self.doc.blocks.len().saturating_sub(1));
                if self.doc.set_para_style(block, style) {
                    self.dirty = true;
                    self.status = format!("Applied {} style", style.name());
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("nav:") {
            if let Ok(i) = n.parse::<usize>() {
                self.writer_block = i;
                self.status = "Jumped to heading. Typing appends to this paragraph.".into();
            }
            return;
        }
        if let Some(n) = id.strip_prefix("sheet-tab:") {
            if let Ok(i) = n.parse::<usize>() {
                self.switch_sheet(i);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("layout:") {
            if let Some(layout) = Layout::ALL.iter().find(|l| l.name() == n) {
                if self.deck.apply_layout(*layout) {
                    self.dirty = true;
                    self.selected_shape = None;
                    self.status = format!(
                        "Applied {} layout. Title, body, notes and shapes kept.",
                        layout.name()
                    );
                } else {
                    self.status = format!("Already the {} layout.", layout.name());
                }
            }
            return;
        }
        if let Some(name) = id.strip_prefix("fn:") {
            // Function chip: start/extend the cell edit with the call.
            let edit = self
                .sheet_edit
                .get_or_insert_with(|| self.sheet.input(self.sheet.selected).to_string());
            if edit.is_empty() {
                *edit = format!("={name}(");
            } else if edit.starts_with('=') {
                edit.push_str(&format!("{name}("));
            } else {
                *edit = format!("={name}({edit}");
            }
            self.status = format!("{name}: finish the formula, Enter commits.");
            return;
        }
        if let Some(name) = id.strip_prefix("defined-name:") {
            // Defined-name chip: while editing a formula it
            // inserts the name; otherwise it selects the range.
            if let Some(named) = self.sheet.named_range(name).cloned() {
                if self
                    .sheet_edit
                    .as_deref()
                    .is_some_and(|e| e.starts_with('='))
                {
                    if let Some(edit) = &mut self.sheet_edit {
                        edit.push_str(&named.name);
                    }
                    self.status = format!("{}: finish the formula, Enter commits.", named.name);
                } else {
                    self.sheet_anchor = Some(named.lo);
                    self.sheet.selected = named.hi;
                    self.status = self
                        .locale
                        .tf("sheets.name_selected", &[&named.name, &named.reference()]);
                }
            }
            return;
        }
        if id == "notes" {
            self.notes_focus = true;
            self.selected_shape = None;
            self.status = "Editing speaker notes. Type to append, Esc when done.".into();
            return;
        }
        if let Some(action) = id.strip_prefix("act:") {
            self.action(action);
        }
    }

    fn action(&mut self, action: &str) {
        let was_dirty = self.dirty;
        // Everything except navigation/prompts/save/export edits
        // the document and must arm the unsaved-changes guard.
        if !matches!(
            action,
            "open"
                | "open-confirm"
                | "open-cancel"
                | "dismiss-error"
                | "save"
                | "export"
                | "find"
                | "find-confirm"
                | "find-close"
                | "replace"
                | "replace-confirm"
                | "replace-close"
                | "filter-close"
                | "present"
                | "present-next"
                | "present-prev"
                | "present-exit"
                | "from-start"
                | "recalc"
                | "sheet-next"
                | "sheet-prev"
                | "confirm-cancel"
                | "confirm-save"
                | "confirm-discard"
                | "new"
                | "copy-cells"
                | "lint"
                | "lint-close"
                | "dv-pick"
                | "dv-pick-close"
                | "stats"
                | "timing"
                | "info-close"
                | "chart"
                | "chart-close"
                | "chart-cycle"
        ) {
            self.dirty = true;
        }
        match (self.mode, action) {
            (_, "undo") => {
                let done = match self.mode {
                    AppMode::Writer => self.doc.undo(),
                    AppMode::Sheets => self.sheet.undo(),
                    AppMode::Slides => self.deck.undo(),
                };
                if self.mode == AppMode::Sheets {
                    self.recalc_workbook_ui();
                }
                self.status = if done {
                    "Undone.".into()
                } else {
                    "Nothing to undo.".into()
                };
            }
            (_, "redo") => {
                let done = match self.mode {
                    AppMode::Writer => self.doc.redo(),
                    AppMode::Sheets => self.sheet.redo(),
                    AppMode::Slides => self.deck.redo(),
                };
                if self.mode == AppMode::Sheets {
                    self.recalc_workbook_ui();
                }
                self.status = if done {
                    "Redone.".into()
                } else {
                    "Nothing to redo.".into()
                };
            }
            (AppMode::Writer, "bold")
            | (AppMode::Writer, "italic")
            | (AppMode::Writer, "underline")
            | (AppMode::Writer, "strike") => {
                let block = self
                    .writer_block
                    .min(self.doc.blocks.len().saturating_sub(1));
                let len = self.doc.para(block).map(|p| p.char_len()).unwrap_or(0);
                let done = match action {
                    "bold" => self.doc.toggle_bold(block, 0, len),
                    "italic" => self.doc.toggle_italic(block, 0, len),
                    "underline" => self.doc.toggle_underline(block, 0, len),
                    _ => self.doc.toggle_strike(block, 0, len),
                };
                self.status = if done {
                    format!("Toggled {action} on the current paragraph.")
                } else {
                    "Select a paragraph first.".into()
                };
            }
            (AppMode::Writer, "bullet") | (AppMode::Writer, "numbered") => {
                let block = self
                    .writer_block
                    .min(self.doc.blocks.len().saturating_sub(1));
                let kind = if action == "bullet" {
                    ListKind::Bullet
                } else {
                    ListKind::Numbered
                };
                let current = self.doc.para(block).map(|p| p.list);
                let next = if current == Some(kind) {
                    ListKind::None
                } else {
                    kind
                };
                self.doc.set_list(block, next, 0);
                self.status = format!("List: {next:?}");
            }
            (AppMode::Writer, "align-left") => self.align(Align::Left),
            (AppMode::Writer, "align-center") => self.align(Align::Center),
            (AppMode::Writer, "align-right") => self.align(Align::Right),
            (AppMode::Writer, "table") => {
                let at = (self.writer_block + 1).min(self.doc.blocks.len());
                let mut t = crate::writer::Table::new(3, 3);
                t.set(0, 0, "Column A");
                t.set(0, 1, "Column B");
                t.set(0, 2, "Column C");
                self.doc.insert_table(at, t);
                self.status = "Inserted a 3x3 table.".into();
            }
            (AppMode::Writer, "heading") => {
                let at = (self.writer_block + 1).min(self.doc.blocks.len());
                self.doc.insert_para(
                    at,
                    crate::writer::Paragraph::styled("New heading", ParaStyle::Heading2),
                );
                self.writer_block = at;
                self.status = "Inserted a Heading 2.".into();
            }
            (_, "lint") => self.run_lint(),
            (_, "lint-close") => self.escape(),
            (_, "find") => self.begin_find(),
            (_, "find-confirm") => self.confirm_find(),
            (_, "find-close") => self.escape(),
            (_, "replace") => self.begin_replace(),
            (_, "replace-confirm") => self.confirm_replace(),
            (_, "replace-close") => self.escape(),
            (AppMode::Slides, "present") => self.set_presenting(true, false),
            (_, "present-next") => {
                self.present_step(true);
            }
            (_, "present-prev") => {
                self.present_step(false);
            }
            (_, "present-exit") => self.set_presenting(false, false),
            (AppMode::Sheets, "sum") => {
                // AutoSum the contiguous numeric run directly above
                // the selection (or to its left), never including
                // the target cell itself: the old =SUM(D1:D8) in D8
                // was a self-reference cycle.
                let sel = self.sheet.selected;
                let numeric = |a: CellAddr| matches!(self.sheet.value(a), CellValue::Number(_));
                let mut top = sel.row;
                while top > 0 && numeric(CellAddr::new(sel.col, top - 1)) {
                    top -= 1;
                }
                let formula = if top < sel.row {
                    format!(
                        "=SUM({}{}:{}{})",
                        CellAddr::col_letters(sel.col),
                        top + 1,
                        CellAddr::col_letters(sel.col),
                        sel.row
                    )
                } else {
                    let mut left = sel.col;
                    while left > 0 && numeric(CellAddr::new(left - 1, sel.row)) {
                        left -= 1;
                    }
                    if left < sel.col {
                        format!(
                            "=SUM({}{}:{}{})",
                            CellAddr::col_letters(left),
                            sel.row + 1,
                            CellAddr::col_letters(sel.col - 1),
                            sel.row + 1
                        )
                    } else {
                        self.status =
                            "AutoSum: no numbers directly above or left of this cell.".into();
                        self.dirty = was_dirty;
                        return;
                    }
                };
                self.sheet.set(sel, formula.clone());
                self.recalc_workbook_ui();
                self.status = format!("{} {formula} = {}", sel.name(), self.sheet.display(sel));
            }
            (AppMode::Sheets, "insert-row") => {
                let row = self.sheet.selected.row;
                self.sheet.insert_row(row);
                self.recalc_workbook_ui();
                self.status = format!("Inserted a row at {}. Formula refs shifted.", row + 1);
            }
            (AppMode::Sheets, "delete-row") => {
                let row = self.sheet.selected.row;
                self.sheet.delete_row(row);
                self.recalc_workbook_ui();
                self.status = format!(
                    "Deleted row {}. Formula refs shifted; refs to it show #REF!.",
                    row + 1
                );
            }
            (AppMode::Sheets, "delete-col") => {
                let col = self.sheet.selected.col;
                self.sheet.delete_col(col);
                self.recalc_workbook_ui();
                self.status = format!(
                    "Deleted column {}. Formula refs shifted; refs to it show #REF!.",
                    CellAddr::col_letters(col)
                );
            }
            (AppMode::Sheets, "clear-cell") => {
                let sel = self.sheet.selected;
                self.sheet.set(sel, "");
                self.recalc_workbook_ui();
                self.sheet_edit = None;
                self.status = format!("Cleared {}.", sel.name());
            }
            (AppMode::Sheets, "sort") => {
                // Sort the used range below its header row by the
                // selected column (evaluated values); direction
                // toggles per click. No demo-specific range.
                match self.sheet.used_range() {
                    Some((_, max_row)) if max_row >= 2 => {
                        let col = self.sheet.selected.col;
                        self.sort_ascending = !self.sort_ascending;
                        self.sheet.sort_rows(1, max_row, col, self.sort_ascending);
                        self.status = format!(
                            "Sorted rows 2..{} by column {}, {} (header kept). Undo reverts.",
                            max_row + 1,
                            CellAddr::col_letters(col),
                            if self.sort_ascending {
                                "ascending"
                            } else {
                                "descending"
                            }
                        );
                    }
                    _ => {
                        self.dirty = was_dirty;
                        self.status = "Sort: need a header row plus data rows.".into();
                    }
                }
            }
            (AppMode::Sheets, "recalc") => {
                self.sheet.recalc();
                self.status = "Recalculated all formulas.".into();
            }
            (AppMode::Sheets, "merge") => match self.sheet_range() {
                Some((lo, hi)) => {
                    if self.sheet.merge_cells(lo, hi) {
                        self.sheet.selected = lo;
                        self.sheet_anchor = None;
                        self.sheet_edit = None;
                        self.status = format!(
                            "Merged {}:{} — value lives in {}. Unmerge splits it; undo reverts.",
                            lo.name(),
                            hi.name(),
                            lo.name()
                        );
                    } else {
                        self.dirty = was_dirty;
                        self.status = "Merge: that range overlaps an existing merged cell.".into();
                    }
                }
                None => {
                    self.dirty = was_dirty;
                    self.status =
                        "Merge: select a range first (Shift+click or Shift+arrow keys).".into();
                }
            },
            (AppMode::Sheets, "unmerge") => {
                let sel = self.sheet.selected;
                match self.sheet.merge_at(sel) {
                    Some((lo, hi)) => {
                        self.sheet.unmerge_at(sel);
                        self.sheet_anchor = None;
                        self.status = format!(
                            "Unmerged {}:{} back into single cells. Undo reverts.",
                            lo.name(),
                            hi.name()
                        );
                    }
                    None => {
                        self.dirty = was_dirty;
                        self.status = format!("{} is not part of a merged cell.", sel.name());
                    }
                }
            }
            (AppMode::Sheets, "freeze") => {
                // Freeze at the selection (columns left of it,
                // rows above it); A1 freezes the top row, the
                // common case. Pressing again unfreezes.
                if self.sheet.freeze != (0, 0) {
                    self.sheet.set_freeze(0, 0);
                    self.status = "Panes unfrozen.".into();
                } else {
                    let sel = self.sheet.selected;
                    let (cols, rows) = if sel.col == 0 && sel.row == 0 {
                        (0, 1)
                    } else {
                        (sel.col, sel.row)
                    };
                    if self.sheet.set_freeze(cols, rows) {
                        self.status = format!(
                            "Froze {cols} column(s) and {rows} row(s) at {}. Freeze again unfreezes; saved in .xlsx/.ods too.",
                            CellAddr::new(cols, rows).name()
                        );
                    }
                }
            }
            (AppMode::Sheets, "filter") => self.begin_filter(),
            (AppMode::Sheets, "clear-filter") => {
                if self.sheet.clear_filter() {
                    self.filter_prompt = None;
                    self.status = "AutoFilter cleared; all rows visible.".into();
                } else {
                    self.dirty = was_dirty;
                    self.status = "No AutoFilter to clear.".into();
                }
            }
            (AppMode::Sheets, "reanchor-filters") => self.reanchor_filters(),
            (AppMode::Sheets, "conditional") => self.begin_conditional(),
            (AppMode::Sheets, "clear-conditional") => self.clear_conditional(),
            (AppMode::Sheets, "validate") => self.begin_validate(),
            (AppMode::Sheets, "clear-validate") => self.clear_validate(),
            (AppMode::Sheets, "pivot") => self.begin_pivot(),
            (AppMode::Sheets, "dv-pick") => self.begin_dv_picker(),
            (AppMode::Sheets, "rules") => self.begin_rules(),
            (AppMode::Sheets, "chart") => self.begin_chart(),
            (_, "chart-close") => self.escape(),
            (_, "chart-cycle") => self.cycle_chart(),
            (AppMode::Writer, "mail-merge") => self.begin_mail_merge(),
            (_, "merge-close") => self.escape(),
            (_, "merge-next") => self.next_merge_record(),
            (AppMode::Writer, "tracked-changes") => self.begin_tracked_changes(),
            (_, "tracked-close") => self.escape(),
            (_, "tracked-accept-all") => self.resolve_tracked_all(true),
            (_, "tracked-reject-all") => self.resolve_tracked_all(false),
            (AppMode::Writer, "inspector") => self.begin_inspector(),
            (_, "inspector-close") => self.escape(),
            (_, "inspector-remove") => self.apply_inspector_remove(),
            (AppMode::Writer, "external-links") => self.begin_links(),
            (_, "links-close") => self.escape(),
            (_, "links-break") => self.apply_links_break(),
            (AppMode::Writer, "bibliography") => self.begin_bibliography(),
            (_, "bibliography-close") => self.escape(),
            (_, "bibliography-cite") => self.apply_bibliography_cite(),
            (AppMode::Writer, "pdf-options") => self.begin_pdf_options(),
            (_, "pdfoptions-close") => self.escape(),
            (_, "pdfoptions-record") => self.apply_pdf_options_record(),
            (AppMode::Writer, "figures-index") => self.begin_figures_index(),
            (_, "figures-close") => self.escape(),
            (_, "figures-insert") => self.apply_figures_insert(),
            (AppMode::Writer, "autocorrect") => self.begin_autocorrect(),
            (_, "autocorrect-close") => self.escape(),
            (_, "autocorrect-add") => self.apply_autocorrect_add(),
            (AppMode::Writer, "readability") => self.begin_readability(),
            (_, "readability-close") => self.escape(),
            (_, "readability-record") => self.apply_readability_record(),
            (AppMode::Sheets, "subtotals") => self.begin_subtotals(),
            (_, "subtotals-close") => self.escape(),
            (_, "subtotals-add") => self.apply_subtotals_add(),
            (AppMode::Sheets, "defined-names") => self.begin_defined_names(),
            (_, "defined-names-close") => self.escape(),
            (_, "defined-names-record") => self.apply_defined_names_record(),
            (AppMode::Sheets, "consolidation") => self.begin_consolidation(),
            (_, "consolidation-close") => self.escape(),
            (_, "consolidation-record") => self.apply_consolidation_record(),
            (AppMode::Slides, "handouts") => self.begin_handouts(),
            (_, "handouts-close") => self.escape(),
            (_, "handouts-record") => self.apply_handouts_record(),
            (AppMode::Slides, "slide-master") => self.begin_slide_master(),
            (_, "slide-master-close") => self.escape(),
            (_, "slide-master-record") => self.apply_slide_master_record(),
            (AppMode::Sheets, "print-titles") => self.begin_print_titles(),
            (_, "print-titles-close") => self.escape(),
            (_, "print-titles-record") => self.apply_print_titles_record(),
            (AppMode::Slides, "theme-variants") => self.begin_theme_variants(),
            (_, "theme-variants-close") => self.escape(),
            (_, "theme-variants-record") => self.apply_theme_variants_record(),
            (AppMode::Sheets, "cf-manager") => self.begin_cf_manager(),
            (_, "cf-manager-close") => self.escape(),
            (_, "cf-manager-record") => self.apply_cf_manager_record(),
            (AppMode::Writer, "cross-refs") => self.begin_cross_refs(),
            (_, "cross-refs-close") => self.escape(),
            (_, "cross-refs-record") => self.apply_cross_refs_record(),
            (AppMode::Slides, "slide-animation") => self.begin_slide_animation(),
            (_, "slide-animation-close") => self.escape(),
            (_, "slide-animation-record") => self.apply_slide_animation_record(),
            (AppMode::Slides, "slide-transitions") => self.begin_slide_transitions(),
            (_, "slide-transitions-close") => self.escape(),
            (_, "slide-transitions-record") => self.apply_slide_transitions_record(),
            (AppMode::Writer, "writer-sections") => self.begin_writer_sections(),
            (_, "writer-sections-close") => self.escape(),
            (_, "writer-sections-record") => self.apply_writer_sections_record(),
            (AppMode::Writer, "footnote-manager") => self.begin_footnote_manager(),
            (_, "footnote-manager-close") => self.escape(),
            (_, "footnote-manager-record") => self.apply_footnote_manager_record(),
            (AppMode::Writer, "doc-properties") => self.begin_doc_properties(),
            (_, "doc-properties-close") => self.escape(),
            (_, "doc-properties-record") => self.apply_doc_properties_record(),
            (AppMode::Slides, "presenter-view") => self.begin_presenter_view(),
            (_, "presenter-view-close") => self.escape(),
            (_, "presenter-view-record") => self.apply_presenter_view_record(),
            (AppMode::Sheets, "data-connections") => self.begin_data_connections(),
            (_, "data-connections-close") => self.escape(),
            (_, "data-connections-record") => self.apply_data_connections_record(),
            (AppMode::Sheets, "dv-manager") => self.begin_dv_manager(),
            (_, "dv-manager-close") => self.escape(),
            (_, "dv-manager-record") => self.apply_dv_manager_record(),
            (AppMode::Writer, "master-document") => self.begin_master_document(),
            (_, "master-document-close") => self.escape(),
            (_, "master-document-record") => self.apply_master_document_record(),
            (AppMode::Slides, "custom-shows") => self.begin_custom_shows(),
            (_, "custom-shows-close") => self.escape(),
            (_, "custom-shows-record") => self.apply_custom_shows_record(),
            (AppMode::Sheets, "sparklines") => self.begin_sparklines(),
            (_, "sparklines-close") => self.escape(),
            (_, "sparklines-record") => self.apply_sparklines_record(),
            (AppMode::Sheets, "solver") => self.begin_solver(),
            (_, "solver-close") => self.escape(),
            (_, "solver-record") => self.apply_solver_record(),
            (AppMode::Writer, "text-boxes") => self.begin_text_boxes(),
            (_, "text-boxes-close") => self.escape(),
            (_, "text-boxes-record") => self.apply_text_boxes_record(),
            (AppMode::Writer, "equations") => self.begin_equations(),
            (_, "equations-close") => self.escape(),
            (_, "equations-record") => self.apply_equations_record(),
            (AppMode::Sheets, "array-formulas") => self.begin_array_formulas(),
            (_, "array-formulas-close") => self.escape(),
            (_, "array-formulas-record") => self.apply_array_formulas_record(),
            (AppMode::Sheets, "what-if") => self.begin_what_if(),
            (_, "whatif-close") => self.escape(),
            (_, "whatif-cycle") => self.cycle_what_if(),
            (_, "whatif-apply") => self.apply_what_if(),
            (_, "rules-close") => self.escape(),
            (_, "rules-delete") => self.delete_selected_rule(),
            (_, "dv-pick-close") => self.escape(),
            (AppMode::Writer, "contents") | (AppMode::Writer, "toc") => {
                if self.insert_contents() == 0 {
                    self.dirty = was_dirty;
                }
            }
            (AppMode::Writer, "stats") => self.show_writer_stats(),
            (AppMode::Writer, "live-contents") => {
                if self.insert_live_contents() == 0 {
                    self.dirty = was_dirty;
                }
            }
            (AppMode::Writer, "refresh-fields") => {
                self.refresh_fields();
            }
            (AppMode::Writer, "print-pdf") => self.show_print_preview(),
            (_, "print-close") => self.escape(),
            (_, "print-paper") => self.cycle_print_paper(),
            (_, "print-export") => self.export_print_pdf(),
            (AppMode::Slides, "timing") => self.show_deck_timing(),
            (_, "info-close") => self.escape(),
            (_, "cf-confirm") => self.confirm_conditional(),
            (_, "cf-close") => self.escape(),
            (_, "dv-confirm") => self.confirm_validate(),
            (_, "dv-close") => self.escape(),
            (_, "pivot-confirm") => self.confirm_pivot(),
            (_, "pivot-close") => self.escape(),
            (_, "filter-confirm") => self.confirm_filter(),
            (_, "filter-close") => self.escape(),
            (_, "copy-cells") => {
                self.copy_selection();
            }
            (_, "paste-cells") => {
                if !self.paste_selection() {
                    self.dirty = was_dirty;
                }
            }
            (_, "fill-down") => {
                if !self.fill_selection(true) {
                    self.dirty = was_dirty;
                }
            }
            (_, "fill-right") => {
                if !self.fill_selection(false) {
                    self.dirty = was_dirty;
                }
            }
            (AppMode::Sheets, "currency")
            | (AppMode::Sheets, "percent")
            | (AppMode::Sheets, "thousands") => {
                let sel = self.sheet.selected;
                let mut fmt = self.sheet.format(sel);
                fmt.num_fmt = match action {
                    "currency" => NumFmt::Currency,
                    "percent" => NumFmt::Percent,
                    _ => NumFmt::Thousands,
                };
                fmt.align_right = true;
                self.sheet.set_format(sel, fmt);
                self.status = format!("{} formatted as {}.", sel.name(), fmt.num_fmt.name());
            }
            (AppMode::Sheets, "bold") => {
                let sel = self.sheet.selected;
                let mut fmt = self.sheet.format(sel);
                fmt.bold = !fmt.bold;
                self.sheet.set_format(sel, fmt);
                self.status = format!(
                    "{} bold {}.",
                    sel.name(),
                    if fmt.bold { "on" } else { "off" }
                );
            }
            (AppMode::Slides, "new-slide") => {
                let at = self.deck.add_slide(Layout::TitleContent);
                self.status = format!("Added slide {}.", at + 1);
            }
            (AppMode::Slides, "duplicate") => {
                let cur = self.deck.current;
                if self.deck.duplicate_slide(cur) {
                    self.status = "Duplicated the current slide.".into();
                }
            }
            (AppMode::Slides, "delete-slide") => {
                let cur = self.deck.current;
                self.status = if self.deck.delete_slide(cur) {
                    "Deleted the current slide.".into()
                } else {
                    "A deck keeps at least one slide.".into()
                };
            }
            (AppMode::Slides, "rect")
            | (AppMode::Slides, "ellipse")
            | (AppMode::Slides, "triangle")
            | (AppMode::Slides, "textbox") => {
                let (kind, label) = match action {
                    "rect" => (ShapeKind::RoundedRect, "rounded rectangle"),
                    "ellipse" => (ShapeKind::Ellipse, "ellipse"),
                    "triangle" => (ShapeKind::Triangle, "triangle"),
                    _ => (ShapeKind::TextBox, "text box"),
                };
                let mut shape = Shape::shape(0, kind, 490.0, 290.0, 300.0, 140.0, 0xf06423);
                if kind == ShapeKind::TextBox {
                    shape = Shape::text_box(0, 440.0, 300.0, 400.0, 80.0, "New text", 28.0, true);
                    shape.align = TextAlign::Center;
                }
                self.selected_shape = Some(self.deck.add_shape(shape));
                self.status = format!("Added a {label}.");
            }
            (AppMode::Slides, "forward") | (AppMode::Slides, "back") => {
                let delta = if action == "forward" { 1 } else { -1 };
                match self.selected_shape {
                    Some(id) if self.deck.reorder_shape(id, delta) => {
                        self.status = "Changed stacking order.".into();
                    }
                    Some(_) => self.status = "Shape is already at the edge of the stack.".into(),
                    None => self.status = "Click a shape on the slide first.".into(),
                }
            }
            (AppMode::Slides, "delete-shape") => match self.selected_shape {
                Some(id) if self.deck.delete_shape(id) => {
                    self.selected_shape = None;
                    self.status = "Deleted the selected shape. Undo reverts.".into();
                }
                _ => self.status = "Click a shape first, then Delete shape.".into(),
            },
            (AppMode::Slides, "slide-earlier") | (AppMode::Slides, "slide-later") => {
                let cur = self.deck.current;
                let to = if action == "slide-earlier" {
                    cur.checked_sub(1)
                } else if cur + 1 < self.deck.slides.len() {
                    Some(cur + 1)
                } else {
                    None
                };
                match to {
                    Some(to) if self.deck.move_slide(cur, to) => {
                        self.status =
                            format!("Moved to slide {} of {}.", to + 1, self.deck.slides.len());
                    }
                    _ => self.status = "Slide is already at that end of the deck.".into(),
                }
            }
            (AppMode::Slides, "from-start") => self.set_presenting(true, true),
            (_, "open") => {
                if !self.guarded("open") {
                    self.begin_open();
                }
            }
            (_, "confirm-cancel") => self.escape(),
            (_, "confirm-discard") => {
                let what = self.pending_confirm.take();
                self.dirty = false;
                match what {
                    Some("new") => self.do_new(),
                    Some("open") => self.begin_open(),
                    _ => {}
                }
            }
            (_, "confirm-save") => {
                let what = self.pending_confirm.take();
                self.save_to_disk();
                if self.dirty {
                    // Save failed: keep the document and say so.
                    self.pending_confirm = what;
                } else {
                    match what {
                        Some("new") => self.do_new(),
                        Some("open") => self.begin_open(),
                        _ => {}
                    }
                }
            }
            (_, "open-confirm") => self.confirm_open(),
            (_, "open-cancel") | (_, "dismiss-error") => self.escape(),
            (_, "save") => self.save_to_disk(),
            (_, "export") => self.export_to_disk(),
            (_, "new") => {
                if !self.guarded("new") {
                    self.do_new();
                }
            }
            (_, "sheet-add") => self.add_sheet(),
            (_, "sheet-next") => {
                let total = self.extra_sheets.len() + 1;
                self.switch_sheet((self.sheet_index + 1) % total);
            }
            (_, "sheet-prev") => {
                let total = self.extra_sheets.len() + 1;
                self.switch_sheet((self.sheet_index + total - 1) % total);
            }
            _ => {
                self.status = format!("{action} is not wired for {} yet.", self.mode.name());
            }
        }
    }

    fn align(&mut self, align: Align) {
        let block = self
            .writer_block
            .min(self.doc.blocks.len().saturating_sub(1));
        if self.doc.set_align(block, align) {
            self.status = format!("Aligned {}.", align.name().to_lowercase());
        }
    }

    pub fn type_text(&mut self, s: &str) {
        if self.lint_report.is_some()
            || self.dv_picker.is_some()
            || self.info_panel.is_some()
            || self.rules_panel.is_some()
            || self.chart_panel.is_some()
            || self.merge_panel.is_some()
            || self.tracked_panel.is_some()
            || self.whatif_panel.is_some()
            || self.inspector_panel.is_some()
            || self.links_panel.is_some()
            || self.bibliography_panel.is_some()
            || self.pdf_options_panel.is_some()
            || self.figures_panel.is_some()
            || self.autocorrect_panel.is_some()
            || self.readability_panel.is_some()
            || self.subtotals_panel.is_some()
            || self.defined_names_panel.is_some()
            || self.consolidation_panel.is_some()
            || self.handouts_panel.is_some()
            || self.slide_master_panel.is_some()
            || self.print_titles_panel.is_some()
            || self.theme_variants_panel.is_some()
            || self.cf_manager_panel.is_some()
            || self.cross_refs_panel.is_some()
            || self.slide_animation_panel.is_some()
            || self.slide_transitions_panel.is_some()
            || self.writer_sections_panel.is_some()
            || self.footnote_manager_panel.is_some()
            || self.doc_properties_panel.is_some()
            || self.presenter_view_panel.is_some()
            || self.data_connections_panel.is_some()
            || self.dv_manager_panel.is_some()
            || self.master_document_panel.is_some()
            || self.custom_shows_panel.is_some()
            || self.sparklines_panel.is_some()
            || self.array_formulas_panel.is_some()
            || self.equations_panel.is_some()
            || self.text_boxes_panel.is_some()
            || self.solver_panel.is_some()
        {
            return;
        }
        if let Some(buf) = &mut self.open_prompt {
            buf.push_str(s);
            return;
        }
        if let Some(buf) = &mut self.find_prompt {
            buf.push_str(s);
            self.find_cursor = 0;
            return;
        }
        if let Some((needle, replacement, editing)) = &mut self.replace_prompt {
            if *editing {
                replacement.push_str(s);
            } else {
                needle.push_str(s);
            }
            return;
        }
        if let Some((_, _, buf)) = &mut self.cf_prompt {
            buf.push_str(s);
            return;
        }
        if let Some((_, _, buf)) = &mut self.dv_prompt {
            buf.push_str(s);
            return;
        }
        if let Some((_, _, buf)) = &mut self.pivot_prompt {
            buf.push_str(s);
            return;
        }
        if let Some((_, buf)) = &mut self.filter_prompt {
            buf.push_str(s);
            return;
        }
        if self.presenting {
            return;
        }
        if self.mode == AppMode::Slides && self.notes_focus {
            let cur = self.deck.current;
            let notes = self
                .deck
                .slide()
                .map(|sl| sl.notes.clone())
                .unwrap_or_default();
            if self.deck.set_notes(cur, format!("{notes}{s}")) {
                self.dirty = true;
            }
            return;
        }
        self.dirty = true;
        match self.mode {
            AppMode::Writer => {
                let block = self
                    .writer_block
                    .min(self.doc.blocks.len().saturating_sub(1));
                let at = self.doc.para(block).map(|p| p.char_len()).unwrap_or(0);
                if self.doc.insert_text(block, at, s) {
                    self.status = format!("{} words", self.doc.word_count());
                }
            }
            AppMode::Sheets => {
                let edit = self
                    .sheet_edit
                    .get_or_insert_with(|| self.sheet.input(self.sheet.selected).to_string());
                edit.push_str(s);
            }
            AppMode::Slides => {
                if let Some(id) = self.selected_shape {
                    let cur = self
                        .deck
                        .slide()
                        .and_then(|sl| sl.shapes.iter().find(|sh| sh.id == id))
                        .map(|sh| sh.text.clone())
                        .unwrap_or_default();
                    self.deck.set_shape_text(id, format!("{cur}{s}"));
                } else {
                    self.status = "Click a shape to edit its text.".into();
                }
            }
        }
    }

    pub fn backspace(&mut self) {
        if self.lint_report.is_some()
            || self.dv_picker.is_some()
            || self.info_panel.is_some()
            || self.rules_panel.is_some()
            || self.chart_panel.is_some()
            || self.merge_panel.is_some()
            || self.tracked_panel.is_some()
            || self.whatif_panel.is_some()
            || self.inspector_panel.is_some()
            || self.links_panel.is_some()
            || self.bibliography_panel.is_some()
            || self.pdf_options_panel.is_some()
            || self.figures_panel.is_some()
            || self.autocorrect_panel.is_some()
            || self.readability_panel.is_some()
            || self.subtotals_panel.is_some()
            || self.defined_names_panel.is_some()
            || self.consolidation_panel.is_some()
            || self.handouts_panel.is_some()
            || self.slide_master_panel.is_some()
            || self.print_titles_panel.is_some()
            || self.theme_variants_panel.is_some()
            || self.cf_manager_panel.is_some()
            || self.cross_refs_panel.is_some()
            || self.slide_animation_panel.is_some()
            || self.slide_transitions_panel.is_some()
            || self.writer_sections_panel.is_some()
            || self.footnote_manager_panel.is_some()
            || self.doc_properties_panel.is_some()
            || self.presenter_view_panel.is_some()
            || self.data_connections_panel.is_some()
            || self.dv_manager_panel.is_some()
            || self.master_document_panel.is_some()
            || self.custom_shows_panel.is_some()
            || self.sparklines_panel.is_some()
            || self.array_formulas_panel.is_some()
            || self.equations_panel.is_some()
            || self.text_boxes_panel.is_some()
            || self.solver_panel.is_some()
        {
            return;
        }
        if let Some(buf) = &mut self.open_prompt {
            buf.pop();
            return;
        }
        if let Some(buf) = &mut self.find_prompt {
            buf.pop();
            self.find_cursor = 0;
            return;
        }
        if let Some((needle, replacement, editing)) = &mut self.replace_prompt {
            if *editing {
                replacement.pop();
            } else {
                needle.pop();
            }
            return;
        }
        if let Some((_, _, buf)) = &mut self.cf_prompt {
            buf.pop();
            return;
        }
        if let Some((_, _, buf)) = &mut self.dv_prompt {
            buf.pop();
            return;
        }
        if let Some((_, _, buf)) = &mut self.pivot_prompt {
            buf.pop();
            return;
        }
        if let Some((_, buf)) = &mut self.filter_prompt {
            buf.pop();
            return;
        }
        if self.mode == AppMode::Slides && self.notes_focus {
            let cur = self.deck.current;
            let mut notes = self
                .deck
                .slide()
                .map(|sl| sl.notes.clone())
                .unwrap_or_default();
            if notes.pop().is_some() && self.deck.set_notes(cur, notes) {
                self.dirty = true;
            }
            return;
        }
        self.dirty = true;
        match self.mode {
            AppMode::Writer => {
                let block = self
                    .writer_block
                    .min(self.doc.blocks.len().saturating_sub(1));
                let len = self.doc.para(block).map(|p| p.char_len()).unwrap_or(0);
                if len > 0 {
                    self.doc.checkpoint();
                    if let Some(p) = self.doc.para_mut(block) {
                        p.delete_range(len - 1, len);
                    }
                }
            }
            AppMode::Sheets => {
                if let Some(edit) = &mut self.sheet_edit {
                    edit.pop();
                } else {
                    self.sheet_edit = Some(String::new());
                }
            }
            AppMode::Slides => {
                if let Some(id) = self.selected_shape {
                    let cur = self
                        .deck
                        .slide()
                        .and_then(|sl| sl.shapes.iter().find(|sh| sh.id == id))
                        .map(|sh| sh.text.clone())
                        .unwrap_or_default();
                    let mut chars: Vec<char> = cur.chars().collect();
                    chars.pop();
                    self.deck
                        .set_shape_text(id, chars.into_iter().collect::<String>());
                }
            }
        }
    }

    pub fn enter(&mut self) {
        if self.rules_panel.is_some() {
            self.delete_selected_rule();
            return;
        }
        if self.dv_picker.is_some() {
            self.confirm_dv_picker(None);
            return;
        }
        if self.lint_report.is_some() || self.info_panel.is_some() {
            return;
        }
        if self.open_prompt.is_some() {
            self.confirm_open();
            return;
        }
        if self.find_prompt.is_some() {
            self.confirm_find();
            return;
        }
        if self.replace_prompt.is_some() {
            self.confirm_replace();
            return;
        }
        if self.cf_prompt.is_some() {
            self.confirm_conditional();
            return;
        }
        if self.dv_prompt.is_some() {
            self.confirm_validate();
            return;
        }
        if self.pivot_prompt.is_some() {
            self.confirm_pivot();
            return;
        }
        if self.filter_prompt.is_some() {
            self.confirm_filter();
            return;
        }
        if self.presenting {
            self.present_step(true);
            return;
        }
        if self.mode == AppMode::Slides && self.notes_focus {
            let cur = self.deck.current;
            let notes = self
                .deck
                .slide()
                .map(|sl| sl.notes.clone())
                .unwrap_or_default();
            if self.deck.set_notes(cur, format!("{notes}\n")) {
                self.dirty = true;
            }
            return;
        }
        if self.mode != AppMode::Slides {
            self.dirty = true;
        }
        match self.mode {
            AppMode::Writer => {
                let block = self
                    .writer_block
                    .min(self.doc.blocks.len().saturating_sub(1));
                let at = self.doc.para(block).map(|p| p.char_len()).unwrap_or(0);
                if self.doc.split_para(block, at) {
                    self.writer_block = block + 1;
                }
            }
            AppMode::Sheets => {
                if let Some(edit) = self.sheet_edit.take() {
                    let sel = self.sheet.selected;
                    // Data validation (Leap-22): a Stop rule
                    // rejects the entry and keeps the edit up;
                    // Warning/Information accept with the
                    // message in the status line.
                    match self.sheet.dv_check_input(sel, &edit) {
                        Some(v) if v.style == crate::sheet::DvErrorStyle::Stop => {
                            self.sheet_edit = Some(edit);
                            self.status =
                                format!("Entry rejected at {}: {}", sel.name(), v.message);
                            return;
                        }
                        Some(v) => {
                            self.sheet.set(sel, edit);
                            self.recalc_workbook_ui();
                            self.status = format!(
                                "{} = {} (validation {}: {})",
                                sel.name(),
                                self.sheet.display(sel),
                                v.style.token(),
                                v.message
                            );
                        }
                        None => {
                            self.sheet.set(sel, edit);
                            self.recalc_workbook_ui();
                            self.status = format!("{} = {}", sel.name(), self.sheet.display(sel));
                        }
                    }
                }
                self.sheet_anchor = None;
                self.sheet.selected.row = (self.sheet.selected.row + 1).min(999);
            }
            AppMode::Slides => {
                let next = (self.deck.current + 1).min(self.deck.slides.len().saturating_sub(1));
                self.deck.current = next;
            }
        }
    }

    pub fn move_selection(&mut self, dx: i32, dy: i32) {
        if self.rules_panel.is_some() {
            if dy != 0 {
                self.rules_move(dy);
            }
            return;
        }
        if self.dv_picker.is_some() {
            if dy != 0 {
                self.dv_picker_move(dy);
            }
            return;
        }
        if self.presenting {
            self.present_step(dx + dy > 0);
            return;
        }
        match self.mode {
            AppMode::Sheets => {
                self.sheet_edit = None;
                self.sheet_anchor = None;
                self.sheet.selected.col = (self.sheet.selected.col as i32 + dx).clamp(0, 51) as u32;
                self.sheet.selected.row =
                    (self.sheet.selected.row as i32 + dy).clamp(0, 999) as u32;
                let sel = self.sheet.selected;
                self.status = format!("{}  {}", sel.name(), self.sheet.display(sel));
            }
            AppMode::Slides => {
                let cur = self.deck.current as i32 + dy + dx;
                self.deck.current =
                    cur.clamp(0, self.deck.slides.len().saturating_sub(1) as i32) as usize;
            }
            AppMode::Writer => {
                let cur = self.writer_block as i32 + dy;
                self.writer_block =
                    cur.clamp(0, self.doc.blocks.len().saturating_sub(1) as i32) as usize;
            }
        }
    }

    /// Delete key: clear the cell / delete the shape. In Writer
    /// it removes the last character of the current paragraph
    /// (append-oriented editing; there is no caret selection yet).
    pub fn delete_key(&mut self) {
        if self.rules_panel.is_some() {
            self.delete_selected_rule();
            return;
        }
        match self.mode {
            AppMode::Sheets => self.action("clear-cell"),
            AppMode::Slides => {
                if self.notes_focus {
                    self.backspace();
                } else {
                    self.action("delete-shape");
                }
            }
            AppMode::Writer => self.backspace(),
        }
    }

    /// Home/End: first/last block, column, or slide.
    pub fn home_end(&mut self, end: bool) {
        match self.mode {
            AppMode::Writer => {
                self.writer_block = if end {
                    self.doc.blocks.len().saturating_sub(1)
                } else {
                    0
                };
            }
            AppMode::Sheets => {
                self.sheet_edit = None;
                self.sheet_anchor = None;
                if end {
                    if let Some((max_col, _)) = self.sheet.used_range() {
                        self.sheet.selected.col = max_col;
                    }
                } else {
                    self.sheet.selected.col = 0;
                }
                let sel = self.sheet.selected;
                self.status = format!("{}  {}", sel.name(), self.sheet.display(sel));
            }
            AppMode::Slides => {
                self.deck.current = if end {
                    self.deck.slides.len().saturating_sub(1)
                } else {
                    0
                };
                self.selected_shape = None;
                self.notes_focus = false;
            }
        }
    }

    /// Serialised current surface for Ctrl+S. An imported file
    /// saves beside its own stem with the Crabby extension
    /// (`launch-brief.docx` -> `launch-brief.crabdoc`); the
    /// Office source itself is never overwritten.
    pub fn save_payload(&self) -> (String, String) {
        let stem = self
            .source_name
            .as_deref()
            .and_then(|n| n.rsplit_once('.').map(|(s, _)| s))
            .map(|s| {
                s.chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty());
        match self.mode {
            AppMode::Writer => (
                format!(
                    "{}.crabdoc",
                    stem.as_deref().unwrap_or("harbor-launch-brief")
                ),
                self.doc.to_own_format(),
            ),
            AppMode::Sheets => {
                let stem = stem.as_deref().unwrap_or("harbor-budget");
                if self.extra_sheets.is_empty() {
                    (format!("{stem}.crabsheet"), self.sheet.to_own_format())
                } else {
                    let (sheets, active) = self.ordered_sheets();
                    (
                        format!("{stem}.crabworkbook"),
                        Sheet::workbook_to_own_format(&sheets, active),
                    )
                }
            }
            AppMode::Slides => (
                format!(
                    "{}.crabdeck",
                    stem.as_deref().unwrap_or("crabby-office-launch")
                ),
                self.deck.to_own_format(),
            ),
        }
    }
}

// ---------------- shared drawing helpers ----------------

fn hex(v: u32) -> Color {
    Color::from_argb_u32(0xff00_0000 | v)
}

fn ink_on(fill: u32, pal: &Pal) -> Color {
    let c = hex(fill);
    if c.luminance() > 0.55 {
        hex(0x17263a)
    } else if c.luminance() < 0.08 {
        Color::WHITE
    } else {
        pal.ink
    }
}

struct RibbonBtn {
    id: &'static str,
    label: &'static str,
    glyph: &'static str,
}

struct RibbonGroup {
    label: &'static str,
    buttons: Vec<RibbonBtn>,
}

const fn b(id: &'static str, label: &'static str, glyph: &'static str) -> RibbonBtn {
    RibbonBtn { id, label, glyph }
}

fn ribbon_groups(mode: AppMode, tab: usize) -> Vec<RibbonGroup> {
    // Tab 0 File, 1 Home, 2 Insert, 3 Layout/Formulas, 4 Review/View.
    // Every button maps to a real action in `OfficeApp::action`
    // (File > Open is the in-window path prompt; Save writes
    // the Crabby format and Export writes .docx+.odt/.xlsx+.ods/.pptx+.odp+outline
    // to the working directory; no native file dialog yet.)
    match (mode, tab) {
        (_, 0) => vec![RibbonGroup {
            label: "File",
            buttons: vec![
                b("act:new", "New", "plus"),
                b("act:open", "Open", "open"),
                b("act:save", "Save", "save"),
                b("act:export", "Export", "export"),
                b("act:undo", "Undo", "undo"),
                b("act:redo", "Redo", "redo"),
            ],
        }],
        (AppMode::Writer, 1) => vec![
            RibbonGroup {
                label: "Clipboard",
                buttons: vec![b("act:undo", "Undo", "undo"), b("act:redo", "Redo", "redo")],
            },
            RibbonGroup {
                label: "Font",
                buttons: vec![
                    b("act:bold", "Bold", "B"),
                    b("act:italic", "Italic", "I"),
                    b("act:underline", "Underline", "U"),
                    b("act:strike", "Strike", "S"),
                ],
            },
            RibbonGroup {
                label: "Paragraph",
                buttons: vec![
                    b("act:bullet", "Bullets", "bullet"),
                    b("act:numbered", "Numbers", "numbered"),
                    b("act:align-left", "Left", "align-l"),
                    b("act:align-center", "Center", "align-c"),
                    b("act:align-right", "Right", "align-r"),
                ],
            },
            RibbonGroup {
                label: "Insert",
                buttons: vec![
                    b("act:table", "Table", "table"),
                    b("act:heading", "Heading", "heading"),
                    b("act:contents", "Contents", "contents"),
                    b("act:live-contents", "Live contents", "contents"),
                    b("act:figures-index", "Figures", "contents"),
                ],
            },
            RibbonGroup {
                label: "Proofing",
                buttons: vec![
                    b("act:find", "Find", "find"),
                    b("act:replace", "Replace", "find"),
                    b("act:autocorrect", "Correct", "lint"),
                    b("act:readability", "Readability", "stats"),
                ],
            },
        ],
        (AppMode::Writer, _) => vec![
            RibbonGroup {
                label: "Insert",
                buttons: vec![
                    b("act:table", "Table", "table"),
                    b("act:heading", "Heading", "heading"),
                    b("act:cross-refs", "X-ref", "contents"),
                    b("act:writer-sections", "Sections", "contents"),
                    b("act:footnote-manager", "Notes", "contents"),
                    b("act:doc-properties", "Props", "contents"),
                    b("act:master-document", "Master doc", "contents"),
                    b("act:text-boxes", "Text boxes", "contents"),
                    b("act:equations", "Equations", "sum"),
                ],
            },
            RibbonGroup {
                label: "Lists",
                buttons: vec![
                    b("act:bullet", "Bullets", "bullet"),
                    b("act:numbered", "Numbers", "numbered"),
                ],
            },
            RibbonGroup {
                label: "Review",
                buttons: vec![
                    b("act:lint", "Lint", "lint"),
                    b("act:find", "Find", "find"),
                    b("act:replace", "Replace", "find"),
                    b("act:stats", "Stats", "stats"),
                    b("act:refresh-fields", "Refresh", "contents"),
                    b("act:print-pdf", "Print/PDF", "export"),
                    b("act:mail-merge", "Mail merge", "merge"),
                    b("act:tracked-changes", "Changes", "merge"),
                    b("act:inspector", "Inspector", "lint"),
                    b("act:external-links", "Links", "find"),
                    b("act:bibliography", "Citations", "contents"),
                    b("act:pdf-options", "PDF opts", "export"),
                    b("act:undo", "Undo", "undo"),
                ],
            },
        ],
        (AppMode::Sheets, 1) => vec![
            RibbonGroup {
                label: "Clipboard",
                buttons: vec![
                    b("act:copy-cells", "Copy", "copy"),
                    b("act:paste-cells", "Paste", "paste"),
                    b("act:fill-down", "Fill down", "down"),
                    b("act:fill-right", "Fill right", "right"),
                    b("act:undo", "Undo", "undo"),
                    b("act:redo", "Redo", "redo"),
                ],
            },
            RibbonGroup {
                label: "Font",
                buttons: vec![b("act:bold", "Bold", "B")],
            },
            RibbonGroup {
                label: "Number",
                buttons: vec![
                    b("act:currency", "Currency", "$"),
                    b("act:percent", "Percent", "%"),
                    b("act:thousands", "Thousands", ","),
                ],
            },
            RibbonGroup {
                label: "Cells",
                buttons: vec![
                    b("act:insert-row", "Insert row", "row"),
                    b("act:delete-row", "Delete row", "trash"),
                    b("act:delete-col", "Delete col", "trash"),
                    b("act:sort", "Sort", "sort"),
                    b("act:merge", "Merge", "merge"),
                    b("act:unmerge", "Unmerge", "unmerge"),
                ],
            },
            RibbonGroup {
                label: "Formulas",
                buttons: vec![
                    b("act:sum", "AutoSum", "sum"),
                    b("act:recalc", "Recalc", "recalc"),
                    b("act:print-titles", "Print titles", "contents"),
                ],
            },
        ],
        // Insert tab: shorter rows so the Leap-43 CF
        // manager button fits at 1280px without pushing
        // Data > Freeze off the Formulas/Data row.
        (AppMode::Sheets, 2) => vec![
            RibbonGroup {
                label: "Formulas",
                buttons: vec![
                    b("act:sum", "AutoSum", "sum"),
                    b("act:recalc", "Recalc", "recalc"),
                    b("act:subtotals", "Subtotals", "sum"),
                    b("act:defined-names", "Names", "contents"),
                    b("act:consolidation", "Consolidate", "merge"),
                    b("act:cf-manager", "CF mgr", "conditional"),
                    b("act:dv-manager", "DV mgr", "validate"),
                    b("act:data-connections", "Data conn", "merge"),
                    b("act:sparklines", "Sparklines", "chart"),
                    b("act:solver", "Solver", "chart"),
                    b("act:array-formulas", "Array fx", "sum"),
                ],
            },
            RibbonGroup {
                label: "Data",
                buttons: vec![
                    b("act:sort", "Sort", "sort"),
                    b("act:filter", "Filter", "filter"),
                    b("act:conditional", "Conditional", "conditional"),
                    b("act:validate", "Validate", "validate"),
                    b("act:pivot", "Pivot", "pivot"),
                    b("act:chart", "Chart", "chart"),
                    b("act:freeze", "Freeze", "freeze"),
                ],
            },
        ],
        (AppMode::Sheets, _) => vec![
            RibbonGroup {
                label: "Formulas",
                buttons: vec![
                    b("act:sum", "AutoSum", "sum"),
                    b("act:recalc", "Recalc", "recalc"),
                    b("act:subtotals", "Subtotals", "sum"),
                    b("act:defined-names", "Names", "contents"),
                    b("act:consolidation", "Consolidate", "merge"),
                ],
            },
            RibbonGroup {
                label: "Data",
                buttons: vec![
                    b("act:sort", "Sort", "sort"),
                    b("act:filter", "Filter", "filter"),
                    b("act:clear-filter", "Clear filter", "clear-filter"),
                    b("act:reanchor-filters", "Re-anchor", "reanchor"),
                    b("act:conditional", "Conditional", "conditional"),
                    b("act:clear-conditional", "Clear cond.", "clear-conditional"),
                    b("act:validate", "Validate", "validate"),
                    b("act:dv-pick", "Pick", "pick"),
                    b("act:pivot", "Pivot", "pivot"),
                    b("act:clear-validate", "Clear valid.", "clear-validate"),
                    b("act:rules", "Rules", "conditional"),
                    b("act:chart", "Chart", "chart"),
                    b("act:what-if", "What-if", "chart"),
                    b("act:freeze", "Freeze", "freeze"),
                    b("act:insert-row", "Insert row", "row"),
                    b("act:merge", "Merge", "merge"),
                    b("act:unmerge", "Unmerge", "unmerge"),
                ],
            },
            RibbonGroup {
                label: "Number",
                buttons: vec![
                    b("act:currency", "Currency", "$"),
                    b("act:percent", "Percent", "%"),
                ],
            },
            RibbonGroup {
                label: "Review",
                buttons: vec![b("act:lint", "Lint", "lint")],
            },
        ],
        (AppMode::Slides, 1) => vec![
            RibbonGroup {
                label: "Slides",
                buttons: vec![
                    b("act:new-slide", "New slide", "plus"),
                    b("act:duplicate", "Duplicate", "copy"),
                    b("act:delete-slide", "Delete", "trash"),
                    b("act:slide-master", "Master", "contents"),
                ],
            },
            RibbonGroup {
                label: "Shapes",
                buttons: vec![
                    b("act:rect", "Rounded", "rect"),
                    b("act:ellipse", "Ellipse", "ellipse"),
                    b("act:triangle", "Triangle", "triangle"),
                    b("act:textbox", "Text box", "text"),
                ],
            },
            RibbonGroup {
                label: "Arrange",
                buttons: vec![
                    b("act:forward", "Forward", "up"),
                    b("act:back", "Backward", "down"),
                    b("act:delete-shape", "Del shape", "trash"),
                    b("act:slide-earlier", "Earlier", "left"),
                    b("act:slide-later", "Later", "right"),
                ],
            },
            RibbonGroup {
                label: "Show",
                buttons: vec![
                    b("act:from-start", "From start", "play"),
                    b("act:present", "Present", "play"),
                    b("act:timing", "Timing", "timing"),
                    b("act:handouts", "Handouts", "contents"),
                    b("act:find", "Find", "find"),
                    b("act:replace", "Replace", "find"),
                    b("act:undo", "Undo", "undo"),
                ],
            },
        ],
        (AppMode::Slides, _) => vec![
            RibbonGroup {
                label: "Design",
                buttons: vec![
                    b("act:theme-variants", "Themes", "contents"),
                    b("act:slide-animation", "Animate", "timing"),
                    b("act:slide-transitions", "Transition", "timing"),
                    b("act:presenter-view", "Presenter", "play"),
                    b("act:custom-shows", "Custom shows", "play"),
                ],
            },
            RibbonGroup {
                label: "Insert",
                buttons: vec![
                    b("act:textbox", "Text box", "text"),
                    b("act:rect", "Rounded", "rect"),
                    b("act:ellipse", "Ellipse", "ellipse"),
                    b("act:triangle", "Triangle", "triangle"),
                ],
            },
            RibbonGroup {
                label: "Slides",
                buttons: vec![
                    b("act:new-slide", "New slide", "plus"),
                    b("act:duplicate", "Duplicate", "copy"),
                ],
            },
            RibbonGroup {
                label: "Arrange",
                buttons: vec![
                    b("act:forward", "Forward", "up"),
                    b("act:back", "Backward", "down"),
                ],
            },
            RibbonGroup {
                label: "Review",
                buttons: vec![
                    b("act:lint", "Lint", "lint"),
                    b("act:timing", "Timing", "timing"),
                    b("act:find", "Find", "find"),
                    b("act:replace", "Replace", "find"),
                ],
            },
        ],
    }
}

fn ribbon_tabs(mode: AppMode) -> [&'static str; 5] {
    match mode {
        AppMode::Writer => ["File", "Home", "Insert", "Layout", "Review"],
        AppMode::Sheets => ["File", "Home", "Insert", "Formulas", "Data"],
        AppMode::Slides => ["File", "Home", "Insert", "Design", "Show"],
    }
}

/// Small drawn glyph centred at (cx, cy) inside a ~22px box.
fn glyph(p: &mut Painter, text: &Text, kind: &str, cx: f32, cy: f32, ink: Color) {
    match kind {
        "B" | "I" | "U" | "S" | "$" | "%" | "," => {
            text.draw_center(p, kind, cx, cy + 6.0, 17.0, ink, true);
        }
        "undo" | "redo" => {
            let dir = if kind == "undo" { -1.0 } else { 1.0 };
            p.line(
                Point::new(cx - dir * 8.0, cy - 2.0),
                Point::new(cx + dir * 6.0, cy - 2.0),
                2.0,
                ink,
            );
            p.line(
                Point::new(cx + dir * 6.0, cy - 2.0),
                Point::new(cx + dir * 6.0, cy + 7.0),
                2.0,
                ink,
            );
            p.polygon(
                &[
                    Point::new(cx - dir * 11.0, cy - 2.0),
                    Point::new(cx - dir * 4.0, cy - 7.0),
                    Point::new(cx - dir * 4.0, cy + 3.0),
                ],
                ink,
            );
        }
        "open" => {
            p.polygon(
                &[
                    Point::new(cx - 11.0, cy - 6.0),
                    Point::new(cx - 4.0, cy - 6.0),
                    Point::new(cx - 1.5, cy - 3.0),
                    Point::new(cx + 11.0, cy - 3.0),
                    Point::new(cx + 11.0, cy + 8.0),
                    Point::new(cx - 11.0, cy + 8.0),
                ],
                ink.with_alpha(210),
            );
            p.line(
                Point::new(cx, cy + 5.0),
                Point::new(cx, cy - 4.0),
                2.2,
                CRAB,
            );
            p.polygon(
                &[
                    Point::new(cx, cy - 8.0),
                    Point::new(cx - 4.5, cy - 3.0),
                    Point::new(cx + 4.5, cy - 3.0),
                ],
                CRAB,
            );
        }
        "export" => {
            // Tray with an up arrow (drawn, not a glyph font).
            p.line(Point::new(cx, cy + 3.0), Point::new(cx, cy - 9.0), 2.2, ink);
            p.polygon(
                &[
                    Point::new(cx, cy - 12.0),
                    Point::new(cx - 5.0, cy - 5.0),
                    Point::new(cx + 5.0, cy - 5.0),
                ],
                ink,
            );
            p.line(
                Point::new(cx - 10.0, cy + 4.0),
                Point::new(cx - 10.0, cy + 10.0),
                2.2,
                ink,
            );
            p.line(
                Point::new(cx + 10.0, cy + 4.0),
                Point::new(cx + 10.0, cy + 10.0),
                2.2,
                ink,
            );
            p.line(
                Point::new(cx - 10.0, cy + 10.0),
                Point::new(cx + 10.0, cy + 10.0),
                2.2,
                ink,
            );
        }
        "save" => {
            p.border(Rect::new(cx - 9.0, cy - 10.0, 18.0, 20.0), 2.0, 1.8, ink);
            p.fill_rect(Rect::new(cx - 5.0, cy - 10.0, 10.0, 7.0), ink);
            p.border(Rect::new(cx - 6.0, cy + 2.0, 12.0, 8.0), 1.0, 1.4, ink);
        }
        "bullet" | "numbered" => {
            for i in 0..3 {
                let y = cy - 7.0 + i as f32 * 7.0;
                if kind == "bullet" {
                    p.circle(Point::new(cx - 8.0, y), 2.0, ink);
                } else {
                    text.draw_center(p, &format!("{}", i + 1), cx - 8.0, y + 3.5, 9.0, ink, true);
                }
                p.line(Point::new(cx - 3.0, y), Point::new(cx + 10.0, y), 2.0, ink);
            }
        }
        "align-l" | "align-c" | "align-r" => {
            for i in 0..4 {
                let y = cy - 8.0 + i as f32 * 5.5;
                let w = if i % 2 == 0 { 20.0 } else { 13.0 };
                let x = match kind {
                    "align-l" => cx - 10.0,
                    "align-r" => cx + 10.0 - w,
                    _ => cx - w / 2.0,
                };
                p.line(Point::new(x, y), Point::new(x + w, y), 2.0, ink);
            }
        }
        "table" => {
            let r = Rect::new(cx - 11.0, cy - 9.0, 22.0, 18.0);
            p.border(r, 2.0, 1.6, ink);
            p.fill_rect(Rect::new(r.x(), r.y(), 22.0, 6.0), ink.with_alpha(120));
            p.line(
                Point::new(cx - 3.5, cy - 9.0),
                Point::new(cx - 3.5, cy + 9.0),
                1.2,
                ink,
            );
            p.line(
                Point::new(cx + 3.5, cy - 9.0),
                Point::new(cx + 3.5, cy + 9.0),
                1.2,
                ink,
            );
            p.line(
                Point::new(cx - 11.0, cy + 3.0),
                Point::new(cx + 11.0, cy + 3.0),
                1.2,
                ink,
            );
        }
        "heading" => {
            text.draw_center(p, "H", cx, cy + 7.0, 19.0, ink, true);
            p.fill_rect(Rect::new(cx - 9.0, cy + 9.0, 18.0, 2.5), CRAB);
        }
        "find" => {
            p.circle_border(Point::new(cx - 2.0, cy - 2.0), 7.0, 2.0, ink);
            p.line(
                Point::new(cx + 3.0, cy + 3.0),
                Point::new(cx + 10.0, cy + 10.0),
                2.4,
                ink,
            );
        }
        "row" => {
            p.border(Rect::new(cx - 11.0, cy - 8.0, 22.0, 16.0), 2.0, 1.6, ink);
            p.line(
                Point::new(cx - 11.0, cy),
                Point::new(cx + 11.0, cy),
                1.4,
                ink,
            );
            p.line(
                Point::new(cx, cy - 4.0),
                Point::new(cx, cy + 4.0),
                2.0,
                CRAB,
            );
            p.line(
                Point::new(cx - 4.0, cy),
                Point::new(cx + 4.0, cy),
                2.0,
                CRAB,
            );
        }
        "sort" => {
            for (i, w) in [18.0, 13.0, 8.0].iter().enumerate() {
                let y = cy - 7.0 + i as f32 * 7.0;
                p.line(
                    Point::new(cx - 10.0, y),
                    Point::new(cx - 10.0 + w, y),
                    2.4,
                    ink,
                );
            }
            p.polygon(
                &[
                    Point::new(cx + 6.0, cy - 9.0),
                    Point::new(cx + 12.0, cy - 9.0),
                    Point::new(cx + 9.0, cy - 3.0),
                ],
                CRAB,
            );
        }
        "merge" | "unmerge" => {
            // Two-cell grid; merge fills the joined span, unmerge
            // shows the split lines again.
            let r = Rect::new(cx - 11.0, cy - 8.0, 22.0, 16.0);
            p.border(r, 2.0, 1.6, ink);
            if kind == "merge" {
                p.fill_rect(
                    Rect::new(cx - 8.0, cy - 3.0, 16.0, 6.0),
                    CRAB.with_alpha(200),
                );
                p.line(
                    Point::new(cx, cy - 8.0),
                    Point::new(cx, cy - 3.0),
                    1.2,
                    ink.with_alpha(120),
                );
                p.line(
                    Point::new(cx, cy + 3.0),
                    Point::new(cx, cy + 8.0),
                    1.2,
                    ink.with_alpha(120),
                );
            } else {
                p.line(Point::new(cx, cy - 8.0), Point::new(cx, cy + 8.0), 1.6, ink);
                p.line(
                    Point::new(cx - 11.0, cy),
                    Point::new(cx + 11.0, cy),
                    1.2,
                    ink.with_alpha(140),
                );
            }
        }
        "filter" | "clear-filter" | "reanchor" => {
            // Funnel: wide top narrowing to a stem; clear adds
            // a crab-orange cross.
            p.polygon(
                &[
                    Point::new(cx - 10.0, cy - 9.0),
                    Point::new(cx + 10.0, cy - 9.0),
                    Point::new(cx + 3.0, cy - 1.0),
                    Point::new(cx + 3.0, cy + 9.0),
                    Point::new(cx - 3.0, cy + 9.0),
                    Point::new(cx - 3.0, cy - 1.0),
                ],
                ink,
            );
            if kind == "reanchor" {
                // Clock badge: re-anchor dynamic filters to today.
                p.circle(Point::new(cx + 8.0, cy + 7.0), 6.0, CRAB);
                p.line(
                    Point::new(cx + 8.0, cy + 7.0),
                    Point::new(cx + 8.0, cy + 3.5),
                    1.8,
                    Color::WHITE,
                );
                p.line(
                    Point::new(cx + 8.0, cy + 7.0),
                    Point::new(cx + 11.0, cy + 8.5),
                    1.8,
                    Color::WHITE,
                );
            }
            if kind == "clear-filter" {
                p.line(
                    Point::new(cx + 4.0, cy + 3.0),
                    Point::new(cx + 11.0, cy + 10.0),
                    2.2,
                    CRAB,
                );
                p.line(
                    Point::new(cx + 11.0, cy + 3.0),
                    Point::new(cx + 4.0, cy + 10.0),
                    2.2,
                    CRAB,
                );
            }
        }
        "freeze" => {
            // Grid with the frozen top row + left column filled.
            let r = Rect::new(cx - 11.0, cy - 9.0, 22.0, 18.0);
            p.border(r, 2.0, 1.6, ink);
            p.fill_rect(Rect::new(r.x(), r.y(), 22.0, 6.0), CRAB.with_alpha(200));
            p.fill_rect(Rect::new(r.x(), r.y(), 7.0, 18.0), CRAB.with_alpha(200));
            p.line(
                Point::new(cx + 3.5, cy - 3.0),
                Point::new(cx + 3.5, cy + 9.0),
                1.2,
                ink.with_alpha(140),
            );
            p.line(
                Point::new(cx - 4.0, cy + 3.0),
                Point::new(cx + 11.0, cy + 3.0),
                1.2,
                ink.with_alpha(140),
            );
        }
        "sum" => {
            text.draw_center(p, "fx", cx, cy + 6.0, 16.0, ink, true);
        }
        "recalc" => {
            p.circle_border(Point::new(cx, cy), 8.0, 2.0, ink);
            p.polygon(
                &[
                    Point::new(cx + 8.0, cy - 8.0),
                    Point::new(cx + 12.0, cy - 2.0),
                    Point::new(cx + 3.0, cy - 3.0),
                ],
                ink,
            );
        }
        "plus" => {
            p.border(Rect::new(cx - 11.0, cy - 8.0, 22.0, 16.0), 2.0, 1.6, ink);
            p.line(
                Point::new(cx, cy - 5.0),
                Point::new(cx, cy + 5.0),
                2.2,
                CRAB,
            );
            p.line(
                Point::new(cx - 5.0, cy),
                Point::new(cx + 5.0, cy),
                2.2,
                CRAB,
            );
        }
        "copy" => {
            p.border(
                Rect::new(cx - 9.0, cy - 6.0, 15.0, 15.0),
                2.0,
                1.6,
                ink.with_alpha(150),
            );
            p.border(Rect::new(cx - 5.0, cy - 10.0, 15.0, 15.0), 2.0, 1.8, ink);
        }
        "paste" => {
            // Clipboard: board, clip and pasted lines.
            p.border(Rect::new(cx - 9.0, cy - 11.0, 18.0, 22.0), 2.0, 1.6, ink);
            p.fill_rect(Rect::new(cx - 4.0, cy - 13.0, 8.0, 5.0), CRAB);
            for i in 0..3 {
                let y = cy - 3.0 + i as f32 * 5.0;
                p.line(
                    Point::new(cx - 5.0, y),
                    Point::new(cx + 5.0, y),
                    1.8,
                    ink.with_alpha(170),
                );
            }
        }
        "trash" => {
            p.line(
                Point::new(cx - 9.0, cy - 7.0),
                Point::new(cx + 9.0, cy - 7.0),
                2.2,
                ink,
            );
            p.border(Rect::new(cx - 7.0, cy - 7.0, 14.0, 17.0), 2.0, 1.6, ink);
            p.line(
                Point::new(cx - 3.0, cy - 10.0),
                Point::new(cx + 3.0, cy - 10.0),
                2.2,
                ink,
            );
        }
        "rect" => {
            p.rounded_rect(
                Rect::new(cx - 11.0, cy - 8.0, 22.0, 16.0),
                4.0,
                ink.with_alpha(200),
            );
        }
        "ellipse" => {
            ellipse(
                p,
                Rect::new(cx - 11.0, cy - 8.0, 22.0, 16.0),
                ink.with_alpha(200),
            );
        }
        "triangle" => {
            p.polygon(
                &[
                    Point::new(cx, cy - 10.0),
                    Point::new(cx + 11.0, cy + 9.0),
                    Point::new(cx - 11.0, cy + 9.0),
                ],
                ink.with_alpha(200),
            );
        }
        "text" => {
            p.border(
                Rect::new(cx - 11.0, cy - 9.0, 22.0, 18.0),
                2.0,
                1.4,
                ink.with_alpha(150),
            );
            text.draw_center(p, "T", cx, cy + 6.0, 16.0, ink, true);
        }
        "up" | "down" => {
            let dir = if kind == "up" { -1.0 } else { 1.0 };
            p.border(
                Rect::new(cx - 10.0, cy - dir * 2.0 - 4.0, 20.0, 9.0),
                2.0,
                1.5,
                ink.with_alpha(140),
            );
            p.polygon(
                &[
                    Point::new(cx, cy + dir * 10.0),
                    Point::new(cx - 6.0, cy + dir * 2.0),
                    Point::new(cx + 6.0, cy + dir * 2.0),
                ],
                CRAB,
            );
        }
        "left" | "right" => {
            let dir = if kind == "left" { -1.0 } else { 1.0 };
            p.border(
                Rect::new(cx - dir * 2.0 - 4.0, cy - 10.0, 9.0, 20.0),
                2.0,
                1.5,
                ink.with_alpha(140),
            );
            p.polygon(
                &[
                    Point::new(cx + dir * 10.0, cy),
                    Point::new(cx + dir * 2.0, cy - 6.0),
                    Point::new(cx + dir * 2.0, cy + 6.0),
                ],
                CRAB,
            );
        }
        "play" => {
            p.polygon(
                &[
                    Point::new(cx - 6.0, cy - 10.0),
                    Point::new(cx + 10.0, cy),
                    Point::new(cx - 6.0, cy + 10.0),
                ],
                CRAB,
            );
        }
        "lint" => {
            // Checklist: three ruled lines with a check mark.
            for i in 0..3 {
                let y = cy - 7.0 + i as f32 * 7.0;
                p.line(Point::new(cx - 2.0, y), Point::new(cx + 10.0, y), 2.0, ink);
            }
            p.line(
                Point::new(cx - 10.0, cy),
                Point::new(cx - 6.0, cy + 4.0),
                2.2,
                CRAB,
            );
            p.line(
                Point::new(cx - 6.0, cy + 4.0),
                Point::new(cx - 1.0, cy - 6.0),
                2.2,
                CRAB,
            );
        }
        "pick" | "validate" => {
            // List box with a chevron (pick) / check (validate).
            p.border(Rect::new(cx - 11.0, cy - 9.0, 22.0, 18.0), 3.0, 1.6, ink);
            if kind == "pick" {
                p.line(
                    Point::new(cx - 5.0, cy - 2.0),
                    Point::new(cx, cy + 3.0),
                    2.2,
                    CRAB,
                );
                p.line(
                    Point::new(cx, cy + 3.0),
                    Point::new(cx + 5.0, cy - 2.0),
                    2.2,
                    CRAB,
                );
            } else {
                p.line(
                    Point::new(cx - 6.0, cy),
                    Point::new(cx - 2.0, cy + 4.0),
                    2.2,
                    CRAB,
                );
                p.line(
                    Point::new(cx - 2.0, cy + 4.0),
                    Point::new(cx + 6.0, cy - 5.0),
                    2.2,
                    CRAB,
                );
            }
        }
        "contents" => {
            // Heading lines with dotted leaders.
            for i in 0..3 {
                let y = cy - 7.0 + i as f32 * 7.0;
                let indent = if i == 1 { 3.0 } else { 0.0 };
                p.line(
                    Point::new(cx - 10.0 + indent, y),
                    Point::new(cx + 2.0, y),
                    2.2,
                    ink,
                );
                p.circle(Point::new(cx + 7.0, y), 1.4, ink);
                p.circle(Point::new(cx + 11.0, y), 1.4, ink);
            }
        }
        "stats" => {
            // Three bars of rising height.
            for (i, hgt) in [7.0, 12.0, 17.0].iter().enumerate() {
                p.fill_rect(
                    Rect::new(cx - 10.0 + i as f32 * 8.0, cy + 9.0 - hgt, 5.0, *hgt),
                    if i == 2 { CRAB } else { ink },
                );
            }
        }
        "chart" => {
            // Axes with bars and a rising trendline.
            p.line(
                Point::new(cx - 9.0, cy + 9.0),
                Point::new(cx + 10.0, cy + 9.0),
                1.8,
                ink,
            );
            p.line(
                Point::new(cx - 9.0, cy + 9.0),
                Point::new(cx - 9.0, cy - 9.0),
                1.8,
                ink,
            );
            for (i, hgt) in [6.0f32, 10.0, 14.0].iter().enumerate() {
                let x = cx - 5.0 + i as f32 * 6.0;
                p.fill_rect(Rect::new(x, cy + 9.0 - hgt, 4.0, *hgt), ink.with_alpha(140));
            }
            p.line(
                Point::new(cx - 6.0, cy + 2.0),
                Point::new(cx + 9.0, cy - 8.0),
                2.0,
                ink,
            );
        }
        "timing" => {
            // Clock face with hands.
            p.circle(Point::new(cx, cy), 10.0, ink.with_alpha(40));
            p.border(Rect::new(cx - 10.0, cy - 10.0, 20.0, 20.0), 10.0, 1.8, ink);
            p.line(Point::new(cx, cy), Point::new(cx, cy - 6.0), 2.0, ink);
            p.line(
                Point::new(cx, cy),
                Point::new(cx + 5.0, cy + 2.0),
                2.0,
                CRAB,
            );
        }
        "conditional" | "pivot" => {
            // Grid; conditional shades one cell, pivot shades
            // the header row and column.
            let r = Rect::new(cx - 11.0, cy - 9.0, 22.0, 18.0);
            p.border(r, 2.0, 1.6, ink);
            p.line(
                Point::new(cx - 3.5, cy - 9.0),
                Point::new(cx - 3.5, cy + 9.0),
                1.2,
                ink,
            );
            p.line(
                Point::new(cx + 3.5, cy - 9.0),
                Point::new(cx + 3.5, cy + 9.0),
                1.2,
                ink,
            );
            p.line(
                Point::new(cx - 11.0, cy - 3.0),
                Point::new(cx + 11.0, cy - 3.0),
                1.2,
                ink,
            );
            p.line(
                Point::new(cx - 11.0, cy + 3.0),
                Point::new(cx + 11.0, cy + 3.0),
                1.2,
                ink,
            );
            if kind == "conditional" {
                p.fill_rect(
                    Rect::new(cx - 3.5, cy - 3.0, 7.0, 6.0),
                    CRAB.with_alpha(200),
                );
            } else {
                p.fill_rect(
                    Rect::new(cx - 11.0, cy - 9.0, 22.0, 6.0),
                    ink.with_alpha(120),
                );
                p.fill_rect(
                    Rect::new(cx - 11.0, cy - 3.0, 7.5, 12.0),
                    CRAB.with_alpha(160),
                );
            }
        }
        "clear-conditional" | "clear-validate" => {
            p.line(
                Point::new(cx - 7.0, cy - 7.0),
                Point::new(cx + 7.0, cy + 7.0),
                2.2,
                ink,
            );
            p.line(
                Point::new(cx + 7.0, cy - 7.0),
                Point::new(cx - 7.0, cy + 7.0),
                2.2,
                CRAB,
            );
        }
        _ => {
            p.circle(Point::new(cx, cy), 5.0, ink);
        }
    }
}

fn ellipse(p: &mut Painter, r: Rect, fill: Color) {
    let (cx, cy) = (r.center().x, r.center().y);
    let (rx, ry) = (r.width() / 2.0, r.height() / 2.0);
    let pts: Vec<Point> = (0..36)
        .map(|i| {
            let a = i as f32 / 36.0 * std::f32::consts::TAU;
            Point::new(cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect();
    p.polygon(&pts, fill);
}

/// Ribbon: app switcher + tabs row, then grouped tool buttons.
/// Returns the y below the ribbon.
fn draw_ribbon(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    pal: &Pal,
    glass: bool,
) -> f32 {
    let top = chrome::title_h();
    let ribbon_h = 122.0;
    let panel = Rect::new(10.0, top + 8.0, w - 20.0, ribbon_h);
    chrome::card(p, panel, pal, glass);

    // App switcher (segmented, crab accent for the active app).
    let apps = [AppMode::Writer, AppMode::Sheets, AppMode::Slides];
    let mut x = panel.x() + 14.0;
    let tab_y = panel.y() + 10.0;
    for mode in apps {
        let bw = text.width(mode.name(), 13.0) + 34.0;
        let r = Rect::new(x, tab_y, bw, 32.0);
        let active = mode == app.mode;
        if active {
            p.rounded_rect_gradient(r, 9.0, pal.accent_top, pal.accent);
            p.border(r, 9.0, 1.0, Color::WHITE.with_alpha(70));
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 9.0, pal.hover);
        } else {
            p.rounded_rect(r, 9.0, pal.chip);
            p.border(r, 9.0, 1.0, pal.border);
        }
        // Tiny app mark: page / grid / slide.
        let (mx, my) = (r.x() + 15.0, r.center().y);
        let mark = if active { Color::WHITE } else { pal.muted };
        match mode {
            AppMode::Writer => {
                p.border(Rect::new(mx - 5.0, my - 7.0, 10.0, 14.0), 1.5, 1.5, mark);
                p.line(
                    Point::new(mx - 3.0, my - 2.0),
                    Point::new(mx + 3.0, my - 2.0),
                    1.3,
                    mark,
                );
                p.line(
                    Point::new(mx - 3.0, my + 2.0),
                    Point::new(mx + 3.0, my + 2.0),
                    1.3,
                    mark,
                );
            }
            AppMode::Sheets => {
                p.border(Rect::new(mx - 7.0, my - 6.0, 14.0, 12.0), 1.5, 1.5, mark);
                p.line(
                    Point::new(mx, my - 6.0),
                    Point::new(mx, my + 6.0),
                    1.2,
                    mark,
                );
                p.line(
                    Point::new(mx - 7.0, my),
                    Point::new(mx + 7.0, my),
                    1.2,
                    mark,
                );
            }
            AppMode::Slides => {
                p.border(Rect::new(mx - 8.0, my - 6.0, 16.0, 11.0), 1.5, 1.5, mark);
                p.polygon(
                    &[
                        Point::new(mx - 2.0, my - 3.0),
                        Point::new(mx + 3.0, my - 0.5),
                        Point::new(mx - 2.0, my + 2.0),
                    ],
                    mark,
                );
            }
        }
        text.draw(
            p,
            mode.name(),
            r.x() + 26.0,
            r.center().y + 4.5,
            13.0,
            if active { Color::WHITE } else { pal.ink },
        );
        app.hits.push_semantic(
            r,
            format!("app:{}", mode.name().to_lowercase()),
            HitMeta::button(format!("{} app", mode.name()))
                .role(ui::Role::Tab)
                .selected(active)
                .group("Office apps"),
        );
        x += bw + 8.0;
    }

    // Ribbon tabs.
    let tabs = ribbon_tabs(app.mode);
    let mut tx = x + 18.0;
    for (i, label) in tabs.iter().enumerate() {
        let label = app.locale.chrome(label);
        let bw = text.width(label, 13.0) + 26.0;
        let r = Rect::new(tx, tab_y + 2.0, bw, 28.0);
        if i == app.ribbon_tab {
            p.rounded_rect(r, 8.0, pal.accent_soft);
            p.rounded_rect(
                Rect::new(r.x() + 10.0, r.bottom() - 4.0, bw - 20.0, 3.0),
                1.5,
                CRAB,
            );
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 8.0, pal.hover);
        }
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 4.5,
            13.0,
            if i == app.ribbon_tab {
                pal.ink
            } else {
                pal.muted
            },
            i == app.ribbon_tab,
        );
        app.hits.push_semantic(
            r,
            format!("ribbon:{i}"),
            HitMeta::button(format!("{label} ribbon tab"))
                .role(ui::Role::Tab)
                .selected(i == app.ribbon_tab)
                .group("Ribbon"),
        );
        tx += bw + 4.0;
    }

    let badge = if app.demo {
        Some(app.locale.chrome("DEMO DATA"))
    } else if app.source_name.is_some() {
        Some(app.locale.chrome("READ-ONLY IMPORT"))
    } else {
        None
    };
    if let Some(label) = badge {
        let cw = text.width(label, 11.0) + 26.0;
        let r = Rect::new(panel.right() - cw - 14.0, tab_y + 5.0, cw, 22.0);
        p.rounded_rect(r, 11.0, CRAB.with_alpha(36));
        p.border(r, 11.0, 1.0, CRAB.with_alpha(150));
        p.circle(Point::new(r.x() + 11.0, r.center().y), 3.0, CRAB);
        text.draw(
            p,
            label,
            r.x() + 19.0,
            r.center().y + 4.0,
            11.0,
            if pal.paper.luminance() > 0.6 {
                pal.accent
            } else {
                CRAB
            },
        );
    }

    // Groups row.
    let groups = ribbon_groups(app.mode, app.ribbon_tab);
    let gy = panel.y() + 50.0;
    let mut gx = panel.x() + 14.0;
    for (gi, group) in groups.iter().enumerate() {
        let group_w = group.buttons.len() as f32 * 62.0;
        if gx > panel.right() - 12.0 {
            break;
        }
        // Partial groups still draw the buttons that fit:
        // dropping a whole group hid Data actions (Freeze)
        // once the Formulas group grew.
        for (bi, btn) in group.buttons.iter().enumerate() {
            let r = Rect::new(gx + bi as f32 * 62.0, gy, 58.0, 52.0);
            if r.right() > panel.right() - 12.0 {
                continue;
            }
            if r.contains(app.hover) {
                p.rounded_rect(r, 9.0, pal.hover);
                p.border(r, 9.0, 1.0, pal.border);
            }
            glyph(p, text, btn.glyph, r.center().x, r.y() + 17.0, pal.ink);
            let label = text.fit(app.locale.chrome(btn.label), 10.5, 56.0);
            text.draw_center(
                p,
                &label,
                r.center().x,
                r.y() + 43.0,
                10.5,
                pal.muted,
                false,
            );
            app.hits.push_semantic(
                r,
                btn.id,
                HitMeta::button(format!(
                    "{}: {}",
                    app.locale.chrome(group.label),
                    app.locale.chrome(btn.label)
                ))
                .group(app.locale.chrome(group.label).to_string()),
            );
        }
        text.draw_center(
            p,
            app.locale.chrome(group.label),
            gx + group_w / 2.0 - 2.0,
            panel.bottom() - 7.0,
            10.0,
            pal.faint,
            false,
        );
        gx += group_w + 6.0;
        if gi + 1 < groups.len() {
            p.fill_rect(Rect::new(gx - 4.0, gy + 4.0, 1.0, 52.0), pal.border);
            gx += 8.0;
        }
    }
    panel.bottom() + 10.0
}

// ---------------- Writer surface ----------------

fn wrap_runs(
    text: &Text,
    runs: &[crate::writer::Run],
    base_pt: f32,
    max_w: f32,
) -> Vec<Vec<(String, CharStyle)>> {
    // Tokenise into words (keeping trailing space), then greedy wrap.
    let mut tokens: Vec<(String, CharStyle)> = Vec::new();
    for run in runs {
        let mut cur = String::new();
        for ch in run.text.chars() {
            cur.push(ch);
            if ch == ' ' {
                tokens.push((std::mem::take(&mut cur), run.style));
            }
        }
        if !cur.is_empty() {
            tokens.push((cur, run.style));
        }
    }
    let size_of = |s: &CharStyle| {
        (if s.size_pt == 11.0 {
            base_pt
        } else {
            s.size_pt
        }) * 1.28
    };
    let mut lines: Vec<Vec<(String, CharStyle)>> = Vec::new();
    let mut line: Vec<(String, CharStyle)> = Vec::new();
    let mut line_w = 0.0f32;
    for (tok, style) in tokens {
        let w = text.width(&tok, size_of(&style));
        if line_w + w > max_w && !line.is_empty() {
            lines.push(std::mem::take(&mut line));
            let trimmed = tok.trim_start().to_string();
            let w2 = text.width(&trimmed, size_of(&style));
            line.push((trimmed, style));
            line_w = w2;
        } else {
            line.push((tok, style));
            line_w += w;
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

fn draw_writer(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    area: Rect,
    pal: &Pal,
    glass: bool,
) {
    let nav_w = 212.0;
    let insp_w = 238.0;
    let gap = 14.0;
    let page_x = area.x() + nav_w + gap;
    let page_w = area.width() - nav_w - insp_w - gap * 2.0;
    let insp_x = page_x + page_w + gap;

    // Document metrics mirroring the page layout below, so the
    // page count, thumbnails, scrollbar and scroll offset are
    // computed from the real document instead of illustrated.
    let margin0 = 54.0;
    let text_w0 = page_w - margin0 * 2.0;
    let page_h = area.height() - 34.0;
    let avail_h = (page_h - 126.0).max(80.0);
    let block_heights: Vec<f32> = app
        .doc
        .blocks
        .iter()
        .enumerate()
        .map(|(bi, block)| match block {
            Block::Para(para) => {
                let (base_pt, _) = para.style.defaults();
                let indent = match para.list {
                    ListKind::None => 0.0,
                    _ => 26.0 + para.level as f32 * 18.0,
                };
                let quote = if para.style == ParaStyle::Quote {
                    18.0
                } else {
                    0.0
                };
                let lines = wrap_runs(text, &para.runs, base_pt, text_w0 - indent - quote).len();
                let space_before = if bi > 0 {
                    match para.style {
                        ParaStyle::Heading1 => 16.0,
                        ParaStyle::Heading2 => 14.0,
                        ParaStyle::Heading3 => 11.0,
                        _ => 0.0,
                    }
                } else {
                    0.0
                };
                space_before
                    + lines as f32 * base_pt * 1.28 * 1.24
                    + para.space_after_pt * 0.55
                    + if para.style == ParaStyle::Title {
                        10.0
                    } else {
                        0.0
                    }
            }
            Block::Table(table) => table.rows() as f32 * 26.0 + 14.0,
        })
        .collect();
    let total_h: f32 = block_heights.iter().sum();
    // Leap-29: page count / current page / thumbnail jumps
    // come from the model pagination engine (the same layout
    // TOC page numbers use), not from window-height division.
    let pagination = app.doc.paginate(crate::writer::PageGeometry::default());
    let pages = pagination.page_count();
    let cur_block = app.writer_block.min(block_heights.len().saturating_sub(1));
    let cur_top: f32 = block_heights[..cur_block].iter().sum();
    let cur_bottom = cur_top + block_heights.get(cur_block).copied().unwrap_or(0.0);
    let current_page = pagination.page_of_block(cur_block).saturating_sub(1);
    // Scroll only enough to keep the current paragraph visible.
    let scroll_offset = if cur_bottom <= avail_h {
        0.0
    } else {
        (cur_bottom - avail_h).min((total_h - avail_h).max(0.0))
    };

    // Navigation pane.
    let nav = Rect::new(area.x(), area.y(), nav_w, area.height());
    chrome::card(p, nav, pal, glass);
    chrome::heading(
        text,
        p,
        app.locale.t("writer.navigation"),
        nav.x() + 16.0,
        nav.y() + 30.0,
        pal,
    );
    let mut ny = nav.y() + 52.0;
    for (block, style, title) in app.doc.headings() {
        let indent = match style {
            ParaStyle::Title => 0.0,
            ParaStyle::Heading1 => 8.0,
            ParaStyle::Heading2 => 18.0,
            _ => 28.0,
        };
        let r = Rect::new(nav.x() + 10.0, ny, nav_w - 20.0, 30.0);
        let selected = block == app.writer_block;
        chrome::list_row(p, r, pal, r.contains(app.hover), selected);
        let dot = if style == ParaStyle::Title {
            CRAB
        } else {
            pal.info
        };
        p.circle(Point::new(r.x() + 12.0 + indent, r.center().y), 3.0, dot);
        let label = text.fit(&title, 12.0, nav_w - 84.0 - indent);
        text.draw(
            p,
            &label,
            r.x() + 22.0 + indent,
            r.center().y + 4.0,
            12.0,
            pal.ink,
        );
        // Model-pagination page number for this heading.
        text.draw_right(
            p,
            &format!("{}", pagination.page_of_block(block)),
            r.right() - 10.0,
            r.center().y + 4.0,
            11.0,
            pal.muted,
            false,
        );
        app.hits.push_semantic(
            r,
            format!("nav:{block}"),
            HitMeta::button(app.locale.tf("writer.go_to", &[&title]))
                .role(ui::Role::ListItem)
                .selected(selected)
                .group(app.locale.t("writer.document_navigation")),
        );
        ny += 34.0;
        if ny > nav.bottom() - 150.0 {
            break;
        }
    }
    // Page thumbnails for the pages around the current one;
    // clicking jumps to that page's first block.
    let thumb_y = nav.bottom() - 138.0;
    text.draw_bold(
        p,
        &app.locale.tf("writer.pages", &[&pages.to_string()]),
        nav.x() + 16.0,
        thumb_y,
        12.0,
        pal.muted,
    );
    let first_page = current_page.min(pages.saturating_sub(2));
    for slot in 0..2usize {
        let page_no = first_page + slot;
        if page_no >= pages {
            break;
        }
        let r = Rect::new(
            nav.x() + 16.0 + slot as f32 * 92.0,
            thumb_y + 12.0,
            80.0,
            104.0,
        );
        let active = page_no == current_page;
        p.shadow(
            r,
            6.0,
            Point::new(0.0, 2.0),
            6.0,
            Color::BLACK.with_alpha(30),
        );
        p.rounded_rect(r, 6.0, pal.paper);
        p.border(
            r,
            6.0,
            if active { 1.8 } else { 1.0 },
            if active {
                CRAB
            } else if r.contains(app.hover) {
                pal.border_strong
            } else {
                pal.border
            },
        );
        // Mini lines from the actual blocks on this page.
        let mut acc = 0.0f32;
        let first_block = pagination.first_block_on_page(page_no + 1);
        let mut li = 0usize;
        for (bi, block) in app.doc.blocks.iter().enumerate() {
            let hgt = block_heights.get(bi).copied().unwrap_or(0.0);
            let _ = acc;
            if pagination
                .pages
                .get(page_no)
                .map(|spans| spans.iter().any(|span| span.block == bi))
                .unwrap_or(false)
            {
                if li < 7 {
                    let len = block.plain_text().chars().count();
                    let lw = (18.0 + (len % 40) as f32).min(58.0);
                    let col = if li == 0 {
                        CRAB.with_alpha(180)
                    } else {
                        pal.faint.with_alpha(140)
                    };
                    p.rounded_rect(
                        Rect::new(r.x() + 11.0, r.y() + 14.0 + li as f32 * 11.0, lw, 4.5),
                        2.0,
                        col,
                    );
                    li += 1;
                }
            }
            acc += hgt;
        }
        text.draw_center(
            p,
            &format!("{}", page_no + 1),
            r.center().x,
            r.bottom() - 7.0,
            10.5,
            pal.muted,
            active,
        );
        app.hits.push_semantic(
            r,
            format!("nav:{first_block}"),
            HitMeta::button(
                app.locale
                    .tf("writer.go_to_page", &[&(page_no + 1).to_string()]),
            )
            .role(ui::Role::ListItem)
            .selected(active)
            .group(app.locale.t("writer.pages_group")),
        );
    }

    // Ruler above the page.
    let ruler = Rect::new(page_x, area.y(), page_w, 24.0);
    p.rounded_rect(ruler, 7.0, if glass { pal.card } else { pal.chip });
    p.border(ruler, 7.0, 1.0, pal.border);
    let margin = 54.0;
    p.fill_rect(
        Rect::new(page_x + margin, ruler.y() + 4.0, page_w - margin * 2.0, 3.0),
        CRAB.with_alpha(90),
    );
    for i in 0..=((page_w / 48.0) as usize) {
        let x = page_x + i as f32 * 48.0;
        let tall = i % 2 == 0;
        p.line(
            Point::new(x, ruler.bottom() - if tall { 9.0 } else { 6.0 }),
            Point::new(x, ruler.bottom() - 2.0),
            1.0,
            pal.faint,
        );
        if tall && i > 0 {
            text.draw_center(
                p,
                &format!("{i}"),
                x,
                ruler.y() + 11.0,
                9.0,
                pal.faint,
                false,
            );
        }
    }
    // Margin markers.
    for mx in [page_x + margin, page_x + page_w - margin] {
        p.polygon(
            &[
                Point::new(mx - 5.0, ruler.y() + 3.0),
                Point::new(mx + 5.0, ruler.y() + 3.0),
                Point::new(mx, ruler.y() + 10.0),
            ],
            CRAB,
        );
    }

    // The page (opaque in every theme).
    let page = Rect::new(page_x, area.y() + 34.0, page_w, area.height() - 34.0);
    p.shadow(
        page,
        10.0,
        Point::new(0.0, 5.0),
        16.0,
        Color::BLACK.with_alpha(44),
    );
    p.rounded_rect(page, 10.0, pal.paper);
    p.border(page, 10.0, 1.0, pal.border);
    // Header/footer hints (the document's own title, not a
    // hard-coded demo string: imported files show their title).
    let header = text.fit(&app.doc.title, 10.5, page_w * 0.5);
    text.draw(
        p,
        &header,
        page.x() + margin,
        page.y() + 30.0,
        10.5,
        pal.faint,
    );
    text.draw_right(
        p,
        "Crabby Writer",
        page.right() - margin,
        page.y() + 30.0,
        10.5,
        pal.faint,
        false,
    );
    p.fill_rect(
        Rect::new(
            page.x() + margin,
            page.y() + 38.0,
            page_w - margin * 2.0,
            1.0,
        ),
        pal.border.with_alpha(160),
    );
    text.draw_center(
        p,
        &format!("Page {} of {}", current_page + 1, pages),
        page.center().x,
        page.bottom() - 16.0,
        10.5,
        pal.faint,
        false,
    );

    p.push_clip(Rect::new(
        page.x() + 4.0,
        page.y() + 44.0,
        page_w - 8.0,
        page.height() - 76.0,
    ));
    let text_x = page.x() + margin;
    let text_w = page_w - margin * 2.0;
    let mut y = page.y() + 76.0 - scroll_offset;
    let blocks = app.doc.blocks.clone();
    for (bi, block) in blocks.iter().enumerate() {
        if y > page.bottom() - 50.0 {
            break;
        }
        match block {
            Block::Para(para) => {
                // Space before headings: `y` is a baseline, so a
                // large heading drawn right after body text would
                // overlap the previous line without this.
                if bi > 0 {
                    y += match para.style {
                        ParaStyle::Heading1 => 16.0,
                        ParaStyle::Heading2 => 14.0,
                        ParaStyle::Heading3 => 11.0,
                        _ => 0.0,
                    };
                }
                let (base_pt, style_bold) = para.style.defaults();
                let indent = match para.list {
                    ListKind::None => 0.0,
                    _ => 26.0 + para.level as f32 * 18.0,
                };
                let quote_indent = if para.style == ParaStyle::Quote {
                    18.0
                } else {
                    0.0
                };
                let lines = wrap_runs(text, &para.runs, base_pt, text_w - indent - quote_indent);
                let line_h = base_pt * 1.28 * 1.24;
                if para.style == ParaStyle::Quote {
                    p.rounded_rect(
                        Rect::new(text_x + 2.0, y - base_pt, 4.0, lines.len() as f32 * line_h),
                        2.0,
                        CRAB,
                    );
                }
                let mut caret: Option<(f32, f32)> = None;
                for (li, line) in lines.iter().enumerate() {
                    let line_w: f32 = line
                        .iter()
                        .map(|(t, s)| {
                            text.width(
                                t,
                                (if s.size_pt == 11.0 {
                                    base_pt
                                } else {
                                    s.size_pt
                                }) * 1.28,
                            )
                        })
                        .sum();
                    let mut lx = text_x + indent + quote_indent;
                    match para.align {
                        Align::Center => lx = page.center().x - line_w / 2.0,
                        Align::Right => lx = text_x + text_w - line_w,
                        _ => {}
                    }
                    if li == 0 {
                        match para.list {
                            ListKind::Bullet => {
                                p.circle(
                                    Point::new(text_x + indent - 14.0, y - base_pt * 0.42),
                                    3.2,
                                    CRAB,
                                );
                            }
                            ListKind::Numbered => {
                                let n = app.doc.list_number(bi).unwrap_or(1);
                                text.draw_right(
                                    p,
                                    &format!("{n}."),
                                    text_x + indent - 8.0,
                                    y,
                                    base_pt * 1.28,
                                    pal.accent,
                                    true,
                                );
                            }
                            ListKind::None => {}
                        }
                    }
                    for (tok, style) in line {
                        let size = (if style.size_pt == 11.0 {
                            base_pt
                        } else {
                            style.size_pt
                        }) * 1.28;
                        let ink = match style.color {
                            Some(c) => hex(c),
                            None => {
                                if para.style == ParaStyle::Caption {
                                    pal.muted
                                } else if para.style == ParaStyle::Quote {
                                    pal.muted
                                } else {
                                    pal.ink
                                }
                            }
                        };
                        if style.bold || style_bold {
                            text.draw_bold(p, tok, lx, y, size, ink);
                        } else {
                            text.draw(p, tok, lx, y, size, ink);
                        }
                        let tw = text.width(tok, size);
                        if style.underline {
                            p.fill_rect(Rect::new(lx, y + 3.0, tw, 1.4), ink);
                        }
                        if style.strike {
                            p.fill_rect(Rect::new(lx, y - size * 0.32, tw, 1.4), ink);
                        }
                        lx += tw;
                    }
                    caret = Some((lx + 2.0, y));
                    y += line_h;
                }
                if bi == app.writer_block {
                    // Caret at the end of the current paragraph.
                    if let Some((cx, cy)) = caret {
                        p.fill_rect(
                            Rect::new(cx, cy - base_pt * 1.15, 2.0, base_pt * 1.28),
                            CRAB,
                        );
                    }
                }
                y += para.space_after_pt * 0.55;
                if para.style == ParaStyle::Title {
                    p.rounded_rect(Rect::new(text_x, y - 34.0, 92.0, 5.0), 2.5, CRAB);
                    y += 10.0;
                }
            }
            Block::Table(table) => {
                let cols = table.cols().max(1);
                let total_weight: f32 = table.col_weights.iter().sum::<f32>().max(0.01);
                let row_h = 26.0;
                for (r, row) in table.cells.iter().enumerate() {
                    let mut cx = text_x;
                    for (c, cell) in row.iter().enumerate() {
                        let weight = table.col_weights.get(c).copied().unwrap_or(1.0);
                        let cw = text_w * weight / total_weight;
                        let cell_r = Rect::new(cx, y, cw, row_h);
                        if r == 0 && table.header_row {
                            p.fill_rect(cell_r, pal.accent);
                        } else if r % 2 == 0 {
                            p.fill_rect(cell_r, pal.chip.with_alpha(if glass { 36 } else { 110 }));
                        } else {
                            p.fill_rect(cell_r, pal.paper);
                        }
                        p.border(cell_r, 0.0, 1.0, pal.border);
                        let ink = if r == 0 && table.header_row {
                            Color::WHITE
                        } else if cell == "Done" {
                            pal.good
                        } else if cell == "In review" {
                            pal.warn
                        } else {
                            pal.ink
                        };
                        if cell == "Done" || cell == "In review" {
                            p.circle(Point::new(cx + 13.0, y + row_h / 2.0), 3.2, ink);
                            text.draw(
                                p,
                                &text.fit(cell, 12.5, cw - 30.0),
                                cx + 22.0,
                                y + row_h / 2.0 + 4.5,
                                12.5,
                                ink,
                            );
                        } else {
                            text.draw(
                                p,
                                &text.fit(cell, 12.5, cw - 18.0),
                                cx + 10.0,
                                y + row_h / 2.0 + 4.5,
                                12.5,
                                ink,
                            );
                        }
                        let _ = cols;
                        cx += cw;
                    }
                    y += row_h;
                }
                y += 14.0;
            }
        }
    }
    p.pop_clip();
    chrome::draw_scrollbar(
        p,
        Rect::new(
            page.right() - 10.0,
            page.y() + 14.0,
            6.0,
            page.height() - 28.0,
        ),
        pal,
        if total_h > 0.0 {
            avail_h / total_h
        } else {
            1.0
        },
        if total_h > avail_h {
            scroll_offset / (total_h - avail_h)
        } else {
            0.0
        },
        true,
    );

    // Inspector: style gallery + document stats.
    let insp = Rect::new(insp_x, area.y(), insp_w, area.height());
    chrome::card(p, insp, pal, glass);
    chrome::heading(text, p, "Styles", insp.x() + 16.0, insp.y() + 30.0, pal);
    let mut sy = insp.y() + 46.0;
    let current_style = app.doc.para(app.writer_block).map(|p| p.style);
    for style in ParaStyle::ALL {
        let r = Rect::new(insp.x() + 12.0, sy, insp_w - 24.0, 40.0);
        if Some(style) == current_style {
            chrome::card_selected(p, r, pal, glass);
        } else {
            p.rounded_rect(
                r,
                10.0,
                if glass {
                    pal.card
                } else {
                    pal.chip.with_alpha(170)
                },
            );
            p.border(r, 10.0, 1.0, pal.border);
            if r.contains(app.hover) {
                p.rounded_rect(r, 10.0, pal.hover.with_alpha(140));
            }
        }
        let (pt, bold) = style.defaults();
        let sample_size = (pt * 1.05).clamp(11.0, 21.0);
        let sample = match style {
            ParaStyle::Title => "Title",
            ParaStyle::Heading1 => "Heading 1",
            ParaStyle::Heading2 => "Heading 2",
            ParaStyle::Heading3 => "Heading 3",
            ParaStyle::Quote => "Quote",
            ParaStyle::Caption => "Caption",
            ParaStyle::Normal => "Normal text",
        };
        if bold {
            text.draw_bold(p, sample, r.x() + 16.0, r.y() + 27.0, sample_size, pal.ink);
        } else {
            text.draw(p, sample, r.x() + 16.0, r.y() + 27.0, sample_size, pal.ink);
        }
        text.draw_right(
            p,
            &format!("{} pt", pt as i32),
            r.right() - 12.0,
            r.y() + 27.0,
            10.5,
            pal.faint,
            false,
        );
        app.hits.push_semantic(
            r,
            format!("style:{}", style.name()),
            HitMeta::button(format!("Apply {sample} style"))
                .selected(Some(style) == current_style)
                .group("Styles"),
        );
        sy += 47.0;
    }
    let stats_y = sy + 12.0;
    chrome::heading(text, p, "Document", insp.x() + 16.0, stats_y, pal);
    let stats = [
        ("Words", format!("{}", app.doc.word_count())),
        ("Characters", format!("{}", app.doc.char_count())),
        ("Blocks", format!("{}", app.doc.blocks.len())),
        ("Format", "Crabby .crabdoc".into()),
    ];
    let mut ty = stats_y + 18.0;
    for (label, value) in stats {
        text.draw(p, label, insp.x() + 16.0, ty + 12.0, 12.0, pal.muted);
        text.draw_right(
            p,
            &value,
            insp.right() - 16.0,
            ty + 12.0,
            12.0,
            pal.ink,
            true,
        );
        ty += 24.0;
    }
    let note = Rect::new(insp.x() + 12.0, ty + 6.0, insp_w - 24.0, 54.0);
    p.rounded_rect(
        note,
        10.0,
        pal.accent_soft.with_alpha(if glass { 90 } else { 190 }),
    );
    p.border(note, 10.0, 1.0, CRAB.with_alpha(110));
    for (i, line) in text
        .wrap(
            "Export writes .docx + .odt (Ctrl+E). Import is read-only.",
            11.5,
            insp_w - 48.0,
            3,
        )
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            note.x() + 14.0,
            note.y() + 22.0 + i as f32 * 16.0,
            11.5,
            pal.ink,
        );
    }
}

// ---------------- Sheets surface ----------------

/// Visible indices for one grid axis (Leap-17): the frozen
/// prefix `0..frozen` pinned first, then the scrollable
/// window starting at `first`, skipping hidden indices
/// (AutoFilter rows), `count` entries total. The scan is
/// bounded so a filter hiding a huge range cannot stall a
/// frame; a short axis simply renders fewer rows.
fn visible_axis(frozen: u32, first: u32, count: u32, hidden: impl Fn(u32) -> bool) -> Vec<u32> {
    let mut out: Vec<u32> = (0..frozen.min(count)).collect();
    let mut i = first.max(frozen);
    let cap = first.saturating_add(100_000);
    while (out.len() as u32) < count && i < cap {
        if !hidden(i) && !out.contains(&i) {
            out.push(i);
        }
        i += 1;
    }
    out
}

fn draw_sheets(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    area: Rect,
    pal: &Pal,
    glass: bool,
) {
    // Formula bar.
    let bar = Rect::new(area.x(), area.y(), area.width(), 42.0);
    chrome::card(p, bar, pal, glass);
    let sel = app.sheet.selected;
    let name_box = Rect::new(bar.x() + 12.0, bar.y() + 7.0, 74.0, 28.0);
    chrome::field_surface(p, name_box, pal, false);
    let name_label = match app.sheet_range() {
        Some((lo, hi)) => format!("{}:{}", lo.name(), hi.name()),
        None => sel.name(),
    };
    text.draw_center(
        p,
        &name_label,
        name_box.center().x,
        name_box.center().y + 4.5,
        if name_label.len() > 5 { 11.0 } else { 13.0 },
        pal.ink,
        true,
    );
    text.draw_bold(
        p,
        "fx",
        bar.x() + 104.0,
        bar.center().y + 6.0,
        16.0,
        pal.accent,
    );
    let field = Rect::new(bar.x() + 132.0, bar.y() + 7.0, bar.width() - 380.0, 28.0);
    chrome::field_surface(p, field, pal, app.sheet_edit.is_some());
    let shown = app
        .sheet_edit
        .clone()
        .unwrap_or_else(|| app.sheet.input(sel).to_string());
    let shown = if shown.is_empty() {
        "Type a value or =SUM(B2:B7)".to_string()
    } else {
        shown
    };
    let ink = if app.sheet.input(sel).is_empty() && app.sheet_edit.is_none() {
        pal.faint
    } else {
        pal.ink
    };
    text.draw(
        p,
        &text.fit(&shown, 13.5, field.width() - 20.0),
        field.x() + 12.0,
        field.center().y + 5.0,
        13.5,
        ink,
    );
    let precedents = app.sheet.precedents(sel);
    let right = if precedents.is_empty() {
        format!("= {}", app.sheet.display(sel))
    } else {
        format!("uses {}", precedents.join(", "))
    };
    text.draw_right(
        p,
        &text.fit(&right, 12.0, 220.0),
        bar.right() - 16.0,
        bar.center().y + 4.5,
        12.0,
        pal.muted,
        false,
    );

    let grid_y = area.y() + 54.0;
    let insp_w = 296.0;
    let grid_w = area.width() - insp_w - 14.0;
    let grid = Rect::new(area.x(), grid_y, grid_w, area.height() - 54.0);
    // Opaque grid surface.
    p.shadow(
        grid,
        12.0,
        Point::new(0.0, 3.0),
        10.0,
        Color::BLACK.with_alpha(30),
    );
    p.rounded_rect(grid, 12.0, pal.paper);
    p.border(grid, 12.0, 1.0, pal.border);

    let row_head_w = 46.0;
    let col_head_h = 30.0;
    let cols = 6u32;
    let rows = 15u32;
    // Viewport follows the selection so imported sheets wider or
    // taller than A1:F15 stay reachable by keyboard.
    let first_col = sel.col.saturating_sub(cols - 1).min(sel.col);
    let first_col = if sel.col < cols { 0 } else { first_col };
    let first_row = if sel.row < rows - 1 {
        0
    } else {
        sel.row - (rows - 2)
    };
    // Frozen panes pin the first columns/rows; AutoFilter
    // hidden rows leave the viewport entirely (Leap-17).
    let (freeze_cols, freeze_rows) = app.sheet.freeze;
    let vis_cols = visible_axis(freeze_cols, first_col, cols, |_| false);
    let vis_rows = visible_axis(freeze_rows, first_row, rows, |r| app.sheet.row_hidden(r));
    let avail_w = grid_w - row_head_w - 12.0;
    let raw_total: f32 = vis_cols.iter().map(|c| app.sheet.col_width(*c)).sum();
    let col_ws: Vec<f32> = vis_cols
        .iter()
        .map(|c| app.sheet.col_width(*c) / raw_total * avail_w)
        .collect();
    let row_h = ((grid.height() - col_head_h - 38.0) / rows as f32).max(24.0);

    // Corner + column headers.
    let corner = Rect::new(grid.x() + 6.0, grid.y() + 6.0, row_head_w, col_head_h);
    p.rounded_rect(corner, 6.0, pal.chip);
    p.polygon(
        &[
            Point::new(corner.right() - 14.0, corner.bottom() - 5.0),
            Point::new(corner.right() - 5.0, corner.bottom() - 5.0),
            Point::new(corner.right() - 5.0, corner.bottom() - 14.0),
        ],
        pal.faint,
    );
    let mut cx = grid.x() + 6.0 + row_head_w;
    let mut col_xs = Vec::new();
    for (c, col) in vis_cols.iter().enumerate() {
        let col = *col;
        let r = Rect::new(cx, grid.y() + 6.0, col_ws[c], col_head_h);
        let active = col == sel.col;
        p.fill_rect(r, if active { pal.accent_soft } else { pal.chip });
        p.border(r, 0.0, 1.0, pal.border);
        if active {
            p.fill_rect(Rect::new(r.x(), r.bottom() - 3.0, r.width(), 3.0), CRAB);
        }
        text.draw_center(
            p,
            &CellAddr::col_letters(col),
            r.center().x,
            r.center().y + 4.5,
            12.5,
            if active { pal.accent } else { pal.muted },
            active,
        );
        col_xs.push(cx);
        cx += col_ws[c];
    }

    // Rows.
    let mut row_ys: Vec<f32> = Vec::new();
    for (vis_row, row) in vis_rows.iter().enumerate() {
        let row = *row;
        let ry = grid.y() + 6.0 + col_head_h + vis_row as f32 * row_h;
        if ry + row_h > grid.bottom() - 34.0 {
            break;
        }
        row_ys.push(ry);
        let head = Rect::new(grid.x() + 6.0, ry, row_head_w, row_h);
        let active_row = row == sel.row;
        p.fill_rect(
            head,
            if active_row {
                pal.accent_soft
            } else {
                pal.chip
            },
        );
        p.border(head, 0.0, 1.0, pal.border);
        if active_row {
            p.fill_rect(
                Rect::new(head.right() - 3.0, head.y(), 3.0, head.height()),
                CRAB,
            );
        }
        text.draw_center(
            p,
            &format!("{}", row + 1),
            head.center().x,
            head.center().y + 4.5,
            12.0,
            if active_row { pal.accent } else { pal.muted },
            active_row,
        );

        for (vis_col, col) in vis_cols.iter().enumerate() {
            let col = *col;
            let addr = CellAddr::new(col, row);
            let r = Rect::new(col_xs[vis_col], ry, col_ws[vis_col], row_h);
            let merge = app.sheet.merge_at(addr);
            // Covered cells take the anchor's fill so the merged
            // span reads as one cell; borders/text are drawn in
            // the merge pass below.
            let fmt = match merge {
                Some((anchor, _)) => app.sheet.effective_format(anchor),
                None => app.sheet.effective_format(addr),
            };
            let value = app.sheet.value(addr);
            if let Some(fill) = fmt.fill {
                p.fill_rect(r, hex(fill));
            } else if row % 2 == 1 && merge.is_none() {
                p.fill_rect(r, pal.chip.with_alpha(48));
            }
            // Visual CF (Leap-21): data bar under the text,
            // icon glyph at the left edge. Bucket colour runs
            // red -> amber -> green; shape is down-triangle /
            // diamond / up-triangle by bucket position.
            let visual = match merge {
                Some((anchor, _)) => app.sheet.cf_visual(anchor),
                None => app.sheet.cf_visual(addr),
            };
            if merge.is_none() {
                if let Some((fraction, colour, _)) = visual.bar {
                    let bar_w = ((r.width() - 4.0) * fraction as f32).max(0.0);
                    if bar_w > 0.5 {
                        p.fill_rect(
                            Rect::new(r.x() + 2.0, r.y() + 3.0, bar_w, r.height() - 6.0),
                            hex(colour).with_alpha(150),
                        );
                    }
                }
                if let Some((_, index, count, _)) = &visual.icon {
                    let (index, count) = (*index, *count);
                    let t = if count > 1 {
                        index as f32 / (count - 1) as f32
                    } else {
                        1.0
                    };
                    let colour = if t < 0.5 {
                        hex(0xE0_3A_2E).lerp(hex(0xF2_B8_05), t * 2.0)
                    } else {
                        hex(0xF2_B8_05).lerp(hex(0x2E_9E_4F), (t - 0.5) * 2.0)
                    };
                    let cx = r.x() + 10.0;
                    let cy = r.center().y;
                    if t < 0.34 {
                        p.polygon(
                            &[
                                Point::new(cx - 5.0, cy - 4.0),
                                Point::new(cx + 5.0, cy - 4.0),
                                Point::new(cx, cy + 5.0),
                            ],
                            colour,
                        );
                    } else if t > 0.66 {
                        p.polygon(
                            &[
                                Point::new(cx - 5.0, cy + 4.0),
                                Point::new(cx + 5.0, cy + 4.0),
                                Point::new(cx, cy - 5.0),
                            ],
                            colour,
                        );
                    } else {
                        p.polygon(
                            &[
                                Point::new(cx, cy - 6.0),
                                Point::new(cx + 5.0, cy),
                                Point::new(cx, cy + 6.0),
                                Point::new(cx - 5.0, cy),
                            ],
                            colour,
                        );
                    }
                }
            }
            if merge.is_none() {
                p.border(r, 0.0, 1.0, pal.border.with_alpha(170));
            }
            if addr == sel && merge.is_none() && app.sheet_range().is_none() {
                p.border(r.inflate(-1.0), 3.0, 2.4, CRAB);
                p.fill_rect(Rect::new(r.right() - 6.0, r.bottom() - 6.0, 7.0, 7.0), CRAB);
                p.border(
                    Rect::new(r.right() - 6.0, r.bottom() - 6.0, 7.0, 7.0),
                    1.0,
                    1.0,
                    Color::WHITE,
                );
            }
            // Circle invalid data (Leap-22): a danger ring on
            // cells breaking a validation rule, in every theme
            // (pal.danger is theme-aware).
            let dv_violation = if merge.is_none() && !app.sheet.dv_rules.is_empty() {
                app.sheet.dv_violation(addr, None)
            } else {
                None
            };
            if dv_violation.is_some() {
                p.border(r.inflate(-2.0), 9.0, 1.8, pal.danger);
            }
            // Dynamic-array spill (Leap-25): landed spills get
            // an accent outline per cell so ghost values read
            // as one result; an obstructed anchor is danger.
            if merge.is_none() {
                if let Some(spill) = app.sheet.spill_at(addr) {
                    if spill.landed() {
                        p.border(r.inflate(-1.0), 2.0, 1.2, pal.accent.with_alpha(190));
                    } else if addr == spill.anchor {
                        p.border(r.inflate(-2.0), 3.0, 1.8, pal.danger);
                    }
                }
            }
            if merge.is_none() && app.sheet.is_formula(addr) {
                p.polygon(
                    &[
                        Point::new(r.right() - 8.0, r.y() + 2.0),
                        Point::new(r.right() - 2.0, r.y() + 2.0),
                        Point::new(r.right() - 2.0, r.y() + 8.0),
                    ],
                    pal.info.with_alpha(200),
                );
            }
            // AutoFilter dropdown marker on header cells
            // (Leap-17): filled crab when the column carries
            // a criterion, faint when it does not.
            if let Some(f) = &app.sheet.filter {
                if row == f.lo.row && col >= f.lo.col && col <= f.hi.col {
                    let active = f.criteria.contains_key(&col);
                    p.polygon(
                        &[
                            Point::new(r.right() - 16.0, r.y() + 6.0),
                            Point::new(r.right() - 6.0, r.y() + 6.0),
                            Point::new(r.right() - 11.0, r.y() + 13.0),
                        ],
                        if active { CRAB } else { pal.faint },
                    );
                }
            }
            let hide_value = visual.bar.is_some_and(|(_, _, show)| !show)
                || visual.icon.as_ref().is_some_and(|(_, _, _, show)| !show);
            let display = if merge.is_none() && !hide_value {
                app.sheet.display(addr)
            } else {
                String::new()
            };
            if !display.is_empty() {
                let ink = match fmt.ink {
                    Some(c) => hex(c),
                    None => match fmt.fill {
                        Some(fill) => ink_on(fill, pal),
                        None => match value {
                            CellValue::Error(_) => pal.danger,
                            CellValue::Bool(_) => pal.info,
                            _ => pal.ink,
                        },
                    },
                };
                let right_align = fmt.align_right || matches!(value, CellValue::Number(_));
                let fitted = text.fit(&display, 13.0, r.width() - 16.0);
                if right_align {
                    text.draw_right(
                        p,
                        &fitted,
                        r.right() - 9.0,
                        r.center().y + 4.5,
                        13.0,
                        ink,
                        fmt.bold,
                    );
                } else if fmt.bold {
                    text.draw_bold(p, &fitted, r.x() + 9.0, r.center().y + 4.5, 13.0, ink);
                } else {
                    text.draw(p, &fitted, r.x() + 9.0, r.center().y + 4.5, 13.0, ink);
                }
            }
            app.hits.push_semantic(
                r,
                format!("cell:{}", addr.name()),
                HitMeta::button(if let Some(spill) = app.sheet.spill_at(addr) {
                    format!(
                        "Cell {}, {}, {}",
                        addr.name(),
                        app.sheet.display(addr),
                        spill.summary()
                    )
                } else if let Some(v) = &dv_violation {
                    format!(
                        "Cell {}, {}, invalid: {}",
                        addr.name(),
                        app.sheet.display(addr),
                        v.message
                    )
                } else if visual.is_empty() {
                    if display.is_empty() {
                        format!("Cell {}, empty", addr.name())
                    } else {
                        format!("Cell {}, {display}", addr.name())
                    }
                } else {
                    format!(
                        "Cell {}, {}, {}",
                        addr.name(),
                        app.sheet.display(addr),
                        visual.label()
                    )
                })
                .role(ui::Role::ListItem)
                .selected(addr == app.sheet.selected)
                .group("Sheet grid"),
            );
        }
    }

    // Merge + range-selection pass: merged spans get one outer
    // border and the anchor's text across the whole span; the
    // Shift-selected range gets a translucent overlay + border.
    {
        let rect_for = |lo: CellAddr, hi: CellAddr| -> Option<Rect> {
            // Map through the visible axes so merges/selection
            // stay aligned with frozen panes and hidden rows.
            let col_idx: Vec<usize> = vis_cols
                .iter()
                .enumerate()
                .filter(|(_, c)| **c >= lo.col && **c <= hi.col)
                .map(|(i, _)| i)
                .collect();
            let row_idx: Vec<usize> = vis_rows
                .iter()
                .take(row_ys.len())
                .enumerate()
                .filter(|(_, r)| **r >= lo.row && **r <= hi.row)
                .map(|(i, _)| i)
                .collect();
            let (c0, c1) = (*col_idx.first()?, *col_idx.last()?);
            let (r0, r1) = (*row_idx.first()?, *row_idx.last()?);
            let x = col_xs[c0];
            let right = col_xs[c1] + col_ws[c1];
            let y = row_ys[r0];
            let bottom = row_ys[r1] + row_h;
            Some(Rect::new(x, y, right - x, bottom - y))
        };
        for (lo, hi) in app.sheet.merges.clone() {
            let Some(r) = rect_for(lo, hi) else { continue };
            p.border(r, 0.0, 1.0, pal.border.with_alpha(170));
            let fmt = app.sheet.effective_format(lo);
            let display = app.sheet.display(lo);
            if !display.is_empty() {
                let ink = match fmt.ink {
                    Some(c) => hex(c),
                    None => match fmt.fill {
                        Some(fill) => ink_on(fill, pal),
                        None => pal.ink,
                    },
                };
                let fitted = text.fit(&display, 13.0, r.width() - 16.0);
                if fmt.align_right || matches!(app.sheet.value(lo), CellValue::Number(_)) {
                    text.draw_right(
                        p,
                        &fitted,
                        r.right() - 9.0,
                        r.center().y + 4.5,
                        13.0,
                        ink,
                        fmt.bold,
                    );
                } else if fmt.bold {
                    text.draw_bold(p, &fitted, r.x() + 9.0, r.center().y + 4.5, 13.0, ink);
                } else {
                    text.draw(p, &fitted, r.x() + 9.0, r.center().y + 4.5, 13.0, ink);
                }
            }
            if app.sheet_range().is_none()
                && sel.col >= lo.col
                && sel.col <= hi.col
                && sel.row >= lo.row
                && sel.row <= hi.row
            {
                p.border(r.inflate(-1.0), 3.0, 2.4, CRAB);
                p.fill_rect(Rect::new(r.right() - 6.0, r.bottom() - 6.0, 7.0, 7.0), CRAB);
            }
        }
        if let Some((lo, hi)) = app.sheet_range() {
            if let Some(r) = rect_for(lo, hi) {
                p.fill_rect(r, pal.accent_soft.with_alpha(72));
                p.border(r.inflate(-1.0), 3.0, 2.4, CRAB);
                p.fill_rect(Rect::new(r.right() - 6.0, r.bottom() - 6.0, 7.0, 7.0), CRAB);
                p.border(
                    Rect::new(r.right() - 6.0, r.bottom() - 6.0, 7.0, 7.0),
                    1.0,
                    1.0,
                    Color::WHITE,
                );
            }
        }
    }

    // Freeze boundary lines (Leap-17): the pinned pane edge
    // reads as a solid accent rule, like Excel's frozen line.
    if freeze_cols > 0 {
        if let Some(i) = vis_cols.iter().position(|c| *c == freeze_cols - 1) {
            if i + 1 < vis_cols.len() {
                let x = col_xs[i] + col_ws[i];
                p.fill_rect(
                    Rect::new(x - 1.0, grid.y() + 6.0, 2.0, grid.height() - 44.0),
                    pal.accent,
                );
            }
        }
    }
    if freeze_rows > 0 {
        if let Some(i) = vis_rows.iter().position(|r| *r == freeze_rows - 1) {
            if i + 1 < row_ys.len() {
                let y = row_ys[i] + row_h;
                p.fill_rect(
                    Rect::new(grid.x() + 6.0, y - 1.0, grid.width() - 12.0, 2.0),
                    pal.accent,
                );
            }
        }
    }

    // Export hint at the grid's bottom right (sheet tabs proper
    // are drawn just below).
    text.draw_right(
        p,
        "Export .xlsx + .ods (all tabs)",
        grid.right() - 16.0,
        grid.bottom() - 16.0,
        11.0,
        pal.faint,
        false,
    );

    // Sheet tabs along the grid bottom (density-token height):
    // every imported worksheet is reachable and editable here.
    {
        let tab_h = crabby_suite_ui::density_metrics()
            .control_h
            .clamp(26.0, 32.0);
        let ty = grid.bottom() - tab_h - 4.0;
        let mut tx = grid.x() + 10.0;
        let mut tabs: Vec<(usize, String)> = app
            .extra_sheets
            .iter()
            .map(|(i, sh)| (*i, sh.name.clone()))
            .collect();
        tabs.push((app.sheet_index, app.sheet.name.clone()));
        tabs.sort_by_key(|(i, _)| *i);
        for (index, name) in tabs {
            let label = text.fit(&name, 12.0, 130.0);
            let tw = (text.width(&label, 12.0) + 28.0).min(158.0);
            if tx + tw > grid.right() - 46.0 {
                break;
            }
            let r = Rect::new(tx, ty, tw, tab_h);
            let active = index == app.sheet_index;
            p.rounded_rect(r, 8.0, if active { pal.accent_soft } else { pal.chip });
            p.border(
                r,
                8.0,
                if active { 1.6 } else { 1.0 },
                if active { CRAB } else { pal.border },
            );
            text.draw_center(
                p,
                &label,
                r.center().x,
                r.center().y + 4.5,
                12.0,
                if active { pal.ink } else { pal.muted },
                active,
            );
            app.hits.push_semantic(
                r,
                format!("sheet-tab:{index}"),
                HitMeta::button(format!("Sheet {name}"))
                    .role(ui::Role::Tab)
                    .selected(active)
                    .group("Worksheets"),
            );
            tx += tw + 6.0;
        }
        let add = Rect::new(tx, ty, 36.0, tab_h);
        p.rounded_rect(add, 8.0, pal.chip);
        p.border(add, 8.0, 1.0, pal.border);
        text.draw_center(
            p,
            "+",
            add.center().x,
            add.center().y + 5.0,
            16.0,
            pal.ink,
            true,
        );
        app.hits
            .push_semantic(add, "act:sheet-add", HitMeta::button("Add worksheet"));
    }

    // Inspector: chart + stats + functions.
    let insp = Rect::new(
        area.x() + grid_w + 14.0,
        grid_y,
        insp_w,
        area.height() - 54.0,
    );
    chrome::card(p, insp, pal, glass);
    chrome::heading(
        text,
        p,
        "Line totals",
        insp.x() + 16.0,
        insp.y() + 30.0,
        pal,
    );
    let values: Vec<(String, f64)> = (1..=6u32)
        .map(|r| {
            let label = app.sheet.display(CellAddr::new(0, r));
            let v = match app.sheet.value(CellAddr::new(3, r)) {
                CellValue::Number(n) => n,
                _ => 0.0,
            };
            (label, v)
        })
        .collect();
    let max_v = values.iter().map(|(_, v)| *v).fold(1.0f64, f64::max);
    let chart = Rect::new(insp.x() + 16.0, insp.y() + 48.0, insp_w - 32.0, 196.0);
    p.rounded_rect(chart, 10.0, pal.paper);
    p.border(chart, 10.0, 1.0, pal.border);
    for i in 1..4 {
        let gy = chart.y() + chart.height() * i as f32 / 4.0;
        p.fill_rect(
            Rect::new(chart.x() + 10.0, gy, chart.width() - 20.0, 1.0),
            pal.border.with_alpha(130),
        );
    }
    let bar_area_w = chart.width() - 24.0;
    let slot = bar_area_w / values.len().max(1) as f32;
    let bar_colors = [
        0xf06423u32,
        0x0e7c86,
        0x122a47,
        0xe8a33d,
        0x4cc38a,
        0x7a5af8,
    ];
    for (i, (label, v)) in values.iter().enumerate() {
        let bh = ((v / max_v) as f32 * (chart.height() - 64.0)).max(3.0);
        let bx = chart.x() + 12.0 + i as f32 * slot + slot * 0.18;
        let bw = slot * 0.64;
        let by = chart.bottom() - 34.0 - bh;
        p.rounded_rect_gradient(
            Rect::new(bx, by, bw, bh),
            4.0,
            hex(bar_colors[i % bar_colors.len()]).lerp(Color::WHITE, 0.22),
            hex(bar_colors[i % bar_colors.len()]),
        );
        let short: String = label.chars().take(4).collect();
        text.draw_center(
            p,
            &short,
            bx + bw / 2.0,
            chart.bottom() - 18.0,
            9.5,
            pal.muted,
            false,
        );
        text.draw_center(
            p,
            &format!("${:.0}", v),
            bx + bw / 2.0,
            by - 6.0,
            9.5,
            pal.muted,
            true,
        );
    }
    let (sum, count, avg) = app
        .sheet
        .range_stats(CellAddr::new(3, 1), CellAddr::new(3, 6));
    let stats_y = chart.bottom() + 34.0;
    chrome::heading(text, p, "Selection stats", insp.x() + 16.0, stats_y, pal);
    let stats = [
        ("Sum D2:D7", format!("${sum:.2}")),
        ("Count", format!("{count}")),
        (
            "Average",
            avg.map(|a| format!("${a:.2}"))
                .unwrap_or_else(|| "—".into()),
        ),
        (
            "Selected",
            format!("{} = {}", sel.name(), app.sheet.display(sel)),
        ),
    ];
    let mut ty = stats_y + 16.0;
    for (label, value) in stats {
        text.draw(p, label, insp.x() + 16.0, ty + 12.0, 12.0, pal.muted);
        text.draw_right(
            p,
            &text.fit(&value, 12.0, 150.0),
            insp.right() - 16.0,
            ty + 12.0,
            12.0,
            pal.ink,
            true,
        );
        ty += 25.0;
    }
    let fn_y = ty + 16.0;
    chrome::heading(text, p, "Functions", insp.x() + 16.0, fn_y, pal);
    let fns = [
        "SUM",
        "AVERAGE",
        "IF",
        "COUNTIF",
        "COUNTIFS",
        "SUMIFS",
        "VLOOKUP",
        "MEDIAN",
        "INDEX",
        "ROUND",
        "MAX",
        "SUMPRODUCT",
        "PERCENTILE.INC",
        "CORREL",
        "SLOPE",
        "STDEV.S",
        "SKEW",
        "PMT",
        "NPV",
        "IRR",
    ];
    let mut fx = insp.x() + 16.0;
    let mut fy = fn_y + 14.0;
    for name in fns {
        let w = text.width(name, 11.0) + 20.0;
        if fx + w > insp.right() - 14.0 {
            fx = insp.x() + 16.0;
            fy += 32.0;
        }
        let r = Rect::new(fx, fy, w, 24.0);
        p.rounded_rect(
            r,
            12.0,
            if r.contains(app.hover) {
                pal.hover
            } else {
                pal.chip
            },
        );
        p.border(r, 12.0, 1.0, pal.border);
        app.hits.push_semantic(
            r,
            format!("fn:{name}"),
            HitMeta::button(format!("Insert {name} function")).group("Functions"),
        );
        text.draw_center(
            p,
            name,
            r.center().x,
            r.center().y + 4.0,
            11.0,
            pal.ink,
            true,
        );
        fx += w + 7.0;
    }
    // Defined names (Leap-3): chips select the range, or
    // insert the name while a formula edit is in progress.
    let names_y = fy + 44.0;
    chrome::heading(
        text,
        p,
        app.locale.t("sheets.defined_names"),
        insp.x() + 16.0,
        names_y,
        pal,
    );
    let defined: Vec<(String, String)> = app
        .sheet
        .defined_names()
        .iter()
        .map(|n| (n.name.clone(), n.reference()))
        .collect();
    if defined.is_empty() {
        text.draw(
            p,
            &text.fit(app.locale.t("sheets.no_defined_names"), 11.0, insp_w - 32.0),
            insp.x() + 16.0,
            names_y + 22.0,
            11.0,
            pal.muted,
        );
    }
    let mut nx = insp.x() + 16.0;
    let mut ny = names_y + 14.0;
    for (name, reference) in defined.iter().take(12) {
        let label = format!("{name} {reference}");
        let w = text.width(&label, 11.0) + 20.0;
        if nx + w > insp.right() - 14.0 {
            nx = insp.x() + 16.0;
            ny += 32.0;
        }
        if ny + 24.0 > insp.bottom() - 8.0 {
            break;
        }
        let r = Rect::new(nx, ny, w, 24.0);
        p.rounded_rect(
            r,
            12.0,
            if r.contains(app.hover) {
                pal.hover
            } else {
                pal.chip
            },
        );
        p.border(r, 12.0, 1.0, pal.border);
        app.hits.push_semantic(
            r,
            format!("defined-name:{name}"),
            HitMeta::button(format!("Defined name {name} = {reference}")).group("Defined names"),
        );
        text.draw_center(
            p,
            &label,
            r.center().x,
            r.center().y + 4.0,
            11.0,
            pal.ink,
            true,
        );
        nx += w + 7.0;
    }
}

// ---------------- Slides surface ----------------

fn draw_shape(
    text: &Text,
    p: &mut Painter,
    shape: &Shape,
    origin: Point,
    scale: f32,
    pal: &Pal,
    mini: bool,
) {
    let r = Rect::new(
        origin.x + shape.x * scale,
        origin.y + shape.y * scale,
        shape.w * scale,
        shape.h * scale,
    );
    let fill = shape.fill.map(hex);
    match shape.kind {
        ShapeKind::Rect => {
            if let Some(f) = fill {
                p.fill_rect(r, f);
            }
        }
        ShapeKind::RoundedRect => {
            if let Some(f) = fill {
                p.rounded_rect_gradient(r, (14.0 * scale).max(2.0), f.lerp(Color::WHITE, 0.14), f);
            }
        }
        ShapeKind::Ellipse => {
            if let Some(f) = fill {
                ellipse(p, r, f);
            }
        }
        ShapeKind::Triangle => {
            if let Some(f) = fill {
                p.polygon(
                    &[
                        Point::new(r.center().x, r.y()),
                        Point::new(r.right(), r.bottom()),
                        Point::new(r.x(), r.bottom()),
                    ],
                    f,
                );
            }
        }
        ShapeKind::Line => {
            p.line(
                Point::new(r.x(), r.bottom()),
                Point::new(r.right(), r.y()),
                (shape.stroke_w * scale).max(1.0),
                shape.stroke.map(hex).unwrap_or(pal.ink),
            );
        }
        ShapeKind::Arrow => {
            if let Some(f) = fill {
                let cy = r.center().y;
                p.polygon(
                    &[
                        Point::new(r.x(), cy - r.height() * 0.18),
                        Point::new(r.x() + r.width() * 0.68, cy - r.height() * 0.18),
                        Point::new(r.x() + r.width() * 0.68, r.y()),
                        Point::new(r.right(), cy),
                        Point::new(r.x() + r.width() * 0.68, r.bottom()),
                        Point::new(r.x() + r.width() * 0.68, cy + r.height() * 0.18),
                        Point::new(r.x(), cy + r.height() * 0.18),
                    ],
                    f,
                );
            }
        }
        ShapeKind::BarChart => {
            let bg = fill.unwrap_or(pal.paper);
            p.rounded_rect(r, (12.0 * scale).max(2.0), bg);
            p.border(r, (12.0 * scale).max(2.0), 1.0, pal.border);
            if !shape.chart.is_empty() {
                let max_v = shape.chart.iter().map(|(_, v)| *v).fold(1.0f64, f64::max);
                let pad = 26.0 * scale;
                let label_h = if mini { 0.0 } else { 30.0 * scale };
                let top_pad = if mini { 8.0 * scale } else { 34.0 * scale };
                for i in 1..4 {
                    let gy = r.y() + top_pad + (r.height() - top_pad - label_h) * i as f32 / 4.0;
                    p.fill_rect(
                        Rect::new(r.x() + pad, gy, r.width() - pad * 2.0, 1.0),
                        pal.border.with_alpha(120),
                    );
                }
                let slot = (r.width() - pad * 2.0) / shape.chart.len() as f32;
                let colors = [
                    0xf06423u32,
                    0x0e7c86,
                    0x122a47,
                    0xe8a33d,
                    0x4cc38a,
                    0x7a5af8,
                ];
                let ink = ink_on(shape.fill.unwrap_or(0xffffff), pal);
                for (i, (label, v)) in shape.chart.iter().enumerate() {
                    let bh = ((v / max_v) as f32 * (r.height() - top_pad - label_h - 8.0 * scale))
                        .max(2.0);
                    let bx = r.x() + pad + i as f32 * slot + slot * 0.16;
                    let bw = slot * 0.68;
                    let by = r.bottom() - label_h - bh;
                    p.rounded_rect_gradient(
                        Rect::new(bx, by, bw, bh),
                        (5.0 * scale).max(1.5),
                        hex(colors[i % colors.len()]).lerp(Color::WHITE, 0.22),
                        hex(colors[i % colors.len()]),
                    );
                    if !mini {
                        text.draw_center(
                            p,
                            label,
                            bx + bw / 2.0,
                            r.bottom() - 10.0 * scale,
                            15.0 * scale,
                            ink,
                            false,
                        );
                        text.draw_center(
                            p,
                            &format!("${v:.0}"),
                            bx + bw / 2.0,
                            by - 8.0 * scale,
                            14.0 * scale,
                            ink,
                            true,
                        );
                    }
                }
            }
        }
        ShapeKind::TextBox => {}
    }
    if let Some(stroke) = shape.stroke {
        if shape.kind != ShapeKind::Line {
            p.border(
                r,
                (10.0 * scale).max(1.0),
                (shape.stroke_w * scale).max(0.8),
                hex(stroke),
            );
        }
    }
    if !shape.text.trim().is_empty() && !mini {
        let size = (shape.font_pt * scale * 1.15).max(8.0);
        let ink = match shape.ink {
            Some(c) => hex(c),
            None => match shape.fill {
                Some(f) if shape.kind != ShapeKind::TextBox => ink_on(f, pal),
                _ => pal.ink,
            },
        };
        let pad = 14.0 * scale;
        let max_w = (r.width() - pad * 2.0).max(20.0);
        let lines = text.wrap(&shape.text, size, max_w, 12);
        let line_h = size * 1.34;
        let total_h = lines.len() as f32 * line_h;
        let mut ly = if shape.kind == ShapeKind::TextBox {
            r.y() + size
        } else {
            r.center().y - total_h / 2.0 + size * 0.85
        };
        for line in lines {
            match shape.align {
                TextAlign::Left => {
                    if shape.bold {
                        text.draw_bold(p, &line, r.x() + pad, ly, size, ink);
                    } else {
                        text.draw(p, &line, r.x() + pad, ly, size, ink);
                    }
                }
                TextAlign::Center => {
                    text.draw_center(p, &line, r.center().x, ly, size, ink, shape.bold)
                }
                TextAlign::Right => {
                    text.draw_right(p, &line, r.right() - pad, ly, size, ink, shape.bold)
                }
            }
            ly += line_h;
        }
    }
}

fn draw_slide_canvas(
    text: &Text,
    p: &mut Painter,
    slide: &crate::slides::Slide,
    r: Rect,
    pal: &Pal,
    mini: bool,
) {
    let bg = slide.background.map(hex).unwrap_or(pal.paper);
    p.rounded_rect(r, if mini { 7.0 } else { 12.0 }, bg);
    p.border(r, if mini { 7.0 } else { 12.0 }, 1.0, pal.border);
    // Decorative corner sweep on title/section slides.
    p.push_clip(r.inflate(-2.0));
    if slide.background.is_some() {
        p.circle(
            Point::new(r.right() - r.width() * 0.06, r.y() + r.height() * 0.08),
            r.width() * 0.16,
            CRAB.with_alpha(46),
        );
        p.circle(
            Point::new(r.x() + r.width() * 0.05, r.bottom() - r.height() * 0.05),
            r.width() * 0.11,
            Color::WHITE.with_alpha(26),
        );
    }
    let scale = r.width() / CANVAS_W;
    for shape in &slide.shapes {
        draw_shape(text, p, shape, Point::new(r.x(), r.y()), scale, pal, mini);
    }
    if mini {
        // Mini title so thumbnails read at a glance.
        let title = slide.title();
        let ink = if slide.background.is_some() {
            Color::WHITE
        } else {
            pal.ink
        };
        let fitted = text.fit(&title, 10.5, r.width() - 18.0);
        text.draw_bold(p, &fitted, r.x() + 9.0, r.y() + 17.0, 10.5, ink);
    }
    p.pop_clip();
    let _ = CANVAS_H;
}

fn draw_slides(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    area: Rect,
    pal: &Pal,
    glass: bool,
) {
    let thumbs_w = 204.0;
    let insp_w = 240.0;
    let gap = 14.0;
    let center_x = area.x() + thumbs_w + gap;
    let center_w = area.width() - thumbs_w - insp_w - gap * 2.0;
    let insp_x = center_x + center_w + gap;

    // Thumbnail rail.
    let rail = Rect::new(area.x(), area.y(), thumbs_w, area.height());
    chrome::card(p, rail, pal, glass);
    chrome::heading(text, p, "Slides", rail.x() + 16.0, rail.y() + 30.0, pal);
    text.draw_right(
        p,
        &format!("{} total", app.deck.slides.len()),
        rail.right() - 16.0,
        rail.y() + 30.0,
        11.5,
        pal.faint,
        false,
    );
    let thumb_w = thumbs_w - 44.0;
    let thumb_h = thumb_w * 9.0 / 16.0;
    let mut ty = rail.y() + 48.0;
    let slides = app.deck.slides.clone();
    // Rail window follows the current slide in long decks.
    let visible = (((rail.height() - 60.0) / (thumb_h + 14.0)) as usize).max(1);
    let first_slide = app
        .deck
        .current
        .saturating_sub(visible - 1)
        .min(slides.len().saturating_sub(visible));
    for (i, slide) in slides.iter().enumerate().skip(first_slide) {
        if ty + thumb_h > rail.bottom() - 12.0 {
            break;
        }
        text.draw_center(
            p,
            &format!("{}", i + 1),
            rail.x() + 16.0,
            ty + thumb_h / 2.0 + 4.0,
            11.5,
            if i == app.deck.current {
                pal.accent
            } else {
                pal.faint
            },
            i == app.deck.current,
        );
        let r = Rect::new(rail.x() + 32.0, ty, thumb_w, thumb_h);
        if i == app.deck.current {
            p.shadow(r, 8.0, Point::new(0.0, 2.0), 7.0, CRAB.with_alpha(70));
        }
        draw_slide_canvas(text, p, slide, r, pal, true);
        if i == app.deck.current {
            p.border(r, 7.0, 2.4, CRAB);
        } else if r.contains(app.hover) {
            p.border(r, 7.0, 1.6, pal.border_strong);
        }
        app.hits.push_semantic(
            r,
            format!("slide:{i}"),
            HitMeta::button(format!("Slide {}: {}", i + 1, slide.title()))
                .role(ui::Role::ListItem)
                .selected(i == app.deck.current)
                .group("Slides"),
        );
        ty += thumb_h + 14.0;
    }

    // Main canvas + notes.
    let canvas_h = center_w * 9.0 / 16.0;
    let canvas = Rect::new(center_x, area.y(), center_w, canvas_h);
    p.shadow(
        canvas,
        12.0,
        Point::new(0.0, 5.0),
        16.0,
        Color::BLACK.with_alpha(46),
    );
    if let Some(slide) = app.deck.slide().cloned() {
        draw_slide_canvas(text, p, &slide, canvas, pal, false);
        // Shape hit targets (topmost last).
        let scale = canvas.width() / CANVAS_W;
        for shape in &slide.shapes {
            let r = Rect::new(
                canvas.x() + shape.x * scale,
                canvas.y() + shape.y * scale,
                shape.w * scale,
                shape.h * scale,
            );
            if Some(shape.id) == app.selected_shape {
                p.border(r.inflate(3.0), 6.0, 2.0, CRAB);
                for (hx, hy) in [
                    (r.x(), r.y()),
                    (r.right(), r.y()),
                    (r.x(), r.bottom()),
                    (r.right(), r.bottom()),
                ] {
                    p.fill_rect(Rect::new(hx - 4.0, hy - 4.0, 8.0, 8.0), Color::WHITE);
                    p.border(Rect::new(hx - 4.0, hy - 4.0, 8.0, 8.0), 2.0, 1.4, CRAB);
                }
            }
            app.hits.push_semantic(
                r,
                format!("shape:{}", shape.id),
                HitMeta::button(if shape.text.trim().is_empty() {
                    format!("{} shape", shape.kind.name())
                } else {
                    format!(
                        "{} shape: {}",
                        shape.kind.name(),
                        shape.text.lines().next().unwrap_or("")
                    )
                })
                .selected(Some(shape.id) == app.selected_shape)
                .group("Slide shapes"),
            );
        }
        // Notes panel.
        let notes = Rect::new(
            center_x,
            canvas.bottom() + 14.0,
            center_w,
            area.bottom() - canvas.bottom() - 14.0,
        );
        chrome::card(p, notes, pal, glass);
        if app.notes_focus {
            p.border(notes, 12.0, 1.8, CRAB);
        }
        app.hits.push_semantic(
            notes,
            "notes",
            HitMeta::button("Speaker notes").role(ui::Role::TextField),
        );
        chrome::heading(
            text,
            p,
            "Speaker notes",
            notes.x() + 16.0,
            notes.y() + 28.0,
            pal,
        );
        text.draw_right(
            p,
            &format!(
                "Slide {} of {}",
                app.deck.current + 1,
                app.deck.slides.len()
            ),
            notes.right() - 16.0,
            notes.y() + 28.0,
            11.5,
            pal.faint,
            false,
        );
        let note_text = if slide.notes.trim().is_empty() {
            "Click here to add speaker notes.".to_string()
        } else {
            slide.notes.clone()
        };
        for (i, line) in text
            .wrap(&note_text, 13.0, notes.width() - 32.0, 3)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                notes.x() + 16.0,
                notes.y() + 54.0 + i as f32 * 19.0,
                13.0,
                pal.muted,
            );
        }
        // Layout + shape chips.
        let chip_y = notes.bottom() - 38.0;
        let mut cx = notes.x() + 16.0;
        for label in [
            format!("Layout: {}", slide.layout.name()),
            format!("{} shapes", slide.shapes.len()),
            "16:9".to_string(),
            "Export .pptx + .odp + outline".to_string(),
        ] {
            let w = chrome::chip(text, p, &label, cx, chip_y, pal);
            cx += w + 8.0;
        }
    }

    // Inspector: layouts + shape list.
    let insp = Rect::new(insp_x, area.y(), insp_w, area.height());
    chrome::card(p, insp, pal, glass);
    chrome::heading(text, p, "Layout", insp.x() + 16.0, insp.y() + 30.0, pal);
    let current_layout = app.deck.slide().map(|s| s.layout);
    let ly = insp.y() + 46.0;
    for (i, layout) in Layout::ALL.iter().enumerate() {
        let col = i % 2;
        let row = i / 2;
        let r = Rect::new(
            insp.x() + 12.0 + col as f32 * ((insp_w - 32.0) / 2.0 + 8.0),
            ly + row as f32 * 74.0,
            (insp_w - 32.0) / 2.0,
            66.0,
        );
        let active = Some(*layout) == current_layout;
        if active {
            chrome::card_selected(p, r, pal, glass);
        } else {
            p.rounded_rect(
                r,
                10.0,
                if glass {
                    pal.card
                } else {
                    pal.chip.with_alpha(170)
                },
            );
            p.border(r, 10.0, 1.0, pal.border);
        }
        // Mini layout wireframe.
        let inner = Rect::new(r.x() + 10.0, r.y() + 8.0, r.width() - 20.0, 32.0);
        p.rounded_rect(inner, 4.0, pal.paper);
        p.border(inner, 4.0, 1.0, pal.border);
        let bar = |p: &mut Painter, x: f32, y: f32, w: f32, c: Color| {
            p.rounded_rect(Rect::new(inner.x() + x, inner.y() + y, w, 4.0), 2.0, c);
        };
        match layout {
            Layout::Title => {
                bar(p, inner.width() * 0.25, 10.0, inner.width() * 0.5, CRAB);
                bar(
                    p,
                    inner.width() * 0.35,
                    19.0,
                    inner.width() * 0.3,
                    pal.faint,
                );
            }
            Layout::TitleContent => {
                bar(p, 6.0, 5.0, inner.width() * 0.55, pal.ink.with_alpha(190));
                bar(p, 6.0, 14.0, inner.width() - 12.0, pal.faint);
                bar(p, 6.0, 21.0, inner.width() - 22.0, pal.faint);
            }
            Layout::TwoColumn => {
                bar(p, 6.0, 5.0, inner.width() * 0.55, pal.ink.with_alpha(190));
                bar(p, 6.0, 15.0, inner.width() * 0.4, pal.faint);
                bar(
                    p,
                    inner.width() * 0.55,
                    15.0,
                    inner.width() * 0.38,
                    pal.faint,
                );
            }
            Layout::Section => {
                p.rounded_rect(inner, 4.0, CRAB.with_alpha(200));
                bar(
                    p,
                    inner.width() * 0.3,
                    14.0,
                    inner.width() * 0.4,
                    Color::WHITE,
                );
            }
            Layout::Blank => {}
        }
        text.draw_center(
            p,
            layout.name(),
            r.center().x,
            r.bottom() - 9.0,
            10.5,
            pal.muted,
            active,
        );
        if !active && r.contains(app.hover) {
            p.border(r, 10.0, 1.6, pal.border_strong);
        }
        app.hits.push_semantic(
            r,
            format!("layout:{}", layout.name()),
            HitMeta::button(format!("Apply {} layout", layout.name()))
                .selected(active)
                .group("Layouts"),
        );
    }
    let shapes_y = ly + 3.0 * 74.0 + 18.0;
    chrome::heading(
        text,
        p,
        "Shapes (back to front)",
        insp.x() + 16.0,
        shapes_y,
        pal,
    );
    let mut sy = shapes_y + 14.0;
    if let Some(slide) = app.deck.slide().cloned() {
        for shape in slide.shapes.iter().rev() {
            if sy + 34.0 > insp.bottom() - 10.0 {
                break;
            }
            let r = Rect::new(insp.x() + 12.0, sy, insp_w - 24.0, 32.0);
            let selected = Some(shape.id) == app.selected_shape;
            chrome::list_row(p, r, pal, r.contains(app.hover), selected);
            let swatch = shape.fill.map(hex).unwrap_or(pal.chip);
            p.rounded_rect(
                Rect::new(r.x() + 10.0, r.center().y - 7.0, 14.0, 14.0),
                4.0,
                swatch,
            );
            p.border(
                Rect::new(r.x() + 10.0, r.center().y - 7.0, 14.0, 14.0),
                4.0,
                1.0,
                pal.border,
            );
            let label = if shape.text.trim().is_empty() {
                shape.kind.name().to_string()
            } else {
                format!(
                    "{}: {}",
                    shape.kind.name(),
                    shape.text.lines().next().unwrap_or("")
                )
            };
            text.draw(
                p,
                &text.fit(&label, 11.5, insp_w - 70.0),
                r.x() + 32.0,
                r.center().y + 4.0,
                11.5,
                pal.ink,
            );
            app.hits.push_semantic(
                r,
                format!("shape:{}", shape.id),
                HitMeta::button(format!("Select {label}"))
                    .role(ui::Role::ListItem)
                    .selected(selected)
                    .group("Shapes back to front"),
            );
            sy += 36.0;
        }
    }
}

/// In-window Open prompt / open-error state. There is no native
/// file dialog yet, so File > Open (Ctrl+O) asks for a path here;
/// a failed import shows the honest error over the untouched
/// document instead of exiting or faking an empty document.
/// Presenter view: the current slide fills the content area at
/// 16:9 with a slim control bar (previous / counter / next /
/// exit). Speaker notes are never drawn here.
fn draw_presenter(app: &mut OfficeApp, text: &Text, p: &mut Painter, area: Rect, pal: &Pal) {
    let bar_h = 44.0;
    let avail_h = (area.height() - bar_h - 12.0).max(80.0);
    let slide_w = (avail_h * 16.0 / 9.0).min(area.width());
    let slide_h = slide_w * 9.0 / 16.0;
    let canvas = Rect::new(
        area.x() + (area.width() - slide_w) / 2.0,
        area.y() + (avail_h - slide_h) / 2.0,
        slide_w,
        slide_h,
    );
    p.shadow(
        canvas,
        12.0,
        Point::new(0.0, 5.0),
        16.0,
        Color::BLACK.with_alpha(52),
    );
    if let Some(slide) = app.deck.slide().cloned() {
        draw_slide_canvas(text, p, &slide, canvas, pal, false);
    }
    app.hits.push_semantic(
        canvas,
        "act:present-next",
        HitMeta::button(format!(
            "Slide {} of {}: {}. Activate for next slide",
            app.deck.current + 1,
            app.deck.slides.len(),
            app.deck
                .slides
                .get(app.deck.current)
                .map(|sl| sl.title())
                .unwrap_or_default()
        )),
    );
    let bar = Rect::new(area.x(), area.bottom() - bar_h, area.width(), bar_h);
    p.rounded_rect(bar, 10.0, pal.card);
    p.border(bar, 10.0, 1.0, pal.border);
    let label = format!(
        "Slide {} of {}",
        app.deck.current + 1,
        app.deck.slides.len()
    );
    text.draw_center(
        p,
        &label,
        bar.center().x,
        bar.center().y + 4.5,
        13.0,
        pal.ink,
        true,
    );
    for (id, text_label, bx) in [
        ("act:present-prev", "Previous", bar.x() + 12.0),
        ("act:present-next", "Next", bar.center().x + 90.0),
        ("act:present-exit", "Exit (Esc)", bar.right() - 122.0),
    ] {
        let r = Rect::new(bx, bar.y() + 6.0, 110.0, 32.0);
        if r.contains(app.hover) {
            p.rounded_rect(r, 8.0, pal.hover);
        }
        p.border(r, 8.0, 1.0, pal.border);
        text.draw_center(
            p,
            text_label,
            r.center().x,
            r.center().y + 4.5,
            12.5,
            pal.ink,
            false,
        );
        app.hits.push_semantic(r, id, HitMeta::button(text_label));
    }
}

fn draw_open_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.open_prompt.is_none()
        && app.open_error.is_none()
        && app.find_prompt.is_none()
        && app.replace_prompt.is_none()
        && app.filter_prompt.is_none()
        && app.cf_prompt.is_none()
        && app.dv_prompt.is_none()
        && app.pivot_prompt.is_none()
        && app.pending_confirm.is_none()
    {
        return;
    }
    // Dim the document behind the card (opaque card in Glass too,
    // so text never sits on a translucent surface).
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let card_w = 560.0f32.min(w - 48.0);
    let card = Rect::new((w - card_w) / 2.0, h * 0.30, card_w, 208.0);
    chrome::card(p, card, pal, glass);
    if glass {
        // Modal text must not sit on translucent glass with the
        // document ghosting through: opaque paper fill + border.
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    if let Some(what) = app.pending_confirm {
        chrome::heading(text, p, "Unsaved changes", x, card.y() + 34.0, pal);
        let msg = format!(
            "This {} document has edits that are not saved. {} would discard them. Save writes the Crabby format file in the working directory.",
            app.mode.name(),
            if what == "new" {
                "Starting a new document"
            } else {
                "Opening another file"
            }
        );
        for (i, line) in text.wrap(&msg, 12.5, inner_w, 4).iter().enumerate() {
            text.draw(
                p,
                line,
                x,
                card.y() + 62.0 + i as f32 * 17.0,
                12.5,
                pal.muted,
            );
        }
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[
                ("act:confirm-cancel", "Cancel"),
                ("act:confirm-discard", "Discard"),
                ("act:confirm-save", "Save first"),
            ],
        );
    } else if let Some((needle, replacement, editing)) = app.replace_prompt.clone() {
        chrome::heading(text, p, "Replace in document", x, card.y() + 34.0, pal);
        let msg = if editing {
            format!(
                "Replace every \"{needle}\" with the text below. Enter replaces all (one undo step); Esc cancels."
            )
        } else {
            "Type the text to find (case-insensitive), then Enter to type its replacement. Esc cancels."
                .to_string()
        };
        for (i, line) in text.wrap(&msg, 12.5, inner_w, 3).iter().enumerate() {
            text.draw(
                p,
                line,
                x,
                card.y() + 58.0 + i as f32 * 17.0,
                12.5,
                pal.muted,
            );
        }
        let shown = if editing { &replacement } else { &needle };
        let field = Rect::new(x, card.y() + 116.0, inner_w, 38.0);
        p.rounded_rect(field, 9.0, pal.field);
        p.border(field, 9.0, 1.2, pal.accent);
        app.hits.push_semantic(
            field,
            "prompt-field",
            HitMeta::button("Prompt text field").role(ui::Role::TextField),
        );
        let placeholder = if editing {
            "Replacement text"
        } else {
            "Text to find"
        };
        text.draw(
            p,
            &text.fit(
                if shown.is_empty() { placeholder } else { shown },
                13.0,
                inner_w - 36.0,
            ),
            field.x() + 14.0,
            field.center().y + 4.5,
            13.0,
            if shown.is_empty() { pal.faint } else { pal.ink },
        );
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[
                ("act:replace-close", "Cancel"),
                (
                    "act:replace-confirm",
                    if editing { "Replace all" } else { "Next" },
                ),
            ],
        );
    } else if let Some((lo, hi, buf)) = app.cf_prompt.clone() {
        chrome::heading(
            text,
            p,
            &format!("Conditional formatting {}:{}", lo.name(), hi.name()),
            x,
            card.y() + 34.0,
            pal,
        );
        for (i, line) in text
            .wrap(
                ">100, between 10 20, contains:done, duplicate, unique, top:10, bottom:10%, above-average, formula:$A1>50; style fill:FFC7CE ink:9C0006 bold italic stop; clear removes rules here. Enter adds; Esc cancels.",
                12.5,
                inner_w,
                3,
            )
            .iter()
            .enumerate()
        {
            text.draw(p, line, x, card.y() + 58.0 + i as f32 * 17.0, 12.5, pal.muted);
        }
        let field = Rect::new(x, card.y() + 116.0, inner_w, 38.0);
        p.rounded_rect(field, 9.0, pal.field);
        p.border(field, 9.0, 1.2, pal.accent);
        app.hits.push_semantic(
            field,
            "prompt-field",
            HitMeta::button("Prompt text field").role(ui::Role::TextField),
        );
        let shown = if buf.is_empty() {
            ">100 fill:FFC7CE ink:9C0006".to_string()
        } else {
            buf.clone()
        };
        text.draw(
            p,
            &text.fit(&shown, 13.0, inner_w - 36.0),
            field.x() + 14.0,
            field.center().y + 4.5,
            13.0,
            if buf.is_empty() { pal.faint } else { pal.ink },
        );
        if !buf.is_empty() {
            let caret_x = field.x() + 16.0 + text.width(&shown, 13.0);
            if caret_x < field.right() - 8.0 {
                p.fill_rect(Rect::new(caret_x, field.y() + 9.0, 2.0, 20.0), CRAB);
            }
        }
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[("act:cf-close", "Cancel"), ("act:cf-confirm", "Add rule")],
        );
    } else if let Some((lo, hi, buf)) = app.dv_prompt.clone() {
        chrome::heading(
            text,
            p,
            &format!("Data validation {}:{}", lo.name(), hi.name()),
            x,
            card.y() + 34.0,
            pal,
        );
        for (i, line) in text
            .wrap(
                "whole between 1 10, decimal >0, list:Red,Green,Blue, list:$F$1:$F$3, date >=2026-01-01, time between 0.25 0.75, textlen <=20, custom:$A1>0; options no-blank warn info no-dropdown msg:<text>; clear removes rules here. Enter adds; Esc cancels.",
                12.5,
                inner_w,
                3,
            )
            .iter()
            .enumerate()
        {
            text.draw(p, line, x, card.y() + 58.0 + i as f32 * 17.0, 12.5, pal.muted);
        }
        let field = Rect::new(x, card.y() + 116.0, inner_w, 38.0);
        p.rounded_rect(field, 9.0, pal.field);
        p.border(field, 9.0, 1.2, pal.accent);
        app.hits.push_semantic(
            field,
            "prompt-field",
            HitMeta::button("Prompt text field").role(ui::Role::TextField),
        );
        let shown = if buf.is_empty() {
            "whole between 1 10".to_string()
        } else {
            buf.clone()
        };
        text.draw(
            p,
            &text.fit(&shown, 13.0, inner_w - 36.0),
            field.x() + 14.0,
            field.center().y + 4.5,
            13.0,
            if buf.is_empty() { pal.faint } else { pal.ink },
        );
        if !buf.is_empty() {
            let caret_x = field.x() + 16.0 + text.width(&shown, 13.0);
            if caret_x < field.right() - 8.0 {
                p.fill_rect(Rect::new(caret_x, field.y() + 9.0, 2.0, 20.0), CRAB);
            }
        }
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[("act:dv-close", "Cancel"), ("act:dv-confirm", "Add rule")],
        );
    } else if let Some((lo, hi, buf)) = app.pivot_prompt.clone() {
        chrome::heading(
            text,
            p,
            &format!("Pivot builder {}:{}", lo.name(), hi.name()),
            x,
            card.y() + 34.0,
            pal,
        );
        for (i, line) in text
            .wrap(
                "rows:Region,Product cols:Quarter values:sum:Sales; also calc:Margin=[Revenue]-[Cost], filter:Quarter=Q1|Q2, date:Date=month, sort:value-desc, top:5, percent:grand, grand:off. Enter builds a new Pivot sheet; Esc cancels.",
                12.5,
                inner_w,
                3,
            )
            .iter()
            .enumerate()
        {
            text.draw(p, line, x, card.y() + 58.0 + i as f32 * 17.0, 12.5, pal.muted);
        }
        let field = Rect::new(x, card.y() + 116.0, inner_w, 38.0);
        p.rounded_rect(field, 9.0, pal.field);
        p.border(field, 9.0, 1.2, pal.accent);
        app.hits.push_semantic(
            field,
            "prompt-field",
            HitMeta::button("Prompt text field").role(ui::Role::TextField),
        );
        let shown = if buf.is_empty() {
            "rows:Region values:sum:Sales".to_string()
        } else {
            buf.clone()
        };
        text.draw(
            p,
            &text.fit(&shown, 13.0, inner_w - 36.0),
            field.x() + 14.0,
            field.center().y + 4.5,
            13.0,
            if buf.is_empty() { pal.faint } else { pal.ink },
        );
        if !buf.is_empty() {
            let caret_x = field.x() + 16.0 + text.width(&shown, 13.0);
            if caret_x < field.right() - 8.0 {
                p.fill_rect(Rect::new(caret_x, field.y() + 9.0, 2.0, 20.0), CRAB);
            }
        }
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[
                ("act:pivot-close", "Cancel"),
                ("act:pivot-confirm", "Build pivot"),
            ],
        );
    } else if let Some((col, buf)) = app.filter_prompt.clone() {
        chrome::heading(
            text,
            p,
            &format!("Filter column {}", CellAddr::col_letters(col)),
            x,
            card.y() + 34.0,
            pal,
        );
        for (i, line) in text
            .wrap(
                "Values (North,South,(blanks)), custom (>100, contains:foo), top:10, bottom:10%, colour:FF0000, above-average, dynamic:today, dynamic:today@2026-12-18. Empty clears. Enter applies; Esc cancels.",
                12.5,
                inner_w,
                3,
            )
            .iter()
            .enumerate()
        {
            text.draw(p, line, x, card.y() + 58.0 + i as f32 * 17.0, 12.5, pal.muted);
        }
        let field = Rect::new(x, card.y() + 116.0, inner_w, 38.0);
        p.rounded_rect(field, 9.0, pal.field);
        p.border(field, 9.0, 1.2, pal.accent);
        app.hits.push_semantic(
            field,
            "prompt-field",
            HitMeta::button("Prompt text field").role(ui::Role::TextField),
        );
        let shown = if buf.is_empty() {
            "North,South or >100".to_string()
        } else {
            buf.clone()
        };
        text.draw(
            p,
            &text.fit(&shown, 13.0, inner_w - 36.0),
            field.x() + 14.0,
            field.center().y + 4.5,
            13.0,
            if buf.is_empty() { pal.faint } else { pal.ink },
        );
        if !buf.is_empty() {
            let caret_x = field.x() + 16.0 + text.width(&shown, 13.0);
            if caret_x < field.right() - 8.0 {
                p.fill_rect(Rect::new(caret_x, field.y() + 9.0, 2.0, 20.0), CRAB);
            }
        }
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[
                ("act:filter-close", "Cancel"),
                ("act:filter-confirm", "Apply filter"),
            ],
        );
    } else if let Some(buf) = app.find_prompt.clone() {
        chrome::heading(text, p, "Find in document", x, card.y() + 34.0, pal);
        for (i, line) in text
            .wrap(
                "Case-insensitive search over paragraphs. Enter jumps to the next match and scrolls it into view; Esc closes.",
                12.5,
                inner_w,
                3,
            )
            .iter()
            .enumerate()
        {
            text.draw(p, line, x, card.y() + 58.0 + i as f32 * 17.0, 12.5, pal.muted);
        }
        let field = Rect::new(x, card.y() + 116.0, inner_w, 38.0);
        p.rounded_rect(field, 9.0, pal.field);
        p.border(field, 9.0, 1.2, pal.accent);
        app.hits.push_semantic(
            field,
            "prompt-field",
            HitMeta::button("Prompt text field").role(ui::Role::TextField),
        );
        let shown = if buf.is_empty() {
            "Text to find".to_string()
        } else {
            buf.clone()
        };
        text.draw(
            p,
            &text.fit(&shown, 13.0, inner_w - 36.0),
            field.x() + 14.0,
            field.center().y + 4.5,
            13.0,
            if buf.is_empty() { pal.faint } else { pal.ink },
        );
        if !buf.is_empty() {
            let caret_x = field.x() + 16.0 + text.width(&shown, 13.0);
            if caret_x < field.right() - 8.0 {
                p.fill_rect(Rect::new(caret_x, field.y() + 9.0, 2.0, 20.0), CRAB);
            }
        }
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[
                ("act:find-close", "Close"),
                ("act:find-confirm", "Find next"),
            ],
        );
    } else if let Some(buf) = app.open_prompt.clone() {
        chrome::heading(text, p, "Open document", x, card.y() + 34.0, pal);
        for (i, line) in text
            .wrap(
                "Import a Word, Excel, PowerPoint or OpenDocument file read-only.                  Unsupported features are reported in the status line; macros never run,                  and saving writes a Crabby format copy, never the original.",
                12.5,
                inner_w,
                3,
            )
            .iter()
            .enumerate()
        {
            text.draw(p, line, x, card.y() + 58.0 + i as f32 * 17.0, 12.5, pal.muted);
        }
        let field = Rect::new(x, card.y() + 116.0, inner_w, 38.0);
        p.rounded_rect(field, 9.0, pal.field);
        p.border(field, 9.0, 1.2, pal.accent);
        app.hits.push_semantic(
            field,
            "prompt-field",
            HitMeta::button("Prompt text field").role(ui::Role::TextField),
        );
        // Show the tail of a long path so the file name stays visible.
        let shown = if buf.is_empty() {
            "/path/to/document.docx".to_string()
        } else {
            let mut tail: Vec<char> = buf.chars().collect();
            while tail.len() > 8
                && text.width(&tail.iter().collect::<String>(), 13.0) > inner_w - 36.0
            {
                tail.remove(0);
            }
            tail.into_iter().collect()
        };
        text.draw(
            p,
            &shown,
            field.x() + 14.0,
            field.center().y + 4.5,
            13.0,
            if buf.is_empty() { pal.faint } else { pal.ink },
        );
        // Caret after the typed text.
        let caret_x = field.x() + 16.0 + text.width(&shown, 13.0);
        if !buf.is_empty() && caret_x < field.right() - 8.0 {
            p.fill_rect(Rect::new(caret_x, field.y() + 9.0, 2.0, 20.0), CRAB);
        }
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[("act:open-cancel", "Cancel"), ("act:open-confirm", "Open")],
        );
    } else if let Some(err) = app.open_error.clone() {
        // Warning mark: triangle with a bar, drawn not emoji.
        let (mx, my) = (x + 11.0, card.y() + 30.0);
        p.polygon(
            &[
                Point::new(mx, my - 12.0),
                Point::new(mx + 13.0, my + 10.0),
                Point::new(mx - 13.0, my + 10.0),
            ],
            CRAB,
        );
        p.fill_rect(Rect::new(mx - 1.2, my - 4.0, 2.4, 8.0), Color::WHITE);
        p.circle(Point::new(mx, my + 7.0), 1.6, Color::WHITE);
        chrome::heading(
            text,
            p,
            "Could not open that file",
            x + 34.0,
            card.y() + 36.0,
            pal,
        );
        for (i, line) in text.wrap(&err, 12.5, inner_w, 4).iter().enumerate() {
            text.draw(
                p,
                line,
                x,
                card.y() + 64.0 + i as f32 * 17.0,
                12.5,
                pal.muted,
            );
        }
        text.draw(
            p,
            "Your current document is unchanged.",
            x,
            card.y() + 140.0,
            12.5,
            pal.ink,
        );
        draw_overlay_buttons(
            app,
            text,
            p,
            card,
            pal,
            &[
                ("act:dismiss-error", "Dismiss"),
                ("act:open", "Try another path"),
            ],
        );
    }
}

/// Leap-15 lint findings panel: score summary plus the
/// first findings with severity dots, over a dimmed document
/// (opaque card in Glass too). Modal in `activate`/`escape`;
/// the full list is the CLI/agent surface, this panel names
/// how many more there are instead of pretending to show all.
fn draw_lint_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let Some(report) = app.lint_report.clone() else {
        return;
    };
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let shown = report.findings.len().min(11);
    let card_w = 640.0f32.min(w - 48.0);
    let card_h = (150.0 + shown as f32 * 21.0).min(h - 120.0);
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(
        text,
        p,
        &format!("{} lint", app.mode.name()),
        x,
        card.y() + 34.0,
        pal,
    );
    text.draw(
        p,
        &text.fit(&report.summary(), 13.0, inner_w),
        x,
        card.y() + 58.0,
        13.0,
        pal.muted,
    );
    let mut semantic = format!("{} lint: {}", app.mode.name(), report.summary());
    if report.findings.is_empty() {
        text.draw(
            p,
            "No findings. Headings, placeholders and draft quality look clean.",
            x,
            card.y() + 88.0,
            13.0,
            pal.ink,
        );
    }
    for (i, finding) in report.findings.iter().take(shown).enumerate() {
        let y = card.y() + 88.0 + i as f32 * 21.0;
        let (dot, sev) = match finding.severity {
            LintSeverity::Error => (pal.danger, "error"),
            LintSeverity::Warning => (pal.warn, "warning"),
            LintSeverity::Info => (pal.info, "info"),
        };
        p.circle(Point::new(x + 5.0, y - 4.0), 4.0, dot);
        let line = format!("[{sev}] {}: {}", finding.location, finding.detail);
        semantic.push_str("; ");
        semantic.push_str(&line);
        text.draw(
            p,
            &text.fit(&line, 12.5, inner_w - 20.0),
            x + 18.0,
            y,
            12.5,
            pal.ink,
        );
    }
    if report.findings.len() > shown {
        let more = format!(
            "... and {} more finding(s) (crabby-office --lint lists them all)",
            report.findings.len() - shown
        );
        text.draw(
            p,
            &more,
            x + 18.0,
            card.y() + 88.0 + shown as f32 * 21.0,
            12.5,
            pal.faint,
        );
        semantic.push_str("; ");
        semantic.push_str(&more);
    }
    app.hits.push_semantic(
        Rect::new(x, card.y() + 44.0, inner_w, (card_h - 110.0).max(24.0)),
        "lint-summary",
        HitMeta::button(semantic)
            .role(ui::Role::Label)
            .disabled(true),
    );
    draw_overlay_buttons(app, text, p, card, pal, &[("act:lint-close", "Close")]);
}

fn draw_dv_picker_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let Some((addr, choices, highlight)) = app.dv_picker.clone() else {
        return;
    };
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    // Window of at most 10 rows around the highlight; the
    // count line keeps the full list size honest.
    let shown = choices.len().min(10);
    let start = highlight
        .saturating_sub(shown / 2)
        .min(choices.len() - shown);
    let card_w = 460.0f32.min(w - 48.0);
    let card_h = 150.0 + shown as f32 * 34.0;
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(
        text,
        p,
        &app.locale.tf("dv.picker.title", &[&addr.name()]),
        x,
        card.y() + 34.0,
        pal,
    );
    text.draw(
        p,
        &text.fit(
            &app.locale.tf(
                "dv.picker.hint",
                &[
                    &(start + 1).to_string(),
                    &(start + shown).to_string(),
                    &choices.len().to_string(),
                ],
            ),
            12.5,
            inner_w,
        ),
        x,
        card.y() + 58.0,
        12.5,
        pal.muted,
    );
    let current = app.sheet.display(addr);
    for (row, i) in (start..start + shown).enumerate() {
        let r = Rect::new(x, card.y() + 72.0 + row as f32 * 34.0, inner_w, 30.0);
        if i == highlight {
            p.rounded_rect(r, 8.0, pal.hover);
            p.border(r, 8.0, 1.4, pal.accent);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 8.0, pal.chip);
        }
        let is_current = choices[i].eq_ignore_ascii_case(&current);
        let mark = if is_current {
            format!("  ({})", app.locale.t("dv.picker.current"))
        } else {
            String::new()
        };
        text.draw(
            p,
            &text.fit(&format!("{}{mark}", choices[i]), 13.5, inner_w - 24.0),
            r.x() + 12.0,
            r.center().y + 4.5,
            13.5,
            pal.ink,
        );
        app.hits.push_semantic(
            r,
            format!("dv-choice:{i}"),
            HitMeta::button(if is_current {
                format!(
                    "{}: {} ({})",
                    addr.name(),
                    choices[i],
                    app.locale.t("dv.picker.current")
                )
            } else {
                format!("{}: {}", addr.name(), choices[i])
            })
            .role(ui::Role::ListItem)
            .group(app.locale.t("dv.picker.title").replace("{0}", &addr.name()))
            .selected(i == highlight),
        );
    }
    draw_overlay_buttons(app, text, p, card, pal, &[("act:dv-pick-close", "Cancel")]);
}

fn draw_rules_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let Some((highlight, armed)) = app.rules_panel else {
        return;
    };
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let rows = app.rules_rows();
    let shown = rows.len().min(10);
    let start = if shown == 0 {
        0
    } else {
        highlight.saturating_sub(shown / 2).min(rows.len() - shown)
    };
    let card_w = 700.0f32.min(w - 48.0);
    let card_h = 170.0 + shown.max(1) as f32 * 34.0;
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        // Modal surface is opaque in Glass too.
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(
        text,
        p,
        &app.locale.tf("rules.title", &[&app.sheet.name]),
        x,
        card.y() + 34.0,
        pal,
    );
    text.draw(
        p,
        &text.fit(
            &app.locale.tf(
                "rules.hint",
                &[
                    &app.sheet.cf_rules.len().to_string(),
                    &app.sheet.dv_rules.len().to_string(),
                ],
            ),
            12.5,
            inner_w,
        ),
        x,
        card.y() + 58.0,
        12.5,
        pal.muted,
    );
    if rows.is_empty() {
        text.draw(
            p,
            app.locale.t("rules.empty"),
            x,
            card.y() + 96.0,
            13.5,
            pal.ink,
        );
    }
    for (row, i) in (start..start + shown).enumerate() {
        let r = Rect::new(x, card.y() + 72.0 + row as f32 * 34.0, inner_w, 30.0);
        if i == highlight {
            p.rounded_rect(r, 8.0, pal.hover);
            p.border(r, 8.0, 1.4, if armed { pal.danger } else { pal.accent });
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 8.0, pal.chip);
        }
        text.draw(
            p,
            &text.fit(&rows[i].2, 13.5, inner_w - 24.0),
            r.x() + 12.0,
            r.center().y + 4.5,
            13.5,
            pal.ink,
        );
        app.hits.push_semantic(
            r,
            format!("rule-row:{i}"),
            HitMeta::button(rows[i].2.clone())
                .role(ui::Role::ListItem)
                .group(app.locale.tf("rules.title", &[&app.sheet.name]))
                .selected(i == highlight),
        );
    }
    let delete_label = if armed {
        app.locale.t("rules.delete_confirm")
    } else {
        app.locale.t("rules.delete")
    };
    draw_overlay_buttons(
        app,
        text,
        p,
        card,
        pal,
        &[
            ("act:rules-delete", delete_label),
            ("act:rules-close", "Close"),
        ],
    );
}

fn draw_info_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let Some((title, lines)) = app.info_panel.clone() else {
        return;
    };
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let card_w = 620.0f32.min(w - 48.0);
    let card_h = (140.0 + lines.len() as f32 * 23.0).min(h - 120.0);
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(text, p, &title, x, card.y() + 34.0, pal);
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            &text.fit(line, 13.0, inner_w),
            x,
            card.y() + 66.0 + i as f32 * 23.0,
            13.0,
            pal.ink,
        );
    }
    app.hits.push_semantic(
        Rect::new(x, card.y() + 44.0, inner_w, (card_h - 110.0).max(24.0)),
        "info-summary",
        HitMeta::button(format!("{title}: {}", lines.join("; ")))
            .role(ui::Role::Label)
            .disabled(true),
    );
    draw_overlay_buttons(app, text, p, card, pal, &[("act:info-close", "Close")]);
}

/// Chart analytics modal (Leap-33): bars with data labels,
/// the fitted trendline and error caps drawn from the
/// shared `chart::analyse_chart` report. Opaque card in
/// Glass; cycle recomputes, close leaves the sheet alone.
fn draw_chart_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let Some(panel) = app.chart_panel.clone() else {
        return;
    };
    let report = &panel.report;
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let card_w = 760.0f32.min(w - 48.0);
    let card_h = 560.0f32.min(h - 100.0);
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    let title = app.locale.tf("chart.title", &[&panel.title]);
    chrome::heading(
        text,
        p,
        &text.fit(&title, 17.0, inner_w),
        x,
        card.y() + 36.0,
        pal,
    );
    text.draw(
        p,
        &text.fit(app.locale.t("chart.note"), 12.0, inner_w),
        x,
        card.y() + 60.0,
        12.0,
        pal.muted,
    );
    text.draw(
        p,
        &text.fit(&report.summary(), 13.0, inner_w),
        x,
        card.y() + 84.0,
        13.0,
        pal.ink,
    );

    // Plot area: bars + error caps + trendline + forecast.
    let plot = Rect::new(x + 8.0, card.y() + 104.0, inner_w - 16.0, card_h - 250.0);
    let n = report.points.len();
    let slots = n + report.forecast.len();
    let mut lo_v = 0.0f64;
    let mut hi_v = 0.0f64;
    for point in &report.points {
        lo_v = lo_v.min(point.value - point.error_minus);
        hi_v = hi_v.max(point.value + point.error_plus);
        if let Some(f) = point.fitted {
            lo_v = lo_v.min(f);
            hi_v = hi_v.max(f);
        }
    }
    for (_, y) in &report.forecast {
        lo_v = lo_v.min(*y);
        hi_v = hi_v.max(*y);
    }
    if hi_v - lo_v < 1e-9 {
        hi_v = lo_v + 1.0;
    }
    let pad = (hi_v - lo_v) * 0.08;
    lo_v -= pad;
    hi_v += pad;
    let y_of =
        |v: f64| -> f32 { plot.bottom() - ((v - lo_v) / (hi_v - lo_v)) as f32 * plot.height() };
    let slot_w = plot.width() / slots.max(1) as f32;
    let bar_w = (slot_w * 0.58).min(64.0);
    // Axes + zero line.
    p.line(
        Point::new(plot.x(), plot.bottom()),
        Point::new(plot.right(), plot.bottom()),
        1.4,
        pal.border_strong,
    );
    p.line(
        Point::new(plot.x(), plot.y()),
        Point::new(plot.x(), plot.bottom()),
        1.4,
        pal.border_strong,
    );
    if lo_v < 0.0 && hi_v > 0.0 {
        p.line(
            Point::new(plot.x(), y_of(0.0)),
            Point::new(plot.right(), y_of(0.0)),
            1.0,
            pal.border,
        );
    }
    let mut trend_points: Vec<Point> = Vec::new();
    for (i, point) in report.points.iter().enumerate() {
        let cx = plot.x() + slot_w * (i as f32 + 0.5);
        let top = y_of(point.value.max(0.0));
        let bottom = y_of(point.value.min(0.0));
        p.rounded_rect(
            Rect::new(cx - bar_w / 2.0, top, bar_w, (bottom - top).max(2.0)),
            3.0,
            pal.accent.with_alpha(170),
        );
        // Error cap: vertical line with end ticks.
        if point.error_plus > 0.0 || point.error_minus > 0.0 {
            let cap_top = y_of(point.value + point.error_plus);
            let cap_bottom = y_of(point.value - point.error_minus);
            p.line(
                Point::new(cx, cap_top),
                Point::new(cx, cap_bottom),
                1.8,
                pal.danger,
            );
            p.line(
                Point::new(cx - 6.0, cap_top),
                Point::new(cx + 6.0, cap_top),
                1.8,
                pal.danger,
            );
            p.line(
                Point::new(cx - 6.0, cap_bottom),
                Point::new(cx + 6.0, cap_bottom),
                1.8,
                pal.danger,
            );
        }
        if let Some(fitted) = point.fitted {
            trend_points.push(Point::new(cx, y_of(fitted)));
        }
        if !point.data_label.is_empty() {
            text.draw_center(
                p,
                &text.fit(&point.data_label, 11.0, slot_w + 24.0),
                cx,
                (top - 8.0).max(plot.y() + 10.0),
                11.0,
                pal.ink,
                false,
            );
        }
        text.draw_center(
            p,
            &text.fit(&point.label, 11.0, slot_w + 16.0),
            cx,
            plot.bottom() + 18.0,
            11.0,
            pal.muted,
            false,
        );
    }
    for (j, (_, y)) in report.forecast.iter().enumerate() {
        let cx = plot.x() + slot_w * ((n + j) as f32 + 0.5);
        trend_points.push(Point::new(cx, y_of(*y)));
        p.circle(Point::new(cx, y_of(*y)), 4.0, CRAB);
        text.draw_center(
            p,
            &crate::chart::fmt_num(*y),
            cx,
            (y_of(*y) - 10.0).max(plot.y() + 10.0),
            11.0,
            pal.ink,
            false,
        );
        text.draw_center(
            p,
            "forecast",
            cx,
            plot.bottom() + 18.0,
            11.0,
            pal.muted,
            false,
        );
    }
    for pair in trend_points.windows(2) {
        p.line(pair[0], pair[1], 2.4, CRAB);
    }
    for point in &trend_points {
        p.circle(*point, 3.0, CRAB);
    }

    let lines = report.lines(4);
    let mut ly = plot.bottom() + 44.0;
    for line in lines.iter().take(4) {
        if ly > card.bottom() - 66.0 {
            break;
        }
        text.draw(p, &text.fit(line, 12.0, inner_w), x, ly, 12.0, pal.ink);
        ly += 19.0;
    }
    app.hits.push_semantic(
        Rect::new(x, card.y() + 44.0, inner_w, (card_h - 110.0).max(24.0)),
        "chart-summary",
        HitMeta::button(format!("{title}: {}", report.lines(50).join("; ")))
            .role(ui::Role::Label)
            .disabled(true),
    );
    let cycle = app.locale.t("chart.cycle").to_string();
    draw_overlay_buttons(
        app,
        text,
        p,
        card,
        pal,
        &[("act:chart-cycle", &cycle), ("act:chart-close", "Close")],
    );
}

/// Mail-merge modal (Leap-34): mapping, per-record
/// preview and merge-to-documents plan from the shared
/// mail-merge model. Opaque card in Glass; next cycles
/// the preview record, close leaves everything unchanged.
fn draw_merge_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let Some(panel) = app.merge_panel.clone() else {
        return;
    };
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let card_w = 760.0f32.min(w - 48.0);
    let card_h = 560.0f32.min(h - 100.0);
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(
        text,
        p,
        &text.fit(app.locale.t("merge.title"), 17.0, inner_w),
        x,
        card.y() + 36.0,
        pal,
    );
    let mut ly = card.y() + 64.0;
    for line in text.wrap(app.locale.t("merge.note"), 12.0, inner_w, 3) {
        text.draw(p, &line, x, ly, 12.0, pal.muted);
        ly += 18.0;
    }
    ly += 8.0;
    let preview = preview_record(&panel.template, &panel.source, &panel.mapping, panel.record)
        .unwrap_or_else(|e| e);
    let mut lines = vec![
        format!("Mapping: {}", panel.mapping.spec()),
        format!(
            "Preview record {} of {}:",
            panel.record + 1,
            panel.source.records.len()
        ),
    ];
    lines.extend(text.wrap(&preview, 13.0, inner_w, 6));
    lines.push(panel.plan.summary());
    lines.extend(panel.plan.lines(6).into_iter().skip(1));
    for line in lines {
        if ly > card.bottom() - 70.0 {
            break;
        }
        for wrapped in text.wrap(&line, 13.0, inner_w, 3) {
            if ly > card.bottom() - 70.0 {
                break;
            }
            text.draw(p, &wrapped, x, ly, 13.0, pal.ink);
            ly += 20.0;
        }
    }
    app.hits.push_semantic(
        Rect::new(x, card.y() + 44.0, inner_w, (card_h - 110.0).max(24.0)),
        "merge-summary",
        HitMeta::button(format!(
            "{}: {}",
            app.locale.t("merge.title"),
            panel.plan.lines(50).join("; ")
        ))
        .role(ui::Role::Label)
        .disabled(true),
    );
    let next = app.locale.t("merge.next").to_string();
    draw_overlay_buttons(
        app,
        text,
        p,
        card,
        pal,
        &[("act:merge-next", &next), ("act:merge-close", "Close")],
    );
}

/// Tracked-changes modal (Leap-35): redline lines from
/// the shared model. Opaque card in Glass; accept/reject
/// all resolve pending changes, close leaves the document
/// unchanged.
fn draw_tracked_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let Some(panel) = app.tracked_panel.clone() else {
        return;
    };
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let card_w = 760.0f32.min(w - 48.0);
    let card_h = 560.0f32.min(h - 100.0);
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(
        text,
        p,
        &text.fit(app.locale.t("tracked.title"), 17.0, inner_w),
        x,
        card.y() + 36.0,
        pal,
    );
    let mut ly = card.y() + 64.0;
    for line in text.wrap(app.locale.t("tracked.note"), 12.0, inner_w, 3) {
        text.draw(p, &line, x, ly, 12.0, pal.muted);
        ly += 18.0;
    }
    ly += 8.0;
    for line in panel.lines(14) {
        if ly > card.bottom() - 70.0 {
            break;
        }
        for wrapped in text.wrap(&line, 13.0, inner_w, 3) {
            if ly > card.bottom() - 70.0 {
                break;
            }
            text.draw(p, &wrapped, x, ly, 13.0, pal.ink);
            ly += 20.0;
        }
    }
    app.hits.push_semantic(
        Rect::new(x, card.y() + 44.0, inner_w, (card_h - 110.0).max(24.0)),
        "tracked-summary",
        HitMeta::button(format!(
            "{}: {}",
            app.locale.t("tracked.title"),
            panel.lines(50).join("; ")
        ))
        .role(ui::Role::Label)
        .disabled(true),
    );
    let accept = app.locale.t("tracked.accept_all").to_string();
    let reject = app.locale.t("tracked.reject_all").to_string();
    draw_overlay_buttons(
        app,
        text,
        p,
        card,
        pal,
        &[
            ("act:tracked-accept-all", &accept),
            ("act:tracked-reject-all", &reject),
            ("act:tracked-close", "Close"),
        ],
    );
}

fn draw_whatif_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.whatif_panel.is_none() {
        return;
    }
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let card_w = 760.0f32.min(w - 48.0);
    let card_h = 400.0f32.min(h - 100.0);
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        // Modal surface is opaque in Glass too.
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(
        text,
        p,
        &text.fit(app.locale.t("whatif.title"), 17.0, inner_w),
        x,
        card.y() + 36.0,
        pal,
    );
    let mut ly = card.y() + 64.0;
    for line in text.wrap(app.locale.t("whatif.note"), 12.0, inner_w, 3) {
        text.draw(p, &line, x, ly, 12.0, pal.muted);
        ly += 18.0;
    }
    ly += 8.0;
    let lines = app.whatif_lines();
    for line in &lines {
        if ly > card.bottom() - 70.0 {
            break;
        }
        for wrapped in text.wrap(line, 13.0, inner_w, 3) {
            if ly > card.bottom() - 70.0 {
                break;
            }
            text.draw(p, &wrapped, x, ly, 13.0, pal.ink);
            ly += 20.0;
        }
    }
    app.hits.push_semantic(
        Rect::new(x, card.y() + 44.0, inner_w, (card_h - 110.0).max(24.0)),
        "whatif-summary",
        HitMeta::button(format!(
            "{}: {}",
            app.locale.t("whatif.title"),
            lines.join("; ")
        ))
        .role(ui::Role::Label)
        .disabled(true),
    );
    let cycle = app.locale.t("whatif.cycle").to_string();
    let apply = app.locale.t("whatif.apply").to_string();
    draw_overlay_buttons(
        app,
        text,
        p,
        card,
        pal,
        &[
            ("act:whatif-cycle", &cycle),
            ("act:whatif-apply", &apply),
            ("act:whatif-close", "Close"),
        ],
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_lines_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
    title_key: &str,
    note_key: &str,
    lines: &[String],
    summary_id: &str,
    buttons: &[(&str, &str)],
) {
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let card_w = 760.0f32.min(w - 48.0);
    let card_h = 400.0f32.min(h - 100.0);
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        // Modal surface is opaque in Glass too.
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(
        text,
        p,
        &text.fit(app.locale.t(title_key), 17.0, inner_w),
        x,
        card.y() + 36.0,
        pal,
    );
    let mut ly = card.y() + 64.0;
    for line in text.wrap(app.locale.t(note_key), 12.0, inner_w, 3) {
        text.draw(p, &line, x, ly, 12.0, pal.muted);
        ly += 18.0;
    }
    ly += 8.0;
    for line in lines {
        if ly > card.bottom() - 70.0 {
            break;
        }
        for wrapped in text.wrap(line, 13.0, inner_w, 3) {
            if ly > card.bottom() - 70.0 {
                break;
            }
            text.draw(p, &wrapped, x, ly, 13.0, pal.ink);
            ly += 20.0;
        }
    }
    app.hits.push_semantic(
        Rect::new(x, card.y() + 44.0, inner_w, (card_h - 110.0).max(24.0)),
        summary_id,
        HitMeta::button(format!("{}: {}", app.locale.t(title_key), lines.join("; ")))
            .role(ui::Role::Label)
            .disabled(true),
    );
    draw_overlay_buttons(app, text, p, card, pal, buttons);
}

fn draw_inspector_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.inspector_panel.is_none() {
        return;
    }
    let lines = app.inspector_lines();
    let remove = app.locale.t("inspector.remove").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "inspector.title",
        "inspector.note",
        &lines,
        "inspector-summary",
        &[
            ("act:inspector-remove", &remove),
            ("act:inspector-close", "Close"),
        ],
    );
}

fn draw_links_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.links_panel.is_none() {
        return;
    }
    let lines = app.links_lines();
    let break_label = app.locale.t("links.break").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "links.title",
        "links.note",
        &lines,
        "links-summary",
        &[
            ("act:links-break", &break_label),
            ("act:links-close", "Close"),
        ],
    );
}

fn draw_bibliography_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.bibliography_panel.is_none() {
        return;
    }
    let lines = app.bibliography_lines();
    let cite = app.locale.t("bibliography.cite").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "bibliography.title",
        "bibliography.note",
        &lines,
        "bibliography-summary",
        &[
            ("act:bibliography-cite", &cite),
            ("act:bibliography-close", "Close"),
        ],
    );
}

fn draw_pdf_options_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.pdf_options_panel.is_none() {
        return;
    }
    let lines = app.pdf_options_lines();
    let record = app.locale.t("pdfoptions.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "pdfoptions.title",
        "pdfoptions.note",
        &lines,
        "pdfoptions-summary",
        &[
            ("act:pdfoptions-record", &record),
            ("act:pdfoptions-close", "Close"),
        ],
    );
}

fn draw_figures_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.figures_panel.is_none() {
        return;
    }
    let lines = app.figures_lines();
    let insert = app.locale.t("figures.insert").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "figures.title",
        "figures.note",
        &lines,
        "figures-summary",
        &[
            ("act:figures-insert", &insert),
            ("act:figures-close", "Close"),
        ],
    );
}

fn draw_autocorrect_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.autocorrect_panel.is_none() {
        return;
    }
    let lines = app.autocorrect_lines();
    let add = app.locale.t("autocorrect.add").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "autocorrect.title",
        "autocorrect.note",
        &lines,
        "autocorrect-summary",
        &[
            ("act:autocorrect-add", &add),
            ("act:autocorrect-close", "Close"),
        ],
    );
}

fn draw_readability_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.readability_panel.is_none() {
        return;
    }
    let lines = app.readability_lines();
    let record = app.locale.t("readability.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "readability.title",
        "readability.note",
        &lines,
        "readability-summary",
        &[
            ("act:readability-record", &record),
            ("act:readability-close", "Close"),
        ],
    );
}

fn draw_subtotals_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.subtotals_panel.is_none() {
        return;
    }
    let lines = app.subtotals_lines();
    let add = app.locale.t("subtotals.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "subtotals.title",
        "subtotals.note",
        &lines,
        "subtotals-summary",
        &[
            ("act:subtotals-add", &add),
            ("act:subtotals-close", "Close"),
        ],
    );
}

fn draw_defined_names_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.defined_names_panel.is_none() {
        return;
    }
    let lines = app.defined_names_lines();
    let record = app.locale.t("defined_names.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "defined_names.title",
        "defined_names.note",
        &lines,
        "defined-names-summary",
        &[
            ("act:defined-names-record", &record),
            ("act:defined-names-close", "Close"),
        ],
    );
}

fn draw_consolidation_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.consolidation_panel.is_none() {
        return;
    }
    let lines = app.consolidation_lines();
    let record = app.locale.t("consolidation.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "consolidation.title",
        "consolidation.note",
        &lines,
        "consolidation-summary",
        &[
            ("act:consolidation-record", &record),
            ("act:consolidation-close", "Close"),
        ],
    );
}

fn draw_handouts_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.handouts_panel.is_none() {
        return;
    }
    let lines = app.handouts_lines();
    let record = app.locale.t("handouts.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "handouts.title",
        "handouts.note",
        &lines,
        "handouts-summary",
        &[
            ("act:handouts-record", &record),
            ("act:handouts-close", "Close"),
        ],
    );
}

fn draw_slide_master_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.slide_master_panel.is_none() {
        return;
    }
    let lines = app.slide_master_lines();
    let record = app.locale.t("slide_master.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "slide_master.title",
        "slide_master.note",
        &lines,
        "slide-master-summary",
        &[
            ("act:slide-master-record", &record),
            ("act:slide-master-close", "Close"),
        ],
    );
}

fn draw_print_titles_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.print_titles_panel.is_none() {
        return;
    }
    let lines = app.print_titles_lines();
    let record = app.locale.t("print_titles.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "print_titles.title",
        "print_titles.note",
        &lines,
        "print-titles-summary",
        &[
            ("act:print-titles-record", &record),
            ("act:print-titles-close", "Close"),
        ],
    );
}

fn draw_theme_variants_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.theme_variants_panel.is_none() {
        return;
    }
    let lines = app.theme_variants_lines();
    let record = app.locale.t("theme_variants.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "theme_variants.title",
        "theme_variants.note",
        &lines,
        "theme-variants-summary",
        &[
            ("act:theme-variants-record", &record),
            ("act:theme-variants-close", "Close"),
        ],
    );
}

fn draw_cf_manager_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.cf_manager_panel.is_none() {
        return;
    }
    let lines = app.cf_manager_lines();
    let record = app.locale.t("cf_manager.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "cf_manager.title",
        "cf_manager.note",
        &lines,
        "cf-manager-summary",
        &[
            ("act:cf-manager-record", &record),
            ("act:cf-manager-close", "Close"),
        ],
    );
}

fn draw_cross_refs_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.cross_refs_panel.is_none() {
        return;
    }
    let lines = app.cross_refs_lines();
    let record = app.locale.t("cross_refs.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "cross_refs.title",
        "cross_refs.note",
        &lines,
        "cross-refs-summary",
        &[
            ("act:cross-refs-record", &record),
            ("act:cross-refs-close", "Close"),
        ],
    );
}

fn draw_slide_animation_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.slide_animation_panel.is_none() {
        return;
    }
    let lines = app.slide_animation_lines();
    let record = app.locale.t("slide_animation.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "slide_animation.title",
        "slide_animation.note",
        &lines,
        "slide-animation-summary",
        &[
            ("act:slide-animation-record", &record),
            ("act:slide-animation-close", "Close"),
        ],
    );
}

fn draw_slide_transitions_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.slide_transitions_panel.is_none() {
        return;
    }
    let lines = app.slide_transitions_lines();
    let record = app.locale.t("slide_transitions.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "slide_transitions.title",
        "slide_transitions.note",
        &lines,
        "slide-transitions-summary",
        &[
            ("act:slide-transitions-record", &record),
            ("act:slide-transitions-close", "Close"),
        ],
    );
}

fn draw_dv_manager_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.dv_manager_panel.is_none() {
        return;
    }
    let lines = app.dv_manager_lines();
    let record = app.locale.t("dv_manager.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "dv_manager.title",
        "dv_manager.note",
        &lines,
        "dv-manager-summary",
        &[
            ("act:dv-manager-record", &record),
            ("act:dv-manager-close", "Close"),
        ],
    );
}

fn draw_data_connections_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.data_connections_panel.is_none() {
        return;
    }
    let lines = app.data_connections_lines();
    let record = app.locale.t("data_connections.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "data_connections.title",
        "data_connections.note",
        &lines,
        "data-connections-summary",
        &[
            ("act:data-connections-record", &record),
            ("act:data-connections-close", "Close"),
        ],
    );
}

fn draw_presenter_view_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.presenter_view_panel.is_none() {
        return;
    }
    let lines = app.presenter_view_lines();
    let record = app.locale.t("presenter_view.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "presenter_view.title",
        "presenter_view.note",
        &lines,
        "presenter-view-summary",
        &[
            ("act:presenter-view-record", &record),
            ("act:presenter-view-close", "Close"),
        ],
    );
}

fn draw_master_document_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.master_document_panel.is_none() {
        return;
    }
    let lines = app.master_document_lines();
    let record = app.locale.t("master_document.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "master_document.title",
        "master_document.note",
        &lines,
        "master-document-summary",
        &[
            ("act:master-document-record", &record),
            ("act:master-document-close", "Close"),
        ],
    );
}

fn draw_custom_shows_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.custom_shows_panel.is_none() {
        return;
    }
    let lines = app.custom_shows_lines();
    let record = app.locale.t("custom_shows.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "custom_shows.title",
        "custom_shows.note",
        &lines,
        "custom-shows-summary",
        &[
            ("act:custom-shows-record", &record),
            ("act:custom-shows-close", "Close"),
        ],
    );
}

fn draw_sparklines_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.sparklines_panel.is_none() {
        return;
    }
    let lines = app.sparklines_lines();
    let record = app.locale.t("sparklines.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "sparklines.title",
        "sparklines.note",
        &lines,
        "sparklines-summary",
        &[
            ("act:sparklines-record", &record),
            ("act:sparklines-close", "Close"),
        ],
    );
}

fn draw_solver_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.solver_panel.is_none() {
        return;
    }
    let lines = app.solver_lines();
    let record = app.locale.t("solver.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "solver.title",
        "solver.note",
        &lines,
        "solver-summary",
        &[
            ("act:solver-record", &record),
            ("act:solver-close", "Close"),
        ],
    );
}
fn draw_text_boxes_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.text_boxes_panel.is_none() {
        return;
    }
    let lines = app.text_boxes_lines();
    let record = app.locale.t("text_boxes.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "text_boxes.title",
        "text_boxes.note",
        &lines,
        "text-boxes-summary",
        &[
            ("act:text-boxes-record", &record),
            ("act:text-boxes-close", "Close"),
        ],
    );
}
fn draw_equations_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.equations_panel.is_none() {
        return;
    }
    let lines = app.equations_lines();
    let record = app.locale.t("equations.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "equations.title",
        "equations.note",
        &lines,
        "equations-summary",
        &[
            ("act:equations-record", &record),
            ("act:equations-close", "Close"),
        ],
    );
}
fn draw_array_formulas_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.array_formulas_panel.is_none() {
        return;
    }
    let lines = app.array_formulas_lines();
    let record = app.locale.t("array_formulas.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "array_formulas.title",
        "array_formulas.note",
        &lines,
        "array-formulas-summary",
        &[
            ("act:array-formulas-record", &record),
            ("act:array-formulas-close", "Close"),
        ],
    );
}
fn draw_writer_sections_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.writer_sections_panel.is_none() {
        return;
    }
    let lines = app.writer_sections_lines();
    let record = app.locale.t("writer_sections.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "writer_sections.title",
        "writer_sections.note",
        &lines,
        "writer-sections-summary",
        &[
            ("act:writer-sections-record", &record),
            ("act:writer-sections-close", "Close"),
        ],
    );
}

fn draw_footnote_manager_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.footnote_manager_panel.is_none() {
        return;
    }
    let lines = app.footnote_manager_lines();
    let record = app.locale.t("footnote_manager.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "footnote_manager.title",
        "footnote_manager.note",
        &lines,
        "footnote-manager-summary",
        &[
            ("act:footnote-manager-record", &record),
            ("act:footnote-manager-close", "Close"),
        ],
    );
}

fn draw_doc_properties_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.doc_properties_panel.is_none() {
        return;
    }
    let lines = app.doc_properties_lines();
    let record = app.locale.t("doc_properties.record").to_string();
    draw_lines_overlay(
        app,
        text,
        p,
        w,
        h,
        pal,
        glass,
        "doc_properties.title",
        "doc_properties.note",
        &lines,
        "doc-properties-summary",
        &[
            ("act:doc-properties-record", &record),
            ("act:doc-properties-close", "Close"),
        ],
    );
}

fn draw_print_overlay(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let Some(preview) = app.print_panel.clone() else {
        return;
    };
    p.fill_rect(
        Rect::new(0.0, chrome::title_h(), w, h - chrome::title_h()),
        Color::BLACK.with_alpha(96),
    );
    let mut lines = preview.honesty_lines();
    for page in preview.pages.iter().take(6) {
        let first = page
            .lines
            .first()
            .map(|l| l.text.clone())
            .unwrap_or_default();
        lines.push(format!(
            "Page {}: {} line(s) - {}",
            page.number,
            page.lines.len(),
            first
        ));
    }
    if preview.page_count() > 6 {
        lines.push(format!("... and {} more page(s)", preview.page_count() - 6));
    }
    let card_w = 680.0f32.min(w - 48.0);
    let card_h = (150.0 + lines.len() as f32 * 23.0).min(h - 120.0);
    let card = Rect::new((w - card_w) / 2.0, (h - card_h) / 2.0, card_w, card_h);
    chrome::card(p, card, pal, glass);
    if glass {
        // Modal surface is opaque in Glass too.
        p.rounded_rect(card, 12.0, pal.paper);
        p.border(card, 12.0, 1.2, pal.border_strong);
    }
    let x = card.x() + 24.0;
    let inner_w = card_w - 48.0;
    chrome::heading(
        text,
        p,
        app.locale.t("writer.print_title"),
        x,
        card.y() + 34.0,
        pal,
    );
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            &text.fit(line, 13.0, inner_w),
            x,
            card.y() + 66.0 + i as f32 * 23.0,
            13.0,
            pal.ink,
        );
    }
    app.hits.push_semantic(
        Rect::new(x, card.y() + 44.0, inner_w, (card_h - 110.0).max(24.0)),
        "print-summary",
        HitMeta::button(format!(
            "{}: {}",
            app.locale.t("writer.print_title"),
            lines.join("; ")
        ))
        .role(ui::Role::Label)
        .disabled(true),
    );
    let paper_label = format!(
        "{}: {}",
        app.locale.chrome("Paper"),
        preview.setup.paper.label()
    );
    draw_overlay_buttons(
        app,
        text,
        p,
        card,
        pal,
        &[
            ("act:print-paper", paper_label.as_str()),
            ("act:print-export", app.locale.chrome("Export PDF")),
            ("act:print-close", "Close"),
        ],
    );
}

fn draw_overlay_buttons(
    app: &mut OfficeApp,
    text: &Text,
    p: &mut Painter,
    card: Rect,
    pal: &Pal,
    buttons: &[(&str, &str)],
) {
    let mut bx = card.right() - 24.0;
    for (i, (id, label)) in buttons.iter().enumerate().rev() {
        let bw = text.width(label, 13.0) + 36.0;
        bx -= bw;
        let r = Rect::new(bx, card.bottom() - 54.0, bw, 36.0);
        let primary = i == buttons.len() - 1;
        if primary {
            p.rounded_rect_gradient(r, 9.0, pal.accent_top, pal.accent);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 9.0, pal.hover);
            p.border(r, 9.0, 1.0, pal.border);
        } else {
            p.rounded_rect(r, 9.0, pal.chip);
            p.border(r, 9.0, 1.0, pal.border);
        }
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 4.5,
            13.0,
            if primary { Color::WHITE } else { pal.ink },
            primary,
        );
        app.hits.push_semantic(r, *id, HitMeta::button(*label));
        bx -= 10.0;
    }
}

// ---------------- top-level draw ----------------

pub fn draw(app: &mut OfficeApp, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    // High contrast / reduced transparency resolve through
    // SuiteA11y, not beside it.
    let pal = app.a11y.palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    let title = app.title();
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        &title,
        app.subtitle(),
        app.kind,
        &pal,
        &mut app.hits,
    );
    let content_top = draw_ribbon(app, text, &mut p, w, &pal, glass);
    let area = Rect::new(
        16.0,
        content_top,
        w - 32.0,
        h - chrome::status_h() - content_top - 12.0,
    );
    if app.presenting && app.mode == AppMode::Slides {
        draw_presenter(app, text, &mut p, area, &pal);
    } else {
        match app.mode {
            AppMode::Writer => draw_writer(app, text, &mut p, area, &pal, glass),
            AppMode::Sheets => draw_sheets(app, text, &mut p, area, &pal, glass),
            AppMode::Slides => draw_slides(app, text, &mut p, area, &pal, glass),
        }
    }
    let right = format!(
        "{}{}",
        if app.dirty { "Unsaved \u{2022}  " } else { "" },
        match app.mode {
            AppMode::Writer => format!(
                "{} words  ·  Ctrl+O open  ·  Ctrl+S save",
                app.doc.word_count()
            ),
            AppMode::Sheets => {
                let sel = app.sheet.selected;
                format!(
                    "{} = {}  ·  Enter commits",
                    sel.name(),
                    app.sheet.display(sel)
                )
            }
            AppMode::Slides => format!(
                "Slide {} of {}  ·  {} words",
                app.deck.current + 1,
                app.deck.slides.len(),
                app.deck.word_count()
            ),
        }
    );
    draw_open_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_lint_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_dv_picker_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_rules_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_info_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_chart_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_merge_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_tracked_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_whatif_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_inspector_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_links_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_bibliography_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_pdf_options_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_figures_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_autocorrect_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_readability_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_subtotals_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_defined_names_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_consolidation_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_handouts_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_slide_master_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_print_titles_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_theme_variants_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_cf_manager_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_cross_refs_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_slide_animation_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_slide_transitions_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_writer_sections_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_footnote_manager_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_doc_properties_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_presenter_view_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_data_connections_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_dv_manager_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_master_document_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_custom_shows_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_sparklines_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_array_formulas_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_equations_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_text_boxes_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_solver_overlay(app, text, &mut p, w, h, &pal, glass);
    draw_print_overlay(app, text, &mut p, w, h, &pal, glass);
    let status = app.status.clone();
    chrome::draw_statusbar(text, &mut p, w, h, &status, &right, app.kind, &pal);
    app.hits.push_semantic(
        Rect::new(
            16.0,
            h - chrome::status_h(),
            (w - 32.0).max(80.0),
            chrome::status_h(),
        ),
        "status",
        HitMeta::button(format!("Status: {status}"))
            .role(ui::Role::StatusBar)
            .disabled(true),
    );
    // One registry for pointer, keyboard and AT.
    app.a11y.sync_hits(&app.hits);
    app.a11y.draw_focus_ring(&mut p, &pal);
    if let (Some(node), _issues) = app.a11y.publish("Crabby Office", Rect::new(0.0, 0.0, w, h)) {
        app.a11y_shared.set(node);
    }
    let _ = Btn::Normal;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn payload_write_never_follows_a_planted_symlink() {
        let dir = std::env::temp_dir().join(format!("crabby-office-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep me").unwrap();
        let target = dir.join("document.crabby");
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        write_payload_atomic(&target, b"payload").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        assert_eq!(std::fs::read(&target).unwrap(), b"payload");
        assert!(!std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        // Overwriting our own previous save still works.
        write_payload_atomic(&target, b"payload v2").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"payload v2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_switch_and_theme_hits() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.activate("app:sheets");
        assert_eq!(app.mode, AppMode::Sheets);
        app.activate("theme:glass");
        assert_eq!(app.kind, ThemeKind::Glass);
        app.activate("cell:D8");
        assert_eq!(app.sheet.selected, CellAddr::parse("D8").unwrap());
        app.activate("app:slides");
        app.activate("slide:0");
        assert_eq!(app.deck.current, 0);
    }

    #[test]
    fn leap33_chart_panel_cycles_and_sheet_unchanged() {
        let mut app = OfficeApp::new(ThemeKind::Glass, AppMode::Sheets, true);
        for (i, (m, v)) in [("Jan", "120"), ("Feb", "165"), ("Mar", "240")]
            .iter()
            .enumerate()
        {
            app.sheet.set(CellAddr::new(0, 20 + i as u32), *m);
            app.sheet.set(CellAddr::new(1, 20 + i as u32), *v);
        }
        app.sheet.selected = CellAddr::new(1, 22);
        app.sheet_anchor = Some(CellAddr::new(0, 20));
        let dirty_before = app.dirty;
        app.activate("act:chart");
        let panel = app.chart_panel.clone().expect("chart panel");
        assert_eq!(panel.report.points.len(), 3);
        assert_eq!(panel.report.forecast.len(), 2);
        app.activate("act:chart-cycle");
        assert!(app.chart_panel.is_some());
        assert_eq!(app.dirty, dirty_before);
        app.escape();
        assert!(app.chart_panel.is_none());
    }

    #[test]
    fn leap35_tracked_panel_demo_refuses_and_real_applies() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.doc = crate::writer::Document::from_plain_text(
            "Report",
            "Quarterly report\nRevenue grew.\nOutlook is stable.",
        );
        let before = app.doc.plain_text();
        app.activate("act:tracked-changes");
        let panel = app.tracked_panel.clone().expect("tracked panel");
        assert!(panel.pending_count() >= 2);
        app.activate("act:tracked-accept-all");
        assert_eq!(app.doc.plain_text(), before, "demo applies nothing");
        app.activate("act:tracked-close");
        assert!(app.tracked_panel.is_none());
        // Real (non-demo) app applies the final blocks.
        let mut real = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        real.doc = crate::writer::Document::from_plain_text("Report", "Alpha\nBeta");
        real.begin_tracked_changes_with(vec!["Alpha".into(), "Beta revised".into()], "Ada");
        real.resolve_tracked_all(true);
        assert!(real.doc.plain_text().contains("Beta revised"));
        assert!(real.dirty);
    }

    #[test]
    fn leap36_whatif_panel_demo_refuses_and_real_applies() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        app.activate("act:what-if");
        assert!(app.whatif_panel.is_some());
        let lines = app.whatif_lines().join("\n");
        assert!(lines.contains("Scenario Growth"), "{lines}");
        app.activate("act:whatif-cycle");
        assert!(app.whatif_lines().join("\n").contains("Goal seek"));
        app.activate("act:whatif-cycle");
        assert!(app.whatif_lines().join("\n").contains("Data table"));
        app.activate("act:whatif-apply");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert_eq!(
            app.whatif_panel.as_ref().unwrap().variables["units"],
            400.0,
            "demo applies nothing"
        );
        app.activate("act:whatif-close");
        assert!(app.whatif_panel.is_none());
        // Real app: two-step apply writes the model values.
        let mut real = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        real.begin_what_if();
        real.apply_what_if();
        assert!(real.whatif_pending_apply);
        real.apply_what_if();
        assert_eq!(
            real.whatif_panel.as_ref().unwrap().variables["units"],
            600.0
        );
        assert!(real.dirty);
    }

    #[test]
    fn leap37_inspector_and_links_panels_demo_refuse_real_apply() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.activate("act:inspector");
        assert!(app.inspector_panel.is_some());
        assert!(app.inspector_lines().join("\n").contains("revisions: 7"));
        app.activate("act:inspector-remove");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert_eq!(
            app.inspector_panel
                .as_ref()
                .unwrap()
                .category_total(InspectorCategory::Comments),
            3,
            "demo removes nothing"
        );
        app.activate("act:inspector-close");
        assert!(app.inspector_panel.is_none());
        app.activate("act:external-links");
        assert!(app.links_panel.is_some());
        assert!(app.links_lines().join("\n").contains("Budget workbook"));
        app.activate("act:links-break");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        app.activate("act:links-close");
        assert!(app.links_panel.is_none());
        // Real app: two-step remove + break apply to the model.
        let mut real = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        real.begin_inspector();
        real.apply_inspector_remove();
        assert!(real.inspector_pending_remove);
        real.apply_inspector_remove();
        assert_eq!(
            real.inspector_panel
                .as_ref()
                .unwrap()
                .category_total(InspectorCategory::Comments),
            0
        );
        real.escape();
        real.begin_links();
        real.apply_links_break();
        assert!(real.links_pending_break);
        real.apply_links_break();
        assert_eq!(
            real.links_panel
                .as_ref()
                .unwrap()
                .get("Budget workbook")
                .unwrap()
                .state,
            crate::external_links::LinkState::Broken
        );
    }

    #[test]
    fn leap38_bibliography_and_pdf_options_panels_demo_refuse_real_apply() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.activate("act:bibliography");
        assert!(app.bibliography_panel.is_some());
        assert!(app
            .bibliography_lines()
            .join("\n")
            .contains("Uncited source"));
        app.activate("act:bibliography-cite");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert_eq!(
            app.bibliography_panel
                .as_ref()
                .unwrap()
                .get("smith2024")
                .unwrap()
                .citations,
            3,
            "demo cites nothing"
        );
        app.activate("act:bibliography-close");
        assert!(app.bibliography_panel.is_none());
        app.activate("act:pdf-options");
        assert!(app.pdf_options_panel.is_some());
        assert!(app.pdf_options_lines().join("\n").contains("pages 1-12"));
        app.activate("act:pdfoptions-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        app.activate("act:pdfoptions-close");
        assert!(app.pdf_options_panel.is_none());
        // Real app: two-step cite + record apply to the model.
        let mut real = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        real.begin_bibliography();
        real.apply_bibliography_cite();
        assert!(real.bibliography_pending_cite);
        real.apply_bibliography_cite();
        assert_eq!(
            real.bibliography_panel
                .as_ref()
                .unwrap()
                .get("smith2024")
                .unwrap()
                .citations,
            4
        );
        real.escape();
        real.begin_pdf_options();
        real.apply_pdf_options_record();
        assert!(real.pdf_options_pending_record);
        real.apply_pdf_options_record();
        assert!(real.status.contains("Recorded options"), "{}", real.status);
    }

    #[test]
    fn leap44_transitions_sections_notes_props_panels_demo_refuse_real_apply() {
        for (mode, action, needle) in [
            (
                AppMode::Slides,
                "act:slide-transitions",
                "missing-transition:",
            ),
            (AppMode::Writer, "act:writer-sections", "missing-header:"),
            (AppMode::Writer, "act:footnote-manager", "duplicate-marker:"),
            (AppMode::Writer, "act:doc-properties", "missing-standard:"),
        ] {
            let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
            app.activate(action);
            let lines = match action {
                "act:slide-transitions" => app.slide_transitions_lines(),
                "act:writer-sections" => app.writer_sections_lines(),
                "act:footnote-manager" => app.footnote_manager_lines(),
                _ => app.doc_properties_lines(),
            };
            assert!(lines.join("\n").contains(needle), "{action}: {lines:?}");
            app.activate(&format!("{action}-record"));
            assert!(
                app.status.contains("in-memory only"),
                "{action}: {}",
                app.status
            );
            app.activate(&format!("{action}-close"));
        }
        let mut slides = OfficeApp::new(ThemeKind::Light, AppMode::Slides, false);
        slides.begin_slide_transitions();
        slides.apply_slide_transitions_record();
        assert!(slides.slide_transitions_pending_record);
        slides.apply_slide_transitions_record();
        assert_eq!(
            slides
                .slide_transitions_panel
                .as_ref()
                .unwrap()
                .entries
                .len(),
            4
        );
        let mut writer = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        writer.begin_writer_sections();
        writer.apply_writer_sections_record();
        writer.apply_writer_sections_record();
        assert_eq!(
            writer.writer_sections_panel.as_ref().unwrap().entries.len(),
            4
        );
        writer.escape();
        writer.begin_footnote_manager();
        writer.apply_footnote_manager_record();
        writer.apply_footnote_manager_record();
        assert_eq!(
            writer
                .footnote_manager_panel
                .as_ref()
                .unwrap()
                .entries
                .len(),
            5
        );
        writer.escape();
        writer.begin_doc_properties();
        writer.apply_doc_properties_record();
        writer.apply_doc_properties_record();
        assert_eq!(
            writer.doc_properties_panel.as_ref().unwrap().entries.len(),
            7
        );
    }

    #[test]
    fn leap45_dv_connections_presenter_panels_demo_refuse_real_apply() {
        for (mode, action, needle) in [
            (AppMode::Sheets, "act:dv-manager", "invalid-cell: B2=-3"),
            (
                AppMode::Sheets,
                "act:data-connections",
                "broken: connection ledger",
            ),
            (
                AppMode::Slides,
                "act:presenter-view",
                "rehearsal-over: slide 2",
            ),
        ] {
            let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
            app.activate(action);
            let lines = match action {
                "act:dv-manager" => app.dv_manager_lines(),
                "act:data-connections" => app.data_connections_lines(),
                _ => app.presenter_view_lines(),
            };
            assert!(lines.join("\n").contains(needle), "{action}: {lines:?}");
            app.activate(&format!("{action}-record"));
            assert!(
                app.status.contains("in-memory only"),
                "{action}: {}",
                app.status
            );
            app.activate(&format!("{action}-close"));
        }
        let mut sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        sheets.begin_dv_manager();
        sheets.apply_dv_manager_record();
        assert!(sheets.dv_manager_pending_record);
        sheets.apply_dv_manager_record();
        assert_eq!(sheets.dv_manager_panel.as_ref().unwrap().entries.len(), 4);
        sheets.escape();
        sheets.begin_data_connections();
        sheets.apply_data_connections_record();
        sheets.apply_data_connections_record();
        assert_eq!(
            sheets
                .data_connections_panel
                .as_ref()
                .unwrap()
                .entries
                .len(),
            4
        );
        let mut slides = OfficeApp::new(ThemeKind::Light, AppMode::Slides, false);
        slides.begin_presenter_view();
        slides.apply_presenter_view_record();
        slides.apply_presenter_view_record();
        assert_eq!(
            slides.presenter_view_panel.as_ref().unwrap().entries.len(),
            4
        );
    }

    #[test]
    fn leap46_master_custom_sparkline_panels_demo_refuse_real_apply() {
        for (mode, action, needle) in [
            (
                AppMode::Writer,
                "act:master-document",
                "order-gap: included order(s) 3",
            ),
            (
                AppMode::Slides,
                "act:custom-shows",
                "beyond-deck: show \"Appendix tour\"",
            ),
            (AppMode::Sheets, "act:sparklines", "flat: sparkline B4"),
        ] {
            let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
            app.activate(action);
            let lines = match action {
                "act:master-document" => app.master_document_lines(),
                "act:custom-shows" => app.custom_shows_lines(),
                _ => app.sparklines_lines(),
            };
            assert!(lines.join("\n").contains(needle), "{action}: {lines:?}");
            app.activate(&format!("{action}-record"));
            assert!(
                app.status.contains("in-memory only"),
                "{action}: {}",
                app.status
            );
            app.activate(&format!("{action}-close"));
        }
        let mut writer = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        writer.begin_master_document();
        writer.apply_master_document_record();
        assert!(writer.master_document_pending_record);
        writer.apply_master_document_record();
        assert_eq!(
            writer.master_document_panel.as_ref().unwrap().entries.len(),
            5
        );
        let mut slides = OfficeApp::new(ThemeKind::Light, AppMode::Slides, false);
        slides.begin_custom_shows();
        slides.apply_custom_shows_record();
        slides.apply_custom_shows_record();
        assert_eq!(slides.custom_shows_panel.as_ref().unwrap().entries.len(), 4);
        let mut sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        sheets.begin_sparklines();
        sheets.apply_sparklines_record();
        sheets.apply_sparklines_record();
        assert_eq!(sheets.sparklines_panel.as_ref().unwrap().entries.len(), 4);
    }

    #[test]
    fn leap47_solver_textbox_equation_array_panels_demo_refuse_real_apply() {
        for (mode, action, needle) in [
            (AppMode::Sheets, "act:solver", "unreachable: solver Revenue"),
            (
                AppMode::Writer,
                "act:text-boxes",
                "too-wide: text box Sidebar",
            ),
            (
                AppMode::Writer,
                "act:equations",
                "broken: equation Integral",
            ),
            (
                AppMode::Sheets,
                "act:array-formulas",
                "blocked: array formula F2",
            ),
        ] {
            let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
            app.activate(action);
            let lines = match action {
                "act:solver" => app.solver_lines(),
                "act:text-boxes" => app.text_boxes_lines(),
                "act:equations" => app.equations_lines(),
                _ => app.array_formulas_lines(),
            };
            assert!(lines.join("\n").contains(needle), "{action}: {lines:?}");
            app.activate(&format!("{action}-record"));
            assert!(
                app.status.contains("in-memory only"),
                "{action}: {}",
                app.status
            );
            app.activate(&format!("{action}-close"));
        }
        let mut sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        sheets.begin_solver();
        sheets.apply_solver_record();
        sheets.apply_solver_record();
        assert_eq!(sheets.solver_panel.as_ref().unwrap().entries.len(), 4);
        sheets.begin_array_formulas();
        sheets.apply_array_formulas_record();
        sheets.apply_array_formulas_record();
        assert_eq!(
            sheets.array_formulas_panel.as_ref().unwrap().entries.len(),
            4
        );
        let mut writer = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        writer.begin_text_boxes();
        writer.apply_text_boxes_record();
        writer.apply_text_boxes_record();
        assert_eq!(writer.text_boxes_panel.as_ref().unwrap().entries.len(), 4);
        writer.begin_equations();
        writer.apply_equations_record();
        writer.apply_equations_record();
        assert_eq!(writer.equations_panel.as_ref().unwrap().entries.len(), 4);
    }
    #[test]
    fn leap46_ribbon_hits_do_not_overlap_at_1280_and_760() {
        for (mode, tab, want) in [
            (AppMode::Writer, 2usize, "act:master-document"),
            (AppMode::Sheets, 2, "act:sparklines"),
            (AppMode::Slides, 3, "act:custom-shows"),
        ] {
            for width in [1280.0f32, 760.0] {
                let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
                app.ribbon_tab = tab;
                let text = Text::load();
                let mut fb = Framebuffer::new(width as u32, 820);
                draw(&mut app, &text, &mut fb, width, 820.0, 1.0);
                let rects: Vec<(&str, Rect)> = app
                    .hits
                    .entries()
                    .filter(|(_, id, _)| id.starts_with("act:"))
                    .map(|(rect, id, _)| (id, rect))
                    .collect();
                assert!(!rects.is_empty(), "{mode:?} tab {tab} width {width}");
                for (i, (id_a, a)) in rects.iter().enumerate() {
                    assert!(
                        a.x() >= 0.0 && a.right() <= width && a.width() > 0.0,
                        "{id_a} escapes {width}px window: {a:?}"
                    );
                    for (id_b, b) in &rects[i + 1..] {
                        let overlap = a.x() < b.right()
                            && b.x() < a.right()
                            && a.y() < b.bottom()
                            && b.y() < a.bottom();
                        assert!(
                            !overlap,
                            "{id_a} overlaps {id_b} at {width}px in {mode:?} tab {tab}"
                        );
                    }
                }
                if width == 1280.0 {
                    let ids: Vec<&str> = rects.iter().map(|(id, _)| *id).collect();
                    assert!(ids.contains(&want), "{ids:?}");
                }
            }
        }
    }

    #[test]
    fn leap45_ribbon_hits_do_not_overlap_at_1280_and_760() {
        for (mode, tab) in [(AppMode::Sheets, 2usize), (AppMode::Slides, 3)] {
            for width in [1280.0f32, 760.0] {
                let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
                app.ribbon_tab = tab;
                let text = Text::load();
                let mut fb = Framebuffer::new(width as u32, 820);
                draw(&mut app, &text, &mut fb, width, 820.0, 1.0);
                let rects: Vec<(&str, Rect)> = app
                    .hits
                    .entries()
                    .filter(|(_, id, _)| id.starts_with("act:"))
                    .map(|(rect, id, _)| (id, rect))
                    .collect();
                assert!(!rects.is_empty(), "{mode:?} tab {tab} width {width}");
                for (i, (id_a, a)) in rects.iter().enumerate() {
                    assert!(
                        a.x() >= 0.0 && a.right() <= width && a.width() > 0.0,
                        "{id_a} escapes {width}px window: {a:?}"
                    );
                    for (id_b, b) in &rects[i + 1..] {
                        let overlap = a.x() < b.right()
                            && b.x() < a.right()
                            && a.y() < b.bottom()
                            && b.y() < a.bottom();
                        assert!(
                            !overlap,
                            "{id_a} overlaps {id_b} at {width}px in {mode:?} tab {tab}"
                        );
                    }
                }
                if width == 1280.0 {
                    let ids: Vec<&str> = rects.iter().map(|(id, _)| *id).collect();
                    if mode == AppMode::Sheets {
                        assert!(ids.contains(&"act:dv-manager"), "{ids:?}");
                        assert!(ids.contains(&"act:data-connections"), "{ids:?}");
                    } else {
                        assert!(ids.contains(&"act:presenter-view"), "{ids:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn leap44_ribbon_hits_do_not_overlap_at_1280_and_760() {
        for (mode, tab) in [(AppMode::Writer, 2usize), (AppMode::Slides, 3)] {
            for width in [1280.0f32, 760.0] {
                let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
                app.ribbon_tab = tab;
                let text = Text::load();
                let mut fb = Framebuffer::new(width as u32, 820);
                draw(&mut app, &text, &mut fb, width, 820.0, 1.0);
                let rects: Vec<(&str, Rect)> = app
                    .hits
                    .entries()
                    .filter(|(_, id, _)| id.starts_with("act:"))
                    .map(|(rect, id, _)| (id, rect))
                    .collect();
                assert!(!rects.is_empty(), "{mode:?} tab {tab} width {width}");
                for (i, (id_a, a)) in rects.iter().enumerate() {
                    assert!(
                        a.x() >= 0.0 && a.right() <= width && a.width() > 0.0,
                        "{id_a} escapes {width}px window: {a:?}"
                    );
                    for (id_b, b) in &rects[i + 1..] {
                        let overlap = a.x() < b.right()
                            && b.x() < a.right()
                            && a.y() < b.bottom()
                            && b.y() < a.bottom();
                        assert!(
                            !overlap,
                            "{id_a} overlaps {id_b} at {width}px in {mode:?} tab {tab}"
                        );
                    }
                }
                if width == 1280.0 {
                    let ids: Vec<&str> = rects.iter().map(|(id, _)| *id).collect();
                    if mode == AppMode::Writer {
                        for want in [
                            "act:writer-sections",
                            "act:footnote-manager",
                            "act:doc-properties",
                        ] {
                            assert!(ids.contains(&want), "{want} missing at 1280px: {ids:?}");
                        }
                    } else {
                        assert!(ids.contains(&"act:slide-transitions"), "{ids:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn leap43_theme_cf_xref_animation_panels_demo_refuse_real_apply() {
        // (mode, action, needle in demo lines)
        for (mode, action, needle) in [
            (
                AppMode::Slides,
                "act:theme-variants",
                "missing-slot: variant",
            ),
            (AppMode::Sheets, "act:cf-manager", "invalid-ref: rule"),
            (AppMode::Writer, "act:cross-refs", "dangling: reference"),
            (AppMode::Slides, "act:slide-animation", "orphan-trigger:"),
        ] {
            let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
            app.activate(action);
            let lines = match action {
                "act:theme-variants" => app.theme_variants_lines(),
                "act:cf-manager" => app.cf_manager_lines(),
                "act:cross-refs" => app.cross_refs_lines(),
                _ => app.slide_animation_lines(),
            };
            assert!(lines.join("\n").contains(needle), "{action}: {lines:?}");
            app.activate(&format!("{action}-record"));
            assert!(
                app.status.contains("in-memory only"),
                "{action}: {}",
                app.status
            );
            app.activate(&format!("{action}-close"));
        }
        // Real apps: two-step records apply in the model.
        let mut slides = OfficeApp::new(ThemeKind::Light, AppMode::Slides, false);
        slides.begin_theme_variants();
        slides.apply_theme_variants_record();
        assert!(slides.theme_variants_pending_record);
        slides.apply_theme_variants_record();
        assert_eq!(
            slides.theme_variants_panel.as_ref().unwrap().variants.len(),
            4
        );
        slides.escape();
        slides.begin_slide_animation();
        slides.apply_slide_animation_record();
        slides.apply_slide_animation_record();
        assert_eq!(
            slides
                .slide_animation_panel
                .as_ref()
                .unwrap()
                .animations
                .len(),
            5
        );
        let mut sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        sheets.begin_cf_manager();
        sheets.apply_cf_manager_record();
        sheets.apply_cf_manager_record();
        assert_eq!(sheets.cf_manager_panel.as_ref().unwrap().rules.len(), 5);
        let mut writer = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        writer.begin_cross_refs();
        writer.apply_cross_refs_record();
        writer.apply_cross_refs_record();
        assert_eq!(writer.cross_refs_panel.as_ref().unwrap().targets.len(), 6);
    }

    #[test]
    fn leap43_ribbon_hits_do_not_overlap_at_1280_and_760() {
        // New Leap-43 buttons sit early in their ribbon rows;
        // every act: hit rect must be pairwise disjoint and
        // inside the window at both widths (overflow buttons
        // clip out of the registry rather than overlapping).
        for (mode, tab) in [
            (AppMode::Writer, 2usize),
            (AppMode::Sheets, 2),
            (AppMode::Slides, 3),
        ] {
            for width in [1280.0f32, 760.0] {
                let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
                app.ribbon_tab = tab;
                let text = Text::load();
                let mut fb = Framebuffer::new(width as u32, 820);
                draw(&mut app, &text, &mut fb, width, 820.0, 1.0);
                let rects: Vec<(&str, Rect)> = app
                    .hits
                    .entries()
                    .filter(|(_, id, _)| id.starts_with("act:"))
                    .map(|(rect, id, _)| (id, rect))
                    .collect();
                assert!(!rects.is_empty(), "{mode:?} tab {tab} width {width}");
                for (i, (id_a, a)) in rects.iter().enumerate() {
                    assert!(
                        a.x() >= 0.0 && a.right() <= width && a.width() > 0.0,
                        "{id_a} escapes {width}px window: {a:?}"
                    );
                    for (id_b, b) in &rects[i + 1..] {
                        let overlap = a.x() < b.right()
                            && b.x() < a.right()
                            && a.y() < b.bottom()
                            && b.y() < a.bottom();
                        assert!(
                            !overlap,
                            "{id_a} overlaps {id_b} at {width}px in {mode:?} tab {tab}"
                        );
                    }
                }
                if width == 1280.0 {
                    let ids: Vec<&str> = rects.iter().map(|(id, _)| *id).collect();
                    let want = match mode {
                        AppMode::Writer => "act:cross-refs",
                        AppMode::Sheets => "act:cf-manager",
                        AppMode::Slides => "act:theme-variants",
                    };
                    assert!(ids.contains(&want), "{want} missing at 1280px: {ids:?}");
                    if mode == AppMode::Slides {
                        assert!(ids.contains(&"act:slide-animation"), "{ids:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn leap42_slide_master_print_titles_panels_demo_refuse_real_apply() {
        let mut slides = OfficeApp::new(ThemeKind::Light, AppMode::Slides, true);
        slides.activate("act:slide-master");
        assert!(slides.slide_master_panel.is_some());
        assert!(slides
            .slide_master_lines()
            .join("\n")
            .contains("missing-placeholder: layout \"Section\""));
        slides.activate("act:slide-master-record");
        assert!(
            slides.status.contains("in-memory only"),
            "{}",
            slides.status
        );
        assert_eq!(slides.slide_master_panel.as_ref().unwrap().layouts.len(), 4);
        slides.activate("act:slide-master-close");
        assert!(slides.slide_master_panel.is_none());
        let mut sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        sheets.activate("act:print-titles");
        assert!(sheets.print_titles_panel.is_some());
        assert!(sheets
            .print_titles_lines()
            .join("\n")
            .contains("repeat rows 1:2"));
        sheets.activate("act:print-titles-record");
        assert!(
            sheets.status.contains("in-memory only"),
            "{}",
            sheets.status
        );
        assert_eq!(sheets.print_titles_panel.as_ref().unwrap().scale_pct, 85);
        sheets.activate("act:print-titles-close");
        assert!(sheets.print_titles_panel.is_none());
        // Real app: two-step records apply in the model.
        let mut real = OfficeApp::new(ThemeKind::Light, AppMode::Slides, false);
        real.begin_slide_master();
        real.apply_slide_master_record();
        assert!(real.slide_master_pending_record);
        real.apply_slide_master_record();
        assert_eq!(real.slide_master_panel.as_ref().unwrap().layouts.len(), 5);
        real.escape();
        let mut real_sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        real_sheets.begin_print_titles();
        real_sheets.apply_print_titles_record();
        assert!(real_sheets.print_titles_pending_record);
        real_sheets.apply_print_titles_record();
        assert_eq!(
            real_sheets.print_titles_panel.as_ref().unwrap().scale_pct,
            70
        );
    }

    #[test]
    fn leap41_names_consolidation_handouts_panels_demo_refuse_real_apply() {
        let mut sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        sheets.activate("act:defined-names");
        assert!(sheets.defined_names_panel.is_some());
        assert!(sheets
            .defined_names_lines()
            .join("\n")
            .contains("unused: OldPromo"));
        sheets.activate("act:defined-names-record");
        assert!(
            sheets.status.contains("in-memory only"),
            "{}",
            sheets.status
        );
        assert_eq!(
            sheets.defined_names_panel.as_ref().unwrap().entries.len(),
            4
        );
        sheets.activate("act:defined-names-close");
        assert!(sheets.defined_names_panel.is_none());
        sheets.activate("act:consolidation");
        assert!(sheets.consolidation_panel.is_some());
        assert!(sheets
            .consolidation_lines()
            .join("\n")
            .contains("Revenue sum = 2740"));
        sheets.activate("act:consolidation-record");
        assert!(
            sheets.status.contains("in-memory only"),
            "{}",
            sheets.status
        );
        sheets.activate("act:consolidation-close");
        assert!(sheets.consolidation_panel.is_none());
        let mut slides = OfficeApp::new(ThemeKind::Light, AppMode::Slides, true);
        slides.activate("act:handouts");
        assert!(slides.handouts_panel.is_some());
        assert!(slides.handouts_lines().join("\n").contains("page 1:"));
        slides.activate("act:handouts-record");
        assert!(
            slides.status.contains("in-memory only"),
            "{}",
            slides.status
        );
        slides.activate("act:handouts-close");
        assert!(slides.handouts_panel.is_none());
        // Real app: two-step records apply in the model.
        let mut real = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        real.begin_defined_names();
        real.apply_defined_names_record();
        assert!(real.defined_names_pending_record);
        real.apply_defined_names_record();
        assert_eq!(real.defined_names_panel.as_ref().unwrap().entries.len(), 5);
        real.escape();
        real.begin_consolidation();
        real.apply_consolidation_record();
        real.apply_consolidation_record();
        assert_eq!(real.consolidation_panel.as_ref().unwrap().rows.len(), 6);
        real.escape();
        let mut real_slides = OfficeApp::new(ThemeKind::Light, AppMode::Slides, false);
        real_slides.begin_handouts();
        real_slides.apply_handouts_record();
        real_slides.apply_handouts_record();
        assert_eq!(real_slides.handouts_panel.as_ref().unwrap().slides.len(), 6);
    }

    #[test]
    fn leap40_readability_and_subtotals_panels_demo_refuse_real_apply() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.activate("act:readability");
        assert!(app.readability_panel.is_some());
        assert!(app
            .readability_lines()
            .join("\n")
            .contains("Flesch reading ease"));
        app.activate("act:readability-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert_eq!(app.readability_panel.as_ref().unwrap().snapshots.len(), 2);
        app.activate("act:readability-close");
        assert!(app.readability_panel.is_none());
        let mut sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        sheets.activate("act:subtotals");
        assert!(sheets.subtotals_panel.is_some());
        assert!(sheets
            .subtotals_lines()
            .join("\n")
            .contains("insert grand sum = 5065"));
        sheets.activate("act:subtotals-add");
        assert!(
            sheets.status.contains("in-memory only"),
            "{}",
            sheets.status
        );
        sheets.activate("act:subtotals-close");
        assert!(sheets.subtotals_panel.is_none());
        // Real app: two-step record + outline add apply.
        let mut real = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        real.begin_readability();
        real.apply_readability_record();
        assert!(real.readability_pending_record);
        real.apply_readability_record();
        assert_eq!(real.readability_panel.as_ref().unwrap().snapshots.len(), 3);
        real.escape();
        let mut real_sheets = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        real_sheets.begin_subtotals();
        real_sheets.apply_subtotals_add();
        assert!(real_sheets.subtotals_pending_add);
        real_sheets.apply_subtotals_add();
        assert_eq!(
            real_sheets.subtotals_panel.as_ref().unwrap().outline.len(),
            3
        );
    }

    #[test]
    fn leap39_figures_and_autocorrect_panels_demo_refuse_real_apply() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.activate("act:figures-index");
        assert!(app.figures_panel.is_some());
        assert!(app
            .figures_lines()
            .join("\n")
            .contains("Figure 1: Survey area overview"));
        app.activate("act:figures-insert");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!app.figures_panel.as_ref().unwrap().inserted_tof);
        app.activate("act:figures-close");
        assert!(app.figures_panel.is_none());
        app.activate("act:autocorrect");
        assert!(app.autocorrect_panel.is_some());
        assert!(app.autocorrect_lines().join("\n").contains("Preview:"));
        app.activate("act:autocorrect-add");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        app.activate("act:autocorrect-close");
        assert!(app.autocorrect_panel.is_none());
        // Real app: two-step insert + add apply to the model.
        let mut real = OfficeApp::new(ThemeKind::Light, AppMode::Writer, false);
        real.begin_figures_index();
        real.apply_figures_insert();
        assert!(real.figures_pending_insert);
        real.apply_figures_insert();
        assert!(real.figures_panel.as_ref().unwrap().inserted_tof);
        assert!(real.figures_panel.as_ref().unwrap().inserted_index);
        real.escape();
        real.begin_autocorrect();
        real.apply_autocorrect_add();
        assert!(real.autocorrect_pending_add);
        real.apply_autocorrect_add();
        assert!(real
            .autocorrect_panel
            .as_ref()
            .unwrap()
            .get("crabby")
            .is_some());
    }

    #[test]
    fn leap34_mail_merge_panel_previews_and_doc_unchanged() {
        let mut app = OfficeApp::new(ThemeKind::Glass, AppMode::Writer, false);
        app.doc =
            Document::from_plain_text("Welcome", "Dear {{name}} of {{city}}, total {{amount}}.");
        app.sheet = crate::sheet::Sheet::default();
        for (col, header) in ["name", "city", "amount"].iter().enumerate() {
            app.sheet.set(CellAddr::new(col as u32, 0), *header);
        }
        app.sheet.set(CellAddr::new(0, 1), "Ada");
        app.sheet.set(CellAddr::new(1, 1), "Paris");
        app.sheet.set(CellAddr::new(2, 1), "10");
        app.sheet.set(CellAddr::new(0, 2), "Bo");
        app.sheet.set(CellAddr::new(1, 2), "Rome");
        let doc_before = app.doc.plain_text();
        app.activate("act:mail-merge");
        let panel = app.merge_panel.clone().expect("merge panel");
        assert_eq!(panel.plan.documents, 2);
        assert!(!panel.plan.ready);
        assert_eq!(panel.mapping.spec(), "name=name,city=city,amount=amount");
        app.activate("act:merge-next");
        assert_eq!(app.merge_panel.as_ref().unwrap().record, 1);
        // Modal: other actions refuse while it is up.
        app.activate("act:bold");
        assert!(app.merge_panel.is_some());
        assert_eq!(app.doc.plain_text(), doc_before);
        app.escape();
        assert!(app.merge_panel.is_none());
    }

    #[test]
    fn ribbon_actions_mutate_models() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        let before = app.doc.blocks.len();
        app.activate("act:table");
        assert_eq!(app.doc.blocks.len(), before + 1);
        app.activate("act:undo");
        assert_eq!(app.doc.blocks.len(), before);

        app.activate("app:sheets");
        // AutoSum below the numeric D column: contiguous run only,
        // never a self-reference.
        app.activate("cell:D9");
        app.activate("act:sum");
        let d9 = CellAddr::parse("D9").unwrap();
        assert_eq!(app.sheet.input(d9), "=SUM(D2:D8)");
        assert_ne!(app.sheet.display(d9), "#CYCLE!");

        app.activate("app:slides");
        let slides = app.deck.slides.len();
        app.activate("act:new-slide");
        assert_eq!(app.deck.slides.len(), slides + 1);
        app.activate("act:ellipse");
        assert!(app.selected_shape.is_some());
    }

    #[test]
    fn typing_and_enter_per_mode() {
        let mut app = OfficeApp::new(ThemeKind::Dark, AppMode::Sheets, true);
        app.activate("cell:F1");
        app.type_text("=1+2");
        app.enter();
        assert_eq!(app.sheet.display(CellAddr::parse("F1").unwrap()), "3");

        let mut app = OfficeApp::new(ThemeKind::Dark, AppMode::Writer, true);
        let words = app.doc.word_count();
        app.type_text(" extra");
        assert_eq!(app.doc.word_count(), words + 1);
    }
    #[test]
    fn replace_prompt_replaces_all_and_presenter_steps() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        let before = app.doc.find("Harbor").len();
        assert!(before > 0);
        app.begin_replace();
        app.type_text("Harbor");
        app.enter();
        assert!(matches!(app.replace_prompt, Some((_, _, true))));
        app.type_text("Harbour");
        app.enter();
        assert!(app.replace_prompt.is_none());
        assert_eq!(app.doc.find("Harbour").len(), before);
        assert!(app.dirty);

        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Slides, true);
        let total = app.deck.slides.len();
        app.set_presenting(true, true);
        assert!(app.presenting && app.deck.current == 0);
        assert!(app.present_step(true));
        assert_eq!(app.deck.current, 1);
        app.escape();
        assert!(!app.presenting);
        app.set_presenting(true, false);
        for _ in 0..total {
            app.present_step(true);
        }
        assert!(!app.presenting, "advancing past the end exits");
    }

    #[test]
    fn multi_sheet_save_payload_is_workbook() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        let (name, _) = app.save_payload();
        assert!(name.ends_with(".crabsheet"), "{name}");
        app.add_sheet();
        app.sheet.set(CellAddr::parse("A1").unwrap(), "second tab");
        let (name, payload) = app.save_payload();
        assert!(name.ends_with(".crabworkbook"), "{name}");
        let (sheets, active) = Sheet::workbook_from_own_format(&payload).unwrap();
        assert_eq!(sheets.len(), 2);
        assert_eq!(active, 1);
        assert_eq!(
            sheets[1].display(CellAddr::parse("A1").unwrap()),
            "second tab"
        );
    }

    #[test]
    fn a11y_semantics_focus_and_at_commands() {
        for mode in [AppMode::Writer, AppMode::Sheets, AppMode::Slides] {
            let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
            let text = Text::load();
            let mut fb = Framebuffer::new(1280, 820);
            draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
            assert!(!app.hits.is_empty());
            for (_, id, meta) in app.hits.entries() {
                assert_ne!(meta.label, id, "code-like label for {id}");
                assert!(!meta.label.contains("act:"), "{}", meta.label);
            }
            let tree = app
                .a11y
                .semantic_tree("Crabby Office", Rect::new(0.0, 0.0, 1280.0, 820.0));
            assert_eq!(tree.name, "Crabby Office");
            assert!(!tree.children.is_empty());
            assert!(app.a11y_tab(false), "Tab moves focus in {mode:?}");
            assert!(app.kb_focus);
            assert!(app.a11y.focused_id().is_some());
            app.clear_kb_focus();
            assert!(!app.kb_focus);
        }
        // AT activate routes through the same activation path.
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "app:sheets".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.mode, AppMode::Sheets);
    }

    fn zip_bytes(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = crabby_core::archive::ZipWriter::new();
        for (name, body) in parts {
            writer.add_file(name, body.as_bytes(), false);
        }
        writer.finish()
    }

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-office-ui-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn open_prompt_imports_docx_and_odt_read_only() {
        let docx = zip_bytes(&[
            (
                "[Content_Types].xml",
                r#"<Types xmlns="urn:x"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
            ),
            (
                "word/document.xml",
                r#"<w:document xmlns:w="urn:x"><w:body>
                <w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:t>Quarterly Plan</w:t></w:r></w:p>
                <w:tbl><w:tr><w:tc><w:p><w:r><w:t>Region</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
                </w:body></w:document>"#,
            ),
        ]);
        let path = temp_file("quarterly-plan.docx", &docx);
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        // File > Open prompt: typing goes to the path, Enter imports.
        app.activate("act:open");
        assert!(app.open_prompt.is_some());
        app.type_text(&path.to_string_lossy());
        app.enter();
        assert!(app.open_prompt.is_none());
        assert!(app.open_error.is_none(), "{:?}", app.open_error);
        assert_eq!(app.mode, AppMode::Writer);
        assert_eq!(app.doc.para(0).unwrap().style, ParaStyle::Title);
        assert_eq!(app.doc.para(0).unwrap().text(), "Quarterly Plan");
        assert!(matches!(app.doc.blocks[1], Block::Table(_)));
        assert_eq!(app.source_name.as_deref(), Some("quarterly-plan.docx"));
        assert!(!app.demo);
        // Ctrl+S payload is a Crabby copy, never the .docx itself.
        let (name, _) = app.save_payload();
        assert_eq!(name, "quarterly-plan.crabdoc");

        let odt = zip_bytes(&[
            ("mimetype", "application/vnd.oasis.opendocument.text"),
            (
                "content.xml",
                r#"<office:document-content xmlns:office="urn:o" xmlns:text="urn:t"><office:body><office:text><text:h text:outline-level="1">Field Notes</text:h><text:p>From ODT.</text:p></office:text></office:body></office:document-content>"#,
            ),
        ]);
        let path = temp_file("field-notes.odt", &odt);
        assert!(app.open_path(&path));
        assert_eq!(app.doc.para(0).unwrap().style, ParaStyle::Heading1);
        assert_eq!(app.doc.para(0).unwrap().text(), "Field Notes");
        assert_eq!(app.source_name.as_deref(), Some("field-notes.odt"));
    }

    #[test]
    fn failed_open_is_error_state_and_keeps_document() {
        let mut app = OfficeApp::new(ThemeKind::Dark, AppMode::Writer, true);
        let before = app.doc.word_count();
        let bad = temp_file("broken.docx", b"not a zip at all");
        assert!(!app.open_path(&bad));
        assert!(app.open_error.as_deref().unwrap().contains("broken.docx"));
        assert_eq!(app.doc.word_count(), before, "document untouched");
        assert!(app.source_name.is_none());
        // Missing file likewise, then Esc dismisses.
        assert!(!app.open_path(std::path::Path::new("/nonexistent/nope.odt")));
        assert!(app.open_error.is_some());
        app.escape();
        assert!(app.open_error.is_none());
        // Prompt cancel via Esc does not touch the document either.
        app.activate("act:open");
        app.type_text("/some/path.docx");
        app.backspace();
        app.escape();
        assert!(app.open_prompt.is_none());
        assert_eq!(app.doc.word_count(), before);
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn sheet_tabs_switch_and_export_payloads() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        app.add_sheet();
        assert_eq!(app.sheet_index, 1);
        assert_eq!(app.extra_sheets.len(), 1);
        assert!(app.switch_sheet(0));
        assert_eq!(app.sheet.name, "Harbor Budget");
        assert!(!app.switch_sheet(99));
        let (name, xlsx) = app.export_payload();
        assert!(name.ends_with(".xlsx"), "{name}");
        // Both worksheet tabs are in the workbook, active kept.
        let (sheets, report) =
            crate::import::import_xlsx_bytes(&xlsx).expect("exported xlsx reimports");
        assert_eq!(sheets.len(), 2);
        assert_eq!(report.active_sheet, 0);
        app.mode = AppMode::Writer;
        let (name, docx) = app.export_payload();
        assert!(name.ends_with(".docx"), "{name}");
        let (doc, _) = crate::import::import_docx_bytes(&docx).expect("exported docx reimports");
        assert_eq!(doc.title, app.doc.title);
        // The same document also exports as .odt (written next
        // to the .docx by export_to_disk).
        let odt = crate::export::export_odt(&app.doc);
        let (doc, _) = crate::import::import_odt_bytes(&odt).expect("exported odt reimports");
        assert_eq!(doc.title, app.doc.title);
        assert_eq!(doc.blocks.len(), app.doc.blocks.len());
        assert_eq!(doc.plain_text(), app.doc.plain_text());
        app.mode = AppMode::Slides;
        let (name, pptx) = app.export_payload();
        assert!(name.ends_with(".pptx"), "{name}");
        let (deck, _) = crate::import::import_pptx_bytes(&pptx).expect("exported pptx reimports");
        assert_eq!(deck.slides.len(), app.deck.slides.len());
        assert_eq!(deck.title, app.deck.title);
        // The outline text is still written next to the .pptx
        // by export_to_disk, and the same deck exports as .odp.
        assert!(app.deck.outline().contains("Crabby Office Launch"));
        let odp = crate::export::export_odp(&app.deck);
        let (deck, _) = crate::import::import_odp_bytes(&odp).expect("exported odp reimports");
        assert_eq!(deck.slides.len(), app.deck.slides.len());
        assert_eq!(deck.title, app.deck.title);
    }

    #[test]
    fn unsaved_changes_guard_new_and_open() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        let words = app.doc.word_count();
        app.type_text(" extra");
        assert!(app.dirty);
        assert!(app.title().ends_with('\u{2022}'));
        app.activate("act:new");
        assert_eq!(app.pending_confirm, Some("new"));
        assert!(app.doc.word_count() > words, "not discarded yet");
        app.activate("act:confirm-cancel");
        assert!(app.pending_confirm.is_none());
        assert!(app.dirty);
        app.activate("act:open");
        assert_eq!(app.pending_confirm, Some("open"));
        app.activate("act:confirm-discard");
        assert!(app.open_prompt.is_some(), "discard proceeds to Open");
        app.escape();
        // Save clears the guard.
        app.activate("act:save");
        assert!(!app.dirty);
        let (name, _) = app.save_payload();
        let _ = std::fs::remove_file(&name);
        app.activate("act:new");
        assert!(app.pending_confirm.is_none());
        assert_eq!(app.doc.word_count(), 0, "blank document");
    }

    #[test]
    fn french_locale_wires_chrome_and_prompts() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.locale = Locale::Fr;
        // Ribbon chrome labels translate; unknown labels pass through.
        assert_eq!(app.locale.chrome("File"), "Fichier");
        assert_eq!(app.locale.chrome("Replace"), "Remplacer");
        assert_eq!(app.locale.chrome("Writer"), "Writer");
        app.begin_open();
        assert!(app.status.contains("Saisissez un chemin"), "{}", app.status);
        app.escape();
        assert_eq!(app.status, "Ouverture annulée.");
        app.begin_find();
        assert!(app.status.contains("Rechercher"), "{}", app.status);
        app.escape();
        assert_eq!(app.status, "Recherche fermée.");
        // English default stays byte-identical for existing QA.
        app.locale = Locale::En;
        app.begin_open();
        assert!(app.status.starts_with("Type a path"), "{}", app.status);
    }

    #[test]
    fn find_prompt_cycles_matches() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        app.activate("act:find");
        assert!(app.find_prompt.is_some());
        app.type_text("Crabby");
        app.enter();
        let first = app.writer_block;
        assert!(app.status.contains("Match 1 of"), "{}", app.status);
        app.enter();
        assert!(app.status.contains("Match 2 of"), "{}", app.status);
        assert_ne!(app.writer_block, first);
        app.escape();
        assert!(app.find_prompt.is_none());
        // No-match is honest, not a silent no-op.
        app.activate("act:find");
        app.type_text("zzz-no-such-text");
        app.enter();
        assert!(app.status.contains("no matches"), "{}", app.status);
    }

    #[test]
    fn layout_cards_function_chips_and_notes_are_wired() {
        let mut app = OfficeApp::new(ThemeKind::Dark, AppMode::Slides, true);
        app.activate("layout:Two Column");
        assert_eq!(app.deck.slide().unwrap().layout, Layout::TwoColumn);
        assert!(app.dirty);
        // Notes click-to-edit.
        app.activate("notes");
        assert!(app.notes_focus);
        let before = app.deck.slide().unwrap().notes.clone();
        app.type_text(" Remember this.");
        assert!(app.deck.slide().unwrap().notes.starts_with(&before));
        assert!(app.deck.slide().unwrap().notes.contains("Remember this."));
        app.escape();
        assert!(!app.notes_focus);
        // Delete shape + move slide.
        app.activate("act:ellipse");
        let id = app.selected_shape.unwrap();
        app.delete_key();
        assert!(app.selected_shape.is_none());
        assert!(!app
            .deck
            .slide()
            .unwrap()
            .shapes
            .iter()
            .any(|sh| sh.id == id));
        let cur = app.deck.current;
        app.activate("act:slide-later");
        assert_eq!(app.deck.current, cur + 1);

        let mut app = OfficeApp::new(ThemeKind::Dark, AppMode::Sheets, true);
        app.activate("cell:F2");
        app.activate("fn:VLOOKUP");
        assert_eq!(app.sheet_edit.as_deref(), Some("=VLOOKUP("));
        app.type_text("\"Design polish\",A2:D7,4,FALSE)");
        app.enter();
        assert_eq!(app.sheet.display(CellAddr::parse("F2").unwrap()), "1140");
        // Delete key clears, delete-row shifts.
        app.activate("cell:F2");
        app.delete_key();
        assert_eq!(app.sheet.display(CellAddr::parse("F2").unwrap()), "");
        app.activate("cell:A2");
        app.activate("act:delete-row");
        assert_eq!(
            app.sheet.display(CellAddr::parse("A2").unwrap()),
            "Formula engine"
        );
    }

    #[test]
    fn range_selection_merge_and_unmerge_gui() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        app.sheet = Sheet::from_csv("t", "Title,x,y\n1,2,3\n4,5,6\n");
        // Merge with no range is an honest hint, not a no-op edit.
        app.activate("cell:A1");
        app.activate("act:merge");
        assert!(app.sheet.merges.is_empty());
        assert!(app.status.contains("Shift+click"), "{}", app.status);
        assert!(!app.dirty);
        // Shift+arrows extend; status carries range stats.
        app.extend_selection(2, 0);
        assert_eq!(
            app.sheet_range(),
            Some((CellAddr::new(0, 0), CellAddr::new(2, 0)))
        );
        app.activate("act:merge");
        assert_eq!(
            app.sheet.merges,
            vec![(CellAddr::new(0, 0), CellAddr::new(2, 0))]
        );
        assert_eq!(app.sheet.selected, CellAddr::new(0, 0));
        assert!(app.sheet_range().is_none());
        assert_eq!(app.sheet.display(CellAddr::new(0, 0)), "Title");
        assert_eq!(
            app.sheet.display(CellAddr::new(1, 0)),
            "",
            "covered cleared"
        );
        assert!(app.dirty);
        // Overlapping merge refused with the range kept.
        app.activate("cell:B1");
        app.extend_selection_to(CellAddr::new(2, 1));
        app.activate("act:merge");
        assert_eq!(app.sheet.merges.len(), 1);
        assert!(app.status.contains("overlaps"), "{}", app.status);
        // Plain move collapses the range; unmerge from a covered
        // cell splits, undo restores the merge.
        app.move_selection(0, 1);
        assert!(app.sheet_range().is_none());
        app.activate("cell:C1");
        app.activate("act:unmerge");
        assert!(app.sheet.merges.is_empty());
        assert!(app.status.contains("Unmerged A1:C1"), "{}", app.status);
        app.activate("act:undo");
        assert_eq!(app.sheet.merges.len(), 1);
        // Unmerge outside a merge is a hint, not an edit.
        app.activate("cell:A3");
        app.activate("act:unmerge");
        assert!(
            app.status.contains("not part of a merged cell"),
            "{}",
            app.status
        );
        // Range stats in the extend status.
        app.activate("cell:A2");
        app.extend_selection_to(CellAddr::new(2, 2));
        assert!(app.status.contains("A2:C3 selected"), "{}", app.status);
        assert!(app.status.contains("sum 21"), "{}", app.status);
    }

    #[test]
    fn copy_paste_fill_actions_end_to_end() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        app.sheet = Sheet::from_csv("t", "2\n3\n4\n");
        let at = |a: &str| CellAddr::parse(a).unwrap();
        app.sheet.set(at("B1"), "=A1*10");
        // Paste with an empty clipboard is a hint, not an edit.
        app.activate("act:paste-cells");
        assert!(app.status.contains("nothing copied"), "{}", app.status);
        assert!(!app.dirty);
        // Fill B1 down over B1:B3 via the ribbon action.
        app.activate("cell:B1");
        app.extend_selection_to(at("B3"));
        app.activate("act:fill-down");
        assert_eq!(app.sheet.display(at("B3")), "40");
        assert!(app.status.contains("Filled down B1:B3"), "{}", app.status);
        assert!(app.dirty);
        // Fill with no range is refused with a hint.
        app.activate("cell:A1");
        app.activate("act:fill-right");
        assert!(
            app.status.contains("at least two columns"),
            "{}",
            app.status
        );
        // Copy A1:B3 and paste at D1: refs shift with the block,
        // the pasted rectangle becomes the selection.
        app.activate("cell:A1");
        app.extend_selection_to(at("B3"));
        app.activate("act:copy-cells");
        assert!(app.status.contains("Copied A1:B3"), "{}", app.status);
        app.activate("cell:D1");
        app.activate("act:paste-cells");
        assert_eq!(app.sheet.input(at("E1")), "=D1*10");
        assert_eq!(app.sheet.display(at("E3")), "40");
        assert_eq!(app.sheet_range(), Some((at("D1"), at("E3"))));
        assert!(app.status.contains("Pasted 2x3 at D1:E3"), "{}", app.status);
        // Undo removes the paste in one step.
        app.activate("act:undo");
        assert_eq!(app.sheet.input(at("E1")), "");
    }

    #[test]
    fn leap20_conditional_ribbon_prompt_and_clear() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        app.sheet = Sheet::from_csv("t", "item,total\na,10\nb,200\nc,5\n");
        app.activate("cell:B2");
        app.extend_selection_to(CellAddr::parse("B4").unwrap());
        app.activate("act:conditional");
        assert!(app.cf_prompt.is_some(), "{}", app.status);
        app.type_text(">100 fill:FFC7CE ink:9C0006 bold");
        app.enter();
        assert!(app.cf_prompt.is_none(), "{}", app.status);
        assert_eq!(app.sheet.cf_rules.len(), 1);
        assert!(app.status.contains("1 cell(s) match"), "{}", app.status);
        assert_eq!(
            app.sheet
                .effective_format(CellAddr::parse("B3").unwrap())
                .fill,
            Some(0xFFC7CE)
        );
        // Bad rule keeps the prompt up.
        app.activate("act:conditional");
        app.type_text("frobnicate");
        app.enter();
        assert!(app.cf_prompt.is_some());
        app.escape();
        assert!(app.cf_prompt.is_none());
        // Clear conditional removes it (selection still B2:B4).
        app.activate("act:clear-conditional");
        assert!(app.sheet.cf_rules.is_empty(), "{}", app.status);
    }

    #[test]
    fn sort_action_uses_selected_column_and_toggles() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        app.sheet = Sheet::from_csv("t", "item,total\na,=1+2\nb,=9+1\nc,=2+2\n");
        app.activate("cell:B2");
        app.activate("act:sort");
        // First click ascending by evaluated totals: a(3), c(4), b(10).
        assert_eq!(app.sheet.display(CellAddr::parse("A2").unwrap()), "a");
        assert_eq!(app.sheet.display(CellAddr::parse("A4").unwrap()), "b");
        app.activate("act:sort");
        assert_eq!(app.sheet.display(CellAddr::parse("A2").unwrap()), "b");
        assert!(app.status.contains("descending"), "{}", app.status);
    }

    #[test]
    fn open_text_formats_round_trip() {
        let dir = std::env::temp_dir().join("crabby-office-gui-test");
        std::fs::create_dir_all(&dir).unwrap();
        let md = dir.join("notes.md");
        std::fs::write(&md, "# Title\n\nHello Crabby\n").unwrap();
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        assert!(app.open_path(&md));
        assert_eq!(app.mode, AppMode::Writer);
        let csv = dir.join("data.csv");
        std::fs::write(&csv, "a,b\n1,2\n").unwrap();
        assert!(app.open_path(&csv));
        assert_eq!(app.mode, AppMode::Sheets);
        // Save really writes (working dir), status says so.
        app.activate("act:save");
        assert!(app.status.starts_with("Saved"), "{}", app.status);
        let (name, _) = app.save_payload();
        let _ = std::fs::remove_file(&name);
    }

    #[test]
    fn lint_panel_runs_read_only_and_is_modal() {
        for mode in [AppMode::Writer, AppMode::Sheets, AppMode::Slides] {
            let mut app = OfficeApp::new(ThemeKind::Light, mode, true);
            let blocks = app.doc.blocks.len();
            app.activate("act:lint");
            let report = app.lint_report.clone().expect("lint panel up");
            assert!(app.status.contains("lint score"), "{}", app.status);
            if !report.truncated {
                assert_eq!(
                    report.errors + report.warnings + report.infos,
                    report.findings.len()
                );
            }
            assert!(!app.dirty, "lint must not dirty the document");
            // Panel draws with named semantics + Close button.
            let text = Text::load();
            let mut fb = Framebuffer::new(1280, 820);
            draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
            assert!(app.hits.entries().any(|(_, id, meta)| {
                id == "lint-summary" && meta.label.contains("lint score")
            }));
            assert!(app.hits.entries().any(|(_, id, _)| id == "act:lint-close"));
            // Modal: typing and other actions do nothing while
            // the panel is up; Esc closes it.
            app.type_text("sneaky edit");
            app.activate("act:table");
            assert_eq!(app.doc.blocks.len(), blocks);
            assert!(app.lint_report.is_some());
            app.escape();
            assert!(app.lint_report.is_none());
        }
        // Review ribbon groups carry the Lint button per mode.
        for mode in [AppMode::Writer, AppMode::Sheets, AppMode::Slides] {
            assert!(
                ribbon_groups(mode, 4)
                    .iter()
                    .flat_map(|g| g.buttons.iter())
                    .any(|b| b.id == "act:lint"),
                "{mode:?} review ribbon lacks Lint"
            );
        }
    }

    #[test]
    fn freeze_and_filter_ribbon_actions_and_prompt() {
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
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
            app.sheet.set(CellAddr::parse(addr).unwrap(), v);
        }
        // Data ribbon carries the three buttons.
        let ids: Vec<&str> = ribbon_groups(AppMode::Sheets, 4)
            .iter()
            .flat_map(|g| g.buttons.iter().map(|b| b.id))
            .collect();
        for id in ["act:filter", "act:clear-filter", "act:freeze"] {
            assert!(ids.contains(&id), "Data ribbon lacks {id}");
        }
        // Freeze at B2 pins column A + row 1; again unfreezes.
        app.sheet.selected = CellAddr::parse("B2").unwrap();
        app.activate("act:freeze");
        assert_eq!(app.sheet.freeze, (1, 1));
        assert!(app.status.contains("Froze 1 column"), "{}", app.status);
        app.activate("act:freeze");
        assert_eq!(app.sheet.freeze, (0, 0));
        // A1 freezes the top row.
        app.sheet.selected = CellAddr::new(0, 0);
        app.activate("act:freeze");
        assert_eq!(app.sheet.freeze, (0, 1));
        app.activate("act:freeze");
        // First Filter press installs over the used range.
        app.activate("act:filter");
        let f = app.sheet.filter.clone().expect("filter installed");
        assert_eq!(f.reference(), "A1:B4");
        assert!(app.filter_prompt.is_none());
        // Second press opens the criterion prompt for the
        // selected column; typing + Enter applies a custom
        // criterion and reports visible rows.
        app.sheet.selected = CellAddr::parse("B2").unwrap();
        app.activate("act:filter");
        assert_eq!(app.filter_prompt, Some((1, String::new())));
        app.type_text(">=20");
        app.enter();
        assert!(app.filter_prompt.is_none());
        assert_eq!(app.sheet.filter_counts(), (2, 3));
        assert!(app.status.contains("2 of 3"), "{}", app.status);
        // Prompt prefills the current criterion; a bad
        // criterion keeps the prompt up and changes nothing.
        app.activate("act:filter");
        assert_eq!(app.filter_prompt, Some((1, ">=20".to_string())));
        app.filter_prompt = Some((1, ">".to_string()));
        app.enter();
        assert!(app.filter_prompt.is_some(), "bad criterion keeps prompt");
        assert_eq!(app.sheet.filter_counts(), (2, 3));
        app.escape();
        assert!(app.filter_prompt.is_none());
        // Checkbox criterion on column A via the prompt.
        app.sheet.selected = CellAddr::parse("A2").unwrap();
        app.activate("act:filter");
        app.type_text("North,Northwest");
        app.enter();
        assert_eq!(app.sheet.filter_counts(), (1, 3), "Northwest/30");
        // Clear filter restores every row.
        app.activate("act:clear-filter");
        assert!(app.sheet.filter.is_none());
        assert!(!app.sheet.row_hidden(2));
        // Visible axis: frozen prefix pinned, hidden skipped.
        assert_eq!(visible_axis(1, 5, 4, |_| false), vec![0, 5, 6, 7]);
        assert_eq!(
            visible_axis(1, 0, 4, |r| r == 2),
            vec![0, 1, 3, 4],
            "hidden row leaves the viewport"
        );
        assert_eq!(visible_axis(0, 0, 3, |_| true).len(), 0);
        // Leap-18 prompt forms through the same prompt:
        // top:2 on Sales (20,30 visible), then the prompt
        // prefills it and the card draws in every theme.
        app.activate("act:filter");
        app.sheet.selected = CellAddr::parse("B2").unwrap();
        app.activate("act:filter");
        app.type_text("top:2");
        app.enter();
        assert_eq!(app.sheet.filter_counts(), (2, 3));
        assert!(app.status.contains("top:2"), "{}", app.status);
        app.activate("act:filter");
        assert_eq!(app.filter_prompt, Some((1, "top:2".to_string())));
        // Grid draws with freeze + filter in every theme
        // without panicking and registers the ribbon hits.
        app.sheet.set_freeze(1, 1);
        let text = Text::load();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            app.kind = kind;
            app.ribbon_tab = 4;
            let mut fb = Framebuffer::new(1280, 820);
            draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
            assert!(
                app.hits.entries().any(|(_, id, _)| id == "act:freeze"),
                "{kind:?} Data ribbon freeze hit"
            );
        }
    }

    #[test]
    fn leap22_validate_prompt_entry_rejection_and_clear() {
        for theme in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let mut app = OfficeApp::new(theme, AppMode::Sheets, false);
            app.sheet = Sheet::from_csv("t", "item,qty\na,5\nb,50\n");
            app.activate("cell:B2");
            app.extend_selection_to(CellAddr::parse("B3").unwrap());
            app.activate("act:validate");
            assert!(app.dv_prompt.is_some(), "{}", app.status);
            app.type_text("whole between 1 10 msg:Qty_one_to_ten");
            app.enter();
            assert!(app.dv_prompt.is_none(), "{}", app.status);
            assert_eq!(app.sheet.dv_rules.len(), 1);
            assert!(app.status.contains("1 invalid cell(s)"), "{}", app.status);
            // Stop rule rejects typed entry, edit stays up.
            app.activate("cell:B2");
            app.sheet_edit = Some("99".into());
            app.enter();
            assert_eq!(app.sheet.display(CellAddr::parse("B2").unwrap()), "5");
            assert!(app.status.contains("Entry rejected"), "{}", app.status);
            assert_eq!(app.sheet_edit.as_deref(), Some("99"));
            // Valid entry commits.
            app.sheet_edit = Some("7".into());
            app.enter();
            assert_eq!(app.sheet.display(CellAddr::parse("B2").unwrap()), "7");
            // Clear validation over the selection.
            app.activate("cell:B2");
            app.extend_selection_to(CellAddr::parse("B3").unwrap());
            app.activate("act:clear-validate");
            assert!(app.sheet.dv_rules.is_empty(), "{}", app.status);
        }
    }

    #[test]
    fn pivot_builder_prompt_builds_new_sheet_all_themes() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let mut app = OfficeApp::new(kind, AppMode::Sheets, false);
            app.sheet = Sheet::from_csv(
                "Data",
                "Region,Quarter,Sales\nEast,Q1,100\nWest,Q1,50\nEast,Q2,25\n",
            );
            app.ribbon_tab = 4;
            let ids: Vec<&str> = ribbon_groups(AppMode::Sheets, 4)
                .iter()
                .flat_map(|g| g.buttons.iter().map(|b| b.id))
                .collect();
            assert!(
                ids.contains(&"act:pivot"),
                "Data ribbon lacks pivot: {ids:?}"
            );
            app.activate("act:pivot");
            assert!(app.pivot_prompt.is_some(), "{}", app.status);
            assert!(
                app.status.contains("Region, Quarter, Sales"),
                "{}",
                app.status
            );
            // A refused spec keeps the prompt up, builds nothing.
            app.type_text("rows:Nope values:sum:Sales");
            app.enter();
            assert!(app.pivot_prompt.is_some());
            assert!(app.status.contains("refused"), "{}", app.status);
            assert!(app.extra_sheets.is_empty());
            app.escape();
            assert!(app.pivot_prompt.is_none());
            app.activate("act:pivot");
            app.type_text("rows:Region cols:Quarter values:sum:Sales");
            // Prompt overlay draws in every theme with semantics.
            let text = Text::load();
            let mut fb = Framebuffer::new(1280, 820);
            draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
            assert!(app
                .hits
                .entries()
                .any(|(_, id, _)| id == "act:pivot-confirm"));
            app.enter();
            assert!(app.pivot_prompt.is_none(), "{}", app.status);
            assert_eq!(app.sheet.name, "Pivot");
            assert_eq!(app.sheet.display(CellAddr::parse("B2").unwrap()), "100");
            assert_eq!(app.sheet.display(CellAddr::parse("D2").unwrap()), "125");
            assert_eq!(app.extra_sheets.len(), 1);
            assert!(app.dirty);
            // Spill ghost + outline semantics on the source sheet.
            assert!(app.switch_sheet(0));
            app.sheet
                .set(CellAddr::parse("E1").unwrap(), "=SORT(C2:C4)");
            assert_eq!(app.sheet.display(CellAddr::parse("E3").unwrap()), "100");
            let mut fb = Framebuffer::new(1280, 820);
            draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
            assert!(app
                .hits
                .entries()
                .any(|(_, id, meta)| { id == "cell:E2" && meta.label.contains("spills") }));
        }
    }
    #[test]
    fn dv_picker_toc_stats_timing_and_deck_find() {
        // Picker: list rule, open, move, apply exact spelling.
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, true);
        app.sheet.set(CellAddr::parse("F1").unwrap(), "Status");
        app.sheet.set(CellAddr::parse("F2").unwrap(), "Open");
        let rule = crate::sheet::DvRule::parse(
            "list:Open,In progress,Done",
            CellAddr::parse("F2").unwrap(),
            CellAddr::parse("F7").unwrap(),
        )
        .expect("list rule parses");
        assert!(app.sheet.add_dv_rule(rule));
        app.sheet.selected = CellAddr::parse("F2").unwrap();
        app.begin_dv_picker();
        let (_, choices, highlight) = app.dv_picker.clone().expect("picker up");
        assert_eq!(choices, ["Open", "In progress", "Done"]);
        assert_eq!(highlight, 0, "current value highlighted");
        app.move_selection(0, 1);
        app.move_selection(0, 1);
        app.enter();
        assert!(app.dv_picker.is_none());
        assert_eq!(app.sheet.display(CellAddr::parse("F2").unwrap()), "Done");
        assert!(app.dirty);
        // No rule: honest refusal, no picker.
        app.sheet.selected = CellAddr::parse("A1").unwrap();
        app.begin_dv_picker();
        assert!(app.dv_picker.is_none());
        assert!(app.status.contains("no dropdown list"), "{}", app.status);
        // Esc closes unchanged; click choice applies.
        app.sheet.selected = CellAddr::parse("F3").unwrap();
        app.begin_dv_picker();
        app.escape();
        assert!(app.dv_picker.is_none());
        app.begin_dv_picker();
        app.activate("dv-choice:1");
        assert_eq!(
            app.sheet.display(CellAddr::parse("F3").unwrap()),
            "In progress"
        );
        // Modal: background activation refused while picker up.
        app.begin_dv_picker();
        app.activate("act:sum");
        assert!(app.dv_picker.is_some());

        // Writer TOC + stats.
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Writer, true);
        let headings = app.doc.table_of_contents().len();
        assert!(headings > 0, "demo doc has headings");
        let blocks = app.doc.blocks.len();
        app.activate("act:contents");
        assert_eq!(app.doc.blocks.len(), blocks + headings + 1);
        app.activate("act:stats");
        let (title, lines) = app.info_panel.clone().expect("stats panel");
        assert_eq!(title, "Document statistics");
        assert!(lines.iter().any(|l| l.starts_with("Words:")), "{lines:?}");
        assert!(!app.dirty || app.doc.blocks.len() > blocks);
        app.escape();
        assert!(app.info_panel.is_none());

        // Slides timing + deck find/replace.
        let mut app = OfficeApp::new(ThemeKind::Light, AppMode::Slides, true);
        app.activate("act:timing");
        let (title, lines) = app.info_panel.clone().expect("timing panel");
        assert_eq!(title, "Presenter timing plan");
        assert!(
            lines.last().unwrap().starts_with("Total estimate:"),
            "{lines:?}"
        );
        app.escape();
        let needle = app.deck.slides[0].title();
        let word = needle.split_whitespace().next().unwrap_or("").to_string();
        assert!(!word.is_empty());
        app.begin_find();
        app.type_text(&word);
        app.enter();
        assert!(app.status.contains("Match"), "{}", app.status);
        app.escape();
        app.begin_replace();
        app.type_text(&word);
        app.enter();
        app.type_text("Zqx");
        app.enter();
        assert!(app.deck.find("Zqx").len() >= 1);
    }

    #[test]
    fn leap31_rules_manager_modal_two_step_delete() {
        let mut app = OfficeApp::new(ThemeKind::Glass, AppMode::Sheets, false);
        app.sheet.set(CellAddr::parse("B2").unwrap(), "150");
        let lo = CellAddr::parse("B2").unwrap();
        let hi = CellAddr::parse("B4").unwrap();
        assert!(app
            .sheet
            .add_cf_rule(crate::sheet::CfRule::parse(">100", lo, hi).unwrap()));
        assert!(app
            .sheet
            .add_dv_rule(crate::sheet::DvRule::parse("whole between 1 200", lo, hi).unwrap()));
        // Data ribbon carries Rules.
        assert!(ribbon_groups(AppMode::Sheets, 4)
            .iter()
            .flat_map(|g| g.buttons.iter())
            .any(|b| b.id == "act:rules"));
        app.activate("act:rules");
        assert_eq!(app.rules_panel, Some((0, false)));
        assert_eq!(app.rules_rows().len(), 2);
        // Modal draw registers rows + buttons, opaque card.
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"rule-row:0"), "{ids:?}");
        assert!(ids.contains(&"act:rules-delete"), "{ids:?}");
        // Typing behind the modal does nothing.
        app.type_text("sneaky");
        assert_eq!(app.sheet.display(lo), "150");
        // First Delete arms only; moving disarms.
        app.delete_key();
        assert_eq!(app.rules_panel, Some((0, true)));
        assert_eq!(app.sheet.cf_rules.len(), 1);
        app.move_selection(0, 1);
        assert_eq!(app.rules_panel, Some((1, false)));
        // Arm + confirm deletes the DV rule, one undo step.
        app.delete_key();
        app.delete_key();
        assert!(app.sheet.dv_rules.is_empty());
        assert_eq!(app.sheet.cf_rules.len(), 1);
        assert!(app.dirty);
        app.escape();
        assert!(app.rules_panel.is_none());
        // Empty manager opens honestly, delete refused.
        let mut empty = OfficeApp::new(ThemeKind::Light, AppMode::Sheets, false);
        empty.begin_rules();
        empty.delete_selected_rule();
        assert!(empty.status.contains("No conditional"), "{}", empty.status);
    }
}
