//! Agent-native facade for Crabby Office: typed actions over
//! the Writer / Sheets / Slides models, deny-by-default.
//!
//! An agent session starts [`Capability::ReadOnly`]: summaries,
//! find and cell reads work, every mutation is refused with an
//! honest error (never silently dropped) until the host grants
//! [`Capability::ReadWrite`] explicitly. There is deliberately
//! no file, network or shell action here — opening, saving and
//! exporting stay host/user actions, so an agent cannot exfiltrate
//! a document through this surface. Every attempted action,
//! allowed or refused, is appended to an in-memory audit log the
//! host can show the user. Text inputs are bounded.

use crate::compare::{compare_documents, plan_merge, MergePolicy};
use crate::history::{decode_entries, plan_history, recovery_candidate, HistoryPolicy};
use crate::lint::{lint_all, LintPolicy};
use crate::pivot::{parse_pivot_spec, pivot_from_sheet, sheet_headers, write_pivot_to_sheet};
use crate::sheet::{recalc_workbook, CellAddr, CfRule, DvRule, Sheet};
use crate::slides::{Deck, Layout};
use crate::writer::{Document, Paragraph};

/// What an agent session may do. Default is read-only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Capability {
    #[default]
    ReadOnly,
    ReadWrite,
}

/// One typed Office action. Reads are always allowed; writes
/// need [`Capability::ReadWrite`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfficeAction {
    /// Title, word/block counts and headings of the document.
    WriterSummary,
    /// Case-insensitive find: match count + block indexes.
    WriterFind {
        needle: String,
    },
    /// Append a paragraph (write).
    WriterAppendParagraph {
        text: String,
    },
    /// Replace all occurrences (write); returns the count.
    WriterReplaceAll {
        needle: String,
        replacement: String,
    },
    /// Sheet names, used ranges and the active sheet name.
    SheetsSummary,
    /// Input + displayed value of one cell, e.g. `B2`.
    SheetGetCell {
        sheet: usize,
        addr: String,
    },
    /// Set one cell's input (value or `=formula`) (write).
    SheetSetCell {
        sheet: usize,
        addr: String,
        input: String,
    },
    /// Deck title, slide count and slide titles.
    SlidesSummary,
    /// Speaker notes of one slide (read).
    SlideNotes {
        slide: usize,
    },
    /// Append a Title+Content slide (write).
    SlideAdd {
        title: String,
        body: String,
    },
    /// Set speaker notes of one slide (write).
    SlideSetNotes {
        slide: usize,
        notes: String,
    },
    /// Document-history dry run over encoded history entries
    /// (see `history::encode_entries`): keep/prune summary plus
    /// any crash-recovery candidate. Read-only; deletes nothing.
    HistoryPlan {
        entries_text: String,
        now_unix: u64,
    },
    /// Leap-13 compare: current Writer document against a
    /// supplied plain-text draft (one paragraph per line).
    /// Read-only; mutates neither side.
    WriterComparePlan {
        other_text: String,
    },
    /// Leap-13 three-way merge plan: current document is
    /// "ours", against supplied base and theirs plain text.
    /// Read-only plan; conflicts are reported, never applied.
    WriterMergePlan {
        base_text: String,
        theirs_text: String,
    },
    /// Leap-14 document lint: heading structure, placeholders,
    /// tables, sheet names/formula errors and slide density
    /// across all three models. Read-only; fixes nothing.
    /// Leap-25 pivot builder (read-only): build a pivot over
    /// a sheet rectangle from a builder spec
    /// (`rows:Region values:sum:Sales`) and return its
    /// summary + CSV. Materialising into a new sheet stays a
    /// host/GUI action; this mutates nothing.
    SheetPivot {
        sheet: usize,
        range: String,
        spec: String,
    },
    /// Leap-26 pivot materialise (write): build the pivot
    /// and write it into an existing target sheet at
    /// `target_addr`. Two-step like the other destructive
    /// surfaces: `confirm: false` returns the plan (target
    /// rectangle, dimensions, overwrite verdict) and writes
    /// nothing; `confirm: true` writes, refusing whole when
    /// the target rectangle holds stored content or overlaps
    /// the source rectangle. Needs
    /// [`Capability::ReadWrite`] either way, so a read-only
    /// session cannot even plan a write. Values are
    /// materialised, not a live pivotTable part.
    SheetPivotMaterialise {
        sheet: usize,
        range: String,
        spec: String,
        target_sheet: usize,
        target_addr: String,
        confirm: bool,
    },
    LintPlan,
    /// Table of contents entries (level + heading text).
    /// Read-only; no page numbers (no pagination model).
    WriterToc,
    /// Insert a generated Contents section after the title
    /// block (write; one undo step in the model).
    WriterInsertToc,
    /// Case-insensitive find across slide shapes + notes.
    SlidesFind {
        needle: String,
    },
    /// Leap-28 DV picker read: dropdown choices for one cell
    /// (fixed order / live range values, bounded by the model)
    /// plus the cell's current display value. Read-only;
    /// honest refusal when no dropdown list rule covers it.
    SheetDvChoices {
        sheet: usize,
        addr: String,
    },
    /// Leap-28 DV picker apply (write): exact listed spelling
    /// only, through `Sheet::dv_apply_choice`, so a Stop rule
    /// cannot be smuggled past. One undo step in the model.
    SheetDvApplyChoice {
        sheet: usize,
        addr: String,
        choice: String,
    },
    /// Leap-28 Writer contents read: heading table of
    /// contents (block, level, text), bounded rows with the
    /// exact total. No page numbers (no true pagination).
    WriterContents,
    /// Leap-28 Writer insert-contents (write): generated TOC
    /// at block `at` (clamped), one undo step; honest no-op
    /// refusal when the document has no headings.
    WriterInsertContents {
        at: usize,
    },
    /// Leap-28 Writer statistics read: words/chars/sentences/
    /// paragraphs/headings/tables and reading/speaking minutes.
    WriterStats,
    /// Leap-28 Slides timing read: per-slide presenter timing
    /// estimate from speaker-notes word counts (bounded rows,
    /// exact total seconds). An estimate, not a rehearsal.
    SlidesTiming {
        wpm: u32,
        transition_secs: u32,
    },
    /// Leap-28 deck-wide replace (write): shape text + notes,
    /// one undo step, growth-capped like writer replace-all.
    SlidesReplaceAll {
        needle: String,
        replacement: String,
    },
    /// Leap-30 live contents (write): insert a live TOC field
    /// (Contents heading + field paragraph) at block `at`;
    /// refreshes in place after edits. Honest refusal with
    /// no headings at/below `max_level` (clamped 1..=3).
    WriterInsertLiveContents {
        at: usize,
        max_level: u8,
    },
    /// Leap-30 field refresh (write): recompute every live
    /// field cache (TOC / page number / page count); one
    /// undo step when anything changed, honest 0 when fresh.
    WriterRefreshFields,
    /// Leap-30 print/PDF model preview (read): page setup,
    /// model page count, repeated-header / field /
    /// replaced-character counts and honesty lines. Writes
    /// no file and contacts no printer.
    WriterPrintPreview {
        paper: String,
    },
    /// Leap-31 conditional-formatting read: priority-ordered
    /// rules on one sheet with live match counts, bounded
    /// rows and the exact total. Read-only.
    SheetCfList {
        sheet: usize,
    },
    /// Leap-31 conditional-formatting apply (write): the
    /// Data > Conditional prompt spelling over a range
    /// (`>100 fill:FFC7CE`, `duplicate`, `scale:...`, ...).
    /// Bare `time:today` refuses: the agent surface carries
    /// no clock, so an explicit `@YYYY-MM-DD` anchor is
    /// required. One undo step; bounded by the model.
    SheetCfApply {
        sheet: usize,
        range: String,
        spec: String,
    },
    /// Leap-31 conditional-formatting clear (write): remove
    /// every rule intersecting `range` (empty range = whole
    /// sheet). One undo step; honest 0 when nothing matched.
    SheetCfClear {
        sheet: usize,
        range: String,
    },
    /// Leap-31 data-validation read: rules on one sheet with
    /// error style and invalid-cell totals, bounded rows.
    SheetDvList {
        sheet: usize,
    },
    /// Leap-31 data-validation apply (write): the Data >
    /// Validate prompt spelling over a range
    /// (`whole between 1 10`, `list:Red,Green`, ...). One
    /// undo step; existing invalid cells are counted in the
    /// result, never silently fixed.
    SheetDvApply {
        sheet: usize,
        range: String,
        spec: String,
    },
    /// Leap-31 data-validation clear (write): remove every
    /// rule intersecting `range` (empty = whole sheet).
    SheetDvClear {
        sheet: usize,
        range: String,
    },
    /// Leap-33 chart analytics (read): trendline / error
    /// bars / data labels over a one- or two-column range
    /// from a chart spec (`trend:linear forecast:3
    /// error:percent:5 labels:value`). Mutates nothing;
    /// no editable chart part is written anywhere.
    SheetChart {
        sheet: usize,
        range: String,
        spec: String,
    },
    /// Leap-34 mail merge (read): template with
    /// `{{field}}` placeholders + CSV source + optional
    /// `field=column` mapping; returns the first-record
    /// preview and the merge-to-documents plan. Mutates
    /// nothing, sends/prints/writes nothing.
    MailMergePreview {
        template: String,
        source_csv: String,
        mapping: String,
    },
    /// Leap-35 tracked changes (read): redline the current
    /// document against `revised` (one block per line) as
    /// pending changes by `author`. Mutates nothing.
    TrackedChangesPreview {
        author: String,
        revised: String,
    },
    /// Leap-35 tracked changes (write): redline, resolve
    /// `scope` (all-accept|all-reject|author-accept|
    /// author-reject|chg-N:accept|chg-N:reject), then
    /// replace the document blocks with the final text.
    /// Pending changes keep the original text.
    TrackedChangesApply {
        author: String,
        revised: String,
        scope: String,
    },
    /// Leap-36 what-if evaluate (read): formula + base
    /// `x=1,y=2` vars + `Name:x=2;Other:y=3` scenarios;
    /// returns base/scenario comparison. Mutates nothing.
    WhatIfEvaluate {
        formula: String,
        vars: String,
        scenarios: String,
    },
    /// Leap-36 what-if goal seek (read): formula + vars +
    /// `var:target:lo:hi`; bisection, unbracketed refuses.
    WhatIfGoalSeek {
        formula: String,
        vars: String,
        goal: String,
    },
    /// Leap-37 document inspector (read): recorded hidden
    /// metadata/comments/revisions findings
    /// (`category:count:detail;...`) + remove plan for
    /// `categories`. Mutates nothing.
    InspectorReport {
        document: String,
        findings: String,
        categories: String,
    },
    /// Leap-37 document inspector (write): apply the remove
    /// plan to the recorded findings. Source file unchanged.
    InspectorRemove {
        document: String,
        findings: String,
        categories: String,
    },
    /// Leap-37 external links (read): recorded links
    /// (`name:kind:state:target;...`) + break plan for
    /// `name` when given. Mutates/fetches nothing.
    ExternalLinksList {
        document: String,
        links: String,
        name: String,
    },
    /// Leap-37 external links (write): retarget `name` to
    /// `target` in the recorded model (marked stale, never
    /// verified). Source file unchanged.
    ExternalLinkUpdate {
        document: String,
        links: String,
        name: String,
        target: String,
    },
    /// Leap-38 bibliography (read): recorded sources
    /// (`key:kind:year:citations:authors:title:locator;...`)
    /// in `style` (apa|mla|chicago) + cite plan for `key`
    /// when given. Mutates/fetches nothing.
    BibliographyList {
        document: String,
        style: String,
        sources: String,
        key: String,
    },
    /// Leap-38 bibliography (write): record one citation of
    /// `key` in the recorded model. Source file unchanged.
    BibliographyCite {
        document: String,
        style: String,
        sources: String,
        key: String,
    },
    /// Leap-38 PDF export options (read): validated options
    /// spec + export plan naming `output`. Exports nothing;
    /// tagged/embedded output is a labelled plan.
    PdfOptionsPlan {
        document: String,
        options: String,
        output: String,
    },
    /// Leap-38 PDF export options (write): validate and
    /// record the exact options in the returned model lines.
    /// Exports nothing; passwords refuse.
    PdfOptionsSet {
        document: String,
        options: String,
        output: String,
    },
    /// Leap-39 table of figures + index (read): recorded
    /// captions/index specs + insert plan for `section`
    /// (tof|index|both) when given. Mutates/scans nothing.
    FiguresIndexList {
        document: String,
        captions: String,
        index_entries: String,
        section: String,
    },
    /// Leap-39 table of figures + index (write): record
    /// the insert of `section` in the recorded model.
    /// Source file unchanged.
    FiguresIndexInsert {
        document: String,
        captions: String,
        index_entries: String,
        section: String,
    },
    /// Leap-39 autocorrect (read): recorded entries +
    /// preview over `text` when given. Edits nothing.
    AutocorrectList {
        profile: String,
        options: String,
        entries: String,
        text: String,
    },
    /// Leap-39 autocorrect (write): record one `entry`
    /// spec in the recorded model. Edits no document.
    AutocorrectAdd {
        profile: String,
        options: String,
        entries: String,
        entry: String,
    },
    /// Leap-40 readability (read): recorded goal +
    /// snapshots plus analysis over `text` when given.
    /// Text is measured, never stored; edits nothing.
    ReadabilityList {
        document: String,
        goal: String,
        snapshots: String,
        text: String,
    },
    /// Leap-40 readability (write): record one snapshot
    /// measured from `text` under `label` (counts only).
    ReadabilityRecord {
        document: String,
        goal: String,
        snapshots: String,
        label: String,
        text: String,
    },
    /// Leap-40 subtotals (read): recorded rows + outline
    /// groups, group subtotals and insert plan. No sheet
    /// cells are read or rewritten.
    SubtotalsList {
        sheet: String,
        function: String,
        rows: String,
        outline: String,
    },
    /// Leap-40 subtotals (write): record one outline
    /// group spec in the recorded model.
    SubtotalsRecord {
        sheet: String,
        function: String,
        rows: String,
        outline: String,
        group: String,
    },
    /// Leap-41 defined-names manager (read): recorded
    /// names, scope, use counts and audit findings. No
    /// sheet cells or formulas are read or rewritten.
    DefinedNamesList {
        workbook: String,
        entries: String,
    },
    /// Leap-41 defined-names manager (write): record one
    /// name spec in the manager model.
    DefinedNamesRecord {
        workbook: String,
        entries: String,
        entry: String,
    },
    /// Leap-41 consolidation (read): recorded source rows
    /// combined by label plus coverage and write plan.
    ConsolidationList {
        target: String,
        function: String,
        rows: String,
    },
    /// Leap-41 consolidation (write): record one source
    /// row spec in the recorded model.
    ConsolidationRecord {
        target: String,
        function: String,
        rows: String,
        row: String,
    },
    /// Leap-41 handouts (read): recorded layout, preview
    /// page plan and readiness findings. Nothing printed.
    HandoutsList {
        deck: String,
        layout: String,
        slides: String,
    },
    /// Leap-41 handouts (write): record one slide spec in
    /// the recorded layout model.
    HandoutsRecord {
        deck: String,
        layout: String,
        slides: String,
        slide: String,
    },
    /// Leap-42 slide master (read): recorded layouts,
    /// theme colours/fonts, audit and apply plan.
    SlideMasterList {
        deck: String,
        theme: String,
        layouts: String,
    },
    /// Leap-42 slide master (write): record one layout.
    SlideMasterRecord {
        deck: String,
        theme: String,
        layouts: String,
        layout: String,
    },
    /// Leap-42 print titles (read): repeat rows/cols,
    /// print area, page setup audit and preview plan.
    PrintTitlesList {
        workbook: String,
        titles: String,
        setup: String,
    },
    /// Leap-42 print titles (write): record one setup
    /// field change (field=value).
    PrintTitlesRecord {
        workbook: String,
        titles: String,
        setup: String,
        change: String,
    },
    /// Leap-43 theme variants (read): recorded colour/
    /// font/effects variants, audit and apply plan.
    ThemeVariantsList {
        document: String,
        header: String,
        variants: String,
    },
    /// Leap-43 theme variants (write): record one variant
    /// or apply:<name> in the model.
    ThemeVariantsRecord {
        document: String,
        header: String,
        variants: String,
        variant: String,
    },
    /// Leap-43 CF manager (read): rule order/priority,
    /// stop-if-true, range audit and value preview.
    CfManagerList {
        workbook: String,
        header: String,
        rules: String,
    },
    /// Leap-43 CF manager (write): record/reorder a rule.
    CfManagerRecord {
        workbook: String,
        header: String,
        rules: String,
        rule: String,
    },
    /// Leap-43 cross-refs (read): targets, dangling /
    /// duplicate audit and insert-reference plan.
    CrossRefsList {
        document: String,
        targets: String,
        refs: String,
    },
    /// Leap-43 cross-refs (write): record target/ref.
    CrossRefsRecord {
        document: String,
        targets: String,
        refs: String,
        entry: String,
    },
    /// Leap-43 slide animation (read): triggers, timing
    /// audit and preview timeline plan.
    SlideAnimationList {
        deck: String,
        header: String,
        animations: String,
    },
    /// Leap-43 slide animation (write): record/retime.
    SlideAnimationRecord {
        deck: String,
        header: String,
        animations: String,
        animation: String,
    },
    /// Leap-44 slide_transitions (read): recorded model,
    /// audit and plan.
    SlideTransitionsList {
        deck: String,
        header: String,
        transitions: String,
    },
    /// Leap-44 slide_transitions (write): record/step.
    SlideTransitionsRecord {
        deck: String,
        header: String,
        transitions: String,
        transition: String,
    },
    /// Leap-44 writer_sections (read): recorded model,
    /// audit and plan.
    WriterSectionsList {
        document: String,
        header: String,
        sections: String,
    },
    /// Leap-44 writer_sections (write): record/step.
    WriterSectionsRecord {
        document: String,
        header: String,
        sections: String,
        section: String,
    },
    /// Leap-44 footnote_manager (read): recorded model,
    /// audit and plan.
    FootnoteManagerList {
        document: String,
        header: String,
        notes: String,
    },
    /// Leap-44 footnote_manager (write): record/step.
    FootnoteManagerRecord {
        document: String,
        header: String,
        notes: String,
        note: String,
    },
    /// Leap-44 doc_properties (read): recorded model,
    /// audit and plan.
    DocPropertiesList {
        document: String,
        header: String,
        properties: String,
    },
    /// Leap-44 doc_properties (write): record/step.
    DocPropertiesRecord {
        document: String,
        header: String,
        properties: String,
        property: String,
    },
    /// Leap-45 dv_manager (read): recorded model, audit and plan.
    DvManagerList {
        sheet: String,
        header: String,
        rules: String,
    },
    /// Leap-45 dv_manager (write): record/step.
    DvManagerRecord {
        sheet: String,
        header: String,
        rules: String,
        rule: String,
    },
    /// Leap-45 data_connections (read): recorded model, audit and plan.
    DataConnectionsList {
        sheet: String,
        header: String,
        connections: String,
    },
    /// Leap-45 data_connections (write): record/step.
    DataConnectionsRecord {
        sheet: String,
        header: String,
        connections: String,
        connection: String,
    },
    /// Leap-45 presenter_view (read): recorded model, audit and plan.
    PresenterViewList {
        deck: String,
        header: String,
        slides: String,
    },
    /// Leap-45 presenter_view (write): record/step.
    PresenterViewRecord {
        deck: String,
        header: String,
        slides: String,
        slide: String,
    },
    /// Leap-46 master_document (read): recorded model, audit and plan.
    MasterDocumentList {
        title: String,
        header: String,
        subdocuments: String,
    },
    /// Leap-46 master_document (write): record/step.
    MasterDocumentRecord {
        title: String,
        header: String,
        subdocuments: String,
        subdocument: String,
    },
    /// Leap-46 custom_shows (read): recorded model, audit and plan.
    CustomShowsList {
        deck: String,
        header: String,
        shows: String,
    },
    /// Leap-46 custom_shows (write): record/step.
    CustomShowsRecord {
        deck: String,
        header: String,
        shows: String,
        show: String,
    },
    /// Leap-46 sparklines (read): recorded model, audit and plan.
    SparklinesList {
        sheet: String,
        header: String,
        sparklines: String,
    },
    /// Leap-46 sparklines (write): record/step.
    SparklinesRecord {
        sheet: String,
        header: String,
        sparklines: String,
        sparkline: String,
    },
    ArrayFormulasList {
        sheet: String,
        header: String,
        formulas: String,
    },
    ArrayFormulasRecord {
        sheet: String,
        header: String,
        formulas: String,
        formula: String,
    },
    EquationsList {
        document: String,
        header: String,
        equations: String,
    },
    EquationsRecord {
        document: String,
        header: String,
        equations: String,
        equation: String,
    },
    TextBoxesList {
        document: String,
        header: String,
        boxes: String,
    },
    TextBoxesRecord {
        document: String,
        header: String,
        boxes: String,
        box_: String,
    },
    SolverList {
        sheet: String,
        header: String,
        models: String,
    },
    SolverRecord {
        sheet: String,
        header: String,
        models: String,
        model: String,
    },
}

impl OfficeAction {
    pub fn is_write(&self) -> bool {
        matches!(
            self,
            Self::WriterAppendParagraph { .. }
                | Self::WriterReplaceAll { .. }
                | Self::SheetSetCell { .. }
                | Self::SheetPivotMaterialise { .. }
                | Self::SlideAdd { .. }
                | Self::SlideSetNotes { .. }
                | Self::WriterInsertToc
                | Self::SlidesReplaceAll { .. }
                | Self::SheetDvApplyChoice { .. }
                | Self::WriterInsertContents { .. }
                | Self::WriterInsertLiveContents { .. }
                | Self::WriterRefreshFields
                | Self::SheetCfApply { .. }
                | Self::SheetCfClear { .. }
                | Self::SheetDvApply { .. }
                | Self::SheetDvClear { .. }
                | Self::TrackedChangesApply { .. }
                | Self::InspectorRemove { .. }
                | Self::ExternalLinkUpdate { .. }
                | Self::BibliographyCite { .. }
                | Self::PdfOptionsSet { .. }
                | Self::FiguresIndexInsert { .. }
                | Self::AutocorrectAdd { .. }
                | Self::ReadabilityRecord { .. }
                | Self::SubtotalsRecord { .. }
                | Self::DefinedNamesRecord { .. }
                | Self::ConsolidationRecord { .. }
                | Self::HandoutsRecord { .. }
                | Self::SlideMasterRecord { .. }
                | Self::PrintTitlesRecord { .. }
                | Self::ThemeVariantsRecord { .. }
                | Self::CfManagerRecord { .. }
                | Self::CrossRefsRecord { .. }
                | Self::SlideAnimationRecord { .. }
                | Self::SlideTransitionsRecord { .. }
                | Self::WriterSectionsRecord { .. }
                | Self::FootnoteManagerRecord { .. }
                | Self::DocPropertiesRecord { .. }
                | Self::DvManagerRecord { .. }
                | Self::DataConnectionsRecord { .. }
                | Self::PresenterViewRecord { .. }
                | Self::MasterDocumentRecord { .. }
                | Self::CustomShowsRecord { .. }
                | Self::SparklinesRecord { .. }
                | Self::ArrayFormulasRecord { .. }
                | Self::EquationsRecord { .. }
                | Self::TextBoxesRecord { .. }
                | Self::SolverRecord { .. }
        )
    }

    fn name(&self) -> &'static str {
        match self {
            Self::WriterSummary => "writer.summary",
            Self::WriterFind { .. } => "writer.find",
            Self::WriterAppendParagraph { .. } => "writer.append_paragraph",
            Self::WriterReplaceAll { .. } => "writer.replace_all",
            Self::SheetsSummary => "sheets.summary",
            Self::SheetGetCell { .. } => "sheets.get_cell",
            Self::SheetSetCell { .. } => "sheets.set_cell",
            Self::SlidesSummary => "slides.summary",
            Self::SlideNotes { .. } => "slides.notes",
            Self::SlideAdd { .. } => "slides.add",
            Self::SlideSetNotes { .. } => "slides.set_notes",
            Self::HistoryPlan { .. } => "history.plan",
            Self::WriterComparePlan { .. } => "writer.compare_plan",
            Self::WriterMergePlan { .. } => "writer.merge_plan",
            Self::SheetPivot { .. } => "sheets.pivot",
            Self::SheetPivotMaterialise { .. } => "sheets.pivot_materialise",
            Self::LintPlan => "lint.plan",
            Self::WriterToc => "writer.toc",
            Self::WriterInsertToc => "writer.insert_toc",
            Self::SlidesFind { .. } => "slides.find",
            Self::SheetDvChoices { .. } => "sheets.dv_choices",
            Self::SheetDvApplyChoice { .. } => "sheets.dv_apply_choice",
            Self::WriterContents => "writer.contents",
            Self::WriterInsertContents { .. } => "writer.insert_contents",
            Self::WriterStats => "writer.stats",
            Self::SlidesTiming { .. } => "slides.timing",
            Self::SlidesReplaceAll { .. } => "slides.replace_all",
            Self::WriterInsertLiveContents { .. } => "writer.insert_live_contents",
            Self::WriterRefreshFields => "writer.refresh_fields",
            Self::WriterPrintPreview { .. } => "writer.print_preview",
            Self::SheetCfList { .. } => "sheets.cf_list",
            Self::SheetCfApply { .. } => "sheets.cf_apply",
            Self::SheetCfClear { .. } => "sheets.cf_clear",
            Self::SheetDvList { .. } => "sheets.dv_list",
            Self::SheetDvApply { .. } => "sheets.dv_apply",
            Self::SheetDvClear { .. } => "sheets.dv_clear",
            Self::SheetChart { .. } => "sheets.chart",
            Self::MailMergePreview { .. } => "writer.mail_merge_preview",
            Self::TrackedChangesPreview { .. } => "writer.tracked_changes_preview",
            Self::TrackedChangesApply { .. } => "writer.tracked_changes_apply",
            Self::WhatIfEvaluate { .. } => "sheets.what_if_evaluate",
            Self::WhatIfGoalSeek { .. } => "sheets.what_if_goal_seek",
            Self::InspectorReport { .. } => "writer.inspector_report",
            Self::InspectorRemove { .. } => "writer.inspector_remove",
            Self::ExternalLinksList { .. } => "writer.external_links",
            Self::ExternalLinkUpdate { .. } => "writer.external_link_update",
            Self::BibliographyList { .. } => "writer.bibliography",
            Self::BibliographyCite { .. } => "writer.bibliography_cite",
            Self::PdfOptionsPlan { .. } => "writer.pdf_options",
            Self::PdfOptionsSet { .. } => "writer.pdf_options_set",
            Self::FiguresIndexList { .. } => "writer.figures_index",
            Self::FiguresIndexInsert { .. } => "writer.figures_index_insert",
            Self::AutocorrectList { .. } => "writer.autocorrect",
            Self::AutocorrectAdd { .. } => "writer.autocorrect_add",
            Self::ReadabilityList { .. } => "writer.readability",
            Self::ReadabilityRecord { .. } => "writer.readability_record",
            Self::SubtotalsList { .. } => "sheets.subtotals",
            Self::SubtotalsRecord { .. } => "sheets.subtotals_record",
            Self::DefinedNamesList { .. } => "sheets.defined_names",
            Self::DefinedNamesRecord { .. } => "sheets.defined_names_record",
            Self::ConsolidationList { .. } => "sheets.consolidation",
            Self::ConsolidationRecord { .. } => "sheets.consolidation_record",
            Self::HandoutsList { .. } => "slides.handouts",
            Self::HandoutsRecord { .. } => "slides.handouts_record",
            Self::SlideMasterList { .. } => "slides.slide_master",
            Self::SlideMasterRecord { .. } => "slides.slide_master_record",
            Self::PrintTitlesList { .. } => "sheets.print_titles",
            Self::PrintTitlesRecord { .. } => "sheets.print_titles_record",
            Self::ThemeVariantsList { .. } => "slides.theme_variants",
            Self::ThemeVariantsRecord { .. } => "slides.theme_variants_record",
            Self::CfManagerList { .. } => "sheets.cf_manager",
            Self::CfManagerRecord { .. } => "sheets.cf_manager_record",
            Self::CrossRefsList { .. } => "writer.cross_refs",
            Self::CrossRefsRecord { .. } => "writer.cross_refs_record",
            Self::SlideAnimationList { .. } => "slides.slide_animation",
            Self::SlideAnimationRecord { .. } => "slides.slide_animation_record",
            Self::SlideTransitionsList { .. } => "slides.slide_transitions",
            Self::SlideTransitionsRecord { .. } => "slides.slide_transitions_record",
            Self::WriterSectionsList { .. } => "writer.sections",
            Self::WriterSectionsRecord { .. } => "writer.sections_record",
            Self::FootnoteManagerList { .. } => "writer.footnote_manager",
            Self::FootnoteManagerRecord { .. } => "writer.footnote_manager_record",
            Self::DocPropertiesList { .. } => "writer.doc_properties",
            Self::DocPropertiesRecord { .. } => "writer.doc_properties_record",
            Self::DvManagerList { .. } => "sheets.dv_manager",
            Self::DvManagerRecord { .. } => "sheets.dv_manager_record",
            Self::DataConnectionsList { .. } => "sheets.data_connections",
            Self::DataConnectionsRecord { .. } => "sheets.data_connections_record",
            Self::PresenterViewList { .. } => "slides.presenter_view",
            Self::PresenterViewRecord { .. } => "slides.presenter_view_record",
            Self::MasterDocumentList { .. } => "writer.master_document",
            Self::MasterDocumentRecord { .. } => "writer.master_document_record",
            Self::CustomShowsList { .. } => "slides.custom_shows",
            Self::CustomShowsRecord { .. } => "slides.custom_shows_record",
            Self::SparklinesList { .. } => "sheets.sparklines",
            Self::SparklinesRecord { .. } => "sheets.sparklines_record",
            Self::ArrayFormulasList { .. } => "sheets.array_formulas",
            Self::ArrayFormulasRecord { .. } => "sheets.array_formulas_record",
            Self::EquationsList { .. } => "writer.equations",
            Self::EquationsRecord { .. } => "writer.equations_record",
            Self::TextBoxesList { .. } => "writer.text_boxes",
            Self::TextBoxesRecord { .. } => "writer.text_boxes_record",
            Self::SolverList { .. } => "sheets.solver",
            Self::SolverRecord { .. } => "sheets.solver_record",
        }
    }
}

/// The three models an action runs against. Sheets are the whole
/// workbook in tab order; the host owns persistence.
pub struct OfficeModels<'a> {
    pub doc: &'a mut Document,
    pub sheets: &'a mut [Sheet],
    pub deck: &'a mut Deck,
}

const MAX_TEXT: usize = 10_000;
/// Audit retention cap: oldest entries drop past this, and each
/// entry is truncated, so a long session (or a read returning
/// long notes) cannot grow memory or retain document text
/// without bound in the log.
const MAX_AUDIT_ENTRIES: usize = 1024;
const MAX_AUDIT_ENTRY_CHARS: usize = 200;
/// Replace-all growth cap (added characters), so a 1-char
/// needle with a max-size replacement cannot expand a document
/// by orders of magnitude in one action.
const MAX_REPLACE_GROWTH: usize = 100_000;

fn bounded(text: &str) -> Result<(), String> {
    if text.chars().count() > MAX_TEXT {
        Err(format!("text over the {MAX_TEXT}-character agent limit"))
    } else {
        Ok(())
    }
}

/// Parse an agent range argument: `A1`, `A1:B9` (either
/// corner order), or empty for the whole addressable sheet
/// (clear verbs only; apply verbs refuse empty upstream by
/// passing `allow_whole = false`).
fn parse_agent_range(text: &str, allow_whole: bool) -> Result<(CellAddr, CellAddr), String> {
    let text = text.trim();
    if text.is_empty() {
        if allow_whole {
            return Ok((
                CellAddr::new(0, 0),
                CellAddr::new(u32::from(u16::MAX), u32::MAX / 2),
            ));
        }
        return Err("empty range: name a cell or range like B2 or B2:B9".into());
    }
    bounded(text)?;
    let (a, b) = match text.split_once(':') {
        Some((a, b)) => (a, b),
        None => (text, text),
    };
    let a = CellAddr::parse(a.trim()).ok_or_else(|| format!("bad range {text:?}"))?;
    let b = CellAddr::parse(b.trim()).ok_or_else(|| format!("bad range {text:?}"))?;
    Ok((
        CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
        CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
    ))
}

/// One agent session: capability + audit log.
#[derive(Debug, Default)]
pub struct OfficeAgent {
    capability: Capability,
    audit: Vec<String>,
}

/// Shared pivot build for the read and materialise verbs:
/// same range/spec spellings and refusals on both surfaces.
fn build_agent_pivot(
    sheets: &[Sheet],
    sheet: usize,
    range: &str,
    spec: &str,
) -> Result<crate::pivot::PivotTable, String> {
    bounded(spec)?;
    bounded(range)?;
    let sh = sheets
        .get(sheet)
        .ok_or_else(|| format!("no sheet {sheet}"))?;
    let (lo_text, hi_text) = range
        .split_once(':')
        .ok_or_else(|| format!("pivot range {range:?} needs A1:D6 form"))?;
    let lo = CellAddr::parse(lo_text.trim())
        .ok_or_else(|| format!("bad pivot range start {lo_text:?}"))?;
    let hi = CellAddr::parse(hi_text.trim())
        .ok_or_else(|| format!("bad pivot range end {hi_text:?}"))?;
    if hi.row <= lo.row || hi.col < lo.col {
        return Err("pivot range needs a header row plus data rows".into());
    }
    // Bound the rectangle so a hostile range cannot make the
    // builder scan an unbounded grid.
    let cells = u64::from(hi.col - lo.col + 1) * u64::from(hi.row - lo.row + 1);
    if cells > 1_000_000 {
        return Err(format!(
            "pivot range covers {cells} cells, over the 1000000-cell agent limit"
        ));
    }
    let headers = sheet_headers(sh, lo.row, lo.col, hi.col);
    let parsed = parse_pivot_spec(&headers, spec)?;
    pivot_from_sheet(sh, lo.row, lo.col, hi.col, hi.row, &parsed).map_err(|e| e.to_string())
}

impl OfficeAgent {
    /// New deny-by-default (read-only) session.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn capability(&self) -> Capability {
        self.capability
    }

    /// Host-side grant/revoke. Agents cannot call this on
    /// themselves through [`OfficeAction`] — there is no action
    /// for it, by design.
    pub fn set_capability(&mut self, capability: Capability) {
        self.capability = capability;
        self.push_audit(format!("capability -> {capability:?}"));
    }

    fn push_audit(&mut self, entry: String) {
        let entry: String = entry.chars().take(MAX_AUDIT_ENTRY_CHARS).collect();
        self.audit.push(entry);
        if self.audit.len() > MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() - MAX_AUDIT_ENTRIES;
            self.audit.drain(..excess);
        }
    }

    /// Every attempted action, allowed or refused, in order.
    pub fn audit_log(&self) -> &[String] {
        &self.audit
    }

    /// Run one action. Returns a human-readable result summary
    /// (never the whole document). Refusals are errors and are
    /// audited exactly like successes.
    pub fn execute(
        &mut self,
        models: &mut OfficeModels<'_>,
        action: OfficeAction,
    ) -> Result<String, String> {
        let name = action.name();
        let result = self.execute_inner(models, &action);
        match &result {
            Ok(summary) => self.push_audit(format!("{name} ok: {summary}")),
            Err(e) => self.push_audit(format!("{name} refused: {e}")),
        }
        result
    }

    fn execute_inner(
        &self,
        models: &mut OfficeModels<'_>,
        action: &OfficeAction,
    ) -> Result<String, String> {
        if action.is_write() && self.capability != Capability::ReadWrite {
            return Err("read-only session: host must grant write capability".into());
        }
        match action {
            OfficeAction::WriterSummary => Ok(format!(
                "{}: {} words, {} blocks, headings: {}",
                models.doc.title,
                models.doc.word_count(),
                models.doc.blocks.len(),
                models
                    .doc
                    .headings()
                    .iter()
                    .map(|(_, _, t)| t.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
            OfficeAction::WriterFind { needle } => {
                if needle.is_empty() {
                    return Err("empty needle".into());
                }
                bounded(needle)?;
                let hits = models.doc.find(needle);
                Ok(format!(
                    "{} match(es) in blocks {:?}",
                    hits.len(),
                    hits.iter().map(|h| h.0).collect::<Vec<_>>()
                ))
            }
            OfficeAction::WriterAppendParagraph { text } => {
                bounded(text)?;
                models.doc.append_para(Paragraph::new(text.clone()));
                Ok(format!(
                    "appended paragraph; {} words",
                    models.doc.word_count()
                ))
            }
            OfficeAction::WriterReplaceAll {
                needle,
                replacement,
            } => {
                if needle.is_empty() {
                    return Err("empty needle".into());
                }
                bounded(needle)?;
                bounded(replacement)?;
                let growth_per_hit = replacement
                    .chars()
                    .count()
                    .saturating_sub(needle.chars().count());
                let hits = models.doc.find(needle).len();
                if hits.saturating_mul(growth_per_hit) > MAX_REPLACE_GROWTH {
                    return Err(format!(
                        "replace-all would grow the document by over {MAX_REPLACE_GROWTH} characters"
                    ));
                }
                let n = models.doc.replace_all(needle, replacement);
                Ok(format!("replaced {n} occurrence(s)"))
            }
            OfficeAction::SheetsSummary => Ok(models
                .sheets
                .iter()
                .enumerate()
                .map(|(i, sh)| {
                    let used = sh
                        .used_range()
                        .map(|(c, r)| format!("{}x{}", c + 1, r + 1))
                        .unwrap_or_else(|| "empty".into());
                    format!("{i}: {} ({used})", sh.name)
                })
                .collect::<Vec<_>>()
                .join("; ")),
            OfficeAction::SheetGetCell { sheet, addr } => {
                let sh = models
                    .sheets
                    .get(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                let addr = CellAddr::parse(addr).ok_or_else(|| format!("bad cell {addr:?}"))?;
                Ok(format!(
                    "{}!{} input={:?} value={}{}",
                    sh.name,
                    addr.name(),
                    sh.input(addr),
                    sh.display(addr),
                    sh.spill_at(addr)
                        .map(|sp| format!(" ({})", sp.summary()))
                        .unwrap_or_default()
                ))
            }
            OfficeAction::SheetSetCell { sheet, addr, input } => {
                bounded(input)?;
                let addr = CellAddr::parse(addr).ok_or_else(|| format!("bad cell {addr:?}"))?;
                let sh = models
                    .sheets
                    .get_mut(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                sh.set(addr, input.clone());
                // Cross-sheet dependents refresh workbook-wide.
                recalc_workbook(models.sheets);
                let sh = &models.sheets[*sheet];
                Ok(format!(
                    "{}!{} = {}",
                    sh.name,
                    addr.name(),
                    sh.display(addr)
                ))
            }
            OfficeAction::SlidesSummary => Ok(format!(
                "{}: {} slide(s): {}",
                models.deck.title,
                models.deck.slides.len(),
                models
                    .deck
                    .slides
                    .iter()
                    .map(|sl| sl.title())
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
            OfficeAction::SlideNotes { slide } => {
                let sl = models
                    .deck
                    .slides
                    .get(*slide)
                    .ok_or_else(|| format!("no slide {slide}"))?;
                Ok(sl.notes.clone())
            }
            OfficeAction::SlideAdd { title, body } => {
                bounded(title)?;
                bounded(body)?;
                let slide = models.deck.make_slide(Layout::TitleContent, title, body);
                models.deck.append_slide(slide);
                Ok(format!("{} slide(s)", models.deck.slides.len()))
            }
            OfficeAction::SlideSetNotes { slide, notes } => {
                bounded(notes)?;
                if models.deck.set_notes(*slide, notes.clone()) {
                    Ok(format!("notes set on slide {}", slide + 1))
                } else {
                    Err(format!("no slide {slide}"))
                }
            }
            OfficeAction::HistoryPlan {
                entries_text,
                now_unix,
            } => {
                if entries_text.len() > 100_000 {
                    return Err("history text over the 100000-byte agent limit".into());
                }
                let entries = decode_entries(entries_text)?;
                let plan = plan_history(&entries, &HistoryPolicy::default(), *now_unix)?;
                let recovery = match recovery_candidate(&entries, *now_unix)? {
                    Some(c) => format!(
                        "; recovery candidate {} ({}s of unsaved work{})",
                        c.entry.id,
                        c.unsaved_secs,
                        if c.future_dated { ", future-dated" } else { "" }
                    ),
                    None => "; no recovery candidate".into(),
                };
                Ok(format!("history dry run: {}{recovery}", plan.summary()))
            }
            OfficeAction::WriterComparePlan { other_text } => {
                if other_text.len() > 100_000 {
                    return Err("compare text over the 100000-byte agent limit".into());
                }
                let other = Document::from_plain_text("other", other_text);
                let report = compare_documents(models.doc, &other)?;
                Ok(format!("compare plan only: {}", report.summary()))
            }
            OfficeAction::WriterMergePlan {
                base_text,
                theirs_text,
            } => {
                if base_text.len() > 100_000 || theirs_text.len() > 100_000 {
                    return Err("merge text over the 100000-byte agent limit".into());
                }
                let base = Document::from_plain_text("base", base_text);
                let theirs = Document::from_plain_text("theirs", theirs_text);
                let plan = plan_merge(&base, models.doc, &theirs, MergePolicy::Manual)?;
                Ok(format!("merge plan only (manual): {}", plan.summary()))
            }
            OfficeAction::SheetPivot { sheet, range, spec } => {
                let table = build_agent_pivot(models.sheets, *sheet, range, spec)?;
                let mut csv = table.to_csv();
                if csv.chars().count() > 4_000 {
                    csv = csv.chars().take(4_000).collect();
                    csv.push_str("... (truncated)");
                }
                Ok(format!("pivot read-only: {}\n{csv}", table.summary()))
            }
            OfficeAction::SheetPivotMaterialise {
                sheet,
                range,
                spec,
                target_sheet,
                target_addr,
                confirm,
            } => {
                bounded(target_addr)?;
                let origin = CellAddr::parse(target_addr.trim())
                    .ok_or_else(|| format!("bad pivot target {target_addr:?}"))?;
                if *target_sheet >= models.sheets.len() {
                    return Err(format!("no sheet {target_sheet}"));
                }
                let table = build_agent_pivot(models.sheets, *sheet, range, spec)?;
                let (rows, cols) = table.dimensions();
                // Refuse a target rectangle overlapping the
                // source rectangle on the same sheet: writing
                // values over source cells would corrupt the
                // data the pivot was built from.
                let overlaps = target_sheet == sheet
                    && range
                        .split_once(':')
                        .and_then(|(a, b)| {
                            Some((CellAddr::parse(a.trim())?, CellAddr::parse(b.trim())?))
                        })
                        .is_some_and(|(lo, hi)| {
                            origin.col <= hi.col
                                && origin.col + (cols as u32).saturating_sub(1) >= lo.col
                                && origin.row <= hi.row
                                && origin.row + (rows as u32).saturating_sub(1) >= lo.row
                        });
                let target_name = models.sheets[*target_sheet].name.clone();
                if !confirm {
                    // Plan step: name the exact rectangle and
                    // whether it is free, write nothing.
                    let blocked = {
                        let target = &models.sheets[*target_sheet];
                        (0..rows as u32).any(|r| {
                            (0..cols as u32).any(|c| {
                                target
                                    .cells
                                    .get(&CellAddr::new(origin.col + c, origin.row + r))
                                    .is_some_and(|cell| !cell.input.trim().is_empty())
                            })
                        })
                    };
                    return Ok(format!(
                        "pivot materialise plan only: {} into {target_name}!{} ({rows}x{cols}); target {}; confirm to write (values materialised, not a live pivotTable)",
                        table.summary(),
                        origin.name(),
                        if overlaps {
                            "overlaps the source range and would refuse"
                        } else if blocked {
                            "is NOT empty and would refuse"
                        } else {
                            "is empty"
                        }
                    ));
                }
                if overlaps {
                    return Err("pivot target overlaps the source range; nothing written".into());
                }
                let (written_rows, written_cols) =
                    write_pivot_to_sheet(&table, &mut models.sheets[*target_sheet], origin)?;
                recalc_workbook(models.sheets);
                Ok(format!(
                    "pivot materialised on {target_name}!{} ({written_rows} rows x {written_cols} cols): {}; values are materialised, rebuild after source edits (not a live pivotTable)",
                    origin.name(),
                    table.summary()
                ))
            }
            OfficeAction::SheetChart { sheet, range, spec } => {
                bounded(range)?;
                bounded(spec)?;
                let sh = models
                    .sheets
                    .get(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                let (lo, hi) = parse_agent_range(range, false)?;
                let cells = u64::from(hi.col - lo.col + 1) * u64::from(hi.row - lo.row + 1);
                if cells > 100_000 {
                    return Err(format!(
                        "chart range covers {cells} cells, over the 100000-cell agent limit"
                    ));
                }
                let (title, labels, values) = crate::chart::series_from_sheet(sh, lo, hi)?;
                let parsed = crate::chart::ChartSpec::parse(spec)?;
                let report = crate::chart::analyse_chart(&labels, &values, parsed)?;
                Ok(format!(
                    "chart analytics{}: {}\n{}",
                    if title.is_empty() {
                        String::new()
                    } else {
                        format!(" ({title})")
                    },
                    report.summary(),
                    report.lines(50).join("\n")
                ))
            }
            OfficeAction::TrackedChangesPreview { author, revised } => {
                bounded(author)?;
                bounded(revised)?;
                let base: Vec<String> = models.doc.blocks.iter().map(|b| b.plain_text()).collect();
                let revised_blocks: Vec<String> = revised.lines().map(|l| l.to_string()).collect();
                let doc = crate::tracked_changes::TrackedChanges::redline(
                    &models.doc.title,
                    author,
                    base,
                    &revised_blocks,
                    0,
                )?;
                Ok(format!("{}\n{}", doc.summary(), doc.lines(50).join("\n")))
            }
            OfficeAction::TrackedChangesApply {
                author,
                revised,
                scope,
            } => {
                bounded(author)?;
                bounded(revised)?;
                bounded(scope)?;
                let base: Vec<String> = models.doc.blocks.iter().map(|b| b.plain_text()).collect();
                let revised_blocks: Vec<String> = revised.lines().map(|l| l.to_string()).collect();
                let mut doc = crate::tracked_changes::TrackedChanges::redline(
                    &models.doc.title,
                    author,
                    base,
                    &revised_blocks,
                    0,
                )?;
                let resolved = match scope.as_str() {
                    "all-accept" => doc.resolve_scope(None, true)?,
                    "all-reject" => doc.resolve_scope(None, false)?,
                    "author-accept" => doc.resolve_scope(Some(author), true)?,
                    "author-reject" => doc.resolve_scope(Some(author), false)?,
                    other => {
                        let (id, verb) = other
                            .rsplit_once(':')
                            .ok_or_else(|| format!("unknown tracked-changes scope {other:?}"))?;
                        let accept = match verb {
                            "accept" => true,
                            "reject" => false,
                            _ => return Err(format!("unknown tracked-changes scope {other:?}")),
                        };
                        doc.resolve(id, accept)?;
                        1
                    }
                };
                let final_blocks = doc.final_blocks();
                models.doc.blocks = final_blocks
                    .iter()
                    .map(|text| {
                        crate::writer::Block::Para(crate::writer::Paragraph::new(text.clone()))
                    })
                    .collect();
                if models.doc.blocks.is_empty() {
                    models.doc.blocks.push(crate::writer::Block::Para(
                        crate::writer::Paragraph::new(""),
                    ));
                }
                models.doc.dirty = true;
                Ok(format!(
                    "resolved {resolved} tracked change(s) ({scope}); {}; document now {} block(s), pending changes kept the original text",
                    doc.summary(),
                    final_blocks.len()
                ))
            }
            OfficeAction::WhatIfEvaluate {
                formula,
                vars,
                scenarios,
            } => {
                bounded(formula)?;
                bounded(vars)?;
                bounded(scenarios)?;
                let mut model = crate::what_if::WhatIfModel::new(
                    "Model",
                    formula,
                    crate::what_if::parse_assignments(vars)?,
                )?;
                if !scenarios.trim().is_empty() {
                    for spec in scenarios.split(';') {
                        let (name, assignments) = spec
                            .split_once(':')
                            .ok_or_else(|| format!("scenario {spec:?} wants Name:x=2"))?;
                        model.add_scenario(
                            name.trim(),
                            crate::what_if::parse_assignments(assignments)?,
                        )?;
                    }
                }
                Ok(model.scenario_lines()?.join("\n"))
            }
            OfficeAction::WhatIfGoalSeek {
                formula,
                vars,
                goal,
            } => {
                bounded(formula)?;
                bounded(vars)?;
                bounded(goal)?;
                let model = crate::what_if::WhatIfModel::new(
                    "Model",
                    formula,
                    crate::what_if::parse_assignments(vars)?,
                )?;
                let parts: Vec<&str> = goal.split(':').collect();
                if parts.len() != 4 {
                    return Err(format!("goal {goal:?} wants var:target:lo:hi"));
                }
                let num = |s: &str| {
                    s.parse::<f64>()
                        .map_err(|_| format!("goal {goal:?} has a bad number {s:?}"))
                };
                let (target, lo, hi) = (num(parts[1])?, num(parts[2])?, num(parts[3])?);
                let seek = model.goal_seek(parts[0], target, lo, hi)?;
                Ok(seek.line(target))
            }
            OfficeAction::InspectorReport {
                document,
                findings,
                categories,
            } => {
                bounded(document)?;
                bounded(findings)?;
                bounded(categories)?;
                let inspector =
                    crate::inspector::DocumentInspector::parse_spec(document, findings)?;
                let mut lines = inspector.lines(50);
                if !categories.trim().is_empty() {
                    lines.extend(
                        inspector.remove_plan(&crate::inspector::parse_categories(categories)?)?,
                    );
                }
                Ok(lines.join("\n"))
            }
            OfficeAction::InspectorRemove {
                document,
                findings,
                categories,
            } => {
                bounded(document)?;
                bounded(findings)?;
                bounded(categories)?;
                let mut inspector =
                    crate::inspector::DocumentInspector::parse_spec(document, findings)?;
                let lines =
                    inspector.apply_remove(&crate::inspector::parse_categories(categories)?)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::ExternalLinksList {
                document,
                links,
                name,
            } => {
                bounded(document)?;
                bounded(links)?;
                bounded(name)?;
                let links = crate::external_links::ExternalLinks::parse_spec(document, links)?;
                let mut lines = links.lines(50);
                if !name.trim().is_empty() {
                    lines.extend(links.break_plan(name)?);
                }
                Ok(lines.join("\n"))
            }
            OfficeAction::ExternalLinkUpdate {
                document,
                links,
                name,
                target,
            } => {
                bounded(document)?;
                bounded(links)?;
                bounded(name)?;
                bounded(target)?;
                let mut links = crate::external_links::ExternalLinks::parse_spec(document, links)?;
                let lines = links.apply_update(name, target)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::BibliographyList {
                document,
                style,
                sources,
                key,
            } => {
                bounded(document)?;
                bounded(style)?;
                bounded(sources)?;
                bounded(key)?;
                let book = crate::bibliography::Bibliography::parse_spec(
                    document,
                    crate::bibliography::CitationStyle::parse(style)?,
                    sources,
                )?;
                let mut lines = book.lines(50);
                if !key.trim().is_empty() {
                    lines.extend(book.cite_plan(key)?);
                }
                Ok(lines.join("\n"))
            }
            OfficeAction::BibliographyCite {
                document,
                style,
                sources,
                key,
            } => {
                bounded(document)?;
                bounded(style)?;
                bounded(sources)?;
                bounded(key)?;
                let mut book = crate::bibliography::Bibliography::parse_spec(
                    document,
                    crate::bibliography::CitationStyle::parse(style)?,
                    sources,
                )?;
                let lines = book.apply_cite(key)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::PdfOptionsPlan {
                document,
                options,
                output,
            } => {
                bounded(document)?;
                bounded(options)?;
                bounded(output)?;
                let options = crate::pdf_options::PdfOptions::parse_spec(document, options)?;
                Ok(options.export_plan(output)?.join("\n"))
            }
            OfficeAction::PdfOptionsSet {
                document,
                options,
                output,
            } => {
                bounded(document)?;
                bounded(options)?;
                bounded(output)?;
                let options = crate::pdf_options::PdfOptions::parse_spec(document, options)?;
                let mut lines = options.export_plan(output)?;
                lines.push(format!(
                    "Recorded options: {} (exports nothing; no password accepted or stored)",
                    options.summary()
                ));
                Ok(lines.join("\n"))
            }
            OfficeAction::FiguresIndexList {
                document,
                captions,
                index_entries,
                section,
            } => {
                bounded(document)?;
                bounded(captions)?;
                bounded(index_entries)?;
                bounded(section)?;
                let book = crate::figures_index::FiguresIndex::parse_spec(
                    document,
                    captions,
                    index_entries,
                )?;
                let mut lines = book.lines(50);
                if !section.trim().is_empty() {
                    lines.extend(book.insert_plan(section)?);
                }
                Ok(lines.join("\n"))
            }
            OfficeAction::FiguresIndexInsert {
                document,
                captions,
                index_entries,
                section,
            } => {
                bounded(document)?;
                bounded(captions)?;
                bounded(index_entries)?;
                bounded(section)?;
                let mut book = crate::figures_index::FiguresIndex::parse_spec(
                    document,
                    captions,
                    index_entries,
                )?;
                let lines = book.apply_insert(section)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::AutocorrectList {
                profile,
                options,
                entries,
                text,
            } => {
                bounded(profile)?;
                bounded(options)?;
                bounded(entries)?;
                bounded(text)?;
                let book =
                    crate::autocorrect::AutocorrectBook::parse_spec(profile, options, entries)?;
                let mut lines = book.lines(50);
                if !text.is_empty() {
                    lines.extend(book.preview(text)?);
                }
                Ok(lines.join("\n"))
            }
            OfficeAction::AutocorrectAdd {
                profile,
                options,
                entries,
                entry,
            } => {
                bounded(profile)?;
                bounded(options)?;
                bounded(entries)?;
                bounded(entry)?;
                let mut book =
                    crate::autocorrect::AutocorrectBook::parse_spec(profile, options, entries)?;
                let entry = crate::autocorrect::AutocorrectEntry::parse_spec(entry)?;
                let lines = book.apply_add(entry)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::ReadabilityList {
                document,
                goal,
                snapshots,
                text,
            } => {
                bounded(document)?;
                bounded(goal)?;
                bounded(snapshots)?;
                bounded(text)?;
                let book =
                    crate::readability::ReadabilityBook::parse_spec(document, goal, snapshots)?;
                let mut lines = book.lines(50);
                if !text.is_empty() {
                    lines.extend(book.analysis_lines(text)?);
                }
                Ok(lines.join("\n"))
            }
            OfficeAction::ReadabilityRecord {
                document,
                goal,
                snapshots,
                label,
                text,
            } => {
                bounded(document)?;
                bounded(goal)?;
                bounded(snapshots)?;
                bounded(label)?;
                bounded(text)?;
                let mut book =
                    crate::readability::ReadabilityBook::parse_spec(document, goal, snapshots)?;
                let lines = book.apply_record_text(label, text)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::SubtotalsList {
                sheet,
                function,
                rows,
                outline,
            } => {
                bounded(sheet)?;
                bounded(function)?;
                bounded(rows)?;
                bounded(outline)?;
                let book =
                    crate::subtotals::SubtotalsBook::parse_spec(sheet, function, rows, outline)?;
                let mut lines = book.lines(50);
                lines.extend(book.insert_plan());
                Ok(lines.join("\n"))
            }
            OfficeAction::SubtotalsRecord {
                sheet,
                function,
                rows,
                outline,
                group,
            } => {
                bounded(sheet)?;
                bounded(function)?;
                bounded(rows)?;
                bounded(outline)?;
                bounded(group)?;
                let mut book =
                    crate::subtotals::SubtotalsBook::parse_spec(sheet, function, rows, outline)?;
                let lines = book.apply_add_outline(group)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::DefinedNamesList { workbook, entries } => {
                bounded(workbook)?;
                bounded(entries)?;
                let book = crate::defined_names::DefinedNamesBook::parse_spec(workbook, entries)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::DefinedNamesRecord {
                workbook,
                entries,
                entry,
            } => {
                bounded(workbook)?;
                bounded(entries)?;
                bounded(entry)?;
                let mut book =
                    crate::defined_names::DefinedNamesBook::parse_spec(workbook, entries)?;
                let lines = book.apply_record(entry)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::ConsolidationList {
                target,
                function,
                rows,
            } => {
                bounded(target)?;
                bounded(function)?;
                bounded(rows)?;
                let book =
                    crate::consolidation::ConsolidationBook::parse_spec(target, function, rows)?;
                let mut lines = book.lines(50);
                lines.extend(book.write_plan());
                Ok(lines.join("\n"))
            }
            OfficeAction::ConsolidationRecord {
                target,
                function,
                rows,
                row,
            } => {
                bounded(target)?;
                bounded(function)?;
                bounded(rows)?;
                bounded(row)?;
                let mut book =
                    crate::consolidation::ConsolidationBook::parse_spec(target, function, rows)?;
                let lines = book.apply_record(row)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::HandoutsList {
                deck,
                layout,
                slides,
            } => {
                bounded(deck)?;
                bounded(layout)?;
                bounded(slides)?;
                let book = crate::handouts::HandoutsBook::parse_spec(deck, layout, slides)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::HandoutsRecord {
                deck,
                layout,
                slides,
                slide,
            } => {
                bounded(deck)?;
                bounded(layout)?;
                bounded(slides)?;
                bounded(slide)?;
                let mut book = crate::handouts::HandoutsBook::parse_spec(deck, layout, slides)?;
                let lines = book.apply_record(slide)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::SlideMasterList {
                deck,
                theme,
                layouts,
            } => {
                bounded(deck)?;
                bounded(theme)?;
                bounded(layouts)?;
                let book = crate::slide_master::SlideMasterBook::parse_spec(deck, theme, layouts)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::SlideMasterRecord {
                deck,
                theme,
                layouts,
                layout,
            } => {
                bounded(deck)?;
                bounded(theme)?;
                bounded(layouts)?;
                bounded(layout)?;
                let mut book =
                    crate::slide_master::SlideMasterBook::parse_spec(deck, theme, layouts)?;
                let lines = book.apply_record(layout)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::PrintTitlesList {
                workbook,
                titles,
                setup,
            } => {
                bounded(workbook)?;
                bounded(titles)?;
                bounded(setup)?;
                let book =
                    crate::print_titles::PrintTitlesBook::parse_spec(workbook, titles, setup)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::PrintTitlesRecord {
                workbook,
                titles,
                setup,
                change,
            } => {
                bounded(workbook)?;
                bounded(titles)?;
                bounded(setup)?;
                bounded(change)?;
                let mut book =
                    crate::print_titles::PrintTitlesBook::parse_spec(workbook, titles, setup)?;
                let lines = book.apply_record(change)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::ThemeVariantsList {
                document,
                header,
                variants,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(variants)?;
                let book = crate::theme_variants::ThemeVariantsBook::parse_spec(
                    document, header, variants,
                )?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::ThemeVariantsRecord {
                document,
                header,
                variants,
                variant,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(variants)?;
                bounded(variant)?;
                let mut book = crate::theme_variants::ThemeVariantsBook::parse_spec(
                    document, header, variants,
                )?;
                let lines = book.apply_record(variant)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::CfManagerList {
                workbook,
                header,
                rules,
            } => {
                bounded(workbook)?;
                bounded(header)?;
                bounded(rules)?;
                let book = crate::cf_manager::CfManagerBook::parse_spec(workbook, header, rules)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::CfManagerRecord {
                workbook,
                header,
                rules,
                rule,
            } => {
                bounded(workbook)?;
                bounded(header)?;
                bounded(rules)?;
                bounded(rule)?;
                let mut book =
                    crate::cf_manager::CfManagerBook::parse_spec(workbook, header, rules)?;
                let lines = book.apply_record(rule)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::CrossRefsList {
                document,
                targets,
                refs,
            } => {
                bounded(document)?;
                bounded(targets)?;
                bounded(refs)?;
                let book = crate::cross_refs::CrossRefsBook::parse_spec(document, targets, refs)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::CrossRefsRecord {
                document,
                targets,
                refs,
                entry,
            } => {
                bounded(document)?;
                bounded(targets)?;
                bounded(refs)?;
                bounded(entry)?;
                let mut book =
                    crate::cross_refs::CrossRefsBook::parse_spec(document, targets, refs)?;
                let lines = book.apply_record(entry)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::SlideAnimationList {
                deck,
                header,
                animations,
            } => {
                bounded(deck)?;
                bounded(header)?;
                bounded(animations)?;
                let book = crate::slide_animation::SlideAnimationBook::parse_spec(
                    deck, header, animations,
                )?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::SlideAnimationRecord {
                deck,
                header,
                animations,
                animation,
            } => {
                bounded(deck)?;
                bounded(header)?;
                bounded(animations)?;
                bounded(animation)?;
                let mut book = crate::slide_animation::SlideAnimationBook::parse_spec(
                    deck, header, animations,
                )?;
                let lines = book.apply_record(animation)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::SlideTransitionsList {
                deck,
                header,
                transitions,
            } => {
                bounded(deck)?;
                bounded(header)?;
                bounded(transitions)?;
                let book = crate::slide_transitions::SlideTransitionsBook::parse_spec(
                    deck,
                    header,
                    transitions,
                )?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::SlideTransitionsRecord {
                deck,
                header,
                transitions,
                transition,
            } => {
                bounded(deck)?;
                bounded(header)?;
                bounded(transitions)?;
                bounded(transition)?;
                let mut book = crate::slide_transitions::SlideTransitionsBook::parse_spec(
                    deck,
                    header,
                    transitions,
                )?;
                let lines = book.apply_record(transition)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::WriterSectionsList {
                document,
                header,
                sections,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(sections)?;
                let book = crate::writer_sections::WriterSectionsBook::parse_spec(
                    document, header, sections,
                )?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::WriterSectionsRecord {
                document,
                header,
                sections,
                section,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(sections)?;
                bounded(section)?;
                let mut book = crate::writer_sections::WriterSectionsBook::parse_spec(
                    document, header, sections,
                )?;
                let lines = book.apply_record(section)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::FootnoteManagerList {
                document,
                header,
                notes,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(notes)?;
                let book = crate::footnote_manager::FootnoteManagerBook::parse_spec(
                    document, header, notes,
                )?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::FootnoteManagerRecord {
                document,
                header,
                notes,
                note,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(notes)?;
                bounded(note)?;
                let mut book = crate::footnote_manager::FootnoteManagerBook::parse_spec(
                    document, header, notes,
                )?;
                let lines = book.apply_record(note)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::DocPropertiesList {
                document,
                header,
                properties,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(properties)?;
                let book = crate::doc_properties::DocPropertiesBook::parse_spec(
                    document, header, properties,
                )?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::DocPropertiesRecord {
                document,
                header,
                properties,
                property,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(properties)?;
                bounded(property)?;
                let mut book = crate::doc_properties::DocPropertiesBook::parse_spec(
                    document, header, properties,
                )?;
                let lines = book.apply_record(property)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::DvManagerList {
                sheet,
                header,
                rules,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(rules)?;
                let book = crate::dv_manager::DvManagerBook::parse_spec(sheet, header, rules)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::DvManagerRecord {
                sheet,
                header,
                rules,
                rule,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(rules)?;
                bounded(rule)?;
                let mut book = crate::dv_manager::DvManagerBook::parse_spec(sheet, header, rules)?;
                let lines = book.apply_record(rule)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::DataConnectionsList {
                sheet,
                header,
                connections,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(connections)?;
                let book = crate::data_connections::DataConnectionsBook::parse_spec(
                    sheet,
                    header,
                    connections,
                )?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::DataConnectionsRecord {
                sheet,
                header,
                connections,
                connection,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(connections)?;
                bounded(connection)?;
                let mut book = crate::data_connections::DataConnectionsBook::parse_spec(
                    sheet,
                    header,
                    connections,
                )?;
                let lines = book.apply_record(connection)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::PresenterViewList {
                deck,
                header,
                slides,
            } => {
                bounded(deck)?;
                bounded(header)?;
                bounded(slides)?;
                let book =
                    crate::presenter_view::PresenterViewBook::parse_spec(deck, header, slides)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::PresenterViewRecord {
                deck,
                header,
                slides,
                slide,
            } => {
                bounded(deck)?;
                bounded(header)?;
                bounded(slides)?;
                bounded(slide)?;
                let mut book =
                    crate::presenter_view::PresenterViewBook::parse_spec(deck, header, slides)?;
                let lines = book.apply_record(slide)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::MasterDocumentList {
                title,
                header,
                subdocuments,
            } => {
                bounded(title)?;
                bounded(header)?;
                bounded(subdocuments)?;
                let book = crate::master_document::MasterDocumentBook::parse_spec(
                    title,
                    header,
                    subdocuments,
                )?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::MasterDocumentRecord {
                title,
                header,
                subdocuments,
                subdocument,
            } => {
                bounded(title)?;
                bounded(header)?;
                bounded(subdocuments)?;
                bounded(subdocument)?;
                let mut book = crate::master_document::MasterDocumentBook::parse_spec(
                    title,
                    header,
                    subdocuments,
                )?;
                let lines = book.apply_record(subdocument)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::CustomShowsList {
                deck,
                header,
                shows,
            } => {
                bounded(deck)?;
                bounded(header)?;
                bounded(shows)?;
                let book = crate::custom_shows::CustomShowsBook::parse_spec(deck, header, shows)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::CustomShowsRecord {
                deck,
                header,
                shows,
                show,
            } => {
                bounded(deck)?;
                bounded(header)?;
                bounded(shows)?;
                bounded(show)?;
                let mut book =
                    crate::custom_shows::CustomShowsBook::parse_spec(deck, header, shows)?;
                let lines = book.apply_record(show)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::SparklinesList {
                sheet,
                header,
                sparklines,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(sparklines)?;
                let book =
                    crate::sparklines::SparklinesBook::parse_spec(sheet, header, sparklines)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::SparklinesRecord {
                sheet,
                header,
                sparklines,
                sparkline,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(sparklines)?;
                bounded(sparkline)?;
                let mut book =
                    crate::sparklines::SparklinesBook::parse_spec(sheet, header, sparklines)?;
                let lines = book.apply_record(sparkline)?;
                Ok(lines.join("\n"))
            }
            OfficeAction::SolverList {
                sheet,
                header,
                models,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(models)?;
                let book = crate::solver::SolverBook::parse_spec(sheet, header, models)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::SolverRecord {
                sheet,
                header,
                models,
                model,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(models)?;
                bounded(model)?;
                let mut book = crate::solver::SolverBook::parse_spec(sheet, header, models)?;
                Ok(book.apply_record(model)?.join("\n"))
            }
            OfficeAction::TextBoxesList {
                document,
                header,
                boxes,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(boxes)?;
                let book = crate::text_boxes::TextBoxesBook::parse_spec(document, header, boxes)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::TextBoxesRecord {
                document,
                header,
                boxes,
                box_,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(boxes)?;
                bounded(box_)?;
                let mut book =
                    crate::text_boxes::TextBoxesBook::parse_spec(document, header, boxes)?;
                Ok(book.apply_record(box_)?.join("\n"))
            }
            OfficeAction::EquationsList {
                document,
                header,
                equations,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(equations)?;
                let book =
                    crate::equations::EquationsBook::parse_spec(document, header, equations)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::EquationsRecord {
                document,
                header,
                equations,
                equation,
            } => {
                bounded(document)?;
                bounded(header)?;
                bounded(equations)?;
                bounded(equation)?;
                let mut book =
                    crate::equations::EquationsBook::parse_spec(document, header, equations)?;
                Ok(book.apply_record(equation)?.join("\n"))
            }
            OfficeAction::ArrayFormulasList {
                sheet,
                header,
                formulas,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(formulas)?;
                let book =
                    crate::array_formulas::ArrayFormulasBook::parse_spec(sheet, header, formulas)?;
                Ok(book.lines(50).join("\n"))
            }
            OfficeAction::ArrayFormulasRecord {
                sheet,
                header,
                formulas,
                formula,
            } => {
                bounded(sheet)?;
                bounded(header)?;
                bounded(formulas)?;
                bounded(formula)?;
                let mut book =
                    crate::array_formulas::ArrayFormulasBook::parse_spec(sheet, header, formulas)?;
                Ok(book.apply_record(formula)?.join("\n"))
            }
            OfficeAction::MailMergePreview {
                template,
                source_csv,
                mapping,
            } => {
                bounded(template)?;
                bounded(source_csv)?;
                bounded(mapping)?;
                let source = crate::mail_merge::MergeSource::parse_csv(source_csv)?;
                let resolved =
                    crate::mail_merge::FieldMapping::resolve(template, &source, mapping)?;
                let preview = crate::mail_merge::preview_record(template, &source, &resolved, 0)?;
                let plan = crate::mail_merge::plan_merge(template, &source, &resolved, None)?;
                Ok(format!(
                    "{}\npreview record 1: {preview}\n{}",
                    plan.summary(),
                    plan.lines(20).join("\n")
                ))
            }
            OfficeAction::LintPlan => {
                let report = lint_all(
                    models.doc,
                    models.sheets,
                    models.deck,
                    &LintPolicy::default(),
                )?;
                let top: Vec<String> = report
                    .findings
                    .iter()
                    .take(5)
                    .map(|f| format!("{:?} at {}", f.kind, f.location))
                    .collect();
                Ok(format!(
                    "lint plan only: {}{}",
                    report.summary(),
                    if top.is_empty() {
                        String::new()
                    } else {
                        format!("; first findings: {}", top.join(", "))
                    }
                ))
            }
            OfficeAction::WriterToc => {
                let toc = models.doc.table_of_contents_text();
                Ok(if toc.is_empty() {
                    "no headings: table of contents is empty".into()
                } else {
                    toc
                })
            }
            OfficeAction::SheetDvChoices { sheet, addr } => {
                let sh = models
                    .sheets
                    .get(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                let addr = CellAddr::parse(addr).ok_or_else(|| format!("bad cell {addr:?}"))?;
                let choices = sh.dv_dropdown_choices(addr).ok_or_else(|| {
                    format!(
                        "{}!{} has no dropdown list rule; nothing to pick",
                        sh.name,
                        addr.name()
                    )
                })?;
                if choices.is_empty() {
                    return Err(format!(
                        "{}!{} dropdown list is empty right now; nothing to pick",
                        sh.name,
                        addr.name()
                    ));
                }
                Ok(format!(
                    "{}!{} current={:?} choices({}): {}",
                    sh.name,
                    addr.name(),
                    sh.display(addr),
                    choices.len(),
                    choices.join(" | ")
                ))
            }
            OfficeAction::SheetDvApplyChoice {
                sheet,
                addr,
                choice,
            } => {
                bounded(choice)?;
                let addr = CellAddr::parse(addr).ok_or_else(|| format!("bad cell {addr:?}"))?;
                let sh = models
                    .sheets
                    .get_mut(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                if sh.dv_dropdown_choices(addr).is_none() {
                    return Err(format!(
                        "{}!{} has no dropdown list rule; choice refused",
                        sh.name,
                        addr.name()
                    ));
                }
                if !sh.dv_apply_choice(addr, choice) {
                    return Err(format!(
                        "{}!{}: {choice:?} is not an exact listed choice or was refused by a Stop validation rule; cell unchanged",
                        sh.name,
                        addr.name()
                    ));
                }
                recalc_workbook(models.sheets);
                let sh = &models.sheets[*sheet];
                Ok(format!(
                    "{}!{} = {} (picked from the validation list)",
                    sh.name,
                    addr.name(),
                    sh.display(addr)
                ))
            }
            OfficeAction::WriterContents => {
                let toc = models.doc.table_of_contents_paged();
                let total = toc.len();
                let rows: Vec<String> = toc
                    .iter()
                    .take(200)
                    .map(|(block, level, text, page)| {
                        format!("block {block} h{level} page {page}: {text}")
                    })
                    .collect();
                Ok(format!(
                    "contents: {total} heading(s), {} returned (model pagination, Letter 1-inch margins){}",
                    rows.len(),
                    if rows.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", rows.join("; "))
                    }
                ))
            }
            OfficeAction::WriterInsertContents { at } => {
                if models.doc.table_of_contents().is_empty() {
                    return Err(
                        "no headings: contents insertion would be empty; document unchanged".into(),
                    );
                }
                let inserted = models.doc.insert_table_of_contents(*at);
                Ok(format!(
                    "inserted contents with {inserted} entr(ies) at block {}",
                    (*at).min(models.doc.blocks.len())
                ))
            }
            OfficeAction::WriterInsertLiveContents { at, max_level } => {
                let inserted = models.doc.insert_live_table_of_contents(*at, *max_level);
                if inserted == 0 {
                    return Err(
                        "no headings at that level: live contents would be empty; document unchanged"
                            .into(),
                    );
                }
                Ok(format!(
                    "inserted live contents field with {inserted} entr(ies); refresh_fields updates it in place"
                ))
            }
            OfficeAction::WriterRefreshFields => {
                let changed = models.doc.refresh_fields();
                Ok(format!(
                    "refreshed live fields: {changed} cache(s) changed{}",
                    if models.doc.has_fields() {
                        ""
                    } else {
                        " (document has no live fields)"
                    }
                ))
            }
            OfficeAction::WriterPrintPreview { paper } => {
                let paper = if paper.is_empty() {
                    crate::print::PaperSize::Letter
                } else {
                    crate::print::PaperSize::from_code(paper)
                        .ok_or_else(|| format!("unknown paper {paper:?} (letter|a4|legal)"))?
                };
                let setup = crate::print::PageSetup {
                    paper,
                    ..Default::default()
                };
                let preview = crate::print::print_preview(models.doc, &setup);
                Ok(preview.report_text().trim_end().to_string())
            }
            OfficeAction::WriterStats => {
                let st = models.doc.stats();
                Ok(format!(
                    "stats: {} word(s), {} char(s), {} char(s) without spaces, {} sentence(s), {} paragraph(s), {} heading(s), {} title(s), {} list item(s), {} table(s) ({} cell(s)), reading {} min, speaking {} min",
                    st.words,
                    st.chars,
                    st.chars_no_spaces,
                    st.sentences,
                    st.paragraphs,
                    st.headings,
                    st.titles,
                    st.list_items,
                    st.tables,
                    st.table_cells,
                    st.reading_minutes,
                    st.speaking_minutes
                ))
            }
            OfficeAction::WriterInsertToc => {
                let at = 1.min(models.doc.blocks.len());
                let n = models.doc.insert_table_of_contents(at);
                if n == 0 {
                    Err("no headings: nothing to insert".into())
                } else {
                    Ok(format!("inserted Contents with {n} heading(s)"))
                }
            }
            OfficeAction::SlidesFind { needle } => {
                if needle.is_empty() {
                    return Err("empty needle".into());
                }
                bounded(needle)?;
                let hits = models.deck.find(needle);
                Ok(format!(
                    "{} match(es) on slides {:?}",
                    hits.len(),
                    hits.iter().map(|h| h.0 + 1).collect::<Vec<_>>()
                ))
            }
            OfficeAction::SlidesTiming {
                wpm,
                transition_secs,
            } => {
                if *transition_secs > 3600 {
                    return Err("transition_secs over the 3600-second agent limit".into());
                }
                let plan = models.deck.timing_plan(*wpm, *transition_secs);
                let total: u32 = plan.iter().map(|t| t.total_secs).sum();
                let rows: Vec<String> = plan
                    .iter()
                    .take(200)
                    .map(|t| {
                        format!(
                            "slide {} {:?}: {} notes word(s), {} slide word(s), speak {}s, total {}s{}",
                            t.slide + 1,
                            t.title,
                            t.notes_words,
                            t.slide_words,
                            t.speak_secs,
                            t.total_secs,
                            if t.has_notes { "" } else { " (no notes)" }
                        )
                    })
                    .collect();
                Ok(format!(
                    "timing estimate (notes words at {} wpm clamped 60..=240, +{}s transition/slide; not a rehearsal): {} slide(s), {} returned, total {}s{}",
                    (*wpm).clamp(60, 240),
                    transition_secs,
                    plan.len(),
                    rows.len(),
                    total,
                    if rows.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", rows.join("; "))
                    }
                ))
            }
            OfficeAction::SlidesReplaceAll {
                needle,
                replacement,
            } => {
                if needle.is_empty() {
                    return Err("empty needle".into());
                }
                bounded(needle)?;
                bounded(replacement)?;
                let growth_per_hit = replacement
                    .chars()
                    .count()
                    .saturating_sub(needle.chars().count());
                let hits = models.deck.find(needle).len();
                if hits.saturating_mul(growth_per_hit) > MAX_REPLACE_GROWTH {
                    return Err(format!(
                        "deck replace-all would grow the deck by over {MAX_REPLACE_GROWTH} characters"
                    ));
                }
                let n = models.deck.replace_all(needle, replacement);
                Ok(format!(
                    "replaced {n} occurrence(s) across shape text and notes"
                ))
            }
            OfficeAction::SheetCfList { sheet } => {
                let sh = models
                    .sheets
                    .get(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                let total = sh.cf_rules.len();
                let rows: Vec<String> = sh
                    .cf_rules
                    .iter()
                    .take(200)
                    .enumerate()
                    .map(|(i, rule)| {
                        format!(
                            "#{i} {} ({} matching cell(s){})",
                            rule.label(),
                            sh.cf_match_count(rule),
                            if rule.stop_if_true {
                                ", stop-if-true"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect();
                Ok(format!(
                    "{} conditional-formatting rule(s) on {}, {} returned{}",
                    total,
                    sh.name,
                    rows.len(),
                    if rows.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", rows.join("; "))
                    }
                ))
            }
            OfficeAction::SheetCfApply { sheet, range, spec } => {
                bounded(spec)?;
                if spec.trim().is_empty() {
                    return Err("empty conditional-formatting spec".into());
                }
                let (lo, hi) = parse_agent_range(range, false)?;
                // No clock on the agent surface: bare
                // time:<period> must carry an explicit anchor.
                let rule = CfRule::parse(spec.trim(), lo, hi).ok_or_else(|| {
                    format!(
                        "unrecognised conditional-formatting spec {spec:?} (examples: >100 fill:FFC7CE, between 10 20, contains:done, duplicate, top:10, scale:F8696B-63BE7B, time:this-month@2026-12-18); sheet unchanged"
                    )
                })?;
                let label = rule.label();
                let sh = models
                    .sheets
                    .get_mut(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                if !sh.add_cf_rule(rule) {
                    return Err(format!(
                        "{}: rule refused by the model bounds (rule count, range size or operand); sheet unchanged",
                        sh.name
                    ));
                }
                let matches = sh
                    .cf_rules
                    .last()
                    .map(|r| sh.cf_match_count(r))
                    .unwrap_or(0);
                Ok(format!(
                    "added conditional-formatting rule #{} on {}: {label} ({matches} matching cell(s) now; one undo step)",
                    sh.cf_rules.len() - 1,
                    sh.name
                ))
            }
            OfficeAction::SheetCfClear { sheet, range } => {
                let (lo, hi) = parse_agent_range(range, true)?;
                let sh = models
                    .sheets
                    .get_mut(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                let removed = sh.clear_cf_rules_in(lo, hi);
                Ok(format!(
                    "removed {removed} conditional-formatting rule(s) from {} ({} remaining{})",
                    sh.name,
                    sh.cf_rules.len(),
                    if removed == 0 {
                        "; nothing intersected the range"
                    } else {
                        "; one undo step"
                    }
                ))
            }
            OfficeAction::SheetDvList { sheet } => {
                let sh = models
                    .sheets
                    .get(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                let total = sh.dv_rules.len();
                let (_, invalid_total) = sh.dv_invalid_cells(0);
                let rows: Vec<String> = sh
                    .dv_rules
                    .iter()
                    .take(200)
                    .enumerate()
                    .map(|(i, rule)| {
                        format!(
                            "#{i} {} [{}{}]",
                            rule.label(),
                            rule.error_style.token(),
                            if rule.allow_blank {
                                ", blank allowed"
                            } else {
                                ", blank refused"
                            }
                        )
                    })
                    .collect();
                Ok(format!(
                    "{} data-validation rule(s) on {}, {} returned, {invalid_total} invalid cell(s) right now{}",
                    total,
                    sh.name,
                    rows.len(),
                    if rows.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", rows.join("; "))
                    }
                ))
            }
            OfficeAction::SheetDvApply { sheet, range, spec } => {
                bounded(spec)?;
                if spec.trim().is_empty() {
                    return Err("empty data-validation spec".into());
                }
                let (lo, hi) = parse_agent_range(range, false)?;
                let rule = DvRule::parse(spec.trim(), lo, hi).ok_or_else(|| {
                    format!(
                        "unrecognised data-validation spec {spec:?} (examples: whole between 1 10, decimal >=0, list:Red,Green,Blue, date >=2026-01-01, textlen <=20, custom:$A1>0); sheet unchanged"
                    )
                })?;
                let label = rule.label();
                let sh = models
                    .sheets
                    .get_mut(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                if !sh.add_dv_rule(rule) {
                    return Err(format!(
                        "{}: rule refused by the model bounds (rule count, range size or shape); sheet unchanged",
                        sh.name
                    ));
                }
                let (_, invalid_total) = sh.dv_invalid_cells(0);
                Ok(format!(
                    "added data-validation rule #{} on {}: {label} ({invalid_total} invalid cell(s) right now, counted not fixed; one undo step)",
                    sh.dv_rules.len() - 1,
                    sh.name
                ))
            }
            OfficeAction::SheetDvClear { sheet, range } => {
                let (lo, hi) = parse_agent_range(range, true)?;
                let sh = models
                    .sheets
                    .get_mut(*sheet)
                    .ok_or_else(|| format!("no sheet {sheet}"))?;
                let removed = sh.clear_dv_rules_in(lo, hi);
                Ok(format!(
                    "removed {removed} data-validation rule(s) from {} ({} remaining{})",
                    sh.name,
                    sh.dv_rules.len(),
                    if removed == 0 {
                        "; nothing intersected the range"
                    } else {
                        "; one undo step"
                    }
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn models<'a>(
        doc: &'a mut Document,
        sheets: &'a mut [Sheet],
        deck: &'a mut Deck,
    ) -> OfficeModels<'a> {
        OfficeModels { doc, sheets, deck }
    }

    #[test]
    fn history_plan_is_read_only_and_reports_recovery() {
        use crate::history::{encode_entries, DocKind, HistoryEntry, HistoryOrigin};
        let mut doc = Document::demo();
        let mut sheets = vec![Sheet::new("Sheet1")];
        let mut deck = Deck::demo();
        let mut manual = HistoryEntry::new("v1", DocKind::Writer, 1_700_000_000);
        manual.bytes = 100;
        let mut auto = HistoryEntry::new("v2", DocKind::Writer, 1_700_003_600);
        auto.origin = HistoryOrigin::Autosave;
        auto.bytes = 110;
        let text = encode_entries(&[manual, auto]).unwrap();
        let mut agent = OfficeAgent::new(); // read-only
        let out = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::HistoryPlan {
                    entries_text: text,
                    now_unix: 1_700_010_000,
                },
            )
            .unwrap();
        assert!(out.contains("history dry run"), "{out}");
        assert!(out.contains("recovery candidate v2"), "{out}");
        assert!(agent.audit_log().iter().any(|a| a.contains("history.plan")));
        // Garbage entries refused, audited.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::HistoryPlan {
                    entries_text: "garbage".into(),
                    now_unix: 1,
                },
            )
            .is_err());
    }

    #[test]
    fn lint_plan_is_read_only() {
        let mut doc = Document::demo();
        let mut sheets = vec![Sheet::demo()];
        let mut deck = Deck::demo();
        let mut agent = OfficeAgent::new(); // read-only
        let out = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::LintPlan,
            )
            .unwrap();
        assert!(out.contains("lint plan only"), "{out}");
        assert!(agent.audit_log().iter().any(|a| a.contains("lint.plan")));
    }

    #[test]
    fn read_only_by_default_and_audited() {
        let mut doc = Document::demo();
        let mut sheets = vec![Sheet::demo()];
        let mut deck = Deck::demo();
        let mut agent = OfficeAgent::new();
        let summary = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterSummary,
            )
            .unwrap();
        assert!(summary.contains("words"), "{summary}");
        let refused = agent.execute(
            &mut models(&mut doc, &mut sheets, &mut deck),
            OfficeAction::SheetSetCell {
                sheet: 0,
                addr: "A1".into(),
                input: "pwned".into(),
            },
        );
        assert!(refused.is_err());
        assert_ne!(sheets[0].display(CellAddr::parse("A1").unwrap()), "pwned");
        assert_eq!(agent.audit_log().len(), 2);
        assert!(agent.audit_log()[1].contains("refused"));

        agent.set_capability(Capability::ReadWrite);
        let ok = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetSetCell {
                    sheet: 0,
                    addr: "F1".into(),
                    input: "=1+2".into(),
                },
            )
            .unwrap();
        assert!(ok.contains("= 3"), "{ok}");
        let added = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SlideAdd {
                    title: "Agent slide".into(),
                    body: "Added through the facade".into(),
                },
            )
            .unwrap();
        assert!(added.contains("slide(s)"));
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SlideNotes { slide: 999 },
            )
            .is_err());
        // Oversized needle and expansion-bomb replace are refused.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterFind {
                    needle: "x".repeat(MAX_TEXT + 1),
                },
            )
            .is_err());
        let mut bomb_doc = Document::from_plain_text("t", &"a ".repeat(200));
        assert!(agent
            .execute(
                &mut models(&mut bomb_doc, &mut sheets, &mut deck),
                OfficeAction::WriterReplaceAll {
                    needle: "a".into(),
                    replacement: "b".repeat(MAX_TEXT),
                },
            )
            .is_err());
        // Audit log is capped and entries truncated.
        for _ in 0..(MAX_AUDIT_ENTRIES + 10) {
            let _ = agent.execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterSummary,
            );
        }
        assert_eq!(agent.audit_log().len(), MAX_AUDIT_ENTRIES);
        assert!(agent
            .audit_log()
            .iter()
            .all(|e| e.chars().count() <= MAX_AUDIT_ENTRY_CHARS));
    }

    #[test]
    fn sheet_pivot_read_only_and_spill_get_cell() {
        let mut doc = Document::default();
        let mut sheets = vec![Sheet::new("Data")];
        for (addr, input) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("A2", "East"),
            ("B2", "100"),
            ("A3", "West"),
            ("B3", "50"),
            ("A4", "East"),
            ("B4", "25"),
            ("D1", "=SORT(B2:B4)"),
        ] {
            sheets[0].set(CellAddr::parse(addr).unwrap(), input);
        }
        let mut deck = Deck::default();
        let mut agent = OfficeAgent::new();
        let out = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetPivot {
                    sheet: 0,
                    range: "A1:B4".into(),
                    spec: "rows:Region values:sum:Sales".into(),
                },
            )
            .unwrap();
        assert!(out.contains("East,125"), "{out}");
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetPivot {
                    sheet: 0,
                    range: "A1:B4".into(),
                    spec: "rows:Nope values:sum:Sales".into(),
                },
            )
            .is_err());
        // Materialise: read-only refuses even the plan step.
        let materialise = |confirm: bool| OfficeAction::SheetPivotMaterialise {
            sheet: 0,
            range: "A1:B4".into(),
            spec: "rows:Region values:sum:Sales".into(),
            target_sheet: 0,
            target_addr: "F1".into(),
            confirm,
        };
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                materialise(false),
            )
            .is_err());
        agent.set_capability(Capability::ReadWrite);
        let plan = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                materialise(false),
            )
            .unwrap();
        assert!(
            plan.contains("plan only") && plan.contains("is empty"),
            "{plan}"
        );
        assert_eq!(sheets[0].input(CellAddr::parse("F1").unwrap()), "");
        let done = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                materialise(true),
            )
            .unwrap();
        assert!(done.contains("materialised"), "{done}");
        assert_eq!(sheets[0].display(CellAddr::parse("F2").unwrap()), "East");
        // A second confirmed write over the same rectangle
        // refuses whole (overwrite protection).
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                materialise(true),
            )
            .is_err());
        let ghost = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetGetCell {
                    sheet: 0,
                    addr: "D2".into(),
                },
            )
            .unwrap();
        assert!(
            ghost.contains("value=50") && ghost.contains("spills"),
            "{ghost}"
        );
    }
    #[test]
    fn leap28_dv_contents_toc_stats_timing_find_and_deck_replace() {
        let mut doc = Document::demo();
        let mut sheets = vec![Sheet::new("Sheet1")];
        sheets[0].set(CellAddr::parse("A1").unwrap(), "Red");
        assert!(sheets[0].add_dv_rule(
            crate::sheet::DvRule::parse(
                "list:Red,Green",
                CellAddr::parse("A1").unwrap(),
                CellAddr::parse("A1").unwrap(),
            )
            .unwrap()
        ));
        let mut deck = Deck::demo();
        let mut agent = OfficeAgent::new(); // read-only
        let choices = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetDvChoices {
                    sheet: 0,
                    addr: "A1".into(),
                },
            )
            .unwrap();
        assert!(choices.contains("Red | Green"), "{choices}");
        assert!(choices.contains("current="), "{choices}");
        // Apply is a write: refused read-only, cell unchanged.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetDvApplyChoice {
                    sheet: 0,
                    addr: "A1".into(),
                    choice: "Green".into(),
                },
            )
            .is_err());
        assert_eq!(sheets[0].display(CellAddr::parse("A1").unwrap()), "Red");
        // No-rule cell refuses honestly on the read too.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetDvChoices {
                    sheet: 0,
                    addr: "B2".into(),
                },
            )
            .is_err());
        let contents = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterContents,
            )
            .unwrap();
        assert!(contents.contains("model pagination"), "{contents}");
        assert!(contents.contains("h1 page 1:"), "{contents}");
        let toc = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterToc,
            )
            .unwrap();
        assert!(!toc.is_empty(), "{toc}");
        let stats = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterStats,
            )
            .unwrap();
        assert!(stats.contains("word(s)"), "{stats}");
        assert!(stats.contains("reading"), "{stats}");
        // Writes refused read-only, allowed with grant.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterInsertToc,
            )
            .is_err());
        let find = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SlidesFind {
                    needle: "crabby".into(),
                },
            )
            .unwrap();
        assert!(find.contains("match"), "{find}");
        let timing = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SlidesTiming {
                    wpm: 130,
                    transition_secs: 5,
                },
            )
            .unwrap();
        assert!(timing.contains("timing estimate"), "{timing}");
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SlidesTiming {
                    wpm: 130,
                    transition_secs: 9999,
                },
            )
            .is_err());
        agent.set_capability(Capability::ReadWrite);
        let applied = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetDvApplyChoice {
                    sheet: 0,
                    addr: "A1".into(),
                    choice: "Green".into(),
                },
            )
            .unwrap();
        assert!(applied.contains("Green"), "{applied}");
        // Unlisted / wrong-case choices refused, cell unchanged.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetDvApplyChoice {
                    sheet: 0,
                    addr: "A1".into(),
                    choice: "green".into(),
                },
            )
            .is_err());
        assert_eq!(sheets[0].display(CellAddr::parse("A1").unwrap()), "Green");
        let before = doc.blocks.len();
        let inserted = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterInsertContents { at: 0 },
            )
            .unwrap();
        assert!(inserted.contains("inserted contents"), "{inserted}");
        assert!(doc.blocks.len() > before);
        let inserted_toc = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::WriterInsertToc,
            )
            .unwrap();
        assert!(inserted_toc.contains("Contents"), "{inserted_toc}");
        let replaced = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SlidesReplaceAll {
                    needle: "Crabby".into(),
                    replacement: "CrabbyFiles".into(),
                },
            )
            .unwrap();
        assert!(replaced.contains("replaced"), "{replaced}");
        assert!(agent
            .audit_log()
            .iter()
            .any(|a| a.contains("slides.timing")));
        assert!(agent
            .audit_log()
            .iter()
            .any(|a| a.contains("sheets.dv_apply_choice")));
    }

    #[test]
    fn leap31_cf_dv_rules_list_apply_clear() {
        let mut doc = Document::default();
        let mut sheets = vec![Sheet::default()];
        let mut deck = Deck::default();
        sheets[0].set(CellAddr::parse("B2").unwrap(), "150");
        sheets[0].set(CellAddr::parse("B3").unwrap(), "50");
        sheets[0].set(CellAddr::parse("C2").unwrap(), "7");
        let mut agent = OfficeAgent::new();
        // Writes refused read-only.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetCfApply {
                    sheet: 0,
                    range: "B2:B3".into(),
                    spec: ">100 fill:FFC7CE".into(),
                },
            )
            .is_err());
        assert!(sheets[0].cf_rules.is_empty());
        agent.set_capability(Capability::ReadWrite);
        let applied = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetCfApply {
                    sheet: 0,
                    range: "B3:B2".into(),
                    spec: ">100 fill:FFC7CE ink:9C0006".into(),
                },
            )
            .unwrap();
        assert!(applied.contains("1 matching cell"), "{applied}");
        // Bare time period refuses (no clock); anchored works.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetCfApply {
                    sheet: 0,
                    range: "B2:B3".into(),
                    spec: "time:today".into(),
                },
            )
            .is_err());
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetCfApply {
                    sheet: 0,
                    range: "B2:B3".into(),
                    spec: "nonsense".into(),
                },
            )
            .is_err());
        assert_eq!(sheets[0].cf_rules.len(), 1);
        let listed = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetCfList { sheet: 0 },
            )
            .unwrap();
        assert!(listed.contains("1 conditional-formatting rule"), "{listed}");
        assert!(listed.contains("#0 B2:B3"), "{listed}");
        // DV apply counts existing invalid cells, fixes none.
        let dv = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetDvApply {
                    sheet: 0,
                    range: "C2:C3".into(),
                    spec: "whole between 1 5".into(),
                },
            )
            .unwrap();
        assert!(dv.contains("1 invalid cell"), "{dv}");
        let dv_list = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetDvList { sheet: 0 },
            )
            .unwrap();
        assert!(dv_list.contains("whole number"), "{dv_list}");
        // Clear by intersecting range, then whole-sheet clear.
        let cleared = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetCfClear {
                    sheet: 0,
                    range: "Z9".into(),
                },
            )
            .unwrap();
        assert!(cleared.contains("removed 0"), "{cleared}");
        let cleared = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetDvClear {
                    sheet: 0,
                    range: String::new(),
                },
            )
            .unwrap();
        assert!(cleared.contains("removed 1"), "{cleared}");
        assert!(sheets[0].dv_rules.is_empty());
        // Bad sheet / range refuse honestly.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetCfList { sheet: 9 },
            )
            .is_err());
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                OfficeAction::SheetCfApply {
                    sheet: 0,
                    range: "nope".into(),
                    spec: ">1".into(),
                },
            )
            .is_err());
    }

    #[test]
    fn leap32_pivot_materialise_writes_values_and_refuses_overlap() {
        let mut doc = Document::default();
        let mut deck = Deck::default();
        let mut sheets = vec![Sheet::new("Data"), Sheet::new("Pivot")];
        for (addr, input) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("A2", "East"),
            ("B2", "100"),
            ("A3", "West"),
            ("B3", "40"),
            ("A4", "East"),
            ("B4", "50"),
        ] {
            sheets[0].set(CellAddr::parse(addr).unwrap(), input);
        }
        let mut agent = OfficeAgent::new();
        let action = |target_sheet: usize, target_addr: &str| OfficeAction::SheetPivotMaterialise {
            sheet: 0,
            range: "A1:B4".into(),
            spec: "rows:Region values:sum:Sales".into(),
            target_sheet,
            target_addr: target_addr.into(),
            confirm: true,
        };
        // Read-only session refuses; nothing written.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                action(1, "A1")
            )
            .is_err());
        assert!(sheets[1].cells.is_empty());
        agent.set_capability(Capability::ReadWrite);
        // Overlap with the source rectangle refuses whole.
        let err = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                action(0, "B2"),
            )
            .unwrap_err();
        assert!(err.contains("overlaps"), "{err}");
        // Materialise onto the empty sheet: values, not formulas.
        let ok = agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                action(1, "A1"),
            )
            .unwrap();
        assert!(ok.contains("materialised on Pivot!A1"), "{ok}");
        assert_eq!(sheets[1].display(CellAddr::parse("A1").unwrap()), "Region");
        let displays: Vec<String> = (1..=4)
            .map(|r| sheets[1].display(CellAddr::new(1, r)))
            .collect();
        assert!(displays.iter().any(|d| d == "150"), "{displays:?}");
        assert!(displays.iter().any(|d| d == "190"), "{displays:?}");
        // Second write over the now non-empty target refuses.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                action(1, "A1")
            )
            .is_err());
        // Bad target sheet / address refuse honestly.
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                action(9, "A1")
            )
            .is_err());
        assert!(agent
            .execute(
                &mut models(&mut doc, &mut sheets, &mut deck),
                action(1, "nope")
            )
            .is_err());
        // Source unchanged.
        assert_eq!(sheets[0].display(CellAddr::parse("B2").unwrap()), "100");
    }
}
