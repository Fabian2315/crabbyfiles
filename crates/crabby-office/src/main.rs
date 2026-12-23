//! Crabby Office — Writer, Sheets and Slides in one native
//! window on the Crabby UI engine (own platform/render/text
//! crates, no frameworks, no new dependencies, no emojis).
//!
//!   crabby-office [--app writer|sheets|slides]
//!                 [--theme light|dark|glass] [--demo]
//!                 [--open file.docx|.xlsx|.pptx|.odt|.ods|.odp]
//!                 [file.docx|...]  (positional, as .desktop %F passes)
//!   crabby-office --app sheets --render out.png  (headless)
//! Env equivalents: CRABBY_OFFICE_APP / _THEME / _RENDER / _OPEN.
//! `--open` imports an Office file read-only (see
//! `crabby_office::import`); saving writes Crabby formats and
//! Export (Ctrl+E) writes .docx+.odt / .xlsx+.ods /
//! .pptx+.odp+outline.
//!
//! Keyboard: typing edits the current surface, Enter commits /
//! new paragraph / next slide, arrows move selection,
//! Ctrl+O opens the in-window path prompt (read-only import),
//! Ctrl+N new (asks before discarding unsaved edits), Ctrl+F
//! Find in Writer, Ctrl+H replace-all in Writer, F5 presenter view in Slides, Ctrl+B/I/U bold/italic/underline,
//! Ctrl+Z undo, Ctrl+Y / Ctrl+Shift+Z redo, Ctrl+E exports,
//! Sheets Ctrl+C/Ctrl+V copy/paste the selection (internal
//! clipboard, relative refs shift) and Ctrl+D/Ctrl+R fill
//! down/right,
//! Ctrl+S saves the
//! Crabby format file for the current surface into the working
//! directory, Delete clears a cell / deletes a shape, Home/End
//! jump to the ends, Tab/Shift+Tab move keyboard focus through
//! controls (Enter/Space activate the focused control),
//! Ctrl+Tab cycles Writer -> Sheets -> Slides, Esc cancels/
//! dismisses (presenter view and keyboard focus included).

use std::path::PathBuf;
use std::time::Duration;

use crabby_office::import::{import_path, ImportedOffice};
use crabby_office::lint::{lint_deck, lint_sheets, lint_writer, LintPolicy, LintSeverity};
use crabby_office::ui::{draw, AppMode, OfficeApp};
use crabby_office::{Deck, Document, Sheet};
use crabby_suite_ui::chrome::{self, Text};
use foundation::Point;
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::Framebuffer;
use ui::ThemeKind;

struct Args {
    app: Option<AppMode>,
    theme: Option<ThemeKind>,
    demo: bool,
    open: Option<String>,
    /// Extra positional files beyond the first (desktop %F can
    /// pass several); only the first is opened, the rest are
    /// named in the status line rather than silently dropped.
    extra_files: Vec<String>,
    /// `--open-prompt [initial]`: start with the in-window Open
    /// prompt up (screenshot QA / keyboard-first launch).
    open_prompt: Option<String>,
    /// `--find-prompt[=<initial>]`: start with Writer Find up
    /// (screenshot QA / keyboard-first launch).
    find_prompt: Option<String>,
    render: Option<String>,
    /// `--lint <file>`: headless document lint (Leap-15 wiring
    /// of the Leap-14 lint planner), exit 1 on lint errors.
    lint: Option<String>,
    lint_policy: Option<String>,
    lint_limit: Option<usize>,
    /// `--print-preview <file.crabdoc|.md|.txt> [--paper letter|a4|legal]`:
    /// model print preview + honesty lines, writes nothing.
    print_preview: Option<String>,
    /// `--export-pdf <in> <out.pdf>`: model PDF (core
    /// Helvetica, repeated table headers, cached fields).
    export_pdf: Option<(String, String)>,
    paper: Option<String>,
    /// `--chart <file.csv|.crabsheet> --range A1:B7
    /// [--spec "trend:linear forecast:2 ..."]`: chart
    /// analytics report, writes nothing.
    chart: Option<String>,
    chart_range: Option<String>,
    chart_spec: Option<String>,
    /// `--mail-merge <template.txt> --source <data.csv>
    /// [--map field=column,...] [--record n]`: preview +
    /// merge-to-documents plan, writes nothing.
    mail_merge: Option<String>,
    merge_source: Option<String>,
    merge_map: Option<String>,
    merge_record: Option<usize>,
    /// `--tracked-changes <base.txt> --revised <revised.txt>
    /// --author <name> [--resolve scope] [--save-sidecar
    /// <dir>]`: redline two drafts (one block per line);
    /// --resolve applies the scope and prints final blocks.
    tracked_changes: Option<String>,
    /// `--whatif <formula> --vars x=1,y=2` (Leap-36):
    /// scenario manager / goal seek / data table.
    whatif: Option<String>,
    whatif_name: Option<String>,
    vars: Option<String>,
    scenarios: Vec<String>,
    goal: Option<String>,
    table: Option<String>,
    table2: Option<String>,
    /// `--inspector <document> --findings <spec>`
    /// (Leap-37): hidden-parts report + remove plan.
    inspector: Option<String>,
    findings: Option<String>,
    remove: Option<String>,
    /// `--external-links <document> --links <spec>`
    /// (Leap-37): recorded links + break/update plans.
    external_links: Option<String>,
    links: Option<String>,
    break_link: Option<String>,
    update_link: Option<String>,
    /// `--bibliography <document> --sources <spec>`
    /// (Leap-38): recorded sources + cite plan.
    bibliography: Option<String>,
    sources: Option<String>,
    style: Option<String>,
    cite: Option<String>,
    /// `--pdf-options <document> --options <spec>`
    /// (Leap-38): export options + plan.
    pdf_options: Option<String>,
    options: Option<String>,
    output: Option<String>,
    /// `--figures-index <document> --captions <spec>
    /// --index-entries <spec>` (Leap-39): table of
    /// figures + index generator.
    figures_index: Option<String>,
    captions: Option<String>,
    index_entries: Option<String>,
    insert_section: Option<String>,
    /// `--autocorrect <profile> --entries <spec>`
    /// (Leap-39): autocorrect / autotext manager.
    autocorrect: Option<String>,
    entries: Option<String>,
    autocorrect_options: Option<String>,
    preview_text: Option<String>,
    add_entry: Option<String>,
    /// `--readability <document>` (Leap-40): goal +
    /// snapshots + analysis over supplied text.
    readability: Option<String>,
    writing_goal: Option<String>,
    snapshots: Option<String>,
    analyse_text: Option<String>,
    record_snapshot: Option<String>,
    /// `--subtotals <sheet>` (Leap-40): group subtotals
    /// + outline groups over recorded rows.
    subtotals: Option<String>,
    subtotal_function: Option<String>,
    rows: Option<String>,
    outline: Option<String>,
    add_outline: Option<String>,
    /// `--defined-names <workbook>` (Leap-41): manager +
    /// audit over recorded defined names.
    defined_names: Option<String>,
    names: Option<String>,
    add_name: Option<String>,
    delete_name: Option<String>,
    /// `--consolidation <target>` (Leap-41): combine
    /// recorded source rows by label.
    consolidation: Option<String>,
    consolidation_function: Option<String>,
    source_rows: Option<String>,
    add_source_row: Option<String>,
    /// `--handouts <deck>` (Leap-41): recorded handout
    /// layout + preview page plan.
    handouts: Option<String>,
    layout: Option<String>,
    handout_slides: Option<String>,
    add_slide: Option<String>,
    /// `--slide-master <deck>` (Leap-42): recorded master
    /// layouts/theme + audit + apply plan.
    slide_master: Option<String>,
    master_theme: Option<String>,
    master_layouts: Option<String>,
    add_layout: Option<String>,
    /// `--print-titles <workbook>` (Leap-42): repeat
    /// rows/cols, print area, page setup + preview plan.
    print_titles: Option<String>,
    titles: Option<String>,
    print_setup: Option<String>,
    add_print_setup: Option<String>,
    /// `--theme-variants` (Leap-43) recorded model.
    theme_variants: Option<String>,
    theme_header: Option<String>,
    variants: Option<String>,
    add_variant: Option<String>,
    /// `--cf-manager` (Leap-43) recorded model.
    cf_manager: Option<String>,
    cf_header: Option<String>,
    cf_rules: Option<String>,
    add_cf_rule: Option<String>,
    /// `--cross-refs` (Leap-43) recorded model.
    cross_refs: Option<String>,
    xref_targets: Option<String>,
    xref_refs: Option<String>,
    add_xref: Option<String>,
    /// `--slide-animation` (Leap-43) recorded model.
    slide_animation: Option<String>,
    anim_header: Option<String>,
    animations: Option<String>,
    add_animation: Option<String>,
    /// `--slide-transitions` (Leap-44) recorded model.
    slide_transitions: Option<String>,
    trans_header: Option<String>,
    transitions: Option<String>,
    add_transition: Option<String>,
    /// `--writer-sections` (Leap-44) recorded model.
    writer_sections: Option<String>,
    sections_header: Option<String>,
    sections: Option<String>,
    add_section: Option<String>,
    /// `--footnote-manager` (Leap-44) recorded model.
    footnote_manager: Option<String>,
    notes_header: Option<String>,
    notes: Option<String>,
    add_note: Option<String>,
    /// `--doc-properties` (Leap-44) recorded model.
    doc_properties: Option<String>,
    props_header: Option<String>,
    properties: Option<String>,
    add_property: Option<String>,
    /// `--presenter-view` (Leap-45) recorded model.
    presenter_view: Option<String>,
    presenter_view_header: Option<String>,
    presenter_view_entries: Option<String>,
    add_presenter_view: Option<String>,
    /// `--data-connections` (Leap-45) recorded model.
    data_connections: Option<String>,
    data_connections_header: Option<String>,
    data_connections_entries: Option<String>,
    add_data_connections: Option<String>,
    /// `--dv-manager` (Leap-45) recorded model.
    dv_manager: Option<String>,
    dv_manager_header: Option<String>,
    dv_manager_entries: Option<String>,
    add_dv_manager: Option<String>,
    /// `--master-document` (Leap-46) recorded model.
    master_document: Option<String>,
    master_document_header: Option<String>,
    master_document_entries: Option<String>,
    add_master_document: Option<String>,
    /// `--custom-shows` (Leap-46) recorded model.
    custom_shows: Option<String>,
    custom_shows_header: Option<String>,
    custom_shows_entries: Option<String>,
    add_custom_shows: Option<String>,
    /// `--sparklines` (Leap-46) recorded model.
    sparklines: Option<String>,
    sparklines_header: Option<String>,
    sparklines_entries: Option<String>,
    add_sparklines: Option<String>,
    array_formulas: Option<String>,
    array_formulas_header: Option<String>,
    array_formulas_entries: Option<String>,
    add_array_formulas: Option<String>,
    equations: Option<String>,
    equations_header: Option<String>,
    equations_entries: Option<String>,
    add_equations: Option<String>,
    text_boxes: Option<String>,
    text_boxes_header: Option<String>,
    text_boxes_entries: Option<String>,
    add_text_boxes: Option<String>,
    solver: Option<String>,
    solver_header: Option<String>,
    solver_entries: Option<String>,
    add_solver: Option<String>,
    confirm: bool,
    revised: Option<String>,
    author: Option<String>,
    resolve: Option<String>,
    save_sidecar: Option<String>,
    help: bool,
    version: bool,
}

fn parse_args() -> Result<Args, String> {
    parse_argv(std::env::args().skip(1).collect())
}

fn parse_argv(argv: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        app: None,
        theme: None,
        demo: false,
        open: None,
        extra_files: Vec::new(),
        open_prompt: None,
        find_prompt: None,
        render: None,
        lint: None,
        lint_policy: None,
        lint_limit: None,
        print_preview: None,
        export_pdf: None,
        paper: None,
        chart: None,
        chart_range: None,
        chart_spec: None,
        mail_merge: None,
        merge_source: None,
        merge_map: None,
        merge_record: None,
        tracked_changes: None,
        whatif: None,
        whatif_name: None,
        vars: None,
        scenarios: Vec::new(),
        goal: None,
        table: None,
        table2: None,
        inspector: None,
        findings: None,
        remove: None,
        external_links: None,
        links: None,
        break_link: None,
        update_link: None,
        bibliography: None,
        sources: None,
        style: None,
        cite: None,
        pdf_options: None,
        options: None,
        output: None,
        figures_index: None,
        captions: None,
        index_entries: None,
        insert_section: None,
        autocorrect: None,
        entries: None,
        autocorrect_options: None,
        preview_text: None,
        add_entry: None,
        readability: None,
        writing_goal: None,
        snapshots: None,
        analyse_text: None,
        record_snapshot: None,
        subtotals: None,
        subtotal_function: None,
        rows: None,
        outline: None,
        add_outline: None,
        defined_names: None,
        names: None,
        add_name: None,
        delete_name: None,
        consolidation: None,
        consolidation_function: None,
        source_rows: None,
        add_source_row: None,
        handouts: None,
        layout: None,
        handout_slides: None,
        add_slide: None,
        slide_master: None,
        master_theme: None,
        master_layouts: None,
        add_layout: None,
        print_titles: None,
        titles: None,
        print_setup: None,
        add_print_setup: None,
        theme_variants: None,
        theme_header: None,
        variants: None,
        add_variant: None,
        cf_manager: None,
        cf_header: None,
        cf_rules: None,
        add_cf_rule: None,
        cross_refs: None,
        xref_targets: None,
        xref_refs: None,
        add_xref: None,
        slide_animation: None,
        anim_header: None,
        animations: None,
        add_animation: None,
        slide_transitions: None,
        trans_header: None,
        transitions: None,
        add_transition: None,
        writer_sections: None,
        sections_header: None,
        sections: None,
        add_section: None,
        footnote_manager: None,
        notes_header: None,
        notes: None,
        add_note: None,
        doc_properties: None,
        props_header: None,
        properties: None,
        add_property: None,
        presenter_view: None,
        presenter_view_header: None,
        presenter_view_entries: None,
        add_presenter_view: None,
        data_connections: None,
        data_connections_header: None,
        data_connections_entries: None,
        add_data_connections: None,
        dv_manager: None,
        dv_manager_header: None,
        dv_manager_entries: None,
        add_dv_manager: None,
        master_document: None,
        master_document_header: None,
        master_document_entries: None,
        add_master_document: None,
        custom_shows: None,
        custom_shows_header: None,
        custom_shows_entries: None,
        add_custom_shows: None,
        sparklines: None,
        sparklines_header: None,
        sparklines_entries: None,
        add_sparklines: None,
        array_formulas: None,
        array_formulas_header: None,
        array_formulas_entries: None,
        add_array_formulas: None,
        equations: None,
        equations_header: None,
        equations_entries: None,
        add_equations: None,
        text_boxes: None,
        text_boxes_header: None,
        text_boxes_entries: None,
        add_text_boxes: None,
        solver: None,
        solver_header: None,
        solver_entries: None,
        add_solver: None,
        confirm: false,
        revised: None,
        author: None,
        resolve: None,
        save_sidecar: None,
        help: false,
        version: false,
    };
    let mut it = argv.into_iter().peekable();
    while let Some(arg) = it.next() {
        // Accept --flag=value as well as --flag value.
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let value = |flag: &str,
                     inline: Option<String>,
                     it: &mut std::iter::Peekable<std::vec::IntoIter<String>>| {
            inline
                .or_else(|| it.next())
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--help" | "-h" => a.help = true,
            "--version" | "-V" => a.version = true,
            "--demo" => a.demo = true,
            "--app" => {
                let v = value("--app", inline, &mut it)?;
                a.app = Some(AppMode::from_str(&v).ok_or_else(|| format!("unknown app {v:?}"))?);
            }
            "--theme" => {
                let v = value("--theme", inline, &mut it)?;
                a.theme =
                    Some(chrome::theme_from_str(&v).ok_or_else(|| format!("unknown theme {v:?}"))?);
            }
            "--open" => a.open = Some(value("--open", inline, &mut it)?),
            "--render" => a.render = Some(value("--render", inline, &mut it)?),
            "--lint" => a.lint = Some(value("--lint", inline, &mut it)?),
            "--lint-policy" => a.lint_policy = Some(value("--lint-policy", inline, &mut it)?),
            "--lint-limit" => {
                let v = value("--lint-limit", inline, &mut it)?;
                a.lint_limit = Some(
                    v.parse()
                        .map_err(|_| format!("--lint-limit needs a row count, got {v:?}"))?,
                );
            }
            "--print-preview" => a.print_preview = Some(value("--print-preview", inline, &mut it)?),
            "--export-pdf" => {
                let input = value("--export-pdf", inline, &mut it)?;
                let output = it.next().ok_or("--export-pdf needs <input> <output.pdf>")?;
                a.export_pdf = Some((input, output));
            }
            "--paper" => a.paper = Some(value("--paper", inline, &mut it)?),
            "--chart" => a.chart = Some(value("--chart", inline, &mut it)?),
            "--range" => a.chart_range = Some(value("--range", inline, &mut it)?),
            "--spec" => a.chart_spec = Some(value("--spec", inline, &mut it)?),
            "--mail-merge" => a.mail_merge = Some(value("--mail-merge", inline, &mut it)?),
            "--source" => a.merge_source = Some(value("--source", inline, &mut it)?),
            "--map" => a.merge_map = Some(value("--map", inline, &mut it)?),
            "--record" => {
                let v = value("--record", inline, &mut it)?;
                a.merge_record = Some(
                    v.parse()
                        .map_err(|_| format!("--record needs a record number, got {v:?}"))?,
                );
            }
            "--tracked-changes" => {
                a.tracked_changes = Some(value("--tracked-changes", inline, &mut it)?)
            }
            "--whatif" => a.whatif = Some(value("--whatif", inline, &mut it)?),
            "--whatif-name" => a.whatif_name = Some(value("--whatif-name", inline, &mut it)?),
            "--vars" => a.vars = Some(value("--vars", inline, &mut it)?),
            "--scenario" => a.scenarios.push(value("--scenario", inline, &mut it)?),
            "--goal" => a.goal = Some(value("--goal", inline, &mut it)?),
            "--table" => a.table = Some(value("--table", inline, &mut it)?),
            "--table2" => a.table2 = Some(value("--table2", inline, &mut it)?),
            "--revised" => a.revised = Some(value("--revised", inline, &mut it)?),
            "--author" => a.author = Some(value("--author", inline, &mut it)?),
            "--resolve" => a.resolve = Some(value("--resolve", inline, &mut it)?),
            "--save-sidecar" => a.save_sidecar = Some(value("--save-sidecar", inline, &mut it)?),
            "--inspector" => a.inspector = Some(value("--inspector", inline, &mut it)?),
            "--findings" => a.findings = Some(value("--findings", inline, &mut it)?),
            "--remove" => a.remove = Some(value("--remove", inline, &mut it)?),
            "--external-links" => {
                a.external_links = Some(value("--external-links", inline, &mut it)?)
            }
            "--links" => a.links = Some(value("--links", inline, &mut it)?),
            "--break" => a.break_link = Some(value("--break", inline, &mut it)?),
            "--update" => a.update_link = Some(value("--update", inline, &mut it)?),
            "--bibliography" => a.bibliography = Some(value("--bibliography", inline, &mut it)?),
            "--sources" => a.sources = Some(value("--sources", inline, &mut it)?),
            "--style" => a.style = Some(value("--style", inline, &mut it)?),
            "--cite" => a.cite = Some(value("--cite", inline, &mut it)?),
            "--pdf-options" => a.pdf_options = Some(value("--pdf-options", inline, &mut it)?),
            "--options" => a.options = Some(value("--options", inline, &mut it)?),
            "--output" => a.output = Some(value("--output", inline, &mut it)?),
            "--figures-index" => a.figures_index = Some(value("--figures-index", inline, &mut it)?),
            "--captions" => a.captions = Some(value("--captions", inline, &mut it)?),
            "--index-entries" => a.index_entries = Some(value("--index-entries", inline, &mut it)?),
            "--insert" => a.insert_section = Some(value("--insert", inline, &mut it)?),
            "--autocorrect" => a.autocorrect = Some(value("--autocorrect", inline, &mut it)?),
            "--entries" => a.entries = Some(value("--entries", inline, &mut it)?),
            "--autocorrect-options" => {
                a.autocorrect_options = Some(value("--autocorrect-options", inline, &mut it)?)
            }
            "--preview-text" => a.preview_text = Some(value("--preview-text", inline, &mut it)?),
            "--add-entry" => a.add_entry = Some(value("--add-entry", inline, &mut it)?),
            "--readability" => a.readability = Some(value("--readability", inline, &mut it)?),
            "--writing-goal" => a.writing_goal = Some(value("--writing-goal", inline, &mut it)?),
            "--snapshots" => a.snapshots = Some(value("--snapshots", inline, &mut it)?),
            "--analyse-text" => a.analyse_text = Some(value("--analyse-text", inline, &mut it)?),
            "--record-snapshot" => {
                a.record_snapshot = Some(value("--record-snapshot", inline, &mut it)?)
            }
            "--subtotals" => a.subtotals = Some(value("--subtotals", inline, &mut it)?),
            "--function" => a.subtotal_function = Some(value("--function", inline, &mut it)?),
            "--rows" => a.rows = Some(value("--rows", inline, &mut it)?),
            "--outline" => a.outline = Some(value("--outline", inline, &mut it)?),
            "--add-outline" => a.add_outline = Some(value("--add-outline", inline, &mut it)?),
            "--defined-names" => a.defined_names = Some(value("--defined-names", inline, &mut it)?),
            "--names" => a.names = Some(value("--names", inline, &mut it)?),
            "--add-name" => a.add_name = Some(value("--add-name", inline, &mut it)?),
            "--delete-name" => a.delete_name = Some(value("--delete-name", inline, &mut it)?),
            "--consolidation" => a.consolidation = Some(value("--consolidation", inline, &mut it)?),
            "--consolidation-function" => {
                a.consolidation_function = Some(value("--consolidation-function", inline, &mut it)?)
            }
            "--source-rows" => a.source_rows = Some(value("--source-rows", inline, &mut it)?),
            "--add-source-row" => {
                a.add_source_row = Some(value("--add-source-row", inline, &mut it)?)
            }
            "--handouts" => a.handouts = Some(value("--handouts", inline, &mut it)?),
            "--layout" => a.layout = Some(value("--layout", inline, &mut it)?),
            "--handout-slides" => {
                a.handout_slides = Some(value("--handout-slides", inline, &mut it)?)
            }
            "--add-slide" => a.add_slide = Some(value("--add-slide", inline, &mut it)?),
            "--slide-master" => a.slide_master = Some(value("--slide-master", inline, &mut it)?),
            "--master-theme" => a.master_theme = Some(value("--master-theme", inline, &mut it)?),
            "--master-layouts" => {
                a.master_layouts = Some(value("--master-layouts", inline, &mut it)?)
            }
            "--add-layout" => a.add_layout = Some(value("--add-layout", inline, &mut it)?),
            "--print-titles" => a.print_titles = Some(value("--print-titles", inline, &mut it)?),
            "--titles" => a.titles = Some(value("--titles", inline, &mut it)?),
            "--print-setup" => a.print_setup = Some(value("--print-setup", inline, &mut it)?),
            "--add-print-setup" => {
                a.add_print_setup = Some(value("--add-print-setup", inline, &mut it)?)
            }
            "--theme-variants" => {
                a.theme_variants = Some(value("--theme-variants", inline, &mut it)?)
            }
            "--theme-header" => a.theme_header = Some(value("--theme-header", inline, &mut it)?),
            "--variants" => a.variants = Some(value("--variants", inline, &mut it)?),
            "--add-variant" => a.add_variant = Some(value("--add-variant", inline, &mut it)?),
            "--cf-manager" => a.cf_manager = Some(value("--cf-manager", inline, &mut it)?),
            "--cf-header" => a.cf_header = Some(value("--cf-header", inline, &mut it)?),
            "--cf-rules" => a.cf_rules = Some(value("--cf-rules", inline, &mut it)?),
            "--add-cf-rule" => a.add_cf_rule = Some(value("--add-cf-rule", inline, &mut it)?),
            "--cross-refs" => a.cross_refs = Some(value("--cross-refs", inline, &mut it)?),
            "--xref-targets" => a.xref_targets = Some(value("--xref-targets", inline, &mut it)?),
            "--xref-refs" => a.xref_refs = Some(value("--xref-refs", inline, &mut it)?),
            "--add-xref" => a.add_xref = Some(value("--add-xref", inline, &mut it)?),
            "--slide-animation" => {
                a.slide_animation = Some(value("--slide-animation", inline, &mut it)?)
            }
            "--anim-header" => a.anim_header = Some(value("--anim-header", inline, &mut it)?),
            "--animations" => a.animations = Some(value("--animations", inline, &mut it)?),
            "--add-animation" => a.add_animation = Some(value("--add-animation", inline, &mut it)?),
            "--slide-transitions" => {
                a.slide_transitions = Some(value("--slide-transitions", inline, &mut it)?)
            }
            "--trans-header" => a.trans_header = Some(value("--trans-header", inline, &mut it)?),
            "--transitions" => a.transitions = Some(value("--transitions", inline, &mut it)?),
            "--add-transition" => {
                a.add_transition = Some(value("--add-transition", inline, &mut it)?)
            }
            "--writer-sections" => {
                a.writer_sections = Some(value("--writer-sections", inline, &mut it)?)
            }
            "--sections-header" => {
                a.sections_header = Some(value("--sections-header", inline, &mut it)?)
            }
            "--sections" => a.sections = Some(value("--sections", inline, &mut it)?),
            "--add-section" => a.add_section = Some(value("--add-section", inline, &mut it)?),
            "--footnote-manager" => {
                a.footnote_manager = Some(value("--footnote-manager", inline, &mut it)?)
            }
            "--notes-header" => a.notes_header = Some(value("--notes-header", inline, &mut it)?),
            "--notes" => a.notes = Some(value("--notes", inline, &mut it)?),
            "--add-note" => a.add_note = Some(value("--add-note", inline, &mut it)?),
            "--doc-properties" => {
                a.doc_properties = Some(value("--doc-properties", inline, &mut it)?)
            }
            "--props-header" => a.props_header = Some(value("--props-header", inline, &mut it)?),
            "--properties" => a.properties = Some(value("--properties", inline, &mut it)?),
            "--add-property" => a.add_property = Some(value("--add-property", inline, &mut it)?),
            "--dv-manager" => a.dv_manager = Some(value("--dv-manager", inline, &mut it)?),
            "--dv-header" => a.dv_manager_header = Some(value("--dv-header", inline, &mut it)?),
            "--dv-rules" => a.dv_manager_entries = Some(value("--dv-rules", inline, &mut it)?),
            "--add-dv-rule" => a.add_dv_manager = Some(value("--add-dv-rule", inline, &mut it)?),
            "--data-connections" => {
                a.data_connections = Some(value("--data-connections", inline, &mut it)?)
            }
            "--conn-header" => {
                a.data_connections_header = Some(value("--conn-header", inline, &mut it)?)
            }
            "--connections" => {
                a.data_connections_entries = Some(value("--connections", inline, &mut it)?)
            }
            "--add-connection" => {
                a.add_data_connections = Some(value("--add-connection", inline, &mut it)?)
            }
            "--presenter-view" => {
                a.presenter_view = Some(value("--presenter-view", inline, &mut it)?)
            }
            "--presenter-header" => {
                a.presenter_view_header = Some(value("--presenter-header", inline, &mut it)?)
            }
            "--presenter-slides" => {
                a.presenter_view_entries = Some(value("--presenter-slides", inline, &mut it)?)
            }
            "--add-presenter-slide" => {
                a.add_presenter_view = Some(value("--add-presenter-slide", inline, &mut it)?)
            }
            "--master-document" => {
                a.master_document = Some(value("--master-document", inline, &mut it)?)
            }
            "--master-document-header" => {
                a.master_document_header = Some(value("--master-document-header", inline, &mut it)?)
            }
            "--subdocuments" => {
                a.master_document_entries = Some(value("--subdocuments", inline, &mut it)?)
            }
            "--add-subdocument" => {
                a.add_master_document = Some(value("--add-subdocument", inline, &mut it)?)
            }
            "--custom-shows" => a.custom_shows = Some(value("--custom-shows", inline, &mut it)?),
            "--custom-shows-header" => {
                a.custom_shows_header = Some(value("--custom-shows-header", inline, &mut it)?)
            }
            "--shows" => a.custom_shows_entries = Some(value("--shows", inline, &mut it)?),
            "--add-custom-show" => {
                a.add_custom_shows = Some(value("--add-custom-show", inline, &mut it)?)
            }
            "--sparklines" => a.sparklines = Some(value("--sparklines", inline, &mut it)?),
            "--sparklines-header" => {
                a.sparklines_header = Some(value("--sparklines-header", inline, &mut it)?)
            }
            "--sparkline-entries" => {
                a.sparklines_entries = Some(value("--sparkline-entries", inline, &mut it)?)
            }
            "--add-sparkline" => {
                a.add_sparklines = Some(value("--add-sparkline", inline, &mut it)?)
            }
            "--solver" => a.solver = Some(value("--solver", inline, &mut it)?),
            "--solver-header" => a.solver_header = Some(value("--solver-header", inline, &mut it)?),
            "--solver-entries" => {
                a.solver_entries = Some(value("--solver-entries", inline, &mut it)?)
            }
            "--add-solver" => a.add_solver = Some(value("--add-solver", inline, &mut it)?),
            "--text-boxes" => a.text_boxes = Some(value("--text-boxes", inline, &mut it)?),
            "--text-boxes-header" => {
                a.text_boxes_header = Some(value("--text-boxes-header", inline, &mut it)?)
            }
            "--text-boxes-entries" => {
                a.text_boxes_entries = Some(value("--text-boxes-entries", inline, &mut it)?)
            }
            "--add-text-boxes" => {
                a.add_text_boxes = Some(value("--add-text-boxes", inline, &mut it)?)
            }
            "--equations" => a.equations = Some(value("--equations", inline, &mut it)?),
            "--equations-header" => {
                a.equations_header = Some(value("--equations-header", inline, &mut it)?)
            }
            "--equations-entries" => {
                a.equations_entries = Some(value("--equations-entries", inline, &mut it)?)
            }
            "--add-equations" => a.add_equations = Some(value("--add-equations", inline, &mut it)?),
            "--array-formulas" => {
                a.array_formulas = Some(value("--array-formulas", inline, &mut it)?)
            }
            "--array-formulas-header" => {
                a.array_formulas_header = Some(value("--array-formulas-header", inline, &mut it)?)
            }
            "--array-formulas-entries" => {
                a.array_formulas_entries = Some(value("--array-formulas-entries", inline, &mut it)?)
            }
            "--add-array-formulas" => {
                a.add_array_formulas = Some(value("--add-array-formulas", inline, &mut it)?)
            }
            "--confirm" => a.confirm = true,
            "--open-prompt" => {
                a.open_prompt = Some(inline.unwrap_or_default());
            }
            "--find-prompt" => {
                a.find_prompt = Some(inline.unwrap_or_default());
            }
            other if !other.starts_with('-') => {
                // Positional file: how .desktop %F / file-manager
                // "Open with" launches us.
                if a.open.is_none() {
                    a.open = Some(other.to_string());
                } else {
                    a.extra_files.push(other.to_string());
                }
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    // Lint companions without --lint would be silently
    // ignored on the way into the window; refuse instead.
    if a.print_preview.is_none() && a.export_pdf.is_none() && a.paper.is_some() {
        return Err("--paper needs --print-preview or --export-pdf".into());
    }
    if a.chart.is_none() && (a.chart_range.is_some() || a.chart_spec.is_some()) {
        return Err("--range/--spec need --chart".into());
    }
    if a.mail_merge.is_none()
        && (a.merge_source.is_some() || a.merge_map.is_some() || a.merge_record.is_some())
    {
        return Err("--source/--map/--record need --mail-merge <template>".into());
    }
    if a.tracked_changes.is_none()
        && a.whatif.is_none()
        && a.inspector.is_none()
        && a.external_links.is_none()
        && a.bibliography.is_none()
        && a.pdf_options.is_none()
        && a.figures_index.is_none()
        && a.autocorrect.is_none()
        && a.readability.is_none()
        && a.subtotals.is_none()
        && a.defined_names.is_none()
        && a.consolidation.is_none()
        && a.handouts.is_none()
        && a.slide_master.is_none()
        && a.print_titles.is_none()
        && a.theme_variants.is_none()
        && a.cf_manager.is_none()
        && a.cross_refs.is_none()
        && a.slide_animation.is_none()
        && a.slide_transitions.is_none()
        && a.writer_sections.is_none()
        && a.footnote_manager.is_none()
        && a.doc_properties.is_none()
        && a.presenter_view.is_none()
        && a.data_connections.is_none()
        && a.dv_manager.is_none()
        && a.master_document.is_none()
        && a.custom_shows.is_none()
        && a.sparklines.is_none()
        && a.array_formulas.is_none()
        && a.equations.is_none()
        && a.text_boxes.is_none()
        && a.solver.is_none()
        && a.save_sidecar.is_some()
    {
        return Err(
            "--save-sidecar needs --tracked-changes, --whatif, --inspector, --external-links, --bibliography, --pdf-options, --figures-index, --autocorrect, --readability, --subtotals, --defined-names, --consolidation, --handouts, --slide-master, --print-titles, --theme-variants, --cf-manager, --cross-refs, --slide-animation, --slide-transitions, --writer-sections, --footnote-manager, --doc-properties, --dv-manager, --data-connections, --presenter-view, --master-document, --custom-shows or --sparklines"
                .into(),
        );
    }
    if a.figures_index.is_none()
        && (a.captions.is_some() || a.index_entries.is_some() || a.insert_section.is_some())
    {
        return Err("--captions/--index-entries/--insert need --figures-index <document>".into());
    }
    if a.figures_index.is_some() && a.captions.is_none() && a.index_entries.is_none() {
        return Err(
            "--figures-index needs --captions kind:number:page:title;... and/or --index-entries term:pages:see-also;..."
                .into(),
        );
    }
    if a.autocorrect.is_none()
        && (a.entries.is_some()
            || a.autocorrect_options.is_some()
            || a.preview_text.is_some()
            || a.add_entry.is_some())
    {
        return Err(
            "--entries/--autocorrect-options/--preview-text/--add-entry need --autocorrect <profile>"
                .into(),
        );
    }
    if a.autocorrect.is_some() && a.entries.is_none() {
        return Err(
            "--autocorrect needs --entries trigger>replacement:kind:enabled:uses;...".into(),
        );
    }
    if a.readability.is_none()
        && (a.writing_goal.is_some()
            || a.snapshots.is_some()
            || a.analyse_text.is_some()
            || a.record_snapshot.is_some())
    {
        return Err(
            "--writing-goal/--snapshots/--analyse-text/--record-snapshot need --readability <document>"
                .into(),
        );
    }
    if a.record_snapshot.is_some() && a.analyse_text.is_none() {
        return Err("--record-snapshot needs --analyse-text <text> to measure".into());
    }
    if a.subtotals.is_none()
        && (a.subtotal_function.is_some()
            || a.rows.is_some()
            || a.outline.is_some()
            || a.add_outline.is_some())
    {
        return Err("--function/--rows/--outline/--add-outline need --subtotals <sheet>".into());
    }
    if a.subtotals.is_some() && a.rows.is_none() {
        return Err("--subtotals needs --rows label:group:value;...".into());
    }
    if a.defined_names.is_none()
        && (a.names.is_some() || a.add_name.is_some() || a.delete_name.is_some())
    {
        return Err("--names/--add-name/--delete-name need --defined-names <workbook>".into());
    }
    if a.defined_names.is_some() && a.names.is_none() {
        return Err(
            "--defined-names needs --names name|sheet|reference|scope|uses|comment;...".into(),
        );
    }
    if a.add_name.is_some() && a.delete_name.is_some() {
        return Err("--add-name and --delete-name are exclusive; pick one".into());
    }
    if a.consolidation.is_none()
        && (a.consolidation_function.is_some()
            || a.source_rows.is_some()
            || a.add_source_row.is_some())
    {
        return Err(
            "--consolidation-function/--source-rows/--add-source-row need --consolidation <target>"
                .into(),
        );
    }
    if a.consolidation.is_some() && a.source_rows.is_none() {
        return Err("--consolidation needs --source-rows source|label|value;...".into());
    }
    if a.handouts.is_none()
        && (a.layout.is_some() || a.handout_slides.is_some() || a.add_slide.is_some())
    {
        return Err("--layout/--handout-slides/--add-slide need --handouts <deck>".into());
    }
    if a.handouts.is_some() && a.handout_slides.is_none() {
        return Err("--handouts needs --handout-slides title|notes_words;...".into());
    }
    if a.slide_master.is_none()
        && (a.master_theme.is_some() || a.master_layouts.is_some() || a.add_layout.is_some())
    {
        return Err(
            "--master-theme/--master-layouts/--add-layout need --slide-master <deck>".into(),
        );
    }
    if a.slide_master.is_some() && a.master_layouts.is_none() {
        return Err(
            "--slide-master needs --master-layouts name|kind|placeholders|using;...".into(),
        );
    }
    if a.print_titles.is_none()
        && (a.titles.is_some() || a.print_setup.is_some() || a.add_print_setup.is_some())
    {
        return Err(
            "--titles/--print-setup/--add-print-setup need --print-titles <workbook>".into(),
        );
    }
    if a.print_titles.is_some() && a.titles.is_none() {
        return Err(
            "--print-titles needs --titles sheet|repeat-rows|repeat-cols|print-area".into(),
        );
    }
    if a.theme_variants.is_none()
        && (a.theme_header.is_some() || a.variants.is_some() || a.add_variant.is_some())
    {
        return Err(
            "--theme-header/--variants/--add-variant need --theme-variants <document>".into(),
        );
    }
    if a.theme_variants.is_some() && a.variants.is_none() {
        return Err("--theme-variants needs --variants name|kind|background|ink|accent|heading|body|effects;...".into());
    }
    if a.cf_manager.is_none()
        && (a.cf_header.is_some() || a.cf_rules.is_some() || a.add_cf_rule.is_some())
    {
        return Err("--cf-header/--cf-rules/--add-cf-rule need --cf-manager <workbook>".into());
    }
    if a.cf_manager.is_some() && a.cf_rules.is_none() {
        return Err("--cf-manager needs --cf-rules name|range|kind|threshold|threshold2|priority|stop|style;...".into());
    }
    if a.cross_refs.is_none()
        && (a.xref_targets.is_some() || a.xref_refs.is_some() || a.add_xref.is_some())
    {
        return Err("--xref-targets/--xref-refs/--add-xref need --cross-refs <document>".into());
    }
    if a.cross_refs.is_some() && a.xref_targets.is_none() {
        return Err("--cross-refs needs --xref-targets id|kind|label|page;...".into());
    }
    if a.slide_animation.is_none()
        && (a.anim_header.is_some() || a.animations.is_some() || a.add_animation.is_some())
    {
        return Err(
            "--anim-header/--animations/--add-animation need --slide-animation <deck>".into(),
        );
    }
    if a.slide_animation.is_some() && a.animations.is_none() {
        return Err("--slide-animation needs --animations slide|object|effect|trigger|start|duration|order;...".into());
    }
    if a.slide_transitions.is_none()
        && (a.trans_header.is_some() || a.transitions.is_some() || a.add_transition.is_some())
    {
        return Err(
            "--trans-header/--transitions/--add-transition need --slide-transitions <deck>".into(),
        );
    }
    if a.slide_transitions.is_some() && a.transitions.is_none() {
        return Err("--slide-transitions needs --transitions slide|kind|duration-ms|advance|advance-ms|sound|loop;...".into());
    }
    if a.writer_sections.is_none()
        && (a.sections_header.is_some() || a.sections.is_some() || a.add_section.is_some())
    {
        return Err(
            "--sections-header/--sections/--add-section need --writer-sections <document>".into(),
        );
    }
    if a.writer_sections.is_some() && a.sections.is_none() {
        return Err("--writer-sections needs --sections name|start-page|end-page|orientation|paper|header|footer|numbering|columns;...".into());
    }
    if a.footnote_manager.is_none()
        && (a.notes_header.is_some() || a.notes.is_some() || a.add_note.is_some())
    {
        return Err("--notes-header/--notes/--add-note need --footnote-manager <document>".into());
    }
    if a.footnote_manager.is_some() && a.notes.is_none() {
        return Err(
            "--footnote-manager needs --notes id|kind|anchor-page|marker|text|state;...".into(),
        );
    }
    if a.doc_properties.is_none()
        && (a.props_header.is_some() || a.properties.is_some() || a.add_property.is_some())
    {
        return Err(
            "--props-header/--properties/--add-property need --doc-properties <document>".into(),
        );
    }
    if a.doc_properties.is_some() && a.properties.is_none() {
        return Err(
            "--doc-properties needs --properties name|kind|value|scope|editable;...".into(),
        );
    }
    if a.dv_manager.is_none()
        && (a.dv_manager_header.is_some()
            || a.dv_manager_entries.is_some()
            || a.add_dv_manager.is_some())
    {
        return Err("--dv-header/--dv-rules/--add-dv-rule need --dv-manager <sheet>".into());
    }
    if a.dv_manager.is_some() && a.dv_manager_entries.is_none() {
        return Err(
            "--dv-manager needs --dv-rules id|range|kind|operand|priority|prompt|alert|blank;..."
                .into(),
        );
    }
    if a.data_connections.is_none()
        && (a.data_connections_header.is_some()
            || a.data_connections_entries.is_some()
            || a.add_data_connections.is_some())
    {
        return Err(
            "--conn-header/--connections/--add-connection need --data-connections <sheet>".into(),
        );
    }
    if a.data_connections.is_some() && a.data_connections_entries.is_none() {
        return Err(
            "--data-connections needs --connections name|kind|source|refresh|state|last-day;..."
                .into(),
        );
    }
    if a.presenter_view.is_none()
        && (a.presenter_view_header.is_some()
            || a.presenter_view_entries.is_some()
            || a.add_presenter_view.is_some())
    {
        return Err("--presenter-header/--presenter-slides/--add-presenter-slide need --presenter-view <deck>".into());
    }
    if a.presenter_view.is_some() && a.presenter_view_entries.is_none() {
        return Err("--presenter-view needs --presenter-slides slide|notes-words|next|timer-sec|rehearsal-sec|state;...".into());
    }
    if a.master_document.is_none()
        && (a.master_document_header.is_some()
            || a.master_document_entries.is_some()
            || a.add_master_document.is_some())
    {
        return Err("--master-document-header/--subdocuments/--add-subdocument need --master-document <title>".into());
    }
    if a.master_document.is_some() && a.master_document_entries.is_none() {
        return Err(
            "--master-document needs --subdocuments name|source|order|pages|words|state;...".into(),
        );
    }
    if a.custom_shows.is_none()
        && (a.custom_shows_header.is_some()
            || a.custom_shows_entries.is_some()
            || a.add_custom_shows.is_some())
    {
        return Err(
            "--custom-shows-header/--shows/--add-custom-show need --custom-shows <deck>".into(),
        );
    }
    if a.custom_shows.is_some() && a.custom_shows_entries.is_none() {
        return Err(
            "--custom-shows needs --shows name|slides(dot-separated)|loop yes/no|advance|state;..."
                .into(),
        );
    }
    if a.sparklines.is_none()
        && (a.sparklines_header.is_some()
            || a.sparklines_entries.is_some()
            || a.add_sparklines.is_some())
    {
        return Err(
            "--sparklines-header/--sparkline-entries/--add-sparkline need --sparklines <sheet>"
                .into(),
        );
    }
    if a.sparklines.is_some() && a.sparklines_entries.is_none() {
        return Err("--sparklines needs --sparkline-entries cell|kind|range|values(dot-separated)|markers yes/no|state;...".into());
    }
    if a.solver.is_none()
        && (a.solver_header.is_some() || a.solver_entries.is_some() || a.add_solver.is_some())
    {
        return Err("--solver-header/--solver-entries/--add-solver need --solver <owner>".into());
    }
    if a.solver.is_some() && a.solver_entries.is_none() {
        return Err("--solver needs --solver-entries name|objective|target|variable|low|high|method|state;...".into());
    }
    if a.text_boxes.is_none()
        && (a.text_boxes_header.is_some()
            || a.text_boxes_entries.is_some()
            || a.add_text_boxes.is_some())
    {
        return Err(
            "--text-boxes-header/--text-boxes-entries/--add-text-boxes need --text-boxes <owner>"
                .into(),
        );
    }
    if a.text_boxes.is_some() && a.text_boxes_entries.is_none() {
        return Err(
            "--text-boxes needs --text-boxes-entries name|page|anchor|width|height|wrap|state;..."
                .into(),
        );
    }
    if a.equations.is_none()
        && (a.equations_header.is_some()
            || a.equations_entries.is_some()
            || a.add_equations.is_some())
    {
        return Err(
            "--equations-header/--equations-entries/--add-equations need --equations <owner>"
                .into(),
        );
    }
    if a.equations.is_some() && a.equations_entries.is_none() {
        return Err(
            "--equations needs --equations-entries name|kind|source|numbered|alignment|state;..."
                .into(),
        );
    }
    if a.array_formulas.is_none()
        && (a.array_formulas_header.is_some()
            || a.array_formulas_entries.is_some()
            || a.add_array_formulas.is_some())
    {
        return Err("--array-formulas-header/--array-formulas-entries/--add-array-formulas need --array-formulas <owner>".into());
    }
    if a.array_formulas.is_some() && a.array_formulas_entries.is_none() {
        return Err("--array-formulas needs --array-formulas-entries cell|formula|rows|cols|spill|state;...".into());
    }
    if a.bibliography.is_none() && (a.sources.is_some() || a.style.is_some() || a.cite.is_some()) {
        return Err("--sources/--style/--cite need --bibliography <document>".into());
    }
    if a.bibliography.is_some() && a.sources.is_none() {
        return Err(
            "--bibliography needs --sources key:kind:year:citations:authors:title:locator;..."
                .into(),
        );
    }
    if a.pdf_options.is_none() && (a.options.is_some() || a.output.is_some()) {
        return Err("--options/--output need --pdf-options <document>".into());
    }
    if a.pdf_options.is_some() && a.options.is_none() {
        return Err("--pdf-options needs --options pages|range|title|author|subject|keywords|tagged|fonts|dpi|grayscale|bookmarks|annotations".into());
    }
    if a.inspector.is_none() && (a.findings.is_some() || a.remove.is_some()) {
        return Err("--findings/--remove need --inspector <document>".into());
    }
    if a.inspector.is_some() && a.findings.is_none() {
        return Err("--inspector needs --findings category:count:detail;...".into());
    }
    if a.external_links.is_none()
        && (a.links.is_some() || a.break_link.is_some() || a.update_link.is_some())
    {
        return Err("--links/--break/--update need --external-links <document>".into());
    }
    if a.external_links.is_some() && a.links.is_none() {
        return Err("--external-links needs --links name:kind:state:target;...".into());
    }
    if a.break_link.is_some() && a.update_link.is_some() {
        return Err("--break and --update cannot be combined".into());
    }
    if a.confirm
        && a.remove.is_none()
        && a.break_link.is_none()
        && a.update_link.is_none()
        && a.cite.is_none()
        && a.pdf_options.is_none()
        && a.insert_section.is_none()
        && a.add_entry.is_none()
        && a.record_snapshot.is_none()
        && a.add_outline.is_none()
        && a.add_name.is_none()
        && a.delete_name.is_none()
        && a.add_source_row.is_none()
        && a.add_slide.is_none()
        && a.add_layout.is_none()
        && a.add_print_setup.is_none()
        && a.add_variant.is_none()
        && a.add_cf_rule.is_none()
        && a.add_xref.is_none()
        && a.add_animation.is_none()
        && a.add_transition.is_none()
        && a.add_section.is_none()
        && a.add_note.is_none()
        && a.add_property.is_none()
        && a.add_dv_manager.is_none()
        && a.add_data_connections.is_none()
        && a.add_presenter_view.is_none()
        && a.add_master_document.is_none()
        && a.add_custom_shows.is_none()
        && a.add_sparklines.is_none()
        && a.add_array_formulas.is_none()
        && a.add_equations.is_none()
        && a.add_text_boxes.is_none()
        && a.add_solver.is_none()
    {
        return Err(
            "--confirm needs --remove, --break, --update, --cite, --pdf-options, --insert, --add-entry, --record-snapshot, --add-outline, --add-name, --delete-name, --add-source-row, --add-slide, --add-layout, --add-print-setup, --add-variant, --add-cf-rule, --add-xref, --add-animation, --add-transition, --add-section, --add-note, --add-property, --add-dv-rule, --add-connection, --add-presenter-slide, --add-subdocument, --add-custom-show or --add-sparkline"
                .into(),
        );
    }
    if a.tracked_changes.is_none()
        && (a.revised.is_some() || a.author.is_some() || a.resolve.is_some())
    {
        return Err("--revised/--author/--resolve need --tracked-changes <base>".into());
    }
    if a.whatif.is_none()
        && (a.whatif_name.is_some()
            || a.vars.is_some()
            || !a.scenarios.is_empty()
            || a.goal.is_some()
            || a.table.is_some()
            || a.table2.is_some())
    {
        return Err(
            "--whatif-name/--vars/--scenario/--goal/--table/--table2 need --whatif <formula>"
                .into(),
        );
    }
    if a.whatif.is_some() && a.vars.is_none() {
        return Err("--whatif needs --vars x=1,y=2 base values".into());
    }
    if a.lint.is_none() && (a.lint_policy.is_some() || a.lint_limit.is_some()) {
        return Err("--lint-policy/--lint-limit need --lint <file>".into());
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Office — Writer, Sheets and Slides

Usage: crabby-office [--app writer|sheets|slides]
                     [--theme light|dark|glass] [--demo]
                     [--open <file>] [--render out.png] [file]

  --app <name>    Start on writer|sheets|slides (default writer;
                  env CRABBY_OFFICE_APP works too)
  --theme <name>  Light, Dark or Glass (default light;
                  env CRABBY_OFFICE_THEME too)
  --demo          Seeded demo documents, labelled DEMO DATA
  --open <file>   Import a .docx/.xlsx/.pptx/.odt/.ods/.odp file
                  read-only into its surface (env
                  CRABBY_OFFICE_OPEN too; a positional file
                  argument works the same, as .desktop %F
                  passes). Unsupported features are listed in
                  the status line and a failed import shows an
                  in-window error. Saving still writes the
                  Crabby format file. Ctrl+O opens in-window.
  --open-prompt[=<initial>]
                  Start with the in-window Open prompt up,
                  optionally prefilled (screenshot QA)
  --render <path> Render one frame headlessly to a PNG and exit
                  (demo state; env CRABBY_OFFICE_RENDER too)
  --lint <file>   Lint one document headlessly and exit:
                  .docx/.xlsx/.pptx/.odt/.ods/.odp via the
                  read-only importer, Crabby own formats
                  (.crabdoc/.crabsheet/.crabworkbook/.crabdeck)
                  and .md/.txt/.csv directly. Prints score and
                  findings (accessibility + draft quality);
                  exit 1 when any error-severity finding exists,
                  2 on unreadable input. Writes nothing
  --lint-policy <file>
                  Lint policy text file (with --lint)
  --lint-limit <n>
                  Bound printed findings (default 100)
  --print-preview <file>
                  Model print preview for a .crabdoc/.md/.txt
                  Writer document: setup, model pages,
                  repeated table headers, live-field and
                  honesty lines. Writes nothing, contacts no
                  printer. --paper letter|a4|legal selects
                  the setup (default letter)
  --export-pdf <in> <out.pdf>
                  Write the model PDF (core Helvetica, no
                  embedded fonts, WinAnsi replacements
                  counted in the preview). Not print-fidelity
                  layout; see GAPS.md
  --chart <file>  Chart analytics over a .csv/.crabsheet
                  range: trendline, error bars, data
                  labels, forecast. --range A1:B7 (labels
                  + values, or one numeric column) and
                  --spec 'trend:linear forecast:2
                  error:percent:5 labels:value' select the
                  analytics. Writes nothing; no editable
                  chart part is produced
  --mail-merge <template.txt>
                  Mail-merge preview + plan: template with
                  {{field}} placeholders merged against
                  --source <data.csv> (header row +
                  records), optional --map
                  field=column,... and --record n
                  (1-based preview record). Prints the
                  preview and merge-to-documents plan
                  with missing values named. Sends,
                  prints and writes nothing
  --tracked-changes <base.txt>
                  Tracked-changes redline: --revised
                  <file> (one block per line) and
                  --author <name> required; prints
                  pending insert/delete/replace changes.
                  --resolve all-accept|all-reject|
                  author-accept|author-reject|
                  chg-N:accept|chg-N:reject also prints
                  final blocks (pending keeps original).
                  --save-sidecar <dir> records the
                  sidecar (0600). Writes nothing else
  --whatif <formula>
                  What-if analysis (Leap-36): --vars
                  x=1,y=2 base values required; optional
                  --whatif-name <name>, repeatable
                  --scenario Name:x=2, --goal
                  var:target:lo:hi (bisection, refuses
                  unbracketed targets), --table
                  var:v1,v2 with optional --table2
                  var:v1,v2. --save-sidecar <dir>
                  records the model (0600). Preview
                  only: writes no sheet cells
  --inspector <document>
                  Document inspector (Leap-37): --findings
                  category:count:detail;... (metadata|
                  comments|revisions|hidden-text|
                  custom-xml|embedded-objects) prints the
                  hidden-parts report; --remove
                  comments,metadata prints the remove plan
                  and only --confirm applies it to the
                  recorded findings. --save-sidecar <dir>
                  records the model (0600). A source file
                  is never rewritten or claimed sanitised
  --external-links <document>
                  External links manager (Leap-37):
                  --links name:kind:state:target;...
                  (kind workbook|image|data|hyperlink|
                  media; state linked|stale|broken) lists
                  recorded links; --break <name> or
                  --update <name>=<target> prints the plan
                  and only --confirm applies it to the
                  recorded model (updated links are stale,
                  never verified). --save-sidecar <dir>
                  records the model (0600). Nothing is
                  fetched; credential/token targets refuse
  --bibliography <document>
                  Bibliography / citations (Leap-38):
                  --sources key:kind:year:citations:
                  authors:title:locator;... (kind book|
                  article|web|report|chapter), --style
                  apa|mla|chicago lists formatted entries
                  plus the uncited-source audit; --cite
                  <key> prints the insert-citation plan
                  and only --confirm records the citation.
                  --save-sidecar <dir> records the model
                  (0600). Nothing is fetched or verified;
                  no document file is rewritten
  --pdf-options <document>
                  PDF export options (Leap-38): --options
                  pages|range|title|author|subject|
                  keywords|tagged|fonts|dpi|grayscale|
                  bookmarks|annotations (range all or
                  first-last; fonts core-only|subset-plan|
                  full-plan) prints the export plan naming
                  --output <file.pdf>; only --confirm
                  records the options. --save-sidecar
                  <dir> records the model (0600). Tagged
                  structure and embedded fonts are plans
                  only; recording exports nothing and
                  passwords refuse
  --figures-index <document>
                  Table of figures + index (Leap-39):
                  --captions kind:number:page:title;...
                  (kind figure|table|equation) and
                  --index-entries term:pages:see-also;...
                  list the generated sections plus the
                  numbering/page/cross-reference audit;
                  --insert tof|index|both prints the
                  insert plan and only --confirm records
                  it in the model. --save-sidecar <dir>
                  records the model (0600). Nothing is
                  scanned or paginated; no file rewrites
  --autocorrect <profile>
                  Autocorrect / autotext (Leap-39):
                  --entries trigger>replacement:kind:
                  enabled:uses;... (kind correction|
                  abbreviation|autotext) with
                  --autocorrect-options capitalize=yes,
                  two-caps=yes; --preview-text <text>
                  names every change and edits nothing;
                  --add-entry <spec> prints the entry and
                  only --confirm records it.
                  --save-sidecar <dir> records the model
                  (0600)
  --readability <document>
                  Readability + writing goals (Leap-40):
                  --writing-goal words:grade_x10 and
                  --snapshots label:words:sentences:
                  grade_x10;... list goal progress;
                  --analyse-text <text> prints Flesch
                  ease/grade, long sentences and goal
                  progress (text measured, never stored);
                  --record-snapshot <label> with
                  --analyse-text prints the snapshot and
                  only --confirm records its counts.
                  --save-sidecar <dir> records the model
                  (0600)
  --subtotals <sheet>
                  Subtotals + outline (Leap-40): --rows
                  label:group:value;... with --function
                  sum|count|average|min|max and
                  --outline group:level:collapsed;...
                  list group subtotals, grand total,
                  visible-row and insert-rows plans;
                  --add-outline <spec> prints the group
                  and only --confirm records it.
                  --save-sidecar <dir> records the model
                  (0600). No sheet cells are touched
  --defined-names <workbook>
                  Defined-names manager (Leap-41):
                  --names name|sheet|reference|scope|
                  uses|comment;... (scope workbook|
                  sheet) lists names plus unused/
                  overlap/large-range audit;
                  --add-name <spec> and --delete-name
                  <name|force:name> print exact plans
                  and only --confirm records them.
                  --save-sidecar <dir> records the
                  model (0600). No formulas touched
  --consolidation <target>
                  Data consolidation (Leap-41):
                  --source-rows source|label|value;...
                  with --consolidation-function
                  sum|count|average|min|max lists
                  combined labels, coverage findings
                  and the write-to-target plan;
                  --add-source-row <spec> only records
                  with --confirm. --save-sidecar <dir>
                  records the model (0600)
  --handouts <deck>
                  Slide handouts (Leap-41):
                  --handout-slides title|notes_words;...
                  with --layout per_page:notes_lines:
                  header:footer (per_page 1|2|3|4|6|9)
                  lists the preview page plan and
                  readiness findings; --add-slide
                  <spec> only records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is printed
  --slide-master <deck>
                  Slide master editor (Leap-42):
                  --master-layouts name|kind|
                  placeholders|using;... with
                  --master-theme theme|background|ink|
                  accent|heading|body (#RRGGBB) lists
                  layouts, missing-placeholder/contrast
                  audit and the apply plan; --add-layout
                  <spec> only records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is exported
  --print-titles <workbook>
                  Print titles (Leap-42): --titles
                  sheet|repeat-rows|repeat-cols|
                  print-area with --print-setup
                  orientation|paper|scale|margin|
                  header|footer|rows|cols lists the
                  audit and preview page plan;
                  --add-print-setup field=value only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is printed
  --theme-variants <document>
                  Theme variants (Leap-43): --variants
                  name|kind|background|ink|accent|
                  heading|body|effects;... (- = missing
                  slot) with --theme-header base|active
                  lists variants, missing-slot/contrast
                  audit and the apply-theme plan;
                  --add-variant <spec|apply:name> only
                  records with --confirm. --save-sidecar
                  <dir> records the model (0600).
                  Nothing is rendered or exported
  --cf-manager <workbook>
                  Conditional-format manager (Leap-43):
                  --cf-rules name|range|kind|threshold|
                  threshold2|priority|stop|style;...
                  with --cf-header sheet|values lists
                  priority order, range audit and the
                  preview over supplied values;
                  --add-cf-rule <spec|move:name:prio|
                  toggle-stop:name> only records with
  --confirm. --save-sidecar <dir>
                  records the model (0600). No cell is
                  read or formatted
  --cross-refs <document>
                  Cross-references/bookmarks (Leap-43):
                  --xref-targets id|kind|label|page;...
                  with --xref-refs source|target|page;...
                  lists targets, dangling/duplicate
                  audit and the insert-reference plan;
                  --add-xref <target|...|ref|...> only
                  records with --confirm. --save-sidecar
                  <dir> records the model (0600). The
                  source document is unchanged
  --slide-animation <deck>
                  Animation/triggers (Leap-43):
                  --animations slide|object|effect|
                  trigger|start-ms|duration-ms|order;...
                  with --anim-header <slide-count> lists
                  triggers, timing/order audit and the
                  preview timeline plan; --add-animation
                  <spec|retime:...> only records with
                  --confirm. --save-sidecar <dir>
                  records the model (0600). Nothing is
                  played or exported
  --slide-transitions <deck>
                  Transitions (Leap-44):
                  --transitions
                  slide|kind|duration-ms|advance|
                  advance-ms|sound|loop;... with
                  --trans-header <slide-count> lists
                  coverage/timing audit and the
                  show-timing plan; --add-transition
                  <spec|retime:...|advance:...> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is played
                  or exported
  --writer-sections <document>
                  Sections/headers-footers (Leap-44):
                  --sections
                  name|start|end|orientation|paper|
                  header|footer|numbering|columns;...
                  with --sections-header <pages>
                  lists coverage/overlap audit and
                  the page-setup plan; --add-section
                  <spec|set-header:...|set-footer:...>
                  only records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). The source document
                  is unchanged
  --footnote-manager <document>
                  Footnote/endnote manager (Leap-44):
                  --notes
                  id|kind|anchor-page|marker|text|
                  state;... with --notes-header
                  <pages> lists orphan/duplicate-
                  marker audit and the numbering
                  plan; --add-note <spec|
                  reanchor:...|resolve:...> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). The source document
                  is unchanged
  --doc-properties <document>
                  Document properties/custom fields (Leap-44):
                  --properties
                  name|kind|value|scope|editable;...
                  with --props-header <category>
                  lists missing-standard/locked
                  audit and the metadata plan;
                  --add-property <spec|set:...> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is written
                  into any file
  --dv-manager <sheet>
                  Recorded model (Leap-45):
                  --dv-rules id|range|kind|operand|priority|prompt|alert|blank;...
                  with --dv-header <supplied values> lists
                  audit findings and plan;
                  --add-dv-rule <spec|reorder:/prompt:/alert:> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). No cell is read or changed
  --data-connections <sheet>
                  Recorded model (Leap-45):
                  --connections name|kind|source|refresh|state|last-day;...
                  with --conn-header <as-of day> lists
                  audit findings and plan;
                  --add-connection <spec|refresh:/state:> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is fetched or contacted
  --presenter-view <deck>
                  Recorded model (Leap-45):
                  --presenter-slides slide|notes-words|next|timer-sec|rehearsal-sec|state;...
                  with --presenter-header <slide count> lists
                  audit findings and plan;
                  --add-presenter-slide <spec|rehearse:/timer:/state:> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is played
  --master-document <title>
                  Recorded model (Leap-46):
                  --subdocuments name|source|order|pages|words|state;...
                  with --master-document-header <target pages> lists
                  audit findings and plan;
                  --add-subdocument <spec|state:/order:> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is read, merged or expanded
  --custom-shows <deck>
                  Recorded model (Leap-46):
                  --shows name|slides(dot-separated)|loop yes/no|advance|state;...
                  with --custom-shows-header <slide count> lists
                  audit findings and plan;
                  --add-custom-show <spec|state:/add-slide:/drop-slide:> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). Nothing is played
  --sparklines <sheet>
                  Recorded model (Leap-46):
                  --sparkline-entries cell|kind|range|values(dot-separated)|markers yes/no|state;...
                  with --sparklines-header <expected points> lists
                  audit findings and plan;
                  --add-sparkline <spec|state:/values:> only
                  records with --confirm.
                  --save-sidecar <dir> records the
                  model (0600). No cell is read or drawn
  --solver <owner>
                  Recorded model (Leap-47): --solver-entries name|objective|target|variable|low|high|method|state;...
                  with --solver-header <max iterations> lists audit and plan;
                  --add-solver <spec|state:> only records with --confirm.
                  --save-sidecar <dir> records the model (0600).
  --text-boxes <owner>
                  Recorded model (Leap-47): --text-boxes-entries name|page|anchor|width|height|wrap|state;...
                  with --text-boxes-header <page width> lists audit and plan;
                  --add-text-boxes <spec|state:> only records with --confirm.
                  --save-sidecar <dir> records the model (0600).
  --equations <owner>
                  Recorded model (Leap-47): --equations-entries name|kind|source|numbered|alignment|state;...
                  with --equations-header <expected count> lists audit and plan;
                  --add-equations <spec|state:> only records with --confirm.
                  --save-sidecar <dir> records the model (0600).
  --array-formulas <owner>
                  Recorded model (Leap-47): --array-formulas-entries cell|formula|rows|cols|spill|state;...
                  with --array-formulas-header <max cells> lists audit and plan;
                  --add-array-formulas <spec|state:> only records with --confirm.
                  --save-sidecar <dir> records the model (0600).
  --help          This text
  --version       Print version and exit

Keyboard: typing edits, Enter commits, arrows move selection,
Ctrl+O open, Ctrl+N new (unsaved edits ask first), Ctrl+F find, Ctrl+H replace-all (Writer), F5 presenter view (Slides, Esc exits), Ctrl+B/I/U formatting, Ctrl+Z/Y undo/redo, Ctrl+S
saves the Crabby format file, Ctrl+E exports .docx+.odt (Writer) /
.xlsx+.ods (Sheets, all tabs) / .pptx+.odp+outline (Slides), Delete
clears/deletes, Home/End jump, Tab/Shift+Tab move keyboard focus
(Enter/Space activate), Ctrl+Tab cycles the three apps.
Honest limits: Office import is read-only and partial, and
.docx/.odt/.xlsx/.ods/.pptx/.odp export covers only the Crabby models — see
crates/crabby-office/GAPS.md.
";

/// Bounded text read for `--lint` own-format inputs and the
/// policy file: a hostile file cannot force an unbounded
/// allocation in a headless check.
fn read_lint_text(path: &str, max: u64) -> Result<String, String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    if buf.len() as u64 > max {
        return Err(format!("{path} exceeds {max} byte cap"));
    }
    String::from_utf8(buf).map_err(|_| format!("{path} is not UTF-8 text"))
}

/// Strip terminal control characters from document-derived
/// text before printing: a hostile document must not smuggle
/// ANSI escapes (or fake extra report lines) into the lint
/// output a script or human reads.
fn term_safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Leap-15: headless `--lint` over the Leap-14 lint planner.
/// Returns the process exit code: 0 clean (warnings allowed),
/// 1 error-severity findings, 2 unreadable/refused input.
fn run_lint(args: &Args) -> i32 {
    let Some(path) = &args.lint else { return 2 };
    let policy = match &args.lint_policy {
        Some(policy_path) => {
            let text = match read_lint_text(
                policy_path,
                crabby_office::lint::MAX_LINT_POLICY_TEXT_BYTES as u64,
            ) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("crabby-office: {e}");
                    return 2;
                }
            };
            match LintPolicy::from_text(&text) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("crabby-office: bad lint policy {policy_path}: {e}");
                    return 2;
                }
            }
        }
        None => LintPolicy::default(),
    };
    let ext = std::path::Path::new(path)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let stem = std::path::Path::new(path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "document".into());
    // Own/interchange text formats parse directly (same loaders
    // as the window's Open); OOXML/ODF goes through the
    // read-only importer with its package caps and warnings.
    let report = if matches!(
        ext.as_str(),
        "crabdoc" | "crabsheet" | "crabworkbook" | "crabdeck" | "md" | "markdown" | "txt" | "csv"
    ) {
        let text = match read_lint_text(path, 16 * 1024 * 1024) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("crabby-office: {e}");
                return 2;
            }
        };
        match ext.as_str() {
            "crabdoc" => {
                Document::from_own_format(&text).and_then(|doc| lint_writer(&doc, &policy))
            }
            "crabsheet" => {
                Sheet::from_own_format(&text).and_then(|sheet| lint_sheets(&[sheet], &policy))
            }
            "crabworkbook" => Sheet::workbook_from_own_format(&text)
                .and_then(|(sheets, _active)| lint_sheets(&sheets, &policy)),
            "crabdeck" => Deck::from_own_format(&text).and_then(|deck| lint_deck(&deck, &policy)),
            "md" | "markdown" => lint_writer(&Document::from_markdown(&stem, &text), &policy),
            "txt" => lint_writer(&Document::from_plain_text(&stem, &text), &policy),
            _ => lint_sheets(&[Sheet::from_csv(&stem, &text)], &policy),
        }
    } else {
        match import_path(std::path::Path::new(path)) {
            Ok(imported) => {
                let warnings = &imported.report().warnings;
                if !warnings.is_empty() {
                    println!(
                        "import note: {} unsupported feature(s) not imported: {}",
                        warnings.len(),
                        term_safe(&warnings.join("; "))
                    );
                }
                match &imported {
                    ImportedOffice::Writer { document, .. } => lint_writer(document, &policy),
                    ImportedOffice::Sheets { sheets, .. } => lint_sheets(sheets, &policy),
                    ImportedOffice::Slides { deck, .. } => lint_deck(deck, &policy),
                }
            }
            Err(e) => {
                eprintln!("crabby-office: cannot lint {path}: {e}");
                return 2;
            }
        }
    };
    match report {
        Ok(report) => {
            println!("{}: {}", term_safe(path), report.summary());
            let limit = args.lint_limit.unwrap_or(100);
            for finding in report.findings.iter().take(limit) {
                let severity = match finding.severity {
                    LintSeverity::Error => "error",
                    LintSeverity::Warning => "warning",
                    LintSeverity::Info => "info",
                };
                println!(
                    "[{severity}] {}: {}",
                    term_safe(&finding.location),
                    term_safe(&finding.detail)
                );
            }
            if report.findings.len() > limit {
                println!(
                    "... and {} more finding(s) (raise --lint-limit)",
                    report.findings.len() - limit
                );
            }
            if report.errors > 0 {
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("crabby-office: lint refused {path}: {e}");
            2
        }
    }
}

fn load_writer_for_print(path: &str) -> Result<Document, String> {
    let text = read_lint_text(path, 16 * 1024 * 1024)?;
    if text.starts_with("CRABDOC ") {
        Document::from_own_format(&text)
    } else if path.ends_with(".md") {
        Ok(Document::from_markdown(path, &text))
    } else if path.ends_with(".txt") {
        Ok(Document::from_plain_text(path, &text))
    } else {
        Err(format!(
            "{path}: print model takes .crabdoc/.md/.txt (import other formats in the window first)"
        ))
    }
}

fn run_print_model(args: &Args) -> i32 {
    let paper = match args.paper.as_deref() {
        None => crabby_office::print::PaperSize::Letter,
        Some(code) => match crabby_office::print::PaperSize::from_code(code) {
            Some(p) => p,
            None => {
                eprintln!("crabby-office: unknown paper {code:?} (letter|a4|legal)");
                return 2;
            }
        },
    };
    let setup = crabby_office::print::PageSetup {
        paper,
        ..Default::default()
    };
    if let Some(path) = &args.print_preview {
        return match load_writer_for_print(path) {
            Ok(doc) => {
                print!(
                    "{}",
                    crabby_office::print::print_preview(&doc, &setup).report_text()
                );
                0
            }
            Err(e) => {
                eprintln!("crabby-office: {e}");
                2
            }
        };
    }
    let (input, output) = args.export_pdf.as_ref().unwrap();
    match load_writer_for_print(input) {
        Ok(doc) => {
            let (pdf, preview) = crabby_office::print::export_pdf_model(&doc, &setup);
            match std::fs::write(output, &pdf) {
                Ok(()) => {
                    print!("{}", preview.report_text());
                    println!(
                        "wrote {output} ({} bytes, {} page(s), model PDF)",
                        pdf.len(),
                        preview.page_count()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("crabby-office: cannot write {output}: {e}");
                    2
                }
            }
        }
        Err(e) => {
            eprintln!("crabby-office: {e}");
            2
        }
    }
}

/// Leap-33: headless `--chart` over the shared chart
/// analytics model. Exit 0 report, 2 refused/unreadable.
fn run_chart(args: &Args) -> i32 {
    let Some(path) = &args.chart else { return 2 };
    let text = match read_lint_text(path, 16 * 1024 * 1024) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("crabby-office: {e}");
            return 2;
        }
    };
    let sheet = if text.starts_with("CRABSHEET ") {
        match Sheet::from_own_format(&text) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("crabby-office: cannot chart {path}: {e}");
                return 2;
            }
        }
    } else if path.ends_with(".csv") {
        Sheet::from_csv(path, &text)
    } else {
        eprintln!("crabby-office: --chart takes .csv or .crabsheet (import other formats in the window first)");
        return 2;
    };
    let range = args.chart_range.as_deref().unwrap_or("");
    let (lo, hi) = match range.split_once(':') {
        Some((a, b)) => match (
            crabby_office::sheet::CellAddr::parse(a.trim()),
            crabby_office::sheet::CellAddr::parse(b.trim()),
        ) {
            (Some(lo), Some(hi)) => (
                crabby_office::sheet::CellAddr::new(lo.col.min(hi.col), lo.row.min(hi.row)),
                crabby_office::sheet::CellAddr::new(lo.col.max(hi.col), lo.row.max(hi.row)),
            ),
            _ => {
                eprintln!("crabby-office: bad --range {range:?} (needs A1:B7 form)");
                return 2;
            }
        },
        None => {
            eprintln!("crabby-office: --chart needs --range A1:B7");
            return 2;
        }
    };
    let spec =
        match crabby_office::chart::ChartSpec::parse(args.chart_spec.as_deref().unwrap_or("")) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("crabby-office: bad --spec: {e}");
                return 2;
            }
        };
    match crabby_office::chart::series_from_sheet(&sheet, lo, hi).and_then(
        |(title, labels, values)| {
            crabby_office::chart::analyse_chart(&labels, &values, spec)
                .map(|report| (title, report))
        },
    ) {
        Ok((title, report)) => {
            println!(
                "chart analytics{}: {}",
                if title.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", term_safe(&title))
                },
                report.summary()
            );
            for line in report.lines(512) {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: chart refused {path}: {e}");
            2
        }
    }
}

/// Leap-34: headless `--mail-merge` over the shared
/// mail-merge model. Exit 0 plan, 2 refused/unreadable.
fn run_mail_merge(args: &Args) -> i32 {
    let Some(template_path) = &args.mail_merge else {
        return 2;
    };
    let Some(source_path) = &args.merge_source else {
        eprintln!("crabby-office: --mail-merge needs --source <data.csv>");
        return 2;
    };
    let template = match read_lint_text(template_path, 1024 * 1024) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("crabby-office: {e}");
            return 2;
        }
    };
    let csv = match read_lint_text(source_path, 16 * 1024 * 1024) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("crabby-office: {e}");
            return 2;
        }
    };
    let record = args.merge_record.unwrap_or(1);
    if record == 0 {
        eprintln!("crabby-office: --record is 1-based");
        return 2;
    }
    let result = crabby_office::mail_merge::MergeSource::parse_csv(&csv).and_then(|source| {
        let mapping = crabby_office::mail_merge::FieldMapping::resolve(
            &template,
            &source,
            args.merge_map.as_deref().unwrap_or(""),
        )?;
        let preview =
            crabby_office::mail_merge::preview_record(&template, &source, &mapping, record - 1)?;
        let plan = crabby_office::mail_merge::plan_merge(&template, &source, &mapping, None)?;
        Ok((preview, plan))
    });
    match result {
        Ok((preview, plan)) => {
            println!("{}", plan.summary());
            println!("preview record {record}: {}", term_safe(&preview));
            for line in plan.lines(50) {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: mail merge refused: {e}");
            2
        }
    }
}

/// Leap-35: headless `--tracked-changes` redline over the
/// shared tracked-changes model. Exit 0, 2 refused.
fn run_tracked_changes(args: &Args) -> i32 {
    let Some(base_path) = &args.tracked_changes else {
        return 2;
    };
    let (Some(revised_path), Some(author)) = (&args.revised, &args.author) else {
        eprintln!("crabby-office: --tracked-changes needs --revised <file> and --author <name>");
        return 2;
    };
    let read_blocks = |path: &str| -> Result<Vec<String>, String> {
        Ok(read_lint_text(path, 4 * 1024 * 1024)?
            .lines()
            .map(|l| l.to_string())
            .collect())
    };
    let result = (|| -> Result<Vec<String>, String> {
        let base = read_blocks(base_path)?;
        let revised = read_blocks(revised_path)?;
        let mut doc = crabby_office::tracked_changes::TrackedChanges::redline(
            base_path, author, base, &revised, 0,
        )?;
        let mut lines = doc.lines(200);
        if let Some(scope) = &args.resolve {
            let resolved = match scope.as_str() {
                "all-accept" => doc.resolve_scope(None, true)?,
                "all-reject" => doc.resolve_scope(None, false)?,
                "author-accept" => doc.resolve_scope(Some(author), true)?,
                "author-reject" => doc.resolve_scope(Some(author), false)?,
                other => {
                    let (id, verb) = other
                        .rsplit_once(':')
                        .ok_or_else(|| format!("unknown --resolve scope {other:?}"))?;
                    doc.resolve(
                        id,
                        match verb {
                            "accept" => true,
                            "reject" => false,
                            _ => return Err(format!("unknown --resolve scope {other:?}")),
                        },
                    )?;
                    1
                }
            };
            lines.push(format!("resolved {resolved} change(s) ({scope})"));
            lines.push("final blocks:".into());
            lines.extend(doc.final_blocks());
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::tracked_changes::save_tracked(std::path::Path::new(dir), &doc)?;
            lines.push(format!("recorded tracked changes at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: tracked changes refused: {e}");
            2
        }
    }
}

/// Leap-36: headless `--whatif` over the shared model.
/// Exit 0, 2 refused. Preview only.
fn run_whatif(args: &Args) -> i32 {
    let Some(formula) = &args.whatif else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        use crabby_office::what_if::{parse_assignments, WhatIfModel};
        let vars = parse_assignments(args.vars.as_deref().unwrap_or_default())?;
        let mut model = WhatIfModel::new(
            args.whatif_name.as_deref().unwrap_or("Model"),
            formula,
            vars,
        )?;
        for spec in &args.scenarios {
            let (name, assignments) = spec
                .split_once(':')
                .ok_or_else(|| format!("--scenario {spec:?} wants Name:x=2"))?;
            model.add_scenario(name, parse_assignments(assignments)?)?;
        }
        let mut lines = model.scenario_lines()?;
        if let Some(goal) = &args.goal {
            let parts: Vec<&str> = goal.split(':').collect();
            if parts.len() != 4 {
                return Err(format!("--goal {goal:?} wants var:target:lo:hi"));
            }
            let num = |s: &str| {
                s.parse::<f64>()
                    .map_err(|_| format!("--goal {goal:?} has a bad number {s:?}"))
            };
            let (target, lo, hi) = (num(parts[1])?, num(parts[2])?, num(parts[3])?);
            let seek = model.goal_seek(parts[0], target, lo, hi)?;
            lines.push(seek.line(target));
        }
        if let Some(table) = &args.table {
            let parse_table = |spec: &str| -> Result<(String, Vec<f64>), String> {
                let (var, values) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("--table {spec:?} wants var:v1,v2"))?;
                let values = values
                    .split(',')
                    .map(|v| {
                        v.parse::<f64>()
                            .map_err(|_| format!("--table {spec:?} has a bad number {v:?}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((var.to_string(), values))
            };
            let (var, values) = parse_table(table)?;
            let second = match &args.table2 {
                Some(spec) => Some(parse_table(spec)?),
                None => None,
            };
            lines.extend(
                model.data_table(
                    &var,
                    &values,
                    second
                        .as_ref()
                        .map(|(v, vals)| (v.as_str(), vals.as_slice())),
                )?,
            );
        } else if args.table2.is_some() {
            return Err("--table2 needs --table".into());
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::what_if::save_what_if(std::path::Path::new(dir), &model)?;
            lines.push(format!("recorded what-if model at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: what-if refused: {e}");
            2
        }
    }
}

/// Leap-37: headless `--inspector` over the shared model.
/// Exit 0, 2 refused. Remove applies only with --confirm.
fn run_inspector(args: &Args) -> i32 {
    let Some(document) = &args.inspector else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        use crabby_office::inspector::{parse_categories, DocumentInspector};
        let mut inspector =
            DocumentInspector::parse_spec(document, args.findings.as_deref().unwrap_or_default())?;
        let mut lines = inspector.lines(200);
        if let Some(remove) = &args.remove {
            let categories = parse_categories(remove)?;
            if args.confirm {
                lines.extend(inspector.apply_remove(&categories)?);
            } else {
                lines.extend(inspector.remove_plan(&categories)?);
                lines.push(
                    "plan only: re-run with --confirm to apply to the recorded findings".into(),
                );
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::inspector::save_inspector(std::path::Path::new(dir), &inspector)?;
            lines.push(format!("recorded document inspector at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: inspector refused: {e}");
            2
        }
    }
}

/// Leap-37: headless `--external-links` over the shared
/// model. Exit 0, 2 refused. Break/update apply only with
/// --confirm; nothing is fetched.
fn run_external_links(args: &Args) -> i32 {
    let Some(document) = &args.external_links else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut links = crabby_office::external_links::ExternalLinks::parse_spec(
            document,
            args.links.as_deref().unwrap_or_default(),
        )?;
        let mut lines = links.lines(200);
        if let Some(name) = &args.break_link {
            if args.confirm {
                lines.extend(links.apply_break(name)?);
            } else {
                lines.extend(links.break_plan(name)?);
                lines
                    .push("plan only: re-run with --confirm to apply to the recorded links".into());
            }
        }
        if let Some(update) = &args.update_link {
            let (name, target) = update
                .split_once('=')
                .ok_or_else(|| format!("--update {update:?} wants name=target"))?;
            if args.confirm {
                lines.extend(links.apply_update(name, target)?);
            } else {
                lines.extend(links.update_plan(name, target)?);
                lines
                    .push("plan only: re-run with --confirm to apply to the recorded links".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::external_links::save_external_links(
                std::path::Path::new(dir),
                &links,
            )?;
            lines.push(format!("recorded external links at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: external links refused: {e}");
            2
        }
    }
}

/// Leap-38: headless `--bibliography` over the shared
/// model. Exit 0, 2 refused. Cite applies only with
/// --confirm; nothing is fetched or verified.
fn run_bibliography(args: &Args) -> i32 {
    let Some(document) = &args.bibliography else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        use crabby_office::bibliography::{Bibliography, CitationStyle};
        let style = CitationStyle::parse(args.style.as_deref().unwrap_or("apa"))?;
        let mut book =
            Bibliography::parse_spec(document, style, args.sources.as_deref().unwrap_or_default())?;
        let mut lines = book.lines(200);
        if let Some(key) = &args.cite {
            if args.confirm {
                lines.extend(book.apply_cite(key)?);
            } else {
                lines.extend(book.cite_plan(key)?);
                lines.push("plan only: re-run with --confirm to record the citation".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::bibliography::save_bibliography(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded bibliography at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: bibliography refused: {e}");
            2
        }
    }
}

/// Leap-38: headless `--pdf-options` over the shared model.
/// Exit 0, 2 refused. Recording applies only with
/// --confirm; recording exports nothing.
fn run_pdf_options(args: &Args) -> i32 {
    let Some(document) = &args.pdf_options else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let options = crabby_office::pdf_options::PdfOptions::parse_spec(
            document,
            args.options.as_deref().unwrap_or_default(),
        )?;
        let output = args.output.as_deref().unwrap_or("document.pdf");
        let mut lines = options.lines(50);
        lines.extend(options.export_plan(output)?);
        if args.confirm {
            lines.push(format!(
                "Recorded options: {} (exports nothing; no password accepted or stored)",
                options.summary()
            ));
        } else {
            lines.push("plan only: re-run with --confirm to record the options".into());
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::pdf_options::save_pdf_options(std::path::Path::new(dir), &options)?;
            lines.push(format!("recorded pdf options at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: pdf options refused: {e}");
            2
        }
    }
}

/// Leap-39: headless `--figures-index` over the shared
/// model. Exit 0, 2 refused. Insert records only with
/// --confirm; nothing is scanned or paginated.
fn run_figures_index(args: &Args) -> i32 {
    let Some(document) = &args.figures_index else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::figures_index::FiguresIndex::parse_spec(
            document,
            args.captions.as_deref().unwrap_or_default(),
            args.index_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(section) = &args.insert_section {
            if args.confirm {
                lines.extend(book.apply_insert(section)?);
            } else {
                lines.extend(book.insert_plan(section)?);
                lines.push("plan only: re-run with --confirm to record the insert".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::figures_index::save_figures_index(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded figures/index at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: figures/index refused: {e}");
            2
        }
    }
}

/// Leap-39: headless `--autocorrect` over the shared
/// model. Exit 0, 2 refused. Preview edits nothing; adding
/// an entry records only with --confirm.
fn run_autocorrect(args: &Args) -> i32 {
    let Some(profile) = &args.autocorrect else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::autocorrect::AutocorrectBook::parse_spec(
            profile,
            args.autocorrect_options.as_deref().unwrap_or_default(),
            args.entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(text) = &args.preview_text {
            lines.extend(book.preview(text)?);
        }
        if let Some(spec) = &args.add_entry {
            let entry = crabby_office::autocorrect::AutocorrectEntry::parse_spec(spec)?;
            if args.confirm {
                lines.extend(book.apply_add(entry)?);
            } else {
                lines.push(format!(
                    "Add plan: record {} in profile {:?}",
                    entry.line(),
                    profile
                ));
                lines.push("plan only: re-run with --confirm to record the entry".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::autocorrect::save_autocorrect(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded autocorrect at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: autocorrect refused: {e}");
            2
        }
    }
}

/// Leap-40: headless `--readability` over the shared
/// model. Exit 0, 2 refused. Analysis measures supplied
/// text only; recording a snapshot needs --confirm and
/// stores counts, never text.
fn run_readability(args: &Args) -> i32 {
    let Some(document) = &args.readability else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::readability::ReadabilityBook::parse_spec(
            document,
            args.writing_goal.as_deref().unwrap_or_default(),
            args.snapshots.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(text) = &args.analyse_text {
            lines.extend(book.analysis_lines(text)?);
        }
        if let Some(label) = &args.record_snapshot {
            let text = args.analyse_text.as_deref().unwrap_or_default();
            if args.confirm {
                lines.extend(book.apply_record_text(label, text)?);
            } else {
                let analysis = crabby_office::readability::analyse(text)?;
                lines.push(format!(
                    "Record plan: snapshot {label:?} with {} word(s), {} sentence(s), grade {:.1} for {document:?}",
                    analysis.words, analysis.sentences, analysis.grade
                ));
                lines.push("plan only: re-run with --confirm to record the snapshot".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::readability::save_readability(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded readability at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: readability refused: {e}");
            2
        }
    }
}

/// Leap-40: headless `--subtotals` over the shared
/// model. Exit 0, 2 refused. Adding an outline group
/// records only with --confirm; no sheet cells touched.
fn run_subtotals(args: &Args) -> i32 {
    let Some(sheet) = &args.subtotals else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::subtotals::SubtotalsBook::parse_spec(
            sheet,
            args.subtotal_function.as_deref().unwrap_or_default(),
            args.rows.as_deref().unwrap_or_default(),
            args.outline.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        lines.extend(book.insert_plan());
        if let Some(spec) = &args.add_outline {
            if args.confirm {
                lines.extend(book.apply_add_outline(spec)?);
            } else {
                let group = crabby_office::subtotals::OutlineGroup::parse_spec(spec)?;
                lines.push(format!(
                    "Add plan: outline {:?} at level {} on sheet {sheet:?}",
                    group.group, group.level
                ));
                lines.push("plan only: re-run with --confirm to record the group".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::subtotals::save_subtotals(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded subtotals at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: subtotals refused: {e}");
            2
        }
    }
}

/// Leap-41: headless `--defined-names` over the shared
/// manager model. Exit 0, 2 refused. Add/delete record
/// only with --confirm; no formulas are rewritten.
fn run_defined_names(args: &Args) -> i32 {
    let Some(workbook) = &args.defined_names else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::defined_names::DefinedNamesBook::parse_spec(
            workbook,
            args.names.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_name {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                let entry = crabby_office::defined_names::NameEntry::parse_spec(spec)?;
                lines.push(format!(
                    "Add plan: {} in workbook {workbook:?}",
                    entry.line()
                ));
                lines.push("plan only: re-run with --confirm to record the name".into());
            }
        }
        if let Some(spec) = &args.delete_name {
            if args.confirm {
                lines.extend(book.apply_delete(spec)?);
            } else {
                lines.push(format!(
                    "Delete plan: defined name {spec:?} from workbook {workbook:?}"
                ));
                lines.push("plan only: re-run with --confirm to record the delete".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::defined_names::save_defined_names(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded defined names at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: defined-names refused: {e}");
            2
        }
    }
}

/// Leap-41: headless `--consolidation` over the shared
/// model. Exit 0, 2 refused. Adding a source row records
/// only with --confirm; no sheet cells are written.
fn run_consolidation(args: &Args) -> i32 {
    let Some(target) = &args.consolidation else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::consolidation::ConsolidationBook::parse_spec(
            target,
            args.consolidation_function.as_deref().unwrap_or_default(),
            args.source_rows.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        lines.extend(book.write_plan());
        if let Some(spec) = &args.add_source_row {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                let row = crabby_office::consolidation::SourceRow::parse_spec(spec)?;
                lines.push(format!(
                    "Add plan: {} / {} = {} for target {target:?}",
                    row.source, row.label, row.value
                ));
                lines.push("plan only: re-run with --confirm to record the row".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::consolidation::save_consolidation(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded consolidation at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: consolidation refused: {e}");
            2
        }
    }
}

/// Leap-41: headless `--handouts` over the shared layout
/// model. Exit 0, 2 refused. Adding a slide records only
/// with --confirm; nothing is rendered or printed.
fn run_handouts(args: &Args) -> i32 {
    let Some(deck) = &args.handouts else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::handouts::HandoutsBook::parse_spec(
            deck,
            args.layout.as_deref().unwrap_or_default(),
            args.handout_slides.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_slide {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                let slide = crabby_office::handouts::HandoutSlide::parse_spec(spec)?;
                lines.push(format!(
                    "Add plan: slide {:?} ({} notes word(s)) in deck {deck:?}",
                    slide.title, slide.notes_words
                ));
                lines.push("plan only: re-run with --confirm to record the slide".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::handouts::save_handouts(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded handouts at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: handouts refused: {e}");
            2
        }
    }
}

/// Leap-42: headless `--slide-master` over the shared
/// editor model. Exit 0, 2 refused. Adding a layout
/// records only with --confirm; nothing is exported.
fn run_slide_master(args: &Args) -> i32 {
    let Some(deck) = &args.slide_master else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::slide_master::SlideMasterBook::parse_spec(
            deck,
            args.master_theme.as_deref().unwrap_or_default(),
            args.master_layouts.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_layout {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                let layout = crabby_office::slide_master::MasterLayout::parse_spec(spec)?;
                lines.push(format!("Add plan: {} in deck {deck:?}", layout.line()));
                lines.push("plan only: re-run with --confirm to record the layout".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::slide_master::save_slide_master(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded slide master at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: slide-master refused: {e}");
            2
        }
    }
}

/// Leap-42: headless `--print-titles` over the shared
/// page model. Exit 0, 2 refused. Setup changes record
/// only with --confirm; nothing is printed.
fn run_print_titles(args: &Args) -> i32 {
    let Some(workbook) = &args.print_titles else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::print_titles::PrintTitlesBook::parse_spec(
            workbook,
            args.titles.as_deref().unwrap_or_default(),
            args.print_setup.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_print_setup {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Record plan: {spec} for sheet {:?}", book.sheet));
                lines.push("plan only: re-run with --confirm to record the setup".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::print_titles::save_print_titles(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded print titles at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: print-titles refused: {e}");
            2
        }
    }
}

/// Leap-43: headless `--theme-variants` over the shared
/// recorded model. Exit 0, 2 refused. Recording only
/// with --confirm.
fn run_theme_variants(args: &Args) -> i32 {
    let Some(owner) = &args.theme_variants else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::theme_variants::ThemeVariantsBook::parse_spec(
            owner,
            args.theme_header.as_deref().unwrap_or_default(),
            args.variants.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_variant {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Variant plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::theme_variants::save_theme_variants(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded theme variants at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: theme-variants refused: {e}");
            2
        }
    }
}

/// Leap-43: headless `--cf-manager` over the shared
/// recorded model. Exit 0, 2 refused. Recording only
/// with --confirm.
fn run_cf_manager(args: &Args) -> i32 {
    let Some(owner) = &args.cf_manager else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::cf_manager::CfManagerBook::parse_spec(
            owner,
            args.cf_header.as_deref().unwrap_or_default(),
            args.cf_rules.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_cf_rule {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Rule plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::cf_manager::save_cf_manager(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded cf manager at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: cf-manager refused: {e}");
            2
        }
    }
}

/// Leap-43: headless `--cross-refs` over the shared
/// recorded model. Exit 0, 2 refused. Recording only
/// with --confirm.
fn run_cross_refs(args: &Args) -> i32 {
    let Some(owner) = &args.cross_refs else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::cross_refs::CrossRefsBook::parse_spec(
            owner,
            args.xref_targets.as_deref().unwrap_or_default(),
            args.xref_refs.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_xref {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Entry plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::cross_refs::save_cross_refs(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded cross-refs at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: cross-refs refused: {e}");
            2
        }
    }
}

/// Leap-43: headless `--slide-animation` over the shared
/// recorded model. Exit 0, 2 refused. Recording only
/// with --confirm.
fn run_slide_animation(args: &Args) -> i32 {
    let Some(owner) = &args.slide_animation else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::slide_animation::SlideAnimationBook::parse_spec(
            owner,
            args.anim_header.as_deref().unwrap_or_default(),
            args.animations.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_animation {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Animation plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::slide_animation::save_slide_animation(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded slide animation at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: slide-animation refused: {e}");
            2
        }
    }
}

/// Leap-44: headless `--slide-transitions` over the shared
/// recorded model. Exit 0, 2 refused. Recording only
/// with --confirm.
fn run_slide_transitions(args: &Args) -> i32 {
    let Some(owner) = &args.slide_transitions else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::slide_transitions::SlideTransitionsBook::parse_spec(
            owner,
            args.trans_header.as_deref().unwrap_or_default(),
            args.transitions.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_transition {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Transition plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::slide_transitions::save_slide_transitions(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded slide transitions at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: slide-transitions refused: {e}");
            2
        }
    }
}

/// Leap-45: headless `--dv-manager` over the shared recorded
/// model. Exit 0, 2 refused. Recording only with --confirm.
fn run_dv_manager(args: &Args) -> i32 {
    let Some(owner) = &args.dv_manager else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::dv_manager::DvManagerBook::parse_spec(
            owner,
            args.dv_manager_header.as_deref().unwrap_or_default(),
            args.dv_manager_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_dv_manager {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("DV rule plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::dv_manager::save_dv_manager(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded dv manager at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: dv-manager refused: {e}");
            2
        }
    }
}

/// Leap-45: headless `--data-connections` over the shared recorded
/// model. Exit 0, 2 refused. Recording only with --confirm.
fn run_data_connections(args: &Args) -> i32 {
    let Some(owner) = &args.data_connections else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::data_connections::DataConnectionsBook::parse_spec(
            owner,
            args.data_connections_header.as_deref().unwrap_or_default(),
            args.data_connections_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_data_connections {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Connection plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::data_connections::save_data_connections(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded data connections at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: data-connections refused: {e}");
            2
        }
    }
}

/// Leap-45: headless `--presenter-view` over the shared recorded
/// model. Exit 0, 2 refused. Recording only with --confirm.
fn run_presenter_view(args: &Args) -> i32 {
    let Some(owner) = &args.presenter_view else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::presenter_view::PresenterViewBook::parse_spec(
            owner,
            args.presenter_view_header.as_deref().unwrap_or_default(),
            args.presenter_view_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_presenter_view {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Presenter slide plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::presenter_view::save_presenter_view(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded presenter view at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: presenter-view refused: {e}");
            2
        }
    }
}

/// Leap-46: headless `--master-document` over the shared recorded
/// model. Exit 0, 2 refused. Recording only with --confirm.
fn run_master_document(args: &Args) -> i32 {
    let Some(owner) = &args.master_document else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::master_document::MasterDocumentBook::parse_spec(
            owner,
            args.master_document_header.as_deref().unwrap_or_default(),
            args.master_document_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_master_document {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Subdocument plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::master_document::save_master_document(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded master-document at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: master-document refused: {e}");
            2
        }
    }
}

/// Leap-46: headless `--custom-shows` over the shared recorded
/// model. Exit 0, 2 refused. Recording only with --confirm.
fn run_custom_shows(args: &Args) -> i32 {
    let Some(owner) = &args.custom_shows else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::custom_shows::CustomShowsBook::parse_spec(
            owner,
            args.custom_shows_header.as_deref().unwrap_or_default(),
            args.custom_shows_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_custom_shows {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Custom show plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::custom_shows::save_custom_shows(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded custom-shows at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: custom-shows refused: {e}");
            2
        }
    }
}

/// Leap-46: headless `--sparklines` over the shared recorded
/// model. Exit 0, 2 refused. Recording only with --confirm.
fn run_sparklines(args: &Args) -> i32 {
    let Some(owner) = &args.sparklines else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::sparklines::SparklinesBook::parse_spec(
            owner,
            args.sparklines_header.as_deref().unwrap_or_default(),
            args.sparklines_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_sparklines {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Sparkline plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path =
                crabby_office::sparklines::save_sparklines(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded sparklines at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: sparklines refused: {e}");
            2
        }
    }
}

fn run_solver(args: &Args) -> i32 {
    let Some(owner) = &args.solver else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::solver::SolverBook::parse_spec(
            owner,
            args.solver_header.as_deref().unwrap_or_default(),
            args.solver_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_solver {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Solver plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::solver::save(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded solver at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: solver refused: {e}");
            2
        }
    }
}
fn run_text_boxes(args: &Args) -> i32 {
    let Some(owner) = &args.text_boxes else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::text_boxes::TextBoxesBook::parse_spec(
            owner,
            args.text_boxes_header.as_deref().unwrap_or_default(),
            args.text_boxes_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_text_boxes {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Text boxes plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::text_boxes::save(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded text-boxes at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: text-boxes refused: {e}");
            2
        }
    }
}
fn run_equations(args: &Args) -> i32 {
    let Some(owner) = &args.equations else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::equations::EquationsBook::parse_spec(
            owner,
            args.equations_header.as_deref().unwrap_or_default(),
            args.equations_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_equations {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Equations plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::equations::save(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded equations at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: equations refused: {e}");
            2
        }
    }
}
fn run_array_formulas(args: &Args) -> i32 {
    let Some(owner) = &args.array_formulas else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::array_formulas::ArrayFormulasBook::parse_spec(
            owner,
            args.array_formulas_header.as_deref().unwrap_or_default(),
            args.array_formulas_entries.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_array_formulas {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Array formulas plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::array_formulas::save(std::path::Path::new(dir), &book)?;
            lines.push(format!("recorded array-formulas at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: array-formulas refused: {e}");
            2
        }
    }
}
/// Leap-44: headless `--writer-sections` over the shared
/// recorded model. Exit 0, 2 refused. Recording only
/// with --confirm.
fn run_writer_sections(args: &Args) -> i32 {
    let Some(owner) = &args.writer_sections else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::writer_sections::WriterSectionsBook::parse_spec(
            owner,
            args.sections_header.as_deref().unwrap_or_default(),
            args.sections.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_section {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Section plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::writer_sections::save_writer_sections(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded writer sections at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: writer-sections refused: {e}");
            2
        }
    }
}

/// Leap-44: headless `--footnote-manager` over the shared
/// recorded model. Exit 0, 2 refused. Recording only
/// with --confirm.
fn run_footnote_manager(args: &Args) -> i32 {
    let Some(owner) = &args.footnote_manager else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::footnote_manager::FootnoteManagerBook::parse_spec(
            owner,
            args.notes_header.as_deref().unwrap_or_default(),
            args.notes.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_note {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Note plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::footnote_manager::save_footnote_manager(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded footnote manager at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: footnote-manager refused: {e}");
            2
        }
    }
}

/// Leap-44: headless `--doc-properties` over the shared
/// recorded model. Exit 0, 2 refused. Recording only
/// with --confirm.
fn run_doc_properties(args: &Args) -> i32 {
    let Some(owner) = &args.doc_properties else {
        return 2;
    };
    let result = (|| -> Result<Vec<String>, String> {
        let mut book = crabby_office::doc_properties::DocPropertiesBook::parse_spec(
            owner,
            args.props_header.as_deref().unwrap_or_default(),
            args.properties.as_deref().unwrap_or_default(),
        )?;
        let mut lines = book.lines(200);
        if let Some(spec) = &args.add_property {
            if args.confirm {
                lines.extend(book.apply_record(spec)?);
            } else {
                lines.push(format!("Property plan: {spec} for {owner:?}"));
                lines.push("plan only: re-run with --confirm to record".into());
            }
        }
        if let Some(dir) = &args.save_sidecar {
            let path = crabby_office::doc_properties::save_doc_properties(
                std::path::Path::new(dir),
                &book,
            )?;
            lines.push(format!("recorded doc properties at {}", path.display()));
        }
        Ok(lines)
    })();
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{}", term_safe(&line));
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-office: doc-properties refused: {e}");
            2
        }
    }
}

fn main() {
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-office: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.version {
        println!("crabby-office {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.lint.is_some() {
        std::process::exit(run_lint(&args));
    }
    if args.chart.is_some() {
        std::process::exit(run_chart(&args));
    }
    if args.mail_merge.is_some() {
        std::process::exit(run_mail_merge(&args));
    }
    if args.tracked_changes.is_some() {
        std::process::exit(run_tracked_changes(&args));
    }
    if args.whatif.is_some() {
        std::process::exit(run_whatif(&args));
    }
    if args.inspector.is_some() {
        std::process::exit(run_inspector(&args));
    }
    if args.external_links.is_some() {
        std::process::exit(run_external_links(&args));
    }
    if args.bibliography.is_some() {
        std::process::exit(run_bibliography(&args));
    }
    if args.pdf_options.is_some() {
        std::process::exit(run_pdf_options(&args));
    }
    if args.figures_index.is_some() {
        std::process::exit(run_figures_index(&args));
    }
    if args.autocorrect.is_some() {
        std::process::exit(run_autocorrect(&args));
    }
    if args.readability.is_some() {
        std::process::exit(run_readability(&args));
    }
    if args.subtotals.is_some() {
        std::process::exit(run_subtotals(&args));
    }
    if args.defined_names.is_some() {
        std::process::exit(run_defined_names(&args));
    }
    if args.consolidation.is_some() {
        std::process::exit(run_consolidation(&args));
    }
    if args.handouts.is_some() {
        std::process::exit(run_handouts(&args));
    }
    if args.slide_master.is_some() {
        std::process::exit(run_slide_master(&args));
    }
    if args.print_titles.is_some() {
        std::process::exit(run_print_titles(&args));
    }
    if args.theme_variants.is_some() {
        std::process::exit(run_theme_variants(&args));
    }
    if args.cf_manager.is_some() {
        std::process::exit(run_cf_manager(&args));
    }
    if args.cross_refs.is_some() {
        std::process::exit(run_cross_refs(&args));
    }
    if args.slide_animation.is_some() {
        std::process::exit(run_slide_animation(&args));
    }
    if args.slide_transitions.is_some() {
        std::process::exit(run_slide_transitions(&args));
    }
    if args.writer_sections.is_some() {
        std::process::exit(run_writer_sections(&args));
    }
    if args.footnote_manager.is_some() {
        std::process::exit(run_footnote_manager(&args));
    }
    if args.dv_manager.is_some() {
        std::process::exit(run_dv_manager(&args));
    }
    if args.data_connections.is_some() {
        std::process::exit(run_data_connections(&args));
    }
    if args.presenter_view.is_some() {
        std::process::exit(run_presenter_view(&args));
    }
    if args.master_document.is_some() {
        std::process::exit(run_master_document(&args));
    }
    if args.custom_shows.is_some() {
        std::process::exit(run_custom_shows(&args));
    }
    if args.sparklines.is_some() {
        std::process::exit(run_sparklines(&args));
    }
    if args.solver.is_some() {
        std::process::exit(run_solver(&args));
    }
    if args.text_boxes.is_some() {
        std::process::exit(run_text_boxes(&args));
    }
    if args.equations.is_some() {
        std::process::exit(run_equations(&args));
    }
    if args.array_formulas.is_some() {
        std::process::exit(run_array_formulas(&args));
    }
    if args.doc_properties.is_some() {
        std::process::exit(run_doc_properties(&args));
    }
    if args.print_preview.is_some() || args.export_pdf.is_some() {
        std::process::exit(run_print_model(&args));
    }
    let mode = args
        .app
        .or_else(|| {
            std::env::var("CRABBY_OFFICE_APP")
                .ok()
                .and_then(|v| AppMode::from_str(&v))
        })
        .unwrap_or(AppMode::Writer);
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_OFFICE_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_OFFICE_RENDER").ok());
    let open = args
        .open
        .clone()
        .or_else(|| std::env::var("CRABBY_OFFICE_OPEN").ok());
    // An opened file replaces the demo seed; --render alone
    // still renders demo state for screenshot QA.
    let demo = open.is_none() && (args.demo || render.is_some());
    let mut app = OfficeApp::new(kind, mode, demo);
    if let Some(path) = &open {
        // A failed import is an in-window error state over an
        // untouched document, not a silent exit: the user who
        // double-clicked the file sees why it did not open.
        if !app.open_path(std::path::Path::new(path)) {
            if let Some(err) = &app.open_error {
                eprintln!("crabby-office: cannot open {err}");
            }
        } else if !args.extra_files.is_empty() {
            app.status = format!(
                "{} ({} more file(s) passed but not opened: {})",
                app.status,
                args.extra_files.len(),
                args.extra_files.join(", ")
            );
        }
    }
    // Screenshot QA: CRABBY_OFFICE_RIBBON=0..4 selects a ribbon
    // tab; Sheets demo render shows two worksheet tabs.
    if let Ok(v) = std::env::var("CRABBY_OFFICE_RIBBON") {
        if let Ok(i) = v.parse::<usize>() {
            app.ribbon_tab = i.min(4);
        }
    }
    if render.is_some() && demo && app.mode == crabby_office::ui::AppMode::Sheets {
        app.add_sheet();
        app.switch_sheet(0);
        app.status =
            "Demo workbook: two sheets on the bottom tabs; Save writes all sheets (.crabworkbook), Export writes .xlsx and .ods."
                .into();
    }
    if let Some(initial) = &args.open_prompt {
        app.begin_open();
        app.open_prompt = Some(initial.clone());
    }
    if let Some(initial) = &args.find_prompt {
        app.mode = AppMode::Writer;
        app.begin_find();
        app.find_prompt = Some(initial.clone());
        if !initial.is_empty() {
            app.confirm_find();
        }
    }
    // Screenshot QA: CRABBY_OFFICE_QA=unsaved shows the
    // unsaved-changes confirmation over an edited demo document.
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("sheet2") {
        // Screenshot QA: second worksheet tab active.
        app.switch_sheet(1);
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("merge") {
        // Screenshot QA: a merged title row plus a Shift-selected
        // range ready to merge, on the demo sheet.
        app.mode = AppMode::Sheets;
        app.sheet.set(
            crabby_office::sheet::CellAddr::new(0, 9),
            "Merged title across A10:E10",
        );
        app.sheet.merge_cells(
            crabby_office::sheet::CellAddr::new(0, 9),
            crabby_office::sheet::CellAddr::new(4, 9),
        );
        app.sheet.selected = crabby_office::sheet::CellAddr::new(0, 11);
        app.extend_selection_to(crabby_office::sheet::CellAddr::new(3, 12));
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("copyfill") {
        // Screenshot QA: a formula column filled down, then the
        // block copied and pasted beside it (relative refs
        // shifted with the block), pasted range still selected.
        app.mode = AppMode::Sheets;
        let at = crabby_office::sheet::CellAddr::new;
        app.sheet.set(at(0, 9), "Fill + copy demo");
        app.sheet.set(at(0, 10), "2");
        app.sheet.set(at(0, 11), "3");
        app.sheet.set(at(0, 12), "4");
        app.sheet.set(at(1, 10), "=A11*10");
        app.sheet.selected = at(1, 10);
        app.extend_selection_to(at(1, 12));
        app.fill_selection(true);
        app.sheet_anchor = None;
        app.sheet.selected = at(0, 10);
        app.extend_selection_to(at(1, 12));
        app.copy_selection();
        app.sheet_anchor = None;
        app.sheet.selected = at(3, 10);
        app.paste_selection();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("ifs") {
        // Screenshot QA: multi-criteria IFS aggregates over the
        // demo budget, SUMIFS selected so the formula bar shows
        // the value-range-first argument order.
        app.mode = AppMode::Sheets;
        let at = crabby_office::sheet::CellAddr::new;
        app.sheet.set(at(0, 9), "Lines qty>=10, price>=95");
        app.sheet
            .set(at(1, 9), "=COUNTIFS(B2:B7,\">=10\",C2:C7,\">=95\")");
        app.sheet.set(at(0, 10), "SUMIFS those lines");
        app.sheet
            .set(at(1, 10), "=SUMIFS(D2:D7,B2:B7,\">=10\",C2:C7,\">=95\")");
        app.sheet.set(at(0, 11), "MAXIFS S* lines");
        app.sheet.set(at(1, 11), "=MAXIFS(D2:D7,A2:A7,\"S*\")");
        app.sheet.set(at(0, 12), "MINIFS qty<10");
        app.sheet.set(at(1, 12), "=MINIFS(D2:D7,B2:B7,\"<10\")");
        app.sheet.selected = at(1, 10);
        app.status =
            "COUNTIFS/SUMIFS/AVERAGEIFS/MAXIFS/MINIFS: every criteria pair must match.".into();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("spillpivot") {
        // Screenshot QA (Leap-26): dynamic-array spill with
        // ghosts, implicit intersection, LINEST stats and a
        // materialised pivot on one sheet, so Light/Dark/
        // Glass renders show the spill outlines and pivot
        // table together.
        app.mode = AppMode::Sheets;
        let at = crabby_office::sheet::CellAddr::new;
        app.sheet.cells.clear();
        for (c, r, v) in [
            (0, 0, "Region"),
            (1, 0, "Sales"),
            (0, 1, "East"),
            (1, 1, "100"),
            (0, 2, "West"),
            (1, 2, "50"),
            (0, 3, "East"),
            (1, 3, "25"),
            (0, 4, "West"),
            (1, 4, "75"),
            (3, 0, "Sorted sales (spill)"),
            (3, 1, "=SORT(B2:B5)"),
            (5, 0, "East only (FILTER)"),
            (5, 1, "=FILTER(B2:B5,A2:A5=\"East\")"),
            (2, 0, "@B2:B5 (row 3)"),
            (2, 2, "=@B2:B5"),
            (3, 7, "Spill total =SUM(D2#)"),
            (4, 7, "=SUM(D2#)"),
            (3, 8, "LINEST slope/intercept"),
            (4, 8, "=LINEST(B2:B5)"),
            (0, 6, "Pivot (materialised)"),
        ] {
            app.sheet.set(at(c, r), v);
        }
        let headers = crabby_office::pivot::sheet_headers(&app.sheet, 0, 0, 1);
        if let Ok(spec) =
            crabby_office::pivot::parse_pivot_spec(&headers, "rows:Region values:sum:Sales")
        {
            if let Ok(table) = crabby_office::pivot::pivot_from_sheet(&app.sheet, 0, 0, 1, 4, &spec)
            {
                let _ =
                    crabby_office::pivot::write_pivot_to_sheet(&table, &mut app.sheet, at(0, 7));
            }
        }
        app.sheet.selected = at(3, 1);
        app.status =
            "Dynamic arrays spill as ghost cells; @ intersects; pivot values are materialised."
                .into();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("replace") {
        app.mode = AppMode::Writer;
        app.begin_replace();
        app.type_text("Harbor");
        app.enter();
        app.type_text("Harbour");
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("present") {
        app.mode = AppMode::Slides;
        app.set_presenting(true, false);
        app.present_step(true);
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("dv-picker") {
        // Screenshot QA: a Status column with a list-validation
        // dropdown, picker open on F2 (Leap-27 GUI wiring).
        app.mode = AppMode::Sheets;
        app.ribbon_tab = 4;
        let at = crabby_office::sheet::CellAddr::new;
        app.sheet.set(at(5, 0), "Status");
        app.sheet.set(at(5, 1), "In progress");
        app.sheet.set(at(5, 2), "Open");
        app.sheet.set(at(5, 3), "Done");
        if let Some(rule) = crabby_office::sheet::DvRule::parse(
            "list:Open,In progress,Done,Blocked",
            at(5, 1),
            at(5, 6),
        ) {
            app.sheet.add_dv_rule(rule);
        }
        app.sheet.selected = at(5, 1);
        app.begin_dv_picker();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("contents") {
        // Screenshot QA: a multi-page demo Writer document with
        // an inserted table of contents. The TOC dot leaders,
        // navigation page numbers, page count and thumbnails
        // all come from the Leap-29 model pagination engine.
        app.mode = AppMode::Writer;
        app.ribbon_tab = 1;
        let body = "Model pagination estimates line breaks from documented character widths, keeps headings with the following paragraph, and applies widow and orphan control before a table of contents page number is printed. "
            .repeat(18);
        for heading in ["Pagination model", "Contents and navigation"] {
            app.doc.blocks.push(crabby_office::Block::Para(
                crabby_office::Paragraph::styled(
                    heading,
                    crabby_office::writer::ParaStyle::Heading1,
                ),
            ));
            app.doc
                .blocks
                .push(crabby_office::Block::Para(crabby_office::Paragraph::new(
                    &body,
                )));
        }
        app.writer_block = 1;
        app.insert_contents();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("print") {
        // Screenshot QA (Leap-30): live TOC field + a table
        // long enough to split, print/PDF model modal up so
        // repeated headers and honesty lines are visible.
        app.mode = AppMode::Writer;
        app.ribbon_tab = 4;
        let mut table = crabby_office::writer::Table::new(70, 3);
        for (c, v) in ["Milestone", "Owner", "State"].iter().enumerate() {
            table.set(0, c, *v);
        }
        for r in 1..70 {
            table.set(r, 0, format!("Milestone {r}"));
            table.set(r, 1, "Office team");
            table.set(r, 2, "Done");
        }
        app.doc.blocks.push(crabby_office::Block::Para(
            crabby_office::Paragraph::styled(
                "Delivery table",
                crabby_office::writer::ParaStyle::Heading1,
            ),
        ));
        app.doc.blocks.push(crabby_office::Block::Table(table));
        app.writer_block = 1;
        app.insert_live_contents();
        app.show_print_preview();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("rules") {
        // Screenshot QA (Leap-31): CF + DV rules on the demo
        // sheet, rules manager modal up with the first rule
        // highlighted and delete armed.
        app.mode = AppMode::Sheets;
        app.ribbon_tab = 4;
        let at = crabby_office::sheet::CellAddr::new;
        if let Some(rule) =
            crabby_office::sheet::CfRule::parse(">1000 fill:FFC7CE ink:9C0006", at(3, 1), at(3, 6))
        {
            app.sheet.add_cf_rule(rule);
        }
        if let Some(rule) = crabby_office::sheet::CfRule::parse("duplicate", at(0, 1), at(0, 6)) {
            app.sheet.add_cf_rule(rule);
        }
        if let Some(rule) = crabby_office::sheet::DvRule::parse(
            "list:Open,In progress,Done,Blocked",
            at(5, 1),
            at(5, 6),
        ) {
            app.sheet.add_dv_rule(rule);
        }
        if let Some(rule) =
            crabby_office::sheet::DvRule::parse("whole between 100 10000", at(3, 1), at(3, 6))
        {
            app.sheet.add_dv_rule(rule);
        }
        app.begin_rules();
        app.delete_selected_rule();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("pivot-materialise") {
        // Screenshot QA (Leap-32): pivot materialised into a
        // fresh Pivot sheet tab from a Region/Quarter/Sales
        // table; values only, source sheet unchanged.
        app.mode = AppMode::Sheets;
        app.ribbon_tab = 4;
        let at = crabby_office::sheet::CellAddr::new;
        for (col, row, value) in [
            (0, 20, "Region"),
            (1, 20, "Quarter"),
            (2, 20, "Sales"),
            (0, 21, "East"),
            (1, 21, "Q1"),
            (2, 21, "100"),
            (0, 22, "West"),
            (1, 22, "Q1"),
            (2, 22, "40"),
            (0, 23, "East"),
            (1, 23, "Q2"),
            (2, 23, "50"),
            (0, 24, "West"),
            (1, 24, "Q2"),
            (2, 24, "60"),
        ] {
            app.sheet.set(at(col, row), value);
        }
        app.pivot_prompt = Some((
            at(0, 20),
            at(2, 24),
            "rows:Region cols:Quarter values:sum:Sales".into(),
        ));
        app.confirm_pivot();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("chart") {
        // Screenshot QA (Leap-33): monthly series with
        // labels, chart analytics modal up (linear
        // trendline + forecast + error caps + data labels).
        app.mode = AppMode::Sheets;
        app.ribbon_tab = 4;
        let at = crabby_office::sheet::CellAddr::new;
        app.sheet.set(at(0, 20), "Month");
        app.sheet.set(at(1, 20), "Downloads");
        for (i, (month, value)) in [
            ("Jan", "120"),
            ("Feb", "180"),
            ("Mar", "165"),
            ("Apr", "240"),
            ("May", "310"),
            ("Jun", "295"),
            ("Jul", "380"),
            ("Aug", "430"),
        ]
        .iter()
        .enumerate()
        {
            app.sheet.set(at(0, 21 + i as u32), *month);
            app.sheet.set(at(1, 21 + i as u32), *value);
        }
        app.sheet.selected = at(1, 28);
        app.sheet_anchor = Some(at(0, 20));
        app.begin_chart();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("mail-merge") {
        // Screenshot QA (Leap-34): Writer template with
        // {{field}} placeholders, sheet records, mail-merge
        // modal up (mapping + preview + plan; one missing
        // value named, nothing sent or written).
        app.mode = AppMode::Writer;
        app.ribbon_tab = 4;
        app.doc = crabby_office::writer::Document::from_plain_text(
            "Welcome letter",
            "Dear {{name}} of {{city}},\n\nYour balance is {{amount}}. Welcome aboard.\n\nThe Crabby team",
        );
        app.sheet = crabby_office::sheet::Sheet::default();
        let at = crabby_office::sheet::CellAddr::new;
        for (col, header) in ["name", "city", "amount"].iter().enumerate() {
            app.sheet.set(at(col as u32, 0), *header);
        }
        for (row, record) in [
            ["Ada Lovelace", "Paris", "10"],
            ["Bo Peep", "Rome", ""],
            ["Cy Young", "Oslo", "42"],
        ]
        .iter()
        .enumerate()
        {
            for (col, value) in record.iter().enumerate() {
                if !value.is_empty() {
                    app.sheet.set(at(col as u32, 1 + row as u32), *value);
                }
            }
        }
        app.begin_mail_merge();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("tracked-changes") {
        // Screenshot QA (Leap-35): Writer document plus a
        // labelled demo revision redline (pending replace
        // + insert; demo applies nothing).
        app.mode = AppMode::Writer;
        app.ribbon_tab = 4;
        app.doc = crabby_office::writer::Document::from_plain_text(
            "Quarterly report",
            "Quarterly report\nRevenue grew this quarter.\nCosts stayed flat.\nOutlook is stable.",
        );
        app.begin_tracked_changes_with(
            vec![
                "Quarterly report".into(),
                "Revenue grew 12 percent this quarter.".into(),
                "Costs stayed flat.".into(),
                "Hiring resumes in spring.".into(),
                "Outlook is stable.".into(),
            ],
            "Ada",
        );
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("what-if") {
        // Screenshot QA (Leap-36): Sheets what-if panel
        // over the labelled Margin demo model.
        app.mode = AppMode::Sheets;
        app.begin_what_if();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("inspector") {
        // Screenshot QA (Leap-37): Writer document
        // inspector over the labelled demo findings.
        app.mode = AppMode::Writer;
        app.begin_inspector();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("external-links") {
        // Screenshot QA (Leap-37): Writer external links
        // manager over the labelled demo links.
        app.mode = AppMode::Writer;
        app.begin_links();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("bibliography") {
        // Screenshot QA (Leap-38): Writer bibliography /
        // citations manager over the labelled demo sources.
        app.mode = AppMode::Writer;
        app.begin_bibliography();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("pdf-options") {
        // Screenshot QA (Leap-38): Writer PDF export
        // options over the labelled demo options.
        app.mode = AppMode::Writer;
        app.begin_pdf_options();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("figures-index") {
        // Screenshot QA (Leap-39): Writer table of figures
        // + index over the labelled demo captions/terms.
        app.mode = AppMode::Writer;
        app.begin_figures_index();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("autocorrect") {
        // Screenshot QA (Leap-39): Writer autocorrect /
        // autotext manager over the labelled demo entries.
        app.mode = AppMode::Writer;
        app.begin_autocorrect();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("readability") {
        // Screenshot QA (Leap-40): Writer readability +
        // writing goals over the labelled demo book.
        app.mode = AppMode::Writer;
        app.begin_readability();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("subtotals") {
        // Screenshot QA (Leap-40): Sheets subtotals +
        // outline over the labelled demo rows.
        app.mode = AppMode::Sheets;
        app.begin_subtotals();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("defined-names") {
        // Screenshot QA (Leap-41): Sheets defined-names
        // manager over the labelled demo names.
        app.mode = AppMode::Sheets;
        app.begin_defined_names();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("consolidation") {
        // Screenshot QA (Leap-41): Sheets consolidation
        // over the labelled demo source rows.
        app.mode = AppMode::Sheets;
        app.begin_consolidation();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("handouts") {
        // Screenshot QA (Leap-41): Slides handouts layout
        // over the labelled demo deck.
        app.mode = AppMode::Slides;
        app.begin_handouts();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("slide-master") {
        // Screenshot QA (Leap-42): Slides master editor
        // over the labelled demo master.
        app.mode = AppMode::Slides;
        app.begin_slide_master();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("print-titles") {
        // Screenshot QA (Leap-42): Sheets print titles
        // over the labelled demo setup.
        app.mode = AppMode::Sheets;
        app.begin_print_titles();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("theme-variants") {
        // Screenshot QA (Leap-43): theme_variants panel over
        // the labelled demo model.
        app.mode = AppMode::Slides;
        app.begin_theme_variants();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("cf-manager") {
        // Screenshot QA (Leap-43): cf_manager panel over
        // the labelled demo model.
        app.mode = AppMode::Sheets;
        app.begin_cf_manager();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("cross-refs") {
        // Screenshot QA (Leap-43): cross_refs panel over
        // the labelled demo model.
        app.mode = AppMode::Writer;
        app.begin_cross_refs();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("slide-animation") {
        // Screenshot QA (Leap-43): slide_animation panel over
        // the labelled demo model.
        app.mode = AppMode::Slides;
        app.begin_slide_animation();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("slide-transitions") {
        // Screenshot QA (Leap-44): slide_transitions panel over
        // the labelled demo model.
        app.mode = AppMode::Slides;
        app.begin_slide_transitions();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("writer-sections") {
        // Screenshot QA (Leap-44): writer_sections panel over
        // the labelled demo model.
        app.mode = AppMode::Writer;
        app.begin_writer_sections();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("footnote-manager") {
        // Screenshot QA (Leap-44): footnote_manager panel over
        // the labelled demo model.
        app.mode = AppMode::Writer;
        app.begin_footnote_manager();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("doc-properties") {
        // Screenshot QA (Leap-44): doc_properties panel over
        // the labelled demo model.
        app.mode = AppMode::Writer;
        app.begin_doc_properties();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("dv-manager") {
        // Screenshot QA (Leap-45): dv_manager panel over the
        // labelled demo model.
        app.mode = AppMode::Sheets;
        app.begin_dv_manager();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("data-connections") {
        // Screenshot QA (Leap-45): data_connections panel over the
        // labelled demo model.
        app.mode = AppMode::Sheets;
        app.begin_data_connections();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("presenter-view") {
        // Screenshot QA (Leap-45): presenter_view panel over the
        // labelled demo model.
        app.mode = AppMode::Slides;
        app.begin_presenter_view();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("master-document") {
        // Screenshot QA (Leap-46): master_document panel over the
        // labelled demo model.
        app.mode = AppMode::Writer;
        app.begin_master_document();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("custom-shows") {
        // Screenshot QA (Leap-46): custom_shows panel over the
        // labelled demo model.
        app.mode = AppMode::Slides;
        app.begin_custom_shows();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("sparklines") {
        // Screenshot QA (Leap-46): sparklines panel over the
        // labelled demo model.
        app.mode = AppMode::Sheets;
        app.begin_sparklines();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("solver") {
        app.mode = AppMode::Sheets;
        app.begin_solver();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("text-boxes") {
        app.mode = AppMode::Writer;
        app.begin_text_boxes();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("equations") {
        app.mode = AppMode::Writer;
        app.begin_equations();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("array-formulas") {
        app.mode = AppMode::Sheets;
        app.begin_array_formulas();
    }
    if std::env::var("CRABBY_OFFICE_QA").as_deref() == Ok("unsaved") {
        app.type_text(" (edited)");
        app.activate("act:new");
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = crabby_suite_ui::encode_png_argb(fb.pixels(), w, h);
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
        title: "Crabby Office".into(),
        width: 1280,
        height: 820,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-office: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    let mut shown_title = String::new();
    loop {
        match window.next_event(Duration::from_millis(120)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                if modifiers.shift {
                    app.click_extend(Point::new(x as f32, y as f32));
                } else {
                    app.click(Point::new(x as f32, y as f32));
                }
                dirty = true;
            }
            Some(Event::Text(s)) => {
                app.type_text(&s);
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let primary = modifiers.primary();
                match key {
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'o') => {
                        app.activate("act:open")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'n') => {
                        app.activate("act:new")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'f') => {
                        app.activate("act:find")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'h') => {
                        app.activate("act:replace")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'l') => {
                        app.activate("act:lint")
                    }
                    PKey::F(5) => app.activate("act:present"),
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'b') => {
                        app.activate("act:bold")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'i') => {
                        app.activate("act:italic")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'u') => {
                        app.activate("act:underline")
                    }
                    PKey::Escape => {
                        if app.kb_focus && !app.presenting {
                            app.clear_kb_focus();
                        } else {
                            app.escape();
                        }
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'z') && modifiers.shift => {
                        app.activate("act:redo")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'z') => {
                        app.activate("act:undo")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'y') => {
                        app.activate("act:redo")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'c') => {
                        app.activate("act:copy-cells")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'v') => {
                        app.activate("act:paste-cells")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'d') => {
                        app.activate("act:fill-down")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'r') => {
                        app.activate("act:fill-right")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'s') => app.save_to_disk(),
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'e') => {
                        app.export_to_disk()
                    }
                    PKey::PageDown if primary => app.activate("act:sheet-next"),
                    PKey::PageUp if primary => app.activate("act:sheet-prev"),
                    PKey::Enter => {
                        if !app.a11y_activate_focused() {
                            app.enter();
                        }
                    }
                    PKey::Space if app.kb_focus => {
                        app.a11y_activate_focused();
                    }
                    PKey::Backspace => app.backspace(),
                    PKey::Delete => app.delete_key(),
                    PKey::Home => app.home_end(false),
                    PKey::End => app.home_end(true),
                    PKey::PageDown => app.move_selection(0, 1),
                    PKey::PageUp => app.move_selection(0, -1),
                    PKey::Tab if primary => {
                        app.mode = match app.mode {
                            AppMode::Writer => AppMode::Sheets,
                            AppMode::Sheets => AppMode::Slides,
                            AppMode::Slides => AppMode::Writer,
                        };
                        app.presenting = false;
                        app.status =
                            format!("{} — Ctrl+Tab cycles the three apps.", app.mode.name());
                    }
                    PKey::Tab => {
                        app.a11y_tab(modifiers.shift);
                    }
                    PKey::Left if modifiers.shift => app.extend_selection(-1, 0),
                    PKey::Left => app.move_selection(-1, 0),
                    PKey::Right if modifiers.shift => app.extend_selection(1, 0),
                    PKey::Right => app.move_selection(1, 0),
                    PKey::Up if modifiers.shift => app.extend_selection(0, -1),
                    PKey::Up => app.move_selection(0, -1),
                    PKey::Down if modifiers.shift => app.extend_selection(0, 1),
                    PKey::Down => app.move_selection(0, 1),
                    _ => {}
                }
                dirty = true;
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
        }
        if dirty {
            let title = app.title();
            if title != shown_title {
                window.set_title(&title);
                shown_title = title;
            }
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn positional_file_is_open_target() {
        // How packaging/linux/suite/crabby-office.desktop (%F)
        // and file-manager "Open with" launch the app.
        let a = parse_argv(argv(&["/home/user/report.docx"])).unwrap();
        assert_eq!(a.open.as_deref(), Some("/home/user/report.docx"));
        assert!(a.extra_files.is_empty());
        let a = parse_argv(argv(&["one.odt", "two.docx"])).unwrap();
        assert_eq!(a.open.as_deref(), Some("one.odt"));
        assert_eq!(a.extra_files, ["two.docx"]);
    }

    #[test]
    fn flag_equals_and_unknown_flag() {
        let a = parse_argv(argv(&["--open=book.xlsx", "--theme=dark"])).unwrap();
        assert_eq!(a.open.as_deref(), Some("book.xlsx"));
        assert_eq!(a.theme, Some(ThemeKind::Dark));
        assert!(parse_argv(argv(&["--bogus"])).is_err());
        assert!(parse_argv(argv(&["--open"])).is_err());
    }

    #[test]
    fn version_flag() {
        assert!(parse_argv(argv(&["--version"])).unwrap().version);
        let a = parse_argv(argv(&["--lint", "report.docx", "--lint-limit", "5"])).unwrap();
        assert_eq!(a.lint.as_deref(), Some("report.docx"));
        assert_eq!(a.lint_limit, Some(5));
        assert!(parse_argv(argv(&["--lint"])).is_err());
        assert!(parse_argv(argv(&["--lint-limit", "many"])).is_err());
        assert!(parse_argv(argv(&["--lint-limit", "5"])).is_err());
        assert!(parse_argv(argv(&["--lint-policy", "p.txt"])).is_err());
        assert_eq!(term_safe("a\u{1b}[31mred\nnext"), "a?[31mred?next");
        assert!(parse_argv(argv(&["-V"])).unwrap().version);
        assert!(!parse_argv(argv(&[])).unwrap().version);
    }
}
