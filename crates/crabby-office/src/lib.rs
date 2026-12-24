//! Crabby Office: Writer (rich text), Sheets (formulas) and
//! Slides (presentations) in one suite crate on the Crabby UI
//! engine (foundation/platform/render/text/ui/crabby-suite-ui
//! plus crabby-core's ZIP reader, path crates only; no new
//! external dependencies, no C, no frameworks, no webview, no
//! telemetry, no emojis).
//!
//! The three models are real, tested data structures, not
//! screenshots with strings behind them:
//! * [`writer`] — paragraphs of styled runs, paragraph styles,
//!   alignment, bullet/numbered lists, tables, find/replace,
//!   undo/redo, plain-text + Markdown-subset + own-format IO.
//! * [`sheet`] — sparse cells, a formula lexer/parser/evaluator
//!   (refs, ranges, operators, common functions), cycle
//!   detection, number formats, CSV + own-format IO.
//! * [`slides`] — slides of ordered shapes (text, geometry,
//!   bar charts), layouts, speaker notes, z-order, own-format
//!   IO and outline export.
//!
//! [`ui`] renders all three with ribbon chrome, ruler/grid/
//! thumbnails and Light/Dark/Glass themes; `main.rs` is the
//! interactive window plus a headless `--render` screenshot mode.
//!
//! [`import`] is read-only OOXML/ODF import (.docx/.xlsx/.pptx
//! and .odt/.ods/.odp) into the three models, with unsupported
//! features reported as warnings rather than faked. [`export`]
//! writes Writer documents as `.docx` or `.odt`, Sheets
//! workbooks as `.xlsx` or `.ods` and Slides decks as
//! `.pptx` or `.odp`; saving still uses the Crabby own
//! formats.
//!
//! [`agent`] is the deny-by-default typed action facade over
//! the three models (read-only until the host grants write;
//! no file/network action; audited). [`i18n`] is the chrome
//! message catalog (en/es/de/fr, English fallback).
//!
//! Honest limits live in `GAPS.md` in this crate.

pub mod agent;
pub mod array_formulas;
pub mod autocorrect;
pub mod bibliography;
pub mod bond_funcs;
pub mod cf_manager;
pub mod chart;
pub mod compare;
pub mod complex_funcs;
pub mod consolidation;
pub mod convert_funcs;
pub mod cross_refs;
pub mod custom_shows;
pub mod data_connections;
pub mod defined_names;
pub mod dist_funcs;
pub mod doc_properties;
pub mod dv_manager;
pub mod eng_funcs;
pub mod equations;
pub mod export;
pub mod external_links;
pub mod figures_index;
pub mod footnote_manager;
pub mod groupby;
pub mod handouts;
pub mod history;
pub mod i18n;
pub mod import;
pub mod inspector;
pub mod lint;
pub mod mail_merge;
pub mod master_document;
pub mod math_funcs;
pub mod pdf_options;
pub mod pivot;
pub mod presenter_view;
pub mod print;
pub mod print_titles;
pub mod readability;
pub mod regex_funcs;
pub mod regress;
#[cfg(test)]
mod roundtrip;
pub mod sheet;
pub mod slide_animation;
pub mod slide_master;
pub mod slide_transitions;
pub mod slides;
pub mod solver;
pub mod sparklines;
pub mod spill;
pub mod subtotals;
pub mod text_info_funcs;
pub mod text_boxes;
pub mod theme_variants;
pub mod tracked_changes;
pub mod ui;
pub mod what_if;
pub mod writer;
pub mod writer_sections;

pub use agent::{Capability, OfficeAction, OfficeAgent, OfficeModels};
pub use chart::{
    analyse_chart, series_from_sheet, ChartPoint, ChartReport, ChartSpec, ErrorKind, LabelKind,
    TrendKind, MAX_CHART_POINTS, MAX_FORECAST, MAX_LABEL_CHARS,
};
pub use compare::{
    compare_documents, plan_merge, ChangeKind, CompareReport, CompareRow, MergePlan, MergePolicy,
    MergeRow, MergeRowKind, WordSpan, MAX_COMPARE_BLOCKS, MAX_COMPARE_CHARS,
};
pub use export::{export_docx, export_odp, export_ods, export_odt, export_pptx, export_xlsx};
pub use history::{
    decode_entries, encode_entries, plan_history, recovery_candidate, restore_point, DocKind,
    HistoryAction, HistoryDecision, HistoryEntry, HistoryKeepReason, HistoryOrigin, HistoryPlan,
    HistoryPolicy, RecoveryCandidate, RestorePoint, MAX_HISTORY_ENTRIES, MAX_HISTORY_TEXT_BYTES,
};
pub use i18n::Locale;
pub use import::{import_office, import_path, ImportKind, ImportReport, ImportedOffice};
pub use lint::{
    lint_all, lint_deck, lint_sheets, lint_writer, LintFinding, LintKind, LintPolicy, LintReport,
    LintSeverity, MAX_LINT_BLOCKS, MAX_LINT_CHARS, MAX_LINT_FINDINGS, MAX_LINT_POLICY_TEXT_BYTES,
};
pub use mail_merge::{
    load_merge_jobs, merge_jobs_path, plan_merge as plan_mail_merge, preview_record,
    save_merge_jobs, template_fields, FieldMapping, MailMergePlan, MergeJob, MergeJobs,
    MergeSource,
};
pub use pivot::{
    build_pivot, parse_pivot_spec, pivot_from_sheet, sheet_headers, write_pivot_to_sheet,
    CalculatedField, DateGroup, PivotAgg, PivotCell, PivotError, PivotRow, PivotSort, PivotSpec,
    PivotTable, BLANK_LABEL, MAX_CALC_FORMULA_CHARS, MAX_CALC_NODES, MAX_PIVOT_COLS,
    MAX_PIVOT_GROUPS, MAX_PIVOT_ROWS, OTHER_LABEL,
};
pub use sheet::{
    recalc_workbook, unix_to_excel_serial, valid_defined_name, AutoFilter, CellAddr, CellFormat,
    CellValue, CfKind, CfOp, CfRule, CfStyle, CfTextOp, ColumnFilter, CustomCriterion,
    DvErrorStyle, DvKind, DvRule, DvViolation, DynamicFilter, DynamicFilterKind, FilterOp,
    LinkedSheet, NamedRange, ReanchorReport, Sheet, SheetClipboard, SpillInfo, WorkbookRecalc,
    MAX_CF_RANGE_CELLS, MAX_CF_RULES, MAX_DV_LIST_ITEMS, MAX_DV_RULES,
};
pub use slides::{Deck, Shape, ShapeKind, Slide, SlideTiming};
pub use spill::{is_spill_function, ArrayGrid, MAX_SPILL_CELLS};
pub use tracked_changes::{
    load_tracked, save_tracked, tracked_path, ChangeState, TrackedChange, TrackedChanges,
    TrackedKind,
};
pub use writer::{
    model_text_width_pt, Block, Document, DocumentStats, FieldKind, PageGeometry, PageSpan,
    Pagination, Paragraph, Run, Table,
};

/// Escape a field for the line-oriented own formats
/// (`\` -> `\\`, newline -> `\n`, tab -> `\t`, `|` -> `\|`).
pub(crate) fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '|' => out.push_str("\\|"),
            _ => out.push(c),
        }
    }
    out
}

/// Inverse of [`esc`]; unknown escapes keep the escaped char.
pub(crate) fn unesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Split on unescaped `|` (own-format field separator).
pub(crate) fn split_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            // Keep the escape pair for `unesc` to resolve.
            cur.push(c);
            if let Some(n) = chars.next() {
                cur.push(n);
            }
        } else if c == '|' {
            fields.push(unesc(&cur));
            cur = String::new();
        } else {
            cur.push(c);
        }
    }
    fields.push(unesc(&cur));
    fields
}

/// Strict own-format record grammar helpers (chief lane 4).
/// The lenient [`split_fields`]/[`unesc`] pair is shared by many
/// small sidecar formats, but the primary document formats
/// (`CRABDOC 1`, `CRABDECK 1`) must fail closed: a present but
/// malformed record is refused by name instead of being
/// defaulted, dropped, or spliced into a different document
/// than the file spells. These helpers accept exactly what the
/// writers emit (plus the documented older table record).

/// A raw record line is well-formed only if every escape is one
/// [`esc`] can emit (`\\`, `\n`, `\r`, `\t`, `\|`) and no raw
/// control character appears (the writer escapes them all, so a
/// raw one is never canonical).
pub(crate) fn own_line_ok(line: &str) -> bool {
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\' | 'n' | 'r' | 't' | '|') => {}
                _ => return false,
            }
        } else if c.is_control() {
            return false;
        }
    }
    true
}

/// Boolean field: exactly `0` or `1`, as the writers emit.
pub(crate) fn own_flag(s: &str) -> Option<bool> {
    match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Canonical unsigned count: decimal digits, no sign, no
/// leading zero unless the value is exactly `0`, at most `max`.
pub(crate) fn own_count(s: &str, max: usize) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<usize>().ok().filter(|v| *v <= max)
}

/// Plain finite decimal: optional `-`, integer part with no
/// leading zero unless exactly `0`, optional fraction with at
/// least one digit. This is the only shape the writers emit
/// (`{:.0}`/`{:.1}`/`{}` of a finite value); `NaN`, `inf`,
/// exponents, grouping commas, `+` signs and bare `.5`/`5.`
/// are refused rather than reinterpreted. Range-checked
/// against `min..=max` (callers pass the model's real bounds).
pub(crate) fn own_decimal(s: &str, min: f64, max: f64) -> Option<f64> {
    let body = s.strip_prefix('-').unwrap_or(s);
    let (int, frac) = match body.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (body, None),
    };
    if int.is_empty()
        || !int.bytes().all(|b| b.is_ascii_digit())
        || (int.len() > 1 && int.starts_with('0'))
        || frac.is_some_and(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    s.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= min && *v <= max)
}

/// Colour field: empty means none; otherwise exactly six hex
/// digits (`RRGGBB`), never a wider value silently truncated
/// or reinterpreted.
pub(crate) fn own_color(s: &str) -> Option<Option<u32>> {
    if s.is_empty() {
        return Some(None);
    }
    if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok().map(Some)
}

/// FNV-1a 64 over the sealed prefix. This is a truncation /
/// corruption detector for the own formats, not a security
/// MAC: it makes a cut or mutated v2 file fail explicitly
/// instead of loading as a shorter, different document.
pub(crate) fn own_checksum(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Append the v2 terminator record `end|<lines>|<checksum>`
/// sealing everything written so far. Writers emit v2;
/// readers still accept unsealed v1 files (which cannot be
/// truncation-checked, by construction of the old format).
pub(crate) fn own_seal(mut out: String) -> String {
    debug_assert!(out.ends_with('\n'));
    let lines = out.lines().count();
    let sum = own_checksum(out.as_bytes());
    out.push_str(&format!("end|{lines}|{sum:016x}\n"));
    out
}

/// Validate the header/seal of an own-format text. Returns
/// the record text to parse (the sealed prefix for v2, the
/// whole text for legacy v1) and whether it was sealed.
/// A v2 text must end with exactly one canonical `end`
/// record whose line count and checksum match the prefix;
/// any truncation or mutation of a v2 file is refused here
/// before a single record is interpreted.
pub(crate) fn own_unseal<'a>(
    s: &'a str,
    v1_header: &str,
    v2_header: &str,
) -> Result<(&'a str, bool), String> {
    let first = s.lines().next().unwrap_or("");
    if first == v1_header {
        return Ok((s, false));
    }
    if first != v2_header {
        return Err(format!("not a {v2_header} file"));
    }
    let bad = |what: &str| format!("malformed {v2_header} file: {what}");
    if !s.ends_with('\n') || s.contains('\r') {
        return Err(bad("sealed file must end with a newline record"));
    }
    let body = &s[..s.len() - 1];
    let (prefix, end_line) = match body.rfind('\n') {
        Some(i) => (&s[..i + 1], &body[i + 1..]),
        None => return Err(bad("missing end record")),
    };
    let fields: Vec<&str> = end_line.split('|').collect();
    if fields.len() != 3 || fields[0] != "end" {
        return Err(bad("missing or malformed end record"));
    }
    let lines = own_count(fields[1], usize::MAX)
        .ok_or_else(|| bad("end record line count not canonical"))?;
    if lines != prefix.lines().count() {
        return Err(bad(
            "end record line count mismatch (truncated or extended file)",
        ));
    }
    let sum = fields[2];
    if sum.len() != 16
        || !sum
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || u64::from_str_radix(sum, 16).ok() != Some(own_checksum(prefix.as_bytes()))
    {
        return Err(bad(
            "end record checksum mismatch (corrupt or mutated file)",
        ));
    }
    Ok((prefix, true))
}
