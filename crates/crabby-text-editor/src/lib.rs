//! Crabby Text Editor core: documents, tabs, editing, syntax
//! highlighting and find/replace.
//!
//! This crate is the standalone Phase-3 suite editor. It runs on the
//! Crabby UI engine (own platform/render/text/theme crates, no
//! frameworks, no webview) and this library half is pure logic with
//! no GUI dependencies, so every editing behaviour is unit-tested
//! headlessly. The binary in `main.rs` is only presentation + input.
//!
//! Model notes:
//! - A document is one `String`; cursor/anchor are byte offsets that
//!   always sit on char boundaries. That is plenty for the file sizes
//!   a Notepad-class editor opens, and keeps undo snapshots trivial.
//! - Undo snapshots are `(text, cursor, anchor)` taken *before* a
//!   mutation, capped at 200. Consecutive typed characters coalesce
//!   into one undo step (a newline or a jump breaks the run).
//! - Highlighting is a small hand-written tokenizer per language
//!   family (keywords, strings, comments incl. multi-line block
//!   comments, numbers, types, call sites). It is deliberately not a
//!   parser: fast, predictable, and honest about being lexical.

pub mod a11y;
pub mod agent;
pub mod analysis;
pub mod annotations;
pub mod autopair;
pub mod bidi;
pub mod brackets;
pub mod breadcrumbs;
pub mod colors;
pub mod column;
pub mod completion;
pub mod concordance;
pub mod conflicts;
pub mod crdt;
pub mod diff;
pub mod editorconfig;
pub mod emmet;
pub mod encoding;
pub mod encoding_audit;
pub mod folding;
pub mod fuzzy;
pub mod grammar;
pub mod grapheme;
pub mod guides;
pub mod heading_ops;
pub mod histogram;
pub mod keymap;
pub mod largefile;
pub mod leap15;
pub mod leap16;
pub mod leap17;
pub mod leap18;
pub mod leap19;
pub mod leap20;
pub mod leap21;
pub mod leap22;
pub mod leap22_models;
pub mod leap22_strings;
pub mod leap23;
pub mod leap23_grammar;
pub mod leap23_schema;
pub mod links;
pub mod lsp;
pub mod macros;
pub mod marks;
pub mod merge3;
pub mod multi_plan;
pub mod multicursor;
pub mod ot;
pub mod outline;
pub mod patch;
pub mod patience;
pub mod phonetic;
pub mod piecetable;
#[cfg(test)]
mod proof15;
#[cfg(test)]
mod proof16;
#[cfg(test)]
mod proof17;
#[cfg(test)]
mod proof18;
#[cfg(test)]
mod proof19;
#[cfg(test)]
mod proof20;
#[cfg(test)]
mod proof21;
#[cfg(test)]
mod proof22;
#[cfg(test)]
mod proof23;
#[cfg(test)]
mod proof24;
#[cfg(test)]
mod proof25;
pub mod prose;
pub mod quickfix;
pub mod references;
pub mod regex_nfa;
pub mod rope;
pub mod save;
pub mod semantic_tokens;
pub mod session;
pub mod snippet_regex;
pub mod snippets;
pub mod sorting;
pub mod spell;
pub mod strings;
pub mod structured;
pub mod syntax_tree;
pub mod table;
pub mod table_ops;
pub mod textobjects;
pub mod transforms;
pub mod tsquery;
pub mod undo_tree;
pub mod unicode_audit;
pub mod workspace;
pub mod wrap;

pub use agent::{
    ActionInfo as AgentActionInfo, AgentApi, AgentPermissions, AuditEntry as AgentAuditEntry,
    Health as AgentHealth, SearchMatch as AgentSearchMatch, TabSummary,
};
pub use analysis::{
    align_columns_text, align_on_text, analyze_text, bracket_depth_at, bracket_report,
    convert_line_endings, count_syllables, enclosing_bracket_pair, hygiene_report, rewrap_text,
    BracketReport, DocumentStats, HygieneReport, ReplacePreview, ReplacePreviewEntry,
};
pub use breadcrumbs::{
    breadcrumb_trail, children_of, next_sibling, prev_sibling, siblings_of, sticky_budget,
    sticky_lines, symbol_range, trail_label, Crumb, StickyLine,
};
pub use column::{char_width, BlockRect, ColumnSelection};
pub use conflicts::{
    conflict_at_line, conflict_report, next_conflict_line, resolve_all_conflicts, resolve_conflict,
    Conflict, ConflictReport, ConflictStyle, MalformedMarker, Resolution,
};
pub use diff::{diff_texts, word_diff_spans, Diff, DiffOp, DiffStats, Hunk, WordSpan};
pub use editorconfig::{
    apply_editorconfig, glob_match as editorconfig_glob_match, long_lines, parse_editorconfig,
    resolve_editorconfig, EcIndentStyle, EditorConfig, EditorConfigSection, ResolvedSettings,
};
pub use encoding::{Decoded, Encoding, LineEnding};
pub use encoding_audit::{
    audit_bytes, audit_single_byte, audit_text, audit_utf8, census_line_endings,
    check_representable, cp1252_byte_to_char, cp1252_char_to_byte, detect_bom, latin1_byte_to_char,
    plan_utf16, BomKind, EncodingAudit, Endian, LikelyEncoding, LineEndingCensus, LineEndingPlan,
    Representability, SingleByte, SingleByteAudit, TextEncodingAudit, Utf16Plan, Utf8Audit,
};
pub use folding::{
    compute_folds, fold_path_at, fold_report, next_fold_start, prev_fold_start, FoldKind,
    FoldRange, FoldReport, FoldState,
};
pub use fuzzy::{fuzzy_match, fuzzy_rank, FuzzyMatch};
pub use guides::{
    bracket_pairs, indent_guides, whitespace_marks, BracketKind, BracketMark, LineGuides, MarkKind,
    WhitespaceMark, WhitespaceMode,
};
pub use largefile::{index_stats, IndexStats, LargeFilePolicy, LineIndex, LineIndexBuilder};
pub use leap15::{
    align_columns_width, base64_decode, base64_encode, canonically_equivalent, combining_class,
    compatibly_equivalent, count_words_uax29, deletion_variants, display_char_width, expand_tabs,
    hex_decode, hex_encode, idna_decode_domain, idna_decode_label, idna_encode_domain,
    idna_encode_label, is_normalized, multi_search, next_word_boundary, normalization_report,
    normalize, pad_to_width, percent_decode, percent_decode_form, percent_decode_utf8,
    percent_encode, prev_word_boundary, punycode_decode, punycode_encode, segment_words,
    string_width, to_nfc, to_nfd, to_nfkc, to_nfkd, truncate_to_width, width_report,
    width_with_tabs, word_at, word_boundaries, word_class, word_segment_report, AcMatch, AcOptions,
    AcReplace, AcReport, AhoCorasick, Align, AmbiguousWidth, BkTree, DeleteIndex, IndexBuildStats,
    IndexHit, IndexReport, NormForm, NormalizationReport, PercentSet, SegmentKind, WidthReport,
    WordClass, WordSegReport, WordSegment,
};
pub use leap16::{
    code_metrics, compare_selectors, cron_time, cron_timestamp, find_clones, max_satisfying,
    parse_cron, parse_gitignore, parse_range, parse_version, selector_report, sort_selectors,
    sort_versions, specificity, specificity_list, BumpKind, CloneGroup, CloneOccurrence,
    CloneOptions, CloneReport, CmpOp, CodeMetrics, Comparator, CronExpr, CronTime, FunctionMetric,
    Halstead, IgnoreAudit, IgnoreDecision, IgnoreRule, IgnoreSet, PreId, SelectorPart,
    SelectorPartKind, SelectorReport, Specificity, Version, VersionRange,
};
pub use lsp::{
    CodeAction as LspCodeAction, CodeActions as LspCodeActions,
    CompletionItem as LspCompletionItem, Diagnostic as LspDiagnostic,
    FormattingOptions as LspFormattingOptions, Hover as LspHover, Location as LspLocation,
    LspClient, LspCommand, LspEvent, Position as LspPosition, PrepareRename as LspPrepareRename,
    Range as LspRange, Severity as LspSeverity, TextEdit as LspTextEdit,
    WorkspaceEdit as LspWorkspaceEdit,
};
pub use marks::{Bookmark, Bookmarks, JumpHistory, JumpLocation};
pub use multicursor::{MultiCursor, Selection};
pub use outline::{MinimapKind, MinimapRow, OutlineItem, SymbolKind};
pub use patch::{
    apply_patch, is_safe_relative_path, parse_patch, ApplyOptions, ApplyOutcome, FilePatch, Patch,
    PatchHunk, PatchLine, PatchLineKind, PatchStats,
};
pub use piecetable::{PieceTable, TableStats, UndoNodeInfo, UndoTree};
pub use prose::{
    apply_style_fixes, lint_style, raggedness, reflow_text, split_sentences, wrap_balanced,
    wrap_greedy, wrap_words, StyleFinding, StyleOptions, StyleReport, StyleRule, WrapMode,
    WrapOutcome,
};
pub use snippets::{Snippet, TabStop, TabStopSession};
pub use sorting::{compare_lines, natural_cmp, SortMode};
pub use spell::{
    check_text, find_repeated_words, Dictionary, Misspelling, RepeatedWord, RepeatedWordReport,
    SpellReport, UserDictionary, WordlistReport,
};
pub use structured::{
    audit_yaml, check_structured, check_xml, format_json, minify_json, parse_json,
    sniff_structured, validate_json, DiagKind, Diagnostic, JsonValue,
    Severity as StructuredSeverity, StructuredKind, StructuredReport, StructuredStats,
};
pub use table::{
    detect_delimiter, parse_cell_number, parse_table, Alignment, ColumnStats, Table, TableDiagKind,
    TableDiagnostic, TableReport,
};
pub use unicode_audit::{
    are_confusable, audit_unicode, is_display_hostile, is_invisible_format, is_noncharacter,
    skeleton as confusable_skeleton, strip_dangerous, Finding, FindingKind, Severity, UnicodeAudit,
};

pub use grammar::{
    check_grammar, GrammarFinding, GrammarOptions, GrammarReport, GrammarRule, GrammarSeverity,
};
pub use heading_ops::{
    extract_section, generate_toc, heading_diagnostics, heading_report, heading_tree, move_section,
    parse_headings, renumber_headings, section_range, shift_section_level, slugify,
    strip_heading_numbering, update_toc, Heading, HeadingDiagKind, HeadingDiagnostic, HeadingNode,
    HeadingReport, MoveDirection, TocOptions,
};
pub use keymap::{
    analyze_bindings, default_bindings, parse_bindings, parse_sequence, parse_stroke, plan_emacs,
    plan_keymap, plan_vim, Binding, BindingReport, InsertAt, Key, KeySequence, KeyStroke,
    KeymapPlan, KeymapProfile, Motion, Operator, PlannedAction, Target, VimMode,
};
pub use macros::{
    apply_events, expand_macro, valid_macro_name, ApplyOutcome as MacroApplyOutcome, KillDirection,
    KillRing, LastChange, Macro, MacroEvent, MacroLibrary, MacroMove, MacroRecorder, PlaybackPlan,
    Registers,
};
pub use merge3::{
    merge3, Favor, MergeConflict, MergeOptions, MergeOutcome, MergeReport, MergeStats,
};
pub use multi_plan::{
    alpha_label, apply_plan, map_offset, plan_align_carets, plan_case, plan_increment,
    plan_surround, plan_template, roman_label, transform_case, validate_plan,
    CaseTransform as PlanCaseTransform, EditPlan, PlanEdit, PlanError, TemplateOptions,
};
pub use table_ops::{
    cell_ref_name, computed_column, delete_column, delete_row, eval_formula, fill_series,
    filter_rows, format_number, group_by, infer_cell_type, infer_schema, insert_column, insert_row,
    interpolate_missing, join as join_tables, move_column, move_row, parse_cell_ref, pivot,
    rectangular, set_cell, validate_table, Agg, CellType, ColumnSchema, Filter, FilterOp, JoinKind,
    TableIssue,
};

pub use autopair::{
    apply_plan as apply_typing_plan, closing_for, is_bracket_open, is_quote, opening_for,
    plan_backspace, plan_enter, plan_remove_surround, plan_typing, PlanKind, TypingPlan,
};
pub use emmet::{expand as expand_emmet, is_void as is_void_element, EmmetError, Expansion};
pub use quickfix::{
    parse_output as parse_quickfix_output, ParseReport as QuickfixParseReport, QuickfixCounts,
    QuickfixItem, QuickfixList, Severity as QuickfixSeverity,
};
pub use references::{
    find_references, identifier_at, is_valid_identifier, next_reference, prev_reference,
    rename_preview, Reference, ReferenceKind, ReferenceReport, RenameError, RenamePreview,
};
pub use textobjects::{
    expand_selection, text_object, Scope as TextObjectScope, SelectionHistory, TextObjectKind,
};

pub use a11y::{
    announce_caret, announce_diagnostics, announce_selection, audit_accessibility, reading_order,
    spell_number, verbalize, A11yIssue, A11yIssueKind, A11yReport, AnnounceOptions,
    AnnounceSeverity, BlockKind, DiagnosticToAnnounce, ReadingBlock, Verbosity,
};
pub use annotations::{
    annotation_summary, render_triage, scan_annotations, Annotation, AnnotationOptions,
    AnnotationReport, AnnotationStats, Date as AnnotationDate, MarkerKind,
};
pub use colors::{
    color_summary, contrast_verdict, convert_literals, exact_name, named_color, nearest_named,
    palette, parse_color, scan_colors, ColorLiteral, ColorScan, ColorScanOptions, ContrastVerdict,
    Notation as ColorNotation, Rgba,
};
pub use concordance::{
    collocates, concordance_summary, dispersion, is_stopword, keyness, kwic, ngrams, tokenize,
    word_frequencies, ConcordanceOptions, FrequencyReport, Keyness, Kwic, Ngram, Token,
    TokenStream, WordFreq,
};
pub use links::{
    audit_links, classify_target, host_counts, host_of, link_summary, looks_like_email,
    normalize_label, valid_percent_escapes, Link, LinkDefinition, LinkDiagKind, LinkDiagnostic,
    LinkKind, LinkReport, LinkStats, TargetKind,
};

pub use bidi::{
    bidi_class, bidi_report, mirrored as bidi_mirrored, paragraph_direction,
    resolve_levels as bidi_resolve_levels, visual_order as bidi_visual_order,
    visual_string as bidi_visual_string, BaseDirection, BidiClass, BidiReport, VisualChar,
};
pub use brackets::{
    apply_repair, depth_histogram, depth_profile, diagnose as diagnose_brackets, enclosing_chain,
    pair_at, repair as repair_brackets, repair_plan, BracketChar, BracketDiagnosis, BracketIssue,
    DiagnoseOptions, EnclosingPair, IssueKind, RepairEdit, RepairPlan, RepairStrategy,
};
pub use completion::{
    apply_completion, complete as complete_at, completion_report, harvest as harvest_identifiers,
    score_match as completion_score, signature_help_at, word_prefix_at, Candidate, CandidateKind,
    CompletionItem, CompletionReport, Param as SignatureParam, Signature, SignatureHelp,
};
pub use crdt::{
    from_text as crdt_from_text, Crdt, CrdtStats, Id as CrdtId, Integrated as CrdtIntegrated,
    Op as CrdtOp,
};
pub use histogram::{
    detect_moves, histogram_diff as histogram_line_diff, histogram_report, refine_pair,
    similarity as diff_similarity, HOp, HistogramDiff, HistogramStats, MovedBlock, RefinedSpan,
    TokenKind as RefineTokenKind,
};
pub use ot::{
    map_position as ot_map_position, rebase as ot_rebase, transform as ot_transform,
    Component as OtComponent, OpBuilder, OpStats, Operation as OtOperation,
};
pub use patience::{
    apply_ops as apply_diff_ops, char_diff, choose_algorithm, compare_algorithms, histogram_diff,
    lcs_diff, patience_diff, similarity_percent, COp, CharDiff, DiffAlgorithm, PDiff, PDiffStats,
    POp,
};
pub use phonetic::{
    affix_variants, edit_distance, keyboard_distance, metaphone_lite, nysiis_lite,
    phonetic_profile, rank_suggestions, soundex, stem_lite, strip_affixes, Suggestion,
};
pub use regex_nfa::{
    search_report as regex_search_report, Match as RegexMatch, Regex, RegexReport,
};
pub use rope::{chunk_plan, recommend_core, CoreChoice, Rope, RopeStats};
pub use semantic_tokens::{
    classify as classify_semantic_tokens, decode as decode_semantic_tokens,
    diff_tokens as diff_semantic_tokens, encode as encode_semantic_tokens,
    legend_json as semantic_token_legend_json, report as semantic_token_report, SemanticToken,
    TokenDiff as SemanticTokenDiff, TokenReport as SemanticTokenReport,
};
pub use syntax_tree::{
    node_text as syntax_node_text, parse as parse_syntax_tree, Edit as SyntaxEdit,
    Node as SyntaxNode, NodeKind as SyntaxNodeKind, ReuseStats as SyntaxReuseStats,
    Tree as SyntaxTree, TreeStats as SyntaxTreeStats,
};
pub use tsquery::{
    parse_query, query_report as ts_query_report, run_query, Capture as QueryCapture,
    Predicate as QueryPredicate, Query as TsQuery, QueryError, QueryMatch, QueryReport,
};
pub use undo_tree::{
    diff_delta as undo_diff_delta, HistoryNode, HistoryStats, NodeId as HistoryNodeId,
    UndoTree as BranchingUndoTree,
};
pub use workspace::{
    estimate_restore_cost, eviction_plan, group_tabs, normalize_path, plan_restore, DesiredTab,
    DiskFact, RememberedEntry, RestoreAction, RestoreCost, RestoreOptions, RestorePlan,
};

use std::path::{Path, PathBuf};

/// Cap on file size the editor will open/restore/reload.
/// The document model is one `String` with snapshot undo, so
/// an unbounded read of a hostile or accidental multi-GB
/// file would allocate (and then clone) without limit; over
/// the cap the open is refused whole, never truncated. The
/// agent facade keeps its own stricter cap.
pub const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Aggregate byte budget for retained undo snapshots (full
/// text clones). Past it the oldest snapshots drop, so a
/// large document keeps fewer undo steps instead of
/// retaining count-cap x document-size bytes.
pub const MAX_UNDO_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

/// Read a file with the [`MAX_FILE_BYTES`] cap enforced
/// *during* the read (`take(cap + 1)`), so a file that grows
/// between a metadata check and the read still cannot force
/// an unbounded allocation.
pub fn read_file_capped(path: &Path) -> Result<Vec<u8>, String> {
    read_file_capped_to(path, MAX_FILE_BYTES)
}

/// Capped regular-file read with a caller-chosen cap.
/// Non-regular files (FIFO, device, socket, directory) are
/// refused from metadata before opening, so a FIFO cannot
/// block the UI thread on open/read and `/dev/zero` cannot
/// burn a full cap of reads; the handle is re-checked after
/// open and the read itself is `take(cap + 1)` bounded, so a
/// file swapped or grown mid-read still cannot force an
/// unbounded allocation.
pub fn read_file_capped_to(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let meta =
        std::fs::metadata(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{} is not a regular file; not opened",
            path.display()
        ));
    }
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    match file.metadata() {
        Ok(handle_meta) if handle_meta.is_file() => {}
        _ => {
            return Err(format!(
                "{} is not a regular file; not opened",
                path.display()
            ))
        }
    }
    let mut bytes = Vec::new();
    file.by_ref()
        // Saturating: cap == u64::MAX must not overflow (debug
        // panic; release take(0) would report a false empty file).
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    if bytes.len() as u64 > cap {
        let limit = if cap >= 1024 * 1024 {
            format!("{} MiB", cap / (1024 * 1024))
        } else {
            format!("{cap} bytes")
        };
        return Err(format!(
            "{} is larger than the {limit} editor limit; not opened",
            path.display()
        ));
    }
    Ok(bytes)
}

// ------------------------------------------------------------------
// Language
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Language {
    Plain,
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Json,
    Toml,
    Markdown,
    Shell,
    C,
    Cpp,
    Go,
    Html,
    Css,
    Yaml,
}

impl Language {
    pub fn detect(path: Option<&Path>) -> Language {
        let Some(path) = path else {
            return Language::Plain;
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        match name.as_str() {
            "cargo.toml" | "cargo.lock" => return Language::Toml,
            "makefile" | "dockerfile" | ".bashrc" | ".zshrc" | ".profile" => {
                return Language::Shell
            }
            "readme" | "license" | "changelog" => return Language::Markdown,
            _ => {}
        }
        match path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .as_deref()
        {
            Some("rs") => Language::Rust,
            Some("py" | "pyw") => Language::Python,
            Some("js" | "mjs" | "cjs" | "jsx") => Language::JavaScript,
            Some("ts" | "tsx" | "mts") => Language::TypeScript,
            Some("json" | "jsonc") => Language::Json,
            Some("toml") => Language::Toml,
            Some("md" | "markdown") => Language::Markdown,
            Some("sh" | "bash" | "zsh" | "fish") => Language::Shell,
            Some("c" | "h") => Language::C,
            Some("cpp" | "cc" | "cxx" | "hpp" | "hh") => Language::Cpp,
            Some("go") => Language::Go,
            Some("html" | "htm" | "xml" | "svg") => Language::Html,
            Some("css" | "scss") => Language::Css,
            Some("yaml" | "yml") => Language::Yaml,
            Some("txt" | "text" | "log") => Language::Plain,
            _ => Language::Plain,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Language::Plain => "Plain Text",
            Language::Rust => "Rust",
            Language::Python => "Python",
            Language::JavaScript => "JavaScript",
            Language::TypeScript => "TypeScript",
            Language::Json => "JSON",
            Language::Toml => "TOML",
            Language::Markdown => "Markdown",
            Language::Shell => "Shell",
            Language::C => "C",
            Language::Cpp => "C++",
            Language::Go => "Go",
            Language::Html => "HTML",
            Language::Css => "CSS",
            Language::Yaml => "YAML",
        }
    }

    /// Line-comment prefix for toggle-comment, if the language has one.
    pub fn line_comment(self) -> Option<&'static str> {
        match self {
            Language::Rust
            | Language::JavaScript
            | Language::TypeScript
            | Language::C
            | Language::Cpp
            | Language::Go
            | Language::Css => Some("//"),
            Language::Python | Language::Shell | Language::Toml | Language::Yaml => Some("#"),
            _ => None,
        }
    }

    pub(crate) fn keywords(self) -> &'static [&'static str] {
        match self {
            Language::Rust => &[
                "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
                "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match",
                "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct",
                "super", "trait", "true", "type", "unsafe", "use", "where", "while",
            ],
            Language::Python => &[
                "and", "as", "assert", "async", "await", "break", "class", "continue", "def",
                "del", "elif", "else", "except", "False", "finally", "for", "from", "global", "if",
                "import", "in", "is", "lambda", "None", "nonlocal", "not", "or", "pass", "raise",
                "return", "True", "try", "while", "with", "yield",
            ],
            Language::JavaScript | Language::TypeScript => &[
                "async",
                "await",
                "break",
                "case",
                "catch",
                "class",
                "const",
                "continue",
                "default",
                "delete",
                "do",
                "else",
                "export",
                "extends",
                "false",
                "finally",
                "for",
                "from",
                "function",
                "if",
                "import",
                "in",
                "instanceof",
                "let",
                "new",
                "null",
                "of",
                "return",
                "static",
                "super",
                "switch",
                "this",
                "throw",
                "true",
                "try",
                "typeof",
                "undefined",
                "var",
                "void",
                "while",
                "yield",
                "interface",
                "type",
                "enum",
                "implements",
                "readonly",
                "private",
                "public",
            ],
            Language::C | Language::Cpp => &[
                "auto",
                "bool",
                "break",
                "case",
                "char",
                "class",
                "const",
                "constexpr",
                "continue",
                "default",
                "delete",
                "do",
                "double",
                "else",
                "enum",
                "explicit",
                "extern",
                "false",
                "float",
                "for",
                "friend",
                "goto",
                "if",
                "inline",
                "int",
                "long",
                "namespace",
                "new",
                "noexcept",
                "nullptr",
                "private",
                "protected",
                "public",
                "return",
                "short",
                "signed",
                "sizeof",
                "static",
                "struct",
                "switch",
                "template",
                "this",
                "throw",
                "true",
                "try",
                "typedef",
                "typename",
                "unsigned",
                "using",
                "virtual",
                "void",
                "volatile",
                "while",
            ],
            Language::Go => &[
                "break",
                "case",
                "chan",
                "const",
                "continue",
                "default",
                "defer",
                "else",
                "fallthrough",
                "for",
                "func",
                "go",
                "goto",
                "if",
                "import",
                "interface",
                "map",
                "package",
                "range",
                "return",
                "select",
                "struct",
                "switch",
                "type",
                "var",
                "true",
                "false",
                "nil",
            ],
            Language::Shell => &[
                "case", "do", "done", "echo", "elif", "else", "esac", "export", "fi", "for",
                "function", "if", "in", "local", "return", "set", "shift", "source", "then",
                "until", "while",
            ],
            Language::Toml | Language::Yaml => &["true", "false"],
            Language::Json => &["true", "false", "null"],
            Language::Css => &[
                "important",
                "media",
                "keyframes",
                "root",
                "hover",
                "focus",
                "active",
            ],
            _ => &[],
        }
    }

    fn hash_comments(self) -> bool {
        matches!(
            self,
            Language::Python | Language::Shell | Language::Toml | Language::Yaml
        )
    }

    fn slash_comments(self) -> bool {
        matches!(
            self,
            Language::Rust
                | Language::JavaScript
                | Language::TypeScript
                | Language::C
                | Language::Cpp
                | Language::Go
                | Language::Css
                | Language::Json
        )
    }
}

// ------------------------------------------------------------------
// Highlighting
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Plain,
    Keyword,
    String,
    Comment,
    Number,
    Type,
    Function,
    Property,
    Heading,
    Link,
    Punctuation,
}

/// One highlighted span inside a single line (byte offsets in the line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

/// Highlight every line of `text`. Returns one span list per line
/// (same count as `text.split('\n')`), spans sorted, non-overlapping,
/// covering only non-plain runs. Block comments carry across lines.
pub fn highlight(text: &str, lang: Language) -> Vec<Vec<Span>> {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in text.split('\n') {
        out.push(highlight_line(line, lang, &mut in_block));
    }
    out
}

fn highlight_line(line: &str, lang: Language, in_block: &mut bool) -> Vec<Span> {
    if lang == Language::Plain {
        return Vec::new();
    }
    if lang == Language::Markdown {
        return highlight_markdown(line);
    }
    let b = line.as_bytes();
    let mut spans: Vec<Span> = Vec::new();
    let mut i = 0usize;
    // Once a '<' finds no '>' on the line, no later '<' can
    // open a tag either; rescanning to end-of-line per '<'
    // made a tag flood quadratic.
    let mut tags_possible = true;
    let push = |spans: &mut Vec<Span>, start: usize, end: usize, kind: TokenKind| {
        if end > start {
            spans.push(Span { start, end, kind });
        }
    };
    while i < b.len() {
        // Inside a /* ... */ block comment from a previous line.
        if *in_block {
            match find_sub(&b[i..], b"*/") {
                Some(off) => {
                    push(&mut spans, i, i + off + 2, TokenKind::Comment);
                    i += off + 2;
                    *in_block = false;
                }
                None => {
                    push(&mut spans, i, b.len(), TokenKind::Comment);
                    i = b.len();
                }
            }
            continue;
        }
        let c = b[i] as char;
        // Comments.
        if lang.slash_comments() && line[i..].starts_with("//") {
            push(&mut spans, i, b.len(), TokenKind::Comment);
            break;
        }
        if lang.slash_comments() && line[i..].starts_with("/*") {
            match find_sub(&b[i + 2..], b"*/") {
                Some(off) => {
                    push(&mut spans, i, i + 2 + off + 2, TokenKind::Comment);
                    i += 2 + off + 2;
                }
                None => {
                    push(&mut spans, i, b.len(), TokenKind::Comment);
                    *in_block = true;
                    break;
                }
            }
            continue;
        }
        if lang.hash_comments() && c == '#' {
            push(&mut spans, i, b.len(), TokenKind::Comment);
            break;
        }
        if lang == Language::Html && line[i..].starts_with("<!--") {
            let end = find_sub(&b[i + 4..], b"-->")
                .map(|o| i + 4 + o + 3)
                .unwrap_or(b.len());
            push(&mut spans, i, end, TokenKind::Comment);
            i = end;
            continue;
        }
        // Strings (single, double, backtick; Rust char literals are
        // single-quoted too and lex the same way for colouring).
        if c == '"' || c == '\'' || c == '`' {
            // A lone apostrophe in prose-ish code (don't) or a Rust
            // lifetime ('a) is not a string: only treat ' as a string
            // when a closing ' exists on this line with <= 4 chars
            // between (char literal) or the language is JS/Py/shell.
            let is_string = if c == '\'' && lang == Language::Rust {
                let rest = &line[i + 1..];
                match rest.find('\'') {
                    Some(close) => close <= 6 && !rest[..close].contains(char::is_whitespace),
                    None => false,
                }
            } else {
                true
            };
            if is_string {
                let mut j = i + 1;
                while j < b.len() {
                    if b[j] == b'\\' {
                        j += 2;
                        continue;
                    }
                    if b[j] == b[i] {
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                let j = j.min(b.len());
                // JSON/TOML/YAML keys: a string followed by ':'/'='.
                let after = line[j..].trim_start();
                let kind = if matches!(lang, Language::Json | Language::Toml | Language::Yaml)
                    && (after.starts_with(':') || after.starts_with('='))
                {
                    TokenKind::Property
                } else {
                    TokenKind::String
                };
                push(&mut spans, i, j, kind);
                i = j;
                continue;
            }
        }
        // Numbers.
        if c.is_ascii_digit()
            && (i == 0 || !(b[i - 1] as char).is_alphanumeric() && b[i - 1] != b'_')
        {
            let mut j = i;
            while j < b.len() && ((b[j] as char).is_alphanumeric() || matches!(b[j], b'.' | b'_')) {
                j += 1;
            }
            push(&mut spans, i, j, TokenKind::Number);
            i = j;
            continue;
        }
        // Identifiers / keywords / types / calls. Test the real
        // char, not the first byte as a char: a multi-byte
        // symbol (emoji, bidi control) has a lead byte that
        // reads as a Latin-1 letter, and entering this branch
        // for it advanced zero bytes — an infinite loop on
        // hostile/emoji text.
        let ch = line[i..].chars().next().unwrap_or('\0');
        if ch.is_alphabetic() || ch == '_' || ch == '$' || ch == '@' {
            let start = i;
            while i < b.len() {
                let ch = line[i..].chars().next().unwrap();
                if ch.is_alphanumeric()
                    || ch == '_'
                    || ch == '$'
                    || ch == '-' && lang == Language::Css
                {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            let word = &line[start..i];
            let after = line[i..].trim_start();
            let kind = if lang.keywords().contains(&word) {
                TokenKind::Keyword
            } else if matches!(lang, Language::Toml | Language::Yaml | Language::Css)
                && (after.starts_with('=') || after.starts_with(':'))
            {
                TokenKind::Property
            } else if after.starts_with('(') || after.starts_with('!') {
                TokenKind::Function
            } else if matches!(
                word,
                "usize"
                    | "isize"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "f32"
                    | "f64"
                    | "bool"
                    | "char"
                    | "str"
                    | "int"
                    | "float"
                    | "double"
                    | "void"
                    | "string"
                    | "number"
                    | "boolean"
            ) && lang != Language::Plain
            {
                TokenKind::Type
            } else if word.chars().next().is_some_and(|f| f.is_uppercase())
                && matches!(
                    lang,
                    Language::Rust
                        | Language::TypeScript
                        | Language::JavaScript
                        | Language::C
                        | Language::Cpp
                        | Language::Go
                        | Language::Python
                )
            {
                TokenKind::Type
            } else {
                TokenKind::Plain
            };
            if kind != TokenKind::Plain {
                push(&mut spans, start, i, kind);
            }
            continue;
        }
        // HTML tags.
        if lang == Language::Html && c == '<' && tags_possible {
            match line[i..].find('>') {
                Some(o) => {
                    push(&mut spans, i, i + o + 1, TokenKind::Keyword);
                    i += o + 1;
                    continue;
                }
                None => tags_possible = false,
            }
        }
        i += line[i..]
            .chars()
            .next()
            .map(|ch| ch.len_utf8())
            .unwrap_or(1);
    }
    spans
}

fn highlight_markdown(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        spans.push(Span {
            start: 0,
            end: line.len(),
            kind: TokenKind::Heading,
        });
        return spans;
    }
    if trimmed.starts_with("> ") || trimmed == ">" {
        spans.push(Span {
            start: 0,
            end: line.len(),
            kind: TokenKind::Comment,
        });
        return spans;
    }
    // Inline `code`, **bold** (shown as keyword), [text](url).
    let b = line.as_bytes();
    let mut i = 0;
    // Once a '[' finds no "](" (or no ')' after it), no later
    // '[' can form a link either; retrying the search at every
    // '[' made a bracket flood quadratic in line length.
    let mut links_possible = true;
    while i < b.len() {
        if b[i] == b'`' {
            if let Some(off) = find_sub(&b[i + 1..], b"`") {
                spans.push(Span {
                    start: i,
                    end: i + 1 + off + 1,
                    kind: TokenKind::String,
                });
                i += off + 2;
                continue;
            }
        }
        if line[i..].starts_with("**") {
            if let Some(off) = find_sub(&b[i + 2..], b"**") {
                spans.push(Span {
                    start: i,
                    end: i + 2 + off + 2,
                    kind: TokenKind::Keyword,
                });
                i += off + 4;
                continue;
            }
        }
        if b[i] == b'[' && links_possible {
            match line[i..].find("](") {
                Some(close) => match line[i + close..].find(')') {
                    Some(paren) => {
                        spans.push(Span {
                            start: i,
                            end: i + close + paren + 1,
                            kind: TokenKind::Link,
                        });
                        i += close + paren + 1;
                        continue;
                    }
                    None => links_possible = false,
                },
                None => links_possible = false,
            }
        }
        i += line[i..]
            .chars()
            .next()
            .map(|ch| ch.len_utf8())
            .unwrap_or(1);
    }
    spans
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

// ------------------------------------------------------------------
// Document
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditKind {
    Typing,
    Other,
}

#[derive(Clone)]
struct Snapshot {
    text: String,
    cursor: usize,
    anchor: usize,
}

pub struct Document {
    pub path: Option<PathBuf>,
    pub untitled: String,
    pub text: String,
    /// Byte offset of the caret (char boundary).
    pub cursor: usize,
    /// Byte offset of the selection anchor (== cursor: no selection).
    pub anchor: usize,
    pub dirty: bool,
    /// Encoding detected on open; preserved on save (see
    /// `encoding.rs`). Untitled documents are UTF-8.
    pub encoding: Encoding,
    /// Dominant line ending detected on open; `text` is always
    /// LF-normalised in memory and this is written back on save.
    pub line_ending: LineEnding,
    /// True when decoding had to repair invalid bytes on open.
    pub decode_had_errors: bool,
    /// Concrete ending written on save (majority kind when the
    /// file was `Mixed`, whose label is kept for the status bar).
    save_line_ending: LineEnding,
    /// First visible line (scroll), owned by the view but kept per tab.
    /// Multi-cursor selection set (primary mirrors cursor/anchor).
    pub multi: MultiCursor,
    /// Collapsed code folds for this tab/file (per-file state;
    /// persisted in the session, see `folding.rs`/`session.rs`).
    pub folds: FoldState,
    pub scroll_line: usize,
    pub scroll_col: usize,
    /// Wrap mode: first displayed segment of `scroll_line`, so
    /// a line wrapping taller than the viewport can scroll its
    /// later rows into view. Transient (not in the session).
    pub scroll_seg: usize,
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
    last_edit: EditKind,
    /// Preferred column (chars) for vertical movement.
    goal_col: Option<usize>,
    /// Expand-selection ladder for shrink-selection:
    /// `(previous, expanded, text_hash)` per step, capped.
    /// The hash makes a stale ladder (text edited since the
    /// expansion) refuse instead of selecting wrong offsets.
    selection_history: Vec<((usize, usize), (usize, usize), u64)>,
}

impl Document {
    pub fn untitled(n: usize) -> Document {
        Document {
            path: None,
            untitled: format!("Untitled-{n}"),
            text: String::new(),
            cursor: 0,
            anchor: 0,
            dirty: false,
            encoding: Encoding::Utf8,
            line_ending: LineEnding::Lf,
            decode_had_errors: false,
            save_line_ending: LineEnding::Lf,
            multi: MultiCursor::single(0, 0),
            folds: FoldState::new(),
            scroll_line: 0,
            scroll_col: 0,
            scroll_seg: 0,
            undo: Vec::new(),
            redo: Vec::new(),
            last_edit: EditKind::Other,
            goal_col: None,
            selection_history: Vec::new(),
        }
    }

    pub fn from_path(path: PathBuf, text: String) -> Document {
        // Normalise CRLF/CR to LF in memory (offsets stay sane);
        // the detected ending is written back on save.
        let line_ending = encoding::detect_line_ending(&text);
        let save_line_ending = encoding::majority_line_ending(&text);
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        Document {
            path: Some(path),
            untitled: String::new(),
            text,
            cursor: 0,
            anchor: 0,
            dirty: false,
            encoding: Encoding::Utf8,
            line_ending,
            decode_had_errors: false,
            save_line_ending,
            multi: MultiCursor::single(0, 0),
            folds: FoldState::new(),
            scroll_line: 0,
            scroll_col: 0,
            scroll_seg: 0,
            undo: Vec::new(),
            redo: Vec::new(),
            last_edit: EditKind::Other,
            goal_col: None,
            selection_history: Vec::new(),
        }
    }

    /// Document from raw file bytes: encoding + line-ending
    /// detection (UTF-16 PowerShell files, legacy Windows-1252,
    /// BOMs). Returns Err for content that decodes to binary.
    pub fn from_bytes(path: PathBuf, bytes: &[u8]) -> Result<Document, String> {
        let decoded = encoding::decode(bytes);
        if encoding::looks_binary(&decoded.text) {
            return Err(format!("{} looks like a binary file", path.display()));
        }
        let mut doc = Document::from_path(path, decoded.text);
        doc.encoding = decoded.encoding;
        doc.line_ending = decoded.line_ending;
        doc.decode_had_errors = decoded.had_errors;
        Ok(doc)
    }

    /// Bytes to write on save: the detected encoding (BOM kept)
    /// and line ending are preserved. Second value counts
    /// characters unrepresentable in the encoding (replaced by
    /// `?`; only possible for Windows-1252) so the UI can warn.
    pub fn to_bytes(&self) -> (Vec<u8>, usize) {
        encoding::encode(&self.text, self.encoding, self.save_line_ending)
    }

    pub fn title(&self) -> String {
        match &self.path {
            Some(p) => p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.to_string_lossy().into_owned()),
            None => self.untitled.clone(),
        }
    }

    pub fn language(&self) -> Language {
        Language::detect(self.path.as_deref())
    }

    pub fn line_count(&self) -> usize {
        self.text.bytes().filter(|&b| b == b'\n').count() + 1
    }

    /// (start, end) byte range of line `idx`, excluding the newline.
    pub fn line_range(&self, idx: usize) -> (usize, usize) {
        let mut start = 0usize;
        for _ in 0..idx {
            match self.text[start..].find('\n') {
                Some(off) => start += off + 1,
                None => return (self.text.len(), self.text.len()),
            }
        }
        let end = self.text[start..]
            .find('\n')
            .map(|off| start + off)
            .unwrap_or(self.text.len());
        (start, end)
    }

    pub fn line_text(&self, idx: usize) -> &str {
        let (s, e) = self.line_range(idx);
        &self.text[s..e]
    }

    /// Owned texts of lines `first..=last` in one pass.
    /// `line_range` scans from byte 0, so mapping
    /// `line_text` over a whole document (sort, reverse,
    /// dedupe, indent-convert) was quadratic in line count.
    pub(crate) fn line_span_texts(&self, first: usize, last: usize) -> Vec<String> {
        if last < first {
            return Vec::new();
        }
        let (s, _) = self.line_range(first);
        let (_, e) = self.line_range(last);
        if s > e {
            return Vec::new();
        }
        self.text[s..e].split('\n').map(str::to_string).collect()
    }

    /// 0-based (line, column-in-chars) for a byte offset.
    pub fn line_col(&self, offset: usize) -> (usize, usize) {
        // Clamp to a boundary: a stale/hostile offset must not
        // panic the status bar or a command.
        let offset = clamp_boundary(&self.text, offset);
        let before = &self.text[..offset];
        let line = before.bytes().filter(|&b| b == b'\n').count();
        let col = before.rsplit('\n').next().unwrap_or("").chars().count();
        (line, col)
    }

    pub fn offset_of(&self, line: usize, col_chars: usize) -> usize {
        let (s, e) = self.line_range(line);
        let mut off = s;
        for ch in self.text[s..e].chars().take(col_chars) {
            off += ch.len_utf8();
        }
        off
    }

    pub fn selection(&self) -> (usize, usize) {
        // Cursor/anchor are pub and can hold stale/forged
        // offsets (past the end, mid-char) after external
        // state restore; every caller slices with this range,
        // so it is clamped to char boundaries here, once.
        let a = clamp_boundary(&self.text, self.cursor);
        let b = clamp_boundary(&self.text, self.anchor);
        (a.min(b), a.max(b))
    }

    pub fn has_selection(&self) -> bool {
        let (a, b) = self.selection();
        a != b
    }

    /// Snap forged/stale cursor+anchor into the text so ops
    /// that index by them directly cannot panic.
    pub(crate) fn normalize_caret(&mut self) {
        self.cursor = clamp_boundary(&self.text, self.cursor);
        self.anchor = clamp_boundary(&self.text, self.anchor);
    }

    pub fn selected_text(&self) -> &str {
        let (s, e) = self.selection();
        &self.text[s..e]
    }

    /// Count cap and aggregate byte cap for a snapshot
    /// stack: snapshots are full-text clones, so 200 of
    /// them on a 32MiB document retained ~6.4GiB. Oldest
    /// snapshots drop first; at least the newest always
    /// stays, so one undo step survives even for a huge
    /// document. Shared by every path that pushes a
    /// snapshot — apply_formatted_text pushed manually and
    /// bypassed the byte cap (proof14).
    fn prune_snapshots(stack: &mut Vec<Snapshot>) {
        while stack.len() > 200
            || (stack.len() > 1
                && stack.iter().map(|s| s.text.len()).sum::<usize>() > MAX_UNDO_SNAPSHOT_BYTES)
        {
            stack.remove(0);
        }
    }

    fn snapshot(&mut self, kind: EditKind) {
        if !(kind == EditKind::Typing && self.last_edit == EditKind::Typing) {
            self.undo.push(Snapshot {
                text: self.text.clone(),
                cursor: self.cursor,
                anchor: self.anchor,
            });
            Self::prune_snapshots(&mut self.undo);
        }
        self.redo.clear();
        self.last_edit = kind;
    }

    fn break_coalesce(&mut self) {
        self.last_edit = EditKind::Other;
    }

    pub fn undo(&mut self) -> bool {
        let Some(snap) = self.undo.pop() else {
            return false;
        };
        self.redo.push(Snapshot {
            text: self.text.clone(),
            cursor: self.cursor,
            anchor: self.anchor,
        });
        while self.redo.len() > 1
            && self.redo.iter().map(|s| s.text.len()).sum::<usize>() > MAX_UNDO_SNAPSHOT_BYTES
        {
            self.redo.remove(0);
        }
        self.text = snap.text;
        self.cursor = clamp_boundary(&self.text, snap.cursor);
        self.anchor = clamp_boundary(&self.text, snap.anchor);
        self.dirty = true;
        self.break_coalesce();
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(snap) = self.redo.pop() else {
            return false;
        };
        self.undo.push(Snapshot {
            text: self.text.clone(),
            cursor: self.cursor,
            anchor: self.anchor,
        });
        self.text = snap.text;
        self.cursor = clamp_boundary(&self.text, snap.cursor);
        self.anchor = clamp_boundary(&self.text, snap.anchor);
        self.dirty = true;
        self.break_coalesce();
        true
    }

    /// Insert text replacing any selection. Single typed characters
    /// (no newline) coalesce for undo.
    pub fn insert(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        self.normalize_caret();
        let typing = !s.contains('\n') && s.chars().count() == 1;
        self.snapshot(if typing {
            EditKind::Typing
        } else {
            EditKind::Other
        });
        let (a, b) = self.selection();
        self.text.replace_range(a..b, s);
        self.cursor = a + s.len();
        self.anchor = self.cursor;
        self.dirty = true;
        self.goal_col = None;
    }

    /// Enter key: newline + copy of the current line's indent, plus
    /// one level after `{`, `[`, `(` or a trailing `:` (Python).
    pub fn insert_newline(&mut self) {
        self.normalize_caret();
        let (line, _) = self.line_col(self.selection().0);
        let line_text = self.line_text(line).to_string();
        let indent: String = line_text
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect();
        let before_cursor = &line_text[..self.selection().0 - self.line_range(line).0];
        let extra = if before_cursor.trim_end().ends_with(['{', '[', '(', ':']) {
            "    "
        } else {
            ""
        };
        self.insert(&format!("\n{indent}{extra}"));
    }

    pub fn backspace(&mut self) {
        self.normalize_caret();
        if self.has_selection() {
            self.snapshot(EditKind::Other);
            let (a, b) = self.selection();
            self.text.replace_range(a..b, "");
            self.cursor = a;
            self.anchor = a;
            self.dirty = true;
            return;
        }
        if self.cursor == 0 {
            return;
        }
        self.snapshot(EditKind::Other);
        let prev = grapheme::prev_grapheme(&self.text, self.cursor);
        self.text.replace_range(prev..self.cursor, "");
        self.cursor = prev;
        self.anchor = prev;
        self.dirty = true;
        self.goal_col = None;
    }

    pub fn delete_forward(&mut self) {
        self.normalize_caret();
        if self.has_selection() {
            self.backspace();
            return;
        }
        if self.cursor >= self.text.len() {
            return;
        }
        self.snapshot(EditKind::Other);
        let next = grapheme::next_grapheme(&self.text, self.cursor);
        self.text.replace_range(self.cursor..next, "");
        self.dirty = true;
        self.goal_col = None;
    }

    /// Ctrl+Backspace: delete the word before the caret.
    pub fn delete_word_back(&mut self) {
        self.normalize_caret();
        if self.has_selection() {
            self.backspace();
            return;
        }
        let target = word_left(&self.text, self.cursor);
        if target == self.cursor {
            return;
        }
        self.snapshot(EditKind::Other);
        self.text.replace_range(target..self.cursor, "");
        self.cursor = target;
        self.anchor = target;
        self.dirty = true;
    }

    pub fn move_to(&mut self, offset: usize, extend: bool) {
        self.cursor = clamp_boundary(&self.text, offset);
        if !extend {
            self.anchor = self.cursor;
        }
        self.break_coalesce();
        self.goal_col = None;
    }

    pub fn move_left(&mut self, extend: bool) {
        if !extend && self.has_selection() {
            let (a, _) = self.selection();
            self.move_to(a, false);
            return;
        }
        self.move_to(grapheme::prev_grapheme(&self.text, self.cursor), extend);
    }

    pub fn move_right(&mut self, extend: bool) {
        if !extend && self.has_selection() {
            let (_, b) = self.selection();
            self.move_to(b, false);
            return;
        }
        self.move_to(grapheme::next_grapheme(&self.text, self.cursor), extend);
    }

    pub fn move_word_left(&mut self, extend: bool) {
        let t = word_left(&self.text, self.cursor);
        self.move_to(t, extend);
    }

    pub fn move_word_right(&mut self, extend: bool) {
        let t = word_right(&self.text, self.cursor);
        self.move_to(t, extend);
    }

    pub fn move_vertical(&mut self, delta_lines: isize, extend: bool) {
        let (line, col) = self.line_col(self.cursor);
        let goal = self.goal_col.unwrap_or(col);
        // Step over folded (hidden) lines so the caret never lands
        // inside a collapsed block; extending a selection this way
        // still spans the hidden text between anchor and caret.
        let target = if self.folds.collapsed_count() > 0 {
            let folds = compute_folds(self);
            self.folds
                .visible_step(&folds, self.line_count(), line, delta_lines)
        } else {
            (line as isize)
                .saturating_add(delta_lines)
                .clamp(0, self.line_count() as isize - 1) as usize
        };
        let offset = self.offset_of(target, goal);
        self.cursor = offset;
        if !extend {
            self.anchor = offset;
        }
        self.goal_col = Some(goal);
        self.break_coalesce();
    }

    pub fn move_home(&mut self, extend: bool) {
        // Smart home: first non-whitespace, then column 0.
        let (line, col) = self.line_col(self.cursor);
        let text = self.line_text(line);
        let first_non_ws = text.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        let target_col = if col == first_non_ws { 0 } else { first_non_ws };
        let offset = self.offset_of(line, target_col);
        self.cursor = offset;
        if !extend {
            self.anchor = offset;
        }
        self.goal_col = None;
        self.break_coalesce();
    }

    pub fn move_end(&mut self, extend: bool) {
        let (line, _) = self.line_col(self.cursor);
        let (_, e) = self.line_range(line);
        self.cursor = e;
        if !extend {
            self.anchor = e;
        }
        self.goal_col = None;
        self.break_coalesce();
    }

    /// Go to a 1-based `line` (and optional 1-based column in
    /// chars), clamped to the document. Returns the (line, col)
    /// actually landed on, 0-based. Clears the selection and
    /// breaks undo coalescing, like any other jump.
    pub fn goto_line_col(&mut self, line: usize, col: Option<usize>) -> (usize, usize) {
        let line = line.saturating_sub(1).min(self.line_count() - 1);
        let col = col.unwrap_or(1).saturating_sub(1);
        let off = self.offset_of(line, col);
        self.cursor = off;
        self.anchor = off;
        self.goal_col = None;
        self.break_coalesce();
        self.line_col(off)
    }

    /// Parse a Go-to-Line entry: `42`, `42:7`, `42,7` or `42 7`
    /// (1-based line, optional column). `None` for anything else,
    /// including 0 and overflowing numbers.
    pub fn parse_goto(text: &str) -> Option<(usize, Option<usize>)> {
        let text = text.trim();
        let (line, col) = match text.split_once([':', ',', ' ']) {
            Some((l, c)) => (l.trim(), Some(c.trim())),
            None => (text, None),
        };
        let line: usize = line.parse().ok().filter(|n| *n >= 1)?;
        let col = match col {
            Some(c) if !c.is_empty() => Some(c.parse().ok().filter(|n| *n >= 1)?),
            _ => None,
        };
        Some((line, col))
    }

    pub fn select_all(&mut self) {
        self.anchor = 0;
        self.cursor = self.text.len();
        self.break_coalesce();
    }

    /// Select the word at `offset` (double-click).
    pub fn select_word_at(&mut self, offset: usize) {
        let offset = clamp_boundary(&self.text, offset);
        let (a, b) = word_bounds(&self.text, offset);
        self.anchor = a;
        self.cursor = b;
        self.break_coalesce();
    }

    pub fn duplicate_line(&mut self) {
        let (line, col) = self.line_col(self.cursor);
        let (s, e) = self.line_range(line);
        let content = self.text[s..e].to_string();
        self.snapshot(EditKind::Other);
        let insert_at = if e < self.text.len() { e + 1 } else { e };
        let payload = if e < self.text.len() {
            format!("{content}\n")
        } else {
            format!("\n{content}")
        };
        self.text.insert_str(insert_at, &payload);
        self.cursor = self.offset_of(line + 1, col);
        self.anchor = self.cursor;
        self.dirty = true;
    }

    pub fn delete_line(&mut self) {
        let (line, col) = self.line_col(self.cursor);
        let (s, e) = self.line_range(line);
        self.snapshot(EditKind::Other);
        if e < self.text.len() {
            self.text.replace_range(s..e + 1, "");
        } else if s > 0 {
            self.text.replace_range(s - 1..e, "");
        } else {
            self.text.replace_range(s..e, "");
        }
        let new_line = line.min(self.line_count() - 1);
        self.cursor = self.offset_of(new_line, col);
        self.anchor = self.cursor;
        self.dirty = true;
    }

    /// Tab / Shift+Tab over the selected lines (or insert spaces at
    /// a bare caret when `outdent` is false and nothing selected).
    pub fn indent(&mut self, outdent: bool) {
        if !self.has_selection() && !outdent {
            self.insert("    ");
            return;
        }
        let (first, last) = self.command_line_span();
        // Transform the span in one pass and splice once:
        // per-line line_range rescans plus per-line
        // replace_range memmoves were quadratic on a
        // whole-document Tab.
        let lines: Vec<String> = self
            .line_span_texts(first, last)
            .into_iter()
            .map(|text| {
                if outdent {
                    let strip = if text.starts_with('\t') {
                        1
                    } else {
                        text.chars().take(4).take_while(|c| *c == ' ').count()
                    };
                    text[strip..].to_string()
                } else if text.is_empty() {
                    text
                } else {
                    format!("    {text}")
                }
            })
            .collect();
        if !self.replace_lines(first, last, lines) {
            // Nothing to (out)dent: keep the span selected but
            // do not fabricate an undo step or a dirty flag.
            let (s, _) = self.line_range(first);
            let (_, e) = self.line_range(last);
            self.anchor = s;
            self.cursor = e;
        }
    }

    /// Ctrl+/ line-comment toggle over the selected lines.
    /// Returns false when the language has no line comment or
    /// every selected line is blank (nothing toggled, no undo
    /// step, no dirty flag).
    pub fn toggle_comment(&mut self) -> bool {
        let Some(prefix) = self.language().line_comment() else {
            return false;
        };
        let (first, last) = self.command_line_span();
        // One pass over the span (see indent: the per-line
        // rescan/splice version was quadratic).
        let span = self.line_span_texts(first, last);
        let all_commented = span.iter().all(|l| {
            let t = l.trim_start();
            t.is_empty() || t.starts_with(prefix)
        });
        let lines: Vec<String> = span
            .into_iter()
            .map(|text| {
                if text.trim().is_empty() {
                    return text;
                }
                let indent_len = text.len() - text.trim_start().len();
                if all_commented {
                    let rest = &text[indent_len + prefix.len()..];
                    let strip = prefix.len() + usize::from(rest.starts_with(' '));
                    format!("{}{}", &text[..indent_len], &text[indent_len + strip..])
                } else {
                    format!("{}{prefix} {}", &text[..indent_len], &text[indent_len..])
                }
            })
            .collect();
        self.replace_lines(first, last, lines)
    }

    // ---- editing commands (palette / keys / agent) ----

    /// Line span a line-oriented command acts on: the selected
    /// lines, or the caret line when nothing is selected. A
    /// selection ending exactly at a line start does not pull
    /// that line in (same convention as indent/comment).
    fn command_line_span(&self) -> (usize, usize) {
        let (a, b) = self.selection();
        let (first, _) = self.line_col(a);
        let (last, last_col) = self.line_col(b);
        let last = if last_col == 0 && last > first {
            last - 1
        } else {
            last
        };
        (first, last)
    }

    /// Replace lines `first..=last` with `new_lines` as one
    /// undo step, keeping the trailing-newline shape of the
    /// original span and selecting the result. Returns false
    /// (no undo step, no dirty flag) when nothing changes.
    fn replace_lines(&mut self, first: usize, last: usize, new_lines: Vec<String>) -> bool {
        let (s, _) = self.line_range(first);
        let (_, e) = self.line_range(last);
        let joined = new_lines.join("\n");
        if self.text[s..e] == joined {
            return false;
        }
        self.snapshot(EditKind::Other);
        self.text.replace_range(s..e, &joined);
        self.anchor = s;
        self.cursor = s + joined.len();
        self.dirty = true;
        self.goal_col = None;
        true
    }

    /// Sort the selected lines (whole document when nothing is
    /// selected, as in VS Code). Case-insensitive primary key
    /// with the exact text as tiebreak, so ordering is total
    /// and stable across runs; `descending` reverses it.
    pub fn sort_lines(&mut self, descending: bool) -> bool {
        let (first, last) = if self.has_selection() {
            self.command_line_span()
        } else {
            (0, self.line_count() - 1)
        };
        // A trailing empty line from a final newline is not a
        // sortable line; it stays at the end.
        let last = if last > first && self.line_text(last).is_empty() && self.text.ends_with('\n') {
            last - 1
        } else {
            last
        };
        if last <= first {
            return false;
        }
        let mut lines: Vec<String> = self.line_span_texts(first, last);
        // Cache lowercase keys once: recomputing them inside
        // the comparator allocated two Strings per comparison.
        lines.sort_by_cached_key(|a| (a.to_lowercase(), a.clone()));
        if descending {
            lines.reverse();
        }
        self.replace_lines(first, last, lines)
    }

    /// Join the selected lines (or caret line + next) into one,
    /// collapsing the join boundary to a single space and
    /// trimming the next line's indent.
    pub fn join_lines(&mut self) -> bool {
        let (first, last) = self.command_line_span();
        let last = if last == first {
            if first + 1 >= self.line_count() {
                return false;
            }
            first + 1
        } else {
            last
        };
        // One pass over the span: line_text rescans from byte
        // 0 per line, quadratic on a whole-document join.
        let span = self.line_span_texts(first, last);
        let mut joined = span[0].trim_end().to_string();
        for line in &span[1..] {
            let part = line.trim();
            if part.is_empty() {
                continue;
            }
            if !joined.is_empty() {
                joined.push(' ');
            }
            joined.push_str(part);
        }
        self.replace_lines(first, last, vec![joined])
    }

    /// Move the selected lines (or caret line) one line up or
    /// down, keeping the selection on the moved block. At the
    /// document edge this is a no-op returning false.
    pub fn move_lines(&mut self, down: bool) -> bool {
        let (first, last) = self.command_line_span();
        let count = self.line_count();
        if down && last + 1 >= count {
            return false;
        }
        // The empty line after a trailing newline is not a
        // move target: swapping into it would strand a blank
        // line above the moved block.
        if down && last + 2 == count && self.line_text(count - 1).is_empty() {
            return false;
        }
        if !down && first == 0 {
            return false;
        }
        // One pass to collect (line_text per line rescans from
        // byte 0: quadratic), and build the rotated order by
        // slicing instead of Vec::insert per block line (also
        // quadratic memmove for a large block).
        let lines: Vec<String> = self.line_span_texts(0, count - 1);
        let mut moved: Vec<String> = Vec::with_capacity(count);
        if down {
            moved.extend_from_slice(&lines[..first]);
            moved.push(lines[last + 1].clone());
            moved.extend_from_slice(&lines[first..=last]);
            moved.extend_from_slice(&lines[last + 2..]);
        } else {
            moved.extend_from_slice(&lines[..first - 1]);
            moved.extend_from_slice(&lines[first..=last]);
            moved.push(lines[first - 1].clone());
            moved.extend_from_slice(&lines[last + 1..]);
        }
        if !self.replace_lines(0, count - 1, moved) {
            return false;
        }
        let new_first = if down { first + 1 } else { first - 1 };
        let new_last = if down { last + 1 } else { last - 1 };
        self.anchor = self.line_range(new_first).0;
        self.cursor = self.line_range(new_last).1;
        true
    }

    /// Upper/lower/title-case the selection, or the word at the
    /// caret when nothing is selected. Title case capitalises
    /// each word's first letter and lowers the rest.
    pub fn transform_case(&mut self, kind: CaseTransform) -> bool {
        let (a, b) = if self.has_selection() {
            self.selection()
        } else {
            word_bounds(&self.text, self.cursor)
        };
        if a >= b {
            return false;
        }
        let original = self.text[a..b].to_string();
        let changed = match kind {
            CaseTransform::Upper => original.to_uppercase(),
            CaseTransform::Lower => original.to_lowercase(),
            CaseTransform::Title => {
                let mut out = String::with_capacity(original.len());
                let mut word_start = true;
                for c in original.chars() {
                    if c.is_alphanumeric() {
                        if word_start {
                            out.extend(c.to_uppercase());
                        } else {
                            out.extend(c.to_lowercase());
                        }
                        word_start = false;
                    } else {
                        out.push(c);
                        word_start = true;
                    }
                }
                out
            }
        };
        if changed == original {
            return false;
        }
        self.snapshot(EditKind::Other);
        self.text.replace_range(a..b, &changed);
        self.anchor = a;
        self.cursor = a + changed.len();
        self.dirty = true;
        true
    }

    /// Strip trailing spaces/tabs from every line (or the
    /// selected lines). Returns lines changed.
    pub fn trim_trailing_whitespace(&mut self) -> usize {
        let (first, last) = if self.has_selection() {
            self.command_line_span()
        } else {
            (0, self.line_count() - 1)
        };
        let mut changed = 0usize;
        // line_span_texts, not line_text per line (quadratic
        // rescans from byte 0 on a whole-document trim).
        let lines: Vec<String> = self
            .line_span_texts(first, last)
            .into_iter()
            .map(|text| {
                let trimmed = text.trim_end_matches([' ', '\t']);
                if trimmed.len() != text.len() {
                    changed += 1;
                }
                trimmed.to_string()
            })
            .collect();
        if changed == 0 {
            return 0;
        }
        let (a, b) = (self.anchor, self.cursor);
        if self.replace_lines(first, last, lines) {
            // Keep the caret where it was (clamped), not at the
            // end of the rewritten span.
            self.anchor = clamp_boundary(&self.text, a.min(self.text.len()));
            self.cursor = clamp_boundary(&self.text, b.min(self.text.len()));
            changed
        } else {
            0
        }
    }

    /// Ensure the document ends with exactly the newline it
    /// already has, adding one when missing. Empty documents
    /// stay empty. Returns true when a newline was added.
    pub fn ensure_final_newline(&mut self) -> bool {
        if self.text.is_empty() || self.text.ends_with('\n') {
            return false;
        }
        self.snapshot(EditKind::Other);
        self.text.push('\n');
        self.dirty = true;
        true
    }

    /// Byte offset of the bracket matching the one at/before
    /// the caret (`()`, `[]`, `{}`), scanning with nesting and
    /// skipping brackets inside strings/comments per the
    /// highlighter's tokenisation. None when the caret is not
    /// on a bracket or it has no match.
    pub fn matching_bracket(&self) -> Option<usize> {
        bracket_match(&self.text, self.cursor, self.language())
    }

    /// Move the caret to the matching bracket. False when
    /// there is none (caret stays put).
    pub fn jump_to_matching_bracket(&mut self) -> bool {
        match self.matching_bracket() {
            Some(off) => {
                self.cursor = off;
                self.anchor = off;
                self.break_coalesce();
                self.goal_col = None;
                true
            }
            None => false,
        }
    }

    /// Detected indentation: dominant leading-whitespace style
    /// over indented lines. `Spaces(n)` is the most common
    /// indent step (gcd-style smallest frequent width),
    /// `Tabs` when tab-indented lines dominate, `Mixed` when
    /// both are common, `None` when nothing is indented.
    pub fn detect_indent(&self) -> IndentStyle {
        detect_indent(&self.text)
    }

    // ---- find / replace ----

    /// Visit every non-overlapping match in order without
    /// materialising the match list: find-next on a document
    /// with tens of millions of matches must not allocate a
    /// tuple per match just to report "3 of N".
    ///
    /// Case-sensitive non-whole-word search streams
    /// `str::find`; case-sensitive whole-word search is
    /// KMP over bytes and the case-insensitive path is KMP
    /// over chars (equivalence classes are lowercase
    /// forms), so an adversarial query like `a`*5000+`b`
    /// over `a`*200000 is linear, not the old
    /// O(doc x query) naive scan. (Whole-word rejection
    /// used to advance one char and re-run `find`,
    /// re-verifying the whole query at every offset.)
    pub(crate) fn scan_matches(
        &self,
        query: &str,
        case_sensitive: bool,
        whole_word: bool,
        visit: &mut dyn FnMut((usize, usize)),
    ) {
        if query.is_empty() {
            return;
        }
        if case_sensitive && whole_word {
            // Byte KMP: exact byte equality, mirroring the
            // case-insensitive path's semantics — an accepted
            // match continues non-overlapping after its end,
            // a boundary-rejected match falls back via `pi`
            // so overlapping candidates are still considered.
            // A byte match of a valid-UTF-8 needle in valid
            // text always starts/ends on char boundaries
            // (UTF-8 is self-synchronising), so the boundary
            // slices below are safe.
            let hay = self.text.as_bytes();
            let needle = query.as_bytes();
            if needle.len() > hay.len() {
                return;
            }
            let mut pi = vec![0usize; needle.len()];
            let mut j = 0usize;
            for i in 1..needle.len() {
                while j > 0 && needle[i] != needle[j] {
                    j = pi[j - 1];
                }
                if needle[i] == needle[j] {
                    j += 1;
                }
                pi[i] = j;
            }
            let mut j = 0usize;
            for i in 0..hay.len() {
                while j > 0 && hay[i] != needle[j] {
                    j = pi[j - 1];
                }
                if hay[i] == needle[j] {
                    j += 1;
                }
                if j == needle.len() {
                    let (start, end) = (i + 1 - needle.len(), i + 1);
                    let word_ok = self.text[..start]
                        .chars()
                        .next_back()
                        .is_none_or(|c| !is_word_char(c))
                        && self.text[end..]
                            .chars()
                            .next()
                            .is_none_or(|c| !is_word_char(c));
                    if word_ok {
                        visit((start, end));
                        j = 0;
                    } else {
                        j = pi[j - 1];
                    }
                }
            }
            return;
        }
        if case_sensitive {
            let mut pos = 0usize;
            while let Some(off) = self.text[pos..].find(query) {
                let (start, end) = (pos + off, pos + off + query.len());
                visit((start, end));
                pos = end;
            }
            return;
        }
        let hay: Vec<char> = self.text.chars().collect();
        let needle: Vec<char> = query.chars().collect();
        if needle.len() > hay.len() {
            return;
        }
        let mut offsets: Vec<usize> = self.text.char_indices().map(|(i, _)| i).collect();
        offsets.push(self.text.len());
        let eq = |a: char, b: char| a.to_lowercase().eq(b.to_lowercase());
        // KMP failure function over the needle.
        let mut pi = vec![0usize; needle.len()];
        let mut j = 0usize;
        for i in 1..needle.len() {
            while j > 0 && !eq(needle[i], needle[j]) {
                j = pi[j - 1];
            }
            if eq(needle[i], needle[j]) {
                j += 1;
            }
            pi[i] = j;
        }
        let mut j = 0usize;
        for i in 0..hay.len() {
            while j > 0 && !eq(hay[i], needle[j]) {
                j = pi[j - 1];
            }
            if eq(hay[i], needle[j]) {
                j += 1;
            }
            if j == needle.len() {
                let start = i + 1 - needle.len();
                let word_ok = !whole_word
                    || ((start == 0 || !is_word_char(hay[start - 1]))
                        && (i + 1 >= hay.len() || !is_word_char(hay[i + 1])));
                if word_ok {
                    visit((offsets[start], offsets[i + 1]));
                    j = 0;
                } else {
                    j = pi[j - 1];
                }
            }
        }
    }

    pub fn find_all(
        &self,
        query: &str,
        case_sensitive: bool,
        whole_word: bool,
    ) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        self.scan_matches(query, case_sensitive, whole_word, &mut |m| out.push(m));
        out
    }

    /// Select the next match at/after `from` (wrapping). Returns the
    /// 0-based match index and total, for "3 of 12" UI.
    pub fn find_next(
        &mut self,
        query: &str,
        case_sensitive: bool,
        whole_word: bool,
        forward: bool,
    ) -> Option<(usize, usize)> {
        let (sel_a, sel_b) = self.selection();
        let mut total = 0usize;
        let mut first: Option<(usize, (usize, usize))> = None;
        let mut last: Option<(usize, (usize, usize))> = None;
        let mut chosen: Option<(usize, (usize, usize))> = None;
        self.scan_matches(query, case_sensitive, whole_word, &mut |(s, e)| {
            if first.is_none() {
                first = Some((total, (s, e)));
            }
            last = Some((total, (s, e)));
            if forward {
                if chosen.is_none() && (s >= sel_b || (s == sel_a && sel_a == sel_b)) {
                    chosen = Some((total, (s, e)));
                }
            } else if e <= sel_a {
                chosen = Some((total, (s, e)));
            }
            total += 1;
        });
        let (idx, (s, e)) = chosen.or(if forward { first } else { last })?;
        self.anchor = s;
        self.cursor = e;
        self.break_coalesce();
        Some((idx, total))
    }

    /// Replace the current selection if it matches the query, then
    /// advance to the next match. Returns false when nothing matched.
    pub fn replace_current(
        &mut self,
        query: &str,
        replacement: &str,
        case_sensitive: bool,
        whole_word: bool,
    ) -> bool {
        let (a, b) = self.selection();
        let mut on_match = false;
        self.scan_matches(query, case_sensitive, whole_word, &mut |m| {
            if m == (a, b) {
                on_match = true;
            }
        });
        if !on_match {
            // Not sitting on a match: just jump to the next one.
            return self
                .find_next(query, case_sensitive, whole_word, true)
                .is_some();
        }
        self.snapshot(EditKind::Other);
        self.text.replace_range(a..b, replacement);
        self.cursor = a + replacement.len();
        self.anchor = self.cursor;
        self.dirty = true;
        self.find_next(query, case_sensitive, whole_word, true);
        true
    }

    /// Replace every match as one undo step. Returns the count.
    pub fn replace_all(
        &mut self,
        query: &str,
        replacement: &str,
        case_sensitive: bool,
        whole_word: bool,
    ) -> usize {
        // Expansion cap first, counted before building
        // anything: matches x replacement was unbounded
        // (1M matches x 1MiB replacement built ~1TiB), while
        // regex replace-all already caps total expansion at
        // 16 MiB (proof14). Refusing returns 0 and changes
        // nothing; the signature cannot distinguish that
        // from "no matches" (chief-call).
        let mut matches = 0usize;
        self.scan_matches(query, case_sensitive, whole_word, &mut |_| {
            matches += 1;
        });
        if matches == 0
            || matches
                .checked_mul(replacement.len())
                .is_none_or(|expansion| expansion > 16 * 1_048_576)
        {
            return 0;
        }
        // Single forward pass building the output: replacing
        // range-by-range would memmove the tail per match,
        // O(matches x doc). Capacity is only the old length:
        // pre-sizing by matches x replacement.len() could
        // overflow usize / panic on capacity for a huge
        // replacement; growth is bounded by the real output.
        let mut out = String::with_capacity(self.text.len());
        let mut last = 0usize;
        let mut count = 0usize;
        self.scan_matches(query, case_sensitive, whole_word, &mut |(s, e)| {
            out.push_str(&self.text[last..s]);
            out.push_str(replacement);
            last = e;
            count += 1;
        });
        if count == 0 {
            return 0;
        }
        out.push_str(&self.text[last..]);
        self.snapshot(EditKind::Other);
        self.text = out;
        self.cursor = clamp_boundary(&self.text, self.cursor);
        self.anchor = self.cursor;
        self.dirty = true;
        count
    }

    // ---- regex find / replace (own bounded Pike VM) ----

    /// Compile a find-bar regex: `^`/`$` are line anchors
    /// (multiline always on, as in VS Code's find), `.` does
    /// not cross lines, case follows the find-bar toggle. The
    /// pattern language is the snippet-transform subset
    /// (`snippet_regex`): no lookahead/backreferences, and
    /// unsupported constructs are an error, never a silent
    /// literal search.
    pub(crate) fn compile_find_regex(
        pattern: &str,
        case_sensitive: bool,
    ) -> Result<snippet_regex::Regex, String> {
        let flags = if case_sensitive { "m" } else { "mi" };
        snippet_regex::Regex::compile(pattern, flags).map_err(|e| e.to_string())
    }

    /// All regex matches as byte ranges, leftmost-first,
    /// non-overlapping; empty matches advance one char (JS
    /// global semantics) so `x*` terminates. Bounded: match
    /// count and VM steps are capped, exceeding either is an
    /// honest error rather than a hang or a truncated list
    /// presented as complete.
    pub fn find_all_regex(
        &self,
        pattern: &str,
        case_sensitive: bool,
    ) -> Result<Vec<(usize, usize)>, String> {
        Ok(self
            .regex_matches(pattern, case_sensitive)?
            .into_iter()
            .map(|(range, _)| range)
            .collect())
    }

    pub(crate) fn regex_matches(
        &self,
        pattern: &str,
        case_sensitive: bool,
    ) -> Result<Vec<((usize, usize), snippet_regex::Match)>, String> {
        if pattern.is_empty() {
            return Ok(Vec::new());
        }
        let re = Self::compile_find_regex(pattern, case_sensitive)?;
        let chars: Vec<char> = self.text.chars().collect();
        let mut offsets: Vec<usize> = self.text.char_indices().map(|(i, _)| i).collect();
        offsets.push(self.text.len());
        // Step budget scales with input but is hard-capped: a
        // pathological pattern over a huge file errors instead
        // of spinning (the VM is linear-time per start thread
        // set, so this is generous for real patterns).
        let mut budget = (8_000_000usize + chars.len().saturating_mul(128)).min(64_000_000);
        let mut out = Vec::new();
        let mut from = 0usize;
        while from <= chars.len() {
            let Some(m) = re
                .find_from(&chars, from, &mut budget)
                .map_err(|e| e.to_string())?
            else {
                break;
            };
            if out.len() >= 100_000 {
                return Err("more than 100000 matches; narrow the pattern".into());
            }
            out.push(((offsets[m.start], offsets[m.end]), m.clone()));
            from = if m.end > m.start { m.end } else { m.end + 1 };
        }
        Ok(out)
    }

    /// Expand a replace-bar replacement for one match: `$0` /
    /// `$&` whole match, `$1`..`$99` captures (two digits only
    /// when that group exists, else one digit + literal, as in
    /// JS), `${name}` / `${1}`, `$$` a literal dollar, `` $` ``
    /// the text before the match and `$'` the text after it.
    /// A `$` that starts none of these stays literal — that
    /// includes `$9` when the pattern has fewer than 9 groups
    /// (JS semantics: a price like `$9.99` must not lose its
    /// `$9`); a group that exists but did not participate
    /// expands to nothing. `chars` is the document as chars,
    /// built once by the caller: rebuilding it per match made
    /// replace-all O(matches x doc).
    pub(crate) fn expand_replacement(
        &self,
        replacement: &str,
        range: (usize, usize),
        m: &snippet_regex::Match,
        re: &snippet_regex::Regex,
        chars: &[char],
    ) -> Result<String, String> {
        let group_text = |idx: usize| -> String {
            match m.groups.get(idx) {
                Some(Some((a, b))) => chars[*a..*b].iter().collect(),
                _ => String::new(),
            }
        };
        let mut out = String::new();
        let mut it = replacement.chars().peekable();
        while let Some(c) = it.next() {
            if c != '$' {
                out.push(c);
                continue;
            }
            match it.peek() {
                Some('$') => {
                    it.next();
                    out.push('$');
                }
                Some('&') => {
                    it.next();
                    out.push_str(&self.text[range.0..range.1]);
                }
                Some('`') => {
                    it.next();
                    out.push_str(&self.text[..range.0]);
                }
                Some('\'') => {
                    it.next();
                    out.push_str(&self.text[range.1..]);
                }
                Some('{') => {
                    it.next();
                    let mut name = String::new();
                    let mut closed = false;
                    for ch in it.by_ref() {
                        if ch == '}' {
                            closed = true;
                            break;
                        }
                        name.push(ch);
                        if name.len() > 128 {
                            break;
                        }
                    }
                    if !closed {
                        out.push_str("${");
                        out.push_str(&name);
                    } else if let Ok(idx) = name.parse::<usize>() {
                        if idx != 0 && idx > re.group_count() {
                            // No such group: literal, like $9
                            // with fewer than 9 groups.
                            out.push_str("${");
                            out.push_str(&name);
                            out.push('}');
                        } else {
                            out.push_str(&group_text(idx));
                        }
                    } else if let Some(idx) = re.group_index(&name) {
                        out.push_str(&group_text(idx));
                    }
                    // Unknown name expands to nothing (JS
                    // throws; an editor replace bar should not).
                }
                Some(d) if d.is_ascii_digit() => {
                    let first = it.next().unwrap().to_digit(10).unwrap() as usize;
                    if first != 0 && first > re.group_count() {
                        // No such group: `$` + digit stay
                        // literal and no second digit is
                        // consumed ($99 stays $99, JS-style).
                        out.push('$');
                        out.push(char::from_digit(first as u32, 10).unwrap());
                    } else {
                        let two = match it.peek() {
                            Some(d2) if d2.is_ascii_digit() => {
                                let cand = first * 10 + d2.to_digit(10).unwrap() as usize;
                                if cand <= re.group_count() {
                                    it.next();
                                    Some(cand)
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        out.push_str(&group_text(two.unwrap_or(first)));
                    }
                }
                _ => out.push('$'),
            }
            if out.len() > 1_048_576 {
                return Err("replacement expansion over 1 MiB for one match".into());
            }
        }
        Ok(out)
    }

    pub fn find_next_regex(
        &mut self,
        pattern: &str,
        case_sensitive: bool,
        forward: bool,
    ) -> Result<Option<(usize, usize)>, String> {
        let matches = self.find_all_regex(pattern, case_sensitive)?;
        if matches.is_empty() {
            return Ok(None);
        }
        let (sel_a, sel_b) = self.selection();
        let idx = if forward {
            matches
                .iter()
                .position(|&(s, _)| s >= sel_b || (s == sel_a && sel_a == sel_b))
                .unwrap_or(0)
        } else {
            matches
                .iter()
                .rposition(|&(_, e)| e <= sel_a)
                .unwrap_or(matches.len() - 1)
        };
        let (s, e) = matches[idx];
        self.anchor = s;
        self.cursor = e;
        self.break_coalesce();
        Ok(Some((idx, matches.len())))
    }

    /// Replace the current selection if it is a regex match
    /// (expanding `$1` etc.), then advance. Mirrors
    /// `replace_current` semantics.
    pub fn replace_current_regex(
        &mut self,
        pattern: &str,
        replacement: &str,
        case_sensitive: bool,
    ) -> Result<bool, String> {
        let (a, b) = self.selection();
        let matches = self.regex_matches(pattern, case_sensitive)?;
        let Some((range, m)) = matches.iter().find(|(r, _)| *r == (a, b)) else {
            return Ok(self
                .find_next_regex(pattern, case_sensitive, true)?
                .is_some());
        };
        let re = Self::compile_find_regex(pattern, case_sensitive)?;
        let chars: Vec<char> = self.text.chars().collect();
        let expanded = self.expand_replacement(replacement, *range, m, &re, &chars)?;
        self.snapshot(EditKind::Other);
        self.text.replace_range(a..b, &expanded);
        self.cursor = a + expanded.len();
        self.anchor = self.cursor;
        self.dirty = true;
        self.find_next_regex(pattern, case_sensitive, true)?;
        Ok(true)
    }

    /// Replace every regex match as one undo step, expanding
    /// captures per match. All expansions are computed before
    /// any edit, so an expansion error changes nothing.
    pub fn replace_all_regex(
        &mut self,
        pattern: &str,
        replacement: &str,
        case_sensitive: bool,
    ) -> Result<usize, String> {
        let matches = self.regex_matches(pattern, case_sensitive)?;
        if matches.is_empty() {
            return Ok(0);
        }
        let re = Self::compile_find_regex(pattern, case_sensitive)?;
        // Document chars built once for all expansions, and
        // the result built in one forward pass: per-match
        // char rebuilds plus per-match tail memmoves made
        // this O(matches x doc).
        let chars: Vec<char> = self.text.chars().collect();
        let mut expanded = Vec::with_capacity(matches.len());
        let mut total = 0usize;
        for (range, m) in &matches {
            let e = self.expand_replacement(replacement, *range, m, &re, &chars)?;
            total += e.len();
            if total > 16 * 1_048_576 {
                return Err("replacement expansion over 16 MiB in total".into());
            }
            expanded.push(e);
        }
        let mut out = String::with_capacity(self.text.len().saturating_add(total));
        let mut last = 0;
        for ((range, _), e) in matches.iter().zip(expanded.iter()) {
            out.push_str(&self.text[last..range.0]);
            out.push_str(e);
            last = range.1;
        }
        out.push_str(&self.text[last..]);
        self.snapshot(EditKind::Other);
        self.text = out;
        self.cursor = clamp_boundary(&self.text, self.cursor);
        self.anchor = self.cursor;
        self.dirty = true;
        Ok(matches.len())
    }

    /// Replace the whole text with an externally computed version
    /// (LSP formatting) as ONE undo step, landing the caret and
    /// anchor at the caller-mapped offsets in the new text (see
    /// `lsp::map_offset_through_edits`). Returns false and
    /// changes nothing when the text is already identical (no
    /// undo step, no dirty flag).
    pub fn apply_formatted_text(&mut self, new_text: String, cursor: usize, anchor: usize) -> bool {
        if new_text == self.text {
            return false;
        }
        let old = std::mem::replace(&mut self.text, new_text);
        // Snapshot the pre-format state manually: snapshot()
        // records self.text, which is already the new text here.
        self.undo.push(Snapshot {
            text: old,
            cursor: self.cursor,
            anchor: self.anchor,
        });
        Self::prune_snapshots(&mut self.undo);
        self.redo.clear();
        self.break_coalesce();
        self.cursor = clamp_boundary(&self.text, cursor);
        self.anchor = clamp_boundary(&self.text, anchor);
        self.dirty = true;
        self.goal_col = None;
        true
    }

    pub fn mark_saved(&mut self, path: PathBuf) {
        self.path = Some(path);
        self.dirty = false;
    }

    pub fn word_count(&self) -> usize {
        self.text.split_whitespace().count()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseTransform {
    Upper,
    Lower,
    Title,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndentStyle {
    None,
    Tabs,
    Spaces(usize),
    Mixed,
}

impl IndentStyle {
    pub fn label(self) -> String {
        match self {
            IndentStyle::None => "no indent".into(),
            IndentStyle::Tabs => "tabs".into(),
            IndentStyle::Spaces(n) => format!("{n} spaces"),
            IndentStyle::Mixed => "mixed tabs/spaces".into(),
        }
    }
}

pub fn detect_indent(text: &str) -> IndentStyle {
    let mut tab_lines = 0usize;
    let mut space_lines = 0usize;
    // Width histogram of space indents (1..=16).
    let mut widths = [0usize; 17];
    for line in text.lines().take(20_000) {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with('\t') {
            tab_lines += 1;
        } else {
            let n = line.chars().take_while(|c| *c == ' ').count();
            if n > 0 {
                space_lines += 1;
                if n <= 16 {
                    widths[n] += 1;
                }
            }
        }
    }
    if tab_lines == 0 && space_lines == 0 {
        return IndentStyle::None;
    }
    // Both common (minority at least a quarter of majority):
    // honestly mixed rather than picking a winner.
    let (minor, major) = (tab_lines.min(space_lines), tab_lines.max(space_lines));
    if minor > 0 && minor * 4 >= major {
        return IndentStyle::Mixed;
    }
    if tab_lines > space_lines {
        return IndentStyle::Tabs;
    }
    // Indent step: gcd of observed widths (4 and 8 -> 4;
    // 2 and 4 -> 2). A gcd of 1 (continuation lines at odd
    // widths) falls back to the step whose multiples explain
    // the most indented lines.
    let mut gcd = 0usize;
    for (w, &n) in widths.iter().enumerate().skip(1) {
        if n > 0 {
            gcd = if gcd == 0 {
                w
            } else {
                let (mut a, mut b) = (gcd, w);
                while b != 0 {
                    (a, b) = (b, a % b);
                }
                a
            };
        }
    }
    if gcd >= 2 {
        return IndentStyle::Spaces(gcd.min(16));
    }
    let mut best = 4usize;
    let mut best_score = 0usize;
    for step in [2usize, 3, 4, 8] {
        let score: usize = (1..=16).filter(|w| w % step == 0).map(|w| widths[w]).sum();
        if score > best_score {
            best_score = score;
            best = step;
        }
    }
    IndentStyle::Spaces(best)
}

/// Bracket matching over `text` for the bracket at `cursor`
/// (or immediately before it). Brackets inside string/comment
/// tokens (per the lexical highlighter) are ignored both as
/// the probe and while scanning, so `"}"` never closes a block.
pub fn bracket_match(text: &str, cursor: usize, lang: Language) -> Option<usize> {
    let cursor = clamp_boundary(text, cursor);
    let probe = if cursor < text.len()
        && matches!(
            text[cursor..].chars().next(),
            Some('(' | '[' | '{' | ')' | ']' | '}')
        ) {
        cursor
    } else if cursor > 0 {
        prev_boundary(text, cursor)
    } else {
        return None;
    };
    let open_of = |c: char| match c {
        ')' => Some('('),
        ']' => Some('['),
        '}' => Some('{'),
        _ => None,
    };
    let close_of = |c: char| match c {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        _ => None,
    };
    let probe_char = text[probe..].chars().next()?;
    if close_of(probe_char).is_none() && open_of(probe_char).is_none() {
        return None;
    }
    // Mask string/comment bytes so their brackets do not count.
    let mut masked = vec![false; text.len()];
    let mut line_start = 0usize;
    for line_spans in highlight(text, lang) {
        for span in line_spans {
            if matches!(span.kind, TokenKind::String | TokenKind::Comment) {
                // Span offsets are line-relative.
                let a = (line_start + span.start).min(text.len());
                let b = (line_start + span.end).min(text.len());
                for slot in masked.iter_mut().take(b).skip(a) {
                    *slot = true;
                }
            }
        }
        line_start += text[line_start..]
            .find('\n')
            .map(|off| off + 1)
            .unwrap_or(text.len() - line_start);
    }
    if masked.get(probe).copied().unwrap_or(false) {
        return None;
    }
    if let Some(close) = close_of(probe_char) {
        let mut depth = 0usize;
        for (i, c) in text[probe..].char_indices() {
            let off = probe + i;
            if masked[off] {
                continue;
            }
            if c == probe_char {
                depth += 1;
            } else if c == close {
                depth -= 1;
                if depth == 0 {
                    return Some(off);
                }
            }
        }
        None
    } else {
        let open = open_of(probe_char)?;
        let mut depth = 0usize;
        let mut i = probe;
        loop {
            if !masked[i] {
                let c = text[i..].chars().next()?;
                if c == probe_char {
                    depth += 1;
                } else if c == open {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
            }
            if i == 0 {
                return None;
            }
            i = prev_boundary(text, i);
        }
    }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Stream every (possibly overlapping) start offset of
/// `needle` in `text`, left to right, in O(text + needle).
/// Restarting `str::find` after each rejected candidate
/// re-preprocesses the needle per candidate, which is
/// quadratic when a long needle has many near-matches.
/// `visit` returns false to stop early.
pub(crate) fn for_each_kmp_match(text: &str, needle: &str, visit: &mut dyn FnMut(usize) -> bool) {
    let (hay, pat) = (text.as_bytes(), needle.as_bytes());
    if pat.is_empty() || pat.len() > hay.len() {
        return;
    }
    let mut pi = vec![0usize; pat.len()];
    let mut j = 0usize;
    for i in 1..pat.len() {
        while j > 0 && pat[i] != pat[j] {
            j = pi[j - 1];
        }
        if pat[i] == pat[j] {
            j += 1;
        }
        pi[i] = j;
    }
    let mut j = 0usize;
    for (i, &b) in hay.iter().enumerate() {
        while j > 0 && b != pat[j] {
            j = pi[j - 1];
        }
        if b == pat[j] {
            j += 1;
        }
        if j == pat.len() {
            if !visit(i + 1 - pat.len()) {
                return;
            }
            j = pi[j - 1];
        }
    }
}

fn clamp_boundary(text: &str, offset: usize) -> usize {
    let mut o = offset.min(text.len());
    while o > 0 && !text.is_char_boundary(o) {
        o -= 1;
    }
    o
}

fn prev_boundary(text: &str, offset: usize) -> usize {
    // Step back over at most one char's continuation bytes.
    // (Scanning char_indices from the start made word walks
    // quadratic on huge lines: a 100k-char word took minutes.)
    let offset = clamp_boundary(text, offset);
    if offset == 0 {
        return 0;
    }
    let mut i = offset - 1;
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn word_left(text: &str, offset: usize) -> usize {
    let mut i = clamp_boundary(text, offset);
    // Skip whitespace/newlines, then the word/punct run.
    while i > 0 {
        let p = prev_boundary(text, i);
        if text[p..i].chars().next().is_some_and(|c| c.is_whitespace()) {
            i = p;
        } else {
            break;
        }
    }
    if i == 0 {
        return 0;
    }
    let first = text[prev_boundary(text, i)..i].chars().next().unwrap();
    let wordy = is_word_char(first);
    while i > 0 {
        let p = prev_boundary(text, i);
        let c = text[p..i].chars().next().unwrap();
        if c.is_whitespace() || is_word_char(c) != wordy {
            break;
        }
        i = p;
    }
    i
}

fn word_right(text: &str, offset: usize) -> usize {
    let mut i = clamp_boundary(text, offset);
    while i < text.len() {
        let c = text[i..].chars().next().unwrap();
        if c.is_whitespace() {
            i += c.len_utf8();
        } else {
            break;
        }
    }
    if i >= text.len() {
        return text.len();
    }
    let wordy = is_word_char(text[i..].chars().next().unwrap());
    while i < text.len() {
        let c = text[i..].chars().next().unwrap();
        if c.is_whitespace() || is_word_char(c) != wordy {
            break;
        }
        i += c.len_utf8();
    }
    i
}

fn word_bounds(text: &str, offset: usize) -> (usize, usize) {
    if text.is_empty() {
        return (0, 0);
    }
    // Hostile/stale offsets must not panic on a non-boundary.
    let offset = clamp_boundary(text, offset);
    // Probe the char at the offset, or just before it at line end.
    let probe = if offset < text.len() && !text[offset..].starts_with('\n') {
        offset
    } else if offset > 0 {
        prev_boundary(text, offset)
    } else {
        offset
    };
    let Some(c) = text[probe..].chars().next() else {
        return (offset, offset);
    };
    if c.is_whitespace() {
        return (probe, probe + c.len_utf8());
    }
    let wordy = is_word_char(c);
    let mut a = probe;
    while a > 0 {
        let p = prev_boundary(text, a);
        let pc = text[p..a].chars().next().unwrap();
        if pc.is_whitespace() || is_word_char(pc) != wordy {
            break;
        }
        a = p;
    }
    let mut b = probe + c.len_utf8();
    while b < text.len() {
        let nc = text[b..].chars().next().unwrap();
        if nc.is_whitespace() || is_word_char(nc) != wordy {
            break;
        }
        b += nc.len_utf8();
    }
    (a, b)
}

// ------------------------------------------------------------------
// Editor (tabs)
// ------------------------------------------------------------------

pub struct Editor {
    pub tabs: Vec<Document>,
    pub active: usize,
    untitled_seq: usize,
}

impl Default for Editor {
    fn default() -> Self {
        Self::new()
    }
}

impl Editor {
    pub fn new() -> Editor {
        let mut e = Editor {
            tabs: Vec::new(),
            active: 0,
            untitled_seq: 0,
        };
        e.new_tab();
        e
    }

    pub fn new_tab(&mut self) -> usize {
        self.untitled_seq += 1;
        self.tabs.push(Document::untitled(self.untitled_seq));
        self.active = self.tabs.len() - 1;
        self.active
    }

    /// Open a file, or focus its tab if already open. Returns the
    /// tab index, or an error string for the status bar.
    pub fn open_path(&mut self, path: PathBuf) -> Result<usize, String> {
        let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        for (i, doc) in self.tabs.iter().enumerate() {
            if let Some(p) = &doc.path {
                let existing = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                if existing == canon {
                    self.active = i;
                    return Ok(i);
                }
            }
        }
        let bytes = read_file_capped(&path)?;
        // Encoding-aware decode: UTF-16 files contain NUL bytes
        // legitimately, so the binary check runs on decoded text.
        let doc = Document::from_bytes(path.clone(), &bytes)?;
        // Reuse a pristine untitled tab instead of piling up empties.
        if self.tabs.len() == 1
            && self.tabs[0].path.is_none()
            && self.tabs[0].text.is_empty()
            && !self.tabs[0].dirty
        {
            self.tabs[0] = doc;
            self.active = 0;
            return Ok(0);
        }
        self.tabs.push(doc);
        self.active = self.tabs.len() - 1;
        Ok(self.active)
    }

    /// Close a tab. The editor always keeps at least one tab open.
    pub fn close_tab(&mut self, idx: usize) {
        if idx >= self.tabs.len() {
            return;
        }
        // `active` is pub; a forged value must not survive.
        self.active = self.active.min(self.tabs.len() - 1);
        self.tabs.remove(idx);
        if self.tabs.is_empty() {
            self.new_tab();
            return;
        }
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        } else if idx < self.active {
            self.active -= 1;
        }
    }

    pub fn cycle(&mut self, forward: bool) {
        if self.tabs.len() < 2 {
            return;
        }
        // Clamp first: a forged active == usize::MAX overflowed
        // the +1 (debug panic) before the modulo could help.
        let active = self.active.min(self.tabs.len() - 1);
        self.active = if forward {
            (active + 1) % self.tabs.len()
        } else {
            (active + self.tabs.len() - 1) % self.tabs.len()
        };
    }

    pub fn doc(&self) -> &Document {
        // `tabs` is pub: a forged empty list must not panic
        // (len - 1 underflow / index). Report a shared empty
        // document; doc_mut reseeds a real tab.
        if self.tabs.is_empty() {
            static EMPTY: std::sync::OnceLock<Document> = std::sync::OnceLock::new();
            return EMPTY.get_or_init(|| Document::untitled(0));
        }
        &self.tabs[self.active.min(self.tabs.len() - 1)]
    }

    pub fn doc_mut(&mut self) -> &mut Document {
        if self.tabs.is_empty() {
            self.new_tab();
        }
        self.active = self.active.min(self.tabs.len() - 1);
        &mut self.tabs[self.active]
    }

    pub fn any_dirty(&self) -> bool {
        self.tabs.iter().any(|d| d.dirty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> Document {
        let mut d = Document::untitled(1);
        d.text = text.to_string();
        d
    }

    #[test]
    fn typing_coalesces_undo() {
        let mut d = doc("");
        for c in "hello".chars() {
            d.insert(&c.to_string());
        }
        assert_eq!(d.text, "hello");
        assert!(d.undo());
        assert_eq!(d.text, "");
        assert!(d.redo());
        assert_eq!(d.text, "hello");
    }

    #[test]
    fn selection_replace_and_backspace() {
        let mut d = doc("hello world");
        d.anchor = 6;
        d.cursor = 11;
        assert_eq!(d.selected_text(), "world");
        d.insert("crabby");
        assert_eq!(d.text, "hello crabby");
        d.select_all();
        d.backspace();
        assert_eq!(d.text, "");
        assert!(d.undo());
        assert_eq!(d.text, "hello crabby");
    }

    #[test]
    fn auto_indent_newline() {
        let mut d = doc("fn main() {");
        d.cursor = d.text.len();
        d.anchor = d.cursor;
        d.insert_newline();
        assert_eq!(d.text, "fn main() {\n    ");
        let mut p = doc("    if x:");
        p.cursor = p.text.len();
        p.anchor = p.cursor;
        p.insert_newline();
        assert_eq!(p.text, "    if x:\n        ");
    }

    #[test]
    fn movement_and_smart_home() {
        let mut d = doc("    let x = 1;\nsecond line");
        d.cursor = 10;
        d.anchor = 10;
        d.move_home(false);
        assert_eq!(d.line_col(d.cursor), (0, 4));
        d.move_home(false);
        assert_eq!(d.line_col(d.cursor), (0, 0));
        d.move_vertical(1, false);
        assert_eq!(d.line_col(d.cursor).0, 1);
        d.move_end(false);
        assert_eq!(d.selected_text(), "");
        assert_eq!(d.line_col(d.cursor), (1, 11));
    }

    #[test]
    fn vertical_movement_skips_folded_lines() {
        let mut d = Document::from_path(
            PathBuf::from("a.rs"),
            "fn f() {\n    a();\n    b();\n}\nfn g() {}\n".into(),
        );
        let folds = compute_folds(&d);
        d.folds.toggle_at(&folds, 0);
        d.cursor = 0;
        d.anchor = 0;
        // Down steps over the folded body to the closing line.
        d.move_vertical(1, false);
        assert_eq!(d.line_col(d.cursor).0, 3);
        d.move_vertical(-1, false);
        assert_eq!(d.line_col(d.cursor).0, 0);
        // Extending a selection across the fold spans hidden text.
        d.move_vertical(2, true);
        assert_eq!(d.line_col(d.cursor).0, 4);
        assert!(d.selected_text().contains("a();"));
    }

    #[test]
    fn unicode_boundaries() {
        let mut d = doc("aé🦀b");
        d.cursor = d.text.len();
        d.anchor = d.cursor;
        d.move_left(false);
        d.move_left(false);
        assert_eq!(&d.text[d.cursor..], "🦀b");
        d.backspace();
        assert_eq!(d.text, "a🦀b");
    }

    #[test]
    fn word_ops() {
        let mut d = doc("foo_bar baz.qux");
        d.cursor = d.text.len();
        d.anchor = d.cursor;
        d.move_word_left(false);
        assert_eq!(&d.text[d.cursor..], "qux");
        d.select_word_at(2);
        assert_eq!(d.selected_text(), "foo_bar");
        let mut e = doc("hello world  ");
        e.cursor = e.text.len();
        e.anchor = e.cursor;
        e.delete_word_back();
        assert_eq!(e.text, "hello ");
    }

    #[test]
    fn goto_line_col_clamps_and_parses() {
        let mut d = doc("one\ntwo three\nfour");
        assert_eq!(d.goto_line_col(2, Some(5)), (1, 4));
        assert_eq!(&d.text[d.cursor..], "three\nfour");
        assert!(!d.has_selection());
        // Past-the-end line/column clamp instead of panicking.
        assert_eq!(d.goto_line_col(999, Some(999)), (2, 4));
        assert_eq!(d.goto_line_col(0, None), (0, 0));
        assert_eq!(Document::parse_goto("42"), Some((42, None)));
        assert_eq!(Document::parse_goto(" 42:7 "), Some((42, Some(7))));
        assert_eq!(Document::parse_goto("42,7"), Some((42, Some(7))));
        assert_eq!(Document::parse_goto("42 7"), Some((42, Some(7))));
        assert_eq!(Document::parse_goto(""), None);
        assert_eq!(Document::parse_goto("0"), None);
        assert_eq!(Document::parse_goto("abc"), None);
        assert_eq!(Document::parse_goto("1:0"), None);
        assert_eq!(Document::parse_goto("99999999999999999999"), None);
    }

    #[test]
    fn duplicate_and_delete_line() {
        let mut d = doc("one\ntwo\nthree");
        d.cursor = 5;
        d.anchor = 5;
        d.duplicate_line();
        assert_eq!(d.text, "one\ntwo\ntwo\nthree");
        assert_eq!(d.line_col(d.cursor).0, 2);
        d.delete_line();
        assert_eq!(d.text, "one\ntwo\nthree");
    }

    #[test]
    fn indent_outdent_and_comment() {
        let mut d = Document::from_path(PathBuf::from("x.rs"), "let a = 1;\nlet b = 2;".into());
        d.select_all();
        d.indent(false);
        assert_eq!(d.text, "    let a = 1;\n    let b = 2;");
        d.indent(true);
        assert_eq!(d.text, "let a = 1;\nlet b = 2;");
        d.select_all();
        assert!(d.toggle_comment());
        assert_eq!(d.text, "// let a = 1;\n// let b = 2;");
        d.select_all();
        assert!(d.toggle_comment());
        assert_eq!(d.text, "let a = 1;\nlet b = 2;");
    }

    #[test]
    fn find_case_and_whole_word() {
        let d = doc("Cat cat scatter CAT");
        assert_eq!(d.find_all("cat", false, false).len(), 4);
        assert_eq!(d.find_all("cat", true, false).len(), 2); // "cat" + s-cat-ter
        assert_eq!(d.find_all("cat", false, true).len(), 3);
        assert!(d.find_all("", false, false).is_empty());
    }

    #[test]
    fn find_next_wraps_and_replace_all_one_undo() {
        let mut d = doc("a b a b a");
        d.cursor = 8;
        d.anchor = 8;
        let (idx, total) = d.find_next("a", true, true, true).unwrap();
        assert_eq!((idx, total), (2, 3));
        let (idx, _) = d.find_next("a", true, true, true).unwrap();
        assert_eq!(idx, 0, "wraps to first");
        assert_eq!(d.replace_all("a", "z", true, true), 3);
        assert_eq!(d.text, "z b z b z");
        assert!(d.undo());
        assert_eq!(d.text, "a b a b a");
    }

    #[test]
    fn replace_current_advances() {
        let mut d = doc("x x x");
        d.find_next("x", true, true, true);
        assert!(d.replace_current("x", "y", true, true));
        assert_eq!(d.text, "y x x");
        assert_eq!(d.selected_text(), "x");
    }

    #[test]
    fn language_detect() {
        assert_eq!(Language::detect(Some(Path::new("a/b.rs"))), Language::Rust);
        assert_eq!(
            Language::detect(Some(Path::new("Cargo.toml"))),
            Language::Toml
        );
        assert_eq!(
            Language::detect(Some(Path::new("README.md"))),
            Language::Markdown
        );
        assert_eq!(Language::detect(None), Language::Plain);
    }

    #[test]
    fn highlight_rust() {
        let lines = highlight("fn main() { let s = \"hi // x\"; } // done", Language::Rust);
        let kinds: Vec<TokenKind> = lines[0].iter().map(|s| s.kind).collect();
        assert!(kinds.contains(&TokenKind::Keyword), "{kinds:?}");
        assert!(kinds.contains(&TokenKind::String), "{kinds:?}");
        assert!(kinds.contains(&TokenKind::Comment), "{kinds:?}");
        assert!(kinds.contains(&TokenKind::Function), "{kinds:?}");
        // The // inside the string must not start the comment.
        let comment = lines[0]
            .iter()
            .find(|s| s.kind == TokenKind::Comment)
            .unwrap();
        assert_eq!(
            &"fn main() { let s = \"hi // x\"; } // done"[comment.start..],
            "// done"
        );
    }

    #[test]
    fn highlight_block_comment_across_lines_and_lifetime() {
        let lines = highlight(
            "let a = 1; /* start\nmiddle\nend */ let b = 2;",
            Language::Rust,
        );
        assert!(lines[1].iter().any(|s| s.kind == TokenKind::Comment));
        assert!(lines[2].iter().any(|s| s.kind == TokenKind::Keyword));
        let lt = highlight("fn f<'a>(x: &'a str) -> char { 'x' }", Language::Rust);
        // 'x' is a char literal string; 'a lifetimes are not.
        let strings: Vec<&Span> = lt[0]
            .iter()
            .filter(|s| s.kind == TokenKind::String)
            .collect();
        assert_eq!(strings.len(), 1);
    }

    #[test]
    fn highlight_markdown_and_json() {
        let md = highlight(
            "# Title\nsee `code` and [x](https://e.dev)",
            Language::Markdown,
        );
        assert_eq!(md[0][0].kind, TokenKind::Heading);
        assert!(md[1].iter().any(|s| s.kind == TokenKind::String));
        assert!(md[1].iter().any(|s| s.kind == TokenKind::Link));
        let js = highlight("{\"name\": \"crabby\", \"n\": 42}", Language::Json);
        assert!(js[0].iter().any(|s| s.kind == TokenKind::Property));
        assert!(js[0].iter().any(|s| s.kind == TokenKind::Number));
    }

    #[test]
    fn apply_formatted_text_one_undo_step_and_caret_mapping() {
        use crate::lsp::{apply_text_edits, map_offset_through_edits, Position, Range, TextEdit};
        let edit = |sc: u32, ec: u32, new_text: &str| TextEdit {
            range: Range {
                start: Position {
                    line: 0,
                    character: sc,
                },
                end: Position {
                    line: 0,
                    character: ec,
                },
            },
            new_text: new_text.to_string(),
        };
        // Unchanged text: no undo step, no dirty flag.
        let mut d = doc("fn main() {}\n");
        assert!(!d.apply_formatted_text("fn main() {}\n".into(), 0, 0));
        assert!(!d.dirty);
        assert!(!d.undo());

        // Formatter edits: collapse the double space, break the
        // body onto its own indented line. The caret sits on
        // `println` and must stay on it; the anchor at 0 stays.
        let mut d = doc("fn  main( ) { println!(\"x\"); }\n");
        let caret = d.text.find("println").unwrap();
        d.anchor = 0;
        d.cursor = caret;
        let edits = vec![
            edit(2, 4, " "),
            edit(8, 14, "() {\n    "),
            edit(28, 30, "\n}"),
        ];
        let formatted = apply_text_edits(&d.text, &edits).unwrap();
        assert_eq!(formatted, "fn main() {\n    println!(\"x\");\n}\n");
        let mapped_cursor = map_offset_through_edits(&d.text, &edits, d.cursor).unwrap();
        let mapped_anchor = map_offset_through_edits(&d.text, &edits, d.anchor).unwrap();
        assert!(d.apply_formatted_text(formatted, mapped_cursor, mapped_anchor));
        assert!(d.dirty);
        assert_eq!(d.anchor, 0);
        assert_eq!(&d.text[d.cursor..d.cursor + 7], "println");
        // One undo restores text AND caret/anchor; redo reapplies.
        assert!(d.undo());
        assert_eq!(d.text, "fn  main( ) { println!(\"x\"); }\n");
        assert_eq!(d.cursor, caret);
        assert!(d.redo());
        assert_eq!(&d.text[d.cursor..d.cursor + 7], "println");
    }

    #[test]
    fn tabs_open_dedupe_close() {
        let dir = std::env::temp_dir().join(format!("crabby-edit-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.rs");
        std::fs::write(&f, "fn a() {}\r\n").unwrap();
        let mut e = Editor::new();
        let i = e.open_path(f.clone()).unwrap();
        assert_eq!(e.tabs.len(), 1, "pristine untitled reused");
        assert_eq!(e.doc().text, "fn a() {}\n", "CRLF normalised");
        e.new_tab();
        assert_eq!(e.tabs.len(), 2);
        let again = e.open_path(f.clone()).unwrap();
        assert_eq!(again, i, "already-open file focuses its tab");
        assert_eq!(e.tabs.len(), 2);
        e.close_tab(0);
        e.close_tab(0);
        assert_eq!(e.tabs.len(), 1, "always one tab");
        let bin = dir.join("b.bin");
        std::fs::write(&bin, [1u8, 0, 2]).unwrap();
        assert!(e.open_path(bin).is_err());
        // UTF-16LE + CRLF (PowerShell Out-File) opens and saves
        // back byte-identical in encoding + line ending.
        let ps = dir.join("script.ps1");
        let (bytes, _) = encoding::encode("Get-ChildItem\n", Encoding::Utf16Le, LineEnding::CrLf);
        std::fs::write(&ps, &bytes).unwrap();
        e.open_path(ps).unwrap();
        assert_eq!(e.doc().text, "Get-ChildItem\n");
        assert_eq!(e.doc().encoding, Encoding::Utf16Le);
        assert_eq!(e.doc().line_ending, LineEnding::CrLf);
        assert_eq!(e.doc().to_bytes().0, bytes);
        // Oversized file (sparse, so no real 32 MiB write):
        // refused whole by the capped read, never truncated
        // into a tab.
        let big = dir.join("big.txt");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_FILE_BYTES + 1).unwrap();
        drop(f);
        let err = read_file_capped(&big).unwrap_err();
        assert!(err.contains("larger than"), "{err}");
        let tabs_before = e.tabs.len();
        assert!(e.open_path(big).is_err());
        assert_eq!(e.tabs.len(), tabs_before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regex_find_anchors_case_and_empty_matches() {
        let d = doc("Foo foo\nbar FOO\nfoo");
        assert_eq!(d.find_all_regex("foo", false).unwrap().len(), 4);
        assert_eq!(d.find_all_regex("foo", true).unwrap().len(), 2);
        // ^/$ are line anchors; . does not cross lines.
        assert_eq!(d.find_all_regex("^foo", false).unwrap().len(), 2);
        assert_eq!(d.find_all_regex("foo$", false).unwrap().len(), 3);
        assert_eq!(d.find_all_regex("Foo.*FOO", true).unwrap().len(), 0);
        // Empty matches advance one char and terminate.
        let d2 = doc("ab");
        assert_eq!(
            d2.find_all_regex("x*", true).unwrap(),
            vec![(0, 0), (1, 1), (2, 2)]
        );
        // Unsupported / invalid patterns are errors, not literals.
        assert!(d.find_all_regex("(?=foo)", true).is_err());
        assert!(d.find_all_regex("(foo", true).is_err());
        assert_eq!(d.find_all_regex("", true).unwrap().len(), 0);
    }

    #[test]
    fn regex_replace_expands_captures_and_is_one_undo() {
        let mut d = doc("2026-12-17 and 2025-01-02");
        let n = d
            .replace_all_regex(r"(\d{4})-(\d{2})-(\d{2})", "$3/$2/$1", true)
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(d.text, "17/12/2026 and 02/01/2025");
        assert!(d.undo());
        assert_eq!(d.text, "2026-12-17 and 2025-01-02");
        // $$, $&, ${name}, non-participating group, $12 rule.
        let mut d = doc("key=value");
        d.replace_all_regex(r"(?<k>\w+)=(\w+)(x)?", "${k}:$2$3 $$ $&", true)
            .unwrap();
        assert_eq!(d.text, "key:value $ key=value");
        let mut d = doc("ab");
        d.replace_all_regex("(a)(b)", "$12", true).unwrap();
        assert_eq!(d.text, "a2", "no group 12: $1 + literal 2");
        // Nonexistent group stays literal (JS): $9 with only
        // two groups must not be eaten, and no second digit
        // is consumed. A group that exists but did not
        // participate still expands to nothing (above).
        for (repl, want) in [
            ("$9", "$9"),
            ("$99", "$99"),
            ("$3x", "$3x"),
            ("cost $9.99", "cost $9.99"),
            ("${9}", "${9}"),
            ("$2$9$1", "b$9a"),
        ] {
            let mut d = doc("ab");
            d.replace_all_regex("(a)(b)", repl, true).unwrap();
            assert_eq!(d.text, want, "replacement {repl:?}");
        }
        // Error changes nothing.
        let mut d = doc("abc");
        assert!(d.replace_all_regex("(?=a)", "x", true).is_err());
        assert_eq!(d.text, "abc");
        assert!(!d.dirty);
    }

    #[test]
    fn replace_all_many_matches_single_pass() {
        // Large match count: correctness across the whole
        // document (the old per-match rebuild/memmove shape
        // was O(matches x doc); this pins the result the
        // single-pass build must produce, incl. empty-match
        // adjacency and one-undo).
        let mut d = doc(&"ab ".repeat(20_000));
        let n = d.replace_all_regex("(a)(b)", "$2$1", true).unwrap();
        assert_eq!(n, 20_000);
        assert_eq!(d.text, "ba ".repeat(20_000));
        assert!(d.undo());
        assert_eq!(d.text, "ab ".repeat(20_000));
        // Empty matches at every position.
        let mut d = doc(&"x".repeat(5_000));
        let n = d.replace_all_regex("y*", "-", true).unwrap();
        assert_eq!(n, 5_001);
        assert_eq!(d.text, "-x".repeat(5_000) + "-");
        // Plain replace-all, many matches.
        let mut d = doc(&"foo bar ".repeat(20_000));
        assert_eq!(d.replace_all("foo", "bazqux", true, true), 20_000);
        assert_eq!(d.text, "bazqux bar ".repeat(20_000));
        assert!(d.undo());
        assert_eq!(d.text, "foo bar ".repeat(20_000));
    }

    #[test]
    fn regex_find_next_and_replace_current() {
        let mut d = doc("a1 b2 a3");
        assert_eq!(
            d.find_next_regex(r"[a-z]\d", true, true).unwrap(),
            Some((0, 3))
        );
        assert_eq!(d.selection(), (0, 2));
        assert!(d
            .replace_current_regex(r"([a-z])(\d)", "$2$1", true)
            .unwrap());
        assert_eq!(d.text, "1a b2 a3");
        assert_eq!(d.selection(), (3, 5), "advanced to next match");
    }

    #[test]
    fn sort_join_move_lines() {
        let mut d = doc("banana\nApple\ncherry\n");
        assert!(d.sort_lines(false));
        assert_eq!(d.text, "Apple\nbanana\ncherry\n", "final newline stays");
        assert!(d.sort_lines(true));
        assert_eq!(d.text, "cherry\nbanana\nApple\n");
        assert!(d.undo());
        assert_eq!(d.text, "Apple\nbanana\ncherry\n");
        // Selection limits the span.
        let mut d = doc("z\nb\na\ny\n");
        d.anchor = d.offset_of(1, 0);
        d.cursor = d.offset_of(2, 1);
        assert!(d.sort_lines(false));
        assert_eq!(d.text, "z\na\nb\ny\n");
        // Join caret line with next.
        let mut d = doc("hello   \n    world\nnext\n");
        assert!(d.join_lines());
        assert_eq!(d.text, "hello world\nnext\n");
        // Move block down/up, edges are no-ops.
        let mut d = doc("a\nb\nc\n");
        d.cursor = d.offset_of(0, 0);
        d.anchor = d.cursor;
        assert!(!d.move_lines(false));
        assert!(d.move_lines(true));
        assert_eq!(d.text, "b\na\nc\n");
        assert_eq!(d.line_col(d.cursor).0, 1, "selection follows block");
        assert!(d.move_lines(true));
        assert_eq!(d.text, "b\nc\na\n");
        assert!(!d.move_lines(true), "last line cannot move down");
    }

    #[test]
    fn case_trim_final_newline() {
        let mut d = doc("hello brave world");
        d.cursor = 2;
        d.anchor = 2;
        assert!(d.transform_case(CaseTransform::Upper));
        assert_eq!(d.text, "HELLO brave world", "word at caret");
        d.anchor = 0;
        d.cursor = d.text.len();
        assert!(d.transform_case(CaseTransform::Title));
        assert_eq!(d.text, "Hello Brave World");
        assert!(d.transform_case(CaseTransform::Lower));
        assert_eq!(d.text, "hello brave world");
        let mut d = doc("a  \nb\t\nc\n");
        assert_eq!(d.trim_trailing_whitespace(), 2);
        assert_eq!(d.text, "a\nb\nc\n");
        assert_eq!(d.trim_trailing_whitespace(), 0);
        let mut d = doc("no newline");
        assert!(d.ensure_final_newline());
        assert_eq!(d.text, "no newline\n");
        assert!(!d.ensure_final_newline());
        assert!(!doc("").ensure_final_newline());
    }

    #[test]
    fn bracket_match_skips_strings_and_comments() {
        let text = "fn f() { let s = \"}\"; /* } */ if (x) { y(); } }\n";
        let mut d = doc(text);
        d.path = Some(PathBuf::from("a.rs"));
        d.cursor = text.find('{').unwrap();
        d.anchor = d.cursor;
        assert_eq!(d.matching_bracket(), Some(text.rfind('}').unwrap()));
        assert!(d.jump_to_matching_bracket());
        assert_eq!(d.cursor, text.rfind('}').unwrap());
        // Caret on a bracket, and just after a closing bracket.
        d.cursor = text.find('(').unwrap();
        assert_eq!(d.matching_bracket(), Some(text.find(')').unwrap()));
        d.cursor = text.find(')').unwrap() + 1;
        assert_eq!(d.matching_bracket(), Some(text.find('(').unwrap()));
        // Unmatched / non-bracket.
        let mut d = doc("fn f( {\n");
        d.path = Some(PathBuf::from("a.rs"));
        d.cursor = 5;
        assert_eq!(d.matching_bracket(), None);
        d.cursor = 0;
        assert_eq!(d.matching_bracket(), None);
    }

    #[test]
    fn indent_detection() {
        assert_eq!(detect_indent("a\nb\n"), IndentStyle::None);
        assert_eq!(detect_indent("a\n\tb\n\t\tc\n"), IndentStyle::Tabs);
        assert_eq!(
            detect_indent("a\n    b\n        c\n    d\n"),
            IndentStyle::Spaces(4)
        );
        assert_eq!(
            detect_indent("a\n  b\n    c\n  d\n"),
            IndentStyle::Spaces(2)
        );
        assert_eq!(
            detect_indent("\ta\n\tb\n    c\n    d\n"),
            IndentStyle::Mixed
        );
    }

    #[test]
    fn caret_and_delete_step_graphemes() {
        let mut d = doc("e\u{301}\u{1f1fa}\u{1f1f8}x");
        d.cursor = d.text.len();
        d.anchor = d.cursor;
        d.move_left(false);
        assert_eq!(d.cursor, d.text.len() - 1);
        d.move_left(false);
        assert_eq!(
            &d.text[d.cursor..],
            "\u{1f1fa}\u{1f1f8}x",
            "flag is one step"
        );
        d.backspace();
        assert_eq!(d.text, "\u{1f1fa}\u{1f1f8}x", "backspace took e + accent");
        d.cursor = 0;
        d.anchor = 0;
        d.delete_forward();
        assert_eq!(d.text, "x", "delete took the whole flag");
    }

    #[test]
    fn proof6_forged_caret_ops_do_not_panic() {
        // Pub cursor/anchor can hold stale/forged offsets (past
        // the end, mid-char); no editing op may panic on them.
        let mut d = doc("aé🦀b\nsecond");
        d.cursor = usize::MAX;
        d.anchor = 2; // inside 'é'
        assert_eq!(d.selected_text(), "é🦀b\nsecond");
        d.insert("x");
        assert_eq!(d.text, "ax");
        d.cursor = usize::MAX;
        d.anchor = usize::MAX;
        d.backspace();
        assert_eq!(d.text, "a");
        d.cursor = 0;
        d.anchor = 0;
        d.delete_forward();
        assert_eq!(d.text, "");
        let mut d = doc("one\ntwo");
        d.cursor = usize::MAX;
        d.anchor = usize::MAX;
        d.insert_newline();
        assert!(d.text.starts_with("one\ntwo\n"));
        d.move_vertical(isize::MAX, false);
        assert_eq!(d.line_col(d.cursor).0, d.line_count() - 1);
        d.move_vertical(isize::MIN, false);
        assert_eq!(d.line_col(d.cursor).0, 0);
        // Forged active tab index must not panic doc()/cycle().
        let mut e = Editor::new();
        e.new_tab();
        e.active = usize::MAX;
        let _ = e.doc().title();
        e.cycle(true);
        assert!(e.active < e.tabs.len());
        e.active = usize::MAX;
        e.close_tab(0);
        assert!(e.active < e.tabs.len());
    }

    #[test]
    fn proof6_find_all_adversarial_and_correct() {
        // Naive scan was O(doc x query): 200k x 5k here.
        let d = doc(&"a".repeat(200_000));
        let q = format!("{}b", "a".repeat(5_000));
        assert!(d.find_all(&q, true, false).is_empty());
        assert!(d.find_all(&q, false, false).is_empty());
        // Semantics preserved: case folding (incl. multi-char
        // lowercase), whole-word, non-overlapping.
        let d = doc("K k \u{212a} İ i̇ aa aaa");
        assert_eq!(d.find_all("k", false, true).len(), 3);
        assert_eq!(d.find_all("i̇", false, false).len(), 1);
        assert_eq!(d.find_all("aa", true, false).len(), 2);
        assert_eq!(d.find_all("aa", true, true).len(), 1);
        let mut d = doc(&"a ".repeat(50_000));
        assert_eq!(d.find_next("a", true, true, true), Some((0, 50_000)));
    }

    #[test]
    fn proof6_line_ops_whole_document_linear() {
        // Per-line line_range rescans + per-line replace_range
        // made whole-document line ops quadratic in line count.
        let text: String = (0..60_000).map(|i| format!("line{i}  \n")).collect();
        let mut d = Document::from_path(PathBuf::from("x.rs"), text.clone());
        d.select_all();
        d.indent(false);
        assert!(d.text.starts_with("    line0"));
        d.select_all();
        d.indent(true);
        assert!(d.text.starts_with("line0"));
        d.select_all();
        assert!(d.toggle_comment());
        assert!(d.text.starts_with("// line0"));
        assert_eq!(d.trim_trailing_whitespace(), 60_000);
        let mut d = doc(&text);
        d.cursor = 0;
        d.anchor = 0;
        assert!(d.move_lines(true));
        assert!(d.text.starts_with("line1"));
        let mut d = doc(&text);
        d.select_all();
        assert!(d.join_lines());
        assert!(!d.text.trim_end().contains('\n'));
    }

    #[test]
    fn proof6_markdown_link_flood_linear() {
        // Every '[' rescanned for "](" to end of line.
        let line = "[".repeat(100_000);
        assert!(highlight(&line, Language::Markdown)[0].is_empty());
        let line = "[a](x".repeat(20_000);
        assert!(highlight(&line, Language::Markdown)[0].is_empty());
        // Real links still highlight.
        let spans = highlight("see [x](https://e.dev) end", Language::Markdown);
        assert!(spans[0].iter().any(|s| s.kind == TokenKind::Link));
    }

    #[test]
    fn proof6_read_file_capped_extreme_cap() {
        let dir = std::env::temp_dir().join(format!("crabby-proof6-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.txt");
        std::fs::write(&path, b"hello").unwrap();
        // cap + 1 overflowed at u64::MAX (panic in debug,
        // take(0) false-empty success in release).
        assert_eq!(read_file_capped_to(&path, u64::MAX).unwrap(), b"hello");
        let err = read_file_capped_to(&path, 3).unwrap_err();
        assert!(err.contains("3 bytes"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn proof8_highlight_html_tag_flood_and_undo_budget_and_empty_editor() {
        // Every '<' with no later '>' rescanned to end of line.
        let text = "<".repeat(400_000);
        let spans = highlight(&text, Language::Html);
        assert_eq!(spans.len(), 1);
        // Undo snapshots are full-text clones capped only by
        // count (200): a 1MiB document retained ~200MiB.
        let mut d = doc(&"a".repeat(1_000_000));
        for i in 0..100 {
            d.cursor = d.text.len();
            d.anchor = d.cursor;
            d.insert(if i % 2 == 0 { "b" } else { "c" });
            d.break_coalesce();
        }
        let mut undos = 0usize;
        while d.undo() {
            undos += 1;
        }
        assert!(undos < 100, "undo retained {undos} 1MiB snapshots");
        assert!(undos >= 8, "undo budget too tight: {undos}");
        // Forged empty tab list panicked doc()/doc_mut().
        let mut editor = Editor::new();
        editor.tabs.clear();
        assert_eq!(editor.doc().text, "");
        editor.doc_mut().insert("x");
        assert_eq!(editor.doc().text, "x");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_apply_formatted_text_respects_undo_byte_cap() {
        let a = "a".repeat(17 * 1024 * 1024);
        let b = "b".repeat(17 * 1024 * 1024);
        let mut doc = Document::from_path(PathBuf::from("t.txt"), a.clone());
        for text in [b.clone(), a.clone(), b.clone(), a.clone(), b] {
            assert!(doc.apply_formatted_text(text, 0, 0));
        }
        let retained: usize = doc.undo.iter().map(|s| s.text.len()).sum();
        assert!(
            retained <= MAX_UNDO_SNAPSHOT_BYTES,
            "retained {retained} undo bytes"
        );
    }
    #[test]
    fn proof14_replace_all_expansion_cap_refuses_whole() {
        let mut doc = Document::from_path(PathBuf::from("t.txt"), "a".repeat(20_000));
        let replacement = "x".repeat(1024);
        assert_eq!(doc.replace_all("a", &replacement, true, false), 0);
        assert_eq!(doc.text.len(), 20_000);
        assert!(doc.text.starts_with('a'));
    }
}
