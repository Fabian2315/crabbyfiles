//! Overlay query-understanding chips: the rendering model
//! for `explain` + `query_recovery` in the search overlay.
//!
//! The gap this fills: both layers were wired only into the
//! agent facade (`AgentApi::explain_query`), so in the real
//! overlay a broken operator (`exts:pdf`, `size:garbage`,
//! contradictory filters) or a zero-result query showed a
//! bare empty list with no reason, no fix, and no widening
//! rewrite, and the category chips carried no facet counts.
//! This module is the pure, bounded model the overlay draws:
//!
//! - explanation chips (scope, terms, phrases, exclusions,
//!   operators, conversion) for a non-empty query;
//! - diagnostic chips (severity + kind, first message as the
//!   headline) with a clickable fix chip when the diagnostic
//!   carries a rewritten query;
//! - zero-result recovery chips: relaxation rewrites plus
//!   typo suggestions, each applying its rewritten query.
//!
//! Scope prefixes (`app:`, `file:`, `>`, ...) are stripped
//! before diagnosis so they are not misreported as unknown
//! operators, and re-attached to every fix/relaxation query
//! so applying a chip never silently drops the user's scope.
//! Suggestion vocabulary is the caller's responsibility: the
//! overlay passes non-clipboard, non-sensitive titles only
//! (`Engine::suggestion_titles`), so clipboard text can never
//! leak into a suggestion chip. Labels are sanitised (control
//! and format/bidi characters stripped, whitespace collapsed,
//! length-bounded with an ellipsis) because they echo query
//! text back into rendered chrome. Nothing here executes,
//! opens paths, or invents query text: every actionable chip
//! carries a rewrite built from the user's own tokens by
//! `query_recovery` / `explain::suggest_corrections`.

use crate::explain::{explain_query, facet_counts, suggest_corrections};
use crate::model::{is_format_char, parse_query, Category, ScoredItem};
use crate::query_recovery::{recovery_report, Severity};

/// Bounds so a hostile query cannot turn one keystroke into
/// unbounded chrome. Overflow collapses into one `+N more`
/// chip instead of silently dropping the tail.
pub const MAX_EXPLANATION_CHIPS: usize = 10;
pub const MAX_DIAGNOSTIC_CHIPS: usize = 4;
pub const MAX_RECOVERY_CHIPS: usize = 8;
pub const MAX_CHIP_LABEL_CHARS: usize = 44;

/// Visual tone for a chip; the overlay maps these to palette
/// colours. Kept semantic so the model stays theme-free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipTone {
    Scope,
    Term,
    Phrase,
    Exclusion,
    Operator,
    Conversion,
    Error,
    Warning,
    Info,
    Fix,
    Relaxation,
    Suggestion,
    Overflow,
}

/// What activating a chip does. Only query rewrites and
/// clearing the category filter: a chip can never launch,
/// open, or delete anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChipAction {
    /// Replace the overlay query with this rewrite.
    ApplyQuery(String),
    /// Clear the category filter (the query itself matched
    /// in other categories).
    ClearFilter,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayChip {
    pub label: String,
    pub tone: ChipTone,
    /// `Some` for fix/relaxation/suggestion chips.
    pub action: Option<ChipAction>,
}

impl OverlayChip {
    fn info(label: String, tone: ChipTone) -> Self {
        Self {
            label,
            tone,
            action: None,
        }
    }
    fn actionable(label: String, tone: ChipTone, action: ChipAction) -> Self {
        Self {
            label,
            tone,
            action: Some(action),
        }
    }
}

/// Everything the overlay draws for one query state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlayChips {
    /// Scope/term/phrase/exclusion/operator/conversion chips.
    pub explanation: Vec<OverlayChip>,
    /// Diagnostic chips plus any fix chips, in report order.
    pub diagnostics: Vec<OverlayChip>,
    /// Zero-result recovery chips (relaxations, suggestions,
    /// clear-filter). Empty when results exist.
    pub recovery: Vec<OverlayChip>,
    /// One-line reason for the empty state / diagnostic row:
    /// first error (else first warning) message, else the
    /// recovery summary on zero results.
    pub headline: Option<String>,
}

impl OverlayChips {
    /// True when there is nothing to draw (empty query, or a
    /// clean query the explanation row still describes: that
    /// case has explanation chips, so this is only the
    /// truly-empty state).
    pub fn is_empty(&self) -> bool {
        self.explanation.is_empty() && self.diagnostics.is_empty() && self.recovery.is_empty()
    }

    /// Actionable chips in display order (diagnostic fixes
    /// first, then recovery), for click hit ids and the
    /// Alt+1..8 shortcuts. Index `i` is shortcut Alt+`i+1`.
    pub fn actions(&self) -> Vec<ChipAction> {
        self.diagnostics
            .iter()
            .chain(self.recovery.iter())
            .filter_map(|chip| chip.action.clone())
            .collect()
    }
}

/// Headlines are sentences, not chips: same sanitising,
/// longer bound so the reason is not cut mid-word.
pub const MAX_HEADLINE_CHARS: usize = 220;

fn clean_headline(raw: &str) -> String {
    clean_bounded(raw, MAX_HEADLINE_CHARS)
}

/// Sanitise echoed query text for a chip label: strip control
/// and format/bidi characters, collapse whitespace, bound
/// the length with an ellipsis.
fn clean_label(raw: &str) -> String {
    clean_bounded(raw, MAX_CHIP_LABEL_CHARS)
}

fn clean_bounded(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut last_space = true; // also trims leading space
    for c in raw.chars() {
        if c.is_control() || is_format_char(c) {
            continue;
        }
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        out.push(c);
        last_space = false;
    }
    let trimmed = out.trim_end().to_string();
    if trimmed.chars().count() > max_chars {
        let kept: String = trimmed.chars().take(max_chars - 1).collect();
        format!("{}…", kept.trim_end())
    } else {
        trimmed
    }
}

/// Collapse `chips` to at most `max`, replacing the tail with
/// one `+N more` overflow chip. Actionable chips are never
/// collapsed away by this: callers bound those separately.
fn bound_chips(mut chips: Vec<OverlayChip>, max: usize) -> Vec<OverlayChip> {
    if chips.len() <= max {
        return chips;
    }
    let hidden = chips.len() - (max - 1);
    chips.truncate(max - 1);
    chips.push(OverlayChip::info(
        format!("+{hidden} more"),
        ChipTone::Overflow,
    ));
    chips
}

/// Re-attach a scope prefix to a rewritten query. Calculator
/// scope text already carries its `=` marker, so it needs no
/// prefix; action scope uses `>` with no following space in
/// the canonical spelling the overlay itself shows.
fn with_scope(scope: Option<Category>, query: &str) -> String {
    match scope {
        None | Some(Category::Calculator) => query.to_string(),
        Some(Category::Action) => format!(">{query}"),
        Some(cat) => format!("{}{query}", cat.prefix()),
    }
}

/// Build the chip model for one overlay state.
///
/// `result_count` is what the user currently sees (after the
/// category filter); `unfiltered_count` is the same query
/// without the filter, used only to offer a clear-filter
/// chip when the filter alone caused the empty list.
/// `suggestion_titles` is the typo vocabulary and must
/// already exclude clipboard/sensitive titles.
pub fn build_overlay_chips(
    raw: &str,
    result_count: usize,
    unfiltered_count: usize,
    filter: Option<Category>,
    suggestion_titles: &[&str],
) -> OverlayChips {
    if raw.trim().is_empty() {
        return OverlayChips::default();
    }
    let explanation = explain_query(raw);
    let parsed = parse_query(raw);

    // --- explanation chips ---
    let mut chips: Vec<OverlayChip> = Vec::new();
    if let Some(scope) = explanation.scope {
        chips.push(OverlayChip::info(
            clean_label(&format!("In {}", scope.label())),
            ChipTone::Scope,
        ));
    }
    for term in &explanation.terms {
        chips.push(OverlayChip::info(clean_label(term), ChipTone::Term));
    }
    for phrase in &explanation.phrases {
        chips.push(OverlayChip::info(
            clean_label(&format!("\"{phrase}\"")),
            ChipTone::Phrase,
        ));
    }
    for exclusion in &explanation.exclusions {
        chips.push(OverlayChip::info(
            clean_label(&format!("not {exclusion}")),
            ChipTone::Exclusion,
        ));
    }
    for (key, value) in &explanation.operators {
        chips.push(OverlayChip::info(
            clean_label(&format!("{key}={value}")),
            ChipTone::Operator,
        ));
    }
    if let Some(answer) = &explanation.conversion {
        chips.push(OverlayChip::info(clean_label(answer), ChipTone::Conversion));
    }
    if explanation.is_browse && explanation.scope.is_none() {
        // Only negations / nothing positive: say so instead of
        // an empty row under a non-empty query.
        chips.push(OverlayChip::info(
            "Browsing recents".to_string(),
            ChipTone::Scope,
        ));
    }
    let explanation_chips = bound_chips(chips, MAX_EXPLANATION_CHIPS);

    // --- diagnostics + recovery (scope-stripped text) ---
    // Calculator text (`=128*46`) is not index grammar; the
    // evaluator already answers or not, so do not diagnose it.
    let diagnose_text = if explanation.scope == Some(Category::Calculator) {
        ""
    } else {
        parsed.text.as_str()
    };
    let report = recovery_report(diagnose_text, result_count);

    let mut diagnostic_chips: Vec<OverlayChip> = Vec::new();
    let mut headline: Option<String> = None;
    for diagnostic in &report.diagnostics {
        // Info advisories only earn chrome on zero results;
        // errors/warnings always show, they change matching.
        if diagnostic.severity == Severity::Info && result_count > 0 {
            continue;
        }
        if headline.is_none() && diagnostic.severity != Severity::Info {
            headline = Some(clean_headline(&diagnostic.message));
        }
        let tone = match diagnostic.severity {
            Severity::Error => ChipTone::Error,
            Severity::Warning => ChipTone::Warning,
            Severity::Info => ChipTone::Info,
        };
        let label = if diagnostic.token.is_empty() {
            diagnostic.kind.label().to_string()
        } else {
            format!("{}: {}", diagnostic.kind.label(), diagnostic.token)
        };
        diagnostic_chips.push(OverlayChip::info(clean_label(&label), tone));
        if let Some(fix) = &diagnostic.fix {
            diagnostic_chips.push(OverlayChip::actionable(
                clean_label(&format!("Fix: {}", with_scope(explanation.scope, fix))),
                ChipTone::Fix,
                ChipAction::ApplyQuery(with_scope(explanation.scope, fix)),
            ));
        }
    }
    // Bound diagnostics without ever collapsing a fix chip:
    // keep every actionable chip, bound only the info ones.
    let diagnostic_chips = {
        let (actionable, info): (Vec<_>, Vec<_>) = diagnostic_chips
            .into_iter()
            .partition(|chip| chip.action.is_some());
        let mut kept = bound_chips(info, MAX_DIAGNOSTIC_CHIPS);
        kept.extend(actionable);
        kept
    };

    // --- zero-result recovery ---
    let mut recovery: Vec<OverlayChip> = Vec::new();
    if result_count == 0 {
        if filter.is_some() && unfiltered_count > 0 {
            recovery.push(OverlayChip::actionable(
                clean_label(&format!(
                    "Show all categories ({unfiltered_count} match{})",
                    if unfiltered_count == 1 { "" } else { "es" }
                )),
                ChipTone::Relaxation,
                ChipAction::ClearFilter,
            ));
        }
        for relaxation in &report.relaxations {
            if recovery.len() >= MAX_RECOVERY_CHIPS {
                break;
            }
            let query = with_scope(explanation.scope, &relaxation.query);
            // A relaxation identical to what is already typed
            // (possible after scope re-attachment) is no help.
            if query == raw.trim() {
                continue;
            }
            recovery.push(OverlayChip::actionable(
                clean_label(&format!("Try: {}", relaxation.label)),
                ChipTone::Relaxation,
                ChipAction::ApplyQuery(query),
            ));
        }
        if !explanation.is_browse {
            for suggestion in suggest_corrections(raw, suggestion_titles) {
                if recovery.len() >= MAX_RECOVERY_CHIPS {
                    break;
                }
                recovery.push(OverlayChip::actionable(
                    clean_label(&format!("Did you mean {}?", suggestion.correction)),
                    ChipTone::Suggestion,
                    ChipAction::ApplyQuery(suggestion.query),
                ));
            }
        }
        if headline.is_none() {
            headline = Some(clean_headline(&report.summary()));
        }
    }

    OverlayChips {
        explanation: explanation_chips,
        diagnostics: diagnostic_chips,
        recovery,
        headline,
    }
}

/// Category chip labels with facet counts for the overlay:
/// `All` first, then every category in `Category::ALL`
/// order, zeros included so empty categories render disabled
/// instead of disappearing. `capped` marks counts as lower
/// bounds (`60+`) when the result list hit its limit.
/// Returns `(filter, label, enabled)`; disabled only means
/// zero matches for this query, the chip stays clickable so
/// the user can still scope-browse that category.
pub fn facet_chip_labels(
    results: &[ScoredItem],
    capped: bool,
) -> Vec<(Option<Category>, String, bool)> {
    let plus = if capped { "+" } else { "" };
    let mut out = vec![(
        None,
        format!("All {}{plus}", results.len()),
        !results.is_empty(),
    )];
    for (category, count) in facet_counts(results) {
        out.push((
            Some(category),
            format!("{} {count}{plus}", category.label()),
            count > 0,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemAction, Preview, SearchItem, SourceStatus};

    fn scored(category: Category, title: &str) -> ScoredItem {
        ScoredItem {
            item: SearchItem {
                id: format!("test:{title}"),
                category,
                title: title.to_string(),
                subtitle: String::new(),
                keywords: Vec::new(),
                provider: "test".to_string(),
                status: SourceStatus::Catalog,
                sensitive: false,
                rank_hint: None,
                preview: Preview {
                    heading: title.to_string(),
                    body: Vec::new(),
                    meta: Vec::new(),
                },
                action: ItemAction::CopyText(title.to_string()),
            },
            score: 1,
            matched: Vec::new(),
            uses: 0,
            last_used_unix: 0,
        }
    }

    #[test]
    fn empty_query_has_no_chips() {
        let chips = build_overlay_chips("  ", 5, 5, None, &[]);
        assert!(chips.is_empty());
        assert!(chips.headline.is_none());
        assert!(chips.actions().is_empty());
    }

    #[test]
    fn explanation_chips_cover_scope_terms_phrase_exclusion_operator() {
        let chips = build_overlay_chips("file:report \"q3 plan\" -draft ext:pdf", 3, 3, None, &[]);
        let labels: Vec<&str> = chips.explanation.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(
            labels,
            ["In Files", "report", "\"q3 plan\"", "not draft", "ext=pdf"]
        );
        assert!(chips.diagnostics.is_empty(), "{:?}", chips.diagnostics);
        assert!(chips.recovery.is_empty());
    }

    #[test]
    fn scope_prefix_is_not_an_unknown_operator() {
        for raw in ["app:terminal", "set:appearance", "act:theme", "clip:hello"] {
            let chips = build_overlay_chips(raw, 1, 1, None, &[]);
            assert!(
                chips.diagnostics.is_empty(),
                "{raw}: {:?}",
                chips.diagnostics
            );
        }
    }

    #[test]
    fn near_miss_operator_gets_fix_chip_keeping_scope() {
        let chips = build_overlay_chips("file:exts:pdf report", 0, 0, None, &[]);
        assert!(chips.diagnostics.iter().any(|c| c.tone == ChipTone::Error));
        assert!(chips.headline.is_some());
        assert_eq!(
            chips.actions().first(),
            Some(&ChipAction::ApplyQuery("file:ext:pdf report".to_string()))
        );
    }

    #[test]
    fn headline_keeps_the_full_reason() {
        let chips = build_overlay_chips("file:exts:pdf report", 0, 0, None, &[]);
        let headline = chips.headline.expect("headline");
        assert!(headline.contains("did you mean"), "{headline}");
        assert!(headline.chars().count() <= MAX_HEADLINE_CHARS);
    }

    #[test]
    fn zero_results_offer_relaxations_and_suggestions() {
        let chips = build_overlay_chips(
            "terminl ext:pdf",
            0,
            0,
            None,
            &["Terminal", "Quarterly report.pdf"],
        );
        assert!(!chips.recovery.is_empty());
        assert!(chips.recovery.len() <= MAX_RECOVERY_CHIPS);
        assert!(chips
            .recovery
            .iter()
            .all(|c| c.action.is_some() && c.label.chars().count() <= MAX_CHIP_LABEL_CHARS));
        // Every rewrite differs from the typed query.
        for action in chips.actions() {
            if let ChipAction::ApplyQuery(query) = action {
                assert_ne!(query, "terminl ext:pdf");
                assert!(!query.is_empty());
            }
        }
        assert!(chips.headline.is_some());
    }

    #[test]
    fn typo_suggestion_chip_applies_corrected_query() {
        let chips = build_overlay_chips("terminl", 0, 0, None, &["Terminal"]);
        assert!(chips.recovery.iter().any(|c| {
            c.tone == ChipTone::Suggestion
                && c.action == Some(ChipAction::ApplyQuery("Terminal".to_string()))
        }));
    }

    #[test]
    fn filter_caused_empty_offers_clear_filter_first() {
        let chips = build_overlay_chips("report", 0, 4, Some(Category::Clipboard), &[]);
        assert_eq!(
            chips.recovery.first().map(|c| &c.action),
            Some(&Some(ChipAction::ClearFilter))
        );
        assert!(chips.recovery[0].label.contains("4 matches"));
    }

    #[test]
    fn results_present_means_no_recovery_chips() {
        let chips = build_overlay_chips("size:garbage", 2, 2, None, &[]);
        assert!(chips.recovery.is_empty());
        // The broken operator is still explained.
        assert!(chips.diagnostics.iter().any(|c| c.tone == ChipTone::Error));
    }

    #[test]
    fn labels_are_sanitised_and_bounded() {
        let hostile = format!("report\u{202e}\u{0007} {}", "x".repeat(200));
        let chips = build_overlay_chips(&hostile, 1, 1, None, &[]);
        for chip in chips.explanation.iter().chain(chips.diagnostics.iter()) {
            assert!(chip.label.chars().count() <= MAX_CHIP_LABEL_CHARS);
            assert!(!chip.label.chars().any(|c| c.is_control()));
            assert!(!chip.label.contains('\u{202e}'));
        }
    }

    #[test]
    fn explanation_overflow_collapses_to_plus_n() {
        let raw = (0..30)
            .map(|i| format!("term{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let chips = build_overlay_chips(&raw, 1, 1, None, &[]);
        assert_eq!(chips.explanation.len(), MAX_EXPLANATION_CHIPS);
        assert_eq!(chips.explanation.last().unwrap().tone, ChipTone::Overflow);
        assert!(chips.explanation.last().unwrap().label.starts_with('+'));
    }

    #[test]
    fn facet_labels_include_zeros_and_cap_marker() {
        let results = vec![
            scored(Category::App, "Terminal"),
            scored(Category::File, "a.pdf"),
        ];
        let labels = facet_chip_labels(&results, true);
        assert_eq!(labels.len(), 8);
        assert_eq!(labels[0], (None, "All 2+".to_string(), true));
        assert_eq!(
            labels[1],
            (Some(Category::App), "Apps 1+".to_string(), true)
        );
        assert_eq!(
            labels[3],
            (Some(Category::Setting), "Settings 0+".to_string(), false)
        );
        assert_eq!(
            labels[7],
            (Some(Category::SavedSearch), "Saved 0+".to_string(), false)
        );
        let uncapped = facet_chip_labels(&[], false);
        assert_eq!(uncapped[0], (None, "All 0".to_string(), false));
    }

    #[test]
    fn calculator_query_is_not_diagnosed_as_index_grammar() {
        let chips = build_overlay_chips("=128*46", 1, 1, None, &[]);
        assert!(chips.diagnostics.is_empty(), "{:?}", chips.diagnostics);
        assert_eq!(chips.explanation[0].label, "In Calculator");
    }
}
