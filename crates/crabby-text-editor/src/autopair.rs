//! Auto-closing pairs, type-over, surround and smart Enter
//! (Leap-7).
//!
//! Bracket *matching* already existed (`analysis.rs` reports,
//! `guides.rs` rainbow pairs), but the typing behaviour every
//! VS Code-class editor has — type `(` and get `()` with the
//! caret inside, type `)` over the auto-inserted closer instead
//! of doubling it, select text and type `"` to wrap it, press
//! Enter between `{` and `}` and get an indented middle line,
//! Backspace between an empty pair and delete both halves —
//! was missing as a model. This module is that behaviour as
//! pure plans: each function takes text + caret (+ selection)
//! and returns a [`TypingPlan`] the view applies as one undo
//! step. Nothing here mutates a document, so the GUI, palette
//! and agent surfaces share one definition and tests need no
//! window.
//!
//! Language rules, honestly scoped:
//! - `()`, `[]`, `{}` pair in every language.
//! - `"` pairs everywhere except plain prose after a word
//!   character (a closing quote typed after a word should not
//!   sprout a partner).
//! - `'` does **not** pair in Rust (lifetimes / char literals
//!   make it wrong more often than right), nor in Plain /
//!   Markdown prose (apostrophes), nor directly after a word
//!   character anywhere (`don't`).
//! - `` ` `` pairs in JavaScript/TypeScript (template
//!   literals), Shell (command substitution, legacy but real)
//!   and Markdown (code spans).
//! - `<` never pairs: comparisons and generics outnumber
//!   angle-bracket literals in every supported language, and
//!   HTML tag closing is Emmet's job (`emmet.rs`).
//! - A quote typed directly before a word character does not
//!   pair (you are opening a quote around existing text the
//!   other way, or typing an inch mark); brackets still pair.
//!
//! Hostile-input rules: carets are clamped to char boundaries,
//! selections are normalised and clamped, and [`apply_plan`]
//! validates the plan range before touching text, so a stale
//! plan from a racing edit degrades to `None`, never a panic
//! or a split scalar.

use crate::Language;

/// What a [`TypingPlan`] does, so the view can decide undo
/// coalescing (a pair insert is one step; type-over inserts
/// nothing and should not dirty the document).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanKind {
    /// Ordinary character insertion (no pairing).
    Plain,
    /// Opener + auto-inserted closer, caret between them.
    PairInserted,
    /// Typed closer stepped over the existing closer; the
    /// document text is unchanged.
    TypeOver,
    /// Selection wrapped in a pair; selection kept inside.
    Surround,
    /// Enter expanded an empty bracket pair to three lines.
    EnterExpand,
    /// Enter after an opener: newline + one extra indent.
    EnterIndent,
    /// Backspace removed both halves of an empty pair.
    DeletePair,
    /// Backspace removed a run of indent whitespace.
    DeleteIndent,
}

/// One atomic edit: replace byte range `replace` with
/// `insert`, then place caret at `caret` and anchor at
/// `anchor` (byte offsets in the *new* text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypingPlan {
    pub replace: (usize, usize),
    pub insert: String,
    pub caret: usize,
    pub anchor: usize,
    pub kind: PlanKind,
}

impl TypingPlan {
    fn new(replace: (usize, usize), insert: String, caret: usize, kind: PlanKind) -> Self {
        TypingPlan {
            replace,
            insert,
            caret,
            anchor: caret,
            kind,
        }
    }
}

/// The closer that pairs with `open`, if `open` is a pairing
/// character in `lang` at all (context rules live in
/// [`plan_typing`]).
pub fn closing_for(open: char, lang: Language) -> Option<char> {
    match open {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        '"' => Some('"'),
        '\'' => match lang {
            Language::Rust | Language::Plain | Language::Markdown => None,
            _ => Some('\''),
        },
        '`' => match lang {
            Language::JavaScript | Language::TypeScript | Language::Shell | Language::Markdown => {
                Some('`')
            }
            _ => None,
        },
        _ => None,
    }
}

/// The opener that pairs with `close` (quotes are their own
/// opener).
pub fn opening_for(close: char) -> Option<char> {
    match close {
        ')' => Some('('),
        ']' => Some('['),
        '}' => Some('{'),
        '"' | '\'' | '`' => Some(close),
        _ => None,
    }
}

/// True for the bracket (non-quote) openers.
pub fn is_bracket_open(ch: char) -> bool {
    matches!(ch, '(' | '[' | '{')
}

/// True for quote characters that can pair in some language.
pub fn is_quote(ch: char) -> bool {
    matches!(ch, '"' | '\'' | '`')
}

fn clamp_boundary(text: &str, offset: usize) -> usize {
    let mut at = offset.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn char_before(text: &str, at: usize) -> Option<char> {
    text[..at].chars().next_back()
}

fn char_at(text: &str, at: usize) -> Option<char> {
    text[at..].chars().next()
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Plan typing character `ch` at `caret` (byte offset), with
/// an optional selection `(start, end)` in either order. A
/// non-empty selection plus a pairing character surrounds;
/// any other character replaces the selection plainly (the
/// host's normal typing path, expressed as a plan so callers
/// have one code path).
pub fn plan_typing(
    text: &str,
    caret: usize,
    selection: Option<(usize, usize)>,
    ch: char,
    lang: Language,
) -> TypingPlan {
    let caret = clamp_boundary(text, caret);
    let sel = selection.map(|(a, b)| {
        let (a, b) = (clamp_boundary(text, a), clamp_boundary(text, b));
        (a.min(b), a.max(b))
    });
    if let Some((start, end)) = sel {
        if start < end {
            if let Some(close) = closing_for(ch, lang) {
                // Surround: keep the selection selected inside
                // the pair so a second pair can wrap again.
                let inner = &text[start..end];
                let insert = format!("{ch}{inner}{close}");
                let mut plan = TypingPlan::new(
                    (start, end),
                    insert,
                    end + ch.len_utf8(),
                    PlanKind::Surround,
                );
                plan.anchor = start + ch.len_utf8();
                return plan;
            }
            return TypingPlan::new(
                (start, end),
                ch.to_string(),
                start + ch.len_utf8(),
                PlanKind::Plain,
            );
        }
    }

    let before = char_before(text, caret);
    let after = char_at(text, caret);

    // Type-over: a closer (or quote) typed immediately before
    // the identical character steps over it. For quotes this
    // is also how you close a pair you just opened. A quote
    // after a word character is an apostrophe/closing quote
    // being typed for real, but stepping over an identical
    // quote is still what the user sees as correct.
    if opening_for(ch).is_some() && after == Some(ch) && !is_bracket_open(ch) {
        // `)`/`]`/`}` type-over; quotes handled below because
        // they are also openers.
        if matches!(ch, ')' | ']' | '}') {
            return TypingPlan::new(
                (caret, caret),
                String::new(),
                caret + ch.len_utf8(),
                PlanKind::TypeOver,
            );
        }
    }

    if let Some(close) = closing_for(ch, lang) {
        if is_quote(ch) {
            // Closing an existing quote: step over.
            if after == Some(ch) {
                return TypingPlan::new(
                    (caret, caret),
                    String::new(),
                    caret + ch.len_utf8(),
                    PlanKind::TypeOver,
                );
            }
            // Apostrophe after a word character never pairs.
            if ch == '\'' && before.is_some_and(is_word_char) {
                return plain(caret, ch);
            }
            // Same for a double quote in prose: after a word
            // it is a closing quote, not an opener (the module
            // rules promised this; only `'` was guarded —
            // proof11).
            if ch == '"'
                && matches!(lang, Language::Plain | Language::Markdown)
                && before.is_some_and(is_word_char)
            {
                return plain(caret, ch);
            }
            // A quote opening directly before a word character
            // is wrapping existing text from the left in a way
            // pairing would corrupt (`"word` + auto `"` after
            // the caret, before `word`, reads fine actually —
            // but editors do not pair here because the common
            // case is typing the *closing* quote of a string
            // whose opener is further left). Match them.
            if after.is_some_and(is_word_char) {
                return plain(caret, ch);
            }
            // Escaped quote in code: `\"` is content, not a
            // string boundary.
            if before == Some('\\') && lang != Language::Plain && lang != Language::Markdown {
                return plain(caret, ch);
            }
        }
        let insert = format!("{ch}{close}");
        return TypingPlan::new(
            (caret, caret),
            insert,
            caret + ch.len_utf8(),
            PlanKind::PairInserted,
        );
    }

    plain(caret, ch)
}

fn plain(caret: usize, ch: char) -> TypingPlan {
    TypingPlan::new(
        (caret, caret),
        ch.to_string(),
        caret + ch.len_utf8(),
        PlanKind::Plain,
    )
}

/// Plan Backspace at `caret`: delete both halves of an empty
/// pair the caret sits inside (`(|)`, `"|"`, …), else delete
/// one indent unit when the caret is in leading whitespace,
/// else `None` (host deletes one grapheme as usual).
/// `tab_width` bounds the indent run removed (2..=8 sensible;
/// clamped to 1..=16).
pub fn plan_backspace(text: &str, caret: usize, tab_width: usize) -> Option<TypingPlan> {
    let caret = clamp_boundary(text, caret);
    let before = char_before(text, caret)?;
    let after = char_at(text, caret);
    if let (Some(close), Some(next)) = (closing_for(before, Language::JavaScript), after) {
        // JavaScript's table is the most permissive (all
        // quotes pair); deletion of an existing empty pair is
        // right in every language even where typing would not
        // have created it (e.g. a Rust char literal `''`
        // mid-edit).
        if close == next {
            let start = caret - before.len_utf8();
            let end = caret + next.len_utf8();
            return Some(TypingPlan::new(
                (start, end),
                String::new(),
                start,
                PlanKind::DeletePair,
            ));
        }
    }
    // Indent-unit backspace: caret in leading spaces only.
    let line_start = text[..caret].rfind('\n').map_or(0, |i| i + 1);
    let lead = &text[line_start..caret];
    if lead.len() >= 2 && lead.bytes().all(|b| b == b' ') {
        let unit = tab_width.clamp(1, 16);
        // Delete back to the previous tab stop, at most one
        // unit, at least one space.
        let col = lead.len();
        let rem = col % unit;
        let delete = if rem == 0 { unit.min(col) } else { rem };
        let start = caret - delete;
        return Some(TypingPlan::new(
            (start, caret),
            String::new(),
            start,
            PlanKind::DeleteIndent,
        ));
    }
    None
}

/// Plan Enter at `caret` with indent unit `unit` (e.g.
/// `"    "` or `"\t"`). Between an empty bracket pair this
/// expands to three lines with the caret on the indented
/// middle line; directly after an opener it indents one extra
/// level; otherwise `None` (host inserts a plain newline
/// keeping the current indent).
pub fn plan_enter(text: &str, caret: usize, unit: &str) -> Option<TypingPlan> {
    let caret = clamp_boundary(text, caret);
    let before = char_before(text, caret)?;
    if !is_bracket_open(before) {
        return None;
    }
    let line_start = text[..caret].rfind('\n').map_or(0, |i| i + 1);
    let line = &text[line_start..caret];
    let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
    let indent = &line[..indent_len];
    // A forged unit was inserted verbatim (proof18): only a
    // short run of spaces/tabs is an indent unit.
    if unit.chars().count() > 16 || !unit.chars().all(|c| c == ' ' || c == '\t') {
        return None;
    }
    let unit: String = unit.to_string();
    let after = char_at(text, caret);
    if after == closing_for(before, Language::Plain) {
        // {|} -> {\n<indent+unit>|\n<indent>}
        let insert = format!("\n{indent}{unit}\n{indent}");
        let new_caret = caret + 1 + indent.len() + unit.len();
        Some(TypingPlan::new(
            (caret, caret),
            insert,
            new_caret,
            PlanKind::EnterExpand,
        ))
    } else {
        let insert = format!("\n{indent}{unit}");
        let new_caret = caret + insert.len();
        Some(TypingPlan::new(
            (caret, caret),
            insert,
            new_caret,
            PlanKind::EnterIndent,
        ))
    }
}

/// If the selection `(start, end)` is immediately wrapped in
/// a matching pair, plan removing that pair (the inverse of
/// surround). The inner text stays selected.
pub fn plan_remove_surround(text: &str, selection: (usize, usize)) -> Option<TypingPlan> {
    let (a, b) = selection;
    let (start, end) = (
        clamp_boundary(text, a.min(b)),
        clamp_boundary(text, a.max(b)),
    );
    let open = char_before(text, start)?;
    let close = char_at(text, end)?;
    if closing_for(open, Language::JavaScript) != Some(close) {
        return None;
    }
    let inner = &text[start..end];
    let new_start = start - open.len_utf8();
    let mut plan = TypingPlan::new(
        (new_start, end + close.len_utf8()),
        inner.to_string(),
        new_start + inner.len(),
        PlanKind::Surround,
    );
    plan.anchor = new_start;
    Some(plan)
}

/// Apply a plan, returning `(new_text, caret, anchor)`.
/// Validates the replace range against the current text
/// (bounds + char boundaries); a stale plan returns `None`
/// instead of corrupting text.
pub fn apply_plan(text: &str, plan: &TypingPlan) -> Option<(String, usize, usize)> {
    let (start, end) = plan.replace;
    if start > end || end > text.len() {
        return None;
    }
    if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return None;
    }
    let mut out = String::with_capacity(text.len() - (end - start) + plan.insert.len());
    out.push_str(&text[..start]);
    out.push_str(&plan.insert);
    out.push_str(&text[end..]);
    // Forged caret/anchor were silently clamped into the
    // new text (proof18); a stale plan refuses whole.
    if plan.caret > out.len()
        || plan.anchor > out.len()
        || !out.is_char_boundary(plan.caret)
        || !out.is_char_boundary(plan.anchor)
    {
        return None;
    }
    Some((out, plan.caret, plan.anchor))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(text: &str, caret: usize, ch: char, lang: Language) -> (String, usize, PlanKind) {
        let plan = plan_typing(text, caret, None, ch, lang);
        let (out, caret, _) = apply_plan(text, &plan).unwrap();
        (out, caret, plan.kind)
    }

    #[test]
    fn brackets_pair_with_caret_inside() {
        assert_eq!(
            typed("fn f", 4, '(', Language::Rust),
            ("fn f()".into(), 5, PlanKind::PairInserted)
        );
        assert_eq!(
            typed("", 0, '[', Language::Plain),
            ("[]".into(), 1, PlanKind::PairInserted)
        );
        assert_eq!(
            typed("x = ", 4, '{', Language::Python),
            ("x = {}".into(), 5, PlanKind::PairInserted)
        );
    }

    #[test]
    fn closer_types_over_existing() {
        assert_eq!(
            typed("()", 1, ')', Language::Rust),
            ("()".into(), 2, PlanKind::TypeOver)
        );
        assert_eq!(
            typed("a[b]", 3, ']', Language::Rust),
            ("a[b]".into(), 4, PlanKind::TypeOver)
        );
        // No matching closer ahead: plain insert.
        assert_eq!(
            typed("(x", 2, ')', Language::Rust),
            ("(x)".into(), 3, PlanKind::Plain)
        );
    }

    #[test]
    fn quotes_pair_and_type_over() {
        assert_eq!(
            typed("let s = ", 8, '"', Language::Rust),
            ("let s = \"\"".into(), 9, PlanKind::PairInserted)
        );
        assert_eq!(
            typed("\"\"", 1, '"', Language::Rust),
            ("\"\"".into(), 2, PlanKind::TypeOver)
        );
    }

    #[test]
    fn quote_before_word_does_not_pair() {
        assert_eq!(
            typed("word", 0, '"', Language::Rust),
            ("\"word".into(), 1, PlanKind::Plain)
        );
    }

    #[test]
    fn apostrophes_never_pair() {
        // Prose: ' does not pair at all in Plain/Markdown.
        assert_eq!(
            typed("don", 3, '\'', Language::Plain),
            ("don'".into(), 4, PlanKind::Plain)
        );
        // Code: after a word character it is an apostrophe or
        // a closing quote, not an opener.
        assert_eq!(
            typed("don", 3, '\'', Language::Python),
            ("don'".into(), 4, PlanKind::Plain)
        );
        // Rust: lifetimes — never pair.
        assert_eq!(
            typed("fn f<", 5, '\'', Language::Rust),
            ("fn f<'".into(), 6, PlanKind::Plain)
        );
        // Python at a fresh position pairs.
        assert_eq!(
            typed("x = ", 4, '\'', Language::Python),
            ("x = ''".into(), 5, PlanKind::PairInserted)
        );
    }

    #[test]
    fn backtick_only_where_it_means_something() {
        assert_eq!(
            typed("let s = ", 8, '`', Language::JavaScript).2,
            PlanKind::PairInserted
        );
        assert_eq!(typed("let s = ", 8, '`', Language::Rust).2, PlanKind::Plain);
        assert_eq!(
            typed("", 0, '`', Language::Markdown).2,
            PlanKind::PairInserted
        );
    }

    #[test]
    fn escaped_quote_is_plain() {
        assert_eq!(
            typed("\"a\\", 3, '"', Language::Rust),
            ("\"a\\\"".into(), 4, PlanKind::Plain)
        );
    }

    #[test]
    fn angle_bracket_never_pairs() {
        assert_eq!(
            typed("a ", 2, '<', Language::Rust),
            ("a <".into(), 3, PlanKind::Plain)
        );
        assert_eq!(
            typed("<div", 4, '>', Language::Html),
            ("<div>".into(), 5, PlanKind::Plain)
        );
    }

    #[test]
    fn selection_surrounds_and_stays_selected() {
        let plan = plan_typing("hello world", 5, Some((0, 5)), '"', Language::Rust);
        assert_eq!(plan.kind, PlanKind::Surround);
        let (out, caret, anchor) = apply_plan("hello world", &plan).unwrap();
        assert_eq!(out, "\"hello\" world");
        assert_eq!(&out[anchor..caret], "hello");
        // Wrap the whole quoted span with a bracket.
        let plan2 = plan_typing(&out, 7, Some((0, 7)), '(', Language::Rust);
        let (out2, _, _) = apply_plan(&out, &plan2).unwrap();
        assert_eq!(out2, "(\"hello\") world");
    }

    #[test]
    fn selection_plain_char_replaces() {
        let plan = plan_typing("hello", 5, Some((0, 5)), 'x', Language::Rust);
        let (out, caret, _) = apply_plan("hello", &plan).unwrap();
        assert_eq!((out.as_str(), caret), ("x", 1));
    }

    #[test]
    fn remove_surround_inverts() {
        let plan = plan_remove_surround("(\"hello\")", (2, 7)).unwrap();
        let (out, caret, anchor) = apply_plan("(\"hello\")", &plan).unwrap();
        assert_eq!(out, "(hello)");
        assert_eq!(&out[anchor..caret], "hello");
        assert!(plan_remove_surround("hello", (0, 5)).is_none());
        assert!(plan_remove_surround("(hello]", (1, 6)).is_none());
    }

    #[test]
    fn backspace_deletes_empty_pair() {
        let plan = plan_backspace("fn f()", 5, 4).unwrap();
        assert_eq!(plan.kind, PlanKind::DeletePair);
        let (out, caret, _) = apply_plan("fn f()", &plan).unwrap();
        assert_eq!((out.as_str(), caret), ("fn f", 4));
        // Non-empty pair: host behaviour (None).
        assert!(plan_backspace("(x)", 2, 4).is_none());
        // Quote pair too.
        assert_eq!(
            plan_backspace("\"\"", 1, 4).unwrap().kind,
            PlanKind::DeletePair
        );
    }

    #[test]
    fn backspace_deletes_indent_unit() {
        // 8 spaces, caret at end, unit 4: delete 4.
        let plan = plan_backspace("        x", 8, 4).unwrap();
        assert_eq!(plan.kind, PlanKind::DeleteIndent);
        assert_eq!(plan.replace, (4, 8));
        // 6 spaces: delete back to the 4-stop.
        let plan = plan_backspace("      x", 6, 4).unwrap();
        assert_eq!(plan.replace, (4, 6));
        // Mixed content before caret: not indent.
        assert!(plan_backspace("  x ", 4, 4).is_none());
        // One space: host deletes it.
        assert!(plan_backspace(" x", 1, 4).is_none());
    }

    #[test]
    fn enter_expands_empty_pair() {
        let text = "fn f() {}";
        let plan = plan_enter(text, 8, "    ").unwrap();
        assert_eq!(plan.kind, PlanKind::EnterExpand);
        let (out, caret, _) = apply_plan(text, &plan).unwrap();
        assert_eq!(out, "fn f() {\n    \n}");
        assert_eq!(caret, 13);
        // Nested indent is preserved.
        let text = "    if x {}";
        let plan = plan_enter(text, 10, "    ").unwrap();
        let (out, caret, _) = apply_plan(text, &plan).unwrap();
        assert_eq!(out, "    if x {\n        \n    }");
        assert_eq!(&out[..caret], "    if x {\n        ");
    }

    #[test]
    fn enter_after_opener_indents() {
        let plan = plan_enter("fn f() {", 8, "\t").unwrap();
        assert_eq!(plan.kind, PlanKind::EnterIndent);
        let (out, caret, _) = apply_plan("fn f() {", &plan).unwrap();
        assert_eq!(out, "fn f() {\n\t");
        assert_eq!(caret, out.len());
        // Not after an opener: host default.
        assert!(plan_enter("hello", 5, "    ").is_none());
        assert!(plan_enter("", 0, "    ").is_none());
    }

    #[test]
    fn hostile_offsets_never_panic() {
        // Caret inside a scalar, past the end, reversed
        // selection, stale plan.
        let text = "🦀x";
        let plan = plan_typing(text, 2, Some((usize::MAX, 1)), '(', Language::Rust);
        let _ = apply_plan(text, &plan);
        let plan = plan_typing(text, usize::MAX, None, ')', Language::Rust);
        let (out, _, _) = apply_plan(text, &plan).unwrap();
        assert!(out.starts_with("🦀x"));
        assert!(plan_backspace(text, 2, 0).is_none() || plan_backspace(text, 2, 0).is_some());
        assert!(plan_enter(text, usize::MAX, "    ").is_none());
        let stale = TypingPlan::new((3, 99), "x".into(), 0, PlanKind::Plain);
        assert!(apply_plan(text, &stale).is_none());
        let split = TypingPlan::new((1, 2), "x".into(), 0, PlanKind::Plain);
        assert!(apply_plan(text, &split).is_none());
    }

    #[test]
    fn pair_tables() {
        assert_eq!(closing_for('(', Language::Plain), Some(')'));
        assert_eq!(closing_for('<', Language::Html), None);
        assert_eq!(opening_for('}'), Some('{'));
        assert_eq!(opening_for('x'), None);
        assert!(is_bracket_open('[') && !is_bracket_open('"'));
        assert!(is_quote('`') && !is_quote('('));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_plain_prose_double_quote_after_word_does_not_pair() {
        let plan = plan_typing("hello", 5, None, '"', Language::Plain);
        assert_eq!(
            plan.kind,
            PlanKind::Plain,
            "closing quote in prose sprouted a partner"
        );
        assert_eq!(plan.insert, "\"");
        let plan = plan_typing("hello", 5, None, '"', Language::Markdown);
        assert_eq!(plan.kind, PlanKind::Plain);
        // Opening quote in prose still pairs; code still pairs after a word.
        assert_eq!(
            plan_typing("say ", 4, None, '"', Language::Plain).kind,
            PlanKind::PairInserted
        );
        assert_eq!(
            plan_typing("x=", 2, None, '"', Language::Rust).kind,
            PlanKind::PairInserted
        );
    }
}
