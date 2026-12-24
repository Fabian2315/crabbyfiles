//! Multi-cursor edit planning (Leap-10): compute a batch of
//! simultaneous edits *without applying them*, so the UI (or
//! the agent facade) can preview, validate and only then
//! commit as one undo step.
//!
//! [`crate::multicursor`] owns the live selection set and
//! applies edits directly. What it cannot do is answer
//! "what would this do?" for the batch operations editors
//! offer on top of many cursors: numbering each selection
//! (`$n`, zero-padded, alphabetic, roman), templating around
//! the selected text with case transforms, incrementing the
//! number at each cursor, surrounding/toggling delimiters,
//! aligning carets into a column, and case-converting every
//! selection. Each planner here returns an [`EditPlan`]:
//! sorted, non-overlapping replacement edits plus the errors
//! that stopped individual selections, never a half-applied
//! document.
//!
//! Invariants a plan guarantees (checked by
//! [`validate_plan`] and re-checked in [`apply_plan`]):
//! edits are sorted by start, non-overlapping, inside the
//! text, and on char boundaries. Applying a plan also maps
//! old offsets to new ones ([`map_offset`]) so cursors and
//! bookmarks can survive the batch.
//!
//! Hostile-input rules: selection count, template size and
//! total replacement size are capped; overlapping or
//! out-of-bounds selections are reported per selection
//! instead of panicking or silently merging; unknown
//! template placeholders are errors, not literal output.

/// Most selections one plan considers.
pub const MAX_PLAN_SELECTIONS: usize = 1_024;
/// Most bytes in one template.
pub const MAX_TEMPLATE_BYTES: usize = 16 * 1024;
/// Most total replacement bytes one plan produces.
pub const MAX_PLAN_BYTES: usize = 1024 * 1024;

/// Error message when a plan's replacements would exceed
/// [`MAX_PLAN_BYTES`]; budgeted planners refuse with this
/// *before* allocating the over-cap expansion.
const PLAN_CAP_ERROR: &str = "plan replacements exceed cap";

/// One replacement: `text[start..end]` becomes `replacement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanEdit {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
    /// Index of the selection that produced this edit.
    pub selection: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanError {
    /// Selection index, or `usize::MAX` for plan-wide errors.
    pub selection: usize,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditPlan {
    pub edits: Vec<PlanEdit>,
    pub errors: Vec<PlanError>,
}

impl EditPlan {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
    /// Net byte change applying the plan would cause.
    /// Forged edits (end < start, huge spans) saturate
    /// instead of panicking on usize subtraction or
    /// wrapping through i64.
    pub fn net_delta(&self) -> i64 {
        let total: i128 = self
            .edits
            .iter()
            .map(|e| e.replacement.len() as i128 - (e.end as i128 - e.start as i128))
            .sum();
        total.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }
}

/// Normalise caller selections: sort by start, then report
/// (and drop) any that overlap an earlier kept selection or
/// fall outside the text / off char boundaries. Returns the
/// kept `(original_index, start, end)` triples in document
/// order — numbering follows document order, not the order
/// cursors happened to be added.
fn prepare(
    text: &str,
    selections: &[(usize, usize)],
) -> (Vec<(usize, usize, usize)>, Vec<PlanError>) {
    let mut errors: Vec<PlanError> = Vec::new();
    if selections.len() > MAX_PLAN_SELECTIONS {
        errors.push(PlanError {
            selection: usize::MAX,
            message: format!("too many selections (cap {MAX_PLAN_SELECTIONS})"),
        });
        return (Vec::new(), errors);
    }
    let mut sorted: Vec<(usize, usize, usize)> = selections
        .iter()
        .enumerate()
        .map(|(i, &(a, b))| (i, a.min(b), a.max(b)))
        .collect();
    sorted.sort_by_key(|&(_, start, end)| (start, end));
    let mut kept: Vec<(usize, usize, usize)> = Vec::new();
    for (idx, start, end) in sorted {
        if end > text.len() {
            errors.push(PlanError {
                selection: idx,
                message: format!("selection {start}..{end} is outside the text"),
            });
            continue;
        }
        if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
            errors.push(PlanError {
                selection: idx,
                message: "selection is not on a char boundary".to_string(),
            });
            continue;
        }
        if let Some(&(_, _, prev_end)) = kept.last() {
            // Touching selections are fine (adjacent edits);
            // only true overlap is refused. Two carets at the
            // same offset would both insert there in an
            // undefined order, so that counts as overlap.
            if start < prev_end
                || (start == prev_end && start == end && {
                    let (_, ps, pe) = kept[kept.len() - 1];
                    ps == pe && ps == start
                })
            {
                errors.push(PlanError {
                    selection: idx,
                    message: "selection overlaps an earlier selection".to_string(),
                });
                continue;
            }
        }
        kept.push((idx, start, end));
    }
    (kept, errors)
}

fn finish(edits: Vec<PlanEdit>, mut errors: Vec<PlanError>) -> EditPlan {
    let total: usize = edits
        .iter()
        .map(|e| e.replacement.len())
        .fold(0usize, usize::saturating_add);
    if total > MAX_PLAN_BYTES {
        errors.push(PlanError {
            selection: usize::MAX,
            message: format!("plan replacements exceed {MAX_PLAN_BYTES} bytes"),
        });
        return EditPlan {
            edits: Vec::new(),
            errors,
        };
    }
    EditPlan { edits, errors }
}

/// Check a plan against a text: sorted, non-overlapping, in
/// bounds, char boundaries, and within the plan caps
/// ([`MAX_PLAN_SELECTIONS`] edits, [`MAX_PLAN_BYTES`] total
/// replacement bytes, unique selection indices, no duplicate
/// zero-width inserts at one offset). A forged plan must meet
/// the same invariants the planners guarantee, or apply_plan
/// allocates whatever it carries. Returns every violation.
pub fn validate_plan(text: &str, plan: &EditPlan) -> Vec<PlanError> {
    let mut errors = Vec::new();
    if plan.edits.len() > MAX_PLAN_SELECTIONS {
        errors.push(PlanError {
            selection: usize::MAX,
            message: format!("plan has too many edits (cap {MAX_PLAN_SELECTIONS})"),
        });
    }
    let total: usize = plan
        .edits
        .iter()
        .map(|e| e.replacement.len())
        .fold(0usize, usize::saturating_add);
    if total > MAX_PLAN_BYTES {
        errors.push(PlanError {
            selection: usize::MAX,
            message: format!("plan replacements exceed {MAX_PLAN_BYTES} bytes"),
        });
    }
    let mut seen_selections = std::collections::BTreeSet::new();
    let mut prev_end: Option<usize> = None;
    let mut prev_caret: Option<usize> = None;
    for edit in &plan.edits {
        if edit.selection >= MAX_PLAN_SELECTIONS || !seen_selections.insert(edit.selection) {
            errors.push(PlanError {
                selection: edit.selection,
                message: "edit selection index is duplicated or out of range".to_string(),
            });
        }
        if edit.start == edit.end && prev_caret == Some(edit.start) {
            errors.push(PlanError {
                selection: edit.selection,
                message: "duplicate zero-width insert at one offset".to_string(),
            });
        }
        prev_caret = if edit.start == edit.end {
            Some(edit.start)
        } else {
            None
        };
        if edit.start > edit.end || edit.end > text.len() {
            errors.push(PlanError {
                selection: edit.selection,
                message: format!("edit {}..{} is outside the text", edit.start, edit.end),
            });
            continue;
        }
        if !text.is_char_boundary(edit.start) || !text.is_char_boundary(edit.end) {
            errors.push(PlanError {
                selection: edit.selection,
                message: "edit is not on a char boundary".to_string(),
            });
        }
        if let Some(prev) = prev_end {
            if edit.start < prev {
                errors.push(PlanError {
                    selection: edit.selection,
                    message: "edits overlap or are out of order".to_string(),
                });
            }
        }
        prev_end = Some(edit.end);
    }
    errors
}

/// Apply a valid plan, producing the new text. Refuses
/// (whole, no partial result) when the plan carries errors
/// or fails validation against this text.
pub fn apply_plan(text: &str, plan: &EditPlan) -> Result<String, String> {
    if !plan.errors.is_empty() {
        return Err(format!(
            "plan has {} error(s); first: {}",
            plan.errors.len(),
            plan.errors[0].message
        ));
    }
    let violations = validate_plan(text, plan);
    if let Some(first) = violations.first() {
        return Err(first.message.clone());
    }
    let capacity =
        (text.len() as i128 + plan.net_delta() as i128).clamp(0, isize::MAX as i128) as usize;
    let mut out = String::with_capacity(capacity);
    let mut pos = 0usize;
    for edit in &plan.edits {
        out.push_str(&text[pos..edit.start]);
        out.push_str(&edit.replacement);
        pos = edit.end;
    }
    out.push_str(&text[pos..]);
    Ok(out)
}

/// Where an old byte offset lands after applying `plan`.
/// Offsets inside a replaced range land at the end of the
/// replacement (`bias_after = true`) or its start; offsets
/// elsewhere shift by the net delta of edits before them.
pub fn map_offset(plan: &EditPlan, offset: usize, bias_after: bool) -> usize {
    // i128 shift: forged edits (end < start) and offsets
    // near usize::MAX must saturate, not panic or wrap
    // through i64.
    let clamp = |v: i128| v.clamp(0, usize::MAX as i128) as usize;
    let mut shift: i128 = 0;
    for edit in &plan.edits {
        if offset < edit.start {
            break;
        }
        if offset < edit.end || (offset == edit.start && edit.start == edit.end) {
            let base = clamp(edit.start as i128 + shift);
            return if bias_after {
                base.saturating_add(edit.replacement.len())
            } else {
                base
            };
        }
        shift += edit.replacement.len() as i128 - (edit.end as i128 - edit.start as i128);
    }
    clamp(offset as i128 + shift)
}

/// Alphabetic sequence label: 0->a, 25->z, 26->aa (bijective
/// base-26, like spreadsheet columns but lowercase).
pub fn alpha_label(mut n: usize) -> String {
    let mut out = Vec::new();
    loop {
        out.push((b'a' + (n % 26) as u8) as char);
        if n < 26 {
            break;
        }
        n = n / 26 - 1;
    }
    out.iter().rev().collect()
}

/// Roman numeral for 1..=3999; `None` outside that range.
pub fn roman_label(n: usize) -> Option<String> {
    if n == 0 || n > 3999 {
        return None;
    }
    const TABLE: &[(usize, &str)] = &[
        (1000, "m"),
        (900, "cm"),
        (500, "d"),
        (400, "cd"),
        (100, "c"),
        (90, "xc"),
        (50, "l"),
        (40, "xl"),
        (10, "x"),
        (9, "ix"),
        (5, "v"),
        (4, "iv"),
        (1, "i"),
    ];
    let mut n = n;
    let mut out = String::new();
    for &(value, glyph) in TABLE {
        while n >= value {
            out.push_str(glyph);
            n -= value;
        }
    }
    Some(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateOptions {
    /// Value `$n` starts at for the first selection.
    pub start: i64,
    /// Increment per selection.
    pub step: i64,
}

impl Default for TemplateOptions {
    fn default() -> Self {
        Self { start: 1, step: 1 }
    }
}

/// Expand one template for one selection. Placeholders:
/// - `$n` sequence number (options.start + index*step),
///   `$i` zero-based index, `${n:03}` zero-padded width,
/// - `${alpha}` / `${ALPHA}` alphabetic label,
///   `${roman}` / `${ROMAN}` roman numeral,
/// - `${selected}` the selected text, `${upper}`,
///   `${lower}`, `${title}` its case transforms,
///   `${len}` its char count,
/// - `$$` a literal dollar sign.
/// Anything else after `$` is an error.
fn expand_template(
    template: &str,
    index: usize,
    selected: &str,
    options: &TemplateOptions,
    budget: usize,
) -> Result<String, String> {
    // Every push is budget-checked first: `${selected}`
    // repeated in a 16 KiB template over a large selection
    // must refuse at the plan cap, not materialise the
    // full amplification and let finish() reject it after.
    fn push_capped(out: &mut String, text: &str, budget: usize) -> Result<(), String> {
        if text.len() > budget.saturating_sub(out.len()) {
            return Err(PLAN_CAP_ERROR.to_string());
        }
        out.push_str(text);
        Ok(())
    }
    fn push_char_capped(out: &mut String, c: char, budget: usize) -> Result<(), String> {
        if c.len_utf8() > budget.saturating_sub(out.len()) {
            return Err(PLAN_CAP_ERROR.to_string());
        }
        out.push(c);
        Ok(())
    }
    let chars: Vec<char> = template.chars().collect();
    let mut out = String::new();
    // `${len}` char count, computed lazily on first use and
    // reused for every later placeholder in this expansion:
    // recounting per placeholder made a template full of
    // `${len}` over a huge selection quadratic in effect.
    let mut selected_len: Option<usize> = None;
    let mut i = 0usize;
    let number = options
        .start
        .checked_add(
            (index as i64)
                .checked_mul(options.step)
                .ok_or("sequence overflow")?,
        )
        .ok_or("sequence overflow")?;
    while i < chars.len() {
        let c = chars[i];
        if c != '$' {
            push_char_capped(&mut out, c, budget)?;
            i += 1;
            continue;
        }
        match chars.get(i + 1) {
            Some('$') => {
                push_char_capped(&mut out, '$', budget)?;
                i += 2;
            }
            Some('n') => {
                push_capped(&mut out, &number.to_string(), budget)?;
                i += 2;
            }
            Some('i') => {
                push_capped(&mut out, &index.to_string(), budget)?;
                i += 2;
            }
            Some('{') => {
                let close = chars[i + 2..]
                    .iter()
                    .position(|&c| c == '}')
                    .map(|rel| i + 2 + rel)
                    .ok_or("unclosed ${ in template")?;
                let name: String = chars[i + 2..close].iter().collect();
                match name.as_str() {
                    "selected" => push_capped(&mut out, selected, budget)?,
                    "upper" => {
                        for c in selected.chars() {
                            for u in c.to_uppercase() {
                                push_char_capped(&mut out, u, budget)?;
                            }
                        }
                    }
                    "lower" => {
                        for c in selected.chars() {
                            for u in c.to_lowercase() {
                                push_char_capped(&mut out, u, budget)?;
                            }
                        }
                    }
                    "title" => {
                        // title_case, streamed under the cap.
                        let mut word_start = true;
                        for c in selected.chars() {
                            if c.is_alphanumeric() {
                                if word_start {
                                    for u in c.to_uppercase() {
                                        push_char_capped(&mut out, u, budget)?;
                                    }
                                } else {
                                    for u in c.to_lowercase() {
                                        push_char_capped(&mut out, u, budget)?;
                                    }
                                }
                                word_start = false;
                            } else {
                                push_char_capped(&mut out, c, budget)?;
                                word_start = true;
                            }
                        }
                    }
                    "len" => {
                        let len = *selected_len.get_or_insert_with(|| selected.chars().count());
                        push_capped(&mut out, &len.to_string(), budget)?;
                    }
                    "alpha" => push_capped(&mut out, &alpha_label(index), budget)?,
                    "ALPHA" => push_capped(&mut out, &alpha_label(index).to_uppercase(), budget)?,
                    "roman" => push_capped(
                        &mut out,
                        &roman_label(index + 1).ok_or("roman label out of range")?,
                        budget,
                    )?,
                    "ROMAN" => push_capped(
                        &mut out,
                        &roman_label(index + 1)
                            .ok_or("roman label out of range")?
                            .to_uppercase(),
                        budget,
                    )?,
                    "n" => push_capped(&mut out, &number.to_string(), budget)?,
                    "i" => push_capped(&mut out, &index.to_string(), budget)?,
                    _ => {
                        // ${n:03} / ${i:04} zero-padded forms.
                        if let Some((kind, width)) = name.split_once(':') {
                            let width: usize = width
                                .parse()
                                .map_err(|_| format!("bad placeholder ${{{name}}}"))?;
                            if width > 32 {
                                return Err("placeholder width too large".to_string());
                            }
                            let value = match kind {
                                "n" => format!("{number:0width$}"),
                                "i" => format!("{index:0width$}"),
                                _ => return Err(format!("unknown placeholder ${{{name}}}")),
                            };
                            push_capped(&mut out, &value, budget)?;
                        } else {
                            return Err(format!("unknown placeholder ${{{name}}}"));
                        }
                    }
                }
                i = close + 1;
            }
            _ => return Err("dangling $ in template (use $$ for a literal)".to_string()),
        }
    }
    Ok(out)
}

/// Plan replacing each selection with `template` expanded
/// for that selection (numbering in document order).
pub fn plan_template(
    text: &str,
    selections: &[(usize, usize)],
    template: &str,
    options: &TemplateOptions,
) -> EditPlan {
    if template.len() > MAX_TEMPLATE_BYTES {
        return EditPlan {
            edits: Vec::new(),
            errors: vec![PlanError {
                selection: usize::MAX,
                message: format!("template exceeds {MAX_TEMPLATE_BYTES} bytes"),
            }],
        };
    }
    let (kept, mut errors) = prepare(text, selections);
    let mut edits = Vec::new();
    let mut spent = 0usize;
    for (index, (sel, start, end)) in kept.into_iter().enumerate() {
        let budget = MAX_PLAN_BYTES.saturating_sub(spent);
        match expand_template(template, index, &text[start..end], options, budget) {
            Ok(replacement) => {
                spent += replacement.len();
                edits.push(PlanEdit {
                    start,
                    end,
                    replacement,
                    selection: sel,
                });
            }
            Err(message) if message == PLAN_CAP_ERROR => {
                errors.push(PlanError {
                    selection: usize::MAX,
                    message: format!("plan replacements exceed {MAX_PLAN_BYTES} bytes"),
                });
                return EditPlan {
                    edits: Vec::new(),
                    errors,
                };
            }
            Err(message) => errors.push(PlanError {
                selection: sel,
                message,
            }),
        }
    }
    finish(edits, errors)
}

/// Plan incrementing (by `delta`, may be negative) the first
/// integer in each selection; a caret selection expands to
/// the number it touches. Zero-padding and `0x` hex form are
/// preserved. Selections without a number are errors.
pub fn plan_increment(text: &str, selections: &[(usize, usize)], delta: i64) -> EditPlan {
    let (kept, mut errors) = prepare(text, selections);
    let mut edits = Vec::new();
    let mut spent = 0usize;
    for (sel, start, end) in kept {
        let budget = MAX_PLAN_BYTES.saturating_sub(spent);
        match increment_one(text, start, end, delta, budget) {
            Ok((s, e, replacement)) => {
                spent += replacement.len();
                edits.push(PlanEdit {
                    start: s,
                    end: e,
                    replacement,
                    selection: sel,
                });
            }
            Err(message) if message == PLAN_CAP_ERROR => {
                errors.push(PlanError {
                    selection: usize::MAX,
                    message: format!("plan replacements exceed {MAX_PLAN_BYTES} bytes"),
                });
                return EditPlan {
                    edits: Vec::new(),
                    errors,
                };
            }
            Err(message) => errors.push(PlanError {
                selection: sel,
                message,
            }),
        }
    }
    // Expanded caret ranges could in principle collide with a
    // neighbouring edit; surface that through validation
    // instead of producing an unapplicable plan silently.
    let plan = finish(edits, errors);
    let violations = validate_plan(text, &plan);
    if violations.is_empty() {
        plan
    } else {
        let mut errors = plan.errors;
        errors.extend(violations);
        EditPlan {
            edits: Vec::new(),
            errors,
        }
    }
}

fn increment_one(
    text: &str,
    start: usize,
    end: usize,
    delta: i64,
    budget: usize,
) -> Result<(usize, usize, String), String> {
    let bytes = text.as_bytes();
    // Find the number: inside the selection if it has one,
    // else expand around a caret.
    let (mut s, mut e) = if start == end {
        let mut s = start;
        while s > 0 && (bytes[s - 1].is_ascii_alphanumeric()) {
            s -= 1;
        }
        let mut e = end;
        while e < bytes.len() && bytes[e].is_ascii_alphanumeric() {
            e += 1;
        }
        (s, e)
    } else {
        (start, end)
    };
    // Trim to the first digit run (with optional 0x / sign)
    // inside [s, e).
    let mut i = s;
    while i < e && !bytes[i].is_ascii_digit() && bytes[i] != b'-' {
        i += 1;
    }
    if i >= e {
        return Err("selection contains no number".to_string());
    }
    s = i;
    let negative = bytes[s] == b'-';
    if negative {
        if s + 1 >= e || !bytes[s + 1].is_ascii_digit() {
            return Err("selection contains no number".to_string());
        }
    }
    let digits_start = if negative { s + 1 } else { s };
    let hex = digits_start + 1 < e
        && bytes[digits_start] == b'0'
        && (bytes[digits_start + 1] == b'x' || bytes[digits_start + 1] == b'X');
    let mut j = if hex { digits_start + 2 } else { digits_start };
    let body_start = j;
    while j < e
        && if hex {
            bytes[j].is_ascii_hexdigit()
        } else {
            bytes[j].is_ascii_digit()
        }
    {
        j += 1;
    }
    if j == body_start {
        return Err("selection contains no number".to_string());
    }
    e = j;
    // Refuse when the digit run is only part of a larger
    // numeric literal: incrementing 1.5 / 1e3 / 1_000 by
    // editing its first run silently changes the value by
    // orders of magnitude (1e3 -> 2e3).
    let after = bytes.get(e).copied();
    let before = if s > 0 { Some(bytes[s - 1]) } else { None };
    // Identifier-glued digits and 0b/0o literals too
    // (proof20: 0b101 incremented to 1b101, abc123 to
    // abc124; transforms::adjust_number refuses these).
    let radix_literal = !hex
        && body_start + 1 < e
        && bytes[body_start] == b'0'
        && matches!(bytes[body_start + 1], b'b' | b'B' | b'o' | b'O');
    let part_of_literal = radix_literal
        || matches!(after, Some(b'_'))
        || after.is_some_and(|b| b.is_ascii_alphanumeric())
        || (after == Some(b'.') && bytes.get(e + 1).is_some_and(|b| b.is_ascii_digit()))
        || before.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        || matches!(before, Some(b'.'));
    if part_of_literal {
        return Err("selection is part of a non-integer number".to_string());
    }
    let body = &text[body_start..e];
    let width = body.len();
    // Parse the magnitude as u64 so i64::MIN
    // (-9223372036854775808 / -0x8000000000000000), whose
    // magnitude has no positive i64 form, is representable
    // instead of "too large". Leading zeros keep the
    // magnitude small however wide the body is.
    let magnitude = u64::from_str_radix(body, if hex { 16 } else { 10 })
        .map_err(|_| "number is too large".to_string())?;
    let limit = if negative {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    if magnitude > limit {
        return Err("number is too large".to_string());
    }
    let value: i128 = if negative {
        -(magnitude as i128)
    } else {
        magnitude as i128
    };
    let next = value + delta as i128;
    if next < i64::MIN as i128 || next > i64::MAX as i128 {
        return Err("increment overflows".to_string());
    }
    let next = next as i64;
    // Exact replacement length before formatting: a body of
    // 100k leading zeros formats a 100k replacement, so
    // refuse over-budget widths from accounting, not after
    // allocating one per selection.
    let digits = if hex {
        format!("{:x}", next.unsigned_abs()).len()
    } else {
        next.unsigned_abs().to_string().len()
    };
    let prefix_len = if hex {
        // Sign follows the result, `0x`/`0X` casing follows
        // the original: copying text[s..body_start] kept a
        // stale '-' when -0x10 crossed zero (proof14).
        usize::from(next < 0) + 2
    } else if next < 0 {
        1
    } else {
        0
    };
    if prefix_len + width.max(digits) > budget {
        return Err(PLAN_CAP_ERROR.to_string());
    }
    // Build the zero padding manually: format! width
    // arguments reject very large widths ("formatting
    // argument out of range") even when the replacement
    // is well under the plan cap.
    let digit_text = if hex {
        format!("{:x}", next.unsigned_abs())
    } else {
        next.unsigned_abs().to_string()
    };
    let mut replacement = String::with_capacity(prefix_len + width.max(digits));
    if hex {
        if next < 0 {
            replacement.push('-');
        }
        replacement.push_str(&text[digits_start..body_start]); // 0x case
    } else if next < 0 {
        replacement.push('-');
    }
    for _ in digits..width {
        replacement.push('0');
    }
    replacement.push_str(&digit_text);
    Ok((s, e, replacement))
}

/// Plan surrounding each selection with `open`/`close`, or
/// removing them when the selection is already surrounded
/// (toggle, per selection). A caret gets the pair inserted
/// around it.
pub fn plan_surround(
    text: &str,
    selections: &[(usize, usize)],
    open: &str,
    close: &str,
) -> EditPlan {
    if open.is_empty() || close.is_empty() || open.len() > 64 || close.len() > 64 {
        return EditPlan {
            edits: Vec::new(),
            errors: vec![PlanError {
                selection: usize::MAX,
                message: "surround delimiters must be 1..=64 bytes".to_string(),
            }],
        };
    }
    let (kept, errors) = prepare(text, selections);
    let mut edits = Vec::new();
    for (sel, start, end) in kept {
        let before_ok = start >= open.len()
            && text.is_char_boundary(start - open.len())
            && &text[start - open.len()..start] == open;
        let after_ok = end + close.len() <= text.len()
            && text.is_char_boundary(end + close.len())
            && &text[end..end + close.len()] == close;
        if before_ok && after_ok && start < end {
            // Unwrap: one edit spanning delimiters+selection.
            edits.push(PlanEdit {
                start: start - open.len(),
                end: end + close.len(),
                replacement: text[start..end].to_string(),
                selection: sel,
            });
        } else {
            edits.push(PlanEdit {
                start,
                end,
                replacement: format!("{open}{}{close}", &text[start..end]),
                selection: sel,
            });
        }
    }
    let plan = finish(edits, errors);
    // Unwrap edits reach outside their selection and could
    // collide with a neighbour; validate and report.
    let violations = validate_plan(text, &plan);
    if violations.is_empty() {
        plan
    } else {
        let mut errors = plan.errors;
        errors.extend(violations);
        EditPlan {
            edits: Vec::new(),
            errors,
        }
    }
}

/// Plan padding spaces before each caret so all carets share
/// the widest caret column (char columns within their
/// lines). Non-caret selections and carets sharing a line
/// with an earlier caret are errors. Carets already at the
/// target column produce no edit.
pub fn plan_align_carets(text: &str, selections: &[(usize, usize)]) -> EditPlan {
    let (kept, mut errors) = prepare(text, selections);
    let mut carets: Vec<(usize, usize, usize)> = Vec::new(); // (sel, offset, column)
    let mut seen_lines: std::collections::HashSet<usize> = std::collections::HashSet::new();
    // Kept selections are in document order, so line starts
    // and columns come from one forward scan; an rfind +
    // char count per caret rescans a huge line per caret.
    let mut scan = 0usize;
    let mut line_start = 0usize;
    let mut column = 0usize;
    for (sel, start, end) in kept {
        for (at, c) in text[scan..start].char_indices() {
            if c == '\n' {
                line_start = scan + at + 1;
                column = 0;
            } else if c == '\t' {
                // Visual column: a tab advances to the next
                // 4-stop (wrap.rs convention), so padding
                // spaces actually align the carets.
                column += 4 - (column % 4);
            } else {
                column += crate::column::char_width(c);
            }
        }
        scan = start;
        if start != end {
            errors.push(PlanError {
                selection: sel,
                message: "align needs carets, not selections".to_string(),
            });
            continue;
        }
        if !seen_lines.insert(line_start) {
            errors.push(PlanError {
                selection: sel,
                message: "two carets share a line".to_string(),
            });
            continue;
        }
        carets.push((sel, start, column));
    }
    let target = carets.iter().map(|&(_, _, c)| c).max().unwrap_or(0);
    // Account before allocating: one caret at column 100k
    // plus many at column 0 would otherwise materialise
    // megabytes of spaces for finish() to reject.
    let total_padding: usize = carets
        .iter()
        .map(|&(_, _, c)| target.saturating_sub(c))
        .fold(0usize, usize::saturating_add);
    if total_padding > MAX_PLAN_BYTES {
        errors.push(PlanError {
            selection: usize::MAX,
            message: format!("plan replacements exceed {MAX_PLAN_BYTES} bytes"),
        });
        return EditPlan {
            edits: Vec::new(),
            errors,
        };
    }
    let edits = carets
        .into_iter()
        .filter(|&(_, _, column)| column < target)
        .map(|(sel, offset, column)| PlanEdit {
            start: offset,
            end: offset,
            replacement: " ".repeat(target - column),
            selection: sel,
        })
        .collect();
    finish(edits, errors)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseTransform {
    Upper,
    Lower,
    Title,
    Sentence,
    Snake,
    Kebab,
    Camel,
    Pascal,
}

fn title_case(s: &str) -> String {
    let mut out = String::new();
    let mut word_start = true;
    for c in s.chars() {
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

/// Split an identifier/phrase into words: on non-alphanumerics
/// and on lower->upper humps (`fooBar` -> foo, Bar).
fn split_words(s: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in s.chars() {
        if c.is_alphanumeric() {
            if c.is_uppercase() && prev_lower && !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = c.is_lowercase() || c.is_ascii_digit();
            cur.push(c);
        } else {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

pub fn transform_case(s: &str, transform: CaseTransform) -> String {
    match transform {
        CaseTransform::Upper => s.to_uppercase(),
        CaseTransform::Lower => s.to_lowercase(),
        CaseTransform::Title => title_case(s),
        CaseTransform::Sentence => {
            let lower = s.to_lowercase();
            let mut chars = lower.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        }
        CaseTransform::Snake => split_words(s)
            .iter()
            .map(|w| w.to_lowercase())
            .collect::<Vec<_>>()
            .join("_"),
        CaseTransform::Kebab => split_words(s)
            .iter()
            .map(|w| w.to_lowercase())
            .collect::<Vec<_>>()
            .join("-"),
        CaseTransform::Camel => {
            let words = split_words(s);
            let mut out = String::new();
            for (i, w) in words.iter().enumerate() {
                if i == 0 {
                    out.push_str(&w.to_lowercase());
                } else {
                    out.push_str(&title_case(&w.to_lowercase()));
                }
            }
            out
        }
        CaseTransform::Pascal => split_words(s)
            .iter()
            .map(|w| title_case(&w.to_lowercase()))
            .collect(),
    }
}

/// Budgeted streaming case transform (proof17: plan_case
/// transformed whole selections before finish() rejected
/// over-cap output, allocating unboundedly first; a
/// shrinking transform must still succeed, so output is
/// accounted as it is produced).
fn transform_case_budgeted(s: &str, transform: CaseTransform, budget: usize) -> Option<String> {
    let mut out = String::new();
    let push = |out: &mut String, c: char| -> Option<()> {
        out.push(c);
        (out.len() <= budget).then_some(())
    };
    match transform {
        CaseTransform::Upper
        | CaseTransform::Lower
        | CaseTransform::Title
        | CaseTransform::Sentence => {
            let mut word_start = true;
            for (i, c) in s.chars().enumerate() {
                match transform {
                    CaseTransform::Upper => {
                        for m in c.to_uppercase() {
                            push(&mut out, m)?;
                        }
                    }
                    CaseTransform::Lower => {
                        for m in c.to_lowercase() {
                            push(&mut out, m)?;
                        }
                    }
                    CaseTransform::Title => {
                        if c.is_alphanumeric() {
                            if word_start {
                                for m in c.to_uppercase() {
                                    push(&mut out, m)?;
                                }
                            } else {
                                for m in c.to_lowercase() {
                                    push(&mut out, m)?;
                                }
                            }
                            word_start = false;
                        } else {
                            push(&mut out, c)?;
                            word_start = true;
                        }
                    }
                    _ => {
                        // Sentence: lower all, upper first char.
                        if i == 0 {
                            let mut lowered = c.to_lowercase();
                            if let Some(first) = lowered.next() {
                                for m in first.to_uppercase() {
                                    push(&mut out, m)?;
                                }
                                for m in lowered {
                                    push(&mut out, m)?;
                                }
                            }
                        } else {
                            for m in c.to_lowercase() {
                                push(&mut out, m)?;
                            }
                        }
                    }
                }
            }
        }
        CaseTransform::Snake
        | CaseTransform::Kebab
        | CaseTransform::Camel
        | CaseTransform::Pascal => {
            let sep = if transform == CaseTransform::Snake {
                '_'
            } else {
                '-'
            };
            let mut prev_lower = false;
            let mut in_word = false;
            let mut word_index = 0usize;
            let mut char_in_word = 0usize;
            for c in s.chars() {
                if c.is_alphanumeric() {
                    let hump = c.is_uppercase() && prev_lower && in_word;
                    if hump {
                        word_index += 1;
                        char_in_word = 0;
                        if matches!(transform, CaseTransform::Snake | CaseTransform::Kebab) {
                            push(&mut out, sep)?;
                        }
                    } else if !in_word {
                        if word_index > 0 || !out.is_empty() {
                            // starting a subsequent word
                        }
                        if matches!(transform, CaseTransform::Snake | CaseTransform::Kebab)
                            && !out.is_empty()
                        {
                            push(&mut out, sep)?;
                        }
                        if in_word == false && char_in_word > 0 {
                            word_index += 1;
                        }
                        char_in_word = 0;
                    }
                    let title = match transform {
                        CaseTransform::Pascal => char_in_word == 0,
                        CaseTransform::Camel => word_index > 0 && char_in_word == 0,
                        _ => false,
                    };
                    if title {
                        let mut lowered = c.to_lowercase();
                        if let Some(first) = lowered.next() {
                            for m in first.to_uppercase() {
                                push(&mut out, m)?;
                            }
                            for m in lowered {
                                push(&mut out, m)?;
                            }
                        }
                    } else {
                        for m in c.to_lowercase() {
                            push(&mut out, m)?;
                        }
                    }
                    prev_lower = c.is_lowercase() || c.is_ascii_digit();
                    in_word = true;
                    char_in_word += 1;
                } else {
                    if in_word {
                        word_index += 1;
                    }
                    in_word = false;
                    prev_lower = false;
                }
            }
        }
    }
    Some(out)
}

/// Plan case-converting every selection.
pub fn plan_case(text: &str, selections: &[(usize, usize)], transform: CaseTransform) -> EditPlan {
    let (kept, mut errors) = prepare(text, selections);
    let mut edits = Vec::new();
    let mut spent = 0usize;
    for (sel, start, end) in kept {
        let budget = MAX_PLAN_BYTES.saturating_sub(spent);
        match transform_case_budgeted(&text[start..end], transform, budget) {
            Some(replacement) => {
                spent += replacement.len();
                edits.push(PlanEdit {
                    start,
                    end,
                    replacement,
                    selection: sel,
                });
            }
            None => {
                errors.push(PlanError {
                    selection: usize::MAX,
                    message: format!("plan replacements exceed {MAX_PLAN_BYTES} bytes"),
                });
                return EditPlan {
                    edits: Vec::new(),
                    errors,
                };
            }
        }
    }
    finish(edits, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_numbering_in_document_order() {
        let text = "a b c";
        // Selections given out of order; numbering follows the
        // document, and edits come back sorted.
        let plan = plan_template(
            text,
            &[(4, 5), (0, 1), (2, 3)],
            "$n. ${selected}",
            &TemplateOptions::default(),
        );
        assert!(plan.is_valid(), "{:?}", plan.errors);
        assert_eq!(apply_plan(text, &plan).unwrap(), "1. a 2. b 3. c");
    }

    #[test]
    fn template_placeholders() {
        let text = "foo bar";
        let plan = plan_template(
            text,
            &[(0, 3), (4, 7)],
            "${n:03}-${alpha}-${roman}-${upper}-${len}-$$",
            &TemplateOptions::default(),
        );
        assert_eq!(
            apply_plan(text, &plan).unwrap(),
            "001-a-i-FOO-3-$ 002-b-ii-BAR-3-$"
        );
        let opts = TemplateOptions {
            start: 10,
            step: -3,
        };
        let plan = plan_template(text, &[(0, 3), (4, 7)], "$n", &opts);
        assert_eq!(apply_plan(text, &plan).unwrap(), "10 7");
    }

    #[test]
    fn template_errors_are_reported_not_literal() {
        let plan = plan_template("x", &[(0, 1)], "${bogus}", &TemplateOptions::default());
        assert!(!plan.is_valid());
        assert!(apply_plan("x", &plan).is_err());
        let plan = plan_template("x", &[(0, 1)], "cost $", &TemplateOptions::default());
        assert!(!plan.is_valid());
    }

    #[test]
    fn overlapping_and_invalid_selections_refused() {
        let text = "héllo";
        let plan = plan_template(text, &[(0, 3), (2, 4)], "x", &TemplateOptions::default());
        assert!(!plan.is_valid());
        // Byte 2 is inside 'é'.
        let plan = plan_template(text, &[(2, 3)], "x", &TemplateOptions::default());
        assert!(!plan.is_valid());
        let plan = plan_template(text, &[(0, 99)], "x", &TemplateOptions::default());
        assert!(!plan.is_valid());
        // Duplicate carets are ambiguous.
        let plan = plan_template(text, &[(1, 1), (1, 1)], "x", &TemplateOptions::default());
        assert!(!plan.is_valid());
    }

    #[test]
    fn increment_preserves_padding_hex_and_sign() {
        let text = "a=007 b=0x1f c=-3 d=99";
        let sels = vec![(2, 5), (8, 12), (15, 17), (20, 22)];
        let plan = plan_increment(text, &sels, 1);
        assert!(plan.is_valid(), "{:?}", plan.errors);
        assert_eq!(apply_plan(text, &plan).unwrap(), "a=008 b=0x20 c=-2 d=100");
        // Caret inside a number expands to it.
        let plan = plan_increment(text, &[(3, 3)], 10);
        assert_eq!(apply_plan(text, &plan).unwrap(), "a=017 b=0x1f c=-3 d=99");
        let plan = plan_increment("no digits", &[(0, 2)], 1);
        assert!(!plan.is_valid());
    }

    #[test]
    fn surround_toggles_per_selection() {
        let text = "say (hi) and bye";
        // "hi" is already parenthesised; "bye" is not.
        let plan = plan_surround(text, &[(5, 7), (13, 16)], "(", ")");
        assert!(plan.is_valid(), "{:?}", plan.errors);
        assert_eq!(apply_plan(text, &plan).unwrap(), "say hi and (bye)");
        let plan = plan_surround("x", &[(1, 1)], "[", "]");
        assert_eq!(apply_plan("x", &plan).unwrap(), "x[]");
    }

    #[test]
    fn align_carets_pads_to_widest_column() {
        let text = "a = 1\nlonger = 2\n";
        // Carets just before each '='.
        let plan = plan_align_carets(text, &[(2, 2), (13, 13)]);
        assert!(plan.is_valid(), "{:?}", plan.errors);
        assert_eq!(apply_plan(text, &plan).unwrap(), "a      = 1\nlonger = 2\n");
        let plan = plan_align_carets(text, &[(0, 1)]);
        assert!(!plan.is_valid(), "selection is not a caret");
    }

    #[test]
    fn case_transforms() {
        assert_eq!(
            transform_case("fooBar baz", CaseTransform::Snake),
            "foo_bar_baz"
        );
        assert_eq!(transform_case("foo_bar", CaseTransform::Camel), "fooBar");
        assert_eq!(transform_case("foo-bar", CaseTransform::Pascal), "FooBar");
        assert_eq!(transform_case("fooBar", CaseTransform::Kebab), "foo-bar");
        assert_eq!(
            transform_case("hELLO wORLD", CaseTransform::Title),
            "Hello World"
        );
        assert_eq!(transform_case("hELLO", CaseTransform::Sentence), "Hello");
        let plan = plan_case("aa bb", &[(0, 2), (3, 5)], CaseTransform::Upper);
        assert_eq!(apply_plan("aa bb", &plan).unwrap(), "AA BB");
    }

    #[test]
    fn labels_alpha_and_roman() {
        assert_eq!(alpha_label(0), "a");
        assert_eq!(alpha_label(25), "z");
        assert_eq!(alpha_label(26), "aa");
        assert_eq!(alpha_label(27), "ab");
        assert_eq!(roman_label(4).unwrap(), "iv");
        assert_eq!(roman_label(2026).unwrap(), "mmxxvi");
        assert_eq!(roman_label(0), None);
        assert_eq!(roman_label(4000), None);
    }

    #[test]
    fn map_offset_tracks_edits() {
        let text = "a b c";
        let plan = plan_template(text, &[(0, 1), (4, 5)], "long", &TemplateOptions::default());
        // Offset 2 (the space after a) shifts by +3.
        assert_eq!(map_offset(&plan, 2, true), 5);
        // Inside first replacement: start or end by bias.
        assert_eq!(map_offset(&plan, 0, false), 0);
        assert_eq!(map_offset(&plan, 0, true), 4);
        // End of text shifts by both deltas.
        assert_eq!(map_offset(&plan, 5, true), 11);
    }

    #[test]
    fn validate_plan_catches_hand_built_bad_plans() {
        let plan = EditPlan {
            edits: vec![
                PlanEdit {
                    start: 2,
                    end: 4,
                    replacement: "x".into(),
                    selection: 0,
                },
                PlanEdit {
                    start: 3,
                    end: 5,
                    replacement: "y".into(),
                    selection: 1,
                },
            ],
            errors: Vec::new(),
        };
        assert!(!validate_plan("abcdef", &plan).is_empty());
        assert!(apply_plan("abcdef", &plan).is_err());
    }

    #[test]
    fn selection_cap_enforced() {
        let sels: Vec<(usize, usize)> = (0..MAX_PLAN_SELECTIONS + 1).map(|i| (i, i)).collect();
        let text = "x".repeat(MAX_PLAN_SELECTIONS + 2);
        let plan = plan_template(&text, &sels, "y", &TemplateOptions::default());
        assert!(!plan.is_valid());
    }

    #[test]
    fn proof5_forged_plan_and_extreme_numbers() {
        // Forged edit with end < start: net_delta/map_offset must
        // saturate, not panic on usize subtraction.
        let forged = EditPlan {
            edits: vec![PlanEdit {
                start: 10,
                end: 3,
                replacement: "xy".into(),
                selection: 0,
            }],
            errors: Vec::new(),
        };
        let _ = forged.net_delta();
        let _ = map_offset(&forged, usize::MAX, true);
        let _ = map_offset(&forged, 5, false);
        // i64::MIN is representable: incrementing it by 0/1 works.
        let text = "-9223372036854775808";
        let plan = plan_increment(text, &[(0, text.len())], 1);
        assert!(plan.is_valid(), "{plan:?}");
        assert_eq!(apply_plan(text, &plan).unwrap(), "-9223372036854775807");
        // Hex form of the same magnitude.
        let text = "-0x8000000000000000";
        let plan = plan_increment(text, &[(0, text.len())], 1);
        assert!(plan.is_valid(), "{plan:?}");
        assert_eq!(apply_plan(text, &plan).unwrap(), "-0x7fffffffffffffff");
    }

    #[test]
    fn proof5_template_and_align_amplification_refused_before_allocating() {
        // ${selected} repeated: expansion must stop at the plan
        // cap instead of materialising ~1 GB then rejecting.
        let text = "x".repeat(100_000);
        let template = "${selected}".repeat(1_000);
        let plan = plan_template(
            &text,
            &[(0, text.len())],
            &template,
            &TemplateOptions::default(),
        );
        assert!(!plan.is_valid());
        assert!(plan.edits.is_empty());
        // Align: one caret at column 100k, 64 carets at column 0
        // would each need 100k spaces (6.4 MB total, over cap);
        // refusal must come from accounting, not allocation.
        let mut text = "x".repeat(100_000);
        let mut sels = vec![(100_000, 100_000)];
        for _ in 0..64 {
            text.push_str("\ny");
            sels.push((text.len() - 1, text.len() - 1));
        }
        let plan = plan_align_carets(&text, &sels);
        assert!(!plan.is_valid());
        assert!(plan.edits.is_empty());
        // Zero-padded increment width: a 100k-digit body of
        // leading zeros must not format a 100k replacement per
        // selection past the cap without accounting.
        let text = format!("{}1", "0".repeat(100_000));
        let plan = plan_increment(&text, &[(0, text.len())], 1);
        assert!(plan.is_valid(), "{plan:?}");
        assert_eq!(plan.edits[0].replacement.len(), 100_001);
    }

    #[test]
    fn proof10_forged_plan_caps_and_duplicate_carets_validated() {
        // validate_plan checked bounds/order only: a forged
        // plan could carry replacements far past MAX_PLAN_BYTES
        // (apply_plan then allocated them whole), more edits
        // than MAX_PLAN_SELECTIONS, and duplicate zero-width
        // inserts at one offset that prepare() rejects as
        // undefined-order.
        let big = EditPlan {
            edits: (0..4)
                .map(|i| PlanEdit {
                    start: 0,
                    end: 0,
                    replacement: "x".repeat(MAX_PLAN_BYTES),
                    selection: i,
                })
                .collect(),
            errors: Vec::new(),
        };
        assert!(!validate_plan("", &big).is_empty());
        assert!(apply_plan("", &big).is_err());

        let dup_carets = EditPlan {
            edits: vec![
                PlanEdit {
                    start: 1,
                    end: 1,
                    replacement: "a".into(),
                    selection: 0,
                },
                PlanEdit {
                    start: 1,
                    end: 1,
                    replacement: "b".into(),
                    selection: 1,
                },
            ],
            errors: Vec::new(),
        };
        assert!(!validate_plan("xy", &dup_carets).is_empty());
        assert!(apply_plan("xy", &dup_carets).is_err());

        let many = EditPlan {
            edits: (0..=MAX_PLAN_SELECTIONS)
                .map(|i| PlanEdit {
                    start: 0,
                    end: 0,
                    replacement: String::new(),
                    selection: i,
                })
                .collect(),
            errors: Vec::new(),
        };
        assert!(!validate_plan("", &many).is_empty());
    }
    #[test]
    fn proof12_increment_refuses_float_exponent_underscore() {
        assert!(!plan_increment("1.5", &[(0, 3)], 1).is_valid());
        assert!(!plan_increment("1e3", &[(0, 3)], 1).is_valid());
        assert!(!plan_increment("1_000", &[(0, 5)], 1).is_valid());
        assert!(!plan_increment("x = 1.5", &[(4, 4)], 1).is_valid());
        assert!(!plan_increment("x = 0.5", &[(6, 6)], 1).is_valid());
    }
    #[test]
    fn proof12_align_carets_counts_tab_visual_columns() {
        let text = "\t\nab";
        let plan = plan_align_carets(text, &[(1, 1), (4, 4)]);
        assert!(plan.is_valid(), "{:?}", plan.errors);
        assert_eq!(apply_plan(text, &plan).unwrap(), "\t\nab  ");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_hex_increment_crossing_zero_drops_sign_keeps_case() {
        let plan = plan_increment("-0x10", &[(0, 5)], 20);
        assert_eq!(plan.edits[0].replacement, "0x04");
        let plan = plan_increment("-0X10", &[(0, 5)], 20);
        assert_eq!(plan.edits[0].replacement, "0X04");
        let plan = plan_increment("0X10", &[(0, 4)], -20);
        assert_eq!(plan.edits[0].replacement, "-0X04");
    }
}
