//! Bracket diagnosis + repair planning (Leap-12).
//!
//! `guides.rs` colours matched pairs and `analysis.rs` reports
//! depth/enclosing pairs; neither answers the question a user
//! with a broken file actually asks: *what is wrong, where, and
//! what is the smallest edit that fixes it?* This module is
//! that layer, pure logic over text:
//!
//! - [`diagnose`]: a stack scan (strings and `//` / `/* */` /
//!   `#` comments skipped lexically, honestly not a parser)
//!   producing ordered [`BracketIssue`]s — unmatched closers,
//!   mismatched pairs (`(]`), unclosed openers at EOF, and
//!   depth beyond a configurable ceiling — each with byte
//!   offset, line, column and the opener it relates to.
//! - [`repair_plan`]: a minimal edit script under a chosen
//!   [`RepairStrategy`]: insert the missing closers, delete
//!   stray closers, or replace mismatched closers. Plans are
//!   data ([`RepairEdit`]s), applied by [`apply_repair`] only
//!   when the caller says so; the result is verified balanced
//!   by re-diagnosis in tests.
//! - [`depth_profile`] / [`depth_histogram`]: per-line maximum
//!   nesting and its distribution, for minimap/heat rendering.
//! - [`enclosing_chain`]: every pair enclosing an offset,
//!   innermost first — the "jump to match, then to parent
//!   match" chain.
//! - [`pair_at`]: the match for the bracket at/near an offset,
//!   either direction.
//!
//! Hostile-input rules: scan bytes capped, issue/edit counts
//! capped (truncation is flagged, never silent), stack depth
//! capped, offsets are byte offsets on char boundaries
//! (brackets are ASCII; multibyte text is skipped by scalar),
//! no panics on any input.

/// Cap on bytes scanned in one diagnosis.
pub const MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;
/// Cap on issues returned.
pub const MAX_ISSUES: usize = 1_000;
/// Cap on repair edits in one plan.
pub const MAX_REPAIR_EDITS: usize = 1_000;
/// Cap on bracket stack depth tracked.
pub const MAX_STACK_DEPTH: usize = 4_096;
/// Default depth ceiling flagged by [`diagnose`].
pub const DEFAULT_DEPTH_CEILING: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BracketChar {
    Paren,
    Square,
    Brace,
    Angle,
}

impl BracketChar {
    pub fn open(self) -> char {
        match self {
            BracketChar::Paren => '(',
            BracketChar::Square => '[',
            BracketChar::Brace => '{',
            BracketChar::Angle => '<',
        }
    }
    pub fn close(self) -> char {
        match self {
            BracketChar::Paren => ')',
            BracketChar::Square => ']',
            BracketChar::Brace => '}',
            BracketChar::Angle => '>',
        }
    }
    fn from_open(c: char) -> Option<BracketChar> {
        match c {
            '(' => Some(BracketChar::Paren),
            '[' => Some(BracketChar::Square),
            '{' => Some(BracketChar::Brace),
            '<' => Some(BracketChar::Angle),
            _ => None,
        }
    }
    fn from_close(c: char) -> Option<BracketChar> {
        match c {
            ')' => Some(BracketChar::Paren),
            ']' => Some(BracketChar::Square),
            '}' => Some(BracketChar::Brace),
            '>' => Some(BracketChar::Angle),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            BracketChar::Paren => "parenthesis",
            BracketChar::Square => "square bracket",
            BracketChar::Brace => "brace",
            BracketChar::Angle => "angle bracket",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DiagnoseOptions {
    /// Flag nesting deeper than this (0 = never flag).
    pub depth_ceiling: usize,
    /// Treat `<`/`>` as brackets (generics/templates). Off by
    /// default: comparison operators make angle matching noise
    /// in most languages.
    pub angle_brackets: bool,
    /// Skip `//`, `/* */` and `#` comments lexically.
    pub skip_comments: bool,
    /// Skip single/double/backtick-quoted strings lexically.
    pub skip_strings: bool,
}

impl Default for DiagnoseOptions {
    fn default() -> Self {
        DiagnoseOptions {
            depth_ceiling: DEFAULT_DEPTH_CEILING,
            angle_brackets: false,
            skip_comments: true,
            skip_strings: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueKind {
    /// Closer with no opener on the stack.
    UnmatchedClose,
    /// Closer whose kind differs from the innermost opener.
    MismatchedClose,
    /// Opener never closed by EOF.
    UnclosedOpen,
    /// Nesting exceeded the ceiling at this opener.
    ExcessDepth,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BracketIssue {
    pub kind: IssueKind,
    /// Byte offset of the offending bracket.
    pub offset: usize,
    pub line: usize,
    /// Column in chars, 0-based.
    pub column: usize,
    pub bracket: BracketChar,
    /// For mismatches/unclosed: byte offset of the related
    /// opener, when one exists.
    pub related_offset: Option<usize>,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BracketDiagnosis {
    pub issues: Vec<BracketIssue>,
    pub matched_pairs: usize,
    pub max_depth: usize,
    pub openers: usize,
    pub closers: usize,
    /// True when caps cut the scan or the issue list short.
    pub truncated: bool,
}

impl BracketDiagnosis {
    pub fn is_balanced(&self) -> bool {
        // A truncated scan did not see the whole text, so it
        // cannot claim balance (excess-depth alone is still
        // balanced, just deep).
        !self.truncated && !self.issues.iter().any(|i| i.kind != IssueKind::ExcessDepth)
    }
    pub fn summary(&self) -> String {
        format!(
            "{} matched pairs, max depth {}, {} issues{}",
            self.matched_pairs,
            self.max_depth,
            self.issues.len(),
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

#[derive(Clone, Copy)]
struct StackEntry {
    kind: BracketChar,
    offset: usize,
    line: usize,
    column: usize,
}

/// Lexical scanner state shared by diagnose/profile/chain.
struct Scan {
    /// (open_offset, close_offset, kind, depth) for matches.
    pairs: Vec<(usize, usize, BracketChar, usize)>,
    /// Every bracket the scan recognised, in order:
    /// (offset, kind, is_open). Repair planning simulates
    /// this stream so its edits really balance the text.
    events: Vec<(usize, BracketChar, bool)>,
    diagnosis: BracketDiagnosis,
    /// Per-line max depth (index = line).
    line_depth: Vec<usize>,
}

fn scan(text: &str, opts: &DiagnoseOptions) -> Scan {
    // Exactly MAX_SCAN_BYTES is fully scanned, not truncated.
    let truncated_input = text.len() > MAX_SCAN_BYTES;
    let text = if truncated_input {
        let mut end = MAX_SCAN_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    let mut diag = BracketDiagnosis {
        truncated: truncated_input,
        ..Default::default()
    };
    let mut pairs = Vec::new();
    let mut events: Vec<(usize, BracketChar, bool)> = Vec::new();
    let mut stack: Vec<StackEntry> = Vec::new();
    // Openers per kind currently on the stack. A mismatched
    // closer whose kind has no opener is stray in O(1);
    // rescanning the stack per closer was quadratic on
    // deep-stack + closer-flood input.
    let mut open_counts = [0usize; 4];
    let kind_idx = |k: BracketChar| match k {
        BracketChar::Paren => 0,
        BracketChar::Square => 1,
        BracketChar::Brace => 2,
        BracketChar::Angle => 3,
    };
    let mut line_depth: Vec<usize> = vec![0];
    let mut line = 0usize;
    let mut col = 0usize;
    // True while everything so far on the current line is
    // whitespace; tracked incrementally so the `#`-comment
    // check below is O(1) instead of rescanning the line
    // prefix for every `#` (quadratic on `#`-heavy lines).
    let mut line_blank = true;
    let mut chars = text.char_indices().peekable();
    let push_issue = |diag: &mut BracketDiagnosis, issue: BracketIssue| {
        if diag.issues.len() < MAX_ISSUES {
            diag.issues.push(issue);
        } else {
            diag.truncated = true;
        }
    };
    while let Some((offset, c)) = chars.next() {
        // Lexical skipping: strings.
        if opts.skip_strings && (c == '"' || c == '\'' || c == '`') {
            line_blank = false;
            let quote = c;
            col += 1;
            while let Some((_, sc)) = chars.next() {
                col += 1;
                if sc == '\\' {
                    // Skip the escaped scalar too.
                    if let Some((_, esc)) = chars.next() {
                        col += 1;
                        if esc == '\n' {
                            line += 1;
                            col = 0;
                            line_blank = true;
                            line_depth.push(stack.len());
                        } else if !esc.is_whitespace() {
                            line_blank = false;
                        }
                    }
                    continue;
                }
                if sc == '\n' {
                    line += 1;
                    col = 0;
                    line_blank = true;
                    line_depth.push(stack.len());
                    if quote != '`' {
                        break; // unterminated string ends at EOL
                    }
                    continue;
                }
                if !sc.is_whitespace() {
                    line_blank = false;
                }
                if sc == quote {
                    break;
                }
            }
            continue;
        }
        // Lexical skipping: comments.
        if opts.skip_comments && c == '/' {
            match chars.peek() {
                Some(&(_, '/')) => {
                    line_blank = false;
                    for (_, sc) in chars.by_ref() {
                        if sc == '\n' {
                            line += 1;
                            col = 0;
                            line_blank = true;
                            line_depth.push(stack.len());
                            break;
                        }
                    }
                    continue;
                }
                Some(&(_, '*')) => {
                    line_blank = false;
                    chars.next();
                    col += 2;
                    let mut prev = '\0';
                    for (_, sc) in chars.by_ref() {
                        if sc == '\n' {
                            line += 1;
                            col = 0;
                            line_blank = true;
                            line_depth.push(stack.len());
                        } else {
                            col += 1;
                            if !sc.is_whitespace() {
                                line_blank = false;
                            }
                        }
                        if prev == '*' && sc == '/' {
                            break;
                        }
                        prev = sc;
                    }
                    continue;
                }
                _ => {}
            }
        }
        if opts.skip_comments && c == '#' {
            // `#` line comment only at line start (after
            // whitespace) to avoid eating C preprocessor-ish /
            // colour literals mid-line… still lexical, honest.
            if line_blank {
                line_blank = false;
                for (_, sc) in chars.by_ref() {
                    if sc == '\n' {
                        line += 1;
                        col = 0;
                        line_blank = true;
                        line_depth.push(stack.len());
                        break;
                    }
                }
                continue;
            }
        }
        if c == '\n' {
            line += 1;
            col = 0;
            line_blank = true;
            line_depth.push(stack.len());
            continue;
        }
        if !c.is_whitespace() {
            line_blank = false;
        }
        let is_angle = c == '<' || c == '>';
        if !is_angle || opts.angle_brackets {
            if let Some(kind) = BracketChar::from_open(c) {
                diag.openers += 1;
                events.push((offset, kind, true));
                if stack.len() >= MAX_STACK_DEPTH {
                    diag.truncated = true;
                } else {
                    open_counts[kind_idx(kind)] += 1;
                    stack.push(StackEntry {
                        kind,
                        offset,
                        line,
                        column: col,
                    });
                    diag.max_depth = diag.max_depth.max(stack.len());
                    if let Some(d) = line_depth.get_mut(line) {
                        *d = (*d).max(stack.len());
                    }
                    if opts.depth_ceiling > 0 && stack.len() == opts.depth_ceiling.saturating_add(1)
                    {
                        push_issue(
                            &mut diag,
                            BracketIssue {
                                kind: IssueKind::ExcessDepth,
                                offset,
                                line,
                                column: col,
                                bracket: kind,
                                related_offset: None,
                                message: format!(
                                    "nesting depth {} exceeds ceiling {}",
                                    stack.len(),
                                    opts.depth_ceiling
                                ),
                            },
                        );
                    }
                }
                col += 1;
                continue;
            }
            if let Some(kind) = BracketChar::from_close(c) {
                diag.closers += 1;
                events.push((offset, kind, false));
                match stack.last() {
                    None => push_issue(
                        &mut diag,
                        BracketIssue {
                            kind: IssueKind::UnmatchedClose,
                            offset,
                            line,
                            column: col,
                            bracket: kind,
                            related_offset: None,
                            message: format!("unmatched '{}'", kind.close()),
                        },
                    ),
                    Some(top) if top.kind == kind => {
                        let depth = stack.len() - 1;
                        let entry = stack.pop().expect("checked non-empty");
                        open_counts[kind_idx(kind)] -= 1;
                        diag.matched_pairs += 1;
                        pairs.push((entry.offset, offset, kind, depth));
                    }
                    Some(top) => {
                        // Mismatch. Recovery: if a matching opener
                        // exists deeper, the intervening openers
                        // are unclosed; pop through it. Else the
                        // closer is stray.
                        let top = *top;
                        // Only search when a matching opener
                        // exists; entries scanned above it are
                        // popped, so the search is amortised.
                        let found = if open_counts[kind_idx(kind)] > 0 {
                            stack.iter().rposition(|e| e.kind == kind)
                        } else {
                            None
                        };
                        if let Some(pos) = found {
                            push_issue(
                                &mut diag,
                                BracketIssue {
                                    kind: IssueKind::MismatchedClose,
                                    offset,
                                    line,
                                    column: col,
                                    bracket: kind,
                                    related_offset: Some(top.offset),
                                    message: format!(
                                        "'{}' closes '{}' opened at line {} but innermost open is '{}'",
                                        kind.close(),
                                        kind.open(),
                                        stack[pos].line + 1,
                                        top.kind.open()
                                    ),
                                },
                            );
                            let entry = stack[pos];
                            pairs.push((entry.offset, offset, kind, pos));
                            diag.matched_pairs += 1;
                            for e in &stack[pos..] {
                                open_counts[kind_idx(e.kind)] -= 1;
                            }
                            stack.truncate(pos);
                        } else {
                            push_issue(
                                &mut diag,
                                BracketIssue {
                                    kind: IssueKind::MismatchedClose,
                                    offset,
                                    line,
                                    column: col,
                                    bracket: kind,
                                    related_offset: Some(top.offset),
                                    message: format!(
                                        "'{}' does not match innermost open '{}' from line {}",
                                        kind.close(),
                                        top.kind.open(),
                                        top.line + 1
                                    ),
                                },
                            );
                        }
                    }
                }
                col += 1;
                continue;
            }
        }
        col += 1;
    }
    // Whatever remains open at EOF is unclosed, innermost last
    // in stack order; report outermost-first for readability.
    for entry in &stack {
        push_issue(
            &mut diag,
            BracketIssue {
                kind: IssueKind::UnclosedOpen,
                offset: entry.offset,
                line: entry.line,
                column: entry.column,
                bracket: entry.kind,
                related_offset: None,
                message: format!("'{}' opened here is never closed", entry.kind.open()),
            },
        );
    }
    diag.issues.sort_by_key(|i| i.offset);
    Scan {
        pairs,
        events,
        diagnosis: diag,
        line_depth,
    }
}

pub fn diagnose(text: &str, opts: &DiagnoseOptions) -> BracketDiagnosis {
    scan(text, opts).diagnosis
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairStrategy {
    /// Insert missing closers (before a mismatched closer /
    /// at EOF); delete nothing. Stray closers are removed only
    /// if they have no possible opener — insertion cannot fix
    /// those, so they are deleted and the plan says so.
    InsertClosers,
    /// Delete stray/mismatched closers and unclosed openers.
    DeleteStrays,
    /// Replace mismatched closers with the expected kind;
    /// insert at EOF for unclosed; delete unmatched closers.
    ReplaceMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepairEdit {
    Insert {
        offset: usize,
        text: String,
    },
    Delete {
        offset: usize,
        len: usize,
    },
    Replace {
        offset: usize,
        len: usize,
        text: String,
    },
}

impl RepairEdit {
    pub fn offset(&self) -> usize {
        match self {
            RepairEdit::Insert { offset, .. }
            | RepairEdit::Delete { offset, .. }
            | RepairEdit::Replace { offset, .. } => *offset,
        }
    }
    pub fn describe(&self) -> String {
        match self {
            RepairEdit::Insert { offset, text } => {
                format!("insert {text:?} at byte {offset}")
            }
            RepairEdit::Delete { offset, len } => {
                format!("delete {len} byte(s) at byte {offset}")
            }
            RepairEdit::Replace { offset, text, .. } => {
                format!("replace byte {offset} with {text:?}")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairPlan {
    pub strategy: RepairStrategy,
    pub edits: Vec<RepairEdit>,
    pub truncated: bool,
}

impl RepairPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} repair edit(s){}",
            self.edits.len(),
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

/// Build a repair plan. Applying it (see [`apply_repair`])
/// yields balanced text for the strategies as documented,
/// provided the plan is not truncated.
pub fn repair_plan(text: &str, diag: &BracketDiagnosis, strategy: RepairStrategy) -> RepairPlan {
    // Re-derive the bracket stream with default options: a
    // plan built from issues alone cannot balance text whose
    // mismatch recovery popped several openers (it inserted
    // one closer and left the rest unbalanced, unflagged).
    // Callers who diagnosed with non-default options should
    // use [`repair`], which plans with those options.
    let scanned = scan(text, &DiagnoseOptions::default());
    let mut plan = plan_from_events(text, &scanned.events, strategy);
    plan.truncated = plan.truncated || diag.truncated || scanned.diagnosis.truncated;
    plan
}

/// Simulate the bracket stream under `strategy`, emitting
/// edits that leave the recognised brackets balanced.
fn plan_from_events(
    text: &str,
    events: &[(usize, BracketChar, bool)],
    strategy: RepairStrategy,
) -> RepairPlan {
    let mut edits: Vec<RepairEdit> = Vec::new();
    let mut truncated = false;
    let push = |edits: &mut Vec<RepairEdit>, e: RepairEdit, truncated: &mut bool| {
        if edits.len() < MAX_REPAIR_EDITS {
            edits.push(e);
        } else {
            *truncated = true;
        }
    };
    let mut stack: Vec<(usize, BracketChar)> = Vec::new();
    // Per-kind opener counts (proof25): searching the whole
    // stack for a matching opener per stray closer was
    // quadratic on a closer flood; counts make the
    // no-opener case O(1).
    let mut counts = [0usize; 4];
    for &(offset, kind, is_open) in events {
        if is_open {
            if stack.len() >= MAX_STACK_DEPTH {
                truncated = true;
            } else {
                counts[kind as usize] += 1;
                stack.push((offset, kind));
            }
            continue;
        }
        match stack.last().copied() {
            Some((_, top)) if top == kind => {
                counts[top as usize] -= 1;
                stack.pop();
            }
            Some((_, top)) => match strategy {
                RepairStrategy::InsertClosers => {
                    if let Some(pos) = (counts[kind as usize] > 0)
                        .then(|| stack.iter().rposition(|&(_, k)| k == kind))
                        .flatten()
                    {
                        // Close every intervening opener,
                        // innermost first, then this closer
                        // matches its own opener.
                        let closers: String = stack[pos + 1..]
                            .iter()
                            .rev()
                            .map(|&(_, k)| k.close())
                            .collect();
                        push(
                            &mut edits,
                            RepairEdit::Insert {
                                offset,
                                text: closers,
                            },
                            &mut truncated,
                        );
                        stack.truncate(pos);
                    } else {
                        // No opener anywhere: insertion cannot
                        // fix a stray closer, delete it.
                        push(
                            &mut edits,
                            RepairEdit::Delete {
                                offset,
                                len: kind.close().len_utf8(),
                            },
                            &mut truncated,
                        );
                    }
                }
                RepairStrategy::DeleteStrays => push(
                    &mut edits,
                    RepairEdit::Delete {
                        offset,
                        len: kind.close().len_utf8(),
                    },
                    &mut truncated,
                ),
                RepairStrategy::ReplaceMismatch => {
                    push(
                        &mut edits,
                        RepairEdit::Replace {
                            offset,
                            len: kind.close().len_utf8(),
                            text: top.close().to_string(),
                        },
                        &mut truncated,
                    );
                    counts[top as usize] -= 1;
                    stack.pop();
                }
            },
            None => push(
                &mut edits,
                RepairEdit::Delete {
                    offset,
                    len: kind.close().len_utf8(),
                },
                &mut truncated,
            ),
        }
    }
    if !stack.is_empty() {
        match strategy {
            RepairStrategy::DeleteStrays => {
                for &(offset, kind) in &stack {
                    push(
                        &mut edits,
                        RepairEdit::Delete {
                            offset,
                            len: kind.open().len_utf8(),
                        },
                        &mut truncated,
                    );
                }
            }
            _ => {
                let closers: String = stack.iter().rev().map(|&(_, k)| k.close()).collect();
                push(
                    &mut edits,
                    RepairEdit::Insert {
                        offset: text.len(),
                        text: closers,
                    },
                    &mut truncated,
                );
            }
        }
    }
    edits.sort_by_key(|e| e.offset());
    RepairPlan {
        strategy,
        edits,
        truncated,
    }
}

/// Apply a repair plan in one left-to-right rebuild.
/// Out-of-range/non-boundary edits are skipped (counted in
/// the returned skipped total) rather than panicking on a
/// stale plan; edits overlapping an earlier applied edit
/// are likewise skipped (generated plans never overlap).
/// The previous right-to-left in-place application shifted
/// the whole tail per edit — quadratic on a stray-closer
/// flood before a large document.
pub fn apply_repair(text: &str, plan: &RepairPlan) -> (String, usize) {
    let mut edits: Vec<&RepairEdit> = plan.edits.iter().collect();
    edits.sort_by_key(|e| e.offset());
    let mut out = String::with_capacity(text.len());
    let mut skipped = 0usize;
    let mut cursor = 0usize;
    for edit in edits {
        match edit {
            RepairEdit::Insert { offset, text: ins } => {
                if *offset >= cursor && *offset <= text.len() && text.is_char_boundary(*offset) {
                    out.push_str(&text[cursor..*offset]);
                    out.push_str(ins);
                    cursor = *offset;
                } else {
                    skipped += 1;
                }
            }
            RepairEdit::Delete { offset, len } => {
                let end = offset.saturating_add(*len);
                if *offset >= cursor
                    && end <= text.len()
                    && text.is_char_boundary(*offset)
                    && text.is_char_boundary(end)
                {
                    out.push_str(&text[cursor..*offset]);
                    cursor = end;
                } else {
                    skipped += 1;
                }
            }
            RepairEdit::Replace {
                offset,
                len,
                text: rep,
            } => {
                let end = offset.saturating_add(*len);
                if *offset >= cursor
                    && end <= text.len()
                    && text.is_char_boundary(*offset)
                    && text.is_char_boundary(end)
                {
                    out.push_str(&text[cursor..*offset]);
                    out.push_str(rep);
                    cursor = end;
                } else {
                    skipped += 1;
                }
            }
        }
    }
    out.push_str(&text[cursor..]);
    (out, skipped)
}

/// Convenience: diagnose + plan + apply in one call.
pub fn repair(
    text: &str,
    opts: &DiagnoseOptions,
    strategy: RepairStrategy,
) -> (String, RepairPlan) {
    let scanned = scan(text, opts);
    let mut plan = plan_from_events(text, &scanned.events, strategy);
    plan.truncated = plan.truncated || scanned.diagnosis.truncated;
    let (fixed, _) = apply_repair(text, &plan);
    (fixed, plan)
}

/// Per-line maximum nesting depth (index = 0-based line).
pub fn depth_profile(text: &str, opts: &DiagnoseOptions) -> Vec<usize> {
    scan(text, opts).line_depth
}

/// Distribution of per-line max depth: `(depth, line_count)`
/// sorted by depth.
pub fn depth_histogram(text: &str, opts: &DiagnoseOptions) -> Vec<(usize, usize)> {
    let profile = depth_profile(text, opts);
    // BTreeMap counting: linear search over distinct depths
    // per line was quadratic on depth-varying files.
    let mut counts: std::collections::BTreeMap<usize, usize> = std::collections::BTreeMap::new();
    for d in profile {
        *counts.entry(d).or_insert(0) += 1;
    }
    counts.into_iter().collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnclosingPair {
    pub open_offset: usize,
    pub close_offset: usize,
    pub kind: BracketChar,
    pub depth: usize,
}

/// Every matched pair enclosing `offset`, innermost first.
pub fn enclosing_chain(text: &str, offset: usize, opts: &DiagnoseOptions) -> Vec<EnclosingPair> {
    let offset = offset.min(text.len());
    let mut chain: Vec<EnclosingPair> = scan(text, opts)
        .pairs
        .into_iter()
        .filter(|(open, close, _, _)| *open < offset && offset <= *close)
        .map(|(open_offset, close_offset, kind, depth)| EnclosingPair {
            open_offset,
            close_offset,
            kind,
            depth,
        })
        .collect();
    chain.sort_by_key(|p| std::cmp::Reverse(p.depth));
    chain
}

/// Match for the bracket at `offset` (or the nearest bracket
/// at-or-after it on the same line): returns the partner's
/// byte offset.
pub fn pair_at(text: &str, offset: usize, opts: &DiagnoseOptions) -> Option<usize> {
    // Clamp and snap down to a char boundary: a stale offset
    // inside a multibyte scalar must not panic the slice below.
    let mut offset = offset.min(text.len());
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let pairs = scan(text, opts).pairs;
    for (open, close, _, _) in &pairs {
        if *open == offset {
            return Some(*close);
        }
        if *close == offset {
            return Some(*open);
        }
    }
    // Nearest bracket at-or-after offset before end of line.
    // Line end computed once: testing each candidate with
    // `text[offset..bracket].contains('\n')` rescanned the
    // prefix per pair — quadratic on a one-line pair flood.
    let line_end = text[offset..]
        .find('\n')
        .map(|o| offset + o)
        .unwrap_or(text.len());
    let mut best: Option<(usize, usize)> = None; // (bracket, partner)
    for (open, close, _, _) in &pairs {
        for (bracket, partner) in [(*open, *close), (*close, *open)] {
            if bracket >= offset && bracket < line_end && best.is_none_or(|(b, _)| bracket < b) {
                best = Some((bracket, partner));
            }
        }
    }
    best.map(|(_, partner)| partner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> DiagnoseOptions {
        DiagnoseOptions::default()
    }

    #[test]
    fn balanced_text() {
        let d = diagnose("fn f(x: [i32]) { g(x[0]); }", &opts());
        assert!(d.is_balanced(), "{}", d.summary());
        assert_eq!(d.matched_pairs, 5);
        assert_eq!(d.max_depth, 3);
    }

    #[test]
    fn strings_and_comments_skipped() {
        let text = "let s = \"(\"; // ) ] }\n/* { [ */ let t = '(';\n# ] ] ]\n";
        let d = diagnose(text, &opts());
        assert!(d.is_balanced(), "{:?}", d.issues);
        // With skipping off, the same text is broken.
        let raw = DiagnoseOptions {
            skip_comments: false,
            skip_strings: false,
            ..opts()
        };
        assert!(!diagnose(text, &raw).is_balanced());
    }

    #[test]
    fn unmatched_and_unclosed() {
        let d = diagnose("a) b(c", &opts());
        assert_eq!(d.issues.len(), 2);
        assert_eq!(d.issues[0].kind, IssueKind::UnmatchedClose);
        assert_eq!(d.issues[1].kind, IssueKind::UnclosedOpen);
        assert!(!d.is_balanced());
    }

    #[test]
    fn mismatch_diagnosis() {
        let d = diagnose("([)]", &opts());
        assert!(d
            .issues
            .iter()
            .any(|i| i.kind == IssueKind::MismatchedClose));
        assert!(d.issues.iter().all(|i| !i.message.is_empty()));
    }

    #[test]
    fn repair_insert_closers() {
        for text in ["fn f() { if x {", "a(b[c", "x) y(z"] {
            let (fixed, plan) = repair(text, &opts(), RepairStrategy::InsertClosers);
            let d = diagnose(&fixed, &opts());
            assert!(
                d.is_balanced(),
                "{text:?} -> {fixed:?} via {}",
                plan.summary()
            );
        }
        let (fixed, _) = repair("a(b[c", &opts(), RepairStrategy::InsertClosers);
        assert_eq!(fixed, "a(b[c])");
    }

    #[test]
    fn repair_delete_and_replace() {
        let (fixed, _) = repair("a)b(c", &opts(), RepairStrategy::DeleteStrays);
        assert!(diagnose(&fixed, &opts()).is_balanced(), "{fixed}");
        let (fixed, _) = repair("(]", &opts(), RepairStrategy::ReplaceMismatch);
        assert_eq!(fixed, "()");
        let (fixed, _) = repair("([)]", &opts(), RepairStrategy::InsertClosers);
        assert!(diagnose(&fixed, &opts()).is_balanced(), "{fixed}");
    }

    #[test]
    fn excess_depth_flagged_not_unbalanced() {
        let text = "(".repeat(70) + &")".repeat(70);
        let d = diagnose(&text, &opts());
        assert!(d.is_balanced());
        assert!(d.issues.iter().any(|i| i.kind == IssueKind::ExcessDepth));
        assert_eq!(d.max_depth, 70);
    }

    #[test]
    fn depth_profile_and_histogram() {
        let text = "a {\n  b {\n  }\n}\nplain\n";
        let profile = depth_profile(text, &opts());
        assert_eq!(profile.len(), 6);
        assert_eq!(profile[1], 2);
        let hist = depth_histogram(text, &opts());
        assert!(hist.iter().any(|(d, _)| *d == 2));
        assert_eq!(hist.iter().map(|(_, n)| n).sum::<usize>(), profile.len());
    }

    #[test]
    fn enclosing_chain_and_pair_at() {
        let text = "f(g([x]))";
        let chain = enclosing_chain(text, 5, &opts());
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].kind, BracketChar::Square);
        assert_eq!(chain[2].kind, BracketChar::Paren);
        assert_eq!(pair_at(text, 1, &opts()), Some(8));
        assert_eq!(pair_at(text, 8, &opts()), Some(1));
        assert_eq!(pair_at("no brackets", 0, &opts()), None);
    }

    #[test]
    fn angle_brackets_opt_in() {
        let text = "Vec<Vec<i32>>";
        assert!(diagnose(text, &opts()).is_balanced());
        let angle = DiagnoseOptions {
            angle_brackets: true,
            ..opts()
        };
        let d = diagnose(text, &angle);
        assert!(d.is_balanced());
        assert_eq!(d.matched_pairs, 2);
        assert!(!diagnose("Vec<i32", &angle).is_balanced());
    }

    #[test]
    fn hostile_inputs() {
        // Deep nesting past stack cap: truncated, no panic.
        let text = "(".repeat(MAX_STACK_DEPTH + 500);
        let d = diagnose(&text, &opts());
        assert!(d.truncated);
        assert!(d.issues.len() <= MAX_ISSUES);
        // Multibyte + unterminated string/comment.
        let d = diagnose("héllo→ \"unterminated (\n/* never closed {", &opts());
        assert!(d.summary().contains("pairs"));
        // Stale repair plan skips instead of panicking.
        let plan = RepairPlan {
            strategy: RepairStrategy::DeleteStrays,
            edits: vec![RepairEdit::Delete {
                offset: 999,
                len: 1,
            }],
            truncated: false,
        };
        let (out, skipped) = apply_repair("abc", &plan);
        assert_eq!(out, "abc");
        assert_eq!(skipped, 1);
    }

    #[test]
    fn stale_diagnosis_and_offsets_do_not_panic() {
        // related_offset inside a multibyte scalar / past EOF:
        // a stale diagnosis must not panic repair_plan.
        for related in [1usize, 999, usize::MAX] {
            let diag = BracketDiagnosis {
                issues: vec![BracketIssue {
                    kind: IssueKind::MismatchedClose,
                    offset: 2,
                    line: 0,
                    column: 1,
                    bracket: BracketChar::Square,
                    related_offset: Some(related),
                    message: "stale".into(),
                }],
                ..Default::default()
            };
            for strategy in [
                RepairStrategy::ReplaceMismatch,
                RepairStrategy::InsertClosers,
                RepairStrategy::DeleteStrays,
            ] {
                let plan = repair_plan("é]", &diag, strategy);
                let _ = apply_repair("é]", &plan);
            }
        }
        // pair_at with offset inside 'é' (bytes 0..2) snaps down.
        assert_eq!(pair_at("é(x)", 1, &opts()), Some(4));
        assert_eq!(pair_at("é(x)", usize::MAX, &opts()), None);
        // `#` comment detection still line-start-only after
        // strings/block comments spanning lines.
        assert!(diagnose("\"unterminated (\n  # ]\n()", &opts()).is_balanced());
        assert!(!diagnose("/* x\ny */ # ]\n()", &opts()).is_balanced());
        assert!(!diagnose("x # ]", &opts()).is_balanced());
        // depth_ceiling is a pub field: usize::MAX must not
        // overflow the ceiling + 1 comparison.
        let huge = DiagnoseOptions {
            depth_ceiling: usize::MAX,
            ..opts()
        };
        let d = diagnose("(((", &huge);
        assert!(!d.issues.iter().any(|i| i.kind == IssueKind::ExcessDepth));
    }

    #[test]
    fn scan_truncation_flag_exact_cap() {
        // Exactly at the cap nothing is cut: no false positive.
        let exact = "a".repeat(MAX_SCAN_BYTES);
        assert!(!diagnose(&exact, &opts()).truncated);
        let over = "a".repeat(MAX_SCAN_BYTES + 1);
        assert!(diagnose(&over, &opts()).truncated);
    }

    #[test]
    fn line_column_positions() {
        let d = diagnose("ab\ncd)", &opts());
        assert_eq!(d.issues[0].line, 1);
        assert_eq!(d.issues[0].column, 2);
        let d = diagnose("hé)", &opts());
        assert_eq!(d.issues[0].column, 2); // chars, not bytes
    }
    #[test]
    fn proof4_repair_actually_balances_and_truncated_not_balanced() {
        let opts = DiagnoseOptions::default();
        for strategy in [
            RepairStrategy::InsertClosers,
            RepairStrategy::DeleteStrays,
            RepairStrategy::ReplaceMismatch,
        ] {
            let (fixed, plan) = repair("([{)]}", &opts, strategy);
            assert!(!plan.truncated, "{strategy:?}");
            assert!(
                diagnose(&fixed, &opts).is_balanced(),
                "{strategy:?} left {fixed:?} unbalanced"
            );
        }
        let big = "(".repeat(MAX_SCAN_BYTES + 1);
        let d = diagnose(&big, &opts);
        assert!(d.truncated);
        assert!(!d.is_balanced(), "truncated scan must not claim balanced");
        // Mismatch flood against a deep stack with no matching opener.
        let flood = "(".repeat(4096) + &"]".repeat(200_000);
        let d = diagnose(&flood, &opts);
        assert!(d.truncated);
        assert_eq!(d.issues.len(), MAX_ISSUES);
    }
    #[test]
    fn proof8_pair_at_and_apply_repair_not_quadratic() {
        // pair_at rescanned offset..bracket for a newline for
        // every pair, before the best-so-far prune.
        let text = format!("x{}", "()".repeat(200_000));
        assert_eq!(pair_at(&text, 0, &opts()), Some(2));
        // depth_histogram linear-searched distinct depths.
        let text: String = (0..20_000).map(|_| "(\n").collect();
        let hist = depth_histogram(&text, &opts());
        assert_eq!(hist.iter().map(|&(_, n)| n).sum::<usize>(), 20_001);
        // apply_repair drained/inserted per edit, shifting the
        // tail each time (1000 deletes x ~2MiB tail).
        let text = ")".repeat(1_000) + &"a".repeat(2_000_000);
        let (fixed, plan) = repair(&text, &opts(), RepairStrategy::DeleteStrays);
        assert_eq!(fixed.len(), 2_000_000);
        assert!(!plan.truncated);
    }
}
