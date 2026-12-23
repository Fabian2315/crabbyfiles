//! Layout-aware text extraction: positioned text runs grouped
//! into lines and words, for copy-as-text, reading order and
//! search highlighting.
//!
//! [`crate::scan::extract_text`] flattens a content stream in
//! drawing order. This module tracks the text matrix (`Tm`,
//! `Td`/`TD`, `T*`, `TL` leading, `Tf` size, `Tc`/`Tw` spacing,
//! `Tz` horizontal scale) and the current transformation
//! matrix (`q`/`Q`/`cm`) so each shown string becomes a
//! [`TextRun`] at its page-space position; runs are then
//! grouped into lines (same baseline within tolerance), sorted
//! left-to-right, split into words by gap width, and
//! dehyphenated across line breaks.
//!
//! Form XObjects (`Do`) are entered recursively when the
//! caller supplies a resolver ([`extract_runs_with_forms`]):
//! the form's `/Matrix` is concatenated with the CTM at the
//! `Do`, its own font resources shadow the caller's by name,
//! and the caller's graphics/text state is restored afterwards
//! exactly as `Do` saves/restores it. The scan layer supplies
//! that resolver for real pages (`Scan::page_runs`), so layout
//! extraction sees the same repeated headers / imported pages
//! the flat page text does. Recursion is depth-, cycle- and
//! total-size-capped like the scan layer; a form past a cap is
//! skipped, never half-faked. The bare [`extract_runs`] entry
//! point has no object map, so `Do` is inert there.
//!
//! Honest scope: run positions are page-space points (CTM and
//! form matrices applied, including rotation of the origin),
//! but line grouping is baseline-y based, so rotated or
//! vertical text groups by its transformed baseline only;
//! `Tm` rotation/scale beyond translation is not modelled
//! (font size/width come from `Tf`/`Tz` and the CTM scale).
//! Optional-content (layer) visibility is evaluated when
//! the caller supplies it ([`extract_runs_with_optional_content`]):
//! text inside a hidden `/OC … BDC … EMC` sequence (nested
//! sequences AND together), or inside a Form XObject whose
//! `/OC` entry is hidden, produces no runs — but still
//! advances the text position, so following visible text
//! keeps its true coordinates. The bare entry points have no
//! layer model and extract everything. That is
//! enough for the overwhelmingly common single-column and
//! simple two-column documents; complex magazine layout will
//! still interleave.

use std::collections::HashMap;

use crate::cmap::ToUnicode;
use crate::scan::{decode_hex_bytes, decode_pdf_string, read_literal, unescape_name};

/// One shown string at a position (page-space points, PDF
/// y-up coordinates: origin bottom-left).
#[derive(Clone, Debug, PartialEq)]
pub struct TextRun {
    pub text: String,
    pub x: f32,
    /// Baseline y in PDF coordinates (origin bottom-left).
    pub y: f32,
    pub font_size: f32,
    /// Estimated advance width in points.
    pub width: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TextWord {
    pub text: String,
    pub x: f32,
    pub y: f32,
    pub width: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TextLine {
    pub words: Vec<TextWord>,
    /// Baseline y (PDF coordinates).
    pub y: f32,
    pub font_size: f32,
}

impl TextLine {
    pub fn text(&self) -> String {
        self.words
            .iter()
            .map(|w| w.text.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Average glyph advance as a fraction of font size, used when
/// real font metrics are unavailable (they are, in scan scope).
/// 0.5 em is the classic Helvetica average; word-gap decisions
/// only need the right order of magnitude.
const AVG_GLYPH_EM: f32 = 0.5;

/// Deepest Form XObject nesting entered (mirrors the scan
/// layer's cap; real producers nest a handful deep).
const MAX_FORM_DEPTH: usize = 16;
/// Total decoded Form XObject bytes entered per page (mirrors
/// the scan layer; bounds fan-out bombs).
const MAX_FORM_EXPANSION_BYTES: usize = 16 * 1024 * 1024;
/// Cap on saved graphics states (`q` without matching `Q` in a
/// pathological stream must not grow without bound).
const MAX_GSTATE_STACK: usize = 1024;

fn estimate_width(
    text: &str,
    font_size: f32,
    char_spacing: f32,
    word_spacing: f32,
    h_scale: f32,
) -> f32 {
    let glyphs = text.chars().count() as f32;
    let spaces = text.matches(' ').count() as f32;
    (glyphs * AVG_GLYPH_EM * font_size + glyphs * char_spacing + spaces * word_spacing) * h_scale
        / 100.0
}

/// A Form XObject resolved for layout extraction: its decoded
/// content stream, the font resources visible inside it (its
/// own shadowing the page's, per ISO 32000 §8.10.1), and its
/// `/Matrix` (`[a b c d e f]`, identity when absent).
#[derive(Clone, Debug, Default)]
pub struct ResolvedForm {
    /// Object number, used for cycle detection: a form that
    /// invokes itself (directly or through a cycle) is entered
    /// once and the recursive invocation skipped, while a
    /// repeated invocation from outside the cycle still
    /// extracts each time.
    pub id: u32,
    pub content: Vec<u8>,
    pub fonts: HashMap<String, ToUnicode>,
    pub matrix: [f32; 6],
    /// `/Properties` visibility inside the form (its own
    /// shadowing the page's, like fonts): resource name ->
    /// visible. Names absent here are visible.
    pub properties: HashMap<String, bool>,
    /// The form dictionary's own `/OC` entry evaluates
    /// hidden: the whole form is skipped at `Do`.
    pub hidden: bool,
}

/// Resolves a `Do` name to a Form XObject. The first argument
/// is the object number of the form whose content stream is
/// executing (`None` for the page stream), because resource
/// names are scoped to the stream that uses them: a nested
/// form's names resolve against its own resources plus the
/// page's, never an enclosing form's. Returning `None` (image/
/// PS XObject, unknown name, unreadable stream) skips the
/// `Do` silently.
pub type FormResolver<'a> = dyn FnMut(Option<u32>, &str) -> Option<ResolvedForm> + 'a;

/// Evaluates an inline marked-content property dictionary
/// (`/OC << /Type /OCMD … >> BDC`) to a visibility verdict.
/// The scan layer supplies one backed by the document's
/// optional-content model; returning true keeps the content.
pub type PropertyDictResolver<'a> = dyn FnMut(&str) -> bool + 'a;

/// PDF affine matrix `[a b c d e f]`:
/// `x' = a*x + c*y + e`, `y' = b*x + d*y + f`.
type Matrix = [f32; 6];

const IDENTITY: Matrix = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];

/// `first` applied to user coordinates, then `second`
/// (PDF concatenation order for `cm` and form `/Matrix`).
fn compose(first: Matrix, second: Matrix) -> Matrix {
    let [a1, b1, c1, d1, e1, f1] = first;
    let [a2, b2, c2, d2, e2, f2] = second;
    [
        a2 * a1 + c2 * b1,
        b2 * a1 + d2 * b1,
        a2 * c1 + c2 * d1,
        b2 * c1 + d2 * d1,
        a2 * e1 + c2 * f1 + e2,
        b2 * e1 + d2 * f1 + f2,
    ]
}

fn apply(m: Matrix, x: f32, y: f32) -> (f32, f32) {
    (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5])
}

/// Graphics + text state relevant to positioned extraction.
/// `q`/`Q` save/restore the whole state (text state is part
/// of the graphics state); `Do` does the same around a form.
#[derive(Clone)]
struct State {
    ctm: Matrix,
    x: f32,
    y: f32,
    line_x: f32,
    line_y: f32,
    font_size: f32,
    leading: f32,
    char_spacing: f32,
    word_spacing: f32,
    h_scale: f32,
    current_font: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        State {
            ctm: IDENTITY,
            x: 0.0,
            y: 0.0,
            line_x: 0.0,
            line_y: 0.0,
            font_size: 12.0,
            leading: 0.0,
            char_spacing: 0.0,
            word_spacing: 0.0,
            h_scale: 100.0,
            current_font: None,
        }
    }
}

#[derive(Clone)]
pub(crate) enum Tok {
    Str(Vec<u8>),
    Num(f32),
    Name(String),
    Word(String),
    Open,
    Close,
    /// Inline dictionary operand (`<< … >>`), kept as latin-1
    /// text for marked-content property evaluation.
    Dict(String),
}

/// Streaming content-stream tokenizer: tokens are produced
/// one at a time, never materialised as a whole vector. A
/// 64 MiB stream of `1 1 1 ...` is tens of millions of tokens;
/// collecting them first amplifies the input many times over
/// before a single operator runs. Shared with the scan
/// layer's flat-text extraction so both tokenize identically.
///
/// Inline images (`BI` dict `ID` binary `EI`) are consumed
/// as a unit: the dictionary operands are suppressed and
/// the binary data is skipped to the `EI` terminator, so
/// image bytes that happen to spell `(text) Tj` can never
/// fabricate extracted text (or swallow real text after an
/// unbalanced parenthesis). Consumers see `BI` then a
/// synthetic `EI` word, which clears operand state like
/// any operator.
pub(crate) struct Tokenizer<'a> {
    content: &'a [u8],
    i: usize,
    in_inline_dict: bool,
}

impl<'a> Tokenizer<'a> {
    pub(crate) fn new(content: &'a [u8]) -> Self {
        Tokenizer {
            content,
            i: 0,
            in_inline_dict: false,
        }
    }

    /// Skip inline-image data: `self.i` is just past the
    /// `ID` operator. One whitespace byte separates `ID`
    /// from the data; the data ends at whitespace + `EI` +
    /// a delimiter (or EOF, for a truncated image).
    fn skip_inline_data(&mut self) {
        let content = self.content;
        let is_ws = |b: u8| matches!(b, 0 | 9 | 10 | 12 | 13 | 32);
        let is_delim = |b: u8| {
            is_ws(b)
                || matches!(
                    b,
                    b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                )
        };
        let mut pos = self.i;
        if pos < content.len() && is_ws(content[pos]) {
            pos += 1;
            if content[pos - 1] == b'\r' && content.get(pos) == Some(&b'\n') {
                pos += 1;
            }
        }
        let start = pos;
        while pos + 1 < content.len() {
            if &content[pos..pos + 2] == b"EI"
                && (pos == start || is_ws(content[pos - 1]))
                && content.get(pos + 2).is_none_or(|&b| is_delim(b))
            {
                self.i = pos + 2;
                return;
            }
            pos += 1;
        }
        self.i = content.len();
    }

    fn next_raw(&mut self) -> Option<Tok> {
        let content = self.content;
        while self.i < content.len() {
            let i = self.i;
            match content[i] {
                b'(' => {
                    let (bytes, used) = read_literal(content, i + 1);
                    self.i = i + 1 + used;
                    return Some(Tok::Str(bytes));
                }
                b'<' if content.get(i + 1) == Some(&b'<') => {
                    let (text, used) = read_balanced_dict(content, i);
                    self.i = i + used;
                    return Some(Tok::Dict(text));
                }
                b'<' => {
                    let end = content[i..]
                        .iter()
                        .position(|&c| c == b'>')
                        .map(|e| i + e)
                        .unwrap_or(content.len());
                    let bytes = decode_hex_bytes(&content[i + 1..end]);
                    self.i = (end + 1).min(content.len());
                    return Some(Tok::Str(bytes));
                }
                b'[' => {
                    self.i = i + 1;
                    return Some(Tok::Open);
                }
                b']' => {
                    self.i = i + 1;
                    return Some(Tok::Close);
                }
                b'%' => {
                    while self.i < content.len() && content[self.i] != b'\n' {
                        self.i += 1;
                    }
                }
                b if b.is_ascii_whitespace() => self.i = i + 1,
                _ => {
                    // '/' and '{'/'}' are PDF delimiters too:
                    // `12/F1` is a number then a name, and a
                    // name ends at the next delimiter.
                    let start = i;
                    let mut end = if content[i] == b'/' { i + 1 } else { i };
                    while end < content.len()
                        && !content[end].is_ascii_whitespace()
                        && !matches!(
                            content[end],
                            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                        )
                    {
                        end += 1;
                    }
                    if start == end {
                        self.i = i + 1; // stray delimiter; never spin
                        continue;
                    }
                    self.i = end;
                    let word = String::from_utf8_lossy(&content[start..end]).into_owned();
                    if let Some(name) = word.strip_prefix('/') {
                        return Some(Tok::Name(unescape_name(name)));
                    } else if let Some(n) = pdf_number(&word) {
                        return Some(Tok::Num(n));
                    } else if !word.is_empty() {
                        return Some(Tok::Word(word));
                    }
                }
            }
        }
        None
    }
}

/// A PDF number: optional sign, digits with an optional
/// fractional part (or a bare fraction). Rust's f32 parser
/// also accepts `NaN`, `inf` and `1e999`, none of which are
/// PDF numbers; accepting them poisons positions and font
/// sizes with non-finite values.
fn pdf_number(word: &str) -> Option<f32> {
    let body = word.strip_prefix(['+', '-']).unwrap_or(word);
    let (int, frac) = match body.split_once('.') {
        Some((int, frac)) => (int, Some(frac)),
        None => (body, None),
    };
    if int.is_empty() && frac.is_none_or(|f| f.is_empty()) {
        return None;
    }
    if !int.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(frac) = frac {
        if !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    word.parse::<f32>().ok().filter(|n| n.is_finite())
}

impl Iterator for Tokenizer<'_> {
    type Item = Tok;
    fn next(&mut self) -> Option<Tok> {
        loop {
            let tok = self.next_raw()?;
            if self.in_inline_dict {
                match &tok {
                    Tok::Word(w) if w == "ID" => {
                        self.in_inline_dict = false;
                        self.skip_inline_data();
                        return Some(Tok::Word("EI".to_string()));
                    }
                    // Dictionary values are names, numbers,
                    // strings, arrays, dicts and booleans;
                    // any other operator means the BI was
                    // malformed and normal parsing resumes.
                    Tok::Word(w) if !matches!(w.as_str(), "true" | "false" | "null") => {
                        self.in_inline_dict = false;
                        return Some(tok);
                    }
                    _ => continue,
                }
            }
            if matches!(&tok, Tok::Word(w) if w == "BI") {
                self.in_inline_dict = true;
            }
            return Some(tok);
        }
    }
}

/// Operand-stack caps shared by both extraction paths. No
/// operator takes more than a handful of operands, so an
/// unbounded stack is pure hostile amplification (`/A /A /A
/// ...` with no operator retains every name). Names keep the
/// first two (marked-content `/OC /Name`) and the last
/// (`Tf`/`Do` read the last); numbers keep the last 64
/// (`cm`/`Tm` read the last six).
pub(crate) fn push_name_capped(names: &mut Vec<String>, name: String) {
    if names.len() < 8 {
        names.push(name);
    } else if let Some(last) = names.last_mut() {
        *last = name;
    }
}

pub(crate) fn push_num_capped(nums: &mut Vec<f32>, num: f32) {
    if nums.len() >= 64 {
        nums.drain(..32);
    }
    nums.push(num);
}

/// Cap on items retained from one `[...]` array operand (a
/// `TJ` array of millions of fragments is a flood, not text).
pub(crate) const MAX_ARRAY_ITEMS: usize = 262_144;
/// Cap on positioned runs retained per extraction: the scan
/// layer's aggregate text budget would drop them anyway, and
/// materialising millions of runs first is the allocation
/// the budget exists to prevent.
const MAX_RUNS: usize = 1_000_000;
/// Aggregate decoded-text bytes retained per extraction,
/// across all runs/forms and both decode paths. The CMap
/// path caps each decode call, but the plain-string path
/// had no cap at all and neither bounded the total: many
/// large `Tj` strings accumulated unbounded retained text
/// with `truncated == false`.
const MAX_EXTRACTED_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// Balanced `<< … >>` at `start` as latin-1 text plus bytes
/// consumed; literal/hex strings inside are skipped as units
/// so a `>>` inside a string cannot close the dictionary.
/// Unterminated input consumes the rest (never spins).
pub(crate) fn read_balanced_dict(content: &[u8], start: usize) -> (String, usize) {
    let mut depth = 0usize;
    let mut i = start;
    while i < content.len() {
        match content[i] {
            b'(' => {
                let (_, used) = read_literal(content, i + 1);
                i += 1 + used;
            }
            b'<' if content.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if content.get(i + 1) == Some(&b'>') => {
                depth = depth.saturating_sub(1);
                i += 2;
                if depth == 0 {
                    break;
                }
            }
            b'<' => {
                while i < content.len() && content[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            b'%' => {
                while i < content.len() && content[i] != b'\n' {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    let end = i.min(content.len());
    (
        content[start..end].iter().map(|&b| b as char).collect(),
        end - start,
    )
}

/// Extract positioned runs from a content stream. `Do` is
/// inert here (no object map); use
/// [`extract_runs_with_forms`] for page extraction.
pub fn extract_runs(content: &[u8], fonts: &HashMap<String, ToUnicode>) -> Vec<TextRun> {
    extract_runs_capped(content, fonts).0
}

/// [`extract_runs`] plus a truncation flag: `true` when a
/// cap (decoded-text, run count, TJ array items, form
/// expansion, state stacks) dropped visible text, so the
/// runs must not be presented as the complete page text.
pub fn extract_runs_capped(
    content: &[u8],
    fonts: &HashMap<String, ToUnicode>,
) -> (Vec<TextRun>, bool) {
    extract_runs_with_forms_capped(content, fonts, &mut |_, _| None)
}

/// Extract positioned runs from a page content stream,
/// entering Form XObjects at `Do` via `resolve` (see
/// [`FormResolver`]). Form text lands at its true page-space
/// position (form `/Matrix` and the CTM at the `Do` applied),
/// so a header form drawn at the top of the page groups with
/// the top line in [`layout_lines`], not wherever its internal
/// coordinates happen to sit.
pub fn extract_runs_with_forms(
    content: &[u8],
    fonts: &HashMap<String, ToUnicode>,
    resolve: &mut FormResolver<'_>,
) -> Vec<TextRun> {
    extract_runs_with_forms_capped(content, fonts, resolve).0
}

/// [`extract_runs_with_forms`] plus the truncation flag
/// described on [`extract_runs_capped`].
pub fn extract_runs_with_forms_capped(
    content: &[u8],
    fonts: &HashMap<String, ToUnicode>,
    resolve: &mut FormResolver<'_>,
) -> (Vec<TextRun>, bool) {
    extract_runs_with_optional_content_capped(content, fonts, &HashMap::new(), resolve, &mut |_| {
        true
    })
}

/// As [`extract_runs_with_forms`], evaluating optional-content
/// (layer) visibility: `properties` maps the page's
/// `/Resources /Properties` names to visibility verdicts from
/// the document's default configuration, and
/// `resolve_property_dict` evaluates inline property
/// dictionaries. Text in a hidden `/OC … BDC … EMC` sequence
/// (or a form whose `/OC` entry is hidden) yields no runs but
/// still advances the text position. See
/// [`crate::optional_content`].
pub fn extract_runs_with_optional_content(
    content: &[u8],
    fonts: &HashMap<String, ToUnicode>,
    properties: &HashMap<String, bool>,
    resolve: &mut FormResolver<'_>,
    resolve_property_dict: &mut PropertyDictResolver<'_>,
) -> Vec<TextRun> {
    extract_runs_with_optional_content_capped(
        content,
        fonts,
        properties,
        resolve,
        resolve_property_dict,
    )
    .0
}

/// [`extract_runs_with_optional_content`] plus the
/// truncation flag described on [`extract_runs_capped`].
pub fn extract_runs_with_optional_content_capped(
    content: &[u8],
    fonts: &HashMap<String, ToUnicode>,
    properties: &HashMap<String, bool>,
    resolve: &mut FormResolver<'_>,
    resolve_property_dict: &mut PropertyDictResolver<'_>,
) -> (Vec<TextRun>, bool) {
    let mut runs = Vec::new();
    let mut budget = MAX_FORM_EXPANSION_BYTES;
    let mut text_budget = MAX_EXTRACTED_TEXT_BYTES;
    let mut truncated = false;
    extract_into(
        content,
        fonts,
        properties,
        State::default(),
        None,
        0,
        &mut Vec::new(),
        &mut budget,
        &mut text_budget,
        resolve,
        resolve_property_dict,
        &mut runs,
        &mut truncated,
    );
    (runs, truncated)
}

#[allow(clippy::too_many_arguments)]
fn extract_into(
    content: &[u8],
    fonts: &HashMap<String, ToUnicode>,
    properties: &HashMap<String, bool>,
    mut state: State,
    enclosing: Option<u32>,
    depth: usize,
    stack: &mut Vec<u32>,
    budget: &mut usize,
    text_budget: &mut usize,
    resolve: &mut FormResolver<'_>,
    resolve_property_dict: &mut PropertyDictResolver<'_>,
    runs: &mut Vec<TextRun>,
    truncated: &mut bool,
) {
    let decode = |bytes: &[u8], font: &Option<String>| -> (String, bool) {
        match font.as_ref().and_then(|name| fonts.get(name)) {
            Some(cmap) => cmap.decode_capped(bytes),
            None => (decode_pdf_string(bytes), false),
        }
    };
    let show = |runs: &mut Vec<TextRun>,
                mut text: String,
                state: &mut State,
                visible: bool,
                truncated: &mut bool,
                text_budget: &mut usize| {
        if text.is_empty() {
            return;
        }
        let width = estimate_width(
            &text,
            state.font_size,
            state.char_spacing,
            state.word_spacing,
            state.h_scale,
        );
        let (px, py) = apply(state.ctm, state.x, state.y);
        // CTM scale: x-axis magnitude for width, y-axis for the
        // effective font size (a form scaled 2x draws 24pt text
        // from a 12pt Tf).
        let x_scale = (state.ctm[0] * state.ctm[0] + state.ctm[1] * state.ctm[1]).sqrt();
        let y_scale = (state.ctm[2] * state.ctm[2] + state.ctm[3] * state.ctm[3]).sqrt();
        if visible {
            // Aggregate retained-text budget (width above
            // used the full text, so position advance stays
            // true even when retention is capped).
            if text.len() > *text_budget {
                *truncated = true;
                let mut end = *text_budget;
                while end > 0 && !text.is_char_boundary(end) {
                    end -= 1;
                }
                text.truncate(end);
            }
            *text_budget = text_budget.saturating_sub(text.len());
        }
        if visible && (runs.len() >= MAX_RUNS || text.is_empty()) {
            if runs.len() >= MAX_RUNS {
                *truncated = true;
            }
        } else if visible {
            runs.push(TextRun {
                text,
                x: px,
                y: py,
                font_size: state.font_size * y_scale,
                width: width * x_scale,
            });
        }
        // Hidden text still advances the text position: the
        // operators execute, only the painting is suppressed.
        state.x += width;
    };

    let mut saved: Vec<State> = Vec::new();
    let mut nums: Vec<f32> = Vec::new();
    let mut last_str: Option<Vec<u8>> = None;
    let mut names: Vec<String> = Vec::new();
    let mut last_dict: Option<String> = None;
    let mut array: Vec<Tok> = Vec::new();
    let mut in_array = false;
    // Marked-content visibility stack (cumulative AND); the
    // form-local stack starts visible because a hidden `Do`
    // never enters the form.
    let mut marked: Vec<bool> = Vec::new();
    // Overflow past the stack caps is counted, not dropped:
    // a dropped hidden BDC would leak its text as visible,
    // and a dropped q would let its Q pop a real saved
    // state. Excess marked visibility is the AND of every
    // excess sequence (conservative until all excess EMCs
    // arrive; the truncation flag is already set).
    let mut saved_excess = 0usize;
    // Outermost excess q's state, restored when the excess
    // Qs balance: intermediate excess states are lost
    // (signalled), but the final Q lands back where the
    // first dropped q started instead of popping a real
    // saved state or leaving the CTM moved.
    let mut saved_excess_state: Option<State> = None;
    let mut marked_excess = 0usize;
    let mut marked_excess_visible = true;

    for tok in Tokenizer::new(content) {
        match tok {
            Tok::Open => {
                in_array = true;
                array.clear();
            }
            Tok::Close => in_array = false,
            Tok::Str(s) if in_array => {
                if array.len() < MAX_ARRAY_ITEMS {
                    array.push(Tok::Str(s));
                } else {
                    *truncated = true;
                }
            }
            Tok::Num(n) if in_array => {
                if array.len() < MAX_ARRAY_ITEMS {
                    array.push(Tok::Num(n));
                } else {
                    *truncated = true;
                }
            }
            Tok::Str(s) => last_str = Some(s),
            Tok::Name(n) if !in_array => push_name_capped(&mut names, n),
            Tok::Name(_) => {}
            Tok::Dict(d) if !in_array => last_dict = Some(d),
            Tok::Dict(_) => {}
            Tok::Num(n) => push_num_capped(&mut nums, n),
            Tok::Word(w) => {
                match w.as_str() {
                    "q" => {
                        if saved.len() < MAX_GSTATE_STACK && saved_excess == 0 {
                            saved.push(state.clone());
                        } else {
                            if saved_excess == 0 {
                                saved_excess_state = Some(state.clone());
                            }
                            saved_excess += 1;
                            *truncated = true;
                        }
                    }
                    "Q" => {
                        if saved_excess > 0 {
                            saved_excess -= 1;
                            if saved_excess == 0 {
                                if let Some(prev) = saved_excess_state.take() {
                                    state = prev;
                                }
                            }
                        } else if let Some(prev) = saved.pop() {
                            state = prev;
                        }
                    }
                    "cm" => {
                        if nums.len() >= 6 {
                            let n = &nums[nums.len() - 6..];
                            let m = [n[0], n[1], n[2], n[3], n[4], n[5]];
                            if m.iter().all(|v| v.is_finite()) {
                                state.ctm = compose(m, state.ctm);
                            }
                        }
                    }
                    "Do" => {
                        if marked.last().copied().unwrap_or(true) && marked_excess_visible {
                            if let Some(name) = names.last().cloned() {
                                enter_form(
                                    &name,
                                    &state,
                                    enclosing,
                                    depth,
                                    stack,
                                    budget,
                                    text_budget,
                                    resolve,
                                    resolve_property_dict,
                                    runs,
                                    truncated,
                                );
                            }
                        }
                    }
                    "BDC" => {
                        let parent =
                            marked.last().copied().unwrap_or(true) && marked_excess_visible;
                        let own = if names.first().map(String::as_str) == Some("OC") {
                            match (names.get(1), &last_dict) {
                                (Some(name), _) => properties.get(name).copied().unwrap_or(true),
                                (None, Some(dict)) => resolve_property_dict(dict),
                                (None, None) => true,
                            }
                        } else if let Some(dict) = &last_dict {
                            // A property dictionary on another tag
                            // may still carry an /OC entry.
                            resolve_property_dict(dict)
                        } else {
                            true
                        };
                        if marked.len() < MAX_GSTATE_STACK && marked_excess == 0 {
                            marked.push(parent && own);
                        } else {
                            marked_excess += 1;
                            marked_excess_visible &= parent && own;
                            *truncated = true;
                        }
                    }
                    "BMC" => {
                        let parent =
                            marked.last().copied().unwrap_or(true) && marked_excess_visible;
                        if marked.len() < MAX_GSTATE_STACK && marked_excess == 0 {
                            marked.push(parent);
                        } else {
                            marked_excess += 1;
                            marked_excess_visible &= parent;
                            *truncated = true;
                        }
                    }
                    "EMC" => {
                        if marked_excess > 0 {
                            marked_excess -= 1;
                            if marked_excess == 0 {
                                marked_excess_visible = true;
                            }
                        } else {
                            marked.pop();
                        }
                    }
                    "BT" => {
                        state.x = 0.0;
                        state.y = 0.0;
                        state.line_x = 0.0;
                        state.line_y = 0.0;
                    }
                    // Missing operands are malformed, not a
                    // reset to defaults: fabricating leading
                    // 0 / spacing 0 / scale 100 / no font
                    // silently moves every following run.
                    "Tf" => {
                        if let (Some(name), Some(size)) = (names.last(), nums.last()) {
                            state.current_font = Some(name.clone());
                            state.font_size = *size;
                        }
                    }
                    "TL" => {
                        if let Some(v) = nums.last() {
                            state.leading = *v;
                        }
                    }
                    "Tc" => {
                        if let Some(v) = nums.last() {
                            state.char_spacing = *v;
                        }
                    }
                    "Tw" => {
                        if let Some(v) = nums.last() {
                            state.word_spacing = *v;
                        }
                    }
                    "Tz" => {
                        if let Some(v) = nums.last() {
                            state.h_scale = *v;
                        }
                    }
                    "Td" | "TD" => {
                        if nums.len() >= 2 {
                            let (tx, ty) = (nums[nums.len() - 2], nums[nums.len() - 1]);
                            state.line_x += tx;
                            state.line_y += ty;
                            state.x = state.line_x;
                            state.y = state.line_y;
                            if w == "TD" {
                                state.leading = -ty;
                            }
                        }
                    }
                    "Tm" => {
                        if nums.len() >= 6 {
                            // a b c d e f: e/f are translation.
                            state.line_x = nums[nums.len() - 2];
                            state.line_y = nums[nums.len() - 1];
                            state.x = state.line_x;
                            state.y = state.line_y;
                        }
                    }
                    "T*" => {
                        state.line_y -= if state.leading > 0.0 {
                            state.leading
                        } else {
                            state.font_size * 1.2
                        };
                        state.x = state.line_x;
                        state.y = state.line_y;
                    }
                    "Tj" => {
                        if let Some(s) = last_str.take() {
                            let visible =
                                marked.last().copied().unwrap_or(true) && marked_excess_visible;
                            let (text, capped) = decode(&s, &state.current_font);
                            if visible && capped {
                                *truncated = true;
                            }
                            show(runs, text, &mut state, visible, truncated, text_budget);
                        }
                    }
                    "TJ" => {
                        for item in array.drain(..) {
                            match item {
                                Tok::Str(s) => {
                                    let visible = marked.last().copied().unwrap_or(true)
                                        && marked_excess_visible;
                                    let (text, capped) = decode(&s, &state.current_font);
                                    if visible && capped {
                                        *truncated = true;
                                    }
                                    show(runs, text, &mut state, visible, truncated, text_budget);
                                }
                                // Kern adjustment in thousandths of em;
                                // negative moves right.
                                Tok::Num(n) => {
                                    state.x += -n / 1000.0 * state.font_size;
                                }
                                _ => {}
                            }
                        }
                    }
                    "'" | "\"" => {
                        // `aw ac (string) "` also sets word
                        // and char spacing; ignoring them
                        // fabricated the advance width.
                        if w == "\"" && nums.len() >= 2 {
                            state.word_spacing = nums[nums.len() - 2];
                            state.char_spacing = nums[nums.len() - 1];
                        }
                        state.line_y -= if state.leading > 0.0 {
                            state.leading
                        } else {
                            state.font_size * 1.2
                        };
                        state.x = state.line_x;
                        state.y = state.line_y;
                        if let Some(s) = last_str.take() {
                            let visible =
                                marked.last().copied().unwrap_or(true) && marked_excess_visible;
                            let (text, capped) = decode(&s, &state.current_font);
                            if visible && capped {
                                *truncated = true;
                            }
                            show(runs, text, &mut state, visible, truncated, text_budget);
                        }
                    }
                    _ => {}
                }
                // Every operator consumes its operands: a
                // string/array left over from before an
                // intervening operator must not be shown by
                // a later Tj/TJ that has no operand.
                nums.clear();
                names.clear();
                last_dict = None;
                last_str = None;
                array.clear();
                in_array = false;
            }
        }
    }
}

/// Enter the Form XObject named `name` at a `Do`. The form
/// executes with the caller's state cloned (font selection
/// inherited, decoded through the form's own resources) and
/// its `/Matrix` concatenated onto the CTM; the caller's
/// state is untouched, which is exactly the save/restore
/// `Do` specifies — an unbalanced `q`/`Q` or a `Tf` inside
/// the form cannot leak out. Depth/cycle/size caps mirror
/// the scan layer.
#[allow(clippy::too_many_arguments)]
fn enter_form(
    name: &str,
    caller: &State,
    enclosing: Option<u32>,
    depth: usize,
    stack: &mut Vec<u32>,
    budget: &mut usize,
    text_budget: &mut usize,
    resolve: &mut FormResolver<'_>,
    resolve_property_dict: &mut PropertyDictResolver<'_>,
    runs: &mut Vec<TextRun>,
    truncated: &mut bool,
) {
    if depth >= MAX_FORM_DEPTH || *budget == 0 {
        *truncated = true;
        return;
    }
    let Some(form) = resolve(enclosing, name) else {
        return;
    };
    if form.hidden {
        return;
    }
    if stack.contains(&form.id) || form.content.len() > *budget {
        *truncated = true;
        return;
    }
    if !form.matrix.iter().all(|v| v.is_finite()) {
        *truncated = true;
        return;
    }
    *budget -= form.content.len();
    let mut state = caller.clone();
    state.ctm = compose(form.matrix, caller.ctm);
    stack.push(form.id);
    extract_into(
        &form.content,
        &form.fonts,
        &form.properties,
        state,
        Some(form.id),
        depth + 1,
        stack,
        budget,
        text_budget,
        resolve,
        resolve_property_dict,
        runs,
        truncated,
    );
    stack.pop();
}

/// Group runs into lines in reading order (top line first —
/// PDF y grows upward, so descending y), words split on gaps
/// wider than ~0.25 em or explicit spaces.
pub fn layout_lines(runs: &[TextRun]) -> Vec<TextLine> {
    // Non-finite geometry (forged/restored runs) has no
    // place in reading order: NaN comparisons are not a
    // total order for the sort and the runs leaked into
    // layout text at fabricated positions.
    let mut sorted: Vec<&TextRun> = runs
        .iter()
        .filter(|r| {
            !r.text.trim().is_empty()
                && r.x.is_finite()
                && r.y.is_finite()
                && r.font_size.is_finite()
                && r.font_size > 0.0
        })
        .collect();
    // Sort by baseline descending, then x ascending; grouping
    // tolerance is relative to font size so superscripts stay
    // with their line but the next line does not merge.
    sorted.sort_by(|a, b| {
        b.y.partial_cmp(&a.y)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.x.partial_cmp(&b.x).unwrap_or(std::cmp::Ordering::Equal))
    });
    let mut lines: Vec<TextLine> = Vec::new();
    for run in sorted {
        let tolerance = (run.font_size * 0.4).max(2.0);
        let line = match lines.last_mut() {
            Some(line) if (line.y - run.y).abs() <= tolerance => line,
            _ => {
                lines.push(TextLine {
                    words: Vec::new(),
                    y: run.y,
                    font_size: run.font_size,
                });
                lines.last_mut().unwrap()
            }
        };
        line.font_size = line.font_size.max(run.font_size);
        // Split the run into words, tracking approximate x.
        let mut cursor = run.x;
        for part in run.text.split(' ') {
            if part.is_empty() {
                cursor += estimate_width(" ", run.font_size, 0.0, 0.0, 100.0);
                continue;
            }
            let width = estimate_width(part, run.font_size, 0.0, 0.0, 100.0);
            // Merge with the previous word when the gap is tiny
            // (kerning-split fragments of one word).
            let merge = match line.words.last() {
                Some(prev) => {
                    let gap = cursor - (prev.x + prev.width);
                    gap < run.font_size * 0.18 && prev.y == run.y
                }
                None => false,
            };
            if merge {
                let prev = line.words.last_mut().unwrap();
                prev.text.push_str(part);
                prev.width = cursor + width - prev.x;
            } else {
                line.words.push(TextWord {
                    text: part.to_string(),
                    x: cursor,
                    y: run.y,
                    width,
                });
            }
            cursor += width + estimate_width(" ", run.font_size, 0.0, 0.0, 100.0);
        }
    }
    for line in &mut lines {
        line.words
            .sort_by(|a, b| a.x.partial_cmp(&b.x).unwrap_or(std::cmp::Ordering::Equal));
    }
    lines
}

/// Plain text in reading order: lines joined with `\n`,
/// paragraph breaks (baseline gap > 1.8x font size) as blank
/// lines, and end-of-line hyphenation rejoined
/// (`exam-\nple` -> `example`) when the next line starts
/// lowercase.
pub fn layout_text(runs: &[TextRun]) -> String {
    let lines = layout_lines(runs);
    let mut out = String::new();
    let mut prev: Option<&TextLine> = None;
    for line in &lines {
        let text = line.text();
        if let Some(prev_line) = prev {
            let gap = prev_line.y - line.y;
            let hyphenated =
                out.ends_with('-') && text.chars().next().is_some_and(|c| c.is_lowercase());
            if hyphenated {
                out.pop();
            } else if gap > prev_line.font_size * 1.8 {
                out.push_str("\n\n");
            } else {
                out.push('\n');
            }
        }
        out.push_str(&text);
        prev = Some(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positioned_runs_and_reading_order() {
        // Two lines drawn out of order (footer first), a TJ kern
        // split word, and a second column fragment on line 1.
        let content = b"BT /F1 12 Tf 72 72 Td (Footer note) Tj ET \
                        BT /F1 12 Tf 72 700 Td [(Hel) 20 (lo)] TJ ( world) Tj ET \
                        BT /F1 12 Tf 400 700 Td (Right) Tj ET \
                        BT /F1 12 Tf 72 684 Td (Second line here) Tj ET";
        let runs = extract_runs(content, &HashMap::new());
        let lines = layout_lines(&runs);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].text(), "Hello world Right");
        assert_eq!(lines[1].text(), "Second line here");
        assert_eq!(lines[2].text(), "Footer note");
        let text = layout_text(&runs);
        assert!(text.starts_with("Hello world Right\nSecond line here"));
        assert!(text.contains("\n\nFooter note"), "paragraph gap: {text:?}");
    }

    #[test]
    fn dehyphenation_and_tm_positioning() {
        let content = b"BT /F1 11 Tf 1 0 0 1 72 720 Tm (The exam-) Tj \
                        0 -14 Td (ple continues) Tj ET";
        let runs = extract_runs(content, &HashMap::new());
        assert_eq!(layout_text(&runs), "The example continues");
        assert_eq!(runs[0].x, 72.0);
        assert_eq!(runs[0].y, 720.0);
    }

    #[test]
    fn word_gap_splits_columns() {
        // Same baseline, far-apart fragments are separate words
        // even without spaces in the strings.
        let content = b"BT /F1 12 Tf 72 700 Td (Left) Tj 200 0 Td (Right) Tj ET";
        let runs = extract_runs(content, &HashMap::new());
        let lines = layout_lines(&runs);
        assert_eq!(lines[0].words.len(), 2);
        assert_eq!(lines[0].text(), "Left Right");
    }

    #[test]
    fn ctm_translate_scale_and_restore() {
        // q/cm moves and scales; Q restores. The scaled run's
        // font size and width scale with the CTM, its origin is
        // transformed, and the run after Q is back at identity.
        let content = b"BT /F1 12 Tf 72 700 Td (plain) Tj ET \
                        q 2 0 0 2 100 600 cm BT /F1 12 Tf 10 10 Td (scaled) Tj ET Q \
                        BT /F1 12 Tf 72 684 Td (back) Tj ET";
        let runs = extract_runs(content, &HashMap::new());
        assert_eq!(runs.len(), 3);
        assert_eq!(
            (runs[0].x, runs[0].y, runs[0].font_size),
            (72.0, 700.0, 12.0)
        );
        assert_eq!(
            (runs[1].x, runs[1].y, runs[1].font_size),
            (120.0, 620.0, 24.0)
        );
        assert!(runs[1].width > runs[0].width, "scaled width: {runs:?}");
        assert_eq!(
            (runs[2].x, runs[2].y, runs[2].font_size),
            (72.0, 684.0, 12.0)
        );
        // Reading order follows transformed baselines.
        assert_eq!(layout_text(&runs), "plain\nback\n\nscaled");
    }

    #[test]
    fn form_xobject_runs_at_page_position_with_shadowing() {
        // Header form whose internal origin is (0,0), placed at
        // the top of the page by its /Matrix; drawn last but
        // must read first. Its /F1 is a CID font (ToUnicode)
        // shadowing the page /F1, and its Tf/q must not leak
        // into the caller. The nested form resolves against
        // the enclosing form id.
        let mut form_fonts = HashMap::new();
        form_fonts.insert(
            "F1".to_string(),
            crate::cmap::parse_cmap(
                b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
                  1 beginbfchar <0001> <03A9> endbfchar",
            ),
        );
        let mut resolve = |enclosing: Option<u32>, name: &str| match (enclosing, name) {
            (None, "Head") => Some(ResolvedForm {
                id: 5,
                content: b"q BT /F1 12 Tf 72 0 Td <0001> Tj ET /Inner Do".to_vec(),
                fonts: form_fonts.clone(),
                matrix: [1.0, 0.0, 0.0, 1.0, 0.0, 720.0],
                properties: HashMap::new(),
                hidden: false,
            }),
            (Some(5), "Inner") => Some(ResolvedForm {
                id: 9,
                content: b"BT /F1 12 Tf 200 0 Td (inner) Tj ET".to_vec(),
                fonts: HashMap::new(),
                matrix: [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
                properties: HashMap::new(),
                hidden: false,
            }),
            _ => None,
        };
        let content = b"BT /F1 12 Tf 72 700 Td (body) Tj ET /Head Do \
                        BT /F1 12 Tf 72 684 Td (after) Tj ET";
        let runs = extract_runs_with_forms(content, &HashMap::new(), &mut resolve);
        let texts: Vec<&str> = runs.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["body", "\u{3a9}", "inner", "after"], "{runs:?}");
        assert_eq!((runs[1].x, runs[1].y), (72.0, 720.0));
        assert_eq!((runs[2].x, runs[2].y), (200.0, 720.0));
        // Caller font size/position restored after the form.
        assert_eq!(
            (runs[3].x, runs[3].y, runs[3].font_size),
            (72.0, 684.0, 12.0)
        );
        assert_eq!(layout_text(&runs), "\u{3a9} inner\nbody\nafter");
    }

    #[test]
    fn form_cycles_terminate_and_repeats_extract() {
        let mut resolve = |_enclosing: Option<u32>, name: &str| match name {
            "A" => Some(ResolvedForm {
                id: 5,
                content: b"BT (alpha) Tj ET /A Do /B Do".to_vec(),
                fonts: HashMap::new(),
                matrix: IDENTITY,
                properties: HashMap::new(),
                hidden: false,
            }),
            "B" => Some(ResolvedForm {
                id: 6,
                content: b"BT (beta) Tj ET /A Do".to_vec(),
                fonts: HashMap::new(),
                matrix: IDENTITY,
                properties: HashMap::new(),
                hidden: false,
            }),
            _ => None,
        };
        let runs = extract_runs_with_forms(b"/A Do /A Do", &HashMap::new(), &mut resolve);
        let texts: Vec<&str> = runs.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["alpha", "beta", "alpha", "beta"]);
    }
    #[test]
    fn hidden_optional_content_yields_no_runs_but_advances() {
        // /Off layer hidden, /On visible; nested hidden inside
        // visible; inline property dict evaluated by resolver;
        // a hidden form skipped at Do. Hidden text in the same
        // text object still advances x for the visible tail.
        let mut properties = HashMap::new();
        properties.insert("On".to_string(), true);
        properties.insert("Off".to_string(), false);
        let mut resolve = |_enclosing: Option<u32>, name: &str| match name {
            "HiddenForm" => Some(ResolvedForm {
                id: 5,
                content: b"BT (form secret) Tj ET".to_vec(),
                fonts: HashMap::new(),
                matrix: IDENTITY,
                properties: HashMap::new(),
                hidden: true,
            }),
            _ => None,
        };
        let content = b"BT /F1 12 Tf 72 720 Td (Always) Tj ET \
                        /OC /Off BDC BT /F1 12 Tf 72 700 Td (Secret) Tj ET EMC \
                        /OC /On BDC BT /F1 12 Tf 72 680 Td (Shown) Tj ET \
                        /OC /Off BDC BT /F1 12 Tf 72 660 Td (Nested) Tj ET EMC \
                        BT /F1 12 Tf 72 640 Td (Back) Tj ET EMC \
                        /OC << /Type /OCMD /OCGs [7 0 R] >> BDC \
                        BT /F1 12 Tf 72 620 Td (Inline) Tj ET EMC \
                        /HiddenForm Do \
                        BT /F1 12 Tf 72 600 Td /OC /Off BDC (HiddenPrefix) Tj EMC (Tail) Tj ET";
        let runs = extract_runs_with_optional_content(
            content,
            &HashMap::new(),
            &properties,
            &mut resolve,
            &mut |dict| !dict.contains("OCMD"),
        );
        let texts: Vec<&str> = runs.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["Always", "Shown", "Back", "Tail"], "{runs:?}");
        // Tail starts after the hidden prefix's advance.
        assert!(runs[3].x > 72.0, "{runs:?}");
        assert_eq!(layout_text(&runs), "Always\n\nShown\n\nBack\n\nTail");
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    #[test]
    fn proof3_runs_decode_cap_is_signalled() {
        let mut fonts = HashMap::new();
        fonts.insert(
            "F1".to_string(),
            ToUnicode::from_single_byte(&[(65, "x".repeat(32))]),
        );
        let mut content = b"BT /F1 12 Tf (".to_vec();
        content.extend(std::iter::repeat(b'A').take(600_000));
        content.extend_from_slice(b") Tj ET");
        let (runs, truncated) = extract_runs_capped(&content, &fonts);
        assert!(truncated, "capped run decode must be signalled");
        assert_eq!(runs.len(), 1);
        let (runs, truncated) = extract_runs_capped(b"BT /F1 12 Tf (AA) Tj ET", &fonts);
        assert!(!truncated && runs[0].text.len() == 64);
    }

    #[test]
    fn proof3_tj_array_cap_is_signalled() {
        // More TJ fragments than MAX_ARRAY_ITEMS: the excess
        // must be signalled, not silently dropped.
        let mut content = b"BT /F1 12 Tf [".to_vec();
        for _ in 0..(MAX_ARRAY_ITEMS + 10) {
            content.extend_from_slice(b"(a) ");
        }
        content.extend_from_slice(b"] TJ ET");
        let (runs, truncated) = extract_runs_capped(&content, &HashMap::new());
        assert!(truncated);
        assert_eq!(runs.len(), MAX_ARRAY_ITEMS);
    }
}

#[cfg(test)]
mod proof8_tests {
    use super::*;

    fn texts(content: &[u8]) -> Vec<String> {
        extract_runs(content, &HashMap::new())
            .into_iter()
            .map(|r| r.text)
            .collect()
    }

    #[test]
    fn proof8_inline_image_binary_cannot_fabricate_text() {
        // BI/ID/EI inline image data is binary, not content
        // operators: a "(Fake) Tj" byte pattern inside it
        // must not extract, and text after EI must survive.
        let content = b"BT /F1 12 Tf (Real) Tj ET \
                        BI /W 2 /H 1 /CS /RGB /BPC 8 ID\n\
                        \x00\xff(Fake) Tj /Fm1 Do (\nEI\n\
                        BT /F1 12 Tf (After) Tj ET";
        assert_eq!(texts(content), ["Real", "After"]);
    }

    #[test]
    fn proof8_stale_operands_do_not_fabricate_text() {
        // A string/array operand belongs to the next
        // operator only; Tj/TJ after an intervening operator
        // has no operand and must show nothing.
        let content = b"BT /F1 12 Tf (Stale) ET Tj [(StaleArray)] ET TJ \
                        BT /F1 12 Tf (Fresh) Tj ET";
        assert_eq!(texts(content), ["Fresh"]);
    }

    #[test]
    fn proof8_strict_numbers_and_slash_delimiter() {
        // '/' is a PDF delimiter: 12/F1 is number + name.
        let mut fonts = HashMap::new();
        fonts.insert(
            "F1".to_string(),
            ToUnicode::from_single_byte(&[(65, "Z".to_string())]),
        );
        let runs = extract_runs(b"BT 12/F1 Tf (A) Tj ET", &fonts);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].text, "Z", "font name after slash not tokenized");
        // NaN/inf/1e999 are not PDF numbers and must not
        // poison font size or position.
        let runs = extract_runs(b"BT /F1 NaN Tf 1e999 720 Td (A) Tj ET", &HashMap::new());
        assert_eq!(runs.len(), 1);
        assert!(runs[0].font_size.is_finite(), "{runs:?}");
        assert!(runs[0].x.is_finite() && runs[0].y.is_finite(), "{runs:?}");
    }

    #[test]
    fn proof8_nonfinite_form_matrix_is_signalled() {
        let mut resolve = |_: Option<u32>, _: &str| {
            Some(ResolvedForm {
                id: 7,
                content: b"BT /F1 12 Tf (Hidden) Tj ET".to_vec(),
                fonts: HashMap::new(),
                matrix: [f32::NAN, 0.0, 0.0, 1.0, 0.0, 0.0],
                properties: HashMap::new(),
                hidden: false,
            })
        };
        let (runs, truncated) =
            extract_runs_with_forms_capped(b"/Fm1 Do", &HashMap::new(), &mut resolve);
        assert!(runs.is_empty());
        assert!(truncated, "dropped form must be signalled, not silent");
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_marked_stack_overflow_does_not_leak_hidden_text() {
        // Fill the marked-content stack with visible sequences,
        // then open a hidden one past the cap: its text must
        // stay hidden (and the drop signalled), not leak as
        // visible because the push was refused.
        let mut properties = HashMap::new();
        properties.insert("Off".to_string(), false);
        let mut content = Vec::new();
        for _ in 0..MAX_GSTATE_STACK {
            content.extend_from_slice(b"/Span BMC ");
        }
        content.extend_from_slice(
            b"/OC /Off BDC BT /F1 12 Tf (Secret) Tj ET EMC BT /F1 12 Tf (Shown) Tj ET",
        );
        let (runs, truncated) = extract_runs_with_optional_content_capped(
            &content,
            &HashMap::new(),
            &properties,
            &mut |_, _| None,
            &mut |_| true,
        );
        let texts: Vec<&str> = runs.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["Shown"], "hidden text leaked past stack cap");
        assert!(truncated);
    }

    #[test]
    fn proof13_gstate_stack_overflow_q_does_not_pop_real_state() {
        // q past the cap is dropped; its matching Q must be a
        // no-op, not restore a state saved before the overflow
        // (which would move following text).
        let mut content = Vec::new();
        for _ in 0..MAX_GSTATE_STACK {
            content.extend_from_slice(b"q ");
        }
        content.extend_from_slice(
            b"1 0 0 1 100 0 cm q 1 0 0 1 0 500 cm Q BT /F1 12 Tf 0 700 Td (Here) Tj ET",
        );
        let (runs, truncated) = extract_runs_capped(&content, &HashMap::new());
        assert_eq!(runs.len(), 1);
        assert_eq!((runs[0].x, runs[0].y), (100.0, 700.0), "{runs:?}");
        assert!(truncated);
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_layout_ignores_nonfinite_runs() {
        let mk = |text: &str, x: f32, y: f32, size: f32| TextRun {
            text: text.to_string(),
            x,
            y,
            font_size: size,
            width: 10.0,
        };
        let runs = vec![
            mk("real", 10.0, 700.0, 12.0),
            mk("nan-y", 10.0, f32::NAN, 12.0),
            mk("inf-x", f32::INFINITY, 690.0, 12.0),
            mk("nan-size", 10.0, 680.0, f32::NAN),
        ];
        let text = layout_text(&runs);
        assert_eq!(text, "real", "non-finite runs leaked into layout: {text:?}");
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;

    #[test]
    fn proof27_missing_operands_do_not_reset_text_state() {
        // A bare TL/Tc/Tw/Tz/Tf is malformed; fabricating the
        // default (leading 0, spacing 0, scale 100, no font)
        // silently moves/resizes every following run.
        let content = b"BT /F1 20 Tf 30 TL 5 Tc 7 Tw 50 Tz \
                        TL Tc Tw Tz Tf \
                        100 700 Td (Hi) Tj T* (Yo) Tj ET";
        let runs = extract_runs(content, &HashMap::new());
        assert_eq!(runs.len(), 2, "{runs:?}");
        assert_eq!(runs[0].font_size, 20.0, "{runs:?}");
        // Width: (2 glyphs*0.5*20 + 2*5 + 0 spaces*7) * 50/100.
        assert_eq!(runs[0].width, 15.0, "{runs:?}");
        // T* uses the surviving 30pt leading, not 20*1.2.
        assert_eq!(runs[1].y, 670.0, "{runs:?}");
    }

    #[test]
    fn proof27_quote_operator_applies_word_and_char_spacing() {
        // `aw ac (string) "` sets Tw=aw and Tc=ac before
        // showing on the next line; ignoring them fabricated
        // the advance width (and following positions).
        let content = b"BT /F1 10 Tf 100 700 Td (A B) Tj 4 3 (C D) \" ET";
        let runs = extract_runs(content, &HashMap::new());
        assert_eq!(runs.len(), 2, "{runs:?}");
        // (3 glyphs*0.5*10 + 3*3 + 1 space*4) * 100/100 = 28.
        assert_eq!(runs[1].width, 28.0, "{runs:?}");
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_non_cmap_text_capped_and_signalled() {
        let mut content = b"BT (".to_vec();
        content.extend(std::iter::repeat(b'A').take(20 * 1024 * 1024));
        content.extend_from_slice(b") Tj ET");
        let (runs, truncated) = extract_runs_capped(&content, &HashMap::new());
        assert!(truncated, "20MiB run reported complete");
        let total: usize = runs.iter().map(|r| r.text.len()).sum();
        assert!(total <= 16 * 1024 * 1024, "retained {total}");
    }
}
