//! SGR attribute state, parsing, downgrade, and minimal transitions
//! (Leap-13).
//!
//! `vt.rs` classifies escape sequences and `color_quantize.rs`
//! quantizes single colours, but nothing modelled the *state* a
//! stream of SGR (`CSI … m`) sequences leaves behind, nor the
//! inverse problem every renderer, recording exporter, and
//! tmux-style re-emitter faces: given the attributes currently on
//! screen and the attributes the next cell needs, emit the
//! shortest parameter list that gets there. Naively re-emitting
//! the full state per cell bloats recordings and remote frames;
//! naively diffing field-by-field is wrong, because several SGR
//! "off" codes are coupled (`22` clears bold *and* dim, `24`
//! clears every underline style, `39`/`49`/`59` reset colours
//! individually) and because a reset-plus-rebuild (`0;…`) is
//! sometimes shorter than the incremental diff.
//!
//! This module is that model, pure and hostile-input safe:
//!
//! - [`Attrs`] is the complete rendition state (flags, underline
//!   style, fg/bg/underline colour).
//! - [`parse_params`] parses both separator spellings
//!   (`38;2;R;G;B` and `38:2::R:G:B`, `4:3` undercurl) with caps;
//!   unknown codes are retained as [`SgrOp::Unknown`] so a caller
//!   can count what it ignored instead of silently dropping it.
//! - [`Attrs::apply`] folds ops into state; [`downgrade`] maps a
//!   state onto a shallower [`ColorDepth`] reusing
//!   `color_quantize`, so a truecolor theme previewed on a
//!   256-colour pane degrades in exactly one place.
//! - [`transition`] evaluates the incremental candidate and the
//!   reset-and-rebuild candidate and returns the shorter, with
//!   the coupled-off-code repairs (re-adding dim after `22`, …)
//!   handled inside the incremental candidate.
//! - [`AttrPatch`] is a partial state (theme layers, search-hit
//!   highlighting over base text) with composition.
//!
//! Nothing here executes, emits to a PTY, or trusts its input:
//! parameter counts and values are capped, arithmetic is checked,
//! and a malformed parameter string is an error, never a panic.

use crate::color_quantize::{quantize, ColorDepth};
use crate::color_scheme::Rgb;

/// Max parameters (counting sub-parameters) in one SGR sequence.
pub const MAX_PARAMS: usize = 64;
/// Max bytes in a parameter string handed to [`parse_params`].
pub const MAX_PARAM_BYTES: usize = 512;
/// Largest single parameter value retained.
pub const MAX_PARAM_VALUE: u32 = 65_535;

/// A rendition colour: terminal default, palette index, or RGB.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Color {
    #[default]
    Default,
    Indexed(u8),
    Rgb(Rgb),
}

impl Color {
    /// The RGB this colour shows as, if it has one (default does not).
    pub fn to_rgb(self) -> Option<Rgb> {
        match self {
            Color::Default => None,
            Color::Indexed(i) => Some(crate::color_quantize::palette_rgb(i)),
            Color::Rgb(rgb) => Some(rgb),
        }
    }
    pub fn is_default(self) -> bool {
        matches!(self, Color::Default)
    }
}

/// Underline rendition (`4`, `4:0`–`4:5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Underline {
    #[default]
    None,
    Single,
    Double,
    Curly,
    Dotted,
    Dashed,
}

impl Underline {
    pub fn from_subparam(v: u32) -> Option<Underline> {
        Some(match v {
            0 => Underline::None,
            1 => Underline::Single,
            2 => Underline::Double,
            3 => Underline::Curly,
            4 => Underline::Dotted,
            5 => Underline::Dashed,
            _ => return None,
        })
    }
    pub fn subparam(self) -> u32 {
        match self {
            Underline::None => 0,
            Underline::Single => 1,
            Underline::Double => 2,
            Underline::Curly => 3,
            Underline::Dotted => 4,
            Underline::Dashed => 5,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Underline::None => "none",
            Underline::Single => "single",
            Underline::Double => "double",
            Underline::Curly => "curly",
            Underline::Dotted => "dotted",
            Underline::Dashed => "dashed",
        }
    }
}

/// Complete SGR rendition state for one cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attrs {
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: Underline,
    pub blink: bool,
    pub reverse: bool,
    pub hidden: bool,
    pub strike: bool,
    pub framed: bool,
    pub overline: bool,
    pub fg: Color,
    pub bg: Color,
    pub underline_color: Color,
}

impl Attrs {
    pub fn is_default(&self) -> bool {
        *self == Attrs::default()
    }
    /// Number of non-default flags/colours (summary/diagnostics).
    pub fn active_count(&self) -> usize {
        [
            self.bold,
            self.dim,
            self.italic,
            self.blink,
            self.reverse,
            self.hidden,
            self.strike,
            self.framed,
            self.overline,
        ]
        .iter()
        .filter(|b| **b)
        .count()
            + usize::from(self.underline != Underline::None)
            + usize::from(!self.fg.is_default())
            + usize::from(!self.bg.is_default())
            + usize::from(!self.underline_color.is_default())
    }

    /// Fold one op into the state.
    pub fn apply_op(&mut self, op: SgrOp) {
        match op {
            SgrOp::Reset => *self = Attrs::default(),
            SgrOp::Bold(v) => self.bold = v,
            SgrOp::Dim(v) => self.dim = v,
            // 22: normal intensity clears bold and dim together.
            SgrOp::NormalIntensity => {
                self.bold = false;
                self.dim = false;
            }
            SgrOp::Italic(v) => self.italic = v,
            SgrOp::Underline(u) => self.underline = u,
            SgrOp::Blink(v) => self.blink = v,
            SgrOp::Reverse(v) => self.reverse = v,
            SgrOp::Hidden(v) => self.hidden = v,
            SgrOp::Strike(v) => self.strike = v,
            SgrOp::Framed(v) => self.framed = v,
            SgrOp::Overline(v) => self.overline = v,
            SgrOp::Fg(c) => self.fg = c,
            SgrOp::Bg(c) => self.bg = c,
            SgrOp::UnderlineColor(c) => self.underline_color = c,
            SgrOp::Unknown(_) => {}
        }
    }

    pub fn apply(&mut self, ops: &[SgrOp]) {
        // Apply every op given: silently truncating at
        // MAX_PARAMS left a state no sequence described.
        // (parse_params caps hostile input before this.)
        for op in ops {
            self.apply_op(*op);
        }
    }

    /// Parse and apply a parameter string; on error the state is
    /// left untouched (parse fully first, then fold).
    pub fn apply_params(&mut self, params: &str) -> Result<usize, SgrError> {
        let ops = parse_params(params)?;
        let n = ops.len();
        self.apply(&ops);
        Ok(n)
    }
}

/// One parsed SGR operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SgrOp {
    Reset,
    Bold(bool),
    Dim(bool),
    NormalIntensity,
    Italic(bool),
    Underline(Underline),
    Blink(bool),
    Reverse(bool),
    Hidden(bool),
    Strike(bool),
    Framed(bool),
    Overline(bool),
    Fg(Color),
    Bg(Color),
    UnderlineColor(Color),
    /// A code this model does not interpret (font selection,
    /// ideogram marks, …). Retained for counting/diagnostics.
    Unknown(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SgrError {
    TooLong,
    TooManyParams,
    BadCharacter,
    ValueTooLarge,
    /// `38;5` with no index, `38;2;R;G` short, bad colour mode…
    TruncatedColor,
    /// A colour component above 255.
    ComponentTooLarge,
}

impl std::fmt::Display for SgrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SgrError::TooLong => "SGR parameter string too long",
            SgrError::TooManyParams => "too many SGR parameters",
            SgrError::BadCharacter => "bad character in SGR parameters",
            SgrError::ValueTooLarge => "SGR parameter value too large",
            SgrError::TruncatedColor => "truncated SGR colour",
            SgrError::ComponentTooLarge => "SGR colour component above 255",
        })
    }
}
impl std::error::Error for SgrError {}

/// One raw parameter: a head value plus colon sub-parameters.
/// An empty field (`CSI ;31 m`, `38:2::R:G:B`'s empty colour-space
/// slot) is `None`, which SGR reads as 0 / absent depending on
/// position — the parser below distinguishes the two.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RawParam {
    head: Option<u32>,
    subs: Vec<Option<u32>>,
}

fn parse_number(text: &str) -> Result<Option<u32>, SgrError> {
    if text.is_empty() {
        return Ok(None);
    }
    let mut value: u32 = 0;
    for ch in text.chars() {
        // ASCII digits only: `char::to_digit` also accepts
        // e.g. Arabic-Indic digits, which no terminal sends
        // and no other parser in the crate accepts.
        if !ch.is_ascii_digit() {
            return Err(SgrError::BadCharacter);
        }
        let digit = ch as u32 - '0' as u32;
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(SgrError::ValueTooLarge)?;
        if value > MAX_PARAM_VALUE {
            return Err(SgrError::ValueTooLarge);
        }
    }
    Ok(Some(value))
}

fn raw_params(params: &str) -> Result<Vec<RawParam>, SgrError> {
    if params.len() > MAX_PARAM_BYTES {
        return Err(SgrError::TooLong);
    }
    if params.is_empty() {
        // `CSI m` is a reset: one empty parameter.
        return Ok(vec![RawParam {
            head: None,
            subs: Vec::new(),
        }]);
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for field in params.split(';') {
        let mut parts = field.split(':');
        let head = parse_number(parts.next().unwrap_or(""))?;
        let mut subs = Vec::new();
        for part in parts {
            subs.push(parse_number(part)?);
        }
        total = total
            .checked_add(1 + subs.len())
            .ok_or(SgrError::TooManyParams)?;
        if total > MAX_PARAMS {
            return Err(SgrError::TooManyParams);
        }
        out.push(RawParam { head, subs });
    }
    Ok(out)
}

/// Read an extended colour (`38`/`48`/`58`) starting at raw
/// index `i`, in either spelling. Returns the colour and how
/// many raw parameters it consumed.
fn read_color(raw: &[RawParam], i: usize) -> Result<(Color, usize), SgrError> {
    let first = &raw[i];
    if !first.subs.is_empty() {
        // Colon form: 38:5:N or 38:2:[cs:]R:G:B.
        let mode = first.subs[0].ok_or(SgrError::TruncatedColor)?;
        let rest = &first.subs[1..];
        return Ok((color_from_parts(mode, rest)?, 1));
    }
    // Semicolon form consumes following parameters, which
    // must be plain values: `38;5:9;1` is not a colour.
    let plain = |idx: usize| -> Result<u32, SgrError> {
        let param = raw.get(idx).ok_or(SgrError::TruncatedColor)?;
        if !param.subs.is_empty() {
            return Err(SgrError::BadCharacter);
        }
        param.head.ok_or(SgrError::TruncatedColor)
    };
    let mode = plain(i + 1)?;
    match mode {
        5 => {
            let n = plain(i + 2)?;
            if n > 255 {
                return Err(SgrError::ComponentTooLarge);
            }
            Ok((Color::Indexed(n as u8), 3))
        }
        2 => {
            let mut comps = [0u8; 3];
            for (k, slot) in comps.iter_mut().enumerate() {
                let v = plain(i + 2 + k)?;
                if v > 255 {
                    return Err(SgrError::ComponentTooLarge);
                }
                *slot = v as u8;
            }
            Ok((Color::Rgb(Rgb::new(comps[0], comps[1], comps[2])), 5))
        }
        _ => Err(SgrError::TruncatedColor),
    }
}

fn color_from_parts(mode: u32, rest: &[Option<u32>]) -> Result<Color, SgrError> {
    match mode {
        5 => {
            if rest.len() != 1 {
                return Err(SgrError::TruncatedColor);
            }
            let n = rest
                .first()
                .copied()
                .flatten()
                .ok_or(SgrError::TruncatedColor)?;
            if n > 255 {
                return Err(SgrError::ComponentTooLarge);
            }
            Ok(Color::Indexed(n as u8))
        }
        2 => {
            // Optional colour-space id: `38:2::R:G:B` (empty slot)
            // or `38:2:0:R:G:B`; bare `38:2:R:G:B` also occurs.
            // Exactly R:G:B, or colour-space slot + R:G:B.
            // More fields is malformed, not "take the last
            // three and ignore the evidence".
            let comps: &[Option<u32>] = match rest.len() {
                3 => rest,
                4 => {
                    // Colour-space id must be empty or 0; a
                    // nonzero id names a space we do not model,
                    // not decoration to skip (proof 12).
                    if !matches!(rest[0], None | Some(0)) {
                        return Err(SgrError::TruncatedColor);
                    }
                    &rest[1..]
                }
                _ => return Err(SgrError::TruncatedColor),
            };
            if comps.len() != 3 {
                return Err(SgrError::TruncatedColor);
            }
            let mut rgb = [0u8; 3];
            for (slot, part) in rgb.iter_mut().zip(comps.iter()) {
                let v = part.ok_or(SgrError::TruncatedColor)?;
                if v > 255 {
                    return Err(SgrError::ComponentTooLarge);
                }
                *slot = v as u8;
            }
            Ok(Color::Rgb(Rgb::new(rgb[0], rgb[1], rgb[2])))
        }
        _ => Err(SgrError::TruncatedColor),
    }
}

/// Parse an SGR parameter string (the bytes between `CSI` and
/// `m`, as text) into ops. Total and capped; see module docs.
pub fn parse_params(params: &str) -> Result<Vec<SgrOp>, SgrError> {
    let raw = raw_params(params)?;
    let mut ops = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let code = raw[i].head.unwrap_or(0);
        let subs = &raw[i].subs;
        // Colon sub-parameters are defined for underline
        // style (4) and extended colours (38/48/58) only.
        // Elsewhere they are malformed, not decoration to
        // strip: `1:31` is not bold, `:31` is not reset.
        if !subs.is_empty() && !matches!(code, 4 | 38 | 48 | 58) {
            return Err(SgrError::BadCharacter);
        }
        if raw[i].head.is_none() && !subs.is_empty() {
            return Err(SgrError::BadCharacter);
        }
        let op = match code {
            0 => SgrOp::Reset,
            1 => SgrOp::Bold(true),
            2 => SgrOp::Dim(true),
            3 => SgrOp::Italic(true),
            4 => {
                if subs.len() > 1 {
                    return Err(SgrError::BadCharacter);
                }
                let style = match subs.first() {
                    None => Underline::Single,
                    Some(Some(v)) => Underline::from_subparam(*v).ok_or(SgrError::BadCharacter)?,
                    Some(None) => return Err(SgrError::BadCharacter),
                };
                SgrOp::Underline(style)
            }
            5 | 6 => SgrOp::Blink(true),
            7 => SgrOp::Reverse(true),
            8 => SgrOp::Hidden(true),
            9 => SgrOp::Strike(true),
            21 => SgrOp::Underline(Underline::Double),
            22 => SgrOp::NormalIntensity,
            23 => SgrOp::Italic(false),
            24 => SgrOp::Underline(Underline::None),
            25 => SgrOp::Blink(false),
            27 => SgrOp::Reverse(false),
            28 => SgrOp::Hidden(false),
            29 => SgrOp::Strike(false),
            30..=37 => SgrOp::Fg(Color::Indexed((code - 30) as u8)),
            38 => {
                let (color, used) = read_color(&raw, i)?;
                i += used;
                ops.push(SgrOp::Fg(color));
                continue;
            }
            39 => SgrOp::Fg(Color::Default),
            40..=47 => SgrOp::Bg(Color::Indexed((code - 40) as u8)),
            48 => {
                let (color, used) = read_color(&raw, i)?;
                i += used;
                ops.push(SgrOp::Bg(color));
                continue;
            }
            49 => SgrOp::Bg(Color::Default),
            51 | 52 => SgrOp::Framed(true),
            53 => SgrOp::Overline(true),
            54 => SgrOp::Framed(false),
            55 => SgrOp::Overline(false),
            58 => {
                let (color, used) = read_color(&raw, i)?;
                i += used;
                ops.push(SgrOp::UnderlineColor(color));
                continue;
            }
            59 => SgrOp::UnderlineColor(Color::Default),
            90..=97 => SgrOp::Fg(Color::Indexed((code - 90 + 8) as u8)),
            100..=107 => SgrOp::Bg(Color::Indexed((code - 100 + 8) as u8)),
            other => SgrOp::Unknown(other),
        };
        ops.push(op);
        i += 1;
    }
    Ok(ops)
}

/// Map a colour onto a shallower depth. Indexed colours above
/// the depth's palette are re-quantized from their RGB; mono
/// drops colour entirely (default fg/bg).
pub fn downgrade_color(color: Color, depth: ColorDepth) -> Color {
    match (color, depth) {
        (Color::Default, _) | (_, ColorDepth::Truecolor) => color,
        (_, ColorDepth::Mono) => Color::Default,
        (Color::Rgb(rgb), d) => match quantize(rgb, d).index {
            Some(index) => Color::Indexed(index),
            None => Color::Default,
        },
        (Color::Indexed(i), ColorDepth::Xterm256) => Color::Indexed(i),
        (Color::Indexed(i), ColorDepth::Ansi16) if i < 16 => Color::Indexed(i),
        (Color::Indexed(i), d) => {
            let rgb = crate::color_quantize::palette_rgb(i);
            match quantize(rgb, d).index {
                Some(index) => Color::Indexed(index),
                None => Color::Default,
            }
        }
    }
}

/// Downgrade a whole state to `depth` (flags are depth-free).
pub fn downgrade(attrs: Attrs, depth: ColorDepth) -> Attrs {
    Attrs {
        fg: downgrade_color(attrs.fg, depth),
        bg: downgrade_color(attrs.bg, depth),
        underline_color: downgrade_color(attrs.underline_color, depth),
        ..attrs
    }
}

/// True when two states render identically at `depth`.
pub fn equivalent_at_depth(a: Attrs, b: Attrs, depth: ColorDepth) -> bool {
    downgrade(a, depth) == downgrade(b, depth)
}

fn push_color(parts: &mut Vec<String>, base: u32, color: Color) {
    // base is 38 (fg), 48 (bg) or 58 (underline). Short forms for
    // the first 16 palette entries where they exist (fg/bg only).
    match color {
        Color::Default => parts.push((base + 1).to_string()),
        Color::Indexed(i) if base == 38 && i < 8 => parts.push((30 + i as u32).to_string()),
        Color::Indexed(i) if base == 38 && i < 16 => parts.push((90 + i as u32 - 8).to_string()),
        Color::Indexed(i) if base == 48 && i < 8 => parts.push((40 + i as u32).to_string()),
        Color::Indexed(i) if base == 48 && i < 16 => parts.push((100 + i as u32 - 8).to_string()),
        Color::Indexed(i) => parts.push(format!("{base};5;{i}")),
        Color::Rgb(rgb) => parts.push(format!("{base};2;{};{};{}", rgb.r, rgb.g, rgb.b)),
    }
}

/// Parameters that build `attrs` from a default state (no leading
/// reset). Empty for the default state.
pub fn encode_full(attrs: Attrs, depth: ColorDepth) -> String {
    let a = downgrade(attrs, depth);
    let mut parts: Vec<String> = Vec::new();
    if a.bold {
        parts.push("1".into());
    }
    if a.dim {
        parts.push("2".into());
    }
    if a.italic {
        parts.push("3".into());
    }
    match a.underline {
        Underline::None => {}
        Underline::Single => parts.push("4".into()),
        u => parts.push(format!("4:{}", u.subparam())),
    }
    if a.blink {
        parts.push("5".into());
    }
    if a.reverse {
        parts.push("7".into());
    }
    if a.hidden {
        parts.push("8".into());
    }
    if a.strike {
        parts.push("9".into());
    }
    if a.framed {
        parts.push("51".into());
    }
    if a.overline {
        parts.push("53".into());
    }
    if !a.fg.is_default() {
        push_color(&mut parts, 38, a.fg);
    }
    if !a.bg.is_default() {
        push_color(&mut parts, 48, a.bg);
    }
    if !a.underline_color.is_default() {
        push_color(&mut parts, 58, a.underline_color);
    }
    parts.join(";")
}

/// Incremental candidate: only what changed, repairing coupled
/// off-codes (`22` also kills the sibling intensity flag).
fn encode_diff(from: Attrs, to: Attrs) -> String {
    let mut parts: Vec<String> = Vec::new();
    if from.bold != to.bold || from.dim != to.dim {
        if (from.bold && !to.bold) || (from.dim && !to.dim) {
            parts.push("22".into());
            if to.bold {
                parts.push("1".into());
            }
            if to.dim {
                parts.push("2".into());
            }
        } else {
            if to.bold && !from.bold {
                parts.push("1".into());
            }
            if to.dim && !from.dim {
                parts.push("2".into());
            }
        }
    }
    if from.italic != to.italic {
        parts.push(if to.italic { "3" } else { "23" }.into());
    }
    if from.underline != to.underline {
        match to.underline {
            Underline::None => parts.push("24".into()),
            Underline::Single => parts.push("4".into()),
            u => parts.push(format!("4:{}", u.subparam())),
        }
    }
    if from.blink != to.blink {
        parts.push(if to.blink { "5" } else { "25" }.into());
    }
    if from.reverse != to.reverse {
        parts.push(if to.reverse { "7" } else { "27" }.into());
    }
    if from.hidden != to.hidden {
        parts.push(if to.hidden { "8" } else { "28" }.into());
    }
    if from.strike != to.strike {
        parts.push(if to.strike { "9" } else { "29" }.into());
    }
    if from.framed != to.framed {
        parts.push(if to.framed { "51" } else { "54" }.into());
    }
    if from.overline != to.overline {
        parts.push(if to.overline { "53" } else { "55" }.into());
    }
    if from.fg != to.fg {
        push_color(&mut parts, 38, to.fg);
    }
    if from.bg != to.bg {
        push_color(&mut parts, 48, to.bg);
    }
    if from.underline_color != to.underline_color {
        push_color(&mut parts, 58, to.underline_color);
    }
    parts.join(";")
}

/// Which strategy [`transition`] picked (diagnostics/tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionKind {
    NoChange,
    Incremental,
    ResetRebuild,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    /// Parameter string for `CSI … m`; empty iff `NoChange`.
    pub params: String,
    pub kind: TransitionKind,
    /// Bytes saved versus always reset-and-rebuild.
    pub saved_vs_reset: usize,
}

/// Shortest SGR parameter string moving `from` to `to` at
/// `depth`, choosing between the incremental diff and
/// reset-and-rebuild. Both candidates are exact; the shorter
/// wins, ties prefer incremental (less flicker on some terms).
pub fn transition(from: Attrs, to: Attrs, depth: ColorDepth) -> Transition {
    let from = downgrade(from, depth);
    let to = downgrade(to, depth);
    if from == to {
        return Transition {
            params: String::new(),
            kind: TransitionKind::NoChange,
            saved_vs_reset: 0,
        };
    }
    let incremental = encode_diff(from, to);
    let full = encode_full(to, depth);
    let reset = if full.is_empty() {
        "0".to_string()
    } else {
        format!("0;{full}")
    };
    if incremental.len() <= reset.len() {
        Transition {
            saved_vs_reset: reset.len() - incremental.len(),
            params: incremental,
            kind: TransitionKind::Incremental,
        }
    } else {
        Transition {
            params: reset,
            kind: TransitionKind::ResetRebuild,
            saved_vs_reset: 0,
        }
    }
}

/// Convenience: full escape sequence, or empty for no change.
pub fn transition_sequence(from: Attrs, to: Attrs, depth: ColorDepth) -> String {
    let t = transition(from, to, depth);
    if t.params.is_empty() {
        String::new()
    } else {
        format!("\x1b[{}m", t.params)
    }
}

/// Partial attribute state: `None` leaves the base untouched.
/// Theme layers and transient highlights compose with these
/// instead of open-coding field merges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttrPatch {
    pub bold: Option<bool>,
    pub dim: Option<bool>,
    pub italic: Option<bool>,
    pub underline: Option<Underline>,
    pub blink: Option<bool>,
    pub reverse: Option<bool>,
    pub hidden: Option<bool>,
    pub strike: Option<bool>,
    pub framed: Option<bool>,
    pub overline: Option<bool>,
    pub fg: Option<Color>,
    pub bg: Option<Color>,
    pub underline_color: Option<Color>,
}

impl AttrPatch {
    pub fn apply_to(&self, base: Attrs) -> Attrs {
        Attrs {
            bold: self.bold.unwrap_or(base.bold),
            dim: self.dim.unwrap_or(base.dim),
            italic: self.italic.unwrap_or(base.italic),
            underline: self.underline.unwrap_or(base.underline),
            blink: self.blink.unwrap_or(base.blink),
            reverse: self.reverse.unwrap_or(base.reverse),
            hidden: self.hidden.unwrap_or(base.hidden),
            strike: self.strike.unwrap_or(base.strike),
            framed: self.framed.unwrap_or(base.framed),
            overline: self.overline.unwrap_or(base.overline),
            fg: self.fg.unwrap_or(base.fg),
            bg: self.bg.unwrap_or(base.bg),
            underline_color: self.underline_color.unwrap_or(base.underline_color),
            ..base
        }
    }

    /// Patch that applies `self` then `next` (next wins per field).
    pub fn compose(self, next: AttrPatch) -> AttrPatch {
        AttrPatch {
            bold: next.bold.or(self.bold),
            dim: next.dim.or(self.dim),
            italic: next.italic.or(self.italic),
            underline: next.underline.or(self.underline),
            blink: next.blink.or(self.blink),
            reverse: next.reverse.or(self.reverse),
            hidden: next.hidden.or(self.hidden),
            strike: next.strike.or(self.strike),
            framed: next.framed.or(self.framed),
            overline: next.overline.or(self.overline),
            fg: next.fg.or(self.fg),
            bg: next.bg.or(self.bg),
            underline_color: next.underline_color.or(self.underline_color),
        }
    }

    /// Smallest patch turning `from` into `to` (fields that
    /// already match stay `None`).
    pub fn between(from: Attrs, to: Attrs) -> AttrPatch {
        fn diff<T: PartialEq>(a: T, b: T) -> Option<T> {
            if a == b {
                None
            } else {
                Some(b)
            }
        }
        AttrPatch {
            bold: diff(from.bold, to.bold),
            dim: diff(from.dim, to.dim),
            italic: diff(from.italic, to.italic),
            underline: diff(from.underline, to.underline),
            blink: diff(from.blink, to.blink),
            reverse: diff(from.reverse, to.reverse),
            hidden: diff(from.hidden, to.hidden),
            strike: diff(from.strike, to.strike),
            framed: diff(from.framed, to.framed),
            overline: diff(from.overline, to.overline),
            fg: diff(from.fg, to.fg),
            bg: diff(from.bg, to.bg),
            underline_color: diff(from.underline_color, to.underline_color),
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == AttrPatch::default()
    }
}

/// Counts-only summary for agent/audit surfaces.
pub fn summary(attrs: &Attrs, depth: ColorDepth) -> String {
    let t = transition(Attrs::default(), *attrs, depth);
    // Count after downgrade (proof22): mono claimed an
    // active colour its own param count said was absent.
    let effective = downgrade(*attrs, depth);
    format!(
        "sgr state: {} active attribute(s), underline {}, {} param byte(s) from default at {}",
        effective.active_count(),
        effective.underline.name(),
        t.params.len(),
        depth.name()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(params: &str) -> Attrs {
        let mut a = Attrs::default();
        a.apply_params(params).unwrap();
        a
    }

    #[test]
    fn parse_basic_flags_and_reset() {
        let a = state("1;3;4;7");
        assert!(a.bold && a.italic && a.reverse);
        assert_eq!(a.underline, Underline::Single);
        assert_eq!(state("1;0;3").bold, false);
        assert!(state("").is_default());
        assert!(state("0").is_default());
        // Empty field reads as 0 (reset), per ECMA-48.
        assert!(state("1;;3").italic && !state("1;;3").bold);
    }

    #[test]
    fn parse_colours_both_spellings() {
        assert_eq!(state("31").fg, Color::Indexed(1));
        assert_eq!(state("91").fg, Color::Indexed(9));
        assert_eq!(state("104").bg, Color::Indexed(12));
        assert_eq!(state("38;5;196").fg, Color::Indexed(196));
        assert_eq!(state("38:5:196").fg, Color::Indexed(196));
        let rgb = Color::Rgb(Rgb::new(10, 20, 30));
        assert_eq!(state("38;2;10;20;30").fg, rgb);
        assert_eq!(state("38:2::10:20:30").fg, rgb);
        assert_eq!(state("38:2:0:10:20:30").fg, rgb);
        assert_eq!(state("38:2:10:20:30").fg, rgb);
        assert_eq!(
            state("48;2;1;2;3;58;5;9").underline_color,
            Color::Indexed(9)
        );
        assert_eq!(state("31;39").fg, Color::Default);
        assert_eq!(state("41;49").bg, Color::Default);
        assert_eq!(state("58;5;9;59").underline_color, Color::Default);
    }

    #[test]
    fn parse_underline_styles_and_off_codes() {
        assert_eq!(state("4:3").underline, Underline::Curly);
        assert_eq!(state("4:0").underline, Underline::None);
        assert_eq!(state("21").underline, Underline::Double);
        assert_eq!(state("4;24").underline, Underline::None);
        let a = state("1;2;22");
        assert!(!a.bold && !a.dim);
        assert!(!state("3;23").italic);
        assert!(!state("5;25").blink);
        assert!(!state("9;29").strike);
    }

    #[test]
    fn parse_rejects_hostile_input() {
        assert_eq!(parse_params("38;5"), Err(SgrError::TruncatedColor));
        assert_eq!(parse_params("38;2;1;2"), Err(SgrError::TruncatedColor));
        assert_eq!(parse_params("38;5;999"), Err(SgrError::ComponentTooLarge));
        assert_eq!(
            parse_params("38;2;0;0;256"),
            Err(SgrError::ComponentTooLarge)
        );
        assert_eq!(parse_params("1x"), Err(SgrError::BadCharacter));
        assert_eq!(parse_params("999999"), Err(SgrError::ValueTooLarge));
        assert_eq!(parse_params(&"1;".repeat(300)), Err(SgrError::TooLong));
        assert_eq!(
            parse_params(&vec!["1"; 65].join(";")),
            Err(SgrError::TooManyParams)
        );
        assert_eq!(parse_params("4:9"), Err(SgrError::BadCharacter));
        // Unknown codes are kept, not errors.
        assert_eq!(parse_params("73").unwrap(), vec![SgrOp::Unknown(73)]);
    }

    #[test]
    fn failed_apply_leaves_state_untouched() {
        let mut a = state("1;31");
        assert!(a.apply_params("38;5").is_err());
        assert!(a.bold && a.fg == Color::Indexed(1));
    }

    #[test]
    fn encode_full_round_trips() {
        for params in ["1;3;4:3;38;2;9;8;7;48;5;200", "2;9;91;103", "53;58;5;42"] {
            let a = state(params);
            let encoded = encode_full(a, ColorDepth::Truecolor);
            assert_eq!(state(&encoded), a, "{params} -> {encoded}");
        }
        assert_eq!(encode_full(Attrs::default(), ColorDepth::Truecolor), "");
        // Short forms preferred for palette 0-15.
        assert_eq!(encode_full(state("38;5;1"), ColorDepth::Truecolor), "31");
        assert_eq!(encode_full(state("48;5;12"), ColorDepth::Truecolor), "104");
    }

    #[test]
    fn transition_no_change_and_single_flag() {
        let a = state("1;31");
        assert_eq!(
            transition(a, a, ColorDepth::Truecolor).kind,
            TransitionKind::NoChange
        );
        let t = transition(a, state("1;32"), ColorDepth::Truecolor);
        assert_eq!(t.params, "32");
        assert_eq!(t.kind, TransitionKind::Incremental);
    }

    #[test]
    fn transition_repairs_coupled_intensity() {
        // Bold+dim -> dim only: reset-rebuild ("0;2") beats
        // the coupled repair ("22;2") on length.
        let t = transition(state("1;2"), state("2"), ColorDepth::Truecolor);
        assert_eq!(t.params, "0;2");
        // With a colour to preserve, the repair wins: 22
        // clears both intensity flags, dim must return.
        let t = transition(state("1;2;31"), state("2;31"), ColorDepth::Truecolor);
        assert_eq!(t.params, "22;2");
        assert_eq!(state(&format!("1;2;31;{}", t.params)), state("2;31"));
        // Bold+dim -> neither: reset is shorter.
        let t = transition(
            state("1;2;3;4;5;7;9"),
            Attrs::default(),
            ColorDepth::Truecolor,
        );
        assert_eq!(t.params, "0");
        assert_eq!(t.kind, TransitionKind::ResetRebuild);
    }

    #[test]
    fn transition_always_lands_on_target() {
        let cases = [
            "1;31",
            "2;3;4:3;38;2;1;2;3",
            "7;9;48;5;99;58;5;1",
            "1;2;3;4;5;7;8;9;51;53",
            "",
            "38;5;200;48;5;100",
        ];
        for from in cases {
            for to in cases {
                for depth in [
                    ColorDepth::Truecolor,
                    ColorDepth::Xterm256,
                    ColorDepth::Ansi16,
                ] {
                    let (f, t) = (state(from), state(to));
                    let tr = transition(f, t, depth);
                    let mut landed = downgrade(f, depth);
                    if !tr.params.is_empty() {
                        landed.apply_params(&tr.params).unwrap();
                    }
                    assert_eq!(
                        landed,
                        downgrade(t, depth),
                        "{from} -> {to} via {}",
                        tr.params
                    );
                }
            }
        }
    }

    #[test]
    fn downgrade_depths() {
        let a = state("38;2;255;0;0;48;5;200;1");
        let d256 = downgrade(a, ColorDepth::Xterm256);
        assert!(matches!(d256.fg, Color::Indexed(_)));
        assert_eq!(d256.bg, Color::Indexed(200));
        assert!(d256.bold);
        let d16 = downgrade(a, ColorDepth::Ansi16);
        assert!(matches!(d16.bg, Color::Indexed(i) if i < 16));
        let mono = downgrade(a, ColorDepth::Mono);
        assert_eq!(mono.fg, Color::Default);
        assert!(mono.bold);
        assert!(equivalent_at_depth(a, d256, ColorDepth::Xterm256));
        assert!(!equivalent_at_depth(
            a,
            Attrs::default(),
            ColorDepth::Truecolor
        ));
    }

    #[test]
    fn patch_compose_and_between() {
        let base = state("31");
        let highlight = AttrPatch {
            bold: Some(true),
            bg: Some(Color::Indexed(3)),
            ..Default::default()
        };
        let out = highlight.apply_to(base);
        assert!(out.bold && out.fg == Color::Indexed(1) && out.bg == Color::Indexed(3));
        let p = AttrPatch::between(base, out);
        assert_eq!(p.apply_to(base), out);
        assert!(AttrPatch::between(base, base).is_empty());
        let composed = highlight.compose(AttrPatch {
            bold: Some(false),
            ..Default::default()
        });
        assert!(!composed.apply_to(base).bold);
    }

    #[test]
    fn patch_covers_framed_and_overline() {
        // Regression (Glint #687.7): between() used to drop
        // framed/overline, returning an empty patch for states
        // differing only in those flags.
        let from = Attrs::default();
        let to = state("51;53");
        assert!(to.framed && to.overline);
        let p = AttrPatch::between(from, to);
        assert!(!p.is_empty());
        assert_eq!(p.framed, Some(true));
        assert_eq!(p.overline, Some(true));
        assert_eq!(p.apply_to(from), to);
        // And back off again.
        let p = AttrPatch::between(to, from);
        assert_eq!(p.apply_to(to), from);
        // Compose: later patch wins for these fields too.
        let composed = AttrPatch {
            framed: Some(true),
            overline: Some(true),
            ..Default::default()
        }
        .compose(AttrPatch {
            framed: Some(false),
            ..Default::default()
        });
        let out = composed.apply_to(from);
        assert!(!out.framed && out.overline);
    }

    #[test]
    fn summary_is_counts_only() {
        let s = summary(&state("1;38;2;1;2;3"), ColorDepth::Truecolor);
        assert!(s.contains("2 active"));
        assert!(!s.contains("1;2;3"));
    }
    #[test]
    fn hostile_spellings_are_refused_not_reinterpreted() {
        for bad in [
            "\u{663}\u{661}", // Arabic-Indic "31"
            "1:31",           // sub-params on bold
            ":31",            // empty head with subs is not reset
            "0:1",
            "31:5",
            "4:3:99",         // extra underline sub-param
            "4:",             // empty underline style
            "38:5:9:99",      // extra colour field
            "38:2:0:1:2:3:4", // colour-space + 4 components
            "38;5:9;1",       // subs inside semicolon colour
            "38;2;1;2;3:4",
            "+31",
            " 31",
            "31 ",
        ] {
            assert!(parse_params(bad).is_err(), "{bad:?}");
        }
        // The defined spellings still parse.
        assert!(parse_params("4:3").is_ok());
        assert!(parse_params("38:2::10:20:30").is_ok());
        assert!(parse_params("38:2:0:10:20:30").is_ok());
        assert!(parse_params("38;2;10;20;30").is_ok());
        // apply() folds every op, not a silent prefix.
        let mut attrs = Attrs::default();
        let mut ops = vec![SgrOp::Bold(true); MAX_PARAMS + 5];
        ops.push(SgrOp::Italic(true));
        attrs.apply(&ops);
        assert!(attrs.bold && attrs.italic);
    }
}
