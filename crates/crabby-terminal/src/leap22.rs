//! Leap-22: six more terminal subsystems the crate did not have.
//!
//! The suggested Leap-22 candidates mostly already existed:
//! DEC private-mode audit (`mode_report.rs`, Leap-8), tmux
//! control mode (`tmux_control.rs`, Leap-12) and mux passthrough
//! (Leap-19), PS1/prompt parsing (`prompt_theme.rs`, Leap-9),
//! palette themes + WCAG contrast (`color_scheme.rs`),
//! scrollback compression with random access
//! (`scrollback_codec.rs`, Leap-13), asciinema cast v2
//! (`recording.rs` + `cast_playback.rs`), key chords/macros
//! (`keybindings.rs`, `macro_plan.rs`) and bracketed-paste
//! sanitising (`paste_guard.rs`). Grepping for what is genuinely
//! absent turned up the next ring:
//!
//! - [`xterm_stacks`] — the xterm push/pop stacks nothing
//!   modelled: SGR attributes (`CSI Ps # {` / `CSI # }`,
//!   XTPUSHSGR/XTPOPSGR with selective attribute masks), the
//!   dynamic/static colour stack (`CSI # p` / `CSI # q` /
//!   `CSI # R`) and the window/icon title stack
//!   (`CSI 22 ; Ps t` / `CSI 23 ; Ps t`). `window_ops.rs`
//!   reports and moves windows; `sgr_state.rs` tracks current
//!   attributes; neither could save and restore them the way
//!   a full-screen program nesting inside another one needs.
//! - [`osc3008_context`] — systemd OSC 3008 context sequences:
//!   `start=`/`end=` records that bracket a session, shell or
//!   command with user/host/machine/boot ids, pid, cwd and
//!   exit status, so a terminal can attribute output to the
//!   command that produced it. `shell_integration.rs` speaks
//!   OSC 133/633 prompt marks; the systemd context stack
//!   (nested, id-matched) had no model.
//! - [`kitty_clipboard`] — kitty OSC 5522 clipboard protocol:
//!   typed read/write requests and status replies carrying
//!   MIME-typed, base64 payloads, with an allow-list policy
//!   and id correlation. `osc52.rs` is the legacy untyped
//!   clipboard; `mode_report.rs` only *names* mode 5522.
//!   Reading the clipboard is the dangerous direction, so the
//!   default policy refuses it.
//! - [`dec_state_report`] — DEC presentation/terminal state
//!   reports: DECRQPSR (`CSI Ps $ w`), DECRQTSR
//!   (`CSI Ps $ u`), their DCS hex-pair replies, and DECSACE
//!   (`CSI Ps * x`) attribute-change extent (stream vs
//!   rectangle) with an affected-cells planner. Leap-15 did
//!   DECRQSS status strings; the state-report pair and
//!   DECSACE were absent.
//! - [`cvd_audit`] — colour-vision-deficiency simulation and
//!   palette audit: protan/deutan/tritan (and achroma) at
//!   graded severities, pairwise distinguishability of a
//!   palette under each deficiency, contrast after simulation,
//!   and daltonisation. `color_scheme.rs` checks WCAG
//!   contrast for typical vision only; a palette that passes
//!   there can still collapse red/green for ~8% of men.
//! - [`tmux_format`] — the tmux `#{…}` format language:
//!   variables, conditionals, comparisons, arithmetic,
//!   truncation, substitution, shell-quoting, basename/
//!   dirname and shorthand `#S`/`#I`/`#W`, evaluated against
//!   a caller-supplied variable map under depth/output caps.
//!   `tmux_control.rs` speaks control mode; the format strings
//!   every status line is written in had no evaluator.
//!   `#(command)` is refused, never executed.
//!
//! Hostile-input discipline, as everywhere in this crate:
//! every input is length- and count-capped *before* allocation
//! or work, parameters outside their documented ranges are
//! refused rather than clamped into a different request,
//! forged public-field structs are re-validated at entry
//! points, arithmetic is checked or saturating, scans are
//! linear, nothing panics on arbitrary bytes or text, retained
//! state is bounded, and every `summary` is counts/shape only
//! — titles, clipboard payloads, command lines, cwd, user and
//! host names and format values never appear in one.

/// Parse a bounded unsigned decimal: 1..=10 digits, at most
/// `max`. Shared by the wire parsers below.
pub(crate) fn parse_dec_capped(bytes: &[u8], max: u64) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 10 {
        return None;
    }
    let mut value: u64 = 0;
    for &digit in bytes {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(digit - b'0'))?;
        if value > max {
            return None;
        }
    }
    Some(value)
}

/// Strip OSC framing (`ESC ]` … BEL or `ESC \`), enforcing a
/// total cap. Returns the payload after `OSC`.
pub(crate) fn osc_payload(bytes: &[u8], max: usize) -> Option<&[u8]> {
    if bytes.len() > max || bytes.len() < 4 {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b']' {
        return None;
    }
    let body = &bytes[2..];
    if let Some(stripped) = body.strip_suffix(&[0x07]) {
        return Some(stripped);
    }
    body.strip_suffix(&[0x1b, b'\\'])
}

/// Strip CSI framing (`ESC [` … final byte in 0x40..=0x7e),
/// enforcing a cap. Returns (parameter/intermediate bytes,
/// final byte).
pub(crate) fn csi_parts(bytes: &[u8], max: usize) -> Option<(&[u8], u8)> {
    if bytes.len() > max || bytes.len() < 3 {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b'[' {
        return None;
    }
    let final_byte = *bytes.last()?;
    if !(0x40..=0x7e).contains(&final_byte) {
        return None;
    }
    let inner = &bytes[2..bytes.len() - 1];
    // Parameter bytes 0x30..=0x3f, intermediates 0x20..=0x2f;
    // anything else (controls, DEL, high bytes) is refused.
    if !inner.iter().all(|&b| (0x20..=0x3f).contains(&b)) {
        return None;
    }
    Some((inner, final_byte))
}

/// True when `text` is safe to retain and re-emit: bounded,
/// no C0/C1 controls, no DEL, no bidi overrides/isolates and
/// no zero-width format characters that could disguise it.
pub(crate) fn text_is_clean(text: &str, max_chars: usize) -> bool {
    if text.chars().count() > max_chars {
        return false;
    }
    !text.chars().any(|c| {
        let n = c as u32;
        n < 0x20 || (0x7f..=0x9f).contains(&n) || crate::proof3::is_spoof_format(c)
    })
}

/// Sanitise untrusted text for retention: drop controls and
/// bidi/zero-width format characters, cap by chars. Returns
/// the cleaned string (possibly empty).
pub(crate) fn sanitise(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|&c| {
            let n = c as u32;
            !(n < 0x20 || (0x7f..=0x9f).contains(&n) || crate::proof3::is_spoof_format(c))
        })
        .take(max_chars)
        .collect()
}

pub mod xterm_stacks {
    //! xterm push/pop stacks: SGR, colours and titles.
    //!
    //! Wire forms (xterm ctlseqs):
    //! - `CSI Ps ; … # {` XTPUSHSGR — push the SGR attributes
    //!   named by the parameters (no parameters = all).
    //! - `CSI # }` XTPOPSGR — pop, restoring only the
    //!   attributes that were pushed.
    //! - `CSI # p` XTPUSHCOLORS, `CSI # q` XTPOPCOLORS,
    //!   `CSI # R` XTREPORTCOLORS (reply reports stack depth).
    //! - `CSI 22 ; Ps t` push title, `CSI 23 ; Ps t` pop
    //!   title; Ps 0 = icon+window, 1 = icon, 2 = window.
    //!
    //! The selective-restore rule is the point: a program that
    //! pushes only bold+fg, changes everything, then pops must
    //! get its bold+fg back and keep its other changes. A
    //! naive whole-state stack breaks nested TUIs.

    use super::{csi_parts, parse_dec_capped, sanitise};

    /// Longest CSI sequence accepted.
    pub const MAX_SEQUENCE_BYTES: usize = 256;
    /// Entries retained per stack; pushes beyond this refuse.
    pub const MAX_STACK_DEPTH: usize = 16;
    /// SGR parameters in one push.
    pub const MAX_PUSH_PARAMS: usize = 32;
    /// Title length retained, in chars, after sanitising.
    pub const MAX_TITLE_CHARS: usize = 256;
    /// Sparse palette overrides retained in one snapshot.
    pub const MAX_PALETTE_ENTRIES: usize = 256;

    /// Attribute mask bits for selective SGR push/pop.
    pub mod attr {
        pub const BOLD: u32 = 1 << 0;
        pub const DIM: u32 = 1 << 1;
        pub const ITALIC: u32 = 1 << 2;
        pub const UNDERLINE: u32 = 1 << 3;
        pub const BLINK: u32 = 1 << 4;
        pub const REVERSE: u32 = 1 << 5;
        pub const INVISIBLE: u32 = 1 << 6;
        pub const STRIKE: u32 = 1 << 7;
        pub const FG: u32 = 1 << 8;
        pub const BG: u32 = 1 << 9;
        pub const UNDERLINE_COLOUR: u32 = 1 << 10;
        pub const FONT: u32 = 1 << 11;
        pub const ALL: u32 = (1 << 12) - 1;
    }

    /// A colour as SGR names it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Colour {
        Default,
        Indexed(u8),
        Rgb(u8, u8, u8),
    }

    /// The SGR state a stack entry can restore.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SgrState {
        pub attrs: u32,
        pub fg: Colour,
        pub bg: Colour,
        pub underline_colour: Colour,
        pub font: u8,
    }

    impl Default for SgrState {
        fn default() -> Self {
            Self {
                attrs: 0,
                fg: Colour::Default,
                bg: Colour::Default,
                underline_colour: Colour::Default,
                font: 0,
            }
        }
    }

    impl SgrState {
        /// Apply one SGR parameter list (the numbers between
        /// `CSI` and `m`) to this state. Unknown parameters
        /// are ignored, as terminals do; malformed extended
        /// colour tails stop processing that parameter only.
        /// Returns how many parameters were understood.
        pub fn apply_sgr(&mut self, params: &[u16]) -> usize {
            let mut understood = 0usize;
            let mut i = 0usize;
            // An empty list is SGR 0.
            let empty = [0u16];
            let params = if params.is_empty() { &empty } else { params };
            while i < params.len() {
                let p = params[i];
                match p {
                    0 => *self = Self::default(),
                    1 => self.attrs |= attr::BOLD,
                    2 => self.attrs |= attr::DIM,
                    3 => self.attrs |= attr::ITALIC,
                    4 => self.attrs |= attr::UNDERLINE,
                    5 | 6 => self.attrs |= attr::BLINK,
                    7 => self.attrs |= attr::REVERSE,
                    8 => self.attrs |= attr::INVISIBLE,
                    9 => self.attrs |= attr::STRIKE,
                    10..=19 => self.font = (p - 10) as u8,
                    21 => self.attrs &= !attr::BOLD,
                    22 => self.attrs &= !(attr::BOLD | attr::DIM),
                    23 => self.attrs &= !attr::ITALIC,
                    24 => self.attrs &= !attr::UNDERLINE,
                    25 => self.attrs &= !attr::BLINK,
                    27 => self.attrs &= !attr::REVERSE,
                    28 => self.attrs &= !attr::INVISIBLE,
                    29 => self.attrs &= !attr::STRIKE,
                    30..=37 => self.fg = Colour::Indexed((p - 30) as u8),
                    38 => {
                        if let Some((c, used)) = extended_colour(&params[i + 1..]) {
                            self.fg = c;
                            i += used;
                        }
                    }
                    39 => self.fg = Colour::Default,
                    40..=47 => self.bg = Colour::Indexed((p - 40) as u8),
                    48 => {
                        if let Some((c, used)) = extended_colour(&params[i + 1..]) {
                            self.bg = c;
                            i += used;
                        }
                    }
                    49 => self.bg = Colour::Default,
                    58 => {
                        if let Some((c, used)) = extended_colour(&params[i + 1..]) {
                            self.underline_colour = c;
                            i += used;
                        }
                    }
                    59 => self.underline_colour = Colour::Default,
                    73 => self.attrs |= attr::ITALIC, // superscript: no slot; nearest
                    90..=97 => self.fg = Colour::Indexed((p - 90 + 8) as u8),
                    100..=107 => self.bg = Colour::Indexed((p - 100 + 8) as u8),
                    _ => {
                        i += 1;
                        continue;
                    }
                }
                understood += 1;
                i += 1;
            }
            understood
        }

        /// Restore the masked fields of `saved` into `self`,
        /// leaving unmasked fields as they currently are.
        pub fn restore_masked(&mut self, saved: &SgrState, mask: u32) {
            let attr_bits = mask & 0xff;
            self.attrs = (self.attrs & !attr_bits) | (saved.attrs & attr_bits);
            if mask & attr::FG != 0 {
                self.fg = saved.fg;
            }
            if mask & attr::BG != 0 {
                self.bg = saved.bg;
            }
            if mask & attr::UNDERLINE_COLOUR != 0 {
                self.underline_colour = saved.underline_colour;
            }
            if mask & attr::FONT != 0 {
                self.font = saved.font;
            }
        }

        /// Encode as an SGR sequence that reproduces this state
        /// from reset. Bounded: at most a handful of params.
        pub fn encode_sgr(&self) -> Vec<u8> {
            let mut params: Vec<String> = vec!["0".to_string()];
            let table = [
                (attr::BOLD, "1"),
                (attr::DIM, "2"),
                (attr::ITALIC, "3"),
                (attr::UNDERLINE, "4"),
                (attr::BLINK, "5"),
                (attr::REVERSE, "7"),
                (attr::INVISIBLE, "8"),
                (attr::STRIKE, "9"),
            ];
            for (bit, code) in table {
                if self.attrs & bit != 0 {
                    params.push(code.to_string());
                }
            }
            if self.font != 0 {
                params.push(format!("{}", 10 + u16::from(self.font.min(9))));
            }
            push_colour_param(&mut params, 38, self.fg);
            push_colour_param(&mut params, 48, self.bg);
            push_colour_param(&mut params, 58, self.underline_colour);
            format!("\x1b[{}m", params.join(";")).into_bytes()
        }
    }

    fn push_colour_param(params: &mut Vec<String>, base: u16, colour: Colour) {
        match colour {
            Colour::Default => {}
            Colour::Indexed(n) => params.push(format!("{base};5;{n}")),
            Colour::Rgb(r, g, b) => params.push(format!("{base};2;{r};{g};{b}")),
        }
    }

    /// `5;n` or `2;r;g;b` tail of an extended colour.
    fn extended_colour(tail: &[u16]) -> Option<(Colour, usize)> {
        match tail {
            [5, n, ..] if *n <= 255 => Some((Colour::Indexed(*n as u8), 2)),
            [2, r, g, b, ..] if *r <= 255 && *g <= 255 && *b <= 255 => {
                Some((Colour::Rgb(*r as u8, *g as u8, *b as u8), 4))
            }
            _ => None,
        }
    }

    /// Map XTPUSHSGR parameters to an attribute mask. Each
    /// parameter names an attribute family the way SGR does:
    /// 1 bold, 2 dim, 3 italic, 4 underline, 5 blink,
    /// 7 reverse, 8 invisible, 9 strike, 10..=19 font,
    /// 30..=39/90..=97 fg, 40..=49/100..=107 bg, 58/59
    /// underline colour. 0 (or an empty list) means all.
    /// Unknown parameters refuse the whole push: silently
    /// pushing less than asked would corrupt the pop.
    pub fn mask_from_params(params: &[u16]) -> Option<u32> {
        if params.is_empty() || params == [0] {
            return Some(attr::ALL);
        }
        if params.len() > MAX_PUSH_PARAMS {
            return None;
        }
        let mut mask = 0u32;
        for &p in params {
            mask |= match p {
                1 => attr::BOLD,
                2 => attr::DIM,
                3 => attr::ITALIC,
                4 => attr::UNDERLINE,
                5 | 6 => attr::BLINK,
                7 => attr::REVERSE,
                8 => attr::INVISIBLE,
                9 => attr::STRIKE,
                10..=19 => attr::FONT,
                30..=39 | 90..=97 => attr::FG,
                40..=49 | 100..=107 => attr::BG,
                58 | 59 => attr::UNDERLINE_COLOUR,
                _ => return None,
            };
        }
        Some(mask)
    }

    /// One parsed stack request.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Request {
        PushSgr { mask: u32 },
        PopSgr,
        PushColours,
        PopColours,
        ReportColours,
        PushTitle { which: TitleWhich },
        PopTitle { which: TitleWhich },
    }

    /// Which title(s) a push/pop addresses.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TitleWhich {
        Both,
        Icon,
        Window,
    }

    /// Parse one complete CSI stack sequence. Anything else
    /// (including lookalikes with private markers) is refused.
    pub fn parse_request(bytes: &[u8]) -> Option<Request> {
        let (inner, final_byte) = csi_parts(bytes, MAX_SEQUENCE_BYTES)?;
        // Split parameter bytes from intermediate bytes.
        let split = inner
            .iter()
            .position(|&b| (0x20..=0x2f).contains(&b))
            .unwrap_or(inner.len());
        let (params, intermediates) = inner.split_at(split);
        match (intermediates, final_byte) {
            (b"#", b'{') => {
                let list = parse_param_list(params)?;
                Some(Request::PushSgr {
                    mask: mask_from_params(&list)?,
                })
            }
            (b"#", b'}') if params.is_empty() => Some(Request::PopSgr),
            (b"#", b'p') if params.is_empty() => Some(Request::PushColours),
            (b"#", b'q') if params.is_empty() => Some(Request::PopColours),
            (b"#", b'R') if params.is_empty() => Some(Request::ReportColours),
            (b"", b't') => {
                let list = parse_param_list(params)?;
                let which = match list.as_slice() {
                    [22, 0] | [23, 0] => TitleWhich::Both,
                    [22, 1] | [23, 1] => TitleWhich::Icon,
                    [22, 2] | [23, 2] => TitleWhich::Window,
                    [22] | [23] => TitleWhich::Both,
                    _ => return None,
                };
                Some(if list[0] == 22 {
                    Request::PushTitle { which }
                } else {
                    Request::PopTitle { which }
                })
            }
            _ => None,
        }
    }

    fn parse_param_list(params: &[u8]) -> Option<Vec<u16>> {
        if params.is_empty() {
            return Some(Vec::new());
        }
        if params.len() > 128 {
            return None;
        }
        let mut out = Vec::new();
        for field in params.split(|&b| b == b';') {
            if field.is_empty() {
                out.push(0);
            } else {
                out.push(parse_dec_capped(field, 65_535)? as u16);
            }
            if out.len() > MAX_PUSH_PARAMS + 2 {
                return None;
            }
        }
        Some(out)
    }

    /// Encode a push-SGR request for `mask` (canonical params).
    pub fn encode_push_sgr(mask: u32) -> Vec<u8> {
        if mask & attr::ALL == attr::ALL {
            return b"\x1b[#{".to_vec();
        }
        let table = [
            (attr::BOLD, "1"),
            (attr::DIM, "2"),
            (attr::ITALIC, "3"),
            (attr::UNDERLINE, "4"),
            (attr::BLINK, "5"),
            (attr::REVERSE, "7"),
            (attr::INVISIBLE, "8"),
            (attr::STRIKE, "9"),
            (attr::FONT, "10"),
            (attr::FG, "30"),
            (attr::BG, "40"),
            (attr::UNDERLINE_COLOUR, "58"),
        ];
        let params: Vec<&str> = table
            .iter()
            .filter(|(bit, _)| mask & bit != 0)
            .map(|(_, code)| *code)
            .collect();
        format!("\x1b[{}#{{", params.join(";")).into_bytes()
    }

    /// Encode the XTREPORTCOLORS reply: `CSI depth # R`.
    pub fn encode_colour_report(depth: usize) -> Vec<u8> {
        format!("\x1b[{}#R", depth.min(MAX_STACK_DEPTH)).into_bytes()
    }

    /// A dynamic/static colour snapshot: sparse palette
    /// overrides plus the named dynamic colours.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct ColourSnapshot {
        pub palette: Vec<(u8, (u8, u8, u8))>,
        pub foreground: Option<(u8, u8, u8)>,
        pub background: Option<(u8, u8, u8)>,
        pub cursor: Option<(u8, u8, u8)>,
    }

    impl ColourSnapshot {
        /// Validate a (possibly forged) snapshot: bounded,
        /// no duplicate palette indices.
        pub fn is_valid(&self) -> bool {
            if self.palette.len() > MAX_PALETTE_ENTRIES {
                return false;
            }
            let mut seen = [false; 256];
            for (index, _) in &self.palette {
                if seen[*index as usize] {
                    return false;
                }
                seen[*index as usize] = true;
            }
            true
        }
    }

    /// The three stacks together, with outcome accounting.
    #[derive(Clone, Debug, Default)]
    pub struct Stacks {
        sgr: Vec<(u32, SgrState)>,
        colours: Vec<ColourSnapshot>,
        titles: Vec<(String, String)>, // (icon, window)
        pub refused_pushes: u64,
        pub empty_pops: u64,
    }

    impl Stacks {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn sgr_depth(&self) -> usize {
            self.sgr.len()
        }
        pub fn colour_depth(&self) -> usize {
            self.colours.len()
        }
        pub fn title_depth(&self) -> usize {
            self.titles.len()
        }

        /// Push `current` under `mask`. False (and counted)
        /// when the stack is full or the mask is empty/forged.
        pub fn push_sgr(&mut self, mask: u32, current: SgrState) -> bool {
            if mask == 0 || mask & !attr::ALL != 0 || self.sgr.len() >= MAX_STACK_DEPTH {
                self.refused_pushes = self.refused_pushes.saturating_add(1);
                return false;
            }
            self.sgr.push((mask, current));
            true
        }

        /// Pop into `current`, restoring only masked fields.
        /// False (and counted) on an empty stack; `current`
        /// is then untouched.
        pub fn pop_sgr(&mut self, current: &mut SgrState) -> bool {
            match self.sgr.pop() {
                Some((mask, saved)) => {
                    current.restore_masked(&saved, mask);
                    true
                }
                None => {
                    self.empty_pops = self.empty_pops.saturating_add(1);
                    false
                }
            }
        }

        pub fn push_colours(&mut self, snapshot: ColourSnapshot) -> bool {
            if !snapshot.is_valid() || self.colours.len() >= MAX_STACK_DEPTH {
                self.refused_pushes = self.refused_pushes.saturating_add(1);
                return false;
            }
            self.colours.push(snapshot);
            true
        }

        pub fn pop_colours(&mut self) -> Option<ColourSnapshot> {
            let popped = self.colours.pop();
            if popped.is_none() {
                self.empty_pops = self.empty_pops.saturating_add(1);
            }
            popped
        }

        /// Push the current (icon, window) titles. Titles are
        /// sanitised and capped before retention.
        pub fn push_title(&mut self, icon: &str, window: &str) -> bool {
            if self.titles.len() >= MAX_STACK_DEPTH {
                self.refused_pushes = self.refused_pushes.saturating_add(1);
                return false;
            }
            self.titles.push((
                sanitise(icon, MAX_TITLE_CHARS),
                sanitise(window, MAX_TITLE_CHARS),
            ));
            true
        }

        /// Pop titles, returning the ones `which` addresses
        /// (the other slot returns `None` = leave unchanged).
        pub fn pop_title(&mut self, which: TitleWhich) -> Option<(Option<String>, Option<String>)> {
            match self.titles.pop() {
                Some((icon, window)) => Some(match which {
                    TitleWhich::Both => (Some(icon), Some(window)),
                    TitleWhich::Icon => (Some(icon), None),
                    TitleWhich::Window => (None, Some(window)),
                }),
                None => {
                    self.empty_pops = self.empty_pops.saturating_add(1);
                    None
                }
            }
        }

        /// Counts/shape only; titles never appear.
        pub fn summary(&self) -> String {
            format!(
                "xterm stacks: sgr={} colours={} titles={} refused_pushes={} empty_pops={}",
                self.sgr.len(),
                self.colours.len(),
                self.titles.len(),
                self.refused_pushes,
                self.empty_pops
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_all_wire_forms() {
            assert_eq!(
                parse_request(b"\x1b[#{\x1b"),
                None,
                "trailing ESC is not a final byte"
            );
            assert_eq!(parse_request(b"\x1b[# {".as_slice()), None);
            assert_eq!(
                parse_request("\x1b[#{".as_bytes()),
                Some(Request::PushSgr { mask: attr::ALL })
            );
            assert_eq!(
                parse_request("\x1b[1;30#{".as_bytes()),
                Some(Request::PushSgr {
                    mask: attr::BOLD | attr::FG
                })
            );
            assert_eq!(parse_request("\x1b[#}".as_bytes()), Some(Request::PopSgr));
            assert_eq!(
                parse_request("\x1b[#p".as_bytes()),
                Some(Request::PushColours)
            );
            assert_eq!(
                parse_request("\x1b[#q".as_bytes()),
                Some(Request::PopColours)
            );
            assert_eq!(
                parse_request("\x1b[#R".as_bytes()),
                Some(Request::ReportColours)
            );
            assert_eq!(
                parse_request(b"\x1b[22;0t"),
                Some(Request::PushTitle {
                    which: TitleWhich::Both
                })
            );
            assert_eq!(
                parse_request(b"\x1b[23;2t"),
                Some(Request::PopTitle {
                    which: TitleWhich::Window
                })
            );
            assert_eq!(
                parse_request(b"\x1b[22t"),
                Some(Request::PushTitle {
                    which: TitleWhich::Both
                })
            );
        }

        #[test]
        fn parse_refuses_lookalikes_and_hostile() {
            for bad in [
                &b"\x1b[?1#{"[..],
                b"\x1b[999999#{",
                b"\x1b[26#{",     // unknown attribute family
                b"\x1b[1#}",      // pop takes no params
                b"\x1b[22;3t",    // which out of range
                b"\x1b[24;0t",    // not a title stack op
                b"\x1b[#x",
                b"\x1b[#{extra",
                b"#{",
                b"",
                b"\x1b[",
                b"\x1b[\x00#{",
                b"\x1b[1;2;3;4;5;6;7;8;9;10;11;12;13;14;15;16;17;18;19;30;31;32;33;34;35;36;37;38;39;40;41;42;43#{",
            ] {
                assert_eq!(parse_request(bad), None, "{bad:?}");
            }
            let huge = format!("\x1b[{}#{{", "1;".repeat(500));
            assert_eq!(parse_request(huge.as_bytes()), None);
        }

        #[test]
        fn selective_restore_keeps_unmasked_changes() {
            let mut stacks = Stacks::new();
            let mut state = SgrState::default();
            state.apply_sgr(&[1, 31]);
            assert!(stacks.push_sgr(attr::BOLD | attr::FG, state));
            // Program changes everything.
            state.apply_sgr(&[0, 3, 32, 44]);
            assert!(stacks.pop_sgr(&mut state));
            // Bold+fg restored; italic+bg kept.
            assert_ne!(state.attrs & attr::BOLD, 0);
            assert_ne!(state.attrs & attr::ITALIC, 0);
            assert_eq!(state.fg, Colour::Indexed(1));
            assert_eq!(state.bg, Colour::Indexed(4));
        }

        #[test]
        fn empty_pop_and_full_push_are_counted() {
            let mut stacks = Stacks::new();
            let mut state = SgrState::default();
            assert!(!stacks.pop_sgr(&mut state));
            assert_eq!(stacks.empty_pops, 1);
            for _ in 0..MAX_STACK_DEPTH {
                assert!(stacks.push_sgr(attr::ALL, state));
            }
            assert!(!stacks.push_sgr(attr::ALL, state));
            assert!(!stacks.push_sgr(0, state));
            assert!(!stacks.push_sgr(1 << 30, state));
            assert_eq!(stacks.refused_pushes, 3);
            assert!(stacks.summary().contains("sgr=16"));
        }

        #[test]
        fn sgr_apply_and_encode_round_trip() {
            let mut state = SgrState::default();
            state.apply_sgr(&[1, 3, 38, 2, 10, 20, 30, 48, 5, 200, 58, 5, 9]);
            assert_eq!(state.fg, Colour::Rgb(10, 20, 30));
            assert_eq!(state.bg, Colour::Indexed(200));
            let encoded = state.encode_sgr();
            assert!(encoded.starts_with(b"\x1b[0;1;3;"));
            // Hostile tails do not panic or consume wrongly.
            let mut s2 = SgrState::default();
            s2.apply_sgr(&[38, 2, 999, 0, 0, 1]);
            s2.apply_sgr(&[38]);
            s2.apply_sgr(&[]);
            assert_eq!(s2, SgrState::default());
        }

        #[test]
        fn colour_and_title_stacks() {
            let mut stacks = Stacks::new();
            let snap = ColourSnapshot {
                palette: vec![(1, (255, 0, 0))],
                foreground: Some((1, 2, 3)),
                ..Default::default()
            };
            assert!(stacks.push_colours(snap.clone()));
            let dup = ColourSnapshot {
                palette: vec![(1, (0, 0, 0)), (1, (9, 9, 9))],
                ..Default::default()
            };
            assert!(!stacks.push_colours(dup));
            assert_eq!(stacks.pop_colours(), Some(snap));
            assert_eq!(stacks.pop_colours(), None);

            assert!(stacks.push_title("icon\x07\x1b]52;x", "win\u{202e}dow"));
            let (icon, window) = stacks.pop_title(TitleWhich::Window).unwrap();
            assert_eq!(icon, None);
            assert_eq!(window.as_deref(), Some("window"));
            assert!(!stacks.summary().contains("window"));
        }

        #[test]
        fn encode_push_round_trips_through_parse() {
            for mask in [attr::ALL, attr::BOLD, attr::FG | attr::BG, attr::FONT] {
                let wire = encode_push_sgr(mask);
                assert_eq!(
                    parse_request(&wire),
                    Some(Request::PushSgr { mask }),
                    "{wire:?}"
                );
            }
            assert_eq!(encode_colour_report(3), b"\x1b[3#R".to_vec());
            assert_eq!(encode_colour_report(9999), b"\x1b[16#R".to_vec());
        }
    }
}

pub mod osc3008_context {
    //! systemd OSC 3008 context sequences.
    //!
    //! Wire form: `OSC 3008 ; start=<id> ; type=<kind> ;
    //! user=… ; hostname=… ; machineid=<32 hex> ;
    //! bootid=<32 hex> ; pid=<n> ; cwd=… ; commandline=… ST`
    //! and the matching `OSC 3008 ; end=<id> ;
    //! exit-status=<n> ; exit-signal=… ST`. Contexts nest
    //! (session ⊃ shell ⊃ command); an `end` must name the
    //! innermost open context or it is a counted violation,
    //! never a silent pop of the wrong frame — attributing a
    //! command's output to the wrong command is worse than
    //! dropping the record.
    //!
    //! Unknown keys are preserved by name only (counted, value
    //! dropped): systemd may add fields, and retaining
    //! unrecognised values from program output is how a
    //! terminal becomes a credential store.

    use super::{osc_payload, parse_dec_capped, text_is_clean};

    /// Longest OSC 3008 sequence accepted, framing included.
    pub const MAX_SEQUENCE_BYTES: usize = 8 * 1024;
    /// Fields in one sequence.
    pub const MAX_FIELDS: usize = 24;
    /// Nested contexts retained.
    pub const MAX_DEPTH: usize = 32;
    /// Completed contexts retained for attribution queries.
    pub const MAX_COMPLETED: usize = 64;
    /// Longest id / user / host value, in chars.
    pub const MAX_NAME_CHARS: usize = 128;
    /// Longest cwd / commandline value, in chars.
    pub const MAX_VALUE_CHARS: usize = 1024;
    /// Largest pid accepted (Linux pid_max ceiling); the
    /// encoder applies the same cap as the parser.
    pub const MAX_PID: u32 = 4_194_304;

    /// What a context brackets.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ContextKind {
        Session,
        Shell,
        Command,
        /// A `type=` value this crate does not know; retained
        /// as a class, not as text.
        Other,
    }

    impl ContextKind {
        fn parse(value: &str) -> Self {
            match value {
                "session" => Self::Session,
                "shell" => Self::Shell,
                "command" => Self::Command,
                _ => Self::Other,
            }
        }
        fn as_str(self) -> &'static str {
            match self {
                Self::Session => "session",
                Self::Shell => "shell",
                Self::Command => "command",
                Self::Other => "other",
            }
        }
    }

    /// One opened context.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Context {
        pub id: String,
        pub kind: ContextKind,
        pub user: Option<String>,
        pub hostname: Option<String>,
        pub machine_id: Option<String>,
        pub boot_id: Option<String>,
        pub pid: Option<u32>,
        pub cwd: Option<String>,
        pub commandline: Option<String>,
        /// Unknown keys seen (names only, values dropped).
        pub unknown_keys: Vec<String>,
    }

    /// How a context ended.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ContextEnd {
        pub id: String,
        pub exit_status: Option<i32>,
        pub exit_signal: Option<String>,
    }

    /// One parsed OSC 3008 sequence.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Event {
        Start(Context),
        End(ContextEnd),
    }

    fn valid_id(value: &str) -> bool {
        !value.is_empty()
            && value.chars().count() <= MAX_NAME_CHARS
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    }

    fn valid_hex_id(value: &str) -> bool {
        value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn clean_name(value: &str) -> Option<String> {
        if value.is_empty() || !text_is_clean(value, MAX_NAME_CHARS) {
            return None;
        }
        // ';' and '=' are field syntax: a name carrying them
        // would inject extra fields into an encoded sequence
        // (and the parser refuses them in name fields too).
        if value
            .chars()
            .any(|c| c.is_whitespace() || c == ';' || c == '=')
        {
            return None;
        }
        Some(value.to_string())
    }

    fn clean_value(value: &str) -> Option<String> {
        if value.is_empty() || !text_is_clean(value, MAX_VALUE_CHARS) {
            return None;
        }
        Some(value.to_string())
    }

    /// Parse one complete OSC 3008 sequence (BEL or ST).
    /// Exactly one of `start=`/`end=` must be present, keys
    /// must not repeat, and typed fields (ids, pid, exit
    /// status) must be well-formed or the whole sequence is
    /// refused — a half-parsed context misattributes output.
    pub fn parse(bytes: &[u8]) -> Option<Event> {
        let payload = osc_payload(bytes, MAX_SEQUENCE_BYTES)?;
        let text = std::str::from_utf8(payload).ok()?;
        // One OSC grammar: leading zeros included (proof4).
        let rest = crate::proof2::split_osc_command(text)
            .filter(|(command, _)| *command == 3008)
            .map(|(_, rest)| rest)?;
        let fields = rest.split(';');
        let mut start: Option<String> = None;
        let mut end: Option<String> = None;
        let mut ctx = Context {
            id: String::new(),
            kind: ContextKind::Other,
            user: None,
            hostname: None,
            machine_id: None,
            boot_id: None,
            pid: None,
            cwd: None,
            commandline: None,
            unknown_keys: Vec::new(),
        };
        let mut exit_status: Option<i32> = None;
        let mut exit_signal: Option<String> = None;
        let mut seen: Vec<&str> = Vec::new();
        let mut count = 0usize;
        for field in fields {
            count += 1;
            if count > MAX_FIELDS || field.is_empty() {
                return None;
            }
            let (key, value) = field.split_once('=')?;
            if key.is_empty()
                || key.len() > 32
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || seen.contains(&key)
            {
                return None;
            }
            seen.push(key);
            match key {
                "start" => {
                    if !valid_id(value) {
                        return None;
                    }
                    start = Some(value.to_string());
                }
                "end" => {
                    if !valid_id(value) {
                        return None;
                    }
                    end = Some(value.to_string());
                }
                "type" => ctx.kind = ContextKind::parse(value),
                "user" => ctx.user = Some(clean_name(value)?),
                "hostname" => ctx.hostname = Some(clean_name(value)?),
                "machineid" => {
                    if !valid_hex_id(value) {
                        return None;
                    }
                    ctx.machine_id = Some(value.to_ascii_lowercase());
                }
                "bootid" => {
                    if !valid_hex_id(value) {
                        return None;
                    }
                    ctx.boot_id = Some(value.to_ascii_lowercase());
                }
                "pid" => {
                    let pid = parse_dec_capped(value.as_bytes(), MAX_PID as u64)?;
                    if pid == 0 {
                        return None;
                    }
                    ctx.pid = Some(pid as u32);
                }
                "cwd" => ctx.cwd = Some(clean_value(value)?),
                "commandline" => ctx.commandline = Some(clean_value(value)?),
                "exit-status" => {
                    let (sign, digits) = match value.strip_prefix('-') {
                        Some(rest) => (-1i64, rest),
                        None => (1i64, value),
                    };
                    let magnitude = parse_dec_capped(digits.as_bytes(), 65_535)? as i64;
                    exit_status = Some((sign * magnitude) as i32);
                }
                "exit-signal" => exit_signal = Some(clean_name(value)?),
                _ => {
                    // Name only; the value is dropped. It still
                    // must be clean text, or the sequence is
                    // smuggling controls past the parser.
                    if !text_is_clean(value, MAX_VALUE_CHARS) {
                        return None;
                    }
                    ctx.unknown_keys.push(key.to_string());
                }
            }
        }
        match (start, end) {
            (Some(id), None) => {
                if exit_status.is_some() || exit_signal.is_some() {
                    return None;
                }
                ctx.id = id;
                Some(Event::Start(ctx))
            }
            (None, Some(id)) => Some(Event::End(ContextEnd {
                id,
                exit_status,
                exit_signal,
            })),
            _ => None,
        }
    }

    /// Encode a start event. Fields that fail validation are
    /// omitted rather than emitted malformed; `None` when
    /// the id itself is unusable.
    pub fn encode_start(ctx: &Context) -> Option<Vec<u8>> {
        if !valid_id(&ctx.id) {
            return None;
        }
        let mut out = format!("\x1b]3008;start={};type={}", ctx.id, ctx.kind.as_str());
        fn push(out: &mut String, key: &str, value: &Option<String>, name: bool) {
            if let Some(v) = value {
                let ok = if name {
                    clean_name(v).is_some()
                } else {
                    clean_value(v).is_some() && !v.contains(';')
                };
                if ok {
                    out.push_str(&format!(";{key}={v}"));
                }
            }
        }
        push(&mut out, "user", &ctx.user, true);
        push(&mut out, "hostname", &ctx.hostname, true);
        // Typed fields are revalidated with the parser grammar:
        // encoding a value parse() would refuse (or another
        // parser would read differently) is a false-ready.
        if let Some(id) = &ctx.machine_id {
            if valid_hex_id(id) {
                out.push_str(&format!(";machineid={id}"));
            }
        }
        if let Some(id) = &ctx.boot_id {
            if valid_hex_id(id) {
                out.push_str(&format!(";bootid={id}"));
            }
        }
        if let Some(pid) = ctx.pid {
            if pid != 0 && pid <= MAX_PID {
                out.push_str(&format!(";pid={pid}"));
            }
        }
        push(&mut out, "cwd", &ctx.cwd, false);
        push(&mut out, "commandline", &ctx.commandline, false);
        out.push_str("\x1b\\");
        if out.len() > MAX_SEQUENCE_BYTES {
            return None;
        }
        Some(out.into_bytes())
    }

    /// Encode an end event.
    pub fn encode_end(end: &ContextEnd) -> Option<Vec<u8>> {
        if !valid_id(&end.id) {
            return None;
        }
        let mut out = format!("\x1b]3008;end={}", end.id);
        if let Some(status) = end.exit_status {
            if status.unsigned_abs() > 65_535 {
                return None;
            }
            out.push_str(&format!(";exit-status={status}"));
        }
        if let Some(signal) = &end.exit_signal {
            if clean_name(signal).is_none() {
                return None;
            }
            out.push_str(&format!(";exit-signal={signal}"));
        }
        out.push_str("\x1b\\");
        Some(out.into_bytes())
    }

    /// Outcome of feeding one event to the stack.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ApplyOutcome {
        Opened,
        Closed,
        /// `end` named a context that is not innermost (or
        /// not open at all); stack unchanged.
        MismatchedEnd,
        /// `start` reused an already-open id; refused.
        DuplicateId,
        /// Depth cap reached; refused.
        TooDeep,
    }

    /// The nested context stack plus a bounded completion log.
    #[derive(Clone, Debug, Default)]
    pub struct ContextStack {
        open: Vec<Context>,
        completed: Vec<(Context, ContextEnd)>,
        pub violations: u64,
    }

    impl ContextStack {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn depth(&self) -> usize {
            self.open.len()
        }

        /// The innermost open context, if any.
        pub fn current(&self) -> Option<&Context> {
            self.open.last()
        }

        /// Open contexts, outermost first.
        pub fn open(&self) -> &[Context] {
            &self.open
        }

        /// Completed (context, end) pairs, oldest first.
        pub fn completed(&self) -> &[(Context, ContextEnd)] {
            &self.completed
        }

        pub fn apply(&mut self, event: Event) -> ApplyOutcome {
            match event {
                Event::Start(ctx) => {
                    if self.open.iter().any(|c| c.id == ctx.id) {
                        self.violations = self.violations.saturating_add(1);
                        return ApplyOutcome::DuplicateId;
                    }
                    if self.open.len() >= MAX_DEPTH {
                        self.violations = self.violations.saturating_add(1);
                        return ApplyOutcome::TooDeep;
                    }
                    self.open.push(ctx);
                    ApplyOutcome::Opened
                }
                Event::End(end) => match self.open.last() {
                    Some(top) if top.id == end.id => {
                        let ctx = self.open.pop().expect("checked non-empty");
                        if self.completed.len() >= MAX_COMPLETED {
                            self.completed.remove(0);
                        }
                        self.completed.push((ctx, end));
                        ApplyOutcome::Closed
                    }
                    _ => {
                        self.violations = self.violations.saturating_add(1);
                        ApplyOutcome::MismatchedEnd
                    }
                },
            }
        }

        /// Parse and apply one raw sequence; `None` when the
        /// bytes are not a valid OSC 3008 sequence.
        pub fn feed(&mut self, bytes: &[u8]) -> Option<ApplyOutcome> {
            Some(self.apply(parse(bytes)?))
        }

        /// Counts/shape only: no ids, users, hosts, cwd or
        /// command lines.
        pub fn summary(&self) -> String {
            let kinds = |kind: ContextKind| self.open.iter().filter(|c| c.kind == kind).count();
            format!(
                "osc3008: depth={} sessions={} shells={} commands={} completed={} violations={}",
                self.open.len(),
                kinds(ContextKind::Session),
                kinds(ContextKind::Shell),
                kinds(ContextKind::Command),
                self.completed.len(),
                self.violations
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const START: &[u8] = b"\x1b]3008;start=abc-1;type=shell;user=remy;hostname=host1;machineid=0123456789abcdef0123456789abcdef;pid=4242;cwd=/home/remy\x1b\\";

        #[test]
        fn parse_start_and_end() {
            let Event::Start(ctx) = parse(START).unwrap() else {
                panic!("expected start");
            };
            assert_eq!(ctx.id, "abc-1");
            assert_eq!(ctx.kind, ContextKind::Shell);
            assert_eq!(ctx.user.as_deref(), Some("remy"));
            assert_eq!(ctx.pid, Some(4242));
            assert_eq!(ctx.cwd.as_deref(), Some("/home/remy"));

            let Event::End(end) = parse(b"\x1b]3008;end=abc-1;exit-status=3\x07").unwrap() else {
                panic!("expected end");
            };
            assert_eq!(end.exit_status, Some(3));
        }

        #[test]
        fn encode_round_trips() {
            let event = parse(START).unwrap();
            let Event::Start(ctx) = &event else { panic!() };
            let wire = encode_start(ctx).unwrap();
            assert_eq!(parse(&wire), Some(event));
            let end = ContextEnd {
                id: "abc-1".into(),
                exit_status: Some(-1),
                exit_signal: Some("SIGTERM".into()),
            };
            assert_eq!(parse(&encode_end(&end).unwrap()), Some(Event::End(end)));
        }

        #[test]
        fn hostile_and_malformed_refused() {
            for bad in [
                &b"\x1b]3008;start=\x07"[..],
                b"\x1b]3008;start=a;end=a\x07",
                b"\x1b]3008;type=shell\x07",
                b"\x1b]3008;start=a;start=b\x07",
                b"\x1b]3008;start=a;pid=0\x07",
                b"\x1b]3008;start=a;pid=99999999\x07",
                b"\x1b]3008;start=a;machineid=xyz\x07",
                b"\x1b]3008;start=a;user=has space\x07",
                b"\x1b]3008;start=a;cwd=/tmp/\x1b[31m\x07",
                b"\x1b]3008;start=a;exit-status=1\x07",
                b"\x1b]3008;start=a;BadKey=1\x07",
                b"\x1b]3009;start=a\x07",
                b"\x1b]3008;start=a",
                b"3008;start=a\x07",
                b"",
            ] {
                assert_eq!(parse(bad), None, "{bad:?}");
            }
            let many = format!(
                "\x1b]3008;start=a{}\x07",
                (0..40).map(|i| format!(";k{i}=v")).collect::<String>()
            );
            assert_eq!(parse(many.as_bytes()), None);
            let huge = format!("\x1b]3008;start=a;cwd={}\x07", "x".repeat(9000));
            assert_eq!(parse(huge.as_bytes()), None);
        }

        #[test]
        fn unknown_keys_named_not_retained() {
            let Event::Start(ctx) =
                parse(b"\x1b]3008;start=a;type=command;future-field=s3cret\x07").unwrap()
            else {
                panic!()
            };
            assert_eq!(ctx.unknown_keys, vec!["future-field".to_string()]);
            assert!(!format!("{ctx:?}").contains("s3cret"));
        }

        #[test]
        fn stack_nesting_and_violations() {
            let mut stack = ContextStack::new();
            assert_eq!(stack.feed(START), Some(ApplyOutcome::Opened));
            assert_eq!(
                stack.feed(b"\x1b]3008;start=cmd1;type=command;commandline=ls -la\x07"),
                Some(ApplyOutcome::Opened)
            );
            assert_eq!(stack.depth(), 2);
            assert_eq!(stack.current().unwrap().id, "cmd1");
            // Ending the outer context first is a violation.
            assert_eq!(
                stack.feed(b"\x1b]3008;end=abc-1\x07"),
                Some(ApplyOutcome::MismatchedEnd)
            );
            assert_eq!(stack.depth(), 2);
            // Duplicate id refused.
            assert_eq!(
                stack.feed(b"\x1b]3008;start=cmd1\x07"),
                Some(ApplyOutcome::DuplicateId)
            );
            assert_eq!(
                stack.feed(b"\x1b]3008;end=cmd1;exit-status=0\x07"),
                Some(ApplyOutcome::Closed)
            );
            assert_eq!(
                stack.feed(b"\x1b]3008;end=abc-1\x07"),
                Some(ApplyOutcome::Closed)
            );
            assert_eq!(stack.completed().len(), 2);
            assert_eq!(stack.violations, 2);
            let summary = stack.summary();
            assert!(!summary.contains("remy") && !summary.contains("ls -la"));
        }

        #[test]
        fn depth_cap() {
            let mut stack = ContextStack::new();
            for i in 0..MAX_DEPTH {
                let seq = format!("\x1b]3008;start=id{i}\x07");
                assert_eq!(stack.feed(seq.as_bytes()), Some(ApplyOutcome::Opened));
            }
            assert_eq!(
                stack.feed(b"\x1b]3008;start=one-more\x07"),
                Some(ApplyOutcome::TooDeep)
            );
        }
    }
}

pub mod kitty_clipboard {
    //! kitty OSC 5522 clipboard protocol.
    //!
    //! Wire form: `OSC 5522 ; type=write:mime=text/plain:id=x
    //! ; <base64> ST`, `OSC 5522 ; type=read:mime=text/plain
    //! ST`, replies `OSC 5522 ; type=write:status=DONE ST` /
    //! `type=read:status=OK:mime=… ; <base64> ST`. Metadata
    //! is colon-separated `key=value`; the payload after the
    //! second `;` is strict base64.
    //!
    //! Unlike OSC 52 this is MIME-typed and bidirectional,
    //! which makes the read direction a clipboard-exfiltration
    //! channel for any program that can print. The policy
    //! layer therefore defaults to: writes allowed for
    //! text/plain only, reads refused, primary selection
    //! refused. Nothing here touches a real clipboard.

    use super::{osc_payload, text_is_clean};

    /// Longest OSC 5522 sequence accepted, framing included.
    pub const MAX_SEQUENCE_BYTES: usize = 1024 * 1024;
    /// Largest decoded payload retained.
    pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024;
    /// Metadata fields in one sequence.
    pub const MAX_METADATA_FIELDS: usize = 16;
    /// Longest id value, in chars.
    pub const MAX_ID_CHARS: usize = 64;
    /// Pending requests tracked for reply correlation.
    pub const MAX_PENDING: usize = 32;

    /// Which selection a request addresses.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Location {
        Clipboard,
        Primary,
    }

    /// Request/reply status values.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Status {
        Ok,
        Done,
        Invalid,
        PermissionDenied,
        NoSpace,
        /// A status string this crate does not know.
        Other,
    }

    impl Status {
        fn parse(value: &str) -> Self {
            match value {
                "OK" => Self::Ok,
                "DONE" => Self::Done,
                "EINVAL" => Self::Invalid,
                "EPERM" => Self::PermissionDenied,
                "ENOSPC" => Self::NoSpace,
                _ => Self::Other,
            }
        }
        fn as_str(self) -> &'static str {
            match self {
                Self::Ok => "OK",
                Self::Done => "DONE",
                Self::Invalid => "EINVAL",
                Self::PermissionDenied => "EPERM",
                Self::NoSpace => "ENOSPC",
                Self::Other => "EIO",
            }
        }
    }

    /// One parsed OSC 5522 message.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Message {
        Write {
            id: Option<String>,
            mime: String,
            location: Location,
            data: Vec<u8>,
        },
        Read {
            id: Option<String>,
            /// MIME types the requester accepts, in order.
            mimes: Vec<String>,
            location: Location,
        },
        Reply {
            id: Option<String>,
            /// True for a write reply, false for a read reply.
            write: bool,
            status: Status,
            mime: Option<String>,
            data: Vec<u8>,
        },
    }

    /// Strict MIME type: `token/token`, lowercase, bounded.
    pub fn valid_mime(mime: &str) -> bool {
        if mime.len() > 128 {
            return false;
        }
        let Some((top, sub)) = mime.split_once('/') else {
            return false;
        };
        let token = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(
                            b,
                            b'!' | b'#'
                                | b'$'
                                | b'&'
                                | b'-'
                                | b'.'
                                | b'+'
                                | b'^'
                                | b'_'
                                | b'`'
                                | b'|'
                                | b'~'
                        )
                })
        };
        token(top) && token(sub)
    }

    fn valid_id(value: &str) -> bool {
        !value.is_empty()
            && value.chars().count() <= MAX_ID_CHARS
            && text_is_clean(value, MAX_ID_CHARS)
            && !value
                .chars()
                .any(|c| c.is_whitespace() || c == ':' || c == ';' || c == '=')
    }

    /// Strict base64 decode: canonical alphabet, correct
    /// padding, no whitespace, decoded size capped *before*
    /// allocation by the encoded length.
    pub fn base64_decode(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
        if input.is_empty() {
            return Some(Vec::new());
        }
        if input.len() % 4 != 0 {
            return None;
        }
        let padding = input.iter().rev().take_while(|&&b| b == b'=').count();
        if padding > 2 {
            return None;
        }
        let out_len = input.len() / 4 * 3 - padding;
        if out_len > max_out {
            return None;
        }
        let value = |b: u8| -> Option<u32> {
            match b {
                b'A'..=b'Z' => Some(u32::from(b - b'A')),
                b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
                b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        };
        let mut out = Vec::with_capacity(out_len);
        for chunk in input.chunks_exact(4) {
            let mut acc: u32 = 0;
            for (i, &b) in chunk.iter().enumerate() {
                acc <<= 6;
                if b == b'=' {
                    // Padding only in the final chunk's tail.
                    if i < 2 {
                        return None;
                    }
                } else {
                    acc |= value(b)?;
                }
            }
            out.push((acc >> 16) as u8);
            if chunk[2] != b'=' {
                out.push((acc >> 8) as u8);
            }
            if chunk[3] != b'=' {
                out.push(acc as u8);
            }
        }
        if out.len() != out_len {
            return None;
        }
        // Reject non-canonical trailing bits (e.g. `AB==`
        // where the unused bits are set): re-encode compare.
        if base64_encode(&out).as_bytes() != input {
            return None;
        }
        Some(out)
    }

    /// Canonical base64 encode.
    pub fn base64_encode(data: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let acc = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(ALPHABET[(acc >> 18) as usize & 63] as char);
            out.push(ALPHABET[(acc >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                ALPHABET[(acc >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                ALPHABET[acc as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    /// Parse one complete OSC 5522 sequence.
    pub fn parse(bytes: &[u8]) -> Option<Message> {
        let payload = osc_payload(bytes, MAX_SEQUENCE_BYTES)?;
        // One OSC grammar: leading zeros included (proof4).
        let (command, rest) = crate::proof3::split_osc_bytes(payload)?;
        if command != 5522 {
            return None;
        }
        let mut parts = rest.splitn(2, |&b| b == b';');
        let metadata = std::str::from_utf8(parts.next()?).ok()?;
        let data_b64 = parts.next().unwrap_or(b"");
        let mut kind: Option<&str> = None;
        let mut id: Option<String> = None;
        let mut mime: Option<String> = None;
        let mut status: Option<Status> = None;
        let mut location = Location::Clipboard;
        let mut seen: Vec<&str> = Vec::new();
        for field in metadata.split(':') {
            if seen.len() >= MAX_METADATA_FIELDS || field.is_empty() {
                return None;
            }
            let (key, value) = field.split_once('=')?;
            if seen.contains(&key) {
                return None;
            }
            seen.push(key);
            match key {
                "type" => kind = Some(value),
                "id" => {
                    if !valid_id(value) {
                        return None;
                    }
                    id = Some(value.to_string());
                }
                "mime" => {
                    if !valid_mime(value) {
                        return None;
                    }
                    mime = Some(value.to_string());
                }
                "status" => status = Some(Status::parse(value)),
                "loc" => {
                    location = match value {
                        "clipboard" => Location::Clipboard,
                        "primary" => Location::Primary,
                        _ => return None,
                    }
                }
                // Unknown metadata (name=, pw=, …) is refused
                // rather than retained: file-transfer and
                // password fields are exactly what a hostile
                // sequence would use to widen its reach.
                _ => return None,
            }
        }
        match (kind, status) {
            (Some("write"), None) => Some(Message::Write {
                id,
                mime: mime?,
                location,
                data: base64_decode(data_b64, MAX_PAYLOAD_BYTES)?,
            }),
            (Some("read"), None) => {
                // Payload, when present, is base64 of a
                // newline-separated accepted-MIME list.
                let mut mimes = Vec::new();
                if let Some(m) = mime {
                    mimes.push(m);
                }
                if !data_b64.is_empty() {
                    let raw = base64_decode(data_b64, 4096)?;
                    let text = std::str::from_utf8(&raw).ok()?;
                    for line in text.lines() {
                        if !valid_mime(line) || mimes.len() >= 16 {
                            return None;
                        }
                        if !mimes.iter().any(|m| m == line) {
                            mimes.push(line.to_string());
                        }
                    }
                }
                if mimes.is_empty() {
                    return None;
                }
                Some(Message::Read {
                    id,
                    mimes,
                    location,
                })
            }
            (Some(kind @ ("write" | "read")), Some(status)) => Some(Message::Reply {
                id,
                write: kind == "write",
                status,
                mime,
                data: base64_decode(data_b64, MAX_PAYLOAD_BYTES)?,
            }),
            _ => None,
        }
    }

    /// Encode a write request. `None` on invalid mime/id or
    /// an over-cap payload.
    pub fn encode_write(
        id: Option<&str>,
        mime: &str,
        location: Location,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        if !valid_mime(mime) || data.len() > MAX_PAYLOAD_BYTES {
            return None;
        }
        let mut meta = format!("type=write:mime={mime}");
        if location == Location::Primary {
            meta.push_str(":loc=primary");
        }
        if let Some(id) = id {
            if !valid_id(id) {
                return None;
            }
            meta.push_str(&format!(":id={id}"));
        }
        Some(format!("\x1b]5522;{meta};{}\x1b\\", base64_encode(data)).into_bytes())
    }

    /// Encode a reply (status, optional mime + payload).
    pub fn encode_reply(
        id: Option<&str>,
        write: bool,
        status: Status,
        mime: Option<&str>,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        if data.len() > MAX_PAYLOAD_BYTES {
            return None;
        }
        let mut meta = format!(
            "type={}:status={}",
            if write { "write" } else { "read" },
            status.as_str()
        );
        if let Some(mime) = mime {
            if !valid_mime(mime) {
                return None;
            }
            meta.push_str(&format!(":mime={mime}"));
        }
        if let Some(id) = id {
            if !valid_id(id) {
                return None;
            }
            meta.push_str(&format!(":id={id}"));
        }
        Some(format!("\x1b]5522;{meta};{}\x1b\\", base64_encode(data)).into_bytes())
    }

    /// Clipboard policy. Defaults are the safe ones.
    #[derive(Clone, Debug)]
    pub struct Policy {
        pub allow_write: bool,
        pub allow_read: bool,
        pub allow_primary: bool,
        pub max_write_bytes: usize,
        pub allowed_mimes: Vec<String>,
    }

    impl Default for Policy {
        fn default() -> Self {
            Self {
                allow_write: true,
                allow_read: false,
                allow_primary: false,
                max_write_bytes: 64 * 1024,
                allowed_mimes: vec!["text/plain".to_string()],
            }
        }
    }

    /// Policy verdict for one message.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Verdict {
        Allow,
        Deny(Status),
    }

    impl Policy {
        pub fn decide(&self, message: &Message) -> Verdict {
            match message {
                Message::Write {
                    mime,
                    location,
                    data,
                    ..
                } => {
                    if !self.allow_write
                        || (*location == Location::Primary && !self.allow_primary)
                        || !self.allowed_mimes.iter().any(|m| m == mime)
                    {
                        return Verdict::Deny(Status::PermissionDenied);
                    }
                    if data.len() > self.max_write_bytes.min(MAX_PAYLOAD_BYTES) {
                        return Verdict::Deny(Status::NoSpace);
                    }
                    Verdict::Allow
                }
                Message::Read {
                    mimes, location, ..
                } => {
                    if !self.allow_read
                        || (*location == Location::Primary && !self.allow_primary)
                        || !mimes
                            .iter()
                            .any(|m| self.allowed_mimes.iter().any(|a| a == m))
                    {
                        return Verdict::Deny(Status::PermissionDenied);
                    }
                    Verdict::Allow
                }
                // Replies are inbound data, not requests; the
                // tracker decides whether one was expected.
                Message::Reply { .. } => Verdict::Allow,
            }
        }
    }

    /// Correlates replies with outstanding requests by id.
    /// Unsolicited replies (a program forging a clipboard
    /// read result) are counted and dropped.
    #[derive(Clone, Debug, Default)]
    pub struct Tracker {
        pending: Vec<(String, bool)>, // (id, is_write)
        pub unsolicited_replies: u64,
        pub refused_pending: u64,
    }

    impl Tracker {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn pending_count(&self) -> usize {
            self.pending.len()
        }

        /// Register an outbound request id. Requests without
        /// an id cannot be correlated and are not tracked.
        pub fn register(&mut self, id: &str, write: bool) -> bool {
            if !valid_id(id)
                || self.pending.len() >= MAX_PENDING
                || self.pending.iter().any(|(p, _)| p == id)
            {
                self.refused_pending = self.refused_pending.saturating_add(1);
                return false;
            }
            self.pending.push((id.to_string(), write));
            true
        }

        /// Match a reply; true when it answers a pending
        /// request of the same kind.
        pub fn complete(&mut self, message: &Message) -> bool {
            let Message::Reply { id, write, .. } = message else {
                return false;
            };
            let matched = id
                .as_ref()
                .and_then(|id| self.pending.iter().position(|(p, w)| p == id && w == write));
            match matched {
                Some(pos) => {
                    self.pending.remove(pos);
                    true
                }
                None => {
                    self.unsolicited_replies = self.unsolicited_replies.saturating_add(1);
                    false
                }
            }
        }

        /// Counts/shape only; ids and payloads never appear.
        pub fn summary(&self) -> String {
            format!(
                "osc5522 tracker: pending={} unsolicited={} refused={}",
                self.pending.len(),
                self.unsolicited_replies,
                self.refused_pending
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_write_read_reply() {
            let wire =
                encode_write(Some("r1"), "text/plain", Location::Clipboard, b"hello").unwrap();
            assert_eq!(
                parse(&wire),
                Some(Message::Write {
                    id: Some("r1".into()),
                    mime: "text/plain".into(),
                    location: Location::Clipboard,
                    data: b"hello".to_vec(),
                })
            );
            assert_eq!(
                parse(b"\x1b]5522;type=read:mime=text/plain:id=r2\x1b\\"),
                Some(Message::Read {
                    id: Some("r2".into()),
                    mimes: vec!["text/plain".into()],
                    location: Location::Clipboard,
                })
            );
            let reply = encode_reply(Some("r1"), true, Status::Done, None, b"").unwrap();
            assert_eq!(
                parse(&reply),
                Some(Message::Reply {
                    id: Some("r1".into()),
                    write: true,
                    status: Status::Done,
                    mime: None,
                    data: vec![],
                })
            );
        }

        #[test]
        fn read_mime_list_payload() {
            let list = base64_encode(b"text/html\ntext/plain\n");
            let wire = format!("\x1b]5522;type=read;{list}\x07");
            let Some(Message::Read { mimes, .. }) = parse(wire.as_bytes()) else {
                panic!()
            };
            assert_eq!(mimes, vec!["text/html", "text/plain"]);
        }

        #[test]
        fn hostile_refused() {
            for bad in [
                &b"\x1b]5522;type=write:mime=text/plain;!!!\x07"[..],
                b"\x1b]5522;type=write:mime=TEXT/PLAIN;AAAA\x07",
                b"\x1b]5522;type=write:mime=text/plain:name=/etc/passwd;AAAA\x07",
                b"\x1b]5522;type=write:mime=text/plain:pw=hunter2;AAAA\x07",
                b"\x1b]5522;type=delete:mime=text/plain;AAAA\x07",
                b"\x1b]5522;mime=text/plain;AAAA\x07",
                b"\x1b]5522;type=write;AAAA\x07", // no mime
                b"\x1b]5522;type=read\x07",       // no mime at all
                b"\x1b]5522;type=write:mime=text/plain:mime=text/html;AAAA\x07",
                b"\x1b]5522;type=write:mime=text/plain:loc=secondary;AAAA\x07",
                b"\x1b]5523;type=write:mime=text/plain;AAAA\x07",
                b"\x1b]5522;type=write:mime=text/plain;AB==\x07", // non-canonical
                b"\x1b]5522;type=write:mime=text/plain;AAA\x07",  // bad length
                b"",
            ] {
                assert_eq!(parse(bad), None, "{bad:?}");
            }
        }

        #[test]
        fn base64_strictness() {
            assert_eq!(base64_decode(b"aGVsbG8=", 100), Some(b"hello".to_vec()));
            assert_eq!(base64_decode(b"", 100), Some(vec![]));
            assert_eq!(base64_decode(b"aGVs bG8=", 100), None);
            assert_eq!(base64_decode(b"aGVsbG8", 100), None);
            assert_eq!(base64_decode(b"====", 100), None);
            assert_eq!(base64_decode(b"aGVsbG8=", 4), None, "over cap");
            for data in [&b""[..], b"a", b"ab", b"abc", b"\x00\xff\xfe"] {
                assert_eq!(
                    base64_decode(base64_encode(data).as_bytes(), 100),
                    Some(data.to_vec())
                );
            }
        }

        #[test]
        fn default_policy_refuses_reads_and_primary() {
            let policy = Policy::default();
            let write =
                parse(&encode_write(None, "text/plain", Location::Clipboard, b"x").unwrap())
                    .unwrap();
            assert_eq!(policy.decide(&write), Verdict::Allow);
            let primary =
                parse(&encode_write(None, "text/plain", Location::Primary, b"x").unwrap()).unwrap();
            assert_eq!(
                policy.decide(&primary),
                Verdict::Deny(Status::PermissionDenied)
            );
            let read = parse(b"\x1b]5522;type=read:mime=text/plain\x07").unwrap();
            assert_eq!(
                policy.decide(&read),
                Verdict::Deny(Status::PermissionDenied)
            );
            let html = parse(&encode_write(None, "text/html", Location::Clipboard, b"x").unwrap())
                .unwrap();
            assert_eq!(
                policy.decide(&html),
                Verdict::Deny(Status::PermissionDenied)
            );
        }

        #[test]
        fn tracker_correlates_and_counts_forgeries() {
            let mut tracker = Tracker::new();
            assert!(tracker.register("a", true));
            assert!(!tracker.register("a", true), "duplicate");
            let forged =
                parse(&encode_reply(Some("zzz"), true, Status::Done, None, b"").unwrap()).unwrap();
            assert!(!tracker.complete(&forged));
            assert_eq!(tracker.unsolicited_replies, 1);
            let real =
                parse(&encode_reply(Some("a"), true, Status::Done, None, b"").unwrap()).unwrap();
            assert!(tracker.complete(&real));
            assert_eq!(tracker.pending_count(), 0);
            assert!(!tracker.summary().contains("zzz"));
        }
    }
}

pub mod dec_state_report {
    //! DEC presentation/terminal state reports + DECSACE.
    //!
    //! - DECRQPSR `CSI Ps $ w`: Ps 1 = cursor information,
    //!   Ps 2 = tab-stop report. Reply DECPSR
    //!   `DCS Ps $ w <hex pairs> ST`.
    //! - DECRQTSR `CSI Ps $ u`: Ps 0 = terminal state,
    //!   Ps 1 = colour table. Reply DECTSR
    //!   `DCS Ps $ u <hex pairs> ST`.
    //! - DECSACE `CSI Ps * x`: select attribute-change extent
    //!   — Ps 0/1 stream (from start to end, wrapping lines),
    //!   Ps 2 rectangle. This decides which cells a
    //!   DECCARA/DECRARA attribute change touches; getting it
    //!   wrong recolours half the screen.
    //!
    //! Honest limit: the DCS framing and hex-pair encoding
    //! are DEC's; the field layout inside the hex payload is
    //! this crate's documented model (version byte first),
    //! not a byte-for-byte VT420 layout — no program in this
    //! crate's audience restores VT420 state, but the
    //! request/reply contract and bounded hex codec are real.

    use super::{csi_parts, parse_dec_capped};

    /// Longest request sequence accepted.
    pub const MAX_SEQUENCE_BYTES: usize = 128;
    /// Longest DCS reply accepted, framing included.
    pub const MAX_REPLY_BYTES: usize = 16 * 1024;
    /// Tab stops retained in a snapshot.
    pub const MAX_TAB_STOPS: usize = 512;
    /// Palette entries in a colour-table snapshot.
    pub const MAX_PALETTE: usize = 256;
    /// Cells an extent plan will enumerate.
    pub const MAX_PLAN_CELLS: usize = 100_000;
    /// Largest grid dimension accepted by the planner.
    pub const MAX_GRID_DIM: u32 = 10_000;

    /// Which report a request asks for.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ReportKind {
        CursorInfo,
        TabStops,
        TerminalState,
        ColourTable,
    }

    /// One parsed request.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Request {
        Report(ReportKind),
        SetExtent(Extent),
    }

    /// DECSACE attribute-change extent.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Extent {
        Stream,
        Rectangle,
    }

    /// Parse a DECRQPSR / DECRQTSR / DECSACE request.
    pub fn parse_request(bytes: &[u8]) -> Option<Request> {
        let (inner, final_byte) = csi_parts(bytes, MAX_SEQUENCE_BYTES)?;
        let split = inner
            .iter()
            .position(|&b| (0x20..=0x2f).contains(&b))
            .unwrap_or(inner.len());
        let (params, intermediates) = inner.split_at(split);
        let ps = if params.is_empty() {
            0
        } else {
            parse_dec_capped(params, 65_535)? as u16
        };
        match (intermediates, final_byte, ps) {
            (b"$", b'w', 1) => Some(Request::Report(ReportKind::CursorInfo)),
            (b"$", b'w', 2) => Some(Request::Report(ReportKind::TabStops)),
            (b"$", b'u', 0) => Some(Request::Report(ReportKind::TerminalState)),
            (b"$", b'u', 1) => Some(Request::Report(ReportKind::ColourTable)),
            (b"*", b'x', 0 | 1) => Some(Request::SetExtent(Extent::Stream)),
            (b"*", b'x', 2) => Some(Request::SetExtent(Extent::Rectangle)),
            _ => None,
        }
    }

    /// Encode a report request.
    pub fn encode_request(kind: ReportKind) -> Vec<u8> {
        match kind {
            ReportKind::CursorInfo => b"\x1b[1$w".to_vec(),
            ReportKind::TabStops => b"\x1b[2$w".to_vec(),
            ReportKind::TerminalState => b"\x1b[0$u".to_vec(),
            ReportKind::ColourTable => b"\x1b[1$u".to_vec(),
        }
    }

    /// Cursor presentation state.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CursorSnapshot {
        /// 1-based row/column/page.
        pub row: u16,
        pub col: u16,
        pub page: u16,
        /// SGR attribute bits (crate mask, see xterm_stacks).
        pub attrs: u32,
        pub fg_index: u8,
        pub bg_index: u8,
        pub origin_mode: bool,
        pub autowrap: bool,
        pub pending_wrap: bool,
    }

    /// Terminal state summary.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TerminalSnapshot {
        pub rows: u16,
        pub cols: u16,
        pub scroll_top: u16,
        pub scroll_bottom: u16,
        pub left_margin: u16,
        pub right_margin: u16,
        pub insert_mode: bool,
        pub alternate_screen: bool,
        pub extent: Option<Extent>,
    }

    /// A decoded report payload.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Report {
        Cursor(CursorSnapshot),
        TabStops(Vec<u16>),
        Terminal(TerminalSnapshot),
        ColourTable(Vec<(u8, u8, u8, u8)>), // (index, r, g, b)
    }

    const LAYOUT_VERSION: u8 = 1;

    fn hex_encode(data: &[u8]) -> String {
        let mut out = String::with_capacity(data.len() * 2);
        for byte in data {
            out.push_str(&format!("{byte:02X}"));
        }
        out
    }

    /// Strict hex-pair decode: even length, hex digits only,
    /// output capped before allocation.
    pub fn hex_decode(text: &[u8], max_out: usize) -> Option<Vec<u8>> {
        if text.len() % 2 != 0 || text.len() / 2 > max_out {
            return None;
        }
        let nibble = |b: u8| -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            }
        };
        let mut out = Vec::with_capacity(text.len() / 2);
        for pair in text.chunks_exact(2) {
            out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
        }
        Some(out)
    }

    fn put_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_be_bytes());
    }
    fn get_u16(data: &[u8], at: &mut usize) -> Option<u16> {
        let bytes = data.get(*at..*at + 2)?;
        *at += 2;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// Encode a report as its DCS reply. `None` when a
    /// snapshot is forged out of bounds (too many tab stops
    /// or palette entries, duplicate palette indices).
    pub fn encode_reply(report: &Report) -> Option<Vec<u8>> {
        let (ps, final_byte, mut body) = match report {
            Report::Cursor(c) => {
                let mut body = vec![LAYOUT_VERSION];
                put_u16(&mut body, c.row);
                put_u16(&mut body, c.col);
                put_u16(&mut body, c.page);
                body.extend_from_slice(&c.attrs.to_be_bytes());
                body.push(c.fg_index);
                body.push(c.bg_index);
                body.push(
                    u8::from(c.origin_mode)
                        | (u8::from(c.autowrap) << 1)
                        | (u8::from(c.pending_wrap) << 2),
                );
                (1, b'w', body)
            }
            Report::TabStops(stops) => {
                if stops.len() > MAX_TAB_STOPS {
                    return None;
                }
                let mut body = vec![LAYOUT_VERSION];
                put_u16(&mut body, stops.len() as u16);
                for stop in stops {
                    put_u16(&mut body, *stop);
                }
                (2, b'w', body)
            }
            Report::Terminal(t) => {
                let mut body = vec![LAYOUT_VERSION];
                for value in [
                    t.rows,
                    t.cols,
                    t.scroll_top,
                    t.scroll_bottom,
                    t.left_margin,
                    t.right_margin,
                ] {
                    put_u16(&mut body, value);
                }
                body.push(
                    u8::from(t.insert_mode)
                        | (u8::from(t.alternate_screen) << 1)
                        | (match t.extent {
                            None => 0,
                            Some(Extent::Stream) => 1 << 2,
                            Some(Extent::Rectangle) => 2 << 2,
                        }),
                );
                (0, b'u', body)
            }
            Report::ColourTable(entries) => {
                if entries.len() > MAX_PALETTE {
                    return None;
                }
                let mut seen = [false; 256];
                let mut body = vec![LAYOUT_VERSION];
                put_u16(&mut body, entries.len() as u16);
                for (index, r, g, b) in entries {
                    if seen[*index as usize] {
                        return None;
                    }
                    seen[*index as usize] = true;
                    body.extend_from_slice(&[*index, *r, *g, *b]);
                }
                (1, b'u', body)
            }
        };
        // Trailing checksum byte: XOR of the body, so a
        // truncated or garbled reply is detected, not applied.
        let checksum = body.iter().fold(0u8, |acc, b| acc ^ b);
        body.push(checksum);
        let wire = format!(
            "\x1bP{ps}${}{}\x1b\\",
            final_byte as char,
            hex_encode(&body)
        );
        if wire.len() > MAX_REPLY_BYTES {
            return None;
        }
        Some(wire.into_bytes())
    }

    /// Parse a DCS state-report reply. Strict: framing, Ps,
    /// hex pairs, layout version, exact field lengths and
    /// checksum must all agree.
    pub fn parse_reply(bytes: &[u8]) -> Option<Report> {
        if bytes.len() > MAX_REPLY_BYTES || bytes.len() < 8 {
            return None;
        }
        if bytes[0] != 0x1b || bytes[1] != b'P' {
            return None;
        }
        let body = bytes.strip_suffix(&[0x1b, b'\\'])?;
        // DCS Ps $ final <hex>
        let rest = &body[2..];
        if rest.len() < 4 || rest[1] != b'$' {
            return None;
        }
        let ps = rest[0];
        let final_byte = rest[2];
        let data = hex_decode(&rest[3..], MAX_REPLY_BYTES / 2)?;
        if data.len() < 2 || data[0] != LAYOUT_VERSION {
            return None;
        }
        let (payload, checksum) = data.split_at(data.len() - 1);
        if payload.iter().fold(0u8, |acc, b| acc ^ b) != checksum[0] {
            return None;
        }
        let mut at = 1usize;
        match (ps, final_byte) {
            (b'1', b'w') => {
                let row = get_u16(payload, &mut at)?;
                let col = get_u16(payload, &mut at)?;
                let page = get_u16(payload, &mut at)?;
                let attrs_bytes = payload.get(at..at + 4)?;
                let attrs = u32::from_be_bytes([
                    attrs_bytes[0],
                    attrs_bytes[1],
                    attrs_bytes[2],
                    attrs_bytes[3],
                ]);
                at += 4;
                let fg_index = *payload.get(at)?;
                let bg_index = *payload.get(at + 1)?;
                let flags = *payload.get(at + 2)?;
                if at + 3 != payload.len() || flags & !0b111 != 0 {
                    return None;
                }
                Some(Report::Cursor(CursorSnapshot {
                    row,
                    col,
                    page,
                    attrs,
                    fg_index,
                    bg_index,
                    origin_mode: flags & 1 != 0,
                    autowrap: flags & 2 != 0,
                    pending_wrap: flags & 4 != 0,
                }))
            }
            (b'2', b'w') => {
                let count = usize::from(get_u16(payload, &mut at)?);
                if count > MAX_TAB_STOPS || payload.len() != at + count * 2 {
                    return None;
                }
                let mut stops = Vec::with_capacity(count);
                let mut previous = 0u16;
                for _ in 0..count {
                    let stop = get_u16(payload, &mut at)?;
                    if stop <= previous {
                        return None; // strictly increasing
                    }
                    previous = stop;
                    stops.push(stop);
                }
                Some(Report::TabStops(stops))
            }
            (b'0', b'u') => {
                let rows = get_u16(payload, &mut at)?;
                let cols = get_u16(payload, &mut at)?;
                let scroll_top = get_u16(payload, &mut at)?;
                let scroll_bottom = get_u16(payload, &mut at)?;
                let left_margin = get_u16(payload, &mut at)?;
                let right_margin = get_u16(payload, &mut at)?;
                let flags = *payload.get(at)?;
                if at + 1 != payload.len() || flags & !0b1111 != 0 {
                    return None;
                }
                let extent = match (flags >> 2) & 0b11 {
                    0 => None,
                    1 => Some(Extent::Stream),
                    2 => Some(Extent::Rectangle),
                    _ => return None,
                };
                Some(Report::Terminal(TerminalSnapshot {
                    rows,
                    cols,
                    scroll_top,
                    scroll_bottom,
                    left_margin,
                    right_margin,
                    insert_mode: flags & 1 != 0,
                    alternate_screen: flags & 2 != 0,
                    extent,
                }))
            }
            (b'1', b'u') => {
                let count = usize::from(get_u16(payload, &mut at)?);
                if count > MAX_PALETTE || payload.len() != at + count * 4 {
                    return None;
                }
                let mut entries = Vec::with_capacity(count);
                let mut seen = [false; 256];
                for _ in 0..count {
                    let entry = payload.get(at..at + 4)?;
                    at += 4;
                    if seen[entry[0] as usize] {
                        return None;
                    }
                    seen[entry[0] as usize] = true;
                    entries.push((entry[0], entry[1], entry[2], entry[3]));
                }
                Some(Report::ColourTable(entries))
            }
            _ => None,
        }
    }

    /// Cells an attribute change touches under `extent`, for
    /// the inclusive 1-based rectangle (top,left)..=(bottom,
    /// right) on a `rows`×`cols` grid. Stream extent wraps
    /// line by line from (top,left) to (bottom,right);
    /// rectangle touches only the box. Coordinates are
    /// clipped to the grid; enumeration is capped and the
    /// cap is reported, never silently truncated.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ExtentPlan {
        pub cells: Vec<(u32, u32)>,
        /// True when the full extent exceeds MAX_PLAN_CELLS.
        pub truncated: bool,
        /// Total cells in the extent (before capping).
        pub total: u64,
    }

    pub fn plan_extent(
        extent: Extent,
        top: u32,
        left: u32,
        bottom: u32,
        right: u32,
        rows: u32,
        cols: u32,
    ) -> Option<ExtentPlan> {
        if rows == 0 || cols == 0 || rows > MAX_GRID_DIM || cols > MAX_GRID_DIM {
            return None;
        }
        let top = top.clamp(1, rows);
        let bottom = bottom.clamp(1, rows);
        let left = left.clamp(1, cols);
        let right = right.clamp(1, cols);
        if bottom < top {
            return Some(ExtentPlan {
                cells: Vec::new(),
                truncated: false,
                total: 0,
            });
        }
        let total: u64 = match extent {
            Extent::Rectangle => {
                if right < left {
                    0
                } else {
                    u64::from(bottom - top + 1) * u64::from(right - left + 1)
                }
            }
            Extent::Stream => {
                if top == bottom {
                    if right < left {
                        0
                    } else {
                        u64::from(right - left + 1)
                    }
                } else {
                    u64::from(cols - left + 1)
                        + u64::from(bottom - top - 1) * u64::from(cols)
                        + u64::from(right)
                }
            }
        };
        let mut cells =
            Vec::with_capacity(usize::try_from(total.min(MAX_PLAN_CELLS as u64)).unwrap_or(0));
        match extent {
            Extent::Rectangle => {
                for row in top..=bottom {
                    for col in left..=right {
                        if cells.len() >= MAX_PLAN_CELLS {
                            break;
                        }
                        cells.push((row, col));
                    }
                }
            }
            Extent::Stream => {
                let mut row = top;
                let mut col = left;
                loop {
                    if cells.len() >= MAX_PLAN_CELLS {
                        break;
                    }
                    if top == bottom && right < left {
                        break;
                    }
                    cells.push((row, col));
                    if row == bottom && col == right {
                        break;
                    }
                    col += 1;
                    if col > cols {
                        col = 1;
                        row += 1;
                        if row > bottom {
                            break;
                        }
                    }
                }
            }
        }
        Some(ExtentPlan {
            truncated: total > cells.len() as u64,
            cells,
            total,
        })
    }

    /// Counts/shape only.
    pub fn summary(report: &Report) -> String {
        match report {
            Report::Cursor(c) => {
                format!("dec report: cursor {}x{} page {}", c.row, c.col, c.page)
            }
            Report::TabStops(stops) => {
                format!("dec report: {} tab stops", stops.len())
            }
            Report::Terminal(t) => {
                format!("dec report: terminal {}x{}", t.rows, t.cols)
            }
            Report::ColourTable(entries) => {
                format!("dec report: {} palette entries", entries.len())
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_requests() {
            assert_eq!(
                parse_request(b"\x1b[1$w"),
                Some(Request::Report(ReportKind::CursorInfo))
            );
            assert_eq!(
                parse_request(b"\x1b[2$w"),
                Some(Request::Report(ReportKind::TabStops))
            );
            assert_eq!(
                parse_request(b"\x1b[$u"),
                Some(Request::Report(ReportKind::TerminalState))
            );
            assert_eq!(
                parse_request(b"\x1b[1$u"),
                Some(Request::Report(ReportKind::ColourTable))
            );
            assert_eq!(
                parse_request(b"\x1b[2*x"),
                Some(Request::SetExtent(Extent::Rectangle))
            );
            assert_eq!(
                parse_request(b"\x1b[0*x"),
                Some(Request::SetExtent(Extent::Stream))
            );
            for bad in [
                &b"\x1b[3$w"[..],
                b"\x1b[2$u",
                b"\x1b[3*x",
                b"\x1b[?1$w",
                b"\x1b[1;2$w",
                b"\x1b[99999$w",
                b"\x1b[1$w ",
                b"",
            ] {
                assert_eq!(parse_request(bad), None, "{bad:?}");
            }
            for kind in [
                ReportKind::CursorInfo,
                ReportKind::TabStops,
                ReportKind::TerminalState,
                ReportKind::ColourTable,
            ] {
                assert_eq!(
                    parse_request(&encode_request(kind)),
                    Some(Request::Report(kind))
                );
            }
        }

        #[test]
        fn reply_round_trips() {
            let reports = [
                Report::Cursor(CursorSnapshot {
                    row: 5,
                    col: 10,
                    page: 1,
                    attrs: 0b101,
                    fg_index: 2,
                    bg_index: 0,
                    origin_mode: true,
                    autowrap: true,
                    pending_wrap: false,
                }),
                Report::TabStops(vec![9, 17, 25, 33]),
                Report::Terminal(TerminalSnapshot {
                    rows: 24,
                    cols: 80,
                    scroll_top: 1,
                    scroll_bottom: 24,
                    left_margin: 1,
                    right_margin: 80,
                    insert_mode: false,
                    alternate_screen: true,
                    extent: Some(Extent::Rectangle),
                }),
                Report::ColourTable(vec![(0, 0, 0, 0), (1, 205, 0, 0)]),
            ];
            for report in reports {
                let wire = encode_reply(&report).unwrap();
                assert!(wire.starts_with(b"\x1bP"));
                assert_eq!(parse_reply(&wire), Some(report));
            }
        }

        #[test]
        fn reply_hostile_refused() {
            let good = encode_reply(&Report::TabStops(vec![9, 17])).unwrap();
            // Flip a hex digit: checksum must catch it.
            let mut garbled = good.clone();
            let pos = garbled.len() - 4;
            garbled[pos] = if garbled[pos] == b'0' { b'1' } else { b'0' };
            assert_eq!(parse_reply(&garbled), None);
            for bad in [
                &b"\x1bP1$wZZ\x1b\\"[..], // non-hex
                b"\x1bP1$wABC\x1b\\",     // odd hex length
                b"\x1bP9$w0102\x1b\\",    // unknown Ps
                b"\x1bP1$x0102\x1b\\",    // unknown final
                b"\x1bP1$w0102",          // no ST
                b"\x1b]1$w0102\x07",      // OSC, not DCS
                b"",
            ] {
                assert_eq!(parse_reply(bad), None, "{bad:?}");
            }
            // Forged snapshots refuse to encode.
            assert_eq!(
                encode_reply(&Report::TabStops(vec![1; MAX_TAB_STOPS + 1])),
                None
            );
            assert_eq!(
                encode_reply(&Report::ColourTable(vec![(1, 0, 0, 0), (1, 9, 9, 9)])),
                None
            );
        }

        #[test]
        fn extent_plans() {
            let rect = plan_extent(Extent::Rectangle, 2, 3, 3, 5, 24, 80).unwrap();
            assert_eq!(rect.total, 6);
            assert_eq!(rect.cells.len(), 6);
            assert_eq!(rect.cells[0], (2, 3));
            assert_eq!(rect.cells[5], (3, 5));

            let stream = plan_extent(Extent::Stream, 2, 78, 3, 2, 24, 80).unwrap();
            assert_eq!(
                stream.cells,
                vec![(2, 78), (2, 79), (2, 80), (3, 1), (3, 2)]
            );

            // Clipping and degenerate cases.
            let clipped = plan_extent(Extent::Rectangle, 0, 0, 999, 999, 2, 2).unwrap();
            assert_eq!(clipped.total, 4);
            assert_eq!(
                plan_extent(Extent::Rectangle, 3, 1, 2, 5, 24, 80)
                    .unwrap()
                    .total,
                0
            );
            assert_eq!(plan_extent(Extent::Stream, 1, 1, 1, 1, 0, 80), None);
            assert_eq!(plan_extent(Extent::Stream, 1, 1, 1, 1, 99_999, 80), None);
            // Cap is reported, not silent.
            let big = plan_extent(Extent::Rectangle, 1, 1, 1000, 1000, 1000, 1000).unwrap();
            assert_eq!(big.total, 1_000_000);
            assert_eq!(big.cells.len(), MAX_PLAN_CELLS);
            assert!(big.truncated);
        }

        #[test]
        fn hex_codec() {
            assert_eq!(hex_decode(b"00FF10", 10), Some(vec![0, 255, 16]));
            assert_eq!(hex_decode(b"0", 10), None);
            assert_eq!(hex_decode(b"GG", 10), None);
            assert_eq!(hex_decode(b"AABB", 1), None);
        }
    }
}

pub mod cvd_audit {
    //! Colour-vision-deficiency simulation + palette audit.
    //!
    //! `color_scheme.rs` validates WCAG contrast, which is a
    //! luminance question. Whether the red error and the green
    //! success are *distinguishable* is a different question,
    //! and for protan/deutan vision the answer for a typical
    //! ANSI palette is often no. This module simulates the
    //! deficiency (Machado-style matrices, graded by severity),
    //! measures pairwise colour distance in CIELAB under each
    //! simulation, flags confusable pairs by index, re-checks
    //! contrast after simulation, and offers daltonisation
    //! (error redistribution) as a repair.
    //!
    //! Matrices are the widely used Machado et al. (2009)
    //! severity-1.0 approximations applied in sRGB space;
    //! intermediate severities interpolate toward identity.
    //! That is an audit model, not a clinical one.

    /// Colours in one audited palette.
    pub const MAX_PALETTE: usize = 64;
    /// Default confusability threshold: CIE76 ΔE below this
    /// reads as "same colour" at terminal text sizes.
    pub const DEFAULT_CONFUSABLE_DELTA_E: f32 = 12.0;

    /// An sRGB colour.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct Rgb {
        pub r: u8,
        pub g: u8,
        pub b: u8,
    }

    impl Rgb {
        pub const fn new(r: u8, g: u8, b: u8) -> Self {
            Self { r, g, b }
        }

        /// Parse `#rgb` or `#rrggbb` (the `#` optional).
        pub fn parse_hex(text: &str) -> Option<Self> {
            let hex = text.strip_prefix('#').unwrap_or(text);
            let nibble = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            let bytes = hex.as_bytes();
            match bytes.len() {
                3 => Some(Self::new(
                    nibble(bytes[0])? * 17,
                    nibble(bytes[1])? * 17,
                    nibble(bytes[2])? * 17,
                )),
                6 => Some(Self::new(
                    nibble(bytes[0])? * 16 + nibble(bytes[1])?,
                    nibble(bytes[2])? * 16 + nibble(bytes[3])?,
                    nibble(bytes[4])? * 16 + nibble(bytes[5])?,
                )),
                _ => None,
            }
        }

        pub fn to_hex(self) -> String {
            format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        }

        /// WCAG relative luminance.
        pub fn luminance(self) -> f32 {
            let linear = |c: u8| {
                let v = f32::from(c) / 255.0;
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
        }

        /// WCAG contrast ratio against `other` (1.0..=21.0).
        pub fn contrast(self, other: Rgb) -> f32 {
            let (a, b) = (self.luminance(), other.luminance());
            let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
            (hi + 0.05) / (lo + 0.05)
        }

        /// CIELAB (D65) coordinates.
        pub fn to_lab(self) -> (f32, f32, f32) {
            let linear = |c: u8| {
                let v = f32::from(c) / 255.0;
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            let (r, g, b) = (linear(self.r), linear(self.g), linear(self.b));
            // sRGB -> XYZ (D65), normalised by white point.
            let x = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047;
            let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
            let z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883;
            let f = |t: f32| {
                if t > 0.008856 {
                    t.cbrt()
                } else {
                    7.787 * t + 16.0 / 116.0
                }
            };
            let (fx, fy, fz) = (f(x), f(y), f(z));
            (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))
        }

        /// CIE76 ΔE distance.
        pub fn delta_e(self, other: Rgb) -> f32 {
            let (l1, a1, b1) = self.to_lab();
            let (l2, a2, b2) = other.to_lab();
            ((l1 - l2).powi(2) + (a1 - a2).powi(2) + (b1 - b2).powi(2)).sqrt()
        }
    }

    /// A colour-vision deficiency class.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Deficiency {
        Protan,
        Deutan,
        Tritan,
        Achroma,
    }

    impl Deficiency {
        pub const ALL: [Deficiency; 4] = [
            Deficiency::Protan,
            Deficiency::Deutan,
            Deficiency::Tritan,
            Deficiency::Achroma,
        ];

        pub fn name(self) -> &'static str {
            match self {
                Self::Protan => "protan",
                Self::Deutan => "deutan",
                Self::Tritan => "tritan",
                Self::Achroma => "achroma",
            }
        }

        /// Severity-1.0 simulation matrix (row-major, sRGB).
        fn matrix(self) -> [[f32; 3]; 3] {
            match self {
                Self::Protan => [
                    [0.567, 0.433, 0.0],
                    [0.558, 0.442, 0.0],
                    [0.0, 0.242, 0.758],
                ],
                Self::Deutan => [[0.625, 0.375, 0.0], [0.7, 0.3, 0.0], [0.0, 0.3, 0.7]],
                Self::Tritan => [[0.95, 0.05, 0.0], [0.0, 0.433, 0.567], [0.0, 0.475, 0.525]],
                Self::Achroma => [
                    [0.299, 0.587, 0.114],
                    [0.299, 0.587, 0.114],
                    [0.299, 0.587, 0.114],
                ],
            }
        }
    }

    /// Simulate `colour` under `deficiency` at `severity_milli`
    /// (0 = identity, 1000 = full). Out-of-range severities
    /// are refused by clamping the *parameter* into the
    /// documented domain only via `min` — callers passing
    /// more than 1000 get full severity, never extrapolation.
    pub fn simulate(colour: Rgb, deficiency: Deficiency, severity_milli: u16) -> Rgb {
        let t = f32::from(severity_milli.min(1000)) / 1000.0;
        let m = deficiency.matrix();
        let input = [
            f32::from(colour.r),
            f32::from(colour.g),
            f32::from(colour.b),
        ];
        let mut out = [0u8; 3];
        for row in 0..3 {
            let simulated = m[row][0] * input[0] + m[row][1] * input[1] + m[row][2] * input[2];
            let mixed = input[row] + (simulated - input[row]) * t;
            out[row] = mixed.round().clamp(0.0, 255.0) as u8;
        }
        Rgb::new(out[0], out[1], out[2])
    }

    /// Daltonise: shift the part of the colour the deficiency
    /// removes into channels that survive it. Standard error-
    /// redistribution matrix; result is clamped to gamut.
    pub fn daltonise(colour: Rgb, deficiency: Deficiency) -> Rgb {
        let simulated = simulate(colour, deficiency, 1000);
        // Error the deficiency introduces; adding the
        // redistributed error back is what separates the
        // colours again under simulation.
        let err = [
            f32::from(simulated.r) - f32::from(colour.r),
            f32::from(simulated.g) - f32::from(colour.g),
            f32::from(simulated.b) - f32::from(colour.b),
        ];
        // Redistribute: red error -> green/blue, green error
        // -> blue, blue error stays (for protan/deutan; the
        // same matrix is a reasonable default for tritan).
        let corrected = [
            f32::from(colour.r),
            f32::from(colour.g) + 0.7 * err[0] + err[1],
            f32::from(colour.b) + 0.7 * err[0] + err[2],
        ];
        Rgb::new(
            corrected[0].round().clamp(0.0, 255.0) as u8,
            corrected[1].round().clamp(0.0, 255.0) as u8,
            corrected[2].round().clamp(0.0, 255.0) as u8,
        )
    }

    /// One confusable pair, by palette index.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct ConfusablePair {
        pub first: usize,
        pub second: usize,
        pub delta_e: f32,
    }

    /// Audit result for one deficiency.
    #[derive(Clone, Debug)]
    pub struct DeficiencyAudit {
        pub deficiency: Deficiency,
        /// Smallest pairwise ΔE under simulation.
        pub min_delta_e: f32,
        pub confusable: Vec<ConfusablePair>,
        /// Palette indices whose contrast against the
        /// background drops below `min_contrast` after
        /// simulation (empty when no background given).
        pub low_contrast: Vec<usize>,
    }

    /// Audit a palette under every deficiency at full
    /// severity. `background`/`min_contrast` optionally add
    /// the post-simulation contrast check. Palettes over
    /// [`MAX_PALETTE`] are refused (`None`): the pairwise
    /// audit is quadratic and the cap is charged up front.
    pub fn audit_palette(
        palette: &[Rgb],
        background: Option<Rgb>,
        min_contrast: f32,
        confusable_delta_e: f32,
    ) -> Option<Vec<DeficiencyAudit>> {
        if palette.len() > MAX_PALETTE || !min_contrast.is_finite() || min_contrast < 1.0 {
            return None;
        }
        if !confusable_delta_e.is_finite() || confusable_delta_e < 0.0 {
            return None;
        }
        let mut audits = Vec::with_capacity(Deficiency::ALL.len());
        for deficiency in Deficiency::ALL {
            let simulated: Vec<Rgb> = palette
                .iter()
                .map(|&c| simulate(c, deficiency, 1000))
                .collect();
            let mut min_delta_e = f32::INFINITY;
            let mut confusable = Vec::new();
            for i in 0..simulated.len() {
                for j in (i + 1)..simulated.len() {
                    let d = simulated[i].delta_e(simulated[j]);
                    if d < min_delta_e {
                        min_delta_e = d;
                    }
                    if d < confusable_delta_e {
                        confusable.push(ConfusablePair {
                            first: i,
                            second: j,
                            delta_e: d,
                        });
                    }
                }
            }
            if simulated.len() < 2 {
                min_delta_e = 0.0;
            }
            let low_contrast = match background {
                Some(bg) => {
                    let sim_bg = simulate(bg, deficiency, 1000);
                    simulated
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| c.contrast(sim_bg) < min_contrast)
                        .map(|(i, _)| i)
                        .collect()
                }
                None => Vec::new(),
            };
            audits.push(DeficiencyAudit {
                deficiency,
                min_delta_e,
                confusable,
                low_contrast,
            });
        }
        Some(audits)
    }

    /// Parse a whitespace/comma separated hex palette.
    /// Bounded; one bad token refuses the whole palette.
    pub fn parse_palette(text: &str) -> Option<Vec<Rgb>> {
        if text.len() > 8192 {
            return None;
        }
        let mut out = Vec::new();
        for token in text.split(|c: char| c.is_whitespace() || c == ',') {
            if token.is_empty() {
                continue;
            }
            out.push(Rgb::parse_hex(token)?);
            if out.len() > MAX_PALETTE {
                return None;
            }
        }
        Some(out)
    }

    /// Counts/shape only: indices and distances, no colours.
    pub fn summary(audits: &[DeficiencyAudit]) -> String {
        let parts: Vec<String> = audits
            .iter()
            .map(|a| {
                format!(
                    "{}: min_delta_e={:.1} confusable={} low_contrast={}",
                    a.deficiency.name(),
                    a.min_delta_e,
                    a.confusable.len(),
                    a.low_contrast.len()
                )
            })
            .collect();
        format!("cvd audit: {}", parts.join("; "))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const RED: Rgb = Rgb::new(205, 0, 0);
        const GREEN: Rgb = Rgb::new(0, 205, 0);
        const BLUE: Rgb = Rgb::new(0, 0, 205);

        #[test]
        fn simulate_identity_and_full() {
            for deficiency in Deficiency::ALL {
                assert_eq!(simulate(RED, deficiency, 0), RED);
                // Over-range severity is full, not extrapolated.
                assert_eq!(
                    simulate(RED, deficiency, 5000),
                    simulate(RED, deficiency, 1000)
                );
            }
            // Grey is (near-)invariant under every deficiency.
            let grey = Rgb::new(128, 128, 128);
            for deficiency in Deficiency::ALL {
                let sim = simulate(grey, deficiency, 1000);
                assert!(sim.delta_e(grey) < 2.0, "{deficiency:?} {sim:?}");
            }
        }

        #[test]
        fn red_green_collapse_under_deutan() {
            let before = RED.delta_e(GREEN);
            let after = simulate(RED, Deficiency::Deutan, 1000).delta_e(simulate(
                GREEN,
                Deficiency::Deutan,
                1000,
            ));
            assert!(after < before, "before={before} after={after}");
            // Blue stays far from red under deutan.
            let blue_after = simulate(RED, Deficiency::Deutan, 1000).delta_e(simulate(
                BLUE,
                Deficiency::Deutan,
                1000,
            ));
            assert!(blue_after > after);
        }

        #[test]
        fn audit_flags_confusable_and_low_contrast() {
            // Two near-identical reds + a dark colour on black.
            let palette = vec![
                Rgb::new(200, 30, 30),
                Rgb::new(205, 35, 32),
                Rgb::new(20, 20, 20),
                Rgb::new(240, 240, 240),
            ];
            let audits = audit_palette(
                &palette,
                Some(Rgb::new(0, 0, 0)),
                4.5,
                DEFAULT_CONFUSABLE_DELTA_E,
            )
            .unwrap();
            assert_eq!(audits.len(), 4);
            for audit in &audits {
                assert!(
                    audit
                        .confusable
                        .iter()
                        .any(|p| p.first == 0 && p.second == 1),
                    "{:?}",
                    audit.deficiency
                );
                assert!(audit.low_contrast.contains(&2));
                assert!(!audit.low_contrast.contains(&3));
            }
            assert!(summary(&audits).contains("deutan"));
            // Refusals.
            assert!(audit_palette(&vec![RED; MAX_PALETTE + 1], None, 4.5, 12.0).is_none());
            assert!(audit_palette(&palette, None, f32::NAN, 12.0).is_none());
            assert!(audit_palette(&palette, None, 4.5, -1.0).is_none());
        }

        #[test]
        fn daltonise_increases_separation() {
            let fixed_red = daltonise(RED, Deficiency::Deutan);
            let fixed_green = daltonise(GREEN, Deficiency::Deutan);
            let before = simulate(RED, Deficiency::Deutan, 1000).delta_e(simulate(
                GREEN,
                Deficiency::Deutan,
                1000,
            ));
            let after = simulate(fixed_red, Deficiency::Deutan, 1000).delta_e(simulate(
                fixed_green,
                Deficiency::Deutan,
                1000,
            ));
            assert!(after >= before, "before={before} after={after}");
        }

        #[test]
        fn hex_and_palette_parsing() {
            assert_eq!(Rgb::parse_hex("#cd0000"), Some(RED));
            assert_eq!(Rgb::parse_hex("0f0"), Some(Rgb::new(0, 255, 0)));
            assert_eq!(Rgb::parse_hex("#xyz"), None);
            assert_eq!(Rgb::parse_hex("#12345"), None);
            assert_eq!(RED.to_hex(), "#cd0000");
            assert_eq!(parse_palette("#cd0000, #00cd00  #0000cd").unwrap().len(), 3);
            assert_eq!(parse_palette("#cd0000 nope"), None);
            assert_eq!(parse_palette(&"#000000 ".repeat(100)), None);
        }

        #[test]
        fn contrast_extremes() {
            let black = Rgb::new(0, 0, 0);
            let white = Rgb::new(255, 255, 255);
            assert!((black.contrast(white) - 21.0).abs() < 0.1);
            assert!((black.contrast(black) - 1.0).abs() < 0.001);
        }
    }
}

pub mod tmux_format {
    //! The tmux `#{…}` format language.
    //!
    //! Every tmux status line, `list-panes -F` and
    //! `display-message` is written in this language, and a
    //! terminal embedding tmux (or importing a user's tmux
    //! config) needs to evaluate it without spawning tmux.
    //! Supported, against a caller-supplied variable map:
    //!
    //! - `#{name}` variables and `#S #I #P #W #H #h #F #T`
    //!   shorthands; `##` is a literal `#`.
    //! - `#{?cond,then,else}` conditionals (truthy = non-empty
    //!   and not `0`), `#{!:expr}` negation.
    //! - `#{==:a,b}` `!=` `<` `>` `<=` `>=`, `#{&&:a,b}`,
    //!   `#{||:a,b}`.
    //! - `#{e|+|:a,b}` integer arithmetic (`+ - * / %`,
    //!   checked; division by zero yields empty, counted).
    //! - `#{n:name}` length, `#{=N:name}` / `#{=-N:name}`
    //!   truncation, `#{s/pat/repl/:name}` literal
    //!   substitution, `#{q:name}` shell quoting,
    //!   `#{b:path}` basename, `#{d:path}` dirname,
    //!   `#{l:literal}`, `#{E:name}` re-expand a value.
    //!
    //! `#(command)` is **refused, never executed**: it is
    //! counted and expands to empty. A format string from a
    //! config file or a pane title must not become a shell.
    //! Nesting depth, input and output are capped; unknown
    //! variables expand to empty (as tmux does) and are
    //! counted.

    use std::collections::BTreeMap;

    /// Longest format string accepted.
    pub const MAX_FORMAT_BYTES: usize = 16 * 1024;
    /// Longest expansion produced.
    pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
    /// Nesting depth of `#{…}` / `E:` re-expansion.
    pub const MAX_DEPTH: usize = 16;
    /// Longest variable value used.
    pub const MAX_VALUE_BYTES: usize = 8 * 1024;
    /// Variables consulted per expansion.
    pub const MAX_VARIABLES: usize = 512;

    /// Why an expansion was refused outright.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FormatError {
        TooLarge,
        Unterminated,
        TooDeep,
        OutputTooLarge,
    }

    /// Expansion accounting; counts only, never values.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Stats {
        pub variables: u64,
        pub unknown_variables: u64,
        pub conditionals: u64,
        pub comparisons: u64,
        pub arithmetic: u64,
        pub substitutions: u64,
        pub refused_commands: u64,
        pub arithmetic_errors: u64,
    }

    /// A completed expansion.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Expansion {
        pub text: String,
        pub stats: Stats,
    }

    impl Expansion {
        pub fn summary(&self) -> String {
            format!(
                "tmux format: out={} vars={} unknown={} cond={} cmp={} arith={} subst={} refused_cmds={} arith_err={}",
                self.text.len(),
                self.stats.variables,
                self.stats.unknown_variables,
                self.stats.conditionals,
                self.stats.comparisons,
                self.stats.arithmetic,
                self.stats.substitutions,
                self.stats.refused_commands,
                self.stats.arithmetic_errors
            )
        }
    }

    fn truthy(value: &str) -> bool {
        !value.is_empty() && value != "0"
    }

    fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'@')
    }

    struct Evaluator<'a> {
        vars: &'a BTreeMap<String, String>,
        stats: Stats,
    }

    impl Evaluator<'_> {
        fn lookup(&mut self, name: &str) -> String {
            self.stats.variables = self.stats.variables.saturating_add(1);
            if self.stats.variables > MAX_VARIABLES as u64 {
                return String::new();
            }
            match self.vars.get(name) {
                Some(value) if value.len() <= MAX_VALUE_BYTES => value.clone(),
                Some(_) => {
                    self.stats.unknown_variables = self.stats.unknown_variables.saturating_add(1);
                    String::new()
                }
                None => {
                    self.stats.unknown_variables = self.stats.unknown_variables.saturating_add(1);
                    String::new()
                }
            }
        }

        /// Expand a format string at nesting `depth`.
        fn expand(&mut self, input: &str, depth: usize) -> Result<String, FormatError> {
            if depth > MAX_DEPTH {
                return Err(FormatError::TooDeep);
            }
            let mut out = String::new();
            let bytes = input.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if out.len() > MAX_OUTPUT_BYTES {
                    return Err(FormatError::OutputTooLarge);
                }
                if bytes[i] != b'#' {
                    // Copy one UTF-8 char.
                    let ch_len = utf8_len(bytes[i]);
                    let end = (i + ch_len).min(bytes.len());
                    out.push_str(&input[i..end]);
                    i = end;
                    continue;
                }
                match bytes.get(i + 1) {
                    Some(b'#') => {
                        out.push('#');
                        i += 2;
                    }
                    Some(b'{') => {
                        let (inner, consumed) =
                            extract_braced(&input[i + 2..]).ok_or(FormatError::Unterminated)?;
                        let value = self.eval_braced(inner, depth + 1)?;
                        out.push_str(&value);
                        i += 2 + consumed;
                    }
                    Some(b'(') => {
                        // #(command): refuse, never execute.
                        let consumed =
                            skip_parenthesised(&input[i + 2..]).ok_or(FormatError::Unterminated)?;
                        self.stats.refused_commands = self.stats.refused_commands.saturating_add(1);
                        i += 2 + consumed;
                    }
                    Some(&c) if c.is_ascii_alphabetic() => {
                        let name = shorthand_name(c);
                        match name {
                            Some(name) => out.push_str(&self.lookup(name)),
                            None => {
                                out.push('#');
                                out.push(c as char);
                            }
                        }
                        i += 2;
                    }
                    _ => {
                        out.push('#');
                        i += 1;
                    }
                }
            }
            if out.len() > MAX_OUTPUT_BYTES {
                return Err(FormatError::OutputTooLarge);
            }
            Ok(out)
        }

        /// Value of an argument that may be a bare variable
        /// name, a nested format, or a literal.
        fn argument(&mut self, arg: &str, depth: usize) -> Result<String, FormatError> {
            if arg.contains("#{") || arg.contains("#(") {
                self.expand(arg, depth)
            } else if valid_name(arg) && self.vars.contains_key(arg) {
                Ok(self.lookup(arg))
            } else {
                Ok(arg.to_string())
            }
        }

        fn eval_braced(&mut self, inner: &str, depth: usize) -> Result<String, FormatError> {
            if depth > MAX_DEPTH {
                return Err(FormatError::TooDeep);
            }
            // Conditional: #{?cond,then[,else]}
            if let Some(rest) = inner.strip_prefix('?') {
                self.stats.conditionals = self.stats.conditionals.saturating_add(1);
                let parts = split_top_level(rest);
                if parts.len() < 2 || parts.len() > 3 {
                    return Ok(String::new());
                }
                let cond = self.argument(parts[0], depth)?;
                let branch = if truthy(&cond) {
                    parts[1]
                } else {
                    parts.get(2).copied().unwrap_or("")
                };
                return self.expand(branch, depth);
            }
            // Negation: #{!:expr}
            if let Some(rest) = inner.strip_prefix("!:") {
                let value = self.argument(rest, depth)?;
                return Ok(if truthy(&value) { "0" } else { "1" }.to_string());
            }
            // Comparisons and logic: #{==:a,b} etc.
            for op in ["==", "!=", "<=", ">=", "&&", "||", "<", ">"] {
                if let Some(rest) = inner.strip_prefix(op).and_then(|r| r.strip_prefix(':')) {
                    self.stats.comparisons = self.stats.comparisons.saturating_add(1);
                    let parts = split_top_level(rest);
                    if parts.len() != 2 {
                        return Ok(String::new());
                    }
                    let a = self.argument(parts[0], depth)?;
                    let b = self.argument(parts[1], depth)?;
                    let result = compare(op, &a, &b);
                    return Ok(if result { "1" } else { "0" }.to_string());
                }
            }
            // Arithmetic: #{e|+|:a,b}
            if let Some(rest) = inner.strip_prefix("e|") {
                self.stats.arithmetic = self.stats.arithmetic.saturating_add(1);
                let Some((op, operands)) = rest.split_once("|:") else {
                    return Ok(String::new());
                };
                let parts = split_top_level(operands);
                if parts.len() != 2 || op.len() != 1 {
                    return Ok(String::new());
                }
                let a = self.argument(parts[0], depth)?;
                let b = self.argument(parts[1], depth)?;
                let (Ok(a), Ok(b)) = (a.trim().parse::<i64>(), b.trim().parse::<i64>()) else {
                    self.stats.arithmetic_errors = self.stats.arithmetic_errors.saturating_add(1);
                    return Ok(String::new());
                };
                let result = match op {
                    "+" => a.checked_add(b),
                    "-" => a.checked_sub(b),
                    "*" => a.checked_mul(b),
                    "/" => {
                        if b == 0 {
                            None
                        } else {
                            a.checked_div(b)
                        }
                    }
                    "%" => {
                        if b == 0 {
                            None
                        } else {
                            a.checked_rem(b)
                        }
                    }
                    _ => None,
                };
                return Ok(match result {
                    Some(value) => value.to_string(),
                    None => {
                        self.stats.arithmetic_errors =
                            self.stats.arithmetic_errors.saturating_add(1);
                        String::new()
                    }
                });
            }
            // Substitution: #{s/pat/repl/:arg} (any delimiter).
            if inner.len() > 2 && inner.starts_with('s') {
                if let Some(value) = self.eval_substitution(inner, depth)? {
                    return Ok(value);
                }
            }
            // Single-letter modifiers: n: q: b: d: l: E:
            if inner.len() > 2 && inner.as_bytes()[1] == b':' {
                let modifier = inner.as_bytes()[0];
                let arg = &inner[2..];
                match modifier {
                    b'n' => {
                        let value = self.argument(arg, depth)?;
                        return Ok(value.chars().count().to_string());
                    }
                    b'q' => {
                        let value = self.argument(arg, depth)?;
                        return Ok(shell_quote(&value));
                    }
                    b'b' => {
                        let value = self.argument(arg, depth)?;
                        return Ok(basename(&value).to_string());
                    }
                    b'd' => {
                        let value = self.argument(arg, depth)?;
                        return Ok(dirname(&value).to_string());
                    }
                    b'l' => return Ok(arg.to_string()),
                    b'E' => {
                        let value = self.argument(arg, depth)?;
                        if value.len() > MAX_FORMAT_BYTES {
                            return Err(FormatError::TooLarge);
                        }
                        return self.expand(&value, depth + 1);
                    }
                    _ => {}
                }
            }
            // Truncation: #{=N:arg} / #{=-N:arg}
            if let Some(rest) = inner.strip_prefix('=') {
                if let Some((width, arg)) = rest.split_once(':') {
                    if let Ok(width) = width.parse::<i64>() {
                        if width.unsigned_abs() <= 10_000 {
                            let value = self.argument(arg, depth)?;
                            return Ok(truncate(&value, width));
                        }
                    }
                }
                return Ok(String::new());
            }
            // Plain variable.
            if valid_name(inner) {
                return Ok(self.lookup(inner));
            }
            // Unknown construct: empty, counted as unknown.
            self.stats.unknown_variables = self.stats.unknown_variables.saturating_add(1);
            Ok(String::new())
        }

        fn eval_substitution(
            &mut self,
            inner: &str,
            depth: usize,
        ) -> Result<Option<String>, FormatError> {
            let bytes = inner.as_bytes();
            // The delimiter must be one ASCII byte: taking a
            // UTF-8 lead byte as a char and slicing inner[2..]
            // panics inside a multibyte character.
            if !bytes[1].is_ascii() {
                return Ok(None);
            }
            let delimiter = bytes[1] as char;
            if delimiter.is_ascii_alphanumeric() || delimiter == ':' {
                return Ok(None);
            }
            // s<delim>pat<delim>repl<delim>:arg
            let rest = &inner[2..];
            let mut fields = rest.splitn(3, delimiter);
            let (Some(pattern), Some(replacement), Some(tail)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Ok(None);
            };
            let Some(arg) = tail.strip_prefix(':') else {
                return Ok(None);
            };
            if pattern.is_empty() || pattern.len() > 1024 || replacement.len() > 1024 {
                return Ok(Some(String::new()));
            }
            self.stats.substitutions = self.stats.substitutions.saturating_add(1);
            let value = self.argument(arg, depth)?;
            let replaced = value.replace(pattern, replacement);
            if replaced.len() > MAX_OUTPUT_BYTES {
                return Err(FormatError::OutputTooLarge);
            }
            Ok(Some(replaced))
        }
    }

    fn utf8_len(first: u8) -> usize {
        if first < 0x80 {
            1
        } else if first >> 5 == 0b110 {
            2
        } else if first >> 4 == 0b1110 {
            3
        } else if first >> 3 == 0b11110 {
            4
        } else {
            1
        }
    }

    fn shorthand_name(c: u8) -> Option<&'static str> {
        Some(match c {
            b'S' => "session_name",
            b'I' => "window_index",
            b'P' => "pane_index",
            b'W' => "window_name",
            b'H' => "host",
            b'h' => "host_short",
            b'F' => "window_flags",
            b'T' => "pane_title",
            _ => return None,
        })
    }

    /// Extract a `#{…}` body: returns (inner, bytes consumed
    /// including the closing brace). Nested `#{` increments
    /// depth; a bare `}` at depth 0 closes.
    fn extract_braced(input: &str) -> Option<(&str, usize)> {
        let bytes = input.as_bytes();
        let mut depth = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'#' && bytes.get(i + 1) == Some(&b'{') {
                depth += 1;
                if depth > MAX_DEPTH {
                    return None;
                }
                i += 2;
            } else if bytes[i] == b'}' {
                if depth == 0 {
                    return Some((&input[..i], i + 1));
                }
                depth -= 1;
                i += 1;
            } else {
                i += 1;
            }
        }
        None
    }

    fn skip_parenthesised(input: &str) -> Option<usize> {
        let bytes = input.as_bytes();
        let mut depth = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => depth += 1,
                b')' => {
                    if depth == 0 {
                        return Some(i + 1);
                    }
                    depth -= 1;
                }
                _ => {}
            }
            if depth > MAX_DEPTH {
                return None;
            }
            i += 1;
        }
        None
    }

    /// Split on commas that are not inside a nested `#{…}`.
    fn split_top_level(input: &str) -> Vec<&str> {
        let bytes = input.as_bytes();
        let mut parts = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'#' && bytes.get(i + 1) == Some(&b'{') {
                depth += 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'}' && depth > 0 {
                depth -= 1;
            } else if bytes[i] == b',' && depth == 0 {
                parts.push(&input[start..i]);
                start = i + 1;
                if parts.len() > 8 {
                    break;
                }
            }
            i += 1;
        }
        parts.push(&input[start..]);
        parts
    }

    fn compare(op: &str, a: &str, b: &str) -> bool {
        match op {
            "&&" => truthy(a) && truthy(b),
            "||" => truthy(a) || truthy(b),
            _ => {
                let numeric = match (a.trim().parse::<i64>(), b.trim().parse::<i64>()) {
                    (Ok(x), Ok(y)) => Some((x, y)),
                    _ => None,
                };
                match (op, numeric) {
                    ("==", Some((x, y))) => x == y,
                    ("!=", Some((x, y))) => x != y,
                    ("<", Some((x, y))) => x < y,
                    (">", Some((x, y))) => x > y,
                    ("<=", Some((x, y))) => x <= y,
                    (">=", Some((x, y))) => x >= y,
                    ("==", None) => a == b,
                    ("!=", None) => a != b,
                    ("<", None) => a < b,
                    (">", None) => a > b,
                    ("<=", None) => a <= b,
                    (">=", None) => a >= b,
                    _ => false,
                }
            }
        }
    }

    fn truncate(value: &str, width: i64) -> String {
        let chars: Vec<char> = value.chars().collect();
        if width >= 0 {
            chars.iter().take(width as usize).collect()
        } else {
            let keep = (-width) as usize;
            if chars.len() <= keep {
                value.to_string()
            } else {
                chars[chars.len() - keep..].iter().collect()
            }
        }
    }

    /// POSIX shell single-quoting.
    pub fn shell_quote(value: &str) -> String {
        if value.is_empty() {
            return "''".to_string();
        }
        if value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
        {
            return value.to_string();
        }
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    pub fn basename(path: &str) -> &str {
        let trimmed = path.trim_end_matches('/');
        match trimmed.rfind('/') {
            Some(pos) => &trimmed[pos + 1..],
            None => trimmed,
        }
    }

    pub fn dirname(path: &str) -> &str {
        let trimmed = path.trim_end_matches('/');
        match trimmed.rfind('/') {
            Some(0) => "/",
            Some(pos) => &trimmed[..pos],
            None => ".",
        }
    }

    /// Expand `format` against `vars`.
    pub fn expand(format: &str, vars: &BTreeMap<String, String>) -> Result<Expansion, FormatError> {
        if format.len() > MAX_FORMAT_BYTES {
            return Err(FormatError::TooLarge);
        }
        let mut evaluator = Evaluator {
            vars,
            stats: Stats::default(),
        };
        let text = evaluator.expand(format, 0)?;
        Ok(Expansion {
            text,
            stats: evaluator.stats,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn vars() -> BTreeMap<String, String> {
            BTreeMap::from([
                ("session_name".to_string(), "main".to_string()),
                ("window_index".to_string(), "2".to_string()),
                ("pane_index".to_string(), "0".to_string()),
                ("window_name".to_string(), "editor".to_string()),
                ("pane_active".to_string(), "1".to_string()),
                ("pane_dead".to_string(), "0".to_string()),
                (
                    "pane_current_path".to_string(),
                    "/home/remy/project".to_string(),
                ),
                ("host".to_string(), "box.example.com".to_string()),
            ])
        }

        fn text(format: &str) -> String {
            expand(format, &vars()).unwrap().text
        }

        #[test]
        fn variables_and_shorthands() {
            assert_eq!(text("#S:#I.#P #W"), "main:2.0 editor");
            assert_eq!(text("#{session_name} #{missing}end"), "main end");
            assert_eq!(text("100##"), "100#");
            assert_eq!(text("#Z"), "#Z");
            assert_eq!(text("plain"), "plain");
        }

        #[test]
        fn conditionals_and_logic() {
            assert_eq!(text("#{?pane_active,ACTIVE,idle}"), "ACTIVE");
            assert_eq!(text("#{?pane_dead,DEAD,alive}"), "alive");
            assert_eq!(text("#{?pane_dead,DEAD}"), "");
            assert_eq!(text("#{?#{==:#{window_index},2},two,other}"), "two");
            assert_eq!(text("#{&&:1,0}"), "0");
            assert_eq!(text("#{||:0,yes}"), "1");
            assert_eq!(text("#{!:pane_dead}"), "1");
            assert_eq!(text("#{<:#{window_index},10}"), "1");
            assert_eq!(text("#{!=:#{session_name},other}"), "1");
        }

        #[test]
        fn arithmetic_checked() {
            assert_eq!(text("#{e|+|:2,3}"), "5");
            assert_eq!(text("#{e|*|:#{window_index},10}"), "20");
            assert_eq!(text("#{e|/|:7,2}"), "3");
            let expansion = expand("#{e|/|:1,0}", &vars()).unwrap();
            assert_eq!(expansion.text, "");
            assert_eq!(expansion.stats.arithmetic_errors, 1);
            assert_eq!(text("#{e|+|:9223372036854775807,1}"), "");
        }

        #[test]
        fn modifiers() {
            assert_eq!(text("#{n:window_name}"), "6");
            assert_eq!(text("#{=3:window_name}"), "edi");
            assert_eq!(text("#{=-3:window_name}"), "tor");
            assert_eq!(text("#{b:pane_current_path}"), "project");
            assert_eq!(text("#{d:pane_current_path}"), "/home/remy");
            assert_eq!(
                text("#{s/project/work/:pane_current_path}"),
                "/home/remy/work"
            );
            assert_eq!(text("#{q:window_name}"), "editor");
            assert_eq!(text("#{l:#{not-a-var}}"), "#{not-a-var}");
        }

        #[test]
        fn command_substitution_refused_never_run() {
            let expansion = expand("before #(touch /tmp/pwned) after", &vars()).unwrap();
            assert_eq!(expansion.text, "before  after");
            assert_eq!(expansion.stats.refused_commands, 1);
            assert!(!expansion.summary().contains("pwned"));
        }

        #[test]
        fn reexpand_is_depth_capped() {
            let mut vars = vars();
            vars.insert("loop".to_string(), "#{E:loop}".to_string());
            assert_eq!(expand("#{E:loop}", &vars), Err(FormatError::TooDeep));
            vars.insert("inner".to_string(), "#S".to_string());
            assert_eq!(expand("#{E:inner}", &vars).unwrap().text, "main");
        }

        #[test]
        fn hostile_formats() {
            assert_eq!(
                expand("#{unterminated", &vars()),
                Err(FormatError::Unterminated)
            );
            assert_eq!(
                expand("#(unterminated", &vars()),
                Err(FormatError::Unterminated)
            );
            let deep = format!("{}x{}", "#{?1,".repeat(40), "}".repeat(40));
            assert!(expand(&deep, &vars()).is_err());
            assert_eq!(
                expand(&"x".repeat(MAX_FORMAT_BYTES + 1), &vars()),
                Err(FormatError::TooLarge)
            );
            // A value that expands past the output cap.
            let mut vars = vars();
            vars.insert("big".to_string(), "y".repeat(MAX_VALUE_BYTES));
            let format = "#{big}".repeat(20);
            assert_eq!(expand(&format, &vars), Err(FormatError::OutputTooLarge));
            // Unicode survives intact.
            assert_eq!(text("héllo #S →"), "héllo main →");
        }

        #[test]
        fn shell_quote_and_paths() {
            assert_eq!(shell_quote(""), "''");
            assert_eq!(shell_quote("a b"), "'a b'");
            assert_eq!(shell_quote("it's"), "'it'\\''s'");
            assert_eq!(shell_quote("/safe/path-1"), "/safe/path-1");
            assert_eq!(basename("/a/b/"), "b");
            assert_eq!(basename("file"), "file");
            assert_eq!(dirname("/a/b"), "/a");
            assert_eq!(dirname("/a"), "/");
            assert_eq!(dirname("file"), ".");
        }
    }
}
