//! Character-set designation / invocation and pending-wrap
//! (DECAWM) edge semantics (Leap-8).
//!
//! The shared grid executes bytes as they arrive, but two
//! pieces of classic VT text-plane state had no pure,
//! testable model in this crate:
//!
//! 1. **Charsets.** Programs designate G0–G3 with
//!    `ESC ( X` / `ESC ) X` / `ESC * X` / `ESC + X` (94-char
//!    sets) and `ESC - X` / `ESC . X` / `ESC / X` (96-char
//!    sets), invoke them into GL/GR with locking shifts
//!    (SI/SO, `ESC n`, `ESC o`, `ESC ~`, `ESC }`, `ESC |`)
//!    and single shifts (SS2 `ESC N`, SS3 `ESC O`). The DEC
//!    Special Graphics set (`ESC ( 0`) is how every curses
//!    program draws boxes: `q` is `─`, `x` is `│`, `l/k/m/j`
//!    are corners. Getting designation vs invocation wrong
//!    turns a TUI into letters; getting single-shift lifetime
//!    wrong corrupts exactly one character per frame, the
//!    hardest bug to see.
//! 2. **Pending wrap.** With DECAWM on, printing in the last
//!    column does not advance the cursor — it sets a
//!    last-column flag, and the *next* printable wraps first.
//!    Explicit cursor motion, CR, LF and most controls clear
//!    the flag; SGR does not. Every "last column overwrites /
//!    double-wraps / eats a character" bug lives here.
//!
//! Both are modelled as small total state machines over
//! bytes/chars, hostile-input safe (unknown designators are
//! recognised-but-unsupported, never a panic or a guess).
//! Honest limits: national replacement charsets beyond UK
//! are recognised by designator but map as ASCII (documented
//! per-set), because shipping a wrong French table is worse
//! than an honest fallback; 96-char sets other than DEC
//! Supplemental likewise fall back.

/// A designated character set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Charset {
    /// `B` — ASCII (also the fallback for unsupported sets).
    Ascii,
    /// `0` — DEC Special Graphics (line drawing).
    DecSpecial,
    /// `A` — UK (`#` is `£`).
    Uk,
    /// `<` — DEC Supplemental Graphic (Latin-1-ish GR set).
    DecSupplemental,
    /// `>` — DEC Technical (recognised; maps as ASCII here).
    DecTechnical,
    /// A designator we recognise as a national/96-char set
    /// but do not table-map; renders as ASCII. Carries the
    /// final byte so diagnostics can name it.
    Unsupported(u8),
}

impl Charset {
    pub fn name(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::DecSpecial => "DEC Special Graphics",
            Self::Uk => "UK",
            Self::DecSupplemental => "DEC Supplemental",
            Self::DecTechnical => "DEC Technical",
            Self::Unsupported(_) => "unsupported (ASCII fallback)",
        }
    }

    /// Resolve a designator final byte (after any
    /// intermediates, which the caller validates).
    pub fn from_designator(final_byte: u8) -> Charset {
        match final_byte {
            b'B' => Self::Ascii,
            b'0' => Self::DecSpecial,
            b'A' => Self::Uk,
            b'<' => Self::DecSupplemental,
            b'>' => Self::DecTechnical,
            // Known national sets: Dutch 4, Finnish 5/C,
            // French R/f, German K, Italian Y, Norwegian
            // `/E/6, Spanish Z, Swedish 7/H, Swiss =,
            // Portuguese %6, Hebrew %4, Turkish %2, SCS %5…
            // Recognised, ASCII-mapped (see module docs).
            b'4' | b'5' | b'C' | b'R' | b'f' | b'K' | b'Y' | b'`' | b'E' | b'6' | b'Z' | b'7'
            | b'H' | b'=' => Self::Unsupported(final_byte),
            other => Self::Unsupported(other),
        }
    }

    /// Map one GL byte (`0x20..=0x7e`) through this set.
    /// Out-of-domain bytes (controls, DEL, high bytes) map to
    /// U+FFFD, never through as control characters a caller
    /// might write back to the terminal.
    pub fn map_gl(self, byte: u8) -> char {
        if !(0x20..=0x7e).contains(&byte) {
            return '\u{fffd}';
        }
        match self {
            Self::DecSpecial => dec_special_char(byte).unwrap_or(byte as char),
            Self::Uk => {
                if byte == b'#' {
                    '£'
                } else {
                    byte as char
                }
            }
            _ => byte as char,
        }
    }

    /// Map one GR byte (`0xa0..=0xff`, high bit set) through
    /// this set. DEC Supplemental approximates Latin-1 for
    /// the printable range; other sets map the low 7 bits
    /// through their GL table (the common fallback).
    pub fn map_gr(self, byte: u8) -> char {
        if byte < 0xa0 {
            return '\u{fffd}';
        }
        match self {
            Self::DecSupplemental => {
                // 0xa0 is a blank in DEC Supplemental; the
                // rest tracks Latin-1 closely enough for a
                // planning model (documented limit).
                if byte == 0xa0 {
                    ' '
                } else {
                    byte as char
                }
            }
            _ => self.map_gl(byte & 0x7f),
        }
    }
}

/// DEC Special Graphics table for `0x5f..=0x7e`; `None`
/// outside that range (bytes below map as themselves).
pub fn dec_special_char(byte: u8) -> Option<char> {
    Some(match byte {
        0x5f => ' ', // blank
        0x60 => '◆', // diamond
        0x61 => '▒', // checkerboard
        0x62 => '␉', // HT symbol
        0x63 => '␌', // FF symbol
        0x64 => '␍', // CR symbol
        0x65 => '␊', // LF symbol
        0x66 => '°', // degree
        0x67 => '±', // plus/minus
        0x68 => '␤', // NL symbol
        0x69 => '␋', // VT symbol
        0x6a => '┘',
        0x6b => '┐',
        0x6c => '┌',
        0x6d => '└',
        0x6e => '┼',
        0x6f => '⎺', // scan line 1
        0x70 => '⎻', // scan line 3
        0x71 => '─', // scan line 5 / horizontal
        0x72 => '⎼', // scan line 7
        0x73 => '⎽', // scan line 9
        0x74 => '├',
        0x75 => '┤',
        0x76 => '┴',
        0x77 => '┬',
        0x78 => '│',
        0x79 => '≤',
        0x7a => '≥',
        0x7b => 'π',
        0x7c => '≠',
        0x7d => '£',
        0x7e => '·', // centred dot
        _ => return None,
    })
}

/// Which G-slot a designation targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GSlot {
    G0,
    G1,
    G2,
    G3,
}

impl GSlot {
    pub fn index(self) -> usize {
        match self {
            Self::G0 => 0,
            Self::G1 => 1,
            Self::G2 => 2,
            Self::G3 => 3,
        }
    }
}

/// A parsed designation: `ESC ( X`, `ESC ) X`, `ESC * X`,
/// `ESC + X` (94-char) or `ESC - X`, `ESC . X`, `ESC / X`
/// (96-char, G1–G3 only). Intermediates (`%5` style) are
/// folded into the designator resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Designation {
    pub slot: GSlot,
    pub charset: Charset,
    /// True for 96-char sets (designated with `-`, `.`, `/`).
    pub ninety_six: bool,
}

/// Parse one designation sequence. Refuses truncated forms,
/// G0 96-char designations (which do not exist), and
/// intermediates outside the `%` family.
pub fn parse_designation(input: &[u8]) -> Option<Designation> {
    let body = input.strip_prefix(b"\x1b").unwrap_or(input);
    let (&selector, rest) = body.split_first()?;
    let (slot, ninety_six) = match selector {
        b'(' => (GSlot::G0, false),
        b')' => (GSlot::G1, false),
        b'*' => (GSlot::G2, false),
        b'+' => (GSlot::G3, false),
        b'-' => (GSlot::G1, true),
        b'.' => (GSlot::G2, true),
        b'/' => (GSlot::G3, true),
        _ => return None,
    };
    // Optional intermediate bytes 0x20..=0x2f, then a final
    // byte 0x30..=0x7e. Only `%` intermediates are folded;
    // others are refused (proof21: they parsed as
    // Unsupported despite the documented refusal).
    let mut idx = 0;
    let mut intermediate = None;
    while idx < rest.len() && (0x20..=0x2f).contains(&rest[idx]) {
        intermediate = Some(rest[idx]);
        idx += 1;
        if idx > 1 {
            return None;
        }
    }
    let &final_byte = rest.get(idx)?;
    if !(0x30..=0x7e).contains(&final_byte) || idx + 1 != rest.len() {
        return None;
    }
    let charset = match intermediate {
        // %5 = DEC Supplemental, %6 = Portuguese, %4 =
        // Hebrew, %2 = Turkish: only %5 is table-mapped.
        Some(b'%') if final_byte == b'5' => Charset::DecSupplemental,
        Some(b'%') => Charset::Unsupported(final_byte),
        Some(_) => return None,
        None => Charset::from_designator(final_byte),
    };
    Some(Designation {
        slot,
        charset,
        ninety_six,
    })
}

/// Locking / single shift invocation requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    /// SI (0x0f): GL = G0.
    LockingShift0,
    /// SO (0x0e): GL = G1.
    LockingShift1,
    /// `ESC n`: GL = G2.
    LockingShift2,
    /// `ESC o`: GL = G3.
    LockingShift3,
    /// `ESC ~`: GR = G1.
    LockingShift1Right,
    /// `ESC }`: GR = G2.
    LockingShift2Right,
    /// `ESC |`: GR = G3.
    LockingShift3Right,
    /// SS2 (`ESC N` / 0x8e): next GL char from G2.
    SingleShift2,
    /// SS3 (`ESC O` / 0x8f): next GL char from G3.
    SingleShift3,
}

/// Recognise a shift from its byte form.
pub fn parse_shift(input: &[u8]) -> Option<Shift> {
    Some(match input {
        [0x0f] => Shift::LockingShift0,
        [0x0e] => Shift::LockingShift1,
        [0x8e] => Shift::SingleShift2,
        [0x8f] => Shift::SingleShift3,
        [0x1b, b'n'] => Shift::LockingShift2,
        [0x1b, b'o'] => Shift::LockingShift3,
        [0x1b, b'~'] => Shift::LockingShift1Right,
        [0x1b, b'}'] => Shift::LockingShift2Right,
        [0x1b, b'|'] => Shift::LockingShift3Right,
        [0x1b, b'N'] => Shift::SingleShift2,
        [0x1b, b'O'] => Shift::SingleShift3,
        _ => return None,
    })
}

/// Designation + invocation state for one pane.
/// Power-on: G0=ASCII in GL, G1=DEC Supplemental in GR
/// (the VT510-ish default most emulators ship), G2/G3=ASCII.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharsetState {
    pub g: [Charset; 4],
    /// G-slot currently invoked into GL (0 or 1 by locking
    /// shift; 2/3 reachable via `ESC n/o`).
    pub gl: usize,
    /// G-slot currently invoked into GR (1, 2 or 3).
    pub gr: usize,
    /// Pending single shift (G2 or G3 index), consumed by
    /// the next GL printable.
    single_shift: Option<usize>,
}

impl Default for CharsetState {
    fn default() -> Self {
        Self::new()
    }
}

impl CharsetState {
    pub fn new() -> Self {
        Self {
            g: [
                Charset::Ascii,
                Charset::DecSupplemental,
                Charset::Ascii,
                Charset::Ascii,
            ],
            gl: 0,
            gr: 1,
            single_shift: None,
        }
    }

    /// Hard reset (RIS) back to power-on designation.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub fn designate(&mut self, designation: Designation) {
        self.g[designation.slot.index()] = designation.charset;
    }

    pub fn apply_shift(&mut self, shift: Shift) {
        match shift {
            Shift::LockingShift0 => self.gl = 0,
            Shift::LockingShift1 => self.gl = 1,
            Shift::LockingShift2 => self.gl = 2,
            Shift::LockingShift3 => self.gl = 3,
            Shift::LockingShift1Right => self.gr = 1,
            Shift::LockingShift2Right => self.gr = 2,
            Shift::LockingShift3Right => self.gr = 3,
            Shift::SingleShift2 => self.single_shift = Some(2),
            Shift::SingleShift3 => self.single_shift = Some(3),
        }
    }

    pub fn pending_single_shift(&self) -> Option<usize> {
        self.single_shift
    }

    /// Translate one byte. GL printables honour (and consume)
    /// a pending single shift; GR bytes use the GR set;
    /// controls and DEL return `None` and — crucially — do
    /// *not* consume a single shift (SS2 followed by a
    /// control still applies to the next printable).
    pub fn translate(&mut self, byte: u8) -> Option<char> {
        // gl/gr are pub fields: a forged slot must not index
        // past the G array (proof round 4). Out-of-range
        // falls back to the power-on slot for that side.
        match byte {
            0x20..=0x7e => {
                let slot = self.single_shift.take().unwrap_or(self.gl);
                let slot = if slot <= 3 { slot } else { 0 };
                Some(self.g[slot].map_gl(byte))
            }
            0xa0..=0xff => {
                let slot = if self.gr <= 3 { self.gr } else { 1 };
                Some(self.g[slot].map_gr(byte))
            }
            _ => None,
        }
    }

    /// Translate a byte run, dropping controls. Bounded by
    /// the input length; callers cap input upstream.
    pub fn translate_run(&mut self, bytes: &[u8]) -> String {
        bytes.iter().filter_map(|&b| self.translate(b)).collect()
    }
}

// ----------------------------------------------------------------
// Pending wrap (DECAWM last-column flag)
// ----------------------------------------------------------------

/// What printing one character did to the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrintOutcome {
    /// Cursor advanced normally.
    Advanced,
    /// Printed into the last column; cursor stays, pending
    /// wrap set. The next printable wraps before printing.
    PendingWrap,
    /// DECAWM off: printed into the last column and the
    /// cursor stays; the next printable overwrites.
    ClampedAtMargin,
    /// A pending wrap fired first: move to the next line
    /// (scrolling if needed — the caller's job), then print.
    WrappedThenPrinted,
    /// Wide character that does not fit in the remaining
    /// column(s): caller pads/wraps per its policy; cursor
    /// state is unchanged here.
    DoesNotFit,
}

/// Pending-wrap state machine for one pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingWrap {
    pub cols: usize,
    /// Cursor column, 0-based, always `< cols` (or 0 when
    /// cols is 0, a degenerate geometry that prints nothing).
    pub col: usize,
    pub autowrap: bool,
    pending: bool,
}

impl PendingWrap {
    pub fn new(cols: usize, autowrap: bool) -> Self {
        Self {
            cols,
            col: 0,
            autowrap,
            pending: false,
        }
    }

    pub fn is_pending(&self) -> bool {
        self.pending
    }

    /// Print a character of cell width `width` (1 or 2;
    /// width 0 combining marks never move the cursor and
    /// never fire/clear pending wrap).
    pub fn print(&mut self, width: usize) -> PrintOutcome {
        if width == 0 {
            return PrintOutcome::Advanced;
        }
        if width > 2 {
            // Not a printable cell width: refuse whole
            // rather than advancing by a forged amount.
            return PrintOutcome::DoesNotFit;
        }
        if self.pending && !self.autowrap {
            // autowrap is pub: a direct write bypasses
            // set_autowrap's pending clear. DECAWM off
            // means overwrite at the margin, never wrap
            // (proof24).
            self.pending = false;
        }
        if self.cols == 0 {
            return PrintOutcome::DoesNotFit;
        }
        if self.pending && width > self.cols {
            // DoesNotFit must leave state unchanged: a
            // character wider than the whole line does not
            // consume the pending wrap (proof 19).
            return PrintOutcome::DoesNotFit;
        }
        if self.pending {
            // The wrap fires before this character prints.
            self.pending = false;
            self.col = 0;
            let outcome = self.print_at_line_start(width);
            return match outcome {
                PrintOutcome::Advanced | PrintOutcome::PendingWrap => {
                    PrintOutcome::WrappedThenPrinted
                }
                other => other,
            };
        }
        self.print_at_line_start(width)
    }

    fn print_at_line_start(&mut self, width: usize) -> PrintOutcome {
        let last = self.cols - 1;
        // col/width are caller-controlled: checked, never
        // wrapping into a false "fits" (proof round 4).
        if self.col > last || width > self.cols - self.col {
            // Wide char straddling the margin: it has not
            // printed, so PendingWrap ("printed into the
            // last column") would lose it. Refuse with state
            // unchanged; the caller pads/wraps and retries.
            return PrintOutcome::DoesNotFit;
        }
        if width == self.cols - self.col {
            self.col = last;
            if self.autowrap {
                self.pending = true;
                PrintOutcome::PendingWrap
            } else {
                PrintOutcome::ClampedAtMargin
            }
        } else {
            self.col += width;
            PrintOutcome::Advanced
        }
    }

    /// Explicit cursor motion / CR / LF / BS / tab: clears
    /// pending wrap and sets the column (clamped).
    pub fn move_to(&mut self, col: usize) {
        self.pending = false;
        self.col = if self.cols == 0 {
            0
        } else {
            col.min(self.cols - 1)
        };
    }

    /// A control that clears pending wrap without moving
    /// (CR/LF handled via `move_to`; this is for e.g. IND).
    pub fn clear_pending(&mut self) {
        self.pending = false;
    }

    /// SGR and other rendition changes do *not* clear
    /// pending wrap — modelled explicitly so callers do not
    /// "helpfully" clear it. Returns the unchanged flag.
    pub fn rendition_changed(&self) -> bool {
        self.pending
    }

    /// Resize: column clamps into the new width; pending
    /// wrap survives only if the cursor is still in the
    /// last column (otherwise the flag would wrap a line
    /// that no longer ends there).
    pub fn resize(&mut self, cols: usize) {
        self.cols = cols;
        if cols == 0 {
            self.col = 0;
            self.pending = false;
            return;
        }
        if self.col >= cols {
            self.col = cols - 1;
        }
        if self.col != cols - 1 {
            self.pending = false;
        }
    }

    /// Toggling DECAWM off clears a pending wrap (the flag
    /// has no meaning without autowrap); toggling on does
    /// not retroactively set it.
    pub fn set_autowrap(&mut self, on: bool) {
        self.autowrap = on;
        if !on {
            self.pending = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dec_special_table_corners_and_lines() {
        assert_eq!(dec_special_char(b'q'), Some('─'));
        assert_eq!(dec_special_char(b'x'), Some('│'));
        assert_eq!(dec_special_char(b'l'), Some('┌'));
        assert_eq!(dec_special_char(b'k'), Some('┐'));
        assert_eq!(dec_special_char(b'm'), Some('└'));
        assert_eq!(dec_special_char(b'j'), Some('┘'));
        assert_eq!(dec_special_char(b'n'), Some('┼'));
        assert_eq!(dec_special_char(b'`'), Some('◆'));
        assert_eq!(dec_special_char(b'a'), Some('▒'));
        assert_eq!(dec_special_char(b'A'), None);
        assert_eq!(dec_special_char(0x20), None);
    }

    #[test]
    fn designation_parsing() {
        assert_eq!(
            parse_designation(b"\x1b(0"),
            Some(Designation {
                slot: GSlot::G0,
                charset: Charset::DecSpecial,
                ninety_six: false
            })
        );
        assert_eq!(parse_designation(b"\x1b)B").unwrap().slot, GSlot::G1);
        assert_eq!(parse_designation(b"\x1b*B").unwrap().slot, GSlot::G2);
        assert_eq!(parse_designation(b"\x1b+B").unwrap().slot, GSlot::G3);
        let ninety_six = parse_designation(b"\x1b-A").unwrap();
        assert!(ninety_six.ninety_six);
        assert_eq!(ninety_six.slot, GSlot::G1);
        // %5 intermediate = DEC Supplemental.
        assert_eq!(
            parse_designation(b"\x1b(%5").unwrap().charset,
            Charset::DecSupplemental
        );
        // National set recognised, ASCII fallback.
        assert_eq!(
            parse_designation(b"\x1b(K").unwrap().charset,
            Charset::Unsupported(b'K')
        );
    }

    #[test]
    fn designation_refuses_malformed() {
        for bad in [
            &b""[..],
            b"\x1b(",
            b"\x1b(0x",   // trailing junk
            b"\x1b\x7f0", // not a selector
            b"\x1b(\x01", // final byte out of range
            b"\x1b(%%5",  // too many intermediates (also bad final)
        ] {
            assert_eq!(parse_designation(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn box_drawing_round_trip() {
        let mut state = CharsetState::new();
        state.designate(parse_designation(b"\x1b(0").unwrap());
        assert_eq!(state.translate_run(b"lqqqk"), "┌───┐");
        assert_eq!(state.translate_run(b"x   x"), "│   │");
        state.designate(parse_designation(b"\x1b(B").unwrap());
        assert_eq!(state.translate_run(b"lqqqk"), "lqqqk");
    }

    #[test]
    fn locking_shifts_switch_gl() {
        let mut state = CharsetState::new();
        state.designate(parse_designation(b"\x1b)0").unwrap());
        assert_eq!(state.translate(b'q'), Some('q'), "G1 not invoked yet");
        state.apply_shift(Shift::LockingShift1); // SO
        assert_eq!(state.translate(b'q'), Some('─'));
        state.apply_shift(Shift::LockingShift0); // SI
        assert_eq!(state.translate(b'q'), Some('q'));
    }

    #[test]
    fn single_shift_applies_to_exactly_one_char() {
        let mut state = CharsetState::new();
        state.designate(parse_designation(b"\x1b*0").unwrap());
        state.apply_shift(Shift::SingleShift2);
        assert_eq!(state.pending_single_shift(), Some(2));
        assert_eq!(state.translate(b'q'), Some('─'));
        assert_eq!(state.pending_single_shift(), None);
        assert_eq!(state.translate(b'q'), Some('q'), "shift consumed");
    }

    #[test]
    fn single_shift_survives_controls() {
        let mut state = CharsetState::new();
        state.designate(parse_designation(b"\x1b*0").unwrap());
        state.apply_shift(Shift::SingleShift2);
        assert_eq!(state.translate(0x07), None, "BEL is a control");
        assert_eq!(state.pending_single_shift(), Some(2));
        assert_eq!(state.translate(b'x'), Some('│'));
    }

    #[test]
    fn uk_and_gr_mapping() {
        let mut state = CharsetState::new();
        state.designate(parse_designation(b"\x1b(A").unwrap());
        assert_eq!(state.translate(b'#'), Some('£'));
        assert_eq!(state.translate(b'@'), Some('@'));
        // GR defaults to DEC Supplemental: 0xe9 = é, 0xa0 blank.
        assert_eq!(state.translate(0xe9), Some('é'));
        assert_eq!(state.translate(0xa0), Some(' '));
        // GR re-invocation to G2 (ASCII): high bytes map low.
        state.apply_shift(Shift::LockingShift2Right);
        assert_eq!(state.translate(0xe9), Some('i'));
    }

    #[test]
    fn shift_parsing() {
        assert_eq!(parse_shift(&[0x0f]), Some(Shift::LockingShift0));
        assert_eq!(parse_shift(&[0x0e]), Some(Shift::LockingShift1));
        assert_eq!(parse_shift(b"\x1bN"), Some(Shift::SingleShift2));
        assert_eq!(parse_shift(b"\x1bO"), Some(Shift::SingleShift3));
        assert_eq!(parse_shift(b"\x1b~"), Some(Shift::LockingShift1Right));
        assert_eq!(parse_shift(b"\x1b["), None);
        assert_eq!(parse_shift(b""), None);
    }

    #[test]
    fn reset_restores_power_on() {
        let mut state = CharsetState::new();
        state.designate(parse_designation(b"\x1b(0").unwrap());
        state.apply_shift(Shift::LockingShift1);
        state.reset();
        assert_eq!(state.translate(b'q'), Some('q'));
        assert_eq!(state.gl, 0);
        assert_eq!(state.gr, 1);
    }

    #[test]
    fn pending_wrap_fires_on_next_printable() {
        let mut wrap = PendingWrap::new(4, true);
        assert_eq!(wrap.print(1), PrintOutcome::Advanced); // col 1
        assert_eq!(wrap.print(1), PrintOutcome::Advanced); // col 2
        assert_eq!(wrap.print(1), PrintOutcome::Advanced); // col 3
        assert_eq!(wrap.print(1), PrintOutcome::PendingWrap); // last col
        assert!(wrap.is_pending());
        assert_eq!(wrap.col, 3, "cursor stays in last column");
        assert_eq!(wrap.print(1), PrintOutcome::WrappedThenPrinted);
        assert_eq!(wrap.col, 1);
        assert!(!wrap.is_pending());
    }

    #[test]
    fn explicit_motion_and_cr_clear_pending() {
        let mut wrap = PendingWrap::new(2, true);
        wrap.print(1);
        wrap.print(1);
        assert!(wrap.is_pending());
        wrap.move_to(0); // CR
        assert!(!wrap.is_pending());
        assert_eq!(wrap.print(1), PrintOutcome::Advanced);
    }

    #[test]
    fn sgr_does_not_clear_pending() {
        let mut wrap = PendingWrap::new(2, true);
        wrap.print(1);
        wrap.print(1);
        assert!(wrap.rendition_changed(), "still pending after SGR");
        assert_eq!(wrap.print(1), PrintOutcome::WrappedThenPrinted);
    }

    #[test]
    fn autowrap_off_clamps_and_overwrites() {
        let mut wrap = PendingWrap::new(2, false);
        assert_eq!(wrap.print(1), PrintOutcome::Advanced);
        assert_eq!(wrap.print(1), PrintOutcome::ClampedAtMargin);
        assert_eq!(wrap.print(1), PrintOutcome::ClampedAtMargin);
        assert_eq!(wrap.col, 1);
        assert!(!wrap.is_pending());
    }

    #[test]
    fn wide_char_at_margin() {
        let mut wrap = PendingWrap::new(4, true);
        wrap.move_to(3);
        // Width-2 in the last column did not print: refuse
        // (proof14 late audit), caller pads/wraps and retries.
        assert_eq!(wrap.print(2), PrintOutcome::DoesNotFit);
        assert!(!wrap.is_pending());
        // Width-2 exactly filling the last two columns.
        let mut wrap = PendingWrap::new(4, true);
        wrap.move_to(2);
        assert_eq!(wrap.print(2), PrintOutcome::PendingWrap);
        assert_eq!(wrap.col, 3);
        // Combining mark never moves or fires.
        assert_eq!(wrap.print(0), PrintOutcome::Advanced);
        assert!(wrap.is_pending());
    }

    #[test]
    fn resize_keeps_pending_only_at_new_margin() {
        let mut wrap = PendingWrap::new(4, true);
        for _ in 0..4 {
            wrap.print(1);
        }
        assert!(wrap.is_pending());
        wrap.resize(8);
        assert!(!wrap.is_pending(), "no longer at the margin");
        assert_eq!(wrap.col, 3);
        let mut wrap = PendingWrap::new(8, true);
        wrap.move_to(7);
        wrap.print(1);
        assert!(wrap.is_pending());
        wrap.resize(4);
        assert_eq!(wrap.col, 3);
        assert!(wrap.is_pending(), "still last column after shrink");
    }

    #[test]
    fn toggling_autowrap_off_clears_pending() {
        let mut wrap = PendingWrap::new(2, true);
        wrap.print(1);
        wrap.print(1);
        assert!(wrap.is_pending());
        wrap.set_autowrap(false);
        assert!(!wrap.is_pending());
        wrap.set_autowrap(true);
        assert!(!wrap.is_pending(), "no retroactive pending");
    }

    #[test]
    fn degenerate_geometry_never_panics() {
        let mut wrap = PendingWrap::new(0, true);
        assert_eq!(wrap.print(1), PrintOutcome::DoesNotFit);
        wrap.move_to(10);
        assert_eq!(wrap.col, 0);
        wrap.resize(0);
        assert!(!wrap.is_pending());
        let mut one = PendingWrap::new(1, true);
        assert_eq!(one.print(1), PrintOutcome::PendingWrap);
        assert_eq!(one.print(1), PrintOutcome::WrappedThenPrinted);
    }
}
