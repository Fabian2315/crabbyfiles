//! Mouse / focus / synchronised-output input modes and the
//! incremental mode tracker (Leap-6).
//!
//! Before this module the shared VT grid tracked exactly two
//! DEC private modes (cursor visibility, bracketed paste).
//! A program enabling mouse reporting (`CSI ? 1000 ; 1006 h`),
//! focus reporting (1004) or synchronised output (2026) was
//! silently ignored, so mouse-aware TUIs received no mouse
//! events at all and redraws could tear. Leap-5's
//! `capabilities.rs` could *advertise* these features; this
//! module is what makes the advertisement true:
//!
//! - [`InputModes`]: the per-pane mode state, driven by
//!   DECSET/DECRST through [`InputModes::apply_dec_mode`].
//! - [`encode_mouse`] / [`decode_mouse_report`]: X10, UTF-8
//!   (1005), SGR (1006), urxvt (1015) and SGR-pixels (1016)
//!   encodings, honouring the tracking level (press-only,
//!   button-event, any-event) the program asked for.
//! - [`encode_focus`] / [`decode_focus`]: `CSI I` / `CSI O`.
//! - [`SyncOutput`]: the DECSET 2026 state machine — render
//!   deferral with a hard timeout so a program that begins a
//!   synchronised frame and dies cannot freeze the pane.
//! - [`ModeTracker`]: an incremental, split-chunk-safe scanner
//!   over PTY output that surfaces mode changes, kitty
//!   keyboard commands, modifyOtherKeys and OSC payloads as
//!   [`ModeEvent`]s. It is the one place that must not be
//!   fooled by a sequence split across read chunks, an
//!   unterminated string, or a megabyte of `ESC [` — every
//!   buffer is capped and overflow drops the sequence, never
//!   the stream.

use crate::keyboard::{
    parse_kitty_command, parse_modify_other_keys, KittyCommand, ModifyOtherKeysCommand,
};

/// Longest CSI parameter/intermediate run the tracker buffers.
pub const MAX_TRACKED_CSI_BYTES: usize = 128;
/// Longest OSC payload the tracker surfaces. Longer strings
/// are consumed to their terminator and dropped (the grid's
/// own graphics paths have their own, larger caps).
pub const MAX_TRACKED_OSC_BYTES: usize = 8 * 1024;
/// Events surfaced per `feed` call. Past this, mode state is
/// still applied by the caller only for surfaced events, so
/// the cap is generous; it exists so one hostile chunk cannot
/// make the caller process an unbounded event list.
pub const MAX_EVENTS_PER_FEED: usize = 4096;
/// Synchronised-output timeout: a frame begun but not ended
/// within this long is presented anyway (kitty/wezterm use
/// ~1s). Prevents a crashed program freezing the pane.
pub const SYNC_TIMEOUT_MS: u64 = 1000;

/// Mouse tracking level (DECSET 1000/1002/1003).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MouseTracking {
    #[default]
    Off,
    /// 1000: press and release only.
    Normal,
    /// 1002: press, release, and motion while a button is held.
    ButtonEvent,
    /// 1003: press, release, and all motion.
    AnyEvent,
}

/// Mouse report encoding (DECSET 1005/1006/1015/1016).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MouseEncoding {
    /// Legacy `ESC [ M Cb Cx Cy`, one byte each (+32).
    #[default]
    X10,
    /// 1005: coordinates as UTF-8 codepoints (+32).
    Utf8,
    /// 1006: `CSI < Cb ; Cx ; Cy M/m`.
    Sgr,
    /// 1015: `CSI Cb ; Cx ; Cy M` (decimal, button +32).
    Urxvt,
    /// 1016: SGR shape, pixel coordinates.
    SgrPixels,
}

/// Per-pane input-mode state set by program output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputModes {
    pub mouse_tracking: MouseTracking,
    pub mouse_encoding: MouseEncoding,
    /// DECSET 1004.
    pub focus_reporting: bool,
    /// DECSET 2004 (mirrored here; the grid also tracks it
    /// for the paste path).
    pub bracketed_paste: bool,
    /// DECSET 2026 state at last mode change. Frame timing
    /// lives in [`SyncOutput`]; this is the raw mode bit.
    pub synchronized_output: bool,
    /// DECCKM (DECSET 1): cursor keys send `ESC O A` form.
    pub cursor_keys_application: bool,
    /// DECKPAM (`ESC =`) / DECKPNM (`ESC >`).
    pub keypad_application: bool,
    /// Alternate screen (47/1047/1049), mirrored for status
    /// and agent reporting; the grid owns the actual buffer.
    pub alternate_screen: bool,
    /// DECSET 25 mirror (true = visible, the default).
    pub cursor_visible: bool,
    /// DECSET 1007: wheel sends cursor keys in alt screen.
    pub alternate_scroll: bool,
    /// DECSET 7727 / xterm modifyOtherKeys handled in
    /// `keyboard.rs`; this records the level for status.
    pub modify_other_keys: u8,
    /// Set-order stacks for the mouse modes. 1000/1002/1003
    /// and 1005/1006/1015/1016 are independent DEC modes a
    /// program may layer (set 1006, set 1016, reset 1016);
    /// resetting the top must restore the one beneath, not
    /// drop to legacy while a mode is still set.
    tracking_stack: [Option<MouseTracking>; 3],
    encoding_stack: [Option<MouseEncoding>; 4],
    /// Set-order stack for alternate-screen modes 47/1047/
    /// 1049 (proof21: they shared one bool, so resetting 47
    /// dropped a still-set 1049).
    alt_stack: [Option<u32>; 3],
}

impl Default for InputModes {
    fn default() -> Self {
        // proof21: derived Default had cursor_visible=false,
        // contradicting power-on/new().
        InputModes {
            mouse_tracking: MouseTracking::default(),
            mouse_encoding: MouseEncoding::default(),
            focus_reporting: false,
            bracketed_paste: false,
            synchronized_output: false,
            cursor_keys_application: false,
            keypad_application: false,
            alternate_screen: false,
            cursor_visible: true,
            alternate_scroll: false,
            modify_other_keys: 0,
            tracking_stack: [None; 3],
            encoding_stack: [None; 4],
            alt_stack: [None; 3],
        }
    }
}

/// Push `value` on top of a fixed set-order stack (moving
/// it there if already present), or remove it, compacting.
fn stack_apply<T: Copy + PartialEq, const N: usize>(
    stack: &mut [Option<T>; N],
    value: T,
    set: bool,
) {
    let mut kept: [Option<T>; N] = [None; N];
    let mut n = 0;
    for slot in stack.iter().flatten() {
        if *slot != value {
            kept[n] = Some(*slot);
            n += 1;
        }
    }
    if set && n < N {
        kept[n] = Some(value);
    }
    *stack = kept;
}

impl InputModes {
    pub fn new() -> InputModes {
        InputModes {
            cursor_visible: true,
            ..InputModes::default()
        }
    }

    /// Apply one DEC private mode set/reset. Returns true when
    /// the mode is one this crate tracks (so callers can tell
    /// "honoured" from "ignored" in diagnostics).
    pub fn apply_dec_mode(&mut self, mode: u32, set: bool) -> bool {
        match mode {
            1 => self.cursor_keys_application = set,
            25 => self.cursor_visible = set,
            47 | 1047 | 1049 => {
                stack_apply(&mut self.alt_stack, mode, set);
                self.alternate_screen = self.alt_stack.iter().any(|slot| slot.is_some());
            }
            1000 => self.set_tracking(MouseTracking::Normal, set),
            1002 => self.set_tracking(MouseTracking::ButtonEvent, set),
            1003 => self.set_tracking(MouseTracking::AnyEvent, set),
            1004 => self.focus_reporting = set,
            1005 => self.set_encoding(MouseEncoding::Utf8, set),
            1006 => self.set_encoding(MouseEncoding::Sgr, set),
            1007 => self.alternate_scroll = set,
            1015 => self.set_encoding(MouseEncoding::Urxvt, set),
            1016 => self.set_encoding(MouseEncoding::SgrPixels, set),
            2004 => self.bracketed_paste = set,
            2026 => self.synchronized_output = set,
            _ => return false,
        }
        true
    }

    fn set_tracking(&mut self, level: MouseTracking, set: bool) {
        stack_apply(&mut self.tracking_stack, level, set);
        self.mouse_tracking = self
            .tracking_stack
            .iter()
            .rev()
            .find_map(|slot| *slot)
            .unwrap_or(MouseTracking::Off);
    }

    fn set_encoding(&mut self, encoding: MouseEncoding, set: bool) {
        stack_apply(&mut self.encoding_stack, encoding, set);
        self.mouse_encoding = self
            .encoding_stack
            .iter()
            .rev()
            .find_map(|slot| *slot)
            .unwrap_or(MouseEncoding::X10);
    }

    /// DECRQM answer status for a tracked mode: 1 = set,
    /// 2 = reset, 0 = not recognised. Lets the session answer
    /// `CSI ? mode $ p` honestly for the modes it owns.
    pub fn decrqm_status(&self, mode: u32) -> u32 {
        let state = match mode {
            1 => Some(self.cursor_keys_application),
            25 => Some(self.cursor_visible),
            47 | 1047 | 1049 => Some(
                self.alt_stack.contains(&Some(mode))
                    || (self.alternate_screen && self.alt_stack.iter().all(|s| s.is_none())),
            ),
            // proof21: forged pub mouse fields desynced
            // DECRQM from the encoder; the pub field is part
            // of the state the encoder trusts, so report it.
            1000 => Some(
                self.tracking_stack.contains(&Some(MouseTracking::Normal))
                    || self.mouse_tracking == MouseTracking::Normal,
            ),
            1002 => Some(
                self.tracking_stack
                    .contains(&Some(MouseTracking::ButtonEvent))
                    || self.mouse_tracking == MouseTracking::ButtonEvent,
            ),
            1003 => Some(
                self.tracking_stack.contains(&Some(MouseTracking::AnyEvent))
                    || self.mouse_tracking == MouseTracking::AnyEvent,
            ),
            1004 => Some(self.focus_reporting),
            1005 => Some(
                self.encoding_stack.contains(&Some(MouseEncoding::Utf8))
                    || self.mouse_encoding == MouseEncoding::Utf8,
            ),
            1006 => Some(
                self.encoding_stack.contains(&Some(MouseEncoding::Sgr))
                    || self.mouse_encoding == MouseEncoding::Sgr,
            ),
            1007 => Some(self.alternate_scroll),
            1015 => Some(
                self.encoding_stack.contains(&Some(MouseEncoding::Urxvt))
                    || self.mouse_encoding == MouseEncoding::Urxvt,
            ),
            1016 => Some(
                self.encoding_stack
                    .contains(&Some(MouseEncoding::SgrPixels))
                    || self.mouse_encoding == MouseEncoding::SgrPixels,
            ),
            2004 => Some(self.bracketed_paste),
            2026 => Some(self.synchronized_output),
            _ => None,
        };
        match state {
            Some(true) => 1,
            Some(false) => 2,
            None => 0,
        }
    }

    /// `CSI ? mode ; status $ y` DECRQM response.
    pub fn decrqm_response(&self, mode: u32) -> Vec<u8> {
        // Same domain as mode_report::reply (proof22/23):
        // never mint a reply the crate's parsers refuse.
        if !(1..=99_999).contains(&mode) {
            return Vec::new();
        }
        format!("\x1b[?{};{}$y", mode, self.decrqm_status(mode)).into_bytes()
    }

    /// Full reset (RIS): every mode back to power-on state.
    pub fn reset(&mut self) {
        *self = InputModes::new();
    }

    /// One-line summary for the status bar / agent health.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.mouse_tracking != MouseTracking::Off {
            parts.push(format!(
                "mouse {:?}/{:?}",
                self.mouse_tracking, self.mouse_encoding
            ));
        }
        if self.focus_reporting {
            parts.push("focus".to_string());
        }
        if self.bracketed_paste {
            parts.push("bracketed-paste".to_string());
        }
        if self.synchronized_output {
            parts.push("sync-output".to_string());
        }
        if self.alternate_screen {
            parts.push("alt-screen".to_string());
        }
        if self.modify_other_keys > 0 {
            parts.push(format!("modifyOtherKeys={}", self.modify_other_keys));
        }
        if parts.is_empty() {
            "legacy input modes".to_string()
        } else {
            parts.join(", ")
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButtonKind {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    WheelLeft,
    WheelRight,
    Back,
    Forward,
}

impl MouseButtonKind {
    /// Base button code before modifier/motion bits.
    pub fn code(self) -> u32 {
        match self {
            MouseButtonKind::Left => 0,
            MouseButtonKind::Middle => 1,
            MouseButtonKind::Right => 2,
            MouseButtonKind::WheelUp => 64,
            MouseButtonKind::WheelDown => 65,
            MouseButtonKind::WheelLeft => 66,
            MouseButtonKind::WheelRight => 67,
            MouseButtonKind::Back => 128,
            MouseButtonKind::Forward => 129,
        }
    }
    pub fn is_wheel(self) -> bool {
        matches!(
            self,
            MouseButtonKind::WheelUp
                | MouseButtonKind::WheelDown
                | MouseButtonKind::WheelLeft
                | MouseButtonKind::WheelRight
        )
    }
    fn from_code(code: u32) -> Option<MouseButtonKind> {
        Some(match code {
            0 => MouseButtonKind::Left,
            1 => MouseButtonKind::Middle,
            2 => MouseButtonKind::Right,
            64 => MouseButtonKind::WheelUp,
            65 => MouseButtonKind::WheelDown,
            66 => MouseButtonKind::WheelLeft,
            67 => MouseButtonKind::WheelRight,
            128 => MouseButtonKind::Back,
            129 => MouseButtonKind::Forward,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseEventKind {
    Press,
    Release,
    /// Motion; `button` is the held button, if any.
    Motion,
}

/// One mouse event at 1-based cell coordinates (pixel
/// coordinates additionally, for the 1016 encoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MouseEvent {
    pub button: Option<MouseButtonKind>,
    pub kind: MouseEventKind,
    pub col: u32,
    pub row: u32,
    pub pixel: Option<(u32, u32)>,
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
}

impl MouseEvent {
    pub fn press(button: MouseButtonKind, col: u32, row: u32) -> MouseEvent {
        MouseEvent {
            button: Some(button),
            kind: MouseEventKind::Press,
            col,
            row,
            pixel: None,
            shift: false,
            alt: false,
            ctrl: false,
        }
    }
    fn button_code(&self, encoding: MouseEncoding) -> u32 {
        let mut code = match (self.kind, self.button) {
            // Release in non-SGR encodings cannot name the
            // button: code 3 is "some button released".
            (MouseEventKind::Release, _)
                if encoding != MouseEncoding::Sgr && encoding != MouseEncoding::SgrPixels =>
            {
                3
            }
            (_, Some(button)) => button.code(),
            (_, None) => 3,
        };
        if self.shift {
            code += 4;
        }
        if self.alt {
            code += 8;
        }
        if self.ctrl {
            code += 16;
        }
        if self.kind == MouseEventKind::Motion {
            code += 32;
        }
        code
    }
}

/// Encode one mouse event under `modes`. `None` when the
/// program did not ask for this class of event (tracking off,
/// motion under press-only tracking, motion with no button
/// under button-event tracking, wheel release) or when the
/// chosen encoding cannot express the coordinates (X10 past
/// column/row 223 — refused rather than wrapped, which would
/// click somewhere the user did not).
pub fn encode_mouse(modes: &InputModes, event: &MouseEvent) -> Option<Vec<u8>> {
    match modes.mouse_tracking {
        MouseTracking::Off => return None,
        MouseTracking::Normal => {
            if event.kind == MouseEventKind::Motion {
                return None;
            }
        }
        MouseTracking::ButtonEvent => {
            if event.kind == MouseEventKind::Motion && event.button.is_none() {
                return None;
            }
        }
        MouseTracking::AnyEvent => {}
    }
    if event.kind == MouseEventKind::Release && event.button.map(|b| b.is_wheel()).unwrap_or(false)
    {
        return None;
    }
    // A press with no button would encode as code 3, which
    // every decoder reads as a release; wheel motion is not
    // a report at all. Refuse both instead of lying.
    if event.kind == MouseEventKind::Press && event.button.is_none() {
        return None;
    }
    if event.kind == MouseEventKind::Motion && event.button.map(|b| b.is_wheel()).unwrap_or(false) {
        return None;
    }
    // Coordinates outside the 1-based domain are refused,
    // not clamped: clamping clicks a cell the user did not.
    if !crate::proof2::valid_mouse_coord(event.col) || !crate::proof2::valid_mouse_coord(event.row)
    {
        return None;
    }
    let col = event.col;
    let row = event.row;
    let code = event.button_code(modes.mouse_encoding);
    match modes.mouse_encoding {
        MouseEncoding::X10 => {
            if col > 223 || row > 223 || code > 223 {
                return None;
            }
            Some(vec![
                0x1b,
                b'[',
                b'M',
                (code + 32) as u8,
                (col + 32) as u8,
                (row + 32) as u8,
            ])
        }
        MouseEncoding::Utf8 => {
            let mut out = vec![0x1b, b'[', b'M'];
            for value in [code + 32, col + 32, row + 32] {
                let ch = char::from_u32(value)?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            Some(out)
        }
        MouseEncoding::Sgr => {
            let final_byte = if event.kind == MouseEventKind::Release {
                'm'
            } else {
                'M'
            };
            Some(format!("\x1b[<{code};{col};{row}{final_byte}").into_bytes())
        }
        MouseEncoding::SgrPixels => {
            let (px, py) = event.pixel?;
            if !crate::proof2::valid_mouse_coord(px) || !crate::proof2::valid_mouse_coord(py) {
                return None;
            }
            let final_byte = if event.kind == MouseEventKind::Release {
                'm'
            } else {
                'M'
            };
            Some(format!("\x1b[<{code};{px};{py}{final_byte}").into_bytes())
        }
        MouseEncoding::Urxvt => Some(format!("\x1b[{};{col};{row}M", code + 32).into_bytes()),
    }
}

/// A decoded mouse report (any encoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedMouse {
    pub button: Option<MouseButtonKind>,
    pub kind: MouseEventKind,
    pub col: u32,
    pub row: u32,
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
    pub encoding: MouseEncoding,
}

/// Decode one mouse report. Bounded and total; used by tests
/// and diagnostics (and any future input replay).
pub fn decode_mouse_report(bytes: &[u8]) -> Option<DecodedMouse> {
    if bytes.len() > 64 || bytes.len() < 3 || bytes[0] != 0x1b || bytes[1] != b'[' {
        return None;
    }
    // X10 / UTF-8: ESC [ M Cb Cx Cy
    if bytes[2] == b'M' {
        // X10 is three raw bytes: coordinates past 95 are
        // bytes >= 0x80, which are not valid UTF-8 alone —
        // decoding through `from_utf8` refused this crate's
        // own X10 reports for most of a wide terminal.
        if bytes.len() == 6 {
            let (cb, cx, cy) = (
                u32::from(bytes[3]),
                u32::from(bytes[4]),
                u32::from(bytes[5]),
            );
            if cb < 32 || cx < 33 || cy < 33 {
                return None;
            }
            return decode_code_checked(cb - 32, cx - 32, cy - 32, false, MouseEncoding::X10);
        }
        let rest = std::str::from_utf8(&bytes[3..]).ok()?;
        let mut chars = rest.chars();
        let cb = chars.next()? as u32;
        let cx = chars.next()? as u32;
        let cy = chars.next()? as u32;
        if chars.next().is_some() || cb < 32 || cx < 33 || cy < 33 {
            return None;
        }
        return decode_code_checked(cb - 32, cx - 32, cy - 32, false, MouseEncoding::Utf8);
    }
    let final_byte = *bytes.last()?;
    if final_byte != b'M' && final_byte != b'm' {
        return None;
    }
    let body = std::str::from_utf8(&bytes[2..bytes.len() - 1]).ok()?;
    if let Some(params) = body.strip_prefix('<') {
        let (code, col, row) = parse_three(params)?;
        return decode_code_checked(code, col, row, final_byte == b'm', MouseEncoding::Sgr);
    }
    if final_byte == b'M' {
        let (code, col, row) = parse_three(body)?;
        if code < 32 {
            return None;
        }
        return decode_code_checked(code - 32, col, row, false, MouseEncoding::Urxvt);
    }
    None
}

fn parse_three(params: &str) -> Option<(u32, u32, u32)> {
    let mut parts = params.split(';');
    let mut next = || {
        let raw = parts.next()?;
        if raw.is_empty()
            || raw.len() > 5
            || !raw.bytes().all(|b| b.is_ascii_digit())
            || (raw.len() > 1 && raw.starts_with('0'))
        {
            return None;
        }
        raw.parse::<u32>().ok().filter(|v| *v <= 65_535)
    };
    let triple = (next()?, next()?, next()?);
    if parts.next().is_some() {
        return None;
    }
    Some(triple)
}

/// `decode_code` for untrusted reports: the code must be
/// one a button can produce and the coordinates inside the
/// 1-based domain, else the report is refused whole.
fn decode_code_checked(
    code: u32,
    col: u32,
    row: u32,
    released: bool,
    encoding: MouseEncoding,
) -> Option<DecodedMouse> {
    if !crate::proof2::valid_mouse_code(code)
        || !crate::proof2::valid_mouse_coord(col)
        || !crate::proof2::valid_mouse_coord(row)
    {
        return None;
    }
    // Wheel release is the other report `encode_mouse`
    // refuses to emit; refuse it on decode too so the two
    // directions accept exactly the same reports.
    if released && matches!(code & !(4 | 8 | 16 | 32), 64 | 65 | 66 | 67) {
        return None;
    }
    // SGR release (final m) with the motion bit is likewise
    // a report encode_mouse never emits (proof 14).
    if released && code & 32 != 0 {
        return None;
    }
    Some(decode_code(code, col, row, released, encoding))
}

fn decode_code(
    code: u32,
    col: u32,
    row: u32,
    released: bool,
    encoding: MouseEncoding,
) -> DecodedMouse {
    let motion = code & 32 != 0;
    let base = code & !(4 | 8 | 16 | 32);
    let button = if base == 3 {
        None
    } else {
        MouseButtonKind::from_code(base)
    };
    let kind = if released || (base == 3 && !motion) {
        MouseEventKind::Release
    } else if motion {
        MouseEventKind::Motion
    } else {
        MouseEventKind::Press
    };
    DecodedMouse {
        button,
        kind,
        col,
        row,
        shift: code & 4 != 0,
        alt: code & 8 != 0,
        ctrl: code & 16 != 0,
        encoding,
    }
}

/// `CSI I` / `CSI O` when focus reporting is on, else `None`
/// (sending focus bytes to a program that never asked would
/// type garbage into its input).
pub fn encode_focus(modes: &InputModes, focused: bool) -> Option<Vec<u8>> {
    if !modes.focus_reporting {
        return None;
    }
    Some(if focused {
        b"\x1b[I".to_vec()
    } else {
        b"\x1b[O".to_vec()
    })
}

pub fn decode_focus(bytes: &[u8]) -> Option<bool> {
    match bytes {
        b"\x1b[I" => Some(true),
        b"\x1b[O" => Some(false),
        _ => None,
    }
}

/// Synchronised-output (DECSET 2026) frame state.
///
/// A program sets 2026, redraws, resets 2026; the terminal
/// presents once, atomically. If the reset never comes (crash,
/// `kill -STOP`, a bug), [`SyncOutput::should_defer`] stops
/// deferring after [`SYNC_TIMEOUT_MS`] so the pane cannot
/// freeze on a half-drawn frame forever.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncOutput {
    begun_ms: Option<u64>,
    frames_presented: u64,
    frames_timed_out: u64,
}

impl SyncOutput {
    pub fn new() -> SyncOutput {
        SyncOutput::default()
    }
    /// Mode 2026 set. Re-setting while already in a frame
    /// keeps the original deadline (a program cannot extend
    /// its freeze indefinitely by re-asserting the mode).
    pub fn begin(&mut self, now_ms: u64) {
        if self.begun_ms.is_none() {
            self.begun_ms = Some(now_ms);
        }
    }
    /// Mode 2026 reset: the frame is complete.
    pub fn end(&mut self) {
        if self.begun_ms.take().is_some() {
            self.frames_presented = self.frames_presented.saturating_add(1);
        }
    }
    pub fn in_frame(&self) -> bool {
        self.begun_ms.is_some()
    }
    /// Should rendering defer at `now_ms`? False once the
    /// timeout passes; the caller should then present and
    /// call [`SyncOutput::expire`].
    pub fn should_defer(&self, now_ms: u64) -> bool {
        match self.begun_ms {
            // A regressed clock is a deadline reached, not
            // zero elapsed (proof23): deferring until the
            // clock catches up is the freeze this prevents.
            Some(begun) => now_ms >= begun && now_ms - begun < SYNC_TIMEOUT_MS,
            None => false,
        }
    }
    /// Present a timed-out frame. Returns true when a frame
    /// was actually expired.
    pub fn expire(&mut self, now_ms: u64) -> bool {
        if self.in_frame() && !self.should_defer(now_ms) {
            self.begun_ms = None;
            self.frames_timed_out = self.frames_timed_out.saturating_add(1);
            true
        } else {
            false
        }
    }
    pub fn frames_presented(&self) -> u64 {
        self.frames_presented
    }
    pub fn frames_timed_out(&self) -> u64 {
        self.frames_timed_out
    }
    pub fn reset(&mut self) {
        self.begun_ms = None;
    }
}

/// One thing the tracker recognised in program output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModeEvent {
    /// DECSET/DECRST for one mode (`CSI ? mode h/l`, one
    /// event per mode in a multi-mode sequence).
    DecMode {
        mode: u32,
        set: bool,
    },
    /// DECRQM query `CSI ? mode $ p` — answer from
    /// [`InputModes::decrqm_response`].
    DecrqmQuery {
        mode: u32,
    },
    Kitty(KittyCommand),
    ModifyOtherKeys(ModifyOtherKeysCommand),
    /// `ESC =` / `ESC >` keypad application mode.
    KeypadApplication(bool),
    /// RIS (`ESC c`): every mode resets.
    FullReset,
    /// An OSC payload (without `ESC ]` / terminator), bounded
    /// to [`MAX_TRACKED_OSC_BYTES`], strict UTF-8 only — a
    /// lossy decode would invent titles/notifications the
    /// program never sent.
    Osc(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrackState {
    Ground,
    Esc,
    Csi,
    /// Over-cap CSI: consume parameter/intermediate bytes
    /// to the final byte, then resynchronise. (Reusing the
    /// string state here swallowed everything until an ST
    /// that CSI never sends.)
    CsiOverflow,
    Osc,
    /// DCS/APC/PM/SOS string: consumed to ST, not surfaced.
    String,
    /// Inside an OSC, saw ESC: next byte decides ST vs abort.
    OscEsc,
    /// Inside a non-OSC string, saw ESC.
    StringEsc,
    /// Over-cap OSC: consume to terminator, surface nothing.
    OscOverflow,
    OscOverflowEsc,
    /// ESC ( / ) / * / + / # …: the grid consumes one more
    /// byte as the charset final, even when it is ESC, so
    /// `ESC ( ESC ] …` is ground text, not an OSC.
    Charset,
}

/// Incremental scanner over PTY output. Feed arbitrary chunks;
/// sequences split at any byte are recognised exactly as if
/// they had arrived whole. All buffers are capped; hostile
/// input degrades to dropped sequences, never growth.
#[derive(Clone, Debug)]
pub struct ModeTracker {
    state: TrackState,
    csi: Vec<u8>,
    osc: Vec<u8>,
    dropped_sequences: u64,
}

impl Default for ModeTracker {
    fn default() -> Self {
        ModeTracker::new()
    }
}

impl ModeTracker {
    pub fn new() -> ModeTracker {
        ModeTracker {
            state: TrackState::Ground,
            csi: Vec::new(),
            osc: Vec::new(),
            dropped_sequences: 0,
        }
    }

    /// Sequences dropped for exceeding a cap (diagnostics;
    /// a rising count means a program is flooding strings).
    pub fn dropped_sequences(&self) -> u64 {
        self.dropped_sequences
    }

    pub fn reset(&mut self) {
        self.state = TrackState::Ground;
        self.csi.clear();
        self.osc.clear();
    }

    /// Scan one chunk, returning recognised events in stream
    /// order (capped at [`MAX_EVENTS_PER_FEED`]).
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<ModeEvent> {
        let mut events = Vec::new();
        // Scratch for events past the cap: state still
        // advances, but every unsurfaced event is counted in
        // `dropped_sequences` instead of vanishing silently
        // (a mode/OSC event past the cap otherwise desynced
        // the tracker from the grid with no trace; proof
        // round 6). The scratch is cleared per byte, so it
        // stays bounded by one sequence's event count.
        let mut scratch: Vec<ModeEvent> = Vec::new();
        for &byte in bytes {
            if events.len() >= MAX_EVENTS_PER_FEED {
                scratch.clear();
                self.step(byte, Some(&mut scratch));
                self.dropped_sequences =
                    self.dropped_sequences.saturating_add(scratch.len() as u64);
            } else {
                self.step(byte, Some(&mut events));
            }
        }
        events
    }

    fn step(&mut self, byte: u8, mut events: Option<&mut Vec<ModeEvent>>) {
        match self.state {
            TrackState::Ground => match byte {
                0x1b => self.state = TrackState::Esc,
                // No C1 introducers: the grid prints C1 bytes
                // as text, and 0x80..=0x9f are also UTF-8
                // continuation bytes — honouring them here
                // dispatched modes/notifications for Arabic
                // text the grid only printed (proof round 9;
                // supersedes proof round 2's C1 premise).
                _ => {}
            },
            TrackState::Esc => match byte {
                b'[' => {
                    self.csi.clear();
                    self.state = TrackState::Csi;
                }
                b']' => {
                    self.osc.clear();
                    self.state = TrackState::Osc;
                }
                b'P' | b'_' | b'^' | b'X' => self.state = TrackState::String,
                b'=' | b'>' => {
                    if let Some(events) = events.as_deref_mut() {
                        events.push(ModeEvent::KeypadApplication(byte == b'='));
                    }
                    self.state = TrackState::Ground;
                }
                b'c' => {
                    if let Some(events) = events.as_deref_mut() {
                        events.push(ModeEvent::FullReset);
                    }
                    self.state = TrackState::Ground;
                }
                b'(' | b')' | b'*' | b'+' | b'#' => {
                    self.state = TrackState::Charset;
                }
                // ESC ESC is a dead escape in the grid (the
                // second ESC is its final byte): what
                // follows is ground text, not a sequence.
                // The shell-mark scanner learned the same
                // mirror in proof rounds 6/8.
                _ => self.state = TrackState::Ground,
            },
            TrackState::Csi => match byte {
                0x40..=0x7e => {
                    self.finish_csi(byte, events);
                    self.state = TrackState::Ground;
                }
                // Mirror the grid: ESC and CAN/SUB inside a
                // CSI are parameter bytes there, not aborts,
                // so `CSI … ESC ] …` ends at `]` and the
                // payload is ground text. Aborting here
                // surfaced OSC/mode events for sequences
                // the grid only printed (proof round 8).
                // The poisoned parameter run simply fails
                // the strict mode parsers at the final byte.
                0x18 | 0x1a | 0x1b => {
                    if self.csi.len() >= MAX_TRACKED_CSI_BYTES {
                        self.dropped_sequences = self.dropped_sequences.saturating_add(1);
                        self.csi.clear();
                        self.state = TrackState::CsiOverflow;
                    } else {
                        self.csi.push(byte);
                    }
                }
                0x20..=0x3f => {
                    if self.csi.len() >= MAX_TRACKED_CSI_BYTES {
                        self.dropped_sequences = self.dropped_sequences.saturating_add(1);
                        self.csi.clear();
                        self.state = TrackState::CsiOverflow;
                    } else {
                        self.csi.push(byte);
                    }
                }
                // Every other byte (C0, DEL, high bytes) is
                // parameter payload in the grid and poisons
                // the run; pushing it makes the strict mode
                // parsers refuse at the final byte instead
                // of emitting a mode the grid never set.
                _ => {
                    if self.csi.len() >= MAX_TRACKED_CSI_BYTES {
                        self.dropped_sequences = self.dropped_sequences.saturating_add(1);
                        self.csi.clear();
                        self.state = TrackState::CsiOverflow;
                    } else {
                        self.csi.push(byte);
                    }
                }
            },
            // Over-cap CSI still runs to its final byte in
            // the grid; ESC/CAN inside it start nothing.
            TrackState::CsiOverflow => match byte {
                0x40..=0x7e => self.state = TrackState::Ground,
                _ => {}
            },
            TrackState::Charset => {
                self.state = TrackState::Ground;
            }
            TrackState::Osc => match byte {
                0x07 => {
                    self.finish_osc(events);
                    self.state = TrackState::Ground;
                }
                0x1b => self.state = TrackState::OscEsc,
                0x18 | 0x1a => {
                    self.dropped_sequences = self.dropped_sequences.saturating_add(1);
                    self.state = TrackState::Ground;
                }
                _ => {
                    if self.osc.len() >= MAX_TRACKED_OSC_BYTES {
                        self.dropped_sequences = self.dropped_sequences.saturating_add(1);
                        self.osc.clear();
                        self.state = TrackState::OscOverflow;
                    } else {
                        self.osc.push(byte);
                    }
                }
            },
            TrackState::OscOverflow => match byte {
                0x07 => self.state = TrackState::Ground,
                0x1b => self.state = TrackState::OscOverflowEsc,
                0x18 | 0x1a => self.state = TrackState::Ground,
                _ => {}
            },
            TrackState::String => match byte {
                0x1b => self.state = TrackState::StringEsc,
                0x18 | 0x1a => self.state = TrackState::Ground,
                _ => {}
            },
            TrackState::OscEsc | TrackState::StringEsc | TrackState::OscOverflowEsc => {
                if byte == b'\\' {
                    if self.state == TrackState::OscEsc {
                        self.finish_osc(events);
                    }
                    self.state = TrackState::Ground;
                } else {
                    // ESC not followed by `\` aborts the string
                    // and starts a new escape sequence.
                    self.osc.clear();
                    self.state = TrackState::Esc;
                    self.step(byte, events);
                }
            }
        }
    }

    fn finish_osc(&mut self, events: Option<&mut Vec<ModeEvent>>) {
        // An empty OSC is still an OSC: surfacing it keeps
        // "program sent a string" observable instead of
        // silently swallowing the unit.
        let payload = std::mem::take(&mut self.osc);
        if let Ok(text) = String::from_utf8(payload) {
            if let Some(events) = events {
                events.push(ModeEvent::Osc(text));
            }
        } else {
            self.dropped_sequences = self.dropped_sequences.saturating_add(1);
        }
    }

    fn finish_csi(&mut self, final_byte: u8, events: Option<&mut Vec<ModeEvent>>) {
        let Some(events) = events else {
            self.csi.clear();
            return;
        };
        let body = std::mem::take(&mut self.csi);
        // Rebuild the full sequence for the strict parsers in
        // keyboard.rs (they re-validate framing and caps).
        let mut full = vec![0x1b, b'['];
        full.extend_from_slice(&body);
        full.push(final_byte);
        match final_byte {
            b'h' | b'l' if body.first() == Some(&b'?') => {
                // All-or-nothing: one empty/invalid/duplicate
                // mode refuses the whole sequence instead of
                // applying the well-formed prefix.
                let mut modes: Vec<u32> = Vec::new();
                let mut valid = body.len() > 1;
                for part in body[1..].split(|b| *b == b';') {
                    match parse_mode_param(part) {
                        Some(mode) if !modes.contains(&mode) => modes.push(mode),
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                if !valid {
                    self.dropped_sequences = self.dropped_sequences.saturating_add(1);
                } else {
                    for mode in modes {
                        if events.len() >= MAX_EVENTS_PER_FEED {
                            // The sequence that crosses the
                            // per-feed cap: remaining modes
                            // are dropped *and counted*, like
                            // events past the cap in `feed`
                            // (proof round 6 counted those;
                            // this break was silent).
                            self.dropped_sequences = self.dropped_sequences.saturating_add(1);
                        } else {
                            events.push(ModeEvent::DecMode {
                                mode,
                                set: final_byte == b'h',
                            });
                        }
                    }
                }
            }
            b'p' if body.starts_with(b"?") && body.ends_with(b"$") => {
                if let Some(mode) = parse_mode_param(&body[1..body.len() - 1]) {
                    events.push(ModeEvent::DecrqmQuery { mode });
                }
            }
            b'u' => {
                if let Some(command) = parse_kitty_command(&full) {
                    events.push(ModeEvent::Kitty(command));
                }
            }
            b'm' => {
                if let Some(command) = parse_modify_other_keys(&full) {
                    events.push(ModeEvent::ModifyOtherKeys(command));
                }
            }
            _ => {}
        }
    }
}

/// One DEC mode parameter: canonical decimal, 1..=99999.
/// Empty parameters, leading zeros and mode zero name no
/// mode and refuse the sequence whole.
fn parse_mode_param(raw: &[u8]) -> Option<u32> {
    if raw.is_empty()
        || raw.len() > 5
        || !raw.iter().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw[0] == b'0')
    {
        return None;
    }
    let value: u32 = std::str::from_utf8(raw).ok()?.parse().ok()?;
    if value == 0 || value > 99_999 {
        return None;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sgr_modes() -> InputModes {
        let mut modes = InputModes::new();
        modes.apply_dec_mode(1000, true);
        modes.apply_dec_mode(1006, true);
        modes
    }

    #[test]
    fn dec_modes_apply_and_report() {
        let mut modes = InputModes::new();
        assert!(modes.cursor_visible);
        assert!(modes.apply_dec_mode(1002, true));
        assert_eq!(modes.mouse_tracking, MouseTracking::ButtonEvent);
        assert!(modes.apply_dec_mode(1006, true));
        assert_eq!(modes.mouse_encoding, MouseEncoding::Sgr);
        assert!(modes.apply_dec_mode(1004, true));
        assert!(modes.apply_dec_mode(2026, true));
        assert_eq!(modes.decrqm_status(1004), 1);
        assert_eq!(modes.decrqm_status(2004), 2);
        assert_eq!(modes.decrqm_status(9999), 0);
        assert_eq!(modes.decrqm_response(1004), b"\x1b[?1004;1$y");
        // Resetting tracking/encoding returns to legacy.
        modes.apply_dec_mode(1002, false);
        modes.apply_dec_mode(1006, false);
        assert_eq!(modes.mouse_tracking, MouseTracking::Off);
        assert_eq!(modes.mouse_encoding, MouseEncoding::X10);
        assert!(!modes.apply_dec_mode(31337, true));
        assert!(modes.summary().contains("focus"));
        modes.reset();
        assert_eq!(modes.summary(), "legacy input modes");
        assert!(modes.cursor_visible);
    }

    #[test]
    fn mouse_sgr_press_release_wheel_mods() {
        let modes = sgr_modes();
        let press = MouseEvent::press(MouseButtonKind::Left, 10, 5);
        assert_eq!(encode_mouse(&modes, &press).unwrap(), b"\x1b[<0;10;5M");
        let release = MouseEvent {
            kind: MouseEventKind::Release,
            ..press
        };
        assert_eq!(encode_mouse(&modes, &release).unwrap(), b"\x1b[<0;10;5m");
        let mut wheel = MouseEvent::press(MouseButtonKind::WheelDown, 1, 1);
        wheel.ctrl = true;
        assert_eq!(encode_mouse(&modes, &wheel).unwrap(), b"\x1b[<81;1;1M");
        // Wheel release is not a thing.
        wheel.kind = MouseEventKind::Release;
        assert_eq!(encode_mouse(&modes, &wheel), None);
        // Motion needs a tracking level that includes it.
        let motion = MouseEvent {
            button: Some(MouseButtonKind::Left),
            kind: MouseEventKind::Motion,
            ..press
        };
        assert_eq!(encode_mouse(&modes, &motion), None);
        let mut button_event = modes;
        button_event.apply_dec_mode(1002, true);
        assert_eq!(
            encode_mouse(&button_event, &motion).unwrap(),
            b"\x1b[<32;10;5M"
        );
        let hover = MouseEvent {
            button: None,
            ..motion
        };
        assert_eq!(encode_mouse(&button_event, &hover), None);
        let mut any = modes;
        any.apply_dec_mode(1003, true);
        assert_eq!(encode_mouse(&any, &hover).unwrap(), b"\x1b[<35;10;5M");
        // Tracking off: silence.
        assert_eq!(encode_mouse(&InputModes::new(), &press), None);
    }

    #[test]
    fn mouse_legacy_encodings_and_bounds() {
        let mut modes = InputModes::new();
        modes.apply_dec_mode(1000, true);
        let press = MouseEvent::press(MouseButtonKind::Right, 3, 4);
        assert_eq!(
            encode_mouse(&modes, &press).unwrap(),
            vec![0x1b, b'[', b'M', 34, 35, 36]
        );
        // X10 refuses coordinates it cannot express.
        let far = MouseEvent::press(MouseButtonKind::Left, 500, 4);
        assert_eq!(encode_mouse(&modes, &far), None);
        // Release loses the button identity in X10 (code 3).
        let release = MouseEvent {
            kind: MouseEventKind::Release,
            ..press
        };
        assert_eq!(encode_mouse(&modes, &release).unwrap()[3], 35);
        // UTF-8 encoding carries wide coordinates.
        modes.apply_dec_mode(1005, true);
        let bytes = encode_mouse(&modes, &far).unwrap();
        let decoded = decode_mouse_report(&bytes).unwrap();
        assert_eq!(decoded.col, 500);
        assert_eq!(decoded.encoding, MouseEncoding::Utf8);
        // urxvt decimal form.
        modes.apply_dec_mode(1015, true);
        assert_eq!(encode_mouse(&modes, &press).unwrap(), b"\x1b[34;3;4M");
        // SGR-pixels needs pixel coordinates.
        modes.apply_dec_mode(1016, true);
        assert_eq!(encode_mouse(&modes, &press), None);
        let mut pixel = press;
        pixel.pixel = Some((120, 48));
        assert_eq!(encode_mouse(&modes, &pixel).unwrap(), b"\x1b[<2;120;48M");
    }

    #[test]
    fn mouse_decode_round_trips() {
        for raw in [
            &b"\x1b[<0;10;5M"[..],
            b"\x1b[<0;10;5m",
            b"\x1b[<65;1;1M",
            b"\x1b[34;3;4M",
        ] {
            let decoded = decode_mouse_report(raw).unwrap();
            assert!(decoded.col >= 1 && decoded.row >= 1);
        }
        let release = decode_mouse_report(b"\x1b[<2;3;4m").unwrap();
        assert_eq!(release.button, Some(MouseButtonKind::Right));
        assert_eq!(release.kind, MouseEventKind::Release);
        let x10 = decode_mouse_report(&[0x1b, b'[', b'M', 32, 42, 37]).unwrap();
        assert_eq!(x10.button, Some(MouseButtonKind::Left));
        assert_eq!((x10.col, x10.row), (10, 5));
        for bad in [
            &b"\x1b[<0;10M"[..],
            b"\x1b[<0;10;5x",
            b"hello",
            b"\x1b[M\x20",
        ] {
            assert_eq!(decode_mouse_report(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn focus_reporting_gated() {
        let mut modes = InputModes::new();
        assert_eq!(encode_focus(&modes, true), None);
        modes.apply_dec_mode(1004, true);
        assert_eq!(encode_focus(&modes, true).unwrap(), b"\x1b[I");
        assert_eq!(encode_focus(&modes, false).unwrap(), b"\x1b[O");
        assert_eq!(decode_focus(b"\x1b[I"), Some(true));
        assert_eq!(decode_focus(b"\x1b[O"), Some(false));
        assert_eq!(decode_focus(b"\x1b[A"), None);
    }

    #[test]
    fn sync_output_timeout_and_no_extension() {
        let mut sync = SyncOutput::new();
        assert!(!sync.should_defer(0));
        sync.begin(100);
        assert!(sync.should_defer(100));
        assert!(sync.should_defer(100 + SYNC_TIMEOUT_MS - 1));
        assert!(!sync.should_defer(100 + SYNC_TIMEOUT_MS));
        // Re-asserting does not extend the deadline.
        sync.begin(100 + SYNC_TIMEOUT_MS - 1);
        assert!(!sync.should_defer(100 + SYNC_TIMEOUT_MS));
        assert!(sync.expire(100 + SYNC_TIMEOUT_MS));
        assert_eq!(sync.frames_timed_out(), 1);
        assert!(!sync.expire(200 + SYNC_TIMEOUT_MS));
        sync.begin(5000);
        sync.end();
        assert_eq!(sync.frames_presented(), 1);
        assert!(!sync.in_frame());
    }

    #[test]
    fn tracker_recognises_modes_kitty_osc() {
        let mut tracker = ModeTracker::new();
        let events = tracker
            .feed(b"\x1b[?1000;1006h\x1b[>1u\x1b]9;Build done\x07\x1b[?2026$p\x1b[>4;2m\x1b=\x1bc");
        assert_eq!(
            events,
            vec![
                ModeEvent::DecMode {
                    mode: 1000,
                    set: true
                },
                ModeEvent::DecMode {
                    mode: 1006,
                    set: true
                },
                ModeEvent::Kitty(KittyCommand::Push(
                    crate::keyboard::KittyFlags::DISAMBIGUATE
                )),
                ModeEvent::Osc("9;Build done".to_string()),
                ModeEvent::DecrqmQuery { mode: 2026 },
                ModeEvent::ModifyOtherKeys(ModifyOtherKeysCommand::Set(
                    crate::keyboard::ModifyOtherKeys(2)
                )),
                ModeEvent::KeypadApplication(true),
                ModeEvent::FullReset,
            ]
        );
    }

    #[test]
    fn tracker_split_chunks_match_whole() {
        let stream: &[u8] = b"text\x1b[?1004h\x1b]777;notify;Title;Body\x1b\\\x1b[?1004l\x1b[<u";
        let whole = ModeTracker::new().feed(stream);
        for split in 0..stream.len() {
            let mut tracker = ModeTracker::new();
            let mut events = tracker.feed(&stream[..split]);
            events.extend(tracker.feed(&stream[split..]));
            assert_eq!(events, whole, "split at {split}");
        }
        // Byte-at-a-time too.
        let mut tracker = ModeTracker::new();
        let mut events = Vec::new();
        for byte in stream {
            events.extend(tracker.feed(&[*byte]));
        }
        assert_eq!(events, whole);
    }

    #[test]
    fn tracker_hostile_input_is_bounded() {
        let mut tracker = ModeTracker::new();
        // Unterminated OSC flood, then a valid mode after BEL.
        let mut flood = b"\x1b]9;".to_vec();
        flood.extend(std::iter::repeat(b'x').take(1_000_000));
        let events = tracker.feed(&flood);
        assert!(events.is_empty());
        assert!(tracker.dropped_sequences() >= 1);
        let events = tracker.feed(b"\x07\x1b[?1004h");
        assert_eq!(
            events,
            vec![ModeEvent::DecMode {
                mode: 1004,
                set: true
            }]
        );
        // CSI parameter flood resynchronises.
        let mut flood = b"\x1b[".to_vec();
        flood.extend(std::iter::repeat(b'9').take(100_000));
        flood.extend_from_slice(b"m\x1b[?1004l");
        let events = tracker.feed(&flood);
        assert_eq!(
            events,
            vec![ModeEvent::DecMode {
                mode: 1004,
                set: false
            }]
        );
        // Invalid UTF-8 OSC payload is dropped, not lossy.
        let events = tracker.feed(b"\x1b]9;\xff\xfe\x07");
        assert!(events.is_empty());
        // CAN inside a CSI is a parameter byte in the
        // grid, not an abort: the CSI ends at the `[`
        // final byte and `?1006h` is ground text, so no
        // mode is dispatched for a sequence the grid only
        // printed (proof round 8). A fresh sequence after
        // a real final byte still parses.
        let events = tracker.feed(b"\x1b[?1004\x18\x1b[?1006h");
        assert_eq!(events, vec![]);
        let events = tracker.feed(b"\x1b[?1006h");
        assert_eq!(
            events,
            vec![ModeEvent::DecMode {
                mode: 1006,
                set: true
            }]
        );
        // Random bytes never panic and never flood events.
        let mut state = 0x9e37_79b9u32;
        for _ in 0..200 {
            let chunk: Vec<u8> = (0..512)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
                .collect();
            assert!(tracker.feed(&chunk).len() <= MAX_EVENTS_PER_FEED);
        }
    }

    #[test]
    fn tracker_string_sequences_do_not_leak_osc() {
        let mut tracker = ModeTracker::new();
        // Sixel DCS and kitty APC payloads containing OSC-like
        // bytes must not surface as OSC events.
        let events = tracker.feed(b"\x1bPq#0;2;0;0;0\x1b\\\x1b_Ga=T;AAAA\x1b\\\x1b[?1004h");
        assert_eq!(
            events,
            vec![ModeEvent::DecMode {
                mode: 1004,
                set: true
            }]
        );
    }
    #[test]
    fn layered_mouse_modes_restore_on_reset() {
        let mut modes = InputModes::new();
        modes.apply_dec_mode(1000, true);
        modes.apply_dec_mode(1003, true);
        assert_eq!(modes.mouse_tracking, MouseTracking::AnyEvent);
        // Resetting the top layer restores the one beneath;
        // it does not drop tracking while 1000 is still set.
        modes.apply_dec_mode(1003, false);
        assert_eq!(modes.mouse_tracking, MouseTracking::Normal);
        assert_eq!(modes.decrqm_status(1000), 1);
        assert_eq!(modes.decrqm_status(1003), 2);
        modes.apply_dec_mode(1000, false);
        assert_eq!(modes.mouse_tracking, MouseTracking::Off);

        modes.apply_dec_mode(1006, true);
        modes.apply_dec_mode(1016, true);
        assert_eq!(modes.mouse_encoding, MouseEncoding::SgrPixels);
        assert_eq!(modes.decrqm_status(1006), 1);
        modes.apply_dec_mode(1016, false);
        assert_eq!(modes.mouse_encoding, MouseEncoding::Sgr);
        // Re-setting a buried mode brings it back on top.
        modes.apply_dec_mode(1015, true);
        assert_eq!(modes.mouse_encoding, MouseEncoding::Urxvt);
        modes.apply_dec_mode(1006, true);
        assert_eq!(modes.mouse_encoding, MouseEncoding::Sgr);
        modes.apply_dec_mode(1006, false);
        assert_eq!(modes.mouse_encoding, MouseEncoding::Urxvt);
        // Resetting a mode that was never set is a no-op.
        modes.apply_dec_mode(1005, false);
        assert_eq!(modes.mouse_encoding, MouseEncoding::Urxvt);
    }
}
