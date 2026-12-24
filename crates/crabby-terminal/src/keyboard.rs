//! Kitty keyboard protocol + xterm `modifyOtherKeys` (Leap-6).
//!
//! `capabilities.rs` (Leap-5) can *name* these features and
//! `vt.rs` can classify the sequences, but nothing in the crate
//! could negotiate or speak them: a program that pushed kitty
//! flags (`CSI > flags u`) got legacy bytes back, so Ctrl+I was
//! indistinguishable from Tab and key releases were invisible.
//! This module is the missing data layer:
//!
//! - [`KittyFlags`] / [`KittyStack`]: the progressive-enhancement
//!   flag set and the push/pop/set stack programs drive with
//!   `CSI > … u`, `CSI < … u`, `CSI = … ; mode u`, `CSI ? u`.
//! - [`parse_kitty_command`] / [`parse_modify_other_keys`]:
//!   strict, bounded parsing of those control sequences from
//!   hostile program output. Oversized parameters, unknown
//!   modes and malformed shapes are refused (`None`), never
//!   clamped into a different request.
//! - [`encode_report`]: one key event to kitty wire bytes,
//!   honouring exactly the flags the program asked for (event
//!   types, alternate keys, associated text). With no flags it
//!   returns `None` so the legacy encoder in `session.rs`
//!   keeps owning the bytes.
//! - [`decode_report`]: the inverse, for tests, diagnostics and
//!   any future input-replay path. Bounded and total: arbitrary
//!   bytes yield `None`, never a panic or a huge allocation.
//!
//! Wire grammar (kitty keyboard protocol):
//! `CSI unicode-key-code[:shifted[:base-layout]]
//!      [; modifiers[:event-type] [; text-codepoints]] u`
//! where `modifiers` is `1 + shift(1) + alt(2) + ctrl(4) +
//! super(8) + hyper(16) + meta(32) + caps-lock(64) +
//! num-lock(128)` and event types are press=1, repeat=2,
//! release=3.

/// Deepest kitty flag stack retained. Programs that push in a
/// loop (or a hostile stream that does) cannot grow this
/// without bound; pushes past the cap replace the top entry,
/// which keeps the *current* flags correct for the innermost
/// program even when its bookkeeping is broken.
pub const MAX_KITTY_STACK: usize = 16;
/// Largest parameter value accepted in a kitty/modifyOtherKeys
/// control sequence: the largest Unicode scalar, because the
/// codepoint parameter legitimately reaches it (a round
/// 1_000_000 cap made `encode_report` emit reports for
/// U+100000..=U+10FFFF that `decode_report` refused; proof
/// round 6). Other parameters are range-checked downstream.
pub const MAX_CONTROL_PARAM: u32 = 0x10_FFFF;
/// Associated-text codepoints retained in one report.
pub const MAX_TEXT_CODEPOINTS: usize = 32;
/// Parameter groups (`;`-separated) accepted by [`decode_report`].
pub const MAX_REPORT_GROUPS: usize = 4;

/// Kitty progressive-enhancement flags (five defined bits).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KittyFlags(u8);

impl KittyFlags {
    /// `0b00001`: report `CSI … u` for keys legacy encoding
    /// cannot distinguish (Ctrl+I vs Tab, Ctrl+[ vs Esc, …).
    pub const DISAMBIGUATE: KittyFlags = KittyFlags(0b0_0001);
    /// `0b00010`: report repeat and release events, not just
    /// presses.
    pub const REPORT_EVENT_TYPES: KittyFlags = KittyFlags(0b0_0010);
    /// `0b00100`: include shifted / base-layout alternate keys.
    pub const REPORT_ALTERNATE_KEYS: KittyFlags = KittyFlags(0b0_0100);
    /// `0b01000`: report *every* key as an escape sequence,
    /// including plain text keys.
    pub const REPORT_ALL_KEYS: KittyFlags = KittyFlags(0b0_1000);
    /// `0b10000`: include the text the key produced.
    pub const REPORT_ASSOCIATED_TEXT: KittyFlags = KittyFlags(0b1_0000);
    /// Every defined bit; unknown bits are masked off on input
    /// so a future flag cannot be silently half-honoured.
    pub const ALL: KittyFlags = KittyFlags(0b1_1111);
    pub const NONE: KittyFlags = KittyFlags(0);

    /// Flags from a wire value; unknown bits are dropped.
    pub fn from_bits(bits: u32) -> KittyFlags {
        KittyFlags((bits & KittyFlags::ALL.0 as u32) as u8)
    }
    /// Wire parsing: unknown flag bits are refused, never
    /// masked into a different request (proof 13).
    pub fn from_bits_checked(bits: u32) -> Option<KittyFlags> {
        if bits & !(KittyFlags::ALL.0 as u32) != 0 {
            return None;
        }
        Some(KittyFlags(bits as u8))
    }
    pub fn bits(self) -> u32 {
        self.0 as u32
    }
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub fn contains(self, other: KittyFlags) -> bool {
        self.0 & other.0 == other.0
    }
    pub fn union(self, other: KittyFlags) -> KittyFlags {
        KittyFlags(self.0 | other.0)
    }
    pub fn without(self, other: KittyFlags) -> KittyFlags {
        KittyFlags(self.0 & !other.0)
    }
    /// Human-readable flag names, for status/diagnostic text.
    pub fn names(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (flag, name) in [
            (KittyFlags::DISAMBIGUATE, "disambiguate"),
            (KittyFlags::REPORT_EVENT_TYPES, "event-types"),
            (KittyFlags::REPORT_ALTERNATE_KEYS, "alternate-keys"),
            (KittyFlags::REPORT_ALL_KEYS, "all-keys"),
            (KittyFlags::REPORT_ASSOCIATED_TEXT, "associated-text"),
        ] {
            if self.contains(flag) {
                out.push(name);
            }
        }
        out
    }
}

/// How `CSI = flags ; mode u` combines with the current flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KittySetMode {
    /// Mode 1 (default): replace.
    Replace,
    /// Mode 2: bitwise OR (set the named bits).
    Or,
    /// Mode 3: bitwise AND-NOT (clear the named bits).
    AndNot,
}

/// One kitty control sequence from program output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KittyCommand {
    /// `CSI > flags u`
    Push(KittyFlags),
    /// `CSI < [count] u` (count defaults to 1)
    Pop(u32),
    /// `CSI = flags [; mode] u`
    Set(KittyFlags, KittySetMode),
    /// `CSI ? u` — answer with [`KittyStack::query_response`].
    Query,
}

/// The flag stack. The current flags are the top entry, or
/// [`KittyFlags::NONE`] when the stack is empty (legacy mode).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KittyStack {
    stack: Vec<KittyFlags>,
}

impl KittyStack {
    pub fn new() -> KittyStack {
        KittyStack { stack: Vec::new() }
    }
    pub fn current(&self) -> KittyFlags {
        self.stack.last().copied().unwrap_or(KittyFlags::NONE)
    }
    pub fn depth(&self) -> usize {
        self.stack.len()
    }
    pub fn push(&mut self, flags: KittyFlags) {
        if self.stack.len() >= MAX_KITTY_STACK {
            // Keep the innermost flags right; drop the oldest
            // saved state instead of refusing the push (a
            // refusal would leave the program speaking a
            // protocol we are not answering in).
            self.stack.remove(0);
        }
        self.stack.push(flags);
    }
    /// Pop up to `count` entries; popping an empty stack is a
    /// no-op, matching kitty (programs pop defensively).
    pub fn pop(&mut self, count: u32) {
        let n = (count as usize).min(self.stack.len());
        self.stack.truncate(self.stack.len() - n);
    }
    pub fn set(&mut self, flags: KittyFlags, mode: KittySetMode) {
        let next = match mode {
            KittySetMode::Replace => flags,
            KittySetMode::Or => self.current().union(flags),
            KittySetMode::AndNot => self.current().without(flags),
        };
        match self.stack.last_mut() {
            Some(top) => *top = next,
            None => self.stack.push(next),
        }
    }
    /// Apply a parsed command. Returns the query response bytes
    /// for [`KittyCommand::Query`], `None` otherwise.
    pub fn apply(&mut self, command: KittyCommand) -> Option<Vec<u8>> {
        match command {
            KittyCommand::Push(flags) => {
                self.push(flags);
                None
            }
            KittyCommand::Pop(count) => {
                self.pop(count);
                None
            }
            KittyCommand::Set(flags, mode) => {
                self.set(flags, mode);
                None
            }
            KittyCommand::Query => Some(self.query_response()),
        }
    }
    /// `CSI ? flags u` — the answer to `CSI ? u`.
    pub fn query_response(&self) -> Vec<u8> {
        format!("\x1b[?{}u", self.current().bits()).into_bytes()
    }
    /// Full reset (RIS / new session): legacy mode.
    pub fn reset(&mut self) {
        self.stack.clear();
    }
}

/// Parse one kitty control sequence. Accepts the full sequence
/// (`ESC [ … u`); anything else — wrong final byte, missing
/// prefix byte, oversized or empty parameters where a value is
/// required, an unknown set-mode — is `None`.
pub fn parse_kitty_command(bytes: &[u8]) -> Option<KittyCommand> {
    let body = csi_body(bytes, b'u')?;
    let (prefix, params) = body.split_first()?;
    match prefix {
        b'>' => Some(KittyCommand::Push(KittyFlags::from_bits_checked(
            parse_param(params)?,
        )?)),
        b'<' => {
            if params.is_empty() {
                Some(KittyCommand::Pop(1))
            } else {
                match parse_param(params)? {
                    0 => None,
                    count => Some(KittyCommand::Pop(count)),
                }
            }
        }
        b'=' => {
            let mut parts = params.split(|b| *b == b';');
            let flags = KittyFlags::from_bits_checked(parse_param(parts.next()?)?)?;
            let mode = match parts.next() {
                None => KittySetMode::Replace,
                Some(raw) => match parse_param(raw)? {
                    1 => KittySetMode::Replace,
                    2 => KittySetMode::Or,
                    3 => KittySetMode::AndNot,
                    _ => return None,
                },
            };
            if parts.next().is_some() {
                return None;
            }
            Some(KittyCommand::Set(flags, mode))
        }
        b'?' if params.is_empty() => Some(KittyCommand::Query),
        _ => None,
    }
}

/// xterm `modifyOtherKeys` level: 0 = legacy, 1 = report
/// modified keys that legacy cannot express, 2 = report every
/// modified key as `CSI 27 ; modifiers ; codepoint ~`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModifyOtherKeys(pub u8);

impl ModifyOtherKeys {
    pub const OFF: ModifyOtherKeys = ModifyOtherKeys(0);
    pub fn level(self) -> u8 {
        // Forged levels past 2 are not clamped into a working
        // level 2; they are off, and query_response says so.
        if self.0 <= 2 {
            self.0
        } else {
            0
        }
    }
    pub fn is_on(self) -> bool {
        self.level() > 0
    }
    /// Answer to the `CSI ? 4 m` query: `CSI > 4 ; level m`.
    pub fn query_response(self) -> Vec<u8> {
        format!("\x1b[>4;{}m", self.level()).into_bytes()
    }
}

/// What a `CSI … m` sequence asks for, when it is a
/// modifyOtherKeys control rather than SGR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModifyOtherKeysCommand {
    /// `CSI > 4 ; level m` (level clamped to 0..=2 by refusal:
    /// a level above 2 is not a level xterm defines, so the
    /// whole sequence is refused rather than guessed at).
    Set(ModifyOtherKeys),
    /// `CSI ? 4 m`
    Query,
}

pub fn parse_modify_other_keys(bytes: &[u8]) -> Option<ModifyOtherKeysCommand> {
    let body = csi_body(bytes, b'm')?;
    let (prefix, params) = body.split_first()?;
    match prefix {
        b'>' => {
            let mut parts = params.split(|b| *b == b';');
            if parse_param(parts.next()?)? != 4 {
                return None;
            }
            let level = parse_param(parts.next()?)?;
            if parts.next().is_some() || level > 2 {
                return None;
            }
            Some(ModifyOtherKeysCommand::Set(ModifyOtherKeys(level as u8)))
        }
        b'?' => {
            if parse_param(params)? == 4 {
                Some(ModifyOtherKeysCommand::Query)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Modifier state for one key event, kitty bit order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyMods {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
    pub super_key: bool,
    pub hyper: bool,
    pub meta: bool,
    pub caps_lock: bool,
    pub num_lock: bool,
}

impl KeyMods {
    pub const NONE: KeyMods = KeyMods {
        shift: false,
        alt: false,
        ctrl: false,
        super_key: false,
        hyper: false,
        meta: false,
        caps_lock: false,
        num_lock: false,
    };
    /// Wire value: `1 + shift + 2·alt + 4·ctrl + 8·super +
    /// 16·hyper + 32·meta + 64·caps + 128·num`.
    pub fn modifier_param(self) -> u32 {
        1 + self.shift as u32
            + 2 * self.alt as u32
            + 4 * self.ctrl as u32
            + 8 * self.super_key as u32
            + 16 * self.hyper as u32
            + 32 * self.meta as u32
            + 64 * self.caps_lock as u32
            + 128 * self.num_lock as u32
    }
    /// Inverse of [`KeyMods::modifier_param`]. Values outside
    /// `1..=256` are refused.
    pub fn from_modifier_param(param: u32) -> Option<KeyMods> {
        if param == 0 || param > 256 {
            return None;
        }
        let bits = param - 1;
        Some(KeyMods {
            shift: bits & 1 != 0,
            alt: bits & 2 != 0,
            ctrl: bits & 4 != 0,
            super_key: bits & 8 != 0,
            hyper: bits & 16 != 0,
            meta: bits & 32 != 0,
            caps_lock: bits & 64 != 0,
            num_lock: bits & 128 != 0,
        })
    }
    /// True when a modifier legacy encoding would mangle or
    /// drop is present (everything except plain shift on a
    /// text key).
    pub fn needs_disambiguation(self) -> bool {
        self.alt || self.ctrl || self.super_key || self.hyper || self.meta
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum KeyEventType {
    #[default]
    Press,
    Repeat,
    Release,
}

impl KeyEventType {
    pub fn code(self) -> u32 {
        match self {
            KeyEventType::Press => 1,
            KeyEventType::Repeat => 2,
            KeyEventType::Release => 3,
        }
    }
    pub fn from_code(code: u32) -> Option<KeyEventType> {
        match code {
            1 => Some(KeyEventType::Press),
            2 => Some(KeyEventType::Repeat),
            3 => Some(KeyEventType::Release),
            _ => None,
        }
    }
}

/// Functional (non-text) keys and their kitty codepoints.
/// Values follow the kitty protocol's functional-key table
/// (private-use range starting at 57344).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FunctionalKey {
    Escape,
    Enter,
    Tab,
    Backspace,
    Insert,
    Delete,
    Left,
    Right,
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    CapsLock,
    ScrollLock,
    NumLock,
    PrintScreen,
    Pause,
    Menu,
    /// F1..=F35.
    F(u8),
    Keypad0,
    Keypad1,
    Keypad2,
    Keypad3,
    Keypad4,
    Keypad5,
    Keypad6,
    Keypad7,
    Keypad8,
    Keypad9,
    KeypadDecimal,
    KeypadDivide,
    KeypadMultiply,
    KeypadSubtract,
    KeypadAdd,
    KeypadEnter,
    KeypadEqual,
    KeypadSeparator,
    KeypadLeft,
    KeypadRight,
    KeypadUp,
    KeypadDown,
    KeypadPageUp,
    KeypadPageDown,
    KeypadHome,
    KeypadEnd,
    KeypadInsert,
    KeypadDelete,
    KeypadBegin,
    MediaPlay,
    MediaPause,
    MediaPlayPause,
    MediaReverse,
    MediaStop,
    MediaFastForward,
    MediaRewind,
    MediaTrackNext,
    MediaTrackPrevious,
    MediaRecord,
    VolumeLower,
    VolumeRaise,
    VolumeMute,
    LeftShift,
    LeftControl,
    LeftAlt,
    LeftSuper,
    LeftHyper,
    LeftMeta,
    RightShift,
    RightControl,
    RightAlt,
    RightSuper,
    RightHyper,
    RightMeta,
    IsoLevel3Shift,
    IsoLevel5Shift,
}

impl FunctionalKey {
    pub fn codepoint(self) -> u32 {
        use FunctionalKey::*;
        match self {
            Escape => 27,
            Enter => 13,
            Tab => 9,
            Backspace => 127,
            Insert => 57348,
            Delete => 57349,
            Left => 57350,
            Right => 57351,
            Up => 57352,
            Down => 57353,
            PageUp => 57354,
            PageDown => 57355,
            Home => 57356,
            End => 57357,
            CapsLock => 57358,
            ScrollLock => 57359,
            NumLock => 57360,
            PrintScreen => 57361,
            Pause => 57362,
            Menu => 57363,
            // Forged F(0)/F(36+) are not F1/F35: codepoint
            // 0 is invalid, so encoders refuse the report
            // instead of sending a different key (proof 16).
            F(n) if (1..=35).contains(&n) => 57363 + n as u32,
            F(_) => 0,
            Keypad0 => 57399,
            Keypad1 => 57400,
            Keypad2 => 57401,
            Keypad3 => 57402,
            Keypad4 => 57403,
            Keypad5 => 57404,
            Keypad6 => 57405,
            Keypad7 => 57406,
            Keypad8 => 57407,
            Keypad9 => 57408,
            KeypadDecimal => 57409,
            KeypadDivide => 57410,
            KeypadMultiply => 57411,
            KeypadSubtract => 57412,
            KeypadAdd => 57413,
            KeypadEnter => 57414,
            KeypadEqual => 57415,
            KeypadSeparator => 57416,
            KeypadLeft => 57417,
            KeypadRight => 57418,
            KeypadUp => 57419,
            KeypadDown => 57420,
            KeypadPageUp => 57421,
            KeypadPageDown => 57422,
            KeypadHome => 57423,
            KeypadEnd => 57424,
            KeypadInsert => 57425,
            KeypadDelete => 57426,
            KeypadBegin => 57427,
            MediaPlay => 57428,
            MediaPause => 57429,
            MediaPlayPause => 57430,
            MediaReverse => 57431,
            MediaStop => 57432,
            MediaFastForward => 57433,
            MediaRewind => 57434,
            MediaTrackNext => 57435,
            MediaTrackPrevious => 57436,
            MediaRecord => 57437,
            VolumeLower => 57438,
            VolumeRaise => 57439,
            VolumeMute => 57440,
            LeftShift => 57441,
            LeftControl => 57442,
            LeftAlt => 57443,
            LeftSuper => 57444,
            LeftHyper => 57445,
            LeftMeta => 57446,
            RightShift => 57447,
            RightControl => 57448,
            RightAlt => 57449,
            RightSuper => 57450,
            RightHyper => 57451,
            RightMeta => 57452,
            IsoLevel3Shift => 57453,
            IsoLevel5Shift => 57454,
        }
    }

    pub fn from_codepoint(codepoint: u32) -> Option<FunctionalKey> {
        use FunctionalKey::*;
        Some(match codepoint {
            27 => Escape,
            13 => Enter,
            9 => Tab,
            127 => Backspace,
            57348 => Insert,
            57349 => Delete,
            57350 => Left,
            57351 => Right,
            57352 => Up,
            57353 => Down,
            57354 => PageUp,
            57355 => PageDown,
            57356 => Home,
            57357 => End,
            57358 => CapsLock,
            57359 => ScrollLock,
            57360 => NumLock,
            57361 => PrintScreen,
            57362 => Pause,
            57363 => Menu,
            57364..=57398 => F((codepoint - 57363) as u8),
            57399 => Keypad0,
            57400 => Keypad1,
            57401 => Keypad2,
            57402 => Keypad3,
            57403 => Keypad4,
            57404 => Keypad5,
            57405 => Keypad6,
            57406 => Keypad7,
            57407 => Keypad8,
            57408 => Keypad9,
            57409 => KeypadDecimal,
            57410 => KeypadDivide,
            57411 => KeypadMultiply,
            57412 => KeypadSubtract,
            57413 => KeypadAdd,
            57414 => KeypadEnter,
            57415 => KeypadEqual,
            57416 => KeypadSeparator,
            57417 => KeypadLeft,
            57418 => KeypadRight,
            57419 => KeypadUp,
            57420 => KeypadDown,
            57421 => KeypadPageUp,
            57422 => KeypadPageDown,
            57423 => KeypadHome,
            57424 => KeypadEnd,
            57425 => KeypadInsert,
            57426 => KeypadDelete,
            57427 => KeypadBegin,
            57428 => MediaPlay,
            57429 => MediaPause,
            57430 => MediaPlayPause,
            57431 => MediaReverse,
            57432 => MediaStop,
            57433 => MediaFastForward,
            57434 => MediaRewind,
            57435 => MediaTrackNext,
            57436 => MediaTrackPrevious,
            57437 => MediaRecord,
            57438 => VolumeLower,
            57439 => VolumeRaise,
            57440 => VolumeMute,
            57441 => LeftShift,
            57442 => LeftControl,
            57443 => LeftAlt,
            57444 => LeftSuper,
            57445 => LeftHyper,
            57446 => LeftMeta,
            57447 => RightShift,
            57448 => RightControl,
            57449 => RightAlt,
            57450 => RightSuper,
            57451 => RightHyper,
            57452 => RightMeta,
            57453 => IsoLevel3Shift,
            57454 => IsoLevel5Shift,
            _ => return None,
        })
    }

    /// Modifier keys themselves are only reported when the
    /// program asked for all keys; reporting them under plain
    /// disambiguation would flood legacy-aware programs.
    pub fn is_modifier_key(self) -> bool {
        use FunctionalKey::*;
        matches!(
            self,
            LeftShift
                | LeftControl
                | LeftAlt
                | LeftSuper
                | LeftHyper
                | LeftMeta
                | RightShift
                | RightControl
                | RightAlt
                | RightSuper
                | RightHyper
                | RightMeta
                | IsoLevel3Shift
                | IsoLevel5Shift
                | CapsLock
                | NumLock
                | ScrollLock
        )
    }
}

/// One key event to report (or one decoded from the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyReport {
    /// Unicode codepoint of the unshifted key, or a functional
    /// codepoint (see [`FunctionalKey`]).
    pub codepoint: u32,
    /// Shifted alternate, when known and requested.
    pub shifted: Option<u32>,
    /// Base-layout alternate, when known and requested.
    pub base_layout: Option<u32>,
    pub mods: KeyMods,
    pub event: KeyEventType,
    /// Text the key produced (associated text), when requested.
    pub text: Option<String>,
}

impl KeyReport {
    pub fn new(codepoint: u32, mods: KeyMods) -> KeyReport {
        KeyReport {
            codepoint,
            shifted: None,
            base_layout: None,
            mods,
            event: KeyEventType::Press,
            text: None,
        }
    }
    pub fn functional(key: FunctionalKey, mods: KeyMods) -> KeyReport {
        KeyReport::new(key.codepoint(), mods)
    }
    pub fn is_functional(&self) -> bool {
        FunctionalKey::from_codepoint(self.codepoint).is_some()
    }
}

/// Encode one key event under `flags`. `None` means "not
/// reported under these flags — use the legacy encoding (or
/// send nothing, for a release legacy cannot express)".
///
/// Rules, per the protocol's progressive enhancement:
/// - No flags: always `None`.
/// - Repeat/release need [`KittyFlags::REPORT_EVENT_TYPES`].
/// - A plain text press (no disambiguating modifier) is only
///   an escape sequence under
///   [`KittyFlags::REPORT_ALL_KEYS`]; otherwise the caller
///   sends the text itself.
/// - Functional keys and modified keys are escape sequences
///   whenever any flag is on; modifier keys themselves need
///   REPORT_ALL_KEYS.
/// - Alternate keys and associated text are included only
///   when their flags are on; associated text has control
///   characters stripped (except tab/enter, which are text a
///   key can legitimately produce) and is capped.
pub fn encode_report(report: &KeyReport, flags: KittyFlags) -> Option<Vec<u8>> {
    // Same domain decode accepts: surrogates and other
    // non-scalar values are not keys, however they arrived.
    if flags.is_empty() || !valid_codepoint(report.codepoint) {
        return None;
    }
    // Invalid alternate codepoints refuse the report whole
    // rather than being silently dropped (proof 14): the
    // decoder refuses them, so the encoder must not emit a
    // report that pretends they were never there.
    if report.shifted.is_some_and(|c| !valid_codepoint(c))
        || report.base_layout.is_some_and(|c| !valid_codepoint(c))
    {
        return None;
    }
    if report.event != KeyEventType::Press && !flags.contains(KittyFlags::REPORT_EVENT_TYPES) {
        return None;
    }
    let functional = FunctionalKey::from_codepoint(report.codepoint);
    if let Some(key) = functional {
        if key.is_modifier_key() && !flags.contains(KittyFlags::REPORT_ALL_KEYS) {
            return None;
        }
    } else if report.event == KeyEventType::Press
        && !report.mods.needs_disambiguation()
        && !flags.contains(KittyFlags::REPORT_ALL_KEYS)
    {
        return None;
    }
    let mut out = format!("\x1b[{}", report.codepoint);
    if flags.contains(KittyFlags::REPORT_ALTERNATE_KEYS) {
        if let Some(shifted) = report.shifted.filter(|c| valid_codepoint(*c)) {
            out.push_str(&format!(":{shifted}"));
            if let Some(base) = report.base_layout.filter(|c| valid_codepoint(*c)) {
                out.push_str(&format!(":{base}"));
            }
        } else if let Some(base) = report.base_layout.filter(|c| valid_codepoint(*c)) {
            // Empty shifted field: `cp::base`.
            out.push_str(&format!("::{base}"));
        }
    }
    let text: Vec<u32> = if flags.contains(KittyFlags::REPORT_ASSOCIATED_TEXT) {
        report
            .text
            .as_deref()
            .unwrap_or("")
            .chars()
            // Bounded scan: stripping must not walk a
            // hostile megabyte of controls (proof 14).
            .take(4096)
            .filter(|c| {
                (!c.is_control() && !crate::proof2::is_hidden_format(*c))
                    || *c == '\t'
                    || *c == '\r'
            })
            .take(MAX_TEXT_CODEPOINTS)
            .map(|c| c as u32)
            .collect()
    } else {
        Vec::new()
    };
    let mods_param = report.mods.modifier_param();
    if mods_param > 1 || report.event != KeyEventType::Press || !text.is_empty() {
        out.push_str(&format!(";{mods_param}"));
        if report.event != KeyEventType::Press {
            out.push_str(&format!(":{}", report.event.code()));
        }
    }
    if !text.is_empty() {
        let joined: Vec<String> = text.iter().map(|c| c.to_string()).collect();
        out.push_str(&format!(";{}", joined.join(":")));
    }
    out.push('u');
    Some(out.into_bytes())
}

/// Convenience for a character key: builds the report (shifted
/// alternate derived for ASCII letters when shift is held and
/// the caller passes the unshifted char) and encodes it.
pub fn encode_char_key(
    unshifted: char,
    shifted: Option<char>,
    mods: KeyMods,
    event: KeyEventType,
    text: Option<&str>,
    flags: KittyFlags,
) -> Option<Vec<u8>> {
    let mut report = KeyReport::new(unshifted as u32, mods);
    report.shifted = shifted.map(|c| c as u32);
    report.event = event;
    report.text = text.map(|t| t.to_string());
    encode_report(&report, flags)
}

/// `CSI 27 ; modifiers ; codepoint ~` under modifyOtherKeys.
/// Level 1 reports only keys legacy cannot express (modified
/// text keys whose control byte would collide); level 2
/// reports every modified text key. Unmodified and functional
/// keys stay legacy (`None`) at both levels.
pub fn encode_modify_other_keys(
    codepoint: u32,
    mods: KeyMods,
    level: ModifyOtherKeys,
) -> Option<Vec<u8>> {
    if !level.is_on() || !valid_codepoint(codepoint) {
        return None;
    }
    if FunctionalKey::from_codepoint(codepoint).is_some() {
        return None;
    }
    // The format expresses shift/alt/ctrl only: super /
    // hyper / meta present means this report would name a
    // different chord, so refuse rather than drop them
    // silently (proof24).
    if mods.super_key || mods.hyper || mods.meta {
        return None;
    }
    let modified = mods.shift || mods.alt || mods.ctrl;
    if !modified {
        return None;
    }
    if level.level() == 1 && !legacy_collides(codepoint, mods) {
        return None;
    }
    // xterm modifier parameter shares kitty's low bits.
    let param = 1 + mods.shift as u32 + 2 * mods.alt as u32 + 4 * mods.ctrl as u32;
    Some(format!("\x1b[27;{param};{codepoint}~").into_bytes())
}

/// Would legacy encoding lose this key? Ctrl+letter collapses
/// to a C0 byte shared with a named key (Ctrl+I = Tab,
/// Ctrl+M = Enter, Ctrl+[ = Esc, Ctrl+H = Backspace, …) and
/// Alt+key is an ESC prefix indistinguishable from Esc then
/// the key.
pub fn legacy_collides(codepoint: u32, mods: KeyMods) -> bool {
    if mods.alt {
        return true;
    }
    if !mods.ctrl {
        return false;
    }
    matches!(
        codepoint,
        // i, m, [, h, j, @/space, ?, \, ], ^, _
        105 | 109 | 91 | 104 | 106 | 64 | 32 | 63 | 92 | 93 | 94 | 95
        // Ctrl+2=NUL, Ctrl+6=RS, Ctrl+-=US, Ctrl+/=DEL
        // share bytes with Ctrl+@, Ctrl+^, Ctrl+_, Ctrl+?.
        | 50 | 54 | 45 | 47
    )
}

/// Decode one kitty key report (`CSI … u` without a prefix
/// byte). Strict and bounded; `None` on any malformation.
pub fn decode_report(bytes: &[u8]) -> Option<KeyReport> {
    let body = csi_body(bytes, b'u')?;
    if body.is_empty() || !body[0].is_ascii_digit() {
        return None;
    }
    let groups: Vec<&[u8]> = body.split(|b| *b == b';').collect();
    if groups.len() > 3 || groups.iter().skip(1).any(|g| g.is_empty()) {
        // Empty modifier/text groups (`97;u`, `97;;97u`) are
        // malformed, not defaults.
        return None;
    }
    let key_parts: Vec<&[u8]> = groups[0].split(|b| *b == b':').collect();
    if key_parts.len() > 3 {
        return None;
    }
    let codepoint = parse_param(key_parts[0])?;
    if !valid_codepoint(codepoint) {
        return None;
    }
    // Trailing empty alternate (`97::`, `97:65:`) refuses;
    // only the middle empty form (`97::base`) is grammar.
    if key_parts.last().is_some_and(|raw| raw.is_empty()) {
        return None;
    }
    let alternate = |idx: usize| -> Option<Option<u32>> {
        match key_parts.get(idx) {
            None => Some(None),
            Some(raw) if raw.is_empty() => Some(None),
            Some(raw) => {
                let value = parse_param(raw)?;
                if valid_codepoint(value) {
                    Some(Some(value))
                } else {
                    None
                }
            }
        }
    };
    let shifted = alternate(1)?;
    let base_layout = alternate(2)?;
    let mut mods = KeyMods::NONE;
    let mut event = KeyEventType::Press;
    if let Some(raw) = groups.get(1) {
        let parts: Vec<&[u8]> = raw.split(|b| *b == b':').collect();
        if parts.len() > 2 || parts[0].is_empty() {
            return None;
        }
        mods = KeyMods::from_modifier_param(parse_param(parts[0])?)?;
        if let Some(raw_event) = parts.get(1) {
            event = KeyEventType::from_code(parse_param(raw_event)?)?;
        }
    }
    let mut text = None;
    if let Some(raw) = groups.get(2) {
        let mut chars = String::new();
        for (i, part) in raw.split(|b| *b == b':').enumerate() {
            if i >= MAX_TEXT_CODEPOINTS {
                return None;
            }
            let value = parse_param(part)?;
            let ch = char::from_u32(value)?;
            // Associated text is text: a control (ESC above
            // all) or hidden-format codepoint in it is an
            // injection attempt, not a keystroke. Mirror
            // the encoder's filter by refusing.
            if (ch.is_control() && ch != '\t' && ch != '\r') || crate::proof2::is_hidden_format(ch)
            {
                return None;
            }
            chars.push(ch);
        }
        text = Some(chars);
    }
    Some(KeyReport {
        codepoint,
        shifted,
        base_layout,
        mods,
        event,
        text,
    })
}

fn valid_codepoint(value: u32) -> bool {
    // Raw C0/C1/DEL codepoints are not key codes (ESC is the
    // functional codepoint, Ctrl+[ is '[' with ctrl): a
    // report naming 27/9/127 is ambiguous legacy bytes.
    (value > 0x1f
        && !(0x7f..=0x9f).contains(&value)
        && value <= 0x10_FFFF
        && char::from_u32(value).is_some())
        || FunctionalKey::from_codepoint(value).is_some()
}

/// Body of a CSI sequence (`ESC [ <body> <final>`), or `None`
/// when the framing is wrong. Length-capped so a hostile
/// megabyte "sequence" is refused before any splitting.
fn csi_body<'a>(bytes: &'a [u8], final_byte: u8) -> Option<&'a [u8]> {
    if bytes.len() < 3 || bytes.len() > 256 {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b'[' || bytes[bytes.len() - 1] != final_byte {
        return None;
    }
    let body = &bytes[2..bytes.len() - 1];
    // Parameter/intermediate bytes only: digits, `;`, `:`, and
    // the private prefixes. Anything else is not this grammar.
    if body
        .iter()
        .any(|b| !(b.is_ascii_digit() || matches!(b, b';' | b':' | b'?' | b'>' | b'<' | b'=')))
    {
        return None;
    }
    Some(body)
}

/// One decimal parameter: non-empty, digits only, value at
/// most [`MAX_CONTROL_PARAM`] (checked during accumulation so
/// a 200-digit parameter cannot overflow first).
fn parse_param(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || raw.len() > 10 || (raw.len() > 1 && raw[0] == b'0') {
        return None;
    }
    let mut value: u32 = 0;
    for b in raw {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((b - b'0') as u32)?;
        if value > MAX_CONTROL_PARAM {
            return None;
        }
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctrl() -> KeyMods {
        KeyMods {
            ctrl: true,
            ..KeyMods::NONE
        }
    }

    #[test]
    fn flags_mask_unknown_bits_and_name_themselves() {
        let flags = KittyFlags::from_bits(0b1_1111 | 0b10_0000 | 0x8000);
        assert_eq!(flags, KittyFlags::ALL);
        assert_eq!(flags.bits(), 31);
        assert_eq!(flags.names().len(), 5);
        assert!(KittyFlags::NONE.is_empty());
        assert!(flags.contains(KittyFlags::DISAMBIGUATE));
        assert_eq!(flags.without(KittyFlags::DISAMBIGUATE).bits(), 30);
    }

    #[test]
    fn stack_push_pop_set_query() {
        let mut stack = KittyStack::new();
        assert_eq!(stack.current(), KittyFlags::NONE);
        assert_eq!(stack.query_response(), b"\x1b[?0u");
        stack.apply(KittyCommand::Push(KittyFlags::DISAMBIGUATE));
        stack.apply(KittyCommand::Push(KittyFlags::from_bits(3)));
        assert_eq!(stack.current().bits(), 3);
        // OR then AND-NOT on the top entry only.
        stack.apply(KittyCommand::Set(
            KittyFlags::REPORT_ALL_KEYS,
            KittySetMode::Or,
        ));
        assert_eq!(stack.current().bits(), 11);
        stack.apply(KittyCommand::Set(
            KittyFlags::DISAMBIGUATE,
            KittySetMode::AndNot,
        ));
        assert_eq!(stack.current().bits(), 10);
        let reply = stack.apply(KittyCommand::Query).unwrap();
        assert_eq!(reply, b"\x1b[?10u");
        stack.apply(KittyCommand::Pop(1));
        assert_eq!(stack.current(), KittyFlags::DISAMBIGUATE);
        // Over-pop and pop-on-empty are no-ops, not panics.
        stack.apply(KittyCommand::Pop(99));
        stack.apply(KittyCommand::Pop(1));
        assert_eq!(stack.current(), KittyFlags::NONE);
        // Set on an empty stack creates the base entry.
        stack.set(KittyFlags::DISAMBIGUATE, KittySetMode::Replace);
        assert_eq!(stack.depth(), 1);
        stack.reset();
        assert_eq!(stack.depth(), 0);
    }

    #[test]
    fn stack_is_bounded_under_push_flood() {
        let mut stack = KittyStack::new();
        for i in 0..10_000u32 {
            stack.push(KittyFlags::from_bits(i));
        }
        assert_eq!(stack.depth(), MAX_KITTY_STACK);
        // Innermost flags are still the last push.
        assert_eq!(stack.current(), KittyFlags::from_bits(9_999));
    }

    #[test]
    fn parse_kitty_commands_strictly() {
        assert_eq!(
            parse_kitty_command(b"\x1b[>1u"),
            Some(KittyCommand::Push(KittyFlags::DISAMBIGUATE))
        );
        assert_eq!(parse_kitty_command(b"\x1b[<u"), Some(KittyCommand::Pop(1)));
        assert_eq!(parse_kitty_command(b"\x1b[<3u"), Some(KittyCommand::Pop(3)));
        assert_eq!(
            parse_kitty_command(b"\x1b[=5u"),
            Some(KittyCommand::Set(
                KittyFlags::from_bits(5),
                KittySetMode::Replace
            ))
        );
        assert_eq!(
            parse_kitty_command(b"\x1b[=5;2u"),
            Some(KittyCommand::Set(
                KittyFlags::from_bits(5),
                KittySetMode::Or
            ))
        );
        assert_eq!(parse_kitty_command(b"\x1b[?u"), Some(KittyCommand::Query));
        // Refusals: unknown set-mode, missing value, wrong
        // final, oversized parameter, trailing groups, SGR.
        for bad in [
            &b"\x1b[=5;9u"[..],
            b"\x1b[>u",
            b"\x1b[>1x",
            b"\x1b[>999999999u",
            b"\x1b[=5;2;1u",
            b"\x1b[1u",
            b"\x1b[?1u",
            b"hello",
            b"\x1b[>1;2u",
        ] {
            assert_eq!(parse_kitty_command(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn parse_modify_other_keys_strictly() {
        assert_eq!(
            parse_modify_other_keys(b"\x1b[>4;2m"),
            Some(ModifyOtherKeysCommand::Set(ModifyOtherKeys(2)))
        );
        assert_eq!(
            parse_modify_other_keys(b"\x1b[?4m"),
            Some(ModifyOtherKeysCommand::Query)
        );
        assert_eq!(ModifyOtherKeys(2).query_response(), b"\x1b[>4;2m");
        for bad in [
            &b"\x1b[>4;3m"[..], // undefined level
            b"\x1b[>5;1m",      // not modifyOtherKeys
            b"\x1b[31m",        // plain SGR
            b"\x1b[?5m",
            b"\x1b[>4m",
        ] {
            assert_eq!(parse_modify_other_keys(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn modifier_param_round_trips() {
        for param in 1..=256u32 {
            let mods = KeyMods::from_modifier_param(param).unwrap();
            assert_eq!(mods.modifier_param(), param);
        }
        assert_eq!(KeyMods::from_modifier_param(0), None);
        assert_eq!(KeyMods::from_modifier_param(257), None);
        assert_eq!(ctrl().modifier_param(), 5);
    }

    #[test]
    fn encode_disambiguates_ctrl_i_from_tab() {
        let flags = KittyFlags::DISAMBIGUATE;
        let bytes = encode_char_key('i', None, ctrl(), KeyEventType::Press, None, flags).unwrap();
        assert_eq!(bytes, b"\x1b[105;5u");
        // Plain text press stays legacy text under disambiguate.
        assert_eq!(
            encode_char_key('a', None, KeyMods::NONE, KeyEventType::Press, None, flags),
            None
        );
        // No flags: never a kitty report.
        assert_eq!(
            encode_char_key(
                'i',
                None,
                ctrl(),
                KeyEventType::Press,
                None,
                KittyFlags::NONE
            ),
            None
        );
    }

    #[test]
    fn encode_event_types_alternates_and_text() {
        let flags = KittyFlags::from_bits(31);
        let mut report = KeyReport::new(
            'a' as u32,
            KeyMods {
                shift: true,
                ..KeyMods::NONE
            },
        );
        report.shifted = Some('A' as u32);
        report.event = KeyEventType::Release;
        report.text = Some("A".to_string());
        assert_eq!(
            encode_report(&report, flags).unwrap(),
            b"\x1b[97:65;2:3;65u"
        );
        // Release without the event-types flag is not reported.
        assert_eq!(encode_report(&report, KittyFlags::DISAMBIGUATE), None);
        // Associated text strips controls and caps length.
        report.event = KeyEventType::Press;
        report.text = Some(format!("\x1b[31m{}", "x".repeat(100)));
        let bytes = encode_report(&report, flags).unwrap();
        let decoded = decode_report(&bytes).unwrap();
        let text = decoded.text.unwrap();
        assert!(!text.contains('\x1b'));
        assert_eq!(text.chars().count(), MAX_TEXT_CODEPOINTS);
    }

    #[test]
    fn encode_functional_and_modifier_keys() {
        let flags = KittyFlags::DISAMBIGUATE;
        let left = KeyReport::functional(FunctionalKey::Left, ctrl());
        assert_eq!(encode_report(&left, flags).unwrap(), b"\x1b[57350;5u");
        // Modifier keys need REPORT_ALL_KEYS.
        let shift = KeyReport::functional(FunctionalKey::LeftShift, KeyMods::NONE);
        assert_eq!(encode_report(&shift, flags), None);
        assert_eq!(
            encode_report(&shift, KittyFlags::REPORT_ALL_KEYS).unwrap(),
            b"\x1b[57441u"
        );
        assert_eq!(FunctionalKey::F(1).codepoint(), 57364);
        assert_eq!(FunctionalKey::F(35).codepoint(), 57398);
        assert_eq!(
            FunctionalKey::from_codepoint(57398),
            Some(FunctionalKey::F(35))
        );
        assert_eq!(FunctionalKey::from_codepoint(999_999), None);
    }

    #[test]
    fn decode_report_round_trips_and_refuses_hostile() {
        let flags = KittyFlags::from_bits(31);
        let mut report = KeyReport::new('a' as u32, ctrl());
        report.shifted = Some('A' as u32);
        report.base_layout = Some('q' as u32);
        report.event = KeyEventType::Repeat;
        report.text = Some("å".to_string());
        let bytes = encode_report(&report, flags).unwrap();
        assert_eq!(decode_report(&bytes), Some(report));
        for bad in [
            &b"\x1b[0u"[..],
            b"\x1b[1114112u",         // past Unicode
            b"\x1b[97;0u",            // modifier param 0
            b"\x1b[97;5:9u",          // unknown event type
            b"\x1b[97;5;27u\x1b[31m", // trailing garbage framing
            b"\x1b[97;5;999999999u",  // oversized text codepoint
            b"\x1b[u",
            b"\x1b[>1u", // a command, not a report
        ] {
            assert_eq!(decode_report(bad), None, "{bad:?}");
        }
        // Arbitrary bytes never panic.
        let mut state = 0x1234_5678u32;
        for _ in 0..10_000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let len = (state >> 16) as usize % 40;
            let junk: Vec<u8> = (0..len).map(|i| (state >> (i % 24)) as u8).collect();
            let _ = decode_report(&junk);
            let _ = parse_kitty_command(&junk);
            let _ = parse_modify_other_keys(&junk);
        }
    }

    #[test]
    fn modify_other_keys_levels() {
        // Level 1: only colliding keys.
        assert_eq!(
            encode_modify_other_keys('i' as u32, ctrl(), ModifyOtherKeys(1)).unwrap(),
            b"\x1b[27;5;105~"
        );
        assert_eq!(
            encode_modify_other_keys('a' as u32, ctrl(), ModifyOtherKeys(1)),
            None
        );
        // Level 2: every modified text key.
        assert_eq!(
            encode_modify_other_keys('a' as u32, ctrl(), ModifyOtherKeys(2)).unwrap(),
            b"\x1b[27;5;97~"
        );
        // Unmodified / functional / off stay legacy.
        assert_eq!(
            encode_modify_other_keys('a' as u32, KeyMods::NONE, ModifyOtherKeys(2)),
            None
        );
        assert_eq!(
            encode_modify_other_keys(FunctionalKey::Left.codepoint(), ctrl(), ModifyOtherKeys(2)),
            None
        );
        assert_eq!(
            encode_modify_other_keys('i' as u32, ctrl(), ModifyOtherKeys::OFF),
            None
        );
        assert!(legacy_collides('[' as u32, ctrl()));
        assert!(!legacy_collides('a' as u32, ctrl()));
    }
    #[test]
    fn report_domain_is_symmetric() {
        let all = KittyFlags::from_bits(0b11111);
        // Surrogate / out-of-range codepoints encode to
        // nothing, exactly as decode refuses them.
        for cp in [0, 0xD800, 0xDFFF, 0x11_0000, u32::MAX] {
            let report = KeyReport::new(cp, KeyMods::NONE);
            assert_eq!(encode_report(&report, all), None, "{cp:#x}");
            let wire = format!("\x1b[{cp}u");
            assert_eq!(decode_report(wire.as_bytes()), None, "{cp:#x}");
        }
        // Associated text cannot carry ESC or bidi controls
        // in either direction.
        let mut report = KeyReport::new('a' as u32, KeyMods::NONE);
        report.text = Some("a\u{1b}[31m\u{202e}b".into());
        let wire = encode_report(&report, all).unwrap();
        let decoded = decode_report(&wire).unwrap();
        assert_eq!(decoded.text.as_deref(), Some("a[31mb"));
        assert_eq!(decode_report(b"\x1b[97;1;27u"), None);
        assert_eq!(decode_report(b"\x1b[97;1;8238u"), None);
    }
}
