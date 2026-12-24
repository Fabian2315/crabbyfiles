//! Leap-16: six terminal subsystems the crate did not have yet.
//!
//! The obvious protocol ground is already covered by earlier
//! leaps, so this batch deliberately does **not** redo it:
//! kitty keyboard + `modifyOtherKeys` (`keyboard.rs`, Leap-6),
//! mouse/focus/sync-output reporting (`input.rs`, Leap-6),
//! sixel + kitty graphics (`graphics.rs`, Leap-7), OSC 52
//! (`osc52.rs`), OSC 8 registry (`osc8_registry.rs`, Leap-14),
//! asciinema cast write/parse/playback (`recording.rs`,
//! `cast_playback.rs`, Leap-14) and tmux control mode
//! (`tmux_control.rs`, Leap-12) all exist. What was still
//! missing is the next ring of protocols a modern terminal is
//! expected to speak, each named (at most) by `capabilities.rs`
//! / `mode_report.rs` / `vt.rs` but never modelled:
//!
//! - [`win32_input`] — Win32 Input Mode (DECSET 9001, ConPTY):
//!   `CSI Vk ; Sc ; Uc ; Kd ; Cs ; Rc _` key-event records,
//!   encode/decode, control-state bits, virtual-key naming and
//!   UTF-16 surrogate assembly. The Windows counterpart of the
//!   kitty keyboard protocol; nothing modelled it.
//! - [`text_sizing`] — kitty OSC 66 text-sizing protocol:
//!   strict metadata parse (`s`/`w`/`n`/`d`/`v`/`h`), canonical
//!   encode, effective-scale and cell-span planning under caps.
//! - [`tab_stops`] — HTS/TBC/CHT/CBT/DECST8C tab-stop state:
//!   the stop table every `HT` consults, cursor tab motions,
//!   and a bounded tab-expansion planner for exported text.
//! - [`query_caps`] — the *request* side of terminal queries:
//!   XTGETTCAP (`DCS + q … ST`) parse/respond, DSR/CPR/DECXCPR
//!   and DA request parsing with response builders.
//!   `capabilities.rs` parses DA *responses* from other
//!   terminals; nothing answered queries addressed to us.
//! - [`resize_notify`] — in-band resize reports (DECSET 2048,
//!   `CSI 48 ; rows ; cols ; h ; w t`) and colour-scheme
//!   reporting (DECSET 2031, DSR 996/997): encode/decode, mode
//!   tracking, resize coalescing and scheme-change dedupe.
//!   `capabilities.rs` only names the two modes.
//! - [`legacy_keys`] — legacy xterm key encoding: cursor keys
//!   under DECCKM, keypad under DECKPAM, F1–F12 and editing
//!   keys with modifier parameters, encode **and** decode.
//!   `keyboard.rs` is kitty/modifyOtherKeys only and `input.rs`
//!   merely tracks the mode flags.
//!
//! Hostile-input discipline, as everywhere in this crate:
//! every input is capped before allocation, parameters are
//! range-checked (refused, never clamped into a different
//! request), arithmetic is checked or saturating, nothing
//! panics on arbitrary bytes or text, retained state is
//! bounded, and every `summary` is counts/shape only — typed
//! characters, sized text and capability values never appear
//! in one.

/// Shared strict CSI parameter parser for the submodules.
///
/// Accepts `ESC [` … `final_byte` with `;`-separated decimal
/// parameters (empty slot = `None`, i.e. "use the default").
/// Returns `None` on any deviation: wrong framing, a private
/// marker other than the one requested, non-digit bytes,
/// over-long input, too many parameters, or a value above
/// `max_value`. Digits are accumulated with checked arithmetic
/// so a 10^30 parameter is refused, not wrapped.
pub(crate) fn parse_csi_params(
    bytes: &[u8],
    private_marker: Option<u8>,
    final_byte: u8,
    max_params: usize,
    max_value: u32,
) -> Option<Vec<Option<u32>>> {
    if bytes.len() < 3 || bytes.len() > 128 {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b'[' || bytes[bytes.len() - 1] != final_byte {
        return None;
    }
    let mut body = &bytes[2..bytes.len() - 1];
    match private_marker {
        Some(marker) => {
            if body.first() != Some(&marker) {
                return None;
            }
            body = &body[1..];
        }
        None => {
            if body
                .first()
                .is_some_and(|b| matches!(b, b'?' | b'>' | b'=' | b'<' | b'!'))
            {
                return None;
            }
        }
    }
    if body.is_empty() {
        return Some(Vec::new());
    }
    let mut params = Vec::new();
    for slot in body.split(|b| *b == b';') {
        if params.len() >= max_params {
            return None;
        }
        if slot.is_empty() {
            params.push(None);
            continue;
        }
        if slot.len() > 10 {
            return None;
        }
        let mut value: u32 = 0;
        for digit in slot {
            if !digit.is_ascii_digit() {
                return None;
            }
            value = value
                .checked_mul(10)?
                .checked_add(u32::from(digit - b'0'))?;
            if value > max_value {
                return None;
            }
        }
        params.push(Some(value));
    }
    Some(params)
}

/// Fetch parameter `index`, substituting `default` for a
/// missing or empty slot.
pub(crate) fn param_or(params: &[Option<u32>], index: usize, default: u32) -> u32 {
    params.get(index).copied().flatten().unwrap_or(default)
}

pub mod win32_input {
    //! Win32 Input Mode (DECSET 9001) key-event records.
    //!
    //! ConPTY (and Windows Terminal hosting a Unix program via
    //! a bridge) reports key events as
    //! `CSI Vk ; Sc ; Uc ; Kd ; Cs ; Rc _` where `Vk` is the
    //! Win32 virtual-key code, `Sc` the scan code, `Uc` one
    //! UTF-16 code unit of the translated character (0 when
    //! the key produces no text), `Kd` 1 for key-down / 0 for
    //! key-up, `Cs` the `dwControlKeyState` bitmask and `Rc`
    //! the repeat count. Unlike legacy encoding this preserves
    //! key releases, left/right modifier distinction and keys
    //! with no legacy byte at all (e.g. Ctrl+Space vs NUL).
    //!
    //! Decoding is strict: at most six parameters, each in its
    //! documented range, are accepted; anything else is `None`
    //! rather than a clamped guess. `Uc` is a UTF-16 *unit*,
    //! so astral characters arrive as a surrogate pair across
    //! two records; [`assemble_units`] joins them under a cap
    //! and drops (counting) unpaired surrogates instead of
    //! emitting replacement characters silently.

    use super::{param_or, parse_csi_params};

    /// Largest accepted report, in bytes.
    pub const MAX_REPORT_BYTES: usize = 64;
    /// Largest repeat count accepted from the wire.
    pub const MAX_REPEAT: u32 = 100_000;
    /// Most UTF-16 units [`assemble_units`] will process.
    pub const MAX_UNITS: usize = 65_536;
    /// Most bytes a [`Win32Mode`] tracker scans in one feed.
    pub const MAX_FEED_BYTES: usize = 256 * 1024;

    /// `dwControlKeyState` bits (wincon.h).
    pub mod control {
        pub const RIGHT_ALT: u32 = 0x0001;
        pub const LEFT_ALT: u32 = 0x0002;
        pub const RIGHT_CTRL: u32 = 0x0004;
        pub const LEFT_CTRL: u32 = 0x0008;
        pub const SHIFT: u32 = 0x0010;
        pub const NUMLOCK: u32 = 0x0020;
        pub const SCROLLLOCK: u32 = 0x0040;
        pub const CAPSLOCK: u32 = 0x0080;
        pub const ENHANCED: u32 = 0x0100;
        /// Every bit this crate interprets.
        pub const KNOWN_MASK: u32 = 0x01ff;
    }

    /// One Win32 key-event record.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Win32KeyEvent {
        /// Virtual-key code (`VK_*`), 0–255.
        pub vk: u16,
        /// Scan code, 0–255.
        pub scan: u16,
        /// UTF-16 code unit of the translated character, or 0.
        pub unicode_unit: u16,
        /// True for key-down, false for key-up.
        pub key_down: bool,
        /// Raw `dwControlKeyState` bits (see [`control`]).
        pub control_state: u32,
        /// Repeat count, at least 1.
        pub repeat: u32,
    }

    impl Win32KeyEvent {
        /// A plain key-down record with no text translation.
        pub fn press(vk: u16, scan: u16) -> Win32KeyEvent {
            Win32KeyEvent {
                vk,
                scan,
                unicode_unit: 0,
                key_down: true,
                control_state: 0,
                repeat: 1,
            }
        }

        pub fn shift(&self) -> bool {
            self.control_state & control::SHIFT != 0
        }
        pub fn ctrl(&self) -> bool {
            self.control_state & (control::LEFT_CTRL | control::RIGHT_CTRL) != 0
        }
        pub fn alt(&self) -> bool {
            self.control_state & (control::LEFT_ALT | control::RIGHT_ALT) != 0
        }
        pub fn enhanced(&self) -> bool {
            self.control_state & control::ENHANCED != 0
        }
        /// Bits outside the documented mask (future extensions).
        pub fn unknown_control_bits(&self) -> u32 {
            self.control_state & !control::KNOWN_MASK
        }
        /// True when this record carries a text unit.
        pub fn has_text(&self) -> bool {
            self.unicode_unit != 0
        }
        /// Coarse classification for routing / diagnostics.
        pub fn class(&self) -> KeyClass {
            classify_vk(self.vk)
        }
    }

    /// Coarse virtual-key classification.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KeyClass {
        Character,
        Function,
        Navigation,
        Modifier,
        Numpad,
        Media,
        Other,
    }

    /// Classify a virtual-key code. Ranges follow winuser.h.
    pub fn classify_vk(vk: u16) -> KeyClass {
        match vk {
            0x30..=0x39 | 0x41..=0x5a | 0x20 | 0xba..=0xc0 | 0xdb..=0xdf => KeyClass::Character,
            0x70..=0x87 => KeyClass::Function, // F1..F24
            0x21..=0x28 | 0x2d | 0x2e | 0x0d | 0x09 | 0x08 | 0x1b => KeyClass::Navigation,
            0x10..=0x12 | 0xa0..=0xa5 | 0x5b | 0x5c | 0x5d | 0x14 | 0x90 | 0x91 => {
                KeyClass::Modifier
            }
            0x60..=0x6f => KeyClass::Numpad,
            0xad..=0xb7 => KeyClass::Media,
            _ => KeyClass::Other,
        }
    }

    /// True for the modifier virtual keys themselves.
    pub fn is_modifier_vk(vk: u16) -> bool {
        classify_vk(vk) == KeyClass::Modifier
    }

    /// Human name for common virtual keys; `None` when the
    /// code has no stable name worth surfacing.
    pub fn vk_name(vk: u16) -> Option<&'static str> {
        Some(match vk {
            0x08 => "Backspace",
            0x09 => "Tab",
            0x0d => "Enter",
            0x10 => "Shift",
            0x11 => "Control",
            0x12 => "Alt",
            0x13 => "Pause",
            0x14 => "CapsLock",
            0x1b => "Escape",
            0x20 => "Space",
            0x21 => "PageUp",
            0x22 => "PageDown",
            0x23 => "End",
            0x24 => "Home",
            0x25 => "Left",
            0x26 => "Up",
            0x27 => "Right",
            0x28 => "Down",
            0x2c => "PrintScreen",
            0x2d => "Insert",
            0x2e => "Delete",
            0x5b => "LeftMeta",
            0x5c => "RightMeta",
            0x5d => "Menu",
            0x90 => "NumLock",
            0x91 => "ScrollLock",
            0xa0 => "LeftShift",
            0xa1 => "RightShift",
            0xa2 => "LeftControl",
            0xa3 => "RightControl",
            0xa4 => "LeftAlt",
            0xa5 => "RightAlt",
            0x70..=0x7b => match vk - 0x70 {
                0 => "F1",
                1 => "F2",
                2 => "F3",
                3 => "F4",
                4 => "F5",
                5 => "F6",
                6 => "F7",
                7 => "F8",
                8 => "F9",
                9 => "F10",
                10 => "F11",
                _ => "F12",
            },
            _ => return None,
        })
    }

    /// Encode one record. `None` when any field is outside
    /// its wire range (vk/scan above 255, repeat 0 or above
    /// [`MAX_REPEAT`], control state above 16 bits).
    pub fn encode(event: &Win32KeyEvent) -> Option<Vec<u8>> {
        if event.vk > 0xff
            || event.scan > 0xff
            || event.repeat == 0
            || event.repeat > MAX_REPEAT
            || event.control_state > 0xffff
        {
            return None;
        }
        Some(
            format!(
                "\x1b[{};{};{};{};{};{}_",
                event.vk,
                event.scan,
                event.unicode_unit,
                u8::from(event.key_down),
                event.control_state,
                event.repeat
            )
            .into_bytes(),
        )
    }

    /// Decode one report. Empty slots take the protocol
    /// defaults (0, except repeat which defaults to 1); more
    /// than six parameters, an out-of-range value or a `Kd`
    /// other than 0/1 is refused.
    pub fn decode(bytes: &[u8]) -> Option<Win32KeyEvent> {
        if bytes.len() > MAX_REPORT_BYTES {
            return None;
        }
        let params = parse_csi_params(bytes, None, b'_', 6, 0xffff)?;
        if params.len() > 6 {
            return None;
        }
        let vk = param_or(&params, 0, 0);
        let scan = param_or(&params, 1, 0);
        let unit = param_or(&params, 2, 0);
        let down = param_or(&params, 3, 0);
        let state = param_or(&params, 4, 0);
        let repeat = param_or(&params, 5, 1);
        if vk > 0xff || scan > 0xff || down > 1 || repeat == 0 || repeat > MAX_REPEAT {
            return None;
        }
        Some(Win32KeyEvent {
            vk: vk as u16,
            scan: scan as u16,
            unicode_unit: unit as u16,
            key_down: down == 1,
            control_state: state,
            repeat,
        })
    }

    /// Records needed to report one typed character: one for
    /// a BMP scalar, a surrogate pair for an astral one.
    /// Control characters are refused (they travel as their
    /// virtual key, not as text) except tab/enter/backspace,
    /// which ConPTY does translate.
    pub fn events_for_char(
        ch: char,
        vk: u16,
        scan: u16,
        control_state: u32,
    ) -> Option<Vec<Win32KeyEvent>> {
        if vk > 0xff || scan > 0xff || control_state > 0xffff {
            return None;
        }
        if ch.is_control() && !matches!(ch, '\t' | '\r' | '\u{8}') {
            return None;
        }
        let mut buf = [0u16; 2];
        let units = ch.encode_utf16(&mut buf);
        Some(
            units
                .iter()
                .map(|unit| Win32KeyEvent {
                    vk,
                    scan,
                    unicode_unit: *unit,
                    key_down: true,
                    control_state,
                    repeat: 1,
                })
                .collect(),
        )
    }

    /// Outcome of joining UTF-16 units from key records.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AssembledText {
        pub text: String,
        /// Unpaired surrogates dropped (never replaced).
        pub dropped_surrogates: usize,
        /// Units beyond [`MAX_UNITS`] not processed.
        pub truncated_units: usize,
    }

    /// Join UTF-16 code units under caps. Zero units (records
    /// with no translation) are skipped; unpaired surrogates
    /// are dropped and counted.
    pub fn assemble_units(units: &[u16]) -> AssembledText {
        let truncated_units = units.len().saturating_sub(MAX_UNITS);
        let units = &units[..units.len().min(MAX_UNITS)];
        let mut text = String::new();
        let mut dropped = 0usize;
        let mut index = 0usize;
        while index < units.len() {
            let unit = units[index];
            index += 1;
            if unit == 0 {
                continue;
            }
            if (0xd800..0xdc00).contains(&unit) {
                // High surrogate: needs a following low one.
                match units.get(index) {
                    Some(low) if (0xdc00..0xe000).contains(low) => {
                        let scalar = 0x1_0000
                            + ((u32::from(unit) - 0xd800) << 10)
                            + (u32::from(*low) - 0xdc00);
                        index += 1;
                        match char::from_u32(scalar) {
                            Some(ch) => text.push(ch),
                            None => dropped += 1,
                        }
                    }
                    _ => dropped += 1,
                }
            } else if (0xdc00..0xe000).contains(&unit) {
                dropped += 1;
            } else if let Some(ch) = char::from_u32(u32::from(unit)) {
                text.push(ch);
            } else {
                dropped += 1;
            }
        }
        AssembledText {
            text,
            dropped_surrogates: dropped,
            truncated_units,
        }
    }

    /// DECSET 9001 mode tracker: watches a byte stream for
    /// mode toggles and well-formed reports, counting both.
    /// Retains no payload.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Win32Mode {
        pub enabled: bool,
        pub toggles: u64,
        pub reports_seen: u64,
        pub reports_refused: u64,
        pub key_downs: u64,
        pub key_ups: u64,
        pub dropped_bytes: u64,
    }

    impl Win32Mode {
        pub fn new() -> Win32Mode {
            Win32Mode::default()
        }

        /// Scan `bytes` (capped) for `CSI ? 9001 h/l` and for
        /// `CSI … _` reports. Returns reports decoded in this
        /// feed, at most 1024; excess is counted, not kept.
        pub fn feed(&mut self, bytes: &[u8]) -> Vec<Win32KeyEvent> {
            let mut out = Vec::new();
            let capped = &bytes[..bytes.len().min(MAX_FEED_BYTES)];
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add((bytes.len() - capped.len()) as u64);
            let mut i = 0usize;
            while i + 2 < capped.len() {
                if capped[i] != 0x1b || capped[i + 1] != b'[' {
                    i += 1;
                    continue;
                }
                // Find the final byte of this CSI, bounded.
                let mut j = i + 2;
                while j < capped.len() && j - i <= MAX_REPORT_BYTES {
                    let b = capped[j];
                    if (0x40..=0x7e).contains(&b) {
                        break;
                    }
                    j += 1;
                }
                if j >= capped.len() || j - i > MAX_REPORT_BYTES {
                    i += 1;
                    continue;
                }
                let seq = &capped[i..=j];
                match seq[seq.len() - 1] {
                    b'h' | b'l' => {
                        if let Some(params) =
                            parse_csi_params(seq, Some(b'?'), seq[seq.len() - 1], 16, 99_999)
                        {
                            if params.iter().flatten().any(|mode| *mode == 9001) {
                                self.enabled = seq[seq.len() - 1] == b'h';
                                self.toggles = self.toggles.saturating_add(1);
                            }
                        }
                    }
                    b'_' => match decode(seq) {
                        Some(event) => {
                            self.reports_seen = self.reports_seen.saturating_add(1);
                            if event.key_down {
                                self.key_downs = self.key_downs.saturating_add(1);
                            } else {
                                self.key_ups = self.key_ups.saturating_add(1);
                            }
                            if out.len() < 1024 {
                                out.push(event);
                            }
                        }
                        None => {
                            self.reports_refused = self.reports_refused.saturating_add(1);
                        }
                    },
                    _ => {}
                }
                i = j + 1;
            }
            out
        }

        pub fn reset(&mut self) {
            *self = Win32Mode::default();
        }
    }

    /// Counts-only summary; typed units never appear.
    pub fn summary(mode: &Win32Mode) -> String {
        format!(
            "win32-input: enabled={} toggles={} reports={} refused={} downs={} ups={}",
            mode.enabled,
            mode.toggles,
            mode.reports_seen,
            mode.reports_refused,
            mode.key_downs,
            mode.key_ups
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn round_trip_full_record() {
            let event = Win32KeyEvent {
                vk: 0x41,
                scan: 0x1e,
                unicode_unit: u16::from(b'A'),
                key_down: true,
                control_state: control::SHIFT | control::LEFT_CTRL,
                repeat: 3,
            };
            let bytes = encode(&event).unwrap();
            assert_eq!(bytes, b"\x1b[65;30;65;1;24;3_");
            assert_eq!(decode(&bytes), Some(event));
        }

        #[test]
        fn defaults_for_empty_slots() {
            let event = decode(b"\x1b[13;;13;1;;_").unwrap();
            assert_eq!(event.vk, 13);
            assert_eq!(event.scan, 0);
            assert_eq!(event.repeat, 1);
            assert!(event.key_down);
        }

        #[test]
        fn refuses_out_of_range() {
            assert!(decode(b"\x1b[256;0;0;1;0;1_").is_none()); // vk
            assert!(decode(b"\x1b[65;0;0;2;0;1_").is_none()); // kd
            assert!(decode(b"\x1b[65;0;0;1;0;0_").is_none()); // repeat 0
            assert!(decode(b"\x1b[65;0;0;1;0;100001_").is_none());
            assert!(decode(b"\x1b[65;0;0;1;0;1;9_").is_none()); // 7 params
            assert!(decode(b"\x1b[65;0;70000;1;0;1_").is_none()); // unit
            assert!(decode(b"\x1b[99999999999999999999_").is_none());
            assert!(decode(b"65;30;65;1;0;1_").is_none());
            assert!(decode(b"\x1b[65;30;65;1;0;1x").is_none());
        }

        #[test]
        fn encode_refuses_bad_fields() {
            let mut event = Win32KeyEvent::press(0x100, 0);
            assert!(encode(&event).is_none());
            event.vk = 0x41;
            event.repeat = 0;
            assert!(encode(&event).is_none());
            event.repeat = 1;
            event.control_state = 0x1_0000;
            assert!(encode(&event).is_none());
        }

        #[test]
        fn control_bits_and_classes() {
            let mut event = Win32KeyEvent::press(0xa2, 0x1d);
            event.control_state =
                control::LEFT_CTRL | control::RIGHT_ALT | control::ENHANCED | 0x8000;
            assert!(event.ctrl() && event.alt() && !event.shift());
            assert!(event.enhanced());
            assert_eq!(event.unknown_control_bits(), 0x8000);
            assert_eq!(event.class(), KeyClass::Modifier);
            assert!(is_modifier_vk(0xa2));
            assert_eq!(classify_vk(0x70), KeyClass::Function);
            assert_eq!(classify_vk(0x26), KeyClass::Navigation);
            assert_eq!(classify_vk(0x60), KeyClass::Numpad);
            assert_eq!(classify_vk(0x41), KeyClass::Character);
            assert_eq!(vk_name(0x0d), Some("Enter"));
            assert_eq!(vk_name(0x7b), Some("F12"));
            assert_eq!(vk_name(0x41), None);
        }

        #[test]
        fn astral_char_becomes_surrogate_pair() {
            let events = events_for_char('\u{1f600}', 0, 0, 0).unwrap();
            assert_eq!(events.len(), 2);
            let units: Vec<u16> = events.iter().map(|e| e.unicode_unit).collect();
            let assembled = assemble_units(&units);
            assert_eq!(assembled.text, "\u{1f600}");
            assert_eq!(assembled.dropped_surrogates, 0);
            assert!(events_for_char('\u{1b}', 0x1b, 1, 0).is_none());
            assert!(events_for_char('\t', 0x09, 0x0f, 0).is_some());
        }

        #[test]
        fn assemble_drops_unpaired_surrogates() {
            let assembled = assemble_units(&[0xd83d, b'a' as u16, 0xde00, 0, 0xd83d]);
            assert_eq!(assembled.text, "a");
            assert_eq!(assembled.dropped_surrogates, 3);
        }

        #[test]
        fn mode_tracker_counts_toggles_and_reports() {
            let mut mode = Win32Mode::new();
            let events = mode.feed(b"\x1b[?9001h\x1b[65;30;97;1;0;1_\x1b[65;30;0;0;0;1_");
            assert!(mode.enabled);
            assert_eq!(events.len(), 2);
            assert_eq!(mode.key_downs, 1);
            assert_eq!(mode.key_ups, 1);
            mode.feed(b"\x1b[?9001l\x1b[999;0;0;1;0;1_");
            assert!(!mode.enabled);
            assert_eq!(mode.toggles, 2);
            assert_eq!(mode.reports_refused, 1);
            assert!(summary(&mode).contains("enabled=false"));
        }

        #[test]
        fn hostile_feed_never_panics() {
            let mut mode = Win32Mode::new();
            let junk: Vec<u8> = (0..5000u32).map(|i| (i % 256) as u8).collect();
            let _ = mode.feed(&junk);
            let _ = mode.feed(&vec![0x1b; MAX_FEED_BYTES + 10]);
            assert!(mode.dropped_bytes >= 10);
            assert!(decode(&[0xff; 200]).is_none());
        }
    }
}

pub mod text_sizing {
    //! Kitty OSC 66 text-sizing protocol.
    //!
    //! A program emits `OSC 66 ; metadata ; text ST` to render
    //! `text` at a larger scale than the surrounding grid:
    //! metadata is colon-separated `key=value` pairs — `s`
    //! integer scale (1–7), `w` width in cells (0 = auto,
    //! otherwise 1–7), `n`/`d` a fractional scale addition
    //! `n/d`, `v` vertical alignment (0 top, 1 centre,
    //! 2 bottom) and `h` horizontal alignment (0 left,
    //! 1 centre, 2 right). The sized text occupies `s` rows
    //! and (explicitly or by measurement) some columns, so a
    //! renderer needs the span *before* it can lay out the
    //! line; that planning, plus strict parsing of hostile
    //! metadata, is what lives here.
    //!
    //! Strictness choices, documented so callers can rely on
    //! them: unknown or duplicate keys are refused (a future
    //! key must not silently change layout), values are
    //! range-checked, the fraction must satisfy `0 < n < d`
    //! with `d >= 2` when present and the total scale must
    //! not exceed 7, and the text may not contain control
    //! characters (an embedded ESC would be a sequence-smuggling
    //! channel) or exceed the character cap.

    /// Largest payload accepted, in characters.
    pub const MAX_PAYLOAD_CHARS: usize = 8_192;
    /// Largest sized-text run retained, in characters.
    pub const MAX_TEXT_CHARS: usize = 1_024;
    /// Largest metadata section, in characters.
    pub const MAX_METADATA_CHARS: usize = 128;
    /// Largest span either dimension may plan, in cells.
    pub const MAX_SPAN_CELLS: u32 = 4_096;

    /// Parsed OSC 66 metadata.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TextSizing {
        /// Integer scale, 1–7.
        pub scale: u8,
        /// Width in cells; 0 means auto (measure the text).
        pub width: u8,
        /// Fractional scale numerator; 0 means no fraction.
        pub numerator: u8,
        /// Fractional scale denominator; 0 means no fraction.
        pub denominator: u8,
        /// Vertical alignment: 0 top, 1 centre, 2 bottom.
        pub valign: u8,
        /// Horizontal alignment: 0 left, 1 centre, 2 right.
        pub halign: u8,
    }

    impl Default for TextSizing {
        fn default() -> TextSizing {
            TextSizing {
                scale: 1,
                width: 0,
                numerator: 0,
                denominator: 0,
                valign: 0,
                halign: 0,
            }
        }
    }

    impl TextSizing {
        /// True when every field is at its protocol default
        /// (the run renders exactly like ordinary text).
        pub fn is_plain(&self) -> bool {
            *self == TextSizing::default()
        }

        /// Effective scale × 1000, integer arithmetic only.
        pub fn scale_milli(&self) -> u32 {
            let base = u32::from(self.scale) * 1000;
            if self.denominator == 0 {
                base
            } else {
                base + u32::from(self.numerator) * 1000 / u32::from(self.denominator)
            }
        }

        /// Rows the run occupies: the ceiling of the scale,
        /// since a fractional scale still needs the extra row.
        pub fn rows(&self) -> u32 {
            let milli = self.scale_milli();
            milli.div_ceil(1000).max(1)
        }

        /// Validate field ranges (for values built by hand
        /// rather than parsed).
        pub fn validate(&self) -> bool {
            if !(1..=7).contains(&self.scale)
                || self.width > 7
                || self.valign > 2
                || self.halign > 2
                || self.numerator > 15
                || self.denominator > 15
            {
                return false;
            }
            if self.numerator == 0 {
                // A denominator without a numerator is inert
                // but non-canonical; refuse it so encode/parse
                // round-trips stay exact.
                return self.denominator == 0;
            }
            if self.denominator < 2 || self.numerator >= self.denominator {
                return false;
            }
            self.scale_milli() <= 7000
        }
    }

    /// A parsed OSC 66 payload: metadata plus the text.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SizedText {
        pub sizing: TextSizing,
        pub text: String,
    }

    fn parse_value(text: &str) -> Option<u8> {
        if text.is_empty() || text.len() > 2 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse::<u8>().ok()
    }

    /// Parse an OSC 66 payload. Accepts the payload with or
    /// without the leading `66;` (callers differ in how much
    /// of the OSC they strip). Refuses oversized input,
    /// unknown/duplicate keys, out-of-range values and
    /// control characters in the text.
    pub fn parse(payload: &str) -> Option<SizedText> {
        if payload.chars().count() > MAX_PAYLOAD_CHARS {
            return None;
        }
        // One OSC grammar: `066;…` is OSC 66 (proof round
        // 4); a bare metadata payload has no command number
        // and is taken as-is, but a *different* command
        // number is refused rather than reinterpreted.
        let rest = match crate::proof2::split_osc_command(payload) {
            Some((66, rest)) => rest,
            Some(_) => return None,
            None => payload,
        };
        let (metadata, text) = rest.split_once(';')?;
        if metadata.chars().count() > MAX_METADATA_CHARS {
            return None;
        }
        if text.chars().count() > MAX_TEXT_CHARS {
            return None;
        }
        if text
            .chars()
            .any(|ch| ch.is_control() || crate::proof3::is_spoof_format(ch))
        {
            return None;
        }
        let mut sizing = TextSizing::default();
        let mut seen: Vec<char> = Vec::new();
        if !metadata.is_empty() {
            for pair in metadata.split(':') {
                let (key, value) = pair.split_once('=')?;
                let mut key_chars = key.chars();
                let key = key_chars.next()?;
                if key_chars.next().is_some() || seen.contains(&key) {
                    return None;
                }
                seen.push(key);
                let value = parse_value(value)?;
                match key {
                    's' => sizing.scale = value,
                    'w' => sizing.width = value,
                    'n' => sizing.numerator = value,
                    'd' => sizing.denominator = value,
                    'v' => sizing.valign = value,
                    'h' => sizing.halign = value,
                    _ => return None,
                }
            }
        }
        if !sizing.validate() {
            return None;
        }
        Some(SizedText {
            sizing,
            text: text.to_string(),
        })
    }

    /// Canonical encode: `OSC 66 ; metadata ; text ST`,
    /// omitting default fields. `None` for invalid sizing or
    /// text containing controls / exceeding the cap.
    pub fn encode(sizing: &TextSizing, text: &str) -> Option<Vec<u8>> {
        if !sizing.validate()
            || text.chars().count() > MAX_TEXT_CHARS
            || text
                .chars()
                .any(|ch| ch.is_control() || crate::proof3::is_spoof_format(ch))
        {
            return None;
        }
        let mut fields: Vec<String> = Vec::new();
        if sizing.scale != 1 {
            fields.push(format!("s={}", sizing.scale));
        }
        if sizing.width != 0 {
            fields.push(format!("w={}", sizing.width));
        }
        if sizing.numerator != 0 {
            fields.push(format!("n={}", sizing.numerator));
            fields.push(format!("d={}", sizing.denominator));
        }
        if sizing.valign != 0 {
            fields.push(format!("v={}", sizing.valign));
        }
        if sizing.halign != 0 {
            fields.push(format!("h={}", sizing.halign));
        }
        Some(format!("\x1b]66;{};{}\x1b\\", fields.join(":"), text).into_bytes())
    }

    /// Planned cell span for one sized run.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SpanPlan {
        pub cols: u32,
        pub rows: u32,
        /// True when the auto width had to be capped.
        pub capped: bool,
        /// Horizontal padding cells before the text, from
        /// `h` alignment inside an explicit width.
        pub pad_left: u32,
        /// Vertical padding rows above the text, from `v`.
        pub pad_top: u32,
    }

    /// Plan the span. `base_cells` is the measured width of
    /// the text at scale 1 (from `width.rs` in the caller).
    /// Auto width scales the measurement by the effective
    /// scale, rounding up; an explicit `w` is taken as the
    /// total width in *scaled* cells per the protocol, i.e.
    /// `w * scale` grid columns, with alignment padding
    /// computed against the scaled text width. All products
    /// are checked and capped at [`MAX_SPAN_CELLS`].
    pub fn plan_span(sizing: &TextSizing, base_cells: u32) -> Option<SpanPlan> {
        if !sizing.validate() || base_cells > MAX_SPAN_CELLS {
            return None;
        }
        let milli = u64::from(sizing.scale_milli());
        let scaled_text = (u64::from(base_cells) * milli).div_ceil(1000);
        let (cols64, capped) = if sizing.width == 0 {
            (scaled_text, scaled_text > u64::from(MAX_SPAN_CELLS))
        } else {
            let explicit = u64::from(sizing.width) * u64::from(sizing.rows());
            (explicit, explicit > u64::from(MAX_SPAN_CELLS))
        };
        let cols = cols64.min(u64::from(MAX_SPAN_CELLS)) as u32;
        let text_cols = scaled_text.min(u64::from(cols)) as u32;
        let slack = cols.saturating_sub(text_cols);
        let pad_left = match sizing.halign {
            1 => slack / 2,
            2 => slack,
            _ => 0,
        };
        let rows = sizing.rows();
        // Text occupies `scale` rows of the `rows` block when
        // a fraction pushed the ceiling up; alignment places
        // the slack row(s).
        let row_slack = rows.saturating_sub(u32::from(sizing.scale));
        let pad_top = match sizing.valign {
            1 => row_slack / 2,
            2 => row_slack,
            _ => 0,
        };
        Some(SpanPlan {
            cols,
            rows,
            capped,
            pad_left,
            pad_top,
        })
    }

    /// Running tally over a stream of OSC 66 payloads.
    /// Retains counts only, never the sized text.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SizingTally {
        pub runs: u64,
        pub refused: u64,
        pub plain_runs: u64,
        pub max_scale_milli: u32,
        pub total_text_chars: u64,
    }

    impl SizingTally {
        pub fn new() -> SizingTally {
            SizingTally::default()
        }

        /// Feed one payload; returns the parse when accepted.
        pub fn feed(&mut self, payload: &str) -> Option<SizedText> {
            match parse(payload) {
                Some(sized) => {
                    self.runs = self.runs.saturating_add(1);
                    if sized.sizing.is_plain() {
                        self.plain_runs = self.plain_runs.saturating_add(1);
                    }
                    self.max_scale_milli = self.max_scale_milli.max(sized.sizing.scale_milli());
                    self.total_text_chars = self
                        .total_text_chars
                        .saturating_add(sized.text.chars().count() as u64);
                    Some(sized)
                }
                None => {
                    self.refused = self.refused.saturating_add(1);
                    None
                }
            }
        }
    }

    /// Counts-only summary; sized text never appears.
    pub fn summary(tally: &SizingTally) -> String {
        format!(
            "text-sizing: runs={} refused={} plain={} max-scale-milli={} text-chars={}",
            tally.runs,
            tally.refused,
            tally.plain_runs,
            tally.max_scale_milli,
            tally.total_text_chars
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_full_metadata() {
            let sized = parse("66;s=2:w=3:n=1:d=2:v=1:h=2;Big").unwrap();
            assert_eq!(sized.sizing.scale, 2);
            assert_eq!(sized.sizing.width, 3);
            assert_eq!(sized.sizing.scale_milli(), 2500);
            assert_eq!(sized.sizing.rows(), 3);
            assert_eq!(sized.text, "Big");
            // Without the 66; prefix also parses.
            assert!(parse("s=2;Big").is_some());
            // Empty metadata is plain text.
            let plain = parse("66;;hello").unwrap();
            assert!(plain.sizing.is_plain());
        }

        #[test]
        fn parse_refuses_hostile_metadata() {
            assert!(parse("66;s=8;x").is_none()); // scale cap
            assert!(parse("66;s=0;x").is_none());
            assert!(parse("66;w=8;x").is_none());
            assert!(parse("66;v=3;x").is_none());
            assert!(parse("66;q=1;x").is_none()); // unknown key
            assert!(parse("66;s=2:s=3;x").is_none()); // duplicate
            assert!(parse("66;n=1;x").is_none()); // fraction w/o denom
            assert!(parse("66;d=2;x").is_none()); // denom w/o numer
            assert!(parse("66;n=2:d=2;x").is_none()); // n !< d
            assert!(parse("66;s=7:n=1:d=2;x").is_none()); // total > 7
            assert!(parse("66;s=2").is_none()); // no text section
            assert!(parse("66;s=2;bad\x1b[31m").is_none()); // control
            assert!(parse("66;s=-1;x").is_none());
            assert!(parse("66;s=999999999999;x").is_none());
        }

        #[test]
        fn encode_round_trips_canonically() {
            let sizing = TextSizing {
                scale: 3,
                width: 0,
                numerator: 1,
                denominator: 4,
                valign: 2,
                halign: 0,
            };
            let bytes = encode(&sizing, "Title").unwrap();
            assert_eq!(bytes, b"\x1b]66;s=3:n=1:d=4:v=2;Title\x1b\\");
            let payload = std::str::from_utf8(&bytes[2..bytes.len() - 2]).unwrap();
            let back = parse(payload).unwrap();
            assert_eq!(back.sizing, sizing);
            assert_eq!(back.text, "Title");
            assert!(encode(&sizing, "bad\ntext").is_none());
            assert!(encode(&TextSizing::default(), "ok").is_some());
        }

        #[test]
        fn span_planning_auto_and_explicit() {
            let auto = TextSizing {
                scale: 2,
                ..Default::default()
            };
            let plan = plan_span(&auto, 5).unwrap();
            assert_eq!((plan.cols, plan.rows), (10, 2));
            assert!(!plan.capped);
            let explicit = TextSizing {
                scale: 2,
                width: 4,
                halign: 1,
                ..Default::default()
            };
            let plan = plan_span(&explicit, 2).unwrap();
            assert_eq!(plan.cols, 8); // w=4 scaled cells × 2 rows scale
            assert_eq!(plan.pad_left, 2); // (8 - 4) / 2
            assert!(plan_span(&auto, MAX_SPAN_CELLS + 1).is_none());
        }

        #[test]
        fn tally_counts_without_retaining_text() {
            let mut tally = SizingTally::new();
            assert!(tally.feed("66;s=2;secret-title").is_some());
            assert!(tally.feed("66;;plain").is_some());
            assert!(tally.feed("66;s=99;nope").is_none());
            let text = summary(&tally);
            assert!(text.contains("runs=2"));
            assert!(text.contains("refused=1"));
            assert!(!text.contains("secret"));
        }

        #[test]
        fn caps_on_text_and_payload() {
            let long = format!("66;s=2;{}", "x".repeat(MAX_TEXT_CHARS + 1));
            assert!(parse(&long).is_none());
            let at_cap = format!("66;s=2;{}", "x".repeat(MAX_TEXT_CHARS));
            assert!(parse(&at_cap).is_some());
        }
    }
}

pub mod tab_stops {
    //! Tab-stop state: HTS, TBC, CHT, CBT, DECST8C.
    //!
    //! Every horizontal tab the grid executes consults a stop
    //! table that programs can rewrite: `ESC H` (HTS) sets a
    //! stop at the cursor, `CSI g` / `CSI 3 g` (TBC) clear
    //! one / all, `CSI Ps I` (CHT) and `CSI Ps Z` (CBT) move
    //! the cursor by tab stops, and `CSI ? 5 W` (DECST8C)
    //! resets stops to every 8 columns. Nothing in the crate
    //! modelled that table, so a program that set custom stops
    //! (editors, `tabs(1)` output) could not be honoured or
    //! tested headlessly.
    //!
    //! Columns are 0-based. The table is a bounded bitmap
    //! (width capped at [`MAX_COLS`]); motions past the last
    //! stop land on the final column, matching xterm. The
    //! expansion planner rewrites tabs in exported text
    //! against the same table under input/output caps.

    use super::{param_or, parse_csi_params};

    /// Widest grid the stop table will model.
    pub const MAX_COLS: usize = 4_096;
    /// Largest default-stop interval.
    pub const MAX_INTERVAL: usize = 64;
    /// Most characters [`expand_tabs`] will read.
    pub const MAX_EXPAND_INPUT_CHARS: usize = 100_000;
    /// Most characters [`expand_tabs`] will emit.
    pub const MAX_EXPAND_OUTPUT_CHARS: usize = 1_000_000;

    /// The tab-stop table for one grid width.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TabStops {
        width: usize,
        stops: Vec<bool>,
    }

    impl TabStops {
        /// Default stops every `interval` columns (8 when the
        /// interval is 0 or out of range), first stop at
        /// column `interval`. Width is clamped to
        /// `1..=MAX_COLS` — geometry from the window, not
        /// from the wire, so clamping is right here.
        pub fn new(width: usize, interval: usize) -> TabStops {
            let width = width.clamp(1, MAX_COLS);
            let interval = if interval == 0 || interval > MAX_INTERVAL {
                8
            } else {
                interval
            };
            let mut stops = vec![false; width];
            let mut col = interval;
            while col < width {
                stops[col] = true;
                col += interval;
            }
            TabStops { width, stops }
        }

        pub fn width(&self) -> usize {
            self.width
        }

        pub fn is_stop(&self, col: usize) -> bool {
            self.stops.get(col).copied().unwrap_or(false)
        }

        pub fn stop_count(&self) -> usize {
            self.stops.iter().filter(|stop| **stop).count()
        }

        /// Sorted stop columns (bounded by the width cap).
        pub fn stops(&self) -> Vec<usize> {
            self.stops
                .iter()
                .enumerate()
                .filter(|(_, stop)| **stop)
                .map(|(col, _)| col)
                .collect()
        }

        /// HTS: set a stop at `col`. False when out of range.
        pub fn set_at(&mut self, col: usize) -> bool {
            match self.stops.get_mut(col) {
                Some(slot) => {
                    *slot = true;
                    true
                }
                None => false,
            }
        }

        /// TBC 0: clear the stop at `col`.
        pub fn clear_at(&mut self, col: usize) -> bool {
            match self.stops.get_mut(col) {
                Some(slot) => {
                    *slot = false;
                    true
                }
                None => false,
            }
        }

        /// TBC 3: clear every stop.
        pub fn clear_all(&mut self) {
            self.stops.iter_mut().for_each(|slot| *slot = false);
        }

        /// DECST8C: reset to stops every 8 columns.
        pub fn reset_every_8(&mut self) {
            *self = TabStops::new(self.width, 8);
        }

        /// Resize, preserving stops that still fit and
        /// seeding newly exposed columns with default stops.
        pub fn resize(&mut self, width: usize) {
            let width = width.clamp(1, MAX_COLS);
            let old = std::mem::replace(self, TabStops::new(width, 8));
            for (col, stop) in old.stops.iter().enumerate().take(width.min(old.width)) {
                self.stops[col] = *stop;
            }
            self.width = width;
        }

        /// Column a tab from `col` lands on: the next stop
        /// strictly right of `col`, else the final column.
        pub fn next_tab(&self, col: usize) -> usize {
            let last = self.width - 1;
            let mut probe = col.saturating_add(1);
            while probe < self.width {
                if self.stops[probe] {
                    return probe;
                }
                probe += 1;
            }
            last.max(col.min(last))
        }

        /// Column a back-tab from `col` lands on: the nearest
        /// stop strictly left of `col`, else column 0.
        pub fn prev_tab(&self, col: usize) -> usize {
            let mut probe = col.min(self.width);
            while probe > 0 {
                probe -= 1;
                if self.stops[probe] {
                    return probe;
                }
            }
            0
        }

        /// CHT: advance `count` tab stops (count 0 acts as 1,
        /// per ECMA-48 defaulting; huge counts saturate at
        /// the final column in bounded steps).
        pub fn advance(&self, col: usize, count: u32) -> usize {
            let steps = count.clamp(1, MAX_COLS as u32);
            let mut at = col.min(self.width - 1);
            for _ in 0..steps {
                let next = self.next_tab(at);
                if next == at {
                    break;
                }
                at = next;
            }
            at
        }

        /// CBT: retreat `count` tab stops.
        pub fn retreat(&self, col: usize, count: u32) -> usize {
            let steps = count.clamp(1, MAX_COLS as u32);
            let mut at = col.min(self.width - 1);
            for _ in 0..steps {
                let prev = self.prev_tab(at);
                if prev == at {
                    break;
                }
                at = prev;
            }
            at
        }

        /// Spaces a tab at `col` expands to (at least 1
        /// unless already on the final column).
        pub fn tab_width_at(&self, col: usize) -> usize {
            self.next_tab(col).saturating_sub(col)
        }
    }

    /// One tab-related control function.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TabOp {
        /// `ESC H`
        SetAtCursor,
        /// `CSI g` / `CSI 0 g`
        ClearAtCursor,
        /// `CSI 3 g`
        ClearAll,
        /// `CSI Ps I`
        Forward(u32),
        /// `CSI Ps Z`
        Backward(u32),
        /// `CSI ? 5 W`
        ResetEvery8,
    }

    /// Parse one tab control function; `None` for anything
    /// else, including other TBC/CTC parameter values.
    pub fn parse_op(bytes: &[u8]) -> Option<TabOp> {
        if bytes == b"\x1bH" {
            return Some(TabOp::SetAtCursor);
        }
        if let Some(params) = parse_csi_params(bytes, Some(b'?'), b'W', 2, 99) {
            return if params == [Some(5)] {
                Some(TabOp::ResetEvery8)
            } else {
                None
            };
        }
        for final_byte in [b'g', b'I', b'Z'] {
            if let Some(params) = parse_csi_params(bytes, None, final_byte, 2, 100_000) {
                if params.len() > 1 {
                    return None;
                }
                let value = param_or(&params, 0, 0);
                return match final_byte {
                    b'g' => match value {
                        0 => Some(TabOp::ClearAtCursor),
                        3 => Some(TabOp::ClearAll),
                        _ => None,
                    },
                    b'I' => Some(TabOp::Forward(value)),
                    _ => Some(TabOp::Backward(value)),
                };
            }
        }
        None
    }

    /// Apply an op at cursor column `col`; returns the new
    /// cursor column (unchanged for table edits).
    pub fn apply(stops: &mut TabStops, op: TabOp, col: usize) -> usize {
        let col = col.min(stops.width() - 1);
        match op {
            TabOp::SetAtCursor => {
                stops.set_at(col);
                col
            }
            TabOp::ClearAtCursor => {
                stops.clear_at(col);
                col
            }
            TabOp::ClearAll => {
                stops.clear_all();
                col
            }
            TabOp::Forward(count) => stops.advance(col, count),
            TabOp::Backward(count) => stops.retreat(col, count),
            TabOp::ResetEvery8 => {
                stops.reset_every_8();
                col
            }
        }
    }

    /// Result of expanding tabs in a text run.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Expanded {
        pub text: String,
        pub tabs_expanded: usize,
        /// True when input or output caps cut the run short.
        pub truncated: bool,
    }

    /// Expand `\t` against `stops`, starting at `start_col`.
    /// Newlines reset the column; other control characters
    /// are dropped (exported text must not smuggle escapes).
    /// Character width is one cell per char — callers with
    /// wide text measure with `width.rs` first; this planner
    /// is for the common ASCII export path and says so.
    pub fn expand_tabs(text: &str, stops: &TabStops, start_col: usize) -> Expanded {
        let mut out = String::new();
        let mut out_chars = 0usize;
        let mut col = start_col.min(stops.width() - 1);
        let mut tabs = 0usize;
        let mut truncated = false;
        for (index, ch) in text.chars().enumerate() {
            if index >= MAX_EXPAND_INPUT_CHARS || out_chars >= MAX_EXPAND_OUTPUT_CHARS {
                truncated = true;
                break;
            }
            match ch {
                '\t' => {
                    let target = stops.next_tab(col);
                    let spaces = target.saturating_sub(col).max(1);
                    for _ in 0..spaces {
                        if out_chars >= MAX_EXPAND_OUTPUT_CHARS {
                            truncated = true;
                            break;
                        }
                        out.push(' ');
                        out_chars += 1;
                    }
                    col = target;
                    tabs += 1;
                }
                '\n' => {
                    out.push('\n');
                    out_chars += 1;
                    col = 0;
                }
                ch if ch.is_control() => {}
                ch => {
                    out.push(ch);
                    out_chars += 1;
                    col = (col + 1).min(stops.width() - 1);
                }
            }
        }
        Expanded {
            text: out,
            tabs_expanded: tabs,
            truncated,
        }
    }

    /// Counts-only summary.
    pub fn summary(stops: &TabStops) -> String {
        format!(
            "tab-stops: width={} stops={}",
            stops.width(),
            stops.stop_count()
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn default_stops_every_eight() {
            let stops = TabStops::new(80, 8);
            assert_eq!(stops.stops(), vec![8, 16, 24, 32, 40, 48, 56, 64, 72]);
            assert_eq!(stops.next_tab(0), 8);
            assert_eq!(stops.next_tab(8), 16);
            assert_eq!(stops.next_tab(79), 79);
            assert_eq!(stops.prev_tab(16), 8);
            assert_eq!(stops.prev_tab(8), 0);
            assert_eq!(stops.tab_width_at(3), 5);
        }

        #[test]
        fn custom_stops_and_clearing() {
            let mut stops = TabStops::new(40, 8);
            stops.clear_all();
            assert_eq!(stops.stop_count(), 0);
            assert_eq!(stops.next_tab(0), 39); // falls to final col
            assert!(stops.set_at(4));
            assert!(stops.set_at(12));
            assert!(!stops.set_at(40));
            assert_eq!(stops.next_tab(0), 4);
            assert_eq!(stops.advance(0, 2), 12);
            assert_eq!(stops.retreat(12, 1), 4);
            assert!(stops.clear_at(4));
            assert_eq!(stops.next_tab(0), 12);
            stops.reset_every_8();
            assert_eq!(stops.stops(), vec![8, 16, 24, 32]);
        }

        #[test]
        fn parse_and_apply_ops() {
            let mut stops = TabStops::new(80, 8);
            assert_eq!(parse_op(b"\x1bH"), Some(TabOp::SetAtCursor));
            assert_eq!(parse_op(b"\x1b[g"), Some(TabOp::ClearAtCursor));
            assert_eq!(parse_op(b"\x1b[3g"), Some(TabOp::ClearAll));
            assert_eq!(parse_op(b"\x1b[2I"), Some(TabOp::Forward(2)));
            assert_eq!(parse_op(b"\x1b[Z"), Some(TabOp::Backward(0)));
            assert_eq!(parse_op(b"\x1b[?5W"), Some(TabOp::ResetEvery8));
            assert_eq!(parse_op(b"\x1b[1g"), None);
            assert_eq!(parse_op(b"\x1b[?6W"), None);
            assert_eq!(apply(&mut stops, TabOp::Forward(2), 0), 16);
            assert_eq!(apply(&mut stops, TabOp::Backward(1), 16), 8);
            assert_eq!(apply(&mut stops, TabOp::SetAtCursor, 5), 5);
            assert!(stops.is_stop(5));
        }

        #[test]
        fn huge_counts_saturate() {
            let stops = TabStops::new(80, 8);
            assert_eq!(stops.advance(0, u32::MAX), 79);
            assert_eq!(stops.retreat(79, u32::MAX), 0);
            assert_eq!(stops.advance(0, 0), 8); // 0 defaults to 1
        }

        #[test]
        fn resize_preserves_and_seeds() {
            let mut stops = TabStops::new(24, 8);
            stops.set_at(5);
            stops.resize(40);
            assert!(stops.is_stop(5));
            assert!(stops.is_stop(32)); // seeded default
            stops.resize(10);
            assert_eq!(stops.width(), 10);
            assert!(stops.is_stop(5));
        }

        #[test]
        fn expand_tabs_against_table() {
            let stops = TabStops::new(80, 8);
            let expanded = expand_tabs("a\tb\ncc\td", &stops, 0);
            assert_eq!(expanded.text, "a       b\ncc      d");
            assert_eq!(expanded.tabs_expanded, 2);
            assert!(!expanded.truncated);
            // Controls are dropped, not smuggled.
            let dirty = expand_tabs("x\x1b[31my", &stops, 0);
            assert!(!dirty.text.contains('\x1b'));
        }

        #[test]
        fn width_is_clamped() {
            assert_eq!(TabStops::new(0, 8).width(), 1);
            assert_eq!(TabStops::new(usize::MAX, 8).width(), MAX_COLS);
            assert!(summary(&TabStops::new(80, 8)).contains("stops=9"));
        }
    }
}

pub mod query_caps {
    //! Terminal query requests: XTGETTCAP, DSR, DA.
    //!
    //! Programs probe the terminal before using features:
    //! `DCS + q <hex> ST` (XTGETTCAP) asks for terminfo
    //! capability values by hex-encoded name, `CSI Ps n`
    //! (DSR) asks for status / cursor position, and
    //! `CSI c` / `CSI > c` / `CSI = c` (DA) ask for device
    //! attributes. `capabilities.rs` parses the *responses*
    //! other terminals give; nothing here could parse a
    //! request addressed to us or build the reply, so a
    //! probing program (tmux, vim, kitty's own detection)
    //! got silence and fell back to the lowest common
    //! denominator.
    //!
    //! Replies are built only from a fixed capability table
    //! and caller-supplied geometry — never by echoing
    //! request bytes back — and every name/value is
    //! length-capped and restricted to printable ASCII, so a
    //! hostile query cannot make the terminal emit control
    //! bytes into the program's input stream.

    use super::{param_or, parse_csi_params};

    /// Most capabilities one XTGETTCAP request may name.
    pub const MAX_CAPS_PER_QUERY: usize = 32;
    /// Longest capability name accepted.
    pub const MAX_CAP_NAME_CHARS: usize = 32;
    /// Longest capability value emitted or accepted.
    pub const MAX_CAP_VALUE_CHARS: usize = 128;
    /// Largest XTGETTCAP payload accepted, in bytes.
    pub const MAX_PAYLOAD_BYTES: usize = 4_096;
    /// Largest cursor coordinate reported.
    pub const MAX_COORDINATE: u32 = 100_000;

    /// Capabilities this terminal answers for. Values are
    /// the terminfo-style strings programs expect; anything
    /// not listed is answered as unknown (`DCS 0 + r …`),
    /// never guessed.
    pub const KNOWN_CAPS: &[(&str, &str)] = &[
        ("TN", "xterm-256color"),
        ("Co", "256"),
        ("RGB", "8"),
        ("U8", "1"),
        ("Tc", "1"),
        ("Ms", "\x1b]52;%p1%s;%p2%s\x07"),
        ("Smulx", "\x1b[4:%p1%dm"),
        ("Setulc", "\x1b[58:2:%p1%d:%p2%d:%p3%dm"),
        ("Sync", "\x1b[?2026%?%p1%{1}%-%t%eh%?%p1%{0}%-%tl%;"),
        ("query", "1"),
    ];

    fn is_cap_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= MAX_CAP_NAME_CHARS
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
    }

    fn hex_decode(text: &str) -> Option<Vec<u8>> {
        if text.len() % 2 != 0 || text.len() > MAX_CAP_VALUE_CHARS * 2 {
            return None;
        }
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(text.len() / 2);
        let mut i = 0;
        while i < bytes.len() {
            let hi = (bytes[i] as char).to_digit(16)?;
            let lo = (bytes[i + 1] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 2;
        }
        Some(out)
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// Strip the DCS framing (`ESC P … ESC \`, also accepting
    /// the 7-bit `ESC P … ESC \` only — C1 introducers are
    /// refused so byte counts stay unambiguous) and return
    /// the payload when it starts with `prefix`.
    fn dcs_payload<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
        if bytes.len() > MAX_PAYLOAD_BYTES + 16
            || !bytes.starts_with(b"\x1bP")
            || !bytes.ends_with(b"\x1b\\")
        {
            return None;
        }
        let inner = &bytes[2..bytes.len() - 2];
        inner.strip_prefix(prefix)
    }

    /// Parse an XTGETTCAP request `DCS + q hex;hex ST` into
    /// capability names. Refuses bad hex, non-name bytes,
    /// duplicates are kept (programs may ask twice; the
    /// reply answers twice), and more than
    /// [`MAX_CAPS_PER_QUERY`] names.
    pub fn parse_xtgettcap_request(bytes: &[u8]) -> Option<Vec<String>> {
        let payload = dcs_payload(bytes, b"+q")?;
        if payload.len() > MAX_PAYLOAD_BYTES {
            return None;
        }
        let text = std::str::from_utf8(payload).ok()?;
        let mut names = Vec::new();
        for part in text.split(';') {
            if names.len() >= MAX_CAPS_PER_QUERY {
                return None;
            }
            let raw = hex_decode(part)?;
            let name = String::from_utf8(raw).ok()?;
            if !is_cap_name(&name) {
                return None;
            }
            names.push(name);
        }
        if names.is_empty() {
            return None;
        }
        Some(names)
    }

    /// Build the XTGETTCAP reply for `names`, answering from
    /// [`KNOWN_CAPS`] plus caller overrides (which win).
    /// Known: `DCS 1 + r name=hexvalue ST`; unknown:
    /// `DCS 0 + r name ST`. Names/values that fail the
    /// printable caps are answered as unknown rather than
    /// emitted raw.
    pub fn xtgettcap_response(names: &[String], overrides: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for name in names.iter().take(MAX_CAPS_PER_QUERY) {
            let value = overrides
                .iter()
                .find(|(key, _)| *key == name.as_str())
                .map(|(_, value)| *value)
                .or_else(|| {
                    KNOWN_CAPS
                        .iter()
                        .find(|(key, _)| *key == name.as_str())
                        .map(|(_, value)| *value)
                })
                .filter(|value| {
                    value.chars().count() <= MAX_CAP_VALUE_CHARS
                        && value
                            .chars()
                            .all(|ch| !ch.is_control() || ch == '\x1b' || ch == '\x07')
                });
            match (is_cap_name(name), value) {
                (true, Some(value)) => {
                    out.extend_from_slice(
                        format!(
                            "\x1bP1+r{}={}\x1b\\",
                            hex_encode(name.as_bytes()),
                            hex_encode(value.as_bytes())
                        )
                        .as_bytes(),
                    );
                }
                (true, None) => {
                    out.extend_from_slice(
                        format!("\x1bP0+r{}\x1b\\", hex_encode(name.as_bytes())).as_bytes(),
                    );
                }
                (false, _) => {}
            }
        }
        out
    }

    /// Parse an XTGETTCAP *response* stream (one or more
    /// `DCS 1 + r name=hex ST` / `DCS 0 + r name ST` frames)
    /// into `(name, Option<value>)` pairs. Values are
    /// returned only when printable-or-escape and capped;
    /// anything else yields `None` for the whole parse.
    pub fn parse_xtgettcap_response(bytes: &[u8]) -> Option<Vec<(String, Option<String>)>> {
        if bytes.len() > MAX_PAYLOAD_BYTES * 4 {
            return None;
        }
        let mut pairs = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            if pairs.len() >= MAX_CAPS_PER_QUERY {
                return None;
            }
            let end = rest
                .windows(2)
                .position(|window| window == b"\x1b\\")
                .map(|pos| pos + 2)?;
            let frame = &rest[..end];
            rest = &rest[end..];
            if let Some(payload) = dcs_payload(frame, b"1+r") {
                let text = std::str::from_utf8(payload).ok()?;
                let (name_hex, value_hex) = text.split_once('=')?;
                let name = String::from_utf8(hex_decode(name_hex)?).ok()?;
                if !is_cap_name(&name) {
                    return None;
                }
                let value = String::from_utf8(hex_decode(value_hex)?).ok()?;
                if value.chars().count() > MAX_CAP_VALUE_CHARS {
                    return None;
                }
                pairs.push((name, Some(value)));
            } else if let Some(payload) = dcs_payload(frame, b"0+r") {
                let text = std::str::from_utf8(payload).ok()?;
                let name = String::from_utf8(hex_decode(text)?).ok()?;
                if !is_cap_name(&name) {
                    return None;
                }
                pairs.push((name, None));
            } else {
                return None;
            }
        }
        if pairs.is_empty() {
            return None;
        }
        Some(pairs)
    }

    /// A Device Status Report request.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DsrRequest {
        /// `CSI 5 n` — operating status.
        Status,
        /// `CSI 6 n` — cursor position (CPR).
        CursorPosition,
        /// `CSI ? 6 n` — extended cursor position (DECXCPR).
        ExtendedCursorPosition,
        /// `CSI ? 15 n` — printer status.
        PrinterStatus,
        /// `CSI ? 25 n` — user-defined keys status.
        UdkStatus,
        /// `CSI ? 26 n` — keyboard dialect.
        KeyboardDialect,
        /// `CSI ? 53 n` — locator status.
        LocatorStatus,
        /// `CSI ? 996 n` — colour-scheme query (see
        /// `resize_notify`); recognised here so one parser
        /// routes every DSR.
        ColorScheme,
    }

    /// Parse a DSR request; unknown parameter values are
    /// refused rather than mapped to a guess.
    pub fn parse_dsr(bytes: &[u8]) -> Option<DsrRequest> {
        if let Some(params) = parse_csi_params(bytes, Some(b'?'), b'n', 2, 100_000) {
            if params.len() > 1 {
                return None;
            }
            return match param_or(&params, 0, 0) {
                6 => Some(DsrRequest::ExtendedCursorPosition),
                15 => Some(DsrRequest::PrinterStatus),
                25 => Some(DsrRequest::UdkStatus),
                26 => Some(DsrRequest::KeyboardDialect),
                53 => Some(DsrRequest::LocatorStatus),
                996 => Some(DsrRequest::ColorScheme),
                _ => None,
            };
        }
        let params = parse_csi_params(bytes, None, b'n', 2, 100_000)?;
        if params.len() > 1 {
            return None;
        }
        match param_or(&params, 0, 0) {
            5 => Some(DsrRequest::Status),
            6 => Some(DsrRequest::CursorPosition),
            _ => None,
        }
    }

    fn valid_coord(value: u32) -> bool {
        (1..=MAX_COORDINATE).contains(&value)
    }

    /// Build the reply for a DSR request. `row`/`col`/`page`
    /// are 1-based. `None` for out-of-range coordinates;
    /// the colour-scheme reply is built by `resize_notify`
    /// (it owns the scheme state), so it returns `None` here.
    pub fn dsr_response(request: DsrRequest, row: u32, col: u32, page: u32) -> Option<Vec<u8>> {
        Some(match request {
            DsrRequest::Status => b"\x1b[0n".to_vec(),
            DsrRequest::CursorPosition => {
                if !valid_coord(row) || !valid_coord(col) {
                    return None;
                }
                format!("\x1b[{row};{col}R").into_bytes()
            }
            DsrRequest::ExtendedCursorPosition => {
                if !valid_coord(row) || !valid_coord(col) || page > MAX_COORDINATE {
                    return None;
                }
                format!("\x1b[?{row};{col};{page}R").into_bytes()
            }
            // No printer / no UDKs / North-American keyboard /
            // no locator: the honest "not present" replies.
            DsrRequest::PrinterStatus => b"\x1b[?13n".to_vec(),
            DsrRequest::UdkStatus => b"\x1b[?21n".to_vec(),
            DsrRequest::KeyboardDialect => b"\x1b[?27;1n".to_vec(),
            DsrRequest::LocatorStatus => b"\x1b[?53n".to_vec(),
            DsrRequest::ColorScheme => return None,
        })
    }

    /// Parse a CPR / DECXCPR response into
    /// `(row, col, Option<page>)`, 1-based.
    pub fn parse_cpr(bytes: &[u8]) -> Option<(u32, u32, Option<u32>)> {
        if let Some(params) = parse_csi_params(bytes, Some(b'?'), b'R', 4, MAX_COORDINATE) {
            if params.len() != 3 {
                return None;
            }
            let row = param_or(&params, 0, 0);
            let col = param_or(&params, 1, 0);
            let page = param_or(&params, 2, 0);
            if !valid_coord(row) || !valid_coord(col) {
                return None;
            }
            return Some((row, col, Some(page)));
        }
        let params = parse_csi_params(bytes, None, b'R', 4, MAX_COORDINATE)?;
        if params.len() != 2 {
            return None;
        }
        let row = param_or(&params, 0, 0);
        let col = param_or(&params, 1, 0);
        if !valid_coord(row) || !valid_coord(col) {
            return None;
        }
        Some((row, col, None))
    }

    /// A Device Attributes request.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DaRequest {
        /// `CSI c` / `CSI 0 c`
        Primary,
        /// `CSI > c` / `CSI > 0 c`
        Secondary,
        /// `CSI = c` / `CSI = 0 c`
        Tertiary,
    }

    /// Parse a DA request. A non-zero parameter is a
    /// different (unsupported) request and is refused.
    pub fn parse_da(bytes: &[u8]) -> Option<DaRequest> {
        for (marker, kind) in [
            (None, DaRequest::Primary),
            (Some(b'>'), DaRequest::Secondary),
            (Some(b'='), DaRequest::Tertiary),
        ] {
            if let Some(params) = parse_csi_params(bytes, marker, b'c', 2, 100_000) {
                if params.len() <= 1 && param_or(&params, 0, 0) == 0 {
                    return Some(kind);
                }
                return None;
            }
        }
        None
    }

    /// Build a primary DA reply `CSI ? class ; attr… c`.
    /// Attributes are capped in count and value; the class
    /// (62 = VT220-class, 65 = VT525-class…) must be sane.
    pub fn primary_da_response(class: u32, attrs: &[u32]) -> Option<Vec<u8>> {
        if !(60..=69).contains(&class) || attrs.len() > 16 || attrs.iter().any(|a| *a > 999) {
            return None;
        }
        let mut text = format!("\x1b[?{class}");
        for attr in attrs {
            text.push_str(&format!(";{attr}"));
        }
        text.push('c');
        Some(text.into_bytes())
    }

    /// Build a secondary DA reply `CSI > type ; version ; 0 c`.
    pub fn secondary_da_response(term_type: u32, version: u32) -> Option<Vec<u8>> {
        if term_type > 999 || version > 99_999 {
            return None;
        }
        Some(format!("\x1b[>{term_type};{version};0c").into_bytes())
    }

    /// Build a tertiary DA reply `DCS ! | hex-unit-id ST`.
    /// The unit id is at most 8 hex digits (a site id, never
    /// a serial that could fingerprint the user beyond what
    /// the caller chose to supply).
    pub fn tertiary_da_response(unit_id_hex: &str) -> Option<Vec<u8>> {
        if unit_id_hex.is_empty()
            || unit_id_hex.len() > 8
            || !unit_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        Some(format!("\x1bP!|{}\x1b\\", unit_id_hex.to_ascii_uppercase()).into_bytes())
    }

    /// Running tally of queries seen. Counts only; capability
    /// names/values are not retained.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct QueryTally {
        pub xtgettcap: u64,
        pub caps_asked: u64,
        pub dsr: u64,
        pub da: u64,
        pub refused: u64,
    }

    impl QueryTally {
        pub fn new() -> QueryTally {
            QueryTally::default()
        }

        /// Classify one complete sequence and count it.
        /// Returns a short kind label for routing.
        pub fn feed(&mut self, bytes: &[u8]) -> Option<&'static str> {
            if let Some(names) = parse_xtgettcap_request(bytes) {
                self.xtgettcap = self.xtgettcap.saturating_add(1);
                self.caps_asked = self.caps_asked.saturating_add(names.len() as u64);
                return Some("xtgettcap");
            }
            if parse_dsr(bytes).is_some() {
                self.dsr = self.dsr.saturating_add(1);
                return Some("dsr");
            }
            if parse_da(bytes).is_some() {
                self.da = self.da.saturating_add(1);
                return Some("da");
            }
            self.refused = self.refused.saturating_add(1);
            None
        }
    }

    /// Counts-only summary.
    pub fn summary(tally: &QueryTally) -> String {
        format!(
            "query-caps: xtgettcap={} caps-asked={} dsr={} da={} refused={}",
            tally.xtgettcap, tally.caps_asked, tally.dsr, tally.da, tally.refused
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn hex(text: &str) -> String {
            hex_encode(text.as_bytes())
        }

        #[test]
        fn xtgettcap_request_parse() {
            let request = format!("\x1bP+q{};{}\x1b\\", hex("TN"), hex("Co"));
            assert_eq!(
                parse_xtgettcap_request(request.as_bytes()),
                Some(vec!["TN".to_string(), "Co".to_string()])
            );
            // Bad hex, bad name bytes, oversized counts refuse.
            assert!(parse_xtgettcap_request(b"\x1bP+qzz\x1b\\").is_none());
            let evil = format!("\x1bP+q{}\x1b\\", hex("TN\x1b[31m"));
            assert!(parse_xtgettcap_request(evil.as_bytes()).is_none());
            let many = format!("\x1bP+q{}\x1b\\", vec![hex("TN"); 33].join(";"));
            assert!(parse_xtgettcap_request(many.as_bytes()).is_none());
            assert!(parse_xtgettcap_request(b"\x1bP+q\x1b\\").is_none());
        }

        #[test]
        fn xtgettcap_response_round_trip() {
            let names = vec!["TN".to_string(), "Nope".to_string(), "Co".to_string()];
            let reply = xtgettcap_response(&names, &[("Co", "16777216")]);
            let parsed = parse_xtgettcap_response(&reply).unwrap();
            assert_eq!(parsed[0], ("TN".into(), Some("xterm-256color".into())));
            assert_eq!(parsed[1], ("Nope".into(), None));
            assert_eq!(parsed[2], ("Co".into(), Some("16777216".into())));
            // A hostile override value is answered as unknown,
            // never emitted with control bytes.
            let reply = xtgettcap_response(&["TN".to_string()], &[("TN", "x\x00y")]);
            let parsed = parse_xtgettcap_response(&reply).unwrap();
            assert_eq!(parsed[0].1, None);
        }

        #[test]
        fn dsr_parse_and_respond() {
            assert_eq!(parse_dsr(b"\x1b[5n"), Some(DsrRequest::Status));
            assert_eq!(parse_dsr(b"\x1b[6n"), Some(DsrRequest::CursorPosition));
            assert_eq!(
                parse_dsr(b"\x1b[?6n"),
                Some(DsrRequest::ExtendedCursorPosition)
            );
            assert_eq!(parse_dsr(b"\x1b[?996n"), Some(DsrRequest::ColorScheme));
            assert_eq!(parse_dsr(b"\x1b[7n"), None);
            assert_eq!(parse_dsr(b"\x1b[6;1n"), None);
            assert_eq!(
                dsr_response(DsrRequest::CursorPosition, 3, 7, 1).unwrap(),
                b"\x1b[3;7R"
            );
            assert_eq!(
                dsr_response(DsrRequest::ExtendedCursorPosition, 3, 7, 2).unwrap(),
                b"\x1b[?3;7;2R"
            );
            assert!(dsr_response(DsrRequest::CursorPosition, 0, 7, 1).is_none());
            assert!(dsr_response(DsrRequest::ColorScheme, 1, 1, 1).is_none());
        }

        #[test]
        fn cpr_parse() {
            assert_eq!(parse_cpr(b"\x1b[24;80R"), Some((24, 80, None)));
            assert_eq!(parse_cpr(b"\x1b[?24;80;1R"), Some((24, 80, Some(1))));
            assert_eq!(parse_cpr(b"\x1b[0;80R"), None);
            assert_eq!(parse_cpr(b"\x1b[24R"), None);
            assert_eq!(parse_cpr(b"\x1b[999999;1R"), None);
        }

        #[test]
        fn da_parse_and_respond() {
            assert_eq!(parse_da(b"\x1b[c"), Some(DaRequest::Primary));
            assert_eq!(parse_da(b"\x1b[0c"), Some(DaRequest::Primary));
            assert_eq!(parse_da(b"\x1b[>c"), Some(DaRequest::Secondary));
            assert_eq!(parse_da(b"\x1b[=0c"), Some(DaRequest::Tertiary));
            assert_eq!(parse_da(b"\x1b[1c"), None);
            assert_eq!(
                primary_da_response(65, &[1, 2, 4]).unwrap(),
                b"\x1b[?65;1;2;4c"
            );
            assert!(primary_da_response(10, &[]).is_none());
            assert!(primary_da_response(65, &[1000]).is_none());
            assert_eq!(secondary_da_response(0, 100).unwrap(), b"\x1b[>0;100;0c");
            assert_eq!(tertiary_da_response("1a2b").unwrap(), b"\x1bP!|1A2B\x1b\\");
            assert!(tertiary_da_response("xyz").is_none());
            assert!(tertiary_da_response("123456789").is_none());
        }

        #[test]
        fn tally_counts_kinds() {
            let mut tally = QueryTally::new();
            let request = format!("\x1bP+q{}\x1b\\", hex("RGB"));
            assert_eq!(tally.feed(request.as_bytes()), Some("xtgettcap"));
            assert_eq!(tally.feed(b"\x1b[6n"), Some("dsr"));
            assert_eq!(tally.feed(b"\x1b[c"), Some("da"));
            assert_eq!(tally.feed(b"\x1b[31m"), None);
            assert!(summary(&tally).contains("refused=1"));
        }
    }
}

pub mod resize_notify {
    //! In-band resize (2048) and colour-scheme (2031) reports.
    //!
    //! A program that sets DECSET 2048 is told about resizes
    //! *in band*, on its input stream, as
    //! `CSI 48 ; rows ; cols ; height-px ; width-px t` —
    //! no SIGWINCH race and pixel geometry included. A
    //! program that sets DECSET 2031 is told when the
    //! terminal's colour scheme flips between dark and light
    //! (`CSI ? 997 ; 1 n` dark, `CSI ? 997 ; 2 n` light) and
    //! may query it any time with `CSI ? 996 n`.
    //! `capabilities.rs` names both modes and `mode_report.rs`
    //! can report them set/reset; nothing encoded, decoded,
    //! coalesced or deduplicated the reports themselves.
    //!
    //! The coalescer is the piece a window actually needs:
    //! a drag-resize produces hundreds of geometry changes,
    //! and forwarding each one makes the program redraw
    //! hundreds of times. Reports are rate-limited with the
    //! *latest* geometry always winning, and a trailing
    //! report is guaranteed via [`ResizeCoalescer::poll`] /
    //! [`ResizeCoalescer::flush`].

    use super::{param_or, parse_csi_params};

    /// Largest row/column count in a resize report.
    pub const MAX_CELLS: u32 = 10_000;
    /// Largest pixel dimension in a resize report.
    pub const MAX_PIXELS: u32 = 100_000;
    /// Default minimum interval between sent reports.
    pub const DEFAULT_MIN_INTERVAL_MS: u64 = 50;

    /// One in-band resize report. Rows/cols are cells;
    /// pixel fields may be 0 when the platform cannot say.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ResizeReport {
        pub rows: u32,
        pub cols: u32,
        pub height_px: u32,
        pub width_px: u32,
    }

    impl ResizeReport {
        pub fn validate(&self) -> bool {
            (1..=MAX_CELLS).contains(&self.rows)
                && (1..=MAX_CELLS).contains(&self.cols)
                && self.height_px <= MAX_PIXELS
                && self.width_px <= MAX_PIXELS
        }

        /// Cell size in milli-pixels, when pixel geometry is
        /// present: `(width_milli, height_milli)`.
        pub fn cell_milli_px(&self) -> Option<(u32, u32)> {
            if self.width_px == 0 || self.height_px == 0 || !self.validate() {
                return None;
            }
            Some((
                self.width_px.saturating_mul(1000) / self.cols,
                self.height_px.saturating_mul(1000) / self.rows,
            ))
        }
    }

    /// Encode `CSI 48 ; rows ; cols ; h ; w t`.
    pub fn encode_resize(report: &ResizeReport) -> Option<Vec<u8>> {
        if !report.validate() {
            return None;
        }
        Some(
            format!(
                "\x1b[48;{};{};{};{}t",
                report.rows, report.cols, report.height_px, report.width_px
            )
            .into_bytes(),
        )
    }

    /// Decode a resize report. The leading 48 and all four
    /// geometry fields are required (a partial report is a
    /// different XTWINOPS reply, not a resize).
    pub fn decode_resize(bytes: &[u8]) -> Option<ResizeReport> {
        let params = parse_csi_params(bytes, None, b't', 6, MAX_PIXELS)?;
        if params.len() != 5 || param_or(&params, 0, 0) != 48 {
            return None;
        }
        let report = ResizeReport {
            rows: param_or(&params, 1, 0),
            cols: param_or(&params, 2, 0),
            height_px: param_or(&params, 3, 0),
            width_px: param_or(&params, 4, 0),
        };
        report.validate().then_some(report)
    }

    /// Terminal colour scheme, as reported by DSR 997.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ColorScheme {
        Dark,
        Light,
    }

    impl ColorScheme {
        pub fn code(self) -> u32 {
            match self {
                ColorScheme::Dark => 1,
                ColorScheme::Light => 2,
            }
        }
        pub fn from_code(code: u32) -> Option<ColorScheme> {
            match code {
                1 => Some(ColorScheme::Dark),
                2 => Some(ColorScheme::Light),
                _ => None,
            }
        }
        pub fn label(self) -> &'static str {
            match self {
                ColorScheme::Dark => "dark",
                ColorScheme::Light => "light",
            }
        }
    }

    /// Encode a colour-scheme report `CSI ? 997 ; Ps n`.
    pub fn encode_scheme(scheme: ColorScheme) -> Vec<u8> {
        format!("\x1b[?997;{}n", scheme.code()).into_bytes()
    }

    /// Decode a colour-scheme report.
    pub fn decode_scheme(bytes: &[u8]) -> Option<ColorScheme> {
        let params = parse_csi_params(bytes, Some(b'?'), b'n', 3, 100_000)?;
        if params.len() != 2 || param_or(&params, 0, 0) != 997 {
            return None;
        }
        ColorScheme::from_code(param_or(&params, 1, 0))
    }

    /// True for the colour-scheme query `CSI ? 996 n`.
    pub fn is_scheme_query(bytes: &[u8]) -> bool {
        parse_csi_params(bytes, Some(b'?'), b'n', 2, 100_000)
            .is_some_and(|params| params.len() == 1 && param_or(&params, 0, 0) == 996)
    }

    /// DECSET 2048 / 2031 mode tracking plus scheme state.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct NotifyModes {
        pub inband_resize: bool,
        pub scheme_reporting: bool,
        pub scheme: Option<ColorScheme>,
        pub toggles: u64,
        pub scheme_changes: u64,
        pub scheme_queries: u64,
    }

    impl NotifyModes {
        pub fn new() -> NotifyModes {
            NotifyModes::default()
        }

        /// Apply one complete sequence: a 2048/2031 toggle
        /// (possibly batched with other modes) or a scheme
        /// query. Returns bytes to write to the program when
        /// the sequence demands an immediate reply (the
        /// initial resize report on enabling 2048 is the
        /// caller's job, since only it knows the geometry;
        /// a scheme query is answered here when the scheme
        /// is known).
        pub fn feed(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
            if is_scheme_query(bytes) {
                self.scheme_queries = self.scheme_queries.saturating_add(1);
                return self.scheme.map(encode_scheme);
            }
            for (final_byte, set) in [(b'h', true), (b'l', false)] {
                if let Some(params) = parse_csi_params(bytes, Some(b'?'), final_byte, 32, 100_000) {
                    let mut touched = false;
                    for mode in params.iter().flatten() {
                        match mode {
                            2048 => {
                                self.inband_resize = set;
                                touched = true;
                            }
                            2031 => {
                                self.scheme_reporting = set;
                                touched = true;
                            }
                            _ => {}
                        }
                    }
                    if touched {
                        self.toggles = self.toggles.saturating_add(1);
                    }
                    return None;
                }
            }
            None
        }

        /// Record a scheme flip. Returns the report to send
        /// when reporting is enabled and the scheme actually
        /// changed (repeat notifications are deduplicated).
        pub fn set_scheme(&mut self, scheme: ColorScheme) -> Option<Vec<u8>> {
            if self.scheme == Some(scheme) {
                return None;
            }
            self.scheme = Some(scheme);
            self.scheme_changes = self.scheme_changes.saturating_add(1);
            self.scheme_reporting.then(|| encode_scheme(scheme))
        }
    }

    /// Rate-limiting resize coalescer. Time is injected
    /// (milliseconds, any epoch) so behaviour is testable.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ResizeCoalescer {
        min_interval_ms: u64,
        last_sent_ms: Option<u64>,
        last_sent: Option<ResizeReport>,
        pending: Option<ResizeReport>,
        pub sent: u64,
        pub coalesced: u64,
        pub deduplicated: u64,
    }

    impl ResizeCoalescer {
        pub fn new(min_interval_ms: u64) -> ResizeCoalescer {
            ResizeCoalescer {
                min_interval_ms,
                last_sent_ms: None,
                last_sent: None,
                pending: None,
                sent: 0,
                coalesced: 0,
                deduplicated: 0,
            }
        }

        pub fn pending(&self) -> Option<ResizeReport> {
            self.pending
        }

        fn due(&self, now_ms: u64) -> bool {
            match self.last_sent_ms {
                None => true,
                Some(last) => now_ms.saturating_sub(last) >= self.min_interval_ms,
            }
        }

        fn emit(&mut self, report: ResizeReport, now_ms: u64) -> ResizeReport {
            self.last_sent_ms = Some(now_ms);
            self.last_sent = Some(report);
            self.pending = None;
            self.sent = self.sent.saturating_add(1);
            report
        }

        /// Offer a new geometry. Returns the report to send
        /// now, or `None` when it was coalesced into the
        /// pending slot (latest wins) or deduplicated
        /// against the last sent report. Invalid geometry is
        /// dropped silently — it comes from the window, and
        /// the window will offer the next one.
        pub fn offer(&mut self, report: ResizeReport, now_ms: u64) -> Option<ResizeReport> {
            if !report.validate() {
                return None;
            }
            if self.last_sent == Some(report) && self.pending.is_none() {
                self.deduplicated = self.deduplicated.saturating_add(1);
                return None;
            }
            if self.due(now_ms) && self.pending.is_none() {
                return Some(self.emit(report, now_ms));
            }
            if self.pending.is_some() {
                self.coalesced = self.coalesced.saturating_add(1);
            }
            self.pending = Some(report);
            // If the interval has elapsed since the last send
            // (pending was left by an earlier burst), the
            // newest geometry may go immediately.
            if self.due(now_ms) {
                let report = self.pending.take()?;
                if self.last_sent == Some(report) {
                    self.deduplicated = self.deduplicated.saturating_add(1);
                    return None;
                }
                return Some(self.emit(report, now_ms));
            }
            None
        }

        /// Send the pending report when the interval has
        /// elapsed; call from a timer.
        pub fn poll(&mut self, now_ms: u64) -> Option<ResizeReport> {
            if !self.due(now_ms) {
                return None;
            }
            let report = self.pending.take()?;
            if self.last_sent == Some(report) {
                self.deduplicated = self.deduplicated.saturating_add(1);
                return None;
            }
            Some(self.emit(report, now_ms))
        }

        /// Send any pending report immediately (drag ended,
        /// window closing, mode being disabled).
        pub fn flush(&mut self, now_ms: u64) -> Option<ResizeReport> {
            let report = self.pending.take()?;
            if self.last_sent == Some(report) {
                self.deduplicated = self.deduplicated.saturating_add(1);
                return None;
            }
            Some(self.emit(report, now_ms))
        }
    }

    /// Counts-only summary.
    pub fn summary(modes: &NotifyModes, coalescer: &ResizeCoalescer) -> String {
        format!(
            "resize-notify: inband={} scheme-reporting={} scheme={} toggles={} scheme-changes={} sent={} coalesced={} deduplicated={}",
            modes.inband_resize,
            modes.scheme_reporting,
            modes.scheme.map(|s| s.label()).unwrap_or("unknown"),
            modes.toggles,
            modes.scheme_changes,
            coalescer.sent,
            coalescer.coalesced,
            coalescer.deduplicated
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn report(rows: u32, cols: u32) -> ResizeReport {
            ResizeReport {
                rows,
                cols,
                height_px: rows * 20,
                width_px: cols * 10,
            }
        }

        #[test]
        fn resize_round_trip_and_caps() {
            let original = report(24, 80);
            let bytes = encode_resize(&original).unwrap();
            assert_eq!(bytes, b"\x1b[48;24;80;480;800t");
            assert_eq!(decode_resize(&bytes), Some(original));
            assert_eq!(original.cell_milli_px(), Some((10_000, 20_000)));
            assert!(decode_resize(b"\x1b[48;0;80;480;800t").is_none());
            assert!(decode_resize(b"\x1b[48;24;80t").is_none());
            assert!(decode_resize(b"\x1b[8;24;80;480;800t").is_none());
            assert!(encode_resize(&report(0, 80)).is_none());
            assert!(encode_resize(&report(24, MAX_CELLS + 1)).is_none());
        }

        #[test]
        fn scheme_report_round_trip() {
            assert_eq!(encode_scheme(ColorScheme::Dark), b"\x1b[?997;1n");
            assert_eq!(decode_scheme(b"\x1b[?997;2n"), Some(ColorScheme::Light));
            assert_eq!(decode_scheme(b"\x1b[?997;3n"), None);
            assert_eq!(decode_scheme(b"\x1b[?996n"), None);
            assert!(is_scheme_query(b"\x1b[?996n"));
            assert!(!is_scheme_query(b"\x1b[?997;1n"));
        }

        #[test]
        fn mode_tracking_and_scheme_dedupe() {
            let mut modes = NotifyModes::new();
            modes.feed(b"\x1b[?2048;2031h");
            assert!(modes.inband_resize && modes.scheme_reporting);
            // Query before the scheme is known: no reply.
            assert_eq!(modes.feed(b"\x1b[?996n"), None);
            assert_eq!(
                modes.set_scheme(ColorScheme::Dark),
                Some(b"\x1b[?997;1n".to_vec())
            );
            assert_eq!(modes.set_scheme(ColorScheme::Dark), None); // dedupe
            assert_eq!(modes.feed(b"\x1b[?996n"), Some(b"\x1b[?997;1n".to_vec()));
            modes.feed(b"\x1b[?2031l");
            assert!(!modes.scheme_reporting);
            // Flip while reporting off: state updates, no bytes.
            assert_eq!(modes.set_scheme(ColorScheme::Light), None);
            assert_eq!(modes.scheme, Some(ColorScheme::Light));
            assert_eq!(modes.scheme_changes, 2);
        }

        #[test]
        fn coalescer_rate_limits_latest_wins() {
            let mut coalescer = ResizeCoalescer::new(50);
            assert_eq!(coalescer.offer(report(24, 80), 0), Some(report(24, 80)));
            assert_eq!(coalescer.offer(report(25, 80), 10), None);
            assert_eq!(coalescer.offer(report(26, 81), 20), None);
            assert_eq!(coalescer.coalesced, 1);
            assert_eq!(coalescer.poll(30), None); // not due yet
            assert_eq!(coalescer.poll(50), Some(report(26, 81)));
            assert_eq!(coalescer.sent, 2);
            // Same geometry again: deduplicated.
            assert_eq!(coalescer.offer(report(26, 81), 200), None);
            assert_eq!(coalescer.deduplicated, 1);
        }

        #[test]
        fn coalescer_flush_sends_trailing_report() {
            let mut coalescer = ResizeCoalescer::new(50);
            coalescer.offer(report(24, 80), 0);
            coalescer.offer(report(30, 100), 10);
            assert_eq!(coalescer.flush(15), Some(report(30, 100)));
            assert_eq!(coalescer.flush(16), None);
            assert_eq!(coalescer.pending(), None);
        }

        #[test]
        fn summary_is_counts_only() {
            let modes = NotifyModes::new();
            let coalescer = ResizeCoalescer::new(DEFAULT_MIN_INTERVAL_MS);
            assert!(summary(&modes, &coalescer).contains("scheme=unknown"));
        }
    }
}

pub mod legacy_keys {
    //! Legacy xterm key encoding (the pre-kitty wire format).
    //!
    //! `keyboard.rs` speaks kitty and `modifyOtherKeys`, but
    //! most programs still negotiate neither, and for them
    //! the terminal must produce the legacy sequences: cursor
    //! keys as `CSI A` or, under DECCKM application mode,
    //! `SS3 A`; the keypad as literals or, under DECKPAM,
    //! `SS3 p`…`SS3 y`; F1–F4 as `SS3 P`…`SS3 S`, F5–F12 as
    //! `CSI 15 ~`…`CSI 24 ~`; editing keys as `CSI Ps ~`;
    //! modifiers folded into the `1 + bits` parameter
    //! (`CSI 1 ; 5 A` is Ctrl+Up). `input.rs` tracks the
    //! DECCKM/DECKPAM flags but nothing encoded or decoded
    //! the keys themselves, so the fallback path was
    //! untestable headlessly.
    //!
    //! Decoding is the strict inverse used by tests, macro
    //! recorders and agent input replay: it accepts the
    //! canonical forms above plus the common Home/End
    //! variants (`CSI 1 ~` / `CSI 4 ~`), and refuses
    //! anything else rather than guessing. The well-known
    //! legacy ambiguities (Ctrl+I vs Tab, Esc vs Alt) are
    //! *not* papered over: character keys are out of scope
    //! here precisely because legacy encoding cannot
    //! represent them distinctly — that is what
    //! `keyboard.rs` is for.

    use super::{param_or, parse_csi_params};

    /// Most keys one batch encode will process.
    pub const MAX_BATCH_KEYS: usize = 4_096;
    /// Longest accepted legacy sequence, in bytes.
    pub const MAX_SEQUENCE_BYTES: usize = 16;

    /// Modifier bits in xterm parameter order.
    pub mod mods {
        pub const SHIFT: u8 = 0b001;
        pub const ALT: u8 = 0b010;
        pub const CTRL: u8 = 0b100;
        pub const ALL: u8 = 0b111;
    }

    /// xterm modifier parameter: `1 + bits`, range 1–8.
    pub fn modifier_param(bits: u8) -> Option<u32> {
        if bits & !mods::ALL != 0 {
            return None;
        }
        Some(1 + u32::from(bits))
    }

    /// Inverse of [`modifier_param`].
    pub fn bits_from_param(param: u32) -> Option<u8> {
        if (1..=8).contains(&param) {
            Some((param - 1) as u8)
        } else {
            None
        }
    }

    /// A key with a legacy encoding.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LegacyKey {
        Up,
        Down,
        Right,
        Left,
        Home,
        End,
        Insert,
        Delete,
        PageUp,
        PageDown,
        /// F1–F12.
        Function(u8),
        /// Keypad digit 0–9.
        KeypadDigit(u8),
        /// Keypad operator: one of `* + - , .` or Enter
        /// (`'\r'`).
        KeypadOp(char),
        /// Shift+Tab (`CSI Z`).
        BackTab,
    }

    impl LegacyKey {
        pub fn validate(&self) -> bool {
            match self {
                LegacyKey::Function(n) => (1..=12).contains(n),
                LegacyKey::KeypadDigit(n) => *n <= 9,
                LegacyKey::KeypadOp(op) => matches!(op, '*' | '+' | '-' | ',' | '.' | '\r'),
                _ => true,
            }
        }

        /// Short label for diagnostics (never user text).
        pub fn label(&self) -> &'static str {
            match self {
                LegacyKey::Up => "up",
                LegacyKey::Down => "down",
                LegacyKey::Right => "right",
                LegacyKey::Left => "left",
                LegacyKey::Home => "home",
                LegacyKey::End => "end",
                LegacyKey::Insert => "insert",
                LegacyKey::Delete => "delete",
                LegacyKey::PageUp => "page-up",
                LegacyKey::PageDown => "page-down",
                LegacyKey::Function(_) => "function",
                LegacyKey::KeypadDigit(_) => "keypad-digit",
                LegacyKey::KeypadOp(_) => "keypad-op",
                LegacyKey::BackTab => "back-tab",
            }
        }
    }

    /// The two mode flags that change legacy encoding.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct LegacyModes {
        /// DECCKM (DECSET 1): cursor keys send SS3 form.
        pub application_cursor: bool,
        /// DECKPAM (`ESC =`): keypad sends SS3 form.
        pub application_keypad: bool,
    }

    fn cursor_final(key: LegacyKey) -> Option<u8> {
        Some(match key {
            LegacyKey::Up => b'A',
            LegacyKey::Down => b'B',
            LegacyKey::Right => b'C',
            LegacyKey::Left => b'D',
            LegacyKey::Home => b'H',
            LegacyKey::End => b'F',
            _ => return None,
        })
    }

    fn tilde_code(key: LegacyKey) -> Option<u32> {
        Some(match key {
            LegacyKey::Insert => 2,
            LegacyKey::Delete => 3,
            LegacyKey::PageUp => 5,
            LegacyKey::PageDown => 6,
            LegacyKey::Function(5) => 15,
            LegacyKey::Function(6) => 17,
            LegacyKey::Function(7) => 18,
            LegacyKey::Function(8) => 19,
            LegacyKey::Function(9) => 20,
            LegacyKey::Function(10) => 21,
            LegacyKey::Function(11) => 23,
            LegacyKey::Function(12) => 24,
            _ => return None,
        })
    }

    fn key_from_tilde(code: u32) -> Option<LegacyKey> {
        Some(match code {
            1 | 7 => LegacyKey::Home,
            2 => LegacyKey::Insert,
            3 => LegacyKey::Delete,
            4 | 8 => LegacyKey::End,
            5 => LegacyKey::PageUp,
            6 => LegacyKey::PageDown,
            15 => LegacyKey::Function(5),
            17 => LegacyKey::Function(6),
            18 => LegacyKey::Function(7),
            19 => LegacyKey::Function(8),
            20 => LegacyKey::Function(9),
            21 => LegacyKey::Function(10),
            23 => LegacyKey::Function(11),
            24 => LegacyKey::Function(12),
            _ => return None,
        })
    }

    fn keypad_ss3(key: LegacyKey) -> Option<u8> {
        Some(match key {
            LegacyKey::KeypadDigit(n) if n <= 9 => b'p' + n,
            LegacyKey::KeypadOp('*') => b'j',
            LegacyKey::KeypadOp('+') => b'k',
            LegacyKey::KeypadOp(',') => b'l',
            LegacyKey::KeypadOp('-') => b'm',
            LegacyKey::KeypadOp('.') => b'n',
            LegacyKey::KeypadOp('\r') => b'M',
            _ => return None,
        })
    }

    /// Encode one key under `modes` with modifier `bits`
    /// (see [`mods`]). `None` for an invalid key or bits
    /// outside shift/alt/ctrl. BackTab already implies
    /// shift; passing extra bits still encodes plain
    /// `CSI Z` (xterm has no modified back-tab legacy form),
    /// which the caller can detect via [`LegacyKey::label`]
    /// if it cares — documented rather than silently
    /// inventing a sequence.
    pub fn encode(key: LegacyKey, bits: u8, modes: LegacyModes) -> Option<Vec<u8>> {
        if !key.validate() {
            return None;
        }
        let param = modifier_param(bits)?;
        let modified = bits != 0;
        // Cursor keys and Home/End.
        if let Some(final_byte) = cursor_final(key) {
            let final_char = final_byte as char;
            return Some(if modified {
                format!("\x1b[1;{param}{final_char}").into_bytes()
            } else if modes.application_cursor {
                format!("\x1bO{final_char}").into_bytes()
            } else {
                format!("\x1b[{final_char}").into_bytes()
            });
        }
        // F1–F4: SS3 P/Q/R/S, modified CSI 1;mod P…
        if let LegacyKey::Function(n @ 1..=4) = key {
            let final_char = (b'P' + n - 1) as char;
            return Some(if modified {
                format!("\x1b[1;{param}{final_char}").into_bytes()
            } else {
                format!("\x1bO{final_char}").into_bytes()
            });
        }
        // Tilde keys: editing keys and F5–F12.
        if let Some(code) = tilde_code(key) {
            return Some(if modified {
                format!("\x1b[{code};{param}~").into_bytes()
            } else {
                format!("\x1b[{code}~").into_bytes()
            });
        }
        // Keypad. Modified keypad keys have no legacy form:
        // emitting the bare literal would drop the modifier
        // (Ctrl+keypad-Enter became plain Enter, proof 12).
        if let Some(final_byte) = keypad_ss3(key) {
            if modified {
                return None;
            }
            if modes.application_keypad {
                return Some(vec![0x1b, b'O', final_byte]);
            }
            // Numeric keypad (or modified): the literal.
            let literal = match key {
                LegacyKey::KeypadDigit(n) => char::from(b'0' + n),
                LegacyKey::KeypadOp(op) => op,
                _ => return None,
            };
            return Some(literal.to_string().into_bytes());
        }
        if key == LegacyKey::BackTab {
            return Some(b"\x1b[Z".to_vec());
        }
        None
    }

    /// Decode one legacy sequence into `(key, modifier
    /// bits)`. Accepts canonical CSI/SS3 forms and the
    /// Home/End tilde variants; refuses partial, oversized
    /// or unknown sequences.
    pub fn decode(bytes: &[u8]) -> Option<(LegacyKey, u8)> {
        if bytes.is_empty() || bytes.len() > MAX_SEQUENCE_BYTES {
            return None;
        }
        // SS3 forms: ESC O <final>.
        if bytes.len() == 3 && bytes[0] == 0x1b && bytes[1] == b'O' {
            let key = match bytes[2] {
                b'A' => LegacyKey::Up,
                b'B' => LegacyKey::Down,
                b'C' => LegacyKey::Right,
                b'D' => LegacyKey::Left,
                b'H' => LegacyKey::Home,
                b'F' => LegacyKey::End,
                b'P'..=b'S' => LegacyKey::Function(bytes[2] - b'P' + 1),
                b'p'..=b'y' => LegacyKey::KeypadDigit(bytes[2] - b'p'),
                b'j' => LegacyKey::KeypadOp('*'),
                b'k' => LegacyKey::KeypadOp('+'),
                b'l' => LegacyKey::KeypadOp(','),
                b'm' => LegacyKey::KeypadOp('-'),
                b'n' => LegacyKey::KeypadOp('.'),
                b'M' => LegacyKey::KeypadOp('\r'),
                _ => return None,
            };
            return Some((key, 0));
        }
        // CSI Z: back-tab (shift implied).
        if bytes == b"\x1b[Z" {
            return Some((LegacyKey::BackTab, mods::SHIFT));
        }
        // CSI 1 ; mod <final> and CSI <final> cursor forms.
        for final_byte in [b'A', b'B', b'C', b'D', b'H', b'F', b'P', b'Q', b'R', b'S'] {
            if let Some(params) = parse_csi_params(bytes, None, final_byte, 3, 100) {
                let key = match final_byte {
                    b'A' => LegacyKey::Up,
                    b'B' => LegacyKey::Down,
                    b'C' => LegacyKey::Right,
                    b'D' => LegacyKey::Left,
                    b'H' => LegacyKey::Home,
                    b'F' => LegacyKey::End,
                    _ => LegacyKey::Function(final_byte - b'P' + 1),
                };
                let bits = match params.len() {
                    0 => 0,
                    1 if param_or(&params, 0, 1) == 1 => 0,
                    2 if param_or(&params, 0, 0) == 1 => bits_from_param(param_or(&params, 1, 1))?,
                    _ => return None,
                };
                return Some((key, bits));
            }
        }
        // CSI code [; mod] ~ tilde forms.
        if let Some(params) = parse_csi_params(bytes, None, b'~', 3, 100) {
            if params.is_empty() || params.len() > 2 {
                return None;
            }
            let key = key_from_tilde(param_or(&params, 0, 0))?;
            let bits = if params.len() == 2 {
                bits_from_param(param_or(&params, 1, 1))?
            } else {
                0
            };
            return Some((key, bits));
        }
        None
    }

    /// Encode a batch under one mode set, capped at
    /// [`MAX_BATCH_KEYS`]; invalid entries are skipped and
    /// counted in the returned tally.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BatchEncode {
        pub bytes: Vec<u8>,
        pub encoded: usize,
        pub refused: usize,
        pub truncated: bool,
    }

    pub fn encode_batch(keys: &[(LegacyKey, u8)], modes: LegacyModes) -> BatchEncode {
        let truncated = keys.len() > MAX_BATCH_KEYS;
        let mut bytes = Vec::new();
        let mut encoded = 0usize;
        let mut refused = 0usize;
        for (key, bits) in keys.iter().take(MAX_BATCH_KEYS) {
            match encode(*key, *bits, modes) {
                Some(seq) => {
                    bytes.extend_from_slice(&seq);
                    encoded += 1;
                }
                None => refused += 1,
            }
        }
        BatchEncode {
            bytes,
            encoded,
            refused,
            truncated,
        }
    }

    /// Counts-only summary of a batch.
    pub fn summary(batch: &BatchEncode) -> String {
        format!(
            "legacy-keys: encoded={} refused={} bytes={} truncated={}",
            batch.encoded,
            batch.refused,
            batch.bytes.len(),
            batch.truncated
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const NORMAL: LegacyModes = LegacyModes {
            application_cursor: false,
            application_keypad: false,
        };
        const APPLICATION: LegacyModes = LegacyModes {
            application_cursor: true,
            application_keypad: true,
        };

        #[test]
        fn cursor_keys_normal_and_application() {
            assert_eq!(encode(LegacyKey::Up, 0, NORMAL).unwrap(), b"\x1b[A");
            assert_eq!(encode(LegacyKey::Up, 0, APPLICATION).unwrap(), b"\x1bOA");
            assert_eq!(
                encode(LegacyKey::Up, mods::CTRL, NORMAL).unwrap(),
                b"\x1b[1;5A"
            );
            // Modified cursor keys use CSI form in both modes.
            assert_eq!(
                encode(LegacyKey::Left, mods::SHIFT | mods::ALT, APPLICATION).unwrap(),
                b"\x1b[1;4D"
            );
            assert_eq!(encode(LegacyKey::Home, 0, NORMAL).unwrap(), b"\x1b[H");
            assert_eq!(encode(LegacyKey::End, 0, APPLICATION).unwrap(), b"\x1bOF");
        }

        #[test]
        fn function_and_editing_keys() {
            assert_eq!(
                encode(LegacyKey::Function(1), 0, NORMAL).unwrap(),
                b"\x1bOP"
            );
            assert_eq!(
                encode(LegacyKey::Function(4), mods::SHIFT, NORMAL).unwrap(),
                b"\x1b[1;2S"
            );
            assert_eq!(
                encode(LegacyKey::Function(5), 0, NORMAL).unwrap(),
                b"\x1b[15~"
            );
            assert_eq!(
                encode(LegacyKey::Function(12), mods::CTRL, NORMAL).unwrap(),
                b"\x1b[24;5~"
            );
            assert_eq!(encode(LegacyKey::Delete, 0, NORMAL).unwrap(), b"\x1b[3~");
            assert_eq!(
                encode(LegacyKey::PageDown, mods::ALT, NORMAL).unwrap(),
                b"\x1b[6;3~"
            );
            assert!(encode(LegacyKey::Function(13), 0, NORMAL).is_none());
            assert!(encode(LegacyKey::Function(0), 0, NORMAL).is_none());
        }

        #[test]
        fn keypad_modes() {
            assert_eq!(
                encode(LegacyKey::KeypadDigit(7), 0, APPLICATION).unwrap(),
                b"\x1bOw"
            );
            assert_eq!(encode(LegacyKey::KeypadDigit(7), 0, NORMAL).unwrap(), b"7");
            assert_eq!(
                encode(LegacyKey::KeypadOp('\r'), 0, APPLICATION).unwrap(),
                b"\x1bOM"
            );
            assert_eq!(encode(LegacyKey::KeypadOp('+'), 0, NORMAL).unwrap(), b"+");
            assert!(encode(LegacyKey::KeypadDigit(10), 0, NORMAL).is_none());
            assert!(encode(LegacyKey::KeypadOp('/'), 0, NORMAL).is_none());
        }

        #[test]
        fn decode_round_trips() {
            for (key, bits, modes) in [
                (LegacyKey::Up, 0, NORMAL),
                (LegacyKey::Up, 0, APPLICATION),
                (LegacyKey::Down, mods::CTRL, NORMAL),
                (LegacyKey::Function(1), 0, NORMAL),
                (LegacyKey::Function(9), mods::SHIFT, NORMAL),
                (LegacyKey::Insert, 0, NORMAL),
                (LegacyKey::KeypadDigit(3), 0, APPLICATION),
                (LegacyKey::KeypadOp('-'), 0, APPLICATION),
            ] {
                let bytes = encode(key, bits, modes).unwrap();
                assert_eq!(decode(&bytes), Some((key, bits)), "{key:?}");
            }
            assert_eq!(decode(b"\x1b[Z"), Some((LegacyKey::BackTab, mods::SHIFT)));
            // Home/End tilde variants decode too.
            assert_eq!(decode(b"\x1b[1~"), Some((LegacyKey::Home, 0)));
            assert_eq!(decode(b"\x1b[4~"), Some((LegacyKey::End, 0)));
        }

        #[test]
        fn decode_refuses_junk() {
            assert_eq!(decode(b""), None);
            assert_eq!(decode(b"\x1b["), None);
            assert_eq!(decode(b"\x1b[200~"), None); // bracketed paste
            assert_eq!(decode(b"\x1b[1;9A"), None); // modifier > 8
            assert_eq!(decode(b"\x1b[2;5A"), None); // first param != 1
            assert_eq!(decode(b"\x1bOZ"), None);
            assert_eq!(decode(&[0xff; 64]), None);
        }

        #[test]
        fn modifier_param_bounds() {
            assert_eq!(modifier_param(0), Some(1));
            assert_eq!(modifier_param(mods::ALL), Some(8));
            assert_eq!(modifier_param(0b1000), None);
            assert_eq!(bits_from_param(5), Some(mods::CTRL));
            assert_eq!(bits_from_param(0), None);
            assert_eq!(bits_from_param(9), None);
        }

        #[test]
        fn batch_encode_caps_and_counts() {
            let keys = vec![
                (LegacyKey::Up, 0),
                (LegacyKey::Function(99), 0),
                (LegacyKey::BackTab, 0),
            ];
            let batch = encode_batch(&keys, NORMAL);
            assert_eq!(batch.encoded, 2);
            assert_eq!(batch.refused, 1);
            assert_eq!(batch.bytes, b"\x1b[A\x1b[Z");
            assert!(summary(&batch).contains("encoded=2"));
        }
    }
}

#[cfg(test)]
mod cross_module_tests {
    //! The six subsystems compose the way a window would use
    //! them in one frame: a resize report arrives, a query is
    //! answered, sized text is laid out over tab stops, and
    //! the reply keys are encoded for whichever keyboard
    //! protocol the program negotiated.

    use super::*;

    #[test]
    fn one_frame_across_subsystems() {
        // Program enables in-band resize + colour scheme.
        let mut modes = resize_notify::NotifyModes::new();
        modes.feed(b"\x1b[?2048;2031h");
        assert!(modes.inband_resize && modes.scheme_reporting);
        // Window reports geometry; program decodes it.
        let report = resize_notify::ResizeReport {
            rows: 40,
            cols: 120,
            height_px: 800,
            width_px: 1200,
        };
        let wire = resize_notify::encode_resize(&report).unwrap();
        assert_eq!(resize_notify::decode_resize(&wire), Some(report));
        // Program probes capabilities; terminal answers.
        let mut tally = query_caps::QueryTally::new();
        assert_eq!(tally.feed(b"\x1b[6n"), Some("dsr"));
        let cpr =
            query_caps::dsr_response(query_caps::DsrRequest::CursorPosition, 1, 1, 1).unwrap();
        assert_eq!(query_caps::parse_cpr(&cpr), Some((1, 1, None)));
        // Sized heading laid out over the tab table width.
        let sized = text_sizing::parse("66;s=2;Heading").unwrap();
        let span = text_sizing::plan_span(&sized.sizing, 7).unwrap();
        let stops = tab_stops::TabStops::new(report.cols as usize, 8);
        assert!(span.cols <= report.cols);
        assert_eq!(stops.next_tab(0), 8);
        // Reply key: legacy for a plain program, Win32 record
        // for a ConPTY one — both decode back.
        let legacy = legacy_keys::encode(
            legacy_keys::LegacyKey::Up,
            legacy_keys::mods::CTRL,
            legacy_keys::LegacyModes::default(),
        )
        .unwrap();
        assert_eq!(
            legacy_keys::decode(&legacy),
            Some((legacy_keys::LegacyKey::Up, legacy_keys::mods::CTRL))
        );
        let record = win32_input::Win32KeyEvent::press(0x26, 0x48);
        let wire = win32_input::encode(&record).unwrap();
        assert_eq!(win32_input::decode(&wire), Some(record));
    }

    #[test]
    fn summaries_never_carry_payload() {
        let mut tally = text_sizing::SizingTally::new();
        tally.feed("66;s=3;hunter2");
        assert!(!text_sizing::summary(&tally).contains("hunter2"));
        let mut mode = win32_input::Win32Mode::new();
        mode.feed(b"\x1b[72;35;104;1;0;1_");
        assert!(!win32_input::summary(&mode).contains('h'));
    }
}
