//! PS/2 keyboard scancode decoding (set 1, pure logic).
//!
//! The controller is programmed with translation on, so the bytes
//! arriving on IRQ1 are set-1 make/break codes: bit 7 set means
//! key release, 0xE0 prefixes extended keys. Decoding is a small
//! state machine (prefix, shift, caps lock) and is host-tested;
//! the port I/O that feeds it lives in the boot crate.
//!
//! Scope, honestly: enough to prove the IRQ path and echo typed
//! characters. No keymap tables for other layouts, no typematic
//! control, no mouse (IRQ12 stays masked).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEvent {
    /// Raw set-1 scancode without the break bit.
    pub code: u8,
    pub extended: bool,
    pub pressed: bool,
    /// Decoded ASCII for printable keys on a US layout, if any.
    pub ascii: Option<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct ScancodeDecoder {
    extended_pending: bool,
    shift_left: bool,
    shift_right: bool,
    ctrl_left: bool,
    ctrl_right: bool,
    alt_left: bool,
    alt_right: bool,
    meta_left: bool,
    meta_right: bool,
    num_lock: bool,
    caps_lock: bool,
    caps_held: bool,
    num_held: bool,
    /// Bytes left to swallow of a Pause (0xE1) sequence.
    pause_remaining: u8,
    /// PrintScreen sends E0 2A E0 37 / E0 B7 E0 AA: the fake
    /// shift codes must not toggle shift state.
    print_screen: bool,
}

impl ScancodeDecoder {
    pub const fn new() -> Self {
        ScancodeDecoder {
            extended_pending: false,
            shift_left: false,
            shift_right: false,
            ctrl_left: false,
            ctrl_right: false,
            alt_left: false,
            alt_right: false,
            meta_left: false,
            meta_right: false,
            num_lock: false,
            caps_lock: false,
            caps_held: false,
            num_held: false,
            pause_remaining: 0,
            print_screen: false,
        }
    }

    /// Feed one byte from the controller. Returns `None` for the
    /// 0xE0 prefix byte itself (the event follows on the next byte).
    pub fn feed(&mut self, byte: u8) -> Option<KeyEvent> {
        // Pause sends E1 1D 45 E1 9D C5; without swallowing it,
        // the inner bytes decode as phantom Ctrl/NumLock keys.
        // Swallow only the exact continuation: a byte that is
        // not the expected next Pause byte means the sequence
        // was truncated/forged, so resync and process that byte
        // normally instead of eating real keys (or the error
        // byte that resets held modifiers).
        if self.pause_remaining > 0 {
            const PAUSE_TAIL: [u8; 5] = [0x1D, 0x45, 0xE1, 0x9D, 0xC5];
            if byte == PAUSE_TAIL[5 - self.pause_remaining as usize] {
                self.pause_remaining -= 1;
                return None;
            }
            self.pause_remaining = 0;
        }
        if byte == 0xE1 {
            self.pause_remaining = 5;
            self.extended_pending = false;
            return None;
        }
        if byte == 0x00 || byte == 0xFF {
            // Overrun / keyboard error, not a key — and it cancels
            // a pending E0 prefix, or the next real key decodes as
            // a phantom extended key. Held modifiers are reset
            // too: a lost break code must not stick shift/ctrl
            // for every later key. (Caps/num lock toggles stay:
            // they are latched state, not held keys.)
            self.extended_pending = false;
            self.shift_left = false;
            self.shift_right = false;
            self.ctrl_left = false;
            self.ctrl_right = false;
            self.alt_left = false;
            self.alt_right = false;
            self.meta_left = false;
            self.meta_right = false;
            self.caps_held = false;
            self.num_held = false;
            self.print_screen = false;
            return None;
        }
        if byte == 0xE0 {
            self.extended_pending = true;
            return None;
        }
        let extended = self.extended_pending;
        self.extended_pending = false;
        let pressed = byte & 0x80 == 0;
        let code = byte & 0x7F;
        if extended && code == 0x2A {
            // Fake shift prefix of PrintScreen make: swallow.
            self.print_screen = true;
            return None;
        }
        if extended && code == 0x37 && self.print_screen {
            self.print_screen = false;
            return Some(KeyEvent {
                code,
                extended,
                pressed,
                ascii: None,
            });
        }
        if extended && code == 0x37 {
            self.print_screen = true; // break sequence starts
        }
        // Ctrl/Alt exist in both plain (left) and extended
        // (right) forms, tracked separately like shift: releasing
        // one side must not clear a modifier the other hand holds.
        match (code, extended) {
            (0x1D, false) => self.ctrl_left = pressed,
            (0x1D, true) => self.ctrl_right = pressed,
            (0x38, false) => self.alt_left = pressed,
            (0x38, true) => self.alt_right = pressed,
            // Win/Super keys exist only in extended form.
            (0x5B, true) => self.meta_left = pressed,
            (0x5C, true) => self.meta_right = pressed,
            _ => {}
        }
        if !extended {
            match code {
                0x2A => self.shift_left = pressed,
                0x36 => self.shift_right = pressed,
                0x45 => {
                    // Toggle once per physical press, like caps:
                    // typematic repeats must not flip the mode.
                    if pressed && !self.num_held {
                        self.num_lock = !self.num_lock;
                    }
                    self.num_held = pressed;
                }
                0x3A => {
                    // Toggle once per physical press; typematic
                    // repeats arrive as extra makes with no break.
                    if pressed && !self.caps_held {
                        self.caps_lock = !self.caps_lock;
                    }
                    self.caps_held = pressed;
                }
                _ => {}
            }
        }
        let shift = self.shift_left || self.shift_right;
        let ctrl = self.ctrl_left || self.ctrl_right;
        let alt = self.alt_left || self.alt_right;
        let meta = self.meta_left || self.meta_right;
        // Alt+key, Win+key (and Ctrl+extended key, whose plain
        // branch below never runs) is a command chord, not
        // text: KeyEvent carries no modifier fields, so
        // emitting plain ASCII would inject characters into a
        // consumer that trusts `ascii`.
        let ascii = if pressed && (alt || meta || (ctrl && extended)) {
            None
        } else if pressed && ctrl && !extended {
            // Ctrl+letter is a control code, not the plain
            // letter; Ctrl+punctuation/space/enter/backspace/
            // tab likewise (ESC, FS/GS/RS/US, NUL, LF, DEL).
            match code {
                0x01 | 0x1A => Some(0x1B), // Esc / Ctrl+[
                0x1B => Some(0x1D),        // Ctrl+]
                0x2B => Some(0x1C),        // Ctrl+\
                0x07 => Some(0x1E),        // Ctrl+6 / Ctrl+^
                0x0C | 0x35 => Some(0x1F), // Ctrl+- / Ctrl+/
                0x39 => Some(0x00),        // Ctrl+Space
                0x1C => Some(b'\n'),       // Ctrl+Enter
                0x0E => Some(0x7F),        // Ctrl+Backspace
                0x0F => Some(b'\t'),       // Ctrl+Tab
                _ => decode_ascii(code, false, false).and_then(|c| {
                    if c.is_ascii_alphabetic() {
                        Some(c & 0x1F)
                    } else {
                        None
                    }
                }),
            }
        } else if pressed && extended {
            // Extended Enter / keypad slash.
            match code {
                0x1C => Some(b'\n'),
                0x35 => Some(b'/'),
                _ => None,
            }
        } else if pressed {
            decode_ascii(code, shift, self.caps_lock)
                .or_else(|| keypad_ascii(code, self.num_lock ^ shift))
        } else {
            None
        };
        Some(KeyEvent {
            code,
            extended,
            pressed,
            ascii,
        })
    }
}

impl Default for ScancodeDecoder {
    fn default() -> Self {
        Self::new()
    }
}

fn keypad_ascii(code: u8, num_lock: bool) -> Option<u8> {
    // Keypad operators always; digits only in NumLock mode
    // (otherwise they are navigation keys, no ASCII). The
    // caller passes NumLock XOR Shift: Shift temporarily
    // inverts NumLock on PC keypads.
    Some(match code {
        0x37 => b'*',
        0x4A => b'-',
        0x4E => b'+',
        0x47 if num_lock => b'7',
        0x48 if num_lock => b'8',
        0x49 if num_lock => b'9',
        0x4B if num_lock => b'4',
        0x4C if num_lock => b'5',
        0x4D if num_lock => b'6',
        0x4F if num_lock => b'1',
        0x50 if num_lock => b'2',
        0x51 if num_lock => b'3',
        0x52 if num_lock => b'0',
        0x53 if num_lock => b'.',
        _ => return None,
    })
}

fn decode_ascii(code: u8, shift: bool, caps: bool) -> Option<u8> {
    // Letters: caps XOR shift selects upper case.
    let letter = |lower: u8| -> u8 {
        if shift ^ caps {
            lower - 32
        } else {
            lower
        }
    };
    let pick = |plain: u8, shifted: u8| -> u8 {
        if shift {
            shifted
        } else {
            plain
        }
    };
    Some(match code {
        0x01 => 0x1B, // Esc
        0x02 => pick(b'1', b'!'),
        0x03 => pick(b'2', b'@'),
        0x04 => pick(b'3', b'#'),
        0x05 => pick(b'4', b'$'),
        0x06 => pick(b'5', b'%'),
        0x07 => pick(b'6', b'^'),
        0x08 => pick(b'7', b'&'),
        0x09 => pick(b'8', b'*'),
        0x0A => pick(b'9', b'('),
        0x0B => pick(b'0', b')'),
        0x0C => pick(b'-', b'_'),
        0x0D => pick(b'=', b'+'),
        0x0E => 0x08,  // Backspace
        0x0F => b'\t', // Tab
        0x10 => letter(b'q'),
        0x11 => letter(b'w'),
        0x12 => letter(b'e'),
        0x13 => letter(b'r'),
        0x14 => letter(b't'),
        0x15 => letter(b'y'),
        0x16 => letter(b'u'),
        0x17 => letter(b'i'),
        0x18 => letter(b'o'),
        0x19 => letter(b'p'),
        0x1A => pick(b'[', b'{'),
        0x1B => pick(b']', b'}'),
        0x1C => b'\n', // Enter
        0x1E => letter(b'a'),
        0x1F => letter(b's'),
        0x20 => letter(b'd'),
        0x21 => letter(b'f'),
        0x22 => letter(b'g'),
        0x23 => letter(b'h'),
        0x24 => letter(b'j'),
        0x25 => letter(b'k'),
        0x26 => letter(b'l'),
        0x27 => pick(b';', b':'),
        0x28 => pick(b'\'', b'"'),
        0x29 => pick(b'`', b'~'),
        0x2B => pick(b'\\', b'|'),
        0x2C => letter(b'z'),
        0x2D => letter(b'x'),
        0x2E => letter(b'c'),
        0x2F => letter(b'v'),
        0x30 => letter(b'b'),
        0x31 => letter(b'n'),
        0x32 => letter(b'm'),
        0x33 => pick(b',', b'<'),
        0x34 => pick(b'.', b'>'),
        0x35 => pick(b'/', b'?'),
        0x39 => b' ', // Space
        _ => return None,
    })
}

/// Fixed-capacity byte ring for IRQ-to-main handoff. The IRQ handler
/// pushes raw scancodes (bounded, no allocation, drops on overflow
/// and counts the drops); the main loop pops and decodes. Single
/// producer (IRQ, IF cleared on entry) / single consumer (main,
/// which must pop with interrupts briefly masked or accept the
/// documented race) — the boot crate masks IRQs while popping.
#[derive(Debug)]
pub struct ScancodeRing<const N: usize> {
    buf: [u8; N],
    head: usize, // pop side
    tail: usize, // push side
    len: usize,
    pub dropped: u64,
}

impl<const N: usize> ScancodeRing<N> {
    pub const fn new() -> Self {
        ScancodeRing {
            buf: [0; N],
            head: 0,
            tail: 0,
            len: 0,
            dropped: 0,
        }
    }

    pub fn push(&mut self, byte: u8) {
        if self.len == N {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.buf[self.tail] = byte;
        self.tail = (self.tail + 1) % N;
        self.len += 1;
    }

    pub fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let byte = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(byte)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> Default for ScancodeRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_and_break_codes() {
        let mut d = ScancodeDecoder::new();
        let ev = d.feed(0x1E).unwrap(); // 'a' make
        assert!(ev.pressed);
        assert_eq!(ev.ascii, Some(b'a'));
        let ev = d.feed(0x9E).unwrap(); // 'a' break
        assert!(!ev.pressed);
        assert_eq!(ev.code, 0x1E);
        assert_eq!(ev.ascii, None);
    }

    #[test]
    fn shift_and_caps() {
        let mut d = ScancodeDecoder::new();
        d.feed(0x2A); // shift down
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'A'));
        assert_eq!(d.feed(0x02).unwrap().ascii, Some(b'!'));
        d.feed(0xAA); // shift up
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
        d.feed(0x3A); // caps on
        d.feed(0xBA);
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'A'));
        // Caps does not shift digits.
        assert_eq!(d.feed(0x02).unwrap().ascii, Some(b'1'));
    }

    #[test]
    fn extended_prefix() {
        let mut d = ScancodeDecoder::new();
        assert_eq!(d.feed(0xE0), None);
        let ev = d.feed(0x48).unwrap(); // up arrow make
        assert!(ev.extended && ev.pressed);
        assert_eq!(ev.ascii, None);
        // Prefix state does not leak into the next key.
        let ev = d.feed(0x1E).unwrap();
        assert!(!ev.extended);
    }

    #[test]
    fn ring_wraps_and_counts_drops() {
        let mut ring = ScancodeRing::<4>::new();
        for b in [1u8, 2, 3, 4] {
            ring.push(b);
        }
        ring.push(5); // full: dropped
        assert_eq!(ring.dropped, 1);
        assert_eq!(ring.pop(), Some(1));
        ring.push(5); // wraps into the freed slot
        assert_eq!(ring.pop(), Some(2));
        assert_eq!(ring.pop(), Some(3));
        assert_eq!(ring.pop(), Some(4));
        assert_eq!(ring.pop(), Some(5));
        assert_eq!(ring.pop(), None);
        assert!(ring.is_empty());
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test]
    fn both_shifts_and_caps_repeat() {
        let mut d = ScancodeDecoder::new();
        d.feed(0x2A);
        d.feed(0x36);
        d.feed(0xAA); // L+R down, L up: still shifted
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'A'));
        d.feed(0xB6);
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
        // Typematic caps repeats (make without break) toggle once.
        d.feed(0x3A);
        d.feed(0x3A);
        d.feed(0x3A);
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'A'));
        d.feed(0xBA);
        d.feed(0x3A);
        d.feed(0xBA);
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
    }
    #[test]
    fn pause_sequence_and_overrun_swallowed() {
        let mut d = ScancodeDecoder::new();
        for b in [0xE1u8, 0x1D, 0x45, 0xE1, 0x9D, 0xC5] {
            assert_eq!(d.feed(b), None);
        }
        assert_eq!(d.feed(0x00), None);
        assert_eq!(d.feed(0xFF), None);
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
    }
    #[test]
    fn zero_capacity_ring() {
        let mut r = ScancodeRing::<0>::new();
        r.push(1);
        assert_eq!(r.dropped, 1);
        assert_eq!(r.pop(), None);
    }
    #[test]
    fn print_screen_fake_shifts_do_not_shift() {
        let mut d = ScancodeDecoder::new();
        // Make: E0 2A E0 37; break: E0 B7 E0 AA.
        assert_eq!(d.feed(0xE0), None);
        assert_eq!(d.feed(0x2A), None);
        assert_eq!(d.feed(0xE0), None);
        let ev = d.feed(0x37).unwrap();
        assert!(ev.extended && ev.pressed && ev.code == 0x37);
        assert_eq!(d.feed(0xE0), None);
        let ev = d.feed(0xB7).unwrap();
        assert!(ev.extended && !ev.pressed);
        assert_eq!(d.feed(0xE0), None);
        assert_eq!(d.feed(0xAA), None);
        // No phantom shift left behind.
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    #[test]
    fn error_byte_cancels_extended_prefix() {
        let mut d = ScancodeDecoder::new();
        assert_eq!(d.feed(0xE0), None);
        assert_eq!(d.feed(0x00), None); // overrun
        let ev = d.feed(0x1E).unwrap(); // 'a', not extended
        assert!(!ev.extended);
        assert_eq!(ev.ascii, Some(b'a'));
        let mut d = ScancodeDecoder::new();
        assert_eq!(d.feed(0xE0), None);
        assert_eq!(d.feed(0xFF), None); // keyboard error
        let ev = d.feed(0x1E).unwrap();
        assert!(!ev.extended);
        assert_eq!(ev.ascii, Some(b'a'));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    #[test]
    fn numlock_typematic_repeats_toggle_once() {
        let mut d = ScancodeDecoder::new();
        // Hold NumLock: make, make (typematic repeat), break.
        d.feed(0x45);
        d.feed(0x45);
        d.feed(0xC5);
        // NumLock is on: keypad 7 decodes as '7'.
        assert_eq!(d.feed(0x47).unwrap().ascii, Some(b'7'));
    }

    #[test]
    fn left_and_right_ctrl_alt_are_independent() {
        let mut d = ScancodeDecoder::new();
        d.feed(0x1D); // LCtrl down
        d.feed(0xE0);
        d.feed(0x1D); // RCtrl down
        d.feed(0x9D); // LCtrl up; RCtrl still held
        assert_eq!(d.feed(0x2E).unwrap().ascii, Some(0x03)); // Ctrl-C
        d.feed(0xE0);
        d.feed(0x9D); // RCtrl up
        assert_eq!(d.feed(0x2E).unwrap().ascii, Some(b'c'));
    }

    #[test]
    fn alt_letter_emits_no_plain_ascii() {
        let mut d = ScancodeDecoder::new();
        d.feed(0x38); // LAlt down
        assert_eq!(d.feed(0x1E).unwrap().ascii, None);
        d.feed(0xB8); // LAlt up
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn ctrl_extended_enter_and_slash_emit_no_plain_ascii() {
        // Ctrl+keypad-Enter / Ctrl+keypad-slash are command
        // chords like Alt+key: KeyEvent has no modifier fields,
        // so plain '\n'/'/' would inject text into a consumer
        // that trusts `ascii` (the extended branch skipped the
        // Ctrl check the plain branch applies).
        let mut d = ScancodeDecoder::new();
        d.feed(0x1D); // LCtrl down
        d.feed(0xE0);
        assert_eq!(d.feed(0x1C).unwrap().ascii, None); // KP Enter
        d.feed(0xE0);
        assert_eq!(d.feed(0x35).unwrap().ascii, None); // KP slash
        d.feed(0x9D); // LCtrl up
        d.feed(0xE0);
        assert_eq!(d.feed(0x1C).unwrap().ascii, Some(b'\n'));
        d.feed(0xE0);
        assert_eq!(d.feed(0x35).unwrap().ascii, Some(b'/'));
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_meta_chord_emits_no_plain_ascii() {
        // Win/Super is a command modifier like Alt: KeyEvent
        // carries no modifier fields, so Win+A emitting 'a'
        // injects text into a consumer that trusts `ascii`.
        let mut d = ScancodeDecoder::new();
        d.feed(0xE0);
        assert_eq!(d.feed(0x5B).unwrap().ascii, None); // LWin down
        assert_eq!(d.feed(0x1E).unwrap().ascii, None); // Win+A
        d.feed(0xE0);
        d.feed(0x5C); // RWin down too
        d.feed(0xE0);
        d.feed(0xDB); // LWin up; RWin still held
        assert_eq!(d.feed(0x1E).unwrap().ascii, None);
        d.feed(0xE0);
        d.feed(0xDC); // RWin up
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
        // Overrun resets held meta like other modifiers.
        d.feed(0xE0);
        d.feed(0x5B);
        d.feed(0x00);
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
    }

    #[test]
    fn proof14_shift_inverts_keypad_numlock() {
        // PC keypad semantics: Shift temporarily inverts
        // NumLock. Shift+KP7 with NumLock off is '7'; with
        // NumLock on it is Home (no ASCII), not '7'.
        let mut d = ScancodeDecoder::new();
        d.feed(0x2A); // LShift down, NumLock off
        assert_eq!(d.feed(0x47).unwrap().ascii, Some(b'7'));
        d.feed(0xAA); // LShift up
        assert_eq!(d.feed(0x47).unwrap().ascii, None);
        d.feed(0x45); // NumLock on
        d.feed(0xC5);
        assert_eq!(d.feed(0x47).unwrap().ascii, Some(b'7'));
        d.feed(0x2A); // Shift inverts: navigation, no ASCII
        assert_eq!(d.feed(0x47).unwrap().ascii, None);
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    #[test]
    fn proof28_pause_sequence_resyncs_on_mismatch() {
        // Legit Pause sequence is swallowed whole.
        let mut d = ScancodeDecoder::new();
        for b in [0xE1u8, 0x1D, 0x45, 0xE1, 0x9D, 0xC5] {
            assert_eq!(d.feed(b), None);
        }
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
        // A truncated/forged Pause prefix must not swallow the
        // next real keys: a byte that is not the expected Pause
        // continuation resyncs and is processed normally.
        let mut d = ScancodeDecoder::new();
        assert_eq!(d.feed(0xE1), None);
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
        assert_eq!(d.feed(0x30).unwrap().ascii, Some(b'b'));
        // An error byte inside the sequence still resets held
        // modifiers instead of being swallowed as Pause payload.
        let mut d = ScancodeDecoder::new();
        d.feed(0x2A); // shift make
        assert_eq!(d.feed(0xE1), None);
        assert_eq!(d.feed(0xFF), None);
        assert_eq!(d.feed(0x1E).unwrap().ascii, Some(b'a'));
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_ctrl_chords_emit_control_codes() {
        // Ctrl+letter emitted a control code, but Ctrl+[/]/\/
        // space/enter/backspace/tab emitted nothing: a shell
        // consumer trusting ascii could never receive ESC,
        // NUL, or DEL from the keyboard.
        let mut d = ScancodeDecoder::new();
        d.feed(0x1D); // LCtrl down
        assert_eq!(d.feed(0x1A).unwrap().ascii, Some(0x1B)); // Ctrl+[
        assert_eq!(d.feed(0x1B).unwrap().ascii, Some(0x1D)); // Ctrl+]
        assert_eq!(d.feed(0x2B).unwrap().ascii, Some(0x1C)); // Ctrl+\
        assert_eq!(d.feed(0x39).unwrap().ascii, Some(0x00)); // Ctrl+Space
        assert_eq!(d.feed(0x1C).unwrap().ascii, Some(b'\n')); // Ctrl+Enter
        assert_eq!(d.feed(0x0E).unwrap().ascii, Some(0x7F)); // Ctrl+Backspace
        assert_eq!(d.feed(0x0F).unwrap().ascii, Some(b'\t')); // Ctrl+Tab
        assert_eq!(d.feed(0x35).unwrap().ascii, Some(0x1F)); // Ctrl+/ (Ctrl+?)
        d.feed(0x9D); // LCtrl up
        assert_eq!(d.feed(0x1A).unwrap().ascii, Some(b'['));
    }
}
