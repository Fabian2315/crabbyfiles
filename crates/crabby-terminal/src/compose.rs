//! Dead-key and compose-key input composition.
//!
//! International layouts type accented characters as a dead key
//! (acute, grave, …) followed by a base letter; X11 compose
//! sequences type them as `Multi_key` then a short mnemonic
//! (`' e` → é, `s s` → ß, `( c )` → ©). A terminal that only
//! forwards raw key events leaves both to the host toolkit,
//! which embedded/remote sessions may not provide. This is the
//! pure state machine: feed it characters and dead-key events,
//! it emits the composed text to send to the PTY, or reports
//! that composition is pending (so the UI can show the pending
//! accent instead of sending nothing with no feedback).
//!
//! Rules that keep it predictable:
//! - Dead key + space emits the accent itself; dead key + same
//!   dead key emits the accent; dead key + uncombinable char
//!   emits accent then char (nothing typed is ever swallowed).
//! - Escape/backspace cancels a pending composition; cancel
//!   returns nothing to emit (the accent was never sent).
//! - Compose sequences are at most [`MAX_COMPOSE_CHARS`] long;
//!   an unknown sequence emits its characters literally rather
//!   than eating them.
//! - No allocation beyond the emitted string; hostile or
//!   multibyte input is just characters that do not combine.

/// Longest compose sequence considered (`( c )` is 3).
pub const MAX_COMPOSE_CHARS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadKey {
    Acute,
    Grave,
    Circumflex,
    Tilde,
    Diaeresis,
    Cedilla,
    Ring,
    Macron,
    Ogonek,
    Caron,
    Breve,
    DoubleAcute,
    DotAbove,
}

impl DeadKey {
    /// The standalone accent character (dead key + space).
    pub fn accent(self) -> char {
        match self {
            DeadKey::Acute => '´',
            DeadKey::Grave => '`',
            DeadKey::Circumflex => '^',
            DeadKey::Tilde => '~',
            DeadKey::Diaeresis => '¨',
            DeadKey::Cedilla => '¸',
            DeadKey::Ring => '˚',
            DeadKey::Macron => '¯',
            DeadKey::Ogonek => '˛',
            DeadKey::Caron => 'ˇ',
            DeadKey::Breve => '˘',
            DeadKey::DoubleAcute => '˝',
            DeadKey::DotAbove => '˙',
        }
    }

    /// Combine with a base character, if a precomposed form is
    /// in the table.
    pub fn combine(self, base: char) -> Option<char> {
        let composed = match self {
            DeadKey::Acute => match base {
                'a' => 'á',
                'e' => 'é',
                'i' => 'í',
                'o' => 'ó',
                'u' => 'ú',
                'y' => 'ý',
                'c' => 'ć',
                'l' => 'ĺ',
                'n' => 'ń',
                'r' => 'ŕ',
                's' => 'ś',
                'z' => 'ź',
                'A' => 'Á',
                'E' => 'É',
                'I' => 'Í',
                'O' => 'Ó',
                'U' => 'Ú',
                'Y' => 'Ý',
                'C' => 'Ć',
                'L' => 'Ĺ',
                'N' => 'Ń',
                'R' => 'Ŕ',
                'S' => 'Ś',
                'Z' => 'Ź',
                _ => return None,
            },
            DeadKey::Grave => match base {
                'a' => 'à',
                'e' => 'è',
                'i' => 'ì',
                'o' => 'ò',
                'u' => 'ù',
                'A' => 'À',
                'E' => 'È',
                'I' => 'Ì',
                'O' => 'Ò',
                'U' => 'Ù',
                _ => return None,
            },
            DeadKey::Circumflex => match base {
                'a' => 'â',
                'e' => 'ê',
                'i' => 'î',
                'o' => 'ô',
                'u' => 'û',
                'c' => 'ĉ',
                'g' => 'ĝ',
                'h' => 'ĥ',
                'j' => 'ĵ',
                's' => 'ŝ',
                'y' => 'ŷ',
                'A' => 'Â',
                'E' => 'Ê',
                'I' => 'Î',
                'O' => 'Ô',
                'U' => 'Û',
                'C' => 'Ĉ',
                'G' => 'Ĝ',
                'H' => 'Ĥ',
                'J' => 'Ĵ',
                'S' => 'Ŝ',
                'Y' => 'Ŷ',
                _ => return None,
            },
            DeadKey::Tilde => match base {
                'a' => 'ã',
                'n' => 'ñ',
                'o' => 'õ',
                'i' => 'ĩ',
                'u' => 'ũ',
                'A' => 'Ã',
                'N' => 'Ñ',
                'O' => 'Õ',
                'I' => 'Ĩ',
                'U' => 'Ũ',
                _ => return None,
            },
            DeadKey::Diaeresis => match base {
                'a' => 'ä',
                'e' => 'ë',
                'i' => 'ï',
                'o' => 'ö',
                'u' => 'ü',
                'y' => 'ÿ',
                'A' => 'Ä',
                'E' => 'Ë',
                'I' => 'Ï',
                'O' => 'Ö',
                'U' => 'Ü',
                'Y' => 'Ÿ',
                _ => return None,
            },
            DeadKey::Cedilla => match base {
                'c' => 'ç',
                's' => 'ş',
                't' => 'ţ',
                'g' => 'ģ',
                'k' => 'ķ',
                'l' => 'ļ',
                'n' => 'ņ',
                'r' => 'ŗ',
                'C' => 'Ç',
                'S' => 'Ş',
                'T' => 'Ţ',
                'G' => 'Ģ',
                'K' => 'Ķ',
                'L' => 'Ļ',
                'N' => 'Ņ',
                'R' => 'Ŗ',
                _ => return None,
            },
            DeadKey::Ring => match base {
                'a' => 'å',
                'u' => 'ů',
                'A' => 'Å',
                'U' => 'Ů',
                _ => return None,
            },
            DeadKey::Macron => match base {
                'a' => 'ā',
                'e' => 'ē',
                'i' => 'ī',
                'o' => 'ō',
                'u' => 'ū',
                'A' => 'Ā',
                'E' => 'Ē',
                'I' => 'Ī',
                'O' => 'Ō',
                'U' => 'Ū',
                _ => return None,
            },
            DeadKey::Ogonek => match base {
                'a' => 'ą',
                'e' => 'ę',
                'i' => 'į',
                'u' => 'ų',
                'A' => 'Ą',
                'E' => 'Ę',
                'I' => 'Į',
                'U' => 'Ų',
                _ => return None,
            },
            DeadKey::Caron => match base {
                'c' => 'č',
                'd' => 'ď',
                'e' => 'ě',
                'l' => 'ľ',
                'n' => 'ň',
                'r' => 'ř',
                's' => 'š',
                't' => 'ť',
                'z' => 'ž',
                'C' => 'Č',
                'D' => 'Ď',
                'E' => 'Ě',
                'L' => 'Ľ',
                'N' => 'Ň',
                'R' => 'Ř',
                'S' => 'Š',
                'T' => 'Ť',
                'Z' => 'Ž',
                _ => return None,
            },
            DeadKey::Breve => match base {
                'a' => 'ă',
                'e' => 'ĕ',
                'g' => 'ğ',
                'i' => 'ĭ',
                'o' => 'ŏ',
                'u' => 'ŭ',
                'A' => 'Ă',
                'E' => 'Ĕ',
                'G' => 'Ğ',
                'I' => 'Ĭ',
                'O' => 'Ŏ',
                'U' => 'Ŭ',
                _ => return None,
            },
            DeadKey::DoubleAcute => match base {
                'o' => 'ő',
                'u' => 'ű',
                'O' => 'Ő',
                'U' => 'Ű',
                _ => return None,
            },
            DeadKey::DotAbove => match base {
                'c' => 'ċ',
                'e' => 'ė',
                'g' => 'ġ',
                'z' => 'ż',
                'i' => 'i',
                'C' => 'Ċ',
                'E' => 'Ė',
                'G' => 'Ġ',
                'Z' => 'Ż',
                'I' => 'İ',
                _ => return None,
            },
        };
        Some(composed)
    }
}

/// Look up an X11-style compose sequence (2–3 chars). Order
/// matters where X11 defines both (`' e` and `e '` both work
/// for the common accents, as in the default Compose file).
pub fn compose_sequence(seq: &[char]) -> Option<char> {
    let composed = match seq {
        ['\'', c] | [c, '\''] => DeadKey::Acute.combine(*c)?,
        ['`', c] | [c, '`'] => DeadKey::Grave.combine(*c)?,
        ['^', c] | [c, '^'] => DeadKey::Circumflex.combine(*c)?,
        ['~', '='] => '≈',
        ['~', c] | [c, '~'] => DeadKey::Tilde.combine(*c)?,
        ['"', c] | [c, '"'] => DeadKey::Diaeresis.combine(*c)?,
        [',', c] => DeadKey::Cedilla.combine(*c)?,
        ['_', c] | [c, '_'] => DeadKey::Macron.combine(*c)?,
        ['s', 's'] => 'ß',
        ['a', 'e'] => 'æ',
        ['A', 'E'] => 'Æ',
        ['o', 'e'] => 'œ',
        ['O', 'E'] => 'Œ',
        ['/', 'o'] | ['o', '/'] => 'ø',
        ['/', 'O'] | ['O', '/'] => 'Ø',
        ['/', 'l'] | ['l', '/'] => 'ł',
        ['/', 'L'] | ['L', '/'] => 'Ł',
        ['d', '-'] => 'ð',
        ['D', '-'] => 'Ð',
        ['t', 'h'] => 'þ',
        ['T', 'H'] => 'Þ',
        ['i', 'j'] => 'ĳ',
        ['I', 'J'] => 'Ĳ',
        ['+', '-'] => '±',
        ['-', '+'] => '∓',
        ['x', 'x'] => '×',
        [':', '-'] => '÷',
        ['<', '='] => '≤',
        ['>', '='] => '≥',
        ['!', '='] => '≠',
        ['-', '>'] => '→',
        ['<', '-'] => '←',
        ['=', '>'] => '⇒',
        ['1', '2'] => '½',
        ['1', '4'] => '¼',
        ['3', '4'] => '¾',
        ['.', '.'] => '…',
        ['o', 'o'] => '°',
        ['o', 'C'] => '℃',
        ['o', 'F'] => '℉',
        ['m', 'u'] => 'µ',
        ['p', 'i'] => 'π',
        ['L', '-'] => '£',
        ['Y', '='] => '¥',
        ['E', '='] => '€',
        ['c', '/'] => '¢',
        ['(', 'c', ')'] => '©',
        ['(', 'r', ')'] => '®',
        ['(', 'p', ')'] => '¶',
        ['t', 'm'] => '™',
        _ => return None,
    };
    Some(composed)
}

/// Could `seq` still grow into a known sequence? Used to
/// decide whether to keep waiting for more compose input.
fn is_compose_prefix(seq: &[char]) -> bool {
    matches!(seq, ['(']) // (c) (r) (p) are the 3-char forms
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Dead(DeadKey),
    Compose(Vec<char>),
}

/// Result of feeding one input event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComposeOutcome {
    /// Text to send to the PTY (may be several chars when a
    /// failed composition falls back to literal text).
    Emit(String),
    /// Text to send, and a new composition is already
    /// pending (dead key pressed over a dead key / compose
    /// sequence). Carries the pending hint so a UI trusting
    /// the outcome does not miss the armed state
    /// (proof14 late audit; new variant — chief-call).
    EmitPending { emit: String, hint: String },
    /// Composition is pending; nothing to send yet. Carries a
    /// display hint (the accent / partial sequence).
    Pending(String),
    /// A pending composition was cancelled; nothing to send.
    Cancelled,
}

#[derive(Clone, Debug)]
pub struct Composer {
    state: State,
}

impl Default for Composer {
    fn default() -> Self {
        Self::new()
    }
}

impl Composer {
    pub fn new() -> Composer {
        Composer { state: State::Idle }
    }

    pub fn is_pending(&self) -> bool {
        self.state != State::Idle
    }

    /// Display hint for the pending composition, if any.
    pub fn pending_hint(&self) -> Option<String> {
        match &self.state {
            State::Idle => None,
            State::Dead(key) => Some(key.accent().to_string()),
            // Display text only: never raw controls/spoof.
            State::Compose(seq) => Some(
                seq.iter()
                    .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(**c))
                    .collect(),
            ),
        }
    }

    /// A dead key was pressed.
    pub fn feed_dead(&mut self, key: DeadKey) -> ComposeOutcome {
        match std::mem::replace(&mut self.state, State::Idle) {
            State::Idle => {
                self.state = State::Dead(key);
                ComposeOutcome::Pending(key.accent().to_string())
            }
            // Same dead key twice emits the accent; a different
            // dead key emits the first accent and arms the new.
            State::Dead(prev) if prev == key => ComposeOutcome::Emit(key.accent().to_string()),
            State::Dead(prev) => {
                self.state = State::Dead(key);
                ComposeOutcome::EmitPending {
                    emit: prev.accent().to_string(),
                    hint: key.accent().to_string(),
                }
            }
            State::Compose(seq) => {
                self.state = State::Dead(key);
                ComposeOutcome::EmitPending {
                    emit: seq.iter().collect(),
                    hint: key.accent().to_string(),
                }
            }
        }
    }

    /// The compose (Multi_key) key was pressed.
    pub fn start_compose(&mut self) -> ComposeOutcome {
        match std::mem::replace(&mut self.state, State::Compose(Vec::new())) {
            State::Idle => ComposeOutcome::Pending(String::new()),
            State::Dead(key) => ComposeOutcome::EmitPending {
                emit: key.accent().to_string(),
                hint: String::new(),
            },
            State::Compose(seq) => ComposeOutcome::EmitPending {
                emit: seq.iter().collect(),
                hint: String::new(),
            },
        }
    }

    /// A regular character was typed.
    pub fn feed_char(&mut self, c: char) -> ComposeOutcome {
        // Controls/spoof-format in a pending state cancel
        // (Escape cancels per module contract); they are
        // never composed, hinted, or emitted raw.
        // Typed whitespace keys flush a pending dead key
        // (accent + key) instead of vanishing with it:
        // nothing typed is ever swallowed (proof 19).
        if self.is_pending()
            && ((c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                || crate::proof3::is_spoof_format(c))
        {
            self.state = State::Idle;
            return ComposeOutcome::Cancelled;
        }
        // Idle is not a raw-control channel either
        // (proof15): ESC/DEL/C1/spoof-format fed as a
        // "character" cancels instead of emitting to the
        // PTY. Typed whitespace keys (tab/enter) still
        // emit; dedicated paths own ESC/backspace.
        if !self.is_pending()
            && ((c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                || crate::proof3::is_spoof_format(c))
        {
            return ComposeOutcome::Cancelled;
        }
        // Enter/Tab/CR are keys, not compose-sequence
        // characters (proof22): accumulating them emitted
        // them later glued to the next char. Flush any
        // pending accent/sequence literally, then the key.
        if matches!(c, '\t' | '\r' | '\n') && self.is_pending() {
            let prefix = match std::mem::replace(&mut self.state, State::Idle) {
                State::Idle => String::new(),
                State::Dead(key) => key.accent().to_string(),
                State::Compose(seq) => seq.iter().collect(),
            };
            return ComposeOutcome::Emit(format!("{prefix}{c}"));
        }
        match std::mem::replace(&mut self.state, State::Idle) {
            State::Idle => ComposeOutcome::Emit(c.to_string()),
            State::Dead(key) => {
                if c == ' ' {
                    ComposeOutcome::Emit(key.accent().to_string())
                } else if let Some(composed) = key.combine(c) {
                    ComposeOutcome::Emit(composed.to_string())
                } else {
                    // Never swallow input: accent, then the char.
                    let mut out = String::new();
                    out.push(key.accent());
                    out.push(c);
                    ComposeOutcome::Emit(out)
                }
            }
            State::Compose(mut seq) => {
                seq.push(c);
                if seq.len() >= 2 {
                    if let Some(composed) = compose_sequence(&seq) {
                        return ComposeOutcome::Emit(composed.to_string());
                    }
                    if seq.len() < MAX_COMPOSE_CHARS && is_compose_prefix(&seq) {
                        let hint: String = seq.iter().collect();
                        self.state = State::Compose(seq);
                        return ComposeOutcome::Pending(hint);
                    }
                    if seq.len() == 2 && seq[0] == '(' {
                        let hint: String = seq.iter().collect();
                        self.state = State::Compose(seq);
                        return ComposeOutcome::Pending(hint);
                    }
                    // Unknown sequence: emit literally.
                    return ComposeOutcome::Emit(seq.iter().collect());
                }
                let hint: String = seq.iter().collect();
                self.state = State::Compose(seq);
                ComposeOutcome::Pending(hint)
            }
        }
    }

    /// Escape pressed: cancel any pending composition.
    pub fn cancel(&mut self) -> ComposeOutcome {
        if self.is_pending() {
            self.state = State::Idle;
            ComposeOutcome::Cancelled
        } else {
            ComposeOutcome::Emit("\u{1b}".into())
        }
    }

    /// Backspace pressed: edits a pending compose sequence;
    /// with nothing pending it is the caller's key to send.
    /// Returns `None` when the caller should send backspace.
    pub fn backspace(&mut self) -> Option<ComposeOutcome> {
        match &mut self.state {
            State::Idle => None,
            State::Dead(_) => {
                self.state = State::Idle;
                Some(ComposeOutcome::Cancelled)
            }
            State::Compose(seq) => {
                seq.pop();
                if seq.is_empty() {
                    // Still in compose mode with an empty buffer
                    // only if it was empty already; treat a
                    // backspace on empty as cancel.
                    self.state = State::Idle;
                    Some(ComposeOutcome::Cancelled)
                } else {
                    Some(ComposeOutcome::Pending(seq.iter().collect()))
                }
            }
        }
    }

    /// Drop any pending composition without emitting (focus
    /// loss, tab switch).
    pub fn reset(&mut self) {
        self.state = State::Idle;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn emit(outcome: ComposeOutcome) -> String {
        match outcome {
            ComposeOutcome::Emit(s) => s,
            ComposeOutcome::EmitPending { emit, .. } => emit,
            other => panic!("expected Emit, got {other:?}"),
        }
    }

    #[test]
    fn dead_key_composes_both_cases() {
        let mut c = Composer::new();
        assert!(matches!(
            c.feed_dead(DeadKey::Acute),
            ComposeOutcome::Pending(_)
        ));
        assert!(c.is_pending());
        assert_eq!(emit(c.feed_char('e')), "é");
        assert!(!c.is_pending());
        c.feed_dead(DeadKey::Diaeresis);
        assert_eq!(emit(c.feed_char('U')), "Ü");
        c.feed_dead(DeadKey::Cedilla);
        assert_eq!(emit(c.feed_char('c')), "ç");
        c.feed_dead(DeadKey::Caron);
        assert_eq!(emit(c.feed_char('z')), "ž");
        c.feed_dead(DeadKey::DoubleAcute);
        assert_eq!(emit(c.feed_char('o')), "ő");
    }

    #[test]
    fn dead_key_fallbacks_never_swallow() {
        let mut c = Composer::new();
        c.feed_dead(DeadKey::Acute);
        assert_eq!(emit(c.feed_char(' ')), "´");
        c.feed_dead(DeadKey::Grave);
        assert_eq!(emit(c.feed_dead(DeadKey::Grave)), "`");
        c.feed_dead(DeadKey::Tilde);
        assert_eq!(emit(c.feed_char('x')), "~x");
        // Different dead key: first accent emitted, second armed.
        c.feed_dead(DeadKey::Acute);
        assert_eq!(emit(c.feed_dead(DeadKey::Grave)), "´");
        assert_eq!(emit(c.feed_char('a')), "à");
        // Multibyte / emoji base chars pass through with accent.
        c.feed_dead(DeadKey::Acute);
        assert_eq!(emit(c.feed_char('🦀')), "´🦀");
    }

    #[test]
    fn compose_sequences() {
        let mut c = Composer::new();
        for (seq, want) in [
            ("'e", "é"),
            ("e'", "é"),
            ("ss", "ß"),
            ("ae", "æ"),
            ("/o", "ø"),
            ("+-", "±"),
            ("->", "→"),
            ("12", "½"),
            ("(c)", "©"),
            ("(r)", "®"),
            ("tm", "™"),
            ("E=", "€"),
            ("oo", "°"),
            (",c", "ç"),
        ] {
            c.start_compose();
            let mut last = None;
            for ch in seq.chars() {
                last = Some(c.feed_char(ch));
            }
            assert_eq!(emit(last.unwrap()), want, "sequence {seq}");
            assert!(!c.is_pending());
        }
    }

    #[test]
    fn compose_unknown_emits_literally() {
        let mut c = Composer::new();
        c.start_compose();
        assert!(matches!(c.feed_char('q'), ComposeOutcome::Pending(_)));
        assert_eq!(emit(c.feed_char('q')), "qq");
        // Three-char non-sequence also literal, nothing eaten.
        c.start_compose();
        c.feed_char('(');
        c.feed_char('x');
        assert_eq!(emit(c.feed_char(')')), "(x)");
    }

    #[test]
    fn cancel_and_backspace() {
        let mut c = Composer::new();
        // Escape with nothing pending is a real Escape.
        assert_eq!(emit(c.cancel()), "\u{1b}");
        c.feed_dead(DeadKey::Acute);
        assert_eq!(c.cancel(), ComposeOutcome::Cancelled);
        assert!(!c.is_pending());
        assert_eq!(emit(c.feed_char('e')), "e");
        // Backspace with nothing pending belongs to the caller.
        assert_eq!(c.backspace(), None);
        c.start_compose();
        c.feed_char('(');
        assert_eq!(c.backspace(), Some(ComposeOutcome::Cancelled));
        // Reset on focus loss drops pending silently.
        c.feed_dead(DeadKey::Tilde);
        c.reset();
        assert_eq!(emit(c.feed_char('n')), "n");
    }

    #[test]
    fn pending_hint_for_ui() {
        let mut c = Composer::new();
        assert_eq!(c.pending_hint(), None);
        c.feed_dead(DeadKey::Circumflex);
        assert_eq!(c.pending_hint().as_deref(), Some("^"));
        c.reset();
        c.start_compose();
        c.feed_char('\'');
        assert_eq!(c.pending_hint().as_deref(), Some("'"));
    }
}
