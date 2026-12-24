//! OSC 52 clipboard protocol: parse, policy, and safety gates.
//!
//! Programs in a pane (tmux, vim, SSH sessions) use
//! `ESC ] 52 ; Pc ; Pd ST` to set or query the host clipboard:
//! `Pc` names selections (`c` clipboard, `p` primary, `s`
//! secondary, `q` cut-buffer, `0`–`7` cut buffers; empty means
//! `c`) and `Pd` is base64 text, `?` for a query, or empty to
//! clear. This is one of the most abusable terminal protocols:
//! any program that can print can silently overwrite the user's
//! clipboard (a later paste then runs attacker text), and a
//! query can exfiltrate whatever the user last copied. So this
//! module is deliberately split into a pure parser and a policy
//! evaluator, and the defaults are conservative:
//!
//! - Queries are refused unless the host explicitly opts in.
//! - Writes to the primary/secondary/cut selections are refused
//!   unless opted in; only `c` is a normal clipboard write.
//! - Decoded payloads are size-capped, must be valid UTF-8
//!   without escape/control characters (a clipboard payload is
//!   text, never a terminal program), and are screened for
//!   pastejacking shapes (embedded newlines / trailing newline
//!   that would auto-submit on paste) so the host can ask.
//! - A token-bucket rate limiter bounds clipboard churn from a
//!   hostile or looping program.
//!
//! Pure library code: the host owns the actual clipboard and
//! the confirmation UI; nothing here touches either.

/// Longest OSC 52 payload (`52;…`) considered, in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024;
/// Longest decoded clipboard text accepted by default policy.
pub const MAX_DECODED_BYTES: usize = 256 * 1024;
/// Hard ceiling even if a host raises the policy cap.
pub const HARD_MAX_DECODED_BYTES: usize = 1024 * 1024;

/// A clipboard selection named by `Pc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Selection {
    Clipboard,
    Primary,
    Secondary,
    CutBuffer,
    /// `0`–`7` numbered cut buffers.
    Numbered(u8),
}

impl Selection {
    /// The `Pc` code; `'\0'` for a forged numbered
    /// buffer past 7 (proof 16 supplement: clamping to
    /// '7' aliased distinct buffers onto buffer 7).
    pub fn code(self) -> char {
        match self {
            Selection::Clipboard => 'c',
            Selection::Primary => 'p',
            Selection::Secondary => 's',
            Selection::CutBuffer => 'q',
            Selection::Numbered(n) if n <= 7 => (b'0' + n) as char,
            Selection::Numbered(_) => '\0',
        }
    }
    fn parse(c: char) -> Option<Selection> {
        Some(match c {
            'c' => Selection::Clipboard,
            'p' => Selection::Primary,
            's' => Selection::Secondary,
            'q' => Selection::CutBuffer,
            '0'..='7' => Selection::Numbered(c as u8 - b'0'),
            _ => return None,
        })
    }
}

/// What a program asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Osc52Kind {
    /// `Pd` was `?`: read the selection back to the program.
    Query,
    /// `Pd` was empty: clear the selection.
    Clear,
    /// Decoded bytes (not yet validated as text).
    Set(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Osc52Request {
    pub selections: Vec<Selection>,
    pub kind: Osc52Kind,
}

/// Parse an OSC payload (after `ESC ]`, terminator stripped).
/// Returns `None` for non-52 payloads and for malformed or
/// oversized 52 payloads; a malformed clipboard request is
/// dropped, never partially applied.
pub fn parse_osc52(payload: &str) -> Option<Osc52Request> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    // Same command grammar as the classifier: `052;c;?`
    // is the clipboard query vt_stream says it is, and must
    // reach this gate instead of falling through unparsed.
    let (command, rest) = crate::proof2::split_osc_command(payload)?;
    if command != 52 || !payload.contains(';') {
        return None;
    }
    let (pc, pd) = rest.split_once(';')?;
    let mut selections: Vec<Selection> = Vec::new();
    if pc.is_empty() {
        selections.push(Selection::Clipboard);
    } else {
        // Pc is a short code string; anything long or with an
        // unknown code is not a request we honour at all.
        if pc.chars().count() > 8 {
            return None;
        }
        for c in pc.chars() {
            let sel = Selection::parse(c)?;
            if !selections.contains(&sel) {
                selections.push(sel);
            }
        }
    }
    let kind = if pd == "?" {
        Osc52Kind::Query
    } else if pd.is_empty() {
        Osc52Kind::Clear
    } else {
        Osc52Kind::Set(decode_base64(pd)?)
    };
    Some(Osc52Request { selections, kind })
}

/// Strict base64 decode (RFC 4648, padded). Whitespace and
/// control characters are rejected rather than skipped: in an
/// OSC payload they mean the sequence was not well-formed.
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    if bytes.len() / 4 * 3 > HARD_MAX_DECODED_BYTES + 3 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        Some(match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a') as u32 + 26,
            b'0'..=b'9' => (b - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let chunks = bytes.chunks_exact(4);
    let n_chunks = chunks.len();
    for (i, chunk) in chunks.enumerate() {
        let last = i + 1 == n_chunks;
        let pad = if chunk[3] == b'=' {
            if chunk[2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };
        if pad > 0 && !last {
            return None;
        }
        if chunk[0] == b'=' || chunk[1] == b'=' {
            return None;
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if pad == 2 { 0 } else { val(chunk[2])? };
        let d = if pad >= 1 { 0 } else { val(chunk[3])? };
        // Canonical padding: the unused low bits of the
        // last data character must be zero. `Zh==` and
        // `Zg==` decoding to the same byte is two spellings
        // of one clipboard write, which a strict gate
        // should not have to reason about.
        if (pad == 2 && b & 0x0f != 0) || (pad == 1 && c & 0x03 != 0) {
            return None;
        }
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((triple >> 16) as u8);
        if pad < 2 {
            out.push((triple >> 8) as u8);
        }
        if pad < 1 {
            out.push(triple as u8);
        }
    }
    Some(out)
}

/// Base64 encode, for building a query response.
pub fn encode_base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let triple = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Build the response sequence for an allowed query:
/// `ESC ] 52 ; Pc ; <base64> ESC \`. Oversized clipboard text
/// is truncated on a char boundary to the hard cap rather than
/// streaming an unbounded reply into the pane.
pub fn build_query_response(selection: Selection, text: &str) -> String {
    // Numbered cut buffers are 0..=7: refuse (empty
    // reply) instead of silently answering for buffer 7.
    let code = selection.code();
    if code == '\0' || text.len() > HARD_MAX_DECODED_BYTES {
        // Oversized clipboard text refuses whole rather
        // than truncating into a reply claiming to be
        // the whole clipboard.
        return String::new();
    }
    let mut end = text.len().min(HARD_MAX_DECODED_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "\u{1b}]52;{};{}\u{1b}\\",
        code,
        encode_base64(&text.as_bytes()[..end])
    )
}

/// Host policy for OSC 52. Defaults: clipboard writes allowed
/// subject to screening, queries and non-clipboard selections
/// refused, unfocused-pane writes need confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Osc52Policy {
    pub allow_write: bool,
    pub allow_query: bool,
    pub allow_other_selections: bool,
    pub max_decoded_bytes: usize,
    /// Writes from a pane that does not have focus are the
    /// classic silent-overwrite shape; ask first.
    pub confirm_unfocused_write: bool,
    /// Multi-line payloads (pastejacking shape) need a confirm
    /// even from the focused pane.
    pub confirm_multiline_write: bool,
}

impl Default for Osc52Policy {
    fn default() -> Self {
        Osc52Policy {
            allow_write: true,
            allow_query: false,
            allow_other_selections: false,
            max_decoded_bytes: MAX_DECODED_BYTES,
            confirm_unfocused_write: true,
            confirm_multiline_write: true,
        }
    }
}

/// Why a request needs the user's say-so, or was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Osc52Reason {
    /// Forged request: no selection, or a numbered selection
    /// outside 0..=7 (which `Selection::code` would clamp to a
    /// different cut buffer than the one named).
    InvalidSelection,
    WritesDisabled,
    QueriesDisabled,
    OtherSelection,
    TooLarge,
    NotUtf8,
    ControlCharacters,
    UnfocusedPane,
    MultilinePayload,
    TrailingNewline,
    RateLimited,
}

impl Osc52Reason {
    pub fn label(self) -> &'static str {
        match self {
            Osc52Reason::InvalidSelection => "clipboard request names no valid selection",
            Osc52Reason::WritesDisabled => "clipboard writes from programs are disabled",
            Osc52Reason::QueriesDisabled => "clipboard reads by programs are disabled",
            Osc52Reason::OtherSelection => "program targeted a non-clipboard selection",
            Osc52Reason::TooLarge => "clipboard payload exceeds the size cap",
            Osc52Reason::NotUtf8 => "clipboard payload is not valid UTF-8 text",
            Osc52Reason::ControlCharacters => {
                "clipboard payload contains escape/control characters"
            }
            Osc52Reason::UnfocusedPane => "an unfocused pane wants to set the clipboard",
            Osc52Reason::MultilinePayload => "clipboard payload contains newlines",
            Osc52Reason::TrailingNewline => {
                "clipboard payload ends with a newline (paste would auto-submit)"
            }
            Osc52Reason::RateLimited => "clipboard requests are arriving too fast",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Osc52Decision {
    /// Apply it. For `Set`, carries the validated text.
    Allow(Option<String>),
    /// Ask the user; carries validated text for `Set`.
    NeedsConfirmation(Osc52Reason, Option<String>),
    Deny(Osc52Reason),
}

/// Evaluate a parsed request against policy. `focused` says
/// whether the emitting pane currently has input focus.
pub fn evaluate(request: &Osc52Request, policy: &Osc52Policy, focused: bool) -> Osc52Decision {
    if request.selections.is_empty()
        || request
            .selections
            .iter()
            .any(|s| matches!(s, Selection::Numbered(n) if *n > 7))
        || request
            .selections
            .iter()
            .enumerate()
            .any(|(i, s)| request.selections[..i].contains(s))
    {
        return Osc52Decision::Deny(Osc52Reason::InvalidSelection);
    }
    if !policy.allow_other_selections
        && request
            .selections
            .iter()
            .any(|s| *s != Selection::Clipboard)
    {
        return Osc52Decision::Deny(Osc52Reason::OtherSelection);
    }
    match &request.kind {
        Osc52Kind::Query => {
            if !policy.allow_query {
                Osc52Decision::Deny(Osc52Reason::QueriesDisabled)
            } else if !focused && policy.confirm_unfocused_write {
                // Reading the clipboard from an unfocused pane
                // is at least as sensitive as writing it
                // (proof 20); the same host flag gates both.
                Osc52Decision::NeedsConfirmation(Osc52Reason::UnfocusedPane, None)
            } else {
                Osc52Decision::Allow(None)
            }
        }
        Osc52Kind::Clear => {
            if !policy.allow_write {
                Osc52Decision::Deny(Osc52Reason::WritesDisabled)
            } else if !focused && policy.confirm_unfocused_write {
                // Clearing is as destructive as setting: an
                // unfocused pane must not silently wipe the
                // clipboard either (proof round 10).
                Osc52Decision::NeedsConfirmation(Osc52Reason::UnfocusedPane, None)
            } else {
                Osc52Decision::Allow(None)
            }
        }
        Osc52Kind::Set(bytes) if bytes.is_empty() => {
            // An empty set is a clear, gated like one
            // (proof 13).
            if !policy.allow_write {
                Osc52Decision::Deny(Osc52Reason::WritesDisabled)
            } else if !focused && policy.confirm_unfocused_write {
                Osc52Decision::NeedsConfirmation(Osc52Reason::UnfocusedPane, None)
            } else {
                Osc52Decision::Allow(None)
            }
        }
        Osc52Kind::Set(bytes) => {
            if !policy.allow_write {
                return Osc52Decision::Deny(Osc52Reason::WritesDisabled);
            }
            let cap = policy.max_decoded_bytes.min(HARD_MAX_DECODED_BYTES);
            if bytes.len() > cap {
                return Osc52Decision::Deny(Osc52Reason::TooLarge);
            }
            let text = match std::str::from_utf8(bytes) {
                Ok(t) => t,
                Err(_) => return Osc52Decision::Deny(Osc52Reason::NotUtf8),
            };
            // Clipboard text may contain tab/newline/CR; anything
            // else control-shaped (ESC above all) would let a
            // paste inject terminal sequences into another app.
            if text.chars().any(|c| {
                (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                    || crate::proof3::is_spoof_format(c)
                    || matches!(c, '\u{2028}' | '\u{2029}')
            }) {
                return Osc52Decision::Deny(Osc52Reason::ControlCharacters);
            }
            let text = text.to_string();
            if !focused && policy.confirm_unfocused_write {
                return Osc52Decision::NeedsConfirmation(Osc52Reason::UnfocusedPane, Some(text));
            }
            if policy.confirm_multiline_write {
                if text.ends_with('\n') || text.ends_with('\r') {
                    return Osc52Decision::NeedsConfirmation(
                        Osc52Reason::TrailingNewline,
                        Some(text),
                    );
                }
                if text.contains('\n') || text.contains('\r') {
                    return Osc52Decision::NeedsConfirmation(
                        Osc52Reason::MultilinePayload,
                        Some(text),
                    );
                }
            }
            Osc52Decision::Allow(Some(text))
        }
    }
}

/// Token-bucket rate limiter for clipboard requests, with
/// caller-supplied monotonic time so it is trivially testable.
/// Default shape: burst of 4, refilling one per second — a
/// human-driven tmux yank never notices; a loop does.
#[derive(Clone, Debug)]
pub struct Osc52RateLimiter {
    capacity: u32,
    refill_ms: u64,
    tokens: u32,
    last_ms: u64,
}

impl Default for Osc52RateLimiter {
    fn default() -> Self {
        Self::new(4, 1000)
    }
}

impl Osc52RateLimiter {
    pub fn new(capacity: u32, refill_ms: u64) -> Self {
        // Zero means zero (proof 20): capacity 0 never
        // mints, refill 0 never refills. Clamping both to 1
        // silently overrode a host's "never" configuration.
        Osc52RateLimiter {
            capacity,
            refill_ms,
            tokens: capacity,
            last_ms: 0,
        }
    }

    /// Consume one token at `now_ms`; false means rate-limited.
    /// Non-monotonic timestamps never mint extra tokens.
    pub fn try_acquire(&mut self, now_ms: u64) -> bool {
        if now_ms > self.last_ms && self.refill_ms > 0 {
            let earned = (now_ms - self.last_ms) / self.refill_ms;
            if earned > 0 {
                self.tokens = self
                    .tokens
                    .saturating_add(earned.min(u32::MAX as u64) as u32)
                    .min(self.capacity);
                // Advance only by whole refill periods so the
                // remainder is not lost.
                self.last_ms = self
                    .last_ms
                    .saturating_add(earned.saturating_mul(self.refill_ms));
            }
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_req(text: &str) -> Osc52Request {
        parse_osc52(&format!("52;c;{}", encode_base64(text.as_bytes()))).unwrap()
    }

    #[test]
    fn parse_set_query_clear_and_defaults() {
        assert_eq!(set_req("hello").kind, Osc52Kind::Set(b"hello".to_vec()));
        assert_eq!(parse_osc52("52;c;?").unwrap().kind, Osc52Kind::Query);
        assert_eq!(parse_osc52("52;c;").unwrap().kind, Osc52Kind::Clear);
        // Empty Pc defaults to clipboard.
        let r = parse_osc52("52;;aGk=").unwrap();
        assert_eq!(r.selections, vec![Selection::Clipboard]);
        // Multiple selections dedupe, order preserved.
        let r = parse_osc52("52;ccp;?").unwrap();
        assert_eq!(r.selections, vec![Selection::Clipboard, Selection::Primary]);
        assert_eq!(
            parse_osc52("52;3;?").unwrap().selections,
            vec![Selection::Numbered(3)]
        );
    }

    #[test]
    fn parse_rejects_malformed_and_hostile() {
        assert!(parse_osc52("0;title").is_none());
        assert!(parse_osc52("52").is_none());
        assert!(parse_osc52("52;c").is_none());
        assert!(parse_osc52("52;x;?").is_none());
        assert!(parse_osc52("52;cccccccccc;?").is_none());
        assert!(parse_osc52("52;c;!!!not-base64!!!").is_none());
        assert!(parse_osc52("52;c;aGk").is_none()); // unpadded
        assert!(parse_osc52("52;c;aG k=").is_none()); // whitespace
        assert!(parse_osc52("52;c;====").is_none());
        assert!(parse_osc52(&format!("52;c;{}", "QQ==".repeat(200_000))).is_none());
    }

    #[test]
    fn base64_roundtrip_all_lengths() {
        for s in ["", "f", "fo", "foo", "foob", "fooba", "foobar", "héllo 🦀"] {
            if s.is_empty() {
                assert_eq!(encode_base64(b""), "");
                continue;
            }
            assert_eq!(
                decode_base64(&encode_base64(s.as_bytes())).unwrap(),
                s.as_bytes()
            );
        }
        assert_eq!(encode_base64(b"hi"), "aGk=");
        // Padding only at the very end.
        assert!(decode_base64("aGk=YQ==").is_none());
        assert!(decode_base64("YQ==YQ==").is_none());
    }

    #[test]
    fn policy_defaults_deny_query_and_other_selections() {
        let policy = Osc52Policy::default();
        assert_eq!(
            evaluate(&parse_osc52("52;c;?").unwrap(), &policy, true),
            Osc52Decision::Deny(Osc52Reason::QueriesDisabled)
        );
        assert_eq!(
            evaluate(&set_req("x"), &policy, true),
            Osc52Decision::Allow(Some("x".into()))
        );
        let primary = parse_osc52(&format!("52;p;{}", encode_base64(b"x"))).unwrap();
        assert_eq!(
            evaluate(&primary, &policy, true),
            Osc52Decision::Deny(Osc52Reason::OtherSelection)
        );
        let permissive = Osc52Policy {
            allow_query: true,
            allow_other_selections: true,
            ..policy
        };
        assert_eq!(
            evaluate(&parse_osc52("52;p;?").unwrap(), &permissive, true),
            Osc52Decision::Allow(None)
        );
    }

    #[test]
    fn policy_screens_payload_shapes() {
        let policy = Osc52Policy::default();
        // Unfocused write asks.
        assert!(matches!(
            evaluate(&set_req("hi"), &policy, false),
            Osc52Decision::NeedsConfirmation(Osc52Reason::UnfocusedPane, _)
        ));
        // Trailing newline = paste auto-submits.
        assert!(matches!(
            evaluate(&set_req("rm -rf /\n"), &policy, true),
            Osc52Decision::NeedsConfirmation(Osc52Reason::TrailingNewline, _)
        ));
        assert!(matches!(
            evaluate(&set_req("a\nb"), &policy, true),
            Osc52Decision::NeedsConfirmation(Osc52Reason::MultilinePayload, _)
        ));
        // Escape bytes in clipboard text are refused outright.
        let esc = Osc52Request {
            selections: vec![Selection::Clipboard],
            kind: Osc52Kind::Set(b"\x1b[201~evil".to_vec()),
        };
        assert_eq!(
            evaluate(&esc, &policy, true),
            Osc52Decision::Deny(Osc52Reason::ControlCharacters)
        );
        // Invalid UTF-8 and oversize.
        let bin = Osc52Request {
            selections: vec![Selection::Clipboard],
            kind: Osc52Kind::Set(vec![0xff, 0xfe]),
        };
        assert_eq!(
            evaluate(&bin, &policy, true),
            Osc52Decision::Deny(Osc52Reason::NotUtf8)
        );
        let small = Osc52Policy {
            max_decoded_bytes: 4,
            ..policy
        };
        assert_eq!(
            evaluate(&set_req("12345"), &small, true),
            Osc52Decision::Deny(Osc52Reason::TooLarge)
        );
        // Tab is legitimate clipboard text.
        assert_eq!(
            evaluate(&set_req("a\tb"), &policy, true),
            Osc52Decision::Allow(Some("a\tb".into()))
        );
    }

    #[test]
    fn query_response_is_well_formed_and_bounded() {
        let resp = build_query_response(Selection::Clipboard, "hi");
        assert_eq!(resp, "\u{1b}]52;c;aGk=\u{1b}\\");
        // Oversized clipboard refuses whole instead of a
        // truncated reply claiming completeness (proof16
        // supplement).
        let big = "é".repeat(HARD_MAX_DECODED_BYTES);
        assert_eq!(build_query_response(Selection::Primary, &big), "");
    }

    #[test]
    fn rate_limiter_burst_refill_and_clock_skew() {
        let mut rl = Osc52RateLimiter::new(2, 1000);
        assert!(rl.try_acquire(0));
        assert!(rl.try_acquire(0));
        assert!(!rl.try_acquire(0));
        assert!(!rl.try_acquire(999));
        assert!(rl.try_acquire(1000));
        assert!(!rl.try_acquire(1000));
        // Backwards clock mints nothing.
        assert!(!rl.try_acquire(10));
        // Long idle refills only to capacity.
        assert!(rl.try_acquire(1_000_000));
        assert!(rl.try_acquire(1_000_000));
        assert!(!rl.try_acquire(1_000_000));
    }
    #[test]
    fn base64_padding_bits_must_be_canonical() {
        assert_eq!(decode_base64("Zg=="), Some(b"f".to_vec()));
        assert_eq!(decode_base64("Zh=="), None);
        assert_eq!(decode_base64("Zm8="), Some(b"fo".to_vec()));
        assert_eq!(decode_base64("Zm9="), None);
        assert_eq!(decode_base64("Zm9v"), Some(b"foo".to_vec()));
        // Leading-zero command reaches the gate.
        assert!(parse_osc52("052;c;Zg==").is_some());
        assert!(parse_osc52("52;c;Zh==").is_none());
    }
}
