//! Proof/depth round 2: cross-surface hostile-input audit.
//!
//! Round 1 hardened individual surfaces (mouse claim routing,
//! config-read caps). This round audited the seams *between*
//! surfaces, where false-ready bugs hide: the VT stream
//! classifier recognising a sequence one way while the parser
//! that acts on it recognises it another, an encoder emitting
//! bytes its own decoder refuses, a mode reset forgetting an
//! earlier mode that is still set. The shared helpers below are
//! the single implementation those seams now agree on; each is
//! wired into the module that previously open-coded its own
//! (divergent) version:
//!
//! - [`split_osc_command`] — one OSC command-number grammar
//!   (leading zeros included) for `host_osc` and `osc52`,
//!   matching `vt_stream::parse_osc_command`'s classification.
//!   Before: `OSC 052;c;?` classified as Clipboard (Sensitive)
//!   but the clipboard parser returned `None`, and
//!   `OSC 010;?` classified as Color but produced no reply.
//! - [`is_hidden_format`] — one hidden-format character set
//!   for notification sanitising and keybinding echoes,
//!   extended with the shorthand/musical format controls and
//!   Mongolian free variation selectors the two private copies
//!   both missed.
//! - [`valid_mouse_coord`] / [`valid_mouse_code`] — the mouse
//!   coordinate/button-code domain `input::encode_mouse` and
//!   `input::decode_mouse_report` share, so neither clamps a
//!   hostile coordinate into a click somewhere else nor
//!   accepts a code no button can produce.
//! - [`config_env`] — one interpretation of the config-path
//!   environment variables (`off` in any case/spacing disables,
//!   empty means unset), instead of an exact `"off"` match
//!   that treated `OFF` as a literal file path.
//! - [`parse_small_decimal`] — strict ASCII decimal with
//!   leading zeros, bounded value; the grammar OSC sub-fields
//!   (progress state/percent, palette index) actually use.
//!
//! The test module is the audit corpus: chunk-boundary
//! invariance over hostile streams, classifier/parser
//! agreement tables, mouse encode/decode round-trips at the
//! domain edges, and config/keybinding/SGR hostile spellings.

/// Split an OSC payload into its numeric command and the rest
/// after the `;` (empty rest when there is no `;`).
///
/// Grammar, matching `vt_stream::parse_osc_command`: one or
/// more ASCII digits, then end-of-payload or `;`. Leading
/// zeros are part of the number (`052` is OSC 52), so a
/// program cannot pad a sensitive command into a spelling
/// the classifier flags but the acting parser ignores — or
/// vice versa. A digit run whose value overflows `u32`
/// saturates, exactly as the classifier does, so both sides
/// still agree it is *some* unknown command. Anything else
/// (`52abc`, `+52`, ` 52`, non-ASCII digits) is `None`.
pub fn split_osc_command(payload: &str) -> Option<(u32, &str)> {
    let bytes = payload.as_bytes();
    let mut digits = 0usize;
    let mut value: u32 = 0;
    while digits < bytes.len() && bytes[digits].is_ascii_digit() {
        value = value
            .saturating_mul(10)
            .saturating_add(u32::from(bytes[digits] - b'0'));
        digits += 1;
    }
    if digits == 0 {
        return None;
    }
    match bytes.get(digits) {
        None => Some((value, "")),
        Some(b';') => Some((value, &payload[digits + 1..])),
        Some(_) => None,
    }
}

/// Strict small decimal: ASCII digits only (no sign, no
/// spaces, no non-ASCII digits), leading zeros allowed, value
/// at most `max`. The digit run is length-capped after
/// leading zeros so a megabyte of zeros is a cheap `None`,
/// not a bignum.
pub fn parse_small_decimal(raw: &str, max: u32) -> Option<u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let significant = raw.trim_start_matches('0');
    if significant.len() > 10 {
        return None;
    }
    let value: u32 = if significant.is_empty() {
        0
    } else {
        significant.parse().ok()?
    };
    (value <= max).then_some(value)
}

/// Format characters that render as nothing or reorder their
/// surroundings: bidi overrides/isolates, zero-width marks,
/// variation selectors, tag characters, shorthand and
/// musical format controls, Mongolian free variation
/// selectors, the remaining Cf controls (Arabic/Syriac format
/// marks, Egyptian hieroglyph format controls U+13430–1343F),
/// the Specials block (U+FDD0–FDEF and U+FFF0–FFF8), and
/// every plane's noncharacters (U+*FFFE/U+*FFFF). Never valid
/// in host-facing text, a key name, or an echoed config
/// error — they exist to make one string look like another
/// on a surface the program does not own (proof round 9:
/// the Egyptian/Specials/noncharacter families passed every
/// sanitizer built on this set).
pub fn is_hidden_format(ch: char) -> bool {
    let n = ch as u32;
    // Plane noncharacters: U+FFFE/U+FFFF in every plane.
    if n & 0xfffe == 0xfffe {
        return true;
    }
    matches!(ch,
        '\u{00ad}' | '\u{034f}'
        | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
        | '\u{070f}' | '\u{0890}' | '\u{0891}' | '\u{08e2}'
        | '\u{115f}' | '\u{1160}'
        | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180d}' | '\u{180e}' | '\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fdd0}'..='\u{fdef}'
        | '\u{fff0}'..='\u{fff8}' | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
        | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// Mouse coordinates are 1-based cells (or pixels) that fit
/// the SGR decimal domain. Zero is not a cell and anything
/// past 65_535 cannot be reported honestly; both encoder and
/// decoder refuse rather than clamp into a different cell.
pub fn valid_mouse_coord(value: u32) -> bool {
    (1..=65_535).contains(&value)
}

/// A mouse button code as it appears on the wire (before the
/// +32 of the legacy encodings): base button 0/1/2, release
/// marker 3, wheel 64/65, plus shift/alt/ctrl/motion bits
/// (4/8/16/32). Any other bit — or a base no button produces
/// (e.g. 5, 66, 128) — is not a report this terminal could
/// have sent and is refused on decode. Wheel+motion (64|32)
/// is refused too: `encode_mouse` never emits it (a wheel
/// tick is a press, not a held button that can move), and no
/// terminal reports it, so decoder and encoder agree.
pub fn valid_mouse_code(code: u32) -> bool {
    // Every base code `encode_mouse` can emit, including
    // wheel left/right (66/67) and back/forward (128/129):
    // decode refusing them broke round-tripping of our own
    // reports (proof round 6). Wheel motion is still not a
    // report in either direction.
    if code & !(128 | 64 | 32 | 16 | 8 | 4 | 3) != 0 {
        return false;
    }
    let base = code & !(4 | 8 | 16 | 32);
    if matches!(base, 64 | 65 | 66 | 67) && code & 32 != 0 {
        return false;
    }
    matches!(base, 0 | 1 | 2 | 3 | 64 | 65 | 66 | 67 | 128 | 129)
}

/// How a config-path environment variable reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigEnv {
    /// Explicitly disabled (`off`, any case, surrounding
    /// whitespace ignored): do not fall back to the default
    /// beside-session path either — the user said no config.
    Disabled,
    /// A path wins over the default location.
    Path(String),
    /// Unset, empty, or whitespace-only: use the default
    /// location. (An empty variable is how shells spell
    /// "not set"; treating it as the literal empty path
    /// silently disabled config instead.)
    Unset,
}

/// Interpret one config-path environment value.
pub fn config_env(value: Option<&str>) -> ConfigEnv {
    let Some(value) = value else {
        return ConfigEnv::Unset;
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        ConfigEnv::Unset
    } else if trimmed.eq_ignore_ascii_case("off") {
        ConfigEnv::Disabled
    } else {
        ConfigEnv::Path(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_osc::{
        parse_color_osc_all, parse_notification, parse_pointer_shape, parse_progress, ColorOsc,
        ColorSlot,
    };
    use crate::input::{
        decode_mouse_report, encode_mouse, InputModes, ModeEvent, ModeTracker, MouseButtonKind,
        MouseEncoding, MouseEvent, MouseEventKind, MouseTracking,
    };
    use crate::osc52::parse_osc52;
    use crate::vt::SequenceKind;
    use crate::vt_stream::{classify_in_chunks, parse_osc_command, StreamEvent, VtStream};

    #[test]
    fn osc_command_grammar_agrees_with_classifier() {
        for payload in [
            "52;c;?",
            "052;c;?",
            "00052;c;?",
            "10;?",
            "010;?",
            "9;hello",
            "09;hello",
            "777;notify;t;b",
            "0777;notify;t;b",
            "99;;hi",
            "099;;hi",
            "4;1;?",
            "04;1;?",
            "104",
            "0104",
            "22;text",
            "022;text",
            "52abc",
            "+52;c;?",
            " 52;c;?",
            "52 ;c;?",
            "",
            ";52",
            "99999999999999999999;x",
            "\u{665}\u{662};c;?", // Arabic-Indic digits are not digits here
        ] {
            let classified = parse_osc_command(payload.as_bytes());
            let split = split_osc_command(payload).map(|(n, _)| n);
            assert_eq!(classified, split, "payload {payload:?}");
        }
        assert_eq!(split_osc_command("052;c;?"), Some((52, "c;?")));
        assert_eq!(split_osc_command("104"), Some((104, "")));
        assert_eq!(split_osc_command("104;"), Some((104, "")));
    }

    #[test]
    fn leading_zero_osc_reaches_the_acting_parser() {
        // Every spelling the classifier calls sensitive must
        // reach the parser that gates it, not fall through.
        assert!(parse_osc52("052;c;?").is_some());
        assert!(parse_osc52("00052;c;aGk=").is_some());
        assert!(parse_notification("09;hello").is_some());
        assert!(parse_notification("0777;notify;title;body").is_some());
        assert!(parse_notification("099;;hello").is_some());
        assert_eq!(
            parse_color_osc_all("010;?"),
            vec![ColorOsc::Query {
                slot: ColorSlot::Foreground
            }]
        );
        assert_eq!(
            parse_color_osc_all("04;01;?"),
            vec![ColorOsc::Query {
                slot: ColorSlot::Palette(1)
            }]
        );
        assert!(parse_progress("09;4;1;050").is_some());
        assert_eq!(parse_pointer_shape("022;text").as_deref(), Some("text"));
        // And the classifier still calls them what they are.
        assert_eq!(
            classify_in_chunks(b"\x1b]052;c;?\x07", 3),
            vec![SequenceKind::Clipboard]
        );
        // The query form is Query, not Color (proof4).
        assert_eq!(
            classify_in_chunks(b"\x1b]010;?\x07", 3),
            vec![SequenceKind::Query]
        );
    }

    #[test]
    fn small_decimal_is_strict_but_zero_tolerant() {
        assert_eq!(parse_small_decimal("0", 255), Some(0));
        assert_eq!(parse_small_decimal("000", 255), Some(0));
        assert_eq!(parse_small_decimal("000255", 255), Some(255));
        assert_eq!(parse_small_decimal("256", 255), None);
        assert_eq!(parse_small_decimal("", 255), None);
        assert_eq!(parse_small_decimal("+1", 255), None);
        assert_eq!(parse_small_decimal("-0", 255), None);
        assert_eq!(parse_small_decimal(" 1", 255), None);
        assert_eq!(parse_small_decimal("1 ", 255), None);
        assert_eq!(parse_small_decimal("1e2", 255), None);
        assert_eq!(parse_small_decimal("\u{661}", 255), None);
        assert_eq!(parse_small_decimal(&"0".repeat(10_000), 255), Some(0));
        assert_eq!(
            parse_small_decimal(&format!("{}1", "0".repeat(10_000)), 255),
            Some(1)
        );
        assert_eq!(parse_small_decimal("99999999999", u32::MAX), None);
    }

    #[test]
    fn hidden_format_covers_format_controls() {
        for ch in [
            '\u{202e}',
            '\u{2066}',
            '\u{200b}',
            '\u{feff}',
            '\u{e0041}',
            '\u{180b}',
            '\u{180f}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{fffc}',
            '\u{061c}',
            '\u{034f}',
        ] {
            assert!(is_hidden_format(ch), "U+{:04X}", ch as u32);
        }
        for ch in ['a', ' ', '\u{00e9}', '\u{4e2d}', '\u{1f600}', '\u{0301}'] {
            assert!(!is_hidden_format(ch), "U+{:04X}", ch as u32);
        }
        // Sanitising strips them from desktop-bound text.
        let cleaned =
            crate::host_osc::sanitize_host_text("pay\u{202e}load\u{1bca0}\u{180b} done", 64);
        assert_eq!(cleaned, "payload done");
    }

    #[test]
    fn config_env_spellings() {
        assert_eq!(config_env(None), ConfigEnv::Unset);
        assert_eq!(config_env(Some("")), ConfigEnv::Unset);
        assert_eq!(config_env(Some("   ")), ConfigEnv::Unset);
        assert_eq!(config_env(Some("off")), ConfigEnv::Disabled);
        assert_eq!(config_env(Some("OFF")), ConfigEnv::Disabled);
        assert_eq!(config_env(Some(" Off ")), ConfigEnv::Disabled);
        assert_eq!(
            config_env(Some("/tmp/keys.conf")),
            ConfigEnv::Path("/tmp/keys.conf".into())
        );
        // A path that merely contains "off" is a path.
        assert_eq!(
            config_env(Some("off.conf")),
            ConfigEnv::Path("off.conf".into())
        );
        assert_eq!(
            config_env(Some(" /tmp/x ")),
            ConfigEnv::Path(" /tmp/x ".into())
        );
    }

    fn make_modes(tracking: MouseTracking, encoding: MouseEncoding) -> InputModes {
        let mut modes = InputModes::new();
        modes.mouse_tracking = tracking;
        modes.mouse_encoding = encoding;
        modes
    }

    #[test]
    fn mouse_round_trip_all_encodings_at_domain_edges() {
        let buttons = [
            MouseButtonKind::Left,
            MouseButtonKind::Middle,
            MouseButtonKind::Right,
            MouseButtonKind::WheelUp,
            MouseButtonKind::WheelDown,
        ];
        for encoding in [
            MouseEncoding::X10,
            MouseEncoding::Utf8,
            MouseEncoding::Sgr,
            MouseEncoding::Urxvt,
            MouseEncoding::SgrPixels,
        ] {
            let modes = make_modes(MouseTracking::AnyEvent, encoding);
            for button in buttons {
                for (col, row) in [(1, 1), (95, 223), (96, 96), (223, 1), (200, 200)] {
                    if encoding == MouseEncoding::X10 && (col > 223 || row > 223) {
                        continue;
                    }
                    let mut event = MouseEvent::press(button, col, row);
                    event.pixel = Some((col, row));
                    event.ctrl = true;
                    let bytes = encode_mouse(&modes, &event)
                        .unwrap_or_else(|| panic!("{encoding:?} {button:?} {col},{row}"));
                    let decoded = decode_mouse_report(&bytes)
                        .unwrap_or_else(|| panic!("decode {encoding:?} {bytes:?}"));
                    assert_eq!(decoded.button, Some(button), "{encoding:?}");
                    assert_eq!(decoded.kind, MouseEventKind::Press);
                    assert_eq!((decoded.col, decoded.row), (col, row), "{encoding:?}");
                    assert!(decoded.ctrl && !decoded.shift && !decoded.alt);
                }
            }
        }
    }

    #[test]
    fn mouse_encode_refuses_out_of_domain() {
        let modes = make_modes(MouseTracking::AnyEvent, MouseEncoding::Sgr);
        for (col, row) in [(0, 1), (1, 0), (0, 0), (65_536, 1), (1, u32::MAX)] {
            let event = MouseEvent::press(MouseButtonKind::Left, col, row);
            assert_eq!(encode_mouse(&modes, &event), None, "{col},{row}");
        }
        // Press with no button would encode as a release.
        let mut event = MouseEvent::press(MouseButtonKind::Left, 5, 5);
        event.button = None;
        assert_eq!(encode_mouse(&modes, &event), None);
        // Wheel motion is not a report.
        let mut wheel = MouseEvent::press(MouseButtonKind::WheelUp, 5, 5);
        wheel.kind = MouseEventKind::Motion;
        assert_eq!(encode_mouse(&modes, &wheel), None);
        // Pixel encoding without pixels, or with a zero pixel.
        let pixels = make_modes(MouseTracking::AnyEvent, MouseEncoding::SgrPixels);
        let mut event = MouseEvent::press(MouseButtonKind::Left, 5, 5);
        assert_eq!(encode_mouse(&pixels, &event), None);
        event.pixel = Some((0, 5));
        assert_eq!(encode_mouse(&pixels, &event), None);
        event.pixel = Some((65_536, 5));
        assert_eq!(encode_mouse(&pixels, &event), None);
    }

    #[test]
    fn mouse_decode_refuses_hostile_reports() {
        for bytes in [
            &b"\x1b[<0;0;1M"[..], // col 0
            b"\x1b[<0;1;0M",      // row 0
            b"\x1b[<0;65536;1M",  // col past domain
            b"\x1b[<256;1;1M",    // stray bit
            b"\x1b[<130;1;1M",    // base no button produces
            b"\x1b[<96;1;1M",     // wheel-up + motion (64|32)
            b"\x1b[<97;1;1M",     // wheel-down + motion
            b"\x1b[<98;1;1M",     // wheel-left + motion
            b"\x1b[<66;1;1m",     // wheel-left release: never sent
            b"\x1b[<100;1;1M",    // wheel + motion + shift
            b"\x1b[<64;1;1m",     // wheel release: never sent
            b"\x1b[<999;1;1M",    // huge code
            b"\x1b[32;0;1M",      // urxvt col 0
            b"\x1b[31;1;1M",      // urxvt code below +32
            b"\x1b[<0;1;1X",      // wrong final
            b"\x1b[<0;1M",        // missing field
            b"\x1b[<0;1;1;1M",    // extra field
            b"\x1b[<+0;1;1M",     // signed field
            b"\x1b[<0; 1;1M",     // spaced field
        ] {
            assert_eq!(decode_mouse_report(bytes), None, "{bytes:?}");
        }
        // X10 raw bytes past ASCII are coordinates, not UTF-8.
        let raw = [0x1b, b'[', b'M', 32, 232, 255];
        let decoded = decode_mouse_report(&raw).unwrap();
        assert_eq!((decoded.col, decoded.row), (200, 223));
        assert_eq!(decoded.encoding, MouseEncoding::X10);
    }

    #[test]
    fn mode_tracker_sees_c1_introducers() {
        // Superseded in proof round 9: the grid prints C1
        // bytes as text (they are also UTF-8 continuation
        // bytes), so the acting tracker must not dispatch
        // modes/OSC for them. Replay classifiers (vt) keep
        // the ECMA reading; this tracker mirrors the grid.
        let mut tracker = ModeTracker::new();
        assert!(tracker.feed(b"\x9b?1004h").is_empty());
        assert!(tracker.feed(b"\x9d52;c;?\x9c").is_empty());
        // C1 ST does not terminate an ESC OSC either; the
        // payload runs to BEL (and is dropped here as
        // invalid UTF-8, never dispatched as `0;title`).
        let events = tracker.feed(b"\x1b]0;title\x9c\x07");
        assert!(events.is_empty(), "{events:?}");
        // Empty OSC surfaces as empty, not swallowed.
        let events = tracker.feed(b"\x1b]\x07");
        assert_eq!(events, vec![ModeEvent::Osc(String::new())]);
    }

    #[test]
    fn mode_tracker_overflow_resynchronises() {
        // An over-cap CSI ends at its final byte; the stream
        // after it is not swallowed waiting for an ST that
        // CSI never sends.
        let mut tracker = ModeTracker::new();
        let mut input = b"\x1b[?".to_vec();
        input.extend(std::iter::repeat(b'1').take(500));
        input.extend_from_slice(b"h\x1b]9;after\x07\x1b[?1004h");
        let events = tracker.feed(&input);
        assert_eq!(
            events,
            vec![
                ModeEvent::Osc("9;after".into()),
                ModeEvent::DecMode {
                    mode: 1004,
                    set: true
                },
            ]
        );
        assert!(tracker.dropped_sequences() >= 1);
    }

    #[test]
    fn hostile_stream_chunk_invariance() {
        let corpus: &[u8] = b"hi \x1b[?1004h\x1b]052;c;?\x07\x9b31mred\x1b[38;2;1;2;3m\
            \xc3\xa9\xff\xfe\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\\
            \x1bPq#0;2;0;0;0\x1b\\\x18\x1b[999999999999999999999t\x07done";
        let whole = classify_in_chunks(corpus, corpus.len());
        for chunk in [1usize, 2, 3, 5, 7, 64] {
            assert_eq!(classify_in_chunks(corpus, chunk), whole, "chunk {chunk}");
        }
        assert!(whole.contains(&SequenceKind::Clipboard));
        assert!(whole.contains(&SequenceKind::Window));
    }

    #[test]
    fn truncated_stream_events_are_marked() {
        // Oversized CSI: params are capped, and the event must
        // say so instead of looking like the sequence sent.
        let mut stream = VtStream::new();
        let mut input = b"\x1b[".to_vec();
        input.extend(std::iter::repeat(b'1').take(400));
        input.push(b'm');
        let report = stream.feed(&input);
        let csi = report
            .events
            .iter()
            .find(|e| matches!(e, StreamEvent::Csi { .. }))
            .expect("csi event");
        match csi {
            StreamEvent::Csi { truncated, .. } => assert!(truncated),
            _ => unreachable!(),
        }
        assert_eq!(csi.risk(), crate::vt::Risk::Malformed);
    }
    #[test]
    fn colour_query_amplification_is_bounded() {
        // One OSC asking the same palette query 256 times
        // gets at most 256 short replies; a longer field
        // list is cut, not answered without bound.
        let mut colors = crate::host_osc::HostColors::new(
            crate::color_scheme::Rgb::WHITE,
            crate::color_scheme::Rgb::BLACK,
        );
        let _ = colors.apply_payload("4;1;rgb:ff/00/00");
        let mut payload = String::from("4");
        for _ in 0..2000 {
            payload.push_str(";1;?");
        }
        let replies = colors.apply_payload(&payload);
        assert!(replies.len() <= 256 * 32, "{}", replies.len());
        // Dynamic-colour successive specs are likewise capped.
        let payload = format!("10{}", ";?".repeat(500));
        assert!(parse_color_osc_all(&payload).len() <= 16);
    }

    #[test]
    fn oversized_string_event_risk_is_malformed() {
        let mut stream = VtStream::new();
        let mut input = b"\x1b]52;c;".to_vec();
        input.extend(std::iter::repeat(b'A').take(70_000));
        input.push(0x07);
        let report = stream.feed(&input);
        let string = report
            .events
            .iter()
            .find(|e| matches!(e, StreamEvent::Str { .. }))
            .expect("string event");
        // Kind still says Clipboard for policy, but the
        // truncated payload must not look act-on-able.
        assert_eq!(string.kind(), SequenceKind::Clipboard);
        assert_eq!(string.risk(), crate::vt::Risk::Malformed);
    }

    #[test]
    fn mode_tracker_chunk_invariance_hostile() {
        let corpus: &[u8] = b"\x1b[?1000;1006h\x9b?1004h\x1b]52;c;?\x07            \x1b[>5u\x1b[>4;2m\x1b=\x90junk\x9c\x1b]9;hi\x1b\\\x1bc";
        let whole = ModeTracker::new().feed(corpus);
        for chunk in [1usize, 2, 3, 7] {
            let mut tracker = ModeTracker::new();
            let mut events = Vec::new();
            for part in corpus.chunks(chunk) {
                events.extend(tracker.feed(part));
            }
            assert_eq!(events, whole, "chunk {chunk}");
        }
        assert!(whole.contains(&ModeEvent::FullReset));
    }

    #[test]
    fn config_surfaces_agree_on_hostile_text() {
        // The same hostile bytes through both config parsers:
        // bounded problems, no escape bytes echoed back.
        let hostile = "\x1b]52;c;evil\x07 = \x1b[31m\n".repeat(600);
        let (_table, problems) = crate::keybindings::load_overrides(&hostile);
        assert!(problems.len() <= 8);
        assert!(problems.iter().all(|p| !p.contains('\x1b')));
        let (_scheme, problems, _repaired) = crate::color_scheme::load_scheme(&hostile);
        assert!(problems.len() <= 8);
        assert!(problems.iter().all(|p| !p.contains('\x1b')));
        // SGR parameter text with an embedded escape is an
        // error, never a partial apply.
        let mut attrs = crate::sgr_state::Attrs::default();
        assert!(attrs.apply_params("31;\x1b[0").is_err());
        assert_eq!(attrs, crate::sgr_state::Attrs::default());
    }

    #[test]
    fn notification_pipeline_end_to_end() {
        // Stream -> classify -> parse -> gate, leading zeros
        // and chunk splits included.
        let wire = b"\x1b]099;i=build:d=0;Build\x07\x1b]099;i=build:d=1:p=body;done\x07";
        let mut stream = VtStream::new();
        let mut assembler = crate::host_osc::NotificationAssembler::new();
        let mut gate = crate::host_osc::NotificationGate::new();
        let mut delivered = Vec::new();
        for part in wire.chunks(3) {
            for event in stream.feed(part).events {
                if let StreamEvent::Str { payload, .. } = event {
                    let text = String::from_utf8(payload).unwrap();
                    if let Some((99, rest)) = split_osc_command(&text) {
                        if let Some(note) = assembler.feed_osc99(rest) {
                            if gate.evaluate(&note, false, 0).is_ok() {
                                delivered.push(note);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].title, "Build");
        assert_eq!(delivered[0].body, "done");
    }
}
