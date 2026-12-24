//! Proof/depth round 11: hostile/false-ready seams rounds
//! 2-10 left behind. Each test was seeded first and verified
//! failing on the proof-10 tree (25/25), then fixed
//! fail-closed (refuse whole rather than repair):
//!
//! - tmux control: command-block output lines that look like
//!   notifications are block output, not live state; a
//!   mismatched `%end`/`%error` never completes a block as
//!   ok; post-`%exit` notifications do not apply; id kinds
//!   are checked per notification/command; exact field
//!   spacing; `%extended-output` needs its `" : "` separator;
//!   block headers are exactly four canonical fields;
//!   `plan_command` refuses wrong-kind targets and
//!   excess/ignored arguments instead of dropping them.
//! - recording: the OSC 52 scrubber holds an unterminated
//!   string tail across chunks, so a split sequence cannot
//!   leak its clipboard payload; once the cap truncates,
//!   recording stays stopped (no resume-after-middle-drop);
//!   forged headers are sanitised so export round-trips
//!   through the crate's own parser; header/event parsing
//!   refuses duplicate keys, non-canonical numbers
//!   (`8e1`, `2.0`, `+2`, `080`), out-of-range timestamps
//!   and wrong-typed fields.
//! - graphics: `KittyAssembler::feed` revalidates every
//!   chunk (single-shot and forged pub fields included) —
//!   recomputed decoded length must match the claimed one
//!   and the caps; sixel raster attributes refuse
//!   duplicates/partial/zero-aspect, a claimed size smaller
//!   than the data extent is `DimensionMismatch`, and
//!   colour-register redefinition is no longer quadratic.
//! - image_plan: iTerm2 parsing is strict (separator
//!   required, `File=` needs a payload, `MultipartFile=`
//!   must not carry one and is explicit in the type,
//!   duplicate/empty/whitespace args refused, booleans
//!   exactly `0`/`1`, canonical numbers, safe UTF-8 name,
//!   declared size checked); the assembler cannot finish
//!   with zero parts, verifies exact decoded length and
//!   declared size, and a failed/double/padded part poisons
//!   the assembly; forged dimensions are capped like parsed
//!   ones and viewport shrink is exact, so accepted plans
//!   actually fit.
//! - host_osc: colour OSCs are all-or-nothing (a malformed
//!   pair/spec/index, duplicate index, odd field count or
//!   over-cap tail refuses the whole payload; specs for
//!   unmodelled dynamic slots are validated then skipped in
//!   place, never shifting later specs); colour specs are
//!   not whitespace-trimmed. The notification gate stores
//!   identity hashes (65 536, expiring with the coalesce
//!   window, refusing new identities when full of unexpired
//!   ones) so rotation cannot defeat coalescing; forged
//!   notifications are validated at the gate and
//!   `summary()` re-sanitises.
//! - capabilities: duplicate env keys with differing values
//!   are ambiguous, not first-wins; family inference only
//!   from a sane `TERM`; DA1/DA2 replies parse exact and
//!   canonical (no embedded/trailing junk, empty/colon
//!   fields, leading zeros, saturating values, duplicates,
//!   or over-cap feature lists truncated silently).
//! - input/keyboard/i18n: multi-mode DECSET/DECRST is
//!   all-or-nothing; mouse fields canonical; kitty keyboard
//!   refuses `Pop(0)`, non-canonical params, empty
//!   modifier/text groups, trailing empty alternates and
//!   raw non-functional C0/C1 key codepoints; a forged
//!   `ModifyOtherKeys(>2)` is off, never clamped to level 2;
//!   locale tags refuse empty/garbage/overlong subtags.
//! - mode_report: forged Save/Restore outcomes are capped
//!   like Set/Reset; wire mode numbers are canonical,
//!   nonzero and duplicate-free.
//! - shell_integration: percent-decoding is strict,
//!   drive-relative Windows cwds are refused, an
//!   empty/whitespace host is not evidence of locality, and
//!   cwd host attribution does not go stale — an
//!   unattributed OSC 633/`CurrentDir` report after a
//!   host-naming one is unknown (not adoptable), and
//!   `RemoteHost` pairs with the next `CurrentDir` only.
//! - charset: forged GL/GR slots fall back to power-on
//!   G0/G1 (not clamped to G3); out-of-domain map bytes are
//!   U+FFFD, never control characters.
//! - ime_plan: candidate validation refuses empty
//!   candidates, out-of-range selection and page sizes
//!   outside 1..=26 instead of clamping; label keys only
//!   select candidates visible on the current page;
//!   `apply_commit` revalidates a forged `CommitPlan`
//!   (active composition required, send screened/capped,
//!   remaining preedit and `ends_composition` consistent)
//!   and refuses by committing nothing.
//! - vt_geometry: poisoned CSI parameter bytes refuse
//!   whole (`:` sub-parameters are not flattened, private
//!   markers do not fuse digits, over-cap params and
//!   overlong intermediates refuse); fixed-arity ops refuse
//!   extra parameters instead of truncating.
//! - redact: quoted secret values are one value, spaces
//!   included (`--password "correct horse"` no longer
//!   leaks past the first word).
//! - color_scheme: a forged `SchemeReport` demand side
//!   (NaN/infinite/sub-1.0 `min_ratio`) cannot pass.

#[cfg(test)]
mod tests {
    #[test]
    fn proof11_tmux_block_output_is_not_dispatched() {
        use crate::tmux_control::ControlState;
        let mut state = ControlState::new();
        state.feed_line("%begin 1 42 1").unwrap();
        // Command output that merely looks like notifications
        // is block output, not live state changes.
        state.feed_line("%exit forged").unwrap();
        state.feed_line("%window-add @9").unwrap();
        state.feed_line("%begin 1 43 1").unwrap();
        assert!(!state.exited, "block output exited the client");
        assert!(state.windows.is_empty(), "block output added a window");
        // A mismatched %end does not complete the block as ok.
        let done = state.feed_line("%end 1 999 1").unwrap();
        assert!(done.is_none(), "mismatched %end completed: {done:?}");
        assert_eq!(state.completed_blocks, 0);
        assert!(state.in_block(), "mismatched %end discarded the block");
        let done = state
            .feed_line("%end 1 42 1")
            .unwrap()
            .expect("matching %end closes");
        assert!(done.ok);
        assert_eq!(done.number, 42);
        assert_eq!(done.lines.len(), 3, "lines: {:?}", done.lines);
        assert!(done.lines[0].contains("%exit"));
        // After a real %exit, later notifications do not apply.
        state.feed_line("%exit done").unwrap();
        assert!(state.exited);
        state.feed_line("%window-add @10").unwrap();
        assert!(state.windows.is_empty(), "post-exit window-add applied");
        state.feed_line("%begin 1 44 1").unwrap();
        assert!(!state.in_block(), "post-exit %begin opened a block");
    }

    #[test]
    fn proof11_tmux_id_kinds_and_planner_args_checked() {
        use crate::tmux_control::{parse_line, plan_command, Id, PlannedCommand};
        // Wrong-kind ids are malformed, not reinterpreted.
        for line in [
            "%output @3 hello",
            "%window-add %3",
            "%session-changed %1 name",
            "%pause @3",
            "%layout-change %3 abc",
            "%client-session-changed cli %1 name",
            // Double space shifts the payload fields.
            "%output  %3 hello",
            // Missing " : " separator loses the payload silently.
            "%extended-output %2 15 hello",
            "%extended-output %2 15 :hello",
            // Block headers are exactly four fields, canonical.
            "%begin 1 42 1 extra",
            "%begin +1 42 1",
            "%begin 01 42 1",
            "%window-add @007",
        ] {
            assert!(parse_line(line).is_err(), "{line:?} parsed");
        }
        assert!(parse_line("%output %3 hello").is_ok());
        assert!(parse_line("%extended-output %2 15 : hello").is_ok());
        // Planner: target kind must match the command, and no
        // argument may be silently dropped or ignored.
        assert!(
            plan_command(PlannedCommand::SendKeysLiteral, Some(Id::Window(1)), &["a"]).is_err()
        );
        assert!(plan_command(
            PlannedCommand::SendKeysLiteral,
            Some(Id::Pane(1)),
            &["a", "rm -rf\n"]
        )
        .is_err());
        assert!(plan_command(PlannedCommand::SendKeysLiteral, Some(Id::Pane(1)), &[""]).is_err());
        assert!(plan_command(PlannedCommand::CapturePane, Some(Id::Session(1)), &[]).is_err());
        assert!(plan_command(PlannedCommand::CapturePane, Some(Id::Pane(1)), &["extra"]).is_err());
        assert!(plan_command(PlannedCommand::SelectWindow, Some(Id::Pane(1)), &[]).is_err());
        assert!(plan_command(PlannedCommand::ListWindows, Some(Id::Window(1)), &[]).is_err());
        assert!(plan_command(PlannedCommand::ListPanes, None, &["extra"]).is_err());
        assert!(plan_command(PlannedCommand::DetachClient, None, &["extra"]).is_err());
        assert!(plan_command(PlannedCommand::RefreshClient, Some(Id::Session(1)), &[]).is_err());
        assert!(plan_command(
            PlannedCommand::ResizePane,
            Some(Id::Window(1)),
            &["80", "24"]
        )
        .is_err());
        // Legitimate plans still work.
        assert_eq!(
            plan_command(PlannedCommand::SendKeysLiteral, Some(Id::Pane(1)), &["a"]).unwrap(),
            "send-keys -H -t %1 61"
        );
        assert!(plan_command(PlannedCommand::CapturePane, Some(Id::Pane(1)), &[]).is_ok());
        assert!(plan_command(PlannedCommand::ListWindows, None, &[]).is_ok());
    }

    #[test]
    fn proof11_recording_osc52_split_chunk_does_not_leak() {
        use crate::recording::{CastHeader, InputPolicy, Recorder};
        let mut rec = Recorder::new(CastHeader::new(80, 24), InputPolicy::Omit, 0);
        rec.record_output(0, "visible \x1b]52;c;partial");
        rec.record_output(1, "SECRET\x07after");
        rec.record_output(2, "\x1b");
        rec.record_output(3, "]52;c;SECRET2\x07tail");
        rec.record_output(4, "keep\x1b]8;;https://example.com\x1b\\link");
        let cast = rec.export_asciicast();
        assert!(!cast.contains("SECRET"), "clipboard payload leaked: {cast}");
        assert!(
            !cast.contains("partial"),
            "clipboard payload leaked: {cast}"
        );
        assert!(cast.contains("visible"), "{cast}");
        assert!(cast.contains("after"), "{cast}");
        assert!(cast.contains("tail"), "{cast}");
        assert!(cast.contains("link"), "{cast}");
    }

    #[test]
    fn proof11_recording_cap_stops_and_header_roundtrips() {
        use crate::recording::{
            parse_asciicast, CastHeader, InputPolicy, Recorder, MAX_RECORDING_BYTES,
        };
        // Once the cap drops an event, recording stays stopped:
        // resuming would silently drop the middle of the cast.
        let mut rec = Recorder::new(CastHeader::new(80, 24), InputPolicy::Record, 0);
        let huge = "x".repeat(MAX_RECORDING_BYTES + 1);
        assert!(!rec.record_input(0, &huge));
        assert!(rec.truncated);
        assert!(
            !rec.record_input(1, "small"),
            "recording resumed after truncation"
        );
        assert!(rec.events().is_empty());
        // A forged header must export a cast its own parser
        // accepts: geometry clamped, env deduplicated/capped.
        let header = CastHeader {
            width: 0,
            height: u32::MAX,
            timestamp: Some(i64::MAX),
            title: "t".repeat(300),
            command: String::new(),
            env: vec![
                ("A".into(), "1".into()),
                ("A".into(), "2".into()),
                ("".into(), "x".into()),
            ],
        };
        let rec = Recorder::new(header, InputPolicy::Omit, 0);
        let cast = rec.export_asciicast();
        assert_eq!(cast.matches("\"A\"").count(), 1, "{cast}");
        let parsed = parse_asciicast(&cast).expect("own export must parse");
        assert!((1..=1000).contains(&parsed.header.width));
        assert!((1..=1000).contains(&parsed.header.height));
    }

    #[test]
    fn proof11_recording_header_parse_is_strict() {
        use crate::recording::parse_asciicast;
        for cast in [
            "{\"version\":1,\"version\":2,\"width\":80,\"height\":24}\n",
            "{\"version\":2,\"width\":8e1,\"height\":24}\n",
            "{\"version\":2.0,\"width\":80,\"height\":24}\n",
            "{\"version\":+2,\"width\":80,\"height\":24}\n",
            "{\"version\":2,\"width\":080,\"height\":24}\n",
            "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1e30}\n",
            "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":-5}\n",
            "{\"version\":2,\"width\":80,\"height\":24,\"title\":123}\n",
            "{\"version\":2,\"width\":80,\"height\":24,\"command\":[\"ls\"]}\n",
            "{\"version\":2,\"width\":80,\"height\":24,\"width\":81}\n",
        ] {
            assert!(parse_asciicast(cast).is_err(), "{cast:?} parsed");
        }
        assert!(parse_asciicast(
            "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1700000000,\"title\":\"ok\"}\n"
        )
        .is_ok());
    }

    #[test]
    fn proof11_graphics_kitty_assembler_revalidates_forged() {
        use crate::graphics::{parse_kitty, KittyAssembler};
        // Forged decoded-length field must not smuggle an
        // over-cap payload past the assembler.
        let mut head = parse_kitty(b"Ga=T,s=1,v=1,m=1;AAAAAA==").unwrap();
        head.payload_b64 = "A".repeat(40_000_000);
        head.payload_decoded_len = 4;
        let mut asm = KittyAssembler::new();
        assert!(asm.feed(head).is_err(), "forged head accepted");
        // Single-shot forged payload is validated too.
        let mut single = parse_kitty(b"Ga=T,s=1,v=1;AAAAAA==").unwrap();
        single.payload_b64 = "!!!not-base64".into();
        single.payload_decoded_len = 4;
        let mut asm = KittyAssembler::new();
        assert!(asm.feed(single).is_err(), "forged single-shot accepted");
        // Geometry mismatch on a single shot is refused, like
        // the assembled path already refuses it.
        let mut wrong = parse_kitty(b"Ga=T,s=1,v=1;AAAAAA==").unwrap();
        wrong.width = Some(2);
        let mut asm = KittyAssembler::new();
        assert!(asm.feed(wrong).is_err(), "geometry mismatch accepted");
        // A continuation whose length field lies is refused.
        let head = parse_kitty(b"Ga=T,s=1,v=1,m=1;AAAA").unwrap();
        let mut cont = parse_kitty(b"Gm=0;AAAA").unwrap();
        cont.payload_decoded_len = 999;
        let mut asm = KittyAssembler::new();
        assert_eq!(asm.feed(head).unwrap(), None);
        assert!(asm.feed(cont).is_err(), "lying continuation accepted");
    }

    #[test]
    fn proof11_graphics_sixel_raster_claim_checked() {
        use crate::graphics::parse_sixel;
        // Claim smaller than the data extent: a renderer
        // allocating from the claim would truncate/overflow.
        assert!(parse_sixel(b"q\"1;1;1;1~~~~").is_err());
        // Duplicate raster attributes do not silently overwrite.
        assert!(parse_sixel(b"q\"1;1;4;6\"1;1;8;6~").is_err());
        // Partial raster attributes (3 fields) are malformed.
        assert!(parse_sixel(b"q\"1;1;8192~").is_err());
        // Zero aspect is malformed, not clamped to 1.
        assert!(parse_sixel(b"q\"0;1;4;6~").is_err());
        assert!(parse_sixel(b"q\"1;0;4;6~").is_err());
        // A matching claim still parses.
        let img = parse_sixel(b"q\"1;1;4;6~~~~").unwrap();
        assert_eq!(img.claimed, Some((4, 6)));
        assert_eq!((img.width, img.height), (4, 6));
    }

    #[test]
    fn proof11_image_iterm2_parse_strict() {
        use crate::image_plan::parse_iterm2;
        for payload in [
            &b"File=inline=0;inline=1:AAAA"[..],
            b"File=width=1;width=40:AAAA",
            b"File=preserveAspectRatio=banana:AAAA",
            b"File=preserveAspectRatio=2:AAAA",
            b"File=inline=2:AAAA",
            b"File=inline=true:AAAA",
            b"File=inline=1;;width=1:AAAA",
            b"File=width=:AAAA",
            b"File=width=+5:AAAA",
            b"File=width=05:AAAA",
            b"File=size=+4:AAAA",
            b"File=size=100:",
            b"File=inline=1:",
            b"MultipartFile=inline=1:AAAA",
            b"File=name=//79:AAAA", // name decodes to invalid UTF-8
        ] {
            assert!(
                parse_iterm2(payload).is_err(),
                "{:?} parsed",
                String::from_utf8_lossy(payload)
            );
        }
        assert!(parse_iterm2(b"File=inline=1;width=40:AAAA").is_ok());
        assert!(parse_iterm2(b"MultipartFile=inline=1:").is_ok());
        assert!(parse_iterm2(b"File=size=3:AAAA").is_ok());
    }

    #[test]
    fn proof11_image_iterm2_assembler_finish_verifies() {
        use crate::image_plan::{parse_iterm2, ITerm2Assembler};
        // Zero parts is not a finished image.
        let mut asm = ITerm2Assembler::new();
        asm.begin(parse_iterm2(b"MultipartFile=inline=1:").unwrap());
        assert!(asm.finish().is_err(), "zero-part finish succeeded");
        // Declared size is verified, padding accounted exactly:
        // "QQ==" is one byte, not three.
        let mut asm = ITerm2Assembler::new();
        asm.begin(parse_iterm2(b"MultipartFile=size=5;inline=1:").unwrap());
        asm.push_part("QQ==").unwrap();
        assert!(asm.finish().is_err(), "declared-size mismatch finished");
        let mut asm = ITerm2Assembler::new();
        asm.begin(parse_iterm2(b"MultipartFile=size=1;inline=1:").unwrap());
        asm.push_part("QQ==").unwrap();
        assert_eq!(asm.finish().unwrap().decoded_len, 1);
        // A failed part aborts the assembly.
        let mut asm = ITerm2Assembler::new();
        asm.begin(parse_iterm2(b"MultipartFile=inline=1:").unwrap());
        asm.push_part("AAAA").unwrap();
        assert!(asm.push_part("!!").is_err());
        assert!(asm.finish().is_err(), "finish after bad part succeeded");
        // Padding in a non-final part invalidates the stream.
        let mut asm = ITerm2Assembler::new();
        asm.begin(parse_iterm2(b"MultipartFile=inline=1:").unwrap());
        asm.push_part("QQ==").unwrap();
        assert!(
            asm.push_part("QQ==").is_err(),
            "mid-stream padding accepted"
        );
        // begin() during an assembly does not silently replace it.
        let mut asm = ITerm2Assembler::new();
        asm.begin(parse_iterm2(b"MultipartFile=inline=1:").unwrap());
        asm.push_part("AAAA").unwrap();
        asm.begin(parse_iterm2(b"MultipartFile=inline=1:").unwrap());
        asm.push_part("AAAA").unwrap();
        assert!(asm.finish().is_err(), "double begin silently replaced");
    }

    #[test]
    fn proof11_image_forged_dimension_caps() {
        use crate::image_plan::{plan_image, Dimension, ImageRequest, ProtocolSupport};
        let base = ImageRequest {
            intrinsic_w_px: 800,
            intrinsic_h_px: 600,
            encoded_bytes: 100,
            cell_w_px: 8,
            cell_h_px: 16,
            viewport_cols: 80,
            viewport_rows: 24,
            want_width: Dimension::Auto,
            want_height: Dimension::Auto,
            preserve_aspect: false,
            allow_upscale: true,
            support: ProtocolSupport::default(),
        };
        for dim in [
            Dimension::Cells(u32::MAX),
            Dimension::Cells(1025),
            Dimension::Pixels(u32::MAX),
            Dimension::Pixels(8193),
        ] {
            let req = ImageRequest {
                want_width: dim,
                want_height: Dimension::Pixels(1),
                ..base
            };
            assert!(plan_image(&req).is_err(), "{dim:?} planned");
        }
        // Any accepted plan actually fits the viewport.
        let req = ImageRequest {
            want_width: Dimension::Cells(1024),
            want_height: Dimension::Pixels(8192),
            ..base
        };
        let plan = plan_image(&req).unwrap();
        assert!(plan.display_w_px <= 80 * 8, "{plan:?}");
        assert!(plan.display_h_px <= 24 * 16, "{plan:?}");
    }

    #[test]
    fn proof11_host_osc_color_partial_refused_whole() {
        use crate::color_scheme::Rgb;
        use crate::host_osc::{parse_color_osc_all, ColorOsc, ColorSlot, HostColors};
        // Any malformed pair/spec/index refuses the whole
        // payload: no partial palette application.
        for payload in [
            "4;0;red;junk;blue;1;green",
            "4;0;red;1",
            "4;0;red;0;blue",
            "4;256;red",
            "10;garbage;red",
            "10;red;garbage",
            "104;junk;3",
            "104;3;3",
        ] {
            assert!(
                parse_color_osc_all(payload).is_empty(),
                "{payload:?} partially parsed: {:?}",
                parse_color_osc_all(payload)
            );
        }
        // Over-cap tails are refused, not truncated.
        let mut payload = String::from("104");
        for i in 0..300 {
            payload.push_str(&format!(";{}", i % 256));
        }
        assert!(parse_color_osc_all(&payload).is_empty());
        // Well-formed payloads still apply whole.
        let mut colors = HostColors::new(Rgb::new(255, 255, 255), Rgb::new(0, 0, 0));
        colors.apply_payload("4;0;red;1;green");
        assert_eq!(
            colors.effective(ColorSlot::Palette(0)),
            Some(Rgb::new(255, 0, 0))
        );
        assert_eq!(
            colors.effective(ColorSlot::Palette(1)),
            Some(Rgb::new(0, 128, 0))
        );
        assert_eq!(parse_color_osc_all("10;red;blue").len(), 2);
        assert!(matches!(
            parse_color_osc_all("104;3").as_slice(),
            [ColorOsc::Reset { .. }]
        ));
    }

    #[test]
    fn proof11_capabilities_insane_term_and_da_exact() {
        use crate::capabilities::{from_env, parse_da1, parse_da2, Feature, Support};
        let env = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        // An insane TERM (controls/metachars) earns no family
        // inference, however kitty-shaped a component looks.
        for term in ["kitty-;rm", "xterm-kitty\x1b[31m", "kitty ", "kitty/x"] {
            let caps = from_env(&env(&[("TERM", term)]));
            assert_eq!(
                caps.get(Feature::KittyGraphics),
                Support::Unknown,
                "{term:?} advertised kitty graphics"
            );
            assert_eq!(caps.get(Feature::ClipboardOsc52), Support::Unknown);
        }
        // Duplicate env keys with different values are
        // ambiguous evidence, not first-wins.
        let caps = from_env(&env(&[("TERM", "xterm-kitty"), ("TERM", "dumb")]));
        assert_eq!(caps.get(Feature::KittyGraphics), Support::Unknown);
        let caps = from_env(&env(&[("TERM", "dumb"), ("TERM", "xterm-kitty")]));
        assert_eq!(caps.get(Feature::KittyGraphics), Support::Unknown);
        // DA responses are whole-input: embedded/trailing junk,
        // empty/colon fields, and over-cap feature lists refuse.
        assert!(parse_da1(b"hello\x1b[?62;4c").is_none());
        assert!(parse_da1(b"\x1b[?62;4ctrailing").is_none());
        assert!(parse_da1(b"\x1b[?62;;22c").is_none());
        assert!(parse_da1(b"\x1b[?62;4:5;22c").is_none());
        assert!(parse_da1(b"\x1b[?062;4c").is_none());
        let many = format!("\x1b[?62{}c", ";4".repeat(100));
        assert!(parse_da1(many.as_bytes()).is_none());
        assert!(parse_da2(b"junk\x1b[>1;2;3c").is_none());
        assert!(parse_da2(b"\x1b[>1;;3c").is_none());
        let da = parse_da1(b"\x1b[?62;4;22c").unwrap();
        assert_eq!(da.conformance, Some(62));
        assert_eq!(da.features, vec![4, 22]);
        assert!(parse_da2(b"\x1b[>1;2;3c").is_some());
    }

    #[test]
    fn proof11_input_mode_tracker_partial_refused() {
        use crate::input::{ModeEvent, ModeTracker};
        for seq in [
            &b"\x1b[?1000;;1006h"[..],
            b"\x1b[?1000;999999h",
            b"\x1b[?1000;1000h",
            b"\x1b[?01000h",
            b"\x1b[?0h",
            b"\x1b[?1000;h",
            b"\x1b[?;1000h",
        ] {
            let mut tracker = ModeTracker::new();
            let events = tracker.feed(seq);
            assert!(
                events.is_empty(),
                "{:?} partially applied: {events:?}",
                String::from_utf8_lossy(seq)
            );
        }
        let mut tracker = ModeTracker::new();
        let events = tracker.feed(b"\x1b[?1000;1006h");
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], ModeEvent::DecMode { mode: 1000, .. }));
    }

    #[test]
    fn proof11_keyboard_canonical_params() {
        use crate::keyboard::{decode_report, parse_kitty_command, parse_modify_other_keys};
        for seq in [
            &b"\x1b[<0u"[..], // pop zero
            b"\x1b[>031u",    // leading zero flags
            b"\x1b[<01u",     // leading zero pop count
            b"\x1b[=31;01u",  // leading zero set mode
            b"\x1b[>04;2m",   // leading zero modifyOtherKeys
            b"\x1b[>4;02m",
        ] {
            assert!(
                parse_kitty_command(seq).is_none() && parse_modify_other_keys(seq).is_none(),
                "{:?} parsed",
                String::from_utf8_lossy(seq)
            );
        }
        for seq in [
            &b"\x1b[097u"[..],
            b"\x1b[97;u",    // trailing empty group
            b"\x1b[97;;97u", // empty modifier group
            b"\x1b[97;:2u",  // empty modifiers with event
            b"\x1b[97::u",   // trailing empty alternates
            b"\x1b[1u",      // raw C0 control is not a key code
            b"\x1b[31u",
            b"\x1b[159u",   // raw C1 control
            b"\x1b[97;05u", // leading zero modifiers
            b"\x1b[97;5;0097u",
        ] {
            assert!(
                decode_report(seq).is_none(),
                "{:?} decoded",
                String::from_utf8_lossy(seq)
            );
        }
        assert!(decode_report(b"\x1b[97;5u").is_some());
        assert!(parse_kitty_command(b"\x1b[<1u").is_some());
        assert!(parse_modify_other_keys(b"\x1b[>4;2m").is_some());
    }

    #[test]
    fn proof11_mode_save_restore_outcomes_capped_and_parse_canonical() {
        use crate::mode_report::{
            apply_change, parse_change, parse_query, ModeChange, ModeId, ModeState,
            MAX_MODES_PER_SEQUENCE,
        };
        // Forged Save/Restore batches mint no more outcomes
        // than Set/Reset (proof 10 capped only those two).
        let ids: Vec<ModeId> = (0..5000).map(|_| ModeId::dec(2026)).collect();
        let mut state = ModeState::new();
        assert_eq!(
            apply_change(&mut state, &ModeChange::Save(ids.clone())).len(),
            MAX_MODES_PER_SEQUENCE
        );
        assert_eq!(
            apply_change(&mut state, &ModeChange::Restore(ids)).len(),
            MAX_MODES_PER_SEQUENCE
        );
        // Wire forms are canonical: no leading zeros,
        // mode zero, or duplicates.
        for seq in [
            &b"\x1b[?02026h"[..],
            b"\x1b[?0h",
            b"\x1b[?2026;2026h",
            b"\x1b[?2026;25;2026l",
        ] {
            assert!(
                parse_change(seq).is_none(),
                "{:?} parsed",
                String::from_utf8_lossy(seq)
            );
        }
        assert!(parse_query(b"\x1b[?02026$p").is_none());
        assert!(parse_change(b"\x1b[?2026;25h").is_some());
        assert!(parse_query(b"\x1b[?2026$p").is_some());
    }

    #[test]
    fn proof11_shell_cwd_percent_and_drive_relative() {
        use crate::shell_integration::{host_is_local, parse_osc7, parse_osc9_cwd};
        // Malformed percent escapes refuse, not literal-pass.
        for payload in [
            "7;file:///tmp/%zz",
            "7;file:///tmp/%2",
            "7;file:///tmp/100%",
            "7;file://ho%zzst/tmp",
        ] {
            assert!(parse_osc7(payload).is_none(), "{payload:?} parsed");
        }
        assert_eq!(
            parse_osc7("7;file:///tmp/a%20b").as_deref(),
            Some("/tmp/a b")
        );
        // Drive-relative paths are not absolute cwds.
        assert!(parse_osc9_cwd("9;9;C:relative").is_none());
        assert!(parse_osc9_cwd("9;9;C:").is_none());
        assert_eq!(
            parse_osc9_cwd("9;9;C:\\Users").as_deref(),
            Some("C:\\Users")
        );
        // An empty host is no evidence of locality.
        assert!(!host_is_local(Some(""), Some("myhost")));
        assert!(!host_is_local(Some("   "), Some("myhost")));
        assert!(host_is_local(None, Some("myhost")));
        assert!(host_is_local(Some("localhost"), Some("myhost")));
    }

    #[test]
    fn proof11_charset_forged_slot_and_control_map() {
        use crate::charset::{Charset, CharsetState};
        // Forged gl/gr fall back to the power-on slot for that
        // side (G0/G1), as the code comment promises — not G3.
        let mut state = CharsetState::new();
        state.g[3] = Charset::DecSpecial;
        state.gl = 99;
        assert_eq!(state.translate(b'q'), Some('q'));
        state.gr = usize::MAX;
        // G1 is DEC Supplemental: 0xa3 maps as itself; G3
        // DEC Special would map the low bits through line art.
        assert_eq!(state.translate(0xa3), Some('\u{a3}'));
        // Direct mapping never passes controls through as chars.
        for byte in [0x00u8, 0x1b, 0x7f, 0x80, 0x9b] {
            let mapped = Charset::Ascii.map_gl(byte);
            assert!(!mapped.is_control(), "map_gl({byte:#x}) = {mapped:?}");
        }
        for byte in [0x00u8, 0x1b, 0x7f, 0x9b] {
            let mapped = Charset::Ascii.map_gr(byte);
            assert!(!mapped.is_control(), "map_gr({byte:#x}) = {mapped:?}");
        }
        assert_eq!(Charset::Ascii.map_gl(b'a'), 'a');
    }

    #[test]
    fn proof11_ime_label_visible_and_validate_not_clamp() {
        use crate::ime_plan::{CandidateList, LabelStyle};
        // validate() refuses out-of-domain selection/page size
        // instead of silently clamping them.
        let items = vec!["a".to_string(), "b".to_string()];
        assert!(CandidateList::validate(items.clone(), 99, 9, LabelStyle::Digits).is_err());
        assert!(CandidateList::validate(items.clone(), 0, 0, LabelStyle::Digits).is_err());
        assert!(CandidateList::validate(items.clone(), 0, 100, LabelStyle::Digits).is_err());
        assert!(CandidateList::validate(vec![], 1, 9, LabelStyle::Digits).is_err());
        assert!(CandidateList::validate(items, 1, 9, LabelStyle::Digits).is_ok());
        // A label key only selects a candidate actually shown
        // on the current page.
        let many: Vec<String> = (0..30).map(|i| format!("c{i}")).collect();
        let list = CandidateList::validate(many, 0, 9, LabelStyle::Digits).unwrap();
        assert_eq!(list.index_for_label('9'), Some(8));
        assert_eq!(
            list.index_for_label('0'),
            None,
            "invisible candidate selected"
        );
        let many: Vec<String> = (0..30).map(|i| format!("c{i}")).collect();
        let list = CandidateList::validate(many, 0, 9, LabelStyle::Letters).unwrap();
        assert_eq!(list.index_for_label('i'), Some(8));
        assert_eq!(list.index_for_label('z'), None);
    }

    #[test]
    fn proof11_ime_forged_commit_plan_refused() {
        use crate::ime_plan::{CommitPlan, ImeSession, Preedit};
        // A forged plan cannot inject escape text into the PTY,
        // with or without a composition in progress.
        let mut session = ImeSession::new();
        let forged = CommitPlan {
            send: "\x1b[201~evil\r".into(),
            remaining_preedit: None,
            ends_composition: true,
        };
        assert_eq!(session.apply_commit(forged), "");
        assert_eq!(session.commits(), 0);
        // Forged remaining preedit (control text / bad cursor)
        // refuses the whole plan and keeps the composition.
        session.update_preedit("abc", 3, vec![]).unwrap();
        let forged = CommitPlan {
            send: "ok".into(),
            remaining_preedit: Some(Preedit {
                text: "a\x1bb".into(),
                cursor: 99,
                segments: vec![],
            }),
            ends_composition: false,
        };
        assert_eq!(session.apply_commit(forged), "");
        assert!(session.is_composing(), "forged plan ended composition");
        // A genuine planned commit still applies.
        let plan = session.plan_commit().unwrap();
        assert_eq!(session.apply_commit(plan), "abc");
        assert_eq!(session.commits(), 1);
    }

    #[test]
    fn proof11_vt_geometry_feed_csi_poisoned_params() {
        use crate::vt_geometry::{Outcome, VtGeometry};
        // Private-marker bytes inside the parameter run poison
        // it; they are not skipped to fuse digits ("1<2" != 12).
        let mut geo = VtGeometry::new(80, 24);
        assert_eq!(geo.feed(b"\x1b[1<2H"), Outcome::Rejected);
        assert_eq!((geo.col, geo.row), (0, 0));
        let mut geo = VtGeometry::new(80, 24);
        assert_eq!(geo.feed(b"\x1b[?6;6=6h"), Outcome::Rejected);
        assert!(!geo.origin_mode);
        // Colon sub-parameters are not semicolon parameters.
        let mut geo = VtGeometry::new(80, 24);
        assert_eq!(geo.feed(b"\x1b[3:5H"), Outcome::Rejected);
        assert_eq!((geo.col, geo.row), (0, 0));
        // Extra parameters for a fixed-arity op refuse whole.
        let mut geo = VtGeometry::new(80, 24);
        geo.feed(b"\x1b[5;5H");
        assert_eq!(geo.feed(b"\x1b[1;2;3A"), Outcome::Rejected);
        assert_eq!(geo.row, 4, "extra-param cursor-up partially applied");
        // Well-formed sequences still apply.
        let mut geo = VtGeometry::new(80, 24);
        assert_eq!(geo.feed(b"\x1b[3;5H"), Outcome::CursorMoved);
        assert_eq!((geo.col, geo.row), (4, 2));
    }

    #[test]
    fn proof11_modify_other_keys_forged_level_and_locale_strict() {
        use crate::i18n::Locale;
        use crate::keyboard::{encode_modify_other_keys, KeyMods, ModifyOtherKeys};
        // A forged level past 2 is not clamped into a working
        // level 2, and its query answer does not claim one.
        let ctrl = KeyMods {
            ctrl: true,
            ..KeyMods::NONE
        };
        assert!(!ModifyOtherKeys(99).is_on());
        assert_eq!(ModifyOtherKeys(99).level(), 0);
        assert_eq!(ModifyOtherKeys(99).query_response(), b"\x1b[>4;0m");
        assert!(encode_modify_other_keys('i' as u32, ctrl, ModifyOtherKeys(99)).is_none());
        assert!(ModifyOtherKeys(2).is_on());
        // Strict locale tags: empty/garbage subtags refuse.
        for tag in [
            "fr-",
            "fr_",
            "fr--evil",
            "fr-!",
            "fr_FR.",
            "de@",
            "-fr",
            "fr-TOOLONG123456789",
        ] {
            assert_eq!(Locale::try_from_tag(tag), None, "{tag:?} accepted");
        }
        assert_eq!(Locale::try_from_tag("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::try_from_tag("en-US"), Some(Locale::En));
        assert_eq!(Locale::try_from_tag("de"), Some(Locale::De));
    }

    #[test]
    fn proof11_host_osc_notification_rotation_and_forged() {
        use crate::host_osc::{Notification, NotificationGate, NotificationSource, Urgency};
        let note = |title: String| Notification {
            title,
            body: String::new(),
            source: NotificationSource::Osc99,
            urgency: Urgency::Critical,
            id: None,
        };
        // Rotating 17 identities must not defeat coalescing:
        // the repeat of t0 inside the window is a duplicate.
        let mut gate = NotificationGate::new();
        for round in 0..3 {
            for i in 0..17 {
                let result = gate.evaluate(&note(format!("t{i}")), false, round * 100 + i);
                if round > 0 {
                    assert!(result.is_err(), "rotation round {round} t{i} accepted");
                }
            }
        }
        // Forged notifications are validated at the gate:
        // escape/spoof text and oversized fields never pass,
        // and summary() never echoes them raw.
        let forged = Notification {
            title: "evil\x1b]52;c;AAAA\x07".into(),
            body: "x".repeat(100_000),
            source: NotificationSource::Osc99,
            urgency: Urgency::Critical,
            id: Some("y".repeat(100_000)),
        };
        assert!(!forged.summary().contains('\x1b'));
        assert!(forged.summary().chars().count() <= 700);
        let mut gate = NotificationGate::new();
        assert!(gate.evaluate(&forged, false, 0).is_err());
        let empty = Notification {
            title: String::new(),
            body: String::new(),
            source: NotificationSource::Osc9,
            urgency: Urgency::Normal,
            id: None,
        };
        assert!(gate.evaluate(&empty, false, 0).is_err());
    }

    #[test]
    fn proof11_shell_cwd_host_attribution_not_stale() {
        use crate::shell_integration::ShellIntegration;
        // OSC 7 names the local host; a later unattributed
        // OSC 633 cwd (e.g. after SSH) must not inherit that
        // local attribution.
        let mut si = ShellIntegration::new();
        assert!(si.on_osc("7;file://myhost/home/me", 0, 0));
        assert!(si.cwd_is_local(Some("myhost")));
        assert!(si.on_osc("633;P;Cwd=/srv/remote", 0, 0));
        assert_eq!(si.cwd.as_deref(), Some("/srv/remote"));
        assert!(
            !si.cwd_is_local(Some("myhost")),
            "stale OSC 7 host adopted a remote cwd as local"
        );
        // RemoteHost pairs with the next CurrentDir only; a
        // second CurrentDir without a fresh RemoteHost is
        // unattributed, not still the old remote (and never
        // silently local).
        let mut si = ShellIntegration::new();
        assert!(si.on_osc("1337;RemoteHost=me@ssh-box", 0, 0));
        assert!(si.on_osc("1337;CurrentDir=/srv/app", 0, 0));
        assert!(!si.cwd_is_local(Some("myhost")));
        assert!(si.on_osc("1337;CurrentDir=/srv/other", 0, 0));
        assert!(!si.cwd_is_local(Some("myhost")));
        // A fresh OSC 7 re-attributes cleanly.
        assert!(si.on_osc("7;file://myhost/home/me", 0, 0));
        assert!(si.cwd_is_local(Some("myhost")));
    }

    #[test]
    fn proof11_redact_quoted_secret_values_fully() {
        use crate::redact::redact;
        for input in [
            "--password \"correct horse battery\"",
            "--password=\"correct horse battery\"",
            "password: \"correct horse battery\"",
            "password='correct horse battery'",
            "API_TOKEN=\"correct horse battery\"",
        ] {
            let report = redact(input);
            for word in ["correct", "horse", "battery"] {
                assert!(
                    !report.text.contains(word),
                    "quoted secret leaked {word:?} from {input:?}: {:?}",
                    report.text
                );
            }
        }
    }

    #[test]
    fn proof11_scheme_report_forged_min_ratio_not_pass() {
        use crate::color_scheme::{ColorCheck, Rgb, SchemeReport};
        let check = ColorCheck {
            name: "foreground".into(),
            color: Rgb::WHITE,
            ratio: 1.0,
            passes: true,
        };
        // A forged demand side (NaN / infinite / below 1:1)
        // cannot make a 1:1 check "pass".
        for min_ratio in [f32::NAN, f32::INFINITY, 0.0, -1.0, 0.5] {
            let report = SchemeReport {
                checks: vec![check.clone()],
                min_ratio,
            };
            assert!(!report.passes(), "min_ratio {min_ratio} passed");
            assert!(!report.summary().contains("ok"), "{}", report.summary());
        }
        // Legitimate demand still passes/fails on the ratio.
        let ok = SchemeReport {
            checks: vec![ColorCheck {
                ratio: 7.0,
                ..check.clone()
            }],
            min_ratio: 4.5,
        };
        assert!(ok.passes());
    }
}
