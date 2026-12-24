//! Proof/depth round 4: the classifiers never learned the
//! leap-era protocols.
//!
//! Rounds 2–3 unified the OSC *grammar* (leading zeros) across
//! the scanners and acting parsers that existed then. Since
//! then the crate grew whole protocol families (leaps 15–23:
//! kitty OSC 5522 clipboard, iTerm2 OSC 1337 host commands,
//! kitty OSC 21 colours, OSC 66 text sizing, OSC 3008
//! context, DEC macros / media copy / locator / state
//! reports, legacy OSC 3/20/50/51) — but the risk
//! classification in `vt` / `vt_stream` still treated every
//! OSC number it did not know as merely "stateful", and
//! `sanitize_for_replay`'s default policy *keeps* stateful
//! sequences. A transcript scrubbed for sharing therefore
//! still carried clipboard writes, focus steals, profile
//! switches and colour queries; the mux-passthrough gate
//! forwarded every CSI as "low" risk; and the cast safety
//! audit counted only the exact byte pattern `ESC ] 52`.
//!
//! This round makes one classification table the truth:
//! known-benign/stateful sequences are named explicitly,
//! unknown OSC is sensitive (never silently replayable),
//! host-action and query CSI forms are recognised by their
//! intermediate bytes, RIS/ENQ are sensitive, and every
//! consumer (`vt`, `vt_stream`, mux passthrough, recording
//! scrub, cast audit) reads the same verdict. It also fixes
//! the residual exact-prefix gates round 3 missed (session
//! OSC dispatch, leap parsers) and a handful of unrelated
//! hostile-input defects found in the same audit (damage
//! scroll accumulation, graphics placement overflow,
//! charset forged-slot panics, scrollback archive
//! round-trip corruption).

#[cfg(test)]
mod tests {
    use crate::cast_playback::{PlaybackPlan, PlaybackPolicy};
    use crate::charset::{CharsetState, PendingWrap, PrintOutcome};
    use crate::damage::{DamageRect, DamageTracker, FramePlan};
    use crate::graphics::placement_cells;
    use crate::leap19::mux_passthrough::{evaluate, inner_risk, Decision, Policy, Risk as MuxRisk};
    use crate::profiles::ProfileKind;
    use crate::recording::{scrub_osc52, CastEvent, EventKind};
    use crate::scrollback_codec::Archive;
    use crate::session::TabSession;
    use crate::vt::{sanitize_for_replay, scan, ReplayPolicy, Risk, SequenceKind};
    use crate::vt_stream::{classify_in_chunks, kind_risk};
    use std::path::Path;

    fn kinds(input: &[u8]) -> Vec<SequenceKind> {
        scan(input).sequences.iter().map(|s| s.kind).collect()
    }

    fn risks(input: &[u8]) -> Vec<Risk> {
        scan(input).sequences.iter().map(|s| s.risk()).collect()
    }

    fn sanitized(input: &[u8]) -> Vec<u8> {
        sanitize_for_replay(input, ReplayPolicy::default())
    }

    #[test]
    fn clipboard_family_is_clipboard_not_stateful() {
        // Kitty OSC 5522 (typed clipboard read/write) and the
        // iTerm2 OSC 1337 copy capture are clipboard access,
        // exactly like OSC 52 — a replay sanitiser, recording
        // scrubber or cast audit that only knows "52" waves
        // them through.
        for input in [
            &b"\x1b]5522;type=write:mime=text/plain;aGk=\x1b\\"[..],
            b"\x1b]5522;type=read:mime=text/plain\x1b\\",
            b"\x1b]05522;type=write:mime=text/plain;aGk=\x07",
            b"\x1b]1337;CopyToClipboard=general\x07",
            b"\x1b]1337;EndCopy\x07",
            b"\x1b]01337;CopyToClipboard=general\x07",
        ] {
            assert_eq!(kinds(input), vec![SequenceKind::Clipboard], "{input:?}");
            assert_eq!(risks(input), vec![Risk::Sensitive], "{input:?}");
            assert!(sanitized(input).is_empty(), "{input:?}");
        }
        // The recording scrubber inherits the classification.
        assert_eq!(
            scrub_osc52("a\u{1b}]5522;type=write:mime=text/plain;aGk=\u{1b}\\b"),
            "ab"
        );
        assert_eq!(
            scrub_osc52("a\u{1b}]1337;CopyToClipboard=x\u{7}secret\u{1b}]1337;EndCopy\u{7}b"),
            "asecretb"
        );
        // …and so does the cast safety audit, which used to
        // count only the literal bytes `ESC ] 52` (missing
        // leading-zero spellings too).
        let events = vec![CastEvent {
            time_ms: 0,
            kind: EventKind::Output,
            data: "\u{1b}]00052;c;aGk=\u{7}\u{1b}]1337;CopyToClipboard=x\u{7}\
                   \u{1b}]5522;type=read:mime=text/plain\u{1b}\\"
                .to_string(),
        }];
        let plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        assert_eq!(plan.audit.osc52_payloads, 3);
    }

    #[test]
    fn host_command_and_unknown_osc_never_survive_replay() {
        // OSC 1337 host actions, legacy default-deny OSC
        // numbers, and *unknown* OSC numbers: none of these
        // may ride through the default replay policy as
        // merely "stateful". Unknown means unreviewed, and
        // unreviewed is sensitive (the mux gate already
        // treated unknown OSC as opaque/deny).
        for input in [
            &b"\x1b]1337;StealFocus\x07"[..],
            b"\x1b]1337;SetProfile=evil\x07",
            b"\x1b]1337;ClearScrollback\x07",
            b"\x1b]1337;RequestAttention=fireworks\x07",
            b"\x1b]1337;SetUserVar=x=aGk=\x07",
            b"\x1b]1337;SetMark\x07",
            b"\x1b]1337;File=name=evil.sh;inline=0:aGk=\x07",
            b"\x1b]1337;Frobnicate=1\x07",
            b"\x1b]3;_XROOTPMAP_ID=1\x07",
            b"\x1b]20;/etc/passwd\x07",
            b"\x1b]50;-misc-fixed-*-*-*-*-*-*-*-*-*-*-*-*\x07",
            b"\x1b]51;e;(shell-command \"id\")\x07",
            b"\x1b]9999;whatever\x07",
            b"\x1b]60;whatever\x07",
            b"\x1b]52abc\x07",
        ] {
            assert_eq!(risks(input), vec![Risk::Sensitive], "{input:?}");
            assert!(sanitized(input).is_empty(), "{input:?}");
        }
        // Queries elicit a response on the input stream:
        // colour/pointer/font/cell-size queries are Query,
        // however benign their set forms are.
        for input in [
            &b"\x1b]10;?\x07"[..],
            b"\x1b]11;?\x07",
            b"\x1b]4;1;?\x07",
            b"\x1b]4;1;rgb:ff/00/00;2;?\x07",
            b"\x1b]21;foreground=?\x07",
            b"\x1b]22;?\x07",
            b"\x1b]50;?\x07",
            b"\x1b]1337;ReportCellSize\x07",
        ] {
            assert_eq!(kinds(input), vec![SequenceKind::Query], "{input:?}");
            assert!(sanitized(input).is_empty(), "{input:?}");
        }
        // Known stateful/benign leap-era OSC forms are named
        // explicitly and still survive the default policy:
        // OSC 21 colour set, OSC 66 sized text, OSC 3008
        // context, OSC 6 tab colour, OSC 22 pointer shape,
        // OSC 9;4 progress, plain colour sets.
        for input in [
            &b"\x1b]21;foreground=rgb:ff/00/00\x07"[..],
            b"\x1b]66;s=2;big\x07",
            b"\x1b]3008;start=a;type=shell\x07",
            b"\x1b]6;1;bg;red;brightness;255\x07",
            b"\x1b]22;pointer\x07",
            b"\x1b]9;4;1;50\x07",
            b"\x1b]10;rgb:ff/00/00\x07",
            b"\x1b]4;1;rgb:ff/00/00\x07",
        ] {
            assert_eq!(sanitized(input), input.to_vec(), "{input:?}");
            assert!(risks(input)[0] <= Risk::Stateful, "{input:?}");
        }
    }

    #[test]
    fn host_and_query_csi_recognised_by_intermediates() {
        // Final-byte-only CSI classification called all of
        // these EscapeOther (stateful, kept on replay):
        // media copy/printer, DEC macro invocation (stored
        // input!), DECTST self-test, locator enable, and the
        // query forms DECRQPSR/TSR, DECRQDE, DECRQUPSS,
        // DECRQLP, DECRQCRA checksum, XTVERSION, DECREQTPARM.
        for input in [
            &b"\x1b[5i"[..],
            b"\x1b[?5i",
            b"\x1b[1*z",
            b"\x1b[2;1y",
            b"\x1b[1;1'z",
            b"\x1b[0;0;10;10'{",
            b"\x1b[1$w",
            b"\x1b[2$u",
            b"\x1b[\"v",
            b"\x1b[&u",
            b"\x1b['|",
            b"\x1b[1;1;1;1;1*y",
            b"\x1b[>q",
            b"\x1b[0x",
            b"\x1b[1x",
        ] {
            assert_eq!(risks(input), vec![Risk::Sensitive], "{input:?}");
            assert!(sanitized(input).is_empty(), "{input:?}");
        }
        // Rectangular ops, SGR/colour/title stacks, DECSCA
        // and DECSACE are ordinary state/edit and stay.
        for input in [
            &b"\x1b[1;1;2;2$x"[..],
            b"\x1b[1;1;2;2;1;1;1$v",
            b"\x1b[1;1;2;2$z",
            b"\x1b[1#{",
            b"\x1b[#}",
            b"\x1b[#p",
            b"\x1b[#q",
            b"\x1b[1\"q",
            b"\x1b[2*x",
            b"\x1b[2 q",
            b"\x1b[!p",
        ] {
            assert_eq!(sanitized(input), input.to_vec(), "{input:?}");
        }
        // Full reset and ENQ answerback: the Risk docs
        // already promised Sensitive for full reset.
        assert_eq!(risks(b"\x1bc"), vec![Risk::Sensitive]);
        assert!(sanitized(b"a\x1bcb").is_empty() || sanitized(b"a\x1bcb") == b"ab".to_vec());
        assert_eq!(risks(b"\x05"), vec![Risk::Sensitive]);
        assert_eq!(sanitized(b"a\x05b"), b"ab".to_vec());
    }

    #[test]
    fn one_shot_and_streaming_risk_tables_agree() {
        // `vt_stream::kind_risk` claimed to mirror
        // `vt::Sequence::risk` but disagreed on DCS/APC
        // (stateful vs sensitive), invalid bytes, cwd and
        // shell marks; the CSI/OSC kind tables diverged too
        // (DECSTR/DECSCL). One table, both scanners.
        let corpus: &[&[u8]] = &[
            b"hi",
            b"\x1b[31m",
            b"\x1b[2J",
            b"\x1b[?1049h",
            b"\x1b]0;title\x07",
            b"\x1b]7;file://host/tmp\x07",
            b"\x1b]8;;https://example.com\x1b\\",
            b"\x1b]52;c;aGk=\x07",
            b"\x1b]5522;type=read:mime=text/plain\x1b\\",
            b"\x1b]133;A\x07",
            b"\x1b]10;rgb:ff/00/00\x07",
            b"\x1b]9999;x\x07",
            b"\x1bPq#0~~\x1b\\",
            b"\x1b_Ga=T;AAAA\x1b\\",
            b"\x1b^pm\x1b\\",
            b"\x1b(B",
            b"\x1b7",
            b"\x1bc",
            b"\x05",
            b"\xff",
            b"\x1b[!p",
            b"\x1b[61\"p",
            b"\x1b[5i",
            b"\x1b[6n",
            b"\x1b[14t",
            b"\x1b]777;notify;hi\x07",
        ];
        for input in corpus {
            let report = scan(input);
            assert_eq!(report.sequences.len(), 1, "{input:?}");
            let seq = &report.sequences[0];
            assert_eq!(kind_risk(seq.kind), seq.risk(), "{input:?}");
            // classify_in_chunks excludes Text by design.
            let streamed = if seq.kind == SequenceKind::Text {
                Vec::new()
            } else {
                vec![seq.kind]
            };
            assert_eq!(
                classify_in_chunks(input, 1),
                streamed,
                "streaming kind for {input:?}"
            );
            assert_eq!(
                classify_in_chunks(input, 4096),
                streamed,
                "streaming kind (whole) for {input:?}"
            );
        }
    }

    #[test]
    fn mux_passthrough_forwards_only_genuinely_low() {
        // Every CSI used to be Low, so the default policy
        // forwarded window ops, queries, macro invocation
        // and printer control straight to the outer
        // terminal. OSC 1337 copy capture was HostUi (an
        // allow-host-ui policy forwarded clipboard access)
        // and OSC 5522 was merely Opaque.
        for input in [
            &b"\x1b[14t"[..],
            b"\x1b[6n",
            b"\x1b[1*z",
            b"\x1b[5i",
            b"\x1b[>q",
            b"\x1b[?1049h",
            b"\x1b]10;?\x07",
            b"\x1bc",
        ] {
            assert_ne!(inner_risk(input), MuxRisk::Low, "{input:?}");
        }
        assert_eq!(
            inner_risk(b"\x1b]1337;CopyToClipboard=x\x07"),
            MuxRisk::Clipboard
        );
        assert_eq!(
            inner_risk(b"\x1b]5522;type=read:mime=text/plain\x1b\\"),
            MuxRisk::Clipboard
        );
        // No digit-run cap may reclassify a padded clipboard
        // command (round 3's scanner bug, mux edition).
        assert_eq!(inner_risk(b"\x1b]00000052;c;aGk=\x07"), MuxRisk::Clipboard);
        assert_eq!(inner_risk(b"\x1b[31m"), MuxRisk::Low);
        assert_eq!(inner_risk(b"\x1b]10;rgb:ff/00/00\x07"), MuxRisk::Low);
        // Default policy: a wrapped query is denied, a
        // wrapped SGR still forwards.
        let wrapped_query = b"\x1bPtmux;\x1b\x1b[6n\x1b\\";
        assert!(matches!(
            evaluate(wrapped_query, &Policy::default()),
            Decision::Deny(_)
        ));
        let wrapped_sgr = b"\x1bPtmux;\x1b\x1b[31m\x1b\\";
        assert!(matches!(
            evaluate(wrapped_sgr, &Policy::default()),
            Decision::Forward(_)
        ));
    }

    #[test]
    fn session_dispatch_and_leap_parsers_accept_leading_zeros() {
        // Round 3 fixed the acting parsers, but the session
        // gate in front of them still matched exact byte
        // prefixes, so `OSC 0133;A` / `07;file://…` /
        // `09;09;…` were classified as shell integration
        // and then silently dropped.
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/tmp"), 80, 24);
        tab.feed_output(b"\x1b]0133;A\x07prompt\r\n\x1b]0133;B\x07ls\r\n");
        assert!(tab.shell.has_marks(), "leading-zero OSC 133 marks dropped");
        tab.feed_output(b"\x1b]07;file:///srv/app\x07");
        assert_eq!(tab.shell.cwd.as_deref(), Some("/srv/app"));
        tab.feed_output(b"\x1b]09;09;/var/log\x07");
        assert_eq!(tab.shell.cwd.as_deref(), Some("/var/log"));
        tab.feed_output(b"\x1b]01337;CurrentDir=/opt\x07");
        assert_eq!(tab.shell.cwd.as_deref(), Some("/opt"));

        // The leap-era acting parsers had the same exact
        // prefix habit.
        assert!(crate::leap16::text_sizing::parse("066;s=2;big").is_some());
        assert!(crate::leap18::kitty_color::parse(b"\x1b]021;foreground=?\x07").is_some());
        assert!(crate::leap18::iterm2_host::parse(b"\x1b]01337;StealFocus\x07").is_some());
        assert!(crate::leap22::kitty_clipboard::parse(
            b"\x1b]05522;type=read:mime=text/plain\x1b\\"
        )
        .is_some());
        assert!(
            crate::leap22::osc3008_context::parse(b"\x1b]03008;start=a;type=shell\x07").is_some()
        );
    }

    #[test]
    fn damage_repeated_scroll_accumulates_and_spans_survive() {
        // Two one-line scrolls in one frame (the ordinary
        // multi-line output case) planned as a single -1
        // scroll: the row above the exposed strip stayed
        // stale. Same-region scrolls must accumulate.
        let mut tracker = DamageTracker::new(80, 24);
        assert_eq!(tracker.plan_frame(), FramePlan::Full);
        let region = DamageRect::new(0, 0, 80, 24);
        tracker.mark_scroll(region, -1);
        tracker.mark_scroll(region, -1);
        match tracker.plan_frame() {
            FramePlan::ScrollThenRects { scroll, rects } => {
                assert_eq!(scroll.dy, -2);
                assert_eq!(scroll.exposed, DamageRect::new(0, 22, 80, 2));
                assert!(
                    rects.iter().any(|r| r.y <= 22 && r.bottom() >= 24),
                    "exposed rows not repainted: {rects:?}"
                );
            }
            other => panic!("expected scroll plan, got {other:?}"),
        }
        // A dirty span straddling both sides of the scroll
        // region kept only its left part; the right part
        // was dropped and stayed stale.
        let mut tracker = DamageTracker::new(80, 24);
        assert_eq!(tracker.plan_frame(), FramePlan::Full);
        tracker.mark_rect(DamageRect::new(0, 5, 80, 1));
        tracker.mark_scroll(DamageRect::new(10, 0, 10, 10), -1);
        match tracker.plan_frame() {
            FramePlan::ScrollThenRects { rects, .. } => {
                assert!(
                    rects
                        .iter()
                        .any(|r| r.x <= 0 && r.right() >= 10 && r.y <= 5),
                    "left span part lost: {rects:?}"
                );
                assert!(
                    rects
                        .iter()
                        .any(|r| r.x <= 20 && r.right() >= 80 && r.y <= 5 && r.bottom() > 5),
                    "right span part lost: {rects:?}"
                );
            }
            other => panic!("expected scroll plan, got {other:?}"),
        }
    }

    #[test]
    fn forged_public_fields_do_not_panic() {
        // placement_cells: c * cell_w * h overflowed u64 for
        // hostile (parser-bypassing) direct callers.
        let (cols, rows) = placement_cells(1, u32::MAX, u32::MAX, 1, Some(u32::MAX), None);
        assert!(cols >= 1 && rows >= 1);
        let (cols, rows) = placement_cells(u32::MAX, 1, 1, u32::MAX, None, Some(u32::MAX));
        assert!(cols >= 1 && rows >= 1);
        // CharsetState gl/gr are pub: a forged slot indexed
        // straight into the G array.
        let mut state = CharsetState::new();
        state.gl = 99;
        assert!(state.translate(b'a').is_some());
        state.gr = usize::MAX;
        assert!(state.translate(0xa3).is_some());
        // PendingWrap: col + width overflowed.
        let mut wrap = PendingWrap::new(80, true);
        assert_eq!(wrap.print(usize::MAX), PrintOutcome::DoesNotFit);
        wrap.col = usize::MAX;
        assert_eq!(wrap.print(2), PrintOutcome::DoesNotFit);
    }

    #[test]
    fn cast_replay_never_includes_sensitive_or_input_events() {
        // replayable() said true for every Output event,
        // clipboard writes included, and frames() ranges
        // spanned skipped input events, so a player
        // applying [from,to) replayed both.
        let events = vec![
            CastEvent {
                time_ms: 0,
                kind: EventKind::Output,
                data: "hi".into(),
            },
            CastEvent {
                time_ms: 10,
                kind: EventKind::Output,
                data: "\u{1b}]5522;type=write:mime=text/plain;aGk=\u{1b}\\".into(),
            },
            CastEvent {
                time_ms: 20,
                kind: EventKind::Input,
                data: "secret\r".into(),
            },
            CastEvent {
                time_ms: 30,
                kind: EventKind::Output,
                data: "bye".into(),
            },
        ];
        let plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        assert!(plan.replayable(0));
        assert!(!plan.replayable(1), "clipboard output replayable");
        assert!(!plan.replayable(2), "input replayable by default");
        assert!(plan.replayable(3));
        for frame in plan.frames() {
            for i in frame.from_event..frame.to_event {
                assert!(plan.replayable(i), "frame range includes event {i}");
            }
        }
        let seek = plan.seek(30);
        assert_eq!(seek.skipped_events, 2);
    }

    #[test]
    fn tmux_id_parse_never_splits_a_char() {
        // split_at(1) on a multi-byte first char panicked.
        assert_eq!(crate::tmux_control::Id::parse("é1"), None);
        assert_eq!(crate::tmux_control::Id::parse(""), None);
        assert!(crate::tmux_control::parse_line("%output é1 data").is_err());
    }

    #[test]
    fn scrollback_archive_round_trips_its_own_output() {
        // Embedded newlines corrupted line addressing and
        // made the archive's own bytes undecodable; a
        // trailing CR was silently eaten by str::lines.
        let archive = Archive::from_lines(&["a\nb", "c", "abc\r"]);
        assert_eq!(archive.line_count(), 3);
        assert_eq!(archive.line(0).unwrap(), "a\nb");
        assert_eq!(archive.line(1).unwrap(), "c");
        assert_eq!(archive.line(2).unwrap(), "abc\r");
        let restored = Archive::from_bytes(&archive.to_bytes()).unwrap();
        assert_eq!(restored.line(0).unwrap(), "a\nb");
        assert_eq!(restored.line(2).unwrap(), "abc\r");
        // Cap overshoot: the byte cap was checked before
        // adding a line, so a maximal archive exceeded
        // MAX_ARCHIVE_BYTES and its own decoder refused it.
        let line = "x".repeat(crate::scrollback_codec::MAX_LINE_BYTES);
        let lines: Vec<&str> = vec![line.as_str(); 4096];
        let archive = Archive::from_lines(&lines);
        let stats = archive.stats();
        assert!(
            stats.orig_bytes <= crate::scrollback_codec::MAX_ARCHIVE_BYTES,
            "orig {} over cap",
            stats.orig_bytes
        );
        assert!(Archive::from_bytes(&archive.to_bytes()).is_ok());
    }

    #[test]
    fn audit_batch2_hostile_inputs() {
        // terminfo tparm: i64::MIN / -1 panicked in debug
        // and release despite "no panics".
        assert!(crate::terminfo::expand(b"%p1%p2%/", &[i64::MIN, -1]).is_err());
        assert!(crate::terminfo::expand(b"%p1%p2%m", &[i64::MIN, -1]).is_err());
        // command analytics: duration sum overflowed.
        let block = |duration_ms| crate::command_analytics::BlockRecord {
            prompt_line: 0,
            command: Some("make".into()),
            output_lines: None,
            exit_code: Some(0),
            duration_ms: Some(duration_ms),
            finished: true,
        };
        let report = crate::command_analytics::analyse(&[block(u64::MAX), block(u64::MAX)]);
        assert_eq!(report.durations.unwrap().total_ms, u64::MAX);
        // snippets: tag cap checked only after processing
        // (and quadratically comparing) every tag.
        let mut tags: Vec<String> = (0..17).map(|i| format!("t{i}")).collect();
        tags.push("bad tag!".into());
        let tag_refs: Vec<&str> = tags.iter().map(|t| t.as_str()).collect();
        let err = crate::snippets::Snippet::new("x", "y")
            .unwrap()
            .with_tags(&tag_refs)
            .unwrap_err();
        assert!(err.contains("at most 16"), "{err}");
        // env cmd.exe serialisation: newline / %VAR% in a
        // value must not become a second command / expansion.
        let mut env = crate::env_model::EnvSet::default();
        env.set("K", "a\ncalc").unwrap();
        env.set("P", "%PATH%").unwrap();
        let out = env.to_shell(crate::drop_quote::ShellDialect::Cmd, false);
        assert!(!out.contains("\ncalc"), "{out:?}");
        assert!(!out.contains("%PATH%"), "{out:?}");
        // capabilities: TERM_PROGRAM must not overwrite TERM
        // in the child environment.
        let caps = crate::capabilities::from_env(&[
            ("TERM".into(), "xterm-256color".into()),
            ("TERM_PROGRAM".into(), "WezTerm".into()),
        ]);
        let child = caps.child_env();
        assert!(
            child.contains(&("TERM".into(), "xterm-256color".into())),
            "{child:?}"
        );
        assert!(
            child.contains(&("TERM_PROGRAM".into(), "WezTerm".into())),
            "{child:?}"
        );
        // kitty assembler: a non-continuation chunk (delete)
        // must not be swallowed as payload.
        let mut asm = crate::graphics::KittyAssembler::new();
        let head = crate::graphics::parse_kitty(b"Ga=T,s=2,v=1,i=5,m=1;AAAAAAAA").unwrap();
        assert!(asm.feed(head).unwrap().is_none());
        let delete = crate::graphics::parse_kitty(b"Ga=d,d=a,m=0").unwrap();
        assert!(asm.feed(delete).is_err());
        assert!(!asm.in_progress());
    }
}
