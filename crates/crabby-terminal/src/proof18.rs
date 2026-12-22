//! Proof/depth round 18: hostile/false-ready seams rounds
//! 2-17 left behind, starting from proof17's candidate list
//! (recording pending-tail/export honesty, prompt decode_ps1
//! bounds, paste rm/device-redirect, redact quoted values,
//! search spans_on_line, triggers cooldown ordering, cast
//! seek, graphics delete_frees, agent arg-aware exceptions,
//! profile_import early-stop, analytics truncation) plus a
//! fresh audit slice (a11y utterance/snapshot bounds,
//! persistence canonical spellings + save honesty, image
//! assembler forged headers, mux relayout/preset/split
//! honesty, link forged-plan/visible-host/NUL extension,
//! tmux extra fields + forged apply counting, remaining
//! content-bearing Debug surfaces).
//! Seeded tests first, verified failing on the proof-17 tree,
//! then fixed fail-closed. Chief-calls are listed in the
//! commit body. Secret-shaped fixtures are built at runtime
//! from parts, never committed as literals.

#[cfg(test)]
mod tests {
    const MARKER: &str = "PRIVATE-MARKER-7f3a";

    fn secret_value() -> String {
        ["hunter", "value", "9876"].concat()
    }

    #[test]
    fn proof18_a11y_speak_line_sanitises_and_bounds() {
        use crate::a11y_buffer::ReviewBuffer;
        let buf = ReviewBuffer::new(vec!["hello".to_string()], 0);
        // speak_line is pub and takes arbitrary program text:
        // it returned ESC/bidi overrides verbatim into the
        // speech pipeline, and counted the whole unbounded
        // input to decide truncation.
        let spoken = buf.speak_line("\u{1b}[31mred\u{202e}fdp.exe\u{200b}");
        assert!(!spoken.contains('\u{1b}'), "{spoken:?}");
        assert!(!spoken.contains('\u{202e}'), "{spoken:?}");
        assert!(!spoken.contains('\u{200b}'), "{spoken:?}");
        // A line of nothing but stripped characters past the
        // examined bound must not scan to the tail to find
        // speakable text.
        let hostile = format!("{}tail", "\u{200b}".repeat(100_000));
        assert_eq!(buf.speak_line(&hostile), "blank");
    }

    #[test]
    fn proof18_a11y_word_and_spell_truncation_signalled() {
        use crate::a11y_buffer::{ReviewBuffer, Unit};
        // One 4000-char word: read_unit(Word) spoke it whole
        // (past MAX_UTTERANCE_CHARS, no marker) and spell_word
        // silently stopped at 64 letters.
        let mut buf = ReviewBuffer::new(vec!["a".repeat(4000)], 0);
        buf.move_to_buffer_start();
        let word = buf.read_unit(Unit::Word);
        assert!(
            word.chars().count() <= 1100,
            "word utterance {} chars",
            word.chars().count()
        );
        assert!(word.contains("truncated"), "{word:.80}...");
        let spelled = buf.spell_word();
        assert!(spelled.contains("truncated"), "{spelled:.80}...");
    }

    #[test]
    fn proof18_a11y_sanitize_and_word_spans_examined_bounded() {
        use crate::a11y_buffer::{sanitize_line, word_spans};
        // sanitize_line recounted the output per char
        // (quadratic) and scanned an all-stripped line whole;
        // word_spans scanned a no-word line whole and then
        // recounted it. Both must stop at an examined bound:
        // content past it is not collected.
        let hostile = format!("{}kept", "\u{1}".repeat(100_000));
        assert_eq!(sanitize_line(&hostile), "");
        let hostile = format!("{}word", " ".repeat(100_000));
        assert!(word_spans(&hostile).is_empty());
        // Ordinary lines still work.
        assert_eq!(sanitize_line("a\tb"), "a b");
        assert_eq!(word_spans("ab cd"), vec![(0, 2), (3, 5)]);
    }

    #[test]
    fn proof18_a11y_snapshot_aggregate_cap() {
        use crate::a11y_buffer::ReviewBuffer;
        // 100k lines x 4096 chars retained ~400M chars: the
        // per-line and line-count caps multiplied. The
        // snapshot needs an aggregate retained-char cap, with
        // dropped_lines accounting for what was shed.
        let lines: Vec<String> = (0..3000).map(|_| "x".repeat(4096)).collect();
        let buf = ReviewBuffer::new(lines, 0);
        let retained = buf.line_count() * 4096;
        assert!(
            retained <= 4_200_000,
            "retained ~{retained} chars in {} lines",
            buf.line_count()
        );
        assert!(buf.dropped_lines() > 0, "shed lines must be counted");
        assert_eq!(buf.line_count() + buf.dropped_lines(), 3000);
    }

    #[test]
    fn proof18_a11y_first_id_overflow_truncates_snapshot() {
        use crate::a11y_buffer::ReviewBuffer;
        // first_id near u64::MAX: last_id saturated, so lines
        // past the id space were counted but unreachable.
        let buf = ReviewBuffer::new(
            vec!["a".to_string(), "b".to_string(), "c".to_string()],
            u64::MAX - 1,
        );
        assert_eq!(buf.line_count(), 2);
        assert_eq!(buf.dropped_lines(), 1);
        assert_eq!(buf.current_line(), Some("b"));
    }

    #[test]
    fn proof18_persistence_font_size_noncanonical_no_slot() {
        use crate::persistence::SessionState;
        // `13.50` is not the writer's spelling (format_points
        // emits `13.5`): it claimed the font-size singleton
        // slot and blocked the real record after it.
        let text = "crabby-terminal-session 1\nfont-size 13.50\nfont-size 16\n\
                    tab\tbash\t/tmp\t\n";
        let state = SessionState::parse(text).unwrap();
        assert_eq!(state.font_size, 16.0);
        let text = "crabby-terminal-session 1\nfont-size 13.00\nfont-size 16\n\
                    tab\tbash\t/tmp\t\n";
        let state = SessionState::parse(text).unwrap();
        assert_eq!(state.font_size, 16.0);
    }

    #[test]
    fn proof18_persistence_unknown_escape_and_hex_cwd_refused() {
        use crate::persistence::SessionState;
        // Unknown escapes were kept literal, so a crafted
        // `\q` title parsed to the same value as the writer's
        // `\\q` — two spellings, one value, and re-serialising
        // changed the file. Same for `\x41` (= 'A') in a cwd
        // and a raw ESC byte in a cwd field.
        let text = "crabby-terminal-session 1\ntab\tbash\t/tmp\tbad\\qtitle\n\
                    tab\tbash\t/tmp\tgood\n";
        let state = SessionState::parse(text).unwrap();
        assert_eq!(state.tabs.len(), 1);
        assert_eq!(state.tabs[0].title, "good");
        let text = "crabby-terminal-session 1\ntab\tbash\t/\\x41tmp\t\n\
                    tab\tbash\t/tmp\tgood\n";
        let state = SessionState::parse(text).unwrap();
        assert_eq!(state.tabs.len(), 1);
        assert_eq!(state.tabs[0].title, "good");
        let text = "crabby-terminal-session 1\ntab\tbash\t/tmp\u{1b}[31m\t\n\
                    tab\tbash\t/tmp\tgood\n";
        let state = SessionState::parse(text).unwrap();
        assert_eq!(state.tabs.len(), 1);
        assert_eq!(state.tabs[0].title, "good");
    }

    #[test]
    fn proof18_persistence_save_refuses_lossy_state() {
        use crate::panes::{PaneFocus, SplitLayout, SplitOrientation};
        use crate::persistence::{SessionState, SplitState, TabState};
        use crate::profiles::ProfileKind;
        let tab = |cwd: &str| TabState {
            profile: ProfileKind::Bash,
            cwd: std::path::PathBuf::from(cwd),
            title: String::new(),
            custom_title: false,
        };
        let path =
            std::env::temp_dir().join(format!("crabby-proof18-session-{}.txt", std::process::id()));
        std::fs::write(&path, "previous").unwrap();
        // Active index past the tab set silently clamped.
        let state = SessionState::new(vec![tab("/tmp")], 7);
        assert!(state.save_to(&path).is_err(), "active out of range");
        // Non-finite / out-of-range font silently reset/clamped.
        let mut state = SessionState::new(vec![tab("/tmp")], 0);
        state.font_size = f32::NAN;
        assert!(state.save_to(&path).is_err(), "NaN font");
        state.font_size = 100.0;
        assert!(state.save_to(&path).is_err(), "font past cap");
        // Over-cap cwd silently written empty (a different
        // directory on restore).
        let long = format!("/{}", "a".repeat(5000));
        let state = SessionState::new(vec![tab(&long)], 0);
        assert!(state.save_to(&path).is_err(), "cwd past cap");
        // Split ratio outside the layout domain silently
        // clamped/reset.
        let mut state = SessionState::new(vec![tab("/tmp")], 0);
        let mut layout = SplitLayout::new(SplitOrientation::SideBySide);
        layout.ratio = 0.99;
        layout.focus = PaneFocus::Primary;
        state.split = Some(SplitState {
            layout,
            secondary: tab("/tmp"),
        });
        assert!(state.save_to(&path).is_err(), "ratio past cap");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proof18_image_assembler_forged_header_refused() {
        use crate::image_plan::{Dimension, ITerm2Assembler, ITerm2Image};
        // begin() takes a pub-field struct: a forged header
        // with a traversal name, zero/huge dimensions and an
        // over-cap declared size finished Ok.
        let forged = ITerm2Image {
            name: Some("../../etc/evil".to_string()),
            declared_size: None,
            decoded_len: 0,
            width: Dimension::Percent(0),
            height: Dimension::Cells(u32::MAX),
            preserve_aspect: true,
            inline: true,
            multipart: true,
        };
        let mut asm = ITerm2Assembler::new();
        asm.begin(forged);
        let _ = asm.push_part("QUJD");
        assert!(asm.finish().is_err());
        // A header the parser could have emitted still works.
        let good = ITerm2Image {
            name: Some("pic.png".to_string()),
            declared_size: Some(3),
            decoded_len: 0,
            width: Dimension::Auto,
            height: Dimension::Auto,
            preserve_aspect: true,
            inline: true,
            multipart: true,
        };
        let mut asm = ITerm2Assembler::new();
        asm.begin(good);
        asm.push_part("QUJD").unwrap();
        assert_eq!(asm.finish().unwrap().decoded_len, 3);
    }

    #[test]
    fn proof18_image_sanitize_filename_reserved_and_bounded() {
        use crate::image_plan::sanitize_filename;
        // Windows device names and trailing-dot names are not
        // safe basenames: `CON.txt` opens the console,
        // `file.txt.` is `file.txt` to the opener.
        assert_eq!(sanitize_filename("CON.txt"), None);
        assert_eq!(sanitize_filename("nul"), None);
        assert_eq!(sanitize_filename("com1.png"), None);
        assert_eq!(sanitize_filename("file.txt.").as_deref(), Some("file.txt"));
        assert_eq!(sanitize_filename("file...").as_deref(), Some("file"));
        // Examined bound: a name hiding past a flood of
        // stripped characters is not scanned for.
        let hostile = format!("{}pic.png", "\u{1}".repeat(100_000));
        assert_eq!(sanitize_filename(&hostile), None);
        assert_eq!(sanitize_filename("pic.png").as_deref(), Some("pic.png"));
    }

    #[test]
    fn proof18_image_dimension_parse_canonical() {
        use crate::image_plan::Dimension;
        // Trim + case-insensitive + empty-as-Auto accepted
        // spellings the OSC 1337 grammar never emits; a
        // stricter reader downstream would refuse them.
        assert!(Dimension::parse(" auto ").is_err());
        assert!(Dimension::parse("AUTO").is_err());
        assert!(Dimension::parse("").is_err());
        assert!(Dimension::parse("40 ").is_err());
        assert_eq!(Dimension::parse("auto"), Ok(Dimension::Auto));
        assert_eq!(Dimension::parse("40"), Ok(Dimension::Cells(40)));
    }

    #[test]
    fn proof18_image_plan_zero_encoded_honest_wire() {
        use crate::image_plan::{plan_image, ImageProtocol, ImageRequest, ProtocolSupport};
        // Intrinsic geometry with zero encoded bytes planned
        // a displayable image with invented wire cost.
        let request = ImageRequest {
            intrinsic_w_px: 100,
            intrinsic_h_px: 100,
            encoded_bytes: 0,
            support: ProtocolSupport {
                kitty: true,
                iterm2: false,
                sixel: false,
            },
            ..ImageRequest::default()
        };
        let plan = plan_image(&request).unwrap();
        assert_eq!(plan.wire_bytes, 0);
        assert_eq!(plan.chunks, 0);
        assert!(
            plan.warnings.iter().any(|w| w.contains("encoded")),
            "{:?}",
            plan.warnings
        );
        // No protocol at all: alt-text plan stays available.
        let request = ImageRequest {
            support: ProtocolSupport::default(),
            ..request
        };
        let plan = plan_image(&request).unwrap();
        assert_eq!(plan.protocol, ImageProtocol::None);
        assert_eq!(plan.wire_bytes, 0);
    }

    #[test]
    fn proof18_mux_relayout_origin_bounded_and_atomic() {
        use crate::mux_layout::{parse_layout, relayout, Rect};
        let mut root = parse_layout("80x24,0,0{40x24,0,0,0,39x24,41,0,1}").unwrap();
        let before = root.clone();
        // Target origin past the parser's coordinate domain
        // produced a tree validate_tiling itself rejects,
        // reported Ok — and mutated the tree doing it.
        assert!(relayout(&mut root, Rect::new(80, 24, 60_000, 0)).is_err());
        assert_eq!(root, before);
        assert!(relayout(&mut root, Rect::new(80, 24, 0, 60_000)).is_err());
        assert_eq!(root, before);
    }

    #[test]
    fn proof18_mux_preset_area_and_main_bounded() {
        use crate::mux_layout::{preset_layout, Preset, Rect};
        // Area past the cell/coordinate domain planned Ok.
        assert!(preset_layout(
            Preset::EvenHorizontal,
            &[0, 1],
            Rect::new(60_000, 24, 0, 0),
            0
        )
        .is_err());
        assert!(preset_layout(
            Preset::EvenHorizontal,
            &[0, 1],
            Rect::new(80, 24, 60_000, 0),
            0
        )
        .is_err());
        // main_cells past the axis silently became "almost
        // everything" instead of the requested size.
        assert!(
            preset_layout(Preset::MainVertical, &[0, 1], Rect::new(80, 24, 0, 0), 500).is_err()
        );
        assert!(preset_layout(Preset::MainVertical, &[0, 1], Rect::new(80, 24, 0, 0), 79).is_err());
    }

    #[test]
    fn proof18_mux_split_min_pane_and_atomic() {
        use crate::mux_layout::{parse_layout, split_pane, Dir};
        // Splitting a 3-cell pane minted 1-cell panes (below
        // MIN_PANE_CELLS) as Ok.
        let mut root = parse_layout("3x24,0,0,0").unwrap();
        let before = root.clone();
        assert!(split_pane(&mut root, 0, Dir::Horizontal, 1, 50).is_err());
        assert_eq!(root, before, "failed split must not mutate");
        // A split that cannot fit borders at all likewise.
        let mut root = parse_layout("2x24,0,0,0").unwrap();
        let before = root.clone();
        assert!(split_pane(&mut root, 0, Dir::Horizontal, 1, 50).is_err());
        assert_eq!(root, before);
    }

    #[test]
    fn proof18_link_forged_plan_no_parsed_refused() {
        use crate::link_policy::{LinkPlan, ParsedUri, Verdict};
        // effective_verdict trusted a forged Open with no
        // parsed URI at all, and one whose parsed fields no
        // parser would emit (empty https host, port 0).
        let forged = LinkPlan {
            verdict: Verdict::Open,
            risks: Vec::new(),
            parsed: None,
            display_host: String::new(),
        };
        assert_eq!(forged.effective_verdict(), Verdict::Refuse);
        let forged = LinkPlan {
            verdict: Verdict::Open,
            risks: Vec::new(),
            parsed: Some(ParsedUri {
                scheme: "https".to_string(),
                host: String::new(),
                port: Some(0),
                has_credentials: false,
                path: "/".to_string(),
                has_query: false,
                has_fragment: false,
            }),
            display_host: String::new(),
        };
        assert_eq!(forged.effective_verdict(), Verdict::Refuse);
    }

    #[test]
    fn proof18_link_visible_unicode_host_mismatch() {
        use crate::link_policy::{plan_link_open, Risk, Verdict};
        // Visible text naming a Unicode host was not
        // recognised as a host at all (bare-host form is
        // ASCII-only), so the OSC 8 lie went unflagged.
        let plan = plan_link_open("https://evil.example/", "b\u{430}nk.example");
        assert!(
            plan.risks.contains(&Risk::VisibleTextHostMismatch),
            "{plan:?}"
        );
        assert_ne!(plan.verdict, Verdict::Open);
        // Double trailing dot hid the visible host too.
        let plan = plan_link_open("https://evil.example/", "bank.example..");
        assert!(
            plan.risks.contains(&Risk::VisibleTextHostMismatch),
            "{plan:?}"
        );
    }

    #[test]
    fn proof18_link_file_nul_extension_and_token_fragment() {
        use crate::link_policy::{plan_link_open, Risk, Verdict};
        // %00 in the path: C-string openers truncate there,
        // so `setup.exe%00.txt` opens the .exe.
        let plan = plan_link_open("file:///tmp/setup.exe%00.txt", "");
        assert!(
            plan.risks.contains(&Risk::FileExecutableOrNetwork),
            "{plan:?}"
        );
        assert_ne!(plan.verdict, Verdict::Open);
        // Encoded parameter separator hid a token parameter.
        let uri = format!("https://example.com/cb#access_token%3d{}", secret_value());
        let plan = plan_link_open(&uri, "");
        assert!(plan.risks.contains(&Risk::TokenLikeParameter), "{plan:?}");
    }

    #[test]
    fn proof18_tmux_extra_fields_refused() {
        use crate::tmux_control::parse_line;
        // Trailing junk on fixed-arity notifications was
        // silently ignored — a second spelling of the same
        // state change a stricter reader refuses.
        for line in [
            "%window-add @1 junk",
            "%window-close @1 junk",
            "%sessions-changed junk",
            "%pause %1 junk",
            "%continue %1 junk",
            "%pane-mode-changed %1 junk",
            "%client-detached client1 junk",
            "%subscription-changed name junk",
            "%window-renamed @1",
            "%session-renamed",
            "%message",
            "%layout-change @1 80x24,0,0,0 extra-field-is-fine",
        ] {
            // layout-change legitimately carries flags after
            // the layout; it is the control case.
            if line.starts_with("%layout-change") {
                assert!(parse_line(line).is_ok(), "{line}");
            } else {
                assert!(parse_line(line).is_err(), "{line} must refuse");
            }
        }
        // Layout field past the retained cap was truncated
        // into a different layout string, reported Ok.
        let line = format!("%layout-change @1 {}", "8".repeat(5000));
        assert!(parse_line(&line).is_err());
    }

    #[test]
    fn proof18_tmux_forged_apply_not_counted() {
        use crate::tmux_control::{ControlState, Id, Notification};
        let mut state = ControlState::new();
        // Wrong-kind forged output counted as output events
        // and bytes on top of the violation.
        state.apply(Notification::Output {
            pane: Id::Window(3),
            data: vec![b'x'; 100],
            truncated: false,
        });
        assert_eq!(state.output_events, 0);
        assert_eq!(state.output_bytes, 0);
        assert_eq!(state.violations, 1);
        // Wrong-kind renamed/layout/session notifications
        // fell into the ignore arm with no violation.
        state.apply(Notification::WindowRenamed {
            window: Id::Pane(3),
            name: "x".to_string(),
        });
        state.apply(Notification::LayoutChange {
            window: Id::Pane(3),
            layout: "80x24,0,0,0".to_string(),
        });
        state.apply(Notification::ClientSessionChanged {
            client: "c".to_string(),
            session: Id::Pane(3),
            name: "x".to_string(),
        });
        assert_eq!(state.violations, 4);
    }

    #[test]
    fn proof18_tmux_quote_and_plan_canonical() {
        use crate::tmux_control::{plan_command, quote_arg, Id, PlannedCommand};
        // `$VAR` / `%pane` / `#{...}`-shaped args went out
        // unquoted: tmux expands formats and ids in command
        // position, so quoting must not call them bare-safe.
        for arg in ["$HOME", "%3", "@2", "#{pane_id}", "a=b", "a:b"] {
            let quoted = quote_arg(arg).unwrap();
            assert!(quoted.starts_with('\''), "{arg} quoted as {quoted}");
        }
        // Non-canonical sizes were accepted and re-rendered.
        assert!(
            plan_command(PlannedCommand::ResizePane, Some(Id::Pane(1)), &["+5", "10"]).is_err()
        );
        assert!(
            plan_command(PlannedCommand::ResizePane, Some(Id::Pane(1)), &["05", "10"]).is_err()
        );
        assert!(plan_command(PlannedCommand::RefreshClient, None, &["080", "24"]).is_err());
        // Command names are exact, not trimmed.
        assert!(PlannedCommand::parse(" send-keys ").is_none());
    }

    #[test]
    fn proof18_debug_no_content_a11y_agent_announce_image() {
        use crate::a11y_buffer::{MoveOutcome, ReviewBuffer, ReviewPos};
        use crate::agent::{AuditEntry, SearchHit};
        use crate::announce::{AnnounceCategory, Announcement, Announcer, Politeness};
        use crate::image_plan::{Dimension, ITerm2Assembler, ITerm2Image};
        let buf = ReviewBuffer::new(vec![MARKER.to_string()], 0);
        assert!(!format!("{buf:?}").contains(MARKER));
        let outcome = MoveOutcome {
            pos: ReviewPos { line: 0, col: 0 },
            moved: true,
            utterance: MARKER.to_string(),
        };
        assert!(!format!("{outcome:?}").contains(MARKER));
        let entry = AuditEntry {
            at_unix: 0,
            action: MARKER.to_string(),
            detail: MARKER.to_string(),
            ok: true,
            undo_note: MARKER.to_string(),
        };
        assert!(!format!("{entry:?}").contains(MARKER));
        let hit = SearchHit {
            line: 0,
            col: 0,
            len: 1,
            text: MARKER.to_string(),
        };
        assert!(!format!("{hit:?}").contains(MARKER));
        let announcement = Announcement {
            text: MARKER.to_string(),
            politeness: Politeness::Polite,
            category: AnnounceCategory::General,
            created_ms: 0,
            repeat_count: 1,
        };
        assert!(!format!("{announcement:?}").contains(MARKER));
        let mut announcer = Announcer::new();
        announcer.announce(MARKER, Politeness::Polite, AnnounceCategory::General, 0);
        assert!(!format!("{announcer:?}").contains(MARKER));
        let image = ITerm2Image {
            name: Some(MARKER.to_string()),
            declared_size: None,
            decoded_len: 0,
            width: Dimension::Auto,
            height: Dimension::Auto,
            preserve_aspect: true,
            inline: true,
            multipart: true,
        };
        assert!(!format!("{image:?}").contains(MARKER));
        let mut asm = ITerm2Assembler::new();
        asm.begin(image);
        assert!(!format!("{asm:?}").contains(MARKER));
    }

    #[test]
    fn proof18_agent_escape_args_and_missing_classes() {
        use crate::agent::{AgentApi, AgentPermissions};
        let perms = AgentPermissions {
            can_read: true,
            can_read_output: false,
            can_control: false,
            can_execute: true,
            require_confirmation: true,
        };
        // echo -e / printf format escapes reintroduce the OSC
        // 52 clipboard write the control-arg refusal kept out:
        // the arg itself contains no control character.
        for (program, args) in [
            ("echo", vec!["-e", "\\033]52;c;AAAA\\a"]),
            ("echo", vec!["-ne", "\\x1b]52;c;AAAA\\a"]),
            ("printf", vec!["\\033]52;c;AAAA\\a"]),
            ("printf", vec!["%b", "\\033]52;c;AAAA\\a"]),
        ] {
            let mut api = AgentApi::empty(perms);
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            let err = api
                .run_argv(program, &args, None, true, 0)
                .expect_err("escape-emitting argv must be refused");
            assert!(err.contains("refusing"), "{program} {args:?}: {err}");
        }
        // g-prefixed coreutils spellings of refused tools,
        // clipboard readers, credential-store CLIs, m4 syscmd.
        for program in [
            "/nonexistent/grm",
            "/nonexistent/gcp",
            "/nonexistent/gmv",
            "/nonexistent/pbpaste",
            "/nonexistent/xclip",
            "/nonexistent/xsel",
            "/nonexistent/wl-paste",
            "/nonexistent/security",
            "/nonexistent/secret-tool",
            "/nonexistent/gh",
            "/nonexistent/m4",
        ] {
            let mut api = AgentApi::empty(perms);
            let err = api
                .run_argv(program, &[], None, true, 0)
                .expect_err("hostile program must be refused");
            assert!(err.contains("refusing"), "{program}: {err}");
        }
    }

    #[test]
    fn proof18_graphics_delete_placement_vs_free() {
        use crate::graphics::{parse_kitty, ImageStore};
        let mut store = ImageStore::new(1024 * 1024);
        store.insert(Some(3), 1, 1, 1, 1, 0, "kitty").unwrap();
        // Lowercase d=i deletes placements only; the store
        // holds image data and must not free it. d=z without
        // a z= operand defaulted to z=0 and deleted.
        let cmd = parse_kitty(b"Ga=d,d=i,i=3").unwrap();
        assert_eq!(store.delete(&cmd), 0);
        assert_eq!(store.len(), 1);
        let cmd = parse_kitty(b"Ga=d,d=a").unwrap();
        assert_eq!(store.delete(&cmd), 0);
        assert_eq!(store.len(), 1);
        assert!(parse_kitty(b"Ga=d,d=z").is_err());
        // Uppercase frees.
        let cmd = parse_kitty(b"Ga=d,d=I,i=3").unwrap();
        assert_eq!(store.delete(&cmd), 1);
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn proof18_triggers_anchor_at_truncation_and_empty_alt() {
        use crate::triggers::{TriggerAction, TriggerRule, TriggerSet};
        // match_line truncates then searches: `x$` fired on
        // the fake line end at the truncation boundary.
        let rule = TriggerRule::new("t", "x$", false, vec![TriggerAction::Bell]).unwrap();
        let mut set = TriggerSet::new();
        set.add(rule).unwrap();
        let line = format!("{}xy", " ".repeat(4095));
        let report = set.examine(&[(0, line.as_str())], 0);
        assert!(report.firings.is_empty(), "{:?}", report.firings.len());
        // An empty-matching alternative hid the real match:
        // the regex returns the empty match and match_line
        // discarded it without searching on.
        // Either refused as empty-capable or it matches.
        if let Ok(rule) = TriggerRule::new("t", "\\b|error", false, vec![TriggerAction::Bell]) {
            let cells: Vec<char> = "error".chars().collect();
            assert_eq!(rule.match_line(&cells), Some((0, 5)));
        }
    }

    #[test]
    fn proof18_triggers_text_roundtrip_honest() {
        use crate::triggers::{TriggerAction, TriggerRule, TriggerSet};
        // `#`-leading name serialised into a comment line;
        // edge-whitespace pattern trimmed on reload. Both
        // lossy round-trips reported success.
        for (name, pattern) in [("#demo", "error"), ("demo", " error "), (" demo", "error")] {
            match TriggerRule::new(name, pattern, false, vec![TriggerAction::Bell]) {
                Err(_) => {}
                Ok(rule) => {
                    let mut set = TriggerSet::new();
                    set.add(rule).unwrap();
                    let (back, errors) = TriggerSet::from_text(&set.to_text());
                    assert!(errors.is_empty(), "{name:?}/{pattern:?}: {errors:?}");
                    assert_eq!(back.rules(), set.rules(), "{name:?}/{pattern:?}");
                }
            }
        }
    }

    #[test]
    fn proof18_ime_candidates_need_composition() {
        use crate::ime_plan::{ImeSession, LabelStyle};
        // Candidates accepted with no composition committed
        // into the next one: plan_commit preferred the stale
        // candidate over the actual preedit.
        let mut session = ImeSession::new();
        assert!(session
            .update_candidates(vec!["X".to_string()], 0, 9, LabelStyle::Digits)
            .is_err());
        session.update_preedit("abc", 3, Vec::new()).unwrap();
        assert_eq!(session.plan_commit().unwrap().send, "abc");
        // A fresh preedit also invalidates candidates from a
        // previous composition.
        session
            .update_candidates(vec!["X".to_string()], 0, 9, LabelStyle::Digits)
            .unwrap();
        session.update_preedit("def", 3, Vec::new()).unwrap();
        assert_eq!(session.plan_commit().unwrap().send, "def");
    }

    #[test]
    fn proof18_cast_scale_accumulates_remainders() {
        use crate::cast_playback::{PlaybackPlan, PlaybackPolicy};
        use crate::recording::{CastEvent, EventKind};
        // Per-delta integer division: 10s of 1ms events at
        // 2x collapsed to a 0ms playback.
        let events: Vec<CastEvent> = (0..=10_000u64)
            .map(|t| CastEvent {
                time_ms: t,
                kind: EventKind::Output,
                data: "x".to_string(),
            })
            .collect();
        let plan = PlaybackPlan::build(
            &events,
            PlaybackPolicy {
                speed_x100: 200,
                idle_cap_ms: 0,
                ..PlaybackPolicy::default()
            },
        );
        assert!(
            plan.playback_duration_ms > 4_900,
            "duration {}",
            plan.playback_duration_ms
        );
    }

    #[test]
    fn proof18_selection_block_skip_charged() {
        use crate::selection::{CellPos, PaneId, Selection};
        // Block extract charged min(first_col, cap)+take but
        // iterated skip(first_col): the examined budget was
        // undercounted ~6x and truncation went unsignalled.
        let lines: Vec<String> = (0..200).map(|_| "x".repeat(100_001)).collect();
        let mut sel = Selection::start_block(PaneId::Primary, CellPos::new(0, 100_000));
        sel.head = CellPos::new(199, 100_000);
        sel.dragging = false;
        let (_text, truncated) = sel.extract_capped(&lines);
        assert!(truncated);
    }

    #[test]
    fn proof18_search_regex_exact_cap_not_truncated() {
        use crate::search::{find_matches_reported, SearchOptions};
        // Exactly cap-many regex matches reported truncated
        // even though the search was complete (plain find
        // already guards this).
        let lines = vec!["a".repeat(100_000)];
        let report = find_matches_reported(
            &lines,
            "a",
            SearchOptions {
                regex: true,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert_eq!(report.matches.len(), 100_000);
        assert!(!report.truncated, "{report:?}");
    }

    #[test]
    fn proof18_macro_parser_warnings_validate_clean() {
        use crate::macro_plan::{parse_definition, validate_set};
        // Alternating warnings deduped only consecutively:
        // the parser produced a plan validate_set rejects.
        let def = format!("demo: {}", "text \";\"; key Ctrl+C; ".repeat(5));
        let plan = parse_definition(def.trim_end_matches("; ")).unwrap();
        assert!(plan.warnings.len() <= 8, "{} warnings", plan.warnings.len());
        assert!(validate_set(&[plan], &[]).is_empty());
    }

    #[test]
    fn proof18_recording_export_and_resize_honest() {
        use crate::recording::{CastHeader, InputPolicy, Recorder};
        let mut rec = Recorder::new(CastHeader::new(80, 24), InputPolicy::Omit, 0);
        // Resize geometry silently clamped into a different
        // size than requested.
        assert!(!rec.record_resize(0, 0, 24));
        assert!(!rec.record_resize(0, 5000, 24));
        assert!(rec.events().is_empty());
        // Empty-after-sanitise marker recorded as an event.
        assert!(!rec.record_marker(0, "\u{1b}\u{202e}"));
        assert!(rec.events().is_empty());
        // Export dropped the held unterminated tail and any
        // truncation state without a trace.
        assert!(rec.record_output(0, "hello \u{1b}]52;c;AAAA"));
        let exported = rec.export_asciicast();
        assert!(exported.contains("hello"), "{exported}");
        assert!(
            exported.contains("truncated") || exported.contains("pending"),
            "export must signal the held tail: {exported}"
        );
    }

    #[test]
    fn proof18_recording_compress_idle_monotonic() {
        use crate::recording::{compress_idle, CastEvent, EventKind};
        // Non-monotonic forged times produced a timeline
        // that ran backwards.
        let events = vec![
            CastEvent {
                time_ms: 10_000,
                kind: EventKind::Output,
                data: "a".to_string(),
            },
            CastEvent {
                time_ms: 0,
                kind: EventKind::Output,
                data: "b".to_string(),
            },
            CastEvent {
                time_ms: 20_000,
                kind: EventKind::Output,
                data: "c".to_string(),
            },
        ];
        let out = compress_idle(&events, 100);
        assert!(
            out.windows(2).all(|w| w[0].time_ms <= w[1].time_ms),
            "{:?}",
            out.iter().map(|e| e.time_ms).collect::<Vec<_>>()
        );
    }

    #[test]
    fn proof18_prompt_decode_ps1_bounded() {
        use crate::prompt_theme::{decode_ps1, PromptContext, RenderOptions};
        let ctx = PromptContext::default();
        let options = RenderOptions::default();
        // Unbounded PS1, output and per-escape notes; a note
        // echoed the unknown escape char (here ESC) raw.
        let ps1 = "\\q".repeat(50_000);
        let (out, notes) = decode_ps1(&ps1, &ctx, &options);
        assert!(
            out.chars().count() <= 8192,
            "out {} chars",
            out.chars().count()
        );
        assert!(notes.len() <= 17, "{} notes", notes.len());
        let (_out, notes) = decode_ps1("\\\u{1b}", &ctx, &options);
        assert!(notes.iter().all(|n| !n.contains('\u{1b}')), "{notes:?}");
    }

    #[test]
    fn proof18_paste_rm_long_flags_and_device_redirect() {
        use crate::paste_guard::{analyze_paste, FindingKind};
        let kinds = |s: &str| {
            analyze_paste(s, false)
                .findings
                .iter()
                .map(|f| f.kind)
                .collect::<Vec<_>>()
        };
        // One long flag counted as both recursive and force:
        // `rm --force file` / `rm --recursive dir` read as
        // recursive-force deletes.
        assert!(!kinds("rm --force file.txt\n").contains(&FindingKind::RecursiveDelete));
        assert!(!kinds("rm --recursive emptydir\n").contains(&FindingKind::RecursiveDelete));
        assert!(kinds("rm --recursive --force build\n").contains(&FindingKind::RecursiveDelete));
        // Device redirects without a space, and device
        // families past sd/nvme/disk, were missed.
        for s in [
            "echo x >/dev/sda\n",
            "echo x 2>/dev/vda\n",
            "cat img > /dev/mmcblk0\n",
            "cat img >/dev/loop0\n",
            "dd if=x.iso of=/dev/xvda\n",
        ] {
            assert!(
                kinds(s).contains(&FindingKind::DeviceWrite),
                "{s:?}: {:?}",
                kinds(s)
            );
        }
    }
}
