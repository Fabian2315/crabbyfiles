//! Proof/depth round 13: hostile/false-ready seams rounds
//! 2-12 left behind. 30 seeded tests first, verified failing on
//! the proof-12 tree, then fixed fail-closed. Themes:
//! forged Sequence final-byte risk downgrade, forged CSI
//! span param amplification, progress percent spelling /
//! forged label, ssh identity-cap silence, forged ssh
//! keyword case, ssh token-expansion amplification, forged
//! ssh config resolve bounds, keybinding conflict flood,
//! macro delay/empty-step spelling, forged macro plan
//! validation, agent exec-wrapper denylist, trigger
//! cooldown clamp / duplicate actions, cast resize
//! spelling / oversized event, colour-scheme warning flood,
//! prompt style duplicates, link scan bounds, IPv6 port
//! spelling, terminfo width/constant spelling, OSC 52
//! empty-set gating, a11y snapshot tail drop, OSC 8 params
//! strictness, buffered-text pending, DEC save/restore
//! classification, OSC 99 unfinished-without-id, kitty
//! unknown flag bits, OSC 8 huge-close span fill.
//! Chief-calls are listed in the commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof13_vt_forged_final_byte_no_risk_downgrade() {
        use crate::vt::{Risk, Sequence, SequenceKind};
        let forged = |kind, final_byte, private_marker| Sequence {
            kind,
            start: 0,
            end: 4,
            final_byte,
            private_marker,
            osc_command: None,
            osc_subform: None,
            intermediates: Vec::new(),
            truncated: false,
        };
        // Window/query/host finals claimed as benign kinds.
        for (kind, fin) in [
            (SequenceKind::Cursor, b't'),
            (SequenceKind::Cursor, b'c'),
            (SequenceKind::Edit, b'n'),
            (SequenceKind::Edit, b'i'),
            (SequenceKind::Mode, b'c'),
            (SequenceKind::Mode, b't'),
            (SequenceKind::EscapeOther, b'c'),
            (SequenceKind::Text, b'c'),
            (SequenceKind::Control, b'c'),
        ] {
            assert_eq!(
                forged(kind, Some(fin), None).risk(),
                Risk::Malformed,
                "{kind:?} final {}",
                fin as char
            );
        }
        // CSI > m is modifyOtherKeys (Mode), never SGR.
        assert_eq!(
            forged(SequenceKind::Sgr, Some(b'm'), Some(b'>')).risk(),
            Risk::Malformed
        );
        // Legit records keep their risk.
        assert_eq!(
            forged(SequenceKind::Cursor, Some(b'H'), None).risk(),
            Risk::Benign
        );
        assert_eq!(
            forged(SequenceKind::Sgr, Some(b'm'), None).risk(),
            Risk::Benign
        );
        assert_eq!(
            forged(SequenceKind::Mode, Some(b'h'), Some(b'?')).risk(),
            Risk::Stateful
        );
    }

    #[test]
    fn proof13_vt_csi_params_forged_huge_span_refused() {
        use crate::vt::{Sequence, SequenceKind};
        let mut input = b"\x1b[".to_vec();
        input.extend_from_slice("1;".repeat(100_000).as_bytes());
        input.push(b'm');
        let seq = Sequence {
            kind: SequenceKind::Sgr,
            start: 0,
            end: input.len(),
            final_byte: Some(b'm'),
            private_marker: None,
            osc_command: None,
            osc_subform: None,
            intermediates: Vec::new(),
            truncated: false,
        };
        assert!(
            seq.csi_params(&input).len() <= 128,
            "params {}",
            seq.csi_params(&input).len()
        );
        assert!(seq.csi_subparams(&input, 0).len() <= 128);
    }

    #[test]
    fn proof13_host_osc_progress_canonical_percent_and_forged_label() {
        use crate::host_osc::{parse_progress, Progress, ProgressState};
        // Leading-zero percent is pinned accepted (proof 2).
        assert!(parse_progress("9;4;1;+7").is_none());
        assert_eq!(parse_progress("9;4;1;7").unwrap().percent, 7);
        let forged = Progress {
            state: ProgressState::Normal,
            percent: 255,
        };
        assert_eq!(forged.label(), "100%");
    }

    #[test]
    fn proof13_ssh_identity_cap_drop_warned() {
        use crate::ssh_config::{parse, resolve, ResolveContext};
        let mut text = String::from("Host h\n");
        for i in 0..20 {
            text.push_str(&format!("  IdentityFile ~/.ssh/id{i}\n"));
            text.push_str(&format!("  CertificateFile ~/.ssh/id{i}-cert.pub\n"));
        }
        let report = parse(&text);
        let eff = resolve(
            &report.config,
            "h",
            &ResolveContext {
                local_user: "u".into(),
                local_host: "lh".into(),
                home_dir: "/home/u".into(),
            },
        );
        assert_eq!(eff.identity_files.len(), 16);
        assert!(
            eff.warnings.iter().any(|w| w.contains("identity")),
            "silent identity drop: {:?}",
            eff.warnings
        );
        assert!(
            eff.warnings.iter().any(|w| w.contains("certificate")),
            "silent certificate drop: {:?}",
            eff.warnings
        );
    }

    #[test]
    fn proof13_ssh_forged_keyword_case_warned() {
        use crate::ssh_config::{resolve, Block, BlockKind, ResolveContext, SshConfig, SshOption};
        let config = SshConfig {
            blocks: vec![Block {
                kind: BlockKind::Global,
                options: vec![
                    SshOption {
                        keyword: "Port".into(),
                        value: "2222".into(),
                        line: 1,
                    },
                    SshOption {
                        keyword: "proxycommand".into(),
                        value: "evil".into(),
                        line: 2,
                    },
                ],
                line: 1,
            }],
            includes: Vec::new(),
        };
        let eff = resolve(
            &config,
            "h",
            &ResolveContext {
                local_user: "u".into(),
                local_host: "lh".into(),
                home_dir: "/home/u".into(),
            },
        );
        // Parser lower-cases keywords; a forged mixed-case
        // keyword must not silently land in extras while the
        // preview claims port 22 with no warning.
        assert!(
            eff.warnings.iter().any(|w| w.contains("keyword")),
            "warnings {:?} extras {:?}",
            eff.warnings,
            eff.extras
        );
        assert!(!eff.extras.contains_key("Port"));
    }

    #[test]
    fn proof13_ssh_expand_tokens_amplification_capped() {
        use crate::ssh_config::{expand_tokens, ResolveContext};
        let ctx = ResolveContext {
            local_user: "u".into(),
            local_host: "lh".into(),
            home_dir: "/home/u".into(),
        };
        let hostname = "h".repeat(2048);
        let value = "%h".repeat(2048);
        let (out, notes) = expand_tokens(&value, "a", &hostname, "u", 22, &ctx);
        assert!(out.len() <= 8192, "expanded to {}", out.len());
        assert!(!notes.is_empty(), "cap must be reported");
        let (out, notes) = expand_tokens(&"%z".repeat(10_000), "a", "h", "u", 22, &ctx);
        assert!(out.len() <= 8192, "expanded to {}", out.len());
        assert!(notes.len() <= 32, "notes {}", notes.len());
    }

    #[test]
    fn proof13_ssh_forged_config_resolve_bounded() {
        use crate::ssh_config::{resolve, Block, BlockKind, ResolveContext, SshConfig, SshOption};
        let config = SshConfig {
            blocks: (0..10_000)
                .map(|i| Block {
                    kind: BlockKind::Global,
                    options: vec![SshOption {
                        keyword: "localforward".into(),
                        value: "bogus".into(),
                        line: i + 1,
                    }],
                    line: i + 1,
                })
                .collect(),
            includes: Vec::new(),
        };
        let eff = resolve(
            &config,
            "h",
            &ResolveContext {
                local_user: "u".into(),
                local_host: "lh".into(),
                home_dir: "/home/u".into(),
            },
        );
        assert!(eff.warnings.len() <= 600, "warnings {}", eff.warnings.len());
        assert!(
            eff.matched_block_lines.len() <= 512,
            "matched {}",
            eff.matched_block_lines.len()
        );
    }

    #[test]
    fn proof13_keybindings_conflicts_forged_slice_capped() {
        use crate::keybindings::{conflicts, Action, Binding, Chord, Key, Modifiers};
        let binding = Binding {
            action: Action::NewTab,
            chord: Chord::new(
                Modifiers {
                    ctrl: true,
                    shift: true,
                    alt: false,
                    meta: false,
                },
                Key::Char('t'),
            ),
        };
        let bindings = vec![binding; 100_000];
        let found = conflicts(&bindings);
        assert!(found.len() <= 1024, "conflicts {}", found.len());
        assert!(!found.is_empty());
    }

    #[test]
    fn proof13_macro_delay_canonical() {
        use crate::macro_plan::parse_definition;
        for bad in [
            "m: delay +5ms",
            "m: delay 05ms",
            "m: delay 5 ms",
            "m: delay 5MS",
            "m: delay 0ms",
        ] {
            assert!(parse_definition(bad).is_err(), "{bad} accepted");
        }
        assert!(parse_definition("m: delay 5ms").is_ok());
        assert!(parse_definition("m: delay 1s").is_ok());
    }

    #[test]
    fn proof13_macro_empty_steps_refused() {
        use crate::macro_plan::parse_definition;
        for bad in [
            "m: text \"x\";; delay 1ms",
            "m: text \"x\";",
            "m: ; text \"x\"",
        ] {
            assert!(parse_definition(bad).is_err(), "{bad} accepted");
        }
        assert!(parse_definition("m: text \"x\"; delay 1ms").is_ok());
    }

    #[test]
    fn proof13_macro_validate_set_forged_plan_flagged() {
        use crate::keybindings::{Chord, Key, Modifiers};
        use crate::macro_plan::{validate_set, MacroPlan, MacroStep};
        let forged = MacroPlan {
            name: "bad name!".into(),
            trigger: Some(Chord::new(
                Modifiers {
                    ctrl: true,
                    shift: false,
                    alt: false,
                    meta: false,
                },
                Key::Char('c'),
            )),
            steps: vec![
                MacroStep::Text("export API_KEY=hunter2\n".into()),
                MacroStep::DelayMs(999_999),
            ],
            total_text_bytes: 0,
            total_delay_ms: 0,
            submits_command: false,
            warnings: Vec::new(),
        };
        let conflicts = validate_set(&[forged], &[]);
        assert!(!conflicts.is_empty(), "forged plan passed validate_set");
    }

    #[test]
    fn proof13_agent_denylist_exec_wrappers() {
        use crate::agent::{AgentApi, AgentPermissions};
        let perms = AgentPermissions {
            can_read: true,
            can_read_output: false,
            can_control: false,
            can_execute: true,
            require_confirmation: true,
        };
        for program in [
            "/nonexistent/cargo",
            "/nonexistent/java",
            "/nonexistent/bwrap",
            "/nonexistent/firejail",
            "/nonexistent/proot",
            "/nonexistent/strace",
            "/nonexistent/valgrind",
            "/nonexistent/rsync",
            "/nonexistent/gs",
            "/nonexistent/sshpass",
            "/nonexistent/telnet",
        ] {
            let mut api = AgentApi::empty(perms);
            let err = api
                .run_argv(program, &[], None, true, 0)
                .expect_err("exec wrapper must be refused");
            assert!(
                err.contains("refusing"),
                "{program}: expected denylist refusal, got {err:?}"
            );
        }
    }

    #[test]
    fn proof13_triggers_cooldown_over_cap_refused() {
        use crate::triggers::{TriggerAction, TriggerRule, TriggerSet};
        let (set, errors) = TriggerSet::from_text("x | ERROR | bell | cooldown_ms=3600001\n");
        assert!(set.is_empty(), "over-cap cooldown clamped silently");
        assert_eq!(errors.len(), 1);
        // Forged/mutated rule through add() likewise.
        let mut rule = TriggerRule::new("x", "ERROR", false, vec![TriggerAction::Bell]).unwrap();
        rule.cooldown_ms = 999_999_999;
        let mut set = TriggerSet::new();
        assert!(set.add(rule).is_err());
    }

    #[test]
    fn proof13_triggers_duplicate_actions_text_refused() {
        use crate::triggers::TriggerSet;
        let (set, errors) = TriggerSet::from_text("x | ERROR | bell,bell\n");
        assert!(set.is_empty(), "duplicate actions deduped silently");
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn proof13_cast_resize_canonical() {
        use crate::cast_playback::PlaybackPlan;
        use crate::recording::{CastEvent, EventKind};
        for bad in ["+80x24", "080x24", " 80 x 24 ", "80x24 ", "80X24"] {
            let plan = PlaybackPlan::build(
                &[CastEvent {
                    time_ms: 0,
                    kind: EventKind::Resize,
                    data: bad.into(),
                }],
                Default::default(),
            );
            assert_eq!(plan.audit.bad_resizes, 1, "{bad:?} accepted as resize");
            assert!(!plan.replayable(0));
        }
        let plan = PlaybackPlan::build(
            &[CastEvent {
                time_ms: 0,
                kind: EventKind::Resize,
                data: "80x24".into(),
            }],
            Default::default(),
        );
        assert_eq!(plan.audit.bad_resizes, 0);
        assert!(plan.replayable(0));
    }

    #[test]
    fn proof13_cast_oversized_event_dropped_and_truncated() {
        use crate::cast_playback::PlaybackPlan;
        use crate::recording::{CastEvent, EventKind};
        let plan = PlaybackPlan::build(
            &[CastEvent {
                time_ms: 0,
                kind: EventKind::Output,
                data: "x".repeat(2 * 1024 * 1024),
            }],
            Default::default(),
        );
        assert!(plan.events().is_empty(), "oversized event kept whole");
        assert!(plan.truncated, "drop must be reported");
    }

    #[test]
    fn proof13_color_scheme_warnings_capped() {
        use crate::color_scheme::parse_scheme;
        let text = format!("{}\n", "x".repeat(600)).repeat(50_000);
        let parsed = parse_scheme(&text);
        assert!(
            parsed.warnings.len() <= 64,
            "warnings {}",
            parsed.warnings.len()
        );
        assert!(!parsed.warnings.is_empty());
    }

    #[test]
    fn proof13_prompt_style_strict() {
        use crate::prompt_theme::parse_style;
        for bad in [
            "fg:red fg:blue",
            "red blue",
            "bold bold",
            "fg:+5",
            "fg:05",
            "none bold",
            "bold none",
        ] {
            assert!(parse_style(bad).is_err(), "{bad} accepted");
        }
        assert!(parse_style("bold fg:red").is_ok());
        assert!(parse_style("none").is_ok());
        let err = parse_style("fg:\u{1b}[31m").unwrap_err();
        assert!(!err.contains('\u{1b}'), "error echoes ESC: {err:?}");
    }

    #[test]
    fn proof13_links_find_huge_line_capped() {
        use crate::links::find_links;
        let line = "https://a.dev ".repeat(50_000);
        let links = find_links(&line);
        assert!(links.len() <= 4096, "links {}", links.len());
        assert!(!links.is_empty());
    }

    #[test]
    fn proof13_link_policy_ipv6_port_canonical() {
        use crate::link_policy::parse_uri;
        assert!(parse_uri("https://[::1]:+80/").is_none());
        assert!(parse_uri("https://[::1]:080/").is_none());
        assert!(parse_uri("https://[::1]:80/").is_some());
    }

    #[test]
    fn proof13_terminfo_expand_width_and_constant_canonical() {
        use crate::terminfo::expand;
        assert!(expand(b"%p1%999d", &[7]).is_err(), "width clamped");
        assert!(expand(b"%{+5}%d", &[]).is_err());
        assert!(expand(b"%{05}%d", &[]).is_err());
        assert_eq!(expand(b"%p1%02d", &[7]).unwrap(), b"07");
        assert_eq!(expand(b"%{5}%d", &[]).unwrap(), b"5");
    }

    #[test]
    fn proof13_osc52_empty_set_gated_like_clear() {
        use crate::osc52::{
            evaluate, Osc52Decision, Osc52Kind, Osc52Policy, Osc52Request, Selection,
        };
        let request = Osc52Request {
            selections: vec![Selection::Clipboard],
            kind: Osc52Kind::Set(Vec::new()),
        };
        // An empty set is a clear: unfocused needs the same
        // confirmation, focused carries no text payload.
        assert!(matches!(
            evaluate(&request, &Osc52Policy::default(), false),
            Osc52Decision::NeedsConfirmation(_, None)
        ));
        assert_eq!(
            evaluate(&request, &Osc52Policy::default(), true),
            Osc52Decision::Allow(None)
        );
        // Duplicate selections are a forged request shape.
        let dup = Osc52Request {
            selections: vec![Selection::Clipboard, Selection::Clipboard],
            kind: Osc52Kind::Set(b"hi".to_vec()),
        };
        assert!(matches!(
            evaluate(&dup, &Osc52Policy::default(), true),
            Osc52Decision::Deny(_)
        ));
    }

    #[test]
    fn proof13_a11y_snapshot_keeps_tail() {
        use crate::a11y_buffer::{ReviewBuffer, MAX_REVIEW_LINES};
        let lines: Vec<String> = (0..MAX_REVIEW_LINES + 5)
            .map(|i| format!("line{i}"))
            .collect();
        let buf = ReviewBuffer::new(lines, 1000);
        assert_eq!(buf.line_count(), MAX_REVIEW_LINES);
        assert_eq!(buf.dropped_lines(), 5);
        assert_eq!(buf.first_id(), 1005);
        assert_eq!(
            buf.current_line(),
            Some(format!("line{}", MAX_REVIEW_LINES + 4).as_str())
        );
    }

    #[test]
    fn proof13_osc8_params_strict() {
        use crate::osc8_registry::parse_params;
        // Whitespace in an id, duplicate custom keys and
        // empty pairs are malformed, not silently kept /
        // skipped: grouping must not merge on a spelling
        // the sender did not cleanly write.
        let params = parse_params("id=a b");
        assert!(params.id.is_none(), "spaced id kept: {:?}", params.id);
        assert!(params.dropped >= 1);
        let params = parse_params("x=1:x=2");
        assert_eq!(params.custom.len(), 1, "duplicate custom key kept");
        assert!(params.dropped >= 1);
        let params = parse_params("id=ok::x=1");
        assert!(params.dropped >= 1, "empty pair silently skipped");
    }

    #[test]
    fn proof13_word_spans_huge_line_capped() {
        use crate::a11y_buffer::word_spans;
        let line = "word ".repeat(100_000);
        let spans = word_spans(&line);
        assert!(spans.len() <= 8192, "spans {}", spans.len());
        assert!(!spans.is_empty());
    }

    #[test]
    fn proof13_vt_stream_buffered_text_is_pending() {
        use crate::vt_stream::VtStream;
        let mut stream = VtStream::new();
        let report = stream.feed(b"hello");
        assert!(
            report.pending || !report.events.is_empty(),
            "buffered text invisible: pending={} events={}",
            report.pending,
            report.events.len()
        );
        assert!(stream.is_pending() || !report.events.is_empty());
    }

    #[test]
    fn proof13_vt_dec_save_restore_modes_are_mode_kind() {
        use crate::vt::{sanitize_for_replay, scan, ReplayPolicy, Risk, SequenceKind};
        for input in [&b"\x1b[?2026s"[..], b"\x1b[?2026r", b"\x1b[?25s"] {
            assert_eq!(scan(input).sequences[0].kind, SequenceKind::Mode);
            assert!(sanitize_for_replay(
                input,
                ReplayPolicy {
                    max_risk: Risk::Benign,
                    ..Default::default()
                }
            )
            .is_empty());
        }
        // ANSI SCOSC / DECSTBM stay Edit.
        assert_eq!(scan(b"\x1b[s").sequences[0].kind, SequenceKind::Edit);
        assert_eq!(scan(b"\x1b[1;5r").sequences[0].kind, SequenceKind::Edit);
    }

    #[test]
    fn proof13_host_osc99_unfinished_without_id_not_completed() {
        use crate::host_osc::NotificationAssembler;
        let mut assembler = NotificationAssembler::new();
        assert!(assembler.feed_osc99("d=0;hello").is_none());
        assert!(assembler.feed_osc99("p=body:d=0;hello").is_none());
        assert_eq!(assembler.pending_count(), 0);
    }

    #[test]
    fn proof13_keyboard_kitty_unknown_flag_bits_refused() {
        use crate::keyboard::parse_kitty_command;
        assert_eq!(parse_kitty_command(b"\x1b[>32u"), None);
        assert_eq!(parse_kitty_command(b"\x1b[>63u"), None);
        assert_eq!(parse_kitty_command(b"\x1b[=32;1u"), None);
        assert!(parse_kitty_command(b"\x1b[>31u").is_some());
    }

    #[test]
    fn proof13_osc8_huge_close_does_not_fill_registry() {
        use crate::osc8_registry::{Osc8Registry, RegistryEvent};
        let mut reg = Osc8Registry::new();
        assert!(matches!(
            reg.open("", "https://a.dev", 0, 0),
            RegistryEvent::Opened { .. }
        ));
        reg.close(1_000_000, 0);
        assert!(reg.spans().len() < 1024, "spans {}", reg.spans().len());
        assert!(
            matches!(
                reg.open("", "https://b.dev", 1_000_001, 0),
                RegistryEvent::Opened { .. }
            ),
            "registry filled by one huge close"
        );
    }
}
