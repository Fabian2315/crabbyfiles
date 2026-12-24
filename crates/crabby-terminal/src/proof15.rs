//! Proof/depth round 15: hostile/false-ready seams rounds
//! 2-14 left behind, starting from proof14's candidate list
//! (history merge/serialise, drop-quote unquote round-trip,
//! forged-warning summaries, mux forged-index overflow, bidi
//! silent tail truncation, OSC sub-form forged records,
//! host_osc sanitize flood contract, compose idle controls,
//! window report replies, ScrollOp saving) plus a fresh
//! audit slice (Debug secret leaks, tmux/shell forged caps,
//! link authorities, mode-restore outcome, width, snippets,
//! keybindings, profile rename, OSC 52 selection, colour
//! demand). Seeded tests first, verified failing on the
//! proof-14 tree, then fixed fail-closed. Chief-calls are
//! listed in the commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof15_vt_osc9_subform_no_downgrade() {
        use crate::vt::{scan, Risk, SequenceKind};
        // Bare OSC 9 is a notification (Sensitive); 9;9 cwd
        // and 9;4 progress are Stateful. risk() cannot see
        // the sub-form, so a notification record relabelled
        // WorkingDirectory/Mode must not read Stateful.
        for kind in [SequenceKind::WorkingDirectory, SequenceKind::Mode] {
            let mut forged = scan(b"\x1b]9;done\x07").sequences[0].clone();
            assert_eq!(forged.kind, SequenceKind::Notification);
            forged.kind = kind;
            assert!(
                forged.risk() >= Risk::Sensitive,
                "{kind:?} downgraded OSC 9 notification to {:?}",
                forged.risk()
            );
        }
        // OSC 7 cwd is unambiguous and stays Stateful.
        let legit = scan(b"\x1b]7;file://h/tmp\x07").sequences[0].clone();
        assert_eq!(legit.kind, SequenceKind::WorkingDirectory);
        assert_eq!(legit.risk(), Risk::Stateful);
    }

    #[test]
    fn proof15_vt_color_query_no_downgrade() {
        use crate::vt::{scan, Risk, SequenceKind};
        // Colour *queries* elicit a response (Sensitive);
        // colour sets are Stateful. Same osc_command, so a
        // query record relabelled Color must not downgrade.
        for input in [
            &b"\x1b]10;?\x07"[..],
            b"\x1b]4;1;?\x07",
            b"\x1b]21;fg=?\x07",
            b"\x1b]22;?\x07",
        ] {
            let mut forged = scan(input).sequences[0].clone();
            assert_eq!(forged.kind, SequenceKind::Query, "{input:?}");
            forged.kind = SequenceKind::Color;
            assert!(
                forged.risk() >= Risk::Sensitive,
                "{input:?} downgraded to {:?}",
                forged.risk()
            );
        }
        // OSC 6 (tab colour) has no query form: Stateful.
        let legit = scan(b"\x1b]6;1;bg;red;brightness;255\x07").sequences[0].clone();
        assert_eq!(legit.kind, SequenceKind::Color);
        assert_eq!(legit.risk(), Risk::Stateful);
    }

    #[test]
    fn proof15_vt_osc1337_no_downgrade() {
        use crate::vt::{scan, Risk, SequenceKind};
        // 1337 sub-commands span Clipboard/HostCommand/Query
        // (Sensitive) and CurrentDir (Stateful). Relabelling
        // a sensitive sub-command WorkingDirectory must not
        // downgrade it.
        for input in [
            &b"\x1b]1337;CopyToClipboard\x07"[..],
            b"\x1b]1337;StealFocus\x07",
            b"\x1b]1337;ReportCellSize\x07",
        ] {
            let mut forged = scan(input).sequences[0].clone();
            assert_ne!(forged.kind, SequenceKind::WorkingDirectory);
            forged.kind = SequenceKind::WorkingDirectory;
            assert!(
                forged.risk() >= Risk::Sensitive,
                "{input:?} downgraded to {:?}",
                forged.risk()
            );
        }
    }

    #[test]
    fn proof15_vt_forged_osc_command_sets_strict() {
        use crate::vt::{scan, Risk, SequenceKind};
        // Records the scanner can never emit are Malformed,
        // not merely Sensitive (proof14 shape-strict rule):
        // Query with a title command, HostCommand with a
        // hyperlink command, OscOther with a clipboard
        // command.
        let mut forged = scan(b"\x1b]10;?\x07").sequences[0].clone();
        forged.osc_command = Some(0);
        assert_eq!(forged.risk(), Risk::Malformed);
        let mut forged = scan(b"\x1b]1337;StealFocus\x07").sequences[0].clone();
        assert_eq!(forged.kind, SequenceKind::HostCommand);
        forged.osc_command = Some(8);
        assert_eq!(forged.risk(), Risk::Malformed);
        let mut forged = scan(b"\x1b]9999;hi\x07").sequences[0].clone();
        assert_eq!(forged.kind, SequenceKind::OscOther);
        assert_eq!(forged.risk(), Risk::Sensitive);
        forged.osc_command = Some(52);
        assert_eq!(forged.risk(), Risk::Malformed);
    }

    #[test]
    fn proof15_window_report_forged_geometry_denied() {
        use crate::window_ops::{plan, WindowGeometry, WindowOp, WindowPolicy};
        let policy = WindowPolicy::default();
        // Default geometry still reports.
        assert!(!plan(
            WindowOp::ReportTextAreaCells,
            &WindowGeometry::default(),
            &policy
        )
        .is_denied());
        // Forged geometry is not echoed to the PTY verbatim.
        let forged = WindowGeometry {
            cols: u32::MAX,
            rows: u32::MAX,
            x: u32::MAX,
            cell_width_px: u32::MAX,
            screen_cols: u32::MAX,
            ..WindowGeometry::default()
        };
        for op in [
            WindowOp::ReportTextAreaCells,
            WindowOp::ReportPosition,
            WindowOp::ReportCellPixels,
            WindowOp::ReportScreenCells,
            WindowOp::ReportTextAreaPixels,
        ] {
            assert!(plan(op, &forged, &policy).is_denied(), "{op:?}");
        }
        // Zero geometry is not a reportable window either.
        let zero = WindowGeometry {
            cols: 0,
            rows: 0,
            width_px: 0,
            height_px: 0,
            cell_width_px: 0,
            cell_height_px: 0,
            ..WindowGeometry::default()
        };
        assert!(plan(WindowOp::ReportTextAreaCells, &zero, &policy).is_denied());
        assert!(plan(WindowOp::ReportCellPixels, &zero, &policy).is_denied());
    }

    #[test]
    fn proof15_host_sanitize_bounded_examined() {
        use crate::host_osc::sanitize_host_text;
        // A hidden-char flood is not scanned whole to find
        // trailing text (bounded examined input, like the
        // proof14 sanitizers); it fails closed to empty.
        let flood = format!("{}ok", "\u{200b}".repeat(100_000));
        assert_eq!(sanitize_host_text(&flood, 128), "");
        // max_chars itself is capped: a forged caller cannot
        // mint an unbounded "sanitised" string.
        let big = "x".repeat(100_000);
        assert!(sanitize_host_text(&big, usize::MAX).chars().count() <= 4096);
        // Ordinary text is unchanged.
        assert_eq!(sanitize_host_text("hello  world", 128), "hello world");
    }

    #[test]
    fn proof15_bidi_overlong_refused_not_truncated() {
        use crate::bidi_guard::{
            mixed_script_tokens, sanitize, skeleton, visual_order, wrap_isolate, BaseDirection,
            SanitizePolicy, MAX_ANALYZE_CHARS,
        };
        // Over-cap input must not silently lose its tail:
        // two distinct labels must not sanitise/order/wrap
        // to the same string. Refusal is empty.
        let overlong = format!("{}A", "a".repeat(MAX_ANALYZE_CHARS));
        assert_eq!(sanitize(&overlong, SanitizePolicy::default()), "");
        assert_eq!(wrap_isolate(&overlong), "");
        assert_eq!(visual_order(&overlong, BaseDirection::Ltr), "");
        assert_eq!(skeleton(&overlong), "");
        // A mixed-script token before the cap does not make
        // an overlong scan a complete answer.
        let token_then_flood = format!("p\u{0430}ypal {}", "x ".repeat(MAX_ANALYZE_CHARS));
        assert!(mixed_script_tokens(&token_then_flood).is_empty());
        // In-cap behaviour is unchanged.
        assert_eq!(sanitize("hello", SanitizePolicy::default()), "hello");
        assert_eq!(visual_order("hello", BaseDirection::Ltr), "hello");
    }

    #[test]
    fn proof15_damage_scroll_saving_forged() {
        use crate::damage::{DamageRect, ScrollOp};
        let legit = ScrollOp {
            region: DamageRect::new(0, 0, 80, 24),
            dy: -3,
            exposed: DamageRect::new(0, 21, 80, 3),
        };
        assert_eq!(legit.saving(), 1680);
        // Disjoint exposed strip claims near-total saving.
        let forged = ScrollOp {
            region: DamageRect::new(0, 0, 80, 24),
            dy: -1,
            exposed: DamageRect::new(1000, 1000, 1, 1),
        };
        assert_eq!(forged.saving(), 0);
        // dy 0 scrolls nothing; empty exposed saves nothing.
        let forged = ScrollOp {
            region: DamageRect::new(0, 0, 80, 24),
            dy: 0,
            exposed: DamageRect::new(0, 0, 0, 0),
        };
        assert_eq!(forged.saving(), 0);
        // Wrong-side strip for the direction.
        let forged = ScrollOp {
            region: DamageRect::new(0, 0, 80, 24),
            dy: -1,
            exposed: DamageRect::new(0, 0, 80, 1),
        };
        assert_eq!(forged.saving(), 0);
        // |dy| past the region: everything is new.
        let forged = ScrollOp {
            region: DamageRect::new(0, 0, 80, 24),
            dy: -24,
            exposed: DamageRect::new(0, 0, 80, 24),
        };
        assert_eq!(forged.saving(), 0);
    }

    #[test]
    fn proof15_damage_repaint_cells_bounded_by_grid() {
        use crate::damage::{DamageRect, FramePlan};
        // Forged/overlapping rects cannot repaint more cells
        // than the grid has.
        let plan = FramePlan::Rects(vec![DamageRect::new(0, 0, 80, 24); 2]);
        assert!(plan.repaint_cells(80, 24) <= 80 * 24);
        let plan = FramePlan::Rects(vec![DamageRect::new(0, 0, usize::MAX, usize::MAX)]);
        assert!(plan.repaint_cells(80, 24) <= 80 * 24);
        let plan = FramePlan::Rects(vec![DamageRect::new(70, 20, 80, 24)]);
        assert_eq!(plan.repaint_cells(80, 24), 10 * 4);
    }

    #[test]
    fn proof15_compose_idle_control_spoof_cancelled() {
        use crate::compose::{ComposeOutcome, Composer};
        // Idle feed_char must not emit raw controls/spoof
        // format to the PTY (pending state already cancels).
        for c in [
            '\u{1b}', '\u{7f}', '\u{9b}', '\u{202e}', '\u{200b}', '\u{3}',
        ] {
            assert_eq!(
                Composer::new().feed_char(c),
                ComposeOutcome::Cancelled,
                "{c:?}"
            );
        }
        // Typed whitespace keys still emit.
        for c in ['\t', '\r', '\n', 'a'] {
            assert_eq!(
                Composer::new().feed_char(c),
                ComposeOutcome::Emit(c.to_string())
            );
        }
    }

    #[test]
    fn proof15_mux_cycle_window_forged_index() {
        use crate::mux_layout::{Rect, Session};
        let mut s = Session::new("work", Rect::new(80, 24, 0, 0)).unwrap();
        s.new_window("logs", Rect::new(80, 24, 0, 0)).unwrap();
        s.active_window = usize::MAX;
        s.cycle_window(true);
        assert!(s.active_window < 2);
        s.active_window = usize::MAX;
        s.cycle_window(false);
        assert!(s.active_window < 2);
    }

    #[test]
    fn proof15_mux_new_window_id_overflow() {
        use crate::mux_layout::{Node, Rect, Session, Window};
        let mut s = Session {
            name: "w".into(),
            active_window: 0,
            windows: vec![Window {
                name: "shell".into(),
                active_pane: u32::MAX,
                zoomed_pane: None,
                layout: Node::Leaf {
                    id: u32::MAX,
                    rect: Rect::new(80, 24, 0, 0),
                },
            }],
        };
        assert!(s.new_window("x", Rect::new(80, 24, 0, 0)).is_err());
        assert_eq!(s.windows.len(), 1);
    }

    #[test]
    fn proof15_mux_summary_forged_names_bounded() {
        use crate::mux_layout::{Node, Rect, Session, Window};
        let s = Session {
            name: format!("evil\x1b[31m\u{202e}{}", "n".repeat(10_000)),
            active_window: 0,
            windows: (0..200)
                .map(|i| Window {
                    name: format!("w{i}\x1b]52;c;AAAA{}", "x".repeat(1000)),
                    active_pane: 0,
                    zoomed_pane: None,
                    layout: Node::Leaf {
                        id: 0,
                        rect: Rect::new(80, 24, 0, 0),
                    },
                })
                .collect(),
        };
        let text = s.summary();
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(text.len() < 8192, "summary {} bytes", text.len());
    }

    #[test]
    fn proof15_drop_unquote_roundtrip_cmd_fish_bare_trailing() {
        use crate::drop_quote::{quote_value, unquote, ShellDialect};
        // Bare-safe values quote bare in every dialect, so
        // unquote must read them back in every dialect.
        for d in [
            ShellDialect::Posix,
            ShellDialect::Fish,
            ShellDialect::PowerShell,
            ShellDialect::Cmd,
        ] {
            assert_eq!(
                unquote(&quote_value("/tmp/a.txt", d), d).as_deref(),
                Some("/tmp/a.txt"),
                "{d:?}"
            );
        }
        // Cmd trailing backslashes are doubled by quote_value
        // and must be halved by unquote.
        for v in ["C:\\dir\\", "a\\\\", "\\"] {
            assert_eq!(
                unquote(&quote_value(v, ShellDialect::Cmd), ShellDialect::Cmd).as_deref(),
                Some(v),
                "{v:?}"
            );
        }
    }

    #[test]
    fn proof15_drop_unquote_powershell_smart_quotes() {
        use crate::drop_quote::{quote_value, unquote, ShellDialect};
        // quote_value doubles smart quotes too (proof9);
        // unquote must collapse every doubled spelling.
        for v in [
            "a\u{2019};calc",
            "a\u{2018}b",
            "a\u{201a}b\u{201b}c",
            "it's",
        ] {
            assert_eq!(
                unquote(
                    &quote_value(v, ShellDialect::PowerShell),
                    ShellDialect::PowerShell
                )
                .as_deref(),
                Some(v),
                "{v:?}"
            );
        }
    }

    #[test]
    fn proof15_drop_unquote_malformed_refused() {
        use crate::drop_quote::{unquote, ShellDialect};
        // The reference parser refuses tokens quote_value
        // could never emit, instead of inventing a value.
        assert_eq!(unquote("'abc", ShellDialect::Posix), None);
        assert_eq!(unquote("'a'junk'b'", ShellDialect::Posix), None);
        assert_eq!(unquote("a;calc", ShellDialect::Posix), None);
        assert_eq!(unquote("'a", ShellDialect::PowerShell), None);
        assert_eq!(unquote("'a'b'", ShellDialect::PowerShell), None);
        assert_eq!(unquote("a;calc", ShellDialect::PowerShell), None);
        assert_eq!(unquote("\"a\"b\"", ShellDialect::Cmd), None);
        assert_eq!(unquote("a;calc", ShellDialect::Cmd), None);
        assert_eq!(unquote("'a'b'", ShellDialect::Fish), None);
        assert_eq!(unquote("a;calc", ShellDialect::Fish), None);
        // Legitimate spellings still parse.
        assert_eq!(
            unquote("'a'\\''b'", ShellDialect::Posix).as_deref(),
            Some("a'b")
        );
        assert_eq!(unquote("''", ShellDialect::Fish).as_deref(), Some(""));
        assert_eq!(unquote("\"\"", ShellDialect::Cmd).as_deref(), Some(""));
    }

    #[test]
    fn proof15_history_merge_forged_timestamp() {
        use crate::history_file::{merge, HistoryEntry, HistoryReport};
        let entry = |ts| HistoryEntry {
            command: "ls".into(),
            started_at: ts,
            elapsed_secs: None,
            paths: vec![],
            truncated: false,
        };
        let report = |v| HistoryReport {
            entries: v,
            ..Default::default()
        };
        // A forged out-of-range timestamp must not win
        // dedupe over a real one (nor be serialised).
        let merged = merge(&[
            report(vec![entry(Some(300))]),
            report(vec![entry(Some(i64::MAX))]),
        ]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].started_at, Some(300));
        let merged = merge(&[
            report(vec![entry(Some(300))]),
            report(vec![entry(Some(-5))]),
        ]);
        assert_eq!(merged[0].started_at, Some(300));
    }

    #[test]
    fn proof15_history_merge_untimestamped_after_timestamped() {
        use crate::history_file::{merge, HistoryEntry, HistoryReport};
        let entry = |cmd: &str, ts| HistoryEntry {
            command: cmd.into(),
            started_at: ts,
            elapsed_secs: None,
            paths: vec![],
            truncated: false,
        };
        let report = HistoryReport {
            entries: vec![entry("old", Some(100)), entry("plain", None)],
            ..Default::default()
        };
        let merged = merge(&[report]);
        let commands: Vec<&str> = merged.iter().map(|e| e.command.as_str()).collect();
        assert_eq!(commands, ["old", "plain"]);
    }

    #[test]
    fn proof15_history_serialise_cap_before_entry() {
        use crate::history_file::{serialise, HistoryEntry, HistoryFormat, MAX_HISTORY_BYTES};
        // The byte cap binds before a whole forged entry is
        // appended, not after.
        let entry = HistoryEntry {
            command: "x".repeat(MAX_HISTORY_BYTES + 1_000_000),
            started_at: None,
            elapsed_secs: None,
            paths: vec![],
            truncated: false,
        };
        for format in [
            HistoryFormat::Bash,
            HistoryFormat::ZshPlain,
            HistoryFormat::ZshExtended,
            HistoryFormat::Fish,
        ] {
            assert!(
                serialise(std::slice::from_ref(&entry), format).len() <= MAX_HISTORY_BYTES + 256,
                "{format:?}"
            );
        }
    }

    #[test]
    fn proof15_summary_forged_warnings_sanitised_bounded() {
        // workspace_restore + remote_session summaries are
        // counts-only surfaces; forged warnings must not
        // echo escapes/bidi or grow without bound.
        let plan = crate::workspace_restore::RestorePlan {
            tabs: vec![],
            steps: vec![],
            spawn_now: 0,
            deferred: 0,
            skipped: 0,
            fallback_cwds: 0,
            est_memory_bytes: 0,
            warnings: vec![format!("evil\x1b]52;c;AAAA\u{202e}{}", "w".repeat(1000)); 1000],
        };
        let text = crate::workspace_restore::summary(&plan);
        assert!(
            !text.contains('\x1b') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        assert!(text.len() < 4096, "summary {} bytes", text.len());

        let plan = crate::remote_session::SessionPlan {
            transport: crate::remote_session::Transport::Ssh,
            argv: vec![],
            env: vec![],
            network_notes: vec![],
            warnings: vec![format!("evil\x1b]8;;http://x\u{7}{}", "w".repeat(1000)); 1000],
            rejected: vec![],
        };
        let text = crate::remote_session::summary(&plan);
        assert!(
            !text.contains('\x1b') && !text.contains('\u{7}'),
            "{text:?}"
        );
        assert!(text.len() < 4096, "summary {} bytes", text.len());
    }

    #[test]
    fn proof15_env_debug_no_secret_values() {
        use crate::env_model::{parse_dotenv, EnvSet};
        let mut set = EnvSet::new();
        set.set("API_TOKEN", "sk-live-proof15").unwrap();
        set.set("EDITOR", "vim").unwrap();
        let debug = format!("{set:?}");
        assert!(!debug.contains("sk-live-proof15"), "{debug}");
        assert!(!debug.contains("vim"), "{debug}");
        let report = parse_dotenv("API_TOKEN=sk-live-proof15\n");
        let debug = format!("{report:?}");
        assert!(!debug.contains("sk-live-proof15"), "{debug}");
    }

    #[test]
    fn proof15_recording_debug_no_content() {
        use crate::recording::{CastEvent, CastHeader, EventKind, InputPolicy, Recorder};
        let mut header = CastHeader::new(80, 24);
        header.env = vec![("API_TOKEN".into(), "sk-live-proof15".into())];
        header.command = "deploy --token sk-live-proof15".into();
        let mut recorder = Recorder::new(header, InputPolicy::Record, 0);
        recorder.record_input(1, "hunter2-proof15");
        recorder.record_output(2, "output-proof15");
        let debug = format!("{recorder:?}");
        assert!(!debug.contains("sk-live-proof15"), "{debug}");
        assert!(!debug.contains("hunter2-proof15"), "{debug}");
        assert!(!debug.contains("output-proof15"), "{debug}");
        let event = CastEvent {
            time_ms: 0,
            kind: EventKind::Input,
            data: "hunter2-proof15".into(),
        };
        assert!(!format!("{event:?}").contains("hunter2-proof15"));
    }

    #[test]
    fn proof15_links_empty_authority_refused() {
        use crate::links::{find_links, is_openable_uri};
        // No host behind the scheme: not a link, not openable
        // (link_policy already refuses these).
        for text in ["https://?a", "https://:8080/path", "https://@/path"] {
            assert!(find_links(text).is_empty(), "{text}");
        }
        for uri in ["https://@", "https://:80", "https://?a", "http://#x"] {
            assert!(!is_openable_uri(uri), "{uri}");
        }
        // Real authorities still work, incl. userinfo/port/IPv6.
        assert!(is_openable_uri("https://user@example.com:8443/x"));
        assert!(is_openable_uri("https://[::1]:8080/x"));
        assert_eq!(find_links("see https://example.com/x").len(), 1);
    }

    #[test]
    fn proof15_mode_restore_reports_changed() {
        use crate::mode_report::{apply_change, ChangeOutcome, ModeChange, ModeId, ModeState};
        let mut state = ModeState::new();
        let autowrap = ModeId::dec(7);
        apply_change(&mut state, &ModeChange::Save(vec![autowrap]));
        apply_change(&mut state, &ModeChange::Reset(vec![autowrap]));
        // Restore flips autowrap back on: changed must say so.
        let outcomes = apply_change(&mut state, &ModeChange::Restore(vec![autowrap]));
        assert_eq!(outcomes, vec![ChangeOutcome::Applied { changed: true }]);
        // Restoring again moves nothing.
        let outcomes = apply_change(&mut state, &ModeChange::Restore(vec![autowrap]));
        assert_eq!(outcomes, vec![ChangeOutcome::Applied { changed: false }]);
    }

    #[test]
    fn proof15_width_zero_width_base_not_swallow() {
        use crate::width::{str_width, Ambiguous};
        // A leading ZWJ/combining mark must not measure the
        // visible glyph after it as zero cells.
        assert_eq!(str_width("\u{200d}a", Ambiguous::Narrow), 1);
        assert_eq!(str_width("\u{0301}a", Ambiguous::Narrow), 1);
        assert_eq!(str_width("\u{200d}", Ambiguous::Narrow), 0);
        assert_eq!(str_width("a", Ambiguous::Narrow), 1);
    }

    #[test]
    fn proof15_snippets_fuzzy_overlong_and_limit_zero() {
        use crate::snippets::{fuzzy_score, Snippet, SnippetLibrary};
        // An over-cap query is refused, not truncated into a
        // false subsequence match.
        let query = format!("{}b", "a".repeat(128));
        assert_eq!(fuzzy_score(&query, &"a".repeat(128)), None);
        // An over-cap candidate is not scanned whole.
        let candidate = format!("{}b", "a".repeat(100_000));
        assert_eq!(fuzzy_score("b", &candidate), None);
        // limit 0 means no hits, not one.
        let mut library = SnippetLibrary::new();
        library
            .add(Snippet::new("xray", "echo x").unwrap())
            .unwrap();
        assert!(library.search("x", 0, 0).is_empty());
        assert_eq!(library.search("x", 0, 1).len(), 1);
    }

    #[test]
    fn proof15_keybindings_u0020_canonical_space() {
        use crate::keybindings::{lookup, Action, Binding, Chord, Key};
        // Alt+U0020 is Alt+Space: one canonical chord, so
        // the binding actually fires for a Space event.
        let parsed = Chord::parse("Alt+U0020").unwrap();
        assert_eq!(parsed.key, Key::Space);
        assert_eq!(parsed, Chord::parse("Alt+Space").unwrap());
        let table = vec![Binding {
            action: Action::Find,
            chord: parsed,
        }];
        assert_eq!(
            lookup(&table, Chord::parse("Alt+Space").unwrap()),
            Some(Action::Find)
        );
        // Ctrl+U0020 stays shell-reserved (Ctrl+Space).
        assert!(Chord::parse("Ctrl+U0020").unwrap().is_shell_reserved());
    }

    #[test]
    fn proof15_profile_import_rename_within_cap() {
        use crate::profile_import::{
            validate_report, ImportReport, ImportedProfile, MAX_NAME_CHARS,
        };
        let name = "x".repeat(MAX_NAME_CHARS);
        let profile = |name: String| ImportedProfile {
            name,
            command: vec!["sh".into()],
            cwd: None,
            source: "test",
        };
        let report = validate_report(ImportReport {
            profiles: vec![profile(name.clone()), profile(name)],
            skipped: vec![],
            default_profile: None,
        });
        assert_eq!(report.profiles.len(), 2);
        assert!(
            report
                .profiles
                .iter()
                .all(|p| p.name.chars().count() <= MAX_NAME_CHARS),
            "{:?}",
            report.profiles.iter().map(|p| &p.name).collect::<Vec<_>>()
        );
        // Renamed profile is still distinct.
        assert_ne!(report.profiles[0].name, report.profiles[1].name);
    }

    #[test]
    fn proof15_osc52_numbered_selection_refused() {
        use crate::osc52::{build_query_response, Selection};
        // Numbered buffers are 0..=7; answering for buffer 7
        // when 200 was named is a false-ready reply.
        assert_eq!(build_query_response(Selection::Numbered(200), "hi"), "");
        assert_eq!(build_query_response(Selection::Numbered(8), "hi"), "");
        assert!(build_query_response(Selection::Numbered(7), "hi").contains(";7;"));
    }

    #[test]
    fn proof15_color_validate_nonpositive_demand_consistent() {
        use crate::color_scheme::ColorScheme;
        // A non-positive demand must not mark every check
        // passing while the report verdict fails itself.
        for demand in [0.0, -1.0, f32::NEG_INFINITY] {
            let report = ColorScheme::default().validate(demand);
            assert!(report.min_ratio >= 1.0, "{demand}: {}", report.min_ratio);
            assert_eq!(
                report.passes(),
                report.checks.iter().all(|c| c.passes),
                "{demand}"
            );
        }
    }

    #[test]
    fn proof15_tmux_apply_forged_caps() {
        use crate::tmux_control::{
            ControlState, Id, Notification, MAX_NAME_CHARS, MAX_OUTPUT_BYTES,
        };
        let mut state = ControlState::new();
        state.apply(Notification::Begin {
            time: 0,
            number: 1,
            from_client: true,
        });
        state.apply(Notification::BlockLine("x".repeat(1_000_000)));
        let block = state
            .apply(Notification::End {
                time: 0,
                number: 1,
                from_client: true,
            })
            .expect("block completes");
        assert!(
            block
                .lines
                .iter()
                .all(|l| l.chars().count() <= MAX_NAME_CHARS * 4),
            "forged BlockLine stored whole"
        );
        // Wrong id kind + oversized output: violation, and
        // counted bytes stay within the parser cap.
        let before = state.violations;
        state.apply(Notification::Output {
            pane: Id::Window(1),
            data: vec![0; MAX_OUTPUT_BYTES + 100_000],
            truncated: false,
        });
        assert!(state.violations > before);
        assert!(state.output_bytes <= MAX_OUTPUT_BYTES as u64);
        // Forged session name / exit reason are capped.
        state.apply(Notification::SessionChanged {
            session: Id::Session(1),
            name: "n".repeat(100_000),
        });
        let (_, name) = state.session.clone().expect("session recorded");
        assert!(name.chars().count() <= MAX_NAME_CHARS);
        state.apply(Notification::Exit {
            reason: Some("r".repeat(100_000)),
        });
        assert!(state
            .exit_reason
            .as_deref()
            .is_some_and(|r| r.chars().count() <= MAX_NAME_CHARS));
    }

    #[test]
    fn proof15_shell_parsers_payload_cap() {
        use crate::shell_integration::{
            parse_osc133, parse_osc633, parse_osc7_full, parse_osc9_cwd, MAX_PAYLOAD_BYTES,
        };
        // Direct parsers enforce the same payload cap as
        // on_osc; oversized payloads refuse whole.
        let huge_command = format!("633;E;{};nonce", "x".repeat(MAX_PAYLOAD_BYTES));
        assert!(parse_osc633(&huge_command).is_none());
        let huge_mark = format!("133;E;{}", "x".repeat(MAX_PAYLOAD_BYTES));
        assert!(parse_osc133(&huge_mark).is_none());
        let huge_cwd = format!("7;file:///{}", "a".repeat(MAX_PAYLOAD_BYTES));
        assert!(parse_osc7_full(&huge_cwd).is_none());
        let huge_conemu = format!("9;9;/{}", "a".repeat(MAX_PAYLOAD_BYTES));
        assert!(parse_osc9_cwd(&huge_conemu).is_none());
        // Ordinary payloads still parse.
        assert!(parse_osc633("633;E;ls;nonce").is_some());
        assert!(parse_osc7_full("7;file:///tmp").is_some());
    }

    #[test]
    fn proof15_announce_helpers_bounded_examined() {
        use crate::announce::{command_finished, tab_activity};
        // Escape/hidden floods are not stripped/scanned
        // whole to find trailing text; bounded examined
        // input fails closed to the generic announcement.
        let flood = format!("{}hello", "\x1b[31m".repeat(10_000));
        let (text, _) = command_finished(&flood, Some(0), None);
        assert!(!text.contains("hello"), "{text}");
        let (text, _) = tab_activity(&flood, false);
        assert!(!text.contains("hello"), "{text}");
        let (text, _) = command_finished("make test", Some(0), None);
        assert!(text.contains("make test"), "{text}");
    }
}
