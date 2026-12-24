//! Proof/depth round 19: hostile/false-ready seams rounds
//! 2-18 left behind, starting from proof18's candidate list
//! (redact quoted values past newline, profile_import
//! early-stop, analytics truncation, triggers cooldown
//! ordering, prompt encode_ps1/layout bounds, tmux BlockLine
//! truncation + escape_hex, a11y clamps, link IPv6, image
//! wire_cost, persistence title honesty, mux minimum panes,
//! search spans_on_line) plus a fresh audit slice (snippets
//! escaped-placeholder quoting, workspace-restore forged
//! tabs, compose pending whitespace, announce status
//! truncation, font cluster coverage, charset pending wrap,
//! link cell columns, reflow interior trim, scrollback
//! merge ids, grid diff-base fallback, env CI overlay,
//! flow-control future buckets, drop-quote drive-relative).
//! Seeded tests first, verified failing on the proof-18
//! tree, then fixed fail-closed. Chief-calls are listed in
//! the commit body. Secret-shaped fixtures are built at
//! runtime from parts, never committed as literals.

#[cfg(test)]
mod tests {
    fn secret_value() -> String {
        ["place", "holder", "value"].concat()
    }

    #[test]
    fn proof19_redact_quoted_value_past_newline() {
        use crate::redact::redact;
        let v = secret_value();
        // value_span_quoted stopped at '\n' despite its own
        // "unterminated quote runs to end of input" contract:
        // the second line of a quoted secret leaked verbatim.
        let r = redact(&format!("password=\"alpha beta\ngamma {v}\" after"));
        assert!(!r.text.contains(&v), "{}", r.text);
        assert!(!r.text.contains("gamma"), "{}", r.text);
        assert!(r.text.contains("after"), "{}", r.text);
    }

    #[test]
    fn proof19_redact_grammar_gaps() {
        use crate::redact::redact;
        let v = secret_value();
        // Underscore long-flag names stopped at '_' ("api"),
        // single-quoted JSON names and dotted names never
        // matched a secret segment, and a value on the next
        // line (flag / YAML colon form) was not a value.
        for input in [
            format!("run --api_key={v} --access_token {v}"),
            format!("{{'api_key': '{v}'}}"),
            format!("api.key={v}"),
            format!("run --password\n{v}"),
            format!("password:\n  {v}"),
        ] {
            let r = redact(&input);
            assert!(!r.text.contains(&v), "{input:?} -> {}", r.text);
        }
    }

    #[test]
    fn proof19_redact_url_password_and_short_bearer() {
        use crate::redact::redact;
        let v = secret_value();
        // A '/' or second '@' in the password ended the
        // authority scan and leaked the tail; a 7-char
        // Bearer value was under the scheme threshold while
        // every other detector uses MIN_SECRET_CHARS = 4.
        for input in [
            format!("https://user:pa/{v}@host.example/x"),
            format!("https://user:pa@{v}@host.example/x"),
            "Bearer abcdefg done".to_string(),
        ] {
            let r = redact(&input);
            assert!(!r.text.contains(&v), "{input:?} -> {}", r.text);
            assert!(!r.text.contains("abcdefg"), "{input:?} -> {}", r.text);
        }
    }

    #[test]
    fn proof19_profile_merge_early_stop() {
        use crate::profile_import::{merge_reports, ImportReport, ImportedProfile};
        let profile = |name: &str, cmd: &str| ImportedProfile {
            name: name.to_string(),
            command: vec![cmd.to_string()],
            cwd: None,
            source: "test",
        };
        // merge filled its examined room with invalid
        // profiles before validate_report rejected them, so
        // a valid profile past the room was starved out.
        let invalid = ImportReport {
            profiles: (0..1024)
                .map(|i| profile(&format!("bad{i}"), "\0"))
                .collect(),
            skipped: Vec::new(),
            default_profile: None,
        };
        let good = ImportReport {
            profiles: vec![profile("good", "bash")],
            skipped: Vec::new(),
            default_profile: Some("good".to_string()),
        };
        let merged = merge_reports(vec![invalid, good]);
        assert_eq!(merged.profiles.len(), 1, "{:?}", merged.skipped);
        assert_eq!(merged.profiles[0].name, "good");
        // A default naming a dropped profile blocked the
        // next report's surviving default.
        let bad_default = ImportReport {
            profiles: vec![profile("bad", "\0")],
            skipped: Vec::new(),
            default_profile: Some("bad".to_string()),
        };
        let good = ImportReport {
            profiles: vec![profile("good", "bash")],
            skipped: Vec::new(),
            default_profile: Some("good".to_string()),
        };
        let merged = merge_reports(vec![bad_default, good]);
        assert_eq!(merged.default_profile.as_deref(), Some("good"));
    }

    #[test]
    fn proof19_profile_wt_nonobject_entries() {
        use crate::profile_import::import_windows_terminal;
        // Non-object list entries read as unnamed profiles
        // with no commandline and inherited the defaults
        // command: junk minted three spawnable profiles.
        let report = import_windows_terminal(
            r#"{"profiles":{"defaults":{"commandline":"bash -l"},"list":["junk",42,null]}}"#,
        );
        assert!(report.profiles.is_empty(), "{:?}", report.profiles.len());
        assert_eq!(report.skipped.len(), 3, "{:?}", report.skipped);
        // A wrong-typed list was a silently empty report.
        let report = import_windows_terminal(r#"{"profiles":{"list":"oops"}}"#);
        assert!(report.profiles.is_empty());
        assert!(!report.skipped.is_empty(), "malformed list must be noted");
    }

    #[test]
    fn proof19_profile_alacritty_duplicate_inline() {
        use crate::profile_import::import_alacritty;
        // Duplicate inline keys read as "absent": args were
        // silently dropped, a duplicate program reported
        // the misleading "no program configured".
        for input in [
            "shell = { program = \"bash\", args = [\"-l\"], args = [\"-x\"] }\n",
            "shell = { program = \"bash\", program = \"zsh\" }\n",
            "[shell]\nprogram = \"bash\"\nargs = [\"-l\",,\"-x\"]\n",
        ] {
            let report = import_alacritty(input);
            assert!(report.profiles.is_empty(), "{input:?}");
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.contains("duplicate") || s.contains("malformed")),
                "{input:?}: {:?}",
                report.skipped
            );
        }
        // A comment mentioning an array ate the next section;
        // a section header with a trailing comment was not
        // recognised at all. Both silently imported nothing.
        let report = import_alacritty("# args = [\n[shell]\nprogram = \"bash\"\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        let report = import_alacritty("[shell] # mine\nprogram = \"bash\"\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
    }

    #[test]
    fn proof19_analytics_secret_marker_gaps() {
        use crate::history_analytics::sanitize_command;
        let v = secret_value();
        // credential_shape inspected only the first "://",
        // several redact keywords were not markers here,
        // bare auth/basic headers and a path-spelled
        // sshpass all displayed their values verbatim.
        for cmd in [
            format!("curl https://example.test/x https://user:{v}@host.example/"),
            format!("export PASSPHRASE={v} make"),
            format!("curl -H 'X-Auth: {v}' https://example.test/"),
            format!("curl -H 'Basic {v}' https://example.test/"),
            format!("/usr/bin/sshpass -p{v} ssh host"),
        ] {
            assert_eq!(sanitize_command(&cmd), "<redacted>", "{cmd}");
        }
    }

    #[test]
    fn proof19_analytics_state_and_sanitize_truncation() {
        use crate::command_analytics::{analyse, BlockRecord};
        use crate::history_analytics::{analyze, sanitize_command, CommandRecord};
        // The examined cap consumed by leading whitespace
        // dropped the visible tail with no signal.
        let shown = sanitize_command(&format!("{}git status", " ".repeat(4096)));
        assert!(shown.contains('…'), "{shown:?}");
        // A running block with a forged exit code counted
        // as a success.
        let report = analyse(&[BlockRecord {
            prompt_line: 0,
            command: Some("ls".to_string()),
            output_lines: None,
            exit_code: Some(0),
            duration_ms: Some(10),
            finished: false,
        }]);
        assert_eq!(report.succeeded, 0);
        assert_eq!(report.success_permille, None);
        // History streaks ignored running records while
        // command analytics breaks streaks on them: the two
        // modules disagreed on the same history.
        let rec = |exit: Option<i32>| CommandRecord {
            command: Some("x".to_string()),
            exit_code: exit,
            duration_ms: None,
        };
        let stats = analyze(&[rec(Some(1)), rec(None), rec(Some(1))], 10);
        assert_eq!(stats.longest_failure_streak, 1);
        assert_eq!(stats.current_failure_streak, 1);
    }

    #[test]
    fn proof19_triggers_truncated_restart_budget() {
        use crate::triggers::{TriggerAction, TriggerRule, TriggerSet};
        // A match ending at the truncation boundary
        // restarted the search one cell later, rescanning
        // the whole line per restart: O(rules x line^2),
        // invisible to the examined-cell budget.
        let mut set = TriggerSet::new();
        for name in ["a", "b"] {
            let rule = TriggerRule::new(name, "a+", false, vec![TriggerAction::Bell])
                .unwrap()
                .with_cooldown(0)
                .unwrap();
            set.add(rule).unwrap();
        }
        let line = "a".repeat(4097);
        let report = set.examine(&[(0, &line)], 0);
        assert!(
            report.work_truncated,
            "restart work must be charged/signalled: {report:?}"
        );
        assert!(report.firings.is_empty());
    }

    #[test]
    fn proof19_triggers_set_enabled_rearm_bypass() {
        use crate::triggers::{TriggerAction, TriggerRule, TriggerSet};
        // set_enabled(name, true) on an already-enabled
        // rule re-armed it, bypassing once/cooldown: a UI
        // re-applying config reset firing state.
        let mut set = TriggerSet::new();
        let rule = TriggerRule::new("x", "error", false, vec![TriggerAction::Bell])
            .unwrap()
            .with_cooldown(60_000)
            .unwrap()
            .once();
        set.add(rule).unwrap();
        assert_eq!(set.examine(&[(0, "error")], 1000).firings.len(), 1);
        assert_eq!(set.examine(&[(1, "error")], 2000).firings.len(), 0);
        assert!(set.set_enabled("x", true));
        assert_eq!(
            set.examine(&[(2, "error")], 3000).firings.len(),
            0,
            "re-enabling an enabled rule must not re-arm it"
        );
    }

    #[test]
    fn proof19_prompt_encode_ps1() {
        use crate::prompt_theme::encode_ps1;
        // Only the bare ESC of an OSC was wrapped; the
        // payload became literal visible text. Backticks
        // (command substitution in PS1) passed raw, an
        // unterminated CSI got the closing marker inside
        // it, controls passed raw, input was unbounded.
        let encoded = encode_ps1("\x1b]8;;https://example.test\x07link\x1b]8;;\x07");
        assert!(
            encoded.contains("\\[\x1b]8;;https://example.test\x07\\]"),
            "{encoded:?}"
        );
        let encoded = encode_ps1("a`id`b");
        assert!(!encoded.contains("`id`"), "{encoded:?}");
        let encoded = encode_ps1("\x1b[31");
        assert!(!encoded.contains("\\]"), "{encoded:?}");
        let encoded = encode_ps1("a\x07b\rc");
        assert!(
            !encoded.contains('\x07') && !encoded.contains('\r'),
            "{encoded:?}"
        );
        let encoded = encode_ps1(&"x".repeat(100_000));
        assert!(
            encoded.chars().count() <= 8192,
            "{}",
            encoded.chars().count()
        );
    }

    #[test]
    fn proof19_prompt_layout_bounds() {
        use crate::prompt_theme::layout_prompt;
        use crate::width::Ambiguous;
        // Zero-width chars measure 0, so the "fits" path
        // cloned an unbounded input into a plain-text line;
        // controls/escapes were returned unsanitised.
        let left = format!("{}abc", "\u{200d}".repeat(100_000));
        let laid = layout_prompt(&left, "", 8, Ambiguous::Narrow);
        assert!(laid.chars().count() <= 64, "{} chars", laid.chars().count());
        let laid = layout_prompt("\x1b[31mred\u{202e}", "", 20, Ambiguous::Narrow);
        assert!(
            !laid.contains('\x1b') && !laid.contains('\u{202e}'),
            "{laid:?}"
        );
    }

    #[test]
    fn proof19_prompt_nested_style_and_conditional() {
        use crate::prompt_theme::{render, validate_format, PromptContext, RenderOptions};
        let ctx = PromptContext::default();
        let options = RenderOptions::default();
        // The inner group's reset killed the outer style:
        // " b" rendered unstyled.
        let rendered = render("[[a](fg:red) b](fg:blue)", &ctx, &options).unwrap();
        assert!(
            rendered.ansi.contains("\x1b[0m\x1b[34m b"),
            "{:?}",
            rendered.ansi
        );
        // A conditional with only text can never render and
        // vanished silently; validate_format must say so.
        assert!(
            !validate_format("([hello](bold))").is_empty(),
            "text-only conditional must be flagged"
        );
    }

    #[test]
    fn proof19_tmux_blockline_truncation_and_escape_hex() {
        use crate::tmux_control::{escape_hex, ControlState, MAX_OUTPUT_BYTES};
        // Char-level BlockLine truncation had no signal:
        // the block completed ok with a cut line and
        // dropped_lines == 0.
        let mut state = ControlState::new();
        state.feed_line("%begin 1 7 1").unwrap();
        state.feed_line(&"x".repeat(2000)).unwrap();
        let block = state.feed_line("%end 1 7 1").unwrap().unwrap();
        assert!(block.ok);
        assert!(
            format!("{block:?}").contains("truncated_lines: 1"),
            "{block:?}"
        );
        // escape_hex silently dropped the tail past its
        // cap: a send-keys plan lost keys with no signal.
        // Fail closed (empty) past the cap, like
        // serialize_layout on an invalid tree.
        assert_eq!(escape_hex(b"ab"), "61 62");
        assert!(escape_hex(&vec![0u8; MAX_OUTPUT_BYTES + 1]).is_empty());
    }

    #[test]
    fn proof19_a11y_page_and_braille_clamps() {
        use crate::a11y_buffer::{ReviewBuffer, Unit};
        // set_page_lines silently clamped with no getter:
        // 0 became 1 and page movement landed wrong.
        let mut buf = ReviewBuffer::new((0..30).map(|i| i.to_string()).collect(), 0);
        buf.move_to_buffer_start();
        buf.set_page_lines(0);
        assert_eq!(buf.move_by(Unit::Page, 1).pos.line, 24);
        // braille_window clamped cells to 1..=256 silently:
        // a 1000-cell display got 256 chars, 0 cells got 1.
        let buf = ReviewBuffer::new(vec!["a".repeat(300)], 0);
        assert_eq!(buf.braille_window(1000).0.chars().count(), 300);
        assert_eq!(buf.braille_window(0).0, "");
    }

    #[test]
    fn proof19_link_ipv6_literal_validation() {
        use crate::link_policy::{parse_uri, plan_link_open, Verdict};
        // Bracketed hosts were charset-checked only: a
        // confirmation dialog presented non-addresses as
        // confirmable IP literals.
        for uri in [
            "https://[:::]/",
            "https://[12345::]/",
            "https://[1:2:3:4:5:6:7:8:9]/",
            "https://[::ffff:999.1.1.1]/",
            "https://[fe80::1%eth0]/",
            "https://[1::2::3]/",
        ] {
            assert!(parse_uri(uri).is_none(), "{uri}");
            assert_eq!(plan_link_open(uri, "").verdict, Verdict::Refuse, "{uri}");
        }
        assert!(parse_uri("https://[2001:db8::1]/").is_some());
        assert!(parse_uri("https://[::ffff:192.0.2.1]/").is_some());
    }

    #[test]
    fn proof19_image_wire_cost_domain() {
        use crate::image_plan::{wire_cost, ImageProtocol, MAX_IMAGE_BYTES};
        // Zero encoded bytes invented framing cost the
        // planner itself no longer reports; over-cap sizes
        // and impossible geometry got plausible finite
        // estimates a stall-budget caller would trust.
        assert_eq!(wire_cost(ImageProtocol::Kitty, 0, 100, 100), (0, 0));
        assert_eq!(wire_cost(ImageProtocol::ITerm2, 0, 100, 100), (0, 0));
        assert_eq!(
            wire_cost(ImageProtocol::Kitty, MAX_IMAGE_BYTES + 1, 100, 100).0,
            u64::MAX
        );
        assert_eq!(
            wire_cost(ImageProtocol::Sixel, 10, u32::MAX, u32::MAX).0,
            u64::MAX
        );
    }

    #[test]
    fn proof19_persistence_title_truncation_refused() {
        use crate::persistence::{SessionState, TabState};
        use crate::profiles::ProfileKind;
        // save_to returned Ok while serialize truncated a
        // 300-char title to 256: silent data loss on a
        // successful save (proof18 refused the other
        // lossy fields, title length was left).
        let tab = TabState {
            profile: ProfileKind::Bash,
            cwd: std::path::PathBuf::from("/tmp"),
            title: "a".repeat(300),
            custom_title: true,
        };
        let state = SessionState::new(vec![tab], 0);
        let path =
            std::env::temp_dir().join(format!("crabby-proof19-session-{}.txt", std::process::id()));
        std::fs::write(&path, "previous").unwrap();
        assert!(state.save_to(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proof19_persistence_unrepresentable_font_ratio() {
        use crate::panes::{PaneFocus, SplitLayout, SplitOrientation};
        use crate::persistence::{SessionState, SplitState, TabState};
        use crate::profiles::ProfileKind;
        // In-domain but unrepresentable values saved Ok
        // and reloaded different: font 13.501 -> 13.5
        // (2dp writer), ratio 0.5004 -> 0.5 (milli writer).
        let tab = || TabState {
            profile: ProfileKind::Bash,
            cwd: std::path::PathBuf::from("/tmp"),
            title: String::new(),
            custom_title: false,
        };
        let path = std::env::temp_dir().join(format!(
            "crabby-proof19-session2-{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, "previous").unwrap();
        let mut state = SessionState::new(vec![tab()], 0);
        state.font_size = 13.501;
        assert!(state.save_to(&path).is_err(), "font not representable");
        state.font_size = 13.5;
        let mut layout = SplitLayout::new(SplitOrientation::SideBySide);
        layout.ratio = 0.5004;
        layout.focus = PaneFocus::Primary;
        state.split = Some(SplitState {
            layout,
            secondary: tab(),
        });
        assert!(state.save_to(&path).is_err(), "ratio not representable");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proof19_mux_minimum_pane_ops() {
        use crate::mux_layout::{
            kill_pane, parse_layout, swap_panes, Rect, Session, MIN_PANE_CELLS,
        };
        // split/preset/resize floor at MIN_PANE_CELLS, but
        // kill certified a sub-minimum relayout and swap
        // moved a pane into a 1-cell slot; the session
        // constructor minted a 1-cell pane.
        let mut root = parse_layout("6x24,0,0{1x24,0,0,1,1x24,2,0,2,2x24,4,0,3}").unwrap();
        kill_pane(&mut root, 1).unwrap();
        assert!(
            root.leaf_ids()
                .iter()
                .all(|id| root.find(*id).unwrap().w >= MIN_PANE_CELLS),
            "{root:?}"
        );
        let mut root = parse_layout("6x24,0,0{1x24,0,0,1,1x24,2,0,2,2x24,4,0,3}").unwrap();
        let before = root.clone();
        assert!(swap_panes(&mut root, 1, 3).is_err());
        assert_eq!(root, before);
        assert!(Session::new("work", Rect::new(1, 24, 0, 0)).is_err());
    }

    #[test]
    fn proof19_search_spans_unsorted_and_capped() {
        use crate::search::{first_at_or_after, spans_on_line, HighlightSpan, SearchMatch};
        let span = |line| HighlightSpan {
            line,
            start: 0,
            end: 1,
            current: false,
        };
        // Unsorted forged input returned only the first
        // contiguous run, silently omitting later spans
        // on the line; the slice return cannot represent
        // the correct answer, so refuse with empty.
        assert!(spans_on_line(&[span(0), span(1), span(0)], 0).is_empty());
        // No examined cap, unlike every sibling: a forged
        // 150k-span slice was scanned and returned whole.
        let many: Vec<_> = (0..150_000).map(|_| span(0)).collect();
        assert!(spans_on_line(&many, 0).len() <= 100_000);
        // first_at_or_after scanned a forged slice whole
        // and trusted its order.
        let matches: Vec<_> = (0..150_000)
            .map(|i| SearchMatch {
                line: i,
                col: 0,
                len: 1,
            })
            .collect();
        assert_eq!(first_at_or_after(&matches, 149_999), None);
    }

    #[test]
    fn proof19_snippets_escaped_placeholder() {
        use crate::drop_quote::ShellDialect;
        use crate::snippets::{expand, Snippet};
        // A backslash-escaped placeholder was treated as
        // unquoted, so quoted expansion produced \'value'
        // in POSIX shell: a literal quote, then the value
        // as live shell. The quoting meant to make the
        // value inert was bypassed.
        let snippet = Snippet::new("s", r"echo \${x}").unwrap();
        assert!(
            expand(&snippet, &[("x", "a;id")], Some(ShellDialect::Posix)).is_err(),
            "escaped placeholder must refuse quoted expansion"
        );
    }

    #[test]
    fn proof19_workspace_restore_forged_tabs() {
        use crate::profiles::ProfileKind;
        use crate::workspace_restore::{
            needs_confirmation, PlannedTab, RestorePlan, SessionDiff, TabAction,
        };
        // needs_confirmation recomputed from steps and
        // Skip/Fallback tabs but never counted
        // tabs[*].action spawns: a forged plan spawning
        // ten shells claimed no confirmation was needed.
        let plan = RestorePlan {
            tabs: (0..10)
                .map(|i| PlannedTab {
                    saved_index: i,
                    profile: ProfileKind::Bash,
                    action: TabAction::SpawnNow {
                        cwd: std::path::PathBuf::from("/tmp"),
                    },
                    custom_title: false,
                    is_active: i == 0,
                    stagger_ms: 0,
                })
                .collect(),
            steps: Vec::new(),
            spawn_now: 0,
            deferred: 0,
            skipped: 0,
            fallback_cwds: 0,
            est_memory_bytes: 0,
            warnings: Vec::new(),
        };
        assert!(needs_confirmation(&SessionDiff::default(), &plan));
    }

    #[test]
    fn proof19_compose_pending_whitespace() {
        use crate::compose::{ComposeOutcome, Composer, DeadKey};
        // A pending composition swallowed Tab/Enter: both
        // the accent and the key vanished, against the
        // module's "nothing typed is ever swallowed".
        let mut composer = Composer::new();
        composer.feed_dead(DeadKey::Acute);
        assert_eq!(
            composer.feed_char('\n'),
            ComposeOutcome::Emit("´\n".to_string())
        );
        let mut composer = Composer::new();
        composer.feed_dead(DeadKey::Acute);
        assert_eq!(
            composer.feed_char('\t'),
            ComposeOutcome::Emit("´\t".to_string())
        );
    }

    #[test]
    fn proof19_announce_long_name_status_survives() {
        use crate::announce::{command_finished, MAX_ANNOUNCE_CHARS};
        // The name was capped at the announce limit before
        // the status suffix was appended, then the whole
        // text capped again: a long command name truncated
        // "failed with exit code 2" away entirely.
        let (text, _) = command_finished(&"a".repeat(200), Some(2), None);
        assert!(text.chars().count() <= MAX_ANNOUNCE_CHARS, "{text}");
        assert!(text.contains("failed"), "{text}");
        assert!(text.contains('2'), "{text}");
    }

    #[test]
    fn proof19_font_fallback_cluster_components() {
        use crate::font_fallback::{resolve_cluster, FontFace, Resolution};
        // covers_cluster checked only the base scalar: a
        // colour face covering the man but not the rocket
        // claimed the whole ZWJ sequence, so the renderer
        // tofus while the planner reports covered.
        let face = FontFace::new("colour", vec![(0x1F468, 0x1F468)], true, true);
        assert_eq!(
            resolve_cluster("👨\u{200d}🚀", &[face]),
            Resolution::Missing
        );
    }

    #[test]
    fn proof19_charset_pending_wrap_does_not_fit() {
        use crate::charset::{PendingWrap, PrintOutcome};
        // DoesNotFit documents "cursor state is unchanged"
        // but consumed the pending wrap and reset the
        // column: a caller that pads/retries lost the
        // wrap event and could overwrite the line.
        let mut wrap = PendingWrap::new(2, true);
        assert_eq!(wrap.print(2), PrintOutcome::PendingWrap);
        assert_eq!(wrap.print(3), PrintOutcome::DoesNotFit);
        assert!(wrap.is_pending(), "pending wrap must survive DoesNotFit");
        assert_eq!(wrap.col, 1);
        assert_eq!(wrap.print(1), PrintOutcome::WrappedThenPrinted);
    }

    #[test]
    fn proof19_links_cell_columns() {
        use crate::links::find_links;
        // col/len were char counts, not the documented
        // cell columns: highlight/click mapping was offset
        // on CJK/emoji lines.
        let links = find_links("你好 https://example.com");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].col, 5);
        assert_eq!(links[0].len, "https://example.com".len());
    }

    #[test]
    fn proof19_reflow_trim_last_row_interior() {
        use crate::reflow_plan::{plan_reflow, Anchor, GridRow, TrailingPolicy};
        // TrimLastRow trimmed the whole joined logical
        // line, deleting an interior (soft-wrapped) row's
        // trailing space against "interior rows are exact".
        let plan = plan_reflow(
            &[GridRow::new("ab ", true), GridRow::new("", false)],
            3,
            10,
            2,
            Anchor { row: 0, col: 0 },
            &[],
            TrailingPolicy::TrimLastRow,
        );
        let text: String = plan.rows.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(text, "ab ");
    }

    #[test]
    fn proof19_scrollback_merge_phantom_ids() {
        use crate::scrollback_index::ScrollbackIndex;
        // merge rebased ids by the other index's raw ids,
        // so evicted lines became phantom live ids:
        // 4 live lines reported as 7 indexed.
        let mut a = ScrollbackIndex::new();
        a.append_line("alpha one");
        a.append_line("alpha two");
        let mut b = ScrollbackIndex::new();
        for i in 0..5 {
            b.append_line(&format!("beta line {i}"));
        }
        b.drop_oldest(3);
        a.merge(&b);
        assert_eq!(a.stats().lines_indexed, 4);
    }

    #[test]
    fn proof19_grid_codec_invalid_base_fallback() {
        use crate::grid_codec::{decode_frame, encode_frame, Grid};
        // The diff base is only an optimisation hint, but
        // an invalid base hard-failed encode_frame even
        // though the keyframe had already encoded fine.
        let next = Grid::blank(2, 1);
        let mut base = next.clone();
        base.cursor = (99, 0);
        let (bytes, stats) = encode_frame(Some(&base), &next).unwrap();
        assert!(!stats.is_diff);
        assert_eq!(decode_frame(&bytes).unwrap(), next);
    }

    #[test]
    fn proof19_env_overlay_ci_duplicate() {
        use crate::env_model::EnvSet;
        // A case-insensitive overlay replaced only the
        // first duplicate, exporting a stale second PATH
        // that last-wins consumers would see while get_ci
        // reported the new value.
        let mut base = EnvSet::from_pairs([("Path", "a"), ("PATH", "b")]).unwrap();
        let overlay = EnvSet::from_pairs([("PATH", "c")]).unwrap();
        base.overlay(&overlay, true);
        let block = String::from_utf8(base.to_nul_block()).unwrap();
        assert_eq!(block.matches("PATH=").count(), 1, "{block:?}");
        assert!(block.contains("PATH=c"), "{block:?}");
        assert_eq!(base.get_ci("path"), Some("c"));
    }

    #[test]
    fn proof19_flow_future_buckets() {
        use crate::flow_control::RateEstimator;
        // window_bytes had no upper bound: a bucket in
        // the future counted in a window ending in the
        // past, manufacturing a flooding verdict.
        let mut rate = RateEstimator::new();
        rate.observe(1000, 10_000);
        assert_eq!(rate.window_bytes(0, 2_000), 0);
        assert!(!rate.is_flooding(0, 1));
    }

    #[test]
    fn proof19_drop_quote_drive_relative() {
        use crate::drop_quote::file_uri_to_path;
        // A drive-relative path (per-drive cwd) and a
        // mixed-slash UNC spelling slipped past the
        // absolute-path / remote-host refusals.
        assert!(file_uri_to_path("file:///C:evil").is_err());
        assert!(file_uri_to_path("file:///%5Cevil/share").is_err());
        assert!(file_uri_to_path("file:///C:/tmp/a").is_ok());
    }
}
