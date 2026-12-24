//! Proof/depth round 16: hostile/false-ready seams rounds
//! 2-15 left behind, starting from proof15's candidate list
//! (agent denylist destructive classes, expand_env
//! truncation signalling, profile_import JSON duplicate-key
//! quadratic, triggers examine pre-scan, graphics base64
//! full scan before cap, ssh_config glob_match allocation,
//! mux deep-tree recursion on forged layouts, history
//! summary forged counts, Selection/code clamp surface,
//! analytics truncation signalling) plus a fresh audit
//! slice (Debug secret leaks, forged-summary sanitising,
//! search truncation-boundary false matches, split/kitty
//! import honesty). Seeded tests first, verified failing
//! on the proof-15 tree, then fixed fail-closed.
//! Chief-calls are listed in the commit body.

#[cfg(test)]
mod tests {
    fn execute_perms() -> crate::agent::AgentPermissions {
        crate::agent::AgentPermissions {
            can_read: true,
            can_read_output: false,
            can_control: false,
            can_execute: true,
            require_confirmation: true,
        }
    }

    #[test]
    fn proof16_agent_destructive_denylist() {
        use crate::agent::AgentApi;
        // The denylist already refuses archive tools for
        // overwrite, yet the direct destructive primitives
        // were agent-runnable: `dd of=/dev/sda` passed while
        // `unzip` did not.
        for program in [
            "/nonexistent/rm",
            "/nonexistent/rmdir",
            "/nonexistent/cp",
            "/nonexistent/mv",
            "/nonexistent/dd",
            "/nonexistent/chmod",
            "/nonexistent/chown",
            "/nonexistent/kill",
            "/nonexistent/shred",
            "/nonexistent/truncate",
            "/nonexistent/ln",
            "/nonexistent/install",
            "/nonexistent/tee",
            "/nonexistent/mkfs.ext4",
            "/nonexistent/mount",
            "/nonexistent/reboot",
            "/nonexistent/del.exe",
            "/nonexistent/robocopy.exe",
            "/nonexistent/format.com",
            "/nonexistent/taskkill.exe",
        ] {
            let mut api = AgentApi::empty(execute_perms());
            let err = api
                .run_argv(program, &[], None, true, 0)
                .expect_err("destructive tool must be refused");
            assert!(
                err.contains("refusing"),
                "{program}: expected denylist refusal, got {err:?}"
            );
        }
    }

    #[test]
    fn proof16_agent_multicall_and_hyphen_variants() {
        use crate::agent::AgentApi;
        // Multicall binaries and hyphenated variants of
        // refused stems exec the same code under a name the
        // exact-match denylist did not see.
        for program in [
            "/nonexistent/coreutils",
            "/nonexistent/x86_64-linux-gnu-gcc",
            "/nonexistent/aarch64-linux-gnu-clang",
            "/nonexistent/git-lfs",
            "/nonexistent/docker-compose",
        ] {
            let mut api = AgentApi::empty(execute_perms());
            let err = api
                .run_argv(program, &[], None, true, 0)
                .expect_err("exec-equivalent variant must be refused");
            assert!(
                err.contains("refusing"),
                "{program}: expected denylist refusal, got {err:?}"
            );
        }
    }

    #[test]
    fn proof16_expand_env_overflow_is_empty_not_truncated() {
        use crate::profile_import::expand_env;
        // A truncated expansion is a plausible-looking path
        // that may name a different directory/program. Past
        // the cap the result must fail closed (empty), the
        // bidi/sanitize contract, not silently truncate.
        assert_eq!(
            expand_env("%A%/tail", |_| Some("x".repeat(8192))),
            "",
            "tail dropped silently"
        );
        assert_eq!(expand_env("%A%", |_| Some("y".repeat(9000))), "");
        assert_eq!(expand_env("$A/tail", |_| Some("x".repeat(8192))), "");
        // Exact-cap and ordinary expansions still work.
        assert_eq!(expand_env("%A%", |_| Some("x".repeat(8192))).len(), 8192);
        assert_eq!(
            expand_env("$HOME/x", |n| (n == "HOME").then(|| "/h".to_string())),
            "/h/x"
        );
    }

    #[test]
    fn proof16_expand_env_input_and_name_caps() {
        use crate::profile_import::expand_env;
        use std::cell::Cell;
        // Input past the examined cap was silently dropped,
        // even mid-token: 6000 empty expansions returned "%".
        assert_eq!(expand_env(&"%E%".repeat(6000), |_| Some(String::new())), "");
        // A bare $VAR name had no length cap (unlike %VAR%
        // and ${VAR}): the lookup saw a 4000-char name.
        let longest = Cell::new(0usize);
        let template = format!("${}", "A".repeat(4000));
        let out = expand_env(&template, |name| {
            longest.set(longest.get().max(name.len()));
            Some("v".to_string())
        });
        assert!(
            longest.get() <= 128,
            "lookup saw a {}-char name",
            longest.get()
        );
        assert_ne!(out, "v", "overlong name must not expand");
    }

    #[test]
    fn proof16_profile_import_json_key_cap() {
        use crate::profile_import::import_windows_terminal;
        // Duplicate-key checking was quadratic in keys per
        // object: ~359k keys fit the 4 MiB cap. An object
        // past the key cap is refused whole, and duplicate
        // keys stay refused.
        let mut src = String::from("{");
        for i in 0..9000 {
            src.push_str(&format!("\"k{i}\":0,"));
        }
        src.push_str("\"profiles\":{\"list\":[{\"name\":\"x\",\"commandline\":\"bash\"}]}}");
        let report = import_windows_terminal(&src);
        assert!(
            report.profiles.is_empty(),
            "over-cap object imported: {:?}",
            report.profiles
        );
        assert!(
            report.skipped.iter().any(|s| s.contains("did not parse")),
            "skipped: {:?}",
            report.skipped
        );
        let dup = import_windows_terminal(
            "{\"profiles\":{\"list\":[{\"name\":\"x\",\"name\":\"y\",\"commandline\":\"bash\"}]}}",
        );
        assert!(dup.profiles.is_empty());
    }

    #[test]
    fn proof16_profile_import_json_node_cap() {
        use crate::profile_import::import_windows_terminal;
        // No total-node cap: a 4 MiB file of minimal values
        // built ~10^6 Json nodes / skipped notes before the
        // profile cap applied.
        let mut src = String::from("{\"profiles\":{\"list\":[");
        for _ in 0..300_000 {
            src.push_str("0,");
        }
        src.push_str("0]}}");
        let report = import_windows_terminal(&src);
        assert!(report.profiles.is_empty());
        assert!(
            report.skipped.iter().any(|s| s.contains("did not parse")),
            "skipped: {:?}",
            &report.skipped[..report.skipped.len().min(3)]
        );
    }

    #[test]
    fn proof16_kitty_duplicate_shell_refused() {
        use crate::profile_import::import_kitty;
        // Duplicate `shell` was silent last-wins, unlike the
        // JSON/TOML duplicate refusals: the second line a
        // reviewer did not read replaced the first.
        let report = import_kitty("shell /bin/bash\nshell /bin/evil\n");
        assert!(
            report.profiles.is_empty(),
            "duplicate shell imported: {:?}",
            report.profiles
        );
        assert!(
            report.skipped.iter().any(|s| s.contains("duplicate")),
            "skipped: {:?}",
            report.skipped
        );
        // A single shell still imports.
        let ok = import_kitty("shell /bin/bash\n");
        assert_eq!(ok.profiles.len(), 1);
    }

    #[test]
    fn proof16_kitty_include_notes_bounded() {
        use crate::profile_import::import_kitty;
        // Every include line minted a skipped note before
        // validate_report truncated the list: allocation
        // proportional to a hostile file, not the cap.
        let mut conf = String::new();
        for i in 0..1000 {
            conf.push_str(&format!("include extra{i}.conf\n"));
        }
        conf.push_str("shell /bin/bash\n");
        let report = import_kitty(&conf);
        assert_eq!(report.profiles.len(), 1);
        assert!(
            report.skipped.len() <= 40,
            "{} skipped notes retained",
            report.skipped.len()
        );
    }

    #[test]
    fn proof16_split_command_line_refuses_malformed_and_over_cap() {
        use crate::profile_import::split_command_line;
        // Unterminated quotes were silently closed, so the
        // imported command was not the written one; token
        // count/size caps only applied after an unbounded
        // split had allocated.
        assert!(split_command_line("\"bash -l").is_empty());
        assert!(split_command_line("'bash -l").is_empty());
        assert!(split_command_line(&"a ".repeat(100)).is_empty());
        assert!(split_command_line(&"x".repeat(5000)).is_empty());
        assert_eq!(split_command_line("bash -l"), vec!["bash", "-l"]);
        assert_eq!(
            split_command_line("\"my prog\" --flag"),
            vec!["my prog", "--flag"]
        );
    }

    #[test]
    fn proof16_validate_report_default_profile_case() {
        use crate::profile_import::{validate_report, ImportReport, ImportedProfile};
        // Duplicate renaming is case-insensitive, but the
        // default-profile match was exact: a declared
        // default naming a kept profile in another case was
        // silently dropped.
        let report = validate_report(ImportReport {
            profiles: vec![ImportedProfile {
                name: "Bash".into(),
                command: vec!["bash".into()],
                cwd: None,
                source: "test",
            }],
            skipped: Vec::new(),
            default_profile: Some("bash".into()),
        });
        assert_eq!(report.default_profile.as_deref(), Some("Bash"));
    }

    #[test]
    fn proof16_triggers_examine_reports_dropped_lines() {
        use crate::triggers::{
            TriggerAction, TriggerRule, TriggerSet, MAX_BATCH_LINES, MAX_LINE_CHARS,
        };
        // Lines past the batch cap were dropped silently:
        // the report could not say triggers were never
        // evaluated on them.
        let mut set = TriggerSet::new();
        set.add(
            TriggerRule::new("err", "error", false, vec![TriggerAction::Bell])
                .unwrap()
                .with_cooldown(0)
                .unwrap(),
        )
        .unwrap();
        let lines: Vec<(usize, &str)> = (0..MAX_BATCH_LINES + 1).map(|i| (i, "ok")).collect();
        let report = set.examine(&lines, 0);
        assert_eq!(report.lines_examined, MAX_BATCH_LINES);
        assert!(
            format!("{report:?}").contains("lines_dropped: 1"),
            "report does not signal the dropped line: {report:?}"
        );
        // Truncation boundary: exactly at the cap is not
        // truncated, one past it is (the pre-scan rewrite
        // must preserve this).
        let exact = format!("{}error", "x".repeat(MAX_LINE_CHARS - 5));
        let over = format!("{}error", "x".repeat(MAX_LINE_CHARS - 4));
        let mut set2 = TriggerSet::new();
        set2.add(
            TriggerRule::new("err", "error", false, vec![TriggerAction::Bell])
                .unwrap()
                .with_cooldown(0)
                .unwrap(),
        )
        .unwrap();
        let r = set2.examine(&[(0, exact.as_str()), (1, over.as_str())], 0);
        assert_eq!(r.firings.len(), 1);
        assert!(!r.firings[0].line_truncated);
    }

    #[test]
    fn proof16_triggers_match_line_stale_pattern_and_cap() {
        use crate::triggers::{TriggerAction, TriggerRule, MAX_LINE_CHARS};
        // Fields are pub: mutating `pattern` after
        // construction left match_line firing on the old
        // compiled pattern while reporting the new one.
        let mut rule = TriggerRule::new("err", "error", false, vec![TriggerAction::Bell]).unwrap();
        rule.pattern = "warning".to_string();
        let line: Vec<char> = "an error here".chars().collect();
        assert_eq!(rule.match_line(&line), None, "stale compiled pattern fired");
        // match_line also took an unbounded line: a match
        // past the examined cap must not be found by
        // scanning the whole hostile line.
        let rule = TriggerRule::new("err", "error", false, vec![TriggerAction::Bell]).unwrap();
        let mut long: Vec<char> = vec!['x'; MAX_LINE_CHARS + 100];
        long.extend("error".chars());
        assert_eq!(rule.match_line(&long), None);
        let short: Vec<char> = "error".chars().collect();
        assert_eq!(rule.match_line(&short), Some((0, 5)));
    }

    #[test]
    fn proof16_triggers_new_refuses_duplicate_actions() {
        use crate::triggers::{TriggerAction, TriggerRule};
        // `add` refused duplicate actions but `new` accepted
        // them, so a rule could be built that its own text
        // format would not round-trip.
        assert!(TriggerRule::new(
            "err",
            "error",
            false,
            vec![TriggerAction::Bell, TriggerAction::Bell],
        )
        .is_err());
        assert!(TriggerRule::new("err", "error", false, vec![TriggerAction::Bell]).is_ok());
    }

    #[test]
    fn proof16_graphics_base64_cap_before_scan() {
        use crate::graphics::{
            base64_decode_capped, base64_decoded_len, GraphicsError, MAX_KITTY_TOTAL_BYTES,
        };
        // The full alphabet scan ran before the cap check:
        // a hostile payload far past the cap was scanned
        // whole to learn it was malformed.
        let err = base64_decode_capped("!AAA", 2).unwrap_err();
        assert!(
            matches!(err, GraphicsError::TooLarge { .. }),
            "over-cap payload judged by content first: {err:?}"
        );
        let huge = format!("!{}", "A".repeat(MAX_KITTY_TOTAL_BYTES * 2 - 1));
        let err = base64_decoded_len(&huge).unwrap_err();
        assert!(
            matches!(err, GraphicsError::TooLarge { .. }),
            "over-cap payload scanned before refusal: {err:?}"
        );
        assert_eq!(base64_decoded_len("TWFu").unwrap(), 3);
        assert!(matches!(
            base64_decoded_len("!AAA").unwrap_err(),
            GraphicsError::Malformed(_)
        ));
    }

    #[test]
    fn proof16_iterm2_part_cap_before_scan() {
        use crate::image_plan::{parse_iterm2, ITerm2Assembler, MAX_OSC1337_BYTES};
        // A FilePart past the remaining cap was fully
        // base64-validated before the size check.
        let header = parse_iterm2(b"MultipartFile=inline=1:").unwrap();
        let mut asm = ITerm2Assembler::default();
        asm.begin(header);
        let huge = "!".repeat(MAX_OSC1337_BYTES + 4);
        let err = asm.push_part(&huge).unwrap_err();
        assert!(
            err.contains("exceeds cap"),
            "over-cap part judged by content first: {err:?}"
        );
    }

    #[test]
    fn proof16_ssh_glob_and_pattern_caps() {
        use crate::ssh_config::{glob_match, host_patterns_match, MAX_PATTERNS};
        // glob_match collected both sides into Vec<char>
        // (its doc claimed allocation-free) with no cap: a
        // hostile pattern/alias allocated whole.
        assert!(!glob_match("*", &"a".repeat(5000)));
        assert!(!glob_match(&"*".repeat(5000), "host"));
        assert!(glob_match("*.example.com", "a.example.com"));
        assert!(!glob_match("web?", "web12"));
        // Pattern lists past the parser cap were all
        // examined: a forged list could hide the deciding
        // pattern past the cap.
        let mut patterns: Vec<String> = (0..MAX_PATTERNS).map(|i| format!("no{i}")).collect();
        patterns.push("*".to_string());
        assert!(!host_patterns_match(&patterns, "host"));
        assert!(host_patterns_match(&["*".to_string()], "host"));
        assert!(!host_patterns_match(
            &["*".to_string(), "!db".to_string()],
            "db"
        ));
    }

    #[test]
    fn proof16_ssh_summary_forged_plan_sanitised() {
        use crate::ssh_config::{summary, ConnectionPlan, EffectiveHost, Risk, Severity};
        // The content-light summary echoed forged
        // alias/user/hostname/risk codes verbatim and
        // unbounded: escape injection into agent surfaces.
        let plan = ConnectionPlan {
            target: EffectiveHost {
                alias: format!("\u{1b}[31mevil{}", "a".repeat(5000)),
                hostname: "\u{1b}]8;;http://evil\u{7}host".into(),
                user: "u".repeat(5000),
                port: 22,
                ..EffectiveHost::default()
            },
            hops: Vec::new(),
            argv: Vec::new(),
            risks: (0..500)
                .map(|_| Risk {
                    severity: Severity::High,
                    code: "x",
                    message: String::new(),
                })
                .collect(),
            blocked: None,
        };
        let text = summary(&plan);
        assert!(!text.contains('\u{1b}'), "summary echoes escapes: {text:?}");
        assert!(text.len() < 512, "summary unbounded: {} bytes", text.len());
    }

    #[test]
    fn proof16_ssh_expand_tokens_input_cap() {
        use crate::ssh_config::{expand_tokens, ResolveContext};
        // Empty replacements never grew the output, so the
        // output cap never tripped and a hostile value was
        // scanned without bound, silently.
        let value = "%h".repeat(20_000);
        let (out, notes) =
            expand_tokens(&value, "alias", "", "user", 22, &ResolveContext::default());
        assert!(out.is_empty());
        assert!(
            notes.iter().any(|n| n.contains("cap")),
            "over-cap input scanned silently: {notes:?}"
        );
        let (out, notes) = expand_tokens(
            "%h:%p",
            "alias",
            "host",
            "user",
            22,
            &ResolveContext::default(),
        );
        assert_eq!(out, "host:22");
        assert!(notes.is_empty());
    }

    fn deep_tree(depth: usize) -> crate::mux_layout::Node {
        use crate::mux_layout::{Dir, Node, Rect};
        let mut node = Node::Leaf {
            id: 7,
            rect: Rect::new(80, 24, 0, 0),
        };
        for _ in 0..depth {
            node = Node::Split {
                dir: Dir::Horizontal,
                rect: Rect::new(80, 24, 0, 0),
                children: vec![node],
            };
        }
        node
    }

    #[test]
    fn proof16_mux_deep_forged_tree_refused() {
        use crate::mux_layout::{describe, serialize_layout};
        // Forged trees bypass the parser's depth cap:
        // leaf_ids/find/serialize recursed on nesting the
        // parser would never emit (stack-overflow abort at
        // hostile depth).
        let tree = deep_tree(200);
        assert_eq!(serialize_layout(&tree), "");
        assert!(tree.leaf_ids().is_empty());
        assert_eq!(tree.find(7), None);
        assert_eq!(tree.pane_at(0, 0), None);
        assert!(describe(&tree).len() < 200);
        std::mem::forget(tree); // Drop itself recurses; do not drop a forged tree.
    }

    #[test]
    fn proof16_mux_wide_forged_tree_bounded() {
        use crate::mux_layout::{describe, Dir, Node, Rect, MAX_PANES};
        // A forged 100-leaf tree reported an exact count
        // and a 100-id describe string past the pane cap.
        let tree = Node::Split {
            dir: Dir::Horizontal,
            rect: Rect::new(80, 24, 0, 0),
            children: (0..100)
                .map(|id| Node::Leaf {
                    id,
                    rect: Rect::new(1, 24, 0, 0),
                })
                .collect(),
        };
        assert_eq!(tree.leaf_count(), MAX_PANES + 1, "over-cap sentinel");
        assert!(tree.leaf_ids().is_empty());
        assert!(describe(&tree).len() < 200, "{}", describe(&tree));
    }

    #[test]
    fn proof16_mux_ops_refuse_deep_forged_tree() {
        use crate::mux_layout::{
            focus_neighbour, kill_pane, relayout, resize_pane, rotate_panes, split_pane,
            swap_panes, FocusDir, Rect,
        };
        // Structural ops recursed on forged nesting instead
        // of refusing the shape the parser would reject.
        let mut tree = deep_tree(200);
        assert!(relayout(&mut tree, Rect::new(80, 24, 0, 0)).is_err());
        assert!(split_pane(&mut tree, 7, crate::mux_layout::Dir::Horizontal, 8, 50).is_err());
        assert!(kill_pane(&mut tree, 7).is_err());
        assert!(swap_panes(&mut tree, 7, 8).is_err());
        assert!(resize_pane(&mut tree, 7, FocusDir::Right, 1).is_err());
        assert_eq!(focus_neighbour(&tree, 7, FocusDir::Right), None);
        rotate_panes(&mut tree, true); // must be a no-op, not a recursion
        std::mem::forget(tree);
    }

    #[test]
    fn proof16_history_summary_forged_counts() {
        use crate::history_file::{summary, HistoryEntry, HistoryReport};
        // The counts-only summary echoed forged
        // with_timestamps/secret_bearing past the entry
        // count they are subsets of.
        let report = HistoryReport {
            entries: vec![HistoryEntry {
                command: "ls".into(),
                started_at: None,
                elapsed_secs: None,
                paths: Vec::new(),
                truncated: false,
            }],
            with_timestamps: 999,
            secret_bearing: 999,
            ..HistoryReport::default()
        };
        let text = summary(&report);
        assert!(
            text.contains("0 with timestamps"),
            "forged count echoed: {text}"
        );
        assert!(
            text.contains("0 secret-bearing"),
            "forged count echoed: {text}"
        );
    }

    #[test]
    fn proof16_command_analytics_truncation_signalled() {
        use crate::command_analytics::{analyse, BlockRecord, MAX_BLOCKS};
        // Input past the cap was silently dropped: the
        // report presented a partial window as the whole.
        let blocks: Vec<BlockRecord> = (0..MAX_BLOCKS + 5)
            .map(|_| BlockRecord {
                prompt_line: 0,
                command: Some("ls".into()),
                output_lines: None,
                exit_code: Some(0),
                duration_ms: Some(1),
                finished: true,
            })
            .collect();
        let report = analyse(&blocks);
        assert_eq!(report.total, MAX_BLOCKS);
        assert!(
            format!("{report:?}").contains("truncated_input: true"),
            "truncation not signalled"
        );
        assert!(
            report.summary().contains("truncated"),
            "summary hides truncation: {}",
            report.summary()
        );
        let small = analyse(&blocks[..3]);
        assert!(format!("{small:?}").contains("truncated_input: false"));
    }

    #[test]
    fn proof16_history_analytics_truncation_signalled() {
        use crate::history_analytics::{analyze, CommandRecord, MAX_RECORDS};
        let records: Vec<CommandRecord> = (0..MAX_RECORDS + 5)
            .map(|_| CommandRecord {
                command: Some("ls".into()),
                exit_code: Some(0),
                duration_ms: Some(1),
            })
            .collect();
        let stats = analyze(&records, 5);
        assert_eq!(stats.total, MAX_RECORDS);
        assert!(
            format!("{stats:?}").contains("truncated_input: true"),
            "truncation not signalled"
        );
        let small = analyze(&records[..3], 5);
        assert!(format!("{small:?}").contains("truncated_input: false"));
    }

    #[test]
    fn proof16_command_summary_forged_counts() {
        use crate::command_analytics::analyse;
        // A forged report summarised as 9999.9% success
        // with counts past its own total.
        let mut report = analyse(&[]);
        report.total = 2;
        report.succeeded = 999;
        report.failed = 999;
        report.unknown_exit = 999;
        report.success_permille = Some(99_999);
        let text = report.summary();
        assert!(!text.contains("999"), "forged counts echoed: {text}");
        assert!(text.contains("100.0% success"), "{text}");
    }

    #[test]
    fn proof16_search_whole_word_truncation_boundary() {
        use crate::search::{find_matches_with, CaseMode, SearchOptions, MAX_LINE_CHARS};
        // A match ending exactly at the examined cap read
        // as whole-word even though the unexamined next
        // cell was a word character ("cats" matched "cat").
        let options = SearchOptions {
            case: CaseMode::Sensitive,
            whole_word: true,
            regex: false,
        };
        // Space before the match, "cat" ending exactly at
        // the examined cap, "s" unexamined after it.
        let line = format!(" {}cats", "x".repeat(MAX_LINE_CHARS - 4));
        assert_eq!(line.chars().count(), MAX_LINE_CHARS + 1);
        let matches = find_matches_with(&[line.clone()], "cat", options);
        assert!(matches.is_empty(), "false whole-word match: {matches:?}");
        let regex_options = SearchOptions {
            regex: true,
            ..options
        };
        let matches = find_matches_with(&[line], "cat", regex_options);
        assert!(
            matches.is_empty(),
            "false regex whole-word match: {matches:?}"
        );
    }

    #[test]
    fn proof16_search_regex_dollar_truncation_boundary() {
        use crate::search::{find_matches_with, CaseMode, SearchOptions, MAX_LINE_CHARS};
        // `$` anchored at the examined cap, not the line
        // end: "cat" at the cap matched `cat$` with more
        // line unexamined after it.
        let line = format!("{}catmore", "x".repeat(MAX_LINE_CHARS - 3));
        let options = SearchOptions {
            case: CaseMode::Sensitive,
            whole_word: false,
            regex: true,
        };
        let matches = find_matches_with(&[line], "cat$", options);
        assert!(matches.is_empty(), "false $-anchored match: {matches:?}");
        // A genuine end-of-line match still works.
        let matches = find_matches_with(&["a cat".to_string()], "cat$", options);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn proof16_keyboard_function_key_clamp() {
        use crate::keyboard::{encode_report, FunctionalKey, KeyMods, KeyReport, KittyFlags};
        // F(0) clamped to F1 and F(200) to F35: a forged
        // key reported as a different real key.
        assert_ne!(
            FunctionalKey::F(0).codepoint(),
            FunctionalKey::F(1).codepoint()
        );
        assert_ne!(
            FunctionalKey::F(36).codepoint(),
            FunctionalKey::F(35).codepoint()
        );
        for key in [
            FunctionalKey::F(0),
            FunctionalKey::F(36),
            FunctionalKey::F(200),
        ] {
            let report = KeyReport::functional(key, KeyMods::default());
            assert_eq!(
                encode_report(&report, KittyFlags::REPORT_ALL_KEYS),
                None,
                "{key:?} encoded as another key"
            );
        }
        let report = KeyReport::functional(FunctionalKey::F(1), KeyMods::default());
        assert!(encode_report(&report, KittyFlags::REPORT_ALL_KEYS).is_some());
    }

    #[test]
    fn proof16_selection_word_range_overlong_refused() {
        use crate::selection::word_range;
        // An over-cap token returned a silently truncated
        // range: a double-click copy would take part of
        // the token and present it as the word.
        let line = "a".repeat(20_000);
        assert_eq!(word_range(&line, 10_000), None);
        assert_eq!(word_range(&line, 0), None);
        assert_eq!(word_range("see file.txt now", 5), Some((4, 11)));
    }

    #[test]
    fn proof16_debug_history_and_analytics_no_command_text() {
        use crate::command_analytics::BlockRecord;
        use crate::history_analytics::CommandRecord;
        use crate::history_file::{HistoryEntry, HistoryReport};
        // Derived Debug carried command text (secret-bearing
        // by design) into any log that formatted a record.
        let secret = "hunter2secret";
        let entry = HistoryEntry {
            command: format!("export TOKEN={secret}"),
            started_at: None,
            elapsed_secs: None,
            paths: vec![format!("/home/{secret}")],
            truncated: false,
        };
        assert!(!format!("{entry:?}").contains(secret));
        let report = HistoryReport {
            entries: vec![entry],
            ..HistoryReport::default()
        };
        assert!(!format!("{report:?}").contains(secret));
        let record = CommandRecord {
            command: Some(format!("curl -H {secret}")),
            exit_code: Some(0),
            duration_ms: Some(1),
        };
        assert!(!format!("{record:?}").contains(secret));
        let block = BlockRecord {
            prompt_line: 0,
            command: Some(format!("curl -H {secret}")),
            output_lines: None,
            exit_code: Some(0),
            duration_ms: Some(1),
            finished: true,
        };
        assert!(!format!("{block:?}").contains(secret));
    }

    #[test]
    fn proof16_debug_ssh_snippet_trigger_no_content() {
        use crate::snippets::Snippet;
        use crate::ssh_config::EffectiveHost;
        use crate::triggers::{TriggerAction, TriggerRule};
        let secret = "hunter2secret";
        let host = EffectiveHost {
            proxy_command: Some(format!("nc --token {secret}")),
            local_command: Some(format!("echo {secret}")),
            identity_files: vec![format!("/home/{secret}/id")],
            ..EffectiveHost::default()
        };
        assert!(!format!("{host:?}").contains(secret));
        let snippet = Snippet::new("deploy", &format!("curl -H {secret}")).unwrap();
        assert!(!format!("{snippet:?}").contains(secret));
        let rule = TriggerRule::new(
            "watch",
            &format!("token={secret}"),
            false,
            vec![TriggerAction::Bell],
        )
        .unwrap();
        assert!(!format!("{rule:?}").contains(secret));
    }
    // ---- late-audit supplement (second audit slice) ----

    #[test]
    fn proof16_agent_exec_equivalents_and_83_refused() {
        use crate::agent::AgentApi;
        // Build/package tools run build scripts and install
        // hooks; editors/openers dispatch to handlers;
        // Windows 8.3 short names resolve to the long
        // program (POWERS~1.EXE is powershell.exe) under a
        // stem the exact-match denylist did not see.
        for program in [
            "/nonexistent/cmake",
            "/nonexistent/ninja",
            "/nonexistent/meson",
            "/nonexistent/bazel",
            "/nonexistent/gradle",
            "/nonexistent/entr",
            "/nonexistent/fd",
            "/nonexistent/apt",
            "/nonexistent/dpkg",
            "/nonexistent/pip",
            "/nonexistent/gem",
            "/nonexistent/brew",
            "/nonexistent/emacsclient",
            "/nonexistent/vimdiff",
            "/nonexistent/code",
            "/nonexistent/gio",
            "/nonexistent/explorer",
            "/nonexistent/wmic",
            "/nonexistent/forfiles",
            "/nonexistent/javaw",
            "/nonexistent/POWERS~1.EXE",
            "/nonexistent/CMD~1.EXE",
            "/nonexistent/PYTHON~1.EXE",
        ] {
            let mut api = AgentApi::empty(execute_perms());
            let err = api.run_argv(program, &[], None, true, 0).unwrap_err();
            assert!(err.contains("refusing"), "{program}: {err}");
        }
    }

    #[test]
    fn proof16_env_secret_names_values_redacted() {
        use crate::env_model::{name_looks_secret, value_looks_secret, EnvSet};
        // PASSPHRASE matched no needle (PASS_/_PASS/ends-PASS
        // all miss the bare name), so redacted()/check_env
        // returned the value verbatim to the agent.
        for name in [
            "PASSPHRASE",
            "KEYSTORE",
            "KEYFILE",
            "MNEMONIC",
            "SEED_PHRASE",
            "HMAC",
            "MY_OTP",
            "DB_PIN",
        ] {
            assert!(name_looks_secret(name), "{name}");
        }
        // Long pure-hex is a key shape with only 2 classes.
        assert!(value_looks_secret(&"a1".repeat(32)));
        // Credential-shaped fixtures are built at runtime
        // from prefix + body parts so no literal token shape
        // lands in the source (push-protection hygiene).
        for (prefix, body) in [
            ("glpat-", "abcdefghijklmnopqrst"),
            ("hf_", "abcdefghijklmnopqrstuvwxyz"),
            ("npm_", "abcdefghijklmnopqrstuvwxyz"),
            ("pypi-", "abcdefghijklmnopqrstuvwxyz"),
            ("xoxa-", "1234567890-abcdefghij"),
            ("dop_v1_", "abcdefghijklmnopqrstuvwxyz"),
        ] {
            let value = format!("{prefix}{body}");
            assert!(value_looks_secret(&value), "{value}");
        }
        let set = EnvSet::from_pairs([("PASSPHRASE", "hunter2secret")]).unwrap();
        assert!(!set.redacted()[0].1.contains("hunter2secret"));
    }

    #[test]
    fn proof16_env_overlay_cap_atomic() {
        use crate::env_model::{EnvSet, MAX_ENV_VARS};
        // At the var cap an overlay half-applied: the
        // existing-var change landed, the new var silently
        // dropped, and `changed` said nothing about it.
        let mut base = EnvSet::new();
        for i in 0..MAX_ENV_VARS {
            base.set(&format!("V{i}"), "x").unwrap();
        }
        let mut profile = EnvSet::new();
        profile.set("V0", "changed").unwrap();
        profile.set("NEW", "1").unwrap();
        let report = base.overlay(&profile, false);
        assert_eq!(report.dropped, vec!["NEW".to_string()]);
        assert!(report.changed.is_empty());
        assert_eq!(base.get("V0"), Some("x"), "half-applied overlay");
        assert_eq!(base.get("NEW"), None);
        // At the unset-record cap, removing A locally while
        // dropping the removal record resurrects A on the
        // next overlay (the proof7 bug at the cap).
        let mut base = EnvSet::new();
        base.set("A", "1").unwrap();
        for i in 0..MAX_ENV_VARS {
            base.unset(&format!("U{i}")).unwrap();
        }
        let mut profile = EnvSet::new();
        profile.unset("A").unwrap();
        let report = base.overlay(&profile, false);
        assert_eq!(report.dropped, vec!["A".to_string()]);
        assert_eq!(base.get("A"), Some("1"), "unrecorded removal applied");
    }

    #[test]
    fn proof16_env_pathlist_caps_and_warnings() {
        use crate::env_model::PathList;
        // Unbounded parse and quadratic dedupe; unexpanded
        // ~/ $VAR entries classified absolute though execvp
        // expands neither; control entries via parse
        // retained and rendered with no warning.
        let huge = (0..2000)
            .map(|i| format!("/opt/{i}"))
            .collect::<Vec<_>>()
            .join(":");
        let list = PathList::posix(&huge);
        assert!(list.entries().len() <= 512, "{}", list.entries().len());
        assert!(
            list.warnings().iter().any(|w| w.contains("cap")),
            "{:?}",
            list.warnings()
        );
        let list = PathList::posix("~/bin:$HOME/bin:/usr/bin");
        assert_eq!(list.relative_entries().len(), 2);
        let list = PathList::posix("/\u{1b}[31m/bin:/usr/bin");
        assert!(
            list.warnings().iter().any(|w| w.contains("control")),
            "{:?}",
            list.warnings()
        );
        let mut list = PathList::posix(&huge);
        let before = list.entries().len();
        list.prepend("/opt/new");
        list.append("/opt/new2");
        assert_eq!(list.entries().len(), before);
    }

    #[test]
    fn proof16_profile_importer_type_confusion() {
        use crate::profile_import::{
            import_alacritty, import_kitty, import_vscode, import_windows_terminal,
        };
        // Present-but-wrong-type fields fell back to
        // defaults or read as absent: `"hidden": "true"`
        // imported a hidden profile, `"commandline": 42`
        // inherited a command the entry never declared.
        let wt = r#"{"profiles":{"defaults":{"commandline":"defaultcmd","startingDirectory":"/default"},"list":[
            {"name":"HiddenStr","commandline":"bash","hidden":"true"},
            {"name":"CmdNum","commandline":42},
            {"name":"CwdNum","commandline":"bash","startingDirectory":42},
            {"name":"Good","commandline":"bash"}]}}"#;
        let report = import_windows_terminal(wt);
        let names: Vec<&str> = report.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["Good"], "{names:?} {:?}", report.skipped);
        let vscode = r#"{"terminal.integrated.profiles.linux":{
            "BadCwd":{"path":"bash","cwd":42},
            "BadPath":{"path":[42,"bash"]},
            "Good":{"path":"bash","args":["-l"]}}}"#;
        let report = import_vscode(vscode);
        let names: Vec<&str> = report.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["Good"], "{names:?} {:?}", report.skipped);
        // Alacritty invalid args/cwd dropped the field and
        // imported a different command than written.
        for toml in [
            "[shell]\nprogram = \"bash\"\nargs = [42]\n",
            "shell = { program = \"bash\", args = [42] }\n",
            "working_directory = 42\n[shell]\nprogram = \"bash\"\n",
        ] {
            assert!(import_alacritty(toml).profiles.is_empty(), "{toml:?}");
        }
        // Kitty env lines silently ignored despite the doc
        // claiming they are reported as skipped detail.
        let report = import_kitty("shell /bin/bash\nenv FOO=bar\n");
        assert_eq!(report.profiles.len(), 1);
        assert!(
            report.skipped.iter().any(|s| s.contains("env")),
            "{:?}",
            report.skipped
        );
    }

    #[test]
    fn proof16_profile_validate_argv_default_debug() {
        use crate::profile_import::{validate_report, ImportReport, ImportedProfile};
        let profile = |name: &str, command: Vec<&str>| ImportedProfile {
            name: name.to_string(),
            command: command.into_iter().map(str::to_string).collect(),
            cwd: None,
            source: "test",
        };
        // An empty argument is meaningful argv (`bash -c ""`);
        // dropping it rewrites the command. An empty
        // program token is not a command at all.
        let report = validate_report(ImportReport {
            profiles: vec![profile("Shell", vec!["bash", "-c", ""])],
            skipped: Vec::new(),
            default_profile: None,
        });
        assert_eq!(report.profiles[0].command, vec!["bash", "-c", ""]);
        let report = validate_report(ImportReport {
            profiles: vec![profile("Bad", vec!["", "x"])],
            skipped: Vec::new(),
            default_profile: None,
        });
        assert!(report.profiles.is_empty());
        // Default naming a duplicated name is ambiguous:
        // renaming makes the name point at the first profile
        // whichever one the source meant. Fail closed.
        let report = validate_report(ImportReport {
            profiles: vec![
                profile("Inherited", vec!["bash"]),
                profile("Inherited", vec!["zsh"]),
            ],
            skipped: Vec::new(),
            default_profile: Some("Inherited".to_string()),
        });
        assert_eq!(report.profiles.len(), 2);
        assert_eq!(report.default_profile, None);
        // Derived Debug carried argv (secret-bearing) and
        // cwd into any log formatting a report.
        let report = ImportReport {
            profiles: vec![ImportedProfile {
                name: "Shell".to_string(),
                command: vec!["bash".into(), "-c".into(), "export K=hunter2secret".into()],
                cwd: Some("/home/hunter2secret".to_string()),
                source: "test",
            }],
            skipped: vec!["note hunter2secret".to_string()],
            default_profile: None,
        };
        assert!(!format!("{report:?}").contains("hunter2secret"));
    }

    #[test]
    fn proof16_triggers_from_text_bounds_and_echo() {
        use crate::triggers::TriggerSet;
        // Error echo carried hostile ESC into logs/status.
        let (_, errors) = TriggerSet::from_text("x | ERROR | bell | color=\u{1b}[31mevil\n");
        assert_eq!(errors.len(), 1);
        assert!(!errors[0].1.contains('\u{1b}'), "{:?}", errors[0]);
        let (_, errors) = TriggerSet::from_text("x | ERROR | bell | \u{1b}[31m=1 | \u{1b}[31m=2\n");
        assert!(!errors[0].1.contains('\u{1b}'), "{:?}", errors[0]);
        // Quadratic duplicate-option scan over many options
        // in one line: cap fields per line.
        let mut line = "x | ERROR | bell".to_string();
        for i in 0..100 {
            line.push_str(&format!(" | k{i}=v"));
        }
        let (set, errors) = TriggerSet::from_text(&line);
        assert!(set.is_empty() && !errors.is_empty());
        // The errors list itself was unbounded.
        let (_, errors) = TriggerSet::from_text(&"nonsense\n".repeat(10_000));
        assert!(errors.len() <= 257, "{}", errors.len());
    }

    #[test]
    fn proof16_mux_session_and_shallow_forged_bounds() {
        use crate::mux_layout::{
            kill_pane, relayout, resize_pane, rotate_panes, split_pane, swap_panes, Dir, FocusDir,
            Node, Rect, Session, Window, MAX_PANES, MAX_WINDOWS,
        };
        let rect = Rect::new(80, 24, 0, 0);
        // Zero area accepted as window geometry.
        assert!(Session::new("work", Rect::new(0, 0, 0, 0)).is_err());
        let mut session = Session::new("work", rect).unwrap();
        assert!(session.new_window("logs", Rect::new(0, 24, 0, 0)).is_err());
        // Forged session: pane_count/summary scaled with
        // forged windows and echoed the forged count.
        let forged = Session {
            name: "work".to_string(),
            windows: (0..10_000)
                .map(|i| Window {
                    name: format!("w{i}"),
                    layout: Node::Leaf { id: 0, rect },
                    active_pane: 0,
                    zoomed_pane: None,
                })
                .collect(),
            active_window: 0,
        };
        assert!(forged.pane_count() <= MAX_WINDOWS * (MAX_PANES + 1));
        assert!(!forged.summary().contains("10000"), "{}", forged.summary());
        // Shallow non-tiling forged tree (gap): structural
        // ops relaid it out / rotated it into a plausible
        // layout instead of refusing the shape.
        let forged_tree = || Node::Split {
            dir: Dir::Horizontal,
            rect,
            children: vec![
                Node::Leaf {
                    id: 0,
                    rect: Rect::new(10, 24, 0, 0),
                },
                Node::Leaf {
                    id: 1,
                    rect: Rect::new(10, 24, 70, 0),
                },
            ],
        };
        let mut tree = forged_tree();
        assert!(relayout(&mut tree, rect).is_err());
        let mut tree = forged_tree();
        assert!(split_pane(&mut tree, 0, Dir::Vertical, 2, 50).is_err());
        let mut tree = forged_tree();
        assert!(kill_pane(&mut tree, 0).is_err());
        let mut tree = forged_tree();
        assert!(swap_panes(&mut tree, 0, 1).is_err());
        let mut tree = forged_tree();
        assert!(resize_pane(&mut tree, 0, FocusDir::Right, 5).is_err());
        let mut tree = forged_tree();
        rotate_panes(&mut tree, true);
        assert_eq!(tree.leaf_ids(), vec![0, 1]);
    }

    #[test]
    fn proof16_history_serialise_invalid_fields() {
        use crate::history_file::{
            export_plan, serialise, HistoryEntry, HistoryFormat, MAX_TIMESTAMP,
        };
        let entry = HistoryEntry {
            command: "ls".to_string(),
            started_at: Some(MAX_TIMESTAMP + 1),
            elapsed_secs: Some(u64::MAX),
            paths: (0..10_000).map(|_| "x".to_string()).collect(),
            truncated: false,
        };
        // Invalid timestamp serialised as a `#<huge>` line
        // that reparses as a command; merge already treated
        // it as absent, serialise did not.
        assert_eq!(
            serialise(std::slice::from_ref(&entry), HistoryFormat::Bash),
            "ls\n"
        );
        let zsh = serialise(std::slice::from_ref(&entry), HistoryFormat::ZshExtended);
        assert!(!zsh.contains(&MAX_TIMESTAMP.to_string()), "{zsh}");
        assert!(!zsh.contains(&u64::MAX.to_string()), "{zsh}");
        let fish = serialise(std::slice::from_ref(&entry), HistoryFormat::Fish);
        assert!(!fish.contains("when:"), "{fish}");
        // Paths past the per-entry parser cap (16) retained
        // and estimated whole.
        assert!(fish.matches("    - ").count() <= 16);
        let plan = export_plan(std::slice::from_ref(&entry), HistoryFormat::Fish);
        assert!(plan.estimated_bytes < 4096, "{}", plan.estimated_bytes);
    }

    #[test]
    fn proof16_osc52_code_clamp_and_response_truncation() {
        use crate::osc52::{build_query_response, Selection, HARD_MAX_DECODED_BYTES};
        // Numbered(9) clamped to '7': a forged selection
        // silently retargeted cut buffer 7 (proof15 fixed
        // the evaluate/response paths, not code() itself).
        assert_ne!(Selection::Numbered(9).code(), '7');
        assert_ne!(Selection::Numbered(200).code(), '7');
        // Oversized clipboard text truncated into a reply
        // claiming to be the whole clipboard.
        let huge = "x".repeat(HARD_MAX_DECODED_BYTES + 1);
        assert!(build_query_response(Selection::Clipboard, &huge).is_empty());
    }

    // --- Supplement (late-audit handoffs) ---

    #[test]
    fn proof16s_osc52_selection_code_no_clamp() {
        use crate::osc52::Selection;
        // Numbered(8..=255) clamped to '7': distinct cut
        // buffers aliased onto buffer 7 for any host
        // dispatching/logging via code().
        assert_eq!(Selection::Numbered(7).code(), '7');
        assert_eq!(Selection::Numbered(8).code(), '\0');
        assert_eq!(Selection::Numbered(255).code(), '\0');
        assert_eq!(Selection::Clipboard.code(), 'c');
    }

    #[test]
    fn proof16s_kitty_response_forged_quiet_refused() {
        use crate::graphics::{kitty_response, parse_kitty};
        // Forged quiet > 2 fell through to "reply always"
        // (fail-open) and echoed a forged image id.
        let mut cmd = parse_kitty(b"Ga=t,f=32,s=1,v=1;AAAAAA==").unwrap();
        assert!(kitty_response(&cmd, Ok(())).is_some());
        cmd.quiet = 3;
        cmd.image_id = Some(u32::MAX);
        assert_eq!(kitty_response(&cmd, Ok(())), None);
    }

    #[test]
    fn proof16s_history_slowest_secret_evasion() {
        use crate::history_analytics::{analyze, CommandRecord};
        // Marker check ran on the raw command, then
        // sanitize stripped the hidden char: the cleaned
        // secret was displayed. Credential shapes with no
        // marker word were echoed too.
        let secret = "hunter2value";
        let records: Vec<CommandRecord> = [
            format!("export pass\u{200b}word={secret}"),
            format!("sshpass -p {secret} ssh host"),
            format!("curl -u admin:{secret} https://example.com"),
            format!("git clone https://user:{secret}@example.com/repo"),
        ]
        .into_iter()
        .map(|command| CommandRecord {
            command: Some(command),
            exit_code: Some(0),
            duration_ms: Some(1000),
        })
        .collect();
        let stats = analyze(&records, 10);
        for (shown, _) in &stats.slowest {
            assert!(!shown.contains(secret), "slowest leaks: {shown}");
        }
    }

    #[test]
    fn proof16s_program_of_secret_and_quoted_assignment() {
        use crate::command_analytics::program_name;
        use crate::history_analytics::program_of;
        // program_of bypassed the secret-marker check its
        // sibling program_name applies; the extractor
        // invented a program from inside a quoted
        // assignment value.
        assert_eq!(program_of("secret-prog x"), None);
        assert_ne!(program_name("FOO=\"a b\" prog").as_deref(), Some("b"));
        assert_eq!(program_of("ls -la").as_deref(), Some("ls"));
    }

    #[test]
    fn proof16s_macro_redact_summary_forged() {
        use crate::macro_plan::MacroPlan;
        use crate::redact::{summary, Redaction, RedactionReport, SecretKind};
        let plan = MacroPlan {
            name: format!("\u{1b}]8;;evil\u{7}{}", "a".repeat(5000)),
            trigger: None,
            steps: Vec::new(),
            total_text_bytes: 0,
            total_delay_ms: 0,
            submits_command: false,
            warnings: Vec::new(),
        };
        let text = plan.summary();
        assert!(!text.contains('\u{1b}'), "summary echoes escapes: {text:?}");
        assert!(text.len() < 512, "summary unbounded: {}", text.len());
        let report = RedactionReport {
            text: String::new(),
            redactions: vec![Redaction {
                kind: SecretKind::KeywordValue,
                start: 0,
                len: 1,
                placeholder: None,
            }],
            by_kind: vec![("\u{1b}[31mevil", 1)],
            input_chars: 10,
            truncated: false,
            stripped_controls: 0,
        };
        let text = summary(&report);
        assert!(!text.contains('\u{1b}'), "summary echoes escapes: {text:?}");
    }

    #[test]
    fn proof16s_search_forged_spans_and_step() {
        use crate::search::{highlight_spans, spans_on_line, step, HighlightSpan, SearchMatch};
        // Forged match length merged every later span and
        // minted an unbounded paint range; spans_on_line
        // trusted sorted input; step clamped a stale
        // current into wrong navigation.
        let matches = [
            SearchMatch {
                line: 0,
                col: 0,
                len: usize::MAX,
            },
            SearchMatch {
                line: 0,
                col: 10,
                len: 2,
            },
        ];
        let spans = highlight_spans(&matches, None);
        assert!(
            spans.iter().all(|s| s.end - s.start <= 100_000),
            "unbounded span: {spans:?}"
        );
        let unsorted = [
            HighlightSpan {
                line: 2,
                start: 0,
                end: 1,
                current: false,
            },
            HighlightSpan {
                line: 0,
                start: 0,
                end: 1,
                current: false,
            },
        ];
        // Proof 19 supersedes the first-contiguous-run
        // fallback: unsorted input refuses with empty
        // rather than silently omitting later spans.
        assert!(spans_on_line(&unsorted, 0).is_empty());
        let m = [
            SearchMatch {
                line: 0,
                col: 0,
                len: 1,
            },
            SearchMatch {
                line: 1,
                col: 0,
                len: 1,
            },
        ];
        assert_eq!(step(&m, Some(99), true), None);
        assert_eq!(step(&m, Some(0), true), Some(1));
    }

    #[test]
    fn proof16s_debug_remaining_content_surfaces() {
        use crate::graphics::parse_kitty;
        use crate::links::Osc8;
        use crate::profile_import::ImportedProfile;
        use crate::shell_integration::{MarkKind, ShellMark};
        let secret = "hunter2secret";
        let mut shell = crate::shell_integration::ShellIntegration::new();
        assert!(shell.on_osc("133;A", 0, 0));
        assert!(shell.on_osc(&format!("133;E;export TOKEN={secret}"), 1, 0));
        let block = &shell.blocks()[0];
        assert!(!format!("{block:?}").contains(secret), "{block:?}");
        let mark = ShellMark {
            kind: MarkKind::CommandLine,
            exit_code: None,
            prompt_kind: None,
            command: Some(format!("export TOKEN={secret}")),
            cwd: None,
        };
        assert!(!format!("{mark:?}").contains(secret));
        let profile = ImportedProfile {
            name: "x".into(),
            command: vec!["curl".into(), secret.into()],
            cwd: None,
            source: "test",
        };
        assert!(!format!("{profile:?}").contains(secret));
        let mut cmd = parse_kitty(b"Ga=t,f=32,s=1,v=1;AAAAAA==").unwrap();
        cmd.payload_b64 = secret.to_string();
        assert!(!format!("{cmd:?}").contains(secret));
        let link = Osc8 {
            params: String::new(),
            uri: format!("https://user:{secret}@example.com"),
        };
        assert!(!format!("{link:?}").contains(secret));
    }

    #[test]
    fn proof16s_ssh_match_criteria_and_forward_caps() {
        use crate::ssh_config::{
            parse_forward, resolve, Block, BlockKind, ForwardKind, ResolveContext, SshConfig,
        };
        // A forged Match block minted one warning per
        // criterion token, unbounded; parse_forward split
        // an unbounded value whole.
        let config = SshConfig {
            includes: Vec::new(),
            blocks: vec![Block {
                kind: BlockKind::Match(vec!["canonical".to_string(); 10_000]),
                options: Vec::new(),
                line: 1,
            }],
        };
        let eff = resolve(&config, "host", &ResolveContext::default());
        assert!(
            eff.warnings.len() <= 32,
            "{} warnings minted",
            eff.warnings.len()
        );
        let huge = format!("8080 localhost:80{}", " ".repeat(100_000));
        assert_eq!(parse_forward(ForwardKind::Local, &huge), None);
        assert!(parse_forward(ForwardKind::Local, "8080 localhost:80").is_some());
    }
}
