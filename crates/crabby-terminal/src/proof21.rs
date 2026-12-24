//! Proof/depth round 21: hostile/false-ready seams rounds
//! 2-20 left behind, starting from proof20's candidate list
//! (host_osc notification-gate quadratic distinct-critical
//! fill and forged-ID examined bound; mux resize
//! ancestor-border fallback; history bash multiline
//! representability; cast summary echoing unaudited counts;
//! profile merge skipped-note starvation across reports)
//! plus a fresh audit slice. Seeded tests first, verified
//! failing on the proof-20 tree, then fixed fail-closed.
//! Chief-calls are listed in the commit body. Secret-shaped
//! fixtures are built at runtime from parts, never committed
//! as literals.

#[cfg(test)]
mod tests {
    #[test]
    fn proof21_host_osc_gate_distinct_critical_fill_is_not_quadratic() {
        use crate::host_osc::{
            Notification, NotificationGate, NotificationRefusal, NotificationSource, Urgency,
        };
        // Every evaluate() retained over and linearly scanned
        // the whole recent-identity store: filling it with
        // distinct critical notifications (which bypass the
        // rate limit) was O(n^2) in the store size.
        let mut gate = NotificationGate::new();
        let started = std::time::Instant::now();
        for i in 0..16_384 {
            let note = Notification {
                title: format!("t{i}"),
                body: String::new(),
                source: NotificationSource::Osc99,
                urgency: Urgency::Critical,
                id: None,
            };
            gate.evaluate(&note, false, 0).unwrap();
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "distinct-critical fill took {:?}",
            started.elapsed()
        );
        // Coalescing still works after the fill, and expiry
        // still frees the store.
        let dup = Notification {
            title: "t7".into(),
            body: String::new(),
            source: NotificationSource::Osc99,
            urgency: Urgency::Critical,
            id: None,
        };
        assert_eq!(
            gate.evaluate(&dup, false, 1),
            Err(NotificationRefusal::Duplicate)
        );
        gate.evaluate(&dup, false, 20_000).unwrap();
        // A forged over-long id is refused (examined-bounded).
        let forged = Notification {
            title: "x".into(),
            body: String::new(),
            source: NotificationSource::Osc99,
            urgency: Urgency::Normal,
            id: Some("y".repeat(1_000_000)),
        };
        assert_eq!(
            gate.evaluate(&forged, false, 20_001),
            Err(NotificationRefusal::Invalid)
        );
    }

    #[test]
    fn proof21_cast_summary_echoes_unaudited_and_chapters_dropped() {
        use crate::cast_playback::{summary, PlaybackPlan, PlaybackPolicy};
        use crate::recording::{CastEvent, EventKind};
        // proof20 made osc52_payloads a lower bound past the
        // audit-scan budget, but summary() never echoed the
        // unaudited count (or chapters_dropped), so osc52=N
        // read as a total and truncated stayed false.
        let events = vec![CastEvent {
            time_ms: 0,
            kind: EventKind::Output,
            data: "hi".into(),
        }];
        let mut plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        plan.audit.osc52_unaudited_events = 7;
        plan.audit.chapters_dropped = 3;
        let text = summary(&plan);
        assert!(text.contains("osc52_unaudited=7"), "{text}");
        assert!(text.contains("chapters_dropped=3"), "{text}");
        assert!(text.contains("truncated=true"), "{text}");
    }

    #[test]
    fn proof21_profile_merge_skipped_and_default_starvation() {
        use crate::profile_import::{merge_reports, ImportReport, ImportedProfile, MAX_PROFILES};
        let prof = |name: &str| ImportedProfile {
            name: name.into(),
            command: vec!["/bin/sh".into()],
            cwd: None,
            source: "kitty",
        };
        // The first report filled all 256 skipped-note slots;
        // the second report's note vanished with no omission
        // marker (validate saw exactly 256, not over).
        let a = ImportReport {
            profiles: vec![prof("A")],
            skipped: (0..300).map(|i| format!("note{i}")).collect(),
            default_profile: None,
        };
        let b = ImportReport {
            profiles: vec![prof("B")],
            skipped: vec!["important-b-note".into()],
            default_profile: Some("B".into()),
        };
        let merged = merge_reports(vec![a, b]);
        assert!(
            merged.skipped.iter().any(|s| s.contains("important-b")),
            "{:?}",
            merged.skipped.len()
        );
        assert_eq!(merged.default_profile.as_deref(), Some("B"));
        // A default naming a profile dropped by the merge cap
        // blocked the next report's surviving default, then
        // validation deleted it: no default at all.
        let full = ImportReport {
            profiles: (0..MAX_PROFILES).map(|i| prof(&format!("P{i}"))).collect(),
            skipped: vec![],
            default_profile: Some("P0".into()),
        };
        let extra = ImportReport {
            profiles: vec![prof("Extra")],
            skipped: vec![],
            default_profile: Some("Extra".into()),
        };
        let merged = merge_reports(vec![full, extra]);
        assert_eq!(merged.profiles.len(), MAX_PROFILES);
        assert_eq!(merged.default_profile.as_deref(), Some("P0"));
        // A default naming a profile dropped by the merge
        // cap (but valid within its own report) blocked a
        // later surviving default, then validation deleted
        // it: no default at all.
        let first = ImportReport {
            profiles: (0..200).map(|i| prof(&format!("P{i}"))).collect(),
            skipped: vec![],
            default_profile: None,
        };
        let second = ImportReport {
            profiles: (0..100).map(|i| prof(&format!("R{i}"))).collect(),
            skipped: vec![],
            default_profile: Some("R90".into()),
        };
        let third = ImportReport {
            profiles: vec![prof("P1")],
            skipped: vec![],
            default_profile: Some("P1".into()),
        };
        let merged = merge_reports(vec![first, second, third]);
        assert_eq!(
            merged.default_profile.as_deref(),
            Some("P1"),
            "dropped default must not block a surviving one"
        );
    }

    #[test]
    fn proof21_recording_scrub_unterminated_string_is_not_quadratic() {
        use crate::recording::scrub_osc52;
        // A non-clipboard string tail was held whole and
        // re-copied/rescanned every 64 KiB window: an
        // unterminated OSC 8 was quadratic despite proof20's
        // windowed-scan contract.
        let input = format!("\u{1b}]8;;{}", "a".repeat(8_000_000));
        let started = std::time::Instant::now();
        let scrubbed = scrub_osc52(&input);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "scrub took {:?}",
            started.elapsed()
        );
        assert_eq!(scrubbed.len(), input.len());
        // A terminated huge string still passes through, and a
        // clipboard sequence after it is still scrubbed.
        let input = format!(
            "\u{1b}]8;;{}\u{07}mid\u{1b}]52;c;cGF5bG9hZA==\u{07}tail",
            "a".repeat(200_000)
        );
        let scrubbed = scrub_osc52(&input);
        assert!(scrubbed.ends_with("midtail"), "len {}", scrubbed.len());
        assert!(!scrubbed.contains("cGF5"));
        // An aborting ESC inside the huge string resumes
        // scanning: a clipboard sequence there is scrubbed.
        let input = format!(
            "\u{1b}]8;;{}\u{1b}]52;c;cGF5bG9hZA==\u{07}tail",
            "a".repeat(200_000)
        );
        let scrubbed = scrub_osc52(&input);
        assert!(scrubbed.ends_with("tail"), "len {}", scrubbed.len());
        assert!(!scrubbed.contains("cGF5"));
    }

    #[test]
    fn proof21_recording_dropping_clipboard_is_not_false_ready() {
        use crate::recording::{parse_asciicast, CastHeader, InputPolicy, Recorder};
        // Mid-clipboard-string dropping state was invisible to
        // export and summary: both claimed a complete cast
        // while output was being discarded.
        let mut rec = Recorder::new(CastHeader::new(80, 24), InputPolicy::Omit, 0);
        rec.record_output(0, &format!("\u{1b}]52;c;{}", "A".repeat(20_000)));
        assert!(rec.summary().truncated, "{:?}", rec.summary());
        let exported = rec.export_asciicast();
        assert!(exported.contains("crabby_truncated\":true"), "{exported}");
        // Reimporting an export that declares truncation kept
        // no trace of it: round-trip false-ready.
        let parsed = parse_asciicast(&exported).unwrap();
        assert!(parsed.truncated);
        assert!(parsed.pending_clipboard_drop);
    }

    #[test]
    fn proof21_link_policy_visible_mismatch_file_mailto_bare_userinfo() {
        use crate::link_policy::{plan_link_open, Verdict};
        // Visible-text mismatch was skipped when the target
        // host was empty (file/mailto), and bare-form userinfo
        // (bank.example@evil.example) reduced to the real
        // host and passed.
        for (uri, visible) in [
            ("file:///home/user/notes.txt", "https://bank.example"),
            ("mailto:attacker@evil.example", "support@bank.example"),
            ("mailto:attacker@evil.example", "bank.example"),
            ("https://evil.example/", "bank.example@evil.example"),
        ] {
            assert_eq!(
                plan_link_open(uri, visible).verdict,
                Verdict::ConfirmFirst,
                "{uri} vs {visible}"
            );
        }
        // Matching visible text still opens.
        assert_eq!(
            plan_link_open("mailto:support@bank.example", "support@bank.example").verdict,
            Verdict::Open
        );
        assert_eq!(
            plan_link_open("https://evil.example/", "evil.example").verdict,
            Verdict::Open
        );
    }

    #[test]
    fn proof21_links_openable_executable_network_and_credentials() {
        use crate::links::is_openable_uri;
        // is_openable_uri green-lit executable and network
        // file URIs that link_policy confirms first, and
        // password-bearing https authorities.
        let password = ["hunter", "2"].concat();
        for uri in [
            "file:///tmp/evil.exe".to_string(),
            "file://attacker.example/share/x.txt".to_string(),
            format!("https://user:{password}@example.com/"),
            "mailto:a@b.co?subject=hi".to_string(),
        ] {
            assert!(!is_openable_uri(&uri), "{uri}");
        }
        assert!(is_openable_uri("file:///tmp/notes.txt"));
        assert!(is_openable_uri("file://localhost/tmp/notes.txt"));
        assert!(is_openable_uri("https://user@example.com/"));
    }

    #[test]
    fn proof21_links_bare_ipv6_and_line_col_overflow() {
        use crate::links::find_links;
        // bare_host_port only required a ':' in the bracketed
        // address, and an overflowing/zero line:col suffix was
        // consumed into the span but silently dropped.
        assert!(find_links("see [::::]:8080/x end").is_empty());
        assert!(find_links("see [12345::]:8080/x end").is_empty());
        assert_eq!(find_links("see [::1]:8080/x end").len(), 1);
        for line in [
            "src/main.rs:99999999999999999999999999",
            "src/main.rs:0",
            "src/main.rs:12:0",
            "src/main.rs(99999999999999999999999999)",
            "src/main.rs(0)",
        ] {
            let links = find_links(line);
            assert!(links.iter().all(|l| l.line.is_some()), "{line}: {links:?}");
        }
        let links = find_links("src/main.rs:12:3");
        assert_eq!(links[0].line, Some(12));
        assert_eq!(links[0].column, Some(3));
    }

    #[test]
    fn proof21_analytics_summary_forged_counts_consistent() {
        use crate::command_analytics::{analyse, DurationStats};
        // Summary clamped each count to total independently
        // and echoed the forged permille/durations verbatim:
        // "0 succeeded, 10 failed (100.0% success)".
        let mut report = analyse(&[]);
        report.total = 10;
        report.succeeded = 0;
        report.failed = 10;
        report.unknown_exit = 10;
        report.success_permille = Some(1000);
        report.durations = Some(DurationStats {
            count: 2,
            total_ms: 100,
            min_ms: 10,
            max_ms: 90,
            mean_ms: 50,
            median_ms: 999_999,
            p90_ms: 888_888,
        });
        let text = report.summary();
        assert!(text.contains("0.0% success"), "{text}");
        assert!(text.contains("0 unknown"), "{text}");
        assert!(!text.contains("999999"), "{text}");
        assert!(!text.contains("888888"), "{text}");
    }

    #[test]
    fn proof21_link_policy_forged_risks_and_visible_flood_bounded() {
        use crate::link_policy::{plan_link_open, summary, LinkPlan, Risk, Verdict};
        // summary() scanned a forged risks vec whole (the
        // 4096 fail-closed cap lived only in
        // effective_verdict), and an over-long whitespace
        // visible text was trimmed whole / read as no lie.
        let plan = LinkPlan {
            verdict: Verdict::Open,
            risks: vec![Risk::CleartextHttp; 100_000],
            parsed: None,
            display_host: String::new(),
        };
        let text = summary(&plan);
        assert!(text.contains("refuse"), "{text}");
        assert!(!text.contains("cleartext"), "{text}");
        assert!(plan.confirm_reasons().len() <= 2);
        let visible = " ".repeat(100_000);
        assert_eq!(
            plan_link_open("https://evil.example/", &visible).verdict,
            Verdict::ConfirmFirst
        );
    }

    #[test]
    fn proof21_mux_resize_ancestor_border_fallback() {
        use crate::mux_layout::{parse_layout, resize_pane, FocusDir};
        // The deepest border could only move 1 of 5 cells
        // (inner neighbour at 3, minimum 2), so proof20's
        // exact-delta rule refused outright — even though the
        // ancestor border moves the target by exactly 5.
        let mut root =
            parse_layout("41x24,0,0{20x24,0,0{16x24,0,0,1,3x24,17,0,2},20x24,21,0,3}").unwrap();
        resize_pane(&mut root, 1, FocusDir::Right, 5).unwrap();
        assert_eq!(root.find(1).unwrap().w, 21);
        assert_eq!(root.find(2).unwrap().w, 3);
        assert_eq!(root.find(3).unwrap().w, 15);
    }

    #[test]
    fn proof21_history_bash_zsh_multiline_representability() {
        use crate::history_file::{export_plan, parse, serialise, HistoryEntry, HistoryFormat};
        let entry = |command: &str| HistoryEntry {
            command: command.into(),
            started_at: None,
            elapsed_secs: None,
            paths: vec![],
            truncated: false,
        };
        // Bash plain has no multiline escaping in this crate's
        // parser: a two-line command serialised as two
        // entries, so the round trip lied.
        let entries = vec![entry("echo a\necho b"), entry("pwd")];
        let out = serialise(&entries, HistoryFormat::Bash);
        let back = parse(out.as_bytes(), Some(HistoryFormat::Bash));
        assert_eq!(back.entries.len(), 1, "{out:?}");
        assert_eq!(back.entries[0].command, "pwd");
        assert_eq!(export_plan(&entries, HistoryFormat::Bash).entries, 1);
        // Zsh: a line ending in an odd number of backslashes
        // before an embedded newline renders an even count,
        // which the parser reads as NOT a continuation: the
        // command split in two.
        let entries = vec![entry("echo a\\\necho b"), entry("pwd")];
        for target in [HistoryFormat::ZshPlain, HistoryFormat::ZshExtended] {
            let out = serialise(&entries, target);
            let back = parse(out.as_bytes(), Some(target));
            assert_eq!(back.entries.len(), 1, "{target:?}: {out:?}");
            assert_eq!(back.entries[0].command, "pwd");
            assert_eq!(export_plan(&entries, target).entries, 1);
        }
        // Even backslashes before the newline round-trip.
        let entries = vec![entry("echo a\\\\\necho b")];
        let out = serialise(&entries, HistoryFormat::ZshPlain);
        let back = parse(out.as_bytes(), Some(HistoryFormat::ZshPlain));
        assert_eq!(back.entries.len(), 1, "{out:?}");
        assert_eq!(back.entries[0].command, "echo a\\\\\necho b");
    }

    #[test]
    fn proof21_search_regex_whole_word_not_quadratic() {
        use crate::search::{find_matches_reported, CaseMode, SearchOptions};
        // A long a+ match rejected by the preceding word char
        // resumed at start+1 and rescanned to end of line:
        // quadratic despite the examined-chars budget.
        let lines = vec![format!("x{} ", "a".repeat(19_998))];
        let opts = SearchOptions {
            case: CaseMode::Sensitive,
            whole_word: true,
            regex: true,
        };
        let started = std::time::Instant::now();
        let report = find_matches_reported(&lines, "a+", opts).unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "search took {:?}",
            started.elapsed()
        );
        assert!(report.matches.is_empty());
        assert!(!report.truncated);
    }

    #[test]
    fn proof21_vt_geometry_overlong_csi_does_not_resync_as_text() {
        use crate::vt_geometry::VtGeometry;
        // feed_csi rejected after 513 parameter bytes and
        // returned mid-sequence; the remaining digits and
        // final byte were then printed as text.
        let mut g = VtGeometry::new(80, 24);
        g.feed(format!("\u{1b}[{}A", "1".repeat(600)).as_bytes());
        assert_eq!((g.row, g.col), (0, 0));
        // A following ordinary sequence still works.
        g.feed(b"\x1b[3C");
        assert_eq!(g.col, 3);
    }

    #[test]
    fn proof21_scrollback_index_fold_expansion_and_merge_cap() {
        use crate::scrollback_index::{QueryPlan, ScrollbackIndex, MAX_INDEXED_LINES};
        // Index folding mapped İ to plain i while the query
        // folds to i + combining dot: the trigram was absent
        // and plan_query falsely narrowed to no candidates.
        let mut ix = ScrollbackIndex::new();
        ix.append_line("İstanbul");
        assert_ne!(
            ix.plan_query("i\u{307}stanbul"),
            QueryPlan::Candidates(vec![])
        );
        // Merging two at-cap indexes doubled past the cap
        // with degraded=false.
        let mut a = ScrollbackIndex::new();
        let mut b = ScrollbackIndex::new();
        for _ in 0..MAX_INDEXED_LINES {
            a.append_line("");
            b.append_line("");
        }
        a.merge(&b);
        assert!(
            a.stats().lines_indexed <= MAX_INDEXED_LINES || a.stats().degraded,
            "{:?}",
            a.stats()
        );
        assert!(matches!(a.plan_query("abc"), QueryPlan::ScanAll { .. }));
    }

    #[test]
    fn proof21_selection_block_budget_charges_only_iterated() {
        use crate::selection::{CellPos, PaneId, Selection};
        // Each short row was charged first_col examined chars
        // even though iteration stops at the line end.
        let mut s = Selection::start_block(PaneId::Primary, CellPos::new(0, 1_000_000));
        s.extend_to(CellPos::new(20, 1_000_000));
        let lines = vec!["hi".to_string(); 21];
        assert_eq!(s.extract_capped(&lines), ("\n".repeat(20), false));
    }

    #[test]
    fn proof21_regex_posix_class_negation_and_unknown_refused() {
        use crate::regex::Regex;
        // [[:^alpha:]] and [[:foo:]] silently became literal
        // classes instead of negated-POSIX or a compile error.
        assert!(Regex::new("[[:^alpha:]]", false).is_err());
        assert!(Regex::new("[[:foo:]]", false).is_err());
        assert!(Regex::new("[[:alpha:]]", false).is_ok());
    }

    #[test]
    fn proof21_charset_designation_intermediate_refused() {
        use crate::charset::parse_designation;
        // Non-% intermediates were accepted as Unsupported
        // despite the documented refusal.
        assert_eq!(parse_designation(b"\x1b(!B"), None);
        assert_eq!(parse_designation(b"\x1b) B"), None);
        assert!(parse_designation(b"\x1b(B").is_some());
    }

    #[test]
    fn proof21_vt_string_payload_for_query_mode_sgr_osc() {
        use crate::vt::{scan, SequenceKind};
        // string_payload omitted Query/Mode/Sgr kinds, so OSC
        // colour queries, progress and text-size sequences
        // reported an empty payload.
        for (input, kind, payload) in [
            (&b"\x1b]10;?\x07"[..], SequenceKind::Query, &b"10;?"[..]),
            (
                &b"\x1b]9;4;1;50\x07"[..],
                SequenceKind::Mode,
                &b"9;4;1;50"[..],
            ),
            (
                &b"\x1b]66;s=2;hi\x07"[..],
                SequenceKind::Sgr,
                &b"66;s=2;hi"[..],
            ),
        ] {
            let report = scan(input);
            assert_eq!(report.sequences[0].kind, kind, "{input:?}");
            assert_eq!(report.sequences[0].string_payload(input), payload);
        }
    }

    #[test]
    fn proof21_width_trailing_zwj_does_not_inflate() {
        use crate::width::{str_width, Ambiguous};
        // A trailing ZWJ joins nothing but its cluster was
        // charged double width for merely containing ZWJ.
        assert_eq!(str_width("ab\u{200d}", Ambiguous::Narrow), 2);
        assert_eq!(str_width("\u{200d}", Ambiguous::Narrow), 0);
    }

    #[test]
    fn proof21_ssh_nested_proxyjump_order() {
        use crate::ssh_config::{parse, plan_connection, ResolveContext};
        // Nested ProxyJump hops were dialled in reverse:
        // bastion before the outer hop needed to reach it.
        let report = parse(
            "Host target\n ProxyJump bastion\nHost bastion\n HostName bastion.example.com\n ProxyJump outer\nHost outer\n HostName outer.example.com\n",
        );
        let ctx = ResolveContext {
            local_user: "remy".into(),
            local_host: "laptop".into(),
            home_dir: "/home/remy".into(),
        };
        let plan = plan_connection(&report.config, "target", &ctx).unwrap();
        let hops: Vec<&str> = plan.hops.iter().map(|h| h.hostname.as_str()).collect();
        assert_eq!(hops, vec!["outer.example.com", "bastion.example.com"]);
        assert!(plan.argv.windows(2).any(|w| w[0] == "-J"
            && w[1].contains("outer.example.com")
            && w[1].find("outer").unwrap() < w[1].find("bastion").unwrap()));
    }

    #[test]
    fn proof21_ssh_resolve_forged_config_not_quadratic() {
        use crate::ssh_config::{resolve, Block, BlockKind, ResolveContext, SshConfig, SshOption};
        // seen: Vec + linear any() per option made a forged
        // config (caps are per-block, product unbounded)
        // quadratic in total options.
        let config = SshConfig {
            blocks: (0..32)
                .map(|b| Block {
                    kind: BlockKind::Global,
                    options: (0..256)
                        .map(|i| SshOption {
                            keyword: format!("aaaaaaaa{b:03}{i:06}"),
                            value: "v".into(),
                            line: 1,
                        })
                        .collect(),
                    line: 1,
                })
                .collect(),
            includes: vec![],
        };
        let ctx = ResolveContext::default();
        let started = std::time::Instant::now();
        let _ = resolve(&config, "host", &ctx);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "resolve took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof21_mux_kill_window_keeps_active_identity() {
        use crate::mux_layout::{Rect, Session};
        // Killing a window left of the active one left the
        // index unchanged, silently activating the next
        // window instead.
        let mut s = Session::new("s", Rect::new(80, 24, 0, 0)).unwrap();
        s.new_window("b", Rect::new(80, 24, 0, 0)).unwrap();
        s.new_window("c", Rect::new(80, 24, 0, 0)).unwrap();
        s.select_window(1).unwrap();
        s.kill_window(0).unwrap();
        assert_eq!(s.windows[s.active_window].name, "b");
        // Killing the active window itself still clamps.
        s.kill_window(s.active_window).unwrap();
        assert_eq!(s.windows[s.active_window].name, "c");
    }

    #[test]
    fn proof21_shell_integration_dangling_block_closed_by_prompt() {
        use crate::shell_integration::ShellIntegration;
        // A block with B but no C (Ctrl-C at prompt) stayed
        // open forever when the next prompt arrived.
        let mut si = ShellIntegration::new();
        si.on_osc("133;A", 0, 0);
        si.on_osc("133;B", 0, 0);
        si.on_osc("133;A", 5, 0);
        assert_eq!(si.blocks().len(), 2);
        assert_eq!(si.blocks()[0].end_line, Some(4));
    }

    #[test]
    fn proof21_persistence_save_refuses_unrepresentable_title_cwd() {
        use crate::persistence::{SessionState, TabState};
        use crate::profiles::ProfileKind;
        // save_to returned Ok while sanitising a newline
        // title to a different title, and a NUL cwd to empty.
        let dir = std::env::temp_dir().join(format!("crabby-proof21-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("session.txt");
        let _ = std::fs::remove_file(&path);
        let state = SessionState::new(
            vec![TabState {
                profile: ProfileKind::Bash,
                cwd: "/tmp".into(),
                title: "a\nb".into(),
                custom_title: true,
            }],
            0,
        );
        assert!(state.save_to(&path).is_err());
        assert!(!path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let state = SessionState::new(
                vec![TabState {
                    profile: ProfileKind::Bash,
                    cwd: std::ffi::OsString::from_vec(b"/tmp/a\0b".to_vec()).into(),
                    title: String::new(),
                    custom_title: false,
                }],
                0,
            );
            assert!(state.save_to(&path).is_err());
            assert!(!path.exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof21_snippets_trailing_newline_round_trip() {
        use crate::snippets::{Snippet, SnippetLibrary};
        // Trailing newlines (execution-relevant: submit
        // twice) were lost on reload with no error.
        let mut lib = SnippetLibrary::new();
        lib.add(Snippet::new("x", "echo a\n\n").unwrap()).unwrap();
        let (back, errors) = SnippetLibrary::from_text(&lib.to_text());
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(back.get("x").unwrap().body, "echo a\n\n");
    }

    #[test]
    fn proof21_env_cmd_unrepresentable_value_refused_not_rewritten() {
        use crate::drop_quote::ShellDialect;
        use crate::env_model::EnvSet;
        // to_shell(Cmd) silently rewrote " % ! and newlines
        // into a paste-ready block setting a different value.
        let mut env = EnvSet::new();
        env.set("K", "a\"b%c!d\ne").unwrap();
        env.set("OK", "plain").unwrap();
        let out = env.to_shell(ShellDialect::Cmd, false);
        assert!(!out.contains("set \"K="), "{out}");
        assert!(out.contains("refused"), "{out}");
        assert!(out.contains("set \"OK=plain\""), "{out}");
    }

    #[test]
    fn proof21_osc8_sentinel_span_and_evict_grouping() {
        use crate::osc8_registry::{Osc8Registry, RegistryEvent};
        // A sentinel-ended span starting past the column cap
        // matched nowhere, not even at its start.
        let mut reg = Osc8Registry::new();
        reg.open("", "https://example.com", 0, 2000);
        reg.close(1, 10);
        assert!(reg.group_at(0, 2000).is_some());
        // evict_before(0) (evicting nothing) destroyed the
        // explicit-id group mapping of a zero-width link.
        let mut reg = Osc8Registry::new();
        let RegistryEvent::Opened { group: first, .. } =
            reg.open("id=x", "https://example.com", 0, 0)
        else {
            panic!("expected Opened")
        };
        reg.close(0, 0);
        reg.evict_before(0);
        let RegistryEvent::Opened { group: second, .. } =
            reg.open("id=x", "https://example.com", 1, 0)
        else {
            panic!("expected Opened")
        };
        assert_eq!(first, second);
    }

    #[test]
    fn proof21_announce_future_dated_survives_clock_regression() {
        use crate::announce::{AnnounceCategory, Announcer, Politeness};
        // A future-dated announcement (clock stepped back)
        // was pruned as expired.
        let mut a = Announcer::new();
        a.announce(
            "urgent",
            Politeness::Assertive,
            AnnounceCategory::Bell,
            10_000,
        );
        assert!(a.next(0).is_some());
    }

    #[test]
    fn proof21_kitty_continuation_and_png_payload_validated() {
        use crate::graphics::{parse_kitty, KittyAssembler};
        // Payload smuggled onto a delete via continuation
        // chunks assembled as a ready delete carrying bytes.
        let mut asm = KittyAssembler::new();
        assert!(asm
            .feed(parse_kitty(b"Ga=d,d=A,m=1;").unwrap())
            .unwrap()
            .is_none());
        assert!(asm.feed(parse_kitty(b"Gm=0;AAAA").unwrap()).is_err());
        // A delete spec on a continuation chunk was swallowed.
        let mut asm = KittyAssembler::new();
        assert!(asm
            .feed(parse_kitty(b"Ga=T,f=24,s=1,v=1,m=1;AAAA").unwrap())
            .unwrap()
            .is_none());
        assert!(parse_kitty(b"Gm=0,d=A;AA==").is_err());
        // Non-PNG payload parsed as a ready f=100 transmission.
        assert!(parse_kitty(b"Ga=T,f=100;AAAA").is_err());
    }

    #[test]
    fn proof21_input_alt_screen_layers_and_default_cursor() {
        use crate::input::{InputModes, MouseEncoding, MouseTracking};
        // 47/1047/1049 shared one bool: resetting 47 dropped
        // the still-set 1049 (mouse modes already layer).
        let mut modes = InputModes::new();
        modes.apply_dec_mode(47, true);
        modes.apply_dec_mode(1049, true);
        modes.apply_dec_mode(47, false);
        assert!(modes.alternate_screen);
        assert_eq!(modes.decrqm_status(1049), 1);
        assert_eq!(modes.decrqm_status(47), 2);
        // Derived Default had cursor_visible=false, unlike
        // power-on/new().
        assert!(InputModes::default().cursor_visible);
        // Forged pub mouse fields: DECRQM disagreed with the
        // encoder about whether tracking was set.
        let mut modes = InputModes::new();
        modes.mouse_tracking = MouseTracking::AnyEvent;
        modes.mouse_encoding = MouseEncoding::Sgr;
        assert_eq!(modes.decrqm_status(1003), 1);
        assert_eq!(modes.decrqm_status(1006), 1);
    }

    #[test]
    fn proof21_remote_session_ipv6_literal_validated() {
        use crate::remote_session::parse_target;
        // Bracketed hosts were charset-checked only: invalid
        // IPv6 literals parsed as ready targets.
        for bad in ["[:]", "[%]", "[12345::]", "[::ffff:999.1.1.1]"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        assert!(parse_target("[::1]").is_ok());
        assert!(parse_target("user@[2001:db8::1]:2222").is_ok());
    }

    #[test]
    fn proof21_history_overlong_command_not_representable() {
        use crate::history_file::{export_plan, parse, serialise, HistoryEntry, HistoryFormat};
        // A command past the parser's line/command caps was
        // counted representable, serialised whole, and
        // reparsed as nothing (or truncated): plan lied.
        let entry = HistoryEntry {
            command: "x".repeat(100_000),
            started_at: None,
            elapsed_secs: None,
            paths: vec![],
            truncated: false,
        };
        for target in [
            HistoryFormat::Bash,
            HistoryFormat::ZshPlain,
            HistoryFormat::Fish,
        ] {
            assert_eq!(export_plan(std::slice::from_ref(&entry), target).entries, 0);
            let out = serialise(std::slice::from_ref(&entry), target);
            assert!(parse(out.as_bytes(), Some(target)).entries.is_empty());
        }
    }
}
