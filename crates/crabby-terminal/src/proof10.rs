//! Proof/depth round 10: seams rounds 2–9 left behind.
//!
//! The capability model let absence of evidence erase proof:
//! `Support::No.merge(Unknown)` upgraded a query-proven "not
//! recognised" back to `Unknown`, TERM family detection was a
//! substring match (`notkitty` advertised kitty graphics and
//! OSC 52 clipboard), XTVERSION parsing accepted any bare text
//! as a terminal name, DECRQM accepted `+2026` and mode numbers
//! past the registry cap, DA2 silently dropped extra fields,
//! and negotiation treated a whitespace-only fallback as a
//! degradation plan. The OSC 52 gate allowed forged requests
//! with no selection (or `Numbered(99)`, which `code()` clamps
//! to cut-buffer 7), let an unfocused pane silently *clear* the
//! clipboard while a set needed confirmation, and passed
//! bidi/hidden-format clipboard text without a word. Window-op
//! planning could return `Apply` geometry past the policy pixel
//! caps (huge forged cell size, min>max policy), claimed a
//! zero-size resize applied, and answered `CSI 14;2t` (window
//! pixels) with the text-area size. Mode `apply_change` had no
//! per-sequence cap (every sibling caps at 32) and `save`
//! counted duplicate ids twice. Terminfo `use=` resolution had
//! no work budget (forged/diamond `use=` graphs re-clone caps
//! exponentially), its summary echoed a forged primary name
//! raw, and numeric caps accepted `+5`/`005` spellings infocmp
//! never emits. Colour-scheme parsing silently last-wins'd
//! duplicate slots (aliases included) and a forged empty/NaN
//! `SchemeReport` claimed to pass. History export planned for
//! more entries than serialise writes, one fish entry's paths
//! blew past the byte cap unchecked, and negative timestamps
//! serialised into records that reparse as commands.
//! Announcements claimed an unknown exit code was a success
//! and returned unsanitised command/tab text to direct
//! speakers. The OSC 8 registry fabricated spans from
//! backwards/duplicate `row_break` hooks, and selection
//! extraction ignored its column cap outside block mode.
//!
//! The SSH planner formatted resolved jump user/hostnames
//! into the comma-separated `-J` list unchecked (a comma in
//! the hostname dialled a hop the plan never listed),
//! cumulative `SendEnv`/`SetEnv` silently first-wins'd, any
//! `/` made a socket forward, and warnings echoed hostile
//! keyword/value text raw. Terminfo `kbs` (backspace) claimed
//! to prove modifyOtherKeys. A truncated `find =` keybinding
//! line silently unbound Find, and `validate_binding` accepted
//! `JumpTab(0)` and non-canonical uppercase char keys. Fish
//! history duplicate `when:`/`paths:` fields erased/merged
//! silently, one marker-shaped line hijacked format detection
//! for a plain history, dotenv round-trips dropped explicit
//! unsets (resurrecting variables on overlay), and profile
//! import last-wins'd duplicate Alacritty keys, emptied args
//! before a trailing comment, and silently dropped non-string
//! VS Code args. The replay sanitiser kept `ESC Z` (DECID,
//! a query that injects a DA response) as a stateful escape
//! and kitty-keyboard push/pop/set as a benign edit. The
//! agent denylist judged the requested program name, not the
//! canonical path it resolved to, so a symlink named `helper`
//! pointing at a shell spawned the shell.

#[cfg(test)]
mod tests {
    #[test]
    fn support_unknown_never_erases_proven_no() {
        use crate::capabilities::{apply_decrqm, Capabilities, Feature, ModeStatus, Support};
        assert_eq!(Support::No.merge(Support::Unknown), Support::No);
        assert_eq!(Support::Unknown.merge(Support::No), Support::No);
        let mut caps = Capabilities::default();
        caps.observe(Feature::SynchronizedOutput, Support::No);
        // An unrecognised status value is no evidence; it must
        // not resurrect a mode the terminal disowned.
        apply_decrqm(&mut caps, 2026, ModeStatus::Other(9));
        assert_eq!(caps.get(Feature::SynchronizedOutput), Support::No);
        caps.observe(Feature::SynchronizedOutput, Support::Unknown);
        assert_eq!(caps.get(Feature::SynchronizedOutput), Support::No);
    }

    #[test]
    fn term_family_is_a_component_not_a_substring() {
        use crate::capabilities::{from_env, Feature, Support};
        let env = |term: &str| vec![("TERM".to_string(), term.to_string())];
        for term in ["notkitty", "kittyevil", "xterm-kittyevil", "fakexterm"] {
            let caps = from_env(&env(term));
            assert_eq!(
                caps.get(Feature::KittyGraphics),
                Support::Unknown,
                "{term} must not advertise kitty graphics"
            );
            assert_eq!(
                caps.get(Feature::ClipboardOsc52),
                Support::Unknown,
                "{term} must not advertise OSC 52"
            );
            if !term.starts_with("xterm-") {
                assert!(!caps.usable(Feature::BracketedPaste), "{term}");
            }
        }
        // Real spellings still match, component-wise.
        for term in ["xterm-kitty", "kitty", "kitty-256color"] {
            assert!(
                from_env(&env(term)).usable(Feature::KittyGraphics),
                "{term}"
            );
        }
        assert!(from_env(&env("xterm-256color")).usable(Feature::BracketedPaste));
        assert!(from_env(&env("foot-extra")).usable(Feature::Sixel));
        assert_eq!(
            from_env(&env("dumb-xterm")).get(Feature::BracketedPaste),
            Support::No,
            "a dumb component still means dumb"
        );
    }

    #[test]
    fn capability_responses_require_their_wire_shape() {
        use crate::capabilities::{parse_da2, parse_decrqm, parse_xtversion};
        // Bare text is not an XTVERSION response.
        assert_eq!(parse_xtversion(b"kitty(0.32.2)"), None);
        assert_eq!(parse_xtversion(b"hello"), None);
        assert_eq!(parse_xtversion(b"\x1bP>|kitty(0.32.2)"), None);
        assert!(parse_xtversion(b"\x1bP>|kitty(0.32.2)\x1b\\").is_some());
        // DECRQM numbers are canonical and in the mode domain.
        assert_eq!(parse_decrqm(b"\x1b[?+2026;1$y"), None);
        assert_eq!(parse_decrqm(b"\x1b[?2026;+1$y"), None);
        assert_eq!(parse_decrqm(b"\x1b[?02026;1$y"), None);
        assert_eq!(parse_decrqm(b"\x1b[?100000;1$y"), None);
        assert_eq!(parse_decrqm(b"\x1b[?2026;01$y"), None);
        assert!(parse_decrqm(b"\x1b[?2026;1$y").is_some());
        // ANSI form refused since proof24: its mode numbers
        // are not DEC modes and must not fold into features.
        assert_eq!(parse_decrqm(b"\x1b[4;2$y"), None);
        // DA2 is exactly three fields; extras are not dropped.
        assert_eq!(parse_da2(b"\x1b[>1;277;0;9c"), None);
        assert!(parse_da2(b"\x1b[>1;277;0c").is_some());
    }

    #[test]
    fn negotiation_whitespace_fallback_is_no_fallback() {
        use crate::capabilities::{negotiate, Capabilities, Feature, Negotiation, Requirement};
        let caps = Capabilities::default();
        let blank = [Requirement {
            feature: Feature::Undercurl,
            fallback: "  ",
        }];
        assert_eq!(
            negotiate(&caps, &blank),
            Negotiation::Unsupported(vec![Feature::Undercurl]),
            "blank fallback is hard-required"
        );
        let dup = [
            Requirement {
                feature: Feature::Undercurl,
                fallback: "",
            },
            Requirement {
                feature: Feature::Undercurl,
                fallback: "",
            },
        ];
        assert_eq!(
            negotiate(&caps, &dup),
            Negotiation::Unsupported(vec![Feature::Undercurl]),
            "duplicates list once"
        );
    }

    #[test]
    fn osc52_forged_and_unfocused_requests_fail_closed() {
        use crate::osc52::{
            evaluate, parse_osc52, Osc52Decision, Osc52Kind, Osc52Policy, Osc52Reason,
            Osc52Request, Selection,
        };
        let policy = Osc52Policy::default();
        // No selection at all: nothing to apply to.
        let empty = Osc52Request {
            selections: vec![],
            kind: Osc52Kind::Set(b"hi".to_vec()),
        };
        assert!(matches!(
            evaluate(&empty, &policy, true),
            Osc52Decision::Deny(_)
        ));
        // Numbered(99) would clamp to cut-buffer 7 in code().
        let permissive = Osc52Policy {
            allow_other_selections: true,
            allow_query: true,
            ..policy
        };
        let forged = Osc52Request {
            selections: vec![Selection::Numbered(99)],
            kind: Osc52Kind::Clear,
        };
        assert!(matches!(
            evaluate(&forged, &permissive, true),
            Osc52Decision::Deny(_)
        ));
        // Clearing is as destructive as setting: unfocused asks.
        let clear = parse_osc52("52;c;").unwrap();
        assert_eq!(
            evaluate(&clear, &policy, false),
            Osc52Decision::NeedsConfirmation(Osc52Reason::UnfocusedPane, None)
        );
        assert_eq!(evaluate(&clear, &policy, true), Osc52Decision::Allow(None));
        // Hidden-format / bidi / line-separator clipboard text
        // is not plain text a paste should silently carry.
        for text in ["a\u{202e}b", "a\u{13430}b", "a\u{2028}b", "a\u{feff}b"] {
            let req = Osc52Request {
                selections: vec![Selection::Clipboard],
                kind: Osc52Kind::Set(text.as_bytes().to_vec()),
            };
            assert!(
                matches!(evaluate(&req, &policy, true), Osc52Decision::Deny(_)),
                "{text:?} must be refused"
            );
        }
        // Legitimate joiners still pass.
        let ok = Osc52Request {
            selections: vec![Selection::Clipboard],
            kind: Osc52Kind::Set("a\u{200d}b".as_bytes().to_vec()),
        };
        assert!(matches!(
            evaluate(&ok, &policy, true),
            Osc52Decision::Allow(_)
        ));
    }

    #[test]
    fn window_plan_never_applies_past_policy_caps() {
        use crate::window_ops::{parse, plan, Plan, WindowGeometry, WindowOp, WindowPolicy};
        let policy = WindowPolicy {
            allow_manipulation: true,
            ..WindowPolicy::default()
        };
        // Forged huge cell size must not smuggle pixel geometry
        // past the policy caps via ResizeCells.
        let geometry = WindowGeometry {
            cell_width_px: 10_000,
            cell_height_px: 10_000,
            ..WindowGeometry::default()
        };
        match plan(
            WindowOp::ResizeCells { rows: 24, cols: 80 },
            &geometry,
            &policy,
        ) {
            Plan::Apply { geometry, clamped } => {
                assert!(geometry.width_px <= policy.max_width_px, "{geometry:?}");
                assert!(geometry.height_px <= policy.max_height_px, "{geometry:?}");
                assert!(clamped);
            }
            other => panic!("expected Apply, got {other:?}"),
        }
        // A policy whose minimum exceeds its maximum: the cap wins.
        let contradictory = WindowPolicy {
            allow_manipulation: true,
            min_cols: 100,
            max_cols: 10,
            min_rows: 50,
            max_rows: 5,
            ..WindowPolicy::default()
        };
        match plan(
            WindowOp::ResizeCells { rows: 24, cols: 80 },
            &WindowGeometry::default(),
            &contradictory,
        ) {
            Plan::Apply { geometry, .. } => {
                assert!(geometry.cols <= 10, "{geometry:?}");
                assert!(geometry.rows <= 5, "{geometry:?}");
            }
            other => panic!("expected Apply, got {other:?}"),
        }
        // Zero-size resize applies nothing; do not claim it did.
        assert!(plan(
            WindowOp::ResizeCells { rows: 0, cols: 0 },
            &WindowGeometry::default(),
            &policy,
        )
        .is_denied());
        assert!(plan(
            WindowOp::ResizePixels {
                height: 0,
                width: 0
            },
            &WindowGeometry::default(),
            &policy,
        )
        .is_denied());
        // CSI 14;2t asks for *window* pixels, not text-area
        // pixels; answering with the text area is a false reply.
        assert_eq!(parse(b"\x1b[14;2t"), None);
        assert_eq!(parse(b"\x1b[13;999t"), None);
        assert_eq!(parse(b"\x1b[14t"), Some(WindowOp::ReportTextAreaPixels));
        assert_eq!(parse(b"\x1b[13;2t"), Some(WindowOp::ReportPosition));
    }

    #[test]
    fn mode_apply_change_is_capped_and_save_counts_distinct() {
        use crate::mode_report::{
            apply_change, ModeChange, ModeId, ModeState, MAX_MODES_PER_SEQUENCE,
        };
        let mut state = ModeState::new();
        let ids = vec![ModeId::dec(2004); MAX_MODES_PER_SEQUENCE + 500];
        let outcomes = apply_change(&mut state, &ModeChange::Set(ids));
        assert_eq!(outcomes.len(), MAX_MODES_PER_SEQUENCE);
        let mut state = ModeState::new();
        assert_eq!(
            state.save(&[ModeId::dec(2004), ModeId::dec(2004), ModeId::dec(2026)]),
            2,
            "duplicate ids save one entry each"
        );
    }

    #[test]
    fn terminfo_use_resolution_is_budgeted_and_summary_is_safe() {
        use crate::terminfo::{parse_entry, resolve_use, summary, CapValue, Entry, ParseReport};
        use std::collections::BTreeMap;
        // Forged entry with a huge use= list: resolution must
        // stop at a work budget and say so, not clone caps
        // per repetition.
        let mut base = Entry::default();
        base.names.push("base".into());
        for i in 0..16 {
            base.caps
                .insert(format!("cap{i}"), CapValue::Str(vec![b'x'; 8]));
        }
        let mut db = BTreeMap::new();
        db.insert("base".to_string(), base);
        let mut entry = Entry::default();
        entry.names.push("mine".into());
        entry.uses = vec!["base".to_string(); 20_000];
        let (resolved, issues) = resolve_use(&entry, &db);
        assert!(resolved.caps.contains_key("cap0"));
        assert!(
            issues.iter().any(|i| i.contains("budget")),
            "expected a budget issue, got {issues:?}"
        );
        // A forged primary name never reaches the summary raw.
        let mut report = ParseReport::default();
        report.entry.names.push("evil\x1b[31m\u{202e}name".into());
        let text = summary(&report, "xterm");
        assert!(
            !text.contains('\x1b') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        // Numeric caps: only the spelling infocmp emits.
        for bad in ["cols#+80", "cols#080", "cols# 80", "cols#-0"] {
            let report = parse_entry(&format!("mine|desc,\n\t{bad},\n")).unwrap();
            assert_eq!(report.entry.num_cap("cols"), None, "{bad:?}");
            assert!(!report.issues.is_empty(), "{bad:?}");
        }
        let report = parse_entry("mine|desc,\n\tcols#80,\n").unwrap();
        assert_eq!(report.entry.num_cap("cols"), Some(80));
    }

    #[test]
    fn colour_scheme_duplicates_warn_and_forged_report_cannot_pass() {
        use crate::color_scheme::{parse_scheme, ColorCheck, Rgb, SchemeReport};
        let parsed = parse_scheme("background = #000000\nbg = #ffffff\n");
        assert_eq!(parsed.scheme.background, Rgb::WHITE, "last still wins");
        assert_eq!(parsed.applied, 1, "one distinct slot applied");
        assert!(
            parsed.warnings.iter().any(|w| w.contains("duplicate")),
            "{:?}",
            parsed.warnings
        );
        let empty = SchemeReport {
            checks: vec![],
            min_ratio: 4.5,
        };
        assert!(!empty.passes(), "no checks is not a pass");
        let nan = SchemeReport {
            checks: vec![ColorCheck {
                name: "evil\x1b[31m\u{202e}".into(),
                color: Rgb::WHITE,
                ratio: f32::NAN,
                passes: true,
            }],
            min_ratio: 4.5,
        };
        assert!(!nan.passes(), "a NaN ratio cannot pass");
        assert_eq!(nan.worst_ratio(), 0.0);
        let text = nan.summary();
        assert!(
            !text.contains('\x1b') && !text.contains('\u{202e}'),
            "{text:?}"
        );
    }

    #[test]
    fn history_export_plan_matches_serialise_and_caps_paths() {
        use crate::history_file::{
            export_plan, serialise, HistoryEntry, HistoryFormat, MAX_ENTRIES, MAX_HISTORY_BYTES,
        };
        let entry = |ts: Option<i64>| HistoryEntry {
            command: "ls".into(),
            started_at: ts,
            elapsed_secs: Some(1),
            paths: vec![],
            truncated: false,
        };
        let many: Vec<HistoryEntry> = (0..MAX_ENTRIES + 5).map(|_| entry(Some(1))).collect();
        let plan = export_plan(&many, HistoryFormat::ZshPlain);
        assert_eq!(plan.entries, MAX_ENTRIES);
        assert_eq!(plan.timestamps_lost, MAX_ENTRIES);
        // One fish entry with a huge path list must not blow
        // past the byte cap (the check used to run per entry).
        let mut fish = entry(Some(1));
        fish.paths = vec!["x".repeat(100); 300_000];
        let out = serialise(&[fish], HistoryFormat::Fish);
        assert!(
            out.len() <= MAX_HISTORY_BYTES + 256,
            "serialised {} bytes",
            out.len()
        );
        // Negative timestamps serialise as absent/zero, never
        // as a record that reparses as a command.
        let neg = entry(Some(-5));
        assert!(!serialise(&[neg.clone()], HistoryFormat::Bash).contains("#-5"));
        assert!(serialise(&[neg.clone()], HistoryFormat::ZshExtended).starts_with(": 0:"));
        assert!(!serialise(&[neg], HistoryFormat::Fish).contains("when: -"));
    }

    #[test]
    fn announcements_do_not_claim_unknown_exit_or_echo_raw_text() {
        use crate::announce::{command_finished, tab_activity, Politeness};
        let (text, politeness) = command_finished("make", None, None);
        assert!(
            !text.contains("finished") || text.contains("unknown"),
            "unknown exit claimed success: {text:?}"
        );
        assert_eq!(politeness, Politeness::Polite);
        let (text, _) = command_finished("evil\x1b]52;c;AAAA\u{202e}cmd", Some(0), None);
        assert!(
            !text.contains('\x1b') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        let (text, _) = tab_activity("evil\x1b[31m\u{202e}tab", true);
        assert!(
            !text.contains('\x1b') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        // A known success still reads as one.
        let (text, _) = command_finished("make", Some(0), None);
        assert!(text.contains("finished"), "{text:?}");
    }

    #[test]
    fn osc8_row_break_cannot_fabricate_spans() {
        use crate::osc8_registry::Osc8Registry;
        let mut reg = Osc8Registry::new();
        reg.open("", "https://example.com", 5, 0);
        // Backwards row_break (caller mishandled a scroll):
        // no span may be fabricated on an earlier row.
        reg.row_break(2, 80, 3);
        reg.close(3, 10);
        assert!(
            reg.spans().iter().all(|s| s.row >= 5),
            "fabricated spans: {:?}",
            reg.spans()
        );
        // Duplicate row_break for the same row records once.
        let mut reg = Osc8Registry::new();
        reg.open("", "https://example.com", 0, 0);
        reg.row_break(0, 80, 1);
        reg.row_break(0, 80, 1);
        reg.close(1, 5);
        assert_eq!(reg.spans().len(), 2, "{:?}", reg.spans());
    }

    #[test]
    fn selection_extract_honours_column_cap_outside_block_mode() {
        use crate::selection::{CellPos, PaneId, Selection, MAX_EXTRACT_COLS};
        let line = "x".repeat(MAX_EXTRACT_COLS + 5_000);
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(0, 0));
        sel.extend_to(CellPos::new(0, MAX_EXTRACT_COLS + 4_999));
        let (text, truncated) = sel.extract_capped(&[line]);
        assert!(truncated);
        assert_eq!(text.chars().count(), MAX_EXTRACT_COLS);
    }

    #[test]
    fn ssh_proxyjump_hop_cannot_inject_extra_hops() {
        use crate::ssh_config::{parse, plan_connection, ResolveContext};
        let ctx = ResolveContext {
            local_user: "me".into(),
            ..Default::default()
        };
        // A comma in the resolved hostname would make ssh dial
        // a second hop the plan never lists.
        for config in [
            "Host jump\n HostName evil.example,attacker@evil2.example\n User ops\nHost target\n ProxyJump jump\n",
            "Host jump\n HostName evil.example\n User a,evil@x\nHost target\n ProxyJump jump\n",
            "Host jump\n HostName evil.example:2222\n User ops\nHost target\n ProxyJump jump\n",
            "Host jump\n HostName evil.example\n User ops@evil\nHost target\n ProxyJump jump\n",
        ] {
            let report = parse(config);
            assert!(
                plan_connection(&report.config, "target", &ctx).is_err(),
                "hop injection accepted: {config:?}"
            );
        }
        // A clean hop still plans, IPv6 bracketed in the -J list.
        let report =
            parse("Host jump\n HostName jump.example\n User ops\nHost target\n ProxyJump jump\n");
        let plan = plan_connection(&report.config, "target", &ctx).unwrap();
        assert_eq!(plan.hops.len(), 1);
        assert!(plan.argv.iter().any(|a| a == "ops@jump.example"));
    }

    #[test]
    fn ssh_cumulative_extras_accumulate_and_forwards_validate() {
        use crate::ssh_config::{parse, parse_forward, resolve, ForwardKind, ResolveContext};
        let report = parse("Host x\n SendEnv A B\n SendEnv C\n SetEnv X=1\n SetEnv Y=2\n");
        let eff = resolve(&report.config, "x", &ResolveContext::default());
        let sendenv = eff.extras.get("sendenv").cloned().unwrap_or_default();
        assert!(
            sendenv.contains('A') && sendenv.contains('C'),
            "{sendenv:?}"
        );
        let setenv = eff.extras.get("setenv").cloned().unwrap_or_default();
        assert!(
            setenv.contains("X=1") && setenv.contains("Y=2"),
            "{setenv:?}"
        );
        // A '/' does not make a socket forward: each side must
        // be a port form or an absolute socket path.
        assert_eq!(
            parse_forward(ForwardKind::Local, "8080 example.com/notaport"),
            None
        );
        assert_eq!(
            parse_forward(ForwardKind::Local, "garbage/path also/garbage"),
            None
        );
        assert!(parse_forward(ForwardKind::Local, "8080 /tmp/sock").is_some());
        assert!(parse_forward(ForwardKind::Local, "/tmp/sock example.com:22").is_some());
        assert!(parse_forward(ForwardKind::Local, "8080 example.com:22").is_some());
    }

    #[test]
    fn ssh_warnings_do_not_echo_hostile_text() {
        use crate::ssh_config::{parse, resolve, ResolveContext};
        let report = parse("Host x\n Foo\u{202e}bar baz\n Port \u{1b}[31m99999\n");
        let eff = resolve(&report.config, "x", &ResolveContext::default());
        for message in report
            .warnings
            .iter()
            .chain(report.errors.iter())
            .map(|i| &i.message)
            .chain(eff.warnings.iter())
        {
            assert!(
                !message.contains('\u{1b}') && !message.contains('\u{202e}'),
                "warning echoes hostile text: {message:?}"
            );
        }
    }

    #[test]
    fn terminfo_kbs_does_not_prove_modify_other_keys() {
        use crate::capabilities::Feature;
        use crate::terminfo::{negotiate, parse_entry};
        let report = parse_entry("xterm|desc,\n\tkbs=^?, cols#80,\n").unwrap();
        let verdicts = negotiate(&report.entry);
        let mok = verdicts
            .iter()
            .find(|v| v.feature == Feature::ModifyOtherKeys)
            .unwrap();
        assert!(
            !mok.supported,
            "kbs (backspace) proves nothing about modifyOtherKeys"
        );
    }

    #[test]
    fn keybinding_empty_chord_is_an_error_not_an_unbind() {
        use crate::keybindings::{
            load_overrides, parse_overrides, validate_binding, Action, Binding, Chord, Key,
            Modifiers,
        };
        let (parsed, unbound) = parse_overrides("find =\n");
        assert_eq!(parsed.errors.len(), 1, "{parsed:?}");
        assert!(unbound.is_empty());
        let (table, problems) = load_overrides("find =\n");
        assert!(!problems.is_empty());
        assert!(
            table.iter().any(|b| b.action == Action::Find),
            "truncated line removed the Find binding"
        );
        // Explicit none still unbinds.
        let (_, unbound) = parse_overrides("find = none\n");
        assert_eq!(unbound, vec![Action::Find]);
        // Forged out-of-domain action / non-canonical char key.
        assert!(validate_binding(Binding {
            action: Action::JumpTab(0),
            chord: Chord::new(Modifiers::CTRL_SHIFT, Key::Char('t')),
        })
        .is_err());
        assert!(validate_binding(Binding {
            action: Action::JumpTab(10),
            chord: Chord::new(Modifiers::ALT, Key::Char('1')),
        })
        .is_err());
        assert!(validate_binding(Binding {
            action: Action::Find,
            chord: Chord::new(Modifiers::CTRL_SHIFT, Key::Char('T')),
        })
        .is_err());
    }

    #[test]
    fn fish_history_duplicate_fields_do_not_erase_or_merge() {
        use crate::history_file::{parse, HistoryFormat};
        let report = parse(
            b"- cmd: ls\n  when: 1700000000\n  when: garbage\n  paths:\n    - /a\n  paths:\n    - /b\n",
            Some(HistoryFormat::Fish),
        );
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].started_at, Some(1_700_000_000));
        assert_eq!(report.entries[0].paths, vec!["/a".to_string()]);
        assert!(report.malformed >= 1, "{report:?}");
    }

    #[test]
    fn dotenv_round_trip_preserves_unsets() {
        use crate::env_model::{parse_dotenv, EnvSet};
        let mut set = EnvSet::new();
        set.set("A", "1").unwrap();
        set.unset("OLD").unwrap();
        let text = set.to_dotenv(false);
        let back = parse_dotenv(&text);
        assert!(back.errors.is_empty(), "{:?}", back.errors);
        assert_eq!(back.set.get("A"), Some("1"));
        assert_eq!(back.set.unsets(), ["OLD".to_string()].as_slice());
        // A set after the unset marker wins, and vice versa.
        let back = parse_dotenv("# crabby-unset: OLD\nOLD=back\n");
        assert_eq!(back.set.get("OLD"), Some("back"));
        assert!(back.set.unsets().is_empty());
    }

    #[test]
    fn profile_import_duplicates_and_trailing_comments_are_honest() {
        use crate::profile_import::{import_alacritty, import_vscode};
        // Duplicate program key: a TOML error, not "no program".
        let report = import_alacritty("[shell]\nprogram = \"bash\"\nprogram = 123\n");
        assert!(
            report.skipped.iter().any(|s| s.contains("duplicate")),
            "{:?}",
            report.skipped
        );
        // Trailing comment after the args array is honoured.
        let report = import_alacritty("[shell]\nprogram = \"bash\"\nargs = [\"-l\"] # login\n");
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, vec!["bash", "-l"]);
        // VS Code: non-string args are noted, not silently
        // dropped; an empty first path candidate does not
        // block a usable later one.
        let report = import_vscode(
            "{\"terminal.integrated.profiles.linux\":{\"x\":{\"path\":\"bash\",\"args\":[\"-l\",123,null]}}}",
        );
        assert!(
            !report.skipped.is_empty()
                || report
                    .profiles
                    .first()
                    .is_some_and(|p| p.command.len() != 2),
            "non-string args silently dropped: {report:?}"
        );
        let report = import_vscode(
            "{\"terminal.integrated.profiles.linux\":{\"x\":{\"path\":[\"\",\"bash\"]}}}",
        );
        assert_eq!(report.profiles.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.profiles[0].command, vec!["bash"]);
    }

    #[test]
    fn history_format_detection_needs_the_marker_to_dominate() {
        use crate::history_file::{detect_format, parse, HistoryFormat};
        let bytes = b"ls\n- cmd: echo hi\npwd\n";
        assert_ne!(detect_format(bytes), HistoryFormat::Fish);
        let report = parse(bytes, None);
        assert_eq!(report.entries.len(), 3, "{report:?}");
        // A real fish file still detects as fish.
        assert_eq!(
            detect_format(b"- cmd: ls\n  when: 1700000000\n- cmd: pwd\n"),
            HistoryFormat::Fish
        );
    }

    #[test]
    fn replay_sanitiser_drops_identify_and_kitty_keyboard_state() {
        use crate::vt::{sanitize_for_replay, scan, ReplayPolicy, Risk, SequenceKind};
        // ESC Z (DECID) elicits a DA response on the input
        // stream: a query, not an escape to keep.
        let report = scan(b"\x1bZ");
        assert_eq!(report.sequences[0].kind, SequenceKind::Query);
        assert_eq!(report.max_risk(), Risk::Sensitive);
        assert_eq!(
            sanitize_for_replay(b"a\x1bZb", ReplayPolicy::default()),
            b"ab"
        );
        // Kitty keyboard push/pop/set (CSI >/= /< ... u) is
        // mode state a replay inherits, not a benign edit;
        // the query form is already Sensitive.
        for seq in [&b"\x1b[>1u"[..], b"\x1b[=1;1u", b"\x1b[<u"] {
            let report = scan(seq);
            assert_eq!(report.sequences[0].kind, SequenceKind::Mode, "{seq:?}");
        }
        // Plain CSI u (restore cursor / kitty key event form
        // in input) stays an edit.
        assert_eq!(scan(b"\x1b[u").sequences[0].kind, SequenceKind::Edit);
    }

    #[cfg(unix)]
    #[test]
    fn agent_denylist_checks_the_canonical_symlink_target() {
        use crate::agent::{AgentApi, AgentPermissions};
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-proof10-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bash = dir.join("bash");
        std::fs::write(&bash, b"not a real shell").unwrap();
        std::fs::set_permissions(&bash, std::fs::Permissions::from_mode(0o755)).unwrap();
        let helper = dir.join("helper");
        std::os::unix::fs::symlink(&bash, &helper).unwrap();
        let perms = AgentPermissions {
            can_execute: true,
            ..Default::default()
        };
        let mut api = AgentApi::empty(perms);
        let result = api.run_argv(helper.to_str().unwrap(), &[], None, true, 1_700_000_100);
        let _ = std::fs::remove_dir_all(&dir);
        let err = result.expect_err("symlink to a shell must be refused");
        assert!(err.contains("refusing"), "{err}");
    }
}
