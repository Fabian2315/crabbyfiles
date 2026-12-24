//! Proof/depth round 5: the seams rounds 2–4 left behind.
//!
//! Rounds 2–3 built one shared hidden/spoof-format set
//! ([`crate::proof2::is_hidden_format`] /
//! [`crate::proof3::is_spoof_format`]) and wired it into the
//! surfaces audited then (notifications, keybindings, links,
//! paste, drop). This round audited the *other* sanitizers and
//! found the old narrow copies — or control-only checks —
//! still live on host-facing text: tab titles, bookmark
//! labels, history/command display, the a11y review buffer,
//! window-op titles, HTML export, status-line text, redacted
//! output, agent-returned text, IME screening, cast chapter
//! labels, trigger/snippet names, image filenames, persisted
//! titles, prompt fields, recording headers, the CLI
//! profile-import report, OSC titles, transcript export,
//! copy-mode snapshots, OSC 66 sized text, mux/tmux names,
//! shell-integration commands and colour-scheme warnings.
//! They kept e.g. U+061C, U+206A–206F,
//! tag characters and shorthand format controls (text that
//! renders as something other than what it is), while several
//! also stripped ZWJ/ZWNJ and variation selectors, breaking
//! legitimate emoji and script orthography.
//!
//! It also fixes false-ready sends (a tab with no PTY reported
//! mouse/focus/key/paste as sent), IME candidate arithmetic
//! panics on extreme deltas and forged lists, the session
//! env var bypassing the shared `config_env` grammar, and
//! HTML-export link checks weaker than `link_policy`.

#[cfg(test)]
mod tests {
    use crate::ime_plan::{CandidateList, LabelStyle, Preedit, Segment};
    use crate::profiles::ProfileKind;
    use crate::session::TabSession;
    use std::path::Path;

    /// Spoof-format characters every host-facing sanitizer
    /// must drop: arabic letter mark, deprecated format
    /// controls, tag characters, shorthand/musical format
    /// controls, Mongolian free variation selectors, soft
    /// hyphen, grapheme joiner, Hangul fillers, interlinear
    /// annotation anchors.
    const SPOOF: &[char] = &[
        '\u{061c}',
        '\u{206a}',
        '\u{206f}',
        '\u{e0041}',
        '\u{1bca0}',
        '\u{1d173}',
        '\u{180b}',
        '\u{00ad}',
        '\u{034f}',
        '\u{115f}',
        '\u{3164}',
        '\u{fff9}',
        '\u{17b4}',
    ];

    fn assert_no_spoof(surface: &str, out: &str) {
        for &c in SPOOF {
            assert!(
                !out.contains(c),
                "{surface} kept U+{:04X} in {out:?}",
                c as u32
            );
        }
    }

    fn spoofy() -> String {
        let mut s = String::from("safe");
        for &c in SPOOF {
            s.push(c);
        }
        s.push_str("text");
        s
    }

    #[test]
    fn host_facing_sanitizers_drop_the_full_spoof_family() {
        let input = spoofy();
        assert_no_spoof("a11y", &crate::a11y_buffer::sanitize_line(&input));
        assert_no_spoof("bookmarks", &crate::bookmarks::sanitize_label(&input));
        assert_no_spoof(
            "history",
            &crate::history_analytics::sanitize_command(&input),
        );
        assert_no_spoof("tabs", &crate::tabs::sanitize_tab_title(&input, "x"));
        assert_no_spoof("window_ops", &crate::window_ops::sanitize_title(&input));
        assert_no_spoof(
            "capabilities",
            &crate::capabilities::sanitize_terminal_text(&input),
        );
        assert_no_spoof("html", &crate::leap15::html_export::escape_html(&input));
        let (status, _) = crate::leap15::cursor_status::sanitize_status_text(&input);
        assert_no_spoof("status", &status);
        assert_no_spoof("redact", &crate::redact::redact(&input).text);
        // A filename whose extension is spoofed by format
        // characters must not keep them.
        let name = crate::image_plan::sanitize_filename(&format!("report{}.txt", spoofy()))
            .expect("name survives");
        assert_no_spoof("filename", &name);
    }

    #[test]
    fn sanitizers_keep_legitimate_joiners() {
        // ZWJ emoji sequence and ZWNJ orthography are ordinary
        // text, not spoofing (proof3's distinction).
        let family = "a\u{200d}b\u{200c}c";
        assert_eq!(crate::bookmarks::sanitize_label(family), family);
        assert_eq!(crate::tabs::sanitize_tab_title(family, "x"), family);
        assert_eq!(crate::a11y_buffer::sanitize_line(family), family);
    }

    #[test]
    fn ime_screen_rejects_spoof_but_allows_joiners() {
        assert!(Preedit::validate("a\u{e0041}b", 0, vec![]).is_err());
        assert!(Preedit::validate("a\u{061c}b", 0, vec![]).is_err());
        assert!(Preedit::validate("a\u{200d}b", 0, vec![]).is_ok());
        assert!(
            CandidateList::validate(vec!["x\u{206a}y".to_string()], 0, 5, LabelStyle::Digits)
                .is_err()
        );
    }

    #[test]
    fn ime_candidate_extreme_deltas_and_forged_lists_do_not_panic() {
        let mut list = CandidateList::validate(
            vec!["a".into(), "b".into(), "c".into()],
            1,
            2,
            LabelStyle::Digits,
        )
        .unwrap();
        list.move_selection(i64::MAX);
        assert!(list.selected < 3);
        list.move_selection(i64::MIN);
        assert!(list.selected < 3);
        list.move_page(i64::MAX);
        assert!(list.selected < 3);
        list.move_page(i64::MIN);
        assert!(list.selected < 3);
        // Forged list (public fields): page_size 0 and an
        // out-of-range selection must not divide by zero.
        let mut forged = CandidateList {
            items: vec!["a".into()],
            selected: 99,
            page_size: 0,
            labels: LabelStyle::Digits,
        };
        assert_eq!(forged.page_count(), 1);
        let _ = forged.page();
        let _ = forged.page_items();
        let _ = forged.index_for_label('1');
        forged.move_selection(1);
        forged.move_page(1);
        // Forged preedit segment with start > end.
        let preedit = Preedit {
            text: "abc".into(),
            cursor: 0,
            segments: vec![Segment {
                start: 2,
                end: 1,
                focused: true,
            }],
        };
        assert_eq!(preedit.segment_text(0), None);
    }

    #[test]
    fn sends_without_a_pty_are_not_reported_as_sent() {
        // Missing-profile tab: no PTY at all. Mode negotiation
        // alone must not make senders claim success — the UI
        // tells the user "Pasted" on paste_text's Some.
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 80, 24);
        tab.feed_output(b"\x1b[?1000;1006h\x1b[?1004h\x1b[>3u");
        assert!(!tab.send_mouse(&crate::input::MouseEvent::press(
            crate::input::MouseButtonKind::Left,
            3,
            2
        )));
        assert!(!tab.send_focus(true));
        assert_eq!(tab.paste_text("hello"), None);
        let none = platform::Modifiers::default();
        assert!(!tab.send_key(platform::Key::Char('a'), none));
        assert!(!tab.send_key_release(platform::Key::Char('a'), none));
    }

    #[test]
    fn html_safe_link_matches_link_policy_host_rules() {
        use crate::leap15::html_export::safe_link;
        // Empty/authority-less hosts are not links.
        assert_eq!(safe_link("https:///path"), None);
        assert_eq!(safe_link("https://?q=1"), None);
        assert_eq!(safe_link("https://#frag"), None);
        // A one-character host over http is a link (the old
        // length check used the https prefix length for both).
        assert!(safe_link("http://a").is_some());
        // Spoof-format characters in the target refuse it.
        assert_eq!(safe_link("https://exa\u{e0041}mple.com"), None);
        assert_eq!(safe_link("https://example.com/\u{202e}"), None);
        assert!(safe_link("https://example.com/path").is_some());
    }

    #[test]
    fn transcript_export_drops_spoof_format() {
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 40, 4);
        tab.feed_output("safe\u{202e}evil\u{e0041}text\r\n".as_bytes());
        let transcript = tab.transcript();
        assert!(
            !transcript.text.contains('\u{202e}'),
            "{:?}",
            transcript.text
        );
        assert!(
            !transcript.text.contains('\u{e0041}'),
            "{:?}",
            transcript.text
        );
    }

    #[test]
    fn osc_title_drops_spoof_format() {
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 40, 4);
        tab.feed_output("\x1b]0;safe\u{202e}evil\u{061c}\x07".as_bytes());
        let title = tab.title();
        assert!(!title.contains('\u{202e}'), "{title:?}");
        assert!(!title.contains('\u{061c}'), "{title:?}");
    }
    #[test]
    fn remaining_host_facing_surfaces_drop_or_refuse_spoof() {
        let input = spoofy();
        // Cast chapter labels.
        let plan = crate::cast_playback::PlaybackPlan::build(
            &[crate::recording::CastEvent {
                time_ms: 0,
                kind: crate::recording::EventKind::Marker,
                data: input.clone(),
            }],
            crate::cast_playback::PlaybackPolicy::default(),
        );
        assert_eq!(plan.chapters().len(), 1);
        assert_no_spoof("chapter", &plan.chapters()[0].label);
        // Recording header + marker export.
        let mut header = crate::recording::CastHeader::new(80, 24);
        header.title = input.clone();
        let mut recorder =
            crate::recording::Recorder::new(header, crate::recording::InputPolicy::Omit, 0);
        recorder.record_marker(0, &input);
        assert_no_spoof("recording", &recorder.export_asciicast());
        // Persisted tab title.
        let state = crate::persistence::SessionState::new(
            vec![crate::persistence::TabState {
                profile: ProfileKind::Bash,
                cwd: std::path::PathBuf::from("/"),
                title: input.clone(),
                custom_title: false,
            }],
            0,
        );
        assert_no_spoof("persisted", &state.serialize());
        // Prompt fields / format.
        assert_no_spoof(
            "prompt-dir",
            &crate::prompt_theme::shorten_dir(
                &format!("/{input}"),
                "/nonexistent-home",
                &crate::prompt_theme::RenderOptions::default(),
            ),
        );
        assert!(crate::prompt_theme::parse_format(&input).is_err());
        // Names that are validated, not sanitised.
        assert!(crate::triggers::TriggerRule::new(
            &input,
            "x",
            false,
            vec![crate::triggers::TriggerAction::Bell],
        )
        .is_err());
        assert!(crate::snippets::Snippet::new(&input, "body").is_err());
        assert!(crate::mux_layout::valid_name(&input).is_err());
        assert!(!crate::leap21::name_is_safe(&input, 256, true));
        assert!(!crate::leap22::text_is_clean(&input, 256));
        assert_no_spoof("leap22", &crate::leap22::sanitise(&input, 256));
        // Command-analytics program name.
        assert_eq!(crate::command_analytics::program_name(&input), None);
        // Profile import: spoofed profile refused and the
        // skipped note does not echo the hostile name.
        let report = crate::profile_import::validate_report(crate::profile_import::ImportReport {
            profiles: vec![crate::profile_import::ImportedProfile {
                name: input.clone(),
                command: vec!["bash".into()],
                cwd: None,
                source: "test",
            }],
            skipped: Vec::new(),
            default_profile: None,
        });
        assert!(report.profiles.is_empty());
        assert_eq!(report.skipped.len(), 1);
        assert_no_spoof("import-skipped", &report.skipped[0]);
    }
}
