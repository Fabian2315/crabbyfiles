//! Proof/depth round 17 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-16. Seeded first:
//! the tests below failed on proof16 code before the fixes.

#[cfg(test)]
mod tests {
    use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};

    fn check(sens: &[&str], benign: &[&str]) {
        let mut bad = Vec::new();
        for t in sens {
            if !looks_sensitive(t) {
                bad.push(format!("MISS {t:?}"));
            }
        }
        for t in benign {
            if looks_sensitive(t) {
                bad.push(format!("FALSEPOS {t:?}"));
            }
        }
        assert!(bad.is_empty(), "\n{}", bad.join("\n"));
    }

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 1_000 + id as i64,
            source: Source::Manual,
            sensitive: text.len() <= 4_096 && looks_sensitive(text),
            copy_count: 1,
        }
    }

    fn history_of(entries: Vec<Entry>) -> History {
        let mut h = History::new(200);
        h.entries = entries;
        h
    }

    #[test]
    fn proof17_ci_secret_set_space_forms() {
        check(
            &[
                "gh secret set API_KEY --body huntertwo",
                "gh secret set API_KEY -b huntertwo",
                "glab variable set API_KEY huntertwo",
                "travis env set API_KEY huntertwo",
            ],
            &[
                "gh secret list",
                "gh secret set API_KEY",
                "glab variable list",
                "travis env list",
            ],
        );
    }

    #[test]
    fn proof17_remote_access_password_flags() {
        check(
            &[
                "aria2c --http-user=bob --http-passwd=huntertwo https://example.com/f",
                "aria2c --ftp-passwd huntertwo ftp://example.com/f",
                "iwctl --passphrase huntertwo station wlan0 connect HomeNet",
                "wmic /node:10.0.0.1 /user:bob /password:huntertwo process list",
                "psexec \\\\10.0.0.1 -u bob -p huntertwo cmd",
            ],
            &[
                "aria2c https://example.com/f",
                "iwctl station wlan0 scan",
                "wmic process list brief",
                "psexec is a sysinternals tool",
            ],
        );
    }

    #[test]
    fn proof17_access_code_labels() {
        check(
            &[
                "door code 4821",
                "gate code: 4821",
                "alarm code 4821",
                "access code 4821",
                "safe combination 12-34-56",
                "combination: 12-34-56",
            ],
            &[
                "door code policy for staff",
                "gate code instructions are posted",
                "alarm code field is required",
                "the combination of colours works",
            ],
        );
    }

    #[test]
    fn proof17_security_answer_and_maiden_name() {
        check(
            &[
                "security answer: fluffy",
                "security question answer is fluffy",
                "mother's maiden name: smith",
                "maiden name: smith",
            ],
            &[
                "security answer policy for staff",
                "maiden name field is optional",
                "the security answer was wrong",
            ],
        );
    }

    #[test]
    fn proof17_dob_and_national_insurance_labels() {
        check(
            &[
                "date of birth: 1990-01-02",
                "dob: 02/01/1990",
                "national insurance number AB123456C",
                "ni number: AB123456C",
            ],
            &[
                "date of birth field is required",
                "national insurance number policy",
                "birthday party on friday",
            ],
        );
    }

    #[test]
    fn proof17_agent_dlp_share_anti_laundering() {
        let mut gh = entry(1, "gh secret set API_KEY --body huntertwo");
        gh.sensitive = false;
        let mut door = entry(2, "door code 4821");
        door.sensitive = false;
        let history = history_of(vec![gh.clone(), door, entry(3, "ordinary note")]);
        let mut api =
            crate::agent::AgentApi::new(history, crate::agent::AgentPermissions::default());
        let listed = api.list("").unwrap();
        assert!(
            listed.iter().all(|v| !v.text.contains("huntertwo")),
            "agent list leaked gh secret value"
        );
        if let Ok(exported) = api.export(crate::exchange::ExportFormat::Json, 2_000) {
            assert!(
                !exported.contains("huntertwo") && !exported.contains("4821"),
                "agent export leaked credential"
            );
        }
        let decision = crate::dlp::balanced_policy().evaluate(
            &gh,
            crate::dlp::Destination::PublicWeb,
            crate::dlp::Channel::Paste,
        );
        assert!(
            matches!(
                decision.action,
                crate::dlp::DlpAction::RedactFirst | crate::dlp::DlpAction::Block
            ),
            "dlp waved gh secret through: {:?}",
            decision.action
        );
        match crate::share::redact_text(
            "the door code 4821 is on the note",
            crate::share::RedactionPolicy::default(),
        ) {
            Ok(report) => assert!(
                !report.text.contains("4821"),
                "share leaked door code: {}",
                report.text
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof17_quantity_ambiguous_comma_and_negative_mass() {
        for q in ["1,5 kg", "1,00 kg", "12,34 m", "-5 kg", "-3 l", "-2 gb"] {
            assert!(
                crate::convert::parse_quantity(q).is_err(),
                "hostile quantity accepted: {q:?}"
            );
        }
        for q in ["1,000 kg", "1.5 kg", "0 kg", "-5 C"] {
            assert!(
                crate::convert::parse_quantity(q).is_ok(),
                "ordinary quantity refused: {q:?}"
            );
        }
        // A hand-built negative-mass quantity must not convert.
        let forged = crate::convert::Quantity {
            value: -5.0,
            unit: "kg",
            dimension: crate::convert::Dimension::Mass,
        };
        assert!(crate::convert::convert_quantity(forged, "g").is_err());
    }

    #[test]
    fn proof17_duration_comma_and_duplicate_units_refused() {
        for d in ["1,5h", "1h 2h", "30m 45m", "1h,30m"] {
            assert!(
                crate::convert::parse_duration(d).is_err(),
                "ambiguous duration reinterpreted: {d:?} -> {:?}",
                crate::convert::parse_duration(d)
            );
        }
        assert_eq!(crate::convert::parse_duration("1h 30m").unwrap(), 5_400);
        assert_eq!(crate::convert::parse_duration("1.5 hours").unwrap(), 5_400);
    }

    #[test]
    fn proof17_color_empty_and_mixed_components_refused() {
        for c in [
            "rgb(1,,2,3)",
            "rgb(1 2 3, 0.5)",
            "rgb(1,2,3 / 0.5)",
            "rgb(,1,2,3)",
            "hsl(120, 50%, 50%,)",
        ] {
            assert!(
                crate::convert::parse_color(c).is_err(),
                "malformed colour accepted: {c:?}"
            );
        }
        assert!(crate::convert::parse_color("rgb(1, 2, 3)").is_ok());
        assert!(crate::convert::parse_color("rgb(1 2 3 / 0.5)").is_ok());
        assert!(crate::convert::parse_color("rgba(1, 2, 3, 0.5)").is_ok());
    }

    #[test]
    fn proof17_rotate_hue_and_wcag_invalid_not_false_ready() {
        let red = crate::convert::parse_color("#ff0000").unwrap();
        assert_eq!(red.rotate_hue(f64::NAN), red);
        assert_eq!(red.rotate_hue(f64::INFINITY), red);
        assert_ne!(crate::convert::wcag_grade(f64::INFINITY), "AAA");
        assert_ne!(crate::convert::wcag_grade(100.0), "AAA");
        assert_ne!(crate::convert::wcag_grade(f64::NAN), "AAA");
        assert_eq!(crate::convert::wcag_grade(21.0), "AAA");
    }

    #[test]
    fn proof17_mime_quoted_param_and_negotiation_params() {
        for m in [
            "text/plain; charset=\"utf-8",
            "text/plain; charset=utf-8\"",
            "text/plain; charset=\"\"utf-8\"\"",
        ] {
            assert!(
                crate::mime::canonicalize_mime(m).is_err(),
                "unbalanced quoted MIME parameter accepted: {m:?}"
            );
        }
        assert!(crate::mime::canonicalize_mime("text/plain; charset=\"utf-8\"").is_ok());
        // A media range carrying parameters only matches an
        // offered format with the same parameters.
        let negotiated = crate::mime::negotiate_mime(
            "text/plain;charset=utf-8",
            &["text/plain;charset=iso-8859-1"],
        )
        .unwrap();
        assert!(
            negotiated.is_none(),
            "charset-mismatched format negotiated: {negotiated:?}"
        );
        let negotiated =
            crate::mime::negotiate_mime("text/plain;charset=utf-8", &["text/plain;charset=utf-8"])
                .unwrap();
        assert!(negotiated.is_some());
    }

    #[test]
    fn proof17_cron_next_n_zero_refused() {
        let expr = crate::cronlite::CronExpr::parse("0 9 * * *").unwrap();
        assert!(expr.next_n(1_704_067_200, 0).is_err());
        assert!(expr.report(1_704_067_200, 0).is_err());
        assert_eq!(expr.next_n(1_704_067_200, 2).unwrap().len(), 2);
    }

    #[test]
    fn proof17_grid_select_duplicate_and_invalid_date_profile() {
        let table = crate::structured::Table {
            header: vec!["a".into(), "b".into()],
            rows: vec![vec!["2026-02-31".into(), "x".into()]],
        };
        assert!(
            crate::grid::select_grid_columns(&table, &["a", "A"]).is_err(),
            "duplicate column selection silently duplicated"
        );
        assert!(crate::grid::select_grid_columns(&table, &["a", "b"]).is_ok());
        let profiles = crate::grid::profile_grid(&table);
        assert_ne!(
            profiles[0].column_type,
            crate::grid::GridColumnType::Date,
            "February 31 profiled as a date"
        );
        let leap = crate::structured::Table {
            header: vec!["d".into()],
            rows: vec![vec!["2024-02-29".into()]],
        };
        assert_eq!(
            crate::grid::profile_grid(&leap)[0].column_type,
            crate::grid::GridColumnType::Date
        );
    }

    #[test]
    fn proof17_grid_aligned_text_neutralises_controls() {
        let table = crate::structured::Table {
            header: vec!["a".into()],
            rows: vec![vec!["hi\u{1b}[31mred\u{202e}evil".into()]],
        };
        let out = crate::grid::grid_to_aligned_text(&table).unwrap();
        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{202e}'),
            "aligned grid carried terminal/bidi controls: {out:?}"
        );
    }

    #[test]
    fn proof17_formula_guard_unicode_padding() {
        for cell in [
            "\u{00a0}=2+2",
            "\u{2003}=2+2",
            "\n=2+2",
            "\u{3000}@SUM(A1)",
            "\u{ff5c}cmd",
        ] {
            let table = crate::structured::Table {
                header: vec!["a".into()],
                rows: vec![vec![cell.into()]],
            };
            let out = crate::structured::table_to_delimited(
                &table,
                crate::structured::Delimiter::Comma,
            )
            .unwrap();
            assert!(
                out.contains('\''),
                "formula cell not guarded: {cell:?} -> {out:?}"
            );
        }
    }

    #[test]
    fn proof17_ini_empty_and_unbalanced_quote_refused() {
        assert!(crate::structured::parse_ini("").is_err());
        assert!(crate::structured::parse_ini("# only a comment\n").is_err());
        assert!(crate::structured::parse_ini("key=\"unterminated\n").is_err());
        assert!(crate::structured::parse_ini("key='unterminated\n").is_err());
        assert!(crate::structured::parse_ini("key=value\n").is_ok());
        assert!(crate::structured::parse_ini("key=\"quoted value\"\n").is_ok());
    }

    #[test]
    fn proof17_cards_second_card_and_bad_url_not_clean() {
        let two_cards = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nEND:VCARD\r\n\
                         BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nEND:VCARD\r\n";
        match crate::cards::parse_vcard(two_cards) {
            Ok(card) => assert!(
                !card.warnings.is_empty(),
                "second vCard silently dropped"
            ),
            Err(_) => {}
        }
        let bad_url = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nURL:javascript:alert(1)\r\nEND:VCARD\r\n";
        match crate::cards::parse_vcard(bad_url) {
            Ok(card) => assert!(
                !card.warnings.is_empty(),
                "javascript: vCard URL reported clean"
            ),
            Err(_) => {}
        }
        let ical = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:1\r\n\
                    DTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\nEND:VEVENT\r\n\
                    BEGIN:VEVENT\r\nUID:2\r\nDTSTAMP:20260101T000000Z\r\n\
                    DTSTART:20260103T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        match crate::cards::parse_icalendar(ical) {
            Ok(event) => assert!(
                !event.warnings.is_empty(),
                "second VEVENT silently dropped"
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof17_ical_unknown_version_and_status_warn() {
        let ical = |head: &str, body: &str| {
            format!(
                "BEGIN:VCALENDAR\r\n{head}BEGIN:VEVENT\r\nUID:1\r\n\
                 DTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\n{body}\
                 END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        for text in [
            ical("VERSION:9.9\r\n", ""),
            ical("", ""),
            ical("VERSION:2.0\r\n", "STATUS:BOGUS\r\n"),
        ] {
            match crate::cards::parse_icalendar(&text) {
                Ok(event) => assert!(
                    !event.warnings.is_empty(),
                    "hostile iCalendar reported clean: {text:?}"
                ),
                Err(_) => {}
            }
        }
        let ok = ical("VERSION:2.0\r\n", "STATUS:CONFIRMED\r\n");
        let event = crate::cards::parse_icalendar(&ok).unwrap();
        assert!(
            event.warnings.is_empty(),
            "ordinary event flagged: {:?}",
            event.warnings
        );
    }

    #[test]
    fn proof17_rrule_duplicate_byday_refused() {
        assert!(crate::cards::parse_rrule("FREQ=WEEKLY;BYDAY=MO,MO").is_err());
        assert!(crate::cards::parse_rrule("FREQ=WEEKLY;BYDAY=MO,TU").is_ok());
    }

    #[test]
    fn proof17_morse_timing_empty_and_unsupported_refused() {
        assert!(crate::transcribe::morse_timing("", 20, None).is_err());
        assert!(crate::transcribe::morse_timing("   ", 20, None).is_err());
        assert!(crate::transcribe::morse_timing("sos ~~~", 20, None).is_err());
        assert!(crate::transcribe::morse_timing("sos", 20, None).is_ok());
    }

    #[test]
    fn proof17_top_words_limit_zero_refused() {
        assert!(crate::metrics::top_words("alpha beta alpha", 0).is_err());
        assert_eq!(crate::metrics::top_words("alpha beta alpha", 1).unwrap().len(), 1);
    }

    #[test]
    fn proof17_ranked_search_limit_zero_refused() {
        let history = history_of(vec![entry(1, "alpha note")]);
        assert!(crate::collections::ranked_search(&history, "alpha", 2_000, 0).is_err());
        assert!(crate::collections::ranked_search(&history, "alpha", 2_000, 5).is_ok());
    }

    #[test]
    fn proof17_plan_retention_negative_rules_plan_nothing() {
        let history = history_of(vec![entry(1, "alpha note"), entry(2, "beta note")]);
        let rules = crate::collections::RetentionRules {
            max_age_secs: Some(-1),
            sensitive_max_age_secs: Some(-1),
            max_unpinned: None,
            max_unpinned_bytes: None,
            frequent_copy_exemption: None,
        };
        assert!(
            crate::collections::plan_retention(&history, rules, 2_000).is_empty(),
            "negative retention age planned expiries"
        );
        // A zero frequent-copy exemption must not exempt
        // everything from the age rule.
        let rules = crate::collections::RetentionRules {
            max_age_secs: Some(10),
            sensitive_max_age_secs: None,
            max_unpinned: None,
            max_unpinned_bytes: None,
            frequent_copy_exemption: Some(0),
        };
        assert_eq!(
            crate::collections::plan_retention(&history, rules, 100_000).len(),
            2,
            "zero exemption silently exempted every entry"
        );
    }

    #[test]
    fn proof17_schedule_counts_and_projection_validated() {
        let history = history_of(vec![entry(1, "alpha note")]);
        let policy = crate::schedule::SchedulePolicy::default();
        assert!(crate::schedule::next_prune_instants(&history, &policy, 2_000, 0).is_err());
        assert!(crate::schedule::next_prune_instants(&history, &policy, 2_000, 65).is_err());
        assert!(crate::schedule::schedule_report(&history, &policy, 2_000, 0).is_err());
        assert!(crate::schedule::schedule_report(&history, &policy, 2_000, 367).is_err());
        assert!(
            crate::schedule::compare_schedules(&history, &policy, &policy, 2_000, 367).is_err()
        );
        assert!(crate::schedule::schedule_report(&history, &policy, 2_000, 7).is_ok());
        // validated() refuses out-of-range grace/offset
        // instead of silently clamping them.
        let mut bad = crate::schedule::SchedulePolicy::default();
        bad.utc_offset_secs = 100 * 3600;
        assert!(bad.validated().is_err());
        let mut bad = crate::schedule::SchedulePolicy::default();
        bad.grace_secs = 400 * 86_400;
        assert!(bad.validated().is_err());
    }

    #[test]
    fn proof17_simulate_policies_validated() {
        let history = history_of(vec![entry(1, "alpha note")]);
        assert!(crate::analytics::simulate_policies(&history, &[], 2_000).is_err());
        let dup = vec![
            crate::analytics::SimulatedPolicy::new("same"),
            crate::analytics::SimulatedPolicy::new("same"),
        ];
        assert!(crate::analytics::simulate_policies(&history, &dup, 2_000).is_err());
        let mut forged = crate::analytics::SimulatedPolicy::new("ok");
        forged.name = "x".repeat(500);
        assert!(crate::analytics::simulate_policies(&history, &[forged], 2_000).is_err());
        let ok = vec![crate::analytics::SimulatedPolicy::new("only")];
        assert!(crate::analytics::simulate_policies(&history, &ok, 2_000).is_ok());
    }

    #[test]
    fn proof17_build_uri_list_validates_items() {
        assert!(crate::interchange::build_uri_list(&[]).is_err());
        assert!(crate::interchange::build_uri_list(&["https://"]).is_err());
        assert!(crate::interchange::build_uri_list(&["foo://example.com/x"]).is_err());
        assert!(crate::interchange::build_uri_list(&["mailto:"]).is_err());
        assert!(crate::interchange::build_uri_list(&["https://example.com/x"]).is_ok());
        assert!(crate::interchange::build_uri_list(&["/home/bob/file.txt"]).is_ok());
        assert!(crate::interchange::parse_gnome_copied_files("copy\n").is_err());
        assert!(
            crate::interchange::parse_gnome_copied_files("copy\nfile:///home/bob/a.txt\n").is_ok()
        );
    }

    #[test]
    fn proof17_markdown_safe_destination_host_required() {
        for dest in [
            "https://",
            "https:example.com",
            "http:///path",
            "mailto:foo",
            "tel:abc",
        ] {
            assert!(
                !crate::markdown::is_safe_destination(dest),
                "hostless destination called safe: {dest:?}"
            );
        }
        for dest in [
            "https://example.com/x",
            "mailto:bob@example.com",
            "tel:+1-555-0100",
            "/local/path",
            "#anchor",
        ] {
            assert!(
                crate::markdown::is_safe_destination(dest),
                "ordinary destination called unsafe: {dest:?}"
            );
        }
    }

    #[test]
    fn proof17_shingle_width_invalid_not_clamped() {
        assert!(crate::fingerprint::shingle_set("alpha beta gamma", 0).is_empty());
        assert!(crate::fingerprint::shingle_set("alpha beta gamma", 9).is_empty());
        assert!(!crate::fingerprint::shingle_set("alpha beta gamma", 2).is_empty());
    }

    #[test]
    fn proof17_retention_forecast_expired_ids_capped() {
        let entries: Vec<Entry> = (1..=5_000).map(|i| entry(i, "alpha note")).collect();
        let history = history_of(entries);
        let forecast = crate::insights::retention_forecast(
            &history,
            100_000_000,
            crate::model::RetentionPolicy::default(),
        );
        assert_eq!(forecast.expired_now, 5_000);
        assert!(
            forecast.expired_now_ids.len() <= 512,
            "expired id list unbounded: {}",
            forecast.expired_now_ids.len()
        );
    }

    #[test]
    fn proof17_vcard_contact_overflow_warns() {
        let mut text = String::from("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\n");
        for i in 0..40 {
            text.push_str(&format!("EMAIL:bob{i}@example.com\r\n"));
        }
        text.push_str("END:VCARD\r\n");
        match crate::cards::parse_vcard(&text) {
            Ok(card) => assert!(
                !card.warnings.is_empty(),
                "contact points past the cap silently dropped"
            ),
            Err(_) => {}
        }
    }
}
