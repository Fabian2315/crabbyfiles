//! Proof/depth round 18 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-17. Seeded first:
//! the tests below failed on proof17 code before the fixes.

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
    fn proof18_place_code_labels() {
        check(
            &[
                "locker code 4821",
                "garage code: 4821",
                "keypad code 4821",
                "entry code 4821",
                "intercom code: 4821",
                "mailbox code 4821",
                "building code 4821",
                "pairing code: 482913",
                "bluetooth pairing code 482913",
            ],
            &[
                "locker code policy for staff",
                "garage code instructions are posted",
                "entry code field is required",
                "the pairing code page is broken",
            ],
        );
    }

    #[test]
    fn proof18_identity_document_labels() {
        check(
            &[
                "driver's license number: D1234567",
                "driving licence number: MORGA753116SM9IJ",
                "license number: D1234567",
                "puk code: 12345678",
                "sim puk 12345678",
            ],
            &[
                "driver's license number field is required",
                "driving licence number policy",
                "puk code instructions from the carrier",
            ],
        );
    }

    #[test]
    fn proof18_recovery_key_labels() {
        check(
            &[
                "filevault recovery key: ABCD-EFGH-IJKL-MNOP",
                "recovery key: ABCD-EFGH-IJKL-MNOP",
            ],
            &[
                "bitlocker recovery key policy for staff",
                "recovery key field is required",
            ],
        );
    }

    #[test]
    fn proof18_secret_manager_setters() {
        check(
            &[
                "supabase secrets set GREETING=huntertwo",
                "echo huntertwo | wrangler secret put GREETING",
            ],
            &["supabase secrets list", "wrangler secret list"],
        );
    }

    #[test]
    fn proof18_agent_dlp_share_anti_laundering() {
        let mut locker = entry(1, "locker code 4821");
        locker.sensitive = false;
        let mut doppler = entry(2, "supabase secrets set GREETING=huntertwo");
        doppler.sensitive = false;
        let history = history_of(vec![locker.clone(), doppler, entry(3, "ordinary note")]);
        let mut api =
            crate::agent::AgentApi::new(history, crate::agent::AgentPermissions::default());
        let listed = api.list("").unwrap();
        assert!(
            listed
                .iter()
                .all(|v| !v.text.contains("4821") && !v.text.contains("huntertwo")),
            "agent list leaked locker code / supabase value"
        );
        if let Ok(exported) = api.export(crate::exchange::ExportFormat::Json, 2_000) {
            assert!(
                !exported.contains("4821") && !exported.contains("huntertwo"),
                "agent export leaked credential"
            );
        }
        let decision = crate::dlp::balanced_policy().evaluate(
            &locker,
            crate::dlp::Destination::PublicWeb,
            crate::dlp::Channel::Paste,
        );
        assert!(
            matches!(
                decision.action,
                crate::dlp::DlpAction::RedactFirst | crate::dlp::DlpAction::Block
            ),
            "dlp waved locker code through: {:?}",
            decision.action
        );
        match crate::share::redact_text(
            "the locker code 4821 is on the note",
            crate::share::RedactionPolicy::default(),
        ) {
            Ok(report) => assert!(
                !report.text.contains("4821"),
                "share leaked locker code: {}",
                report.text
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof18_import_threshold_not_clamped_or_defaulted() {
        let history = history_of(vec![entry(1, "alpha note")]);
        let candidates = vec![crate::share::ImportCandidate::new("beta note")];
        for threshold in [f64::NAN, f64::INFINITY, 0.1, 1.5, -1.0] {
            let policy = crate::share::ImportConflictPolicy {
                similarity_threshold: threshold,
                ..Default::default()
            };
            assert!(
                crate::share::plan_import_conflicts(&history, &candidates, policy).is_err(),
                "invalid similarity threshold accepted: {threshold}"
            );
        }
        let policy = crate::share::ImportConflictPolicy::default();
        assert!(crate::share::plan_import_conflicts(&history, &candidates, policy).is_ok());
    }

    #[test]
    fn proof18_handoff_ttl_validated_not_clamped() {
        let history = history_of(vec![entry(1, "alpha note")]);
        for ttl in [-1, -86_400, 8 * 86_400, i64::MAX] {
            assert!(
                crate::handoff::plan_handoff(
                    &history,
                    &[],
                    crate::handoff::HandoffChannel::FileDrop,
                    ttl,
                    2_000,
                )
                .is_err(),
                "out-of-range handoff ttl clamped: {ttl}"
            );
        }
        assert!(crate::handoff::plan_handoff(
            &history,
            &[],
            crate::handoff::HandoffChannel::FileDrop,
            3_600,
            2_000,
        )
        .is_ok());
    }

    #[test]
    fn proof18_card_leap_second_refused_not_clamped() {
        assert!(crate::cards::parse_card_datetime("20260101T235960Z").is_err());
        assert!(crate::cards::parse_card_datetime("20260101T235959Z").is_ok());
        let forged = crate::cards::CardDateTime {
            year: 2026,
            month: 1,
            day: 1,
            hour: 23,
            minute: 59,
            second: 60,
            utc: true,
            date_only: false,
        };
        assert!(forged.validate().is_err());
    }

    #[test]
    fn proof18_render_rrule_interval_zero_refused() {
        let mut event = crate::cards::CalendarEvent::default();
        event.uid = "1".into();
        // DTSTART is mandatory at render since proof22.
        event.start = Some(crate::cards::CardDateTime {
            year: 2026,
            month: 12,
            day: 20,
            hour: 15,
            minute: 0,
            second: 0,
            utc: true,
            date_only: false,
        });
        event.recurrence = Some(crate::cards::Recurrence {
            freq: "DAILY".into(),
            interval: 0,
            count: None,
            until: None,
            by_day: Vec::new(),
        });
        assert!(
            crate::cards::render_icalendar(&event).is_err(),
            "forged INTERVAL=0 silently rendered as INTERVAL=1"
        );
        event.recurrence.as_mut().unwrap().interval = 2;
        assert!(crate::cards::render_icalendar(&event).is_ok());
    }

    #[test]
    fn proof18_transform_decoders_capped() {
        let big_hex = "61".repeat(crate::transform::MAX_TRANSFORM_INPUT_BYTES);
        assert!(
            crate::transform::hex_decode(&big_hex).is_err(),
            "oversize hex decoded without a cap"
        );
        let big_b64 = "YQ==".repeat(crate::transform::MAX_TRANSFORM_INPUT_BYTES / 2);
        assert!(
            crate::transform::base64_decode(&big_b64).is_err(),
            "oversize base64 decoded without a cap"
        );
        assert_eq!(crate::transform::hex_decode("666f6f").unwrap(), b"foo");
        assert_eq!(crate::transform::base64_decode("Zm9v").unwrap(), b"foo");
    }

    #[test]
    fn proof18_numeric_buckets_validated_not_clamped() {
        assert!(crate::leap17::numeric_report_text("1 2 3 4", 0).is_err());
        assert!(crate::leap17::numeric_report_text(
            "1 2 3 4",
            crate::leap17::MAX_HISTOGRAM_BUCKETS + 1
        )
        .is_err());
        assert!(crate::leap17::numeric_report_text("1 2 3 4", 4).is_ok());
    }

    #[test]
    fn proof18_format_offset_not_silently_clamped() {
        // An offset outside the civil range, or carrying a
        // seconds remainder, must not render as a different
        // (clamped/truncated) offset than the one requested.
        let out = crate::convert::format_iso8601(0, 15 * 3600);
        assert!(
            out.contains("+15:00") && out.contains("T15:00:00"),
            "offset clamped in render: {out}"
        );
        let out = crate::convert::format_iso8601(0, 3661);
        assert!(
            out.contains("+01:01:01"),
            "offset seconds truncated in render: {out}"
        );
        assert_eq!(crate::convert::format_iso8601(0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(
            crate::convert::format_iso8601(0, 3600),
            "1970-01-01T01:00:00+01:00"
        );
    }

    #[test]
    fn proof18_topic_limits_validated_not_clamped() {
        let history = history_of(vec![entry(1, "alpha beta gamma alpha")]);
        let over = crate::leap15::MAX_LEAP15_LISTED + 1;
        assert!(crate::leap15::topic_report(&history, over).is_err());
        assert!(crate::leap15::entry_keywords(&history, 1, over).is_err());
        assert!(crate::leap15::topic_report(&history, 5).is_ok());
        assert!(crate::leap15::entry_keywords(&history, 1, 5).is_ok());
    }

    #[test]
    fn proof18_semver_noncanonical_prefix_and_build_refused() {
        for v in [
            "vv1.2.3",
            "==1.2.3",
            "v=v1.2.3",
            "1.2.3+meta..x",
            "1.2.3+.meta",
            "1.2.3+meta.",
            "1.2.3+",
        ] {
            assert!(
                crate::leap20::parse_sem_version(v).is_err(),
                "non-canonical semver accepted: {v:?}"
            );
        }
        assert!(crate::leap20::parse_sem_version("1.2.3+meta.1").is_ok());
        assert!(crate::leap20::parse_sem_version("1.2.3-rc.1+build").is_ok());
    }

    #[test]
    fn proof18_transparent_colour_no_aaa() {
        let invisible = crate::convert::parse_color("rgba(0,0,0,0)").unwrap();
        let report = crate::convert::color_report(invisible);
        assert!(
            report.contrast_on_white < 1.01,
            "transparent black on white claimed contrast {}",
            report.contrast_on_white
        );
        assert_ne!(report.best_text_grade, "AAA");
        let white = crate::convert::parse_color("#ffffff").unwrap();
        assert!(crate::convert::contrast_ratio(invisible, white) < 1.01);
        assert!(crate::convert::contrast_ratio(white, invisible) < 1.01);
        let black = crate::convert::parse_color("#000000").unwrap();
        assert!((crate::convert::contrast_ratio(black, white) - 21.0).abs() < 0.01);
    }

    #[test]
    fn proof18_ipv6_url_cleaned_keeps_query() {
        // Via parse+rebuild directly: url_report refuses
        // long IP-literal URLs as sensitive (existing
        // policy), which is not the rebuild bug.
        let cleaned = crate::convert::parse_url("https://[::1]/p?a=1&utm_source=x")
            .unwrap()
            .rebuild(true, true);
        assert!(
            cleaned.contains("a=1"),
            "cleaned IPv6 URL dropped non-tracking query: {cleaned}"
        );
        assert!(!cleaned.contains("utm_source"), "{cleaned}");
        let cleaned = crate::convert::parse_url("https://[2001:db8::1]/p?b=2")
            .unwrap()
            .rebuild(true, true);
        assert!(cleaned.contains("b=2"), "{cleaned}");
    }

    #[test]
    fn proof18_cron_full_range_with_special_not_daily() {
        // 2024-01-01 00:00 UTC was a Monday.
        let monday = 1_704_067_200;
        for expr in ["0 0 *,L * mon", "0 0 1-31,L * mon", "0 0 15 * *,5L"] {
            let parsed = crate::cronlite::CronExpr::parse(expr);
            match parsed {
                Ok(cron) => {
                    let next = cron.next_after(monday).unwrap();
                    assert_ne!(
                        next,
                        monday + 86_400,
                        "{expr} fired the next day instead of honouring the weekday"
                    );
                }
                Err(_) => {}
            }
        }
        let cron = crate::cronlite::CronExpr::parse("0 0 * * mon").unwrap();
        assert_eq!(cron.next_after(monday), Some(monday + 7 * 86_400));
    }

    #[test]
    fn proof18_cron_window_cap_zero_and_question_mark_fields() {
        let cron = crate::cronlite::CronExpr::parse("0 9 * * *").unwrap();
        assert!(cron.fires_in_window(1_704_067_200, 7, 0).is_err());
        assert!(cron.fires_in_window(1_704_067_200, 7, 5).is_ok());
        for expr in ["? ? ? ? ?", "? 9 * * *", "0 ? * * *", "0 9 * ? *"] {
            assert!(
                crate::cronlite::CronExpr::parse(expr).is_err(),
                "'?' outside day fields accepted: {expr}"
            );
        }
        assert!(crate::cronlite::CronExpr::parse("0 9 ? * mon").is_ok());
        assert!(crate::cronlite::CronExpr::parse("0 9 15 * ?").is_ok());
    }

    #[test]
    fn proof18_ascii85_zero_group_canonical() {
        assert!(crate::codec::ascii85_decode("!!!!!").is_err());
        assert_eq!(crate::codec::ascii85_decode("z").unwrap(), vec![0, 0, 0, 0]);
        assert_eq!(crate::codec::ascii85_encode(&[0, 0, 0, 0]).unwrap(), "z");
    }

    #[test]
    fn proof18_quoted_printable_trailing_wsp_refused() {
        for bad in ["abc \r\ndef", "abc ", "abc\t\r\ndef", "=3d"] {
            assert!(
                crate::codec::quoted_printable_decode(bad).is_err(),
                "non-canonical quoted-printable accepted: {bad:?}"
            );
        }
        assert_eq!(
            crate::codec::quoted_printable_decode("abc=20\r\ndef").unwrap(),
            b"abc \r\ndef"
        );
        assert_eq!(
            crate::codec::quoted_printable_decode("a=3Db").unwrap(),
            b"a=b"
        );
    }

    #[test]
    fn proof18_mime_param_value_charset() {
        for bad in [
            "text/plain; x=<script>",
            "text/plain; x=caf\u{e9}",
            "text/plain; x=a=b",
            "text/plain; x=a/b",
            "text/plain; x=a(b)",
        ] {
            assert!(
                crate::mime::canonicalize_mime(bad).is_err(),
                "separator/non-ASCII MIME parameter value accepted: {bad:?}"
            );
        }
        assert!(crate::mime::canonicalize_mime("text/plain; charset=utf-8").is_ok());
        let quoted = crate::mime::canonicalize_mime("text/plain; x=\"a/b\"").unwrap();
        assert!(
            quoted.render().contains("x=\"a/b\""),
            "quoted parameter rendered unquoted: {}",
            quoted.render()
        );
        assert!(crate::mime::canonicalize_mime(&quoted.render()).is_ok());
    }

    #[test]
    fn proof18_braille_capital_word_ends_at_punctuation() {
        let out = crate::transcribe::from_braille("\u{2820}\u{2820}\u{2801}\u{2832}\u{2803}")
            .unwrap()
            .output;
        assert_eq!(out, "A.b", "capital-word state leaked past the period");
        let braille = crate::transcribe::to_braille("THE", true).unwrap().output;
        let back = crate::transcribe::from_braille(&braille).unwrap().output;
        assert_eq!(back, "THE", "grade-2 all-caps word lost its case");
    }

    #[test]
    fn proof18_negative_length_and_time_refused() {
        for q in ["-5 km", "-2 h", "-1 m", "1.5 b"] {
            assert!(
                crate::convert::parse_quantity(q).is_err(),
                "hostile quantity accepted: {q:?}"
            );
        }
        for q in ["5 km", "2 h", "-5 C", "0 m"] {
            assert!(
                crate::convert::parse_quantity(q).is_ok(),
                "ordinary quantity refused: {q:?}"
            );
        }
        let forged = crate::convert::Quantity {
            value: -5.0,
            unit: "km",
            dimension: crate::convert::Dimension::Length,
        };
        assert!(crate::convert::convert_quantity(forged, "m").is_err());
    }

    #[test]
    fn proof18_html_entities_control_refused() {
        for bad in ["&#27;[31mred", "&#x202e;evil", "&#7;bell"] {
            assert!(
                crate::codec::html_entities_decode(bad).is_err(),
                "entity-decoded control accepted: {bad:?}"
            );
        }
        assert_eq!(
            crate::codec::html_entities_decode("fish &amp; chips").unwrap(),
            "fish & chips"
        );
    }

    #[test]
    fn proof18_bm25_unbalanced_quote_and_empty_suggest() {
        let history = history_of(vec![entry(1, "alpha beta note")]);
        assert!(crate::ranksearch::bm25_search(&history, "\"alpha beta", 10).is_err());
        assert!(crate::ranksearch::bm25_search(&history, "\"alpha beta\"", 10).is_ok());
        assert!(crate::ranksearch::suggest_terms(&history, "").is_err());
        assert!(crate::ranksearch::suggest_terms(&history, "alpa").is_ok());
    }

    #[test]
    fn proof18_credential_combo_lines() {
        check(
            &[
                "alice@example.com:huntertwo",
                "alice:huntertwo",
                "bob.smith:huntertwo",
            ],
            &[
                "alice@example.com: meeting at five",
                "note: remember the milk",
                "ratio 16:9 for the video",
                "chapter 3: introduction",
            ],
        );
    }

    #[test]
    fn proof18_markdown_wrapped_secret_labels() {
        check(
            &[
                "**password**: huntertwo",
                "`api_key`: `huntertwo`",
                "| password | huntertwo |",
                "password | huntertwo",
            ],
            &["**username**: alice", "| user | alice |"],
        );
    }

    #[test]
    fn proof18_setter_call_and_terraform_secret() {
        check(
            &[
                "config.set(\"password\", \"huntertwo\")",
                "System.setProperty(\"password\", \"huntertwo\")",
                "variable \"db_password\" { default = \"huntertwo\" }",
            ],
            &[
                "config.set(\"theme\", \"dark\")",
                "variable \"instance_type\" { default = \"t3.micro\" }",
            ],
        );
    }

    #[test]
    fn proof18_plain_directive_passwords() {
        check(
            &[
                "requirepass huntertwo",
                "AUTH alice huntertwo",
                "PASS huntertwo",
                "LOGIN alice huntertwo",
            ],
            &[
                "requirepass is a Redis directive",
                "auth is required for this page",
                "pass the salt please",
                "login page is down",
            ],
        );
    }

    #[test]
    fn proof18_explain_query_phrase_flood_bounded() {
        let flood = "\"\" ".repeat(10_000);
        let explained = crate::insights::explain_query(&flood);
        assert!(
            explained.warnings.len() <= 64,
            "unbounded explain warnings: {}",
            explained.warnings.len()
        );
        let flood = "\"a\" ".repeat(10_000);
        let explained = crate::insights::explain_query(&flood);
        assert!(explained.terms.len() <= crate::insights::MAX_EXPLAIN_TERMS);
        assert!(explained.warnings.len() <= 64);
    }

    #[test]
    fn proof18_query_validate_field_values() {
        use crate::query::{FieldFilter, QueryNode};
        for node in [
            QueryNode::Field(FieldFilter::MinChars(usize::MAX)),
            QueryNode::Field(FieldFilter::MinLines(usize::MAX)),
            QueryNode::Field(FieldFilter::MaxChars(0)),
            QueryNode::Field(FieldFilter::MinChars(0)),
        ] {
            assert!(node.validate().is_err(), "forged field validated: {node:?}");
        }
        assert!(QueryNode::Field(FieldFilter::MinChars(10))
            .validate()
            .is_ok());
        assert!(QueryNode::Field(FieldFilter::MaxChars(100))
            .validate()
            .is_ok());
    }

    #[test]
    fn proof18_strip_ansi_string_sequences() {
        for payload in [
            "\u{1b}Pz$rgPAYLOAD\u{1b}\\hello",
            "\u{1b}_GPAYLOAD\u{1b}\\hello",
            "\u{1b}^PAYLOAD\u{1b}\\hello",
        ] {
            let (cleaned, _) = crate::paste::strip_ansi_escapes(payload);
            assert_eq!(cleaned, "hello", "string-sequence payload retained");
        }
        let (cleaned, _) = crate::paste::strip_ansi_escapes("\u{1b}[31mred\u{1b}[0m");
        assert_eq!(cleaned, "red");
    }

    #[test]
    fn proof18_markdown_double_backtick_code_span() {
        let html = crate::markdown::markdown_to_html("``[a](https://example.com)``").unwrap();
        assert!(
            !html.contains("<a href="),
            "code span rendered as a live link: {html}"
        );
        let plain = crate::markdown::markdown_to_plain("``[a](https://example.com)``").unwrap();
        assert!(
            plain.contains("[a](https://example.com)"),
            "code span text lost in plain conversion: {plain}"
        );
        let html = crate::markdown::markdown_to_html("[a](https://example.com)").unwrap();
        assert!(html.contains("<a href="), "ordinary link broken: {html}");
    }

    #[test]
    fn proof18_ical_valarm_does_not_hijack_event() {
        let ical = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:1\r\n\
                    DTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\n\
                    BEGIN:VALARM\r\nDESCRIPTION:alarm text\r\nTRIGGER:-PT15M\r\n\
                    END:VALARM\r\nDESCRIPTION:real description\r\n\
                    END:VEVENT\r\nEND:VCALENDAR\r\n";
        let event = crate::cards::parse_icalendar(ical).unwrap();
        assert_eq!(event.description, "real description");
        assert!(
            event.warnings.is_empty(),
            "VALARM produced event warnings: {:?}",
            event.warnings
        );
    }

    #[test]
    fn proof18_xml_duplicate_attributes_refused() {
        for bad in ["<a x=\"1\" x=\"2\"/>", "<a 1x=\"v\"/>"] {
            assert!(
                crate::structured::xml_pretty(bad).is_err(),
                "accepted: {bad}"
            );
            assert!(
                crate::structured::xml_minify(bad).is_err(),
                "accepted: {bad}"
            );
        }
        assert!(crate::structured::xml_pretty("<a x=\"1\" y=\"2\"/>").is_ok());
    }

    #[test]
    fn proof18_share_negotiate_over_cap_entry_refused() {
        let big = entry(1, &"a".repeat(crate::model::MAX_ENTRY_BYTES + 1));
        assert!(
            crate::share::negotiate_format(&big, crate::share::TargetCaps::default()).is_err(),
            "over-cap forged entry negotiated for sharing"
        );
        let small = entry(2, "ordinary note");
        assert!(
            crate::share::negotiate_format(&small, crate::share::TargetCaps::default()).is_ok()
        );
    }

    #[test]
    fn proof18_handoff_id_zero_and_whitespace_not_planned() {
        let history = history_of(vec![
            entry(0, "note zero"),
            entry(2, "   "),
            entry(3, "real note"),
        ]);
        let plan = crate::handoff::plan_handoff(
            &history,
            &[],
            crate::handoff::HandoffChannel::FileDrop,
            3_600,
            2_000,
        )
        .unwrap();
        assert_eq!(plan.entries.len(), 1, "planned: {:?}", plan.entries.len());
        assert_eq!(plan.entries[0].id, 3);
    }
}
