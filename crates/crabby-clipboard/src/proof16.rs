//! Proof/depth round 16 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-15. Seeded first:
//! the tests below failed on proof15 code before the fixes.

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
    fn proof16_oauth2_bearer_and_mongo_password() {
        check(
            &[
                "curl --oauth2-bearer huntertwo https://example.com",
                "mongo -p huntertwo --authenticationDatabase admin",
                "mongosh -p huntertwo mongodb://localhost",
            ],
            &[
                "curl --oauth2-bearer",
                "mongo --help",
                "mongosh mongodb://localhost",
            ],
        );
    }

    #[test]
    fn proof16_pin_and_otp_labels() {
        check(
            &["pin code 1234", "pin 1234", "otp 123456", "otp code 123456"],
            &[
                "pin code policy for staff",
                "otp field is required",
                "the pin dropped on the floor",
            ],
        );
    }

    #[test]
    fn proof16_iban_dot_separated() {
        check(
            &["iban DE89.3704.0044.0532.0130.00 today"],
            &["the meeting.is at noon.today"],
        );
        match crate::vault::tokenize_text("iban DE89.3704.0044.0532.0130.00 today") {
            Ok(out) => assert!(
                !out.text.contains("DE89"),
                "vault left IBAN in clear: {}",
                out.text
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof16_vault_write_and_vercel_env_value() {
        check(
            &[
                "vault write secret/app value=huntertwo",
                "vercel env add API_KEY production huntertwo",
                "vercel env add API_KEY preview huntertwo",
            ],
            &["vault write secret/app", "vercel env ls"],
        );
    }

    #[test]
    fn proof16_impacket_user_pass_at_host() {
        check(
            &[
                "impacket-psexec bob:huntertwo@10.0.0.1",
                "impacket-secretsdump bob:huntertwo@10.0.0.1",
                "psexec.py bob:huntertwo@10.0.0.1",
            ],
            &["impacket tools are documented", "bob@example.com"],
        );
    }

    #[test]
    fn proof16_pentest_cli_password_family() {
        check(
            &[
                "hydra -l bob -p huntertwo ssh://10.0.0.1",
                "medusa -h 10.0.0.1 -u bob -p huntertwo -M ssh",
                "crackmapexec smb 10.0.0.1 -u bob -p huntertwo",
                "nxc smb 10.0.0.1 -u bob -p huntertwo",
                "netexec smb 10.0.0.1 -u bob -p huntertwo",
                "evil-winrm -i 10.0.0.1 -u bob -p huntertwo",
                "xfreerdp /u:bob /p:huntertwo /v:10.0.0.1",
                "rdesktop -u bob -p huntertwo 10.0.0.1",
            ],
            &[
                "hydra is a mythical creature",
                "medusa is a myth",
                "xfreerdp /v:10.0.0.1",
                "nxc is a tool",
            ],
        );
    }

    #[test]
    fn proof16_package_registry_token_set() {
        check(
            &[
                "npm config set //registry.npmjs.org/:_authToken huntertwo",
                "yarn config set npmAuthToken huntertwo",
                "gem push --key huntertwo pkg.gem",
            ],
            &[
                "npm config get registry",
                "yarn config get npmRegistryServer",
                "gem push pkg.gem",
            ],
        );
    }

    #[test]
    fn proof16_backup_codes_and_product_keys() {
        check(
            &[
                "backup codes 12345678 87654321",
                "license key ABCDE-FGHIJ-KLMNO-PQRST-UVWXY",
                "license key ABCDE FGHIJ KLMNO PQRST UVWXY",
                "product key ABCDE-FGHIJ-KLMNO-PQRST-UVWXY",
                "activation key ABCDE-FGHIJ-KLMNO-PQRST",
                "serial key ABCDE-FGHIJ-KLMNO-PQRST-UVWXY",
            ],
            &[
                "backup codes are stored safely",
                "license key policy is documented",
                "product key policy",
                "activation key instructions",
            ],
        );
    }

    #[test]
    fn proof16_agent_dlp_share_anti_laundering() {
        // Forged sensitive=false must not launder the new
        // credential shapes through agent list/get/export,
        // DLP, or share redaction.
        let mut hydra = entry(1, "hydra -l bob -p huntertwo ssh://10.0.0.1");
        hydra.sensitive = false;
        let mut key = entry(2, "license key ABCDE-FGHIJ-KLMNO-PQRST-UVWXY");
        key.sensitive = false;
        let history = history_of(vec![hydra.clone(), key, entry(3, "ordinary note")]);
        let mut api =
            crate::agent::AgentApi::new(history, crate::agent::AgentPermissions::default());
        let listed = api.list("").unwrap();
        assert!(
            listed.iter().all(|v| !v.text.contains("huntertwo")),
            "agent list leaked hydra password"
        );
        if let Ok(view) = api.get(1, 2_000) {
            assert!(
                !view.text.contains("huntertwo"),
                "agent get leaked hydra password"
            );
        }
        if let Ok(exported) = api.export(crate::exchange::ExportFormat::Json, 2_000) {
            assert!(
                !exported.contains("huntertwo") && !exported.contains("ABCDE-FGHIJ"),
                "agent export leaked credential"
            );
        }
        let decision = crate::dlp::balanced_policy().evaluate(
            &hydra,
            crate::dlp::Destination::PublicWeb,
            crate::dlp::Channel::Paste,
        );
        assert!(
            matches!(
                decision.action,
                crate::dlp::DlpAction::RedactFirst | crate::dlp::DlpAction::Block
            ),
            "dlp waved hydra password through: {:?}",
            decision.action
        );
        match crate::share::redact_text(
            "key ABCDE-FGHIJ-KLMNO-PQRST-UVWXY here",
            crate::share::RedactionPolicy::default(),
        ) {
            Ok(report) => assert!(
                !report.text.contains("ABCDE-FGHIJ"),
                "share leaked product key: {}",
                report.text
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof16_quantity_below_absolute_zero_refused() {
        for q in ["-500 C", "-273.16 C", "-460 F", "-1 K"] {
            assert!(
                crate::convert::parse_quantity(q).is_err(),
                "below absolute zero accepted: {q:?}"
            );
        }
        for q in ["-273.15 C", "-459.67 F", "0 K", "20 C"] {
            assert!(
                crate::convert::parse_quantity(q).is_ok(),
                "ordinary temperature refused: {q:?}"
            );
        }
    }

    #[test]
    fn proof16_mime_empty_parameters_refused() {
        for m in [
            "text/html;;",
            "text/html;",
            "text/html; ",
            "text/html; charset=utf-8;",
        ] {
            assert!(
                crate::mime::canonicalize_mime(m).is_err(),
                "empty MIME parameter accepted: {m:?}"
            );
        }
        assert!(crate::mime::canonicalize_mime("text/html; charset=utf-8").is_ok());
        assert!(crate::mime::canonicalize_mime("text/html").is_ok());
    }

    #[test]
    fn proof16_vcard_unknown_version_and_duplicate_fn() {
        let bad_version = "BEGIN:VCARD\r\nVERSION:9.9\r\nFN:Bob\r\nEND:VCARD\r\n";
        match crate::cards::parse_vcard(bad_version) {
            Ok(card) => assert!(
                !card.warnings.is_empty(),
                "unknown vCard version reported clean"
            ),
            Err(_) => {}
        }
        // FN may repeat (RFC 6350): both values kept,
        // neither silently overwritten/dropped.
        let dup_fn = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nFN:Alice\r\nEND:VCARD\r\n";
        let card = crate::cards::parse_vcard(dup_fn).unwrap();
        assert!(
            card.full_name.contains("Bob") && card.full_name.contains("Alice"),
            "duplicate FN lost a value: {:?}",
            card.full_name
        );
        let ok = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nEND:VCARD\r\n";
        let card = crate::cards::parse_vcard(ok).unwrap();
        assert!(
            card.warnings.is_empty(),
            "ordinary vCard flagged: {:?}",
            card.warnings
        );
    }

    #[test]
    fn proof16_vcard_repeatable_properties_kept() {
        // RFC 6350: FN/ORG/TITLE/NOTE may repeat (only
        // VERSION/N are single-instance); repeats must not
        // silently lose data.
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\nFN:Robert\r\nORG:Acme\r\nORG:Beta\r\nTITLE:Dev\r\nTITLE:Lead\r\nNOTE:first\r\nNOTE:second\r\nEND:VCARD\r\n";
        let card = crate::cards::parse_vcard(text).unwrap();
        assert!(
            card.full_name.contains("Bob") && card.full_name.contains("Robert"),
            "FN repeat lost: {:?}",
            card.full_name
        );
        assert!(
            card.org.contains("Acme") && card.org.contains("Beta"),
            "ORG repeat lost: {:?}",
            card.org
        );
        assert!(
            card.title.contains("Dev") && card.title.contains("Lead"),
            "TITLE repeat lost: {:?}",
            card.title
        );
        assert!(
            card.note.contains("first") && card.note.contains("second"),
            "NOTE repeat lost: {:?}",
            card.note
        );
        // VERSION/N duplicates still drop-on-duplicate + warn.
        let dup = "BEGIN:VCARD\r\nVERSION:3.0\r\nVERSION:4.0\r\nFN:Bob\r\nN:Smith;Bob;;;\r\nN:Jones;Bobby;;;\r\nEND:VCARD\r\n";
        let card = crate::cards::parse_vcard(dup).unwrap();
        assert_eq!(card.version, "3.0");
        assert_eq!(card.family_name, "Smith");
        assert!(!card.warnings.is_empty(), "VERSION/N duplicate unwarned");
    }

    #[test]
    fn proof16_ical_duplicate_singletons_and_missing_dtstamp() {
        let ical = |body: &str| {
            format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n{body}END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        for body in [
            // Missing DTSTAMP (required by RFC 5545).
            "UID:1\r\nDTSTART:20260102T100000Z\r\nSUMMARY:x\r\n",
            // Duplicate UID.
            "UID:1\r\nUID:2\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\n",
            // Duplicate DTSTART.
            "UID:1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\nDTSTART:20260103T100000Z\r\n",
        ] {
            match crate::cards::parse_icalendar(&ical(body)) {
                Ok(event) => assert!(
                    !event.warnings.is_empty(),
                    "hostile iCalendar reported clean: {body:?}"
                ),
                Err(_) => {}
            }
        }
        let ok =
            ical("UID:1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\nSUMMARY:x\r\n");
        let event = crate::cards::parse_icalendar(&ok).unwrap();
        assert!(
            event.warnings.is_empty(),
            "ordinary event flagged: {:?}",
            event.warnings
        );
    }

    #[test]
    fn proof16_near_duplicates_invalid_threshold() {
        let history = history_of(vec![
            entry(1, "alpha beta gamma"),
            entry(2, "alpha beta gamma"),
        ]);
        for threshold in [f64::NAN, 2.0, -1.0, f64::INFINITY] {
            let report = crate::insights::near_duplicates(&history, threshold);
            assert!(
                report.groups.is_empty(),
                "invalid threshold {threshold} produced groups"
            );
        }
        let report = crate::insights::near_duplicates(&history, 0.5);
        assert!(
            !report.groups.is_empty(),
            "valid threshold found no duplicates"
        );
    }

    #[test]
    fn proof16_grid_number_ambiguous_comma_refused() {
        for n in ["1,00", "12,34", "1.000,5", "1,0"] {
            assert_eq!(
                crate::grid::parse_grid_number(n),
                None,
                "ambiguous comma number reinterpreted: {n:?}"
            );
        }
        assert_eq!(crate::grid::parse_grid_number("1,000"), Some(1000.0));
        assert_eq!(crate::grid::parse_grid_number("1,000.5"), Some(1000.5));
        assert_eq!(crate::grid::parse_grid_number("1.5"), Some(1.5));
    }

    #[test]
    fn proof16_bmp_truncated_not_clean() {
        let mut bmp = vec![0u8; 54];
        bmp[0] = b'B';
        bmp[1] = b'M';
        // Declared file size far beyond the actual input,
        // and no pixel data for a 4x2 24bpp image.
        bmp[2..6].copy_from_slice(&1000u32.to_le_bytes());
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&4i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&2i32.to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
        let container =
            crate::interchange::inspect_image_container(&bmp).expect("bmp container recognised");
        assert!(
            !container.problems.is_empty(),
            "truncated BMP reported clean"
        );
        // Same header with the full pixel data present
        // (row stride 12 bytes x 2 rows) and honest size.
        let mut valid = bmp.clone();
        valid.extend_from_slice(&[0u8; 24]);
        let size = valid.len() as u32;
        valid[2..6].copy_from_slice(&size.to_le_bytes());
        let container =
            crate::interchange::inspect_image_container(&valid).expect("valid bmp recognised");
        assert!(
            container.problems.is_empty(),
            "valid BMP flagged: {:?}",
            container.problems
        );
    }

    #[test]
    fn proof16_cron_dow_hash_no_spurious_day_warning() {
        let expr = crate::cronlite::CronExpr::parse("0 0 * * 5#3").unwrap();
        assert!(
            expr.warnings().is_empty(),
            "dow# schedule got spurious warnings: {:?}",
            expr.warnings()
        );
        let impossible = crate::cronlite::CronExpr::parse("0 0 31 2 *").unwrap();
        assert!(
            !impossible.warnings().is_empty(),
            "impossible schedule lost its warning"
        );
    }

    #[test]
    fn proof16_slugify_whitespace_only_refused() {
        assert!(crate::transform::apply_text("   ", crate::transform::Transform::Slugify).is_err());
        assert!(crate::transform::apply_text("!!!", crate::transform::Transform::Slugify).is_err());
        assert_eq!(
            crate::transform::apply_text("Hello World", crate::transform::Transform::Slugify)
                .unwrap(),
            "hello-world"
        );
    }

    #[test]
    fn proof16_grid_json_duplicate_headers_refused() {
        let dup = crate::structured::Table {
            header: vec!["a".into(), "a".into()],
            rows: vec![vec!["1".into(), "2".into()]],
        };
        assert!(
            crate::grid::grid_to_json_records(&dup).is_err(),
            "duplicate headers silently renamed in grid JSON"
        );
        let ok = crate::structured::Table {
            header: vec!["a".into(), "b".into()],
            rows: vec![vec!["1".into(), "2".into()]],
        };
        assert!(crate::grid::grid_to_json_records(&ok).is_ok());
    }

    #[test]
    fn proof16_paste_terminal_control_injection_warned() {
        for text in ["echo hi\u{1b}[201~rm -rf ~\n", "\u{1b}]52;c;aGVsbG8=\u{7}"] {
            let plan =
                crate::paste::plan_paste_text(text, crate::paste::PasteTarget::Terminal).unwrap();
            assert!(
                plan.warnings
                    .iter()
                    .any(|w| w.code == "terminal-control-injection"),
                "no terminal-control-injection warning for {text:?}: {:?}",
                plan.warnings.iter().map(|w| w.code).collect::<Vec<_>>()
            );
        }
        let plan = crate::paste::plan_paste_text(
            "\u{1b}[31mred\u{1b}[0m",
            crate::paste::PasteTarget::Terminal,
        )
        .unwrap();
        assert!(
            !plan
                .warnings
                .iter()
                .any(|w| w.code == "terminal-control-injection"),
            "plain colour codes flagged as control injection"
        );
    }

    #[test]
    fn proof16_dedupe_width_zero_not_false_ready() {
        let history = history_of(vec![
            entry(1, "alpha beta gamma"),
            entry(2, "alpha beta gamma"),
        ]);
        let index = crate::fingerprint::DedupeIndex::build(&history, 0);
        match index.query("alpha beta gamma", 0.5) {
            Ok(hits) => assert!(hits.is_empty(), "width-0 index returned hits: {hits:?}"),
            Err(_) => {}
        }
        let index = crate::fingerprint::DedupeIndex::build(&history, 2);
        assert!(index.query("alpha beta gamma", 0.5).is_ok());
    }

    #[test]
    fn proof16_accept_header_empty_entries_refused() {
        for a in [
            "text/html;;q=0.5",
            "text/html;",
            ",text/html",
            "text/html,,text/plain",
            "text/html;q=0.5,",
        ] {
            assert!(
                crate::mime::parse_accept(a).is_err(),
                "empty Accept entry/parameter accepted: {a:?}"
            );
        }
        assert!(crate::mime::parse_accept("text/html;q=0.5, text/plain").is_ok());
    }

    #[test]
    fn proof16_tag_format_controls_and_empty_segments_refused() {
        for tag in ["a\u{200b}b", "a\u{202e}b", "a//b", "a/", "a\\b"] {
            assert!(
                crate::collections::normalize_tag(tag).is_err(),
                "hostile tag accepted: {tag:?}"
            );
        }
        assert!(crate::collections::normalize_tag("work/project").is_ok());
    }

    #[test]
    fn proof16_case_transforms_whitespace_only_refused() {
        for transform in [
            crate::transform::Transform::SnakeCase,
            crate::transform::Transform::CamelCase,
            crate::transform::Transform::PascalCase,
            crate::transform::Transform::ConstantCase,
        ] {
            assert!(
                crate::transform::apply_text("   ", transform).is_err(),
                "whitespace-only {transform:?} reported success"
            );
            assert!(crate::transform::apply_text("hello world", transform).is_ok());
        }
    }

    #[test]
    fn proof16_card_duplicate_version_and_summary() {
        let vcard = "BEGIN:VCARD\r\nVERSION:3.0\r\nVERSION:4.0\r\nFN:Bob\r\nEND:VCARD\r\n";
        match crate::cards::parse_vcard(vcard) {
            Ok(card) => assert!(
                !card.warnings.is_empty(),
                "duplicate VERSION silently overwritten"
            ),
            Err(_) => {}
        }
        let ical = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:1\r\n\
                    DTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\n\
                    SUMMARY:a\r\nSUMMARY:b\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        match crate::cards::parse_icalendar(ical) {
            Ok(event) => assert!(
                !event.warnings.is_empty(),
                "duplicate SUMMARY silently overwritten"
            ),
            Err(_) => {}
        }
    }
}
