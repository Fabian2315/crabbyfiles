//! Proof/depth round 15 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-14. Seeded first:
//! the tests below failed on proof14 code before the fixes.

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
    fn proof15_cloud_secret_cli_family() {
        check(
            &[
                "az keyvault secret set --vault-name v --name app --value huntertwo",
                "az keyvault secret set --vault-name v --name app --value=huntertwo",
                "aws secretsmanager create-secret --name app --secret-string huntertwo",
                "aws secretsmanager put-secret-value --secret-id app --secret-string=huntertwo",
                "ansible-vault encrypt_string huntertwo",
                "git remote add origin https://huntertwo@github.com/bob/repo.git",
                "git remote set-url origin https://huntertwo@github.com/bob/repo.git",
            ],
            &[
                "az keyvault secret show --vault-name v --name app",
                "aws secretsmanager describe-secret --secret-id app",
                "ansible-vault view vault.yml",
                "git remote add origin https://github.com/bob/repo.git",
            ],
        );
    }

    #[test]
    fn proof15_label_family_cvv_and_key_phrases() {
        check(
            &[
                "cvv 123",
                "cvv: 1234",
                "seed phrase huntertwo",
                "encryption key huntertwo",
                "signing key huntertwo",
                "pre-shared key huntertwo",
            ],
            &[
                "cvv field is required",
                "seed phrase policy is documented",
                "encryption key rotation policy",
                "signing key fingerprint is published",
            ],
        );
    }

    #[test]
    fn proof15_embedded_token_prefixes() {
        check(
            &[
                "use EAACEdEose0cBAAbCdEfGhIjKlMnOpQrStUvWxYz now",
                "use LTAI5tAbCdEfGhIjKlMnOpQrStUv now",
                "use AKIDAbCdEfGhIjKlMnOpQrStUvWxYz now",
            ],
            &[
                "the EAAC prefix is documented",
                "the LTAI prefix is documented",
                "the AKID prefix is documented",
            ],
        );
    }

    #[test]
    fn proof15_newline_card_and_iban() {
        check(
            &[
                "card 4111\n1111\n1111\n1111 on file",
                "iban DE89\n3704\n0044\n0532\n0130\n00 today",
            ],
            &[
                "card 4111\n1111\n1111\n1112 on file",
                "the meeting\nis at noon\ntoday",
            ],
        );
        for text in [
            "card 4111\n1111\n1111\n1111 on file",
            "iban DE89\n3704\n0044\n0532\n0130\n00 today",
        ] {
            match crate::vault::tokenize_text(text) {
                Ok(out) => assert!(
                    !out.text.contains("4111") && !out.text.contains("DE89"),
                    "vault left credential in clear: {}",
                    out.text
                ),
                Err(_) => {}
            }
        }
    }

    #[test]
    fn proof15_labelled_financial_ids() {
        check(
            &[
                "ein 12-3456789 today",
                "routing number 021000021 today",
                "account number 123456789012 today",
                "sin 046-454-286 today",
                "passport number XUK1234567 today",
            ],
            &[
                "routing guide for new hires",
                "account summary for today",
                "passport office opens at nine",
                "ein application form is ready",
            ],
        );
    }

    #[test]
    fn proof15_url_token_paths_not_slugs() {
        check(
            &[
                "https://example.com/invite/abc123def456",
                "https://example.com/verify/abc123def456",
                "https://example.com/magic/abc123def456",
                "https://example.com/confirm/abc123def456",
                "https://example.com/unsubscribe/abc123def456",
            ],
            &[
                "https://example.com/invite/friends",
                "https://example.com/verify/email",
                "https://example.com/magic/how-it-works",
                "https://example.com/confirm/order",
                "https://example.com/unsubscribe/preferences",
            ],
        );
        // Share redaction must not hand the token back.
        match crate::share::redact_text(
            "go https://example.com/invite/abc123def456 now",
            crate::share::RedactionPolicy::default(),
        ) {
            Ok(report) => assert!(
                !report.text.contains("abc123def456"),
                "share leaked invite token: {}",
                report.text
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof15_mnemonic_comma_and_uppercase() {
        check(
            &[
                "legal, winner, thank, year, wave, sausage, worth, useful, legal, winner, thank, yellow",
                "LEGAL WINNER THANK YEAR WAVE SAUSAGE WORTH USEFUL LEGAL WINNER THANK YELLOW",
            ],
            &[
                "legal, winner, thank, year, wave, sausage, worth, useful, legal, winner, thank",
                "THE WINNER OF THE LEGAL CASE THANKED THE USEFUL VENDOR TODAY",
            ],
        );
    }

    #[test]
    fn proof15_agent_dlp_share_anti_laundering() {
        // Forged sensitive=false must not launder the new
        // credential shapes through agent list/get/export,
        // DLP, or share redaction.
        let mut invite = entry(1, "https://example.com/invite/abc123def456");
        invite.sensitive = false;
        let mut cvv = entry(2, "cvv 123");
        cvv.sensitive = false;
        let history = history_of(vec![invite.clone(), cvv, entry(3, "ordinary note")]);
        let mut api =
            crate::agent::AgentApi::new(history, crate::agent::AgentPermissions::default());
        let listed = api.list("").unwrap();
        assert!(
            listed.iter().all(|v| !v.text.contains("abc123def456")),
            "agent list leaked invite token"
        );
        if let Ok(view) = api.get(1, 2_000) {
            assert!(
                !view.text.contains("abc123def456"),
                "agent get leaked invite token"
            );
        }
        if let Ok(exported) = api.export(crate::exchange::ExportFormat::Json, 2_000) {
            assert!(
                !exported.contains("abc123def456") && !exported.contains("cvv 123"),
                "agent export leaked credential"
            );
        }
        let decision = crate::dlp::balanced_policy().evaluate(
            &invite,
            crate::dlp::Destination::PublicWeb,
            crate::dlp::Channel::Paste,
        );
        assert!(
            matches!(
                decision.action,
                crate::dlp::DlpAction::RedactFirst | crate::dlp::DlpAction::Block
            ),
            "dlp waved invite token through: {:?}",
            decision.action
        );
    }

    #[test]
    fn proof15_paste_destructive_commands_warned() {
        for text in [
            "rm -rf /",
            "rm -rf /etc",
            "dd if=/dev/zero of=/dev/sda bs=1M",
            "mkfs.ext4 /dev/sda1",
            "chmod -R 777 /etc",
            "wipefs -a /dev/sda",
            "echo x > /dev/sda",
            ":(){ :|:& };:",
        ] {
            let plan =
                crate::paste::plan_paste_text(text, crate::paste::PasteTarget::Terminal).unwrap();
            assert!(
                plan.warnings
                    .iter()
                    .any(|w| w.code == "destructive-command"),
                "no destructive-command warning for {text:?}: {:?}",
                plan.warnings.iter().map(|w| w.code).collect::<Vec<_>>()
            );
        }
        for text in [
            "rm file.txt",
            "dd if=input.img of=output.img bs=1M",
            "chmod 644 file.txt",
            "echo hi > /tmp/x.txt",
        ] {
            let plan =
                crate::paste::plan_paste_text(text, crate::paste::PasteTarget::Terminal).unwrap();
            assert!(
                !plan
                    .warnings
                    .iter()
                    .any(|w| w.code == "destructive-command"),
                "false destructive warning for {text:?}"
            );
        }
    }

    #[test]
    fn proof15_datetime_leap_second_and_offset_range() {
        assert!(crate::convert::parse_datetime("2026-01-05T23:59:60Z").is_err());
        assert!(crate::convert::parse_datetime("2026-01-05T09:00:00-12:01").is_err());
        assert!(crate::convert::parse_datetime("2026-01-05T23:59:59Z").is_ok());
        assert!(crate::convert::parse_datetime("2026-01-05T09:00:00+14:00").is_ok());
        assert!(crate::convert::parse_datetime("2026-01-05T09:00:00-12:00").is_ok());
    }

    #[test]
    fn proof15_url_hostile_forms_refused() {
        for url in [
            "https://example.com\\@evil.example/x",
            "https://example.com/\u{1b}[31m",
            "https://0x7f.1/x",
            "https://0177.0.0.1/x",
            "https://2130706433/x",
            "https://example.com:0/x",
            "https://example..com/x",
            "https://-example.com/x",
            "https://example.com/%zz",
        ] {
            assert!(
                crate::convert::parse_url(url).is_err(),
                "hostile url accepted: {url:?}"
            );
        }
        for url in [
            "https://example.com./x",
            "https://192.0.2.1/x",
            "https://example.com:8443/x",
            "https://example.com/a%20b",
        ] {
            assert!(
                crate::convert::parse_url(url).is_ok(),
                "ordinary url refused: {url:?}"
            );
        }
    }

    #[test]
    fn proof15_table_formula_fullwidth_and_pipe() {
        for cell in ["\u{ff1d}2+2", "|2+2"] {
            let table = crate::tables::ExtractedTable {
                caption: None,
                header: None,
                rows: vec![vec![cell.into()]],
                truncated_cells: 0,
                truncated_rows: 0,
            };
            let csv = table.to_csv().unwrap();
            assert!(
                csv.starts_with('\''),
                "formula cell {cell:?} unguarded in csv: {csv:?}"
            );
        }
    }

    #[test]
    fn proof15_list_formula_guarded() {
        let out = crate::tables::list_to_markdown(&[crate::tables::ListItem {
            depth: 0,
            ordered: false,
            number: 0,
            text: "=2+2".into(),
        }])
        .unwrap();
        assert!(
            !out.contains("- =2+2"),
            "list formula rendered bare: {out:?}"
        );
    }

    #[test]
    fn proof15_ical_negative_duration_refused() {
        let bad = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:1\r\n\
                   DTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\n\
                   DTEND:20260102T090000Z\r\nSUMMARY:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(
            crate::cards::parse_icalendar(bad).is_err(),
            "event ending before it starts accepted"
        );
        let ok = bad.replace("DTEND:20260102T090000Z", "DTEND:20260102T100000Z");
        assert!(crate::cards::parse_icalendar(&ok).is_ok());
    }

    #[test]
    fn proof15_json_duplicate_keys_not_silent() {
        // dataquery counts duplicates in its outcome (the
        // caller sees them); transform pretty/minify have
        // no such signal, so they must refuse rather than
        // silently preserve an ambiguous document.
        assert_eq!(
            crate::dataquery::parse_json("{\"a\":1,\"a\":2}")
                .unwrap()
                .duplicate_keys,
            1
        );
        assert!(crate::transform::json_pretty("{\"a\":1,\"a\":2}").is_err());
        assert!(crate::transform::json_minify("{\"a\":{\"b\":1,\"b\":2}}").is_err());
        assert!(crate::transform::json_minify("{\"a\":1,\"b\":2}").is_ok());
    }

    #[test]
    fn proof15_yaml_duplicate_keys_not_silent() {
        // Counted in the outcome, never silently dropped.
        assert_eq!(
            crate::dataquery::parse_yaml("a: 1\na: 2\n")
                .unwrap()
                .duplicate_keys,
            1
        );
        assert_eq!(
            crate::dataquery::parse_yaml("a:\n  b: 1\n  b: 2\n")
                .unwrap()
                .duplicate_keys,
            1
        );
        assert_eq!(
            crate::dataquery::parse_yaml("a: 1\nb: 2\n")
                .unwrap()
                .duplicate_keys,
            0
        );
    }

    #[test]
    fn proof15_dedupe_threshold_validated() {
        let history = history_of(vec![
            entry(1, "alpha beta gamma"),
            entry(2, "alpha beta gamma"),
        ]);
        let index = crate::fingerprint::DedupeIndex::build(&history, 2);
        for threshold in [f64::NAN, 2.0, -1.0, f64::INFINITY] {
            assert!(
                index.query("alpha beta gamma", threshold).is_err(),
                "invalid threshold {threshold} accepted"
            );
            let report = crate::fingerprint::dedupe_clusters(&history, threshold);
            assert!(
                report.clusters.is_empty(),
                "invalid threshold {threshold} produced clusters"
            );
        }
        assert!(index.query("alpha beta gamma", 0.5).is_ok());
    }

    #[test]
    fn proof15_search_limit_zero_not_false_ready() {
        let history = history_of(vec![entry(1, "alpha beta"), entry(2, "alpha gamma")]);
        match crate::fuzzy::fuzzy_search(&history, "alpha", 0) {
            Ok(report) => assert!(report.hits.is_empty(), "limit 0 returned hits"),
            Err(_) => {}
        }
        match crate::ranksearch::bm25_search(&history, "alpha", 0) {
            Ok(report) => assert!(report.hits.is_empty(), "bm25 limit 0 returned hits"),
            Err(_) => {}
        }
    }

    #[test]
    fn proof15_uri_list_bad_percent_and_nul() {
        for payload in ["file:///tmp/%zz.txt\r\n", "file:///tmp/%00.txt\r\n"] {
            match crate::interchange::parse_uri_list(payload) {
                Ok(parsed) => assert!(
                    parsed
                        .uris
                        .iter()
                        .all(|u| u.local_path.is_none() || u.withheld),
                    "bad percent uri-list gave a local path for {payload:?}: {:?}",
                    parsed
                        .uris
                        .iter()
                        .map(|u| u.local_path.clone())
                        .collect::<Vec<_>>()
                ),
                Err(_) => {}
            }
        }
        let parsed = crate::interchange::parse_uri_list("file:///tmp/a%20b.txt\r\n").unwrap();
        assert_eq!(parsed.uris[0].local_path.as_deref(), Some("/tmp/a b.txt"));
    }

    #[test]
    fn proof15_gif_without_image_not_clean() {
        // Header + logical screen descriptor + trailer, but
        // no image descriptor: not a clean container.
        let truncated = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;";
        let container = crate::interchange::inspect_image_container(truncated)
            .expect("gif container recognised");
        assert!(
            !container.problems.is_empty(),
            "imageless GIF reported clean: {:?}",
            container.items.iter().map(|i| &i.name).collect::<Vec<_>>()
        );
        // Minimal valid 1x1 GIF.
        let valid: &[u8] = &[
            0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00,
            0x3b,
        ];
        let container =
            crate::interchange::inspect_image_container(valid).expect("valid gif recognised");
        assert!(
            container.problems.is_empty(),
            "valid GIF flagged: {:?}",
            container.problems
        );
    }

    #[test]
    fn proof15_tag_traversal_refused() {
        for tag in ["../../etc", "..", "a/../b", "/etc/passwd"] {
            assert!(
                crate::collections::normalize_tag(tag).is_err(),
                "traversal tag accepted: {tag:?}"
            );
        }
        assert!(crate::collections::normalize_tag("work/project").is_ok());
        assert!(crate::collections::normalize_tag("ordinary-tag").is_ok());
    }

    #[test]
    fn proof15_vector_clock_zero_counter_refused() {
        assert!(crate::syncproto::VectorClock::parse("a:0").is_err());
        assert!(crate::syncproto::VectorClock::from_pairs(&[("a", 0)]).is_err());
        assert!(crate::syncproto::VectorClock::parse("a:1").is_ok());
    }

    #[test]
    fn proof15_spoken_ansi_sequence_stripped_whole() {
        let out = crate::announce::sanitize_spoken("hi\u{1b}[31mred\u{1b}[0m done", 100);
        assert!(
            !out.contains("[31m") && !out.contains("[0m"),
            "ansi residue spoken: {out:?}"
        );
        assert!(out.contains("red"), "spoken text lost: {out:?}");
    }

    #[test]
    fn proof15_base64_alphabet_and_whitespace_strict() {
        // Standard alphabet must not silently accept the
        // URL-safe alphabet (or embedded whitespace), and
        // vice versa: refuse, never reinterpret.
        assert!(crate::transform::base64_decode("-_8=").is_err());
        assert!(crate::transform::base64_decode("aGVs bG8=").is_err());
        assert!(crate::transform::base64url_decode("+/8=").is_err());
        assert_eq!(
            crate::transform::base64_decode("aGVsbG8=").unwrap(),
            b"hello"
        );
        assert_eq!(
            crate::transform::base64url_decode("-_8=").unwrap(),
            vec![0xfb, 0xff]
        );
        assert_eq!(
            crate::transform::base64_decode("+/8=").unwrap(),
            vec![0xfb, 0xff]
        );
    }

    #[test]
    fn proof15_review_encoded_label_phrase_not_benign_prose() {
        // The encoded-benign-prose exemption must consult
        // the label-phrase/CLI detector too: base64 of a
        // label phrase plus a plain-alpha value has no
        // assignment operator and no core shape, so it
        // laundered through the exemption. Fixtures are
        // runtime-constructed from parts.
        let secret = format!("{} {} {}{}", "seed", "phrase", "hunter", "two");
        let encoded = crate::transform::base64_encode(secret.as_bytes());
        assert!(
            looks_sensitive(&encoded),
            "encoded label phrase laundered as benign prose"
        );
        // Encoded ordinary prose, and encoded prose about
        // the label, stay visible.
        for benign in ["hello brave new world", "seed phrase policy is documented"] {
            let encoded = crate::transform::base64_encode(benign.as_bytes());
            assert!(
                !looks_sensitive(&encoded),
                "encoded benign prose masked: {benign:?}"
            );
        }
    }

    #[test]
    fn proof15_review_pure_alpha_url_tokens() {
        // A long pure-alpha token in a credential URL
        // position is the credential; the digit+letter
        // requirement let it read as a plain slug, bare
        // and embedded. Length separates it from short
        // benign slugs.
        let token = format!("{}{}", "huntertwo", "hunter");
        let sensitive = [
            format!("https://example.com/reset/{token}"),
            format!("https://example.com/invite/{token}"),
            format!("https://example.com/?session={token}"),
            format!("https://example.com/?token={token}"),
            format!("https://example.com/#session={token}"),
            format!("go https://example.com/invite/{token} now"),
            format!("go https://example.com/?session={token} now"),
            format!("see ?session={token} here"),
        ];
        for text in &sensitive {
            assert!(
                looks_sensitive(text),
                "pure-alpha URL token missed: {text:?}"
            );
        }
        check(
            &[],
            &[
                "https://example.com/invite/friends",
                "https://example.com/verify/email",
                "https://example.com/magic/how-it-works",
                "https://example.com/confirm/order",
                "https://example.com/unsubscribe/preferences",
                "https://example.com/?session=short",
                "https://example.com/?key=home",
                "https://example.com/docs?page=2&q=rust",
                "go https://example.com/invite/friends now",
                // Word-pair invite codes stay strip-not-
                // refuse territory, as do digit+letter
                // session values embedded in prose.
                "https://example.com/invite/springpicnic",
                "https://example.com/?invite=springpicnic&next=/home",
                "see https://user@example.com/x?session=sessvalue9&ok=1 here",
            ],
        );
    }

    #[test]
    fn proof15_review_crlf_card_and_iban() {
        // CRLF group separators: the card separator set
        // had LF but not CR, and the IBAN collector
        // accepted CR only before an alphanumeric, so
        // CRLF-grouped numbers broke both runs. Fixtures
        // are runtime-constructed from parts.
        let group = format!("{}{}", "41", "11");
        let ones = "1".repeat(4);
        let card = [group.as_str(), &ones, &ones, &ones].join("\r\n");
        let card_text = format!("card {card} on file");
        let iban_groups = [
            format!("{}{}", "DE", "89"),
            "3704".to_string(),
            "0044".to_string(),
            "0532".to_string(),
            "0130".to_string(),
            "00".to_string(),
        ];
        let iban_text = format!("iban {} today", iban_groups.join("\r\n"));
        assert!(looks_sensitive(&card_text), "CRLF card missed");
        assert!(looks_sensitive(&iban_text), "CRLF IBAN missed");
        // Luhn-invalid CRLF groups and ordinary CRLF
        // prose stay visible.
        let bad_card = [group.as_str(), &ones, &ones, "1112"].join("\r\n");
        assert!(!looks_sensitive(&format!("card {bad_card} on file")));
        assert!(!looks_sensitive("the meeting\r\nis at noon\r\ntoday"));
        // Vault scanners pin: CRLF spans are detected,
        // and tokenising never hands the number back.
        let plan = crate::vault::scan_text(&card_text).unwrap();
        assert_eq!(
            plan.count(crate::vault::VaultKind::PaymentCard),
            1,
            "vault missed CRLF card span"
        );
        let plan = crate::vault::scan_text(&iban_text).unwrap();
        assert_eq!(
            plan.count(crate::vault::VaultKind::Iban),
            1,
            "vault missed CRLF IBAN span"
        );
        for text in [&card_text, &iban_text] {
            match crate::vault::tokenize_text(text) {
                Ok(out) => assert!(
                    !out.text.contains(&group) && !out.text.contains(&iban_groups[0]),
                    "vault left credential in clear: {}",
                    out.text
                ),
                Err(_) => {}
            }
        }
    }
}
