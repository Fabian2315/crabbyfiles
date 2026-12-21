//! Proof/depth round 14 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-13. Seeded first:
//! the tests below failed on proof13 code before the fixes.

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
    fn proof14_encoded_mnemonic_not_exempt() {
        // Base64 of the proof13 bare mnemonic: the
        // benign-prose exemption must not launder a
        // decoded form the core detector masks.
        check(
            &["bGVnYWwgd2lubmVyIHRoYW5rIHllYXIgd2F2ZSBzYXVzYWdlIHdvcnRoIHVzZWZ1bCBsZWdhbCB3aW5uZXIgdGhhbmsgeWVsbG93"],
            &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk"],
        );
    }

    #[test]
    fn proof14_semicolon_config_and_url_session_params() {
        check(
            &[
                "SharedAccessSignature=Abc123Xyz789Abc123Xyz789Abc123;AccountName=acct",
                "Signature=Abc123Xyz789Abc123Xyz789;AccountName=acct",
                "Bearer=Abc123Xyz789Abc123Xyz789;Foo=bar",
                "https://example.com/?session=abc123def456",
                "https://example.com/?sid=abc123def456",
                "https://example.com/#session=abc123def456",
                "https://example.com/reset/abc123def456",
            ],
            &[
                "AccountName=acct;EndpointSuffix=core.windows.net",
                "https://example.com/?page=2&q=rust",
                "https://example.com/docs/getting-started",
            ],
        );
    }

    #[test]
    fn proof14_plain_alpha_after_strong_label() {
        // Proof13 fixed plain-alpha passwords in table
        // rows; the space-separated label is the same
        // credential in prose form.
        check(
            &[
                "password huntertwo",
                "api_key huntertwo",
                "secret huntertwo",
                "aws_secret_access_key huntertwo",
                "client_secret huntertwo",
                "Bearer huntertwo",
                "Session: abc123xyz789",
                "signature=huntertwo",
                "sid=huntertwo",
                "session=huntertwo",
                "jwt=huntertwo",
            ],
            &[
                "secret santa",
                "token count",
                "password required",
                "signature=enabled",
                "session=tomorrow",
                "the password policy is documented",
            ],
        );
    }

    #[test]
    fn proof14_mnemonic_surface_variants() {
        check(
            &[
                "Legal winner thank year wave sausage worth useful legal winner thank yellow",
                "legal winner thank year wave sausage worth useful legal winner thank yellow.",
                "legal winner thank year wave sausage worth useful legal winner thank yellow extra",
            ],
            &[
                "the winner of the legal case thanked the useful vendor today",
                "legal winner thank year wave sausage worth useful legal winner thank",
            ],
        );
    }

    #[test]
    fn proof14_cli_credential_family() {
        check(
            &[
                "qpdf --encrypt huntertwo ownerpass9 256 -- in.pdf out.pdf",
                "podman login -u bob -p huntertwo registry.example.com",
                "buildah login -u bob -p huntertwo registry.example.com",
                "skopeo login -u bob -p huntertwo registry.example.com",
                "mysql -u bob -p huntertwo appdb",
                "zipcloak -P huntertwo archive.zip",
                "poetry publish -u bob -p huntertwo",
                "cargo login huntertwo",
                "kubectl create secret generic app --from-literal=key=huntertwo",
                "vault kv put secret/app value=huntertwo",
                "rclone obscure huntertwo",
                "netlify deploy --auth huntertwo",
            ],
            &[
                "qpdf --decrypt in.pdf out.pdf",
                "podman login registry.example.com",
                "mysql -u bob -p appdb",
                "cargo login",
                "kubectl get secret app",
                "vault kv get secret/app",
            ],
        );
    }

    #[test]
    fn proof14_embedded_token_prefixes() {
        // Credential-shaped fixtures are runtime-constructed
        // so no literal token shape lands in the diff.
        let tok_fixture_0 = ["use glsa", "_AbCdEfGh1234567890IjKlMnOpQrStUv for gitlab"].concat();
        let tok_fixture_1 = ["use NRAK", "-AbCdEfGh1234567890IjKlMnOpQrStUv now"].concat();
        let tok_fixture_2 = ["use key-", "0123456789abcdef0123456789abcdef now"].concat();
        let tok_fixture_3 = [
            "send to 123456789:AA",
            "Eabcdefghijklmnopqrstuvwxyz1234567 please",
        ]
        .concat();
        let tok_fixture_4 = [
            "send MTIzNDU2N",
            "zg5MDEyMzQ1Njc4OTA1.Gabcde.abcdefghijklmnopqrstuvwxyzABCDEFGHIJK please",
        ]
        .concat();
        check(
            &[
                "use ATATT3xFfGF0AbCdEfGh1234567890IjKlMnOp for jira",
                &tok_fixture_0,
                &tok_fixture_1,
                "use shpss_AbCdEfGh1234567890IjKlMnOpQrStUv now",
                &tok_fixture_2,
                &tok_fixture_3,
                &tok_fixture_4,
            ],
            &[
                "the glsa_ prefix is documented",
                "the key- prefix is documented",
                "meet at 123456789 please",
            ],
        );
    }

    #[test]
    fn proof14_separator_variants_and_totp_seed() {
        check(
            &[
                "card 4111\t1111\t1111\t1111 on file",
                "card 4111  1111  1111  1111 on file",
                "card 41 11 11 11 11 11 11 11 on file",
                "iban DE89-3704-0044-0532-0130-00 today",
                "ssn 123\t45\t6789 today",
                "SSN 123456789",
                "nino AB-12-34-56-C today",
                "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
            ],
            &[
                "card 4111 1111 1111 1112 on file",
                "order 123456789 shipped",
                "the meeting is at 123 45 today",
            ],
        );
        // The vault must not tokenize these in clear.
        for text in [
            "card 4111\t1111\t1111\t1111 on file",
            "iban DE89-3704-0044-0532-0130-00 today",
            "nino AB-12-34-56-C today",
        ] {
            match crate::vault::tokenize_text(text) {
                Ok(out) => assert!(
                    !out.text.contains("4111")
                        && !out.text.contains("DE89")
                        && !out.text.contains("AB-12"),
                    "vault left credential in clear: {}",
                    out.text
                ),
                Err(_) => {}
            }
        }
    }

    #[test]
    fn proof14_table_guard_ragged_caption_vertical_medium() {
        let mk = |caption: Option<&str>, header: Option<Vec<&str>>, rows: Vec<Vec<&str>>| {
            crate::tables::ExtractedTable {
                caption: caption.map(|s| s.to_string()),
                header: header.map(|h| h.iter().map(|s| s.to_string()).collect()),
                rows: rows
                    .iter()
                    .map(|r| r.iter().map(|s| s.to_string()).collect())
                    .collect(),
                truncated_cells: 0,
                truncated_rows: 0,
            }
        };
        for table in [
            mk(
                None,
                Some(vec!["user", "password", "note"]),
                vec![vec!["bob", "huntertwo"]],
            ),
            mk(Some("password"), None, vec![vec!["huntertwo"]]),
            mk(None, None, vec![vec!["password"], vec!["huntertwo"]]),
            mk(None, None, vec![vec!["password", "", "huntertwo"]]),
            mk(None, None, vec![vec!["pwd", "huntertwo"]]),
            mk(None, None, vec![vec!["pin", "123456"]]),
            mk(None, None, vec![vec!["otp", "123456"]]),
            mk(None, None, vec![vec!["password", "sunny"]]),
        ] {
            assert!(
                table.to_markdown().is_err(),
                "credential table rendered: {table:?}"
            );
        }
        let benign = mk(
            None,
            Some(vec!["user", "city"]),
            vec![vec!["bob", "london"]],
        );
        assert!(benign.to_markdown().is_ok());
    }

    #[test]
    fn proof14_share_redact_wrapped_urls_and_phones() {
        for (text, leaked) in [
            (
                "see [docs](https://example.com/?q=huntertwo&x=1) now",
                "huntertwo",
            ),
            ("href=\"https://example.com/?q=huntertwo\"", "huntertwo"),
            ("www.example.com/?q=huntertwo", "huntertwo"),
            ("call 415/555/0132 today", "415/555/0132"),
            ("call 415\t555\t0132 today", "415\t555\t0132"),
            ("call x415-555-0132 today", "415-"),
            (
                "id urn:uuid:550e8400-e29b-41d4-a716-446655440000 end",
                "550e8400",
            ),
            ("addr ::ffff:192.0.2.1 end", "192.0.2.1"),
            ("home ~alice/notes.txt end", "~alice"),
        ] {
            let report =
                crate::share::redact_text(text, crate::share::RedactionPolicy::default()).unwrap();
            assert!(
                !report.text.contains(leaked),
                "leaked {leaked:?} in {:?}",
                report.text
            );
        }
    }

    #[test]
    fn proof14_paste_pipe_variants_and_remote_exec() {
        for text in [
            "curl https://example.com/x | env bash",
            "curl https://example.com/x | python3.11",
            "curl https://example.com/x | pwsh",
            "curl https://example.com/x | busybox sh",
            "curl https://example.com/x | sudo -E bash",
            "curl https://example.com/x | command bash",
            "bash <(curl https://example.com/x)",
            "eval \"$(curl https://example.com/x)\"",
        ] {
            let plan =
                crate::paste::plan_paste_text(text, crate::paste::PasteTarget::Terminal).unwrap();
            assert!(
                plan.warnings.iter().any(|w| w.code == "pipe-to-shell"),
                "no pipe-to-shell warning for {text:?}: {:?}",
                plan.warnings.iter().map(|w| w.code).collect::<Vec<_>>()
            );
        }
        let plan = crate::paste::plan_paste_text(
            "echo hello | grep h",
            crate::paste::PasteTarget::Terminal,
        )
        .unwrap();
        assert!(!plan.warnings.iter().any(|w| w.code == "pipe-to-shell"));
    }

    #[test]
    fn proof14_smartpaste_secret_params_and_wrappers() {
        for url in [
            "https://example.com/?key=huntertwo",
            "https://example.com/?sig=abc123def456",
            "https://example.com/?session=huntertwo",
            "https://example.com/password/huntertwo",
            "https://example.com/reset/huntertwo",
        ] {
            match crate::smartpaste::clean_url(url) {
                Ok(out) => assert!(
                    !out.url.contains("huntertwo") && !out.url.contains("abc123def456"),
                    "secret kept in cleaned url: {}",
                    out.url
                ),
                Err(_) => {}
            }
        }
        let (out, changed) =
            crate::smartpaste::clean_urls_in_text("https://example.com/?a=1;utm_source=x").unwrap();
        assert_eq!(changed, 1, "semicolon tracking kept: {out}");
        assert!(!out.contains("utm_source"));
        let (out, changed) =
            crate::smartpaste::clean_urls_in_text("href=\"https://example.com/?utm_source=x\"")
                .unwrap();
        assert_eq!(changed, 1, "href-wrapped url not cleaned: {out}");
        let cleaned = crate::smartpaste::clean_url("https://example.com/?page=2&q=rust").unwrap();
        assert!(cleaned.url.contains("page=2"));
    }

    #[test]
    fn proof14_dlp_code_classification() {
        for text in [
            "#!/bin/bash\nrm -rf /tmp/x",
            "package main\nfunc main() {}",
            "<?php echo $x; ?>",
            "require 'json'\nputs JSON.generate({})",
            "select * from users where id = 1",
            "FROM alpine\nRUN apk add curl",
        ] {
            let e = entry(1, text);
            let decision = crate::dlp::balanced_policy().evaluate(
                &e,
                crate::dlp::Destination::PublicWeb,
                crate::dlp::Channel::Paste,
            );
            assert_eq!(
                decision.action,
                crate::dlp::DlpAction::RedactFirst,
                "code not reclassified for {text:?}: {decision:?}"
            );
        }
    }

    #[test]
    fn proof14_rowspan_carry_keeps_columns() {
        let tables = crate::tables::extract_html_tables(
            "<table><tr><td>a</td><td>b</td><td rowspan=\"2\">c</td></tr>\
             <tr><td>d</td><td>e</td></tr></table>",
        )
        .unwrap();
        assert_eq!(
            tables[0].rows,
            vec![
                vec!["a".to_string(), "b".into(), "c".into()],
                vec!["d".to_string(), "e".into(), "c".into()],
            ],
            "rowspan carry displaced real cells"
        );
    }

    #[test]
    fn proof14_markdown_escapes_and_link_audit() {
        let html = crate::markdown::markdown_to_html(r"\[a](https://example.com)").unwrap();
        assert!(
            !html.contains("<a "),
            "escaped bracket became a link: {html}"
        );
        let report = crate::markdown::audit_links("`[a](javascript:alert)`").unwrap();
        assert_eq!(report.unsafe_count, 0, "code span audited as link");
        let report = crate::markdown::audit_links("[a][1]\n\n[1]: javascript:alert").unwrap();
        assert!(
            report.unsafe_count >= 1,
            "reference link missed: {} links",
            report.links.len()
        );
        let report = crate::markdown::audit_links("<javascript:alert>").unwrap();
        assert!(report.unsafe_count >= 1, "autolink missed");
        let md = crate::markdown::html_to_markdown(
            "<a title=\"a>b\" href=\"https://example.com\">x</a>",
        )
        .unwrap();
        assert!(
            md.contains("https://example.com"),
            "quoted > broke tag scan: {md}"
        );
    }

    #[test]
    fn proof14_url_bad_port_refused() {
        assert!(crate::convert::parse_url("https://example.com:abc/x").is_err());
        assert!(crate::convert::parse_url("https://example.com:/x").is_err());
        assert!(crate::convert::parse_url("https://[not-an-ip]/x").is_err());
        let ok = crate::convert::parse_url("https://example.com:8443/x").unwrap();
        assert_eq!(ok.port, Some(8443));
        assert_eq!(ok.host, "example.com");
    }

    #[test]
    fn proof14_build_uri_list_round_trip() {
        for item in ["a b.txt", "", "/tmp/a\tb", "/tmp/a\u{1b}b"] {
            match crate::interchange::build_uri_list(&[item]) {
                Ok(out) => {
                    let parsed = crate::interchange::parse_uri_list(&out).unwrap();
                    assert!(
                        parsed.uris.iter().all(|i| i.local_path.is_some()),
                        "built uri-list does not round-trip for {item:?}: {out:?}"
                    );
                    assert!(!out.contains('\t') && !out.contains('\u{1b}'));
                }
                Err(_) => {}
            }
        }
        let out = crate::interchange::build_uri_list(&["/tmp/a b.txt"]).unwrap();
        let parsed = crate::interchange::parse_uri_list(&out).unwrap();
        assert_eq!(parsed.uris[0].local_path.as_deref(), Some("/tmp/a b.txt"));
    }

    #[test]
    fn proof14_cf_html_version_and_markers_checked() {
        // Correct offsets, bogus version, no HTML/markers:
        // not well-formed.
        let body = "HELLO WORLD";
        let template = "Version:banana\r\nStartHTML:0000000000\r\nEndHTML:0000000000\r\n\
                        StartFragment:0000000000\r\nEndFragment:0000000000\r\n";
        let start = template.len();
        let payload = format!(
            "Version:banana\r\nStartHTML:{start:010}\r\nEndHTML:{:010}\r\n\
             StartFragment:{start:010}\r\nEndFragment:{:010}\r\n{body}",
            start + body.len(),
            start + 5
        );
        let parsed = crate::interchange::parse_cf_html(&payload).unwrap();
        assert!(
            !parsed.is_well_formed(),
            "bogus CF_HTML read as well-formed: {:?}",
            parsed.diagnostics
        );
    }

    #[test]
    fn proof14_webp_problem_names_sanitised() {
        // RIFF/WEBP with a chunk named ESC[31, truncated.
        let mut webp = Vec::new();
        webp.extend_from_slice(b"RIFF");
        webp.extend_from_slice(&100u32.to_le_bytes());
        webp.extend_from_slice(b"WEBP");
        // Valid VP8L chunk first so the container sniffs.
        webp.extend_from_slice(b"VP8L");
        webp.extend_from_slice(&5u32.to_le_bytes());
        webp.extend_from_slice(&[0x2f, 0, 0, 0, 0, 0]);
        webp.extend_from_slice(b"\x1b[31");
        webp.extend_from_slice(&50u32.to_le_bytes());
        webp.extend_from_slice(b"ab");
        let c = crate::interchange::inspect_image_container(&webp).unwrap();
        assert!(
            c.problems
                .iter()
                .all(|p| !p.chars().any(|ch| ch.is_control())),
            "control bytes in WebP problems: {:?}",
            c.problems
        );
        assert!(
            c.items
                .iter()
                .all(|i| !i.name.chars().any(|ch| ch.is_control())),
            "control bytes in WebP item names"
        );
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_in = kind.to_vec();
        crc_in.extend_from_slice(data);
        out.extend_from_slice(&crate::imagemeta::crc32(&crc_in).to_be_bytes());
        out
    }

    #[test]
    fn proof14_png_unknown_critical_not_intact() {
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr));
        png.extend(png_chunk(b"ABCD", &[1, 2, 3]));
        png.extend(png_chunk(b"IDAT", &[1, 2, 3]));
        png.extend(png_chunk(b"IEND", &[]));
        let report = crate::imagemeta::image_meta_report(&png).unwrap();
        assert!(!report.intact, "unknown critical chunk reported intact");
    }

    #[test]
    fn proof14_jpeg_zero_components_not_intact() {
        let mut jpg = vec![0xFF, 0xD8];
        // SOF0 with zero components.
        jpg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x08, 8, 0, 1, 0, 1, 0]);
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 63, 0]);
        jpg.extend_from_slice(&[0x42, 0xFF, 0xD9]);
        let report = crate::imagemeta::image_meta_report(&jpg).unwrap();
        assert!(!report.intact, "JPEG with 0 components reported intact");
    }

    #[test]
    fn proof14_codec_noncanonical_refused() {
        assert!(crate::codec::ascii85_decode("!#").is_err());
        assert_eq!(crate::codec::ascii85_decode("!!").unwrap(), vec![0]);
        assert!(crate::codec::punycode_decode("-9ca").is_err());
        assert!(crate::codec::quoted_printable_decode("caf\u{e9} \u{1b}[31m").is_err());
        assert!(crate::codec::quoted_printable_decode("plain text").is_ok());
    }

    #[test]
    fn proof14_temporal_parsers_do_not_reinterpret() {
        assert!(crate::convert::parse_duration("P1M").is_err());
        assert_eq!(crate::convert::parse_duration("PT1M").unwrap(), 60);
        assert!(crate::convert::parse_duration("P1D2H").is_err());
        assert!(crate::convert::parse_duration("90:90").is_err());
        assert!(crate::convert::parse_datetime("2026-01-05T09:00:00.garbageZ").is_err());
        assert!(crate::convert::parse_datetime("2026-01-05T09:00:00+1:234").is_err());
        assert!(crate::convert::parse_datetime("2026-01-05T09:00:00Z").is_ok());
    }

    #[test]
    fn proof14_sanitize_named_entities() {
        let out = crate::rich::sanitize_html("<p>&copy; &nbsp;x</p>").unwrap();
        assert!(out.contains('\u{a9}'), "copy entity not decoded: {out}");
        assert!(!out.contains("&amp;copy;"), "double-escaped entity: {out}");
    }

    #[test]
    fn proof14_query_parser_validator_agree() {
        let node = crate::query::parse_query("12:30").unwrap();
        assert!(node.validate().is_ok(), "parser tree rejected by validator");
        assert!(!node.render().is_empty(), "parser tree renders empty");
        let history = history_of(vec![entry(1, "meet at 12:30 today")]);
        let report = crate::query::search_history(&history, "12:30").unwrap();
        assert_eq!(report.hits.len(), 1);
    }

    #[test]
    fn proof14_handoff_forged_oversize_entry_refused() {
        // Forge a FileDrop plan declaring one entry past
        // the model cap, with consistent totals/checksum
        // (FNV is public), and matching frames.
        let text = "a".repeat(crate::model::MAX_ENTRY_BYTES + 1);
        let bytes = text.len();
        let frames = bytes.div_ceil(64 * 1024);
        let entry_checksum = crate::bundle::fnv1a64(text.as_bytes());
        let wire = bytes as u64 + frames as u64 * 24;
        let estimated = frames as f64 / 100.0;
        let mut material = Vec::new();
        material.extend_from_slice(b"file");
        material.extend_from_slice(&9_999i64.to_le_bytes());
        material.extend_from_slice(&7u64.to_le_bytes());
        material.extend_from_slice(&(bytes as u64).to_le_bytes());
        material.extend_from_slice(&(frames as u64).to_le_bytes());
        material.extend_from_slice(&entry_checksum.to_le_bytes());
        material.push(0);
        material.extend_from_slice(&0u64.to_le_bytes());
        material.extend_from_slice(&wire.to_le_bytes());
        material.extend_from_slice(&estimated.to_bits().to_le_bytes());
        material.push(0);
        let plan = crate::handoff::HandoffPlan {
            channel: crate::handoff::HandoffChannel::FileDrop,
            entries: vec![crate::handoff::PlannedEntry {
                id: 7,
                bytes,
                frames,
                checksum: entry_checksum,
                pinned: false,
            }],
            skipped: Vec::new(),
            total_payload_bytes: bytes as u64,
            total_frames: frames,
            wire_bytes: wire,
            estimated_seconds: estimated,
            expires_unix: 9_999,
            manifest_checksum: crate::bundle::fnv1a64(&material),
            truncated: false,
        };
        let frame_set: Vec<crate::handoff::HandoffFrame> = (0..frames)
            .map(|part| {
                let start = part * 64 * 1024;
                let end = (start + 64 * 1024).min(bytes);
                let payload = text.as_bytes()[start..end].to_vec();
                crate::handoff::HandoffFrame {
                    index: part,
                    entry_id: 7,
                    part,
                    parts: frames,
                    crc: crate::bundle::crc32(&payload),
                    payload,
                }
            })
            .collect();
        assert!(
            crate::handoff::verify_frames(&plan, &frame_set).is_err(),
            "oversize forged entry verified"
        );
    }

    #[test]
    fn proof14_bundle_refuses_oversize_and_empty() {
        let big = entry(1, &"a".repeat(crate::model::MAX_ENTRY_BYTES + 1));
        assert!(
            crate::bundle::pack_bundle(&[big], &[], 1_000).is_err(),
            "entry past model cap bundled"
        );
        let empty = entry(2, "   ");
        assert!(crate::bundle::pack_bundle(&[empty], &[], 1_000).is_err());
        let zero = entry(0, "ordinary note");
        assert!(crate::bundle::pack_bundle(&[zero], &[], 1_000).is_err());
        let ok = entry(3, "ordinary note");
        assert!(crate::bundle::pack_bundle(&[ok], &[], 1_000).is_ok());
    }

    #[test]
    fn proof14_privacy_audit_scans_past_head() {
        let mut text = "word ".repeat(20_000);
        text.push_str("contact bob@example.com today");
        let mut e = entry(1, "x");
        e.text = text;
        e.sensitive = false;
        let history = history_of(vec![e]);
        let audit = crate::analytics::privacy_audit(&history, 2_000);
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.kind == crate::analytics::PrivacyFindingKind::EmailShaped),
            "email past head missed: {:?}",
            audit.findings.iter().map(|f| f.kind).collect::<Vec<_>>()
        );
    }

    #[test]
    fn proof14_manifest_entry_bytes_capped() {
        let forged = crate::syncproto::ManifestEntry {
            key: "e1".into(),
            hash: 1,
            bytes: u64::MAX,
            version: crate::syncproto::VectorClock::new(),
            updated_unix: 1_000,
            deleted: false,
            sensitive: false,
        };
        assert!(
            crate::syncproto::Manifest::new("dev", 1_000, vec![forged]).is_err(),
            "manifest entry with unbounded bytes accepted"
        );
    }

    #[test]
    fn proof14_merge_entries_result_capped() {
        let a = entry(1, &"a".repeat(200_000));
        let b = entry(2, &"b".repeat(200_000));
        assert!(
            crate::collections::merge_entries(
                &a,
                &b,
                crate::collections::MergeStrategy::Concatenate
            )
            .is_err(),
            "merge result past model cap returned Ok"
        );
        let a = entry(1, "alpha");
        let b = entry(2, "beta");
        assert!(crate::collections::merge_entries(
            &a,
            &b,
            crate::collections::MergeStrategy::Concatenate
        )
        .is_ok());
    }

    #[test]
    fn proof14_export_withholds_empty_and_duplicates() {
        let history = history_of(vec![
            entry(1, "ordinary note"),
            entry(2, "ordinary note"),
            entry(3, "   "),
            entry(4, "another note"),
        ]);
        let out = crate::exchange::export_history(&history, crate::exchange::ExportFormat::Json);
        assert_eq!(
            out.exported, 2,
            "empty/duplicate entries exported (truncated {})",
            out.truncated
        );
        // And the export round-trips to the same count.
        let mut restored = History::new(200);
        let report = crate::exchange::import_into(
            &mut restored,
            &out.text,
            crate::exchange::ExportFormat::Json,
            2_000,
        )
        .unwrap();
        assert_eq!(report.added, out.exported);
    }

    #[test]
    fn proof14_mime_wildcard_offer_not_concrete() {
        let negotiated = crate::mime::negotiate_mime("*/*", &["*/*"]).unwrap();
        assert!(
            negotiated.is_none(),
            "wildcard offered format negotiated as concrete: {negotiated:?}"
        );
        let negotiated = crate::mime::negotiate_mime("text/*", &["text/plain"]).unwrap();
        assert!(negotiated.is_some());
    }

    #[test]
    fn proof14_ranked_search_forged_history_bounded() {
        // A match past the examination cap must not be
        // silently presented as a complete ranking: the
        // search refuses a forged-size history whole.
        let mut entries: Vec<Entry> = (0..10_001u64)
            .map(|i| entry(i + 1, &format!("note number {i}")))
            .collect();
        entries.push(entry(99_999, "needleword"));
        let history = history_of(entries);
        assert!(
            crate::collections::ranked_search(&history, "needleword", 2_000, 10).is_err(),
            "forged-size history ranked as if complete"
        );
    }
}
