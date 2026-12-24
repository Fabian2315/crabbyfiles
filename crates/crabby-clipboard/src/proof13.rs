//! Proof/depth round 13 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-12. Seeded first:
//! the tests below failed on proof12 code before the fixes.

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
            // Avoid scanning the deliberately huge texts
            // some tests build; they are benign by shape.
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
    fn proof13_credential_shapes() {
        // Credential-shaped fixtures are runtime-constructed
        // so no literal token shape lands in the diff.
        let tok_fixture_0 = [
            "cargo login cioA",
            "BCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd",
        ]
        .concat();
        let tok_fixture_1 = ["dapi", "abc123def4567890abc123def4567890"].concat();
        check(
            &[
                "schtasks /create /ru bob /rp hunter2xyz /tn nightly /tr backup.cmd",
                "schtasks /change /tn nightly /ru bob /rp hunter2xyz",
                "dsadd user cn=bob,dc=example,dc=com -pwd hunter2xyz",
                "dsmod user cn=bob,dc=example,dc=com -pwd hunter2xyz",
                "mkpasswd -m sha-512 hunter2xyz",
                "mkpasswd hunter2xyz",
                "pdftk in.pdf output out.pdf user_pw hunter2xyz",
                "pdftk in.pdf output out.pdf owner_pw hunter2xyz",
                "twine upload -u bob -p hunter2xyz dist/*",
                "twine upload --username bob --password hunter2xyz dist/*",
                &tok_fixture_0,
                &tok_fixture_1,
            ],
            &[
                "schtasks /query /tn nightly",
                "schtasks /create /tn nightly /tr backup.cmd /sc daily",
                "dsadd user cn=bob,dc=example,dc=com -disabled no",
                "mkpasswd -m sha-512",
                "pdftk in.pdf output out.pdf",
                "twine upload dist/*",
                "twine check dist/*",
                "cargo login",
                "cargo build --release",
                "the dapi endpoint is documented in the wiki",
            ],
        );
    }

    #[test]
    fn proof13_bare_mnemonic_phrase() {
        check(
            &[
                "legal winner thank year wave sausage worth useful legal winner thank yellow",
                "abandon ability able about above absent absorb abstract absurd abuse access accident",
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            ],
            &[
                // Prose with function words is not a phrase.
                "the winner of the legal case thanked the useful vendor today",
                // Eleven words is not a mnemonic length.
                "legal winner thank year wave sausage worth useful legal winner thank",
                // (Round 15: the comma-separated form of
                // this phrase is the same mnemonic and is
                // now detected; see proof15.)
            ],
        );
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8], bad_crc: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_in = kind.to_vec();
        crc_in.extend_from_slice(data);
        let crc = crate::imagemeta::crc32(&crc_in) ^ u32::from(bad_crc);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn png_ihdr(color_type: u8) -> Vec<u8> {
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, color_type, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr, false));
        png
    }

    #[test]
    fn proof13_image_container_problems_capped_and_sanitised() {
        // 5,000 zero-length text chunks with bad CRCs: the
        // problem list must not grow per chunk, and raw
        // chunk-name bytes must not ride into problem
        // strings (terminal escapes in logs).
        let mut png = png_ihdr(6);
        for _ in 0..5_000 {
            png.extend(png_chunk(b"tEXt", &[], true));
        }
        png.extend(png_chunk(b"\x1b[31", &[], true));
        png.extend(png_chunk(b"IEND", &[], false));
        let c = crate::interchange::inspect_image_container(&png).unwrap();
        assert!(
            c.problems.len() <= 129,
            "problems grew per chunk: {}",
            c.problems.len()
        );
        assert!(
            c.problems
                .iter()
                .all(|p| !p.chars().any(|ch| ch.is_control())),
            "control bytes in problems: {:?}",
            c.problems.last()
        );
        assert!(
            c.items
                .iter()
                .all(|i| !i.name.chars().any(|ch| ch.is_control())),
            "control bytes in item names"
        );
        assert!(
            c.flags.len() <= 16,
            "flags grew per chunk: {}",
            c.flags.len()
        );
    }

    fn cf_html_payload(extra_header: &str, frag: Option<(usize, usize)>) -> String {
        // Fixed-width offsets so header length is known.
        let fragment = "<b>hello</b>";
        let prefix = "<html><body><!--StartFragment-->";
        let suffix = "<!--EndFragment--></body></html>";
        let template = format!(
            "Version:0.9\r\n{extra_header}StartHTML:0000000000\r\nEndHTML:0000000000\r\n\
             StartFragment:0000000000\r\nEndFragment:0000000000\r\n"
        );
        let start_html = template.len();
        let (start_fragment, end_fragment) = frag.unwrap_or((
            start_html + prefix.len(),
            start_html + prefix.len() + fragment.len(),
        ));
        let end_html = start_html + prefix.len() + fragment.len() + suffix.len();
        format!(
            "Version:0.9\r\n{extra_header}StartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\n\
             StartFragment:{start_fragment:010}\r\nEndFragment:{end_fragment:010}\r\n\
             {prefix}{fragment}{suffix}"
        )
    }

    #[test]
    fn proof13_cf_html_duplicate_headers_not_well_formed() {
        let payload = cf_html_payload("Version:9.9\r\n", None);
        let parsed = crate::interchange::parse_cf_html(&payload).unwrap();
        assert!(
            !parsed.is_well_formed(),
            "duplicate Version header read as well-formed: {:?}",
            parsed.diagnostics
        );
        let payload = cf_html_payload("StartFragment:0000000001\r\n", None);
        let parsed = crate::interchange::parse_cf_html(&payload).unwrap();
        assert!(
            !parsed.is_well_formed(),
            "duplicate StartFragment header read as well-formed"
        );
    }

    #[test]
    fn proof13_cf_html_fragment_into_header_withheld() {
        // Fragment offsets pointing into the header must not
        // return header text as the fragment.
        let payload = cf_html_payload("", Some((0, 24)));
        let parsed = crate::interchange::parse_cf_html(&payload).unwrap();
        assert!(
            parsed.fragment.as_deref() != Some(&payload[..24]),
            "header text returned as fragment: {:?}",
            parsed.fragment
        );
    }

    #[test]
    fn proof13_build_cf_html_output_within_cap() {
        let fragment = "x".repeat(crate::interchange::MAX_INTERCHANGE_BYTES - 10);
        match crate::interchange::build_cf_html(&fragment, None) {
            Ok(out) => assert!(
                out.len() <= crate::interchange::MAX_INTERCHANGE_BYTES,
                "built payload {} bytes exceeds the parse cap",
                out.len()
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof13_build_uri_list_encoded_output_within_cap() {
        // Percent-encoding triples spaces: the charged size
        // must be the encoded size, not the raw item size.
        let item = format!("/{}", " ".repeat(1_500_000));
        match crate::interchange::build_uri_list(&[&item]) {
            Ok(out) => assert!(
                out.len() <= crate::interchange::MAX_INTERCHANGE_BYTES,
                "built uri-list {} bytes exceeds the parse cap",
                out.len()
            ),
            Err(_) => {}
        }
        // The `file://` prefix and CRLF per item count too.
        let items: Vec<String> = (0..4_096)
            .map(|i| format!("/tmp/{i:04}{}", "a".repeat(1_014)))
            .collect();
        let refs: Vec<&str> = items.iter().map(|s| s.as_str()).collect();
        match crate::interchange::build_uri_list(&refs) {
            Ok(out) => assert!(
                out.len() <= crate::interchange::MAX_INTERCHANGE_BYTES,
                "built uri-list {} bytes exceeds the parse cap",
                out.len()
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof13_export_output_within_import_cap() {
        // Framing (JSON fields, CSV columns, text
        // separators) is part of the output: an export
        // reporting truncated=0 must round-trip through
        // the import cap. Seeded with JSON, whose framing
        // is largest; the charge table covers all formats.
        let entries: Vec<Entry> = (0..2_000u64)
            .map(|i| {
                let mut text = format!("note{i:05}");
                text.push_str(&"x".repeat(8_380 - text.len()));
                entry(i + 1, &text)
            })
            .collect();
        let history = history_of(entries);
        let out = crate::exchange::export_history(&history, crate::exchange::ExportFormat::Json);
        assert!(
            out.text.len() <= crate::exchange::MAX_IMPORT_BYTES,
            "JSON export {} bytes exceeds import cap (exported {}, truncated {})",
            out.text.len(),
            out.exported,
            out.truncated
        );
        assert!(out.truncated > 0, "framing overflow not truncated");
    }

    #[test]
    fn proof13_csv_field_budget_counts_truncated_not_invalid() {
        // A wide CSV exhausts the global field budget after
        // ~195 rows; the remaining valid rows are truncated
        // by the budget, not invalid entries.
        let mut csv = String::from("text");
        for i in 0..1_023 {
            csv.push_str(&format!(",col{i}"));
        }
        csv.push('\n');
        for i in 0..600 {
            csv.push_str(&format!("note{i}"));
            csv.push_str(&",".repeat(1_023));
            csv.push('\n');
        }
        let mut history = History::new(5_000);
        let report = crate::exchange::import_into(
            &mut history,
            &csv,
            crate::exchange::ExportFormat::Csv,
            2_000,
        )
        .unwrap();
        assert!(
            report.truncated > 0,
            "budget-exhausted rows not counted truncated: {report:?}"
        );
        assert_eq!(
            report.skipped_invalid, 0,
            "valid rows counted invalid: {report:?}"
        );
        assert!(report.added > 100, "too few rows imported: {report:?}");
    }

    #[test]
    fn proof13_merge_refuses_over_cap_side() {
        // Entries past the per-side cap were silently
        // ignored (and their tombstones still consulted):
        // refuse whole instead of a false-complete merge.
        let entries: Vec<Entry> = (0..10_001u64)
            .map(|i| entry(i + 1, &format!("note number {i}")))
            .collect();
        let left = crate::crdtmerge::ReplicaState {
            device: "left".into(),
            clock: crate::syncproto::VectorClock::new(),
            entries,
            tombstones: Vec::new(),
        };
        let right = crate::crdtmerge::ReplicaState {
            device: "right".into(),
            clock: crate::syncproto::VectorClock::new(),
            entries: Vec::new(),
            tombstones: Vec::new(),
        };
        assert!(
            crate::crdtmerge::merge_replicas(&left, &right).is_err(),
            "over-cap replica merged as if complete"
        );
    }

    #[test]
    fn proof13_from_history_sensitive_prefix_does_not_starve_syncable() {
        // 10,000 sensitive entries ahead of one syncable
        // entry: take-then-filter dropped the syncable one
        // silently.
        let mut entries: Vec<Entry> = (0..10_000u64)
            .map(|i| {
                let mut e = entry(i + 1, &format!("secret note {i}"));
                e.sensitive = true;
                e
            })
            .collect();
        entries.push(entry(99_999, "ordinary syncable note"));
        let history = history_of(entries);
        let tombstones = vec![
            crate::crdtmerge::Tombstone::new(
                "secret note 7",
                2_000,
                crate::syncproto::VectorClock::new(),
            ),
            crate::crdtmerge::Tombstone::new(
                "deleted ordinary note",
                2_000,
                crate::syncproto::VectorClock::new(),
            ),
        ];
        let state = crate::crdtmerge::ReplicaState::from_history(
            "dev",
            &history,
            crate::syncproto::VectorClock::new(),
            tombstones,
        );
        assert!(
            state
                .entries
                .iter()
                .any(|e| e.text == "ordinary syncable note"),
            "syncable entry starved by sensitive prefix: {} entries",
            state.entries.len()
        );
        assert_eq!(
            state.tombstones.len(),
            1,
            "sensitive tombstone exported or benign dropped"
        );
    }

    fn merge_outcome(entries: Vec<Entry>) -> crate::crdtmerge::MergeOutcome {
        crate::crdtmerge::MergeOutcome {
            entries,
            tombstones: Vec::new(),
            clock: crate::syncproto::VectorClock::new(),
            report: crate::crdtmerge::MergeReport {
                entries_out: 0,
                only_left: 0,
                only_right: 0,
                both: 0,
                resurrected: 0,
                tombstoned: 0,
                tombstones_out: 0,
                tombstones_truncated: 0,
                entries_truncated: 0,
            },
        }
    }

    #[test]
    fn proof13_apply_merge_respects_byte_budget() {
        // Maximum-size entries fit the count cap but not
        // the byte budget; the excess must be truncated
        // and counted, not applied whole for the next
        // save to refuse.
        let entries: Vec<Entry> = (0..4u64)
            .map(|i| {
                let mut text = format!("note{i:04}");
                text.push_str(&"x".repeat(crate::model::MAX_ENTRY_BYTES - text.len()));
                entry(i + 1, &text)
            })
            .collect();
        let mut history = History::new(200);
        history.byte_budget = crate::model::MAX_ENTRY_BYTES;
        let report = crate::crdtmerge::apply_merge(&mut history, merge_outcome(entries));
        assert!(
            history.unpinned_bytes() <= history.byte_budget,
            "unpinned bytes {} over budget {}",
            history.unpinned_bytes(),
            history.byte_budget
        );
        assert!(report.entries_truncated > 0, "budget drops uncounted");
        assert_eq!(report.entries_out, history.entries.len());
    }

    #[test]
    fn proof13_apply_merge_pinned_exempt_from_cap() {
        // Pinned entries are exempt from the count cap in
        // the model; local pinned sensitive entries must
        // not consume the unpinned slots, and pinned
        // incoming entries must not be dropped by it.
        let mut history = History::new(2);
        history.entries = (0..2u64)
            .map(|i| {
                let mut e = entry(i + 1, &format!("pinned secret {i}"));
                e.pinned = true;
                e.sensitive = true;
                e
            })
            .collect();
        let incoming = vec![entry(10, "incoming one"), entry(11, "incoming two")];
        let report = crate::crdtmerge::apply_merge(&mut history, merge_outcome(incoming));
        assert_eq!(report.entries_out, 2, "unpinned incoming starved by pinned");
        assert_eq!(history.entries.len(), 4);

        let mut history = History::new(2);
        let incoming: Vec<Entry> = (0..3u64)
            .map(|i| {
                let mut e = entry(20 + i, &format!("pinned incoming {i}"));
                e.pinned = true;
                e
            })
            .collect();
        let report = crate::crdtmerge::apply_merge(&mut history, merge_outcome(incoming));
        assert_eq!(
            report.entries_out, 3,
            "pinned incoming dropped by count cap"
        );
        assert_eq!(history.entries.len(), 3);
    }

    #[test]
    fn proof13_manifest_refuses_huge_history() {
        // A forged history far past any legitimate size was
        // scanned whole (twice) before any cap applied.
        let entries: Vec<Entry> = (0..20_001u64)
            .map(|i| {
                let mut e = entry(i + 1, &format!("secret note {i}"));
                e.sensitive = true;
                e
            })
            .collect();
        let history = history_of(entries);
        assert!(
            crate::syncproto::manifest_from_history(&history, "dev", 2_000).is_err(),
            "huge forged history scanned whole for a manifest"
        );
    }

    #[test]
    fn proof13_save_refuses_huge_history() {
        let entries: Vec<Entry> = (0..20_001u64)
            .map(|i| {
                let mut e = entry(i + 1, &format!("secret note {i}"));
                e.sensitive = true;
                e
            })
            .collect();
        let history = history_of(entries);
        let path =
            std::env::temp_dir().join(format!("crabby-proof13-save-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let result = crate::persist::save_history(&history, &path);
        assert!(result.is_err(), "huge forged history saved: {result:?}");
        assert!(!path.exists(), "refused save still wrote the store");
    }

    #[test]
    fn proof13_journal_cleared_duplicate_text_refused_at_record() {
        // Duplicate texts in a cleared snapshot recorded
        // fine, then wedged undo forever.
        let mut journal = crate::journal::Journal::new();
        let op = crate::journal::JournalOp::ClearedUnpinned {
            removed: vec![(0, entry(1, "same note")), (1, entry(2, "same note"))],
        };
        assert!(
            journal.record(op).is_err(),
            "duplicate-text cleared snapshot recorded"
        );
    }

    #[test]
    fn proof13_handoff_duplicate_id_plan_is_buildable() {
        // A duplicate-id history produced a plan its own
        // frame builder rejected.
        let history = history_of(vec![
            entry(7, "alpha note"),
            entry(7, "beta note"),
            entry(8, "gamma note"),
        ]);
        let plan = crate::handoff::plan_handoff(
            &history,
            &[],
            crate::handoff::HandoffChannel::Lan,
            3_600,
            1_000,
        )
        .unwrap();
        let mut ids: Vec<u64> = plan.entries.iter().map(|e| e.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), plan.entries.len(), "plan lists an id twice");
        assert!(
            crate::handoff::build_frames(&history, &plan, 1_000).is_ok(),
            "plan not buildable"
        );
    }

    #[test]
    fn proof13_png_without_image_data_not_intact() {
        // IHDR + IEND with correct CRCs but no IDAT: no
        // image data, not intact.
        let mut png = png_ihdr(6);
        png.extend(png_chunk(b"IEND", &[], false));
        let report = crate::imagemeta::image_meta_report(&png).unwrap();
        assert!(!report.intact, "PNG with no IDAT reported intact");
        // An empty IDAT carries no image data either.
        let mut png = png_ihdr(6);
        png.extend(png_chunk(b"IDAT", &[], false));
        png.extend(png_chunk(b"IEND", &[], false));
        let report = crate::imagemeta::image_meta_report(&png).unwrap();
        assert!(!report.intact, "PNG with empty IDAT reported intact");
        // Palette image without PLTE cannot render.
        let mut png = png_ihdr(3);
        png.extend(png_chunk(b"IDAT", &[1, 2, 3], false));
        png.extend(png_chunk(b"IEND", &[], false));
        let report = crate::imagemeta::image_meta_report(&png).unwrap();
        assert!(!report.intact, "palette PNG without PLTE reported intact");
    }

    #[test]
    fn proof13_jpeg_empty_scan_not_intact() {
        // SOF + SOS header + immediate EOI: zero entropy
        // bytes is not an intact image.
        let mut jpg = vec![0xFF, 0xD8];
        // SOF0: 1x1, 1 component.
        jpg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
        // SOS header, then EOI with no entropy data.
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 63, 0]);
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        let report = crate::imagemeta::image_meta_report(&jpg).unwrap();
        assert!(!report.intact, "JPEG with empty scan reported intact");
    }

    #[test]
    fn proof13_codec_encoders_accept_in_cap_plain_text() {
        // Worst-case expansion pre-checks refused plain
        // text whose actual output is well inside the caps.
        let plain = "a".repeat(300_000);
        let out = crate::codec::html_entities_encode(&plain)
            .expect("300 KB plain text refused by html entity encoder");
        assert_eq!(out.len(), 300_000);
        let plain = vec![b'a'; 800_000];
        let out = crate::codec::quoted_printable_encode(&plain)
            .expect("800 KB plain data refused by quoted-printable encoder");
        assert!(out.len() <= crate::codec::MAX_CODEC_OUTPUT_BYTES);
    }

    #[test]
    fn proof13_vault_scan_colon_card_and_prefixed_token() {
        // Colon-grouped cards and label-prefixed tokens are
        // the same credentials with different punctuation.
        let plan = crate::vault::scan_text("card 4111:1111:1111:1111 on file").unwrap();
        assert_eq!(
            plan.count(crate::vault::VaultKind::PaymentCard),
            1,
            "colon-grouped card missed: {} spans",
            plan.total()
        );
        let token = format!("ghp_{}", "a".repeat(36));
        let plan = crate::vault::scan_text(&format!("token:{token}")).unwrap();
        assert_eq!(
            plan.count(crate::vault::VaultKind::GitHubToken),
            1,
            "label-prefixed GitHub token missed: {} spans",
            plan.total()
        );
        let plan = crate::vault::scan_text(&format!("https://example.com/?t={token}")).unwrap();
        assert_eq!(plan.count(crate::vault::VaultKind::GitHubToken), 1);
    }

    #[test]
    fn proof13_vault_entry_oversize_refused_before_scan() {
        // An over-cap entry must be refused from length,
        // not sensitivity-scanned whole first.
        let mut e = entry(1, "x");
        e.text = format!("password=hunter2xyz {}", "x".repeat(300_000));
        e.sensitive = false;
        let err = crate::vault::redaction_plan_for_entry(&e).unwrap_err();
        assert!(
            err.contains("limit"),
            "oversize entry scanned before refusal: {err}"
        );
        let err = crate::vault::tokenize_entry(&e).unwrap_err();
        assert!(err.contains("limit"), "oversize entry scanned: {err}");
    }

    #[test]
    fn proof13_recipe_depends_on_capped() {
        // depends_on had no cap: 100k duplicate deps meant
        // quadratic name scans and an issue per dep.
        let mut recipe = crate::bundle::Recipe::new("nightly", "trim");
        recipe.depends_on = vec!["missing".to_string(); 100_000];
        let (reports, _order) = crate::bundle::validate_recipes(&[recipe]).unwrap();
        assert!(!reports[0].ok(), "100k dependencies validated clean");
        assert!(
            reports[0].issues.len() <= 8,
            "issue per dependency: {}",
            reports[0].issues.len()
        );
    }

    #[test]
    fn proof13_rrule_byday_multibyte_no_panic() {
        // split_at(len-2) landed inside a multibyte char.
        assert!(crate::cards::parse_rrule("FREQ=DAILY;BYDAY=\u{20ac}a").is_err());
        assert!(crate::cards::parse_rrule("FREQ=DAILY;BYDAY=\u{1f980}MO").is_err());
        assert!(crate::cards::parse_rrule("FREQ=MONTHLY;BYDAY=1MO,-1FR").is_ok());
    }

    #[test]
    fn proof13_redact_adjacent_phones_both_masked() {
        // Two numbers in one phone-character run: only the
        // second was masked, the first survived a report
        // presented as redacted.
        let report = crate::share::redact_text(
            "call +1 415-555-0132 +44 20 7946 0958 today",
            crate::share::RedactionPolicy::default(),
        )
        .unwrap();
        assert!(
            !report.text.contains("415-555-0132"),
            "first phone leaked: {}",
            report.text
        );
        assert!(
            !report.text.contains("7946 0958"),
            "second phone leaked: {}",
            report.text
        );
    }

    #[test]
    fn proof13_table_plain_password_row_refused() {
        // A plain alphabetic password is still a password
        // when the key cell names it.
        let table = crate::tables::ExtractedTable {
            caption: None,
            header: None,
            rows: vec![vec!["password".into(), "huntertwo".into()]],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(table.to_markdown().is_err(), "password row rendered");
        let table = crate::tables::ExtractedTable {
            caption: None,
            header: None,
            rows: vec![vec![
                "service".into(),
                "api_key".into(),
                "plainvalue".into(),
            ]],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(table.to_markdown().is_err(), "offset password row rendered");
    }

    #[test]
    fn proof13_fuzzy_search_and_explain_agree_on_initials() {
        let history = history_of(vec![entry(1, "alpha beta alpha")]);
        let report = crate::fuzzy::fuzzy_search(&history, "aba", 10).unwrap();
        let explained = crate::fuzzy::explain_fuzzy(&history.entries[0], "aba").unwrap();
        assert_eq!(
            !report.hits.is_empty(),
            explained[0].1.is_some(),
            "search/explain disagree: hits {} explained {:?}",
            report.hits.len(),
            explained[0].1
        );
    }

    #[test]
    fn proof13_markdown_outline_slugs_unique() {
        let outline = crate::markdown::markdown_outline("# Intro\n# Intro\n# Intro-1\n").unwrap();
        let mut slugs: Vec<&str> = outline.headings.iter().map(|h| h.slug.as_str()).collect();
        slugs.sort_unstable();
        slugs.dedup();
        assert_eq!(
            slugs.len(),
            outline.headings.len(),
            "duplicate slugs: {:?}",
            outline.headings.iter().map(|h| &h.slug).collect::<Vec<_>>()
        );
    }

    #[test]
    fn proof13_dlp_forged_kind_reclassified() {
        // kind is a public field: code text labelled Text
        // must still hit the code rule.
        let mut e = entry(1, "fn main() { println!(\"hi\"); }");
        e.kind = EntryKind::Text;
        let decision = crate::dlp::balanced_policy().evaluate(
            &e,
            crate::dlp::Destination::PublicWeb,
            crate::dlp::Channel::Paste,
        );
        assert_eq!(
            decision.action,
            crate::dlp::DlpAction::RedactFirst,
            "forged kind bypassed code rule: {decision:?}"
        );
    }

    #[test]
    fn proof13_paste_pipe_to_shell_variants_warn() {
        for text in [
            "curl https://example.com/x |  sh",
            "curl https://example.com/x |\tsh",
            "curl https://example.com/x | /bin/sh",
            "curl https://example.com/x | zsh",
            "wget -qO- https://example.com/x | python3",
            "curl https://example.com/x|bash",
        ] {
            let plan =
                crate::paste::plan_paste_text(text, crate::paste::PasteTarget::Terminal).unwrap();
            assert!(
                plan.warnings.iter().any(|w| w.code == "pipe-to-shell"),
                "no pipe-to-shell warning for {text:?}: {:?}",
                plan.warnings.iter().map(|w| w.code).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn proof13_smartpaste_wrapped_uppercase_url_cleaned() {
        let (out, changed) = crate::smartpaste::clean_urls_in_text(
            "[docs](HTTPS://example.com/?utm_source=tracker)",
        )
        .unwrap();
        assert_eq!(changed, 1, "wrapped uppercase URL not cleaned: {out}");
        assert!(!out.contains("utm_source"), "tracking param kept: {out}");
    }

    #[test]
    fn proof13_announce_summary_keeps_sensitive_flag() {
        let mut secret = entry(1, "ordinary looking note");
        secret.sensitive = true;
        let events = vec![crate::announce::TimedEvent {
            at_ms: 0,
            event: crate::announce::AnnounceEvent::Copied {
                entry: Some(secret),
            },
        }];
        let config = crate::announce::AnnounceConfig {
            max_polite: 0,
            ..Default::default()
        };
        let plan = crate::announce::plan_announcements(&events, config);
        assert_eq!(plan.dropped_polite, 1);
        assert!(
            plan.announcements.iter().all(|a| a.involves_sensitive),
            "summary lost sensitive involvement: {:?}",
            plan.announcements
                .iter()
                .map(|a| a.involves_sensitive)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn proof13_extract_html_links_ignores_text_mentions() {
        // href= in text content is not an anchor, and an
        // unsafe scheme must never be reported as a link.
        let links = crate::rich::extract_html_links("<p>href=\"javascript:alert(1)\"</p>").unwrap();
        assert!(links.is_empty(), "text mention extracted: {links:?}");
        let links =
            crate::rich::extract_html_links("<p><a href=\"https://example.com/\">x</a></p>")
                .unwrap();
        assert_eq!(links, vec!["https://example.com/".to_string()]);
    }
}
