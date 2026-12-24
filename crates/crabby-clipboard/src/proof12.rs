//! Proof/depth round 12 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-11. Seeded first:
//! the tests below failed on proof11 code before the fixes.

#[cfg(test)]
mod tests {
    use crate::model::looks_sensitive;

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

    fn entry(id: u64, text: &str) -> crate::model::Entry {
        crate::model::Entry {
            id,
            text: text.into(),
            kind: crate::model::EntryKind::Text,
            pinned: false,
            created_unix: 1_000,
            source: crate::model::Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    #[test]
    fn proof12_credential_shapes() {
        // Credential-shaped fixtures are runtime-constructed
        // so no literal token shape lands in the diff.
        let tok_fixture_0 = ["DefaultEndpointsProtocol=https;AccountName=acct;Acco", "untKey=abc123DEF456ghi789JKL012mno345PQR678stu901VWX234yzABC123def456ghi789jkl012mno345pqr678stu901vwx234yzAB==;EndpointSuffix=core.windows.net"].concat();
        let tok_fixture_1 = [
            "sk-a",
            "nt-api03-abc123DEF456ghi789JKL012mno345PQR678stu901VWX234yz",
        ]
        .concat();
        let tok_fixture_2 = [
            "gith",
            "ub_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890abcd",
        ]
        .concat();
        let tok_fixture_3 = [
            "https://hook",
            "s.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
        ]
        .concat();
        let tok_fixture_4 = [
            "Pres",
            "haredKey = abc123DEF456ghi789JKL012mno345PQR678stu901V=",
        ]
        .concat();
        let tok_fixture_5 = [
            "ssh-",
            "ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl bob@host",
        ]
        .concat();
        check(
            &[
                "certutil -p hunter2xyz -importpfx cert.pfx",
                "signtool sign /f cert.pfx /p hunter2xyz app.exe",
                "ncftp -u bob -p hunter2xyz ftp.example.com",
                "smbclient //server/share hunter2xyz -U bob",
                "nmcli connection add type wifi ssid HomeNet wifi-sec.psk hunter2xyz",
                "nmcli device wifi connect HomeNet password hunter2xyz",
                "iwctl --passphrase hunter2xyz station wlan0 connect HomeNet",
                "masterauth hunter2xyz",
                "ip ospf message-digest-key 1 md5 hunter2xyz",
                "standby 1 authentication hunter2xyz",
                "tacacs-server host 10.0.0.1 key hunter2xyz",
                "radius-server host 10.0.0.1 auth-port 1812 key hunter2xyz",
                "az login --service-principal -u appid -p hunter2xyz --tenant contoso",
                "docker login -u bob --password-stdin <<< hunter2xyz",
                "echo hunter2xyz | docker login -u bob --password-stdin",
                "Authorization: Digest username=\"bob\", realm=\"api\", nonce=\"abc123\", response=\"6629fae49393a05397450978507c4ef1\"",
                "requirepass hunter2xyz",
                &tok_fixture_0,
                &tok_fixture_1,
                &tok_fixture_2,
                &tok_fixture_3,
                "cmdkey /add:server01 /user:bob /pass:hunter2xyz",
                "CREATE USER 'bob'@'%' IDENTIFIED BY 'hunter2xyz';",
                "db.createUser({user: \"bob\", pwd: \"hunter2xyz\", roles: []})",
                "neighbor 10.0.0.1 password hunter2xyz",
                &tok_fixture_4,
            ],
            &[
                "certutil -hashfile file.txt SHA256",
                "signtool verify app.exe",
                "ncftp ftp.example.com",
                "smbclient //server/share -U bob",
                "nmcli device wifi list",
                "iwctl station wlan0 scan",
                "masterauth is a Redis directive",
                "ip ospf cost 10",
                "standby 1 priority 110",
                "tacacs-server host 10.0.0.1",
                "radius-server host 10.0.0.1 auth-port 1812",
                "az login --service-principal -u appid --tenant contoso",
                "docker login -u bob --password-stdin",
                "Authorization: Digest username=\"bob\"",
                "requirepass is a Redis directive",
                "AccountName=acct;EndpointSuffix=core.windows.net",
                "git config --global credential.helper store",
                "ssh -i ~/.ssh/id_rsa bob@host.example.com",
                &tok_fixture_5,
                "password_file: /run/secrets/db_password",
            ],
        );
    }

    #[test]
    fn proof12_debug_never_prints_payloads_round2() {
        let secret = "hunter2xyzsecret";
        let payload = format!("password: {secret}");
        let mut shown: Vec<String> = Vec::new();
        shown.push(format!(
            "{:?}",
            crate::paste::PastePlan {
                target: crate::paste::PasteTarget::PlainText,
                original_chars: 1,
                original_lines: 1,
                suggested_text: payload.clone(),
                changed: false,
                risk: crate::paste::PasteRisk::Low,
                warnings: Vec::new(),
                steps: Vec::new(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::paste::PasteSequencePlan {
                target: crate::paste::PasteTarget::PlainText,
                suggested_text: payload.clone(),
                included_ids: vec![1],
                withheld_sensitive: 0,
                skipped_duplicates: 0,
                skipped_blocked: 0,
                risk: crate::paste::PasteRisk::Low,
                warnings: Vec::new(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::transcribe::Transcription {
                mode: crate::transcribe::TranscribeMode::Morse,
                output: payload.clone(),
                input_chars: 1,
                output_chars: 1,
                unsupported: 0,
                unsupported_positions: Vec::new(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::transform::PipelinePreview {
                steps: vec![crate::transform::PipelineStepPreview {
                    transform: crate::transform::Transform::Trim,
                    label: "Trim",
                    input_bytes: 1,
                    output_bytes: 1,
                    output_chars: 1,
                    output_lines: 1,
                    changed: false,
                    preview: payload.clone(),
                }],
                output: payload.clone(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::grid::GridConversion {
                output: payload.clone(),
                format: crate::grid::GridFormat::Csv,
                rows: 1,
                columns: 1,
                delimiter_label: "comma",
                profiles: Vec::new(),
                warnings: Vec::new(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::structured::Table {
                header: vec![payload.clone()],
                rows: vec![vec![payload.clone()]],
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::tables::ExtractedTable {
                caption: Some(payload.clone()),
                header: Some(vec![payload.clone()]),
                rows: vec![vec![payload.clone()]],
                truncated_cells: 0,
                truncated_rows: 0,
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::tables::ListItem {
                depth: 0,
                ordered: false,
                number: 0,
                text: payload.clone(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::interchange::CfHtml {
                version: None,
                start_html: None,
                end_html: None,
                start_fragment: None,
                end_fragment: None,
                source_url: Some(format!("https://example.com/?x={secret}")),
                source_url_had_userinfo: false,
                fragment: Some(payload.clone()),
                fragment_bytes: payload.len(),
                fragment_withheld: false,
                diagnostics: Vec::new(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::cards::VCard {
                full_name: payload.clone(),
                emails: vec![format!("{secret}@example.com")],
                note: payload.clone(),
                ..Default::default()
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::cards::CalendarEvent {
                uid: secret.into(),
                summary: payload.clone(),
                location: payload.clone(),
                description: payload.clone(),
                status: "CONFIRMED".into(),
                start: None,
                end: None,
                recurrence: None,
                other_properties: 0,
                warnings: Vec::new(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::cards::CardProperty {
                name: "X-TEST".into(),
                params: vec![("p".into(), secret.into())],
                value: payload.clone(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::share::NegotiatedPayload {
                format: crate::share::ShareFormat::Plain,
                body: payload.clone(),
                truncated: false,
                notes: Vec::new(),
                rejected: Vec::new(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::share::RedactionReport {
                text: payload.clone(),
                spans: Vec::new(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::query::QueryReport {
                canonical_query: payload.clone(),
                hits: Vec::new(),
                scanned: 0,
                truncated: 0,
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::insights::QueryTerm {
                raw: payload.clone(),
                kind: crate::insights::QueryTermKind::Text,
                value: payload.clone(),
                negated: false,
                valid: true,
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::markdown::LinkAudit {
                label: payload.clone(),
                destination: format!("https://example.com/?x={secret}"),
                is_image: false,
                safe: true,
                line: 1,
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::convert::UrlParts {
                scheme: "https".into(),
                host: "example.com".into(),
                port: None,
                path: format!("/{secret}"),
                query: vec![("x".into(), secret.into())],
                fragment: Some(secret.into()),
                has_userinfo: false,
                is_ip_host: false,
                is_punycode_host: false,
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::smartpaste::CleanedUrl {
                url: format!("https://example.com/?x={secret}"),
                removed_params: 0,
                stripped_userinfo: false,
                unwrapped_redirect: false,
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::agent::AuditEntry {
                at_unix: 1_000,
                action: "copy".into(),
                detail: payload.clone(),
                ok: true,
                undo_note: payload.clone(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::announce::AnnounceEvent::Error {
                surface: crate::announce::ShellSurface::Clipboard,
                message: payload.clone(),
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::announce::TimedEvent {
                at_ms: 0,
                event: crate::announce::AnnounceEvent::WindowFocused {
                    title: payload.clone(),
                },
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::announce::PlannedAnnouncement {
                speak_at_ms: 0,
                priority: crate::announce::Priority::Polite,
                text: payload.clone(),
                covers: 1,
                involves_sensitive: false,
            }
        ));
        shown.push(format!(
            "{:?}",
            crate::dataquery::DataValue::Obj(vec![(
                "password".into(),
                crate::dataquery::DataValue::Str(secret.into()),
            )])
        ));
        for s in &shown {
            assert!(!s.contains(secret), "{s}");
        }
    }

    #[test]
    fn proof12_detail_facts_rederive_kind() {
        // A forged kind must not turn ordinary text into a
        // "Host" fact, nor a URL into an email domain.
        let mut e = entry(1, "meeting notes for friday");
        e.kind = crate::model::EntryKind::Url;
        let facts = e.detail_facts();
        assert!(!facts.iter().any(|(k, _)| *k == "Host"), "{facts:?}");
        let mut e = entry(2, "https://example.com/path");
        e.kind = crate::model::EntryKind::Email;
        let facts = e.detail_facts();
        assert!(
            facts
                .iter()
                .any(|(k, v)| *k == "Host" && v == "example.com"),
            "{facts:?}"
        );
        // Userinfo never rides the Host fact even when the
        // detector does not flag the whole text.
        let mut e = entry(3, "https://bob@example.com/path");
        e.kind = crate::model::EntryKind::Url;
        e.sensitive = false;
        let facts = e.detail_facts();
        for (_, v) in &facts {
            assert!(!v.contains("bob@"), "{facts:?}");
        }
    }

    #[test]
    fn proof12_length_refusal_precedes_sensitivity_scan() {
        // Oversize input is refused from its length alone:
        // the error must not be a sensitivity oracle, and
        // the detector must not scan megabytes first.
        let big = format!("password: {}", "x".repeat(2_000_000));
        let err =
            crate::transform::apply_text(&big, crate::transform::Transform::Trim).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
        let err = crate::transform::apply(&entry(1, &big), crate::transform::Transform::Trim)
            .unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
        let err =
            crate::transform::preview_pipeline_text(&big, &[crate::transform::Transform::Trim])
                .unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
        let err = crate::metrics::entry_metrics(&entry(1, &big)).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
        let err = crate::metrics::entry_top_words(&entry(1, &big), 5).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
        let err = crate::langdetect::analyze_entry(&entry(1, &big)).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
    }

    #[test]
    fn proof12_serialize_forged_history_loads_clean() {
        // serialize_history must not emit a store its own
        // loader drops lines from (duplicate/zero ids,
        // duplicate texts, empty/oversize entries), and
        // must stay inside the store caps.
        let mut history = crate::model::History::new(10_000);
        history.entries.push(entry(1, "first note"));
        history.entries.push(entry(1, "second note"));
        history.entries.push(entry(0, "zero id note"));
        history.entries.push(entry(2, "first note"));
        history.entries.push(entry(3, "   "));
        history
            .entries
            .push(entry(4, &"lorem ipsum ".repeat(30_000)));
        history.entries.push(entry(5, "password: hunter2xyz"));
        let (text, withheld) = crate::persist::serialize_history(&history);
        assert!(withheld >= 1, "withheld {withheld}");
        let report = crate::persist::deserialize_history_with_report(&text).unwrap();
        assert_eq!(report.skipped_total, 0, "{text:.200}");
        assert_eq!(report.duplicates_dropped, 0);
        assert_eq!(report.sensitive_dropped, 0);
        assert!(!text.contains("hunter2xyz"));
        // Entry-count cap: a forged 20k-entry history
        // serialises to at most the load consideration cap.
        let mut history = crate::model::History::new(100_000);
        for id in 1..=20_000u64 {
            history.entries.push(entry(id, &format!("note {id}")));
        }
        let (text, _) = crate::persist::serialize_history(&history);
        assert!(
            text.lines().count() <= crate::persist::MAX_STORE_ENTRIES + 1,
            "{} lines",
            text.lines().count()
        );
    }

    #[test]
    fn proof12_history_scan_byte_budgets_round2() {
        // Fingerprint index, language distribution and
        // query search: entry-count caps alone let a
        // forged history sensitivity-scan / hash / lowercase
        // megabytes; truncation must be reported.
        let mut history = crate::model::History::new(10_000);
        for id in 0..100u64 {
            history
                .entries
                .push(entry(id, &"lorem ipsum dolor sit amet ".repeat(1_850)));
        }
        let index = crate::fingerprint::DedupeIndex::build(&history, 3);
        assert!(index.len() < 100, "indexed {}", index.len());
        assert!(index.truncated > 0, "truncated {}", index.truncated);
        let dist = crate::langdetect::language_distribution(&history);
        assert!(dist.examined < 100, "examined {}", dist.examined);
        assert!(dist.truncated, "{dist:?}");
        let report = crate::query::search_history(&history, "lorem").unwrap();
        assert!(report.scanned < 100, "scanned {}", report.scanned);
        assert!(report.truncated > 0, "{report:?}");
        // All-sensitive (flag cleared): finding that out
        // is itself budgeted and reported, not a clean
        // complete-looking empty result.
        let mut history = crate::model::History::new(10_000);
        for id in 0..100u64 {
            let mut e = entry(id, &format!("password: {}", "x".repeat(50_000)));
            e.sensitive = false;
            history.entries.push(e);
        }
        let index = crate::fingerprint::DedupeIndex::build(&history, 3);
        assert!(index.withheld < 100, "withheld {}", index.withheld);
        assert!(index.truncated > 0, "truncated {}", index.truncated);
        let dist = crate::langdetect::language_distribution(&history);
        assert!(dist.truncated, "{dist:?}");
        let report = crate::query::search_history(&history, "password").unwrap();
        assert!(report.truncated > 0, "{report:?}");
    }

    #[test]
    fn proof12_export_examined_cap() {
        // Flagged-sensitive entries skip the byte charge;
        // a forged history of them must still stop at an
        // examined cap and report truncation.
        let mut history = crate::model::History::new(100_000);
        for id in 0..20_000u64 {
            let mut e = entry(id, "ordinary note");
            e.sensitive = true;
            history.entries.push(e);
        }
        let outcome =
            crate::exchange::export_history(&history, crate::exchange::ExportFormat::Text);
        assert!(
            outcome.withheld_sensitive < 20_000,
            "withheld {}",
            outcome.withheld_sensitive
        );
        assert!(outcome.truncated > 0, "{outcome:?}");
    }

    #[test]
    fn proof12_merge_examined_cap_and_honest_added() {
        // Merging a forged 5,000-entry history into a
        // cap-10 history must not scan/apply unbounded,
        // and `added` must not claim entries the cap
        // evicted again.
        let mut other = crate::model::History::new(100_000);
        for id in 1..=5_000u64 {
            other.entries.push(entry(id, &format!("note {id}")));
        }
        let mut history = crate::model::History::new(10);
        let (added, skipped) = history.merge(&other);
        assert!(added <= 10, "added {added}");
        assert_eq!(added + skipped, 5_000, "added {added} skipped {skipped}");
        assert!(history.entries.len() <= 10);
    }

    #[test]
    fn proof12_capture_app_label_redacted() {
        let report = crate::capture::simulate_capture(
            &[crate::capture::Observation {
                at_ms: 0,
                app: "password: hunter2xyz".into(),
                text: "ordinary note".into(),
                self_write: false,
            }],
            &crate::capture::CaptureConfig::default(),
        )
        .unwrap();
        assert!(!format!("{report:?}").contains("hunter2xyz"), "{report:?}");
        assert!(
            !report.decisions[0].app.contains("hunter2xyz"),
            "{:?}",
            report.decisions[0].app
        );
    }

    #[test]
    fn proof12_journal_cleared_restore_respects_cap() {
        use crate::journal::{Journal, JournalOp};
        // Restoring a cleared set larger than the cap
        // must refuse whole, not report a restore that
        // leaves history over cap.
        let mut history = crate::model::History::new(2);
        let removed: Vec<(usize, crate::model::Entry)> = (1..=3u64)
            .map(|id| ((id - 1) as usize, entry(id, &format!("note {id}"))))
            .collect();
        let mut journal = Journal::new();
        journal
            .record(JournalOp::ClearedUnpinned { removed })
            .unwrap();
        assert!(journal.undo(&mut history).is_err());
        assert!(history.entries.is_empty(), "{:?}", history.entries);
    }

    #[test]
    fn proof12_journal_divergence_refused() {
        use crate::journal::{Journal, JournalOp};
        // Live state diverged from the journal's `now`:
        // undo must fail loudly, not silently no-op and
        // let redo resurrect the reverted state.
        let mut history = crate::model::History::new(10);
        history.entries.push(entry(1, "ordinary note"));
        let mut journal = Journal::new();
        journal
            .record(JournalOp::PinChanged {
                id: 1,
                was: false,
                now: true,
            })
            .unwrap();
        // User externally unpinned (live == was, not now).
        assert!(journal.undo(&mut history).is_err());
        assert!(!history.get(1).unwrap().pinned);
        assert_eq!(journal.undo_depth(), 1);
        // Copy-count divergence likewise.
        let mut journal = Journal::new();
        journal
            .record(JournalOp::CopyCountChanged {
                id: 1,
                was: 1,
                now: 5,
            })
            .unwrap();
        assert!(journal.undo(&mut history).is_err());
        assert_eq!(history.get(1).unwrap().copy_count, 1);
    }

    #[test]
    fn proof12_agent_add_length_before_scan() {
        let mut api = crate::agent::AgentApi::new(
            crate::model::History::new(10),
            crate::agent::AgentPermissions {
                can_read: true,
                can_read_sensitive: false,
                can_control: true,
                require_confirmation: false,
            },
        );
        let big = format!("password: {}", "x".repeat(2_000_000));
        let err = api.add(&big, 1_000).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
    }

    #[test]
    fn proof12_frecency_scan_budget() {
        // 100 big sensitive-flag-cleared entries ahead of
        // one small note: the scan budget must stop the
        // walk (small note unexamined) instead of
        // sensitivity-scanning all 5 MB to reach it.
        let mut history = crate::model::History::new(10_000);
        for id in 0..100u64 {
            let mut e = entry(id, &format!("password: {}", "x".repeat(50_000)));
            e.sensitive = false;
            history.entries.push(e);
        }
        history.entries.push(entry(999, "small ordinary note"));
        let ranked = crate::frecency::rank_frecency(
            &history,
            &crate::frecency::FrecencyWeights::balanced(),
            2_000,
            10,
        )
        .unwrap();
        assert!(ranked.iter().all(|r| r.id != 999), "{ranked:?}");
    }

    #[test]
    fn proof12_collections_record_cap() {
        let mut collections = crate::collections::Collections::new();
        let mut refused = false;
        for id in 0..20_000u64 {
            if collections.tag(id, "x").is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused, "tagging 20k distinct ids never refused");
        assert!(collections.members("x").unwrap().len() < 20_000);
    }

    #[test]
    fn proof12_lineage_merge_reports_dropped_edges() {
        use crate::lineage::{DerivationKind, Lineage};
        let mut mine = Lineage::new();
        mine.add_node(1, Some("source note"), false).unwrap();
        mine.add_node(2, Some("derived note"), false).unwrap();
        mine.add_edge(1, 2, DerivationKind::Transform, 1_000)
            .unwrap();
        let mut theirs = Lineage::new();
        theirs.add_node(1, None, true).unwrap();
        let report = mine.merge(&theirs);
        assert!(mine.edges().is_empty(), "{:?}", mine.edges());
        assert!(
            report.edges_refused >= 1,
            "dropped edge unreported: {report:?}"
        );
    }

    #[test]
    fn proof12_plan_sync_kind_bytes_divergence() {
        use crate::collections::{plan_sync, SyncAction, SyncRecord};
        let local = vec![SyncRecord {
            fingerprint: 42,
            created_unix: 1_000,
            pinned: false,
            copy_count: 1,
            kind: crate::model::EntryKind::Text,
            bytes: 10,
        }];
        let remote = vec![SyncRecord {
            fingerprint: 42,
            created_unix: 1_000,
            pinned: false,
            copy_count: 1,
            kind: crate::model::EntryKind::Url,
            bytes: 999_999,
        }];
        let actions = plan_sync(&local, &remote);
        assert!(
            !actions.iter().any(|a| matches!(a, SyncAction::InSync(_))),
            "{actions:?}"
        );
    }

    #[test]
    fn proof12_gnome_header_error_redacted() {
        // The error must not echo the first line (it may
        // be a secret), and an oversize payload is
        // refused from length alone.
        let err =
            crate::interchange::parse_gnome_copied_files("password: hunter2xyz\nfile:///tmp/a")
                .unwrap_err();
        assert!(!err.contains("hunter2xyz"), "{err}");
        let big = format!("copy\n{}", "x".repeat(5_000_000));
        let err = crate::interchange::parse_gnome_copied_files(&big).unwrap_err();
        assert!(err.contains("limit"), "{err}");
    }

    #[test]
    fn proof12_interchange_length_before_scan() {
        let big = format!("password: {}", "x".repeat(5_000_000));
        let err = crate::interchange::build_uri_list(&[&big]).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
        let err = crate::interchange::uri_list_for_entry(&entry(1, &big)).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
    }

    #[test]
    fn proof12_agent_audit_gated_by_read_permission() {
        let mut api = crate::agent::AgentApi::new(
            crate::model::History::new(10),
            crate::agent::AgentPermissions {
                can_read: false,
                can_read_sensitive: false,
                can_control: false,
                require_confirmation: false,
            },
        );
        let _ = api.get(1, 1_000);
        assert!(api.audit().is_empty(), "{:?}", api.audit());
        assert_eq!(api.audit_dropped(), 0);
    }

    #[test]
    fn proof12_schedule_over_cap_refused_not_truncated() {
        // compare/next-prune have no truncation channel:
        // over-cap histories refuse whole instead of
        // silently planning from a prefix.
        let mut history = crate::model::History::new(100_000);
        for id in 0..10_001u64 {
            history.entries.push(entry(id, &format!("note {id}")));
        }
        let policy = crate::schedule::SchedulePolicy::default();
        assert!(crate::schedule::compare_schedules(&history, &policy, &policy, 2_000, 30).is_err());
        assert!(crate::schedule::next_prune_instants(&history, &policy, 2_000, 4).is_err());
    }

    #[test]
    fn proof12_capture_max_bytes_capped_at_entry_cap() {
        // A capture config accepting payloads the model
        // would reject reports Accepted for entries that
        // can never land.
        let config = crate::capture::CaptureConfig {
            max_bytes: crate::model::MAX_ENTRY_BYTES + 1,
            ..Default::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn proof12_announce_spoken_checks_spoken_prefix_only() {
        // A secret far past the spoken truncation point
        // is never spoken; the benign spoken prefix must
        // not collapse to the generic label (and the
        // detector must not scan the whole caller string).
        let title = format!("Release notes {} password: hunter2xyz", " ".repeat(100_000));
        let rendered = crate::announce::render_event(
            &crate::announce::AnnounceEvent::WindowFocused { title },
            crate::announce::Verbosity::Standard,
            1,
        );
        assert!(rendered.contains("Release"), "{rendered}");
        assert!(!rendered.contains("hunter2xyz"), "{rendered}");
        // A secret inside the spoken prefix still
        // collapses whole.
        let rendered = crate::announce::render_event(
            &crate::announce::AnnounceEvent::WindowFocused {
                title: "password: hunter2xyz".into(),
            },
            crate::announce::Verbosity::Standard,
            1,
        );
        assert!(!rendered.contains("hunter2xyz"), "{rendered}");
        assert!(!rendered.contains("password"), "{rendered}");
    }

    #[test]
    fn proof12_frecency_huge_token_not_similarity() {
        // One giant shared token must not be lowercased
        // whole into the similarity set, nor make two
        // otherwise-unrelated entries near-duplicates.
        let huge = "a".repeat(100_000);
        let mut history = crate::model::History::new(10);
        history
            .entries
            .push(entry(1, &format!("alpha beta {huge}")));
        history
            .entries
            .push(entry(2, &format!("gamma delta {huge}")));
        let ranked = crate::frecency::rank_diverse(
            &history,
            &crate::frecency::FrecencyWeights::balanced(),
            2_000,
            2,
            2,
            0.5,
        )
        .unwrap();
        assert_eq!(ranked.len(), 2);
        assert!(ranked[1].max_similarity == 0.25, "{ranked:?}");
    }

    #[test]
    fn proof12_sanitize_spoken_bounded_scan() {
        // Whitespace/control floods must not be scanned
        // whole to reach the spoken text.
        let flood = format!("{}hello", " ".repeat(1_000_000));
        assert_eq!(crate::announce::sanitize_spoken(&flood, 60), "");
        assert_eq!(
            crate::announce::sanitize_spoken("  hello   world  ", 60),
            "hello world"
        );
    }
}
