//! Proof/depth round 11 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-10. Seeded first:
//! the tests below failed on proof10 code before the fixes.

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

    #[test]
    fn proof11_credential_shapes() {
        check(
            &[
                "sshpass -p hunter2xyz ssh bob@db.example.com",
                "htpasswd -nbB bob hunter2xyz",
                "gpg --batch --pinentry-mode loopback --passphrase hunter2xyz -c file.txt",
                "zip -P hunter2xyz archive.zip notes.txt",
                "unzip -P hunter2xyz archive.zip",
                "7z a -phunter2xyz archive.7z notes.txt",
                "unrar x -phunter2xyz archive.rar",
                "mysqladmin -u root password hunter2xyz",
                "mosquitto_passwd -b passwd.txt bob hunter2xyz",
                "rabbitmqctl change_password bob hunter2xyz",
                "chpasswd <<< \"bob:hunter2xyz\"",
                "bob:$6$rounds=5000$saltstring$stuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZab:19000:0:99999:7:::",
                "bob:$apr1$salt1234$abcdefghijklmnopqrstuv",
                "$2b$12$abcdefghijklmnopqrstuuVzvX8k3QyJ0eJ0eJ0eJ0eJ0eJ0eJ0eJ0e",
                "useradd -p '$6$salt$abcdefghijklmnopqrstuvwx' bob",
                "Cookie: sessionid=abc123def456ghi789; csrftoken=xyz789abc123",
                "Set-Cookie: connect.sid=s%3Aabc123def456.signature789; Path=/",
                "PHPSESSID=abc123def456ghi789jkl012",
                "https://bucket.s3.amazonaws.com/key?X-Amz-Signature=abc123def456ghi789jkl012mno345",
                "https://acct.blob.core.windows.net/c/f?sig=abc123def456ghi789jkl012mno345pqr678",
                "otpauth://totp/Example:bob?secret=JBSWY3DPEHPK3PXP&issuer=Example",
                "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQSY96KRD",
                "Authorization: Token abc123def456ghi789jkl012mno345",
                "enable password hunter2xyz",
                "crypto isakmp key hunter2xyz address 10.0.0.1",
                "key-string hunter2xyz",
                "network={ ssid=\"HomeNet\" psk=\"hunter2xyz\" }",
                "psk=\"hunter2xyz\"",
                "aws ssm put-parameter --name /app/db --value hunter2xyz --type SecureString",
                "redis-cli --pass hunter2xyz ping",
                "etcdctl --user root --password hunter2xyz get /key",
                "curl --user bob:hunter2xyz https://api.example.com/v1",
                "wget --http-password=hunter2xyz https://files.example.com/a.tgz",
                "ftp> PASS hunter2xyz",
                "sort code 20-00-00 account number 12345678",
                "mnemonic: legal winner thank year wave sausage worth useful legal winner thank yellow",
                "[Interface]\nPrivateKey = abc123DEF456ghi789JKL012mno345PQR678stu901V=",
                "vault kv put secret/app db_pass=hunter2xyz",
                "heroku config:set DATABASE_PASSWORD=hunter2xyz",
                "PIN: 4829",
            ],
            &[
                "sshpass is not installed",
                "htpasswd -nbB bob",
                "gpg --batch -c file.txt",
                "zip archive.zip notes.txt",
                "unzip archive.zip",
                "7z a archive.7z notes.txt",
                "mysqladmin -u root status",
                "mosquitto_passwd -c passwd.txt bob",
                "rabbitmqctl list_users",
                "bob:x:1000:1000:Bob:/home/bob:/bin/bash",
                "Cookie: theme=dark; lang=en",
                "the sessionid cookie is HttpOnly",
                "https://example.com/page?sig=2",
                "otpauth links open the authenticator",
                "Authorization: Token <token>",
                "enable password policy on the router",
                "crypto isakmp policy 10",
                "network={ ssid=\"HomeNet\" }",
                "aws ssm get-parameter --name /app/db",
                "redis-cli ping",
                "curl https://api.example.com/v1",
                "wget https://files.example.com/a.tgz",
                "sort code lookup for the branch",
                "the mnemonic device helps recall",
                "[Interface]\nPublicKey = abc123DEF456ghi789JKL012mno345PQR678stu901V=",
                "vault kv get secret/app",
                "heroku config:get DATABASE_URL",
                "pin the note to the board",
            ],
        );
    }

    #[test]
    fn proof11_credential_shapes_batch2() {
        check(
            &[
                "tailscale up --authkey tskey-auth-abc123DEF456ghi789JKL012mno345PQR678",
                "tskey-api-abc123DEF456ghi789JKL012mno345PQR678stu901",
                "ngrok config add-authtoken 2abc123DEF456ghi789JKL012mno345PQR678stu901VWX234yz",
                "Initial Root Token: hvs.CAESIJabc123DEF456ghi789JKL012mno345",
                "Unseal Key 1: abc123DEF456ghi789JKL012mno345PQR678stu901VWX234yzABC=",
                "SecretID: 123e4567-e89b-12d3-a456-426614174000",
                "consul agent -encrypt=abc123DEF456ghi789JKL012mno345PQR678stu901V=",
                ": PSK \"hunter2xyz\"",
                "bob * hunter2xyz *",
                "net use Z: \\\\server\\share hunter2xyz /user:bob",
                "wmic /user:bob /password:hunter2xyz process call create cmd",
                "fetchmail poll mail.example.com user bob password hunter2xyz",
                "bw unlock hunter2xyz",
                "bw login bob@example.com hunter2xyz",
                "pulumi config set --secret dbPassword hunter2xyz",
                "netlify env:set API_KEY hunter2xyzabc",
                "consul kv put config/password hunter2xyz",
                "etcdctl put /config/password hunter2xyz",
                "ansible-vault encrypt_string hunter2xyz --name db_pass",
                "register_new_matrix_user -u bob -p hunter2xyz -a",
                "ejabberdctl register bob example.com hunter2xyz",
                "wp user create bob bob@example.com --user_pass=hunter2xyz",
                "surreal start --user root --pass hunter2xyz",
                "arangosh --server.password hunter2xyz",
                "meilisearch --master-key hunter2xyzabc123",
                "nats-server --user bob --pass hunter2xyz",
                "jarsigner -storepass hunter2xyz app.jar release",
                "apksigner sign --ks-pass pass:hunter2xyz app.apk",
                "echo hunter2xyz | kinit bob@EXAMPLE.COM",
                "OPER bob hunter2xyz",
                "transcrypt -p hunter2xyz -c aes-256-cbc",
                "<auth-user-pass>\nbob\nhunter2xyz\n</auth-user-pass>",
                "wpa_psk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ],
            &[
                "tailscale up",
                "tailscale status",
                "ngrok config check",
                "vault operator init -status",
                "consul agent -dev",
                "net use Z: \\\\server\\share /user:bob",
                "wmic process list brief",
                "fetchmail --check",
                "bw unlock",
                "bw login bob@example.com",
                "pulumi config set region us-east-1",
                "netlify env:set NODE_ENV production",
                "consul kv put config/region us-east-1",
                "etcdctl put /config/region us-east-1",
                "ansible-vault encrypt_string --name greeting hello",
                "register_new_matrix_user -u bob -a",
                "ejabberdctl status",
                "wp user create bob bob@example.com",
                "surreal start --user root",
                "arangosh --server.endpoint tcp://127.0.0.1:8529",
                "meilisearch --env development",
                "nats-server --port 4222",
                "jarsigner -verify app.jar",
                "apksigner verify app.apk",
                "kinit bob@EXAMPLE.COM",
                "transcrypt -d",
                "<auth-user-pass>\n</auth-user-pass>",
                "wpa_psk is derived from the passphrase",
            ],
        );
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
    fn proof11_debug_never_prints_payloads() {
        let secret = "hunter2xyzsecret";
        let obs = crate::capture::Observation {
            at_ms: 0,
            app: "editor".into(),
            text: format!("password: {secret}"),
            self_write: false,
        };
        assert!(!format!("{obs:?}").contains(secret), "{obs:?}");
        let candidate = crate::bundle::BundleCandidate {
            source_id: 1,
            kind: crate::model::EntryKind::Text,
            created_unix: 1_000,
            pinned: false,
            text: format!("password: {secret}"),
            representation: crate::bundle::Representation::Plain,
        };
        assert!(!format!("{candidate:?}").contains(secret), "{candidate:?}");
        let frame = crate::handoff::HandoffFrame {
            index: 0,
            entry_id: 1,
            part: 0,
            parts: 1,
            payload: format!("password: {secret}").into_bytes(),
            crc: 0,
        };
        let shown = format!("{frame:?}");
        assert!(!shown.contains(secret), "{shown}");
        // Byte-list Debug is the payload in another spelling.
        assert!(!shown.contains("104, 117, 110"), "{shown}");
        let view = crate::agent::EntryView {
            id: 1,
            kind: "text".into(),
            pinned: false,
            sensitive: true,
            created_unix: 1_000,
            text: format!("password: {secret}"),
        };
        assert!(!format!("{view:?}").contains(secret), "{view:?}");
        let outcome = crate::exchange::ExportOutcome {
            text: format!("password: {secret}"),
            exported: 1,
            withheld_sensitive: 0,
            truncated: 0,
        };
        assert!(!format!("{outcome:?}").contains(secret), "{outcome:?}");
        let tokenized = crate::vault::TokenizedText {
            text: format!("password: {secret}"),
            vault: Vec::new(),
            plan: crate::vault::RedactionPlan { spans: Vec::new() },
        };
        assert!(!format!("{tokenized:?}").contains(secret), "{tokenized:?}");
    }

    #[test]
    fn proof11_bundle_representations_must_agree() {
        use crate::bundle::{
            diff_bundles, pack_bundle, serialize_bundle, verify_bundle, Bundle, BundleEntry,
            BundlePayload, Checksum, Representation,
        };
        let payload = |representation, text: &str| BundlePayload {
            representation,
            text: text.into(),
            checksum: Checksum::of(text),
        };
        // Plain says hello; Html/Markdown carry attacker
        // markup with correct checksums.
        let forged = Bundle {
            created_unix: 1_000,
            entries: vec![BundleEntry {
                id: 1,
                kind: crate::model::EntryKind::Text,
                created_unix: 1_000,
                pinned: false,
                payloads: vec![
                    payload(Representation::Plain, "hello"),
                    payload(Representation::Html, "<script>alert(1)</script>"),
                    payload(Representation::Markdown, "[x](javascript:alert(1))"),
                ],
            }],
        };
        assert!(!verify_bundle(&forged).ok, "{:?}", verify_bundle(&forged));
        assert!(serialize_bundle(&forged).is_err());
        // Single-representation forgeries: an Html payload
        // with raw markup cannot be the escaped render of
        // anything; a Markdown payload must be the fenced
        // render form.
        for payloads in [
            vec![payload(Representation::Html, "<b>hi</b>")],
            vec![payload(
                Representation::Markdown,
                "[x](https://evil.example)",
            )],
        ] {
            let bundle = Bundle {
                created_unix: 1_000,
                entries: vec![BundleEntry {
                    id: 1,
                    kind: crate::model::EntryKind::Text,
                    created_unix: 1_000,
                    pinned: false,
                    payloads,
                }],
            };
            assert!(!verify_bundle(&bundle).ok, "{bundle:?}");
            assert!(serialize_bundle(&bundle).is_err());
        }
        // Kind must agree with the plain payload.
        let forged_kind = Bundle {
            created_unix: 1_000,
            entries: vec![BundleEntry {
                id: 1,
                kind: crate::model::EntryKind::Url,
                created_unix: 1_000,
                pinned: false,
                payloads: vec![payload(Representation::Plain, "hello world")],
            }],
        };
        assert!(!verify_bundle(&forged_kind).ok);
        // Genuine packs still verify in every representation mix.
        let genuine = pack_bundle(
            &[entry(1, "hello <world> & friends")],
            &Representation::ALL,
            1_000,
        )
        .unwrap();
        assert!(verify_bundle(&genuine).ok, "{:?}", verify_bundle(&genuine));
        assert!(serialize_bundle(&genuine).is_ok());
        // Diff: forged-equal checksum with different text,
        // and kind/pinned-only changes, are changes.
        let old = Bundle {
            created_unix: 1_000,
            entries: vec![BundleEntry {
                id: 1,
                kind: crate::model::EntryKind::Text,
                created_unix: 1_000,
                pinned: false,
                payloads: vec![payload(Representation::Plain, "hello")],
            }],
        };
        let mut new = old.clone();
        new.entries[0].payloads[0].text = "tampered".into();
        assert_eq!(diff_bundles(&old, &new).changed_ids, vec![1]);
        let mut new = old.clone();
        new.entries[0].pinned = true;
        assert_eq!(diff_bundles(&old, &new).changed_ids, vec![1]);
        let mut new = old.clone();
        new.entries[0].kind = crate::model::EntryKind::Code;
        assert_eq!(diff_bundles(&old, &new).changed_ids, vec![1]);
    }

    #[test]
    fn proof11_handoff_manifest_binds_skipped_and_totals() {
        use crate::handoff::{build_frames, plan_handoff, HandoffChannel, SkipReason};
        let mut history = crate::model::History::new(10);
        history.entries.push(entry(1, "ordinary note"));
        let plan = plan_handoff(&history, &[], HandoffChannel::FileDrop, 600, 1_000).unwrap();
        assert!(build_frames(&history, &plan, 1_000).is_ok());
        // A forged skipped list claims a secret was
        // considered-and-skipped; wire/estimate/truncated
        // understate the transfer. All must break validation.
        let mut tampered = plan.clone();
        tampered.skipped = vec![(99, SkipReason::OverBudget)];
        assert!(build_frames(&history, &tampered, 1_000).is_err());
        let mut tampered = plan.clone();
        tampered.wire_bytes = 0;
        assert!(build_frames(&history, &tampered, 1_000).is_err());
        let mut tampered = plan.clone();
        tampered.estimated_seconds = 0.0;
        assert!(build_frames(&history, &tampered, 1_000).is_err());
        let mut tampered = plan.clone();
        tampered.truncated = true;
        assert!(build_frames(&history, &tampered, 1_000).is_err());
    }

    #[test]
    fn proof11_history_scan_byte_budgets() {
        // 100 hand-built entries of ~50 KB: entry-count caps
        // alone let every history-wide scan sensitivity-scan
        // and classify ~5 MB before any cap trips. A scan
        // byte budget must stop the walk and report it.
        let mut history = crate::model::History::new(10_000);
        for id in 0..100u64 {
            history
                .entries
                .push(entry(id, &"lorem ipsum dolor sit amet ".repeat(1_850)));
        }
        let report = crate::insights::near_duplicates(&history, 0.9);
        assert!(report.examined < 100, "examined {}", report.examined);
        assert!(report.unexamined > 0, "{report:?}");
        let usage = crate::analytics::usage_analytics(&history, 2_000);
        assert!(usage.analysed < 100, "analysed {}", usage.analysed);
        assert!(usage.truncated > 0, "{usage:?}");
        let audit = crate::analytics::privacy_audit(&history, 2_000);
        assert!(audit.analysed < 100, "analysed {}", audit.analysed);
        let timeline = crate::forensics::reconstruct_timeline(
            &history,
            crate::forensics::ForensicConfig::default(),
            2_000,
        );
        assert!(timeline.analysed < 100, "analysed {}", timeline.analysed);
        assert!(timeline.truncated > 0, "{timeline:?}");
        let sim = crate::dlp::simulate_policy(
            &crate::dlp::balanced_policy(),
            &history,
            crate::dlp::Destination::CloudSync,
            crate::dlp::Channel::Sync,
        );
        assert!(sim.evaluated < 100, "evaluated {}", sim.evaluated);
        assert!(sim.truncated, "{sim:?}");
        // All-sensitive histories: the scan to *find* that
        // out is itself budgeted, and truncation is reported
        // rather than a clean-looking partial plan.
        let mut history = crate::model::History::new(10_000);
        for id in 0..100u64 {
            let mut e = entry(id, &format!("password: {}", "x".repeat(50_000)));
            e.sensitive = false;
            history.entries.push(e);
        }
        let plan = crate::storage::plan_storage(
            &history,
            &crate::storage::ChunkConfig::default(),
            &crate::storage::TierPolicy::default(),
            2_000,
        )
        .unwrap();
        assert!(plan.truncated, "{plan:?}");
        let usage = crate::analytics::usage_analytics(&history, 2_000);
        assert!(usage.withheld < 100, "withheld {}", usage.withheld);
        assert!(usage.truncated > 0, "{usage:?}");
    }

    #[test]
    fn proof11_export_byte_budget() {
        // 100 x ~200 KB of non-sensitive text: export must
        // not materialise an unbounded string from a forged
        // history, and must say it truncated.
        let mut history = crate::model::History::new(10_000);
        for id in 0..100u64 {
            history
                .entries
                .push(entry(id, &"lorem ipsum dolor sit amet ".repeat(7_400)));
        }
        let outcome =
            crate::exchange::export_history(&history, crate::exchange::ExportFormat::Text);
        assert!(outcome.exported < 100, "exported {}", outcome.exported);
        assert!(
            outcome.text.len() <= 17 * 1024 * 1024,
            "{}",
            outcome.text.len()
        );
    }

    #[test]
    fn proof11_vault_jwt_strict_and_span_len() {
        fn b64url(data: &[u8]) -> String {
            const ALPHABET: &[u8] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let mut acc = 0u32;
                for &b in chunk {
                    acc = (acc << 8) | u32::from(b);
                }
                acc <<= 8 * (3 - chunk.len());
                for i in 0..=chunk.len() {
                    out.push(ALPHABET[(acc >> (18 - 6 * i)) as usize & 63] as char);
                }
            }
            out
        }
        let label = |header: &str| crate::vault::jwt_alg_label(&b64url(header.as_bytes()));
        assert_eq!(label("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"), Some("HS256"));
        assert_eq!(label("{\"typ\":\"JWT\",\"alg\":\"none\"}"), Some("none"));
        // Malformed JSON, duplicate alg, alg inside a string
        // value, trailing garbage: no label.
        assert_eq!(label("{\"alg\":\"HS256\" garbage"), None);
        assert_eq!(label("{\"alg\":\"HS256\",\"alg\":\"none\"}"), None);
        assert_eq!(
            label("{\"x\":\"\\\"alg\\\": \\\"none\\\"\",\"alg\":\"HS256\"}"),
            Some("HS256")
        );
        assert_eq!(label("{\"alg\":\"HS256\"} trailing"), None);
        assert_eq!(label("{\"alg\":123}"), None);
        assert_eq!(label("[{\"alg\":\"HS256\"}]"), None);
        // Forged span with end < start must not panic/wrap.
        let span = crate::vault::VaultSpan {
            kind: crate::vault::VaultKind::Iban,
            start: 10,
            end: 3,
            validation: crate::vault::Validation::ShapeOnly,
            detail: "",
        };
        assert_eq!(span.byte_len(), 0);
    }

    #[test]
    fn proof11_syncproto_forged_inputs() {
        use crate::syncproto::{
            manifest_from_history, plan_conflict_resolutions, ConflictStrategy, DeltaAction,
            DeltaPlan, DeltaStep, Manifest, ManifestEntry, SkewAssessment, SkewVerdict,
            VectorClock,
        };
        // Duplicate device is refused even when one count is 0.
        assert!(VectorClock::from_pairs(&[("a", 0), ("a", 5)]).is_err());
        assert!(VectorClock::from_pairs(&[("a", 5), ("a", 0)]).is_err());
        assert!(VectorClock::parse("a:0,a:5").is_err());
        // Manifest from a forged history: duplicate ids make
        // duplicate keys; oversize entries are refused whole
        // rather than hashed unbounded.
        let mut history = crate::model::History::new(10);
        history.entries.push(entry(1, "first note"));
        history.entries.push(entry(1, "second note"));
        assert!(manifest_from_history(&history, "dev", 1_000).is_err());
        let mut history = crate::model::History::new(10);
        history
            .entries
            .push(entry(1, &"lorem ipsum ".repeat(30_000)));
        assert!(manifest_from_history(&history, "dev", 1_000).is_err());
        // Conflict resolutions: manifests/steps with
        // over-cap keys get no resolutions (validate first),
        // instead of hashing/cloning megabyte keys.
        let big_key = "k".repeat(100_000);
        let mk = |key: &str| Manifest {
            device: "dev".into(),
            generated_unix: 1_000,
            entries: vec![ManifestEntry {
                key: key.into(),
                hash: 1,
                bytes: 10,
                version: VectorClock::new(),
                updated_unix: 1_000,
                deleted: false,
                sensitive: false,
            }],
        };
        let plan = DeltaPlan {
            steps: vec![DeltaStep {
                key: big_key.clone(),
                action: DeltaAction::Conflict,
                payload_bytes: 0,
                reason: String::new(),
            }],
            batches: Vec::new(),
            push_bytes: 0,
            pull_bytes: 0,
            wire_bytes: 0,
            conflicts: 1,
            up_to_date: 0,
            withheld_sensitive_keys: Vec::new(),
            skew: SkewAssessment {
                skew_secs: 0,
                verdict: SkewVerdict::Ok,
            },
            merged_clock: VectorClock::new(),
        };
        let resolutions = plan_conflict_resolutions(
            &plan,
            &mk(&big_key),
            &mk(&big_key),
            ConflictStrategy::KeepBoth,
        );
        assert!(resolutions.is_empty(), "{resolutions:?}");
    }

    #[test]
    fn proof11_exchange_import_strict() {
        use crate::exchange::{import_into, ExportFormat};
        // Duplicate JSON keys: refuse whole, change nothing
        // (last-wins vs first-wins is a laundering seam).
        for text in [
            "{\"format\":\"crabby-clipboard-export\",\"version\":1,\"entries\":[{\"text\":\"hello\",\"text\":\"world\"}]}",
            "{\"entries\":[],\"entries\":[{\"text\":\"hello\"}]}",
            "{\"format\":\"evil\",\"version\":1,\"entries\":[{\"text\":\"hello\"}]}",
            "{\"format\":\"crabby-clipboard-export\",\"version\":999,\"entries\":[{\"text\":\"hello\"}]}",
        ] {
            let mut history = crate::model::History::new(10);
            assert!(import_into(&mut history, text, ExportFormat::Json, 1_000).is_err(), "{text}");
            assert!(history.entries.is_empty(), "{text}");
        }
        // Genuine export shape still imports.
        let mut history = crate::model::History::new(10);
        let report = import_into(
            &mut history,
            "{\"format\":\"crabby-clipboard-export\",\"version\":1,\"entries\":[{\"text\":\"hello\"}]}",
            ExportFormat::Json,
            1_000,
        )
        .unwrap();
        assert_eq!(report.added, 1);
        // Unterminated CSV quote: refuse whole rather than
        // importing the truncated tail as a candidate.
        let mut history = crate::model::History::new(10);
        assert!(import_into(
            &mut history,
            "text\n\"unterminated",
            ExportFormat::Csv,
            1_000
        )
        .is_err());
        assert!(history.entries.is_empty());
    }

    #[test]
    fn proof11_persist_raw_controls_and_bidi() {
        // Raw ESC in a store line: the line is corrupt, not
        // text to load into history (terminal spoofing).
        let store = "crabby-clipboard-history 2\nentry 1 1000 0 1 manual a\u{1b}[31mred\nentry 2 1001 0 1 manual clean note\n";
        let report = crate::persist::deserialize_history_with_report(store).unwrap();
        assert_eq!(
            report.history.entries.len(),
            1,
            "{:?}",
            report.history.entries
        );
        assert_eq!(report.skipped_total, 1);
        // Bidi/format chars are escaped on write (the file
        // itself must not spoof editors/logs) and round-trip.
        let mut history = crate::model::History::new(10);
        history.entries.push(entry(1, "a\u{202e}b\u{200b}c"));
        let (text, withheld) = crate::persist::serialize_history(&history);
        assert_eq!(withheld, 0);
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(!text.contains('\u{200b}'), "{text:?}");
        let loaded = crate::persist::deserialize_history(&text).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].text, "a\u{202e}b\u{200b}c");
    }

    #[test]
    fn proof11_journal_invariants() {
        use crate::journal::{Journal, JournalOp};
        // Undo of a removal whose text is live again under a
        // different id must not create duplicate-text entries.
        let mut history = crate::model::History::new(10);
        history.entries.push(entry(2, "same note"));
        let mut journal = Journal::new();
        journal
            .record(JournalOp::Removed {
                entry: entry(1, "same note"),
                index: 0,
            })
            .unwrap();
        assert!(journal.undo(&mut history).is_err());
        assert_eq!(history.entries.len(), 1);
        // Undo into a full history respects the cap (oldest
        // unpinned evicted, restored entry present).
        let mut history = crate::model::History::new(2);
        history.entries.push(entry(3, "newest"));
        history.entries.push(entry(2, "older"));
        let mut journal = Journal::new();
        journal
            .record(JournalOp::Removed {
                entry: entry(1, "restored"),
                index: 0,
            })
            .unwrap();
        journal.undo(&mut history).unwrap();
        assert_eq!(history.entries.len(), 2, "{:?}", history.entries);
        assert!(history.get(1).is_some());
        // Sensitive entries cannot be moved to front or have
        // copy counts rewritten through the journal.
        let mut history = crate::model::History::new(10);
        history.entries.push(entry(1, "ordinary"));
        let mut secret = entry(2, "password: hunter2xyz");
        secret.sensitive = true;
        history.entries.push(secret);
        let mut journal = Journal::new();
        journal
            .record(JournalOp::Moved {
                id: 2,
                from: 1,
                to: 0,
            })
            .unwrap();
        assert!(journal.undo(&mut history).is_err());
        assert_eq!(history.entries[0].id, 1);
        let mut journal = Journal::new();
        journal
            .record(JournalOp::CopyCountChanged {
                id: 2,
                was: 1,
                now: 99,
            })
            .unwrap();
        assert!(journal.redo(&mut history).is_err());
        assert_eq!(history.get(2).unwrap().copy_count, 1);
    }

    #[test]
    fn proof11_lineage_sensitive_label_dropped() {
        let mut lineage = crate::lineage::Lineage::new();
        lineage
            .add_node(1, Some("password: hunter2xyz"), false)
            .unwrap();
        assert_eq!(lineage.node(1).unwrap().label, None);
        lineage.add_node(2, Some("release notes"), false).unwrap();
        assert_eq!(
            lineage.node(2).unwrap().label.as_deref(),
            Some("release notes")
        );
    }

    #[test]
    fn proof11_capture_aggregate_budget() {
        // Each observation is under the per-entry cap; the
        // stream as a whole is not. Refuse whole rather
        // than sensitivity-scanning ~20 MB.
        let observations: Vec<crate::capture::Observation> = (0..200i64)
            .map(|i| crate::capture::Observation {
                at_ms: i * 10_000,
                app: "editor".into(),
                text: format!("note {i} {}", "lorem ipsum ".repeat(8_500)),
                self_write: false,
            })
            .collect();
        assert!(crate::capture::simulate_capture(
            &observations,
            &crate::capture::CaptureConfig::default()
        )
        .is_err());
    }

    #[test]
    fn proof11_compress_oversize_before_scan() {
        // Length refusal precedes the sensitivity scan: the
        // error must not be a sensitivity oracle for text
        // too large to compress at all.
        let big = format!("password: {}", "x".repeat(2_000_000));
        let err = crate::compress::compress_text(&big).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
        let err = crate::compress::compress_entry(&entry(1, &big)).unwrap_err();
        assert!(!err.contains("sensitive"), "{err}");
    }

    #[test]
    fn proof11_merge_replicas_oversize_refused() {
        // Forged replica entries past the model cap refuse
        // the merge whole instead of being scanned, hashed
        // and cloned unbounded.
        let left = crate::crdtmerge::ReplicaState {
            device: "a".into(),
            clock: crate::syncproto::VectorClock::new(),
            entries: vec![entry(1, &"lorem ipsum ".repeat(30_000))],
            tombstones: Vec::new(),
        };
        let right = crate::crdtmerge::ReplicaState {
            device: "b".into(),
            clock: crate::syncproto::VectorClock::new(),
            entries: Vec::new(),
            tombstones: Vec::new(),
        };
        assert!(crate::crdtmerge::merge_replicas(&left, &right).is_err());
    }
}
