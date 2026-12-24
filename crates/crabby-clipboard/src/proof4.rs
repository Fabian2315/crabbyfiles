//! Proof/depth round 4 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-3.
//!
//! Bugs found and fixed in this round (each with a
//! regression test below):
//!
//! - `looks_sensitive` missed credential shapes that are
//!   not glued `key = value` assignments: spaced compound
//!   labels (`API key: ...`, `secret key: ...`,
//!   `session id: ...`), XML/bracket attributes
//!   (`password="..."`, `config["password"] = ...`),
//!   name/value carrier pairs (`.NET <add key=... value=...>`,
//!   Kubernetes `name: DB_PASSWORD` / `value: ...`, CSRF
//!   meta tags), leet/glued key spellings (`p4ssw0rd`,
//!   `SSHPASS`, `dbpass`, `tokenvalue`), netrc and Wi-Fi QR
//!   (`WIFI:...;P:...;;`) payloads, prose (`the password is
//!   ...`), token-as-username URLs (`https://<PAT>@host`),
//!   embedded/line-wrapped base64/hex encodings of a secret
//!   assignment, and double-encoded assignments
//!   (`password%253D...`). Such entries were exported,
//!   bundled and persisted as ordinary text. Benign
//!   neighbours (policy/rotation/format prose, metadata
//!   keys, open Wi-Fi payloads, encoded benign prose,
//!   nginx `proxy_pass https://...`, `master key: the one
//!   for the front door`) stay visible. Contract change:
//!   analysers that previously handled Wi-Fi-passphrase and
//!   embedded-encoded-secret inputs by dropping/redacting
//!   the secret part now refuse them fail-closed, like any
//!   other sensitive input (leap16/leap21 tests updated).
//! - `bundle::resolve_sync` cleaned a sensitive record out
//!   of one side and then planned `DeleteRemote` /
//!   `DeleteLocal` (or a manufactured delete-vs-edit
//!   conflict) for an entry that still exists; an id
//!   flagged sensitive on any side now gets no decision.
//!   The markdown bundle fence was capped at 32 backticks,
//!   so a payload line of 40 backticks broke out of the
//!   fence and its following markdown rendered live.
//! - `storage` quota/merkle/scrub planning silently
//!   truncated at the storage entry cap: `plan_quota`
//!   reported `already_within_quota` for histories whose
//!   ignored tail was over quota, and `verify_merkle_root`
//!   returned true after an entry past the cap changed.
//!   Planning now covers every materialised entry and
//!   saturates byte sums.
//! - `share::apply_import_plan` trusted forged plan
//!   indexes: an out-of-range index panicked and a
//!   duplicate applied one candidate twice; the plan is
//!   now refused whole before anything is applied.
//!   `redact_text` phone scanning was quadratic on
//!   phone-character soup (`+ ` repeated to the entry
//!   cap); it is now a linear prefix-count scan with
//!   identical shape rules.
//! - `exchange` import materialised unbounded candidates
//!   before applying the entry cap (millions of `---`
//!   separators or CSV commas allocated per block/field);
//!   parsers now store at most the cap, count the rest as
//!   truncated exactly, and bound total/per-row CSV
//!   fields while keeping row/quoting scans exact.

#[cfg(test)]
mod tests {
    use crate::model::looks_sensitive;

    #[test]
    fn spaced_compound_secret_labels_are_sensitive() {
        for text in [
            "API key: abc123def456",
            "secret key: abc123def456",
            "private key: abc123def456",
            "master key = abc123def456",
            "encryption key: abc123def456",
            "signing key: abc123def456",
            "license key: ABCD-1234-EFGH-5678",
            "ssh key: abc123def456",
            "session id: abc123def456ghi789",
            "access key: abc123def456",
        ] {
            assert!(looks_sensitive(text), "should be sensitive: {text}");
        }
        for text in [
            "api key policy: rotate every 90 days",
            "secret key rotation: enabled for all services",
            "private key file: see the vault documentation",
            "license key required: true",
            "session id format: uuid v4",
            "the api key is stored in the vault",
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }

    #[test]
    fn xml_attribute_and_bracket_secrets_are_sensitive() {
        for text in [
            r#"<user name="alice" password="hunter2secret"/>"#,
            r#"<add key="api_key" value="abc123def456"/>"#,
            r#"<setting name="password" value="hunter2secret"/>"#,
            r#"config["password"] = "hunter2secret""#,
            "config['api_key'] = 'abc123def456'",
            r#"headers["X-Api-Key"] = "abc123def456""#,
            "- name: DB_PASSWORD\n  value: hunter2secret",
            r#"{"name": "api_key", "value": "abc123def456"}"#,
            r#"<meta name="csrf-token" content="abc123def456ghi789"/>"#,
        ] {
            assert!(looks_sensitive(text), "should be sensitive: {text}");
        }
        for text in [
            r#"<user name="alice" password_hint="first pet"/>"#,
            r#"<add key="password_policy" value="rotate quarterly"/>"#,
            r#"<input type="text" name="password" value=""/>"#,
            r#"config["password_hint"] = "first pet""#,
            r#"config["token_count"] = 3"#,
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }

    #[test]
    fn leet_and_glued_secret_keys_are_sensitive() {
        for text in [
            "p4ssw0rd = hunter2secret",
            "passw0rd: hunter2secret",
            "s3cret = abc123def456",
            "t0ken = abc123def456",
            "api_k3y = abc123def456",
            "SSHPASS=hunter2secret sshpass -e ssh alice@example.com",
            "dbpass=hunter2secret",
            "userpass=hunter2secret",
            "tokenvalue=abc123def456",
            "secretvalue=abc123def456",
        ] {
            assert!(looks_sensitive(text), "should be sensitive: {text}");
        }
        for text in [
            "compass = north",
            "bypass = true",
            "surpass = expectations",
            "p4ssword policy: rotate every 90 days",
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }

    #[test]
    fn netrc_wifi_and_prose_password_shapes_are_sensitive() {
        for text in [
            "machine example.com login alice password hunter2secret",
            "WIFI:T:WPA;S:HomeNet;P:hunter2secret;;",
            "WIFI:S:HomeNet;T:WPA;P:hunter2secret;;",
            "the password is hunter2secret",
            "your temporary password is Xk9!mQ2z",
            "password -> hunter2secret",
        ] {
            assert!(looks_sensitive(text), "should be sensitive: {text}");
        }
        for text in [
            "machine example.com login alice",
            "WIFI:T:nopass;S:CafeNet;;",
            "WIFI:S:CafeNet;T:WPA;P:;;",
            "the password is required for all accounts",
            "the password is incorrect, try again",
            "password hygiene is important",
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }

    #[test]
    fn token_userinfo_and_embedded_encoding_are_sensitive() {
        for text in [
            "https://a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6@github.com/org/repo.git",
            "https://abcdefghijklmnopqrstuvwxyzabcdef@github.com/org/repo.git",
            "note: cGFzc3dvcmQ9aHVudGVyMnNlY3JldA==",
            "backup YXBpX2tleT1hYmMxMjNkZWY0NTY= end",
            "password%253Dhunter2secret",
        ] {
            assert!(looks_sensitive(text), "should be sensitive: {text}");
        }
        for text in [
            "https://alice@github.com/org/repo",
            "note: aGVsbG8gYnJhdmUgbmV3IHdvcmxk",
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }
    #[test]
    fn sensitive_sync_record_is_not_a_deletion() {
        use crate::bundle::{resolve_sync, SyncResolution, SyncSide};
        let side = |sensitive: bool, checksum: u64| SyncSide {
            id: 1,
            checksum,
            updated_unix: 10,
            pinned: false,
            sensitive,
        };
        // Local record withheld for sensitivity, remote
        // unchanged: must not plan DeleteRemote.
        let plan = resolve_sync(&[side(false, 7)], &[side(true, 7)], &[side(false, 7)]).unwrap();
        assert!(plan.decisions.is_empty(), "{plan:?}");
        assert_eq!(plan.refused_sensitive, 1);
        // Remote withheld, local edited: no delete/conflict.
        let plan = resolve_sync(&[side(false, 7)], &[side(false, 8)], &[side(true, 7)]).unwrap();
        assert!(plan.decisions.is_empty(), "{plan:?}");
        // Ordinary deletion still plans.
        let plan = resolve_sync(&[side(false, 7)], &[], &[side(false, 7)]).unwrap();
        assert_eq!(plan.decisions[0].resolution, SyncResolution::DeleteRemote);
    }

    #[test]
    fn markdown_fence_outruns_payload_backticks() {
        use crate::bundle::{pack_bundle, Representation};
        use crate::model::{Entry, EntryKind, Source};
        let text = format!("{}\n[click](https://example.com)", "`".repeat(40));
        let entry = Entry {
            id: 1,
            text,
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 1,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        };
        let bundle = pack_bundle(&[entry], &[Representation::Markdown], 1).unwrap();
        let payload = &bundle.entries[0].payloads[0].text;
        let fence = payload.lines().next().unwrap();
        assert!(
            fence.len() > 40 && fence.bytes().all(|b| b == b'`'),
            "{fence}"
        );
        assert!(payload.ends_with(fence));
    }

    #[test]
    fn quota_and_merkle_cover_entries_past_storage_cap() {
        use crate::model::{Entry, EntryKind, History, Source};
        use crate::storage::{merkle_root_hex, plan_quota, verify_merkle_root, EvictionPolicy};
        let mut history = History::new(10_000);
        for id in 1..=5_001u64 {
            history.entries.push(Entry {
                id,
                text: "0123456789".to_string(),
                kind: EntryKind::Text,
                pinned: false,
                created_unix: id as i64,
                source: Source::Manual,
                sensitive: false,
                copy_count: 0,
            });
        }
        let plan = plan_quota(&history, 50_005, EvictionPolicy::OldestFirst);
        assert_eq!(plan.current_bytes, 50_010);
        assert!(!plan.already_within_quota);
        assert_eq!(plan.evict_ids.len(), 1);
        let root = merkle_root_hex(&history);
        history.entries[5_000].text = "9876543210".to_string();
        assert_ne!(merkle_root_hex(&history), root);
        assert!(!verify_merkle_root(&history, &root));
    }

    #[test]
    fn forged_import_plan_is_refused_not_panicked() {
        use crate::model::History;
        use crate::share::{
            apply_import_plan, ConflictKind, ImportCandidate, ImportConflictPolicy, ImportPlan,
            PlannedAction, PlannedCandidate,
        };
        let candidates = vec![
            ImportCandidate::new("hello world"),
            ImportCandidate::new("second note"),
        ];
        let planned = |index: usize| PlannedCandidate {
            index,
            kind: ConflictKind::New,
            action: PlannedAction::Add,
        };
        for indexes in [[999usize, 1], [0, 0]] {
            let plan = ImportPlan {
                candidates: indexes.iter().map(|&i| planned(i)).collect(),
                policy: ImportConflictPolicy::default(),
                examined: 0,
                unexamined: 0,
            };
            let mut history = History::new(10);
            assert!(apply_import_plan(&mut history, &candidates, &plan, 100).is_err());
            assert!(history.entries.is_empty());
        }
    }

    #[test]
    fn import_materialisation_is_capped() {
        use crate::exchange::{import_into, ExportFormat, MAX_IMPORT_ENTRIES};
        use crate::model::History;
        // 4M separator lines: truncated count is exact and
        // only the capped candidates are materialised.
        let text = "---\n".repeat(1_000_000);
        let mut history = History::new(10);
        let report = import_into(&mut history, &text, ExportFormat::Text, 100).unwrap();
        assert_eq!(report.truncated, 1_000_001 - MAX_IMPORT_ENTRIES);
        assert_eq!(report.added, 0);
        // One CSV row of millions of empty fields.
        let csv = ",".repeat(4_000_000);
        let mut history = History::new(10);
        let report = import_into(&mut history, &csv, ExportFormat::Csv, 100).unwrap();
        assert_eq!(report.added, 0);
    }

    #[test]
    fn phone_redaction_scan_is_not_quadratic() {
        use crate::share::{redact_text, RedactionPolicy};
        // 256 KiB of phone-run characters with no digits:
        // a per-`+` rescan to end-of-text is quadratic.
        let text = "+ ".repeat(131_072);
        let report = redact_text(&text, RedactionPolicy::default()).unwrap();
        assert_eq!(report.text, text);
    }

    #[test]
    fn detector_never_panics_on_multibyte_prefixes() {
        // Regression: the open-Wi-Fi exemption sliced
        // `t[..5]`, panicking when byte 5 fell inside a
        // multibyte character.
        for text in [
            "abcd\u{1f980}efgh",
            "caf\u{e9} wifi notes",
            "\u{65e5}\u{672c}\u{8a9e} text",
            "WIFI:T:nopass;S:caf\u{e9};;",
            "WIFI:T:nopass;S:net;X:password=hunter2secret;;",
        ] {
            let _ = looks_sensitive(text);
        }
        assert!(!looks_sensitive("WIFI:T:nopass;S:caf\u{e9};;"));
        // A secret smuggled in a free-form field earns no
        // open-network exemption.
        assert!(looks_sensitive(
            "WIFI:T:nopass;S:net;X:password=hunter2secret;;"
        ));
    }

    #[test]
    fn spaced_label_prose_and_config_stay_visible() {
        for text in [
            "master key: the one for the front door",
            "proxy_pass https://backend;",
            "proxy_pass http://backend;",
            "default password policy: rotate quarterly",
            "ssl_certificate_key /etc/ssl/key.pem;",
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }

    #[test]
    fn phone_shape_rules_unchanged_by_linear_scan() {
        use crate::share::{redact_text, RedactionPolicy};
        // A `+` inside the run is not a separator: a bare
        // digit run with a trailing plus is a number.
        let report = redact_text("call 1234567+ now", RedactionPolicy::default()).unwrap();
        assert_eq!(report.text, "call 1234567+ now");
        // A real phone still redacts; an ISO date does not.
        let report = redact_text(
            "call +1 555-123-4567 on 2026-12-19",
            RedactionPolicy::default(),
        )
        .unwrap();
        assert!(!report.text.contains("555-123-4567"), "{}", report.text);
        assert!(report.text.contains("2026-12-19"), "{}", report.text);
    }

    #[test]
    fn proof4_shapes_are_withheld_from_export_and_bundle() {
        use crate::bundle::pack_bundle;
        use crate::exchange::{export_history, ExportFormat};
        use crate::model::{History, Source};
        let mut history = History::new(100);
        for text in [
            "API key: abc123def456",
            "WIFI:T:WPA;S:HomeNet;P:hunter2secret;;",
            "machine example.com login alice password hunter2secret",
            "note: cGFzc3dvcmQ9aHVudGVyMnNlY3JldA==",
            "hello world note",
        ] {
            history.add(text, Source::Manual, 0);
        }
        for format in [ExportFormat::Json, ExportFormat::Csv, ExportFormat::Text] {
            let out = export_history(&history, format);
            assert_eq!(out.exported, 1, "{format:?}");
            assert_eq!(out.withheld_sensitive, 4, "{format:?}");
            assert!(!out.text.contains("hunter2secret"), "{format:?} leaked");
            assert!(!out.text.contains("abc123def456"), "{format:?} leaked");
        }
        assert!(pack_bundle(&history.entries, &[], 0).is_err());
    }
}
