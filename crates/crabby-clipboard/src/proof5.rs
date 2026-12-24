//! Proof/depth round 5 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-4. Seeded first:
//! every test below failed (or, for the deep-value query,
//! aborted the test process) before the fixes.
//!
//! - `looks_sensitive` missed reversed name/value carrier
//!   pairs (`value="..." key="password"`, meta
//!   content-before-name, JSON/YAML value-before-name),
//!   `app_key`/`network_key`/`psk`/`storepass` keys and
//!   keytool `-storepass`/`-keypass` flags, multi-symbol
//!   leet (`p@55w0rd`, `pa$$word`), separator-split keys
//!   (`p_a_s_s_w_o_r_d`, `p.a.s.s.w.o.r.d`), `\xHH` /
//!   `\UXXXXXXXX` / `\u{...}` key escapes, quoted-string
//!   concatenation splitting a key (`"pass" + "word" =`),
//!   `==`/`<-` comparand/assignment forms, and placeholder
//!   prefixes with secret material glued on
//!   (`${HUNTER}2secret`, `{{hunter2secret}}`).
//! - Sync false-ready/leaks: `plan_delta` trusted
//!   hand-built manifests, so a duplicate key shadowed a
//!   sensitive copy last-wins and planned its push, and
//!   over-cap keys planned; `manifest_from_history`
//!   silently truncated past the manifest cap, making the
//!   tail look deleted; keep-both rename truncation
//!   panicked slicing inside a multibyte character.
//!   Collections planners/search/sync silently dropped
//!   history past 10k entries (sensitive retention expiry
//!   missed, sync actions missing), and duplicate sync
//!   fingerprints shadowed pinned copies. Bundle
//!   three-way resolution and diff were quadratic.
//! - HTML sanitizer: `<script/>` self-closing markers
//!   leaked script/style/textarea bodies as text,
//!   `</scriptx>` ended a drop early, and `/\host` /
//!   `\/host` protocol-relative hrefs survived. RTF:
//!   an overflowing `\bin` count parse-failed to zero and
//!   emitted the binary payload, `\shppict` was not a
//!   skipped destination, and skip-state rescanning was
//!   O(depth x input).
//! - Data conversion: `emit_data` allocated unboundedly
//!   for hand-built values before checking the output
//!   cap, and `query_data` stack-overflowed on deeply
//!   nested hand-built values; both now budget
//!   iteratively. JSON import reported one truncated
//!   entry however many were dropped. CSV formula guard
//!   missed space/BOM-padded formula cells.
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
    fn reversed_name_value_pairs_are_sensitive() {
        check(
            &[
                "<add value=\"hunter2secret\" key=\"password\"/>",
                "<meta content=\"abc123def456ghi789\" name=\"csrf-token\"/>",
                "{\"value\": \"hunter2secret\", \"name\": \"password\"}",
                "- value: hunter2secret\n  name: DB_PASSWORD",
                "| user | password |\n| --- | --- |\n| alice | hunter2secret |",
                "password:\n  hunter2secret",
                "password: >\n  hunter2secret",
                "password: |\n  hunter2secret",
                "\"password\":\n  \"hunter2secret\"",
                "password =\n  hunter2secret",
            ],
            &[
                "<add value=\"rotate quarterly\" key=\"password_policy\"/>",
                "| user | password_hint |\n| --- | --- |\n| alice | first pet |",
            ],
        );
    }
    #[test]
    fn app_network_psk_and_keytool_keys_are_sensitive() {
        check(
            &[
                "mongodb://alice:hunter2secret@db.example.com/app",
                "postgres://alice:hunter2secret@db.example.com/app",
                "redis://:hunter2secret@cache.example.com:6379/0",
                "amqp://alice:hunter2secret@mq.example.com/vhost",
                "ftp://alice:hunter2secret@ftp.example.com/pub",
                "https://example.com/cb?session=abc123def456ghi789jkl",
                "https://example.com/cb?sessionid=abc123def456ghi789jkl",
                "sessionid=abc123def456ghi789jkl",
                "sid=abc123def456ghi789jkl012",
                "_csrf=abc123def456ghi789jkl012",
                "app_key = base64:abc123def456ghi789jkl012mno",
                "APP_KEY=base64:abc123def456ghi789",
                "secret_key_base: abc123def456ghi789jkl012",
                "network_key: abc123def456ghi789",
                "wpa_psk=abc123def456ghi789",
                "psk = abc123def456ghi789",
                "keytool -storepass hunter2secret -keypass hunter2secret",
                "storepass=hunter2secret",
                "database_url = postgres://alice:hunter2secret@db/app",
                "connection_string = Server=db;Password=hunter2secret",
            ],
            &[
                "mongodb://db.example.com/app",
                "https://example.com/cb?session=short",
                "app_key policy: rotate quarterly",
                "network key: the one for the office door",
            ],
        );
    }
    #[test]
    fn leet_separator_escape_concat_and_placeholder_bypasses() {
        check(
            &[
                "p@55w0rd = hunter2secret",
                "pa$$word = hunter2secret",
                "p455w0rd = hunter2secret",
                "s3cr3t = abc123def456",
                "t0k3n = abc123def456",
                "p_a_s_s_w_o_r_d = hunter2secret",
                "p.a.s.s.w.o.r.d = hunter2secret",
                "\\x70assword = hunter2secret",
                "\\U00000070assword = hunter2secret",
                "pass\\x77ord = hunter2secret",
                "\"pass\" + \"word\" = \"hunter2secret\"",
                "password == \"hunter2secret\"",
                "password <- \"hunter2secret\"",
                "password = ${HUNTER}2secret",
                "password = {{hunter2secret}}",
                "password = <hunter2secret>",
            ],
            &["password == required", "password = ${VAULT_PASSWORD}"],
        );
    }
    #[test]
    fn age_authorization_and_otp_shapes_are_sensitive() {
        check(
            &[
                "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQY9SP4",
                "Authorization: Token abc123def456ghi789jkl012",
                "Private-Token: abc123def456ghi789jkl",
                "X-Vault-Token: hvs.abc123def456ghi789",
                "the wifi password is hunter2secret",
                "wifi password: hunter2secret",
                "otp secret: JBSWY3DPEHPK3PXP",
                "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            ],
            &[],
        );
    }

    #[test]
    fn sync_duplicate_shadow_and_truncated_manifest_refused() {
        use crate::syncproto::*;
        let e = |key: &str, sensitive: bool, hash: u64| ManifestEntry {
            key: key.into(),
            hash,
            bytes: 10,
            version: VectorClock::new(),
            updated_unix: 1,
            deleted: false,
            sensitive,
        };
        // hand-built manifest bypassing Manifest::new: duplicate key, sensitive first
        let local = Manifest {
            device: "dev-a".into(),
            generated_unix: 100,
            entries: vec![e("k1", true, 1), e("k1", false, 1)],
        };
        let remote = Manifest {
            device: "dev-b".into(),
            generated_unix: 100,
            entries: vec![],
        };
        assert!(
            plan_delta(&local, &remote, &DeltaConfig::default(), 100).is_err(),
            "duplicate/sensitive-shadow must refuse"
        );
        // over-long / control keys hand-built
        let local2 = Manifest {
            device: "dev-a".into(),
            generated_unix: 100,
            entries: vec![e(&"x".repeat(500), false, 1)],
        };
        assert!(plan_delta(&local2, &remote, &DeltaConfig::default(), 100).is_err());
        // manifest_from_history truncation false-ready
        use crate::model::{History, Source};
        let mut h = History::new(10000);
        for i in 0..5001 {
            h.entries.push(crate::model::Entry {
                id: i + 1,
                text: format!("note {i}"),
                kind: crate::model::EntryKind::Text,
                pinned: false,
                created_unix: 1,
                source: Source::Manual,
                sensitive: false,
                copy_count: 0,
            });
        }
        assert!(
            manifest_from_history(&h, "dev-a", 100).is_err(),
            "truncated manifest must refuse, not plan deletions"
        );
    }
    #[test]
    fn sync_over_cap_key_refused_not_panicked() {
        use crate::syncproto::*;
        // key near cap with multibyte char straddling truncation point in keep-both rename
        let key = format!("{}é{}", "a".repeat(120), "b".repeat(10)); // 132 bytes > cap, hand-built
        let mk = |dev: &str, hash: u64, upd: i64| Manifest {
            device: dev.into(),
            generated_unix: 100,
            entries: vec![ManifestEntry {
                key: key.clone(),
                hash,
                bytes: 1,
                version: VectorClock::from_pairs(&[(dev, 1)]).unwrap(),
                updated_unix: upd,
                deleted: false,
                sensitive: false,
            }],
        };
        let local = mk("dev-a", 1, 10);
        let remote = mk("dev-b", 2, 20);
        // plan_delta should refuse over-cap key; if it plans, conflict rename must not panic
        match plan_delta(&local, &remote, &DeltaConfig::default(), 100) {
            Err(_) => {}
            Ok(plan) => {
                let r =
                    plan_conflict_resolutions(&plan, &local, &remote, ConflictStrategy::KeepBoth);
                assert!(r[0].renamed_key.as_ref().unwrap().len() <= MAX_SYNC_KEY_BYTES);
            }
        }
    }
    #[test]
    fn html_self_closing_drop_and_backslash_href() {
        use crate::rich::sanitize_html;
        for (input, forbidden) in [
            ("<script/>alert(1)</script><p>hi</p>", "alert"),
            ("<style/>body{color:red}</style><p>hi</p>", "color"),
            ("<textarea/>secret text</textarea><p>hi</p>", "secret"),
            (
                "<script>var x=\"</scriptx>\";alert(2)</script><p>hi</p>",
                "alert",
            ),
            ("<a href=\"/\\evil.example/x\">x</a>", "evil.example"),
            ("<a href=\"\\/evil.example/x\">x</a>", "evil.example"),
            ("<a href=\"\\\\evil.example/x\">x</a>", "evil.example"),
        ] {
            let out = sanitize_html(input).unwrap();
            assert!(!out.contains(forbidden), "{input:?} -> {out:?}");
        }
        // benign link survives
        assert!(sanitize_html("<a href=\"/local/path\">x</a>")
            .unwrap()
            .contains("/local/path"));
    }
    #[test]
    fn rtf_bin_overflow_and_shppict_destination() {
        use crate::rich::rtf_to_plain_text;
        // overflowing \bin count must not emit binary payload
        let out =
            rtf_to_plain_text("{\\rtf1\\ansi before \\bin99999999999999999999 SECRETBYTES after}")
                .unwrap();
        assert!(!out.contains("SECRETBYTES"), "{out:?}");
        // shppict destination
        let out = rtf_to_plain_text("{\\rtf1\\ansi {\\shppict {\\pict abcdef}}visible}").unwrap();
        assert!(!out.contains("abcdef"), "{out:?}");
        assert!(out.contains("visible"));
    }
    #[test]
    fn data_emit_and_query_budgets_refuse_hand_built_values() {
        use crate::dataquery::*;
        // hand-built huge value: emit must refuse by node/byte budget, not allocate unbounded
        let big = DataValue::Arr(
            (0..200_000)
                .map(|_| DataValue::Str("x".repeat(100)))
                .collect(),
        );
        assert!(emit_data(&big, DataFormat::Json).is_err());
        // deeply nested hand-built query must refuse, not stack overflow
        let mut deep = DataValue::Int(1);
        for _ in 0..50_000 {
            deep = DataValue::Arr(vec![deep]);
        }
        assert!(query_data(&deep, "$..*").is_err());
        std::mem::forget(deep);
    }
    #[test]
    fn csv_formula_guard_covers_padded_cells() {
        use crate::exchange::{export_history, ExportFormat};
        use crate::model::{History, Source};
        let mut h = History::new(10);
        h.add(" =2+5+cmd|' /C calc'!A0", Source::Manual, 1);
        h.add("\u{feff}=2+5", Source::Manual, 2);
        let out = export_history(&h, ExportFormat::Csv);
        assert!(out.text.contains("\n' =2"), "{:?}", out.text);
        assert!(out.text.contains("\n'\u{feff}="), "{:?}", out.text);
    }

    #[test]
    fn json_import_truncation_count_is_exact() {
        use crate::exchange::{import_into, ExportFormat, MAX_IMPORT_ENTRIES};
        use crate::model::History;
        let items: Vec<String> = (0..MAX_IMPORT_ENTRIES + 1000)
            .map(|i| format!("\"note {i}\""))
            .collect();
        let json = format!("[{}]", items.join(","));
        let mut h = History::new(10);
        let r = import_into(&mut h, &json, ExportFormat::Json, 100).unwrap();
        assert_eq!(r.truncated, 1000, "{r:?}");
    }
    #[test]
    fn collections_cover_entries_past_plan_cap() {
        use crate::collections::{
            plan_retention, plan_sync, sync_records, RetentionRules, SyncRecord,
        };
        use crate::model::{Entry, EntryKind, History, Source};
        let mut h = History::new(20000);
        for i in 0..10001u64 {
            h.entries.push(Entry {
                id: i + 1,
                text: if i == 10000 {
                    "password = hunter2secret".into()
                } else {
                    format!("note {i}")
                },
                kind: EntryKind::Text,
                pinned: false,
                created_unix: 0,
                source: Source::Manual,
                sensitive: false,
                copy_count: 0,
            });
        }
        let plan = plan_retention(&h, RetentionRules::default(), 10_000_000);
        assert!(
            plan.iter().any(|p| p.entry_id == 10001),
            "sensitive past cap must expire: {}",
            plan.len()
        );
        let (records, withheld) = sync_records(&h);
        assert_eq!(withheld, 1);
        assert_eq!(records.len(), 10000);
        // plan_sync past cap: 10001 fingerprints, all must get an action
        let recs: Vec<SyncRecord> = (0..10001u64)
            .map(|i| SyncRecord {
                fingerprint: i,
                created_unix: 1,
                pinned: false,
                copy_count: 0,
                kind: EntryKind::Text,
                bytes: 1,
            })
            .collect();
        assert_eq!(plan_sync(&recs, &[]).len(), 10001);
    }
    #[test]
    fn keep_both_rename_truncation_is_char_safe() {
        use crate::syncproto::*;
        let key = format!("{}é{}", "a".repeat(127), "b".repeat(5));
        let mk = |dev: &str, hash: u64, upd: i64| Manifest {
            device: dev.into(),
            generated_unix: 100,
            entries: vec![ManifestEntry {
                key: key.clone(),
                hash,
                bytes: 1,
                version: VectorClock::new(),
                updated_unix: upd,
                deleted: false,
                sensitive: false,
            }],
        };
        let local = mk("dev-a", 1, 10);
        let remote = mk("dev-b", 2, 20);
        let plan = DeltaPlan {
            steps: vec![DeltaStep {
                key: key.clone(),
                action: DeltaAction::Conflict,
                payload_bytes: 0,
                reason: "x".into(),
            }],
            batches: vec![],
            push_bytes: 0,
            pull_bytes: 0,
            wire_bytes: 0,
            conflicts: 1,
            up_to_date: 0,
            withheld_sensitive_keys: vec![],
            skew: assess_clock_skew(0, 0, 1, 2),
            merged_clock: VectorClock::new(),
        };
        let r = plan_conflict_resolutions(&plan, &local, &remote, ConflictStrategy::KeepBoth);
        assert!(r[0].renamed_key.as_ref().unwrap().len() <= MAX_SYNC_KEY_BYTES);
    }

    #[test]
    fn proof5_shapes_are_withheld_from_export() {
        use crate::exchange::{export_history, ExportFormat};
        use crate::model::{History, Source};
        let mut history = History::new(100);
        for text in [
            "<add value=\"hunter2secret\" key=\"password\"/>",
            "app_key = base64:abc123def456ghi789jkl012mno",
            "p@55w0rd = hunter2secret",
            "hello world note",
        ] {
            history.add(text, Source::Manual, 0);
        }
        for format in [ExportFormat::Json, ExportFormat::Csv, ExportFormat::Text] {
            let out = export_history(&history, format);
            assert_eq!(out.exported, 1, "{format:?}");
            assert_eq!(out.withheld_sensitive, 3, "{format:?}");
            assert!(!out.text.contains("hunter2secret"), "{format:?} leaked");
        }
    }
}
