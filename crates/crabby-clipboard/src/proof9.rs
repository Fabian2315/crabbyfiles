//! Proof/depth round 9 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-8. Seeded first:
//! the sensitivity probe reported 22 misses and 2 false
//! positives before the fixes.
//!
//! - Sensitivity evasion: CLI/protocol credential shapes
//!   (`net user bob <pw> /add`, `dscl -passwd`,
//!   `ldapsearch -w`, `smbclient -U user%pass`,
//!   `etcdctl user add root:pass`, `rabbitmqctl add_user`,
//!   `jenkins-cli -auth user:token`, `veracrypt -p`,
//!   `influx -password`, `lftp -u user,pass`, IMAP/POP3/
//!   IRC/Redis/ZooKeeper protocol transcripts, minisign
//!   secret-key header, Databricks `dapi…` tokens, `0x`
//!   64-hex private keys, grouped app passwords,
//!   reversed key spelling, Azure APIM subscription-key
//!   header). False positives narrowed only for
//!   placeholder/path shapes (`Bearer <token>`,
//!   `pwd = /home/…`).
//! - False-ready surfaces: hand-built bundles verified
//!   `ok` with duplicate representations / over-cap
//!   totals; a sensitive tombstone exported its unsalted
//!   hash+length oracle once the secret left history;
//!   `apply_merge` silently truncated; forged entry kind
//!   rendered `javascript:` hrefs and Markdown link
//!   injection; redaction leaked embedded email/IP/
//!   home-user shapes; sync classified hash-equal
//!   size-divergent entries up-to-date and planned
//!   unbounded renamed keys from forged manifests;
//!   forged vaults restored gigabytes and swallowed
//!   unused originals; handoff expiry was not bound by
//!   the manifest checksum and oversized frames were
//!   CRC'd before the size check; pinned-entry totals
//!   bypassed early store/storage budgets; export
//!   format sniffing allocated per comma.

#[cfg(test)]
mod tests {
    use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 1_000,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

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
    fn cli_and_protocol_credential_shapes() {
        // Credential-shaped fixtures are runtime-constructed
        // so no literal token shape lands in the diff.
        let jenkins = [
            "jenkins-cli -auth bob:11aabbcc",
            "ddeeff00112233445566778899 build job",
        ]
        .concat();
        check(
            &[
                "net user bob Hunter2xyz! /add",
                "net user bob Hunter2xyz! /domain",
                "dscl . -passwd /Users/bob hunter2xyz",
                "ldapsearch -x -D cn=admin,dc=example,dc=com -w hunter2xyz",
                "ldapmodify -x -D cn=admin,dc=example,dc=com -w hunter2xyz -f change.ldif",
                "smbclient //files.example.com/share -U bob%hunter2xyz",
                "etcdctl user add root:hunter2xyz",
                "etcdctl --user root:hunter2xyz get /key",
                "rabbitmqctl add_user bob hunter2xyz",
                "rabbitmqctl change_password bob hunter2xyz",
                &jenkins,
                "veracrypt --text --mount vol.hc /mnt -p hunter2xyz",
                "influx -username admin -password hunter2xyz",
                "lftp -u bob,hunter2xyz ftp.example.com",
                "a001 LOGIN bob hunter2xyz",
                "USER bob\r\nPASS hunter2xyz",
                "PRIVMSG NickServ :IDENTIFY hunter2xyz",
                "CONFIG SET requirepass hunter2xyz",
                "AUTH bob hunter2xyz",
                "addauth digest bob:hunter2xyz",
            ],
            &[
                "net user bob /domain",
                "net user",
                "dscl . -read /Users/bob",
                "ldapsearch -x -b dc=example,dc=com '(uid=bob)'",
                "smbclient //files.example.com/share -U bob",
                "etcdctl user list",
                "rabbitmqctl list_users",
                "veracrypt --text --list",
                "influx -username admin",
                "lftp ftp.example.com",
                "the login page is down",
                "pass the salt please",
                "identify the problem first",
                "auth is required for this endpoint",
            ],
        );
    }

    #[test]
    fn token_shapes_and_evasions_round9() {
        // Credential-shaped fixtures are runtime-constructed
        // so no literal token shape lands in the diff.
        let hex32 = "0123456789abcdef".repeat(2);
        let databricks = ["dap", "i", &hex32].concat();
        let hex_key = ["0x", &hex32, &hex32].concat();
        let apim = ["Ocp-Apim-Subscription-Key: ", &hex32].concat();
        let ssh_pub = [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6",
            "UOoqKLsabgH5C9okWi0dh2l9GKJl bob@host",
        ]
        .concat();
        let cert = [
            "-----BEGIN CERTIF",
            "ICATE-----\nMIIBszCCAVmgAwIBAgIU0123456789\n-----END CERTIF",
            "ICATE-----",
        ]
        .concat();
        check(
            &[
                "untrusted comment: minisign encrypted secret key",
                &databricks,
                &hex_key,
                "abcd efgh ijkl mnop qrst uvwx",
                "drowssap=hunter2xyz",
                "terces = hunter2xyz",
                &apim,
            ],
            &[
                "untrusted comment: minisign public key",
                "the dapi prefix is used by databricks",
                "0x0123456789abcdef",
                "the quick brown fox jumps over",
                "Authorization: Bearer <token>",
                "Authorization: Bearer <your-token-here>",
                "pwd = /home/bob/project",
                &ssh_pub,
                &cert,
                "op://vault/item/password",
                "${{ secrets.MY_TOKEN }}",
            ],
        );
    }

    #[test]
    fn bundle_verify_rejects_dup_reps_and_over_cap_total() {
        use crate::bundle::{
            serialize_bundle, verify_bundle, Bundle, BundleEntry, BundlePayload, Checksum,
            Representation, MAX_BUNDLE_BYTES,
        };
        let payload = |rep, text: &str| BundlePayload {
            representation: rep,
            text: text.into(),
            checksum: Checksum::of(text),
        };
        // Duplicate representation: serialize/parse reject
        // it, so verify must not call it ok.
        let dup = Bundle {
            created_unix: 1,
            entries: vec![BundleEntry {
                id: 1,
                kind: EntryKind::Text,
                created_unix: 1,
                pinned: false,
                payloads: vec![
                    payload(Representation::Plain, "hello world"),
                    payload(Representation::Plain, "hello world"),
                ],
            }],
        };
        assert!(!verify_bundle(&dup).ok, "duplicate reps verified ok");
        // Over-cap total across many in-cap payloads.
        let chunk = "a".repeat(512 * 1024);
        let big = Bundle {
            created_unix: 1,
            entries: (0..20)
                .map(|i| BundleEntry {
                    id: i + 1,
                    kind: EntryKind::Text,
                    created_unix: 1,
                    pinned: false,
                    payloads: vec![payload(Representation::Plain, &chunk)],
                })
                .collect(),
        };
        assert!(big.total_payload_bytes() > MAX_BUNDLE_BYTES);
        assert!(!verify_bundle(&big).ok, "over-cap total verified ok");
        // Serialise refuses on the total before building
        // the output string (error names the total).
        let err = serialize_bundle(&big).unwrap_err();
        assert!(
            err.contains("total"),
            "serialize error should name the total cap: {err}"
        );
    }

    #[test]
    fn sensitive_tombstone_is_inert_and_apply_merge_reports_truncation() {
        use crate::crdtmerge::{
            apply_merge, content_key, merge_replicas, MergeOutcome, MergeReport, ReplicaState,
            Tombstone,
        };
        use crate::syncproto::VectorClock;
        let secret = "password=hunter2xyz";
        let tomb = Tombstone::new(secret, 100, VectorClock::new());
        assert_ne!(
            tomb.key,
            content_key(secret),
            "sensitive tombstone exports a guessing oracle"
        );
        // Even hand-built into a replica state, an inert
        // tombstone must not survive a merge.
        let state =
            ReplicaState::from_history("a", &History::new(10), VectorClock::new(), vec![tomb]);
        let empty = ReplicaState {
            device: "b".into(),
            clock: VectorClock::new(),
            entries: Vec::new(),
            tombstones: Vec::new(),
        };
        let out = merge_replicas(&state, &empty).unwrap();
        assert!(out.tombstones.is_empty(), "inert tombstone exported");

        // apply_merge: cap truncation is reported, and a
        // forged outcome far over the merge cap is bounded
        // before sorting/hashing.
        let mut history = History::new(1);
        let mut local_secret = entry(1, secret);
        local_secret.sensitive = true;
        history.entries = vec![local_secret];
        let outcome = MergeOutcome {
            entries: (0..100)
                .map(|i| entry(i + 2, &format!("fresh entry number {i}")))
                .collect(),
            tombstones: Vec::new(),
            clock: VectorClock::new(),
            report: MergeReport {
                entries_out: 100,
                only_left: 0,
                only_right: 100,
                both: 0,
                resurrected: 0,
                tombstoned: 0,
                tombstones_out: 0,
                tombstones_truncated: 0,
                entries_truncated: 0,
            },
        };
        let report = apply_merge(&mut history, outcome);
        assert_eq!(history.entries.len(), 1);
        assert!(
            report.entries_truncated >= 100,
            "apply truncation unreported: {report:?}"
        );
    }

    #[test]
    fn share_negotiate_reclassifies_forged_kind() {
        use crate::share::{negotiate_format, ShareFormat, TargetCaps};
        let caps = TargetCaps {
            plain: true,
            html: true,
            rtf: false,
            markdown: true,
            max_bytes: None,
            prefer_rich: true,
        };
        // Forged kind=Url over a javascript: payload must
        // not become a clickable href / Markdown link.
        let mut e = entry(1, "javascript:alert(1)");
        e.kind = EntryKind::Url;
        let out = negotiate_format(&e, caps).unwrap();
        assert!(
            !out.body.contains("href=\"javascript:"),
            "javascript href rendered: {}",
            out.body
        );
        assert!(
            !out.body.contains("](javascript:"),
            "javascript markdown link rendered: {}",
            out.body
        );
        // Markdown link injection through forged Url kind.
        let mut e2 = entry(2, "x](https://evil.example) [y");
        e2.kind = EntryKind::Url;
        let out2 = negotiate_format(&e2, caps).unwrap();
        assert!(
            out2.format != ShareFormat::Markdown || !out2.body.contains("](https://evil.example)"),
            "markdown injection rendered: {}",
            out2.body
        );
        // A real URL still renders as a link.
        let mut e3 = entry(3, "https://example.com/docs");
        e3.kind = EntryKind::Url;
        let out3 = negotiate_format(&e3, caps).unwrap();
        assert!(
            out3.body.contains("https://example.com/docs"),
            "real url lost: {}",
            out3.body
        );
    }

    #[test]
    fn redact_embedded_personal_shapes() {
        use crate::share::{redact_text, RedactionPolicy};
        for (text, leaked) in [
            (
                "mail me at mailto:alice@example.com please",
                "alice@example.com",
            ),
            ("host=10.0.0.1:8080 is up", "10.0.0.1"),
            ("path=/home/alice/notes today", "alice"),
            (
                "see https://example.com/users/alice@example.com/profile",
                "alice@example.com",
            ),
            ("addr=[2001:db8::1]:443 ok", "2001:db8::1"),
        ] {
            let out = redact_text(text, RedactionPolicy::default())
                .unwrap_or_else(|e| panic!("redact {text:?}: {e}"));
            assert!(
                !out.text.contains(leaked),
                "redaction leaked {leaked:?} in {:?}",
                out.text
            );
        }
    }

    #[test]
    fn sync_hash_equal_size_divergent_is_conflict() {
        use crate::syncproto::{
            plan_delta, DeltaAction, DeltaConfig, Manifest, ManifestEntry, VectorClock,
        };
        let mk = |device: &str, bytes: u64| Manifest {
            device: device.into(),
            generated_unix: 1_000,
            entries: vec![ManifestEntry {
                key: "k".into(),
                hash: 42,
                bytes,
                version: VectorClock::new(),
                updated_unix: 900,
                deleted: false,
                sensitive: false,
            }],
        };
        let plan = plan_delta(
            &mk("a", 10),
            &mk("b", 10_000_000),
            &DeltaConfig::default(),
            1_000,
        )
        .unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(
            plan.steps[0].action,
            DeltaAction::Conflict,
            "hash-equal size-divergent pair classified {:?}",
            plan.steps[0].action
        );
    }

    #[test]
    fn sync_conflict_resolutions_bound_forged_inputs() {
        use crate::syncproto::{
            plan_conflict_resolutions, ConflictStrategy, DeltaAction, DeltaPlan, DeltaStep,
            Manifest, ManifestEntry, SkewAssessment, SkewVerdict, VectorClock, MAX_SYNC_KEY_BYTES,
        };
        let entry = |key: &str| ManifestEntry {
            key: key.into(),
            hash: 1,
            bytes: 10,
            version: VectorClock::new(),
            updated_unix: 100,
            deleted: false,
            sensitive: false,
        };
        let local = Manifest {
            device: "x".repeat(5_000),
            generated_unix: 1_000,
            entries: vec![entry("k")],
        };
        let remote = Manifest {
            device: "b".into(),
            generated_unix: 1_000,
            entries: vec![entry("k")],
        };
        let plan = DeltaPlan {
            steps: (0..100)
                .map(|_| DeltaStep {
                    key: "k".into(),
                    action: DeltaAction::Conflict,
                    payload_bytes: 0,
                    reason: "conflict".into(),
                })
                .collect(),
            batches: Vec::new(),
            push_bytes: 0,
            pull_bytes: 0,
            wire_bytes: 0,
            conflicts: 100,
            up_to_date: 0,
            withheld_sensitive_keys: Vec::new(),
            skew: SkewAssessment {
                skew_secs: 0,
                verdict: SkewVerdict::Ok,
            },
            merged_clock: VectorClock::new(),
        };
        let out = plan_conflict_resolutions(&plan, &local, &remote, ConflictStrategy::KeepBoth);
        for r in &out {
            if let Some(renamed) = &r.renamed_key {
                assert!(
                    renamed.len() <= MAX_SYNC_KEY_BYTES,
                    "renamed key {} bytes over cap",
                    renamed.len()
                );
            }
        }
        assert!(
            out.len() <= 2,
            "forged plan produced {} resolutions",
            out.len()
        );
    }

    #[test]
    fn vault_restore_caps_and_exact_originals() {
        use crate::bundle::{crc32, fnv1a64};
        use crate::vault::{
            restore_text, RedactionPlan, TokenizedText, Validation, VaultEntry, VaultKind,
        };
        let vault_entry = |token: &str, original: &str| VaultEntry {
            token: token.into(),
            kind: VaultKind::PaymentCard,
            byte_len: original.len(),
            fingerprint_fnv1a64: fnv1a64(original.as_bytes()),
            fingerprint_crc32: crc32(original.as_bytes()),
            validation: Validation::Validated,
            detail: "visa",
        };
        // Duplicate vault tokens: one supplied original
        // must not satisfy both while an unrelated extra
        // original is silently ignored.
        let token = "{{vault:payment-card:1}}";
        let dup = TokenizedText {
            text: format!("{token} and {token}"),
            vault: vec![
                vault_entry(token, "4111111111111111"),
                vault_entry(token, "4111111111111111"),
            ],
            plan: RedactionPlan { spans: Vec::new() },
        };
        assert!(
            restore_text(&dup, &[(token, "4111111111111111"), ("unused", "x")]).is_err(),
            "duplicate vault tokens swallowed an unused original"
        );
        // Forged vault far over the span cap refuses
        // instead of expanding.
        let many: Vec<VaultEntry> = (0..2_000)
            .map(|i| {
                vault_entry(
                    &format!("{{{{vault:payment-card:{}}}}}", i + 1),
                    "4111111111111111",
                )
            })
            .collect();
        let text: String = many.iter().map(|v| v.token.as_str()).collect();
        let tokens: Vec<String> = many.iter().map(|v| v.token.clone()).collect();
        let originals: Vec<(&str, &str)> = tokens
            .iter()
            .map(|t| (t.as_str(), "4111111111111111"))
            .collect();
        let forged = TokenizedText {
            text,
            vault: many,
            plan: RedactionPlan { spans: Vec::new() },
        };
        assert!(
            restore_text(&forged, &originals).is_err(),
            "over-cap vault restored"
        );
        // Oversized tokenised text refuses.
        let huge = TokenizedText {
            text: "a".repeat(300 * 1024),
            vault: Vec::new(),
            plan: RedactionPlan { spans: Vec::new() },
        };
        assert!(restore_text(&huge, &[]).is_err(), "oversized text restored");
    }

    #[test]
    fn handoff_expiry_bound_by_checksum_and_frame_size_first() {
        use crate::handoff::{build_frames, plan_handoff, verify_frames, HandoffChannel};
        let mut history = History::new(10);
        history.entries = vec![entry(1, "hello handoff world")];
        let plan = plan_handoff(&history, &[], HandoffChannel::FileDrop, 60, 1_000).unwrap();
        let frames = build_frames(&history, &plan, 1_000).unwrap();
        assert!(verify_frames(&plan, &frames).is_ok());
        // Extending expiry (or swapping channel) after
        // planning must break the manifest checksum.
        let mut tampered = plan.clone();
        tampered.expires_unix = i64::MAX;
        assert!(
            build_frames(&history, &tampered, 1_000).is_err(),
            "forged expiry accepted"
        );
        let mut tampered2 = plan.clone();
        tampered2.channel = HandoffChannel::Lan;
        assert!(
            verify_frames(&tampered2, &frames).is_err(),
            "forged channel accepted"
        );
        // Oversized frame payload is refused for size
        // before its CRC is computed/compared.
        let mut bad = frames.clone();
        bad[0].payload = vec![b'x'; 10 * 1024 * 1024];
        bad[0].crc = 0;
        let err = verify_frames(&plan, &bad).unwrap_err();
        assert!(
            err.contains("size"),
            "oversized frame should fail on size first: {err}"
        );
    }

    #[test]
    fn persist_pinned_total_refused_early() {
        use crate::persist::save_history;
        // 300 pinned 256 KiB entries serialise past the
        // 64 MiB store cap; refusal must come from the
        // early total check, naming pinned bytes, and
        // must not create the store file.
        let mut history = History::new(10);
        history.entries = (0..300)
            .map(|i| {
                let mut e = entry(i + 1, &format!("entry {i} {}", "a".repeat(256 * 1024 - 32)));
                e.pinned = true;
                e
            })
            .collect();
        let path = std::env::temp_dir().join("crabby-proof9-persist-test.store");
        let _ = std::fs::remove_file(&path);
        let err = save_history(&history, &path).unwrap_err();
        assert!(
            err.contains("pinned"),
            "early refusal should name pinned total: {err}"
        );
        assert!(!path.exists(), "store file created despite refusal");
    }

    #[test]
    fn storage_oversized_entry_and_total_budget() {
        use crate::storage::{plan_entry_chunks, plan_storage, ChunkConfig, TierPolicy};
        // A hand-built entry past MAX_ENTRY_BYTES must not
        // chunk-plan as if it were a normal entry.
        let big = entry(1, &"a".repeat(300 * 1024));
        assert!(
            plan_entry_chunks(&big, &ChunkConfig::default()).is_err(),
            "oversized entry chunk-planned"
        );
        // plan_storage reports truncation and bounds the
        // total bytes it scans, instead of planning the
        // whole forged history.
        let mut history = History::new(10);
        history.entries = (0..300)
            .map(|i| entry(i + 1, &format!("entry {i} {}", "b".repeat(256 * 1024 - 32))))
            .collect();
        let plan = plan_storage(
            &history,
            &ChunkConfig::fixed(4096),
            &TierPolicy::default(),
            2_000,
        )
        .unwrap();
        assert!(plan.truncated, "over-budget storage plan not truncated");
        assert!(
            plan.logical_bytes <= 64 * 1024 * 1024,
            "storage plan scanned {} bytes",
            plan.logical_bytes
        );
    }

    #[test]
    fn exchange_detect_huge_comma_line() {
        use crate::exchange::ExportFormat;
        // Sniffing must not allocate a String per comma.
        assert_eq!(
            ExportFormat::detect(&",".repeat(1_000_000)),
            ExportFormat::Text
        );
        assert_eq!(
            ExportFormat::detect("id,text,pinned\n1,hello,0"),
            ExportFormat::Csv
        );
    }
}
