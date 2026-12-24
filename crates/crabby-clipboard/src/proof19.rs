//! Proof/depth round 19 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-18. Seeded first:
//! the tests below failed on proof18 code before the fixes.

#[cfg(test)]
mod tests {
    use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};

    fn check(sens: &[String], benign: &[String]) {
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
    fn proof19_secret_setter_clis() {
        let value = format!("hunter{}", "two");
        check(
            &[
                format!("fly secrets set GREETING={value} --app myapp"),
                format!("heroku config:set GREETING={value} --app myapp"),
                format!("infisical secrets set GREETING={value} --env=prod"),
                format!("railway variables set GREETING={value} --service web"),
            ],
            &[
                "fly secrets list --app myapp".into(),
                "heroku config:get DATABASE_URL --app myapp".into(),
                "infisical secrets list --env=prod".into(),
                "railway variables list --service web".into(),
            ],
        );
    }

    #[test]
    fn proof19_webhook_urls_in_prose() {
        let slack_tail = "a1B2c3D4".repeat(3);
        let discord_tail = "a1B2-_c3".repeat(8);
        check(
            &[
                format!(
                    "alerts webhook https://hooks.slack.com/services/T{}ABC456/B{}ABC456/{slack_tail} for prod",
                    "0123", "0123"
                ),
                format!(
                    "post to https://discord.com/api/webhooks/{}/{discord_tail} please",
                    "123456789012345678"
                ),
            ],
            &["docs at https://api.slack.com/messaging/webhooks today".into()],
        );
    }

    #[test]
    fn proof19_hyphenated_magic_link_segments() {
        let tok = format!("a1b2c3d4{}j9k0", "e5f6g7h8");
        check(
            &[
                format!("https://app.example.com/password-reset/{tok}"),
                format!("open https://app.example.com/reset-password/{tok} now"),
                format!("https://app.example.com/verify-email/{tok}"),
                format!("https://app.example.com/confirm-email/{tok}"),
                format!("https://app.example.com/activate-account/{tok}"),
            ],
            &[
                "https://app.example.com/password-reset/help-article-2024".into(),
                "https://app.example.com/verify-email/help-article-2024".into(),
            ],
        );
    }

    #[test]
    fn proof19_bare_auth_blobs() {
        // Runtime-constructed key/token shapes, never literals.
        let bech32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l".repeat(2)[..58].to_string();
        let blob = "QUJD".repeat(30);
        let paseto_tail = "a1B2c3D4".repeat(5);
        check(
            &[
                format!("{}{bech32}", "nsec1"),
                format!("Negotiate {blob}"),
                format!("NTLM {blob}"),
                format!("paste v4.local.{paseto_tail} into the header"),
            ],
            &[
                format!("{}{bech32}", "npub1"),
                "Negotiate the contract terms on friday".into(),
                "NTLM authentication is disabled".into(),
                "version v4.local build notes".into(),
            ],
        );
    }

    #[test]
    fn proof19_salt_seed_iv_names() {
        let v64 = "ab12".repeat(16);
        let v32 = "cd34".repeat(8);
        check(
            &[
                format!("define('LOGGED_IN_SALT', '{v64}');\ndefine('NONCE_SALT', '{v64}');"),
                format!("define('LOGGED_IN_KEY', '{v64}');\ndefine('NONCE_KEY', '{v64}');"),
                format!("CSRF_SALT={v32}\nENCRYPTION_SALT={v32}\nAPP_ENV=prod"),
                format!("{{\n  \"seed\": \"{v64}\",\n  \"iv\": \"{v32}\"\n}}"),
                format!("<seed>{v64}</seed>"),
            ],
            &[
                "SALT_ROUNDS=12\nAPP_ENV=prod".into(),
                "define('WP_DEBUG', false);".into(),
                "seed: tomato\niv: roman numeral four".into(),
            ],
        );
    }

    #[test]
    fn proof19_short_and_lowercase_totp_seeds() {
        let seed16 = format!("JBSW{}EHPK{}", "Y3DP", "3PXP");
        check(
            &[
                seed16.clone(),
                seed16.to_lowercase().repeat(2),
                format!("MFA_SEED={seed16}\nAPP_ENV=prod"),
            ],
            &["ABCDEFGHIJKLMNOP".into()],
        );
    }

    #[test]
    fn proof19_embedded_query_secrets() {
        let sig = "a1b2c3d4".repeat(5);
        let code = "e5f6g7h8".repeat(4);
        check(
            &[
                format!(
                    "download https://acct.blob.core.windows.net/c/f?sv=2024-11-04&sig={sig}&se=2026-01-01 today"
                ),
                format!(
                    "redirect https://app.example.com/callback?code={code}&state=xyz789 done"
                ),
            ],
            &[
                "see https://example.com/page?sig=2 today".into(),
                "see https://example.com/cb?code=home today".into(),
            ],
        );
    }

    #[test]
    fn proof19_jdbc_and_k8s_secret_manifest() {
        let value = format!("hunter{}", "two");
        let manifest = |kind: &str| {
            format!(
                "apiVersion: v1\nkind: {kind}\nmetadata:\n  name: app-tls\nstringData:\n  tls.key: {}\n  signing_salt: {value}",
                "a1B2c3D4".repeat(5) + "=="
            )
        };
        check(
            &[
                format!("url=jdbc:oracle:thin:bob/{value}@//db.example.com:1521/app"),
                manifest("Secret"),
            ],
            &[
                "url = jdbc:oracle:thin:@//db.example.com:1521/app".into(),
                manifest("ConfigMap"),
            ],
        );
    }

    #[test]
    fn proof19_persistent_login_cookies() {
        let tok = "a1b2c3d4".repeat(5);
        check(
            &[
                format!("remember_me={tok}\ntheme=dark"),
                format!("persistent_login={tok}\ntheme=dark"),
                format!("trusted_device={tok}\ntheme=dark"),
            ],
            &["remember_me=true\ntheme=dark".into()],
        );
    }

    #[test]
    fn proof19_government_id_labels() {
        check(
            &[
                format!("Aadhaar: {} {} {}", "2345", "6789", "0123"),
                format!("PAN: {}{}F", "ABCDE", "1234"),
                format!("NHS number: {} {} {}", "943", "476", "5919"),
                format!("tax ID: {}-{}", "12", "3456789"),
            ],
            &[
                "PAN: frying".into(),
                "tax ID policy: required".into(),
                "Aadhaar enrolment centre opens monday".into(),
                "NHS number field is required".into(),
            ],
        );
    }

    #[test]
    fn proof19_seed_shapes() {
        let mnemonic25 = "abandon ability able about above absent absorb abstract absurd \
                          abuse access accident account accuse achieve acid acoustic acquire \
                          across act action actor actress actual adapt";
        let bytes: Vec<String> = (0..64).map(|i| ((i * 37) % 256).to_string()).collect();
        check(
            &[
                mnemonic25.into(),
                format!("solana keypair [{}]", bytes.join(", ")),
            ],
            &[
                "[255, 128, 0, 64]".into(),
                "the quick brown fox jumps over the lazy dog and then runs \
                 through the green field toward the river bank at dawn"
                    .into(),
            ],
        );
    }

    #[test]
    fn proof19_agent_dlp_share_anti_laundering() {
        let value = format!("hunter{}", "two");
        let tail = "a1B2c3D4".repeat(3);
        let mut fly = entry(1, &format!("fly secrets set GREETING={value} --app myapp"));
        fly.sensitive = false;
        let webhook = format!(
            "alerts https://hooks.slack.com/services/T{}ABC456/B{}ABC456/{tail} prod",
            "0123", "0123"
        );
        let mut hook = entry(2, &webhook);
        hook.sensitive = false;
        let history = history_of(vec![fly.clone(), hook, entry(3, "ordinary note")]);
        let mut api =
            crate::agent::AgentApi::new(history, crate::agent::AgentPermissions::default());
        let listed = api.list("").unwrap();
        assert!(
            listed
                .iter()
                .all(|v| !v.text.contains(&value) && !v.text.contains(&tail)),
            "agent list leaked fly value / webhook token"
        );
        if let Ok(exported) = api.export(crate::exchange::ExportFormat::Json, 2_000) {
            assert!(
                !exported.contains(&value) && !exported.contains(&tail),
                "agent export leaked credential"
            );
        }
        let decision = crate::dlp::balanced_policy().evaluate(
            &fly,
            crate::dlp::Destination::PublicWeb,
            crate::dlp::Channel::Paste,
        );
        assert!(
            matches!(
                decision.action,
                crate::dlp::DlpAction::RedactFirst | crate::dlp::DlpAction::Block
            ),
            "dlp waved fly secret through: {:?}",
            decision.action
        );
        match crate::share::redact_text(&webhook, crate::share::RedactionPolicy::default()) {
            Ok(report) => assert!(
                !report.text.contains(&tail),
                "share leaked webhook token: {}",
                report.text
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof19_sensitivity_scan_not_quadratic() {
        // Hostile repeats: each detector occurrence must not
        // rescan/collect the whole remaining suffix.
        for hostile in [
            "eyJ".repeat(30_000),
            "<password>".repeat(8_000),
            format!("{} x=y", "frperg ".repeat(9_000)),
        ] {
            let start = std::time::Instant::now();
            let _ = looks_sensitive(&hostile);
            assert!(
                start.elapsed() < std::time::Duration::from_secs(2),
                "sensitivity scan quadratic on {} bytes: {:?}",
                hostile.len(),
                start.elapsed()
            );
        }
    }

    #[test]
    fn proof19_transcribe_roundtrips() {
        // Corrected seeded expectation: the grade-1 & and /
        // cells are exactly the grade-2 "and"/"st"
        // contraction cells, and from_braille has no grade
        // parameter, so they cannot round-trip honestly.
        // They must be reported unsupported (as grade-2
        // slash already was), never silently read back as
        // "and"/"st".
        let b = crate::transcribe::to_braille("a & b / c", false).unwrap();
        assert_eq!(b.unsupported, 2, "& and / must be reported unsupported");
        let back = crate::transcribe::from_braille(&b.output).unwrap();
        assert_eq!(back.output, "a  b  c");
        let m = crate::transcribe::to_morse("a/b").unwrap();
        let back = crate::transcribe::from_morse(&m.output).unwrap();
        assert_eq!(back.output, "A/B", "morse slash round-trip");
    }

    #[test]
    fn proof19_langdetect_and_soundex_honesty() {
        assert_eq!(crate::langdetect::script_of('\u{feff}'), None);
        assert_eq!(crate::langdetect::script_of('×'), None);
        assert_eq!(crate::langdetect::script_of('5'), None);
        assert_eq!(
            crate::langdetect::paste_direction("\u{feff}hello"),
            crate::langdetect::PasteDirection::LeftToRight
        );
        let g = crate::langdetect::guess_language("the and der die");
        assert_eq!(
            g.language,
            crate::langdetect::Language::Unknown,
            "exact stopword tie guessed confidently: {g:?}"
        );
        assert_eq!(crate::fuzzy::soundex("éclair"), "");
        assert_eq!(crate::fuzzy::soundex("123robert"), "");
        assert_eq!(crate::fuzzy::soundex("robert"), "R163");
    }

    #[test]
    fn proof19_grid_duplicate_header_warning() {
        let e = entry(1, "a,a\n1,2");
        let out = crate::grid::convert_entry_grid(&e, crate::grid::GridFormat::Csv).unwrap();
        assert!(
            out.warnings.iter().any(|w| w.contains("duplicate")),
            "duplicate headers not warned: {:?}",
            out.warnings
        );
    }

    #[test]
    fn proof19_announce_cap_keeps_earliest_assertive() {
        let mut events: Vec<_> = (0..512)
            .map(|i| crate::announce::TimedEvent {
                at_ms: 10_000 + i,
                event: crate::announce::AnnounceEvent::Locked,
            })
            .collect();
        events.push(crate::announce::TimedEvent {
            at_ms: 0,
            event: crate::announce::AnnounceEvent::Locked,
        });
        let plan = crate::announce::plan_announcements(&events, Default::default());
        assert_eq!(plan.truncated, 1);
        assert_eq!(
            plan.announcements.first().map(|a| a.speak_at_ms),
            Some(0),
            "earliest assertive dropped by input order"
        );
    }

    #[test]
    fn proof19_staleness_candidate_bytes_total() {
        let entries: Vec<Entry> = (1..=600)
            .map(|id| {
                let mut e = entry(id, "abcdefghij");
                e.created_unix = 0;
                e.copy_count = 0;
                e
            })
            .collect();
        let history = history_of(entries);
        let report = crate::frecency::staleness_report(
            &history,
            &crate::frecency::FrecencyWeights::balanced(),
            2_000_000,
            0,
        )
        .unwrap();
        assert_eq!(report.candidates.len(), 512);
        assert_eq!(
            report.candidate_bytes, 6_000,
            "candidate_bytes silently excludes unlisted candidates"
        );
    }

    #[test]
    fn proof19_journal_discontinuous_ops_not_compacted_away() {
        let mut j = crate::journal::Journal::new();
        j.record(crate::journal::JournalOp::PinChanged {
            id: 2,
            was: false,
            now: true,
        })
        .unwrap();
        j.record(crate::journal::JournalOp::PinChanged {
            id: 2,
            was: false,
            now: false,
        })
        .unwrap();
        assert_eq!(
            j.undo_depth(),
            2,
            "discontinuous pin ops compacted into a no-op and dropped"
        );
        let mut j = crate::journal::Journal::new();
        j.record(crate::journal::JournalOp::CopyCountChanged {
            id: 2,
            was: 1,
            now: 5,
        })
        .unwrap();
        j.record(crate::journal::JournalOp::CopyCountChanged {
            id: 2,
            was: 1,
            now: 1,
        })
        .unwrap();
        assert_eq!(j.undo_depth(), 2, "discontinuous copy-count ops dropped");
    }

    #[test]
    fn proof19_syncproto_forged_conflict_step() {
        let mk = |device: &str| {
            crate::syncproto::Manifest::new(
                device,
                10_000,
                vec![crate::syncproto::ManifestEntry {
                    key: "same".into(),
                    hash: 7,
                    bytes: 100,
                    version: crate::syncproto::VectorClock::from_pairs(&[(device, 1)]).unwrap(),
                    updated_unix: 9_000,
                    deleted: false,
                    sensitive: false,
                }],
            )
            .unwrap()
        };
        let local = mk("laptop");
        let remote = mk("phone");
        let mut plan = crate::syncproto::plan_delta(
            &local,
            &remote,
            &crate::syncproto::DeltaConfig::default(),
            10_000,
        )
        .unwrap();
        assert_eq!(
            plan.steps[0].action,
            crate::syncproto::DeltaAction::UpToDate
        );
        plan.steps[0].action = crate::syncproto::DeltaAction::Conflict;
        let out = crate::syncproto::plan_conflict_resolutions(
            &plan,
            &local,
            &remote,
            crate::syncproto::ConflictStrategy::LastWriterWins,
        );
        assert!(
            out.is_empty(),
            "forged conflict step for identical entries resolved: {out:?}"
        );
    }

    #[test]
    fn proof19_bundle_duplicate_recipes_no_order() {
        let recipes = vec![
            crate::bundle::Recipe::new("a", "trim"),
            crate::bundle::Recipe::new("a", "trim"),
        ];
        let (reports, order) = crate::bundle::validate_recipes(&recipes).unwrap();
        assert!(order.is_empty(), "duplicate recipes ordered: {order:?}");
        assert!(
            reports.iter().all(|r| !r.ok()),
            "a duplicate recipe reported ok"
        );
    }

    #[test]
    fn proof19_proto_reserved_list_ranges() {
        let has_overlap = |field: u32| {
            let text = format!(
                "syntax = \"proto3\"; package x; message M {{ reserved 2, 9 to 11; string a = {field}; }}"
            );
            crate::leap22_formats::proto_report_text(&text)
                .unwrap()
                .findings
                .iter()
                .any(|(k, _)| *k == crate::leap22_formats::ProtoFindingKind::ReservedOverlap)
        };
        assert!(!has_overlap(5), "field 5 falsely inside reserved 2, 9..=11");
        assert!(has_overlap(10), "field 10 missed inside reserved 9..=11");
        assert!(has_overlap(2), "field 2 missed inside reserved list");
    }

    #[test]
    fn proof19_schema_pattern_alternation_anchors() {
        let valid = |schema: &str, instance: &str| {
            crate::leap21::schema_validate_text(schema, instance)
                .unwrap()
                .valid
        };
        assert!(valid(r#"{ "pattern": "^a|b$" }"#, "\"ab\""));
        assert!(!valid(r#"{ "pattern": "a$|b" }"#, "\"ax\""));
        assert!(valid(r#"{ "pattern": "^ab$" }"#, "\"ab\""));
        assert!(!valid(r#"{ "pattern": "^ab$" }"#, "\"xab\""));
    }

    #[test]
    fn proof19_manifest_target_and_table_dependencies() {
        let report = crate::leap19::manifest_report_text(
            "[package]\nname = \"x\"\nversion = \"0.1.0\"\n\
             [target.'cfg(unix)'.dependencies]\nfoo = \"1\"\n\
             [dependencies.bar]\nversion = \"2\"\n",
        )
        .unwrap();
        assert_eq!(
            report.total_dependencies, 2,
            "target/table-form dependencies invisible: {:?}",
            report.dependencies
        );
    }

    #[test]
    fn proof19_systemd_disabled_hardening_not_counted() {
        let off = crate::leap21::systemd_report_text(
            "[Unit]\nDescription=x\n[Service]\nExecStart=/bin/true\n\
             PrivateTmp=false\nProtectSystem=false\nNoNewPrivileges=no\n\
             [Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        assert_eq!(off.hardening_present, 0, "disabled hardening counted");
        assert!(
            off.findings
                .iter()
                .any(|(k, _)| *k == crate::leap21::SystemdFindingKind::NoHardening),
            "NoHardening missing when all controls off: {:?}",
            off.findings
        );
        let on = crate::leap21::systemd_report_text(
            "[Unit]\nDescription=x\n[Service]\nExecStart=/bin/true\n\
             PrivateTmp=true\nProtectSystem=strict\nNoNewPrivileges=yes\n\
             [Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        assert_eq!(on.hardening_present, 3);
    }

    #[test]
    fn proof19_shortcut_canonical_form_reparseable() {
        if let Ok(once) = crate::leap19::canonicalize_shortcut_text("Ctrl+ß") {
            assert_eq!(
                crate::leap19::canonicalize_shortcut_text(&once).unwrap(),
                once,
                "canonical shortcut form does not reparse"
            );
        }
    }

    #[test]
    fn proof19_fence_report_refuses_over_line_cap() {
        let text = format!("```rust\n{}```\n", "x\n".repeat(9_000));
        assert!(
            crate::leap19::fence_report_text(&text).is_err(),
            "over-line-cap fence input silently truncated"
        );
    }

    #[test]
    fn proof19_make_multi_target_recipe() {
        let report = crate::leap22::make_report_text("all clean:\n\techo hi\n").unwrap();
        for name in ["all", "clean"] {
            let target = report
                .targets
                .iter()
                .find(|t| t.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("target {name} missing: {:?}", report.targets));
            assert_eq!(target.recipe_lines, 1, "target {name} lost its recipe");
        }
    }

    #[test]
    fn proof19_k8s_pod_level_run_as_non_root() {
        let report = crate::leap23::k8s_report_text(concat!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n",
            "    spec:\n      securityContext:\n        runAsNonRoot: true\n",
            "      containers:\n        - name: c\n          image: nginx:1.27\n"
        ))
        .unwrap();
        assert!(
            !report
                .findings
                .iter()
                .any(|(k, _)| *k == crate::leap23::K8sFindingKind::RunAsNonRootUnset),
            "pod-level runAsNonRoot ignored: {:?}",
            report.findings
        );
    }

    #[test]
    fn proof19_set_cookie_attributes_parsed() {
        let missing_secure = |cookie: &str| {
            let text = format!("HTTP/1.1 200 OK\r\nSet-Cookie: {cookie}\r\n\r\n");
            crate::leap18::http_report_text(&text)
                .unwrap_or_else(|e| panic!("{cookie}: {e}"))
                .findings
                .contains(&crate::leap18::HttpFindingKind::CookieMissingSecure)
        };
        assert!(!missing_secure("a=b;Secure;HttpOnly;SameSite=Lax"));
        assert!(missing_secure("a=b; Securex; HttpOnly"));
        assert!(missing_secure("a=b; HttpOnly"));
    }

    #[test]
    fn proof19_crontab_named_fields() {
        let report =
            crate::leap21::crontab_report_text("0 0 * JAN * /bin/true\n0 9 * * MON /bin/true\n")
                .unwrap();
        assert_eq!(report.jobs, 2, "named cron fields dropped: {report:?}");
    }

    #[test]
    fn proof19_prom_duplicate_sample_label_order() {
        let report = crate::leap22_formats::prom_report_text(
            "# TYPE m gauge\nm{a=\"1\",b=\"2\"} 1\nm{b=\"2\",a=\"1\"} 2\n",
        )
        .unwrap();
        assert!(
            report
                .findings
                .iter()
                .any(|(k, _)| *k == crate::leap22_formats::PromFindingKind::DuplicateSample),
            "label-order duplicate sample missed: {:?}",
            report.findings
        );
    }

    #[test]
    fn proof19_nginx_default_server_per_socket() {
        let multi = |text: &str| {
            crate::leap23::nginx_report_text(text)
                .unwrap()
                .findings
                .iter()
                .any(|(k, _)| *k == crate::leap23::NginxFindingKind::MultipleDefaultServer)
        };
        assert!(!multi(concat!(
            "server { listen 80 default_server; server_name a.example; }\n",
            "server { listen 443 ssl default_server; server_name a.example;",
            " ssl_certificate /etc/ssl/a.pem; }\n"
        )));
        assert!(multi(concat!(
            "server { listen 80 default_server; server_name a.example; }\n",
            "server { listen 80 default_server; server_name b.example; }\n"
        )));
    }

    #[test]
    fn proof19_regex_huge_repeat_flagged() {
        let report = crate::leap19::regex_report_text("a{12345678901}").unwrap();
        assert!(
            report
                .findings
                .contains(&crate::leap19::RegexFindingKind::InvalidRepeatRange),
            "11-digit repeat evaded InvalidRepeatRange: {report:?}"
        );
    }

    #[test]
    fn proof19_leap18_json_string_scan_linear() {
        // Scaling assertion (robust under parallel test
        // load): 4x the input must cost well under the
        // 16x a quadratic scan charges. Pre-fix the large
        // case took ~570ms against ~40ms for the small.
        let small = format!("\"{}\"", "word ".repeat(3_250));
        let start = std::time::Instant::now();
        let _ = crate::leap18::json_schema_text(&small, 8).unwrap();
        let small_elapsed = start.elapsed();
        let large = format!("\"{}\"", "word ".repeat(13_000));
        let start = std::time::Instant::now();
        let _ = crate::leap18::json_schema_text(&large, 8).unwrap();
        let large_elapsed = start.elapsed();
        assert!(
            large_elapsed < small_elapsed * 10 + std::time::Duration::from_millis(100),
            "json string scan quadratic: small {small_elapsed:?}, large {large_elapsed:?}"
        );
    }
}
