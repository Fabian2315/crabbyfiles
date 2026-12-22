//! Proof/depth round 10 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-9. Seeded first:
//! the sensitivity probe reported 17 misses pre-fix, and
//! the leak/bound tests below failed on proof9 code.
//!
//! - Sensitivity evasion: CLI credential shapes whose
//!   password flag is tool-specific (`helm registry login
//!   -p`, `cqlsh -p`, `sqlcmd -P`, `psexec -p`, `ktpass
//!   -pass`, `ipmitool -P`, `snmpget -c` community,
//!   `mosquitto_pub -P`, `x11vnc -passwd`, `nuget -ApiKey`,
//!   `cargo publish --token`, `oc login -p`, `beeline -p`,
//!   `valkey-cli -a`), `wpa_passphrase <ssid> <pw>`, the
//!   Windows Wi-Fi `Key Content : …` line, and Fly.io
//!   `FlyV1 fm1_…` tokens. Sensitive detection only
//!   strengthened; sensitive items never exported.
//! - Leak surfaces: `Debug` for `Entry`/`History` printed
//!   secret text into any log line; search metadata
//!   filters (`mincopies:`/`minbytes:`/`maxbytes:`/
//!   `minlines:`) and the ranked copy-count boost were
//!   exact-metadata oracles on sensitive entries the
//!   masked list view does not show; announcements spoke
//!   caller error/window/label strings verbatim even when
//!   sensitive-looking, and read non-sensitive email
//!   previews aloud at Standard verbosity; redaction had
//!   no MAC-address or coordinate categories; link
//!   canonicalisation kept `code=`/`invite=`/`email=`/
//!   `otp=` query values, semicolon-separated and
//!   double-encoded sensitive params, and path tokens
//!   after `/reset/`-style segments; inventory summaries
//!   labelled content-free returned exact numeric/geo/
//!   docker/bib/qr aggregates.
//! - Unbounded work: agent `bundle_pack`/`paste_sequence`
//!   cloned per id with no cap before lookup, and
//!   `pack_bundle` sensitivity-scanned and rendered an
//!   entry before checking its length against the
//!   payload cap; agent unknown-token errors echoed the
//!   caller token unbounded with escapes intact; fuzzy
//!   search and BM25 build charged entry-count caps but
//!   no byte budget before the sensitivity scan (the
//!   seeded scan timed out pre-fix).
//! - Batch 2 (seeded after batch 1, all failing pre-fix):
//!   37 more CLI/config credential misses and 3 false
//!   positives (plink/ssh-keygen/security/sqlplus/
//!   openssl/cloud secret-set, JWK and `define()` carriers,
//!   octal escapes, spaced labels, SNMP/Cisco config,
//!   generic dashed secret flags; GitHub Actions
//!   `${{ secrets.NAME }}` references, secret-label path
//!   values, and plain code calls stay visible); parser
//!   false-ready shapes (hand-built oversize tables,
//!   entity-escaped HTML resurrected in Markdown, paste
//!   Markdown-link injection and signed-arithmetic
//!   spreadsheet formulas, nested-table script bodies,
//!   remote `file://` hosts reported as local files,
//!   non-lone redirect unwrapping, wrapped URLs skipped
//!   by text cleaning, IDNA labels the decoder refuses,
//!   RTF malformed `\bin` and `\comment` text, query
//!   clauses that do not survive render/reparse); and
//!   assertive announcements dropped by the event cap
//!   after 512 polite events.

#[cfg(test)]
mod tests {
    use crate::agent::{inventory_entry_summary, AgentApi, AgentPermissions, InventoryKind};
    use crate::announce::{render_event, AnnounceEvent, ShellSurface, Verbosity};
    use crate::bundle::pack_bundle;
    use crate::leap16::extract_links_text;
    use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};
    use crate::share::{redact_text, RedactionPolicy};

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
    fn cli_credential_shapes_round10() {
        // Credential-shaped fixtures are runtime-constructed
        // so no literal token shape lands in the diff.
        let tok_fixture_0 = [
            "cargo publish --token cio1",
            "234567890abcdefghijklmnopqrstuv",
        ]
        .concat();
        check(
            &[
                "helm registry login registry.example.com -p hunter2xyz",
                "helm registry login registry.example.com --password hunter2xyz",
                "cqlsh db.example.com -u bob -p hunter2xyz",
                "sqlcmd -S db.example.com -U bob -P hunter2xyz",
                "psexec \\\\server -u bob -p hunter2xyz cmd",
                "ktpass -princ HTTP/host@EXAMPLE.COM -pass hunter2xyz -out http.keytab",
                "ipmitool -I lanplus -H 10.0.0.5 -U bob -P hunter2xyz power status",
                "snmpget -v2c -c hunter2xyz switch.example.com sysUpTime.0",
                "snmpwalk -v3 -u bob -A hunter2xyz -a SHA switch.example.com",
                "mosquitto_pub -h broker.example.com -u bob -P hunter2xyz -t sensors/temp -m 21",
                "mosquitto_sub -h broker.example.com -u bob -P hunter2xyz -t sensors/#",
                "x11vnc -passwd hunter2xyz -display :0",
                "nuget push pkg.nupkg -ApiKey hunter2xyzabc123",
                "dotnet nuget push pkg.nupkg --api-key hunter2xyzabc123",
                &tok_fixture_0,
                "oc login https://api.example.com -u bob -p hunter2xyz",
                "beeline -u jdbc:hive2://host:10000 -n bob -p hunter2xyz",
                "valkey-cli -a hunter2xyz ping",
                "wpa_passphrase HomeNet hunter2xyz",
                "Key Content            : hunter2xyz",
                "grafana-cli admin reset-admin-password hunter2xyz",
                "keytool -genkeypair -storepass hunter2xyz -keypass hunter2xyz -alias app",
                "openssl pkcs12 -export -passout pass:hunter2xyz -out cert.p12",
                "machine api.example.com login bob password hunter2xyz",
                "dn: uid=bob,ou=people,dc=example,dc=com\nuserPassword: hunter2xyz",
                "cmdkey /add:server.example.com /user:bob /pass:hunter2xyz",
                "docker login -p hunter2xyz registry.example.com",
                "mysql -u root -phunter2xyz",
                "curl -u bob:hunter2xyz https://api.example.com/v1",
                "kubectl create secret docker-registry reg --docker-password=hunter2xyz",
                "mongosh --username bob --password hunter2xyz mongodb://db.example.com",
                "twine upload --password hunter2xyz dist/*",
                "argocd login argocd.example.com --username bob --password hunter2xyz",
                "vault auth -method=userpass username=bob password=hunter2xyz",
                "nats pub alerts hello --user bob --password hunter2xyz",
                "sqoop import --connect jdbc:mysql://host/db --username bob --password hunter2xyz --table t",
                "neo4j-admin dbms set-initial-password hunter2xyz",
                "airflow users create --username bob --password hunter2xyz --role Admin",
                "sonar-scanner -Dsonar.password=hunter2xyz -Dsonar.projectKey=app",
            ],
            &[
                "helm registry login registry.example.com",
                "helm list -n production",
                "cqlsh db.example.com -u bob",
                "sqlcmd -S db.example.com -U bob",
                "psexec \\\\server cmd",
                "ipmitool -I lanplus -H 10.0.0.5 -U bob power status",
                "snmpget -v2c switch.example.com sysUpTime.0",
                "mosquitto_pub -h broker.example.com -t sensors/temp -m 21",
                "x11vnc -display :0",
                "nuget push pkg.nupkg",
                "cargo publish",
                "cargo publish --dry-run",
                "oc login https://api.example.com -u bob",
                "beeline -u jdbc:hive2://host:10000 -n bob",
                "valkey-cli ping",
                "wpa_passphrase HomeNet",
                "key content is missing from the profile",
                "grafana-cli admin list",
                "keytool -list -keystore app.jks",
                "openssl pkcs12 -in cert.p12 -info",
                "machine api.example.com login bob",
                "cmdkey /list",
                "docker login registry.example.com",
                "mysql -u root -p",
                "curl https://api.example.com/v1",
                "kubectl create secret generic db --from-literal=username=bob",
                "mongosh mongodb://db.example.com",
                "twine upload dist/*",
                "the login page is down",
                "pass the salt please",
            ],
        );
    }

    #[test]
    fn token_shapes_round10() {
        // Credential-shaped fixtures are runtime-constructed
        // so no literal token shape lands in the diff.
        let tok_fixture_1 = ["FlyV1 fm", "1_1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_2 = ["fm1_", "1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_3 = ["fo1_", "1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_4 = ["re_1", "234567890abcdefghijklmnopqrstuv"].concat();
        let tok_fixture_5 = ["sbp_", "1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_6 = [
            "dop_",
            "v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ]
        .concat();
        let tok_fixture_7 = ["psca", "le_pw_1234567890abcdefghijklmnopqrstuv"].concat();
        let tok_fixture_8 = ["glrt", "-1234567890abcdefghij"].concat();
        let tok_fixture_9 = ["lin_", "api_1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_10 = ["figd", "_1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_11 = ["ntn_", "1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_12 = ["glsa", "_1234567890abcdefghijklmnopqrstuv_01234567"].concat();
        let tok_fixture_13 = ["dp.s", "t.prod.1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_14 = ["bkua", "_1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_15 = ["NRAK", "-0123456789ABCDEFGHIJKLMNOPQRSTUV"].concat();
        let tok_fixture_16 = ["xaat", "-1234567890-abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_17 = ["pcsk", "_1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_18 = ["gsk_", "1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_19 = ["npm_", "1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_20 = ["hf_1", "234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_21 = ["sk-a", "nt-api03-1234567890abcdefghijklmnopqrstuvwx"].concat();
        let tok_fixture_22 = ["-----BEGI", "N CERTIFICATE-----"].concat();
        check(
            &[
                &tok_fixture_1,
                &tok_fixture_2,
                &tok_fixture_3,
                &tok_fixture_4,
                &tok_fixture_5,
                &tok_fixture_6,
                &tok_fixture_7,
                &tok_fixture_8,
                &tok_fixture_9,
                &tok_fixture_10,
                &tok_fixture_11,
                &tok_fixture_12,
                &tok_fixture_13,
                &tok_fixture_14,
                &tok_fixture_15,
                &tok_fixture_16,
                &tok_fixture_17,
                &tok_fixture_18,
                &tok_fixture_19,
                &tok_fixture_20,
                &tok_fixture_21,
                "3782 822463 10005",
                "3056 930902 5904",
                "-----BEGIN AGE ENCRYPTED FILE-----",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----",
                "5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF",
                "123456789:AAEabcdefghijklmnopqrstuvwxyz0123456",
                "export MYSQL_PWD=hunter2xyz",
                "export REDISCLI_AUTH=hunter2xyz",
                "redis://:hunter2xyz@cache.example.com:6379/0",
                "amqp://bob:hunter2xyz@rabbit.example.com:5672/vhost",
                "Proxy-Authorization: Basic Ym9iOmh1bnRlcjJ4eXo=",
                "wifi passphrase: hunter2xyz",
                "2FA secret: JBSWY3DPEHPK3PXP",
                "Your verification code is 482913",
                "DE89 3704 0044 0532 0130 00",
            ],
            &[
                "fly to the moon",
                "the fm1 radio station",
                &tok_fixture_22,
                "-----BEGIN PUBLIC KEY-----",
                "export MYSQL_HOST=db.example.com",
                "redis://cache.example.com:6379/0",
                "amqp://rabbit.example.com:5672/vhost",
                "wifi is down again",
                "the verification code page is broken",
            ],
        );
    }

    #[test]
    fn debug_never_prints_entry_text() {
        let secret = entry(7, "password: hunter2xyzsecret");
        let shown = format!("{secret:?}");
        assert!(!shown.contains("hunter2xyz"), "{shown}");
        let mut history = History::new(10);
        history.entries.push(secret);
        history.entries.push(entry(8, "ordinary note about lunch"));
        let shown = format!("{history:?}");
        assert!(!shown.contains("hunter2xyz"), "{shown}");
        assert!(!shown.contains("ordinary note"), "{shown}");
        // Announce events carry entries; their Debug must
        // inherit the redaction.
        let event = AnnounceEvent::Copied {
            entry: Some(entry(9, "password: hunter2xyzsecret")),
        };
        assert!(!format!("{event:?}").contains("hunter2xyz"));
    }

    #[test]
    fn search_metadata_filters_do_not_probe_sensitive() {
        let mut history = History::new(10);
        let mut secret = entry(1, "alpha\nbeta\ngamma");
        secret.sensitive = true;
        secret.copy_count = 7;
        let secret_bytes = secret.text.len();
        history.entries.push(secret);
        // Same byte length and line count as the secret,
        // so only sensitivity distinguishes the hits.
        let mut plain = entry(2, "one\ntwo\nthreeeee");
        plain.copy_count = 7;
        history.entries.push(plain);
        for query in [
            "mincopies:7".to_string(),
            "mincopies:1".to_string(),
            format!("minbytes:{secret_bytes} maxbytes:{secret_bytes}"),
            "minlines:3".to_string(),
            "minlines:1".to_string(),
        ] {
            let hits: Vec<u64> = history.search(&query).iter().map(|e| e.id).collect();
            assert_eq!(hits, vec![2], "query {query}");
            let hits: Vec<u64> = history.search_ranked(&query).iter().map(|e| e.id).collect();
            assert_eq!(hits, vec![2], "ranked query {query}");
        }
        // Kind/source/pin/date filters still match: the
        // masked list view already shows those.
        assert_eq!(history.search("kind:text").len(), 2);
        assert_eq!(history.search("source:manual").len(), 2);
        // Ranked ordering must not sort sensitive entries
        // by their hidden copy count.
        let mut history = History::new(10);
        let mut many = entry(1, "first secret note");
        many.sensitive = true;
        many.copy_count = 50;
        many.created_unix = 1_000;
        let mut few = entry(2, "second secret note");
        few.sensitive = true;
        few.copy_count = 1;
        few.created_unix = 2_000;
        history.entries.push(many);
        history.entries.push(few);
        let order: Vec<u64> = history
            .search_ranked("kind:text")
            .iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(order, vec![2, 1], "newest first, not copy-count order");
    }

    #[test]
    fn announce_never_speaks_sensitive_caller_strings() {
        let err = render_event(
            &AnnounceEvent::Error {
                surface: ShellSurface::Clipboard,
                message: "sync failed for alice@example.com token hunter2xyzsecret".into(),
            },
            Verbosity::Standard,
            1,
        );
        assert!(!err.contains("hunter2xyz"), "{err}");
        assert!(!err.contains("alice@example.com"), "{err}");
        let title = render_event(
            &AnnounceEvent::WindowFocused {
                title: "password: hunter2xyzsecret - editor".into(),
            },
            Verbosity::Standard,
            1,
        );
        assert!(!title.contains("hunter2xyz"), "{title}");
        let label = render_event(
            &AnnounceEvent::TransformApplied {
                label: "api_key=hunter2xyzsecret".into(),
            },
            Verbosity::Standard,
            1,
        );
        assert!(!label.contains("hunter2xyz"), "{label}");
        // A non-sensitive email entry is personal data; at
        // Standard verbosity speak the kind, not the address.
        let copied = render_event(
            &AnnounceEvent::Copied {
                entry: Some(entry(3, "alice@example.com")),
            },
            Verbosity::Standard,
            1,
        );
        assert!(!copied.contains("alice@example.com"), "{copied}");
        let spoken = crate::collections::announce(
            crate::collections::ClipboardOp::Copied,
            Some(&entry(4, "alice@example.com")),
            1,
        );
        assert!(!spoken.contains("alice@example.com"), "{spoken}");
        // Ordinary labels still speak.
        let ok = render_event(
            &AnnounceEvent::WindowFocused {
                title: "notes.txt".into(),
            },
            Verbosity::Standard,
            1,
        );
        assert!(ok.contains("notes.txt"), "{ok}");
        let ok = render_event(
            &AnnounceEvent::Error {
                surface: ShellSurface::Clipboard,
                message: "disk full".into(),
            },
            Verbosity::Standard,
            1,
        );
        assert!(ok.contains("disk full"), "{ok}");
    }

    #[test]
    fn redact_masks_mac_and_coordinates() {
        let report = redact_text(
            "nic aa:bb:cc:dd:ee:ff at 51.5074,-0.1278 office",
            RedactionPolicy::default(),
        )
        .unwrap();
        assert!(!report.text.contains("aa:bb:cc"), "{}", report.text);
        assert!(!report.text.contains("51.5074"), "{}", report.text);
        assert!(!report.text.contains("-0.1278"), "{}", report.text);
        assert!(report.text.contains("office"), "{}", report.text);
        let report = redact_text(
            "mac=AA-BB-CC-DD-EE-FF pos=-33.8688,151.2093 done",
            RedactionPolicy::default(),
        )
        .unwrap();
        assert!(!report.text.contains("AA-BB-CC"), "{}", report.text);
        assert!(!report.text.contains("-33.8688"), "{}", report.text);
        let report =
            redact_text("meet at 51.5074, -0.1278 noon", RedactionPolicy::default()).unwrap();
        assert!(!report.text.contains("51.5074"), "{}", report.text);
        assert!(!report.text.contains("-0.1278"), "{}", report.text);
        // A version-ish pair and a plain decimal stay.
        let report =
            redact_text("ratio 1.5,2.5 and pi 3.14159", RedactionPolicy::default()).unwrap();
        assert!(report.text.contains("1.5,2.5"), "{}", report.text);
        assert!(report.text.contains("3.14159"), "{}", report.text);
    }

    #[test]
    fn link_canonicalisation_strips_credential_params_and_path_tokens() {
        for raw in [
            "https://x.example/reset/abc123def456?code=482913&invite=xyz789&email=alice@example.com",
            "https://x.example/verify?otp=482913&next=/home",
            "https://x.example/cb?a=1;token=hunter2xyzsecret",
            "https://x.example/cb?%2574oken=hunter2xyzsecret",
            "https://x.example/invite/abc123def456ghi",
            "https://x.example/magic-link/abc123def456ghi",
            "https://x.example/confirm/abc123def456ghi?state=xyz789",
        ] {
            // Some of these are refused whole as
            // sensitive-looking before canonicalisation;
            // that is also a safe outcome. The rest must
            // canonicalise without the credential material.
            let Ok(inv) = extract_links_text(raw) else {
                continue;
            };
            assert_eq!(inv.links.len(), 1, "{raw}");
            let canonical = &inv.links[0].canonical;
            for leaked in [
                "482913",
                "xyz789",
                "alice@example.com",
                "hunter2xyzsecret",
                "abc123def456",
            ] {
                assert!(!canonical.contains(leaked), "{raw} -> {canonical}");
            }
        }
        // The shapes the sensitive detector does not
        // catch must reach canonicalisation and be
        // stripped there (not merely refused).
        for raw in [
            "https://x.example/cb?invite=springpicnic&next=/home",
            "https://x.example/reset/springpicnic",
            "https://x.example/confirm/springpicnic?state=autumnpicnic",
        ] {
            let inv = extract_links_text(raw).expect(raw);
            let canonical = &inv.links[0].canonical;
            for leaked in ["springpicnic", "autumnpicnic"] {
                assert!(!canonical.contains(leaked), "{raw} -> {canonical}");
            }
        }
        // Ordinary query identity survives.
        let inv = extract_links_text("https://x.example/search?q=clipboard&page=2").unwrap();
        assert!(
            inv.links[0].canonical.contains("q=clipboard"),
            "{}",
            inv.links[0].canonical
        );
    }

    #[test]
    fn inventory_summaries_are_counts_only() {
        let numeric = entry(1, "1234");
        let lines = inventory_entry_summary(&numeric, InventoryKind::Numeric).unwrap();
        assert!(!lines.join(" ").contains("1234"), "{lines:?}");
        let geo = entry(2, "51.5074,-0.1278");
        let lines = inventory_entry_summary(&geo, InventoryKind::Geo).unwrap();
        let joined = lines.join(" ");
        assert!(!joined.contains("km"), "{joined}");
        assert!(!joined.contains("northern"), "{joined}");
        let docker = entry(3, "FROM alpine\nEXPOSE 8080 9090\nCMD [\"serve\"]");
        let lines = inventory_entry_summary(&docker, InventoryKind::Docker).unwrap();
        let joined = lines.join(" ");
        assert!(!joined.contains("8080"), "{joined}");
        assert!(!joined.contains("9090"), "{joined}");
        let bib = entry(
            4,
            "@article{doe2020, author={Doe, Jane}, year={2020}, title={Notes}}",
        );
        let lines = inventory_entry_summary(&bib, InventoryKind::Bib).unwrap();
        assert!(!lines.join(" ").contains("2020"), "{lines:?}");
    }

    #[test]
    fn agent_id_lists_are_capped_before_lookup() {
        let mut history = History::new(10);
        history.entries.push(entry(1, "ordinary note"));
        let mut api = AgentApi::new(history, AgentPermissions::default());
        // Over-cap lists refuse on size, not by walking
        // (and cloning) every id first: the error must
        // name the limit even when ids do not exist.
        let ids: Vec<u64> = (0..100_000).collect();
        let err = api.bundle_pack(&ids, 100).unwrap_err();
        assert!(err.contains("limit"), "{err}");
        let ids: Vec<u64> = (0..100_000).collect();
        let err = api
            .paste_sequence(&ids, "plain", "newline", 100)
            .unwrap_err();
        assert!(err.contains("limit"), "{err}");
    }

    #[test]
    fn pack_bundle_refuses_oversize_before_sensitivity_scan() {
        // Length is checked from the entry size before any
        // scan/render: an over-cap entry refuses as
        // over-cap even when its text also looks sensitive
        // (the refusal must not become a sensitivity oracle
        // for entries too large to bundle at all).
        let big = entry(1, &format!("password: {}", "x".repeat(600_000)));
        let err = pack_bundle(&[big], &[], 100).unwrap_err();
        assert!(err.contains("limit"), "{err}");
        assert!(!err.contains("sensitive"), "{err}");
    }

    #[test]
    fn fuzzy_and_bm25_scans_have_a_byte_budget() {
        // Entry/token caps alone allow 5,000 hand-built
        // entries of 200 KB each: sensitivity detection
        // plus tokenisation would scan a gigabyte before
        // any cap trips. A scan byte budget must stop
        // the walk and report truncation.
        let mut history = History::new(10_000);
        for id in 0..100u64 {
            history
                .entries
                .push(entry(id, &"lorem ipsum dolor sit amet ".repeat(1_850)));
        }
        let report = crate::fuzzy::fuzzy_search(&history, "lorem", 10).unwrap();
        assert!(report.truncated, "{report:?}");
        assert!(report.scanned < 100, "scanned {}", report.scanned);
        let index = crate::ranksearch::Bm25Index::build(&history);
        assert!(index.doc_count() < 100, "docs {}", index.doc_count());
        // A single entry over the model cap is skipped
        // from its length alone, never scanned.
        let mut history = History::new(10);
        history
            .entries
            .push(entry(1, &"lorem ipsum dolor sit amet ".repeat(20_000)));
        let report = crate::fuzzy::fuzzy_search(&history, "lorem", 10).unwrap();
        assert_eq!(report.scanned, 0, "{report:?}");
        assert!(report.truncated, "{report:?}");
    }

    #[test]
    fn agent_unknown_token_errors_are_bounded_and_sanitised() {
        let mut history = History::new(10);
        history.entries.push(entry(1, "ordinary note"));
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let token = format!("\u{1b}[31m{}", "hunter2xyz".repeat(10_000));
        let err = api.paste_plan(1, &token, 100).unwrap_err();
        assert!(err.len() < 200, "error {} bytes", err.len());
        assert!(!err.contains('\u{1b}'), "{err:?}");
        assert!(!err.contains("hunter2xyz"), "{err}");
    }

    #[test]
    fn cli_and_config_credential_shapes_round10b() {
        // Credential-shaped fixtures are runtime-constructed
        // so no literal token shape lands in the diff.
        let tok_fixture_23 = [
            "[Peer]\nPres",
            "haredKey = abc123DEF456ghi789JKL012mno345PQR678stu901VWX=",
        ]
        .concat();
        let tok_fixture_24 = ["oauth client GOCS", "PX-abc123DEF456ghi789JKL012 for prod"].concat();
        let tok_fixture_25 = ["webhook endpoint whse", "c_abc123DEF456ghi789JKL012mno345"].concat();
        let tok_fixture_26 = ["supabase backend sb_s", "ecret_abc123DEF456ghi789JKL012"].concat();
        let tok_fixture_27 = ["stripe test sk_t", "est_abc123DEF456ghi789JKL012"].concat();
        check(
            &[
                "deployctl --api-key hunter2xyzabc --env prod",
                "deployctl --access-token hunter2xyzabc deploy",
                "tool --secret hunter2xyzabc run",
                "plink -ssh bob@db.example.com -pw hunter2xyz",
                "pscp -pw hunter2xyz file.txt bob@db.example.com:/tmp/",
                "ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N hunter2xyz",
                "ssh-keygen -p -f ~/.ssh/id_ed25519 -P hunter2xyz -N newpass9x",
                "security add-generic-password -a bob -s mail -w hunter2xyz",
                "security unlock-keychain -p hunter2xyz login.keychain",
                "keytool -importkeystore -srckeystore a.jks -srcstorepass hunter2xyz -destkeystore b.jks -deststorepass hunter2xyz",
                "sqlplus bob/hunter2xyz@db.example.com/app",
                "openssl passwd -6 hunter2xyz",
                "openssl enc -aes-256-cbc -in plain.txt -k hunter2xyz",
                "az keyvault secret set --vault-name prod --name db-password --value hunter2xyz",
                "aws secretsmanager create-secret --name db-password --secret-string hunter2xyz",
                &tok_fixture_23,
                "decryption_key = abc123DEF456ghi789",
                "rootpw {SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
                "bindpw hunter2xyz",
                "rocommunity hunter2xyz default",
                "snmp-server community hunter2xyz RO",
                "username bob privilege 15 secret 5 $1$mERr$hx5rVt7rP9S4wJQXlX7w0",
                "tacacs-server key hunter2xyz",
                "radius-server key hunter2xyz",
                "define('DB_PASSWORD', 'hunter2xyz');",
                "define( 'API_KEY', 'hunter2xyzabc' );",
                "{ \"kty\": \"EC\", \"crv\": \"P-256\", \"x\": \"abc123DEF456\", \"y\": \"ghi789JKL012\", \"d\": \"mno345PQR678stu901VWX234\" }",
                "api key hunter2xyzabc",
                "access token hunter2xyzabc",
                "secret key hunter2xyzabc",
                "X-Session: abc123xyz789tokenvalue",
                "https://api.example.com/v1/data?key=abc123def456",
                &tok_fixture_24,
                &tok_fixture_25,
                &tok_fixture_26,
                &tok_fixture_27,
                "\\160\\141\\163\\163\\167\\157\\162\\144\\075\\150\\165\\156\\164\\145\\162\\062\\170\\171\\172",
                "db.auth(\"bob\", \"hunter2xyz\")",
                "-----BEGIN OpenVPN Static key V1-----",
            ],
            &[
                "deployctl --api-key-file ~/.config/key --env prod",
                "tool --token-file ~/.config/token run",
                "plink -ssh bob@db.example.com",
                "ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N \"\"",
                "security find-generic-password -a bob -s mail",
                "keytool -list -keystore a.jks -srcstoretype JKS",
                "sqlplus bob@db.example.com/app",
                "openssl passwd -6 -salt abc123",
                "openssl enc -aes-256-cbc -in plain.txt -out cipher.bin",
                "az keyvault secret show --vault-name prod --name db-password",
                "[Peer]\nPublicKey = abc123DEF456ghi789JKL012mno345PQR678stu901VWX=",
                "rootdn cn=admin,dc=example,dc=com",
                "syscontact bob@example.com",
                "username bob privilege 15",
                "tacacs-server host 10.0.0.5",
                "define('DB_HOST', 'db.example.com');",
                "{ \"kty\": \"EC\", \"crv\": \"P-256\", \"x\": \"abc123DEF456\", \"y\": \"ghi789JKL012\" }",
                "api key rotation is on friday",
                "access token expired yesterday",
                "X-Request-Id: abc123xyz789",
                "session: morning keynote at nine",
                "https://api.example.com/v1/data?page=2",
                "oauth client GOCSPX- is the prefix format",
                "webhook endpoint whsec_ is the prefix",
                "supabase frontend sb_publishable_abc123DEF456ghi789JKL012",
                "\\150\\145\\154\\154\\157\\040\\167\\157\\162\\154\\144",
                "db.getSiblingDB(\"app\")",
                "-----BEGIN SSH2 PUBLIC KEY-----",
                // Placeholder / path narrowing only.
                "password: ${{ secrets.DB_PASSWORD }}",
                "private_key: /home/bob/.ssh/id_ed25519",
            ],
        );
    }

    #[test]
    fn parser_false_ready_round10() {
        // Hand-built table: cell bytes bounded in
        // validation, before any serializer materialises.
        let table = crate::structured::Table {
            header: vec!["x".repeat(1_000_000); 16],
            rows: vec![],
        };
        assert!(
            crate::structured::table_to_delimited(&table, crate::structured::Delimiter::Comma)
                .is_err()
        );
        assert!(crate::structured::table_to_json(&table).is_err());
        assert!(crate::structured::table_to_markdown(&table).is_err());

        // Escaped HTML stays inert in Markdown.
        let md = crate::markdown::html_to_markdown("&lt;img src=x onerror=alert(1)&gt;").unwrap();
        assert!(md.contains("\\<img"), "{md}");

        // Paste planner: Markdown destination injection
        // and signed-arithmetic spreadsheet formulas.
        let plan = crate::paste::plan_paste_text(
            "https://x.example/)[evil](javascript:alert(1))",
            crate::paste::PasteTarget::Markdown,
        )
        .unwrap();
        assert!(
            !plan.suggested_text.contains(")[evil]"),
            "{}",
            plan.suggested_text
        );
        assert!(
            !plan.suggested_text.contains("javascript:"),
            "{}",
            plan.suggested_text
        );
        for cell in ["+2+2", "-2+2", "+2*3"] {
            let plan = crate::paste::plan_paste_text(cell, crate::paste::PasteTarget::Spreadsheet)
                .unwrap();
            assert_ne!(plan.suggested_text, cell, "{cell} left as formula");
        }
        let plan =
            crate::paste::plan_paste_text("-42", crate::paste::PasteTarget::Spreadsheet).unwrap();
        assert_eq!(plan.suggested_text, "-42");

        // Nested-table script bodies are not cell text.
        let tables = crate::tables::extract_html_tables(
            "<table> <tr> <td> <table> <tr> <td> <script>SCRIPTBODY</script> ok </td> </tr> </table> </td> </tr> </table>",
        )
        .unwrap();
        let all: Vec<&str> = tables
            .iter()
            .flat_map(|t| t.rows.iter().flatten().map(String::as_str))
            .collect();
        assert!(!all.iter().any(|c| c.contains("SCRIPTBODY")), "{all:?}");

        // Remote file:// hosts are not local files.
        for payload in [
            "file://evilhost/etc/passwd",
            "file://localhost.evil.com/path",
            "FILE:///home/bob/notes.txt",
        ] {
            let list = crate::interchange::parse_uri_list(payload).unwrap();
            if payload.starts_with("FILE") {
                assert_eq!(list.local_files(), vec!["/home/bob/notes.txt"], "{list:?}");
            } else {
                assert!(
                    list.local_files().is_empty(),
                    "{payload}: {:?}",
                    list.local_files()
                );
            }
        }

        // clean_url only unwraps a lone redirect param;
        // wrapped URLs in text are cleaned too.
        let cleaned = crate::smartpaste::clean_url(
            "https://example.com/article?id=7&url=https://evil.example/phish",
        )
        .unwrap();
        assert!(
            cleaned.url.starts_with("https://example.com/"),
            "{}",
            cleaned.url
        );
        let (text, changed) =
            crate::smartpaste::clean_urls_in_text("[x](https://example.com/?utm_source=tracker)")
                .unwrap();
        assert_eq!(changed, 1, "{text}");
        assert!(!text.contains("utm_source"), "{text}");

        // IDNA encoder must not emit labels its decoder
        // refuses, nor accept bidi controls.
        for label in ["a_b\u{e9}", "a!b\u{e9}", "a\u{202e}b\u{e9}"] {
            assert!(
                crate::codec::idna_label_encode(label).is_err(),
                "{label:?} encoded"
            );
        }

        // RTF \bin malformed counts and comment
        // destinations are not document text.
        let text = crate::rich::rtf_to_plain_text("{\\rtf1 \\bin-1 SECRET}").unwrap();
        assert!(!text.contains("SECRET"), "{text}");
        let text = crate::rich::rtf_to_plain_text("{\\rtf1{\\comment SECRET}visible}").unwrap();
        assert!(!text.contains("SECRET"), "{text}");
        assert!(text.contains("visible"), "{text}");

        // Hand-built query trees that cannot round-trip
        // refuse validation.
        for node in [
            crate::query::QueryNode::Term("a OR b".into()),
            crate::query::QueryNode::Term("kind:url".into()),
            crate::query::QueryNode::Phrase("a\" OR \"b".into()),
            crate::query::QueryNode::Prefix("a b".into()),
        ] {
            assert!(node.validate().is_err(), "{node:?} validated");
        }
        assert!(crate::query::QueryNode::Term("release".into())
            .validate()
            .is_ok());
    }

    #[test]
    fn announce_assertive_events_survive_truncation() {
        use crate::announce::{plan_announcements, AnnounceConfig, TimedEvent};
        let mut events: Vec<TimedEvent> = (0..600)
            .map(|i| TimedEvent {
                at_ms: i,
                event: AnnounceEvent::WidgetUpdated {
                    name: "clock".into(),
                },
            })
            .collect();
        events.push(TimedEvent {
            at_ms: 10_000,
            event: AnnounceEvent::Locked,
        });
        let plan = plan_announcements(&events, AnnounceConfig::default());
        assert!(
            plan.announcements.iter().any(|a| a.text.contains("locked")),
            "{:?}",
            plan.announcements
                .iter()
                .map(|a| &a.text)
                .collect::<Vec<_>>()
        );
        assert!(plan.truncated > 0);
    }
}
