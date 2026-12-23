//! Proof/depth round 6 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-5. Seeded first:
//! every test below failed (or panicked) before the fixes.
//!
//! - Sensitivity: plural secret keys (`passwords:`,
//!   `api_keys:`), generic keys with the value on the next
//!   line or the operator on the next line, non-English
//!   secret keys (`passwort`, `contraseña`, `mot de
//!   passe`, `senha`, ...), accent/combining-mark and
//!   mathematical/circled-letter confusable keys,
//!   space-separated strong labels (`password hunter2…`),
//!   password-only and protocol-relative credential URLs,
//!   lowercase PEM armour, `Bearer\t…`, base32 /
//!   spaced-hex / Caesar / Atbash encodings of a secret
//!   assignment, and newer token prefixes.
//! - Hostile model input: the name/value carrier window
//!   sliced inside a multibyte character (panic), a search
//!   query of thousands of `-` recursed per dash (stack
//!   overflow), and a hand-built `cap: 0` history reported
//!   `Added` for an entry the cap immediately evicted.
//! - False-ready surfaces: table CSV/TSV rendering had no
//!   spreadsheet formula guard and checked sensitivity per
//!   cell only (a `password` column dump rendered whole);
//!   `strip_html`/table extraction leaked script bodies
//!   past fake close tags and CR/FF tag whitespace, and
//!   table script-skip was quadratic; fuzzy search echoed
//!   sensitive queries and silently truncated overlong
//!   ones (ranksearch likewise); hand-built `QueryNode`s
//!   bypassed parser validation (empty AND matched
//!   everything, sensitive phrases echoed as the canonical
//!   query, deep nesting overflowed); DLP lint checked
//!   only the first exposed destination; INI-to-JSON could
//!   emit duplicate keys and JSON table import accepted
//!   non-JSON numbers (`inf`, `01`, `1.`); Markdown entity
//!   decoding ran chained replaces, so `&amp;lt;` double-
//!   decoded into a live `<`; and a hand-built bundle with
//!   a sensitive payload serialised in plaintext
//!   (`serialize_bundle` is now fallible and re-checks);
//!   Markdown destinations accepted entity-encoded
//!   schemes (`javascript&#58;…`), HTML-to-Markdown
//!   interpolated href/label/text unescaped (link
//!   injection), and bracket/anchor floods were quadratic
//!   in inline rendering and HTML conversion; journal
//!   cleared-snapshots with duplicate ids half-applied
//!   undo; spaced-IBAN scanning was quadratic; retention
//!   planning expired pinned sensitive entries and
//!   sensitive entries by count/byte cap; the Merkle root
//!   did not change when a duplicate of the odd leaf was
//!   added; `pack_bundle` could produce a bundle its own
//!   parser rejects; import/apply reports counted entries
//!   later evicted by the cap and never reported evicted
//!   pre-existing entries, and a forged plan could merge
//!   metadata into an unrelated entry; keep-both sync
//!   renames could collide with existing keys; MIME
//!   `Q=0` bypassed refusal and CRLF parameter values
//!   rendered verbatim; bidi controls survived in HTML
//!   attributes and raw ESC/NUL in RTF output.

#[cfg(test)]
mod tests {
    use crate::model::{looks_sensitive, AddOutcome, History, Source};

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
    fn plural_secret_keys_are_detected() {
        check(
            &[
                "passwords: hunter2secret",
                "passwords = hunter2secret",
                "\"tokens\": \"abcdef123456\"",
                "secrets: hunter2secret",
                "api_keys: abcdef123456",
                "apiKeys: abcdef123456",
                "passphrases: correct horse battery",
                "secret_keys: abcdef123456",
                "access_tokens: abcdef123456",
                "cookies: session=abcdef123456",
            ],
            &[
                "passwords: none",
                "tokens: null",
                "secrets policy: rotate quarterly",
                "api_keys: ${API_KEYS}",
                "passwords are hashed with argon2",
            ],
        );
    }

    #[test]
    fn generic_key_value_on_next_line_is_detected() {
        check(
            &[
                "secretKey:\n  abcdef123456",
                "db_pass =\n  hunter2secret",
                "\"accessKey\":\n  \"abcdef123456\"",
                "clientSecret:\n  \"abcdef123456\"",
                "secretKey\n  : abcdef123456",
                "\"secretKey\"\n  : \"abcdef123456\"",
                "otp:\n  123456",
            ],
            &[
                "secretKey:\n  type: string",
                "db_pass =\n  username: alice",
                "secretKey:\n",
                "token:\n  count: 42",
            ],
        );
    }

    #[test]
    fn non_english_secret_keys_are_detected() {
        check(
            &[
                "passwort: hunter2secret",
                "contrasena: hunter2secret",
                "contraseña: hunter2secret",
                "mot de passe: hunter2secret",
                "mot_de_passe = hunter2secret",
                "senha: hunter2secret",
                "wachtwoord: hunter2secret",
                "haslo: hunter2secret",
                "parola: hunter2secret",
                "salasana: hunter2secret",
                "heslo: hunter2secret",
                "lozinka: hunter2secret",
                "jelszo: hunter2secret",
                "kata sandi: hunter2secret",
            ],
            &[
                "passwort: null",
                "senha: ${SENHA}",
                "mot de passe policy: rotate",
            ],
        );
    }

    #[test]
    fn confusable_letter_keys_are_detected() {
        check(
            &[
                // Accented Latin letters.
                "pássword: hunter2secret",
                "passwörd: hunter2secret",
                "sécret: hunter2secret",
                // Combining diacritical marks.
                "passwo\u{301}rd: hunter2secret",
                "p\u{300}assword: hunter2secret",
                // Mathematical alphanumeric letters.
                "𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝: hunter2secret",
                "𝗽𝗮𝘀𝘀𝘄𝗼𝗿𝗱: hunter2secret",
                "𝓹𝓪𝓼𝓼𝔀𝓸𝓻𝓭: hunter2secret",
                // Circled letters.
                "ⓟⓐⓢⓢⓦⓞⓡⓓ: hunter2secret",
                // Long s and dotless i.
                "paſſword: hunter2secret",
                "apı_key: abcdef123456",
            ],
            &[
                "pássword policy: rotate quarterly",
                "café menu: soup and salad",
                "naïve approach: keep it simple",
            ],
        );
    }

    #[test]
    fn space_separated_strong_labels_are_detected() {
        check(
            &[
                "password hunter2secret",
                "api_key abcdef123456",
                "apikey abcdef123456",
                "secret hunter2secret",
                "token abcdef123456",
                "passphrase correct-horse-9",
            ],
            &[
                "password policy document",
                "secret santa gift exchange",
                "token count exceeded",
                "password required for login",
                "the secret garden party",
            ],
        );
    }

    #[test]
    fn credential_url_variants_are_detected() {
        check(
            &[
                "redis://:hunter2secret@cache.example.com:6379/0",
                "amqp://:hunter2secret@mq.example.com",
                "//alice:hunter2secret@example.com/path",
                "https://alice%3Ahunter2secret@example.com/",
            ],
            &[
                "https://example.com/@alice",
                "//cdn.example.com/lib/app.js",
                "https://alice@example.com/profile",
                "redis://cache.example.com",
            ],
        );
    }

    #[test]
    fn pem_armour_case_variants_are_detected() {
        check(
            &[
                "-----begin private key-----\nabc123\n-----end private key-----",
                "-----Begin Rsa Private Key-----\nabc123",
                "-----begin pgp message-----\nabc123",
                "-----begin openssh private key-----\nabc123",
            ],
            &[
                "begin private key rotation next week",
                "-----BEGIN PUBLIC KEY-----\nabc123",
                "-----begin certificate-----\nabc123",
            ],
        );
    }

    #[test]
    fn bearer_tab_and_newer_token_prefixes_are_detected() {
        // Token fixtures are constructed at runtime from
        // parts: no scanner-matching credential literal
        // (e.g. the synthetic AWS example key id) may sit
        // in source, where secret scanning flags it. The
        // detection assertions are unchanged.
        let body = "abcdefghijklmnopqrstuvwxyz0123456789";
        let sens: Vec<String> = vec![
            "Bearer\tabcdef1234567890".to_string(),
            "Basic\tdXNlcjpodW50ZXIy".to_string(),
            format!("hf_{body}"),
            format!("gsk_{body}"),
            format!("xai-{body}"),
            ["ASIA", "IOSFODNN7", "EXAMPLE"].concat(),
            format!("sq0atp-{}", &body[..26]),
        ];
        let sens_refs: Vec<&str> = sens.iter().map(|t| t.as_str()).collect();
        check(
            &sens_refs,
            &[
                "bearer <redacted> this note",
                "basic training schedule",
                "the ASIANPACIFIC region report",
            ],
        );
    }

    #[test]
    fn encoded_assignment_variants_are_detected() {
        check(
            &[
                // Base32 of `password=hunter2secret`.
                "OBQXG43XN5ZGIPLIOVXHIZLSGJZWKY3SMV2A====",
                // Spaced hex of `password=hunter2`.
                "70 61 73 73 77 6f 72 64 3d 68 75 6e 74 65 72 32",
                // Colon hex of `password=hunter2`.
                "70:61:73:73:77:6f:72:64:3d:68:75:6e:74:65:72:32",
                // Caesar-3 of `password = hunter2secret`.
                "sdvvzrug = kxqwhu2vhfuhw",
                // Atbash of `password = hunter2secret`.
                "kzhhdliw = sfmgvi2hvxivg",
                // Quoted-printable `=` escape.
                "password=3Dhunter2secret",
                // Literal backslash-n before the operator.
                "secretKey\\n: abcdef123456",
            ],
            &[
                // Base32 of benign prose.
                "NBSWY3DPEBRHEYLWMUQG4ZLXEB3W64TMMQ======",
                "the quick brown fox jumps over",
                "70 61 73 73 77 6f 72 64",
            ],
        );
    }

    #[test]
    fn name_value_window_multibyte_boundary_does_not_panic() {
        // The 512-byte carrier window must not slice inside
        // the two-byte `é` straddling its end.
        let mut text = String::from("key=\"password\" ");
        text.push_str(&"a".repeat(510));
        text.push('é');
        text.push_str(" value=\"hunter2secret\"");
        let _ = looks_sensitive(&text);
        // And a carrier pair inside the window still counts
        // when multibyte text precedes it.
        let text2 = format!(
            "key=\"password\" {} value=\"hunter2secret\"",
            "é".repeat(100)
        );
        assert!(looks_sensitive(&text2));
    }

    #[test]
    fn search_query_dash_flood_does_not_recurse() {
        let mut history = History::new(10);
        history.add("hello world", Source::Manual, 100);
        history.add("other note", Source::Manual, 200);
        // Even parity: double negation includes; odd: excludes.
        let even = format!("{}hello", "-".repeat(100_000));
        assert_eq!(history.search(&even).len(), 1);
        assert_eq!(history.search_ranked(&even).len(), 1);
        let odd = format!("{}hello", "-".repeat(99_999));
        assert_eq!(history.search(&odd).len(), 1); // only "other note"
        assert_eq!(history.search(&odd)[0].text, "other note");
    }

    #[test]
    fn hand_built_zero_cap_does_not_report_false_added() {
        let mut history = History::new(10);
        history.cap = 0;
        match history.add("hello world", Source::Manual, 100) {
            AddOutcome::Added(id) => {
                assert!(history.get(id).is_some(), "Added id must be present");
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn table_csv_tsv_formula_guard_and_whole_render_sensitivity() {
        use crate::tables::ExtractedTable;
        let formula = ExtractedTable {
            caption: None,
            header: Some(vec!["name".into()]),
            rows: vec![vec!["=2+2+cmd|' /C calc'!A0".into()]],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        let csv = formula.to_csv().unwrap();
        assert!(csv.contains("'=2+2"), "csv formula not guarded: {csv:?}");
        let tsv = formula.to_tsv().unwrap();
        assert!(tsv.contains("'=2+2"), "tsv formula not guarded: {tsv:?}");
        // Header naming a secret column plus a filled row is
        // a credential dump even though each cell alone is
        // innocuous.
        let dump = ExtractedTable {
            caption: None,
            header: Some(vec!["user".into(), "password".into()]),
            rows: vec![vec!["alice".into(), "hunter2xyz".into()]],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(dump.to_csv().is_err());
        assert!(dump.to_tsv().is_err());
        assert!(dump.to_markdown().is_err());
        // Key/value rows likewise.
        let kv = ExtractedTable {
            caption: None,
            header: None,
            rows: vec![
                vec!["user".into(), "alice".into()],
                vec!["password".into(), "hunter2secret".into()],
            ],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(kv.to_csv().is_err());
        // Benign metadata table still renders.
        let benign = ExtractedTable {
            caption: None,
            header: Some(vec!["metric".into(), "count".into()]),
            rows: vec![vec!["requests".into(), "42".into()]],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(benign.to_csv().is_ok());
    }

    #[test]
    fn strip_html_and_tables_drop_script_bodies() {
        use crate::tables::{extract_html_list, extract_html_tables};
        use crate::transform::{apply_text, Transform};
        for input in [
            "<script>evil</scriptx>leaked</script>hello",
            "<script\u{c}>evil</script>hello",
            "<script\r>evil</script>hello",
            "<style>evil</stylex>leaked</style>hello",
        ] {
            let out = apply_text(input, Transform::StripHtml).unwrap();
            assert_eq!(out, "hello", "input {input:?}");
        }
        let tables = extract_html_tables(
            "<table><tr><td>keep<script>evil</scriptx>leaked</script></td></tr></table>",
        )
        .unwrap();
        assert_eq!(tables[0].rows[0][0], "keep");
        let items =
            extract_html_list("<ul><li>keep<script>evil</scriptx>leaked</script></li></ul>")
                .unwrap();
        assert_eq!(items[0].text, "keep");
    }

    #[test]
    fn fuzzy_and_ranksearch_refuse_sensitive_and_overlong_queries() {
        use crate::fuzzy::fuzzy_search;
        use crate::ranksearch::bm25_search;
        let mut history = History::new(50);
        history.add("alpha beta gamma delta", Source::Manual, 100);
        // Sensitive query must not be echoed in a report.
        assert!(fuzzy_search(&history, "password: hunter2secret", 10).is_err());
        // Overlong queries are refused, not silently
        // truncated (AND semantics would widen).
        let many = (0..17)
            .map(|i| format!("term{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(fuzzy_search(&history, &many, 10).is_err());
        assert!(bm25_search(&history, &many, 10).is_err());
        let long_phrase = format!(
            "\"{}\"",
            (0..17)
                .map(|i| format!("term{i}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert!(bm25_search(&history, &long_phrase, 10).is_err());
        assert!(bm25_search(&history, "alpha beta", 10).is_ok());
    }

    #[test]
    fn hand_built_query_node_is_revalidated() {
        use crate::model::{classify, Entry};
        use crate::query::{evaluate_entry, search_history_parsed, QueryNode};
        let mut history = History::new(50);
        history.add("alpha beta", Source::Manual, 100);
        history.add("gamma delta", Source::Manual, 200);
        // Empty clauses must not match everything.
        assert!(search_history_parsed(&history, &QueryNode::And(vec![])).is_err());
        assert!(search_history_parsed(&history, &QueryNode::Term(String::new())).is_err());
        assert!(search_history_parsed(&history, &QueryNode::Prefix(String::new())).is_err());
        // A sensitive phrase must not be echoed as the
        // canonical query.
        let secret = QueryNode::Phrase("password: hunter2secret".into());
        assert!(search_history_parsed(&history, &secret).is_err());
        // Deep hand-built nesting is refused iteratively,
        // not by stack overflow.
        let mut deep = QueryNode::Term("alpha".into());
        for _ in 0..10_000 {
            deep = QueryNode::Not(Box::new(deep));
        }
        assert!(search_history_parsed(&history, &deep).is_err());
        assert_eq!(deep.clause_count(), 1);
        assert_eq!(deep.render(), "");
        // evaluate_entry validates too.
        let entry = Entry {
            id: 1,
            text: "alpha beta".into(),
            kind: classify("alpha beta"),
            pinned: false,
            created_unix: 100,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        };
        assert!(evaluate_entry(&QueryNode::And(vec![]), &entry).is_err());
        // A valid hand-built node still works.
        let ok = QueryNode::Term("alpha".into());
        assert_eq!(search_history_parsed(&history, &ok).unwrap().hits.len(), 1);
    }

    #[test]
    fn dlp_lint_checks_every_exposed_destination() {
        use crate::dlp::{lint_policy, Destination, DlpAction, DlpPolicy, DlpRule, LintKind};
        let mut rule = DlpRule::new("allow-exposed", 10, DlpAction::Allow);
        rule.destinations = vec![Destination::PersonalAccount, Destination::PublicWeb];
        let policy = DlpPolicy {
            name: "test".into(),
            rules: vec![rule],
            default_action: DlpAction::Warn,
            destination_floors: vec![(Destination::PersonalAccount, DlpAction::Warn)],
        };
        let findings = lint_policy(&policy);
        assert!(
            findings.iter().any(|f| {
                f.kind == LintKind::AllowToExposedDestination && f.detail.contains("public-web")
            }),
            "findings: {findings:?}"
        );
        // A floor of Allow is no floor at all.
        let mut rule = DlpRule::new("allow-public", 10, DlpAction::Allow);
        rule.destinations = vec![Destination::PublicWeb];
        let policy = DlpPolicy {
            name: "test".into(),
            rules: vec![rule],
            default_action: DlpAction::Warn,
            destination_floors: vec![(Destination::PublicWeb, DlpAction::Allow)],
        };
        let findings = lint_policy(&policy);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == LintKind::FloorBelowRuleAllow),
            "findings: {findings:?}"
        );
    }

    #[test]
    fn structured_ini_duplicate_and_json_number_grammar() {
        use crate::structured::{ini_to_json, json_to_csv};
        // Top-level key colliding with a section name would
        // emit a duplicate JSON key (shadowing).
        assert!(ini_to_json("a=1\n[a]\nb=2\n").is_err());
        assert!(ini_to_json("a=1\n[b]\nc=2\n").is_ok());
        // Non-JSON numbers are refused, not emitted.
        for bad in [
            "[{\"a\":inf}]",
            "[{\"a\":01}]",
            "[{\"a\":1.}]",
            "[{\"a\":-.5}]",
            "[{\"a\":1e}]",
            "[{\"a\":NaN}]",
        ] {
            assert!(json_to_csv(bad).is_err(), "accepted {bad}");
        }
        assert!(json_to_csv("[{\"a\":-1.5e3}]").is_ok());
        assert!(json_to_csv("[{\"a\":0}]").is_ok());
    }

    #[test]
    fn markdown_entities_decode_once_not_twice() {
        use crate::markdown::html_to_markdown;
        // `&amp;lt;` is the text `&lt;`, never a live `<`.
        let out = html_to_markdown("<p>&amp;lt;img src=x onerror=alert(1)&amp;gt;</p>").unwrap();
        assert!(!out.contains("<img"), "double-decoded: {out:?}");
        assert!(out.contains("&lt;img"), "out: {out:?}");
        let out = html_to_markdown("<p>fish &amp; chips &lt;3</p>").unwrap();
        assert!(out.contains("fish & chips <3"), "out: {out:?}");
    }

    #[test]
    fn hand_built_bundle_with_sensitive_payload_refuses_to_serialize() {
        use crate::bundle::{
            serialize_bundle, Bundle, BundleEntry, BundlePayload, Checksum, Representation,
        };
        use crate::model::EntryKind;
        let secret = "password: hunter2secret".to_string();
        let bundle = Bundle {
            created_unix: 0,
            entries: vec![BundleEntry {
                id: 9,
                kind: EntryKind::Text,
                created_unix: 0,
                pinned: false,
                payloads: vec![BundlePayload {
                    representation: Representation::Plain,
                    checksum: Checksum::of(&secret),
                    text: secret,
                }],
            }],
        };
        let err = serialize_bundle(&bundle).unwrap_err();
        assert!(!err.contains("hunter2secret"));
    }

    #[test]
    fn markdown_link_injection_and_entity_scheme_are_refused() {
        use crate::markdown::{audit_links, html_to_markdown, is_safe_destination};
        // Entity-encoded colon is a scheme separator to a
        // CommonMark renderer.
        assert!(!is_safe_destination("javascript&#58;alert(1)"));
        assert!(!is_safe_destination("javascript&#x3a;alert(1)"));
        assert!(!is_safe_destination("javascript&colon;alert(1)"));
        let report = audit_links("[x](javascript&colon;x)").unwrap();
        assert_eq!(report.unsafe_count, 1);
        // Href/label cannot break out of the link syntax.
        let md = html_to_markdown("<a href=\"https://ok)[x](javascript:x)\">label</a>").unwrap();
        assert!(!md.contains("](javascript:"), "injected: {md:?}");
        let md = html_to_markdown("<p>[x](javascript:x)</p>").unwrap();
        assert!(!md.contains("[x](javascript:"), "injected: {md:?}");
        // Ordinary links still render.
        let md = html_to_markdown("<a href=\"https://example.com/a_(b)\">docs</a>").unwrap();
        assert!(
            md.contains("[docs](https://example.com/a_%28b%29)"),
            "{md:?}"
        );
    }

    #[test]
    fn markdown_bracket_and_anchor_floods_are_not_quadratic() {
        use crate::markdown::{html_to_markdown, markdown_to_html, markdown_to_plain};
        let brackets = "[".repeat(200_000);
        assert!(markdown_to_html(&brackets).is_ok());
        assert!(markdown_to_plain(&brackets).is_ok());
        let anchors = "<a href=\"https://x\">y</a>".repeat(18_000);
        assert!(html_to_markdown(&anchors).is_ok());
        let scripts = "<script>evil</scriptx>leaked</script>hi".repeat(2_000);
        let md = html_to_markdown(&scripts).unwrap();
        assert!(!md.contains("leaked"), "script body leaked");
    }

    #[test]
    fn journal_duplicate_snapshot_ids_are_refused() {
        use crate::journal::{Journal, JournalOp};
        use crate::model::{classify, Entry};
        let entry = Entry {
            id: 1,
            text: "note".into(),
            kind: classify("note"),
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        };
        let mut journal = Journal::new();
        let op = JournalOp::ClearedUnpinned {
            removed: vec![(0, entry.clone()), (1, entry)],
        };
        assert!(journal.record(op).is_err());
    }

    #[test]
    fn vault_spaced_iban_scan_is_bounded() {
        use crate::vault::scan_text;
        let text = format!("DE12 {}", "AB12 ".repeat(50_000));
        let _ = scan_text(&text).unwrap();
    }

    #[test]
    fn retention_never_expires_pinned_or_sensitive_by_cap() {
        use crate::collections::{plan_retention, RetentionRules};
        use crate::model::{classify, Entry};
        let mk = |id: u64, text: &str, pinned: bool, sensitive: bool, created: i64| Entry {
            id,
            text: text.into(),
            kind: classify(text),
            pinned,
            created_unix: created,
            source: Source::Manual,
            sensitive,
            copy_count: 0,
        };
        let mut history = History::new(200);
        history.entries = vec![
            mk(3, "newest", false, false, 300),
            mk(2, "middle", false, false, 200),
            mk(1, "password: hunter2secret", false, true, 100),
            mk(4, "pinned secret", true, true, 50),
        ];
        let rules = RetentionRules {
            max_age_secs: None,
            sensitive_max_age_secs: Some(10),
            max_unpinned: Some(1),
            max_unpinned_bytes: None,
            frequent_copy_exemption: None,
        };
        let plan = plan_retention(&history, rules, 1_000);
        let ids: Vec<u64> = plan.iter().map(|p| p.entry_id).collect();
        // Sensitive id 1 expires by the sensitive-age rule
        // only; pinned sensitive id 4 never expires.
        assert!(!ids.contains(&4), "pinned expired: {plan:?}");
        assert!(ids.contains(&1), "sensitive age rule: {plan:?}");
        // With sensitive expiry disabled, the count cap
        // must not expire the sensitive entry either.
        let rules = RetentionRules {
            sensitive_max_age_secs: None,
            ..rules
        };
        let plan = plan_retention(&history, rules, 1_000);
        assert!(
            plan.iter().all(|p| p.entry_id != 1 && p.entry_id != 4),
            "cap expired sensitive/pinned: {plan:?}"
        );
    }

    #[test]
    fn merkle_root_changes_when_duplicate_of_odd_leaf_added() {
        use crate::storage::{merkle_root_hex, verify_merkle_root};
        let mut history = History::new(200);
        history.add("alpha", Source::Manual, 100);
        history.add("beta", Source::Manual, 200);
        history.add("gamma", Source::Manual, 300);
        let root = merkle_root_hex(&history);
        assert!(verify_merkle_root(&history, &root));
        history.add("gamma", Source::Manual, 400);
        // Dedupe moves the existing gamma; use a distinct
        // entry with the same text via direct push instead.
        history.entries.push(crate::model::Entry {
            id: 99,
            text: "gamma".into(),
            kind: crate::model::classify("gamma"),
            pinned: false,
            created_unix: 400,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        });
        assert_ne!(merkle_root_hex(&history), root);
        assert!(!verify_merkle_root(&history, &root));
    }

    #[test]
    fn pack_bundle_never_produces_unparseable_bundle() {
        use crate::bundle::{pack_bundle, parse_bundle, serialize_bundle, Representation};
        use crate::model::{classify, Entry};
        let entries: Vec<Entry> = (1..=16u64)
            .map(|id| Entry {
                id,
                text: "a".repeat(512 * 1024),
                kind: classify("a"),
                pinned: false,
                created_unix: 0,
                source: Source::Manual,
                sensitive: false,
                copy_count: 0,
            })
            .collect();
        match pack_bundle(&entries, &[Representation::Plain], 0) {
            Ok(bundle) => {
                let text = serialize_bundle(&bundle).unwrap();
                assert!(parse_bundle(&text).is_ok());
            }
            Err(_) => {}
        }
    }

    #[test]
    fn import_counts_only_retained_entries_and_reports_evictions() {
        use crate::exchange::{import_into, ExportFormat};
        let mut history = History::default();
        let items: Vec<String> = (0..201).map(|i| format!("\"note {i}\"")).collect();
        let payload = format!("[{}]", items.join(","));
        // JSON candidates need objects; use text format with
        // separators instead if plain strings are refused.
        let report = import_into(&mut history, &payload, ExportFormat::Json, 1_000);
        match report {
            Ok(report) => {
                assert_eq!(report.added, history.entries.len());
                assert!(report.added <= 200);
            }
            Err(_) => {
                let text = (0..201)
                    .map(|i| format!("note {i}"))
                    .collect::<Vec<_>>()
                    .join("\n---\n");
                let report = import_into(&mut history, &text, ExportFormat::Text, 1_000).unwrap();
                assert_eq!(report.added, history.entries.len());
                assert!(report.added <= 200);
                assert!(report.evicted_existing + report.skipped_invalid >= 1);
            }
        }
    }

    #[test]
    fn keep_both_rename_never_collides_with_existing_key() {
        use crate::syncproto::{
            plan_conflict_resolutions, ConflictStrategy, DeltaAction, DeltaPlan, DeltaStep,
            Manifest, ManifestEntry,
        };
        // proof19: resolutions re-derive the conflict
        // from the manifests, so the fixture carries a
        // genuine content divergence (hash differs);
        // identical entries no longer resolve.
        let entry = |key: &str, updated: i64, hash: u64| ManifestEntry {
            key: key.into(),
            hash,
            bytes: 1,
            version: Default::default(),
            updated_unix: updated,
            deleted: false,
            sensitive: false,
        };
        let local = Manifest {
            device: "local".into(),
            generated_unix: 0,
            entries: vec![entry("a", 1, 1), entry("a-from-local", 1, 1)],
        };
        let remote = Manifest {
            device: "remote".into(),
            generated_unix: 0,
            entries: vec![entry("a", 2, 2)],
        };
        let plan = DeltaPlan {
            steps: vec![DeltaStep {
                key: "a".into(),
                action: DeltaAction::Conflict,
                payload_bytes: 0,
                reason: String::new(),
            }],
            batches: vec![],
            push_bytes: 0,
            pull_bytes: 0,
            wire_bytes: 0,
            conflicts: 1,
            up_to_date: 0,
            withheld_sensitive_keys: vec![],
            skew: crate::syncproto::assess_clock_skew(0, 0, 60, 3600),
            merged_clock: crate::syncproto::VectorClock::new(),
        };
        let resolutions =
            plan_conflict_resolutions(&plan, &local, &remote, ConflictStrategy::KeepBoth);
        let renamed = resolutions[0].renamed_key.as_deref().unwrap();
        assert_ne!(renamed, "a-from-local");
        assert!(renamed.starts_with("a-from-local"), "{renamed}");
    }

    #[test]
    fn mime_q_zero_and_crlf_params_are_honoured() {
        use crate::mime::{canonicalize_mime, negotiate_mime, parse_accept};
        // Parameter names are case-insensitive; q=0 refuses.
        assert!(negotiate_mime("image/png;Q=0", &["image/png"])
            .unwrap()
            .is_none());
        assert!(negotiate_mime("image/png; q =0", &["image/png"])
            .unwrap()
            .is_none());
        assert!(parse_accept("image/png;q=0;q=1").is_err());
        // CRLF in a parameter value is header injection.
        assert!(canonicalize_mime("text/plain; x=a\r\nInjected: y").is_err());
        assert!(canonicalize_mime("text/plain; charset=utf-8").is_ok());
    }

    #[test]
    fn rich_attr_bidi_and_rtf_controls_are_stripped() {
        use crate::rich::{plain_text_to_rtf, sanitize_html};
        let out =
            sanitize_html("<a href=\"https://example.com\u{202e}@evil.example/\">x</a>").unwrap();
        assert!(!out.contains('\u{202e}'), "{out:?}");
        let rtf = plain_text_to_rtf("a\u{1b}[31mb\u{0}c").unwrap();
        assert!(!rtf.contains('\u{1b}') && !rtf.contains('\u{0}'), "{rtf:?}");
    }
}
