//! Proof round 15 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof14 tree).

#[cfg(test)]
mod tests {
    use crate::annotations::{scan_annotations, AnnotationOptions};
    use crate::colors::{scan_colors, ColorScanOptions};
    use crate::completion::{signature_help_at, Signature};
    use crate::largefile::{IndexStats, LargeFilePolicy, LineIndex};
    use crate::leap17::parse_json;
    use crate::leap23_grammar::Grammar;
    use crate::leap23_schema::validate;
    use crate::links::host_of;
    use crate::lsp::{parse_completion, Json};
    use crate::patch::{apply_patch, parse_patch, ApplyOptions};
    use crate::strings::parse_supported_locale;
    use crate::table::Table;
    use crate::table_ops::eval_formula;

    fn sample_table() -> Table {
        Table {
            rows: vec![
                vec!["name".into(), "dept".into(), "salary".into()],
                vec!["ana".into(), "eng".into(), "100".into()],
                vec!["bob".into(), "eng".into(), "200".into()],
                vec!["cy".into(), "ops".into(), "150".into()],
            ],
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        }
    }

    #[test]
    fn proof15_table_range_partially_outside_refused() {
        let t = sample_table();
        // Aggregating only the in-table subset is a false
        // success; a direct ref outside already errors.
        assert!(eval_formula(&t, "SUM(C2:C99)", 0, 0).is_err());
        assert!(eval_formula(&t, "SUM(C2:Z4)", 0, 0).is_err());
        assert!(eval_formula(&t, "COUNT(A1:C99)", 0, 0).is_err());
        assert_eq!(eval_formula(&t, "SUM(C2:C4)", 0, 0).unwrap(), 450.0);
    }

    #[test]
    fn proof15_host_of_non_web_schemes_refused() {
        for target in [
            "javascript://evil.example/x",
            "file://host/path",
            "data://x/y",
            "chrome://extensions",
            "foo://bar.example/",
            "vbscript://x.example/",
        ] {
            assert_eq!(host_of(target), None, "{target}");
        }
        assert_eq!(
            host_of("https://user@Example.COM:8443/p").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host_of("//cdn.example.com/x").as_deref(),
            Some("cdn.example.com")
        );
        assert_eq!(
            host_of("www.example.com/x").as_deref(),
            Some("www.example.com")
        );
    }

    #[test]
    fn proof15_host_of_ipv6_and_invalid_authority() {
        assert_eq!(host_of("https://[::1]:8080/").as_deref(), Some("::1"));
        assert_eq!(
            host_of("https://[2001:db8::1]/x").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(host_of("https://exa mple.com/"), None);
        assert_eq!(host_of("https://example.com:notaport/"), None);
        assert_eq!(host_of("https://example.com:99999/"), None);
        assert_eq!(host_of("https://.example.com/"), None);
        assert_eq!(host_of("https://example..com/"), None);
    }

    #[test]
    fn proof15_patch_lone_trailing_cr_preserved() {
        let patch = parse_patch("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-one\n+ONE\n").unwrap();
        let out = apply_patch("one\ntwo\r", &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "ONE\ntwo\r");
        // CRLF normalisation is the documented behaviour and
        // stays.
        let out = apply_patch("one\r\ntwo\r\n", &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "ONE\ntwo\n");
    }

    #[test]
    fn proof15_signature_help_raw_strings_inert() {
        let text = "f(r#\"x\")y\"#, ";
        let help = signature_help_at(text, text.len()).expect("inside f(");
        assert_eq!(help.callee, "f");
        assert_eq!(help.active_param, 1);
        let text = "g(br#\"),\"#, h(";
        let help = signature_help_at(text, text.len()).expect("inside h(");
        assert_eq!(help.callee, "h");
    }

    #[test]
    fn proof15_signature_parse_raw_string_default() {
        let sig = Signature::parse("f(a: &str = r#\"x\")y\"#, b: u8)").unwrap();
        assert_eq!(sig.params.len(), 2, "{:?}", sig.params);
    }

    #[test]
    fn proof15_schema_malformed_contains_bounds_invalid() {
        let schema = parse_json(r#"{"contains":{"const":1},"maxContains":"0"}"#).unwrap();
        let inst = parse_json("[1,1]").unwrap();
        assert!(!validate(&schema, &inst).unwrap().valid);
        let schema = parse_json(r#"{"contains":{"const":1},"minContains":"2"}"#).unwrap();
        let inst = parse_json("[1]").unwrap();
        assert!(!validate(&schema, &inst).unwrap().valid);
        let schema = parse_json(r#"{"contains":{"const":1},"minContains":-1}"#).unwrap();
        assert!(!validate(&schema, &inst).unwrap().valid);
        let schema = parse_json(r#"{"contains":{"const":1},"maxContains":1.5}"#).unwrap();
        let inst = parse_json("[1,1]").unwrap();
        assert!(!validate(&schema, &inst).unwrap().valid);
    }

    #[test]
    fn proof15_schema_huge_integer_bounds_compare() {
        // 1e16 > the old 9e15 uint cap: a huge minLength must
        // fail strings for length, and a huge maxLength /
        // maxContains must not turn malformed/unbounded-wrong.
        let schema = parse_json(r#"{"maxLength":10000000000000000}"#).unwrap();
        let inst = parse_json(r#""abc""#).unwrap();
        assert!(validate(&schema, &inst).unwrap().valid);
        let schema = parse_json(r#"{"minLength":10000000000000000}"#).unwrap();
        assert!(!validate(&schema, &inst).unwrap().valid);
        let schema =
            parse_json(r#"{"contains":{"const":1},"maxContains":10000000000000000}"#).unwrap();
        let inst = parse_json("[1,1]").unwrap();
        assert!(validate(&schema, &inst).unwrap().valid);
    }

    #[test]
    fn proof15_grammar_indirect_left_recursion_detected() {
        let g = Grammar::parse_bnf("S ::= A 'a' ; A ::= S 'c' | 'd' ;").unwrap();
        assert!(g.has_left_recursion());
        let g = Grammar::parse_bnf("S ::= A 'a' | 'b' ; A ::= 'c' ;").unwrap();
        assert!(!g.has_left_recursion());
    }

    #[test]
    fn proof15_grammar_nullable_prefix_left_recursion_detected() {
        let g = Grammar::parse_bnf("S ::= A S 'x' | 'y' ; A ::= epsilon | 'a' ;").unwrap();
        assert!(g.has_left_recursion());
    }

    #[test]
    fn proof15_lsp_completion_unhonourable_items_skipped() {
        // Snippet format and additionalTextEdits cannot be
        // honoured by the accept path; keeping the item would
        // insert literal `$1` / silently drop the import edit.
        let result = Json::parse(
            r#"[{"label":"plain","insertText":"plain"},
                {"label":"snip","insertText":"f($1)","insertTextFormat":2},
                {"label":"imp","insertText":"imp","additionalTextEdits":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"newText":"use x;\n"}]}]"#,
        )
        .unwrap();
        let (items, _) = parse_completion(&result);
        let labels: Vec<&str> = items.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(labels, vec!["plain"]);
    }

    #[test]
    fn proof15_owner_counts_unowned_last_unconditionally() {
        let text = "// TODO: a\n// TODO: b\n// TODO: c\n// TODO(ana): d\n";
        let r = scan_annotations(text, &AnnotationOptions::default());
        let counts = r.owner_counts();
        assert_eq!(counts.last().unwrap().0, None, "{counts:?}");
        assert_eq!(counts[0], (Some("ana".to_string()), 1));
    }

    #[test]
    fn proof15_largefile_lone_cr_at_eof_is_content() {
        let bytes = b"abc\r";
        let index = LineIndex::build(bytes);
        assert_eq!(index.line_range(bytes, 0), (0, 4));
        assert_eq!(index.window(bytes, 0, 1), vec![(0, 0, 4)]);
        // CRLF still excludes the CR.
        let bytes = b"abc\r\ndef";
        let index = LineIndex::build(bytes);
        assert_eq!(index.line_range(bytes, 0), (0, 3));
        assert_eq!(index.line_range(bytes, 1), (5, 8));
    }

    #[test]
    fn proof15_largefile_nul_disables_highlight_and_spell() {
        let policy = LargeFilePolicy::for_stats(&IndexStats {
            bytes: 100,
            lines: 2,
            longest_line: 50,
            mean_line_bytes: 50,
            saw_nul: true,
            truncated: false,
        });
        assert!(!policy.syntax_highlight, "{policy:?}");
        assert!(!policy.spell_check, "{policy:?}");
    }

    #[test]
    fn proof15_locale_mixed_separators_refused() {
        assert_eq!(parse_supported_locale("fr_FR-FR"), None);
        assert_eq!(parse_supported_locale("fr-FR_FR"), None);
        assert_eq!(parse_supported_locale("fr_FR.UTF-8"), Some("fr"));
        assert_eq!(parse_supported_locale("fr-FR"), Some("fr"));
    }

    #[test]
    fn proof15_ot_rebase_identity_ops_are_constant_time() {
        use crate::ot::{rebase, OpBuilder, Operation, MAX_INSERT_CHARS};
        let mut b = OpBuilder::new();
        b.insert(&"y".repeat(MAX_INSERT_CHARS));
        let op = b.build("a", 1).unwrap();
        let over: Vec<Operation> = (0..10_000)
            .map(|i| Operation::identity(0, "b", i).unwrap())
            .collect();
        let start = std::time::Instant::now();
        let rebased = rebase(&op, &over, true).unwrap();
        assert_eq!(rebased.target_len(), MAX_INSERT_CHARS);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "identity rebase took {:?}",
            start.elapsed()
        );
        // A mismatched identity still errors.
        let bad = vec![Operation::identity(5, "b", 0).unwrap()];
        assert!(rebase(&op, &bad, true).is_err());
    }

    #[test]
    fn proof15_undo_deserialize_replay_work_budgeted() {
        use crate::undo_tree::UndoTree;
        // Root 200k, then 20k chained inserts at pos 0: naive
        // replay memmoves ~4GB. Deserialize must refuse past a
        // work budget instead of grinding (or replay fast).
        let mut data = String::from("crabby-undo-tree/1\nroot\t");
        data.push_str(&"a".repeat(200_000));
        data.push('\n');
        data.push_str("node\t0\t-1\t0\t0\t\t\t\t-1\n");
        for i in 1..=20_000usize {
            data.push_str(&format!("node\t{i}\t{}\t0\t0\t\t\tx\t-1\n", i - 1));
        }
        data.push_str("current\t20000\n");
        let start = std::time::Instant::now();
        let result = UndoTree::deserialize(&data);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "deserialize took {:?}",
            start.elapsed()
        );
        assert!(result.is_err(), "quadratic replay must be refused");
    }

    #[test]
    fn proof15_weighted_reservoir_not_quadratic() {
        use crate::leap22_models::WeightedReservoirSampler;
        // Min-scan per push: 40k pushes over a 20k reservoir
        // is 800M comparisons.
        let mut sampler = WeightedReservoirSampler::new(20_000, 7).unwrap();
        let start = std::time::Instant::now();
        for i in 0..60_000u32 {
            sampler.push(i, 1.0).unwrap();
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "weighted reservoir took {:?}",
            start.elapsed()
        );
        assert_eq!(sampler.sample().len(), 20_000);
    }

    #[test]
    fn proof15_log_fingerprint_redacts_secrets_and_emails() {
        use crate::leap22::fingerprint_message;
        let fp = fingerprint_message(
            "login failed password=hunter2secret api_key=abcdefsecret \
             user=alice@example.com Authorization: Bearer xyzsecretvalue",
        );
        for leaked in ["hunter", "abcdefsecret", "alice", "xyzsecretvalue"] {
            assert!(!fp.contains(leaked), "{leaked} leaked in {fp:?}");
        }
    }

    #[test]
    fn proof15_host_of_scheme_without_slashes_has_no_host() {
        // Review residual: the bare-target fallback parsed
        // the scheme as the authority (`https:/example.com`
        // -> host `https`, empty port). Bare is `www.`-only.
        for target in [
            "https:/example.com",
            "https:\\\\example.com",
            "ftp:/example.com",
            "ftp:/x",
            "http:example.com",
            "https:example.com",
        ] {
            assert_eq!(host_of(target), None, "{target}");
        }
        assert_eq!(
            host_of("www.example.com:8080/x").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            host_of("WWW.Example.COM/x").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            host_of("https://example.com/x").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn proof15_undo_deserialize_side_chain_replay_budgeted_current_root() {
        use crate::undo_tree::UndoTree;
        // Review residual: the replay budget covered only
        // root -> current, so the same forged 20k-insert
        // chain with `current 0` deserialized and quadratic
        // replay landed on goto/text_at/redo instead.
        let mut data = String::from("crabby-undo-tree/1\nroot\t");
        data.push_str(&"a".repeat(200_000));
        data.push('\n');
        data.push_str("node\t0\t-1\t0\t0\t\t\t\t-1\n");
        for i in 1..=20_000usize {
            data.push_str(&format!("node\t{i}\t{}\t0\t0\t\t\tx\t-1\n", i - 1));
        }
        data.push_str("current\t0\n");
        let start = std::time::Instant::now();
        let result = UndoTree::deserialize(&data);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "deserialize took {:?}",
            start.elapsed()
        );
        assert!(result.is_err(), "side-chain replay must be refused");
        // Honest guard: a small side branch with current at
        // the root still round-trips and redoes.
        let mut t = UndoTree::new("hello", 0).unwrap();
        t.commit(5, "", " world", "append", 1).unwrap();
        t.undo().unwrap();
        let mut restored = UndoTree::deserialize(&t.serialize()).unwrap();
        assert_eq!(restored.text(), "hello");
        assert!(restored.redo().unwrap());
        assert_eq!(restored.text(), "hello world");
    }

    #[test]
    fn proof15_fingerprint_redaction_variants() {
        use crate::leap22::fingerprint_message;
        // Secret-like strings built at runtime from parts;
        // no credential-shaped literal is committed.
        let secret = ["zxqv", "wobble"].concat();
        let second = ["krtp", "zibble"].concat();
        // Review residuals, one seeded form each:
        // scheme-as-value, spaced `=`/`:` , JSON-ish keys,
        // quoted multi-word values (second word leaked).
        let forms = [
            format!("Authorization:Bearer {secret}"),
            format!("Authorization:Basic {secret}"),
            format!("password = {secret}"),
            format!("password : {secret}"),
            format!("password ={secret}"),
            format!("{{\"password\":\"{secret}\"}}"),
            format!("{{\"password\": \"{secret}\"}}"),
            format!("\"password\": {secret}"),
            format!("password=\"{secret} {second}\""),
            format!("password: \"{secret} {second}\""),
            format!("password = \"{secret} {second}\""),
            format!("password='{secret} {second}'"),
        ];
        for form in &forms {
            let fp = fingerprint_message(form);
            assert!(!fp.contains(&secret), "{form:?} leaked in {fp:?}");
            assert!(!fp.contains(&second), "{form:?} leaked in {fp:?}");
            assert!(fp.contains("<redacted>"), "{form:?} -> {fp:?}");
        }
        // Scheme word itself is retained for grouping.
        let fp = fingerprint_message(&format!("Authorization:Bearer {secret}"));
        assert!(fp.contains("bearer"), "{fp:?}");
        // Words after the closing quote are honest input.
        let fp = fingerprint_message(&format!("password=\"{secret} {second}\" failed"));
        assert!(fp.contains("failed"), "{fp:?}");
        // Angle-bracketed email (`<>` was not trimmed).
        let fp = fingerprint_message("mail from <alice@example.com> rejected");
        assert!(!fp.contains("alice"), "{fp:?}");
        assert!(fp.contains("<email>"), "{fp:?}");
        // Honest-input guards: bare sensitive words without a
        // separator and ordinary key=value stay readable.
        assert_eq!(
            fingerprint_message("password expired for user 123"),
            "password expired for user <n>"
        );
        assert_eq!(
            fingerprint_message("token bucket refilled"),
            "token bucket refilled"
        );
        assert!(fingerprint_message("level=info disk full").contains("level=info"));
    }

    #[test]
    fn proof15_scan_colors_hash_hash_and_named_call_not_literals() {
        let scan = scan_colors(
            "##fff and red(1) and #0f0",
            &ColorScanOptions {
                include_named: true,
            },
        );
        let raws: Vec<&str> = scan.literals.iter().map(|l| l.raw.as_str()).collect();
        assert_eq!(raws, vec!["#0f0"]);
    }
}
