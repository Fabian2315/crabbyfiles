//! Proof round 16 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof15 tree).

#[cfg(test)]
mod tests {

    #[test]
    fn proof16_bibtex_serialize_output_budget_closes_entries() {
        use crate::leap22::{parse_bibtex, serialize_bibtex, BibEntry, MAX_OUTPUT_BYTES};
        // One forged entry with a 300 KB field value: the
        // output cap was applied by truncating the finished
        // string mid-entry, emitting invalid BibTeX.
        let entries = vec![BibEntry {
            entry_type: "book".into(),
            key: "k".into(),
            fields: vec![("title".into(), "x".repeat(300_000))],
        }];
        let text = serialize_bibtex(&entries);
        assert!(text.len() <= MAX_OUTPUT_BYTES, "{} bytes", text.len());
        let db = parse_bibtex(&text).unwrap();
        assert_eq!(db.entries.len(), 1, "truncated mid-entry: {text:.80}...");
        assert!(db.diagnostics.is_empty(), "{:?}", db.diagnostics);
    }

    #[test]
    fn proof16_fingerprint_url_and_spaced_secrets_redacted() {
        use crate::leap22::fingerprint_message;
        let fp = fingerprint_message(
            "connect https://alice:hunterpw@api.example.com/x?api_key=querysecretvalue \
             postgres://admin:dbsecretpw@db.internal/app secret_key=keysecretvalue \
             session_id=sessionsecretvalue password = spacedsecretvalue",
        );
        for leaked in [
            "alice",
            "hunterpw",
            "querysecretvalue",
            "dbsecretpw",
            "keysecretvalue",
            "sessionsecretvalue",
            "spacedsecretvalue",
        ] {
            assert!(!fp.contains(leaked), "{leaked} leaked in {fp:?}");
        }
    }

    #[test]
    fn proof16_bibtex_serialize_forged_names_cannot_inject() {
        use crate::leap22::{parse_bibtex, serialize_bibtex, BibEntry};
        let entries = vec![
            BibEntry {
                entry_type: "book".into(),
                key: "legit".into(),
                fields: vec![
                    ("title".into(), "Real".into()),
                    ("x}\n@book{evil, title={Pwned}".into(), "y".into()),
                ],
            },
            BibEntry {
                entry_type: "book".into(),
                key: "k}\n@book{injected, title={Pwned}".into(),
                fields: vec![("title".into(), "Fake".into())],
            },
        ];
        let text = serialize_bibtex(&entries);
        let db = parse_bibtex(&text).unwrap();
        assert_eq!(db.entries.len(), 1, "injected entry in {text:?}");
        assert_eq!(db.entries[0].key, "legit");
        assert_eq!(db.entries[0].fields.len(), 1);
    }

    #[test]
    fn proof16_bibtex_parse_caps_are_diagnosed() {
        use crate::leap22::parse_bibtex;
        // Over-long field value: truncated silently pre-fix.
        let input = format!("@book{{k, title={{{}}}}}", "x".repeat(20_000));
        let db = parse_bibtex(&input).unwrap();
        assert_eq!(db.entries[0].get("title").unwrap().len(), 16_384);
        assert!(!db.diagnostics.is_empty(), "value truncation undiagnosed");
        // Fields past the per-entry cap dropped silently.
        let mut input = String::from("@book{k");
        for i in 0..200 {
            input.push_str(&format!(", f{i}={{v}}"));
        }
        input.push('}');
        let db = parse_bibtex(&input).unwrap();
        assert!(!db.diagnostics.is_empty(), "field cap undiagnosed");
        // Macros past the cap dropped silently.
        let mut input = String::new();
        for i in 0..1_100 {
            input.push_str(&format!("@string{{m{i}={{v}}}}\n"));
        }
        input.push_str("@book{k, title={T}}");
        let db = parse_bibtex(&input).unwrap();
        assert!(!db.diagnostics.is_empty(), "macro cap undiagnosed");
    }

    #[test]
    fn proof16_log_json_nested_string_braces_and_field_cap() {
        use crate::leap22::{parse_log, LogLevel};
        let out = parse_log(
            "{\"a\":{\"b\":\"}\"},\"level\":\"error\",\"msg\":\"boom\"}",
            2026,
        )
        .unwrap();
        assert_eq!(out.records[0].level, LogLevel::Error);
        assert_eq!(out.records[0].message, "boom");
        // level/msg past the 128-field cap: the record is a
        // silent subset pre-fix.
        let mut line = String::from("{");
        for i in 0..128 {
            line.push_str(&format!("\"k{i}\":0,"));
        }
        line.push_str("\"level\":\"error\",\"msg\":\"boom\"}");
        let out = parse_log(&line, 2026).unwrap();
        assert!(
            !out.diagnostics.is_empty() || out.records[0].level == LogLevel::Error,
            "field-cap subset undiagnosed: {:?}",
            out.records[0]
        );
    }

    #[test]
    fn proof16_undo_replay_work_budgeted() {
        use crate::undo_tree::{UndoTree, ROOT};
        // 20k one-byte inserts at offset 0 over a 200k root:
        // text_at/goto replay memmoves ~4 GiB pre-fix (only
        // deserialize was budgeted, proof15).
        let mut tree = UndoTree::new(&"a".repeat(200_000), 0).unwrap();
        for i in 0..20_000i64 {
            tree.commit(0, "", "x", "i", i).unwrap();
        }
        let leaf = tree.current();
        assert!(tree.text_at(leaf).is_err(), "quadratic text_at must refuse");
        assert!(tree.goto(ROOT).is_err(), "quadratic goto must refuse");
        assert_eq!(tree.current(), leaf, "refused goto must not move");
        // A single undo step stays cheap and available.
        assert_eq!(tree.undo(), Ok(true));
    }

    #[test]
    fn proof16_piecetable_add_buffer_retained_bounded() {
        use crate::piecetable::PieceTable;
        // Insert/delete churn on an 8 MiB document: reclaim
        // required add > 4x live length, so ~6 MiB of dead
        // add-buffer bytes were retained (toward ~4x the
        // document at the cap) pre-fix.
        let mut table = PieceTable::from_text(&"a".repeat(8 * 1024 * 1024)).unwrap();
        let chunk = "b".repeat(10_000);
        for _ in 0..600 {
            table.insert(500_000, &chunk).unwrap();
            table.delete(500_000, 510_000);
        }
        let stats = table.stats();
        assert!(
            stats.add_bytes <= 4 * 1024 * 1024 + 10_000,
            "add buffer retained {} dead bytes for {} live bytes",
            stats.add_bytes,
            stats.len_bytes
        );
    }

    #[test]
    fn proof16_json_patch_copy_charges_scalar_bytes() {
        use crate::leap17::{apply_json_patch, JsonValue};
        // 64 copies of a 1 MB scalar: node-count charging
        // (~6/op) let ~64 MB of cloning through an 8M budget.
        let doc = JsonValue::Object(vec![(
            "big".into(),
            JsonValue::String("x".repeat(1_000_000)),
        )]);
        let ops: Vec<JsonValue> = (0..64)
            .map(|i| {
                JsonValue::Object(vec![
                    ("op".into(), JsonValue::String("copy".into())),
                    ("from".into(), JsonValue::String("/big".into())),
                    ("path".into(), JsonValue::String(format!("/k{i}"))),
                ])
            })
            .collect();
        assert!(apply_json_patch(&doc, &JsonValue::Array(ops)).is_err());
    }

    #[test]
    fn proof16_align_separator_budgeted() {
        use crate::leap15::{align_columns_width, Align, AmbiguousWidth, MAX_ALIGN_OUTPUT_BYTES};
        // 100 rows x 64 cells joined by a 10 KB separator:
        // ~63 MB of separator copies from a tiny input, past
        // the 16 MiB output budget the pad widths honour.
        let rows: Vec<Vec<String>> = (0..100).map(|_| vec![String::new(); 64]).collect();
        let out = align_columns_width(
            &rows,
            &[Align::Left],
            &" ".repeat(10_000),
            AmbiguousWidth::Narrow,
        );
        let total: usize = out.iter().map(|r| r.len()).sum();
        assert!(
            total <= MAX_ALIGN_OUTPUT_BYTES,
            "separator amplification produced {total} bytes"
        );
    }

    #[test]
    fn proof16_idna_label_honesty() {
        use crate::leap15::{idna_decode_domain, idna_decode_label, idna_encode_label};
        // Basic chars in a non-ASCII label were copied
        // verbatim into the A-label (space/underscore kept).
        assert!(idna_encode_label("a bé").is_err());
        assert!(idna_encode_label("é_é").is_err());
        // Uppercase XN-- passed through undecoded.
        assert_eq!(idna_decode_label("XN--bcher-kva").unwrap(), "bücher");
        // Decode had no total-length cap.
        let long = format!("{}com", "a.".repeat(200));
        assert!(idna_decode_domain(&long).is_err());
    }

    #[test]
    fn proof16_truncate_to_width_over_scan_cap() {
        use crate::leap15::{string_width, truncate_to_width, AmbiguousWidth};
        // Width scan caps at 1M chars: 1M zero-width marks
        // hid the trailing "aaaa" (true width 4 > 2), so the
        // whole string came back over the limit.
        let text = format!("{}aaaa", "\u{301}".repeat(1_000_000));
        let out = truncate_to_width(&text, 2, "…", AmbiguousWidth::Narrow);
        assert!(
            out.len() < text.len(),
            "over-cap text returned untruncated"
        );
        assert!(string_width(&out, AmbiguousWidth::Narrow) <= 2);
    }

    #[test]
    fn proof16_canonically_equivalent_over_cap() {
        use crate::leap15::{canonically_equivalent, compatibly_equivalent};
        // Over the normalization cap both sides returned
        // themselves, so canonically identical text compared
        // unequal (proof14's is_normalized fail-closed was not
        // extended here). Identical strings stay equal.
        let a = format!("é{}", "x".repeat(1_000_000));
        let b = format!("e\u{301}{}", "x".repeat(1_000_000));
        assert!(canonically_equivalent(&a, &b));
        assert!(compatibly_equivalent(&a, &b));
        assert!(canonically_equivalent(&a, &a));
    }

    #[test]
    fn proof16_json_eq_exact_big_numbers() {
        use crate::leap17::JsonValue;
        let n = |s: &str| JsonValue::Number(s.into());
        // Distinct integers that share an f64 compared equal,
        // so an RFC 6902 `test` could false-pass.
        assert!(!n("9007199254740993").json_eq(&n("9007199254740992")));
        assert!(!n("1e-999").json_eq(&n("0")));
        assert!(n("1").json_eq(&n("1.0")));
        assert!(n("1e2").json_eq(&n("100.00")));
        assert!(n("-0").json_eq(&n("0")));
    }

    #[test]
    fn proof16_json_patch_duplicate_keys_refused() {
        use crate::leap17::{apply_json_patch, parse_json, validate_json_value, JsonValue};
        // Forged duplicate keys: remove left the second value
        // behind and the result re-parsed to a different doc.
        let doc = JsonValue::Object(vec![
            ("a".into(), JsonValue::Number("1".into())),
            ("a".into(), JsonValue::Number("2".into())),
        ]);
        assert!(validate_json_value(&doc).is_err());
        let patch = parse_json(r#"[{"op":"remove","path":"/a"}]"#).unwrap();
        assert!(apply_json_patch(&doc, &patch).is_err());
    }

    #[test]
    fn proof16_css_selector_garbage_refused() {
        use crate::leap16::specificity;
        for bad in [
            "[!!!]",
            "[]",
            "[a==b]",
            "[a=b c d]",
            ":nth-child(banana)",
            ":nth-child(2n+1 of)",
            ":nth-child()",
        ] {
            assert!(specificity(bad).is_err(), "{bad} blessed as valid");
        }
        for good in [
            "[href^=\"https\" i]",
            "[disabled]",
            "[lang|=en]",
            ":nth-child(2n+1 of .a)",
            ":nth-child(odd)",
            ":nth-last-child(-n+3)",
        ] {
            assert!(specificity(good).is_ok(), "{good} refused");
        }
    }

    #[test]
    fn proof16_schema_multipleof_and_bounds_exact() {
        use crate::leap17::parse_json;
        use crate::leap23_schema::validate;
        let ok = |s: &str, i: &str| {
            validate(&parse_json(s).unwrap(), &parse_json(i).unwrap())
                .unwrap()
                .valid
        };
        // Tolerance 1e-9*|q| exceeds 0.5 once |q| > 5e8:
        // every large integer was a "multiple" of 3.
        assert!(!ok(r#"{"multipleOf":3}"#, "1000000007"));
        assert!(ok(r#"{"multipleOf":3}"#, "1000000008"));
        assert!(ok(r#"{"multipleOf":0.01}"#, "1.23"));
        // f64 funnel: 2^53+1 rounded down to the maximum.
        assert!(!ok(
            r#"{"maximum":9007199254740992}"#,
            "9007199254740993"
        ));
        assert!(ok(r#"{"maximum":9007199254740992}"#, "9007199254740992"));
        assert!(!ok(
            r#"{"exclusiveMinimum":9007199254740992}"#,
            "9007199254740992"
        ));
    }

    #[test]
    fn proof16_schema_diff_blind_keywords() {
        use crate::leap17::parse_json;
        use crate::leap23_schema::{schema_diff, ChangeKind};
        let diff = |a: &str, b: &str| {
            schema_diff(&parse_json(a).unwrap(), &parse_json(b).unwrap())
        };
        // Whole keyword families diffed as "no change".
        assert!(!diff(
            r#"{"prefixItems":[{"type":"string"}]}"#,
            r#"{"prefixItems":[{"type":"integer"}]}"#
        )
        .is_empty());
        let changes = diff(r#"{"uniqueItems":false}"#, r#"{"uniqueItems":true}"#);
        assert!(
            changes.iter().any(|c| c.kind == ChangeKind::Breaking),
            "{changes:?}"
        );
        assert!(!diff(
            r#"{"dependentRequired":{"a":["b"]}}"#,
            r#"{"dependentRequired":{"a":["b","c"]}}"#
        )
        .is_empty());
        assert!(!diff(
            r#"{"if":{"type":"string"},"then":{"minLength":2}}"#,
            r#"{"if":{"type":"string"},"then":{"minLength":5}}"#
        )
        .is_empty());
    }

    #[test]
    fn proof16_grammar_eliminate_nullable_left_recursion() {
        use crate::leap23_grammar::Grammar;
        // Proof15 taught the detector nullable-prefix left
        // recursion; the eliminator returned Ok with it intact.
        let g =
            Grammar::parse_bnf("S ::= A S 'x' | 'b' ; A ::= epsilon | 'a' ;").unwrap();
        assert!(g.has_left_recursion());
        match g.eliminate_left_recursion() {
            Ok(out) => assert!(
                !out.has_left_recursion(),
                "eliminator claimed success with left recursion intact"
            ),
            Err(_) => {}
        }
    }

    #[test]
    fn proof16_bloom_round_trip_large() {
        use crate::leap22_models::BloomFilter;
        // with_params accepted m whose serialization
        // from_bytes then refused as over its byte cap.
        let mut filter = BloomFilter::with_params(16_777_216, 1, 0).unwrap();
        filter.insert_str("hello");
        let bytes = filter.to_bytes();
        let back = BloomFilter::from_bytes(&bytes).unwrap();
        assert!(back.contains_str("hello"));
    }

    #[test]
    fn proof16_range_decode_trailing_garbage() {
        use crate::leap23::{range_decode, range_encode};
        let mut encoded = range_encode(b"hello").unwrap();
        assert_eq!(range_decode(&encoded).unwrap(), b"hello");
        encoded.extend_from_slice(b"GARBAGEGARBAGE");
        assert!(range_decode(&encoded).is_err());
    }

    #[test]
    fn proof16_hmm_impossible_observations_error() {
        use crate::leap22_models::Hmm;
        // Observation 1 is impossible in the only state:
        // viterbi returned an arbitrary path at -inf and
        // posterior rows summing to 0, both silently.
        let hmm = Hmm::new(vec![1.0], vec![vec![1.0]], vec![vec![1.0, 0.0]]).unwrap();
        assert!(hmm.viterbi(&[1]).is_err());
        assert!(hmm.posterior(&[1]).is_err());
        assert!(hmm.viterbi(&[0]).is_ok());
        // Baum-Welch work is iters x obs x states^2 with
        // independent caps; the product must be budgeted.
        let big = Hmm::random(64, 256, 7).unwrap();
        let seqs: Vec<Vec<usize>> = (0..10).map(|_| vec![0usize; 200]).collect();
        let mut big = big;
        assert!(big.baum_welch(&seqs, 10, 1e-6).is_err());
    }

    #[test]
    fn proof16_rrule_hostile_inputs() {
        use crate::leap18::{
            expand_rrule, parse_rrule, CivilDate, CivilDateTime, CivilTime,
        };
        let start = CivilDateTime {
            date: CivilDate {
                year: 2026,
                month: 12,
                day: 19,
            },
            time: CivilTime {
                hour: 9,
                minute: 0,
                second: 0,
                nanos: 0,
            },
            offset_minutes: None,
        };
        // Multibyte BYDAY item panicked on split_at.
        assert!(parse_rrule("FREQ=DAILY;BYDAY=éx").is_err());
        // Ordinal BYDAY is meaningless for WEEKLY and was
        // silently dropped (every Tuesday, not the 2nd).
        let weekly = parse_rrule("FREQ=WEEKLY;BYDAY=2TU;COUNT=4");
        assert!(weekly.is_err() || expand_rrule(start, &weekly.unwrap(), 10).is_err());
        // Yearly ordinal past a month's occurrences walked
        // past year 9999 and panicked in CivilDate::new.
        let yearly = parse_rrule("FREQ=YEARLY;BYDAY=20MO;COUNT=3");
        assert!(yearly.is_err() || expand_rrule(start, &yearly.unwrap(), 10).is_err());
        // COUNT that can never be reached returned a silent
        // subset (just DTSTART) after 20k periods.
        let impossible =
            parse_rrule("FREQ=MONTHLY;BYMONTH=2;BYMONTHDAY=30;COUNT=5").unwrap();
        assert!(expand_rrule(start, &impossible, 10).is_err());
    }

    #[test]
    fn proof16_yaml_multidoc_alias_budget_aggregate() {
        use crate::leap18::parse_yaml_documents;
        // Per-document alias budgets reset: 64 documents each
        // expanding ~800 KB of aliases passed a 1 MiB cap
        // that a single document would fail.
        let mut input = String::new();
        for _ in 0..64 {
            input.push_str("---\nk: &a ");
            input.push_str(&"x".repeat(2_000));
            input.push_str("\nlist: [");
            input.push_str(&vec!["*a"; 400].join(","));
            input.push_str("]\n");
        }
        assert!(parse_yaml_documents(&input).is_err());
    }

    #[test]
    fn proof16_textobject_around_word_includes_whitespace() {
        use crate::textobjects::{text_object, Scope, TextObjectKind};
        // aw/aW were identical to iw/iW: scope was dropped.
        assert_eq!(
            text_object("foo bar baz", 1, TextObjectKind::Word, Scope::Around),
            Some((0, 4))
        );
        assert_eq!(
            text_object("foo bar", 5, TextObjectKind::Word, Scope::Around),
            Some((3, 7))
        );
        assert_eq!(
            text_object("foo, bar baz", 1, TextObjectKind::BigWord, Scope::Around),
            Some((0, 5))
        );
        assert_eq!(
            text_object("foo bar baz", 1, TextObjectKind::Word, Scope::Inner),
            Some((0, 3))
        );
    }

    #[test]
    fn proof16_regex_replace_all_tail_cap() {
        use crate::regex_nfa::Regex;
        // Match at the start, 3.9 MB tail: the tail append
        // was unchecked, returning 7.8 MB past the 4 MB cap
        // instead of refusing whole (proof11 semantics).
        let text = format!("a{}", "b".repeat(3_900_000));
        let replacement = "x".repeat(3_900_000);
        let out = Regex::new("a").unwrap().replace_all(&text, &replacement);
        assert_eq!(out, text, "over-cap replace must refuse whole");
    }

    #[test]
    fn proof16_locale_env_precedence() {
        use crate::strings::resolve_language;
        let env = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |var: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| k == var)
                    .map(|(_, v)| v.clone())
            }
        };
        // A set LC_ALL governs: C means English even when
        // LANG says French (fall-through inverted POSIX).
        assert_eq!(
            resolve_language(None, env(&[("LC_ALL", "C"), ("LANG", "fr_FR.UTF-8")]))
                .unwrap(),
            "en"
        );
        // LC_MESSAGES is the category for UI strings and
        // outranks LANG.
        assert_eq!(
            resolve_language(
                None,
                env(&[("LC_MESSAGES", "fr_FR.UTF-8"), ("LANG", "de_DE.UTF-8")])
            )
            .unwrap(),
            "fr"
        );
        assert_eq!(
            resolve_language(None, env(&[("LANG", "fr_FR.UTF-8")])).unwrap(),
            "fr"
        );
    }

    #[test]
    fn proof16_transpose_grapheme_caret_inside_cluster() {
        use crate::Document;
        use std::path::PathBuf;
        // Caret between base and combining mark split the
        // cluster despite the "never split" contract.
        let mut doc = Document::from_path(PathBuf::from("x.txt"), "e\u{301}x".into());
        doc.cursor = 1;
        doc.anchor = 1;
        assert!(doc.transpose_chars());
        assert_eq!(doc.text, "xe\u{301}");
    }

    #[test]
    fn proof16_syntax_tree_node_cap_counts_punctuation() {
        use crate::syntax_tree::{parse, MAX_NODES};
        // Group punctuation leaves were never bumped, so the
        // tree held ~3x MAX_NODES nodes.
        let tree = parse(&"()".repeat(300_000)).unwrap();
        assert!(
            tree.stats().nodes <= MAX_NODES,
            "tree held {} nodes over cap {MAX_NODES}",
            tree.stats().nodes
        );
        assert!(tree.is_lossless(&"()".repeat(300_000)));
    }

    #[test]
    fn proof16_tsquery_anchors_named_children() {
        use crate::syntax_tree::parse;
        use crate::tsquery::{parse_query, run_query};
        let count = |query: &str, text: &str| {
            let tree = parse(text).unwrap();
            run_query(&parse_query(query).unwrap(), &tree, text)
                .0
                .len()
        };
        // Trailing anchor: `}` punctuation is not a named
        // child, so the identifier is still last.
        assert_eq!(count("(block (identifier) .)", "{ foo }"), 1);
        // Subsequent anchor: comma between named children
        // does not break adjacency.
        assert_eq!(
            count("(paren_group (identifier) . (number))", "(foo, 42)"),
            1
        );
        // `?` is a subsequence quantifier like `*`/`+`: it
        // may skip trivia/punctuation to bind.
        assert_eq!(
            count("(block (identifier)? (identifier) .)", "{ a b }"),
            1
        );
    }

    #[test]
    fn proof16_structured_kind_aliases_honest() {
        use crate::structured::StructuredKind;
        // jsonc/html were aliased to strict JSON/XML
        // checkers that reject valid JSONC/HTML.
        assert_eq!(StructuredKind::from_name("jsonc"), None);
        assert_eq!(StructuredKind::from_name("html"), None);
        assert_eq!(
            StructuredKind::from_name("svg"),
            Some(StructuredKind::Xml)
        );
        assert_eq!(
            StructuredKind::from_name("json"),
            Some(StructuredKind::Json)
        );
    }
}
