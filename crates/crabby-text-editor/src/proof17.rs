//! Proof round 17 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof16 tree).

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    #[test]
    fn proof17_percent_encode_does_not_silently_truncate() {
        use crate::leap15::{percent_encode, PercentSet, MAX_CODEC_BYTES};
        // Seeded expectation was a full round-trip; the fix
        // result-ifies the encoder, so over-cap input refuses.
        let big = "a".repeat(MAX_CODEC_BYTES + 1);
        assert!(percent_encode(&big, PercentSet::Unreserved).is_err());
        let split = format!("{}é", "a".repeat(MAX_CODEC_BYTES - 1));
        assert!(percent_encode(&split, PercentSet::Unreserved).is_err());
    }

    #[test]
    fn proof17_base64_encode_does_not_silently_truncate() {
        use crate::leap15::{base64_encode, MAX_CODEC_BYTES};
        let data = vec![7u8; MAX_CODEC_BYTES + 3];
        assert!(base64_encode(&data, false, true).is_err());
    }

    #[test]
    fn proof17_hex_encode_does_not_silently_truncate() {
        use crate::leap15::{hex_encode, MAX_CODEC_BYTES};
        let data = vec![7u8; MAX_CODEC_BYTES + 3];
        assert!(hex_encode(&data, false).is_err());
    }

    #[test]
    fn proof17_mustache_partial_clone_charged() {
        use crate::leap17::{render_template, JsonValue};
        // One Var node with a 255 KB name: cloning the partial
        // source + compiled nodes per inclusion copied ~510 KB
        // for 1 work unit.
        let partial = format!("{{{{a.{}}}}}", "x".repeat(255_000));
        let tpl = "{{>p}}".repeat(200);
        let r = render_template(&tpl, &JsonValue::Object(vec![]), &[("p".into(), partial)]);
        assert!(r.is_err(), "partial clone work uncharged: {r:?}");
    }

    #[test]
    fn proof17_mustache_lookup_scan_charged() {
        use crate::leap17::{render_template, JsonValue};
        let ctx = JsonValue::Object(
            (0..5_000)
                .map(|i| (format!("k{i:06}"), JsonValue::Null))
                .collect(),
        );
        let tpl = "{{zzzzzzz}}".repeat(1_000);
        let r = render_template(&tpl, &ctx, &[]);
        assert!(r.is_err(), "lookup scan uncharged: {r:?}");
    }

    #[test]
    fn proof17_json_eq_object_matching_linear() {
        use crate::leap17::JsonValue;
        let entries: Vec<(String, JsonValue)> = (0..40_000)
            .map(|i| (format!("k{i:06}"), JsonValue::Null))
            .collect();
        let a = JsonValue::Object(entries.clone());
        let b = JsonValue::Object(entries.iter().rev().cloned().collect());
        let t = Instant::now();
        assert!(a.json_eq(&b));
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[test]
    fn proof17_gitignore_deep_path_bounded() {
        use crate::leap16::parse_gitignore;
        let set = parse_gitignore("**/b\n");
        let path = format!("{}b", "a/".repeat(12_000));
        let t = Instant::now();
        let d = set.explain(&path, false);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(d.ignored);
    }

    #[test]
    fn proof17_gitignore_rule_dp_product_bounded() {
        use crate::leap16::parse_gitignore;
        let set = parse_gitignore(&format!("{}\n", "*a".repeat(50)).repeat(4_096));
        let t = Instant::now();
        let d = set.explain(&"a".repeat(2_000), false);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(d.ignored);
    }

    #[test]
    fn proof17_decision_points_question_flood_linear() {
        use crate::leap16::code_metrics;
        let t = Instant::now();
        // Bare '?' (not '??' pairs, which count as
        // null-coalescing): seeded input corrected, the
        // original never reached the quadratic suffix scan.
        let m = code_metrics(&"? ".repeat(300_000));
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(m.total_cyclomatic, 1);
    }

    #[test]
    fn proof17_json_parse_duplicate_scan_linear() {
        use crate::leap17::{parse_json, JsonValue};
        let text = format!(
            "{{{}}}",
            (0..60_000)
                .map(|i| format!("\"k{i:06}\":0"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let t = Instant::now();
        let v = parse_json(&text).unwrap();
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(v.get("k059999"), Some(&JsonValue::Number("0".into())));
    }

    #[test]
    fn proof17_ini_dotenv_parse_duplicate_scan_linear() {
        use crate::leap17::{parse_dotenv, parse_ini};
        let pad = "a".repeat(20);
        let ini = format!(
            "[s]\n{}",
            (0..30_000)
                .map(|i| format!("k{pad}{i:05}=v\n"))
                .collect::<String>()
        );
        let t = Instant::now();
        let doc = parse_ini(&ini);
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "ini {:?}",
            t.elapsed()
        );
        assert_eq!(doc.sections[0].entries.len(), 30_000);
        let pad = "A".repeat(20);
        let env = (0..30_000)
            .map(|i| format!("K{pad}{i:05}=v\n"))
            .collect::<String>();
        let t = Instant::now();
        let doc = parse_dotenv(&env);
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "env {:?}",
            t.elapsed()
        );
        assert_eq!(doc.entries.len(), 30_000);
    }

    #[test]
    fn proof17_interpolate_ini_lookup_bounded() {
        use crate::leap17::{interpolate_ini, IniDocument, IniEntry, IniSection};
        let mut entries = vec![IniEntry {
            key: "root".into(),
            value: "${target}".repeat(5_000),
            line: 1,
        }];
        entries.extend((0..29_998).map(|i| IniEntry {
            key: format!("k{i:05}"),
            value: String::new(),
            line: 1,
        }));
        entries.push(IniEntry {
            key: "target".into(),
            value: String::new(),
            line: 1,
        });
        let doc = IniDocument {
            sections: vec![IniSection {
                name: "s".into(),
                entries,
            }],
            diagnostics: vec![],
            truncated: false,
        };
        let t = Instant::now();
        let r = interpolate_ini(&doc, "s", "root");
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(r.map_or(true, |s| s.is_empty()));
    }

    #[test]
    fn proof17_spell_distinct_misspellings_bounded() {
        use crate::spell::{check_text, Dictionary};
        let word = |prefix: &str, mut n: usize| {
            let mut w = prefix.to_string();
            for _ in 0..4 {
                w.push((b'a' + (n % 26) as u8) as char);
                n /= 26;
            }
            w
        };
        let words: Vec<String> = (0..50_000).map(|i| word("aaa", i)).collect();
        let dict = Dictionary::from_words(words.iter().map(|w| w.as_str()));
        let text = (0..500)
            .map(|i| word("zzz", i))
            .collect::<Vec<_>>()
            .join(" ");
        let t = Instant::now();
        let r = check_text(&text, &dict);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(r.misspellings.len(), 500);
    }

    #[test]
    fn proof17_repeated_words_truncation_not_silent() {
        use crate::spell::find_repeated_words;
        let report = find_repeated_words(&"the ".repeat(10_000));
        assert_eq!(report.repeats.len(), crate::spell::MAX_MISSPELLINGS);
        assert!(report.truncated);
    }

    #[test]
    fn proof17_spell_contains_huge_word_bounded() {
        use crate::spell::Dictionary;
        let d = Dictionary::builtin();
        let huge = "z".repeat(10_000_000);
        let t = Instant::now();
        for _ in 0..100 {
            assert!(!d.contains(&huge));
        }
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[test]
    fn proof17_undo_prune_does_not_overshoot_budget() {
        use crate::undo_tree::UndoTree;
        let mut t = UndoTree::new("hello", 0).unwrap();
        // Old side branch: a chain of 5 nodes off the root.
        for i in 0..5 {
            t.commit(5 + i, "", "x", "old", i as i64).unwrap();
        }
        t.goto(0).unwrap();
        // Younger side branch: 1 node.
        t.commit(5, "", "y", "young", 10).unwrap();
        t.goto(0).unwrap();
        // Main branch: 1 node. Total 8; budget 7 needs one
        // node removed — the 1-node branch, not the 5-node one.
        t.commit(5, "", " main", "main", 11).unwrap();
        assert_eq!(t.node_count(), 8);
        t.prune(7).unwrap();
        assert_eq!(t.node_count(), 7, "prune overshot the budget");
        assert_eq!(t.text(), "hello main");
    }

    #[test]
    fn proof17_workspace_cost_counts_recovery_bytes() {
        use crate::workspace::{
            estimate_restore_cost, DesiredTab, DiskFact, RestoreAction, RestorePlan,
        };
        let mut conflict = DesiredTab::untitled(Some(7_000));
        conflict.path = "a.txt".into();
        let desired = vec![DesiredTab::untitled(Some(5_000)), conflict];
        let facts = vec![DiskFact {
            path: "a.txt".into(),
            exists: true,
            size: 100,
            mtime: 0,
            is_directory: false,
            readable: true,
        }];
        let plan = RestorePlan {
            actions: vec![
                RestoreAction::OpenUntitled { tab: 0 },
                RestoreAction::ConflictChangedOnDisk { tab: 1 },
            ],
            warnings: vec![],
            truncated: false,
        };
        let cost = estimate_restore_cost(&plan, &desired, &facts);
        assert_eq!(cost.recovery_bytes, 12_000, "{cost:?}");
        assert!(cost.eager_bytes >= 12_100, "{cost:?}");
    }

    #[test]
    fn proof17_schema_additional_properties_scan_charged() {
        use crate::leap17::JsonValue;
        use crate::leap23_schema::validate;
        let props: Vec<(String, JsonValue)> = (0..5_000)
            .map(|i| (format!("k{i:05}"), JsonValue::Object(vec![])))
            .collect();
        let schema = JsonValue::Object(vec![
            ("properties".into(), JsonValue::Object(props)),
            ("additionalProperties".into(), JsonValue::Bool(false)),
        ]);
        let instance = JsonValue::Object(
            (0..5_000)
                .map(|i| (format!("k{i:05}"), JsonValue::Null))
                .collect(),
        );
        let r = validate(&schema, &instance);
        assert!(r.is_err(), "additionalProperties scan uncharged: {r:?}");
    }

    #[test]
    fn proof17_schema_pattern_compile_charged() {
        use crate::leap17::JsonValue;
        use crate::leap23_schema::validate;
        let schema = JsonValue::Object(vec![(
            "items".into(),
            JsonValue::Object(vec![("pattern".into(), JsonValue::String("^a+$".into()))]),
        )]);
        let instance = JsonValue::Array(
            (0..20_000)
                .map(|_| JsonValue::String("aaa".into()))
                .collect(),
        );
        let r = validate(&schema, &instance);
        assert!(r.is_err(), "pattern recompilation uncharged: {r:?}");
    }

    #[test]
    fn proof17_pbkdf2_long_password_not_rehashed_per_iteration() {
        use crate::leap19::pbkdf2_hmac_sha256;
        let password = vec![b'p'; 256 * 1024];
        let t = Instant::now();
        let out = pbkdf2_hmac_sha256(&password, b"salt", 2_000, 32).unwrap();
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(out.len(), 32);
    }

    #[test]
    fn proof17_kmeans_identical_docs_converge() {
        use crate::leap21::{cluster_documents, ClusterOptions};
        let docs = vec!["same words here"; 4];
        let report = cluster_documents(
            &docs,
            &ClusterOptions {
                k: 2,
                ..ClusterOptions::default()
            },
        )
        .unwrap();
        assert!(
            report.converged,
            "identical docs never converge: {report:?}"
        );
    }

    #[test]
    fn proof17_der_forged_tag_and_oid_caps() {
        use crate::leap20::{der_encode, DerContent, DerNode};
        // Universal tag 0 is EOC, never a value.
        assert!(der_encode(&DerNode::universal(0, DerContent::Primitive(vec![]))).is_err());
        // OID arc count is unbounded pre-fix.
        assert!(DerNode::oid(&vec![2u64; 100_000]).is_err());
    }

    #[test]
    fn proof17_bigint_divmod_large_bounded() {
        use crate::leap20::BigInt;
        // (10^4000 - 1) / (10^2000 - 1) = 10^2000 + 1 exactly.
        // Seeded size corrected: 6000 digits exceeds the
        // 16384-bit BigInt cap before divmod runs.
        let a = BigInt::parse(&"9".repeat(4_000)).unwrap();
        let b = BigInt::parse(&"9".repeat(2_000)).unwrap();
        let t = Instant::now();
        let (q, r) = a.divmod(&b).unwrap();
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(q.to_string(), format!("1{}1", "0".repeat(1_999)));
        assert_eq!(r.to_string(), "0");
    }

    #[test]
    fn proof17_search_forged_query_caps() {
        use crate::leap21::{
            IndexDocument, QueryClause, QueryField, SearchIndex, SearchOptions, SearchQuery,
        };
        let index = SearchIndex::build(&[IndexDocument::new("d", "rust", "rust editor")]).unwrap();
        // Forged phrase far past MAX_PHRASE_TERMS.
        let forged = SearchQuery {
            clauses: vec![QueryClause::Phrase {
                terms: vec!["rust".to_string(); 10_000],
                field: QueryField::Any,
                excluded: false,
            }],
        };
        assert!(index.search(&forged, &SearchOptions::default()).is_err());
        // All-excluded query: parse_search_query refuses it, a
        // forged one must not silently return no hits.
        let excluded = SearchQuery {
            clauses: vec![QueryClause::Term {
                term: "rust".into(),
                field: QueryField::Any,
                required: false,
                excluded: true,
            }],
        };
        assert!(index.search(&excluded, &SearchOptions::default()).is_err());
    }

    #[test]
    fn proof17_markdown_list_blank_lookahead_linear() {
        use crate::leap19::parse_markdown;
        // Blank lines carrying spaces: every blank rescans
        // (and re-trims) all following blanks pre-fix.
        let text = format!(
            "- item\n{}  continuation\n",
            format!("{}\n", " ".repeat(100)).repeat(9_000)
        );
        let t = Instant::now();
        let blocks = parse_markdown(&text).unwrap();
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(!blocks.is_empty());
    }

    #[test]
    fn proof17_rope_concat_merges_boundary_chunks() {
        use crate::rope::Rope;
        let mut r = Rope::new();
        for _ in 0..10_000 {
            r.concat(Rope::from_str("x").unwrap()).unwrap();
        }
        assert_eq!(r.len_bytes(), 10_000);
        assert!(r.chunk_count() <= 16, "chunks={}", r.chunk_count());
    }

    #[test]
    fn proof17_multi_plan_case_allocation_before_cap() {
        use crate::multi_plan::{plan_case, CaseTransform};
        // One 8 MB selection: Snake goes through split_words
        // (several full copies) before finish() rejects the
        // plan for exceeding MAX_PLAN_BYTES.
        let text = "word ".repeat(1_600_000);
        let t = Instant::now();
        let mut plan = plan_case(&text, &[(0, text.len())], CaseTransform::Snake);
        for _ in 0..4 {
            plan = plan_case(&text, &[(0, text.len())], CaseTransform::Snake);
        }
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(!plan.errors.is_empty());
        assert!(plan.edits.is_empty());
    }

    #[test]
    fn proof17_markov_top_next_context_total_once() {
        use crate::leap22_models::MarkovChain;
        // Context "a" is followed by 20k distinct words; vocab
        // is ~20k. top_next rescanned the context counts map
        // for every vocab entry.
        let mut text = String::new();
        for i in 0..20_000 {
            text.push_str(&format!("a w{i} "));
        }
        let mut chain = MarkovChain::new(1, 0.1).unwrap();
        chain.train_text(&text).unwrap();
        let t = Instant::now();
        let top = chain.top_next(&["a"], 5);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(top.len(), 5);
    }
    #[test]
    fn proof17_xpath_descendant_terminal_not_dropped() {
        use crate::leap18::{parse_xml, xpath_lite};
        let root = parse_xml(
            "<catalog><book id=\"1\"><title>A</title></book><book id=\"2\"><title>B</title></book></catalog>",
        )
        .unwrap();
        assert_eq!(xpath_lite(&root, "//@id").unwrap().len(), 2);
        assert_eq!(xpath_lite(&root, "//text()").unwrap().len(), 2);
    }

    #[test]
    fn proof17_schema_length_scan_charged_to_budget() {
        use crate::leap17::JsonValue as V;
        let schema = V::Object(vec![(
            "allOf".into(),
            V::Array(
                (0..300)
                    .map(|_| V::Object(vec![("minLength".into(), V::Number("1".into()))]))
                    .collect(),
            ),
        )]);
        let inst = V::String("é".repeat(500_000));
        assert!(
            crate::leap23_schema::validate(&schema, &inst).is_err(),
            "300 rescans of a 1 MiB string must exhaust the step budget"
        );
    }

    #[test]
    fn proof17_toml_many_keys_not_quadratic() {
        let mut doc = String::new();
        for i in 0..12_000 {
            doc.push_str(&format!("k{i:05}=1\n"));
        }
        let t = Instant::now();
        let _ = crate::leap18::parse_toml(&doc);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }
}
