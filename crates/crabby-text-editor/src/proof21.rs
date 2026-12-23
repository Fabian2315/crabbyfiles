//! Proof round 21 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof20 tree).

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    fn assert_fast(t: Instant, what: &str) {
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "{what} too slow: {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn proof21_normalize_label_long_labels_do_not_collide() {
        use crate::links::{audit_links, normalize_label};
        // Truncating at 256 chars made distinct labels equal,
        // so a reference resolved to the wrong definition.
        let a = format!("{} alpha", "x".repeat(300));
        let b = format!("{} beta", "x".repeat(300));
        assert_ne!(normalize_label(&a), normalize_label(&b));
        let text = format!("[go][{b}]\n\n[{a}]: /wrong\n[{b}]: /right\n");
        let report = audit_links(&text);
        assert_eq!(report.resolve(&b), Some("/right"));
        assert_eq!(report.resolve(&a), Some("/wrong"));
    }

    #[test]
    fn proof21_link_audit_long_fence_not_closed_by_short() {
        use crate::links::audit_links;
        // A ```` fence is not closed by a ``` line inside it;
        // the unsafe link is code, not a diagnostic.
        let text = "````\n```\n[x](javascript:alert(1))\n````\n\n[ok](/fine)\n";
        let report = audit_links(text);
        assert_eq!(report.stats.unsafe_targets, 0, "{:?}", report.diagnostics);
        assert_eq!(report.stats.links, 1);
        // Four-space indented ``` is indented code, not a fence:
        // it must not swallow the following real link.
        let text = "    ```\n[ok](/fine)\n";
        let report = audit_links(text);
        assert_eq!(report.stats.links, 1);
    }

    #[test]
    fn proof21_prose_long_fence_not_closed_by_short() {
        use crate::prose::{apply_style_fixes, reflow_text, StyleOptions, WrapMode};
        let text = "````\n```\nkeep  this   spacing , exactly\n````\n";
        assert_eq!(reflow_text(text, 20, WrapMode::Greedy), text);
        assert_eq!(
            apply_style_fixes(text, &StyleOptions::default()).0,
            text,
            "style fixes rewrote fenced code"
        );
    }

    #[test]
    fn proof21_rewrap_tilde_and_long_fences_pass_through() {
        use crate::analysis::rewrap_text;
        // analysis::rewrap_text only knew ``` and toggled on
        // any run, so tilde/long fences were rewrapped as prose.
        for text in [
            "~~~\nkeep  this   spacing exactly as written here\n~~~\n",
            "````\n```\nkeep  this   spacing exactly as written here\n````\n",
        ] {
            assert_eq!(rewrap_text(text, 20), text);
        }
    }

    #[test]
    fn proof21_quickfix_render_cannot_forge_items() {
        use crate::quickfix::{parse_output, QuickfixItem, Severity};
        // Newlines in a forged path/message rendered extra
        // lines that parse_output read back as new items.
        let item = QuickfixItem::new(
            "src/a.rs",
            0,
            0,
            Severity::Error,
            "boom\nsrc/evil.rs:9:9: error: forged",
        );
        let rendered = item.render();
        assert_eq!(rendered.lines().count(), 1, "{rendered:?}");
        let parsed = parse_output(&rendered);
        assert_eq!(parsed.items.len(), 1, "{:?}", parsed.items);
        assert_eq!(parsed.items[0].path, "src/a.rs");
    }

    #[test]
    fn proof21_heading_slug_uses_full_title() {
        use crate::heading_ops::parse_headings;
        // Slug came from the 512-char capped title, so two
        // long headings differing only past the cap got
        // anchors that match neither GitHub anchor.
        let a = format!("# {} alpha\n", "x".repeat(600));
        let b = format!("# {} beta\n", "x".repeat(600));
        let headings = parse_headings(&format!("{a}{b}"));
        assert_eq!(headings.len(), 2);
        assert!(headings[0].slug.ends_with("-alpha"), "{}", headings[0].slug);
        assert!(headings[1].slug.ends_with("-beta"), "{}", headings[1].slug);
    }

    #[test]
    fn proof21_setext_single_dash_and_list_guard() {
        use crate::heading_ops::parse_headings;
        // A single `-` underline is a setext H2 (the outline
        // module already treats it so).
        let headings = parse_headings("Title\n-\n");
        assert_eq!(headings.len(), 1, "{headings:?}");
        assert_eq!(headings[0].level, 2);
        // A list item is not a setext title.
        let headings = parse_headings("- item\n---\n");
        assert!(headings.is_empty(), "{headings:?}");
        // Indented code is not a setext title either.
        let headings = parse_headings("    code\n---\n");
        assert!(headings.is_empty(), "{headings:?}");
    }

    #[test]
    fn proof21_yaml_error_after_warning_cap_not_valid() {
        use crate::structured::audit_yaml;
        // Diagnostics past the 200 cap were dropped and
        // `valid` computed from retained ones only, so an
        // error after 200 warnings reported valid.
        let text = format!("{}b: *missing\n", "a: 1\n".repeat(201));
        let report = audit_yaml(&text);
        assert!(report.truncated);
        assert!(!report.valid, "error crowded out by warnings");
    }

    #[test]
    fn proof21_duplicate_key_paths_bounded_bytes() {
        use crate::structured::validate_json;
        // Each duplicate path copied the 200k outer key, so
        // 200 diagnostics amplified ~200k input to ~40MB.
        let key = "k".repeat(200_000);
        let inner = vec!["\"d\":1"; 201].join(",");
        let text = format!("{{\"{key}\":{{{inner}}}}}");
        let report = validate_json(&text);
        let total: usize = report.diagnostics.iter().map(|d| d.message.len()).sum();
        assert!(
            total < 1_000_000,
            "diagnostic bytes amplified: {total}"
        );
        assert_eq!(report.stats.duplicate_keys, 200);
    }

    #[test]
    fn proof21_leap17_deep_json_drop_clone_eq() {
        use crate::leap17::{validate_json_value, JsonValue};
        // Derived Clone/PartialEq/Debug/drop recursed on a
        // forged deep value (an older test mem::forget it).
        let mut deep = JsonValue::Null;
        for _ in 0..50_000 {
            deep = JsonValue::Array(vec![deep]);
        }
        assert!(validate_json_value(&deep).is_err());
        let cloned = deep.clone();
        assert!(cloned == deep);
        assert!(format!("{deep:?}").len() < 10_000);
        drop(cloned);
        drop(deep);
    }

    #[test]
    fn proof21_gitignore_class_budget_charged() {
        use crate::leap16::parse_gitignore;
        // A class token counted once in the work budget but
        // every DP cell scanned all its ranges.
        let set = parse_gitignore(&format!("*[{}]", "b".repeat(1_000)));
        let t = Instant::now();
        let decision = set.explain(&"a".repeat(900_000), false);
        assert_fast(t, "gitignore class flood");
        assert!(decision.truncated, "budget must fail closed");
    }

    #[test]
    fn proof21_table_transposed_shape_checked() {
        use crate::table::Table;
        // No shape check: a forged ragged table materialised
        // rows x cols cells (quadratic amplification).
        let mut rows = vec![vec![String::new(); 3_000]];
        rows.extend((0..2_999).map(|_| Vec::new()));
        let table = Table {
            rows,
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        let t = Instant::now();
        let out = table.transposed();
        assert_fast(t, "transposed forged shape");
        assert!(out.truncated, "over-cap transpose must say so");
        assert!(out.rows.is_empty());
    }

    #[test]
    fn proof21_interpolate_missing_forged_shape_no_panic() {
        use crate::table::Table;
        use crate::table_ops::interpolate_missing;
        // Over-cap ragged table: rectangular returns it
        // unpadded, then r[col] panicked on short rows.
        let table = Table {
            rows: vec![vec!["1".to_string(); 300], Vec::new()],
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        assert!(interpolate_missing(&table, 299, false).is_err());
    }

    #[test]
    fn proof21_filter_rows_value_prepared_once() {
        use crate::table::Table;
        use crate::table_ops::{filter_rows, Filter, FilterOp};
        // The filter value was lowercased (and re-parsed)
        // for every row: 10k rows x 200k value.
        let table = Table {
            rows: (0..2_000).map(|_| vec!["x".to_string()]).collect(),
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        let filters = [Filter {
            col: 0,
            op: FilterOp::Contains,
            value: "A".repeat(200_000),
        }];
        let t = Instant::now();
        let out = filter_rows(&table, false, &filters).unwrap();
        assert_fast(t, "filter_rows value flood");
        assert!(out.rows.is_empty());
    }

    #[test]
    fn proof21_join_output_bytes_bounded() {
        use crate::table::Table;
        use crate::table_ops::{join, JoinKind};
        // Output bounded by rows/cols but not bytes: each
        // duplicate-key match cloned the huge left cell.
        let left = Table {
            rows: vec![
                vec!["k".into(), "v".into()],
                vec!["k".into(), "x".repeat(50_000)],
            ],
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        let mut right_rows = vec![vec!["k".into(), "w".into()]];
        right_rows.extend((0..1_000).map(|_| vec!["k".into(), "y".into()]));
        let right = Table {
            rows: right_rows,
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        assert!(join(&left, &right, 0, 0, JoinKind::Inner).is_err());
    }

    #[test]
    fn proof21_formula_if_trailing_tokens_refused() {
        use crate::table::Table;
        use crate::table_ops::eval_formula;
        // IF jumped past the branch without checking the
        // expression consumed it exactly.
        let table = Table {
            rows: Vec::new(),
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        assert!(eval_formula(&table, "IF(1>0, 1 2, 3)", 0, 0).is_err());
        assert!(eval_formula(&table, "IF(1<0, 1, 3 4)", 0, 0).is_err());
        assert_eq!(eval_formula(&table, "IF(1>0, 1, 3)", 0, 0), Ok(1.0));
    }

    #[test]
    fn proof21_ini_diagnostics_capped_and_redacted() {
        use crate::leap17::parse_ini;
        // Diagnostics were unbounded and echoed raw key
        // names verbatim.
        let secret = format!("{}{}", "hunter", "2x9q");
        let mut text = String::from("[s]\n");
        for _ in 0..5_000 {
            text.push_str(&format!("{secret}=1\n{secret}=2\n"));
        }
        let doc = parse_ini(&text);
        assert!(
            doc.diagnostics.len() <= 201,
            "diagnostics unbounded: {}",
            doc.diagnostics.len()
        );
        assert!(doc.truncated);
        assert!(
            doc.diagnostics.iter().all(|d| !d.contains("hunter")),
            "key name echoed into diagnostics"
        );
    }

    #[test]
    fn proof21_serialize_toml_scalar_header_not_rebuilt() {
        use crate::leap17::JsonValue;
        use crate::leap18::serialize_toml;
        // The full header path was rebuilt (cloning every
        // segment) for every scalar member, which then
        // discarded it: depth x key x scalars copying.
        let mut value = JsonValue::Object(
            (0..12_000)
                .map(|i| (format!("k{i}"), JsonValue::Number("1".into())))
                .collect(),
        );
        for _ in 0..32 {
            value = JsonValue::Object(vec![("k".repeat(1_000), value)]);
        }
        let t = Instant::now();
        let out = serialize_toml(&value);
        assert_fast(t, "serialize_toml header rebuild");
        assert!(out.is_ok() || out.is_err());
    }

    #[test]
    fn proof21_apply_patch_revalidation_charged() {
        use crate::leap17::{apply_json_patch, JsonValue};
        // Full re-validation after every op rehashed the
        // 500k key per op, uncharged against the work budget.
        let doc = JsonValue::Object(vec![
            ("x".into(), JsonValue::Number("1".into())),
            ("k".repeat(500_000), JsonValue::Number("2".into())),
        ]);
        let op = JsonValue::Object(vec![
            ("op".into(), JsonValue::String("replace".into())),
            ("path".into(), JsonValue::String("/x".into())),
            ("value".into(), JsonValue::Number("3".into())),
        ]);
        let patch = JsonValue::Array(vec![op; 512]);
        let t = Instant::now();
        let out = apply_json_patch(&doc, &patch);
        assert_fast(t, "apply_patch revalidation");
        assert!(out.is_err(), "work budget must fail closed");
    }

    #[test]
    fn proof21_merge_patch_level_clones_charged() {
        use crate::leap17::{merge_patch, JsonValue};
        // Every level cloned all existing members (including
        // the whole nested subtree); scalar bytes were
        // charged only once for the whole merge.
        let mut target = JsonValue::Object(vec![(
            "leaf".into(),
            JsonValue::Number("1".into()),
        )]);
        let mut patch = JsonValue::Object(vec![(
            "leaf".into(),
            JsonValue::Number("2".into()),
        )]);
        for _ in 0..80 {
            target = JsonValue::Object(vec![
                ("s".into(), JsonValue::String("x".repeat(90_000))),
                ("a".into(), target),
            ]);
            patch = JsonValue::Object(vec![("a".into(), patch)]);
        }
        let t = Instant::now();
        let out = merge_patch(&target, &patch);
        assert_fast(t, "merge_patch level clones");
        assert!(out.is_err(), "work budget must fail closed");
    }

    #[test]
    fn proof21_diff_patch_no_subtree_eq_per_level() {
        use crate::leap17::{diff_json_patch, JsonValue};
        // json_eq over the whole subtree ran at every level
        // before descending, rehashing every nested key at
        // every ancestor: depth^2 key hashing.
        let build = |leaf: &str| {
            let mut v = JsonValue::Object(vec![(
                "leaf".into(),
                JsonValue::Number(leaf.into()),
            )]);
            for _ in 0..50 {
                v = JsonValue::Object(vec![
                    ("k".repeat(300_000), JsonValue::Number("1".into())),
                    ("a".into(), v),
                ]);
            }
            v
        };
        let t = Instant::now();
        let out = diff_json_patch(&build("1"), &build("2")).unwrap();
        assert_fast(t, "diff_json_patch subtree eq");
        match out {
            JsonValue::Array(ops) => assert_eq!(ops.len(), 1),
            other => panic!("expected patch array, got {other:?}"),
        }
    }

    #[test]
    fn proof21_format_number_huge_finite_compact() {
        use crate::table_ops::format_number;
        // 1e308 rendered as a 309-digit decimal cell.
        let s = format_number(1e308);
        assert!(s.len() < 40, "huge value rendered long: {} chars", s.len());
        let back: f64 = s.parse().unwrap();
        assert!((back / 1e308 - 1.0).abs() < 1e-9);
    }

    #[test]
    fn proof21_interpolate_extreme_anchors() {
        use crate::table::Table;
        use crate::table_ops::interpolate_missing;
        // (b - a) overflowed to infinity, the gap was
        // written empty, yet counted as filled.
        let table = Table {
            rows: vec![
                vec!["-1e308".into()],
                vec![String::new()],
                vec!["1e308".into()],
            ],
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        let (out, filled) = interpolate_missing(&table, 0, false).unwrap();
        assert_eq!(filled, 1);
        let mid: f64 = out.rows[1][0].parse().unwrap();
        assert_eq!(mid, 0.0);
    }

    #[test]
    fn proof21_dotenv_diagnostics_capped_and_redacted() {
        use crate::leap17::parse_dotenv;
        // Same unbounded, name-echoing diagnostics as INI.
        let secret = format!("9{}{}", "hunter", "2x9q");
        let text = format!("{secret}=1\n").repeat(5_000);
        let doc = parse_dotenv(&text);
        assert!(
            doc.diagnostics.len() <= 201,
            "diagnostics unbounded: {}",
            doc.diagnostics.len()
        );
        assert!(doc.truncated);
        assert!(
            doc.diagnostics.iter().all(|d| !d.contains("hunter")),
            "name echoed into diagnostics"
        );
    }

    #[test]
    fn proof21_idna_encode_domain_early_cap() {
        use crate::leap15::idna_encode_domain;
        // Every label was encoded and joined before the
        // 253-byte check (decode already checked up front).
        let domain = "a.".repeat(5_000_000);
        let t = Instant::now();
        assert!(idna_encode_domain(&domain).is_err());
        assert_fast(t, "idna_encode_domain label flood");
    }

    #[test]
    fn proof21_quickfix_filtered_preserves_dropped() {
        use crate::quickfix::{QuickfixItem, QuickfixList, Severity, MAX_ITEMS};
        // Filtering built a fresh list and silently reset
        // the dropped count, presenting a truncated list
        // as complete.
        let mut list = QuickfixList::new("t");
        for i in 0..MAX_ITEMS + 5 {
            list.push(QuickfixItem::new(
                "a.rs",
                i,
                0,
                Severity::Error,
                "boom",
            ));
        }
        assert_eq!(list.dropped, 5);
        assert_eq!(list.filtered_severity(Severity::Error).dropped, 5);
        assert_eq!(list.filtered_path("a.rs").dropped, 5);
    }
}
