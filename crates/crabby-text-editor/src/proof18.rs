//! Proof round 18 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof17 tree).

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
    fn proof18_code_metrics_hash_flood_linear() {
        use crate::leap16::code_metrics;
        // Every `#` rescanned the 100k leading spaces via
        // `code.trim().is_empty()`.
        let text = format!("{}{}", " ".repeat(20_000), "#[".repeat(20_000));
        let t = Instant::now();
        let m = code_metrics(&text);
        assert_fast(t, "code_metrics");
        assert_eq!(m.lines, 1);
    }

    #[test]
    fn proof18_toml_long_header_assignments_linear() {
        use crate::leap18::parse_toml;
        // 32 segments x 512 chars; each assignment re-joined
        // and re-hashed every cumulative path prefix.
        let header = (0..32)
            .map(|i| format!("{}{}", "a".repeat(511), (b'a' + i as u8) as char))
            .collect::<Vec<_>>()
            .join(".");
        let mut text = format!("[{header}]\n");
        for i in 0..8_000 {
            text.push_str(&format!("k{i}=1\n"));
        }
        let t = Instant::now();
        assert!(parse_toml(&text).is_ok());
        assert_fast(t, "parse_toml long header");
    }

    #[test]
    fn proof18_yaml_wide_map_linear() {
        use crate::leap18::parse_yaml;
        // Duplicate-key check was a linear scan per key with a
        // long common prefix (TOML got an index in proof17).
        let mut text = String::new();
        for i in 0..25_000 {
            text.push_str(&format!("k{}{i:05}: 1\n", "a".repeat(20)));
        }
        let t = Instant::now();
        let v = parse_yaml(&text).expect("yaml parses");
        assert_fast(t, "parse_yaml wide map");
        match v {
            crate::leap17::JsonValue::Object(m) => assert_eq!(m.len(), 25_000),
            other => panic!("expected object, got {other:?}"),
        }
    }

    #[test]
    fn proof18_diff_json_patch_wide_linear() {
        use crate::leap17::{diff_json_patch, JsonValue};
        let members: Vec<(String, JsonValue)> = (0..20_000)
            .map(|i| (format!("k{i:06}"), JsonValue::Number("1".into())))
            .collect();
        let mut after = members.clone();
        after[19_999].1 = JsonValue::Number("2".into());
        let t = Instant::now();
        let patch =
            diff_json_patch(&JsonValue::Object(members), &JsonValue::Object(after)).expect("diff");
        assert_fast(t, "diff_json_patch");
        match patch {
            JsonValue::Array(ops) => assert_eq!(ops.len(), 1),
            other => panic!("expected ops, got {other:?}"),
        }
    }

    #[test]
    fn proof18_merge_patch_wide_linear() {
        use crate::leap17::{merge_patch, JsonValue};
        let target = JsonValue::Object(
            (0..20_000)
                .map(|i| (format!("k{i:06}"), JsonValue::Number("1".into())))
                .collect(),
        );
        let patch = JsonValue::Object(
            (0..20_000)
                .map(|i| (format!("k{i:06}"), JsonValue::Null))
                .collect(),
        );
        let t = Instant::now();
        let merged = merge_patch(&target, &patch).expect("merge");
        assert_fast(t, "merge_patch");
        match merged {
            JsonValue::Object(m) => assert!(m.is_empty()),
            other => panic!("expected object, got {other:?}"),
        }
    }

    #[test]
    fn proof18_xpath_descendant_steps_bounded() {
        use crate::leap18::{xpath_lite, XmlElement, XmlNode};
        // Spine of 60 `a`s, each with 300 leaf `a`s; repeated
        // `//a` re-expanded descendants-or-self per current
        // element with no parent dedup.
        fn elem(children: Vec<XmlNode>) -> XmlElement {
            XmlElement {
                name: "a".into(),
                attributes: Vec::new(),
                children,
            }
        }
        let mut cur = elem(Vec::new());
        for _ in 0..90 {
            let mut children: Vec<XmlNode> = (0..500)
                .map(|_| XmlNode::Element(elem(Vec::new())))
                .collect();
            children.push(XmlNode::Element(cur));
            cur = elem(children);
        }
        let path = "//a".repeat(12);
        let t = Instant::now();
        let hits = xpath_lite(&cur, &path).expect("xpath");
        assert_fast(t, "xpath_lite descendant steps");
        assert!(!hits.is_empty());
    }

    #[test]
    fn proof18_glob_filter_aggregate_budget() {
        use crate::leap17::{glob_filter, GlobOptions};
        // Each path is under the per-match work cap; the
        // budget reset per path, so the filter as a whole was
        // unbounded.
        let paths: Vec<String> = (0..500).map(|_| "a".repeat(30)).collect();
        let t = Instant::now();
        let r = glob_filter("*a*a*a*a*b", &paths, GlobOptions::default());
        assert_fast(t, "glob_filter aggregate");
        assert!(r.is_err(), "aggregate glob work uncharged: {r:?}");
    }

    #[test]
    fn proof18_gitignore_audit_aggregate_truncated() {
        use crate::leap16::parse_gitignore;
        // Per-decision budgets reset per path and audit did
        // not report truncation when they were exhausted.
        let rules = "*a".repeat(50) + "\n";
        let set = parse_gitignore(&rules.repeat(4_096));
        let path = "a".repeat(2_000);
        let paths: Vec<(&str, bool)> = (0..100).map(|_| (path.as_str(), false)).collect();
        let t = Instant::now();
        let audit = set.audit(&paths);
        assert_fast(t, "gitignore audit aggregate");
        assert!(audit.truncated, "audit budget exhaustion not reported");
    }

    #[test]
    fn proof18_civil_forged_fields_do_not_panic() {
        use crate::leap18::{CivilDate, CivilDateTime, CivilTime};
        let d = CivilDate {
            year: i32::MIN,
            month: u32::MAX,
            day: u32::MAX,
        };
        let _ = format!("{d}");
        let _ = d.days_from_epoch();
        let _ = d.weekday();
        let dt = CivilDateTime {
            date: CivilDate {
                year: 2026,
                month: 1,
                day: 1,
            },
            time: CivilTime {
                hour: 0,
                minute: 0,
                second: 0,
                nanos: 0,
            },
            offset_minutes: Some(i32::MIN),
        };
        let _ = format!("{dt}");
    }

    #[test]
    fn proof18_validate_xml_counts_once() {
        use crate::leap18::{validate_xml, XmlElement, XmlNode};
        fn elem(children: Vec<XmlNode>) -> XmlElement {
            XmlElement {
                name: "a".into(),
                attributes: Vec::new(),
                children,
            }
        }
        // Elements were counted as child and again when popped:
        // this returned Ok(120001), above the node cap.
        let flat = elem(
            (0..60_000)
                .map(|_| XmlNode::Element(elem(Vec::new())))
                .collect(),
        );
        assert_eq!(validate_xml(&flat).expect("flat valid"), 60_001);
        // ...and this 80_001-node tree was refused.
        let nested = elem(
            (0..20_000)
                .map(|_| XmlNode::Element(elem(vec![XmlNode::Element(elem(Vec::new()))])))
                .collect(),
        );
        assert_eq!(validate_xml(&nested).expect("nested valid"), 80_001);
    }

    #[test]
    fn proof18_expand_tabs_output_capped() {
        use crate::leap15::{expand_tabs, AmbiguousWidth};
        // Doc said "output capped"; 300k tabs at width 64
        // produced ~19 MB.
        let text = "\t".repeat(300_000);
        assert!(expand_tabs(&text, 64, AmbiguousWidth::Narrow).len() <= 1_000_000);
    }

    #[test]
    fn proof18_apply_json_patch_clone_charged() {
        use crate::leap17::{apply_json_patch, JsonValue};
        // Empty patch cloned 16 MB of scalar bytes uncharged.
        let doc = JsonValue::Object(
            (0..16)
                .map(|i| (format!("k{i}"), JsonValue::String("x".repeat(1_000_000))))
                .collect(),
        );
        assert!(apply_json_patch(&doc, &JsonValue::Array(Vec::new())).is_err());
    }

    #[test]
    fn proof18_toml_number_lossy_refused() {
        use crate::leap17::JsonValue;
        use crate::leap18::serialize_toml;
        // Emitted verbatim, then parse_toml rejects them:
        // a lossy round-trip reported as success.
        for n in ["1e999", "99999999999999999999"] {
            let v = JsonValue::Object(vec![("x".into(), JsonValue::Number(n.into()))]);
            assert!(serialize_toml(&v).is_err(), "toml number {n} emitted");
        }
    }

    #[test]
    fn proof18_yaml_lossy_refused() {
        use crate::leap17::JsonValue;
        use crate::leap18::{emit_yaml, parse_yaml};
        let v = JsonValue::Object(vec![("x".into(), JsonValue::Number("1e999".into()))]);
        assert!(emit_yaml(&v).is_err(), "yaml 1e999 emitted");
        // A literal `<<` key round-tripped into a merge.
        let v = JsonValue::Object(vec![(
            "<<".into(),
            JsonValue::Object(vec![("a".into(), JsonValue::Number("1".into()))]),
        )]);
        match emit_yaml(&v) {
            Err(_) => {}
            Ok(text) => assert_eq!(parse_yaml(&text).expect("reparse"), v),
        }
    }

    #[test]
    fn proof18_aho_corasick_match_flood_bounded() {
        use crate::leap15::{AcOptions, AhoCorasick};
        // Patterns a, aa, ... over a long run enumerated every
        // match (~71M) just to count them.
        let patterns: Vec<String> = (1..=200).map(|n| "a".repeat(n)).collect();
        let refs: Vec<&str> = patterns.iter().map(|s| s.as_str()).collect();
        let ac = AhoCorasick::build(&refs, AcOptions::default()).expect("build");
        let text = "a".repeat(200_000);
        let t = Instant::now();
        let report = ac.search(&text);
        assert_fast(t, "aho-corasick search");
        // Exact total: sum over patterns of (200_000 - len + 1).
        let expected: usize = (1..=200).map(|n| 200_000 - n + 1).sum();
        assert_eq!(report.total, expected);
        assert_eq!(report.per_pattern[0], 200_000);
        assert_eq!(report.per_pattern[199], 200_000 - 199);
    }

    #[test]
    fn proof18_fuzzy_byte_indices_forged_index_refused() {
        use crate::fuzzy::FuzzyMatch;
        // A real match's candidate is capped at 1024 chars; a
        // forged index past that highlighted a stale candidate
        // instead of refusing whole.
        let m = FuzzyMatch {
            score: 1,
            char_indices: vec![5_000],
        };
        assert!(m.byte_indices(&"a".repeat(10_000)).is_empty());
    }

    #[test]
    fn proof18_fuzzy_rank_aggregate_budget() {
        use crate::fuzzy::fuzzy_rank;
        // 400 candidates x (128x1024 DP) with the only match
        // last: per-candidate caps, no aggregate budget.
        let mut cands: Vec<String> = (0..400).map(|_| "a".repeat(1_024)).collect();
        cands.push(format!("{}b", "a".repeat(127)));
        let query = format!("{}b", "a".repeat(127));
        let t = Instant::now();
        let ranked = fuzzy_rank(&query, &cands, 10);
        assert_fast(t, "fuzzy_rank aggregate");
        assert!(
            ranked.iter().all(|(i, _)| *i != 400),
            "match past aggregate budget still ranked: {ranked:?}"
        );
    }

    #[test]
    fn proof18_breadcrumb_crumb_name_capped() {
        use crate::breadcrumbs::breadcrumb_trail;
        use crate::outline::{OutlineItem, SymbolKind};
        // Forged outline names were cloned whole into crumbs
        // (outline caps names at 256 chars at the source).
        let items = vec![
            OutlineItem {
                name: "x".repeat(100_000),
                kind: SymbolKind::Function,
                line: 0,
                depth: 0,
            },
            OutlineItem {
                name: "y".repeat(100_000),
                kind: SymbolKind::Function,
                line: 1,
                depth: 1,
            },
        ];
        let trail = breadcrumb_trail(&items, 1);
        assert_eq!(trail.len(), 2);
        assert!(trail.iter().all(|c| c.name.chars().count() <= 256));
    }

    #[test]
    fn proof18_autopair_enter_unit_validated() {
        use crate::autopair::plan_enter;
        // A forged indent unit was inserted verbatim.
        assert!(plan_enter("{}", 1, "evil").is_none());
        assert!(plan_enter("{}", 1, "\n\n").is_none());
        assert!(plan_enter("{}", 1, "    ").is_some());
    }

    #[test]
    fn proof18_autopair_apply_plan_forged_caret_refused() {
        use crate::autopair::{apply_plan, PlanKind, TypingPlan};
        // Forged caret/anchor were silently clamped into the
        // new text instead of refusing the stale plan.
        let plan = TypingPlan {
            replace: (0, 0),
            insert: "x".into(),
            caret: 999,
            anchor: 0,
            kind: PlanKind::Plain,
        };
        assert!(apply_plan("abc", &plan).is_none());
        let plan = TypingPlan {
            replace: (0, 0),
            insert: String::new(),
            caret: 1,
            anchor: 1,
            kind: PlanKind::Plain,
        };
        // Mid-char caret in "é" (2 bytes).
        assert!(apply_plan("\u{e9}", &plan).is_none());
    }

    #[test]
    fn proof18_hsl_to_rgb_clamps_and_nan() {
        use crate::colors::{hsl_to_rgb, Rgba};
        // Out-of-range saturation distorted channels instead
        // of clamping to the documented 0..=1 domain.
        assert_eq!(hsl_to_rgb(0.0, 2.0, 0.75), Rgba::rgb(255, 128, 128));
        assert_eq!(hsl_to_rgb(f64::NAN, f64::NAN, f64::NAN), Rgba::rgb(0, 0, 0));
        assert_eq!(
            hsl_to_rgb(0.0, 0.0, f64::INFINITY),
            Rgba::rgb(255, 255, 255)
        );
    }

    #[test]
    fn proof18_annotations_date_year_range() {
        use crate::annotations::Date;
        // Years outside the ISO format made to_string_iso
        // output that Date::parse rejects (lossy round-trip).
        assert!(Date::new(10_000, 1, 1).is_none());
        assert!(Date::new(-1, 1, 1).is_none());
        assert!(Date::new(9_999, 12, 31).is_some());
        assert!(Date::new(0, 1, 1).is_some());
    }

    #[test]
    fn proof18_xml_validate_rejects_invalid_content() {
        use crate::leap18::{validate_xml, XmlElement, XmlNode};
        fn root(children: Vec<XmlNode>) -> XmlElement {
            XmlElement {
                name: "r".into(),
                attributes: Vec::new(),
                children,
            }
        }
        // Forged content that serializes to invalid XML was
        // validated as fine.
        assert!(validate_xml(&root(vec![XmlNode::Text("\u{1}".into())])).is_err());
        assert!(validate_xml(&root(vec![XmlNode::Comment("a--b".into())])).is_err());
        assert!(validate_xml(&root(vec![XmlNode::CData("a]]>b".into())])).is_err());
        assert!(validate_xml(&root(vec![XmlNode::ProcessingInstruction {
            target: "xml".into(),
            data: "x".into(),
        }]))
        .is_err());
        assert!(validate_xml(&root(vec![XmlNode::ProcessingInstruction {
            target: "pi".into(),
            data: "a?>b".into(),
        }]))
        .is_err());
        let mut attr = root(Vec::new());
        attr.attributes.push(("a".into(), "\u{1}".into()));
        assert!(validate_xml(&attr).is_err());
    }

    #[test]
    fn proof18_xml_parse_rejects_literal_control() {
        use crate::leap18::parse_xml;
        // &#1; was rejected but a literal control char parsed.
        assert!(parse_xml("<r>\u{1}</r>").is_err());
        assert!(parse_xml("<r a=\"\u{1}\"/>").is_err());
        assert!(parse_xml("<r><!--\u{1}--></r>").is_err());
    }

    #[test]
    fn proof18_der_oid_arc_cap_on_decode() {
        use crate::leap20::der_decode;
        // The OID constructor caps arcs at 256 (proof17); the
        // decoder accepted arbitrarily many.
        let mut bytes = vec![0x06, 0x82, 0x01, 0x2c, 42];
        bytes.extend(std::iter::repeat_n(1u8, 299));
        assert!(der_decode(&bytes).is_err());
    }

    #[test]
    fn proof18_search_index_aggregate_bytes_refused() {
        use crate::leap21::{IndexDocument, SearchIndex};
        // Per-document byte caps, no corpus aggregate: 64
        // one-token 1 MB bodies were cloned into the index.
        let docs: Vec<IndexDocument> = (0..64)
            .map(|i| IndexDocument::new(format!("d{i}"), "", "a".repeat(1_000_000)))
            .collect();
        assert!(SearchIndex::build(&docs).is_err());
    }

    #[test]
    fn proof18_make_snippet_huge_token_width_capped() {
        use crate::leap21::make_snippet;
        // The whole 100k matched token was returned for a
        // width-20 snippet ("at most about width bytes").
        let body = "x".repeat(100_000);
        let snippet = make_snippet(&body, std::slice::from_ref(&body), 20).expect("snippet");
        assert!(snippet.len() <= 32, "snippet {} bytes", snippet.len());
    }

    #[test]
    fn proof18_guides_whitespace_viewport_streaming() {
        use crate::guides::{whitespace_marks, WhitespaceMode};
        // A 1-line viewport collected every line of the
        // document into a Vec first.
        let text = "x\n".repeat(12_000_000);
        let t = Instant::now();
        let (marks, _) = whitespace_marks(&text, 0, 1, WhitespaceMode::All, None, 4);
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "whitespace_marks viewport: {:?}",
            t.elapsed()
        );
        assert_eq!(marks.len(), 1);
    }

    #[test]
    fn proof18_guides_indent_viewport_streaming() {
        use crate::guides::indent_guides;
        let text = "x\n".repeat(12_000_000);
        let t = Instant::now();
        let guides = indent_guides(&text, 0, 1, 4, 4, None);
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "indent_guides viewport: {:?}",
            t.elapsed()
        );
        assert_eq!(guides.len(), 1);
    }

    #[test]
    fn proof18_kwic_limit_capped() {
        use crate::concordance::kwic;
        // An unbounded limit materialised every occurrence
        // with cloned context.
        let text = "cat dog ".repeat(5_000);
        let hits = kwic(&text, "cat", 2, usize::MAX);
        assert!(hits.len() <= 1_000, "kwic returned {}", hits.len());
    }

    #[test]
    fn proof18_collocates_vocab_capped() {
        use crate::concordance::{collocates, MAX_VOCABULARY};
        // Distinct neighbours were counted without the
        // vocabulary cap every sibling view enforces.
        fn word(mut n: usize) -> String {
            let mut s = String::from("w");
            loop {
                s.push((b'a' + (n % 26) as u8) as char);
                n /= 26;
                if n == 0 {
                    break;
                }
            }
            s
        }
        let mut text = String::new();
        for i in 0..60_000 {
            text.push_str("zz ");
            text.push_str(&word(i));
            text.push(' ');
        }
        let out = collocates(&text, "zz", 1, usize::MAX);
        assert!(out.len() <= MAX_VOCABULARY, "collocates {}", out.len());
    }

    #[test]
    fn proof18_column_cr_insert_refused() {
        use crate::column::ColumnSelection;
        // `\n` was refused in single-line inserts, `\r` was
        // inserted (splitting lines on CRLF-aware paths).
        let sel = ColumnSelection::new(0, 0, 1, 0, 4);
        assert!(sel.insert_each_line("a\nb\n", "x\ry").is_err());
        assert!(sel.insert_sequence("a\nb\n", 1, 1, "\r").is_err());
    }

    #[test]
    fn proof18_xml_serialize_aggregate_cap_early() {
        use crate::leap18::{serialize_xml, XmlElement, XmlNode};
        // The output cap was checked only after escaping and
        // copying every child (~160 MB here).
        let root = XmlElement {
            name: "r".into(),
            attributes: Vec::new(),
            children: (0..32)
                .map(|_| XmlNode::Text("&".repeat(1_000_000)))
                .collect(),
        };
        let t = Instant::now();
        assert!(serialize_xml(&root, false).is_err());
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "serialize_xml aggregate: {:?}",
            t.elapsed()
        );
    }
}
