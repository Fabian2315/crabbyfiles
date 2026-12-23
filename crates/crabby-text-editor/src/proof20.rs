//! Proof round 20 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof19 tree).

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
    fn proof20_fingerprint_mixed_separators_redacted() {
        use crate::leap22::fingerprint_message;
        // redact_pairs split on only one of & / ; when a span
        // contained both, so the pair after the other
        // separator leaked (proof19 candidate).
        let secret = format!("{}{}", "hunter", "2x9q");
        for msg in [
            format!("GET https://example.com/?a=1;api_key={secret}&b=2"),
            format!("GET https://example.com/?a=1&api_key={secret};b=2"),
            format!("a=1;password={secret}&b=2"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(
                !fp.contains("hunter"),
                "mixed-separator secret leaked: {fp}"
            );
        }
    }

    #[test]
    fn proof20_http_serializer_refuses_padded_header_values() {
        use crate::leap19::{serialize_http_message, HttpKind, HttpMessage};
        // Parser trims header/trailer values, so emitting a
        // padded value silently lost bytes on round-trip.
        let msg = HttpMessage {
            kind: HttpKind::Request {
                method: "GET".into(),
                target: "/".into(),
                version: (1, 1),
            },
            headers: vec![("X-Test".into(), " value ".into())],
            body: Vec::new(),
            trailers: vec![("X-Trail".into(), "\tvalue".into())],
        };
        assert!(serialize_http_message(&msg).is_err());
    }

    #[test]
    fn proof20_log_quoted_escapes_single_pass() {
        use crate::leap22::parse_log;
        // Ordered replace() decoded `\\n` (escaped backslash
        // + n) into backslash + newline, and \uXXXX was
        // never decoded at all.
        let out = parse_log(r#"{"level":"error","msg":"a\\nbA"}"#, 2026).unwrap();
        assert_eq!(out.records[0].message, "a\\nbA");
        let out = parse_log(r#"{"level":"error","msg":"x\u0041"}"#, 2026).unwrap();
        assert_eq!(out.records[0].message, "xA");
        // Invalid escapes are not silently kept as data.
        let out = parse_log(r#"{"level":"error","msg":"a\qb"}"#, 2026).unwrap();
        assert_ne!(out.records[0].message, "a\\qb");
    }

    #[test]
    fn proof20_log_json_trailing_garbage_not_structured() {
        use crate::leap22::{parse_log, LogLevel};
        for line in [
            r#"{"level":"error","msg":"x"} GARBAGE"#,
            r#"{"level":"error","msg":"x",}"#,
        ] {
            let out = parse_log(line, 2026).unwrap();
            assert_eq!(
                out.records[0].level,
                LogLevel::Unknown,
                "malformed json presented as structured: {line}"
            );
        }
    }

    #[test]
    fn proof20_render_summary_respects_log_cap() {
        use crate::leap22::{render_summary, LogLevel, LogRecord, MAX_LOG_LINES};
        let rs: Vec<LogRecord> = (0..MAX_LOG_LINES + 5)
            .map(|_| LogRecord {
                level: LogLevel::Error,
                message: "boom".into(),
                ..Default::default()
            })
            .collect();
        let s = render_summary(&rs);
        assert!(
            s.contains(&format!("{MAX_LOG_LINES} records, {MAX_LOG_LINES} errors")),
            "summary counted past cap: {s}"
        );
    }

    #[test]
    fn proof20_iso8601_garbage_refused() {
        use crate::leap22::parse_iso8601_epoch;
        assert!(parse_iso8601_epoch("2026-01-01T12:00:00.5Z").is_some());
        for bad in [
            "2026-01-01T12:00:5xZ",
            "2026-01-01T12:00:60Z",
            "2026-01-01T12:00:00+1:2:3",
            "2026-01-01T12:00:00+::12",
            "2026-01-01T12:00:00+1",
        ] {
            assert_eq!(parse_iso8601_epoch(bad), None, "accepted {bad}");
        }
    }

    #[test]
    fn proof20_cbor_strict_map_key_order() {
        use crate::leap19::{cbor_decode_with, CborOptions};
        let strict = CborOptions {
            strict_canonical: true,
        };
        // {2: 0, 1: 0}: deterministic encoding sorts keys.
        assert!(cbor_decode_with(&[0xa2, 0x02, 0x00, 0x01, 0x00], strict).is_err());
        assert!(cbor_decode_with(&[0xa2, 0x01, 0x00, 0x02, 0x00], strict).is_ok());
    }

    #[test]
    fn proof20_cbor_strict_float_shortest() {
        use crate::leap19::{cbor_decode_with, CborOptions};
        let strict = CborOptions {
            strict_canonical: true,
        };
        // 1.0 as f64 / f32: canonical form is the f16.
        let f64_one = [0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0];
        let f32_one = [0xfa, 0x3f, 0x80, 0, 0];
        assert!(cbor_decode_with(&f64_one, strict).is_err());
        assert!(cbor_decode_with(&f32_one, strict).is_err());
        assert!(cbor_decode_with(&[0xf9, 0x3c, 0x00], strict).is_ok());
        // Non-strict still accepts the wide forms.
        assert!(cbor_decode_with(&f64_one, CborOptions::default()).is_ok());
    }

    #[test]
    fn proof20_markdown_indented_link_definition_not_registered() {
        use crate::leap19::markdown_to_html;
        // 4-space indent is a code block; the definition
        // must not register (dead indent check).
        let html = markdown_to_html("    [x]: https://example.test\n\n[x]\n").unwrap();
        assert!(!html.contains("href"), "indented def registered: {html}");
    }

    #[test]
    fn proof20_markdown_render_forged_inline_breadth_bounded() {
        use crate::leap19::{render_markdown_html, MdBlock, MdInline};
        // Empty text nodes produce no output, so the output
        // cap never tripped over a forged huge inline vec.
        let blocks = vec![MdBlock::Paragraph(vec![
            MdInline::Text(String::new());
            5_000_000
        ])];
        let t = Instant::now();
        assert!(render_markdown_html(&blocks).is_err());
        assert_fast(t, "render_markdown_html breadth");
    }

    #[test]
    fn proof20_brace_range_huge_step_no_panic() {
        use crate::leap17::expand_braces;
        // Step >= 2^127 overflowed `value + step as i128`.
        let step = "170141183460469231731687303715884105728";
        let out = expand_braces(&format!("{{1..5..{step}}}")).unwrap();
        assert_eq!(out, vec!["1".to_string()]);
        let out = expand_braces(&format!("{{a..z..{step}}}")).unwrap();
        assert_eq!(out, vec!["a".to_string()]);
    }

    #[test]
    fn proof20_aho_corasick_whole_word_linear() {
        use crate::leap15::{AcOptions, AhoCorasick};
        let pats: Vec<String> = (1..=256).map(|n| "a".repeat(n)).collect();
        let refs: Vec<&str> = pats.iter().map(String::as_str).collect();
        let ac = AhoCorasick::build(
            &refs,
            AcOptions {
                ascii_case_insensitive: false,
                whole_word: true,
            },
        )
        .unwrap();
        let text = "a".repeat(1_000_000);
        let t = Instant::now();
        let report = ac.search(&text);
        assert_fast(t, "ac whole-word");
        assert_eq!(report.total, 0);
    }

    #[test]
    fn proof20_word_boundaries_past_segment_cap() {
        use crate::leap15::{next_word_boundary, word_at, word_boundaries};
        let text = "a ".repeat(60_000);
        let bounds = word_boundaries(&text);
        assert_eq!(bounds.last(), Some(&text.len()));
        assert_eq!(
            next_word_boundary(&text, text.len() - 2),
            Some(text.len() - 1)
        );
        assert_eq!(
            word_at(&text, text.len() - 2),
            Some((text.len() - 2, text.len() - 1))
        );
    }

    #[test]
    fn proof20_pad_and_truncate_width_zero_width_bloat() {
        use crate::leap15::{pad_to_width, truncate_to_width, Align, AmbiguousWidth};
        let marks = "\u{301}".repeat(1_000_000);
        let text = format!("{marks}{}", "x".repeat(10));
        // Already over width: returned unchanged, no padding
        // added on a capped-scan width of 0.
        let padded = pad_to_width(&text, 5, Align::Left, ' ', AmbiguousWidth::Narrow);
        assert_eq!(padded, text);
        // The ellipsis is byte-bounded too, not appended whole.
        let ellipsis = format!("{marks}\u{2026}");
        let out = truncate_to_width("abcdef", 5, &ellipsis, AmbiguousWidth::Narrow);
        assert!(out.len() < 10_000, "ellipsis bloat: {} bytes", out.len());
    }

    #[test]
    fn proof20_code_metrics_function_cap_truncated() {
        use crate::leap16::code_metrics;
        let mut text = String::new();
        for i in 0..3_000 {
            text.push_str(&format!("fn f{i}() {{}}\n"));
        }
        let m = code_metrics(&text);
        assert_eq!(m.functions.len(), crate::leap16::MAX_METRIC_FUNCTIONS);
        assert!(m.truncated, "function cap cut silently");
    }

    #[test]
    fn proof20_gitignore_huge_path_bounded() {
        use crate::leap16::parse_gitignore;
        let set = parse_gitignore("*.log\n");
        let path = "a/".repeat(2_000_000);
        let t = Instant::now();
        let d = set.explain(&path, false);
        assert_fast(t, "gitignore explain huge path");
        assert!(d.truncated && d.ignored);
        assert!(
            d.path.len() <= 8_192,
            "decision echoed {} bytes",
            d.path.len()
        );
    }

    #[test]
    fn proof20_validate_json_number_lexeme_capped() {
        use crate::leap17::{validate_json_value, JsonValue};
        let v = JsonValue::Number("1".repeat(2_000_000));
        assert!(validate_json_value(&v).is_err());
        let bad = JsonValue::Number(format!("{}x", "1".repeat(100_000)));
        let err = validate_json_value(&bad).unwrap_err();
        assert!(err.to_string().len() < 1_000, "error echoed lexeme");
    }

    #[test]
    fn proof20_glob_filter_overlong_path_truncated() {
        use crate::leap17::{glob_filter, GlobOptions};
        let paths = vec!["x".to_string(), "a".repeat(8_193)];
        let out = glob_filter("*", &paths, GlobOptions::default()).unwrap();
        assert!(out.truncated, "overlong path skipped silently");
    }

    #[test]
    fn proof20_remove_dot_segments_no_silent_truncation() {
        use crate::leap17::remove_dot_segments;
        let path = "/a".repeat(10_000);
        let t = Instant::now();
        let out = remove_dot_segments(&path);
        assert_fast(t, "remove_dot_segments");
        assert_eq!(out, path);
        assert_eq!(remove_dot_segments("/a/b/../c"), "/a/c");
    }

    #[test]
    fn proof20_expand_env_value_literal_cap() {
        use crate::leap17::{expand_env_value, EnvDocument};
        let doc = EnvDocument::default();
        let value = "x".repeat(500_000);
        assert!(expand_env_value(&doc, &value).is_err());
    }

    #[test]
    fn proof20_iban_isbn_huge_input_fast() {
        use crate::leap17::{iban_valid, isbn10_valid, issn_valid};
        let huge = "A".repeat(30_000_000);
        let t = Instant::now();
        assert!(!iban_valid(&huge));
        assert!(!isbn10_valid(&huge));
        assert!(!issn_valid(&huge));
        assert_fast(t, "iban/isbn huge");
    }

    #[test]
    fn proof20_merge3_identity_mixed_endings() {
        use crate::merge3::{merge3, MergeOptions};
        let text = "a\r\nb\n";
        let out = merge3(text, text, text, &MergeOptions::default()).unwrap();
        assert_eq!(out.text, text);
        // One side unchanged: the other side wins verbatim.
        let out = merge3("a\nb\n", "a\nb\n", "a\r\nb\n", &MergeOptions::default()).unwrap();
        assert_eq!(out.text, "a\r\nb\n");
    }

    #[test]
    fn proof20_merge3_base_section_keeps_base_lines() {
        use crate::merge3::{merge3, MergeOptions};
        let opts = MergeOptions {
            include_base: true,
            ..Default::default()
        };
        let out = merge3("b\n", "x\nc\n", "x\nd\n", &opts).unwrap();
        assert!(
            out.text.contains("||||||| base\nb\n"),
            "base section lost b: {:?}",
            out.text
        );
    }

    #[test]
    fn proof20_merge3_line_cap_no_trailing_newline() {
        use crate::merge3::{merge3, MergeOptions, MAX_MERGE_LINES};
        let ours = vec!["x"; MAX_MERGE_LINES + 1].join("\n");
        assert!(merge3("", &ours, "", &MergeOptions::default()).is_err());
    }

    #[test]
    fn proof20_table_rectangular_forged_ragged_bounded() {
        use crate::table::Table;
        use crate::table_ops::rectangular;
        // 2,000 cols x 2,000 rows of padding from ~2k cells.
        let mut rows = vec![vec!["x".to_string(); 2_000]];
        rows.extend((0..1_999).map(|_| Vec::new()));
        let table = Table {
            rows,
            ..Default::default()
        };
        let t = Instant::now();
        let out = rectangular(&table);
        assert_fast(t, "rectangular forged");
        let cells: usize = out.rows.iter().map(Vec::len).sum();
        assert!(cells <= 100_000, "padded to {cells} cells");
    }

    #[test]
    fn proof20_plan_increment_identifier_digits_refused() {
        use crate::multi_plan::plan_increment;
        for (text, sel) in [
            ("0b101", (0, 5)),
            ("0o17", (0, 4)),
            ("abc123", (0, 6)),
            ("123abc", (0, 6)),
        ] {
            let plan = plan_increment(text, &[sel], 1);
            assert!(!plan.errors.is_empty(), "incremented {text}");
            assert!(plan.edits.is_empty(), "edited {text}");
        }
    }

    #[test]
    fn proof20_markdown_heading_level_not_clamped() {
        use crate::leap19::{render_markdown_html, MdBlock, MdInline};
        // Forged heading levels were silently clamped to
        // 1..=6 instead of refused.
        for level in [0u8, 7, 99] {
            let blocks = vec![MdBlock::Heading {
                level,
                inline: vec![MdInline::Text("x".into())],
            }];
            assert!(render_markdown_html(&blocks).is_err(), "level {level}");
        }
    }

    #[test]
    fn proof20_piecetable_typing_fragmented_fast() {
        use crate::piecetable::PieceTable;
        let mut table = PieceTable::from_text(&"a".repeat(8_192)).unwrap();
        // Fragment: insert at alternating positions.
        for i in 0..2_000 {
            table.insert(i * 2, "b").unwrap();
        }
        let t = Instant::now();
        for _ in 0..100_000 {
            let at = table.len_bytes();
            table.insert(at, "c").unwrap();
        }
        assert_fast(t, "piecetable typing");
    }

    #[test]
    fn proof20_table_aggregate_mean_and_concat() {
        use crate::table::Table;
        use crate::table_ops::{group_by, Agg};
        let table = Table {
            rows: vec![
                vec!["k".into(), "v".into()],
                vec!["g".into(), "1e308".into()],
                vec!["g".into(), "1e308".into()],
            ],
            ..Default::default()
        };
        let out = group_by(&table, true, 0, 1, Agg::Mean).unwrap();
        assert_eq!(out.rows[1][1].parse::<f64>().unwrap(), 1e308);
        let big = "x".repeat(9_000);
        let table = Table {
            rows: vec![
                vec!["k".into(), "v".into()],
                vec!["g".into(), big],
                vec!["g".into(), "y".into()],
            ],
            ..Default::default()
        };
        let out = group_by(&table, true, 0, 1, Agg::Concat).unwrap();
        assert!(
            out.rows[1][1].contains('\u{2026}'),
            "concat truncated silently: {:?}",
            &out.rows[1][1][..out.rows[1][1].len().min(40)]
        );
    }

    #[test]
    fn proof20_column_insert_each_line_effective_height() {
        use crate::column::ColumnSelection;
        let sel = ColumnSelection::new(0, 1_000, usize::MAX, 1_000, 4);
        let out = sel.insert_each_line("a\nb", "|").unwrap();
        assert_eq!(out.lines().count(), 2);
    }

    #[test]
    fn proof20_diff_render_forged_lines_and_similarity() {
        use crate::diff::{Diff, DiffOp};
        let d = Diff {
            old_lines: vec!["a\n+++ forged\n@@ -1 +1 @@".into()],
            new_lines: vec!["b".into()],
            ops: vec![DiffOp::Delete { old: 0 }, DiffOp::Insert { new: 0 }],
            coarse: false,
            old_trailing_newline: true,
            new_trailing_newline: true,
        };
        let rendered = d.render_unified("old", "new", 3);
        assert!(
            !rendered.lines().any(|l| l == "+++ forged"),
            "forged header line: {rendered}"
        );
        let d = Diff {
            old_lines: vec!["a".into()],
            new_lines: vec!["a".into()],
            ops: vec![DiffOp::Equal { old: 0, new: 0 }; 100],
            coarse: false,
            old_trailing_newline: true,
            new_trailing_newline: true,
        };
        assert!(d.similarity() <= 1.0, "similarity {}", d.similarity());
    }

    #[test]
    fn proof20_macros_last_change_not_stale() {
        use crate::macros::{LastChange, MacroEvent, MAX_MACRO_EVENTS};
        let mut last = LastChange::new();
        last.record_one(MacroEvent::Insert("x".into()));
        last.record(vec![MacroEvent::Insert("y".into()); MAX_MACRO_EVENTS + 1]);
        assert!(last.repeat_plan().is_none(), "stale change replayed");
    }

    #[test]
    fn proof20_macros_apply_counts_and_refuses_forged() {
        use crate::macros::{apply_events, MacroEvent, MacroMove};
        let out = apply_events(
            "ab",
            1,
            &[
                MacroEvent::Insert(String::new()),
                MacroEvent::DeleteBackward(0),
                MacroEvent::Move {
                    kind: MacroMove::Left,
                    count: 0,
                },
            ],
        )
        .unwrap();
        assert_eq!(out.applied, 0);
        assert!(apply_events("ab", 1, &[MacroEvent::DeleteBackward(usize::MAX)]).is_err());
    }

    #[test]
    fn proof20_workspace_warnings_sanitised_and_capped() {
        use crate::workspace::{plan_restore, DesiredTab, DiskFact, RestoreOptions};
        let evil = format!("/tmp/a\n+++ forged\u{1b}[31m{}", "x".repeat(100));
        let facts: Vec<DiskFact> = (0..2_000)
            .map(|_| DiskFact {
                path: evil.clone(),
                exists: true,
                size: 0,
                mtime: 0,
                is_directory: false,
                readable: true,
            })
            .collect();
        let desired = vec![DesiredTab::untitled(None)];
        let plan = plan_restore(&desired, &facts, &RestoreOptions::default());
        assert!(
            plan.warnings.len() <= 64,
            "{} warnings",
            plan.warnings.len()
        );
        for w in &plan.warnings {
            assert!(
                !w.contains('\n') && !w.contains('\u{1b}'),
                "raw path in {w:?}"
            );
            assert!(w.len() <= 512, "warning {} bytes", w.len());
        }
    }

    #[test]
    fn proof20_session_single_selection_round_trip() {
        use crate::session::{SessionState, TabState};
        let mut state = SessionState::default();
        state.tabs.push(TabState {
            path: None,
            cursor: 5,
            scroll_line: 0,
            recovery: None,
            folds: Vec::new(),
            selections: vec![(2, 5)],
            primary_selection: 0,
        });
        let parsed = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(parsed.tabs[0].selections, vec![(2, 5)]);
    }

    #[test]
    fn proof20_adjust_number_fraction_padding() {
        use crate::Document;
        let mut doc = Document::from_path("t.txt".into(), "007.50".into());
        doc.cursor = 6;
        doc.anchor = 6;
        assert_eq!(doc.adjust_number(1), 1);
        assert_eq!(doc.text, "007.51");
    }

    #[test]
    fn proof20_structured_render_huge_container_bounded() {
        use crate::structured::JsonValue;
        // Work-stack pushed every item before the output cap
        // tripped (proof19 candidate).
        let v = JsonValue::Array(vec![JsonValue::Null; 20_000_000]);
        let t = Instant::now();
        let out = v.to_pretty(2);
        assert_fast(t, "structured render");
        assert!(out.contains("truncated"));
    }
}
