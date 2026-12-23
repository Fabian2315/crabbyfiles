//! Proof round 19 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof18 tree).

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
    fn proof19_fingerprint_url_fragment_secret_redacted() {
        use crate::leap22::fingerprint_message;
        // Query-string secrets were redacted (proof16) but the
        // fragment (`#access_token=…`, the OAuth implicit-flow
        // shape) was never scanned.
        let secret = format!("{}{}", "hunter", "2x9q");
        let msg = format!("GET https://example.com/cb#access_token={secret} done");
        let fp = fingerprint_message(&msg);
        assert!(!fp.contains("hunter"), "fragment secret leaked: {fp}");
    }

    #[test]
    fn proof19_fingerprint_json_like_secret_redacted() {
        use crate::leap22::fingerprint_message;
        // `{"password":"…"}` as one whitespace token: the key
        // scan rejected the `{`/`"` prefix, so the whole token
        // passed through the digit-masking mapper verbatim.
        let secret = format!("{}{}", "hunter", "2x9q");
        let msg = format!("login failed {{\"password\":\"{secret}\",\"user\":\"amy\"}}");
        let fp = fingerprint_message(&msg);
        assert!(!fp.contains("hunter"), "json secret leaked: {fp}");
    }

    #[test]
    fn proof19_filter_records_respects_log_cap() {
        use crate::leap22::{filter_records, LogLevel, LogRecord, MAX_LOG_LINES};
        // Every other log consumer caps at MAX_LOG_LINES;
        // filter_records scanned (and lowercased) the whole
        // forged slice, however large.
        let mut rs: Vec<LogRecord> = (0..MAX_LOG_LINES)
            .map(|_| LogRecord {
                level: LogLevel::Info,
                message: "plain".into(),
                ..Default::default()
            })
            .collect();
        rs.push(LogRecord {
            level: LogLevel::Info,
            message: "needle".into(),
            ..Default::default()
        });
        let t = Instant::now();
        let hits = filter_records(&rs, None, None, None, Some("needle"));
        assert_fast(t, "filter_records");
        assert!(hits.is_empty(), "record past cap was scanned");
    }

    #[test]
    fn proof19_validate_entry_type_case_insensitive() {
        use crate::leap22::{validate_entry, BibEntry};
        // Parser lowercases entry types, but a forged
        // `Article` silently required nothing (false-ready).
        let e = BibEntry {
            entry_type: "Article".into(),
            key: "k".into(),
            fields: Vec::new(),
        };
        assert_eq!(validate_entry(&e).len(), 4);
    }

    #[test]
    fn proof19_resolve_crossrefs_long_chain_linear() {
        use crate::leap22::{resolve_crossrefs, BibDatabase, BibEntry};
        // Each entry re-walked its whole crossref chain,
        // lowercasing + hashing the target at every step:
        // O(n^2) allocations for a forged chain.
        let n = 6_000;
        let entries: Vec<BibEntry> = (0..n)
            .map(|i| BibEntry {
                entry_type: "misc".into(),
                key: format!("e{i}"),
                fields: if i + 1 < n {
                    vec![("crossref".into(), format!("e{}", i + 1))]
                } else {
                    vec![("title".into(), "Root".into())]
                },
            })
            .collect();
        let mut db = BibDatabase {
            entries,
            diagnostics: Vec::new(),
        };
        let t = Instant::now();
        let _ = resolve_crossrefs(&mut db);
        assert_fast(t, "resolve_crossrefs chain");
        // Immediate-parent inheritance still works.
        assert_eq!(db.entries[n - 2].get("title"), Some("Root"));
    }

    #[test]
    fn proof19_sort_entries_surname_not_reparsed_per_comparison() {
        use crate::leap22::{sort_entries, BibEntry};
        // surname() re-ran parse_authors on both sides of
        // every comparison: O(n log n) parses of a long
        // author field instead of n.
        let long = "a".repeat(4_000);
        let mut entries: Vec<BibEntry> = (0..4_000)
            .map(|i| BibEntry {
                entry_type: "misc".into(),
                key: format!("k{i:04}"),
                fields: vec![("author".into(), format!("{long}{i:04}, First"))],
            })
            .collect();
        entries.reverse();
        let t = Instant::now();
        sort_entries(&mut entries);
        assert_fast(t, "sort_entries");
        assert_eq!(entries.first().unwrap().key, "k0000");
        assert_eq!(entries.last().unwrap().key, "k3999");
    }

    #[test]
    fn proof19_bib_get_respects_field_cap() {
        use crate::leap22::{BibEntry, MAX_FIELDS_PER_ENTRY};
        // Forged entries with unbounded field lists made
        // every get() an unbounded scan (and validate /
        // dedupe call get() repeatedly per entry).
        let mut fields: Vec<(String, String)> = (0..300_000)
            .map(|i| (format!("f{i}"), "v".into()))
            .collect();
        fields.push(("title".into(), "Late".into()));
        let e = BibEntry {
            entry_type: "misc".into(),
            key: "k".into(),
            fields,
        };
        assert!(MAX_FIELDS_PER_ENTRY < 300_000);
        assert_eq!(e.get("title"), None);
    }

    #[test]
    fn proof19_log_record_field_respects_field_cap() {
        use crate::leap22::LogRecord;
        let mut fields: Vec<(String, String)> = (0..300_000)
            .map(|i| (format!("f{i}"), "v".into()))
            .collect();
        fields.push(("trace".into(), "late".into()));
        let r = LogRecord {
            fields,
            ..Default::default()
        };
        assert_eq!(r.field("trace"), None);
    }

    #[test]
    fn proof19_cite_author_year_output_capped() {
        use crate::leap22::{cite_author_year, BibEntry};
        // A forged megabyte key (or surname) was cloned
        // whole into the citation.
        let e = BibEntry {
            entry_type: "misc".into(),
            key: "k".repeat(1_000_000),
            fields: Vec::new(),
        };
        assert!(cite_author_year(&e, false).len() <= 512);
    }

    #[test]
    fn proof19_code_metrics_nested_functions_linear() {
        use crate::leap16::code_metrics;
        // Every nested function re-scanned its whole extent
        // (brace deltas + `;` search + aggregate loop):
        // 2,048 functions over ~66k lines was quadratic.
        let mut text = String::new();
        for i in 0..2_048 {
            text.push_str(&format!("fn f{i}() {{\n"));
        }
        for _ in 0..60_000 {
            text.push_str("x;\n");
        }
        for _ in 0..2_048 {
            text.push_str("}\n");
        }
        let t = Instant::now();
        let m = code_metrics(&text);
        assert_fast(t, "code_metrics nested");
        assert_eq!(m.functions.len(), 2_048);
        assert_eq!(m.functions[0].end_line, m.lines);
    }

    #[test]
    fn proof19_canonically_equivalent_huge_mark_run_bounded() {
        use crate::leap15::canonically_equivalent;
        // The first segment (starter + every following
        // combining mark) was collected, decomposed and
        // sorted before the first character comparison, so
        // a mismatch at position 0 still paid for millions
        // of marks. Sibling normalizers cap at
        // MAX_LEAP15_CHARS; this one had no cap at all.
        // Past the sibling cap the answer must fail closed
        // (false) instead of doing unbounded segment work;
        // pre-fix this truly-equivalent pair returned true
        // after collecting/sorting the whole mark run.
        let tail = "x".repeat(1_500_000);
        let a = format!("e\u{0301}{tail}");
        let b = format!("\u{00e9}{tail}");
        let t = Instant::now();
        assert!(!canonically_equivalent(&a, &b));
        assert_fast(t, "canonically_equivalent");
    }

    #[test]
    fn proof19_multi_plan_len_placeholder_cached() {
        use crate::multi_plan::{plan_template, TemplateOptions};
        // `${len}` re-counted the selection's chars for
        // every placeholder: 2,730 placeholders x a 32MiB
        // selection, for ~19KB of output.
        let text = "a".repeat(32 * 1024 * 1024);
        let template = "${len}".repeat(2_730);
        let t = Instant::now();
        let plan = plan_template(
            &text,
            &[(0, text.len())],
            &template,
            &TemplateOptions::default(),
        );
        assert_fast(t, "plan_template ${len}");
        assert!(plan.is_valid());
    }

    #[test]
    fn proof19_find_all_whole_word_linear() {
        // Case-sensitive whole-word rejection advanced one
        // char and re-ran `find`, re-verifying the whole
        // query at every offset (the case-insensitive path
        // is KMP; this one was quadratic).
        let mut doc = crate::Document::untitled(1);
        doc.text = "a".repeat(120_000);
        let query = "a".repeat(10_000);
        let t = Instant::now();
        let hits = doc.find_all(&query, true, true);
        assert_fast(t, "find_all whole-word");
        assert!(hits.is_empty());
    }

    #[test]
    fn proof19_snippet_regex_split_clone_charged() {
        use crate::snippet_regex::apply_transform;
        // A Split clone of the 200-slot capture vector was
        // charged as one step, so the step budget allowed
        // ~1.24M capture-vector allocations (~4GB copied)
        // before TooComplex.
        let mut pat = "()".repeat(99);
        pat.push_str("(?:");
        pat.push_str(&vec!["a"; 900].join("|"));
        pat.push(')');
        let input = "b".repeat(65_536);
        let t = Instant::now();
        let r = apply_transform(&pat, "X", "", &input);
        assert_fast(t, "snippet_regex split clones");
        assert!(r.is_err());
    }

    #[test]
    fn proof19_patch_search_budget_counts_bytes() {
        use crate::patch::{
            apply_patch, ApplyOptions, FilePatch, PatchHunk, PatchLine, PatchLineKind,
        };
        // The offset-search budget counted pattern lines,
        // but each candidate comparison memcmps whole
        // lines: 8,000 x 1KiB context lines differing only
        // in the last byte meant ~20GB of compares inside
        // a nominal 20M-unit budget.
        let line = "x".repeat(1024);
        let mut pat_lines: Vec<PatchLine> = (0..8_000)
            .map(|_| PatchLine {
                kind: PatchLineKind::Context,
                text: line.clone(),
                no_newline_after: false,
            })
            .collect();
        pat_lines[7_999].text = format!("{}y", "x".repeat(1023));
        let file = FilePatch {
            old_path: Some("f".into()),
            new_path: Some("f".into()),
            hunks: vec![PatchHunk {
                old_start: 1,
                old_count: 8_000,
                new_start: 1,
                new_count: 8_000,
                section: String::new(),
                lines: pat_lines,
            }],
        };
        let doc = format!("{line}\n").repeat(13_000);
        let t = Instant::now();
        let r = apply_patch(
            &doc,
            &file,
            ApplyOptions {
                max_offset: 100_000,
                fuzz: 0,
            },
        );
        assert_fast(t, "apply_patch byte budget");
        assert!(r.is_err());
    }

    #[test]
    fn proof19_patch_forged_line_length_revalidated() {
        use crate::patch::{
            apply_patch, ApplyOptions, FilePatch, PatchHunk, PatchLine, PatchLineKind,
        };
        // Parser caps patch lines at MAX_PATCH_LINE_BYTES
        // and the whole patch at MAX_PATCH_BYTES; forged
        // FilePatch validation checked neither.
        let file = FilePatch {
            old_path: Some("f".into()),
            new_path: Some("f".into()),
            hunks: vec![PatchHunk {
                old_start: 0,
                old_count: 0,
                new_start: 1,
                new_count: 1,
                section: String::new(),
                lines: vec![PatchLine {
                    kind: PatchLineKind::Insert,
                    text: "x".repeat(2 * 1024 * 1024),
                    no_newline_after: false,
                }],
            }],
        };
        assert!(apply_patch("", &file, ApplyOptions::default()).is_err());
    }

    #[test]
    fn proof19_patch_many_inserts_not_quadratic_splice() {
        use crate::patch::{
            apply_patch, ApplyOptions, FilePatch, PatchHunk, PatchLine, PatchLineKind,
        };
        // Each hunk spliced the Vec<String> tail: 4,096
        // inserts near the top of a 500k-line document
        // memmoved ~49GB of String headers.
        // Header honesty (proof10): new_start must equal
        // old_start + prior delta + 1 for a pure insertion,
        // i.e. 2i+1 here — the seeded fixture originally
        // wrote i+1, which apply_patch rightly refused
        // before the splice cost was ever reached.
        let hunks: Vec<PatchHunk> = (0..4_096)
            .map(|i| PatchHunk {
                old_start: i,
                old_count: 0,
                new_start: 2 * i + 1,
                new_count: 1,
                section: String::new(),
                lines: vec![PatchLine {
                    kind: PatchLineKind::Insert,
                    text: "ins".into(),
                    no_newline_after: false,
                }],
            })
            .collect();
        let file = FilePatch {
            old_path: Some("f".into()),
            new_path: Some("f".into()),
            hunks,
        };
        let doc = "a\n".repeat(500_000);
        let t = Instant::now();
        let r = apply_patch(&doc, &file, ApplyOptions::default());
        assert_fast(t, "apply_patch splice");
        assert_eq!(r.unwrap().hunks_applied, 4_096);
    }

    #[test]
    fn proof19_computed_column_error_path_charges_range_budget() {
        use crate::table::Table;
        use crate::table_ops::computed_column;
        // Range cells were charged to the aggregate budget
        // only on eval success: a formula that evaluates a
        // 10k-cell range then divides by zero, per row,
        // did 50M cell lookups and reported success.
        let table = Table {
            rows: (0..5_000)
                .map(|_| (0..10).map(|_| "1".to_string()).collect())
                .collect(),
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        let t = Instant::now();
        let r = computed_column(&table, false, "x", "SUM($A$1:$J$1000)/0");
        assert_fast(t, "computed_column error budget");
        assert!(r.is_err());
    }

    #[test]
    fn proof19_computed_column_nested_if_skip_charged() {
        use crate::table::Table;
        use crate::table_ops::computed_column;
        // Nested IFs re-skipped both branches per row with
        // no aggregate budget: ~120k token steps/row over
        // 10,000 rows from a 2.6KB formula.
        let table = Table {
            rows: (0..10_000).map(|_| vec!["1".to_string()]).collect(),
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        let mut formula = "IF(1<2,".repeat(60);
        formula.push_str(&vec!["1"; 1_000].join("+"));
        formula.push_str(&",0)".repeat(60));
        let t = Instant::now();
        let r = computed_column(&table, false, "x", &formula);
        assert_fast(t, "computed_column nested IF");
        assert!(r.is_ok());
    }

    #[test]
    fn proof19_macros_move_loop_charged() {
        use crate::macros::{apply_events, MacroEvent, MacroMove};
        // Left/Right moves charged nothing to the work
        // budget: 100k steps x 10k no-progress iterations
        // = 1e9 uncharged loop turns.
        let steps = vec![
            MacroEvent::Move {
                kind: MacroMove::Left,
                count: 10_000,
            };
            100_000
        ];
        let t = Instant::now();
        let r = apply_events("x", 0, &steps);
        assert_fast(t, "apply_events moves");
        assert!(r.is_err());
    }

    #[test]
    fn proof19_convert_indentation_expansion_capped() {
        // Tabs -> spaces at width 16 expands each tab to up
        // to 16 spaces with no output cap: 10MB of tabs
        // became ~160MB of spaces in one transform.
        let mut doc = crate::Document::untitled(1);
        doc.text = format!("{}x\n", "\t".repeat(200_000)).repeat(50);
        let before = doc.text.len();
        let t = Instant::now();
        let changed = doc.convert_indentation(false, 16);
        assert_fast(t, "convert_indentation");
        assert_eq!(changed, 0, "over-cap expansion must refuse whole");
        assert_eq!(doc.text.len(), before);
    }

    #[test]
    fn proof19_estimate_restore_cost_forged_duplicates() {
        use crate::workspace::{
            estimate_restore_cost, DesiredTab, DiskFact, RestoreAction, RestorePlan,
        };
        // plan_restore emits at most one action per desired
        // tab (<= MAX_DESIRED_TABS); the estimator trusted a
        // forged plan with 100k duplicate actions for one
        // tab, re-normalising its path every time and
        // counting the tab 100k times.
        let desired = vec![DesiredTab {
            path: format!("/{}", "a".repeat(8_000)),
            ..DesiredTab::untitled(None)
        }];
        let facts = vec![DiskFact {
            path: desired[0].path.clone(),
            exists: true,
            size: 100,
            mtime: 0,
            is_directory: false,
            readable: true,
        }];
        let plan = RestorePlan {
            actions: vec![RestoreAction::Open { tab: 0 }; 100_000],
            warnings: Vec::new(),
            truncated: false,
        };
        let t = Instant::now();
        let cost = estimate_restore_cost(&plan, &desired, &facts);
        assert_fast(t, "estimate_restore_cost");
        assert_eq!(cost.eager_tabs, 1);
        assert_eq!(cost.eager_bytes, 100);
    }

    #[test]
    fn proof19_structured_render_escaped_length_capped() {
        use crate::structured::{JsonValue, MAX_STRUCTURED_OUTPUT};
        // The render cap checked the raw string length, but
        // control chars escape to 6 bytes each: a raw-under-
        // cap string rendered ~6x past the output cap.
        let v = JsonValue::String("\u{1}".repeat(MAX_STRUCTURED_OUTPUT - 16));
        let out = v.to_minified();
        assert!(
            out.len() <= MAX_STRUCTURED_OUTPUT + 64,
            "rendered {} bytes past cap",
            out.len()
        );
        assert!(out.contains("truncated"));
    }

    #[test]
    fn proof19_session_serialize_escape_after_cap_check() {
        use crate::session::{SessionState, TabState};
        // Recovery text was escaped (4x for control chars)
        // before the per-tab cap was checked, so a forged
        // 64MiB recovery allocated a 256MiB escaped copy
        // just to be rejected.
        let mut state = SessionState::default();
        state.tabs.push(TabState {
            path: None,
            cursor: 0,
            scroll_line: 0,
            recovery: Some("\u{1}".repeat(64 * 1024 * 1024)),
            folds: Vec::new(),
            selections: Vec::new(),
            primary_selection: 0,
        });
        let t = Instant::now();
        let out = state.serialize();
        assert_fast(t, "session serialize");
        assert!(!out.contains("recovery"));
    }

    #[test]
    fn proof19_pbkdf2_salt_times_blocks_capped() {
        use crate::leap19::pbkdf2_hmac_sha256;
        // Salt (<=16MiB) and output (<=1024B = 32 blocks)
        // were capped separately, but the salt is hashed
        // once per block: a 4MiB salt x 32 blocks hashed
        // 128MiB even at iterations=1.
        let salt = vec![7u8; 4 * 1024 * 1024];
        let t = Instant::now();
        let r = pbkdf2_hmac_sha256(b"pw", &salt, 1, 1024);
        assert_fast(t, "pbkdf2 salt x blocks");
        assert!(r.is_err());
    }

    #[test]
    fn proof19_base32_padding_validated() {
        use crate::leap19::base32_decode;
        // Any count of trailing '=' was stripped and
        // ignored: non-canonical padding decoded as if
        // canonical (a canonicalisation gap for a parser
        // that elsewhere rejects non-zero trailing bits).
        assert!(base32_decode("MY======").is_ok());
        assert!(base32_decode("MY=").is_err());
        assert!(base32_decode("MY=======").is_err());
        assert!(base32_decode("MZXW6YQ=").is_ok());
        assert!(base32_decode("MZXW6YQ==").is_err());
    }

    #[test]
    fn proof19_ipv6_embedded_v4_must_be_final() {
        use crate::leap19::Ipv6;
        // The embedded-IPv4 component was accepted in any
        // position, not just the final 32 bits.
        assert!(Ipv6::parse("::ffff:1.2.3.4").is_ok());
        assert!(Ipv6::parse("1.2.3.4::").is_err());
        assert!(Ipv6::parse("::1.2.3.4:5").is_err());
        assert!(Ipv6::parse("1:1.2.3.4:5:6:7:8:9").is_err());
    }

    #[test]
    fn proof19_http_serialize_matches_parser_framing() {
        use crate::leap19::{serialize_http_message, HttpKind, HttpMessage};
        // The serializer emitted framing its own parser
        // rejects: HTTP/1.99 (minor must be one digit), a
        // >8KiB target, and a >8KiB header line.
        let base = HttpMessage {
            kind: HttpKind::Request {
                method: "GET".into(),
                target: "/".into(),
                version: (1, 99),
            },
            headers: Vec::new(),
            body: Vec::new(),
            trailers: Vec::new(),
        };
        assert!(serialize_http_message(&base).is_err());
        let mut long_target = base.clone();
        long_target.kind = HttpKind::Request {
            method: "GET".into(),
            target: format!("/{}", "a".repeat(9_000)),
            version: (1, 1),
        };
        assert!(serialize_http_message(&long_target).is_err());
        let mut long_header = base.clone();
        long_header.kind = HttpKind::Request {
            method: "GET".into(),
            target: "/".into(),
            version: (1, 1),
        };
        long_header.headers = vec![("X-Test".into(), "a".repeat(9_000))];
        assert!(serialize_http_message(&long_header).is_err());
    }
}
