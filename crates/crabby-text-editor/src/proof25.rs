//! Proof round 25 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof24 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix. Secret-shaped values are
//! constructed at runtime, never written as literals.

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

    fn secret() -> String {
        format!("{}{}", "hunter", "2x9q")
    }

    // ---- leap22 fingerprint redaction ----

    #[test]
    fn proof25_fingerprint_xml_and_concat_separators() {
        use crate::leap22::fingerprint_message;
        // Single-token forms whose separator concat_redact did
        // not recognise (. _ ~ # > and percent-encoded = / :)
        // passed through lowercased verbatim, as did XML
        // element form <key>value</key>.
        let s = secret();
        for msg in [
            format!("<password>{s}</password>"),
            format!("<token>{s}</token>"),
            format!("(password){s}"),
            format!("password.{s}"),
            format!("password_{s}"),
            format!("password~{s}"),
            format!("password#{s}"),
            format!("password%3D{s}"),
            format!("password%3A{s}"),
            format!("password%3d{s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "concat/XML secret leaked: {fp}");
        }
    }

    #[test]
    fn proof25_fingerprint_concatenated_vocabulary() {
        use crate::leap22::fingerprint_message;
        // Lowercase concatenated *key/*code (no segment or
        // camel boundary), the authentication family, and
        // short credential vocabulary matched no sensitive
        // key, so values leaked. Guards: monkey/keyboard are
        // not credentials and must stay visible.
        let s = secret();
        for key in [
            "passkey",
            "clientkey",
            "databasekey",
            "authcode",
            "backupcode",
            "securitycode",
            "authentication",
            "authenticator",
            "psk",
            "pwd_hash",
            "pass_hash",
            "mfa",
            "2fa",
            "client_assertion",
            "code_verifier",
            "saml_response",
            "assertion",
            "cvv",
            "credit_card",
        ] {
            let fp = fingerprint_message(&format!("{key}={s}"));
            assert!(!fp.contains("hunter"), "{key} value leaked: {fp}");
        }
        let fp = fingerprint_message(&format!("authentication: {s}"));
        assert!(!fp.contains("hunter"), "authentication: leaked: {fp}");
        // Guards (pass pre- and post-fix).
        for msg in ["monkey=banana", "keyboard=banana", "hockey=banana"] {
            let fp = fingerprint_message(msg);
            assert!(fp.contains("banana"), "guard over-redacted: {fp}");
        }
    }

    #[test]
    fn proof25_fingerprint_cookie_and_hawk_params() {
        use crate::leap22::fingerprint_message;
        // Only the first Cookie pair was consumed; later pairs
        // leaked. Hawk is not a listed auth scheme, so its
        // mac= parameter leaked, as did a bare mac= pair.
        let s = secret();
        for msg in [
            format!("Cookie: a=1 b={s}"),
            format!("Cookie: a=1; b={s}"),
            format!("Authorization: Hawk id=\"x\", mac=\"{s}\""),
            format!("mac={s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "cookie/hawk secret leaked: {fp}");
        }
    }

    // ---- diff / merge / patience ----

    #[test]
    fn proof25_merge3_coarse_diff_disjoint_edits() {
        use crate::merge3::{merge3, MergeOptions};
        // Ours edits lines 0 and 2999, theirs line 1500: the
        // Myers middle exceeds its cap and degrades to
        // delete-all/insert-all; merge3 ignored `coarse` and
        // turned three disjoint edits into a whole-file
        // conflict.
        let base: Vec<String> = (0..3000).map(|i| format!("line {i}")).collect();
        let mut ours = base.clone();
        ours[0] = "ours first".into();
        ours[2999] = "ours last".into();
        let mut theirs = base.clone();
        theirs[1500] = "theirs middle".into();
        let join = |v: &[String]| v.join("\n") + "\n";
        let out = merge3(
            &join(&base),
            &join(&ours),
            &join(&theirs),
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "disjoint edits conflicted: {:?}", out.stats);
        assert!(out.text.contains("ours first"));
        assert!(out.text.contains("theirs middle"));
        assert!(out.text.contains("ours last"));
    }

    #[test]
    fn proof25_patience_apply_ops_own_stream() {
        use crate::patience::{apply_ops, patience_diff};
        // Past MAX_DIFF_LINES the coarse stream has 60k ops,
        // but apply_ops rejected any stream over 40,002 ops:
        // patience_diff produced streams its own verifier
        // refused, despite the module's verifiability claim.
        let old: Vec<String> = (0..30_000).map(|i| format!("old {i}")).collect();
        let new: Vec<String> = (0..30_000).map(|i| format!("new {i}")).collect();
        let diff = patience_diff(&old.join("\n"), &new.join("\n"));
        let rebuilt = apply_ops(&diff.old_lines, &diff.new_lines, &diff.ops);
        assert_eq!(rebuilt.as_deref(), Some(diff.new_lines.as_slice()));
        // Identical large texts: 50k Equal ops, same refusal.
        let same: Vec<String> = (0..50_000).map(|i| format!("same {i}")).collect();
        let text = same.join("\n");
        let diff = patience_diff(&text, &text);
        let rebuilt = apply_ops(&diff.old_lines, &diff.new_lines, &diff.ops);
        assert_eq!(rebuilt.as_deref(), Some(diff.new_lines.as_slice()));
    }

    // ---- grapheme / folding / wrap ----

    #[test]
    fn proof25_grapheme_long_cluster_not_split() {
        use crate::grapheme::{next_grapheme, prev_grapheme};
        // The 512-char tail/step caps split clusters with
        // more than 512 extenders: backspace left orphan
        // combining marks and next/prev were not inverses.
        let text = format!("a{}", "\u{301}".repeat(600));
        assert_eq!(prev_grapheme(&text, text.len()), 0);
        assert_eq!(next_grapheme(&text, 0), text.len());
        // ZWJ chain longer than the cap, same rule.
        let zwj = format!("a{}", "\u{200d}b".repeat(400));
        assert_eq!(next_grapheme(&zwj, 0), zwj.len());
        assert_eq!(prev_grapheme(&zwj, zwj.len()), 0);
    }

    #[test]
    fn proof25_folding_bare_region_word_no_fold() {
        use crate::folding::{compute_folds, FoldKind};
        use crate::Document;
        use std::path::PathBuf;
        // region_keyword stripped comment openers if present
        // but never required one: bare `region:` YAML keys
        // and `region = ...` assignments opened folds.
        for (path, text) in [
            ("a.yaml", "region: us-east\nfoo: bar\nendregion: done\n"),
            ("a.py", "region = compute()\nx = 2\nendregion = finish()\n"),
        ] {
            let d = Document::from_path(PathBuf::from(path), text.to_string());
            assert!(
                compute_folds(&d).iter().all(|f| f.kind != FoldKind::Region),
                "bare region word folded in {path}"
            );
        }
        // Guard: comment spellings still fold.
        let d = Document::from_path(
            PathBuf::from("a.rs"),
            "// region setup\nlet a = 1;\nlet b = 2;\n// endregion\n".to_string(),
        );
        assert!(compute_folds(&d)
            .iter()
            .any(|f| f.kind == FoldKind::Region && f.start_line == 0));
    }

    #[test]
    fn proof25_wrap_no_whitespace_only_row() {
        use crate::wrap::wrap_line;
        // The all-whitespace guard only applied at start == 0,
        // so a later row could be a single space: a blank
        // display row.
        let segs = wrap_line("aaaaa bbbbbbbbb", 5);
        for &(a, b) in &segs {
            let row = &"aaaaa bbbbbbbbb"[a..b];
            assert!(
                !row.chars().all(|c| c.is_whitespace()),
                "whitespace-only row {row:?} in {segs:?}"
            );
        }
        // Partition invariant still holds.
        let joined: String = segs
            .iter()
            .map(|&(a, b)| &"aaaaa bbbbbbbbb"[a..b])
            .collect();
        assert_eq!(joined, "aaaaa bbbbbbbbb");
    }

    // ---- heading_ops / colors / editorconfig / prose / guides ----

    #[test]
    fn proof25_update_toc_fence_and_reversed_markers() {
        use crate::heading_ops::{update_toc, TocOptions};
        // Marker search ignored fenced code, replacing fenced
        // content with a TOC; reversed markers made update
        // non-idempotent (each run inserted another TOC).
        let fenced = "```\n<!-- toc -->\ncode\n<!-- /toc -->\n```\n# H\n";
        let out = update_toc(fenced, &TocOptions::default());
        assert!(out.contains("code"), "fenced code destroyed: {out}");
        let reversed = "<!-- /toc -->\n# H\n<!-- toc -->\nold\n";
        let once = update_toc(reversed, &TocOptions::default());
        let twice = update_toc(&once, &TocOptions::default());
        assert_eq!(once, twice, "update_toc not idempotent on reversed markers");
    }

    #[test]
    fn proof25_colors_unicode_identifier_boundary() {
        use crate::colors::{convert_literals, scan_colors, ColorScanOptions, Notation};
        // boundary_before looked at one byte: the UTF-8
        // continuation byte of `é` counted as a boundary, so
        // the identifier `éred` had its tail rewritten.
        let opts = ColorScanOptions {
            include_named: true,
        };
        let (out, n, _) = convert_literals("éred", Notation::Hex, &opts);
        assert_eq!((out.as_str(), n), ("éred", 0));
        let scan = scan_colors("érgb(255, 0, 0)", &ColorScanOptions::default());
        assert!(scan.literals.is_empty(), "rgb inside identifier matched");
        // Guard: a real literal after a space still converts.
        let (out, n, _) = convert_literals(" red", Notation::Hex, &opts);
        assert_eq!(n, 1);
        assert!(out.contains("#ff0000"), "{out}");
    }

    #[test]
    fn proof25_editorconfig_no_final_newline_keeps_blank_lines() {
        use crate::editorconfig::{apply_editorconfig, ResolvedSettings};
        // insert_final_newline=false popped every trailing
        // empty line instead of removing only the final
        // terminator: blank lines were silently deleted.
        let settings = ResolvedSettings {
            insert_final_newline: Some(false),
            ..Default::default()
        };
        assert_eq!(apply_editorconfig("a\n\n\n", &settings), "a\n\n");
        assert_eq!(apply_editorconfig("a\n", &settings), "a");
        assert_eq!(apply_editorconfig("a", &settings), "a");
    }

    #[test]
    fn proof25_prose_whitespace_only_line_trailing_ws() {
        use crate::prose::{apply_style_fixes, lint_style, StyleOptions, StyleRule};
        // A spaces-only line was classified blank and skipped
        // before the trailing-whitespace check; the fixer
        // likewise refused to trim it. Lint claimed clean.
        let report = lint_style("a\n   \n", &StyleOptions::default());
        assert!(
            report.count(StyleRule::TrailingWhitespace) >= 1,
            "whitespace-only line not flagged: {:?}",
            report.findings
        );
        let (fixed, n) = apply_style_fixes("a\n   \n", &StyleOptions::default());
        assert_eq!(fixed, "a\n\n");
        assert!(n >= 1);
    }

    #[test]
    fn proof25_guides_active_column_non_multiple_indent() {
        use crate::guides::indent_guides;
        // Indent 6, unit 4: columns [0, 4], but the active
        // formula (6/4 - 1) * 4 highlighted the outer guide.
        let guides = indent_guides("      x\n", 0, 1, 4, 4, Some(0));
        assert_eq!(guides[0].columns, vec![0, 4]);
        assert_eq!(guides[0].active, Some(1));
    }

    // ---- snippets / structured / grammar / table / phonetic ----

    #[test]
    fn proof25_snippet_mirror_forward_reference() {
        use crate::snippets::{expand, SnippetContext};
        // Placeholder 1's default references $2, defined
        // later: the recorded mirror value was computed
        // before $2 was known, so the bare $1 mirror (and
        // transforms of $1) saw empty while the placeholder
        // itself inserted `foo`.
        let out = expand("${1:$2} ${2:foo} $1", &SnippetContext::new());
        assert_eq!(out.text, "foo foo foo");
    }

    #[test]
    fn proof25_structured_xml_and_yaml_false_clean() {
        use crate::structured::{audit_yaml, check_xml};
        // XML declaration/DOCTYPE remainders were never
        // validated; a YAML apostrophe in a plain scalar
        // toggled quote state and suppressed the flow/alias
        // audits for the rest of the line.
        assert!(!check_xml("<?xml version=\"1.0\" garbage garbage?><a/>").valid);
        assert!(!check_xml("<!DOCTYPE a garbage!!!><a/>").valid);
        assert!(!audit_yaml("a: it's [}").valid);
        assert!(!audit_yaml("a: it's *missing").valid);
        // Guards: well-formed forms stay valid.
        assert!(check_xml("<?xml version=\"1.0\" encoding=\"UTF-8\"?><a/>").valid);
        assert!(check_xml("<!DOCTYPE a><a/>").valid);
        assert!(audit_yaml("a: it's fine").valid);
    }

    #[test]
    fn proof25_grammar_inline_code_line_start() {
        use crate::grammar::{check_grammar, GrammarOptions, GrammarRule};
        // A line starting inside an inline-code span skipped
        // the quote/punctuation checks for the whole line,
        // including text after the span.
        let report = check_grammar("`x` \"unbalanced!!", &GrammarOptions::default());
        assert!(
            report.count(GrammarRule::UnbalancedQuotes) >= 1,
            "unbalanced quote missed: {:?}",
            report.findings
        );
        assert!(report.count(GrammarRule::RepeatedPunctuation) >= 1);
    }

    #[test]
    fn proof25_table_exact_row_cap_not_truncated() {
        use crate::table::parse_table;
        // Exactly hitting the 10,000-row cap set truncated
        // without checking whether input remained.
        let table = parse_table(&"x\n".repeat(10_000), ',');
        assert_eq!(table.rows.len(), 10_000);
        assert!(!table.truncated, "exact-cap parse claimed truncation");
        // Guard: one row past the cap is truncated.
        let table = parse_table(&"x\n".repeat(10_001), ',');
        assert!(table.truncated);
    }

    #[test]
    fn proof25_phonetic_soundex_sentinel_no_match() {
        use crate::phonetic::rank_suggestions;
        // Soundex's "0000" sentinel for non-letter input was
        // compared for equality, so unrelated digit strings
        // ranked as sounds-like.
        for (q, cand) in [("123", "456"), ("é", "ü")] {
            let out = rank_suggestions(q, [cand], 5);
            assert!(
                out.iter().all(|s| !s.reasons.contains(&"sounds-like")),
                "{q} vs {cand} claimed sounds-like: {out:?}"
            );
        }
    }

    // ---- transforms / references / semantic / keymap / tsquery ----

    #[test]
    fn proof25_transpose_identical_selection_noop() {
        use crate::Document;
        use std::path::PathBuf;
        // Transposing a selection with an identical next
        // grapheme replaced "aa" with "aa", took an undo
        // step, dirtied the buffer and collapsed the
        // selection, contradicting the no-op rule.
        let mut d = Document::from_path(PathBuf::from("test.rs"), "aa".to_string());
        d.anchor = 0;
        d.cursor = 1;
        d.dirty = false;
        assert!(!d.transpose_chars(), "identical transpose claimed success");
        assert!(!d.dirty, "identical transpose dirtied the buffer");
        assert_eq!(d.text, "aa");
    }

    #[test]
    fn proof25_rename_string_literal_and_heredoc() {
        use crate::references::rename_preview;
        use crate::Language;
        // assert_eq!'s first argument is a plain literal, not
        // a format string, but was treated as one and
        // rewritten. A quoted shell heredoc body likewise
        // classified as code.
        let text = "let count = 1; assert_eq!(\"{count}\", other); count;";
        let preview = rename_preview(text, "count", "total", Language::Rust).unwrap();
        assert!(
            preview.new_text.contains("\"{count}\""),
            "literal rewritten: {}",
            preview.new_text
        );
        assert!(preview.skipped_in_strings >= 1);
        // Guard: a real format capture still renames.
        let text = "let count = 1; println!(\"{count}\"); count;";
        let preview = rename_preview(text, "count", "total", Language::Rust).unwrap();
        assert!(preview.new_text.contains("\"{total}\""));
        let text = "count=1\ncat <<'EOF'\ncount literal\nEOF\necho $count\n";
        let preview = rename_preview(text, "count", "total", Language::Shell).unwrap();
        assert!(
            preview.new_text.contains("count literal"),
            "heredoc body rewritten: {}",
            preview.new_text
        );
        assert!(preview.skipped_in_strings >= 1);
    }

    #[test]
    fn proof25_semantic_lifetime_bound_and_raw_ident() {
        use crate::semantic_tokens::{classify, type_index};
        // `T: 'a` with a later quote opened a string token
        // swallowing code; `r#type` started a `#` comment
        // swallowing the rest of the line.
        let string_ty = type_index("string").unwrap();
        let comment_ty = type_index("comment").unwrap();
        let toks = classify("fn f<'a, T: 'a>(x: &'a T) {}");
        assert!(
            toks.iter().all(|t| t.token_type != string_ty),
            "lifetime classified as string: {toks:?}"
        );
        let toks = classify("let r#type = 1; r#type;");
        assert!(
            toks.iter().all(|t| t.token_type != comment_ty),
            "raw identifier classified as comment: {toks:?}"
        );
    }

    #[test]
    fn proof25_keymap_vim_invalid_after_operator() {
        use crate::keymap::{plan_vim, Motion, PlannedAction, VimMode};
        // `dxw`: x is not a valid motion for d, but the plan
        // emitted DeleteChar and kept the operator pending,
        // so w then also deleted a word. Vim cancels on dx.
        let plan = plan_vim("dxw", VimMode::Normal).unwrap();
        assert!(
            plan.actions
                .iter()
                .all(|a| !matches!(a, PlannedAction::DeleteChar { .. })),
            "dx emitted DeleteChar: {:?}",
            plan.actions
        );
        assert!(
            plan.actions
                .iter()
                .all(|a| !matches!(a, PlannedAction::Operate { .. })),
            "operator survived invalid key: {:?}",
            plan.actions
        );
        assert!(matches!(
            plan.actions.last(),
            Some(PlannedAction::Move {
                motion: Motion::WordForward,
                ..
            })
        ));
        // Ex command reconstruction turned <Space> into the
        // literal text "Space".
        let plan = plan_vim(":e<Space>file<CR>", VimMode::Normal).unwrap();
        assert!(
            format!("{:?}", plan.actions).contains("e file"),
            "ex command mangled: {:?}",
            plan.actions
        );
        // A count before insert repeats the inserted text.
        let plan = plan_vim("3ihello<Esc>", VimMode::Normal).unwrap();
        let inserted: String = plan
            .actions
            .iter()
            .filter_map(|a| match a {
                PlannedAction::InsertText(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(inserted, "hellohellohello");
    }

    #[test]
    fn proof25_tsquery_predicate_backtracks() {
        use crate::syntax_tree::parse;
        use crate::tsquery::{parse_query, run_query};
        // Child matching bound @x to the first identifier and
        // predicate failure discarded the whole root instead
        // of trying the next assignment.
        let text = "a b";
        let query = parse_query("((root (identifier) @x) (#eq? @x \"b\"))").unwrap();
        let tree = parse(text).unwrap();
        let (matches, _) = run_query(&query, &tree, text);
        assert_eq!(matches.len(), 1, "predicate did not backtrack");
        let cap = &matches[0].captures[0];
        assert_eq!(&text[cap.start..cap.end], "b");
    }

    // ---- links / reservoir ----

    #[test]
    fn proof25_links_unsafe_false_clean_and_host() {
        use crate::links::{audit_links, host_of};
        // A label past the 8,192-byte closing-bracket scan
        // made the construct silently unrecognised with
        // truncated=false; an unmatched backtick put the
        // rest of the line in code-span state forever. Both
        // reported clean over a javascript: target.
        let long = format!("[{}](javascript:alert)\n", "a".repeat(9_000));
        let report = audit_links(&long);
        assert!(
            !report.is_clean() || report.truncated,
            "long-label unsafe link reported clean"
        );
        let report = audit_links("` [x](javascript:alert)\n");
        assert!(!report.is_clean(), "unmatched backtick hid unsafe link");
        // host_of invented host "https" for the backslash
        // form instead of the real authority (or None).
        let host = host_of(r"https:\\evil.example/x");
        assert_ne!(host.as_deref(), Some("https"));
        assert!(
            host.is_none() || host.as_deref() == Some("evil.example"),
            "unexpected host {host:?}"
        );
    }

    #[test]
    fn proof25_weighted_reservoir_extreme_weights() {
        use crate::leap22_models::weighted_sample;
        // Key (1-rng)^(1/weight): at 1e-300 weights the
        // exponent overflows and every key is 0; at 1e300
        // every key rounds to 1. Ties kept incumbents, so
        // the sample was deterministically the first five
        // despite 100x weight ratios.
        let items: Vec<usize> = (0..100).collect();
        let tiny: Vec<f64> = (0..100).map(|i| 1e-300 * (i as f64 + 1.0)).collect();
        let sample = weighted_sample(&items, &tiny, 5, 7).unwrap();
        assert_ne!(sample, vec![0, 1, 2, 3, 4], "tiny weights collapsed");
        let huge: Vec<f64> = (0..100).map(|i| 1e300 / (i as f64 + 1.0)).collect();
        let sample = weighted_sample(&items, &huge, 5, 7).unwrap();
        assert_ne!(sample, vec![0, 1, 2, 3, 4], "huge weights collapsed");
    }

    // ---- hostile-work budgets ----

    #[test]
    fn proof25_links_bracket_flood_linear() {
        use crate::links::audit_links;
        // Every `[` rescanned up to 8,192 bytes for a `]`:
        // quadratic in the 1 MiB scan cap.
        let t = Instant::now();
        let _ = audit_links(&"[".repeat(120_000));
        assert_fast(t, "links bracket flood");
    }

    #[test]
    fn proof25_brackets_repair_insert_closers_linear() {
        use crate::brackets::{repair, DiagnoseOptions, RepairStrategy};
        // Each stray `]` searched the whole 4,096-deep stack
        // for a `[`; the edit cap truncated edits but not
        // the simulation work.
        let text = "(".repeat(4096) + &"]".repeat(500_000);
        let t = Instant::now();
        let _ = repair(
            &text,
            &DiagnoseOptions::default(),
            RepairStrategy::InsertClosers,
        );
        assert_fast(t, "brackets repair flood");
    }

    #[test]
    fn proof25_regex_class_clone_charged() {
        use crate::regex_nfa::Regex;
        // Repeat expansion cloned the 512-item class into
        // every predicate instruction without charging the
        // clone size: tens of millions of items from a
        // ~1.5 KB pattern, inside every stated budget.
        let pattern = format!("([{}]{{1000}}){{40}}", "a-a".repeat(512));
        let t = Instant::now();
        let result = Regex::new(&pattern);
        assert_fast(t, "regex class clone");
        assert!(result.is_err(), "class-clone expansion accepted");
    }

    #[test]
    fn proof25_snippet_transform_aggregate_budget() {
        use crate::snippets::{expand, SnippetContext};
        // Each transform matched the whole 64 KiB variable;
        // 400 of them in one body did ~26M char steps
        // with no aggregate budget and no warning.
        let mut ctx = SnippetContext::new();
        ctx.set("VAR", "a".repeat(65_536));
        let body = "${VAR/^a+$//}".repeat(400);
        let t = Instant::now();
        let out = expand(&body, &ctx);
        assert_fast(t, "snippet transform flood");
        assert!(
            !out.warnings.is_empty(),
            "transform flood silently accepted"
        );
    }

    #[test]
    fn proof25_snippet_regex_class_scan_charged() {
        use crate::snippet_regex::apply_transform;
        // Class scans (1,364 ranges, fold variants) were
        // charged one VM step per input position, so the
        // documented step budget never tripped.
        let pattern = format!("[{}]", "a-a".repeat(1364));
        let input = "Σ".repeat(32_768);
        let t = Instant::now();
        let result = apply_transform(&pattern, "", "i", &input);
        assert_fast(t, "snippet_regex class scan");
        assert!(result.is_err(), "class scan escaped step budget");
    }

    #[test]
    fn proof25_tsquery_predicates_charged() {
        use crate::syntax_tree::parse;
        use crate::tsquery::{parse_query, run_query};
        // 4,000 predicates per match were evaluated with no
        // step charge: ~80M checks, truncated=false.
        let mut q = String::from("((identifier) @x");
        for _ in 0..4_000 {
            q.push_str(" (#eq? @x \"a\")");
        }
        q.push_str(" (#eq? @x \"b\"))");
        let text = "a ".repeat(20_000);
        let query = parse_query(&q).unwrap();
        let tree = parse(&text).unwrap();
        let t = Instant::now();
        let (_, report) = run_query(&query, &tree, &text);
        assert_fast(t, "tsquery predicate flood");
        assert!(report.truncated, "predicate flood not truncated");
    }

    #[test]
    fn proof25_models_byte_budgets() {
        use crate::leap22_models::{simhash_weighted, MarkovChain, MinHash};
        // train_tokens cloned every token before any byte
        // check; simhash hashed feature bytes x count;
        // MinHash budgeted shingles x k, not bytes x k.
        let big = "x".repeat(10_000);
        let tokens: Vec<&str> = vec![big.as_str(); 50_000];
        let mut chain = MarkovChain::new(1, 0.1).unwrap();
        let t = Instant::now();
        assert!(chain.train_tokens(&tokens).is_err(), "train_tokens bytes");
        assert_fast(t, "train_tokens byte flood");

        let feat = "y".repeat(50_000);
        let features: Vec<(&str, f64)> = vec![(feat.as_str(), 1.0); 20_000];
        let t = Instant::now();
        assert!(simhash_weighted(&features, 7).is_err(), "simhash bytes");
        assert_fast(t, "simhash byte flood");

        let shingles = vec!["z".repeat(1_000_000)];
        let t = Instant::now();
        assert!(
            MinHash::from_shingles(&shingles, 1024, 7).is_err(),
            "minhash bytes x k"
        );
        assert_fast(t, "minhash byte flood");
    }

    #[test]
    fn proof25_markov_scoring_linear() {
        use crate::leap22_models::MarkovChain;
        // log_probability re-summed all successor counts per
        // scored token: vocab x tokens work. Proof24 fixed
        // the same shape in generate; scoring was missed.
        let mut train: Vec<String> = Vec::new();
        for i in 0..20_000 {
            train.push("aa".into());
            train.push(format!("tok{i}"));
        }
        let refs: Vec<&str> = train.iter().map(|s| s.as_str()).collect();
        let mut chain = MarkovChain::new(1, 0.1).unwrap();
        chain.train_tokens(&refs).unwrap();
        let score: Vec<&str> = (0..40_000)
            .map(|i| if i % 2 == 0 { "aa" } else { "tok0" })
            .collect();
        let t = Instant::now();
        let _ = chain.log_probability_tokens(&score).unwrap();
        assert_fast(t, "markov scoring");
    }

    #[test]
    fn proof25_schema_infer_and_validate_linear() {
        use crate::leap17::parse_json;
        use crate::leap23_schema::{infer_schema, validate};
        // Infer collected all distinct scalars pairwise with
        // no early exit past enum_max_distinct; validate did
        // a linear instance lookup per declared property.
        let distinct = format!(
            "[{}]",
            (0..2_000)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let sample = parse_json(&distinct).unwrap();
        let t = Instant::now();
        let _ = infer_schema(&[sample]).unwrap();
        assert_fast(t, "schema infer distinct");

        let n = 12_000;
        let props: Vec<String> = (0..n)
            .map(|i| format!("\"p{i}\":{{\"type\":\"integer\"}}"))
            .collect();
        let schema = parse_json(&format!("{{\"properties\":{{{}}}}}", props.join(","))).unwrap();
        let inst: Vec<String> = (0..n).rev().map(|i| format!("\"p{i}\":{i}")).collect();
        let instance = parse_json(&format!("{{{}}}", inst.join(","))).unwrap();
        let t = Instant::now();
        let report = validate(&schema, &instance).unwrap();
        assert_fast(t, "schema validate wide");
        assert!(report.valid);
    }

    #[test]
    fn proof25_quickfix_long_line_linear() {
        use crate::quickfix::parse_output;
        // Every `: error:` candidate cloned the whole
        // remaining message before the location was rejected:
        // quadratic in line length, no line-byte cap.
        let line = ": error: x".repeat(300_000);
        let t = Instant::now();
        let _ = parse_output(&line);
        assert_fast(t, "quickfix long line");
    }

    #[test]
    fn proof25_analysis_preview_replacement_bounded() {
        use crate::Document;
        use std::path::PathBuf;
        // Stored preview entries cloned the full replacement
        // (500 x 8 MiB) before display truncation to 1 KiB.
        let d = Document::from_path(PathBuf::from("a.txt"), "x ".repeat(500));
        let replacement = "y".repeat(8_000_000);
        let t = Instant::now();
        let preview = d.preview_replace_all("x", &replacement, true, false);
        assert_fast(t, "analysis preview clone");
        assert_eq!(preview.total_matches, 500);
        assert!(preview.entries.iter().all(|e| e.replacement.len() <= 1024));
    }
}
