//! Proof round 23 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof22 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix.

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
    fn proof23_fingerprint_spaced_digest_params_redacted() {
        use crate::leap22::fingerprint_message;
        // Spaced parameter assignments (`response = <secret>`)
        // ended the auth-parameter state at the bare key token,
        // so the value passed through (proof22 candidate).
        let s = secret();
        for msg in [
            format!("Authorization: Digest username = alice, response = {s}"),
            format!("Digest response = {s}"),
            format!("Authorization: Digest username= {s}"),
            format!("Authorization: Digest response= {s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "spaced digest leaked: {fp}");
            assert!(!fp.contains("alice"), "digest username leaked: {fp}");
        }
    }

    #[test]
    fn proof23_fingerprint_quoted_multiword_secret_redacted() {
        use crate::leap22::fingerprint_message;
        // A quoted secret containing a space: only the first
        // whitespace token was redacted, the rest of the
        // quoted value passed through verbatim.
        let s = secret();
        for msg in [
            format!("password=\"{s} tailword\""),
            format!("password: \"{s} tailword\""),
            format!("password = \"{s} tailword\""),
            format!("Authorization: Bearer \"{s} tailword\""),
            format!("api_key='{s} tailword'"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(
                !fp.contains("hunter") && !fp.contains("tailword"),
                "quoted multiword secret leaked: {fp}"
            );
        }
    }

    #[test]
    fn proof23_fingerprint_private_and_keyfile_keys_redacted() {
        use crate::leap22::fingerprint_message;
        // `private=`, `ssh_key=` and friends matched no
        // sensitive-key word (only privatekey/signingkey/…
        // compounds were known).
        let s = secret();
        for key in [
            "private",
            "ssh_key",
            "gpg_key",
            "deploy_key",
            "rsa_key",
            "host_key",
            "pin",
            "user_pin",
        ] {
            let fp = fingerprint_message(&format!("{key}={s}"));
            assert!(!fp.contains("hunter"), "{key} leaked: {fp}");
        }
    }

    #[test]
    fn proof23_fingerprint_jwt_punctuation_and_padding_redacted() {
        use crate::leap22::fingerprint_message;
        // A JWT followed by sentence punctuation, wrapped in
        // parens, or carrying base64 `=` padding failed the
        // exact three-segment charset check and leaked.
        let jwt = format!(
            "{}.{}.{}",
            format!("{}{}", "eyJ", "hbGciOiJIUzI1NiJ9"),
            format!("{}{}", "eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0"),
            format!("{}{}", "hunter", "2x9qsignaturepart")
        );
        for msg in [
            format!("token {jwt}, rejected"),
            format!("token {jwt}."),
            format!("token ({jwt}) rejected"),
            format!("token {jwt}= rejected"),
            format!("token {jwt}==; rejected"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "jwt variant leaked: {fp}");
            assert!(!fp.contains("eyj"), "jwt header leaked: {fp}");
        }
    }

    #[test]
    fn proof23_fingerprint_email_variants_redacted() {
        use crate::leap22::fingerprint_message;
        // IP-literal domains, internationalised domains and
        // single-label (intranet) domains were not email-like
        // enough, so the local part passed through.
        for msg in [
            "mail alice@[127.0.0.1] failed",
            "mail alice@m\u{fc}nchen.de failed",
            "mail alice@mailhost failed",
            "user=alice@mailhost",
        ] {
            let fp = fingerprint_message(msg);
            assert!(!fp.contains("alice"), "email variant leaked: {fp}");
        }
    }

    // ---- LSP / agent false-ready ----

    fn lsp_client() -> (
        crate::lsp::LspClient,
        std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        std::sync::mpsc::Sender<Result<crate::lsp::Json, String>>,
    ) {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let written = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = std::sync::mpsc::channel();
        let client = crate::lsp::LspClient::from_transport(Box::new(Shared(written.clone())), rx);
        (client, written, tx)
    }

    #[test]
    fn proof23_lsp_all_malformed_diagnostics_do_not_clear() {
        use crate::lsp::Json;
        // An explicit diagnostics array whose entries are ALL
        // malformed still replaced (cleared) the stored set:
        // the proof22 false all-clear, one level down.
        let (mut client, _written, tx) = lsp_client();
        let publish = |body: &str| {
            Json::parse(&format!(
                r#"{{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{body}}}"#
            ))
            .unwrap()
        };
        tx.send(Ok(publish(
            r#"{"uri":"file:///a.rs","diagnostics":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"message":"boom","severity":1}]}"#,
        )))
        .unwrap();
        client.poll();
        assert_eq!(client.diagnostics_for("file:///a.rs").len(), 1);
        for body in [
            r#"{"uri":"file:///a.rs","diagnostics":[42,null,"x"]}"#,
            r#"{"uri":"file:///a.rs","diagnostics":[{"message":"no range"}]}"#,
            r#"{"uri":"file:///a.rs","diagnostics":[{"range":{"start":{"line":2,"character":0},"end":{"line":1,"character":0}},"message":"backwards"}]}"#,
        ] {
            tx.send(Ok(publish(body))).unwrap();
            client.poll();
            assert_eq!(
                client.diagnostics_for("file:///a.rs").len(),
                1,
                "all-malformed publish cleared diagnostics: {body}"
            );
        }
        // Guard: an explicit empty array still clears.
        tx.send(Ok(publish(r#"{"uri":"file:///a.rs","diagnostics":[]}"#)))
            .unwrap();
        client.poll();
        assert_eq!(client.diagnostics_for("file:///a.rs").len(), 0);
    }

    #[test]
    fn proof23_agent_ts_query_parse_refusal_audited() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::{Document, Editor};
        // ts_query_tab propagated the syntax-tree parse
        // refusal with no audit entry at all (proof22
        // candidate): the refusal was invisible in the log
        // every other refusal lands in.
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path(
            std::path::PathBuf::from("/tmp/big.rs"),
            "x".repeat(2_000_001),
        );
        let perms = AgentPermissions {
            can_read_body: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor, perms);
        assert!(api
            .ts_query_tab(0, "(identifier) @x", 1_700_000_000)
            .is_err());
        assert!(
            api.audit()
                .iter()
                .any(|e| e.action == "ts_query_tab" && !e.ok),
            "ts_query refusal not audited: {:?}",
            api.audit()
        );
    }

    // ---- snippets ----

    #[test]
    fn proof23_snippet_variable_transform_brace_quantifier() {
        use crate::snippets::{expand, SnippetContext};
        // find_construct_end treated the `}` of a regex
        // `{m,n}` quantifier as the construct close, so any
        // transform regex with a brace quantifier was
        // inserted literally with a warning.
        let mut ctx = SnippetContext::new();
        ctx.set("TM_FILENAME", "main.rs");
        let out = expand(r"${TM_FILENAME/(.*)\.(\w{2,4})$/$2/}", &ctx);
        assert_eq!(out.text, "rs", "warnings: {:?}", out.warnings);
        ctx.set("TM_FILENAME", "main.txt");
        let out = expand(r"${TM_FILENAME/.*\.(\w{3})$/$1/}", &ctx);
        assert_eq!(out.text, "txt", "warnings: {:?}", out.warnings);
        let out = expand(r"${TM_FILENAME/.*\.(\w{2,})$/$1/}", &ctx);
        assert_eq!(out.text, "txt", "warnings: {:?}", out.warnings);
    }

    #[test]
    fn proof23_snippet_tabstop_transform_brace_quantifier() {
        use crate::snippets::{expand, SnippetContext};
        let ctx = SnippetContext::new();
        let out = expand(r"${1:main.rs} ${1/.*\.(\w{2,4})$/$1/}", &ctx);
        assert_eq!(out.text, "main.rs rs", "warnings: {:?}", out.warnings);
    }

    #[test]
    fn proof23_snippet_placeholder_default_brace_quantifier() {
        use crate::snippets::{expand, SnippetContext};
        // A placeholder default containing `{2,3}` closed
        // the construct at the quantifier's `}`.
        let ctx = SnippetContext::new();
        let out = expand("${1:a{2,3}b} end", &ctx);
        assert_eq!(out.text, "a{2,3}b end", "warnings: {:?}", out.warnings);
    }

    // ---- patch ----

    fn apply(patch_text: &str, text: &str) -> Result<crate::patch::ApplyOutcome, String> {
        let patch = crate::patch::parse_patch(patch_text)?;
        crate::patch::apply_patch(text, &patch.files[0], crate::patch::ApplyOptions::default())
    }

    #[test]
    fn proof23_patch_context_hunk_unterminated_file() {
        // The old side has no `\ No newline` marker, i.e. it
        // asserts the final line is terminated. Applying to
        // an unterminated file silently ADDED the newline
        // and reported success (the marker-present direction
        // was already validated; this one was not).
        let patch = "--- a/f\n+++ b/f\n@@ -1 +1 @@\n one\n";
        assert!(apply(patch, "one").is_err(), "added final newline silently");
        // Guard: terminated file applies cleanly.
        assert_eq!(apply(patch, "one\n").unwrap().text, "one\n");
    }

    #[test]
    fn proof23_patch_replace_final_line_unterminated() {
        let patch = "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-one\n+two\n";
        assert!(apply(patch, "one").is_err());
        let delete = "--- a/f\n+++ b/f\n@@ -1,2 +1 @@\n a\n-one\n";
        assert!(apply(delete, "a\none").is_err());
        // Guard: with the marker, the same shapes apply and
        // keep the file unterminated.
        let marked = "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-one\n\\ No newline at end of file\n+two\n\\ No newline at end of file\n";
        assert_eq!(apply(marked, "one").unwrap().text, "two");
    }

    #[test]
    fn proof23_patch_mode_and_copy_headers_refused() {
        // Git mode changes and copies were skipped as
        // preamble: the patch applied cleanly and the
        // executable-bit change / copy silently vanished.
        // Binary and combined diffs are refused by name;
        // these must be too (FilePatch cannot carry them).
        let mode = "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n--- a/run.sh\n+++ b/run.sh\n@@ -1 +1 @@\n-echo a\n+echo b\n";
        assert!(
            crate::patch::parse_patch(mode).is_err(),
            "mode change dropped"
        );
        let copy = "diff --git a/a b/b\nsimilarity index 100%\ncopy from a\ncopy to b\n";
        assert!(crate::patch::parse_patch(copy).is_err(), "copy dropped");
        // Guard: `new file mode` accompanies a creation the
        // ---/dev/null hunk already represents; still parses.
        let new_file = "diff --git a/new b/new\nnew file mode 100644\n--- /dev/null\n+++ b/new\n@@ -0,0 +1 @@\n+hi\n";
        assert!(crate::patch::parse_patch(new_file).is_ok());
    }

    // ---- workspace restore planning ----

    fn desired(path: &str, recovery_bytes: Option<usize>) -> crate::workspace::DesiredTab {
        crate::workspace::DesiredTab {
            path: path.to_string(),
            cursor: 0,
            scroll_line: 0,
            pinned: false,
            recovery_bytes,
            saved_mtime: None,
            saved_size: None,
            last_active: 0,
        }
    }

    fn fact(path: &str, exists: bool, readable: bool) -> crate::workspace::DiskFact {
        crate::workspace::DiskFact {
            path: path.to_string(),
            exists,
            size: 10,
            mtime: 0,
            is_directory: false,
            readable,
        }
    }

    #[test]
    fn proof23_workspace_dedupe_to_dropped_tab_opens() {
        use crate::workspace::{plan_restore, RestoreAction, RestoreOptions};
        // Tab 0's recovery is over cap (dropped); tab 1 is a
        // clean duplicate of the same path. It deduped to
        // tab 0, which never loads: the file silently never
        // opened at all.
        let tabs = vec![desired("/a", Some(10)), desired("/a", None)];
        let facts = vec![fact("/a", true, true)];
        let opts = RestoreOptions {
            max_recovery_bytes: 5,
            ..Default::default()
        };
        let plan = plan_restore(&tabs, &facts, &opts);
        assert!(matches!(
            plan.actions[0],
            RestoreAction::DropRecoveryTooLarge { tab: 0, .. }
        ));
        assert!(
            matches!(
                plan.actions[1],
                RestoreAction::Open { tab: 1 } | RestoreAction::DeferLazy { tab: 1 }
            ),
            "clean duplicate deduped to a dropped tab: {:?}",
            plan.actions
        );
    }

    #[test]
    fn proof23_workspace_dedupe_to_skipped_tab_reclassified() {
        use crate::workspace::{plan_restore, RestoreAction, RestoreOptions};
        // Same shape via skip paths: the first tab is
        // skipped (missing / unreadable), so a duplicate
        // must be classified on its own merits, not deduped
        // to a tab that will never load.
        let tabs = vec![desired("/gone", None), desired("/gone", None)];
        let facts = vec![fact("/gone", false, true)];
        let plan = plan_restore(&tabs, &facts, &RestoreOptions::default());
        assert!(matches!(
            plan.actions[0],
            RestoreAction::SkipMissing { tab: 0 }
        ));
        assert!(
            matches!(plan.actions[1], RestoreAction::SkipMissing { tab: 1 }),
            "duplicate deduped to skipped tab: {:?}",
            plan.actions
        );
        let tabs = vec![desired("/dir", None), desired("/dir", None)];
        let facts = vec![fact("/dir", true, false)];
        let plan = plan_restore(&tabs, &facts, &RestoreOptions::default());
        assert!(matches!(
            plan.actions[1],
            RestoreAction::SkipUnreadable { tab: 1 }
        ));
        // Guard: a duplicate of a tab that does open still
        // dedupes to it.
        let tabs = vec![desired("/a", None), desired("/a", None)];
        let facts = vec![fact("/a", true, true)];
        let plan = plan_restore(&tabs, &facts, &RestoreOptions::default());
        assert!(matches!(
            plan.actions[1],
            RestoreAction::Dedupe {
                tab: 1,
                kept_tab: 0
            }
        ));
    }

    // ---- undo tree ----

    fn big_tree_with_appends() -> crate::undo_tree::UndoTree {
        let root = "x".repeat(1_000_000);
        let mut tree = crate::undo_tree::UndoTree::new(&root, 0).unwrap();
        for i in 0..100 {
            tree.commit(1_000_000 + i, "", "y", "append", i as i64)
                .unwrap();
        }
        tree
    }

    #[test]
    fn proof23_undo_roundtrip_many_eof_appends() {
        // A legitimately built tree (1 MiB root + 100 EOF
        // appends) failed serialize->deserialize: goto
        // charged the full text length per delta
        // (100 x 1 MiB > 64 MiB replay budget) although each
        // append memmoves ~no tail. The module invariant is
        // that a legitimately built tree always round-trips.
        let tree = big_tree_with_appends();
        let restored = crate::undo_tree::UndoTree::deserialize(&tree.serialize())
            .expect("legitimate tree must round-trip");
        assert_eq!(restored.text().len(), 1_000_100);
    }

    #[test]
    fn proof23_undo_goto_and_text_at_eof_appends() {
        let mut tree = big_tree_with_appends();
        let tip = tree.current();
        assert_eq!(tree.text_at(tip).unwrap().len(), 1_000_100);
        tree.goto(0).expect("goto root over EOF appends");
        assert_eq!(tree.text().len(), 1_000_000);
        tree.goto(tip).expect("goto tip over EOF appends");
        assert_eq!(tree.text().len(), 1_000_100);
    }

    // ---- folding ----

    #[test]
    fn proof23_folding_indent_monotonic_linear() {
        use crate::folding::compute_folds;
        use crate::Document;
        // Monotonically indented file: every line's
        // extension scan walked to EOF and recomputed
        // indent() (itself O(line)) per visit — cubic in
        // lines, superlinear in input bytes.
        let mut text = String::new();
        for i in 0..4_000usize {
            text.push_str(&"\t".repeat(i / 4));
            text.push_str(&" ".repeat(i % 4));
            text.push_str("x\n");
        }
        let doc = Document::from_path(std::path::PathBuf::from("x.py"), text);
        let t = Instant::now();
        let folds = compute_folds(&doc);
        assert_fast(t, "indent folds monotonic");
        assert!(
            folds
                .iter()
                .any(|f| f.start_line == 0 && f.end_line == 3_999),
            "outermost indent fold missing: {} folds",
            folds.len()
        );
    }

    #[test]
    fn proof23_folding_prune_follows_unique_fingerprint() {
        use crate::folding::{FoldKind, FoldRange, FoldState};
        // Lines inserted above: a DIFFERENT block now starts
        // at the collapsed line, and the collapsed block
        // (same fingerprint) sits further down. prune kept
        // the line and overwrote the fingerprint, silently
        // folding the neighbour block.
        let range = |start_line: usize, fingerprint: u64| FoldRange {
            start_line,
            end_line: start_line + 3,
            level: 0,
            kind: FoldKind::Brace,
            fingerprint,
        };
        let mut state = FoldState::new();
        state.set_collapsed([(10, 111)]);
        state.prune(&[range(10, 222), range(15, 111)]);
        assert!(state.is_collapsed(15), "did not follow fingerprint");
        assert!(!state.is_collapsed(10), "folded the neighbour block");
        // Guard: start line edited, no fingerprint match
        // anywhere: the fold stays at its line.
        let mut state = FoldState::new();
        state.set_collapsed([(10, 111)]);
        state.prune(&[range(10, 222)]);
        assert!(state.is_collapsed(10));
    }

    // ---- multicursor ----

    #[test]
    fn proof23_multicursor_select_all_keeps_primary_occurrence() {
        use crate::multicursor::MultiCursor;
        use crate::Document;
        // Primary selection `aa` at offset 1 in `aaa` is not
        // on the greedy scan grid (0..2); select-all silently
        // moved the primary to 0..2 and discarded the user's
        // actual selection. Doc: "the original selection
        // stays primary."
        let mut doc = Document::from_path(std::path::PathBuf::from("x.txt"), "aaa".to_string());
        doc.anchor = 1;
        doc.cursor = 3;
        let mut mc = MultiCursor::from_doc(&doc);
        mc.select_all_occurrences(&mut doc);
        assert_eq!(mc.primary().range(), (1, 3), "primary occurrence lost");
        // Guard: an on-grid primary stays primary among all.
        let mut doc =
            Document::from_path(std::path::PathBuf::from("x.txt"), "aa aa aa".to_string());
        doc.anchor = 3;
        doc.cursor = 5;
        let mut mc = MultiCursor::from_doc(&doc);
        assert_eq!(mc.select_all_occurrences(&mut doc), 3);
        assert_eq!(mc.primary().range(), (3, 5));
        assert_eq!(mc.primary_index(), 1);
    }

    #[test]
    fn proof23_multicursor_select_all_over_cap_selects_capped_set() {
        use crate::multicursor::{MultiCursor, MAX_SELECTIONS};
        use crate::Document;
        // More occurrences than MAX_SELECTIONS: the whole
        // operation was abandoned and the old single
        // selection kept, instead of selecting the capped
        // set the cap exists to bound.
        let mut doc = Document::from_path(std::path::PathBuf::from("x.txt"), "a ".repeat(9_000));
        doc.anchor = 0;
        doc.cursor = 1;
        let mut mc = MultiCursor::from_doc(&doc);
        let count = mc.select_all_occurrences(&mut doc);
        assert_eq!(count, MAX_SELECTIONS);
        assert_eq!(mc.primary().range(), (0, 1));
    }

    // ---- session / structured scaling ----

    #[test]
    fn proof23_session_encode_folds_bounded_scan() {
        use crate::session::{SessionState, TabState};
        // encode_folds cloned and sorted the whole folds
        // vec before truncating to the 4096 cap: a
        // hand-built state with millions of folds paid a
        // full sort to keep 4096. Mirror decode_folds'
        // collection bound: only the first 4x-cap entries
        // are considered (real collapsed sets arrive sorted
        // by line, so the smallest lines are first anyway).
        let mut folds: Vec<(usize, u64)> = (10_000..30_000).map(|line| (line, 1)).collect();
        folds.push((1, 7));
        folds.push((2, 8));
        let state = SessionState {
            tabs: vec![TabState {
                path: Some(std::path::PathBuf::from("/a")),
                cursor: 0,
                scroll_line: 0,
                recovery: None,
                folds,
                selections: Vec::new(),
                primary_selection: 0,
            }],
            ..Default::default()
        };
        let text = state.serialize();
        assert!(
            !text.contains(",1:7") && !text.contains("\t1:7"),
            "fold past the scan bound was considered"
        );
        assert!(
            text.contains("10000:1"),
            "smallest scanned fold kept: {text}"
        );
    }

    #[test]
    fn proof23_structured_collect_dupes_wide_array_linear() {
        use crate::structured::JsonValue;
        // collect_dupes pushed a work item AND a formatted
        // segment String per child, leaves included: a wide
        // forged array allocated a String per element just
        // to learn there are no duplicate keys.
        let value = JsonValue::Array(vec![JsonValue::Null; 3_000_000]);
        let t = Instant::now();
        let dupes = value.duplicate_key_paths();
        assert_fast(t, "collect_dupes wide array");
        assert!(dupes.is_empty());
    }

    // ---- merge3 ----

    #[test]
    fn proof23_merge3_trailing_newline_vs_appended_line() {
        use crate::merge3::{merge3, MergeOptions};
        // Ours only removed the final newline; theirs
        // appended a terminated line. The clean merge
        // applied ours' EOF change at the NEW end of file,
        // silently eating theirs' terminator.
        let out = merge3("a\n", "a", "a\nb\n", &MergeOptions::default()).unwrap();
        assert_eq!(out.text, "a\nb\n", "conflicts: {:?}", out.conflicts.len());
        // Symmetric: theirs removed the newline, ours
        // appended a terminated line.
        let out = merge3("a\n", "a\nb\n", "a", &MergeOptions::default()).unwrap();
        assert_eq!(out.text, "a\nb\n");
        // Guard: plain trailing-newline removal still wins
        // when the other side did not append.
        let out = merge3("a\n", "a", "a\n", &MergeOptions::default()).unwrap();
        assert_eq!(out.text, "a");
    }
    // ---- second batch: late audit handoffs ----

    #[test]
    fn proof23_fingerprint_unknown_auth_schemes_redacted() {
        use crate::leap22::fingerprint_message;
        // Schemes outside the known list (Token, ApiKey,
        // HMAC are common real ones): the scheme word was
        // redacted as if it were the secret and the actual
        // credential after it passed through.
        let s = secret();
        for msg in [
            format!("Authorization: Token {s}"),
            format!("Authorization=Token {s}"),
            format!("Authorization: ApiKey {s}"),
            format!("Authorization: HMAC {s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "unknown scheme leaked: {fp}");
        }
    }

    #[test]
    fn proof23_fingerprint_comma_joined_pairs_redacted() {
        use crate::leap22::fingerprint_message;
        // Comma-joined pairs in one whitespace-free token
        // never reached the pair scanner (only &, ;, ?, #
        // triggered it), and the first-separator split saw
        // only the innocent first key.
        let s = secret();
        for msg in [
            format!("user=alice,password={s}"),
            format!("{{user:alice,password:{s}}}"),
            format!("a=1,api_key={s},b=2"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "comma pair leaked: {fp}");
        }
    }

    #[test]
    fn proof23_fingerprint_pass_jwt_csrf_keys_redacted() {
        use crate::leap22::fingerprint_message;
        // Bare `pass` matched only as a suffix of a longer
        // key; jwt/csrf/xsrf were unknown (`jwt=<jwt>` also
        // defeated the bare-JWT mask, which needs eyJ at
        // the token start).
        let s = secret();
        for key in ["pass", "jwt", "csrf", "xsrf", "csrf_token"] {
            let fp = fingerprint_message(&format!("{key}={s}"));
            assert!(!fp.contains("hunter"), "{key} leaked: {fp}");
        }
    }

    #[test]
    fn proof23_leap22_json_log_malformed_values_not_structured() {
        use crate::leap22::parse_log;
        // Scalar values were taken as raw text with no
        // validation and nested brackets matched by depth
        // only: malformed JSON presented as a clean
        // structured Error record with no diagnostics.
        for line in [
            r#"{"level":"error","msg":"boom","x":}"#,
            r#"{"level":"error","msg":"boom","x":nul}"#,
            r#"{"level":"error","msg":"boom","x":{]}"#,
            r#"{"level":"error","msg":"boom","x":01}"#,
        ] {
            let out = parse_log(line, 2026).unwrap();
            assert_eq!(out.records.len(), 1);
            assert!(
                out.records[0].message != "boom" || !out.diagnostics.is_empty(),
                "malformed JSON presented as structured: {line} -> {:?}",
                out.records[0]
            );
        }
        // Guard: well-formed scalars still parse structured.
        let out = parse_log(
            r#"{"level":"error","msg":"boom","x":1.5e3,"y":true,"z":null}"#,
            2026,
        )
        .unwrap();
        assert_eq!(out.records[0].message, "boom");
    }

    #[test]
    fn proof23_lsp_disabled_bare_command_not_runnable() {
        use crate::lsp::{parse_code_actions, Json};
        // A bare-Command-shaped item carrying `disabled`
        // skipped the disabled handling (literal branch
        // only) and became runnable.
        let result =
            Json::parse(r#"[{"title":"Fix","command":"fix.it","disabled":{"reason":"no"}}]"#)
                .unwrap();
        let parsed = parse_code_actions(&result).unwrap();
        assert_eq!(parsed.actions.len(), 1);
        assert!(
            parsed.actions[0].disabled_reason.is_some(),
            "disabled bare command became runnable"
        );
    }

    #[test]
    fn proof23_agent_read_gate_refusals_audited() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::Editor;
        // can_read-gated &mut verbs audited successes and
        // content refusals but left no trail on permission
        // denial, so the audit falsely showed no attempt.
        let perms = AgentPermissions {
            can_read: false,
            ..Default::default()
        };
        let mut api = AgentApi::new(Editor::new(), perms);
        let now = 1_700_000_000;
        assert!(api.emmet_expand("div", now).is_err());
        assert!(api.fuzzy_rank_tabs("x", now).is_err());
        assert!(api.quickfix_parse("x", now).is_err());
        assert!(api.keymap_plan("default", "x", now).is_err());
        assert!(api.macro_plan("", "x", 1, now).is_err());
        for action in [
            "emmet_expand",
            "fuzzy_rank_tabs",
            "quickfix_parse",
            "keymap_plan",
            "macro_plan",
        ] {
            assert!(
                api.audit().iter().any(|e| e.action == action && !e.ok),
                "{action} refusal not audited: {:?}",
                api.audit()
            );
        }
    }

    #[test]
    fn proof23_agent_transform_noop_preserves_selection() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::{Document, Editor};
        // Document-scoped transform verbs collapsed the
        // selection before delegating and never restored
        // it, even when nothing changed (selection loss is
        // not undoable).
        let mut editor = Editor::new();
        editor.tabs[0] =
            Document::from_path(std::path::PathBuf::from("/tmp/a.txt"), "a\nb\n".into());
        editor.tabs[0].anchor = 0;
        editor.tabs[0].cursor = 2;
        let perms = AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor, perms);
        let now = 1_700_000_000;
        assert_eq!(api.trim_trailing_whitespace(0, true, now).unwrap(), 0);
        assert_eq!(
            (api.editor.tabs[0].anchor, api.editor.tabs[0].cursor),
            (0, 2),
            "no-op trim destroyed the selection"
        );
        assert_eq!(api.remove_duplicate_lines(0, true, now).unwrap(), 0);
        assert_eq!(
            (api.editor.tabs[0].anchor, api.editor.tabs[0].cursor),
            (0, 2),
            "no-op dedupe destroyed the selection"
        );
    }

    #[test]
    fn proof23_structured_validate_json_dupe_truncation_reported() {
        use crate::structured::validate_json;
        // 201 duplicates: only 200 paths retained, but the
        // report claimed truncated=false because the sink
        // never saw a 201st diagnostic.
        let mut text = String::from("{");
        for i in 0..202 {
            if i > 0 {
                text.push(',');
            }
            text.push_str("\"d\":1");
        }
        text.push('}');
        let report = validate_json(&text);
        assert_eq!(report.stats.duplicate_keys, 201);
        assert!(report.truncated, "dropped duplicate diagnostics unreported");
    }

    #[test]
    fn proof23_structured_xml_doctype_and_declaration_garbage() {
        use crate::structured::check_xml;
        // DOCTYPE was skipped blindly to '>' (no whitespace
        // + name, no char validation) and the XML
        // declaration's pseudo-attributes were unchecked.
        for text in [
            "<!DOCTYPE><a/>",
            "<!DOCTYPE a [\u{1}]><a/>",
            "<?xml foo?><a/>",
            "<?xml?><a/>",
        ] {
            assert!(
                !check_xml(text).valid,
                "garbage accepted as valid: {text:?}"
            );
        }
        // Guards: real declarations still pass.
        assert!(check_xml("<?xml version=\"1.0\"?><a/>").valid);
        assert!(check_xml("<!DOCTYPE a [ <!ENTITY x 'y'> ]><a/>").valid);
    }

    #[test]
    fn proof23_session_phantom_tab_records_do_not_starve_budgets() {
        use crate::session::SessionState;
        // Folds records for nonexistent tabs consumed the
        // total fold budget and were dropped at apply
        // time, starving the real tab's record.
        let entries: Vec<String> = (0..4096).map(|i| format!("{i}:1")).collect();
        let entries = entries.join(",");
        let mut text = String::from("crabby-text-editor-session 1\ntab\t/a\t0\t0\n");
        for idx in 120..128 {
            text.push_str(&format!("folds\t{idx}\t{entries}\n"));
        }
        text.push_str("folds\t0\t0:abc\n");
        let state = SessionState::parse(&text).unwrap();
        assert_eq!(state.tabs.len(), 1);
        assert_eq!(
            state.tabs[0].folds,
            vec![(0, 0xabc)],
            "phantom fold records starved the real tab"
        );
    }

    #[test]
    fn proof23_crdt_pending_cycle_and_impossible_dependency_refused() {
        use crate::crdt::{Crdt, Id, Integrated, Op};
        // A 2-cycle buffered forever (each waits on the
        // other), as did a dependency on seq u64::MAX / 0,
        // which can never integrate. Only self-dependency
        // was refused (proof22).
        let mut crdt = Crdt::new(9);
        let a = Id { actor: 1, seq: 1 };
        let b = Id { actor: 1, seq: 2 };
        assert_eq!(
            crdt.integrate(Op::Insert {
                id: a,
                after: Some(b),
                ch: 'a',
                ts: 1,
            }),
            Integrated::Buffered
        );
        assert_eq!(
            crdt.integrate(Op::Insert {
                id: b,
                after: Some(a),
                ch: 'b',
                ts: 2,
            }),
            Integrated::Refused,
            "dependency cycle buffered forever"
        );
        for dep in [
            Id {
                actor: 2,
                seq: u64::MAX,
            },
            Id { actor: 2, seq: 0 },
        ] {
            assert_eq!(
                crdt.integrate(Op::Insert {
                    id: Id { actor: 3, seq: 1 },
                    after: Some(dep),
                    ch: 'x',
                    ts: 3,
                }),
                Integrated::Refused,
                "impossible dependency {dep:?} buffered"
            );
        }
    }

    #[test]
    fn proof23_crdt_decode_op_huge_line_capped() {
        use crate::crdt::Crdt;
        // decode_op collected every whitespace field (and
        // scanned every digit) before any length cap: a
        // hostile wire line allocated ~16 bytes per space.
        // Guard at safe test sizes (the allocation bound
        // is not timing-observable without gigabytes); the
        // fix caps line/field length before scanning.
        let line = " ".repeat(20_000_000);
        let t = Instant::now();
        assert!(Crdt::decode_op(&line).is_none());
        assert_fast(t, "decode_op space flood");
        let line = format!("i {} 1 -1 0 97 1", "1".repeat(20_000_000));
        let t = Instant::now();
        assert!(Crdt::decode_op(&line).is_none());
        assert_fast(t, "decode_op digit flood");
    }
}
