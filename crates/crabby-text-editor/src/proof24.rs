//! Proof round 24 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof23 tree), except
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

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "crabby-editor-proof24-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    // ---- leap22 fingerprint redaction ----

    #[test]
    fn proof24_fingerprint_pem_and_bracket_quoted_secrets() {
        use crate::leap22::fingerprint_message;
        // PEM private-key blocks: the header's last word
        // cleared the pending-key state and the base64 body
        // tokens passed through. Backtick/bracket-quoted and
        // query-quoted multiword values leaked their tail:
        // only '/" armed quoted continuation, and pair
        // rewriting erased the opening quote.
        let s = secret();
        let body = format!("{}{}", "MIIEvQIBADANBg", "kqhkiG9w0BAQEFAASC");
        let pem = format!(
            "-----{} {} {} {}-----\n{body}\n-----{} {} {} {}-----",
            "BEGIN", "RSA", "PRIVATE", "KEY", "END", "RSA", "PRIVATE", "KEY"
        );
        let fp = fingerprint_message(&pem);
        assert!(!fp.contains("miievq"), "PEM body leaked: {fp}");
        for msg in [
            format!("password=`{s} tailword`"),
            format!("password=({s} tailword)"),
            format!("password=[{s} tailword]"),
            format!("https://host.example/?password=\"{s} tailword\""),
            format!("user=alice,password=\"{s} tailword\""),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(
                !fp.contains("hunter") && !fp.contains("tailword"),
                "bracket/quoted secret leaked: {fp}"
            );
        }
    }

    #[test]
    fn proof24_fingerprint_bare_key_adjacency() {
        use crate::leap22::fingerprint_message;
        // A bare sensitive key only armed redaction when the
        // next token was exactly `=` or `:`; any other shape
        // (plain adjacency, arrows, `is`) leaked the value.
        let s = secret();
        for msg in [
            format!("password {s}"),
            format!("password => {s}"),
            format!("password -> {s}"),
            format!("password is {s}"),
            format!("X-Api-Key {s}"),
            format!("Authorization-Bearer {s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "bare-key value leaked: {fp}");
        }
    }

    #[test]
    fn proof24_fingerprint_delimiter_hidden_pairs() {
        use crate::leap22::fingerprint_message;
        // Pair scanning split only on & ; , so a sensitive
        // pair behind | + or : hid behind the first,
        // non-sensitive pair; key/value concatenated with
        // - / | ( had no recognised separator at all.
        let s = secret();
        for msg in [
            format!("user=alice|password={s}"),
            format!("user=alice+password={s}"),
            format!("user=alice:password={s}"),
            format!("https://host.example/?a=1|password={s}"),
            format!("password-{s}"),
            format!("password/{s}"),
            format!("password|{s}"),
            format!("password({s})"),
            format!("Bearer,{s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "hidden pair leaked: {fp}");
        }
    }

    #[test]
    fn proof24_fingerprint_unknown_auth_schemes() {
        use crate::leap22::fingerprint_message;
        // After `Authorization:` an unlisted scheme word was
        // redacted as if it were the secret, clearing state
        // before the real credential; bare unlisted schemes
        // never armed; Digest `response:` (colon form) ended
        // parameter state.
        let s = secret();
        for msg in [
            format!("Authorization: DPoP {s}"),
            format!("Authorization: Kerberos {s}"),
            format!("Authorization: SAML {s}"),
            format!("DPoP {s}"),
            format!("Authorization: Digest response: {s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "auth scheme leaked: {fp}");
        }
    }

    #[test]
    fn proof24_fingerprint_key_code_vocabulary() {
        use crate::leap22::fingerprint_message;
        // Generic *_key / *_code keys and seed-phrase family
        // matched no sensitive-key word.
        let s = secret();
        for key in [
            "client_key",
            "tls_key",
            "hmac_key",
            "license_key",
            "service_account_key",
            "auth_code",
            "verification_code",
            "recovery_code",
            "mfa_code",
            "seed_phrase",
            "mnemonic",
            "keystore",
        ] {
            let fp = fingerprint_message(&format!("{key}={s}"));
            assert!(!fp.contains("hunter"), "{key} leaked: {fp}");
        }
    }

    #[test]
    fn proof24_fingerprint_json_escape_keys_and_quotes() {
        use crate::leap22::fingerprint_message;
        // A sensitive JSON key with one letter written as a
        // \uXXXX escape was not recognised; an escaped quote
        // inside a nested sensitive value ended redaction
        // early and the tail leaked.
        let s = secret();
        let esc_key = format!("pass{}word", "\\u0077");
        let msg = format!("{{\"{esc_key}\":\"{s}\"}}");
        let fp = fingerprint_message(&msg);
        assert!(!fp.contains("hunter"), "escaped key leaked: {fp}");
        let nested = format!("{{\"outer\":{{\"password\":\"{s} {} tailword\"}}}}", "\\\"");
        let fp = fingerprint_message(&nested);
        assert!(
            !fp.contains("hunter") && !fp.contains("tailword"),
            "escaped-quote tail leaked: {fp}"
        );
        let spaced = format!("password=\"{s} {} tailword\"", "\\\"");
        let fp = fingerprint_message(&spaced);
        assert!(
            !fp.contains("hunter") && !fp.contains("tailword"),
            "spaced escaped-quote tail leaked: {fp}"
        );
    }

    #[test]
    fn proof24_fingerprint_jwt_variants() {
        use crate::leap22::fingerprint_message;
        // Only the exact 3-segment, long-segment, eyJ-header,
        // lightly-wrapped shape was masked; JWE 5-segment,
        // short final segment, non-eyJ header, other wrapper
        // punctuation and encoded/fullwidth dots leaked.
        let header = format!("{}{}", "eyJ", "a".repeat(12));
        let payload = format!("{}{}", "payloadseg", "b".repeat(12));
        let sig = "c".repeat(16);
        let jwt = format!("{header}.{payload}.{sig}");
        let variants = [
            format!("{header}.{payload}.{sig}.{sig}.{sig}"),
            format!("{header}.{payload}.ab"),
            format!("{}.{payload}.{sig}", format!("{}{}", "e3", "d".repeat(12))),
            format!("`{jwt}"),
            format!("*{jwt}"),
            format!("={jwt}"),
            format!("#{jwt}"),
            jwt.replace('.', "%2E"),
            jwt.replace('.', "\u{ff0e}"),
        ];
        for msg in variants {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("payloadseg"), "JWT variant leaked: {fp}");
        }
    }

    #[test]
    fn proof24_fingerprint_schemeless_userinfo_and_email() {
        use crate::leap22::fingerprint_message;
        // Authority redaction required :// or leading //, so
        // scheme-less / single-slash / scheme-colon userinfo
        // leaked; emails with paren+dot, /path, ?query or a
        // percent-encoded @ defeated detection.
        let s = secret();
        for msg in [
            format!("alice:{s}@host.example/db"),
            format!("alice:{s}@host.example?x=1"),
            format!("https:/alice:{s}@host.example/"),
            format!("postgres:alice:{s}@host/db"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "userinfo leaked: {fp}");
        }
        for msg in [
            "(alice9@host.example).".to_string(),
            "alice9@host.example/path".to_string(),
            "alice9@host.example?x=1".to_string(),
            "email=alice9%40host.example".to_string(),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("alice"), "email leaked: {fp}");
        }
    }

    // ---- leap22 log parsing / structured ----

    #[test]
    fn proof24_log_nested_json_invalid_falls_back() {
        use crate::leap22::parse_log;
        // Nested JSON was skipped with bracket matching only:
        // a line whose nested value is not JSON (leading-zero
        // number, missing colon, doubled comma) presented as
        // a clean structured record with level/message.
        for line in [
            "{\"level\":\"error\",\"message\":\"boom\",\"ctx\":{\"n\":01}}",
            "{\"level\":\"error\",\"message\":\"boom\",\"ctx\":{\"n\" 1}}",
            "{\"level\":\"error\",\"message\":\"boom\",\"ctx\":[1,,2]}",
        ] {
            let out = parse_log(line, 2026).unwrap();
            assert_eq!(out.records.len(), 1);
            assert!(
                !out.diagnostics.is_empty() || out.records[0].message != "boom",
                "invalid nested JSON presented clean: {:?}",
                out.records[0].message
            );
        }
        // Guard: valid nested JSON still parses structured.
        let out = parse_log(
            "{\"level\":\"error\",\"message\":\"boom\",\"ctx\":{\"n\":1,\"a\":[true,null]}}",
            2026,
        )
        .unwrap();
        assert_eq!(out.records[0].message, "boom");
        assert!(out.diagnostics.is_empty());
    }

    #[test]
    fn proof24_structured_yaml_flow_and_bom() {
        use crate::structured::{audit_yaml, check_xml, sniff_structured, validate_json};
        // YAML flow tracking was a single counter: mismatched
        // bracket types netted to zero and reported valid,
        // and flow depth was never compared to the cap.
        assert!(!audit_yaml("a: [}\n").valid, "mismatched flow valid");
        assert!(!audit_yaml("a: {]\n").valid, "mismatched flow valid");
        let deep = format!("a: {}{}\n", "[".repeat(200), "]".repeat(200));
        assert!(!audit_yaml(&deep).valid, "deep flow valid");
        // BOM: sniffing stripped it and classified, but the
        // checkers then rejected the same text.
        assert!(sniff_structured("\u{feff}{\"a\":1}").is_some());
        assert!(
            validate_json("\u{feff}{\"a\":1}").valid,
            "BOM JSON rejected after sniff accepted"
        );
        assert!(
            check_xml("\u{feff}<?xml version=\"1.0\"?><a/>").valid,
            "BOM XML rejected after sniff accepted"
        );
    }

    #[test]
    fn proof24_models_product_budgets() {
        use crate::leap22_models::{lsh_candidate_pairs, MarkovChain, MinHash};
        // Caps were independent; their products were not:
        // shingles x k hashes, vocab x generated tokens with
        // a hash lookup each, bands x identical-bucket pairs.
        let shingles: Vec<String> = (0..20_000).map(|i| format!("shingle{i}")).collect();
        assert!(
            MinHash::from_shingles(&shingles, 1024, 7).is_err(),
            "MinHash product unbounded"
        );
        let tokens: Vec<String> = (0..2_000).map(|i| format!("tok{i}")).collect();
        let refs: Vec<&str> = tokens.iter().map(|s| s.as_str()).collect();
        let mut chain = MarkovChain::new(1, 1.0).unwrap();
        chain.train_tokens(&refs).unwrap();
        assert!(
            chain.generate(7, 5_000).is_err(),
            "Markov generate product unbounded"
        );
        let sigs: Vec<MinHash> = (0..200)
            .map(|_| MinHash::from_shingles(&["alpha beta".to_string()], 256, 7).unwrap())
            .collect();
        assert!(
            lsh_candidate_pairs(&sigs, 256, 1).is_err(),
            "LSH band x pair product unbounded"
        );
    }

    // ---- lsp / agent / references / completion ----

    #[test]
    fn proof24_lsp_completion_unhonourable_textedit() {
        use crate::lsp::{parse_completion, Json};
        // textEdit range was discarded (items differing only
        // by range compared equal, so accept replaced the
        // wrong span), and command / insertTextMode 2 /
        // malformed textEdit items presented as honourable.
        let ranged = |start: u32| {
            Json::parse(&format!(
                "[{{\"label\":\"print\",\"textEdit\":{{\"range\":{{\"start\":{{\"line\":0,\"character\":{start}}},\"end\":{{\"line\":0,\"character\":7}}}},\"newText\":\"obj.print()\"}}}}]"
            ))
            .unwrap()
        };
        let (a, _) = parse_completion(&ranged(4));
        let (b, _) = parse_completion(&ranged(0));
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_ne!(a[0], b[0], "textEdit range discarded");
        for item in [
            "{\"label\":\"x\",\"command\":{\"title\":\"imp\",\"command\":\"doImport\"}}",
            "{\"label\":\"x\",\"insertTextMode\":2,\"insertText\":\"x\"}",
            "{\"label\":\"x\",\"textEdit\":\"nope\"}",
            "{\"label\":\"x\",\"textEdit\":{\"range\":{\"start\":{\"line\":0,\"character\":7},\"end\":{\"line\":0,\"character\":4}},\"newText\":\"x\"}}",
            "{\"label\":\"x\",\"textEdit\":{\"newText\":\"x\"}}",
        ] {
            let (items, _) = parse_completion(&Json::parse(&format!("[{item}]")).unwrap());
            assert!(items.is_empty(), "unhonourable item kept: {item}");
        }
        // InsertReplaceEdit: both ranges carried.
        let (items, _) = parse_completion(
            &Json::parse(
                "[{\"label\":\"x\",\"textEdit\":{\"insert\":{\"start\":{\"line\":0,\"character\":4},\"end\":{\"line\":0,\"character\":7}},\"replace\":{\"start\":{\"line\":0,\"character\":4},\"end\":{\"line\":0,\"character\":9}},\"newText\":\"xyz\"}}]",
            )
            .unwrap(),
        );
        assert_eq!(items.len(), 1);
        let (plain, _) =
            parse_completion(&Json::parse("[{\"label\":\"x\",\"insertText\":\"xyz\"}]").unwrap());
        assert_ne!(items[0], plain[0], "insert/replace ranges discarded");
    }

    #[test]
    fn proof24_lsp_unpaired_surrogates_rejected() {
        use crate::lsp::Json;
        // Unpaired surrogates silently became U+FFFD, so a
        // server edit inserted a character it never validly
        // sent.
        for bad in [
            "\"\\ud800\"",
            "\"\\udc00\"",
            "\"\\ud800\\ud800\"",
            "\"a\\ud83e b\"",
        ] {
            assert!(Json::parse(bad).is_err(), "lone surrogate accepted: {bad}");
        }
        // Guard: a valid pair still parses.
        let ok = Json::parse("\"\\ud83e\\udd80\"").unwrap();
        assert_eq!(ok.as_str(), Some("\u{1f980}"));
    }

    #[test]
    fn proof24_references_interpolation_and_go_raw() {
        use crate::references::rename_preview;
        use crate::Language;
        // Interpolation expressions were classified as string
        // content, so rename left them unbound; Go raw
        // strings were classified as code and rewritten.
        for (text, lang) in [
            (
                "let count = 1; println!(\"{count}\"); count;\n",
                Language::Rust,
            ),
            ("count = 1\nprint(f\"{count}\")\n", Language::Python),
            ("let count = 1; log(`${count}`);\n", Language::JavaScript),
            ("count=1\necho \"${count}\"\n", Language::Shell),
        ] {
            let preview = rename_preview(text, "count", "total", lang).unwrap();
            assert!(
                !preview.new_text.contains("count"),
                "interpolation not renamed for {lang:?}: {}",
                preview.new_text
            );
        }
        let preview = rename_preview(
            "count := 1\ns := `count`\n_ = count\n",
            "count",
            "total",
            Language::Go,
        )
        .unwrap();
        assert!(
            preview.new_text.contains("`count`"),
            "Go raw string rewritten: {}",
            preview.new_text
        );
        assert_eq!(preview.skipped_in_strings, 1);
    }

    #[test]
    fn proof24_agent_format_preserves_literals() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::{Document, Editor};
        // format_document claimed content is never rewritten,
        // but blank-line collapse and trailing trim ran
        // inside Python triple-quoted strings and removed
        // Markdown hard breaks.
        let perms = AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let now = 1_700_000_100;
        let py = "s = \"\"\"a  \n\n\nb\"\"\"\nx = 1\n";
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path("/tmp/a.py".into(), py.to_string());
        let mut api = AgentApi::new(editor, perms);
        api.format_document(0, true, now).unwrap();
        assert_eq!(api.editor.tabs[0].text, py, "python literal rewritten");
        let md = "line one  \nline two\n";
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path("/tmp/a.md".into(), md.to_string());
        let mut api = AgentApi::new(editor, perms);
        api.format_document(0, true, now).unwrap();
        assert_eq!(api.editor.tabs[0].text, md, "markdown hard break removed");
    }

    #[test]
    fn proof24_quickfix_pending_and_pipe_message() {
        use crate::quickfix::parse_output;
        // A pending rustc header bound to any later `-->`
        // line, fabricating an item; a valid location line
        // whose message contains ` | ` vanished entirely.
        let report = parse_output("error: boom\nsrc/a.rs:1:1: warning: x\n --> src/b.rs:2:2\n");
        assert_eq!(report.items.len(), 1, "fabricated item: {:?}", report.items);
        assert_eq!(report.items[0].path, "src/a.rs");
        let report = parse_output("src/a.rs:1:1: error: bad | pipe\n");
        assert_eq!(report.items.len(), 1, "pipe message dropped");
        assert!(report.items[0].message.contains("bad | pipe"));
    }

    #[test]
    fn proof24_semantic_lifetimes_raw_attrs() {
        use crate::semantic_tokens::classify;
        // A Rust lifetime opened a "string" to end of line,
        // a raw string's # started a comment, and an
        // attribute line classified as comment.
        let text = "let x: &'a str = \"hi\"; let y = 1;\n";
        let tokens = classify(text);
        let y_at = text.find("let y").unwrap();
        assert!(
            !tokens.iter().any(|t| t.type_name() == "string"
                && t.byte_start <= y_at
                && y_at < t.byte_start + t.len as usize),
            "lifetime swallowed line: {tokens:?}"
        );
        let text = "let s = r#\"hi\"#; let y = 1;\n";
        let tokens = classify(text);
        assert!(
            !tokens.iter().any(|t| t.type_name() == "comment"),
            "raw string became comment: {tokens:?}"
        );
        let tokens = classify("#[derive(Debug)]\nstruct S;\n");
        assert!(
            !tokens.iter().any(|t| t.type_name() == "comment"),
            "attribute became comment: {tokens:?}"
        );
    }

    #[test]
    fn proof24_completion_stale_and_oversized() {
        use crate::completion::{apply_completion, complete, Candidate, CandidateKind};
        // Stale-item validation checked bounds only: an item
        // computed for "pri" applied over unrelated text.
        // Oversized insert text was silently truncated.
        let (items, _) = complete(
            "pri",
            3,
            &[Candidate::new("print", CandidateKind::Function)],
            10,
        );
        assert_eq!(items.len(), 1);
        assert!(
            apply_completion("xyz", &items[0]).is_none(),
            "stale item applied over changed text"
        );
        // Guard: unchanged text still applies.
        assert!(apply_completion("pri", &items[0]).is_some());
        let mut big = Candidate::new("printx", CandidateKind::Function);
        big.insert_text = "x".repeat(5_000);
        let (items, _) = complete("pri", 3, &[big], 10);
        assert!(
            items.iter().all(|i| i.insert_text.len() != 4_096),
            "oversized insert silently truncated"
        );
    }

    #[test]
    fn proof24_agent_save_as_other_tab_path() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::{Document, Editor};
        // save_as only checked the filesystem: a target path
        // owned by another tab (file deleted since open)
        // succeeded, leaving two tabs owning one path.
        let d = temp_dir("saveas");
        let target = d.join("x.rs");
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path(target.clone(), "old\n".to_string());
        let mut untitled = Document::untitled(1);
        untitled.text = "new\n".to_string();
        untitled.dirty = true;
        editor.tabs.push(untitled);
        let perms = AgentPermissions {
            can_save: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor, perms);
        assert!(
            api.save_as(1, &target, true, 1_700_000_100).is_err(),
            "save_as onto another tab's path succeeded"
        );
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- save / session / workspace / encoding ----

    #[cfg(unix)]
    #[test]
    fn proof24_save_xattr_and_empty_path() {
        use crate::save::write_atomic;
        use std::os::unix::ffi::OsStrExt;
        // Rename swapped inodes carrying only mode bits:
        // user xattrs (and ACLs) silently died while Ok was
        // returned. An empty path wrote ./document.
        let d = temp_dir("xattr");
        let f = d.join("a.txt");
        std::fs::write(&f, b"old").unwrap();
        let c_path = std::ffi::CString::new(f.as_os_str().as_bytes()).unwrap();
        let c_name = std::ffi::CString::new("user.crabby").unwrap();
        let value = b"keep";
        let rc = unsafe {
            setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr() as *const std::ffi::c_void,
                value.len(),
                0,
            )
        };
        if rc == 0 {
            write_atomic(&f, b"new").unwrap();
            let mut buf = [0u8; 16];
            let n = unsafe {
                getxattr(
                    c_path.as_ptr(),
                    c_name.as_ptr(),
                    buf.as_mut_ptr() as *mut std::ffi::c_void,
                    buf.len(),
                )
            };
            assert!(n >= 0, "xattr lost on atomic save");
            assert_eq!(&buf[..n as usize], value);
        }
        assert!(
            write_atomic(std::path::Path::new(""), b"x").is_err(),
            "empty path accepted"
        );
        let _ = std::fs::remove_dir_all(&d);

        extern "C" {
            fn setxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *const std::ffi::c_void,
                size: usize,
                flags: i32,
            ) -> i32;
            fn getxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *mut std::ffi::c_void,
                size: usize,
            ) -> isize;
        }
    }

    #[cfg(unix)]
    #[test]
    fn proof24_session_load_fifo_refused() {
        use crate::session::SessionState;
        // load_from opened the path with no type check:
        // a FIFO (or symlink to one) blocked forever.
        let d = temp_dir("fifo");
        let fifo = d.join("session.txt");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(SessionState::load_from(&path).is_err());
        });
        let refused = rx.recv_timeout(Duration::from_secs(2));
        assert_eq!(refused, Ok(true), "load_from hung on FIFO");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn proof24_encoding_audit_truncated_honesty() {
        use crate::encoding_audit::{audit_bytes, plan_utf16, Endian, MAX_AUDIT_BYTES};
        // audit_bytes capped before calling audit_utf8, so
        // the sub-audit claimed valid on a truncated scan.
        let mut b = vec![b'a'; MAX_AUDIT_BYTES];
        b.push(0xff);
        let a = audit_bytes(&b);
        assert!(a.truncated);
        assert!(!a.utf8.valid, "truncated scan claimed valid");
        // plan_utf16: a surrogate pair straddling the cap
        // counted as unpaired; odd trailing byte computed
        // after capping.
        let mut b = vec![0u8; MAX_AUDIT_BYTES - 2];
        b.extend([0x00, 0xd8, 0x00, 0xdc]);
        let plan = plan_utf16(&b, Endian::Little);
        assert!(plan.truncated);
        assert_eq!(plan.unpaired_high, 0, "cap-straddling pair unpaired");
        let b = vec![0u8; MAX_AUDIT_BYTES + 1];
        let plan = plan_utf16(&b, Endian::Little);
        assert!(plan.odd_trailing_byte, "odd trailing byte lost to cap");
    }

    #[test]
    fn proof24_session_folds_duplicate_credit() {
        use crate::session::SessionState;
        // Duplicate folds records did not credit the old set
        // against the total budget (recovery/cursors do):
        // near the cap the replacement truncated to the
        // remaining sliver.
        let entries = |start: usize, n: usize| {
            (start..start + n)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut text = String::from("crabby-text-editor-session 1\ntab\t/a.rs\t0\t0\n");
        text.push_str(&format!("folds\t0\t{}\n", entries(0, 4096)));
        // filefolds totalling 28_604: total becomes 32_700.
        for i in 0..6 {
            text.push_str(&format!("filefolds\t/f{i}.rs\t{}\n", entries(0, 4096)));
        }
        text.push_str(&format!("filefolds\t/f6.rs\t{}\n", entries(0, 4028)));
        text.push_str(&format!("folds\t0\t{}\n", entries(10_000, 4096)));
        let state = SessionState::parse(&text).unwrap();
        assert_eq!(state.tabs[0].folds.len(), 4096, "duplicate folds truncated");
        assert_eq!(state.tabs[0].folds[0].0, 10_000);
    }

    #[test]
    fn proof24_session_lossy_recovery_skipped() {
        use crate::session::SessionState;
        // Invalid UTF-8 escapes in recovery text lossy-
        // decoded to U+FFFD inside the unsaved buffer and
        // parse still returned Ok.
        let state = SessionState::parse(
            "crabby-text-editor-session 1\ntab\t/a.rs\t0\t0\nrecovery\t0\tcaf\\xFF\n",
        )
        .unwrap();
        assert_eq!(state.tabs[0].recovery, None, "corrupt recovery kept");
        // Guard: valid recovery still loads.
        let state = SessionState::parse(
            "crabby-text-editor-session 1\ntab\t/a.rs\t0\t0\nrecovery\t0\tcaf\\xC3\\xA9\n",
        )
        .unwrap();
        assert_eq!(state.tabs[0].recovery.as_deref(), Some("café"));
    }

    #[test]
    fn proof24_workspace_no_baseline_and_group_cap() {
        use crate::workspace::{
            group_tabs, plan_restore, DesiredTab, DiskFact, RestoreOptions, MAX_PATH_BYTES,
        };
        // Dirty recovery with no saved mtime/size classified
        // clean with no warning, so the changed-on-disk
        // conflict guarantee silently never fired for
        // session-shaped inputs.
        let tab = DesiredTab {
            path: "/a.rs".into(),
            recovery_bytes: Some(50),
            saved_mtime: None,
            saved_size: None,
            ..DesiredTab::untitled(None)
        };
        let fact = DiskFact {
            path: "/a.rs".into(),
            exists: true,
            size: 999_999,
            mtime: 9_999_999,
            is_directory: false,
            readable: true,
        };
        let plan = plan_restore(&[tab], &[fact], &RestoreOptions::default());
        assert!(
            !plan.warnings.is_empty(),
            "no-baseline dirty recovery silent"
        );
        // group_tabs ignored the path cap every sibling
        // entry point enforces.
        let tab = DesiredTab {
            path: format!("/{}/f.txt", "a".repeat(9_000)),
            ..DesiredTab::untitled(None)
        };
        let groups = group_tabs(&[tab]);
        assert!(
            groups.iter().all(|(dir, _)| dir.len() <= MAX_PATH_BYTES),
            "group_tabs returned over-cap directory"
        );
    }

    #[test]
    fn proof24_session_save_planted_temps() {
        use crate::session::SessionState;
        // save_to temp names were the same 64 predictable
        // names every call: planting them made every save
        // fail until restart.
        let d = temp_dir("planted");
        for attempt in 0..64 {
            std::fs::write(
                d.join(format!(
                    ".crabby-text-editor-session.tmp-{}-{attempt}",
                    std::process::id()
                )),
                b"x",
            )
            .unwrap();
        }
        assert!(
            SessionState::default()
                .save_to(&d.join("session.txt"))
                .is_ok(),
            "planted temp names permanently block save_to"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn proof24_largefile_window_no_phantoms() {
        use crate::largefile::LineIndex;
        // window() on a shorter buffer fabricated phantom
        // empty rows up to the claimed line count.
        let bytes = b"a\n".repeat(600);
        let index = LineIndex::build(&bytes);
        assert_eq!(index.window(&[], 0, 5).len(), 0, "phantom rows");
        assert_eq!(index.window(b"a\n", 0, 5).len(), 1, "phantom rows");
        // Guard: the legitimate trailing empty line remains.
        let index = LineIndex::build(b"a\n");
        assert_eq!(index.window(b"a\n", 0, 5).len(), 2);
    }

    // ---- ot / crdt / undo ----

    #[test]
    fn proof24_ot_rebase_component_charging() {
        use crate::ot::{rebase, OpBuilder};
        // Rebase charged insert chars only; component work
        // (validate/cursor/transform per step) was free, so
        // 10k-component ops rebased over thousands of ops
        // never tripped the work budget.
        let mut b = OpBuilder::new();
        for _ in 0..4_999 {
            b.retain(1);
            b.delete(1);
        }
        let op = b.build("a", 1).unwrap();
        let mut b = OpBuilder::new();
        b.insert("x");
        b.delete(1);
        b.retain(9_997);
        let other = b.build("b", 1).unwrap();
        let over = vec![other; 3_000];
        let t = Instant::now();
        let result = rebase(&op, &over, true);
        assert!(result.is_err(), "component work uncharged");
        assert_fast(t, "ot rebase component flood");
    }

    #[test]
    fn proof24_crdt_ts_bound_and_actor_cap() {
        use crate::crdt::{Crdt, Id, Op, MAX_ACTORS};
        // One admitted insert at the ts bound pinned the
        // clock so every future local insert refused forever.
        let mut c = Crdt::new(1);
        let _ = c.integrate(Op::Insert {
            id: Id { actor: 2, seq: 1 },
            after: None,
            ch: 'x',
            ts: u64::MAX - 1_000_000,
        });
        let at = c.text().chars().count();
        assert!(
            c.insert_local(at, "y").is_some(),
            "bound-ts op bricked local inserts"
        );
        // merge_state from a GC'd replica filled the actor
        // map without reserving the self slot, breaching
        // MAX_ACTORS on the next local insert.
        let mut other = Crdt::new(1);
        other.insert_local(0, "a").unwrap();
        other.delete_local(0).unwrap();
        other.collect_garbage(&[other.version_vector()]);
        for actor in 100..1123u32 {
            other.integrate(Op::Insert {
                id: Id { actor, seq: 1 },
                after: None,
                ch: 'x',
                ts: 1,
            });
            other.integrate(Op::Delete {
                id: Id { actor, seq: 2 },
                target: Id { actor, seq: 1 },
            });
            other.collect_garbage(&[other.version_vector()]);
        }
        let mut c = Crdt::new(9999);
        c.merge_state(&other);
        assert!(c.insert_local(0, "y").is_some());
        assert!(
            c.stats().actors <= MAX_ACTORS,
            "actors {} over cap",
            c.stats().actors
        );
    }

    #[test]
    fn proof24_undo_squash_roundtrip_refusal() {
        use crate::undo_tree::{UndoTree, MAX_SERIALIZED_BYTES};
        // Squash recomputed deltas as single ranges: a kept
        // node differing near both ends of a large text got
        // a ~whole-text delta, and squash returned Ok with
        // a tree that no longer round-trips.
        let mut t = UndoTree::new(&"a".repeat(2_000_000), 0).unwrap();
        for _ in 0..4 {
            t.commit(1_000_000, "a", "b", "mid", 1).unwrap();
            t.commit(0, "a", "c", "first", 2).unwrap();
            t.commit(1_999_999, "a", "d", "last", 3).unwrap();
            t.undo().unwrap();
            t.undo().unwrap();
            t.undo().unwrap();
        }
        let _ = t.squash();
        let data = t.serialize();
        assert!(
            data.len() <= MAX_SERIALIZED_BYTES,
            "squash produced {} serialized bytes over cap",
            data.len()
        );
        assert!(
            UndoTree::deserialize(&data).is_ok(),
            "squash broke round-trip"
        );
    }

    // ---- editorconfig ----

    #[test]
    fn proof24_editorconfig_apply_identity() {
        use crate::editorconfig::{apply_editorconfig, ResolvedSettings};
        // With no mechanical settings set, apply normalised
        // CRLF/CR to LF and deleted a single-newline
        // document outright.
        let none = ResolvedSettings::default();
        for text in ["a\r\nb\r\n", "a\rb\r", "\n", "a\n\n", ""] {
            assert_eq!(
                apply_editorconfig(text, &none),
                text,
                "apply with no settings not identity"
            );
        }
        let want_final = ResolvedSettings {
            insert_final_newline: Some(true),
            ..Default::default()
        };
        assert_eq!(apply_editorconfig("\n", &want_final), "\n");
    }
}
