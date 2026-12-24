//! Proof round 22 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof21 tree), except
//! tests explicitly labelled as guards.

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

    #[test]
    fn proof22_fingerprint_authorization_equals_scheme_redacted() {
        use crate::leap22::fingerprint_message;
        // `Authorization=Bearer <secret>`: the key=value
        // branch redacted only the scheme word and cleared
        // state, so the actual secret token passed through.
        let s = secret();
        for msg in [
            format!("Authorization=Bearer {s}"),
            format!("Authorization:Bearer {s}"),
            format!("Authorization=Basic {s}"),
            format!("auth=Bearer {s}"),
            format!("GET /x?Authorization=Bearer {s}"),
            format!("Authorization=\"Bearer {s}\""),
            format!("Authorization: \"Bearer {s}\""),
            format!("Authorization: 'Bearer {s}'"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "scheme secret leaked: {fp}");
        }
    }

    #[test]
    fn proof22_fingerprint_authorization_schemes_redacted() {
        use crate::leap22::fingerprint_message;
        // Non-Bearer/Basic schemes: Digest response hashes,
        // Negotiate blobs and AWS signatures are credentials.
        let s = secret();
        for msg in [
            format!("Authorization: Digest username=\"alice\", response=\"{s}\""),
            format!("Authorization: Negotiate {s}"),
            format!("Authorization: AWS4-HMAC-SHA256 Credential=AKID/2026, Signature={s}"),
            format!("Proxy-Authorization: {s}"),
            format!("Proxy-Authorization={s}"),
            format!("\"Bearer\" {s}"),
            format!("'Bearer' {s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "auth scheme leaked: {fp}");
        }
    }

    #[test]
    fn proof22_fingerprint_sensitive_key_variants_redacted() {
        use crate::leap22::fingerprint_message;
        // Suffix-only sensitive-key matching missed common
        // credential key names that merely contain the word.
        let s = secret();
        for key in [
            "aws_secret_access_key",
            "secret_access_key",
            "private_key_id",
            "signing_key",
            "encryption_key",
            "access_key",
            "passphrase",
            "passcode",
            "db_pass",
            "token_value",
            "password_hash",
            "secret_value",
            "session_cookie_value",
            "otp_code",
            "totp",
        ] {
            let fp = fingerprint_message(&format!("{key}={s}"));
            assert!(!fp.contains("hunter"), "{key} leaked: {fp}");
        }
    }

    #[test]
    fn proof22_fingerprint_obfuscated_keys_redacted() {
        use crate::leap22::fingerprint_message;
        // Percent-encoded, zero-width-joined, braced and
        // fullwidth-equals keys bypassed the key scan.
        let s = secret();
        for msg in [
            format!("api%5Fkey={s}"),
            format!("pass%77ord={s}"),
            format!("pass\u{200b}word={s}"),
            format!("{{password}}={s}"),
            format!("password\u{ff1d}{s}"),
            format!("password\u{ff1a}{s}"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(!fp.contains("hunter"), "obfuscated key leaked: {fp}");
        }
    }

    #[test]
    fn proof22_fingerprint_email_and_userinfo_variants_redacted() {
        use crate::leap22::fingerprint_message;
        // Angle-bracketed / sentence-final emails and
        // scheme-relative URL userinfo passed through.
        let s = secret();
        for msg in [
            "mail <alice@example.com> failed".to_string(),
            "mail alice@example.com. failed".to_string(),
            format!("GET //alice:{s}@example.com/x"),
        ] {
            let fp = fingerprint_message(&msg);
            assert!(
                !fp.contains("alice") && !fp.contains("hunter"),
                "email/userinfo leaked: {fp}"
            );
        }
    }

    #[test]
    fn proof22_fingerprint_bare_jwt_redacted() {
        use crate::leap22::fingerprint_message;
        // A bare JWT is not hexish, so digit-masking left
        // most of the base64url payload verbatim.
        let jwt = format!(
            "{}.{}.{}",
            format!("{}{}", "eyJ", "hbGciOiJIUzI1NiJ9"),
            format!("{}{}", "eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0"),
            format!("{}{}", "hunter", "2x9qsignaturepart")
        );
        let fp = fingerprint_message(&format!("token {jwt} rejected"));
        assert!(!fp.contains("hunter"), "jwt leaked: {fp}");
        assert!(!fp.contains("eyj"), "jwt header leaked: {fp}");
    }

    #[test]
    fn proof22_crdt_merge_conflict_does_not_adopt_clock() {
        use crate::crdt::{Crdt, Id, Integrated, Op, MAX_TS};
        // merge_state adopted other.clock unconditionally,
        // even when every op conflicted/was refused: a
        // bound-ts conflicting insert pinned the local clock
        // and disabled insert_local forever (proof14 guard
        // bypassed via state sync). Proof24 lowered the
        // admission bound to MAX_TS, so the poison op now
        // sits at that bound instead of u64::MAX - 1_000_000.
        let mut mine = Crdt::new(9);
        let op = Op::Insert {
            id: Id { actor: 1, seq: 1 },
            after: None,
            ch: 'a',
            ts: 1,
        };
        assert_eq!(mine.integrate(op), Integrated::Applied);
        let mut other = Crdt::new(8);
        let poison = Op::Insert {
            id: Id { actor: 1, seq: 1 },
            after: None,
            ch: 'b',
            ts: MAX_TS,
        };
        assert_eq!(other.integrate(poison), Integrated::Applied);
        assert_eq!(mine.merge_state(&other), 0);
        assert!(
            mine.insert_local(1, "x").is_some(),
            "conflicting merge pinned the local clock"
        );
    }

    #[test]
    fn proof22_crdt_collect_garbage_vectors_collapsed() {
        use crate::crdt::Crdt;
        use std::collections::BTreeMap;
        // Stability rescanned every supplied replica vector
        // per tombstone: tombstones x vectors lookups.
        let mut crdt = Crdt::new(1);
        for _ in 0..4_000 {
            crdt.insert_local(0, "x").unwrap();
        }
        crdt.delete_range_local(0, 4_000).unwrap();
        let mine = crdt.version_vector();
        let vectors: Vec<BTreeMap<u32, u64>> = vec![mine; 4_000];
        let t = Instant::now();
        let removed = crdt.collect_garbage(&vectors);
        assert_fast(t, "collect_garbage vector flood");
        assert_eq!(removed, 4_000);
    }

    #[test]
    fn proof22_crdt_self_dependency_refused() {
        use crate::crdt::{Crdt, Id, Integrated, Op};
        // An op depending on itself buffered forever (it
        // waits on itself), and decode_op admitted both
        // self-dependencies and ts past the integrate bound.
        let mut crdt = Crdt::new(9);
        let id = Id { actor: 1, seq: 1 };
        assert_eq!(
            crdt.integrate(Op::Insert {
                id,
                after: Some(id),
                ch: 'a',
                ts: 1,
            }),
            Integrated::Refused
        );
        assert_eq!(
            crdt.integrate(Op::Delete { id, target: id }),
            Integrated::Refused
        );
        assert_eq!(crdt.stats().pending, 0);
        assert!(Crdt::decode_op("d 1 1 1 1").is_none());
        assert!(Crdt::decode_op("i 1 1 1 1 97 1").is_none());
        let bound = u64::MAX - 999_999;
        assert!(Crdt::decode_op(&format!("i 1 1 -1 0 97 {bound}")).is_none());
    }

    #[test]
    fn proof22_ot_builder_merges_insert_delete_insert() {
        use crate::ot::{Component, OpBuilder};
        // insert/delete/insert never merged the inserts
        // around the delete, so a canonical 2-component op
        // hit the component cap and build refused.
        let mut b = OpBuilder::new();
        for _ in 0..10_000 {
            b.insert("x");
            b.delete(1);
        }
        let op = b.build("remy", 1).unwrap();
        assert_eq!(op.components().len(), 2, "{:?}", op.components().len());
        assert!(matches!(op.components()[0], Component::Insert(_)));
        // 10_000 pairs delete 10_000 base chars in total
        // (the seeded 9_999 could not validate against
        // base_len 10_000; corrected in the fix commit).
        assert!(matches!(op.components()[1], Component::Delete(10_000)));
        assert!(op.validate().is_ok());
    }

    #[test]
    fn proof22_ot_author_not_truncated() {
        use crate::ot::OpBuilder;
        // build silently truncated author to 128 chars:
        // distinct authors collided (refuse-never-repair),
        // and a forged huge pub author validated Ok.
        let long = "a".repeat(129);
        let mut b = OpBuilder::new();
        b.retain(1);
        assert!(b.build(&long, 1).is_err());
        let mut b = OpBuilder::new();
        b.retain(1);
        let mut op = b.build("remy", 1).unwrap();
        op.author = "a".repeat(100_000);
        assert!(op.validate().is_err());
    }

    #[test]
    fn proof22_lsp_frame_decoder_trickle_header_linear() {
        use crate::lsp::FrameDecoder;
        // push rescanned the partial header from byte 0 on
        // every chunk: a trickled 24 KiB header was
        // quadratic in the reader thread.
        let frame = format!(
            "X-Pad: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            "a".repeat(24 * 1024)
        );
        let mut decoder = FrameDecoder::new();
        let t = Instant::now();
        let mut messages = Vec::new();
        for byte in frame.as_bytes() {
            messages.extend(decoder.push(&[*byte]).unwrap());
        }
        assert_fast(t, "frame decoder trickle");
        assert_eq!(messages.len(), 1);
    }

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
    fn proof22_lsp_string_id_request_answered() {
        use crate::lsp::{FrameDecoder, Json};
        // String ids are spec-legal; the request was
        // classified as a notification and never answered,
        // hanging the server.
        let (mut client, written, tx) = lsp_client();
        tx.send(Ok(Json::parse(
            r#"{"jsonrpc":"2.0","id":"cfg-1","method":"workspace/configuration","params":{"items":[{}]}}"#,
        )
        .unwrap()))
        .unwrap();
        client.poll();
        let bytes = written.lock().unwrap().clone();
        let replies = FrameDecoder::new().push(&bytes).unwrap();
        assert_eq!(replies.len(), 1, "string-id request unanswered");
        assert_eq!(replies[0].get("id").and_then(Json::as_str), Some("cfg-1"));
        assert!(replies[0].get("result").is_some());
    }

    #[test]
    fn proof22_lsp_resultless_response_is_error() {
        use crate::lsp::Json;
        // A response with neither result nor error resolved
        // as Ok(Null): malformed replies reported success.
        let (mut client, _written, tx) = lsp_client();
        // initialize issues request id 1 and waits; answer
        // it with the malformed response from a thread.
        let sender = tx.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let _ = sender.send(Ok(Json::parse(r#"{"jsonrpc":"2.0","id":1}"#).unwrap()));
        });
        let out = client.initialize(None, Duration::from_secs(5));
        let err = out.expect_err("result-less response accepted");
        assert!(
            err.contains("neither result nor error"),
            "wrong refusal: {err}"
        );
    }

    #[test]
    fn proof22_lsp_malformed_diagnostics_do_not_clear() {
        use crate::lsp::Json;
        // publishDiagnostics without a diagnostics array
        // cleared stored diagnostics: false all-clear.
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
        tx.send(Ok(publish(r#"{"uri":"file:///a.rs"}"#))).unwrap();
        client.poll();
        assert_eq!(
            client.diagnostics_for("file:///a.rs").len(),
            1,
            "malformed publish cleared diagnostics"
        );
        tx.send(Ok(publish(r#"{"uri":"file:///a.rs","diagnostics":{}}"#)))
            .unwrap();
        client.poll();
        assert_eq!(client.diagnostics_for("file:///a.rs").len(), 1);
    }

    #[test]
    fn proof22_agent_syntax_tree_over_cap_refused() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::{Document, Editor};
        // Over-cap text reported zeroed stats as success
        // (audit ok), indistinguishable from an empty doc.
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
        assert!(api.syntax_tree_tab(0, 1_700_000_000).is_err());
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn proof22_agent_convert_indentation_size_cap() {
        use crate::agent::{AgentApi, AgentPermissions, MAX_DOCUMENT_BYTES};
        use crate::{Document, Editor};
        // Tab expansion grew the document past the agent
        // size cap that other growing edits enforce.
        let mut editor = Editor::new();
        editor.tabs[0] = Document::from_path(
            std::path::PathBuf::from("/tmp/tabs.txt"),
            "\tx\n".repeat(1_000_000),
        );
        let perms = AgentPermissions {
            can_control: true,
            ..Default::default()
        };
        let mut api = AgentApi::new(editor, perms);
        let out = api.convert_indentation(0, false, 16, true, 1_700_000_000);
        assert!(out.is_err(), "expansion past cap accepted: {out:?}");
        assert!(api.editor.tabs[0].text.len() <= MAX_DOCUMENT_BYTES);
        assert!(api.editor.tabs[0].text.starts_with('\t'));
    }

    #[test]
    fn proof22_toml_array_table_append_no_frozen_rescan() {
        use crate::leap18::parse_toml;
        // Every [[a]] append retained over the whole frozen
        // set and member index: root keys x appends.
        let mut text = String::new();
        for i in 0..12_000 {
            text.push_str(&format!("k{i}=1\n"));
        }
        for _ in 0..12_000 {
            text.push_str("[[a]]\nx=1\n");
        }
        let t = Instant::now();
        let value = parse_toml(&text).unwrap();
        assert_fast(t, "toml array-table frozen rescan");
        assert!(matches!(
            value.get("a"),
            Some(crate::leap17::JsonValue::Array(items)) if items.len() == 12_000
        ));
    }

    #[test]
    fn proof22_toml_array_table_subtable_redefined_per_element() {
        use crate::leap17::JsonValue;
        use crate::leap18::parse_toml;
        // [fruit.physical] under each [[fruit]] element is
        // legal TOML; the explicit-table set was global, so
        // the second element's subtable was refused. Same
        // for a nested array of tables per element.
        let text = "[[fruit]]\nname=\"a\"\n[fruit.physical]\ncolor=\"red\"\n\
                    [[fruit]]\nname=\"b\"\n[fruit.physical]\ncolor=\"green\"\n";
        let value = parse_toml(text).unwrap();
        let Some(JsonValue::Array(fruit)) = value.get("fruit") else {
            panic!("fruit not an array: {value:?}");
        };
        assert_eq!(fruit.len(), 2);
        for (item, color) in fruit.iter().zip(["red", "green"]) {
            let physical = item.get("physical").expect("physical table");
            assert_eq!(
                physical.get("color"),
                Some(&JsonValue::String(color.into()))
            );
        }
        let text = "[[a]]\n[[a.b]]\nx=1\n[[a]]\n[[a.b]]\nx=2\n";
        let value = parse_toml(text).unwrap();
        let Some(JsonValue::Array(a)) = value.get("a") else {
            panic!("a not an array: {value:?}");
        };
        assert_eq!(a.len(), 2);
        for (item, x) in a.iter().zip(["1", "2"]) {
            let Some(JsonValue::Array(b)) = item.get("b") else {
                panic!("b not an array: {item:?}");
            };
            assert_eq!(b.len(), 1);
            assert_eq!(b[0].get("x"), Some(&JsonValue::Number(x.into())));
        }
    }
}
