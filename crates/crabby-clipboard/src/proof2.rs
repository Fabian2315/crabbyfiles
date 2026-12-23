//! Proof/depth round 2 for Clipboard: hostile-input and
//! false-ready auditing of the structured-data, table,
//! HTML/RTF and sensitivity surfaces.
//!
//! Round 1 fixed an NBSP panic, camelCase secret keys in
//! the data-query layer and `i64::MIN` handling. This
//! round went after sensitivity *laundering* — the many
//! spellings and encodings under which a secret stopped
//! looking sensitive and could be exported, converted,
//! queried, bundled or transformed into a fresh entry —
//! plus hostile YAML/TOML/JSON/CSV/HTML/RTF shapes and
//! unicode-boundary panics.
//!
//! Bugs found and fixed in this round (each with a
//! regression test below):
//!
//! - `looks_sensitive` missed secret assignments whose key
//!   used zero-width characters, NBSP, fullwidth or
//!   homoglyph letters, HTML entities, `\uXXXX`/`%XX`/RTF
//!   `\'hh` escapes, or key names outside its fixed list
//!   (`secretKey`, `accessKey`, `sessionKey`, `dbPass`,
//!   `pwd`, `secret_key`, ...). Such entries were exported,
//!   bundled and persisted as ordinary text.
//! - Cookie/Set-Cookie headers and `cookie` keys in
//!   JSON/YAML/TOML converted and queried cleanly.
//! - Table-shaped credential dumps (`user,password` /
//!   `alice,hunter2`, Markdown tables) were not sensitive
//!   and `markdown_to_csv` emitted them.
//! - `<password>...</password>` (pretty-printed) and
//!   filled `<input type=password value=...>` were not
//!   sensitive.
//! - Whole-text base64/hex/ROT13/reversed encodings of a
//!   secret assignment were not sensitive, and
//!   `transform::apply_text` happily decoded them (and
//!   would slugify a secret past the detector).
//! - `dataquery::is_secret_key` missed every
//!   `<qualifier>Key` name (`accessKey`, `sessionKey`,
//!   `masterKey`, ...) and cookie keys.
//! - Structured CSV export had no spreadsheet
//!   formula-injection guard (`=cmd|...` cells emitted
//!   raw), unlike the exchange export.
//! - A UTF-8 BOM hid the first CSV/Markdown header cell.
//! - RTF `\binN` binary payloads were emitted as document
//!   text; `\'00`/`\u0` emitted NUL and other C0 controls
//!   into plain text.
//! - HTML sanitiser emitted duplicate attributes and
//!   hrefs whose tab/newline-stripped form differed from
//!   the checked form.
//! - `DataValue::node_count`/`depth` recursed without
//!   bound on hand-built values.
//!
//! Owed / not changed here: the slug-shaped-token
//! exemption in the core detector (a long lowercase
//! hyphenated slug is not masked) is awaiting sign-off
//! from the Glint review; this round did not touch that
//! policy, and a test below pins its current behaviour
//! so any change is deliberate.

#[cfg(test)]
mod tests {
    use crate::dataquery::{
        convert_entry_data, parse_data, query_entry_data, DataFormat, DataValue,
    };
    use crate::exchange::{export_history, import_into, ExportFormat};
    use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};
    use crate::rich::{extract_html_links, rtf_to_plain_text, sanitize_html};
    use crate::structured::{
        delimited_to_json, entry_delimited_to_json, entry_json_to_csv, markdown_to_csv,
        parse_delimited, table_to_delimited, table_to_json, table_to_markdown, Delimiter, Table,
    };
    use crate::transform::{apply_text, preview_pipeline_text, Transform};
    use crate::{pack_bundle, serialize_bundle, unpack_bundle};

    fn entry(text: &str) -> Entry {
        Entry {
            id: 1,
            text: text.to_string(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    const SECRET_VALUE: &str = "hunter2xyz";

    // ------------------------------------------------ sensitivity laundering

    #[test]
    fn proof2_key_naming_variants_are_sensitive() {
        for text in [
            "secret_key = hunter2xyz",
            "secretKey: hunter2xyz",
            "privateKey: hunter2xyz",
            "accessKey: hunter2xyz",
            "sessionKey: hunter2xyz",
            "masterKey: hunter2xyz",
            "encryptionKey: hunter2xyz",
            "signingKey: hunter2xyz",
            "sharedKey: hunter2xyz",
            "dbPass: hunter2xyz",
            "db_pass = hunter2xyz",
            "userPass=hunter2xyz",
            "pwd: hunter2xyz",
            "pass: hunter2xyz",
            "auth: hunter2xyz9",
            "apiSecret: hunter2xyz",
            "clientSecret: hunter2xyz",
            "authToken: hunter2xyz",
            "oauth2Token: hunter2xyz",
            "x-api-key: hunter2xyz",
            "aws_secret_access_key = hunter2xyz",
            "myApiKey: hunter2xyz",
            "HTTPAuth: hunter2xyz",
            "APIKey: hunter2xyz",
            "passwordValue: hunter2xyz",
            "secret_value = hunter2xyz",
            "\"accessKey\": \"hunter2xyz\"",
            "'session_key': 'hunter2xyz'",
            "db.password=hunter2xyz",
            "db/password: hunter2xyz",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
        }
    }

    #[test]
    fn proof2_lookalike_keys_stay_visible() {
        for text in [
            "author: Ada Lovelace",
            "tokenizer = byte_pair",
            "secretary: Dana",
            "passport: renewal due in June",
            "passage: the quick brown fox",
            "keyboard: mechanical, brown switches",
            "monkey: business as usual",
            "keynote: opening talk at nine",
            "sortKey: name",
            "publicKey: ssh-rsa AAAAB3NzaC1yc2E",
            "password_hint: first pet",
            "passwordHint: first pet",
            "token_type: bearer",
            "tokenType: bearer",
            "secret_question: first school",
            "auth_provider: google",
            "auth_method: oauth",
            "pass: the salt please",
            "auth: Alice wrote this",
            "session: morning standup notes",
            "master key: the one for the front door",
            "api key: ask the admin for one",
            "the password field is required",
            "password:\nuser: ada\n",
            "token:\nname: build\n",
        ] {
            assert!(!looks_sensitive(text), "must not mask {text:?}");
        }
    }

    #[test]
    fn proof2_placeholders_stay_visible() {
        for text in [
            "password: ${DB_PASSWORD}",
            "api_key = $(cat /run/secrets/key)",
            "secretKey: <redacted>",
            "accessKey: changeme",
            "cookie: <redacted>",
            "Cookie: <redacted>",
            "\"apiKey\": {\"type\": \"apiKey\", \"name\": \"X-Key\"}",
            "password: \"\"",
            "token: null",
        ] {
            assert!(!looks_sensitive(text), "placeholder masked: {text:?}");
        }
    }

    #[test]
    fn proof2_unicode_and_escape_key_spellings_are_sensitive() {
        for text in [
            "pass\u{200b}word: hunter2xyz",
            "password\u{200b}: hunter2xyz",
            "pass\u{2060}word: hunter2xyz",
            "\u{feff}password: hunter2xyz",
            "password\u{00a0}: hunter2xyz",
            "password:\u{00a0}hunter2xyz",
            "ｐａｓｓｗｏｒｄ： hunter2xyz",
            "p\u{0430}ssword: hunter2xyz",
            "passw\u{043e}rd: hunter2xyz",
            "password&#58; hunter2xyz",
            "password&colon; hunter2xyz",
            "pass&#119;ord: hunter2xyz",
            "pass&#x77;ord&#x3a; hunter2xyz",
            "password%3A hunter2xyz",
            "pass%77ord%3A hunter2xyz",
            r#"{"pass\u0077ord": "hunter2xyz"}"#,
            r"password\'3a hunter2xyz",
            "pass\u{202e}word: hunter2xyz",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
        }
    }

    #[test]
    fn proof2_cookie_shapes_are_sensitive() {
        for text in [
            "Cookie: session=abcdefghijklmnop123456",
            "Set-Cookie: sid=abcdefghijklmnop; HttpOnly; Path=/",
            "cookie: session=abcdefghijklmnop",
            "session_cookie = abcdefghijklmnop",
            "{\"cookie\": \"session=abcdefghijklmnop\"}",
            "cookie = \"session=abcdefghijklmnop\"",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
        }
        // A recipe is not a credential.
        assert!(!looks_sensitive("cookie: chocolate chip, still warm"));
    }

    #[test]
    fn proof2_table_shaped_credential_dumps_are_sensitive() {
        for text in [
            "user,password\nalice,hunter2xyz",
            "user,api_key\nalice,xyzabc123",
            "user\tsecretKey\nalice\thunter2xyz",
            "user;password;note\nalice;hunter2xyz;x",
            "| user | password |\n|---|---|\n| alice | hunter2xyz |",
            "| user | password |\n| --- | --- |\n| alice | hunter2xyz |",
            "name,cookie\nalice,session=abcdefghijklmnop",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
        }
        for text in [
            "user,password_hint\nalice,first pet",
            "user,token_count\nalice,5",
            "fruit,colour\napple,red",
            "user,password\nalice,<redacted>",
            "user,password\nalice,",
        ] {
            assert!(!looks_sensitive(text), "must not mask {text:?}");
        }
    }

    #[test]
    fn proof2_xml_and_form_secrets_are_sensitive() {
        for text in [
            "<root>\n  <password>\n    hunter2xyz\n  </password>\n</root>",
            "<config><apiKey>hunter2xyz</apiKey></config>",
            "<input type=\"password\" value=\"hunter2xyz\">",
            "<input value='hunter2xyz' type='password'>",
            "<input type=password value=hunter2xyz>",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
        }
        for text in [
            "<input type=\"password\" placeholder=\"Password\">",
            "<input type=\"text\" value=\"alice\">",
            "<password_hint>first pet</password_hint>",
        ] {
            assert!(!looks_sensitive(text), "must not mask {text:?}");
        }
    }

    #[test]
    fn proof2_encoded_secret_assignments_are_sensitive() {
        // base64 / base64url / hex / ROT13 / reversed forms
        // of `password: hunter2xyz` and friends.
        for text in [
            "cGFzc3dvcmQ6IGh1bnRlcjJ4eXo=",
            "cGFzc3dvcmQ6IGh1bnRlcjJ4eXo",
            "70617373776f72643a2068756e7465723278797a",
            "cnffjbeq: uhagre2klm",
            "zyx2retnuh :drowssap",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
        }
        // Encodings of benign text stay visible.
        for text in [
            "aGVsbG8gYnJhdmUgbmV3IHdvcmxk", // hello brave new world
            "68656c6c6f20627261766520776f726c64",
            "uryyb oenir jbeyq",
        ] {
            assert!(!looks_sensitive(text), "must not mask {text:?}");
        }
    }

    #[test]
    fn proof2_slug_exemption_is_unchanged_pending_signoff() {
        // Pins current policy only; see module docs. The
        // slug exemption awaits Glint sign-off and must not
        // change silently in either direction.
        assert!(!looks_sensitive(
            "meeting-moved-to-friday-4-00-pm-est-bring-the-release-checklist"
        ));
    }

    #[test]
    fn proof2_laundered_entries_are_withheld_from_export_and_bundle() {
        let mut history = History::new(100);
        for text in [
            "Cookie: session=abcdefghijklmnop123456",
            "user,password\nalice,hunter2xyz",
            "secretKey: hunter2xyz",
            "pass\u{200b}word: hunter2xyz",
            "hello world note",
        ] {
            history.add(text, Source::Manual, 0);
        }
        for format in [ExportFormat::Json, ExportFormat::Csv, ExportFormat::Text] {
            let out = export_history(&history, format);
            assert_eq!(out.exported, 1, "{format:?}");
            assert_eq!(out.withheld_sensitive, 4, "{format:?}");
            assert!(!out.text.contains(SECRET_VALUE), "{format:?} leaked");
            assert!(!out.text.contains("abcdefghijklmnop"), "{format:?} leaked");
        }
        // Bundling refuses outright rather than laundering.
        assert!(pack_bundle(&history.entries, &[], 0).is_err());
        // A clean bundle still round-trips.
        let clean = History::new(10);
        let mut clean = clean;
        clean.add("hello world note", Source::Manual, 0);
        let bundle = pack_bundle(&clean.entries, &[], 0).unwrap();
        let text = serialize_bundle(&bundle).unwrap();
        assert_eq!(unpack_bundle(&text).unwrap().len(), 1);
    }

    #[test]
    fn proof2_import_refuses_laundered_secrets() {
        let payload = "{\"format\":\"crabby-clipboard-export\",\"version\":1,\"entries\":[\
            {\"text\":\"secretKey: hunter2xyz\",\"pinned\":false,\"created_unix\":0,\"copy_count\":0,\"source\":\"manual\",\"kind\":\"Text\"},\
            {\"text\":\"a fine note\",\"pinned\":false,\"created_unix\":0,\"copy_count\":0,\"source\":\"manual\",\"kind\":\"Text\"}]}";
        let mut history = History::new(100);
        let report = import_into(&mut history, payload, ExportFormat::Json, 0).unwrap();
        assert_eq!(report.added, 1);
        assert!(
            history
                .entries
                .iter()
                .all(|e| !e.text.contains(SECRET_VALUE)),
            "import laundered a secret"
        );
    }

    // ------------------------------------------------ data formats

    #[test]
    fn proof2_convert_and_query_refuse_key_variants_all_formats() {
        for (text, format) in [
            ("{\"accessKey\": \"hunter2xyz\"}", DataFormat::Json),
            ("{\"sessionKey\": \"hunter2xyz\"}", DataFormat::Json),
            (
                "{\"cookie\": \"session=abcdefghijklmnop\"}",
                DataFormat::Json,
            ),
            ("accessKey: hunter2xyz\n", DataFormat::Yaml),
            ("cookie: session=abcdefghijklmnop\n", DataFormat::Yaml),
            ("accessKey = \"hunter2xyz\"\n", DataFormat::Toml),
            ("cookie = \"session=abcdefghijklmnop\"\n", DataFormat::Toml),
            ("[db]\nmasterKey = \"hunter2xyz\"\n", DataFormat::Toml),
            ("a:\n  b:\n    signingKey: hunter2xyz\n", DataFormat::Yaml),
            (
                "{\"a\": [{\"encryptionKey\": \"hunter2xyz\"}]}",
                DataFormat::Json,
            ),
        ] {
            let e = entry(text);
            assert!(
                convert_entry_data(&e, Some(format), DataFormat::Json).is_err(),
                "convert laundered {text:?}"
            );
            assert!(
                query_entry_data(&e, Some(format), "$..*").is_err(),
                "query laundered {text:?}"
            );
        }
    }

    #[test]
    fn proof2_query_path_and_filter_oracle_refused_for_new_keys() {
        // Even in a benign document, querying or filtering
        // on a secret-shaped field is refused whole (a
        // filter would otherwise be a guessing oracle).
        let e = entry("{\"users\": [{\"name\": \"alice\", \"role\": \"admin\"}]}");
        for path in [
            "$.accessKey",
            "$..sessionKey",
            "$.users[?(@.cookie == 'guess')]",
            "$.users[?(@.masterKey == 'guess')]",
        ] {
            assert!(
                query_entry_data(&e, Some(DataFormat::Json), path).is_err(),
                "path {path} not refused"
            );
        }
        // Ordinary queries still work.
        let hits = query_entry_data(&e, Some(DataFormat::Json), "$.users[*].name").unwrap();
        assert_eq!(hits.hits.len(), 1);
    }

    #[test]
    fn proof2_yaml_alias_and_merge_budgets_hold() {
        // Billion-laughs anchor expansion.
        let mut yaml = String::from(
            "a: &a [\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\"]\n",
        );
        for (name, prev) in [
            ("b", "a"),
            ("c", "b"),
            ("d", "c"),
            ("e", "d"),
            ("f", "e"),
            ("g", "f"),
            ("h", "g"),
            ("i", "h"),
        ] {
            yaml.push_str(&format!("{name}: &{name} ["));
            yaml.push_str(&vec![format!("*{prev}"); 9].join(","));
            yaml.push_str("]\n");
        }
        assert!(parse_data(&yaml, DataFormat::Yaml).is_err());

        // One huge anchored string aliased many times:
        // few nodes, unbounded bytes without a byte budget.
        let big = format!(
            "a: &a {}\n{}",
            "y".repeat(50_000),
            (0..100).map(|i| format!("k{i}: *a\n")).collect::<String>()
        );
        assert!(parse_data(&big, DataFormat::Yaml).is_err());

        // Merge-key expansion of a wide mapping, many times.
        let merge = format!(
            "base: &b\n{}\n{}",
            (0..200)
                .map(|i| format!("  k{i}: {}\n", "v".repeat(100)))
                .collect::<String>(),
            (0..100)
                .map(|i| format!("o{i}:\n  <<: *b\n"))
                .collect::<String>()
        );
        assert!(parse_data(&merge, DataFormat::Yaml).is_err());

        // Self-referential anchors/merges refuse, not hang.
        assert!(parse_data("a: &x\n  b: *x\n", DataFormat::Yaml).is_err());
        assert!(parse_data("a: &x\n  <<: *x\n", DataFormat::Yaml).is_err());
        // Unknown alias, custom tag, multi-document.
        assert!(parse_data("a: *missing\n", DataFormat::Yaml).is_err());
        assert!(parse_data("a: !!binary aGVsbG8=\n", DataFormat::Yaml).is_err());
        assert!(parse_data("a: 1\n---\nb: 2\n", DataFormat::Yaml).is_err());
        // Anchor redefinition: last wins, deterministically.
        let parsed = parse_data("a: &x one\nb: &x two\nc: *x\n", DataFormat::Yaml).unwrap();
        assert_eq!(parsed.value.get("c"), Some(&DataValue::Str("two".into())));
        // Merge sequence and override order.
        let parsed = parse_data(
            "a: &a {x: 1, z: 1}\nb: &b {y: 2, z: 2}\nc:\n  <<: [*a, *b]\n  z: 3\n",
            DataFormat::Yaml,
        )
        .unwrap();
        let c = parsed.value.get("c").unwrap();
        assert_eq!(c.get("x"), Some(&DataValue::Int(1)));
        assert_eq!(c.get("y"), Some(&DataValue::Int(2)));
        assert_eq!(c.get("z"), Some(&DataValue::Int(3)));
        // Alias as a secret key still refuses conversion.
        let e = entry("a: &k password\n*k : hunter2xyz\n");
        assert!(convert_entry_data(&e, Some(DataFormat::Yaml), DataFormat::Json).is_err());
        // Deep nesting in flow and block forms.
        let flow = format!("a: {}", "[".repeat(500) + &"]".repeat(500));
        assert!(parse_data(&flow, DataFormat::Yaml).is_err());
        let block: String = (0..200)
            .map(|i| format!("{}k{i}:\n", "  ".repeat(i)))
            .collect();
        assert!(parse_data(&block, DataFormat::Yaml).is_err());
    }

    #[test]
    fn proof2_toml_hostile_shapes() {
        for text in [
            "a = 99999999999999999999999999999\n",
            "a.b = 1\na.b = 2\n",
            "[a]\nb = 1\n[a]\nc = 2\n",
            "a = {b = 1, b = 2}\n",
            "a = 2026-13-45T99:99:99Z\n",
            "a = 01\n",
            "a = 1.\n",
            "a = .5\n",
            "a = 0x\n",
            "a = \"unterminated\n",
            "\"\"\"key\"\"\" = 1\n",
        ] {
            assert!(
                parse_data(text, DataFormat::Toml).is_err(),
                "toml accepted {text:?}"
            );
        }
        let deep = format!("a = {}", "[".repeat(500) + &"]".repeat(500));
        assert!(parse_data(&deep, DataFormat::Toml).is_err());
        // Non-finite floats parse as TOML but must not emit
        // as invalid JSON.
        let e = entry("a = inf\nb = nan\n");
        assert!(convert_entry_data(&e, Some(DataFormat::Toml), DataFormat::Json).is_err());
        assert!(convert_entry_data(&e, Some(DataFormat::Toml), DataFormat::Toml).is_ok());
        // i64::MIN and dotted/array-table secrets.
        let parsed = parse_data("a = -9223372036854775808\n", DataFormat::Toml).unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Int(i64::MIN)));
        for text in [
            "db.password = \"hunter2xyz\"\n",
            "[[users]]\npassword = \"hunter2xyz\"\n",
            "a = {password = \"hunter2xyz\"}\n",
        ] {
            assert!(
                convert_entry_data(&entry(text), Some(DataFormat::Toml), DataFormat::Json).is_err(),
                "toml convert laundered {text:?}"
            );
        }
    }

    #[test]
    fn proof2_json_hostile_shapes() {
        for text in [
            "{\"a\": 01}",
            "{\"a\": 1.}",
            "{\"a\": +1}",
            "{\"a\": NaN}",
            "{\"a\": Infinity}",
            "\"\\ud800x\"",
            "\"\\udc00\"",
            "\"\\u00g0\"",
            "{\"a\":1} extra",
            "[1,2,]",
            "{'a':1}",
            "{\"a\" 1}",
        ] {
            assert!(
                parse_data(text, DataFormat::Json).is_err(),
                "json accepted {text:?}"
            );
        }
        let deep = "[".repeat(500) + &"]".repeat(500);
        assert!(parse_data(&deep, DataFormat::Json).is_err());
        // Duplicate keys: last wins, counted; a secret first
        // value still refuses conversion via the entry scan.
        let parsed = parse_data("{\"a\":1,\"a\":2}", DataFormat::Json).unwrap();
        assert_eq!(parsed.duplicate_keys, 1);
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Int(2)));
        let e = entry("{\"password\":\"hunter2xyz\",\"password\":\"\"}");
        assert!(convert_entry_data(&e, Some(DataFormat::Json), DataFormat::Json).is_err());
        // Nested encoded secret inside a string value.
        let e = entry("{\"a\": \"password: hunter2xyz\"}");
        assert!(convert_entry_data(&e, Some(DataFormat::Json), DataFormat::Yaml).is_err());
    }

    #[test]
    fn proof2_data_value_measurement_is_iterative() {
        let mut value = DataValue::Int(1);
        for _ in 0..5_000 {
            value = DataValue::Arr(vec![value]);
        }
        assert_eq!(value.depth(), 5_001);
        assert_eq!(value.node_count(), 5_001);
        // Dropping a 5k-deep value recurses in std; forget
        // it rather than testing the allocator's stack.
        std::mem::forget(value);
    }

    // ------------------------------------------------ CSV / tables

    #[test]
    fn proof2_csv_formula_injection_is_neutralised() {
        let table = Table {
            header: vec!["a".into(), "b".into()],
            rows: vec![
                vec!["=cmd|' /C calc'!A0".into(), "x".into()],
                vec!["+2+2".into(), "y".into()],
                vec!["-2+2".into(), "z".into()],
                vec!["@SUM(1+1)".into(), "w".into()],
                vec!["\t=cmd".into(), "v".into()],
                vec![" =cmd".into(), "u".into()],
                vec!["-2".into(), "t".into()],
                vec!["+3.5".into(), "s".into()],
                vec!["plain".into(), "r".into()],
            ],
        };
        let out = table_to_delimited(&table, Delimiter::Comma).unwrap();
        for line in out.lines().skip(1) {
            let cell = line.split(',').next().unwrap();
            // Plain signed numbers (`-2`, `+3.5`) are data
            // and round-trip raw (asserted below); every
            // other formula-shaped cell must be guarded.
            assert!(
                cell == "-2"
                    || cell == "+3.5"
                    || (!cell
                        .trim_start_matches([' ', '\t'])
                        .starts_with(['=', '+', '@'])
                        && cell != "-2+2"),
                "formula cell emitted raw: {line:?}"
            );
        }
        assert!(out.contains("'-2+2"), "{out:?}");
        assert!(out.contains("\n-2,t\n"), "plain number mangled: {out:?}");
        assert!(out.contains("\n+3.5,s\n"), "plain number mangled: {out:?}");
        assert!(out.contains("\nplain,r\n"), "{out:?}");
    }

    #[test]
    fn proof2_csv_hostile_shapes_and_bom() {
        // BOM is not part of the first header cell.
        let table = parse_delimited("\u{feff}user,password\nalice,x\n", Delimiter::Comma).unwrap();
        assert_eq!(table.header[0], "user");
        // ...and cannot hide a secret header from conversion.
        assert!(entry_delimited_to_json(&entry("\u{feff}password,note\nhunter2xyz,x\n")).is_err());
        for text in [
            "a,b\n\"unclosed,2\n",
            "a,b\nx\"y,z\n",
            "a,b,c\n1,2\n",
            "a,b\n1,2,3\n",
        ] {
            assert!(
                parse_delimited(text, Delimiter::Comma).is_err(),
                "csv accepted {text:?}"
            );
        }
        // Quoted newline / delimiter / quote round-trip.
        let table = parse_delimited("a,b\n\"x\ny\",\"q\"\"z\"\n", Delimiter::Comma).unwrap();
        assert_eq!(table.rows[0], vec!["x\ny".to_string(), "q\"z".to_string()]);
        let out = table_to_delimited(&table, Delimiter::Comma).unwrap();
        let again = parse_delimited(&out, Delimiter::Comma).unwrap();
        assert_eq!(again.rows, table.rows);
        // Secret table conversions refuse in every direction.
        assert!(delimited_to_json("user,password\nalice,hunter2xyz\n").is_err());
        assert!(markdown_to_csv("| user | password |\n|---|---|\n| alice | hunter2xyz |").is_err());
        assert!(
            entry_json_to_csv(&entry("[{\"user\":\"alice\",\"password\":\"hunter2xyz\"}]"))
                .is_err()
        );
        let secret_table = Table {
            header: vec!["user".into(), "password".into()],
            rows: vec![vec!["alice".into(), SECRET_VALUE.into()]],
        };
        assert!(table_to_json(&secret_table).is_err());
        assert!(table_to_markdown(&secret_table).is_err());
        assert!(table_to_delimited(&secret_table, Delimiter::Comma).is_err());
    }

    // ------------------------------------------------ HTML / RTF

    #[test]
    fn proof2_html_sanitiser_hostile_corpus() {
        for (input, forbidden) in [
            ("<a href=\"java&#115;cript:alert(1)\">x</a>", "javascript"),
            ("<a href=\"jav&#x09;ascript:alert(1)\">x</a>", "javascript"),
            ("<a href=\" javascript:alert(1)\">x</a>", "javascript"),
            ("<a href='java\tscript:alert(1)'>x</a>", "script:"),
            (
                "<svg><a xlink:href=\"javascript:alert(1)\"><text>x</text></a></svg>",
                "javascript",
            ),
            (
                "<math><mtext><script>alert(1)</script></mtext></math>",
                "alert",
            ),
            ("<img src=x onerror=alert(1)>", "onerror"),
            (
                "<a href=\"data:text/html,<script>alert(1)</script>\">x</a>",
                "data:",
            ),
            (
                "<form><button formaction=\"javascript:alert(1)\">x</button></form>",
                "javascript",
            ),
            ("<details open ontoggle=alert(1)>x</details>", "ontoggle"),
            (
                "<iframe srcdoc=\"<script>alert(1)</script>\"></iframe>",
                "srcdoc",
            ),
            ("<a href=\"vbscript:msgbox\">x</a>", "vbscript"),
            (
                "<style>*{background:url(javascript:alert(1))}</style>hi",
                "javascript",
            ),
            ("<p style=\"xss:expression(alert(1))\">hi</p>", "expression"),
            ("<textarea><script>alert(1)</script></textarea>hi", "alert"),
            (
                "<template><img src=x onerror=alert(1)></template>hi",
                "onerror",
            ),
            (
                "<a href=\"https://example.com\" ping=\"https://evil.example\">x</a>",
                "ping",
            ),
            (
                "<blockquote cite=\"javascript:alert(1)\">q</blockquote>",
                "javascript",
            ),
            ("<!-- comment --><p>hi</p>", "comment"),
            (
                "<p title=\"&quot; onmouseover=&quot;alert(1)\">x</p>",
                "onmouseover=\"alert",
            ),
        ] {
            let out = sanitize_html(input).unwrap();
            assert!(
                !out.to_ascii_lowercase().contains(forbidden),
                "sanitiser kept {forbidden:?} from {input:?}: {out:?}"
            );
        }
        // Duplicate attributes: only the first survives.
        let out =
            sanitize_html("<a href=\"https://example.com\" href=\"javascript:alert(1)\">x</a>")
                .unwrap();
        assert_eq!(out.matches("href=").count(), 1, "{out:?}");
        assert!(out.contains("https://example.com"), "{out:?}");
        let out =
            sanitize_html("<a href=\"javascript:alert(1)\" href=\"https://example.com\">x</a>")
                .unwrap();
        assert!(!out.contains("href="), "{out:?}");
        // Tab/newline inside an https href are stripped, so
        // the emitted URL is the checked URL.
        let out = sanitize_html("<a href=\"https://example.com&#x0a;/path\">x</a>").unwrap();
        assert!(out.contains("href=\"https://example.com/path\""), "{out:?}");
        // Safe links survive and are extractable.
        let links = extract_html_links(
            "<a href=\"https://example.com\">a</a><a href=\"javascript:x\">b</a>",
        )
        .unwrap();
        assert_eq!(links, vec!["https://example.com".to_string()]);
        // Deep nesting is bounded, unclosed tags close.
        let deep = "<b>".repeat(500) + "x";
        let out = sanitize_html(&deep).unwrap();
        assert!(out.len() < deep.len() * 2);
        assert_eq!(sanitize_html("<p>hi").unwrap(), "<p>hi</p>");
        assert_eq!(sanitize_html("1 < 2 and <3").unwrap(), "1 &lt; 2 and &lt;3");
    }

    #[test]
    fn proof2_rtf_hostile_corpus() {
        // \bin payloads are skipped, not emitted as text.
        assert_eq!(
            rtf_to_plain_text(r"{\rtf1\ansi before \bin4 abcd after}").unwrap(),
            "before  after"
        );
        assert_eq!(
            rtf_to_plain_text(r"{\rtf1\ansi {\pict\bin8 {secret} }visible}").unwrap(),
            "visible"
        );
        // Non-text destinations never leak.
        for input in [
            r"{\rtf1 {\*\generator Evil} visible}",
            r"{\rtf1 {\fonttbl{\f0 Arial;}} text}",
            r"{\rtf1 {\info{\title SecretTitle}{\author Alice}} body}",
            r"{\rtf1 {\header secret header} body}",
            r"{\rtf1\ansi {\*\password hunter2xyz} body}",
            r"{\rtf1\ansi {\field{\*\fldinst HYPERLINK http://evil.example}{\fldrslt click}} end}",
        ] {
            let out = rtf_to_plain_text(input).unwrap();
            for leaked in [
                "Evil",
                "Arial",
                "SecretTitle",
                "Alice",
                "secret header",
                "hunter2xyz",
                "evil.example",
            ] {
                assert!(!out.contains(leaked), "rtf leaked {leaked:?}: {out:?}");
            }
        }
        // Unicode, hex escapes, surrogate pairs.
        assert_eq!(
            rtf_to_plain_text(r"{\rtf1 caf\'e9 \u233?}").unwrap(),
            "café é"
        );
        assert_eq!(
            rtf_to_plain_text(r"{\rtf1\ansi\uc1 \u-10179?\u-8704? end}").unwrap(),
            "\u{1f600} end"
        );
        // C0 controls never reach plain text.
        let out = rtf_to_plain_text(r"{\rtf1\ansi a\'00b\'1bc\u0?d}").unwrap();
        assert!(!out.chars().any(|c| c.is_control()), "{out:?}");
        assert_eq!(out, "abcd");
        // Deep group nesting is bounded, not a stack overflow.
        let deep = format!("{{\\rtf1 {}x{}}}", "{".repeat(2_000), "}".repeat(2_000));
        assert!(rtf_to_plain_text(&deep).is_ok());
        // Missing signature refuses.
        assert!(rtf_to_plain_text("plain text").is_err());
        assert!(rtf_to_plain_text("").is_err());
    }

    // ------------------------------------------------ transforms

    #[test]
    fn proof2_transform_cannot_launder_encodings() {
        for (text, transform) in [
            ("cGFzc3dvcmQ6IGh1bnRlcjJ4eXo=", Transform::Base64Decode),
            (
                "70617373776f72643a2068756e7465723278797a",
                Transform::HexDecode,
            ),
            ("cnffjbeq: uhagre2klm", Transform::Rot13),
            ("password&#58; hunter2xyz", Transform::HtmlUnescape),
            ("password%3A%20hunter2xyz", Transform::UrlDecode),
            ("password: hunter2xyz", Transform::Slugify),
            ("password: hunter2xyz", Transform::SnakeCase),
            ("secretKey: hunter2xyz", Transform::Trim),
            ("Cookie: session=abcdefghijklmnop", Transform::Lowercase),
        ] {
            let result = apply_text(text, transform);
            assert!(
                result.is_err(),
                "{transform:?} laundered {text:?}: {result:?}"
            );
            if let Err(err) = result {
                assert!(!err.contains(SECRET_VALUE), "error echoed secret: {err}");
            }
        }
        // Pipelines too, including decode-then-re-encode.
        assert!(preview_pipeline_text(
            "cGFzc3dvcmQ6IGh1bnRlcjJ4eXo=",
            &[Transform::Base64Decode, Transform::Base64Encode]
        )
        .is_err());
        // Benign transforms still work.
        assert_eq!(
            apply_text("hello brave world", Transform::TitleCase).unwrap(),
            "Hello Brave World"
        );
        assert_eq!(
            apply_text("aGVsbG8=", Transform::Base64Decode).unwrap(),
            "hello"
        );
    }

    // ------------------------------------------------ unicode / fuzz-ish

    #[test]
    fn proof2_unicode_boundary_corpus_never_panics() {
        // Deterministic pseudo-random strings over a tricky
        // alphabet: combining marks, ZWJ sequences, RTL,
        // surrogates-as-escapes, control pictures, format
        // characters and markup metacharacters. Every
        // public parser/converter must return, not panic,
        // and must not emit a secret-shaped result from a
        // secret-shaped input.
        let alphabet: Vec<char> = vec![
            'a',
            'Z',
            '0',
            ' ',
            '\t',
            '\n',
            ':',
            '=',
            ',',
            '|',
            '"',
            '\'',
            '<',
            '>',
            '{',
            '}',
            '[',
            ']',
            '\\',
            '/',
            '&',
            ';',
            '#',
            '%',
            '*',
            '-',
            '_',
            '\u{00a0}',
            '\u{200b}',
            '\u{200d}',
            '\u{202e}',
            '\u{feff}',
            'é',
            'ü',
            'ß',
            'ﬀ',
            'Ａ',
            '：',
            'а',
            'о',
            '😀',
            'é',
            '\u{0301}',
            '\u{1f1e6}',
            '\u{1f1e7}',
            'क',
            '\u{093c}',
            '\u{0007}',
            '\u{001b}',
            '\u{007f}',
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..400 {
            let len = (next() % 120) as usize;
            let text: String = (0..len)
                .map(|_| alphabet[(next() as usize) % alphabet.len()])
                .collect();
            let _ = looks_sensitive(&text);
            let _ = sanitize_html(&text);
            let _ = extract_html_links(&text);
            let _ = rtf_to_plain_text(&format!("{{\\rtf1 {text}}}"));
            let _ = parse_delimited(&text, Delimiter::Comma);
            let _ = delimited_to_json(&text);
            let _ = markdown_to_csv(&text);
            for format in [DataFormat::Json, DataFormat::Yaml, DataFormat::Toml] {
                let _ = parse_data(&text, format);
                let _ = convert_entry_data(&entry(&text), Some(format), DataFormat::Json);
                let _ = query_entry_data(&entry(&text), Some(format), "$..*");
            }
            for transform in [
                Transform::Slugify,
                Transform::SnakeCase,
                Transform::CamelCase,
                Transform::TitleCase,
                Transform::Base64Decode,
                Transform::HtmlUnescape,
                Transform::UrlDecode,
                Transform::Rot13,
                Transform::StripHtml,
            ] {
                if let Ok(out) = apply_text(&text, transform) {
                    assert!(
                        !looks_sensitive(&out),
                        "round {round}: {transform:?} emitted sensitive output"
                    );
                }
            }
        }
    }

    #[test]
    fn proof2_secret_embedded_in_unicode_noise_still_refused() {
        for text in [
            "😀😀 password: hunter2xyz 😀",
            "café ☕ secretKey: hunter2xyz",
            "\u{202e}password: hunter2xyz",
            "नमस्ते Cookie: session=abcdefghijklmnop",
            "e\u{0301} password&#58; hunter2xyz",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
            assert!(apply_text(text, Transform::Trim).is_err());
        }
    }
}
