//! Hostile MIME / RFC 5322 corpus: parsing + generation round
//! trips (Chief lane 3, 2026-12-21). Offline evidence only;
//! real-server interop is still owed (see GAPS.md). Cases are
//! chosen where two readers could disagree about the same
//! bytes (group addresses, comments, CFWS, transport padding,
//! missing/nested boundaries) or where our own generator could
//! emit a message another reader parses differently (unquoted
//! display-name specials, over-long lines, predictable
//! boundaries, header injection).

use crabby_mail::interop::message_to_eml;
use crabby_mail::protocol::OutgoingMessage;
use crabby_mail::{
    decode_charset, decode_header_value, decode_quoted_printable, decode_transfer_bytes,
    demo_mailbox, parse_address_list, parse_headers, parse_mime_message, Address, Attachment,
};

fn emails(raw: &str) -> Vec<String> {
    parse_address_list(raw)
        .into_iter()
        .map(|a| a.email)
        .collect()
}

fn outgoing() -> OutgoingMessage {
    OutgoingMessage {
        from: Address::new(Some("Demo User"), "demo@crabby.local"),
        to: vec![Address::new(Some("Maya"), "maya@example.com")],
        cc: vec![],
        bcc: vec![],
        subject: "Report".into(),
        body: "hello".into(),
        in_reply_to: None,
        references: vec![],
        extra_headers: vec![],
        message_id: Some("out-1@crabby.local".into()),
        date_unix: 1_765_000_000,
        attachments: vec![],
        pgp_mime_content_type: None,
        imip_content_type: None,
        autocrypt_header: None,
    }
}

fn assert_lines_within(raw: &str, limit: usize) {
    for line in raw.split("\r\n") {
        assert!(line.len() <= limit, "line {} bytes: {line:?}", line.len());
    }
}

// ---------- address lists / groups / comments ----------

#[test]
fn group_addresses_expand_and_empty_group_vanishes() {
    assert_eq!(
        emails("Team: alice@example.com, Bob <bob@example.com>; carol@example.com"),
        ["alice@example.com", "bob@example.com", "carol@example.com"]
    );
    // RFC 5322 empty group (the undisclosed-recipients idiom).
    assert_eq!(emails("undisclosed-recipients:;"), Vec::<String>::new());
    assert_eq!(
        emails("undisclosed-recipients:;, alice@example.com"),
        ["alice@example.com"]
    );
    // Quoted group name may itself contain ':' and ','.
    assert_eq!(
        emails("\"Ops: on-call, EU\": alice@example.com; bob@example.com"),
        ["alice@example.com", "bob@example.com"]
    );
    // Two groups back to back, no plain addresses between.
    assert_eq!(
        emails("A: a@example.com; B: b@example.com, c@example.com;"),
        ["a@example.com", "b@example.com", "c@example.com"]
    );
    // A group inside a real To: header reaches the parser.
    let msg = parse_mime_message(
        "From: a@example.com\r\nTo: Team: b@example.com, c@example.com;\r\nSubject: x\r\n\r\nbody\r\n",
    );
    assert_eq!(msg.to.len(), 2, "{:?}", msg.to);
}

#[test]
fn comments_and_semicolon_separators_in_addresses() {
    // Comments are CFWS, not address text, in every position.
    assert_eq!(
        Address::parse("alice@example.com (Alice A.)")
            .unwrap()
            .email,
        "alice@example.com"
    );
    assert_eq!(
        Address::parse("(Alice) alice@example.com").unwrap().email,
        "alice@example.com"
    );
    assert_eq!(
        Address::parse("Alice (the boss) <alice@example.com>")
            .unwrap()
            .name
            .as_deref(),
        Some("Alice")
    );
    // Nested comment with an escaped paren and a comma inside.
    assert_eq!(
        emails("alice@example.com (a (nested, \\) still) comment), bob@example.com"),
        ["alice@example.com", "bob@example.com"]
    );
    // Outlook-style semicolon separators outside any group.
    assert_eq!(
        emails("alice@example.com; bob@example.com"),
        ["alice@example.com", "bob@example.com"]
    );
    // A colon inside a quoted display name is not a group.
    let list = parse_address_list("\"Re: hi\" <alice@example.com>, bob@example.com");
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].name.as_deref(), Some("Re: hi"));
}

// ---------- header block grammar ----------

#[test]
fn bare_cr_is_a_line_break_not_header_smuggling() {
    // Some parsers split on bare CR; if we did not, the smuggled
    // Bcc would hide inside Subject while another reader sees
    // it as a header. Agreeing on the split is the safe read.
    let (headers, body) = parse_headers("Subject: x\rBcc: evil@example.com\r\n\r\nbody");
    assert_eq!(headers.len(), 2, "{headers:?}");
    assert_eq!(headers[0].value, "x");
    assert_eq!(headers[1].name, "bcc");
    assert_eq!(body, "body");
    // Folding with a bare-CR break still folds.
    let (headers, _) = parse_headers("Subject: hello\r world\r\n\r\nbody");
    assert_eq!(headers[0].value, "hello world");
}

// ---------- encoded-words ----------

#[test]
fn encoded_word_corpus() {
    // Adjacent words join, surrounding text keeps its spaces.
    assert_eq!(
        decode_header_value("=?UTF-8?Q?caf=C3=A9?= =?UTF-8?B?4oCU?= open"),
        "café— open"
    );
    // Language tag and lowercase encoding letter.
    assert_eq!(decode_header_value("=?utf-8*en?q?caf=C3=A9?="), "café");
    // Q underscore is a space; B with missing padding decodes.
    assert_eq!(decode_header_value("=?utf-8?Q?a_b?="), "a b");
    assert_eq!(decode_header_value("=?utf-8?B?Y2Fmw6k?="), "café");
    // Unknown charset label: bytes survive lossily, never panic.
    assert_eq!(decode_header_value("=?x-nope?Q?abc?="), "abc");
    // Encoded-word lookalikes that are not words stay literal.
    for raw in [
        "=?utf-8?X?abc?=",
        "=?utf-8?B?!!!?=",
        "=? utf-8?Q?a?=",
        "=?utf-8?Q?a b?=",
        "=?utf-8??a?=",
    ] {
        assert!(decode_header_value(raw).contains("=?"), "{raw}");
    }
}

// ---------- charset labels ----------

#[test]
fn charset_label_aliases_and_bom() {
    // IANA/legacy alias spellings of the charsets we carry.
    assert_eq!(decode_charset(&[0xE9], "latin-1"), "é");
    assert_eq!(decode_charset(&[0xE9], "cp819"), "é");
    assert_eq!(decode_charset(&[0xE9], "csISOLatin1"), "é");
    assert_eq!(decode_charset(&[0xE9], "iso-ir-100"), "é");
    assert_eq!(decode_charset(&[0xE9], "ISO-8859-1:1987"), "é");
    assert_eq!(decode_charset(&[0x93], "ms1252"), "\u{201c}");
    assert_eq!(
        decode_charset("café".as_bytes(), "unicode-1-1-utf-8"),
        "café"
    );
    assert_eq!(decode_charset("café".as_bytes(), "utf_8"), "café");
    // A UTF-8 BOM is framing, not body text.
    assert_eq!(decode_charset(b"\xef\xbb\xbfhello", "utf-8"), "hello");
    // Odd trailing UTF-16 byte is dropped, not a panic.
    assert_eq!(decode_charset(b"h\0i\0x", "utf-16le"), "hi");
}

// ---------- Content-Type / transfer-encoding grammar ----------

#[test]
fn content_type_cfws_and_comments() {
    // CFWS around '/' and ';', comments around parameters.
    let raw = "From: a@example.com\r\n\
               Content-Type: multipart / mixed ; boundary = (note) \"BB\" (tail)\r\n\r\n\
               preamble\r\n--BB\r\nContent-Type: text/plain (plain part)\r\n\r\nhello\r\n--BB--\r\nepilogue\r\n";
    let msg = parse_mime_message(raw);
    assert_eq!(msg.content_type, "multipart/mixed");
    assert_eq!(msg.body_text, "hello");
    // A quoted boundary may carry bchars spaces/'='; the
    // delimiter line must match it exactly. (';' is not a
    // bchar, so a boundary containing one is not trusted.)
    let raw = "From: a@example.com\r\n\
               Content-Type: multipart/mixed; boundary=\"a b=c\"\r\n\r\n\
               --a b=c\r\nContent-Type: text/plain\r\n\r\nspaced\r\n--a b=c--\r\n";
    assert_eq!(parse_mime_message(raw).body_text, "spaced");
    // Not a type/subtype token pair: read as text/plain, never
    // as an invented type another reader would not see.
    let msg =
        parse_mime_message("From: a@example.com\r\nContent-Type: garbage\r\n\r\nplain body\r\n");
    assert_eq!(msg.content_type, "text/plain");
    assert_eq!(msg.body_text, "plain body");
}

#[test]
fn transfer_encoding_comments_and_case() {
    let raw = "From: a@example.com\r\nContent-Type: text/plain; charset=utf-8\r\n\
               Content-Transfer-Encoding: Base64 (generated by X)\r\n\r\nY2Fmw6k=\r\n";
    assert_eq!(parse_mime_message(raw).body_text, "café");
    assert_eq!(
        decode_transfer_bytes(b"YQ==", Some("base64 (x)")).unwrap(),
        b"a".to_vec()
    );
    assert_eq!(
        decode_transfer_bytes(b"a=62c", Some("QUOTED-PRINTABLE;")).unwrap(),
        b"abc".to_vec()
    );
    // Unknown encodings still refuse by name on the strict path.
    assert!(decode_transfer_bytes(b"x", Some("x-uuencode")).is_err());
}

// ---------- multipart structure ----------

#[test]
fn multipart_missing_close_preamble_epilogue_and_nesting() {
    // No closing delimiter: the last part is still a part.
    let raw = "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
               preamble junk\r\n--B\r\nContent-Type: text/plain\r\n\r\nkept\r\n\
               --B\r\nContent-Type: application/pdf; name=\"x.pdf\"\r\n\
               Content-Transfer-Encoding: base64\r\n\r\nJVBERi0=";
    let msg = parse_mime_message(raw);
    assert_eq!(msg.body_text, "kept");
    assert_eq!(msg.attachments.len(), 1);
    assert_eq!(msg.attachments[0].data, b"%PDF-".to_vec());
    // Epilogue after the close is never a part, even when it
    // contains a fresh delimiter line.
    let raw = "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
               --B\r\nContent-Type: text/plain\r\n\r\nreal\r\n--B--\r\n\
               --B\r\nContent-Type: text/plain\r\n\r\nspoofed\r\n--B--\r\n";
    assert_eq!(parse_mime_message(raw).body_text, "real");
    // Transport padding after a delimiter is allowed; junk is not.
    let raw = "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
               --B \t\r\nContent-Type: text/plain\r\n\r\npadded\r\n--B-- \r\n";
    assert_eq!(parse_mime_message(raw).body_text, "padded");
    // Nested multipart with its own boundary inside mixed.
    let raw = "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=OUT\r\n\r\n\
               --OUT\r\nContent-Type: multipart/alternative; boundary=IN\r\n\r\n\
               --IN\r\nContent-Type: text/plain\r\n\r\ninner text\r\n\
               --IN\r\nContent-Type: text/html\r\n\r\n<p>inner</p>\r\n--IN--\r\n\
               --OUT\r\nContent-Type: application/octet-stream; name=\"a.bin\"\r\n\
               Content-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--OUT--\r\n";
    let msg = parse_mime_message(raw);
    assert_eq!(msg.body_text, "inner text");
    assert_eq!(msg.body_html.as_deref(), Some("<p>inner</p>"));
    assert_eq!(msg.attachments[0].data, vec![0, 1, 2]);
    // No boundary parameter at all: nothing is invented; the
    // raw body is preserved as text rather than dropped.
    let raw = "From: a@example.com\r\nContent-Type: multipart/mixed\r\n\r\n--B\r\nhello\r\n";
    assert!(parse_mime_message(raw).body_text.contains("hello"));
}

#[test]
fn multipart_digest_default_part_type_and_filename_precedence() {
    // RFC 2046: parts of multipart/digest default to
    // message/rfc822, not text/plain.
    let raw = "From: a@example.com\r\nContent-Type: multipart/digest; boundary=D\r\n\r\n\
               --D\r\n\r\nFrom: b@example.com\r\nSubject: inner\r\n\r\ninner body\r\n--D--\r\n";
    assert_eq!(parse_mime_message(raw).body_text, "inner body");
    // Content-Disposition filename wins over Content-Type name.
    let raw = "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
               --B\r\nContent-Type: application/pdf; name=\"decoy.pdf\"\r\n\
               Content-Disposition: attachment; filename=\"real.pdf\"\r\n\
               Content-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--B--\r\n";
    let msg = parse_mime_message(raw);
    assert_eq!(msg.attachments[0].filename, "real.pdf");
}

// ---------- base64 / quoted-printable strictness ----------

#[test]
fn qp_transport_padding_and_soft_breaks() {
    // Trailing WSP before a line break is transport padding
    // (RFC 2045 rule 3); =20 is the only way to mean a space.
    assert_eq!(
        decode_quoted_printable("a  \r\nb\t\nc=20\r\nd", false),
        b"a\r\nb\nc \r\nd".to_vec()
    );
    // Padding between the soft-break '=' and the CRLF still
    // joins the line (common sender behaviour).
    assert_eq!(decode_quoted_printable("a= \r\nb", false), b"ab".to_vec());
    // Invalid escapes stay literal, lowercase hex decodes.
    assert_eq!(
        decode_quoted_printable("a=zz=2g=c3=a9", false),
        b"a=zz=2g\xc3\xa9".to_vec()
    );
    // Header Q-encoding keeps its spaces (no line structure).
    assert_eq!(decode_quoted_printable("a_b  ", true), b"a b  ".to_vec());
}

// ---------- generation: quoting, folding, injection ----------

#[test]
fn compose_display_name_specials_round_trip() {
    for name in [
        "Doe, John",
        "Re: hi",
        "a \"quoted\" name",
        "x; y",
        "back\\slash",
    ] {
        let mut msg = outgoing();
        msg.to = vec![Address::new(Some(name), "maya@example.com")];
        let raw = msg.build_raw().unwrap();
        let parsed = parse_mime_message(&raw);
        assert_eq!(parsed.to.len(), 1, "{name}: {raw}");
        assert_eq!(parsed.to[0].email, "maya@example.com");
        assert_eq!(parsed.to[0].name.as_deref(), Some(name), "{raw}");
    }
}

#[test]
fn compose_long_lines_and_tokens_stay_within_limits() {
    // One 900-char subject token: encoded-word chunking must
    // keep every header line short instead of emitting a
    // >998-byte line.
    let mut msg = outgoing();
    msg.subject = "x".repeat(900);
    let raw = msg.build_raw().unwrap();
    assert_lines_within(&raw, 998);
    assert_eq!(parse_mime_message(&raw).subject, "x".repeat(900));
    // A 5000-char body line and trailing spaces: quoted-
    // printable generation keeps lines <= 76 and preserves
    // the trailing spaces exactly on re-parse.
    let mut msg = outgoing();
    msg.body = format!("{}  \nshort  \nend", "word ".repeat(1000));
    let raw = msg.build_raw().unwrap();
    assert!(
        raw.contains("Content-Transfer-Encoding: quoted-printable"),
        "{raw:.200}"
    );
    assert_lines_within(&raw, 998);
    let parsed = parse_mime_message(&raw);
    assert_eq!(parsed.body_text, msg.body.trim_end().to_string());
    // Extra header with non-ASCII / encoded-word lookalike is
    // encoded, never raw bytes a reader could reinterpret.
    let mut msg = outgoing();
    msg.extra_headers = vec![("X-Note".into(), "Grüße =?utf-8?Q?spoof?=".into())];
    let raw = msg.build_raw().unwrap();
    assert!(!raw.contains("Grüße"), "{raw}");
    let (headers, _) = parse_headers(&raw);
    let value = headers.iter().find(|h| h.name == "x-note").unwrap();
    assert_eq!(decode_header_value(&value.value), "Grüße =?utf-8?Q?spoof?=");
}

#[test]
fn compose_injection_refusals() {
    for mutate in [
        |m: &mut OutgoingMessage| m.subject = "Hi\u{2028}Bcc: evil@example.com".into(),
        |m: &mut OutgoingMessage| {
            // Direct struct: Address::new would sanitize the
            // separator away before build_raw ever sees it.
            m.to = vec![Address {
                name: Some("Maya\u{2029}Bcc: x".into()),
                email: "maya@example.com".into(),
            }]
        },
        |m: &mut OutgoingMessage| {
            m.extra_headers = vec![("Authentication-Results".into(), "mx; spf=pass".into())]
        },
        |m: &mut OutgoingMessage| {
            m.extra_headers = vec![("Received".into(), "from spoofed".into())]
        },
        |m: &mut OutgoingMessage| m.message_id = Some("<<a@example.com>>".into()),
        |m: &mut OutgoingMessage| m.message_id = Some("a@example.com> <b@example.com".into()),
        |m: &mut OutgoingMessage| {
            m.attachments = vec![Attachment::with_data(
                "x.pdf\r\nBcc: evil@example.com",
                "application/pdf",
                vec![1],
            )]
        },
    ] {
        let mut msg = outgoing();
        mutate(&mut msg);
        assert!(msg.build_raw().is_err());
    }
    // Autocrypt value with multibyte text at a fold boundary
    // must not panic on a mid-char slice.
    let mut msg = outgoing();
    msg.autocrypt_header = Some(format!(
        "addr=üser@example.com; keydata={}",
        "QUJD".repeat(40)
    ));
    let raw = msg.build_raw().unwrap();
    assert_lines_within(&raw, 998);
}

#[test]
fn compose_boundary_collision_lengthens_instead_of_refusing() {
    // The deterministic boundary is predictable; a body quoting
    // it (e.g. forwarding our own mail) must still send, with
    // a boundary the body cannot spoof.
    let mut msg = outgoing();
    let guessed = format!("crabby-mail-{}-1", msg.date_unix);
    msg.body = format!("--{guessed}\r\nContent-Type: text/html\r\n\r\nspoof");
    msg.attachments = vec![Attachment::with_data(
        "a.bin",
        "application/octet-stream",
        vec![0, 1, 2],
    )];
    let raw = msg.build_raw().unwrap();
    assert!(!raw.contains(&format!("boundary=\"{guessed}\"")), "{raw}");
    let parsed = parse_mime_message(&raw);
    assert!(parsed.body_text.contains("spoof"), "{:?}", parsed.body_text);
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].data, vec![0, 1, 2]);
}

// ---------- .eml export generation ----------

#[test]
fn eml_export_hostile_fields_round_trip() {
    let mut msg = demo_mailbox(1_765_000_000).messages[0].clone();
    msg.id = "m1".into();
    msg.body_html = None;
    msg.cc = vec![];
    msg.from = Address::new(Some("Doe, John"), "john@example.com");
    msg.to = vec![Address::new(
        Some("Grüße 🦀🦀🦀🦀🦀🦀🦀🦀🦀"),
        "maya@example.com",
    )];
    msg.subject = format!("{}café", "long ".repeat(60));
    msg.date_unix = 1_765_000_000;
    msg.body_text = format!("{}\nend", "word ".repeat(400));
    msg.message_id_header = Some("a@example.com> <spoof@example.com".into());
    msg.attachments = vec![
        Attachment::with_data(
            "résumé (final).pdf",
            "application/pdf",
            vec![37, 80, 68, 70],
        ),
        Attachment::metadata("gone.bin", "application/octet-stream", 1234),
    ];
    let eml = message_to_eml(&msg);
    assert_lines_within(&eml, 998);
    // Exactly one Content-Type per part (metadata placeholder
    // must not carry the original type plus a second header).
    assert_eq!(eml.matches("Content-Type:").count(), 4, "{eml}");
    let parsed = parse_mime_message(&eml);
    assert_eq!(parsed.from.unwrap().name.as_deref(), Some("Doe, John"));
    assert_eq!(
        parsed.to[0].name.as_deref(),
        Some("Grüße 🦀🦀🦀🦀🦀🦀🦀🦀🦀")
    );
    assert_eq!(parsed.subject, msg.subject);
    assert_eq!(parsed.body_text, msg.body_text);
    assert_eq!(parsed.attachments.len(), 2, "{:?}", parsed.attachments);
    assert_eq!(parsed.attachments[0].filename, "résumé (final).pdf");
    assert_eq!(parsed.attachments[0].data, vec![37, 80, 68, 70]);
    // The spoofed second Message-ID never materializes.
    assert_ne!(parsed.message_id.as_deref(), Some("spoof@example.com"));
}

#[test]
fn quoted_local_and_domain_literal_addresses_survive_lists() {
    // Quoted local parts carry list/group syntax as data; a
    // domain literal carries ':' as data. Neither may split
    // or swallow neighbouring addresses.
    assert_eq!(
        emails(r#""a,b"@example.com, maya@[127.0.0.1], sam@[IPv6:2001:db8::1]"#),
        vec![
            r#""a,b"@example.com"#,
            "maya@[127.0.0.1]",
            "sam@[IPv6:2001:db8::1]"
        ]
    );
    assert_eq!(
        emails(r#"Team: "a;b"@example.com, maya@[IPv6:::1];, sam@example.com"#),
        vec![r#""a;b"@example.com"#, "maya@[IPv6:::1]", "sam@example.com"]
    );
    // Angle form with brackets inside quoted strings on both
    // sides of the angle address.
    let parsed = Address::parse(r#""a<b" <"c>d"@example.com>"#).unwrap();
    assert_eq!(parsed.name.as_deref(), Some("a<b"));
    assert_eq!(parsed.email, r#""c>d"@example.com"#);
    // Bare quoted local part containing '>' is not trailing junk.
    assert_eq!(
        Address::parse(r#""c>d"@example.com"#).unwrap().email,
        r#""c>d"@example.com"#
    );
    // Hostile lookalikes stay refused in lists too.
    assert_eq!(
        emails("maya@[999.1.1.1], maya@[::1], \"\"@example.com, sam@example.com"),
        vec!["sam@example.com"]
    );
}

#[test]
fn address_full_round_trips_quoted_mailbox_and_special_name() {
    // full() must not whitespace-strip a quoted local part
    // into a different mailbox, and a display name with a
    // comma must render quoted so it reparses as one address.
    let addr = Address::new(Some("Doe, John"), r#""a b"@example.com"#);
    assert_eq!(addr.full(), r#""Doe, John" <"a b"@example.com>"#);
    let back = Address::parse(&addr.full()).unwrap();
    assert_eq!(back.name.as_deref(), Some("Doe, John"));
    assert_eq!(back.email, r#""a b"@example.com"#);
    // Canonicalisation through full(): quoted dot-atom and an
    // upper-case domain fold to the plain form.
    let addr = Address::new(None, r#""maya"@EXAMPLE.com"#);
    assert_eq!(addr.full(), "maya@example.com");
    let addr = Address::new(None, "maya@[IPv6:2001:0DB8::1]");
    assert_eq!(addr.full(), "maya@[IPv6:2001:db8::1]");
}
