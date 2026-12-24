//! Seeded corpus for the Gmail X-GM-EXT-1 + WITHIN (RFC 5032)
//! + IMAP ID (RFC 2971) bundle (Chief lane 3, 2026-12-23).
//! Offline evidence only; real Gmail/Cyrus/Dovecot proof is
//! still owed (see GAPS.md). Gmail examples follow Google's
//! IMAP extensions document (X-GM-MSGID/X-GM-THRID 64-bit IDs,
//! X-GM-LABELS astring list, X-GM-RAW search).

use crabby_mail::imap_gmail::{
    decode_modified_utf7, encode_modified_utf7, gmail_label_wire, gmail_labels_wire, imap_id_wire,
    parse_gmail_fetch_line, parse_imap_id_line, validate_gmail_label, validate_gmail_raw,
    within_wire, GmailLabel, WithinAge, MAX_GMAIL_LABELS,
};

#[test]
fn gmail_fetch_line_google_examples() {
    let one = parse_gmail_fetch_line("* 1 FETCH (X-GM-MSGID 1278455344230334865)")
        .unwrap()
        .unwrap();
    assert_eq!(one.seq, 1);
    assert_eq!(one.msgid, Some(1278455344230334865));
    assert_eq!(one.thrid, None);
    assert_eq!(one.labels, None);

    let labelled = parse_gmail_fetch_line(
        "* 1 FETCH (UID 42 X-GM-LABELS (\\Inbox \\Sent Important \"Muy Importante\") \
         X-GM-THRID 1266894439832287888 X-GM-MSGID 1278455344230334865)",
    )
    .unwrap()
    .unwrap();
    assert_eq!(labelled.uid, Some(42));
    assert_eq!(labelled.thrid, Some(1266894439832287888));
    let labels = labelled.labels.unwrap();
    assert_eq!(
        labels.iter().map(|l| l.name()).collect::<Vec<_>>(),
        vec!["\\Inbox", "\\Sent", "Important", "Muy Importante"]
    );
    assert!(labels[0].is_system());
    assert!(!labels[2].is_system());

    let empty = parse_gmail_fetch_line("* 3 FETCH (X-GM-LABELS ())")
        .unwrap()
        .unwrap();
    assert_eq!(empty.labels, Some(vec![]));
    // A FETCH line with no Gmail items is not ours.
    assert_eq!(
        parse_gmail_fetch_line("* 4 FETCH (UID 9 FLAGS (\\Seen))").unwrap(),
        None
    );
    assert_eq!(parse_gmail_fetch_line("* 5 EXISTS").unwrap(), None);
}

#[test]
fn gmail_fetch_line_hostile_refused_by_name() {
    for bad in [
        // Duplicate item: two readers could pick different IDs.
        "* 1 FETCH (X-GM-MSGID 5 X-GM-MSGID 6)",
        "* 1 FETCH (X-GM-LABELS (a) X-GM-LABELS (b))",
        // Zero / leading-zero / overflow / signed 64-bit IDs.
        "* 1 FETCH (X-GM-MSGID 0)",
        "* 1 FETCH (X-GM-MSGID 007)",
        "* 1 FETCH (X-GM-MSGID 18446744073709551616)",
        "* 1 FETCH (X-GM-THRID -1)",
        "* 1 FETCH (X-GM-MSGID)",
        // Label list must be a parenthesised astring list.
        "* 1 FETCH (X-GM-LABELS foo)",
        "* 1 FETCH (X-GM-LABELS (\"unterminated))",
        "* 1 FETCH (X-GM-LABELS (a\\qb))",
        "* 1 FETCH (X-GM-LABELS (a a))",
        "* 0 FETCH (X-GM-MSGID 5)",
        "* 1 FETCH (X-GM-MSGID 5",
    ] {
        assert!(parse_gmail_fetch_line(bad).is_err(), "accepted {bad:?}");
    }
    // Label count bound.
    let many = (0..=MAX_GMAIL_LABELS)
        .map(|i| format!("l{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(parse_gmail_fetch_line(&format!("* 1 FETCH (X-GM-LABELS ({many})))")).is_err());
}

#[test]
fn gmail_label_validation_and_wire() {
    assert_eq!(gmail_label_wire("foo").unwrap(), "foo");
    assert_eq!(gmail_label_wire("\\Inbox").unwrap(), "\\Inbox");
    assert_eq!(
        gmail_label_wire("Muy Importante").unwrap(),
        "\"Muy Importante\""
    );
    // Quote/backslash inside a user label are escaped, never raw.
    assert_eq!(gmail_label_wire("a\"b").unwrap(), "\"a\\\"b\"");
    for bad in ["", " ", "\\", "\\Bad Label", "a\r\nb", "a\0b", "[Gmail]"] {
        assert!(validate_gmail_label(bad).is_err(), "accepted {bad:?}");
    }
    // Non-ASCII labels ride modified UTF-7 (RFC 3501 section
    // 5.1.3), as Gmail documents for X-GM-LABELS.
    let wire = gmail_label_wire("caf\u{e9}").unwrap();
    assert_eq!(wire, "caf&AOk-");
    let parsed = parse_gmail_fetch_line("* 1 FETCH (X-GM-LABELS (caf&AOk-))")
        .unwrap()
        .unwrap();
    assert_eq!(parsed.labels.unwrap()[0].name(), "caf\u{e9}");
    assert_eq!(
        gmail_labels_wire(&["foo".into(), "Muy Importante".into()]).unwrap(),
        "(foo \"Muy Importante\")"
    );
    assert!(gmail_labels_wire(&["foo".into(), "foo".into()]).is_err());
    assert_eq!(gmail_labels_wire(&[]).unwrap(), "()");
    let label = GmailLabel::parse("\\Drafts").unwrap();
    assert!(label.is_system());
    assert_eq!(label.wire().unwrap(), "\\Drafts");
}

#[test]
fn modified_utf7_round_trip_and_hostile() {
    for text in ["INBOX", "caf\u{e9}", "\u{65e5}\u{672c}\u{8a9e}", "a&b", ""] {
        let encoded = encode_modified_utf7(text);
        assert_eq!(decode_modified_utf7(&encoded).unwrap(), text, "{text:?}");
    }
    assert_eq!(encode_modified_utf7("a&b"), "a&-b");
    for bad in ["&", "&-", "&A", "&AOk", "&!!!!-", "caf&AOk", "&AA-"] {
        // "&-" is the escaped ampersand (valid); the rest refuse.
        if bad == "&-" {
            assert_eq!(decode_modified_utf7(bad).unwrap(), "&");
        } else {
            assert!(decode_modified_utf7(bad).is_err(), "accepted {bad:?}");
        }
    }
}

#[test]
fn gmail_raw_validation() {
    assert_eq!(
        validate_gmail_raw("has:attachment in:unread").unwrap(),
        "\"has:attachment in:unread\""
    );
    assert_eq!(
        validate_gmail_raw("label:\"Muy Importante\"").unwrap(),
        "\"label:\\\"Muy Importante\\\"\""
    );
    for bad in ["", "  ", "a\r\nUID SEARCH ALL", "a\0b"] {
        assert!(validate_gmail_raw(bad).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn within_age_wire_and_bounds() {
    assert_eq!(
        within_wire(WithinAge::Older(86_400)).unwrap(),
        "OLDER 86400"
    );
    assert_eq!(
        within_wire(WithinAge::Younger(3600)).unwrap(),
        "YOUNGER 3600"
    );
    // RFC 5032: non-zero seconds; refuse 0 rather than send a
    // key every server must BAD.
    assert!(within_wire(WithinAge::Older(0)).is_err());
    assert!(within_wire(WithinAge::Younger(0)).is_err());
    assert!(within_wire(WithinAge::Older(u64::MAX)).is_err());
}

#[test]
fn imap_id_wire_and_parse() {
    assert_eq!(imap_id_wire(&[]).unwrap(), "ID NIL");
    assert_eq!(
        imap_id_wire(&[
            ("name".into(), Some("CrabbyFiles Mail".into())),
            ("version".into(), Some("0.2.0".into())),
        ])
        .unwrap(),
        "ID (\"name\" \"CrabbyFiles Mail\" \"version\" \"0.2.0\")"
    );
    // RFC 2971 limits: field names from the registry shape,
    // values bounded, no duplicates, no injection.
    assert!(imap_id_wire(&[("bad name".into(), Some("x".into()))]).is_err());
    assert!(imap_id_wire(&[("name".into(), Some("a\r\nb".into()))]).is_err());
    assert!(imap_id_wire(&[
        ("name".into(), Some("a".into())),
        ("NAME".into(), Some("b".into())),
    ])
    .is_err());
    assert!(imap_id_wire(&[("name".into(), Some("x".repeat(1025)))]).is_err());

    let server = parse_imap_id_line(
        "* ID (\"name\" \"GImap\" \"vendor\" \"Google, Inc.\" \
         \"support-url\" \"http://mail.google.com/support\" \"remote-host\" NIL)",
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        server,
        vec![
            ("name".to_string(), Some("GImap".to_string())),
            ("vendor".to_string(), Some("Google, Inc.".to_string())),
            (
                "support-url".to_string(),
                Some("http://mail.google.com/support".to_string())
            ),
            ("remote-host".to_string(), None),
        ]
    );
    assert_eq!(parse_imap_id_line("* ID NIL").unwrap(), Some(vec![]));
    assert_eq!(parse_imap_id_line("* OK ready").unwrap(), None);
    for bad in [
        "* ID (\"name\")",
        "* ID (\"name\" \"a\" \"name\" \"b\")",
        "* ID (name \"a\")",
        "* ID (\"name\" \"a\"",
        "* ID ()",
    ] {
        assert!(parse_imap_id_line(bad).is_err(), "accepted {bad:?}");
    }
}
