use foundation::config::{Config, Value};

#[test]
fn config_rejects_redefinition_and_silent_numeric_change() {
    for bad in [
        "[a]\nx=1\n[a]\ny=2\n",
        "a={b=1}\na.c=2\n",
        "x=1e-999\n",
        "x=+0x10\n",
        "x=0x_FF\n",
        "x=1_e3\n",
        "x=-0x8000000000000001\n", // past i64::MIN; must not saturate/wrap
        "x=0x8000000000000000\n",  // past i64::MAX
    ] {
        assert!(
            Config::parse(bad).is_err(),
            "{bad:?} -> {:?}",
            Config::parse(bad)
        );
    }
    // Exactly i64::MIN in signed radix is representable (as in
    // decimal) and parses exactly, never saturates.
    assert_eq!(
        Config::parse("x=-0x8000000000000000\n")
            .unwrap()
            .get_int("x"),
        Some(i64::MIN)
    );
    // Error must not reflect an unbounded hostile token.
    let big = format!("x={}", "z".repeat(100_000));
    let e = Config::parse(&big).unwrap_err();
    assert!(e.message.len() < 200, "{}", e.message.len());
}

#[test]
fn config_empty_segments_and_deep_values_do_not_silently_truncate() {
    let mut c = Config::new();
    c.set("a..b", Value::Integer(1));
    c.set(".a", Value::Integer(2));
    c.set("a.", Value::Integer(3));
    assert!(c.is_empty(), "{}", c.serialize());
    assert_eq!(c.get(""), None);
    assert!(!c.remove(""));
    let mut deep = Value::Integer(1);
    for _ in 0..200 {
        deep = Value::Array(vec![deep]);
    }
    c.set("v", deep);
    assert!(
        c.is_empty(),
        "deep value must not serialize as truncated []"
    );
}

#[test]
fn audit_verify_empty_log_with_missing_anchor_refuses() {
    let dir = std::env::temp_dir().join(format!("crabby-proof21-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.jsonl");
    std::fs::write(&log, "").unwrap();
    let anchor = foundation::audit::anchor_path_for(&log);
    assert!(
        foundation::audit::verify_file(&log, Some(&anchor)).is_err(),
        "truncated-to-empty + deleted anchor must not verify"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn der_parsers_reject_noncanonical_encodings() {
    // SPKI Ed25519 with long-form length for a short sequence.
    let mut der = vec![
        0x30, 0x81, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(&[7u8; 32]);
    assert!(
        foundation::verify::parse_spki(&der).is_none(),
        "non-minimal length"
    );
    // OID arc with leading 0x80 (non-minimal base-128) and overflowing arc.
    let mut der2 = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x80, 0x70, 0x03, 0x21, 0x00,
    ];
    der2.extend_from_slice(&[7u8; 32]);
    assert!(
        foundation::verify::parse_spki(&der2).is_none(),
        "non-minimal OID arc"
    );
    // PSS params: duplicate hash field (with a valid MGF field,
    // so only the duplication can cause refusal), negative salt,
    // and trailer != 1 must all refuse.
    let hash_alg = [
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    ];
    // mgf1 AlgorithmIdentifier { OID 1.2.840.113549.1.1.8, hashAlg }
    let mut mgf = vec![
        0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08,
    ];
    mgf.extend_from_slice(&hash_alg);
    let field = |tag: u8, content: &[u8]| {
        let mut v = vec![tag, content.len() as u8];
        v.extend_from_slice(content);
        v
    };
    let wrap = |body: Vec<u8>| {
        let mut v = vec![0x30, body.len() as u8];
        v.extend_from_slice(&body);
        v
    };
    let mut dup = field(0xa0, &hash_alg);
    dup.extend(field(0xa0, &hash_alg));
    dup.extend(field(0xa1, &mgf));
    assert!(
        foundation::verify::parse_pss_params(&wrap(dup)).is_none(),
        "duplicate PSS field"
    );
    let mut neg_salt = field(0xa0, &hash_alg);
    neg_salt.extend(field(0xa1, &mgf));
    neg_salt.extend(field(0xa2, &[0x02, 0x01, 0x80])); // INTEGER -128
    assert!(
        foundation::verify::parse_pss_params(&wrap(neg_salt)).is_none(),
        "negative salt"
    );
    let mut bad_trailer = field(0xa0, &hash_alg);
    bad_trailer.extend(field(0xa1, &mgf));
    bad_trailer.extend(field(0xa3, &[0x02, 0x01, 0x02])); // trailer 2
    assert!(
        foundation::verify::parse_pss_params(&wrap(bad_trailer)).is_none(),
        "trailer != 1"
    );
    // And the well-formed version parses.
    let mut good = field(0xa0, &hash_alg);
    good.extend(field(0xa1, &mgf));
    good.extend(field(0xa2, &[0x02, 0x01, 0x20]));
    good.extend(field(0xa3, &[0x02, 0x01, 0x01]));
    assert_eq!(
        foundation::verify::parse_pss_params(&wrap(good))
            .unwrap()
            .salt_len,
        32
    );
}
