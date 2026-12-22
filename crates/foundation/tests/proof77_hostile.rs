//! Proof77 seeded hostile/false-ready tests (foundation).
use foundation::audit::{verify_file, AuditConfig, AuditRecord, PersistentAuditLog};
use foundation::color::Color;
use foundation::config::{Config, Value};
use foundation::i18n::{Locale, MessageCatalog};
use foundation::tls::*;
use foundation::tls_client::{pem_blocks, verify_chain, RootStore};
use foundation::verify::{BigUint, HashAlg, RsaPublicKey};

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.extend_from_slice(&[0x81, content.len() as u8]);
    } else {
        out.extend_from_slice(&[0x82, (content.len() >> 8) as u8, content.len() as u8]);
    }
    out.extend_from_slice(content);
    out
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der(0x30, &parts.concat())
}
fn oid_ed() -> Vec<u8> {
    der(0x06, &[0x2b, 0x65, 0x70])
}
fn alg() -> Vec<u8> {
    seq(&[oid_ed()])
}
fn name_with(cn: &[u8], tag: u8) -> Vec<u8> {
    // Name ::= SEQUENCE OF SET OF SEQUENCE { OID 2.5.4.3, value }
    seq(&[der(
        0x31,
        &seq(&[der(0x06, &[0x55, 0x04, 0x03]), der(tag, cn)]),
    )])
}
fn cert_der(
    not_before: &[u8],
    not_after: &[u8],
    extensions: Option<Vec<Vec<u8>>>,
    serial: &[u8],
    tbs_alg: Vec<u8>,
) -> Vec<u8> {
    let validity = seq(&[der(0x17, not_before), der(0x17, not_after)]);
    let spki = seq(&[alg(), der(0x03, &[&[0u8], &[7u8; 32][..]].concat())]);
    let mut fields = vec![
        der(0xa0, &der(0x02, &[2])),
        der(0x02, serial),
        tbs_alg,
        name_with(b"issuer", 0x0c),
        validity,
        name_with(b"subject", 0x0c),
        spki,
    ];
    if let Some(exts) = extensions {
        fields.push(der(0xa3, &seq(&exts)));
    }
    seq(&[seq(&fields), alg(), der(0x03, &[0, 9, 9, 9])])
}
fn good_cert() -> Vec<u8> {
    cert_der(b"250101000000Z", b"350101000000Z", None, &[1], alg())
}
fn ext(oid_content: &[u8], critical: Option<&[u8]>, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der(0x06, oid_content)];
    if let Some(c) = critical {
        parts.push(der(0x01, c));
    }
    parts.push(der(0x04, value));
    seq(&parts)
}

#[test]
fn proof77_record_and_handshake_bodies_strict() {
    assert!(decode_record(&[99, 0x03, 0x03, 0, 0]).is_err());
    assert!(decode_record(&[22, 0x02, 0x00, 0, 0]).is_err());
    assert!(decode_record(&[22, 0x03, 0x04, 0, 0]).is_err());
    assert!(encode_record(99, b"x").is_err());
    // Certificate message: trailing bytes, empty list, empty cert,
    // duplicate per-entry extensions.
    let mut msg = vec![0u8, 0, 0, 0];
    assert!(parse_certificate_message(&msg).is_err(), "empty list");
    msg = vec![0, 0, 0, 6, 0, 0, 1, b'A', 0, 0];
    assert!(parse_certificate_message(&msg).is_ok());
    let mut trailing = msg.clone();
    trailing.push(0);
    assert!(parse_certificate_message(&trailing).is_err(), "trailing");
    let dup = vec![0, 0, 0, 16, 0, 0, 1, b'A', 0, 8, 0, 5, 0, 0, 0, 5, 0, 0];
    assert!(parse_certificate_message(&dup).is_err(), "dup ext");
    assert!(parse_certificate_verify(&[0x04, 0x03, 0, 1, b'x', 0]).is_err());
    assert!(
        parse_certificate_verify(&[0x04, 0x03, 0, 0]).is_err(),
        "empty sig"
    );
}

fn server_hello(exts: &[(u16, Vec<u8>)], legacy: u16, session: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&legacy.to_be_bytes());
    body.extend_from_slice(&[7u8; 32]);
    body.push(session.len() as u8);
    body.extend_from_slice(session);
    body.extend_from_slice(&[0x13, 0x01, 0]);
    let mut e = Vec::new();
    for (t, b) in exts {
        e.extend_from_slice(&t.to_be_bytes());
        e.extend_from_slice(&(b.len() as u16).to_be_bytes());
        e.extend_from_slice(b);
    }
    body.extend_from_slice(&(e.len() as u16).to_be_bytes());
    body.extend_from_slice(&e);
    body
}

#[test]
fn proof77_server_hello_strict() {
    let good = server_hello(
        &[
            (43, vec![0x03, 0x04]),
            (51, [vec![0, 0x1d, 0, 32], vec![1u8; 32]].concat()),
        ],
        0x0303,
        &[],
    );
    assert!(parse_server_hello(&good).is_ok());
    assert!(parse_server_hello(&server_hello(&[(43, vec![3, 4])], 0x0301, &[])).is_err());
    assert!(parse_server_hello(&server_hello(&[(43, vec![3, 4])], 0x0303, &[1u8; 33])).is_err());
    let dup = server_hello(&[(43, vec![3, 4]), (43, vec![3, 3])], 0x0303, &[]);
    assert!(parse_server_hello(&dup).is_err(), "duplicate ext last-wins");
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(
        parse_server_hello(&trailing).is_err(),
        "trailing after exts"
    );
    // key_share with trailing inner bytes; cookie in a non-HRR hello.
    let ks_trail = server_hello(
        &[(43, vec![3, 4]), (51, [vec![0, 0x1d, 0, 1, 9, 9]].concat())],
        0x0303,
        &[],
    );
    assert!(parse_server_hello(&ks_trail).is_err());
    let cookie = server_hello(&[(43, vec![3, 4]), (44, vec![0, 1, 9])], 0x0303, &[]);
    assert!(parse_server_hello(&cookie).is_err(), "cookie outside HRR");
    let no_exts = {
        let mut b = server_hello(&[], 0x0303, &[]);
        b.truncate(b.len() - 2);
        b
    };
    assert!(parse_server_hello(&no_exts).is_err(), "extensions required");
}

fn hello_params() -> ClientHelloParams {
    ClientHelloParams {
        server_name: Some("example.com".into()),
        random: [1u8; 32],
        session_id: vec![],
        alpn: vec!["h2".into()],
        cipher_suites: vec![CipherSuite::Aes128GcmSha256],
        supported_groups: vec![GROUP_X25519],
        key_shares: vec![(GROUP_X25519, vec![2u8; 32])],
        cookie: None,
    }
}

#[test]
fn proof77_client_hello_identity_and_truncation() {
    assert!(build_client_hello(&hello_params()).is_ok());
    for bad_name in [
        "exa mple.com",
        "-example.com",
        "example-.com",
        "example..com",
        ".example.com",
        "example.com.",
        "exam_ple.com",
        "127.0.0.1",
        "example\u{202e}.com",
        "a".repeat(64).as_str(),
    ] {
        let mut p = hello_params();
        p.server_name = Some(bad_name.to_string());
        assert!(build_client_hello(&p).is_err(), "sni {bad_name:?}");
    }
    let mut p = hello_params();
    p.alpn = vec!["h2".into(), "h2".into()];
    assert!(build_client_hello(&p).is_err(), "duplicate alpn");
    let mut p = hello_params();
    p.alpn = vec!["h 2".into()];
    assert!(build_client_hello(&p).is_err(), "alpn space");
    let mut p = hello_params();
    p.cipher_suites = vec![CipherSuite::Aes128GcmSha256; 2];
    assert!(build_client_hello(&p).is_err(), "duplicate suite");
    let mut p = hello_params();
    p.supported_groups = vec![GROUP_X25519, GROUP_X25519];
    assert!(build_client_hello(&p).is_err(), "duplicate group");
    let mut p = hello_params();
    p.key_shares = vec![(GROUP_SECP256R1, vec![4u8; 65])];
    assert!(build_client_hello(&p).is_err(), "share group not supported");
    let mut p = hello_params();
    p.key_shares = vec![(GROUP_X25519, vec![2u8; 31])];
    assert!(build_client_hello(&p).is_err(), "share length");
    let mut p = hello_params();
    p.cookie = Some(vec![0u8; 70_000]);
    assert!(build_client_hello(&p).is_err(), "cookie length truncation");
    let mut p = hello_params();
    p.cookie = Some(vec![]);
    assert!(build_client_hello(&p).is_err(), "empty cookie");
}

#[test]
fn proof77_record_protection_state() {
    let mut tx = RecordProtector::new(CipherSuite::Aes128GcmSha256, &[3u8; 32]);
    assert!(tx.encrypt(99, b"x").is_err(), "inner type");
    assert!(tx.encrypt(20, b"x").is_err(), "ccs inner");
    // Incoherent TrafficKeys (public fields) must error, not panic.
    let bad = TrafficKeys {
        suite: CipherSuite::ChaCha20Poly1305Sha256,
        key: vec![1, 2, 3],
        iv: [0u8; 12],
    };
    let mut tx = RecordProtector::from_keys(bad.clone());
    assert!(tx.encrypt(23, b"x").is_err());
    let mut rx = RecordUnprotector::from_keys(bad);
    let rec = encode_record(23, &[0u8; 32]).unwrap();
    assert!(rx.decrypt(&rec).is_err());
    // Header that does not describe the record must not be AAD fodder.
    let mut tx = RecordProtector::new(CipherSuite::Aes128GcmSha256, &[3u8; 32]);
    let sealed = tx.encrypt(23, b"hello").unwrap();
    let (record, _) = decode_record(&sealed).unwrap();
    let mut rx = RecordUnprotector::new(CipherSuite::Aes128GcmSha256, &[3u8; 32]);
    assert!(
        rx.decrypt_record(&record, &[23, 3, 3]).is_err(),
        "short header"
    );
    let mut rx = RecordUnprotector::new(CipherSuite::Aes128GcmSha256, &[3u8; 32]);
    assert!(
        rx.decrypt_record(&record, &[23, 3, 3, 0, 1]).is_err(),
        "lying header"
    );
}

#[test]
#[should_panic(expected = "HKDF")]
fn proof77_hkdf_expand_over_limit_named() {
    let _ = hkdf_expand(
        CipherSuite::Aes128GcmSha256,
        &[1u8; 32],
        b"info",
        255 * 32 + 1,
    );
}

#[test]
fn proof77_cert_time_and_structure() {
    let c = parse_certificate(&good_cert()).unwrap();
    assert_eq!(c.not_before.second, 0);
    // Seconds must be read (was always 0), ranges enforced, tail exact.
    let c = parse_certificate(&cert_der(
        b"250101000059Z",
        b"350101000000Z",
        None,
        &[1],
        alg(),
    ))
    .unwrap();
    assert_eq!(c.not_before.second, 59);
    for (nb, na) in [
        (&b"251301000000Z"[..], &b"350101000000Z"[..]),
        (b"250230000000Z", b"350101000000Z"),
        (b"250101240000Z", b"350101000000Z"),
        (b"250101000060Z", b"350101000000Z"),
        (b"250101000000Zjunk", b"350101000000Z"),
        (b"+50101000000Z", b"350101000000Z"),
        (b"2501010000Z", b"350101000000Z"),
    ] {
        assert!(
            parse_certificate(&cert_der(nb, na, None, &[1], alg())).is_err(),
            "{:?}",
            String::from_utf8_lossy(nb)
        );
    }
    // Serial: empty / negative / non-minimal / overlong.
    for serial in [&[][..], &[0x80][..], &[0, 1][..], &[1u8; 21][..]] {
        assert!(
            parse_certificate(&cert_der(
                b"250101000000Z",
                b"350101000000Z",
                None,
                serial,
                alg()
            ))
            .is_err(),
            "serial {serial:?}"
        );
    }
    // TBS signature algorithm must match the outer one.
    let other_alg = seq(&[der(0x06, &[0x2a, 0x03])]);
    assert!(parse_certificate(&cert_der(
        b"250101000000Z",
        b"350101000000Z",
        None,
        &[1],
        other_alg
    ))
    .is_err());
}

#[test]
fn proof77_cert_extensions_strict() {
    let san = |names: Vec<Vec<u8>>| ext(&[0x55, 0x1d, 0x11], None, &seq(&names));
    let dns = |s: &[u8]| der(0x82, s);
    let ok = cert_der(
        b"250101000000Z",
        b"350101000000Z",
        Some(vec![san(vec![dns(b"example.com")])]),
        &[1],
        alg(),
    );
    assert_eq!(
        parse_certificate(&ok).unwrap().san_dns_names,
        ["example.com"]
    );
    // Duplicate extension OID (SAN merging / BC last-wins).
    let dup = cert_der(
        b"250101000000Z",
        b"350101000000Z",
        Some(vec![san(vec![dns(b"a.com")]), san(vec![dns(b"b.com")])]),
        &[1],
        alg(),
    );
    assert!(parse_certificate(&dup).is_err(), "duplicate SAN");
    // Spoofable / malformed SAN names and IP lengths.
    for bad in [
        san(vec![dns(b"exa mple.com")]),
        san(vec![dns("example\u{202e}.com".as_bytes())]),
        san(vec![dns(b"*.com")]),
        san(vec![dns(b"a..com")]),
        san(vec![der(0x87, &[1, 2, 3])]),
        san(vec![]),
    ] {
        let c = cert_der(
            b"250101000000Z",
            b"350101000000Z",
            Some(vec![bad]),
            &[1],
            alg(),
        );
        assert!(parse_certificate(&c).is_err());
    }
    // Extension with 4 parts / non-boolean critical / non-octet value.
    let four = seq(&[
        der(0x06, &[0x55, 0x1d, 0x13]),
        der(0x01, &[0xff]),
        der(0x04, &seq(&[])),
        der(0x04, b"x"),
    ]);
    let c = cert_der(
        b"250101000000Z",
        b"350101000000Z",
        Some(vec![four]),
        &[1],
        alg(),
    );
    assert!(parse_certificate(&c).is_err(), "4-part extension");
    let bad_crit = ext(&[0x55, 0x1d, 0x13], Some(&[1]), &seq(&[]));
    let c = cert_der(
        b"250101000000Z",
        b"350101000000Z",
        Some(vec![bad_crit]),
        &[1],
        alg(),
    );
    assert!(parse_certificate(&c).is_err(), "critical not DER true");
    // basicConstraints malformed must not read as absent.
    let bad_bc = ext(&[0x55, 0x1d, 0x13], None, b"junk");
    let c = cert_der(
        b"250101000000Z",
        b"350101000000Z",
        Some(vec![bad_bc]),
        &[1],
        alg(),
    );
    assert!(parse_certificate(&c).is_err(), "malformed basicConstraints");
}

#[test]
fn proof77_hostname_strict_and_ipv6() {
    for (pat, host) in [
        ("a..com", "a..com"),
        ("-a.com", "-a.com"),
        ("a-.com", "a-.com"),
        ("*.com", "x.com"),
        ("example.com", "exam ple.com"),
        ("example.com", "example\u{202e}.com"),
        ("_dmarc.example.com", "_dmarc.example.com"),
    ] {
        assert!(!hostname_matches(pat, host), "{pat} vs {host}");
    }
    assert!(hostname_matches("*.example.com", "x.example.com"));
    // IPv6 SAN (expanded stored form) matches compressed literal.
    let mut cert = parse_certificate(&good_cert()).unwrap();
    cert.san_ip_addresses = vec!["0:0:0:0:0:0:0:1".into()];
    assert!(verify_hostname(&cert, "::1"));
    assert!(!verify_hostname(&cert, "::2"));
}

#[test]
fn proof77_chain_unknown_critical_and_key_usage() {
    let mut cert = parse_certificate(&good_cert()).unwrap();
    cert.san_dns_names = vec!["example.com".into()];
    cert.not_before.unix_seconds = 0;
    cert.not_after.unix_seconds = i64::MAX / 2;
    let mut roots = RootStore::new();
    roots.add_certificate(cert.clone());
    assert!(verify_chain(&[cert.clone()], &roots, "example.com", 100).is_ok());
    // Unknown critical extension on the leaf/root must refuse.
    let mut bad = cert.clone();
    bad.extensions = vec![("1.2.3.4".into(), true, vec![5, 0])];
    let mut roots = RootStore::new();
    roots.add_certificate(bad.clone());
    assert!(verify_chain(&[bad], &roots, "example.com", 100).is_err());
    // keyUsage present without digitalSignature (bit 0) must refuse;
    // malformed keyUsage must not read as absent.
    for ku in [
        vec![0x03, 0x02, 0x07, 0x00],
        vec![0x03, 0x02, 0x00, 0x04],
        b"junk".to_vec(),
    ] {
        let mut bad = cert.clone();
        bad.extensions = vec![("2.5.29.15".into(), true, ku)];
        let mut roots = RootStore::new();
        roots.add_certificate(bad.clone());
        assert!(verify_chain(&[bad], &roots, "example.com", 100).is_err());
    }
    // Duplicate presented certs / absurd chain length refuse.
    let roots2 = {
        let mut r = RootStore::new();
        r.add_certificate(cert.clone());
        r
    };
    assert!(verify_chain(&vec![cert.clone(); 40], &roots2, "example.com", 100).is_err());
}

#[test]
fn proof77_pem_base64_canonical() {
    for bad in ["QR==", "QQ", "QQ==QQ==", "Q===", "====", "QQ==\nQQ=="] {
        let pem = format!("-----BEGIN CERTIFICATE-----\n{bad}\n-----END CERTIFICATE-----\n");
        assert!(
            pem_blocks(pem.as_bytes(), "CERTIFICATE").is_empty(),
            "{bad:?}"
        );
    }
    let pem = "-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n";
    assert_eq!(pem_blocks(pem.as_bytes(), "CERTIFICATE"), vec![vec![b'A']]);
    // A block with undecodable base64 counts as skipped, not invisible.
    let bad = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    let (store, skipped) = RootStore::from_pem_bundle(bad.as_bytes());
    assert_eq!((store.len(), skipped), (0, 1));
}

#[test]
fn proof77_rsa_exponent_one_forgery_and_pss_top_bits() {
    // e=1: the signature IS the encoded message; anyone can forge.
    let mut modulus = vec![0u8; 256];
    modulus[0] = 0x80;
    modulus[255] = 1;
    let key = RsaPublicKey::new(&modulus, &[1]);
    let digest = foundation::crypto::sha256(b"msg");
    let prefix: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let mut em = vec![0u8, 1];
    em.resize(256 - 19 - 32 - 1, 0xff);
    em.push(0);
    em.extend_from_slice(&prefix);
    em.extend_from_slice(&digest);
    assert!(
        !key.verify_pkcs1_v15(HashAlg::Sha256, b"msg", &em),
        "e=1 forgery"
    );
    // Even exponent and absurd modulus size also refuse.
    assert!(!RsaPublicKey::new(&modulus, &[2]).verify_pkcs1_v15(HashAlg::Sha256, b"msg", &em));
    // PSS with modulus bit length 513 (em_bits multiple of 8) must
    // return false, not panic on the top-bits shift.
    let mut modulus = vec![0u8; 65];
    modulus[0] = 2;
    modulus[64] = 1;
    let key = RsaPublicKey {
        modulus: BigUint::from_be_bytes(&modulus),
        exponent: BigUint::from_u64(3),
    };
    let mut sig = vec![0u8; 65];
    sig[64] = 2;
    assert!(!key.verify_pss(HashAlg::Sha256, HashAlg::Sha256, None, b"msg", &sig));
}

#[test]
fn proof77_audit_identity_spoof_and_torn_empty() {
    let dir = std::env::temp_dir().join(format!("crabby-proof77-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.jsonl");
    let mut log = PersistentAuditLog::open(&path, AuditConfig::default()).unwrap();
    let base = AuditRecord {
        unix_time: 1_700_000_000,
        actor: "tester",
        action: "files.list",
        outcome: "completed",
        detail: "x",
    };
    for bad in [
        AuditRecord {
            actor: "admin\u{202e}evil",
            ..base
        },
        AuditRecord {
            actor: "admin\u{200b}",
            ..base
        },
        AuditRecord {
            action: "files.list\u{2060}",
            ..base
        },
        AuditRecord {
            outcome: "completed\u{feff}",
            ..base
        },
        AuditRecord {
            actor: "a\nb",
            ..base
        },
        AuditRecord {
            unix_time: -1,
            ..base
        },
        AuditRecord {
            actor: &"a".repeat(300),
            ..base
        },
    ] {
        assert!(log.append(bad).is_err(), "{bad:?}");
        assert!(log.poisoned_reason().is_none(), "{bad:?}");
    }
    assert_eq!(log.append(base).unwrap().seq, 1);
    drop(log);
    // Garbage partial tail with no anchor and no entries: open must
    // refuse rather than anchor genesis over foreign bytes.
    let path2 = dir.join("torn.jsonl");
    std::fs::write(&path2, b"{\"v\":1,\"seq\":1,partial").unwrap();
    assert!(PersistentAuditLog::open(&path2, AuditConfig::default()).is_err());
    assert!(verify_file(&path2, None).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof77_config_spoof_and_bounds() {
    // Visible key carrying bidi/format characters.
    assert!(Config::parse("\"a\u{202e}b\" = 1\n").is_err());
    assert!(Config::parse("\"a\u{2060}b\" = 1\n").is_err());
    assert!(Config::parse("\"a\u{061c}b\" = 1\n").is_err());
    // Extended invisible set in comments.
    assert!(Config::parse("a = 1 # hi\u{200b}there\n").is_err());
    assert!(Config::parse("a = 1 # hi\u{feff}there\n").is_err());
    // Serialized strings escape format characters visibly.
    let mut cfg = Config::new();
    cfg.set("k", Value::String("a\u{202e}b".into()));
    let text = cfg.serialize();
    assert!(!text.contains('\u{202e}'), "{text:?}");
    assert_eq!(
        Config::parse(&text).unwrap().get_string("k"),
        Some("a\u{202e}b")
    );
    // set() refuses spoofable segments.
    let mut cfg = Config::new();
    cfg.set("a\u{202e}b", Value::Integer(1));
    assert!(cfg.is_empty());
    // Header-defined table extended by dotted key in the super-table.
    assert!(Config::parse("[a.b]\nx = 1\n[a]\nb.c = 2\n").is_err());
    // Entry-count bound: hostile settings cannot force unbounded entries.
    let mut big = String::new();
    for i in 0..300_000 {
        big.push_str(&format!("k{i} = 1\n"));
    }
    assert!(Config::parse(&big).is_err());
}

#[test]
fn proof77_i18n_identity() {
    for bad in [
        "en-u",
        "en-x",
        "en-u-!",
        "en-u-ca-buddhist-u-nu-latn",
        "de_DE.!!!",
        "de_DE.",
        "de@latin.junk",
        "de@.latin",
        "en-abcdefghi",
    ] {
        assert_eq!(Locale::parse(bad).tag(), "en", "{bad:?}");
    }
    assert_eq!(Locale::parse("en-US-u-ca-buddhist").tag(), "en-US");
    assert_eq!(Locale::parse("de_DE.UTF-8@euro").tag(), "de-DE");
    // Public-field Locale with spoofed fragments canonicalizes safely.
    let raw = Locale {
        language: "de\u{202e}".into(),
        script: Some("Arab\u{202e}".into()),
        region: Some("DE\u{200b}".into()),
    };
    assert_eq!(raw.tag(), "en");
    assert!(!raw.tag().contains('\u{202e}'));
    // Catalog keys carrying format characters are refused.
    let mut cat = MessageCatalog::new("en");
    cat.add("en", "greet\u{202e}ing", "hi");
    assert!(!cat.contains(&Locale::english(), "greet\u{202e}ing"));
    cat.add("en", "greeting", "hi {name} {name}");
    let big = "x".repeat(100_000);
    let out = cat.format(&Locale::english(), "greeting", &[("name", &big)]);
    assert!(
        out.len() <= 70_000,
        "template expansion bounded: {}",
        out.len()
    );
}

#[test]
fn proof77_color_canonical() {
    assert_eq!(Color::from_css("hsl(120 deg, 100%, 50%)"), None);
    assert_eq!(Color::from_hex("\u{00a0}#FF8000"), None);
    assert_eq!(Color::from_css("\u{00a0}rgb(255,0,0)"), None);
    assert_eq!(
        Color::from_css("hsl(120deg, 100%, 50%)"),
        Some(Color::rgb(0, 255, 0))
    );
}
