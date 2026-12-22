//! Proof84 seeded hostile/false-ready tests (foundation TLS/X.509).
//! Each assertion here was reproduced against base df2cb3f4f first:
//! the "must refuse" cases were accepted (or read as ready) there.
use foundation::crypto::x25519_base;
use foundation::tls::*;
use foundation::tls_client::{verify_chain, RootStore};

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
fn oid(content: &[u8]) -> Vec<u8> {
    der(0x06, content)
}
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_C: &[u8] = &[0x55, 0x04, 0x06];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

fn alg(oid_content: &[u8], params: Option<Vec<u8>>) -> Vec<u8> {
    let mut parts = vec![oid(oid_content)];
    if let Some(p) = params {
        parts.push(p);
    }
    seq(&parts)
}
fn atv(oid_content: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
    seq(&[oid(oid_content), der(tag, value)])
}
fn name(cn: &[u8]) -> Vec<u8> {
    seq(&[der(0x31, &atv(OID_CN, 0x0c, cn))])
}
fn ext(oid_content: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![oid(oid_content)];
    if critical {
        parts.push(der(0x01, &[0xff]));
    }
    parts.push(der(0x04, value));
    seq(&parts)
}

struct CertSpec {
    version: Option<u8>,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    not_before: &'static [u8],
    not_after: &'static [u8],
    sig_alg: Vec<u8>,
    spki_alg: Vec<u8>,
    extra_tbs: Vec<Vec<u8>>,
}
impl Default for CertSpec {
    fn default() -> Self {
        Self {
            version: Some(2),
            issuer: name(b"issuer"),
            subject: name(b"subject"),
            not_before: b"250101000000Z",
            not_after: b"350101000000Z",
            sig_alg: alg(OID_ED25519, None),
            spki_alg: alg(OID_ED25519, None),
            extra_tbs: Vec::new(),
        }
    }
}
fn cert_der(spec: CertSpec) -> Vec<u8> {
    let validity = seq(&[der(0x17, spec.not_before), der(0x17, spec.not_after)]);
    let spki = seq(&[spec.spki_alg, der(0x03, &[&[0u8], &[7u8; 32][..]].concat())]);
    let mut fields = Vec::new();
    if let Some(v) = spec.version {
        fields.push(der(0xa0, &der(0x02, &[v])));
    }
    fields.extend([
        der(0x02, &[1]),
        spec.sig_alg.clone(),
        spec.issuer,
        validity,
        spec.subject,
        spki,
    ]);
    fields.extend(spec.extra_tbs);
    seq(&[seq(&fields), spec.sig_alg, der(0x03, &[0, 9, 9, 9])])
}
fn good_cert() -> Vec<u8> {
    cert_der(CertSpec::default())
}
fn san_ext(critical: bool, names: &[Vec<u8>]) -> Vec<u8> {
    ext(OID_SAN, critical, &seq(names))
}
fn with_extensions(exts: Vec<Vec<u8>>) -> Vec<u8> {
    cert_der(CertSpec {
        extra_tbs: vec![der(0xa3, &seq(&exts))],
        ..Default::default()
    })
}

#[test]
fn proof84_record_fragment_limit_per_type() {
    // TLSPlaintext fragments cap at 2^14; only TLSCiphertext
    // (application_data) gets the +256 allowance (RFC 8446 §5.1).
    assert!(encode_record(content_type::HANDSHAKE, &vec![0u8; 16_384]).is_ok());
    assert!(encode_record(content_type::HANDSHAKE, &vec![0u8; 16_385]).is_err());
    assert!(encode_record(content_type::ALERT, &vec![0u8; 16_385]).is_err());
    assert!(encode_record(content_type::APPLICATION_DATA, &vec![0u8; 16_640]).is_ok());
    let mut wire = vec![content_type::HANDSHAKE, 0x03, 0x03, 0x40, 0x01];
    wire.extend_from_slice(&vec![0u8; 16_385]);
    assert!(decode_record(&wire).is_err(), "oversized handshake record");
}

#[test]
fn proof84_client_hello_requires_key_share() {
    let params = ClientHelloParams {
        server_name: Some("example.com".into()),
        random: [1u8; 32],
        session_id: Vec::new(),
        alpn: vec!["http/1.1".into()],
        cipher_suites: vec![CipherSuite::Aes128GcmSha256],
        supported_groups: vec![GROUP_X25519],
        key_shares: Vec::new(),
        cookie: None,
    };
    assert!(build_client_hello(&params).is_err());
}

fn server_hello(suite: CipherSuite, share_group: u16, share: Vec<u8>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&LEGACY_VERSION.to_be_bytes());
    body.extend_from_slice(&[21u8; 32]);
    body.push(0);
    body.extend_from_slice(&suite.to_u16().to_be_bytes());
    body.push(0);
    let mut extensions = Vec::new();
    for (t, b) in [
        (43u16, vec![0x03, 0x04]),
        (
            51u16,
            [
                share_group.to_be_bytes().to_vec(),
                (share.len() as u16).to_be_bytes().to_vec(),
                share,
            ]
            .concat(),
        ),
    ] {
        extensions.extend_from_slice(&t.to_be_bytes());
        extensions.extend_from_slice(&(b.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&b);
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    encode_handshake(handshake_type::SERVER_HELLO, &body)
}

#[test]
fn proof84_server_hello_group_zero_and_terminal_failure() {
    // Group 0 is not a NamedGroup.
    let sh = server_hello(CipherSuite::Aes128GcmSha256, 0, vec![1u8; 32]);
    assert!(parse_server_hello(&sh[4..]).is_err());

    // A rejected ServerHello is terminal: the peer must not get a
    // second attempt against the same ClientHello/transcript.
    let options = TlsClientOptions {
        cipher_suites: vec![CipherSuite::Aes128GcmSha256],
        ..TlsClientOptions::default()
    };
    let mut client = TlsClient::with_keys_and_options(
        Some("example.com".into()),
        vec!["http/1.1".into()],
        options,
        [11u8; 32],
        foundation::p256::p256_private_from_seed(&[12u8; 32]),
        [13u8; 32],
    );
    client.client_hello_record().unwrap();
    let bad = server_hello(
        CipherSuite::ChaCha20Poly1305Sha256,
        GROUP_X25519,
        x25519_base(&[14u8; 32]).to_vec(),
    );
    assert!(client.accept_server_hello(&bad).is_err());
    let good = server_hello(
        CipherSuite::Aes128GcmSha256,
        GROUP_X25519,
        x25519_base(&[14u8; 32]).to_vec(),
    );
    assert!(
        client.accept_server_hello(&good).is_err(),
        "second ServerHello after rejection must refuse"
    );
}

#[test]
fn proof84_unprotector_terminal_after_aead_failure() {
    let suite = CipherSuite::Aes128GcmSha256;
    let secret = [3u8; 32];
    let mut tx = RecordProtector::new(suite, &secret);
    let record = tx
        .encrypt(content_type::APPLICATION_DATA, b"hello")
        .unwrap();
    let mut rx = RecordUnprotector::new(suite, &secret);
    let mut tampered = record.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(rx.decrypt(&tampered).is_err());
    // The genuine record at the same sequence must not be accepted
    // after an authentication failure (no retry oracle).
    assert!(rx.decrypt(&record).is_err());
}

#[test]
fn proof84_certificate_message_caps() {
    let entry = |exts: &[(u16, &[u8])]| {
        let mut e = Vec::new();
        e.extend_from_slice(&[0, 0, 1, b'A']);
        let mut ext_bytes = Vec::new();
        for (t, b) in exts {
            ext_bytes.extend_from_slice(&t.to_be_bytes());
            ext_bytes.extend_from_slice(&(b.len() as u16).to_be_bytes());
            ext_bytes.extend_from_slice(b);
        }
        e.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
        e.extend_from_slice(&ext_bytes);
        e
    };
    let wrap = |entries: Vec<Vec<u8>>| {
        let list = entries.concat();
        let mut body = vec![0u8];
        body.extend_from_slice(&[
            (list.len() >> 16) as u8,
            (list.len() >> 8) as u8,
            list.len() as u8,
        ]);
        body.extend_from_slice(&list);
        body
    };
    assert!(parse_certificate_message(&wrap(vec![entry(&[]); 32])).is_ok());
    assert!(
        parse_certificate_message(&wrap(vec![entry(&[]); 33])).is_err(),
        "more presented certs than chain validation allows"
    );
    let many_exts: Vec<(u16, &[u8])> = (0..17u16).map(|t| (t, &[][..])).collect();
    assert!(
        parse_certificate_message(&wrap(vec![entry(&many_exts)])).is_err(),
        "unbounded per-entry extensions"
    );
}

#[test]
fn proof84_certificate_name_and_version_strict() {
    assert!(parse_certificate(&good_cert()).is_ok());
    // Issuer must be a non-empty Name (RFC 5280 §4.1.2.4).
    let c = cert_der(CertSpec {
        issuer: seq(&[]),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "empty issuer");
    // Empty subject is only legal with a critical SAN.
    let c = cert_der(CertSpec {
        subject: seq(&[]),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "empty subject, no SAN");
    let c = cert_der(CertSpec {
        subject: seq(&[]),
        extra_tbs: vec![der(
            0xa3,
            &seq(&[san_ext(true, &[der(0x82, b"example.com")])]),
        )],
        ..Default::default()
    });
    assert!(
        parse_certificate(&c).is_ok(),
        "empty subject + critical SAN"
    );
    let c = cert_der(CertSpec {
        subject: seq(&[]),
        extra_tbs: vec![der(
            0xa3,
            &seq(&[san_ext(false, &[der(0x82, b"example.com")])]),
        )],
        ..Default::default()
    });
    assert!(
        parse_certificate(&c).is_err(),
        "empty subject + non-critical SAN"
    );
    // Explicit v1 is the DER default and must be omitted.
    let c = cert_der(CertSpec {
        version: Some(0),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "explicit v1");
    // countryName is PrintableString SIZE(2).
    for bad_c in [&b"USA"[..], b"U"] {
        let subject = seq(&[der(0x31, &atv(OID_C, 0x13, bad_c))]);
        let c = cert_der(CertSpec {
            subject,
            ..Default::default()
        });
        assert!(parse_certificate(&c).is_err(), "countryName {bad_c:?}");
    }
    let subject = seq(&[der(0x31, &atv(OID_C, 0x0c, b"US"))]);
    let c = cert_der(CertSpec {
        subject,
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "countryName UTF8String");
    // Validity window must not run backwards.
    let c = cert_der(CertSpec {
        not_before: b"350101000000Z",
        not_after: b"250101000000Z",
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "notBefore after notAfter");
}

#[test]
fn proof84_certificate_rdn_set_and_unique_id_canonical() {
    // RDN is a DER SET OF: encodings strictly sorted, no duplicates.
    let a = atv(OID_CN, 0x0c, b"a");
    let b = atv(&[0x55, 0x04, 0x0a], 0x0c, b"b");
    let (first, second) = if a < b { (&a, &b) } else { (&b, &a) };
    let sorted = seq(&[der(0x31, &[first.clone(), second.clone()].concat())]);
    let c = cert_der(CertSpec {
        subject: sorted,
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_ok(), "sorted RDN");
    let unsorted = seq(&[der(0x31, &[second.clone(), first.clone()].concat())]);
    let c = cert_der(CertSpec {
        subject: unsorted,
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "unsorted RDN SET");
    let dup = seq(&[der(0x31, &[a.clone(), a].concat())]);
    let c = cert_der(CertSpec {
        subject: dup,
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "duplicate ATV in RDN");

    // issuerUniqueID [1] is an implicit BIT STRING: unused-bits
    // byte <= 7, unused bits zero, some data present.
    for bad in [&[][..], &[0u8][..], &[8, 0xff][..], &[7, 0x81][..]] {
        let c = cert_der(CertSpec {
            extra_tbs: vec![der(0x81, bad)],
            ..Default::default()
        });
        assert!(parse_certificate(&c).is_err(), "uniqueID {bad:?}");
    }
    let c = cert_der(CertSpec {
        extra_tbs: vec![der(0x81, &[7, 0x80])],
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_ok(), "well-formed uniqueID");
}

#[test]
fn proof84_certificate_algorithm_params_coherent() {
    // Ed25519 / ECDSA signature algorithms take no parameters;
    // RSA PKCS#1 parameters must be NULL or absent.
    let c = cert_der(CertSpec {
        sig_alg: alg(OID_ED25519, Some(der(0x05, &[]))),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "Ed25519 sig params");
    let c = cert_der(CertSpec {
        sig_alg: alg(OID_ECDSA_SHA256, Some(der(0x05, &[]))),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "ECDSA sig params");
    let c = cert_der(CertSpec {
        sig_alg: alg(OID_SHA256_RSA, Some(der(0x02, &[1]))),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "RSA sig params not NULL");
    let c = cert_der(CertSpec {
        sig_alg: alg(OID_SHA256_RSA, Some(der(0x05, &[]))),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_ok(), "RSA sig NULL params");
    // SPKI: Ed25519 takes no params, EC params are a curve OID,
    // rsaEncryption params are NULL or absent.
    let c = cert_der(CertSpec {
        spki_alg: alg(OID_ED25519, Some(der(0x05, &[]))),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "Ed25519 SPKI params");
    let c = cert_der(CertSpec {
        spki_alg: alg(OID_EC, Some(der(0x05, &[]))),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "EC SPKI params not OID");
    let c = cert_der(CertSpec {
        spki_alg: alg(OID_RSA, Some(der(0x02, &[1]))),
        ..Default::default()
    });
    assert!(parse_certificate(&c).is_err(), "RSA SPKI params not NULL");
}

#[test]
fn proof84_san_duplicates_refuse() {
    let c = with_extensions(vec![san_ext(
        false,
        &[der(0x82, b"example.com"), der(0x82, b"EXAMPLE.com")],
    )]);
    assert!(parse_certificate(&c).is_err(), "duplicate dNSName SAN");
    let c = with_extensions(vec![san_ext(
        false,
        &[der(0x87, &[127, 0, 0, 1]), der(0x87, &[127, 0, 0, 1])],
    )]);
    assert!(parse_certificate(&c).is_err(), "duplicate iPAddress SAN");
}

fn leaf_root() -> Certificate {
    let mut cert = parse_certificate(&good_cert()).unwrap();
    cert.san_dns_names = vec!["example.com".into()];
    cert.not_before.unix_seconds = 0;
    cert.not_after.unix_seconds = i64::MAX / 2;
    cert
}
fn chain_with_extensions(
    exts: Vec<(String, bool, Vec<u8>)>,
) -> std::result::Result<Vec<String>, String> {
    let mut cert = leaf_root();
    cert.extensions = exts;
    let mut roots = RootStore::new();
    roots.add_certificate(cert.clone());
    verify_chain(&[cert], &roots, "example.com", 100).map_err(|e| e.to_string())
}

#[test]
fn proof84_chain_critical_unprocessed_extensions_refuse() {
    // Extensions this validator does not process must not be
    // accepted when critical: certificatePolicies, CRLDP, AIA,
    // SCT list, SKI (RFC 5280: critical = must process or reject).
    for oid in [
        "2.5.29.32",
        "2.5.29.31",
        "1.3.6.1.5.5.7.1.1",
        "1.3.6.1.4.1.11129.2.4.2",
        "2.5.29.14",
        "2.5.29.35",
        "2.5.29.18",
        "2.5.29.46",
    ] {
        assert!(
            chain_with_extensions(vec![(oid.into(), true, vec![0x30, 0])]).is_err(),
            "critical {oid} accepted"
        );
        // The same extension non-critical is the ubiquitous real
        // spelling and stays accepted (honest limit, not proof).
        assert!(
            chain_with_extensions(vec![(oid.into(), false, vec![0x30, 0])]).is_ok(),
            "non-critical {oid} refused"
        );
    }
    // Constraint extensions are refused at any criticality: a
    // non-critical spelling must not evade the critical check
    // while the constraint itself goes unenforced.
    for oid in ["2.5.29.30", "2.5.29.33", "2.5.29.36", "2.5.29.54"] {
        for critical in [false, true] {
            assert!(
                chain_with_extensions(vec![(oid.into(), critical, vec![0x30, 0])]).is_err(),
                "{oid} critical={critical} accepted"
            );
        }
    }
}

#[test]
fn proof84_chain_issuer_eku_constrains() {
    // An issuer EKU that excludes serverAuth constrains the chain
    // even though the leaf EKU allows it.
    let eku = |oid_content: &[u8]| seq(&[oid(oid_content)]);
    let server_auth: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    let code_signing: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
    let leaf = leaf_root();
    for (value, expect_eku_error) in [(eku(code_signing), true), (eku(server_auth), false)] {
        let mut issuer = leaf.clone();
        issuer.subject = leaf.issuer.clone();
        issuer.issuer = leaf.issuer.clone();
        issuer.is_ca = Some(true);
        issuer.raw = vec![1, 2, 3];
        issuer.extensions = vec![("2.5.29.37".into(), false, value)];
        let mut roots = RootStore::new();
        roots.add_certificate(issuer);
        let err = verify_chain(&[leaf.clone()], &roots, "example.com", 100)
            .unwrap_err()
            .to_string();
        assert_eq!(
            err.contains("extendedKeyUsage"),
            expect_eku_error,
            "issuer EKU: {err}"
        );
    }
}

#[test]
fn proof84_chain_key_usage_and_eku_canonical() {
    // keyUsage BIT STRING: unused bits in the final byte must be
    // zero at any length (a real root spells keyCertSign+cRLSign
    // with a trailing zero byte, which stays accepted below).
    let bad_ku = vec![0x03, 0x03, 0x07, 0x80, 0x01];
    assert!(
        chain_with_extensions(vec![("2.5.29.15".into(), true, bad_ku)]).is_err(),
        "keyUsage unused bits set"
    );
    let good_ku = vec![0x03, 0x02, 0x07, 0x80];
    assert!(chain_with_extensions(vec![("2.5.29.15".into(), true, good_ku)]).is_ok());
    // Duplicate EKU purposes are malformed, not double proof.
    let server_auth = oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
    let dup_eku = seq(&[server_auth.clone(), server_auth]);
    assert!(
        chain_with_extensions(vec![("2.5.29.37".into(), false, dup_eku)]).is_err(),
        "duplicate EKU purpose"
    );
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut n = [0u8; 3];
        n[..chunk.len()].copy_from_slice(chunk);
        let v = ((n[0] as u32) << 16) | ((n[1] as u32) << 8) | n[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((v >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn proof84_pem_non_utf8_and_duplicate_roots() {
    // A non-UTF8 bundle containing a CERTIFICATE block must count
    // the block as skipped, not report a clean empty load.
    let mut pem = b"-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n".to_vec();
    pem.push(0xff);
    let (store, skipped) = RootStore::from_pem_bundle(&pem);
    assert_eq!(store.len(), 0);
    assert!(skipped >= 1, "non-UTF8 bundle skipped={skipped}");
    // The same root twice in a bundle is one trust anchor.
    let block = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64(&good_cert())
    );
    let (store, skipped) = RootStore::from_pem_bundle(format!("{block}{block}").as_bytes());
    assert_eq!((store.len(), skipped), (1, 0));
}
