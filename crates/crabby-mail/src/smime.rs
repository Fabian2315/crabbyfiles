//! S/MIME (CMS, RFC 5652 / RFC 8551) assessment and
//! signature verification (Leap-28).
//!
//! What this does, over caller-supplied DER bytes (an
//! `application/pkcs7-mime` part or the signature part of
//! `multipart/signed`):
//! - Parses the CMS `ContentInfo` and names the content type
//!   (SignedData, EnvelopedData, AuthenticatedData,
//!   DigestedData, EncryptedData, or an unknown OID by name).
//! - For SignedData: summarizes every embedded certificate
//!   (subject, issuer, serial, validity window, key
//!   algorithm) and verifies each SignerInfo — the
//!   `messageDigest` signed attribute against the encapsulated
//!   (or caller-supplied detached) content, then the
//!   signature over the DER `SET OF` signed attributes (or
//!   the content itself when unsigned attributes are absent)
//!   with RSA PKCS#1 v1.5, ECDSA P-256, or Ed25519 through
//!   the foundation's audited pure-Rust primitives.
//!   SHA-1/MD5 digests are refused by name.
//! - For EnvelopedData: summarizes recipients and the content
//!   encryption algorithm. It never decrypts: no private-key
//!   handling exists here, and that refusal is named.
//!
//! What it never claims: certificate chain trust. There is
//! no trust-anchor store, no revocation check (CRL/OCSP),
//! and no name-constraint evaluation, so a verifying
//! signature is reported as "signature verifies against the
//! embedded certificate; chain not validated" — a pass is
//! not trust, exactly like DKIM/ARC. Validity-window and
//! self-signed status are reported as facts for the caller.

use foundation::verify::{parse_spki, verify_ed25519, HashAlg};

pub const MAX_SMIME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SMIME_CERTS: usize = 32;
pub const MAX_SMIME_SIGNERS: usize = 16;
pub const MAX_SMIME_RECIPIENTS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmimeKind {
    SignedData,
    EnvelopedData,
    AuthenticatedData,
    DigestedData,
    EncryptedData,
    Unknown,
}

impl SmimeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SmimeKind::SignedData => "signed-data",
            SmimeKind::EnvelopedData => "enveloped-data",
            SmimeKind::AuthenticatedData => "authenticated-data",
            SmimeKind::DigestedData => "digested-data",
            SmimeKind::EncryptedData => "encrypted-data",
            SmimeKind::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before_unix: Option<i64>,
    pub not_after_unix: Option<i64>,
    pub key_algorithm: String,
    pub self_signed_name: bool,
    /// Raw DER, kept so signer matching can use the SPKI.
    pub der: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerResult {
    pub subject: String,
    pub digest_algorithm: String,
    pub signature_algorithm: String,
    pub signing_time_unix: Option<i64>,
    pub ok: bool,
    pub unverifiable: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientSummary {
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmimeReport {
    pub kind: SmimeKind,
    pub content_type_oid: String,
    pub encapsulated_content_type: String,
    pub has_encapsulated_content: bool,
    /// Encapsulated content bytes for opaque signed data
    /// (the signed body), when present and bounded.
    pub encapsulated_content: Option<Vec<u8>>,
    pub certificates: Vec<CertSummary>,
    pub signers: Vec<SignerResult>,
    pub recipients: Vec<RecipientSummary>,
    pub encryption_algorithm: String,
    pub warnings: Vec<String>,
    pub summary: String,
}

impl SmimeReport {
    /// True only when every signer verified. Chain trust is
    /// never implied; see the module docs.
    pub fn signatures_verify(&self) -> bool {
        self.kind == SmimeKind::SignedData
            && !self.signers.is_empty()
            && self.signers.iter().all(|s| s.ok)
    }
}

// ---- minimal DER reader (definite lengths only, bounded) ----

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    full: &'a [u8],
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<Tlv<'a>, String> {
    let start = *pos;
    let tag = *data.get(*pos).ok_or_else(|| "truncated DER".to_string())?;
    *pos += 1;
    if tag & 0x1f == 0x1f {
        return Err("multi-byte DER tags are not supported".into());
    }
    let first_len = *data
        .get(*pos)
        .ok_or_else(|| "truncated DER length".to_string())?;
    *pos += 1;
    let len = if first_len & 0x80 == 0 {
        first_len as usize
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 {
            return Err("indefinite DER length refused".into());
        }
        if n > 4 {
            return Err("DER length too large".into());
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8)
                | *data
                    .get(*pos)
                    .ok_or_else(|| "truncated DER length".to_string())? as usize;
            *pos += 1;
        }
        len
    };
    let end = pos
        .checked_add(len)
        .filter(|e| *e <= data.len())
        .ok_or_else(|| "DER content overruns the buffer".to_string())?;
    let content = &data[*pos..end];
    *pos = end;
    Ok(Tlv {
        tag,
        content,
        full: &data[start..end],
    })
}

fn children(content: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < content.len() {
        out.push(read_tlv(content, &mut pos)?);
        if out.len() > 4096 {
            return Err("too many DER elements".into());
        }
    }
    Ok(out)
}

fn oid_string(content: &[u8]) -> Result<String, String> {
    if content.is_empty() {
        return Err("empty OID".into());
    }
    let first = content[0] as u32;
    let mut parts = vec![
        (first / 40).min(2),
        if first >= 80 { first - 80 } else { first % 40 },
    ];
    let mut value: u64 = 0;
    let mut in_arc = false;
    for &b in &content[1..] {
        value = (value << 7) | (b & 0x7f) as u64;
        if value > (1 << 56) {
            return Err("OID arc too large".into());
        }
        in_arc = b & 0x80 != 0;
        if !in_arc {
            parts.push(value as u32);
            value = 0;
        }
    }
    if in_arc {
        return Err("truncated OID arc".into());
    }
    Ok(parts
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join("."))
}

fn oid_name(oid: &str) -> String {
    let name = match oid {
        "1.2.840.113549.1.7.1" => "data",
        "1.2.840.113549.1.7.2" => "signedData",
        "1.2.840.113549.1.7.3" => "envelopedData",
        "1.2.840.113549.1.7.4" => "signedAndEnvelopedData",
        "1.2.840.113549.1.7.5" => "digestedData",
        "1.2.840.113549.1.7.6" => "encryptedData",
        "1.2.840.113549.1.9.16.1.2" => "authenticatedData",
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.2.1" => "id-ecPublicKey",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "2.16.840.1.101.3.4.2.1" => "sha256",
        "2.16.840.1.101.3.4.2.2" => "sha384",
        "2.16.840.1.101.3.4.2.3" => "sha512",
        "1.3.14.3.2.26" => "sha1",
        "1.2.840.113549.2.5" => "md5",
        "2.16.840.1.101.3.4.1.2" => "aes128-CBC",
        "2.16.840.1.101.3.4.1.22" => "aes192-CBC",
        "2.16.840.1.101.3.4.1.42" => "aes256-CBC",
        "2.16.840.1.101.3.4.1.6" => "aes128-GCM",
        "2.16.840.1.101.3.4.1.46" => "aes256-GCM",
        "1.2.840.113549.3.7" => "des-EDE3-CBC",
        "1.2.840.113549.1.9.3" => "contentType",
        "1.2.840.113549.1.9.4" => "messageDigest",
        "1.2.840.113549.1.9.5" => "signingTime",
        "1.2.840.113549.1.9.6" => "countersignature",
        "1.2.840.113549.1.9.52" => "signingCertificateV2",
        _ => return oid.to_string(),
    };
    format!("{name} ({oid})")
}

fn int_hex(content: &[u8]) -> String {
    let bytes: Vec<u8> = content.iter().skip_while(|b| **b == 0).copied().collect();
    if bytes.is_empty() {
        return "0".into();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// X.501 Name -> "CN=..., O=..., C=..." (first values, bounded).
fn parse_name(content: &[u8]) -> String {
    let mut parts = Vec::new();
    let Ok(rdns) = children(content) else {
        return "(unparseable name)".into();
    };
    for rdn in rdns {
        let Ok(atvs) = children(rdn.content) else {
            continue;
        };
        for atv in atvs {
            let Ok(pair) = children(atv.content) else {
                continue;
            };
            if pair.len() != 2 || pair[0].tag != 0x06 {
                continue;
            }
            let Ok(oid) = oid_string(pair[0].content) else {
                continue;
            };
            let label = match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.5" => "serialNumber",
                "1.2.840.113549.1.9.1" => "emailAddress",
                _ => continue,
            };
            let value = decode_directory_string(pair[1]);
            if !value.is_empty() {
                parts.push(format!("{label}={value}"));
            }
        }
    }
    if parts.is_empty() {
        "(empty name)".into()
    } else {
        parts.join(", ")
    }
}

fn decode_directory_string(tlv: Tlv<'_>) -> String {
    let text = match tlv.tag {
        0x1e => {
            // BMPString UTF-16BE
            let units: Vec<u16> = tlv
                .content
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(tlv.content).into_owned(),
    };
    text.chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

/// UTCTime (0x17) / GeneralizedTime (0x18) to Unix seconds.
fn parse_time(tlv: Tlv<'_>) -> Option<i64> {
    let text = std::str::from_utf8(tlv.content).ok()?;
    let digits: String = text.chars().take_while(|c| c.is_ascii_digit()).collect();
    let (year, rest) = match tlv.tag {
        0x17 => {
            if digits.len() < 10 {
                return None;
            }
            let yy: i64 = digits[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
        }
        0x18 => {
            if digits.len() < 12 {
                return None;
            }
            (digits[..4].parse().ok()?, &digits[4..])
        }
        _ => return None,
    };
    if rest.len() < 8 {
        return None;
    }
    let field = |i: usize| rest[i * 2..i * 2 + 2].parse::<i64>().ok();
    let (mo, d, h, mi) = (field(0)?, field(1)?, field(2)?, field(3)?);
    let s = if rest.len() >= 10 { field(4)? } else { 0 };
    // Zone: Z or +/-HHMM after the digits.
    let zone = &text[digits.len()..];
    let mut offset = 0i64;
    if zone.len() >= 5 && (zone.starts_with('+') || zone.starts_with('-')) {
        let zh: i64 = zone[1..3].parse().ok()?;
        let zm: i64 = zone[3..5].parse().ok()?;
        offset = zh * 3600 + zm * 60;
        if zone.starts_with('-') {
            offset = -offset;
        }
    }
    crate::tnef::civil_to_unix(year, mo, d, h, mi, s).map(|t| t - offset)
}

fn parse_certificate(der: &[u8]) -> Result<CertSummary, String> {
    let mut pos = 0;
    let cert = read_tlv(der, &mut pos)?;
    if cert.tag != 0x30 {
        return Err("certificate is not a SEQUENCE".into());
    }
    let parts = children(cert.content)?;
    if parts.len() != 3 || parts[0].tag != 0x30 {
        return Err("certificate structure not recognised".into());
    }
    let tbs = children(parts[0].content)?;
    let mut i = 0;
    if tbs.first().is_some_and(|t| t.tag == 0xa0) {
        i += 1; // explicit version
    }
    // serial, signature, issuer, validity, subject, spki
    if tbs.len() < i + 6 {
        return Err("TBSCertificate too short".into());
    }
    let serial_hex = int_hex(tbs[i].content);
    let issuer = parse_name(tbs[i + 2].content);
    let validity = children(tbs[i + 3].content)?;
    let (not_before, not_after) = if validity.len() == 2 {
        (parse_time(validity[0]), parse_time(validity[1]))
    } else {
        (None, None)
    };
    let subject = parse_name(tbs[i + 4].content);
    let spki_der = tbs[i + 5].full;
    let key_algorithm = parse_spki(spki_der)
        .map(|spki| oid_name(&spki.algorithm_oid))
        .unwrap_or_else(|| "unknown".into());
    Ok(CertSummary {
        self_signed_name: subject == issuer,
        subject,
        issuer,
        serial_hex,
        not_before_unix: not_before,
        not_after_unix: not_after,
        key_algorithm,
        der: der.to_vec(),
    })
}

fn cert_spki(cert: &CertSummary) -> Option<foundation::verify::Spki> {
    let mut pos = 0;
    let outer = read_tlv(&cert.der, &mut pos).ok()?;
    let parts = children(outer.content).ok()?;
    let tbs = children(parts.first()?.content).ok()?;
    let mut i = 0;
    if tbs.first().is_some_and(|t| t.tag == 0xa0) {
        i += 1;
    }
    parse_spki(tbs.get(i + 5)?.full)
}

struct SignerInfo<'a> {
    sid_issuer: Option<String>,
    sid_serial: Option<String>,
    sid_ski: Option<Vec<u8>>,
    digest_oid: String,
    signed_attrs: Option<Tlv<'a>>,
    signature_oid: String,
    signature: Vec<u8>,
}

fn parse_signer_info(tlv: Tlv<'_>) -> Result<SignerInfo<'_>, String> {
    let parts = children(tlv.content)?;
    // version, sid, digestAlgorithm, [0] signedAttrs?,
    // signatureAlgorithm, signature, [1] unsignedAttrs?
    if parts.len() < 5 {
        return Err("SignerInfo too short".into());
    }
    let mut sid_issuer = None;
    let mut sid_serial = None;
    let mut sid_ski = None;
    if parts[1].tag == 0x30 {
        let sid = children(parts[1].content)?;
        if sid.len() == 2 {
            sid_issuer = Some(parse_name(sid[0].content));
            sid_serial = Some(int_hex(sid[1].content));
        }
    } else if parts[1].tag == 0x80 {
        sid_ski = Some(parts[1].content.to_vec());
    }
    let digest_oid = algorithm_oid(parts[2])?;
    let mut idx = 3;
    let mut signed_attrs = None;
    if parts.get(idx).is_some_and(|t| t.tag == 0xa0) {
        signed_attrs = Some(parts[idx]);
        idx += 1;
    }
    let signature_oid = algorithm_oid(
        *parts
            .get(idx)
            .ok_or_else(|| "SignerInfo missing signature algorithm".to_string())?,
    )?;
    let signature = parts
        .get(idx + 1)
        .filter(|t| t.tag == 0x04)
        .map(|t| t.content.to_vec())
        .ok_or_else(|| "SignerInfo missing signature".to_string())?;
    Ok(SignerInfo {
        sid_issuer,
        sid_serial,
        sid_ski,
        digest_oid,
        signed_attrs,
        signature_oid,
        signature,
    })
}

fn algorithm_oid(tlv: Tlv<'_>) -> Result<String, String> {
    let parts = children(tlv.content)?;
    let first = parts
        .first()
        .filter(|t| t.tag == 0x06)
        .ok_or_else(|| "algorithm identifier missing OID".to_string())?;
    oid_string(first.content)
}

/// Find a signed attribute's first value.
fn signed_attr<'a>(attrs: Tlv<'a>, wanted_oid: &str) -> Option<Tlv<'a>> {
    for attr in children(attrs.content).ok()? {
        let parts = children(attr.content).ok()?;
        if parts.len() != 2 || parts[0].tag != 0x06 {
            continue;
        }
        if oid_string(parts[0].content).ok()?.as_str() == wanted_oid {
            return children(parts[1].content).ok()?.into_iter().next();
        }
    }
    None
}

fn verify_signer(
    signer: &SignerInfo<'_>,
    certs: &[CertSummary],
    content: Option<&[u8]>,
    now_unix: i64,
) -> SignerResult {
    let mut result = SignerResult {
        subject: String::new(),
        digest_algorithm: oid_name(&signer.digest_oid),
        signature_algorithm: oid_name(&signer.signature_oid),
        signing_time_unix: None,
        ok: false,
        unverifiable: false,
        detail: String::new(),
    };
    // Match the certificate: issuer+serial, or SKI (matched
    // against the SPKI hash is not reliable, so SKI signers
    // fall back to the only embedded cert, labelled).
    let cert = certs.iter().find(|c| {
        signer.sid_serial.as_deref() == Some(c.serial_hex.as_str())
            && signer.sid_issuer.as_deref() == Some(c.issuer.as_str())
    });
    let cert = match (cert, signer.sid_ski.is_some(), certs.len()) {
        (Some(c), _, _) => Some(c),
        (None, true, 1) => certs.first(),
        _ => None,
    };
    let Some(cert) = cert else {
        result.unverifiable = true;
        result.detail = "signer certificate not embedded; cannot verify".into();
        return result;
    };
    result.subject = cert.subject.clone();
    let Some(hash) = HashAlg::from_oid(&signer.digest_oid) else {
        result.unverifiable = true;
        result.detail = format!(
            "digest {} refused or unsupported (SHA-1/MD5 never pass)",
            oid_name(&signer.digest_oid)
        );
        return result;
    };
    let Some(content) = content else {
        result.unverifiable = true;
        result.detail = "detached signature and no content supplied; cannot verify".into();
        return result;
    };
    // Signed attributes: messageDigest must match, and the
    // signature covers the DER SET OF encoding (tag 0x31 in
    // place of the [0] implicit tag).
    let signed_data: Vec<u8> = if let Some(attrs) = signer.signed_attrs {
        if let Some(st) = signed_attr(attrs, "1.2.840.113549.1.9.5") {
            result.signing_time_unix = parse_time(st);
        }
        match signed_attr(attrs, "1.2.840.113549.1.9.4") {
            Some(md) if md.tag == 0x04 => {
                if md.content != hash.digest(content).as_slice() {
                    result.detail = "messageDigest attribute does not match the content".into();
                    return result;
                }
            }
            _ => {
                result.detail = "signed attributes carry no messageDigest".into();
                return result;
            }
        }
        let mut der = attrs.full.to_vec();
        der[0] = 0x31;
        der
    } else {
        content.to_vec()
    };
    let Some(spki) = cert_spki(cert) else {
        result.unverifiable = true;
        result.detail = "signer certificate public key did not parse".into();
        return result;
    };
    let verified = if let Some(rsa) = spki.rsa_key() {
        if signer.signature_oid == "1.2.840.113549.1.1.10" {
            result.unverifiable = true;
            result.detail = "RSASSA-PSS CMS signatures not verified here".into();
            return result;
        }
        rsa.verify_pkcs1_v15(hash, &signed_data, &signer.signature)
    } else if let Some(p256) = spki.p256_key() {
        p256.verify(hash, &signed_data, &signer.signature)
    } else if let Some(ed) = spki.ed25519_key() {
        verify_ed25519(&ed, &signed_data, &signer.signature)
    } else {
        result.unverifiable = true;
        result.detail = format!(
            "signer key algorithm {} not supported for verification",
            cert.key_algorithm
        );
        return result;
    };
    if !verified {
        result.detail = "signature does not verify".into();
        return result;
    }
    result.ok = true;
    let mut notes = vec![
        "signature verifies against the embedded certificate; chain not validated".to_string(),
    ];
    if cert.self_signed_name {
        notes.push("certificate is self-signed (subject == issuer)".into());
    }
    let judge_at = result.signing_time_unix.unwrap_or(now_unix);
    if judge_at > 0 {
        if let (Some(nb), Some(na)) = (cert.not_before_unix, cert.not_after_unix) {
            if judge_at < nb || judge_at > na {
                notes.push("certificate was outside its validity window at signing time".into());
            }
        }
    }
    result.detail = notes.join("; ");
    result
}

/// Assess CMS bytes. `detached_content` supplies the signed
/// content for `multipart/signed` (the canonicalized first
/// part); pass `None` for opaque `application/pkcs7-mime`.
/// Parse one public X.509 certificate (Leap-31 cert store).
/// Public material only; there is no private-key path here.
pub fn parse_certificate_pub(der: &[u8]) -> Result<CertSummary, String> {
    parse_certificate(der)
}

pub fn assess_smime(
    der: &[u8],
    detached_content: Option<&[u8]>,
    now_unix: i64,
) -> Result<SmimeReport, String> {
    if der.len() > MAX_SMIME_BYTES {
        return Err("S/MIME part exceeds the size cap".into());
    }
    let mut pos = 0;
    let outer = read_tlv(der, &mut pos)?;
    if outer.tag != 0x30 {
        return Err("CMS ContentInfo is not a SEQUENCE".into());
    }
    let parts = children(outer.content)?;
    if parts.len() != 2 || parts[0].tag != 0x06 {
        return Err("CMS ContentInfo structure not recognised".into());
    }
    let content_type_oid = oid_string(parts[0].content)?;
    let kind = match content_type_oid.as_str() {
        "1.2.840.113549.1.7.2" => SmimeKind::SignedData,
        "1.2.840.113549.1.7.3" => SmimeKind::EnvelopedData,
        "1.2.840.113549.1.9.16.1.2" => SmimeKind::AuthenticatedData,
        "1.2.840.113549.1.7.5" => SmimeKind::DigestedData,
        "1.2.840.113549.1.7.6" => SmimeKind::EncryptedData,
        _ => SmimeKind::Unknown,
    };
    let mut report = SmimeReport {
        kind,
        content_type_oid: content_type_oid.clone(),
        encapsulated_content_type: String::new(),
        has_encapsulated_content: false,
        encapsulated_content: None,
        certificates: Vec::new(),
        signers: Vec::new(),
        recipients: Vec::new(),
        encryption_algorithm: String::new(),
        warnings: Vec::new(),
        summary: String::new(),
    };
    // [0] EXPLICIT content.
    let inner = if parts[1].tag == 0xa0 {
        let wrapped = children(parts[1].content)?;
        wrapped.into_iter().next()
    } else {
        Some(parts[1])
    };
    let Some(inner) = inner.filter(|t| t.tag == 0x30) else {
        report
            .warnings
            .push("CMS content missing or not a SEQUENCE".into());
        report.summary = format!(
            "S/MIME {} with no readable content",
            oid_name(&content_type_oid)
        );
        return Ok(report);
    };
    let fields = children(inner.content)?;
    match kind {
        SmimeKind::SignedData => {
            // version, digestAlgorithms, encapContentInfo,
            // [0] certs?, [1] crls?, signerInfos
            let mut idx = 0;
            if fields.first().is_some_and(|t| t.tag == 0x02) {
                idx += 1;
            }
            idx += 1; // digestAlgorithms SET
            let mut encapsulated: Option<Vec<u8>> = None;
            if let Some(encap) = fields.get(idx) {
                idx += 1;
                let encap_parts = children(encap.content)?;
                if let Some(oid_tlv) = encap_parts.first().filter(|t| t.tag == 0x06) {
                    report.encapsulated_content_type = oid_name(&oid_string(oid_tlv.content)?);
                }
                if let Some(content_tlv) = encap_parts.get(1) {
                    // [0] EXPLICIT OCTET STRING
                    let wrapped = children(content_tlv.content)?;
                    if let Some(octets) = wrapped.into_iter().next() {
                        encapsulated = Some(octets.content.to_vec());
                        report.has_encapsulated_content = true;
                    }
                }
            }
            if fields.get(idx).is_some_and(|t| t.tag == 0xa0) {
                // CertificateSet: certificates and [2] ACs.
                let mut cpos = 0;
                let certs_content = fields[idx].content;
                while cpos < certs_content.len() && report.certificates.len() < MAX_SMIME_CERTS {
                    let cert_tlv = read_tlv(certs_content, &mut cpos)?;
                    if cert_tlv.tag == 0x30 {
                        match parse_certificate(cert_tlv.full) {
                            Ok(cert) => report.certificates.push(cert),
                            Err(e) => report
                                .warnings
                                .push(format!("embedded certificate skipped: {e}")),
                        }
                    } else {
                        report
                            .warnings
                            .push("non-X.509 certificate in the set named and skipped".into());
                    }
                }
                idx += 1;
            }
            if fields.get(idx).is_some_and(|t| t.tag == 0xa1) {
                report
                    .warnings
                    .push("CRLs embedded; revocation is not checked".into());
                idx += 1;
            }
            report.encapsulated_content = encapsulated.clone();
            let content: Option<&[u8]> = encapsulated.as_deref().or(detached_content);
            if let Some(signers) = fields.get(idx) {
                for signer_tlv in children(signers.content)?
                    .into_iter()
                    .take(MAX_SMIME_SIGNERS)
                {
                    match parse_signer_info(signer_tlv) {
                        Ok(signer) => report.signers.push(verify_signer(
                            &signer,
                            &report.certificates,
                            content,
                            now_unix,
                        )),
                        Err(e) => report.warnings.push(format!("SignerInfo skipped: {e}")),
                    }
                }
            }
        }
        SmimeKind::EnvelopedData | SmimeKind::AuthenticatedData => {
            // version, [0] originatorInfo?, recipientInfos,
            // encryptedContentInfo
            let mut idx = 0;
            if fields.first().is_some_and(|t| t.tag == 0x02) {
                idx += 1;
            }
            if fields.get(idx).is_some_and(|t| t.tag == 0xa0) {
                idx += 1;
            }
            if let Some(recipients) = fields.get(idx) {
                idx += 1;
                for recipient in children(recipients.content)?
                    .into_iter()
                    .take(MAX_SMIME_RECIPIENTS)
                {
                    report.recipients.push(summarize_recipient(recipient));
                }
            }
            if let Some(encap) = fields.get(idx) {
                let encap_parts = children(encap.content)?;
                if let Some(oid_tlv) = encap_parts.first().filter(|t| t.tag == 0x06) {
                    report.encapsulated_content_type = oid_name(&oid_string(oid_tlv.content)?);
                }
                if let Some(alg) = encap_parts.get(1) {
                    report.encryption_algorithm = oid_name(&algorithm_oid(*alg)?);
                }
                report.has_encapsulated_content = encap_parts.len() > 2;
            }
            report.warnings.push(
                "encrypted S/MIME is summarised only; Crabby holds no private key and does not decrypt"
                    .into(),
            );
        }
        _ => {
            report.warnings.push(format!(
                "CMS content type {} is named but not decoded further",
                oid_name(&content_type_oid)
            ));
        }
    }
    report.summary = match kind {
        SmimeKind::SignedData => {
            let ok = report.signers.iter().filter(|s| s.ok).count();
            format!(
                "S/MIME signed data: {ok}/{} signature(s) verify against embedded certificates (chain not validated, not trust)",
                report.signers.len()
            )
        }
        SmimeKind::EnvelopedData | SmimeKind::AuthenticatedData => format!(
            "S/MIME encrypted data for {} recipient(s), {}; not decrypted (no private key held)",
            report.recipients.len(),
            if report.encryption_algorithm.is_empty() {
                "algorithm unknown".to_string()
            } else {
                report.encryption_algorithm.clone()
            }
        ),
        _ => format!("S/MIME {}", oid_name(&content_type_oid)),
    };
    Ok(report)
}

fn summarize_recipient(tlv: Tlv<'_>) -> RecipientSummary {
    // KeyTransRecipientInfo is a SEQUENCE (version, rid, ...);
    // others are context-tagged choices.
    match tlv.tag {
        0x30 => {
            let detail = children(tlv.content)
                .ok()
                .and_then(|parts| {
                    let rid = parts.get(1)?;
                    if rid.tag == 0x30 {
                        let sid = children(rid.content).ok()?;
                        if sid.len() == 2 {
                            return Some(format!(
                                "{} serial {}",
                                parse_name(sid[0].content),
                                int_hex(sid[1].content)
                            ));
                        }
                    } else if rid.tag == 0x80 {
                        return Some(format!(
                            "subject key id {}",
                            rid.content
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>()
                        ));
                    }
                    None
                })
                .unwrap_or_else(|| "key transport recipient".into());
            RecipientSummary {
                kind: "key-transport (RSA)".into(),
                detail,
            }
        }
        0xa1 => RecipientSummary {
            kind: "key-agreement (ECDH)".into(),
            detail: "recipient named by key agreement info".into(),
        },
        0xa2 => RecipientSummary {
            kind: "key-encryption-key".into(),
            detail: "recipient named by KEK identifier".into(),
        },
        0xa3 => RecipientSummary {
            kind: "password".into(),
            detail: "password recipient; Crabby does not prompt for or try passwords".into(),
        },
        0xa4 => RecipientSummary {
            kind: "other".into(),
            detail: "other recipient type".into(),
        },
        other => RecipientSummary {
            kind: format!("unknown (tag 0x{other:02x})"),
            detail: String::new(),
        },
    }
}

/// True for content types that carry CMS bytes.
pub fn is_smime_content_type(content_type: &str) -> bool {
    let lower = content_type.to_ascii_lowercase();
    lower.starts_with("application/pkcs7-mime")
        || lower.starts_with("application/x-pkcs7-mime")
        || lower.starts_with("application/pkcs7-signature")
        || lower.starts_with("application/x-pkcs7-signature")
}

#[cfg(test)]
mod tests {
    use super::*;
    use foundation::crypto::sha256;
    use foundation::verify::{ed25519_public_key, sign_ed25519};

    // Tiny DER builder for fixtures.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 128 {
            out.push(content.len() as u8);
        } else if content.len() < 256 {
            out.push(0x81);
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.push((content.len() >> 8) as u8);
            out.push(content.len() as u8);
        }
        out.extend_from_slice(content);
        out
    }
    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
    fn set(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x31, &parts.concat())
    }
    fn oid(bytes: &[u8]) -> Vec<u8> {
        tlv(0x06, bytes)
    }
    fn int(v: u8) -> Vec<u8> {
        tlv(0x02, &[v])
    }
    fn utf8(s: &str) -> Vec<u8> {
        tlv(0x0c, s.as_bytes())
    }
    fn name(cn: &str) -> Vec<u8> {
        seq(&[set(&[seq(&[oid(&[0x55, 0x04, 0x03]), utf8(cn)])])])
    }

    const SEED: [u8; 32] = [5u8; 32];

    fn ed_cert(cn: &str) -> Vec<u8> {
        let spki = seq(&[
            seq(&[oid(&[0x2b, 0x65, 0x70])]), // Ed25519 1.3.101.112
            tlv(
                0x03,
                &[&[0u8], ed25519_public_key(&SEED).as_slice()].concat(),
            ),
        ]);
        let validity = seq(&[tlv(0x17, b"250101000000Z"), tlv(0x17, b"350101000000Z")]);
        let tbs = seq(&[
            tlv(0xa0, &int(2)),
            int(0x2a),
            seq(&[oid(&[0x2b, 0x65, 0x70])]),
            name(cn),
            validity,
            name(cn),
            spki,
        ]);
        seq(&[
            tbs,
            seq(&[oid(&[0x2b, 0x65, 0x70])]),
            tlv(0x03, &[0u8, 1, 2, 3]),
        ])
    }

    fn signed_data(content: &[u8]) -> Vec<u8> {
        let digest_alg = seq(&[oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])]);
        let md_attr = seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04]),
            set(&[tlv(0x04, &sha256(content))]),
        ]);
        let ct_attr = seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03]),
            set(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01])]),
        ]);
        // DER SET OF ordering: sort by encoding.
        let mut attrs = vec![md_attr, ct_attr];
        attrs.sort();
        let signed_attrs_set = set(&attrs);
        let signature = sign_ed25519(&SEED, &signed_attrs_set);
        let mut signed_attrs_implicit = signed_attrs_set.clone();
        signed_attrs_implicit[0] = 0xa0;
        let signer = seq(&[
            int(1),
            seq(&[name("Ada"), int(0x2a)]),
            digest_alg.clone(),
            signed_attrs_implicit,
            seq(&[oid(&[0x2b, 0x65, 0x70])]),
            tlv(0x04, &signature),
        ]);
        let encap = seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
            tlv(0xa0, &tlv(0x04, content)),
        ]);
        let signed = seq(&[
            int(1),
            set(&[digest_alg]),
            encap,
            tlv(0xa0, &ed_cert("Ada")),
            set(&[signer]),
        ]);
        seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]),
            tlv(0xa0, &signed),
        ])
    }

    #[test]
    fn signed_data_verifies_and_tamper_fails() {
        let der = signed_data(b"hello smime");
        let report = assess_smime(&der, None, 1_800_000_000).unwrap();
        assert_eq!(report.kind, SmimeKind::SignedData);
        assert!(report.signatures_verify(), "{report:?}");
        assert_eq!(report.certificates[0].subject, "CN=Ada");
        assert!(report.certificates[0].self_signed_name);
        assert!(report.signers[0].detail.contains("chain not validated"));

        // Flip a content byte inside the encapsulated octet
        // string: messageDigest must catch it.
        let mut tampered = der.clone();
        let pos = tampered
            .windows(11)
            .position(|w| w == b"hello smime")
            .unwrap();
        tampered[pos] = b'H';
        let report = assess_smime(&tampered, None, 0).unwrap();
        assert!(!report.signatures_verify());
        assert!(report.signers[0].detail.contains("messageDigest"));
    }

    #[test]
    fn enveloped_data_summarised_never_decrypted() {
        let recipient = seq(&[
            int(0),
            seq(&[name("Issuer CA"), int(0x11)]),
            seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])]),
            tlv(0x04, &[9u8; 16]),
        ]);
        let encap = seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
            seq(&[oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a])]),
            tlv(0x80, &[7u8; 32]),
        ]);
        let enveloped = seq(&[int(0), set(&[recipient]), encap]);
        let der = seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03]),
            tlv(0xa0, &enveloped),
        ]);
        let report = assess_smime(&der, None, 0).unwrap();
        assert_eq!(report.kind, SmimeKind::EnvelopedData);
        assert_eq!(report.recipients.len(), 1);
        assert!(report.recipients[0].detail.contains("CN=Issuer CA"));
        assert!(report.encryption_algorithm.contains("aes256-CBC"));
        assert!(report.summary.contains("not decrypted"));
    }

    #[test]
    fn truncations_and_mutations_never_panic() {
        let der = signed_data(b"hello smime");
        for end in 0..der.len() {
            let _ = assess_smime(&der[..end], None, 0);
        }
        for i in (0..der.len()).step_by(2) {
            let mut mutated = der.clone();
            mutated[i] ^= 0xff;
            let _ = assess_smime(&mutated, Some(b"x"), 0);
        }
        assert!(assess_smime(b"\x30\x03\x02\x01\x05", None, 0).is_err());
        assert!(is_smime_content_type(
            "application/pkcs7-mime; smime-type=signed-data"
        ));
    }
}
