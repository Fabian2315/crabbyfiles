//! Mail Leap-31: S/MIME certificate store + CMS signing
//! construction, canned-response template library, and a
//! unified snooze / follow-up reminder surface.
//!
//! What already existed and is reused, not duplicated: CMS
//! assessment + signature verification (`smime`), the basic
//! snooze queue and reply templates (`productivity`), the
//! follow-up queue with header/subject reply matching
//! (`triage`), and JWZ threading (`threading`).
//!
//! What this module adds:
//! * A public-certificate-only S/MIME store. PEM/DER import
//!   parses subject/issuer/serial/validity/key usage/EKU/
//!   email SANs and warns on expiry, not-yet-valid and
//!   wrong-usage. Private-key material is refused by label
//!   and never imported, stored, or logged; a signing key
//!   is referenced only by an opaque keychain handle string
//!   (a plan for the host keychain binding, which is the
//!   exact missing piece for live signing in the GUI).
//! * CMS `SignedData` construction (opaque and clear-signed
//!   `multipart/signed`) where the signature itself comes
//!   from a caller-supplied signer callback — in production
//!   that callback is the OS keychain, so no private key
//!   ever enters this crate. The construction is verified
//!   by round-tripping through `smime::assess_smime`.
//!   Chain trust / revocation are still not validated and
//!   are labelled as such everywhere.
//! * A canned-response library: subject/body templates with
//!   validated placeholders, categories, preview with sample
//!   values, JSON import/export, persisted state re-validated
//!   on load.
//! * A unified reminder assessment merging snoozed messages
//!   and follow-up watches, thread-aware via JWZ roots, with
//!   due/overdue states from an injected clock. Nothing is
//!   ever sent automatically.

use crate::leap30::KeyReadiness;
use crate::productivity::{SnoozePreset, SnoozeQueue};
use crate::smime::CertSummary;
use crate::threading::{plan_threads_from_messages, ThreadingConfig};
use crate::triage::{reply_for, FollowUpQueue};
use crate::{is_valid_email, Json, Message};

pub const MAX_CERTS: usize = 128;
pub const MAX_CERT_BYTES: usize = 64 * 1024;
pub const MAX_TEMPLATES: usize = 256;
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;
pub const MAX_LEAP31_JSON_BYTES: usize = 1024 * 1024;
const EXPIRING_SOON_SECS: i64 = 30 * 86_400;

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn clean_line(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

// ------------------------------------------------------------ base64

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut vals: Vec<u8> = Vec::new();
    for c in text.chars() {
        if c.is_whitespace() {
            continue;
        }
        if c == '=' {
            break;
        }
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '+' => 62,
            '/' => 63,
            _ => return Err(format!("invalid base64 character {c:?}")),
        };
        vals.push(v);
        if vals.len() > MAX_CERT_BYTES * 2 {
            return Err("base64 input exceeds the size cap".into());
        }
    }
    if vals.len() % 4 == 1 {
        return Err("truncated base64".into());
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let mut n: u32 = 0;
        for i in 0..4 {
            n = (n << 6) | u32::from(*chunk.get(i).unwrap_or(&0));
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ DER helpers

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    full: &'a [u8],
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<Tlv<'a>, String> {
    let start = *pos;
    let tag = *data.get(*pos).ok_or("truncated DER")?;
    *pos += 1;
    if tag & 0x1f == 0x1f {
        return Err("multi-byte DER tags are not supported".into());
    }
    let first = *data.get(*pos).ok_or("truncated DER length")?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err("unsupported DER length".into());
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | *data.get(*pos).ok_or("truncated DER length")? as usize;
            *pos += 1;
        }
        len
    };
    let end = pos
        .checked_add(len)
        .filter(|e| *e <= data.len())
        .ok_or("DER content overruns the buffer")?;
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
        if out.len() > 1024 {
            return Err("too many DER elements".into());
        }
    }
    Ok(out)
}

fn oid_string(content: &[u8]) -> Result<String, String> {
    if content.is_empty() {
        return Err("empty OID".into());
    }
    let first = u32::from(content[0]);
    let mut parts = vec![
        (first / 40).min(2),
        if first >= 80 { first - 80 } else { first % 40 },
    ];
    let mut value: u64 = 0;
    let mut in_arc = false;
    for &b in &content[1..] {
        value = (value << 7) | u64::from(b & 0x7f);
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

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
        out.push(0x80 | (8 - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for p in parts {
        content.extend_from_slice(p);
    }
    der_tlv(0x30, &content)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    // DER SET OF: sort by encoded bytes.
    let mut sorted: Vec<&Vec<u8>> = parts.iter().collect();
    sorted.sort();
    let mut content = Vec::new();
    for p in sorted {
        content.extend_from_slice(p);
    }
    der_tlv(0x31, &content)
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        if arc == 0 {
            content.push(0);
            continue;
        }
        let mut tmp = Vec::new();
        let mut v = arc;
        while v > 0 {
            tmp.push((v & 0x7f) as u8);
            v >>= 7;
        }
        for (i, b) in tmp.iter().rev().enumerate() {
            content.push(if i + 1 < tmp.len() { b | 0x80 } else { *b });
        }
    }
    der_tlv(0x06, &content)
}

fn der_int(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start + 1 < bytes.len()
        && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    der_tlv(0x02, &bytes[start..])
}

fn der_octet_string(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

// ------------------------------------------------------------ certificates

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertPurpose {
    Sign,
    Encrypt,
}

impl CertPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            CertPurpose::Sign => "sign",
            CertPurpose::Encrypt => "encrypt",
        }
    }
}

/// Parsed public certificate. Holds no private material,
/// ever; `keychain_handle` is an opaque host reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCert {
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before_unix: Option<i64>,
    pub not_after_unix: Option<i64>,
    pub key_algorithm: String,
    pub self_signed_name: bool,
    pub email_sans: Vec<String>,
    /// KeyUsage bit names present, empty when the extension
    /// is absent (absence is not a restriction).
    pub key_usage: Vec<String>,
    /// ExtendedKeyUsage OID names, empty when absent.
    pub ext_key_usage: Vec<String>,
    pub is_ca: bool,
    pub der: Vec<u8>,
    /// Identity this cert belongs to (own certs), if set.
    pub identity_email: Option<String>,
    /// Opaque OS-keychain handle for the matching private
    /// key. A reference only; the key itself is never held.
    pub keychain_handle: Option<String>,
    pub imported_unix: i64,
}

impl StoredCert {
    pub fn emails(&self) -> Vec<String> {
        let mut out = self.email_sans.clone();
        if let Some(id) = &self.identity_email {
            if !out.iter().any(|e| e.eq_ignore_ascii_case(id)) {
                out.push(id.clone());
            }
        }
        out
    }

    pub fn validity_label(&self, now_unix: i64) -> &'static str {
        match (self.not_before_unix, self.not_after_unix) {
            (Some(nb), _) if now_unix < nb => "not-yet-valid",
            (_, Some(na)) if now_unix > na => "expired",
            (_, Some(na)) if na - now_unix <= EXPIRING_SOON_SECS => "expiring-soon",
            _ => "valid",
        }
    }

    /// Warnings for using this cert for `purpose` at `now`.
    /// Chain trust/revocation are never claimed.
    pub fn warnings(&self, purpose: CertPurpose, now_unix: i64) -> Vec<String> {
        let mut out = Vec::new();
        match self.validity_label(now_unix) {
            "expired" => out.push("certificate is expired".into()),
            "not-yet-valid" => out.push("certificate is not yet valid".into()),
            "expiring-soon" => out.push("certificate expires within 30 days".into()),
            _ => {}
        }
        if !self.key_usage.is_empty() {
            let ok = match purpose {
                CertPurpose::Sign => self.key_usage.iter().any(|u| u == "digitalSignature"),
                CertPurpose::Encrypt => self
                    .key_usage
                    .iter()
                    .any(|u| u == "keyEncipherment" || u == "dataEncipherment"),
            };
            if !ok {
                out.push(format!(
                    "key usage [{}] does not permit {}",
                    self.key_usage.join(", "),
                    purpose.as_str()
                ));
            }
        }
        if !self.ext_key_usage.is_empty()
            && !self
                .ext_key_usage
                .iter()
                .any(|u| u == "emailProtection" || u == "anyExtendedKeyUsage")
        {
            out.push(format!(
                "extended key usage [{}] does not include emailProtection",
                self.ext_key_usage.join(", ")
            ));
        }
        if self.emails().is_empty() {
            out.push("no email SAN or identity address on this certificate".into());
        }
        if self.self_signed_name {
            out.push("self-signed name (subject equals issuer)".into());
        }
        out.push("chain not validated; revocation not checked".into());
        out
    }

    /// Usable for the purpose ignoring chain trust (which is
    /// always labelled unvalidated).
    pub fn usable_for(&self, purpose: CertPurpose, now_unix: i64) -> bool {
        if matches!(self.validity_label(now_unix), "expired" | "not-yet-valid") {
            return false;
        }
        if !self.key_usage.is_empty() {
            let ok = match purpose {
                CertPurpose::Sign => self.key_usage.iter().any(|u| u == "digitalSignature"),
                CertPurpose::Encrypt => self
                    .key_usage
                    .iter()
                    .any(|u| u == "keyEncipherment" || u == "dataEncipherment"),
            };
            if !ok {
                return false;
            }
        }
        self.ext_key_usage.is_empty()
            || self
                .ext_key_usage
                .iter()
                .any(|u| u == "emailProtection" || u == "anyExtendedKeyUsage")
    }

    pub fn summary(&self, now_unix: i64) -> String {
        format!(
            "{} | issuer {} | serial {} | {} | {} | emails {}",
            self.subject,
            self.issuer,
            self.serial_hex,
            self.key_algorithm,
            self.validity_label(now_unix),
            if self.emails().is_empty() {
                "none".to_string()
            } else {
                self.emails().join(", ")
            }
        )
    }
}

/// Scan TBSCertificate extensions (SAN / KeyUsage / EKU /
/// BasicConstraints) from raw DER.
fn cert_extensions(der: &[u8]) -> (Vec<String>, Vec<String>, Vec<String>, bool) {
    let mut sans = Vec::new();
    let mut usage = Vec::new();
    let mut eku = Vec::new();
    let mut is_ca = false;
    let scan = |der: &[u8],
                sans: &mut Vec<String>,
                usage: &mut Vec<String>,
                eku: &mut Vec<String>,
                is_ca: &mut bool|
     -> Result<(), String> {
        let mut pos = 0;
        let cert = read_tlv(der, &mut pos)?;
        let parts = children(cert.content)?;
        let tbs = children(parts.first().ok_or("empty certificate")?.content)?;
        let mut i = 0;
        if tbs.first().is_some_and(|t| t.tag == 0xa0) {
            i += 1;
        }
        // serial, signature, issuer, validity, subject, spki,
        // then optional [1]/[2] unique ids and [3] extensions.
        for field in tbs.iter().skip(i + 6) {
            if field.tag != 0xa3 {
                continue;
            }
            let wrapped = children(field.content)?;
            let Some(exts) = wrapped.first() else {
                continue;
            };
            for ext in children(exts.content)? {
                let fields = children(ext.content)?;
                if fields.len() < 2 || fields[0].tag != 0x06 {
                    continue;
                }
                let oid = oid_string(fields[0].content)?;
                let value = fields.last().ok_or("extension without value")?;
                if value.tag != 0x04 {
                    continue;
                }
                match oid.as_str() {
                    "2.5.29.17" => {
                        // SubjectAltName: SEQUENCE of GeneralName;
                        // rfc822Name is [1] IA5String (0x81).
                        let mut p = 0;
                        if let Ok(seq) = read_tlv(value.content, &mut p) {
                            if let Ok(names) = children(seq.content) {
                                for name in names {
                                    if name.tag == 0x81 {
                                        if let Ok(email) = std::str::from_utf8(name.content) {
                                            let email = email.trim().to_ascii_lowercase();
                                            if is_valid_email(&email)
                                                && !sans.contains(&email)
                                                && sans.len() < 16
                                            {
                                                sans.push(email);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    "2.5.29.15" => {
                        // KeyUsage BIT STRING.
                        let mut p = 0;
                        if let Ok(bits) = read_tlv(value.content, &mut p) {
                            if bits.tag == 0x03 && bits.content.len() >= 2 {
                                let names = [
                                    "digitalSignature",
                                    "nonRepudiation",
                                    "keyEncipherment",
                                    "dataEncipherment",
                                    "keyAgreement",
                                    "keyCertSign",
                                    "cRLSign",
                                    "encipherOnly",
                                    "decipherOnly",
                                ];
                                for (bit, name) in names.iter().enumerate() {
                                    let byte = bits.content.get(1 + bit / 8).copied().unwrap_or(0);
                                    if byte & (0x80 >> (bit % 8)) != 0 {
                                        usage.push((*name).to_string());
                                    }
                                }
                            }
                        }
                    }
                    "2.5.29.37" => {
                        let mut p = 0;
                        if let Ok(seq) = read_tlv(value.content, &mut p) {
                            if let Ok(oids) = children(seq.content) {
                                for o in oids {
                                    if o.tag == 0x06 {
                                        if let Ok(oid) = oid_string(o.content) {
                                            eku.push(match oid.as_str() {
                                                "1.3.6.1.5.5.7.3.1" => "serverAuth".into(),
                                                "1.3.6.1.5.5.7.3.2" => "clientAuth".into(),
                                                "1.3.6.1.5.5.7.3.3" => "codeSigning".into(),
                                                "1.3.6.1.5.5.7.3.4" => "emailProtection".into(),
                                                "2.5.29.37.0" => "anyExtendedKeyUsage".into(),
                                                other => other.to_string(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                    "2.5.29.19" => {
                        let mut p = 0;
                        if let Ok(seq) = read_tlv(value.content, &mut p) {
                            if let Ok(fields) = children(seq.content) {
                                *is_ca = fields
                                    .iter()
                                    .any(|f| f.tag == 0x01 && f.content.iter().any(|b| *b != 0));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    };
    let _ = scan(der, &mut sans, &mut usage, &mut eku, &mut is_ca);
    (sans, usage, eku, is_ca)
}

pub fn parse_public_cert(
    der: &[u8],
    identity_email: Option<&str>,
    keychain_handle: Option<&str>,
    now_unix: i64,
) -> Result<StoredCert, String> {
    if der.len() > MAX_CERT_BYTES {
        return Err("certificate exceeds the size cap".into());
    }
    let summary: CertSummary = crate::smime::parse_certificate_pub(der)?;
    let (mut sans, usage, eku, is_ca) = cert_extensions(der);
    // emailAddress in the subject also counts as an identity.
    for part in summary.subject.split(", ") {
        if let Some(email) = part.strip_prefix("emailAddress=") {
            let email = email.trim().to_ascii_lowercase();
            if is_valid_email(&email) && !sans.contains(&email) {
                sans.push(email);
            }
        }
    }
    let identity = match identity_email {
        Some(e) if is_valid_email(e.trim()) => Some(e.trim().to_ascii_lowercase()),
        Some(_) => return Err("identity email is not a valid address".into()),
        None => None,
    };
    let handle = keychain_handle
        .map(|h| clean_line(h, 256))
        .filter(|h| !h.is_empty());
    Ok(StoredCert {
        fingerprint: foundation::crypto::sha256(der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        subject: summary.subject,
        issuer: summary.issuer,
        serial_hex: summary.serial_hex,
        not_before_unix: summary.not_before_unix,
        not_after_unix: summary.not_after_unix,
        key_algorithm: summary.key_algorithm,
        self_signed_name: summary.self_signed_name,
        email_sans: sans,
        key_usage: usage,
        ext_key_usage: eku,
        is_ca,
        der: der.to_vec(),
        identity_email: identity,
        keychain_handle: handle,
        imported_unix: now_unix,
    })
}

const PRIVATE_LABELS: [&str; 6] = [
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
];

/// Import PEM text (one or more CERTIFICATE blocks) or raw
/// DER. Any private-key block refuses the whole import:
/// nothing is stored from a mixed bundle.
pub fn import_certificates(
    input: &[u8],
    identity_email: Option<&str>,
    keychain_handle: Option<&str>,
    now_unix: i64,
) -> Result<Vec<StoredCert>, String> {
    if input.len() > MAX_CERT_BYTES * 4 {
        return Err("certificate import exceeds the size cap".into());
    }
    let text = String::from_utf8_lossy(input);
    if text.contains("-----BEGIN ") {
        let mut certs = Vec::new();
        let mut rest = text.as_ref();
        while let Some(begin) = rest.find("-----BEGIN ") {
            let after = &rest[begin + 11..];
            let Some(label_end) = after.find("-----") else {
                return Err("malformed PEM header".into());
            };
            let label = after[..label_end].trim().to_ascii_uppercase();
            if PRIVATE_LABELS.contains(&label.as_str()) || label.contains("PRIVATE") {
                return Err(format!(
                    "refused: PEM block {label} is private-key material; only public certificates are imported and private keys are never stored"
                ));
            }
            let body_start = begin + 11 + label_end + 5;
            let end_marker = format!("-----END {label}-----");
            let Some(end_rel) = rest[body_start..].find(&end_marker) else {
                return Err(format!("PEM block {label} has no END line"));
            };
            let body = &rest[body_start..body_start + end_rel];
            if label == "CERTIFICATE" {
                // Skip PEM headers (Key: Value lines before blank).
                let b64: String = body
                    .lines()
                    .filter(|l| !l.contains(':'))
                    .collect::<Vec<_>>()
                    .join("");
                let der = b64_decode(&b64)?;
                certs.push(parse_public_cert(
                    &der,
                    identity_email,
                    keychain_handle,
                    now_unix,
                )?);
                if certs.len() > MAX_CERTS {
                    return Err("too many certificates in one import".into());
                }
            } else {
                return Err(format!(
                    "unsupported PEM block {label}; only CERTIFICATE blocks are imported"
                ));
            }
            rest = &rest[body_start + end_rel + end_marker.len()..];
        }
        if certs.is_empty() {
            return Err("no CERTIFICATE block found".into());
        }
        Ok(certs)
    } else {
        Ok(vec![parse_public_cert(
            input,
            identity_email,
            keychain_handle,
            now_unix,
        )?])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertStore {
    pub certs: Vec<StoredCert>,
    /// (identity email, fingerprint) default signing cert.
    pub defaults: Vec<(String, String)>,
}

impl CertStore {
    pub fn new() -> CertStore {
        CertStore::default()
    }

    /// Add certs, replacing same-fingerprint rows. Returns
    /// how many were newly added.
    pub fn add(&mut self, certs: Vec<StoredCert>) -> Result<usize, String> {
        let mut added = 0;
        for cert in certs {
            if let Some(existing) = self
                .certs
                .iter_mut()
                .find(|c| c.fingerprint == cert.fingerprint)
            {
                *existing = cert;
            } else {
                if self.certs.len() >= MAX_CERTS {
                    return Err("certificate store is full".into());
                }
                self.certs.push(cert);
                added += 1;
            }
        }
        Ok(added)
    }

    pub fn remove(&mut self, fingerprint: &str) -> bool {
        let before = self.certs.len();
        self.certs.retain(|c| c.fingerprint != fingerprint);
        self.defaults.retain(|(_, fp)| fp != fingerprint);
        self.certs.len() != before
    }

    pub fn set_default(&mut self, identity: &str, fingerprint: &str) -> Result<(), String> {
        let identity = identity.trim().to_ascii_lowercase();
        if !is_valid_email(&identity) {
            return Err("identity is not a valid email address".into());
        }
        if !self.certs.iter().any(|c| c.fingerprint == fingerprint) {
            return Err("no such certificate in the store".into());
        }
        self.defaults.retain(|(id, _)| *id != identity);
        self.defaults.push((identity, fingerprint.to_string()));
        Ok(())
    }

    pub fn default_for(&self, identity: &str) -> Option<&StoredCert> {
        let identity = identity.trim().to_ascii_lowercase();
        let fp = self
            .defaults
            .iter()
            .find(|(id, _)| *id == identity)
            .map(|(_, fp)| fp.clone())?;
        self.certs.iter().find(|c| c.fingerprint == fp)
    }

    /// Best cert for a recipient/purpose: usable first, then
    /// latest expiry. Identity/SAN match is case-insensitive.
    pub fn lookup(&self, email: &str, purpose: CertPurpose, now_unix: i64) -> Option<&StoredCert> {
        let email = email.trim().to_ascii_lowercase();
        let mut matches: Vec<&StoredCert> = self
            .certs
            .iter()
            .filter(|c| c.emails().iter().any(|e| *e == email))
            .collect();
        matches.sort_by(|a, b| {
            b.usable_for(purpose, now_unix)
                .cmp(&a.usable_for(purpose, now_unix))
                .then(
                    b.not_after_unix
                        .unwrap_or(i64::MAX)
                        .cmp(&a.not_after_unix.unwrap_or(i64::MAX)),
                )
        });
        matches.into_iter().next()
    }

    /// Feed the Leap-30 compose readiness matrix from real
    /// store state (replaces the plan-only empty list).
    pub fn readiness_inputs(
        &self,
        recipients: &[String],
        now_unix: i64,
    ) -> Vec<(String, String, Option<i64>)> {
        recipients
            .iter()
            .filter_map(|addr| {
                self.lookup(addr, CertPurpose::Encrypt, now_unix)
                    .map(|cert| {
                        (
                            addr.trim().to_ascii_lowercase(),
                            format!("{} [{}]", cert.subject, cert.validity_label(now_unix)),
                            cert.not_after_unix,
                        )
                    })
            })
            .collect()
    }

    pub fn readiness_for(&self, email: &str, now_unix: i64) -> KeyReadiness {
        match self.lookup(email, CertPurpose::Encrypt, now_unix) {
            None => KeyReadiness::Missing,
            Some(cert) if cert.validity_label(now_unix) == "expired" => KeyReadiness::Expired,
            Some(_) => KeyReadiness::Untrusted,
        }
    }

    pub fn summary(&self, now_unix: i64) -> String {
        let usable = self
            .certs
            .iter()
            .filter(|c| c.usable_for(CertPurpose::Sign, now_unix))
            .count();
        format!(
            "{} certificate(s), {} usable for signing, {} default identit{}",
            self.certs.len(),
            usable,
            self.defaults.len(),
            if self.defaults.len() == 1 { "y" } else { "ies" }
        )
    }

    pub fn serialize(&self) -> String {
        let certs: Vec<Json> = self
            .certs
            .iter()
            .map(|c| {
                Json::Obj(vec![
                    ("der_b64".into(), Json::Str(b64_encode(&c.der))),
                    (
                        "identity_email".into(),
                        c.identity_email
                            .clone()
                            .map(Json::Str)
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "keychain_handle".into(),
                        c.keychain_handle
                            .clone()
                            .map(Json::Str)
                            .unwrap_or(Json::Null),
                    ),
                    ("imported_unix".into(), Json::Num(c.imported_unix as f64)),
                ])
            })
            .collect();
        Json::Obj(vec![
            ("format".into(), Json::Str("crabby-smime-cert-store".into())),
            ("version".into(), Json::Num(1.0)),
            ("certs".into(), Json::Arr(certs)),
            (
                "defaults".into(),
                Json::Arr(
                    self.defaults
                        .iter()
                        .map(|(id, fp)| {
                            Json::Obj(vec![
                                ("identity".into(), Json::Str(id.clone())),
                                ("fingerprint".into(), Json::Str(fp.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
        .to_string_pretty()
    }

    /// Re-validated on load: every cert is re-parsed from
    /// DER; invalid rows are dropped and counted.
    pub fn deserialize(text: &str) -> (CertStore, usize) {
        let mut store = CertStore::new();
        let mut dropped = 0usize;
        if text.trim().is_empty() || text.len() > MAX_LEAP31_JSON_BYTES * 4 {
            return (store, usize::from(!text.trim().is_empty()));
        }
        let Ok(v) = crate::parse_json(text) else {
            return (store, 1);
        };
        if v.get("format").and_then(Json::as_str) != Some("crabby-smime-cert-store") {
            return (store, 1);
        }
        for row in v
            .get("certs")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
            .iter()
            .take(MAX_CERTS)
        {
            let parsed = row
                .get("der_b64")
                .and_then(Json::as_str)
                .ok_or_else(|| "missing der".to_string())
                .and_then(b64_decode)
                .and_then(|der| {
                    parse_public_cert(
                        &der,
                        row.get("identity_email").and_then(Json::as_str),
                        row.get("keychain_handle").and_then(Json::as_str),
                        row.get("imported_unix").and_then(Json::as_i64).unwrap_or(0),
                    )
                });
            match parsed {
                Ok(cert) => {
                    let _ = store.add(vec![cert]);
                }
                Err(_) => dropped += 1,
            }
        }
        for row in v.get("defaults").and_then(Json::as_arr).unwrap_or(&[]) {
            if let (Some(id), Some(fp)) = (
                row.get("identity").and_then(Json::as_str),
                row.get("fingerprint").and_then(Json::as_str),
            ) {
                if store.set_default(id, fp).is_err() {
                    dropped += 1;
                }
            }
        }
        (store, dropped)
    }
}

// ------------------------------------------------------------ CMS signing

/// Signature algorithm the opaque signer will produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmsSignatureAlg {
    Ed25519,
    EcdsaP256Sha256,
    RsaPkcs1Sha256,
}

impl CmsSignatureAlg {
    fn oid(self) -> Vec<u8> {
        match self {
            CmsSignatureAlg::Ed25519 => der_oid(&[1, 3, 101, 112]),
            CmsSignatureAlg::EcdsaP256Sha256 => der_oid(&[1, 2, 840, 10045, 4, 3, 2]),
            CmsSignatureAlg::RsaPkcs1Sha256 => der_oid(&[1, 2, 840, 113549, 1, 1, 11]),
        }
    }
    fn alg_id(self) -> Vec<u8> {
        match self {
            // RSA / ECDSA algorithm identifiers carry NULL or
            // absent parameters per RFC 5754/3370; Ed25519
            // parameters must be absent (RFC 8410).
            CmsSignatureAlg::RsaPkcs1Sha256 => der_seq(&[&self.oid(), &der_tlv(0x05, &[])]),
            _ => der_seq(&[&self.oid()]),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            CmsSignatureAlg::Ed25519 => "ed25519",
            CmsSignatureAlg::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            CmsSignatureAlg::RsaPkcs1Sha256 => "rsa-pkcs1-sha256",
        }
    }
}

/// Opaque signer: the host keychain signs the DER `SET OF`
/// signed attributes and returns signature bytes. The
/// private key never enters this crate.
pub trait CmsSigner {
    fn algorithm(&self) -> CmsSignatureAlg;
    fn sign(&self, signed_attrs_der_set: &[u8]) -> Result<Vec<u8>, String>;
    /// Human label of the keychain handle (never key bytes).
    fn handle_label(&self) -> String;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmsSignedPlan {
    pub opaque: bool,
    pub content_type_header: String,
    pub signer_subject: String,
    pub algorithm: &'static str,
    pub warnings: Vec<String>,
    /// Exact missing piece when live signing cannot run.
    pub missing_piece: Option<String>,
}

impl CmsSignedPlan {
    pub fn summary(&self) -> String {
        format!(
            "S/MIME {} signed by {} ({}){}",
            if self.opaque {
                "opaque"
            } else {
                "clear-signed"
            },
            self.signer_subject,
            self.algorithm,
            match &self.missing_piece {
                Some(m) => format!("; plan-only: {m}"),
                None => "; CMS construction ready".into(),
            }
        )
    }
}

/// Assess whether compose signing can run for an identity.
/// Without a bound keychain signer this is honestly
/// plan-only and names the missing piece.
pub fn plan_smime_signing(
    store: &CertStore,
    identity: &str,
    opaque: bool,
    signer_bound: bool,
    now_unix: i64,
) -> CmsSignedPlan {
    let cert = store
        .default_for(identity)
        .or_else(|| store.lookup(identity, CertPurpose::Sign, now_unix));
    let mut warnings = Vec::new();
    let (subject, algorithm, missing) = match cert {
        None => (
            "(no certificate)".to_string(),
            "unknown",
            Some(format!(
                "no S/MIME certificate in the store for {identity}; import a public certificate first"
            )),
        ),
        Some(cert) => {
            warnings.extend(cert.warnings(CertPurpose::Sign, now_unix));
            let alg = if cert.key_algorithm.contains("Ed25519") {
                "ed25519"
            } else if cert.key_algorithm.contains("ecPublicKey") {
                "ecdsa-p256-sha256"
            } else if cert.key_algorithm.contains("rsa") {
                "rsa-pkcs1-sha256"
            } else {
                "unknown"
            };
            let missing = if !cert.usable_for(CertPurpose::Sign, now_unix) {
                Some("certificate is not usable for signing (see warnings)".into())
            } else if !signer_bound {
                Some(
                    "no OS-keychain signer is bound to the certificate handle yet; CMS construction is implemented and verified, live signing needs the host keychain binding"
                        .into(),
                )
            } else {
                None
            };
            (cert.subject.clone(), alg, missing)
        }
    };
    CmsSignedPlan {
        opaque,
        content_type_header: if opaque {
            "application/pkcs7-mime; smime-type=signed-data; name=\"smime.p7m\"".into()
        } else {
            "multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256".into()
        },
        signer_subject: subject,
        algorithm,
        warnings,
        missing_piece: missing,
    }
}

fn issuer_and_serial(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut pos = 0;
    let cert = read_tlv(cert_der, &mut pos)?;
    let parts = children(cert.content)?;
    let tbs = children(parts.first().ok_or("empty certificate")?.content)?;
    let mut i = 0;
    if tbs.first().is_some_and(|t| t.tag == 0xa0) {
        i += 1;
    }
    if tbs.len() < i + 3 {
        return Err("TBSCertificate too short".into());
    }
    Ok((tbs[i + 2].full.to_vec(), tbs[i].full.to_vec()))
}

fn utc_time_der(unix: i64) -> Vec<u8> {
    // UTCTime YYMMDDHHMMSSZ via the crate civil conversion.
    let days = unix.div_euclid(86_400);
    let rem = unix.rem_euclid(86_400);
    let (y, m, d) = crate::deferral::civil_from_days(days);
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        y.rem_euclid(100),
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    );
    der_tlv(0x17, text.as_bytes())
}

/// Build CMS `SignedData` DER. `content` is the canonical
/// MIME entity bytes. Opaque embeds the content; clear-signed
/// leaves it detached for `multipart/signed`. The signature
/// comes from `signer` over the DER SET OF signed attributes
/// (contentType, signingTime, messageDigest), SHA-256.
pub fn build_cms_signed_data(
    cert: &StoredCert,
    content: &[u8],
    opaque: bool,
    signing_time_unix: i64,
    signer: &dyn CmsSigner,
) -> Result<Vec<u8>, String> {
    if content.len() > 16 * 1024 * 1024 {
        return Err("content exceeds the CMS size cap".into());
    }
    if !cert.usable_for(CertPurpose::Sign, signing_time_unix) {
        return Err(format!(
            "certificate not usable for signing: {}",
            cert.warnings(CertPurpose::Sign, signing_time_unix)
                .join("; ")
        ));
    }
    let digest = foundation::crypto::sha256(content);
    let attr =
        |oid: &[u32], value: Vec<u8>| -> Vec<u8> { der_seq(&[&der_oid(oid), &der_set(&[value])]) };
    let attrs = vec![
        attr(
            &[1, 2, 840, 113549, 1, 9, 3],
            der_oid(&[1, 2, 840, 113549, 1, 7, 1]),
        ),
        attr(
            &[1, 2, 840, 113549, 1, 9, 5],
            utc_time_der(signing_time_unix),
        ),
        attr(&[1, 2, 840, 113549, 1, 9, 4], der_octet_string(&digest)),
    ];
    let attrs_set = der_set(&attrs);
    let signature = signer.sign(&attrs_set)?;
    if signature.is_empty() || signature.len() > 8192 {
        return Err("signer returned an implausible signature".into());
    }
    let (issuer_der, serial_der) = issuer_and_serial(&cert.der)?;
    let sid = der_seq(&[&issuer_der, &serial_der]);
    let sha256_alg = der_seq(&[
        &der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1]),
        &der_tlv(0x05, &[]),
    ]);
    // SignerInfo signedAttrs is [0] IMPLICIT SET OF: same
    // content bytes as the DER SET, tag 0xa0.
    let mut attrs_implicit = attrs_set.clone();
    attrs_implicit[0] = 0xa0;
    let signer_info = der_seq(&[
        &der_int(1),
        &sid,
        &sha256_alg,
        &attrs_implicit,
        &signer.algorithm().alg_id(),
        &der_octet_string(&signature),
    ]);
    let encap = if opaque {
        let explicit = der_tlv(0xa0, &der_octet_string(content));
        der_seq(&[&der_oid(&[1, 2, 840, 113549, 1, 7, 1]), &explicit])
    } else {
        der_seq(&[&der_oid(&[1, 2, 840, 113549, 1, 7, 1])])
    };
    // certificates [0] IMPLICIT CertificateSet.
    let certs_implicit = der_tlv(0xa0, &cert.der);
    let signed_data = der_seq(&[
        &der_int(1),
        &der_set(&[sha256_alg]),
        &encap,
        &certs_implicit,
        &der_set(&[signer_info]),
    ]);
    let explicit = der_tlv(0xa0, &signed_data);
    Ok(der_seq(&[
        &der_oid(&[1, 2, 840, 113549, 1, 7, 2]),
        &explicit,
    ]))
}

/// Wrap clear-signed content + detached CMS as a
/// `multipart/signed` MIME entity (RFC 8551). The boundary
/// is caller-supplied and validated.
pub fn build_multipart_signed(
    content: &[u8],
    cms_der: &[u8],
    boundary: &str,
) -> Result<String, String> {
    if boundary.is_empty()
        || boundary.len() > 70
        || !boundary
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "'()+_,-./:=? ".contains(c))
    {
        return Err("invalid MIME boundary".into());
    }
    let content_text = String::from_utf8_lossy(content);
    let b64 = b64_encode(cms_der);
    let mut wrapped = String::new();
    for chunk in b64.as_bytes().chunks(64) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        wrapped.push_str("\r\n");
    }
    Ok(format!(
        "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{}\r\n--{boundary}\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n{wrapped}--{boundary}--\r\n",
        content_text.trim_end_matches(['\r', '\n'])
    ))
}

/// Opaque `application/pkcs7-mime` entity.
pub fn build_opaque_signed(cms_der: &[u8]) -> String {
    let b64 = b64_encode(cms_der);
    let mut wrapped = String::new();
    for chunk in b64.as_bytes().chunks(64) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        wrapped.push_str("\r\n");
    }
    format!(
        "Content-Type: application/pkcs7-mime; smime-type=signed-data; name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\n\r\n{wrapped}"
    )
}

// ------------------------------------------------------------ templates

pub const TEMPLATE_PLACEHOLDERS: [&str; 8] = [
    "name",
    "sender",
    "subject",
    "date",
    "sender_email",
    "my_name",
    "my_email",
    "greeting",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CannedTemplate {
    pub id: String,
    pub name: String,
    pub category: String,
    pub subject: String,
    pub body: String,
}

impl CannedTemplate {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.id.trim().is_empty() || self.id.len() > 128 {
            problems.push("template id is empty or too long".into());
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 120 {
            problems.push("template name is empty or too long".into());
        }
        if self.category.chars().count() > 64 {
            problems.push("template category is too long".into());
        }
        if self.subject.chars().count() > 300 {
            problems.push("template subject is too long".into());
        }
        if self.body.len() > MAX_TEMPLATE_BYTES {
            problems.push("template body exceeds the size cap".into());
        }
        for unknown in unknown_placeholders(&format!("{} {}", self.subject, self.body)) {
            problems.push(format!("unknown placeholder {{{unknown}}}"));
        }
        problems
    }

    pub fn placeholders(&self) -> Vec<String> {
        let mut out = Vec::new();
        for token in placeholder_tokens(&format!("{} {}", self.subject, self.body)) {
            if !out.contains(&token) {
                out.push(token);
            }
        }
        out
    }

    pub fn summary(&self) -> String {
        format!(
            "{} [{}] subject {:?} placeholders {}",
            self.name,
            if self.category.is_empty() {
                "uncategorized"
            } else {
                &self.category
            },
            self.subject,
            if self.placeholders().is_empty() {
                "none".to_string()
            } else {
                self.placeholders()
                    .iter()
                    .map(|p| format!("{{{p}}}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        )
    }
}

fn placeholder_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let Some(close_rel) = rest[open..].find('}') else {
            break;
        };
        let token = &rest[open + 1..open + close_rel];
        if !token.is_empty() && token.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            out.push(token.to_string());
        }
        rest = &rest[open + close_rel + 1..];
    }
    out
}

pub fn unknown_placeholders(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in placeholder_tokens(text) {
        if !TEMPLATE_PLACEHOLDERS.contains(&token.as_str()) && !out.contains(&token) {
            out.push(token);
        }
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateValues {
    pub name: String,
    pub sender: String,
    pub subject: String,
    pub date: String,
    pub sender_email: String,
    pub my_name: String,
    pub my_email: String,
}

impl TemplateValues {
    pub fn sample() -> TemplateValues {
        TemplateValues {
            name: "Maya".into(),
            sender: "Maya Chen".into(),
            subject: "Quarterly plan".into(),
            date: "2026-12-19".into(),
            sender_email: "maya@example.com".into(),
            my_name: "Ada".into(),
            my_email: "ada@example.com".into(),
        }
    }
    fn get(&self, token: &str) -> Option<String> {
        Some(match token {
            "name" => self.name.clone(),
            "sender" => self.sender.clone(),
            "subject" => self.subject.clone(),
            "date" => self.date.clone(),
            "sender_email" => self.sender_email.clone(),
            "my_name" => self.my_name.clone(),
            "my_email" => self.my_email.clone(),
            "greeting" => {
                if self.name.trim().is_empty() {
                    "Hello".to_string()
                } else {
                    format!("Hi {}", self.name.trim())
                }
            }
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedCanned {
    pub subject: String,
    pub body: String,
    pub unknown_placeholders: Vec<String>,
    /// Placeholders with no value supplied (left visible).
    pub missing_values: Vec<String>,
}

fn render_text(text: &str, values: &TemplateValues) -> (String, Vec<String>, Vec<String>) {
    let mut out = String::with_capacity(text.len());
    let mut unknown = Vec::new();
    let mut missing = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let Some(close_rel) = rest[open..].find('}') else {
            break;
        };
        let token = &rest[open + 1..open + close_rel];
        if token.is_empty() || !token.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            out.push_str(&rest[..=open]);
            rest = &rest[open + 1..];
            continue;
        }
        out.push_str(&rest[..open]);
        match values.get(token) {
            Some(value) if !value.trim().is_empty() => out.push_str(&value),
            Some(_) => {
                out.push_str(&rest[open..=open + close_rel]);
                if !missing.iter().any(|m: &String| m == token) {
                    missing.push(token.to_string());
                }
            }
            None => {
                out.push_str(&rest[open..=open + close_rel]);
                if !unknown.iter().any(|u: &String| u == token) {
                    unknown.push(token.to_string());
                }
            }
        }
        rest = &rest[open + close_rel + 1..];
    }
    out.push_str(rest);
    (out, unknown, missing)
}

pub fn render_template(template: &CannedTemplate, values: &TemplateValues) -> RenderedCanned {
    let (subject, mut unknown, mut missing) = render_text(&template.subject, values);
    let (body, unknown2, missing2) = render_text(&template.body, values);
    for u in unknown2 {
        if !unknown.contains(&u) {
            unknown.push(u);
        }
    }
    for m in missing2 {
        if !missing.contains(&m) {
            missing.push(m);
        }
    }
    RenderedCanned {
        subject,
        body,
        unknown_placeholders: unknown,
        missing_values: missing,
    }
}

/// Insert a rendered template into a draft: subject replaces
/// only when the draft subject is empty (or `replace_subject`),
/// body appends after existing text with a blank line.
pub fn apply_template_to_draft(
    draft_subject: &str,
    draft_body: &str,
    rendered: &RenderedCanned,
    replace_subject: bool,
) -> (String, String) {
    let subject = if replace_subject || draft_subject.trim().is_empty() {
        rendered.subject.clone()
    } else {
        draft_subject.to_string()
    };
    let body = if draft_body.trim().is_empty() {
        rendered.body.clone()
    } else {
        format!("{}\n\n{}", draft_body.trim_end(), rendered.body)
    };
    (subject, body)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateLibrary {
    pub templates: Vec<CannedTemplate>,
}

impl TemplateLibrary {
    pub fn builtins() -> TemplateLibrary {
        TemplateLibrary {
            templates: vec![
                CannedTemplate {
                    id: "ack-review".into(),
                    name: "Acknowledge and review".into(),
                    category: "Replies".into(),
                    subject: "Re: {subject}".into(),
                    body: "{greeting},\n\nThanks for sending this over. I will review \"{subject}\" and get back to you shortly.\n\nBest,\n{my_name}".into(),
                },
                CannedTemplate {
                    id: "need-detail".into(),
                    name: "Need more detail".into(),
                    category: "Replies".into(),
                    subject: "Re: {subject}".into(),
                    body: "{greeting},\n\nThanks for the note on \"{subject}\". Could you share a little more detail so I can give you a precise answer?\n\nBest,\n{my_name}".into(),
                },
                CannedTemplate {
                    id: "meeting-followup".into(),
                    name: "Meeting follow-up".into(),
                    category: "Meetings".into(),
                    subject: "Follow-up: {subject}".into(),
                    body: "{greeting},\n\nFollowing up on our conversation on {date} about \"{subject}\". Please let me know if anything is missing from my summary.\n\nBest,\n{my_name} ({my_email})".into(),
                },
                CannedTemplate {
                    id: "out-of-office".into(),
                    name: "Away reply".into(),
                    category: "Away".into(),
                    subject: "Re: {subject}".into(),
                    body: "{greeting},\n\nI am away and will reply after I return. For urgent matters, please contact my team.\n\nBest,\n{my_name}".into(),
                },
            ],
        }
    }

    pub fn categories(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for t in &self.templates {
            let cat = if t.category.is_empty() {
                "uncategorized".to_string()
            } else {
                t.category.clone()
            };
            if !out.contains(&cat) {
                out.push(cat);
            }
        }
        out.sort();
        out
    }

    pub fn upsert(&mut self, template: CannedTemplate) -> Result<(), String> {
        let problems = template.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if let Some(existing) = self.templates.iter_mut().find(|t| t.id == template.id) {
            *existing = template;
        } else {
            if self.templates.len() >= MAX_TEMPLATES {
                return Err("template library is full".into());
            }
            self.templates.push(template);
        }
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.templates.len();
        self.templates.retain(|t| t.id != id);
        self.templates.len() != before
    }

    pub fn get(&self, id: &str) -> Option<&CannedTemplate> {
        self.templates.iter().find(|t| t.id == id)
    }

    pub fn export_json(&self) -> String {
        Json::Obj(vec![
            ("format".into(), Json::Str("crabby-mail-templates".into())),
            ("version".into(), Json::Num(1.0)),
            (
                "templates".into(),
                Json::Arr(
                    self.templates
                        .iter()
                        .map(|t| {
                            Json::Obj(vec![
                                ("id".into(), Json::Str(t.id.clone())),
                                ("name".into(), Json::Str(t.name.clone())),
                                ("category".into(), Json::Str(t.category.clone())),
                                ("subject".into(), Json::Str(t.subject.clone())),
                                ("body".into(), Json::Str(t.body.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
        .to_string_pretty()
    }

    /// Import replaces nothing silently: returns the parsed
    /// library plus per-row errors; invalid rows are skipped
    /// and named.
    pub fn import_json(text: &str) -> Result<(TemplateLibrary, Vec<String>), String> {
        if text.len() > MAX_LEAP31_JSON_BYTES {
            return Err("template JSON exceeds the import size cap".into());
        }
        let v = crate::parse_json(text).map_err(|e| format!("template JSON: {e}"))?;
        if v.get("format").and_then(Json::as_str) != Some("crabby-mail-templates") {
            return Err("not a crabby-mail-templates document".into());
        }
        let mut library = TemplateLibrary::default();
        let mut errors = Vec::new();
        for (i, row) in v
            .get("templates")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
            .iter()
            .take(MAX_TEMPLATES)
            .enumerate()
        {
            let get = |k: &str| row.get(k).and_then(Json::as_str).unwrap_or("").to_string();
            let template = CannedTemplate {
                id: clean_line(&get("id"), 128),
                name: clean_line(&get("name"), 120),
                category: clean_line(&get("category"), 64),
                subject: clean_line(&get("subject"), 300),
                body: clean(&get("body"), MAX_TEMPLATE_BYTES),
            };
            if let Err(e) = library.upsert(template) {
                errors.push(format!("row {}: {e}", i + 1));
            }
        }
        Ok((library, errors))
    }

    /// Persisted form is the export JSON; load re-validates.
    pub fn deserialize(text: &str) -> (TemplateLibrary, usize) {
        if text.trim().is_empty() {
            return (TemplateLibrary::builtins(), 0);
        }
        match TemplateLibrary::import_json(text) {
            Ok((library, errors)) => {
                let dropped = errors.len();
                if library.templates.is_empty() {
                    (TemplateLibrary::builtins(), dropped.max(1))
                } else {
                    (library, dropped)
                }
            }
            Err(_) => (TemplateLibrary::builtins(), 1),
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "{} template(s) in {} categor{}",
            self.templates.len(),
            self.categories().len(),
            if self.categories().len() == 1 {
                "y"
            } else {
                "ies"
            }
        )
    }
}

// ------------------------------------------------------------ reminders

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReminderKind {
    Snoozed,
    FollowUp,
}

impl ReminderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ReminderKind::Snoozed => "snoozed",
            ReminderKind::FollowUp => "follow-up",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReminderState {
    Upcoming,
    Due,
    Overdue,
    Replied,
    Resurfaced,
}

impl ReminderState {
    pub fn as_str(self) -> &'static str {
        match self {
            ReminderState::Upcoming => "upcoming",
            ReminderState::Due => "due",
            ReminderState::Overdue => "overdue",
            ReminderState::Replied => "replied",
            ReminderState::Resurfaced => "resurfaced",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReminderRow {
    pub kind: ReminderKind,
    pub message_id: String,
    pub subject: String,
    pub due_unix: i64,
    pub state: ReminderState,
    /// JWZ thread root id when the message threads.
    pub thread_root: Option<String>,
    pub thread_size: usize,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReminderAssessment {
    pub rows: Vec<ReminderRow>,
    pub due: usize,
    pub overdue: usize,
    pub upcoming: usize,
    pub replied: usize,
}

impl ReminderAssessment {
    pub fn summary(&self) -> String {
        format!(
            "{} reminder(s): {} due, {} overdue, {} upcoming, {} replied; nothing is sent automatically",
            self.rows.len(),
            self.due,
            self.overdue,
            self.upcoming,
            self.replied
        )
    }
    /// Badge count for resurfaced snoozes + due follow-ups.
    pub fn badge_count(&self) -> usize {
        self.due + self.overdue
    }
}

const DUE_WINDOW_SECS: i64 = 3600;

/// Unified snooze + follow-up assessment with an injected
/// clock. Thread roots come from JWZ (`plan_threads_from_messages`);
/// reply detection reuses `triage::reply_for` plus a thread
/// check: a later message in the same JWZ thread from someone
/// else also counts as a reply.
pub fn assess_reminders(
    messages: &[Message],
    snoozed: &SnoozeQueue,
    follow_ups: &FollowUpQueue,
    my_addresses: &[&str],
    now_unix: i64,
) -> ReminderAssessment {
    let refs: Vec<&Message> = messages.iter().collect();
    let plan = plan_threads_from_messages(&refs, &ThreadingConfig::default());
    let mut root_of: Vec<(String, String, usize)> = Vec::new();
    for thread in &plan.threads {
        let size = thread.nodes.iter().filter(|n| !n.placeholder).count();
        for node in &thread.nodes {
            root_of.push((node.id.clone(), thread.root_id.clone(), size));
        }
    }
    let thread_info = |id: &str| -> (Option<String>, usize) {
        root_of
            .iter()
            .find(|(mid, _, _)| mid == id)
            .map(|(_, root, size)| (Some(root.clone()), *size))
            .unwrap_or((None, 1))
    };
    let subject_of = |id: &str| -> String {
        messages
            .iter()
            .find(|m| m.id == id)
            .map(|m| m.subject.clone())
            .unwrap_or_else(|| "(message not in store)".into())
    };
    let state_for = |due: i64, resurfaced: bool| -> ReminderState {
        if now_unix < due {
            ReminderState::Upcoming
        } else if resurfaced {
            ReminderState::Resurfaced
        } else if now_unix - due <= DUE_WINDOW_SECS {
            ReminderState::Due
        } else {
            ReminderState::Overdue
        }
    };
    let mut rows = Vec::new();
    for item in snoozed.pending() {
        let (root, size) = thread_info(&item.message_id);
        let state = state_for(item.until_unix, true);
        rows.push(ReminderRow {
            kind: ReminderKind::Snoozed,
            message_id: item.message_id.clone(),
            subject: subject_of(&item.message_id),
            due_unix: item.until_unix,
            state,
            thread_root: root,
            thread_size: size,
            detail: match state {
                ReminderState::Upcoming => "hidden from the inbox until it resurfaces".into(),
                _ => "resurfaced with a badge; unsnooze to clear".into(),
            },
        });
    }
    let mine: Vec<String> = my_addresses
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .collect();
    for follow in follow_ups.pending() {
        let (root, size) = thread_info(&follow.message_id);
        let header_reply = reply_for(follow, messages, my_addresses);
        let thread_reply = if header_reply.is_none() {
            root.as_ref().and_then(|root| {
                messages.iter().find(|m| {
                    m.id != follow.message_id
                        && m.date_unix >= follow.sent_at_unix
                        && !mine.contains(&m.from.email.trim().to_ascii_lowercase())
                        && root_of.iter().any(|(mid, r, _)| mid == &m.id && r == root)
                })
            })
        } else {
            None
        };
        let (state, detail) = match header_reply.or(thread_reply) {
            Some(reply) => (
                ReminderState::Replied,
                format!("reply received from {}", reply.from.email),
            ),
            None => (
                state_for(follow.remind_at_unix, false),
                "no reply in the thread yet; nudge is a reminder only, nothing sends itself".into(),
            ),
        };
        rows.push(ReminderRow {
            kind: ReminderKind::FollowUp,
            message_id: follow.message_id.clone(),
            subject: follow.subject.clone(),
            due_unix: follow.remind_at_unix,
            state,
            thread_root: root,
            thread_size: size,
            detail,
        });
    }
    rows.sort_by(|a, b| {
        a.due_unix
            .cmp(&b.due_unix)
            .then(a.message_id.cmp(&b.message_id))
    });
    let mut out = ReminderAssessment {
        rows,
        ..Default::default()
    };
    for row in &out.rows {
        match row.state {
            ReminderState::Due | ReminderState::Resurfaced => out.due += 1,
            ReminderState::Overdue => out.overdue += 1,
            ReminderState::Upcoming => out.upcoming += 1,
            ReminderState::Replied => out.replied += 1,
        }
    }
    out
}

/// Plan a snooze (preset or custom). Pure; applying it is a
/// separate always-confirm step in GUI/agent surfaces.
pub fn plan_snooze(
    message_id: &str,
    preset: SnoozePreset,
    now_unix: i64,
    utc_offset_secs: i64,
) -> (String, i64, String) {
    let until = crate::productivity::snooze_until(preset, now_unix, utc_offset_secs);
    (
        message_id.to_string(),
        until,
        format!(
            "snooze {} until {} ({}); it leaves the inbox view and resurfaces with a badge",
            message_id,
            crate::format_date_full(until),
            preset.label()
        ),
    )
}

/// Demo public certificate DER for screenshot/demo seeding.
/// The SPKI bytes are a fixed dummy pattern (not a real key,
/// no private material exists); labelled demo wherever shown.
pub fn demo_certificate_der(cn: &str, email: &str, now_unix: i64, expired: bool) -> Vec<u8> {
    let alg = der_seq(&[&der_oid(&[1, 3, 101, 112])]);
    let mut spki_bits = vec![0u8];
    spki_bits.extend_from_slice(&[0x42u8; 32]);
    let spki = der_seq(&[&alg, &der_tlv(0x03, &spki_bits)]);
    let name = |cn: &str, email: &str| -> Vec<u8> {
        der_seq(&[
            &der_set(&[der_seq(&[
                &der_oid(&[2, 5, 4, 3]),
                &der_tlv(0x0c, cn.as_bytes()),
            ])]),
            &der_set(&[der_seq(&[
                &der_oid(&[1, 2, 840, 113549, 1, 9, 1]),
                &der_tlv(0x16, email.as_bytes()),
            ])]),
        ])
    };
    let (nb, na) = if expired {
        (now_unix - 400 * 86_400, now_unix - 86_400)
    } else {
        (now_unix - 86_400, now_unix + 365 * 86_400)
    };
    let validity = der_seq(&[&utc_time_der(nb), &utc_time_der(na)]);
    let san = der_seq(&[
        &der_oid(&[2, 5, 29, 17]),
        &der_octet_string(&der_seq(&[&der_tlv(0x81, email.as_bytes())])),
    ]);
    let ku = der_seq(&[
        &der_oid(&[2, 5, 29, 15]),
        &der_octet_string(&der_tlv(0x03, &[5, 0xa0])),
    ]);
    let eku = der_seq(&[
        &der_oid(&[2, 5, 29, 37]),
        &der_octet_string(&der_seq(&[&der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 4])])),
    ]);
    let exts = der_tlv(0xa3, &der_seq(&[&san, &ku, &eku]));
    let subject = name(cn, email);
    let tbs = der_seq(&[
        &der_tlv(0xa0, &der_int(2)),
        &der_int(0x2a),
        &alg,
        &subject,
        &validity,
        &subject,
        &spki,
        &exts,
    ]);
    der_seq(&[&tbs, &alg, &der_tlv(0x03, &[0, 1, 2, 3])])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::triage::FollowUp;
    use crate::{Address, Flags};

    const NOW: i64 = 1_797_422_400; // 2026-12-16 12:00 UTC

    fn name(cn: &str, email: Option<&str>) -> Vec<u8> {
        let mut rdns = vec![der_set(&[der_seq(&[
            &der_oid(&[2, 5, 4, 3]),
            &der_tlv(0x0c, cn.as_bytes()),
        ])])];
        if let Some(email) = email {
            rdns.push(der_set(&[der_seq(&[
                &der_oid(&[1, 2, 840, 113549, 1, 9, 1]),
                &der_tlv(0x16, email.as_bytes()),
            ])]));
        }
        let refs: Vec<&[u8]> = rdns.iter().map(|r| r.as_slice()).collect();
        der_seq(&refs)
    }

    /// Minimal self-signed Ed25519 cert DER for tests. The
    /// outer signature is a dummy bit string (parsing and
    /// CMS signer verification use the SPKI, not this).
    fn test_cert_der(
        cn: &str,
        email: &str,
        not_before: i64,
        not_after: i64,
        key_usage_byte: u8,
        eku_oid: &[u32],
        seed: &[u8; 32],
    ) -> Vec<u8> {
        let pubkey = foundation::verify::ed25519_public_key(seed);
        let alg = der_seq(&[&der_oid(&[1, 3, 101, 112])]);
        let spki = der_seq(&[&alg, &der_tlv(0x03, &[&[0u8], pubkey.as_slice()].concat())]);
        let san = der_seq(&[
            &der_oid(&[2, 5, 29, 17]),
            &der_octet_string(&der_seq(&[&der_tlv(0x81, email.as_bytes())])),
        ]);
        let ku = der_seq(&[
            &der_oid(&[2, 5, 29, 15]),
            &der_octet_string(&der_tlv(0x03, &[7, key_usage_byte])),
        ]);
        let eku = der_seq(&[
            &der_oid(&[2, 5, 29, 37]),
            &der_octet_string(&der_seq(&[&der_oid(eku_oid)])),
        ]);
        let exts = der_tlv(0xa3, &der_seq(&[&san, &ku, &eku]));
        let validity = der_seq(&[&utc_time_der(not_before), &utc_time_der(not_after)]);
        let subject = name(cn, Some(email));
        let tbs = der_seq(&[
            &der_tlv(0xa0, &der_int(2)),
            &der_int(0x1234),
            &alg,
            &subject,
            &validity,
            &subject,
            &spki,
            &exts,
        ]);
        der_seq(&[&tbs, &alg, &der_tlv(0x03, &[0, 1, 2, 3])])
    }

    fn good_cert() -> StoredCert {
        let der = test_cert_der(
            "Ada Lovelace",
            "ada@example.com",
            NOW - 86_400,
            NOW + 365 * 86_400,
            0x80, // digitalSignature
            &[1, 3, 6, 1, 5, 5, 7, 3, 4],
            &[7u8; 32],
        );
        parse_public_cert(&der, Some("ada@example.com"), Some("keychain:ada"), NOW).unwrap()
    }

    #[test]
    fn cert_parse_extracts_sans_usage_and_validity() {
        let cert = good_cert();
        assert!(cert.subject.contains("CN=Ada Lovelace"), "{}", cert.subject);
        assert_eq!(cert.email_sans, vec!["ada@example.com"]);
        assert_eq!(cert.key_usage, vec!["digitalSignature"]);
        assert_eq!(cert.ext_key_usage, vec!["emailProtection"]);
        assert_eq!(cert.validity_label(NOW), "valid");
        assert!(cert.usable_for(CertPurpose::Sign, NOW));
        assert!(!cert.usable_for(CertPurpose::Encrypt, NOW));
        assert!(cert
            .warnings(CertPurpose::Encrypt, NOW)
            .iter()
            .any(|w| w.contains("does not permit encrypt")));
        assert_eq!(cert.fingerprint.len(), 64);
    }

    #[test]
    fn cert_warnings_cover_expired_not_yet_and_wrong_eku() {
        let expired = parse_public_cert(
            &test_cert_der(
                "Old",
                "old@example.com",
                NOW - 400 * 86_400,
                NOW - 86_400,
                0x80,
                &[1, 3, 6, 1, 5, 5, 7, 3, 4],
                &[8u8; 32],
            ),
            None,
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(expired.validity_label(NOW), "expired");
        assert!(!expired.usable_for(CertPurpose::Sign, NOW));
        let future = parse_public_cert(
            &test_cert_der(
                "Future",
                "f@example.com",
                NOW + 86_400,
                NOW + 400 * 86_400,
                0x80,
                &[1, 3, 6, 1, 5, 5, 7, 3, 1], // serverAuth only
                &[9u8; 32],
            ),
            None,
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(future.validity_label(NOW), "not-yet-valid");
        assert!(future
            .warnings(CertPurpose::Sign, NOW)
            .iter()
            .any(|w| w.contains("emailProtection")));
    }

    #[test]
    fn pem_import_refuses_private_keys_and_mixed_bundles() {
        let cert = good_cert();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            b64_encode(&cert.der)
        );
        let imported = import_certificates(pem.as_bytes(), None, None, NOW).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].fingerprint, cert.fingerprint);
        let mixed = format!("{pem}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
        let err = import_certificates(mixed.as_bytes(), None, None, NOW).unwrap_err();
        assert!(err.contains("private-key material"), "{err}");
        assert!(import_certificates(b"not a cert", None, None, NOW).is_err());
        // Raw DER also imports.
        assert_eq!(
            import_certificates(&cert.der, None, None, NOW)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn cert_store_lookup_defaults_readiness_and_persistence() {
        let mut store = CertStore::new();
        let cert = good_cert();
        let fp = cert.fingerprint.clone();
        assert_eq!(store.add(vec![cert]).unwrap(), 1);
        store.set_default("ada@example.com", &fp).unwrap();
        assert_eq!(
            store.default_for("ADA@example.com").unwrap().fingerprint,
            fp
        );
        assert!(store
            .lookup("ada@example.com", CertPurpose::Sign, NOW)
            .is_some());
        assert_eq!(
            store.readiness_for("ada@example.com", NOW),
            KeyReadiness::Untrusted
        );
        assert_eq!(
            store.readiness_for("nobody@example.com", NOW),
            KeyReadiness::Missing
        );
        let inputs = store.readiness_inputs(&["ada@example.com".into()], NOW);
        assert_eq!(inputs.len(), 1);
        assert!(inputs[0].1.contains("[valid]"));
        let (back, dropped) = CertStore::deserialize(&store.serialize());
        assert_eq!(dropped, 0);
        assert_eq!(back.certs.len(), 1);
        assert_eq!(
            back.certs[0].keychain_handle.as_deref(),
            Some("keychain:ada")
        );
        assert_eq!(back.defaults.len(), 1);
        // Corrupt row dropped, store survives.
        let (back2, dropped2) = CertStore::deserialize(
            "{\"format\":\"crabby-smime-cert-store\",\"certs\":[{\"der_b64\":\"AAAA\"}],\"defaults\":[]}",
        );
        assert_eq!(back2.certs.len(), 0);
        assert_eq!(dropped2, 1);
        let mut store2 = back;
        assert!(store2.remove(&fp));
        assert!(store2.defaults.is_empty());
    }

    struct SeedSigner([u8; 32]);
    impl CmsSigner for SeedSigner {
        fn algorithm(&self) -> CmsSignatureAlg {
            CmsSignatureAlg::Ed25519
        }
        fn sign(&self, attrs: &[u8]) -> Result<Vec<u8>, String> {
            Ok(foundation::verify::sign_ed25519(&self.0, attrs).to_vec())
        }
        fn handle_label(&self) -> String {
            "keychain:test".into()
        }
    }

    #[test]
    fn cms_opaque_and_clear_signed_verify_through_assess() {
        let cert = good_cert();
        let signer = SeedSigner([7u8; 32]);
        let content = b"Content-Type: text/plain\r\n\r\nHello signed world\r\n";
        let opaque = build_cms_signed_data(&cert, content, true, NOW, &signer).unwrap();
        let report = crate::smime::assess_smime(&opaque, None, NOW).unwrap();
        assert!(report.signatures_verify(), "{}", report.summary);
        assert_eq!(
            report.encapsulated_content.as_deref(),
            Some(content.as_slice())
        );
        let detached = build_cms_signed_data(&cert, content, false, NOW, &signer).unwrap();
        let report2 = crate::smime::assess_smime(&detached, Some(content), NOW).unwrap();
        assert!(report2.signatures_verify(), "{}", report2.summary);
        // Tampered content must not verify.
        let report3 = crate::smime::assess_smime(&detached, Some(b"tampered"), NOW).unwrap();
        assert!(!report3.signatures_verify());
        let mime = build_multipart_signed(content, &detached, "crabby-boundary-1").unwrap();
        assert!(mime.contains("multipart/signed"));
        assert!(mime.contains("application/pkcs7-signature"));
        assert!(build_multipart_signed(content, &detached, "bad\nboundary").is_err());
        assert!(build_opaque_signed(&opaque).contains("application/pkcs7-mime"));
    }

    #[test]
    fn signing_plan_names_missing_piece_honestly() {
        let mut store = CertStore::new();
        let plan = plan_smime_signing(&store, "ada@example.com", false, false, NOW);
        assert!(plan
            .missing_piece
            .unwrap()
            .contains("no S/MIME certificate"));
        store.add(vec![good_cert()]).unwrap();
        let plan = plan_smime_signing(&store, "ada@example.com", false, false, NOW);
        assert!(plan
            .missing_piece
            .unwrap()
            .contains("no OS-keychain signer is bound"));
        let plan = plan_smime_signing(&store, "ada@example.com", true, true, NOW);
        assert!(plan.missing_piece.is_none());
        assert!(plan.content_type_header.contains("pkcs7-mime"));
    }

    #[test]
    fn template_render_preview_and_apply() {
        let lib = TemplateLibrary::builtins();
        assert!(lib.categories().contains(&"Replies".to_string()));
        let t = lib.get("ack-review").unwrap();
        let rendered = render_template(t, &TemplateValues::sample());
        assert_eq!(rendered.subject, "Re: Quarterly plan");
        assert!(rendered.body.starts_with("Hi Maya,"));
        assert!(rendered.unknown_placeholders.is_empty());
        let (subject, body) = apply_template_to_draft("", "Existing.", &rendered, false);
        assert_eq!(subject, "Re: Quarterly plan");
        assert!(body.starts_with("Existing.\n\nHi Maya,"));
        let (subject2, _) = apply_template_to_draft("Keep me", "", &rendered, false);
        assert_eq!(subject2, "Keep me");
        // Unknown + missing placeholders stay visible and named.
        let bad = CannedTemplate {
            id: "x".into(),
            name: "X".into(),
            category: String::new(),
            subject: "{bogus}".into(),
            body: "Hi {name}".into(),
        };
        assert!(bad.validate().iter().any(|p| p.contains("bogus")));
        let r = render_template(&bad, &TemplateValues::default());
        assert_eq!(r.unknown_placeholders, vec!["bogus"]);
        assert_eq!(r.missing_values, vec!["name"]);
        assert_eq!(r.body, "Hi {name}");
    }

    #[test]
    fn template_json_round_trip_and_row_errors() {
        let lib = TemplateLibrary::builtins();
        let (back, errors) = TemplateLibrary::import_json(&lib.export_json()).unwrap();
        assert!(errors.is_empty());
        assert_eq!(back.templates.len(), lib.templates.len());
        let (partial, errors) = TemplateLibrary::import_json(
            "{\"format\":\"crabby-mail-templates\",\"templates\":[{\"id\":\"a\",\"name\":\"A\",\"category\":\"C\",\"subject\":\"S\",\"body\":\"B {name}\"},{\"id\":\"b\",\"name\":\"\",\"subject\":\"\",\"body\":\"{nope}\"}]}",
        )
        .unwrap();
        assert_eq!(partial.templates.len(), 1);
        assert_eq!(errors.len(), 1);
        assert!(TemplateLibrary::import_json("{}").is_err());
        let (restored, dropped) = TemplateLibrary::deserialize("garbage");
        assert_eq!(dropped, 1);
        assert!(!restored.templates.is_empty(), "builtins restored");
    }

    fn msg(
        id: &str,
        from: &str,
        subject: &str,
        date: i64,
        header: &str,
        reply_to: Option<&str>,
    ) -> Message {
        let mut m = crate::demo_mailbox(NOW).messages[0].clone();
        m.id = id.into();
        m.from = Address::new(None, from);
        m.subject = subject.into();
        m.date_unix = date;
        m.message_id_header = Some(header.into());
        m.in_reply_to = reply_to.map(str::to_string);
        m.references = reply_to.map(|r| vec![r.to_string()]).unwrap_or_default();
        m.flags = Flags::default();
        m
    }

    #[test]
    fn reminders_merge_snooze_and_followup_thread_aware() {
        let sent = msg("m1", "ada@example.com", "Plan", NOW - 7200, "h1@x", None);
        let reply = msg(
            "m2",
            "maya@example.com",
            "Re: Plan",
            NOW - 3600,
            "h2@x",
            Some("h1@x"),
        );
        let inbox = msg("m3", "sam@example.com", "Invoice", NOW - 9000, "h3@x", None);
        let sent2 = msg("m4", "ada@example.com", "Budget", NOW - 7200, "h4@x", None);
        let messages = vec![sent, reply, inbox, sent2];
        let mut snoozed = SnoozeQueue::new();
        snoozed.snooze("m3", NOW - 60); // resurfaced
        snoozed.snooze("m1", NOW + 7200); // upcoming
        let mut follow_ups = FollowUpQueue::new();
        follow_ups.watch(FollowUp {
            message_id: "m1".into(),
            message_id_header: Some("h1@x".into()),
            subject: "Plan".into(),
            sent_at_unix: NOW - 7200,
            remind_at_unix: NOW - 60,
        });
        follow_ups.watch(FollowUp {
            message_id: "m4".into(),
            message_id_header: Some("h4@x".into()),
            subject: "Budget".into(),
            sent_at_unix: NOW - 14400,
            remind_at_unix: NOW - 7200,
        });
        let a = assess_reminders(&messages, &snoozed, &follow_ups, &["ada@example.com"], NOW);
        assert_eq!(a.rows.len(), 4);
        assert_eq!(a.replied, 1);
        assert_eq!(a.overdue, 1);
        assert_eq!(a.upcoming, 1);
        assert_eq!(a.due, 1, "resurfaced snooze counts as due: {}", a.summary());
        assert_eq!(a.badge_count(), 2);
        let replied = a
            .rows
            .iter()
            .find(|r| r.state == ReminderState::Replied)
            .unwrap();
        assert!(
            replied.thread_size >= 2,
            "JWZ thread size {}",
            replied.thread_size
        );
        let (id, until, label) = plan_snooze("m3", SnoozePreset::TomorrowMorning, NOW, 0);
        assert_eq!(id, "m3");
        assert!(until > NOW);
        assert!(label.contains("resurfaces with a badge"));
    }

    #[test]
    fn b64_round_trips() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"hello world hello"] {
            assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
        }
        assert!(b64_decode("!!!").is_err());
    }
}
