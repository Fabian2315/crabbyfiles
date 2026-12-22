//! ARC cryptographic verification (Leap-27): RFC 8617
//! section 5.2 validation over the raw RFC 5322 message,
//! with DKIM-style (RFC 6376) canonicalization and
//! rsa-sha256 / ed25519-sha256 (RFC 8463) signatures
//! verified through the foundation's audited pure-Rust
//! primitives (`verify_pkcs1_v15`, `verify_ed25519`).
//!
//! Honest scope:
//! - The caller supplies the raw message as received and
//!   the sealers' DKIM TXT records (`selector._domainkey.
//!   domain`), or asks the DNS TXT client in [`crate::srv`]
//!   to fetch them. Stored mail does not retain the raw
//!   bytes, so the reading-pane banner stays structural;
//!   this verifier never upgrades it after the fact.
//! - DNS answers are unauthenticated (no DNSSEC), exactly
//!   like DKIM verification in every mainstream client.
//!   A `pass` here means "signatures verify against the
//!   keys DNS returned", not "the sealer is trustworthy":
//!   trust policy stays with the caller (see
//!   [`crate::arc::plan_arc_trust`]).
//! - rsa-sha1 is refused by name (weak hash), testing keys
//!   (`t=y`) and revoked keys (empty `p=`) never pass, and
//!   a structurally broken chain fails before any crypto.

use std::collections::BTreeMap;

use foundation::crypto::sha256;
use foundation::verify::{parse_spki, verify_ed25519, HashAlg};

use crate::arc::{parse_arc_headers, validate_arc_chain, ArcVerdict};
use crate::{base64_decode, base64_encode};

pub const MAX_ARC_VERIFY_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ARC_TXT_RECORDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArcCryptoVerdict {
    /// Highest AMS and every AS verified; cv progression
    /// consistent with the structural check.
    Pass,
    /// A signature, body hash, or chain rule failed.
    Fail,
    /// Nothing to verify (no ARC sets), or a required key /
    /// algorithm was unavailable. Never treated as pass.
    Unverifiable,
}

impl ArcCryptoVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            ArcCryptoVerdict::Pass => "pass",
            ArcCryptoVerdict::Fail => "fail",
            ArcCryptoVerdict::Unverifiable => "unverifiable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArcInstanceResult {
    pub instance: u32,
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    /// `ams` (only the highest instance is checked, per
    /// RFC 8617) or `seal`.
    pub checked: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArcCryptoReport {
    pub verdict: ArcCryptoVerdict,
    pub instances: Vec<ArcInstanceResult>,
    pub warnings: Vec<String>,
    pub summary: String,
}

/// One raw header field: name as written, value with folding
/// preserved (without the name/colon), and the full raw line.
#[derive(Clone, Debug)]
pub(crate) struct RawHeader {
    pub(crate) name: String,
    pub(crate) value: String,
}

pub(crate) fn split_message(raw: &[u8]) -> Result<(Vec<RawHeader>, Vec<u8>), String> {
    if raw.len() > MAX_ARC_VERIFY_MESSAGE_BYTES {
        return Err("message exceeds the ARC verification size cap".into());
    }
    let text = String::from_utf8_lossy(raw);
    let (head, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], &text[i + 4..]),
        None => match text.find("\n\n") {
            Some(i) => (&text[..i], &text[i + 2..]),
            None => (text.as_ref(), ""),
        },
    };
    let mut headers: Vec<RawHeader> = Vec::new();
    for line in head.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !headers.is_empty() {
            let last = headers.last_mut().unwrap();
            last.value.push_str("\r\n");
            last.value.push_str(line);
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!(
                "malformed header line: {}",
                &line[..line.len().min(60)]
            ));
        };
        let name = name.trim().to_string();
        if name.is_empty() || name.chars().any(|c| c.is_control() || c == ' ') {
            return Err("malformed header name".into());
        }
        if headers.len() >= 1024 {
            return Err("too many headers".into());
        }
        headers.push(RawHeader {
            name,
            value: value.to_string(),
        });
    }
    Ok((headers, body.as_bytes().to_vec()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Canon {
    Simple,
    Relaxed,
}

pub(crate) fn parse_canon(tag: Option<&str>) -> Result<(Canon, Canon), String> {
    let raw = tag.unwrap_or("simple/simple").to_ascii_lowercase();
    let (h, b) = match raw.split_once('/') {
        Some((h, b)) => (h, b),
        None => (raw.as_str(), "simple"),
    };
    let one = |s: &str| match s {
        "simple" => Ok(Canon::Simple),
        "relaxed" => Ok(Canon::Relaxed),
        other => Err(format!("unsupported canonicalization {other}")),
    };
    Ok((one(h)?, one(b)?))
}

/// Canonicalize one header field (RFC 6376 section 3.4.1/3.4.2).
/// `trailing_crlf` is false only for the signature header
/// itself, which is hashed without a final CRLF.
pub(crate) fn canon_header(name: &str, value: &str, canon: Canon, trailing_crlf: bool) -> Vec<u8> {
    let mut out = Vec::new();
    match canon {
        Canon::Simple => {
            out.extend_from_slice(name.as_bytes());
            out.push(b':');
            out.extend_from_slice(value.as_bytes());
        }
        Canon::Relaxed => {
            out.extend_from_slice(name.trim().to_ascii_lowercase().as_bytes());
            out.push(b':');
            // Unfold, compress WSP runs to one space, trim.
            let unfolded = value.replace("\r\n", "").replace('\n', "");
            let mut last_space = true; // trims leading WSP
            for c in unfolded.chars() {
                if c == ' ' || c == '\t' {
                    if !last_space {
                        out.push(b' ');
                        last_space = true;
                    }
                } else {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    last_space = false;
                }
            }
            if out.last() == Some(&b' ') {
                out.pop();
            }
        }
    }
    if trailing_crlf {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Canonicalize the body (RFC 6376 section 3.4.3/3.4.4).
pub(crate) fn canon_body(body: &[u8], canon: Canon) -> Vec<u8> {
    let text = String::from_utf8_lossy(body);
    let mut lines: Vec<String> = text
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();
    // A final newline produces a trailing empty split piece;
    // trailing empty lines are ignored by both algorithms.
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return match canon {
            // Simple: empty body canonicalizes to one CRLF.
            Canon::Simple => b"\r\n".to_vec(),
            // Relaxed: empty body canonicalizes to nothing.
            Canon::Relaxed => Vec::new(),
        };
    }
    let mut out = Vec::new();
    for line in &lines {
        match canon {
            Canon::Simple => out.extend_from_slice(line.as_bytes()),
            Canon::Relaxed => {
                let mut last_space = false;
                let mut rendered = Vec::new();
                for c in line.chars() {
                    if c == ' ' || c == '\t' {
                        if !last_space {
                            rendered.push(b' ');
                            last_space = true;
                        }
                    } else {
                        let mut buf = [0u8; 4];
                        rendered.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        last_space = false;
                    }
                }
                while rendered.last() == Some(&b' ') {
                    rendered.pop();
                }
                out.extend_from_slice(&rendered);
            }
        }
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Split a DKIM-style tag list, preserving values verbatim
/// (whitespace removed, as base64/tag values allow folding).
pub(crate) fn parse_tags(value: &str) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();
    for part in value.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((name, val)) = part.split_once('=') {
            let name = name.trim().to_ascii_lowercase();
            let val: String = val.chars().filter(|c| !c.is_whitespace()).collect();
            if !name.is_empty() {
                tags.entry(name).or_insert(val);
            }
        }
    }
    tags
}

/// The signature header value with its `b=` tag emptied, as
/// hashed (RFC 6376 section 3.7). Textual, so every other
/// byte (folding included) is preserved.
pub(crate) fn empty_b_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Tag boundary: start or after ';', skipping WSP.
        let mut j = i;
        while j < bytes.len()
            && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'\r' || bytes[j] == b'\n')
        {
            j += 1;
        }
        if j + 1 < bytes.len() && (bytes[j] == b'b' || bytes[j] == b'B') && bytes[j + 1] == b'=' {
            let value_start = j + 2;
            let value_end = value[value_start..]
                .find(';')
                .map(|p| value_start + p)
                .unwrap_or(value.len());
            let mut out = String::with_capacity(value.len());
            out.push_str(&value[..value_start]);
            out.push_str(&value[value_end..]);
            return out;
        }
        match value[i..].find(';') {
            Some(p) => i += p + 1,
            None => break,
        }
    }
    value.to_string()
}

struct DkimKey {
    algorithm: String,
    public_key: Vec<u8>,
    testing: bool,
    revoked: bool,
}

fn parse_dkim_txt(txt: &str) -> Result<DkimKey, String> {
    let tags = parse_tags(txt);
    if let Some(v) = tags.get("v") {
        if !v.eq_ignore_ascii_case("DKIM1") {
            return Err(format!("unsupported DKIM key version {v}"));
        }
    }
    let algorithm = tags
        .get("k")
        .cloned()
        .unwrap_or_else(|| "rsa".into())
        .to_ascii_lowercase();
    let p = tags.get("p").cloned().unwrap_or_default();
    let revoked = p.is_empty();
    let public_key = if revoked {
        Vec::new()
    } else {
        base64_decode(&p).ok_or("DKIM public key is not valid base64")?
    };
    let testing = tags
        .get("t")
        .map(|t| t.split(':').any(|f| f.eq_ignore_ascii_case("y")))
        .unwrap_or(false);
    Ok(DkimKey {
        algorithm,
        public_key,
        testing,
        revoked,
    })
}

/// Verify one signature over `data` with a DKIM TXT record.
/// Returns Err(detail) for every non-pass, naming the reason.
pub fn verify_dkim_signature(
    algorithm: &str,
    txt: &str,
    data: &[u8],
    signature_b64: &str,
) -> Result<(), String> {
    let key = parse_dkim_txt(txt)?;
    if key.revoked {
        return Err("DKIM key is revoked (empty p=)".into());
    }
    if key.testing {
        return Err("DKIM key is in testing mode (t=y); not a pass".into());
    }
    let signature = base64_decode(signature_b64).ok_or("signature is not valid base64")?;
    match algorithm.to_ascii_lowercase().as_str() {
        "rsa-sha256" => {
            if key.algorithm != "rsa" {
                return Err(format!(
                    "algorithm rsa-sha256 but key type is {}",
                    key.algorithm
                ));
            }
            // p= is normally SubjectPublicKeyInfo DER; some
            // providers publish the raw PKCS#1 RSAPublicKey.
            let rsa = parse_spki(&key.public_key)
                .and_then(|spki| spki.rsa_key())
                .or_else(|| parse_pkcs1_rsa(&key.public_key))
                .ok_or("DKIM RSA public key did not parse")?;
            if rsa.verify_pkcs1_v15(HashAlg::Sha256, data, &signature) {
                Ok(())
            } else {
                Err("RSA signature does not verify".into())
            }
        }
        "ed25519-sha256" => {
            if key.algorithm != "ed25519" {
                return Err(format!(
                    "algorithm ed25519-sha256 but key type is {}",
                    key.algorithm
                ));
            }
            if key.public_key.len() != 32 {
                return Err("Ed25519 public key is not 32 bytes".into());
            }
            // RFC 8463: pure Ed25519 over the SHA-256 digest
            // of the canonicalized header data.
            let digest = sha256(data);
            if verify_ed25519(&key.public_key, &digest, &signature) {
                Ok(())
            } else {
                Err("Ed25519 signature does not verify".into())
            }
        }
        "rsa-sha1" => Err("rsa-sha1 refused (weak hash)".into()),
        other => Err(format!("unsupported signature algorithm {other}")),
    }
}

/// Minimal DER reader for a raw PKCS#1 RSAPublicKey
/// (SEQUENCE of modulus/exponent INTEGERs).
fn parse_pkcs1_rsa(der: &[u8]) -> Option<foundation::verify::RsaPublicKey> {
    fn read<'a>(input: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
        let tag = *input.get(*pos)?;
        let first_len = *input.get(*pos + 1)? as usize;
        let (len, header) = if first_len & 0x80 == 0 {
            (first_len, 2)
        } else {
            let n = first_len & 0x7f;
            if n == 0 || n > 4 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | *input.get(*pos + 2 + i)? as usize;
            }
            (len, 2 + n)
        };
        let start = *pos + header;
        let end = start.checked_add(len)?;
        let content = input.get(start..end)?;
        *pos = end;
        Some((tag, content))
    }
    let mut pos = 0;
    let (tag, seq) = read(der, &mut pos)?;
    if tag != 0x30 || pos != der.len() {
        return None;
    }
    let mut inner = 0;
    let (n_tag, n) = read(seq, &mut inner)?;
    let (e_tag, e) = read(seq, &mut inner)?;
    if n_tag != 0x02 || e_tag != 0x02 || inner != seq.len() {
        return None;
    }
    Some(foundation::verify::RsaPublicKey::new(n, e))
}

fn find_header<'a>(headers: &'a [RawHeader], name: &str, instance: u32) -> Option<&'a RawHeader> {
    headers.iter().find(|h| {
        h.name.eq_ignore_ascii_case(name)
            && parse_tags(&h.value)
                .get("i")
                .and_then(|v| v.parse::<u32>().ok())
                == Some(instance)
    })
}

pub(crate) fn key_name(selector: &str, domain: &str) -> String {
    format!(
        "{selector}._domainkey.{}",
        domain.trim_end_matches('.').to_ascii_lowercase()
    )
}

/// DKIM key DNS names (`selector._domainkey.domain`) the
/// chain's AMS/AS headers reference, deduplicated. Used by
/// callers that fetch TXT records themselves; this module
/// never does DNS.
pub fn arc_key_names(raw_message: &[u8]) -> Vec<String> {
    let Ok((headers, _)) = split_message(raw_message) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for header in &headers {
        if header.name.eq_ignore_ascii_case("arc-message-signature")
            || header.name.eq_ignore_ascii_case("arc-seal")
        {
            let tags = parse_tags(&header.value);
            if let (Some(d), Some(sel)) = (tags.get("d"), tags.get("s")) {
                let name = key_name(sel, d);
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    names
}

/// Verify an ARC chain cryptographically. `txt_records` maps
/// `selector._domainkey.domain` (lowercase) to the DKIM TXT
/// record text. Missing keys make the verdict
/// `Unverifiable`, never `Pass`.
pub fn verify_arc_chain(
    raw_message: &[u8],
    txt_records: &BTreeMap<String, String>,
) -> ArcCryptoReport {
    let mut warnings = Vec::new();
    let mut instances = Vec::new();
    let fail =
        |warnings: Vec<String>, instances: Vec<ArcInstanceResult>, why: String| ArcCryptoReport {
            verdict: ArcCryptoVerdict::Fail,
            summary: format!("ARC verification failed: {why}"),
            instances,
            warnings,
        };
    let (headers, body) = match split_message(raw_message) {
        Ok(v) => v,
        Err(e) => return fail(warnings, instances, e),
    };
    let arc_lines: Vec<(&str, &str)> = headers
        .iter()
        .filter(|h| {
            h.name.eq_ignore_ascii_case("arc-authentication-results")
                || h.name.eq_ignore_ascii_case("arc-message-signature")
                || h.name.eq_ignore_ascii_case("arc-seal")
        })
        .map(|h| (h.name.as_str(), h.value.as_str()))
        .collect();
    if arc_lines.is_empty() {
        return ArcCryptoReport {
            verdict: ArcCryptoVerdict::Unverifiable,
            instances,
            warnings,
            summary: "no ARC headers; nothing to verify".into(),
        };
    }
    let chain = match parse_arc_headers(arc_lines.iter().copied()) {
        Ok(c) => c,
        Err(e) => return fail(warnings, instances, e.to_string()),
    };
    let structural = validate_arc_chain(&chain);
    if structural.verdict != ArcVerdict::StructurallyValid {
        let why = structural
            .fatal_issues()
            .next()
            .map(|i| i.message.clone())
            .unwrap_or_else(|| "chain is structurally invalid".into());
        return fail(warnings, instances, why);
    }
    let highest = chain.highest_instance().unwrap_or(0);
    let mut any_fail = false;
    let mut any_unverifiable = false;

    // Highest AMS: body hash + header signature.
    if let Some(ams_header) = find_header(&headers, "arc-message-signature", highest) {
        let tags = parse_tags(&ams_header.value);
        let domain = tags.get("d").cloned().unwrap_or_default();
        let selector = tags.get("s").cloned().unwrap_or_default();
        let algorithm = tags.get("a").cloned().unwrap_or_default();
        let mut result = ArcInstanceResult {
            instance: highest,
            domain: domain.clone(),
            selector: selector.clone(),
            algorithm: algorithm.clone(),
            checked: "ams".into(),
            ok: false,
            detail: String::new(),
        };
        match verify_ams(&headers, &body, ams_header, &tags, txt_records) {
            Ok(()) => {
                result.ok = true;
                result.detail = "body hash and signature verify".into();
            }
            Err((detail, unverifiable)) => {
                result.detail = detail;
                if unverifiable {
                    any_unverifiable = true;
                } else {
                    any_fail = true;
                }
            }
        }
        instances.push(result);
    }

    // Every AS: seals the AAR/AMS/AS sets up to its instance.
    for instance in 1..=highest {
        let Some(seal_header) = find_header(&headers, "arc-seal", instance) else {
            continue;
        };
        let tags = parse_tags(&seal_header.value);
        let domain = tags.get("d").cloned().unwrap_or_default();
        let selector = tags.get("s").cloned().unwrap_or_default();
        let algorithm = tags.get("a").cloned().unwrap_or_default();
        let mut result = ArcInstanceResult {
            instance,
            domain: domain.clone(),
            selector: selector.clone(),
            algorithm: algorithm.clone(),
            checked: "seal".into(),
            ok: false,
            detail: String::new(),
        };
        // Signed data (RFC 8617 section 5.1.2), relaxed
        // canonicalization: for each set up to this one,
        // AAR, AMS, and (for earlier sets) AS; finally this
        // AS with b= emptied and no trailing CRLF.
        let mut data = Vec::new();
        let mut missing = None;
        for j in 1..=instance {
            for name in ["arc-authentication-results", "arc-message-signature"] {
                match find_header(&headers, name, j) {
                    Some(h) => data.extend(canon_header(&h.name, &h.value, Canon::Relaxed, true)),
                    None => missing = Some(format!("missing {name} i={j}")),
                }
            }
            if j < instance {
                match find_header(&headers, "arc-seal", j) {
                    Some(h) => data.extend(canon_header(&h.name, &h.value, Canon::Relaxed, true)),
                    None => missing = Some(format!("missing arc-seal i={j}")),
                }
            }
        }
        data.extend(canon_header(
            &seal_header.name,
            &empty_b_value(&seal_header.value),
            Canon::Relaxed,
            false,
        ));
        if let Some(why) = missing {
            result.detail = why;
            any_fail = true;
            instances.push(result);
            continue;
        }
        let name = key_name(&selector, &domain);
        match txt_records.get(&name) {
            None => {
                result.detail = format!("no DKIM key supplied for {name}");
                any_unverifiable = true;
            }
            Some(txt) => {
                let sig = tags.get("b").cloned().unwrap_or_default();
                match verify_dkim_signature(&algorithm, txt, &data, &sig) {
                    Ok(()) => {
                        result.ok = true;
                        result.detail = "seal signature verifies".into();
                    }
                    Err(detail) => {
                        result.detail = detail;
                        any_fail = true;
                    }
                }
            }
        }
        instances.push(result);
    }

    if txt_records.len() > MAX_ARC_TXT_RECORDS {
        warnings.push("extra TXT records ignored".into());
    }
    let verdict = if any_fail {
        ArcCryptoVerdict::Fail
    } else if any_unverifiable {
        ArcCryptoVerdict::Unverifiable
    } else {
        ArcCryptoVerdict::Pass
    };
    let summary = match verdict {
        ArcCryptoVerdict::Pass => format!(
            "ARC chain verified: {} set(s), highest AMS and every seal check out against the supplied/DNS keys (unauthenticated DNS, no DNSSEC)",
            highest
        ),
        ArcCryptoVerdict::Fail => {
            "ARC verification failed; see per-instance details".into()
        }
        ArcCryptoVerdict::Unverifiable => {
            "ARC chain could not be fully verified (missing key or algorithm); not a pass"
                .into()
        }
    };
    ArcCryptoReport {
        verdict,
        instances,
        warnings,
        summary,
    }
}

/// Err((detail, unverifiable)) distinguishes a hard failure
/// from a missing key/algorithm.
fn verify_ams(
    headers: &[RawHeader],
    body: &[u8],
    ams_header: &RawHeader,
    tags: &BTreeMap<String, String>,
    txt_records: &BTreeMap<String, String>,
) -> Result<(), (String, bool)> {
    let algorithm = tags.get("a").cloned().unwrap_or_default();
    let domain = tags.get("d").cloned().unwrap_or_default();
    let selector = tags.get("s").cloned().unwrap_or_default();
    let (header_canon, body_canon) =
        parse_canon(tags.get("c").map(|s| s.as_str())).map_err(|e| (e, true))?;
    // Body hash first: cheap and decisive.
    let bh = tags
        .get("bh")
        .ok_or(("AMS has no bh= body hash".to_string(), false))?;
    let mut canonical_body = canon_body(body, body_canon);
    if let Some(l) = tags.get("l").and_then(|v| v.parse::<usize>().ok()) {
        canonical_body.truncate(l);
    }
    let computed = base64_encode(&sha256(&canonical_body));
    if computed != *bh {
        return Err((
            "body hash mismatch (message body changed after sealing)".into(),
            false,
        ));
    }
    let signed: Vec<String> = tags
        .get("h")
        .cloned()
        .unwrap_or_default()
        .split(':')
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if !signed.iter().any(|h| h == "from") {
        return Err(("AMS h= does not sign From".into(), false));
    }
    // Select signed headers bottom-up per name (RFC 6376
    // section 5.4.2); oversigned names hash as empty fields.
    let mut used = vec![false; headers.len()];
    let mut data = Vec::new();
    for name in &signed {
        let found = headers
            .iter()
            .enumerate()
            .rev()
            .find(|(i, h)| !used[*i] && h.name.eq_ignore_ascii_case(name));
        match found {
            Some((i, h)) => {
                used[i] = true;
                data.extend(canon_header(&h.name, &h.value, header_canon, true));
            }
            None => {
                data.extend(canon_header(name, "", header_canon, true));
            }
        }
    }
    data.extend(canon_header(
        &ams_header.name,
        &empty_b_value(&ams_header.value),
        header_canon,
        false,
    ));
    let name = key_name(&selector, &domain);
    let txt = txt_records
        .get(&name)
        .ok_or((format!("no DKIM key supplied for {name}"), true))?;
    let sig = tags.get("b").cloned().unwrap_or_default();
    verify_dkim_signature(&algorithm, txt, &data, &sig).map_err(|e| (e, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use foundation::verify::{ed25519_public_key, sign_ed25519};

    const SEED: [u8; 32] = [7u8; 32];

    fn txt_record() -> BTreeMap<String, String> {
        let pubkey = ed25519_public_key(&SEED);
        let mut map = BTreeMap::new();
        map.insert(
            "arc._domainkey.example.com".into(),
            format!("v=DKIM1; k=ed25519; p={}", base64_encode(&pubkey)),
        );
        map
    }

    /// Build a one-set ARC chain signed with the test key,
    /// following the same canonicalization the verifier
    /// checks (relaxed/relaxed AMS, relaxed AS).
    fn signed_message(body: &str) -> String {
        let bh = base64_encode(&sha256(&canon_body(body.as_bytes(), Canon::Relaxed)));
        let ams_value = format!(
            " i=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=arc; h=from:subject; bh={bh}; b="
        );
        let mut ams_data = Vec::new();
        ams_data.extend(canon_header(
            "From",
            " Alice <alice@example.com>",
            Canon::Relaxed,
            true,
        ));
        ams_data.extend(canon_header(
            "Subject",
            " Hello  world",
            Canon::Relaxed,
            true,
        ));
        ams_data.extend(canon_header(
            "ARC-Message-Signature",
            &ams_value,
            Canon::Relaxed,
            false,
        ));
        let ams_sig = base64_encode(&sign_ed25519(&SEED, &sha256(&ams_data)));
        let ams_line = format!("ARC-Message-Signature:{ams_value}{ams_sig}");
        let aar_line =
            "ARC-Authentication-Results: i=1; mx.example.com; dmarc=pass header.from=example.com";
        let seal_value = " i=1; a=ed25519-sha256; d=example.com; s=arc; cv=none; b=".to_string();
        let mut seal_data = Vec::new();
        for line in [aar_line, ams_line.as_str()] {
            let (name, value) = line.split_once(':').unwrap();
            seal_data.extend(canon_header(name, value, Canon::Relaxed, true));
        }
        seal_data.extend(canon_header("ARC-Seal", &seal_value, Canon::Relaxed, false));
        let seal_sig = base64_encode(&sign_ed25519(&SEED, &sha256(&seal_data)));
        format!(
            "{aar_line}\r\n{ams_line}\r\nARC-Seal:{seal_value}{seal_sig}\r\nFrom: Alice <alice@example.com>\r\nSubject: Hello  world\r\n\r\n{body}"
        )
    }

    #[test]
    fn ed25519_chain_verifies_and_tampering_fails() {
        let message = signed_message("Hello body\r\nSecond line\r\n");
        let report = verify_arc_chain(message.as_bytes(), &txt_record());
        assert_eq!(report.verdict, ArcCryptoVerdict::Pass, "{report:?}");
        assert_eq!(report.instances.len(), 2);
        assert!(report.instances.iter().all(|i| i.ok));

        // Body tamper: bh mismatch.
        let tampered = message.replace("Hello body", "Forged body");
        let report = verify_arc_chain(tampered.as_bytes(), &txt_record());
        assert_eq!(report.verdict, ArcCryptoVerdict::Fail);
        assert!(report.instances[0].detail.contains("body hash"));

        // Subject tamper: AMS signature fails.
        let tampered = message.replace("Hello  world", "Forged subject");
        let report = verify_arc_chain(tampered.as_bytes(), &txt_record());
        assert_eq!(report.verdict, ArcCryptoVerdict::Fail);

        // Missing key: unverifiable, never pass.
        let report = verify_arc_chain(message.as_bytes(), &BTreeMap::new());
        assert_eq!(report.verdict, ArcCryptoVerdict::Unverifiable);

        // No ARC at all.
        let report = verify_arc_chain(b"From: a@example.com\r\n\r\nhi\r\n", &txt_record());
        assert_eq!(report.verdict, ArcCryptoVerdict::Unverifiable);
    }

    #[test]
    fn rsa_signature_verifies_against_openssl_fixture() {
        // Generated with OpenSSL 3.0.13 (2048-bit RSA,
        // dgst -sha256 -sign) over the exact bytes below;
        // the private key was discarded after generation.
        let txt = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA11D+ICn1Q87rowkVpY2ksMvrvwEhDVE0HXcjyOCIJ2L3Zd4QaYcR+F9h0QJ+UHhuzvcatU6BjL7+A2ABVsQQ3so7Pk5tLNoawW9fUtHGfDy0EBTaYUNejmN53SDTnW/3aZILJwrp5XUCsV1Y4rfdMx6RRDRCCOlx2OzJApoDEl/rIls/tvwwZumXhgTNPDZVKbblAyACo1T55Afg+iuyncw/ZUhd9XfEODwRjYrVCLv1vrB6bvn0HNl4I6zws8HE58kEAXP6YQhx+NURHwdKoMpnCfogWEZ0UxWDztdl4Bnb5FYE1bwY0ckGdZ75ffutNW/Q/KnRoWtYpjAw4ayJNwIDAQAB";
        let sig = "oRY1Rh3trdMx3sPyaX3N7TiAfoVbROXiDmuktaqheBogcA2s/LPNPv1nqvUjbmPP670wmzSEME99kOKahW/WXv9uuBD+6cbj8w8Ysc1DTXgAwY+4BLUw8Dn9Pkva5Pf9X5MMelcfhRokeANoaUI8wtj6li6ymaKb8fk19+X4eq22tbsD4878GUf7+SyZB75VmFTVRhkgBMQbHJQ5AfyPoL40zqXPbstqGdHUxDMQb8PChuNNCG4rdfQf880ndgT3VSGZ6ZeJ5PxMFYr2E1RkTR/Nu9bSArt3NXMVzHdAOaaw2g5hw+t8rI6su3wqrj7CHyDx0myIfp5y6GvIUotvyw==";
        let data = b"from:alice@example.com\r\nsubject:Arc fixture\r\narc-message-signature:i=1; a=rsa-sha256; d=example.com; s=arc; bh=abc; b=";
        assert!(verify_dkim_signature("rsa-sha256", txt, data, sig).is_ok());
        assert!(verify_dkim_signature("rsa-sha256", txt, b"tampered", sig).is_err());
        // Weak/revoked/testing refusals are named.
        assert!(verify_dkim_signature("rsa-sha1", txt, data, sig)
            .unwrap_err()
            .contains("weak"));
        assert!(
            verify_dkim_signature("rsa-sha256", "v=DKIM1; k=rsa; p=", data, sig)
                .unwrap_err()
                .contains("revoked")
        );
        let testing = format!("{txt}; t=y");
        assert!(verify_dkim_signature("rsa-sha256", &testing, data, sig)
            .unwrap_err()
            .contains("testing"));
    }

    #[test]
    fn canonicalization_edge_cases() {
        // Empty body hashes (RFC 6376 known values).
        assert_eq!(
            base64_encode(&sha256(&canon_body(b"", Canon::Relaxed))),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
        assert_eq!(
            base64_encode(&sha256(&canon_body(b"", Canon::Simple))),
            "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY="
        );
        // Trailing empty lines ignored; WSP compressed relaxed.
        assert_eq!(
            canon_body(b"a  b \r\n\r\n\r\n", Canon::Relaxed),
            b"a b\r\n".to_vec()
        );
        assert_eq!(
            canon_header("Subject", "  Hello \t world ", Canon::Relaxed, true),
            b"subject:Hello world\r\n".to_vec()
        );
        // b= emptying does not touch bh=.
        assert_eq!(empty_b_value(" i=1; bh=abc; b=xyz;"), " i=1; bh=abc; b=;");
        assert_eq!(empty_b_value(" i=1; b=xyz"), " i=1; b=");
    }
}
