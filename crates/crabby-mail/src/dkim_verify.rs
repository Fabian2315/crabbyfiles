//! DKIM cryptographic verification (Leap-28, RFC 6376 +
//! RFC 8463 Ed25519), the companion to Leap-27 ARC
//! verification: every `DKIM-Signature` header on the raw
//! message is checked — body hash, header signature over the
//! `h=` list (bottom-up selection, oversigned names hashed as
//! empty fields), signing-domain / identity (`i=`) rules,
//! signature timestamp (`t=`) and expiry (`x=`), query method
//! (`q=dns/txt` only), and relaxed alignment with the `From:`
//! domain so callers can tell "signed by someone" apart from
//! "signed by the sender's domain" (the DMARC question).
//!
//! Honest scope, same as ARC: the caller supplies the raw
//! message as received (stored mail keeps no raw bytes, so
//! the reading-pane banner stays the receiving server's
//! `Authentication-Results` verdict and is never upgraded
//! after the fact) plus the signers' DKIM TXT records, or
//! asks the DNS TXT client in [`crate::srv`] to fetch them.
//! DNS is unauthenticated (no DNSSEC). A `pass` means the
//! signature verifies against the key DNS returned; it does
//! not make the sender trustworthy. rsa-sha1 is refused by
//! name, revoked/testing keys never pass, a missing key is
//! `Unverifiable`, and `l=` body-length limits are honoured
//! but flagged (unsigned trailing body is a real weakness).

use std::collections::BTreeMap;

use foundation::crypto::sha256;

use crate::arc_verify::{
    canon_body, canon_header, empty_b_value, key_name, parse_canon, parse_tags, split_message,
    verify_dkim_signature, Canon, MAX_ARC_VERIFY_MESSAGE_BYTES,
};
use crate::authentication::domains_aligned;
use crate::base64_encode;

pub const MAX_DKIM_SIGNATURES_CHECKED: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkimVerdict {
    /// At least one signature verifies and aligns with From.
    PassAligned,
    /// A signature verifies but none aligns with From.
    PassUnaligned,
    /// Signatures present, all failed.
    Fail,
    /// No signature, or every signature lacked a usable key /
    /// algorithm. Never treated as pass.
    Unverifiable,
}

impl DkimVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            DkimVerdict::PassAligned => "pass-aligned",
            DkimVerdict::PassUnaligned => "pass-unaligned",
            DkimVerdict::Fail => "fail",
            DkimVerdict::Unverifiable => "unverifiable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimSignatureResult {
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    pub identity: String,
    pub aligned_with_from: bool,
    pub ok: bool,
    pub unverifiable: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimReport {
    pub verdict: DkimVerdict,
    pub from_domain: String,
    pub signatures: Vec<DkimSignatureResult>,
    pub warnings: Vec<String>,
    pub summary: String,
}

fn from_domain(headers: &[crate::arc_verify::RawHeader]) -> String {
    for header in headers {
        if header.name.eq_ignore_ascii_case("from") {
            let value = header.value.replace("\r\n", " ");
            let addr = match (value.rfind('<'), value.rfind('>')) {
                (Some(a), Some(b)) if b > a => &value[a + 1..b],
                _ => value.trim(),
            };
            if let Some((_, domain)) = addr.trim().rsplit_once('@') {
                return domain
                    .trim()
                    .trim_end_matches(['>', '.', ';', ','])
                    .to_ascii_lowercase();
            }
        }
    }
    String::new()
}

/// DKIM key DNS names the message's signatures reference.
pub fn dkim_key_names(raw_message: &[u8]) -> Vec<String> {
    let Ok((headers, _)) = split_message(raw_message) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for header in &headers {
        if header.name.eq_ignore_ascii_case("dkim-signature") {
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

/// Verify every DKIM signature on the raw message.
/// `txt_records` maps `selector._domainkey.domain` to the
/// DKIM TXT record. `now_unix` judges `t=`/`x=`; pass 0 to
/// skip time checks (labelled in the report).
pub fn verify_dkim(
    raw_message: &[u8],
    txt_records: &BTreeMap<String, String>,
    now_unix: i64,
) -> DkimReport {
    let mut warnings = Vec::new();
    let (headers, body) = match split_message(raw_message) {
        Ok(v) => v,
        Err(e) => {
            return DkimReport {
                verdict: DkimVerdict::Fail,
                from_domain: String::new(),
                signatures: Vec::new(),
                warnings,
                summary: format!("DKIM verification failed: {e}"),
            };
        }
    };
    let from = from_domain(&headers);
    let sig_headers: Vec<usize> = headers
        .iter()
        .enumerate()
        .filter(|(_, h)| h.name.eq_ignore_ascii_case("dkim-signature"))
        .map(|(i, _)| i)
        .collect();
    if sig_headers.is_empty() {
        return DkimReport {
            verdict: DkimVerdict::Unverifiable,
            from_domain: from,
            signatures: Vec::new(),
            warnings,
            summary: "no DKIM-Signature header; nothing to verify".into(),
        };
    }
    if sig_headers.len() > MAX_DKIM_SIGNATURES_CHECKED {
        warnings.push(format!(
            "more than {MAX_DKIM_SIGNATURES_CHECKED} DKIM signatures; extras ignored"
        ));
    }
    let mut results = Vec::new();
    for &index in sig_headers.iter().take(MAX_DKIM_SIGNATURES_CHECKED) {
        let header = &headers[index];
        let tags = parse_tags(&header.value);
        let domain = tags
            .get("d")
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let selector = tags.get("s").cloned().unwrap_or_default();
        let algorithm = tags.get("a").cloned().unwrap_or_default();
        let identity = tags
            .get("i")
            .cloned()
            .unwrap_or_else(|| format!("@{domain}"));
        let aligned = !from.is_empty() && domains_aligned(&domain, &from);
        let mut result = DkimSignatureResult {
            domain: domain.clone(),
            selector: selector.clone(),
            algorithm: algorithm.clone(),
            identity: identity.clone(),
            aligned_with_from: aligned,
            ok: false,
            unverifiable: false,
            detail: String::new(),
        };
        match check_one(&headers, &body, index, &tags, txt_records, now_unix) {
            Ok(notes) => {
                result.ok = true;
                result.detail = if notes.is_empty() {
                    "body hash and signature verify".into()
                } else {
                    format!("body hash and signature verify; {}", notes.join("; "))
                };
            }
            Err((detail, unverifiable)) => {
                result.detail = detail;
                result.unverifiable = unverifiable;
            }
        }
        results.push(result);
    }
    let any_aligned_pass = results.iter().any(|r| r.ok && r.aligned_with_from);
    let any_pass = results.iter().any(|r| r.ok);
    let any_fail = results.iter().any(|r| !r.ok && !r.unverifiable);
    let verdict = if any_aligned_pass {
        DkimVerdict::PassAligned
    } else if any_pass {
        DkimVerdict::PassUnaligned
    } else if any_fail {
        DkimVerdict::Fail
    } else {
        DkimVerdict::Unverifiable
    };
    let summary = match verdict {
        DkimVerdict::PassAligned => format!(
            "DKIM verified and aligned with From domain {from} (unauthenticated DNS, no DNSSEC; pass is not trust)"
        ),
        DkimVerdict::PassUnaligned => format!(
            "DKIM signature verifies but does not align with From domain {from}; not a DMARC pass"
        ),
        DkimVerdict::Fail => "DKIM verification failed; see per-signature details".into(),
        DkimVerdict::Unverifiable => {
            "DKIM could not be verified (missing key or algorithm); not a pass".into()
        }
    };
    DkimReport {
        verdict,
        from_domain: from,
        signatures: results,
        warnings,
        summary,
    }
}

/// Err((detail, unverifiable)): hard failure vs missing
/// key/algorithm. Ok carries advisory notes (l=, time skip).
fn check_one(
    headers: &[crate::arc_verify::RawHeader],
    body: &[u8],
    sig_index: usize,
    tags: &BTreeMap<String, String>,
    txt_records: &BTreeMap<String, String>,
    now_unix: i64,
) -> Result<Vec<String>, (String, bool)> {
    let fail = |detail: String| Err((detail, false));
    let mut notes = Vec::new();
    if raw_len_exceeds(body) {
        return fail("message exceeds the verification size cap".into());
    }
    match tags.get("v").map(|v| v.as_str()) {
        Some("1") => {}
        Some(other) => return fail(format!("unsupported DKIM version v={other}")),
        None => return fail("DKIM-Signature has no v= tag".into()),
    }
    let domain = tags
        .get("d")
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let selector = tags.get("s").cloned().unwrap_or_default();
    let algorithm = tags.get("a").cloned().unwrap_or_default();
    if domain.is_empty() || selector.is_empty() || algorithm.is_empty() {
        return fail("DKIM-Signature missing d=/s=/a=".into());
    }
    if let Some(q) = tags.get("q") {
        if !q.eq_ignore_ascii_case("dns/txt") {
            return Err((format!("unsupported DKIM query method q={q}"), true));
        }
    }
    // Identity must be in the signing domain or a subdomain.
    if let Some(identity) = tags.get("i") {
        let id_domain = identity
            .rsplit('@')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if id_domain != domain && !id_domain.ends_with(&format!(".{domain}")) {
            return fail(format!(
                "identity i={identity} is outside signing domain {domain}"
            ));
        }
    }
    if now_unix > 0 {
        if let Some(t) = tags.get("t").and_then(|v| v.parse::<i64>().ok()) {
            if t > now_unix + 3600 {
                return fail("signature timestamp t= is in the future".into());
            }
        }
        if let Some(x) = tags.get("x").and_then(|v| v.parse::<i64>().ok()) {
            if x < now_unix {
                return fail("signature expired (x= in the past)".into());
            }
            if let Some(t) = tags.get("t").and_then(|v| v.parse::<i64>().ok()) {
                if x < t {
                    return fail("signature expiry x= precedes timestamp t=".into());
                }
            }
        }
    } else if tags.contains_key("t") || tags.contains_key("x") {
        notes.push("t=/x= not judged (no clock supplied)".into());
    }
    let (header_canon, body_canon): (Canon, Canon) =
        parse_canon(tags.get("c").map(|s| s.as_str())).map_err(|e| (e, true))?;
    let bh = tags
        .get("bh")
        .ok_or(("DKIM-Signature has no bh= body hash".to_string(), false))?;
    let mut canonical_body = canon_body(body, body_canon);
    if let Some(l) = tags.get("l").and_then(|v| v.parse::<usize>().ok()) {
        if l < canonical_body.len() {
            notes.push(format!(
                "l={l} leaves {} body byte(s) unsigned",
                canonical_body.len() - l
            ));
        }
        canonical_body.truncate(l);
    }
    if base64_encode(&sha256(&canonical_body)) != *bh {
        return fail("body hash mismatch (body changed after signing)".into());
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
        return fail("h= does not sign From (RFC 6376 requires it)".into());
    }
    let mut used = vec![false; headers.len()];
    used[sig_index] = true;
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
            None => data.extend(canon_header(name, "", header_canon, true)),
        }
    }
    let sig_header = &headers[sig_index];
    data.extend(canon_header(
        &sig_header.name,
        &empty_b_value(&sig_header.value),
        header_canon,
        false,
    ));
    let name = key_name(&selector, &domain);
    let txt = txt_records
        .get(&name)
        .ok_or((format!("no DKIM key supplied for {name}"), true))?;
    let sig = tags.get("b").cloned().unwrap_or_default();
    if sig.is_empty() {
        return fail("DKIM-Signature has empty b=".into());
    }
    verify_dkim_signature(&algorithm, txt, &data, &sig).map_err(|e| {
        // Unsupported algorithm / key type is unverifiable,
        // not proof of forgery; everything else is a failure.
        let unverifiable = e.starts_with("unsupported");
        (e, unverifiable)
    })?;
    Ok(notes)
}

fn raw_len_exceeds(body: &[u8]) -> bool {
    body.len() > MAX_ARC_VERIFY_MESSAGE_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arc_verify::{canon_body, canon_header, Canon};
    use foundation::verify::{ed25519_public_key, sign_ed25519};

    const SEED: [u8; 32] = [9u8; 32];

    fn txt() -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert(
            "sel._domainkey.example.com".into(),
            format!(
                "v=DKIM1; k=ed25519; p={}",
                base64_encode(&ed25519_public_key(&SEED))
            ),
        );
        map
    }

    fn signed(extra_tags: &str, domain: &str) -> String {
        let body = "Hello body\r\n";
        let bh = base64_encode(&sha256(&canon_body(body.as_bytes(), Canon::Relaxed)));
        let value = format!(
            " v=1; a=ed25519-sha256; c=relaxed/relaxed; d={domain}; s=sel;{extra_tags} h=from:subject; bh={bh}; b="
        );
        let mut data = Vec::new();
        data.extend(canon_header(
            "From",
            " Alice <alice@example.com>",
            Canon::Relaxed,
            true,
        ));
        data.extend(canon_header("Subject", " Hi", Canon::Relaxed, true));
        data.extend(canon_header(
            "DKIM-Signature",
            &value,
            Canon::Relaxed,
            false,
        ));
        let sig = base64_encode(&sign_ed25519(&SEED, &sha256(&data)));
        format!(
            "DKIM-Signature:{value}{sig}\r\nFrom: Alice <alice@example.com>\r\nSubject: Hi\r\n\r\n{body}"
        )
    }

    #[test]
    fn aligned_pass_unaligned_and_tamper() {
        let msg = signed("", "example.com");
        let report = verify_dkim(msg.as_bytes(), &txt(), 1_700_000_000);
        assert_eq!(report.verdict, DkimVerdict::PassAligned, "{report:?}");
        assert_eq!(dkim_key_names(msg.as_bytes()).len(), 1);

        // Same key, third-party signing domain: verifies but
        // does not align with From.
        let mut records = txt();
        records.insert(
            "sel._domainkey.lists.example.net".into(),
            records["sel._domainkey.example.com"].clone(),
        );
        let msg = signed("", "lists.example.net");
        let report = verify_dkim(msg.as_bytes(), &records, 1_700_000_000);
        assert_eq!(report.verdict, DkimVerdict::PassUnaligned, "{report:?}");

        // Tampered body fails; missing key is unverifiable;
        // no signature is unverifiable, never pass.
        let msg = signed("", "example.com").replace("Hello body", "Forged body");
        assert_eq!(
            verify_dkim(msg.as_bytes(), &txt(), 0).verdict,
            DkimVerdict::Fail
        );
        let msg = signed("", "example.com");
        assert_eq!(
            verify_dkim(msg.as_bytes(), &BTreeMap::new(), 0).verdict,
            DkimVerdict::Unverifiable
        );
        assert_eq!(
            verify_dkim(b"From: a@example.com\r\n\r\nhi\r\n", &txt(), 0).verdict,
            DkimVerdict::Unverifiable
        );
    }

    #[test]
    fn expiry_identity_and_query_rules() {
        let msg = signed(" t=1000; x=2000;", "example.com");
        let report = verify_dkim(msg.as_bytes(), &txt(), 1_700_000_000);
        assert_eq!(report.verdict, DkimVerdict::Fail);
        assert!(report.signatures[0].detail.contains("expired"));

        let msg = signed(" i=@evil.example;", "example.com");
        let report = verify_dkim(msg.as_bytes(), &txt(), 0);
        assert_eq!(report.verdict, DkimVerdict::Fail);
        assert!(report.signatures[0]
            .detail
            .contains("outside signing domain"));

        let msg = signed(" q=dns;", "example.com");
        let report = verify_dkim(msg.as_bytes(), &txt(), 0);
        assert_eq!(report.verdict, DkimVerdict::Unverifiable);
    }
}
