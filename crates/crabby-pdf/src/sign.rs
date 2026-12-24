//! Create and verify PDF digital signatures (ISO 32000 §12.8).
//!
//! Signing appends an incremental update (same mechanism as
//! [`crate::bake`], so the original revision stays a strict
//! prefix) containing:
//!
//! - a merged signature-field/widget annotation (`/FT /Sig`)
//!   with a visible appearance stream (signer name, date, reason),
//! - a signature dictionary (`/Filter /Adobe.PPKLite`,
//!   `/SubFilter /adbe.pkcs7.detached`) whose `/ByteRange`
//!   covers the whole file except the `/Contents` hex string,
//! - `/AcroForm` in the catalog (created or merged) with
//!   `/SigFlags 3` (signatures exist + append-only).
//!
//! The `/Contents` value is a detached CMS `SignedData`
//! (RFC 5652) with signed attributes (`contentType`,
//! `messageDigest` over the byte ranges, `signingTime`),
//! carrying a self-signed X.509 certificate for the signer's
//! Ed25519 key (RFC 8410/8419). All cryptography is the audited
//! pure-Rust code already in the workspace, reached through
//! `foundation`: Ed25519 sign/verify via `ed25519-dalek` and
//! SHA-512 via RustCrypto `sha2` (RFC 8419 mandates SHA-512
//! as the CMS digest algorithm for Ed25519). The DER encoding/decoding in
//! this module is our own mechanical ASN.1 plumbing — no new
//! dependencies, no own-code cryptography. (There is no audited
//! RSA/ECDSA signer in-tree: `p256` is ECDH-only and the RSA
//! code is a labelled reference, so Ed25519 is the only honest
//! choice today.)
//!
//! Honest limits, refused loudly rather than guessed:
//! - The certificate is **self-signed**: a valid signature here
//!   proves the document matches what the key holder signed; it
//!   does not prove who the key holder is. No chain building,
//!   timestamp authority, revocation (CRL/OCSP), or PAdES
//!   long-term validation. Key custody is the caller's problem:
//!   the caller supplies the 32-byte seed (e.g. from a vault);
//!   this module never generates or stores keys.
//! - Ed25519 CMS is standard (RFC 8419), but reader support
//!   lags: many PDF readers only accept RSA/ECDSA, and some
//!   toolkits cannot validate Ed25519 CMS at all (observed
//!   2026-12-16: OpenSSL 3.0.13 `cms` fails identically on its
//!   own Ed25519 output; poppler `pdfsig`/NSS parses the field,
//!   signer, time and ranges and reports the total document
//!   signed, but does not validate). They will show this
//!   signature as unknown/unsupported. That is a reader-support
//!   limit, not a fake signature: the bytes are a real CMS
//!   signature, independently verifiable with `openssl
//!   pkeyutl` over the signed attributes (re-verified
//!   2026-12-17; see `tests/fixtures/README.md`).
//! - Encrypted PDFs, an existing `/AcroForm` whose `/Fields`
//!   is an indirect reference, and duplicate field names are
//!   refused. Catalog/page/AcroForm dictionaries inside object
//!   streams are supported (they resolve through the scan
//!   layer; the update appends plain replacements).
//! - The appearance stream uses the standard Helvetica fonts,
//!   so non-ASCII signer names render with `?` substitutions
//!   there (the certificate CN and `/Name` keep the real name).
//! - Verification checks the cryptographic facts (byte-range
//!   digest, signed-attributes signature, certificate
//!   self-signature) for signatures in this profile, and
//!   parses that profile exactly (one certificate, one
//!   SignerInfo naming it, required signed attributes once
//!   each, signing time inside the certificate validity
//!   window, no non-zero bytes after the CMS value), so
//!   hostile or malformed input is reported unsupported
//!   rather than panicking or silently passing. It does
//!   not establish trust, and signatures using other algorithms
//!   are reported as unsupported rather than silently passed.

use std::fmt;

use crate::annotations::PageRect;
use crate::bake::{
    existing_annots, fmt_num, page_height, parse_objects, parse_ref, pdf_string, prev_xref,
    strip_annots, trailer_carry_forward, trailer_value,
};
use crate::scan::scan;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignError(pub String);
impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PDF signature: {}", self.0)
    }
}
impl std::error::Error for SignError {}
type Result<T> = std::result::Result<T, SignError>;
fn err<T>(m: impl Into<String>) -> Result<T> {
    Err(SignError(m.into()))
}

/// Bytes reserved for the CMS value inside `/Contents`
/// (hex-encoded, zero-padded after the DER). The CMS we produce
/// is well under 1 KiB; the headroom keeps the placeholder
/// stable if a certificate chain is ever embedded.
const CONTENTS_RESERVED: usize = 4096;

// ------------------------------------------------------------- dates

/// (year, month, day, hour, minute, second) in UTC for a Unix
/// timestamp. Civil-from-days algorithm (Howard Hinnant).
fn civil_utc(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// PDF date string body, e.g. `D:20261216194252Z` (ISO 32000
/// §7.9.4: `Z` already means UTC, so no `00'00'` offset may
/// follow it — the earlier `Z00'00'` form was malformed and
/// strict readers may reject the signature `/M` date).
fn pdf_date(unix: i64) -> String {
    let (y, mo, d, h, mi, s) = civil_utc(unix);
    format!("D:{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z")
}

// -------------------------------------------------------- DER encode

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        out.push(0x80 | (8 - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// DER SET OF: elements sorted by their full encoding.
fn set_of(mut parts: Vec<Vec<u8>>) -> Vec<u8> {
    parts.sort();
    tlv(0x31, &parts.concat())
}

fn oid_content(arcs: &[u32]) -> Vec<u8> {
    let mut out = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut stack = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            stack.push(0x80 | (rest & 0x7f) as u8);
            rest >>= 7;
        }
        out.extend(stack.iter().rev());
    }
    out
}

fn oid(arcs: &[u32]) -> Vec<u8> {
    tlv(0x06, &oid_content(arcs))
}

/// Positive INTEGER from big-endian magnitude bytes.
fn integer(magnitude: &[u8]) -> Vec<u8> {
    let mut content: Vec<u8> = magnitude.iter().skip_while(|&&b| b == 0).copied().collect();
    if content.is_empty() {
        content.push(0);
    }
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}

fn utf8_string(s: &str) -> Vec<u8> {
    tlv(0x0c, s.as_bytes())
}

fn octet_string(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8]; // zero unused bits
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

/// UTCTime inside 1950..=2049, GeneralizedTime outside (RFC 5280).
fn der_time(unix: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = civil_utc(unix);
    if (1950..=2049).contains(&y) {
        tlv(
            0x17,
            format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes(),
        )
    } else {
        tlv(
            0x18,
            format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").as_bytes(),
        )
    }
}

const OID_ED25519: &[u32] = &[1, 3, 101, 112];
const OID_SHA512: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];
const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
const OID_SIGNED_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 2];
const OID_CONTENT_TYPE: &[u32] = &[1, 2, 840, 113549, 1, 9, 3];
const OID_SIGNING_TIME: &[u32] = &[1, 2, 840, 113549, 1, 9, 5];
const OID_MESSAGE_DIGEST: &[u32] = &[1, 2, 840, 113549, 1, 9, 4];
const OID_CN: &[u32] = &[2, 5, 4, 3];

/// AlgorithmIdentifier with absent parameters (RFC 8410 for
/// Ed25519, RFC 5754 for SHA-256 in CMS).
fn alg_id(arcs: &[u32]) -> Vec<u8> {
    seq(&[oid(arcs)])
}

fn distinguished_name(cn: &str) -> Vec<u8> {
    seq(&[set_of(vec![seq(&[oid(OID_CN), utf8_string(cn)])])])
}

// ----------------------------------------------------- cert and CMS

struct Identity {
    cert_der: Vec<u8>,
    issuer_der: Vec<u8>,
    serial: Vec<u8>, // magnitude bytes
}

/// Self-signed X.509 v3 certificate for the Ed25519 key derived
/// from `seed`: CN = signer name, CA:FALSE, keyUsage =
/// digitalSignature, validity bracketing the signing time.
fn self_signed_identity(seed: &[u8; 32], cn: &str, signing_time: i64) -> Identity {
    let public = foundation::verify::ed25519_public_key(seed);
    let mut serial_seed = Vec::with_capacity(40);
    serial_seed.extend_from_slice(&public);
    serial_seed.extend_from_slice(&signing_time.to_be_bytes());
    let mut serial = foundation::crypto::sha256(&serial_seed)[..8].to_vec();
    serial[0] &= 0x7f;
    if serial.iter().all(|&b| b == 0) {
        serial[7] = 1;
    }
    let issuer = distinguished_name(cn);
    let not_before = signing_time - 86_400;
    let not_after = signing_time + 10 * 365 * 86_400 + 2 * 86_400; // ~10 years
    let basic_constraints = seq(&[
        oid(&[2, 5, 29, 19]),
        tlv(0x01, &[0xff]),      // critical
        octet_string(&seq(&[])), // CA defaults to FALSE
    ]);
    let key_usage = seq(&[
        oid(&[2, 5, 29, 15]),
        tlv(0x01, &[0xff]),
        // BIT STRING, digitalSignature (bit 0), 7 unused bits.
        octet_string(&tlv(0x03, &[7, 0x80])),
    ]);
    let tbs = seq(&[
        tlv(0xa0, &integer(&[2])), // version v3
        integer(&serial),
        alg_id(OID_ED25519),
        issuer.clone(),
        seq(&[der_time(not_before), der_time(not_after)]),
        issuer.clone(), // subject == issuer (self-signed)
        seq(&[alg_id(OID_ED25519), bit_string(&public)]),
        tlv(0xa3, &seq(&[basic_constraints, key_usage])),
    ]);
    let signature = foundation::verify::sign_ed25519(seed, &tbs);
    let cert_der = seq(&[tbs, alg_id(OID_ED25519), bit_string(&signature)]);
    Identity {
        cert_der,
        issuer_der: issuer,
        serial,
    }
}

/// Detached CMS SignedData over `digest` (SHA-512 of the PDF
/// byte ranges), signed with the Ed25519 seed.
fn cms_signed_data(
    seed: &[u8; 32],
    identity: &Identity,
    digest: &[u8; 64],
    signing_time: i64,
) -> Vec<u8> {
    let attrs = vec![
        seq(&[oid(OID_CONTENT_TYPE), set_of(vec![oid(OID_DATA)])]),
        seq(&[oid(OID_MESSAGE_DIGEST), set_of(vec![octet_string(digest)])]),
        seq(&[oid(OID_SIGNING_TIME), set_of(vec![der_time(signing_time)])]),
    ];
    // The signature covers the DER SET OF encoding of the
    // attributes; inside SignerInfo they ride as [0] IMPLICIT
    // with the same content bytes (RFC 5652 §5.4).
    let attrs_set = set_of(attrs);
    let attrs_content = &attrs_set[1 + der_len_len(attrs_set.len())..];
    let signature = foundation::verify::sign_ed25519(seed, &attrs_set);
    let signer_info = seq(&[
        integer(&[1]),
        seq(&[identity.issuer_der.clone(), integer(&identity.serial)]),
        alg_id(OID_SHA512),
        tlv(0xa0, attrs_content),
        alg_id(OID_ED25519),
        octet_string(&signature),
    ]);
    let signed_data = seq(&[
        integer(&[1]),
        set_of(vec![alg_id(OID_SHA512)]),
        seq(&[oid(OID_DATA)]), // detached: no eContent
        tlv(0xa0, &identity.cert_der),
        set_of(vec![signer_info]),
    ]);
    seq(&[oid(OID_SIGNED_DATA), tlv(0xa0, &signed_data)])
}

fn der_len_len(total_tlv_len: usize) -> usize {
    // Length-of-length for a TLV whose content we just encoded:
    // recompute from the total by trying each width. Only used
    // on our own small attribute sets.
    for width in 1..=4usize {
        let content = total_tlv_len - 1 - width;
        let needed = if content < 0x80 {
            1
        } else {
            1 + (usize::BITS - content.leading_zeros()).div_ceil(8) as usize
        };
        if needed == width {
            return width;
        }
    }
    1
}

// ------------------------------------------------------------ signing

/// What to sign with. The seed is the caller's key material
/// (e.g. unlocked from a vault); it is used in memory only and
/// never written to the document or disk by this module.
#[derive(Clone, Debug)]
pub struct SignRequest {
    /// Ed25519 seed (32 bytes). The public key and self-signed
    /// certificate are derived from it.
    pub seed: [u8; 32],
    /// Signer display name: certificate CN, `/Name`, appearance.
    pub signer_name: String,
    /// Optional `/Reason`, also shown in the appearance.
    pub reason: Option<String>,
    /// Optional `/Location`.
    pub location: Option<String>,
    /// AcroForm field name for the new signature field.
    pub field_name: String,
    /// Zero-based page index for the visible widget.
    pub page: usize,
    /// Widget rectangle in top-left-origin points, like the
    /// annotation model.
    pub rect: PageRect,
    /// Signing time, Unix seconds (caller-supplied so signing
    /// is deterministic and testable).
    pub signing_time_unix: i64,
}

fn appearance_stream(req: &SignRequest) -> String {
    let (w, h) = (req.rect.w.max(10.0), req.rect.h.max(10.0));
    let name_size = (h / 3.6).clamp(8.0, 14.0);
    let detail_size = (name_size * 0.72).max(6.0);
    let fit = |text: &str, size: f32| -> String {
        // Helvetica average glyph ~0.55em; standard fonts are
        // WinAnsi, so non-ASCII becomes '?' in the appearance
        // only (certificate and /Name keep the real text).
        let max_chars = (((w - 12.0) / (0.55 * size)) as usize).max(4);
        let mut out: String = text
            .chars()
            .map(|c| {
                if c.is_ascii() && !c.is_control() {
                    c
                } else {
                    '?'
                }
            })
            .take(max_chars)
            .collect();
        if text.chars().count() > max_chars && max_chars > 1 {
            out.truncate(max_chars - 1);
            out.push('~');
        }
        out.replace('\\', "\\\\")
            .replace('(', "\\(")
            .replace(')', "\\)")
    };
    let (y, mo, d, hh, mi, _) = civil_utc(req.signing_time_unix);
    let mut lines = vec![format!(
        "BT /F2 {} Tf 0.07 0.13 0.24 rg 6 {} Td ({}) Tj ET",
        fmt_num(name_size),
        fmt_num(h - name_size - 5.0),
        fit(&req.signer_name, name_size)
    )];
    let mut detail = vec![format!(
        "Digitally signed {y:04}-{mo:02}-{d:02} {hh:02}:{mi:02} UTC"
    )];
    if let Some(reason) = &req.reason {
        detail.push(reason.clone());
    }
    for (i, line) in detail.iter().enumerate() {
        lines.push(format!(
            "BT /F1 {} Tf 0.25 0.3 0.4 rg 6 {} Td ({}) Tj ET",
            fmt_num(detail_size),
            fmt_num(h - name_size - 9.0 - detail_size * (i as f32 + 1.0)),
            fit(line, detail_size)
        ));
    }
    format!(
        "q 0.96 0.97 0.99 rg 0 0 {} {} re f 0.07 0.13 0.24 RG 1 w 0.5 0.5 {} {} re S {} Q",
        fmt_num(w),
        fmt_num(h),
        fmt_num(w - 1.0),
        fmt_num(h - 1.0),
        lines.join(" ")
    )
}

/// Span `(start, end)` of the balanced `<< ... >>` dict whose
/// opening `<<` is at `start`, skipping literal/hex strings.
fn dict_span(text: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if !text[start..].starts_with("<<") {
        return None;
    }
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                let mut nesting = 1usize;
                i += 1;
                while i < bytes.len() && nesting > 0 {
                    match bytes[i] {
                        b'\\' => i += 1,
                        b'(' => nesting += 1,
                        b')' => nesting -= 1,
                        _ => {}
                    }
                    i += 1;
                }
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some((start, i));
                }
            }
            b'<' => {
                // Hex string: skip to '>'.
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// Insert the widget into an AcroForm dict's `/Fields` and set
/// `/SigFlags 3`. `dict` is the dict text including `<< >>`.
fn merge_acroform_dict(dict: &str, widget: u32) -> Result<String> {
    let mut out = dict.to_string();
    match crate::scan::find_key_span(&out, "/Fields") {
        Some((_, end)) => {
            let after = out[end..].trim_start();
            if !after.starts_with('[') {
                return err("existing /AcroForm /Fields is not a direct array; refusing to merge");
            }
            let open = out.len() - after.len();
            // Matching ']' (field refs contain no nested arrays
            // in any sane file; track depth anyway).
            let mut depth = 0usize;
            let mut close = None;
            for (i, c) in out[open..].char_indices() {
                match c {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(open + i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let close = close.ok_or_else(|| SignError("unterminated /Fields array".into()))?;
            out.insert_str(close, &format!(" {widget} 0 R "));
        }
        None => {
            let at = out
                .rfind(">>")
                .ok_or_else(|| SignError("AcroForm is not a << >> dict".into()))?;
            out.insert_str(at, &format!(" /Fields [{widget} 0 R] "));
        }
    }
    match crate::scan::find_key_span(&out, "/SigFlags") {
        Some((_, end)) => {
            let rest = &out[end..];
            let skipped = rest.len() - rest.trim_start().len();
            let num_start = end + skipped;
            let num_len = out[num_start..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .map(char::len_utf8)
                .sum::<usize>();
            out.replace_range(num_start..num_start + num_len, "3");
        }
        None => {
            let at = out
                .rfind(">>")
                .ok_or_else(|| SignError("AcroForm is not a << >> dict".into()))?;
            out.insert_str(at, " /SigFlags 3 ");
        }
    }
    Ok(out)
}

/// Sign `data`, returning the new full PDF bytes. The input is
/// a strict prefix of the output (incremental update), so any
/// earlier signature over the original revision stays intact
/// and a second call countersigns.
pub fn sign_pdf(data: &[u8], req: &SignRequest) -> Result<Vec<u8>> {
    if !data.starts_with(b"%PDF-") {
        return err("not a PDF file");
    }
    if req.signer_name.trim().is_empty() {
        return err("signer name is empty");
    }
    if req.field_name.trim().is_empty() {
        return err("signature field name is empty");
    }
    if ![req.rect.x, req.rect.y, req.rect.w, req.rect.h]
        .iter()
        .all(|v| v.is_finite())
    {
        return err("signature rectangle is not finite");
    }
    if req.rect.w < 10.0 || req.rect.h < 10.0 {
        return err("signature rectangle is too small to show an appearance");
    }
    // Certificate validity brackets the signing time by
    // -1 day / +~10 years and DER times carry a 4-digit
    // year: an extreme time overflowed that arithmetic
    // (debug panic, release wrap) or emitted a GeneralizedTime
    // our own verifier rejects. Refuse outside 1950..=9989
    // (not_after stays within 9999).
    if !(-631_152_000..=253_087_046_399).contains(&req.signing_time_unix) {
        return err("signing time outside the supported 1950..=9989 range");
    }
    if trailer_value(data, "Encrypt").is_some() {
        return err("encrypted PDF: refusing to sign");
    }
    let prev_xref: u64 =
        prev_xref(data).ok_or_else(|| SignError("no usable startxref found".into()))?;
    let root = trailer_value(data, "Root")
        .and_then(|v| parse_ref(&v))
        .ok_or_else(|| SignError("no /Root in trailer".into()))?;
    let objects = parse_objects(data);
    let scanned = scan(data);
    if scanned.page_objects.is_empty() {
        return err("no page objects found — cannot sign");
    }
    let page_obj = *scanned.page_objects.get(req.page).ok_or_else(|| {
        SignError(format!(
            "signature is on page {} but the document has {} pages",
            req.page + 1,
            scanned.page_objects.len()
        ))
    })?;
    let catalog = objects
        .get(&root)
        .ok_or_else(|| SignError("catalog object not found".into()))?
        .clone();
    let page_dict = objects
        .get(&page_obj)
        .ok_or_else(|| SignError(format!("page object {page_obj} not visible")))?
        .clone();

    // Duplicate field names would make the new field ambiguous.
    let has_acroform = crate::scan::has_name_token(&catalog, "AcroForm");
    match crate::forms::parse_form(data) {
        Ok(form) => {
            if form.fields.iter().any(|f| f.name == req.field_name) {
                return err(format!(
                    "a form field named {:?} already exists; pick another field name",
                    req.field_name
                ));
            }
        }
        Err(_) if has_acroform => {
            return err("existing /AcroForm could not be parsed; refusing to merge blindly");
        }
        Err(_) => {}
    }

    let size: u32 = trailer_value(data, "Size")
        .and_then(|v| v.split_whitespace().next().and_then(|n| n.parse().ok()))
        .unwrap_or_else(|| objects.keys().max().copied().unwrap_or(0).saturating_add(1));
    let mut next_obj = size.max(objects.keys().max().copied().unwrap_or(0).saturating_add(1));
    // A trailer claiming /Size near u32::MAX would make the
    // incremental writer wrap and reuse existing object
    // numbers, forging replacements for unrelated objects.
    if next_obj > u32::MAX - 1_000_000 {
        return err("object-number space exhausted; refusing to append");
    }
    let mut alloc = || {
        let n = next_obj;
        next_obj += 1;
        n
    };
    let sig_obj = alloc();
    let widget_obj = alloc();
    let appearance_obj = alloc();

    let height = page_height(page_obj, &objects);
    let (x0, x1) = (req.rect.x, req.rect.x + req.rect.w);
    let (y0, y1) = (height - (req.rect.y + req.rect.h), height - req.rect.y);

    let mut out = data.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut written: Vec<(u32, usize)> = Vec::new();
    let mut write_obj = |out: &mut Vec<u8>, num: u32, body: &[u8]| {
        written.push((num, out.len()));
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    };

    // Signature dictionary with fixed-width placeholders: the
    // ByteRange numbers and the Contents hex are patched in
    // place after assembly, so offsets never shift.
    let mut sig_dict = format!(
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached \
         /ByteRange [0000000000 0000000000 0000000000 0000000000] /Contents <{}> \
         /M {} /Name {}",
        "0".repeat(CONTENTS_RESERVED * 2),
        pdf_string(&pdf_date(req.signing_time_unix)),
        pdf_string(&req.signer_name),
    );
    if let Some(reason) = &req.reason {
        sig_dict.push_str(&format!(" /Reason {}", pdf_string(reason)));
    }
    if let Some(location) = &req.location {
        sig_dict.push_str(&format!(" /Location {}", pdf_string(location)));
    }
    sig_dict.push_str(" >>");
    // The placeholder search below must start here: the
    // original revision may literally contain the placeholder
    // text (e.g. in an Info title), and patching that copy
    // would modify the signed-over original and leave the
    // real ByteRange zeroed.
    let appended_at = out.len();
    write_obj(&mut out, sig_obj, sig_dict.as_bytes());

    let appearance = appearance_stream(req);
    let appearance_body = format!(
        "<< /Type /XObject /Subtype /Form /BBox [0 0 {} {}] \
         /Resources << /Font << \
         /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >> \
         /F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >> \
         >> >> /Length {} >>\nstream\n{}\nendstream",
        fmt_num(req.rect.w),
        fmt_num(req.rect.h),
        appearance.len(),
        appearance
    );
    write_obj(&mut out, appearance_obj, appearance_body.as_bytes());

    let widget = format!(
        "<< /Type /Annot /Subtype /Widget /FT /Sig /T {} /V {sig_obj} 0 R \
         /Rect [{} {} {} {}] /AP << /N {appearance_obj} 0 R >> /F 4 /P {page_obj} 0 R \
         /DA (0 0 0 rg /Helv 11 Tf) /Ff 0 >>",
        pdf_string(&req.field_name),
        fmt_num(x0),
        fmt_num(y0),
        fmt_num(x1),
        fmt_num(y1),
    );
    write_obj(&mut out, widget_obj, widget.as_bytes());

    // Page dict: append the widget to /Annots.
    let mut annot_refs = existing_annots(&page_dict).map_err(|e| SignError(e.0))?;
    annot_refs.push(widget_obj);
    let stripped = strip_annots(&page_dict).map_err(|e| SignError(e.0))?;
    let annots = annot_refs
        .iter()
        .map(|n| format!("{n} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    let new_page = match stripped.rfind(">>") {
        Some(at) => format!(
            "{} /Annots [{}] {}",
            stripped[..at].trim_end(),
            annots,
            &stripped[at..]
        ),
        None => return err("page dictionary is not a << >> dict"),
    };
    write_obj(&mut out, page_obj, &crate::scan::latin1_bytes(&new_page));

    // Catalog / AcroForm.
    if let Some((_, end)) = crate::scan::find_key_span(&catalog, "/AcroForm") {
        let after = catalog[end..].trim_start();
        if after.starts_with("<<") {
            let dict_start = catalog.len() - after.len();
            let (_, dict_end) = dict_span(&catalog, dict_start)
                .ok_or_else(|| SignError("unterminated inline /AcroForm dict".into()))?;
            let merged = merge_acroform_dict(&catalog[dict_start..dict_end], widget_obj)?;
            let new_catalog = format!(
                "{}{}{}",
                &catalog[..dict_start],
                merged,
                &catalog[dict_end..]
            );
            write_obj(&mut out, root, &crate::scan::latin1_bytes(&new_catalog));
        } else if let Some(acro_obj) = parse_ref(after) {
            let acro_dict = objects
                .get(&acro_obj)
                .ok_or_else(|| SignError("AcroForm object not found".into()))?
                .clone();
            let merged = merge_acroform_dict(&acro_dict, widget_obj)?;
            write_obj(&mut out, acro_obj, &crate::scan::latin1_bytes(&merged));
        } else {
            return err("existing /AcroForm is neither a dict nor a reference; refusing to merge");
        }
    } else {
        let new_catalog = match catalog.rfind(">>") {
            Some(at) => format!(
                "{} /AcroForm << /Fields [{widget_obj} 0 R] /SigFlags 3 >> {}",
                catalog[..at].trim_end(),
                &catalog[at..]
            ),
            None => return err("catalog is not a << >> dict"),
        };
        write_obj(&mut out, root, &crate::scan::latin1_bytes(&new_catalog));
    }

    // Xref section + trailer chaining to the previous revision.
    written.sort_by_key(|(n, _)| *n);
    let xref_at = out.len();
    let mut xref = String::from("xref\n");
    let mut i = 0;
    while i < written.len() {
        let start = written[i].0;
        let mut j = i;
        while j + 1 < written.len() && written[j + 1].0 == written[j].0 + 1 {
            j += 1;
        }
        xref.push_str(&format!("{} {}\n", start, j - i + 1));
        for (_, offset) in &written[i..=j] {
            xref.push_str(&format!("{offset:010} 00000 n \n"));
        }
        i = j + 1;
    }
    let new_size = next_obj.max(size);
    // Preserve document identity (/Info, /ID) across the
    // incremental update; shared with bake.
    let trailer = format!(
        "<< /Size {new_size} /Root {root} 0 R /Prev {prev_xref}{} >>",
        trailer_carry_forward(data)
    );
    xref.push_str(&format!(
        "trailer\n{trailer}\nstartxref\n{xref_at}\n%%EOF\n"
    ));
    out.extend_from_slice(xref.as_bytes());

    // Patch ByteRange (fixed width), digest the covered bytes,
    // then patch the CMS into the reserved Contents space.
    let byte_range_marker = b"/ByteRange [0000000000 0000000000 0000000000 0000000000]";
    let br_at = find_subslice(&out[appended_at..], byte_range_marker)
        .map(|rel| appended_at + rel)
        .ok_or_else(|| SignError("internal: ByteRange placeholder lost".into()))?;
    let contents_marker = b"/Contents <";
    let contents_at = find_subslice(&out[br_at..], contents_marker)
        .map(|rel| br_at + rel + contents_marker.len() - 1) // index of '<'
        .ok_or_else(|| SignError("internal: Contents placeholder lost".into()))?;
    let contents_end = contents_at + 1 + CONTENTS_RESERVED * 2 + 1; // after '>'
    let ranges = [0usize, contents_at, contents_end, out.len() - contents_end];
    let digits_at = br_at + "/ByteRange [".len();
    for (k, value) in ranges.iter().enumerate() {
        let slot = digits_at + k * 11;
        out[slot..slot + 10].copy_from_slice(format!("{value:010}").as_bytes());
    }
    let mut hasher = foundation::crypto::Sha512::new();
    hasher.update(&out[ranges[0]..ranges[0] + ranges[1]]);
    hasher.update(&out[ranges[2]..ranges[2] + ranges[3]]);
    let digest = hasher.finalize();
    let identity = self_signed_identity(&req.seed, &req.signer_name, req.signing_time_unix);
    let cms = cms_signed_data(&req.seed, &identity, &digest, req.signing_time_unix);
    if cms.len() > CONTENTS_RESERVED {
        return err(format!(
            "CMS signature is {} bytes, over the {CONTENTS_RESERVED}-byte reserved space",
            cms.len()
        ));
    }
    let hex: String = cms.iter().map(|b| format!("{b:02x}")).collect();
    out[contents_at + 1..contents_at + 1 + hex.len()].copy_from_slice(hex.as_bytes());
    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// -------------------------------------------------------- DER decode

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    /// Full TLV encoding.
    raw: &'a [u8],
    /// Content octets only.
    content: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Option<(Tlv<'_>, usize)> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        return None; // multi-byte tags: not in this profile
    }
    let first_len = input[1];
    let (len, header) = if first_len < 0x80 {
        (first_len as usize, 2)
    } else {
        let width = (first_len & 0x7f) as usize;
        if width == 0 || width > 4 || input.len() < 2 + width {
            return None; // indefinite length is not DER
        }
        // DER lengths are minimal: no leading zero length
        // octet, and the long form only for lengths >= 128.
        if input[2] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + width] {
            len = (len << 8) | b as usize;
        }
        if len < 0x80 {
            return None;
        }
        (len, 2 + width)
    };
    let total = header.checked_add(len)?;
    if total > input.len() {
        return None;
    }
    Some((
        Tlv {
            tag,
            raw: &input[..total],
            content: &input[header..total],
        },
        total,
    ))
}

fn children<'a>(content: &'a [u8]) -> Option<Vec<Tlv<'a>>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (tlv, used) = read_tlv(rest)?;
        out.push(tlv);
        rest = &rest[used..];
    }
    Some(out)
}

fn oid_is(tlv: &Tlv, arcs: &[u32]) -> bool {
    tlv.tag == 0x06 && tlv.content == oid_content(arcs).as_slice()
}

/// CN from a Name TLV, if present.
fn name_cn(name: &Tlv) -> Option<String> {
    for rdn in children(name.content)? {
        for atv in children(rdn.content)? {
            let parts = children(atv.content)?;
            if parts.len() == 2 && oid_is(&parts[0], OID_CN) {
                return Some(String::from_utf8_lossy(parts[1].content).into_owned());
            }
        }
    }
    None
}

/// Parse UTCTime/GeneralizedTime content to Unix seconds.
/// Hostile content is refused, never sliced on a non-char
/// boundary or normalised into a nonsense date.
fn parse_der_time(tlv: &Tlv) -> Option<i64> {
    let text = std::str::from_utf8(tlv.content).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match tlv.tag {
        0x17 if digits.len() == 12 => {
            let yy: i64 = digits[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        0x18 if digits.len() == 14 => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let field = |s: &str| s.parse::<u32>().ok();
    let (mo, d, h, mi, s) = (
        field(&rest[0..2])?,
        field(&rest[2..4])?,
        field(&rest[4..6])?,
        field(&rest[6..8])?,
        field(&rest[8..10])?,
    );
    // Real calendar dates only: days_from_civil normalises
    // overflow, so Feb 31 / Apr 31 / Feb 29 in a non-leap
    // year would read back as a fabricated March/May date.
    // A leap second (s=60) likewise rolls into the next
    // minute; refuse it rather than invent that minute.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if d == 0 || d > days_in_month || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    Some(days_from_civil(year, mo, d) * 86_400 + h as i64 * 3600 + mi as i64 * 60 + s as i64)
}

// ------------------------------------------------------- verification

/// Cryptographic facts about one signature found in a document.
/// This is *not* a trust decision: the certificate is
/// self-signed (see module docs), so `valid()` means "the bytes
/// match what this key signed", never "the signer is who they
/// claim to be".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureReport {
    /// `/ByteRange` as stored: `[off1 len1 off2 len2]`.
    pub byte_range: [usize; 4],
    /// The second range ends exactly at end of file (nothing
    /// was appended after signing).
    pub covers_whole_file: bool,
    /// Signer name from the certificate CN, if parseable.
    pub signer_name: Option<String>,
    /// `signingTime` signed attribute, Unix seconds.
    pub signing_time_unix: Option<i64>,
    /// SHA-512 of the byte ranges equals the `messageDigest`
    /// signed attribute.
    pub digest_matches: bool,
    /// Ed25519 signature over the signed attributes verifies
    /// against the certificate's public key.
    pub signature_valid: bool,
    /// Certificate issuer == subject and its self-signature
    /// verifies.
    pub certificate_self_signed: bool,
    /// Why full verification was not possible (unsupported
    /// algorithm, malformed CMS, ...), when applicable. The
    /// boolean fields are false in that case.
    pub unsupported: Option<String>,
}

impl SignatureReport {
    pub fn valid(&self) -> bool {
        self.unsupported.is_none()
            && self.digest_matches
            && self.signature_valid
            && self.certificate_self_signed
    }
}

/// Locate signature dictionaries: every `/ByteRange [..]` with
/// a `/Contents <hex>` in the same indirect object. Returns
/// (byte_range, contents_hex_span) pairs in file order.
/// Signatures verified per document. Each verification hashes
/// the covered ranges, so an unbounded count of planted
/// `/ByteRange` dicts is quadratic CPU; real documents carry
/// a handful of signatures.
const MAX_SIGNATURES: usize = 64;
/// `/ByteRange` tokens scanned while looking for signatures.
const MAX_BYTERANGE_TOKENS: usize = 4096;
/// Window around a `/ByteRange` searched for its object
/// bounds: a signature dictionary (with reserved Contents
/// space) is far smaller than this, and an unbounded
/// prefix/suffix scan per token is quadratic.
const SIGNATURE_OBJECT_WINDOW: usize = 4 * 1024 * 1024;

/// `(signatures, truncated)`: `truncated` when a cap stopped
/// the scan while more `/ByteRange` tokens remained, so the
/// caller reports the unverified remainder instead of
/// presenting a capped prefix as every signature.
/// Next `/name` name token at/after `from`, any `#xx`
/// spelling (`/Byte#52ange` is `/ByteRange`): (start, end).
/// A raw substring search reads an escaped signature
/// dictionary as an unsigned document. Comparison is
/// allocation-free unless the token actually contains `#`.
fn find_name_token(data: &[u8], from: usize, name: &str) -> Option<(usize, usize)> {
    // Lexical scan, not substring search: a `/ByteRange` or
    // `/Contents` mentioned inside a literal string, a hex
    // string or a comment is content, not a signature
    // dictionary, and must not fabricate a report for an
    // unsigned document (the dict-level primitive in
    // crate::scan skips the same constructs).
    let mut i = from;
    while i < data.len() {
        match data[i] {
            b'%' => {
                while i < data.len() && !matches!(data[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b'(' => {
                // Literal string: balanced parens, backslash
                // escapes the next byte. Unterminated runs to
                // the end of the buffer.
                i += 1;
                let mut depth = 1usize;
                while i < data.len() && depth > 0 {
                    match data[i] {
                        b'\\' => i = (i + 2).min(data.len()),
                        b'(' => {
                            depth += 1;
                            i += 1;
                        }
                        b')' => {
                            depth -= 1;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'<' if data.get(i + 1) == Some(&b'<') => i += 2,
            b'<' => {
                while i < data.len() && data[i] != b'>' {
                    i += 1;
                }
                i = (i + 1).min(data.len());
            }
            b'/' => {
                let start = i;
                i += 1;
                let name_start = i;
                while i < data.len()
                    && !data[i].is_ascii_whitespace()
                    && !matches!(
                        data[i],
                        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                    )
                {
                    i += 1;
                }
                let token = &data[name_start..i];
                if token == name.as_bytes()
                    || (token.contains(&b'#')
                        && crate::scan::unescape_name(&String::from_utf8_lossy(token)) == name)
                {
                    return Some((start, i));
                }
            }
            b's' if data[i..].starts_with(b"stream")
                && matches!(data.get(i + 6), Some(b'\n') | Some(b'\r'))
                && (i == 0 || data[i - 1].is_ascii_whitespace() || data[i - 1] == b'>') =>
            {
                // Stream payload is not dictionary text (an
                // embedded file's own /ByteRange is not this
                // document's signature), and binary payload
                // must not be lexed as strings/comments that
                // could swallow a later real dictionary.
                match find_subslice(&data[i + 6..], b"endstream") {
                    Some(rel) => i += 6 + rel + "endstream".len(),
                    None => return None,
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// Total window-scan work allowed while locating signature
/// dictionaries. Each `/ByteRange` token otherwise rescans
/// up to three 4 MiB windows (endobj, object start,
/// /Contents), so a few hundred planted tokens after
/// megabytes of filler are quadratic CPU. Legitimate
/// signatures charge only the short distances to their
/// object bounds; past the budget the remainder is reported
/// unverified instead of grinding through it.
const MAX_SIGNATURE_SCAN_WORK: usize = 64 * 1024 * 1024;

/// The `/ByteRange` array value at the start of `rest`:
/// exactly four unsigned decimal integers in brackets.
/// PDF comments are whitespace (a comment may itself
/// contain `]`), so they are skipped as units; anything
/// else — junk tokens, a non-array value, a fifth number —
/// is malformed and yields `None` rather than a salvaged
/// range the producer never declared.
fn parse_byte_range_array(rest: &[u8]) -> Option<[usize; 4]> {
    let rest = &rest[..rest.len().min(8192)];
    let mut i = 0usize;
    let skip_ws_comments = |i: &mut usize| loop {
        while *i < rest.len() && rest[*i].is_ascii_whitespace() {
            *i += 1;
        }
        if *i < rest.len() && rest[*i] == b'%' {
            while *i < rest.len() && !matches!(rest[*i], b'\n' | b'\r') {
                *i += 1;
            }
        } else {
            break;
        }
    };
    skip_ws_comments(&mut i);
    if rest.get(i) != Some(&b'[') {
        return None;
    }
    i += 1;
    let mut numbers = [0usize; 4];
    for slot in &mut numbers {
        skip_ws_comments(&mut i);
        let start = i;
        while i < rest.len() && rest[i].is_ascii_digit() {
            i += 1;
        }
        if start == i {
            return None;
        }
        *slot = std::str::from_utf8(&rest[start..i]).ok()?.parse().ok()?;
    }
    skip_ws_comments(&mut i);
    if rest.get(i) != Some(&b']') {
        return None;
    }
    Some(numbers)
}

fn find_signatures(data: &[u8]) -> (Vec<([usize; 4], (usize, usize))>, bool) {
    let mut found = Vec::new();
    let mut search_from = 0;
    let mut tokens = 0usize;
    let mut work = 0usize;
    let mut budget_exhausted = false;
    while found.len() < MAX_SIGNATURES && tokens < MAX_BYTERANGE_TOKENS {
        let Some((at, token_end)) = find_name_token(data, search_from, "ByteRange") else {
            break;
        };
        tokens += 1;
        search_from = token_end;
        // The array must be the value, not some later array in
        // the dictionary salvaged past a non-array value.
        let Some(numbers) = parse_byte_range_array(&data[token_end..]) else {
            continue;
        };
        // /Contents within the same object (before its endobj,
        // or before the ByteRange if a writer ordered it first).
        let window_end = data.len().min(at + SIGNATURE_OBJECT_WINDOW);
        let obj_end = find_subslice(&data[at..window_end], b"endobj")
            .map(|r| at + r)
            .unwrap_or(window_end);
        work = work.saturating_add(obj_end - at);
        let window_start = at.saturating_sub(SIGNATURE_OBJECT_WINDOW);
        let obj_start_found = data[window_start..at]
            .windows(4)
            .rposition(|w| w == b" obj")
            .map(|p| window_start + p + 4);
        work = work.saturating_add(match obj_start_found {
            Some(start) => at + 4 - start,
            None => at - window_start,
        });
        let obj_start = obj_start_found.unwrap_or(window_start);
        let contents = find_name_token(&data[..obj_end], obj_start, "Contents");
        work = work.saturating_add(match contents {
            Some((contents_at, _)) => contents_at - obj_start,
            None => obj_end - obj_start,
        });
        if work > MAX_SIGNATURE_SCAN_WORK {
            budget_exhausted = true;
            break;
        }
        let Some((_contents_at, contents_end)) = contents else {
            continue;
        };
        let after = &data[contents_end..obj_end];
        // The hex string must be the value, not a later `<...>`
        // salvaged past a non-string /Contents.
        let Some(lt) = after
            .iter()
            .position(|&b| b == b'<')
            .filter(|&at| after[..at].iter().all(|b| b.is_ascii_whitespace()))
        else {
            continue;
        };
        if after.get(lt + 1) == Some(&b'<') {
            continue; // a dict, not a hex string
        }
        let hex_start = contents_end + lt + 1;
        let Some(gt) = data[hex_start..obj_end].iter().position(|&b| b == b'>') else {
            continue;
        };
        // A duplicate /ByteRange key naming the same Contents
        // is one signature, not two reports; the last value
        // wins, matching the trailer parser's duplicate-key
        // convention.
        let span = (hex_start, hex_start + gt);
        if let Some(existing) = found.iter_mut().find(|(_, existing)| *existing == span) {
            existing.0 = numbers;
        } else {
            found.push((numbers, span));
        }
    }
    let truncated = budget_exhausted
        || ((found.len() >= MAX_SIGNATURES || tokens >= MAX_BYTERANGE_TOKENS)
            && find_name_token(data, search_from, "ByteRange").is_some());
    (found, truncated)
}

/// Decode a PDF hex string strictly: hex digits and
/// whitespace only (anything else is refused, not silently
/// filtered out — filtered garbage inside `/Contents` would
/// be unauthenticated bytes the digest never covers). An odd
/// digit count pads the final nibble with `0`, per ISO 32000
/// §7.3.4.1.
fn decode_hex(data: &[u8]) -> Option<Vec<u8>> {
    let mut digits: Vec<u8> = Vec::with_capacity(data.len());
    for &b in data {
        if b.is_ascii_hexdigit() {
            digits.push(b);
        } else if !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0) {
            return None;
        }
    }
    if digits.len() % 2 != 0 {
        digits.push(b'0');
    }
    digits
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

/// Verify every signature in `data` (empty vec = unsigned).
/// Malformed individual signatures are reported with
/// `unsupported` set rather than failing the whole call; only
/// a non-PDF input is an error.
pub fn verify_pdf_signatures(data: &[u8]) -> Result<Vec<SignatureReport>> {
    if !data.starts_with(b"%PDF-") {
        return err("not a PDF file");
    }
    let mut reports = Vec::new();
    let (signatures, truncated) = find_signatures(data);
    for (byte_range, (hex_start, hex_end)) in signatures {
        reports.push(verify_one(data, byte_range, hex_start, hex_end));
    }
    if truncated {
        reports.push(SignatureReport {
            byte_range: [0; 4],
            covers_whole_file: false,
            signer_name: None,
            signing_time_unix: None,
            digest_matches: false,
            signature_valid: false,
            certificate_self_signed: false,
            unsupported: Some(format!(
                "more than {MAX_SIGNATURES} signatures (or {MAX_BYTERANGE_TOKENS} \
                 /ByteRange tokens, or the signature scan work budget was \
                 exhausted): the remainder was not verified"
            )),
        });
    }
    Ok(reports)
}

fn verify_one(
    data: &[u8],
    byte_range: [usize; 4],
    hex_start: usize,
    hex_end: usize,
) -> SignatureReport {
    let mut report = SignatureReport {
        byte_range,
        covers_whole_file: byte_range[2].saturating_add(byte_range[3]) == data.len(),
        signer_name: None,
        signing_time_unix: None,
        digest_matches: false,
        signature_valid: false,
        certificate_self_signed: false,
        unsupported: None,
    };
    let fail = |report: &mut SignatureReport, why: &str| {
        report.unsupported = Some(why.to_string());
    };
    let [off1, len1, off2, len2] = byte_range;
    // Checked arithmetic: ByteRange values are producer text
    // and can be near usize::MAX.
    let end1 = off1.checked_add(len1);
    let end2 = off2.checked_add(len2);
    let ranges_ok = off1 == 0
        && end1.is_some_and(|e| e <= data.len())
        && end1.is_some_and(|e| off2 >= e)
        && end2.is_some_and(|e| e <= data.len())
        // The gap between the ranges is exactly the Contents
        // hex string including its angle brackets.
        && hex_start >= 1
        && end1 == Some(hex_start - 1)
        && off2 == hex_end + 1;
    if !ranges_ok {
        fail(&mut report, "ByteRange does not bracket the Contents value");
        return report;
    }
    // Bound the CMS before decoding: this profile's value is
    // well under a KiB, and even a chain-carrying external
    // CMS is far below the cap. An unbounded hex span would
    // otherwise allocate proportionally to a planted file.
    const MAX_CMS_BYTES: usize = 1024 * 1024;
    if hex_end - hex_start > 2 * MAX_CMS_BYTES + 4096 {
        fail(&mut report, "Contents is too large for a CMS signature");
        return report;
    }
    let Some(cms_bytes) = decode_hex(&data[hex_start..hex_end]) else {
        fail(&mut report, "Contents is not valid hex");
        return report;
    };
    if cms_bytes.len() > MAX_CMS_BYTES {
        fail(&mut report, "Contents is too large for a CMS signature");
        return report;
    }
    // Trailing zero padding after the DER is expected
    // (reserved space); anything else back there is
    // unauthenticated smuggled bytes and refuses the report.
    let Some((content_info, cms_len)) = read_tlv(&cms_bytes) else {
        fail(&mut report, "Contents is not DER");
        return report;
    };
    if cms_bytes[cms_len..].iter().any(|&b| b != 0) {
        fail(&mut report, "non-zero data after the CMS value in Contents");
        return report;
    }
    let parsed = parse_cms(&content_info);
    let Some(parsed) = parsed else {
        fail(
            &mut report,
            "CMS structure not in the supported profile (detached SignedData, Ed25519, SHA-512)",
        );
        return report;
    };
    report.signer_name = parsed.signer_name;
    report.signing_time_unix = parsed.signing_time_unix;

    let mut hasher = foundation::crypto::Sha512::new();
    hasher.update(&data[off1..off1 + len1]);
    hasher.update(&data[off2..off2 + len2]);
    report.digest_matches = hasher.finalize() == parsed.message_digest;
    report.signature_valid = foundation::verify::verify_ed25519(
        &parsed.public_key,
        &parsed.signed_attrs_set,
        &parsed.signature,
    );
    report.certificate_self_signed = parsed.cert_self_signed;
    // A claimed signing time outside the certificate's
    // validity window is not a valid signature in this
    // profile, even when every cryptographic check passes
    // (the booleans above still report those facts).
    if let Some(at) = parsed.signing_time_unix {
        let (not_before, not_after) = parsed.cert_validity;
        if at < not_before || at > not_after {
            fail(
                &mut report,
                "signing time is outside the certificate validity window",
            );
        }
    }
    report
}

struct ParsedCms {
    signer_name: Option<String>,
    signing_time_unix: Option<i64>,
    message_digest: [u8; 64],
    public_key: [u8; 32],
    /// DER SET OF encoding of the signed attributes (the exact
    /// bytes the signature covers).
    signed_attrs_set: Vec<u8>,
    signature: [u8; 64],
    cert_self_signed: bool,
    /// Certificate validity window (notBefore, notAfter).
    cert_validity: (i64, i64),
}

/// An AlgorithmIdentifier whose OID is `arcs` (parameters, when
/// present, are not interpreted in this profile).
fn alg_is(tlv: &Tlv, arcs: &[u32]) -> bool {
    tlv.tag == 0x30
        && children(tlv.content)
            .map(|parts| !parts.is_empty() && oid_is(&parts[0], arcs))
            .unwrap_or(false)
}

fn integer_is(tlv: &Tlv, value: u8) -> bool {
    tlv.tag == 0x02 && tlv.content == [value]
}

/// Parse the supported CMS profile exactly: detached
/// SignedData v1, one SHA-512 digest algorithm, one
/// certificate, one SignerInfo v1 whose sid names that
/// certificate, signed attributes carrying contentType,
/// messageDigest and signingTime exactly once each. Anything
/// looser (extra infos/certs/values silently ignored,
/// unchecked version/sid/algorithm fields) would let bytes
/// the signature does not cover ride along inside a "valid"
/// report, so every field is either checked here or covered
/// by a signature verified in `verify_one`.
fn parse_cms(content_info: &Tlv) -> Option<ParsedCms> {
    if content_info.tag != 0x30 {
        return None;
    }
    let parts = children(content_info.content)?;
    if parts.len() != 2 || !oid_is(&parts[0], OID_SIGNED_DATA) || parts[1].tag != 0xa0 {
        return None;
    }
    let (signed_data, used) = read_tlv(parts[1].content)?;
    if used != parts[1].content.len() || signed_data.tag != 0x30 {
        return None;
    }
    let fields = children(signed_data.content)?;
    // version, digestAlgorithms, encapContentInfo, [0] certs,
    // signerInfos. (CRLs [1] are not in this profile.)
    if fields.len() != 5
        || !integer_is(&fields[0], 1)
        || fields[1].tag != 0x31
        || fields[2].tag != 0x30
        || fields[3].tag != 0xa0
        || fields[4].tag != 0x31
    {
        return None;
    }
    let digest_algs = children(fields[1].content)?;
    if digest_algs.len() != 1 || !alg_is(&digest_algs[0], OID_SHA512) {
        return None;
    }
    let encap = children(fields[2].content)?;
    if encap.len() != 1 || !oid_is(&encap[0], OID_DATA) {
        return None; // attached content is not a PDF signature
    }
    let (cert, used) = read_tlv(fields[3].content)?;
    if used != fields[3].content.len() {
        return None; // exactly one certificate in this profile
    }
    let parsed_cert = parse_certificate(&cert)?;

    let infos = children(fields[4].content)?;
    if infos.len() != 1 || infos[0].tag != 0x30 {
        return None;
    }
    let info = children(infos[0].content)?;
    // version, sid, digestAlgorithm, [0] signedAttrs,
    // signatureAlgorithm, signature.
    if info.len() != 6
        || !integer_is(&info[0], 1)
        || info[1].tag != 0x30
        || info[3].tag != 0xa0
        || info[5].tag != 0x04
    {
        return None;
    }
    // The sid must name the embedded certificate
    // (issuerAndSerialNumber), not some other signer.
    if info[1].raw != parsed_cert.sid_raw.as_slice() {
        return None;
    }
    if !alg_is(&info[2], OID_SHA512) || !alg_is(&info[4], OID_ED25519) {
        return None;
    }
    let signature: [u8; 64] = info[5].content.try_into().ok()?;

    let mut message_digest = None;
    let mut signing_time_unix = None;
    let mut content_type_ok = false;
    for attr in children(info[3].content)? {
        if attr.tag != 0x30 {
            return None;
        }
        let pair = children(attr.content)?;
        if pair.len() != 2 || pair[1].tag != 0x31 {
            return None;
        }
        let values = children(pair[1].content)?;
        if values.len() != 1 {
            return None;
        }
        let value = &values[0];
        if oid_is(&pair[0], OID_MESSAGE_DIGEST) {
            if message_digest.is_some() || value.tag != 0x04 {
                return None;
            }
            message_digest = Some(<[u8; 64]>::try_from(value.content).ok()?);
        } else if oid_is(&pair[0], OID_CONTENT_TYPE) {
            if content_type_ok {
                return None;
            }
            content_type_ok = oid_is(value, OID_DATA);
            if !content_type_ok {
                return None;
            }
        } else if oid_is(&pair[0], OID_SIGNING_TIME) {
            if signing_time_unix.is_some() {
                return None;
            }
            // Present but unparseable is malformed, not absent.
            signing_time_unix = Some(parse_der_time(value)?);
        }
        // Unknown attributes are allowed: the signature
        // covers them, so they cannot be smuggled in.
    }
    if !content_type_ok {
        return None;
    }
    // Rebuild the SET OF encoding the signature covers: same
    // content bytes, tag 0x31 instead of [0] 0xa0. The header
    // length is unchanged because only the tag byte differs.
    let mut signed_attrs_set = info[3].raw.to_vec();
    signed_attrs_set[0] = 0x31;
    Some(ParsedCms {
        signer_name: parsed_cert.signer_name,
        // Required in this profile: without a claimed signing
        // time the certificate validity window cannot be
        // checked at all.
        signing_time_unix: Some(signing_time_unix?),
        message_digest: message_digest?,
        public_key: parsed_cert.public_key,
        signed_attrs_set,
        signature,
        cert_self_signed: parsed_cert.self_signed,
        cert_validity: parsed_cert.validity,
    })
}

struct ParsedCert {
    public_key: [u8; 32],
    signer_name: Option<String>,
    self_signed: bool,
    /// Expected SignerInfo sid: issuerAndSerialNumber DER.
    sid_raw: Vec<u8>,
    validity: (i64, i64),
}

/// Parse an Ed25519 X.509 v3 certificate in this profile.
fn parse_certificate(cert: &Tlv) -> Option<ParsedCert> {
    if cert.tag != 0x30 {
        return None;
    }
    let parts = children(cert.content)?;
    if parts.len() != 3 {
        return None;
    }
    let (tbs, alg, cert_sig) = (&parts[0], &parts[1], &parts[2]);
    if tbs.tag != 0x30 || !alg_is(alg, OID_ED25519) {
        return None;
    }
    let fields = children(tbs.content)?;
    // [0] version, serial, signature, issuer, validity,
    // subject, spki, ...
    if fields.len() < 7 || fields[0].tag != 0xa0 || fields[1].tag != 0x02 {
        return None;
    }
    let version = children(fields[0].content)?;
    if version.len() != 1 || !integer_is(&version[0], 2) {
        return None; // v3 only
    }
    if !alg_is(&fields[2], OID_ED25519) {
        return None;
    }
    let (issuer, validity, subject, spki) = (&fields[3], &fields[4], &fields[5], &fields[6]);
    if issuer.tag != 0x30 || subject.tag != 0x30 || spki.tag != 0x30 || validity.tag != 0x30 {
        return None;
    }
    let validity_parts = children(validity.content)?;
    if validity_parts.len() != 2 {
        return None;
    }
    let validity = (
        parse_der_time(&validity_parts[0])?,
        parse_der_time(&validity_parts[1])?,
    );
    if validity.0 > validity.1 {
        return None;
    }
    let spki_parts = children(spki.content)?;
    if spki_parts.len() != 2 || !alg_is(&spki_parts[0], OID_ED25519) {
        return None;
    }
    let key_bits = spki_parts[1];
    if key_bits.tag != 0x03 || key_bits.content.first() != Some(&0) {
        return None;
    }
    let public_key: [u8; 32] = key_bits.content[1..].try_into().ok()?;
    let self_signed = issuer.raw == subject.raw
        && cert_sig.tag == 0x03
        && cert_sig.content.first() == Some(&0)
        && foundation::verify::verify_ed25519(&public_key, tbs.raw, &cert_sig.content[1..]);
    Some(ParsedCert {
        public_key,
        signer_name: name_cn(subject),
        self_signed,
        sid_raw: seq(&[issuer.raw.to_vec(), fields[1].raw.to_vec()]),
        validity,
    })
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::sample_pdf;

    // 2026-12-16T19:42:52Z.
    const SIGNING_TIME: i64 = 1_797_450_172;

    fn request() -> SignRequest {
        SignRequest {
            seed: [7u8; 32],
            signer_name: "Roshan Kumar Singh".into(),
            reason: Some("Approved for release".into()),
            location: Some("Bethlehem, PA".into()),
            field_name: "Signature1".into(),
            page: 0,
            rect: PageRect::new(56.0, 640.0, 260.0, 64.0),
            signing_time_unix: SIGNING_TIME,
        }
    }

    #[test]
    fn civil_date_vectors() {
        assert_eq!(civil_utc(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil_utc(1_700_000_000), (2023, 11, 14, 22, 13, 20));
        assert_eq!(civil_utc(SIGNING_TIME), (2026, 12, 16, 19, 42, 52));
        assert_eq!(pdf_date(SIGNING_TIME), "D:20261216194252Z");
        for unix in [0, 1_700_000_000, SIGNING_TIME, -1, 4_102_444_800] {
            let (y, mo, d, h, mi, s) = civil_utc(unix);
            let back =
                days_from_civil(y, mo, d) * 86_400 + h as i64 * 3600 + mi as i64 * 60 + s as i64;
            assert_eq!(back, unix, "round trip {unix}");
            assert_eq!(
                parse_der_time(&read_tlv(&der_time(unix)).unwrap().0),
                Some(unix)
            );
        }
    }

    #[test]
    fn sign_sample_and_verify() {
        let pdf = sample_pdf();
        let signed = sign_pdf(&pdf, &request()).unwrap();
        // Incremental update: original revision is a strict prefix.
        assert!(signed.starts_with(&pdf));
        let text = String::from_utf8_lossy(&signed);
        for needle in [
            "/FT /Sig",
            "/SubFilter /adbe.pkcs7.detached",
            "/SigFlags 3",
            "/AcroForm",
            "/Subtype /Widget",
            "Digitally signed 2026-12-16 19:42 UTC",
            "/Reason (Approved for release)",
        ] {
            assert!(text.contains(needle), "missing {needle}");
        }
        // Still scans as the same 3 pages; form layer sees a
        // signed signature field.
        assert_eq!(scan(&signed).page_objects.len(), 3);
        let form = crate::forms::parse_form(&signed).unwrap();
        let field = form
            .fields
            .iter()
            .find(|f| f.name == "Signature1")
            .expect("signature field parses");
        assert_eq!(field.kind, crate::forms::FieldKind::Signature);
        assert_eq!(field.value, crate::forms::FieldValue::Signed(true));

        let reports = verify_pdf_signatures(&signed).unwrap();
        assert_eq!(reports.len(), 1);
        let report = &reports[0];
        assert!(report.valid(), "{report:?}");
        assert!(report.covers_whole_file);
        assert_eq!(report.signer_name.as_deref(), Some("Roshan Kumar Singh"));
        assert_eq!(report.signing_time_unix, Some(SIGNING_TIME));
        // ByteRange brackets exactly the Contents hex string.
        let [off1, len1, off2, len2] = report.byte_range;
        assert_eq!(off1, 0);
        assert_eq!(&signed[off1 + len1..off1 + len1 + 1], b"<");
        assert_eq!(&signed[off2 - 1..off2], b">");
        assert_eq!(off2 + len2, signed.len());
    }

    #[test]
    fn sign_object_stream_pdf_and_verify() {
        let pdf = crate::sample::compressed_sample_pdf();
        let signed = sign_pdf(&pdf, &request()).unwrap();
        assert!(signed.starts_with(&pdf));
        let scanned = scan(&signed);
        assert_eq!(scanned.error, None);
        assert_eq!(scanned.page_objects, vec![3, 4]);
        let form = crate::forms::parse_form(&signed).unwrap();
        assert!(form.field("full_name").is_some(), "original field kept");
        assert!(form.field("Signature1").is_some(), "signature field added");
        let reports = verify_pdf_signatures(&signed).unwrap();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].valid(), "{:?}", reports[0]);
        assert!(reports[0].covers_whole_file);
    }

    #[test]
    fn unsigned_document_has_no_reports() {
        assert!(verify_pdf_signatures(&sample_pdf()).unwrap().is_empty());
        assert!(verify_pdf_signatures(b"not a pdf").is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let signed = sign_pdf(&sample_pdf(), &request()).unwrap();
        // Flip a byte in the covered original revision.
        let mut tampered = signed.clone();
        let at = find_subslice(&tampered, b"Welcome").unwrap();
        tampered[at] = b'X';
        let report = &verify_pdf_signatures(&tampered).unwrap()[0];
        assert!(!report.digest_matches, "{report:?}");
        assert!(!report.valid());
        // The signed attributes themselves are untouched, so
        // the CMS signature over them still verifies: the
        // failure is precisely "document changed".
        assert!(report.signature_valid);

        // Flip a hex digit inside the CMS value.
        let mut tampered = signed.clone();
        let (_, (hex_start, _)) = find_signatures(&tampered).0[0];
        let digit = &mut tampered[hex_start + 400];
        *digit = if *digit == b'0' { b'1' } else { b'0' };
        let report = &verify_pdf_signatures(&tampered).unwrap()[0];
        assert!(!report.valid(), "{report:?}");

        // Appending after signing keeps the digest valid but
        // the signature no longer covers the whole file.
        let mut appended = signed.clone();
        appended.extend_from_slice(b"% appended after signing\n");
        let report = &verify_pdf_signatures(&appended).unwrap()[0];
        assert!(report.digest_matches && report.signature_valid);
        assert!(!report.covers_whole_file);
    }

    #[test]
    fn countersigning_merges_acroform() {
        let once = sign_pdf(&sample_pdf(), &request()).unwrap();
        let mut second = request();
        second.seed = [9u8; 32];
        second.signer_name = "Second Signer".into();
        second.field_name = "Signature2".into();
        second.page = 1;
        second.signing_time_unix += 3600;
        let twice = sign_pdf(&once, &second).unwrap();
        assert!(twice.starts_with(&once));
        let reports = verify_pdf_signatures(&twice).unwrap();
        assert_eq!(reports.len(), 2, "{reports:?}");
        assert!(reports.iter().all(|r| r.valid()), "{reports:?}");
        // First signature covers the first revision only; the
        // second covers the whole file.
        assert!(!reports[0].covers_whole_file);
        assert!(reports[1].covers_whole_file);
        assert_eq!(reports[1].signer_name.as_deref(), Some("Second Signer"));
        let form = crate::forms::parse_form(&twice).unwrap();
        assert_eq!(
            form.fields
                .iter()
                .filter(|f| f.kind == crate::forms::FieldKind::Signature)
                .count(),
            2
        );
    }

    /// Minimal one-page PDF; optionally with an indirect
    /// AcroForm carrying /SigFlags 1 and an existing text field.
    fn minimal_pdf(indirect_acroform: bool) -> Vec<u8> {
        let acro = if indirect_acroform {
            "/AcroForm 5 0 R"
        } else {
            ""
        };
        let objects = [
            format!("<< /Type /Catalog /Pages 2 0 R {acro} >>"),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".into(),
            "<< /Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [56 700 200 720] >>".into(),
            "<< /Fields [4 0 R] /SigFlags 1 >>".into(),
        ];
        let mut out = String::from("%PDF-1.4\n");
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
        }
        let xref_at = out.len();
        out.push_str(&format!(
            "xref\n0 {}\n0000000000 65535 f \n",
            objects.len() + 1
        ));
        for offset in offsets {
            out.push_str(&format!("{offset:010} 00000 n \n"));
        }
        out.push_str(&format!(
            "trailer\n<< /Size {} /Root 1 0 R /ID [<0123456789abcdef0123456789abcdef><0123456789abcdef0123456789abcdef>] >>\nstartxref\n{xref_at}\n%%EOF\n",
            objects.len() + 1
        ));
        out.into_bytes()
    }

    #[test]
    fn merges_indirect_acroform_and_preserves_id() {
        let pdf = minimal_pdf(true);
        let signed = sign_pdf(&pdf, &request()).unwrap();
        let text = String::from_utf8_lossy(&signed);
        // Existing field kept, widget appended, SigFlags raised.
        assert!(text.contains("/Fields [4 0 R"), "{text}");
        assert!(text.contains("/SigFlags 3"));
        assert!(!text.contains("/SigFlags 1 >>\nstartxref"));
        // Document /ID carried into the new trailer.
        assert_eq!(text.matches("/ID [<0123456789abcdef").count(), 2);
        let reports = verify_pdf_signatures(&signed).unwrap();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].valid(), "{:?}", reports[0]);
    }

    #[test]
    fn refusals_are_loud() {
        let pdf = sample_pdf();
        assert!(sign_pdf(b"not a pdf", &request()).is_err());
        let mut bad = request();
        bad.signer_name = "  ".into();
        assert!(sign_pdf(&pdf, &bad).is_err());
        let mut bad = request();
        bad.page = 99;
        assert!(sign_pdf(&pdf, &bad).is_err());
        let mut bad = request();
        bad.rect = PageRect::new(0.0, 0.0, 5.0, 5.0);
        assert!(sign_pdf(&pdf, &bad).is_err());
        // Duplicate field name on an already-signed document.
        let signed = sign_pdf(&pdf, &request()).unwrap();
        assert!(sign_pdf(&signed, &request()).is_err());
        // Encrypted trailer.
        let mut encrypted = minimal_pdf(false);
        let text = String::from_utf8_lossy(&encrypted)
            .replace("/Root 1 0 R", "/Root 1 0 R /Encrypt 5 0 R");
        encrypted = text.into_bytes();
        assert!(sign_pdf(&encrypted, &request()).is_err());
    }

    /// Dump a signed sample plus its detached CMS, covered
    /// content and certificate to the temp dir so external
    /// tools can cross-check:
    ///   openssl cms -verify -inform DER -in cms.der \
    ///     -content content.bin -noverify
    ///   pdfsig signed.pdf
    /// The assertions here are the self-contained part; the
    /// external check is manual evidence, not a CI dependency.
    #[test]
    fn dump_signed_sample_for_external_tools() {
        let signed = sign_pdf(&sample_pdf(), &request()).unwrap();
        let (byte_range, (hex_start, hex_end)) = find_signatures(&signed).0[0];
        let cms = decode_hex(&signed[hex_start..hex_end]).unwrap();
        let (_, cms_len) = read_tlv(&cms).unwrap();
        let mut content = signed[byte_range[0]..byte_range[0] + byte_range[1]].to_vec();
        content.extend_from_slice(&signed[byte_range[2]..byte_range[2] + byte_range[3]]);
        let identity = self_signed_identity(&request().seed, "Roshan Kumar Singh", SIGNING_TIME);
        let dir = std::env::temp_dir().join("crabby-pdf-sign-check");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("signed.pdf"), &signed).unwrap();
        std::fs::write(dir.join("cms.der"), &cms[..cms_len]).unwrap();
        std::fs::write(dir.join("content.bin"), &content).unwrap();
        std::fs::write(dir.join("cert.der"), &identity.cert_der).unwrap();
        println!("external-check artifacts in {}", dir.display());
        assert!(cms_len < CONTENTS_RESERVED);
        assert!(verify_pdf_signatures(&signed).unwrap()[0].valid());
    }

    /// Replace the Contents hex of a signed document with
    /// `cms` (zero-padded to the reserved span, as signing
    /// leaves it). ByteRange is unchanged because Contents is
    /// exactly the excluded gap.
    fn replace_contents(signed: &[u8], cms: &[u8]) -> Vec<u8> {
        let (_, (hex_start, hex_end)) = find_signatures(signed).0[0];
        let mut hex: String = cms.iter().map(|b| format!("{b:02x}")).collect();
        assert!(hex.len() <= hex_end - hex_start);
        hex.push_str(&"0".repeat(hex_end - hex_start - hex.len()));
        let mut out = signed.to_vec();
        out[hex_start..hex_end].copy_from_slice(hex.as_bytes());
        out
    }

    fn signed_cms(signed: &[u8]) -> Vec<u8> {
        let (_, (hex_start, hex_end)) = find_signatures(signed).0[0];
        let cms = decode_hex(&signed[hex_start..hex_end]).unwrap();
        let (_, len) = read_tlv(&cms).unwrap();
        cms[..len].to_vec()
    }

    /// Decompose a CMS we produced into the raw pieces a
    /// hostile variant can splice: (signed-data fields,
    /// signer-info fields, cert raw).
    fn cms_pieces(cms: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>) {
        let (content_info, _) = read_tlv(cms).unwrap();
        let parts = children(content_info.content).unwrap();
        let (signed_data, _) = read_tlv(parts[1].content).unwrap();
        let fields = children(signed_data.content).unwrap();
        let (cert, _) = read_tlv(fields[3].content).unwrap();
        let infos = children(fields[4].content).unwrap();
        let info = children(infos[0].content).unwrap();
        (
            fields.iter().map(|f| f.raw.to_vec()).collect(),
            info.iter().map(|f| f.raw.to_vec()).collect(),
            cert.raw.to_vec(),
        )
    }

    fn rebuild_cms(fields: &[Vec<u8>], info: &[Vec<u8>]) -> Vec<u8> {
        let mut fields = fields.to_vec();
        fields[4] = set_of(vec![seq(info)]);
        seq(&[oid(OID_SIGNED_DATA), tlv(0xa0, &seq(&fields))])
    }

    #[test]
    fn hostile_cms_mutation_sweep_never_valid() {
        // Every DER byte is either structurally checked or
        // covered by the CMS/cert signature: flipping any one
        // must never leave a "valid" report.
        let signed = sign_pdf(&sample_pdf(), &request()).unwrap();
        let cms = signed_cms(&signed);
        for at in 0..cms.len() {
            let mut mutated = cms.clone();
            mutated[at] ^= 0xff;
            let doc = replace_contents(&signed, &mutated);
            let reports = verify_pdf_signatures(&doc).unwrap();
            assert_eq!(reports.len(), 1, "byte {at}");
            assert!(
                !reports[0].valid(),
                "byte {at} flip stayed valid: {:?}",
                reports[0]
            );
        }
    }

    #[test]
    fn hostile_truncation_sweep_never_valid() {
        let signed = sign_pdf(&sample_pdf(), &request()).unwrap();
        let (_, (hex_start, hex_end)) = find_signatures(&signed).0[0];
        let mut lengths: Vec<usize> = (0..signed.len()).step_by(61).collect();
        lengths.extend([
            5,
            hex_start,
            hex_start + 1,
            hex_end - 1,
            hex_end,
            hex_end + 1,
        ]);
        for len in lengths {
            if len >= signed.len() {
                continue;
            }
            // A truncated file that no longer starts %PDF- is
            // the one hard error; everything else reports.
            if let Ok(reports) = verify_pdf_signatures(&signed[..len]) {
                assert!(
                    reports.iter().all(|r| !r.valid()),
                    "truncation to {len} stayed valid"
                );
            }
        }
    }

    #[test]
    fn hostile_cms_structure_is_refused_not_panicked() {
        let signed = sign_pdf(&sample_pdf(), &request()).unwrap();
        let cms = signed_cms(&signed);
        let (fields, info, cert) = cms_pieces(&cms);

        // SignedData with too few fields (used to index
        // fields[2] and panic).
        let short = seq(&[
            oid(OID_SIGNED_DATA),
            tlv(0xa0, &seq(&[tlv(0xa0, &[]), set_of(vec![])])),
        ]);
        let report = &verify_pdf_signatures(&replace_contents(&signed, &short)).unwrap()[0];
        assert!(
            report.unsupported.is_some() && !report.valid(),
            "{report:?}"
        );

        // Duplicate messageDigest attribute.
        let (attrs, _) = read_tlv(&info[3]).unwrap();
        let attr_list = children(attrs.content).unwrap();
        let digest_attr = attr_list
            .iter()
            .find(|a| {
                children(a.content)
                    .map(|p| oid_is(&p[0], OID_MESSAGE_DIGEST))
                    .unwrap_or(false)
            })
            .unwrap();
        let mut dup_info = info.clone();
        let mut dup_attrs = attrs.content.to_vec();
        dup_attrs.extend_from_slice(digest_attr.raw);
        dup_info[3] = tlv(0xa0, &dup_attrs);
        let report =
            &verify_pdf_signatures(&replace_contents(&signed, &rebuild_cms(&fields, &dup_info)))
                .unwrap()[0];
        assert!(
            report.unsupported.is_some() && !report.valid(),
            "dup attr: {report:?}"
        );

        // Two SignerInfos / two certificates: the second must
        // not be silently ignored.
        let mut two_infos = fields.clone();
        two_infos[4] = tlv(0x31, &[seq(&info), seq(&info)].concat());
        let doc = replace_contents(
            &signed,
            &seq(&[oid(OID_SIGNED_DATA), tlv(0xa0, &seq(&two_infos))]),
        );
        let report = &verify_pdf_signatures(&doc).unwrap()[0];
        assert!(
            report.unsupported.is_some() && !report.valid(),
            "two infos: {report:?}"
        );

        let mut two_certs = fields.clone();
        two_certs[3] = tlv(0xa0, &[cert.clone(), cert].concat());
        let doc = replace_contents(
            &signed,
            &seq(&[oid(OID_SIGNED_DATA), tlv(0xa0, &seq(&two_certs))]),
        );
        let report = &verify_pdf_signatures(&doc).unwrap()[0];
        assert!(
            report.unsupported.is_some() && !report.valid(),
            "two certs: {report:?}"
        );
    }

    #[test]
    fn hostile_contents_encoding_is_refused() {
        let signed = sign_pdf(&sample_pdf(), &request()).unwrap();
        let (_, (hex_start, hex_end)) = find_signatures(&signed).0[0];
        let cms_len = signed_cms(&signed).len();
        // Non-zero garbage after the DER (in the zero padding):
        // unauthenticated bytes inside Contents.
        let mut doc = signed.clone();
        let pad = hex_start + cms_len * 2;
        doc[pad] = b'f';
        doc[pad + 1] = b'f';
        let report = &verify_pdf_signatures(&doc).unwrap()[0];
        assert!(
            report.unsupported.is_some() && !report.valid(),
            "trailing: {report:?}"
        );
        // Non-hex garbage in the padding (used to be filtered
        // out by decode_hex and still verify).
        let mut doc = signed.clone();
        doc[pad] = b'z';
        let report = &verify_pdf_signatures(&doc).unwrap()[0];
        assert!(
            report.unsupported.is_some() && !report.valid(),
            "non-hex: {report:?}"
        );
        assert!(hex_end > pad);
        // Multibyte signingTime content (used to panic slicing
        // the time fields on a non-char-boundary).
        let mut cms = signed_cms(&signed);
        let time_at = find_subslice(&cms, b"261216194252Z").unwrap();
        cms[time_at] = 0xc3;
        cms[time_at + 1] = 0xa9; // 'é'
        let report = &verify_pdf_signatures(&replace_contents(&signed, &cms)).unwrap()[0];
        assert!(!report.valid(), "multibyte time: {report:?}");
        // ByteRange with junk tokens must not be salvaged by
        // filtering non-numbers out.
        let junk = b"%PDF-1.7\n1 0 obj\n<< /Type /Sig /ByteRange [0 10 junk 20 30] /Contents <00> >>\nendobj\n%%EOF\n";
        assert!(verify_pdf_signatures(junk).unwrap().is_empty());
        // Oversize Contents is refused before decoding it.
        let hex = "0".repeat(2_200_000);
        let suffix = " >>\nendobj\n%%EOF\n";
        let header = |len1: usize, off2: usize| {
            format!(
                "%PDF-1.7\n1 0 obj\n<< /Type /Sig /ByteRange [0 {len1:010} {off2:010} {:010}] /Contents <",
                suffix.len()
            )
        };
        let contents_at = header(0, 0).len() - 1;
        let contents_end = contents_at + 1 + hex.len() + 1;
        let doc = format!("{}{hex}>{suffix}", header(contents_at, contents_end));
        let report = &verify_pdf_signatures(doc.as_bytes()).unwrap()[0];
        assert!(
            report
                .unsupported
                .as_deref()
                .is_some_and(|u| u.contains("too large")),
            "{report:?}"
        );
        // Hex decoding: whitespace tolerated, odd nibble
        // zero-padded (ISO 32000), other bytes refused.
        assert_eq!(decode_hex(b"a B\nc").unwrap(), vec![0xab, 0xc0]);
        assert_eq!(decode_hex(b"0az"), None);
    }

    #[test]
    fn signing_time_outside_certificate_validity_is_refused() {
        // Correctly signed CMS, but the claimed signing time
        // is ~20 years after the certificate was issued
        // (validity ~10 years): not a valid report.
        let signed = sign_pdf(&sample_pdf(), &request()).unwrap();
        let (byte_range, _) = find_signatures(&signed).0[0];
        let mut hasher = foundation::crypto::Sha512::new();
        hasher.update(&signed[byte_range[0]..byte_range[0] + byte_range[1]]);
        hasher.update(&signed[byte_range[2]..byte_range[2] + byte_range[3]]);
        let digest = hasher.finalize();
        let identity = self_signed_identity(&request().seed, "Roshan Kumar Singh", SIGNING_TIME);
        let cms = cms_signed_data(
            &request().seed,
            &identity,
            &digest,
            SIGNING_TIME + 20 * 365 * 86_400,
        );
        let report = &verify_pdf_signatures(&replace_contents(&signed, &cms)).unwrap()[0];
        assert!(
            report.digest_matches && report.signature_valid,
            "{report:?}"
        );
        assert!(
            report.unsupported.is_some() && !report.valid(),
            "{report:?}"
        );
    }

    #[test]
    fn hostile_byte_range_overflow_is_refused() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Sig /ByteRange [0 18446744073709551615 0 0] /Contents <00> >>\nendobj\n%%EOF\n";
        let reports = verify_pdf_signatures(pdf).unwrap();
        assert_eq!(reports.len(), 1);
        assert!(!reports[0].digest_matches);
        assert!(reports[0].unsupported.is_some());
    }

    #[test]
    fn signature_cap_truncation_is_reported() {
        // 65 planted signature dicts: the 65th must surface as
        // an unverified report, not vanish past the cap.
        let mut pdf = b"%PDF-1.7\n".to_vec();
        for i in 0..65 {
            pdf.extend_from_slice(
                format!(
                    "{} 0 obj\n<< /Type /Sig /ByteRange [0 1 2 3] /Contents <00> >>\nendobj\n",
                    i + 1
                )
                .as_bytes(),
            );
        }
        pdf.extend_from_slice(b"%%EOF\n");
        let reports = verify_pdf_signatures(&pdf).unwrap();
        assert_eq!(reports.len(), 65, "{reports:?}");
        assert!(
            reports
                .last()
                .and_then(|r| r.unsupported.as_deref())
                .is_some_and(|u| u.contains("not verified")),
            "{:?}",
            reports.last()
        );
        assert!(reports.iter().all(|r| !r.valid()));
    }

    #[test]
    fn proof11_byte_range_comments_and_duplicate_last_wins() {
        // A PDF comment is whitespace: a ByteRange array
        // carrying one is still a signature, not an unsigned
        // document.
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Sig /ByteRange [0 10 % producer\n 20 30] /Contents <00> >>\nendobj\n%%EOF\n";
        let reports = verify_pdf_signatures(pdf).unwrap();
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!(reports[0].byte_range, [0, 10, 20, 30]);
        // Duplicate keys: the last /ByteRange in the dict is
        // the value (the convention the trailer parser
        // documents); keeping the first reports the ranges
        // the producer superseded.
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Sig /ByteRange [0 1 2 3] /ByteRange [0 10 20 30] /Contents <00> >>\nendobj\n%%EOF\n";
        let reports = verify_pdf_signatures(pdf).unwrap();
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!(reports[0].byte_range, [0, 10, 20, 30]);
    }

    #[test]
    fn proof12_byte_range_inside_string_or_comment_is_not_a_signature() {
        // /ByteRange + /Contents mentioned inside a literal
        // string (metadata, annotation text) or a comment is
        // content, not a signature dictionary: the raw token
        // scan fabricated a signature report for an unsigned
        // document. Escaped/nested parens included.
        for pdf in [
            &b"%PDF-1.7\n1 0 obj\n<< /Title (/ByteRange [0 1 2 3] /Contents <00>) >>\nendobj\n%%EOF\n"[..],
            b"%PDF-1.7\n1 0 obj\n<< /Title (a \\(nested\\) /ByteRange [0 1 2 3] /Contents <00>) >>\nendobj\n%%EOF\n",
            b"%PDF-1.7\n% /ByteRange [0 1 2 3] /Contents <00>\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n",
            // Hex-string content spelling the tokens in hex is
            // not reachable as raw text, but a /Contents value
            // inside a string must not pair with a real
            // /ByteRange either.
            b"%PDF-1.7\n1 0 obj\n<< /Type /Sig /ByteRange [0 1 2 3] /Note (/Contents <00>) >>\nendobj\n%%EOF\n",
            // Stream payload (e.g. an embedded file) is not
            // this document's signature dictionary either.
            b"%PDF-1.7\n1 0 obj\n<< /Length 44 >>\nstream\n/ByteRange [0 1 2 3] /Contents <00>\nendstream\nendobj\n%%EOF\n",
        ] {
            let reports = verify_pdf_signatures(pdf).unwrap();
            assert!(reports.is_empty(), "{}: {reports:?}", String::from_utf8_lossy(pdf));
        }
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;

    fn der(tag: u8, text: &str) -> Tlv<'static> {
        // Leak the content so the Tlv can borrow it in tests.
        let content: &'static [u8] = Box::leak(text.as_bytes().to_vec().into_boxed_slice());
        Tlv {
            tag,
            content,
            raw: content,
        }
    }

    #[test]
    fn proof27_der_time_rejects_impossible_calendar_dates() {
        // days_from_civil normalises overflow: Feb 31 used to
        // read back as a fabricated March signing time.
        for bad in [
            "260231120000Z", // Feb 31
            "230229120000Z", // Feb 29, 2023 not a leap year
            "260431120000Z", // Apr 31
            "260101120060Z", // leap second on an ordinary day
        ] {
            assert_eq!(parse_der_time(&der(0x17, bad)), None, "{bad}");
        }
        assert_eq!(
            parse_der_time(&der(0x18, "20240229120000Z")),
            parse_der_time(&der(0x17, "240229120000Z"))
        );
        assert!(parse_der_time(&der(0x18, "20240229120000Z")).is_some());
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    use crate::sample::sample_pdf;
    fn req() -> SignRequest {
        SignRequest {
            seed: [7u8; 32],
            signer_name: "A Signer".into(),
            reason: None,
            location: None,
            field_name: "Signature1".into(),
            page: 0,
            rect: PageRect::new(56.0, 640.0, 260.0, 64.0),
            signing_time_unix: 1_797_450_172,
        }
    }
    #[test]
    fn proof34_placeholder_in_original_not_patched() {
        // Minimal PDF whose Info title literally contains the
        // ByteRange placeholder the signer patches in its own
        // appended signature dictionary.
        let marker = "/ByteRange [0000000000 0000000000 0000000000 0000000000]";
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".into(),
            format!("<< /Title ({marker}) >>"),
        ];
        let mut planted = String::from("%PDF-1.4\n");
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(planted.len());
            planted.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
        }
        let xref_at = planted.len();
        planted.push_str(&format!(
            "xref\n0 {}\n0000000000 65535 f \n",
            objects.len() + 1
        ));
        for offset in offsets {
            planted.push_str(&format!("{offset:010} 00000 n \n"));
        }
        planted.push_str(&format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 4 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
            objects.len() + 1
        ));
        let planted = planted.into_bytes();
        let signed = sign_pdf(&planted, &req()).unwrap();
        assert!(signed.starts_with(&planted), "original revision modified");
        let reports = verify_pdf_signatures(&signed).unwrap();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].valid(), "{:?}", reports[0]);
        assert!(reports[0].covers_whole_file);
    }
    #[test]
    fn proof34_extreme_signing_time_refused() {
        for t in [i64::MAX, i64::MIN, -62_167_219_200, 253_402_300_800] {
            let mut r = req();
            r.signing_time_unix = t;
            assert!(sign_pdf(&sample_pdf(), &r).is_err(), "time {t} accepted");
        }
    }
    #[test]
    fn proof34_nonfinite_rect_refused() {
        for rect in [
            PageRect::new(f32::NAN, 0.0, 100.0, 100.0),
            PageRect::new(0.0, 0.0, f32::INFINITY, 100.0),
            PageRect::new(0.0, f32::NEG_INFINITY, 100.0, 100.0),
        ] {
            let mut r = req();
            r.rect = rect;
            assert!(
                sign_pdf(&sample_pdf(), &r).is_err(),
                "rect {rect:?} accepted"
            );
        }
    }
}
