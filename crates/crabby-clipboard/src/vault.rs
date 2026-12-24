//! Leap-8 redaction vault: span-level detection of
//! high-confidence personal/credential shapes (cards
//! with Luhn + brand, SSNs with SSA rules, UK NINOs,
//! JWTs with header decoding, AWS key ids, GitHub/Slack
//! tokens, private-key armour, IBAN mod-97, BTC
//! Base58Check/Bech32, ETH addresses) plus a
//! reversible-token vault for sharing text with those
//! spans replaced. Depth beyond `share::redact_text`
//! masking and the boolean `model::looks_sensitive`.
//!
//! Entry APIs refuse effective-sensitive entries. The
//! vault never stores originals (token + kind + length +
//! non-cryptographic fingerprint); restore requires
//! caller-supplied originals, fingerprint-verified.
//! `tokenize_text` output is verified non-sensitive-
//! looking or the whole operation is refused. Scan
//! results contain no matched values.
//!
//! Honest limits: shapes are heuristic. Mixed-case ETH
//! addresses are verified against the EIP-55 checksum
//! (Keccak-256 implemented below, original Keccak padding,
//! not SHA3); all-lower/all-upper addresses carry no
//! checksum and stay `ShapeOnly`, and a mixed-case address
//! whose checksum fails is reported as such, never
//! upgraded.

use crate::bundle::{crc32, fnv1a64};
use crate::model::{looks_sensitive, Entry, MAX_ENTRY_BYTES};

/// Bound on spans in one plan; beyond this the text is
/// refused rather than partially tokenised.
pub const MAX_VAULT_SPANS: usize = 1_024;

/// What a detected span is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VaultKind {
    PaymentCard,
    UsSsn,
    UkNino,
    Jwt,
    AwsAccessKeyId,
    GitHubToken,
    SlackToken,
    PrivateKeyHeader,
    Iban,
    BtcAddress,
    EthAddress,
}

impl VaultKind {
    pub const ALL: [VaultKind; 11] = [
        VaultKind::PaymentCard,
        VaultKind::UsSsn,
        VaultKind::UkNino,
        VaultKind::Jwt,
        VaultKind::AwsAccessKeyId,
        VaultKind::GitHubToken,
        VaultKind::SlackToken,
        VaultKind::PrivateKeyHeader,
        VaultKind::Iban,
        VaultKind::BtcAddress,
        VaultKind::EthAddress,
    ];
    pub fn label(self) -> &'static str {
        match self {
            VaultKind::PaymentCard => "payment-card",
            VaultKind::UsSsn => "us-ssn",
            VaultKind::UkNino => "uk-nino",
            VaultKind::Jwt => "jwt",
            VaultKind::AwsAccessKeyId => "aws-access-key-id",
            VaultKind::GitHubToken => "github-token",
            VaultKind::SlackToken => "slack-token",
            VaultKind::PrivateKeyHeader => "private-key-header",
            VaultKind::Iban => "iban",
            VaultKind::BtcAddress => "btc-address",
            VaultKind::EthAddress => "eth-address",
        }
    }
}

/// How strongly a span was verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validation {
    /// A checksum or issuing-authority rule passed
    /// (Luhn, mod-97, Base58Check, Bech32, SSA/NINO rules,
    /// JWT header structure).
    Validated,
    /// Shape matches but no checksum exists or was
    /// verified (token prefixes, Ethereum case pattern).
    ShapeOnly,
}

/// One detected span. Byte range into the original text;
/// the matched value is never included. `detail` is a
/// content-free qualifier (card brand, JWT alg, address
/// form) — never part of the value itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultSpan {
    pub kind: VaultKind,
    pub start: usize,
    pub end: usize,
    pub validation: Validation,
    pub detail: &'static str,
}

impl VaultSpan {
    pub fn byte_len(&self) -> usize {
        // Forged spans (end < start) report 0, never panic
        // in debug or wrap in release.
        self.end.saturating_sub(self.start)
    }
}

/// A redaction plan: the spans a tokenisation would
/// replace. Carries no values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactionPlan {
    pub spans: Vec<VaultSpan>,
}

impl RedactionPlan {
    pub fn count(&self, kind: VaultKind) -> usize {
        self.spans.iter().filter(|s| s.kind == kind).count()
    }
    pub fn total(&self) -> usize {
        self.spans.len()
    }
    pub fn summary(&self) -> String {
        if self.spans.is_empty() {
            return "redaction plan: nothing detected".to_string();
        }
        let parts: Vec<String> = VaultKind::ALL
            .iter()
            .filter(|k| self.count(**k) > 0)
            .map(|k| format!("{}×{}", k.label(), self.count(*k)))
            .collect();
        format!(
            "redaction plan: {} span{} ({})",
            self.spans.len(),
            if self.spans.len() == 1 { "" } else { "s" },
            parts.join(", ")
        )
    }
}

/// One vault record. Deliberately contains no original
/// value (see module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultEntry {
    pub token: String,
    pub kind: VaultKind,
    pub byte_len: usize,
    pub fingerprint_fnv1a64: u64,
    pub fingerprint_crc32: u32,
    pub validation: Validation,
    pub detail: &'static str,
}

/// Tokenised text plus its vault. The text is verified
/// non-sensitive-looking before this is returned.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenizedText {
    pub text: String,
    pub vault: Vec<VaultEntry>,
    pub plan: RedactionPlan,
}

/// Hand-written `Debug`: tokenised text is clipboard
/// content and must not ride a `{:?}` into logs.
impl std::fmt::Debug for TokenizedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenizedText")
            .field("text_bytes", &self.text.len())
            .field("vault_entries", &self.vault.len())
            .field("plan", &self.plan)
            .finish()
    }
}

fn fingerprint(value: &str) -> (u64, u32) {
    (fnv1a64(value.as_bytes()), crc32(value.as_bytes()))
}

// ---------------------------------------------------------------------
// SHA-256 (needed for Base58Check double-SHA-256; no deps)
// ---------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 digest. Implemented here (no new dependencies)
/// for Base58Check verification; tested against the
/// standard "abc" vector.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for block in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, value) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------
// Base58Check and Bech32 (Bitcoin address validation)
// ---------------------------------------------------------------------

const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_decode(input: &str) -> Option<Vec<u8>> {
    let mut bytes: Vec<u8> = vec![0];
    for c in input.bytes() {
        let value = BASE58_ALPHABET.iter().position(|&a| a == c)? as u32;
        let mut carry = value;
        for byte in bytes.iter_mut().rev() {
            carry += 58 * u32::from(*byte);
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_ones = input.bytes().take_while(|&b| b == b'1').count();
    let mut out = vec![0u8; leading_ones];
    // The seed zero byte is only real if the value is zero.
    let body: &[u8] = if bytes.iter().all(|&b| b == 0) {
        &[]
    } else {
        &bytes
    };
    out.extend_from_slice(body);
    Some(out)
}

/// Validate a legacy/P2SH Bitcoin address by Base58Check:
/// 1 version byte + 20 payload bytes + 4 checksum bytes
/// (first 4 of double-SHA-256). Returns the form label.
pub fn btc_base58check_form(address: &str) -> Option<&'static str> {
    if !(26..=35).contains(&address.len()) {
        return None;
    }
    let decoded = base58_decode(address)?;
    if decoded.len() != 25 {
        return None;
    }
    let (payload, checksum) = decoded.split_at(21);
    let digest = sha256(&sha256(payload));
    if digest[..4] != checksum[..] {
        return None;
    }
    match payload[0] {
        0x00 => Some("p2pkh"),
        0x05 => Some("p2sh"),
        0x6f => Some("testnet-p2pkh"),
        0xc4 => Some("testnet-p2sh"),
        _ => None,
    }
}

const BECH32_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GENERATORS: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &value in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(value);
        for (i, generator) in GENERATORS.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= generator;
            }
        }
    }
    chk
}

/// Validate a Bech32 (BIP-173) SegWit address: hrp `bc` or
/// `tb`, separator `1`, data part with a valid polymod
/// checksum. Returns the form label.
pub fn btc_bech32_form(address: &str) -> Option<&'static str> {
    let lower = address.to_ascii_lowercase();
    if lower != address && address.to_ascii_uppercase() != address {
        return None; // mixed case is invalid Bech32
    }
    let (hrp, data) = lower.rsplit_once('1')?;
    if hrp != "bc" && hrp != "tb" {
        return None;
    }
    if data.len() < 6 || lower.len() > 90 {
        return None;
    }
    let mut values: Vec<u8> = Vec::new();
    for c in hrp.bytes() {
        values.push(c >> 5);
    }
    values.push(0);
    for c in hrp.bytes() {
        values.push(c & 31);
    }
    for c in data.bytes() {
        values.push(BECH32_CHARSET.iter().position(|&a| a == c)? as u8);
    }
    if bech32_polymod(&values) != 1 {
        return None;
    }
    // First data value is the witness version (0 = 'q').
    match data.as_bytes().first() {
        Some(b'q') => Some(if hrp == "bc" {
            "segwit-v0"
        } else {
            "testnet-segwit-v0"
        }),
        Some(b'p') => Some(if hrp == "bc" {
            "taproot-v1"
        } else {
            "testnet-taproot-v1"
        }),
        _ => Some("segwit-future"),
    }
}

// ---------------------------------------------------------------------
// Individual detectors
// ---------------------------------------------------------------------

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, &d) in digits.iter().rev().enumerate() {
        let mut value = u32::from(d - b'0');
        if i % 2 == 1 {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
    }
    sum % 10 == 0
}

/// Card brand from the issuer identification number.
pub fn card_brand(digits: &str) -> &'static str {
    let prefix = |n: usize| -> u32 {
        digits
            .get(..n)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0)
    };
    if digits.starts_with('4') {
        "visa"
    } else if (51..=55).contains(&prefix(2)) || (2221..=2720).contains(&prefix(4)) {
        "mastercard"
    } else if digits.starts_with("34") || digits.starts_with("37") {
        "amex"
    } else if digits.starts_with("6011")
        || digits.starts_with("65")
        || (644..=649).contains(&prefix(3))
    {
        "discover"
    } else if (300..=305).contains(&prefix(3))
        || digits.starts_with("36")
        || digits.starts_with("38")
    {
        "diners"
    } else if (3528..=3589).contains(&prefix(4)) {
        "jcb"
    } else if digits.starts_with("62") {
        "unionpay"
    } else {
        "unknown-brand"
    }
}

/// SSA validity rules for a dashed SSN's three parts.
pub fn ssn_parts_valid(area: u32, group: u32, serial: u32) -> bool {
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// HMRC prefix rules for a UK National Insurance number
/// (compact, uppercase, suffix included).
pub fn nino_valid(compact: &str) -> bool {
    let b = compact.as_bytes();
    if b.len() != 9 {
        return false;
    }
    let (first, second) = (b[0] as char, b[1] as char);
    if !first.is_ascii_uppercase() || !second.is_ascii_uppercase() {
        return false;
    }
    if "DFIQUV".contains(first) || "DFIOQUV".contains(second) {
        return false;
    }
    if ["BG", "GB", "NK", "KN", "TN", "NT", "ZZ"].contains(&&compact[..2]) {
        return false;
    }
    if !b[2..8].iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    matches!(b[8] as char, 'A'..='D')
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = input.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        for &c in chunk {
            acc = (acc << 6) | value(c)?;
        }
        let bits = chunk.len() * 6;
        acc <<= 24 - bits;
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Extract the `alg` value from a JWT header segment.
/// Returns a static label for known algorithms. The
/// decoded header must be exactly one JSON object with
/// no duplicate keys and a string `alg` member: a
/// substring search labelled malformed headers
/// (`{"alg":"HS256" garbage`), duplicate-`alg` headers,
/// and `alg` text inside another member's string value
/// as validated, which is a false-ready label.
pub fn jwt_alg_label(header_segment: &str) -> Option<&'static str> {
    if header_segment.len() > 4096 {
        return None;
    }
    let decoded = base64url_decode(header_segment)?;
    let text = String::from_utf8(decoded).ok()?;
    let alg = parse_jwt_header_alg(&text)?;
    Some(match alg.as_str() {
        "HS256" => "HS256",
        "HS384" => "HS384",
        "HS512" => "HS512",
        "RS256" => "RS256",
        "RS384" => "RS384",
        "RS512" => "RS512",
        "ES256" => "ES256",
        "ES384" => "ES384",
        "ES512" => "ES512",
        "PS256" => "PS256",
        "EdDSA" => "EdDSA",
        "none" => "none",
        _ => "other-alg",
    })
}

/// Strict-enough JSON object scan for a JWT header:
/// string keys (no duplicates), any JSON value (nested
/// values skipped structurally), nothing after the
/// closing brace. Returns the `alg` string value.
fn parse_jwt_header_alg(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    fn skip_ws(bytes: &[u8], pos: &mut usize) {
        while matches!(bytes.get(*pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            *pos += 1;
        }
    }
    fn parse_string(text: &str, pos: &mut usize) -> Option<String> {
        let bytes = text.as_bytes();
        if bytes.get(*pos) != Some(&b'"') {
            return None;
        }
        *pos += 1;
        let mut out = String::new();
        loop {
            let c = *bytes.get(*pos)?;
            *pos += 1;
            match c {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *bytes.get(*pos)?;
                    *pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = text.get(*pos..*pos + 4)?;
                            let code = u32::from_str_radix(hex, 16).ok()?;
                            out.push(char::from_u32(code)?);
                            *pos += 4;
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => {
                    // Copy the whole UTF-8 char.
                    let rest = &text[*pos - 1..];
                    let ch = rest.chars().next()?;
                    out.push(ch);
                    *pos += ch.len_utf8() - 1;
                }
            }
        }
    }
    fn skip_value(text: &str, pos: &mut usize, depth: usize) -> Option<()> {
        if depth > 16 {
            return None;
        }
        let bytes = text.as_bytes();
        skip_ws(bytes, pos);
        match bytes.get(*pos)? {
            b'"' => parse_string(text, pos).map(|_| ()),
            b'{' => {
                *pos += 1;
                skip_ws(bytes, pos);
                if bytes.get(*pos) == Some(&b'}') {
                    *pos += 1;
                    return Some(());
                }
                loop {
                    skip_ws(bytes, pos);
                    parse_string(text, pos)?;
                    skip_ws(bytes, pos);
                    if bytes.get(*pos) != Some(&b':') {
                        return None;
                    }
                    *pos += 1;
                    skip_value(text, pos, depth + 1)?;
                    skip_ws(bytes, pos);
                    match bytes.get(*pos)? {
                        b',' => *pos += 1,
                        b'}' => {
                            *pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                *pos += 1;
                skip_ws(bytes, pos);
                if bytes.get(*pos) == Some(&b']') {
                    *pos += 1;
                    return Some(());
                }
                loop {
                    skip_value(text, pos, depth + 1)?;
                    skip_ws(bytes, pos);
                    match bytes.get(*pos)? {
                        b',' => *pos += 1,
                        b']' => {
                            *pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b't' => text[*pos..].starts_with("true").then(|| *pos += 4),
            b'f' => text[*pos..].starts_with("false").then(|| *pos += 5),
            b'n' => text[*pos..].starts_with("null").then(|| *pos += 4),
            b'-' | b'0'..=b'9' => {
                let start = *pos;
                while matches!(
                    bytes.get(*pos),
                    Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                ) {
                    *pos += 1;
                }
                (*pos > start).then_some(())
            }
            _ => None,
        }
    }
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let mut seen: Vec<String> = Vec::new();
    let mut alg: Option<String> = None;
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) == Some(&b'}') {
        pos += 1;
    } else {
        loop {
            skip_ws(bytes, &mut pos);
            let key = parse_string(text, &mut pos)?;
            if seen.contains(&key) {
                return None;
            }
            seen.push(key.clone());
            skip_ws(bytes, &mut pos);
            if bytes.get(pos) != Some(&b':') {
                return None;
            }
            pos += 1;
            skip_ws(bytes, &mut pos);
            if key == "alg" {
                alg = Some(parse_string(text, &mut pos)?);
            } else {
                skip_value(text, &mut pos, 0)?;
            }
            skip_ws(bytes, &mut pos);
            match bytes.get(pos)? {
                b',' => pos += 1,
                b'}' => {
                    pos += 1;
                    break;
                }
                _ => return None,
            }
        }
    }
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return None;
    }
    alg
}

const IBAN_LENGTHS: &[(&str, usize)] = &[
    ("DE", 22),
    ("GB", 22),
    ("FR", 27),
    ("ES", 24),
    ("IT", 27),
    ("NL", 18),
    ("CH", 21),
    ("BE", 16),
    ("AT", 20),
    ("PL", 28),
    ("SE", 24),
    ("NO", 15),
    ("DK", 18),
    ("FI", 18),
    ("IE", 22),
    ("PT", 25),
    ("CZ", 24),
    ("HU", 28),
];

/// ISO 13616 mod-97 validation for a compact IBAN.
pub fn iban_valid(compact: &str) -> bool {
    let b = compact.as_bytes();
    if !(15..=34).contains(&b.len()) {
        return false;
    }
    if !b[0].is_ascii_uppercase() || !b[1].is_ascii_uppercase() {
        return false;
    }
    if !b[2].is_ascii_digit() || !b[3].is_ascii_digit() {
        return false;
    }
    if !b.iter().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    if let Some(&(_, expected)) = IBAN_LENGTHS.iter().find(|(cc, _)| *cc == &compact[..2]) {
        if b.len() != expected {
            return false;
        }
    }
    // Rearranged: BBAN + country + check digits, letters
    // become two digits (A=10..Z=35), mod 97 must be 1.
    let mut remainder: u32 = 0;
    for &c in b[4..].iter().chain(b[..4].iter()) {
        if c.is_ascii_digit() {
            remainder = (remainder * 10 + u32::from(c - b'0')) % 97;
        } else {
            let value = u32::from(c - b'A') + 10;
            remainder = (remainder * 100 + value) % 97;
        }
    }
    remainder == 1
}

/// Keccak-256 (original Keccak pad10*1 with domain byte
/// 0x01, *not* FIPS SHA3-256's 0x06), dependency-free.
/// Rate 1088 bits, capacity 512, Keccak-f[1600] with 24
/// rounds. Input length is the caller's responsibility to
/// bound; this hashes whatever slice it is given in
/// rate-sized blocks without extra allocation.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    // Rho rotation offsets indexed [x][y].
    const RHO: [[u32; 5]; 5] = [
        [0, 36, 3, 41, 18],
        [1, 44, 10, 45, 2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14],
    ];
    fn permute(state: &mut [u64; 25]) {
        for &rc in &RC {
            // Theta.
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    state[x + 5 * y] ^= d;
                }
            }
            // Rho + Pi.
            let mut b = [0u64; 25];
            for x in 0..5 {
                for y in 0..5 {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = state[x + 5 * y].rotate_left(RHO[x][y]);
                }
            }
            // Chi.
            for y in 0..5 {
                for x in 0..5 {
                    state[x + 5 * y] =
                        b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
                }
            }
            // Iota.
            state[0] ^= rc;
        }
    }
    let mut state = [0u64; 25];
    let mut chunks = data.chunks_exact(RATE);
    for chunk in &mut chunks {
        for (i, lane) in chunk.chunks_exact(8).enumerate() {
            state[i] ^= u64::from_le_bytes(lane.try_into().expect("8-byte lane"));
        }
        permute(&mut state);
    }
    // Final block: remainder, domain byte 0x01, last-bit pad.
    let rest = chunks.remainder();
    let mut block = [0u8; RATE];
    block[..rest.len()].copy_from_slice(rest);
    block[rest.len()] = 0x01;
    block[RATE - 1] |= 0x80;
    for (i, lane) in block.chunks_exact(8).enumerate() {
        state[i] ^= u64::from_le_bytes(lane.try_into().expect("8-byte lane"));
    }
    permute(&mut state);
    let mut out = [0u8; 32];
    for (i, lane) in state[..4].iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// Render an Ethereum address in EIP-55 checksummed form.
/// Accepts `0x` + 40 hex digits in any case; anything else
/// is `None`. The address is a public identifier, so
/// rendering it is not a disclosure; callers must still not
/// use this to *reveal* a masked sensitive entry.
pub fn eth_checksummed(address: &str) -> Option<String> {
    let hex = address.strip_prefix("0x")?;
    if hex.len() != 40 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if c.is_ascii_alphabetic() && nibble >= 8 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// True only when `address` is mixed-case *and* exactly
/// matches its EIP-55 checksummed rendering. All-lower and
/// all-upper addresses carry no checksum, so they return
/// `false` here (unverifiable, not invalid); use
/// [`eth_address_case`] to tell the shapes apart.
pub fn eth_checksum_valid(address: &str) -> bool {
    match eth_address_case(address) {
        Some("mixed-case-claimed-checksum") => {
            eth_checksummed(address).is_some_and(|rendered| rendered == address)
        }
        _ => false,
    }
}

/// Ethereum address case classification. Mixed case
/// *claims* an EIP-55 checksum; [`eth_checksum_valid`]
/// verifies the claim.
pub fn eth_address_case(address: &str) -> Option<&'static str> {
    let hex = address.strip_prefix("0x")?;
    if hex.len() != 40 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let has_lower = hex.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = hex.bytes().any(|c| c.is_ascii_uppercase());
    Some(match (has_lower, has_upper) {
        (true, true) => "mixed-case-claimed-checksum",
        (true, false) => "lowercase",
        (false, true) => "uppercase",
        (false, false) => "digits-only",
    })
}

// ---------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------

fn is_boundary(text: &str, at: usize) -> bool {
    // Callers may probe arbitrary byte offsets; an offset
    // inside a multibyte char is not a boundary, and
    // slicing there would panic.
    match text.get(..at) {
        Some(head) => head
            .chars()
            .next_back()
            .map(|c| !c.is_alphanumeric())
            .unwrap_or(true),
        None => false,
    }
}

fn scan_digit_groups(text: &str, spans: &mut Vec<VaultSpan>) {
    // Runs of digits with single space/dash/colon or
    // line-break (LF/CRLF) separators: payment cards
    // (13-19 digits, Luhn) and
    // dashed SSNs. Colon grouping (`4111:1111:…`) is the
    // same card; the group-shape rule below keeps times
    // and dates from counting.
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() || !is_boundary(text, i) {
            i += 1;
            continue;
        }
        let start = i;
        let mut end = i;
        while end < bytes.len()
            && (bytes[end].is_ascii_digit()
                || (matches!(bytes[end], b' ' | b'-' | b':' | b'\t' | b'\n' | b'\r')
                    && end + 1 < bytes.len()
                    && (bytes[end + 1].is_ascii_digit()
                        // Two-character separators (double
                        // space, CRLF) are one group break.
                        || (matches!(bytes[end + 1], b' ' | b'\n' | b'\r')
                            && end + 2 < bytes.len()
                            && bytes[end + 2].is_ascii_digit()))))
        {
            end += 1;
        }
        let run = &text[start..end];
        let digits: String = run.chars().filter(|c| c.is_ascii_digit()).collect();
        // Dashed SSN shape ddd-dd-dddd exactly.
        let parts: Vec<&str> = run
            .split(['-', ' ', '\t', '\n', '\r'])
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() == 3
            && parts[0].len() == 3
            && parts[1].len() == 2
            && parts[2].len() == 4
            && parts.iter().all(|p| p.bytes().all(|c| c.is_ascii_digit()))
        {
            let area: u32 = parts[0].parse().unwrap_or(0);
            let group: u32 = parts[1].parse().unwrap_or(0);
            let serial: u32 = parts[2].parse().unwrap_or(0);
            if ssn_parts_valid(area, group, serial) {
                spans.push(VaultSpan {
                    kind: VaultKind::UsSsn,
                    start,
                    end,
                    validation: Validation::Validated,
                    detail: "dashed",
                });
            }
        } else if (13..=19).contains(&digits.len())
            && luhn_valid(digits.as_bytes())
            // Reject runs that are really dates/times glued
            // together: a card run's groups are 4-6 digits
            // or one compact group.
            && run
                .split([' ', '-', ':', '\t', '\n', '\r'])
                .filter(|g| !g.is_empty())
                .all(|g| g.len() >= 2)
        {
            spans.push(VaultSpan {
                kind: VaultKind::PaymentCard,
                start,
                end,
                validation: Validation::Validated,
                detail: card_brand(&digits),
            });
        }
        i = end.max(i + 1);
    }
}

fn scan_tokens(text: &str, spans: &mut Vec<VaultSpan>) {
    // Whitespace/delimiter-delimited tokens for the
    // prefix/shape detectors.
    let mut start: Option<usize> = None;
    let emit = |from: usize, to: usize, spans: &mut Vec<VaultSpan>| {
        // Trim trailing sentence punctuation from the token.
        let mut end = to;
        while end > from
            && matches!(
                text.as_bytes()[end - 1],
                b'.' | b',' | b';' | b':' | b'!' | b'?'
            )
        {
            end -= 1;
        }
        if end > from {
            classify_token(&text[from..end], from, end, spans);
        }
    };
    for (i, c) in text.char_indices() {
        let delimiter = c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ','
                    | ';'
                    | '|'
                    | '='
                    // Label/URL punctuation: `token:ghp_…`,
                    // `?t=ghp_…`, `&t=ghp_…` carry the same
                    // credential as the bare token. No
                    // classified shape contains these.
                    | ':'
                    | '?'
                    | '&'
                    | '/'
            );
        if delimiter {
            if let Some(s) = start.take() {
                emit(s, i, spans);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        emit(s, text.len(), spans);
    }
}

fn classify_token(token: &str, start: usize, end: usize, spans: &mut Vec<VaultSpan>) {
    let push = |spans: &mut Vec<VaultSpan>, kind, validation, detail| {
        spans.push(VaultSpan {
            kind,
            start,
            end,
            validation,
            detail,
        });
    };
    // JWT: three base64url segments, header decodes to a
    // JSON object with an alg.
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() == 3
        && segments.iter().all(|s| s.len() >= 8)
        && segments.iter().all(|s| {
            s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'=')
        })
    {
        if let Some(alg) = jwt_alg_label(segments[0]) {
            push(spans, VaultKind::Jwt, Validation::Validated, alg);
            return;
        }
    }
    // AWS access key id.
    if token.len() == 20
        && ["AKIA", "ASIA", "ABIA", "ACCA"]
            .iter()
            .any(|p| token.starts_with(p))
        && token
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        push(
            spans,
            VaultKind::AwsAccessKeyId,
            Validation::ShapeOnly,
            "access-key-id",
        );
        return;
    }
    // GitHub tokens.
    if (["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .iter()
        .any(|p| token.starts_with(p))
        && token.len() >= 40
        && token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_'))
        || (token.starts_with("github_pat_")
            && token.len() >= 60
            && token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_'))
    {
        push(
            spans,
            VaultKind::GitHubToken,
            Validation::ShapeOnly,
            "personal-access-token",
        );
        return;
    }
    // Slack tokens.
    if token.len() >= 20
        && token.starts_with("xox")
        && matches!(
            token.as_bytes().get(3),
            Some(b'b' | b'a' | b'p' | b'r' | b's')
        )
        && token.as_bytes().get(4) == Some(&b'-')
    {
        push(
            spans,
            VaultKind::SlackToken,
            Validation::ShapeOnly,
            "workspace-token",
        );
        return;
    }
    // UK NINO (compact).
    let upper = token.to_ascii_uppercase();
    if nino_valid(&upper) && token.bytes().all(|c| c.is_ascii_alphanumeric()) {
        push(spans, VaultKind::UkNino, Validation::Validated, "compact");
        return;
    }
    // IBAN (compact).
    if iban_valid(&upper) && token.bytes().all(|c| c.is_ascii_alphanumeric()) {
        push(spans, VaultKind::Iban, Validation::Validated, "compact");
        return;
    }
    // Bitcoin addresses.
    if let Some(form) = btc_bech32_form(token) {
        push(spans, VaultKind::BtcAddress, Validation::Validated, form);
        return;
    }
    if let Some(form) = btc_base58check_form(token) {
        push(spans, VaultKind::BtcAddress, Validation::Validated, form);
        return;
    }
    // Ethereum address. A mixed-case address whose EIP-55
    // checksum verifies is Validated; a mixed-case address
    // whose checksum fails is still reported (it is
    // address-shaped and may be a typo'd real address) but
    // labelled, never upgraded.
    if let Some(case) = eth_address_case(token) {
        if eth_checksum_valid(token) {
            push(
                spans,
                VaultKind::EthAddress,
                Validation::Validated,
                "eip55-checksum",
            );
        } else if case == "mixed-case-claimed-checksum" {
            push(
                spans,
                VaultKind::EthAddress,
                Validation::ShapeOnly,
                "eip55-checksum-invalid",
            );
        } else {
            push(spans, VaultKind::EthAddress, Validation::ShapeOnly, case);
        }
    }
}

fn scan_spaced_nino(text: &str, spans: &mut Vec<VaultSpan>) {
    // "AB 12 34 56 C" — 13 chars with fixed space slots.
    let bytes = text.as_bytes();
    if bytes.len() < 13 {
        return;
    }
    for start in 0..=bytes.len() - 13 {
        if !is_boundary(text, start) {
            continue;
        }
        // Fixed-width window: skip offsets where either end
        // splits a multibyte char instead of panicking.
        let Some(window) = text.get(start..start + 13) else {
            continue;
        };
        let wb = window.as_bytes();
        if !matches!(wb[2], b' ' | b'-' | b'\t')
            || wb[5] != wb[2]
            || wb[8] != wb[2]
            || wb[11] != wb[2]
        {
            continue;
        }
        let compact: String = window
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '.' | '\t'))
            .collect();
        if nino_valid(&compact.to_ascii_uppercase()) {
            spans.push(VaultSpan {
                kind: VaultKind::UkNino,
                start,
                end: start + 13,
                validation: Validation::Validated,
                detail: "spaced",
            });
        }
    }
}

fn scan_spaced_iban(text: &str, spans: &mut Vec<VaultSpan>) {
    // Groups of four separated by single spaces (or
    // line breaks, LF/CRLF), starting CCdd. Consume the
    // longest run that validates.
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let candidate_start = bytes[i].is_ascii_uppercase()
            && bytes[i + 1].is_ascii_uppercase()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && is_boundary(text, i);
        if !candidate_start {
            i += 1;
            continue;
        }
        // An IBAN is at most 34 compact characters
        // (~42 spaced, ~50 CRLF-grouped). Consuming an
        // unbounded alphanumeric run and shrinking it
        // group by group was quadratic on entry-sized
        // input.
        let limit = (i + 56).min(bytes.len());
        let mut end = i;
        while end < limit
            && (bytes[end].is_ascii_alphanumeric()
                || (matches!(bytes[end], b' ' | b'-' | b'.' | b'\t' | b'\n' | b'\r')
                    && end + 1 < bytes.len()
                    && (bytes[end + 1].is_ascii_alphanumeric()
                        // CRLF / double separator is one
                        // group break; mod-97 decides.
                        || (matches!(bytes[end + 1], b' ' | b'\n' | b'\r')
                            && end + 2 < bytes.len()
                            && bytes[end + 2].is_ascii_alphanumeric()))))
        {
            end += 1;
        }
        // Try shrinking from the right until mod-97 passes
        // (trailing words may have been swallowed).
        let mut found = None;
        let mut try_end = end;
        while try_end > i + 14 {
            let compact: String = text[i..try_end]
                .chars()
                .filter(|c| !matches!(c, ' ' | '-' | '.' | '\t' | '\n' | '\r'))
                .collect::<String>()
                .to_ascii_uppercase();
            if text[i..try_end].contains([' ', '-', '.', '\t', '\n', '\r']) && iban_valid(&compact)
            {
                found = Some(try_end);
                break;
            }
            // Step back to the previous group boundary.
            match text[i..try_end].rfind([' ', '-', '.', '\t', '\n', '\r']) {
                Some(space) => try_end = i + space,
                None => break,
            }
        }
        if let Some(found_end) = found {
            spans.push(VaultSpan {
                kind: VaultKind::Iban,
                start: i,
                end: found_end,
                validation: Validation::Validated,
                detail: "spaced",
            });
            i = found_end;
        } else {
            i += 1;
        }
    }
}

fn scan_private_key_headers(text: &str, spans: &mut Vec<VaultSpan>) {
    let mut search_from = 0usize;
    while let Some(at) = text[search_from..].find("-----BEGIN ") {
        let start = search_from + at;
        if let Some(close) = text[start..].find("PRIVATE KEY-----") {
            let header_end = start + close + "PRIVATE KEY-----".len();
            // The armour label between BEGIN and PRIVATE KEY
            // is short (RSA/EC/OPENSSH/empty).
            if header_end - start <= 40 {
                // Span the whole block, body included:
                // tokenising only the header left the base64
                // key body in the "cleaned" output, and the
                // sensitivity backstop no longer fired once
                // the BEGIN line was gone. A truncated block
                // (no END line) spans to the end of text.
                let end = match text[header_end..].find("-----END ") {
                    Some(end_at) => {
                        let end_start = header_end + end_at;
                        match text[end_start..].find("PRIVATE KEY-----") {
                            Some(end_close) => end_start + end_close + "PRIVATE KEY-----".len(),
                            None => text.len(),
                        }
                    }
                    None => text.len(),
                };
                spans.push(VaultSpan {
                    kind: VaultKind::PrivateKeyHeader,
                    start,
                    end,
                    validation: Validation::Validated,
                    detail: "armour-block",
                });
                search_from = end;
                continue;
            }
            search_from = header_end;
        } else {
            break;
        }
    }
}

/// Scan text for vault-detectable spans. Returns spans and
/// kinds only — never matched values — so the plan is safe
/// to log. Oversized text is refused.
pub fn scan_text(text: &str) -> Result<RedactionPlan, String> {
    if text.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "text is {} bytes; the limit is {MAX_ENTRY_BYTES}",
            text.len()
        ));
    }
    let mut spans: Vec<VaultSpan> = Vec::new();
    scan_digit_groups(text, &mut spans);
    scan_tokens(text, &mut spans);
    scan_spaced_nino(text, &mut spans);
    scan_spaced_iban(text, &mut spans);
    scan_private_key_headers(text, &mut spans);
    // Resolve overlaps: earliest start wins, longest span
    // wins ties, validated beats shape-only on full ties.
    spans.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(b.end.cmp(&a.end))
            .then(match (a.validation, b.validation) {
                (Validation::Validated, Validation::ShapeOnly) => std::cmp::Ordering::Less,
                (Validation::ShapeOnly, Validation::Validated) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            })
    });
    let mut kept: Vec<VaultSpan> = Vec::new();
    for span in spans {
        if kept
            .last()
            .map(|k: &VaultSpan| span.start < k.end)
            .unwrap_or(false)
        {
            continue;
        }
        kept.push(span);
    }
    if kept.len() > MAX_VAULT_SPANS {
        return Err(format!(
            "detected {} spans; the limit is {MAX_VAULT_SPANS}",
            kept.len()
        ));
    }
    Ok(RedactionPlan { spans: kept })
}

/// Redaction plan for one entry. Effective-sensitive
/// entries are refused (see module docs): a plan over a
/// secret entry would still confirm shapes inside it.
pub fn redaction_plan_for_entry(entry: &Entry) -> Result<RedactionPlan, String> {
    // Length first: an over-cap hand-built entry is
    // refused from its size, never scanned whole.
    if entry.text.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "text is {} bytes; the limit is {MAX_ENTRY_BYTES}",
            entry.text.len()
        ));
    }
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are not scanned for redaction plans".into());
    }
    scan_text(&entry.text)
}

/// Replace every detected span in `text` with a vault
/// token (`{{vault:<kind>:<n>}}`). The vault records no
/// original values. Refused when sensitive-looking
/// material remains outside the detected spans.
pub fn tokenize_text(text: &str) -> Result<TokenizedText, String> {
    let plan = scan_text(text)?;
    let mut out = String::with_capacity(text.len());
    let mut vault = Vec::with_capacity(plan.spans.len());
    let mut cursor = 0usize;
    for (index, span) in plan.spans.iter().enumerate() {
        out.push_str(&text[cursor..span.start]);
        let token = format!("{{{{vault:{}:{}}}}}", span.kind.label(), index + 1);
        out.push_str(&token);
        let (fnv, crc) = fingerprint(&text[span.start..span.end]);
        vault.push(VaultEntry {
            token,
            kind: span.kind,
            byte_len: span.byte_len(),
            fingerprint_fnv1a64: fnv,
            fingerprint_crc32: crc,
            validation: span.validation,
            detail: span.detail,
        });
        cursor = span.end;
    }
    out.push_str(&text[cursor..]);
    // Backstop over the non-token remainder: our own
    // placeholders (`{{vault:private-key-header:1}}`) are
    // secret-shaped labels and must not trip the check,
    // but anything sensitive left outside the spans must.
    // Linear: the remainder is the non-span segments
    // joined by spaces (what removing each token from the
    // output produced), not a rescan/realloc per span.
    let mut remainder = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for span in &plan.spans {
        remainder.push_str(&text[cursor..span.start]);
        remainder.push(' ');
        cursor = span.end;
    }
    remainder.push_str(&text[cursor..]);
    if looks_sensitive(&remainder) {
        return Err(
            "refused: sensitive-looking material remains outside the detected spans; \
             not returned half-cleaned"
                .into(),
        );
    }
    Ok(TokenizedText {
        text: out,
        vault,
        plan,
    })
}

/// Tokenise one entry's text. Effective-sensitive entries
/// are refused, like every entry-level path in the crate.
pub fn tokenize_entry(entry: &Entry) -> Result<TokenizedText, String> {
    if entry.text.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "text is {} bytes; the limit is {MAX_ENTRY_BYTES}",
            entry.text.len()
        ));
    }
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never tokenised for sharing".into());
    }
    tokenize_text(&entry.text)
}

/// Restore tokenised text using caller-supplied originals
/// (`(token, original)` pairs from the caller's own
/// keeping). Every vault token must be supplied exactly
/// once, and each original must match the vault
/// fingerprint and length; a mismatch refuses the whole
/// restore rather than substituting a wrong value. The
/// restored text is the caller's own data and may look
/// sensitive — that is the point of restoring — so no
/// sensitivity check is applied to the result.
pub fn restore_text(
    tokenized: &TokenizedText,
    originals: &[(&str, &str)],
) -> Result<String, String> {
    // A forged vault is bounded like a real one: text and
    // span caps first, before any fingerprinting or
    // expansion (an over-cap vault previously restored
    // without bound).
    if tokenized.text.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "tokenised text is {} bytes; the limit is {MAX_ENTRY_BYTES}",
            tokenized.text.len()
        ));
    }
    if tokenized.vault.len() > MAX_VAULT_SPANS || originals.len() > MAX_VAULT_SPANS {
        return Err(format!(
            "vault has {} entries; the limit is {MAX_VAULT_SPANS}",
            tokenized.vault.len().max(originals.len())
        ));
    }
    // Duplicate vault tokens are ambiguous: one supplied
    // original must not satisfy two entries while an
    // unrelated extra original is silently ignored.
    {
        let mut seen = std::collections::HashSet::new();
        for entry in &tokenized.vault {
            if !seen.insert(entry.token.as_str()) {
                return Err(format!("duplicate vault token {}", entry.token));
            }
        }
        let mut supplied = std::collections::HashSet::new();
        for (token, _) in originals {
            if !supplied.insert(*token) || !seen.contains(token) {
                return Err(format!(
                    "supplied original for unknown or duplicate token {token}"
                ));
            }
        }
    }
    if originals.len() != tokenized.vault.len() {
        return Err(format!(
            "supplied {} originals for {} vault entries",
            originals.len(),
            tokenized.vault.len()
        ));
    }
    // Verify every supplied original against its vault
    // fingerprint before substituting anything.
    let mut verified: Vec<(&str, &str)> = Vec::with_capacity(tokenized.vault.len());
    for entry in &tokenized.vault {
        let supplied: Vec<&&str> = originals
            .iter()
            .filter(|(token, _)| *token == entry.token)
            .map(|(_, original)| original)
            .collect();
        if supplied.len() != 1 {
            return Err(format!(
                "vault token {} supplied {} times",
                entry.token,
                supplied.len()
            ));
        }
        let original = supplied[0];
        // Length before fingerprint: a forged byte_len /
        // oversized original is refused without hashing it.
        if entry.byte_len > MAX_ENTRY_BYTES || original.len() != entry.byte_len {
            return Err(format!(
                "original for {} does not match the vault fingerprint; refusing restore",
                entry.token
            ));
        }
        let (fnv, crc) = fingerprint(original);
        if fnv != entry.fingerprint_fnv1a64 || crc != entry.fingerprint_crc32 {
            return Err(format!(
                "original for {} does not match the vault fingerprint; refusing restore",
                entry.token
            ));
        }
        verified.push((entry.token.as_str(), original));
    }
    // Single pass over the tokenised text: substituted
    // originals are never rescanned, so an original that
    // itself contains token-shaped text restores verbatim.
    // A token-shaped placeholder with no vault entry is an
    // error, not silently left in place.
    let text = &tokenized.text;
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut restored = 0usize;
    while let Some(at) = text[cursor..].find("{{vault:") {
        let start = cursor + at;
        let Some(close) = text[start..].find("}}") else {
            return Err("unterminated vault token in text".into());
        };
        let token = &text[start..start + close + 2];
        let Some((_, original)) = verified.iter().find(|(t, _)| *t == token) else {
            return Err(format!("token {token} has no vault entry"));
        };
        // Restored text is an entry again: cap the output
        // during expansion, and stop at the vault size, so
        // a text repeating one token cannot expand without
        // bound before the final count check.
        if restored >= tokenized.vault.len()
            || out.len() + (start - cursor) + original.len() > MAX_ENTRY_BYTES
        {
            return Err("restored text exceeds the entry size limit".into());
        }
        out.push_str(&text[cursor..start]);
        out.push_str(original);
        cursor = start + close + 2;
        restored += 1;
    }
    if out.len() + (text.len() - cursor) > MAX_ENTRY_BYTES {
        return Err("restored text exceeds the entry size limit".into());
    }
    out.push_str(&text[cursor..]);
    if restored != tokenized.vault.len() {
        return Err(format!(
            "text contains {restored} vault tokens for {} vault entries",
            tokenized.vault.len()
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    fn kinds(plan: &RedactionPlan) -> Vec<VaultKind> {
        plan.spans.iter().map(|s| s.kind).collect()
    }

    #[test]
    fn sha256_known_vector() {
        let digest = sha256(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let empty: String = sha256(b"").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn card_luhn_and_brand() {
        let plan = scan_text("pay 4111 1111 1111 1111 or 378282246310005 today").unwrap();
        assert_eq!(
            kinds(&plan),
            vec![VaultKind::PaymentCard, VaultKind::PaymentCard]
        );
        assert_eq!(plan.spans[0].detail, "visa");
        assert_eq!(plan.spans[1].detail, "amex");
        // Luhn-invalid lookalike is not a card span.
        let plan = scan_text("order 4111 1111 1111 1112 shipped").unwrap();
        assert_eq!(plan.count(VaultKind::PaymentCard), 0);
        assert_eq!(card_brand("5500005555555559"), "mastercard");
        assert_eq!(card_brand("6011111111111117"), "discover");
    }

    #[test]
    fn ssn_validity_rules() {
        let plan = scan_text("ssn 078-05-1120 on file").unwrap();
        assert_eq!(kinds(&plan), vec![VaultKind::UsSsn]);
        // Area 666 and 900+ are never issued.
        assert_eq!(scan_text("x 666-05-1120 y").unwrap().total(), 0);
        assert_eq!(scan_text("x 900-05-1120 y").unwrap().total(), 0);
        assert_eq!(scan_text("x 078-00-1120 y").unwrap().total(), 0);
        assert!(ssn_parts_valid(1, 1, 1));
        assert!(!ssn_parts_valid(0, 1, 1));
    }

    #[test]
    fn nino_rules_compact_and_spaced() {
        let plan = scan_text("ni AB123456C and CE 98 76 54 D end").unwrap();
        assert_eq!(plan.count(VaultKind::UkNino), 2);
        // Forbidden prefixes / letters.
        assert!(!nino_valid("BG123456C"));
        assert!(!nino_valid("DA123456C"));
        assert!(!nino_valid("AO123456C"));
        assert!(!nino_valid("AB123456E"));
        assert!(nino_valid("AB123456A"));
        // Multibyte text must not panic the fixed-width
        // spaced-NINO window scan, and a real spaced NINO
        // after multibyte text is still found.
        let plan = scan_text("café ☕ résumé naïve façade").unwrap();
        assert_eq!(plan.count(VaultKind::UkNino), 0);
        let plan = scan_text("café CE 98 76 54 D").unwrap();
        assert_eq!(plan.count(VaultKind::UkNino), 1);
    }

    #[test]
    fn jwt_header_alg_decoded() {
        // {"alg":"HS256","typ":"JWT"} . {"sub":"123"} . sig
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signaturepart";
        let plan = scan_text(&format!("auth {jwt} done")).unwrap();
        assert_eq!(kinds(&plan), vec![VaultKind::Jwt]);
        assert_eq!(plan.spans[0].detail, "HS256");
        // Three dotted segments that are not a JWT header.
        let plan = scan_text("version aaaaaaaa.bbbbbbbb.cccccccc here").unwrap();
        assert_eq!(plan.count(VaultKind::Jwt), 0);
    }

    #[test]
    fn aws_github_slack_shapes() {
        let text = concat!(
            "key ",
            "AKIA",
            "IOSFODNN7",
            "EXAMPLE",
            " and ghp",
            "_1234567890abcdefghijklmnopqrstuvwxyz and xox",
            "b-123456789012-abcdefghijkl end"
        );
        let plan = scan_text(text).unwrap();
        assert_eq!(plan.count(VaultKind::AwsAccessKeyId), 1);
        assert_eq!(plan.count(VaultKind::GitHubToken), 1);
        assert_eq!(plan.count(VaultKind::SlackToken), 1);
    }

    #[test]
    fn iban_mod97_compact_and_spaced() {
        assert!(iban_valid("DE89370400440532013000"));
        assert!(!iban_valid("DE89370400440532013001"));
        let plan = scan_text("iban DE89 3704 0044 0532 0130 00 please").unwrap();
        assert_eq!(kinds(&plan), vec![VaultKind::Iban]);
        let plan = scan_text("iban DE89370400440532013000 please").unwrap();
        assert_eq!(kinds(&plan), vec![VaultKind::Iban]);
    }

    #[test]
    fn btc_addresses_checksum_validated() {
        // Genesis-block address (Base58Check) and the
        // BIP-173 example SegWit address.
        assert_eq!(
            btc_base58check_form("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            Some("p2pkh")
        );
        assert_eq!(
            btc_base58check_form("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
            None
        );
        assert_eq!(
            btc_bech32_form("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            Some("segwit-v0")
        );
        assert_eq!(
            btc_bech32_form("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"),
            None
        );
        let plan = scan_text("send to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa thanks").unwrap();
        assert_eq!(kinds(&plan), vec![VaultKind::BtcAddress]);
        assert_eq!(plan.spans[0].validation, Validation::Validated);
    }

    #[test]
    fn keccak256_known_vectors() {
        // Keccak-256("") and Keccak-256("abc") — distinct
        // from SHA3-256, which would differ in padding.
        let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex(keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        // Multi-block input (longer than the 136-byte rate)
        // must not panic and must differ from its prefix.
        let long = vec![b'a'; 500];
        assert_ne!(keccak256(&long), keccak256(&long[..136]));
        assert_eq!(keccak256(&long), keccak256(&long.clone()));
    }

    #[test]
    fn eth_eip55_checksum_validated() {
        // EIP-55 specification examples.
        for checksummed in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
            "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
        ] {
            assert!(eth_checksum_valid(checksummed), "{checksummed}");
            assert_eq!(
                eth_checksummed(&checksummed.to_ascii_lowercase()).as_deref(),
                Some(checksummed)
            );
            let plan = scan_text(&format!("wallet {checksummed} ok")).unwrap();
            assert_eq!(kinds(&plan), vec![VaultKind::EthAddress]);
            assert_eq!(plan.spans[0].validation, Validation::Validated);
            assert_eq!(plan.spans[0].detail, "eip55-checksum");
        }
        // One flipped case breaks the checksum: still a span,
        // labelled invalid, never Validated.
        let broken = "0xde0b295669a9FD93d5F28D9Ec85E40f4cb697BAe";
        assert!(!eth_checksum_valid(broken));
        let plan = scan_text(&format!("wallet {broken} ok")).unwrap();
        assert_eq!(plan.spans[0].validation, Validation::ShapeOnly);
        assert_eq!(plan.spans[0].detail, "eip55-checksum-invalid");
        // No checksum claimed: unverifiable, stays ShapeOnly.
        assert!(!eth_checksum_valid(
            "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"
        ));
        assert_eq!(
            eth_address_case("0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"),
            Some("lowercase")
        );
        assert_eq!(eth_address_case("0x1234"), None);
        assert_eq!(eth_checksummed("0x1234"), None);
        assert_eq!(
            eth_checksummed("de0b295669a9fd93d5f28d9ec85e40f4cb697bae"),
            None
        );
    }

    #[test]
    fn private_key_header_detected() {
        let plan = scan_text("-----BEGIN OPENSSH PRIVATE KEY-----\nabc").unwrap();
        assert_eq!(kinds(&plan), vec![VaultKind::PrivateKeyHeader]);
    }

    #[test]
    fn tokenize_and_restore_roundtrip() {
        let text = "ni AB123456C wallet 0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae end";
        let tokenized = tokenize_text(text).unwrap();
        assert_eq!(tokenized.vault.len(), 2);
        assert!(!tokenized.text.contains("AB123456C"));
        assert!(!tokenized.text.contains("0xde0b"));
        // Vault holds no originals.
        assert!(!format!("{:?}", tokenized.vault).contains("AB123456C"));
        let originals: Vec<(&str, &str)> = vec![
            (tokenized.vault[0].token.as_str(), "AB123456C"),
            (
                tokenized.vault[1].token.as_str(),
                "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae",
            ),
        ];
        assert_eq!(restore_text(&tokenized, &originals).unwrap(), text);
        // Wrong original refused by fingerprint.
        let wrong: Vec<(&str, &str)> = vec![
            (tokenized.vault[0].token.as_str(), "CD123456C"),
            (
                tokenized.vault[1].token.as_str(),
                "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae",
            ),
        ];
        assert!(restore_text(&tokenized, &wrong).is_err());
        // Missing original refused.
        assert!(restore_text(&tokenized, &originals[..1]).is_err());
    }

    #[test]
    fn tokenize_refuses_residual_sensitive() {
        // A password assignment is sensitive-shaped but not
        // a vault span; tokenising must refuse whole.
        let text = "ni AB123456C password: hunter2hunter2";
        assert!(tokenize_text(text).is_err());
    }

    #[test]
    fn tokenize_card_text_output_clean() {
        // Caller-held text with a card: output verified
        // clean, vault stores no card number.
        let tokenized = tokenize_text("card 4111 1111 1111 1111 expiry soon").unwrap();
        assert!(!tokenized.text.contains("4111"));
        assert!(!format!("{:?}", tokenized.vault).contains("4111"));
        assert_eq!(tokenized.vault[0].detail, "visa");
    }

    #[test]
    fn entry_paths_refuse_sensitive() {
        let secret = "ghp_1234567890abcdefghijklmnopqrstuv";
        let entry = Entry {
            id: 1,
            text: secret.into(),
            kind: classify(secret),
            pinned: false,
            created_unix: 0,
            source: Source::Captured,
            sensitive: false, // cleared flag; re-detection must win
            copy_count: 1,
        };
        assert!(redaction_plan_for_entry(&entry).is_err());
        assert!(tokenize_entry(&entry).is_err());
    }
}
