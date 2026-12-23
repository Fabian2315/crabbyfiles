//! TLS 1.3 client core (RFC 8446) and X.509 certificate parsing,
//! implemented by us from the specifications. The cryptographic
//! primitives it calls (hashes, AEADs, X25519, Ed25519) are the
//! audited pure-Rust crates behind [`crate::crypto`]/[`crate::aes`]/
//! [`crate::verify`] since ADR 0002; the TLS protocol and X.509
//! code itself is still ours (rustls migration is step 2 in
//! docs/DEPENDENCY_AUDIT.md).
//!
//! What is here:
//! - Record layer encode/decode with length limits.
//! - ClientHello construction: X25519 and secp256r1 key shares,
//!   `supported_versions`, `supported_groups`, `signature_algorithms`,
//!   SNI, ALPN, `psk_key_exchange_modes`, and all three TLS 1.3 cipher
//!   suites (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
//!   `TLS_CHACHA20_POLY1305_SHA256`).
//! - ServerHello parsing and HelloRetryRequest handling: a retry for
//!   the other supported group is answered with a second ClientHello
//!   (cookie echoed when present), with the transcript replaced by
//!   the synthetic `message_hash` message per RFC 8446 §4.4.1.
//! - The full key schedule, hash-agile over SHA-256 / SHA-384:
//!   HKDF-Extract / HKDF-Expand-Label / Derive-Secret, early /
//!   handshake / master secrets, handshake and application traffic
//!   secrets, traffic key+IV derivation, Finished key and verify_data.
//! - AEAD record protection (AES-GCM or ChaCha20-Poly1305, per the
//!   negotiated suite) with per-record sequence-number nonces and
//!   inner content-type handling.
//! - Handshake message framing plus Certificate / CertificateVerify /
//!   Finished body parsers.
//! - X.509 DER parsing: TBSCertificate fields, issuer/subject names,
//!   validity, subjectPublicKeyInfo algorithm, SAN dNSName / iPAddress,
//!   basicConstraints; hostname verification against SANs.
//!
//! Chain building, CertificateVerify verification, and the socket
//! driver live in [`crate::tls_client`]. What is NOT here:
//! - PSK resumption / 0-RTT, client authentication, and groups other
//!   than X25519 / secp256r1 (the ClientHello therefore offers only
//!   those two groups and only signature schemes the verifier
//!   supports). A HelloRetryRequest asking for a second retry, a
//!   group we already sent a share for, or an unoffered group/suite
//!   is rejected.

use crate::aes::{aes_gcm_decrypt, aes_gcm_encrypt};
use crate::crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, hmac_sha256, hmac_sha384, sha256, sha384,
    x25519, x25519_base, Sha256, Sha512,
};
use crate::p256::{p256_ecdh, p256_private_from_seed, p256_public_key};
use std::fmt;

// ------------------------------------------------------------------ errors

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    /// Input ended before a complete structure could be read.
    Truncated,
    /// Structurally invalid input; the string says what was wrong.
    Malformed(&'static str),
    /// A well-formed feature this implementation does not support.
    Unsupported(&'static str),
    /// AEAD authentication failed.
    BadRecordMac,
    /// Finished verify_data did not match.
    BadFinished,
    /// Randomness source unavailable.
    NoRandomness,
    /// The AEAD confidentiality limit for the current traffic
    /// key is reached; a KeyUpdate must rotate the key before
    /// any further record is protected/unprotected with it.
    KeyUpdateRequired,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::Truncated => write!(f, "truncated TLS input"),
            TlsError::Malformed(what) => write!(f, "malformed TLS input: {what}"),
            TlsError::Unsupported(what) => write!(f, "unsupported TLS feature: {what}"),
            TlsError::BadRecordMac => write!(f, "record authentication failed"),
            TlsError::BadFinished => write!(f, "Finished verify_data mismatch"),
            TlsError::NoRandomness => write!(f, "no randomness source available"),
            TlsError::KeyUpdateRequired => {
                write!(f, "AEAD record limit reached; KeyUpdate required")
            }
        }
    }
}

impl std::error::Error for TlsError {}

pub type Result<T> = std::result::Result<T, TlsError>;

// --------------------------------------------------------------- constants

pub const TLS13: u16 = 0x0304;
pub const LEGACY_VERSION: u16 = 0x0303;
pub const CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
pub const CIPHER_AES_256_GCM_SHA384: u16 = 0x1302;
pub const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;

/// A TLS 1.3 cipher suite: AEAD + the hash the key schedule and
/// transcript use (RFC 8446 §9.1, Appendix B.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    /// All suites this implementation can negotiate, in the order
    /// offered by default (AES-128 first: it is the mandatory-to-
    /// implement suite and the most widely preferred by servers).
    pub const ALL: [CipherSuite; 3] = [
        CipherSuite::Aes128GcmSha256,
        CipherSuite::Aes256GcmSha384,
        CipherSuite::ChaCha20Poly1305Sha256,
    ];

    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            CIPHER_AES_128_GCM_SHA256 => Some(Self::Aes128GcmSha256),
            CIPHER_AES_256_GCM_SHA384 => Some(Self::Aes256GcmSha384),
            CIPHER_CHACHA20_POLY1305_SHA256 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub fn to_u16(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => CIPHER_AES_128_GCM_SHA256,
            Self::Aes256GcmSha384 => CIPHER_AES_256_GCM_SHA384,
            Self::ChaCha20Poly1305Sha256 => CIPHER_CHACHA20_POLY1305_SHA256,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Self::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }

    /// Transcript / HKDF hash output length (32 or 48).
    pub fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }

    /// AEAD key length (16 or 32).
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }

    /// Maximum records that may be protected with one traffic
    /// key (RFC 8446 §5.5; draft-irtf-cfrg-aead-limits). For
    /// AES-GCM this is 2^24 full-size records — reachable in a
    /// single large download (~256 GiB at 16 KiB records, less
    /// with small records), so it must be enforced, not assumed
    /// unreachable. ChaCha20-Poly1305's limit is effectively the
    /// 64-bit sequence space itself.
    pub fn confidentiality_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 24,
            Self::ChaCha20Poly1305Sha256 => u64::MAX,
        }
    }

    /// One-shot suite hash.
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => sha384(data).to_vec(),
            _ => sha256(data).to_vec(),
        }
    }

    /// HMAC with the suite hash.
    pub fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => hmac_sha384(key, data).to_vec(),
            _ => hmac_sha256(key, data).to_vec(),
        }
    }

    fn aead_encrypt(self, key: &[u8], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        match self {
            Self::ChaCha20Poly1305Sha256 => {
                let key: &[u8; 32] = key.try_into().expect("32-byte ChaCha key");
                chacha20_poly1305_encrypt(key, nonce, plaintext, aad)
            }
            _ => aes_gcm_encrypt(key, nonce, plaintext, aad).expect("AES-GCM key/nonce lengths"),
        }
    }

    fn aead_decrypt(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Option<Vec<u8>> {
        match self {
            Self::ChaCha20Poly1305Sha256 => {
                let key: &[u8; 32] = key.try_into().ok()?;
                chacha20_poly1305_decrypt(key, nonce, ciphertext, aad)
            }
            _ => aes_gcm_decrypt(key, nonce, ciphertext, aad),
        }
    }
}

pub mod content_type {
    pub const CHANGE_CIPHER_SPEC: u8 = 20;
    pub const ALERT: u8 = 21;
    pub const HANDSHAKE: u8 = 22;
    pub const APPLICATION_DATA: u8 = 23;
}

pub mod handshake_type {
    pub const CLIENT_HELLO: u8 = 1;
    pub const SERVER_HELLO: u8 = 2;
    pub const NEW_SESSION_TICKET: u8 = 4;
    pub const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub const CERTIFICATE: u8 = 11;
    pub const CERTIFICATE_VERIFY: u8 = 15;
    pub const FINISHED: u8 = 20;
    pub const KEY_UPDATE: u8 = 24;
    pub const MESSAGE_HASH: u8 = 254;
}

/// SHA-256("HelloRetryRequest") sentinel random (RFC 8446 §4.1.3).
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const MAX_RECORD_FRAGMENT: usize = 16_384;
const MAX_CIPHERTEXT_FRAGMENT: usize = MAX_RECORD_FRAGMENT + 256;

// ------------------------------------------------------------ record layer

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub content_type: u8,
    pub legacy_version: u16,
    pub fragment: Vec<u8>,
}

/// Serialize one TLSPlaintext / TLSCiphertext record.
pub fn encode_record(content_type: u8, fragment: &[u8]) -> Result<Vec<u8>> {
    if !matches!(content_type, 20..=23) {
        return Err(TlsError::Malformed("unknown record content type"));
    }
    // Only TLSCiphertext (application_data) gets the +256
    // allowance; TLSPlaintext fragments cap at 2^14 (RFC 8446 §5.1).
    let limit = if content_type == content_type::APPLICATION_DATA {
        MAX_CIPHERTEXT_FRAGMENT
    } else {
        MAX_RECORD_FRAGMENT
    };
    if fragment.len() > limit {
        return Err(TlsError::Malformed("record fragment too large"));
    }
    let mut out = Vec::with_capacity(5 + fragment.len());
    out.push(content_type);
    out.extend_from_slice(&LEGACY_VERSION.to_be_bytes());
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    Ok(out)
}

/// Parse one record from the front of `input`, returning the record and
/// the number of bytes consumed. Incomplete input is `Truncated`, so a
/// streaming caller can wait for more bytes and retry.
pub fn decode_record(input: &[u8]) -> Result<(Record, usize)> {
    if input.len() < 5 {
        return Err(TlsError::Truncated);
    }
    let content_type = input[0];
    if !matches!(content_type, 20..=23) {
        return Err(TlsError::Malformed("unknown record content type"));
    }
    let legacy_version = u16::from_be_bytes([input[1], input[2]]);
    // RFC 8446: legacy_record_version is 0x0303, except an initial
    // ClientHello may use 0x0301; 0x0302 is the TLS 1.1 spelling a
    // middlebox-compat peer may still emit. Anything else (incl.
    // the real version 0x0304) is not a TLS 1.3 record header.
    if !matches!(legacy_version, 0x0301..=0x0303) {
        return Err(TlsError::Malformed("record legacy version"));
    }
    let len = u16::from_be_bytes([input[3], input[4]]) as usize;
    let limit = if content_type == content_type::APPLICATION_DATA {
        MAX_CIPHERTEXT_FRAGMENT
    } else {
        MAX_RECORD_FRAGMENT
    };
    if len > limit {
        return Err(TlsError::Malformed("record length exceeds limit"));
    }
    if input.len() < 5 + len {
        return Err(TlsError::Truncated);
    }
    Ok((
        Record {
            content_type,
            legacy_version,
            fragment: input[5..5 + len].to_vec(),
        },
        5 + len,
    ))
}

// ------------------------------------------------------- handshake framing

/// Frame a handshake message: type(1) || length(3) || body.
pub fn encode_handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    assert!(
        body.len() <= 0x00ff_ffff,
        "handshake body exceeds the 24-bit length field"
    );
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.push((body.len() >> 16) as u8);
    out.push((body.len() >> 8) as u8);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeMessage {
    pub msg_type: u8,
    pub body: Vec<u8>,
    /// The full framed message, exactly as it enters the transcript.
    pub raw: Vec<u8>,
}

/// Split a byte stream into complete handshake messages. Returns the
/// messages and the number of bytes consumed; a trailing partial
/// message is left unconsumed.
pub fn parse_handshake_messages(input: &[u8]) -> (Vec<HandshakeMessage>, usize) {
    let mut messages = Vec::new();
    let mut offset = 0;
    while input.len() - offset >= 4 {
        let len = ((input[offset + 1] as usize) << 16)
            | ((input[offset + 2] as usize) << 8)
            | input[offset + 3] as usize;
        if input.len() - offset < 4 + len {
            break;
        }
        messages.push(HandshakeMessage {
            msg_type: input[offset],
            body: input[offset + 4..offset + 4 + len].to_vec(),
            raw: input[offset..offset + 4 + len].to_vec(),
        });
        offset += 4 + len;
    }
    (messages, offset)
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(TlsError::Truncated);
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec_u8(&mut self) -> Result<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec_u16(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn vec_u24(&mut self) -> Result<&'a [u8]> {
        let b = self.take(3)?;
        let n = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize;
        self.take(n)
    }
}

// ------------------------------------------------------------- ClientHello

#[derive(Debug, Clone)]
pub struct ClientHelloParams {
    /// SNI host name; `None` omits the extension (e.g. IP literal).
    pub server_name: Option<String>,
    pub random: [u8; 32],
    /// legacy_session_id (0..=32 bytes); empty is fine for TLS 1.3.
    pub session_id: Vec<u8>,
    /// ALPN protocol ids, e.g. `["h2", "http/1.1"]`; empty omits ALPN.
    pub alpn: Vec<String>,
    /// Cipher suites to offer, in preference order. Must be non-empty.
    pub cipher_suites: Vec<CipherSuite>,
    /// supported_groups, in preference order.
    pub supported_groups: Vec<u16>,
    /// key_share entries: (group, public key exchange bytes). Groups
    /// listed in `supported_groups` without a share are exactly what
    /// a HelloRetryRequest can ask us to add.
    pub key_shares: Vec<(u16, Vec<u8>)>,
    /// Cookie from a HelloRetryRequest, echoed in the second
    /// ClientHello (RFC 8446 §4.2.2); `None` in the first.
    pub cookie: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ClientHello {
    /// Framed handshake message (enters the transcript).
    pub handshake: Vec<u8>,
    /// The handshake message inside a plaintext record, ready to send.
    pub record: Vec<u8>,
}

fn push_extension(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

/// One DNS label sequence (SNI / SAN dNSName): LDH labels of
/// 1..=63 bytes, total <= 253, no empty/leading/trailing-hyphen
/// labels, ASCII only. A leading `*.` wildcard label is allowed
/// only when `allow_wildcard` and must cover at least two
/// remaining labels (never a bare public suffix like `*.com`).
fn valid_dns_name(name: &str, allow_wildcard: bool) -> bool {
    let name = match name.strip_prefix("*.") {
        Some(rest) if allow_wildcard => {
            if rest.matches('.').count() < 1 {
                return false;
            }
            rest
        }
        _ => name,
    };
    !name.is_empty()
        && name.len() <= 253
        && !name.contains('*')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn no_duplicates<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, item)| !items[..i].contains(item))
}

pub fn build_client_hello(params: &ClientHelloParams) -> Result<ClientHello> {
    if params.session_id.len() > 32 {
        return Err(TlsError::Malformed("session id longer than 32 bytes"));
    }
    if params.cipher_suites.is_empty() {
        return Err(TlsError::Malformed("no cipher suites offered"));
    }
    if params.supported_groups.is_empty() {
        return Err(TlsError::Malformed("no supported groups offered"));
    }
    if params.key_shares.is_empty() {
        // A TLS 1.3 ClientHello must carry a key_share extension
        // (RFC 8446 §4.2.8); supported_groups alone is not an offer
        // a server can answer without a retry we never provoked.
        return Err(TlsError::Malformed("no key shares offered"));
    }
    // Identity/ambiguity checks: duplicates make the offer
    // ambiguous, and every length below is cast to u16 on the
    // wire, so oversized lists must refuse instead of truncating
    // into a different ClientHello than the caller asked for.
    if !no_duplicates(&params.cipher_suites)
        || !no_duplicates(&params.supported_groups)
        || !no_duplicates(&params.alpn)
        || params.supported_groups.contains(&0)
        || params.cipher_suites.len() > 32
        || params.supported_groups.len() > 64
        || params.alpn.len() > 64
        || params.key_shares.len() > 64
    {
        return Err(TlsError::Malformed(
            "duplicate or oversized ClientHello offer",
        ));
    }
    if let Some(cookie) = &params.cookie {
        if cookie.is_empty() || cookie.len() > u16::MAX as usize - 2 {
            return Err(TlsError::Malformed("invalid HelloRetryRequest cookie"));
        }
    }
    {
        let mut share_groups: Vec<u16> = Vec::new();
        for (group, share) in &params.key_shares {
            if share_groups.contains(group) || !params.supported_groups.contains(group) {
                return Err(TlsError::Malformed(
                    "key share for unoffered/duplicate group",
                ));
            }
            share_groups.push(*group);
            let share_ok = match *group {
                GROUP_X25519 => share.len() == 32,
                GROUP_SECP256R1 => share.len() == 65 && share[0] == 0x04,
                _ => !share.is_empty() && share.len() <= 1024,
            };
            if !share_ok {
                return Err(TlsError::Malformed("key share length for group"));
            }
        }
    }

    let mut extensions = Vec::new();
    // server_name (0): ServerNameList with one host_name entry.
    if let Some(name) = &params.server_name {
        // SNI is a DNS name, never an IP literal or a spoofable
        // spelling (empty labels, underscores, format chars).
        if !valid_dns_name(name, false)
            || name.parse::<std::net::IpAddr>().is_ok()
            || name
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(TlsError::Malformed("invalid server name"));
        }
        let mut list = Vec::new();
        list.push(0u8); // name_type host_name
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name.as_bytes());
        let mut body = Vec::new();
        body.extend_from_slice(&(list.len() as u16).to_be_bytes());
        body.extend_from_slice(&list);
        push_extension(&mut extensions, 0, &body);
    }
    // supported_groups (10)
    {
        let mut body = Vec::new();
        body.extend_from_slice(&((params.supported_groups.len() * 2) as u16).to_be_bytes());
        for g in &params.supported_groups {
            body.extend_from_slice(&g.to_be_bytes());
        }
        push_extension(&mut extensions, 10, &body);
    }
    // signature_algorithms (13)
    {
        // Only schemes CertificateVerify verification actually supports
        // (see tls_client): no P-384, and rsa_pkcs1_* is not legal for
        // TLS 1.3 CertificateVerify anyway.
        let schemes: [u16; 5] = [
            0x0403, // ecdsa_secp256r1_sha256
            0x0804, // rsa_pss_rsae_sha256
            0x0805, // rsa_pss_rsae_sha384
            0x0806, // rsa_pss_rsae_sha512
            0x0807, // ed25519
        ];
        let mut body = Vec::new();
        body.extend_from_slice(&((schemes.len() * 2) as u16).to_be_bytes());
        for s in schemes {
            body.extend_from_slice(&s.to_be_bytes());
        }
        push_extension(&mut extensions, 13, &body);
    }
    // application_layer_protocol_negotiation (16)
    if !params.alpn.is_empty() {
        let mut list = Vec::new();
        for proto in &params.alpn {
            if proto.is_empty()
                || proto.len() > 255
                || !proto.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Err(TlsError::Malformed("invalid ALPN protocol id"));
            }
            list.push(proto.len() as u8);
            list.extend_from_slice(proto.as_bytes());
        }
        let mut body = Vec::new();
        body.extend_from_slice(&(list.len() as u16).to_be_bytes());
        body.extend_from_slice(&list);
        push_extension(&mut extensions, 16, &body);
    }
    // supported_versions (43): TLS 1.3 only.
    push_extension(&mut extensions, 43, &[2, 0x03, 0x04]);
    // psk_key_exchange_modes (45): psk_dhe_ke.
    push_extension(&mut extensions, 45, &[1, 1]);
    // cookie (44): only in the second ClientHello after a retry.
    if let Some(cookie) = &params.cookie {
        let mut body = Vec::new();
        body.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
        body.extend_from_slice(cookie);
        push_extension(&mut extensions, 44, &body);
    }
    // key_share (51)
    if !params.key_shares.is_empty() {
        let mut entries = Vec::new();
        for (group, share) in &params.key_shares {
            entries.extend_from_slice(&group.to_be_bytes());
            entries.extend_from_slice(&(share.len() as u16).to_be_bytes());
            entries.extend_from_slice(share);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        body.extend_from_slice(&entries);
        push_extension(&mut extensions, 51, &body);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&LEGACY_VERSION.to_be_bytes());
    body.extend_from_slice(&params.random);
    body.push(params.session_id.len() as u8);
    body.extend_from_slice(&params.session_id);
    body.extend_from_slice(&((params.cipher_suites.len() * 2) as u16).to_be_bytes());
    for suite in &params.cipher_suites {
        body.extend_from_slice(&suite.to_u16().to_be_bytes());
    }
    if extensions.len() > u16::MAX as usize {
        return Err(TlsError::Malformed("ClientHello extensions too large"));
    }
    body.push(1); // legacy_compression_methods length
    body.push(0); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let handshake = encode_handshake(handshake_type::CLIENT_HELLO, &body);
    let record = encode_record(content_type::HANDSHAKE, &handshake)?;
    Ok(ClientHello { handshake, record })
}

// ------------------------------------------------------------- ServerHello

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub random: [u8; 32],
    pub session_id_echo: Vec<u8>,
    pub cipher_suite: u16,
    pub supported_version: Option<u16>,
    /// (group, key_exchange) from key_share; in a HelloRetryRequest the
    /// key_exchange is empty and group is the requested group.
    pub key_share: Option<(u16, Vec<u8>)>,
    pub is_hello_retry_request: bool,
    /// Cookie extension (44) from a HelloRetryRequest, to echo in the
    /// second ClientHello.
    pub cookie: Option<Vec<u8>>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

/// Parse a ServerHello body (without the 4-byte handshake header).
pub fn parse_server_hello(body: &[u8]) -> Result<ServerHello> {
    let mut c = Cursor::new(body);
    if c.u16()? != LEGACY_VERSION {
        return Err(TlsError::Malformed("ServerHello legacy version"));
    }
    let random: [u8; 32] = c
        .take(32)?
        .try_into()
        .map_err(|_| TlsError::Malformed("server random"))?;
    let session_id_echo = c.vec_u8()?.to_vec();
    if session_id_echo.len() > 32 {
        return Err(TlsError::Malformed("session id echo too long"));
    }
    let cipher_suite = c.u16()?;
    let compression = c.u8()?;
    if compression != 0 {
        return Err(TlsError::Malformed("non-null legacy compression"));
    }
    let is_hello_retry_request = random == HELLO_RETRY_REQUEST_RANDOM;
    let mut extensions = Vec::new();
    let mut supported_version = None;
    let mut key_share = None;
    let mut cookie = None;
    // Extensions are mandatory in TLS 1.3 (supported_versions at
    // minimum) and must consume the body exactly: trailing bytes
    // or a duplicate extension (last-wins) are malformed.
    let ext_bytes = c.vec_u16()?;
    if c.remaining() != 0 {
        return Err(TlsError::Malformed(
            "trailing bytes after ServerHello extensions",
        ));
    }
    let mut e = Cursor::new(ext_bytes);
    while e.remaining() > 0 {
        let ext_type = e.u16()?;
        let ext_body = e.vec_u16()?.to_vec();
        if extensions.iter().any(|(t, _)| *t == ext_type) {
            return Err(TlsError::Malformed("duplicate ServerHello extension"));
        }
        match ext_type {
            43 => {
                if ext_body.len() != 2 {
                    return Err(TlsError::Malformed("supported_versions length"));
                }
                supported_version = Some(u16::from_be_bytes([ext_body[0], ext_body[1]]));
            }
            51 => {
                let mut k = Cursor::new(&ext_body);
                let group = k.u16()?;
                if group == 0 {
                    return Err(TlsError::Malformed("key_share group zero"));
                }
                if is_hello_retry_request {
                    if k.remaining() != 0 {
                        return Err(TlsError::Malformed("HelloRetryRequest key_share body"));
                    }
                    key_share = Some((group, Vec::new()));
                } else {
                    let share = k.vec_u16()?.to_vec();
                    if share.is_empty() || k.remaining() != 0 {
                        return Err(TlsError::Malformed("key_share body"));
                    }
                    key_share = Some((group, share));
                }
            }
            44 => {
                if !is_hello_retry_request {
                    return Err(TlsError::Malformed("cookie outside HelloRetryRequest"));
                }
                let mut k = Cursor::new(&ext_body);
                let value = k.vec_u16()?.to_vec();
                if value.is_empty() || k.remaining() != 0 {
                    return Err(TlsError::Malformed("cookie body"));
                }
                cookie = Some(value);
            }
            _ => {}
        }
        extensions.push((ext_type, ext_body));
    }
    Ok(ServerHello {
        random,
        session_id_echo,
        cipher_suite,
        supported_version,
        key_share,
        is_hello_retry_request,
        cookie,
        extensions,
    })
}

// ------------------------------------------------------------ key schedule
//
// Hash-agile: every function takes the negotiated CipherSuite, whose
// hash (SHA-256 or SHA-384) sizes all secrets. Secrets are Vec<u8> of
// suite.hash_len() bytes.

/// HKDF-Extract (RFC 5869) with the suite hash: HMAC with salt as key.
pub fn hkdf_extract(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    suite.hmac(salt, ikm)
}

/// HKDF-Expand (RFC 5869) from an existing PRK.
pub fn hkdf_expand(suite: CipherSuite, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    assert!(
        len <= 255 * suite.hash_len(),
        "HKDF output length exceeds the RFC 5869 limit (255 * hash length)"
    );
    let mut okm = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < len {
        let mut data = t.clone();
        data.extend_from_slice(info);
        data.push(counter);
        t = suite.hmac(prk, &data);
        okm.extend_from_slice(&t);
        counter += 1;
    }
    okm.truncate(len);
    okm
}

/// HKDF-Expand-Label (RFC 8446 §7.1): label is prefixed with "tls13 ".
pub fn hkdf_expand_label(
    suite: CipherSuite,
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    assert!(
        len <= u16::MAX as usize && label.len() <= 249 && context.len() <= u8::MAX as usize,
        "HKDF-Expand-Label length/label/context exceeds the TLS 1.3 encoding"
    );
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(suite, secret, &info, len)
}

/// Derive-Secret(secret, label, transcript_hash), hash-length output.
pub fn derive_secret(
    suite: CipherSuite,
    secret: &[u8],
    label: &str,
    transcript_hash: &[u8],
) -> Vec<u8> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

/// Hash of the empty string, the transcript input for "derived" secrets.
pub fn empty_hash(suite: CipherSuite) -> Vec<u8> {
    suite.hash(b"")
}

/// Early secret: Extract(0, PSK or zeros).
pub fn early_secret(suite: CipherSuite, psk: Option<&[u8]>) -> Vec<u8> {
    let zeros = vec![0u8; suite.hash_len()];
    hkdf_extract(suite, &zeros, psk.unwrap_or(&zeros))
}

/// Handshake secret: Extract(Derive-Secret(early, "derived", ""), shared).
pub fn handshake_secret(suite: CipherSuite, early: &[u8], shared_secret: &[u8]) -> Vec<u8> {
    let derived = derive_secret(suite, early, "derived", &empty_hash(suite));
    hkdf_extract(suite, &derived, shared_secret)
}

/// Master secret: Extract(Derive-Secret(handshake, "derived", ""), 0).
pub fn master_secret(suite: CipherSuite, handshake: &[u8]) -> Vec<u8> {
    let derived = derive_secret(suite, handshake, "derived", &empty_hash(suite));
    hkdf_extract(suite, &derived, &vec![0u8; suite.hash_len()])
}

/// Running transcript hash over framed handshake messages. Both
/// SHA-256 and SHA-384 are maintained in parallel because the suite
/// (hence the hash) is only known once the ServerHello or
/// HelloRetryRequest arrives, after ClientHello1 has been hashed.
#[derive(Clone, Default)]
pub struct Transcript {
    sha256: Sha256,
    sha384: Sha512,
}

impl Transcript {
    pub fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha384: Sha512::new_sha384(),
        }
    }
    pub fn update(&mut self, handshake_message: &[u8]) {
        self.sha256.update(handshake_message);
        self.sha384.update(handshake_message);
    }
    pub fn hash(&self, suite: CipherSuite) -> Vec<u8> {
        match suite {
            CipherSuite::Aes256GcmSha384 => self.sha384.clone().finalize_sha384().to_vec(),
            _ => self.sha256.clone().finalize().to_vec(),
        }
    }
    /// Synthetic message_hash message replacing ClientHello1 after a
    /// HelloRetryRequest (RFC 8446 §4.4.1).
    pub fn message_hash_message(&self, suite: CipherSuite) -> Vec<u8> {
        encode_handshake(handshake_type::MESSAGE_HASH, &self.hash(suite))
    }
}

/// Traffic key + IV for one direction, derived from a traffic secret.
#[derive(Clone)]
pub struct TrafficKeys {
    pub suite: CipherSuite,
    pub key: Vec<u8>,
    pub iv: [u8; 12],
}

impl TrafficKeys {
    pub fn from_secret(suite: CipherSuite, secret: &[u8]) -> Self {
        let key = hkdf_expand_label(suite, secret, "key", &[], suite.key_len());
        let iv = hkdf_expand_label(suite, secret, "iv", &[], 12)
            .try_into()
            .expect("12-byte iv");
        Self { suite, key, iv }
    }

    fn nonce(&self, sequence: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq = sequence.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq[i];
        }
        nonce
    }
}

/// Finished key for a traffic secret.
pub fn finished_key(suite: CipherSuite, traffic_secret: &[u8]) -> Vec<u8> {
    hkdf_expand_label(suite, traffic_secret, "finished", &[], suite.hash_len())
}

/// Finished verify_data = HMAC(finished_key, transcript_hash).
pub fn finished_verify_data(
    suite: CipherSuite,
    traffic_secret: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    suite.hmac(&finished_key(suite, traffic_secret), transcript_hash)
}

/// Constant-time check of a peer's Finished verify_data.
pub fn verify_finished(
    suite: CipherSuite,
    traffic_secret: &[u8],
    transcript_hash: &[u8],
    verify_data: &[u8],
) -> Result<()> {
    let expected = finished_verify_data(suite, traffic_secret, transcript_hash);
    if verify_data.len() != expected.len() {
        return Err(TlsError::BadFinished);
    }
    let mut diff = 0u8;
    for i in 0..expected.len() {
        diff |= expected[i] ^ verify_data[i];
    }
    if diff != 0 {
        return Err(TlsError::BadFinished);
    }
    Ok(())
}

/// The secrets of one handshake, derived in stages as the transcript
/// grows. Application secrets need the transcript through the server
/// Finished, so they are derived by a separate call. All secrets are
/// `suite.hash_len()` bytes.
#[derive(Clone)]
pub struct KeySchedule {
    pub suite: CipherSuite,
    pub early_secret: Vec<u8>,
    pub handshake_secret: Vec<u8>,
    pub client_handshake_traffic_secret: Vec<u8>,
    pub server_handshake_traffic_secret: Vec<u8>,
    pub master_secret: Vec<u8>,
}

#[derive(Clone)]
pub struct ApplicationSecrets {
    pub client_application_traffic_secret: Vec<u8>,
    pub server_application_traffic_secret: Vec<u8>,
    pub exporter_master_secret: Vec<u8>,
}

impl KeySchedule {
    /// From the (EC)DHE shared secret and Hash(ClientHello..ServerHello).
    pub fn from_shared_secret(
        suite: CipherSuite,
        shared_secret: &[u8],
        transcript_hash_ch_sh: &[u8],
    ) -> Self {
        let early = early_secret(suite, None);
        let handshake = handshake_secret(suite, &early, shared_secret);
        Self {
            suite,
            client_handshake_traffic_secret: derive_secret(
                suite,
                &handshake,
                "c hs traffic",
                transcript_hash_ch_sh,
            ),
            server_handshake_traffic_secret: derive_secret(
                suite,
                &handshake,
                "s hs traffic",
                transcript_hash_ch_sh,
            ),
            master_secret: master_secret(suite, &handshake),
            handshake_secret: handshake,
            early_secret: early,
        }
    }

    /// Application secrets from Hash(ClientHello..server Finished).
    pub fn application_secrets(&self, transcript_hash_ch_sf: &[u8]) -> ApplicationSecrets {
        ApplicationSecrets {
            client_application_traffic_secret: derive_secret(
                self.suite,
                &self.master_secret,
                "c ap traffic",
                transcript_hash_ch_sf,
            ),
            server_application_traffic_secret: derive_secret(
                self.suite,
                &self.master_secret,
                "s ap traffic",
                transcript_hash_ch_sf,
            ),
            exporter_master_secret: derive_secret(
                self.suite,
                &self.master_secret,
                "exp master",
                transcript_hash_ch_sf,
            ),
        }
    }

    /// Resumption master secret from Hash(ClientHello..client Finished).
    pub fn resumption_master_secret(&self, transcript_hash_ch_cf: &[u8]) -> Vec<u8> {
        derive_secret(
            self.suite,
            &self.master_secret,
            "res master",
            transcript_hash_ch_cf,
        )
    }
}

// ------------------------------------------------------- record protection

/// Encrypts records for one direction; sequence number starts at 0 and
/// increments per record, as the AEAD nonce requires.
pub struct RecordProtector {
    keys: TrafficKeys,
    sequence: u64,
}

impl RecordProtector {
    pub fn new(suite: CipherSuite, traffic_secret: &[u8]) -> Self {
        Self {
            keys: TrafficKeys::from_secret(suite, traffic_secret),
            sequence: 0,
        }
    }
    pub fn from_keys(keys: TrafficKeys) -> Self {
        Self { keys, sequence: 0 }
    }
    pub fn suite(&self) -> CipherSuite {
        self.keys.suite
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Protect `plaintext` as an inner content type; returns a complete
    /// TLSCiphertext record (outer type application_data).
    pub fn encrypt(&mut self, inner_content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_padded(inner_content_type, plaintext, 0)
    }

    pub fn encrypt_padded(
        &mut self,
        inner_content_type: u8,
        plaintext: &[u8],
        padding_zeros: usize,
    ) -> Result<Vec<u8>> {
        if !matches!(inner_content_type, 21..=23) {
            return Err(TlsError::Malformed("inner content type"));
        }
        if self.keys.key.len() != self.keys.suite.key_len() {
            return Err(TlsError::Malformed("traffic key length for suite"));
        }
        if self.sequence >= self.keys.suite.confidentiality_limit() {
            return Err(TlsError::KeyUpdateRequired);
        }
        if plaintext
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(padding_zeros))
            .is_none_or(|n| n > MAX_RECORD_FRAGMENT)
        {
            return Err(TlsError::Malformed("plaintext record too large"));
        }
        let mut inner = Vec::with_capacity(plaintext.len() + 1 + padding_zeros);
        inner.extend_from_slice(plaintext);
        inner.push(inner_content_type);
        inner.resize(inner.len() + padding_zeros, 0);
        let ciphertext_len = inner.len() + 16;
        let mut header = Vec::with_capacity(5);
        header.push(content_type::APPLICATION_DATA);
        header.extend_from_slice(&LEGACY_VERSION.to_be_bytes());
        header.extend_from_slice(&(ciphertext_len as u16).to_be_bytes());
        let sealed = self.keys.suite.aead_encrypt(
            &self.keys.key,
            &self.keys.nonce(self.sequence),
            &inner,
            &header,
        );
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(TlsError::KeyUpdateRequired)?;
        let mut record = header;
        record.extend_from_slice(&sealed);
        Ok(record)
    }
}

/// Decrypts records for one direction.
pub struct RecordUnprotector {
    keys: TrafficKeys,
    sequence: u64,
    /// Set after an authentication/inner-plaintext failure: the
    /// connection is dead and no further record may be accepted
    /// at this (or any) sequence under these keys.
    failed: bool,
}

impl RecordUnprotector {
    pub fn new(suite: CipherSuite, traffic_secret: &[u8]) -> Self {
        Self {
            keys: TrafficKeys::from_secret(suite, traffic_secret),
            sequence: 0,
            failed: false,
        }
    }
    pub fn from_keys(keys: TrafficKeys) -> Self {
        Self {
            keys,
            sequence: 0,
            failed: false,
        }
    }
    pub fn suite(&self) -> CipherSuite {
        self.keys.suite
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Decrypt one complete TLSCiphertext record, returning the inner
    /// content type and plaintext with padding stripped.
    pub fn decrypt(&mut self, record_bytes: &[u8]) -> Result<(u8, Vec<u8>)> {
        let (record, consumed) = decode_record(record_bytes)?;
        if consumed != record_bytes.len() {
            return Err(TlsError::Malformed("trailing bytes after record"));
        }
        self.decrypt_record(&record, &record_bytes[..5])
    }

    pub fn decrypt_record(&mut self, record: &Record, header: &[u8]) -> Result<(u8, Vec<u8>)> {
        if self.failed {
            return Err(TlsError::BadRecordMac);
        }
        // A peer that never KeyUpdates must not be able to make
        // us decrypt past the AEAD limit under one key either.
        // One record of grace past the limit is allowed so a
        // KeyUpdate sent at the limit can still be received;
        // the caller must refuse application data beyond the
        // limit (see tls_client::TlsStream::fill).
        if self.sequence > self.keys.suite.confidentiality_limit() {
            return Err(TlsError::KeyUpdateRequired);
        }
        if record.content_type != content_type::APPLICATION_DATA {
            return Err(TlsError::Malformed("encrypted record outer type"));
        }
        if self.keys.key.len() != self.keys.suite.key_len() {
            return Err(TlsError::Malformed("traffic key length for suite"));
        }
        // The header is the AEAD additional data: it must be the
        // exact 5-byte header describing this record, not an
        // arbitrary byte string a caller spliced in.
        if header.len() != 5
            || header[0] != record.content_type
            || u16::from_be_bytes([header[1], header[2]]) != record.legacy_version
            || record.legacy_version != LEGACY_VERSION
            || u16::from_be_bytes([header[3], header[4]]) as usize != record.fragment.len()
            || record.fragment.len() > MAX_CIPHERTEXT_FRAGMENT
        {
            return Err(TlsError::Malformed(
                "record header does not describe record",
            ));
        }
        let Some(inner) = self.keys.suite.aead_decrypt(
            &self.keys.key,
            &self.keys.nonce(self.sequence),
            &record.fragment,
            header,
        ) else {
            self.failed = true;
            return Err(TlsError::BadRecordMac);
        };
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(TlsError::KeyUpdateRequired)?;
        // Strip zero padding; last non-zero byte is the content type.
        let mut end = inner.len();
        while end > 0 && inner[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            self.failed = true;
            return Err(TlsError::Malformed("empty inner plaintext"));
        }
        if !matches!(inner[end - 1], 21..=23) {
            self.failed = true;
            return Err(TlsError::Malformed("inner content type"));
        }
        Ok((inner[end - 1], inner[..end - 1].to_vec()))
    }
}

// ------------------------------------------- Certificate / Finished bodies

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateEntry {
    pub cert_data: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

/// Parse a Certificate handshake body: context, then entries of
/// cert_data + extensions. Returns the request context and entries.
pub fn parse_certificate_message(body: &[u8]) -> Result<(Vec<u8>, Vec<CertificateEntry>)> {
    let mut c = Cursor::new(body);
    let context = c.vec_u8()?.to_vec();
    let list = c.vec_u24()?;
    if c.remaining() != 0 {
        return Err(TlsError::Malformed("trailing bytes after Certificate list"));
    }
    let mut l = Cursor::new(list);
    let mut entries = Vec::new();
    while l.remaining() > 0 {
        let cert_data = l.vec_u24()?.to_vec();
        if cert_data.is_empty() {
            return Err(TlsError::Malformed("empty certificate entry"));
        }
        let ext_bytes = l.vec_u16()?;
        let mut e = Cursor::new(ext_bytes);
        let mut extensions = Vec::new();
        while e.remaining() > 0 {
            if extensions.len() >= 16 {
                return Err(TlsError::Malformed("too many certificate extensions"));
            }
            let ext_type = e.u16()?;
            if extensions.iter().any(|(t, _)| *t == ext_type) {
                return Err(TlsError::Malformed("duplicate certificate extension"));
            }
            extensions.push((ext_type, e.vec_u16()?.to_vec()));
        }
        entries.push(CertificateEntry {
            cert_data,
            extensions,
        });
        if entries.len() > 32 {
            // Chain validation refuses more than 32 presented
            // certs; refuse here instead of copying them all.
            return Err(TlsError::Malformed("too many certificates presented"));
        }
    }
    if entries.is_empty() {
        return Err(TlsError::Malformed("empty certificate list"));
    }
    Ok((context, entries))
}

/// Parse a CertificateVerify body: signature scheme + signature.
/// NOTE: parsing only — signature verification is not implemented yet.
pub fn parse_certificate_verify(body: &[u8]) -> Result<(u16, Vec<u8>)> {
    let mut c = Cursor::new(body);
    let scheme = c.u16()?;
    let signature = c.vec_u16()?.to_vec();
    if signature.is_empty() || c.remaining() != 0 {
        return Err(TlsError::Malformed("CertificateVerify body"));
    }
    Ok((scheme, signature))
}

// ------------------------------------------------------------ client state

/// Fill `buf` from the OS randomness source: /dev/urandom on Unix,
/// BCryptGenRandom (system-preferred RNG) on Windows.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut std::ffi::c_void,
                buffer: *mut u8,
                buffer_len: u32,
                flags: u32,
            ) -> i32;
        }
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002, algorithm = NULL.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                0x0000_0002,
            )
        };
        if status != 0 {
            return Err(TlsError::NoRandomness);
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut file = std::fs::File::open("/dev/urandom").map_err(|_| TlsError::NoRandomness)?;
        file.read_exact(buf).map_err(|_| TlsError::NoRandomness)
    }
}

/// What the ClientHello offers. Defaults: all three cipher suites,
/// supported_groups [x25519, secp256r1], key shares for both groups
/// (so a HelloRetryRequest is only needed if a server insists on a
/// group order it prefers to select itself, or for cookie-based
/// stateless retry). Restricting `key_share_groups` to a subset of
/// `supported_groups` is how a retry is provoked in tests.
#[derive(Debug, Clone)]
pub struct TlsClientOptions {
    pub cipher_suites: Vec<CipherSuite>,
    pub supported_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
}

impl Default for TlsClientOptions {
    fn default() -> Self {
        Self {
            cipher_suites: CipherSuite::ALL.to_vec(),
            supported_groups: vec![GROUP_X25519, GROUP_SECP256R1],
            key_share_groups: vec![GROUP_X25519, GROUP_SECP256R1],
        }
    }
}

/// Outcome of feeding a ServerHello to [`TlsClient::accept_server_hello`].
pub enum ServerHelloOutcome {
    /// Negotiation complete; here is the key schedule.
    Established(KeySchedule),
    /// HelloRetryRequest: send this second ClientHello record, then
    /// feed the next ServerHello to `accept_server_hello` again.
    Retry { group: u16, record: Vec<u8> },
}

/// Minimal client handshake state: builds the ClientHello, answers a
/// HelloRetryRequest with a second ClientHello, then turns the final
/// ServerHello into the key schedule. The caller owns the socket and
/// the encrypted-flight processing.
pub struct TlsClient {
    server_name: Option<String>,
    alpn: Vec<String>,
    options: TlsClientOptions,
    x25519_private: [u8; 32],
    p256_private: [u8; 32],
    random: [u8; 32],
    transcript: Transcript,
    /// Framed ClientHello1, kept so its hash can seed the synthetic
    /// message_hash transcript after a HelloRetryRequest.
    first_client_hello: Option<Vec<u8>>,
    /// Groups for which a share was sent in the latest ClientHello.
    sent_share_groups: Vec<u16>,
    /// Set once a HelloRetryRequest has been answered: the suite and
    /// group the final ServerHello must select (RFC 8446 §4.1.4).
    retry: Option<(CipherSuite, u16)>,
    negotiated_group: Option<u16>,
    /// Set when a ServerHello is rejected: the handshake is dead
    /// and no second ServerHello may be tried against this
    /// ClientHello/transcript.
    failed: bool,
}

impl TlsClient {
    pub fn new(server_name: Option<String>, alpn: Vec<String>) -> Result<Self> {
        Self::with_options(server_name, alpn, TlsClientOptions::default())
    }

    pub fn with_options(
        server_name: Option<String>,
        alpn: Vec<String>,
        options: TlsClientOptions,
    ) -> Result<Self> {
        let mut x25519_private = [0u8; 32];
        let mut p256_seed = [0u8; 32];
        let mut random = [0u8; 32];
        fill_random(&mut x25519_private)?;
        fill_random(&mut p256_seed)?;
        fill_random(&mut random)?;
        Ok(Self::with_keys_and_options(
            server_name,
            alpn,
            options,
            x25519_private,
            p256_private_from_seed(&p256_seed),
            random,
        ))
    }

    /// Deterministic constructor for tests. `p256_private` must be a
    /// valid scalar; use [`crate::p256::p256_private_from_seed`] to
    /// derive one from arbitrary bytes.
    pub fn with_keys(
        server_name: Option<String>,
        alpn: Vec<String>,
        x25519_private: [u8; 32],
        p256_private: [u8; 32],
        random: [u8; 32],
    ) -> Self {
        Self::with_keys_and_options(
            server_name,
            alpn,
            TlsClientOptions::default(),
            x25519_private,
            p256_private,
            random,
        )
    }

    pub fn with_keys_and_options(
        server_name: Option<String>,
        alpn: Vec<String>,
        options: TlsClientOptions,
        x25519_private: [u8; 32],
        p256_private: [u8; 32],
        random: [u8; 32],
    ) -> Self {
        Self {
            server_name,
            alpn,
            options,
            x25519_private,
            p256_private,
            random,
            transcript: Transcript::new(),
            first_client_hello: None,
            sent_share_groups: Vec::new(),
            retry: None,
            negotiated_group: None,
            failed: false,
        }
    }

    fn key_share(&self, group: u16) -> Result<Vec<u8>> {
        match group {
            GROUP_X25519 => Ok(x25519_base(&self.x25519_private).to_vec()),
            GROUP_SECP256R1 => p256_public_key(&self.p256_private)
                .map(|k| k.to_vec())
                .ok_or(TlsError::Malformed("invalid secp256r1 private key")),
            _ => Err(TlsError::Unsupported("key share group")),
        }
    }

    fn build_hello(&self, share_groups: &[u16], cookie: Option<Vec<u8>>) -> Result<ClientHello> {
        let mut key_shares = Vec::new();
        for &group in share_groups {
            key_shares.push((group, self.key_share(group)?));
        }
        build_client_hello(&ClientHelloParams {
            server_name: self.server_name.clone(),
            random: self.random,
            session_id: Vec::new(),
            alpn: self.alpn.clone(),
            cipher_suites: self.options.cipher_suites.clone(),
            supported_groups: self.options.supported_groups.clone(),
            key_shares,
            cookie,
        })
    }

    /// Build the first ClientHello record and add it to the transcript.
    pub fn client_hello_record(&mut self) -> Result<Vec<u8>> {
        if self.first_client_hello.is_some() {
            return Err(TlsError::Malformed("ClientHello already sent"));
        }
        let hello = self.build_hello(&self.options.key_share_groups.clone(), None)?;
        self.transcript.update(&hello.handshake);
        self.sent_share_groups = self.options.key_share_groups.clone();
        self.first_client_hello = Some(hello.handshake);
        Ok(hello.record)
    }

    pub fn transcript(&mut self) -> &mut Transcript {
        &mut self.transcript
    }

    /// The group selected by the final ServerHello, once established.
    pub fn negotiated_group(&self) -> Option<u16> {
        self.negotiated_group
    }

    /// Process one framed ServerHello handshake message. Either the
    /// negotiation completes ([`ServerHelloOutcome::Established`]) or
    /// it is a HelloRetryRequest and the caller must send the returned
    /// second ClientHello and call this again with the next
    /// ServerHello. Validates that the server only selects what was
    /// offered, that a retry asks for an offered group we sent no
    /// share for, and that the post-retry ServerHello keeps the
    /// retry's suite and group.
    pub fn accept_server_hello(&mut self, handshake: &[u8]) -> Result<ServerHelloOutcome> {
        if self.failed {
            return Err(TlsError::Malformed(
                "ServerHello after a rejected ServerHello",
            ));
        }
        let outcome = self.accept_server_hello_inner(handshake);
        if outcome.is_err() && self.first_client_hello.is_some() {
            self.failed = true;
        }
        outcome
    }

    fn accept_server_hello_inner(&mut self, handshake: &[u8]) -> Result<ServerHelloOutcome> {
        let (messages, consumed) = parse_handshake_messages(handshake);
        if messages.len() != 1 || consumed != handshake.len() {
            return Err(TlsError::Malformed("expected one ServerHello message"));
        }
        let message = &messages[0];
        if message.msg_type != handshake_type::SERVER_HELLO {
            return Err(TlsError::Malformed("expected ServerHello"));
        }
        if self.first_client_hello.is_none() || self.negotiated_group.is_some() {
            return Err(TlsError::Malformed(
                "ServerHello out of sequence (before ClientHello or after establishment)",
            ));
        }
        let hello = parse_server_hello(&message.body)?;
        // We send an empty legacy_session_id; the echo must match.
        if !hello.session_id_echo.is_empty() {
            return Err(TlsError::Malformed("session id echo mismatch"));
        }
        // Only extensions we offered may come back: supported_
        // versions, key_share, and (HRR only) cookie.
        if hello
            .extensions
            .iter()
            .any(|(t, _)| !matches!(t, 43 | 51 | 44))
        {
            return Err(TlsError::Malformed("unoffered ServerHello extension"));
        }
        if hello.supported_version != Some(TLS13) {
            return Err(TlsError::Unsupported("server did not select TLS 1.3"));
        }
        let suite = CipherSuite::from_u16(hello.cipher_suite)
            .filter(|s| self.options.cipher_suites.contains(s))
            .ok_or(TlsError::Unsupported("cipher suite not offered"))?;

        if hello.is_hello_retry_request {
            return self.answer_hello_retry_request(suite, &hello, &message.raw);
        }

        if let Some((retry_suite, retry_group)) = self.retry {
            if suite != retry_suite {
                return Err(TlsError::Malformed(
                    "cipher suite changed after HelloRetryRequest",
                ));
            }
            let group = hello.key_share.as_ref().map(|(g, _)| *g);
            if group != Some(retry_group) {
                return Err(TlsError::Malformed(
                    "key share group changed after HelloRetryRequest",
                ));
            }
        }

        let (group, peer_public) = hello
            .key_share
            .ok_or(TlsError::Malformed("missing key_share"))?;
        if !self.sent_share_groups.contains(&group) {
            return Err(TlsError::Unsupported(
                "server selected a group we sent no share for",
            ));
        }
        let shared = match group {
            GROUP_X25519 => {
                let peer: [u8; 32] = peer_public
                    .try_into()
                    .map_err(|_| TlsError::Malformed("key share length"))?;
                let shared = x25519(&self.x25519_private, &peer);
                if shared == [0u8; 32] {
                    return Err(TlsError::Malformed("small-order peer key share"));
                }
                shared.to_vec()
            }
            GROUP_SECP256R1 => p256_ecdh(&self.p256_private, &peer_public)
                .ok_or(TlsError::Malformed("invalid secp256r1 key share"))?
                .to_vec(),
            _ => return Err(TlsError::Unsupported("key share group")),
        };
        self.negotiated_group = Some(group);
        self.transcript.update(&message.raw);
        let transcript_hash = self.transcript.hash(suite);
        Ok(ServerHelloOutcome::Established(
            KeySchedule::from_shared_secret(suite, &shared, &transcript_hash),
        ))
    }

    fn answer_hello_retry_request(
        &mut self,
        suite: CipherSuite,
        hello: &ServerHello,
        raw: &[u8],
    ) -> Result<ServerHelloOutcome> {
        if self.retry.is_some() {
            return Err(TlsError::Malformed("second HelloRetryRequest"));
        }
        let first_hello = self
            .first_client_hello
            .clone()
            .ok_or(TlsError::Malformed("HelloRetryRequest before ClientHello"))?;
        let (group, _) = hello
            .key_share
            .clone()
            .ok_or(TlsError::Malformed("HelloRetryRequest without key_share"))?;
        if !self.options.supported_groups.contains(&group) {
            return Err(TlsError::Unsupported("HelloRetryRequest group not offered"));
        }
        if self.sent_share_groups.contains(&group) {
            // RFC 8446 §4.1.4: the server must not ask for a group
            // whose share was already in ClientHello1.
            return Err(TlsError::Malformed(
                "HelloRetryRequest for group already sent",
            ));
        }
        // Build CH2 first: if it fails (unsupported group), the
        // transcript/state must not already have been replaced.
        let hello2 = self.build_hello(&[group], hello.cookie.clone())?;
        // Transcript becomes message_hash(ClientHello1) || HRR || CH2.
        let mut transcript = Transcript::new();
        transcript.update(&first_hello);
        let message_hash = transcript.message_hash_message(suite);
        let mut transcript = Transcript::new();
        transcript.update(&message_hash);
        transcript.update(raw);
        transcript.update(&hello2.handshake);
        self.transcript = transcript;
        self.sent_share_groups = vec![group];
        self.retry = Some((suite, group));
        Ok(ServerHelloOutcome::Retry {
            group,
            record: hello2.record,
        })
    }
}

// ------------------------------------------------------------ X.509 / DER

/// One DER TLV: tag byte (class+constructed+number for low tags),
/// content bytes, and the full encoding.
struct Der<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

fn der_read<'a>(input: &'a [u8], pos: &mut usize) -> Result<Der<'a>> {
    let start = *pos;
    if *pos >= input.len() {
        return Err(TlsError::Truncated);
    }
    let tag = input[*pos];
    *pos += 1;
    if tag & 0x1f == 0x1f {
        return Err(TlsError::Unsupported("multi-byte DER tag"));
    }
    if *pos >= input.len() {
        return Err(TlsError::Truncated);
    }
    let first_len = input[*pos];
    *pos += 1;
    let len = if first_len & 0x80 == 0 {
        first_len as usize
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 {
            return Err(TlsError::Malformed("indefinite DER length"));
        }
        if n > 4 || *pos + n > input.len() {
            return Err(TlsError::Malformed("DER length too large"));
        }
        // DER lengths are minimal: no leading zero length byte,
        // long form only for lengths >= 128.
        if input[*pos] == 0 {
            return Err(TlsError::Malformed("non-minimal DER length"));
        }
        let mut value = 0usize;
        for i in 0..n {
            value = (value << 8) | input[*pos + i] as usize;
        }
        if value < 128 {
            return Err(TlsError::Malformed("non-minimal DER length"));
        }
        *pos += n;
        value
    };
    if *pos + len > input.len() {
        return Err(TlsError::Truncated);
    }
    let content = &input[*pos..*pos + len];
    *pos += len;
    Ok(Der {
        tag,
        content,
        raw: &input[start..*pos],
    })
}

fn der_expect<'a>(
    input: &'a [u8],
    pos: &mut usize,
    tag: u8,
    what: &'static str,
) -> Result<Der<'a>> {
    let der = der_read(input, pos)?;
    if der.tag != tag {
        return Err(TlsError::Malformed(what));
    }
    Ok(der)
}

fn der_children(content: &[u8]) -> Result<Vec<Der<'_>>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < content.len() {
        out.push(der_read(content, &mut pos)?);
    }
    Ok(out)
}

/// Decode an OID content into dotted form, e.g. "2.5.29.17".
fn oid_to_string(content: &[u8]) -> Result<String> {
    if content.is_empty() {
        return Err(TlsError::Malformed("empty OID"));
    }
    // Base-128 subidentifiers, DER-minimal (no leading 0x80) and
    // overflow-checked: a wrapping arc could alias a trusted OID.
    let mut subids: Vec<u64> = Vec::new();
    let mut i = 0;
    while i < content.len() {
        if content[i] == 0x80 {
            return Err(TlsError::Malformed("non-minimal OID arc"));
        }
        let mut value = 0u64;
        loop {
            let byte = *content
                .get(i)
                .ok_or(TlsError::Malformed("truncated OID arc"))?;
            i += 1;
            if value > (u64::MAX >> 7) {
                return Err(TlsError::Malformed("OID arc too large"));
            }
            value = (value << 7) | (byte & 0x7f) as u64;
            if byte & 0x80 == 0 {
                break;
            }
        }
        subids.push(value);
    }
    let first = subids[0];
    let (arc0, arc1) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut parts = vec![arc0.to_string(), arc1.to_string()];
    parts.extend(subids[1..].iter().map(|v| v.to_string()));
    Ok(parts.join("."))
}

/// Friendly name for OIDs this parser surfaces; dotted form otherwise.
pub fn oid_name(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.2.1" => "id-ecPublicKey",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.3.101.112" => "Ed25519",
        "2.5.29.17" => "subjectAltName",
        "2.5.29.19" => "basicConstraints",
        _ => "",
    }
}

fn der_string(der: &Der) -> Result<String> {
    // Strict per-tag decoding: lossy replacement would let two
    // different names display (and compare) as one.
    let text = match der.tag {
        0x0c => std::str::from_utf8(der.content)
            .map_err(|_| TlsError::Malformed("UTF8String not UTF-8"))?
            .to_string(),
        // PrintableString charset (RFC 5280).
        0x13 => {
            if !der.content.iter().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b' ' | b'\''
                            | b'('
                            | b')'
                            | b'+'
                            | b','
                            | b'-'
                            | b'.'
                            | b'/'
                            | b':'
                            | b'='
                            | b'?'
                    )
            }) {
                return Err(TlsError::Malformed("PrintableString charset"));
            }
            String::from_utf8_lossy(der.content).into_owned()
        }
        // IA5String / VisibleString: ASCII, no controls.
        0x16 | 0x1a => {
            if !der.content.iter().all(|b| (0x20..=0x7e).contains(b)) {
                return Err(TlsError::Malformed("IA5/VisibleString charset"));
            }
            String::from_utf8_lossy(der.content).into_owned()
        }
        // TeletexString: approximate as Latin-1, minus controls.
        0x14 => {
            if der.content.iter().any(|b| *b < 0x20 || *b == 0x7f) {
                return Err(TlsError::Malformed("TeletexString control"));
            }
            der.content.iter().map(|&b| b as char).collect()
        }
        // BMPString: UTF-16BE, even length, valid surrogates.
        0x1e => {
            if der.content.len() % 2 != 0 {
                return Err(TlsError::Malformed("BMPString odd length"));
            }
            let units: Vec<u16> = der
                .content
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).map_err(|_| TlsError::Malformed("BMPString surrogates"))?
        }
        _ => return Err(TlsError::Malformed("unsupported name string tag")),
    };
    Ok(text)
}

/// An X.501 Name as (OID, value) pairs in certificate order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Name {
    pub attributes: Vec<(String, String)>,
}

impl Name {
    pub fn common_name(&self) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(oid, _)| oid == "2.5.4.3")
            .map(|(_, v)| v.as_str())
    }
    /// "CN=example.com, O=Unify Test, C=US" style rendering.
    pub fn display(&self) -> String {
        // Escape separators and format/control characters so a
        // value cannot spoof extra attributes ("x, O=Fake") or
        // reorder the rendered name with bidi controls.
        fn esc(value: &str) -> String {
            let mut out = String::new();
            for c in value.chars() {
                match c {
                    ',' | '=' | '\\' => {
                        out.push('\\');
                        out.push(c);
                    }
                    c if c.is_control()
                        || (c as u32 & 0xffff) >= 0xfffe
                        || matches!(
                            c,
                            '\u{00ad}'
                                | '\u{034f}'
                                | '\u{061c}'
                                | '\u{115f}'
                                | '\u{1160}'
                                | '\u{17b4}'
                                | '\u{17b5}'
                                | '\u{180b}'..='\u{180f}'
                                | '\u{200b}'..='\u{200f}'
                                | '\u{2028}'..='\u{202e}'
                                | '\u{2060}'..='\u{206f}'
                                | '\u{2800}'
                                | '\u{3164}'
                                | '\u{fe00}'..='\u{fe0f}'
                                | '\u{feff}'
                                | '\u{ffa0}'
                                | '\u{fff9}'..='\u{fffc}'
                                | '\u{1bca0}'..='\u{1bca3}'
                                | '\u{1d173}'..='\u{1d17a}'
                                | '\u{e0000}'..='\u{e007f}'
                                | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                        ) =>
                    {
                        out.push_str(&format!("\\u{{{:04x}}}", c as u32));
                    }
                    c => out.push(c),
                }
            }
            out
        }
        self.attributes
            .iter()
            .map(|(oid, value)| {
                let name = oid_name(oid);
                if name.is_empty() {
                    format!("{oid}={}", esc(value))
                } else {
                    format!("{name}={}", esc(value))
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn parse_name(content: &[u8]) -> Result<Name> {
    let mut attributes = Vec::new();
    for rdn in der_children(content)? {
        if rdn.tag != 0x31 || rdn.content.is_empty() {
            return Err(TlsError::Malformed("RDN is not a non-empty SET"));
        }
        let atvs = der_children(rdn.content)?;
        // RDN is a DER SET OF AttributeTypeAndValue: encodings are
        // sorted and unique, or the same name has two spellings.
        if atvs.windows(2).any(|w| w[0].raw >= w[1].raw) {
            return Err(TlsError::Malformed("RDN SET not in DER order"));
        }
        for atv in atvs {
            if atv.tag != 0x30 {
                return Err(TlsError::Malformed("attribute is not a SEQUENCE"));
            }
            let parts = der_children(atv.content)?;
            if parts.len() != 2 || parts[0].tag != 0x06 {
                return Err(TlsError::Malformed("attribute type/value"));
            }
            let oid = oid_to_string(parts[0].content)?;
            // countryName is PrintableString SIZE(2) (RFC 5280).
            if oid == "2.5.4.6" && (parts[1].tag != 0x13 || parts[1].content.len() != 2) {
                return Err(TlsError::Malformed("countryName encoding"));
            }
            attributes.push((oid, der_string(&parts[1])?));
        }
    }
    Ok(Name { attributes })
}

/// A UTC date-time from a certificate validity field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub unix_seconds: i64,
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_cert_time(der: &Der) -> Result<CertTime> {
    // RFC 5280: UTCTime YYMMDDHHMMSSZ, GeneralizedTime
    // YYYYMMDDHHMMSSZ -- seconds and Zulu are required, every
    // field is digits, and ranges (incl. leap-day) are real.
    // (The old parser read the seconds only when the byte after
    // them was a digit, so Zulu times always reported :00.)
    let text = std::str::from_utf8(der.content)
        .map_err(|_| TlsError::Malformed("certificate time not ASCII"))?;
    if !text
        .bytes()
        .take_while(|b| *b != b'Z')
        .all(|b| b.is_ascii_digit())
    {
        return Err(TlsError::Malformed("certificate time digits"));
    }
    let (year, rest) = match der.tag {
        0x17 => {
            if text.len() != 13 {
                return Err(TlsError::Malformed("UTCTime length"));
            }
            let yy = text[0..2]
                .parse::<i64>()
                .map_err(|_| TlsError::Malformed("certificate time digits"))?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &text[2..])
        }
        0x18 => {
            if text.len() != 15 {
                return Err(TlsError::Malformed("GeneralizedTime length"));
            }
            (
                text[0..4]
                    .parse::<i64>()
                    .map_err(|_| TlsError::Malformed("certificate time digits"))?,
                &text[4..],
            )
        }
        _ => return Err(TlsError::Malformed("validity time tag")),
    };
    if !rest.ends_with('Z') || !rest[..10].bytes().all(|b| b.is_ascii_digit()) {
        return Err(TlsError::Malformed("certificate time format"));
    }
    let field = |a: usize, b: usize| rest[a..b].parse::<u32>().unwrap_or(u32::MAX);
    let (month, day, hour, minute, second) = (
        field(0, 2),
        field(2, 4),
        field(4, 6),
        field(6, 8),
        field(8, 10),
    );
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(TlsError::Malformed("certificate time month")),
    };
    if day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return Err(TlsError::Malformed("certificate time range"));
    }
    let unix_seconds = days_from_civil(year, month, day) * 86_400
        + hour as i64 * 3600
        + minute as i64 * 60
        + second as i64;
    Ok(CertTime {
        year: year as i32,
        month,
        day,
        hour,
        minute,
        second,
        unix_seconds,
    })
}

/// A parsed X.509 certificate. Parsing is not validation: no chain,
/// signature, or revocation checking happens here.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub raw: Vec<u8>,
    /// Raw TBSCertificate encoding (the signed bytes).
    pub tbs_raw: Vec<u8>,
    /// 1, 2, or 3.
    pub version: u8,
    pub serial: Vec<u8>,
    pub signature_algorithm: String,
    /// Raw signatureAlgorithm parameters encoding (e.g. PSS params), if any.
    pub signature_params: Option<Vec<u8>>,
    /// signatureValue BIT STRING contents (unused-bits byte removed).
    pub signature: Vec<u8>,
    pub issuer: Name,
    pub subject: Name,
    pub not_before: CertTime,
    pub not_after: CertTime,
    pub spki_algorithm: String,
    /// Raw subjectPublicKeyInfo encoding.
    pub spki_raw: Vec<u8>,
    /// subjectPublicKey BIT STRING contents (unused-bits byte removed).
    pub public_key_bytes: Vec<u8>,
    pub san_dns_names: Vec<String>,
    pub san_ip_addresses: Vec<String>,
    /// basicConstraints cA flag when the extension is present.
    pub is_ca: Option<bool>,
    /// (OID, critical, value bytes) for every extension present.
    pub extensions: Vec<(String, bool, Vec<u8>)>,
}

impl Certificate {
    pub fn is_valid_at(&self, unix_seconds: i64) -> bool {
        self.not_before.unix_seconds <= self.not_after.unix_seconds
            && unix_seconds >= self.not_before.unix_seconds
            && unix_seconds <= self.not_after.unix_seconds
    }
    pub fn verify_hostname(&self, hostname: &str) -> bool {
        verify_hostname(self, hostname)
    }
}

/// AlgorithmIdentifier parameters must match the algorithm: RSA
/// PKCS#1 takes NULL-or-absent, ECDSA/EdDSA take none, EC SPKI
/// parameters are the curve OID. A signature that verifies under
/// incoherent parameters is still an incoherent certificate.
fn check_algorithm_params(oid: &str, params: Option<&Der>, spki: bool) -> Result<()> {
    let null_or_absent = match params {
        None => true,
        Some(p) => p.tag == 0x05 && p.content.is_empty(),
    };
    let ok = match oid {
        // sha*WithRSAEncryption / rsaEncryption
        "1.2.840.113549.1.1.1"
        | "1.2.840.113549.1.1.4"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13"
        | "1.2.840.113549.1.1.14" => null_or_absent,
        // RSASSA-PSS: parameters, when present, are a SEQUENCE
        // (fully parsed by verify::parse_pss_params at use).
        "1.2.840.113549.1.1.10" => params.is_none_or(|p| p.tag == 0x30),
        // ecdsa-with-SHA*, Ed25519/Ed448, X25519/X448: no parameters.
        "1.2.840.10045.4.3.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10045.4.3.3"
        | "1.2.840.10045.4.3.4"
        | "1.3.101.112"
        | "1.3.101.113"
        | "1.3.101.110"
        | "1.3.101.111" => params.is_none(),
        // id-ecPublicKey SPKI parameters are the named-curve OID.
        "1.2.840.10045.2.1" if spki => params.is_some_and(|p| p.tag == 0x06),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(TlsError::Malformed("algorithm parameters"))
    }
}

fn parse_algorithm_oid(content: &[u8]) -> Result<String> {
    let parts = der_children(content)?;
    if parts.is_empty() || parts.len() > 2 || parts[0].tag != 0x06 {
        return Err(TlsError::Malformed("algorithm identifier"));
    }
    oid_to_string(parts[0].content)
}

fn parse_san(value: &[u8], cert: &mut Certificate) -> Result<()> {
    let mut pos = 0;
    let seq = der_expect(value, &mut pos, 0x30, "subjectAltName sequence")?;
    if pos != value.len() || seq.content.is_empty() {
        return Err(TlsError::Malformed("subjectAltName trailing/empty"));
    }
    for name in der_children(seq.content)? {
        match name.tag {
            // [2] dNSName IA5String (implicit, primitive context).
            0x82 => {
                let dns = std::str::from_utf8(name.content)
                    .map_err(|_| TlsError::Malformed("dNSName not ASCII"))?;
                if !valid_dns_name(dns, true) {
                    return Err(TlsError::Malformed("dNSName not a DNS name"));
                }
                if cert
                    .san_dns_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(dns))
                {
                    return Err(TlsError::Malformed("duplicate dNSName SAN"));
                }
                cert.san_dns_names.push(dns.to_string());
            }
            // [7] iPAddress OCTET STRING: exactly 4 or 16 bytes
            // in a SAN (8/32 is the name-constraints form).
            0x87 => {
                let ip = match name.content.len() {
                    4 => std::net::IpAddr::from(<[u8; 4]>::try_from(name.content).unwrap()),
                    16 => std::net::IpAddr::from(<[u8; 16]>::try_from(name.content).unwrap()),
                    _ => return Err(TlsError::Malformed("iPAddress SAN length")),
                };
                let ip = ip.to_string();
                if cert.san_ip_addresses.contains(&ip) {
                    return Err(TlsError::Malformed("duplicate iPAddress SAN"));
                }
                cert.san_ip_addresses.push(ip);
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_basic_constraints(value: &[u8]) -> Result<bool> {
    let mut pos = 0;
    let seq = der_expect(value, &mut pos, 0x30, "basicConstraints")?;
    if pos != value.len() {
        return Err(TlsError::Malformed("basicConstraints trailing"));
    }
    let children = der_children(seq.content)?;
    let mut is_ca = false;
    let mut seen_bool = false;
    let mut seen_path_len = false;
    for child in children {
        match child.tag {
            0x01 if !seen_bool && !seen_path_len => {
                // DER BOOLEAN is one byte, 0x00 or 0xff.
                if child.content.len() != 1 || !matches!(child.content[0], 0x00 | 0xff) {
                    return Err(TlsError::Malformed("basicConstraints cA boolean"));
                }
                is_ca = child.content[0] == 0xff;
                seen_bool = true;
            }
            0x02 if !seen_path_len => {
                // pathLenConstraint: canonical non-negative, and
                // only meaningful for a CA.
                if child.content.is_empty()
                    || child.content[0] & 0x80 != 0
                    || (child.content.len() > 1
                        && child.content[0] == 0
                        && child.content[1] & 0x80 == 0)
                    || !is_ca
                {
                    return Err(TlsError::Malformed("basicConstraints pathLen"));
                }
                seen_path_len = true;
            }
            _ => return Err(TlsError::Malformed("basicConstraints structure")),
        }
    }
    Ok(is_ca)
}

/// Parse one DER-encoded X.509 certificate.
pub fn parse_certificate(der_bytes: &[u8]) -> Result<Certificate> {
    let mut pos = 0;
    let outer = der_expect(der_bytes, &mut pos, 0x30, "certificate sequence")?;
    if pos != der_bytes.len() {
        return Err(TlsError::Malformed("trailing bytes after certificate"));
    }
    let parts = der_children(outer.content)?;
    if parts.len() != 3 {
        return Err(TlsError::Malformed("certificate must have 3 parts"));
    }
    let tbs = &parts[0];
    if tbs.tag != 0x30 || parts[1].tag != 0x30 {
        return Err(TlsError::Malformed("certificate part tags"));
    }
    let signature_algorithm = parse_algorithm_oid(parts[1].content)?;
    let signature_params = {
        let alg_parts = der_children(parts[1].content)?;
        check_algorithm_params(&signature_algorithm, alg_parts.get(1), false)?;
        if alg_parts.len() > 1 {
            Some(alg_parts[1].raw.to_vec())
        } else {
            None
        }
    };
    if parts[2].tag != 0x03 || parts[2].content.len() < 2 || parts[2].content[0] != 0 {
        return Err(TlsError::Malformed("signature BIT STRING"));
    }
    let signature = parts[2].content[1..].to_vec();

    let fields = der_children(tbs.content)?;
    let mut i = 0;
    let mut version = 1u8;
    if i < fields.len() && fields[i].tag == 0xa0 {
        // [0] EXPLICIT version integer.
        let inner = der_children(fields[i].content)?;
        if inner.len() != 1 || inner[0].tag != 0x02 || inner[0].content.len() != 1 {
            return Err(TlsError::Malformed("certificate version"));
        }
        if inner[0].content[0] == 0 || inner[0].content[0] > 2 {
            // Explicit v1 is the DER default value and must be
            // omitted; v4+ does not exist.
            return Err(TlsError::Malformed("certificate version"));
        }
        version = inner[0].content[0] + 1;
        i += 1;
    }
    let need = |i: usize| -> Result<&Der> {
        fields
            .get(i)
            .ok_or(TlsError::Malformed("TBSCertificate field missing"))
    };
    let serial_field = need(i)?;
    // Serial: canonical non-negative INTEGER, 1..=20 octets
    // (serial 0 exists in real roots, e.g. GoDaddy G2)
    // (RFC 5280), no sign-pad-only/non-minimal spellings.
    if serial_field.tag != 0x02
        || serial_field.content.is_empty()
        || serial_field.content.len() > 20
        || serial_field.content[0] & 0x80 != 0
        || (serial_field.content.len() > 1
            && serial_field.content[0] == 0
            && serial_field.content[1] & 0x80 == 0)
    {
        return Err(TlsError::Malformed("certificate serial"));
    }
    let serial = serial_field.content.to_vec();
    i += 1;
    // The TBS signature algorithm must be byte-identical to the
    // outer one; a mismatch is an incoherent certificate.
    if need(i)?.tag != 0x30 || need(i)?.raw != parts[1].raw {
        return Err(TlsError::Malformed("signature algorithm mismatch"));
    }
    i += 1;
    if need(i)?.tag != 0x30 {
        return Err(TlsError::Malformed("issuer name tag"));
    }
    let issuer = parse_name(need(i)?.content)?;
    if issuer.attributes.is_empty() {
        return Err(TlsError::Malformed("empty issuer name"));
    }
    i += 1;
    if need(i)?.tag != 0x30 {
        return Err(TlsError::Malformed("validity tag"));
    }
    let validity = der_children(need(i)?.content)?;
    if validity.len() != 2 {
        return Err(TlsError::Malformed("validity sequence"));
    }
    let not_before = parse_cert_time(&validity[0])?;
    let not_after = parse_cert_time(&validity[1])?;
    if not_before.unix_seconds > not_after.unix_seconds {
        return Err(TlsError::Malformed("validity window runs backwards"));
    }
    i += 1;
    if need(i)?.tag != 0x30 {
        return Err(TlsError::Malformed("subject name tag"));
    }
    let subject = parse_name(need(i)?.content)?;
    i += 1;
    let spki = need(i)?;
    if spki.tag != 0x30 {
        return Err(TlsError::Malformed("subjectPublicKeyInfo tag"));
    }
    let spki_raw = spki.raw.to_vec();
    let spki_parts = der_children(spki.content)?;
    if spki_parts.len() != 2
        || spki_parts[0].tag != 0x30
        || spki_parts[1].tag != 0x03
        || spki_parts[1].content.len() < 2
        || spki_parts[1].content[0] != 0
    {
        return Err(TlsError::Malformed("subjectPublicKeyInfo"));
    }
    let spki_algorithm = parse_algorithm_oid(spki_parts[0].content)?;
    {
        let alg_parts = der_children(spki_parts[0].content)?;
        check_algorithm_params(&spki_algorithm, alg_parts.get(1), true)?;
    }
    let public_key_bytes = spki_parts[1].content[1..].to_vec();
    i += 1;

    let mut cert = Certificate {
        raw: der_bytes.to_vec(),
        tbs_raw: tbs.raw.to_vec(),
        version,
        serial,
        signature_algorithm,
        signature_params,
        signature,
        issuer,
        subject,
        not_before,
        not_after,
        spki_algorithm,
        spki_raw,
        public_key_bytes,
        san_dns_names: Vec::new(),
        san_ip_addresses: Vec::new(),
        is_ca: None,
        extensions: Vec::new(),
    };

    // Optional [1] issuerUniqueID, [2] subjectUniqueID,
    // [3] extensions: in order, each at most once, extensions
    // only in v3. Unknown optional fields refuse.
    let mut last_optional = 0u8;
    while i < fields.len() {
        let field = &fields[i];
        let which = match field.tag {
            0x81 => 1,
            0x82 => 2,
            0xa3 => 3,
            _ => return Err(TlsError::Malformed("unknown TBSCertificate field")),
        };
        if which <= last_optional || version == 1 {
            return Err(TlsError::Malformed(
                "TBSCertificate optional field order/version",
            ));
        }
        last_optional = which;
        if matches!(field.tag, 0x81 | 0x82) {
            // Implicit BIT STRING: unused-bits byte, then data
            // whose unused low bits are zero.
            let c = field.content;
            if c.len() < 2
                || c[0] > 7
                || (c[0] > 0 && c[c.len() - 1] & ((1u16 << c[0]) - 1) as u8 != 0)
            {
                return Err(TlsError::Malformed("uniqueID BIT STRING"));
            }
        }
        if field.tag == 0xa3 {
            if version != 3 {
                return Err(TlsError::Malformed("extensions require v3"));
            }
            let inner = der_children(field.content)?;
            if inner.len() != 1 || inner[0].tag != 0x30 || inner[0].content.is_empty() {
                return Err(TlsError::Malformed("extensions wrapper"));
            }
            for ext in der_children(inner[0].content)? {
                if ext.tag != 0x30 {
                    return Err(TlsError::Malformed("extension structure"));
                }
                let ext_parts = der_children(ext.content)?;
                if !(2..=3).contains(&ext_parts.len()) || ext_parts[0].tag != 0x06 {
                    return Err(TlsError::Malformed("extension structure"));
                }
                let oid = oid_to_string(ext_parts[0].content)?;
                if cert.extensions.iter().any(|(o, _, _)| *o == oid) {
                    return Err(TlsError::Malformed("duplicate certificate extension"));
                }
                let (critical, value_part) = if ext_parts.len() == 3 {
                    // critical is a DER BOOLEAN TRUE (0xff); a
                    // false value must be omitted, not spelled.
                    if ext_parts[1].tag != 0x01 || ext_parts[1].content != [0xff] {
                        return Err(TlsError::Malformed("extension critical flag"));
                    }
                    (true, &ext_parts[2])
                } else {
                    (false, &ext_parts[1])
                };
                if value_part.tag != 0x04 {
                    return Err(TlsError::Malformed("extension value tag"));
                }
                let value = value_part.content.to_vec();
                match oid.as_str() {
                    "2.5.29.17" => parse_san(&value, &mut cert)?,
                    "2.5.29.19" => cert.is_ca = Some(parse_basic_constraints(&value)?),
                    _ => {}
                }
                cert.extensions.push((oid, critical, value));
            }
        }
        i += 1;
    }
    if cert.subject.attributes.is_empty()
        && !cert
            .extensions
            .iter()
            .any(|(oid, critical, _)| oid == "2.5.29.17" && *critical)
    {
        // An empty subject is only legal when a critical SAN
        // carries the identity (RFC 5280 §4.1.2.6).
        return Err(TlsError::Malformed(
            "empty subject without critical subjectAltName",
        ));
    }
    Ok(cert)
}

/// Verify `cert`'s signature using the issuer certificate's public key.
/// Supports sha256/384/512WithRSAEncryption, RSASSA-PSS (parameters from
/// the certificate), ecdsa-with-SHA256/384/512 (P-256 issuer), and
/// Ed25519. This checks the signature only — chain building, validity,
/// and name constraints are the caller's job.
pub fn verify_certificate_signature(issuer: &Certificate, cert: &Certificate) -> bool {
    use crate::verify::{parse_pss_params, parse_spki, verify_ed25519, HashAlg};
    let Some(spki) = parse_spki(&issuer.spki_raw) else {
        return false;
    };
    let message = &cert.tbs_raw;
    let signature = &cert.signature;
    match cert.signature_algorithm.as_str() {
        "1.2.840.113549.1.1.11" | "1.2.840.113549.1.1.12" | "1.2.840.113549.1.1.13" => {
            let hash = match cert.signature_algorithm.as_str() {
                "1.2.840.113549.1.1.11" => HashAlg::Sha256,
                "1.2.840.113549.1.1.12" => HashAlg::Sha384,
                _ => HashAlg::Sha512,
            };
            spki.rsa_key()
                .map(|k| k.verify_pkcs1_v15(hash, message, signature))
                .unwrap_or(false)
        }
        "1.2.840.113549.1.1.10" => {
            let Some(params) = cert.signature_params.as_deref().and_then(parse_pss_params) else {
                return false;
            };
            spki.rsa_key()
                .map(|k| {
                    k.verify_pss(
                        params.hash,
                        params.mgf_hash,
                        Some(params.salt_len),
                        message,
                        signature,
                    )
                })
                .unwrap_or(false)
        }
        "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4" => {
            let hash = match cert.signature_algorithm.as_str() {
                "1.2.840.10045.4.3.2" => HashAlg::Sha256,
                "1.2.840.10045.4.3.3" => HashAlg::Sha384,
                _ => HashAlg::Sha512,
            };
            spki.p256_key()
                .map(|k| k.verify(hash, message, signature))
                .unwrap_or(false)
        }
        "1.3.101.112" => spki
            .ed25519_key()
            .map(|k| verify_ed25519(&k, message, signature))
            .unwrap_or(false),
        _ => false,
    }
}

/// Does `pattern` (a SAN dNSName, possibly `*.example.com`) match
/// `hostname`? Wildcards cover exactly one left-most label, matching is
/// case-insensitive, and a trailing dot on the hostname is ignored.
pub fn hostname_matches(pattern: &str, hostname: &str) -> bool {
    // One trailing dot on the hostname is the root label; the
    // pattern (a SAN) must already be a strict DNS name.
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    if !valid_dns_name(pattern, true) || !valid_dns_name(hostname, false) {
        return false;
    }
    let pattern = pattern.to_ascii_lowercase();
    let hostname = hostname.to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Hostname must be <one-label>.<suffix>.
        let Some((label, rest)) = hostname.split_once('.') else {
            return false;
        };
        return !label.is_empty() && rest == suffix;
    }
    pattern == hostname
}

/// Verify a hostname against the certificate's SANs (RFC 6125 style):
/// IP literals must match an iPAddress SAN exactly; DNS names must
/// match a dNSName SAN. The subject CN is deliberately not consulted —
/// modern validators require SANs.
pub fn verify_hostname(cert: &Certificate, hostname: &str) -> bool {
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    if let Ok(ip) = hostname.parse::<std::net::IpAddr>() {
        // Compare parsed addresses so compressed/expanded IPv6
        // spellings of one address match each other.
        return cert
            .san_ip_addresses
            .iter()
            .any(|san| san.parse::<std::net::IpAddr>() == Ok(ip));
    }
    cert.san_dns_names
        .iter()
        .any(|pattern| hostname_matches(pattern, hostname))
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    // RFC 8448 section 3, simple 1-RTT handshake (X25519). The trace
    // uses TLS_AES_128_GCM_SHA256; the SHA-256 key schedule values are
    // identical for our ChaCha20 suite except traffic key length.
    const RFC8448_CLIENT_HELLO: &str = "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001";
    const RFC8448_SERVER_HELLO: &str = "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304";

    #[test]
    fn rfc8448_key_schedule() {
        let client_private =
            arr32("49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005");
        let server_public =
            arr32("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f");
        let shared = x25519(&client_private, &server_public);
        assert_eq!(
            shared,
            arr32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
        );

        let suite = CipherSuite::Aes128GcmSha256; // the trace's suite
        let early = early_secret(suite, None);
        assert_eq!(
            early,
            arr32("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a").to_vec()
        );
        assert_eq!(
            derive_secret(suite, &early, "derived", &empty_hash(suite)),
            arr32("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
        );
        let handshake = handshake_secret(suite, &early, &shared);
        assert_eq!(
            handshake,
            arr32("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac").to_vec()
        );

        let mut transcript = Transcript::new();
        transcript.update(&unhex(RFC8448_CLIENT_HELLO));
        transcript.update(&unhex(RFC8448_SERVER_HELLO));
        let th = transcript.hash(suite);
        assert_eq!(
            th,
            arr32("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8").to_vec()
        );

        let schedule = KeySchedule::from_shared_secret(suite, &shared, &th);
        assert_eq!(schedule.handshake_secret, handshake);
        assert_eq!(
            schedule.client_handshake_traffic_secret,
            arr32("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21").to_vec()
        );
        assert_eq!(
            schedule.server_handshake_traffic_secret,
            arr32("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38").to_vec()
        );
        assert_eq!(
            derive_secret(suite, &handshake, "derived", &empty_hash(suite)),
            arr32("43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4")
        );
        assert_eq!(
            schedule.master_secret,
            arr32("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919").to_vec()
        );

        // Key/IV derivation matches the trace (AES-128: 16-byte key).
        let server_keys =
            TrafficKeys::from_secret(suite, &schedule.server_handshake_traffic_secret);
        assert_eq!(server_keys.key.len(), 16);
        assert_eq!(server_keys.iv, unhex("5d313eb2671276ee13000b30").as_slice());
        let client_keys =
            TrafficKeys::from_secret(suite, &schedule.client_handshake_traffic_secret);
        assert_eq!(client_keys.iv, unhex("5bd3c71b836e0b76bb73265f").as_slice());

        assert_eq!(
            finished_key(suite, &schedule.server_handshake_traffic_secret),
            arr32("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8").to_vec()
        );
        assert_eq!(
            finished_key(suite, &schedule.client_handshake_traffic_secret),
            arr32("b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4").to_vec()
        );

        // Application secrets + client Finished from the trace's
        // transcript hash through the server Finished.
        let th_sf = arr32("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
        let app = schedule.application_secrets(&th_sf);
        assert_eq!(
            app.client_application_traffic_secret,
            arr32("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5").to_vec()
        );
        assert_eq!(
            app.server_application_traffic_secret,
            arr32("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643").to_vec()
        );
        assert_eq!(
            app.exporter_master_secret,
            arr32("fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50").to_vec()
        );
        let verify_data =
            finished_verify_data(suite, &schedule.client_handshake_traffic_secret, &th_sf);
        assert_eq!(
            verify_data,
            arr32("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61").to_vec()
        );
        assert!(verify_finished(
            suite,
            &schedule.client_handshake_traffic_secret,
            &th_sf,
            &verify_data
        )
        .is_ok());
        let mut bad = verify_data.clone();
        bad[0] ^= 1;
        assert_eq!(
            verify_finished(
                suite,
                &schedule.client_handshake_traffic_secret,
                &th_sf,
                &bad
            ),
            Err(TlsError::BadFinished)
        );

        // Resumption master secret and ticket PSK from the trace.
        let th_cf = arr32("209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d");
        let rms = schedule.resumption_master_secret(&th_cf);
        assert_eq!(
            rms,
            arr32("7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c").to_vec()
        );
        assert_eq!(
            hkdf_expand_label(suite, &rms, "resumption", &[0, 0], 32),
            unhex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3")
        );
    }

    #[test]
    fn client_hello_structure() {
        let x25519_public = x25519_base(&[9u8; 32]);
        let p256_public = p256_public_key(&p256_private_from_seed(&[10u8; 32])).unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            server_name: Some("example.com".into()),
            random: [7u8; 32],
            session_id: Vec::new(),
            alpn: vec!["h2".into(), "http/1.1".into()],
            cipher_suites: CipherSuite::ALL.to_vec(),
            supported_groups: vec![GROUP_X25519, GROUP_SECP256R1],
            key_shares: vec![
                (GROUP_X25519, x25519_public.to_vec()),
                (GROUP_SECP256R1, p256_public.to_vec()),
            ],
            cookie: None,
        })
        .unwrap();
        assert_eq!(hello.handshake[0], handshake_type::CLIENT_HELLO);
        let (record, consumed) = decode_record(&hello.record).unwrap();
        assert_eq!(consumed, hello.record.len());
        assert_eq!(record.content_type, content_type::HANDSHAKE);
        assert_eq!(record.fragment, hello.handshake);
        // SNI, ALPN and both public keys appear verbatim.
        let body = &hello.handshake[4..];
        assert!(body.windows(11).any(|w| w == b"example.com"));
        assert!(body.windows(2).any(|w| w == b"h2"));
        assert!(body.windows(32).any(|w| w == x25519_public));
        assert!(body.windows(65).any(|w| w == p256_public));
        // supported_versions offers exactly TLS 1.3.
        assert!(body
            .windows(7)
            .any(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]));
        // All three cipher suites offered, AES-128 first.
        assert!(body
            .windows(8)
            .any(|w| w == [0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]));
        // supported_groups [x25519, secp256r1]; key_share carries both.
        assert!(body
            .windows(8)
            .any(|w| w == [0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d]));
        assert!(body.windows(4).any(|w| w == [0x00, 0x1d, 0x00, 0x20]));
        assert!(body.windows(4).any(|w| w == [0x00, 0x17, 0x00, 0x41]));
    }

    #[test]
    fn server_hello_parse_rfc8448() {
        let raw = unhex(RFC8448_SERVER_HELLO);
        let hello = parse_server_hello(&raw[4..]).unwrap();
        assert_eq!(hello.cipher_suite, 0x1301); // trace suite, parse-only
        assert_eq!(hello.supported_version, Some(TLS13));
        assert!(!hello.is_hello_retry_request);
        let (group, key) = hello.key_share.unwrap();
        assert_eq!(group, GROUP_X25519);
        assert_eq!(
            key,
            unhex("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f")
        );
        // Truncation and garbage are errors, not panics.
        assert!(parse_server_hello(&raw[4..20]).is_err());
        assert!(parse_server_hello(&[0xff; 64]).is_err());
    }

    #[test]
    fn record_layer_round_trip_and_limits() {
        let bytes = encode_record(content_type::HANDSHAKE, b"hello").unwrap();
        assert_eq!(&bytes[..5], &[22, 0x03, 0x03, 0x00, 0x05]);
        let (record, consumed) = decode_record(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(record.fragment, b"hello");
        assert_eq!(decode_record(&bytes[..4]), Err(TlsError::Truncated));
        assert_eq!(decode_record(&bytes[..7]), Err(TlsError::Truncated));
        // Oversized announced length is rejected before allocation.
        let huge = [23, 0x03, 0x03, 0xff, 0xff];
        assert!(matches!(decode_record(&huge), Err(TlsError::Malformed(_))));
    }

    #[test]
    fn aead_record_limits_enforced() {
        assert_eq!(
            CipherSuite::Aes128GcmSha256.confidentiality_limit(),
            1 << 24
        );
        assert_eq!(
            CipherSuite::Aes256GcmSha384.confidentiality_limit(),
            1 << 24
        );
        assert_eq!(
            CipherSuite::ChaCha20Poly1305Sha256.confidentiality_limit(),
            u64::MAX
        );
        let suite = CipherSuite::Aes128GcmSha256;
        let secret = vec![42u8; suite.hash_len()];
        let limit = suite.confidentiality_limit();
        // Sender: last record under the key is allowed, the next
        // is refused until KeyUpdate rotates the key.
        let mut tx = RecordProtector::new(suite, &secret);
        tx.sequence = limit - 1;
        assert!(tx.encrypt(content_type::APPLICATION_DATA, b"x").is_ok());
        assert_eq!(
            tx.encrypt(content_type::APPLICATION_DATA, b"x"),
            Err(TlsError::KeyUpdateRequired)
        );
        // Receiver: one grace record past the limit (for a
        // KeyUpdate sent at the limit), then refusal.
        let mut tx = RecordProtector::new(suite, &secret);
        tx.sequence = limit;
        // Forge the grace record by bypassing the sender limit:
        // encrypt at limit-1 on a clone, then present it to a
        // receiver already at the limit... nonce sequences must
        // match, so instead drive both to the limit together.
        let mut tx = RecordProtector::new(suite, &secret);
        let mut rx = RecordUnprotector::new(suite, &secret);
        tx.sequence = limit - 1;
        rx.sequence = limit - 1;
        let record = tx.encrypt(content_type::HANDSHAKE, b"key-update").unwrap();
        assert!(rx.decrypt(&record).is_ok());
        assert_eq!(rx.sequence(), limit);
        // Further records under this key are refused by the
        // receiver once past the grace record.
        rx.sequence = limit + 1;
        let mut tx = RecordProtector::new(suite, &secret);
        tx.sequence = limit - 1;
        let record = tx.encrypt(content_type::APPLICATION_DATA, b"x").unwrap();
        assert_eq!(rx.decrypt(&record), Err(TlsError::KeyUpdateRequired));
    }

    #[test]
    fn protected_record_round_trip() {
        for suite in CipherSuite::ALL {
            protected_record_round_trip_suite(suite);
        }
    }

    fn protected_record_round_trip_suite(suite: CipherSuite) {
        let secret = vec![42u8; suite.hash_len()];
        let mut tx = RecordProtector::new(suite, &secret);
        let mut rx = RecordUnprotector::new(suite, &secret);

        let r1 = tx
            .encrypt(content_type::HANDSHAKE, b"finished-bytes")
            .unwrap();
        assert_eq!(r1[0], content_type::APPLICATION_DATA);
        let (ty, plain) = rx.decrypt(&r1).unwrap();
        assert_eq!(ty, content_type::HANDSHAKE);
        assert_eq!(plain, b"finished-bytes");

        // Padding is stripped; sequence numbers advance the nonce, so
        // identical plaintexts encrypt differently.
        let r2 = tx
            .encrypt_padded(content_type::APPLICATION_DATA, b"GET / HTTP/1.1", 64)
            .unwrap();
        let r3 = tx
            .encrypt_padded(content_type::APPLICATION_DATA, b"GET / HTTP/1.1", 64)
            .unwrap();
        assert_ne!(r2, r3);
        assert_eq!(rx.decrypt(&r2).unwrap().1, b"GET / HTTP/1.1");
        assert_eq!(rx.decrypt(&r3).unwrap().1, b"GET / HTTP/1.1");

        // Tampering fails authentication; wrong secret too.
        let mut tx2 = RecordProtector::new(suite, &secret);
        let mut bad = tx2
            .encrypt(content_type::APPLICATION_DATA, b"secret")
            .unwrap();
        let n = bad.len();
        bad[n - 1] ^= 1;
        let mut rx2 = RecordUnprotector::new(suite, &secret);
        assert_eq!(rx2.decrypt(&bad), Err(TlsError::BadRecordMac));
        let good = RecordProtector::new(suite, &secret)
            .encrypt(content_type::APPLICATION_DATA, b"secret")
            .unwrap();
        let mut rx3 = RecordUnprotector::new(suite, &vec![43u8; suite.hash_len()]);
        assert_eq!(rx3.decrypt(&good), Err(TlsError::BadRecordMac));
        // Out-of-order delivery fails (sequence nonce mismatch).
        let mut tx4 = RecordProtector::new(suite, &secret);
        let _first = tx4.encrypt(content_type::APPLICATION_DATA, b"one").unwrap();
        let second = tx4.encrypt(content_type::APPLICATION_DATA, b"two").unwrap();
        let mut rx4 = RecordUnprotector::new(suite, &secret);
        assert_eq!(rx4.decrypt(&second), Err(TlsError::BadRecordMac));
    }

    #[test]
    fn handshake_framing_and_certificate_message() {
        let cert_body = {
            let mut body = vec![0u8]; // empty context
            let entry = {
                let mut e = Vec::new();
                let fake_der = [0x30, 0x03, 0x02, 0x01, 0x05];
                e.extend_from_slice(&[0, 0, fake_der.len() as u8]);
                e.extend_from_slice(&fake_der);
                e.extend_from_slice(&[0, 0]); // no extensions
                e
            };
            body.extend_from_slice(&[
                (entry.len() >> 16) as u8,
                (entry.len() >> 8) as u8,
                entry.len() as u8,
            ]);
            body.extend_from_slice(&entry);
            body
        };
        let msg = encode_handshake(handshake_type::CERTIFICATE, &cert_body);
        let fin = encode_handshake(handshake_type::FINISHED, &[1u8; 32]);
        let mut stream = msg.clone();
        stream.extend_from_slice(&fin);
        stream.extend_from_slice(&[20, 0, 0]); // partial next message
        let (messages, consumed) = parse_handshake_messages(&stream);
        assert_eq!(messages.len(), 2);
        assert_eq!(consumed, msg.len() + fin.len());
        let (context, entries) = parse_certificate_message(&messages[0].body).unwrap();
        assert!(context.is_empty());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].cert_data, vec![0x30, 0x03, 0x02, 0x01, 0x05]);

        let (scheme, sig) = parse_certificate_verify(&[0x08, 0x04, 0x00, 0x03, 1, 2, 3]).unwrap();
        assert_eq!(scheme, 0x0804);
        assert_eq!(sig, vec![1, 2, 3]);
    }

    /// Build a framed ServerHello (or HelloRetryRequest when
    /// `retry_group` is set, with optional cookie).
    fn server_hello(
        suite: CipherSuite,
        share: Option<(u16, Vec<u8>)>,
        retry_group: Option<u16>,
        cookie: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&LEGACY_VERSION.to_be_bytes());
        if retry_group.is_some() {
            body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        } else {
            body.extend_from_slice(&[21u8; 32]);
        }
        body.push(0); // session id echo
        body.extend_from_slice(&suite.to_u16().to_be_bytes());
        body.push(0);
        let mut extensions = Vec::new();
        push_extension(&mut extensions, 43, &[0x03, 0x04]);
        if let Some(cookie) = cookie {
            let mut ext = Vec::new();
            ext.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
            ext.extend_from_slice(cookie);
            push_extension(&mut extensions, 44, &ext);
        }
        if let Some(group) = retry_group {
            push_extension(&mut extensions, 51, &group.to_be_bytes());
        } else if let Some((group, key)) = share {
            let mut ext = Vec::new();
            ext.extend_from_slice(&group.to_be_bytes());
            ext.extend_from_slice(&(key.len() as u16).to_be_bytes());
            ext.extend_from_slice(&key);
            push_extension(&mut extensions, 51, &ext);
        }
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        encode_handshake(handshake_type::SERVER_HELLO, &body)
    }

    fn test_client(options: TlsClientOptions) -> TlsClient {
        TlsClient::with_keys_and_options(
            Some("example.com".into()),
            vec!["http/1.1".into()],
            options,
            [11u8; 32],
            p256_private_from_seed(&[12u8; 32]),
            [13u8; 32],
        )
    }

    #[test]
    fn tls_client_accepts_server_hello() {
        // X25519 + ChaCha20, as before.
        let mut client = test_client(TlsClientOptions::default());
        let record = client.client_hello_record().unwrap();
        assert_eq!(record[0], content_type::HANDSHAKE);
        let suite = CipherSuite::ChaCha20Poly1305Sha256;
        let sh = server_hello(
            suite,
            Some((GROUP_X25519, x25519_base(&[14u8; 32]).to_vec())),
            None,
            None,
        );
        let schedule = match client.accept_server_hello(&sh).unwrap() {
            ServerHelloOutcome::Established(s) => s,
            ServerHelloOutcome::Retry { .. } => panic!("unexpected retry"),
        };
        assert_eq!(schedule.suite, suite);
        assert_eq!(client.negotiated_group(), Some(GROUP_X25519));
        // Server side derives the same schedule from the shared secret.
        let shared = x25519(&[14u8; 32], &x25519_base(&[11u8; 32]));
        let expected =
            KeySchedule::from_shared_secret(suite, &shared, &client.transcript().hash(suite));
        assert_eq!(
            schedule.client_handshake_traffic_secret,
            expected.client_handshake_traffic_secret
        );
        let mut server_tx = RecordProtector::new(suite, &schedule.server_handshake_traffic_secret);
        let mut client_rx =
            RecordUnprotector::new(suite, &schedule.server_handshake_traffic_secret);
        let sealed = server_tx
            .encrypt(content_type::HANDSHAKE, b"encrypted-extensions")
            .unwrap();
        assert_eq!(
            client_rx.decrypt(&sealed).unwrap().1,
            b"encrypted-extensions"
        );
    }

    #[test]
    fn tls_client_accepts_p256_aes256() {
        // secp256r1 + TLS_AES_256_GCM_SHA384: 48-byte secrets, SHA-384
        // transcript, AES-256 record protection.
        let mut client = test_client(TlsClientOptions::default());
        client.client_hello_record().unwrap();
        let suite = CipherSuite::Aes256GcmSha384;
        let server_private = p256_private_from_seed(&[15u8; 32]);
        let sh = server_hello(
            suite,
            Some((
                GROUP_SECP256R1,
                p256_public_key(&server_private).unwrap().to_vec(),
            )),
            None,
            None,
        );
        let schedule = match client.accept_server_hello(&sh).unwrap() {
            ServerHelloOutcome::Established(s) => s,
            ServerHelloOutcome::Retry { .. } => panic!("unexpected retry"),
        };
        assert_eq!(schedule.suite, suite);
        assert_eq!(client.negotiated_group(), Some(GROUP_SECP256R1));
        assert_eq!(schedule.master_secret.len(), 48);
        let client_public = p256_public_key(&p256_private_from_seed(&[12u8; 32])).unwrap();
        let shared = p256_ecdh(&server_private, &client_public).unwrap();
        let expected =
            KeySchedule::from_shared_secret(suite, &shared, &client.transcript().hash(suite));
        assert_eq!(
            schedule.server_handshake_traffic_secret,
            expected.server_handshake_traffic_secret
        );
        let keys = TrafficKeys::from_secret(suite, &schedule.server_handshake_traffic_secret);
        assert_eq!(keys.key.len(), 32);
        // Finished verify_data is 48 bytes under SHA-384.
        let th = client.transcript().hash(suite);
        assert_eq!(th.len(), 48);
        let vd = finished_verify_data(suite, &schedule.client_handshake_traffic_secret, &th);
        assert_eq!(vd.len(), 48);
        assert!(
            verify_finished(suite, &schedule.client_handshake_traffic_secret, &th, &vd).is_ok()
        );
    }

    #[test]
    fn hello_retry_request_flow() {
        // Offer both groups but only send an X25519 share; the server
        // retries for secp256r1 with a cookie.
        let options = TlsClientOptions {
            key_share_groups: vec![GROUP_X25519],
            ..TlsClientOptions::default()
        };
        let mut client = test_client(options);
        let ch1_record = client.client_hello_record().unwrap();
        let ch1 = decode_record(&ch1_record).unwrap().0.fragment;
        let suite = CipherSuite::Aes128GcmSha256;
        let hrr = server_hello(suite, None, Some(GROUP_SECP256R1), Some(b"cookie-bytes"));
        let ch2_record = match client.accept_server_hello(&hrr).unwrap() {
            ServerHelloOutcome::Retry { group, record } => {
                assert_eq!(group, GROUP_SECP256R1);
                record
            }
            ServerHelloOutcome::Established(_) => panic!("expected retry"),
        };
        let ch2 = decode_record(&ch2_record).unwrap().0.fragment;
        // Cookie echoed, secp256r1 share present, x25519 share absent.
        assert!(ch2.windows(12).any(|w| w == b"cookie-bytes"));
        assert!(ch2.windows(4).any(|w| w == [0x00, 0x17, 0x00, 0x41]));
        assert!(!ch2.windows(4).any(|w| w == [0x00, 0x1d, 0x00, 0x20]));

        // A second HelloRetryRequest is illegal.
        let mut client2 = test_client(TlsClientOptions {
            key_share_groups: vec![GROUP_X25519],
            ..TlsClientOptions::default()
        });
        client2.client_hello_record().unwrap();
        assert!(matches!(
            client2.accept_server_hello(&hrr),
            Ok(ServerHelloOutcome::Retry { .. })
        ));
        assert!(client2.accept_server_hello(&hrr).is_err());

        // Final ServerHello completes; transcript must equal
        // message_hash(CH1) || HRR || CH2 || SH.
        let server_private = p256_private_from_seed(&[16u8; 32]);
        let sh = server_hello(
            suite,
            Some((
                GROUP_SECP256R1,
                p256_public_key(&server_private).unwrap().to_vec(),
            )),
            None,
            None,
        );
        let schedule = match client.accept_server_hello(&sh).unwrap() {
            ServerHelloOutcome::Established(s) => s,
            ServerHelloOutcome::Retry { .. } => panic!("unexpected second retry"),
        };
        let mut expected_transcript = Transcript::new();
        expected_transcript.update(&ch1);
        let message_hash = expected_transcript.message_hash_message(suite);
        let mut expected_transcript = Transcript::new();
        expected_transcript.update(&message_hash);
        expected_transcript.update(&hrr);
        expected_transcript.update(&ch2);
        expected_transcript.update(&sh);
        assert_eq!(
            client.transcript().hash(suite),
            expected_transcript.hash(suite)
        );
        let client_public = p256_public_key(&p256_private_from_seed(&[12u8; 32])).unwrap();
        let shared = p256_ecdh(&server_private, &client_public).unwrap();
        // Schedule was derived from Hash(message_hash..SH); recompute
        // the pre-SH transcript hash the same way.
        let mut pre_sh = Transcript::new();
        pre_sh.update(&message_hash);
        pre_sh.update(&hrr);
        pre_sh.update(&ch2);
        pre_sh.update(&sh);
        let expected = KeySchedule::from_shared_secret(suite, &shared, &pre_sh.hash(suite));
        assert_eq!(
            schedule.client_handshake_traffic_secret,
            expected.client_handshake_traffic_secret
        );
    }

    #[test]
    fn negotiation_rejections() {
        // Unoffered suite.
        let options = TlsClientOptions {
            cipher_suites: vec![CipherSuite::Aes128GcmSha256],
            ..TlsClientOptions::default()
        };
        let mut client = test_client(options);
        client.client_hello_record().unwrap();
        let sh = server_hello(
            CipherSuite::ChaCha20Poly1305Sha256,
            Some((GROUP_X25519, x25519_base(&[14u8; 32]).to_vec())),
            None,
            None,
        );
        assert!(client.accept_server_hello(&sh).is_err());

        // Server selects a group we sent no share for (without retry).
        let options = TlsClientOptions {
            key_share_groups: vec![GROUP_X25519],
            ..TlsClientOptions::default()
        };
        let mut client = test_client(options);
        client.client_hello_record().unwrap();
        let server_private = p256_private_from_seed(&[15u8; 32]);
        let sh = server_hello(
            CipherSuite::Aes128GcmSha256,
            Some((
                GROUP_SECP256R1,
                p256_public_key(&server_private).unwrap().to_vec(),
            )),
            None,
            None,
        );
        assert!(client.accept_server_hello(&sh).is_err());

        // Retry for a group whose share was already sent.
        let mut client = test_client(TlsClientOptions::default());
        client.client_hello_record().unwrap();
        let hrr = server_hello(CipherSuite::Aes128GcmSha256, None, Some(GROUP_X25519), None);
        assert!(client.accept_server_hello(&hrr).is_err());

        // Retry for an unoffered group.
        let options = TlsClientOptions {
            supported_groups: vec![GROUP_X25519],
            key_share_groups: vec![GROUP_X25519],
            ..TlsClientOptions::default()
        };
        let mut client = test_client(options);
        client.client_hello_record().unwrap();
        let hrr = server_hello(
            CipherSuite::Aes128GcmSha256,
            None,
            Some(GROUP_SECP256R1),
            None,
        );
        assert!(client.accept_server_hello(&hrr).is_err());

        // Invalid secp256r1 share (off-curve) and small-order X25519.
        let mut client = test_client(TlsClientOptions::default());
        client.client_hello_record().unwrap();
        let mut bad_share = p256_public_key(&server_private).unwrap().to_vec();
        bad_share[64] ^= 1;
        let sh = server_hello(
            CipherSuite::Aes128GcmSha256,
            Some((GROUP_SECP256R1, bad_share)),
            None,
            None,
        );
        assert!(client.accept_server_hello(&sh).is_err());

        let mut client = test_client(TlsClientOptions::default());
        client.client_hello_record().unwrap();
        let sh = server_hello(
            CipherSuite::Aes128GcmSha256,
            Some((GROUP_X25519, vec![0u8; 32])),
            None,
            None,
        );
        assert!(client.accept_server_hello(&sh).is_err());
    }

    // Self-signed RSA-2048 fixture generated with OpenSSL:
    // CN=example.com, O=Unify Test, C=US;
    // SAN DNS:example.com, DNS:*.example.com, DNS:localhost, IP:127.0.0.1;
    // notBefore 2026-12-13, notAfter 2036-12-10.
    const TEST_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x03, 0x8b, 0x30, 0x82, 0x02, 0x73, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14,
        0x37, 0xce, 0xaf, 0x3e, 0x28, 0x2b, 0xb4, 0x0a, 0xb9, 0x7c, 0x16, 0xc2, 0xf7, 0x3c, 0xe5,
        0x65, 0x87, 0x4c, 0x83, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x38, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04,
        0x03, 0x0c, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x31,
        0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x0a, 0x55, 0x6e, 0x69, 0x66, 0x79,
        0x20, 0x54, 0x65, 0x73, 0x74, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
        0x02, 0x55, 0x53, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x31, 0x33, 0x30, 0x35,
        0x34, 0x32, 0x33, 0x39, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x31, 0x32, 0x31, 0x30, 0x30, 0x35,
        0x34, 0x32, 0x33, 0x39, 0x5a, 0x30, 0x38, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04,
        0x03, 0x0c, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x31,
        0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x0a, 0x55, 0x6e, 0x69, 0x66, 0x79,
        0x20, 0x54, 0x65, 0x73, 0x74, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
        0x02, 0x55, 0x53, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01,
        0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xf6, 0xc8, 0x85, 0xd8, 0x1a, 0xba, 0xcf, 0xb6, 0xa4,
        0xb1, 0xd1, 0xce, 0x87, 0x0e, 0xa9, 0x8f, 0x1d, 0xdf, 0xf2, 0xfc, 0x70, 0x5f, 0x9e, 0x05,
        0x5c, 0x21, 0x13, 0xb1, 0x40, 0xc5, 0x6c, 0x12, 0xac, 0x54, 0xd8, 0x42, 0x89, 0x63, 0x71,
        0x1e, 0x26, 0x70, 0xdd, 0x7c, 0x1a, 0x45, 0x98, 0x0b, 0x1c, 0xa2, 0xdc, 0x10, 0x2f, 0xdd,
        0x7f, 0x2e, 0xf4, 0xdd, 0x3e, 0x0b, 0x63, 0xb2, 0xaa, 0xc4, 0x09, 0x2b, 0x26, 0x30, 0x98,
        0x56, 0x31, 0x58, 0x3a, 0x69, 0x97, 0x8c, 0x6f, 0x9d, 0xff, 0xf1, 0x70, 0x7b, 0xfc, 0x79,
        0xad, 0x5c, 0x56, 0x2c, 0x3d, 0xcf, 0x44, 0x8c, 0x2d, 0xca, 0xfd, 0x4a, 0xdf, 0x90, 0xc8,
        0x32, 0x48, 0x26, 0x2d, 0xe6, 0xbd, 0x9c, 0x3f, 0x12, 0x1a, 0x5a, 0x35, 0xda, 0x9b, 0x67,
        0xa4, 0x46, 0xea, 0x30, 0xe0, 0x12, 0x44, 0xe3, 0x4a, 0x15, 0xe8, 0x03, 0x41, 0x36, 0x71,
        0x78, 0xcf, 0xbf, 0x13, 0x5a, 0x44, 0xdb, 0x79, 0xcc, 0xa0, 0x17, 0xeb, 0xc3, 0xc3, 0x38,
        0xd8, 0x76, 0x00, 0x4d, 0x77, 0x47, 0x30, 0x79, 0xc1, 0xa8, 0x78, 0x24, 0xd5, 0xce, 0x50,
        0xac, 0x1f, 0xcc, 0x74, 0x93, 0x58, 0x4d, 0x57, 0x3c, 0x8c, 0x5e, 0x03, 0x03, 0xb7, 0x5d,
        0x7a, 0xc8, 0x38, 0xcb, 0x5f, 0xbe, 0xfe, 0x9f, 0xef, 0x73, 0xea, 0xfe, 0x05, 0xd4, 0x89,
        0x7c, 0x88, 0x5a, 0xa9, 0x99, 0xae, 0x6e, 0xfd, 0x9c, 0xf4, 0xbb, 0xab, 0xc8, 0xa9, 0xb2,
        0xe4, 0x21, 0x6d, 0xa9, 0xe2, 0x2e, 0x2f, 0x80, 0x4a, 0xf6, 0xc3, 0x00, 0x18, 0xfa, 0x32,
        0x51, 0x7f, 0x32, 0xa1, 0xa4, 0xf3, 0xcd, 0xcc, 0x80, 0x12, 0xf4, 0xc0, 0x6c, 0x05, 0xcd,
        0xa2, 0x62, 0xd3, 0x9e, 0x80, 0x6c, 0xa2, 0x5a, 0x34, 0x69, 0x89, 0xb0, 0x3f, 0xed, 0x28,
        0xab, 0xe0, 0xaa, 0xca, 0x1d, 0x35, 0x91, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0x8c,
        0x30, 0x81, 0x89, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xa3,
        0x4f, 0xb2, 0x5c, 0xdc, 0x60, 0x0f, 0x6b, 0xea, 0x92, 0xb6, 0x91, 0x6e, 0xc3, 0xd4, 0x01,
        0x37, 0xc0, 0x52, 0x47, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16,
        0x80, 0x14, 0xa3, 0x4f, 0xb2, 0x5c, 0xdc, 0x60, 0x0f, 0x6b, 0xea, 0x92, 0xb6, 0x91, 0x6e,
        0xc3, 0xd4, 0x01, 0x37, 0xc0, 0x52, 0x47, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
        0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x36, 0x06, 0x03, 0x55, 0x1d,
        0x11, 0x04, 0x2f, 0x30, 0x2d, 0x82, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
        0x63, 0x6f, 0x6d, 0x82, 0x0d, 0x2a, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
        0x63, 0x6f, 0x6d, 0x82, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x87,
        0x04, 0x7f, 0x00, 0x00, 0x01, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0xb0, 0x95, 0x5c, 0x38, 0xd9,
        0x82, 0x27, 0x01, 0x64, 0x4f, 0xb0, 0xb9, 0xd4, 0x6b, 0x2a, 0x88, 0x02, 0xa6, 0x7e, 0x97,
        0x05, 0xee, 0x99, 0x14, 0xbc, 0x2a, 0xfd, 0x99, 0x31, 0x72, 0x13, 0xfa, 0xc7, 0xbc, 0x0a,
        0x05, 0xb4, 0xcb, 0xe6, 0x92, 0xc3, 0x7a, 0xde, 0x0d, 0xb0, 0xd8, 0xdf, 0xd2, 0x9b, 0x9a,
        0x04, 0xfd, 0x0b, 0x11, 0x4f, 0xb7, 0x01, 0x35, 0x5f, 0xd6, 0x9d, 0xba, 0xb5, 0x5b, 0xff,
        0xb0, 0xd8, 0x4b, 0x38, 0x64, 0x14, 0xae, 0x56, 0xc2, 0x80, 0x4f, 0x97, 0x39, 0xd0, 0x93,
        0x7c, 0xbb, 0x34, 0x7d, 0x24, 0x93, 0x2d, 0x6b, 0x17, 0x29, 0x61, 0x36, 0x0c, 0x5d, 0x4b,
        0x37, 0x00, 0x00, 0xfa, 0xa4, 0x84, 0xfb, 0x61, 0x87, 0x0e, 0xe2, 0x37, 0x43, 0x5a, 0xc6,
        0x6e, 0x69, 0x49, 0x3e, 0x85, 0x35, 0x09, 0x90, 0x82, 0x05, 0xf1, 0x3e, 0x69, 0xf1, 0x2d,
        0xe3, 0xef, 0xdd, 0x64, 0xcb, 0x9c, 0x02, 0xe4, 0x4c, 0x56, 0x36, 0x35, 0xfd, 0xf1, 0xf0,
        0x5d, 0xaf, 0xc8, 0x89, 0x54, 0x1c, 0xbd, 0xb1, 0x84, 0x9e, 0x9a, 0x58, 0xdd, 0x7e, 0x50,
        0xb0, 0xba, 0x9f, 0x78, 0x87, 0xb6, 0xf3, 0xb2, 0xc5, 0x7d, 0x55, 0x30, 0x54, 0xb0, 0xdf,
        0x89, 0x0d, 0x67, 0xfa, 0x3a, 0x39, 0x10, 0xa6, 0x3c, 0xb9, 0xb3, 0x46, 0x62, 0xca, 0x05,
        0x49, 0x2f, 0xff, 0x8c, 0x6f, 0xfe, 0x63, 0x40, 0x16, 0x28, 0x78, 0xfc, 0x52, 0x51, 0x65,
        0xc4, 0xad, 0xae, 0x3a, 0x9f, 0x1f, 0x1a, 0xc4, 0x54, 0x31, 0x86, 0x29, 0x7a, 0xdc, 0x28,
        0xd0, 0x77, 0x6f, 0x10, 0x93, 0x6b, 0x60, 0xef, 0x17, 0xd1, 0xc5, 0x0c, 0x5e, 0xf5, 0x6e,
        0x92, 0xd1, 0x7d, 0x7f, 0x71, 0x9f, 0x9c, 0x97, 0x7e, 0x1a, 0xde, 0x96, 0xf9, 0xb3, 0xa8,
        0x95, 0x4f, 0x10, 0x51, 0xe5, 0x86, 0x95, 0x21, 0x53, 0x44, 0x00,
    ];

    #[test]
    fn x509_parse_fixture() {
        let cert = parse_certificate(TEST_CERT_DER).unwrap();
        assert_eq!(cert.version, 3);
        assert_eq!(cert.signature_algorithm, "1.2.840.113549.1.1.11");
        assert_eq!(cert.spki_algorithm, "1.2.840.113549.1.1.1");
        assert_eq!(cert.subject.common_name(), Some("example.com"));
        assert_eq!(cert.issuer.common_name(), Some("example.com"));
        assert!(cert.subject.display().contains("O=Unify Test"));
        assert!(cert.subject.display().contains("C=US"));
        assert_eq!(
            cert.san_dns_names,
            vec!["example.com", "*.example.com", "localhost"]
        );
        assert_eq!(cert.san_ip_addresses, vec!["127.0.0.1"]);
        assert_eq!(cert.not_before.year, 2026);
        assert_eq!(cert.not_before.month, 12);
        assert_eq!(cert.not_before.day, 13);
        assert_eq!(cert.not_after.year, 2036);
        assert!(cert.is_valid_at(cert.not_before.unix_seconds + 86_400));
        assert!(!cert.is_valid_at(cert.not_before.unix_seconds - 1));
        assert!(!cert.is_valid_at(cert.not_after.unix_seconds + 1));
        assert!(!cert.serial.is_empty());
        assert!(!cert.public_key_bytes.is_empty());
        assert!(cert.extensions.iter().any(|(oid, _, _)| oid == "2.5.29.17"));
        // Garbage and truncation are errors, not panics.
        assert!(parse_certificate(&[0x30, 0x03, 0x02, 0x01, 0x05]).is_err());
        assert!(parse_certificate(&TEST_CERT_DER[..100]).is_err());
        assert!(parse_certificate(&[]).is_err());
    }

    #[test]
    fn hostname_verification_cases() {
        let cert = parse_certificate(TEST_CERT_DER).unwrap();
        assert!(cert.verify_hostname("example.com"));
        assert!(cert.verify_hostname("EXAMPLE.COM"));
        assert!(cert.verify_hostname("example.com."));
        assert!(cert.verify_hostname("www.example.com"));
        assert!(cert.verify_hostname("api.example.com"));
        assert!(cert.verify_hostname("localhost"));
        assert!(cert.verify_hostname("127.0.0.1"));
        assert!(!cert.verify_hostname("deep.www.example.com"));
        assert!(!cert.verify_hostname("example.org"));
        assert!(!cert.verify_hostname("notexample.com"));
        assert!(!cert.verify_hostname("example.com.evil.com"));
        assert!(!cert.verify_hostname("127.0.0.2"));
        assert!(!cert.verify_hostname(""));

        assert!(hostname_matches("*.example.com", "a.example.com"));
        assert!(!hostname_matches("*.example.com", "example.com"));
        assert!(!hostname_matches("*.example.com", "a.b.example.com"));
        assert!(!hostname_matches("*example.com", "wwwexample.com"));
        assert!(!hostname_matches("ex*mple.com", "example.com"));
        assert!(hostname_matches("Example.COM", "example.com"));
    }
    #[test]
    fn proof99_name_display_escapes_canonical_extended_format_set() {
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{2028}',
            '\u{2029}',
            '\u{2800}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e0100}',
        ] {
            let name = Name {
                attributes: vec![("2.5.4.3".into(), format!("a{c}b"))],
            };
            let shown = name.display();
            assert!(!shown.contains(c), "U+{:04X} raw in {shown:?}", c as u32);
            assert!(
                shown.contains(&format!("\\u{{{:04x}}}", c as u32)),
                "U+{:04X} not escaped in {shown:?}",
                c as u32
            );
        }
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            let name = Name {
                attributes: vec![("2.5.4.3".into(), format!("a{c}b"))],
            };
            assert!(!name.display().contains(c), "{c:?} raw in display");
        }
    }
}
