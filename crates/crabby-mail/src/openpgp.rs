//! OpenPGP (RFC 4880 / RFC 9580 subset) for Crabby Mail:
//! keys, signatures, encryption, PGP/MIME (RFC 3156) and
//! Autocrypt headers. This was the last named Mail gap
//! ("PGP/Sieve" in docs/CORE_SUITE_GAPS.md; Sieve landed in
//! Leap-4..7, PGP had no code at all).
//!
//! What is real here, over the suite's existing audited
//! pure-Rust primitives only (foundation: Ed25519/X25519 via
//! dalek, AES block cipher, AES-GCM, SHA-1/256/384/512,
//! HKDF-SHA256, OS randomness; render's bounded zlib inflate
//! for compressed packets). No new dependency, no C, no
//! subprocess to a system `gpg` — but the packet formats are
//! the interoperable ones, and the tests embed throwaway
//! GnuPG 2.4.4 vectors (key, detached/clearsign/inline
//! signatures, AEAD-OCB and symmetric encryption, RSA key)
//! so interop is checked against a real implementation's
//! output, not just round-tripped against ourselves:
//!
//! - ASCII armor (all block kinds, headers, CRC-24 check,
//!   bounded) and packet framing (old/new format, partial
//!   and indeterminate lengths, bounded counts/sizes).
//! - v4 keys: Ed25519 primary (certify/sign), Cv25519 ECDH
//!   encryption subkey, RSA primary/subkey (verify +
//!   decrypt + encrypt-to), other algorithms parsed and
//!   reported honestly as unsupported. Fingerprints, key
//!   IDs, user IDs, self-signatures verified (certification,
//!   subkey binding + back-signature, direct-key, key and
//!   subkey revocation), key flags / expiry / revocation
//!   evaluation, preferred-algorithm and feature subpackets.
//! - Key generation (Ed25519 + Cv25519) with self-sigs;
//!   secret-key export unprotected or passphrase-protected
//!   (iterated+salted S2K, AES-256 CFB, SHA-1 usage-254
//!   check) and unlocking of GnuPG-style protected keys
//!   (usage 254/255, AES-128/192/256).
//! - Sign: detached, inline (one-pass + literal), clearsign,
//!   PGP/MIME `multipart/signed`. Verify all four, with a
//!   verdict model that distinguishes valid / invalid /
//!   unknown key / expired / revoked / unsupported — a
//!   signature from an unknown key is never shown as valid.
//! - Encrypt: to recipients (ECDH RFC 6637 with AES key
//!   wrap, RSA PKCS#1 v1.5), passphrase (SKESK), optional
//!   sign-then-encrypt, SEIPD v1 (MDC) by default for
//!   maximum peer compatibility or AEAD tag-20 OCB when
//!   asked; PGP/MIME `multipart/encrypted`; inline armor.
//! - Decrypt: SEIPD v1, AEAD tag-20 (OCB/EAX/GCM — what
//!   GnuPG 2.4 emits by default), SEIPD v2 (RFC 9580,
//!   HKDF-derived chunk keys), compressed packets
//!   (ZIP/ZLIB; BZIP2 named-unsupported), literal packet,
//!   embedded signature verdicts. Integrity failure is an
//!   error, never partial plaintext presented as good.
//! - Keyring: import (armor or binary, merge by
//!   fingerprint), lookup by fingerprint/key ID/email,
//!   trust states, armored export, and a text persistence
//!   form (public + secret blocks with trust metadata) the
//!   GUI loads from the app-data dir. Secret material is
//!   redacted in `Debug` and wiped on drop; passphrases are
//!   never stored.
//! - Autocrypt header build/parse (keydata + prefer-encrypt)
//!   and a message assessment surface for the reading pane:
//!   inline armor, clearsign, encrypted body, and signature
//!   attachments are detected and, when the keyring allows,
//!   verified/decrypted in place.
//!
//! Honest limits: no v5/v6 keys, no ECDSA/DSA/Elgamal, no
//! CAST5/3DES/Blowfish/Camellia ciphers, no MD5/SHA224/
//! RIPEMD160 hashes, no BZIP2, no keyserver/WKD lookup
//! (that is network + trust policy, not format), no
//! web-of-trust path building (trust is the user's explicit
//! per-key state), and secret-key S2K generation is
//! iterated+salted SHA-256 (Argon2 S2K is parsed and
//! named-unsupported). Unsupported inputs produce named
//! errors, never silent acceptance.

use std::fmt;

use foundation::aes::{aes_cmac, aes_gcm_decrypt, aes_gcm_encrypt, Aes};
use foundation::crypto::{hkdf_sha256, sha1, x25519, x25519_base};
use foundation::tls::fill_random;
use foundation::verify::{ed25519_public_key, sign_ed25519, verify_ed25519, BigUint, HashAlg};

use crate::{base64_decode, base64_encode, Message};

/// Hard bounds so hostile armor/packets cannot OOM the client.
pub const MAX_PGP_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_PGP_PACKETS: usize = 4_096;
pub const MAX_KEYRING_KEYS: usize = 1_024;
pub const MAX_USER_IDS: usize = 64;
pub const MAX_SUBKEYS: usize = 64;
pub const MAX_SIGNATURES_PER_KEY: usize = 256;
pub const MAX_RECIPIENTS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PgpError {
    Malformed(String),
    Unsupported(String),
    /// No key in the keyring can do this (message names which).
    NoKey(String),
    BadPassphrase,
    /// MDC/AEAD/checksum verification failed.
    IntegrityFailed(String),
    TooLarge(String),
}

impl fmt::Display for PgpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PgpError::Malformed(m) => write!(f, "malformed OpenPGP data: {m}"),
            PgpError::Unsupported(m) => write!(f, "unsupported OpenPGP feature: {m}"),
            PgpError::NoKey(m) => write!(f, "no usable OpenPGP key: {m}"),
            PgpError::BadPassphrase => write!(f, "wrong passphrase"),
            PgpError::IntegrityFailed(m) => {
                write!(f, "OpenPGP integrity check failed: {m}")
            }
            PgpError::TooLarge(m) => write!(f, "OpenPGP data too large: {m}"),
        }
    }
}
impl std::error::Error for PgpError {}
pub type PgpResult<T> = Result<T, PgpError>;

fn malformed<T>(msg: impl Into<String>) -> PgpResult<T> {
    Err(PgpError::Malformed(msg.into()))
}
fn unsupported<T>(msg: impl Into<String>) -> PgpResult<T> {
    Err(PgpError::Unsupported(msg.into()))
}

pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    // OS randomness failure is fatal for key/session material;
    // there is no safe fallback, matching foundation::tls use.
    fill_random(&mut buf).expect("OS randomness for OpenPGP material");
    buf
}

fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(buf);
}

// ------------------------------------------------------------ algorithms

/// Hash algorithms we can compute (PGP IDs). MD5 (1), SHA224
/// (11) and RIPEMD160 (3) are deliberately absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PgpHash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl PgpHash {
    pub fn from_id(id: u8) -> Option<PgpHash> {
        match id {
            2 => Some(PgpHash::Sha1),
            8 => Some(PgpHash::Sha256),
            9 => Some(PgpHash::Sha384),
            10 => Some(PgpHash::Sha512),
            _ => None,
        }
    }
    pub fn id(self) -> u8 {
        match self {
            PgpHash::Sha1 => 2,
            PgpHash::Sha256 => 8,
            PgpHash::Sha384 => 9,
            PgpHash::Sha512 => 10,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            PgpHash::Sha1 => "SHA1",
            PgpHash::Sha256 => "SHA256",
            PgpHash::Sha384 => "SHA384",
            PgpHash::Sha512 => "SHA512",
        }
    }
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            PgpHash::Sha1 => {
                let mut h = foundation::crypto::Sha1::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            PgpHash::Sha256 => {
                let mut h = foundation::crypto::Sha256::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            PgpHash::Sha384 => {
                let mut h = foundation::crypto::Sha512::new_sha384();
                for p in parts {
                    h.update(p);
                }
                h.finalize_sha384().to_vec()
            }
            PgpHash::Sha512 => {
                let mut h = foundation::crypto::Sha512::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
        }
    }
    fn rsa_alg(self) -> Option<HashAlg> {
        match self {
            PgpHash::Sha256 => Some(HashAlg::Sha256),
            PgpHash::Sha384 => Some(HashAlg::Sha384),
            PgpHash::Sha512 => Some(HashAlg::Sha512),
            PgpHash::Sha1 => None,
        }
    }
}

pub fn hash_name(id: u8) -> String {
    match id {
        1 => "MD5".into(),
        2 => "SHA1".into(),
        3 => "RIPEMD160".into(),
        8 => "SHA256".into(),
        9 => "SHA384".into(),
        10 => "SHA512".into(),
        11 => "SHA224".into(),
        other => format!("hash-{other}"),
    }
}

/// Symmetric ciphers we can compute (PGP IDs): AES only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PgpCipher {
    Aes128,
    Aes192,
    Aes256,
}

impl PgpCipher {
    pub fn from_id(id: u8) -> Option<PgpCipher> {
        match id {
            7 => Some(PgpCipher::Aes128),
            8 => Some(PgpCipher::Aes192),
            9 => Some(PgpCipher::Aes256),
            _ => None,
        }
    }
    pub fn id(self) -> u8 {
        match self {
            PgpCipher::Aes128 => 7,
            PgpCipher::Aes192 => 8,
            PgpCipher::Aes256 => 9,
        }
    }
    pub fn key_len(self) -> usize {
        match self {
            PgpCipher::Aes128 => 16,
            PgpCipher::Aes192 => 24,
            PgpCipher::Aes256 => 32,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            PgpCipher::Aes128 => "AES128",
            PgpCipher::Aes192 => "AES192",
            PgpCipher::Aes256 => "AES256",
        }
    }
}

pub fn cipher_name(id: u8) -> String {
    match id {
        0 => "plaintext".into(),
        1 => "IDEA".into(),
        2 => "3DES".into(),
        3 => "CAST5".into(),
        4 => "Blowfish".into(),
        7 => "AES128".into(),
        8 => "AES192".into(),
        9 => "AES256".into(),
        10 => "Twofish".into(),
        11 => "Camellia128".into(),
        12 => "Camellia192".into(),
        13 => "Camellia256".into(),
        other => format!("cipher-{other}"),
    }
}

pub fn pubkey_algo_name(id: u8) -> String {
    match id {
        1 => "RSA".into(),
        2 => "RSA-encrypt".into(),
        3 => "RSA-sign".into(),
        16 => "Elgamal".into(),
        17 => "DSA".into(),
        18 => "ECDH".into(),
        19 => "ECDSA".into(),
        22 => "EdDSA".into(),
        23 => "AEDH".into(),
        24 => "AEDSA".into(),
        other => format!("pubkey-{other}"),
    }
}

// ------------------------------------------------------------ armor

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmorKind {
    PublicKey,
    PrivateKey,
    Message,
    Signature,
    SignedMessage,
}

impl ArmorKind {
    pub fn label(self) -> &'static str {
        match self {
            ArmorKind::PublicKey => "PGP PUBLIC KEY BLOCK",
            ArmorKind::PrivateKey => "PGP PRIVATE KEY BLOCK",
            ArmorKind::Message => "PGP MESSAGE",
            ArmorKind::Signature => "PGP SIGNATURE",
            ArmorKind::SignedMessage => "PGP SIGNED MESSAGE",
        }
    }
    fn from_label(label: &str) -> Option<ArmorKind> {
        match label.trim() {
            "PGP PUBLIC KEY BLOCK" => Some(ArmorKind::PublicKey),
            "PGP PRIVATE KEY BLOCK" => Some(ArmorKind::PrivateKey),
            "PGP MESSAGE" => Some(ArmorKind::Message),
            "PGP SIGNATURE" => Some(ArmorKind::Signature),
            "PGP SIGNED MESSAGE" => Some(ArmorKind::SignedMessage),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmorBlock {
    pub kind: ArmorKind,
    pub headers: Vec<(String, String)>,
    pub data: Vec<u8>,
}

/// CRC-24 (RFC 4880 §6.1), init 0xB704CE, poly 0x1864CFB.
pub fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &byte in data {
        crc ^= (byte as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

pub fn armor_encode(kind: ArmorKind, data: &[u8]) -> String {
    armor_encode_with_headers(kind, data, &[])
}

pub fn armor_encode_with_headers(
    kind: ArmorKind,
    data: &[u8],
    headers: &[(String, String)],
) -> String {
    let mut out = format!("-----BEGIN {}-----\n", kind.label());
    for (k, v) in headers {
        // Header values must not break the armor framing.
        let clean: String = v.chars().filter(|c| !c.is_control()).collect();
        out.push_str(&format!("{k}: {clean}\n"));
    }
    out.push('\n');
    let b64 = base64_encode(data);
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    let crc = crc24(data);
    out.push_str(&format!(
        "={}\n-----END {}-----\n",
        base64_encode(&crc.to_be_bytes()[1..]),
        kind.label()
    ));
    out
}

/// Find and decode every armor block in `text`. Non-armor text
/// around blocks is ignored (mail bodies quote armor inline);
/// a block with a bad CRC or bad base64 is an error naming the
/// block, never silently skipped. Clearsigned blocks carry
/// their cleartext in `headers` as ("__cleartext", text) plus
/// the signature packet bytes in `data`.
pub fn parse_armor(text: &str) -> PgpResult<Vec<ArmorBlock>> {
    if text.len() > MAX_PGP_BYTES {
        return Err(PgpError::TooLarge(format!(
            "{} bytes over the {MAX_PGP_BYTES}-byte armor limit",
            text.len()
        )));
    }
    let mut blocks = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        let Some(rest) = line.strip_prefix("-----BEGIN ") else {
            i += 1;
            continue;
        };
        let Some(label) = rest.strip_suffix("-----") else {
            i += 1;
            continue;
        };
        let Some(kind) = ArmorKind::from_label(label) else {
            i += 1;
            continue;
        };
        i += 1;
        let mut headers: Vec<(String, String)> = Vec::new();
        // Armor headers until the blank line. For clearsign the
        // Hash: header is followed by blank + cleartext.
        while i < lines.len() {
            let l = lines[i];
            if l.trim().is_empty() {
                i += 1;
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                if headers.len() < 32 {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                }
                i += 1;
            } else {
                break;
            }
        }
        if kind == ArmorKind::SignedMessage {
            // Cleartext until the signature begin line. Lines
            // are dash-escaped on the wire; keep them raw here,
            // unescaping is the verifier's job (it must hash
            // exactly what was signed).
            let mut clear = String::new();
            while i < lines.len() && lines[i].trim() != "-----BEGIN PGP SIGNATURE-----" {
                clear.push_str(lines[i]);
                clear.push('\n');
                i += 1;
                if clear.len() > MAX_PGP_BYTES {
                    return Err(PgpError::TooLarge("clearsigned text".into()));
                }
            }
            if i >= lines.len() {
                return malformed("clearsigned block without signature part");
            }
            i += 1; // BEGIN PGP SIGNATURE
                    // Signature armor headers + blank.
            while i < lines.len() && !lines[i].trim().is_empty() {
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            headers.push(("__cleartext".into(), clear));
        }
        let mut b64 = String::new();
        let mut crc_b64: Option<String> = None;
        let mut ended = false;
        while i < lines.len() {
            let l = lines[i].trim();
            i += 1;
            if l.starts_with("-----END ") {
                ended = true;
                break;
            }
            if let Some(crc) = l.strip_prefix('=') {
                crc_b64 = Some(crc.to_string());
                continue;
            }
            if l.is_empty() {
                continue;
            }
            b64.push_str(l);
            if b64.len() > MAX_PGP_BYTES * 4 / 3 + 1024 {
                return Err(PgpError::TooLarge("armor body".into()));
            }
        }
        if !ended {
            return malformed(format!("unterminated {} armor block", kind.label()));
        }
        let data = base64_decode(&b64)
            .ok_or_else(|| PgpError::Malformed(format!("bad base64 in {} block", kind.label())))?;
        if let Some(crc_text) = crc_b64 {
            let crc_bytes = base64_decode(&crc_text)
                .ok_or_else(|| PgpError::Malformed("bad armor CRC encoding".into()))?;
            if crc_bytes.len() != 3 {
                return malformed("armor CRC is not 3 bytes");
            }
            let want =
                ((crc_bytes[0] as u32) << 16) | ((crc_bytes[1] as u32) << 8) | crc_bytes[2] as u32;
            if crc24(&data) != want {
                return Err(PgpError::IntegrityFailed(format!(
                    "armor CRC-24 mismatch in {} block",
                    kind.label()
                )));
            }
        }
        blocks.push(ArmorBlock {
            kind,
            headers,
            data,
        });
        if blocks.len() > 256 {
            return Err(PgpError::TooLarge("more than 256 armor blocks".into()));
        }
    }
    Ok(blocks)
}

pub fn contains_armor(text: &str) -> Option<ArmorKind> {
    for kind in [
        ArmorKind::Message,
        ArmorKind::SignedMessage,
        ArmorKind::Signature,
        ArmorKind::PublicKey,
        ArmorKind::PrivateKey,
    ] {
        if text.contains(&format!("-----BEGIN {}-----", kind.label())) {
            return Some(kind);
        }
    }
    None
}

// ------------------------------------------------------------ packets

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub tag: u8,
    pub body: Vec<u8>,
}

/// Parse a packet stream. Partial body lengths are reassembled;
/// old-format indeterminate length consumes the rest (only
/// valid for the final packet, enforced by construction).
pub fn parse_packets(data: &[u8]) -> PgpResult<Vec<Packet>> {
    if data.len() > MAX_PGP_BYTES {
        return Err(PgpError::TooLarge(format!(
            "{} bytes over the {MAX_PGP_BYTES}-byte packet limit",
            data.len()
        )));
    }
    let mut packets = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let ctb = data[pos];
        pos += 1;
        if ctb & 0x80 == 0 {
            return malformed(format!(
                "packet header byte {ctb:#04x} lacks the always-set bit"
            ));
        }
        let (tag, body) = if ctb & 0x40 != 0 {
            // New format.
            let tag = ctb & 0x3f;
            let mut body = Vec::new();
            loop {
                if pos >= data.len() {
                    return malformed("truncated packet length");
                }
                let first = data[pos];
                pos += 1;
                if first < 192 {
                    let len = first as usize;
                    if pos + len > data.len() {
                        return malformed("packet body overruns input");
                    }
                    body.extend_from_slice(&data[pos..pos + len]);
                    pos += len;
                    break;
                } else if first < 224 {
                    if pos >= data.len() {
                        return malformed("truncated two-octet packet length");
                    }
                    let len = (((first as usize) - 192) << 8) + data[pos] as usize + 192;
                    pos += 1;
                    if pos + len > data.len() {
                        return malformed("packet body overruns input");
                    }
                    body.extend_from_slice(&data[pos..pos + len]);
                    pos += len;
                    break;
                } else if first == 255 {
                    if pos + 4 > data.len() {
                        return malformed("truncated five-octet packet length");
                    }
                    let len = u32::from_be_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]) as usize;
                    pos += 4;
                    if len > MAX_PGP_BYTES || pos + len > data.len() {
                        return malformed("packet body overruns input");
                    }
                    body.extend_from_slice(&data[pos..pos + len]);
                    pos += len;
                    break;
                } else {
                    // Partial body length 224..=254.
                    let len = 1usize << (first & 0x1f);
                    if pos + len > data.len() {
                        return malformed("partial packet body overruns input");
                    }
                    body.extend_from_slice(&data[pos..pos + len]);
                    pos += len;
                    if body.len() > MAX_PGP_BYTES {
                        return Err(PgpError::TooLarge("partial packet body".into()));
                    }
                    // Continue reading length octets.
                }
            }
            (tag, body)
        } else {
            // Old format.
            let tag = (ctb >> 2) & 0x0f;
            let len_type = ctb & 0x03;
            let len = match len_type {
                0 => {
                    if pos >= data.len() {
                        return malformed("truncated packet length");
                    }
                    let l = data[pos] as usize;
                    pos += 1;
                    l
                }
                1 => {
                    if pos + 2 > data.len() {
                        return malformed("truncated packet length");
                    }
                    let l = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                    pos += 2;
                    l
                }
                2 => {
                    if pos + 4 > data.len() {
                        return malformed("truncated packet length");
                    }
                    let l = u32::from_be_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]) as usize;
                    pos += 4;
                    l
                }
                _ => data.len() - pos, // indeterminate
            };
            if len > MAX_PGP_BYTES || pos + len > data.len() {
                return malformed("packet body overruns input");
            }
            let body = data[pos..pos + len].to_vec();
            pos += len;
            (tag, body)
        };
        packets.push(Packet { tag, body });
        if packets.len() > MAX_PGP_PACKETS {
            return Err(PgpError::TooLarge(format!(
                "more than {MAX_PGP_PACKETS} packets"
            )));
        }
    }
    Ok(packets)
}

/// Serialize one packet, new-format header, definite length.
pub fn write_packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(0xc0 | (tag & 0x3f));
    let len = body.len();
    if len < 192 {
        out.push(len as u8);
    } else if len <= 8383 {
        let v = len - 192;
        out.push(192 + (v >> 8) as u8);
        out.push((v & 0xff) as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

// ------------------------------------------------------------ MPI / cursor

pub struct Cursor<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Cursor<'a> {
        Cursor { data, pos: 0 }
    }
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    pub fn u8(&mut self) -> PgpResult<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| PgpError::Malformed("unexpected end of packet".into()))?;
        self.pos += 1;
        Ok(b)
    }
    pub fn u16(&mut self) -> PgpResult<u16> {
        let hi = self.u8()? as u16;
        let lo = self.u8()? as u16;
        Ok((hi << 8) | lo)
    }
    pub fn u32(&mut self) -> PgpResult<u32> {
        let mut v = 0u32;
        for _ in 0..4 {
            v = (v << 8) | self.u8()? as u32;
        }
        Ok(v)
    }
    pub fn take(&mut self, n: usize) -> PgpResult<&'a [u8]> {
        if self.remaining() < n {
            return malformed("unexpected end of packet");
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.data[self.pos..];
        self.pos = self.data.len();
        s
    }
    /// MPI: returns the value bytes (leading zero octets as
    /// stored are stripped by the bit-length encoding).
    pub fn mpi(&mut self) -> PgpResult<Vec<u8>> {
        let bits = self.u16()? as usize;
        if bits > 16_384 {
            return malformed(format!("MPI of {bits} bits is implausible"));
        }
        let bytes = bits.div_ceil(8);
        Ok(self.take(bytes)?.to_vec())
    }
    pub fn oid(&mut self) -> PgpResult<Vec<u8>> {
        let len = self.u8()? as usize;
        if len == 0 || len > 32 {
            return malformed("implausible curve OID length");
        }
        Ok(self.take(len)?.to_vec())
    }
}

pub fn write_mpi(out: &mut Vec<u8>, value: &[u8]) {
    // Strip leading zero octets; bit length from first set bit.
    let first = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let value = &value[first..];
    if value.is_empty() {
        out.extend_from_slice(&[0, 0]);
        return;
    }
    let bits = (value.len() - 1) * 8 + (8 - value[0].leading_zeros() as usize);
    out.extend_from_slice(&(bits as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// EC point MPI payload: 0x40 || point. Returns the point.
fn ec_point(mpi: &[u8]) -> PgpResult<Vec<u8>> {
    if mpi.first() == Some(&0x40) && mpi.len() > 1 {
        Ok(mpi[1..].to_vec())
    } else {
        malformed("EC point MPI without 0x40 prefix")
    }
}

pub const OID_ED25519: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
pub const OID_CV25519: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];

// ------------------------------------------------------------ S2K + CFB

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S2k {
    pub kind: u8, // 0 simple, 1 salted, 3 iterated+salted, 4 argon2
    pub hash: u8,
    pub salt: [u8; 8],
    pub count_octet: u8,
}

impl S2k {
    pub fn parse(cur: &mut Cursor) -> PgpResult<S2k> {
        let kind = cur.u8()?;
        match kind {
            0 => Ok(S2k {
                kind,
                hash: cur.u8()?,
                salt: [0; 8],
                count_octet: 0,
            }),
            1 => {
                let hash = cur.u8()?;
                let mut salt = [0u8; 8];
                salt.copy_from_slice(cur.take(8)?);
                Ok(S2k {
                    kind,
                    hash,
                    salt,
                    count_octet: 0,
                })
            }
            3 => {
                let hash = cur.u8()?;
                let mut salt = [0u8; 8];
                salt.copy_from_slice(cur.take(8)?);
                let count_octet = cur.u8()?;
                Ok(S2k {
                    kind,
                    hash,
                    salt,
                    count_octet,
                })
            }
            4 => unsupported(
                "Argon2 S2K (parsed but not computed; re-export the key with iterated S2K)",
            ),
            other => unsupported(format!("S2K type {other}")),
        }
    }
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(self.kind);
        out.push(self.hash);
        if self.kind == 1 || self.kind == 3 {
            out.extend_from_slice(&self.salt);
        }
        if self.kind == 3 {
            out.push(self.count_octet);
        }
    }
    pub fn count(&self) -> u64 {
        let c = self.count_octet as u64;
        (16 + (c & 15)) << ((c >> 4) + 6)
    }
    /// Derive `key_len` bytes from a passphrase (RFC 4880 §3.7).
    pub fn derive(&self, passphrase: &[u8], key_len: usize) -> PgpResult<Vec<u8>> {
        let hash = PgpHash::from_id(self.hash)
            .ok_or_else(|| PgpError::Unsupported(format!("S2K hash {}", hash_name(self.hash))))?;
        let mut out = Vec::new();
        let mut preload = 0usize;
        while out.len() < key_len {
            let digest = match self.kind {
                0 => {
                    let mut parts: Vec<&[u8]> = Vec::new();
                    let zeros = vec![0u8; preload];
                    parts.push(&zeros);
                    parts.push(passphrase);
                    hash.digest(&parts)
                }
                1 => {
                    let zeros = vec![0u8; preload];
                    hash.digest(&[&zeros, &self.salt, passphrase])
                }
                3 => {
                    // Iterated: hash salt||passphrase repeated
                    // to at least count octets total.
                    let count = self
                        .count()
                        .max((self.salt.len() + passphrase.len()) as u64);
                    let mut material = Vec::with_capacity(self.salt.len() + passphrase.len());
                    material.extend_from_slice(&self.salt);
                    material.extend_from_slice(passphrase);
                    // Streaming hash over the repeated material.
                    let zeros = vec![0u8; preload];
                    let mut fed: u64 = 0;
                    // Use the multi-part digest in bounded chunks
                    // by building the repeated buffer only when
                    // the count is sane (max ~65M per spec; cap
                    // work at 256M hashed octets).
                    if count > 256 * 1024 * 1024 {
                        return unsupported("S2K count implausibly large");
                    }
                    let mut buf = Vec::with_capacity(zeros.len() + count as usize);
                    buf.extend_from_slice(&zeros);
                    while fed < count {
                        let take = ((count - fed) as usize).min(material.len());
                        buf.extend_from_slice(&material[..take]);
                        fed += take as u64;
                    }
                    hash.digest(&[&buf])
                }
                _ => return unsupported(format!("S2K type {}", self.kind)),
            };
            out.extend_from_slice(&digest);
            preload += 1;
            if preload > 16 {
                return malformed("S2K cannot produce that much key material");
            }
        }
        out.truncate(key_len);
        Ok(out)
    }
}

/// AES CFB (128-bit segment, the OpenPGP flavour) encrypt.
fn aes_cfb_encrypt(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key).expect("AES key length checked by caller");
    let mut out = Vec::with_capacity(plaintext.len());
    let mut shift = *iv;
    for chunk in plaintext.chunks(16) {
        let keystream = aes.encrypt_block(&shift);
        let mut block = [0u8; 16];
        for (i, &b) in chunk.iter().enumerate() {
            block[i] = b ^ keystream[i];
        }
        out.extend_from_slice(&block[..chunk.len()]);
        if chunk.len() == 16 {
            shift = block;
        }
    }
    out
}

fn aes_cfb_decrypt(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key).expect("AES key length checked by caller");
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut shift = *iv;
    for chunk in ciphertext.chunks(16) {
        let keystream = aes.encrypt_block(&shift);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
        if chunk.len() == 16 {
            shift.copy_from_slice(chunk);
        }
    }
    out
}

/// RFC 3394 AES key wrap. Plaintext must be a multiple of 8,
/// at least 16 bytes.
fn aes_key_wrap(kek: &[u8], plaintext: &[u8]) -> Vec<u8> {
    debug_assert!(plaintext.len() >= 16 && plaintext.len() % 8 == 0);
    let aes = Aes::new(kek).expect("KEK length");
    let n = plaintext.len() / 8;
    let mut a = [0xa6u8; 8];
    let mut r: Vec<[u8; 8]> = plaintext
        .chunks_exact(8)
        .map(|c| c.try_into().unwrap())
        .collect();
    for j in 0..6u64 {
        for i in 0..n {
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(&r[i]);
            let enc = aes.encrypt_block(&block);
            let t = (n as u64) * j + (i as u64) + 1;
            a.copy_from_slice(&enc[..8]);
            let a_val = u64::from_be_bytes(a) ^ t;
            a = a_val.to_be_bytes();
            r[i].copy_from_slice(&enc[8..]);
        }
    }
    let mut out = a.to_vec();
    for block in r {
        out.extend_from_slice(&block);
    }
    out
}

fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return None;
    }
    let aes = Aes::new(kek)?;
    let n = wrapped.len() / 8 - 1;
    let mut a: [u8; 8] = wrapped[..8].try_into().ok()?;
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks_exact(8)
        .map(|c| c.try_into().unwrap())
        .collect();
    for j in (0..6u64).rev() {
        for i in (0..n).rev() {
            let t = (n as u64) * j + (i as u64) + 1;
            let a_val = u64::from_be_bytes(a) ^ t;
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a_val.to_be_bytes());
            block[8..].copy_from_slice(&r[i]);
            let dec = aes.decrypt_block(&block);
            a.copy_from_slice(&dec[..8]);
            r[i].copy_from_slice(&dec[8..]);
        }
    }
    if a != [0xa6u8; 8] {
        return None;
    }
    let mut out = Vec::new();
    for block in r {
        out.extend_from_slice(&block);
    }
    Some(out)
}

// ------------------------------------------------------------ AEAD modes

/// AEAD modes (RFC 9580 §9.6 IDs): 1 EAX, 2 OCB, 3 GCM.
/// EAX and OCB are implemented here over foundation's AES
/// block cipher / CMAC; GCM is foundation's audited crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadMode {
    Eax,
    Ocb,
    Gcm,
}

impl AeadMode {
    pub fn from_id(id: u8) -> Option<AeadMode> {
        match id {
            1 => Some(AeadMode::Eax),
            2 => Some(AeadMode::Ocb),
            3 => Some(AeadMode::Gcm),
            _ => None,
        }
    }
    pub fn id(self) -> u8 {
        match self {
            AeadMode::Eax => 1,
            AeadMode::Ocb => 2,
            AeadMode::Gcm => 3,
        }
    }
    pub fn nonce_len(self) -> usize {
        match self {
            AeadMode::Eax => 16,
            AeadMode::Ocb => 15,
            AeadMode::Gcm => 12,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            AeadMode::Eax => "EAX",
            AeadMode::Ocb => "OCB",
            AeadMode::Gcm => "GCM",
        }
    }
}

fn xor_block(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// GF(2^128) doubling for OCB offsets (RFC 7253 `double`).
fn ocb_double(block: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (block[i] << 1) | carry;
        carry = block[i] >> 7;
    }
    if carry != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn ocb_offsets(key: &[u8], count: usize) -> Vec<[u8; 16]> {
    // L_* = E_K(0), L_$ = double(L_*), L_0 = double(L_$),
    // L_i = double(L_{i-1}).
    let aes = Aes::new(key).expect("AES key");
    let l_star = aes.encrypt_block(&[0u8; 16]);
    let l_dollar = ocb_double(&l_star);
    let mut offsets = Vec::with_capacity(count + 2);
    let mut cur = ocb_double(&l_dollar); // L_0
    offsets.push(cur);
    for _ in 0..count {
        cur = ocb_double(&cur);
        offsets.push(cur);
    }
    offsets
}

/// AES-OCB encrypt (RFC 7253, 128-bit tag): ciphertext || tag.
fn ocb_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key).expect("AES key");
    let l_star = aes.encrypt_block(&[0u8; 16]);
    let l_dollar = ocb_double(&l_star);
    // Nonce: bottom = N[14] & 0x3F; Ktop = E_K(nonce padded
    // with tag-length bits); Stretch; Offset_0.
    let mut nonce_block = [0u8; 16];
    let bottom = (nonce[14] & 0x3f) as usize;
    nonce_block[1..16].copy_from_slice(&nonce[..15]);
    // RFC 7253 nonce block: (TAGLEN mod 128) in 7 bits, a 1
    // bit, then the 120-bit nonce; TAGLEN=128 gives 0x01.
    nonce_block[0] = 0x01;
    nonce_block[15] &= 0xc0;
    let ktop = aes.encrypt_block(&nonce_block);
    let mut stretch = [0u8; 24];
    stretch[..16].copy_from_slice(&ktop);
    for i in 0..8 {
        stretch[16 + i] = ktop[i] ^ ktop[i + 1];
    }
    let mut offset = [0u8; 16];
    let byte_shift = bottom / 8;
    let bit_shift = bottom % 8;
    for i in 0..16 {
        let hi = stretch[byte_shift + i] as u16;
        let lo = stretch[byte_shift + i + 1] as u16;
        offset[i] = (((hi << 8) | lo) >> (8 - bit_shift)) as u8;
        if bit_shift == 0 {
            offset[i] = stretch[byte_shift + i];
        }
    }
    let l = ocb_offsets(key, 64);
    let l_of = |i: usize| -> [u8; 16] {
        // L_{ntz(i)}; offsets vec holds L_0..; grow on demand
        // is unnecessary: ntz(i) <= 63 for any real chunk.
        let ntz = i.trailing_zeros() as usize;
        l[ntz]
    };
    let mut checksum = [0u8; 16];
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    let full = plaintext.len() / 16;
    let mut off = offset;
    for i in 1..=full {
        off = xor_block(&off, &l_of(i));
        let block: [u8; 16] = plaintext[(i - 1) * 16..i * 16].try_into().unwrap();
        checksum = xor_block(&checksum, &block);
        let enc = aes.encrypt_block(&xor_block(&block, &off));
        out.extend_from_slice(&xor_block(&enc, &off));
    }
    let rem = &plaintext[full * 16..];
    if !rem.is_empty() {
        off = xor_block(&off, &l_star);
        let pad = aes.encrypt_block(&off);
        let mut last = [0u8; 16];
        for (i, &b) in rem.iter().enumerate() {
            last[i] = b ^ pad[i];
            out.push(last[i]);
        }
        let mut plain_padded = [0u8; 16];
        plain_padded[..rem.len()].copy_from_slice(rem);
        plain_padded[rem.len()] = 0x80;
        checksum = xor_block(&checksum, &plain_padded);
    }
    // AD hash (OCB HASH function).
    let ad_hash = ocb_hash(key, aad, &l, &l_star);
    let tag_input = xor_block(&xor_block(&checksum, &off), &l_dollar);
    let tag = xor_block(&aes.encrypt_block(&tag_input), &ad_hash);
    out.extend_from_slice(&tag);
    out
}

fn ocb_hash(key: &[u8], aad: &[u8], l: &[[u8; 16]], l_star: &[u8; 16]) -> [u8; 16] {
    let aes = Aes::new(key).expect("AES key");
    let mut sum = [0u8; 16];
    let mut offset = [0u8; 16];
    let full = aad.len() / 16;
    for i in 1..=full {
        let ntz = i.trailing_zeros() as usize;
        offset = xor_block(&offset, &l[ntz]);
        let block: [u8; 16] = aad[(i - 1) * 16..i * 16].try_into().unwrap();
        sum = xor_block(&sum, &aes.encrypt_block(&xor_block(&block, &offset)));
    }
    let rem = &aad[full * 16..];
    if !rem.is_empty() {
        offset = xor_block(&offset, l_star);
        let mut padded = [0u8; 16];
        padded[..rem.len()].copy_from_slice(rem);
        padded[rem.len()] = 0x80;
        sum = xor_block(&sum, &aes.encrypt_block(&xor_block(&padded, &offset)));
    }
    sum
}

fn ocb_decrypt(key: &[u8], nonce: &[u8], ciphertext_and_tag: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - 16);
    // Re-encrypt candidate plaintext is not available; do the
    // real inverse, then compare tags in full.
    let aes = Aes::new(key)?;
    let l_star = aes.encrypt_block(&[0u8; 16]);
    let l_dollar = ocb_double(&l_star);
    let mut nonce_block = [0u8; 16];
    let bottom = (nonce[14] & 0x3f) as usize;
    nonce_block[0] = 0x01;
    nonce_block[1..16].copy_from_slice(&nonce[..15]);
    nonce_block[15] &= 0xc0;
    let ktop = aes.encrypt_block(&nonce_block);
    let mut stretch = [0u8; 24];
    stretch[..16].copy_from_slice(&ktop);
    for i in 0..8 {
        stretch[16 + i] = ktop[i] ^ ktop[i + 1];
    }
    let mut offset = [0u8; 16];
    let byte_shift = bottom / 8;
    let bit_shift = bottom % 8;
    for i in 0..16 {
        if bit_shift == 0 {
            offset[i] = stretch[byte_shift + i];
        } else {
            let hi = stretch[byte_shift + i] as u16;
            let lo = stretch[byte_shift + i + 1] as u16;
            offset[i] = (((hi << 8) | lo) >> (8 - bit_shift)) as u8;
        }
    }
    let l = ocb_offsets(key, 64);
    let mut checksum = [0u8; 16];
    let mut out = Vec::with_capacity(ciphertext.len());
    let full = ciphertext.len() / 16;
    let mut off = offset;
    for i in 1..=full {
        let ntz = i.trailing_zeros() as usize;
        off = xor_block(&off, &l[ntz]);
        let block: [u8; 16] = ciphertext[(i - 1) * 16..i * 16].try_into().ok()?;
        let dec = aes.decrypt_block(&xor_block(&block, &off));
        let plain = xor_block(&dec, &off);
        checksum = xor_block(&checksum, &plain);
        out.extend_from_slice(&plain);
    }
    let rem = &ciphertext[full * 16..];
    if !rem.is_empty() {
        off = xor_block(&off, &l_star);
        let pad = aes.encrypt_block(&off);
        let mut plain_padded = [0u8; 16];
        for (i, &b) in rem.iter().enumerate() {
            plain_padded[i] = b ^ pad[i];
            out.push(plain_padded[i]);
        }
        plain_padded[rem.len()] = 0x80;
        checksum = xor_block(&checksum, &plain_padded);
    }
    let ad_hash = ocb_hash(key, aad, &l, &l_star);
    let tag_input = xor_block(&xor_block(&checksum, &off), &l_dollar);
    let expected = xor_block(&aes.encrypt_block(&tag_input), &ad_hash);
    if expected.as_slice() == tag {
        Some(out)
    } else {
        None
    }
}

/// AES-EAX encrypt (nonce 16 in OpenPGP use): ciphertext || tag.
fn eax_cmac_t(key: &[u8], t: u8, data: &[u8]) -> [u8; 16] {
    let mut prefixed = vec![0u8; 15];
    prefixed.push(t);
    prefixed.extend_from_slice(data);
    aes_cmac(key, &prefixed).expect("AES key")
}

fn eax_ctr(key: &[u8], nonce_mac: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key).expect("AES key");
    let mut counter = *nonce_mac;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let keystream = aes.encrypt_block(&counter);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
        // Increment counter as a 128-bit big-endian integer
        // (EAX increments the whole block; OpenPGP nonces make
        // overflow a non-issue at message sizes we accept).
        for i in (0..16).rev() {
            counter[i] = counter[i].wrapping_add(1);
            if counter[i] != 0 {
                break;
            }
        }
    }
    out
}

fn eax_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let n_mac = eax_cmac_t(key, 0, nonce);
    let h_mac = eax_cmac_t(key, 1, aad);
    let ciphertext = eax_ctr(key, &n_mac, plaintext);
    let c_mac = eax_cmac_t(key, 2, &ciphertext);
    let tag = xor_block(&xor_block(&n_mac, &h_mac), &c_mac);
    let mut out = ciphertext;
    out.extend_from_slice(&tag);
    out
}

fn eax_decrypt(key: &[u8], nonce: &[u8], ciphertext_and_tag: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - 16);
    let n_mac = eax_cmac_t(key, 0, nonce);
    let h_mac = eax_cmac_t(key, 1, aad);
    let c_mac = eax_cmac_t(key, 2, ciphertext);
    let expected = xor_block(&xor_block(&n_mac, &h_mac), &c_mac);
    if expected.as_slice() != tag {
        return None;
    }
    Some(eax_ctr(key, &n_mac, ciphertext))
}

pub fn aead_encrypt(
    mode: AeadMode,
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> PgpResult<Vec<u8>> {
    if nonce.len() != mode.nonce_len() {
        return malformed("AEAD nonce length mismatch");
    }
    match mode {
        AeadMode::Ocb => Ok(ocb_encrypt(key, nonce, plaintext, aad)),
        AeadMode::Eax => Ok(eax_encrypt(key, nonce, plaintext, aad)),
        AeadMode::Gcm => aes_gcm_encrypt(key, nonce, plaintext, aad)
            .ok_or_else(|| PgpError::Malformed("AES-GCM seal failed".into())),
    }
}

pub fn aead_decrypt(
    mode: AeadMode,
    key: &[u8],
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    if nonce.len() != mode.nonce_len() {
        return None;
    }
    match mode {
        AeadMode::Ocb => ocb_decrypt(key, nonce, ciphertext_and_tag, aad),
        AeadMode::Eax => eax_decrypt(key, nonce, ciphertext_and_tag, aad),
        AeadMode::Gcm => aes_gcm_decrypt(key, nonce, ciphertext_and_tag, aad),
    }
}

// ------------------------------------------------------------ signatures

pub const SIG_BINARY: u8 = 0x00;
pub const SIG_TEXT: u8 = 0x01;
pub const SIG_STANDALONE: u8 = 0x02;
pub const SIG_CERT_GENERIC: u8 = 0x10;
pub const SIG_CERT_PERSONA: u8 = 0x11;
pub const SIG_CERT_CASUAL: u8 = 0x12;
pub const SIG_CERT_POSITIVE: u8 = 0x13;
pub const SIG_SUBKEY_BINDING: u8 = 0x18;
pub const SIG_PRIMARY_BINDING: u8 = 0x19;
pub const SIG_DIRECT_KEY: u8 = 0x1f;
pub const SIG_KEY_REVOCATION: u8 = 0x20;
pub const SIG_SUBKEY_REVOCATION: u8 = 0x28;
pub const SIG_CERT_REVOCATION: u8 = 0x30;
pub const SIG_TIMESTAMP: u8 = 0x40;
pub const SIG_THIRD_PARTY: u8 = 0x50;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Subpackets {
    pub created: Option<u32>,
    pub sig_expires_secs: Option<u32>,
    pub key_expires_secs: Option<u32>,
    pub key_flags: Option<u8>,
    pub issuer_key_id: Option<[u8; 8]>,
    pub issuer_fingerprint: Option<Vec<u8>>,
    pub pref_symmetric: Vec<u8>,
    pub pref_hash: Vec<u8>,
    pub pref_compression: Vec<u8>,
    pub pref_aead: Vec<u8>,
    pub features: Option<u8>,
    pub primary_user_id: bool,
    pub revocation_reason: Option<(u8, String)>,
    pub signer_user_id: Option<String>,
    pub notation: Vec<(String, String)>,
    pub embedded_signature: Option<Vec<u8>>,
    pub exportable: Option<bool>,
    pub revocable: Option<bool>,
}

fn parse_subpacket_area(area: &[u8], out: &mut Subpackets) -> PgpResult<()> {
    let mut cur = Cursor::new(area);
    let mut count = 0;
    while cur.remaining() > 0 {
        count += 1;
        if count > 512 {
            return malformed("too many signature subpackets");
        }
        let first = cur.u8()? as usize;
        let len = if first < 192 {
            first
        } else if first < 255 {
            let second = cur.u8()? as usize;
            ((first - 192) << 8) + second + 192
        } else {
            cur.u32()? as usize
        };
        if len == 0 || len > cur.remaining() {
            return malformed("signature subpacket length overruns area");
        }
        let body = cur.take(len)?;
        let (kind, value) = (body[0] & 0x7f, &body[1..]);
        match kind {
            2 if value.len() == 4 => {
                out.created = Some(u32::from_be_bytes(value.try_into().unwrap()))
            }
            3 if value.len() == 4 => {
                out.sig_expires_secs = Some(u32::from_be_bytes(value.try_into().unwrap()))
            }
            9 if value.len() == 4 => {
                out.key_expires_secs = Some(u32::from_be_bytes(value.try_into().unwrap()))
            }
            4 if !value.is_empty() => out.exportable = Some(value[0] != 0),
            7 if !value.is_empty() => out.revocable = Some(value[0] != 0),
            11 => out.pref_symmetric = value.to_vec(),
            16 if value.len() == 8 => out.issuer_key_id = Some(value.try_into().unwrap()),
            21 => out.pref_hash = value.to_vec(),
            22 => out.pref_compression = value.to_vec(),
            23 => {} // keyserver preferences: parsed, unused
            25 if !value.is_empty() => out.primary_user_id = value[0] != 0,
            27 if !value.is_empty() => {
                // Key flags can be multi-octet in newer specs;
                // the first octet carries the classic flags.
                out.key_flags = Some(value[0]);
            }
            28 if !value.is_empty() => {
                out.signer_user_id =
                    Some(String::from_utf8_lossy(&value[..value.len().min(512)]).into_owned())
            }
            29 if !value.is_empty() => {
                out.revocation_reason = Some((
                    value[0],
                    String::from_utf8_lossy(&value[1..value.len().min(513)]).into_owned(),
                ))
            }
            30 if !value.is_empty() => out.features = Some(value[0]),
            32 => out.embedded_signature = Some(value.to_vec()),
            33 if value.len() >= 2 => {
                // version octet + fingerprint
                out.issuer_fingerprint = Some(value[1..].to_vec());
            }
            34 => out.pref_aead = value.to_vec(),
            20 if value.len() >= 8 => {
                // Notation: flags(4) name_len(2) value_len(2) name value
                let name_len = u16::from_be_bytes([value[4], value[5]]) as usize;
                let value_len = u16::from_be_bytes([value[6], value[7]]) as usize;
                if 8 + name_len + value_len <= value.len() && out.notation.len() < 32 {
                    out.notation.push((
                        String::from_utf8_lossy(&value[8..8 + name_len]).into_owned(),
                        String::from_utf8_lossy(&value[8 + name_len..8 + name_len + value_len])
                            .into_owned(),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn write_subpacket(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    let len = value.len() + 1;
    if len < 192 {
        out.push(len as u8);
    } else if len <= 8383 {
        let v = len - 192;
        out.push(192 + (v >> 8) as u8);
        out.push((v & 0xff) as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.push(kind);
    out.extend_from_slice(value);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub sig_type: u8,
    pub pub_algo: u8,
    pub hash_algo: u8,
    /// version..hashed-subpackets exactly as hashed (trailer
    /// input), kept so verification hashes what was signed.
    pub hashed_area: Vec<u8>,
    pub subpackets: Subpackets,
    pub left16: [u8; 2],
    /// Signature MPIs (value bytes each).
    pub mpis: Vec<Vec<u8>>,
    /// Whole packet body, for re-export.
    pub raw_body: Vec<u8>,
}

impl Signature {
    pub fn parse(body: &[u8]) -> PgpResult<Signature> {
        let mut cur = Cursor::new(body);
        let version = cur.u8()?;
        if version != 4 {
            return unsupported(format!("signature version {version} (only v4)"));
        }
        let sig_type = cur.u8()?;
        let pub_algo = cur.u8()?;
        let hash_algo = cur.u8()?;
        let hashed_len = cur.u16()? as usize;
        let hashed_start = 0;
        let _ = hashed_start;
        cur.take(hashed_len)?;
        let hashed_area = body[..cur.pos].to_vec();
        let unhashed_len = cur.u16()? as usize;
        let unhashed = cur.take(unhashed_len)?.to_vec();
        let left16: [u8; 2] = cur.take(2)?.try_into().unwrap();
        let mut mpis = Vec::new();
        while cur.remaining() > 0 {
            mpis.push(cur.mpi()?);
            if mpis.len() > 8 {
                return malformed("signature with too many MPIs");
            }
        }
        let mut subpackets = Subpackets::default();
        parse_subpacket_area(&hashed_area[6..], &mut subpackets)?;
        parse_subpacket_area(&unhashed, &mut subpackets)?;
        Ok(Signature {
            sig_type,
            pub_algo,
            hash_algo,
            hashed_area,
            subpackets,
            left16,
            mpis,
            raw_body: body.to_vec(),
        })
    }

    pub fn created(&self) -> Option<u32> {
        self.subpackets.created
    }
    pub fn issuer_key_id(&self) -> Option<[u8; 8]> {
        self.subpackets.issuer_key_id.or_else(|| {
            self.subpackets
                .issuer_fingerprint
                .as_ref()
                .and_then(|f| f.get(f.len().saturating_sub(8)..))
                .and_then(|s| s.try_into().ok())
        })
    }

    /// Digest over `prefix_parts` + hashed area + trailer.
    fn digest(&self, prefix_parts: &[&[u8]]) -> PgpResult<Vec<u8>> {
        let hash = PgpHash::from_id(self.hash_algo).ok_or_else(|| {
            PgpError::Unsupported(format!("signature hash {}", hash_name(self.hash_algo)))
        })?;
        let mut trailer = vec![0x04, 0xff];
        trailer.extend_from_slice(&(self.hashed_area.len() as u32).to_be_bytes());
        let mut parts: Vec<&[u8]> = prefix_parts.to_vec();
        parts.push(&self.hashed_area);
        parts.push(&trailer);
        Ok(hash.digest(&parts))
    }
}

/// Canonical text form for text signatures / clearsign:
/// CRLF line endings, trailing whitespace stripped per line,
/// no trailing blank-line normalization beyond that (the
/// final line keeps no terminator added by us).
pub fn canonicalize_text(text: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(text)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut out = String::new();
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        out.push_str(line.trim_end_matches([' ', '\t']));
    }
    // A trailing newline in the source yields a final empty
    // segment; the CRLF before it is part of the signed text
    // for clearsign, but for text-mode document signatures
    // GnuPG hashes the canonicalized stream including the
    // final CRLF. Keep as constructed.
    out.into_bytes()
}

// ------------------------------------------------------------ keys

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicMaterial {
    Ed25519([u8; 32]),
    Cv25519 {
        point: [u8; 32],
        kdf_hash: u8,
        kdf_cipher: u8,
    },
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
    Unsupported {
        algo: u8,
        detail: String,
    },
}

impl PublicMaterial {
    pub fn algo(&self) -> u8 {
        match self {
            PublicMaterial::Ed25519(_) => 22,
            PublicMaterial::Cv25519 { .. } => 18,
            PublicMaterial::Rsa { .. } => 1,
            PublicMaterial::Unsupported { algo, .. } => *algo,
        }
    }
    pub fn describe(&self) -> String {
        match self {
            PublicMaterial::Ed25519(_) => "Ed25519".into(),
            PublicMaterial::Cv25519 { .. } => "Cv25519".into(),
            PublicMaterial::Rsa { modulus, .. } => {
                let bits = modulus
                    .iter()
                    .position(|&b| b != 0)
                    .map(|i| {
                        (modulus.len() - i - 1) * 8 + (8 - modulus[i].leading_zeros() as usize)
                    })
                    .unwrap_or(0);
                format!("RSA-{bits}")
            }
            PublicMaterial::Unsupported { algo, detail } => {
                format!("{} ({detail})", pubkey_algo_name(*algo))
            }
        }
    }
}

/// Secret material state. `Debug` never prints bytes.
#[derive(Clone, PartialEq, Eq)]
pub enum SecretMaterial {
    /// Passphrase-protected as stored: usage octet, cipher,
    /// S2K specifier, IV, encrypted secret MPIs + check.
    Locked {
        usage: u8,
        cipher: u8,
        s2k: S2k,
        iv: Vec<u8>,
        data: Vec<u8>,
    },
    /// Unlocked secret MPIs (value bytes): Ed25519 seed,
    /// Cv25519 scalar, or RSA [d, p, q, u].
    Unlocked(Vec<Vec<u8>>),
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretMaterial::Locked { usage, cipher, .. } => write!(
                f,
                "SecretMaterial::Locked(usage={usage}, cipher={})",
                cipher_name(*cipher)
            ),
            SecretMaterial::Unlocked(mpis) => {
                write!(f, "SecretMaterial::Unlocked({} MPIs, redacted)", mpis.len())
            }
        }
    }
}

impl Drop for SecretMaterial {
    fn drop(&mut self) {
        if let SecretMaterial::Unlocked(mpis) = self {
            for mpi in mpis.iter_mut() {
                wipe(mpi);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyComponent {
    /// 6 primary public, 5 primary secret, 14 subkey public,
    /// 7 subkey secret.
    pub tag: u8,
    pub created: u32,
    pub algo: u8,
    pub material: PublicMaterial,
    /// Public-key packet body exactly as hashed for the
    /// fingerprint (version..material), secret part excluded.
    pub public_body: Vec<u8>,
    pub fingerprint: [u8; 20],
    pub secret: Option<SecretMaterial>,
}

impl KeyComponent {
    pub fn key_id(&self) -> [u8; 8] {
        self.fingerprint[12..].try_into().unwrap()
    }
    pub fn key_id_hex(&self) -> String {
        hex(&self.key_id())
    }
    pub fn fingerprint_hex(&self) -> String {
        hex(&self.fingerprint)
    }
    pub fn is_secret(&self) -> bool {
        self.secret.is_some()
    }
    pub fn is_unlocked(&self) -> bool {
        matches!(self.secret, Some(SecretMaterial::Unlocked(_)))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

pub fn fingerprint_grouped(fpr: &[u8]) -> String {
    fpr.chunks(2).map(|c| hex(c)).collect::<Vec<_>>().join(" ")
}

fn parse_public_material(algo: u8, cur: &mut Cursor) -> PgpResult<PublicMaterial> {
    match algo {
        22 => {
            let oid = cur.oid()?;
            if oid != OID_ED25519 {
                return Ok(PublicMaterial::Unsupported {
                    algo,
                    detail: "EdDSA curve other than Ed25519".into(),
                });
            }
            let point = ec_point(&cur.mpi()?)?;
            let point: [u8; 32] = point
                .try_into()
                .map_err(|_| PgpError::Malformed("Ed25519 point is not 32 bytes".into()))?;
            Ok(PublicMaterial::Ed25519(point))
        }
        18 => {
            let oid = cur.oid()?;
            if oid != OID_CV25519 {
                // Consume point + KDF so the packet still parses
                // structurally; material stays unsupported.
                let _ = cur.mpi()?;
                let kdf_len = cur.u8()? as usize;
                let _ = cur.take(kdf_len)?;
                return Ok(PublicMaterial::Unsupported {
                    algo,
                    detail: "ECDH curve other than Cv25519".into(),
                });
            }
            let point = ec_point(&cur.mpi()?)?;
            let point: [u8; 32] = point
                .try_into()
                .map_err(|_| PgpError::Malformed("Cv25519 point is not 32 bytes".into()))?;
            let kdf_len = cur.u8()? as usize;
            let kdf = cur.take(kdf_len)?;
            // RFC 6637: length 3, then version 1, KDF hash,
            // KEK cipher. (The 4-byte form with a reserved 3
            // was an early Crabby writer bug; accept it so
            // keys generated by that build still parse.)
            let (kdf_hash, kdf_cipher) = match kdf {
                [1, hash, cipher] => (*hash, *cipher),
                [1, 3, hash, cipher] => (*hash, *cipher),
                _ => return malformed("ECDH KDF parameters malformed"),
            };
            Ok(PublicMaterial::Cv25519 {
                point,
                kdf_hash,
                kdf_cipher,
            })
        }
        1 | 2 | 3 => {
            let modulus = cur.mpi()?;
            let exponent = cur.mpi()?;
            if modulus.len() > 1024 {
                return malformed("RSA modulus implausibly large");
            }
            Ok(PublicMaterial::Rsa { modulus, exponent })
        }
        other => Ok(PublicMaterial::Unsupported {
            algo: other,
            detail: "algorithm not implemented".into(),
        }),
    }
}

/// Parse a key packet body (tag 5/6/7/14). For unsupported
/// algorithms the public body is still fingerprinted; secret
/// parsing is skipped (kept locked-unknown is not possible to
/// represent safely, so secret is dropped with the material
/// marked unsupported — the key remains listable).
fn parse_key_component(tag: u8, body: &[u8]) -> PgpResult<KeyComponent> {
    let mut cur = Cursor::new(body);
    let version = cur.u8()?;
    if version != 4 {
        return unsupported(format!(
            "key version {version} (only v4 keys are implemented)"
        ));
    }
    let created = cur.u32()?;
    let algo = cur.u8()?;
    let material = parse_public_material(algo, &mut cur)?;
    let public_body = body[..cur.pos].to_vec();
    // v4 fingerprint: SHA-1 over 0x99 || len || public body.
    // (SHA-1 here is the legacy fingerprint definition, not a
    // signature hash.)
    let mut hash_input = vec![0x99];
    hash_input.extend_from_slice(&(public_body.len() as u16).to_be_bytes());
    hash_input.extend_from_slice(&public_body);
    let fingerprint = sha1(&hash_input);
    let secret = if tag == 5 || tag == 7 {
        Some(parse_secret_material(algo, &mut cur)?)
    } else {
        None
    };
    Ok(KeyComponent {
        tag,
        created,
        algo,
        material,
        public_body,
        fingerprint,
        secret,
    })
}

fn parse_secret_material(algo: u8, cur: &mut Cursor) -> PgpResult<SecretMaterial> {
    let usage = cur.u8()?;
    if usage == 0 {
        let mpis = parse_secret_mpis(algo, cur)?;
        // Two-octet checksum follows.
        let _checksum = cur.u16()?;
        return Ok(SecretMaterial::Unlocked(mpis));
    }
    if usage == 253 {
        return unsupported("AEAD-protected secret key (usage 253)");
    }
    // usage 254 (SHA-1 check) / 255 (2-octet check), or a
    // cipher ID directly (legacy: 2-octet check).
    let (cipher, check_kind) = if usage == 254 || usage == 255 {
        (cur.u8()?, usage)
    } else {
        (usage, 255)
    };
    let s2k = S2k::parse(cur)?;
    let cipher_alg = PgpCipher::from_id(cipher).ok_or_else(|| {
        PgpError::Unsupported(format!(
            "secret-key protection cipher {}",
            cipher_name(cipher)
        ))
    })?;
    let _ = cipher_alg;
    let iv = cur.take(16)?.to_vec();
    let data = cur.rest().to_vec();
    if data.is_empty() || data.len() > MAX_PGP_BYTES {
        return malformed("protected secret material size implausible");
    }
    Ok(SecretMaterial::Locked {
        usage: check_kind,
        cipher,
        s2k,
        iv,
        data,
    })
}

fn parse_secret_mpis(algo: u8, cur: &mut Cursor) -> PgpResult<Vec<Vec<u8>>> {
    let count = match algo {
        22 | 18 => 1,
        1 | 2 | 3 => 4, // d, p, q, u
        _ => return unsupported(format!("secret material for {}", pubkey_algo_name(algo))),
    };
    let mut mpis = Vec::new();
    for _ in 0..count {
        mpis.push(cur.mpi()?);
    }
    Ok(mpis)
}

impl KeyComponent {
    /// Unlock with a passphrase. Wrong passphrase is
    /// `BadPassphrase` (checksum/SHA-1 check), never garbage
    /// key material presented as unlocked.
    pub fn unlock(&mut self, passphrase: &[u8]) -> PgpResult<()> {
        let Some(secret) = &self.secret else {
            return Err(PgpError::NoKey("this is a public-only key".into()));
        };
        if matches!(secret, SecretMaterial::Unlocked(_)) {
            return Ok(());
        }
        let SecretMaterial::Locked {
            usage,
            cipher,
            s2k,
            iv,
            data,
        } = secret
        else {
            unreachable!()
        };
        let (usage, cipher, s2k, iv, data) =
            (*usage, *cipher, s2k.clone(), iv.clone(), data.clone());
        let cipher_alg = PgpCipher::from_id(cipher).unwrap();
        let mut key = s2k.derive(passphrase, cipher_alg.key_len())?;
        let iv16: [u8; 16] = iv
            .try_into()
            .map_err(|_| PgpError::Malformed("secret-key IV is not 16 bytes".into()))?;
        let mut plain = aes_cfb_decrypt(&key, &iv16, &data);
        wipe(&mut key);
        let result = (|| -> PgpResult<Vec<Vec<u8>>> {
            if usage == 254 {
                if plain.len() < 20 {
                    return Err(PgpError::BadPassphrase);
                }
                let (material, check) = plain.split_at(plain.len() - 20);
                if sha1(material).as_slice() != check {
                    return Err(PgpError::BadPassphrase);
                }
                let mut cur = Cursor::new(material);
                parse_secret_mpis(self.algo, &mut cur)
            } else {
                if plain.len() < 2 {
                    return Err(PgpError::BadPassphrase);
                }
                let (material, check) = plain.split_at(plain.len() - 2);
                let sum: u32 = material.iter().map(|&b| b as u32).sum();
                if (sum & 0xffff) as u16 != u16::from_be_bytes([check[0], check[1]]) {
                    return Err(PgpError::BadPassphrase);
                }
                let mut cur = Cursor::new(material);
                parse_secret_mpis(self.algo, &mut cur)
            }
        })();
        wipe(&mut plain);
        self.secret = Some(SecretMaterial::Unlocked(result?));
        Ok(())
    }

    pub fn lock(&mut self) {
        if let Some(SecretMaterial::Unlocked(mpis)) = &mut self.secret {
            for mpi in mpis.iter_mut() {
                wipe(mpi);
            }
            // A locked-without-data state cannot be re-exported;
            // locking in memory drops to public-only. Callers
            // that need re-export keep the armored form.
            self.secret = None;
            self.tag = if self.tag == 5 { 6 } else { 14 };
        }
    }

    fn secret_mpis(&self) -> PgpResult<&[Vec<u8>]> {
        match &self.secret {
            Some(SecretMaterial::Unlocked(mpis)) => Ok(mpis),
            Some(SecretMaterial::Locked { .. }) => Err(PgpError::NoKey(format!(
                "key {} is locked; unlock it with its passphrase first",
                self.key_id_hex()
            ))),
            None => Err(PgpError::NoKey(format!(
                "no secret material for key {}",
                self.key_id_hex()
            ))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserId {
    pub text: String,
    pub name: String,
    pub email: Option<String>,
    pub comment: Option<String>,
    pub certifications: Vec<Signature>,
}

impl UserId {
    pub fn parse(text: String) -> UserId {
        // "Name (comment) <email>" — all parts optional.
        let (mut name, mut email, mut comment) = (text.clone(), None, None);
        if let (Some(lt), Some(gt)) = (text.rfind('<'), text.rfind('>')) {
            if lt < gt {
                email = Some(text[lt + 1..gt].trim().to_ascii_lowercase());
                name = text[..lt].trim().to_string();
            }
        }
        if let (Some(lp), Some(rp)) = (name.find('('), name.rfind(')')) {
            if lp < rp {
                comment = Some(name[lp + 1..rp].trim().to_string());
                name = format!("{} {}", &name[..lp], &name[rp + 1..])
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
            }
        }
        UserId {
            text,
            name,
            email,
            comment,
            certifications: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subkey {
    pub component: KeyComponent,
    pub binding_signatures: Vec<Signature>,
}

/// User-assigned trust. There is deliberately no web-of-trust
/// computation: `Verified` means the user checked the
/// fingerprint out of band, `Own` means we hold the secret.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyTrust {
    #[default]
    Unknown,
    Verified,
    Own,
    Revoked,
}

impl KeyTrust {
    pub fn label(self) -> &'static str {
        match self {
            KeyTrust::Unknown => "unverified",
            KeyTrust::Verified => "verified",
            KeyTrust::Own => "own key",
            KeyTrust::Revoked => "revoked",
        }
    }
    pub fn from_label(s: &str) -> KeyTrust {
        match s {
            "verified" => KeyTrust::Verified,
            "own" => KeyTrust::Own,
            "revoked" => KeyTrust::Revoked,
            _ => KeyTrust::Unknown,
        }
    }
    fn store_label(self) -> &'static str {
        match self {
            KeyTrust::Unknown => "unknown",
            KeyTrust::Verified => "verified",
            KeyTrust::Own => "own",
            KeyTrust::Revoked => "revoked",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgpKey {
    pub primary: KeyComponent,
    pub user_ids: Vec<UserId>,
    pub subkeys: Vec<Subkey>,
    /// Direct-key signatures (0x1F) and key revocations (0x20)
    /// on the primary.
    pub direct_signatures: Vec<Signature>,
    pub trust: KeyTrust,
}

impl PgpKey {
    pub fn fingerprint_hex(&self) -> String {
        self.primary.fingerprint_hex()
    }
    pub fn key_id_hex(&self) -> String {
        self.primary.key_id_hex()
    }
    pub fn primary_user_id(&self) -> Option<&UserId> {
        self.user_ids
            .iter()
            .find(|u| {
                u.certifications
                    .iter()
                    .any(|s| s.subpackets.primary_user_id)
            })
            .or_else(|| self.user_ids.first())
    }
    pub fn emails(&self) -> Vec<String> {
        self.user_ids
            .iter()
            .filter_map(|u| u.email.clone())
            .collect()
    }
    pub fn has_secret(&self) -> bool {
        self.primary.is_secret() || self.subkeys.iter().any(|s| s.component.is_secret())
    }
    pub fn component_by_key_id(&self, key_id: &[u8; 8]) -> Option<&KeyComponent> {
        if &self.primary.key_id() == key_id {
            return Some(&self.primary);
        }
        self.subkeys
            .iter()
            .map(|s| &s.component)
            .find(|c| &c.key_id() == key_id)
    }
}

/// Key flags (RFC 4880 §5.2.3.21 first octet).
pub mod key_flags {
    pub const CERTIFY: u8 = 0x01;
    pub const SIGN: u8 = 0x02;
    pub const ENCRYPT_COMMS: u8 = 0x04;
    pub const ENCRYPT_STORAGE: u8 = 0x08;
    pub const AUTHENTICATE: u8 = 0x20;
}

/// Evaluated state of a key at a point in time, from its
/// self-signatures. `self_sig_valid` is false when no
/// certification/binding signature verifies — such a key's
/// user IDs and flags are claims, not facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyStatus {
    pub revoked: bool,
    pub revocation_reason: Option<String>,
    pub expired: bool,
    pub expires_unix: Option<u32>,
    pub primary_flags: u8,
    pub self_sig_valid: bool,
    pub can_sign: bool,
    pub can_encrypt: bool,
    pub encryption_subkey: Option<[u8; 8]>,
    pub signing_component: Option<[u8; 8]>,
}

fn key_hash_prefix(component: &KeyComponent) -> Vec<u8> {
    let mut out = vec![0x99];
    out.extend_from_slice(&(component.public_body.len() as u16).to_be_bytes());
    out.extend_from_slice(&component.public_body);
    out
}

/// Verify a signature's cryptographic validity over the given
/// hash prefix parts using `signer` material. Returns Ok(true/
/// false) for checkable signatures; Err(Unsupported) when the
/// algorithm combination is not implemented.
pub fn verify_signature_crypto(
    sig: &Signature,
    signer: &KeyComponent,
    prefix_parts: &[&[u8]],
) -> PgpResult<bool> {
    let digest = sig.digest(prefix_parts)?;
    if digest.len() < 2 || digest[..2] != sig.left16 {
        return Ok(false);
    }
    match (&signer.material, sig.pub_algo) {
        (PublicMaterial::Ed25519(point), 22) => {
            if sig.mpis.len() != 2 {
                return malformed("EdDSA signature must have 2 MPIs");
            }
            let mut signature = [0u8; 64];
            let r = pad_left(&sig.mpis[0], 32);
            let s = pad_left(&sig.mpis[1], 32);
            let (Some(r), Some(s)) = (r, s) else {
                return Ok(false);
            };
            signature[..32].copy_from_slice(&r);
            signature[32..].copy_from_slice(&s);
            // EdDSA in OpenPGP signs the digest itself.
            Ok(verify_ed25519(point, &digest, &signature))
        }
        (PublicMaterial::Rsa { modulus, exponent }, 1..=3) => {
            if sig.mpis.len() != 1 {
                return malformed("RSA signature must have 1 MPI");
            }
            let hash = PgpHash::from_id(sig.hash_algo).ok_or_else(|| {
                PgpError::Unsupported(format!("hash {}", hash_name(sig.hash_algo)))
            })?;
            let Some(rsa_hash) = hash.rsa_alg() else {
                return unsupported("RSA signature with SHA1 (not verified; weak hash)");
            };
            let key = foundation::verify::RsaPublicKey::new(modulus, exponent);
            let k = modulus.len();
            let Some(signature) = pad_left(&sig.mpis[0], k) else {
                return Ok(false);
            };
            // verify_pkcs1_v15 hashes its input again, so pass
            // the pre-trailer data reconstructed by caller via
            // a digest-input trick: we cannot. Instead verify
            // EM manually here using the same strict shape.
            let _ = (key, rsa_hash, signature);
            rsa_verify_digest(modulus, exponent, hash, &digest, &sig.mpis[0])
        }
        _ => unsupported(format!(
            "signature algorithm {} with {} key",
            pubkey_algo_name(sig.pub_algo),
            signer.material.describe()
        )),
    }
}

fn pad_left(bytes: &[u8], len: usize) -> Option<Vec<u8>> {
    if bytes.len() > len {
        // Allow a single leading zero from MPI encoding.
        if bytes.len() == len + 1 && bytes[0] == 0 {
            return Some(bytes[1..].to_vec());
        }
        return None;
    }
    let mut out = vec![0u8; len - bytes.len()];
    out.extend_from_slice(bytes);
    Some(out)
}

/// Strict RSASSA-PKCS1-v1.5 verification against an already
/// computed digest (OpenPGP hashes data+trailer first).
fn rsa_verify_digest(
    modulus: &[u8],
    exponent: &[u8],
    hash: PgpHash,
    digest: &[u8],
    signature_mpi: &[u8],
) -> PgpResult<bool> {
    let prefix: &[u8] = match hash {
        PgpHash::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        PgpHash::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        PgpHash::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        PgpHash::Sha1 => return unsupported("RSA/SHA1 signature"),
    };
    let n = BigUint::from_be_bytes(modulus);
    let e = BigUint::from_be_bytes(exponent);
    let s = BigUint::from_be_bytes(signature_mpi);
    if s >= n || n.bit_len() < 1024 {
        return Ok(false);
    }
    let k = modulus.len();
    let em = s.modpow(&e, &n).to_be_bytes_len(k);
    let t_len = prefix.len() + digest.len();
    if em.len() < t_len + 11 {
        return Ok(false);
    }
    let mut expected = Vec::with_capacity(k);
    expected.push(0x00);
    expected.push(0x01);
    expected.resize(k - t_len - 1, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(prefix);
    expected.extend_from_slice(digest);
    Ok(em == expected)
}

impl PgpKey {
    /// Newest valid self-certification's subpackets, if any.
    fn best_self_cert(&self) -> Option<&Signature> {
        let primary_prefix = key_hash_prefix(&self.primary);
        let mut best: Option<&Signature> = None;
        for uid in &self.user_ids {
            let mut uid_prefix = vec![0xb4];
            uid_prefix.extend_from_slice(&(uid.text.len() as u32).to_be_bytes());
            uid_prefix.extend_from_slice(uid.text.as_bytes());
            for sig in &uid.certifications {
                if !(SIG_CERT_GENERIC..=SIG_CERT_POSITIVE).contains(&sig.sig_type) {
                    continue;
                }
                if sig.issuer_key_id() != Some(self.primary.key_id()) {
                    continue;
                }
                let ok =
                    verify_signature_crypto(sig, &self.primary, &[&primary_prefix, &uid_prefix])
                        .unwrap_or(false);
                if ok
                    && best
                        .map(|b| sig.created().unwrap_or(0) >= b.created().unwrap_or(0))
                        .unwrap_or(true)
                {
                    best = Some(sig);
                }
            }
        }
        // Direct-key signatures also carry flags/expiry.
        for sig in &self.direct_signatures {
            if sig.sig_type != SIG_DIRECT_KEY {
                continue;
            }
            let ok =
                verify_signature_crypto(sig, &self.primary, &[&primary_prefix]).unwrap_or(false);
            if ok
                && best
                    .map(|b| sig.created().unwrap_or(0) >= b.created().unwrap_or(0))
                    .unwrap_or(true)
            {
                best = Some(sig);
            }
        }
        best
    }

    fn subkey_binding_valid<'a>(&self, subkey: &'a Subkey) -> Option<&'a Signature> {
        let primary_prefix = key_hash_prefix(&self.primary);
        let sub_prefix = key_hash_prefix(&subkey.component);
        let mut best: Option<&Signature> = None;
        for sig in &subkey.binding_signatures {
            if sig.sig_type != SIG_SUBKEY_BINDING {
                continue;
            }
            let ok = verify_signature_crypto(sig, &self.primary, &[&primary_prefix, &sub_prefix])
                .unwrap_or(false);
            if ok
                && best
                    .map(|b| sig.created().unwrap_or(0) >= b.created().unwrap_or(0))
                    .unwrap_or(true)
            {
                best = Some(sig);
            }
        }
        best
    }

    pub fn status(&self, now_unix: u32) -> KeyStatus {
        let primary_prefix = key_hash_prefix(&self.primary);
        let mut revoked = self.trust == KeyTrust::Revoked;
        let mut revocation_reason = None;
        for sig in &self.direct_signatures {
            if sig.sig_type == SIG_KEY_REVOCATION {
                let ok = verify_signature_crypto(sig, &self.primary, &[&primary_prefix])
                    .unwrap_or(false);
                if ok {
                    revoked = true;
                    revocation_reason = sig
                        .subpackets
                        .revocation_reason
                        .as_ref()
                        .map(|(_, text)| text.clone());
                }
            }
        }
        // Certification revocations on every user ID also
        // revoke the key's identity claims.
        let self_cert = self.best_self_cert();
        let self_sig_valid = self_cert.is_some();
        let primary_flags =
            self_cert
                .and_then(|s| s.subpackets.key_flags)
                .unwrap_or(match self.primary.material {
                    PublicMaterial::Ed25519(_) => key_flags::CERTIFY | key_flags::SIGN,
                    PublicMaterial::Rsa { .. } => {
                        key_flags::CERTIFY | key_flags::SIGN | key_flags::ENCRYPT_COMMS
                    }
                    _ => 0,
                });
        let expires_unix = self_cert
            .and_then(|s| s.subpackets.key_expires_secs)
            .filter(|&secs| secs > 0)
            .map(|secs| self.primary.created.saturating_add(secs));
        let expired = expires_unix.map(|e| now_unix > e).unwrap_or(false);
        let can_sign_primary = primary_flags & key_flags::SIGN != 0
            && matches!(
                self.primary.material,
                PublicMaterial::Ed25519(_) | PublicMaterial::Rsa { .. }
            );
        let mut signing_component = if can_sign_primary {
            Some(self.primary.key_id())
        } else {
            None
        };
        let mut encryption_subkey = None;
        for subkey in &self.subkeys {
            let Some(binding) = self.subkey_binding_valid(subkey) else {
                continue;
            };
            // Subkey revocation?
            let sub_prefix = key_hash_prefix(&subkey.component);
            let sub_revoked = subkey.binding_signatures.iter().any(|sig| {
                sig.sig_type == SIG_SUBKEY_REVOCATION
                    && verify_signature_crypto(sig, &self.primary, &[&primary_prefix, &sub_prefix])
                        .unwrap_or(false)
            });
            if sub_revoked {
                continue;
            }
            let sub_expired = binding
                .subpackets
                .key_expires_secs
                .filter(|&secs| secs > 0)
                .map(|secs| now_unix > subkey.component.created.saturating_add(secs))
                .unwrap_or(false);
            if sub_expired {
                continue;
            }
            let flags = binding.subpackets.key_flags.unwrap_or(0);
            if flags & (key_flags::ENCRYPT_COMMS | key_flags::ENCRYPT_STORAGE) != 0
                && encryption_subkey.is_none()
                && matches!(
                    subkey.component.material,
                    PublicMaterial::Cv25519 { .. } | PublicMaterial::Rsa { .. }
                )
            {
                encryption_subkey = Some(subkey.component.key_id());
            }
            if flags & key_flags::SIGN != 0 && signing_component.is_none() {
                signing_component = Some(subkey.component.key_id());
            }
        }
        // RSA primary can also encrypt directly.
        if encryption_subkey.is_none()
            && primary_flags & key_flags::ENCRYPT_COMMS != 0
            && matches!(self.primary.material, PublicMaterial::Rsa { .. })
        {
            encryption_subkey = Some(self.primary.key_id());
        }
        KeyStatus {
            revoked,
            revocation_reason,
            expired,
            expires_unix,
            primary_flags,
            self_sig_valid,
            can_sign: signing_component.is_some() && !revoked && !expired,
            can_encrypt: encryption_subkey.is_some() && !revoked && !expired,
            encryption_subkey,
            signing_component,
        }
    }

    /// Preferred symmetric/AEAD/hash/compression from the
    /// self-certification, for negotiation display.
    pub fn preferences(&self) -> Option<Subpackets> {
        self.best_self_cert().map(|s| s.subpackets.clone())
    }
}

// ------------------------------------------------------------ keyring

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub added: usize,
    pub updated: usize,
    pub fingerprints: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Keyring {
    pub keys: Vec<PgpKey>,
}

/// Parse one or more keys from a packet stream (public or
/// secret). Unknown packets (trust, photo user attributes)
/// are skipped with the key still imported.
pub fn parse_keys(data: &[u8]) -> PgpResult<Vec<PgpKey>> {
    let packets = parse_packets(data)?;
    let mut keys: Vec<PgpKey> = Vec::new();
    for packet in packets {
        match packet.tag {
            5 | 6 => {
                if keys.len() >= MAX_KEYRING_KEYS {
                    return Err(PgpError::TooLarge("too many keys".into()));
                }
                let primary = parse_key_component(packet.tag, &packet.body)?;
                keys.push(PgpKey {
                    primary,
                    user_ids: Vec::new(),
                    subkeys: Vec::new(),
                    direct_signatures: Vec::new(),
                    trust: KeyTrust::Unknown,
                });
            }
            13 => {
                let Some(key) = keys.last_mut() else {
                    return malformed("user ID packet before any key packet");
                };
                if key.user_ids.len() >= MAX_USER_IDS {
                    return Err(PgpError::TooLarge("too many user IDs".into()));
                }
                let text = String::from_utf8_lossy(&packet.body).into_owned();
                key.user_ids.push(UserId::parse(text));
            }
            7 | 14 => {
                let Some(key) = keys.last_mut() else {
                    return malformed("subkey packet before any key packet");
                };
                if key.subkeys.len() >= MAX_SUBKEYS {
                    return Err(PgpError::TooLarge("too many subkeys".into()));
                }
                let component = parse_key_component(packet.tag, &packet.body)?;
                key.subkeys.push(Subkey {
                    component,
                    binding_signatures: Vec::new(),
                });
            }
            2 => {
                let Some(key) = keys.last_mut() else {
                    continue;
                };
                let sig = match Signature::parse(&packet.body) {
                    Ok(sig) => sig,
                    Err(PgpError::Unsupported(_)) => continue,
                    Err(e) => return Err(e),
                };
                // Attach to the most recent component: subkey
                // binding/revocation to the last subkey,
                // certification to the last user ID, direct /
                // key-revocation to the primary.
                match sig.sig_type {
                    SIG_SUBKEY_BINDING | SIG_SUBKEY_REVOCATION => {
                        if let Some(sub) = key.subkeys.last_mut() {
                            if sub.binding_signatures.len() < MAX_SIGNATURES_PER_KEY {
                                sub.binding_signatures.push(sig);
                            }
                        }
                    }
                    SIG_DIRECT_KEY | SIG_KEY_REVOCATION => {
                        if key.direct_signatures.len() < MAX_SIGNATURES_PER_KEY {
                            key.direct_signatures.push(sig);
                        }
                    }
                    _ => {
                        if let Some(uid) = key.user_ids.last_mut() {
                            if uid.certifications.len() < MAX_SIGNATURES_PER_KEY {
                                uid.certifications.push(sig);
                            }
                        } else if key.direct_signatures.len() < MAX_SIGNATURES_PER_KEY {
                            key.direct_signatures.push(sig);
                        }
                    }
                }
            }
            _ => {} // trust packets, user attributes, etc.
        }
    }
    if keys.is_empty() {
        return malformed("no key packets found");
    }
    Ok(keys)
}

impl Keyring {
    pub fn new() -> Keyring {
        Keyring::default()
    }

    /// Import armored or binary key material, merging by
    /// fingerprint: new user IDs/subkeys/signatures are added,
    /// secret material upgrades a public-only copy, trust is
    /// preserved (an import never silently changes trust).
    pub fn import(&mut self, data: &[u8]) -> PgpResult<ImportReport> {
        let packet_bytes: Vec<Vec<u8>> = if data.windows(10).any(|w| w == b"-----BEGIN") {
            let text = String::from_utf8_lossy(data);
            parse_armor(&text)?
                .into_iter()
                .filter(|b| matches!(b.kind, ArmorKind::PublicKey | ArmorKind::PrivateKey))
                .map(|b| b.data)
                .collect()
        } else {
            vec![data.to_vec()]
        };
        if packet_bytes.is_empty() {
            return malformed("no PGP key block found in the input");
        }
        let mut report = ImportReport::default();
        for bytes in packet_bytes {
            for incoming in parse_keys(&bytes)? {
                report.fingerprints.push(incoming.fingerprint_hex());
                if let Some(existing) = self
                    .keys
                    .iter_mut()
                    .find(|k| k.primary.fingerprint == incoming.primary.fingerprint)
                {
                    merge_key(existing, incoming);
                    report.updated += 1;
                } else {
                    if self.keys.len() >= MAX_KEYRING_KEYS {
                        return Err(PgpError::TooLarge("keyring is full".into()));
                    }
                    let mut incoming = incoming;
                    if incoming.has_secret() {
                        incoming.trust = KeyTrust::Own;
                    }
                    self.keys.push(incoming);
                    report.added += 1;
                }
            }
        }
        Ok(report)
    }

    pub fn by_fingerprint(&self, fingerprint_hex: &str) -> Option<&PgpKey> {
        let want = fingerprint_hex.replace(' ', "").to_ascii_uppercase();
        self.keys
            .iter()
            .find(|k| k.fingerprint_hex() == want || k.fingerprint_hex().ends_with(&want))
    }
    pub fn by_fingerprint_mut(&mut self, fingerprint_hex: &str) -> Option<&mut PgpKey> {
        let want = fingerprint_hex.replace(' ', "").to_ascii_uppercase();
        self.keys
            .iter_mut()
            .find(|k| k.fingerprint_hex() == want || k.fingerprint_hex().ends_with(&want))
    }
    pub fn by_key_id(&self, key_id: &[u8; 8]) -> Option<(&PgpKey, &KeyComponent)> {
        for key in &self.keys {
            if let Some(component) = key.component_by_key_id(key_id) {
                return Some((key, component));
            }
        }
        None
    }
    pub fn by_email(&self, email: &str) -> Vec<&PgpKey> {
        let want = email.trim().to_ascii_lowercase();
        self.keys
            .iter()
            .filter(|k| k.emails().iter().any(|e| e == &want))
            .collect()
    }
    /// Best encryption key for an address: valid, unexpired,
    /// unrevoked, self-signature checked, newest first.
    pub fn encryption_key_for(&self, email: &str, now_unix: u32) -> Option<&PgpKey> {
        let mut candidates: Vec<&PgpKey> = self
            .by_email(email)
            .into_iter()
            .filter(|k| {
                let status = k.status(now_unix);
                status.can_encrypt && status.self_sig_valid
            })
            .collect();
        candidates.sort_by_key(|k| std::cmp::Reverse(k.primary.created));
        candidates.into_iter().next()
    }
    pub fn own_signing_key(&self, now_unix: u32) -> Option<&PgpKey> {
        self.keys
            .iter()
            .find(|k| k.has_secret() && k.status(now_unix).can_sign)
    }
    pub fn remove(&mut self, fingerprint_hex: &str) -> bool {
        let want = fingerprint_hex.replace(' ', "").to_ascii_uppercase();
        let before = self.keys.len();
        self.keys.retain(|k| k.fingerprint_hex() != want);
        self.keys.len() != before
    }

    /// Text persistence: one section per key with trust
    /// metadata and the armored public (and secret, as stored
    /// — locked stays locked) block. Loading re-imports and
    /// reapplies trust. Secret blocks are written only when
    /// the key actually holds secret material; an unlocked
    /// key is exported unprotected, so callers persist after
    /// generating/importing (still locked) rather than after
    /// unlocking — `export_keyring` refuses unlocked secrets
    /// unless `allow_unprotected_secret` is explicit.
    pub fn export_keyring(&self, allow_unprotected_secret: bool) -> PgpResult<String> {
        let mut out = String::from("# crabby-mail OpenPGP keyring v1\n");
        for key in &self.keys {
            out.push_str(&format!(
                "key {} trust={}\n",
                key.fingerprint_hex(),
                key.trust.store_label()
            ));
            out.push_str(&export_public_key(key));
            if key.has_secret() {
                out.push_str(&export_secret_key(key, allow_unprotected_secret)?);
            }
        }
        Ok(out)
    }

    pub fn import_keyring(&mut self, text: &str) -> PgpResult<ImportReport> {
        let mut report = ImportReport::default();
        let mut trusts: Vec<(String, KeyTrust)> = Vec::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("key ") {
                let mut parts = rest.split_whitespace();
                if let (Some(fpr), Some(trust)) = (parts.next(), parts.next()) {
                    if let Some(label) = trust.strip_prefix("trust=") {
                        trusts.push((fpr.to_string(), KeyTrust::from_label(label)));
                    }
                }
            }
        }
        let imported = self.import(text.as_bytes())?;
        report.added = imported.added;
        report.updated = imported.updated;
        report.fingerprints = imported.fingerprints;
        for (fpr, trust) in trusts {
            if let Some(key) = self.by_fingerprint_mut(&fpr) {
                // Own is implied by secret material; never let
                // a file downgrade own to unknown, and never
                // let it claim own without secret material.
                key.trust = match trust {
                    KeyTrust::Own if !key.has_secret() => KeyTrust::Unknown,
                    KeyTrust::Unknown if key.has_secret() => KeyTrust::Own,
                    other => other,
                };
            }
        }
        Ok(report)
    }
}

fn merge_key(existing: &mut PgpKey, incoming: PgpKey) {
    if existing.primary.secret.is_none() && incoming.primary.secret.is_some() {
        existing.primary.secret = incoming.primary.secret.clone();
        existing.primary.tag = incoming.primary.tag;
        if existing.trust == KeyTrust::Unknown {
            existing.trust = KeyTrust::Own;
        }
    }
    for uid in incoming.user_ids {
        if let Some(found) = existing.user_ids.iter_mut().find(|u| u.text == uid.text) {
            for sig in uid.certifications {
                if !found
                    .certifications
                    .iter()
                    .any(|s| s.raw_body == sig.raw_body)
                {
                    found.certifications.push(sig);
                }
            }
        } else if existing.user_ids.len() < MAX_USER_IDS {
            existing.user_ids.push(uid);
        }
    }
    for sub in incoming.subkeys {
        if let Some(found) = existing
            .subkeys
            .iter_mut()
            .find(|s| s.component.fingerprint == sub.component.fingerprint)
        {
            if found.component.secret.is_none() && sub.component.secret.is_some() {
                found.component.secret = sub.component.secret.clone();
                found.component.tag = sub.component.tag;
            }
            for sig in sub.binding_signatures {
                if !found
                    .binding_signatures
                    .iter()
                    .any(|s| s.raw_body == sig.raw_body)
                {
                    found.binding_signatures.push(sig);
                }
            }
        } else if existing.subkeys.len() < MAX_SUBKEYS {
            existing.subkeys.push(sub);
        }
    }
    for sig in incoming.direct_signatures {
        if !existing
            .direct_signatures
            .iter()
            .any(|s| s.raw_body == sig.raw_body)
        {
            existing.direct_signatures.push(sig);
        }
    }
}

fn key_packets(key: &PgpKey, secret: bool, allow_unprotected: bool) -> PgpResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&component_packet(&key.primary, secret, allow_unprotected)?);
    for uid in &key.user_ids {
        out.extend_from_slice(&write_packet(13, uid.text.as_bytes()));
        for sig in &uid.certifications {
            out.extend_from_slice(&write_packet(2, &sig.raw_body));
        }
    }
    for sig in &key.direct_signatures {
        out.extend_from_slice(&write_packet(2, &sig.raw_body));
    }
    for sub in &key.subkeys {
        out.extend_from_slice(&component_packet(
            &sub.component,
            secret,
            allow_unprotected,
        )?);
        for sig in &sub.binding_signatures {
            out.extend_from_slice(&write_packet(2, &sig.raw_body));
        }
    }
    Ok(out)
}

fn component_packet(
    component: &KeyComponent,
    secret: bool,
    allow_unprotected: bool,
) -> PgpResult<Vec<u8>> {
    let is_sub = component.tag == 7 || component.tag == 14;
    if !secret || component.secret.is_none() {
        let tag = if is_sub { 14 } else { 6 };
        return Ok(write_packet(tag, &component.public_body));
    }
    let tag = if is_sub { 7 } else { 5 };
    let mut body = component.public_body.clone();
    match component.secret.as_ref().unwrap() {
        SecretMaterial::Locked {
            usage,
            cipher,
            s2k,
            iv,
            data,
        } => {
            body.push(*usage);
            body.push(*cipher);
            s2k.write(&mut body);
            body.extend_from_slice(iv);
            body.extend_from_slice(data);
        }
        SecretMaterial::Unlocked(mpis) => {
            if !allow_unprotected {
                return Err(PgpError::Unsupported(
                    "refusing to export an unlocked secret key unprotected; \
                     protect it with a passphrase first"
                        .into(),
                ));
            }
            body.push(0);
            let mut material = Vec::new();
            for mpi in mpis {
                write_mpi(&mut material, mpi);
            }
            let sum: u32 = material.iter().map(|&b| b as u32).sum();
            body.extend_from_slice(&material);
            body.extend_from_slice(&((sum & 0xffff) as u16).to_be_bytes());
        }
    }
    Ok(write_packet(tag, &body))
}

pub fn export_public_key(key: &PgpKey) -> String {
    let packets = key_packets(key, false, false).unwrap_or_default();
    armor_encode(ArmorKind::PublicKey, &packets)
}

pub fn export_secret_key(key: &PgpKey, allow_unprotected: bool) -> PgpResult<String> {
    let packets = key_packets(key, true, allow_unprotected)?;
    Ok(armor_encode(ArmorKind::PrivateKey, &packets))
}

/// Protect an unlocked key's secret components with a
/// passphrase (iterated+salted S2K SHA-256, AES-256, usage
/// 254). After this the in-memory key is locked.
pub fn protect_key(key: &mut PgpKey, passphrase: &[u8]) -> PgpResult<()> {
    if passphrase.is_empty() {
        return malformed("empty passphrase; use export with explicit unprotected opt-in");
    }
    fn protect_component(component: &mut KeyComponent, passphrase: &[u8]) -> PgpResult<()> {
        let Some(SecretMaterial::Unlocked(mpis)) = &component.secret else {
            return Ok(());
        };
        let mut material = Vec::new();
        for mpi in mpis {
            write_mpi(&mut material, mpi);
        }
        let check = sha1(&material);
        material.extend_from_slice(&check);
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&random_bytes(8));
        // Count octet 255 = 65,011,712 hashed octets, matching
        // current GnuPG defaults.
        let s2k = S2k {
            kind: 3,
            hash: PgpHash::Sha256.id(),
            salt,
            count_octet: 255,
        };
        let mut key_bytes = s2k.derive(passphrase, 32)?;
        let iv: [u8; 16] = random_bytes(16).try_into().unwrap();
        let data = aes_cfb_encrypt(&key_bytes, &iv, &material);
        wipe(&mut key_bytes);
        wipe(&mut material);
        component.secret = Some(SecretMaterial::Locked {
            usage: 254,
            cipher: PgpCipher::Aes256.id(),
            s2k,
            iv: iv.to_vec(),
            data,
        });
        Ok(())
    }
    protect_component(&mut key.primary, passphrase)?;
    for sub in &mut key.subkeys {
        protect_component(&mut sub.component, passphrase)?;
    }
    Ok(())
}

pub fn unlock_key(key: &mut PgpKey, passphrase: &[u8]) -> PgpResult<()> {
    key.primary.unlock(passphrase)?;
    for sub in &mut key.subkeys {
        // Subkeys may share the passphrase; a subkey that does
        // not unlock with it is left locked rather than
        // failing the whole key (primary already proved the
        // passphrase when it was locked).
        let _ = sub.component.unlock(passphrase);
    }
    Ok(())
}

// ------------------------------------------------------------ signing

fn build_signature(
    signer: &KeyComponent,
    sig_type: u8,
    hash: PgpHash,
    prefix_parts: &[&[u8]],
    hashed_subpackets: &[(u8, Vec<u8>)],
    created: u32,
) -> PgpResult<Signature> {
    let mut hashed_area = vec![4, sig_type, signer.algo, hash.id()];
    let mut hashed_subs = Vec::new();
    // Issuer fingerprint first (modern), creation, then caller.
    let mut fpr_value = vec![4];
    fpr_value.extend_from_slice(&signer.fingerprint);
    write_subpacket(&mut hashed_subs, 33, &fpr_value);
    write_subpacket(&mut hashed_subs, 2, &created.to_be_bytes());
    for (kind, value) in hashed_subpackets {
        write_subpacket(&mut hashed_subs, *kind, value);
    }
    hashed_area.extend_from_slice(&(hashed_subs.len() as u16).to_be_bytes());
    hashed_area.extend_from_slice(&hashed_subs);
    let mut trailer = vec![0x04, 0xff];
    trailer.extend_from_slice(&(hashed_area.len() as u32).to_be_bytes());
    let mut parts: Vec<&[u8]> = prefix_parts.to_vec();
    parts.push(&hashed_area);
    parts.push(&trailer);
    let digest = hash.digest(&parts);
    let mpis: Vec<Vec<u8>> = match &signer.material {
        PublicMaterial::Ed25519(_) => {
            let secret = signer.secret_mpis()?;
            let seed: [u8; 32] = pad_left(&secret[0], 32)
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| {
                    PgpError::Malformed("Ed25519 secret is not a 32-byte seed".into())
                })?;
            let signature = sign_ed25519(&seed, &digest);
            vec![signature[..32].to_vec(), signature[32..].to_vec()]
        }
        PublicMaterial::Rsa { modulus, .. } => {
            let secret = signer.secret_mpis()?;
            if secret.len() < 4 {
                return malformed("RSA secret key lacks CRT parameters");
            }
            let signature = rsa_sign_digest(modulus, secret, hash, &digest)?;
            vec![signature]
        }
        _ => return unsupported(format!("signing with {} key", signer.material.describe())),
    };
    let mut body = hashed_area.clone();
    let mut unhashed = Vec::new();
    write_subpacket(&mut unhashed, 16, &signer.key_id());
    body.extend_from_slice(&(unhashed.len() as u16).to_be_bytes());
    body.extend_from_slice(&unhashed);
    body.extend_from_slice(&digest[..2]);
    for mpi in &mpis {
        write_mpi(&mut body, mpi);
    }
    Signature::parse(&body)
}

fn rsa_sign_digest(
    modulus: &[u8],
    secret_mpis: &[Vec<u8>],
    hash: PgpHash,
    digest: &[u8],
) -> PgpResult<Vec<u8>> {
    // secret MPIs: d, p, q, u (u = p^-1 mod q). Sign via CRT:
    // m1 = em^dP mod p ... dP/dQ are not stored; derive from d:
    // dP = d mod (p-1) needs bigint mod — use plain m^d mod n
    // with foundation BigUint (variable-time; RSA signing of
    // mail is not a high-frequency oracle, and the alternative
    // is no RSA signing at all. Documented honestly.)
    let d = BigUint::from_be_bytes(&secret_mpis[0]);
    let n = BigUint::from_be_bytes(modulus);
    let prefix: &[u8] = match hash {
        PgpHash::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        PgpHash::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        PgpHash::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        PgpHash::Sha1 => return unsupported("RSA signing with SHA1"),
    };
    let k = modulus.len();
    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 {
        return malformed("RSA key too small for this hash");
    }
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.push(0x01);
    em.resize(k - t_len - 1, 0xff);
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(digest);
    let m = BigUint::from_be_bytes(&em);
    Ok(m.modpow(&d, &n).to_be_bytes_len(k))
}

fn signing_component(key: &PgpKey, now_unix: u32) -> PgpResult<&KeyComponent> {
    let status = key.status(now_unix);
    if status.revoked {
        return Err(PgpError::NoKey(format!(
            "key {} is revoked",
            key.key_id_hex()
        )));
    }
    if status.expired {
        return Err(PgpError::NoKey(format!("key {} expired", key.key_id_hex())));
    }
    let Some(key_id) = status.signing_component else {
        return Err(PgpError::NoKey(format!(
            "key {} has no signing component",
            key.key_id_hex()
        )));
    };
    let component = key.component_by_key_id(&key_id).unwrap();
    component.secret_mpis()?;
    Ok(component)
}

/// Detached signature (armored) over `data`. Text mode
/// canonicalizes line endings first.
pub fn sign_detached(
    key: &PgpKey,
    data: &[u8],
    text_mode: bool,
    created: u32,
) -> PgpResult<String> {
    let signer = signing_component(key, created)?;
    let payload;
    let data_ref: &[u8] = if text_mode {
        payload = canonicalize_text(data);
        &payload
    } else {
        data
    };
    let sig = build_signature(
        signer,
        if text_mode { SIG_TEXT } else { SIG_BINARY },
        PgpHash::Sha512,
        &[data_ref],
        &[],
        created,
    )?;
    Ok(armor_encode(
        ArmorKind::Signature,
        &write_packet(2, &sig.raw_body),
    ))
}

fn literal_packet(data: &[u8], filename: &str, created: u32, text_mode: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(data.len() + filename.len() + 8);
    body.push(if text_mode { b't' } else { b'b' });
    let name: Vec<u8> = filename.bytes().take(255).collect();
    body.push(name.len() as u8);
    body.extend_from_slice(&name);
    body.extend_from_slice(&created.to_be_bytes());
    body.extend_from_slice(data);
    write_packet(11, &body)
}

fn one_pass_packet(signer: &KeyComponent, sig_type: u8, hash: PgpHash) -> Vec<u8> {
    let mut body = vec![3, sig_type, hash.id(), signer.algo];
    body.extend_from_slice(&signer.key_id());
    body.push(1); // last one-pass
    write_packet(4, &body)
}

/// Inline signed message (armored): one-pass + literal + sig.
pub fn sign_inline(key: &PgpKey, data: &[u8], filename: &str, created: u32) -> PgpResult<String> {
    let packets = signed_packets(key, data, filename, created)?;
    Ok(armor_encode(ArmorKind::Message, &packets))
}

fn signed_packets(key: &PgpKey, data: &[u8], filename: &str, created: u32) -> PgpResult<Vec<u8>> {
    let signer = signing_component(key, created)?;
    let sig = build_signature(signer, SIG_BINARY, PgpHash::Sha512, &[data], &[], created)?;
    let mut out = one_pass_packet(signer, SIG_BINARY, PgpHash::Sha512);
    out.extend_from_slice(&literal_packet(data, filename, created, false));
    out.extend_from_slice(&write_packet(2, &sig.raw_body));
    Ok(out)
}

/// Clearsigned text (dash-escaped, Hash header).
pub fn clearsign(key: &PgpKey, text: &str, created: u32) -> PgpResult<String> {
    let signer = signing_component(key, created)?;
    let canonical = canonicalize_text(text.as_bytes());
    // The signed form excludes a single trailing CRLF that
    // canonicalize adds for a final newline: clearsign hashes
    // lines joined by CRLF without a terminator after the
    // last line.
    let signed = strip_one_trailing_crlf(&canonical);
    let sig = build_signature(signer, SIG_TEXT, PgpHash::Sha512, &[signed], &[], created)?;
    let mut out = String::from("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n");
    for line in text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .split_terminator('\n')
    {
        let line = line.trim_end_matches([' ', '\t']);
        if line.starts_with('-') {
            out.push_str("- ");
        }
        out.push_str(line);
        out.push('\n');
    }
    // If text did not end with a newline, the loop added one;
    // clearsign format requires the signature block on its own
    // line either way.
    out.push_str(&armor_encode(
        ArmorKind::Signature,
        &write_packet(2, &sig.raw_body),
    ));
    Ok(out)
}

fn strip_one_trailing_crlf(data: &[u8]) -> &[u8] {
    if data.ends_with(b"\r\n") {
        &data[..data.len() - 2]
    } else {
        data
    }
}

// ------------------------------------------------------------ verdicts

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigVerdictKind {
    Valid,
    Invalid,
    UnknownKey,
    ExpiredKey,
    RevokedKey,
    Unsupported,
    NoSignature,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigVerdict {
    pub kind: SigVerdictKind,
    pub signer_key_id: Option<String>,
    pub signer_user_id: Option<String>,
    pub signer_fingerprint: Option<String>,
    pub trust: Option<KeyTrust>,
    pub created: Option<u32>,
    pub detail: String,
}

impl SigVerdict {
    pub fn is_valid(&self) -> bool {
        self.kind == SigVerdictKind::Valid
    }
    pub fn label(&self) -> String {
        match self.kind {
            SigVerdictKind::Valid => format!(
                "Valid signature from {} ({})",
                self.signer_user_id.as_deref().unwrap_or("unknown user"),
                self.trust.map(|t| t.label()).unwrap_or("unverified")
            ),
            SigVerdictKind::Invalid => "Invalid signature".into(),
            SigVerdictKind::UnknownKey => format!(
                "Signature from unknown key {}",
                self.signer_key_id.as_deref().unwrap_or("?")
            ),
            SigVerdictKind::ExpiredKey => "Signature from an expired key".into(),
            SigVerdictKind::RevokedKey => "Signature from a revoked key".into(),
            SigVerdictKind::Unsupported => {
                format!("Signature cannot be checked: {}", self.detail)
            }
            SigVerdictKind::NoSignature => "Not signed".into(),
        }
    }
}

fn verdict_for(
    sig: &Signature,
    keyring: &Keyring,
    prefix_parts: &[&[u8]],
    now_unix: u32,
) -> SigVerdict {
    let issuer = sig.issuer_key_id();
    let base = SigVerdict {
        kind: SigVerdictKind::UnknownKey,
        signer_key_id: issuer.map(|id| hex(&id)),
        signer_user_id: sig.subpackets.signer_user_id.clone(),
        signer_fingerprint: sig.subpackets.issuer_fingerprint.as_ref().map(|f| hex(f)),
        trust: None,
        created: sig.created(),
        detail: String::new(),
    };
    let Some(issuer) = issuer else {
        return SigVerdict {
            kind: SigVerdictKind::Unsupported,
            detail: "signature has no issuer key ID".into(),
            ..base
        };
    };
    let Some((key, component)) = keyring.by_key_id(&issuer) else {
        return base;
    };
    let mut verdict = SigVerdict {
        signer_user_id: key
            .primary_user_id()
            .map(|u| u.text.clone())
            .or(base.signer_user_id),
        signer_fingerprint: Some(key.fingerprint_hex()),
        trust: Some(key.trust),
        ..base
    };
    match verify_signature_crypto(sig, component, prefix_parts) {
        Ok(true) => {
            let status = key.status(now_unix);
            verdict.kind = if status.revoked {
                SigVerdictKind::RevokedKey
            } else if status.expired {
                SigVerdictKind::ExpiredKey
            } else {
                SigVerdictKind::Valid
            };
            verdict
        }
        Ok(false) => SigVerdict {
            kind: SigVerdictKind::Invalid,
            detail: "signature does not match the data".into(),
            ..verdict
        },
        Err(PgpError::Unsupported(detail)) => SigVerdict {
            kind: SigVerdictKind::Unsupported,
            detail,
            ..verdict
        },
        Err(e) => SigVerdict {
            kind: SigVerdictKind::Invalid,
            detail: e.to_string(),
            ..verdict
        },
    }
}

/// Verify a detached signature (armored or binary) over data.
pub fn verify_detached(
    data: &[u8],
    signature: &[u8],
    keyring: &Keyring,
    now_unix: u32,
) -> PgpResult<SigVerdict> {
    let packet_bytes = decode_maybe_armor(signature, ArmorKind::Signature)?;
    let packets = parse_packets(&packet_bytes)?;
    let sig_packet = packets
        .iter()
        .find(|p| p.tag == 2)
        .ok_or_else(|| PgpError::Malformed("no signature packet found".into()))?;
    let sig = Signature::parse(&sig_packet.body)?;
    let payload;
    let data_ref: &[u8] = if sig.sig_type == SIG_TEXT {
        payload = canonicalize_text(data);
        strip_one_trailing_crlf(&payload)
    } else {
        data
    };
    Ok(verdict_for(&sig, keyring, &[data_ref], now_unix))
}

/// Verify a clearsigned message; returns verdict + cleartext.
pub fn verify_clearsigned(
    text: &str,
    keyring: &Keyring,
    now_unix: u32,
) -> PgpResult<(SigVerdict, String)> {
    let blocks = parse_armor(text)?;
    let block = blocks
        .iter()
        .find(|b| b.kind == ArmorKind::SignedMessage)
        .ok_or_else(|| PgpError::Malformed("no clearsigned block found".into()))?;
    let clear_raw = block
        .headers
        .iter()
        .find(|(k, _)| k == "__cleartext")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    // Dash-unescape.
    let mut clear = String::new();
    for line in clear_raw.lines() {
        if let Some(rest) = line.strip_prefix("- ") {
            clear.push_str(rest);
        } else {
            clear.push_str(line);
        }
        clear.push('\n');
    }
    let packets = parse_packets(&block.data)?;
    let sig_packet = packets
        .iter()
        .find(|p| p.tag == 2)
        .ok_or_else(|| PgpError::Malformed("clearsign without signature packet".into()))?;
    let sig = Signature::parse(&sig_packet.body)?;
    let canonical = canonicalize_text(clear.as_bytes());
    let signed = strip_one_trailing_crlf(&canonical);
    let verdict = verdict_for(&sig, keyring, &[signed], now_unix);
    Ok((verdict, clear))
}

pub fn decode_maybe_armor(data: &[u8], kind: ArmorKind) -> PgpResult<Vec<u8>> {
    if data.windows(10).any(|w| w == b"-----BEGIN") {
        let text = String::from_utf8_lossy(data);
        let blocks = parse_armor(&text)?;
        let block = blocks
            .into_iter()
            .find(|b| b.kind == kind || kind == ArmorKind::Message)
            .ok_or_else(|| PgpError::Malformed(format!("no {} armor block found", kind.label())))?;
        Ok(block.data)
    } else {
        Ok(data.to_vec())
    }
}

// ------------------------------------------------------------ key generation

/// Generate an Ed25519 primary (certify+sign) with a Cv25519
/// encryption subkey. `expires_secs` 0 = never. The returned
/// key is unlocked; protect it before persisting.
pub fn generate_key(name: &str, email: &str, created: u32, expires_secs: u32) -> PgpResult<PgpKey> {
    if name.trim().is_empty() || !email.contains('@') {
        return malformed("key generation needs a name and an email address");
    }
    let seed: [u8; 32] = random_bytes(32).try_into().unwrap();
    let point = ed25519_public_key(&seed);
    let mut primary_body = vec![4];
    primary_body.extend_from_slice(&created.to_be_bytes());
    primary_body.push(22);
    primary_body.push(OID_ED25519.len() as u8);
    primary_body.extend_from_slice(OID_ED25519);
    let mut point_mpi = vec![0x40];
    point_mpi.extend_from_slice(&point);
    write_mpi(&mut primary_body, &point_mpi);
    let mut hash_input = vec![0x99];
    hash_input.extend_from_slice(&(primary_body.len() as u16).to_be_bytes());
    hash_input.extend_from_slice(&primary_body);
    let primary = KeyComponent {
        tag: 5,
        created,
        algo: 22,
        material: PublicMaterial::Ed25519(point),
        public_body: primary_body,
        fingerprint: sha1(&hash_input),
        secret: Some(SecretMaterial::Unlocked(vec![seed.to_vec()])),
    };
    let sub_secret: [u8; 32] = random_bytes(32).try_into().unwrap();
    let sub_point = x25519_base(&sub_secret);
    let mut sub_body = vec![4];
    sub_body.extend_from_slice(&created.to_be_bytes());
    sub_body.push(18);
    sub_body.push(OID_CV25519.len() as u8);
    sub_body.extend_from_slice(OID_CV25519);
    let mut sub_point_mpi = vec![0x40];
    sub_point_mpi.extend_from_slice(&sub_point);
    write_mpi(&mut sub_body, &sub_point_mpi);
    // KDF params (RFC 6637): len 3, version 1, SHA256, AES128.
    sub_body.extend_from_slice(&[3, 1, PgpHash::Sha256.id(), PgpCipher::Aes128.id()]);
    let mut sub_hash = vec![0x99];
    sub_hash.extend_from_slice(&(sub_body.len() as u16).to_be_bytes());
    sub_hash.extend_from_slice(&sub_body);
    let subkey_component = KeyComponent {
        tag: 7,
        created,
        algo: 18,
        material: PublicMaterial::Cv25519 {
            point: sub_point,
            kdf_hash: PgpHash::Sha256.id(),
            kdf_cipher: PgpCipher::Aes128.id(),
        },
        public_body: sub_body,
        fingerprint: sha1(&sub_hash),
        // Stored big-endian, matching GnuPG's secret MPI form.
        secret: Some(SecretMaterial::Unlocked(vec![sub_secret
            .iter()
            .rev()
            .copied()
            .collect()])),
    };
    let uid_text = format!("{} <{}>", name.trim(), email.trim().to_ascii_lowercase());
    let primary_prefix = key_hash_prefix(&primary);
    let mut uid_prefix = vec![0xb4];
    uid_prefix.extend_from_slice(&(uid_text.len() as u32).to_be_bytes());
    uid_prefix.extend_from_slice(uid_text.as_bytes());
    let mut cert_subs: Vec<(u8, Vec<u8>)> = vec![
        (27, vec![key_flags::CERTIFY | key_flags::SIGN]),
        (11, vec![9, 8, 7]),
        (34, vec![2, 3, 1]),
        (21, vec![10, 9, 8]),
        (22, vec![2, 1, 0]),
        (30, vec![0x01]), // features: MDC only (no AEAD claim
        // we do not need; we can still read it)
        (25, vec![1]),
    ];
    if expires_secs > 0 {
        cert_subs.push((9, expires_secs.to_be_bytes().to_vec()));
    }
    let cert = build_signature(
        &primary,
        SIG_CERT_POSITIVE,
        PgpHash::Sha512,
        &[&primary_prefix, &uid_prefix],
        &cert_subs,
        created,
    )?;
    let sub_prefix = key_hash_prefix(&subkey_component);
    let mut binding_subs: Vec<(u8, Vec<u8>)> = vec![(
        27,
        vec![key_flags::ENCRYPT_COMMS | key_flags::ENCRYPT_STORAGE],
    )];
    if expires_secs > 0 {
        binding_subs.push((9, expires_secs.to_be_bytes().to_vec()));
    }
    let binding = build_signature(
        &primary,
        SIG_SUBKEY_BINDING,
        PgpHash::Sha512,
        &[&primary_prefix, &sub_prefix],
        &binding_subs,
        created,
    )?;
    let mut uid = UserId::parse(uid_text);
    uid.certifications.push(cert);
    Ok(PgpKey {
        primary,
        user_ids: vec![uid],
        subkeys: vec![Subkey {
            component: subkey_component,
            binding_signatures: vec![binding],
        }],
        direct_signatures: Vec::new(),
        trust: KeyTrust::Own,
    })
}

/// Build a key-revocation signature for an own key and attach
/// it. The caller redistributes the updated public key.
pub fn revoke_key(key: &mut PgpKey, reason: &str, created: u32) -> PgpResult<()> {
    let primary_prefix = key_hash_prefix(&key.primary);
    let mut reason_value = vec![0u8]; // no reason specified
    reason_value.extend_from_slice(reason.as_bytes());
    let sig = build_signature(
        &key.primary.clone(),
        SIG_KEY_REVOCATION,
        PgpHash::Sha512,
        &[&primary_prefix],
        &[(29, reason_value)],
        created,
    )?;
    key.direct_signatures.push(sig);
    key.trust = KeyTrust::Revoked;
    Ok(())
}

// ------------------------------------------------------------ encryption

#[derive(Clone, Debug)]
pub struct EncryptOptions {
    pub filename: String,
    pub created: u32,
    pub armor: bool,
    /// AEAD tag-20 OCB instead of SEIPD v1. Default false:
    /// SEIPD v1 is readable by every peer; AEAD is what
    /// GnuPG 2.4 emits and we read it, but sending it to an
    /// older peer would make the mail unreadable.
    pub aead: bool,
    pub cipher: PgpCipher,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        EncryptOptions {
            filename: String::new(),
            created: 0,
            armor: true,
            aead: false,
            cipher: PgpCipher::Aes256,
        }
    }
}

fn session_key_material(cipher: PgpCipher, session_key: &[u8]) -> Vec<u8> {
    // algo octet || key || 2-octet checksum of the key
    let mut out = vec![cipher.id()];
    out.extend_from_slice(session_key);
    let sum: u32 = session_key.iter().map(|&b| b as u32).sum();
    out.extend_from_slice(&((sum & 0xffff) as u16).to_be_bytes());
    out
}

fn parse_session_key_material(material: &[u8]) -> PgpResult<(PgpCipher, Vec<u8>)> {
    if material.len() < 3 {
        return malformed("session key material too short");
    }
    let cipher = PgpCipher::from_id(material[0]).ok_or_else(|| {
        PgpError::Unsupported(format!("session cipher {}", cipher_name(material[0])))
    })?;
    let key_len = cipher.key_len();
    if material.len() < 1 + key_len + 2 {
        return malformed("session key material truncated");
    }
    let key = material[1..1 + key_len].to_vec();
    let sum: u32 = key.iter().map(|&b| b as u32).sum();
    let check = u16::from_be_bytes([material[1 + key_len], material[2 + key_len]]);
    if (sum & 0xffff) as u16 != check {
        return Err(PgpError::IntegrityFailed(
            "session key checksum mismatch".into(),
        ));
    }
    Ok((cipher, key))
}

/// ECDH KEK derivation (RFC 6637 §8): hash(00 00 00 01 ||
/// shared || param), param binds curve, KDF hash/cipher,
/// "Anonymous Sender" and the recipient fingerprint.
fn ecdh_kek(
    shared: &[u8; 32],
    kdf_hash: u8,
    kdf_cipher: u8,
    recipient_fingerprint: &[u8; 20],
) -> PgpResult<Vec<u8>> {
    let hash = PgpHash::from_id(kdf_hash)
        .ok_or_else(|| PgpError::Unsupported(format!("ECDH KDF hash {}", hash_name(kdf_hash))))?;
    let kek_cipher = PgpCipher::from_id(kdf_cipher).ok_or_else(|| {
        PgpError::Unsupported(format!("ECDH KEK cipher {}", cipher_name(kdf_cipher)))
    })?;
    // Param = OID_len || OID || public-key alg ID (18) ||
    // 03 || 01 || KDF hash || KEK cipher || sender || fpr.
    let mut param = vec![OID_CV25519.len() as u8];
    param.extend_from_slice(OID_CV25519);
    param.extend_from_slice(&[18, 3, 1, kdf_hash, kdf_cipher]);
    param.extend_from_slice(b"Anonymous Sender    ");
    param.extend_from_slice(recipient_fingerprint);
    let digest = hash.digest(&[&[0, 0, 0, 1], shared, &param]);
    Ok(digest[..kek_cipher.key_len()].to_vec())
}

fn pkesk_packet(
    recipient_key: &PgpKey,
    component: &KeyComponent,
    cipher: PgpCipher,
    session_key: &[u8],
) -> PgpResult<Vec<u8>> {
    let material = session_key_material(cipher, session_key);
    let mut body = vec![3];
    body.extend_from_slice(&component.key_id());
    body.push(component.algo);
    match &component.material {
        PublicMaterial::Cv25519 {
            point,
            kdf_hash,
            kdf_cipher,
        } => {
            let ephemeral_secret: [u8; 32] = random_bytes(32).try_into().unwrap();
            let ephemeral_point = x25519_base(&ephemeral_secret);
            let shared = x25519(&ephemeral_secret, point);
            if shared == [0u8; 32] {
                return Err(PgpError::Malformed(
                    "recipient Cv25519 point is small-order".into(),
                ));
            }
            let kek = ecdh_kek(&shared, *kdf_hash, *kdf_cipher, &component.fingerprint)?;
            // Pad to a multiple of 8 for RFC 3394 wrap. The
            // padding is random; unwrap ignores everything
            // after the session-key checksum (RFC 6637 §8).
            let mut padded = material.clone();
            while padded.len() % 8 != 0 {
                padded.push(random_bytes(1)[0]);
            }
            if padded.len() < 16 {
                while padded.len() < 16 {
                    padded.push(random_bytes(1)[0]);
                }
            }
            let wrapped = aes_key_wrap(&kek, &padded);
            let mut point_mpi = vec![0x40];
            point_mpi.extend_from_slice(&ephemeral_point);
            write_mpi(&mut body, &point_mpi);
            body.push(wrapped.len() as u8);
            body.extend_from_slice(&wrapped);
        }
        PublicMaterial::Rsa { modulus, exponent } => {
            let k = modulus.len();
            if material.len() + 11 > k {
                return malformed("RSA recipient key too small for session key");
            }
            let mut em = vec![0x00, 0x02];
            let ps_len = k - material.len() - 3;
            let mut ps = Vec::with_capacity(ps_len);
            while ps.len() < ps_len {
                for b in random_bytes(ps_len) {
                    if b != 0 && ps.len() < ps_len {
                        ps.push(b);
                    }
                }
            }
            em.extend_from_slice(&ps);
            em.push(0x00);
            em.extend_from_slice(&material);
            let m = BigUint::from_be_bytes(&em);
            let n = BigUint::from_be_bytes(modulus);
            let e = BigUint::from_be_bytes(exponent);
            if m >= n {
                return malformed("RSA session-key block out of range");
            }
            let c = m.modpow(&e, &n).to_be_bytes_len(k);
            write_mpi(&mut body, &c);
        }
        other => {
            return unsupported(format!(
                "encrypting to {} key {}",
                other.describe(),
                recipient_key.key_id_hex()
            ))
        }
    }
    Ok(write_packet(1, &body))
}

fn seipd_v1_encrypt(cipher: PgpCipher, session_key: &[u8], plaintext_packets: &[u8]) -> Vec<u8> {
    // Prefix: 16 random octets + repeat of last two; then
    // packets + MDC packet, all under continuous CFB.
    let prefix = random_bytes(16);
    let mut plain = Vec::with_capacity(18 + plaintext_packets.len() + 22);
    plain.extend_from_slice(&prefix);
    plain.extend_from_slice(&prefix[14..16]);
    plain.extend_from_slice(plaintext_packets);
    let mut mdc_input = plain.clone();
    mdc_input.extend_from_slice(&[0xd3, 0x14]);
    let mdc = sha1(&mdc_input);
    plain.extend_from_slice(&[0xd3, 0x14]);
    plain.extend_from_slice(&mdc);
    // SEIPD v1 is plain CFB (zero IV) over prefix+data+MDC;
    // the CFB resync variant belongs to the old tag-9 packet.
    let ciphertext = aes_cfb_encrypt(session_key, &[0u8; 16], &plain);
    let mut body = vec![1];
    body.extend_from_slice(&ciphertext);
    let _ = cipher;
    write_packet(18, &body)
}

fn aead_tag20_encrypt(
    cipher: PgpCipher,
    session_key: &[u8],
    plaintext_packets: &[u8],
) -> PgpResult<Vec<u8>> {
    let mode = AeadMode::Ocb;
    let chunk_octet = 16u8; // 4 MiB chunks; mail is one chunk
    let chunk_size = 1usize << (chunk_octet + 6);
    let iv = random_bytes(mode.nonce_len());
    let mut body = vec![1, cipher.id(), mode.id(), chunk_octet];
    body.extend_from_slice(&iv);
    let header5 = [0xd4, 1, cipher.id(), mode.id(), chunk_octet];
    let mut index: u64 = 0;
    let mut chunks: Vec<&[u8]> = plaintext_packets.chunks(chunk_size).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    for chunk in &chunks {
        let mut nonce = iv.clone();
        let idx = index.to_be_bytes();
        for i in 0..8 {
            nonce[mode.nonce_len() - 8 + i] ^= idx[i];
        }
        let mut aad = header5.to_vec();
        aad.extend_from_slice(&idx);
        body.extend_from_slice(&aead_encrypt(mode, session_key, &nonce, chunk, &aad)?);
        index += 1;
    }
    // Final tag over the empty string.
    let mut nonce = iv.clone();
    let idx = index.to_be_bytes();
    for i in 0..8 {
        nonce[mode.nonce_len() - 8 + i] ^= idx[i];
    }
    let mut aad = header5.to_vec();
    aad.extend_from_slice(&idx);
    aad.extend_from_slice(&(plaintext_packets.len() as u64).to_be_bytes());
    body.extend_from_slice(&aead_encrypt(mode, session_key, &nonce, &[], &aad)?);
    Ok(write_packet(20, &body))
}

/// Encrypt `data` to every recipient key. Optionally sign
/// first (sign-then-encrypt, the interoperable order).
pub fn encrypt_to(
    recipients: &[&PgpKey],
    data: &[u8],
    sign_with: Option<&PgpKey>,
    options: &EncryptOptions,
) -> PgpResult<String> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return malformed("encryption needs 1..=64 recipients");
    }
    let inner_packets = match sign_with {
        Some(key) => signed_packets(key, data, &options.filename, options.created)?,
        None => literal_packet(data, &options.filename, options.created, false),
    };
    let session_key = random_bytes(options.cipher.key_len());
    let mut out = Vec::new();
    for recipient in recipients {
        let status = recipient.status(options.created);
        if status.revoked || status.expired {
            return Err(PgpError::NoKey(format!(
                "recipient key {} is {}",
                recipient.key_id_hex(),
                if status.revoked { "revoked" } else { "expired" }
            )));
        }
        let Some(component_id) = status.encryption_subkey else {
            return Err(PgpError::NoKey(format!(
                "recipient key {} has no encryption component",
                recipient.key_id_hex()
            )));
        };
        let component = recipient.component_by_key_id(&component_id).unwrap();
        out.extend_from_slice(&pkesk_packet(
            recipient,
            component,
            options.cipher,
            &session_key,
        )?);
    }
    if options.aead {
        out.extend_from_slice(&aead_tag20_encrypt(
            options.cipher,
            &session_key,
            &inner_packets,
        )?);
    } else {
        out.extend_from_slice(&seipd_v1_encrypt(
            options.cipher,
            &session_key,
            &inner_packets,
        ));
    }
    if options.armor {
        Ok(armor_encode(ArmorKind::Message, &out))
    } else {
        // Binary form returned as latin-1-ish string is a foot
        // gun; callers wanting bytes use encrypt_to_bytes.
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

pub fn encrypt_to_bytes(
    recipients: &[&PgpKey],
    data: &[u8],
    sign_with: Option<&PgpKey>,
    options: &EncryptOptions,
) -> PgpResult<Vec<u8>> {
    let mut opts = options.clone();
    opts.armor = true;
    let armored = encrypt_to(recipients, data, sign_with, &opts)?;
    decode_maybe_armor(armored.as_bytes(), ArmorKind::Message)
}

/// Passphrase encryption (SKESK v4 + SEIPD v1). The S2K key
/// is the session key directly, as GnuPG emits.
pub fn encrypt_symmetric(
    passphrase: &[u8],
    data: &[u8],
    options: &EncryptOptions,
) -> PgpResult<String> {
    if passphrase.is_empty() {
        return malformed("empty passphrase");
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&random_bytes(8));
    let s2k = S2k {
        kind: 3,
        hash: PgpHash::Sha256.id(),
        salt,
        count_octet: 255,
    };
    let session_key = s2k.derive(passphrase, options.cipher.key_len())?;
    let mut skesk_body = vec![4, options.cipher.id()];
    s2k.write(&mut skesk_body);
    let mut out = write_packet(3, &skesk_body);
    let inner = literal_packet(data, &options.filename, options.created, false);
    out.extend_from_slice(&seipd_v1_encrypt(options.cipher, &session_key, &inner));
    if options.armor {
        Ok(armor_encode(ArmorKind::Message, &out))
    } else {
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

// ------------------------------------------------------------ decryption

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedMessage {
    pub data: Vec<u8>,
    pub filename: String,
    pub literal_created: u32,
    pub text_mode: bool,
    pub signatures: Vec<SigVerdict>,
    /// Key IDs the message was encrypted to (from PKESK
    /// packets), whether or not we hold them.
    pub recipient_key_ids: Vec<String>,
    pub integrity: String,
}

struct SessionKey {
    cipher: PgpCipher,
    key: Vec<u8>,
}

fn try_pkesk(body: &[u8], keyring: &Keyring) -> PgpResult<Option<SessionKey>> {
    let mut cur = Cursor::new(body);
    let version = cur.u8()?;
    if version != 3 {
        return unsupported(format!("PKESK version {version}"));
    }
    let key_id: [u8; 8] = cur.take(8)?.try_into().unwrap();
    let algo = cur.u8()?;
    let Some((key, component)) = keyring.by_key_id(&key_id) else {
        return Ok(None);
    };
    let _ = key;
    if component.secret.is_none() {
        return Ok(None);
    }
    // Locked secret: caller unlocks first; surface as NoKey
    // via secret_mpis error rather than "not for us".
    let secret = component.secret_mpis()?;
    match (&component.material, algo) {
        (
            PublicMaterial::Cv25519 {
                kdf_hash,
                kdf_cipher,
                ..
            },
            18,
        ) => {
            let ephemeral = ec_point(&cur.mpi()?)?;
            let ephemeral: [u8; 32] = ephemeral
                .try_into()
                .map_err(|_| PgpError::Malformed("ephemeral Cv25519 point size".into()))?;
            // Wrapped session key: one-octet length + bytes
            // (RFC 6637), not an MPI. Tolerate the MPI form
            // early Crabby builds wrote.
            let rest = cur.rest().to_vec();
            let wrapped = if !rest.is_empty() && rest[0] as usize == rest.len() - 1 {
                rest[1..].to_vec()
            } else if rest.len() >= 2 {
                let bits = u16::from_be_bytes([rest[0], rest[1]]) as usize;
                if bits <= 512 && 2 + bits.div_ceil(8) == rest.len() {
                    rest[2..].to_vec()
                } else {
                    rest
                }
            } else {
                rest
            };
            // Secret MPI holds the scalar big-endian (as
            // GnuPG writes it); X25519 takes it little-endian.
            let mut scalar: [u8; 32] = pad_left(&secret[0], 32)
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| PgpError::Malformed("Cv25519 secret size".into()))?;
            scalar.reverse();
            let shared = x25519(&scalar, &ephemeral);
            if shared == [0u8; 32] {
                return Err(PgpError::IntegrityFailed(
                    "ephemeral Cv25519 point is small-order".into(),
                ));
            }
            let kek = ecdh_kek(&shared, *kdf_hash, *kdf_cipher, &component.fingerprint)?;
            // Wrapped MPI may have lost a leading zero octet.
            let wrapped_padded = if wrapped.len() % 8 != 0 {
                pad_left(&wrapped, wrapped.len().div_ceil(8) * 8).unwrap_or(wrapped)
            } else {
                wrapped
            };
            let material = aes_key_unwrap(&kek, &wrapped_padded).ok_or_else(|| {
                PgpError::IntegrityFailed("ECDH session-key unwrap failed".into())
            })?;
            let (cipher, key) = parse_session_key_material(&material)?;
            Ok(Some(SessionKey { cipher, key }))
        }
        (PublicMaterial::Rsa { modulus, .. }, 1..=3) => {
            let c = cur.mpi()?;
            if secret.len() < 4 {
                return malformed("RSA secret key lacks CRT parameters");
            }
            let d = BigUint::from_be_bytes(&secret[0]);
            let n = BigUint::from_be_bytes(modulus);
            let c_val = BigUint::from_be_bytes(&c);
            if c_val >= n {
                return Err(PgpError::IntegrityFailed(
                    "RSA session-key block out of range".into(),
                ));
            }
            let em = c_val.modpow(&d, &n).to_be_bytes_len(modulus.len());
            // PKCS#1 v1.5: 00 02 PS(nonzero) 00 material
            if em.len() < 11 || em[0] != 0x00 || em[1] != 0x02 {
                return Err(PgpError::IntegrityFailed(
                    "RSA session-key padding invalid".into(),
                ));
            }
            let Some(sep) = em[2..].iter().position(|&b| b == 0).map(|i| i + 2) else {
                return Err(PgpError::IntegrityFailed(
                    "RSA session-key padding has no separator".into(),
                ));
            };
            if sep < 10 {
                return Err(PgpError::IntegrityFailed(
                    "RSA session-key padding too short".into(),
                ));
            }
            let (cipher, key) = parse_session_key_material(&em[sep + 1..])?;
            Ok(Some(SessionKey { cipher, key }))
        }
        _ => unsupported(format!(
            "PKESK algorithm {} for key {}",
            pubkey_algo_name(algo),
            component.key_id_hex()
        )),
    }
}

fn try_skesk(body: &[u8], passphrase: Option<&[u8]>) -> PgpResult<Option<SessionKey>> {
    let mut cur = Cursor::new(body);
    let version = cur.u8()?;
    if version != 4 {
        return unsupported(format!("SKESK version {version}"));
    }
    let cipher_id = cur.u8()?;
    let cipher = PgpCipher::from_id(cipher_id)
        .ok_or_else(|| PgpError::Unsupported(format!("SKESK cipher {}", cipher_name(cipher_id))))?;
    let s2k = S2k::parse(&mut cur)?;
    let Some(passphrase) = passphrase else {
        return Ok(None);
    };
    let derived = s2k.derive(passphrase, cipher.key_len())?;
    if cur.remaining() == 0 {
        // S2K output is the session key directly.
        return Ok(Some(SessionKey {
            cipher,
            key: derived,
        }));
    }
    // Encrypted session-key material, CFB with zero IV.
    let encrypted = cur.rest();
    let plain = aes_cfb_decrypt(&derived, &[0u8; 16], encrypted);
    let (cipher, key) = parse_session_key_material(&plain)?;
    Ok(Some(SessionKey { cipher, key }))
}

fn seipd_v1_decrypt(session: &SessionKey, body: &[u8]) -> PgpResult<Vec<u8>> {
    if body.is_empty() || body[0] != 1 {
        return unsupported(format!(
            "SEIPD version {}",
            body.first().copied().unwrap_or(0)
        ));
    }
    let ciphertext = &body[1..];
    if ciphertext.len() < 18 + 22 {
        return malformed("SEIPD packet too short");
    }
    if Aes::new(&session.key).is_none() {
        return malformed("session key length does not match cipher");
    }
    let plain = aes_cfb_decrypt(&session.key, &[0u8; 16], ciphertext);
    if plain[14] != plain[16] || plain[15] != plain[17] {
        return Err(PgpError::IntegrityFailed(
            "SEIPD prefix check failed (wrong key or corrupted data)".into(),
        ));
    }
    // Trailing MDC packet: D3 14 || SHA1(prefix || data || D3 14)
    if plain.len() < 18 + 22 {
        return malformed("SEIPD plaintext too short for MDC");
    }
    let (data, mdc_packet) = plain.split_at(plain.len() - 22);
    if mdc_packet[0] != 0xd3 || mdc_packet[1] != 0x14 {
        return Err(PgpError::IntegrityFailed(
            "SEIPD MDC packet header missing".into(),
        ));
    }
    let mut mdc_input = data.to_vec();
    mdc_input.extend_from_slice(&[0xd3, 0x14]);
    if sha1(&mdc_input).as_slice() != &mdc_packet[2..] {
        return Err(PgpError::IntegrityFailed("SEIPD MDC hash mismatch".into()));
    }
    Ok(data[18..].to_vec())
}

fn aead_chunks_decrypt(
    mode: AeadMode,
    key: &[u8],
    header5: [u8; 5],
    iv: &[u8],
    chunk_octet: u8,
    ciphertext: &[u8],
    nonce_xor_index: bool,
) -> PgpResult<Vec<u8>> {
    if chunk_octet > 21 {
        return unsupported(format!("AEAD chunk size octet {chunk_octet}"));
    }
    let chunk_size = 1usize << (chunk_octet as usize + 6);
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut index: u64 = 0;
    loop {
        let remaining = ciphertext.len() - pos;
        if remaining < 16 {
            return Err(PgpError::IntegrityFailed(
                "AEAD packet truncated before final tag".into(),
            ));
        }
        // A chunk is chunk_size+16 unless it is the last data
        // chunk, after which exactly the 16-byte final tag
        // remains.
        let is_final_tag = remaining == 16;
        let take = if is_final_tag {
            16
        } else {
            (chunk_size + 16).min(remaining - 16)
        };
        let chunk = &ciphertext[pos..pos + take];
        let nonce = if nonce_xor_index {
            let mut nonce = iv.to_vec();
            let idx = index.to_be_bytes();
            for i in 0..8 {
                nonce[mode.nonce_len() - 8 + i] ^= idx[i];
            }
            nonce
        } else {
            // SEIPD v2: HKDF nonce prefix || u64 index.
            let mut nonce = iv.to_vec();
            nonce.extend_from_slice(&index.to_be_bytes());
            nonce
        };
        let aad = if is_final_tag {
            let mut aad = header5.to_vec();
            if nonce_xor_index {
                aad.extend_from_slice(&index.to_be_bytes());
            }
            aad.extend_from_slice(&(out.len() as u64).to_be_bytes());
            aad
        } else if nonce_xor_index {
            let mut aad = header5.to_vec();
            aad.extend_from_slice(&index.to_be_bytes());
            aad
        } else {
            header5.to_vec()
        };
        let plain = aead_decrypt(mode, key, &nonce, chunk, &aad).ok_or_else(|| {
            PgpError::IntegrityFailed(format!(
                "AEAD {} chunk {index} authentication failed",
                mode.name()
            ))
        })?;
        pos += take;
        index += 1;
        if is_final_tag {
            if !plain.is_empty() {
                return Err(PgpError::IntegrityFailed(
                    "AEAD final tag chunk is not empty".into(),
                ));
            }
            break;
        }
        out.extend_from_slice(&plain);
        if out.len() > MAX_PGP_BYTES {
            return Err(PgpError::TooLarge("decrypted AEAD plaintext".into()));
        }
        if index > 1_000_000 {
            return Err(PgpError::TooLarge("too many AEAD chunks".into()));
        }
    }
    Ok(out)
}

fn aead_tag20_decrypt(session: &SessionKey, body: &[u8]) -> PgpResult<Vec<u8>> {
    if body.len() < 4 {
        return malformed("AEAD packet too short");
    }
    let (version, cipher_id, aead_id, chunk_octet) = (body[0], body[1], body[2], body[3]);
    if version != 1 {
        return unsupported(format!("AEAD packet version {version}"));
    }
    let cipher = PgpCipher::from_id(cipher_id)
        .ok_or_else(|| PgpError::Unsupported(format!("AEAD cipher {}", cipher_name(cipher_id))))?;
    if cipher != session.cipher {
        return malformed("AEAD cipher does not match session key cipher");
    }
    let mode = AeadMode::from_id(aead_id)
        .ok_or_else(|| PgpError::Unsupported(format!("AEAD mode {aead_id}")))?;
    if body.len() < 4 + mode.nonce_len() + 16 {
        return malformed("AEAD packet too short for IV and tag");
    }
    let iv = &body[4..4 + mode.nonce_len()];
    let ciphertext = &body[4 + mode.nonce_len()..];
    aead_chunks_decrypt(
        mode,
        &session.key,
        [0xd4, version, cipher_id, aead_id, chunk_octet],
        iv,
        chunk_octet,
        ciphertext,
        true,
    )
}

fn seipd_v2_decrypt(session: &SessionKey, body: &[u8]) -> PgpResult<Vec<u8>> {
    // RFC 9580 §5.13.2: version 2, cipher, AEAD mode, chunk
    // octet, 32-octet salt; HKDF-SHA256(session key, salt,
    // info=header5) -> message key || nonce prefix.
    if body.len() < 4 + 32 + 16 {
        return malformed("SEIPD v2 packet too short");
    }
    let (cipher_id, aead_id, chunk_octet) = (body[1], body[2], body[3]);
    let cipher = PgpCipher::from_id(cipher_id).ok_or_else(|| {
        PgpError::Unsupported(format!("SEIPD v2 cipher {}", cipher_name(cipher_id)))
    })?;
    let mode = AeadMode::from_id(aead_id)
        .ok_or_else(|| PgpError::Unsupported(format!("AEAD mode {aead_id}")))?;
    let salt = &body[4..36];
    let header5 = [0xd2, 2, cipher_id, aead_id, chunk_octet];
    let want = cipher.key_len() + (mode.nonce_len() - 8);
    let okm = hkdf_sha256(&session.key, salt, &header5, want);
    let (message_key, nonce_prefix) = okm.split_at(cipher.key_len());
    aead_chunks_decrypt(
        mode,
        message_key,
        header5,
        nonce_prefix,
        chunk_octet,
        &body[36..],
        false,
    )
}

fn decompress(algo: u8, data: &[u8]) -> PgpResult<Vec<u8>> {
    match algo {
        0 => Ok(data.to_vec()),
        1 => {
            // ZIP = raw DEFLATE; render's inflate wants the
            // zlib wrapper, whose Adler-32 it does not verify.
            let mut wrapped = vec![0x78, 0x9c];
            wrapped.extend_from_slice(data);
            render::image::inflate_zlib_limited(&wrapped, MAX_PGP_BYTES)
                .map_err(|e| PgpError::Malformed(format!("ZIP decompression failed: {e:?}")))
        }
        2 => render::image::inflate_zlib_limited(data, MAX_PGP_BYTES)
            .map_err(|e| PgpError::Malformed(format!("ZLIB decompression failed: {e:?}"))),
        3 => unsupported("BZIP2-compressed OpenPGP packet"),
        other => unsupported(format!("compression algorithm {other}")),
    }
}

/// Walk decrypted/inline packets: compression, one-pass +
/// literal + signature, plain literal. Returns the literal
/// payload and signature verdicts.
fn process_inner_packets(
    packets: &[Packet],
    keyring: &Keyring,
    now_unix: u32,
    depth: usize,
) -> PgpResult<(Vec<u8>, String, u32, bool, Vec<SigVerdict>)> {
    if depth > 4 {
        return malformed("OpenPGP packet nesting too deep");
    }
    let mut literal: Option<(Vec<u8>, String, u32, bool)> = None;
    let mut verdicts = Vec::new();
    for packet in packets {
        match packet.tag {
            8 => {
                if packet.body.is_empty() {
                    return malformed("empty compressed packet");
                }
                let inner = decompress(packet.body[0], &packet.body[1..])?;
                let inner_packets = parse_packets(&inner)?;
                let (data, name, created, text, mut inner_verdicts) =
                    process_inner_packets(&inner_packets, keyring, now_unix, depth + 1)?;
                literal = Some((data, name, created, text));
                verdicts.append(&mut inner_verdicts);
            }
            11 => {
                if packet.body.len() < 2 {
                    return malformed("literal packet too short");
                }
                let mode = packet.body[0];
                let name_len = packet.body[1] as usize;
                if packet.body.len() < 2 + name_len + 4 {
                    return malformed("literal packet header truncated");
                }
                let filename = String::from_utf8_lossy(&packet.body[2..2 + name_len]).into_owned();
                let created =
                    u32::from_be_bytes(packet.body[2 + name_len..6 + name_len].try_into().unwrap());
                let data = packet.body[6 + name_len..].to_vec();
                literal = Some((data, filename, created, mode == b't' || mode == b'u'));
            }
            2 => {
                let sig = Signature::parse(&packet.body)?;
                if let Some((data, _, _, text_mode)) = &literal {
                    let payload;
                    let data_ref: &[u8] = if sig.sig_type == SIG_TEXT || *text_mode {
                        payload = canonicalize_text(data);
                        strip_one_trailing_crlf(&payload)
                    } else {
                        data
                    };
                    verdicts.push(verdict_for(&sig, keyring, &[data_ref], now_unix));
                } else {
                    verdicts.push(SigVerdict {
                        kind: SigVerdictKind::Unsupported,
                        signer_key_id: sig.issuer_key_id().map(|id| hex(&id)),
                        signer_user_id: None,
                        signer_fingerprint: None,
                        trust: None,
                        created: sig.created(),
                        detail: "signature packet without preceding literal data".into(),
                    });
                }
            }
            4 => {} // one-pass signature header; verdict comes from the sig packet
            _ => {}
        }
    }
    let (data, filename, created, text_mode) =
        literal.ok_or_else(|| PgpError::Malformed("no literal data packet found".into()))?;
    Ok((data, filename, created, text_mode, verdicts))
}

/// Decrypt an OpenPGP message (armored or binary). The
/// keyring's secret keys must already be unlocked (or a
/// passphrase supplied for SKESK / locked-key unlock attempt
/// is the caller's job, so the GUI can prompt precisely).
pub fn decrypt_message(
    data: &[u8],
    keyring: &Keyring,
    passphrase: Option<&[u8]>,
    now_unix: u32,
) -> PgpResult<DecryptedMessage> {
    let packet_bytes = decode_maybe_armor(data, ArmorKind::Message)?;
    let packets = parse_packets(&packet_bytes)?;
    let mut recipient_key_ids = Vec::new();
    let mut session: Option<SessionKey> = None;
    let mut locked_key_id: Option<String> = None;
    for packet in &packets {
        match packet.tag {
            1 => {
                if packet.body.len() >= 10 {
                    recipient_key_ids.push(hex(&packet.body[1..9]));
                }
                if session.is_none() {
                    match try_pkesk(&packet.body, keyring) {
                        Ok(found) => session = found,
                        Err(PgpError::NoKey(detail)) => {
                            locked_key_id = Some(detail);
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            3 => {
                if session.is_none() {
                    session = try_skesk(&packet.body, passphrase)?;
                }
            }
            _ => {}
        }
    }
    // Inline-signed (unencrypted) message: no session packets.
    let has_encrypted = packets.iter().any(|p| matches!(p.tag, 18 | 20 | 9));
    if !has_encrypted {
        let (data, filename, created, text_mode, signatures) =
            process_inner_packets(&packets, keyring, now_unix, 0)?;
        return Ok(DecryptedMessage {
            data,
            filename,
            literal_created: created,
            text_mode,
            signatures,
            recipient_key_ids,
            integrity: "not encrypted (signed only)".into(),
        });
    }
    let Some(session) = session else {
        if let Some(detail) = locked_key_id {
            return Err(PgpError::NoKey(detail));
        }
        return Err(PgpError::NoKey(format!(
            "message is encrypted to {} and no matching secret key / passphrase was supplied",
            if recipient_key_ids.is_empty() {
                "a passphrase".to_string()
            } else {
                recipient_key_ids.join(", ")
            }
        )));
    };
    let mut integrity = String::new();
    let mut inner: Option<Vec<u8>> = None;
    for packet in &packets {
        match packet.tag {
            18 => {
                if !packet.body.is_empty() && packet.body[0] == 2 {
                    inner = Some(seipd_v2_decrypt(&session, &packet.body)?);
                    integrity = "SEIPD v2 AEAD verified".into();
                } else {
                    inner = Some(seipd_v1_decrypt(&session, &packet.body)?);
                    integrity = "SEIPD v1 MDC verified".into();
                }
            }
            20 => {
                inner = Some(aead_tag20_decrypt(&session, &packet.body)?);
                integrity = "AEAD packet verified".into();
            }
            9 => {
                return unsupported(
                    "legacy symmetrically-encrypted packet without integrity protection (tag 9)",
                )
            }
            _ => {}
        }
    }
    let inner = inner.ok_or_else(|| PgpError::Malformed("no encrypted data packet".into()))?;
    let inner_packets = parse_packets(&inner)?;
    let (data, filename, created, text_mode, signatures) =
        process_inner_packets(&inner_packets, keyring, now_unix, 0)?;
    Ok(DecryptedMessage {
        data,
        filename,
        literal_created: created,
        text_mode,
        signatures,
        recipient_key_ids,
        integrity,
    })
}

// ------------------------------------------------------------ PGP/MIME

/// PGP/MIME (RFC 3156) signed body: `multipart/signed` with
/// the canonicalized first part and a detached signature part.
/// Returns (content-type header value, body with CRLF).
pub fn build_signed_mime(
    key: &PgpKey,
    inner_part: &str,
    created: u32,
) -> PgpResult<(String, String)> {
    let boundary = format!("crabby-pgp-{}", hex(&random_bytes(12)).to_ascii_lowercase());
    // The signed part is canonicalized: CRLF endings, no
    // trailing whitespace, and it ends with CRLF before the
    // boundary (the CRLF belongs to the boundary delimiter,
    // not the signed data).
    let canonical = canonicalize_text(inner_part.as_bytes());
    let signed_data = strip_one_trailing_crlf(&canonical);
    let signer = signing_component(key, created)?;
    let sig = build_signature(
        signer,
        SIG_BINARY,
        PgpHash::Sha512,
        &[signed_data],
        &[],
        created,
    )?;
    let signature_armor = armor_encode(ArmorKind::Signature, &write_packet(2, &sig.raw_body));
    let body = format!(
        "--{boundary}\r\n{}\r\n--{boundary}\r\n\
         Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\
         Content-Description: OpenPGP digital signature\r\n\r\n{}\
         --{boundary}--\r\n",
        String::from_utf8_lossy(signed_data),
        signature_armor.replace('\n', "\r\n")
    );
    Ok((
        format!(
            "multipart/signed; micalg=pgp-sha512; \
             protocol=\"application/pgp-signature\"; boundary=\"{boundary}\""
        ),
        body,
    ))
}

/// PGP/MIME encrypted body: `multipart/encrypted` with the
/// version part and the armored message part.
pub fn build_encrypted_mime(
    recipients: &[&PgpKey],
    inner_part: &str,
    sign_with: Option<&PgpKey>,
    options: &EncryptOptions,
) -> PgpResult<(String, String)> {
    let boundary = format!("crabby-pgp-{}", hex(&random_bytes(12)).to_ascii_lowercase());
    let armored = encrypt_to(recipients, inner_part.as_bytes(), sign_with, options)?;
    let body = format!(
        "--{boundary}\r\n\
         Content-Type: application/pgp-encrypted\r\n\r\n\
         Version: 1\r\n\
         --{boundary}\r\n\
         Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
         Content-Description: OpenPGP encrypted message\r\n\r\n{}\
         --{boundary}--\r\n",
        armored.replace('\n', "\r\n")
    );
    Ok((
        format!(
            "multipart/encrypted; protocol=\"application/pgp-encrypted\"; \
             boundary=\"{boundary}\""
        ),
        body,
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MimeSecurity {
    Signed {
        signed_part: String,
        signature_armor: String,
        micalg: Option<String>,
    },
    Encrypted {
        message_armor: String,
    },
    None,
}

/// Split a raw RFC 5322 message's PGP/MIME structure. This is
/// deliberately narrow: it finds the multipart boundary from
/// the top-level Content-Type and extracts the two parts;
/// full MIME parsing stays in the mail model.
pub fn parse_pgp_mime(raw: &str) -> MimeSecurity {
    let (headers, body) = split_headers_body(raw);
    let content_type = header_value(&headers, "content-type").unwrap_or_default();
    let lower = content_type.to_ascii_lowercase();
    let Some(boundary) = mime_param(&content_type, "boundary") else {
        return MimeSecurity::None;
    };
    let parts = split_multipart(body, &boundary);
    if lower.contains("multipart/signed")
        && lower.contains("application/pgp-signature")
        && parts.len() >= 2
    {
        return MimeSecurity::Signed {
            signed_part: parts[0].clone(),
            signature_armor: extract_armor_text(&parts[1]),
            micalg: mime_param(&content_type, "micalg"),
        };
    }
    if lower.contains("multipart/encrypted")
        && lower.contains("application/pgp-encrypted")
        && parts.len() >= 2
    {
        return MimeSecurity::Encrypted {
            message_armor: extract_armor_text(&parts[1]),
        };
    }
    MimeSecurity::None
}

fn split_headers_body(raw: &str) -> (Vec<(String, String)>, &str) {
    let normalized = raw.replace("\r\n", "\n");
    // Work on the original for body slicing when possible;
    // headers are short, so re-splitting normalized is fine
    // for structure detection. Signed-part bytes are taken
    // from the normalized text and re-canonicalized by the
    // verifier, matching how the part was signed.
    let _ = normalized;
    let split_at = raw
        .find("\r\n\r\n")
        .map(|i| (i, i + 4))
        .or_else(|| raw.find("\n\n").map(|i| (i, i + 2)));
    let Some((head_end, body_start)) = split_at else {
        return (Vec::new(), raw);
    };
    let mut headers = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in raw[..head_end].lines() {
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = &mut current {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some(done) = current.take() {
            headers.push(done);
        }
        if let Some((name, value)) = line.split_once(':') {
            current = Some((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    if let Some(done) = current.take() {
        headers.push(done);
    }
    (headers, &raw[body_start..])
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
}

fn mime_param(content_type: &str, param: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=') {
            if name.trim().eq_ignore_ascii_case(param) {
                return Some(value.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

fn split_multipart(body: &str, boundary: &str) -> Vec<String> {
    let delimiter = format!("--{boundary}");
    let mut parts = Vec::new();
    let mut current: Option<String> = None;
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == delimiter || trimmed == format!("{delimiter}--") {
            if let Some(done) = current.take() {
                // Strip the CRLF that belongs to the delimiter.
                let done = done
                    .strip_suffix("\r\n")
                    .or_else(|| done.strip_suffix('\n'))
                    .unwrap_or(&done)
                    .to_string();
                parts.push(done);
            }
            if trimmed.ends_with("--") {
                current = None;
                break;
            }
            current = Some(String::new());
            continue;
        }
        if let Some(buf) = &mut current {
            buf.push_str(line);
        }
    }
    parts
}

fn extract_armor_text(part: &str) -> String {
    // Part may carry its own headers; armor starts at BEGIN.
    match part.find("-----BEGIN PGP") {
        Some(i) => part[i..].to_string(),
        None => part.to_string(),
    }
}

/// Verify a PGP/MIME signed raw message.
pub fn verify_signed_mime(raw: &str, keyring: &Keyring, now_unix: u32) -> PgpResult<SigVerdict> {
    match parse_pgp_mime(raw) {
        MimeSecurity::Signed {
            signed_part,
            signature_armor,
            ..
        } => {
            // The signed part includes its own MIME headers.
            // Canonicalize exactly as the signer did.
            let canonical = canonicalize_text(signed_part.as_bytes());
            let data = strip_one_trailing_crlf(&canonical);
            verify_detached(data, signature_armor.as_bytes(), keyring, now_unix)
        }
        _ => malformed("message is not PGP/MIME signed"),
    }
}

/// Decrypt a PGP/MIME encrypted raw message.
pub fn decrypt_encrypted_mime(
    raw: &str,
    keyring: &Keyring,
    passphrase: Option<&[u8]>,
    now_unix: u32,
) -> PgpResult<DecryptedMessage> {
    match parse_pgp_mime(raw) {
        MimeSecurity::Encrypted { message_armor } => {
            decrypt_message(message_armor.as_bytes(), keyring, passphrase, now_unix)
        }
        _ => malformed("message is not PGP/MIME encrypted"),
    }
}

// ------------------------------------------------------------ Autocrypt

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocryptHeader {
    pub addr: String,
    pub prefer_encrypt: bool,
    /// Binary public-key packets (base64-decoded keydata).
    pub keydata: Vec<u8>,
}

/// Build an `Autocrypt:` header value for an own key
/// (minimal key: primary + user ID + encryption subkey with
/// their signatures, as exported).
pub fn build_autocrypt_header(key: &PgpKey, addr: &str, prefer_encrypt: bool) -> PgpResult<String> {
    let packets = key_packets(key, false, false)?;
    let mut value = format!("addr={}", addr.trim().to_ascii_lowercase());
    if prefer_encrypt {
        value.push_str("; prefer-encrypt=mutual");
    }
    value.push_str(&format!("; keydata={}", base64_encode(&packets)));
    Ok(value)
}

pub fn parse_autocrypt_header(value: &str) -> PgpResult<AutocryptHeader> {
    let mut addr = None;
    let mut prefer_encrypt = false;
    let mut keydata = None;
    // keydata is last and may contain '=' padding; split on
    // ';' first, then on the first '=' of each attribute.
    for attr in value.split(';') {
        let attr = attr.trim();
        let Some((name, val)) = attr.split_once('=') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "addr" => addr = Some(val.trim().to_ascii_lowercase()),
            "prefer-encrypt" => prefer_encrypt = val.trim() == "mutual",
            "keydata" => {
                let cleaned: String = val.chars().filter(|c| !c.is_whitespace()).collect();
                keydata = Some(base64_decode(&cleaned).ok_or_else(|| {
                    PgpError::Malformed("Autocrypt keydata is not base64".into())
                })?);
            }
            _ => {}
        }
    }
    let addr = addr.ok_or_else(|| PgpError::Malformed("Autocrypt header without addr".into()))?;
    let keydata =
        keydata.ok_or_else(|| PgpError::Malformed("Autocrypt header without keydata".into()))?;
    if keydata.len() > 64 * 1024 {
        return Err(PgpError::TooLarge("Autocrypt keydata".into()));
    }
    Ok(AutocryptHeader {
        addr,
        prefer_encrypt,
        keydata,
    })
}

// ------------------------------------------------------------ message surface

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageSecurityKind {
    None,
    InlineSigned,
    Clearsigned,
    Encrypted,
    SignedAttachment,
    PublicKeyAttached,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageSecurity {
    pub kind: MessageSecurityKind,
    pub verdicts: Vec<SigVerdict>,
    /// Decrypted / cleartext body when available.
    pub recovered_text: Option<String>,
    /// Human status for the reading-pane banner; empty when
    /// the message has no OpenPGP content.
    pub banner: String,
    pub needs_passphrase: bool,
    pub recipient_key_ids: Vec<String>,
}

impl MessageSecurity {
    pub fn none() -> MessageSecurity {
        MessageSecurity {
            kind: MessageSecurityKind::None,
            verdicts: Vec::new(),
            recovered_text: None,
            banner: String::new(),
            needs_passphrase: false,
            recipient_key_ids: Vec::new(),
        }
    }
}

/// Assess a stored message for OpenPGP content and, when the
/// keyring allows, verify/decrypt it. Never mutates the
/// message; the GUI shows `banner` and swaps in
/// `recovered_text` only on explicit user action (decrypted
/// text is not written back to the local store by default).
pub fn assess_message(
    msg: &Message,
    keyring: &Keyring,
    passphrase: Option<&[u8]>,
    now_unix: u32,
) -> MessageSecurity {
    let body = &msg.body_text;
    // Encrypted inline armor.
    if body.contains("-----BEGIN PGP MESSAGE-----") {
        return match decrypt_message(body.as_bytes(), keyring, passphrase, now_unix) {
            Ok(decrypted) => {
                let banner = if decrypted.signatures.is_empty() {
                    format!(
                        "OpenPGP encrypted message, decrypted ({})",
                        decrypted.integrity
                    )
                } else {
                    format!(
                        "OpenPGP encrypted message, decrypted. {}",
                        decrypted.signatures[0].label()
                    )
                };
                MessageSecurity {
                    kind: MessageSecurityKind::Encrypted,
                    verdicts: decrypted.signatures,
                    recovered_text: Some(String::from_utf8_lossy(&decrypted.data).into_owned()),
                    banner,
                    needs_passphrase: false,
                    recipient_key_ids: decrypted.recipient_key_ids,
                }
            }
            Err(PgpError::NoKey(detail)) => MessageSecurity {
                kind: MessageSecurityKind::Encrypted,
                verdicts: Vec::new(),
                recovered_text: None,
                banner: format!("OpenPGP encrypted message. {detail}"),
                needs_passphrase: detail.contains("locked") || detail.contains("passphrase"),
                recipient_key_ids: Vec::new(),
            },
            Err(e) => MessageSecurity {
                kind: MessageSecurityKind::Encrypted,
                verdicts: Vec::new(),
                recovered_text: None,
                banner: format!("OpenPGP encrypted message could not be decrypted: {e}"),
                needs_passphrase: false,
                recipient_key_ids: Vec::new(),
            },
        };
    }
    // Clearsigned.
    if body.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
        return match verify_clearsigned(body, keyring, now_unix) {
            Ok((verdict, clear)) => MessageSecurity {
                kind: MessageSecurityKind::Clearsigned,
                banner: verdict.label(),
                verdicts: vec![verdict],
                recovered_text: Some(clear),
                needs_passphrase: false,
                recipient_key_ids: Vec::new(),
            },
            Err(e) => MessageSecurity {
                kind: MessageSecurityKind::Clearsigned,
                verdicts: Vec::new(),
                recovered_text: None,
                banner: format!("Clearsigned message could not be checked: {e}"),
                needs_passphrase: false,
                recipient_key_ids: Vec::new(),
            },
        };
    }
    // Inline signed (one-pass + literal in armor).
    if body.contains("-----BEGIN PGP MESSAGE-----") {
        unreachable!("handled above")
    }
    // Signature / key attachments.
    for attachment in &msg.attachments {
        let name = attachment.filename.to_ascii_lowercase();
        let content_type = attachment.content_type.to_ascii_lowercase();
        if content_type.contains("application/pgp-signature")
            || name.ends_with(".asc") && name.contains("sig")
            || name == "signature.asc"
        {
            if !attachment.data.is_empty() {
                let verdict = verify_detached(body.as_bytes(), &attachment.data, keyring, now_unix)
                    .unwrap_or_else(|e| SigVerdict {
                        kind: SigVerdictKind::Unsupported,
                        signer_key_id: None,
                        signer_user_id: None,
                        signer_fingerprint: None,
                        trust: None,
                        created: None,
                        detail: e.to_string(),
                    });
                return MessageSecurity {
                    kind: MessageSecurityKind::SignedAttachment,
                    banner: verdict.label(),
                    verdicts: vec![verdict],
                    recovered_text: None,
                    needs_passphrase: false,
                    recipient_key_ids: Vec::new(),
                };
            }
        }
        if content_type.contains("application/pgp-keys")
            || name.ends_with(".asc") && (name.contains("key") || name.contains("pub"))
        {
            return MessageSecurity {
                kind: MessageSecurityKind::PublicKeyAttached,
                verdicts: Vec::new(),
                recovered_text: None,
                banner: "OpenPGP public key attached".into(),
                needs_passphrase: false,
                recipient_key_ids: Vec::new(),
            };
        }
        if content_type.contains("application/pgp-encrypted")
            || name == "encrypted.asc"
            || name.ends_with(".pgp")
            || name.ends_with(".gpg")
        {
            if !attachment.data.is_empty() {
                let synthetic = Message {
                    body_text: String::from_utf8_lossy(&attachment.data).into_owned(),
                    ..msg.clone()
                };
                let mut assessed = assess_message(&synthetic, keyring, passphrase, now_unix);
                assessed.kind = MessageSecurityKind::Encrypted;
                return assessed;
            }
            return MessageSecurity {
                kind: MessageSecurityKind::Encrypted,
                verdicts: Vec::new(),
                recovered_text: None,
                banner: "OpenPGP encrypted attachment (bytes not stored locally)".into(),
                needs_passphrase: false,
                recipient_key_ids: Vec::new(),
            };
        }
    }
    MessageSecurity::none()
}

/// One-line key summary for lists/dialogs.
pub fn key_summary(key: &PgpKey, now_unix: u32) -> String {
    let status = key.status(now_unix);
    let uid = key
        .primary_user_id()
        .map(|u| u.text.clone())
        .unwrap_or_else(|| "(no user ID)".into());
    let mut flags = Vec::new();
    if status.revoked {
        flags.push("revoked");
    }
    if status.expired {
        flags.push("expired");
    }
    if !status.self_sig_valid {
        flags.push("self-signature not verified");
    }
    if key.has_secret() {
        flags.push("secret held");
    }
    format!(
        "{} {} {} [{}]{}",
        key.key_id_hex(),
        key.primary.material.describe(),
        uid,
        key.trust.label(),
        if flags.is_empty() {
            String::new()
        } else {
            format!(" ({})", flags.join(", "))
        }
    )
}

// ------------------------------------------------------------ tests
//
// Interop vectors below were generated with GnuPG 2.4.4 in a
// throwaway GNUPGHOME for this test suite (keys named
// crabby-test@ / locked@ / rsa@example.com, passphrase
// "key-pass-456" for the locked key, symmetric passphrase
// "symmetric-pass-123"). They are test fixtures, not real
// credentials. Message plaintext: "Hello Crabby PGP
// interop.\nSecond line.\n".
#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u32 = 1_800_000_000;
    const MSG: &[u8] = b"Hello Crabby PGP interop.\nSecond line.\n";
    const GPG_PUB: &str = r#"-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEayVpkBYJKwYBBAHaRw8BAQdAvWzZktPekeGb4tmJJXlURyAupFxmsLbGFbCz
tb8OIL60JUNyYWJieSBUZXN0IDxjcmFiYnktdGVzdEBleGFtcGxlLmNvbT6IkwQT
FgoAOxYhBNtAFyS1qOjovNdlBWUBvXxzOW2CBQJrJWmQAhsDBQsJCAcCAiICBhUK
CQgLAgQWAgMBAh4HAheAAAoJEGUBvXxzOW2C9fsBANybFuiiziZs4lHJbKPqUvLX
p/kPIZrpqoadciR1Qr4VAP9ekMAoeP7EWjNKPggsE0d13imgRUVvmCS89NSmXnIX
A7g4BGslaZASCisGAQQBl1UBBQEBB0AeQ5wvZ67JqsYyEE7wEdhYd1Tg/ohyAkQN
NaidVqnFBwMBCAeIeAQYFgoAIBYhBNtAFyS1qOjovNdlBWUBvXxzOW2CBQJrJWmQ
AhsMAAoJEGUBvXxzOW2CwxoBAK0Vn1L3GLUN92trXSgYuAAaEOUcLfsuJ/vm5TcH
Ux/sAQCrp5wRCXhm/YgJ7+Q1SuTU/G02FgTzdAP3gsFkuMLnCw==
=OPVV
-----END PGP PUBLIC KEY BLOCK-----"#;
    const GPG_SEC: &str = r#"-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEayVpkBYJKwYBBAHaRw8BAQdAvWzZktPekeGb4tmJJXlURyAupFxmsLbGFbCz
tb8OIL4AAQC8bvPLZwXZZ7N7QNTsuY3ata9zN6HFoDCjQoHkCSh+CxErtCVDcmFi
YnkgVGVzdCA8Y3JhYmJ5LXRlc3RAZXhhbXBsZS5jb20+iJMEExYKADsWIQTbQBck
tajo6LzXZQVlAb18czltggUCayVpkAIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIe
BwIXgAAKCRBlAb18czltgvX7AQDcmxboos4mbOJRyWyj6lLy16f5DyGa6aqGnXIk
dUK+FQD/XpDAKHj+xFozSj4ILBNHdd4poEVFb5gkvPTUpl5yFwOcXQRrJWmQEgor
BgEEAZdVAQUBAQdAHkOcL2euyarGMhBO8BHYWHdU4P6IcgJEDTWonVapxQcDAQgH
AAD/TlOXYMqO1TWgKy4KLTZp49S76mR8fYR15auBHFuURlgQNIh4BBgWCgAgFiEE
20AXJLWo6Oi812UFZQG9fHM5bYIFAmslaZACGwwACgkQZQG9fHM5bYLDGgEArRWf
UvcYtQ33a2tdKBi4ABoQ5Rwt+y4n++blNwdTH+wBAKunnBEJeGb9iAnv5DVK5NT8
bTYWBPN0A/eCwWS4wucL
=87e8
-----END PGP PRIVATE KEY BLOCK-----"#;
    const GPG_PUB_LOCKED: &str = r#"-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEayVpyBYJKwYBBAHaRw8BAQdA4nU1DMxzv1lWgyOpVEEwnljus8crFFirkNlp
cbiWuoq0IkNyYWJieSBMb2NrZWQgPGxvY2tlZEBleGFtcGxlLmNvbT6IkwQTFgoA
OxYhBLKkLV0fCWNMDOEiljODEmurTf2FBQJrJWnIAhsDBQsJCAcCAiICBhUKCQgL
AgQWAgMBAh4HAheAAAoJEDODEmurTf2Fu0QA/jFwAxzvbcELkEhq7Wofx8MUSQ/v
Po6msMcT0qQI+UG3AP9trRR4Pl3rF+p2jdzQgXFYcqTdXUl13D+a6uuzfMbDBbg4
BGslacgSCisGAQQBl1UBBQEBB0DQzjmtYayC5Em6ihNfStDrbg7r1j+6SQZr5vbA
EQKmCAMBCAeIeAQYFgoAIBYhBLKkLV0fCWNMDOEiljODEmurTf2FBQJrJWnIAhsM
AAoJEDODEmurTf2FB0oA/1PMHQCs5kR0FFEERFSH7R99flBtDXW/3F3sRr2geGcJ
AQDvbLguKobGnpnuFQb5Fl9ZV+0E+7gQwWyxNMXkyPGXBg==
=Xv+E
-----END PGP PUBLIC KEY BLOCK-----"#;
    const GPG_SEC_LOCKED: &str = r#"-----BEGIN PGP PRIVATE KEY BLOCK-----

lIYEayVpyBYJKwYBBAHaRw8BAQdA4nU1DMxzv1lWgyOpVEEwnljus8crFFirkNlp
cbiWuor+BwMCWXebsGYVjBH/nYbqolOqkD74VD3YN8nxtJDZ9X8NWwBxPfB+Xdzp
JItxCRZiD1JZPvogvTLfOM1xQAmQuHXT0Z2N+YRQGck1lwM97fuT2bQiQ3JhYmJ5
IExvY2tlZCA8bG9ja2VkQGV4YW1wbGUuY29tPoiTBBMWCgA7FiEEsqQtXR8JY0wM
4SKWM4MSa6tN/YUFAmslacgCGwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AA
CgkQM4MSa6tN/YW7RAD+MXADHO9twQuQSGrtah/HwxRJD+8+jqawxxPSpAj5QbcA
/22tFHg+XesX6naN3NCBcVhypN1dSXXcP5rq67N8xsMFnIsEayVpyBIKKwYBBAGX
VQEFAQEHQNDOOa1hrILkSbqKE19K0OtuDuvWP7pJBmvm9sARAqYIAwEIB/4HAwIN
zHEY8Pbjzv8CnGYIubcGoJhMdGSsV2Atm9vwd5Tm2Fh1QO2mdnPl2q+SnqtTrim8
x8qs6a0WXgO8y694QETZP7HA46zpN2izA1QUr9S8iHgEGBYKACAWIQSypC1dHwlj
TAzhIpYzgxJrq039hQUCayVpyAIbDAAKCRAzgxJrq039hQdKAP9TzB0ArOZEdBRR
BERUh+0ffX5QbQ11v9xd7Ea9oHhnCQEA72y4LiqGxp6Z7hUG+RZfWVftBPu4EMFs
sTTF5MjxlwY=
=nPjh
-----END PGP PRIVATE KEY BLOCK-----"#;
    const GPG_PUB_RSA: &str = r#"-----BEGIN PGP PUBLIC KEY BLOCK-----

mQENBGslaf8BCADS3j5EFl+PL4WaGvuv6D/qv1YYMDpQC0V2Bx9yg3X2TEPNt9Q5
/87hbajdtRPp75ttEMT8AutUw4pA0v7mGyFMsPp5yd9zOvJCtSzar8h8u3t75gcK
OWrLHbtnztGCiKedeSaLu5SO/XF+Zb4bGYxpCPurm8PxKe5tbSfsEkdikib7FESh
JY8+Li3YqBl9Yf+KhfZfgQ9bhaG9gNg+J4ZDoypwRGBFUUhlc9xWo0lLiuZw02xm
l+waHruzZZvrIr9CuXdg/pIyP7jx2QmSMJ8qUU5PTw4QvyqeVWo1nBthb9LOT4fl
k0NFLPOrlRdACURqtF0YWph6aYxpKSGG7+K/ABEBAAG0HENyYWJieSBSU0EgPHJz
YUBleGFtcGxlLmNvbT6JAVEEEwEKADsWIQSraZVouhOVQjcpj7bZBl2gcvKzEwUC
ayVp/wIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRDZBl2gcvKzE6XQ
CACXMHC5QagxDAVthpyH2zxSJQRHOkamf5ULQK8V3djVbDXuW4bre13kAmaBLQWR
NRbvPRhQeOm2H90iR5LX/2pnHgKZWeRm2m33ZpPfacequgaCTKkaYwFAd26c/yY2
XA+52UexiXOU2dTEsNOx40+HMSemceEWzEtIE/z7BWglqRRRxhNed4sCa+JM0zDY
vyEKN07kjPeXbzr7RVCeJvQFYuHwcQrwjlbJQifGG4/AtCaiyzEGcEP729L0xqS2
TFdeGmfnP/QeyO26IdBHgSzxSOPeqD6MsN4setzps5JTLH/wmL59hEma5sIyOPc6
lG4v234DIcbehUrCQj/r/dqauQENBGslaf8BCAC+Xd7L5q0h7s+wzyMO8nDTHzUF
iPfaZGCZ88/nu4wC3DDHLfSUq9CKOuAm68+70L2zf+8f0z7IaKiIX9fO5SYXnkeK
poHQ+OciEVGlDZJkwTfAxqvSX4+kV9+SsJxCofS5J4qirz1VUpnRmlzBtyMy62Nj
XWGQKgaGgMjDqMpob6lhI/HK6QQp00NNxnEz+WGvoXf46GXjAm32FPcecC7qceRr
pNTf2D1uuZJiX2VRBr7AA/FnNrMPmaHXzSzF775lICde7ifyb6vLATBuun+jTxB+
xfiNOHKhGYoyMd5NHzYOwrBEVByzZQtGfeEIqCu8PZuUvot0tv3ijIMgO9IpABEB
AAGJATYEGAEKACAWIQSraZVouhOVQjcpj7bZBl2gcvKzEwUCayVp/wIbDAAKCRDZ
Bl2gcvKzE9nPCACS8jCjTvvGha/dHDHInbPF73jejUiJB9o4dCes/cEFS1o4SOlW
oM7rgwnSqC71dS9SZHwHbAvwBdekX7/Y6mu+qqLFT2oI/nFWyuwmpb9xq7QX9XN0
EM7WZGjsM4AhOz3T/oO7K4859neYt8jCPphDADPLqof1cwUNKBh/DLv22MDlt39z
NTvSjONTjwTIlDFqg8EqHWJoz7UDVm8yzDO7drNL2N7P4yxDXM6powkK8ruSioiF
HSNlv0eH/UAU3SMuT+BOGQH8naXDluGdlk4gq7CkIzORScVBhAnSkOrtBZHo6nYG
YwCnJoQ/DTA1QFObuAN+J8IK9anilqm2EKiW
=P01u
-----END PGP PUBLIC KEY BLOCK-----"#;
    const GPG_SEC_RSA: &str = r#"-----BEGIN PGP PRIVATE KEY BLOCK-----

lQOYBGslaf8BCADS3j5EFl+PL4WaGvuv6D/qv1YYMDpQC0V2Bx9yg3X2TEPNt9Q5
/87hbajdtRPp75ttEMT8AutUw4pA0v7mGyFMsPp5yd9zOvJCtSzar8h8u3t75gcK
OWrLHbtnztGCiKedeSaLu5SO/XF+Zb4bGYxpCPurm8PxKe5tbSfsEkdikib7FESh
JY8+Li3YqBl9Yf+KhfZfgQ9bhaG9gNg+J4ZDoypwRGBFUUhlc9xWo0lLiuZw02xm
l+waHruzZZvrIr9CuXdg/pIyP7jx2QmSMJ8qUU5PTw4QvyqeVWo1nBthb9LOT4fl
k0NFLPOrlRdACURqtF0YWph6aYxpKSGG7+K/ABEBAAEAB/9JLMtxyEvP/f9Aa6W0
tQVdOpmvWikaNtcbbrxYeks4td1/qY/RsrZBn1LO4TQwZbBLiFq7U24D47l55l6D
Tp3fJbk+AzJyI94HDSUsHH0X392psLj3sNYg90fd7bThtfdom66nJeiXOFcmtDrk
35hMqMvhEPRNn634Nj143Bz+lLT/HaZ7jsw3/9rIfnzf1gTSpAfIP2OrJ1Sjd1MD
a2bcfxVO9i6qNfuI2xmN1oeT1oq7YwgaYO2LAWLOMt/qf0qHKQ8IebNZ652itMpw
8LGWebDSuuPLsMwFnAyTs+GLqX5ZUsekPI93s1sah0C0cM3LCe5Y4WmFxoqWBG6S
Iji9BADkKC/Np9pqBvoPZMVzuvgoXwD8j5Q7Vhw50gSTx9KJ4dH1R9Kuvm+GPwBS
lhtRzS0hbh1A2xK1FbiOTmWjkxmqhoIMedw687W7hgJiUgm2Dp9DM8tNOi3xA2Vz
dZqBWjQY/qjxHDNB7ucvGQADhfm/NdluUd01WTB859xDM14QawQA7JnwURIqyowS
Ie1Ps5h5G6zNL9cPTVNstNfZVJcJ372+Y5iTTzhFTsjaNCFqHZe0Bur/NS55YS9D
t8IJwZxdj3h2fyFd5pJIJQdy1zTFK6HHfq2taFJ0byoc8r1pgGnoL5bqr3MHs56W
BHFqsxIv9XUnuy75liFz80Xx2+fTO/0EAMZ4kcSzdHItM2n5pUpS34mpq4Dqy9dw
R6iHzB9bktmqScMpMryKjGe/2MO2wMMXZ68zdUR9TWHV4Cu3/4zh8LpbIgJjaGSg
bXh5eeWhLRvWZSKjO6ddZ/aTFhJovWNKuzBkoKLLzldySsof4j8nbnDVoSPY6FLX
0WK1jB7rE9/aROG0HENyYWJieSBSU0EgPHJzYUBleGFtcGxlLmNvbT6JAVEEEwEK
ADsWIQSraZVouhOVQjcpj7bZBl2gcvKzEwUCayVp/wIbAwULCQgHAgIiAgYVCgkI
CwIEFgIDAQIeBwIXgAAKCRDZBl2gcvKzE6XQCACXMHC5QagxDAVthpyH2zxSJQRH
Okamf5ULQK8V3djVbDXuW4bre13kAmaBLQWRNRbvPRhQeOm2H90iR5LX/2pnHgKZ
WeRm2m33ZpPfacequgaCTKkaYwFAd26c/yY2XA+52UexiXOU2dTEsNOx40+HMSem
ceEWzEtIE/z7BWglqRRRxhNed4sCa+JM0zDYvyEKN07kjPeXbzr7RVCeJvQFYuHw
cQrwjlbJQifGG4/AtCaiyzEGcEP729L0xqS2TFdeGmfnP/QeyO26IdBHgSzxSOPe
qD6MsN4setzps5JTLH/wmL59hEma5sIyOPc6lG4v234DIcbehUrCQj/r/dqanQOY
BGslaf8BCAC+Xd7L5q0h7s+wzyMO8nDTHzUFiPfaZGCZ88/nu4wC3DDHLfSUq9CK
OuAm68+70L2zf+8f0z7IaKiIX9fO5SYXnkeKpoHQ+OciEVGlDZJkwTfAxqvSX4+k
V9+SsJxCofS5J4qirz1VUpnRmlzBtyMy62NjXWGQKgaGgMjDqMpob6lhI/HK6QQp
00NNxnEz+WGvoXf46GXjAm32FPcecC7qceRrpNTf2D1uuZJiX2VRBr7AA/FnNrMP
maHXzSzF775lICde7ifyb6vLATBuun+jTxB+xfiNOHKhGYoyMd5NHzYOwrBEVByz
ZQtGfeEIqCu8PZuUvot0tv3ijIMgO9IpABEBAAEAB/sE92pl59kgkMw3bOCu0IV/
7+Pdxrn5py4BLOQBuT9rk9lMGaoJ0Wrgb61ep+m3OONOxNcPyF6jqEhXqNF2vud1
zQiJM14hE1ymA209qOtGyJGG7Iqkc3S0ySFGoKfY/K7yQC1M9dUGrh/1dhP2rquY
SzLAT5oT9+a27l1JLn+GW9zYWHUlTXUz6sWhUfCbjvsIk+xoJ8Dv/lq4kSlvIVj9
q4sRInRyKgOImWxcJF1W54KuvlWXv//mo7ZHMPq8Xfa+zDepX3qwHIjQIZrJ3BHR
mxx0+i6Hjz+PIheokE+2/tgmLxOsE63oznWTNP+4IYAHNn+zUebqeRurQGp8DnMh
BADI5ptZYmGwvuIK6T06FJJUuW1LNQsTXC/dSMmS+eMktqBNpiRgtw+6ySPRR6DH
1N/U6hhAs116tYeqwSIStIL+nyM0YFncdnc4emR+mx7abLCVLpjlAa679XBzByVO
HCdd0Gtcz8oKD5vKl3zQMuKDgBN5E2/7S8SZn5SLxP+1CQQA8pOnmJzXoMUWVS60
jy4v7ncOOldG2+TwCp8mhWHAu7ftjVyvJmCsqBx64N4lmR8R6FgRO8qcmius+Zeb
LFUoiDxgfExY1QTRXVYm3CRYDHKwNvzO1EMilaewVV/k80OLQ/xaYSad5qwj+rSe
y1SRzAmaZgI5ZdMwEeVdYfJUnCED/Rm9TtdJjMfgABkPQM5q5WY4zuCvQRlCQTfB
2AtrsZJSGmwqrkqmuS9xi4bsTV9fVExbI0QRpqwHEk6UHa5WEIJrEiPFk1LjFHr7
IKiX+B3b1/gg3YmAc7aBARs+Z47vjoX8aux4ICKeZaAnugEI8Fs7yCFH0LwQlSUb
JJUryMV2QDeJATYEGAEKACAWIQSraZVouhOVQjcpj7bZBl2gcvKzEwUCayVp/wIb
DAAKCRDZBl2gcvKzE9nPCACS8jCjTvvGha/dHDHInbPF73jejUiJB9o4dCes/cEF
S1o4SOlWoM7rgwnSqC71dS9SZHwHbAvwBdekX7/Y6mu+qqLFT2oI/nFWyuwmpb9x
q7QX9XN0EM7WZGjsM4AhOz3T/oO7K4859neYt8jCPphDADPLqof1cwUNKBh/DLv2
2MDlt39zNTvSjONTjwTIlDFqg8EqHWJoz7UDVm8yzDO7drNL2N7P4yxDXM6powkK
8ruSioiFHSNlv0eH/UAU3SMuT+BOGQH8naXDluGdlk4gq7CkIzORScVBhAnSkOrt
BZHo6nYGYwCnJoQ/DTA1QFObuAN+J8IK9anilqm2EKiW
=0Xj5
-----END PGP PRIVATE KEY BLOCK-----"#;
    const GPG_SIG: &str = r#"-----BEGIN PGP SIGNATURE-----

iI4EABYKADYWIQTbQBcktajo6LzXZQVlAb18czltggUCayVpkRgcY3JhYmJ5LXRl
c3RAZXhhbXBsZS5jb20ACgkQZQG9fHM5bYI2lwD+LSq8Mdm0FV14h8wslogGxeYW
1gYkEIPMi5rhkedqMUIA+gPeUAn7anIhSQO8PuOEQFp/B55bg4eU+WPNAP7q6pYG
=/6q4
-----END PGP SIGNATURE-----"#;
    const GPG_CLEAR: &str = r#"-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Hello Crabby PGP interop.
Second line.
-----BEGIN PGP SIGNATURE-----

iI4EARYKADYWIQTbQBcktajo6LzXZQVlAb18czltggUCayVpkRgcY3JhYmJ5LXRl
c3RAZXhhbXBsZS5jb20ACgkQZQG9fHM5bYLhjgD/fyBd+rzlnqel+tjIJ7ypDBGU
3N0Ny1NxAVTkl4q8nacA/AuhVs0WYRD3iLkPM3pUpjRFET4KelYUzkTQ323sbnEA
=HfhQ
-----END PGP SIGNATURE-----"#;
    const GPG_SIGNED: &str = r#"-----BEGIN PGP MESSAGE-----

owGbwMvMwCWWyri3ptgyt4lxjUkSe25xul5JRUm2auZEj9ScnHwF56LEpKRKhQD3
AIXMvJLUovwCPa7g1OT8vBSFnMy8VD2ujj4WBjEuBjMxRZbbDuIqW1e8eLHneior
zFRWJpBZEjLJYHN0S1KLSxxSKxJzC3JS9ZLzcxm4OAVgSs2mM/zT1dpjeHOLaGxF
+xmdaR1sR5+JXWNTEWg+0z3r4cTnWYZODL+Y7wVw/s4qUvRk3mP3uMUhqp59XnRz
+5SfyWcZ/r16NY0NAA==
=4FIu
-----END PGP MESSAGE-----"#;
    const GPG_ENC_AEAD: &str = r#"-----BEGIN PGP MESSAGE-----

hF4DqlEAkVA50vASAQdASu2YPqVDJhENcCa8h1ktSxH9mTJ0XEiaIo8LRu3q93ww
08mctYRa7HDU7z99hIKPXwh0UzmNeDVG4gn5ZusZP8NCaH7X2hGai3k65TgBz9u2
1HMBCQIQu5QRb8JK8WcbcU2uGID/hwQ4FUmLPF/GFvAvuKJHT48/N7joYh6x/m4a
QJci+4L7vDl6LMUytA0RywUNTLY4sL7IInLfNYLdVhhym1P3gr6ljYjTE0PIsez3
ug7Q6EaDCo5v98uSrblcMOVMi3Ja
=HaTA
-----END PGP MESSAGE-----"#;
    const GPG_SIGNENC: &str = r#"-----BEGIN PGP MESSAGE-----

hF4DqlEAkVA50vASAQdABl3sC7Irph8A277ljSDlIP7NdRU5IQ4bKerlRu5sTFQw
SQ2tw89onQv0bSlzKUrEpgwlnTYj6mUjMEDJniWDOBgQ+wM2SQUyeKIr5W7IP1Yi
1MBGAQkCEDYWoB/L6jUBHXm+poyIDNiHyyhzukeVcN1B2lHGYTpd/VUDKjNEiDNN
M9bd2kqcnDKzqJpJmmjgjXldMlVJvkCl+SdGB2qkDDre+nFxK+H/9MtAsP676Man
x+17LEI3mO9HHmhK8DWjBgxZiNlralgT68OLKgBwdCNYvW0Fp2rNBUFrVxTznPMD
E2VBlAdzcVGAI5KwVQu1PGLTUYxUcJs4ANHQcFz7NFvIqowp99V30eJdokd5iewr
XJvWECt0xXc3W0Wu3ccQSXOkzeXnVXHF1gmEJe6wTaYLTQWPbpqpEtw1BxAs3kai
WvJfRM7E2pZMN412eIKOCdcxwo7ZANF9EA==
=w4I7
-----END PGP MESSAGE-----"#;
    const GPG_SYM: &str = r#"-----BEGIN PGP MESSAGE-----

jA0ECQMKeSgfCfvbhEf/0mMBJkAPEWA++NF+EweHHgi/CBZwtTHZ8uQed2NxqBjX
dRt72zc2hNQWDtzc1aq8i+Mw4kFhIASmLigBDR8FQuUlJ5I5ReqmY1vLT320sHtN
XqvVEFJ+JWF7CGPJqmq1vH/wx3o=
=JpnV
-----END PGP MESSAGE-----"#;
    const GPG_RSA_SIG: &str = r#"-----BEGIN PGP SIGNATURE-----

iQFEBAABCgAuFiEEq2mVaLoTlUI3KY+22QZdoHLysxMFAmslaggQHHJzYUBleGFt
cGxlLmNvbQAKCRDZBl2gcvKzE0bQCAC/tRMl20oXqKlCcODf/jzcqX81dHVRA40W
phvB7ulgYyqoEWTNWsd/86ZrDSqiWRVV+HlgFUH1RdgwlqnR6ISjS6tNISuEAgbW
6//gAavOhGH234hyQ5ZahTrBHQ+ePUJYT2xtohfbas84L+P6sd/WWBKjTk9iyhT/
7bFEwePF/tsUjH1nYG4O4bndMTN2Br+g8JMBzDZYPL+NZ3mzkfnGAAwALnd6M1nf
PN6vMUjXoKtfFUKfT8SKZaACgiFJQzJWeCZE8qSK0fkwsEww3w81ujTfgFzwIWoA
OXp8HXVz+eo9f6u1GQ3b219vXz4IVenLDLPZYLZ0p89snx0jc6AV
=K5EZ
-----END PGP SIGNATURE-----"#;
    const GPG_RSA_ENC: &str = r#"-----BEGIN PGP MESSAGE-----

hQEMA0J0mjOR7iBXAQf+OBQoegZhbE48S6C+oDG1O43LaYWw3lcfduAcknpwnDP5
clFJedbIexC1c3RkIXLzMR2UJeYPTfJO21DUhP/OVzxscm2kl7EtYL5J90Jg3a/O
ytmqIezBrIUwVWXmcXvihmOEYzrT4Yu0f7eq4GA8hLS7g88jNzX0hnggbaBr8WVG
RvzS6l1Zrp40QugIFn5AOSDCxbXKBVmK5BMUzPVPJ6x4juSFLnqSMROTdD38cOAh
HNwqLmGVyJYcnDqaSxwfk4id2T1w5wscYKFpobfRFoR7I439oS5ny/vaXqz0wTfj
z/DA3u+YScj7wntK+vkCTPreyhl/dZeO0VBzcUI4dNRpAQkCEPZHtz1SZP/qXX3+
BMGQkZWWmmvWzyCOP9HFUVCq1ok+rLJHpz/XcsDm+V+5F3k4rAYt4ph2irbtEtXO
7i/2haBrzU+Gi7z3vysglm9zR/MlZlGbc8jFdFGswnt1oVgfzqDBRl90
=78ad
-----END PGP MESSAGE-----"#;

    fn keyring_with(armor: &str) -> Keyring {
        let mut ring = Keyring::new();
        ring.import(armor.as_bytes()).unwrap();
        ring
    }

    #[test]
    fn armor_round_trip_and_crc() {
        let data = random_bytes(300);
        let armored = armor_encode(ArmorKind::Message, &data);
        let blocks = parse_armor(&format!("quoted:\n{armored}\nend")).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].data, data);
        // Corrupt one base64 char: CRC must catch it.
        let mut bad = armored.clone();
        let pos = bad.find("\n\n").unwrap() + 3;
        bad.replace_range(pos..pos + 1, "A");
        if bad != armored {
            assert!(parse_armor(&bad).is_err());
        }
        assert_eq!(crc24(b"123456789"), 0x21CF02);
    }

    #[test]
    fn packet_framing_old_new_partial() {
        let body = vec![7u8; 500];
        let packet = write_packet(11, &body);
        let parsed = parse_packets(&packet).unwrap();
        assert_eq!(parsed[0].body, body);
        // Old-format indeterminate length.
        let old = [0xab, 1, 2, 3]; // tag 10, len type 3
        let parsed = parse_packets(&old).unwrap();
        assert_eq!(parsed[0].tag, 10);
        assert_eq!(parsed[0].body, vec![1, 2, 3]);
        // Partial lengths: 4 + 2 + final 1.
        let partial = [0xcb, 226, 1, 2, 3, 4, 225, 5, 6, 1, 7];
        let parsed = parse_packets(&partial).unwrap();
        assert_eq!(parsed[0].body, vec![1, 2, 3, 4, 5, 6, 7]);
        assert!(parse_packets(&[0x00, 1]).is_err());
        assert!(parse_packets(&[0xcb, 200, 1]).is_err());
    }

    #[test]
    fn gpg_public_key_parses_and_self_sig_verifies() {
        let ring = keyring_with(GPG_PUB);
        let key = &ring.keys[0];
        assert_eq!(
            key.fingerprint_hex(),
            "DB401724B5A8E8E8BCD765056501BD7C73396D82"
        );
        assert_eq!(key.key_id_hex(), "6501BD7C73396D82");
        assert_eq!(key.emails(), vec!["crabby-test@example.com"]);
        assert_eq!(key.subkeys.len(), 1);
        assert_eq!(key.subkeys[0].component.key_id_hex(), "AA5100915039D2F0");
        let status = key.status(NOW);
        assert!(status.self_sig_valid, "gpg self-cert must verify");
        assert!(status.can_sign);
        assert!(status.can_encrypt);
        assert!(!status.revoked && !status.expired);
        let prefs = key.preferences().unwrap();
        assert_eq!(prefs.pref_symmetric.first(), Some(&9));
        assert_eq!(prefs.features, Some(0x07));
    }

    #[test]
    fn gpg_detached_and_clearsign_verify() {
        let ring = keyring_with(GPG_PUB);
        let verdict = verify_detached(MSG, GPG_SIG.as_bytes(), &ring, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::Valid, "{}", verdict.label());
        assert_eq!(
            verdict.signer_user_id.as_deref(),
            Some("Crabby Test <crabby-test@example.com>")
        );
        let bad = verify_detached(b"tampered", GPG_SIG.as_bytes(), &ring, NOW).unwrap();
        assert_eq!(bad.kind, SigVerdictKind::Invalid);
        let (verdict, clear) = verify_clearsigned(GPG_CLEAR, &ring, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::Valid, "{}", verdict.label());
        assert!(clear.contains("Hello Crabby PGP interop."));
        // Unknown key: empty keyring must not claim valid.
        let empty = Keyring::new();
        let verdict = verify_detached(MSG, GPG_SIG.as_bytes(), &empty, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::UnknownKey);
    }

    #[test]
    fn gpg_inline_signed_decrypts_and_verifies() {
        let ring = keyring_with(GPG_PUB);
        let decrypted = decrypt_message(GPG_SIGNED.as_bytes(), &ring, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        assert_eq!(decrypted.signatures.len(), 1);
        assert_eq!(decrypted.signatures[0].kind, SigVerdictKind::Valid);
    }

    #[test]
    fn gpg_aead_encrypted_decrypts_with_secret_key() {
        // GnuPG 2.4 default: AEAD tag-20 OCB + ZLIB compression.
        let ring = keyring_with(GPG_SEC);
        let decrypted = decrypt_message(GPG_ENC_AEAD.as_bytes(), &ring, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        assert_eq!(decrypted.recipient_key_ids, vec!["AA5100915039D2F0"]);
        // Sign+encrypt from gpg.
        let decrypted = decrypt_message(GPG_SIGNENC.as_bytes(), &ring, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        assert_eq!(decrypted.signatures[0].kind, SigVerdictKind::Valid);
        // Public-only keyring cannot decrypt and says so.
        let public = keyring_with(GPG_PUB);
        let err = decrypt_message(GPG_ENC_AEAD.as_bytes(), &public, None, NOW).unwrap_err();
        assert!(matches!(err, PgpError::NoKey(_)), "{err}");
    }

    #[test]
    fn gpg_symmetric_decrypts() {
        let ring = Keyring::new();
        let decrypted =
            decrypt_message(GPG_SYM.as_bytes(), &ring, Some(b"symmetric-pass-123"), NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        let err = decrypt_message(GPG_SYM.as_bytes(), &ring, Some(b"wrong"), NOW).unwrap_err();
        assert!(
            matches!(err, PgpError::IntegrityFailed(_)),
            "wrong passphrase must fail integrity, got {err}"
        );
    }

    #[test]
    fn gpg_locked_secret_key_unlocks() {
        let mut ring = keyring_with(GPG_SEC_LOCKED);
        let key = &mut ring.keys[0];
        assert!(key.has_secret());
        assert!(!key.primary.is_unlocked());
        let err = unlock_key(key, b"wrong-pass").unwrap_err();
        assert_eq!(err, PgpError::BadPassphrase);
        unlock_key(key, b"key-pass-456").unwrap();
        assert!(key.primary.is_unlocked());
        assert!(key.subkeys[0].component.is_unlocked());
        // Signing works after unlock.
        let sig = sign_detached(key, MSG, false, NOW).unwrap();
        let public = keyring_with(GPG_PUB_LOCKED);
        let verdict = verify_detached(MSG, sig.as_bytes(), &public, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::Valid);
    }

    #[test]
    fn gpg_rsa_key_verify_and_decrypt() {
        let ring = keyring_with(GPG_PUB_RSA);
        let status = ring.keys[0].status(NOW);
        assert!(status.self_sig_valid, "RSA self-cert must verify");
        assert!(status.can_encrypt);
        let verdict = verify_detached(MSG, GPG_RSA_SIG.as_bytes(), &ring, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::Valid, "{}", verdict.label());
        let secret = keyring_with(GPG_SEC_RSA);
        let decrypted = decrypt_message(GPG_RSA_ENC.as_bytes(), &secret, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
    }

    #[test]
    fn generated_key_full_cycle() {
        let mut key = generate_key("Demo User", "demo@example.com", NOW, 0).unwrap();
        let status = key.status(NOW);
        assert!(status.self_sig_valid);
        assert!(status.can_sign && status.can_encrypt);
        // Detached + clearsign + inline.
        let mut ring = Keyring::new();
        ring.import(export_public_key(&key).as_bytes()).unwrap();
        let sig = sign_detached(&key, MSG, false, NOW).unwrap();
        assert_eq!(
            verify_detached(MSG, sig.as_bytes(), &ring, NOW)
                .unwrap()
                .kind,
            SigVerdictKind::Valid
        );
        let clear = clearsign(&key, "hello\n- dash line\n", NOW).unwrap();
        let (verdict, text) = verify_clearsigned(&clear, &ring, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::Valid, "{}", verdict.label());
        assert!(text.contains("- dash line"));
        let inline = sign_inline(&key, MSG, "msg.txt", NOW).unwrap();
        let decrypted = decrypt_message(inline.as_bytes(), &ring, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        assert_eq!(decrypted.signatures[0].kind, SigVerdictKind::Valid);
        // Encrypt to self (SEIPD) + sign, decrypt with secret.
        let public = ring.keys[0].clone();
        let encrypted = encrypt_to(
            &[&public],
            MSG,
            Some(&key),
            &EncryptOptions {
                created: NOW,
                ..Default::default()
            },
        )
        .unwrap();
        let mut secret_ring = Keyring::new();
        secret_ring.keys.push(key.clone());
        let decrypted = decrypt_message(encrypted.as_bytes(), &secret_ring, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        assert_eq!(decrypted.signatures[0].kind, SigVerdictKind::Valid);
        // AEAD send form also round-trips.
        let encrypted = encrypt_to(
            &[&public],
            MSG,
            None,
            &EncryptOptions {
                created: NOW,
                aead: true,
                ..Default::default()
            },
        )
        .unwrap();
        let decrypted = decrypt_message(encrypted.as_bytes(), &secret_ring, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        // Protect, export, re-import, unlock.
        protect_key(&mut key, b"protect-pass").unwrap();
        assert!(!key.primary.is_unlocked());
        let exported = export_secret_key(&key, false).unwrap();
        let mut ring2 = Keyring::new();
        ring2.import(exported.as_bytes()).unwrap();
        unlock_key(&mut ring2.keys[0], b"protect-pass").unwrap();
        assert!(ring2.keys[0].primary.is_unlocked());
        // Unprotected export refuses without explicit opt-in
        // while unlocked.
        let err = export_secret_key(&ring2.keys[0], false).unwrap_err();
        assert!(matches!(err, PgpError::Unsupported(_)));
    }

    #[test]
    fn encrypt_to_gpg_key_and_symmetric_round_trip() {
        let ring = keyring_with(GPG_PUB);
        let encrypted = encrypt_to(
            &[&ring.keys[0]],
            MSG,
            None,
            &EncryptOptions {
                created: NOW,
                ..Default::default()
            },
        )
        .unwrap();
        let secret = keyring_with(GPG_SEC);
        let decrypted = decrypt_message(encrypted.as_bytes(), &secret, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        // RSA recipient.
        let rsa = keyring_with(GPG_PUB_RSA);
        let encrypted = encrypt_to(
            &[&rsa.keys[0]],
            MSG,
            None,
            &EncryptOptions {
                created: NOW,
                ..Default::default()
            },
        )
        .unwrap();
        let rsa_secret = keyring_with(GPG_SEC_RSA);
        let decrypted = decrypt_message(encrypted.as_bytes(), &rsa_secret, None, NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
        // Symmetric.
        let encrypted = encrypt_symmetric(
            b"hunter2",
            MSG,
            &EncryptOptions {
                created: NOW,
                ..Default::default()
            },
        )
        .unwrap();
        let decrypted =
            decrypt_message(encrypted.as_bytes(), &Keyring::new(), Some(b"hunter2"), NOW).unwrap();
        assert_eq!(decrypted.data, MSG);
    }

    #[test]
    fn pgp_mime_signed_and_encrypted() {
        let key = generate_key("Mime User", "mime@example.com", NOW, 0).unwrap();
        let mut ring = Keyring::new();
        ring.import(export_public_key(&key).as_bytes()).unwrap();
        let inner = "Content-Type: text/plain; charset=utf-8\r\n\r\nHello MIME.\r\n";
        let (content_type, body) = build_signed_mime(&key, inner, NOW).unwrap();
        let raw = format!("From: mime@example.com\r\nContent-Type: {content_type}\r\n\r\n{body}");
        let verdict = verify_signed_mime(&raw, &ring, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::Valid, "{}", verdict.label());
        let tampered = raw.replace("Hello MIME", "Hello MIMF");
        let verdict = verify_signed_mime(&tampered, &ring, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::Invalid);
        let (content_type, body) = build_encrypted_mime(
            &[&ring.keys[0]],
            inner,
            Some(&key),
            &EncryptOptions {
                created: NOW,
                ..Default::default()
            },
        )
        .unwrap();
        let raw = format!("Content-Type: {content_type}\r\n\r\n{body}");
        let mut secret_ring = Keyring::new();
        secret_ring.keys.push(key);
        let decrypted = decrypt_encrypted_mime(&raw, &secret_ring, None, NOW).unwrap();
        assert!(String::from_utf8_lossy(&decrypted.data).contains("Hello MIME."));
        assert_eq!(decrypted.signatures[0].kind, SigVerdictKind::Valid);
    }

    #[test]
    fn autocrypt_header_round_trip() {
        let key = generate_key("Auto User", "auto@example.com", NOW, 0).unwrap();
        let header = build_autocrypt_header(&key, "auto@example.com", true).unwrap();
        let parsed = parse_autocrypt_header(&header).unwrap();
        assert_eq!(parsed.addr, "auto@example.com");
        assert!(parsed.prefer_encrypt);
        let mut ring = Keyring::new();
        ring.import(&parsed.keydata).unwrap();
        assert_eq!(ring.keys[0].fingerprint_hex(), key.fingerprint_hex());
    }

    #[test]
    fn keyring_persistence_and_trust() {
        let mut ring = keyring_with(GPG_PUB);
        ring.keys[0].trust = KeyTrust::Verified;
        let text = ring.export_keyring(false).unwrap();
        let mut ring2 = Keyring::new();
        ring2.import_keyring(&text).unwrap();
        assert_eq!(ring2.keys[0].trust, KeyTrust::Verified);
        assert_eq!(
            ring2
                .encryption_key_for("crabby-test@example.com", NOW)
                .map(|k| k.key_id_hex()),
            Some("6501BD7C73396D82".to_string())
        );
        // Merge: importing secret upgrades public copy.
        ring2.import(GPG_SEC.as_bytes()).unwrap();
        assert_eq!(ring2.keys.len(), 1);
        assert!(ring2.keys[0].has_secret());
    }

    #[test]
    fn revocation_and_expiry_status() {
        let mut key = generate_key("Short Lived", "short@example.com", NOW, 3600).unwrap();
        assert!(!key.status(NOW).expired);
        assert!(key.status(NOW + 7200).expired);
        revoke_key(&mut key, "key compromised", NOW).unwrap();
        let status = key.status(NOW);
        assert!(status.revoked);
        assert_eq!(status.revocation_reason.as_deref(), Some("key compromised"));
        assert!(!status.can_sign && !status.can_encrypt);
        // Revocation survives export/import.
        let mut ring = Keyring::new();
        ring.import(export_public_key(&key).as_bytes()).unwrap();
        assert!(ring.keys[0].status(NOW).revoked);
    }

    #[test]
    fn aead_modes_round_trip_and_tamper() {
        for mode in [AeadMode::Ocb, AeadMode::Eax, AeadMode::Gcm] {
            let key = random_bytes(32);
            let nonce = random_bytes(mode.nonce_len());
            for data in [
                &b""[..],
                b"a",
                b"0123456789abcdef",
                b"0123456789abcdefg",
                &[9u8; 1000],
            ] {
                let sealed = aead_encrypt(mode, &key, &nonce, data, b"aad").unwrap();
                let opened = aead_decrypt(mode, &key, &nonce, &sealed, b"aad").unwrap();
                assert_eq!(opened, data, "{mode:?} len {}", data.len());
                let mut tampered = sealed.clone();
                let last = tampered.len() - 1;
                tampered[last] ^= 1;
                assert!(aead_decrypt(mode, &key, &nonce, &tampered, b"aad").is_none());
                assert!(aead_decrypt(mode, &key, &nonce, &sealed, b"bad").is_none());
            }
        }
    }

    #[test]
    fn hostile_inputs_are_bounded() {
        assert!(parse_armor(&"x".repeat(MAX_PGP_BYTES + 1)).is_err());
        assert!(parse_keys(b"not packets at all").is_err());
        let mut ring = Keyring::new();
        assert!(ring
            .import(b"-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----")
            .is_err());
        // Truncations of a real key never panic.
        let blocks = parse_armor(GPG_PUB).unwrap();
        for cut in 0..blocks[0].data.len() {
            let _ = parse_keys(&blocks[0].data[..cut]);
        }
        let blocks = parse_armor(GPG_ENC_AEAD).unwrap();
        let ring = keyring_with(GPG_SEC);
        for cut in 0..blocks[0].data.len() {
            let _ = decrypt_message(&blocks[0].data[..cut], &ring, None, NOW);
        }
    }

    #[test]
    fn assess_message_surfaces() {
        let ring = keyring_with(GPG_SEC);
        let mut msg = crate::Message {
            id: "m1".into(),
            account_id: "a1".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: crate::Address::new(Some("Crabby Test"), "crabby-test@example.com"),
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "secret".into(),
            date_unix: NOW as i64,
            body_text: GPG_ENC_AEAD.to_string(),
            body_html: None,
            flags: Default::default(),
            attachments: Vec::new(),
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        };
        let assessed = assess_message(&msg, &ring, None, NOW);
        assert_eq!(assessed.kind, MessageSecurityKind::Encrypted);
        assert!(assessed
            .recovered_text
            .as_deref()
            .unwrap()
            .contains("Hello Crabby"));
        msg.body_text = GPG_CLEAR.to_string();
        let assessed = assess_message(&msg, &ring, None, NOW);
        assert_eq!(assessed.kind, MessageSecurityKind::Clearsigned);
        assert!(assessed.banner.contains("Valid signature"));
        msg.body_text = "plain mail".into();
        assert_eq!(
            assess_message(&msg, &ring, None, NOW).kind,
            MessageSecurityKind::None
        );
    }
}
