//! Leap-19 depth: six subsystems earlier leaps did not grow.
//! The obvious candidates were taken — CSV/TSV (`table.rs`),
//! SemVer/gitignore/cron (Leap-16), grapheme stepping
//! (`grapheme.rs`), word segmentation (Leap-15), three-way
//! merge (`merge3.rs`), Markdown headings (`heading_ops.rs`).
//! This module adds, as pure deterministic logic, no new deps:
//! 1. **SHA-256 family** — SHA-256, HMAC, PBKDF2, constant-time
//!    compare, base32 decode, HOTP/TOTP generate+verify.
//! 2. **IP addressing** — strict IPv4/IPv6, RFC 5952 canonical
//!    form, classification, CIDR containment/overlap/split and
//!    range-to-CIDR decomposition for both families.
//! 3. **CBOR** — RFC 8949 decode/encode: indefinite lengths,
//!    tags, half floats, duplicate-key rejection, canonical
//!    encoding with sorted map keys.
//! 4. **HTTP + MIME** — smuggling-strict HTTP/1.1 parse (no
//!    conflicting Content-Length, no CL+chunked, no obs-fold or
//!    bare LF), chunked bodies/trailers, serialization,
//!    Content-Type params, multipart, quoted-printable.
//! 5. **Markdown** — bounded block+inline parser (headings,
//!    code, quotes, nested/task lists, GFM tables, reference
//!    links) + HTML renderer that escapes everything and
//!    refuses dangerous link schemes. A subset, not CommonMark.
//! 6. **Identifiers** — UUID parse/format/version/variant,
//!    v1/v6/v7 timestamps, v4/v7 from caller entropy (never
//!    invents randomness), ULID parse/format/increment.
//! Hostile-input rules: every input/node/depth/iteration/output
//! is capped before the allocation or loop it bounds and fails
//! closed; forged values are re-validated iteratively before
//! bounded recursion; slicing is char-boundary safe; inflatable
//! arithmetic is checked/saturating; nothing panics.

use std::collections::HashMap;
use std::fmt;

/// Most bytes one Leap-19 text/byte input may carry, unless a
pub const MAX_LEAP19_BYTES: usize = 1024 * 1024;
/// Most bytes one rendered/serialized output may carry.
pub const MAX_LEAP19_OUTPUT: usize = 4 * 1024 * 1024;

/// A Leap-19 error with a byte offset where one is meaningful
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leap19Error {
    pub offset: usize,
    pub message: String,
}
impl Leap19Error {
    fn at(offset: usize, message: impl Into<String>) -> Self {
        Leap19Error {
            offset,
            message: message.into(),
        }
    }
    fn plain(message: impl Into<String>) -> Self {
        Leap19Error::at(usize::MAX, message)
    }
}
impl fmt::Display for Leap19Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.offset == usize::MAX {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} (at byte {})", self.message, self.offset)
        }
    }
}
impl std::error::Error for Leap19Error {}
type Res<T> = Result<T, Leap19Error>;
fn err(message: impl Into<String>) -> Leap19Error {
    Leap19Error::plain(message)
}
fn check_len(len: usize, cap: usize, what: &str) -> Res<()> {
    if len > cap {
        Err(err(format!("{what} exceeds {cap} bytes")))
    } else {
        Ok(())
    }
}
fn check_output(out: &str) -> Res<()> {
    check_len(out.len(), MAX_LEAP19_OUTPUT, "output")
}
/// Push into an output buffer, failing before it grows past
fn push_capped(out: &mut String, piece: &str) -> Res<()> {
    let next = out
        .len()
        .checked_add(piece.len())
        .ok_or_else(|| err("output size overflow"))?;
    if next > MAX_LEAP19_OUTPUT {
        return Err(err("output exceeds cap"));
    }
    out.push_str(piece);
    Ok(())
}
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// =====================================================================
// 1. SHA-256, HMAC, PBKDF2, base32, HOTP/TOTP
// =====================================================================

/// Most bytes one hash/HMAC input may carry.
pub const MAX_HASH_BYTES: usize = 16 * 1024 * 1024;
/// Most PBKDF2 iterations accepted (OWASP's 2023 SHA-256
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
/// Longest derived key PBKDF2 will produce.
pub const MAX_DERIVED_KEY_BYTES: usize = 1024;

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

fn sha256_compress(state: &mut [u32; 8], block: &[u8]) {
    debug_assert_eq!(block.len(), 64);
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
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    );
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (slot, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(v);
    }
}

/// Incremental SHA-256 hasher. Feed with [`Sha256::update`]
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}
impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}
impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }
    pub fn update(&mut self, mut data: &[u8]) -> Res<()> {
        let next = self
            .total
            .checked_add(data.len() as u64)
            .ok_or_else(|| err("hash input size overflow"))?;
        if next > MAX_HASH_BYTES as u64 {
            return Err(err("hash input exceeds cap"));
        }
        self.total = next;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            sha256_compress(&mut self.state, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
        Ok(())
    }
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        // Padding is fed through the buffer directly (not
        // `update`, which would charge it against the cap).
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let rem = (self.total % 64) as usize;
        let pad_len = if rem < 56 { 56 - rem } else { 120 - rem };
        pad[pad_len..pad_len + 8].copy_from_slice(&bit_len.to_be_bytes());
        let mut rest = &pad[..pad_len + 8];
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(rest.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&rest[..take]);
            self.buf_len += take;
            rest = &rest[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while rest.len() >= 64 {
            sha256_compress(&mut self.state, &rest[..64]);
            rest = &rest[64..];
        }
        debug_assert!(rest.is_empty());
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// SHA-256 of `data` (capped at [`MAX_HASH_BYTES`]).
pub fn sha256(data: &[u8]) -> Res<[u8; 32]> {
    check_len(data.len(), MAX_HASH_BYTES, "hash input")?;
    let mut h = Sha256::new();
    h.update(data)?;
    Ok(h.finalize())
}
/// Lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> Res<String> {
    Ok(hex_lower(&sha256(data)?))
}

/// Precomputed HMAC pad states: hashing a long key once
/// and cloning the pad-fed hashers per message (proof17:
/// PBKDF2 rehashed a long password every iteration).
struct HmacKey {
    inner: Sha256,
    outer: Sha256,
}

fn hmac_key(key: &[u8]) -> Res<HmacKey> {
    check_len(key.len(), MAX_HASH_BYTES, "hmac key")?;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256(key)?);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.update(&ipad)?;
    let mut outer = Sha256::new();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.update(&opad)?;
    Ok(HmacKey { inner, outer })
}

impl HmacKey {
    fn mac(&self, message: &[u8]) -> Res<[u8; 32]> {
        check_len(message.len(), MAX_HASH_BYTES, "hmac message")?;
        let mut inner = self.inner.clone();
        inner.update(message)?;
        let inner_hash = inner.finalize();
        let mut outer = self.outer.clone();
        outer.update(&inner_hash)?;
        Ok(outer.finalize())
    }
}

/// HMAC-SHA256 (RFC 2104). Keys longer than the 64-byte block
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Res<[u8; 32]> {
    hmac_key(key)?.mac(message)
}

/// PBKDF2-HMAC-SHA256 (RFC 8018). Iteration count and output
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Res<Vec<u8>> {
    check_len(password.len(), MAX_HASH_BYTES, "pbkdf2 password")?;
    check_len(salt.len(), MAX_HASH_BYTES, "pbkdf2 salt")?;
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(err("pbkdf2 iteration count out of range"));
    }
    if out_len == 0 || out_len > MAX_DERIVED_KEY_BYTES {
        return Err(err("pbkdf2 output length out of range"));
    }
    let blocks = out_len.div_ceil(32);
    // The salt is hashed once per output block, so cap the
    // aggregate salt work, not just each input separately:
    // a 4 MiB salt x 32 blocks hashed 128 MiB at iterations=1
    // while passing both per-input caps (proof19).
    if salt
        .len()
        .checked_mul(blocks)
        .is_none_or(|total| total > MAX_HASH_BYTES)
    {
        return Err(err("pbkdf2 salt x blocks exceeds cap"));
    }
    let mut out = Vec::with_capacity(blocks * 32);
    // Hash a long password once, not per iteration/block.
    let key = hmac_key(password)?;
    for block in 1..=blocks {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&(block as u32).to_be_bytes());
        let mut u = key.mac(&msg)?;
        let mut t = u;
        for _ in 1..iterations {
            u = key.mac(&u)?;
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(out_len);
    Ok(out)
}

/// Constant-time equality for digests/codes. Length mismatch
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// RFC 4648 base32 decoding. Accepts upper/lowercase and
pub fn base32_decode(text: &str) -> Res<Vec<u8>> {
    check_len(text.len(), MAX_LEAP19_BYTES, "base32 input")?;
    let trimmed = text.trim_end_matches('=');
    if trimmed.len() % 8 == 1 || trimmed.len() % 8 == 3 || trimmed.len() % 8 == 6 {
        return Err(err("invalid base32 length"));
    }
    // Padding, when present, must be exactly canonical: the
    // total length is a multiple of 8 and the pad count is
    // the one the data length dictates. Any other count was
    // silently stripped and ignored (proof19). Unpadded input
    // stays accepted.
    let pad = text.len() - trimmed.len();
    if pad > 0 {
        let canonical = match trimmed.len() % 8 {
            0 => 0,
            2 => 6,
            4 => 4,
            5 => 3,
            7 => 1,
            _ => return Err(err("invalid base32 length")),
        };
        if text.len() % 8 != 0 || pad != canonical {
            return Err(err("non-canonical base32 padding"));
        }
    }
    let mut out = Vec::with_capacity(trimmed.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for (i, c) in trimmed.char_indices() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err(Leap19Error::at(i, "invalid base32 character")),
        };
        acc = (acc << 5) | v;
        acc_bits += 5;
        if acc_bits >= 8 {
            acc_bits -= 8;
            out.push((acc >> acc_bits) as u8);
            acc &= (1u32 << acc_bits).saturating_sub(1);
        }
    }
    if acc != 0 {
        return Err(err("non-zero base32 trailing bits"));
    }
    Ok(out)
}

fn check_digits(digits: u32) -> Res<()> {
    if !(6..=8).contains(&digits) {
        return Err(err("one-time code digits must be 6..=8"));
    }
    Ok(())
}
/// HOTP (RFC 4226) with HMAC-SHA256. `digits` is 6..=8.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> Res<String> {
    check_len(secret.len(), MAX_HASH_BYTES, "hotp secret")?;
    if secret.is_empty() {
        return Err(err("hotp secret is empty"));
    }
    check_digits(digits)?;
    let mac = hmac_sha256(secret, &counter.to_be_bytes())?;
    let offset = (mac[31] & 0x0f) as usize;
    let code = (u32::from_be_bytes([
        mac[offset],
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) & 0x7fff_ffff)
        % 10u32.pow(digits);
    Ok(format!("{code:0width$}", width = digits as usize))
}
/// TOTP (RFC 6238, HMAC-SHA256) for a Unix timestamp.
pub fn totp(secret: &[u8], unix_secs: u64, period_secs: u64, digits: u32) -> Res<String> {
    if period_secs == 0 || period_secs > 3600 {
        return Err(err("totp period out of range"));
    }
    hotp(secret, unix_secs / period_secs, digits)
}
/// Verify a TOTP code allowing `window` steps either side
pub fn verify_totp(
    secret: &[u8],
    code: &str,
    unix_secs: u64,
    period_secs: u64,
    digits: u32,
    window: u64,
) -> Res<bool> {
    check_digits(digits)?;
    if period_secs == 0 || period_secs > 3600 {
        return Err(err("totp period out of range"));
    }
    if window > 10 {
        return Err(err("totp window too large"));
    }
    if code.len() != digits as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let step = unix_secs / period_secs;
    let mut matched = false;
    let mut delta = window;
    loop {
        if let Some(counter) = step.checked_sub(delta) {
            let candidate = hotp(secret, counter, digits)?;
            matched |= constant_time_eq(candidate.as_bytes(), code.as_bytes());
        }
        if delta == 0 {
            break;
        }
        delta -= 1;
        if let Some(counter) = step.checked_add(delta + 1) {
            let candidate = hotp(secret, counter, digits)?;
            matched |= constant_time_eq(candidate.as_bytes(), code.as_bytes());
        }
    }
    Ok(matched)
}

// =====================================================================
// 2. IP addressing and CIDR arithmetic
// =====================================================================

/// Most subnets one split / range decomposition may produce.
pub const MAX_CIDR_PIECES: usize = 1024;

/// Address classification shared by both families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpClass {
    Global,
    Private,
    Loopback,
    LinkLocal,
    Multicast,
    Broadcast,
    Unspecified,
    Documentation,
    Reserved,
}

/// A strict IPv4 address (no leading zeros, no shorthand).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4(pub [u8; 4]);
impl Ipv4 {
    pub fn parse(text: &str) -> Res<Ipv4> {
        check_len(text.len(), 64, "ipv4 address")?;
        let mut octets = [0u8; 4];
        let mut parts = text.split('.');
        for slot in octets.iter_mut() {
            let part = parts.next().ok_or_else(|| err("ipv4 needs 4 octets"))?;
            if part.is_empty() || part.len() > 3 {
                return Err(err("bad ipv4 octet"));
            }
            if part.len() > 1 && part.starts_with('0') {
                return Err(err("ipv4 octet has leading zero"));
            }
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err("ipv4 octet is not decimal"));
            }
            let value: u32 = part.parse().map_err(|_| err("bad ipv4 octet"))?;
            if value > 255 {
                return Err(err("ipv4 octet out of range"));
            }
            *slot = value as u8;
        }
        if parts.next().is_some() {
            return Err(err("ipv4 has too many octets"));
        }
        Ok(Ipv4(octets))
    }
    pub fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }
    pub fn from_u32(value: u32) -> Ipv4 {
        Ipv4(value.to_be_bytes())
    }
    pub fn class(self) -> IpClass {
        let [a, b, _, _] = self.0;
        match (a, b) {
            (0, 0) if self.0 == [0, 0, 0, 0] => IpClass::Unspecified,
            (255, 255) if self.0 == [255, 255, 255, 255] => IpClass::Broadcast,
            (10, _) | (172, 16..=31) | (192, 168) => IpClass::Private,
            (127, _) => IpClass::Loopback,
            (169, 254) => IpClass::LinkLocal,
            (192, 0) if self.0[2] == 2 => IpClass::Documentation,
            (198, 51) if self.0[2] == 100 => IpClass::Documentation,
            (203, 0) if self.0[2] == 113 => IpClass::Documentation,
            (224..=239, _) => IpClass::Multicast,
            (0, _) | (240..=255, _) | (192, 0) | (198, 18..=19) | (100, 64..=127) => {
                IpClass::Reserved
            }
            _ => IpClass::Global,
        }
    }
}
impl fmt::Display for Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

/// An IPv6 address. Formatting is RFC 5952 canonical.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6(pub [u8; 16]);
impl Ipv6 {
    pub fn parse(text: &str) -> Res<Ipv6> {
        check_len(text.len(), 128, "ipv6 address")?;
        if text.is_empty() {
            return Err(err("empty ipv6 address"));
        }
        // Split around the single allowed "::".
        let (head, tail) = match text.split_once("::") {
            Some((h, t)) => {
                if t.contains("::") {
                    return Err(err("ipv6 has more than one ::"));
                }
                (h, Some(t))
            }
            None => (text, None),
        };
        fn parse_side(side: &str, groups: &mut Vec<u16>, allow_embedded_v4: bool) -> Res<()> {
            if side.is_empty() {
                return Ok(());
            }
            let parts: Vec<&str> = side.split(':').collect();
            for (idx, part) in parts.iter().enumerate() {
                let part = *part;
                if part.is_empty() {
                    return Err(err("empty ipv6 group"));
                }
                if part.contains('.') {
                    // Embedded IPv4 is only the final 32 bits:
                    // the last component of the tail side (or of
                    // the whole address without `::`), never in
                    // the head side and never followed by more
                    // groups (proof19).
                    if !allow_embedded_v4 || idx + 1 != parts.len() {
                        return Err(err("embedded ipv4 must be the final ipv6 component"));
                    }
                    let v4 = Ipv4::parse(part)?;
                    groups.push(u16::from_be_bytes([v4.0[0], v4.0[1]]));
                    groups.push(u16::from_be_bytes([v4.0[2], v4.0[3]]));
                } else {
                    if part.len() > 4 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(err("bad ipv6 group"));
                    }
                    groups.push(u16::from_str_radix(part, 16).map_err(|_| err("bad ipv6 group"))?);
                }
                if groups.len() > 8 {
                    return Err(err("too many ipv6 groups"));
                }
            }
            Ok(())
        }
        let mut head_groups = Vec::new();
        // Without `::` the head is the whole address, so an
        // embedded IPv4 may end it; with `::` it may only end
        // the tail.
        parse_side(head, &mut head_groups, tail.is_none())?;
        let mut all = [0u16; 8];
        match tail {
            None => {
                if head_groups.len() != 8 {
                    return Err(err("ipv6 without :: needs 8 groups"));
                }
                all.copy_from_slice(&head_groups);
            }
            Some(tail) => {
                let mut tail_groups = Vec::new();
                parse_side(tail, &mut tail_groups, true)?;
                let total = head_groups.len() + tail_groups.len();
                if total >= 8 {
                    return Err(err(":: must compress at least one group"));
                }
                all[..head_groups.len()].copy_from_slice(&head_groups);
                all[8 - tail_groups.len()..].copy_from_slice(&tail_groups);
            }
        }
        let mut bytes = [0u8; 16];
        for (i, g) in all.iter().enumerate() {
            bytes[i * 2..i * 2 + 2].copy_from_slice(&g.to_be_bytes());
        }
        Ok(Ipv6(bytes))
    }
    pub fn groups(self) -> [u16; 8] {
        let mut g = [0u16; 8];
        for i in 0..8 {
            g[i] = u16::from_be_bytes([self.0[i * 2], self.0[i * 2 + 1]]);
        }
        g
    }
    pub fn to_u128(self) -> u128 {
        u128::from_be_bytes(self.0)
    }
    pub fn from_u128(value: u128) -> Ipv6 {
        Ipv6(value.to_be_bytes())
    }
    /// The embedded IPv4 of an IPv4-mapped address
    pub fn to_ipv4_mapped(self) -> Option<Ipv4> {
        if self.0[..10] == [0u8; 10] && self.0[10] == 0xff && self.0[11] == 0xff {
            Some(Ipv4([self.0[12], self.0[13], self.0[14], self.0[15]]))
        } else {
            None
        }
    }
    pub fn class(self) -> IpClass {
        let g = self.groups();
        if self.0 == [0u8; 16] {
            return IpClass::Unspecified;
        }
        if g == [0, 0, 0, 0, 0, 0, 0, 1] {
            return IpClass::Loopback;
        }
        if let Some(v4) = self.to_ipv4_mapped() {
            return v4.class();
        }
        match g[0] {
            0xfe80..=0xfebf => IpClass::LinkLocal,
            0xff00..=0xffff => IpClass::Multicast,
            0xfc00..=0xfdff => IpClass::Private,
            0x2001 if g[1] == 0x0db8 => IpClass::Documentation,
            0x0100..=0x01ff if g[0] == 0x0100 => IpClass::Reserved,
            _ => {
                if g[0] & 0xe000 == 0x2000 {
                    IpClass::Global
                } else {
                    IpClass::Reserved
                }
            }
        }
    }
}
impl fmt::Display for Ipv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(v4) = self.to_ipv4_mapped() {
            return write!(f, "::ffff:{v4}");
        }
        let g = self.groups();
        // Longest run of >= 2 zero groups; first wins ties.
        let (mut best_start, mut best_len) = (usize::MAX, 0usize);
        let mut i = 0;
        while i < 8 {
            if g[i] == 0 {
                let start = i;
                while i < 8 && g[i] == 0 {
                    i += 1;
                }
                if i - start > best_len {
                    best_start = start;
                    best_len = i - start;
                }
            } else {
                i += 1;
            }
        }
        if best_len < 2 {
            best_start = usize::MAX;
        }
        let mut out = String::new();
        let mut idx = 0;
        while idx < 8 {
            if idx == best_start {
                if out.is_empty() || !out.ends_with(':') {
                    out.push(':');
                }
                out.push(':');
                idx += best_len;
                if idx >= 8 {
                    break;
                }
                continue;
            }
            if !out.is_empty() && !out.ends_with(':') {
                out.push(':');
            }
            out.push_str(&format!("{:x}", g[idx]));
            idx += 1;
        }
        if out.is_empty() {
            out.push_str("::");
        }
        write!(f, "{out}")
    }
}

/// Either address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpAddr {
    V4(Ipv4),
    V6(Ipv6),
}
impl IpAddr {
    pub fn parse(text: &str) -> Res<IpAddr> {
        if text.contains(':') {
            Ok(IpAddr::V6(Ipv6::parse(text)?))
        } else {
            Ok(IpAddr::V4(Ipv4::parse(text)?))
        }
    }
    pub fn bits(self) -> u32 {
        match self {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }
    pub fn to_u128(self) -> u128 {
        match self {
            IpAddr::V4(v4) => v4.to_u32() as u128,
            IpAddr::V6(v6) => v6.to_u128(),
        }
    }
    pub fn from_u128(is_v6: bool, value: u128) -> IpAddr {
        if is_v6 {
            IpAddr::V6(Ipv6::from_u128(value))
        } else {
            IpAddr::V4(Ipv4::from_u32(value as u32))
        }
    }
    pub fn is_v6(self) -> bool {
        matches!(self, IpAddr::V6(_))
    }
    pub fn class(self) -> IpClass {
        match self {
            IpAddr::V4(v4) => v4.class(),
            IpAddr::V6(v6) => v6.class(),
        }
    }
}
impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpAddr::V4(v4) => write!(f, "{v4}"),
            IpAddr::V6(v6) => write!(f, "{v6}"),
        }
    }
}

/// A CIDR block. `addr` is stored as given; use
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}
impl Cidr {
    pub fn parse(text: &str) -> Res<Cidr> {
        check_len(text.len(), 160, "cidr")?;
        let (addr_text, prefix_text) = text
            .rsplit_once('/')
            .ok_or_else(|| err("cidr needs a /prefix"))?;
        let addr = IpAddr::parse(addr_text)?;
        if prefix_text.is_empty()
            || prefix_text.len() > 3
            || !prefix_text.bytes().all(|b| b.is_ascii_digit())
            || (prefix_text.len() > 1 && prefix_text.starts_with('0'))
        {
            return Err(err("bad cidr prefix"));
        }
        let prefix: u32 = prefix_text.parse().map_err(|_| err("bad cidr prefix"))?;
        // Validate before the u8 cast: /256 wrapped to /0 and
        // /384 to /128, both passing validation (proof14).
        if prefix > addr.bits() {
            return Err(err("cidr prefix longer than address"));
        }
        let cidr = Cidr {
            addr,
            prefix: prefix as u8,
        };
        cidr.validate()?;
        Ok(cidr)
    }
    fn validate(self) -> Res<()> {
        if self.prefix as u32 > self.addr.bits() {
            return Err(err("cidr prefix longer than address"));
        }
        Ok(())
    }
    fn mask(self) -> u128 {
        let bits = self.addr.bits();
        if self.prefix == 0 {
            0
        } else if bits == 32 {
            (u32::MAX << (32 - self.prefix as u32)) as u128
        } else {
            u128::MAX << (128 - self.prefix as u32)
        }
    }
    /// Masked network (base) address.
    pub fn network(self) -> Res<IpAddr> {
        self.validate()?;
        Ok(IpAddr::from_u128(
            self.addr.is_v6(),
            self.addr.to_u128() & self.mask(),
        ))
    }
    /// Last address in the block (the IPv4 broadcast).
    pub fn last(self) -> Res<IpAddr> {
        self.validate()?;
        let host_mask = if self.addr.bits() == 32 {
            (!self.mask()) & 0xffff_ffff
        } else {
            !self.mask()
        };
        Ok(IpAddr::from_u128(
            self.addr.is_v6(),
            (self.addr.to_u128() & self.mask()) | host_mask,
        ))
    }
    /// Number of addresses, `None` only for IPv6 `/0`
    pub fn address_count(self) -> Res<Option<u128>> {
        self.validate()?;
        let host_bits = self.addr.bits() - self.prefix as u32;
        if host_bits >= 128 {
            Ok(None)
        } else {
            Ok(Some(1u128 << host_bits))
        }
    }
    pub fn contains(self, addr: IpAddr) -> Res<bool> {
        self.validate()?;
        if addr.is_v6() != self.addr.is_v6() {
            return Ok(false);
        }
        Ok(addr.to_u128() & self.mask() == self.addr.to_u128() & self.mask())
    }
    pub fn contains_cidr(self, other: Cidr) -> Res<bool> {
        self.validate()?;
        other.validate()?;
        if other.addr.is_v6() != self.addr.is_v6() || other.prefix < self.prefix {
            return Ok(false);
        }
        self.contains(other.network()?)
    }
    pub fn overlaps(self, other: Cidr) -> Res<bool> {
        self.validate()?;
        other.validate()?;
        if other.addr.is_v6() != self.addr.is_v6() {
            return Ok(false);
        }
        let (a0, a1) = (self.network()?.to_u128(), self.last()?.to_u128());
        let (b0, b1) = (other.network()?.to_u128(), other.last()?.to_u128());
        Ok(a0 <= b1 && b0 <= a1)
    }
    /// Split into subnets of `new_prefix`. The piece count is
    pub fn split(self, new_prefix: u8) -> Res<Vec<Cidr>> {
        self.validate()?;
        if new_prefix < self.prefix || new_prefix as u32 > self.addr.bits() {
            return Err(err("split prefix out of range"));
        }
        let extra = (new_prefix - self.prefix) as u32;
        if extra >= 31 {
            return Err(err("split would produce too many subnets"));
        }
        let count = 1usize << extra;
        if count > MAX_CIDR_PIECES {
            return Err(err("split would produce too many subnets"));
        }
        let base = self.network()?.to_u128();
        // ::/0 split at /0 has 128 host bits; 1 << 128
        // panicked/wrapped. Count is 1 there, so step 0.
        let step = 1u128
            .checked_shl(self.addr.bits() - new_prefix as u32)
            .unwrap_or(0);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let addr = base
                .checked_add(
                    step.checked_mul(i as u128)
                        .ok_or_else(|| err("cidr overflow"))?,
                )
                .ok_or_else(|| err("cidr overflow"))?;
            out.push(Cidr {
                addr: IpAddr::from_u128(self.addr.is_v6(), addr),
                prefix: new_prefix,
            });
        }
        Ok(out)
    }
}
impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Decompose the inclusive range `start..=end` into the
pub fn range_to_cidrs(start: IpAddr, end: IpAddr) -> Res<Vec<Cidr>> {
    if start.is_v6() != end.is_v6() {
        return Err(err("range families differ"));
    }
    let bits = start.bits();
    let (mut lo, hi) = (start.to_u128(), end.to_u128());
    if lo > hi {
        return Err(err("range start after end"));
    }
    let mut out = Vec::new();
    while lo <= hi {
        if out.len() >= MAX_CIDR_PIECES {
            return Err(err("range decomposes into too many blocks"));
        }
        // Largest block aligned at lo...
        let align_bits = if lo == 0 {
            bits
        } else {
            lo.trailing_zeros().min(bits)
        };
        // ...that still fits before hi.
        let remaining = hi - lo; // addresses-1
        let fit_bits = if remaining == u128::MAX {
            128
        } else {
            127 - (remaining + 1).leading_zeros()
        };
        let host_bits = align_bits.min(fit_bits).min(bits);
        out.push(Cidr {
            addr: IpAddr::from_u128(start.is_v6(), lo),
            prefix: (bits - host_bits) as u8,
        });
        if host_bits >= 128 {
            break;
        }
        match lo.checked_add(1u128 << host_bits) {
            Some(next) if next > lo => lo = next,
            _ => break,
        }
    }
    Ok(out)
}

// =====================================================================
// 3. CBOR (RFC 8949)
// =====================================================================

/// Deepest CBOR nesting accepted, either direction.
pub const MAX_CBOR_DEPTH: usize = 64;
/// Most values (nodes) in one CBOR document.
pub const MAX_CBOR_NODES: usize = 100_000;

/// A CBOR data item. `Int` covers the full major-type 0/1
#[derive(Clone, Debug, PartialEq)]
pub enum CborValue {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag(u64, Box<CborValue>),
    Float(f64),
    Bool(bool),
    Null,
    /// Unassigned simple value (major 7, value 0..=19 or
    Simple(u8),
}

// Iterative Drop for the public recursive value types in
// this module: parsers cap depth, but a programmatically
// built deep value must still be droppable without stack
// overflow. (Clone/Debug/PartialEq remain derived; see the
// proof-round notes.)
impl Drop for CborValue {
    fn drop(&mut self) {
        fn take(v: &mut CborValue, stack: &mut Vec<CborValue>) {
            match v {
                CborValue::Array(items) => stack.append(items),
                CborValue::Map(pairs) => {
                    for (k, val) in pairs.drain(..) {
                        stack.push(k);
                        stack.push(val);
                    }
                }
                CborValue::Tag(_, inner) => {
                    stack.push(std::mem::replace(&mut **inner, CborValue::Null));
                }
                _ => {}
            }
        }
        let mut stack = Vec::new();
        take(self, &mut stack);
        while let Some(mut v) = stack.pop() {
            take(&mut v, &mut stack);
        }
    }
}

/// Decode strictness. Default accepts indefinite lengths and
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CborOptions {
    pub strict_canonical: bool,
}

struct CborReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    options: CborOptions,
}
impl<'a> CborReader<'a> {
    fn charge(&mut self) -> Res<()> {
        self.nodes = self
            .nodes
            .checked_add(1)
            .ok_or_else(|| err("cbor node count overflow"))?;
        if self.nodes > MAX_CBOR_NODES {
            return Err(err("cbor document has too many nodes"));
        }
        Ok(())
    }
    fn byte(&mut self) -> Res<u8> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| Leap19Error::at(self.pos, "unexpected end of cbor input"))?;
        self.pos += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        // Length is charged against remaining input before
        // any slice or allocation is made from it.
        if n > self.bytes.len().saturating_sub(self.pos) {
            return Err(Leap19Error::at(self.pos, "cbor item overruns input"));
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }
    /// Read the argument of a head byte. `None` means the
    fn argument(&mut self, info: u8) -> Res<Option<u64>> {
        let value = match info {
            0..=23 => info as u64,
            24 => {
                let v = self.byte()? as u64;
                if self.options.strict_canonical && v < 24 {
                    return Err(err("non-canonical cbor head"));
                }
                v
            }
            25 | 26 | 27 => {
                let width = match info {
                    25 => 2,
                    26 => 4,
                    _ => 8,
                };
                let raw = self.take(width)?;
                let mut v: u64 = 0;
                for b in raw {
                    v = (v << 8) | *b as u64;
                }
                if self.options.strict_canonical {
                    let shortest = if v < 24 {
                        0
                    } else if v <= u8::MAX as u64 {
                        24
                    } else if v <= u16::MAX as u64 {
                        25
                    } else if v <= u32::MAX as u64 {
                        26
                    } else {
                        27
                    };
                    if info != shortest {
                        return Err(err("non-canonical cbor head"));
                    }
                }
                v
            }
            28..=30 => return Err(err("reserved cbor additional information")),
            _ => return Ok(None), // 31: indefinite / break
        };
        Ok(Some(value))
    }
    fn value(&mut self, depth: usize) -> Res<CborValue> {
        if depth > MAX_CBOR_DEPTH {
            return Err(err("cbor nesting too deep"));
        }
        self.charge()?;
        let head_pos = self.pos;
        let head = self.byte()?;
        let major = head >> 5;
        let info = head & 0x1f;
        match major {
            0 => {
                let n = self
                    .argument(info)?
                    .ok_or_else(|| err("indefinite unsigned integer"))?;
                Ok(CborValue::Int(n as i128))
            }
            1 => {
                let n = self
                    .argument(info)?
                    .ok_or_else(|| err("indefinite negative integer"))?;
                Ok(CborValue::Int(-1i128 - n as i128))
            }
            2 | 3 => {
                let is_text = major == 3;
                let mut chunks: Vec<u8> = Vec::new();
                match self.argument(info)? {
                    Some(len) => {
                        let len =
                            usize::try_from(len).map_err(|_| err("cbor string length overflow"))?;
                        chunks.extend_from_slice(self.take(len)?);
                    }
                    None => {
                        if self.options.strict_canonical {
                            return Err(err("indefinite length in canonical cbor"));
                        }
                        loop {
                            let chunk_head_pos = self.pos;
                            let chunk_head = self.byte()?;
                            if chunk_head == 0xff {
                                break;
                            }
                            if chunk_head >> 5 != major {
                                return Err(Leap19Error::at(
                                    chunk_head_pos,
                                    "indefinite cbor chunk has wrong major type",
                                ));
                            }
                            self.charge()?;
                            let len = self
                                .argument(chunk_head & 0x1f)?
                                .ok_or_else(|| err("nested indefinite cbor chunk"))?;
                            let len = usize::try_from(len)
                                .map_err(|_| err("cbor string length overflow"))?;
                            let piece = self.take(len)?;
                            if chunks.len().checked_add(piece.len()).is_none()
                                || chunks.len() + piece.len() > MAX_LEAP19_BYTES
                            {
                                return Err(err("cbor string exceeds cap"));
                            }
                            chunks.extend_from_slice(piece);
                        }
                    }
                }
                if is_text {
                    let text = String::from_utf8(chunks)
                        .map_err(|_| Leap19Error::at(head_pos, "cbor text is not utf-8"))?;
                    Ok(CborValue::Text(text))
                } else {
                    Ok(CborValue::Bytes(chunks))
                }
            }
            4 => {
                let mut items = Vec::new();
                match self.argument(info)? {
                    Some(len) => {
                        // Charged before allocation: a forged
                        // length cannot reserve memory, and
                        // every item costs at least one byte.
                        let len =
                            usize::try_from(len).map_err(|_| err("cbor array length overflow"))?;
                        if len > MAX_CBOR_NODES || len > self.bytes.len() - self.pos {
                            return Err(err("cbor array length exceeds input"));
                        }
                        items.reserve(len.min(1024));
                        for _ in 0..len {
                            items.push(self.value(depth + 1)?);
                        }
                    }
                    None => {
                        if self.options.strict_canonical {
                            return Err(err("indefinite length in canonical cbor"));
                        }
                        while self.bytes.get(self.pos) != Some(&0xff) {
                            if self.pos >= self.bytes.len() {
                                return Err(err("unterminated indefinite cbor array"));
                            }
                            items.push(self.value(depth + 1)?);
                        }
                        self.pos += 1;
                    }
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                let mut pairs: Vec<(CborValue, CborValue)> = Vec::new();
                let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
                let mut prev_key: Option<Vec<u8>> = None;
                let read_pair = |reader: &mut Self,
                                 pairs: &mut Vec<(CborValue, CborValue)>,
                                 seen: &mut std::collections::HashSet<Vec<u8>>,
                                 prev_key: &mut Option<Vec<u8>>|
                 -> Res<()> {
                    let key = reader.value(depth + 1)?;
                    // Duplicate detection by canonical key
                    // encoding, charged to the node budget.
                    let encoded = cbor_encode(&key)?;
                    if reader.options.strict_canonical {
                        // Deterministic ordering (proof20:
                        // strict mode accepted out-of-order
                        // keys its own encoder would sort):
                        // shorter encoding first, then bytewise.
                        if let Some(prev) = prev_key.as_ref() {
                            if (encoded.len(), &encoded) <= (prev.len(), prev) {
                                return Err(err("cbor map keys out of canonical order"));
                            }
                        }
                        *prev_key = Some(encoded.clone());
                    }
                    if !seen.insert(encoded) {
                        return Err(err("duplicate cbor map key"));
                    }
                    let val = reader.value(depth + 1)?;
                    pairs.push((key, val));
                    Ok(())
                };
                match self.argument(info)? {
                    Some(len) => {
                        let len =
                            usize::try_from(len).map_err(|_| err("cbor map length overflow"))?;
                        if len > MAX_CBOR_NODES || len > (self.bytes.len() - self.pos) / 2 {
                            return Err(err("cbor map length exceeds input"));
                        }
                        for _ in 0..len {
                            read_pair(self, &mut pairs, &mut seen, &mut prev_key)?;
                        }
                    }
                    None => {
                        if self.options.strict_canonical {
                            return Err(err("indefinite length in canonical cbor"));
                        }
                        while self.bytes.get(self.pos) != Some(&0xff) {
                            if self.pos >= self.bytes.len() {
                                return Err(err("unterminated indefinite cbor map"));
                            }
                            read_pair(self, &mut pairs, &mut seen, &mut prev_key)?;
                        }
                        self.pos += 1;
                    }
                }
                Ok(CborValue::Map(pairs))
            }
            6 => {
                let tag = self
                    .argument(info)?
                    .ok_or_else(|| err("indefinite cbor tag"))?;
                let inner = self.value(depth + 1)?;
                Ok(CborValue::Tag(tag, Box::new(inner)))
            }
            _ => match info {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                23 => Err(err("cbor undefined value is not supported")),
                24 => {
                    let v = self.byte()?;
                    if v < 32 {
                        return Err(err("reserved cbor simple value"));
                    }
                    Ok(CborValue::Simple(v))
                }
                25 => {
                    let raw = self.take(2)?;
                    let half = u16::from_be_bytes([raw[0], raw[1]]);
                    // Canonical NaN is exactly 0x7e00.
                    if self.options.strict_canonical && half_to_f64(half).is_nan() && half != 0x7e00
                    {
                        return Err(err("non-canonical cbor float"));
                    }
                    Ok(CborValue::Float(half_to_f64(half)))
                }
                26 => {
                    let raw = self.take(4)?;
                    let value = f32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as f64;
                    // Shortest exact form (proof20: strict
                    // mode accepted 1.0 as f32/f64).
                    if self.options.strict_canonical && f64_to_half(value).is_some() {
                        return Err(err("non-canonical cbor float"));
                    }
                    Ok(CborValue::Float(value))
                }
                27 => {
                    let raw = self.take(8)?;
                    let mut buf = [0u8; 8];
                    buf.copy_from_slice(raw);
                    let value = f64::from_be_bytes(buf);
                    if self.options.strict_canonical
                        && (f64_to_half(value).is_some() || (value as f32) as f64 == value)
                    {
                        return Err(err("non-canonical cbor float"));
                    }
                    Ok(CborValue::Float(value))
                }
                31 => Err(Leap19Error::at(head_pos, "unexpected cbor break")),
                0..=19 => Ok(CborValue::Simple(info)),
                _ => Err(err("reserved cbor simple value")),
            },
        }
    }
}

/// Decode exactly one CBOR item; trailing bytes are an error.
pub fn cbor_decode(bytes: &[u8]) -> Res<CborValue> {
    cbor_decode_with(bytes, CborOptions::default())
}
pub fn cbor_decode_with(bytes: &[u8], options: CborOptions) -> Res<CborValue> {
    let (value, consumed) = cbor_decode_prefix_with(bytes, options)?;
    if consumed != bytes.len() {
        return Err(Leap19Error::at(consumed, "trailing bytes after cbor item"));
    }
    Ok(value)
}
pub fn cbor_decode_prefix_with(bytes: &[u8], options: CborOptions) -> Res<(CborValue, usize)> {
    check_len(bytes.len(), MAX_LEAP19_BYTES, "cbor input")?;
    let mut reader = CborReader {
        bytes,
        pos: 0,
        nodes: 0,
        options,
    };
    let value = reader.value(0)?;
    Ok((value, reader.pos))
}

fn half_to_f64(half: u16) -> f64 {
    let sign = if half >> 15 == 1 { -1.0 } else { 1.0 };
    let exp = ((half >> 10) & 0x1f) as i32;
    let frac = (half & 0x3ff) as f64;
    match exp {
        0 => sign * (frac / 1024.0) * 2f64.powi(-14),
        31 => {
            if frac == 0.0 {
                sign * f64::INFINITY
            } else {
                f64::NAN
            }
        }
        _ => sign * (1.0 + frac / 1024.0) * 2f64.powi(exp - 15),
    }
}
fn f64_to_half(value: f64) -> Option<u16> {
    if value.is_nan() {
        return Some(0x7e00);
    }
    let bits = value.to_bits();
    let sign = ((bits >> 48) & 0x8000) as u16;
    if value.is_infinite() {
        return Some(sign | 0x7c00);
    }
    if value == 0.0 {
        return Some(sign);
    }
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    let frac = bits & ((1u64 << 52) - 1);
    if !(-14..=15).contains(&exp) {
        return None;
    }
    if exp == -14 && frac != 0 {
        // Subnormal half: only exact when the f64 mantissa
        // needs no more than 10 fraction bits after shifting.
        let shifted = (1u64 << 52) | frac;
        if shifted & ((1u64 << 43) - 1) != 0 {
            return None;
        }
        return Some(sign | ((shifted >> 43) as u16));
    }
    if frac & ((1u64 << 42) - 1) != 0 {
        return None;
    }
    Some(sign | (((exp + 15) as u16) << 10) | ((frac >> 42) as u16))
}

/// Iteratively validate a (possibly forged) value: depth,
fn validate_cbor(value: &CborValue) -> Res<()> {
    // Charge nodes when pushed, not when popped: a forged
    // root with 100M children otherwise materialises the
    // whole stack before the node cap trips. Aggregate
    // scalar bytes are capped too, so map encoding does not
    // collect tens of GB of encoded keys before failing.
    let mut stack: Vec<(&CborValue, usize)> = vec![(value, 0)];
    let mut nodes = 1usize;
    let mut scalar_bytes = 0usize;
    while let Some((item, depth)) = stack.pop() {
        if depth > MAX_CBOR_DEPTH {
            return Err(err("cbor nesting too deep"));
        }
        match item {
            CborValue::Int(n) => {
                if *n < -(1i128 << 64) || *n > (u64::MAX as i128) {
                    return Err(err("cbor integer out of range"));
                }
            }
            CborValue::Bytes(b) => {
                check_len(b.len(), MAX_LEAP19_BYTES, "cbor bytes")?;
                scalar_bytes = scalar_bytes.saturating_add(b.len());
                if scalar_bytes > MAX_LEAP19_BYTES {
                    return Err(err("cbor scalar bytes over cap"));
                }
            }
            CborValue::Text(t) => {
                check_len(t.len(), MAX_LEAP19_BYTES, "cbor text")?;
                scalar_bytes = scalar_bytes.saturating_add(t.len());
                if scalar_bytes > MAX_LEAP19_BYTES {
                    return Err(err("cbor scalar bytes over cap"));
                }
            }
            CborValue::Array(items) => {
                nodes = nodes.saturating_add(items.len());
                if nodes > MAX_CBOR_NODES {
                    return Err(err("cbor document has too many nodes"));
                }
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            CborValue::Map(pairs) => {
                nodes = nodes.saturating_add(pairs.len().saturating_mul(2));
                if nodes > MAX_CBOR_NODES {
                    return Err(err("cbor document has too many nodes"));
                }
                for (k, v) in pairs {
                    stack.push((k, depth + 1));
                    stack.push((v, depth + 1));
                }
            }
            CborValue::Tag(_, inner) => {
                nodes = nodes.saturating_add(1);
                if nodes > MAX_CBOR_NODES {
                    return Err(err("cbor document has too many nodes"));
                }
                stack.push((inner, depth + 1));
            }
            CborValue::Simple(v) => {
                if (20..32).contains(v) {
                    return Err(err("reserved cbor simple value"));
                }
            }
            CborValue::Float(_) | CborValue::Bool(_) | CborValue::Null => {}
        }
    }
    Ok(())
}

fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) -> Res<()> {
    let base = major << 5;
    let extra = match arg {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    };
    if out.len().checked_add(extra).is_none() || out.len() + extra > MAX_LEAP19_OUTPUT {
        return Err(err("cbor output exceeds cap"));
    }
    match arg {
        0..=23 => out.push(base | arg as u8),
        24..=0xff => {
            out.push(base | 24);
            out.push(arg as u8);
        }
        0x100..=0xffff => {
            out.push(base | 25);
            out.extend_from_slice(&(arg as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(base | 26);
            out.extend_from_slice(&(arg as u32).to_be_bytes());
        }
        _ => {
            out.push(base | 27);
            out.extend_from_slice(&arg.to_be_bytes());
        }
    }
    Ok(())
}
fn write_bytes_capped(out: &mut Vec<u8>, bytes: &[u8]) -> Res<()> {
    if out.len().checked_add(bytes.len()).is_none() || out.len() + bytes.len() > MAX_LEAP19_OUTPUT {
        return Err(err("cbor output exceeds cap"));
    }
    out.extend_from_slice(bytes);
    Ok(())
}
fn encode_cbor_into(value: &CborValue, out: &mut Vec<u8>, depth: usize) -> Res<()> {
    if depth > MAX_CBOR_DEPTH {
        return Err(err("cbor nesting too deep"));
    }
    match value {
        CborValue::Int(n) => {
            if *n >= 0 {
                write_head(out, 0, *n as u64)
            } else {
                write_head(out, 1, (-1i128 - n) as u64)
            }
        }
        CborValue::Bytes(b) => {
            write_head(out, 2, b.len() as u64)?;
            write_bytes_capped(out, b)
        }
        CborValue::Text(t) => {
            write_head(out, 3, t.len() as u64)?;
            write_bytes_capped(out, t.as_bytes())
        }
        CborValue::Array(items) => {
            write_head(out, 4, items.len() as u64)?;
            for item in items {
                encode_cbor_into(item, out, depth + 1)?;
            }
            Ok(())
        }
        CborValue::Map(pairs) => {
            // Canonical: keys sorted by their encoded form
            // (bytewise, shorter-first per RFC 8949 §4.2.1
            // core deterministic ordering), duplicates refused.
            let mut encoded: Vec<(Vec<u8>, &CborValue)> = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                let mut key_bytes = Vec::new();
                encode_cbor_into(k, &mut key_bytes, depth + 1)?;
                encoded.push((key_bytes, v));
            }
            encoded.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            for window in encoded.windows(2) {
                if window[0].0 == window[1].0 {
                    return Err(err("duplicate cbor map key"));
                }
            }
            write_head(out, 5, pairs.len() as u64)?;
            for (key_bytes, v) in encoded {
                write_bytes_capped(out, &key_bytes)?;
                encode_cbor_into(v, out, depth + 1)?;
            }
            Ok(())
        }
        CborValue::Tag(tag, inner) => {
            write_head(out, 6, *tag)?;
            encode_cbor_into(inner, out, depth + 1)
        }
        CborValue::Float(f) => {
            // Shortest exact form: half, then single, then
            // double. NaN canonicalizes to 0xf97e00.
            if let Some(half) = f64_to_half(*f) {
                write_bytes_capped(out, &[0xf9])?;
                write_bytes_capped(out, &half.to_be_bytes())
            } else if (*f as f32) as f64 == *f {
                write_bytes_capped(out, &[0xfa])?;
                write_bytes_capped(out, &(*f as f32).to_be_bytes())
            } else {
                write_bytes_capped(out, &[0xfb])?;
                write_bytes_capped(out, &f.to_be_bytes())
            }
        }
        CborValue::Bool(b) => write_bytes_capped(out, &[if *b { 0xf5 } else { 0xf4 }]),
        CborValue::Null => write_bytes_capped(out, &[0xf6]),
        CborValue::Simple(v) => {
            if *v < 24 {
                write_bytes_capped(out, &[0xe0 | v])
            } else {
                write_bytes_capped(out, &[0xf8, *v])
            }
        }
    }
}
/// Canonically encode a CBOR value (deterministic encoding,
pub fn cbor_encode(value: &CborValue) -> Res<Vec<u8>> {
    validate_cbor(value)?;
    let mut out = Vec::new();
    encode_cbor_into(value, &mut out, 0)?;
    Ok(out)
}

// =====================================================================
// 4. HTTP messages and MIME
// =====================================================================

/// Most headers one HTTP message / MIME part may carry.
pub const MAX_HTTP_HEADERS: usize = 256;
/// Longest single header line (name + value).
pub const MAX_HTTP_HEADER_LINE: usize = 8192;
/// Most parts in one multipart body.
pub const MAX_MIME_PARTS: usize = 256;

/// Whether an HTTP message is a request or a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpKind {
    Request {
        method: String,
        target: String,
        version: (u8, u8),
    },
    Response {
        version: (u8, u8),
        status: u16,
        reason: String,
    },
}

/// A parsed HTTP/1.x message. Headers keep wire order and
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpMessage {
    pub kind: HttpKind,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub trailers: Vec<(String, String)>,
}
impl HttpMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}
fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(is_token_char)
}

/// Read one CRLF-terminated line. Bare LF is refused (a
fn read_crlf_line<'a>(bytes: &'a [u8], pos: &mut usize) -> Res<&'a [u8]> {
    let start = *pos;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    let line = &bytes[start..i];
                    *pos = i + 2;
                    return Ok(line);
                }
                return Err(Leap19Error::at(i, "bare CR in http message"));
            }
            b'\n' => return Err(Leap19Error::at(i, "bare LF in http message")),
            _ => i += 1,
        }
        if i - start > MAX_HTTP_HEADER_LINE {
            return Err(Leap19Error::at(start, "http line too long"));
        }
    }
    Err(Leap19Error::at(start, "unterminated http line"))
}
fn header_text(line: &[u8]) -> Res<&str> {
    // Header bytes must be visible ASCII / obs-text-free:
    // control bytes (including NUL and DEL) are refused.
    for (i, b) in line.iter().enumerate() {
        if (*b < 0x20 && *b != b'\t') || *b == 0x7f {
            return Err(Leap19Error::at(i, "control byte in http header"));
        }
    }
    std::str::from_utf8(line).map_err(|_| err("http header is not utf-8"))
}
fn parse_header_block(
    bytes: &[u8],
    pos: &mut usize,
    stop_at_empty: bool,
) -> Res<Vec<(String, String)>> {
    let mut headers = Vec::new();
    loop {
        let line_start = *pos;
        let line = read_crlf_line(bytes, pos)?;
        if line.is_empty() {
            if stop_at_empty {
                return Ok(headers);
            }
            return Err(Leap19Error::at(line_start, "unexpected empty http line"));
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(Leap19Error::at(line_start, "obs-fold http header refused"));
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(err("too many http headers"));
        }
        let text = header_text(line)?;
        let (name, value) = text
            .split_once(':')
            .ok_or_else(|| Leap19Error::at(line_start, "http header without colon"))?;
        if !is_token(name) {
            return Err(Leap19Error::at(line_start, "bad http header name"));
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        headers.push((name.to_string(), value.to_string()));
    }
}
fn parse_version(text: &str) -> Res<(u8, u8)> {
    let rest = text
        .strip_prefix("HTTP/")
        .ok_or_else(|| err("bad http version"))?;
    let (major, minor) = rest
        .split_once('.')
        .ok_or_else(|| err("bad http version"))?;
    if major.len() != 1 || minor.len() != 1 {
        return Err(err("bad http version"));
    }
    let major = major.parse::<u8>().map_err(|_| err("bad http version"))?;
    let minor = minor.parse::<u8>().map_err(|_| err("bad http version"))?;
    if major != 1 {
        return Err(err("only http/1.x is supported"));
    }
    Ok((major, minor))
}

/// Parse one HTTP/1.x request or response from `bytes`,
pub fn parse_http_message(bytes: &[u8]) -> Res<(HttpMessage, usize)> {
    check_len(bytes.len(), MAX_LEAP19_BYTES, "http message")?;
    let mut pos = 0usize;
    let start_line = header_text(read_crlf_line(bytes, &mut pos)?)?.to_string();
    let kind = if let Some(rest) = start_line.strip_prefix("HTTP/") {
        let _ = rest;
        let mut parts = start_line.splitn(3, ' ');
        let version = parse_version(parts.next().unwrap_or(""))?;
        let status_text = parts.next().ok_or_else(|| err("bad http status line"))?;
        if status_text.len() != 3 || !status_text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err("bad http status code"));
        }
        let status: u16 = status_text.parse().map_err(|_| err("bad http status"))?;
        if !(100..=599).contains(&status) {
            return Err(err("http status out of range"));
        }
        HttpKind::Response {
            version,
            status,
            reason: parts.next().unwrap_or("").to_string(),
        }
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next().unwrap_or("");
        let target = parts.next().ok_or_else(|| err("bad http request line"))?;
        let version_text = parts.next().ok_or_else(|| err("bad http request line"))?;
        if parts.next().is_some() || !is_token(method) {
            return Err(err("bad http request line"));
        }
        if target.is_empty()
            || target.len() > 8192
            || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(err("bad http request target"));
        }
        HttpKind::Request {
            method: method.to_string(),
            target: target.to_string(),
            version: parse_version(version_text)?,
        }
    };
    let headers = parse_header_block(bytes, &mut pos, true)?;

    // --- Body framing, smuggling-strict. ---
    let mut content_lengths: Vec<usize> = Vec::new();
    let mut transfer_encodings: Vec<String> = Vec::new();
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("content-length") {
            for piece in value.split(',') {
                let piece = piece.trim();
                if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(err("bad content-length"));
                }
                // Checked parse: a 30-digit length errors
                // instead of wrapping.
                let n: usize = piece.parse().map_err(|_| err("content-length overflow"))?;
                content_lengths.push(n);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            for piece in value.split(',') {
                transfer_encodings.push(piece.trim().to_ascii_lowercase());
            }
        }
    }
    if content_lengths.windows(2).any(|w| w[0] != w[1]) {
        return Err(err("conflicting content-length headers"));
    }
    let chunked = transfer_encodings.last().map(|s| s.as_str()) == Some("chunked");
    if !transfer_encodings.is_empty() && !chunked {
        return Err(err("unsupported transfer-encoding"));
    }
    if chunked && transfer_encodings.len() > 1 {
        // Codings before the final chunked (gzip, chunked)
        // are not decoded here; presenting the still-coded
        // bytes as the body was false-ready (proof14).
        return Err(err("unsupported transfer-encoding before chunked"));
    }
    if chunked && !content_lengths.is_empty() {
        return Err(err(
            "content-length with chunked encoding refused (smuggling risk)",
        ));
    }
    let no_body_status = matches!(
        &kind,
        HttpKind::Response { status, .. } if (100..200).contains(status) || *status == 204 || *status == 304
    );
    let mut trailers = Vec::new();
    let body: Vec<u8>;
    if no_body_status {
        if content_lengths.first().copied().unwrap_or(0) > 0 {
            return Err(err("bodyless http status carries content-length"));
        }
        if chunked {
            // Leaving the chunks unconsumed hands them to the
            // next-message parser (smuggling shape, proof14).
            return Err(err("bodyless http status carries chunked body"));
        }
        body = Vec::new();
    } else if chunked {
        let mut decoded = Vec::new();
        loop {
            let line = header_text(read_crlf_line(bytes, &mut pos)?)?.to_string();
            let size_text = line.split(';').next().unwrap_or("").trim();
            if size_text.is_empty()
                || size_text.len() > 16
                || !size_text.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(err("bad http chunk size"));
            }
            let size = usize::from_str_radix(size_text, 16)
                .map_err(|_| err("http chunk size overflow"))?;
            if size == 0 {
                trailers = parse_header_block(bytes, &mut pos, true)?;
                break;
            }
            // Charged before copying.
            if decoded.len().checked_add(size).is_none() || decoded.len() + size > MAX_LEAP19_BYTES
            {
                return Err(err("http body exceeds cap"));
            }
            if pos.checked_add(size + 2).is_none() || pos + size + 2 > bytes.len() {
                return Err(err("http chunk overruns input"));
            }
            decoded.extend_from_slice(&bytes[pos..pos + size]);
            if &bytes[pos + size..pos + size + 2] != b"\r\n" {
                return Err(err("http chunk not CRLF terminated"));
            }
            pos += size + 2;
        }
        body = decoded;
    } else if let Some(&len) = content_lengths.first() {
        if len > MAX_LEAP19_BYTES {
            return Err(err("http body exceeds cap"));
        }
        if pos.checked_add(len).is_none() || pos + len > bytes.len() {
            return Err(err("http body overruns input"));
        }
        body = bytes[pos..pos + len].to_vec();
        pos += len;
    } else if matches!(kind, HttpKind::Response { .. }) {
        // Close-delimited response body: the rest of input.
        body = bytes[pos..].to_vec();
        pos = bytes.len();
    } else {
        body = Vec::new();
    }
    Ok((
        HttpMessage {
            kind,
            headers,
            body,
            trailers,
        },
        pos,
    ))
}

/// Serialize a message with Content-Length framing. Forged
pub fn serialize_http_message(message: &HttpMessage) -> Res<Vec<u8>> {
    if message.headers.len() > MAX_HTTP_HEADERS || message.trailers.len() > MAX_HTTP_HEADERS {
        return Err(err("too many http headers"));
    }
    let bodyless = matches!(
        &message.kind,
        HttpKind::Response { status, .. }
            if (100..200).contains(status) || *status == 204 || *status == 304
    );
    if bodyless && (!message.body.is_empty() || !message.trailers.is_empty()) {
        return Err(err("bodyless http status carries a body"));
    }
    for (name, value) in &message.trailers {
        // Match the parser's per-line framing cap (name +
        // ": " + value), or the serializer emits lines its
        // own parser rejects (proof19).
        if !is_token(name)
            || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            // Parser trims values (proof20): emitting a
            // padded value lost bytes on round-trip.
            || value.starts_with([' ', '\t'])
            || value.ends_with([' ', '\t'])
            || name.len().saturating_add(value.len()).saturating_add(2) > MAX_HTTP_HEADER_LINE
        {
            return Err(err("bad http trailer"));
        }
    }
    check_len(message.body.len(), MAX_LEAP19_BYTES, "http body")?;
    let mut out = String::new();
    match &message.kind {
        HttpKind::Request {
            method,
            target,
            version,
        } => {
            if !is_token(method)
                || target.is_empty()
                || target.len() > 8192
                // The whole start line must fit the parser's
                // per-line cap, not just the target.
                || method
                    .len()
                    .saturating_add(target.len())
                    .saturating_add(10)
                    > MAX_HTTP_HEADER_LINE
                || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
                || version.0 != 1
                || version.1 > 9
            {
                return Err(err("bad http request line"));
            }
            push_capped(
                &mut out,
                &format!("{method} {target} HTTP/{}.{}\r\n", version.0, version.1),
            )?;
        }
        HttpKind::Response {
            version,
            status,
            reason,
        } => {
            if version.0 != 1
                || version.1 > 9
                || !(100..=599).contains(status)
                || reason.len().saturating_add(13) > MAX_HTTP_HEADER_LINE
                || reason.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(err("bad http status line"));
            }
            push_capped(
                &mut out,
                &format!("HTTP/{}.{} {status} {reason}\r\n", version.0, version.1),
            )?;
        }
    }
    for (name, value) in &message.headers {
        if !is_token(name)
            || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            || value.starts_with([' ', '\t'])
            || value.ends_with([' ', '\t'])
            || name.len().saturating_add(value.len()).saturating_add(2) > MAX_HTTP_HEADER_LINE
        {
            return Err(err("bad http header"));
        }
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue; // framing is regenerated below
        }
        push_capped(&mut out, &format!("{name}: {value}\r\n"))?;
    }
    // Trailers only exist in chunked framing: silently
    // dropping them under Content-Length lost data on
    // round-trip (proof14), so their presence selects
    // chunked framing and they are emitted after the
    // terminating chunk.
    let chunked = !message.trailers.is_empty();
    if chunked {
        push_capped(&mut out, "Transfer-Encoding: chunked\r\n\r\n")?;
    } else {
        push_capped(
            &mut out,
            &format!("Content-Length: {}\r\n\r\n", message.body.len()),
        )?;
    }
    let mut bytes = out.into_bytes();
    if bytes.len().checked_add(message.body.len()).is_none()
        || bytes.len() + message.body.len() > MAX_LEAP19_OUTPUT
    {
        return Err(err("http output exceeds cap"));
    }
    if chunked {
        if !message.body.is_empty() {
            bytes.extend_from_slice(format!("{:x}\r\n", message.body.len()).as_bytes());
            bytes.extend_from_slice(&message.body);
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend_from_slice(b"0\r\n");
        for (name, value) in &message.trailers {
            bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
            if bytes.len() > MAX_LEAP19_OUTPUT {
                return Err(err("http output exceeds cap"));
            }
        }
        bytes.extend_from_slice(b"\r\n");
    } else {
        bytes.extend_from_slice(&message.body);
    }
    Ok(bytes)
}

/// A parsed `Content-Type` (or similar) header value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentType {
    pub mime: String,
    pub params: Vec<(String, String)>,
}
impl ContentType {
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}
/// Parse `type/subtype; name=value; name="quoted value"`.
pub fn parse_content_type(value: &str) -> Res<ContentType> {
    check_len(value.len(), MAX_HTTP_HEADER_LINE, "content-type")?;
    let mut segments = split_header_params(value)?;
    if segments.is_empty() {
        return Err(err("empty content-type"));
    }
    let mime = segments.remove(0).trim().to_ascii_lowercase();
    let (ty, sub) = mime
        .split_once('/')
        .ok_or_else(|| err("content-type needs type/subtype"))?;
    if !is_token(ty) || !is_token(sub) {
        return Err(err("bad content-type mime"));
    }
    let mut params = Vec::new();
    for segment in segments {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        if params.len() >= 64 {
            return Err(err("too many content-type parameters"));
        }
        let (name, raw) = segment
            .split_once('=')
            .ok_or_else(|| err("content-type parameter without ="))?;
        let name = name.trim().to_ascii_lowercase();
        if !is_token(&name) {
            return Err(err("bad content-type parameter name"));
        }
        let raw = raw.trim();
        let value = if let Some(quoted) = raw.strip_prefix('"') {
            let inner = quoted
                .strip_suffix('"')
                .ok_or_else(|| err("unterminated quoted parameter"))?;
            let mut unescaped = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    let next = chars
                        .next()
                        .ok_or_else(|| err("dangling parameter escape"))?;
                    unescaped.push(next);
                } else {
                    unescaped.push(c);
                }
            }
            unescaped
        } else {
            if !is_token(raw) {
                return Err(err("bad content-type parameter value"));
            }
            raw.to_string()
        };
        params.push((name, value));
    }
    Ok(ContentType { mime, params })
}
fn split_header_params(value: &str) -> Res<Vec<String>> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quotes => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            ';' if !in_quotes => {
                segments.push(std::mem::take(&mut current));
                if segments.len() > 65 {
                    return Err(err("too many header parameters"));
                }
            }
            _ => current.push(c),
        }
    }
    if in_quotes {
        return Err(err("unterminated quoted parameter"));
    }
    segments.push(current);
    Ok(segments)
}

/// One part of a multipart body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MimePart {
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl MimePart {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}
fn validate_boundary(boundary: &str) -> Res<()> {
    if boundary.is_empty() || boundary.len() > 70 {
        return Err(err("mime boundary length out of range"));
    }
    // RFC 2046 bchars; a trailing space is not allowed.
    if boundary.ends_with(' ')
        || !boundary.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'\''
                        | b'('
                        | b')'
                        | b'+'
                        | b'_'
                        | b','
                        | b'-'
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b'?'
                        | b' '
                )
        })
    {
        return Err(err("bad mime boundary characters"));
    }
    Ok(())
}
/// Parse a `multipart/*` body. Preamble and epilogue are
pub fn parse_multipart(body: &[u8], boundary: &str) -> Res<Vec<MimePart>> {
    check_len(body.len(), MAX_LEAP19_BYTES, "multipart body")?;
    validate_boundary(boundary)?;
    let delimiter = format!("--{boundary}");
    let delim = delimiter.as_bytes();
    // Find delimiter line starts: offset of "--boundary"
    // where it begins the input or follows CRLF/LF, and is
    // followed by CRLF, LF, "--", or transport padding.
    let mut marks: Vec<(usize, usize, bool)> = Vec::new(); // (line_start, after_delim, closing)
    let mut i = 0usize;
    while i + delim.len() <= body.len() {
        let at_line_start = i == 0 || body[i - 1] == b'\n';
        if at_line_start && &body[i..i + delim.len()] == delim {
            let mut j = i + delim.len();
            let closing = body[j..].starts_with(b"--");
            if closing {
                j += 2;
            }
            // Transport padding (spaces/tabs) then CRLF/LF/EOF.
            let mut k = j;
            while k < body.len() && (body[k] == b' ' || body[k] == b'\t') {
                k += 1;
            }
            if k >= body.len()
                || body[k] == b'\n'
                || (body[k] == b'\r' && body.get(k + 1) == Some(&b'\n'))
            {
                let after = if k >= body.len() {
                    k
                } else if body[k] == b'\n' {
                    k + 1
                } else {
                    k + 2
                };
                marks.push((i, after, closing));
                if marks.len() > MAX_MIME_PARTS + 1 {
                    return Err(err("too many multipart parts"));
                }
                i = after;
                if closing {
                    break;
                }
                continue;
            }
        }
        i += 1;
    }
    if marks.is_empty() || !marks.last().map(|m| m.2).unwrap_or(false) {
        return Err(err("multipart closing boundary not found"));
    }
    let mut parts = Vec::new();
    for window in marks.windows(2) {
        let (_, content_start, _) = window[0];
        let (next_line_start, _, _) = window[1];
        // Part content ends before the CRLF preceding the
        // next delimiter.
        let mut content_end = next_line_start;
        if content_end >= 2 && &body[content_end - 2..content_end] == b"\r\n" {
            content_end -= 2;
        } else if content_end >= 1 && body[content_end - 1] == b'\n' {
            content_end -= 1;
        }
        if content_end < content_start {
            return Err(err("malformed multipart part"));
        }
        let segment = &body[content_start..content_end];
        // Headers end at a blank line; a part with no blank
        // line is all body with no headers only if it has no
        // header-shaped first line — keep it simple and
        // require the separator when a colon line leads.
        let (headers, part_body) = split_mime_part(segment)?;
        parts.push(MimePart {
            headers,
            body: part_body.to_vec(),
        });
    }
    Ok(parts)
}
fn split_mime_part(segment: &[u8]) -> Res<(Vec<(String, String)>, &[u8])> {
    // Find the blank line (CRLFCRLF or LFLF).
    let mut split: Option<(usize, usize)> = None;
    let mut i = 0usize;
    while i < segment.len() {
        if segment[i..].starts_with(b"\r\n\r\n") {
            split = Some((i, i + 4));
            break;
        }
        if segment[i..].starts_with(b"\n\n") {
            split = Some((i, i + 2));
            break;
        }
        i += 1;
    }
    match split {
        None => Ok((Vec::new(), segment)),
        Some((head_end, body_start)) => {
            let head = std::str::from_utf8(&segment[..head_end])
                .map_err(|_| err("mime part headers are not utf-8"))?;
            let mut headers = Vec::new();
            for line in head.lines() {
                if line.starts_with(' ') || line.starts_with('\t') {
                    // Unfold continuation lines (MIME allows
                    // what HTTP now refuses).
                    let last: &mut (String, String) = headers
                        .last_mut()
                        .ok_or_else(|| err("mime continuation without header"))?;
                    last.1.push(' ');
                    last.1.push_str(line.trim());
                    continue;
                }
                if headers.len() >= MAX_HTTP_HEADERS {
                    return Err(err("too many mime headers"));
                }
                let (name, value) = line
                    .split_once(':')
                    .ok_or_else(|| err("mime header without colon"))?;
                if !is_token(name.trim()) {
                    return Err(err("bad mime header name"));
                }
                headers.push((name.trim().to_string(), value.trim().to_string()));
            }
            Ok((headers, &segment[body_start..]))
        }
    }
}

/// Decode quoted-printable (RFC 2045): `=XX` hex and soft
pub fn quoted_printable_decode(text: &str) -> Res<Vec<u8>> {
    check_len(text.len(), MAX_LEAP19_BYTES, "quoted-printable input")?;
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if bytes[i..].starts_with(b"=\r\n") {
                i += 3;
            } else if bytes[i..].starts_with(b"=\n") {
                i += 2;
            } else if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let hex = &text[i + 1..i + 3];
                out.push(u8::from_str_radix(hex, 16).map_err(|_| err("bad qp hex"))?);
                i += 3;
            } else {
                return Err(Leap19Error::at(i, "bad quoted-printable escape"));
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

// =====================================================================
// 5. Markdown subset: parser and HTML renderer
// =====================================================================

/// Most lines one Markdown document may carry.
pub const MAX_MD_LINES: usize = 50_000;
/// Most blocks (all nesting levels) in one document.
pub const MAX_MD_BLOCKS: usize = 20_000;
/// Most block+inline nodes one render walks (forged trees).
pub const MAX_MD_NODES: usize = 1_000_000;
/// Deepest block-quote/list nesting.
pub const MAX_MD_DEPTH: usize = 16;
/// Deepest inline nesting (emphasis inside links inside ...).
pub const MAX_MD_INLINE_DEPTH: usize = 32;

/// Inline Markdown node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MdInline {
    Text(String),
    Code(String),
    Emph(Vec<MdInline>),
    Strong(Vec<MdInline>),
    Strikethrough(Vec<MdInline>),
    Link {
        dest: String,
        title: Option<String>,
        children: Vec<MdInline>,
    },
    Image {
        dest: String,
        title: Option<String>,
        alt: String,
    },
    SoftBreak,
    HardBreak,
}

/// One list item; `checked` is `Some` for task-list items.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdListItem {
    pub checked: Option<bool>,
    pub blocks: Vec<MdBlock>,
}

/// Table column alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MdAlign {
    None,
    Left,
    Center,
    Right,
}

/// Block Markdown node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MdBlock {
    Heading {
        level: u8,
        inline: Vec<MdInline>,
    },
    Paragraph(Vec<MdInline>),
    CodeBlock {
        info: String,
        code: String,
    },
    BlockQuote(Vec<MdBlock>),
    List {
        ordered: bool,
        start: u64,
        items: Vec<MdListItem>,
    },
    Table {
        align: Vec<MdAlign>,
        header: Vec<Vec<MdInline>>,
        rows: Vec<Vec<Vec<MdInline>>>,
    },
    ThematicBreak,
    /// Raw HTML, rendered escaped (never passed through).
    HtmlBlock(String),
}

impl Drop for MdInline {
    fn drop(&mut self) {
        fn take(v: &mut MdInline, stack: &mut Vec<MdInline>) {
            match v {
                MdInline::Emph(children)
                | MdInline::Strong(children)
                | MdInline::Strikethrough(children)
                | MdInline::Link { children, .. } => stack.append(children),
                _ => {}
            }
        }
        let mut stack = Vec::new();
        take(self, &mut stack);
        while let Some(mut v) = stack.pop() {
            take(&mut v, &mut stack);
        }
    }
}
impl Drop for MdBlock {
    fn drop(&mut self) {
        fn take(v: &mut MdBlock, blocks: &mut Vec<MdBlock>, inlines: &mut Vec<MdInline>) {
            match v {
                MdBlock::Heading { inline, .. } | MdBlock::Paragraph(inline) => {
                    inlines.append(inline)
                }
                MdBlock::BlockQuote(children) => blocks.append(children),
                MdBlock::List { items, .. } => {
                    for item in items.drain(..) {
                        blocks.extend(item.blocks);
                    }
                }
                MdBlock::Table { header, rows, .. } => {
                    for cell in header.drain(..) {
                        inlines.extend(cell);
                    }
                    for row in rows.drain(..) {
                        for cell in row {
                            inlines.extend(cell);
                        }
                    }
                }
                _ => {}
            }
        }
        let (mut blocks, mut inlines) = (Vec::new(), Vec::new());
        take(self, &mut blocks, &mut inlines);
        while let Some(mut v) = blocks.pop() {
            take(&mut v, &mut blocks, &mut inlines);
        }
        // Inline children drain through MdInline's own Drop.
        drop(inlines);
    }
}

type LinkRefs = HashMap<String, (String, Option<String>)>;

fn normalize_label(label: &str) -> String {
    label
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}
/// Parse `[label]: dest "title"` (also `'title'`, `(title)`,
fn parse_link_definition(line: &str) -> Option<(String, String, Option<String>)> {
    // Measure indent on the original line (proof20: the
    // check ran after trim_start, so it was always 0 and
    // 4-space-indented definitions registered). A leading
    // tab is an indented code block too.
    let indent = line.len() - line.trim_start_matches(' ').len();
    if indent > 3 || line.starts_with('\t') {
        return None;
    }
    let line = line.trim_start();
    let rest = line.strip_prefix('[')?;
    let close = rest.find("]:")?;
    let label = &rest[..close];
    if label.is_empty() || label.len() > 999 {
        return None;
    }
    let after = rest[close + 2..].trim_start();
    let (dest, tail) = if let Some(angle) = after.strip_prefix('<') {
        let end = angle.find('>')?;
        (angle[..end].to_string(), angle[end + 1..].trim())
    } else {
        match after.find(char::is_whitespace) {
            Some(idx) => (after[..idx].to_string(), after[idx..].trim()),
            None => (after.to_string(), ""),
        }
    };
    if dest.is_empty() || dest.len() > 2048 {
        return None;
    }
    let title = if tail.is_empty() {
        None
    } else if (tail.starts_with('"') && tail.ends_with('"') && tail.len() >= 2)
        || (tail.starts_with('\'') && tail.ends_with('\'') && tail.len() >= 2)
        || (tail.starts_with('(') && tail.ends_with(')') && tail.len() >= 2)
    {
        Some(tail[1..tail.len() - 1].to_string())
    } else {
        return None;
    };
    Some((normalize_label(label), dest, title))
}

fn decode_entity(entity: &str) -> Option<String> {
    // `entity` includes the surrounding & and ;
    let inner = entity.strip_prefix('&')?.strip_suffix(';')?;
    if let Some(hex) = inner
        .strip_prefix("#x")
        .or_else(|| inner.strip_prefix("#X"))
    {
        let n = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(n).map(|c| c.to_string());
    }
    if let Some(dec) = inner.strip_prefix('#') {
        let n: u32 = dec.parse().ok()?;
        return char::from_u32(n).map(|c| c.to_string());
    }
    let c = match inner {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => '\u{00a0}',
        "copy" => '©',
        _ => return None,
    };
    Some(c.to_string())
}

/// Longest link label / reference label accepted. Past
/// this the `[` is literal text.
const MAX_MD_LABEL_BYTES: usize = 16 * 1024;
/// Longest code-span / emphasis content scanned for a closer.
const MAX_MD_SPAN_BYTES: usize = 64 * 1024;

/// Matching `]` for every `[` in `text`, in one stack pass
/// (escapes and code spans skipped, mirroring inline
/// parsing). Scanning forward from each `[` for its closer
/// was quadratic on bracket floods, cap or no cap.
fn bracket_matches(text: &str) -> HashMap<usize, usize> {
    let bytes = text.as_bytes();
    // Backtick runs by length, for O(log n) code-span skips.
    let mut runs_by_len: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            runs_by_len.entry(i - start).or_default().push((start, i));
        } else {
            i += 1;
        }
    }
    let mut matches: HashMap<usize, usize> = HashMap::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'`' => {
                let start = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                let run = i - start;
                let closing = runs_by_len.get(&run).and_then(|runs| {
                    let idx = runs.partition_point(|&(s, _)| s < i);
                    runs.get(idx).copied()
                });
                match closing {
                    Some((cs, ce)) if cs - i <= MAX_MD_SPAN_BYTES => i = ce,
                    _ => {}
                }
            }
            b'[' => {
                stack.push(i);
                i += 1;
            }
            b']' => {
                if let Some(open) = stack.pop() {
                    matches.insert(open, i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    matches
}
/// Parse `(dest "title")` at the start of `text` (which must
fn parse_link_destination(text: &str) -> Option<(String, Option<String>, usize)> {
    let inner = text.strip_prefix('(')?;
    let mut depth = 1usize;
    let mut end = None;
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    // Content over 4096 is rejected below; do not scan an
    // unbounded tail looking for the closing paren first.
    while i < bytes.len().min(8192) {
        match bytes[i] {
            b'\\' => i += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let end = end?;
    let content = inner[..end].trim();
    if content.len() > 4096 {
        return None;
    }
    let (dest, tail) = if let Some(angle) = content.strip_prefix('<') {
        let close = angle.find('>')?;
        (angle[..close].to_string(), angle[close + 1..].trim())
    } else {
        match content.find(char::is_whitespace) {
            Some(idx) => (content[..idx].to_string(), content[idx..].trim()),
            None => (content.to_string(), ""),
        }
    };
    if dest.len() > 2048 {
        return None;
    }
    let title = if tail.is_empty() {
        None
    } else if tail.len() >= 2
        && ((tail.starts_with('"') && tail.ends_with('"'))
            || (tail.starts_with('\'') && tail.ends_with('\''))
            || (tail.starts_with('(') && tail.ends_with(')')))
    {
        Some(tail[1..tail.len() - 1].to_string())
    } else {
        return None;
    };
    Some((dest, title, end + 2))
}

fn parse_inline(text: &str, refs: &LinkRefs, depth: usize) -> Res<Vec<MdInline>> {
    if depth > MAX_MD_INLINE_DEPTH {
        return Err(err("markdown inline nesting too deep"));
    }
    let mut out: Vec<MdInline> = Vec::new();
    let mut buf = String::new();
    let matches = bracket_matches(text);
    // Next '>' at or after the scan position, cached so a
    // '<' flood does not rescan its autolink window per '<'.
    let mut next_gt: Option<usize> = None;
    let mut gt_exhausted = false;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    macro_rules! flush {
        () => {
            if !buf.is_empty() {
                out.push(MdInline::Text(std::mem::take(&mut buf)));
            }
        };
    }
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\\' if i + 1 < bytes.len() && bytes[i + 1].is_ascii_punctuation() => {
                buf.push(bytes[i + 1] as char);
                i += 2;
            }
            b'\n' => {
                // Two trailing spaces before the newline were
                // buffered as text; convert to a hard break.
                let hard = buf.ends_with("  ");
                if hard {
                    while buf.ends_with(' ') {
                        buf.pop();
                    }
                }
                flush!();
                out.push(if hard {
                    MdInline::HardBreak
                } else {
                    MdInline::SoftBreak
                });
                i += 1;
            }
            b'`' => {
                let run_start = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                let run = i - run_start;
                // Find an equal-length closing run (bounded
                // scan; unclosed runs rescanned to EOF each).
                let limit = bytes.len().min(i.saturating_add(MAX_MD_SPAN_BYTES));
                let mut j = i;
                let mut close: Option<(usize, usize)> = None;
                while j < limit {
                    if bytes[j] == b'`' {
                        let s = j;
                        while j < limit && bytes[j] == b'`' {
                            j += 1;
                        }
                        if j - s == run {
                            close = Some((s, j));
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                match close {
                    Some((cs, ce)) => {
                        flush!();
                        let mut code = text[i..cs].replace('\n', " ");
                        if code.len() > 2
                            && code.starts_with(' ')
                            && code.ends_with(' ')
                            && code.trim() != ""
                        {
                            code = code[1..code.len() - 1].to_string();
                        }
                        out.push(MdInline::Code(code));
                        i = ce;
                    }
                    None => {
                        buf.push_str(&text[run_start..i]);
                    }
                }
            }
            b'!' if bytes.get(i + 1) == Some(&b'[') => {
                match parse_link_like(text, i + 1, refs, &matches)? {
                    Some((dest, title, label, consumed)) => {
                        flush!();
                        out.push(MdInline::Image {
                            dest,
                            title,
                            alt: label,
                        });
                        i += 1 + consumed;
                    }
                    None => {
                        buf.push('!');
                        i += 1;
                    }
                }
            }
            b'[' => match parse_link_like(text, i, refs, &matches)? {
                Some((dest, title, label, consumed)) => {
                    flush!();
                    let children = parse_inline(&label, refs, depth + 1)?;
                    out.push(MdInline::Link {
                        dest,
                        title,
                        children,
                    });
                    i += consumed;
                }
                None => {
                    buf.push('[');
                    i += 1;
                }
            },
            b'<' => {
                // Autolink <scheme:...> or <email>, else text.
                let rest = &text[i..];
                let mut handled = false;
                // Autolink bodies over 2048 bytes are rejected
                // below. The next '>' is cached across '<'
                // positions so floods stay linear.
                if next_gt.is_none_or(|g| g < i) && !gt_exhausted {
                    next_gt = text[i..].find('>').map(|rel| i + rel);
                    gt_exhausted = next_gt.is_none();
                }
                let end = next_gt.filter(|&g| g - i <= 2050).map(|g| g - i);
                if let Some(end) = end {
                    let inside = &rest[1..end];
                    if !inside.contains(char::is_whitespace) && inside.len() <= 2048 {
                        if let Some(colon) = inside.find(':') {
                            let scheme = &inside[..colon];
                            if scheme.len() >= 2
                                && scheme.len() <= 32
                                && scheme.bytes().all(|c| {
                                    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')
                                })
                                && scheme.as_bytes()[0].is_ascii_alphabetic()
                            {
                                flush!();
                                out.push(MdInline::Link {
                                    dest: inside.to_string(),
                                    title: None,
                                    children: vec![MdInline::Text(inside.to_string())],
                                });
                                i += end + 1;
                                handled = true;
                            }
                        } else if inside.contains('@')
                            && inside.bytes().all(|c| {
                                c.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-@".contains(&c)
                            })
                        {
                            flush!();
                            out.push(MdInline::Link {
                                dest: format!("mailto:{inside}"),
                                title: None,
                                children: vec![MdInline::Text(inside.to_string())],
                            });
                            i += end + 1;
                            handled = true;
                        }
                    }
                }
                if !handled {
                    buf.push('<');
                    i += 1;
                }
            }
            b'&' => {
                let rest = &text[i..];
                let mut handled = false;
                let end = rest.as_bytes()[..rest.len().min(13)]
                    .iter()
                    .position(|&b| b == b';');
                if let Some(end) = end {
                    if end <= 12 {
                        if let Some(decoded) = decode_entity(&rest[..end + 1]) {
                            buf.push_str(&decoded);
                            i += end + 1;
                            handled = true;
                        }
                    }
                }
                if !handled {
                    buf.push('&');
                    i += 1;
                }
            }
            b'*' | b'_' | b'~' => {
                let marker = b as char;
                let run_start = i;
                while i < bytes.len() && bytes[i] == b {
                    i += 1;
                }
                let run = i - run_start;
                // Underscore emphasis does not trigger
                // intraword (snake_case stays literal).
                let prev_alnum = text[..run_start]
                    .chars()
                    .last()
                    .map(|c| c.is_alphanumeric())
                    .unwrap_or(false);
                let next_alnum = text[i..]
                    .chars()
                    .next()
                    .map(|c| c.is_alphanumeric())
                    .unwrap_or(false);
                let usable =
                    !(marker == '_' && prev_alnum && next_alnum) && !(marker == '~' && run != 2);
                let mut handled = false;
                if usable && depth < MAX_MD_INLINE_DEPTH {
                    // Try strong (2) first when available,
                    // then emphasis (1).
                    for take in [2usize, 1usize] {
                        if run < take || (marker == '~' && take == 1) {
                            continue;
                        }
                        let delim: String = std::iter::repeat_n(marker, take).collect();
                        let content_start = run_start + take;
                        let mut window_end = text
                            .len()
                            .min(content_start.saturating_add(MAX_MD_SPAN_BYTES));
                        while window_end > content_start && !text.is_char_boundary(window_end) {
                            window_end -= 1;
                        }
                        if let Some(rel) = text[content_start..window_end].find(&delim) {
                            let content = &text[content_start..content_start + rel];
                            if !content.is_empty()
                                && !content.starts_with(char::is_whitespace)
                                && !content.ends_with(char::is_whitespace)
                            {
                                // Leftover opening markers
                                // (run > take) stay literal.
                                for _ in 0..(run - take) {
                                    buf.push(marker);
                                }
                                flush!();
                                let children = parse_inline(content, refs, depth + 1)?;
                                out.push(match (marker, take) {
                                    ('~', _) => MdInline::Strikethrough(children),
                                    (_, 2) => MdInline::Strong(children),
                                    _ => MdInline::Emph(children),
                                });
                                i = content_start + rel + take;
                                handled = true;
                                break;
                            }
                        }
                    }
                }
                if !handled {
                    buf.push_str(&text[run_start..i]);
                }
            }
            _ => {
                // Advance one full char (boundary-safe).
                let ch_len = text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                buf.push_str(&text[i..i + ch_len]);
                i += ch_len;
            }
        }
        if out.len() > MAX_MD_BLOCKS {
            return Err(err("markdown inline node count exceeds cap"));
        }
    }
    flush!();
    Ok(out)
}
/// Parse `[label](dest)`, `[label][ref]`, `[label][]` or a
fn parse_link_like(
    text: &str,
    start: usize,
    refs: &LinkRefs,
    matches: &HashMap<usize, usize>,
) -> Res<Option<(String, Option<String>, String, usize)>> {
    let close = match matches.get(&start) {
        Some(&c) if c - start <= MAX_MD_LABEL_BYTES => c,
        _ => return Ok(None),
    };
    let label = &text[start + 1..close];
    let after = &text[close + 1..];
    if let Some(rest) = after.strip_prefix('(') {
        let _ = rest;
        if let Some((dest, title, consumed)) = parse_link_destination(after) {
            return Ok(Some((
                dest,
                title,
                label.to_string(),
                close + 1 - start + consumed,
            )));
        }
        return Ok(None);
    }
    if after.starts_with('[') {
        if let Some(&ref_close) = matches
            .get(&(close + 1))
            .filter(|&&c| c - (close + 1) <= MAX_MD_LABEL_BYTES)
        {
            let ref_label = &text[close + 2..ref_close];
            let key = if ref_label.is_empty() {
                normalize_label(label)
            } else {
                normalize_label(ref_label)
            };
            if let Some((dest, title)) = refs.get(&key) {
                return Ok(Some((
                    dest.clone(),
                    title.clone(),
                    label.to_string(),
                    ref_close + 1 - start,
                )));
            }
            return Ok(None);
        }
        return Ok(None);
    }
    // Shortcut reference.
    if let Some((dest, title)) = refs.get(&normalize_label(label)) {
        return Ok(Some((
            dest.clone(),
            title.clone(),
            label.to_string(),
            close + 1 - start,
        )));
    }
    Ok(None)
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ').count()
}
fn is_thematic_break(line: &str) -> bool {
    let trimmed = line.trim();
    if leading_spaces(line) > 3 || trimmed.len() < 3 {
        return false;
    }
    let marker = trimmed.as_bytes()[0];
    if !matches!(marker, b'-' | b'*' | b'_') {
        return false;
    }
    let mut count = 0usize;
    for b in trimmed.bytes() {
        if b == marker {
            count += 1;
        } else if b != b' ' && b != b'\t' {
            return false;
        }
    }
    count >= 3
}
fn atx_heading(line: &str) -> Option<(u8, &str)> {
    if leading_spaces(line) > 3 {
        return None;
    }
    let trimmed = line.trim_start();
    let hashes = trimmed.bytes().take_while(|b| *b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let mut content = rest.trim();
    // Optional closing sequence of hashes.
    if content.ends_with('#') {
        let stripped = content.trim_end_matches('#');
        if stripped.is_empty() || stripped.ends_with(' ') || stripped.ends_with('\t') {
            content = stripped.trim_end();
        }
    }
    Some((hashes as u8, content))
}
fn fence_start(line: &str) -> Option<(u8, usize, String)> {
    if leading_spaces(line) > 3 {
        return None;
    }
    let trimmed = line.trim_start();
    let marker = *trimmed.as_bytes().first()?;
    if marker != b'`' && marker != b'~' {
        return None;
    }
    let run = trimmed.bytes().take_while(|b| *b == marker).count();
    if run < 3 {
        return None;
    }
    let info = trimmed[run..].trim().to_string();
    if marker == b'`' && info.contains('`') {
        return None;
    }
    Some((marker, run, info))
}
/// List marker at line start: (ordered, start, content
fn list_marker(line: &str) -> Option<(bool, u64, usize, &str)> {
    let indent = leading_spaces(line);
    if indent > 3 {
        return None;
    }
    let rest = &line[indent..];
    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if matches!(bytes[0], b'-' | b'*' | b'+')
        && (bytes.len() == 1 || bytes[1] == b' ' || bytes[1] == b'\t')
    {
        let after = rest[1..].trim_start_matches([' ', '\t']);
        let col = line.len() - after.len();
        return Some((false, 1, col, after));
    }
    let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if (1..=9).contains(&digits)
        && bytes.len() > digits
        && matches!(bytes[digits], b'.' | b')')
        && (bytes.len() == digits + 1 || bytes[digits + 1] == b' ' || bytes[digits + 1] == b'\t')
    {
        let start: u64 = rest[..digits].parse().ok()?;
        let after = rest[digits + 1..].trim_start_matches([' ', '\t']);
        let col = line.len() - after.len();
        return Some((true, start, col, after));
    }
    None
}
fn split_table_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let trimmed = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix('|').unwrap_or(trimmed);
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'|') => {
                current.push('|');
                chars.next();
            }
            '|' => cells.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    cells.push(current);
    cells.iter().map(|c| c.trim().to_string()).collect()
}
fn table_delimiter(line: &str) -> Option<Vec<MdAlign>> {
    if !line.contains('-') {
        return None;
    }
    let cells = split_table_row(line);
    let mut aligns = Vec::new();
    for cell in cells {
        let cell = cell.trim();
        if cell.is_empty() || !cell.bytes().all(|b| matches!(b, b'-' | b':' | b' ')) {
            return None;
        }
        let dashes = cell.bytes().filter(|b| *b == b'-').count();
        if dashes == 0 {
            return None;
        }
        aligns.push(match (cell.starts_with(':'), cell.ends_with(':')) {
            (true, true) => MdAlign::Center,
            (true, false) => MdAlign::Left,
            (false, true) => MdAlign::Right,
            (false, false) => MdAlign::None,
        });
    }
    if aligns.is_empty() {
        None
    } else {
        Some(aligns)
    }
}

struct MdParser<'a> {
    refs: &'a LinkRefs,
    blocks: usize,
}
impl<'a> MdParser<'a> {
    fn charge(&mut self) -> Res<()> {
        self.blocks = self
            .blocks
            .checked_add(1)
            .ok_or_else(|| err("md overflow"))?;
        if self.blocks > MAX_MD_BLOCKS {
            return Err(err("markdown block count exceeds cap"));
        }
        Ok(())
    }
    fn parse_blocks(&mut self, lines: &[String], depth: usize) -> Res<Vec<MdBlock>> {
        if depth > MAX_MD_DEPTH {
            return Err(err("markdown block nesting too deep"));
        }
        let mut blocks = Vec::new();
        let mut i = 0usize;
        while i < lines.len() {
            let line = &lines[i];
            if line.trim().is_empty() {
                i += 1;
                continue;
            }
            self.charge()?;
            // Fenced code.
            if let Some((marker, run, info)) = fence_start(line) {
                let mut code_lines: Vec<String> = Vec::new();
                i += 1;
                while i < lines.len() {
                    if let Some((m, r, tail)) = fence_start(&lines[i]) {
                        if m == marker && r >= run && tail.is_empty() {
                            i += 1;
                            break;
                        }
                    }
                    code_lines.push(lines[i].clone());
                    i += 1;
                }
                let mut code = code_lines.join("\n");
                if !code.is_empty() {
                    code.push('\n');
                }
                blocks.push(MdBlock::CodeBlock { info, code });
                continue;
            }
            // ATX heading.
            if let Some((level, content)) = atx_heading(line) {
                blocks.push(MdBlock::Heading {
                    level,
                    inline: parse_inline(content, self.refs, 0)?,
                });
                i += 1;
                continue;
            }
            // Thematic break (before list: "- - -" is a break).
            if is_thematic_break(line) {
                blocks.push(MdBlock::ThematicBreak);
                i += 1;
                continue;
            }
            // Block quote.
            if leading_spaces(line) <= 3 && line.trim_start().starts_with('>') {
                let mut inner: Vec<String> = Vec::new();
                while i < lines.len() {
                    let l = &lines[i];
                    let trimmed = l.trim_start();
                    if leading_spaces(l) <= 3 && trimmed.starts_with('>') {
                        let after = &trimmed[1..];
                        inner.push(after.strip_prefix(' ').unwrap_or(after).to_string());
                        i += 1;
                    } else if !l.trim().is_empty()
                        && !inner
                            .last()
                            .map(|s: &String| s.trim().is_empty())
                            .unwrap_or(true)
                        && atx_heading(l).is_none()
                        && fence_start(l).is_none()
                    {
                        // Lazy continuation line.
                        inner.push(l.clone());
                        i += 1;
                    } else {
                        break;
                    }
                }
                let quoted = self.parse_blocks(&inner, depth + 1)?;
                blocks.push(MdBlock::BlockQuote(quoted));
                continue;
            }
            // List.
            if let Some((ordered, start, _, _)) = list_marker(line) {
                let (list, consumed) = self.parse_list(&lines[i..], ordered, start, depth)?;
                blocks.push(list);
                i += consumed;
                continue;
            }
            // GFM table: header line + delimiter line.
            if line.contains('|') && i + 1 < lines.len() {
                if let Some(align) = table_delimiter(&lines[i + 1]) {
                    let header_cells = split_table_row(line);
                    if header_cells.len() == align.len() {
                        let mut header = Vec::new();
                        for cell in &header_cells {
                            header.push(parse_inline(cell, self.refs, 0)?);
                        }
                        i += 2;
                        let mut rows = Vec::new();
                        while i < lines.len()
                            && !lines[i].trim().is_empty()
                            && lines[i].contains('|')
                        {
                            self.charge()?;
                            let mut cells = split_table_row(&lines[i]);
                            cells.resize(align.len(), String::new());
                            cells.truncate(align.len());
                            let mut row = Vec::new();
                            for cell in &cells {
                                row.push(parse_inline(cell, self.refs, 0)?);
                            }
                            rows.push(row);
                            i += 1;
                        }
                        blocks.push(MdBlock::Table {
                            align,
                            header,
                            rows,
                        });
                        continue;
                    }
                }
            }
            // HTML block (rendered escaped, never raw).
            let trimmed = line.trim_start();
            if leading_spaces(line) <= 3
                && trimmed.starts_with('<')
                && trimmed[1..]
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_alphabetic() || c == '!' || c == '/')
                    .unwrap_or(false)
            {
                let mut html_lines = Vec::new();
                while i < lines.len() && !lines[i].trim().is_empty() {
                    html_lines.push(lines[i].clone());
                    i += 1;
                }
                blocks.push(MdBlock::HtmlBlock(html_lines.join("\n")));
                continue;
            }
            // Indented code block.
            if leading_spaces(line) >= 4 {
                let mut code_lines = Vec::new();
                while i < lines.len()
                    && (leading_spaces(&lines[i]) >= 4 || lines[i].trim().is_empty())
                {
                    if lines[i].trim().is_empty() {
                        code_lines.push(String::new());
                    } else {
                        code_lines.push(lines[i][4..].to_string());
                    }
                    i += 1;
                }
                while code_lines.last().map(|s| s.is_empty()).unwrap_or(false) {
                    code_lines.pop();
                }
                let mut code = code_lines.join("\n");
                if !code.is_empty() {
                    code.push('\n');
                }
                blocks.push(MdBlock::CodeBlock {
                    info: String::new(),
                    code,
                });
                continue;
            }
            // Paragraph (with setext heading detection).
            let mut para_lines: Vec<String> = vec![line.trim().to_string()];
            i += 1;
            let mut setext: Option<u8> = None;
            while i < lines.len() {
                let l = &lines[i];
                if l.trim().is_empty() {
                    break;
                }
                let t = l.trim();
                if para_lines.len() == 1
                    && leading_spaces(l) <= 3
                    && !t.is_empty()
                    && t.bytes().all(|b| b == b'=')
                {
                    setext = Some(1);
                    i += 1;
                    break;
                }
                if para_lines.len() == 1
                    && leading_spaces(l) <= 3
                    && t.len() >= 1
                    && t.bytes().all(|b| b == b'-')
                {
                    setext = Some(2);
                    i += 1;
                    break;
                }
                if atx_heading(l).is_some()
                    || fence_start(l).is_some()
                    || is_thematic_break(l)
                    || (leading_spaces(l) <= 3 && l.trim_start().starts_with('>'))
                    || list_marker(l).is_some()
                {
                    break;
                }
                para_lines.push(l.trim().to_string());
                i += 1;
            }
            // Preserve hard-break double spaces: trimming
            // above removed them, so re-check raw lines is
            // skipped; a trailing backslash also breaks.
            let text = para_lines.join("\n").replace("\\\n", "  \n");
            let inline = parse_inline(&text, self.refs, 0)?;
            match setext {
                Some(level) => blocks.push(MdBlock::Heading { level, inline }),
                None => blocks.push(MdBlock::Paragraph(inline)),
            }
        }
        Ok(blocks)
    }
    fn parse_list(
        &mut self,
        lines: &[String],
        ordered: bool,
        start: u64,
        depth: usize,
    ) -> Res<(MdBlock, usize)> {
        let mut items: Vec<MdListItem> = Vec::new();
        let mut i = 0usize;
        while i < lines.len() {
            let Some((item_ordered, _, col, content)) = list_marker(&lines[i]) else {
                break;
            };
            if item_ordered != ordered {
                break;
            }
            self.charge()?;
            let mut item_lines: Vec<String> = vec![content.to_string()];
            i += 1;
            // Continuation: indented lines, blank lines that
            // are followed by indented content, and lazy
            // paragraph lines.
            while i < lines.len() {
                let l = &lines[i];
                if l.trim().is_empty() {
                    // Look ahead: blank ends the list unless
                    // an indented line or another item follows.
                    let mut j = i + 1;
                    while j < lines.len() && lines[j].trim().is_empty() {
                        j += 1;
                    }
                    if j < lines.len()
                        && (leading_spaces(&lines[j]) >= col
                            || list_marker(&lines[j])
                                .map(|(o, _, _, _)| o == ordered)
                                .unwrap_or(false))
                    {
                        // Consume the whole blank run at
                        // once (proof17: advancing one blank
                        // rescanned the run each time).
                        item_lines.resize(item_lines.len() + (j - i), String::new());
                        i = j;
                        continue;
                    }
                    break;
                }
                if list_marker(l)
                    .map(|(o, _, _, _)| o == ordered)
                    .unwrap_or(false)
                    && leading_spaces(l) < col
                {
                    break;
                }
                if leading_spaces(l) >= col {
                    item_lines.push(l[col.min(l.len())..].to_string());
                    i += 1;
                    continue;
                }
                if list_marker(l).is_some() {
                    break;
                }
                // Lazy continuation of the item paragraph.
                item_lines.push(l.clone());
                i += 1;
            }
            // Task list marker.
            let mut checked = None;
            if let Some(first) = item_lines.first_mut() {
                for (marker, value) in [("[ ] ", false), ("[x] ", true), ("[X] ", true)] {
                    if let Some(rest) = first.strip_prefix(marker) {
                        checked = Some(value);
                        *first = rest.to_string();
                        break;
                    }
                }
            }
            let blocks = self.parse_blocks(&item_lines, depth + 1)?;
            items.push(MdListItem { checked, blocks });
            // Skip blank separators between items.
            let mut j = i;
            while j < lines.len() && lines[j].trim().is_empty() {
                j += 1;
            }
            if j < lines.len()
                && list_marker(&lines[j])
                    .map(|(o, _, _, _)| o == ordered && leading_spaces(&lines[j]) <= 3)
                    .unwrap_or(false)
            {
                i = j;
            } else {
                break;
            }
        }
        Ok((
            MdBlock::List {
                ordered,
                start,
                items,
            },
            i,
        ))
    }
}

/// Parse Markdown (documented subset) into blocks. Link
pub fn parse_markdown(text: &str) -> Res<Vec<MdBlock>> {
    check_len(text.len(), MAX_LEAP19_BYTES, "markdown input")?;
    let raw_lines: Vec<&str> = text.lines().collect();
    if raw_lines.len() > MAX_MD_LINES {
        return Err(err("markdown line count exceeds cap"));
    }
    let mut refs: LinkRefs = HashMap::new();
    let mut lines: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut in_fence: Option<(u8, usize)> = None;
    for line in raw_lines {
        if let Some((marker, run)) = in_fence {
            if let Some((m, r, tail)) = fence_start(line) {
                if m == marker && r >= run && tail.is_empty() {
                    in_fence = None;
                }
            }
            lines.push(line.to_string());
            continue;
        }
        if let Some((marker, run, _)) = fence_start(line) {
            in_fence = Some((marker, run));
            lines.push(line.to_string());
            continue;
        }
        if let Some((label, dest, title)) = parse_link_definition(line) {
            if refs.len() < 4096 {
                refs.entry(label).or_insert((dest, title));
            }
            lines.push(String::new());
            continue;
        }
        lines.push(line.to_string());
    }
    let mut parser = MdParser {
        refs: &refs,
        blocks: 0,
    };
    parser.parse_blocks(&lines, 0)
}

fn escape_html_into(out: &mut String, text: &str) -> Res<()> {
    for c in text.chars() {
        match c {
            '&' => push_capped(out, "&amp;")?,
            '<' => push_capped(out, "&lt;")?,
            '>' => push_capped(out, "&gt;")?,
            '"' => push_capped(out, "&quot;")?,
            _ => {
                let mut buf = [0u8; 4];
                push_capped(out, c.encode_utf8(&mut buf))?;
            }
        }
    }
    Ok(())
}
/// A destination is renderable when it is relative, a
fn safe_dest(dest: &str, is_image: bool) -> bool {
    let dest = dest.trim();
    if dest.is_empty() || dest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    // Scheme = ALPHA *(... ) ":" before any /, ?, #.
    let mut scheme_end = None;
    for (idx, c) in dest.char_indices() {
        match c {
            ':' => {
                scheme_end = Some(idx);
                break;
            }
            '/' | '?' | '#' => break,
            _ => {}
        }
    }
    match scheme_end {
        None => true,
        Some(idx) => {
            let scheme = dest[..idx].to_ascii_lowercase();
            if matches!(scheme.as_str(), "http" | "https" | "mailto" | "tel" | "ftp") {
                true
            } else if scheme == "data" && is_image {
                let lower = dest.to_ascii_lowercase();
                lower.starts_with("data:image/png")
                    || lower.starts_with("data:image/jpeg")
                    || lower.starts_with("data:image/gif")
                    || lower.starts_with("data:image/webp")
            } else {
                false
            }
        }
    }
}
fn render_inline(
    inline: &[MdInline],
    out: &mut String,
    depth: usize,
    budget: &mut usize,
) -> Res<()> {
    if depth > MAX_MD_INLINE_DEPTH {
        return Err(err("markdown inline nesting too deep"));
    }
    for node in inline {
        // Node budget (proof20: forged empty-text breadth
        // produced no output, so the output cap never
        // tripped and rendering walked the whole vec).
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| err("markdown node count exceeds cap"))?;
        match node {
            MdInline::Text(t) => escape_html_into(out, t)?,
            MdInline::Code(c) => {
                push_capped(out, "<code>")?;
                escape_html_into(out, c)?;
                push_capped(out, "</code>")?;
            }
            MdInline::Emph(children) => {
                push_capped(out, "<em>")?;
                render_inline(children, out, depth + 1, budget)?;
                push_capped(out, "</em>")?;
            }
            MdInline::Strong(children) => {
                push_capped(out, "<strong>")?;
                render_inline(children, out, depth + 1, budget)?;
                push_capped(out, "</strong>")?;
            }
            MdInline::Strikethrough(children) => {
                push_capped(out, "<del>")?;
                render_inline(children, out, depth + 1, budget)?;
                push_capped(out, "</del>")?;
            }
            MdInline::Link {
                dest,
                title,
                children,
            } => {
                if safe_dest(dest, false) {
                    push_capped(out, "<a href=\"")?;
                    escape_html_into(out, dest)?;
                    push_capped(out, "\"")?;
                    if let Some(title) = title {
                        push_capped(out, " title=\"")?;
                        escape_html_into(out, title)?;
                        push_capped(out, "\"")?;
                    }
                    push_capped(out, ">")?;
                    render_inline(children, out, depth + 1, budget)?;
                    push_capped(out, "</a>")?;
                } else {
                    // Dangerous destination: keep the text,
                    // drop the link.
                    render_inline(children, out, depth + 1, budget)?;
                }
            }
            MdInline::Image { dest, title, alt } => {
                if safe_dest(dest, true) {
                    push_capped(out, "<img src=\"")?;
                    escape_html_into(out, dest)?;
                    push_capped(out, "\" alt=\"")?;
                    escape_html_into(out, alt)?;
                    push_capped(out, "\"")?;
                    if let Some(title) = title {
                        push_capped(out, " title=\"")?;
                        escape_html_into(out, title)?;
                        push_capped(out, "\"")?;
                    }
                    push_capped(out, " />")?;
                } else {
                    escape_html_into(out, alt)?;
                }
            }
            MdInline::SoftBreak => push_capped(out, "\n")?,
            MdInline::HardBreak => push_capped(out, "<br />\n")?,
        }
    }
    Ok(())
}
fn align_style(align: Option<&MdAlign>) -> &'static str {
    match align {
        Some(MdAlign::Left) => " style=\"text-align:left\"",
        Some(MdAlign::Center) => " style=\"text-align:center\"",
        Some(MdAlign::Right) => " style=\"text-align:right\"",
        _ => "",
    }
}
fn render_blocks(
    blocks: &[MdBlock],
    out: &mut String,
    depth: usize,
    budget: &mut usize,
) -> Res<()> {
    if depth > MAX_MD_DEPTH + 8 {
        return Err(err("markdown block nesting too deep"));
    }
    for block in blocks {
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| err("markdown node count exceeds cap"))?;
        match block {
            MdBlock::Heading { level, inline } => {
                // Refuse forged levels (proof20: silently
                // clamped to 1..=6).
                if !(1..=6).contains(level) {
                    return Err(err("markdown heading level out of range"));
                }
                let level = *level;
                push_capped(out, &format!("<h{level}>"))?;
                render_inline(inline, out, 0, budget)?;
                push_capped(out, &format!("</h{level}>\n"))?;
            }
            MdBlock::Paragraph(inline) => {
                push_capped(out, "<p>")?;
                render_inline(inline, out, 0, budget)?;
                push_capped(out, "</p>\n")?;
            }
            MdBlock::CodeBlock { info, code } => {
                let lang: String = info
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '#'))
                    .take(32)
                    .collect();
                if lang.is_empty() {
                    push_capped(out, "<pre><code>")?;
                } else {
                    push_capped(out, &format!("<pre><code class=\"language-{lang}\">"))?;
                }
                escape_html_into(out, code)?;
                push_capped(out, "</code></pre>\n")?;
            }
            MdBlock::BlockQuote(inner) => {
                push_capped(out, "<blockquote>\n")?;
                render_blocks(inner, out, depth + 1, budget)?;
                push_capped(out, "</blockquote>\n")?;
            }
            MdBlock::List {
                ordered,
                start,
                items,
            } => {
                if *ordered {
                    if *start == 1 {
                        push_capped(out, "<ol>\n")?;
                    } else {
                        push_capped(out, &format!("<ol start=\"{start}\">\n"))?;
                    }
                } else {
                    push_capped(out, "<ul>\n")?;
                }
                for item in items {
                    *budget = budget
                        .checked_sub(1)
                        .ok_or_else(|| err("markdown node count exceeds cap"))?;
                    push_capped(out, "<li>")?;
                    if let Some(checked) = item.checked {
                        push_capped(
                            out,
                            if checked {
                                "<input type=\"checkbox\" disabled checked /> "
                            } else {
                                "<input type=\"checkbox\" disabled /> "
                            },
                        )?;
                    }
                    // Tight lists: a leading paragraph
                    // renders without its <p> wrapper.
                    if let Some(MdBlock::Paragraph(inline)) = item.blocks.first() {
                        render_inline(inline, out, 0, budget)?;
                        if item.blocks.len() > 1 {
                            push_capped(out, "\n")?;
                            render_blocks(&item.blocks[1..], out, depth + 1, budget)?;
                        }
                        push_capped(out, "</li>\n")?;
                        continue;
                    }
                    push_capped(out, "\n")?;
                    render_blocks(&item.blocks, out, depth + 1, budget)?;
                    push_capped(out, "</li>\n")?;
                }
                push_capped(out, if *ordered { "</ol>\n" } else { "</ul>\n" })?;
            }
            MdBlock::Table {
                align,
                header,
                rows,
            } => {
                push_capped(out, "<table>\n<thead>\n<tr>\n")?;
                for (idx, cell) in header.iter().enumerate() {
                    let style = align_style(align.get(idx));
                    push_capped(out, &format!("<th{style}>"))?;
                    render_inline(cell, out, 0, budget)?;
                    push_capped(out, "</th>\n")?;
                }
                push_capped(out, "</tr>\n</thead>\n<tbody>\n")?;
                for row in rows {
                    *budget = budget
                        .checked_sub(1)
                        .ok_or_else(|| err("markdown node count exceeds cap"))?;
                    push_capped(out, "<tr>\n")?;
                    for (idx, cell) in row.iter().enumerate() {
                        let style = align_style(align.get(idx));
                        push_capped(out, &format!("<td{style}>"))?;
                        render_inline(cell, out, 0, budget)?;
                        push_capped(out, "</td>\n")?;
                    }
                    push_capped(out, "</tr>\n")?;
                }
                push_capped(out, "</tbody>\n</table>\n")?;
            }
            MdBlock::ThematicBreak => push_capped(out, "<hr />\n")?,
            MdBlock::HtmlBlock(html) => {
                escape_html_into(out, html)?;
                push_capped(out, "\n")?;
            }
        }
    }
    Ok(())
}
/// Render parsed blocks to HTML. All text is escaped and
pub fn render_markdown_html(blocks: &[MdBlock]) -> Res<String> {
    if blocks.len() > MAX_MD_BLOCKS {
        return Err(err("markdown block count exceeds cap"));
    }
    let mut out = String::new();
    let mut budget = MAX_MD_NODES;
    render_blocks(blocks, &mut out, 0, &mut budget)?;
    check_output(&out)?;
    Ok(out)
}
/// Parse and render Markdown to HTML in one step.
pub fn markdown_to_html(text: &str) -> Res<String> {
    render_markdown_html(&parse_markdown(text)?)
}
// =====================================================================
// 6. UUID and ULID identifiers
// =====================================================================

/// A 128-bit UUID (RFC 9562). Construction from randomness
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid(pub [u8; 16]);
impl Uuid {
    pub const NIL: Uuid = Uuid([0u8; 16]);
    pub const MAX: Uuid = Uuid([0xffu8; 16]);
    /// Parse hyphenated, simple (32 hex), braced or
    pub fn parse(text: &str) -> Res<Uuid> {
        check_len(text.len(), 128, "uuid")?;
        let mut s = text.trim();
        if let Some(rest) = s
            .strip_prefix("urn:uuid:")
            .or_else(|| s.strip_prefix("URN:UUID:"))
        {
            s = rest;
        }
        if let Some(rest) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
            s = rest;
        }
        let hex: String = if s.len() == 36 {
            let bytes = s.as_bytes();
            for (idx, &b) in bytes.iter().enumerate() {
                if matches!(idx, 8 | 13 | 18 | 23) {
                    if b != b'-' {
                        return Err(err("uuid hyphen in wrong place"));
                    }
                } else if !b.is_ascii_hexdigit() {
                    return Err(err("uuid is not hex"));
                }
            }
            s.chars().filter(|c| *c != '-').collect()
        } else if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            s.to_string()
        } else {
            return Err(err("bad uuid length or characters"));
        };
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| err("uuid is not hex"))?;
        }
        Ok(Uuid(bytes))
    }
    /// Version nibble (byte 6 high nibble).
    pub fn version(self) -> u8 {
        self.0[6] >> 4
    }
    /// Variant bits as a label: "rfc9562", "ncs", "microsoft"
    pub fn variant(self) -> &'static str {
        match self.0[8] {
            0x00..=0x7f => "ncs",
            0x80..=0xbf => "rfc9562",
            0xc0..=0xdf => "microsoft",
            _ => "future",
        }
    }
    /// Build a version-4 UUID from 16 caller-supplied
    pub fn v4_from_entropy(mut bytes: [u8; 16]) -> Uuid {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid(bytes)
    }
    /// Build a version-7 UUID from a Unix millisecond
    pub fn v7_from_parts(unix_ms: u64, entropy: [u8; 10]) -> Res<Uuid> {
        if unix_ms >= (1u64 << 48) {
            return Err(err("uuid v7 timestamp out of range"));
        }
        let mut bytes = [0u8; 16];
        bytes[..6].copy_from_slice(&unix_ms.to_be_bytes()[2..]);
        bytes[6..].copy_from_slice(&entropy);
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Ok(Uuid(bytes))
    }
    /// Embedded Unix milliseconds for v1, v6 and v7 UUIDs.
    pub fn timestamp_unix_ms(self) -> Option<u64> {
        const GREGORIAN_TO_UNIX_100NS: u128 = 122_192_928_000_000_000;
        match self.version() {
            7 => {
                let mut buf = [0u8; 8];
                buf[2..].copy_from_slice(&self.0[..6]);
                Some(u64::from_be_bytes(buf))
            }
            1 => {
                let low = u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]);
                let mid = u16::from_be_bytes([self.0[4], self.0[5]]);
                let high = u16::from_be_bytes([self.0[6], self.0[7]]) & 0x0fff;
                let ticks = ((high as u128) << 48) | ((mid as u128) << 32) | low as u128;
                ticks
                    .checked_sub(GREGORIAN_TO_UNIX_100NS)
                    .map(|t| (t / 10_000) as u64)
            }
            6 => {
                let mut buf = [0u8; 8];
                buf[..6].copy_from_slice(&self.0[..6]);
                buf[6] = self.0[6] & 0x0f;
                buf[7] = self.0[7];
                let ticks = u64::from_be_bytes(buf) as u128;
                ticks
                    .checked_sub(GREGORIAN_TO_UNIX_100NS)
                    .map(|t| (t / 10_000) as u64)
            }
            _ => None,
        }
    }
    /// Simple 32-hex-digit form.
    pub fn to_simple(self) -> String {
        hex_lower(&self.0)
    }
}
impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = hex_lower(&self.0);
        write!(
            f,
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// A ULID: 48-bit Unix millisecond timestamp + 80 bits of
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ulid(pub [u8; 16]);
impl Ulid {
    pub fn from_parts(unix_ms: u64, randomness: [u8; 10]) -> Res<Ulid> {
        if unix_ms >= (1u64 << 48) {
            return Err(err("ulid timestamp out of range"));
        }
        let mut bytes = [0u8; 16];
        bytes[..6].copy_from_slice(&unix_ms.to_be_bytes()[2..]);
        bytes[6..].copy_from_slice(&randomness);
        Ok(Ulid(bytes))
    }
    pub fn timestamp_ms(self) -> u64 {
        let mut buf = [0u8; 8];
        buf[2..].copy_from_slice(&self.0[..6]);
        u64::from_be_bytes(buf)
    }
    pub fn parse(text: &str) -> Res<Ulid> {
        check_len(text.len(), 64, "ulid")?;
        let text = text.trim();
        if text.len() != 26 {
            return Err(err("ulid must be 26 characters"));
        }
        let mut value: u128 = 0;
        for (i, c) in text.char_indices() {
            let upper = c.to_ascii_uppercase();
            // Crockford aliases: I/L -> 1, O -> 0.
            let normalized = match upper {
                'I' | 'L' => '1',
                'O' => '0',
                other => other,
            };
            let digit = CROCKFORD
                .iter()
                .position(|b| *b as char == normalized)
                .ok_or_else(|| Leap19Error::at(i, "bad ulid character"))?;
            if i == 0 && digit > 7 {
                return Err(err("ulid overflows 128 bits"));
            }
            value = (value << 5) | digit as u128;
        }
        Ok(Ulid(value.to_be_bytes()))
    }
    /// Next ULID with the same timestamp and randomness
    pub fn increment(self) -> Option<Ulid> {
        let mut bytes = self.0;
        for i in (6..16).rev() {
            if bytes[i] == 0xff {
                bytes[i] = 0;
                if i == 6 {
                    return None;
                }
            } else {
                bytes[i] += 1;
                return Some(Ulid(bytes));
            }
        }
        None
    }
}
impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = u128::from_be_bytes(self.0);
        let mut out = String::with_capacity(26);
        for shift in (0..26).rev() {
            let digit = ((value >> (shift * 5)) & 31) as usize;
            out.push(CROCKFORD[digit] as char);
        }
        write!(f, "{out}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b"").unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Incremental in odd-sized pieces matches one-shot,
        // including across the 56-byte padding boundary.
        let data: Vec<u8> = (0..200u8).collect();
        let mut h = Sha256::new();
        for chunk in data.chunks(7) {
            h.update(chunk).unwrap();
        }
        assert_eq!(h.finalize(), sha256(&data).unwrap());
        for len in [55usize, 56, 57, 63, 64, 65, 119, 120, 128] {
            let d = vec![b'a'; len];
            let mut h = Sha256::new();
            h.update(&d).unwrap();
            assert_eq!(h.finalize(), sha256(&d).unwrap(), "len {len}");
        }
    }

    #[test]
    fn hmac_pbkdf2_vectors() {
        // RFC 4231 test case 1.
        assert_eq!(
            hex_lower(&hmac_sha256(&[0x0b; 20], b"Hi There").unwrap()),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Long keys are hashed first (RFC 4231 case 6 shape).
        assert!(hmac_sha256(&[0xaa; 131], b"data").is_ok());
        // PBKDF2-HMAC-SHA256 published vectors.
        assert_eq!(
            hex_lower(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32).unwrap()),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex_lower(&pbkdf2_hmac_sha256(b"password", b"salt", 4096, 32).unwrap()),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        assert!(pbkdf2_hmac_sha256(b"p", b"s", 0, 32).is_err());
        assert!(pbkdf2_hmac_sha256(b"p", b"s", MAX_PBKDF2_ITERATIONS + 1, 32).is_err());
        assert!(constant_time_eq(b"abc", b"abc") && !constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn base32_and_totp() {
        assert_eq!(base32_decode("MZXW6YTBOI======").unwrap(), b"foobar");
        assert_eq!(base32_decode("mzxw6ytboi").unwrap(), b"foobar");
        assert!(base32_decode("MZ======").is_err()); // trailing bits
        assert!(base32_decode("MZXW6YT!").is_err());
        assert!(base32_decode("A").is_err());
        // RFC 6238 SHA-256 vectors, 8 digits, 30s period.
        let secret = b"12345678901234567890123456789012";
        assert_eq!(totp(secret, 59, 30, 8).unwrap(), "46119246");
        assert_eq!(totp(secret, 1111111109, 30, 8).unwrap(), "68084774");
        assert!(verify_totp(secret, "46119246", 59, 30, 8, 0).unwrap());
        assert!(verify_totp(secret, "46119246", 89, 30, 8, 1).unwrap());
        assert!(!verify_totp(secret, "46119246", 119, 30, 8, 1).unwrap());
        assert!(!verify_totp(secret, "4611924x", 59, 30, 8, 0).unwrap());
        assert!(totp(secret, 59, 0, 8).is_err());
        assert!(hotp(secret, 1, 5).is_err());
        assert!(hotp(b"", 1, 6).is_err());
    }

    #[test]
    fn ipv4_strict_and_class() {
        assert_eq!(
            Ipv4::parse("192.168.0.1").unwrap().to_string(),
            "192.168.0.1"
        );
        for bad in [
            "192.168.00.1",
            "256.0.0.1",
            "1.2.3",
            "1.2.3.4.5",
            "1.2.3.-1",
            "a.b.c.d",
            "",
        ] {
            assert!(Ipv4::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Ipv4::parse("10.0.0.5").unwrap().class(), IpClass::Private);
        assert_eq!(Ipv4::parse("172.31.0.1").unwrap().class(), IpClass::Private);
        assert_eq!(Ipv4::parse("172.32.0.1").unwrap().class(), IpClass::Global);
        assert_eq!(Ipv4::parse("127.0.0.1").unwrap().class(), IpClass::Loopback);
        assert_eq!(
            Ipv4::parse("169.254.1.1").unwrap().class(),
            IpClass::LinkLocal
        );
        assert_eq!(
            Ipv4::parse("224.0.0.1").unwrap().class(),
            IpClass::Multicast
        );
        assert_eq!(Ipv4::parse("8.8.8.8").unwrap().class(), IpClass::Global);
    }

    #[test]
    fn ipv6_parse_and_canonical() {
        let cases = [
            (
                "2001:0DB8:0000:0000:0000:ff00:0042:8329",
                "2001:db8::ff00:42:8329",
            ),
            ("::", "::"),
            ("::1", "::1"),
            ("1::", "1::"),
            ("1:0:0:2:0:0:0:3", "1:0:0:2::3"),   // longest run wins
            ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4"), // first run wins ties
            ("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"), // single zero kept
            ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
            ("fe80:0:0:0:0:0:0:1", "fe80::1"),
        ];
        for (input, want) in cases {
            assert_eq!(Ipv6::parse(input).unwrap().to_string(), want, "{input}");
            assert_eq!(Ipv6::parse(want).unwrap(), Ipv6::parse(input).unwrap());
        }
        for bad in [
            "1::2::3",
            "12345::",
            "1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:8:9",
            "gggg::",
            "1:2:3:4:5:6:7::8",
            ":1:2:3:4:5:6:7:8",
            "",
        ] {
            assert!(Ipv6::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Ipv6::parse("::1").unwrap().class(), IpClass::Loopback);
        assert_eq!(Ipv6::parse("fd00::1").unwrap().class(), IpClass::Private);
        assert_eq!(Ipv6::parse("ff02::1").unwrap().class(), IpClass::Multicast);
        assert_eq!(
            Ipv6::parse("2001:4860:4860::8888").unwrap().class(),
            IpClass::Global
        );
        assert_eq!(
            Ipv6::parse("::ffff:10.0.0.1").unwrap().to_ipv4_mapped(),
            Some(Ipv4::parse("10.0.0.1").unwrap())
        );
    }

    #[test]
    fn cidr_arithmetic() {
        let net = Cidr::parse("192.168.1.77/24").unwrap();
        assert_eq!(net.network().unwrap().to_string(), "192.168.1.0");
        assert_eq!(net.last().unwrap().to_string(), "192.168.1.255");
        assert_eq!(net.address_count().unwrap(), Some(256));
        assert!(net
            .contains(IpAddr::parse("192.168.1.200").unwrap())
            .unwrap());
        assert!(!net.contains(IpAddr::parse("192.168.2.1").unwrap()).unwrap());
        assert!(!net.contains(IpAddr::parse("::1").unwrap()).unwrap());
        let sub = Cidr::parse("192.168.1.128/25").unwrap();
        assert!(net.contains_cidr(sub).unwrap() && !sub.contains_cidr(net).unwrap());
        assert!(net.overlaps(sub).unwrap());
        assert!(!net.overlaps(Cidr::parse("10.0.0.0/8").unwrap()).unwrap());
        let pieces = net.split(26).unwrap();
        assert_eq!(pieces.len(), 4);
        assert_eq!(pieces[2].to_string(), "192.168.1.128/26");
        assert!(net.split(23).is_err());
        assert!(Cidr::parse("10.0.0.0/8").unwrap().split(24).is_err()); // > cap
        assert!(Cidr::parse("192.168.0.0/33").is_err());
        assert!(Cidr::parse("192.168.0.0/08").is_err());
        // Forged prefix is refused, not shifted into a panic.
        let forged = Cidr {
            addr: IpAddr::parse("10.0.0.0").unwrap(),
            prefix: 200,
        };
        assert!(forged.network().is_err() && forged.contains(forged.addr).is_err());
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6
            .contains(IpAddr::parse("2001:db8:ffff::1").unwrap())
            .unwrap());
        assert_eq!(Cidr::parse("::/0").unwrap().address_count().unwrap(), None);
        assert_eq!(v6.split(34).unwrap()[1].to_string(), "2001:db8:4000::/34");
    }

    #[test]
    fn range_decomposition() {
        let blocks = range_to_cidrs(
            IpAddr::parse("192.168.0.1").unwrap(),
            IpAddr::parse("192.168.0.14").unwrap(),
        )
        .unwrap();
        let text: Vec<String> = blocks.iter().map(|b| b.to_string()).collect();
        assert_eq!(
            text,
            [
                "192.168.0.1/32",
                "192.168.0.2/31",
                "192.168.0.4/30",
                "192.168.0.8/30",
                "192.168.0.12/31",
                "192.168.0.14/32"
            ]
        );
        assert_eq!(
            range_to_cidrs(
                IpAddr::parse("10.0.0.0").unwrap(),
                IpAddr::parse("10.0.0.255").unwrap()
            )
            .unwrap()
            .len(),
            1
        );
        assert!(range_to_cidrs(
            IpAddr::parse("10.0.0.9").unwrap(),
            IpAddr::parse("10.0.0.1").unwrap()
        )
        .is_err());
        assert!(range_to_cidrs(
            IpAddr::parse("10.0.0.1").unwrap(),
            IpAddr::parse("::1").unwrap()
        )
        .is_err());
        let v6 = range_to_cidrs(
            IpAddr::parse("2001:db8::").unwrap(),
            IpAddr::parse("2001:db8::ffff").unwrap(),
        )
        .unwrap();
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].to_string(), "2001:db8::/112");
    }

    #[test]
    fn cbor_rfc_examples() {
        assert_eq!(cbor_decode(&unhex("00")).unwrap(), CborValue::Int(0));
        assert_eq!(cbor_decode(&unhex("20")).unwrap(), CborValue::Int(-1));
        assert_eq!(cbor_decode(&unhex("3863")).unwrap(), CborValue::Int(-100));
        assert_eq!(
            cbor_decode(&unhex("1bffffffffffffffff")).unwrap(),
            CborValue::Int(u64::MAX as i128)
        );
        assert_eq!(
            cbor_decode(&unhex("3bffffffffffffffff")).unwrap(),
            CborValue::Int(-(1i128 << 64))
        );
        assert_eq!(
            cbor_decode(&unhex("6449455446")).unwrap(),
            CborValue::Text("IETF".into())
        );
        assert_eq!(
            cbor_decode(&unhex("83010203")).unwrap(),
            CborValue::Array(vec![
                CborValue::Int(1),
                CborValue::Int(2),
                CborValue::Int(3)
            ])
        );
        assert_eq!(
            cbor_decode(&unhex("a201020304")).unwrap(),
            CborValue::Map(vec![
                (CborValue::Int(1), CborValue::Int(2)),
                (CborValue::Int(3), CborValue::Int(4))
            ])
        );
        assert_eq!(
            cbor_decode(&unhex("5f42010243030405ff")).unwrap(),
            CborValue::Bytes(vec![1, 2, 3, 4, 5])
        );
        assert_eq!(
            cbor_decode(&unhex("9f018202039f0405ffff")).unwrap(),
            cbor_decode(&unhex("8301820203820405")).unwrap()
        );
        assert_eq!(
            cbor_decode(&unhex("f93c00")).unwrap(),
            CborValue::Float(1.0)
        );
        assert_eq!(
            cbor_decode(&unhex("f9c400")).unwrap(),
            CborValue::Float(-4.0)
        );
        assert!(
            matches!(cbor_decode(&unhex("f97e00")).unwrap(), CborValue::Float(f) if f.is_nan())
        );
        assert_eq!(cbor_decode(&unhex("f4")).unwrap(), CborValue::Bool(false));
        assert_eq!(cbor_decode(&unhex("f6")).unwrap(), CborValue::Null);
        assert_eq!(
            cbor_decode(&unhex("c074323031332d30332d32315432303a30343a30305a")).unwrap(),
            CborValue::Tag(0, Box::new(CborValue::Text("2013-03-21T20:04:00Z".into())))
        );
    }

    #[test]
    fn cbor_canonical_encode_roundtrip() {
        // Map keys sort canonically regardless of input order.
        let value = CborValue::Map(vec![
            (CborValue::Text("b".into()), CborValue::Int(1)),
            (CborValue::Text("a".into()), CborValue::Int(2)),
        ]);
        assert_eq!(hex_lower(&cbor_encode(&value).unwrap()), "a2616102616201");
        for v in [
            CborValue::Int(0),
            CborValue::Int(23),
            CborValue::Int(24),
            CborValue::Int(255),
            CborValue::Int(256),
            CborValue::Int(-256),
            CborValue::Int(u64::MAX as i128),
            CborValue::Int(-(1i128 << 64)),
            CborValue::Float(1.5),
            CborValue::Float(100000.0),
            CborValue::Float(1.1),
            CborValue::Float(f64::INFINITY),
            CborValue::Text("héllo".into()),
            CborValue::Bytes(vec![0, 255]),
            CborValue::Tag(55799, Box::new(CborValue::Null)),
            CborValue::Simple(16),
            CborValue::Simple(255),
        ] {
            let encoded = cbor_encode(&v).unwrap();
            assert_eq!(cbor_decode(&encoded).unwrap(), v, "{v:?}");
        }
        assert_eq!(
            hex_lower(&cbor_encode(&CborValue::Float(f64::NAN)).unwrap()),
            "f97e00"
        );
        // Duplicate keys refused both directions.
        assert!(cbor_decode(&unhex("a201010102")).is_err());
        assert!(cbor_encode(&CborValue::Map(vec![
            (CborValue::Int(1), CborValue::Int(1)),
            (CborValue::Int(1), CborValue::Int(2))
        ]))
        .is_err());
    }

    #[test]
    fn cbor_hostile_inputs() {
        assert!(cbor_decode(&unhex("1c")).is_err()); // reserved info
        assert!(cbor_decode(&unhex("ff")).is_err()); // stray break
        assert!(cbor_decode(&unhex("830102")).is_err()); // truncated
        assert!(cbor_decode(&unhex("00ff")).is_err()); // trailing
        assert!(cbor_decode(&unhex("9bffffffffffffffff")).is_err()); // huge array
        assert!(cbor_decode(&unhex("5bffffffffffffffff")).is_err()); // huge bytes
        assert!(cbor_decode(&unhex("62c328")).is_err()); // invalid utf-8 text
        assert!(cbor_decode(&unhex("f81f")).is_err()); // reserved simple
                                                       // Deep nesting errors, never overflows the stack.
        let deep = vec![0x81u8; 500];
        assert!(cbor_decode(&deep).is_err());
        let mut forged = CborValue::Null;
        for _ in 0..500 {
            forged = CborValue::Tag(1, Box::new(forged));
        }
        assert!(cbor_encode(&forged).is_err());
        assert!(cbor_encode(&CborValue::Int(1i128 << 70)).is_err());
        // Strict canonical mode refuses indefinite/non-shortest.
        let strict = CborOptions {
            strict_canonical: true,
        };
        assert!(cbor_decode_with(&unhex("9fff"), strict).is_err());
        assert!(cbor_decode_with(&unhex("1800"), strict).is_err());
        assert!(cbor_decode_with(&unhex("1800"), CborOptions::default()).is_ok());
        let (v, used) = cbor_decode_prefix_with(&unhex("0102"), CborOptions::default()).unwrap();
        assert_eq!((v, used), (CborValue::Int(1), 1));
    }

    #[test]
    fn http_request_and_response() {
        let raw = b"POST /submit?q=1 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\nX-Tag: a\r\nX-Tag: b\r\n\r\nhelloGET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let (msg, used) = parse_http_message(raw).unwrap();
        assert_eq!(msg.body, b"hello");
        assert_eq!(msg.header("host"), Some("example.test"));
        assert_eq!(msg.header("x-tag"), Some("a"));
        let (next, _) = parse_http_message(&raw[used..]).unwrap();
        assert!(matches!(next.kind, HttpKind::Request { .. }));
        let resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let (msg, _) = parse_http_message(resp).unwrap();
        assert!(matches!(msg.kind, HttpKind::Response { status: 404, .. }));
        // Chunked with extension and trailer.
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Sum: abc\r\n\r\n";
        let (msg, _) = parse_http_message(chunked).unwrap();
        assert_eq!(msg.body, b"Wikipedia");
        assert_eq!(msg.trailers, vec![("X-Sum".to_string(), "abc".to_string())]);
        // Serialize round-trips and regenerates framing.
        let out = serialize_http_message(&msg).unwrap();
        let (again, _) = parse_http_message(&out).unwrap();
        assert_eq!(again.body, b"Wikipedia");
    }

    #[test]
    fn http_smuggling_refused() {
        for raw in [
            &b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"[..],
            &b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                [..],
            &b"POST / HTTP/1.1\nHost: x\n\n"[..], // bare LF
            &b"POST / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n"[..], // obs-fold
            &b"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nBad Header: x\r\n\r\n"[..],
            &b"HTTP/1.1 204 No Content\r\nContent-Length: 3\r\n\r\nabc"[..],
            &b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
        ] {
            assert!(
                parse_http_message(raw).is_err(),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
        // Identical duplicate Content-Length is legal.
        assert!(parse_http_message(
            b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi"
        )
        .is_ok());
        // Forged message cannot smuggle headers via serialize.
        let forged = HttpMessage {
            kind: HttpKind::Request {
                method: "GET".into(),
                target: "/".into(),
                version: (1, 1),
            },
            headers: vec![("X-Test".into(), "a\r\nInjected: 1".into())],
            body: Vec::new(),
            trailers: Vec::new(),
        };
        assert!(serialize_http_message(&forged).is_err());
    }

    #[test]
    fn mime_content_type_multipart_qp() {
        let ct =
            parse_content_type("multipart/form-data; boundary=\"a;b\"; charset=utf-8").unwrap();
        assert_eq!(ct.mime, "multipart/form-data");
        assert_eq!(ct.param("boundary"), Some("a;b"));
        assert_eq!(ct.param("CHARSET"), Some("utf-8"));
        assert!(parse_content_type("not-a-mime").is_err());
        assert!(parse_content_type("text/plain; x=\"unterminated").is_err());
        let body = b"preamble\r\n--AaB03x\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n--AaB03x\r\nContent-Type: text/plain\r\n\r\nline1\r\nline2\r\n--AaB03x--\r\nepilogue";
        let parts = parse_multipart(body, "AaB03x").unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].body, b"value");
        assert_eq!(parts[1].body, b"line1\r\nline2");
        assert_eq!(parts[1].header("content-type"), Some("text/plain"));
        assert!(parse_multipart(body, "wrong").is_err());
        assert!(parse_multipart(body, "").is_err());
        assert_eq!(
            quoted_printable_decode("caf=C3=A9 =\r\nsoft").unwrap(),
            "café soft".as_bytes()
        );
        assert!(quoted_printable_decode("bad=zz").is_err());
    }

    #[test]
    fn markdown_blocks_and_inline() {
        let html = markdown_to_html("# Title *em*\n\nHello **bold** and `code <x>` and [link](https://example.test \"T\").\n").unwrap();
        assert_eq!(html, "<h1>Title <em>em</em></h1>\n<p>Hello <strong>bold</strong> and <code>code &lt;x&gt;</code> and <a href=\"https://example.test\" title=\"T\">link</a>.</p>\n");
        assert_eq!(
            markdown_to_html("Setext\n======\n\nSub\n---\n").unwrap(),
            "<h1>Setext</h1>\n<h2>Sub</h2>\n"
        );
        assert_eq!(
            markdown_to_html("```rust\nlet x = 1 < 2;\n```\n").unwrap(),
            "<pre><code class=\"language-rust\">let x = 1 &lt; 2;\n</code></pre>\n"
        );
        assert_eq!(
            markdown_to_html("> quoted\n> more\n").unwrap(),
            "<blockquote>\n<p>quoted\nmore</p>\n</blockquote>\n"
        );
        assert_eq!(markdown_to_html("- one\n- [x] done\n- [ ] todo\n").unwrap(),
            "<ul>\n<li>one</li>\n<li><input type=\"checkbox\" disabled checked /> done</li>\n<li><input type=\"checkbox\" disabled /> todo</li>\n</ul>\n");
        assert_eq!(
            markdown_to_html("3. three\n4. four\n").unwrap(),
            "<ol start=\"3\">\n<li>three</li>\n<li>four</li>\n</ol>\n"
        );
        let table = markdown_to_html("| A | B |\n|:--|--:|\n| 1 | 2 |\n").unwrap();
        assert!(
            table.contains("<th style=\"text-align:left\">A</th>"),
            "{table}"
        );
        assert!(
            table.contains("<td style=\"text-align:right\">2</td>"),
            "{table}"
        );
        assert_eq!(markdown_to_html("---\n").unwrap(), "<hr />\n");
        // Nested list.
        let nested = markdown_to_html("- outer\n  - inner\n- back\n").unwrap();
        assert!(
            nested.contains("<li>outer") && nested.contains("<li>inner</li>"),
            "{nested}"
        );
    }

    #[test]
    fn markdown_links_refs_and_safety() {
        let html = markdown_to_html("[ref link][id] and [shortcut]\n\n[id]: https://example.test \"Title\"\n[shortcut]: /local\n").unwrap();
        assert!(
            html.contains("<a href=\"https://example.test\" title=\"Title\">ref link</a>"),
            "{html}"
        );
        assert!(html.contains("<a href=\"/local\">shortcut</a>"), "{html}");
        // Dangerous schemes drop the link, keep the text.
        let evil =
            markdown_to_html("[click](javascript:alert(1)) ![x](data:text/html;base64,AAAA)\n")
                .unwrap();
        assert!(
            !evil.contains("javascript:") && !evil.contains("<img"),
            "{evil}"
        );
        assert!(evil.contains("click"), "{evil}");
        // Raw HTML is escaped, never passed through.
        let raw = markdown_to_html("<script>alert(1)</script>\n").unwrap();
        assert!(!raw.contains("<script>"), "{raw}");
        assert_eq!(markdown_to_html("![alt](img.png) <https://example.test> <a@b.test>\n").unwrap(),
            "<p><img src=\"img.png\" alt=\"alt\" /> <a href=\"https://example.test\">https://example.test</a> <a href=\"mailto:a@b.test\">a@b.test</a></p>\n");
        assert_eq!(
            markdown_to_html("snake_case_name and ~~gone~~ &amp; &copy; &#65;\n").unwrap(),
            "<p>snake_case_name and <del>gone</del> &amp; © A</p>\n"
        );
        assert_eq!(
            markdown_to_html("hard\\\nbreak\n").unwrap(),
            "<p>hard<br />\nbreak</p>\n"
        );
        // Hostile nesting errors instead of overflowing.
        let deep_quote = format!("{} x\n", ">".repeat(200));
        assert!(parse_markdown(&deep_quote).is_err());
        let deep_emph = format!("{}x{}\n", "*".repeat(500), "*".repeat(500));
        assert!(markdown_to_html(&deep_emph).is_ok());
    }

    #[test]
    fn uuid_parse_versions_timestamps() {
        let id = Uuid::parse("6ba7b810-9dad-11d1-80b4-00c04fd430c8").unwrap();
        assert_eq!(id.version(), 1);
        assert_eq!(id.variant(), "rfc9562");
        assert_eq!(id.to_string(), "6ba7b810-9dad-11d1-80b4-00c04fd430c8");
        assert_eq!(
            Uuid::parse("{6BA7B810-9DAD-11D1-80B4-00C04FD430C8}").unwrap(),
            id
        );
        assert_eq!(Uuid::parse(&id.to_simple()).unwrap(), id);
        assert_eq!(
            Uuid::parse("urn:uuid:6ba7b810-9dad-11d1-80b4-00c04fd430c8").unwrap(),
            id
        );
        assert!(Uuid::parse("6ba7b8109dad-11d1-80b4-00c04fd430c8").is_err());
        assert!(Uuid::parse("zzzzzzzz-9dad-11d1-80b4-00c04fd430c8").is_err());
        let v4 = Uuid::v4_from_entropy([0xff; 16]);
        assert_eq!(v4.version(), 4);
        assert_eq!(v4.variant(), "rfc9562");
        let v7 = Uuid::v7_from_parts(1_700_000_000_000, [0xab; 10]).unwrap();
        assert_eq!(v7.version(), 7);
        assert_eq!(v7.timestamp_unix_ms(), Some(1_700_000_000_000));
        assert!(Uuid::v7_from_parts(1u64 << 48, [0; 10]).is_err());
        // v1 timestamp round-trip via a known instant:
        // build v1 fields for unix 0 by hand is fiddly; the
        // well-known example UUID dates to Feb 1998.
        let ms = id.timestamp_unix_ms().unwrap();
        assert!((880_000_000_000..900_000_000_000).contains(&ms), "{ms}");
        assert_eq!(v4.timestamp_unix_ms(), None);
    }

    #[test]
    fn ulid_roundtrip() {
        let ulid = Ulid::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        assert_eq!(ulid.timestamp_ms(), 1469922850259);
        assert_eq!(ulid.to_string(), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(Ulid::parse("01arz3ndektsv4rrffq69g5fav").unwrap(), ulid);
        assert!(Ulid::parse("81ARZ3NDEKTSV4RRFFQ69G5FAV").is_err()); // overflow
        assert!(Ulid::parse("01ARZ3NDEKTSV4RRFFQ69G5FAU").is_err()); // U excluded
        assert!(Ulid::parse("short").is_err());
        assert!(Ulid::from_parts(1u64 << 48, [0; 10]).is_err());
        let next = ulid.increment().unwrap();
        assert_eq!(next.timestamp_ms(), ulid.timestamp_ms());
        assert!(next > ulid);
        let maxed = Ulid::from_parts(1, [0xff; 10]).unwrap();
        assert_eq!(maxed.increment(), None);
    }
    #[test]
    fn proof7b_markdown_floods_and_deep_drop() {
        for text in [
            "[".repeat(200_000),
            "<".repeat(200_000),
            "&".repeat(200_000),
            format!("{}]", "[".repeat(100_000)),
        ] {
            let blocks = parse_markdown(&text).unwrap();
            assert!(!blocks.is_empty());
        }
        assert!(parse_markdown("[link](https://example.com) and &amp; <https://x.dev>").is_ok());
        // Forged deep values drop without stack overflow.
        let mut v = CborValue::Null;
        for _ in 0..100_000 {
            v = CborValue::Tag(0, Box::new(v));
        }
        drop(v);
        let mut inline = MdInline::Text("x".into());
        for _ in 0..100_000 {
            inline = MdInline::Emph(vec![inline]);
        }
        drop(inline);
        let mut block = MdBlock::ThematicBreak;
        for _ in 0..100_000 {
            block = MdBlock::BlockQuote(vec![block]);
        }
        drop(block);
        // Forged wide array: node cap charged on push.
        let wide = CborValue::Array(vec![CborValue::Null; MAX_CBOR_NODES + 1]);
        assert!(cbor_encode(&wide).is_err());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_cidr_prefix_never_wraps_through_u8() {
        assert!(Cidr::parse("10.0.0.0/256").is_err());
        assert!(Cidr::parse("::1/384").is_err());
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        let pieces = Cidr::parse("::/0").unwrap().split(0).unwrap();
        assert_eq!(pieces.len(), 1);
        assert_eq!(pieces[0].prefix, 0);
    }
    #[test]
    fn proof14_http_transfer_coding_and_trailers_honest() {
        // Non-chunked codings before chunked are not decoded,
        // so they must be refused, not presented as body.
        assert!(parse_http_message(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n"
        )
        .is_err());
        assert!(parse_http_message(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n"
        )
        .is_err());
        // Trailers must not vanish on serialize.
        let (msg, _) = parse_http_message(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\nX-Sum: abc\r\n\r\n",
        )
        .unwrap();
        assert_eq!(msg.trailers.len(), 1);
        let out = serialize_http_message(&msg).unwrap();
        let (again, _) = parse_http_message(&out).unwrap();
        assert_eq!(again.body, msg.body);
        assert_eq!(again.trailers, msg.trailers);
        // A bodyless status with chunked framing is refused,
        // not left for the next-message parser.
        assert!(parse_http_message(
            b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        .is_err());
        // Forged bodyless status carrying a body refuses.
        let forged = HttpMessage {
            kind: HttpKind::Response {
                version: (1, 1),
                status: 204,
                reason: "No Content".into(),
            },
            headers: Vec::new(),
            body: b"x".to_vec(),
            trailers: Vec::new(),
        };
        assert!(serialize_http_message(&forged).is_err());
    }
}
