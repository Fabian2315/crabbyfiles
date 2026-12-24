//! Public-key signature verification: a small bignum, RSA PKCS#1
//! v1.5 and RSA-PSS (RFC 8017), and ECDSA over NIST P-256 (FIPS
//! 186-4 / SEC 2) implemented from public specifications, std only;
//! Ed25519 (RFC 8032) backed by the pure-Rust `ed25519-dalek` crate
//! since the ADR 0002 crypto migration (docs/DEPENDENCY_AUDIT.md
//! step 1), with our own Ed25519 kept as the labeled
//! `*_reference` fallback below. SHA-256/384/512 live in
//! [`crate::crypto`] (RustCrypto `sha2`).
//!
//! RSA/ECDSA verification inputs are public keys, messages, and
//! signatures, so secret-dependent timing does not apply there.
//! Malformed input returns `false` rather than panicking. RSA and
//! P-256 ECDSA remain our own code in this slice; adopting
//! RustCrypto `rsa`/`p256` is a named follow-up.

use crate::crypto::{sha256, Sha512};
use std::cmp::Ordering;

// ------------------------------------------------------------------ bignum

/// Unsigned big integer, little-endian `u32` limbs, normalized (no
/// trailing zero limbs; zero is the empty vector).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }
    pub fn one() -> Self {
        Self::from_u64(1)
    }
    pub fn from_u64(v: u64) -> Self {
        let mut b = Self {
            limbs: vec![v as u32, (v >> 32) as u32],
        };
        b.normalize();
        b
    }
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(4));
        let mut chunks = bytes.rchunks_exact(4);
        for c in &mut chunks {
            limbs.push(u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut v = 0u32;
            for &byte in rem {
                v = (v << 8) | byte as u32;
            }
            limbs.push(v);
        }
        let mut b = Self { limbs };
        b.normalize();
        b
    }
    pub fn from_le_bytes(bytes: &[u8]) -> Self {
        let mut be = bytes.to_vec();
        be.reverse();
        Self::from_be_bytes(&be)
    }
    /// Minimal big-endian encoding (zero encodes as `[0]`).
    pub fn to_be_bytes(&self) -> Vec<u8> {
        if self.is_zero() {
            return vec![0];
        }
        let mut out = Vec::with_capacity(self.limbs.len() * 4);
        for (i, limb) in self.limbs.iter().enumerate().rev() {
            let bytes = limb.to_be_bytes();
            if i == self.limbs.len() - 1 {
                let skip = bytes.iter().take_while(|&&b| b == 0).count();
                out.extend_from_slice(&bytes[skip..]);
            } else {
                out.extend_from_slice(&bytes);
            }
        }
        out
    }
    /// Big-endian encoding padded/truncated to exactly `len` bytes.
    /// Callers ensure the value fits.
    pub fn to_be_bytes_len(&self, len: usize) -> Vec<u8> {
        let bytes = self.to_be_bytes();
        if bytes.len() >= len {
            return bytes[bytes.len() - len..].to_vec();
        }
        let mut out = vec![0u8; len - bytes.len()];
        out.extend_from_slice(&bytes);
        out
    }
    pub fn to_le_bytes_len(&self, len: usize) -> Vec<u8> {
        let mut be = self.to_be_bytes_len(len);
        be.reverse();
        be
    }
    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }
    pub fn is_even(&self) -> bool {
        self.limbs.first().map(|l| l & 1 == 0).unwrap_or(true)
    }
    pub fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }
    pub fn bit(&self, i: usize) -> bool {
        self.limbs
            .get(i / 32)
            .map(|l| (l >> (i % 32)) & 1 == 1)
            .unwrap_or(false)
    }
    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }
    pub fn add(&self, other: &Self) -> Self {
        let mut limbs = Vec::with_capacity(self.limbs.len().max(other.limbs.len()) + 1);
        let mut carry = 0u64;
        for i in 0..self.limbs.len().max(other.limbs.len()) {
            let sum = *self.limbs.get(i).unwrap_or(&0) as u64
                + *other.limbs.get(i).unwrap_or(&0) as u64
                + carry;
            limbs.push(sum as u32);
            carry = sum >> 32;
        }
        if carry > 0 {
            limbs.push(carry as u32);
        }
        Self { limbs }
    }
    /// `self - other`; requires `self >= other` (returns zero otherwise).
    pub fn sub(&self, other: &Self) -> Self {
        if self < other {
            return Self::zero();
        }
        let mut limbs = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let diff = self.limbs[i] as i64 - *other.limbs.get(i).unwrap_or(&0) as i64 - borrow;
            if diff < 0 {
                limbs.push((diff + (1i64 << 32)) as u32);
                borrow = 1;
            } else {
                limbs.push(diff as u32);
                borrow = 0;
            }
        }
        let mut b = Self { limbs };
        b.normalize();
        b
    }
    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut limbs = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let cur = limbs[i + j] as u64 + a as u64 * b as u64 + carry;
                limbs[i + j] = cur as u32;
                carry = cur >> 32;
            }
            limbs[i + other.limbs.len()] = carry as u32;
        }
        let mut b = Self { limbs };
        b.normalize();
        b
    }
    pub fn shl_bits(&self, shift: usize) -> Self {
        assert!(
            shift <= 1 << 20,
            "BigUint shift exceeds the supported bound"
        );
        if self.is_zero() {
            return Self::zero();
        }
        let limb_shift = shift / 32;
        let bit_shift = shift % 32;
        let mut limbs = vec![0u32; limb_shift];
        let mut carry = 0u32;
        for &limb in &self.limbs {
            limbs.push((limb << bit_shift) | carry);
            carry = if bit_shift == 0 {
                0
            } else {
                limb >> (32 - bit_shift)
            };
        }
        if carry > 0 {
            limbs.push(carry);
        }
        let mut b = Self { limbs };
        b.normalize();
        b
    }
    pub fn shr_bits(&self, shift: usize) -> Self {
        let limb_shift = shift / 32;
        if limb_shift >= self.limbs.len() {
            return Self::zero();
        }
        let bit_shift = shift % 32;
        let mut limbs = Vec::with_capacity(self.limbs.len() - limb_shift);
        for i in limb_shift..self.limbs.len() {
            let low = self.limbs[i] >> bit_shift;
            let high = if bit_shift == 0 {
                0
            } else {
                self.limbs
                    .get(i + 1)
                    .map(|l| l << (32 - bit_shift))
                    .unwrap_or(0)
            };
            limbs.push(low | high);
        }
        let mut b = Self { limbs };
        b.normalize();
        b
    }
    /// Division with remainder (Knuth Algorithm D, TAOCP vol. 2 §4.3.1).
    pub fn divmod(&self, divisor: &Self) -> (Self, Self) {
        // Division by zero has no quotient/remainder pair; the
        // old (0, self) return read as a successful result.
        assert!(!divisor.is_zero(), "BigUint division by zero");
        if self < divisor {
            return (Self::zero(), self.clone());
        }
        if divisor.limbs.len() == 1 {
            let d = divisor.limbs[0] as u64;
            let mut quotient = vec![0u32; self.limbs.len()];
            let mut rem = 0u64;
            for i in (0..self.limbs.len()).rev() {
                let cur = (rem << 32) | self.limbs[i] as u64;
                quotient[i] = (cur / d) as u32;
                rem = cur % d;
            }
            let mut q = Self { limbs: quotient };
            q.normalize();
            return (q, Self::from_u64(rem));
        }
        let shift = divisor.limbs.last().unwrap().leading_zeros() as usize;
        let v = divisor.shl_bits(shift);
        let mut u = self.shl_bits(shift).limbs;
        let n = v.limbs.len();
        let m = u.len() - n;
        u.push(0);
        let mut quotient = vec![0u32; m + 1];
        let v_top = v.limbs[n - 1] as u64;
        let v_next = v.limbs[n - 2] as u64;
        for j in (0..=m).rev() {
            let numerator = ((u[j + n] as u64) << 32) | u[j + n - 1] as u64;
            let mut qhat = numerator / v_top;
            let mut rhat = numerator % v_top;
            loop {
                if qhat >= (1u64 << 32) || qhat * v_next > ((rhat << 32) | u[j + n - 2] as u64) {
                    qhat -= 1;
                    rhat += v_top;
                    if rhat < (1u64 << 32) {
                        continue;
                    }
                }
                break;
            }
            // u[j..=j+n] -= qhat * v
            let mut borrow = 0i64;
            let mut carry = 0u64;
            for i in 0..n {
                let product = qhat * v.limbs[i] as u64 + carry;
                carry = product >> 32;
                let diff = u[j + i] as i64 - (product as u32) as i64 - borrow;
                if diff < 0 {
                    u[j + i] = (diff + (1i64 << 32)) as u32;
                    borrow = 1;
                } else {
                    u[j + i] = diff as u32;
                    borrow = 0;
                }
            }
            let diff = u[j + n] as i64 - carry as i64 - borrow;
            if diff < 0 {
                // qhat was one too large: add divisor back.
                u[j + n] = (diff + (1i64 << 32)) as u32;
                qhat -= 1;
                let mut carry = 0u64;
                for i in 0..n {
                    let sum = u[j + i] as u64 + v.limbs[i] as u64 + carry;
                    u[j + i] = sum as u32;
                    carry = sum >> 32;
                }
                u[j + n] = u[j + n].wrapping_add(carry as u32);
            } else {
                u[j + n] = diff as u32;
            }
            quotient[j] = qhat as u32;
        }
        let mut q = Self { limbs: quotient };
        q.normalize();
        let mut r = Self { limbs: u };
        r.normalize();
        (q, r.shr_bits(shift))
    }
    pub fn rem(&self, modulus: &Self) -> Self {
        self.divmod(modulus).1
    }
    pub fn modmul(&self, other: &Self, modulus: &Self) -> Self {
        self.mul(other).rem(modulus)
    }
    pub fn modpow(&self, exponent: &Self, modulus: &Self) -> Self {
        assert!(!modulus.is_zero(), "BigUint modpow with zero modulus");
        if modulus == &Self::one() {
            return Self::zero();
        }
        let mut result = Self::one();
        let mut base = self.rem(modulus);
        for i in 0..exponent.bit_len() {
            if exponent.bit(i) {
                result = result.modmul(&base, modulus);
            }
            base = base.modmul(&base, modulus);
        }
        result
    }
    /// Modular inverse modulo a prime via Fermat's little theorem.
    pub fn modinv_prime(&self, prime: &Self) -> Self {
        self.modpow(&prime.sub(&Self::from_u64(2)), prime)
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => self.limbs.iter().rev().cmp(other.limbs.iter().rev()),
            ord => ord,
        }
    }
}
impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn mod_add(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    let sum = a.add(b);
    if sum >= *m {
        sum.sub(m)
    } else {
        sum
    }
}
fn mod_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    if a >= b {
        a.sub(b)
    } else {
        a.add(m).sub(b)
    }
}

// ------------------------------------------------------------------- hashes

/// Hash algorithms used by the signature schemes here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => sha256(data).to_vec(),
            HashAlg::Sha384 => sha512_family(data, true)[..48].to_vec(),
            HashAlg::Sha512 => sha512_family(data, false).to_vec(),
        }
    }
    pub fn digest_len(&self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }
    /// DER prefix of DigestInfo (RFC 8017) up to the hash bytes.
    fn digest_info_prefix(&self) -> &'static [u8] {
        match self {
            HashAlg::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            HashAlg::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            HashAlg::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            "2.16.840.1.101.3.4.2.1" => Some(HashAlg::Sha256),
            "2.16.840.1.101.3.4.2.2" => Some(HashAlg::Sha384),
            "2.16.840.1.101.3.4.2.3" => Some(HashAlg::Sha512),
            _ => None,
        }
    }
}

/// SHA-512 (or SHA-384 with its IV; caller truncates) per FIPS 180-4,
/// via the streaming implementation in [`crate::crypto`].
pub fn sha512_family(data: &[u8], sha384: bool) -> [u8; 64] {
    let mut h = if sha384 {
        Sha512::new_sha384()
    } else {
        Sha512::new()
    };
    h.update(data);
    h.finalize()
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    sha512_family(data, false)
}
pub fn sha384(data: &[u8]) -> [u8; 48] {
    sha512_family(data, true)[..48].try_into().unwrap()
}

// ---------------------------------------------------------------------- RSA

/// An RSA public key.
#[derive(Clone, Debug)]
pub struct RsaPublicKey {
    pub modulus: BigUint,
    pub exponent: BigUint,
}

impl RsaPublicKey {
    pub fn new(modulus_be: &[u8], exponent_be: &[u8]) -> Self {
        Self {
            modulus: BigUint::from_be_bytes(modulus_be),
            exponent: BigUint::from_be_bytes(exponent_be),
        }
    }
    fn key_bytes(&self) -> usize {
        self.modulus.bit_len().div_ceil(8)
    }
    /// RSA verification primitive: signature^e mod n, or `None` when the
    /// signature is not a valid representative (wrong length or >= n).
    fn public_op(&self, signature: &[u8]) -> Option<Vec<u8>> {
        let k = self.key_bytes();
        // Exponent sanity is load-bearing: e=1 makes the
        // signature itself the encoded message (forgeable by
        // anyone), even e has no inverse, and absurd modulus /
        // exponent sizes are a verification DoS.
        if signature.len() != k
            || self.modulus.is_even()
            || !(512..=8192).contains(&self.modulus.bit_len())
            || self.exponent.bit_len() < 2
            || self.exponent.bit_len() > 256
            || self.exponent.is_even()
            || self.exponent >= self.modulus
        {
            return None;
        }
        let s = BigUint::from_be_bytes(signature);
        if s >= self.modulus {
            return None;
        }
        Some(s.modpow(&self.exponent, &self.modulus).to_be_bytes_len(k))
    }

    /// RSASSA-PKCS1-v1_5 verification with strict EM checking
    /// (RFC 8017 §8.2.2): the full encoded message is reconstructed and
    /// compared, so no lax padding parsing is possible.
    pub fn verify_pkcs1_v15(&self, hash: HashAlg, message: &[u8], signature: &[u8]) -> bool {
        let Some(em) = self.public_op(signature) else {
            return false;
        };
        let digest = hash.digest(message);
        let prefix = hash.digest_info_prefix();
        let t_len = prefix.len() + digest.len();
        if em.len() < t_len + 11 {
            return false;
        }
        let mut expected = Vec::with_capacity(em.len());
        expected.push(0x00);
        expected.push(0x01);
        expected.resize(em.len() - t_len - 1, 0xff);
        expected.push(0x00);
        expected.extend_from_slice(prefix);
        expected.extend_from_slice(&digest);
        em == expected
    }

    /// RSASSA-PSS verification (RFC 8017 §8.1.2) with MGF1. The salt
    /// length is recovered from the encoding; when `expected_salt_len`
    /// is given it must match exactly.
    pub fn verify_pss(
        &self,
        hash: HashAlg,
        mgf_hash: HashAlg,
        expected_salt_len: Option<usize>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let Some(em) = self.public_op(signature) else {
            return false;
        };
        let em_bits = self.modulus.bit_len() - 1;
        let em_len = em_bits.div_ceil(8);
        // public_op returns k bytes; EMSA-PSS works on em_len bytes
        // (equal unless the modulus bit length is 1 mod 8).
        let em = &em[em.len() - em_len..];
        let h_len = hash.digest_len();
        if em_len < h_len + 2 || em[em_len - 1] != 0xbc {
            return false;
        }
        let (masked_db, rest) = em.split_at(em_len - h_len - 1);
        let h = &rest[..h_len];
        let top_bits = 8 * em_len - em_bits;
        if top_bits > 0 && masked_db[0] >> (8 - top_bits) != 0 {
            return false;
        }
        let mask = mgf1(mgf_hash, h, em_len - h_len - 1);
        let mut db: Vec<u8> = masked_db.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
        db[0] &= 0xffu8 >> top_bits;
        // DB = PS (zeros) || 0x01 || salt
        let mut i = 0;
        while i < db.len() && db[i] == 0 {
            i += 1;
        }
        if i >= db.len() || db[i] != 0x01 {
            return false;
        }
        let salt = &db[i + 1..];
        if let Some(expected) = expected_salt_len {
            if salt.len() != expected {
                return false;
            }
        }
        let m_hash = hash.digest(message);
        let mut m_prime = vec![0u8; 8];
        m_prime.extend_from_slice(&m_hash);
        m_prime.extend_from_slice(salt);
        hash.digest(&m_prime) == h
    }
}

/// MGF1 mask generation (RFC 8017 §B.2.1).
pub fn mgf1(hash: HashAlg, seed: &[u8], len: usize) -> Vec<u8> {
    assert!(len <= 1 << 20, "MGF1 output exceeds the supported bound");
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hash.digest(&input));
        counter += 1;
    }
    out.truncate(len);
    out
}

// -------------------------------------------------------------------- ECDSA

/// NIST P-256 domain parameters (SEC 2).
struct P256 {
    p: BigUint,
    a: BigUint,
    b: BigUint,
    gx: BigUint,
    gy: BigUint,
    n: BigUint,
}

fn p256() -> P256 {
    let h = |s: &str| {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        BigUint::from_be_bytes(&bytes)
    };
    P256 {
        p: h("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        a: h("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc"),
        b: h("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        gx: h("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
        gy: h("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        n: h("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    }
}

/// Jacobian point (X, Y, Z) with affine x = X/Z², y = Y/Z³; Z = 0 is
/// the point at infinity.
#[derive(Clone)]
struct JacPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl JacPoint {
    fn infinity() -> Self {
        Self {
            x: BigUint::zero(),
            y: BigUint::one(),
            z: BigUint::zero(),
        }
    }
    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }
    fn double(&self, c: &P256) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::infinity();
        }
        let p = &c.p;
        // S = 4XY², M = 3X² + aZ⁴
        let y2 = self.y.modmul(&self.y, p);
        let s = BigUint::from_u64(4).modmul(&self.x, p).modmul(&y2, p);
        let z2 = self.z.modmul(&self.z, p);
        let z4 = z2.modmul(&z2, p);
        let m = mod_add(
            &BigUint::from_u64(3).modmul(&self.x.modmul(&self.x, p), p),
            &c.a.modmul(&z4, p),
            p,
        );
        let x3 = mod_sub(&m.modmul(&m, p), &mod_add(&s, &s, p), p);
        let y4 = y2.modmul(&y2, p);
        let y3 = mod_sub(
            &m.modmul(&mod_sub(&s, &x3, p), p),
            &BigUint::from_u64(8).modmul(&y4, p),
            p,
        );
        let z3 = BigUint::from_u64(2).modmul(&self.y, p).modmul(&self.z, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
    fn add(&self, other: &Self, c: &P256) -> Self {
        if self.is_infinity() {
            return other.clone();
        }
        if other.is_infinity() {
            return self.clone();
        }
        let p = &c.p;
        let z1z1 = self.z.modmul(&self.z, p);
        let z2z2 = other.z.modmul(&other.z, p);
        let u1 = self.x.modmul(&z2z2, p);
        let u2 = other.x.modmul(&z1z1, p);
        let s1 = self.y.modmul(&other.z, p).modmul(&z2z2, p);
        let s2 = other.y.modmul(&self.z, p).modmul(&z1z1, p);
        if u1 == u2 {
            if s1 != s2 {
                return Self::infinity();
            }
            return self.double(c);
        }
        let h = mod_sub(&u2, &u1, p);
        let r = mod_sub(&s2, &s1, p);
        let h2 = h.modmul(&h, p);
        let h3 = h2.modmul(&h, p);
        let x3 = mod_sub(
            &mod_sub(&r.modmul(&r, p), &h3, p),
            &mod_add(&u1.modmul(&h2, p), &u1.modmul(&h2, p), p),
            p,
        );
        let y3 = mod_sub(
            &r.modmul(&mod_sub(&u1.modmul(&h2, p), &x3, p), p),
            &s1.modmul(&h3, p),
            p,
        );
        let z3 = h.modmul(&self.z, p).modmul(&other.z, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
    fn scalar_mul(&self, k: &BigUint, c: &P256) -> Self {
        let mut result = Self::infinity();
        for i in (0..k.bit_len()).rev() {
            result = result.double(c);
            if k.bit(i) {
                result = result.add(self, c);
            }
        }
        result
    }
    fn to_affine(&self, c: &P256) -> Option<(BigUint, BigUint)> {
        if self.is_infinity() {
            return None;
        }
        let z_inv = self.z.modinv_prime(&c.p);
        let z_inv2 = z_inv.modmul(&z_inv, &c.p);
        let z_inv3 = z_inv2.modmul(&z_inv, &c.p);
        Some((self.x.modmul(&z_inv2, &c.p), self.y.modmul(&z_inv3, &c.p)))
    }
}

/// An ECDSA P-256 public key (uncompressed point coordinates).
#[derive(Clone, Debug)]
pub struct P256PublicKey {
    pub x: BigUint,
    pub y: BigUint,
}

impl P256PublicKey {
    /// From SEC 1 uncompressed encoding `04 || X || Y`.
    pub fn from_uncompressed(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return None;
        }
        let key = Self {
            x: BigUint::from_be_bytes(&bytes[1..33]),
            y: BigUint::from_be_bytes(&bytes[33..65]),
        };
        if key.on_curve() {
            Some(key)
        } else {
            None
        }
    }
    pub fn on_curve(&self) -> bool {
        let c = p256();
        if self.x >= c.p || self.y >= c.p {
            return false;
        }
        let lhs = self.y.modmul(&self.y, &c.p);
        let rhs = mod_add(
            &mod_add(
                &self.x.modmul(&self.x, &c.p).modmul(&self.x, &c.p),
                &c.a.modmul(&self.x, &c.p),
                &c.p,
            ),
            &c.b,
            &c.p,
        );
        lhs == rhs
    }

    /// ECDSA verification (FIPS 186-4). `signature` is either DER
    /// (`SEQUENCE { r, s }`, as in X.509) or raw `r || s` (64 bytes,
    /// as in TLS 1.3 CertificateVerify... which is DER too; raw is the
    /// JOSE form).
    pub fn verify(&self, hash: HashAlg, message: &[u8], signature: &[u8]) -> bool {
        // Public fields: a directly-constructed off-curve point
        // must never reach the group arithmetic.
        if !self.on_curve() {
            return false;
        }
        let Some((r, s)) = parse_ecdsa_signature(signature) else {
            return false;
        };
        let c = p256();
        if r.is_zero() || r >= c.n || s.is_zero() || s >= c.n {
            return false;
        }
        // e = leftmost bitlen(n) bits of the hash.
        let digest = hash.digest(message);
        let mut e = BigUint::from_be_bytes(&digest);
        let excess = digest.len() * 8 - c.n.bit_len();
        if excess > 0 {
            e = e.shr_bits(excess);
        }
        let w = s.modinv_prime(&c.n);
        let u1 = e.modmul(&w, &c.n);
        let u2 = r.modmul(&w, &c.n);
        let g = JacPoint {
            x: c.gx.clone(),
            y: c.gy.clone(),
            z: BigUint::one(),
        };
        let q = JacPoint {
            x: self.x.clone(),
            y: self.y.clone(),
            z: BigUint::one(),
        };
        let point = g.scalar_mul(&u1, &c).add(&q.scalar_mul(&u2, &c), &c);
        match point.to_affine(&c) {
            Some((x, _)) => x.rem(&c.n) == r,
            None => false,
        }
    }
}

fn parse_ecdsa_signature(signature: &[u8]) -> Option<(BigUint, BigUint)> {
    if signature.len() == 64 {
        return Some((
            BigUint::from_be_bytes(&signature[..32]),
            BigUint::from_be_bytes(&signature[32..]),
        ));
    }
    // DER SEQUENCE of two INTEGERs, exact length.
    let mut pos = 0;
    let seq = der_read(signature, &mut pos)?;
    if seq.0 != 0x30 || pos != signature.len() {
        return None;
    }
    let mut inner = 0;
    let r = der_read(seq.1, &mut inner)?;
    let s = der_read(seq.1, &mut inner)?;
    if r.0 != 0x02 || s.0 != 0x02 || inner != seq.1.len() {
        return None;
    }
    // INTEGERs are canonical non-negative DER: a leading 0x00
    // only as the sign pad for a high-bit next byte, at most
    // 33 bytes for a P-256 scalar.
    let strip = |b: &[u8]| -> Option<BigUint> {
        if b.is_empty()
            || b.len() > 33
            || b[0] & 0x80 != 0
            || (b.len() > 1 && b[0] == 0 && b[1] & 0x80 == 0)
        {
            return None;
        }
        Some(BigUint::from_be_bytes(b))
    };
    Some((strip(r.1)?, strip(s.1)?))
}

// ------------------------------------------------------------------ Ed25519
//
// Production Ed25519 is `ed25519-dalek` (verify_strict for
// verification). The BigUint implementation in this section is our
// own, kept as REFERENCE / FALLBACK only (`*_reference` functions);
// dual-run tests check dalek against it and the RFC 8032 / OpenSSL
// vectors. Do not call the `*_reference` functions from new
// production code.

fn ed_p() -> BigUint {
    BigUint::one().shl_bits(255).sub(&BigUint::from_u64(19))
}
fn ed_l() -> BigUint {
    // Group order L = 2^252 + 27742317777372353535851937790883648493.
    let tail = BigUint::from_be_bytes(&[
        0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3,
        0xed,
    ]);
    BigUint::one().shl_bits(252).add(&tail)
}
fn ed_d(p: &BigUint) -> BigUint {
    // d = -121665/121666 mod p
    let num = p.sub(&BigUint::from_u64(121665));
    num.modmul(&BigUint::from_u64(121666).modinv_prime(p), p)
}

/// Extended twisted-Edwards point (X, Y, Z, T), a = -1.
#[derive(Clone)]
struct EdPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
    t: BigUint,
}

impl EdPoint {
    fn identity() -> Self {
        Self {
            x: BigUint::zero(),
            y: BigUint::one(),
            z: BigUint::one(),
            t: BigUint::zero(),
        }
    }
    fn add(&self, other: &Self, p: &BigUint, d: &BigUint) -> Self {
        let a = mod_sub(&self.y, &self.x, p).modmul(&mod_sub(&other.y, &other.x, p), p);
        let b = mod_add(&self.y, &self.x, p).modmul(&mod_add(&other.y, &other.x, p), p);
        let c = BigUint::from_u64(2)
            .modmul(d, p)
            .modmul(&self.t, p)
            .modmul(&other.t, p);
        let dd = BigUint::from_u64(2).modmul(&self.z, p).modmul(&other.z, p);
        let e = mod_sub(&b, &a, p);
        let f = mod_sub(&dd, &c, p);
        let g = mod_add(&dd, &c, p);
        let h = mod_add(&b, &a, p);
        Self {
            x: e.modmul(&f, p),
            y: g.modmul(&h, p),
            t: e.modmul(&h, p),
            z: f.modmul(&g, p),
        }
    }
    fn scalar_mul(&self, k: &BigUint, p: &BigUint, d: &BigUint) -> Self {
        let mut result = Self::identity();
        for i in (0..k.bit_len()).rev() {
            result = result.add(&result.clone(), p, d);
            if k.bit(i) {
                result = result.add(self, p, d);
            }
        }
        result
    }
    fn is_identity(&self, p: &BigUint) -> bool {
        // Affine (0, 1): X = 0 and Y = Z.
        self.x.rem(p).is_zero() && self.y.rem(p) == self.z.rem(p)
    }
    fn equals(&self, other: &Self, p: &BigUint) -> bool {
        self.x.modmul(&other.z, p) == other.x.modmul(&self.z, p)
            && self.y.modmul(&other.z, p) == other.y.modmul(&self.z, p)
    }
    fn decompress(bytes: &[u8], p: &BigUint, d: &BigUint) -> Option<Self> {
        if bytes.len() != 32 {
            return None;
        }
        let sign = bytes[31] >> 7;
        let mut y_bytes = bytes.to_vec();
        y_bytes[31] &= 0x7f;
        let y = BigUint::from_le_bytes(&y_bytes);
        if y >= *p {
            return None;
        }
        // x² = (y² - 1) / (d·y² + 1)
        let y2 = y.modmul(&y, p);
        let num = mod_sub(&y2, &BigUint::one(), p);
        let den = mod_add(&d.modmul(&y2, p), &BigUint::one(), p);
        let x2 = num.modmul(&den.modinv_prime(p), p);
        // x = (x²)^((p+3)/8); adjust by sqrt(-1) if needed.
        let exp = p.add(&BigUint::from_u64(3)).shr_bits(3);
        let mut x = x2.modpow(&exp, p);
        if x.modmul(&x, p) != x2 {
            let i = BigUint::from_u64(2).modpow(&p.sub(&BigUint::one()).shr_bits(2), p);
            x = x.modmul(&i, p);
            if x.modmul(&x, p) != x2 {
                return None;
            }
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        if (x.bit(0) as u8) != sign {
            x = p.sub(&x);
        }
        let t = x.modmul(&y, p);
        Some(Self {
            x,
            y,
            z: BigUint::one(),
            t,
        })
    }
}

/// REFERENCE / FALLBACK Ed25519 verification (our own code, RFC
/// 8032 §5.1.7), cofactorless equation [S]B = R + [H(R‖A‖M)]A, with
/// S range and small-order rejection. Production verification is
/// [`verify_ed25519`] (`ed25519-dalek`).
pub fn verify_ed25519_reference(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != 32 || signature.len() != 64 {
        return false;
    }
    let p = ed_p();
    let d = ed_d(&p);
    let (r_bytes, s_bytes) = signature.split_at(32);
    let s = BigUint::from_le_bytes(s_bytes);
    if s >= ed_l() {
        return false;
    }
    let Some(a_point) = EdPoint::decompress(public_key, &p, &d) else {
        return false;
    };
    let Some(r_point) = EdPoint::decompress(r_bytes, &p, &d) else {
        return false;
    };
    // Reject small-order public key / R (order dividing 8).
    let eight = BigUint::from_u64(8);
    if a_point.scalar_mul(&eight, &p, &d).is_identity(&p)
        || r_point.scalar_mul(&eight, &p, &d).is_identity(&p)
    {
        return false;
    }
    // Base point: y = 4/5, x even.
    let by = BigUint::from_u64(4).modmul(&BigUint::from_u64(5).modinv_prime(&p), &p);
    let mut base_enc = by.to_le_bytes_len(32);
    base_enc[31] &= 0x7f;
    let Some(base) = EdPoint::decompress(&base_enc, &p, &d) else {
        return false;
    };
    let mut hash_input = Vec::with_capacity(64 + message.len());
    hash_input.extend_from_slice(r_bytes);
    hash_input.extend_from_slice(public_key);
    hash_input.extend_from_slice(message);
    let h = BigUint::from_le_bytes(&sha512(&hash_input));
    let lhs = base.scalar_mul(&s, &p, &d);
    let rhs = r_point.add(&a_point.scalar_mul(&h, &p, &d), &p, &d);
    lhs.equals(&rhs, &p)
}

fn ed_base(p: &BigUint, d: &BigUint) -> EdPoint {
    // Base point: y = 4/5, x even (same construction as verification).
    let by = BigUint::from_u64(4).modmul(&BigUint::from_u64(5).modinv_prime(p), p);
    let mut base_enc = by.to_le_bytes_len(32);
    base_enc[31] &= 0x7f;
    EdPoint::decompress(&base_enc, p, d).expect("ed25519 base point decompresses")
}

impl EdPoint {
    /// Compressed encoding: little-endian affine y with the sign of x
    /// in the top bit (RFC 8032 §5.1.2).
    fn compress(&self, p: &BigUint) -> [u8; 32] {
        let z_inv = self.z.modinv_prime(p);
        let x = self.x.modmul(&z_inv, p);
        let y = self.y.modmul(&z_inv, p);
        let mut out = [0u8; 32];
        out.copy_from_slice(&y.to_le_bytes_len(32));
        if x.bit(0) {
            out[31] |= 0x80;
        }
        out
    }
}

/// Expand a 32-byte Ed25519 seed into (clamped scalar, nonce prefix,
/// public key) per RFC 8032 §5.1.5.
fn ed_expand(seed: &[u8; 32]) -> (BigUint, [u8; 32], [u8; 32]) {
    let hash = sha512(seed);
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&hash[..32]);
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 63;
    scalar_bytes[31] |= 64;
    let scalar = BigUint::from_le_bytes(&scalar_bytes);
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&hash[32..]);
    let p = ed_p();
    let d = ed_d(&p);
    let public = ed_base(&p, &d).scalar_mul(&scalar, &p, &d).compress(&p);
    (scalar, prefix, public)
}

/// REFERENCE / FALLBACK Ed25519 public-key derivation (our own
/// variable-time BigUint code). Production is
/// [`ed25519_public_key`] (`ed25519-dalek`).
pub fn ed25519_public_key_reference(seed: &[u8; 32]) -> [u8; 32] {
    ed_expand(seed).2
}

/// REFERENCE / FALLBACK Ed25519 signing (our own variable-time
/// BigUint code, RFC 8032 §5.1.6). Production signing is
/// [`sign_ed25519`] (`ed25519-dalek`).
pub fn sign_ed25519_reference(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let (scalar, prefix, public) = ed_expand(seed);
    let p = ed_p();
    let d = ed_d(&p);
    let l = ed_l();
    let mut nonce_input = Vec::with_capacity(32 + message.len());
    nonce_input.extend_from_slice(&prefix);
    nonce_input.extend_from_slice(message);
    let r = BigUint::from_le_bytes(&sha512(&nonce_input)).rem(&l);
    let r_enc = ed_base(&p, &d).scalar_mul(&r, &p, &d).compress(&p);
    let mut hash_input = Vec::with_capacity(64 + message.len());
    hash_input.extend_from_slice(&r_enc);
    hash_input.extend_from_slice(&public);
    hash_input.extend_from_slice(message);
    let k = BigUint::from_le_bytes(&sha512(&hash_input)).rem(&l);
    let s = r.add(&k.mul(&scalar)).rem(&l);
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r_enc);
    signature[32..].copy_from_slice(&s.to_le_bytes_len(32));
    signature
}

/// Ed25519 verification (RFC 8032) via `ed25519-dalek`, using
/// `verify_strict`: rejects small-order/weak public keys and R,
/// non-canonical S, and the other malleability cases — matching
/// (and strengthening) the reference implementation's checks.
/// Malformed lengths return `false`.
pub fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(public_key) = <&[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = <&[u8; 64]>::try_from(signature) else {
        return false;
    };
    let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    verifying_key.verify_strict(message, &signature).is_ok()
}

/// Derive the Ed25519 public key for a 32-byte seed
/// (`ed25519-dalek`). Used by release tooling to publish the
/// update-signing key and by SFTP client authentication; the app
/// itself mostly verifies.
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Ed25519 signing (RFC 8032, deterministic nonce) via
/// `ed25519-dalek`. Used for release manifests (see
/// `crabby_core::update`) and SFTP client authentication.
pub fn sign_ed25519(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer as _;
    ed25519_dalek::SigningKey::from_bytes(seed)
        .sign(message)
        .to_bytes()
}

// ------------------------------------------------------------- DER / SPKI

/// Minimal DER reader: returns (tag, content) and advances `pos`.
fn der_read<'a>(input: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    if *pos + 2 > input.len() {
        return None;
    }
    let tag = input[*pos];
    if tag & 0x1f == 0x1f {
        return None; // multi-byte tags are not DER here
    }
    let first_len = input[*pos + 1];
    *pos += 2;
    let len = if first_len & 0x80 == 0 {
        first_len as usize
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || *pos + n > input.len() {
            return None;
        }
        // DER length must be minimal: no leading zero length
        // byte, and long form only for lengths >= 128.
        if input[*pos] == 0 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | input[*pos + i] as usize;
        }
        if len < 128 {
            return None;
        }
        *pos += n;
        len
    };
    if *pos + len > input.len() {
        return None;
    }
    let content = &input[*pos..*pos + len];
    *pos += len;
    Some((tag, content))
}

/// Canonical non-negative DER INTEGER content -> value.
/// Rejects empty, negative, and non-minimal leading-zero forms.
fn der_uint(content: &[u8]) -> Option<u64> {
    if content.is_empty() || content[0] & 0x80 != 0 {
        return None;
    }
    if content.len() > 1 && content[0] == 0 && content[1] & 0x80 == 0 {
        return None;
    }
    let digits = if content.len() > 1 && content[0] == 0 {
        &content[1..]
    } else {
        content
    };
    if digits.len() > 8 {
        return None;
    }
    Some(digits.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64))
}

fn oid_to_string(content: &[u8]) -> Option<String> {
    if content.is_empty() {
        return None;
    }
    // Base-128 subidentifiers, DER-minimal (no leading 0x80)
    // and overflow-checked: a wrapping arc could alias a
    // trusted OID (e.g. Ed25519) onto hostile parameters.
    let mut subids: Vec<u64> = Vec::new();
    let mut i = 0;
    while i < content.len() {
        if content[i] == 0x80 {
            return None;
        }
        let mut value = 0u64;
        loop {
            let byte = *content.get(i)?;
            i += 1;
            if value > (u64::MAX >> 7) {
                return None;
            }
            value = (value << 7) | (byte & 0x7f) as u64;
            if byte & 0x80 == 0 {
                break;
            }
            if i >= content.len() {
                return None;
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
    Some(parts.join("."))
}

/// A parsed SubjectPublicKeyInfo.
#[derive(Debug, Clone)]
pub struct Spki {
    pub algorithm_oid: String,
    /// Raw parameters encoding content (e.g. curve OID content), if any.
    pub parameters: Option<Vec<u8>>,
    /// subjectPublicKey bytes (unused-bits byte removed).
    pub public_key: Vec<u8>,
}

pub fn parse_spki(der: &[u8]) -> Option<Spki> {
    let mut pos = 0;
    let (tag, seq) = der_read(der, &mut pos)?;
    if tag != 0x30 || pos != der.len() {
        return None;
    }
    let mut inner = 0;
    let (alg_tag, alg) = der_read(seq, &mut inner)?;
    let (key_tag, key) = der_read(seq, &mut inner)?;
    if alg_tag != 0x30 || key_tag != 0x03 || inner != seq.len() || key.len() < 2 || key[0] != 0 {
        return None;
    }
    let mut alg_pos = 0;
    let (oid_tag, oid_content) = der_read(alg, &mut alg_pos)?;
    if oid_tag != 0x06 {
        return None;
    }
    let parameters = if alg_pos < alg.len() {
        Some(alg[alg_pos..].to_vec())
    } else {
        None
    };
    Some(Spki {
        algorithm_oid: oid_to_string(oid_content)?,
        parameters,
        public_key: key[1..].to_vec(),
    })
}

impl Spki {
    pub fn rsa_key(&self) -> Option<RsaPublicKey> {
        if self.algorithm_oid != "1.2.840.113549.1.1.1"
            && self.algorithm_oid != "1.2.840.113549.1.1.10"
        {
            return None;
        }
        let mut pos = 0;
        let (tag, seq) = der_read(&self.public_key, &mut pos)?;
        if tag != 0x30 || pos != self.public_key.len() {
            return None;
        }
        let mut inner = 0;
        let (n_tag, n) = der_read(seq, &mut inner)?;
        let (e_tag, e) = der_read(seq, &mut inner)?;
        if n_tag != 0x02 || e_tag != 0x02 || inner != seq.len() {
            return None;
        }
        // Canonical positive INTEGERs: empty/negative/non-minimal
        // encodings must not be read as a different modulus.
        for int in [n, e] {
            if int.is_empty()
                || int[0] & 0x80 != 0
                || (int.len() > 1 && int[0] == 0 && int[1] & 0x80 == 0)
            {
                return None;
            }
        }
        if self.algorithm_oid == "1.2.840.113549.1.1.1" {
            // rsaEncryption parameters must be NULL or absent.
            if let Some(params) = &self.parameters {
                if params.as_slice() != [0x05, 0x00] {
                    return None;
                }
            }
        } else if let Some(params) = &self.parameters {
            // RSASSA-PSS parameters must actually parse.
            parse_pss_params(params)?;
        }
        Some(RsaPublicKey::new(n, e))
    }
    pub fn p256_key(&self) -> Option<P256PublicKey> {
        if self.algorithm_oid != "1.2.840.10045.2.1" {
            return None;
        }
        // Parameters must be the prime256v1 OID (1.2.840.10045.3.1.7).
        let params = self.parameters.as_ref()?;
        let mut pos = 0;
        let (tag, content) = der_read(params, &mut pos)?;
        if tag != 0x06
            || pos != params.len()
            || oid_to_string(content)?.as_str() != "1.2.840.10045.3.1.7"
        {
            return None;
        }
        P256PublicKey::from_uncompressed(&self.public_key)
    }
    pub fn ed25519_key(&self) -> Option<[u8; 32]> {
        if self.algorithm_oid != "1.3.101.112"
            || self.public_key.len() != 32
            || self.parameters.is_some()
        {
            return None;
        }
        self.public_key.clone().try_into().ok()
    }
}

/// Parsed RSASSA-PSS parameters (RFC 8017 §A.2.3).
#[derive(Debug, Clone, Copy)]
pub struct PssParams {
    pub hash: HashAlg,
    pub mgf_hash: HashAlg,
    pub salt_len: usize,
}

impl Default for PssParams {
    fn default() -> Self {
        // SHA-1 defaults per RFC; we only accept SHA-2 in practice via
        // HashAlg, so defaulting to SHA-256 here would be wrong for a
        // parameterless encoding — callers treat parse failure as reject.
        Self {
            hash: HashAlg::Sha256,
            mgf_hash: HashAlg::Sha256,
            salt_len: 20,
        }
    }
}

/// Parse PSS parameters DER (the full SEQUENCE encoding). Missing fields
/// take RFC defaults, which use SHA-1 — unsupported here, so a field
/// relying on the SHA-1 default makes this return `None`.
pub fn parse_pss_params(der: &[u8]) -> Option<PssParams> {
    let mut pos = 0;
    let (tag, seq) = der_read(der, &mut pos)?;
    if tag != 0x30 || pos != der.len() {
        return None;
    }
    let mut hash = None;
    let mut mgf_hash = None;
    let mut salt_len = 20usize;
    let mut seen: Vec<u8> = Vec::new();
    let mut inner = 0;
    while inner < seq.len() {
        let (ctx_tag, content) = der_read(seq, &mut inner)?;
        // Fields are [0]..[3] in order, each at most once: a
        // duplicate overwriting the first (hash downgrade) or an
        // out-of-order field is not DER for this SEQUENCE.
        if !(0xa0..=0xa3).contains(&ctx_tag)
            || seen.contains(&ctx_tag)
            || seen.last().is_some_and(|&last| ctx_tag < last)
        {
            return None;
        }
        seen.push(ctx_tag);
        match ctx_tag {
            0xa0 => hash = Some(parse_hash_algorithm_id(content)?),
            0xa1 => {
                // maskGenAlgorithm: SEQUENCE { mgf1 OID, hash AlgorithmId }
                let mut p = 0;
                let (t, mgf_seq) = der_read(content, &mut p)?;
                if t != 0x30 || p != content.len() {
                    return None;
                }
                let mut q = 0;
                let (oid_tag, oid_content) = der_read(mgf_seq, &mut q)?;
                if oid_tag != 0x06 || oid_to_string(oid_content)?.as_str() != "1.2.840.113549.1.1.8"
                {
                    return None;
                }
                mgf_hash = Some(parse_hash_algorithm_id(&mgf_seq[q..])?);
            }
            0xa2 => {
                let mut p = 0;
                let (t, bytes) = der_read(content, &mut p)?;
                if t != 0x02 || p != content.len() {
                    return None;
                }
                salt_len = usize::try_from(der_uint(bytes)?).ok()?;
                if salt_len > 1024 {
                    return None;
                }
            }
            0xa3 => {
                // trailerField must be exactly INTEGER 1.
                let mut p = 0;
                let (t, bytes) = der_read(content, &mut p)?;
                if t != 0x02 || p != content.len() || der_uint(bytes)? != 1 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(PssParams {
        hash: hash?,
        mgf_hash: mgf_hash?,
        salt_len,
    })
}

fn parse_hash_algorithm_id(der: &[u8]) -> Option<HashAlg> {
    let mut pos = 0;
    let (tag, seq) = der_read(der, &mut pos)?;
    if tag != 0x30 || pos != der.len() {
        return None;
    }
    let mut inner = 0;
    let (oid_tag, oid_content) = der_read(seq, &mut inner)?;
    if oid_tag != 0x06 {
        return None;
    }
    // Parameters, if present, must be exactly NULL and final.
    if inner < seq.len() && &seq[inner..] != [0x05, 0x00] {
        return None;
    }
    HashAlg::from_oid(&oid_to_string(oid_content)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{parse_certificate, verify_certificate_signature};

    // Fixtures generated with OpenSSL 3.0.13: RSA-2048, EC P-256, and
    // Ed25519 keys signing MSG, plus self-signed certificates.
    const MSG: &[u8] = b"Unify Explorer signature verification test message.\n";
    const RSA_SPKI_DER: &str = concat!(
        "30820122300d06092a864886f70d01010105000382010f003082010a0282010100eb6f10aa9276051ad2882227989af0",
        "157bbe6a28c0d1731d5d6b93ad8e4ba40c8c12fc901b4ce9514c8992fd62c10697f2b8b0d118afd28a5bb739ebee6023",
        "e53a3bad6614f9de7fccacc9cb6b0b372019f9d99df190f5afe0f4624234d3d081aadcd8c556e217b82001fe6742fb5a",
        "143f133350212a2fb5d6c2e31314aeb6ed4f45e4b0efd7bed969bb1d4f85b9e8bd5179977b5731f8276867abacbf2829",
        "cc3b8fb56a2bf81e185085789d9bf1074d2da9f4270a3037750d650bae37c877cdec2832cc93560732b563b100a98e5c",
        "8b6266ba9ed26eee8cc8cf6bdf9133a4d03216df4f1a072d2271a0a45b944950579509e7edfb97d7dee1699598dbd7ea",
        "190203010001",
    );
    const RSA_PKCS1_SHA256_SIG: &str = concat!(
        "24f77d1be26fdea86e1c8acc4e8b1d61007eba3f43ed4620d8b81efc0174eb98362b115605c1bfa81c8cda4553754a0e",
        "19096ee139a6a1a2922236ce8b4466e379644da373865ff625de5290b9440b001dc7021044b56a3fc79836f2545711f3",
        "1d935e054290a6ab48af31b0fb1d4c261cdc06df830bd454e45e415b8692efabeecfaf94de017e380338c141d1044ece",
        "60f1114437bd8c24416e62c329df40d9b3345aa8e8b958add7ea2ec092c65a8e91d70b991badbfc3bb9b4f94ad1df917",
        "f0b72ae0096d9e1601e7278d7ec01fb7695b3c154e95ca4fe6853217e271ae6978e809888fd1c4201cd048684fa08224",
        "c4d216149d0f67001781aa3e01539310",
    );
    const RSA_PKCS1_SHA384_SIG: &str = concat!(
        "e89369496229447f6e06c6c9f96c5acc189e32c4b871e3f95e1c65c06250a450163aced3a6f96dd70ec256d78243ffb7",
        "618913d2d2402beef9113790f0f075e929047e23d8e0a8f05f12dddff5b3c2bf8a461ca186adece0b109da0aa434381e",
        "2056b853fee17eb15dc9741d0f7894a704495f8b6adef37402ed50f24b862b06ee736ce8d970f0fc2e08ae04d20a71b0",
        "409b5a44e9b6755fcfe26c47f045a288f346c2a8e9f2f72c3afc4db4aff19b70d3a140b9a99004c7e058e2f654e9e906",
        "1627ca7ee6eb52f312403d4fc63af589132ae673b2addd2b170dd7e8e6f6d3382eedd05d995f58c8878b7a86a661eba8",
        "3e69516ac9c014a467a5fc949a79bde3",
    );
    const RSA_PKCS1_SHA512_SIG: &str = concat!(
        "2319c70229bf575da321582f36efbd2686d26db223838d81f8085e2cd1bda1170711609edd915f9ba46268304ee29d51",
        "0396bb81d48d207d92a92b33b8e8c9c02276622401cc08c75052e2b00b6ded0f0efedc4c7d5fdafca91ca711ab313335",
        "bf6bf5d56b47d3d61d0814493fb05056e6bf6dc88d3064525ee347683428dcca0c5ab8474c56efa3e9dedf2bbb5e7ecf",
        "a93955ea183ff2077d171092c7c0a8670eba625e67b1caf9d220a9360d3103da3c56224324fd1732972af3300bf2db0e",
        "6f0848e7c578a0a5046369d84884afaa0dee9561b4c4e6c0a83d15f726968b2d6ceeec1c38961ab3ef5fb12346cadedf",
        "367ee194b6acd2525049958faae79a69",
    );
    const RSA_PSS_SHA256_SIG: &str = concat!(
        "20cf3bc2e2d1d5cad79a818242c190a40a059831e8efa15900e22956a88300044c6a87b0af97abd3f7361cbecfa04c09",
        "6dc3452ef6e4f71fe152b97813d9f140e5f37b11d50dd4f7700c4fc88c81d6675d16ae9e64368646f73db2c4e6d73487",
        "dff89050c2af4f6d0cc141bd93f4be67bc31266555041ebbc0134e677723a94f846a66d6638e8c17cb06d84b5308ebcd",
        "a9de29b4e4f2487f88eaa8852f5edf567fc0f878c169c2801cdad83456810714e45a57bf75d8abca53c095abe7d4a359",
        "fba446ed0e59cc28a36c7be5bd0083200d287e0f0bb621757b6c30a547aa86269d610f154593bcd8213ee0e64fe525fd",
        "2eec02b4fd2e1ce87cd0dd756ed34986",
    );
    const EC_SPKI_DER: &str = concat!(
        "3059301306072a8648ce3d020106082a8648ce3d030107034200048e593f2fb6780adffac785ae43685609479073e9e8",
        "f487a8cc98661c20f2f3da4cf8782e29be196e8b2ece4cea4590299e0260915f3692d73dd4dbe124131a33",
    );
    const ECDSA_SHA256_SIG: &str = concat!(
        "304402200a5490e9d60a59689156d934fe95982ddd6dc2a4961774dc42c7cd08a642b2a502203ffa2408400235834faa",
        "15f0eeac38beed3d5a02d5ba67f8fcd3c8fd711b5638",
    );
    const ECDSA_SHA384_SIG: &str = concat!(
        "30450221009b98d3227779c342b0b0b3cdab8e7888414cbc612a2385226f7d9dda7c01997b022028f30c907c05d4e91c",
        "509ebcc8db20169f60257efc9a26b80d6429be722b2ca9",
    );
    const ED_SPKI_DER: &str = concat!(
        "302a300506032b6570032100a88f84f5755f7b334eb3394d0eeeba4cacfcd16260e65ed149757e763b6feff5",
    );
    const ED_SIG: &str = concat!(
        "626c9465d0f9ee61883d498250049589c2b9eabb5cc498047c7986aaf42e02951f8876abf18b095e581d58faa3fdd971",
        "3233315e8b083baf8246824d731aaa0b",
    );
    const RSA_CERT_DER: &str = concat!(
        "3082032c30820214a003020102021476eea3f47163f8fc9e970985883b25eea8509f85300d06092a864886f70d01010b",
        "050030193117301506035504030c0e756e6966792d746573742d727361301e170d3236313231333035343531385a170d",
        "3336313231303035343531385a30193117301506035504030c0e756e6966792d746573742d72736130820122300d0609",
        "2a864886f70d01010105000382010f003082010a0282010100eb6f10aa9276051ad2882227989af0157bbe6a28c0d173",
        "1d5d6b93ad8e4ba40c8c12fc901b4ce9514c8992fd62c10697f2b8b0d118afd28a5bb739ebee6023e53a3bad6614f9de",
        "7fccacc9cb6b0b372019f9d99df190f5afe0f4624234d3d081aadcd8c556e217b82001fe6742fb5a143f133350212a2f",
        "b5d6c2e31314aeb6ed4f45e4b0efd7bed969bb1d4f85b9e8bd5179977b5731f8276867abacbf2829cc3b8fb56a2bf81e",
        "185085789d9bf1074d2da9f4270a3037750d650bae37c877cdec2832cc93560732b563b100a98e5c8b6266ba9ed26eee",
        "8cc8cf6bdf9133a4d03216df4f1a072d2271a0a45b944950579509e7edfb97d7dee1699598dbd7ea190203010001a36c",
        "306a301d0603551d0e041604148b80959306e3fedc3743a7e785c203ad3bbc9cbb301f0603551d230418301680148b80",
        "959306e3fedc3743a7e785c203ad3bbc9cbb300f0603551d130101ff040530030101ff30170603551d110410300e820c",
        "6578616d706c652e74657374300d06092a864886f70d01010b05000382010100dc3cee5fd6079af3f778f9cd2c398d66",
        "515deb982d0d0df388eb634aad79b26818908bbccebf80e5865f2f1974540cadc78f96fca171eeb8257488c179658ded",
        "cddc05412548a304d06638533f6aefb384656271a1cc7c19dfb6980e383cc6faec07b5bcc0b9dfdbd7056bebd837a03a",
        "7dbff94d5e867f00efe84e4e0280e254640a8a9e63e0b0a8203682f410c7bf52779c846c7164eaeb1287a0c95fd8e1f2",
        "c6c592716810a6ba7a32af334470335b4cbc82dc3e52252b31f9106a7da3ee5416b9bbafd6ea8229741e9494a7742719",
        "b545ae1389ba83995338717a8962aa13abbe5a7290d1011402ba7e8d406b500654f193de7fcc700866014417ec86ebde",
    );
    const EC_CERT_DER: &str = concat!(
        "3082019f30820144a00302010202145ff316710db276dd1a2251e5e27b821565b67f9f300a06082a8648ce3d04030230",
        "183116301406035504030c0d756e6966792d746573742d6563301e170d3236313231333035343531385a170d33363132",
        "31303035343531385a30183116301406035504030c0d756e6966792d746573742d65633059301306072a8648ce3d0201",
        "06082a8648ce3d030107034200048e593f2fb6780adffac785ae43685609479073e9e8f487a8cc98661c20f2f3da4cf8",
        "782e29be196e8b2ece4cea4590299e0260915f3692d73dd4dbe124131a33a36c306a301d0603551d0e04160414c8579d",
        "49fde8b1706fea28615fc05655342c85b0301f0603551d23041830168014c8579d49fde8b1706fea28615fc05655342c",
        "85b0300f0603551d130101ff040530030101ff30170603551d110410300e820c6578616d706c652e74657374300a0608",
        "2a8648ce3d040302034900304602210084a2ddf93bfc5b6823d91eae339ef1570b917b524cf5a0bd10fd7346916311e8",
        "022100a2f480f07f20c884e26341ce4ed1f631a9ffa8b5367da9e693d8eb836e2578ae",
    );
    const ED_CERT_DER: &str = concat!(
        "3082015e30820110a0030201020214786597d1c31545eef628b2836073c98c3b6829d3300506032b6570301831163014",
        "06035504030c0d756e6966792d746573742d6564301e170d3236313231333035343531385a170d333631323130303534",
        "3531385a30183116301406035504030c0d756e6966792d746573742d6564302a300506032b6570032100a88f84f5755f",
        "7b334eb3394d0eeeba4cacfcd16260e65ed149757e763b6feff5a36c306a301d0603551d0e04160414ba0bf9792442a5",
        "2572e373f725994dadb0eb9946301f0603551d23041830168014ba0bf9792442a52572e373f725994dadb0eb9946300f",
        "0603551d130101ff040530030101ff30170603551d110410300e820c6578616d706c652e74657374300506032b657003",
        "41005ffab4c3be9965c5f7e209bb1f7fb1fafa4b72e4d763c6c769c121a55c149fd3bb6f52107e9282c6e88ed46c7111",
        "5828c100ba7b2588d6cb9c96bc6b935e9e04",
    );
    const RSA_PSS_CERT_DER: &str = concat!(
        "30820317308201cb021400c2f3eafc1d5932fc644c61b1fd9144a428a194304106092a864886f70d01010a3034a00f30",
        "0d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a2030201",
        "2030143112301006035504030c09756e6966792d707373301e170d3236313231333035343531385a170d333631323130",
        "3035343531385a30143112301006035504030c09756e6966792d70737330820122300d06092a864886f70d0101010500",
        "0382010f003082010a0282010100eb6f10aa9276051ad2882227989af0157bbe6a28c0d1731d5d6b93ad8e4ba40c8c12",
        "fc901b4ce9514c8992fd62c10697f2b8b0d118afd28a5bb739ebee6023e53a3bad6614f9de7fccacc9cb6b0b372019f9",
        "d99df190f5afe0f4624234d3d081aadcd8c556e217b82001fe6742fb5a143f133350212a2fb5d6c2e31314aeb6ed4f45",
        "e4b0efd7bed969bb1d4f85b9e8bd5179977b5731f8276867abacbf2829cc3b8fb56a2bf81e185085789d9bf1074d2da9",
        "f4270a3037750d650bae37c877cdec2832cc93560732b563b100a98e5c8b6266ba9ed26eee8cc8cf6bdf9133a4d03216",
        "df4f1a072d2271a0a45b944950579509e7edfb97d7dee1699598dbd7ea190203010001304106092a864886f70d01010a",
        "3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d060960864801650304020105",
        "00a20302012003820101002c2093e1df7361e5f014a302033cf3a43e7b817f318f523d1962076ef69ce8bcca11b6b69c",
        "313ad9d889c539cb0d76700dbb9a248aea86c0c4981c17bcbf052a2cd4bcdec6f9b23d5d485daf4541eb0f9ea6762d9f",
        "380a6d39f6282a79afdf8856851b22f6b19ef4c0ef34bdbe69f7129f61edb453f295f678dc57a652cc2ddcf37eedbb1d",
        "473b924a5210974e48f42455028ab68b1d45abf777153212b3e5338d86d82ca88a7d92d2ef8023128383c2f3cc9b67ca",
        "7ff4831d3b50eae4ceb355ce9153e5c7435ada98086f1cfa51e209c27eb59449e94a396960c65735209da312ef2b8837",
        "c32ec5c139c9cc56d629cef74f6209f5bd5d8e43c22925901c9c86",
    );

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn tampered(bytes: &[u8]) -> Vec<u8> {
        let mut b = bytes.to_vec();
        let mid = b.len() / 2;
        b[mid] ^= 0x01;
        b
    }

    #[test]
    fn bignum_arithmetic() {
        let a = BigUint::from_be_bytes(&[0xff; 32]);
        let b = BigUint::from_u64(0xffff_ffff);
        assert_eq!(a.add(&BigUint::one()).bit_len(), 257);
        assert_eq!(a.sub(&a), BigUint::zero());
        let (q, r) = a.divmod(&b);
        assert_eq!(q.mul(&b).add(&r), a);
        assert!(r < b);
        // 2^255 - 19 is prime; Fermat: 12345^(p-1) = 1 mod p.
        let p = ed_p();
        assert_eq!(
            BigUint::from_u64(12345).modpow(&p.sub(&BigUint::one()), &p),
            BigUint::one()
        );
        assert_eq!(
            BigUint::from_be_bytes(&[1, 0, 0]).to_be_bytes(),
            vec![1, 0, 0]
        );
        assert_eq!(BigUint::zero().to_be_bytes_len(4), vec![0, 0, 0, 0]);
        // Deterministic divmod cross-check against u128 arithmetic.
        let mut state = 0x9e3779b97f4a7c15u128;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200 {
            let (x, y) = (next(), next() | 1);
            let (q, r) = BigUint::from_be_bytes(&x.to_be_bytes())
                .divmod(&BigUint::from_be_bytes(&y.to_be_bytes()));
            assert_eq!(
                q.to_be_bytes(),
                BigUint::from_be_bytes(&(x / y).to_be_bytes()).to_be_bytes()
            );
            assert_eq!(
                r.to_be_bytes(),
                BigUint::from_be_bytes(&(x % y).to_be_bytes()).to_be_bytes()
            );
        }
    }

    #[test]
    fn sha384_512_vectors() {
        // FIPS 180-4 examples for "abc".
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn rsa_pkcs1_all_hashes() {
        let key = parse_spki(&unhex(RSA_SPKI_DER)).unwrap().rsa_key().unwrap();
        for (hash, sig) in [
            (HashAlg::Sha256, RSA_PKCS1_SHA256_SIG),
            (HashAlg::Sha384, RSA_PKCS1_SHA384_SIG),
            (HashAlg::Sha512, RSA_PKCS1_SHA512_SIG),
        ] {
            let sig = unhex(sig);
            assert!(key.verify_pkcs1_v15(hash, MSG, &sig), "{hash:?}");
            assert!(!key.verify_pkcs1_v15(hash, b"other", &sig));
            assert!(!key.verify_pkcs1_v15(hash, MSG, &tampered(&sig)));
        }
        // Wrong hash label must fail.
        assert!(!key.verify_pkcs1_v15(HashAlg::Sha512, MSG, &unhex(RSA_PKCS1_SHA256_SIG)));
    }

    #[test]
    fn rsa_pss_sha256() {
        let key = parse_spki(&unhex(RSA_SPKI_DER)).unwrap().rsa_key().unwrap();
        let sig = unhex(RSA_PSS_SHA256_SIG);
        assert!(key.verify_pss(HashAlg::Sha256, HashAlg::Sha256, Some(32), MSG, &sig));
        assert!(key.verify_pss(HashAlg::Sha256, HashAlg::Sha256, None, MSG, &sig));
        assert!(!key.verify_pss(HashAlg::Sha256, HashAlg::Sha256, Some(20), MSG, &sig));
        assert!(!key.verify_pss(HashAlg::Sha256, HashAlg::Sha256, None, b"other", &sig));
        assert!(!key.verify_pss(HashAlg::Sha256, HashAlg::Sha256, None, MSG, &tampered(&sig)));
    }

    #[test]
    fn ecdsa_p256_der_and_raw() {
        let key = parse_spki(&unhex(EC_SPKI_DER)).unwrap().p256_key().unwrap();
        for (hash, sig) in [
            (HashAlg::Sha256, ECDSA_SHA256_SIG),
            (HashAlg::Sha384, ECDSA_SHA384_SIG),
        ] {
            let sig = unhex(sig);
            assert!(key.verify(hash, MSG, &sig), "{hash:?}");
            assert!(!key.verify(hash, b"other", &sig));
            assert!(!key.verify(hash, MSG, &tampered(&sig)));
        }
        // Raw r||s form of the same signature.
        let (r, s) = parse_ecdsa_signature(&unhex(ECDSA_SHA256_SIG)).unwrap();
        let mut raw = r.to_be_bytes_len(32);
        raw.extend_from_slice(&s.to_be_bytes_len(32));
        assert!(key.verify(HashAlg::Sha256, MSG, &raw));
    }

    #[test]
    fn ed25519_rfc_and_openssl() {
        let key = parse_spki(&unhex(ED_SPKI_DER))
            .unwrap()
            .ed25519_key()
            .unwrap();
        let sig = unhex(ED_SIG);
        assert!(verify_ed25519(&key, MSG, &sig));
        assert!(!verify_ed25519(&key, b"other", &sig));
        assert!(!verify_ed25519(&key, MSG, &tampered(&sig)));
        // RFC 8032 TEST 1 (empty message).
        let pk = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig = unhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert!(verify_ed25519(&pk, b"", &sig));
        assert!(!verify_ed25519(&pk, b"x", &sig));
    }

    #[test]
    fn ed25519_sign_openssl_vector() {
        // Seed 00..1f; public key and signature generated with
        // OpenSSL 3.0 (pkeyutl -rawin) over the message below, so
        // signing is checked against an independent implementation.
        let seed: [u8; 32] =
            unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let public = ed25519_public_key(&seed);
        assert_eq!(
            hex(&public),
            "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
        );
        let msg = b"unify-explorer update manifest test";
        let sig = sign_ed25519(&seed, msg);
        assert_eq!(
            hex(&sig),
            concat!(
                "4595839b2f78b5caa51b7a46c9c91081ba4a57bb84d9b44662f4ab9986d8a79f",
                "582109497a69ef33bd6765d03dc5910c2fd9657a08913f43da2b8bdd6f23bc00"
            )
        );
        assert!(verify_ed25519(&public, msg, &sig));
        assert!(!verify_ed25519(&public, b"tampered", &sig));
    }

    /// Dual-run: `ed25519-dalek` (production) vs our reference
    /// implementation — identical keys/signatures (Ed25519 signing
    /// is deterministic), cross-verification, and agreement on
    /// rejection cases.
    #[test]
    fn ed25519_dual_run_vs_reference() {
        for i in 0..6u8 {
            let seed = [i.wrapping_mul(37).wrapping_add(11); 32];
            let public = ed25519_public_key(&seed);
            assert_eq!(public, ed25519_public_key_reference(&seed), "seed {i}");
            for msg in [&b""[..], b"hello", b"a longer message for ed25519 dual-run"] {
                let sig = sign_ed25519(&seed, msg);
                assert_eq!(sig, sign_ed25519_reference(&seed, msg), "sign seed {i}");
                assert!(verify_ed25519(&public, msg, &sig));
                assert!(verify_ed25519_reference(&public, msg, &sig));
                assert!(!verify_ed25519(&public, b"other", &sig));
                assert!(!verify_ed25519_reference(&public, b"other", &sig));
                let bad = tampered(&sig);
                assert!(!verify_ed25519(&public, msg, &bad));
                assert!(!verify_ed25519_reference(&public, msg, &bad));
            }
        }
        // Small-order public key (identity encoding) and malformed
        // lengths are rejected by both.
        let identity = {
            let mut k = [0u8; 32];
            k[0] = 1;
            k
        };
        let sig = [0u8; 64];
        assert!(!verify_ed25519(&identity, b"msg", &sig));
        assert!(!verify_ed25519_reference(&identity, b"msg", &sig));
        assert!(!verify_ed25519(&[0u8; 31], b"msg", &sig));
        assert!(!verify_ed25519(&identity, b"msg", &[0u8; 63]));
    }

    #[test]
    fn certificate_signatures() {
        for (name, der) in [
            ("rsa", RSA_CERT_DER),
            ("ec", EC_CERT_DER),
            ("ed", ED_CERT_DER),
            ("rsa-pss", RSA_PSS_CERT_DER),
        ] {
            let cert = parse_certificate(&unhex(der)).unwrap();
            assert!(
                verify_certificate_signature(&cert, &cert),
                "{name} self-signed"
            );
            // Tampered TBS must fail.
            let mut bad = cert.clone();
            bad.tbs_raw = tampered(&bad.tbs_raw);
            assert!(
                !verify_certificate_signature(&cert, &bad),
                "{name} tampered"
            );
        }
        // Cross-issuer must fail.
        let rsa = parse_certificate(&unhex(RSA_CERT_DER)).unwrap();
        let ec = parse_certificate(&unhex(EC_CERT_DER)).unwrap();
        assert!(!verify_certificate_signature(&ec, &rsa));
    }

    #[test]
    fn proof77_ecdsa_der_canonical_and_point_checked() {
        let spki = parse_spki(&unhex(EC_SPKI_DER)).unwrap();
        let key = spki.p256_key().unwrap();
        let sig = unhex(ECDSA_SHA256_SIG);
        assert!(key.verify(HashAlg::Sha256, MSG, &sig));
        // Non-minimal INTEGER (extra leading zero on r) is not DER.
        assert_eq!(sig[0], 0x30);
        let r_len = sig[3] as usize;
        let mut bad = vec![0x30, sig[1] + 1, 0x02, sig[3] + 1, 0];
        bad.extend_from_slice(&sig[4..]);
        assert_eq!(bad.len(), sig.len() + 1);
        let _ = r_len;
        assert!(!key.verify(HashAlg::Sha256, MSG, &bad));
        // A directly-constructed off-curve key never verifies.
        let off = P256PublicKey {
            x: BigUint::zero(),
            y: BigUint::zero(),
        };
        assert!(!off.verify(HashAlg::Sha256, MSG, &sig));
    }
}
