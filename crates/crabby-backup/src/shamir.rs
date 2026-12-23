//! Threshold split shares for the envelope recovery key
//! (Leap-34 completion): the recovery-kit escrow choice
//! `split-shares` was plan-only ("share generation is not
//! implemented"). This module is the real thing — Shamir
//! secret sharing over GF(256), own pure-Rust code, no new
//! dependencies — so a 256-bit recovery key can be split
//! into `n` printable shares of which any `t` reconstruct
//! it and fewer than `t` reveal nothing (information-
//! theoretically, for uniformly random coefficients).
//!
//! Share text (one line, printable, transcribable):
//! `CRABSHARE1-<t>of<n>-<index>-<base32 payload>` where the
//! payload is `split_id(4) || share_bytes || checksum(4)`,
//! grouped in fours. The random split id binds shares to
//! one split: shares from two splits (even of the same key)
//! refuse to mix instead of silently reconstructing a wrong
//! key. The checksum (SHA-256 over a domain string, the
//! header fields and the payload) catches transcription
//! typos before any reconstruction. Combining more shares
//! than the threshold additionally verifies every extra
//! share lies on the reconstructed polynomial.
//!
//! Custody rules match the rest of the envelope surface:
//! shares are secret material. They are returned to the
//! caller exactly once (the split report), never stored,
//! logged or sent anywhere by this crate, and the agent
//! facade gets no share verb at all. Coefficients come from
//! the OS random source via `foundation::tls::fill_random`;
//! a deterministic entry point exists for tests only.

use foundation::crypto::Sha256;

use crate::{BackupError, Result};

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(BackupError::Invalid(msg.into()))
}

/// Bounds refuse rather than clamp: a threshold below 2 is
/// not sharing, and more than 16 holders is a ceremony this
/// printable format does not pretend to manage.
pub const MIN_THRESHOLD: u8 = 2;
pub const MAX_SHARES: u8 = 16;
/// The recovery key is 32 bytes; the generic core accepts
/// 16..=64 so the format stays honest about what it splits.
pub const MIN_SECRET_BYTES: usize = 16;
pub const MAX_SECRET_BYTES: usize = 64;

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// ---------------------------------------------------------------- GF(256)

/// GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1 (0x11b),
/// generator 3. Tables are built per call: splits are rare,
/// and a const table would be 512 lines of unauditable data.
struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf {
    fn new() -> Gf {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            // Multiply by generator 3 = x + 1.
            x ^= x << 1;
            if x & 0x100 != 0 {
                x ^= 0x11b;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Gf { exp, log }
    }
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[self.log[a as usize] as usize + self.log[b as usize] as usize]
        }
    }
    fn div(&self, a: u8, b: u8) -> u8 {
        // Callers guarantee b != 0 (distinct non-zero x coords).
        if a == 0 {
            0
        } else {
            self.exp[self.log[a as usize] as usize + 255 - self.log[b as usize] as usize]
        }
    }
    /// Evaluate the polynomial with coefficients `coeffs`
    /// (constant term first) at `x`, per secret byte.
    fn eval(&self, coeffs: &[Vec<u8>], x: u8) -> Vec<u8> {
        let len = coeffs[0].len();
        let mut out = vec![0u8; len];
        for (byte, slot) in out.iter_mut().enumerate() {
            let mut acc = 0u8;
            for coeff in coeffs.iter().rev() {
                acc = self.mul(acc, x) ^ coeff[byte];
            }
            *slot = acc;
        }
        out
    }
    /// Lagrange interpolation at `x` through points
    /// `(xs[i], ys[i])`, per byte. `x = 0` reconstructs the
    /// secret; other `x` values verify an extra share.
    fn interpolate(&self, xs: &[u8], ys: &[Vec<u8>], x: u8) -> Vec<u8> {
        let len = ys[0].len();
        let mut out = vec![0u8; len];
        for i in 0..xs.len() {
            let mut num = 1u8;
            let mut den = 1u8;
            for j in 0..xs.len() {
                if i == j {
                    continue;
                }
                num = self.mul(num, x ^ xs[j]);
                den = self.mul(den, xs[i] ^ xs[j]);
            }
            let weight = self.div(num, den);
            for byte in 0..len {
                out[byte] ^= self.mul(ys[i][byte], weight);
            }
        }
        out
    }
}

// ---------------------------------------------------------------- shares

/// One share. `bytes` is secret material: handle like the
/// recovery key itself (print once, never store/log).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub threshold: u8,
    pub count: u8,
    /// 1-based holder index; also the polynomial x coordinate.
    pub index: u8,
    /// Random per-split id binding shares to one split.
    pub split_id: [u8; 4],
    pub bytes: Vec<u8>,
}

/// Non-secret share facts for inspect/report lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareInfo {
    pub threshold: u8,
    pub count: u8,
    pub index: u8,
    pub split_id_hex: String,
    pub secret_bytes: usize,
}

impl Share {
    pub fn info(&self) -> ShareInfo {
        ShareInfo {
            threshold: self.threshold,
            count: self.count,
            index: self.index,
            split_id_hex: crate::hex(&self.split_id),
            secret_bytes: self.bytes.len(),
        }
    }

    fn checksum(&self) -> [u8; 4] {
        let mut h = Sha256::new();
        h.update(b"crabby-backup recovery share checksum v1");
        h.update(&[self.threshold, self.count, self.index]);
        h.update(&self.split_id);
        h.update(&self.bytes);
        h.finalize()[..4].try_into().unwrap()
    }

    /// Printable one-line share text, grouped in fours like
    /// the recovery key it splits.
    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(4 + self.bytes.len() + 4);
        raw.extend_from_slice(&self.split_id);
        raw.extend_from_slice(&self.bytes);
        raw.extend_from_slice(&self.checksum());
        format!(
            "CRABSHARE1-{}of{}-{}-{}",
            self.threshold,
            self.count,
            self.index,
            group4(&base32_encode(&raw))
        )
    }

    /// Parse share text as typed by a human: case folds,
    /// dashes/spaces inside the payload are ignored, and
    /// everything else is strict — unknown version, bad
    /// threshold/count/index, non-base32 characters,
    /// non-canonical trailing bits or a checksum mismatch
    /// (the usual transcription typo) all refuse. The share
    /// bytes are never echoed in an error.
    pub fn decode(text: &str) -> Result<Share> {
        let trimmed = text.trim();
        let upper = trimmed.to_ascii_uppercase();
        let rest = upper
            .strip_prefix("CRABSHARE1-")
            .ok_or_else(|| BackupError::Invalid("share must start with CRABSHARE1-".into()))?;
        // Header: <t>of<n>-<index>-<payload>. The payload may
        // itself contain dashes (grouping), so split twice.
        let (tn, rest) = rest
            .split_once('-')
            .ok_or_else(|| BackupError::Invalid("share header is malformed".into()))?;
        let (index_text, payload) = rest
            .split_once('-')
            .ok_or_else(|| BackupError::Invalid("share header is malformed".into()))?;
        let (t_text, n_text) = tn
            .split_once("OF")
            .ok_or_else(|| BackupError::Invalid("share header must read <t>of<n>".into()))?;
        let threshold = parse_small(t_text, "threshold")?;
        let count = parse_small(n_text, "share count")?;
        let index = parse_small(index_text, "share index")?;
        check_shape(threshold, count)?;
        if index == 0 || index > count {
            return invalid(format!(
                "share index {index} is outside 1..={count}; refusing"
            ));
        }
        let compact: String = payload
            .chars()
            .filter(|c| !matches!(c, '-' | ' '))
            .collect();
        let raw = base32_decode(&compact)?;
        if raw.len() < 4 + MIN_SECRET_BYTES + 4 || raw.len() > 4 + MAX_SECRET_BYTES + 4 {
            return invalid("share payload has the wrong length; refusing");
        }
        // Canonical form only: re-encoding the decoded bytes
        // must reproduce the input, refusing non-zero pad bits.
        if base32_encode(&raw) != compact {
            return invalid("share is not in canonical form (check for typos)");
        }
        let split_id: [u8; 4] = raw[..4].try_into().unwrap();
        let bytes = raw[4..raw.len() - 4].to_vec();
        let share = Share {
            threshold,
            count,
            index,
            split_id,
            bytes,
        };
        if raw[raw.len() - 4..] != share.checksum() {
            return invalid("share checksum mismatch (check for typos)");
        }
        Ok(share)
    }
}

fn parse_small(text: &str, what: &str) -> Result<u8> {
    // Canonical decimal only: no sign, no leading zeros.
    if text.is_empty()
        || text.len() > 2
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return invalid(format!("share {what} {text:?} is not a plain count"));
    }
    text.parse::<u8>()
        .map_err(|_| BackupError::Invalid(format!("share {what} {text:?} is out of range")))
}

fn check_shape(threshold: u8, count: u8) -> Result<()> {
    if threshold < MIN_THRESHOLD {
        return invalid(format!(
            "threshold {threshold} is below {MIN_THRESHOLD}; one share would be the whole secret"
        ));
    }
    if count < threshold {
        return invalid(format!(
            "share count {count} is below threshold {threshold}; the secret could never be reconstructed"
        ));
    }
    if count > MAX_SHARES {
        return invalid(format!(
            "share count {count} exceeds the printable-format limit of {MAX_SHARES}"
        ));
    }
    Ok(())
}

fn base32_encode(raw: &[u8]) -> String {
    let mut chars = String::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in raw {
        acc = (acc << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            chars.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        chars.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    chars
}

fn base32_decode(text: &str) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for c in text.chars() {
        let Some(v) = B32.iter().position(|b| *b as char == c) else {
            return invalid("share holds a non-base32 character");
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            raw.push((acc >> bits) as u8);
        }
    }
    Ok(raw)
}

fn group4(text: &str) -> String {
    let mut out = String::new();
    for (i, c) in text.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------- split/combine

/// Split `secret` into `count` shares, any `threshold` of
/// which reconstruct it. Coefficients and the split id come
/// from the OS random source; failure to get randomness is
/// a refusal, never a weak split.
pub fn split_secret(secret: &[u8], threshold: u8, count: u8) -> Result<Vec<Share>> {
    check_shape(threshold, count)?;
    check_secret_len(secret)?;
    let mut random = vec![0u8; 4 + (threshold as usize - 1) * secret.len()];
    foundation::tls::fill_random(&mut random)
        .map_err(|_| BackupError::Invalid("no OS randomness available".into()))?;
    let shares = split_with_random(secret, threshold, count, &random);
    random.fill(0);
    shares
}

fn check_secret_len(secret: &[u8]) -> Result<()> {
    if !(MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&secret.len()) {
        return invalid(format!(
            "secret is {} bytes; shares split {MIN_SECRET_BYTES}..={MAX_SECRET_BYTES} byte secrets",
            secret.len()
        ));
    }
    if secret.iter().all(|b| *b == 0) {
        return invalid("secret is all zeros; refusing to split it");
    }
    Ok(())
}

/// Deterministic split for tests: `random` is
/// `split_id(4) || (threshold-1) coefficient rows`, each row
/// one byte per secret byte. Production code must use
/// [`split_secret`] (OS randomness).
pub fn split_with_random(
    secret: &[u8],
    threshold: u8,
    count: u8,
    random: &[u8],
) -> Result<Vec<Share>> {
    check_shape(threshold, count)?;
    check_secret_len(secret)?;
    let need = 4 + (threshold as usize - 1) * secret.len();
    if random.len() != need {
        return invalid(format!(
            "split needs exactly {need} random bytes, got {}",
            random.len()
        ));
    }
    let split_id: [u8; 4] = random[..4].try_into().unwrap();
    let mut coeffs: Vec<Vec<u8>> = vec![secret.to_vec()];
    for row in 0..threshold as usize - 1 {
        coeffs.push(random[4 + row * secret.len()..4 + (row + 1) * secret.len()].to_vec());
    }
    let gf = Gf::new();
    let shares = (1..=count)
        .map(|index| Share {
            threshold,
            count,
            index,
            split_id,
            bytes: gf.eval(&coeffs, index),
        })
        .collect();
    for coeff in coeffs.iter_mut().skip(1) {
        coeff.fill(0);
    }
    Ok(shares)
}

/// Reconstruct the secret from shares of one split. Fewer
/// than the threshold, duplicate indices, or shares from
/// different splits / shapes refuse by name; extra shares
/// beyond the threshold are verified against the
/// reconstructed polynomial so a corrupt-but-checksummed
/// share cannot pass silently.
pub fn combine_shares(shares: &[Share]) -> Result<Vec<u8>> {
    let first = shares
        .first()
        .ok_or_else(|| BackupError::Invalid("no shares given".into()))?;
    for share in shares {
        if share.threshold != first.threshold
            || share.count != first.count
            || share.split_id != first.split_id
            || share.bytes.len() != first.bytes.len()
        {
            return invalid(
                "shares come from different splits (threshold/count/split id differ); refusing to mix them",
            );
        }
    }
    let mut seen = [false; 256];
    for share in shares {
        if seen[share.index as usize] {
            return invalid(format!(
                "share {} was given twice; duplicates do not count toward the threshold",
                share.index
            ));
        }
        seen[share.index as usize] = true;
    }
    if shares.len() < first.threshold as usize {
        return invalid(format!(
            "{} share(s) given, {} needed; fewer than the threshold reveal nothing",
            shares.len(),
            first.threshold
        ));
    }
    let gf = Gf::new();
    let t = first.threshold as usize;
    let xs: Vec<u8> = shares[..t].iter().map(|s| s.index).collect();
    let ys: Vec<Vec<u8>> = shares[..t].iter().map(|s| s.bytes.clone()).collect();
    for extra in &shares[t..] {
        if gf.interpolate(&xs, &ys, extra.index) != extra.bytes {
            return invalid(format!(
                "share {} does not lie on the same polynomial as the first {t} shares; refusing",
                extra.index
            ));
        }
    }
    Ok(gf.interpolate(&xs, &ys, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> Vec<u8> {
        (0..32u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect()
    }

    fn deterministic(t: u8, n: u8) -> Vec<Share> {
        let mut random = vec![0xA5u8; 4 + (t as usize - 1) * 32];
        for (i, b) in random.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(53).wrapping_add(7);
        }
        split_with_random(&secret(), t, n, &random).unwrap()
    }

    #[test]
    fn any_threshold_subset_reconstructs() {
        for (t, n) in [(2u8, 3u8), (3, 5), (2, 2), (5, 5), (4, 16)] {
            let shares = deterministic(t, n);
            assert_eq!(shares.len(), n as usize);
            // First t, last t, and all n (extra-share check).
            assert_eq!(
                combine_shares(&shares[..t as usize]).unwrap(),
                secret(),
                "{t}of{n} first"
            );
            assert_eq!(
                combine_shares(&shares[n as usize - t as usize..]).unwrap(),
                secret(),
                "{t}of{n} last"
            );
            assert_eq!(combine_shares(&shares).unwrap(), secret(), "{t}of{n} all");
            // Text round-trip preserves every share exactly.
            for share in &shares {
                assert_eq!(Share::decode(&share.encode()).unwrap(), *share);
            }
        }
    }

    #[test]
    fn fewer_than_threshold_and_duplicates_refuse() {
        let shares = deterministic(3, 5);
        assert!(combine_shares(&shares[..2]).is_err());
        assert!(combine_shares(&[]).is_err());
        let dup = vec![shares[0].clone(), shares[0].clone(), shares[1].clone()];
        assert!(combine_shares(&dup).is_err());
    }

    #[test]
    fn mixed_splits_refuse_even_for_the_same_secret() {
        let a = deterministic(2, 3);
        // Same secret/shape, different coefficients + split id.
        let mut random = vec![0u8; 4 + 32];
        for (i, b) in random.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29).wrapping_add(3);
        }
        let b = split_with_random(&secret(), 2, 3, &random).unwrap();
        assert_ne!(a[0].split_id, b[0].split_id);
        assert!(combine_shares(&[a[0].clone(), b[1].clone()]).is_err());
        // Different threshold shape also refuses.
        let c = deterministic(3, 3);
        assert!(combine_shares(&[a[0].clone(), c[1].clone(), c[2].clone()]).is_err());
    }

    #[test]
    fn corrupt_extra_share_refuses() {
        let mut shares = deterministic(2, 3);
        shares[2].bytes[0] ^= 1;
        // Checksum would catch this in text form; the combine
        // polynomial check catches it in struct form.
        assert!(combine_shares(&shares).is_err());
        assert!(Share::decode(&shares[2].encode()).is_ok());
        let mut text = shares[1].encode();
        let last = text.pop().unwrap();
        text.push(if last == 'A' { 'B' } else { 'A' });
        assert!(Share::decode(&text).is_err());
    }

    #[test]
    fn shape_and_text_refusals() {
        assert!(split_secret(&secret(), 1, 3).is_err());
        assert!(split_secret(&secret(), 3, 2).is_err());
        assert!(split_secret(&secret(), 2, 17).is_err());
        assert!(split_secret(&[0u8; 32], 2, 3).is_err());
        assert!(split_secret(&[1u8; 8], 2, 3).is_err());
        for bad in [
            "",
            "CRABSHARE2-2of3-1-AAAA",
            "CRABSHARE1-1of3-1-AAAA",
            "CRABSHARE1-2of3-0-AAAA",
            "CRABSHARE1-2of3-4-AAAA",
            "CRABSHARE1-02of3-1-AAAA",
            "CRABSHARE1-2of3-1-!!!!",
            "hello world",
        ] {
            assert!(Share::decode(bad).is_err(), "{bad:?}");
        }
        // Lowercase + regrouped payload still parses.
        let share = &deterministic(2, 3)[0];
        let lower = share.encode().to_ascii_lowercase().replace('-', " ");
        // Header dashes are structural; restore them.
        let lower = lower.replacen("crabshare1 ", "CRABSHARE1-", 1);
        let lower = lower.replacen("2of3 ", "2of3-", 1);
        let lower = lower.replacen("1 ", "1-", 1);
        assert_eq!(Share::decode(&lower).unwrap(), *share);
    }

    #[test]
    fn os_random_split_round_trips_and_differs() {
        let a = split_secret(&secret(), 2, 3).unwrap();
        let b = split_secret(&secret(), 2, 3).unwrap();
        assert_eq!(combine_shares(&a[..2]).unwrap(), secret());
        assert_ne!(a[0].encode(), b[0].encode());
        // No single share equals or contains the secret.
        for share in &a {
            assert_ne!(share.bytes, secret());
        }
    }
}
