//! Password encryption for backup exports (`.crabenc`).
//!
//! Snapshot folders and the chunk store stay plain (manifest
//! verification depend on it); encryption is the *export* layer: seal
//! a file — a tar/zip of a snapshot, a manifest, anything — before it
//! leaves the machine, and open it again with the password.
//!
//! Format v1 (all integers little-endian):
//! ```text
//! header (47 bytes, authenticated as AAD for every chunk):
//!   magic "CRABENC1" | kdf_iterations u32 | salt 16 | base_nonce 12
//!   | chunk_size u32 | plaintext_len u64   (u64::MAX = unknown/stream)
//! chunks: repeated [ciphertext_len u32][ciphertext || Poly1305 tag]
//! ```
//! Key: PBKDF2-HMAC-SHA256(password, salt, iterations) — 600,000 by
//! default (OWASP 2023 for PBKDF2-HMAC-SHA256) — then HKDF-SHA256
//! domain-separates the AEAD key. Each 64 KiB chunk is
//! ChaCha20-Poly1305 (foundation's audited RustCrypto wrapper) with
//! nonce = base_nonce XOR chunk counter and AAD = header || counter
//! || final-flag, so chunks cannot be reordered, truncated, spliced
//! from another file, or have header fields (iterations, salt,
//! length) tampered with undetected. A wrong password fails on the
//! first chunk. Decryption writes to a temp file and renames only
//! after the final chunk authenticates: a failed open never leaves
//! partial plaintext behind. Empty plaintext still emits one final
//! empty chunk, so the password is always verified.
//!
//! Honest limits: PBKDF2 is not memory-hard (no audited pure-Rust
//! Argon2 in the tree yet — ADR 0002 process applies before adding
//! one); in v1 the password is the whole security boundary and
//! there is no recovery key or rotation short of re-encrypting.
//! New seals should use the v2 envelope format in
//! [`crate::envelope`] (per-envelope DEK, password + optional
//! recovery-key slots, re-wrap rotation, authenticated snapshot
//! metadata); v1 stays readable here. Key material is overwritten best-effort after use
//! (the compiler may still copy it; this is hygiene, not a proof).

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use foundation::crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, hkdf_sha256, Sha256,
};

use crate::{create_unique_temp, rename_replace, BackupError, Result};

pub const MAGIC: &[u8; 8] = b"CRABENC1";
pub const DEFAULT_ITERATIONS: u32 = 600_000;
/// Refuse absurd KDF work from a hostile header (DoS) and refuse
/// weakened headers below this floor on open.
pub const MIN_ITERATIONS: u32 = 100_000;
pub const MAX_ITERATIONS: u32 = 10_000_000;
pub const CHUNK_SIZE: u32 = 64 * 1024;
const HEADER_LEN: usize = 8 + 4 + 16 + 12 + 4 + 8;
const TAG_LEN: usize = 16;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(BackupError::Invalid(msg.into()))
}

/// PBKDF2-HMAC-SHA256, 32-byte output (one block is all we need).
pub(crate) fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    // HMAC with precomputed pad states (cloned per iteration) over
    // foundation's audited SHA-256; identical output to calling
    // hmac_sha256 each round, without re-hashing the pads 600k times.
    let mut key_block = [0u8; 64];
    if password.len() > 64 {
        key_block[..32].copy_from_slice(&foundation::crypto::sha256(password));
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    key_block.fill(0);
    let mut inner0 = Sha256::new();
    inner0.update(&ipad);
    let mut outer0 = Sha256::new();
    outer0.update(&opad);
    let hmac = |data: &[u8]| -> [u8; 32] {
        let mut inner = inner0.clone();
        inner.update(data);
        let mut outer = outer0.clone();
        outer.update(&inner.finalize());
        outer.finalize()
    };
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac(&block);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac(&u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

fn derive_key(password: &str, salt: &[u8; 16], iterations: u32) -> [u8; 32] {
    let mut stretched = pbkdf2_sha256(password.as_bytes(), salt, iterations);
    let key = hkdf_sha256(&stretched, salt, b"crabby-backup crabenc v1 aead key", 32);
    stretched.fill(0);
    key.try_into().expect("hkdf 32 bytes")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedHeader {
    pub iterations: u32,
    pub salt: [u8; 16],
    pub base_nonce: [u8; 12],
    pub chunk_size: u32,
    /// `None` when the writer streamed without knowing the length.
    pub plaintext_len: Option<u64>,
}

impl EncryptedHeader {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..8].copy_from_slice(MAGIC);
        h[8..12].copy_from_slice(&self.iterations.to_le_bytes());
        h[12..28].copy_from_slice(&self.salt);
        h[28..40].copy_from_slice(&self.base_nonce);
        h[40..44].copy_from_slice(&self.chunk_size.to_le_bytes());
        h[44..52].copy_from_slice(&self.plaintext_len.unwrap_or(u64::MAX).to_le_bytes());
        h
    }
    fn decode(bytes: &[u8]) -> Result<EncryptedHeader> {
        if bytes.len() < HEADER_LEN || &bytes[0..8] != MAGIC {
            return invalid("not a Crabby encrypted backup (bad magic)");
        }
        let iterations = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
            return invalid(format!(
                "encrypted backup KDF iterations {iterations} outside accepted range"
            ));
        }
        let chunk_size = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
        if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
            return invalid("encrypted backup chunk size out of range");
        }
        let len = u64::from_le_bytes(bytes[44..52].try_into().unwrap());
        Ok(EncryptedHeader {
            iterations,
            salt: bytes[12..28].try_into().unwrap(),
            base_nonce: bytes[28..40].try_into().unwrap(),
            chunk_size,
            plaintext_len: (len != u64::MAX).then_some(len),
        })
    }
    pub fn describe(&self) -> String {
        match self.plaintext_len {
            Some(n) => format!(
                "ChaCha20-Poly1305, PBKDF2-HMAC-SHA256 x{}, {} plaintext bytes",
                self.iterations, n
            ),
            None => format!(
                "ChaCha20-Poly1305, PBKDF2-HMAC-SHA256 x{}, streamed length",
                self.iterations
            ),
        }
    }
}

/// Inspect a `.crabenc` header without the password.
pub fn inspect_encrypted(path: &Path) -> Result<EncryptedHeader> {
    let mut f = fs::File::open(path)?;
    let mut buf = [0u8; HEADER_LEN];
    f.read_exact(&mut buf)
        .map_err(|_| BackupError::Invalid("encrypted backup truncated in header".into()))?;
    EncryptedHeader::decode(&buf)
}

pub fn is_encrypted_file(path: &Path) -> bool {
    inspect_encrypted(path).is_ok()
}

fn chunk_nonce(base: &[u8; 12], counter: u64) -> [u8; 12] {
    let mut nonce = *base;
    for (i, b) in counter.to_le_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    nonce
}

fn chunk_aad(header: &[u8; HEADER_LEN], counter: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HEADER_LEN + 9);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&counter.to_le_bytes());
    aad.push(is_final as u8);
    aad
}

fn check_password(password: &str) -> Result<()> {
    if password.chars().count() < 8 {
        return invalid("backup password must be at least 8 characters");
    }
    Ok(())
}

/// Encrypt `src` to `dst` (created/truncated; written via temp +
/// rename so a crash never leaves a half-sealed file at `dst`).
/// Returns plaintext bytes sealed.
pub fn encrypt_file(src: &Path, dst: &Path, password: &str) -> Result<u64> {
    encrypt_file_with(src, dst, password, DEFAULT_ITERATIONS, None)
}

/// `salt_and_nonce` is a test hook for deterministic vectors;
/// production callers pass `None` and get OS randomness.
pub fn encrypt_file_with(
    src: &Path,
    dst: &Path,
    password: &str,
    iterations: u32,
    salt_and_nonce: Option<([u8; 16], [u8; 12])>,
) -> Result<u64> {
    check_password(password)?;
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return invalid("KDF iterations outside accepted range");
    }
    let (salt, base_nonce) = match salt_and_nonce {
        Some(v) => v,
        None => {
            let mut salt = [0u8; 16];
            let mut nonce = [0u8; 12];
            foundation::tls::fill_random(&mut salt)
                .and_then(|()| foundation::tls::fill_random(&mut nonce))
                .map_err(|_| BackupError::Invalid("no OS randomness available".into()))?;
            (salt, nonce)
        }
    };
    let plaintext_len = fs::metadata(src).map(|m| m.len()).ok();
    let header = EncryptedHeader {
        iterations,
        salt,
        base_nonce,
        chunk_size: CHUNK_SIZE,
        plaintext_len,
    };
    let header_bytes = header.encode();
    let mut key = derive_key(password, &salt, iterations);

    let (tmp, mut out) = create_unique_temp(dst_parent(dst), "crabby-enc")?;
    let result = (|| -> Result<u64> {
        let mut input = fs::File::open(src)?;
        out.write_all(&header_bytes)?;
        let mut counter: u64 = 0;
        let mut total: u64 = 0;
        // One chunk of lookahead so the final flag is exact.
        let mut current = read_chunk(&mut input, CHUNK_SIZE as usize)?;
        loop {
            let next = if current.len() == CHUNK_SIZE as usize {
                read_chunk(&mut input, CHUNK_SIZE as usize)?
            } else {
                Vec::new()
            };
            // Final iff EOF: a short current chunk means EOF was
            // already hit; a full chunk followed by an empty read
            // is the exact-multiple case; empty file is final at once.
            let is_final = next.is_empty();
            let ct = chacha20_poly1305_encrypt(
                &key,
                &chunk_nonce(&base_nonce, counter),
                &current,
                &chunk_aad(&header_bytes, counter, is_final),
            );
            out.write_all(&(ct.len() as u32).to_le_bytes())?;
            out.write_all(&ct)?;
            total += current.len() as u64;
            counter += 1;
            if is_final {
                break;
            }
            current = next;
        }
        out.sync_all()?;
        drop(out);
        rename_replace(&tmp, dst)?;
        Ok(total)
    })();
    key.fill(0);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn read_chunk(input: &mut impl Read, size: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; size];
    let mut filled = 0;
    while filled < size {
        match input.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

fn dst_parent(dst: &Path) -> &Path {
    dst.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Decrypt `src` to `dst`. Wrong password, tampering, reordering or
/// truncation all fail with no file left at `dst` (temp + rename
/// only after the final chunk authenticates and the declared
/// plaintext length, when present, matches).
pub fn decrypt_file(src: &Path, dst: &Path, password: &str) -> Result<u64> {
    check_password(password)?;
    let mut input = fs::File::open(src)?;
    let mut header_bytes = [0u8; HEADER_LEN];
    input
        .read_exact(&mut header_bytes)
        .map_err(|_| BackupError::Invalid("encrypted backup truncated in header".into()))?;
    let header = EncryptedHeader::decode(&header_bytes)?;
    let mut key = derive_key(password, &header.salt, header.iterations);

    let (tmp, mut out) = create_unique_temp(dst_parent(dst), "crabby-enc")?;
    let result = (|| -> Result<u64> {
        let mut counter: u64 = 0;
        let mut total: u64 = 0;
        loop {
            let mut len_buf = [0u8; 4];
            match input.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return invalid("encrypted backup truncated: no final chunk");
                }
                Err(e) => return Err(e.into()),
            }
            let ct_len = u32::from_le_bytes(len_buf) as usize;
            if ct_len < TAG_LEN || ct_len > header.chunk_size as usize + TAG_LEN {
                return invalid("encrypted backup chunk length out of range");
            }
            let mut ct = vec![0u8; ct_len];
            input
                .read_exact(&mut ct)
                .map_err(|_| BackupError::Invalid("encrypted backup truncated in chunk".into()))?;
            // Finality is authenticated: try final, then non-final.
            // A chunk authenticates under exactly one flag.
            let plain = chacha20_poly1305_decrypt(
                &key,
                &chunk_nonce(&header.base_nonce, counter),
                &ct,
                &chunk_aad(&header_bytes, counter, true),
            )
            .map(|p| (p, true))
            .or_else(|| {
                chacha20_poly1305_decrypt(
                    &key,
                    &chunk_nonce(&header.base_nonce, counter),
                    &ct,
                    &chunk_aad(&header_bytes, counter, false),
                )
                .map(|p| (p, false))
            });
            let Some((plain, is_final)) = plain else {
                return invalid("decryption failed: wrong password or corrupted/tampered backup");
            };
            if !is_final && plain.len() != header.chunk_size as usize {
                return invalid("encrypted backup has a short non-final chunk");
            }
            out.write_all(&plain)?;
            total += plain.len() as u64;
            counter += 1;
            if is_final {
                break;
            }
        }
        // Nothing may follow the final chunk.
        let mut extra = [0u8; 1];
        if input.read(&mut extra)? != 0 {
            return invalid("trailing data after final encrypted chunk");
        }
        if let Some(expected) = header.plaintext_len {
            if total != expected {
                return invalid("decrypted length does not match header");
            }
        }
        out.sync_all()?;
        drop(out);
        rename_replace(&tmp, dst)?;
        Ok(total)
    })();
    key.fill(0);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("crabby-backup-enc-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    const FAST: u32 = MIN_ITERATIONS; // floor; still honest PBKDF2

    #[test]
    fn pbkdf2_rfc6070_style_vector() {
        // PBKDF2-HMAC-SHA256("password","salt",1) first 32 bytes,
        // widely published test vector.
        let dk = pbkdf2_sha256(b"password", b"salt", 1);
        let hex: String = dk.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn round_trip_multi_chunk_and_empty() {
        let d = dir("roundtrip");
        for (name, data) in [
            ("empty.bin", Vec::new()),
            ("small.bin", b"hello backup".to_vec()),
            (
                "big.bin",
                (0..200_000u32).map(|i| (i % 251) as u8).collect(),
            ),
            ("exact.bin", vec![7u8; CHUNK_SIZE as usize]),
        ] {
            let src = d.join(name);
            fs::write(&src, &data).unwrap();
            let enc = d.join(format!("{name}.crabenc"));
            let n = encrypt_file_with(
                &src,
                &enc,
                "correct horse battery",
                FAST,
                Some(([3; 16], [9; 12])),
            )
            .unwrap();
            assert_eq!(n, data.len() as u64);
            assert!(is_encrypted_file(&enc));
            assert_eq!(
                inspect_encrypted(&enc).unwrap().plaintext_len,
                Some(data.len() as u64)
            );
            // Ciphertext must not contain a long plaintext run.
            if data.len() > 1000 {
                let sealed = fs::read(&enc).unwrap();
                assert!(!sealed.windows(64).any(|w| w == &data[1000..1064]));
            }
            let out = d.join(format!("{name}.out"));
            assert_eq!(
                decrypt_file(&enc, &out, "correct horse battery").unwrap(),
                data.len() as u64
            );
            assert_eq!(fs::read(&out).unwrap(), data);
        }
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn wrong_password_and_tamper_leave_no_plaintext() {
        let d = dir("tamper");
        let src = d.join("a.bin");
        fs::write(&src, vec![42u8; 150_000]).unwrap();
        let enc = d.join("a.crabenc");
        encrypt_file_with(&src, &enc, "right password", FAST, Some(([1; 16], [2; 12]))).unwrap();
        let out = d.join("a.out");
        assert!(decrypt_file(&enc, &out, "wrong password").is_err());
        assert!(!out.exists(), "no partial plaintext on wrong password");

        let sealed = fs::read(&enc).unwrap();
        // Flip a byte in chunk 2, in the header iterations, truncate,
        // and append trailing data: all must fail closed.
        for (label, mut bytes) in [
            ("chunk", sealed.clone()),
            ("header", sealed.clone()),
            ("trunc", sealed[..sealed.len() - 10].to_vec()),
            ("trail", [sealed.clone(), vec![0]].concat()),
        ] {
            match label {
                "chunk" => bytes[HEADER_LEN + 4 + 100] ^= 1,
                "header" => bytes[8] ^= 1,
                _ => {}
            }
            let bad = d.join(format!("{label}.crabenc"));
            fs::write(&bad, &bytes).unwrap();
            assert!(
                decrypt_file(&bad, &out, "right password").is_err(),
                "{label}"
            );
            assert!(!out.exists(), "{label} left plaintext");
        }
        // Short passwords refused on both sides.
        assert!(encrypt_file(&src, &enc, "short").is_err());
        assert!(decrypt_file(&enc, &out, "short").is_err());
        fs::remove_dir_all(&d).ok();
    }
}
