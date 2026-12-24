//! Cryptographic primitives behind CrabbyFiles' internal API,
//! backed by audited pure-Rust crates (ADR 0002,
//! docs/DEPENDENCY_AUDIT.md migration step 1):
//!
//! - SHA-224/256/384/512, HMAC, HKDF: RustCrypto `sha2` / `hmac` / `hkdf`
//! - BLAKE2b-512 / BLAKE2s-256 (sequential, unkeyed): RustCrypto
//!   `blake2`, promoted from the argon2 backend already in the tree
//!   for checksum-manifest verification (no new package)
//! - SHA-1 / HMAC-SHA1 / PBKDF2-HMAC-SHA1: RustCrypto `sha1` over
//!   the same `hmac`, for legacy-format compatibility only (WinZip
//!   AES key derivation/authentication). SHA-1 is collision-broken:
//!   never for signatures or new designs; HMAC/PBKDF2 use is not
//!   affected by the collision attacks.
//! - ChaCha20-Poly1305 AEAD (RFC 8439): RustCrypto `chacha20poly1305`
//!   (NCC Group audited)
//! - X25519 (RFC 7748): `x25519-dalek`
//! - ristretto255 group operations (RFC 9496): `curve25519-dalek`
//!   (already the backend of the two dalek crates above; promoted to
//!   a direct dependency for the nearby-sharing PAKE, adding no new
//!   package to the tree)
//! - BLAKE2sp (the parallel tree mode of BLAKE2s, RFC 7693 §3):
//!   our own code, because the RustCrypto `blake2` crate already in
//!   the tree (via `argon2`) exposes no tree-hashing parameters
//!   (fanout/depth/node offset), so it cannot express BLAKE2sp at
//!   all. Written from RFC 7693 for RAR5 file-hash verification
//!   (a checksum, not a signature/MAC); verified against
//!   independent tree-mode vectors in this module's tests. If the
//!   crate grows parameter support, migrate like the rest.
//!
//! The public names and signatures here are unchanged from our own
//! implementation, so callers (TLS, nearby sharing, SFTP, SMB) did
//! not change. Our implementation remains in [`reference`], clearly
//! labeled fallback/reference only; the dual-run tests at the bottom
//! of this file check this crate-backed API against both the
//! reference implementation and the RFC/FIPS test vectors.
//!
//! AES-GCM lives in [`crate::aes`] (RustCrypto `aes-gcm`, plus the
//! `aes` block cipher under our CMAC/CCM constructions); Ed25519 in
//! [`crate::verify`] (`ed25519-dalek`); P-256 ECDH in
//! [`crate::p256`] (RustCrypto `p256`). RSA/ECDSA verification
//! remain our own code — see docs/DEPENDENCY_AUDIT.md.

/// Our own implementation, kept as labeled reference/fallback.
/// Production code must use the crate-backed functions in this
/// module, not this submodule.
#[path = "crypto_reference.rs"]
pub mod reference;

use sha2::Digest as _;

// ---------------------------------------------------------------- SHA-256

/// Streaming SHA-256 hasher (RustCrypto `sha2`).
#[derive(Clone)]
pub struct Sha256(sha2::Sha256);

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self(sha2::Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// One-shot SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

// ---------------------------------------------------------------- SHA-224

/// Streaming SHA-224 hasher (RustCrypto `sha2`). Exists for
/// checksum manifests (`SHA224SUMS`, GNU `sha224sum`); SHA-256 is
/// still the default for anything new.
#[derive(Clone)]
pub struct Sha224(sha2::Sha224);

impl Default for Sha224 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha224 {
    pub fn new() -> Self {
        Self(sha2::Sha224::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 28] {
        self.0.finalize().into()
    }
}

/// One-shot SHA-224.
pub fn sha224(data: &[u8]) -> [u8; 28] {
    sha2::Sha224::digest(data).into()
}

// ------------------------------------------------------------ SHA-512/384

/// Streaming SHA-512 hasher; [`Sha512::new_sha384`] selects SHA-384
/// (RustCrypto `sha2`). The two modes share this type for API
/// compatibility with the reference implementation.
#[derive(Clone)]
pub struct Sha512(Sha512Inner);

#[derive(Clone)]
enum Sha512Inner {
    Sha512(sha2::Sha512),
    Sha384(sha2::Sha384),
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    pub fn new() -> Self {
        Self(Sha512Inner::Sha512(sha2::Sha512::new()))
    }

    pub fn new_sha384() -> Self {
        Self(Sha512Inner::Sha384(sha2::Sha384::new()))
    }

    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            Sha512Inner::Sha512(h) => h.update(data),
            Sha512Inner::Sha384(h) => h.update(data),
        }
    }

    /// SHA-512 output. On a hasher from [`Sha512::new_sha384`] this
    /// returns the 48-byte SHA-384 digest in the first 48 bytes and
    /// zeros after it (the reference implementation returned the
    /// full internal state there; no caller used those bytes — use
    /// [`Sha512::finalize_sha384`] for SHA-384).
    pub fn finalize(self) -> [u8; 64] {
        match self.0 {
            Sha512Inner::Sha512(h) => h.finalize().into(),
            Sha512Inner::Sha384(h) => {
                let mut out = [0u8; 64];
                out[..48].copy_from_slice(&h.finalize());
                out
            }
        }
    }

    /// SHA-384 output. Only meaningful on a hasher from
    /// [`Sha512::new_sha384`]; on a SHA-512 hasher it returns the
    /// first 48 bytes of the SHA-512 digest.
    pub fn finalize_sha384(self) -> [u8; 48] {
        match self.0 {
            Sha512Inner::Sha384(h) => h.finalize().into(),
            Sha512Inner::Sha512(h) => h.finalize()[..48].try_into().expect("48-byte prefix"),
        }
    }
}

/// One-shot SHA-512.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    sha2::Sha512::digest(data).into()
}

/// One-shot SHA-384.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    sha2::Sha384::digest(data).into()
}

/// Streaming SHA-512/256 hasher (FIPS 180-4 truncated variant
/// with its own IV — *not* the first 32 bytes of SHA-512;
/// RustCrypto `sha2`). Registered for HTTP Digest as
/// `SHA-512-256` (RFC 7616 section 3.3).
#[derive(Clone)]
pub struct Sha512_256(sha2::Sha512_256);

impl Default for Sha512_256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512_256 {
    pub fn new() -> Self {
        Self(sha2::Sha512_256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// One-shot SHA-512/256.
pub fn sha512_256(data: &[u8]) -> [u8; 32] {
    sha2::Sha512_256::digest(data).into()
}

// ------------------------------------------------------------- HMAC / HKDF

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::Mac as _;
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Streaming SHA-1 hasher (RustCrypto `sha1`), clonable so a
/// caller can snapshot intermediate digests (the RAR 3.x key
/// derivation reads one every 16384 rounds). Legacy-format
/// compatibility only — see the module docs.
#[derive(Clone)]
pub struct Sha1(sha1::Sha1);

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub fn new() -> Self {
        Self(<sha1::Sha1 as sha1::Digest>::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        sha1::Digest::update(&mut self.0, data);
    }

    pub fn finalize(self) -> [u8; 20] {
        sha1::Digest::finalize(self.0).into()
    }
}

/// One-shot SHA-1 (RustCrypto `sha1`). Legacy-format
/// compatibility only — see the module docs. Prefer SHA-256
/// for anything new.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    <sha1::Sha1 as sha1::Digest>::digest(data).into()
}

/// HMAC-SHA1 (RFC 2104). Legacy-format compatibility only
/// (WinZip AES authentication); see the module docs.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    use hmac::Mac as _;
    let mut mac = <hmac::Hmac<sha1::Sha1> as hmac::KeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// PBKDF2-HMAC-SHA1 (RFC 8018 §5.2) over the audited HMAC.
/// Legacy-format compatibility only (WinZip AES derives its
/// keys this way, 1000 iterations); new designs use Argon2id
/// or PBKDF2-HMAC-SHA256. Verified against the RFC 6070 test
/// vectors in this module's tests.
pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    assert!(iterations >= 1, "PBKDF2 iterations must be >= 1");
    let mut out = Vec::with_capacity(out_len);
    let mut block_index: u32 = 1;
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha1(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha1(password, &u);
            for i in 0..20 {
                t[i] ^= u[i];
            }
        }
        let take = (out_len - out.len()).min(20);
        out.extend_from_slice(&t[..take]);
        block_index += 1;
    }
    out
}

/// HMAC-SHA384 (RFC 2104).
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    use hmac::Mac as _;
    let mut mac = <hmac::Hmac<sha2::Sha384> as hmac::KeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// HKDF-SHA256 (RFC 5869): extract with `salt` (zeros if empty),
/// expand with `info` to `len` bytes. `len` must be at most
/// 255 * 32 (the RFC 5869 limit); larger requests panic, as they
/// did (counter overflow) in the reference implementation.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(salt, ikm);
    let mut okm = vec![0u8; len];
    hkdf.expand(info, &mut okm)
        .expect("HKDF output length within RFC 5869 limit (255 * hash length)");
    okm
}

// ------------------------------------------------- BLAKE2b-512 / BLAKE2s-256

/// Streaming BLAKE2b-512 hasher (RustCrypto `blake2`, sequential
/// unkeyed mode, RFC 7693). For checksum manifests (GNU `b2sum`,
/// `B2SUMS`); the parallel tree mode below stays our own code.
#[derive(Clone)]
pub struct Blake2b512(blake2::Blake2b512);

impl Default for Blake2b512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2b512 {
    pub fn new() -> Self {
        Self(<blake2::Blake2b512 as blake2::Digest>::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        blake2::Digest::update(&mut self.0, data);
    }

    pub fn finalize(self) -> [u8; 64] {
        blake2::Digest::finalize(self.0).into()
    }
}

/// One-shot BLAKE2b-512.
pub fn blake2b512(data: &[u8]) -> [u8; 64] {
    <blake2::Blake2b512 as blake2::Digest>::digest(data).into()
}

/// Streaming BLAKE2s-256 hasher (RustCrypto `blake2`, sequential
/// unkeyed mode, RFC 7693). For checksum manifests (BSD
/// `BLAKE2S256` tags, `*.b2s` sidecars); not BLAKE2sp tree mode.
#[derive(Clone)]
pub struct Blake2s256(blake2::Blake2s256);

impl Default for Blake2s256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2s256 {
    pub fn new() -> Self {
        Self(<blake2::Blake2s256 as blake2::Digest>::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        blake2::Digest::update(&mut self.0, data);
    }

    pub fn finalize(self) -> [u8; 32] {
        blake2::Digest::finalize(self.0).into()
    }
}

/// One-shot BLAKE2s-256.
pub fn blake2s256(data: &[u8]) -> [u8; 32] {
    <blake2::Blake2s256 as blake2::Digest>::digest(data).into()
}

// --------------------------------------------------------------- BLAKE2sp

/// BLAKE2sp: the 8-way parallel tree mode of BLAKE2s-256
/// (RFC 7693 §3.2's tree parameters with fanout 8, depth 2,
/// inner length 32). The input's 64-byte blocks are striped
/// round-robin over eight leaf hashers (leaf `i` takes blocks
/// `i, i+8, ...`, node offset `i`, the last leaf flagged
/// last-node); the root hasher (node depth 1, last-node) hashes
/// the eight 32-byte leaf digests in order. This is the checksum
/// RAR5 file-hash records carry. Own code — see the module docs
/// for why the `blake2` crate cannot express it.
pub fn blake2sp(data: &[u8]) -> [u8; 32] {
    let mut leaves = [[0u8; 32]; 8];
    for (i, leaf) in leaves.iter_mut().enumerate() {
        let mut hasher = Blake2sTree::new(i as u64, 0, i == 7);
        let mut offset = i * 64;
        while offset < data.len() {
            let end = (offset + 64).min(data.len());
            hasher.update(&data[offset..end]);
            offset += 8 * 64;
        }
        *leaf = hasher.finalize();
    }
    let mut root = Blake2sTree::new(0, 1, true);
    for leaf in &leaves {
        root.update(leaf);
    }
    root.finalize()
}

/// One BLAKE2s-256 instance with tree parameters (fanout 8,
/// depth 2, leaf length 0 = unbounded, inner length 32, no key,
/// salt or personalization), streaming with the standard
/// last-block buffering: the final block is only compressed at
/// finalize time so its last-block flag and byte counter are
/// exact even when the input ends on a block boundary.
struct Blake2sTree {
    h: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    /// Bytes already compressed (the buffered tail excluded).
    compressed: u64,
    last_node: bool,
}

impl Blake2sTree {
    fn new(node_offset: u64, node_depth: u8, last_node: bool) -> Self {
        // RFC 7693 §3.2 parameter block, as eight LE words:
        // digest/key/fanout/depth, leaf length, node offset
        // (48 bits), node depth + inner length, salt, personal.
        let params: [u32; 8] = [
            32 | (8 << 16) | (2 << 24),
            0,
            node_offset as u32,
            ((node_offset >> 32) as u32) | (u32::from(node_depth) << 16) | (32 << 24),
            0,
            0,
            0,
            0,
        ];
        let mut h = BLAKE2S_IV;
        for (word, param) in h.iter_mut().zip(params) {
            *word ^= param;
        }
        Self {
            h,
            buffer: [0u8; 64],
            buffer_len: 0,
            compressed: 0,
            last_node,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 && !data.is_empty() {
                let block = self.buffer;
                self.compressed += 64;
                self.compress(&block, self.compressed, false);
                self.buffer_len = 0;
            }
        }
        while data.len() > 64 {
            let (block, rest) = data.split_at(64);
            self.compressed += 64;
            self.compress(
                block.try_into().expect("64-byte block"),
                self.compressed,
                false,
            );
            data = rest;
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let total = self.compressed + self.buffer_len as u64;
        let mut block = [0u8; 64];
        block[..self.buffer_len].copy_from_slice(&self.buffer[..self.buffer_len]);
        self.compress(&block, total, true);
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.h) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64], counter: u64, last_block: bool) {
        let mut m = [0u32; 16];
        for (word, chunk) in m.iter_mut().zip(block.chunks_exact(4)) {
            *word = u32::from_le_bytes(chunk.try_into().expect("4-byte word"));
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= counter as u32;
        v[13] ^= (counter >> 32) as u32;
        if last_block {
            v[14] = !v[14];
            // The last-node flag (f1) applies only to the final
            // block's compression, not to every block.
            if self.last_node {
                v[15] = !v[15];
            }
        }
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        // RFC 7693 §3.1 message schedule (10 rounds for BLAKE2s).
        const SIGMA: [[usize; 16]; 10] = [
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
            [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
            [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
            [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
            [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
            [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
            [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
            [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
            [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        ];
        for sigma in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[sigma[0]], m[sigma[1]]);
            g(&mut v, 1, 5, 9, 13, m[sigma[2]], m[sigma[3]]);
            g(&mut v, 2, 6, 10, 14, m[sigma[4]], m[sigma[5]]);
            g(&mut v, 3, 7, 11, 15, m[sigma[6]], m[sigma[7]]);
            g(&mut v, 0, 5, 10, 15, m[sigma[8]], m[sigma[9]]);
            g(&mut v, 1, 6, 11, 12, m[sigma[10]], m[sigma[11]]);
            g(&mut v, 2, 7, 8, 13, m[sigma[12]], m[sigma[13]]);
            g(&mut v, 3, 4, 9, 14, m[sigma[14]], m[sigma[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

/// RFC 7693 §3.1 IV (the SHA-256 IV words).
const BLAKE2S_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// ----------------------------------------------------------------- X25519

/// X25519 key exchange (RFC 7748, `x25519-dalek`). `secret` is
/// clamped internally. Returns the shared secret; callers must
/// reject an all-zero result (small-order peer public key) before
/// using it.
pub fn x25519(secret: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*secret);
    secret
        .diffie_hellman(&x25519_dalek::PublicKey::from(*peer_public))
        .to_bytes()
}

/// X25519 public key for `secret` (base point u = 9).
pub fn x25519_base(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
}

// ------------------------------------------------------- ChaCha20-Poly1305

/// ChaCha20-Poly1305 encrypt (RFC 8439 §2.8). Returns
/// ciphertext || tag.
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
        .expect("32-byte ChaCha20-Poly1305 key");
    cipher
        .encrypt(
            &chacha20poly1305::Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("ChaCha20-Poly1305 encryption within length limits")
}

/// ChaCha20-Poly1305 decrypt. Input is ciphertext || tag.
/// Returns `None` if authentication fails.
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
        .expect("32-byte ChaCha20-Poly1305 key");
    cipher
        .decrypt(
            &chacha20poly1305::Nonce::from(*nonce),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .ok()
}

// ------------------------------------------------------- ristretto255
//
// Prime-order group (RFC 9496) over Curve25519, via
// `curve25519-dalek`. This is the group for the nearby-sharing
// SPAKE2-style PAKE in `crabby-core::nearby`; the protocol
// composition there is our own code (see its module docs), the
// group arithmetic here is dalek's. The wrapper is deliberately
// narrow: scalars enter only as 64-byte wide inputs reduced mod
// the group order inside this module, so no scalar type (and no
// scalar arithmetic) leaks into callers.

/// A ristretto255 group element. Canonical 32-byte encoding via
/// [`RistrettoPoint::compress`]; [`RistrettoPoint::decompress`]
/// rejects non-canonical encodings, which is the group-membership
/// check the PAKE relies on for peer shares.
#[derive(Clone, PartialEq, Eq)]
pub struct RistrettoPoint(curve25519_dalek::RistrettoPoint);

impl std::fmt::Debug for RistrettoPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Canonical encoding only; never internal coordinates.
        write!(f, "RistrettoPoint(")?;
        for byte in self.compress() {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

impl RistrettoPoint {
    /// The standard ristretto255 basepoint (generator).
    pub fn basepoint() -> Self {
        Self(curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT)
    }

    /// The identity element (compresses to 32 zero bytes).
    pub fn identity() -> Self {
        use curve25519_dalek::traits::Identity as _;
        Self(curve25519_dalek::RistrettoPoint::identity())
    }

    /// Map 64 uniform bytes to a group element (RFC 9496 §4.3.4
    /// element derivation: the Elligator map applied to each half,
    /// summed). If the input is a hash output, the result's discrete
    /// log relative to any other point is unknown — the property
    /// the PAKE's nothing-up-my-sleeve points rely on.
    pub fn from_uniform_bytes(bytes: &[u8; 64]) -> Self {
        Self(curve25519_dalek::RistrettoPoint::from_uniform_bytes(bytes))
    }

    /// Decode a canonical encoding; `None` for any non-canonical
    /// or invalid encoding.
    pub fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        curve25519_dalek::ristretto::CompressedRistretto(*bytes)
            .decompress()
            .map(Self)
    }

    /// Canonical 32-byte encoding.
    pub fn compress(&self) -> [u8; 32] {
        self.0.compress().to_bytes()
    }

    pub fn is_identity(&self) -> bool {
        use curve25519_dalek::traits::IsIdentity as _;
        self.0.is_identity()
    }

    /// Scalar multiplication by the scalar obtained by reducing
    /// `wide` modulo the group order. A zero reduction yields the
    /// identity; callers handling secrets must check for that
    /// (the PAKE aborts on an identity shared element).
    pub fn mul_scalar_wide(&self, wide: &[u8; 64]) -> Self {
        let mut scalar = curve25519_dalek::scalar::Scalar::from_bytes_mod_order_wide(wide);
        let out = Self(&self.0 * &scalar);
        // Best-effort wipe of our scalar copy (dalek's own scratch
        // handling is internal); black_box keeps the store live.
        scalar = curve25519_dalek::scalar::Scalar::ZERO;
        std::hint::black_box(&scalar);
        out
    }

    pub fn add(&self, other: &Self) -> Self {
        Self(&self.0 + &other.0)
    }

    pub fn sub(&self, other: &Self) -> Self {
        Self(&self.0 - &other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }
    /// Deterministic pseudo-random bytes (splitmix64) so dual-run
    /// cases cover varied lengths without a rand dependency.
    fn sample(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                (z ^ (z >> 31)) as u8
            })
            .collect()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let mut h = Sha256::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), sha256(&data));
    }

    #[test]
    fn sha384_sha512_vectors() {
        // FIPS 180-4 examples ("abc").
        assert_eq!(
            hex(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn sha512_256_vectors() {
        // FIPS 180-4 SHA-512/256 examples (empty, "abc", and
        // the 56-byte message), cross-checked against an
        // independent implementation (Python hashlib).
        assert_eq!(
            hex(&sha512_256(b"")),
            "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a"
        );
        assert_eq!(
            hex(&sha512_256(b"abc")),
            "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
        );
        assert_eq!(
            hex(&sha512_256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "bde8e1f9f19bb9fd3406c90ec6bc47bd36d8ada9f11880dbc8a22a7078b6a461"
        );
        // Own IV: never the truncated SHA-512 digest.
        assert_ne!(sha512_256(b"abc")[..], sha512(b"abc")[..32]);
        // Streaming in odd chunks equals one-shot, including
        // across the 128-byte block boundary.
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let mut h = Sha512_256::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), sha512_256(&data));
        // Clone snapshots mid-stream state.
        let mut h = Sha512_256::new();
        h.update(b"ab");
        let snapshot = h.clone();
        h.update(b"c");
        assert_eq!(h.finalize(), sha512_256(b"abc"));
        assert_eq!(snapshot.finalize(), sha512_256(b"ab"));
    }

    #[test]
    fn sha1_hmac_pbkdf2_vectors() {
        // FIPS 180-1 / RFC 3174 examples.
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        // RFC 2202 HMAC-SHA1 cases 1 and 2.
        assert_eq!(
            hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // RFC 6070 PBKDF2-HMAC-SHA1 vectors (dkLen 20 unless noted).
        assert_eq!(
            hex(&pbkdf2_hmac_sha1(b"password", b"salt", 1, 20)),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha1(b"password", b"salt", 2, 20)),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha1(b"password", b"salt", 4096, 20)),
            "4b007901b765489abead49d926f721d065a429c1"
        );
        // Multi-block output (dkLen 25 crosses the 20-byte block).
        assert_eq!(
            hex(&pbkdf2_hmac_sha1(
                b"passwordPASSWORDpassword",
                b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                4096,
                25
            )),
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"
        );
    }

    #[test]
    fn sha224_blake2_vectors() {
        // FIPS 180-4 SHA-224 and RFC 7693 Appendix A/B BLAKE2
        // vectors (empty / "abc"), cross-checked against an
        // independent implementation (Python hashlib) 2026-12-22.
        assert_eq!(
            hex(&sha224(b"")),
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(
            hex(&sha224(b"abc")),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            hex(&blake2b512(b"")),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
        assert_eq!(
            hex(&blake2b512(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex(&blake2s256(b"")),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        assert_eq!(
            hex(&blake2s256(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        // Streaming in odd-sized chunks equals one-shot, across
        // the 64-byte (SHA-224/BLAKE2s) and 128-byte (BLAKE2b)
        // block boundaries.
        let data = sample(100_003, 7);
        let mut h224 = Sha224::new();
        let mut hb = Blake2b512::new();
        let mut hs = Blake2s256::new();
        for chunk in data.chunks(65) {
            h224.update(chunk);
            hb.update(chunk);
            hs.update(chunk);
        }
        assert_eq!(h224.finalize(), sha224(&data));
        assert_eq!(hb.finalize(), blake2b512(&data));
        assert_eq!(hs.finalize(), blake2s256(&data));
        // Sequential BLAKE2s-256 is not the BLAKE2sp tree mode.
        assert_ne!(blake2s256(b"abc"), blake2sp(b"abc"));
    }

    #[test]
    fn blake2sp_vectors() {
        // Independent vectors: Python hashlib (OpenSSL) BLAKE2s
        // tree mode, fanout 8 / depth 2 / inner 32, leaves striped
        // by 64-byte blocks — the BLAKE2sp definition. Lengths
        // probe the empty input, the 64-byte leaf-block boundary
        // and the 512-byte stripe boundary.
        assert_eq!(
            hex(&blake2sp(b"")),
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
        );
        assert_eq!(
            hex(&blake2sp(b"abc")),
            "70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5"
        );
        for (len, expected) in [
            (
                63,
                "32c7f3d01557a50b0e2d9aa97334be07bf663b82a220542cb6630912a5a85d0d",
            ),
            (
                64,
                "ee42f4dbc30a49b39e47acd064026ba4560f51db14ddb8f38fab1009026b4c8c",
            ),
            (
                65,
                "86d681b67cd3a8b9ee546a43a69fbe8e91180ea866dad50cb19537f81250c96a",
            ),
            (
                511,
                "fca9d243aaaf0de0a6d065aec55cb5fd91590de5c5d7e4cc3644f199a1a23135",
            ),
            (
                512,
                "e5c78b5cd735530b80a1377388c29164a54192ed3b1a745bce45488d1188e9bc",
            ),
            (
                513,
                "985dfa163dbd74d7a74a42f57144bb8dd99a0395c1953404a73c585c567b1037",
            ),
        ] {
            assert_eq!(hex(&blake2sp(&vec![b'a'; len])), expected, "len {len}");
        }
        let range: Vec<u8> = (0..1024u32).map(|i| (i % 256) as u8).collect();
        assert_eq!(
            hex(&blake2sp(&range)),
            "c9f79171d19c3703b7ebf9f762ce3fd24b302e2281f72da31a65014ff923c859"
        );
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            hex(&blake2sp(&big)),
            "eb7050ea034453a75de798404d87f5568c4c0c6a7cccba79bd5863a40a33d10b"
        );
    }

    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf_sha256(&ikm, &salt, &info, 42);
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn x25519_rfc7748() {
        let alice_secret =
            arr32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_public =
            arr32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(x25519_base(&alice_secret), alice_public);
        let scalar = arr32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = arr32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            hex(&x25519(&scalar, &u)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn chacha20_poly1305_rfc8439() {
        let key = arr32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = chacha20_poly1305_encrypt(&key, &nonce, plaintext, &aad);
        assert_eq!(
            hex(&sealed[sealed.len() - 16..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
        assert_eq!(hex(&sealed[..16]), "d31a8d34648e60db7b86afbc53ef7ec2");
        assert_eq!(
            chacha20_poly1305_decrypt(&key, &nonce, &sealed, &aad).unwrap(),
            plaintext
        );
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &bad, &aad).is_none());
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &sealed, b"wrong aad").is_none());
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &[0u8; 15], &aad).is_none());
    }

    #[test]
    fn ristretto255_group() {
        // Known encodings: identity is all-zero; the basepoint
        // encoding is the RFC 9496 ristretto255 basepoint.
        assert_eq!(RistrettoPoint::identity().compress(), [0u8; 32]);
        assert!(RistrettoPoint::identity().is_identity());
        assert_eq!(
            hex(&RistrettoPoint::basepoint().compress()),
            "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"
        );
        assert!(!RistrettoPoint::basepoint().is_identity());
        // Round-trip and non-canonical rejection: 0xff.. is >= p,
        // and an encoding with the sign bit pattern of a negative
        // element must not decode either.
        let point = RistrettoPoint::from_uniform_bytes(&sample(64, 7).try_into().unwrap());
        assert_eq!(
            RistrettoPoint::decompress(&point.compress()).unwrap(),
            point
        );
        assert!(RistrettoPoint::decompress(&[0xffu8; 32]).is_none());
        let mut negated = point.compress();
        negated[31] |= 0x80;
        // Either it is non-canonical (rejected) or it is a different
        // point; it must never silently alias the original.
        if let Some(decoded) = RistrettoPoint::decompress(&negated) {
            assert_ne!(decoded, point);
        }
        // Group law: (a + b) * G == a*G + b*G via wide scalars, and
        // subtraction inverts addition. Wide inputs here are small
        // integers in the low bytes, so reduction is exact.
        let wide = |n: u64| {
            let mut b = [0u8; 64];
            b[..8].copy_from_slice(&n.to_le_bytes());
            b
        };
        let g = RistrettoPoint::basepoint();
        assert_eq!(
            g.mul_scalar_wide(&wide(5))
                .add(&g.mul_scalar_wide(&wide(7))),
            g.mul_scalar_wide(&wide(12))
        );
        assert_eq!(
            g.mul_scalar_wide(&wide(12))
                .sub(&g.mul_scalar_wide(&wide(7))),
            g.mul_scalar_wide(&wide(5))
        );
        assert!(g.mul_scalar_wide(&wide(0)).is_identity());
        // Diffie-Hellman symmetry on hash-derived points (the PAKE
        // shape): x*(y*P) == y*(x*P), and distinct inputs give
        // distinct points.
        let p = RistrettoPoint::from_uniform_bytes(&sha512(b"crabby test point"));
        let q = RistrettoPoint::from_uniform_bytes(&sha512(b"crabby other point"));
        assert_ne!(p, q);
        let x: [u8; 64] = sample(64, 11).try_into().unwrap();
        let y: [u8; 64] = sample(64, 13).try_into().unwrap();
        assert_eq!(
            p.mul_scalar_wide(&y).mul_scalar_wide(&x),
            p.mul_scalar_wide(&x).mul_scalar_wide(&y)
        );
        assert!(!p.mul_scalar_wide(&x).is_identity());
    }

    /// Dual-run: crate-backed API vs our reference implementation
    /// over varied inputs, for every migrated primitive in this
    /// module. This is the migration safety net (ADR 0002): if a
    /// crate bump ever changes behavior, this fails.
    #[test]
    fn dual_run_vs_reference() {
        for (i, len) in [0usize, 1, 55, 56, 64, 65, 111, 112, 128, 1000]
            .iter()
            .enumerate()
        {
            let data = sample(*len, 0xC0FFEE + i as u64);
            assert_eq!(sha256(&data), reference::sha256(&data), "sha256 len {len}");
            assert_eq!(sha512(&data), reference::sha512(&data), "sha512 len {len}");
            assert_eq!(sha384(&data), reference::sha384(&data), "sha384 len {len}");
            // Streaming, odd chunks, both hashers and both modes.
            let mut a = Sha256::new();
            let mut b = reference::Sha256::new();
            let mut c = Sha512::new_sha384();
            let mut d = reference::Sha512::new_sha384();
            for chunk in data.chunks(13) {
                a.update(chunk);
                b.update(chunk);
                c.update(chunk);
                d.update(chunk);
            }
            assert_eq!(a.finalize(), b.finalize(), "stream sha256 len {len}");
            assert_eq!(
                c.finalize_sha384(),
                d.finalize_sha384(),
                "stream sha384 len {len}"
            );
            // HMAC with short, block-size, and over-block-size keys.
            for key_len in [0usize, 16, 32, 64, 65, 128, 200] {
                let key = sample(key_len, 0xBEEF + key_len as u64);
                assert_eq!(
                    hmac_sha256(&key, &data),
                    reference::hmac_sha256(&key, &data),
                    "hmac256 key {key_len} len {len}"
                );
                assert_eq!(
                    hmac_sha384(&key, &data),
                    reference::hmac_sha384(&key, &data),
                    "hmac384 key {key_len} len {len}"
                );
            }
            // HKDF: empty/non-empty salt, varied output lengths.
            for out_len in [0usize, 1, 32, 42, 100] {
                assert_eq!(
                    hkdf_sha256(&data, b"", b"info", out_len),
                    reference::hkdf_sha256(&data, b"", b"info", out_len),
                    "hkdf empty salt len {len} out {out_len}"
                );
                assert_eq!(
                    hkdf_sha256(&data, b"salt", b"", out_len),
                    reference::hkdf_sha256(&data, b"salt", b"", out_len),
                    "hkdf salt len {len} out {out_len}"
                );
            }
        }
        // X25519: base point and DH, several secrets/peers including
        // a small-order peer (both must produce all-zero).
        for i in 0..8u64 {
            let secret: [u8; 32] = sample(32, 0xA11CE + i).try_into().unwrap();
            let peer_secret: [u8; 32] = sample(32, 0xB0B + i).try_into().unwrap();
            assert_eq!(x25519_base(&secret), reference::x25519_base(&secret));
            let peer_public = reference::x25519_base(&peer_secret);
            assert_eq!(
                x25519(&secret, &peer_public),
                reference::x25519(&secret, &peer_public)
            );
            assert_eq!(
                x25519(&secret, &[0u8; 32]),
                reference::x25519(&secret, &[0u8; 32])
            );
        }
        // ChaCha20-Poly1305: cross-decrypt both directions.
        for (i, len) in [0usize, 1, 16, 63, 64, 65, 500].iter().enumerate() {
            let key: [u8; 32] = sample(32, 0xCAFE + i as u64).try_into().unwrap();
            let nonce: [u8; 12] = sample(12, 0xF00D + i as u64).try_into().unwrap();
            let plaintext = sample(*len, 0xD00D + i as u64);
            let aad = sample(i * 7, 0xAAD + i as u64);
            let sealed = chacha20_poly1305_encrypt(&key, &nonce, &plaintext, &aad);
            let sealed_ref = reference::chacha20_poly1305_encrypt(&key, &nonce, &plaintext, &aad);
            assert_eq!(sealed, sealed_ref, "chacha seal len {len}");
            assert_eq!(
                chacha20_poly1305_decrypt(&key, &nonce, &sealed_ref, &aad).unwrap(),
                plaintext
            );
            assert_eq!(
                reference::chacha20_poly1305_decrypt(&key, &nonce, &sealed, &aad).unwrap(),
                plaintext
            );
        }
    }
}
