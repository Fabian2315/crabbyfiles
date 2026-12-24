//! Crabby password vault — encrypted-at-rest credential store.
//!
//! Crypto composition (no homebrew primitives):
//! - Key derivation: Argon2id (RFC 9106, version 0x13) via the
//!   RustCrypto `argon2` crate, exact-pinned in this crate's
//!   Cargo.toml (ADR 0002; justification and honest audit status
//!   in docs/DEPENDENCY_AUDIT.md — widely deployed pure Rust, no
//!   formal audit is claimed). Defaults are the OWASP Password
//!   Storage Cheat Sheet Argon2id parameters: 19 MiB memory,
//!   t=2, p=1. Verified below against vectors cross-checked with
//!   the reference Argon2 implementation (argon2-cffi bindings).
//!   Legacy vaults sealed with PBKDF2-HMAC-SHA256 (RFC 8018, over
//!   RustCrypto `hmac`+`sha2` via `foundation`, 600,000 iterations
//!   by default) still unlock, are flagged by `needs_rehash`, and
//!   migrate to Argon2id via `migrate_to_argon2id` /
//!   `change_password` without a format break for old readers of
//!   old files (new Argon2id files are format version 2).
//! - Encryption: ChaCha20-Poly1305 AEAD (RFC 8439) via
//!   `foundation::crypto::chacha20_poly1305_*` (RustCrypto
//!   `chacha20poly1305`, NCC Group audited). Fresh random 96-bit
//!   nonce on every seal; the full file header (magic, version, KDF
//!   id, iteration count, salt, nonce) is the AEAD additional data,
//!   so tampering with KDF parameters fails authentication instead
//!   of silently weakening derivation.
//! - Randomness: OS RNG via `foundation::tls::fill_random`
//!   (/dev/urandom, BCryptGenRandom on Windows). Salt is 128-bit,
//!   generated per vault and regenerated on password change.
//!
//! Honest limits (do not over-claim):
//! - The `argon2` crate carries no formal-audit statement we can
//!   cite; it is adopted under ADR 0002's "audited OR widely
//!   deployed" criterion as the RustCrypto implementation, the
//!   same basis as `sha2`/`hmac`/`x25519-dalek` in the tree. That
//!   is a deployment-trust argument, not an audit. Argon2's memory
//!   blocks are freed (and zeroized via the crate's `zeroize`
//!   feature) after derivation, but are not `mlock`ed.
//! - In-memory hygiene is best-effort: keys and entry secrets are
//!   overwritten on lock/drop, but memory is not `mlock`ed, swap /
//!   hibernation images are out of scope, and Rust may have copied
//!   strings during editing. This matches the honesty bar of
//!   mainstream local vaults; it is not a hardware-backed keystore.
//! - There is deliberately **no plaintext export**. Encrypted backup
//!   is "copy the sealed file"; CSV *import* exists for migration
//!   in, and the imported plaintext should be deleted by the user.
//! - A wrong password and a corrupted/tampered file are
//!   indistinguishable by design (single AEAD failure), so the
//!   error says exactly that instead of guessing.
//! - KDF floors are enforced on create, on unlock (stored
//!   header parameters) and on save: Argon2id below 19 MiB /
//!   t=2 / p=1, PBKDF2 below 600,000 iterations, or a salt that
//!   is not 128-bit is refused with an explicit below-policy
//!   error before any derivation — never silently derived at
//!   the weaker strength, and never re-sealed weaker. The
//!   honest cost: a vault file written below these floors
//!   (only test fixtures and tampered files should exist;
//!   production defaults have always been at/above them)
//!   cannot be unlocked or migrated by this build. Legacy
//!   PBKDF2 vaults at/above the floor still unlock and migrate
//!   to Argon2id; they are flagged by `needs_rehash` until
//!   then.
//! - Inter-process locking ([`VaultLock`]) is advisory: it
//!   serializes cooperating CrabbyFiles processes across the
//!   unlock-load → edit → save read-modify-write sequence so
//!   two windows cannot silently overwrite each other's
//!   entries. It is an OS file lock (`flock`/`LockFileEx` via
//!   `File::try_lock`) on `<vault>.lock`, released by the
//!   kernel when the holder's handle closes, including on
//!   process death — a leftover lock *file* is therefore not
//!   a stale lock and is never deleted (deleting it under a
//!   holder would split the lock domain). A hostile process
//!   running as the same user can ignore or unlink it; this
//!   lock prevents accidental lost updates between our own
//!   processes, it is not a security boundary against
//!   same-uid malware. While a session lock is held, a second
//!   process's unlock-for-edit/save fails closed after a
//!   bounded wait; read-only [`load_sealed`] snapshots remain
//!   possible because saves rename atomically. Vault paths
//!   whose parent chain contains a symlink, whose parent
//!   directory is other-writable, or whose vault file
//!   is group/other-accessible are refused rather than
//!   silently trusted (see the file I/O section).

use std::path::{Path, PathBuf};

use foundation::crypto::{chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, hmac_sha256};

/// File magic, also part of the AEAD additional data.
pub const VAULT_MAGIC: &[u8; 9] = b"CRABVAULT";
/// Current format version written for new (Argon2id) vaults.
/// Version 1 is the legacy PBKDF2 layout and remains readable.
pub const VAULT_FORMAT_VERSION: u8 = 2;
pub const VAULT_FORMAT_VERSION_PBKDF2: u8 = 1;
/// KDF id 1 = PBKDF2-HMAC-SHA256 (legacy, read + migrate).
pub const KDF_PBKDF2_HMAC_SHA256: u8 = 1;
/// KDF id 2 = Argon2id (RFC 9106, v0x13), current default.
pub const KDF_ARGON2ID: u8 = 2;
/// OWASP-recommended PBKDF2-HMAC-SHA256 iteration count (legacy).
pub const DEFAULT_ITERATIONS: u32 = 600_000;
/// Refuse absurd header values before doing any work (a hostile
/// file must not turn unlock into a CPU/memory denial of service).
pub const MAX_ITERATIONS: u32 = 10_000_000;
/// OWASP Argon2id defaults: 19 MiB, t=2, p=1.
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 19 * 1024;
pub const DEFAULT_ARGON2_T_COST: u32 = 2;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;
/// Header sanity caps, enforced before any derivation work.
pub const MAX_ARGON2_M_COST_KIB: u32 = 256 * 1024;
pub const MAX_ARGON2_T_COST: u32 = 10;
pub const MAX_ARGON2_P_COST: u32 = 8;
/// KDF policy floors, enforced on create, on unlock (against
/// the stored header, so a downgraded file is refused before
/// derivation) and on save. These are the OWASP Password
/// Storage Cheat Sheet minimums this vault has always used as
/// defaults; anything weaker is not a vault this build will
/// create, open, or persist.
pub const MIN_PBKDF2_ITERATIONS: u32 = DEFAULT_ITERATIONS;
pub const MIN_ARGON2_M_COST_KIB: u32 = DEFAULT_ARGON2_M_COST_KIB;
pub const MIN_ARGON2_T_COST: u32 = DEFAULT_ARGON2_T_COST;
pub const MIN_ARGON2_P_COST: u32 = DEFAULT_ARGON2_P_COST;
/// Minimum salt length for any KDF use in this crate (the
/// vault header salt is exactly this, 128-bit).
pub const MIN_SALT_LEN: usize = 16;

/// Argon2id work parameters as stored in the v2 header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}
impl Argon2Params {
    pub const DEFAULT: Self = Self {
        m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
        t_cost: DEFAULT_ARGON2_T_COST,
        p_cost: DEFAULT_ARGON2_P_COST,
    };
    fn validate(&self) -> VaultResult<()> {
        if self.m_cost_kib == 0
            || self.m_cost_kib > MAX_ARGON2_M_COST_KIB
            || self.t_cost == 0
            || self.t_cost > MAX_ARGON2_T_COST
            || self.p_cost == 0
            || self.p_cost > MAX_ARGON2_P_COST
            || self.m_cost_kib < 8 * self.p_cost
        {
            return Err(VaultError::Malformed(format!(
                "implausible Argon2id parameters m={} KiB t={} p={}",
                self.m_cost_kib, self.t_cost, self.p_cost
            )));
        }
        Ok(())
    }
    /// Policy floor check (distinct from the structural
    /// sanity caps in `validate`): below-floor parameters are
    /// refused honestly instead of derived at weak strength.
    pub fn validate_policy(&self) -> VaultResult<()> {
        // Policy is a range, not just a floor: parameters above
        // the structural caps are a hostile-header DoS, and a
        // policy check that blessed them would be false-ready.
        self.validate()?;
        if self.m_cost_kib < MIN_ARGON2_M_COST_KIB
            || self.t_cost < MIN_ARGON2_T_COST
            || self.p_cost < MIN_ARGON2_P_COST
        {
            return Err(VaultError::Malformed(format!(
                "Argon2id parameters m={} KiB t={} p={} are below the minimum KDF policy (m>={} KiB, t>={}, p>={}); refusing to derive at weakened strength",
                self.m_cost_kib,
                self.t_cost,
                self.p_cost,
                MIN_ARGON2_M_COST_KIB,
                MIN_ARGON2_T_COST,
                MIN_ARGON2_P_COST
            )));
        }
        Ok(())
    }
    fn at_least_default(&self) -> bool {
        self.m_cost_kib >= DEFAULT_ARGON2_M_COST_KIB
            && self.t_cost >= DEFAULT_ARGON2_T_COST
            && self.p_cost >= DEFAULT_ARGON2_P_COST
    }
    fn raised_to_default(&self) -> Self {
        Self {
            m_cost_kib: self.m_cost_kib.max(DEFAULT_ARGON2_M_COST_KIB),
            t_cost: self.t_cost.max(DEFAULT_ARGON2_T_COST),
            p_cost: self.p_cost.max(DEFAULT_ARGON2_P_COST),
        }
    }
}

/// Which KDF (and work factor) seals a vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfParams {
    Pbkdf2 { iterations: u32 },
    Argon2id(Argon2Params),
}
impl KdfParams {
    pub fn kdf_id(&self) -> u8 {
        match self {
            KdfParams::Pbkdf2 { .. } => KDF_PBKDF2_HMAC_SHA256,
            KdfParams::Argon2id(_) => KDF_ARGON2ID,
        }
    }
    /// KDF policy floor check for create/unlock/save. See
    /// [`MIN_PBKDF2_ITERATIONS`] / [`MIN_ARGON2_M_COST_KIB`].
    pub fn validate_policy(&self) -> VaultResult<()> {
        match self {
            KdfParams::Pbkdf2 { iterations } => {
                if *iterations > MAX_ITERATIONS {
                    return Err(VaultError::Malformed(format!(
                        "PBKDF2 iteration count {iterations} exceeds the maximum KDF policy ({MAX_ITERATIONS}); refusing unbounded derivation work"
                    )));
                }
                if *iterations < MIN_PBKDF2_ITERATIONS {
                    return Err(VaultError::Malformed(format!(
                        "PBKDF2 iteration count {iterations} is below the minimum KDF policy ({MIN_PBKDF2_ITERATIONS}); refusing to derive at weakened strength"
                    )));
                }
                Ok(())
            }
            KdfParams::Argon2id(p) => p.validate_policy(),
        }
    }
    pub fn needs_rehash(&self) -> bool {
        match self {
            // Every PBKDF2 vault should migrate to Argon2id.
            KdfParams::Pbkdf2 { .. } => true,
            KdfParams::Argon2id(p) => !p.at_least_default(),
        }
    }
    pub fn label(&self) -> String {
        match self {
            KdfParams::Pbkdf2 { iterations } => {
                format!("PBKDF2-HMAC-SHA256, {iterations} iterations (legacy, migrates to Argon2id on unlock)")
            }
            KdfParams::Argon2id(p) => format!(
                "Argon2id, {} KiB memory, t={}, p={}",
                p.m_cost_kib, p.t_cost, p.p_cost
            ),
        }
    }
}
pub const SALT_LEN: usize = MIN_SALT_LEN;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
/// Sanity caps for the decrypted payload parser.
pub const MAX_ENTRIES: usize = 100_000;
pub const MAX_FIELD_LEN: usize = 64 * 1024;
pub const MAX_VAULT_FILE_LEN: usize = 64 * 1024 * 1024;
/// Default idle auto-lock for an unlocked vault (5 minutes).
pub const DEFAULT_AUTO_LOCK_SECS: u64 = 300;

/// v1 (PBKDF2): magic, ver, kdf, iterations u32, salt-len, salt, nonce.
const HEADER_LEN_V1: usize = 9 + 1 + 1 + 4 + 1 + SALT_LEN + NONCE_LEN;
/// v2 (Argon2id): magic, ver, kdf, m/t/p u32 each, salt-len, salt, nonce.
const HEADER_LEN_V2: usize = 9 + 1 + 1 + 12 + 1 + SALT_LEN + NONCE_LEN;
/// Payload v1: TOTP secret only; parameters are the otpauth
/// defaults ([`TotpParams::DEFAULT`]) by definition.
/// Payload v2: written only when an entry carries non-default
/// TOTP parameters, so vaults that do not use them stay
/// byte-compatible with v1 readers, and a v1 reader meeting a
/// v2 payload fails closed (`Unsupported`) instead of silently
/// verifying with the wrong parameters.
const PLAINTEXT_VERSION: u8 = 1;
const PLAINTEXT_VERSION_TOTP_PARAMS: u8 = 2;
/// Version of the per-entry TOTP parameter block in payload v2.
const TOTP_PARAMS_SCHEMA_VERSION: u8 = 1;
/// schema-version + algorithm-id + digits + period-secs (u32 BE).
const TOTP_PARAMS_BLOCK_LEN: usize = 7;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// AEAD authentication failed: wrong password OR the file was
    /// corrupted/tampered with. Indistinguishable by design.
    WrongPasswordOrCorrupt,
    /// Structurally invalid file (bad magic, truncated, bad lengths).
    Malformed(String),
    /// A format/KDF version this build does not implement.
    Unsupported(String),
    /// OS randomness unavailable; refusing to proceed is the only
    /// safe answer for salt/nonce generation.
    NoRandomness,
    Io(String),
    Validation(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::WrongPasswordOrCorrupt => {
                write!(f, "wrong password, or the vault file is corrupted/tampered")
            }
            VaultError::Malformed(m) => write!(f, "malformed vault file: {m}"),
            VaultError::Unsupported(m) => write!(f, "unsupported vault: {m}"),
            VaultError::NoRandomness => write!(f, "OS randomness unavailable"),
            VaultError::Io(m) => write!(f, "vault I/O error: {m}"),
            VaultError::Validation(m) => write!(f, "invalid vault entry: {m}"),
        }
    }
}
impl std::error::Error for VaultError {}

pub type VaultResult<T> = Result<T, VaultError>;

/// Randomness source seam: production uses [`OsRandom`]; tests use a
/// deterministic source so sealed bytes are reproducible.
pub trait RandomSource {
    fn fill(&mut self, buf: &mut [u8]) -> VaultResult<()>;
}

/// OS randomness (foundation: /dev/urandom, BCryptGenRandom).
pub struct OsRandom;
impl RandomSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> VaultResult<()> {
        foundation::tls::fill_random(buf).map_err(|_| VaultError::NoRandomness)
    }
}

fn wipe(bytes: &mut [u8]) {
    // Best-effort overwrite (see module docs): volatile writes so
    // the compiler does not elide them as dead stores.
    for b in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn wipe_string(s: &mut String) {
    // SAFETY: overwriting the existing bytes in place; the string
    // is cleared immediately after and never read as UTF-8 again.
    unsafe { wipe(s.as_bytes_mut()) };
    s.clear();
    // Spare capacity holds bytes from before a shrink/edit.
    let mut v = std::mem::take(s).into_bytes();
    for slot in v.spare_capacity_mut() {
        // SAFETY: valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
}

pub const MAX_MASTER_PASSWORD_LEN: usize = 4096;
pub const MIN_MASTER_PASSWORD_LEN: usize = 8;

fn validate_master_password(password: &[u8]) -> VaultResult<()> {
    if password.len() < MIN_MASTER_PASSWORD_LEN {
        return Err(VaultError::Validation(format!(
            "master password must be at least {MIN_MASTER_PASSWORD_LEN} bytes"
        )));
    }
    if password.len() > MAX_MASTER_PASSWORD_LEN {
        return Err(VaultError::Validation(
            "master password is oversized".into(),
        ));
    }
    Ok(())
}

// ------------------------------------------------------------ PBKDF2

/// PBKDF2-HMAC-SHA256 (RFC 8018 §5.2) over the audited HMAC.
/// Verified against the published test vectors in this module's
/// tests (password/salt at 1, 2 and 4096 iterations).
///
/// This is the raw primitive (the published vectors use a
/// 4-byte salt and 1 iteration); the *vault* KDF policy floors
/// ([`KdfParams::validate_policy`], 128-bit salt) are enforced
/// by the vault create/unlock/save paths, not here. Hostile
/// parameters are refused, never silently clamped/truncated:
/// a caller asking for 0 iterations or a 10,000-byte output
/// gets an error, not a weaker/shorter key than it asked for.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> VaultResult<Vec<u8>> {
    if password.is_empty()
        || password.len() > MAX_MASTER_PASSWORD_LEN
        || salt.is_empty()
        || salt.len() > 1024
        || iterations == 0
        || iterations > MAX_ITERATIONS
        || out_len == 0
        || out_len > 1024
    {
        return Err(VaultError::Validation(
            "PBKDF2 password/salt/iterations/output length out of range".into(),
        ));
    }
    let mut out = Vec::with_capacity(out_len);
    let mut block_index: u32 = 1;
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha256(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        let take = (out_len - out.len()).min(32);
        out.extend_from_slice(&t[..take]);
        wipe(&mut u);
        wipe(&mut t);
        block_index = block_index.saturating_add(1);
    }
    Ok(out)
}

/// Constant-time equality for secret comparisons (migration
/// password check, reuse detection). Length difference is folded
/// into the accumulator; the loop always runs to the longer
/// length, so only the lengths themselves leak through timing —
/// acceptable here (lengths are not the secret), unlike an
/// early-exit `==` which leaks the matching prefix.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: usize = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

/// Argon2id (RFC 9106, version 0x13) key derivation via the
/// RustCrypto `argon2` crate. No secret key / associated data.
/// Verified in tests against vectors cross-checked with the
/// reference implementation.
pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
    out: &mut [u8],
) -> VaultResult<()> {
    params.validate()?;
    if password.is_empty()
        || password.len() > MAX_MASTER_PASSWORD_LEN
        || !(MIN_SALT_LEN..=64).contains(&salt.len())
        || out.is_empty()
        || out.len() > 1024
    {
        return Err(VaultError::Validation(
            "Argon2id password/salt/output length out of range".into(),
        ));
    }
    let argon_params = argon2::Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(out.len()),
    )
    .map_err(|e| VaultError::Malformed(format!("Argon2id parameters rejected: {e}")))?;
    argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon_params,
    )
    .hash_password_into(password, salt, out)
    .map_err(|e| VaultError::Malformed(format!("Argon2id derivation failed: {e}")))
}

/// Fill from the RNG, refusing an all-zero result (a broken or
/// stubbed random source must not silently produce a predictable
/// salt/nonce).
fn fill_nonzero(rng: &mut dyn RandomSource, buf: &mut [u8]) -> VaultResult<()> {
    for _ in 0..4 {
        rng.fill(buf)?;
        if buf.iter().any(|b| *b != 0) {
            return Ok(());
        }
    }
    Err(VaultError::NoRandomness)
}

fn derive_key(password: &[u8], salt: &[u8], kdf: KdfParams) -> VaultResult<[u8; KEY_LEN]> {
    // Vault derivation always uses the exact 128-bit header
    // salt; anything else is a programming/tampering error,
    // not a weaker derivation to proceed with. (KDF *strength*
    // floors are enforced by the create/unlock/save callers;
    // this helper is also used for the constant-time password
    // check during migration of an already-unlocked vault.)
    if salt.len() != SALT_LEN {
        return Err(VaultError::Validation(
            "vault salt must be exactly 128 bits".into(),
        ));
    }
    let mut key = [0u8; KEY_LEN];
    match kdf {
        KdfParams::Pbkdf2 { iterations } => {
            let mut derived = pbkdf2_hmac_sha256(password, salt, iterations, KEY_LEN)?;
            key.copy_from_slice(&derived);
            wipe(&mut derived);
        }
        KdfParams::Argon2id(params) => argon2id_derive(password, salt, params, &mut key)?,
    }
    Ok(key)
}

// ------------------------------------------------------------ entries

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Login,
    SecureNote,
    /// Reference to a passkey credential (see crabby-auth
    /// `passkey`): the private key never leaves the authenticator,
    /// so only the relying-party id + credential id are stored.
    PasskeyReference,
}

impl EntryKind {
    pub fn label(self) -> &'static str {
        match self {
            EntryKind::Login => "Login",
            EntryKind::SecureNote => "Secure note",
            EntryKind::PasskeyReference => "Passkey",
        }
    }
    fn to_byte(self) -> u8 {
        match self {
            EntryKind::Login => 0,
            EntryKind::SecureNote => 1,
            EntryKind::PasskeyReference => 2,
        }
    }
    fn from_byte(b: u8) -> VaultResult<Self> {
        match b {
            0 => Ok(EntryKind::Login),
            1 => Ok(EntryKind::SecureNote),
            2 => Ok(EntryKind::PasskeyReference),
            other => Err(VaultError::Malformed(format!("unknown entry kind {other}"))),
        }
    }
}

/// Explicit TOTP parameters for a vault entry (RFC 6238):
/// HMAC algorithm, code digits and period. Stored in payload
/// v2 as a versioned, fixed-size block (schema version,
/// algorithm id, digits, period as u32 BE) parsed strictly:
/// unknown schema versions, algorithm ids or out-of-range
/// digits/periods fail closed at unlock, never defaulted.
/// Payload v1 entries (secret only, the format the headless
/// `--totp-enroll`/`--totp-verify` path was landed over) mean
/// [`TotpParams::DEFAULT`] — the otpauth defaults that path
/// has always verified with — so existing vaults and their
/// MAC-bound replay/throttle state keep working unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotpParams {
    pub algorithm: crate::totp::TotpAlgorithm,
    pub digits: u32,
    pub period_secs: u64,
}

impl TotpParams {
    /// otpauth defaults: SHA-1, 6 digits, 30s period.
    pub const DEFAULT: Self = Self {
        algorithm: crate::totp::TotpAlgorithm::Sha1,
        digits: 6,
        period_secs: 30,
    };

    /// Same ranges `crate::totp::TotpAccount::new` enforces, so
    /// a stored parameter set can never be one the verifier
    /// would reject (or silently clamp) at verify time.
    pub fn validate(&self) -> VaultResult<()> {
        if !(6..=8).contains(&self.digits) {
            return Err(VaultError::Validation(format!(
                "TOTP digits must be 6..=8, got {}",
                self.digits
            )));
        }
        if self.period_secs == 0 || self.period_secs > 3600 {
            return Err(VaultError::Validation(format!(
                "TOTP period must be 1..=3600 seconds, got {}",
                self.period_secs
            )));
        }
        Ok(())
    }

    fn algorithm_id(self) -> u8 {
        match self.algorithm {
            crate::totp::TotpAlgorithm::Sha1 => 1,
            crate::totp::TotpAlgorithm::Sha256 => 2,
            crate::totp::TotpAlgorithm::Sha512 => 3,
        }
    }
}

impl Default for TotpParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// One vault entry. `secret` is the password for logins, the note
/// body for secure notes, and empty for passkey references.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultEntry {
    pub id: u64,
    pub kind: EntryKind,
    pub title: String,
    pub username: String,
    pub secret: String,
    pub url: String,
    pub notes: String,
    /// Base32 TOTP secret (see [`crate::totp`]), if enrolled.
    pub totp_secret_base32: Option<String>,
    /// TOTP parameters for `totp_secret_base32`. `None` with a
    /// secret present means the legacy/otpauth defaults
    /// ([`TotpParams::DEFAULT`]); payload parsing normalizes
    /// that to `Some(DEFAULT)`. Parameters without a secret are
    /// rejected by validation — they would be dead state a
    /// future secret could silently inherit.
    pub totp_params: Option<TotpParams>,
    pub favorite: bool,
    pub created_unix: u64,
    pub modified_unix: u64,
}

impl VaultEntry {
    pub fn new_login(title: &str, username: &str, secret: &str, now_unix: u64) -> Self {
        Self {
            id: 0,
            kind: EntryKind::Login,
            title: title.to_string(),
            username: username.to_string(),
            secret: secret.to_string(),
            url: String::new(),
            notes: String::new(),
            totp_secret_base32: None,
            totp_params: None,
            favorite: false,
            created_unix: now_unix,
            modified_unix: now_unix,
        }
    }
    /// Parameters verification must use for this entry: the
    /// stored set, or the otpauth defaults for a legacy
    /// secret-only entry. `None` when no TOTP secret is stored.
    pub fn effective_totp_params(&self) -> Option<TotpParams> {
        self.totp_secret_base32
            .as_ref()
            .map(|_| self.totp_params.unwrap_or(TotpParams::DEFAULT))
    }
    fn validate(&self) -> VaultResult<()> {
        if self.title.trim().is_empty() {
            return Err(VaultError::Validation("title must not be empty".into()));
        }
        // Title/username are display + TOTP binding identity.
        // Padding mints a look-alike twin ("Bank " vs "Bank")
        // and an entry TOTP enrollment then refuses; refuse
        // the padding at validation instead.
        if self.title.trim() != self.title || self.username.trim() != self.username {
            return Err(VaultError::Validation(
                "title/username must not have leading or trailing whitespace".into(),
            ));
        }
        for (name, value) in [
            ("title", &self.title),
            ("username", &self.username),
            ("secret", &self.secret),
            ("url", &self.url),
            ("notes", &self.notes),
        ] {
            if value.len() > MAX_FIELD_LEN {
                return Err(VaultError::Validation(format!(
                    "{name} exceeds {MAX_FIELD_LEN} bytes"
                )));
            }
            if value.contains('\0') {
                return Err(VaultError::Validation(format!(
                    "{name} must not contain NUL"
                )));
            }
        }
        for (name, value) in [
            ("title", &self.title),
            ("username", &self.username),
            ("url", &self.url),
        ] {
            if value
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format_char(c))
            {
                return Err(VaultError::Validation(format!(
                    "{name} contains control/format characters"
                )));
            }
        }
        // Only web URLs belong on a login entry: javascript:/data:/
        // file: URLs are an autofill/phishing primitive when a
        // future UI makes them clickable.
        if !self.url.is_empty() {
            let lower = self.url.to_ascii_lowercase();
            if !(lower.starts_with("https://") || lower.starts_with("http://")) {
                return Err(VaultError::Validation(
                    "url must start with https:// or http://".into(),
                ));
            }
            if self.url.contains(char::is_whitespace) {
                return Err(VaultError::Validation(
                    "url must not contain whitespace".into(),
                ));
            }
            // Authority must be a real host[:port]: an empty
            // host, userinfo (https://bank@evil — the displayed
            // name is not the host), a backslash (browsers treat
            // it as '/' for special schemes, shifting the host),
            // or a bogus port are phishing shapes, not logins.
            let scheme_len = if lower.starts_with("https://") { 8 } else { 7 };
            let rest = &self.url[scheme_len..];
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let bad_authority =
                |why: &str| VaultError::Validation(format!("url authority is invalid: {why}"));
            if self.url.contains('\\') {
                return Err(bad_authority("backslash in url"));
            }
            if authority.is_empty() || authority.contains('@') {
                return Err(bad_authority("empty host or userinfo present"));
            }
            let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
                match v6.split_once(']') {
                    Some((host, "")) => (host, None),
                    Some((host, rest)) => match rest.strip_prefix(':') {
                        Some(port) => (host, Some(port)),
                        None => return Err(bad_authority("trailing data after IPv6 host")),
                    },
                    None => return Err(bad_authority("unterminated IPv6 host")),
                }
            } else {
                match authority.rsplit_once(':') {
                    Some((host, port)) if !host.contains(':') => (host, Some(port)),
                    Some(_) => return Err(bad_authority("multiple colons outside IPv6 host")),
                    None => (authority, None),
                }
            };
            if authority.starts_with('[') && host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(bad_authority("bracketed host is not an IPv6 literal"));
            }
            // Canonical host only: ASCII labels (no underscore or
            // unicode homoglyphs a browser would resolve
            // differently from the displayed name), each label
            // hyphen-clean, and numeric hosts must be canonical
            // dotted-quad IPv4 — "127.1", "0177.0.0.1", "0x7f.1"
            // and "2130706433" are loopback spellings browsers
            // accept while the entry reads as a public site.
            let labels: Vec<&str> = host.split('.').collect();
            let numeric_host = host.chars().all(|c| c.is_ascii_digit() || c == '.');
            let canonical_ipv4 = labels.len() == 4
                && labels.iter().all(|label| {
                    !label.is_empty()
                        && label.bytes().all(|b| b.is_ascii_digit())
                        && (label.len() == 1 || !label.starts_with('0'))
                        && label.parse::<u32>().is_ok_and(|v| v <= 255)
                });
            if host.is_empty()
                || (numeric_host && !canonical_ipv4)
                || labels.iter().any(|label| {
                    label.is_empty()
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || (label.len() > 2
                            && label.as_bytes()[..2].eq_ignore_ascii_case(b"0x")
                            && label.as_bytes()[2..].iter().all(|b| b.is_ascii_hexdigit()))
                        || !label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b':')
                })
            {
                return Err(bad_authority("host is empty or malformed"));
            }
            if let Some(port) = port {
                match port.parse::<u32>() {
                    Ok(p)
                        if (1..=65_535).contains(&p)
                            && !port.starts_with('0')
                            && port.bytes().all(|b| b.is_ascii_digit()) => {}
                    _ => return Err(bad_authority("port is not 1..=65535")),
                }
            }
        }
        if let Some(totp) = &self.totp_secret_base32 {
            if totp.len() > 512
                || crate::totp::base32_decode(totp)
                    .map(|s| !(10..=crate::totp::MAX_SECRET_LEN).contains(&s.len()))
                    .unwrap_or(true)
            {
                return Err(VaultError::Validation(
                    "TOTP secret is not valid base32 of at least 80 bits".into(),
                ));
            }
        }
        match (&self.totp_secret_base32, &self.totp_params) {
            (None, Some(_)) => {
                return Err(VaultError::Validation(
                    "TOTP parameters stored without a TOTP secret".into(),
                ));
            }
            (_, Some(params)) => params.validate()?,
            _ => {}
        }
        if self.modified_unix != 0
            && self.created_unix != 0
            && self.modified_unix < self.created_unix
        {
            return Err(VaultError::Validation(
                "modified time precedes created time".into(),
            ));
        }
        if self.kind == EntryKind::PasskeyReference && !self.secret.is_empty() {
            return Err(VaultError::Validation(
                "passkey references must not carry a secret; the private key stays on the authenticator".into(),
            ));
        }
        // Kind coherence: a TOTP secret on a passkey reference or
        // secure note is dead state the verifier would treat as
        // an enrolled second factor for a non-login entry.
        if self.kind != EntryKind::Login && self.totp_secret_base32.is_some() {
            return Err(VaultError::Validation(
                "only login entries may carry a TOTP secret".into(),
            ));
        }
        Ok(())
    }
    fn wipe_secrets(&mut self) {
        wipe_string(&mut self.secret);
        // Notes routinely hold recovery codes / answers.
        wipe_string(&mut self.notes);
        if let Some(totp) = &mut self.totp_secret_base32 {
            wipe_string(totp);
        }
    }
}

// Never print secrets in debug output.
impl std::fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultEntry")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .field("url", &self.url)
            .field(
                "totp_secret_base32",
                &self.totp_secret_base32.as_ref().map(|_| "<redacted>"),
            )
            .field("totp_params", &self.totp_params)
            .field("favorite", &self.favorite)
            .finish()
    }
}

// ------------------------------------------------------------ header

/// Parsed vault file header. Safe to read without the password
/// (that is how the UI shows KDF parameters for a locked vault);
/// it reveals only the format, work factor and salt/nonce lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultHeader {
    pub format_version: u8,
    pub kdf_id: u8,
    /// PBKDF2 iterations, or Argon2id t_cost when `kdf_id` is 2.
    pub iterations: u32,
    /// Argon2id memory cost in KiB (0 for PBKDF2 vaults).
    pub m_cost_kib: u32,
    /// Argon2id parallelism (0 for PBKDF2 vaults).
    pub p_cost: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    /// Header length in bytes; the header is the AEAD additional
    /// data, so this also locates the ciphertext.
    pub header_len: usize,
    /// Total sealed file size the header came from.
    pub file_len: usize,
}

impl VaultHeader {
    pub fn kdf_params(&self) -> KdfParams {
        match self.kdf_id {
            KDF_ARGON2ID => KdfParams::Argon2id(Argon2Params {
                m_cost_kib: self.m_cost_kib,
                t_cost: self.iterations,
                p_cost: self.p_cost,
            }),
            _ => KdfParams::Pbkdf2 {
                iterations: self.iterations,
            },
        }
    }
    pub fn kdf_label(&self) -> String {
        self.kdf_params().label()
    }
    /// True when the vault should be re-sealed after unlock:
    /// any legacy PBKDF2 vault, or Argon2id below today's defaults.
    pub fn needs_rehash(&self) -> bool {
        self.kdf_params().needs_rehash()
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_len);
        out.extend_from_slice(VAULT_MAGIC);
        out.push(self.format_version);
        out.push(self.kdf_id);
        if self.kdf_id == KDF_ARGON2ID {
            out.extend_from_slice(&self.m_cost_kib.to_be_bytes());
            out.extend_from_slice(&self.iterations.to_be_bytes());
            out.extend_from_slice(&self.p_cost.to_be_bytes());
        } else {
            out.extend_from_slice(&self.iterations.to_be_bytes());
        }
        out.push(SALT_LEN as u8);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        debug_assert_eq!(out.len(), self.header_len);
        out
    }
}

/// Parse (but do not decrypt) a sealed vault's header. All KDF
/// parameters are range-checked here, before any derivation, so a
/// hostile file cannot force unbounded CPU/memory work; the
/// header bytes are also the AEAD additional data, so in-range
/// tampering still fails authentication at unlock.
pub fn parse_header(bytes: &[u8]) -> VaultResult<VaultHeader> {
    if bytes.len() > MAX_VAULT_FILE_LEN {
        return Err(VaultError::Malformed(format!(
            "file exceeds {MAX_VAULT_FILE_LEN} bytes"
        )));
    }
    if bytes.len() < HEADER_LEN_V1 + 16 {
        return Err(VaultError::Malformed(
            "file too short for header + AEAD tag".into(),
        ));
    }
    if &bytes[..9] != VAULT_MAGIC {
        return Err(VaultError::Malformed(
            "bad magic (not a Crabby vault)".into(),
        ));
    }
    let format_version = bytes[9];
    let kdf_id = bytes[10];
    let (iterations, m_cost_kib, p_cost, header_len) = match (format_version, kdf_id) {
        (VAULT_FORMAT_VERSION_PBKDF2, KDF_PBKDF2_HMAC_SHA256) => {
            let iterations = u32::from_be_bytes(bytes[11..15].try_into().unwrap());
            if iterations == 0 || iterations > MAX_ITERATIONS {
                return Err(VaultError::Malformed(format!(
                    "implausible PBKDF2 iteration count {iterations}"
                )));
            }
            (iterations, 0, 0, HEADER_LEN_V1)
        }
        (VAULT_FORMAT_VERSION, KDF_ARGON2ID) => {
            if bytes.len() < HEADER_LEN_V2 + 16 {
                return Err(VaultError::Malformed(
                    "file too short for v2 header + AEAD tag".into(),
                ));
            }
            let m_cost_kib = u32::from_be_bytes(bytes[11..15].try_into().unwrap());
            let t_cost = u32::from_be_bytes(bytes[15..19].try_into().unwrap());
            let p_cost = u32::from_be_bytes(bytes[19..23].try_into().unwrap());
            Argon2Params {
                m_cost_kib,
                t_cost,
                p_cost,
            }
            .validate()?;
            (t_cost, m_cost_kib, p_cost, HEADER_LEN_V2)
        }
        _ => {
            return Err(VaultError::Unsupported(format!(
                "vault format version {format_version} / KDF id {kdf_id} \
                 (this build reads v1 PBKDF2 and v2 Argon2id)"
            )))
        }
    };
    let salt_len_at = header_len - SALT_LEN - NONCE_LEN - 1;
    if bytes[salt_len_at] as usize != SALT_LEN {
        return Err(VaultError::Malformed(format!(
            "unexpected salt length {}",
            bytes[salt_len_at]
        )));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[salt_len_at + 1..salt_len_at + 1 + SALT_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[header_len - NONCE_LEN..header_len]);
    // fill_nonzero guarantees sealed vaults never carry an
    // all-zero salt or nonce; either one marks a forged or
    // broken-RNG header, not a vault ready to unlock.
    if salt.iter().all(|b| *b == 0) || nonce.iter().all(|b| *b == 0) {
        return Err(VaultError::Malformed(
            "vault header salt/nonce is all zero".into(),
        ));
    }
    Ok(VaultHeader {
        format_version,
        kdf_id,
        iterations,
        m_cost_kib,
        p_cost,
        salt,
        nonce,
        header_len,
        file_len: bytes.len(),
    })
}

// ------------------------------------------------------------ payload codec

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn serialize_entries(entries: &[VaultEntry], next_id: u64) -> Vec<u8> {
    // Payload v2 only when a non-default parameter set must be
    // represented; otherwise the exact v1 layout, so existing
    // readers (and vaults) are unaffected. Callers validate
    // entries before sealing, so params here are in range.
    let version = if entries
        .iter()
        .any(|e| matches!(e.effective_totp_params(), Some(p) if p != TotpParams::DEFAULT))
    {
        PLAINTEXT_VERSION_TOTP_PARAMS
    } else {
        PLAINTEXT_VERSION
    };
    let mut out = Vec::new();
    out.push(version);
    out.extend_from_slice(&next_id.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for e in entries {
        out.extend_from_slice(&e.id.to_be_bytes());
        out.push(e.kind.to_byte());
        out.push(u8::from(e.favorite));
        out.extend_from_slice(&e.created_unix.to_be_bytes());
        out.extend_from_slice(&e.modified_unix.to_be_bytes());
        put_str(&mut out, &e.title);
        put_str(&mut out, &e.username);
        put_str(&mut out, &e.secret);
        put_str(&mut out, &e.url);
        put_str(&mut out, &e.notes);
        match &e.totp_secret_base32 {
            Some(secret) => {
                out.push(1);
                put_str(&mut out, secret);
                if version == PLAINTEXT_VERSION_TOTP_PARAMS {
                    // Every TOTP entry in a v2 payload carries the
                    // full parameter block (defaults included):
                    // a missing block is corruption, not a default.
                    let params = e.effective_totp_params().unwrap_or(TotpParams::DEFAULT);
                    out.push(TOTP_PARAMS_SCHEMA_VERSION);
                    out.push(params.algorithm_id());
                    out.push(params.digits as u8);
                    out.extend_from_slice(&(params.period_secs as u32).to_be_bytes());
                }
            }
            None => out.push(0),
        }
    }
    out
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> VaultResult<&'a [u8]> {
        if self
            .pos
            .checked_add(n)
            .map_or(true, |end| end > self.bytes.len())
        {
            return Err(VaultError::Malformed("truncated vault payload".into()));
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }
    fn u8(&mut self) -> VaultResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> VaultResult<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> VaultResult<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn string(&mut self) -> VaultResult<String> {
        let len = self.u32()? as usize;
        if len > MAX_FIELD_LEN {
            return Err(VaultError::Malformed(format!(
                "field length {len} exceeds cap"
            )));
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| VaultError::Malformed("field is not valid UTF-8".into()))
    }
}

fn deserialize_entries(bytes: &[u8]) -> VaultResult<(Vec<VaultEntry>, u64)> {
    let mut r = Reader { bytes, pos: 0 };
    let version = r.u8()?;
    if version != PLAINTEXT_VERSION && version != PLAINTEXT_VERSION_TOTP_PARAMS {
        return Err(VaultError::Unsupported(format!(
            "vault payload version {version}"
        )));
    }
    let next_id = r.u64()?;
    let count = r.u32()? as usize;
    if count > MAX_ENTRIES {
        return Err(VaultError::Malformed(format!(
            "entry count {count} exceeds cap"
        )));
    }
    let mut entries = Vec::with_capacity(count.min(1024));
    let mut seen_ids = std::collections::HashSet::new();
    for _ in 0..count {
        let id = r.u64()?;
        if id == 0 || id == u64::MAX || !seen_ids.insert(id) {
            return Err(VaultError::Malformed(
                "vault payload has a zero/duplicate entry id".into(),
            ));
        }
        let kind = EntryKind::from_byte(r.u8()?)?;
        let favorite = match r.u8()? {
            0 => false,
            1 => true,
            _ => {
                return Err(VaultError::Malformed(
                    "vault payload favorite flag is not 0/1".into(),
                ))
            }
        };
        let created_unix = r.u64()?;
        let modified_unix = r.u64()?;
        let title = r.string()?;
        let username = r.string()?;
        let secret = r.string()?;
        let url = r.string()?;
        let notes = r.string()?;
        let (totp_secret_base32, totp_params) = match r.u8()? {
            0 => (None, None),
            1 => {
                let secret = r.string()?;
                let params = if version == PLAINTEXT_VERSION_TOTP_PARAMS {
                    // Strict v2 block: every field required, no
                    // unknown versions/ids, no out-of-range
                    // values, and no defaulting on any of it.
                    let schema = r.u8()?;
                    if schema != TOTP_PARAMS_SCHEMA_VERSION {
                        return Err(VaultError::Malformed(format!(
                            "unknown TOTP params schema version {schema}"
                        )));
                    }
                    let algorithm = match r.u8()? {
                        1 => crate::totp::TotpAlgorithm::Sha1,
                        2 => crate::totp::TotpAlgorithm::Sha256,
                        3 => crate::totp::TotpAlgorithm::Sha512,
                        other => {
                            return Err(VaultError::Malformed(format!(
                                "unknown TOTP algorithm id {other}"
                            )))
                        }
                    };
                    let digits = r.u8()? as u32;
                    let period_secs = r.u32()? as u64;
                    let params = TotpParams {
                        algorithm,
                        digits,
                        period_secs,
                    };
                    params.validate().map_err(|e| match e {
                        VaultError::Validation(m) => VaultError::Malformed(m),
                        other => other,
                    })?;
                    params
                } else {
                    // v1 secret-only entry: the otpauth defaults
                    // the landed headless verifier always used.
                    TotpParams::DEFAULT
                };
                (Some(secret), Some(params))
            }
            other => {
                return Err(VaultError::Malformed(format!(
                    "bad TOTP presence flag {other}"
                )))
            }
        };
        let entry = VaultEntry {
            id,
            kind,
            title,
            username,
            secret,
            url,
            notes,
            totp_secret_base32,
            totp_params,
            favorite,
            created_unix,
            modified_unix,
        };
        entry.validate().map_err(|e| match e {
            VaultError::Validation(m) => VaultError::Malformed(m),
            other => other,
        })?;
        entries.push(entry);
    }
    if r.pos != bytes.len() {
        return Err(VaultError::Malformed(
            "trailing bytes in vault payload".into(),
        ));
    }
    // next_id must stay ahead of every live id, or the next add()
    // would mint a duplicate and update/remove would hit the
    // wrong entry.
    if entries.iter().any(|e| e.id >= next_id) || next_id == u64::MAX {
        return Err(VaultError::Malformed(
            "vault payload next_id does not exceed entry ids".into(),
        ));
    }
    Ok((entries, next_id))
}

// ------------------------------------------------------------ unlocked vault

/// An unlocked vault: entries plus the derived key in memory.
/// Lock it (or drop it) to wipe both. There is no "locked vault"
/// object holding secrets — locked means sealed bytes only.
pub struct UnlockedVault {
    entries: Vec<VaultEntry>,
    next_id: u64,
    key: [u8; KEY_LEN],
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
    last_activity_unix: u64,
    pub auto_lock_secs: u64,
    used_nonces: Vec<[u8; NONCE_LEN]>,
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("entries", &self.entries.len())
            .field("kdf", &self.kdf)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Drop for UnlockedVault {
    fn drop(&mut self) {
        wipe(&mut self.key);
        for entry in &mut self.entries {
            entry.wipe_secrets();
        }
    }
}

impl UnlockedVault {
    /// Create a fresh empty vault: Argon2id at the OWASP defaults.
    pub fn create(password: &[u8], rng: &mut dyn RandomSource, now_unix: u64) -> VaultResult<Self> {
        Self::create_with_kdf(
            password,
            KdfParams::Argon2id(Argon2Params::DEFAULT),
            rng,
            now_unix,
        )
    }

    /// Create a legacy PBKDF2 vault at or above the KDF policy
    /// floor. Exists for migration fixtures; production callers
    /// should use [`UnlockedVault::create`] (Argon2id).
    /// Below-floor iteration counts are refused, not clamped.
    pub fn create_with_iterations(
        password: &[u8],
        iterations: u32,
        rng: &mut dyn RandomSource,
        now_unix: u64,
    ) -> VaultResult<Self> {
        if !(MIN_PBKDF2_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
            return Err(VaultError::Validation(format!(
                "iterations must be {MIN_PBKDF2_ITERATIONS}..={MAX_ITERATIONS}                  (KDF policy floor)"
            )));
        }
        Self::create_with_kdf(password, KdfParams::Pbkdf2 { iterations }, rng, now_unix)
    }

    /// Create with explicit Argon2id parameters, at or above
    /// the KDF policy floor (production callers should use
    /// [`UnlockedVault::create`]). Below-floor or implausible
    /// parameters are refused, not raised silently.
    pub fn create_with_argon2_params(
        password: &[u8],
        params: Argon2Params,
        rng: &mut dyn RandomSource,
        now_unix: u64,
    ) -> VaultResult<Self> {
        params
            .validate()
            .and_then(|()| params.validate_policy())
            .map_err(|e| match e {
                VaultError::Malformed(m) => VaultError::Validation(m),
                other => other,
            })?;
        Self::create_with_kdf(password, KdfParams::Argon2id(params), rng, now_unix)
    }

    /// Private constructor. Public create paths enforce the
    /// KDF policy floors before calling this; only this
    /// module's tests use it directly, for fast below-floor
    /// fixtures that the public paths must refuse.
    fn create_with_kdf(
        password: &[u8],
        kdf: KdfParams,
        rng: &mut dyn RandomSource,
        now_unix: u64,
    ) -> VaultResult<Self> {
        validate_master_password(password)?;
        let mut salt = [0u8; SALT_LEN];
        fill_nonzero(rng, &mut salt)?;
        Ok(Self {
            entries: Vec::new(),
            next_id: 1,
            key: derive_key(password, &salt, kdf)?,
            salt,
            kdf,
            last_activity_unix: now_unix,
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
            used_nonces: Vec::new(),
        })
    }

    /// Decrypt sealed bytes with the master password. AEAD failure
    /// is reported as [`VaultError::WrongPasswordOrCorrupt`] —
    /// never as a definite "wrong password".
    pub fn unlock(bytes: &[u8], password: &[u8], now_unix: u64) -> VaultResult<Self> {
        Self::unlock_inner(bytes, password, now_unix, true)
    }

    /// `enforce_kdf_policy` is true for every production
    /// unlock; only this module's tests pass false, to exercise
    /// decryption of fast below-floor fixtures. Stored
    /// parameters below the floor are refused before any
    /// derivation work, so a downgraded/tampered header cannot
    /// make unlock derive a weak key (and a genuinely weak
    /// legacy file fails honestly instead of opening).
    fn unlock_inner(
        bytes: &[u8],
        password: &[u8],
        now_unix: u64,
        enforce_kdf_policy: bool,
    ) -> VaultResult<Self> {
        if password.is_empty() || password.len() > MAX_MASTER_PASSWORD_LEN {
            return Err(VaultError::WrongPasswordOrCorrupt);
        }
        let header = parse_header(bytes)?;
        if enforce_kdf_policy {
            header.kdf_params().validate_policy()?;
        }
        let mut key = derive_key(password, &header.salt, header.kdf_params())?;
        let aad = &bytes[..header.header_len];
        let plaintext =
            chacha20_poly1305_decrypt(&key, &header.nonce, &bytes[header.header_len..], aad);
        let Some(mut plaintext) = plaintext else {
            wipe(&mut key);
            return Err(VaultError::WrongPasswordOrCorrupt);
        };
        let parsed = deserialize_entries(&plaintext);
        wipe(&mut plaintext);
        let (entries, next_id) = match parsed {
            Ok(v) => v,
            Err(e) => {
                wipe(&mut key);
                return Err(e);
            }
        };
        Ok(Self {
            entries,
            next_id: next_id.max(1),
            key,
            salt: header.salt,
            kdf: header.kdf_params(),
            last_activity_unix: now_unix,
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
            // The unlocked file's nonce was used under this key;
            // re-sealing with it would reuse the AEAD nonce.
            used_nonces: vec![header.nonce],
        })
    }

    /// Seal to bytes with a fresh nonce. The header (including KDF
    /// parameters) is authenticated as AEAD additional data.
    pub fn seal(&mut self, rng: &mut dyn RandomSource) -> VaultResult<Vec<u8>> {
        // Never seal a payload our own unlock parser would reject
        // (public entry fields can be mutated between add/update
        // and seal through a cloned entry reinserted by update,
        // and timestamps can move backwards).
        if self.entries.len() > MAX_ENTRIES
            || self.next_id == 0
            || self.next_id == u64::MAX
            || self
                .entries
                .iter()
                .any(|e| e.id == 0 || e.id >= self.next_id)
        {
            return Err(VaultError::Validation(
                "vault entry ids are inconsistent; refusing to seal".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !seen.insert(entry.id) {
                return Err(VaultError::Validation(
                    "duplicate vault entry id; refusing to seal".into(),
                ));
            }
        }
        let mut nonce = [0u8; NONCE_LEN];
        // AEAD nonce reuse under one key is catastrophic: refuse
        // a repeated nonce from a broken RNG instead of sealing.
        if self.used_nonces.len() >= 4096 {
            return Err(VaultError::Validation(
                "nonce history bound reached; change the master password to rekey".into(),
            ));
        }
        let mut attempts = 0;
        loop {
            fill_nonzero(rng, &mut nonce)?;
            if !self.used_nonces.contains(&nonce) {
                break;
            }
            attempts += 1;
            if attempts >= 4 {
                return Err(VaultError::NoRandomness);
            }
        }
        self.used_nonces.push(nonce);
        let (format_version, iterations, m_cost_kib, p_cost, header_len) = match self.kdf {
            KdfParams::Pbkdf2 { iterations } => {
                (VAULT_FORMAT_VERSION_PBKDF2, iterations, 0, 0, HEADER_LEN_V1)
            }
            KdfParams::Argon2id(p) => (
                VAULT_FORMAT_VERSION,
                p.t_cost,
                p.m_cost_kib,
                p.p_cost,
                HEADER_LEN_V2,
            ),
        };
        let header = VaultHeader {
            format_version,
            kdf_id: self.kdf.kdf_id(),
            iterations,
            m_cost_kib,
            p_cost,
            salt: self.salt,
            nonce,
            header_len,
            file_len: 0,
        };
        let header_bytes = header.to_bytes();
        // Precompute serialized size with checked arithmetic so
        // an oversized vault errors before allocating plaintext.
        let mut plain_len: usize = 1 + 8 + 4;
        for e in &self.entries {
            plain_len = plain_len
                .checked_add(8 + 1 + 1 + 8 + 8 + 1)
                .and_then(|n| {
                    [&e.title, &e.username, &e.secret, &e.url, &e.notes]
                        .iter()
                        .try_fold(n, |acc, f| acc.checked_add(4 + f.len()))
                })
                .and_then(|n| match &e.totp_secret_base32 {
                    // + parameter block when any entry forces a
                    // v2 payload (see serialize_entries); the
                    // precompute only bounds allocation, so
                    // counting it for every TOTP entry is safe.
                    Some(t) => n.checked_add(4 + t.len() + TOTP_PARAMS_BLOCK_LEN),
                    None => Some(n),
                })
                .ok_or_else(|| {
                    VaultError::Validation(
                        "vault contents exceed the maximum sealed file size".into(),
                    )
                })?;
        }
        if plain_len + header_bytes.len() + 16 > MAX_VAULT_FILE_LEN {
            return Err(VaultError::Validation(
                "vault contents exceed the maximum sealed file size".into(),
            ));
        }
        let mut plaintext = serialize_entries(&self.entries, self.next_id);
        if plaintext.len() + header_bytes.len() + 16 > MAX_VAULT_FILE_LEN {
            wipe(&mut plaintext);
            return Err(VaultError::Validation(
                "vault contents exceed the maximum sealed file size".into(),
            ));
        }
        let ciphertext = chacha20_poly1305_encrypt(&self.key, &nonce, &plaintext, &header_bytes);
        wipe(&mut plaintext);
        let mut out = header_bytes;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Change the master password: new salt, re-derived key, and
    /// the KDF becomes Argon2id at (at least) today's defaults —
    /// a legacy PBKDF2 vault migrates here too. Entries are
    /// untouched; the caller must re-seal and persist.
    pub fn change_password(
        &mut self,
        new_password: &[u8],
        rng: &mut dyn RandomSource,
        now_unix: u64,
    ) -> VaultResult<()> {
        validate_master_password(new_password)?;
        let params = match self.kdf {
            KdfParams::Argon2id(p) => p.raised_to_default(),
            KdfParams::Pbkdf2 { .. } => Argon2Params::DEFAULT,
        };
        self.rekey(new_password, KdfParams::Argon2id(params), rng, now_unix)
    }

    /// Migrate a legacy PBKDF2 vault (or below-default Argon2id)
    /// to Argon2id at today's defaults, keeping the same master
    /// password. The supplied password is verified against the
    /// current key in constant time first, so a wrong password
    /// changes nothing instead of re-sealing entries under a key
    /// nobody knows. Returns `true` if migration happened,
    /// `false` if the vault was already at/above defaults.
    /// Caller must re-seal and persist after `true`.
    pub fn migrate_to_argon2id(
        &mut self,
        password: &[u8],
        rng: &mut dyn RandomSource,
        now_unix: u64,
    ) -> VaultResult<bool> {
        // Verify first, even when already current: returning
        // Ok(false) for a wrong password would let a caller
        // believe the password was checked when it was not.
        if password.is_empty() || password.len() > MAX_MASTER_PASSWORD_LEN {
            return Err(VaultError::WrongPasswordOrCorrupt);
        }
        let mut candidate = derive_key(password, &self.salt, self.kdf)?;
        let matches = ct_eq(&candidate, &self.key);
        wipe(&mut candidate);
        if !matches {
            return Err(VaultError::WrongPasswordOrCorrupt);
        }
        if !self.needs_rehash() {
            return Ok(false);
        }
        let params = match self.kdf {
            KdfParams::Argon2id(p) => p.raised_to_default(),
            KdfParams::Pbkdf2 { .. } => Argon2Params::DEFAULT,
        };
        self.rekey(password, KdfParams::Argon2id(params), rng, now_unix)?;
        Ok(true)
    }

    fn rekey(
        &mut self,
        password: &[u8],
        kdf: KdfParams,
        rng: &mut dyn RandomSource,
        now_unix: u64,
    ) -> VaultResult<()> {
        let mut salt = [0u8; SALT_LEN];
        fill_nonzero(rng, &mut salt)?;
        if salt == self.salt {
            return Err(VaultError::NoRandomness);
        }
        let new_key = derive_key(password, &salt, kdf)?;
        wipe(&mut self.key);
        self.key = new_key;
        self.used_nonces.clear();
        self.salt = salt;
        self.kdf = kdf;
        self.touch(now_unix);
        Ok(())
    }

    /// True when this vault is legacy PBKDF2 or Argon2id below
    /// today's defaults; `migrate_to_argon2id` upgrades it.
    pub fn needs_rehash(&self) -> bool {
        self.kdf.needs_rehash()
    }
    pub fn kdf(&self) -> KdfParams {
        self.kdf
    }
    /// PBKDF2 iterations, or Argon2id t_cost. Prefer [`Self::kdf`].
    pub fn iterations(&self) -> u32 {
        match self.kdf {
            KdfParams::Pbkdf2 { iterations } => iterations,
            KdfParams::Argon2id(p) => p.t_cost,
        }
    }

    // ---- auto-lock ----
    pub fn touch(&mut self, now_unix: u64) {
        // Monotonic: a future-dated touch would disable auto-lock
        // until that date; a past touch must not shorten it either
        // beyond what inactivity already implies. Only forward.
        if now_unix > self.last_activity_unix {
            self.last_activity_unix = now_unix;
        }
    }
    /// Idle seconds remaining before auto-lock; `None` when
    /// auto-lock is disabled (0). Callers poll this and drop the
    /// vault at zero — the model never locks behind their back
    /// mid-edit, it only reports.
    pub fn auto_lock_remaining(&self, now_unix: u64) -> Option<u64> {
        if self.auto_lock_secs == 0 {
            return None;
        }
        // A future-dated activity stamp (clock jumped forward,
        // then corrected) must not disable auto-lock until that
        // date. It is indistinguishable from a rollback, so
        // fail closed: already due.
        if self.last_activity_unix > now_unix {
            return Some(0);
        }
        let idle = now_unix.saturating_sub(self.last_activity_unix);
        Some(self.auto_lock_secs.saturating_sub(idle))
    }
    pub fn should_auto_lock(&self, now_unix: u64) -> bool {
        self.auto_lock_remaining(now_unix) == Some(0)
    }
    /// Explicit lock: wipes key and secrets, consumes the vault.
    pub fn lock(mut self) {
        wipe(&mut self.key);
        for entry in &mut self.entries {
            entry.wipe_secrets();
        }
        // Drop impl wipes again; harmless.
    }

    // ---- entries ----
    pub fn entries(&self) -> &[VaultEntry] {
        &self.entries
    }
    pub fn get(&self, id: u64) -> Option<&VaultEntry> {
        self.entries.iter().find(|e| e.id == id)
    }
    /// Add an entry, assigning its id. Returns the id.
    pub fn add(&mut self, mut entry: VaultEntry, now_unix: u64) -> VaultResult<u64> {
        entry.validate()?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(VaultError::Validation("vault entry cap reached".into()));
        }
        if self.next_id == u64::MAX {
            return Err(VaultError::Validation(
                "vault entry id space exhausted".into(),
            ));
        }
        entry.id = self.next_id;
        self.next_id += 1;
        if entry.created_unix == 0 {
            entry.created_unix = now_unix;
        }
        // Clock rollback / future created time must not mint an
        // entry the payload parser itself rejects on unlock
        // (modified < created), which would brick the vault.
        entry.modified_unix = now_unix.max(entry.created_unix);
        let id = entry.id;
        self.entries.push(entry);
        self.touch(now_unix);
        Ok(id)
    }
    pub fn update(&mut self, entry: VaultEntry, now_unix: u64) -> VaultResult<()> {
        entry.validate()?;
        let slot = self
            .entries
            .iter_mut()
            .find(|e| e.id == entry.id)
            .ok_or_else(|| VaultError::Validation(format!("no entry {}", entry.id)))?;
        let created = slot.created_unix;
        slot.wipe_secrets();
        *slot = entry;
        slot.created_unix = created;
        slot.modified_unix = now_unix.max(created);
        self.touch(now_unix);
        Ok(())
    }
    pub fn remove(&mut self, id: u64, now_unix: u64) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
            let mut entry = self.entries.remove(pos);
            entry.wipe_secrets();
            self.touch(now_unix);
            true
        } else {
            false
        }
    }
    /// Case-insensitive substring search over title/username/url.
    /// Secrets are never searched (and never leave via search).
    pub fn search(&self, query: &str) -> Vec<&VaultEntry> {
        if query.len() > 1024 {
            return Vec::new();
        }
        let q = query.to_lowercase();
        self.entries
            .iter()
            .filter(|e| {
                q.is_empty()
                    || e.title.to_lowercase().contains(&q)
                    || e.username.to_lowercase().contains(&q)
                    || e.url.to_lowercase().contains(&q)
            })
            .collect()
    }
    /// Entries sharing a secret with another entry (reuse is the
    /// single biggest real-world vault risk). Returns ids grouped
    /// by shared secret; empty secrets are ignored.
    pub fn reused_secret_groups(&self) -> Vec<Vec<u64>> {
        // Group by SHA-256 of the secret (O(n log n)); the old
        // pairwise ct_eq scan was quadratic and turned health()
        // into a denial of service on a large vault. Digests are
        // wiped before returning.
        let mut keyed: Vec<([u8; 32], u64)> = self
            .entries
            .iter()
            .filter(|e| !e.secret.is_empty())
            .map(|e| (foundation::crypto::sha256(e.secret.as_bytes()), e.id))
            .collect();
        keyed.sort();
        let mut groups: Vec<Vec<u64>> = Vec::new();
        let mut run: Vec<u64> = Vec::new();
        let mut run_key: Option<[u8; 32]> = None;
        for (key, id) in keyed.iter() {
            if run_key == Some(*key) {
                run.push(*id);
            } else {
                if run.len() > 1 {
                    groups.push(std::mem::take(&mut run));
                } else {
                    run.clear();
                }
                run_key = Some(*key);
                run.push(*id);
            }
        }
        if run.len() > 1 {
            groups.push(run);
        }
        for (key, _) in keyed.iter_mut() {
            wipe(key);
        }
        groups
    }
    /// Health summary for the UI: counts only, no secrets.
    pub fn health(&self, now_unix: u64) -> VaultHealth {
        let reused: usize = self.reused_secret_groups().iter().map(|g| g.len()).sum();
        let weak = self
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::Login && estimate_strength(&e.secret).score <= 1)
            .count();
        let stale = self
            .entries
            .iter()
            .filter(|e| {
                e.kind == EntryKind::Login
                    && (now_unix.saturating_sub(e.modified_unix) > 365 * 24 * 3600
                        // Future-dated beyond clock skew evades
                        // staleness forever; fail closed.
                        || e.modified_unix > now_unix.saturating_add(24 * 3600))
            })
            .count();
        let logins_without_totp = self
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::Login && e.totp_secret_base32.is_none())
            .count();
        VaultHealth {
            total: self.entries.len(),
            logins: self
                .entries
                .iter()
                .filter(|e| e.kind == EntryKind::Login)
                .count(),
            reused_secret_entries: reused,
            weak_entries: weak,
            stale_entries: stale,
            logins_without_totp,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultHealth {
    pub total: usize,
    pub logins: usize,
    pub reused_secret_entries: usize,
    pub weak_entries: usize,
    pub stale_entries: usize,
    pub logins_without_totp: usize,
}

// ------------------------------------------------------------ file I/O
//
// Inter-process locking + hardened save/load.
//
// The lost-update hazard: process A unlocks (loads), process B
// unlocks (loads the same bytes), A adds an entry and saves,
// B adds an entry and saves over A's vault — A's entry is
// silently gone even though every individual rename was
// atomic. The fix is an advisory OS file lock held across the
// whole read-modify-write sequence, mirroring the
// notifications store lock (`crabby-notifications` persist):
// `<vault>.lock` beside the vault, created 0600, opened
// no-follow/non-blocking so a planted symlink/FIFO is refused
// instead of followed or blocked on, inode re-verified after
// locking so a swapped lock path cannot split the lock
// domain, bounded wait then fail closed. The kernel releases
// the lock when the holder's handle closes (including on
// process death), so there is no stale-lock breaking and the
// lock file is never deleted by us.
//
// Entry points:
// - [`unlock_vault_file`] / [`create_vault_file`] acquire the
//   session lock and return it with the unlocked vault; hold
//   it until lock/drop of the vault, and persist edits with
//   [`UnlockedVault::add_entry_and_save_locked`] /
//   [`UnlockedVault::save_to_file_locked`] /
//   [`save_sealed_locked`].
// - [`save_sealed`] acquires the lock itself for the duration
//   of the write, so even a caller that never took a session
//   lock cannot clobber a session another process holds — it
//   waits boundedly, then errors. (Calling plain `save_sealed`
//   for a vault whose session lock *this* process already
//   holds therefore times out: use the `_locked` form.)
// - [`load_sealed`] takes no lock: it is a read-only snapshot,
//   and atomic-rename saves mean it always sees a complete
//   old or new vault. It must not be used as the load half of
//   a read-modify-write without holding [`VaultLock`].

/// How long a writer waits for the vault lock before failing
/// closed (no read-for-edit, no write) instead of clobbering.
/// A session holder may keep the lock while its vault is
/// unlocked, so this is not "the holder is wedged" detection;
/// it bounds how long a second window waits before telling
/// the user the vault is open elsewhere.
pub const VAULT_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The advisory lock file beside a vault: `<vault>.lock`.
/// Never read, written, renamed, or deleted by us.
pub fn vault_lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// RAII guard for the vault session lock; dropping it (closing
/// the handle) releases the OS lock. Hold it from
/// unlock-load/create until the vault is locked/dropped.
pub struct VaultLock {
    _file: std::fs::File,
    vault_path: PathBuf,
}

impl std::fmt::Debug for VaultLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultLock")
            .field("vault_path", &self.vault_path)
            .finish()
    }
}

impl VaultLock {
    /// The vault path this lock was acquired for.
    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }
    fn check_path(&self, path: &Path) -> VaultResult<()> {
        // Exact-path comparison, fail closed: a lock taken for
        // one spelling of a path does not prove exclusion for
        // another spelling (relative vs absolute, `..`, …), so
        // `_locked` saves must use the path the lock names.
        if self.vault_path != path {
            return Err(VaultError::Io(format!(
                "vault lock was acquired for {}, not {}; refusing to save under the wrong lock",
                self.vault_path.display(),
                path.display()
            )));
        }
        Ok(())
    }
}

/// Every existing component of `parent` must be a plain
/// directory (macOS canonical /tmp, /var, /etc links exempt),
/// so lock/temp/rename cannot be redirected through a symlink
/// planted in the vault's directory chain. Mirrors the
/// notifications store check. Honest cost: a vault under a
/// legitimately symlinked home/state directory is refused
/// with this error rather than followed; point the state
/// directory at the real path.
fn check_parent_components(parent: &Path) -> VaultResult<()> {
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        let Ok(md) = std::fs::symlink_metadata(&cur) else {
            continue; // does not exist yet; creation is checked after
        };
        if md.file_type().is_symlink() {
            let exempt = matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
                && std::fs::read_link(&cur)
                    .map(|t| {
                        matches!(
                            t.to_str(),
                            Some("private/tmp" | "private/var" | "private/etc")
                        )
                    })
                    .unwrap_or(false);
            if exempt {
                continue;
            }
            return Err(VaultError::Io(format!(
                "vault directory component is a symlink: {}; refusing to follow it",
                cur.display()
            )));
        }
        if !md.is_dir() {
            return Err(VaultError::Io(format!(
                "vault directory component is not a directory: {}",
                cur.display()
            )));
        }
    }
    Ok(())
}

/// The directory a vault path lives in (`.` for a bare file
/// name), with the component and writability checks applied.
/// An other-writable parent lets any local user swap the
/// vault/lock/temp entries between our checks and the rename,
/// so it is refused. Group-writable is *not* refused: umask
/// 002 with a user-private group is a standard setup (and the
/// directories we create ourselves are 0700 anyway), so
/// refusing it would break ordinary installs; the residual
/// risk in a genuinely shared group, and in ancestors above
/// the parent (not mode-checked), is documented rather than
/// silently claimed away.
fn checked_parent_dir(path: &Path) -> VaultResult<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    check_parent_components(&parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(md) = std::fs::symlink_metadata(&parent) {
            if md.is_dir() && md.permissions().mode() & 0o002 != 0 {
                return Err(VaultError::Io(format!(
                    "vault directory {} is other-writable; refusing to trust it (chmod 700 it)",
                    parent.display()
                )));
            }
        }
    }
    Ok(parent)
}

/// Acquire the exclusive vault lock with [`VAULT_LOCK_TIMEOUT`].
pub fn acquire_vault_lock(path: &Path) -> VaultResult<VaultLock> {
    acquire_vault_lock_with_timeout(path, VAULT_LOCK_TIMEOUT)
}

/// Acquire the exclusive vault lock, waiting at most `timeout`
/// for a current holder. Fail-closed: on timeout, a symlinked
/// or non-regular lock file, a hardlinked or
/// group/other-accessible lock file that cannot be tightened
/// to 0600, or a symlinked/writable vault parent, this errors
/// and the caller must not read-for-edit or write. A zero
/// timeout is a single non-blocking attempt.
pub fn acquire_vault_lock_with_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> VaultResult<VaultLock> {
    checked_parent_dir(path)?;
    // Create the parent (0700 for directories we create) the
    // same way the atomic writer does, then re-check: creation
    // must not have followed a component swapped in meanwhile.
    crate::ensure_parent_dir(path).map_err(VaultError::Io)?;
    checked_parent_dir(path)?;
    let lock_path = vault_lock_path(path);
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(std::time::Instant::now);
    loop {
        // Pre-checks give precise errors; the no-follow open
        // below closes the race for the final component.
        match std::fs::symlink_metadata(&lock_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(VaultError::Io(format!(
                    "vault lock {} is a symlink; refusing to follow it",
                    lock_path.display()
                )));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(VaultError::Io(format!(
                    "vault lock {} is not a regular file; refusing",
                    lock_path.display()
                )));
            }
            _ => {}
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            // O_NOFOLLOW | O_NONBLOCK (same flag values as the
            // notifications store lock): never follow a planted
            // symlink, never block opening a planted FIFO.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = 0o400000 | 0o4000;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let flags = 0x0100 | 0x0004;
            opts.custom_flags(flags);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| VaultError::Io(format!("open vault lock {}: {e}", lock_path.display())))?;
        let meta = file
            .metadata()
            .map_err(|e| VaultError::Io(format!("stat vault lock {}: {e}", lock_path.display())))?;
        if !meta.is_file() {
            return Err(VaultError::Io(format!(
                "vault lock {} is not a regular file; refusing",
                lock_path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.nlink() > 1 {
                return Err(VaultError::Io(format!(
                    "vault lock {} has multiple hard links; refusing",
                    lock_path.display()
                )));
            }
            if meta.permissions().mode() & 0o777 != 0o600 {
                // A pre-existing lock file with wider (or
                // owner-locked-out) permissions: tighten via the
                // open handle, or fail closed. If it is owned by
                // another user this fails, as it should — we do
                // not lock through someone else's file.
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        VaultError::Io(format!(
                            "vault lock {} is not owner-only (0600) and cannot be tightened: {e}; refusing",
                            lock_path.display()
                        ))
                    })?;
                let mode = file
                    .metadata()
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0);
                if mode != 0o600 {
                    return Err(VaultError::Io(format!(
                        "vault lock {} could not be made owner-only (0600); refusing",
                        lock_path.display()
                    )));
                }
            }
        }
        match file.try_lock() {
            Ok(()) => {
                // The path must still name the inode we locked.
                // If it was unlinked/replaced while we waited, a
                // writer opening the new path would lock a
                // different inode and neither of us would exclude
                // the other; drop and retry on the current path.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let still_ours = std::fs::symlink_metadata(&lock_path)
                        .map(|m| {
                            !m.file_type().is_symlink()
                                && m.dev() == meta.dev()
                                && m.ino() == meta.ino()
                        })
                        .unwrap_or(false);
                    if !still_ours {
                        drop(file);
                        if std::time::Instant::now() >= deadline {
                            return Err(VaultError::Io(format!(
                                "vault lock {} kept being replaced; retry",
                                lock_path.display()
                            )));
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    }
                }
                return Ok(VaultLock {
                    _file: file,
                    vault_path: path.to_path_buf(),
                });
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                drop(file);
                if std::time::Instant::now() >= deadline {
                    return Err(VaultError::Io(format!(
                        "vault {} is locked by another process (it is open in another CrabbyFiles window); not reading or modifying it — lock or close it there, then retry",
                        path.display()
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(VaultError::Io(format!("lock {}: {e}", lock_path.display())));
            }
        }
    }
}

/// Structural minimum for sealed bytes: header + smallest
/// possible payload (version + next_id + count = 13 bytes) +
/// AEAD tag. Anything shorter cannot be a vault this build
/// sealed, whatever its header claims.
fn validate_sealed_structure(sealed: &[u8]) -> VaultResult<VaultHeader> {
    if sealed.len() > MAX_VAULT_FILE_LEN {
        return Err(VaultError::Validation(
            "sealed vault exceeds the maximum file size; refusing".into(),
        ));
    }
    let header = parse_header(sealed)?;
    if sealed.len() < header.header_len + 13 + 16 {
        return Err(VaultError::Malformed(
            "sealed vault is too short to contain a payload; refusing".into(),
        ));
    }
    Ok(header)
}

/// Full pre-save validation: structure plus KDF policy floor.
/// Never atomically replace a good vault with bytes this build
/// could not load back or would refuse to unlock. (AEAD
/// validity cannot be checked without the key; callers that
/// seal in-process should use
/// [`UnlockedVault::save_to_file_locked`] so hand-carried
/// bytes never enter the picture.)
fn validate_sealed_for_save(sealed: &[u8]) -> VaultResult<()> {
    let header = validate_sealed_structure(sealed)?;
    header.kdf_params().validate_policy()
}

/// Refuse to save over a target that is not exactly the kind
/// of file a vault should be. Rename would safely replace a
/// symlink itself (never write through it), but a vault path
/// that has become a symlink/FIFO/directory/hardlink or
/// group/other-accessible since unlock is evidence of
/// tampering or a bad restore; silently replacing it would
/// hide that. Fail closed and say so.
fn check_existing_vault_target(path: &Path) -> VaultResult<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(VaultError::Io(format!(
                "cannot stat {}: {e}",
                path.display()
            )))
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VaultError::Io(format!(
            "{} is not a regular file; refusing to replace it with the vault",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.nlink() > 1 {
            return Err(VaultError::Io(format!(
                "{} has multiple hard links; refusing to replace it as the vault",
                path.display()
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(VaultError::Io(format!(
                "{} is group/other-accessible; refusing to save over it (chmod 600 it first)",
                path.display()
            )));
        }
    }
    Ok(())
}

/// The write itself, lock already held: unique `create_new`
/// temp in the same directory (0600 at creation on Unix,
/// verified/tightened before rename so a hostile umask cannot
/// produce a saved-but-unreadable or group-readable vault),
/// fsync, rename over the target, parent-directory fsync. A
/// crash mid-write leaves the previous vault intact; a
/// symlink planted at a guessed temp path is never followed.
/// The one unavoidable ambiguity is named in the error: if
/// the rename succeeded but the directory sync failed, the
/// new vault *is* in place and only its crash-durability is
/// unconfirmed — callers must not report "not saved".
fn save_sealed_locked_inner(path: &Path, sealed: &[u8]) -> VaultResult<()> {
    checked_parent_dir(path)?;
    check_existing_vault_target(path)?;
    let tmp = crate::stage_private_temp(path, sealed).map_err(VaultError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let staged_ok = std::fs::symlink_metadata(&tmp)
            .map(|m| {
                m.is_file()
                    && !m.file_type().is_symlink()
                    && m.permissions().mode() & 0o777 == 0o600
            })
            .unwrap_or(false);
        if !staged_ok {
            // Tighten our own unique temp (never the target
            // path) and re-verify; anything else is refused
            // with the temp removed and the old vault intact.
            let tightened = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .is_ok()
                && std::fs::symlink_metadata(&tmp)
                    .map(|m| {
                        m.is_file()
                            && !m.file_type().is_symlink()
                            && m.permissions().mode() & 0o777 == 0o600
                    })
                    .unwrap_or(false);
            if !tightened {
                let _ = std::fs::remove_file(&tmp);
                return Err(VaultError::Io(format!(
                    "staged vault temp {} is not owner-only (0600); not saving",
                    tmp.display()
                )));
            }
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(VaultError::Io(format!(
            "cannot replace {}: {e}",
            path.display()
        )));
    }
    crate::sync_parent_dir(path).map_err(|e| {
        VaultError::Io(format!(
            "vault {} was replaced, but syncing its directory failed ({e}); the new vault is saved, only its crash-durability is unconfirmed — re-unlock to verify",
            path.display()
        ))
    })
}

/// Atomically write sealed vault bytes under the vault lock,
/// acquired here for the write. See the section docs: if
/// another process holds a session lock this waits
/// [`VAULT_LOCK_TIMEOUT`] and then fails closed without
/// touching the vault.
pub fn save_sealed(path: &Path, sealed: &[u8]) -> VaultResult<()> {
    validate_sealed_for_save(sealed)?;
    let _lock = acquire_vault_lock(path)?;
    save_sealed_locked_inner(path, sealed)
}

/// [`save_sealed`] with the session lock already held by the
/// caller (the unlock-load → edit → save sequence). The lock
/// must have been acquired for exactly `path`.
pub fn save_sealed_locked(path: &Path, sealed: &[u8], lock: &VaultLock) -> VaultResult<()> {
    validate_sealed_for_save(sealed)?;
    lock.check_path(path)?;
    save_sealed_locked_inner(path, sealed)
}

/// Create-exclusive write of a brand-new sealed vault, lock
/// already held: refuses if anything at all (including a
/// dangling symlink) already exists at `path`, writes 0600,
/// fsyncs file and parent directory. On any failure the
/// partial file we created is removed (inode-verified on
/// Unix, so a path swapped in meanwhile is never deleted) and
/// no success is claimed.
pub fn create_new_sealed_locked(path: &Path, sealed: &[u8], lock: &VaultLock) -> VaultResult<()> {
    validate_sealed_for_save(sealed)?;
    lock.check_path(path)?;
    checked_parent_dir(path)?;
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(VaultError::Io(format!(
            "vault file {} already exists; refusing to overwrite it",
            path.display()
        )));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            VaultError::Io(format!(
                "vault file {} already exists; refusing to overwrite it",
                path.display()
            ))
        } else {
            VaultError::Io(format!("could not create {}: {e}", path.display()))
        }
    })?;
    use std::io::Write;
    let result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Exact 0600 regardless of umask, via the handle.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(sealed)?;
        file.sync_all()?;
        crate::sync_parent_dir(path).map_err(std::io::Error::other)
    })();
    if let Err(e) = result {
        // Remove only the file we created: if the path no
        // longer names our inode, leave whatever is there.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ours = match (file.metadata(), std::fs::symlink_metadata(path)) {
                (Ok(open), Ok(at_path)) => {
                    !at_path.file_type().is_symlink()
                        && open.dev() == at_path.dev()
                        && open.ino() == at_path.ino()
                }
                _ => false,
            };
            drop(file);
            if ours {
                let _ = std::fs::remove_file(path);
            }
        }
        #[cfg(not(unix))]
        {
            drop(file);
            let _ = std::fs::remove_file(path);
        }
        return Err(VaultError::Io(format!(
            "could not write the new vault file {}: {e}",
            path.display()
        )));
    }
    Ok(())
}

/// Read sealed vault bytes: bounded (64 MiB cap enforced on
/// stat and again while reading), regular-file-only,
/// no-symlink, single-hardlink, not group/other-writable (all
/// via `crate::read_bounded`), plus vault-specific refusals:
/// a group/other-*readable* vault (sealed bytes and KDF
/// parameters exposed to other local users for offline attack
/// is never silently accepted), a symlinked/writable parent
/// chain, and bytes that are not even a structurally valid
/// sealed vault. Read-only snapshot; see the section docs for
/// why this takes no lock and must not anchor a
/// read-modify-write by itself.
pub fn load_sealed(path: &Path) -> VaultResult<Vec<u8>> {
    checked_parent_dir(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
                return Err(VaultError::Io(format!(
                    "{} is group/other-accessible; refusing to unlock it (chmod 600 it first)",
                    path.display()
                )));
            }
        }
    }
    let bytes = match crate::read_bounded(path, MAX_VAULT_FILE_LEN as u64) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err(VaultError::Io("vault file does not exist".into())),
        Err(e) => return Err(VaultError::Io(e)),
    };
    validate_sealed_structure(&bytes)?;
    Ok(bytes)
}

/// Unlock a vault file for editing: acquire the session lock
/// first, then load and decrypt under it, returning the lock
/// with the vault. Hold the lock until the vault is
/// locked/dropped and save edits via the `_locked` paths; a
/// second process attempting the same fails closed after
/// [`VAULT_LOCK_TIMEOUT`] instead of racing the first.
pub fn unlock_vault_file(
    path: &Path,
    password: &[u8],
    now_unix: u64,
) -> VaultResult<(UnlockedVault, VaultLock)> {
    unlock_vault_file_with_timeout(path, password, now_unix, VAULT_LOCK_TIMEOUT)
}

pub(crate) fn unlock_vault_file_with_timeout(
    path: &Path,
    password: &[u8],
    now_unix: u64,
    timeout: std::time::Duration,
) -> VaultResult<(UnlockedVault, VaultLock)> {
    let lock = acquire_vault_lock_with_timeout(path, timeout)?;
    let sealed = load_sealed(path)?;
    let vault = UnlockedVault::unlock(&sealed, password, now_unix)?;
    Ok((vault, lock))
}

/// Create a brand-new vault file: session lock first, refuse
/// if anything already exists at `path`, create + seal +
/// create-exclusive write under the lock, returning the lock
/// with the unlocked vault. On failure nothing is claimed
/// created and no partial vault is left behind.
pub fn create_vault_file(
    path: &Path,
    password: &[u8],
    rng: &mut dyn RandomSource,
    now_unix: u64,
) -> VaultResult<(UnlockedVault, VaultLock)> {
    create_vault_file_with_timeout(path, password, rng, now_unix, VAULT_LOCK_TIMEOUT)
}

/// [`create_vault_file`] with a caller-chosen lock wait, so
/// the GUI form's tests can exercise contention without
/// waiting out [`VAULT_LOCK_TIMEOUT`]. Production callers use
/// [`create_vault_file`].
pub(crate) fn create_vault_file_with_timeout(
    path: &Path,
    password: &[u8],
    rng: &mut dyn RandomSource,
    now_unix: u64,
    timeout: std::time::Duration,
) -> VaultResult<(UnlockedVault, VaultLock)> {
    // Refuse a bad password before creating the parent
    // directory or lock file as a side effect.
    validate_master_password(password)?;
    let lock = acquire_vault_lock_with_timeout(path, timeout)?;
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(VaultError::Io(format!(
            "vault file {} already exists; refusing to overwrite it",
            path.display()
        )));
    }
    let mut vault = UnlockedVault::create(password, rng, now_unix)?;
    let sealed = vault.seal(rng)?;
    create_new_sealed_locked(path, &sealed, &lock)?;
    Ok((vault, lock))
}

impl UnlockedVault {
    /// Seal and persist under the held session lock. This is
    /// the save half of every edit path (add/update/remove,
    /// password change, migration): the lock the caller holds
    /// from [`unlock_vault_file`]/[`create_vault_file`] is what
    /// makes the read-modify-write sequence exclusive.
    pub fn save_to_file_locked(
        &mut self,
        path: &Path,
        lock: &VaultLock,
        rng: &mut dyn RandomSource,
    ) -> VaultResult<()> {
        let sealed = self.seal(rng)?;
        save_sealed_locked(path, &sealed, lock)
    }

    /// Add an entry and persist it under the held session lock
    /// before claiming success. If sealing/saving fails, the
    /// entry is rolled back out of memory so memory matches
    /// the vault on disk (with the one named ambiguity: a
    /// post-rename directory-sync failure reports that the new
    /// vault *is* saved; the rollback then leaves memory
    /// behind disk and the caller should re-unlock).
    pub fn add_entry_and_save_locked(
        &mut self,
        entry: VaultEntry,
        now_unix: u64,
        path: &Path,
        lock: &VaultLock,
        rng: &mut dyn RandomSource,
    ) -> VaultResult<u64> {
        let id = self.add(entry, now_unix)?;
        if let Err(e) = self.save_to_file_locked(path, lock, rng) {
            self.remove(id, now_unix);
            return Err(e);
        }
        Ok(id)
    }
}

// ------------------------------------------------------------ generator + strength

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneratorOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Drop visually ambiguous characters (0/O, 1/l/I).
    pub avoid_ambiguous: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?";
const AMBIGUOUS: &[u8] = b"0O1lI";

fn classes(opts: &GeneratorOptions) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (enabled, set) in [
        (opts.lowercase, LOWER),
        (opts.uppercase, UPPER),
        (opts.digits, DIGITS),
        (opts.symbols, SYMBOLS),
    ] {
        if enabled {
            let filtered: Vec<u8> = set
                .iter()
                .copied()
                .filter(|c| !opts.avoid_ambiguous || !AMBIGUOUS.contains(c))
                .collect();
            if !filtered.is_empty() {
                out.push(filtered);
            }
        }
    }
    out
}

/// Uniform index in `0..n` via rejection sampling (no modulo bias).
fn uniform_below(rng: &mut dyn RandomSource, n: usize) -> VaultResult<usize> {
    if n == 0 || n > 256 {
        return Err(VaultError::Validation("generator alphabet size".into()));
    }
    let limit = 256 - (256 % n);
    // A broken RNG that always lands in the rejection zone must
    // error, not spin forever.
    for _ in 0..1024 {
        let mut byte = [0u8; 1];
        rng.fill(&mut byte)?;
        if (byte[0] as usize) < limit {
            return Ok(byte[0] as usize % n);
        }
    }
    Err(VaultError::NoRandomness)
}

/// Generate a password from the OS RNG (or injected source).
/// Guarantees at least one character from each selected class,
/// then Fisher–Yates shuffles so class positions are not fixed.
pub fn generate_password(
    opts: &GeneratorOptions,
    rng: &mut dyn RandomSource,
) -> VaultResult<String> {
    let classes = classes(opts);
    if classes.is_empty() {
        return Err(VaultError::Validation(
            "select at least one character class".into(),
        ));
    }
    // A generator that happily emits a 4-character "password"
    // is false-ready; 8 is the floor (entropy is still labeled
    // approximate, and the default remains 20).
    if opts.length < classes.len().max(8) || opts.length > 256 {
        return Err(VaultError::Validation(format!(
            "length must be {}..=256",
            classes.len().max(8)
        )));
    }
    let alphabet: Vec<u8> = classes.concat();
    let mut chars: Vec<u8> = Vec::with_capacity(opts.length);
    for class in &classes {
        chars.push(class[uniform_below(rng, class.len())?]);
    }
    while chars.len() < opts.length {
        chars.push(alphabet[uniform_below(rng, alphabet.len())?]);
    }
    for i in (1..chars.len()).rev() {
        let j = uniform_below(rng, i + 1)?;
        chars.swap(i, j);
    }
    // All sets are ASCII, so this is always valid UTF-8.
    Ok(String::from_utf8(chars).expect("ASCII alphabet"))
}

/// Approximate entropy of a generated password:
/// `length * log2(alphabet size)`. Slightly optimistic because of
/// the per-class guarantee; labeled approximate wherever shown.
pub fn generator_entropy_bits(opts: &GeneratorOptions) -> f64 {
    let cls = classes(opts);
    let alphabet_len: usize = cls.iter().map(|c| c.len()).sum();
    // Same floor generate_password enforces: entropy for a
    // length the generator refuses would label a 4-digit PIN
    // as a generated password.
    if alphabet_len <= 1 || opts.length > 256 || opts.length < cls.len().max(8) {
        return 0.0;
    }
    opts.length as f64 * (alphabet_len as f64).log2()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrengthEstimate {
    /// 0 (very weak) ..= 4 (very strong). Heuristic, not a proof.
    pub score: u8,
    pub label: &'static str,
    pub suggestions: Vec<&'static str>,
}

const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "123456",
    "123456789",
    "qwerty",
    "letmein",
    "admin",
    "welcome",
    "monkey",
    "dragon",
    "football",
    "iloveyou",
    "sunshine",
    "princess",
    "baseball",
    "superman",
    "trustno1",
    "starwars",
    "whatever",
    "freedom",
    "hello123",
    "password1",
    "12345678",
];

/// Heuristic strength estimate (length, class diversity, common
/// passwords, repetition/sequences). It exists to nudge, not to
/// certify: the label says "estimate" wherever the UI shows it.
pub fn estimate_strength(password: &str) -> StrengthEstimate {
    let mut suggestions = Vec::new();
    if password.len() > 4096 {
        return StrengthEstimate {
            score: 0,
            label: "Very weak (oversized input)",
            suggestions: vec!["Use a passphrase of at most a few hundred characters."],
        };
    }
    let mut lower = password.to_lowercase();
    // Leet-normalized copy for common-password matching
    // (p@ssw0rd is still "password").
    let mut leet: String = lower
        .chars()
        .map(|c| match c {
            '@' | '4' => 'a',
            '0' => 'o',
            '1' | '!' => 'i',
            '3' => 'e',
            '5' | '$' => 's',
            '7' => 't',
            c => c,
        })
        .collect();
    if COMMON_PASSWORDS
        .iter()
        .any(|c| lower == *c || lower.starts_with(c) || leet == *c || leet.starts_with(c))
    {
        wipe_string(&mut lower);
        wipe_string(&mut leet);
        return StrengthEstimate {
            score: 0,
            label: "Very weak (common password)",
            suggestions: vec!["This is on common-password lists; pick something unique."],
        };
    }
    let len = password.chars().count();
    let mut classes_present = 0;
    for pred in [
        |c: char| c.is_lowercase(),
        |c: char| c.is_uppercase(),
        |c: char| c.is_ascii_digit(),
        |c: char| !c.is_alphanumeric(),
    ] {
        if password.chars().any(pred) {
            classes_present += 1;
        }
    }
    let mut points: i32 = 0;
    if len >= 8 {
        points += 1;
    }
    if len >= 12 {
        points += 1;
    }
    if len >= 16 {
        points += 1;
    }
    if classes_present >= 3 {
        points += 1;
    }
    // Keyboard walks (qwerty rows, 1qaz columns) span classes
    // and length without entropy: measure how much of the
    // password is contiguous runs on a keyboard.
    let keyboard_walk = {
        let lower_chars: Vec<char> = lower.chars().collect();
        let mut covered = vec![false; lower_chars.len()];
        for seq in [
            "`1234567890-=",
            "qwertyuiop[]",
            "asdfghjkl;'",
            "zxcvbnm,./",
            "1qaz",
            "2wsx",
            "3edc",
            "4rfv",
            "5tgb",
            "6yhn",
            "7ujm",
            "8ik,",
            "9ol.",
            "0p;/",
        ] {
            let pos = |c: char| seq.chars().position(|s| s == c);
            let mut run_start = 0usize;
            let mut run_dir: i32 = 0;
            for i in 1..=lower_chars.len() {
                let step = if i < lower_chars.len() {
                    match (pos(lower_chars[i - 1]), pos(lower_chars[i])) {
                        (Some(a), Some(b)) => b as i32 - a as i32,
                        _ => 0,
                    }
                } else {
                    0
                };
                if step != 0 && (run_dir == 0 || step == run_dir) && step.abs() == 1 {
                    if run_dir == 0 {
                        run_dir = step;
                    }
                    continue;
                }
                if i - run_start >= 3 {
                    for slot in &mut covered[run_start..i] {
                        *slot = true;
                    }
                }
                run_start = i.saturating_sub(1);
                run_dir = if step.abs() == 1 { step } else { 0 };
                if step == 0 {
                    run_start = i;
                }
            }
        }
        let coverage = covered.iter().filter(|c| **c).count();
        coverage >= 8 || (coverage >= 5 && coverage * 5 >= lower_chars.len() * 4)
    };
    // Repetition / sequence penalties.
    let mut chars: Vec<char> = password.chars().collect();
    wipe_string(&mut lower);
    wipe_string(&mut leet);
    let repeated = chars.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]);
    let sequential = chars.windows(4).any(|w| {
        let v = [w[0] as i32, w[1] as i32, w[2] as i32, w[3] as i32];
        (v[1] == v[0] + 1 && v[2] == v[1] + 1 && v[3] == v[2] + 1)
            || (v[1] == v[0] - 1 && v[2] == v[1] - 1 && v[3] == v[2] - 1)
    });
    // A short pattern repeated to length is not strong:
    // "abcabcabcabc" has length points but ~3 chars of entropy.
    let repeated_pattern = (1..=64).any(|period| {
        chars.len() >= period * 3
            && chars
                .iter()
                .enumerate()
                .all(|(i, c)| *c == chars[i % period])
    });
    // A long string of one repeated character is not "fair".
    let unique: std::collections::HashSet<char> = chars.iter().copied().collect();
    if len >= 8 && (unique.len() <= 2 || repeated_pattern) {
        for c in chars.iter_mut() {
            *c = '\0';
        }
        return StrengthEstimate {
            score: 0,
            label: "Very weak (repeated characters)",
            suggestions: vec!["Use varied characters or a longer passphrase."],
        };
    }
    if repeated || sequential {
        points -= 1;
        suggestions.push("Avoid repeated or sequential characters (aaa, abcd).");
    }
    if keyboard_walk {
        points = points.min(1);
        suggestions.push("Avoid keyboard walks (qwerty, 1qaz2wsx); they are guessed early.");
    }
    if len < 12 {
        suggestions.push("Use at least 12 characters; 16+ is better.");
    }
    if classes_present < 3 {
        suggestions.push("Mix cases, digits and symbols, or use a longer passphrase.");
    }
    for c in chars.iter_mut() {
        *c = '\0';
    }
    let score = points.clamp(0, 4) as u8;
    let label = match score {
        0 => "Very weak",
        1 => "Weak",
        2 => "Fair",
        3 => "Strong",
        _ => "Very strong",
    };
    StrengthEstimate {
        score,
        label,
        suggestions,
    }
}

// ------------------------------------------------------------ CSV import

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CsvImportReport {
    pub entries: Vec<VaultEntry>,
    pub skipped_rows: usize,
}

/// Split one CSV record, honoring double-quoted fields with `""`
/// escapes. Deliberately small: import is a migration path, not a
/// spreadsheet engine. Multi-line quoted fields are not supported
/// and such rows are skipped by the caller.
fn split_csv_line(line: &str) -> Option<Vec<String>> {
    // Strict RFC 4180 field shape: a quote may only open at the
    // start of a field and close immediately before a comma or
    // end of line. Unterminated/misplaced quotes are a malformed
    // row, not something to guess at with passwords inside.
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut quoted_closed = false;
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' if in_quotes => {
                in_quotes = false;
                quoted_closed = true;
            }
            '"' if !field_started && cur.is_empty() => {
                in_quotes = true;
                field_started = true;
            }
            '"' => return None,
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut cur));
                field_started = false;
                quoted_closed = false;
                if fields.len() > 64 {
                    return None;
                }
            }
            _ => {
                if quoted_closed {
                    return None;
                }
                field_started = true;
                cur.push(c);
            }
        }
        if cur.len() > MAX_FIELD_LEN {
            return None;
        }
    }
    if in_quotes {
        return None;
    }
    fields.push(cur);
    Some(fields)
}

/// Import the common browser/password-manager CSV shape. Header
/// names are matched case-insensitively (`name`/`title`,
/// `username`/`login`, `password`, `url`/`website`, `notes`/`note`).
/// Rows without a title or password are skipped and counted.
/// There is intentionally no matching plaintext export.
pub fn import_csv(text: &str, now_unix: u64) -> VaultResult<CsvImportReport> {
    if text.len() > MAX_VAULT_FILE_LEN {
        return Err(VaultError::Validation("CSV import is oversized".into()));
    }
    // Excel/browser exports often carry a UTF-8 BOM.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| VaultError::Validation("CSV is empty".into()))?;
    let columns: Vec<String> = split_csv_line(header)
        .ok_or_else(|| VaultError::Validation("CSV header is malformed".into()))?
        .iter()
        .map(|c| c.trim().to_lowercase())
        .collect();
    // Duplicate columns make field selection ambiguous (which
    // "password" column wins?) — refuse the file.
    for (i, c) in columns.iter().enumerate() {
        if !c.is_empty() && columns[..i].contains(c) {
            return Err(VaultError::Validation(
                "CSV header has duplicate columns".into(),
            ));
        }
    }
    // Alias duplicates (password+secret, name+title, ...) are
    // ambiguous: silently taking the first imports the wrong
    // credential. Reject any logical field claimed twice.
    for aliases in [
        &["name", "title", "account"][..],
        &["password", "pass", "secret"][..],
        &["username", "user", "login", "email"][..],
        &["url", "website", "site", "web site"][..],
        &["notes", "note", "comments"][..],
    ] {
        if columns
            .iter()
            .filter(|c| aliases.contains(&c.as_str()))
            .count()
            > 1
        {
            return Err(VaultError::Validation(
                "CSV header maps multiple columns to the same field".into(),
            ));
        }
    }
    // A quoted field spanning lines cannot be parsed line-wise
    // without risking a continuation line importing as its own
    // entry; refuse the file rather than guess. Single
    // streaming pass (collecting every line slice first would
    // let a newline-stuffed file force a huge allocation): an
    // unterminated quote on the final line is just a malformed
    // row (skipped below), but one followed by a non-empty line
    // means a continuation could import as its own entry.
    let mut unterminated_pending = false;
    for l in text.lines() {
        if unterminated_pending && !l.trim().is_empty() {
            return Err(VaultError::Validation(
                "CSV contains a multiline quoted field; refusing line-based import".into(),
            ));
        }
        let mut in_q = false;
        let mut chars = l.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                if in_q && chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    in_q = !in_q;
                }
            }
        }
        if in_q {
            unterminated_pending = true;
        }
    }
    // Credential columns we cannot import must not be silently
    // dropped: a user whose TOTP secrets vanished in migration
    // believes 2FA moved when it did not. Refuse the file so
    // they can re-export or enroll explicitly.
    if columns.iter().any(|c| {
        // Normalize separators/case so "totp secret",
        // "2fa_secret", "authenticator-key" cannot slip past
        // an exact-name list and vanish silently.
        let norm: String = c
            .chars()
            .map(|ch| if ch.is_alphanumeric() { ch } else { '_' })
            .collect();
        let tokens: Vec<&str> = norm.split('_').filter(|t| !t.is_empty()).collect();
        tokens.iter().any(|t| {
            matches!(
                *t,
                "totp"
                    | "otp"
                    | "2fa"
                    | "mfa"
                    | "authenticator"
                    | "seed"
                    | "passkey"
                    | "api"
                    | "token"
                    | "ssh"
                    | "credit"
                    | "card"
                    | "ssn"
                    | "pin"
                    | "key"
                    | "certificate"
                    | "cert"
                    | "recovery"
            )
        }) || matches!(
            norm.as_str(),
            "one_time_password"
                | "recovery_codes"
                | "recovery_code"
                | "backup_codes"
                | "backup_code"
                | "private_key"
                | "seed_phrase"
        )
    }) {
        return Err(VaultError::Validation(
            "CSV contains a TOTP/OTP column this import cannot carry; refusing to silently drop it"
                .into(),
        ));
    }
    let find = |names: &[&str]| columns.iter().position(|c| names.contains(&c.as_str()));
    let title_col = find(&["name", "title", "account"])
        .ok_or_else(|| VaultError::Validation("CSV has no name/title column".into()))?;
    let password_col = find(&["password", "pass", "secret"])
        .ok_or_else(|| VaultError::Validation("CSV has no password column".into()))?;
    let username_col = find(&["username", "user", "login", "email"]);
    let url_col = find(&["url", "website", "site", "web site"]);
    let notes_col = find(&["notes", "note", "comments"]);
    let get = |fields: &[String], col: Option<usize>| -> String {
        col.and_then(|i| fields.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let mut report = CsvImportReport::default();
    let mut seen_identities: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();
    for line in lines {
        if report.entries.len() + report.skipped_rows >= MAX_ENTRIES {
            return Err(VaultError::Validation(
                "CSV import exceeds the vault entry cap".into(),
            ));
        }
        let Some(mut fields) = split_csv_line(line) else {
            report.skipped_rows += 1;
            continue;
        };
        if fields.len() != columns.len() {
            // Extra/missing fields shift which value is the
            // password; never import a truncated guess.
            for f in fields.iter_mut() {
                wipe_string(f);
            }
            report.skipped_rows += 1;
            continue;
        }
        let title = get(&fields, Some(title_col));
        // Passwords are never trimmed: leading/trailing spaces
        // can be part of the secret, and silently altering it
        // locks the user out of the imported account.
        let secret = fields.get(password_col).cloned().unwrap_or_default();
        if title.is_empty() || secret.is_empty() {
            for f in fields.iter_mut() {
                wipe_string(f);
            }
            report.skipped_rows += 1;
            continue;
        }
        let mut entry =
            VaultEntry::new_login(&title, &get(&fields, username_col), &secret, now_unix);
        entry.url = get(&fields, url_col);
        entry.notes = get(&fields, notes_col);
        // The entry holds its own copies; wipe the parsed
        // field strings (which include the password) instead
        // of dropping them into freed heap unwiped.
        for f in fields.iter_mut() {
            wipe_string(f);
        }
        if entry.validate().is_err() {
            entry.wipe_secrets();
            report.skipped_rows += 1;
            continue;
        }
        // A second row for the same title+username+url is an
        // ambiguous twin (which password is current?); skip
        // and count it instead of importing both silently.
        let identity = (
            entry.title.to_lowercase(),
            entry.username.to_lowercase(),
            entry.url.to_lowercase(),
        );
        if !seen_identities.insert(identity) {
            entry.wipe_secrets();
            report.skipped_rows += 1;
            continue;
        }
        report.entries.push(entry);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    #[test]
    fn csv_alias_duplicates_extra_fields_and_multiline_rejected() {
        assert!(import_csv("name,password,secret\nsite,pw1,pw2\n", 1000).is_err());
        let report = import_csv("name,password\nsite,p@ss,word\n", 1000).unwrap();
        assert_eq!(report.entries.len(), 0);
        assert_eq!(report.skipped_rows, 1);
        assert!(import_csv(
            "name,password,notes\nsite,pw,\"line1\nname,password\n\"\n",
            1000
        )
        .is_err());
    }

    #[test]
    fn save_sealed_refuses_garbage_and_strength_caps_repeats() {
        let dir = std::env::temp_dir().join(format!("crabby-vault-save-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("v.bin");
        std::fs::write(&path, b"original").unwrap();
        assert!(save_sealed(&path, b"garbage").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(estimate_strength("abcabcabcabcabcabc").score <= 1);
        assert_eq!(
            generator_entropy_bits(&GeneratorOptions {
                length: 3,
                ..GeneratorOptions::default()
            }),
            0.0
        );
    }

    use super::*;

    /// Deterministic RNG for reproducible seals (tests only).
    struct SeqRandom(u8);
    impl RandomSource for SeqRandom {
        fn fill(&mut self, buf: &mut [u8]) -> VaultResult<()> {
            for b in buf.iter_mut() {
                self.0 = self.0.wrapping_add(37);
                *b = self.0;
            }
            Ok(())
        }
    }

    /// Unlock a fast below-floor test fixture. Production
    /// `unlock` refuses these; that refusal is tested
    /// separately in `kdf_policy_floors_enforced_everywhere`.
    fn unlock_fixture(bytes: &[u8], password: &[u8], now: u64) -> VaultResult<UnlockedVault> {
        UnlockedVault::unlock_inner(bytes, password, now, false)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sample_vault() -> UnlockedVault {
        let mut rng = SeqRandom(7);
        // Below-floor fixture via the private constructor:
        // public create/unlock/save must refuse this strength.
        let mut vault = UnlockedVault::create_with_kdf(
            b"correct horse battery",
            KdfParams::Pbkdf2 { iterations: 1_000 },
            &mut rng,
            100,
        )
        .unwrap();
        let mut e = VaultEntry::new_login("Example Bank", "roshan", "s3cret!bank", 100);
        e.url = "https://bank.example".into();
        e.totp_secret_base32 = Some("GEZDGNBVGY3TQOJQ".into());
        e.favorite = true;
        vault.add(e, 100).unwrap();
        vault
            .add(
                VaultEntry::new_login("Mail", "roshan@example.com", "s3cret!bank", 100),
                100,
            )
            .unwrap();
        vault
    }

    #[test]
    fn pbkdf2_matches_published_vectors() {
        // Widely published PBKDF2-HMAC-SHA256 vectors
        // (password / salt), cross-checked against an independent
        // implementation during development.
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32).unwrap()),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2, 32).unwrap()),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 4096, 32).unwrap()),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        // Multi-block output extends, never repeats block 1.
        let dk64 = pbkdf2_hmac_sha256(b"password", b"salt", 1, 64).unwrap();
        assert_eq!(
            &dk64[..32],
            &pbkdf2_hmac_sha256(b"password", b"salt", 1, 32).unwrap()[..]
        );
        assert_ne!(&dk64[..32], &dk64[32..]);
    }

    #[test]
    fn seal_unlock_round_trip_and_no_plaintext_leak() {
        let mut vault = sample_vault();
        let mut rng = SeqRandom(99);
        let sealed = vault.seal(&mut rng).unwrap();
        // Secrets, usernames and titles must not appear in the file.
        let as_text = String::from_utf8_lossy(&sealed);
        for needle in [
            "s3cret!bank",
            "Example Bank",
            "roshan@example.com",
            "GEZDGNBV",
        ] {
            assert!(!as_text.contains(needle), "sealed vault leaks {needle}");
        }
        let header = parse_header(&sealed).unwrap();
        assert_eq!(header.iterations, 1_000);
        assert!(header.needs_rehash(), "below default must flag rehash");
        let unlocked = unlock_fixture(&sealed, b"correct horse battery", 200).unwrap();
        assert_eq!(unlocked.entries().len(), 2);
        let bank = &unlocked.entries()[0];
        assert_eq!(bank.title, "Example Bank");
        assert_eq!(bank.secret, "s3cret!bank");
        assert!(bank.favorite);
        assert_eq!(bank.totp_secret_base32.as_deref(), Some("GEZDGNBVGY3TQOJQ"));
        // Fresh nonce per seal: same vault seals differently.
        let sealed2 = vault.seal(&mut rng).unwrap();
        assert_ne!(sealed, sealed2);
    }

    #[test]
    fn clock_rollback_entry_still_round_trips() {
        let mut vault = sample_vault();
        // Created in the future, added/updated after a rollback:
        // modified must not precede created or unlock rejects
        // the vault the app itself sealed.
        let mut e = VaultEntry::new_login("Future", "u", "s3cret!x", 10_000);
        e.modified_unix = 10_000;
        let id = vault.add(e, 100).unwrap();
        let mut updated = vault.get(id).unwrap().clone();
        updated.title = "Future 2".into();
        vault.update(updated, 50).unwrap();
        let mut rng = SeqRandom(42);
        let sealed = vault.seal(&mut rng).unwrap();
        let unlocked = unlock_fixture(&sealed, b"correct horse battery", 60).unwrap();
        assert_eq!(unlocked.get(id).unwrap().title, "Future 2");
    }

    #[test]
    fn wrong_password_and_tampering_fail_identically() {
        let mut vault = sample_vault();
        let mut rng = SeqRandom(3);
        let sealed = vault.seal(&mut rng).unwrap();
        assert_eq!(
            unlock_fixture(&sealed, b"wrong", 0).unwrap_err(),
            VaultError::WrongPasswordOrCorrupt
        );
        // Tamper ciphertext.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            unlock_fixture(&tampered, b"correct horse battery", 0).unwrap_err(),
            VaultError::WrongPasswordOrCorrupt
        );
        // Tamper KDF iterations in the header: AAD binding must
        // reject it (not derive a weaker key and "succeed").
        let mut weakened = sealed.clone();
        weakened[14] = 1; // iterations 1000 -> 769-ish low byte change
        assert_eq!(
            unlock_fixture(&weakened, b"correct horse battery", 0).unwrap_err(),
            VaultError::WrongPasswordOrCorrupt
        );
        // Structural damage is reported as malformed, not guessed.
        assert!(matches!(
            parse_header(b"not a vault at all, honestly....."),
            Err(VaultError::Malformed(_))
        ));
        let mut future = sealed.clone();
        future[9] = 99;
        assert!(matches!(
            parse_header(&future),
            Err(VaultError::Unsupported(_))
        ));
        // v1 layout claiming the Argon2id KDF id, and an unknown
        // KDF id, are both refused rather than guessed at.
        let mut argon_claim = sealed.clone();
        argon_claim[10] = 2;
        assert!(matches!(
            parse_header(&argon_claim),
            Err(VaultError::Unsupported(_))
        ));
        let mut unknown_kdf = sealed.clone();
        unknown_kdf[10] = 3;
        assert!(matches!(
            parse_header(&unknown_kdf),
            Err(VaultError::Unsupported(_))
        ));
    }

    #[test]
    fn change_password_migrates_legacy_vault_to_argon2id() {
        let mut vault = sample_vault(); // legacy PBKDF2, 1k iterations
        assert!(vault.needs_rehash());
        let mut rng = SeqRandom(42);
        vault
            .change_password(b"new master passphrase", &mut rng, 300)
            .unwrap();
        assert_eq!(vault.kdf(), KdfParams::Argon2id(Argon2Params::DEFAULT));
        assert!(!vault.needs_rehash());
        let sealed = vault.seal(&mut rng).unwrap();
        let header = parse_header(&sealed).unwrap();
        assert_eq!(header.format_version, VAULT_FORMAT_VERSION);
        assert_eq!(header.kdf_id, KDF_ARGON2ID);
        assert_eq!(header.m_cost_kib, DEFAULT_ARGON2_M_COST_KIB);
        assert_eq!(header.iterations, DEFAULT_ARGON2_T_COST);
        assert_eq!(header.p_cost, DEFAULT_ARGON2_P_COST);
        assert!(!header.needs_rehash());
        // Full-strength unlock proves the re-derived key works;
        // wrong-password rejection is covered at small parameters
        // below to keep debug-build test time sane.
        let unlocked = UnlockedVault::unlock(&sealed, b"new master passphrase", 0).unwrap();
        assert_eq!(unlocked.entries().len(), 2);
        assert_eq!(unlocked.entries()[0].secret, "s3cret!bank");
    }

    #[test]
    fn argon2id_matches_reference_vectors() {
        // Cross-checked 2026-12-16 against the reference Argon2
        // implementation via argon2-cffi `hash_secret_raw`
        // (Type.ID, version 19, no secret/AD), independent of the
        // RustCrypto crate under test.
        let cases: [(&[u8], &[u8], Argon2Params, &str); 3] = [
            (
                b"password",
                b"somesalt12345678",
                Argon2Params {
                    m_cost_kib: 4096,
                    t_cost: 3,
                    p_cost: 1,
                },
                "c79904062429dcd823d69757b85eb8ea210176d4934bb7d87b81352cb85bb30d",
            ),
            (
                b"correct horse battery",
                &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
                Argon2Params::DEFAULT,
                "aaecaeb1f79eb8019ba62c34f62fa3e15289f88ff98779ae81de07821992ff1f",
            ),
            (
                b"password",
                b"salt1234salt1234",
                Argon2Params {
                    m_cost_kib: 32,
                    t_cost: 3,
                    p_cost: 4,
                },
                "fcff5b7b4bc96a8577a865b082d47ace511fa975358bd113ba31ac4021046d67",
            ),
        ];
        for (password, salt, params, expected) in cases {
            let mut out = [0u8; 32];
            argon2id_derive(password, salt, params, &mut out).unwrap();
            assert_eq!(hex(&out), expected, "params {params:?}");
        }
        // Implausible parameters are refused before any work.
        let mut out = [0u8; 32];
        assert!(argon2id_derive(
            b"pw",
            b"somesalt12345678",
            Argon2Params {
                m_cost_kib: u32::MAX,
                t_cost: 2,
                p_cost: 1
            },
            &mut out
        )
        .is_err());
    }

    #[test]
    fn argon2_vault_round_trip_wrong_password_and_tamper() {
        let small = Argon2Params {
            m_cost_kib: 4096,
            t_cost: 3,
            p_cost: 1,
        };
        let mut rng = SeqRandom(5);
        let mut vault =
            UnlockedVault::create_with_kdf(b"master pw", KdfParams::Argon2id(small), &mut rng, 100)
                .unwrap();
        vault
            .add(
                VaultEntry::new_login("Mail", "u@example.com", "hunter2!", 100),
                100,
            )
            .unwrap();
        assert!(vault.needs_rehash(), "below-default params flag rehash");
        let sealed = vault.seal(&mut rng).unwrap();
        let header = parse_header(&sealed).unwrap();
        assert_eq!(header.kdf_id, KDF_ARGON2ID);
        assert_eq!(header.header_len, HEADER_LEN_V2);
        assert!(header.kdf_label().contains("Argon2id"));
        let unlocked = unlock_fixture(&sealed, b"master pw", 0).unwrap();
        assert_eq!(unlocked.entries()[0].secret, "hunter2!");
        assert_eq!(
            unlock_fixture(&sealed, b"wrong", 0).unwrap_err(),
            VaultError::WrongPasswordOrCorrupt
        );
        // Tamper m_cost within caps: different key + AAD mismatch.
        let mut weakened = sealed.clone();
        weakened[14] ^= 1;
        assert_eq!(
            unlock_fixture(&weakened, b"master pw", 0).unwrap_err(),
            VaultError::WrongPasswordOrCorrupt
        );
        // Tamper m_cost beyond the cap: refused as malformed
        // before any derivation (hostile-file DoS guard).
        let mut hostile = sealed.clone();
        hostile[11..15].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            parse_header(&hostile),
            Err(VaultError::Malformed(_))
        ));
        // Tamper ciphertext.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            unlock_fixture(&tampered, b"master pw", 0).unwrap_err(),
            VaultError::WrongPasswordOrCorrupt
        );
    }

    #[test]
    fn pbkdf2_vault_migrates_to_argon2id_on_unlock() {
        let mut vault = sample_vault(); // legacy PBKDF2
        let mut rng = SeqRandom(9);
        let sealed = vault.seal(&mut rng).unwrap();
        assert_eq!(
            parse_header(&sealed).unwrap().kdf_id,
            KDF_PBKDF2_HMAC_SHA256
        );
        let mut unlocked = unlock_fixture(&sealed, b"correct horse battery", 0).unwrap();
        assert!(unlocked.needs_rehash());
        // Wrong password: migration refuses and changes nothing.
        assert_eq!(
            unlocked.migrate_to_argon2id(b"wrong", &mut rng, 0),
            Err(VaultError::WrongPasswordOrCorrupt)
        );
        assert_eq!(unlocked.kdf(), KdfParams::Pbkdf2 { iterations: 1_000 });
        // Correct password: migrates, same password still unlocks.
        assert!(unlocked
            .migrate_to_argon2id(b"correct horse battery", &mut rng, 0)
            .unwrap());
        assert_eq!(unlocked.kdf(), KdfParams::Argon2id(Argon2Params::DEFAULT));
        assert!(!unlocked.needs_rehash());
        // Second migration is a no-op.
        assert!(!unlocked
            .migrate_to_argon2id(b"correct horse battery", &mut rng, 0)
            .unwrap());
        let resealed = unlocked.seal(&mut rng).unwrap();
        let header = parse_header(&resealed).unwrap();
        assert_eq!(header.kdf_id, KDF_ARGON2ID);
        let reopened = UnlockedVault::unlock(&resealed, b"correct horse battery", 0).unwrap();
        assert_eq!(reopened.entries().len(), 2);
        assert_eq!(reopened.entries()[0].secret, "s3cret!bank");
    }

    #[test]
    fn create_defaults_to_argon2id_and_ct_eq() {
        let mut rng = SeqRandom(1);
        let vault = UnlockedVault::create(b"master pw", &mut rng, 0).unwrap();
        assert_eq!(vault.kdf(), KdfParams::Argon2id(Argon2Params::DEFAULT));
        assert!(!vault.needs_rehash());
        assert!(ct_eq(b"same secret", b"same secret"));
        assert!(!ct_eq(b"same secret", b"same secreu"));
        assert!(!ct_eq(b"short", b"shorter"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn entry_crud_search_health_and_autolock() {
        let mut vault = sample_vault();
        assert_eq!(vault.search("bank").len(), 1);
        assert_eq!(vault.search("ROSHAN@").len(), 1);
        assert_eq!(vault.search("").len(), 2);
        // Both sample entries share a secret: reuse must surface.
        assert_eq!(vault.reused_secret_groups().len(), 1);
        let health = vault.health(100 + 400 * 24 * 3600);
        assert_eq!(health.total, 2);
        assert_eq!(health.reused_secret_entries, 2);
        assert_eq!(health.logins_without_totp, 1);
        assert_eq!(health.stale_entries, 2);
        // Update preserves created, bumps modified.
        let mut edited = vault.entries()[0].clone();
        edited.secret = "a much better passphrase!".into();
        vault.update(edited, 500).unwrap();
        assert_eq!(vault.entries()[0].created_unix, 100);
        assert_eq!(vault.entries()[0].modified_unix, 500);
        assert!(vault.reused_secret_groups().is_empty());
        // Remove + auto-lock accounting.
        let id = vault.entries()[1].id;
        assert!(vault.remove(id, 600));
        assert!(!vault.remove(id, 600));
        vault.auto_lock_secs = 60;
        vault.touch(1_000);
        assert_eq!(vault.auto_lock_remaining(1_030), Some(30));
        assert!(!vault.should_auto_lock(1_030));
        assert!(vault.should_auto_lock(1_060));
        vault.auto_lock_secs = 0;
        assert_eq!(vault.auto_lock_remaining(9_999), None);
        // Validation: empty title and secret-carrying passkey refs.
        assert!(vault
            .add(VaultEntry::new_login(" ", "u", "p", 0), 0)
            .is_err());
        let mut pk = VaultEntry::new_login("Passkey", "", "should-not-be-here", 0);
        pk.kind = EntryKind::PasskeyReference;
        assert!(vault.add(pk, 0).is_err());
    }

    #[test]
    fn generator_classes_length_and_entropy() {
        let mut rng = SeqRandom(11);
        let opts = GeneratorOptions::default();
        let pw = generate_password(&opts, &mut rng).unwrap();
        assert_eq!(pw.len(), 20);
        assert!(pw.chars().any(|c| c.is_lowercase()));
        assert!(pw.chars().any(|c| c.is_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| !c.is_alphanumeric()));
        assert!(generator_entropy_bits(&opts) > 120.0);
        let digits_only = GeneratorOptions {
            length: 8,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
            avoid_ambiguous: true,
        };
        let pin = generate_password(&digits_only, &mut rng).unwrap();
        assert!(pin
            .chars()
            .all(|c| c.is_ascii_digit() && c != '0' && c != '1'));
        assert!(generate_password(&GeneratorOptions { length: 2, ..opts }, &mut rng).is_err());
        assert!(generate_password(&GeneratorOptions { length: 7, ..opts }, &mut rng).is_err());
        // OS RNG path also works end to end.
        let real = generate_password(&opts, &mut OsRandom).unwrap();
        assert_eq!(real.len(), 20);
    }

    #[test]
    fn strength_estimator_flags_common_and_weak() {
        assert_eq!(estimate_strength("password1").score, 0);
        assert!(estimate_strength("abc").score <= 1);
        assert!(estimate_strength("Tr0ub4dor&3xtra-long").score >= 3);
        assert!(estimate_strength("correct horse battery staple").score >= 2);
    }

    #[test]
    fn csv_import_maps_columns_and_counts_skips() {
        let csv = "name,url,username,password,notes\n\
                   Example Bank,https://bank.example,roshan,\"p@ss,word\",\"main \"\"checking\"\"\"\n\
                   Mail,https://mail.example,roshan@example.com,hunter2,\n\
                   Broken Row,,,,\n";
        let report = import_csv(csv, 100).unwrap();
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.skipped_rows, 1);
        assert_eq!(report.entries[0].secret, "p@ss,word");
        assert_eq!(report.entries[0].notes, "main \"checking\"");
        assert!(import_csv("foo,bar\n1,2\n", 0).is_err());
        assert!(import_csv("", 0).is_err());
    }

    #[test]
    fn hostile_vault_inputs_fail_closed() {
        // Short master passwords refused at create/change.
        let mut rng = SeqRandom(11);
        assert!(UnlockedVault::create(b"short", &mut rng, 0).is_err());
        assert!(UnlockedVault::create(&vec![b'x'; 5000], &mut rng, 0).is_err());
        // Entry validation: dangerous URL schemes, bad TOTP.
        let mut vault = sample_vault();
        for url in [
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
        ] {
            let mut e = VaultEntry::new_login("T", "u", "secret123", 100);
            e.url = url.into();
            assert!(vault.add(e, 100).is_err(), "{url}");
        }
        let mut e = VaultEntry::new_login("T", "u", "secret123", 100);
        e.totp_secret_base32 = Some("not!base32".into());
        assert!(vault.add(e, 100).is_err());
        // Repeated-character and leet-common passwords score 0.
        assert_eq!(estimate_strength("aaaaaaaaaaaaaaaaaaaa").score, 0);
        assert_eq!(estimate_strength("P@ssw0rd123").score, 0);
        assert_eq!(estimate_strength("zyxwvutsrqponmlk").score <= 2, true);
        // CSV: password whitespace preserved, BOM handled,
        // duplicate header refused, malformed quote skipped.
        let csv = "\u{feff}name,username,password,url\nBank,u,\"  spaced pw  \",https://example.com\nBad,u,\"unterminated,https://x.example\n";
        let report = import_csv(csv, 100).unwrap();
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].secret, "  spaced pw  ");
        assert_eq!(report.skipped_rows, 1);
        assert!(import_csv("name,password,password\nA,x,y\n", 0).is_err());
        // Mutation/truncation of a sealed vault never panics and
        // never unlocks.
        let mut rng = SeqRandom(21);
        let sealed = vault.seal(&mut rng).unwrap();
        for cut in 0..sealed.len() {
            assert!(unlock_fixture(&sealed[..cut], b"correct horse battery", 0).is_err());
        }
        for i in (0..sealed.len()).step_by(7) {
            let mut mutated = sealed.clone();
            mutated[i] ^= 0xff;
            assert!(
                unlock_fixture(&mutated, b"correct horse battery", 0).is_err(),
                "byte {i}"
            );
        }
        // PBKDF2 direct call with hostile params is refused,
        // never silently clamped/truncated into a weaker key.
        assert!(pbkdf2_hmac_sha256(b"pw", b"salt", 0, 32).is_err());
        assert!(pbkdf2_hmac_sha256(b"pw", b"salt", MAX_ITERATIONS + 1, 32).is_err());
        assert!(pbkdf2_hmac_sha256(b"pw", b"salt", 2, 10_000).is_err());
        assert!(pbkdf2_hmac_sha256(b"pw", b"salt", 2, 0).is_err());
        assert!(pbkdf2_hmac_sha256(b"", b"salt", 2, 32).is_err());
        assert!(pbkdf2_hmac_sha256(b"pw", b"", 2, 32).is_err());
    }

    #[test]
    fn save_and_load_sealed_file() {
        let mut setup_rng = SeqRandom(5);
        let mut vault = UnlockedVault::create(b"master pw", &mut setup_rng, 100).unwrap();
        let mut rng = SeqRandom(5);
        let sealed = vault.seal(&mut rng).unwrap();
        let dir = std::env::temp_dir().join(format!("crabby-vault-test-{}", std::process::id()));
        let path = dir.join("vault.crabvault");
        save_sealed(&path, &sealed).unwrap();
        let loaded = load_sealed(&path).unwrap();
        assert_eq!(loaded, sealed);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "vault file must be owner-only");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_sealed_planted_temp_symlink_not_followed() {
        let mut setup_rng = SeqRandom(7);
        let mut vault = UnlockedVault::create(b"master pw", &mut setup_rng, 100).unwrap();
        let mut rng = SeqRandom(7);
        let sealed = vault.seal(&mut rng).unwrap();
        let dir =
            std::env::temp_dir().join(format!("crabby-vault-tmp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"important").unwrap();
        // The old writer's predictable temp name, planted as a
        // symlink to the victim.
        std::os::unix::fs::symlink(&victim, dir.join("vault.crabvault.tmp")).unwrap();
        let path = dir.join("vault.crabvault");
        save_sealed(&path, &sealed).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"important");
        let md = std::fs::symlink_metadata(&path).unwrap();
        assert!(md.is_file() && !md.file_type().is_symlink());
        assert_eq!(load_sealed(&path).unwrap(), sealed);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn kdf_policy_floors_enforced_on_create_unlock_and_save() {
        let mut rng = SeqRandom(13);
        // Create: below-floor PBKDF2 / Argon2id refused, not clamped.
        assert!(matches!(
            UnlockedVault::create_with_iterations(
                b"master pw",
                MIN_PBKDF2_ITERATIONS - 1,
                &mut rng,
                0
            ),
            Err(VaultError::Validation(_))
        ));
        assert!(UnlockedVault::create_with_iterations(b"master pw", 1, &mut rng, 0).is_err());
        for weak in [
            Argon2Params {
                m_cost_kib: 8,
                t_cost: 2,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: MIN_ARGON2_M_COST_KIB - 1,
                t_cost: 2,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: MIN_ARGON2_M_COST_KIB,
                t_cost: 1,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: u32::MAX,
                t_cost: 2,
                p_cost: 1,
            },
        ] {
            assert!(
                UnlockedVault::create_with_argon2_params(b"master pw", weak, &mut rng, 0).is_err(),
                "weak params {weak:?} must be refused at create"
            );
        }
        // Stored downgrade: a below-floor sealed fixture parses
        // (so the UI can say why) but public unlock refuses it
        // before derivation, with the policy named.
        let mut weak_vault = sample_vault(); // PBKDF2, 1_000 iterations
        let weak_sealed = weak_vault.seal(&mut rng).unwrap();
        let header = parse_header(&weak_sealed).unwrap();
        assert!(header.needs_rehash());
        match UnlockedVault::unlock(&weak_sealed, b"correct horse battery", 0) {
            Err(VaultError::Malformed(m)) => {
                assert!(m.contains("below the minimum KDF policy"), "{m}")
            }
            other => panic!("below-floor unlock must be refused, got {other:?}"),
        }
        // Tampering a stored header down to 1 iteration is the
        // same refusal (not a weak derivation, not a guess).
        let mut downgraded = weak_sealed.clone();
        downgraded[11..15].copy_from_slice(&1u32.to_be_bytes());
        assert!(matches!(
            UnlockedVault::unlock(&downgraded, b"correct horse battery", 0),
            Err(VaultError::Malformed(_))
        ));
        // Save: below-floor sealed bytes never replace a file.
        let dir = std::env::temp_dir().join(format!("crabby-vault-policy-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("v.bin");
        std::fs::write(&path, b"original").unwrap();
        assert!(save_sealed(&path, &weak_sealed).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        let _ = std::fs::remove_dir_all(&dir);
        // Argon2id stored below floor (small-memory fixture):
        // unlock and save both refuse.
        let small = Argon2Params {
            m_cost_kib: 4096,
            t_cost: 3,
            p_cost: 1,
        };
        let mut small_vault =
            UnlockedVault::create_with_kdf(b"master pw", KdfParams::Argon2id(small), &mut rng, 0)
                .unwrap();
        let small_sealed = small_vault.seal(&mut rng).unwrap();
        assert!(matches!(
            UnlockedVault::unlock(&small_sealed, b"master pw", 0),
            Err(VaultError::Malformed(_))
        ));
        // At-floor legacy PBKDF2 still unlocks (and migrates):
        // the floor is a floor, not a format break.
        let mut legacy =
            UnlockedVault::create_with_iterations(b"master pw", MIN_PBKDF2_ITERATIONS, &mut rng, 0)
                .unwrap();
        legacy
            .add(VaultEntry::new_login("Mail", "u", "hunter2!", 0), 0)
            .unwrap();
        let legacy_sealed = legacy.seal(&mut rng).unwrap();
        let mut reopened = UnlockedVault::unlock(&legacy_sealed, b"master pw", 0).unwrap();
        assert!(reopened.needs_rehash());
        assert!(reopened
            .migrate_to_argon2id(b"master pw", &mut rng, 0)
            .unwrap());
        assert!(!reopened.needs_rehash());
        // Salt policy: short salt / empty password refused by
        // the Argon2id entry point; a tampered salt-length byte
        // is malformed.
        let mut out = [0u8; 32];
        assert!(argon2id_derive(b"password", b"short", Argon2Params::DEFAULT, &mut out).is_err());
        assert!(
            argon2id_derive(b"", b"somesalt12345678", Argon2Params::DEFAULT, &mut out).is_err()
        );
        let mut bad_salt = legacy_sealed.clone();
        bad_salt[15] = 8; // v1 salt-length byte
        assert!(matches!(
            parse_header(&bad_salt),
            Err(VaultError::Malformed(_))
        ));
    }

    #[test]
    fn csv_newline_stuffed_input_does_not_allocate_per_line() {
        // 4 MiB of newlines: the multiline-quote scan must be
        // streaming; this returns the ordinary empty/header
        // error quickly instead of collecting millions of line
        // slices. (Behavioral assertion; the allocation bound
        // is by construction in import_csv.)
        let stuffed = "\n".repeat(4 * 1024 * 1024);
        assert!(import_csv(&stuffed, 0).is_err());
        let mut with_header = String::from("name,password\n");
        with_header.push_str(&"\n".repeat(1024 * 1024));
        with_header.push_str("site,hunter2\n");
        let report = import_csv(&with_header, 0).unwrap();
        assert_eq!(report.entries.len(), 1);
    }

    #[test]
    fn totp_params_schema_v1_compat_and_v2_strict() {
        // Legacy secret-only entry (the landed headless format):
        // serializes as payload v1, byte-for-byte the old layout,
        // and parses back with explicit default parameters.
        let mut legacy = VaultEntry::new_login("Bank", "user", "pw", 100);
        legacy.id = 1;
        legacy.totp_secret_base32 = Some("GEZDGNBVGY3TQOJQ".into());
        let v1 = serialize_entries(std::slice::from_ref(&legacy), 2);
        assert_eq!(v1[0], PLAINTEXT_VERSION);
        let (parsed, _) = deserialize_entries(&v1).unwrap();
        assert_eq!(parsed[0].totp_params, Some(TotpParams::DEFAULT));
        assert_eq!(parsed[0].effective_totp_params(), Some(TotpParams::DEFAULT));
        // Re-sealing the parsed entry stays v1 (no format churn
        // for vaults that do not use non-default parameters).
        assert_eq!(serialize_entries(&parsed, 2), v1);

        // Non-default parameters force payload v2 with the
        // versioned block and round-trip exactly.
        let params = TotpParams {
            algorithm: crate::totp::TotpAlgorithm::Sha256,
            digits: 8,
            period_secs: 60,
        };
        let mut entry = legacy.clone();
        entry.totp_params = Some(params);
        let v2 = serialize_entries(std::slice::from_ref(&entry), 2);
        assert_eq!(v2[0], PLAINTEXT_VERSION_TOTP_PARAMS);
        // Block is the last 7 bytes: schema, algorithm, digits,
        // period (u32 BE).
        assert_eq!(
            &v2[v2.len() - TOTP_PARAMS_BLOCK_LEN..],
            &[1, 2, 8, 0, 0, 0, 60]
        );
        let (parsed, _) = deserialize_entries(&v2).unwrap();
        assert_eq!(parsed[0].totp_params, Some(params));

        // Strict parsing: unknown schema version / algorithm id,
        // out-of-range digits/period, a truncated block, and
        // trailing bytes all fail closed — never defaulted.
        let block = v2.len() - TOTP_PARAMS_BLOCK_LEN;
        for (offset, value) in [
            (block, 2u8),   // schema version
            (block + 1, 9), // algorithm id
            (block + 2, 5), // digits below range
            (block + 2, 9), // digits above range
            (block + 6, 0), // period 60 -> 0 via low byte... see below
        ] {
            let mut bad = v2.clone();
            bad[offset] = value;
            if offset == block + 6 {
                bad[block + 3..block + 7].copy_from_slice(&0u32.to_be_bytes());
            }
            assert!(
                deserialize_entries(&bad).is_err(),
                "offset {offset} value {value} must fail closed"
            );
        }
        let mut bad_period = v2.clone();
        bad_period[block + 3..block + 7].copy_from_slice(&3601u32.to_be_bytes());
        assert!(deserialize_entries(&bad_period).is_err());
        assert!(deserialize_entries(&v2[..v2.len() - 1]).is_err());
        let mut trailing = v2.clone();
        trailing.push(0);
        assert!(deserialize_entries(&trailing).is_err());
        // Unknown payload version is Unsupported, not guessed.
        let mut future = v2.clone();
        future[0] = 3;
        assert!(matches!(
            deserialize_entries(&future),
            Err(VaultError::Unsupported(_))
        ));

        // Validation: parameters without a secret, and
        // out-of-range parameters, are refused at add/seal time.
        let mut orphan = VaultEntry::new_login("Bank", "user", "pw", 100);
        orphan.totp_params = Some(params);
        assert!(orphan.validate().is_err());
        let mut bad = legacy.clone();
        bad.totp_params = Some(TotpParams {
            digits: 5,
            ..TotpParams::DEFAULT
        });
        assert!(bad.validate().is_err());
        bad.totp_params = Some(TotpParams {
            period_secs: 0,
            ..TotpParams::DEFAULT
        });
        assert!(bad.validate().is_err());
    }

    #[test]
    fn totp_params_survive_seal_unlock_and_legacy_vault_migrates() {
        // Non-default params through the real seal/unlock path.
        let mut vault = sample_vault();
        let mut e = VaultEntry::new_login("Issuer", "user", "pw", 100);
        e.totp_secret_base32 = Some("GEZDGNBVGY3TQOJQ".into());
        e.totp_params = Some(TotpParams {
            algorithm: crate::totp::TotpAlgorithm::Sha512,
            digits: 7,
            period_secs: 45,
        });
        let id = vault.add(e, 100).unwrap();
        let mut rng = SeqRandom(11);
        let sealed = vault.seal(&mut rng).unwrap();
        let unlocked = unlock_fixture(&sealed, b"correct horse battery", 200).unwrap();
        assert_eq!(
            unlocked.get(id).unwrap().totp_params,
            Some(TotpParams {
                algorithm: crate::totp::TotpAlgorithm::Sha512,
                digits: 7,
                period_secs: 45,
            })
        );
        // The pre-existing secret-only entry reads as defaults.
        assert_eq!(unlocked.entries()[0].totp_params, Some(TotpParams::DEFAULT));
    }

    // ---- inter-process lock + hostile save/load regressions ----

    /// Unique test dir under the workspace (not /tmp).
    fn vault_test_dir(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target-lock/vault-test-tmp")
            .join(format!("{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sealed_fixture() -> Vec<u8> {
        let mut rng = SeqRandom(5);
        let mut vault = UnlockedVault::create(b"master pw", &mut rng, 100).unwrap();
        vault
            .add(VaultEntry::new_login("Mail", "u", "hunter2!", 100), 100)
            .unwrap();
        vault.seal(&mut rng).unwrap()
    }

    #[test]
    fn vault_lock_contention_release_and_save_under_lock() {
        let dir = vault_test_dir("lock-contention");
        let path = dir.join("vault.crabvault");
        let sealed = sealed_fixture();
        let lock = acquire_vault_lock(&path).unwrap();
        assert_eq!(lock.vault_path(), path.as_path());
        // Second acquisition (as another process would attempt)
        // is refused while held, with a clear error.
        let err = acquire_vault_lock_with_timeout(&path, std::time::Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert!(err.contains("locked by another process"), "{err}");
        // Plain save_sealed (no session lock of its own) must
        // not clobber while the session lock is held: it waits,
        // then succeeds once the holder releases.
        let (tx, rx) = std::sync::mpsc::channel();
        let save_path = path.clone();
        let save_sealed_bytes = sealed.clone();
        let saver = std::thread::spawn(move || {
            let r = save_sealed(&save_path, &save_sealed_bytes);
            let _ = tx.send(r.map_err(|e| e.to_string()));
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "save_sealed must wait for the session lock, not write through it"
        );
        // Save under the held lock works and roundtrips.
        save_sealed_locked(&path, &sealed, &lock).unwrap();
        assert_eq!(load_sealed(&path).unwrap(), sealed);
        // A lock for a different path proves nothing here.
        let other = dir.join("other.crabvault");
        assert!(save_sealed_locked(&other, &sealed, &lock).is_err());
        drop(lock);
        // The waiting saver now completes; lock file remains
        // (never deleted) but is immediately re-acquirable —
        // a leftover lock file is not a stale lock.
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .unwrap()
            .unwrap();
        saver.join().unwrap();
        assert!(vault_lock_path(&path).exists());
        let lock2 = acquire_vault_lock_with_timeout(&path, std::time::Duration::ZERO).unwrap();
        drop(lock2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn vault_lock_refuses_symlink_fifo_dir_and_hardlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = vault_test_dir("lock-hostile");
        let path = dir.join("vault.crabvault");
        let lock_path = vault_lock_path(&path);
        // Symlink lock -> victim: refused, victim untouched.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"important").unwrap();
        std::os::unix::fs::symlink(&victim, &lock_path).unwrap();
        assert!(acquire_vault_lock_with_timeout(&path, std::time::Duration::ZERO).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"important");
        std::fs::remove_file(&lock_path).unwrap();
        // FIFO lock: refused without blocking.
        assert!(std::process::Command::new("mkfifo")
            .arg(&lock_path)
            .status()
            .unwrap()
            .success());
        assert!(acquire_vault_lock_with_timeout(&path, std::time::Duration::ZERO).is_err());
        std::fs::remove_file(&lock_path).unwrap();
        // Directory at the lock path: refused.
        std::fs::create_dir(&lock_path).unwrap();
        assert!(acquire_vault_lock_with_timeout(&path, std::time::Duration::ZERO).is_err());
        std::fs::remove_dir(&lock_path).unwrap();
        // Hardlinked lock file: refused.
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::hard_link(&lock_path, dir.join("alias")).unwrap();
        assert!(acquire_vault_lock_with_timeout(&path, std::time::Duration::ZERO).is_err());
        std::fs::remove_file(dir.join("alias")).unwrap();
        // Pre-existing group/other-readable lock file is
        // tightened to 0600, not silently used as-is.
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let lock = acquire_vault_lock_with_timeout(&path, std::time::Duration::ZERO).unwrap();
        assert_eq!(
            std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(lock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_unlock_session_lock_excludes_second_process() {
        let dir = vault_test_dir("session");
        let path = dir.join("vault.crabvault");
        let mut rng = SeqRandom(9);
        let (mut vault, lock) = create_vault_file(&path, b"master pw", &mut rng, 100).unwrap();
        // Add-entry save under the session lock.
        let id = vault
            .add_entry_and_save_locked(
                VaultEntry::new_login("Mail", "u", "hunter2!", 100),
                100,
                &path,
                &lock,
                &mut rng,
            )
            .unwrap();
        // A second unlock-for-edit while the session is held
        // fails closed instead of racing the first.
        let err =
            unlock_vault_file_with_timeout(&path, b"master pw", 100, std::time::Duration::ZERO)
                .unwrap_err()
                .to_string();
        assert!(err.contains("locked by another process"), "{err}");
        // Read-only snapshot still works under the session lock.
        assert!(load_sealed(&path).is_ok());
        // Create over an existing vault is refused.
        assert!(create_vault_file(&path, b"master pw", &mut rng, 100).is_err());
        drop(lock);
        vault.lock();
        // After release, unlock sees the saved entry.
        let (reopened, lock2) = unlock_vault_file(&path, b"master pw", 200).unwrap();
        assert_eq!(reopened.entries().len(), 1);
        assert_eq!(reopened.entries()[0].id, id);
        drop(lock2);
        // Wrong password: error, and the lock is released with
        // the failed attempt (next unlock is not blocked).
        assert!(unlock_vault_file(&path, b"wrong password", 200).is_err());
        let (_v, lock3) =
            unlock_vault_file_with_timeout(&path, b"master pw", 200, std::time::Duration::ZERO)
                .unwrap();
        drop(lock3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_and_load_refuse_hostile_targets_and_parents() {
        use std::os::unix::fs::PermissionsExt;
        let dir = vault_test_dir("hostile-targets");
        let sealed = sealed_fixture();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"important").unwrap();
        // Symlink target: save refuses (does not silently
        // replace the link), victim untouched; load refuses.
        let path = dir.join("vault.crabvault");
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        assert!(save_sealed(&path, &sealed).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"important");
        assert!(load_sealed(&path).is_err());
        std::fs::remove_file(&path).unwrap();
        // Group/other-readable vault: load and save both refuse
        // until chmod 600.
        save_sealed(&path, &sealed).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_sealed(&path).unwrap_err().to_string();
        assert!(err.contains("group/other-accessible"), "{err}");
        assert!(save_sealed(&path, &sealed).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_sealed(&path).unwrap(), sealed);
        // Hardlinked vault: load and save refuse.
        std::fs::hard_link(&path, dir.join("alias")).unwrap();
        assert!(load_sealed(&path).is_err());
        assert!(save_sealed(&path, &sealed).is_err());
        std::fs::remove_file(dir.join("alias")).unwrap();
        // FIFO vault: load refuses without hanging.
        let fifo = dir.join("fifo.crabvault");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert!(load_sealed(&fifo).is_err());
        // Symlinked parent component: refused, nothing written
        // through it.
        let real = dir.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(save_sealed(&link.join("vault.crabvault"), &sealed).is_err());
        assert!(!real.join("vault.crabvault").exists());
        assert!(load_sealed(&link.join("vault.crabvault")).is_err());
        // Other-writable parent: refused. (Group-writable is
        // allowed: umask 002 + user-private group is standard.)
        let open_dir = dir.join("open");
        std::fs::create_dir(&open_dir).unwrap();
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(save_sealed(&open_dir.join("vault.crabvault"), &sealed).is_err());
        assert!(!open_dir.join("vault.crabvault").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_and_load_refuse_truncated_or_garbage_sealed_bytes() {
        let dir = vault_test_dir("truncated");
        let path = dir.join("vault.crabvault");
        let sealed = sealed_fixture();
        save_sealed(&path, &sealed).unwrap();
        // Header-valid but payload-truncated bytes (header +
        // tag only) must not replace the good vault.
        let header = parse_header(&sealed).unwrap();
        let truncated = &sealed[..header.header_len + 16];
        assert!(save_sealed(&path, truncated).is_err());
        assert_eq!(load_sealed(&path).unwrap(), sealed);
        // Garbage at the vault path: load refuses structurally
        // instead of handing callers bytes that look sealed.
        let garbage = dir.join("garbage.crabvault");
        std::fs::write(&garbage, b"not a vault at all, honestly").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&garbage, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(load_sealed(&garbage).is_err());
        // No temp files left behind by refused saves.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_entry_and_save_locked_rolls_back_on_save_failure() {
        let dir = vault_test_dir("rollback");
        // Vault path is a directory: the save must refuse, and
        // the in-memory entry must be rolled back so memory
        // matches disk.
        let path = dir.join("vault.crabvault");
        std::fs::create_dir(&path).unwrap();
        let lock = acquire_vault_lock(&path).unwrap();
        let mut rng = SeqRandom(3);
        let mut vault = UnlockedVault::create(b"master pw", &mut rng, 100).unwrap();
        let err = vault
            .add_entry_and_save_locked(
                VaultEntry::new_login("Mail", "u", "hunter2!", 100),
                100,
                &path,
                &lock,
                &mut rng,
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a regular file"), "{err}");
        assert!(vault.entries().is_empty());
        drop(lock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof25_kdf_policy_rejects_above_caps_and_zero_header_material() {
        assert!(KdfParams::Pbkdf2 {
            iterations: MAX_ITERATIONS + 1
        }
        .validate_policy()
        .is_err());
        for params in [
            Argon2Params {
                m_cost_kib: MAX_ARGON2_M_COST_KIB + 1,
                t_cost: 2,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
                t_cost: MAX_ARGON2_T_COST + 1,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
                t_cost: 2,
                p_cost: MAX_ARGON2_P_COST + 1,
            },
        ] {
            assert!(params.validate_policy().is_err(), "{params:?}");
            assert!(KdfParams::Argon2id(params).validate_policy().is_err());
        }
        // All-zero salt/nonce can never come from fill_nonzero;
        // a header carrying them is forged/broken, not ready.
        let header = |salt: [u8; SALT_LEN], nonce: [u8; NONCE_LEN]| {
            let mut b = Vec::new();
            b.extend_from_slice(VAULT_MAGIC);
            b.push(VAULT_FORMAT_VERSION);
            b.push(KDF_ARGON2ID);
            b.extend_from_slice(&DEFAULT_ARGON2_M_COST_KIB.to_be_bytes());
            b.extend_from_slice(&DEFAULT_ARGON2_T_COST.to_be_bytes());
            b.extend_from_slice(&DEFAULT_ARGON2_P_COST.to_be_bytes());
            b.push(SALT_LEN as u8);
            b.extend_from_slice(&salt);
            b.extend_from_slice(&nonce);
            b.extend_from_slice(&[7u8; 16]);
            b
        };
        assert!(parse_header(&header([0; SALT_LEN], [1; NONCE_LEN])).is_err());
        assert!(parse_header(&header([1; SALT_LEN], [0; NONCE_LEN])).is_err());
        assert!(parse_header(&header([1; SALT_LEN], [1; NONCE_LEN])).is_ok());
    }

    #[test]
    fn proof25_entry_url_and_invisible_title_rejected() {
        for url in [
            "https://",
            "https:///path",
            "https://?x=1",
            "https://#frag",
            "https://bank.example@evil.example/",
            "https://evil.example\\@bank.example/",
            "https://evil.example:99999/",
            "https://evil.example:abc/",
            "https://evil.example:/",
        ] {
            let mut e = VaultEntry::new_login("Bank", "user", "secret", 100);
            e.url = url.into();
            assert!(e.validate().is_err(), "url {url:?} must be rejected");
        }
        for url in [
            "https://example.com/path?next=@bank",
            "https://example.com:8443/login",
            "http://localhost:8080/",
            "https://sub.example.co.uk",
        ] {
            let mut e = VaultEntry::new_login("Bank", "user", "secret", 100);
            e.url = url.into();
            assert!(e.validate().is_ok(), "url {url:?} must stay valid");
        }
        for (title, username) in [
            ("Bank\u{2066}", "user"),
            ("Bank", "user\u{00ad}"),
            ("Bank\u{e0062}", "user"),
            ("Bank", "user\u{061c}"),
        ] {
            let e = VaultEntry::new_login(title, username, "secret", 100);
            assert!(e.validate().is_err(), "{title:?}/{username:?}");
        }
    }

    #[test]
    fn proof26_future_touch_and_keyboard_walk_and_migrate_wrong_password() {
        // A future-dated activity stamp (clock jumped forward,
        // then corrected) must not disable auto-lock until that
        // future date: fail closed instead.
        let mut vault = sample_vault();
        vault.auto_lock_secs = 60;
        vault.touch(1_000);
        vault.touch(9_999_999);
        assert_eq!(vault.auto_lock_remaining(1_030), Some(0));
        assert!(vault.should_auto_lock(1_030));
        // Keyboard walks are not strong however many classes
        // they span.
        for pw in [
            "1Qaz2Wsx3Edc!",
            "zxcvbnm12345",
            "asdfghjkl123",
            "Qazwsxedcrfv1!",
        ] {
            assert!(estimate_strength(pw).score <= 1, "{pw}");
        }
        assert!(estimate_strength("correct horse battery staple").score >= 2);
        // Migration on an already-current vault still verifies
        // the password: Ok(false) must not bless a wrong one.
        let mut rng = SeqRandom(21);
        let mut current = UnlockedVault::create(b"master pw", &mut rng, 0).unwrap();
        assert!(!current.needs_rehash());
        assert_eq!(
            current.migrate_to_argon2id(b"wrong", &mut rng, 0),
            Err(VaultError::WrongPasswordOrCorrupt)
        );
        assert!(!current
            .migrate_to_argon2id(b"master pw", &mut rng, 0)
            .unwrap());
    }

    #[test]
    fn proof25_generator_entropy_and_csv_totp_column_not_false_ready() {
        let pin = GeneratorOptions {
            length: 4,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
            avoid_ambiguous: false,
        };
        assert_eq!(generator_entropy_bits(&pin), 0.0);
        let short = GeneratorOptions {
            length: 7,
            ..GeneratorOptions::default()
        };
        assert_eq!(generator_entropy_bits(&short), 0.0);
        let ok = GeneratorOptions {
            length: 8,
            ..GeneratorOptions::default()
        };
        assert!(generator_entropy_bits(&ok) > 0.0);
        // A TOTP column must not be silently dropped on import:
        // the user would believe 2FA migrated when it did not.
        for col in ["totp", "otp", "2fa", "one_time_password"] {
            let csv = format!("name,username,password,{col}\nBank,user,pw,GEZDGNBV\n");
            assert!(import_csv(&csv, 100).is_err(), "column {col}");
        }
        assert!(import_csv("name,username,password\nBank,user,pw\n", 100).is_ok());
    }

    #[test]
    fn proof29_url_identity_csv_strength_health_wipe() {
        // Bracketed host must be a real IPv6 literal; port canonical.
        for url in [
            "https://[not-an-ip]/",
            "https://[:::]/",
            "https://[999.999.999.999]/",
            "https://[::1%25eth0]/",
            "https://bank.example:+443/",
            "https://bank.example:443x/",
        ] {
            let mut e = VaultEntry::new_login("Bank", "alice", "pw", 100);
            e.url = url.into();
            assert!(e.validate().is_err(), "{url}");
        }
        let mut e = VaultEntry::new_login("Bank", "alice", "pw", 100);
        e.url = "https://[::1]:8443/".into();
        assert!(e.validate().is_ok());
        // Title/username are TOTP binding identity: padding must not
        // mint a look-alike entry that later fails enrollment.
        for (t, u) in [
            (" Bank", "alice"),
            ("Bank ", "alice"),
            ("Bank", " alice"),
            ("Bank", "alice "),
            ("Bank\u{00a0}", "alice"),
            ("Bank", "\u{00a0}alice"),
        ] {
            assert!(
                VaultEntry::new_login(t, u, "pw", 100).validate().is_err(),
                "{t:?}/{u:?}"
            );
        }
        // Credential columns under variant names must not vanish.
        for col in [
            "totp secret",
            "2fa_secret",
            "authenticator_key",
            "recovery_codes",
            "backup codes",
            "private_key",
            "seed_phrase",
            "otp seed",
        ] {
            let csv = format!("name,username,password,{col}\nBank,user,pw,GEZDGNBV\n");
            assert!(import_csv(&csv, 100).is_err(), "column {col}");
        }
        // Duplicate identity rows: second must be skipped, not imported
        // as an ambiguous twin.
        let report = import_csv(
            "name,username,password,url\nBank,alice,pw1,https://bank.example\nBank,alice,pw2,https://bank.example\nMail,alice,pw3,\n", 100).unwrap();
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.skipped_rows, 1);
        // Repeated pattern with period > 8 is still a pattern.
        assert!(estimate_strength("abcdefghijabcdefghijabcdefghij").score <= 1);
        assert!(estimate_strength("Xk9!mQ2$vL8#Xk9!mQ2$vL8#Xk9!mQ2$vL8#").score <= 1);
        // Future-dated modified must not evade stale forever.
        let mut vault = sample_vault();
        vault.entries[0].modified_unix = 9_999_999_999;
        vault.entries[1].modified_unix = 1_700_000_000;
        assert_eq!(vault.health(1_700_000_000).stale_entries, 1);
        // Notes can hold secrets; wipe must clear them too.
        let mut e = VaultEntry::new_login("Bank", "alice", "pw", 100);
        e.notes = "recovery code 1234".into();
        e.wipe_secrets();
        assert!(e.notes.is_empty());
        assert!(e.secret.is_empty());
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    #[test]
    fn proof87_entry_extended_format_and_kind_coherence() {
        for bad in [
            "Ba\u{034f}nk",
            "Bank\u{3164}",
            "Bank\u{2800}",
            "Bank\u{ffa0}",
        ] {
            let entry = VaultEntry::new_login(bad, "alice", "pw", 100);
            assert!(entry.validate().is_err(), "{bad:?}");
        }
        // Passkey references carry no secret/TOTP/URL login state.
        let mut passkey = VaultEntry::new_login("Bank", "alice", "", 100);
        passkey.kind = EntryKind::PasskeyReference;
        passkey.totp_secret_base32 = Some(crate::totp::base32_encode(b"12345678901234567890"));
        assert!(passkey.validate().is_err());
        // Secure notes are not login/TOTP carriers either.
        let mut note = VaultEntry::new_login("Note", "", "body", 100);
        note.kind = EntryKind::SecureNote;
        note.totp_secret_base32 = Some(crate::totp::base32_encode(b"12345678901234567890"));
        assert!(note.validate().is_err());
    }

    #[test]
    fn proof87_url_host_spoof_shapes_refused() {
        for url in [
            "https://bank_example.com/",
            "https://b\u{0430}nk.example/",
            "https://0x7f.1/",
            "https://0177.0.0.1/",
            "https://127.1/",
            "https://2130706433/",
        ] {
            let mut entry = VaultEntry::new_login("Bank", "alice", "pw", 100);
            entry.url = url.into();
            assert!(entry.validate().is_err(), "{url}");
        }
        let mut entry = VaultEntry::new_login("Bank", "alice", "pw", 100);
        entry.url = "https://bank.example:8443/login".into();
        assert!(entry.validate().is_ok());
    }

    #[test]
    fn proof87_csv_credential_columns_not_silently_dropped() {
        for header in [
            "name,password,api_key",
            "name,password,access_token",
            "name,password,ssh_key",
            "name,password,credit_card",
            "name,password,private_notes_key",
        ] {
            let text = format!("{header}\nBank,pw,fixture-value\n");
            assert!(import_csv(&text, 100).is_err(), "{header}");
        }
    }
}

#[cfg(test)]
mod proof111_tests {
    use super::*;

    #[test]
    fn proof111_entry_canonical_extra_format_set_pin() {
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
            let bad = format!("Ba{c}nk");
            assert!(
                VaultEntry::new_login(&bad, "alice", "pw", 100)
                    .validate()
                    .is_err(),
                "title {c:?}"
            );
            assert!(
                VaultEntry::new_login("Bank", &bad, "pw", 100)
                    .validate()
                    .is_err(),
                "username {c:?}"
            );
            let mut entry = VaultEntry::new_login("Bank", "alice", "pw", 100);
            entry.url = format!("https://example.com/{c}");
            assert!(entry.validate().is_err(), "url {c:?}");
        }
    }
}
