//! Encrypted snapshot envelopes (`.crabenc` format v2): envelope
//! encryption over the v1 export layer in [`crate::encryption`].
//!
//! v1 derives the payload key directly from the password, so
//! changing the password means re-encrypting everything, there is
//! no recovery key, and nothing binds a sealed file to the
//! snapshot it came from. v2 fixes exactly that:
//!
//! - A random per-envelope data key (DEK) encrypts the payload
//!   (ChaCha20-Poly1305 chunks, same construction as v1). The DEK
//!   itself is *wrapped* (AEAD-encrypted) into one or two key
//!   slots: a password slot (PBKDF2-HMAC-SHA256 + HKDF KEK) and an
//!   optional recovery-key slot (HKDF over a 256-bit random
//!   recovery key; high entropy, so no stretching).
//! - Password rotation and recovery-slot add/replace/remove are
//!   header rewrites: the payload bytes are copied verbatim, the
//!   DEK and key id do not change. Anyone holding a working
//!   credential can re-wrap — that is inherent to envelope
//!   encryption and is why rotation after a suspected compromise
//!   must be [`reseal_envelope`] (new DEK, full re-encrypt), not
//!   a password change.
//! - Authenticated metadata (payload kind, snapshot id, job id,
//!   manifest SHA-256, label) lives in the immutable core header.
//!   The core is AAD for every payload chunk and for every slot
//!   wrap, so metadata, key id, plaintext length/digest and chunk
//!   parameters cannot be tampered with, and chunks cannot be
//!   reordered, truncated, or spliced from another envelope —
//!   even one sealed with the same password. Slot bytes are
//!   authenticated by their own wrap tag; replacing a slot with
//!   one wrapping an attacker-chosen DEK fails payload
//!   authentication. Stripping the recovery slot is possible for
//!   someone who can rewrite the file (availability damage only:
//!   the password slot still opens, the recovery key then gets a
//!   named "no recovery slot" refusal).
//! - Snapshot fidelity: [`seal_snapshot_envelope`] seals a
//!   `.crabbundle` of one snapshot with its manifest digest in
//!   the authenticated metadata; [`open_snapshot_envelope`]
//!   decrypts, cross-checks the bundle's manifest against that
//!   metadata, and only then imports. A sealed snapshot swapped
//!   for another snapshot's envelope is therefore detectable by
//!   the caller comparing metadata, and a bundle whose manifest
//!   does not match its envelope never imports.
//!
//! Format v2 (all integers little-endian):
//! ```text
//! prefix:  magic "CRABENC2" | header_len u32 | core_len u32
//! core (immutable, authenticated; core_len bytes):
//!   version u8 = 2 | key_id 16 | created_unix u64
//!   | chunk_size u32 | plaintext_len u64 | plaintext_sha256 32
//!   | base_nonce 12 | metadata_len u32 | metadata bytes
//! slots:   count u8 (1..=2), then per slot (81 bytes):
//!   kind u8 (1 password, 2 recovery) | iterations u32
//!   (0 for recovery) | salt 16 | wrap_nonce 12
//!   | wrapped_dek 48 (32-byte DEK || Poly1305 tag)
//! chunks:  repeated [ciphertext_len u32][ciphertext || tag],
//!   nonce = base_nonce XOR counter,
//!   AAD = "CRABENC2 chunk" || core || counter || final-flag
//! ```
//! `header_len` covers prefix + core + slots and must match the
//! parsed layout exactly; it is not itself in the AAD, but any
//! tampering shifts the chunk boundary and fails framing or AEAD
//! authentication. Metadata is canonical `key=value` lines,
//! sorted, from a fixed key set; duplicates, unknown keys,
//! unsorted lines and control characters refuse. Metadata is
//! authenticated but *not confidential*: snapshot/job ids and
//! the label are readable without a credential
//! ([`inspect_envelope`]), so never put secrets in a label.
//!
//! Recovery keys are 32 random bytes plus a 4-byte SHA-256
//! checksum, base32-encoded in groups of four. The checksum
//! catches transcription typos before any key derivation; it is
//! not a security feature. The key is shown once at generation
//! and never stored by this module — losing both the password
//! and the recovery key loses the backup, by design. The
//! fingerprint ([`recovery_key_fingerprint`]) is safe to record
//! in a recovery kit: it identifies the key without revealing it.
//!
//! Honest limits: PBKDF2 is not memory-hard (same limit as v1);
//! snapshot folders and the chunk store on disk stay plain —
//! this seals exports/bundles, it does not encrypt the live
//! store; there is no GUI/CLI wiring yet (library API only);
//! plain bundle temp files during snapshot seal/open are removed
//! best-effort (zero-overwritten), which is hygiene, not a
//! guarantee on copy-on-write/SSD media. Key material is
//! overwritten best-effort after use.

use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use foundation::crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, hkdf_sha256, sha256, Sha256,
};

use crate::bundle::{
    execute_bundle_import_with_trust, export_bundle, inspect_bundle, inspect_bundle_with_trust,
    BundleImportReport, BundleInfo, BundleTrustPolicy,
};
use crate::encryption::{
    pbkdf2_sha256, CHUNK_SIZE, DEFAULT_ITERATIONS, MAX_ITERATIONS, MIN_ITERATIONS,
};
use crate::{create_unique_temp, hex, rename_replace, BackupError, Result};

pub const ENVELOPE_MAGIC: &[u8; 8] = b"CRABENC2";
const PREFIX_LEN: usize = 8 + 4 + 4;
const CORE_FIXED_LEN: usize = 1 + 16 + 8 + 4 + 8 + 32 + 12 + 4;
const SLOT_LEN: usize = 1 + 4 + 16 + 12 + 48;
const TAG_LEN: usize = 16;
const MAX_HEADER_LEN: usize = 64 * 1024;
const MAX_METADATA_LEN: usize = 8 * 1024;
const SLOT_PASSWORD: u8 = 1;
const SLOT_RECOVERY: u8 = 2;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(BackupError::Invalid(msg.into()))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    foundation::tls::fill_random(buf)
        .map_err(|_| BackupError::Invalid("no OS randomness available".into()))
}

fn check_password(password: &str) -> Result<()> {
    if password.chars().count() < 8 {
        return invalid("backup password must be at least 8 characters");
    }
    Ok(())
}

// ---------------------------------------------------------------- metadata

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    /// An arbitrary file (generic sealed export).
    File,
    /// A `.crabbundle` carrying one snapshot; snapshot id, job
    /// id and manifest digest are required metadata.
    SnapshotBundle,
}

impl PayloadKind {
    fn token(self) -> &'static str {
        match self {
            PayloadKind::File => "file",
            PayloadKind::SnapshotBundle => "snapshot-bundle",
        }
    }
    fn parse(text: &str) -> Result<PayloadKind> {
        match text {
            "file" => Ok(PayloadKind::File),
            "snapshot-bundle" => Ok(PayloadKind::SnapshotBundle),
            other => invalid(format!("envelope payload_kind {other:?} is unknown")),
        }
    }
}

/// Authenticated (not confidential) envelope metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeMetadata {
    pub payload_kind: PayloadKind,
    pub snapshot_id: Option<String>,
    pub job_id: Option<String>,
    /// Lowercase hex SHA-256 of the snapshot manifest's
    /// canonical text ([`crate::SnapshotManifest::digest`]).
    pub manifest_sha256: Option<String>,
    pub label: Option<String>,
}

impl EnvelopeMetadata {
    pub fn file(label: Option<String>) -> EnvelopeMetadata {
        EnvelopeMetadata {
            payload_kind: PayloadKind::File,
            snapshot_id: None,
            job_id: None,
            manifest_sha256: None,
            label,
        }
    }

    fn validate(&self) -> Result<()> {
        let id_ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        };
        for (name, value) in [("snapshot_id", &self.snapshot_id), ("job_id", &self.job_id)] {
            if let Some(v) = value {
                if !id_ok(v) {
                    return invalid(format!("envelope metadata {name} is not a plain id"));
                }
            }
        }
        if let Some(d) = &self.manifest_sha256 {
            if d.len() != 64
                || !d
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
            {
                return invalid("envelope metadata manifest_sha256 is not 64 lowercase hex");
            }
        }
        if let Some(label) = &self.label {
            if label.is_empty()
                || label.chars().count() > 96
                || label.trim() != label
                || label.chars().any(|c| c.is_control())
            {
                return invalid(
                    "envelope metadata label is empty, padded, long or control-bearing",
                );
            }
        }
        match self.payload_kind {
            PayloadKind::SnapshotBundle => {
                if self.snapshot_id.is_none()
                    || self.job_id.is_none()
                    || self.manifest_sha256.is_none()
                {
                    return invalid(
                        "snapshot-bundle envelope metadata requires snapshot_id, job_id and manifest_sha256",
                    );
                }
            }
            PayloadKind::File => {
                if self.snapshot_id.is_some()
                    || self.job_id.is_some()
                    || self.manifest_sha256.is_some()
                {
                    return invalid(
                        "file envelope metadata must not claim snapshot identity fields",
                    );
                }
            }
        }
        Ok(())
    }

    /// Canonical encoding: `key=value` lines sorted by key.
    fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut lines: Vec<(&str, &str)> = vec![("payload_kind", self.payload_kind.token())];
        if let Some(v) = &self.job_id {
            lines.push(("job_id", v));
        }
        if let Some(v) = &self.label {
            lines.push(("label", v));
        }
        if let Some(v) = &self.manifest_sha256 {
            lines.push(("manifest_sha256", v));
        }
        if let Some(v) = &self.snapshot_id {
            lines.push(("snapshot_id", v));
        }
        lines.sort_by(|a, b| a.0.cmp(b.0));
        let mut out = String::new();
        for (k, v) in lines {
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            out.push('\n');
        }
        Ok(out.into_bytes())
    }

    fn decode(bytes: &[u8]) -> Result<EnvelopeMetadata> {
        if bytes.len() > MAX_METADATA_LEN {
            return invalid("envelope metadata is oversized");
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| BackupError::Invalid("envelope metadata is not UTF-8".into()))?;
        if text.is_empty() || !text.ends_with('\n') || text.contains('\r') {
            return invalid("envelope metadata is not canonical lines");
        }
        let mut meta = EnvelopeMetadata {
            payload_kind: PayloadKind::File,
            snapshot_id: None,
            job_id: None,
            manifest_sha256: None,
            label: None,
        };
        let mut seen_kind = false;
        let mut prev_key = "";
        for line in text[..text.len() - 1].split('\n') {
            let Some((key, value)) = line.split_once('=') else {
                return invalid("envelope metadata line has no key=value");
            };
            if key <= prev_key {
                return invalid("envelope metadata keys are duplicated or unsorted");
            }
            prev_key = key;
            let slot = match key {
                "payload_kind" => {
                    meta.payload_kind = PayloadKind::parse(value)?;
                    seen_kind = true;
                    continue;
                }
                "job_id" => &mut meta.job_id,
                "label" => &mut meta.label,
                "manifest_sha256" => &mut meta.manifest_sha256,
                "snapshot_id" => &mut meta.snapshot_id,
                other => return invalid(format!("envelope metadata key {other:?} is unknown")),
            };
            *slot = Some(value.to_string());
        }
        if !seen_kind {
            return invalid("envelope metadata has no payload_kind");
        }
        meta.validate()?;
        Ok(meta)
    }
}

// ---------------------------------------------------------------- recovery key

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn recovery_checksum(key: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(b"crabby-backup recovery key checksum");
    h.update(key);
    h.finalize()[..4].try_into().unwrap()
}

fn encode_recovery_key(key: &[u8; 32]) -> String {
    let mut raw = Vec::with_capacity(36);
    raw.extend_from_slice(key);
    raw.extend_from_slice(&recovery_checksum(key));
    // RFC 4648 base32, no padding: 36 bytes -> 58 chars.
    let mut chars = String::with_capacity(58);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in &raw {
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
    debug_assert_eq!(chars.len(), 58);
    let mut grouped = String::new();
    for (i, c) in chars.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(c);
    }
    grouped
}

/// Parse a recovery key as typed by a human: dashes and spaces
/// are ignored, case is folded, everything else is strict —
/// wrong length, non-base32 characters, non-canonical trailing
/// bits, an all-zero key, or a checksum mismatch (the usual
/// transcription typo) all refuse before any key derivation.
fn parse_recovery_key(text: &str) -> Result<[u8; 32]> {
    let normalized: String = text
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if normalized.len() != 58 {
        return invalid("recovery key must be 58 base32 characters (groups of four)");
    }
    let mut raw = Vec::with_capacity(36);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for c in normalized.chars() {
        let Some(v) = B32.iter().position(|b| *b as char == c) else {
            return invalid("recovery key holds a non-base32 character");
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            raw.push((acc >> bits) as u8);
        }
    }
    if raw.len() != 36 {
        return invalid("recovery key has the wrong decoded length");
    }
    let key: [u8; 32] = raw[..32].try_into().unwrap();
    // Canonical form only: re-encoding must reproduce the input,
    // which also refuses non-zero trailing pad bits.
    if encode_recovery_key(&key).replace('-', "") != normalized {
        return invalid("recovery key is not in canonical form (check for typos)");
    }
    if key == [0u8; 32] {
        return invalid("recovery key is all zeros; refusing");
    }
    if raw[32..] != recovery_checksum(&key) {
        return invalid("recovery key checksum mismatch (check for typos)");
    }
    Ok(key)
}

/// Generate a fresh recovery key. Shown to the user once and
/// never stored; pair with [`add_or_replace_recovery_slot`] or
/// seal with recovery enabled to actually wrap a DEK under it.
pub fn generate_recovery_key() -> Result<String> {
    let mut key = [0u8; 32];
    fill_random(&mut key)?;
    let encoded = encode_recovery_key(&key);
    key.fill(0);
    Ok(encoded)
}

/// Split a recovery key into `count` printable threshold
/// shares (Leap-34; see `crate::shamir`). The key text is
/// parsed strictly first, so a typo refuses before any share
/// exists. Shares are secret material: print once, give each
/// to a different holder, never store them together.
pub fn split_recovery_key(text: &str, threshold: u8, count: u8) -> Result<Vec<String>> {
    let mut key = parse_recovery_key(text)?;
    let shares = crate::shamir::split_secret(&key, threshold, count);
    key.fill(0);
    Ok(shares?.iter().map(|s| s.encode()).collect())
}

/// Reconstruct a recovery key from share texts of one split.
/// The result is re-encoded canonically (checksum included),
/// so a reconstruction that is not a valid recovery key —
/// wrong shares that somehow passed — refuses instead of
/// printing a plausible-looking wrong key.
pub fn combine_recovery_shares(texts: &[String]) -> Result<String> {
    let mut shares = Vec::with_capacity(texts.len());
    for text in texts {
        shares.push(crate::shamir::Share::decode(text)?);
    }
    let mut secret = crate::shamir::combine_shares(&shares)?;
    if secret.len() != 32 {
        secret.fill(0);
        return invalid("shares reconstruct a non-recovery-key secret; refusing");
    }
    let key: [u8; 32] = secret.as_slice().try_into().unwrap();
    secret.fill(0);
    if key == [0u8; 32] {
        return invalid("shares reconstruct an all-zero key; refusing");
    }
    Ok(encode_recovery_key(&key))
}

/// Non-secret facts about one share text, for checking a
/// holder's share belongs to the expected split without
/// printing secret material.
pub fn inspect_recovery_share(text: &str) -> Result<crate::shamir::ShareInfo> {
    Ok(crate::shamir::Share::decode(text)?.info())
}

/// Short fingerprint safe to print in a recovery kit: identifies
/// which recovery key a kit refers to without revealing it.
pub fn recovery_key_fingerprint(text: &str) -> Result<String> {
    let mut key = parse_recovery_key(text)?;
    let digest = sha256(&key);
    key.fill(0);
    let h = hex(&digest[..8]);
    Ok(format!(
        "{} {} {} {}",
        &h[0..4],
        &h[4..8],
        &h[8..12],
        &h[12..16]
    ))
}

// ---------------------------------------------------------------- header / slots

#[derive(Clone, Debug)]
struct Slot {
    kind: u8,
    iterations: u32,
    salt: [u8; 16],
    wrap_nonce: [u8; 12],
    wrapped_dek: [u8; 48],
}

impl Slot {
    fn encode(&self) -> [u8; SLOT_LEN] {
        let mut b = [0u8; SLOT_LEN];
        b[0] = self.kind;
        b[1..5].copy_from_slice(&self.iterations.to_le_bytes());
        b[5..21].copy_from_slice(&self.salt);
        b[21..33].copy_from_slice(&self.wrap_nonce);
        b[33..81].copy_from_slice(&self.wrapped_dek);
        b
    }
    fn decode(bytes: &[u8]) -> Result<Slot> {
        debug_assert_eq!(bytes.len(), SLOT_LEN);
        let kind = bytes[0];
        let iterations = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
        match kind {
            SLOT_PASSWORD => {
                if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
                    return invalid(format!(
                        "envelope password slot KDF iterations {iterations} outside accepted range"
                    ));
                }
            }
            SLOT_RECOVERY => {
                if iterations != 0 {
                    return invalid("envelope recovery slot must carry zero iterations");
                }
            }
            other => return invalid(format!("envelope key slot kind {other} is unknown")),
        }
        Ok(Slot {
            kind,
            iterations,
            salt: bytes[5..21].try_into().unwrap(),
            wrap_nonce: bytes[21..33].try_into().unwrap(),
            wrapped_dek: bytes[33..81].try_into().unwrap(),
        })
    }
}

#[derive(Clone, Debug)]
struct Header {
    header_len: usize,
    core: Vec<u8>,
    key_id: [u8; 16],
    created_unix: u64,
    chunk_size: u32,
    plaintext_len: u64,
    plaintext_sha256: [u8; 32],
    base_nonce: [u8; 12],
    metadata: EnvelopeMetadata,
    slots: Vec<Slot>,
}

impl Header {
    fn slot(&self, kind: u8) -> Option<&Slot> {
        self.slots.iter().find(|s| s.kind == kind)
    }
    fn info(&self) -> EnvelopeInfo {
        EnvelopeInfo {
            key_id: hex(&self.key_id),
            created_unix: self.created_unix,
            chunk_size: self.chunk_size,
            plaintext_len: self.plaintext_len,
            plaintext_sha256: hex(&self.plaintext_sha256),
            metadata: self.metadata.clone(),
            has_recovery_slot: self.slot(SLOT_RECOVERY).is_some(),
            password_iterations: self.slot(SLOT_PASSWORD).map(|s| s.iterations).unwrap_or(0),
        }
    }
}

/// Everything about an envelope that is readable without a
/// credential. Metadata is authenticated, not confidential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeInfo {
    /// Hex key id of the DEK generation. Password rotation keeps
    /// it; [`reseal_envelope`] changes it.
    pub key_id: String,
    pub created_unix: u64,
    pub chunk_size: u32,
    pub plaintext_len: u64,
    pub plaintext_sha256: String,
    pub metadata: EnvelopeMetadata,
    pub has_recovery_slot: bool,
    pub password_iterations: u32,
}

fn build_core(
    key_id: &[u8; 16],
    created_unix: u64,
    chunk_size: u32,
    plaintext_len: u64,
    plaintext_sha256: &[u8; 32],
    base_nonce: &[u8; 12],
    metadata: &EnvelopeMetadata,
) -> Result<Vec<u8>> {
    let meta = metadata.encode()?;
    let mut core = Vec::with_capacity(CORE_FIXED_LEN + meta.len());
    core.push(2u8);
    core.extend_from_slice(key_id);
    core.extend_from_slice(&created_unix.to_le_bytes());
    core.extend_from_slice(&chunk_size.to_le_bytes());
    core.extend_from_slice(&plaintext_len.to_le_bytes());
    core.extend_from_slice(plaintext_sha256);
    core.extend_from_slice(base_nonce);
    core.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    core.extend_from_slice(&meta);
    Ok(core)
}

fn parse_header_bytes(bytes: &[u8]) -> Result<Header> {
    if bytes.len() < PREFIX_LEN || &bytes[0..8] != ENVELOPE_MAGIC {
        return invalid(
            "not a Crabby encrypted envelope (bad magic; v1 .crabenc opens with decrypt)",
        );
    }
    let header_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let core_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    if header_len > MAX_HEADER_LEN || header_len < PREFIX_LEN + CORE_FIXED_LEN + 1 + SLOT_LEN {
        return invalid("envelope header length out of range");
    }
    if bytes.len() < header_len {
        return invalid("envelope truncated in header");
    }
    if core_len < CORE_FIXED_LEN || PREFIX_LEN + core_len + 1 + SLOT_LEN > header_len {
        return invalid("envelope core length out of range");
    }
    let core = bytes[PREFIX_LEN..PREFIX_LEN + core_len].to_vec();
    if core[0] != 2 {
        return invalid(format!("envelope core version {} is unknown", core[0]));
    }
    let key_id: [u8; 16] = core[1..17].try_into().unwrap();
    if key_id == [0u8; 16] {
        return invalid("envelope key id is all zeros; refusing");
    }
    let created_unix = u64::from_le_bytes(core[17..25].try_into().unwrap());
    let chunk_size = u32::from_le_bytes(core[25..29].try_into().unwrap());
    if !(1024..=16 * 1024 * 1024).contains(&chunk_size) {
        return invalid("envelope chunk size out of range");
    }
    let plaintext_len = u64::from_le_bytes(core[29..37].try_into().unwrap());
    if plaintext_len == u64::MAX {
        return invalid("envelope plaintext length must be declared (streamed length is v1-only)");
    }
    let plaintext_sha256: [u8; 32] = core[37..69].try_into().unwrap();
    if plaintext_sha256 == [0u8; 32] {
        return invalid("envelope plaintext digest is all zeros; refusing");
    }
    let base_nonce: [u8; 12] = core[69..81].try_into().unwrap();
    let metadata_len = u32::from_le_bytes(core[81..85].try_into().unwrap()) as usize;
    if CORE_FIXED_LEN + metadata_len != core_len {
        return invalid("envelope metadata length does not match core length");
    }
    let metadata = EnvelopeMetadata::decode(&core[CORE_FIXED_LEN..])?;

    let slots_at = PREFIX_LEN + core_len;
    let count = bytes[slots_at] as usize;
    if count == 0 || count > 2 {
        return invalid("envelope key slot count out of range");
    }
    if slots_at + 1 + count * SLOT_LEN != header_len {
        return invalid("envelope header length does not match slot layout");
    }
    let mut slots = Vec::with_capacity(count);
    for i in 0..count {
        let at = slots_at + 1 + i * SLOT_LEN;
        slots.push(Slot::decode(&bytes[at..at + SLOT_LEN])?);
    }
    if slots.iter().filter(|s| s.kind == SLOT_PASSWORD).count() != 1 {
        return invalid("envelope must carry exactly one password slot");
    }
    if slots.iter().filter(|s| s.kind == SLOT_RECOVERY).count() > 1 {
        return invalid("envelope carries duplicate recovery slots");
    }
    Ok(Header {
        header_len,
        core,
        key_id,
        created_unix,
        chunk_size,
        plaintext_len,
        plaintext_sha256,
        base_nonce,
        metadata,
        slots,
    })
}

fn read_header(file: &mut fs::File) -> Result<Header> {
    let mut prefix = [0u8; PREFIX_LEN];
    file.read_exact(&mut prefix)
        .map_err(|_| BackupError::Invalid("envelope truncated in header".into()))?;
    if &prefix[0..8] != ENVELOPE_MAGIC {
        return invalid(
            "not a Crabby encrypted envelope (bad magic; v1 .crabenc opens with decrypt)",
        );
    }
    let header_len = u32::from_le_bytes(prefix[8..12].try_into().unwrap()) as usize;
    if header_len > MAX_HEADER_LEN || header_len < PREFIX_LEN {
        return invalid("envelope header length out of range");
    }
    let mut bytes = prefix.to_vec();
    bytes.resize(header_len, 0);
    file.read_exact(&mut bytes[PREFIX_LEN..])
        .map_err(|_| BackupError::Invalid("envelope truncated in header".into()))?;
    parse_header_bytes(&bytes)
}

/// Inspect an envelope header without a credential. The metadata
/// returned is authenticated when the envelope is opened; on its
/// own it is only as trustworthy as the file.
pub fn inspect_envelope(path: &Path) -> Result<EnvelopeInfo> {
    let mut f = fs::File::open(path)?;
    Ok(read_header(&mut f)?.info())
}

pub fn is_envelope_file(path: &Path) -> bool {
    inspect_envelope(path).is_ok()
}

// ---------------------------------------------------------------- key wrapping

/// A credential that can unwrap an envelope DEK.
#[derive(Clone, Copy, Debug)]
pub enum Credential<'a> {
    Password(&'a str),
    RecoveryKey(&'a str),
}

fn wrap_aad(core: &[u8], kind: u8, iterations: u32, salt: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(15 + core.len() + 21);
    aad.extend_from_slice(b"CRABENC2 wrap\0\0");
    aad.extend_from_slice(core);
    aad.push(kind);
    aad.extend_from_slice(&iterations.to_le_bytes());
    aad.extend_from_slice(salt);
    aad
}

fn password_kek(password: &str, salt: &[u8; 16], iterations: u32) -> [u8; 32] {
    let mut stretched = pbkdf2_sha256(password.as_bytes(), salt, iterations);
    let key = hkdf_sha256(&stretched, salt, b"crabby-backup crabenc2 password kek", 32);
    stretched.fill(0);
    key.try_into().expect("hkdf 32 bytes")
}

fn recovery_kek(key: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
    hkdf_sha256(key, salt, b"crabby-backup crabenc2 recovery kek", 32)
        .try_into()
        .expect("hkdf 32 bytes")
}

fn make_slot(
    core: &[u8],
    dek: &[u8; 32],
    kind: u8,
    iterations: u32,
    salt: [u8; 16],
    wrap_nonce: [u8; 12],
    kek: &[u8; 32],
) -> Slot {
    let wrapped = chacha20_poly1305_encrypt(
        kek,
        &wrap_nonce,
        dek,
        &wrap_aad(core, kind, iterations, &salt),
    );
    Slot {
        kind,
        iterations,
        salt,
        wrap_nonce,
        wrapped_dek: wrapped.try_into().expect("32-byte DEK + tag"),
    }
}

fn unwrap_dek(header: &Header, credential: Credential<'_>) -> Result<[u8; 32]> {
    let (slot, mut kek) = match credential {
        Credential::Password(password) => {
            check_password(password)?;
            let slot = header
                .slot(SLOT_PASSWORD)
                .expect("parser guarantees one password slot");
            let kek = password_kek(password, &slot.salt, slot.iterations);
            (slot, kek)
        }
        Credential::RecoveryKey(text) => {
            let mut key = parse_recovery_key(text)?;
            let Some(slot) = header.slot(SLOT_RECOVERY) else {
                key.fill(0);
                return invalid("envelope has no recovery slot; the recovery key cannot open it");
            };
            let kek = recovery_kek(&key, &slot.salt);
            key.fill(0);
            (slot, kek)
        }
    };
    let plain = chacha20_poly1305_decrypt(
        &kek,
        &slot.wrap_nonce,
        &slot.wrapped_dek,
        &wrap_aad(&header.core, slot.kind, slot.iterations, &slot.salt),
    );
    kek.fill(0);
    match plain {
        Some(bytes) if bytes.len() == 32 => Ok(bytes.try_into().unwrap()),
        _ => invalid("envelope unlock failed: wrong credential or tampered header"),
    }
}

/// Check that a credential unwraps the DEK, without decrypting
/// the payload. Success does not prove the payload is intact;
/// only a full open does.
pub fn verify_envelope_credential(path: &Path, credential: Credential<'_>) -> Result<EnvelopeInfo> {
    let mut f = fs::File::open(path)?;
    let header = read_header(&mut f)?;
    let mut dek = unwrap_dek(&header, credential)?;
    dek.fill(0);
    Ok(header.info())
}

fn chunk_nonce(base: &[u8; 12], counter: u64) -> [u8; 12] {
    let mut nonce = *base;
    for (i, b) in counter.to_le_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    nonce
}

fn chunk_aad(core: &[u8], counter: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + core.len() + 9);
    aad.extend_from_slice(b"CRABENC2 chunk\0\0");
    aad.extend_from_slice(core);
    aad.extend_from_slice(&counter.to_le_bytes());
    aad.push(is_final as u8);
    aad
}

fn dst_parent(dst: &Path) -> &Path {
    dst.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn hash_file(path: &Path) -> Result<(u64, [u8; 32])> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, h.finalize()))
}

// ---------------------------------------------------------------- seal / open

/// Result of sealing: the envelope facts plus the recovery key
/// when one was generated. The recovery key is returned exactly
/// once and never stored; show it to the user and drop it.
#[derive(Clone, Debug)]
pub struct SealReport {
    pub info: EnvelopeInfo,
    pub recovery_key: Option<String>,
}

/// Deterministic randomness for tests; production passes `None`.
struct FixedRandom {
    dek: [u8; 32],
    key_id: [u8; 16],
    base_nonce: [u8; 12],
    password_salt: [u8; 16],
    password_wrap_nonce: [u8; 12],
    recovery_salt: [u8; 16],
    recovery_wrap_nonce: [u8; 12],
}

enum RecoveryChoice<'a> {
    None,
    Generate,
    /// Seal under this existing recovery key text (reseal keeps
    /// the user's printed key working only when they supply it).
    Existing(&'a str),
}

#[allow(clippy::too_many_arguments)]
fn seal_impl(
    src: &Path,
    dst: &Path,
    password: &str,
    metadata: &EnvelopeMetadata,
    recovery: RecoveryChoice<'_>,
    iterations: u32,
    created_unix: u64,
    fixed: Option<FixedRandom>,
) -> Result<SealReport> {
    check_password(password)?;
    metadata.validate()?;
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return invalid("KDF iterations outside accepted range");
    }
    if created_unix == 0 {
        return invalid("envelope creation time must be known");
    }
    // Resolve the recovery key before writing anything.
    let (recovery_key_text, mut recovery_key_bytes) = match recovery {
        RecoveryChoice::None => (None, None),
        RecoveryChoice::Generate => {
            let text = generate_recovery_key()?;
            let bytes = parse_recovery_key(&text)?;
            (Some(text), Some(bytes))
        }
        RecoveryChoice::Existing(text) => (None, Some(parse_recovery_key(text)?)),
    };
    let (plaintext_len, plaintext_sha256) = hash_file(src)?;

    let (mut dek, key_id, base_nonce, pw_salt, pw_wrap_nonce, rec_salt, rec_wrap_nonce) =
        match fixed {
            Some(f) => (
                f.dek,
                f.key_id,
                f.base_nonce,
                f.password_salt,
                f.password_wrap_nonce,
                f.recovery_salt,
                f.recovery_wrap_nonce,
            ),
            None => {
                let mut dek = [0u8; 32];
                let mut key_id = [0u8; 16];
                let mut base_nonce = [0u8; 12];
                let mut pw_salt = [0u8; 16];
                let mut pw_wrap_nonce = [0u8; 12];
                let mut rec_salt = [0u8; 16];
                let mut rec_wrap_nonce = [0u8; 12];
                fill_random(&mut dek)?;
                fill_random(&mut key_id)?;
                fill_random(&mut base_nonce)?;
                fill_random(&mut pw_salt)?;
                fill_random(&mut pw_wrap_nonce)?;
                fill_random(&mut rec_salt)?;
                fill_random(&mut rec_wrap_nonce)?;
                (
                    dek,
                    key_id,
                    base_nonce,
                    pw_salt,
                    pw_wrap_nonce,
                    rec_salt,
                    rec_wrap_nonce,
                )
            }
        };
    if dek == [0u8; 32] || key_id == [0u8; 16] {
        dek.fill(0);
        return invalid("envelope key material came up all zeros; refusing");
    }
    let core = build_core(
        &key_id,
        created_unix,
        CHUNK_SIZE,
        plaintext_len,
        &plaintext_sha256,
        &base_nonce,
        metadata,
    )?;
    let mut kek = password_kek(password, &pw_salt, iterations);
    let mut slots = vec![make_slot(
        &core,
        &dek,
        SLOT_PASSWORD,
        iterations,
        pw_salt,
        pw_wrap_nonce,
        &kek,
    )];
    kek.fill(0);
    if let Some(key_bytes) = &recovery_key_bytes {
        let mut rkek = recovery_kek(key_bytes, &rec_salt);
        slots.push(make_slot(
            &core,
            &dek,
            SLOT_RECOVERY,
            0,
            rec_salt,
            rec_wrap_nonce,
            &rkek,
        ));
        rkek.fill(0);
    }
    if let Some(k) = &mut recovery_key_bytes {
        k.fill(0);
    }

    let header_len = PREFIX_LEN + core.len() + 1 + slots.len() * SLOT_LEN;
    let (tmp, mut out) = create_unique_temp(dst_parent(dst), "crabby-env")?;
    let result = (|| -> Result<()> {
        out.write_all(ENVELOPE_MAGIC)?;
        out.write_all(&(header_len as u32).to_le_bytes())?;
        out.write_all(&(core.len() as u32).to_le_bytes())?;
        out.write_all(&core)?;
        out.write_all(&[slots.len() as u8])?;
        for slot in &slots {
            out.write_all(&slot.encode())?;
        }
        let mut input = fs::File::open(src)?;
        let mut counter: u64 = 0;
        let mut current = read_chunk(&mut input, CHUNK_SIZE as usize)?;
        loop {
            let next = if current.len() == CHUNK_SIZE as usize {
                read_chunk(&mut input, CHUNK_SIZE as usize)?
            } else {
                Vec::new()
            };
            let is_final = next.is_empty();
            let ct = chacha20_poly1305_encrypt(
                &dek,
                &chunk_nonce(&base_nonce, counter),
                &current,
                &chunk_aad(&core, counter, is_final),
            );
            out.write_all(&(ct.len() as u32).to_le_bytes())?;
            out.write_all(&ct)?;
            counter += 1;
            if is_final {
                break;
            }
            current = next;
        }
        out.sync_all()?;
        drop(out);
        rename_replace(&tmp, dst)
    })();
    dek.fill(0);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(result.unwrap_err());
    }
    Ok(SealReport {
        info: inspect_envelope(dst)?,
        recovery_key: recovery_key_text,
    })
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

/// Seal a file into a v2 envelope under a fresh per-envelope
/// DEK. With `with_recovery`, a recovery key is generated and
/// returned once in the report.
pub fn seal_file_envelope(
    src: &Path,
    dst: &Path,
    password: &str,
    metadata: &EnvelopeMetadata,
    with_recovery: bool,
) -> Result<SealReport> {
    seal_impl(
        src,
        dst,
        password,
        metadata,
        if with_recovery {
            RecoveryChoice::Generate
        } else {
            RecoveryChoice::None
        },
        DEFAULT_ITERATIONS,
        now_unix(),
        None,
    )
}

/// Open a v2 envelope. Wrong credential, tampering, reordering,
/// splicing or truncation all fail with no file left at `dst`:
/// plaintext lands via temp + rename only after the final chunk
/// authenticates and the declared length and SHA-256 match.
pub fn open_envelope_file(
    src: &Path,
    dst: &Path,
    credential: Credential<'_>,
) -> Result<EnvelopeInfo> {
    let mut input = fs::File::open(src)?;
    let header = read_header(&mut input)?;
    let mut dek = unwrap_dek(&header, credential)?;
    let (tmp, mut out) = create_unique_temp(dst_parent(dst), "crabby-env")?;
    let result = (|| -> Result<()> {
        let mut counter: u64 = 0;
        let mut total: u64 = 0;
        let mut digest = Sha256::new();
        loop {
            let mut len_buf = [0u8; 4];
            match input.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return invalid("envelope truncated: no final chunk");
                }
                Err(e) => return Err(e.into()),
            }
            let ct_len = u32::from_le_bytes(len_buf) as usize;
            if ct_len < TAG_LEN || ct_len > header.chunk_size as usize + TAG_LEN {
                return invalid("envelope chunk length out of range");
            }
            let mut ct = vec![0u8; ct_len];
            input
                .read_exact(&mut ct)
                .map_err(|_| BackupError::Invalid("envelope truncated in chunk".into()))?;
            let plain = chacha20_poly1305_decrypt(
                &dek,
                &chunk_nonce(&header.base_nonce, counter),
                &ct,
                &chunk_aad(&header.core, counter, true),
            )
            .map(|p| (p, true))
            .or_else(|| {
                chacha20_poly1305_decrypt(
                    &dek,
                    &chunk_nonce(&header.base_nonce, counter),
                    &ct,
                    &chunk_aad(&header.core, counter, false),
                )
                .map(|p| (p, false))
            });
            let Some((plain, is_final)) = plain else {
                return invalid("envelope decryption failed: tampered or spliced payload");
            };
            if !is_final && plain.len() != header.chunk_size as usize {
                return invalid("envelope has a short non-final chunk");
            }
            total = total.saturating_add(plain.len() as u64);
            if total > header.plaintext_len {
                return invalid("envelope plaintext exceeds declared length");
            }
            digest.update(&plain);
            out.write_all(&plain)?;
            counter += 1;
            if is_final {
                break;
            }
        }
        let mut extra = [0u8; 1];
        if input.read(&mut extra)? != 0 {
            return invalid("trailing data after final envelope chunk");
        }
        if total != header.plaintext_len {
            return invalid("envelope plaintext length does not match header");
        }
        if digest.finalize() != header.plaintext_sha256 {
            return invalid("envelope plaintext digest does not match header");
        }
        out.sync_all()?;
        drop(out);
        rename_replace(&tmp, dst)
    })();
    dek.fill(0);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(result.unwrap_err());
    }
    Ok(header.info())
}

// ---------------------------------------------------------------- rotation / slots

/// Rewrite only the header of an envelope, copying the payload
/// chunk bytes verbatim (streaming, so size does not matter).
/// The core — and therefore every chunk's AAD — is unchanged.
fn rewrite_header(path: &Path, header: &Header, slots: &[Slot]) -> Result<EnvelopeInfo> {
    let header_len = PREFIX_LEN + header.core.len() + 1 + slots.len() * SLOT_LEN;
    let mut input = fs::File::open(path)?;
    input.seek(SeekFrom::Start(header.header_len as u64))?;
    let (tmp, mut out) = create_unique_temp(dst_parent(path), "crabby-env")?;
    let result = (|| -> Result<()> {
        out.write_all(ENVELOPE_MAGIC)?;
        out.write_all(&(header_len as u32).to_le_bytes())?;
        out.write_all(&(header.core.len() as u32).to_le_bytes())?;
        out.write_all(&header.core)?;
        out.write_all(&[slots.len() as u8])?;
        for slot in slots {
            out.write_all(&slot.encode())?;
        }
        io::copy(&mut input, &mut out)?;
        out.sync_all()?;
        drop(out);
        rename_replace(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(result.unwrap_err());
    }
    inspect_envelope(path)
}

fn rotate_password_impl(
    path: &Path,
    old_password: &str,
    new_password: &str,
    iterations: u32,
) -> Result<EnvelopeInfo> {
    check_password(new_password)?;
    if old_password == new_password {
        return invalid("new backup password must differ from the old one");
    }
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return invalid("KDF iterations outside accepted range");
    }
    let mut f = fs::File::open(path)?;
    let header = read_header(&mut f)?;
    drop(f);
    // The old password must unwrap before anything is rewritten;
    // a wrong old password leaves the file byte-identical.
    let mut dek = unwrap_dek(&header, Credential::Password(old_password))?;
    let mut salt = [0u8; 16];
    let mut wrap_nonce = [0u8; 12];
    fill_random(&mut salt)?;
    fill_random(&mut wrap_nonce)?;
    let mut kek = password_kek(new_password, &salt, iterations);
    let new_slot = make_slot(
        &header.core,
        &dek,
        SLOT_PASSWORD,
        iterations,
        salt,
        wrap_nonce,
        &kek,
    );
    kek.fill(0);
    dek.fill(0);
    // Preserve the recovery slot byte-for-byte.
    let mut slots = vec![new_slot];
    if let Some(rec) = header.slot(SLOT_RECOVERY) {
        slots.push(rec.clone());
    }
    rewrite_header(path, &header, &slots)
}

/// Rotate the password by re-wrapping the same DEK: payload
/// bytes, key id and any recovery slot are untouched, the old
/// password stops working, and the new slot is written at the
/// current default KDF cost. This does *not* help if the old
/// password or DEK may already be compromised — use
/// [`reseal_envelope`] then. v1 files refuse: reseal them.
pub fn rotate_envelope_password(
    path: &Path,
    old_password: &str,
    new_password: &str,
) -> Result<EnvelopeInfo> {
    rotate_password_impl(path, old_password, new_password, DEFAULT_ITERATIONS)
}

/// Add a recovery slot, or replace the existing one (the old
/// recovery key stops working), authorized by the password.
/// Returns the new recovery key exactly once.
pub fn add_or_replace_recovery_slot(path: &Path, password: &str) -> Result<(EnvelopeInfo, String)> {
    let mut f = fs::File::open(path)?;
    let header = read_header(&mut f)?;
    drop(f);
    let mut dek = unwrap_dek(&header, Credential::Password(password))?;
    let text = generate_recovery_key()?;
    let mut key_bytes = parse_recovery_key(&text)?;
    let mut salt = [0u8; 16];
    let mut wrap_nonce = [0u8; 12];
    fill_random(&mut salt)?;
    fill_random(&mut wrap_nonce)?;
    let mut kek = recovery_kek(&key_bytes, &salt);
    key_bytes.fill(0);
    let rec_slot = make_slot(&header.core, &dek, SLOT_RECOVERY, 0, salt, wrap_nonce, &kek);
    kek.fill(0);
    dek.fill(0);
    let pw_slot = header
        .slot(SLOT_PASSWORD)
        .expect("parser guarantees one password slot")
        .clone();
    let info = rewrite_header(path, &header, &[pw_slot, rec_slot])?;
    Ok((info, text))
}

/// Remove the recovery slot, authorized by the password. The
/// recovery key stops working; the password is unaffected.
/// Refuses when there is no recovery slot to remove.
pub fn remove_recovery_slot(path: &Path, password: &str) -> Result<EnvelopeInfo> {
    let mut f = fs::File::open(path)?;
    let header = read_header(&mut f)?;
    drop(f);
    if header.slot(SLOT_RECOVERY).is_none() {
        return invalid("envelope has no recovery slot to remove");
    }
    let mut dek = unwrap_dek(&header, Credential::Password(password))?;
    dek.fill(0);
    let pw_slot = header
        .slot(SLOT_PASSWORD)
        .expect("parser guarantees one password slot")
        .clone();
    rewrite_header(path, &header, &[pw_slot])
}

/// DEK rotation: decrypt-verify and re-seal under a fresh DEK
/// and key id, preserving the authenticated metadata. Use after
/// suspected compromise; old credentials stop working unless
/// explicitly carried over (`keep_recovery_key` re-wraps the new
/// DEK under the same printed recovery key — only sensible when
/// that key is not part of the compromise). The original file
/// is replaced only after the new envelope is fully written.
pub fn reseal_envelope(
    path: &Path,
    old_credential: Credential<'_>,
    new_password: &str,
    keep_recovery_key: Option<&str>,
    generate_new_recovery: bool,
) -> Result<SealReport> {
    check_password(new_password)?;
    if keep_recovery_key.is_some() && generate_new_recovery {
        return invalid("choose either keeping the recovery key or generating a new one");
    }
    let info = inspect_envelope(path)?;
    let parent = dst_parent(path).to_path_buf();
    let (plain_tmp, plain_file) = create_unique_temp(&parent, "crabby-env-plain")?;
    drop(plain_file);
    let (sealed_tmp, sealed_file) = create_unique_temp(&parent, "crabby-env-sealed")?;
    drop(sealed_file);
    let result = (|| -> Result<SealReport> {
        open_envelope_file(path, &plain_tmp, old_credential)?;
        let report = seal_impl(
            &plain_tmp,
            &sealed_tmp,
            new_password,
            &info.metadata,
            match (keep_recovery_key, generate_new_recovery) {
                (Some(text), _) => RecoveryChoice::Existing(text),
                (None, true) => RecoveryChoice::Generate,
                (None, false) => RecoveryChoice::None,
            },
            DEFAULT_ITERATIONS,
            now_unix(),
            None,
        )?;
        rename_replace(&sealed_tmp, path)?;
        Ok(report)
    })();
    // Plaintext temp is removed best-effort (zero-overwrite).
    scrub_remove(&plain_tmp);
    if result.is_err() {
        let _ = fs::remove_file(&sealed_tmp);
    }
    result
}

fn scrub_remove(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
            let zeros = [0u8; 64 * 1024];
            let mut left = meta.len();
            while left > 0 {
                let n = left.min(zeros.len() as u64) as usize;
                if f.write_all(&zeros[..n]).is_err() {
                    break;
                }
                left -= n as u64;
            }
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

fn unique_sibling(dir: &Path, stem: &str) -> PathBuf {
    for i in 0..1000u32 {
        let candidate = dir.join(format!(".{stem}-{}-{}-{i}", std::process::id(), now_unix()));
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!(".{stem}-{}-fallback", std::process::id()))
}

// ---------------------------------------------------------------- snapshot seal / open

#[derive(Clone, Debug)]
pub struct SnapshotSealReport {
    pub seal: SealReport,
    pub bundle: BundleInfo,
}

/// Seal one snapshot as an encrypted envelope: export its
/// `.crabbundle`, bind snapshot id / job id / manifest digest
/// into the authenticated metadata, seal, and scrub-remove the
/// plain bundle temp. The snapshot folder itself stays plain.
pub fn seal_snapshot_envelope(
    snapshot_dir: &Path,
    dst: &Path,
    password: &str,
    label: Option<String>,
    with_recovery: bool,
) -> Result<SnapshotSealReport> {
    check_password(password)?;
    let bundle_tmp = unique_sibling(dst_parent(dst), "crabby-env-bundle");
    let result = (|| -> Result<SnapshotSealReport> {
        let bundle = export_bundle(snapshot_dir, &bundle_tmp)?;
        let (manifest, inspected) = inspect_bundle(&bundle_tmp)?;
        if inspected != bundle {
            return invalid("bundle changed between export and inspect; refusing to seal");
        }
        let metadata = EnvelopeMetadata {
            payload_kind: PayloadKind::SnapshotBundle,
            snapshot_id: Some(bundle.snapshot_id.clone()),
            job_id: Some(bundle.job_id.clone()),
            manifest_sha256: Some(manifest.digest()),
            label,
        };
        let seal = seal_file_envelope(&bundle_tmp, dst, password, &metadata, with_recovery)?;
        Ok(SnapshotSealReport { seal, bundle })
    })();
    scrub_remove(&bundle_tmp);
    result
}

#[derive(Clone, Debug)]
pub struct SnapshotOpenReport {
    pub info: EnvelopeInfo,
    pub bundle: BundleInfo,
    pub import: BundleImportReport,
}

/// Open a sealed snapshot envelope into a destination: decrypt
/// (temp, verified), require snapshot-bundle metadata, inspect
/// the bundle under the trust policy, cross-check its manifest
/// against the authenticated metadata, and only then import.
/// Any mismatch refuses before import; a wrong credential or
/// tampered envelope imports nothing.
pub fn open_snapshot_envelope(
    src: &Path,
    destination: &Path,
    credential: Credential<'_>,
    trust: &BundleTrustPolicy,
) -> Result<SnapshotOpenReport> {
    let info = inspect_envelope(src)?;
    if info.metadata.payload_kind != PayloadKind::SnapshotBundle {
        return invalid("envelope payload is not a snapshot bundle; refusing snapshot open");
    }
    let bundle_tmp = unique_sibling(dst_parent(src), "crabby-env-bundle");
    let result = (|| -> Result<SnapshotOpenReport> {
        open_envelope_file(src, &bundle_tmp, credential)?;
        let (manifest, bundle) = inspect_bundle_with_trust(&bundle_tmp, trust)?;
        let meta = &info.metadata;
        if meta.snapshot_id.as_deref() != Some(bundle.snapshot_id.as_str())
            || meta.job_id.as_deref() != Some(bundle.job_id.as_str())
            || meta.manifest_sha256.as_deref() != Some(manifest.digest().as_str())
        {
            return invalid(
                "bundle manifest does not match the envelope's authenticated metadata; refusing import",
            );
        }
        let import = execute_bundle_import_with_trust(&bundle_tmp, destination, trust)?;
        Ok(SnapshotOpenReport {
            info: info.clone(),
            bundle,
            import,
        })
    })();
    scrub_remove(&bundle_tmp);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{list_snapshots, run_backup, verify_snapshot, BackupJob};
    use std::path::PathBuf;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "crabby-backup-env-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn fixed(seed: u8) -> FixedRandom {
        FixedRandom {
            dek: [seed; 32],
            key_id: [seed.wrapping_add(1); 16],
            base_nonce: [seed.wrapping_add(2); 12],
            password_salt: [seed.wrapping_add(3); 16],
            password_wrap_nonce: [seed.wrapping_add(4); 12],
            recovery_salt: [seed.wrapping_add(5); 16],
            recovery_wrap_nonce: [seed.wrapping_add(6); 12],
        }
    }

    fn seal_fast(
        src: &Path,
        dst: &Path,
        password: &str,
        recovery: RecoveryChoice<'_>,
        seed: u8,
    ) -> SealReport {
        seal_impl(
            src,
            dst,
            password,
            &EnvelopeMetadata::file(Some("test label".into())),
            recovery,
            MIN_ITERATIONS,
            1_700_000_000,
            Some(fixed(seed)),
        )
        .unwrap()
    }

    fn header_offsets(bytes: &[u8]) -> (usize, usize) {
        let header_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let core_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        (header_len, core_len)
    }

    #[test]
    fn recovery_key_format_checksum_and_fingerprint() {
        let text = generate_recovery_key().unwrap();
        assert_eq!(text.replace('-', "").len(), 58);
        let key = parse_recovery_key(&text).unwrap();
        assert_eq!(encode_recovery_key(&key), text);
        // Human transcription variants parse the same.
        assert_eq!(parse_recovery_key(&text.to_lowercase()).unwrap(), key);
        assert_eq!(parse_recovery_key(&text.replace('-', " ")).unwrap(), key);
        // One-character typo refuses (checksum or canonical form).
        let mut typo: Vec<char> = text.chars().collect();
        typo[0] = if typo[0] == 'A' { 'B' } else { 'A' };
        assert!(parse_recovery_key(&typo.into_iter().collect::<String>()).is_err());
        // Short, garbage and all-zero keys refuse.
        assert!(parse_recovery_key("AAAA-BBBB").is_err());
        assert!(parse_recovery_key(&"!".repeat(58)).is_err());
        assert!(parse_recovery_key(&encode_recovery_key(&[0u8; 32])).is_err());
        let fp = recovery_key_fingerprint(&text).unwrap();
        assert_eq!(fp.replace(' ', "").len(), 16);
        assert_eq!(
            crate::recovery_kit::validate_fingerprint(&fp)
                .unwrap()
                .replace(' ', "")
                .len(),
            16
        );
    }

    #[test]
    fn seal_open_password_and_recovery_round_trip() {
        let d = dir("roundtrip");
        for (name, data) in [
            ("empty.bin", Vec::new()),
            ("small.bin", b"hello envelope".to_vec()),
            (
                "big.bin",
                (0..200_000u32).map(|i| (i % 251) as u8).collect(),
            ),
        ] {
            let src = d.join(name);
            fs::write(&src, &data).unwrap();
            let enc = d.join(format!("{name}.crabenc"));
            let report = seal_fast(
                &src,
                &enc,
                "correct horse battery",
                RecoveryChoice::Generate,
                7,
            );
            let recovery = report.recovery_key.clone().unwrap();
            assert!(is_envelope_file(&enc));
            let info = inspect_envelope(&enc).unwrap();
            assert_eq!(info, report.info);
            assert!(info.has_recovery_slot);
            assert_eq!(info.plaintext_len, data.len() as u64);
            assert_eq!(info.metadata.label.as_deref(), Some("test label"));
            if data.len() > 1000 {
                let sealed = fs::read(&enc).unwrap();
                assert!(!sealed.windows(64).any(|w| w == &data[1000..1064]));
            }
            for credential in [
                Credential::Password("correct horse battery"),
                Credential::RecoveryKey(&recovery),
            ] {
                let out = d.join(format!("{name}.out"));
                open_envelope_file(&enc, &out, credential).unwrap();
                assert_eq!(fs::read(&out).unwrap(), data);
                fs::remove_file(&out).unwrap();
            }
            // Wrong password and wrong (well-formed) recovery key fail closed.
            let out = d.join(format!("{name}.bad"));
            assert!(
                open_envelope_file(&enc, &out, Credential::Password("wrong password")).is_err()
            );
            assert!(!out.exists());
            let other = generate_recovery_key().unwrap();
            assert!(open_envelope_file(&enc, &out, Credential::RecoveryKey(&other)).is_err());
            assert!(!out.exists());
            assert!(verify_envelope_credential(
                &enc,
                Credential::Password("correct horse battery")
            )
            .is_ok());
            assert!(
                verify_envelope_credential(&enc, Credential::Password("wrong password")).is_err()
            );
        }
        // No recovery slot: recovery credential gets the named refusal.
        let src = d.join("pwonly.bin");
        fs::write(&src, b"password only").unwrap();
        let enc = d.join("pwonly.crabenc");
        seal_fast(&src, &enc, "correct horse battery", RecoveryChoice::None, 9);
        assert!(!inspect_envelope(&enc).unwrap().has_recovery_slot);
        let key = generate_recovery_key().unwrap();
        let err = open_envelope_file(&enc, &d.join("x.out"), Credential::RecoveryKey(&key))
            .unwrap_err()
            .to_string();
        assert!(err.contains("no recovery slot"), "{err}");
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn tamper_truncation_splice_and_reorder_all_refuse() {
        let d = dir("tamper");
        let src = d.join("a.bin");
        fs::write(&src, vec![42u8; 200_000]).unwrap();
        let enc = d.join("a.crabenc");
        seal_fast(&src, &enc, "right password", RecoveryChoice::Generate, 11);
        let sealed = fs::read(&enc).unwrap();
        let (header_len, core_len) = header_offsets(&sealed);
        let slots_at = PREFIX_LEN + core_len;
        let out = d.join("a.out");

        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut flip = |label: &'static str, at: usize| {
            let mut b = sealed.clone();
            b[at] ^= 1;
            cases.push((label, b));
        };
        flip("magic", 0);
        flip("core-version", PREFIX_LEN);
        flip("key-id", PREFIX_LEN + 1);
        flip("created", PREFIX_LEN + 17);
        flip("chunk-size", PREFIX_LEN + 25);
        flip("plaintext-len", PREFIX_LEN + 29);
        flip("plaintext-sha", PREFIX_LEN + 37);
        flip("base-nonce", PREFIX_LEN + 69);
        flip("metadata", PREFIX_LEN + CORE_FIXED_LEN + 2);
        flip("slot-kind", slots_at + 1);
        flip("slot-iterations", slots_at + 2);
        flip("slot-salt", slots_at + 6);
        flip("slot-wrap-nonce", slots_at + 22);
        flip("slot-wrapped-dek", slots_at + 34);
        flip("chunk-ciphertext", header_len + 4 + 100);
        flip("chunk-tag", sealed.len() - 1);
        // Header-length tampering both ways.
        for delta in [1i64, -1, 81, -81] {
            let mut b = sealed.clone();
            let v = (header_len as i64 + delta) as u32;
            b[8..12].copy_from_slice(&v.to_le_bytes());
            cases.push(("header-len", b));
        }
        // KDF downgrade below the floor refuses before derivation.
        let mut b = sealed.clone();
        b[slots_at + 2..slots_at + 6].copy_from_slice(&1u32.to_le_bytes());
        cases.push(("kdf-downgrade", b));
        // Truncations: prefix, core, slots, chunk framing, payload, tag.
        for cut in [
            4,
            PREFIX_LEN,
            PREFIX_LEN + core_len,
            header_len - 1,
            header_len,
            header_len + 2,
            header_len + 4 + 1000,
            sealed.len() - 1,
        ] {
            cases.push(("truncate", sealed[..cut].to_vec()));
        }
        cases.push(("trailing", [sealed.clone(), vec![0]].concat()));
        // Reorder the first two chunk records.
        let rec = |bytes: &[u8], at: usize| -> usize {
            4 + u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
        };
        let first = rec(&sealed, header_len);
        let second = rec(&sealed, header_len + first);
        let mut reordered = sealed[..header_len].to_vec();
        reordered.extend_from_slice(&sealed[header_len + first..header_len + first + second]);
        reordered.extend_from_slice(&sealed[header_len..header_len + first]);
        reordered.extend_from_slice(&sealed[header_len + first + second..]);
        cases.push(("reorder", reordered));

        for (label, bytes) in cases {
            let bad = d.join("bad.crabenc");
            fs::write(&bad, &bytes).unwrap();
            assert!(
                open_envelope_file(&bad, &out, Credential::Password("right password")).is_err(),
                "{label} opened"
            );
            assert!(!out.exists(), "{label} left plaintext");
        }

        // Splice: first chunk from another envelope, same password.
        let src2 = d.join("b.bin");
        fs::write(&src2, vec![43u8; 200_000]).unwrap();
        let enc2 = d.join("b.crabenc");
        seal_fast(&src2, &enc2, "right password", RecoveryChoice::None, 23);
        let sealed2 = fs::read(&enc2).unwrap();
        let (header2, _) = header_offsets(&sealed2);
        let mut spliced = sealed[..header_len].to_vec();
        spliced.extend_from_slice(&sealed2[header2..header2 + first]);
        spliced.extend_from_slice(&sealed[header_len + first..]);
        let bad = d.join("splice.crabenc");
        fs::write(&bad, &spliced).unwrap();
        assert!(open_envelope_file(&bad, &out, Credential::Password("right password")).is_err());
        assert!(!out.exists());
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn slot_strip_and_attacker_slot_replacement() {
        let d = dir("slots");
        let src = d.join("a.bin");
        fs::write(&src, b"slot games".repeat(1000)).unwrap();
        let enc = d.join("a.crabenc");
        let report = seal_fast(&src, &enc, "right password", RecoveryChoice::Generate, 31);
        let recovery = report.recovery_key.unwrap();
        let sealed = fs::read(&enc).unwrap();
        let (header_len, core_len) = header_offsets(&sealed);
        let slots_at = PREFIX_LEN + core_len;

        // Stripping the recovery slot: password still opens,
        // recovery gets the named no-slot refusal.
        let mut stripped = sealed[..slots_at].to_vec();
        stripped[8..12].copy_from_slice(&((header_len - SLOT_LEN) as u32).to_le_bytes());
        stripped.push(1);
        stripped.extend_from_slice(&sealed[slots_at + 1..slots_at + 1 + SLOT_LEN]);
        stripped.extend_from_slice(&sealed[header_len..]);
        let stripped_path = d.join("stripped.crabenc");
        fs::write(&stripped_path, &stripped).unwrap();
        let out = d.join("a.out");
        open_envelope_file(&stripped_path, &out, Credential::Password("right password")).unwrap();
        assert_eq!(fs::read(&out).unwrap(), fs::read(&src).unwrap());
        let err = open_envelope_file(
            &stripped_path,
            &d.join("b.out"),
            Credential::RecoveryKey(&recovery),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("no recovery slot"), "{err}");

        // Attacker replaces the password slot with one wrapping a
        // DEK they chose under their own password: unwrap succeeds
        // for them, payload authentication must fail.
        let header = parse_header_bytes(&sealed[..header_len]).unwrap();
        let mut kek = password_kek("attacker password", &[5u8; 16], MIN_ITERATIONS);
        let evil = make_slot(
            &header.core,
            &[9u8; 32],
            SLOT_PASSWORD,
            MIN_ITERATIONS,
            [5u8; 16],
            [6u8; 12],
            &kek,
        );
        kek.fill(0);
        let mut replaced = sealed.clone();
        replaced[slots_at + 1..slots_at + 1 + SLOT_LEN].copy_from_slice(&evil.encode());
        let replaced_path = d.join("replaced.crabenc");
        fs::write(&replaced_path, &replaced).unwrap();
        assert!(verify_envelope_credential(
            &replaced_path,
            Credential::Password("attacker password")
        )
        .is_ok());
        assert!(open_envelope_file(
            &replaced_path,
            &d.join("c.out"),
            Credential::Password("attacker password")
        )
        .is_err());
        assert!(!d.join("c.out").exists());
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn password_rotation_rewraps_only_and_recovery_survives() {
        let d = dir("rotate");
        let src = d.join("a.bin");
        fs::write(&src, vec![7u8; 150_000]).unwrap();
        let enc = d.join("a.crabenc");
        let report = seal_fast(&src, &enc, "old password", RecoveryChoice::Generate, 41);
        let recovery = report.recovery_key.unwrap();
        let before = fs::read(&enc).unwrap();
        let (header_len, _) = header_offsets(&before);

        // Wrong old password and same-password rotation refuse
        // and leave the file byte-identical.
        assert!(
            rotate_password_impl(&enc, "wrong password", "new password", MIN_ITERATIONS).is_err()
        );
        assert_eq!(fs::read(&enc).unwrap(), before);
        assert!(
            rotate_password_impl(&enc, "old password", "old password", MIN_ITERATIONS).is_err()
        );
        assert_eq!(fs::read(&enc).unwrap(), before);
        assert!(rotate_password_impl(&enc, "old password", "short", MIN_ITERATIONS).is_err());
        assert_eq!(fs::read(&enc).unwrap(), before);

        let info =
            rotate_password_impl(&enc, "old password", "new password", MIN_ITERATIONS).unwrap();
        assert_eq!(info.key_id, report.info.key_id, "DEK generation unchanged");
        assert!(info.has_recovery_slot);
        let after = fs::read(&enc).unwrap();
        let (header_len_after, _) = header_offsets(&after);
        assert_eq!(header_len, header_len_after);
        assert_eq!(
            &before[header_len..],
            &after[header_len_after..],
            "payload bytes copied verbatim"
        );
        let out = d.join("a.out");
        assert!(open_envelope_file(&enc, &out, Credential::Password("old password")).is_err());
        open_envelope_file(&enc, &out, Credential::Password("new password")).unwrap();
        assert_eq!(fs::read(&out).unwrap(), vec![7u8; 150_000]);
        fs::remove_file(&out).unwrap();
        open_envelope_file(&enc, &out, Credential::RecoveryKey(&recovery)).unwrap();
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn recovery_slot_add_replace_remove_rules() {
        let d = dir("recslot");
        let src = d.join("a.bin");
        fs::write(&src, b"recovery slot rules").unwrap();
        let enc = d.join("a.crabenc");
        seal_fast(&src, &enc, "right password", RecoveryChoice::None, 43);
        // Remove with none present refuses; wrong password refuses
        // and leaves the file identical.
        assert!(remove_recovery_slot(&enc, "right password").is_err());
        let before = fs::read(&enc).unwrap();
        assert!(add_or_replace_recovery_slot(&enc, "wrong password").is_err());
        assert_eq!(fs::read(&enc).unwrap(), before);

        let (info, key1) = add_or_replace_recovery_slot(&enc, "right password").unwrap();
        assert!(info.has_recovery_slot);
        let out = d.join("a.out");
        open_envelope_file(&enc, &out, Credential::RecoveryKey(&key1)).unwrap();
        // Replace: old key dies, new key works, password untouched.
        let (_, key2) = add_or_replace_recovery_slot(&enc, "right password").unwrap();
        assert_ne!(key1, key2);
        assert!(
            open_envelope_file(&enc, &d.join("b.out"), Credential::RecoveryKey(&key1)).is_err()
        );
        open_envelope_file(&enc, &d.join("b.out"), Credential::RecoveryKey(&key2)).unwrap();
        open_envelope_file(
            &enc,
            &d.join("c.out"),
            Credential::Password("right password"),
        )
        .unwrap();
        // Remove: recovery dies with the named refusal.
        let info = remove_recovery_slot(&enc, "right password").unwrap();
        assert!(!info.has_recovery_slot);
        let err = open_envelope_file(&enc, &d.join("e.out"), Credential::RecoveryKey(&key2))
            .unwrap_err()
            .to_string();
        assert!(err.contains("no recovery slot"), "{err}");
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn reseal_rotates_dek_and_kills_old_credentials() {
        let d = dir("reseal");
        let src = d.join("a.bin");
        fs::write(&src, vec![3u8; 80_000]).unwrap();
        let enc = d.join("a.crabenc");
        let report = seal_fast(&src, &enc, "old password", RecoveryChoice::Generate, 47);
        let old_recovery = report.recovery_key.unwrap();
        // Wrong old credential: original untouched.
        let before = fs::read(&enc).unwrap();
        assert!(reseal_envelope(
            &enc,
            Credential::Password("wrong password"),
            "new password",
            None,
            true
        )
        .is_err());
        assert_eq!(fs::read(&enc).unwrap(), before);

        let resealed = reseal_envelope(
            &enc,
            Credential::RecoveryKey(&old_recovery),
            "new password",
            None,
            true,
        )
        .unwrap();
        assert_ne!(resealed.info.key_id, report.info.key_id);
        assert_eq!(resealed.info.metadata, report.info.metadata);
        assert_eq!(resealed.info.plaintext_sha256, report.info.plaintext_sha256);
        let new_recovery = resealed.recovery_key.unwrap();
        let out = d.join("a.out");
        assert!(open_envelope_file(&enc, &out, Credential::Password("old password")).is_err());
        assert!(open_envelope_file(&enc, &out, Credential::RecoveryKey(&old_recovery)).is_err());
        open_envelope_file(&enc, &out, Credential::Password("new password")).unwrap();
        assert_eq!(fs::read(&out).unwrap(), vec![3u8; 80_000]);
        fs::remove_file(&out).unwrap();
        open_envelope_file(&enc, &out, Credential::RecoveryKey(&new_recovery)).unwrap();
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn metadata_canonical_strictness() {
        let good = EnvelopeMetadata {
            payload_kind: PayloadKind::SnapshotBundle,
            snapshot_id: Some("2026-12-21-0001".into()),
            job_id: Some("docs".into()),
            manifest_sha256: Some("a".repeat(64)),
            label: Some("laptop".into()),
        };
        assert_eq!(
            EnvelopeMetadata::decode(&good.encode().unwrap()).unwrap(),
            good
        );
        for bad in [
            "payload_kind=file\npayload_kind=file\n", // duplicate
            "payload_kind=file\nlabel=x\n",           // unsorted
            "payload_kind=file\nunknown_key=x\n",     // unknown
            "payload_kind=snapshot-bundle\n",         // missing identity
            "job_id=docs\npayload_kind=file\n",       // file claiming identity
            "manifest_sha256=XYZ\npayload_kind=snapshot-bundle\nsnapshot_id=s\njob_id=j\n",
            "label= padded\npayload_kind=file\n",
            "label=bad\tlabel\npayload_kind=file\n",
            "payload_kind=file", // no trailing newline
            "payload_kind=file\r\n",
            "",
        ] {
            assert!(EnvelopeMetadata::decode(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn snapshot_seal_open_fidelity_and_refusals() {
        let root = dir("snapshot");
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"hello envelope snapshot").unwrap();
        fs::write(src.join("sub/b.bin"), vec![7u8; 200_000]).unwrap();
        fs::create_dir_all(src.join("empty")).unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();

        let enc = root.join("snap.crabenc");
        let sealed = seal_snapshot_envelope(
            &snap.dir,
            &enc,
            "snapshot password",
            Some("laptop".into()),
            true,
        )
        .unwrap();
        let recovery = sealed.seal.recovery_key.clone().unwrap();
        let info = inspect_envelope(&enc).unwrap();
        assert_eq!(info.metadata.payload_kind, PayloadKind::SnapshotBundle);
        assert_eq!(
            info.metadata.snapshot_id.as_deref(),
            Some(sealed.bundle.snapshot_id.as_str())
        );
        assert_eq!(
            info.metadata.job_id.as_deref(),
            Some(sealed.bundle.job_id.as_str())
        );
        assert!(info.metadata.manifest_sha256.is_some());
        // No plain bundle temp left behind.
        assert!(!root.read_dir().unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("crabby-env-bundle")));

        // Wrong password imports nothing.
        let dest_bad = root.join("dest-bad");
        assert!(open_snapshot_envelope(
            &enc,
            &dest_bad,
            Credential::Password("wrong password"),
            &BundleTrustPolicy::default()
        )
        .is_err());
        assert!(!dest_bad.join(&sealed.bundle.job_id).exists());

        // Recovery key opens into a fresh destination; the
        // imported snapshot verifies healthy with content intact.
        let dest2 = root.join("dest2");
        let opened = open_snapshot_envelope(
            &enc,
            &dest2,
            Credential::RecoveryKey(&recovery),
            &BundleTrustPolicy::default(),
        )
        .unwrap();
        assert_eq!(opened.bundle.snapshot_id, sealed.bundle.snapshot_id);
        let imported = dest2
            .join(&sealed.bundle.job_id)
            .join("snapshots")
            .join(&sealed.bundle.snapshot_id);
        let verify = verify_snapshot(&imported).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());
        // Second open refuses: snapshot already exists there.
        assert!(open_snapshot_envelope(
            &enc,
            &dest2,
            Credential::Password("snapshot password"),
            &BundleTrustPolicy::default()
        )
        .is_err());

        // A file-kind envelope refuses snapshot open, and a
        // tampered metadata byte refuses before import.
        let plain = root.join("plain.bin");
        fs::write(&plain, b"not a snapshot").unwrap();
        let file_enc = root.join("file.crabenc");
        seal_fast(
            &plain,
            &file_enc,
            "snapshot password",
            RecoveryChoice::None,
            53,
        );
        assert!(open_snapshot_envelope(
            &file_enc,
            &root.join("dest3"),
            Credential::Password("snapshot password"),
            &BundleTrustPolicy::default()
        )
        .is_err());
        let mut bytes = fs::read(&enc).unwrap();
        let at = bytes.windows(11).position(|w| w == b"snapshot_id").unwrap() + 12;
        bytes[at] ^= 1;
        let tampered = root.join("tampered.crabenc");
        fs::write(&tampered, &bytes).unwrap();
        assert!(open_snapshot_envelope(
            &tampered,
            &root.join("dest4"),
            Credential::Password("snapshot password"),
            &BundleTrustPolicy::default()
        )
        .is_err());
        assert!(!root.join("dest4").join(&sealed.bundle.job_id).exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn v1_and_garbage_refuse_envelope_paths() {
        let d = dir("v1");
        let src = d.join("a.bin");
        fs::write(&src, b"v1 payload").unwrap();
        let v1 = d.join("a-v1.crabenc");
        crate::encryption::encrypt_file_with(
            &src,
            &v1,
            "right password",
            MIN_ITERATIONS,
            Some(([1; 16], [2; 12])),
        )
        .unwrap();
        assert!(!is_envelope_file(&v1));
        assert!(inspect_envelope(&v1).is_err());
        assert!(open_envelope_file(
            &v1,
            &d.join("a.out"),
            Credential::Password("right password")
        )
        .is_err());
        assert!(
            rotate_password_impl(&v1, "right password", "new password", MIN_ITERATIONS).is_err()
        );
        // And v2 refuses the v1 opener.
        let v2 = d.join("a-v2.crabenc");
        seal_fast(&src, &v2, "right password", RecoveryChoice::None, 59);
        assert!(crate::encryption::decrypt_file(&v2, &d.join("b.out"), "right password").is_err());
        let garbage = d.join("garbage.crabenc");
        fs::write(&garbage, b"not encrypted at all").unwrap();
        assert!(inspect_envelope(&garbage).is_err());
        fs::remove_dir_all(&d).ok();
    }
}
