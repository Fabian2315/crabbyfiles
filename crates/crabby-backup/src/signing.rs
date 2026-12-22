//! Signed snapshot manifests (Leap-23).
//!
//! Until now manifests were only digest-chained: tamper-evident
//! against a partial rewrite, but a writer who rewrites every
//! manifest (and recomputes every parent digest) defeats the
//! chain, because nothing binds a manifest to a key the writer
//! does not hold. This module adds that binding: an Ed25519
//! signature sidecar (`manifest.sig`) next to `manifest.txt`,
//! signed over a domain-separated message naming the job, the
//! snapshot, and the SHA-256 of the exact manifest bytes.
//!
//! Honest scope:
//! - Signing is explicit (`--sign-manifest` /
//!   `--sign-all-manifests` CLI with a seed file), or
//!   configured per job (Leap-25): a jobs-file
//!   `signing-key-file <path>` line makes every backup of
//!   that job sign its manifest before the snapshot lands,
//!   failing the run before ingest when the key file is
//!   unreadable. `--generate-signing-key <path>` creates a
//!   seed file (owner-only on Unix, never overwriting).
//!   There is still no key-rotation UI; rotation is
//!   generate + re-sign + trust the new key.
//! - The seed never passes through the agent facade (it would
//!   land in audit trails); the agent gets a read-only
//!   verification verb only. Seed files are 64 hex chars, read
//!   bounded, symlinks refused.
//! - Verification distinguishes unsigned / signed-and-trusted /
//!   signed-by-an-untrusted-key / invalid (tampered manifest,
//!   spliced sidecar from another snapshot or job, malformed
//!   sidecar, bad signature). With no trusted keys configured a
//!   valid signature is reported as untrusted, never as trusted:
//!   a signature by an unknown key proves only self-consistency.
//! - The signature covers the manifest bytes, which name every
//!   chunk hash, so a verified manifest plus the existing
//!   re-hash verify binds the snapshot contents to the key.
//!   It does not encrypt anything; `.crabenc` stays the
//!   confidentiality layer.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use foundation::crypto::sha256;
use foundation::verify::{ed25519_public_key, sign_ed25519, verify_ed25519};

use crate::{
    create_unique_temp, hex, list_snapshots, read_manifest_text, rename_replace, BackupError,
    BackupJob, Result,
};

pub const SIGNATURE_NAME: &str = "manifest.sig";
const SIG_HEADER: &str = "crabby-backup-manifest-sig v1";
const DOMAIN: &[u8] = b"crabby-backup manifest signature v1\0";
/// Sidecars are tiny; anything larger is not one of ours.
pub const MAX_SIGNATURE_BYTES: u64 = 4096;
/// Seed/public-key files are one hex line; bound the read.
pub const MAX_KEY_FILE_BYTES: u64 = 4096;
/// Most trusted keys one verification accepts (a keyring, not a
/// phone book).
pub const MAX_TRUSTED_KEYS: usize = 64;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(BackupError::Invalid(msg.into()))
}

/// Short stable fingerprint of a public key (first 8 bytes of
/// its SHA-256, hex). Display only; trust is by full key.
pub fn key_id(public_key: &[u8; 32]) -> String {
    hex(&sha256(public_key)[..8])
}

pub fn parse_hex_32(text: &str, what: &str) -> Result<[u8; 32]> {
    // Exact hex only (proof130): padding is not trimmed into
    // trust; writers and the CLI emit the bare 64 digits.
    let t = text;
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return invalid(format!("{what} must be exactly 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16)
            .map_err(|_| BackupError::Invalid(format!("{what} is not valid hex")))?;
    }
    Ok(out)
}

fn read_key_file(path: &Path, what: &str) -> Result<[u8; 32]> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| BackupError::NotFound(format!("{what} file {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return invalid(format!(
            "{what} file {} is not a regular file (symlinks refused)",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return invalid(format!("{what} file {} is too large", path.display()));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| BackupError::Invalid(format!("{what} file is not UTF-8")))?;
    // First non-empty, non-comment line is the key, so a seed
    // file can carry a human label above it.
    let mut key: Option<[u8; 32]> = None;
    for line in text.lines() {
        // Exact lines (proof130): a padded key/comment line
        // is not trim-repaired into a trusted key.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if key.is_some() {
            return invalid(format!(
                "{what} file {} holds a second key line; refusing a spliced key file",
                path.display()
            ));
        }
        key = Some(parse_hex_32(line, what)?);
    }
    key.ok_or_else(|| {
        BackupError::Invalid(format!("{what} file {} holds no key line", path.display()))
    })
}

/// Load a signing seed (32 bytes hex) from a file. The seed is
/// the private key material; keep the file owner-only and out
/// of the backup destination.
pub fn load_signing_seed(path: &Path) -> Result<[u8; 32]> {
    read_key_file(path, "signing seed")
}

/// Load a trusted public key (32 bytes hex) from a file.
pub fn load_public_key(path: &Path) -> Result<[u8; 32]> {
    read_key_file(path, "public key")
}

fn signed_message(job_id: &str, snapshot_id: &str, manifest_sha256: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN.len() + job_id.len() + snapshot_id.len() + 34);
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(job_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(snapshot_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(manifest_sha256);
    msg
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestSignature {
    pub job_id: String,
    pub snapshot_id: String,
    pub manifest_sha256: String,
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
    pub signed_unix: u64,
}

impl ManifestSignature {
    pub fn key_id(&self) -> String {
        key_id(&self.public_key)
    }
    pub fn to_text(&self) -> String {
        format!(
            "{SIG_HEADER}\njob\t{}\nsnapshot\t{}\nmanifest-sha256\t{}\npublic-key\t{}\nkey-id\t{}\nsigned-unix\t{}\nsignature\t{}\n",
            self.job_id,
            self.snapshot_id,
            self.manifest_sha256,
            hex(&self.public_key),
            self.key_id(),
            self.signed_unix,
            hex(&self.signature),
        )
    }
    pub fn from_text(text: &str) -> Result<Self> {
        let mut lines = text.lines();
        if lines.next() != Some(SIG_HEADER) {
            return invalid("signature sidecar header is not crabby-backup-manifest-sig v1");
        }
        let (mut job, mut snap, mut digest, mut pubkey, mut kid, mut when, mut sig) =
            (None, None, None, None, None, None, None);
        // Exact writer order, no blank lines, no padded or
        // tab-bearing values (proof130): a reordered/spliced
        // sidecar is not a second spelling of a signature.
        const ORDER: [&str; 7] = [
            "job",
            "snapshot",
            "manifest-sha256",
            "public-key",
            "key-id",
            "signed-unix",
            "signature",
        ];
        let mut next = 0usize;
        for line in lines {
            let (k, v) = line
                .split_once('\t')
                .ok_or_else(|| BackupError::Invalid(format!("bad signature line {line:?}")))?;
            if ORDER.get(next) != Some(&k) {
                return invalid(format!(
                    "signature field {k:?} out of order, duplicate or unknown"
                ));
            }
            next += 1;
            if v.is_empty() || v.trim() != v || v.contains('\t') {
                return invalid(format!("signature field {k:?} value is padded or empty"));
            }
            let slot = match k {
                "job" => &mut job,
                "snapshot" => &mut snap,
                "manifest-sha256" => &mut digest,
                "public-key" => &mut pubkey,
                "key-id" => &mut kid,
                "signed-unix" => &mut when,
                _ => &mut sig,
            };
            *slot = Some(v.to_string());
        }
        let need = |v: Option<String>, name: &str| {
            v.ok_or_else(|| BackupError::Invalid(format!("signature sidecar missing {name}")))
        };
        let job_id = need(job, "job")?;
        let snapshot_id = need(snap, "snapshot")?;
        let manifest_sha256 = need(digest, "manifest-sha256")?;
        if !crate::is_lower_sha256_hex(&manifest_sha256) {
            return invalid("signature manifest-sha256 is not lowercase 64 hex digits");
        }
        let pubkey_hex = need(pubkey, "public-key")?;
        if pubkey_hex.len() != 64
            || !pubkey_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return invalid("signature public-key is not lowercase 64 hex digits");
        }
        let public_key = parse_hex_32(&pubkey_hex, "public key")?;
        if need(kid, "key-id")? != key_id(&public_key) {
            return invalid("signature key-id does not match its public key");
        }
        let signed_unix: u64 = crate::parse_canonical_u64(&need(when, "signed-unix")?)
            .ok_or_else(|| BackupError::Invalid("signature signed-unix is not canonical".into()))?;
        let sig_hex = need(sig, "signature")?;
        if sig_hex.len() != 128
            || !sig_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return invalid("signature must be exactly 128 lowercase hex characters");
        }
        let mut signature = [0u8; 64];
        for i in 0..64 {
            signature[i] = u8::from_str_radix(&sig_hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| BackupError::Invalid("signature is not valid hex".into()))?;
        }
        if job_id.is_empty()
            || snapshot_id.is_empty()
            || job_id.chars().any(char::is_control)
            || snapshot_id.chars().any(char::is_control)
            || crate::has_invisible_format(&job_id)
            || crate::has_invisible_format(&snapshot_id)
        {
            return invalid("signature job/snapshot empty or holds control/format characters");
        }
        Ok(Self {
            job_id,
            snapshot_id,
            manifest_sha256,
            public_key,
            signature,
            signed_unix,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SignatureVerdict {
    /// No sidecar: digest chain only, as before Leap-23.
    #[default]
    Unsigned,
    /// Valid signature by a configured trusted key.
    Trusted { key_id: String, signed_unix: u64 },
    /// Valid signature, but the key is not in the trusted set
    /// (or no trusted set was configured).
    Untrusted { key_id: String, signed_unix: u64 },
    /// Sidecar present but does not bind this manifest: tamper,
    /// splice, or corruption. The reason names which.
    Invalid(String),
}

impl SignatureVerdict {
    pub fn label(&self) -> String {
        match self {
            SignatureVerdict::Unsigned => "unsigned".into(),
            SignatureVerdict::Trusted { key_id, .. } => {
                format!("signed, trusted key {key_id}")
            }
            SignatureVerdict::Untrusted { key_id, .. } => {
                format!("signed by untrusted key {key_id}")
            }
            SignatureVerdict::Invalid(why) => format!("INVALID signature: {why}"),
        }
    }
    pub fn is_trusted(&self) -> bool {
        matches!(self, SignatureVerdict::Trusted { .. })
    }
}

fn refuse_symlink_dir(dir: &Path, what: &str) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            invalid(format!("{what} {} is not a real directory", dir.display()))
        }
        Ok(_) => Ok(()),
        Err(e) => Err(BackupError::NotFound(format!(
            "{what} {}: {e}",
            dir.display()
        ))),
    }
}

/// Sign one snapshot's manifest. The manifest must parse and
/// belong to `job_id`; the sidecar is written atomically
/// (temp + rename, fsynced) and a symlinked sidecar path is
/// refused rather than followed. Re-signing replaces the
/// sidecar (key rotation is re-sign + trust the new key).
pub fn sign_manifest(
    snapshot_dir: &Path,
    job_id: &str,
    seed: &[u8; 32],
    signed_unix: u64,
) -> Result<ManifestSignature> {
    refuse_symlink_dir(snapshot_dir, "snapshot")?;
    let text = read_manifest_text(snapshot_dir)?;
    let manifest = crate::SnapshotManifest::from_text(&text)?;
    if manifest.job_id != job_id {
        return invalid(format!(
            "manifest belongs to job {:?}, not {job_id:?}; refusing to sign",
            manifest.job_id
        ));
    }
    let digest = sha256(text.as_bytes());
    let public_key = ed25519_public_key(seed);
    let signature = sign_ed25519(
        seed,
        &signed_message(job_id, &manifest.snapshot_id, &digest),
    );
    let sig = ManifestSignature {
        job_id: job_id.to_string(),
        snapshot_id: manifest.snapshot_id.clone(),
        manifest_sha256: hex(&digest),
        public_key,
        signature,
        signed_unix,
    };
    let target = snapshot_dir.join(SIGNATURE_NAME);
    if let Ok(m) = fs::symlink_metadata(&target) {
        if m.file_type().is_symlink() || !m.is_file() {
            return invalid(format!(
                "{} is not a regular file; refusing to replace it",
                target.display()
            ));
        }
    }
    let (tmp, mut f) = create_unique_temp(snapshot_dir, "manifest-sig")?;
    {
        f.write_all(sig.to_text().as_bytes())?;
        f.sync_all()?;
    }
    if let Err(e) = rename_replace(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(sig)
}

/// Load a snapshot's exact `manifest.sig` text, if present
/// (Leap-24: bundle export carries these exact bytes).
/// Symlinked/oversized/non-UTF-8 sidecars are refused, never
/// followed or truncated.
pub fn load_signature_text(snapshot_dir: &Path) -> Result<Option<String>> {
    let path = snapshot_dir.join(SIGNATURE_NAME);
    let meta = match fs::symlink_metadata(&path) {
        Err(_) => return Ok(None),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return invalid("manifest.sig is not a regular file");
    }
    let mut bytes = Vec::new();
    crate::open_regular_no_follow(&path)?
        .take(MAX_SIGNATURE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SIGNATURE_BYTES {
        return invalid("manifest.sig is oversized");
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| BackupError::Invalid("manifest.sig is not UTF-8".into()))
}

/// Verify a sidecar's exact text against exact manifest bytes
/// (Leap-24: the same check for a snapshot directory and for
/// a signature record inside a `.crabbundle`, so a bundle
/// cannot claim a weaker verdict than the snapshot would).
/// `None` is unsigned; with no trusted keys a valid signature
/// is untrusted, never trusted.
pub fn verify_signature_text(
    manifest_text: &str,
    signature_text: Option<&str>,
    trusted: &[[u8; 32]],
) -> SignatureVerdict {
    if trusted.len() > MAX_TRUSTED_KEYS {
        return SignatureVerdict::Invalid(format!(
            "more than {MAX_TRUSTED_KEYS} trusted keys configured"
        ));
    }
    let Some(text) = signature_text else {
        return SignatureVerdict::Unsigned;
    };
    if text.len() as u64 > MAX_SIGNATURE_BYTES {
        return SignatureVerdict::Invalid("manifest.sig is oversized".into());
    }
    let sig = match ManifestSignature::from_text(text) {
        Ok(s) => s,
        Err(e) => return SignatureVerdict::Invalid(e.to_string()),
    };
    let manifest = match crate::SnapshotManifest::from_text(manifest_text) {
        Ok(m) => m,
        Err(e) => return SignatureVerdict::Invalid(format!("manifest unparseable: {e}")),
    };
    if sig.job_id != manifest.job_id {
        return SignatureVerdict::Invalid(format!(
            "sidecar is for job {:?}, manifest is job {:?} (spliced sidecar)",
            sig.job_id, manifest.job_id
        ));
    }
    if sig.snapshot_id != manifest.snapshot_id {
        return SignatureVerdict::Invalid(format!(
            "sidecar is for snapshot {:?}, manifest is {:?} (spliced sidecar)",
            sig.snapshot_id, manifest.snapshot_id
        ));
    }
    let digest = sha256(manifest_text.as_bytes());
    if sig.manifest_sha256 != hex(&digest) {
        return SignatureVerdict::Invalid(
            "manifest bytes changed since signing (digest mismatch)".into(),
        );
    }
    let msg = signed_message(&sig.job_id, &sig.snapshot_id, &digest);
    if !verify_ed25519(&sig.public_key, &msg, &sig.signature) {
        return SignatureVerdict::Invalid("Ed25519 signature does not verify".into());
    }
    if trusted.contains(&sig.public_key) {
        SignatureVerdict::Trusted {
            key_id: sig.key_id(),
            signed_unix: sig.signed_unix,
        }
    } else {
        SignatureVerdict::Untrusted {
            key_id: sig.key_id(),
            signed_unix: sig.signed_unix,
        }
    }
}

/// Verify one snapshot's sidecar against its manifest bytes
/// and the trusted key set.
pub fn verify_manifest_signature(snapshot_dir: &Path, trusted: &[[u8; 32]]) -> SignatureVerdict {
    let text = match load_signature_text(snapshot_dir) {
        Ok(t) => t,
        Err(e) => return SignatureVerdict::Invalid(e.to_string()),
    };
    if text.is_none() {
        // Preserve the oversized-trusted-set verdict even for
        // unsigned snapshots (verify_signature_text checks it).
        return verify_signature_text("", None, trusted);
    }
    let manifest_text = match read_manifest_text(snapshot_dir) {
        Ok(t) => t,
        Err(e) => return SignatureVerdict::Invalid(format!("manifest unreadable: {e}")),
    };
    verify_signature_text(&manifest_text, text.as_deref(), trusted)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureReport {
    /// (snapshot id, verdict), oldest first.
    pub rows: Vec<(String, SignatureVerdict)>,
    pub trusted: usize,
    pub untrusted: usize,
    pub unsigned: usize,
    pub invalid: usize,
    /// Parent-digest chain breaks found while walking (a child
    /// whose recorded parent digest does not match the parent
    /// manifest on disk, or whose parent is missing while a
    /// digest is recorded).
    pub chain_breaks: Vec<String>,
}

impl SignatureReport {
    /// Everything present is trusted and the chain is intact.
    /// Unsigned snapshots make this false only under
    /// `require_signed`; invalid/untrusted/chain breaks always do.
    pub fn ok(&self, require_signed: bool) -> bool {
        self.invalid == 0
            && self.untrusted == 0
            && self.chain_breaks.is_empty()
            && (!require_signed || self.unsigned == 0)
            && !self.rows.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} snapshot(s): {} trusted, {} untrusted, {} unsigned, {} invalid, {} chain break(s)",
            self.rows.len(),
            self.trusted,
            self.untrusted,
            self.unsigned,
            self.invalid,
            self.chain_breaks.len()
        )
    }
    pub fn report_text(&self) -> String {
        let mut out = String::new();
        for (id, verdict) in &self.rows {
            out.push_str(&format!("{id}: {}\n", verdict.label()));
        }
        for b in &self.chain_breaks {
            out.push_str(&format!("chain break: {b}\n"));
        }
        out.push_str(&format!("{}\n", self.summary()));
        out
    }
}

/// Verify every snapshot of a job: sidecars plus the parent
/// digest chain, oldest first.
pub fn verify_job_signatures(job: &BackupJob, trusted: &[[u8; 32]]) -> SignatureReport {
    let snaps = list_snapshots(job);
    let mut report = SignatureReport::default();
    let mut prev: Option<(String, String)> = None; // (id, manifest digest hex)
    for snap in &snaps {
        let verdict = verify_manifest_signature(&snap.dir, trusted);
        match &verdict {
            SignatureVerdict::Trusted { .. } => report.trusted += 1,
            SignatureVerdict::Untrusted { .. } => report.untrusted += 1,
            SignatureVerdict::Unsigned => report.unsigned += 1,
            SignatureVerdict::Invalid(_) => report.invalid += 1,
        }
        report.rows.push((snap.id.clone(), verdict));
        if let Some(recorded) = &snap.manifest.parent_manifest_sha256 {
            match &prev {
                Some((pid, pdigest)) => {
                    if snap.manifest.parent_id.as_deref() != Some(pid.as_str())
                        || recorded != pdigest
                    {
                        report.chain_breaks.push(format!(
                            "{} records parent {:?} digest {}…, previous snapshot is {} digest {}…",
                            snap.id,
                            snap.manifest.parent_id,
                            &recorded[..8.min(recorded.len())],
                            pid,
                            &pdigest[..8]
                        ));
                    }
                }
                None => report.chain_breaks.push(format!(
                    "{} records a parent digest but no earlier snapshot is present",
                    snap.id
                )),
            }
        }
        let digest = read_manifest_text(&snap.dir)
            .map(|t| hex(&sha256(t.as_bytes())))
            .unwrap_or_default();
        prev = Some((snap.id.clone(), digest));
    }
    report
}

/// Sign every snapshot of a job (oldest first). Returns the
/// signatures written; stops at the first failure, naming the
/// snapshot, with earlier sidecars already in place.
pub fn sign_all_manifests(
    job: &BackupJob,
    seed: &[u8; 32],
    signed_unix: u64,
) -> Result<Vec<ManifestSignature>> {
    let snaps = list_snapshots(job);
    if snaps.is_empty() {
        return invalid(format!("job {:?} has no snapshots to sign", job.id));
    }
    let mut out = Vec::new();
    for snap in &snaps {
        let sig = sign_manifest(&snap.dir, &job.id, seed, signed_unix)
            .map_err(|e| BackupError::Invalid(format!("signing snapshot {}: {e}", snap.id)))?;
        out.push(sig);
    }
    Ok(out)
}

pub fn signature_path(snapshot_dir: &Path) -> PathBuf {
    snapshot_dir.join(SIGNATURE_NAME)
}

// ---------- signing-key rotation (Swoop-D) ----------
//
// GAPS.md owed key rotation: Leap-23/25/26 made it a manual
// generate + re-sign-all + trust-the-new-key sequence with no
// guard rails. Rotation here is plan-first like shared-store
// migration: the plan names every snapshot, its current
// signing key, and any invalid sidecar, and carries a
// fingerprint over exactly that state plus the new public
// key. Execute re-plans under the job lock and refuses a
// changed fingerprint, so the human confirms the rotation
// they actually saw. An invalid existing signature blocks
// rotation outright: re-signing over a tampered manifest
// would launder it into a trusted signature. The seed never
// passes through the plan (public key only, agent-safe) and
// never through the agent facade at all; execute is CLI with
// a seed file, like signing itself.

/// One snapshot in a rotation plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationRow {
    pub snapshot_id: String,
    /// Current signing key id, `None` when unsigned.
    pub current_key_id: Option<String>,
    /// Why this snapshot blocks rotation (invalid sidecar),
    /// when it does.
    pub problem: Option<String>,
}

/// Plan-first key rotation for one job: what would be
/// re-signed, from which keys, to which new key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationPlan {
    pub job_id: String,
    pub rows: Vec<RotationRow>,
    /// Distinct current signing key ids, sorted.
    pub current_key_ids: Vec<String>,
    pub unsigned: usize,
    pub new_public_key: [u8; 32],
    pub new_key_id: String,
    /// Confirmation fingerprint over job, snapshot ids,
    /// manifest digests, current key ids, and the new public
    /// key. Any change to that state changes the fingerprint.
    pub fingerprint: String,
    /// Refusal reasons; empty means rotation may execute.
    pub problems: Vec<String>,
}

impl RotationPlan {
    pub fn is_ready(&self) -> bool {
        self.problems.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.is_ready() {
            format!(
                "rotate {}: {} snapshot(s) from key(s) {} ({} unsigned) to new key {}",
                self.job_id,
                self.rows.len(),
                if self.current_key_ids.is_empty() {
                    "none".to_string()
                } else {
                    self.current_key_ids.join(", ")
                },
                self.unsigned,
                self.new_key_id
            )
        } else {
            format!(
                "cannot rotate {}: {}",
                self.job_id,
                self.problems.join("; ")
            )
        }
    }
    pub fn plan_text(&self) -> String {
        let mut out = String::new();
        for row in &self.rows {
            out.push_str(&format!(
                "{}: {}{}\n",
                row.snapshot_id,
                match &row.current_key_id {
                    Some(id) => format!("signed by key {id}"),
                    None => "unsigned".to_string(),
                },
                match &row.problem {
                    Some(p) => format!(" — BLOCKED: {p}"),
                    None => String::new(),
                }
            ));
        }
        out.push_str(&format!("{}\n", self.summary()));
        out.push_str(&format!("new public key: {}\n", hex(&self.new_public_key)));
        out.push_str(&format!("fingerprint: {}\n", self.fingerprint));
        out
    }
}

/// What a finished rotation did. Every snapshot was re-signed
/// and then verified trusted under the new key before this
/// report exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationReport {
    pub job_id: String,
    pub snapshots_resigned: usize,
    pub previously_unsigned: usize,
    pub old_key_ids: Vec<String>,
    pub new_public_key: [u8; 32],
    pub new_key_id: String,
}

impl RotationReport {
    pub fn summary(&self) -> String {
        format!(
            "rotated {}: {} snapshot(s) re-signed from key(s) {} to new key {} ({} previously unsigned); trust the new public key {} and retire the old seed",
            self.job_id,
            self.snapshots_resigned,
            if self.old_key_ids.is_empty() {
                "none".to_string()
            } else {
                self.old_key_ids.join(", ")
            },
            self.new_key_id,
            self.previously_unsigned,
            hex(&self.new_public_key)
        )
    }
}

/// Plan rotating `job`'s manifest signatures to
/// `new_public_key`. Read-only: verifies every existing
/// sidecar (valid-but-untrusted is fine — that is the normal
/// rotation case; invalid blocks), and refuses a no-op
/// rotation where the new key already signs everything.
pub fn plan_key_rotation(job: &BackupJob, new_public_key: [u8; 32]) -> RotationPlan {
    let snaps = list_snapshots(job);
    let new_key_id = key_id(&new_public_key);
    let mut rows = Vec::new();
    let mut current_key_ids: Vec<String> = Vec::new();
    let mut unsigned = 0usize;
    let mut problems = Vec::new();
    let mut fingerprint_lines: Vec<String> = vec![
        format!("job|{}", job.id),
        format!("new-key|{}", hex(&new_public_key)),
    ];
    if snaps.is_empty() {
        problems.push(format!("job {:?} has no snapshots to rotate", job.id));
    }
    // A snapshot directory whose manifest no longer parses
    // vanishes from list_snapshots; rotation must not
    // silently skip it (that is exactly the tamper shape
    // rotation exists to refuse laundering). Name every
    // unlisted snapshot directory as a blocker.
    if let Ok(entries) = fs::read_dir(job.snapshots_dir()) {
        let listed: std::collections::HashSet<&Path> =
            snaps.iter().map(|snap| snap.dir.as_path()).collect();
        let mut unlisted: Vec<String> = entries
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                !name.starts_with('.')
                    && fs::symlink_metadata(entry.path())
                        .map(|m| !m.file_type().is_symlink() && m.is_dir())
                        .unwrap_or(false)
                    && !listed.contains(entry.path().as_path())
            })
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        unlisted.sort();
        for name in unlisted {
            problems.push(format!(
                "snapshot directory {name} has an unreadable or unparseable manifest; rotation refuses to skip it — investigate before re-signing"
            ));
            fingerprint_lines.push(format!("unlisted|{name}"));
        }
    }
    for snap in &snaps {
        let verdict = verify_manifest_signature(&snap.dir, &[]);
        let (current_key_id, problem) = match &verdict {
            SignatureVerdict::Unsigned => {
                unsigned += 1;
                (None, None)
            }
            SignatureVerdict::Trusted { key_id, .. }
            | SignatureVerdict::Untrusted { key_id, .. } => (Some(key_id.clone()), None),
            SignatureVerdict::Invalid(why) => {
                problems.push(format!(
                    "snapshot {} has an invalid signature ({why}); rotation would launder it — investigate before re-signing",
                    snap.id
                ));
                (None, Some(why.clone()))
            }
        };
        if let Some(id) = &current_key_id {
            if !current_key_ids.contains(id) {
                current_key_ids.push(id.clone());
            }
        }
        let digest = read_manifest_text(&snap.dir)
            .map(|t| hex(&sha256(t.as_bytes())))
            .unwrap_or_default();
        fingerprint_lines.push(format!(
            "snapshot|{}|{}|{}",
            snap.id,
            digest,
            current_key_id.as_deref().unwrap_or("unsigned")
        ));
        rows.push(RotationRow {
            snapshot_id: snap.id.clone(),
            current_key_id,
            problem,
        });
    }
    current_key_ids.sort();
    if problems.is_empty()
        && unsigned == 0
        && current_key_ids.len() == 1
        && current_key_ids[0] == new_key_id
    {
        problems.push(format!(
            "new key {new_key_id} already signs every snapshot; nothing to rotate"
        ));
    }
    let fingerprint = hex(&sha256(fingerprint_lines.join("\n").as_bytes())[..16]);
    RotationPlan {
        job_id: job.id.clone(),
        rows,
        current_key_ids,
        unsigned,
        new_public_key,
        new_key_id,
        fingerprint,
        problems,
    }
}

/// Execute the rotation `expected_fingerprint` confirmed:
/// re-plan under the job lock, refuse any state change since
/// planning, re-sign every snapshot with `new_seed`, then
/// verify every snapshot trusted under the new key. A
/// failure mid-signing leaves earlier snapshots on the new
/// key and later ones on the old — the error names the
/// snapshot, and re-running rotation (fresh plan) finishes
/// the job; no snapshot is ever left unsigned by rotation.
pub fn execute_key_rotation(
    job: &BackupJob,
    new_seed: &[u8; 32],
    expected_fingerprint: &str,
    signed_unix: u64,
) -> Result<RotationReport> {
    let _lock = crate::lock::JobLock::acquire_for_job(job, "key-rotation")?;
    let new_public_key = ed25519_public_key(new_seed);
    let plan = plan_key_rotation(job, new_public_key);
    if plan.fingerprint != expected_fingerprint {
        return invalid(format!(
            "rotation plan changed since it was reviewed (fingerprint {} != confirmed {}); re-run the plan and confirm the new state",
            plan.fingerprint, expected_fingerprint
        ));
    }
    if !plan.is_ready() {
        return invalid(plan.summary());
    }
    let sigs = sign_all_manifests(job, new_seed, signed_unix)?;
    let verify = verify_job_signatures(job, &[new_public_key]);
    if verify.trusted != sigs.len() || !verify.chain_breaks.is_empty() {
        return invalid(format!(
            "rotation re-signed {} snapshot(s) but post-rotation verification failed: {}",
            sigs.len(),
            verify.summary()
        ));
    }
    Ok(RotationReport {
        job_id: job.id.clone(),
        snapshots_resigned: sigs.len(),
        previously_unsigned: plan.unsigned,
        old_key_ids: plan.current_key_ids,
        new_public_key,
        new_key_id: plan.new_key_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{run_backup, Retention, Schedule};

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-sign-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn job_with_snapshots(tag: &str, runs: usize) -> (PathBuf, BackupJob) {
        let root = tempdir(tag);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let mut job = BackupJob::new("Sign Job", vec![src.clone()], root.join("dest"));
        job.schedule = Schedule::Manual;
        job.retention = Retention::default();
        for i in 0..runs {
            fs::write(src.join("a.txt"), format!("version {i}")).unwrap();
            run_backup(&job, 1_700_000_000 + i as u64 * 3600).unwrap();
        }
        (root, job)
    }

    const SEED: [u8; 32] = [7u8; 32];

    #[test]
    fn sign_then_verify_trusted_untrusted_unsigned() {
        let (root, job) = job_with_snapshots("basic", 2);
        let snaps = list_snapshots(&job);
        assert_eq!(snaps.len(), 2);
        // Unsigned before signing.
        let report = verify_job_signatures(&job, &[]);
        assert_eq!(report.unsigned, 2);
        assert!(report.ok(false));
        assert!(!report.ok(true));
        let sigs = sign_all_manifests(&job, &SEED, 1_700_100_000).unwrap();
        assert_eq!(sigs.len(), 2);
        let pubkey = ed25519_public_key(&SEED);
        assert_eq!(sigs[0].public_key, pubkey);
        // No trusted set: valid but untrusted, never trusted.
        let report = verify_job_signatures(&job, &[]);
        assert_eq!(report.untrusted, 2);
        assert!(!report.ok(false));
        // Trusted set: all trusted, chain intact.
        let report = verify_job_signatures(&job, &[pubkey]);
        assert_eq!(report.trusted, 2);
        assert!(report.chain_breaks.is_empty(), "{:?}", report.chain_breaks);
        assert!(report.ok(true));
        assert!(report.report_text().contains("trusted key"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn key_rotation_plan_execute_and_guards() {
        let (root, job) = job_with_snapshots("rotate", 2);
        let old_seed = [7u8; 32];
        let new_seed = [9u8; 32];
        sign_all_manifests(&job, &old_seed, 1_700_100_000).unwrap();
        let new_pub = ed25519_public_key(&new_seed);
        let plan = plan_key_rotation(&job, new_pub);
        assert!(plan.is_ready(), "{}", plan.summary());
        assert_eq!(
            plan.current_key_ids,
            vec![key_id(&ed25519_public_key(&old_seed))]
        );
        assert_eq!(plan.unsigned, 0);
        // Wrong fingerprint refuses, nothing re-signed.
        assert!(execute_key_rotation(&job, &new_seed, "deadbeef", 1_700_200_000).is_err());
        assert_eq!(
            verify_job_signatures(&job, &[ed25519_public_key(&old_seed)]).trusted,
            2
        );
        // Confirmed fingerprint rotates; old key no longer
        // trusted, new key trusted everywhere.
        let report =
            execute_key_rotation(&job, &new_seed, &plan.fingerprint, 1_700_200_000).unwrap();
        assert_eq!(report.snapshots_resigned, 2);
        assert_eq!(verify_job_signatures(&job, &[new_pub]).trusted, 2);
        assert_eq!(
            verify_job_signatures(&job, &[ed25519_public_key(&old_seed)]).untrusted,
            2
        );
        // Rotating to the same key is a refused no-op.
        let noop = plan_key_rotation(&job, new_pub);
        assert!(!noop.is_ready());
        assert!(noop.summary().contains("already signs"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn key_rotation_refuses_invalid_sidecar_and_signs_unsigned() {
        let (root, job) = job_with_snapshots("rotate-bad", 2);
        let new_seed = [9u8; 32];
        let new_pub = ed25519_public_key(&new_seed);
        // Unsigned snapshots rotate (and get signed).
        let plan = plan_key_rotation(&job, new_pub);
        assert!(plan.is_ready() && plan.unsigned == 2);
        // Tamper one manifest after signing: invalid blocks.
        sign_all_manifests(&job, &[7u8; 32], 1_700_100_000).unwrap();
        let snaps = list_snapshots(&job);
        let manifest = snaps[0].dir.join("manifest.txt");
        let mut text = fs::read_to_string(&manifest).unwrap();
        text.push_str("# tampered\n");
        fs::write(&manifest, text).unwrap();
        let plan = plan_key_rotation(&job, new_pub);
        assert!(!plan.is_ready());
        assert!(
            plan.summary().contains("unparseable manifest"),
            "{}",
            plan.summary()
        );
        assert!(execute_key_rotation(&job, &new_seed, &plan.fingerprint, 1_700_200_000).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn tampered_manifest_and_spliced_sidecar_are_invalid() {
        let (root, job) = job_with_snapshots("tamper", 2);
        sign_all_manifests(&job, &SEED, 1).unwrap();
        let snaps = list_snapshots(&job);
        let pubkey = ed25519_public_key(&SEED);
        // Splice: copy snapshot 1's sidecar onto snapshot 2.
        fs::copy(
            snaps[0].dir.join(SIGNATURE_NAME),
            snaps[1].dir.join(SIGNATURE_NAME),
        )
        .unwrap();
        match verify_manifest_signature(&snaps[1].dir, &[pubkey]) {
            SignatureVerdict::Invalid(why) => assert!(why.contains("spliced"), "{why}"),
            other => panic!("expected invalid splice, got {other:?}"),
        }
        // Tamper: re-sign 2, then edit its manifest bytes.
        sign_manifest(&snaps[1].dir, &job.id, &SEED, 2).unwrap();
        let mpath = snaps[1].dir.join(crate::MANIFEST_NAME);
        let mut text = fs::read_to_string(&mpath).unwrap();
        text.push_str("# hand edit\n");
        fs::write(&mpath, text).unwrap();
        match verify_manifest_signature(&snaps[1].dir, &[pubkey]) {
            SignatureVerdict::Invalid(why) => {
                assert!(
                    why.contains("digest") || why.contains("unparseable"),
                    "{why}"
                )
            }
            other => panic!("expected invalid tamper, got {other:?}"),
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn wrong_key_and_forged_signature_are_not_trusted() {
        let (root, job) = job_with_snapshots("wrongkey", 1);
        sign_all_manifests(&job, &SEED, 1).unwrap();
        let snaps = list_snapshots(&job);
        let other = ed25519_public_key(&[9u8; 32]);
        assert!(matches!(
            verify_manifest_signature(&snaps[0].dir, &[other]),
            SignatureVerdict::Untrusted { .. }
        ));
        // Forge: flip a signature hex digit in the sidecar.
        let path = snaps[0].dir.join(SIGNATURE_NAME);
        let text = fs::read_to_string(&path).unwrap();
        let forged = text.replacen("signature\t", "signature\t0", 1);
        // (length now wrong -> malformed) and a same-length flip:
        fs::write(&path, &forged).unwrap();
        assert!(matches!(
            verify_manifest_signature(&snaps[0].dir, &[ed25519_public_key(&SEED)]),
            SignatureVerdict::Invalid(_)
        ));
        sign_manifest(&snaps[0].dir, &job.id, &SEED, 3).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let mut chars: Vec<char> = text.chars().collect();
        let pos = text.rfind("signature\t").unwrap() + "signature\t".len();
        chars[pos] = if chars[pos] == '0' { '1' } else { '0' };
        fs::write(&path, chars.into_iter().collect::<String>()).unwrap();
        match verify_manifest_signature(&snaps[0].dir, &[ed25519_public_key(&SEED)]) {
            SignatureVerdict::Invalid(why) => assert!(why.contains("does not verify"), "{why}"),
            other => panic!("expected invalid forge, got {other:?}"),
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn sidecar_text_round_trips_and_rejects_junk() {
        let (root, job) = job_with_snapshots("roundtrip", 1);
        let sigs = sign_all_manifests(&job, &SEED, 42).unwrap();
        let text = sigs[0].to_text();
        assert_eq!(ManifestSignature::from_text(&text).unwrap(), sigs[0]);
        assert!(ManifestSignature::from_text("nope\n").is_err());
        assert!(ManifestSignature::from_text(&text.replace("key-id\t", "key-id\t00")).is_err());
        assert!(ManifestSignature::from_text(&format!("{text}extra\t1\n")).is_err());
        assert!(ManifestSignature::from_text(&format!("{text}job\tx\n")).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn key_files_parse_and_refuse_junk() {
        let root = tempdir("keys");
        let seed_path = root.join("seed.txt");
        fs::write(&seed_path, format!("# my key\n{}\n", hex(&SEED))).unwrap();
        assert_eq!(load_signing_seed(&seed_path).unwrap(), SEED);
        fs::write(&seed_path, "abcd\n").unwrap();
        assert!(load_signing_seed(&seed_path).is_err());
        fs::write(&seed_path, format!("{}\n", "z".repeat(64))).unwrap();
        assert!(load_signing_seed(&seed_path).is_err());
        assert!(load_signing_seed(&root.join("missing")).is_err());
        assert_eq!(parse_hex_32(&hex(&SEED), "seed").unwrap(), SEED);
        assert!(parse_hex_32("00", "seed").is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn signing_refuses_wrong_job_and_empty_job() {
        let (root, job) = job_with_snapshots("wrongjob", 1);
        let snaps = list_snapshots(&job);
        assert!(sign_manifest(&snaps[0].dir, "other-job", &SEED, 1).is_err());
        let empty = BackupJob::new("Empty", vec![root.join("src")], root.join("nowhere"));
        assert!(sign_all_manifests(&empty, &SEED, 1).is_err());
        assert!(!verify_job_signatures(&empty, &[]).ok(false));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn chain_break_is_reported() {
        let (root, job) = job_with_snapshots("chain", 2);
        sign_all_manifests(&job, &SEED, 1).unwrap();
        // Remove the first snapshot: the second now records a
        // parent digest with no earlier snapshot present.
        let snaps = list_snapshots(&job);
        fs::remove_dir_all(&snaps[0].dir).unwrap();
        let report = verify_job_signatures(&job, &[ed25519_public_key(&SEED)]);
        assert_eq!(report.chain_breaks.len(), 1, "{:?}", report.chain_breaks);
        assert!(!report.ok(true));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn generate_signing_key_creates_owner_only_and_refuses_overwrite() {
        let root = tempdir("genkey");
        let path = root.join("keys").join("seed.txt");
        let public = generate_signing_key(&path).unwrap();
        let seed = load_signing_seed(&path).unwrap();
        assert_eq!(public_key_for_seed(&seed), public);
        assert_eq!(key_id(&public).len(), 16);
        // Second generation over the same file refuses and
        // leaves the original seed untouched.
        assert!(generate_signing_key(&path).is_err());
        assert_eq!(load_signing_seed(&path).unwrap(), seed);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "seed file must be owner-only");
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn auto_sign_custody_signs_before_landing_and_bad_key_fails_fast() {
        let root = tempdir("autosign");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "alpha").unwrap();
        let seed_path = root.join("seed.txt");
        let public = generate_signing_key(&seed_path).unwrap();
        let mut job = BackupJob::new("Auto", vec![src.clone()], root.join("dest"));
        job.signing_key_file = Some(seed_path.clone());
        let report = run_backup(&job, 1_700_000_000).unwrap();
        assert_eq!(
            report.signed_key_id.as_deref(),
            Some(key_id(&public).as_str())
        );
        assert!(report.snapshot_dir.join(SIGNATURE_NAME).is_file());
        let verdicts = verify_job_signatures(&job, &[public]);
        assert_eq!(verdicts.trusted, 1);
        assert!(verdicts.ok(true));
        // A bad key path fails before any snapshot lands.
        let mut bad = BackupJob::new("Bad", vec![src], root.join("dest2"));
        bad.signing_key_file = Some(root.join("missing-seed.txt"));
        assert!(run_backup(&bad, 1_700_000_000).is_err());
        assert!(list_snapshots(&bad).is_empty(), "no snapshot on bad key");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn signing_does_not_write_through_planted_temp_symlink() {
        let (root, job) = job_with_snapshots("planted", 1);
        let snaps = list_snapshots(&job);
        let victim = root.join("victim.txt");
        fs::write(&victim, b"keep me").unwrap();
        std::os::unix::fs::symlink(&victim, snaps[0].dir.join(".manifest.sig.tmp")).unwrap();
        // Unique create_new temp names: planted symlink untouched.
        assert!(sign_manifest(&snaps[0].dir, &job.id, &SEED, 1_700_100_000).is_ok());
        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn proof54_signature_canonical_and_key_file_trailing() {
        let seed = [7u8; 32];
        let public_key = ed25519_public_key(&seed);
        let sig = ManifestSignature {
            job_id: "j".into(),
            snapshot_id: "s".into(),
            manifest_sha256: "ab".repeat(32),
            public_key,
            signature: [3u8; 64],
            signed_unix: 1,
        };
        let text = sig.to_text();
        assert!(ManifestSignature::from_text(&text).is_ok());
        for bad in [
            text.replace(&"ab".repeat(32), &"AB".repeat(32)),
            text.replace(&hex(&public_key), &hex(&public_key).to_ascii_uppercase()),
            text.replace("signed-unix\t1", "signed-unix\t001"),
            text.replace("signed-unix\t1", "signed-unix\t+1"),
            text.replace("job\tj", "job\tj\u{202e}"),
            text.replace(&"03".repeat(64), &("03".repeat(63) + "0A")),
        ] {
            assert!(ManifestSignature::from_text(&bad).is_err(), "{bad:?}");
        }
        // A second key line is a spliced key file, not a label.
        let dir = std::env::temp_dir().join(format!("crabby-proof54-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seed.txt");
        fs::write(&path, format!("{}\n{}\n", "ab".repeat(32), "cd".repeat(32))).unwrap();
        assert!(load_signing_seed(&path).is_err());
        fs::write(&path, format!("# label\n{}\n# done\n", "ab".repeat(32))).unwrap();
        assert!(load_signing_seed(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof130_signing_exact_no_trim_repair_or_reorder() {
        let seed = [7u8; 32];
        let public_key = ed25519_public_key(&seed);
        let sig = ManifestSignature {
            job_id: "j".into(),
            snapshot_id: "s".into(),
            manifest_sha256: "ab".repeat(32),
            public_key,
            signature: [3u8; 64],
            signed_unix: 1,
        };
        let text = sig.to_text();
        assert!(ManifestSignature::from_text(&text).is_ok());
        // Padded identities, blank lines spliced in, and
        // out-of-order fields are not spellings to_text emits.
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(1, 2);
        let reordered = lines.join("\n") + "\n";
        for bad in [
            text.replace("job\tj", "job\t j"),
            text.replace("job\tj", "job\tj "),
            text.replace("snapshot\ts", "snapshot\ts\t"),
            text.replacen('\n', "\n\n", 1),
            reordered,
        ] {
            assert!(ManifestSignature::from_text(&bad).is_err(), "{bad:?}");
        }
        // Key hex is exact: padding is not trimmed into trust.
        assert!(parse_hex_32(&format!(" {}", hex(&seed)), "seed").is_err());
        assert!(parse_hex_32(&format!("{}\n", hex(&seed)), "seed").is_err());
        let dir = std::env::temp_dir().join(format!("crabby-proof130-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seed.txt");
        for bad in [
            format!(" {}\n", "ab".repeat(32)),
            format!("{} \n", "ab".repeat(32)),
            format!(" # label\n{}\n", "ab".repeat(32)),
            format!(" \n{}\n", "ab".repeat(32)),
        ] {
            fs::write(&path, &bad).unwrap();
            assert!(load_signing_seed(&path).is_err(), "{bad:?}");
        }
        fs::write(&path, format!("# label\n\n{}\n", "ab".repeat(32))).unwrap();
        assert!(load_signing_seed(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Public key for a signing seed (display/trust lists).
pub fn public_key_for_seed(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_public_key(seed)
}

/// Generate a fresh signing seed file (Leap-25): 32 bytes
/// from the OS entropy source, written as one hex line,
/// create-new (an existing file is refused, never
/// overwritten), owner-only permissions on Unix. Returns
/// the public key; the seed itself is only in the file.
/// Entropy is foundation's OS source (/dev/urandom on Unix,
/// BCryptGenRandom on Windows); if it is unavailable this
/// refuses honestly instead of inventing randomness.
pub fn generate_signing_key(path: &Path) -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    foundation::tls::fill_random(&mut seed)
        .map_err(|e| BackupError::Invalid(format!("entropy source unavailable: {e}")))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| {
        BackupError::Invalid(format!(
            "signing key file {} not created (refusing to overwrite?): {e}",
            path.display()
        ))
    })?;
    file.write_all(
        format!(
            "# Crabby Backup signing seed - keep owner-only, out of the backup destination\n{}\n",
            hex(&seed)
        )
        .as_bytes(),
    )?;
    file.sync_all()?;
    Ok(ed25519_public_key(&seed))
}
