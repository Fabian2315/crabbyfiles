//! Self-contained snapshot bundles (`.crabbundle`): one file
//! carrying a snapshot's manifest plus every chunk and legacy
//! plain file it references, so a snapshot can move to another
//! machine/destination without dragging the whole job folder
//! (the honest limit in [`crate::dedup`]: a snapshot folder
//! alone is not self-contained).
//!
//! Format (all integers big-endian):
//! ```text
//! "CRABBY-BUNDLE 1\n"
//! record*  kind:u8  name_len:u32  name  data_len:u64
//!          sha256_hex:[u8;64]  data
//! kind 'M' manifest (name = snapshot id, exactly one, first)
//! kind 'S' manifest signature sidecar (name = snapshot id,
//!          at most one, exact `manifest.sig` text; Leap-24)
//! kind 'C' chunk    (name = chunk SHA-256 hex)
//! kind 'F' legacy plain file (name = manifest rel_path)
//! ```
//! Every record's bytes are hash-checked against its header on
//! inspect/import, and the record set is cross-checked against
//! the manifest: a missing referenced chunk/file, an
//! unreferenced extra record, a duplicate, a traversal name or
//! a case collision is refused, never partially imported.
//! Import is plan-first ([`plan_bundle_import`]) and executes
//! under the per-job lock into a `.partial-` snapshot directory
//! renamed into place, exactly like a backup run; an existing
//! snapshot id is refused, never overwritten. Empty dirs and
//! materialized symlinks are recreated from the manifest.
//!
//! Signed bundles (Leap-24): when the snapshot carries a
//! Leap-23 `manifest.sig` sidecar, export carries its exact
//! bytes as the 'S' record (an invalid sidecar refuses the
//! export — bad signatures are never propagated). Inspect /
//! plan / import verify it against the bundled manifest bytes
//! with the same verdicts as a snapshot directory
//! (trusted / untrusted / unsigned); an invalid signature
//! refuses the bundle outright, and a [`BundleTrustPolicy`]
//! can require signed or trusted. Import lands the sidecar
//! next to the imported manifest, so the destination snapshot
//! verifies exactly like the source. Unsigned bundles (every
//! pre-Leap-24 bundle) still import as unsigned; a signed
//! bundle read by a pre-Leap-24 reader fails closed on the
//! unknown 'S' record kind rather than silently dropping the
//! signature.
//!
//! Honest limits: a bundle is not encrypted (`.crabenc` is
//! the encryption layer) and not compressed (chunk records
//! carry plain bytes; Leap-29 store compression is decoded
//! on export and re-applied on import), and carries one
//! snapshot only — its parent chain link stays a digest
//! reference to a snapshot the destination may not have.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use foundation::crypto::Sha256;

use crate::dedup::{
    chunk_path, chunk_present, read_chunk_plain, store_chunk_plain, store_for_snapshot,
    CHUNK_MAX_LEN,
};
use crate::lock::JobLock;
use crate::signing::{
    load_signature_text, verify_signature_text, SignatureVerdict, MAX_SIGNATURE_BYTES,
    SIGNATURE_NAME,
};
use crate::{
    check_case_collisions, check_rel_path, create_symlink, create_unique_temp, ensure_real_dir,
    ensure_rel_dirs, hex, invalid, is_sha256_hex, read_manifest_text, remove_partial_dir,
    BackupError, Result, SnapshotManifest, MANIFEST_NAME,
};

pub const BUNDLE_MAGIC: &[u8] = b"CRABBY-BUNDLE 1\n";
const MAX_RECORDS: usize = 4_000_000;
const MAX_NAME_LEN: usize = 8192;
const IO_BLOCK: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleInfo {
    pub job_id: String,
    pub job_name: String,
    pub snapshot_id: String,
    pub created_unix: u64,
    pub files: usize,
    pub chunks: usize,
    pub legacy_files: usize,
    /// Sum of manifest file sizes (logical content bytes).
    pub content_bytes: u64,
    /// Sum of chunk + legacy record payload bytes in the bundle.
    pub stored_bytes: u64,
    /// Manifest signature verdict (Leap-24): trusted only
    /// against a caller-configured trusted key; a valid
    /// signature with no trusted set is untrusted, an absent
    /// sidecar is unsigned. Invalid signatures never reach
    /// here — inspect/import refuse them.
    pub signature: SignatureVerdict,
}

/// Trust policy for bundle inspect/plan/import (Leap-24).
/// Default: no trusted keys, unsigned allowed (a valid
/// signature still reports untrusted, an invalid one still
/// refuses). `require_trusted` implies `require_signed`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleTrustPolicy {
    pub trusted_keys: Vec<[u8; 32]>,
    pub require_signed: bool,
    pub require_trusted: bool,
}

impl BundleTrustPolicy {
    pub fn check(&self, verdict: &SignatureVerdict) -> Result<()> {
        match verdict {
            SignatureVerdict::Invalid(why) => {
                invalid(format!("bundle signature is invalid: {why}"))
            }
            SignatureVerdict::Unsigned if self.require_signed || self.require_trusted => {
                invalid("bundle is unsigned and a signed bundle is required")
            }
            SignatureVerdict::Untrusted { key_id, .. } if self.require_trusted => invalid(format!(
                "bundle is signed by untrusted key {key_id} and a trusted key is required"
            )),
            _ => Ok(()),
        }
    }
}

impl BundleInfo {
    pub fn summary(&self) -> String {
        format!(
            "bundle of snapshot {} (job {:?}, {}): {} file(s), {} chunk(s), {} legacy file(s), {} content / {} stored, {}", 
            self.snapshot_id,
            self.job_name,
            self.job_id,
            self.files,
            self.chunks,
            self.legacy_files,
            crate::human_bytes(self.content_bytes),
            crate::human_bytes(self.stored_bytes),
            self.signature.label(),
        )
    }
}

fn hash_stream<R: Read>(mut r: R, sink: Option<&mut dyn Write>) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BLOCK];
    let mut total = 0u64;
    let mut sink = sink;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Some(w) = sink.as_deref_mut() {
            w.write_all(&buf[..n])?;
        }
        total += n as u64;
    }
    Ok((total, hex(&hasher.finalize())))
}

fn write_record_header(
    out: &mut dyn Write,
    kind: u8,
    name: &str,
    len: u64,
    sha256_hex: &str,
) -> Result<()> {
    out.write_all(&[kind])?;
    out.write_all(&(name.len() as u32).to_be_bytes())?;
    out.write_all(name.as_bytes())?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(sha256_hex.as_bytes())?;
    Ok(())
}

/// Export `snapshot_dir` (in `<job>/snapshots/<id>` layout) to a
/// new bundle file. Refuses to overwrite an existing file and
/// refuses a snapshot whose referenced chunks/legacy files are
/// missing or hash-mismatched — a bundle is only written when
/// it is provably complete. Written to a sibling temp file and
/// renamed, so a failed export never leaves a partial bundle
/// under the final name.
pub fn export_bundle(snapshot_dir: &Path, out_path: &Path) -> Result<BundleInfo> {
    // symlink_metadata, not exists(): a dangling symlink at the
    // output path is still an existing entry we must not
    // replace or write through.
    if fs::symlink_metadata(out_path).is_ok() {
        return invalid(format!(
            "bundle file {} already exists; refusing to overwrite it",
            out_path.display()
        ));
    }
    let manifest_text = read_manifest_text(snapshot_dir)?;
    let manifest = SnapshotManifest::from_text(&manifest_text)?;
    // Leap-24: carry the exact sidecar bytes when present; a
    // sidecar that does not bind this manifest refuses the
    // export instead of propagating a bad signature.
    let signature_text = load_signature_text(snapshot_dir)?;
    let signature = verify_signature_text(&manifest_text, signature_text.as_deref(), &[]);
    if let SignatureVerdict::Invalid(why) = &signature {
        return invalid(format!(
            "snapshot signature is invalid ({why}); refusing to export a signed bundle"
        ));
    }
    let store = store_for_snapshot(snapshot_dir).ok_or_else(|| {
        BackupError::Invalid(format!(
            "snapshot {} is not in <job>/snapshots/<id> layout",
            snapshot_dir.display()
        ))
    })?;
    // Unique referenced chunks, hash -> len (conflicting lens for
    // one hash mean a spliced manifest).
    let mut chunks: BTreeMap<&str, u32> = BTreeMap::new();
    let mut legacy: Vec<&crate::FileEntry> = Vec::new();
    for f in &manifest.files {
        if f.is_chunked() {
            for c in &f.chunks {
                match chunks.insert(c.sha256_hex.as_str(), c.len) {
                    Some(prev) if prev != c.len => {
                        return invalid(format!(
                            "chunk {} referenced with conflicting lengths {prev} and {}",
                            c.sha256_hex, c.len
                        ));
                    }
                    _ => {}
                }
            }
        } else {
            legacy.push(f);
        }
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let (tmp, tmp_file) = create_unique_temp(parent, "crabbundle-partial")?;
    let write = |tmp_file: fs::File| -> Result<u64> {
        let mut out = std::io::BufWriter::new(tmp_file);
        out.write_all(BUNDLE_MAGIC)?;
        let mbytes = manifest_text.as_bytes();
        write_record_header(
            &mut out,
            b'M',
            &manifest.snapshot_id,
            mbytes.len() as u64,
            &hex(&foundation::crypto::sha256(mbytes)),
        )?;
        out.write_all(mbytes)?;
        if let Some(sig) = &signature_text {
            let sbytes = sig.as_bytes();
            write_record_header(
                &mut out,
                b'S',
                &manifest.snapshot_id,
                sbytes.len() as u64,
                &hex(&foundation::crypto::sha256(sbytes)),
            )?;
            out.write_all(sbytes)?;
        }
        let mut stored = 0u64;
        for (hash, len) in &chunks {
            // Leap-29: bundle records carry plain chunk bytes;
            // a compressed store container is decoded (and
            // hash-verified) here, so the bundle format and
            // older readers are unaffected.
            let bytes = read_chunk_plain(&store, hash, *len).ok_or_else(|| {
                BackupError::NotFound(format!(
                    "referenced chunk {hash} missing or corrupt in the store; bundle not written"
                ))
            })?;
            write_record_header(&mut out, b'C', hash, u64::from(*len), hash)?;
            out.write_all(&bytes)?;
            stored = stored.saturating_add(bytes.len() as u64);
        }
        for f in &legacy {
            let path = snapshot_dir.join("files").join(&f.rel_path);
            match fs::symlink_metadata(&path) {
                Ok(md) if md.is_file() && !md.file_type().is_symlink() => {}
                _ => {
                    return invalid(format!(
                        "legacy file {} is not a regular file; bundle not written",
                        f.rel_path
                    ))
                }
            }
            let file = fs::File::open(&path).map_err(|e| {
                BackupError::NotFound(format!("legacy file {} missing: {e}", f.rel_path))
            })?;
            write_record_header(&mut out, b'F', &f.rel_path, f.size, &f.sha256_hex)?;
            let (n, digest) = hash_stream(file, Some(&mut out))?;
            if n != f.size || digest != f.sha256_hex {
                return invalid(format!(
                    "legacy file {} on disk does not match the manifest; bundle not written",
                    f.rel_path
                ));
            }
            stored = stored.saturating_add(n);
        }
        out.flush()?;
        out.get_ref().sync_all()?;
        Ok(stored)
    };
    match write(tmp_file) {
        Ok(stored) => {
            // Land create-only: hard_link refuses when the
            // output appeared meanwhile (rename would silently
            // replace it, symlink included). Filesystems
            // without hard links fall back to rename only
            // while the output is still absent.
            match fs::hard_link(&tmp, out_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp);
                }
                Err(_) if fs::symlink_metadata(out_path).is_ok() => {
                    let _ = fs::remove_file(&tmp);
                    return invalid(format!(
                        "bundle file {} already exists; refusing to overwrite it",
                        out_path.display()
                    ));
                }
                Err(_) => fs::rename(&tmp, out_path)?,
            }
            Ok(BundleInfo {
                job_id: manifest.job_id.clone(),
                job_name: manifest.job_name.clone(),
                snapshot_id: manifest.snapshot_id.clone(),
                created_unix: manifest.created_unix,
                files: manifest.files.len(),
                chunks: chunks.len(),
                legacy_files: legacy.len(),
                content_bytes: manifest.total_bytes(),
                stored_bytes: stored,
                signature,
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

struct RecordHead {
    kind: u8,
    name: String,
    len: u64,
    sha256_hex: String,
}

/// Streaming bundle reader: yields record heads; the caller must
/// consume each payload (hash/copy/skip) before the next head.
struct BundleReader {
    inner: std::io::BufReader<fs::File>,
    records: usize,
}

impl BundleReader {
    fn open(path: &Path) -> Result<Self> {
        let mut inner = std::io::BufReader::new(
            fs::File::open(path)
                .map_err(|e| BackupError::NotFound(format!("bundle {}: {e}", path.display())))?,
        );
        let mut magic = vec![0u8; BUNDLE_MAGIC.len()];
        inner.read_exact(&mut magic).map_err(|_| {
            BackupError::Invalid("bundle is truncated or not a CRABBY-BUNDLE 1 file".into())
        })?;
        if magic != BUNDLE_MAGIC {
            return invalid("not a CRABBY-BUNDLE 1 file");
        }
        Ok(Self { inner, records: 0 })
    }
    fn next_head(&mut self) -> Result<Option<RecordHead>> {
        let mut kind = [0u8; 1];
        match self.inner.read(&mut kind)? {
            0 => return Ok(None),
            _ => {}
        }
        self.records += 1;
        if self.records > MAX_RECORDS {
            return invalid(format!("bundle has more than {MAX_RECORDS} records"));
        }
        let mut b4 = [0u8; 4];
        self.inner.read_exact(&mut b4)?;
        let name_len = u32::from_be_bytes(b4) as usize;
        if name_len == 0 || name_len > MAX_NAME_LEN {
            return invalid(format!("bundle record name length {name_len} is invalid"));
        }
        let mut name = vec![0u8; name_len];
        self.inner.read_exact(&mut name)?;
        let name = String::from_utf8(name)
            .map_err(|_| BackupError::Invalid("bundle record name is not UTF-8".into()))?;
        let mut b8 = [0u8; 8];
        self.inner.read_exact(&mut b8)?;
        let len = u64::from_be_bytes(b8);
        let mut digest = [0u8; 64];
        self.inner.read_exact(&mut digest)?;
        let sha256_hex = String::from_utf8(digest.to_vec())
            .map_err(|_| BackupError::Invalid("bundle record digest is not UTF-8".into()))?;
        if !is_sha256_hex(&sha256_hex) {
            return invalid("bundle record digest is not a SHA-256 hex string");
        }
        Ok(Some(RecordHead {
            kind: kind[0],
            name,
            len,
            sha256_hex,
        }))
    }
    /// Consume `len` payload bytes, hashing them and optionally
    /// copying to `sink`. Returns the payload digest.
    fn consume(&mut self, len: u64, sink: Option<&mut dyn Write>) -> Result<String> {
        let mut hasher = Sha256::new();
        let mut remaining = len;
        let mut buf = vec![0u8; IO_BLOCK];
        let mut sink = sink;
        while remaining > 0 {
            let want = remaining.min(IO_BLOCK as u64) as usize;
            self.inner
                .read_exact(&mut buf[..want])
                .map_err(|_| BackupError::Invalid("bundle payload is truncated".into()))?;
            hasher.update(&buf[..want]);
            if let Some(w) = sink.as_deref_mut() {
                w.write_all(&buf[..want])?;
            }
            remaining -= want as u64;
        }
        Ok(hex(&hasher.finalize()))
    }
}

/// What a bundle must contain, derived from its manifest.
fn expected_records(
    manifest: &SnapshotManifest,
) -> Result<(BTreeMap<String, u32>, BTreeMap<String, (u64, String)>)> {
    let mut chunks: BTreeMap<String, u32> = BTreeMap::new();
    let mut legacy: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for f in &manifest.files {
        if f.is_chunked() {
            for c in &f.chunks {
                if let Some(prev) = chunks.insert(c.sha256_hex.clone(), c.len) {
                    if prev != c.len {
                        return invalid(format!(
                            "chunk {} referenced with conflicting lengths",
                            c.sha256_hex
                        ));
                    }
                }
            }
        } else {
            legacy.insert(f.rel_path.clone(), (f.size, f.sha256_hex.clone()));
        }
    }
    Ok((chunks, legacy))
}

fn valid_component(id: &str) -> bool {
    // Defense in depth (chief0025, salvaged from chief1725): a
    // bundle job/snapshot id becomes a path component and a
    // rendered identity, so control / invisible-format spoofs
    // refuse here too, not only in the manifest header check.
    !id.is_empty()
        && id.len() <= 255
        && !id.contains(['/', '\\', '\0'])
        && !id.chars().any(|c| c.is_control())
        && !crate::has_invisible_format(id)
        && id != "."
        && id != ".."
        && !id.starts_with(".partial-")
}

/// Read and fully verify a bundle (every payload re-hashed,
/// record set cross-checked against the manifest, signature
/// record verified) without writing anything.
pub fn inspect_bundle(path: &Path) -> Result<(SnapshotManifest, BundleInfo)> {
    inspect_bundle_with_trust(path, &BundleTrustPolicy::default())
}

/// [`inspect_bundle`] under a trust policy (Leap-24): the
/// verdict in [`BundleInfo::signature`] is trusted only when
/// the signing key is in `policy.trusted_keys`, and the
/// policy's require-signed/trusted gates refuse here.
pub fn inspect_bundle_with_trust(
    path: &Path,
    policy: &BundleTrustPolicy,
) -> Result<(SnapshotManifest, BundleInfo)> {
    let (manifest, info, _sig) = inspect_bundle_full(path, policy)?;
    Ok((manifest, info))
}

/// Full inspect: also returns the exact signature sidecar
/// text for import to land next to the manifest.
fn inspect_bundle_full(
    path: &Path,
    policy: &BundleTrustPolicy,
) -> Result<(SnapshotManifest, BundleInfo, Option<String>)> {
    let mut reader = BundleReader::open(path)?;
    let head = reader
        .next_head()?
        .ok_or_else(|| BackupError::Invalid("bundle has no manifest record".into()))?;
    if head.kind != b'M' {
        return invalid("bundle's first record is not the manifest");
    }
    if head.len > crate::MAX_MANIFEST_BYTES {
        return invalid("bundle manifest exceeds the manifest size bound");
    }
    let mut manifest_bytes = Vec::with_capacity(head.len as usize);
    let digest = reader.consume(head.len, Some(&mut manifest_bytes))?;
    if digest != head.sha256_hex {
        return invalid("bundle manifest payload does not match its digest");
    }
    let manifest_text = String::from_utf8(manifest_bytes)
        .map_err(|_| BackupError::Invalid("bundle manifest is not UTF-8".into()))?;
    let manifest = SnapshotManifest::from_text(&manifest_text)?;
    if head.name != manifest.snapshot_id {
        return invalid("bundle manifest record name does not match the snapshot id");
    }
    if !valid_component(&manifest.job_id) || !valid_component(&manifest.snapshot_id) {
        return invalid("bundle job/snapshot id is not a safe single path component");
    }
    let (want_chunks, want_legacy) = expected_records(&manifest)?;
    let mut signature_text: Option<String> = None;
    let mut seen_chunks: BTreeSet<String> = BTreeSet::new();
    let mut seen_legacy: BTreeSet<String> = BTreeSet::new();
    let mut stored = 0u64;
    while let Some(head) = reader.next_head()? {
        // Signature record (Leap-24): at most one, named for
        // the snapshot, bounded, payload captured for verdict.
        if head.kind == b'S' {
            if signature_text.is_some() {
                return invalid("bundle carries the signature record twice");
            }
            if head.name != manifest.snapshot_id {
                return invalid("bundle signature record name does not match the snapshot id");
            }
            if head.len > MAX_SIGNATURE_BYTES {
                return invalid("bundle signature record exceeds the sidecar size bound");
            }
            let mut bytes = Vec::with_capacity(head.len as usize);
            let digest = reader.consume(head.len, Some(&mut bytes))?;
            if digest != head.sha256_hex {
                return invalid("bundle signature payload does not match its digest");
            }
            signature_text = Some(String::from_utf8(bytes).map_err(|_| {
                BackupError::Invalid("bundle signature record is not UTF-8".into())
            })?);
            continue;
        }
        match head.kind {
            b'C' => {
                let Some(want_len) = want_chunks.get(&head.name) else {
                    return invalid(format!("bundle carries unreferenced chunk {}", head.name));
                };
                if head.len != u64::from(*want_len) || head.sha256_hex != head.name {
                    return invalid(format!("bundle chunk {} header is inconsistent", head.name));
                }
                if !seen_chunks.insert(head.name.clone()) {
                    return invalid(format!("bundle carries chunk {} twice", head.name));
                }
            }
            b'F' => {
                check_rel_path(&head.name)?;
                let Some((want_len, want_hash)) = want_legacy.get(&head.name) else {
                    return invalid(format!(
                        "bundle carries unreferenced legacy file {:?}",
                        head.name
                    ));
                };
                if head.len != *want_len || &head.sha256_hex != want_hash {
                    return invalid(format!(
                        "bundle legacy file {:?} header is inconsistent",
                        head.name
                    ));
                }
                if !seen_legacy.insert(head.name.clone()) {
                    return invalid(format!("bundle carries legacy file {:?} twice", head.name));
                }
            }
            other => {
                return invalid(format!("bundle record kind {:?} is unknown", other as char));
            }
        }
        let digest = reader.consume(head.len, None)?;
        if digest != head.sha256_hex {
            return invalid(format!(
                "bundle record {:?} payload does not match its digest",
                head.name
            ));
        }
        stored = stored.saturating_add(head.len);
    }
    if seen_chunks.len() != want_chunks.len() || seen_legacy.len() != want_legacy.len() {
        return invalid(format!(
            "bundle is incomplete: {} of {} chunks and {} of {} legacy files present",
            seen_chunks.len(),
            want_chunks.len(),
            seen_legacy.len(),
            want_legacy.len()
        ));
    }
    check_case_collisions(manifest.files.iter().map(|f| f.rel_path.as_str()))?;
    let signature = verify_signature_text(
        &manifest_text,
        signature_text.as_deref(),
        &policy.trusted_keys,
    );
    policy.check(&signature)?;
    let info = BundleInfo {
        job_id: manifest.job_id.clone(),
        job_name: manifest.job_name.clone(),
        snapshot_id: manifest.snapshot_id.clone(),
        created_unix: manifest.created_unix,
        files: manifest.files.len(),
        chunks: seen_chunks.len(),
        legacy_files: seen_legacy.len(),
        content_bytes: manifest.total_bytes(),
        stored_bytes: stored,
        signature,
    };
    Ok((manifest, info, signature_text))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleImportPlan {
    pub info: BundleInfo,
    /// `<destination>/<job-id>` the import lands in.
    pub job_dir: PathBuf,
    pub snapshot_dir: PathBuf,
    /// True when the snapshot id already exists there (import
    /// will refuse; shown in the plan so the human sees why).
    pub snapshot_exists: bool,
}

impl BundleImportPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} -> {}{}",
            self.info.summary(),
            self.snapshot_dir.display(),
            if self.snapshot_exists {
                " (ALREADY EXISTS: import will refuse)"
            } else {
                ""
            }
        )
    }
}

/// Plan importing `bundle` under `destination` (the folder that
/// holds `<job-id>/` directories). Verifies the whole bundle;
/// writes nothing.
pub fn plan_bundle_import(bundle: &Path, destination: &Path) -> Result<BundleImportPlan> {
    plan_bundle_import_with_trust(bundle, destination, &BundleTrustPolicy::default())
}

/// [`plan_bundle_import`] under a trust policy (Leap-24):
/// require-signed/trusted refuse at plan time, before any
/// approval is asked for.
pub fn plan_bundle_import_with_trust(
    bundle: &Path,
    destination: &Path,
    policy: &BundleTrustPolicy,
) -> Result<BundleImportPlan> {
    let (_manifest, info) = inspect_bundle_with_trust(bundle, policy)?;
    let job_dir = destination.join(&info.job_id);
    let snapshot_dir = job_dir.join("snapshots").join(&info.snapshot_id);
    // symlink_metadata: a dangling symlink at the snapshot
    // path still blocks the import and must plan as existing.
    let snapshot_exists = fs::symlink_metadata(&snapshot_dir).is_ok();
    Ok(BundleImportPlan {
        info,
        job_dir,
        snapshot_dir,
        snapshot_exists,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleImportReport {
    pub snapshot_id: String,
    pub new_chunks: usize,
    pub reused_chunks: usize,
    pub legacy_files: usize,
    /// Signature verdict the import landed under (Leap-24).
    pub signature: SignatureVerdict,
    /// The sidecar was written next to the imported manifest.
    pub signature_imported: bool,
}

/// Execute a bundle import: re-verifies the bundle while
/// streaming it in (a bundle swapped after planning cannot
/// smuggle unverified bytes), under the per-job lock. Chunks
/// already in the store are reused only after a size check and
/// are never overwritten; the snapshot lands via a `.partial-`
/// directory rename. Refuses when the snapshot already exists.
pub fn execute_bundle_import(bundle: &Path, destination: &Path) -> Result<BundleImportReport> {
    execute_bundle_import_with_trust(bundle, destination, &BundleTrustPolicy::default())
}

/// [`execute_bundle_import`] under a trust policy (Leap-24):
/// the policy gates the fresh inspect and the streamed
/// re-verification, and the sidecar lands with the snapshot.
pub fn execute_bundle_import_with_trust(
    bundle: &Path,
    destination: &Path,
    policy: &BundleTrustPolicy,
) -> Result<BundleImportReport> {
    let (manifest, info, signature_text) = inspect_bundle_full(bundle, policy)?;
    // Containment below the caller-chosen destination: the
    // job/snapshots/chunks components are named by the bundle
    // (job id) or fixed, and a pre-planted symlink at any of
    // them would redirect the whole import outside the
    // destination. Refuse non-real directories before the
    // lock file or any payload lands.
    fs::create_dir_all(destination)?;
    let job_dir = destination.join(&info.job_id);
    ensure_real_dir(&job_dir)?;
    let _lock = JobLock::acquire(&job_dir, "bundle-import")?;
    let snapshots_dir = job_dir.join("snapshots");
    ensure_real_dir(&snapshots_dir)?;
    let store = job_dir.join("chunks");
    ensure_real_dir(&store)?;
    let snapshot_dir = snapshots_dir.join(&info.snapshot_id);
    if fs::symlink_metadata(&snapshot_dir).is_ok() {
        return invalid(format!(
            "snapshot {} already exists in {}; refusing to overwrite it",
            info.snapshot_id,
            job_dir.display()
        ));
    }
    let partial = snapshots_dir.join(format!(".partial-import-{}", info.snapshot_id));
    if fs::symlink_metadata(&partial).is_ok() {
        return invalid(format!(
            "leftover partial import {} exists; inspect/remove it first",
            partial.display()
        ));
    }
    let result = (|| -> Result<BundleImportReport> {
        fs::create_dir(&partial)?;
        fs::create_dir(partial.join("files"))?;
        let mut report = BundleImportReport {
            snapshot_id: info.snapshot_id.clone(),
            signature: info.signature.clone(),
            ..Default::default()
        };
        // Re-validate every streamed record against the
        // inspected manifest, exactly as inspect did: the file
        // may have been swapped between inspect and this second
        // pass, and an unreferenced/duplicate/oversized record
        // must not land just because its own digest matches.
        let (want_chunks, want_legacy) = expected_records(&manifest)?;
        let mut seen_chunks: BTreeSet<String> = BTreeSet::new();
        let mut seen_legacy: BTreeSet<String> = BTreeSet::new();
        let mut reader = BundleReader::open(bundle)?;
        let head = reader
            .next_head()?
            .ok_or_else(|| BackupError::Invalid("bundle has no manifest record".into()))?;
        if head.kind != b'M'
            || head.name != manifest.snapshot_id
            || head.len > crate::MAX_MANIFEST_BYTES
        {
            return invalid("bundle changed between inspect and import; refusing");
        }
        let mut manifest_bytes = Vec::new();
        let digest = reader.consume(head.len, Some(&mut manifest_bytes))?;
        let reparsed = String::from_utf8(manifest_bytes.clone())
            .ok()
            .and_then(|t| SnapshotManifest::from_text(&t).ok());
        if digest != head.sha256_hex || reparsed.as_ref() != Some(&manifest) {
            return invalid("bundle changed between inspect and import; refusing");
        }
        let mut streamed_signature: Option<String> = None;
        while let Some(head) = reader.next_head()? {
            if head.kind == b'S' {
                if streamed_signature.is_some()
                    || head.name != manifest.snapshot_id
                    || head.len > MAX_SIGNATURE_BYTES
                {
                    return invalid("bundle signature record is duplicated or oversized");
                }
                let mut bytes = Vec::with_capacity(head.len as usize);
                let digest = reader.consume(head.len, Some(&mut bytes))?;
                if digest != head.sha256_hex {
                    return invalid("bundle signature payload digest mismatch");
                }
                streamed_signature = Some(String::from_utf8(bytes).map_err(|_| {
                    BackupError::Invalid("bundle signature record is not UTF-8".into())
                })?);
                continue;
            }
            match head.kind {
                b'C' => {
                    let Some(want_len) = want_chunks.get(&head.name) else {
                        return invalid(format!("bundle carries unreferenced chunk {}", head.name));
                    };
                    if head.len != u64::from(*want_len) || head.sha256_hex != head.name {
                        return invalid(format!(
                            "bundle chunk {} header is inconsistent",
                            head.name
                        ));
                    }
                    if !seen_chunks.insert(head.name.clone()) {
                        return invalid(format!("bundle carries chunk {} twice", head.name));
                    }
                    // Leap-29: the bundle carries plain bytes;
                    // the store re-applies compression. An
                    // already-present chunk (plain or
                    // compressed) is kept, but the bundle
                    // payload is still hash-checked.
                    // Swapped-bundle hardening: inspect already
                    // cross-checked this record, but the file
                    // may have changed since. Refuse a header
                    // whose name is not its own digest or whose
                    // plain length exceeds the chunk bound
                    // before allocating or storing anything.
                    if head.name != head.sha256_hex
                        || !is_sha256_hex(&head.name)
                        || head.len > CHUNK_MAX_LEN as u64
                    {
                        return invalid("bundle chunk record header is inconsistent");
                    }
                    let plain_len = u32::try_from(head.len).map_err(|_| {
                        BackupError::Invalid("bundle chunk record is oversized".into())
                    })?;
                    if chunk_present(&store, &head.name, plain_len) {
                        let digest = reader.consume(head.len, None)?;
                        if digest != head.sha256_hex {
                            return invalid("bundle chunk payload digest mismatch");
                        }
                        report.reused_chunks += 1;
                    } else if chunk_path(&store, &head.name)
                        .map(|path| fs::symlink_metadata(&path).is_ok())
                        .unwrap_or(false)
                    {
                        return invalid(format!(
                            "chunk store corrupt: chunk {} exists but is not a plain or compressed {}-byte chunk",
                            head.name, head.len
                        ));
                    } else {
                        let mut bytes = Vec::with_capacity(head.len as usize);
                        let digest = reader.consume(head.len, Some(&mut bytes))?;
                        if digest != head.sha256_hex {
                            return invalid("bundle chunk payload digest mismatch");
                        }
                        let (is_new, _stored) = store_chunk_plain(&store, &bytes, &head.name)?;
                        if is_new {
                            report.new_chunks += 1;
                        } else {
                            report.reused_chunks += 1;
                        }
                    }
                }
                b'F' => {
                    check_rel_path(&head.name)?;
                    let Some((want_len, want_hash)) = want_legacy.get(&head.name) else {
                        return invalid(format!(
                            "bundle carries unreferenced legacy file {:?}",
                            head.name
                        ));
                    };
                    if head.len != *want_len || &head.sha256_hex != want_hash {
                        return invalid(format!(
                            "bundle legacy file {:?} header is inconsistent",
                            head.name
                        ));
                    }
                    if !seen_legacy.insert(head.name.clone()) {
                        return invalid(format!(
                            "bundle carries legacy file {:?} twice",
                            head.name
                        ));
                    }
                    if let Some((parent_rel, _)) = head.name.rsplit_once('/') {
                        ensure_rel_dirs(&partial.join("files"), parent_rel)?;
                    }
                    let path = partial.join("files").join(&head.name);
                    let mut file = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)?;
                    let digest = reader.consume(head.len, Some(&mut file))?;
                    file.sync_all()?;
                    if digest != head.sha256_hex {
                        return invalid("bundle legacy file payload digest mismatch");
                    }
                    report.legacy_files += 1;
                }
                _ => return invalid("bundle record kind is unknown"),
            }
        }
        if seen_chunks.len() != want_chunks.len() || seen_legacy.len() != want_legacy.len() {
            return invalid(format!(
                "bundle is incomplete: {} of {} chunks and {} of {} legacy files present",
                seen_chunks.len(),
                want_chunks.len(),
                seen_legacy.len(),
                want_legacy.len()
            ));
        }
        // Recreate empty dirs + materialized symlinks the way a
        // backup run would have left them, so verify sees the
        // same snapshot shape.
        for dir in &manifest.empty_dirs {
            check_rel_path(dir)?;
            ensure_rel_dirs(&partial.join("files"), dir)?;
        }
        for link in &manifest.symlinks {
            if link.stored {
                check_rel_path(&link.rel_path)?;
                if let Some((parent_rel, _)) = link.rel_path.rsplit_once('/') {
                    ensure_rel_dirs(&partial.join("files"), parent_rel)?;
                }
                let path = partial.join("files").join(&link.rel_path);
                // Best-effort like backup: an OS refusal (Windows
                // symlink privilege) leaves the manifest record,
                // which restore uses either way.
                let _ = create_symlink(&link.target, link.target_kind, &path);
            }
        }
        if streamed_signature != signature_text {
            return invalid("bundle signature changed between inspect and import; refusing");
        }
        // Exact bundled manifest bytes, not a re-serialisation:
        // a Leap-24 signature binds these bytes, and any
        // canonicalisation drift would break it on landing.
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(partial.join(MANIFEST_NAME))?;
            f.write_all(&manifest_bytes)?;
            f.sync_all()?;
        }
        if let Some(sig) = &signature_text {
            // Exact sidecar bytes, fsynced before the rename so
            // a crash cannot land a signed-claiming snapshot
            // without its signature (or vice versa).
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(partial.join(SIGNATURE_NAME))?;
            f.write_all(sig.as_bytes())?;
            f.sync_all()?;
            report.signature_imported = true;
        }
        fs::rename(&partial, &snapshot_dir)?;
        Ok(report)
    })();
    if result.is_err() {
        remove_partial_dir(&partial);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{list_snapshots, run_backup, verify_snapshot, BackupJob};

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-bundle-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn bundle_round_trip_into_fresh_destination_verifies() {
        let root = tempdir("roundtrip");
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"hello bundle").unwrap();
        fs::write(src.join("sub/b.bin"), vec![7u8; 200_000]).unwrap();
        fs::create_dir_all(src.join("empty")).unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();
        let bundle = root.join("snap.crabbundle");
        let info = export_bundle(&snap.dir, &bundle).unwrap();
        assert_eq!(info.files, 2);
        assert!(info.chunks >= 2);
        // Refuses overwrite.
        assert!(export_bundle(&snap.dir, &bundle).is_err());
        let (manifest, inspected) = inspect_bundle(&bundle).unwrap();
        assert_eq!(inspected, info);
        assert_eq!(manifest.snapshot_id, info.snapshot_id);

        let dest2 = root.join("dest2");
        let plan = plan_bundle_import(&bundle, &dest2).unwrap();
        assert!(!plan.snapshot_exists);
        let report = execute_bundle_import(&bundle, &dest2).unwrap();
        assert_eq!(report.new_chunks, info.chunks);
        assert_eq!(report.reused_chunks, 0);
        let imported = dest2
            .join(&info.job_id)
            .join("snapshots")
            .join(&info.snapshot_id);
        let verify = verify_snapshot(&imported).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());
        // Second import refuses: snapshot exists.
        assert!(plan_bundle_import(&bundle, &dest2).unwrap().snapshot_exists);
        assert!(execute_bundle_import(&bundle, &dest2).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn planted_symlinks_never_redirect_bundle_writes() {
        let root = tempdir("planted");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"bundle me").unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();
        // Dangling symlink at the export path refuses (it is an
        // existing entry, not an absent one) and stays put.
        let out = root.join("snap.crabbundle");
        std::os::unix::fs::symlink(root.join("nowhere"), &out).unwrap();
        assert!(export_bundle(&snap.dir, &out).is_err());
        assert!(fs::symlink_metadata(&out).unwrap().file_type().is_symlink());
        fs::remove_file(&out).unwrap();
        let info = export_bundle(&snap.dir, &out).unwrap();
        // Import destination with snapshots/ planted as a
        // symlink to a victim dir: refuses, victim untouched.
        let victim = root.join("victim");
        fs::create_dir_all(&victim).unwrap();
        let dest2 = root.join("dest2");
        let job_dir = dest2.join(&info.job_id);
        fs::create_dir_all(&job_dir).unwrap();
        std::os::unix::fs::symlink(&victim, job_dir.join("snapshots")).unwrap();
        assert!(execute_bundle_import(&out, &dest2).is_err());
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
        // Job dir itself planted: also refuses.
        fs::remove_file(job_dir.join("snapshots")).unwrap();
        fs::remove_dir(&job_dir).unwrap();
        std::os::unix::fs::symlink(&victim, &job_dir).unwrap();
        assert!(execute_bundle_import(&out, &dest2).is_err());
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tampered_or_truncated_bundle_is_refused() {
        let root = tempdir("tamper");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"integrity matters").unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();
        let bundle = root.join("snap.crabbundle");
        export_bundle(&snap.dir, &bundle).unwrap();
        let mut bytes = fs::read(&bundle).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&bundle, &bytes).unwrap();
        assert!(inspect_bundle(&bundle).is_err());
        assert!(execute_bundle_import(&bundle, &root.join("d2")).is_err());
        // Truncation and bad magic too.
        fs::write(&bundle, &bytes[..bytes.len() / 2]).unwrap();
        assert!(inspect_bundle(&bundle).is_err());
        fs::write(&bundle, b"not a bundle").unwrap();
        assert!(inspect_bundle(&bundle).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_plain_files_bundle_and_import() {
        // Hand-built pre-dedup snapshot: manifest with no chunk
        // records, bytes plain under files/.
        let root = tempdir("legacy");
        let snap = root.join("job1/snapshots/snap-1");
        fs::create_dir_all(snap.join("files/0-src")).unwrap();
        let content = b"legacy bytes";
        fs::write(snap.join("files/0-src/old.txt"), content).unwrap();
        let manifest = SnapshotManifest {
            version: 1,
            snapshot_id: "snap-1".into(),
            job_id: "job1".into(),
            job_name: "Old".into(),
            created_unix: 42,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec!["src".into()],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files: vec![crate::FileEntry {
                rel_path: "0-src/old.txt".into(),
                size: content.len() as u64,
                modified_unix: 42,
                sha256_hex: hex(&foundation::crypto::sha256(content)),
                chunks: vec![],
                mode: None,
                hardlink_of: None,
            }],
        };
        fs::write(snap.join(MANIFEST_NAME), manifest.to_text()).unwrap();
        let bundle = root.join("legacy.crabbundle");
        let info = export_bundle(&snap, &bundle).unwrap();
        assert_eq!(info.legacy_files, 1);
        assert_eq!(info.chunks, 0);
        let dest = root.join("dest");
        let report = execute_bundle_import(&bundle, &dest).unwrap();
        assert_eq!(report.legacy_files, 1);
        let imported = dest.join("job1/snapshots/snap-1/files/0-src/old.txt");
        assert_eq!(fs::read(imported).unwrap(), content);
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn signed_bundle_round_trips_with_trust_policy() {
        use crate::signing::{sign_manifest, verify_manifest_signature};
        let root = tempdir("signed");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"signed content").unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();
        let seed = [7u8; 32];
        let sig = sign_manifest(&snap.dir, &job.id, &seed, 1_700_100_000).unwrap();
        let bundle = root.join("signed.crabbundle");
        let info = export_bundle(&snap.dir, &bundle).unwrap();
        // No trusted set at export: valid but untrusted.
        assert!(matches!(info.signature, SignatureVerdict::Untrusted { .. }));
        assert!(info.summary().contains("untrusted"), "{}", info.summary());
        // Inspect: untrusted by default, trusted with the key.
        let (_m, inspected) = inspect_bundle(&bundle).unwrap();
        assert!(matches!(
            inspected.signature,
            SignatureVerdict::Untrusted { .. }
        ));
        let trusted = BundleTrustPolicy {
            trusted_keys: vec![sig.public_key],
            require_signed: true,
            require_trusted: true,
        };
        let (_m, inspected) = inspect_bundle_with_trust(&bundle, &trusted).unwrap();
        assert!(inspected.signature.is_trusted());
        // Require-trusted without the key refuses; require-signed passes.
        let strict = BundleTrustPolicy {
            require_trusted: true,
            ..Default::default()
        };
        assert!(inspect_bundle_with_trust(&bundle, &strict).is_err());
        let signed_only = BundleTrustPolicy {
            require_signed: true,
            ..Default::default()
        };
        assert!(inspect_bundle_with_trust(&bundle, &signed_only).is_ok());
        // Import under the trusted policy lands the sidecar;
        // the imported snapshot verifies trusted on disk.
        let dest2 = root.join("dest2");
        let plan = plan_bundle_import_with_trust(&bundle, &dest2, &trusted).unwrap();
        assert!(plan.info.signature.is_trusted());
        let report = execute_bundle_import_with_trust(&bundle, &dest2, &trusted).unwrap();
        assert!(report.signature.is_trusted());
        assert!(report.signature_imported);
        let imported = dest2
            .join(&info.job_id)
            .join("snapshots")
            .join(&info.snapshot_id);
        assert!(imported.join(SIGNATURE_NAME).is_file());
        assert!(verify_manifest_signature(&imported, &[sig.public_key]).is_trusted());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unsigned_bundle_refused_only_when_signed_required() {
        let root = tempdir("unsigned");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"plain").unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();
        let bundle = root.join("plain.crabbundle");
        let info = export_bundle(&snap.dir, &bundle).unwrap();
        assert_eq!(info.signature, SignatureVerdict::Unsigned);
        let signed_only = BundleTrustPolicy {
            require_signed: true,
            ..Default::default()
        };
        assert!(inspect_bundle_with_trust(&bundle, &signed_only).is_err());
        assert!(plan_bundle_import_with_trust(&bundle, &root.join("d2"), &signed_only).is_err());
        assert!(execute_bundle_import_with_trust(&bundle, &root.join("d2"), &signed_only).is_err());
        let report = execute_bundle_import(&bundle, &root.join("d2")).unwrap();
        assert_eq!(report.signature, SignatureVerdict::Unsigned);
        assert!(!report.signature_imported);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn invalid_sidecar_refuses_export_and_spliced_bundle_refused() {
        use crate::signing::sign_manifest;
        let root = tempdir("splice");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let job = BackupJob::new("Docs", vec![src.clone()], root.join("dest"));
        fs::write(src.join("a.txt"), b"one").unwrap();
        run_backup(&job, 1_700_000_000).unwrap();
        fs::write(src.join("a.txt"), b"two").unwrap();
        run_backup(&job, 1_700_003_600).unwrap();
        let snaps = list_snapshots(&job);
        assert_eq!(snaps.len(), 2);
        let seed = [7u8; 32];
        sign_manifest(&snaps[0].dir, &job.id, &seed, 1).unwrap();
        sign_manifest(&snaps[1].dir, &job.id, &seed, 1).unwrap();
        // Splice snapshot 1's sidecar onto snapshot 2 on disk:
        // export must refuse rather than propagate it.
        let other_sig = fs::read(snaps[0].dir.join(SIGNATURE_NAME)).unwrap();
        let good_sig = fs::read(snaps[1].dir.join(SIGNATURE_NAME)).unwrap();
        fs::write(snaps[1].dir.join(SIGNATURE_NAME), &other_sig).unwrap();
        assert!(export_bundle(&snaps[1].dir, &root.join("bad.crabbundle")).is_err());
        assert!(!root.join("bad.crabbundle").exists());
        fs::write(snaps[1].dir.join(SIGNATURE_NAME), &good_sig).unwrap();
        // Now splice inside the bundle: replace the S payload
        // with the other snapshot's sidecar and fix the record
        // digest, so only the signature verdict can catch it.
        let bundle = root.join("snap2.crabbundle");
        export_bundle(&snaps[1].dir, &bundle).unwrap();
        let mut bytes = fs::read(&bundle).unwrap();
        let payload_at = bytes
            .windows(b"crabby-backup-manifest-sig v1".len())
            .position(|w| w == b"crabby-backup-manifest-sig v1")
            .unwrap();
        assert_eq!(other_sig.len(), good_sig.len());
        bytes[payload_at..payload_at + other_sig.len()].copy_from_slice(&other_sig);
        let digest = hex(&foundation::crypto::sha256(&other_sig));
        bytes[payload_at - 64..payload_at].copy_from_slice(digest.as_bytes());
        fs::write(&bundle, &bytes).unwrap();
        let err = inspect_bundle(&bundle).unwrap_err().to_string();
        assert!(err.contains("invalid") && err.contains("spliced"), "{err}");
        assert!(execute_bundle_import(&bundle, &root.join("d2")).is_err());
        // Duplicate S record also refuses.
        let bundle2 = root.join("snap2b.crabbundle");
        export_bundle(&snaps[1].dir, &bundle2).unwrap();
        let mut bytes = fs::read(&bundle2).unwrap();
        let mut record = Vec::new();
        write_record_header(
            &mut record,
            b'S',
            &snaps[1].id,
            good_sig.len() as u64,
            &hex(&foundation::crypto::sha256(&good_sig)),
        )
        .unwrap();
        record.extend_from_slice(&good_sig);
        bytes.extend_from_slice(&record);
        fs::write(&bundle2, &bytes).unwrap();
        assert!(inspect_bundle(&bundle2).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn trust_policy_check_matrix() {
        let unsigned = SignatureVerdict::Unsigned;
        let untrusted = SignatureVerdict::Untrusted {
            key_id: "k".into(),
            signed_unix: 1,
        };
        let trusted = SignatureVerdict::Trusted {
            key_id: "k".into(),
            signed_unix: 1,
        };
        let invalid = SignatureVerdict::Invalid("bad".into());
        let open = BundleTrustPolicy::default();
        assert!(open.check(&unsigned).is_ok());
        assert!(open.check(&untrusted).is_ok());
        assert!(open.check(&invalid).is_err());
        let signed = BundleTrustPolicy {
            require_signed: true,
            ..Default::default()
        };
        assert!(signed.check(&unsigned).is_err());
        assert!(signed.check(&untrusted).is_ok());
        let strict = BundleTrustPolicy {
            require_trusted: true,
            ..Default::default()
        };
        assert!(strict.check(&unsigned).is_err());
        assert!(strict.check(&untrusted).is_err());
        assert!(strict.check(&trusted).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn bundle_swapped_between_inspect_and_import_cannot_smuggle_records() {
        // A FIFO bundle: the first open (inspect) is fed a valid
        // bundle, the second open (import streaming) a bundle
        // with an extra unreferenced legacy record appended.
        // Import must re-validate the streamed records against
        // the inspected manifest, not trust the first pass.
        let root = tempdir("swap");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello bundle").unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();
        let bundle = root.join("snap.crabbundle");
        let info = export_bundle(&snap.dir, &bundle).unwrap();
        let good = fs::read(&bundle).unwrap();
        let mut evil = good.clone();
        let payload = b"smuggled";
        let name = "0-src/evil.txt";
        evil.push(b'F');
        evil.extend_from_slice(&(name.len() as u32).to_be_bytes());
        evil.extend_from_slice(name.as_bytes());
        evil.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        evil.extend_from_slice(crate::hex(&foundation::crypto::sha256(payload)).as_bytes());
        evil.extend_from_slice(payload);
        let fifo = root.join("bundle.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let dest2 = root.join("dest2");
        let partial = dest2
            .join(&info.job_id)
            .join("snapshots")
            .join(format!(".partial-import-{}", info.snapshot_id));
        let writer = {
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let mut f = fs::File::create(&fifo).unwrap();
                f.write_all(&good).unwrap();
                drop(f);
                // Wait until inspect has finished and import is
                // about to stream the bundle a second time
                // (partial dir created), so the evil bytes go
                // to the second open, not the inspect stream.
                for _ in 0..10_000 {
                    if partial.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                let mut f = fs::File::create(&fifo).unwrap();
                f.write_all(&evil).unwrap();
            })
        };
        let result = execute_bundle_import(&fifo, &dest2);
        writer.join().unwrap();
        assert!(result.is_err(), "swapped bundle imported: {result:?}");
        let imported = dest2
            .join(&info.job_id)
            .join("snapshots")
            .join(&info.snapshot_id);
        assert!(!imported.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn bundle_import_does_not_write_through_planted_chunk_symlinks() {
        let root = tempdir("planted");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello bundle").unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();
        let bundle = root.join("snap.crabbundle");
        let info = export_bundle(&snap.dir, &bundle).unwrap();
        let (manifest, _) = inspect_bundle(&bundle).unwrap();
        let hash = &manifest.files[0].chunks[0].sha256_hex;
        // Plant <hash>.partial as a symlink to a victim file in
        // the destination chunk store.
        let dest2 = root.join("dest2");
        let fanout = dest2.join(&info.job_id).join("chunks").join(&hash[..2]);
        fs::create_dir_all(&fanout).unwrap();
        let victim = root.join("victim.txt");
        fs::write(&victim, b"keep me").unwrap();
        std::os::unix::fs::symlink(&victim, fanout.join(format!("{}.partial", &hash[2..])))
            .unwrap();
        let result = execute_bundle_import(&bundle, &dest2);
        // Unique create_new temp names: the planted predictable
        // symlink is never opened; import may succeed safely.
        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        assert!(result.is_ok(), "planted symlink import: {result:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn bundle_export_does_not_write_through_planted_temp_symlink() {
        let root = tempdir("export-planted");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello bundle").unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        run_backup(&job, 1_700_000_000).unwrap();
        let snap = list_snapshots(&job).pop().unwrap();
        let bundle = root.join("snap.crabbundle");
        let victim = root.join("victim.txt");
        fs::write(&victim, b"keep me").unwrap();
        std::os::unix::fs::symlink(&victim, bundle.with_extension("crabbundle-partial")).unwrap();
        // Unique create_new temp names: planted symlink untouched.
        assert!(export_bundle(&snap.dir, &bundle).is_ok());
        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod chief0025_bundle_tests {
    use super::*;

    #[test]
    fn chief0025_valid_component_refuses_format_and_control() {
        for bad in [
            "job\u{13430}",
            "job\u{fdd0}",
            "job\u{fff0}",
            "job\u{10ffff}",
            "job\u{200b}",
            "job\u{202e}",
            "job\u{0007}",
            "job\u{001b}[31m",
            "job\u{0085}",
            "job\tname",
            "job\nname",
        ] {
            assert!(!valid_component(bad), "{bad:?}");
        }
        assert!(valid_component("job-1_2.3"));
    }
}
