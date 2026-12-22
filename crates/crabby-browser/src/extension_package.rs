//! Web-extension package layer: open a real `.crx` (CRX3, legacy
//! CRX2) or plain `.zip` extension package, verify its signature
//! and identity, unpack it under hostile-input guards, and
//! cross-check the package contents against its own manifest.
//!
//! This is the install-preparation layer between the manifest
//! model ([`crate::extensions`]) / declarativeNetRequest ruleset
//! model ([`crate::declarative_net`]) and any future extension
//! runtime. What is real here:
//!
//! - CRX3 header parsing (bounded protobuf: RSA and ECDSA
//!   `AsymmetricKeyProof`s plus `signed_header_data`), signature
//!   verification of every proof over the CRX3 signed data
//!   (`"CRX3 SignedData\0" || le32(len) || signed_header_data ||
//!   zip`) with the foundation SPKI / RSA-PKCS#1-v1.5-SHA-256 /
//!   P-256-ECDSA verifiers, the `crx_id` binding (at least one
//!   proof key must hash to the signed `crx_id`), and extension
//!   ID derivation (first 16 bytes of SHA-256 of the public key,
//!   nibbles mapped to `a`..`p`).
//! - Legacy CRX2 parsing with ID derivation. CRX2 signatures are
//!   from the SHA-1 era; a SHA-256 RSA signature is verified when
//!   present, anything else is reported as unverified legacy and
//!   the package is not installable (Chrome refuses CRX2 too).
//! - Plain zip sideload packages: unsigned by definition, ID
//!   derived from the manifest `key` when present (as Chrome
//!   does), otherwise the caller assigns one from the unpack
//!   path ([`unpacked_extension_id`]).
//! - A bounded zip reader: end-of-central-directory scan (with
//!   archive comment and self-extracting prefix shift), zip64
//!   locator/record and per-entry zip64 extras, central-directory
//!   vs local-header cross-checks, stored + deflate (own inflate)
//!   entries, CRC-32 verification, and refusal of encrypted,
//!   symlink/special-file, traversal (`..`, absolute, drive,
//!   backslash, DOS-reserved, trailing dot/space), duplicate and
//!   case-colliding entries. Entry count, per-entry size, total
//!   uncompressed size and compression ratio are capped; caps
//!   are labeled subset limits, not spec behaviour.
//! - Manifest cross-checks against the actual files: root
//!   `manifest.json` required (a nested one is named in the
//!   error), every file the manifest references must exist
//!   (icons, content-script js/css, background, action popup and
//!   icons, options/devtools/sandbox pages, chrome URL
//!   overrides, web-accessible resources without globs),
//!   declarativeNetRequest static rulesets are loaded from the
//!   package and validated, `default_locale` messages are loaded
//!   and `__MSG_...__` name/short-name/description references
//!   resolved, and a manifest `key` that disagrees with the CRX
//!   identity is an error.
//! - [`ExtensionPackage::unpack_to`]: contained write-out to a
//!   fresh directory (no overwrite, no symlink components,
//!   canonical-parent containment), refusing non-installable
//!   packages.
//!
//! Honest scope: inspecting or unpacking a package grants and
//! executes nothing. There is still no extension runtime, no
//! content-script injection, no background service-worker
//! hosting, no `chrome.*`/`browser.*` API, no options/popup UI,
//! and no store/update client (see GAPS.md). `_metadata/`
//! verified-contents proofs are inventoried, not verified.

use crate::declarative_net::{parse_ruleset_bytes, RulesetReport};
use crate::extensions::{
    parse_json_capped, parse_manifest_bytes, Background, Diagnostic, ManifestReport, Severity,
};
use crate::gzip::{crc32, inflate};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Largest package accepted (compressed, as handed in).
pub const MAX_PACKAGE_BYTES: usize = 128 * 1024 * 1024;
/// Largest CRX3 protobuf header accepted.
pub const MAX_CRX_HEADER_BYTES: usize = 1024 * 1024;
/// Most zip entries (files + directories) accepted.
pub const MAX_PACKAGE_ENTRIES: usize = 20_000;
/// Largest single uncompressed file accepted.
pub const MAX_PACKAGE_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Largest total uncompressed payload accepted.
pub const MAX_PACKAGE_TOTAL_BYTES: usize = 256 * 1024 * 1024;
/// Compression-ratio cap, applied above a 1 MiB allowance so
/// small highly-compressible text files stay legal.
pub const MAX_PACKAGE_RATIO: usize = 100;
/// Longest entry path accepted, in chars.
pub const MAX_PACKAGE_PATH_CHARS: usize = 1024;
/// Diagnostics kept before truncation is itself reported.
pub const MAX_PACKAGE_DIAGNOSTICS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageFormat {
    Crx3,
    Crx2,
    Zip,
}

impl PackageFormat {
    pub fn label(&self) -> &'static str {
        match self {
            PackageFormat::Crx3 => "CRX3",
            PackageFormat::Crx2 => "CRX2 (legacy)",
            PackageFormat::Zip => "zip (unsigned sideload)",
        }
    }
}

/// What signature checking established. `Verified` is the only
/// state in which a CRX package may install; a plain zip is
/// unsigned by definition and installs only as an explicit
/// sideload decision by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureStatus {
    /// Every proof verified and at least one proof key hashes
    /// to the signed `crx_id`.
    Verified {
        rsa_proofs: usize,
        ecdsa_proofs: usize,
    },
    /// CRX2 whose RSA signature verified under SHA-256.
    LegacyCrx2Verified,
    /// CRX2 whose signature did not verify under SHA-256
    /// (SHA-1-era signatures land here). Not installable.
    LegacyCrx2Unverified,
    /// Plain zip: no signature exists to check.
    Unsigned,
    /// A signature/proof was present and failed, or the signed
    /// identity does not bind to any proof key.
    Invalid,
}

#[derive(Clone, Debug)]
pub struct PackageEntry {
    /// Normalized package-relative path, `/`-separated, no
    /// leading slash, directories without a trailing slash.
    pub path: String,
    pub is_dir: bool,
    /// Uncompressed bytes (empty for directories).
    pub bytes: Vec<u8>,
    pub compressed_size: usize,
    pub crc32: u32,
    /// SHA-256 of `bytes` (of the empty string for directories).
    pub sha256: [u8; 32],
}

/// One declarativeNetRequest static ruleset loaded from the
/// package and validated by the ruleset model.
#[derive(Clone, Debug)]
pub struct LoadedRuleset {
    pub id: String,
    pub path: String,
    pub enabled: bool,
    pub report: RulesetReport,
}

#[derive(Clone, Debug)]
pub struct ExtensionPackage {
    pub format: PackageFormat,
    /// 32-char `a`..`p` ID when the package carries an identity
    /// (CRX header, or manifest `key` for a zip). `None` for a
    /// keyless zip until the caller assigns an unpack-path ID.
    pub extension_id: Option<String>,
    pub signature: SignatureStatus,
    pub entries: Vec<PackageEntry>,
    pub manifest_report: ManifestReport,
    /// Manifest name with `__MSG_...__` resolved, when a
    /// manifest could be built.
    pub resolved_name: Option<String>,
    pub resolved_short_name: Option<String>,
    pub resolved_description: Option<String>,
    pub rulesets: Vec<LoadedRuleset>,
    pub total_uncompressed: usize,
}

impl ExtensionPackage {
    pub fn file(&self, path: &str) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|e| !e.is_dir && e.path == path)
            .map(|e| e.bytes.as_slice())
    }

    pub fn file_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.is_dir).count()
    }

    /// Install-consent lines from the manifest model, with the
    /// resolved name first when there is one. An inventory of
    /// what the package asks for, not a grant.
    pub fn install_warnings(&self) -> Vec<String> {
        match &self.manifest_report.manifest {
            Some(manifest) => manifest.install_warnings(),
            None => Vec::new(),
        }
    }

    /// Contained unpack to a fresh directory. The directory
    /// must not exist yet, or exist empty and not be a symlink;
    /// existing files are never overwritten, symlink path
    /// components are refused, and every written file's parent
    /// is canonicalized and checked to stay inside the target.
    /// On error the partial tree is left in place and named in
    /// the error; no rollback is claimed. Callers gate on
    /// [`PackageReport::is_installable`] first; this writer
    /// additionally refuses a package whose signature is
    /// `Invalid` or unverified-legacy regardless of caller.
    pub fn unpack_to(&self, dir: &Path) -> Result<UnpackReport, String> {
        match self.signature {
            SignatureStatus::Invalid => {
                return Err("refusing to unpack: package signature is invalid".into())
            }
            SignatureStatus::LegacyCrx2Unverified => {
                return Err("refusing to unpack: legacy CRX2 signature is unverified".into())
            }
            _ => {}
        }
        if self.manifest_report.manifest.is_none() {
            return Err("refusing to unpack: no manifest could be built".into());
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to unpack into symlinked directory {}",
                        dir.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "unpack target {} is not a directory",
                        dir.display()
                    ));
                }
                let mut existing = std::fs::read_dir(dir)
                    .map_err(|e| format!("cannot read unpack target {}: {e}", dir.display()))?;
                if existing.next().is_some() {
                    return Err(format!(
                        "refusing to unpack into non-empty directory {}",
                        dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("cannot create unpack target {}: {e}", dir.display()))?;
            }
            Err(e) => return Err(format!("cannot stat unpack target {}: {e}", dir.display())),
        }
        let root = dir
            .canonicalize()
            .map_err(|e| format!("cannot canonicalize unpack target {}: {e}", dir.display()))?;
        let mut files_written = 0usize;
        let mut bytes_written = 0usize;
        for entry in &self.entries {
            let mut target = root.clone();
            for segment in entry.path.split('/') {
                target.push(segment);
            }
            if entry.is_dir {
                create_dir_contained(&root, &target)?;
                continue;
            }
            if let Some(parent) = target.parent() {
                create_dir_contained(&root, parent)?;
                let canon = parent
                    .canonicalize()
                    .map_err(|e| format!("cannot canonicalize {}: {e}", parent.display()))?;
                if !canon.starts_with(&root) {
                    return Err(format!(
                        "refusing to unpack {}: parent escapes the target directory",
                        entry.path
                    ));
                }
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .map_err(|e| format!("cannot create {}: {e}", target.display()))?;
            use std::io::Write;
            file.write_all(&entry.bytes)
                .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
            files_written += 1;
            bytes_written += entry.bytes.len();
        }
        Ok(UnpackReport {
            directory: root,
            files_written,
            bytes_written,
        })
    }
}

fn create_dir_contained(root: &Path, dir: &Path) -> Result<(), String> {
    // Create component by component so a pre-planted symlink
    // component is seen and refused instead of followed.
    let rel = dir
        .strip_prefix(root)
        .map_err(|_| format!("path {} escapes the unpack target", dir.display()))?;
    let mut current = root.to_path_buf();
    for segment in rel.components() {
        current.push(segment);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to unpack through symlinked component {}",
                        current.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "unpack path component {} is not a directory",
                        current.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)
                    .map_err(|e| format!("cannot create {}: {e}", current.display()))?;
            }
            Err(e) => return Err(format!("cannot stat {}: {e}", current.display())),
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct UnpackReport {
    pub directory: PathBuf,
    pub files_written: usize,
    pub bytes_written: usize,
}

/// Result of [`inspect_package`]: the package when one could be
/// built at all (even with errors, so a consent UI can show what
/// was asked for), plus every diagnostic found.
#[derive(Clone, Debug, Default)]
pub struct PackageReport {
    pub package: Option<ExtensionPackage>,
    pub diagnostics: Vec<Diagnostic>,
}

impl PackageReport {
    /// No errors (warnings may still be present).
    pub fn is_valid(&self) -> bool {
        self.package.is_some()
            && !self
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
    }

    /// Valid, manifest valid, and signature state permits
    /// install: CRX3 verified, CRX2 SHA-256-verified, or an
    /// unsigned zip the caller sideloads deliberately.
    pub fn is_installable(&self) -> bool {
        if !self.is_valid() {
            return false;
        }
        let Some(package) = &self.package else {
            return false;
        };
        if !package.manifest_report.is_valid() {
            return false;
        }
        matches!(
            package.signature,
            SignatureStatus::Verified { .. }
                | SignatureStatus::LegacyCrx2Verified
                | SignatureStatus::Unsigned
        )
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }
    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
    }
}

struct Diags(Vec<Diagnostic>);

impl Diags {
    fn error(&mut self, path: &str, message: impl Into<String>) {
        self.push(Severity::Error, path, message);
    }
    fn warning(&mut self, path: &str, message: impl Into<String>) {
        self.push(Severity::Warning, path, message);
    }
    fn push(&mut self, severity: Severity, path: &str, message: impl Into<String>) {
        if self.0.len() < MAX_PACKAGE_DIAGNOSTICS {
            self.0.push(Diagnostic {
                severity,
                path: path.to_string(),
                message: message.into(),
            });
        } else if self.0.len() == MAX_PACKAGE_DIAGNOSTICS {
            self.0.push(Diagnostic {
                severity: Severity::Warning,
                path: "$".into(),
                message: "further diagnostics truncated".into(),
            });
        }
    }
    fn absorb(&mut self, prefix: &str, diagnostics: &[Diagnostic]) {
        for d in diagnostics {
            self.push(
                d.severity,
                &format!("{prefix}:{}", d.path),
                d.message.clone(),
            );
        }
    }
}

// ---------------------------------------------------------------- identity

/// Extension ID from the 16-byte `crx_id`: each nibble maps to
/// `a`..`p`, giving the familiar 32-char ID.
pub fn extension_id_from_crx_id(crx_id: &[u8; 16]) -> String {
    let mut id = String::with_capacity(32);
    for byte in crx_id {
        id.push((b'a' + (byte >> 4)) as char);
        id.push((b'a' + (byte & 0x0f)) as char);
    }
    id
}

/// Extension ID for a DER SubjectPublicKeyInfo public key:
/// first 16 bytes of its SHA-256, nibbles mapped to `a`..`p`.
pub fn extension_id_from_public_key(spki_der: &[u8]) -> String {
    let digest = foundation::crypto::sha256(spki_der);
    let mut crx_id = [0u8; 16];
    crx_id.copy_from_slice(&digest[..16]);
    extension_id_from_crx_id(&crx_id)
}

/// ID Chrome assigns an unpacked (keyless) extension: SHA-256
/// of the absolute unpack path, first 16 bytes, `a`..`p`. The
/// path bytes are hashed exactly as given; callers pass the
/// canonical absolute path string (Chrome hashes the platform
/// path encoding, so the same directory can yield a different
/// ID on another OS -- labeled, not hidden).
pub fn unpacked_extension_id(absolute_path: &str) -> String {
    let digest = foundation::crypto::sha256(absolute_path.as_bytes());
    let mut crx_id = [0u8; 16];
    crx_id.copy_from_slice(&digest[..16]);
    extension_id_from_crx_id(&crx_id)
}

/// A well-formed extension ID is exactly 32 chars of `a`..`p`.
pub fn is_valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

// ---------------------------------------------------------------- entry point

/// Inspect a `.crx`/`.zip` package held in memory. Never
/// panics on hostile input; every problem found is a diagnostic
/// and a package is still returned when one could be built.
pub fn inspect_package(bytes: &[u8]) -> PackageReport {
    let mut diags = Diags(Vec::new());
    if bytes.len() > MAX_PACKAGE_BYTES {
        diags.error(
            "$",
            format!(
                "package is {} bytes, over the {MAX_PACKAGE_BYTES}-byte cap",
                bytes.len()
            ),
        );
        return PackageReport {
            package: None,
            diagnostics: diags.0,
        };
    }
    if bytes.is_empty() {
        diags.error("$", "package is empty");
        return PackageReport {
            package: None,
            diagnostics: diags.0,
        };
    }

    let (format, mut extension_id, signature, zip_bytes): (
        PackageFormat,
        Option<String>,
        SignatureStatus,
        &[u8],
    ) = if bytes.starts_with(b"Cr24") {
        match parse_crx(bytes, &mut diags) {
            Some(parts) => parts,
            None => {
                return PackageReport {
                    package: None,
                    diagnostics: diags.0,
                }
            }
        }
    } else {
        (PackageFormat::Zip, None, SignatureStatus::Unsigned, bytes)
    };

    let entries = match read_zip(zip_bytes, &mut diags) {
        Some(entries) => entries,
        None => {
            return PackageReport {
                package: None,
                diagnostics: diags.0,
            }
        }
    };
    let total_uncompressed: usize = entries.iter().map(|e| e.bytes.len()).sum();

    // Root manifest.json is required; name a nested one so the
    // common "zipped the folder instead of its contents" mistake
    // is self-explaining.
    let manifest_bytes = entries
        .iter()
        .find(|e| !e.is_dir && e.path == "manifest.json")
        .map(|e| e.bytes.clone());
    let Some(manifest_bytes) = manifest_bytes else {
        let nested: Vec<&str> = entries
            .iter()
            .filter(|e| !e.is_dir && e.path.ends_with("/manifest.json"))
            .map(|e| e.path.as_str())
            .collect();
        if nested.is_empty() {
            diags.error("manifest.json", "package has no manifest.json at its root");
        } else {
            diags.error(
                "manifest.json",
                format!(
                    "package has no manifest.json at its root (found nested: {}); zip the extension contents, not the containing folder",
                    nested.join(", ")
                ),
            );
        }
        return PackageReport {
            package: Some(ExtensionPackage {
                format,
                extension_id,
                signature,
                entries,
                manifest_report: ManifestReport::default(),
                resolved_name: None,
                resolved_short_name: None,
                resolved_description: None,
                rulesets: Vec::new(),
                total_uncompressed,
            }),
            diagnostics: diags.0,
        };
    };

    let manifest_report = parse_manifest_bytes(&manifest_bytes);
    diags.absorb("manifest.json", &manifest_report.diagnostics);

    // Manifest `key` identity: cross-check against the CRX
    // identity, or adopt it for a zip (Chrome behaviour).
    if let Some(key_id) = manifest_key_id(&manifest_bytes, &mut diags) {
        match &extension_id {
            Some(existing) if *existing != key_id => {
                diags.error(
                    "manifest.json:$.key",
                    format!(
                        "manifest key derives extension ID {key_id}, which disagrees with the package identity {existing}"
                    ),
                );
            }
            Some(_) => {}
            None => extension_id = Some(key_id),
        }
    }

    let mut resolved_name = None;
    let mut resolved_short_name = None;
    let mut resolved_description = None;
    let mut rulesets = Vec::new();
    if let Some(manifest) = &manifest_report.manifest {
        check_referenced_files(manifest, &entries, &mut diags);
        rulesets = load_rulesets(manifest, &entries, &mut diags);
        let messages = load_locale_messages(manifest, &entries, &mut diags);
        resolved_name = Some(resolve_msg(&manifest.name, &messages, "name", &mut diags));
        resolved_short_name = manifest
            .short_name
            .as_deref()
            .map(|s| resolve_msg(s, &messages, "short_name", &mut diags));
        resolved_description = manifest
            .description
            .as_deref()
            .map(|s| resolve_msg(s, &messages, "description", &mut diags));
    }

    PackageReport {
        package: Some(ExtensionPackage {
            format,
            extension_id,
            signature,
            entries,
            manifest_report,
            resolved_name,
            resolved_short_name,
            resolved_description,
            rulesets,
            total_uncompressed,
        }),
        diagnostics: diags.0,
    }
}

// ---------------------------------------------------------------- CRX

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse a `Cr24` package. Returns format, extension ID,
/// signature status and the embedded zip slice, or `None` when
/// the header is too broken to locate a zip at all.
fn parse_crx<'a>(
    bytes: &'a [u8],
    diags: &mut Diags,
) -> Option<(PackageFormat, Option<String>, SignatureStatus, &'a [u8])> {
    let Some(version) = le_u32(bytes, 4) else {
        diags.error("$", "CRX header truncated before the version field");
        return None;
    };
    match version {
        3 => parse_crx3(bytes, diags),
        2 => parse_crx2(bytes, diags),
        other => {
            diags.error(
                "$",
                format!("unsupported CRX version {other} (only CRX3 and legacy CRX2 are read)"),
            );
            None
        }
    }
}

fn parse_crx2<'a>(
    bytes: &'a [u8],
    diags: &mut Diags,
) -> Option<(PackageFormat, Option<String>, SignatureStatus, &'a [u8])> {
    let (Some(pubkey_len), Some(sig_len)) = (le_u32(bytes, 8), le_u32(bytes, 12)) else {
        diags.error(
            "$",
            "CRX2 header truncated before the key/signature lengths",
        );
        return None;
    };
    let (pubkey_len, sig_len) = (pubkey_len as usize, sig_len as usize);
    if pubkey_len == 0 || pubkey_len > MAX_CRX_HEADER_BYTES || sig_len > MAX_CRX_HEADER_BYTES {
        diags.error(
            "$",
            format!("CRX2 key/signature lengths ({pubkey_len}/{sig_len}) are implausible"),
        );
        return None;
    }
    let header_end = 16usize.checked_add(pubkey_len)?.checked_add(sig_len)?;
    if header_end > bytes.len() {
        diags.error("$", "CRX2 header runs past the end of the package");
        return None;
    }
    let pubkey = &bytes[16..16 + pubkey_len];
    let signature = &bytes[16 + pubkey_len..header_end];
    let zip = &bytes[header_end..];
    let extension_id = extension_id_from_public_key(pubkey);
    let verified = foundation::verify::parse_spki(pubkey)
        .and_then(|spki| spki.rsa_key())
        .map(|key| key.verify_pkcs1_v15(foundation::verify::HashAlg::Sha256, zip, signature))
        .unwrap_or(false);
    let status = if verified {
        SignatureStatus::LegacyCrx2Verified
    } else {
        diags.warning(
            "$",
            "legacy CRX2 signature did not verify under RSA-SHA-256 (CRX2 is a SHA-1-era format); package is not installable",
        );
        SignatureStatus::LegacyCrx2Unverified
    };
    Some((PackageFormat::Crx2, Some(extension_id), status, zip))
}

struct KeyProof {
    ecdsa: bool,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

fn parse_crx3<'a>(
    bytes: &'a [u8],
    diags: &mut Diags,
) -> Option<(PackageFormat, Option<String>, SignatureStatus, &'a [u8])> {
    let Some(header_len) = le_u32(bytes, 8) else {
        diags.error("$", "CRX3 header truncated before the header length");
        return None;
    };
    let header_len = header_len as usize;
    if header_len == 0 || header_len > MAX_CRX_HEADER_BYTES {
        diags.error(
            "$",
            format!("CRX3 header length {header_len} is outside 1..={MAX_CRX_HEADER_BYTES}"),
        );
        return None;
    }
    let header_end = 12usize.checked_add(header_len)?;
    if header_end > bytes.len() {
        diags.error("$", "CRX3 header runs past the end of the package");
        return None;
    }
    let header = &bytes[12..header_end];
    let zip = &bytes[header_end..];

    let mut proofs: Vec<KeyProof> = Vec::new();
    let mut signed_header_data: Option<&[u8]> = None;
    let mut reader = ProtoReader {
        bytes: header,
        pos: 0,
    };
    while !reader.done() {
        let Some((field, wire)) = reader.tag() else {
            diags.error("$", "CRX3 header protobuf is malformed (bad field tag)");
            return None;
        };
        match (field, wire) {
            (2, 2) | (3, 2) => {
                let Some(proof_bytes) = reader.len_delimited() else {
                    diags.error("$", "CRX3 key proof runs past the header");
                    return None;
                };
                match parse_key_proof(proof_bytes, field == 3) {
                    Some(proof) => proofs.push(proof),
                    None => {
                        diags.error(
                            "$",
                            format!(
                                "CRX3 {} key proof is malformed (needs public_key and signature)",
                                if field == 3 { "ECDSA" } else { "RSA" }
                            ),
                        );
                        return None;
                    }
                }
                if proofs.len() > 16 {
                    diags.error("$", "CRX3 header carries more than 16 key proofs");
                    return None;
                }
            }
            (10000, 2) => {
                if signed_header_data.is_some() {
                    diags.error("$", "CRX3 header repeats signed_header_data");
                    return None;
                }
                signed_header_data = reader.len_delimited();
                if signed_header_data.is_none() {
                    diags.error("$", "CRX3 signed_header_data runs past the header");
                    return None;
                }
            }
            _ => {
                if !reader.skip(wire) {
                    diags.error(
                        "$",
                        format!("CRX3 header protobuf field {field} cannot be skipped"),
                    );
                    return None;
                }
            }
        }
    }
    let Some(signed_header_data) = signed_header_data else {
        diags.error("$", "CRX3 header has no signed_header_data");
        return None;
    };
    if proofs.is_empty() {
        diags.error("$", "CRX3 header carries no key proofs");
        return None;
    }
    let Some(crx_id) = parse_signed_data(signed_header_data) else {
        diags.error(
            "$",
            "CRX3 signed_header_data does not carry a 16-byte crx_id",
        );
        return None;
    };
    let extension_id = extension_id_from_crx_id(&crx_id);

    // The bytes every proof signs: context string, header-data
    // length, header data, then the zip payload verbatim.
    let mut signed = Vec::with_capacity(16 + 4 + signed_header_data.len() + zip.len());
    signed.extend_from_slice(b"CRX3 SignedData\0");
    signed.extend_from_slice(&(signed_header_data.len() as u32).to_le_bytes());
    signed.extend_from_slice(signed_header_data);
    signed.extend_from_slice(zip);

    let mut rsa_proofs = 0usize;
    let mut ecdsa_proofs = 0usize;
    let mut identity_bound = false;
    let mut all_verified = true;
    for proof in &proofs {
        if foundation::crypto::sha256(&proof.public_key)[..16] == crx_id {
            identity_bound = true;
        }
        let verified = match foundation::verify::parse_spki(&proof.public_key) {
            Some(spki) if proof.ecdsa => spki
                .p256_key()
                .map(|key| {
                    key.verify(
                        foundation::verify::HashAlg::Sha256,
                        &signed,
                        &proof.signature,
                    )
                })
                .unwrap_or(false),
            Some(spki) => spki
                .rsa_key()
                .map(|key| {
                    key.verify_pkcs1_v15(
                        foundation::verify::HashAlg::Sha256,
                        &signed,
                        &proof.signature,
                    )
                })
                .unwrap_or(false),
            None => false,
        };
        if proof.ecdsa {
            ecdsa_proofs += 1;
        } else {
            rsa_proofs += 1;
        }
        if !verified {
            all_verified = false;
            diags.error(
                "$",
                format!(
                    "CRX3 {} key proof signature does not verify (package tampered or corrupt)",
                    if proof.ecdsa { "ECDSA" } else { "RSA" }
                ),
            );
        }
    }
    if !identity_bound {
        diags.error(
            "$",
            "no CRX3 proof key hashes to the signed crx_id; the package identity is not bound to any signer",
        );
    }
    let status = if all_verified && identity_bound {
        SignatureStatus::Verified {
            rsa_proofs,
            ecdsa_proofs,
        }
    } else {
        SignatureStatus::Invalid
    };
    Some((PackageFormat::Crx3, Some(extension_id), status, zip))
}

fn parse_key_proof(bytes: &[u8], ecdsa: bool) -> Option<KeyProof> {
    let mut reader = ProtoReader { bytes, pos: 0 };
    let mut public_key: Option<Vec<u8>> = None;
    let mut signature: Option<Vec<u8>> = None;
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => public_key = Some(reader.len_delimited()?.to_vec()),
            (2, 2) => signature = Some(reader.len_delimited()?.to_vec()),
            _ => {
                if !reader.skip(wire) {
                    return None;
                }
            }
        }
    }
    let public_key = public_key?;
    let signature = signature?;
    if public_key.is_empty() || signature.is_empty() {
        return None;
    }
    Some(KeyProof {
        ecdsa,
        public_key,
        signature,
    })
}

fn parse_signed_data(bytes: &[u8]) -> Option<[u8; 16]> {
    let mut reader = ProtoReader { bytes, pos: 0 };
    let mut crx_id: Option<[u8; 16]> = None;
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => {
                let raw = reader.len_delimited()?;
                if raw.len() != 16 {
                    return None;
                }
                let mut id = [0u8; 16];
                id.copy_from_slice(raw);
                crx_id = Some(id);
            }
            _ => {
                if !reader.skip(wire) {
                    return None;
                }
            }
        }
    }
    crx_id
}

/// Minimal bounded protobuf reader: varint tags, wire types
/// 0/1/2/5, everything length-checked. Groups (3/4) are refused.
struct ProtoReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn done(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn varint(&mut self) -> Option<u64> {
        let mut value: u64 = 0;
        for shift in (0..64).step_by(7) {
            let byte = *self.bytes.get(self.pos)?;
            self.pos += 1;
            if shift == 63 && byte > 1 {
                return None;
            }
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    fn tag(&mut self) -> Option<(u32, u32)> {
        let raw = self.varint()?;
        let field = (raw >> 3) as u32;
        let wire = (raw & 7) as u32;
        if field == 0 || raw > u32::MAX as u64 {
            return None;
        }
        Some((field, wire))
    }

    fn len_delimited(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.varint()?).ok()?;
        let slice = self.bytes.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        Some(slice)
    }

    fn skip(&mut self, wire: u32) -> bool {
        match wire {
            0 => self.varint().is_some(),
            1 => self.advance(8),
            2 => self.len_delimited().is_some(),
            5 => self.advance(4),
            _ => false,
        }
    }

    fn advance(&mut self, count: usize) -> bool {
        match self.pos.checked_add(count) {
            Some(end) if end <= self.bytes.len() => {
                self.pos = end;
                true
            }
            _ => false,
        }
    }
}

// ---------------------------------------------------------------- zip

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..offset + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes
        .get(offset..offset + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

struct CentralEntry {
    name: String,
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    external_attrs: u32,
    made_by_host: u8,
    local_offset: u64,
}

/// Read the zip payload into verified entries. `None` only when
/// no central directory can be located/parsed at all; per-entry
/// problems are diagnostics and the offending entry is dropped
/// (which then also fails any manifest reference to it).
fn read_zip(bytes: &[u8], diags: &mut Diags) -> Option<Vec<PackageEntry>> {
    let Some((cd_offset, cd_size, entry_count, shift)) = locate_central_directory(bytes, diags)
    else {
        return None;
    };
    if entry_count > MAX_PACKAGE_ENTRIES {
        diags.error(
            "$",
            format!("package declares {entry_count} entries, over the {MAX_PACKAGE_ENTRIES} cap"),
        );
        return None;
    }
    let cd_start = cd_offset + shift;
    let Some(cd) = bytes.get(cd_start..cd_start.saturating_add(cd_size)) else {
        diags.error("$", "zip central directory runs past the package");
        return None;
    };

    let mut central: Vec<CentralEntry> = Vec::new();
    let mut pos = 0usize;
    while pos < cd.len() {
        if le_u32(cd, pos) != Some(0x0201_4b50) {
            diags.error(
                "$",
                format!("zip central directory entry at byte {pos} has a bad signature"),
            );
            return None;
        }
        let fixed = match cd.get(pos..pos + 46) {
            Some(fixed) => fixed,
            None => {
                diags.error("$", "zip central directory entry is truncated");
                return None;
            }
        };
        let made_by = le_u16(fixed, 4).unwrap_or(0);
        let flags = le_u16(fixed, 8).unwrap_or(0);
        let method = le_u16(fixed, 10).unwrap_or(0);
        let crc = le_u32(fixed, 16).unwrap_or(0);
        let mut compressed_size = le_u32(fixed, 20).unwrap_or(0) as u64;
        let mut uncompressed_size = le_u32(fixed, 24).unwrap_or(0) as u64;
        let name_len = le_u16(fixed, 28).unwrap_or(0) as usize;
        let extra_len = le_u16(fixed, 30).unwrap_or(0) as usize;
        let comment_len = le_u16(fixed, 32).unwrap_or(0) as usize;
        let disk_start = le_u16(fixed, 34).unwrap_or(0);
        let external_attrs = le_u32(fixed, 38).unwrap_or(0);
        let mut local_offset = le_u32(fixed, 42).unwrap_or(0) as u64;
        let name_start = pos + 46;
        let Some(name_bytes) = cd.get(name_start..name_start + name_len) else {
            diags.error("$", "zip central directory entry name is truncated");
            return None;
        };
        let extra_start = name_start + name_len;
        let Some(extra) = cd.get(extra_start..extra_start + extra_len) else {
            diags.error("$", "zip central directory entry extra field is truncated");
            return None;
        };
        let next = extra_start + extra_len + comment_len;
        if next > cd.len() {
            diags.error("$", "zip central directory entry comment is truncated");
            return None;
        }
        if disk_start != 0 && disk_start != 0xffff {
            diags.error("$", "multi-disk zip packages are not supported");
            return None;
        }
        // Zip64 extra (0x0001): 8-byte values in field order for
        // each fixed field holding its sentinel.
        if compressed_size == 0xffff_ffff
            || uncompressed_size == 0xffff_ffff
            || local_offset == 0xffff_ffff
            || disk_start == 0xffff
        {
            let mut cursor = 0usize;
            let mut zip64: Option<&[u8]> = None;
            while cursor + 4 <= extra.len() {
                let tag = le_u16(extra, cursor).unwrap_or(0);
                let len = le_u16(extra, cursor + 2).unwrap_or(0) as usize;
                let Some(body) = extra.get(cursor + 4..cursor + 4 + len) else {
                    break;
                };
                if tag == 0x0001 {
                    zip64 = Some(body);
                    break;
                }
                cursor += 4 + len;
            }
            let Some(zip64) = zip64 else {
                diags.error("$", "zip64 entry is missing its zip64 extra field");
                return None;
            };
            let mut at = 0usize;
            let mut take = |needed: bool| -> Option<u64> {
                if !needed {
                    return None;
                }
                let value = le_u64(zip64, at)?;
                at += 8;
                Some(value)
            };
            if uncompressed_size == 0xffff_ffff {
                match take(true) {
                    Some(v) => uncompressed_size = v,
                    None => {
                        diags.error("$", "zip64 extra field is truncated");
                        return None;
                    }
                }
            }
            if compressed_size == 0xffff_ffff {
                match take(true) {
                    Some(v) => compressed_size = v,
                    None => {
                        diags.error("$", "zip64 extra field is truncated");
                        return None;
                    }
                }
            }
            if local_offset == 0xffff_ffff {
                match take(true) {
                    Some(v) => local_offset = v,
                    None => {
                        diags.error("$", "zip64 extra field is truncated");
                        return None;
                    }
                }
            }
        }
        let name = match std::str::from_utf8(name_bytes) {
            Ok(name) => name.to_string(),
            Err(_) => {
                diags.error(
                    "$",
                    "zip entry name is not valid UTF-8 (legacy code-page names are refused)",
                );
                pos = next;
                continue;
            }
        };
        central.push(CentralEntry {
            name,
            flags,
            method,
            crc32: crc,
            compressed_size,
            uncompressed_size,
            external_attrs,
            made_by_host: (made_by >> 8) as u8,
            local_offset,
        });
        pos = next;
    }
    if central.len() != entry_count {
        diags.warning(
            "$",
            format!(
                "zip end record declares {entry_count} entries but the central directory holds {}",
                central.len()
            ),
        );
    }

    let mut entries: Vec<PackageEntry> = Vec::new();
    let mut seen_exact: HashMap<String, ()> = HashMap::new();
    let mut seen_folded: HashMap<String, String> = HashMap::new();
    let mut total_uncompressed: u64 = 0;
    for entry in &central {
        let Some((path, is_dir)) = normalize_entry_path(&entry.name, diags) else {
            continue;
        };
        if seen_exact.insert(path.clone(), ()).is_some() {
            diags.error(&path, "duplicate zip entry path");
            continue;
        }
        let folded = path.to_lowercase();
        if let Some(other) = seen_folded.get(&folded) {
            if *other != path {
                diags.error(
                    &path,
                    format!("entry path collides with {other} on case-insensitive filesystems"),
                );
                continue;
            }
        } else {
            seen_folded.insert(folded, path.clone());
        }
        if entry.flags & 0x0001 != 0 {
            diags.error(&path, "encrypted zip entries are refused");
            continue;
        }
        // Unix file type in the high external-attribute bits.
        if entry.made_by_host == 3 {
            let mode = entry.external_attrs >> 16;
            let kind = mode & 0o170000;
            if kind == 0o120000 {
                diags.error(&path, "symlink zip entries are refused");
                continue;
            }
            if kind != 0 && kind != 0o100000 && kind != 0o040000 {
                diags.error(
                    &path,
                    format!("special-file zip entry (unix mode {mode:o}) is refused"),
                );
                continue;
            }
        }
        if path.starts_with("_metadata/") {
            diags.warning(
                &path,
                "_metadata verified-contents proof is inventoried, not verified",
            );
        }
        if path.starts_with("__MACOSX/") || path.ends_with("/.DS_Store") || path == ".DS_Store" {
            diags.warning(&path, "packaging junk entry (macOS metadata)");
        }
        if is_dir {
            entries.push(PackageEntry {
                path,
                is_dir: true,
                bytes: Vec::new(),
                compressed_size: 0,
                crc32: 0,
                sha256: foundation::crypto::sha256(&[]),
            });
            continue;
        }
        if entry.uncompressed_size > MAX_PACKAGE_FILE_BYTES as u64 {
            diags.error(
                &path,
                format!(
                    "file is {} bytes uncompressed, over the {MAX_PACKAGE_FILE_BYTES}-byte cap",
                    entry.uncompressed_size
                ),
            );
            continue;
        }
        total_uncompressed = total_uncompressed.saturating_add(entry.uncompressed_size);
        if total_uncompressed > MAX_PACKAGE_TOTAL_BYTES as u64 {
            diags.error(
                &path,
                format!(
                    "package uncompressed total exceeds the {MAX_PACKAGE_TOTAL_BYTES}-byte cap"
                ),
            );
            continue;
        }
        if entry.uncompressed_size > 1024 * 1024
            && entry.uncompressed_size
                > entry
                    .compressed_size
                    .saturating_mul(MAX_PACKAGE_RATIO as u64)
        {
            diags.error(
                &path,
                format!(
                    "compression ratio {}:1 exceeds the {MAX_PACKAGE_RATIO}:1 zip-bomb cap",
                    entry.uncompressed_size / entry.compressed_size.max(1)
                ),
            );
            continue;
        }
        let Some(data) = extract_entry(bytes, entry, shift, cd_start, &path, diags) else {
            continue;
        };
        if crc32(&data) != entry.crc32 {
            diags.error(&path, "CRC-32 mismatch (entry corrupt or tampered)");
            continue;
        }
        let sha256 = foundation::crypto::sha256(&data);
        entries.push(PackageEntry {
            path,
            is_dir: false,
            bytes: data,
            compressed_size: entry.compressed_size as usize,
            crc32: entry.crc32,
            sha256,
        });
    }

    // A file that is also a directory prefix of another entry
    // cannot unpack on any filesystem.
    let file_paths: Vec<&str> = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.path.as_str())
        .collect();
    for entry in &entries {
        if entry.is_dir {
            continue;
        }
        let prefix = format!("{}/", entry.path);
        if file_paths.iter().any(|p| p.starts_with(&prefix)) {
            diags.error(
                &entry.path,
                "entry is both a file and a directory prefix of another entry",
            );
        }
    }
    Some(entries)
}

/// Locate the central directory: scan for the end-of-central-
/// directory record (honouring its comment), resolve zip64
/// sentinels through the locator/record, and compute the
/// self-extracting prefix shift. Returns
/// `(cd_offset, cd_size, entry_count, shift)` with offsets as
/// stored (add `shift` for real positions).
fn locate_central_directory(
    bytes: &[u8],
    diags: &mut Diags,
) -> Option<(usize, usize, usize, usize)> {
    if bytes.len() < 22 {
        diags.error("$", "package is too small to be a zip archive");
        return None;
    }
    let scan_start = bytes.len().saturating_sub(22 + 65_535);
    let mut eocd_pos: Option<usize> = None;
    let mut at = bytes.len() - 22;
    loop {
        if le_u32(bytes, at) == Some(0x0605_4b50) {
            let comment_len = le_u16(bytes, at + 20).unwrap_or(0) as usize;
            if at + 22 + comment_len == bytes.len() {
                eocd_pos = Some(at);
                break;
            }
        }
        if at == scan_start {
            break;
        }
        at -= 1;
    }
    let Some(eocd_pos) = eocd_pos else {
        diags.error(
            "$",
            "no zip end-of-central-directory record found (not a zip/CRX package, or truncated)",
        );
        return None;
    };
    let disk = le_u16(bytes, eocd_pos + 4).unwrap_or(0);
    let cd_disk = le_u16(bytes, eocd_pos + 6).unwrap_or(0);
    let mut entry_count = le_u16(bytes, eocd_pos + 10).unwrap_or(0) as u64;
    let mut cd_size = le_u32(bytes, eocd_pos + 12).unwrap_or(0) as u64;
    let mut cd_offset = le_u32(bytes, eocd_pos + 16).unwrap_or(0) as u64;
    if (disk != 0 || cd_disk != 0) && disk != 0xffff {
        diags.error("$", "multi-disk zip packages are not supported");
        return None;
    }
    if entry_count == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        // Zip64 locator sits immediately before the EOCD.
        if eocd_pos < 20 || le_u32(bytes, eocd_pos - 20) != Some(0x0706_4b50) {
            diags.error("$", "zip64 end record locator is missing");
            return None;
        }
        let zip64_pos = le_u64(bytes, eocd_pos - 20 + 8).unwrap_or(0);
        let zip64_pos = usize::try_from(zip64_pos).ok()?;
        if le_u32(bytes, zip64_pos) != Some(0x0606_4b50) {
            diags.error("$", "zip64 end-of-central-directory record is missing");
            return None;
        }
        entry_count = le_u64(bytes, zip64_pos + 32).unwrap_or(0);
        cd_size = le_u64(bytes, zip64_pos + 40).unwrap_or(0);
        cd_offset = le_u64(bytes, zip64_pos + 48).unwrap_or(0);
    }
    let cd_offset = usize::try_from(cd_offset).ok()?;
    let cd_size = usize::try_from(cd_size).ok()?;
    let entry_count = usize::try_from(entry_count).ok()?;
    // Self-extracting prefix: stored offsets assume the zip
    // starts at 0; the real start is wherever the directory
    // actually ends up.
    let expected_end = cd_offset.checked_add(cd_size)?;
    if expected_end > eocd_pos {
        diags.error("$", "zip central directory overruns the end record");
        return None;
    }
    let shift = eocd_pos - expected_end;
    Some((cd_offset, cd_size, entry_count, shift))
}

/// Extract one entry's bytes, cross-checking the local header
/// against the central directory (name and method must agree;
/// sizes/CRC come from the central directory, which is also
/// what makes data-descriptor entries readable).
fn extract_entry(
    bytes: &[u8],
    entry: &CentralEntry,
    shift: usize,
    cd_start: usize,
    path: &str,
    diags: &mut Diags,
) -> Option<Vec<u8>> {
    let local_pos = usize::try_from(entry.local_offset)
        .ok()?
        .checked_add(shift)?;
    if le_u32(bytes, local_pos) != Some(0x0403_4b50) {
        diags.error(path, "zip local header signature is missing or misplaced");
        return None;
    }
    let local_method = le_u16(bytes, local_pos + 8).unwrap_or(0);
    let name_len = le_u16(bytes, local_pos + 26).unwrap_or(0) as usize;
    let extra_len = le_u16(bytes, local_pos + 28).unwrap_or(0) as usize;
    let name_start = local_pos + 30;
    let Some(local_name) = bytes.get(name_start..name_start + name_len) else {
        diags.error(path, "zip local header name is truncated");
        return None;
    };
    if local_name != entry.name.as_bytes() {
        diags.error(
            path,
            "zip local header name disagrees with the central directory",
        );
        return None;
    }
    if local_method != entry.method {
        diags.error(
            path,
            "zip local header compression method disagrees with the central directory",
        );
        return None;
    }
    let data_start = name_start + name_len + extra_len;
    let compressed_size = usize::try_from(entry.compressed_size).ok()?;
    let data_end = data_start.checked_add(compressed_size)?;
    if data_end > cd_start {
        diags.error(path, "zip entry data overruns the central directory");
        return None;
    }
    let Some(compressed) = bytes.get(data_start..data_end) else {
        diags.error(path, "zip entry data is truncated");
        return None;
    };
    let uncompressed_size = entry.uncompressed_size as usize;
    match entry.method {
        0 => {
            if compressed_size != uncompressed_size {
                diags.error(path, "stored zip entry sizes disagree");
                return None;
            }
            Some(compressed.to_vec())
        }
        8 => match inflate(compressed, uncompressed_size) {
            Ok(data) if data.len() == uncompressed_size => Some(data),
            Ok(data) => {
                diags.error(
                    path,
                    format!(
                        "deflate stream produced {} bytes, central directory declares {uncompressed_size}",
                        data.len()
                    ),
                );
                None
            }
            Err(e) => {
                diags.error(path, format!("deflate stream is corrupt: {e}"));
                None
            }
        },
        other => {
            let name = match other {
                9 => "deflate64",
                12 => "bzip2",
                14 => "LZMA",
                93 => "zstandard",
                95 => "xz",
                98 => "PPMd",
                _ => "unknown",
            };
            diags.error(
                path,
                format!(
                    "zip compression method {other} ({name}) is not supported; only stored and deflate are read"
                ),
            );
            None
        }
    }
}

/// Normalize an entry name to a package-relative path, refusing
/// anything that could escape or collide on unpack. Returns
/// `(path, is_dir)`.
fn normalize_entry_path(raw: &str, diags: &mut Diags) -> Option<(String, bool)> {
    if raw.is_empty() {
        diags.error("$", "zip entry with an empty name");
        return None;
    }
    if raw.chars().count() > MAX_PACKAGE_PATH_CHARS {
        diags.error(
            raw,
            format!("entry path exceeds {MAX_PACKAGE_PATH_CHARS} chars"),
        );
        return None;
    }
    if raw.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        diags.error(raw, "entry path contains control characters");
        return None;
    }
    let mut name = raw.to_string();
    if name.contains('\\') {
        diags.warning(
            raw,
            "entry path uses backslash separators; treated as directory separators for unpack safety",
        );
        name = name.replace('\\', "/");
    }
    let is_dir = name.ends_with('/');
    let trimmed = name.trim_end_matches('/');
    if trimmed.is_empty() {
        diags.error(raw, "entry path is empty after normalization");
        return None;
    }
    if trimmed.starts_with('/') {
        diags.error(raw, "absolute entry paths are refused");
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() {
            diags.error(raw, "entry path contains an empty segment");
            return None;
        }
        if segment == "." || segment == ".." {
            diags.error(raw, "entry path contains a traversal segment");
            return None;
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            diags.error(
                raw,
                "entry path segment ends with a dot or space (Windows-unsafe)",
            );
            return None;
        }
        if segment.contains(':') {
            diags.error(
                raw,
                "entry path segment contains a colon (drive/ADS-unsafe on Windows)",
            );
            return None;
        }
        let stem = segment.split('.').next().unwrap_or(segment);
        if matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            diags.error(raw, "entry path segment is a reserved DOS device name");
            return None;
        }
        segments.push(segment);
    }
    Some((segments.join("/"), is_dir))
}

// ---------------------------------------------------------------- cross-checks

fn entry_exists(entries: &[PackageEntry], path: &str) -> bool {
    // Manifest paths are package-relative; a leading slash is
    // root-relative in Chrome and means the same here.
    let path = path.trim_start_matches('/');
    entries.iter().any(|e| !e.is_dir && e.path == path)
}

fn require_file(entries: &[PackageEntry], path: &str, what: &str, diags: &mut Diags) {
    if !entry_exists(entries, path) {
        diags.error(
            path,
            format!("manifest references {what} at {path}, which is not in the package"),
        );
    }
}

/// Every file the manifest names must actually be in the
/// package; Chrome refuses the install otherwise, and a consent
/// prompt built from the manifest alone would overstate what
/// was shipped.
fn check_referenced_files(
    manifest: &crate::extensions::ExtensionManifest,
    entries: &[PackageEntry],
    diags: &mut Diags,
) {
    for (size, path) in &manifest.icons {
        require_file(entries, path, &format!("an icon ({size}px)"), diags);
    }
    for (index, script) in manifest.content_scripts.iter().enumerate() {
        for path in &script.js {
            require_file(
                entries,
                path,
                &format!("content_scripts[{index}] script"),
                diags,
            );
        }
        for path in &script.css {
            require_file(
                entries,
                path,
                &format!("content_scripts[{index}] stylesheet"),
                diags,
            );
        }
    }
    match &manifest.background {
        Some(Background::ServiceWorker { path, .. }) => {
            require_file(entries, path, "the background service worker", diags)
        }
        Some(Background::Scripts { paths, .. }) => {
            for path in paths {
                require_file(entries, path, "a background script", diags);
            }
        }
        Some(Background::Page { path, .. }) => {
            require_file(entries, path, "the background page", diags)
        }
        None => {}
    }
    if let Some(action) = &manifest.action {
        if let Some(popup) = &action.default_popup {
            require_file(entries, popup, "the action popup", diags);
        }
        for path in &action.default_icon {
            require_file(entries, path, "an action icon", diags);
        }
    }
    if let Some(path) = &manifest.options_page {
        require_file(entries, path, "the options page", diags);
    }
    if let Some(path) = &manifest.side_panel_default_path {
        require_file(entries, path, "the side panel page", diags);
    }
    if let Some(path) = &manifest.devtools_page {
        require_file(entries, path, "the devtools page", diags);
    }
    for path in &manifest.sandbox_pages {
        require_file(entries, path, "a sandbox page", diags);
    }
    for (key, path) in &manifest.chrome_url_overrides {
        require_file(
            entries,
            path,
            &format!("the chrome_url_overrides.{key} page"),
            diags,
        );
    }
    for resource in &manifest.web_accessible_resources {
        for path in &resource.resources {
            // Glob resources cannot be existence-checked by
            // name; everything else must be present.
            if !path.contains('*') {
                require_file(entries, path, "a web-accessible resource", diags);
            }
        }
    }
}

/// Load and validate each declared declarativeNetRequest static
/// ruleset from the package bytes. A missing or invalid ruleset
/// is an error: running the remainder would silently understate
/// what the extension asked to block.
fn load_rulesets(
    manifest: &crate::extensions::ExtensionManifest,
    entries: &[PackageEntry],
    diags: &mut Diags,
) -> Vec<LoadedRuleset> {
    let mut loaded = Vec::new();
    for (id, path, enabled) in &manifest.declarative_net_request_rulesets {
        let normalized = path.trim_start_matches('/');
        let Some(bytes) = entries
            .iter()
            .find(|e| !e.is_dir && e.path == normalized)
            .map(|e| e.bytes.as_slice())
        else {
            diags.error(
                path,
                format!(
                    "declarativeNetRequest ruleset {id} is declared at {path}, which is not in the package"
                ),
            );
            continue;
        };
        let report = parse_ruleset_bytes(bytes);
        diags.absorb(path, &report.diagnostics);
        loaded.push(LoadedRuleset {
            id: id.clone(),
            path: path.clone(),
            enabled: *enabled,
            report,
        });
    }
    loaded
}

/// Load `_locales/<default_locale>/messages.json` when the
/// manifest declares a default locale. Returns message key ->
/// message text with `$PLACEHOLDER$` references left for
/// [`resolve_msg`] to substitute positionally.
fn load_locale_messages(
    manifest: &crate::extensions::ExtensionManifest,
    entries: &[PackageEntry],
    diags: &mut Diags,
) -> HashMap<String, String> {
    let mut messages = HashMap::new();
    let Some(locale) = &manifest.default_locale else {
        return messages;
    };
    let path = format!("_locales/{locale}/messages.json");
    let Some(bytes) = entries
        .iter()
        .find(|e| !e.is_dir && e.path == path)
        .map(|e| e.bytes.as_slice())
    else {
        diags.error(
            &path,
            format!("manifest declares default_locale {locale} but {path} is not in the package"),
        );
        return messages;
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        diags.error(&path, "locale messages file is not valid UTF-8");
        return messages;
    };
    match parse_json_capped(text, 50_000) {
        Ok((json, parse_diags)) => {
            diags.absorb(&path, &parse_diags);
            let Some(pairs) = json.as_obj() else {
                diags.error(&path, "locale messages file is not a JSON object");
                return messages;
            };
            for (key, value) in pairs {
                match value.get("message").and_then(|m| m.as_str()) {
                    Some(message) => {
                        messages.insert(key.to_lowercase(), message.to_string());
                    }
                    None => diags.warning(
                        &path,
                        format!("locale message {key} has no string \"message\" and is ignored"),
                    ),
                }
            }
        }
        Err(e) => diags.error(&path, format!("locale messages file does not parse: {e}")),
    }
    messages
}

/// Resolve a `__MSG_key__` manifest string against the default
/// locale. Non-`__MSG_` strings pass through. A missing key is
/// an error (Chrome refuses the manifest) and the raw reference
/// is returned so a consent UI shows what was asked for.
/// `$1`..`$9` positional substitutions have no arguments at
/// manifest scope and resolve to empty with a warning;
/// `$$` is a literal dollar sign.
fn resolve_msg(
    raw: &str,
    messages: &HashMap<String, String>,
    field: &str,
    diags: &mut Diags,
) -> String {
    let Some(key) = raw
        .strip_prefix("__MSG_")
        .and_then(|rest| rest.strip_suffix("__"))
    else {
        return raw.to_string();
    };
    if key.is_empty()
        || key.contains(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '@'))
    {
        diags.error(
            "manifest.json",
            format!("manifest {field} has a malformed __MSG_ reference: {raw}"),
        );
        return raw.to_string();
    }
    let Some(message) = messages.get(&key.to_lowercase()) else {
        diags.error(
            "manifest.json",
            format!(
                "manifest {field} references __MSG_{key}__, which the default locale does not define"
            ),
        );
        return raw.to_string();
    };
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars().peekable();
    let mut warned = false;
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('$') => {
                chars.next();
                out.push('$');
            }
            Some(d) if d.is_ascii_digit() && *d != '0' => {
                chars.next();
                if !warned {
                    diags.warning(
                        "manifest.json",
                        format!(
                            "locale message for manifest {field} uses positional substitutions, which have no arguments at manifest scope"
                        ),
                    );
                    warned = true;
                }
            }
            _ => out.push('$'),
        }
    }
    out
}

/// Derive the extension ID from the manifest `key` (base64 DER
/// SubjectPublicKeyInfo), when present and well-formed.
fn manifest_key_id(manifest_bytes: &[u8], diags: &mut Diags) -> Option<String> {
    let text = std::str::from_utf8(manifest_bytes).ok()?;
    let (json, _) = parse_json_capped(text, crate::extensions::MAX_JSON_NODES).ok()?;
    let key = json.get("key")?.as_str()?;
    let Some(der) = base64_decode(key) else {
        diags.error("manifest.json:$.key", "manifest key is not valid base64");
        return None;
    };
    if foundation::verify::parse_spki(&der).is_none() {
        diags.error(
            "manifest.json:$.key",
            "manifest key does not decode to a SubjectPublicKeyInfo public key",
        );
        return None;
    }
    Some(extension_id_from_public_key(&der))
}

/// Bounded standard-alphabet base64 (padding optional, no
/// whitespace), for the manifest `key`.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    if input.len() > 16 * 1024 {
        return None;
    }
    let mut values: Vec<u8> = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        values.push(value);
    }
    // Padding, when present, must be exactly the tail.
    let padding = input.len() - input.trim_end_matches('=').len();
    if padding > 2 || (padding > 0 && input.len() % 4 != 0) {
        return None;
    }
    if values.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4 + 3);
    for chunk in values.chunks(4) {
        let mut acc: u32 = 0;
        for (i, value) in chunk.iter().enumerate() {
            acc |= (*value as u32) << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway signing fixtures generated for this test module
    // (openssl, 2026-12-22): an RSA-2048 and a P-256 keypair
    // whose private halves were discarded after signing the
    // fixture package below. Only public keys and signatures
    // are embedded; they protect nothing.
    const RSA_PUB_HEX: &str = "30820122300d06092a864886f70d01010105000382010f003082010a0282010100b52bc7d803e273b34567cec53dc18d0fe74fbce329d318afc388c7baa753ea6fa7dd962a6791bec1fa9b1370f7a73c9288b57e1d6436b0ef0bd5dbed426eb4372fae421049dae7086751b37411f82ecb906994a4c26ae2812b7df3674b719729f4f36498f728fd5e072b0b6353953b9bc6d9b67013437eb8e8ddcdc79a11283da9d2c1c847c607b48a2b33172e2c5cc9a9de46bb335c80497cb7b91e4b60650bbb39d3972030c08bb4e916561cc54997fb4bda974c33395abdf30cabbfc450ccf85051d97c2bf81f4343c2101e7211f2a3717c407d1d80c0d24da9800ebad55419408c515f1a63dedbf80602393ac84d0272489ced595b20ed3d800ac67233c10203010001";
    const RSA_SIG_HEX: &str = "8fa2f78721e4fd4ad73ef50621bb95fb6a6accd22ef600b6035fe61109db2ba6828c1c0f54428e349b0beba4a38c397944032bd3fede1c750bbe73dee1df4fa03ad8c3a3f1c1c3cd66065e1039b44d7d566205d9f4721653bf823fa93faf834e3679ae9c1cf9ddb386b5693d702a7ad93501ac89c95b5d16925dfcd444b48123731a198c1b22720af124ca2d6b6116b96950889330d981e2e993341372a27d6e10bc01cae527d9bcce2ebd2e68621c279f5b7bbd5c5b7c1bcd6fc54c6ce1f4baa7335f79350459cb3e48151b3fe45f47e3e7dc691b8821161354e0d46b5f9904ecde8bb10b85d973211f3991fcd3d601f696d28a8cdebcc5747972096d7667a7";
    const EC_PUB_HEX: &str = "3059301306072a8648ce3d020106082a8648ce3d03010703420004435149226311764a0a6ea4a10418d1c24d676794defca5d6bc9c29275d1798ed2c2031f694daa3ed1a939f83ca4b856ab927e98f00c4a68760cddc647701b4ad";
    const EC_SIG_HEX: &str = "3046022100981fae9465e765366a74b33d2d5375d345672e7a17db86e556933b216eadf8b7022100b520a1a5d49b83a985d2adb2e661081e65cf81c2176fa5accb8cf7307a1e18cb";
    const CRX2_SIG_HEX: &str = "53912c054c2a87ec8a9aa4fd37d74d5f478c26c29a2626899d6ef1ff7afb02fbe3fdd032f17f9dd35e28bf0688d8696058b0c9afdb173401d451d8f8422d219a19f5b648635a0cbca3e225f4c1d4814a2098bc3b1d032b14046863fab391ca039931413de001be4cde57c1c72207ba50342779cb78fb59b3768b76e9e9fc2d90aea815b674b1b0a5524cb8cc1cd66da9905febc44a8dd46a27f8cf516ce369163dc1e42bcbd5b824d2249b686dd1f46577937d85f0d4f1be829fb55ceeb20f620f2737f533b699dc598d7907fab0d0d484c9ef2a892ececa040c48fc79b966912fc872d73ca8ee3ebb6c79be1799d50f07833abaf752954aeefa4d9a98a1fcfd";
    const FIXTURE_ID: &str = "bnemgkgodbbjkneiekjgednmmablhipl";

    const FIXTURE_MANIFEST: &[u8] = br#"{"manifest_version":3,"name":"Fixture Ext","version":"1.2.3","description":"fixture","background":{"service_worker":"sw.js"},"content_scripts":[{"matches":["https://example.com/*"],"js":["content.js"]}],"icons":{"16":"icon16.png"},"declarative_net_request":{"rule_resources":[{"id":"ruleset_1","enabled":true,"path":"rules.json"}]},"permissions":["declarativeNetRequest"],"host_permissions":["https://example.com/*"]}"#;

    fn hex_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    struct ZipEntrySpec {
        name: String,
        data: Vec<u8>,
        method: u16,
        flags: u16,
        external_attrs: u32,
        made_by_host: u8,
        crc_override: Option<u32>,
    }

    impl ZipEntrySpec {
        fn stored(name: &str, data: &[u8]) -> Self {
            ZipEntrySpec {
                name: name.to_string(),
                data: data.to_vec(),
                method: 0,
                flags: 0x0800,
                external_attrs: 0,
                made_by_host: 0,
                crc_override: None,
            }
        }
    }

    /// Raw DEFLATE stored block (valid deflate, no compression)
    /// so tests can exercise the inflate path without a
    /// compressor.
    fn deflate_stored(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x01u8];
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn build_zip(entries: &[ZipEntrySpec]) -> Vec<u8> {
        build_zip_with_comment(entries, b"")
    }

    fn build_zip_with_comment(entries: &[ZipEntrySpec], comment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for entry in entries {
            let compressed = if entry.method == 8 {
                deflate_stored(&entry.data)
            } else {
                entry.data.clone()
            };
            let crc = entry.crc_override.unwrap_or_else(|| crc32(&entry.data));
            let offset = out.len() as u32;
            let name = entry.name.as_bytes();
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&entry.flags.to_le_bytes());
            out.extend_from_slice(&entry.method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x21u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(&compressed);

            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&(((entry.made_by_host as u16) << 8) | 20).to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&entry.flags.to_le_bytes());
            cd.extend_from_slice(&entry.method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0x21u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&entry.external_attrs.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name);
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    fn fixture_files() -> Vec<ZipEntrySpec> {
        vec![
            ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST),
            ZipEntrySpec::stored("sw.js", b"// sw\n"),
            ZipEntrySpec::stored("content.js", b"// content\n"),
            ZipEntrySpec::stored("icon16.png", b"\x89PNG\r\n\x1a\nfixture"),
            ZipEntrySpec::stored(
                "rules.json",
                br#"[{"id":1,"priority":1,"action":{"type":"block"},"condition":{"urlFilter":"||ads.example.com/"}}]"#,
            ),
        ]
    }

    fn proto_len_field(field: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tag = (field << 3) | 2;
        loop {
            let mut byte = (tag & 0x7f) as u8;
            tag >>= 7;
            if tag > 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if tag == 0 {
                break;
            }
        }
        let mut len = payload.len();
        loop {
            let mut byte = (len & 0x7f) as u8;
            len >>= 7;
            if len > 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if len == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
        out
    }

    fn key_proof(public_key: &[u8], signature: &[u8]) -> Vec<u8> {
        let mut proof = proto_len_field(1, public_key);
        proof.extend_from_slice(&proto_len_field(2, signature));
        proof
    }

    fn build_crx3(zip: &[u8], rsa_sig: &[u8], ec_sig: &[u8]) -> Vec<u8> {
        let rsa_pub = hex_bytes(RSA_PUB_HEX);
        let ec_pub = hex_bytes(EC_PUB_HEX);
        let digest = foundation::crypto::sha256(&rsa_pub);
        let mut shd = vec![0x0au8, 16];
        shd.extend_from_slice(&digest[..16]);
        let mut header = proto_len_field(2, &key_proof(&rsa_pub, rsa_sig));
        header.extend_from_slice(&proto_len_field(3, &key_proof(&ec_pub, ec_sig)));
        header.extend_from_slice(&proto_len_field(10000, &shd));
        let mut out = Vec::new();
        out.extend_from_slice(b"Cr24");
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(zip);
        out
    }

    fn error_messages(report: &PackageReport) -> Vec<String> {
        report.errors().map(|d| d.message.clone()).collect()
    }

    #[test]
    fn crx3_rsa_and_ecdsa_proofs_verify_and_bind_identity() {
        let zip = build_zip(&fixture_files());
        assert_eq!(zip.len(), 1043, "fixture zip drifted from the signed bytes");
        let crx = build_crx3(&zip, &hex_bytes(RSA_SIG_HEX), &hex_bytes(EC_SIG_HEX));
        let report = inspect_package(&crx);
        assert!(report.is_valid(), "errors: {:?}", error_messages(&report));
        assert!(report.is_installable());
        let package = report.package.unwrap();
        assert_eq!(package.format, PackageFormat::Crx3);
        assert_eq!(
            package.signature,
            SignatureStatus::Verified {
                rsa_proofs: 1,
                ecdsa_proofs: 1
            }
        );
        assert_eq!(package.extension_id.as_deref(), Some(FIXTURE_ID));
        assert_eq!(package.resolved_name.as_deref(), Some("Fixture Ext"));
        assert_eq!(package.file_count(), 5);
        assert_eq!(package.rulesets.len(), 1);
        assert!(package.rulesets[0].report.is_valid());
        assert_eq!(package.rulesets[0].report.ruleset.rules.len(), 1);
        assert!(!package.install_warnings().is_empty());
    }

    #[test]
    fn crx3_tampered_zip_fails_every_proof() {
        let mut zip = build_zip(&fixture_files());
        // Flip a byte inside sw.js payload (still a readable zip
        // shape, but no longer what was signed; CRC also breaks).
        let at = zip.windows(5).position(|w| w == b"// sw").unwrap();
        zip[at] = b'X';
        let crx = build_crx3(&zip, &hex_bytes(RSA_SIG_HEX), &hex_bytes(EC_SIG_HEX));
        let report = inspect_package(&crx);
        assert!(!report.is_installable());
        assert!(error_messages(&report)
            .iter()
            .any(|m| m.contains("does not verify")));
        let package = report.package.unwrap();
        assert_eq!(package.signature, SignatureStatus::Invalid);
    }

    #[test]
    fn crx3_unbound_identity_is_invalid() {
        // Signed header data names a different crx_id than any
        // proof key hashes to.
        let zip = build_zip(&fixture_files());
        let rsa_pub = hex_bytes(RSA_PUB_HEX);
        let mut shd = vec![0x0au8, 16];
        shd.extend_from_slice(&[7u8; 16]);
        let mut header = proto_len_field(2, &key_proof(&rsa_pub, &hex_bytes(RSA_SIG_HEX)));
        header.extend_from_slice(&proto_len_field(10000, &shd));
        let mut crx = Vec::new();
        crx.extend_from_slice(b"Cr24");
        crx.extend_from_slice(&3u32.to_le_bytes());
        crx.extend_from_slice(&(header.len() as u32).to_le_bytes());
        crx.extend_from_slice(&header);
        crx.extend_from_slice(&zip);
        let report = inspect_package(&crx);
        assert!(!report.is_installable());
        assert!(error_messages(&report)
            .iter()
            .any(|m| m.contains("not bound")));
    }

    #[test]
    fn crx2_sha256_signature_verifies_legacy() {
        let zip = build_zip(&fixture_files());
        let rsa_pub = hex_bytes(RSA_PUB_HEX);
        let sig = hex_bytes(CRX2_SIG_HEX);
        let mut crx = Vec::new();
        crx.extend_from_slice(b"Cr24");
        crx.extend_from_slice(&2u32.to_le_bytes());
        crx.extend_from_slice(&(rsa_pub.len() as u32).to_le_bytes());
        crx.extend_from_slice(&(sig.len() as u32).to_le_bytes());
        crx.extend_from_slice(&rsa_pub);
        crx.extend_from_slice(&sig);
        crx.extend_from_slice(&zip);
        let report = inspect_package(&crx);
        assert!(
            report.is_installable(),
            "errors: {:?}",
            error_messages(&report)
        );
        let package = report.package.unwrap();
        assert_eq!(package.format, PackageFormat::Crx2);
        assert_eq!(package.signature, SignatureStatus::LegacyCrx2Verified);
        assert_eq!(package.extension_id.as_deref(), Some(FIXTURE_ID));
    }

    #[test]
    fn crx2_unverified_is_not_installable() {
        let zip = build_zip(&fixture_files());
        let rsa_pub = hex_bytes(RSA_PUB_HEX);
        let sig = vec![0u8; 256];
        let mut crx = Vec::new();
        crx.extend_from_slice(b"Cr24");
        crx.extend_from_slice(&2u32.to_le_bytes());
        crx.extend_from_slice(&(rsa_pub.len() as u32).to_le_bytes());
        crx.extend_from_slice(&(sig.len() as u32).to_le_bytes());
        crx.extend_from_slice(&rsa_pub);
        crx.extend_from_slice(&sig);
        crx.extend_from_slice(&zip);
        let report = inspect_package(&crx);
        assert!(!report.is_installable());
        assert_eq!(
            report.package.unwrap().signature,
            SignatureStatus::LegacyCrx2Unverified
        );
    }

    #[test]
    fn zip_sideload_unsigned_and_deflate_entries() {
        let mut files = fixture_files();
        files[1].method = 8;
        files[2].method = 8;
        let zip = build_zip_with_comment(&files, b"packed by hand");
        let report = inspect_package(&zip);
        assert!(
            report.is_installable(),
            "errors: {:?}",
            error_messages(&report)
        );
        let package = report.package.unwrap();
        assert_eq!(package.format, PackageFormat::Zip);
        assert_eq!(package.signature, SignatureStatus::Unsigned);
        assert_eq!(package.extension_id, None);
        assert_eq!(package.file("sw.js"), Some(b"// sw\n".as_slice()));
    }

    #[test]
    fn zip_with_manifest_key_adopts_key_identity() {
        // Base64 of the fixture RSA SPKI, as Chrome packs it.
        let key_b64 = base64_encode(&hex_bytes(RSA_PUB_HEX));
        let manifest =
            format!(r#"{{"manifest_version":3,"name":"Keyed","version":"1.0","key":"{key_b64}"}}"#);
        let zip = build_zip(&[ZipEntrySpec::stored("manifest.json", manifest.as_bytes())]);
        let report = inspect_package(&zip);
        assert!(
            report.is_installable(),
            "errors: {:?}",
            error_messages(&report)
        );
        assert_eq!(
            report.package.unwrap().extension_id.as_deref(),
            Some(FIXTURE_ID)
        );
    }

    fn base64_encode(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut acc: u32 = 0;
            for (i, byte) in chunk.iter().enumerate() {
                acc |= (*byte as u32) << (16 - 8 * i);
            }
            out.push(ALPHABET[(acc >> 18) as usize & 63] as char);
            out.push(ALPHABET[(acc >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                ALPHABET[(acc >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                ALPHABET[acc as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn nested_manifest_is_named() {
        let zip = build_zip(&[
            ZipEntrySpec::stored("ext/manifest.json", FIXTURE_MANIFEST),
            ZipEntrySpec::stored("ext/sw.js", b"// sw\n"),
        ]);
        let report = inspect_package(&zip);
        assert!(!report.is_installable());
        assert!(error_messages(&report)
            .iter()
            .any(|m| m.contains("ext/manifest.json")));
    }

    #[test]
    fn missing_referenced_files_are_errors() {
        let zip = build_zip(&[ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST)]);
        let report = inspect_package(&zip);
        assert!(!report.is_installable());
        let messages = error_messages(&report);
        for expected in ["sw.js", "content.js", "icon16.png", "rules.json"] {
            assert!(
                messages.iter().any(|m| m.contains(expected)),
                "missing error for {expected}: {messages:?}"
            );
        }
    }

    #[test]
    fn invalid_ruleset_is_an_error() {
        let mut files = fixture_files();
        files[4].data = br#"[{"id":1,"action":{"type":"explode"},"condition":{}}]"#.to_vec();
        let report = inspect_package(&build_zip(&files));
        assert!(!report.is_installable());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.path.starts_with("rules.json")));
    }

    #[test]
    fn locale_messages_resolve_msg_references() {
        let manifest = br#"{"manifest_version":3,"name":"__MSG_appName__","short_name":"__MSG_appShort__","description":"__MSG_appDesc__","version":"1.0","default_locale":"en"}"#;
        let messages = br#"{"appName":{"message":"Localized Name"},"appShort":{"message":"Loc"},"appDesc":{"message":"Costs $$5 for $1 users"}}"#;
        let zip = build_zip(&[
            ZipEntrySpec::stored("manifest.json", manifest),
            ZipEntrySpec::stored("_locales/en/messages.json", messages),
        ]);
        let report = inspect_package(&zip);
        assert!(
            report.is_installable(),
            "errors: {:?}",
            error_messages(&report)
        );
        let package = report.package.unwrap();
        assert_eq!(package.resolved_name.as_deref(), Some("Localized Name"));
        assert_eq!(package.resolved_short_name.as_deref(), Some("Loc"));
        assert_eq!(
            package.resolved_description.as_deref(),
            Some("Costs $5 for  users")
        );
    }

    #[test]
    fn missing_locale_and_missing_msg_key_are_errors() {
        let manifest = br#"{"manifest_version":3,"name":"__MSG_nope__","version":"1.0","default_locale":"fr"}"#;
        let zip = build_zip(&[ZipEntrySpec::stored("manifest.json", manifest)]);
        let report = inspect_package(&zip);
        assert!(!report.is_installable());
        let messages = error_messages(&report);
        assert!(messages
            .iter()
            .any(|m| m.contains("_locales/fr/messages.json")));
        assert!(messages.iter().any(|m| m.contains("__MSG_nope__")));
    }

    #[test]
    fn traversal_and_hostile_paths_refused() {
        for hostile in [
            "../evil.js",
            "a/../../evil.js",
            "/absolute.js",
            "C:/evil.js",
            "a\\..\\evil.js",
            "CON",
            "dir/NUL.txt",
            "trailing. /x.js",
            "a//b.js",
            "./x.js",
        ] {
            let zip = build_zip(&[
                ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST),
                ZipEntrySpec::stored(hostile, b"x"),
            ]);
            let report = inspect_package(&zip);
            assert!(!report.is_installable(), "{hostile} must not install");
            let package = report.package.unwrap();
            assert!(
                package.entries.iter().all(|e| e.path != hostile),
                "{hostile} must be dropped"
            );
        }
    }

    #[test]
    fn duplicates_case_collisions_symlinks_encryption_refused() {
        let manifest = ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST);
        let dup = build_zip(&[
            ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST),
            ZipEntrySpec::stored("a.js", b"1"),
            ZipEntrySpec::stored("a.js", b"2"),
        ]);
        assert!(!inspect_package(&dup).is_installable());

        let case = build_zip(&[
            ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST),
            ZipEntrySpec::stored("Readme.md", b"1"),
            ZipEntrySpec::stored("README.md", b"2"),
        ]);
        let report = inspect_package(&case);
        assert!(!report.is_installable());
        assert!(error_messages(&report)
            .iter()
            .any(|m| m.contains("case-insensitive")));

        let mut link = ZipEntrySpec::stored("link.js", b"/etc/passwd");
        link.made_by_host = 3;
        link.external_attrs = 0o120777 << 16;
        let sym = build_zip(&[
            ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST),
            link,
        ]);
        let report = inspect_package(&sym);
        assert!(!report.is_installable());
        assert!(error_messages(&report)
            .iter()
            .any(|m| m.contains("symlink")));

        let mut encrypted = ZipEntrySpec::stored("secret.js", b"x");
        encrypted.flags |= 0x0001;
        let enc = build_zip(&[manifest, encrypted]);
        let report = inspect_package(&enc);
        assert!(!report.is_installable());
        assert!(error_messages(&report)
            .iter()
            .any(|m| m.contains("encrypted")));
    }

    #[test]
    fn crc_mismatch_and_unsupported_method_refused() {
        let mut bad_crc = ZipEntrySpec::stored("a.js", b"hello");
        bad_crc.crc_override = Some(0xdead_beef);
        let zip = build_zip(&[
            ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST),
            bad_crc,
        ]);
        let report = inspect_package(&zip);
        assert!(!report.is_installable());
        assert!(error_messages(&report).iter().any(|m| m.contains("CRC-32")));

        let mut bzip = ZipEntrySpec::stored("a.js", b"hello");
        bzip.method = 12;
        let zip = build_zip(&[
            ZipEntrySpec::stored("manifest.json", FIXTURE_MANIFEST),
            bzip,
        ]);
        let report = inspect_package(&zip);
        assert!(!report.is_installable());
        assert!(error_messages(&report).iter().any(|m| m.contains("bzip2")));
    }

    #[test]
    fn self_extracting_prefix_shift_is_honoured() {
        let zip = build_zip(&fixture_files());
        let mut prefixed = b"#!/bin/sh\n# stub\n".to_vec();
        prefixed.extend_from_slice(&zip);
        let report = inspect_package(&prefixed);
        assert!(
            report.is_installable(),
            "errors: {:?}",
            error_messages(&report)
        );
        assert_eq!(report.package.unwrap().file_count(), 5);
    }

    #[test]
    fn identity_helpers() {
        assert!(is_valid_extension_id(FIXTURE_ID));
        assert!(!is_valid_extension_id("bnemgkgodbbjkneiekjgednmmablhiq"));
        assert!(!is_valid_extension_id("short"));
        assert_eq!(
            extension_id_from_public_key(&hex_bytes(RSA_PUB_HEX)),
            FIXTURE_ID
        );
        let unpacked = unpacked_extension_id("/home/user/extensions/fixture");
        assert!(is_valid_extension_id(&unpacked));
        assert_eq!(
            unpacked,
            unpacked_extension_id("/home/user/extensions/fixture")
        );
        assert_ne!(
            unpacked,
            unpacked_extension_id("/home/user/extensions/other")
        );
    }

    #[test]
    fn unpack_writes_contained_tree_and_refuses_reuse() {
        let zip = build_zip(&fixture_files());
        let report = inspect_package(&zip);
        let package = report.package.unwrap();
        let base =
            std::env::temp_dir().join(format!("crabby-ext-package-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let target = base.join("fixture");
        let unpacked = package.unpack_to(&target).unwrap();
        assert_eq!(unpacked.files_written, 5);
        assert_eq!(
            std::fs::read(target.join("manifest.json")).unwrap(),
            FIXTURE_MANIFEST
        );
        // Second unpack into the now non-empty directory refuses.
        assert!(package.unpack_to(&target).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn truncation_and_mutation_never_panic() {
        let zip = build_zip(&fixture_files());
        let crx = build_crx3(&zip, &hex_bytes(RSA_SIG_HEX), &hex_bytes(EC_SIG_HEX));
        // Every truncation of the header region, then sampled
        // truncations of the payload (each full-length CRX
        // inspection re-verifies RSA proofs, so exhaustive
        // payload truncations would dominate the suite; the
        // zip payload itself is truncated exhaustively below).
        let header_end = 12 + le_u32(&crx, 8).unwrap() as usize;
        for len in 0..header_end {
            let _ = inspect_package(&crx[..len]);
        }
        for len in (header_end..crx.len()).step_by(16) {
            let _ = inspect_package(&crx[..len]);
        }
        // Single-byte mutations across the header and zip
        // structure regions.
        for at in (0..crx.len()).step_by(53) {
            let mut mutated = crx.clone();
            mutated[at] ^= 0xff;
            let _ = inspect_package(&mutated);
        }
        for len in 0..zip.len() {
            let _ = inspect_package(&zip[..len]);
        }
    }

    #[test]
    fn garbage_and_empty_inputs_are_errors_not_panics() {
        for input in [&b""[..], b"hello", b"Cr24", b"Cr24\x09\0\0\0rest"] {
            let report = inspect_package(input);
            assert!(!report.is_installable());
            assert!(!report.errors().next().is_none());
        }
    }
}
