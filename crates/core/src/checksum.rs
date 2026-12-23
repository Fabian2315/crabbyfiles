//! Checksum manifests (`SHA256SUMS` and friends): create and
//! verify integrity manifests for a folder tree, interoperable
//! with GNU `*sum -c`, BSD `shasum -c`, and SFV tools.
//!
//! Algorithms: SHA-256 (the create default), SHA-512, SHA-384,
//! SHA-224, BLAKE2b-512 (GNU `b2sum` / `B2SUMS`), BLAKE2s-256,
//! and the legacy SHA-1 / MD5 / CRC-32 (SFV) that real-world
//! downloads still ship (`MD5SUMS`, `SHA1SUMS`, `*.sfv`,
//! single-file `*.iso.md5` sidecars). Creation offers every
//! algorithm explicitly (SHA-256 stays the default and weak
//! algorithms are never chosen implicitly, only by name, and
//! are labelled weak wherever they are offered or reported).
//! Legacy algorithms are accepted so an existing
//! manifest can be checked, every entry carries its algorithm,
//! and reports count weak entries separately so a clean MD5
//! verify is never presented as SHA-256-grade assurance.
//! Mixed-algorithm manifests parse line by line (digest length
//! and BSD tag name the algorithm). Two digest lengths collide:
//! BLAKE2b-512 is 128 hex like SHA-512 and BLAKE2s-256 is 64 hex
//! like SHA-256, so a GNU line of those lengths is named by the
//! manifest file name when known (`B2SUMS`, `*.b2`, `*.b2s`, ...)
//! and otherwise defaults to the SHA-2 reading -- never guessed
//! from the digest value. BSD tags (`BLAKE2B512`, `BLAKE2S256`)
//! and SHA-224's unique 56-hex length need no hint.
//!
//! Format (GNU): one line per file, `<hex> *<relative path>`
//! (binary marker; the two-space text marker is accepted on
//! parse). Paths use `/` separators. A line whose path contains a
//! backslash, newline, or carriage return is prefixed with `\`
//! and those characters are escaped (`\\`, `\n`, `\r`), exactly as
//! GNU coreutils writes them. BSD-style `SHA256 (<path>) = <hex>`
//! lines (MD5/SHA1/SHA384/SHA512 tags too), SFV lines
//! (`<path> <8 hex>`, `;` comments), and -- when the manifest
//! file name is known via [`parse_manifest_named`] -- a bare
//! digest sidecar (`ubuntu.iso.sha256` holding only the hex)
//! are accepted on parse. Blank lines and `#` comment lines
//! are skipped (GNU warns on those; tolerating them makes
//! hand-annotated manifests verify instead of failing).
//!
//! Safety rules, because a manifest is untrusted input:
//! - Paths must be relative: absolute paths, drive-letter paths,
//!   and any `..` component are parse errors, never resolved.
//! - Verify never follows a symlinked final component, and a file
//!   whose canonical path escapes the root (through a symlinked
//!   intermediate directory) reports `EscapesRoot` instead of
//!   being hashed — a manifest must not become a content oracle
//!   for files outside the folder it describes.
//! - Build never descends into symlinked directories and records
//!   every skipped entry (symlink, special file, hidden, non-UTF-8
//!   name, unreadable, over the per-file cap) instead of silently
//!   omitting it, so a manifest's coverage is honest.
//! - Both directions are bounded (file count, depth, optional
//!   per-file byte cap) and cancellable; hitting a bound sets
//!   `truncated` so "clean" is never claimed for a partial run.
//!
//! Honest limits: MD5/SHA-1/CRC-32 are collision-broken and
//! prove only accidental-corruption detection, never
//! authenticity (flagged via [`ChecksumAlg::is_weak`]);
//! non-UTF-8 file names cannot be represented in the text format
//! and are reported skipped on build; a file that changes while
//! being hashed produces the digest of the bytes actually read.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::sha256::to_hex;

/// Conventional manifest file name written at a folder root.
pub const MANIFEST_NAME: &str = "SHA256SUMS";
/// Names probed, in order, when looking for a manifest in a
/// folder. Strongest first: a folder shipping both `SHA256SUMS`
/// and `MD5SUMS` verifies against SHA-256, never the weaker
/// file by accident of listing order.
pub const MANIFEST_CANDIDATES: &[&str] = &[
    "SHA256SUMS",
    "SHA256SUMS.txt",
    "sha256sums",
    "sha256sums.txt",
    "SHA256SUM",
    "checksums.sha256",
    "SHA512SUMS",
    "SHA512SUMS.txt",
    "sha512sums",
    "checksums.sha512",
    "SHA384SUMS",
    "checksums.sha384",
    "B2SUMS",
    "B2SUMS.txt",
    "b2sums",
    "checksums.b2",
    "BLAKE2SUMS",
    "blake2sums",
    "checksums.blake2",
    "B2SSUMS",
    "B2SSUMS.txt",
    "b2ssums",
    "checksums.b2s",
    "SHA224SUMS",
    "SHA224SUMS.txt",
    "sha224sums",
    "checksums.sha224",
    "SHA1SUMS",
    "SHA1SUMS.txt",
    "sha1sums",
    "checksums.sha1",
    "MD5SUMS",
    "MD5SUMS.txt",
    "md5sums",
    "md5sums.txt",
    "MD5SUM",
    "checksums.md5",
    "checksums.sfv",
    "CRC32SUMS",
];

/// Digest algorithm of one manifest entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChecksumAlg {
    Sha256,
    Sha512,
    Sha384,
    /// BLAKE2b-512, GNU `b2sum`'s algorithm. Same 128-hex
    /// digest length as SHA-512: a GNU line is told apart by
    /// manifest name / BSD tag, never by length alone.
    Blake2b512,
    /// BLAKE2s-256. Same 64-hex digest length as SHA-256:
    /// same disambiguation rule as BLAKE2b-512.
    Blake2s256,
    Sha224,
    Sha1,
    Md5,
    /// CRC-32 as written by SFV tools (8 hex chars).
    Crc32,
}

impl ChecksumAlg {
    /// All algorithms, strongest first.
    pub const ALL: [ChecksumAlg; 9] = [
        ChecksumAlg::Sha256,
        ChecksumAlg::Sha512,
        ChecksumAlg::Sha384,
        ChecksumAlg::Blake2b512,
        ChecksumAlg::Blake2s256,
        ChecksumAlg::Sha224,
        ChecksumAlg::Sha1,
        ChecksumAlg::Md5,
        ChecksumAlg::Crc32,
    ];

    /// Stable machine-readable tag for agent/catalog surfaces.
    pub fn tag(&self) -> &'static str {
        match self {
            ChecksumAlg::Sha256 => "sha256",
            ChecksumAlg::Sha512 => "sha512",
            ChecksumAlg::Sha384 => "sha384",
            ChecksumAlg::Blake2b512 => "blake2b512",
            ChecksumAlg::Blake2s256 => "blake2s256",
            ChecksumAlg::Sha224 => "sha224",
            ChecksumAlg::Sha1 => "sha1",
            ChecksumAlg::Md5 => "md5",
            ChecksumAlg::Crc32 => "crc32",
        }
    }

    /// Human label as written in BSD tags / tool names.
    pub fn label(&self) -> &'static str {
        match self {
            ChecksumAlg::Sha256 => "SHA-256",
            ChecksumAlg::Sha512 => "SHA-512",
            ChecksumAlg::Sha384 => "SHA-384",
            ChecksumAlg::Blake2b512 => "BLAKE2b-512",
            ChecksumAlg::Blake2s256 => "BLAKE2s-256",
            ChecksumAlg::Sha224 => "SHA-224",
            ChecksumAlg::Sha1 => "SHA-1",
            ChecksumAlg::Md5 => "MD5",
            ChecksumAlg::Crc32 => "CRC-32",
        }
    }

    /// Conventional whole-folder manifest file name written
    /// when creating a manifest with this algorithm. Every
    /// name round-trips: [`ChecksumAlg::from_manifest_name`]
    /// reads it back as this algorithm (the BLAKE2 names are
    /// what disambiguate their colliding digest lengths) and
    /// [`find_manifest`] probes it. CRC-32 uses the SFV name
    /// because [`format_manifest`] writes SFV lines for it.
    pub fn manifest_name(&self) -> &'static str {
        match self {
            ChecksumAlg::Sha256 => MANIFEST_NAME,
            ChecksumAlg::Sha512 => "SHA512SUMS",
            ChecksumAlg::Sha384 => "SHA384SUMS",
            ChecksumAlg::Blake2b512 => "B2SUMS",
            ChecksumAlg::Blake2s256 => "B2SSUMS",
            ChecksumAlg::Sha224 => "SHA224SUMS",
            ChecksumAlg::Sha1 => "SHA1SUMS",
            ChecksumAlg::Md5 => "MD5SUMS",
            ChecksumAlg::Crc32 => "checksums.sfv",
        }
    }

    /// Algorithm named by a machine tag ([`ChecksumAlg::tag`])
    /// or a common spelling of it (`sha-256`, `BLAKE2b`, `b2`,
    /// `sfv`, ...), case-insensitive. `None` for anything else:
    /// callers refuse by name instead of guessing.
    pub fn from_tag(tag: &str) -> Option<ChecksumAlg> {
        let normalized: String = tag
            .chars()
            .filter(|c| !matches!(c, '-' | '_' | ' '))
            .collect::<String>()
            .to_ascii_lowercase();
        match normalized.as_str() {
            "sha256" => Some(ChecksumAlg::Sha256),
            "sha512" => Some(ChecksumAlg::Sha512),
            "sha384" => Some(ChecksumAlg::Sha384),
            "blake2b512" | "blake2b" | "b2" => Some(ChecksumAlg::Blake2b512),
            "blake2s256" | "blake2s" | "b2s" => Some(ChecksumAlg::Blake2s256),
            "sha224" => Some(ChecksumAlg::Sha224),
            "sha1" => Some(ChecksumAlg::Sha1),
            "md5" => Some(ChecksumAlg::Md5),
            "crc32" | "sfv" => Some(ChecksumAlg::Crc32),
            _ => None,
        }
    }

    /// Hex characters in this algorithm's digest.
    pub fn hex_len(&self) -> usize {
        match self {
            ChecksumAlg::Sha256 => 64,
            ChecksumAlg::Sha512 => 128,
            ChecksumAlg::Sha384 => 96,
            ChecksumAlg::Blake2b512 => 128,
            ChecksumAlg::Blake2s256 => 64,
            ChecksumAlg::Sha224 => 56,
            ChecksumAlg::Sha1 => 40,
            ChecksumAlg::Md5 => 32,
            ChecksumAlg::Crc32 => 8,
        }
    }

    /// Collision-broken / non-cryptographic: a match proves the
    /// bytes are probably uncorrupted, never that they are the
    /// publisher's bytes. SHA-1, MD5 and CRC-32 are weak.
    pub fn is_weak(&self) -> bool {
        matches!(
            self,
            ChecksumAlg::Sha1 | ChecksumAlg::Md5 | ChecksumAlg::Crc32
        )
    }

    /// Algorithm named by a BSD tag (`SHA256`, `MD5`, ...),
    /// case-insensitive, dashes ignored.
    pub fn from_bsd_tag(tag: &str) -> Option<ChecksumAlg> {
        match tag.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA256" => Some(ChecksumAlg::Sha256),
            "SHA512" => Some(ChecksumAlg::Sha512),
            "SHA384" => Some(ChecksumAlg::Sha384),
            "SHA224" => Some(ChecksumAlg::Sha224),
            // BSD `cksum`/coreutils --tag spellings, plus the
            // short forms some tools write.
            "BLAKE2B512" | "BLAKE2B" | "B2" => Some(ChecksumAlg::Blake2b512),
            "BLAKE2S256" | "BLAKE2S" => Some(ChecksumAlg::Blake2s256),
            "SHA1" => Some(ChecksumAlg::Sha1),
            "MD5" => Some(ChecksumAlg::Md5),
            _ => None,
        }
    }

    /// Algorithm implied by a manifest file name extension
    /// (`*.md5`, `*.sha256sum`, `*.sfv`, ...), if any.
    pub fn from_manifest_name(name: &str) -> Option<ChecksumAlg> {
        let lower = name.to_ascii_lowercase();
        for (suffix, alg) in [
            (".sha256sum", ChecksumAlg::Sha256),
            (".sha256", ChecksumAlg::Sha256),
            (".sha512sum", ChecksumAlg::Sha512),
            (".sha512", ChecksumAlg::Sha512),
            (".sha384sum", ChecksumAlg::Sha384),
            (".sha384", ChecksumAlg::Sha384),
            (".sha224sum", ChecksumAlg::Sha224),
            (".sha224", ChecksumAlg::Sha224),
            (".blake2b512sum", ChecksumAlg::Blake2b512),
            (".blake2b512", ChecksumAlg::Blake2b512),
            (".blake2bsum", ChecksumAlg::Blake2b512),
            (".blake2b", ChecksumAlg::Blake2b512),
            (".b2sum", ChecksumAlg::Blake2b512),
            (".b2", ChecksumAlg::Blake2b512),
            (".blake2s256sum", ChecksumAlg::Blake2s256),
            (".blake2s256", ChecksumAlg::Blake2s256),
            (".blake2ssum", ChecksumAlg::Blake2s256),
            (".blake2s", ChecksumAlg::Blake2s256),
            (".b2ssum", ChecksumAlg::Blake2s256),
            (".b2s", ChecksumAlg::Blake2s256),
            (".sha1sum", ChecksumAlg::Sha1),
            (".sha1", ChecksumAlg::Sha1),
            (".md5sum", ChecksumAlg::Md5),
            (".md5", ChecksumAlg::Md5),
            (".sfv", ChecksumAlg::Crc32),
        ] {
            if lower.ends_with(suffix) {
                return Some(alg);
            }
        }
        // Conventional whole-folder names carry it in the stem.
        let stem = lower.strip_suffix(".txt").unwrap_or(&lower);
        match stem {
            "sha256sums" | "sha256sum" => Some(ChecksumAlg::Sha256),
            "sha512sums" | "sha512sum" => Some(ChecksumAlg::Sha512),
            "sha384sums" | "sha384sum" => Some(ChecksumAlg::Sha384),
            "sha224sums" | "sha224sum" => Some(ChecksumAlg::Sha224),
            // GNU b2sum's conventional names. Bare "blake2sums"
            // is BLAKE2b-512 in the wild (b2sum default); the
            // s-variant always spells out its 256.
            "b2sums" | "b2sum" | "blake2sums" | "blake2sum" | "blake2b512sums"
            | "blake2b512sum" | "blake2bsums" | "blake2bsum" => Some(ChecksumAlg::Blake2b512),
            "blake2s256sums" | "blake2s256sum" | "blake2ssums" | "blake2ssum" | "b2ssums"
            | "b2ssum" => Some(ChecksumAlg::Blake2s256),
            "sha1sums" | "sha1sum" => Some(ChecksumAlg::Sha1),
            "md5sums" | "md5sum" => Some(ChecksumAlg::Md5),
            "crc32sums" => Some(ChecksumAlg::Crc32),
            _ => None,
        }
    }

    /// Default algorithm for a GNU line whose digest is exactly
    /// `len` hex chars, with no manifest-name context. Most
    /// lengths are unique; the colliding ones default to the
    /// SHA-2 reading (64 -> SHA-256, 128 -> SHA-512) because
    /// that is what an unnamed manifest overwhelmingly is.
    /// [`ChecksumAlg::from_hex_len_hinted`] applies the
    /// manifest-name hint that names BLAKE2 instead.
    pub fn from_hex_len(len: usize) -> Option<ChecksumAlg> {
        ChecksumAlg::ALL
            .into_iter()
            .find(|alg| alg.hex_len() == len)
    }

    /// Algorithm for a GNU line of `len` hex chars in a manifest
    /// whose file name implies `hint` (see
    /// [`ChecksumAlg::from_manifest_name`]). The hint wins only
    /// when its digest length matches the line -- a `B2SUMS`
    /// file's 128-hex lines are BLAKE2b-512, but a 64-hex line
    /// inside it is still read by length (SHA-256), never
    /// force-fit to the hint. Without a matching hint this is
    /// [`ChecksumAlg::from_hex_len`].
    pub fn from_hex_len_hinted(len: usize, hint: Option<ChecksumAlg>) -> Option<ChecksumAlg> {
        match hint {
            Some(alg) if alg.hex_len() == len => Some(alg),
            _ => ChecksumAlg::from_hex_len(len),
        }
    }
}

impl Default for ChecksumAlg {
    fn default() -> Self {
        ChecksumAlg::Sha256
    }
}

/// One manifest line: algorithm, digest, and `/`-separated
/// relative path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    pub algorithm: ChecksumAlg,
    /// Lowercase hex digest (`algorithm.hex_len()` chars).
    pub digest_hex: String,
    /// Relative path with `/` separators (never absolute, no `..`).
    pub path: String,
}

impl ManifestEntry {
    pub fn new(algorithm: ChecksumAlg, digest_hex: String, path: String) -> ManifestEntry {
        ManifestEntry {
            algorithm,
            digest_hex: digest_hex.to_ascii_lowercase(),
            path,
        }
    }

    /// SHA-256 entry (the create default).
    pub fn sha256(digest_hex: String, path: String) -> ManifestEntry {
        ManifestEntry::new(ChecksumAlg::Sha256, digest_hex, path)
    }

    pub fn is_weak(&self) -> bool {
        self.algorithm.is_weak()
    }
}

/// Streaming digest of one file under `algorithm`, bounded by
/// `cap` bytes read. `Ok(None)` = the file grew past the cap
/// while hashing (same contract as the SHA-256-only helper this
/// replaces). Never loads the file into memory.
fn hash_file_alg_capped(
    path: &Path,
    algorithm: ChecksumAlg,
    cap: u64,
) -> std::io::Result<Option<(String, u64)>> {
    use std::io::Read as _;
    enum Hasher {
        Sha256(foundation::crypto::Sha256),
        Sha512(foundation::crypto::Sha512),
        Sha384(foundation::crypto::Sha512),
        Sha224(foundation::crypto::Sha224),
        Blake2b512(foundation::crypto::Blake2b512),
        Blake2s256(foundation::crypto::Blake2s256),
        Sha1(foundation::crypto::Sha1),
        Md5(crate::smb::Md5),
        Crc32(u32),
    }
    impl Hasher {
        fn update(&mut self, data: &[u8]) {
            match self {
                Hasher::Sha256(h) => h.update(data),
                Hasher::Sha512(h) | Hasher::Sha384(h) => h.update(data),
                Hasher::Sha224(h) => h.update(data),
                Hasher::Blake2b512(h) => h.update(data),
                Hasher::Blake2s256(h) => h.update(data),
                Hasher::Sha1(h) => h.update(data),
                Hasher::Md5(h) => h.update(data),
                Hasher::Crc32(crc) => *crc = crate::archive::crc32_update(*crc, data),
            }
        }
        fn finalize_hex(self) -> String {
            match self {
                Hasher::Sha256(h) => to_hex(&h.finalize()),
                Hasher::Sha512(h) => to_hex(&h.finalize()),
                Hasher::Sha384(h) => to_hex(&h.finalize_sha384()),
                Hasher::Sha224(h) => to_hex(&h.finalize()),
                Hasher::Blake2b512(h) => to_hex(&h.finalize()),
                Hasher::Blake2s256(h) => to_hex(&h.finalize()),
                Hasher::Sha1(h) => to_hex(&h.finalize()),
                Hasher::Md5(h) => to_hex(&h.finalize()),
                Hasher::Crc32(crc) => format!("{:08x}", crc ^ 0xFFFF_FFFF),
            }
        }
    }
    let mut hasher = match algorithm {
        ChecksumAlg::Sha256 => Hasher::Sha256(foundation::crypto::Sha256::new()),
        ChecksumAlg::Sha512 => Hasher::Sha512(foundation::crypto::Sha512::new()),
        ChecksumAlg::Sha384 => Hasher::Sha384(foundation::crypto::Sha512::new_sha384()),
        ChecksumAlg::Sha224 => Hasher::Sha224(foundation::crypto::Sha224::new()),
        ChecksumAlg::Blake2b512 => Hasher::Blake2b512(foundation::crypto::Blake2b512::new()),
        ChecksumAlg::Blake2s256 => Hasher::Blake2s256(foundation::crypto::Blake2s256::new()),
        ChecksumAlg::Sha1 => Hasher::Sha1(foundation::crypto::Sha1::new()),
        ChecksumAlg::Md5 => Hasher::Md5(crate::smb::Md5::new()),
        ChecksumAlg::Crc32 => Hasher::Crc32(0xFFFF_FFFF),
    };
    let mut file = std::fs::File::open(path)?;
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > cap {
            return Ok(None);
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some((hasher.finalize_hex(), total)))
}

/// Why an entry was left out of a built manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// Symlink (file or directory); never followed.
    Symlink,
    /// FIFO, socket, device, or other non-regular file.
    SpecialFile,
    /// Hidden name and `include_hidden` was off.
    Hidden,
    /// Name is not valid UTF-8, so the text format cannot carry it.
    NonUtf8Name,
    /// Deeper than `max_depth`.
    TooDeep,
    /// Larger than the per-file byte cap.
    TooLarge { size: u64 },
    /// Could not be read (permission, vanished mid-walk, ...).
    Unreadable(String),
    /// Root-level conventional checksum manifest left out of a
    /// created manifest (see
    /// [`ManifestOptions::exclude_root_manifests`]): hashing a
    /// sibling manifest makes the pair circular -- regenerating
    /// either one invalidates the other's entry for it.
    ChecksumManifest,
}

impl SkipReason {
    /// Stable machine-readable tag for agent/catalog surfaces.
    pub fn tag(&self) -> &'static str {
        match self {
            SkipReason::Symlink => "symlink",
            SkipReason::SpecialFile => "special-file",
            SkipReason::Hidden => "hidden",
            SkipReason::NonUtf8Name => "non-utf8-name",
            SkipReason::TooDeep => "too-deep",
            SkipReason::TooLarge { .. } => "too-large",
            SkipReason::Unreadable(_) => "unreadable",
            SkipReason::ChecksumManifest => "checksum-manifest",
        }
    }

    /// Short human label (English; the app localizes its summary,
    /// per-entry detail rides this until a dialog surface lands).
    pub fn label(&self) -> String {
        match self {
            SkipReason::Symlink => "symlink not followed".to_string(),
            SkipReason::SpecialFile => "not a regular file".to_string(),
            SkipReason::Hidden => "hidden".to_string(),
            SkipReason::NonUtf8Name => "name is not valid UTF-8".to_string(),
            SkipReason::TooDeep => "folder nesting too deep".to_string(),
            SkipReason::TooLarge { size } => format!("file too large ({size} bytes)"),
            SkipReason::Unreadable(e) => format!("unreadable: {e}"),
            SkipReason::ChecksumManifest => "checksum manifest".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedEntry {
    pub path: PathBuf,
    pub reason: SkipReason,
}

#[derive(Clone, Debug)]
pub struct ManifestOptions {
    /// Hard cap on files hashed.
    pub max_files: usize,
    /// Hard cap on directory depth below the root.
    pub max_depth: usize,
    /// Include dotfiles/dot-directories.
    pub include_hidden: bool,
    /// Per-file byte cap; larger files are skipped, not hashed.
    pub max_file_bytes: Option<u64>,
    /// One path to leave out entirely (the manifest file itself
    /// when it lives inside the tree being hashed).
    pub exclude: Option<PathBuf>,
    /// Digest algorithm for every entry. SHA-256 unless the
    /// caller explicitly asks for another (weak algorithms are
    /// never chosen implicitly).
    pub algorithm: ChecksumAlg,
    /// Leave root-level conventional whole-folder manifests
    /// (`SHA512SUMS`, `MD5SUMS`, `B2SUMS`, `checksums.sfv`,
    /// alternate spellings, ...) out of the build, recorded as
    /// [`SkipReason::ChecksumManifest`] skips. Only the root:
    /// a nested folder's manifest and per-file sidecars
    /// (`release.iso.sha256`) are content the manifest should
    /// cover. [`create_manifest`] always sets this; a bare
    /// [`build_manifest`] defaults to hashing everything.
    pub exclude_root_manifests: bool,
}

impl Default for ManifestOptions {
    fn default() -> Self {
        ManifestOptions {
            max_files: 100_000,
            max_depth: 64,
            include_hidden: false,
            max_file_bytes: None,
            exclude: None,
            algorithm: ChecksumAlg::Sha256,
            exclude_root_manifests: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestBuild {
    /// Entries sorted by relative path (deterministic output).
    pub entries: Vec<ManifestEntry>,
    pub skipped: Vec<SkippedEntry>,
    /// Sum of bytes actually hashed.
    pub total_bytes: u64,
    pub dirs_scanned: usize,
    /// True when a cap stopped the walk early: the manifest does
    /// not cover the whole tree and must not be presented as if
    /// it does.
    pub truncated: bool,
    pub cancelled: bool,
}

impl ManifestBuild {
    /// Skip count per `SkipReason::tag`, sorted by tag.
    pub fn skipped_by_tag(&self) -> Vec<(&'static str, usize)> {
        let mut tags: Vec<&'static str> = self.skipped.iter().map(|s| s.reason.tag()).collect();
        tags.sort_unstable();
        let mut out: Vec<(&'static str, usize)> = Vec::new();
        for tag in tags {
            match out.last_mut() {
                Some((t, n)) if *t == tag => *n += 1,
                _ => out.push((tag, 1)),
            }
        }
        out
    }
}

/// Hash every regular file under `root` into manifest entries.
/// Read-only: writes nothing; the caller decides where (and
/// whether) the formatted manifest lands.
pub fn build_manifest(
    root: &Path,
    options: &ManifestOptions,
    cancel: &AtomicBool,
) -> ManifestBuild {
    let mut build = ManifestBuild::default();
    // Stack of (directory, depth below root). Children are pushed
    // in reverse sorted order so traversal is deterministic even
    // before the final entry sort.
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            build.cancelled = true;
            build.truncated = true;
            break;
        }
        let read = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                if dir != root {
                    build.skipped.push(SkippedEntry {
                        path: dir,
                        reason: SkipReason::Unreadable(e.to_string()),
                    });
                } else {
                    build.truncated = true;
                    build.skipped.push(SkippedEntry {
                        path: dir,
                        reason: SkipReason::Unreadable(e.to_string()),
                    });
                }
                continue;
            }
        };
        build.dirs_scanned += 1;
        let mut children: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
        children.sort();
        let mut subdirs: Vec<(PathBuf, usize)> = Vec::new();
        for path in children {
            if cancel.load(Ordering::Relaxed) {
                build.cancelled = true;
                build.truncated = true;
                break;
            }
            if options.exclude.as_deref() == Some(path.as_path()) {
                continue;
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            let hidden = name.as_deref().is_some_and(|n| n.starts_with('.'));
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    build.skipped.push(SkippedEntry {
                        path,
                        reason: SkipReason::Unreadable(e.to_string()),
                    });
                    continue;
                }
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::Symlink,
                });
                continue;
            }
            if hidden && !options.include_hidden {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::Hidden,
                });
                continue;
            }
            if ft.is_dir() {
                if depth + 1 > options.max_depth {
                    build.truncated = true;
                    build.skipped.push(SkippedEntry {
                        path,
                        reason: SkipReason::TooDeep,
                    });
                } else {
                    subdirs.push((path, depth + 1));
                }
                continue;
            }
            if !ft.is_file() {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::SpecialFile,
                });
                continue;
            }
            if options.exclude_root_manifests
                && depth == 0
                && name.as_deref().is_some_and(is_root_manifest_name)
            {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::ChecksumManifest,
                });
                continue;
            }
            if build.entries.len() >= options.max_files {
                build.truncated = true;
                continue;
            }
            // Relative path with `/` separators; non-UTF-8 anywhere
            // in it makes the entry unrepresentable.
            let rel = match path.strip_prefix(root) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let mut parts: Vec<&str> = Vec::new();
            let mut utf8 = true;
            for comp in rel.components() {
                match comp {
                    Component::Normal(os) => match os.to_str() {
                        Some(s) => parts.push(s),
                        None => {
                            utf8 = false;
                            break;
                        }
                    },
                    _ => {
                        utf8 = false;
                        break;
                    }
                }
            }
            if !utf8 || parts.is_empty() {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::NonUtf8Name,
                });
                continue;
            }
            let cap = options.max_file_bytes.unwrap_or(u64::MAX);
            if meta.len() > cap {
                build.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::TooLarge { size: meta.len() },
                });
                continue;
            }
            match hash_file_alg_capped(&path, options.algorithm, cap) {
                Ok(Some((digest_hex, bytes))) => {
                    build.total_bytes = build.total_bytes.saturating_add(bytes);
                    build.entries.push(ManifestEntry::new(
                        options.algorithm,
                        digest_hex,
                        parts.join("/"),
                    ));
                }
                Ok(None) => {
                    // Grew past the cap between stat and hash.
                    build.skipped.push(SkippedEntry {
                        path,
                        reason: SkipReason::TooLarge { size: meta.len() },
                    });
                }
                Err(e) => {
                    build.skipped.push(SkippedEntry {
                        path,
                        reason: SkipReason::Unreadable(e.to_string()),
                    });
                }
            }
        }
        // Reverse so the stack pops subdirectories in sorted order.
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
        if build.cancelled {
            break;
        }
    }
    build.entries.sort_by(|a, b| a.path.cmp(&b.path));
    build
}

/// A manifest written by [`create_manifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestCreate {
    /// Manifest file written (`<root>/<algorithm.manifest_name()>`).
    pub path: PathBuf,
    pub algorithm: ChecksumAlg,
    /// Files hashed into the manifest.
    pub entries: usize,
    /// Entries left out (hidden/symlink/special/unreadable/...),
    /// counted so coverage is never silently partial.
    pub skipped: usize,
    /// Sum of bytes actually hashed.
    pub total_bytes: u64,
    /// Root-level sibling manifests left out by name (sorted),
    /// also counted in `skipped`.
    pub excluded_manifests: Vec<String>,
}

/// Why [`create_manifest`] wrote nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestCreateError {
    /// A file (or symlink) already occupies the manifest name;
    /// an existing manifest is never overwritten.
    AlreadyExists { path: PathBuf },
    /// A cap stopped the walk early: a partial-coverage
    /// manifest must not be presented as complete.
    Truncated { skipped: usize },
    /// Nothing eligible to hash.
    Empty { skipped: usize },
    /// The write itself failed (including a manifest that
    /// appeared between the existence check and the write).
    Io { path: PathBuf, message: String },
}

impl std::fmt::Display for ManifestCreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManifestCreateError::AlreadyExists { path } => {
                write!(f, "{} already exists", path.display())
            }
            ManifestCreateError::Truncated { .. } => {
                write!(f, "folder too large to checksum completely")
            }
            ManifestCreateError::Empty { .. } => {
                write!(f, "no files to checksum in this folder")
            }
            ManifestCreateError::Io { path, message } => {
                write!(f, "could not write {}: {message}", path.display())
            }
        }
    }
}

impl std::error::Error for ManifestCreateError {}

/// Create the conventional manifest for `algorithm` at the
/// root of `root`: bounded build (the caller's `options`
/// caps/hidden choice; its `algorithm`/`exclude` are replaced
/// by this call's), then a `create_new` write that is synced
/// before returning. Refuses, writing nothing, when the
/// manifest name is taken, the build truncated, or nothing is
/// eligible. Root-level sibling manifests (other algorithms
/// and alternate spellings of this one) are left out and
/// named in [`ManifestCreate::excluded_manifests`]: hashing
/// them would make the pair circular, since regenerating
/// either manifest invalidates the other's entry for it.
/// Nested manifests and per-file sidecars are hashed as
/// content.
pub fn create_manifest(
    root: &Path,
    algorithm: ChecksumAlg,
    options: &ManifestOptions,
    cancel: &AtomicBool,
) -> Result<ManifestCreate, ManifestCreateError> {
    let path = root.join(algorithm.manifest_name());
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(ManifestCreateError::AlreadyExists { path });
    }
    let build = build_manifest(
        root,
        &ManifestOptions {
            algorithm,
            exclude: Some(path.clone()),
            exclude_root_manifests: true,
            ..options.clone()
        },
        cancel,
    );
    if build.truncated {
        return Err(ManifestCreateError::Truncated {
            skipped: build.skipped.len(),
        });
    }
    if build.entries.is_empty() {
        return Err(ManifestCreateError::Empty {
            skipped: build.skipped.len(),
        });
    }
    let text = format_manifest(&build.entries);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut file| {
            use std::io::Write as _;
            file.write_all(text.as_bytes())?;
            file.sync_all()
        });
    match written {
        Ok(()) => Ok(ManifestCreate {
            path,
            algorithm,
            entries: build.entries.len(),
            skipped: build.skipped.len(),
            total_bytes: build.total_bytes,
            excluded_manifests: {
                let mut names: Vec<String> = build
                    .skipped
                    .iter()
                    .filter(|s| s.reason == SkipReason::ChecksumManifest)
                    .filter_map(|s| s.path.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .collect();
                names.sort();
                names
            },
        }),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(ManifestCreateError::AlreadyExists { path })
        }
        Err(e) => Err(ManifestCreateError::Io {
            path,
            message: e.to_string(),
        }),
    }
}

/// Format entries as a GNU `*sum` manifest (binary marker,
/// `\`-escaping when a path needs it); CRC-32 entries use the
/// SFV shape (`<path> <8 uppercase hex>`) every SFV tool reads.
/// Order is preserved; `build_manifest` already sorts. A mixed
/// manifest round-trips through [`parse_manifest`], except
/// BLAKE2 entries: their GNU lines collide in length with
/// SHA-512/SHA-256, so they round-trip only through
/// [`parse_manifest_named`] under a BLAKE2 manifest name
/// (`B2SUMS`, `*.b2`, ...) -- exactly like GNU `b2sum -c`,
/// which knows its algorithm from the tool, not the line.
pub fn format_manifest(entries: &[ManifestEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        if entry.algorithm == ChecksumAlg::Crc32 {
            out.push_str(&entry.path);
            out.push(' ');
            out.push_str(&entry.digest_hex.to_ascii_uppercase());
            out.push('\n');
            continue;
        }
        let needs_escape = entry.path.contains(['\\', '\n', '\r']);
        if needs_escape {
            out.push('\\');
        }
        out.push_str(&entry.digest_hex);
        out.push_str(" *");
        if needs_escape {
            for c in entry.path.chars() {
                match c {
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    _ => out.push(c),
                }
            }
        } else {
            out.push_str(&entry.path);
        }
        out.push('\n');
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestError {
    /// 1-based line number in the manifest text.
    pub line: usize,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestParse {
    pub entries: Vec<ManifestEntry>,
    /// Malformed/unsafe lines, in file order. Valid entries are
    /// still returned so the caller can verify what parsed and
    /// report the rest, instead of failing the whole manifest.
    pub errors: Vec<ManifestError>,
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate an escaped-line path (GNU `\`-prefixed form): a
/// literal backslash inside one component is a legal Unix name
/// and is kept, but drive/UNC/traversal/control rejection is
/// the same as a plain line, because on Windows a backslash is
/// a separator and `..\evil` escapes the root there.
fn normalize_escaped_path(raw_path: &str) -> Result<String, String> {
    let unescaped = unescape_path(raw_path)?;
    let ub = unescaped.as_bytes();
    if unescaped.starts_with('/')
        || unescaped.starts_with('\\')
        || (ub.len() >= 2 && ub[1] == b':' && ub[0].is_ascii_alphabetic())
    {
        return Err("absolute path not allowed".to_string());
    }
    if unescaped
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err("path contains a control character".to_string());
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in unescaped.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err("path escapes the folder (..)".to_string()),
            _ => {
                if part.split('\\').any(|seg| seg == ".." || seg == ".") {
                    return Err("path escapes the folder (..)".to_string());
                }
                parts.push(part)
            }
        }
    }
    if parts.is_empty() {
        return Err("empty path".to_string());
    }
    Ok(parts.join("/"))
}

/// Validate + normalize a manifest path. Returns the `/`-separated
/// relative form, or why it is unsafe/unusable.
fn normalize_manifest_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("empty path".to_string());
    }
    if raw.contains('\0') {
        return Err("path contains NUL".to_string());
    }
    // Other controls cannot be represented in the text format
    // (only \\n / \\r, via escaping); a tab is a legal name char.
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Err("path contains a control character".to_string());
    }
    // Windows drive / UNC / rooted paths are never relative.
    let bytes = raw.as_bytes();
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err("absolute path not allowed".to_string());
    }
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err("absolute path not allowed".to_string());
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => return Err("path escapes the folder (..)".to_string()),
            _ => parts.push(part),
        }
    }
    if parts.is_empty() {
        return Err("empty path".to_string());
    }
    Ok(parts.join("/"))
}

fn unescape_path(raw: &str) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            _ => return Err("invalid escape in path".to_string()),
        }
    }
    Ok(out)
}

/// Parse manifest text (GNU, BSD, or SFV lines, any supported
/// algorithm, mixed allowed). Never panics on hostile input;
/// every bad line becomes a `ManifestError`.
pub fn parse_manifest(text: &str) -> ManifestParse {
    parse_manifest_named(text, None)
}

/// [`parse_manifest`] plus the manifest's own file name, which
/// names the algorithm for colliding-length GNU lines
/// (`B2SUMS` 128-hex = BLAKE2b-512, `*.b2s` 64-hex =
/// BLAKE2s-256; a hint whose length disagrees with a line is
/// ignored for that line) and unlocks the bare-digest sidecar
/// form: `ubuntu.iso.sha256`
/// (or `.md5` / `.sha1` / `.sha512` / `.b2` / `.sfv`) holding only the
/// hex digest names its target by stripping the algorithm
/// extension. A bare digest without that name context is an
/// error, never a guess -- and a conventional stem
/// (`checksums.sha256`, `SHA256SUMS.txt`) names no target, so a
/// bare digest there stays an error too.
pub fn parse_manifest_named(text: &str, manifest_name: Option<&str>) -> ManifestParse {
    let hint_alg = manifest_name.and_then(ChecksumAlg::from_manifest_name);
    let sidecar_target = manifest_name.and_then(sidecar_target_name);
    let mut parse = ManifestParse::default();
    // Duplicate = same path under the same algorithm. The same
    // path under two algorithms is a legitimate mixed manifest
    // (verify checks both); a repeat of one pair is ambiguous.
    let mut seen: HashSet<(ChecksumAlg, String)> = HashSet::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let parsed: Result<ManifestEntry, String> = (|| {
            // BSD: MD5 (<path>) = <hex> / SHA256 (...) = <hex> / ...
            if let Some(entry) = parse_bsd_line(line)? {
                return Ok(entry);
            }
            // Bare digest sidecar: the whole line is one digest
            // and the file name names algorithm + target. The
            // digest length must agree with the name's algorithm
            // (a `.sha256` file holding an MD5 is malformed, not
            // reinterpreted).
            if is_hex(trimmed) {
                return match (hint_alg, &sidecar_target) {
                    (Some(alg), Some(target)) if trimmed.len() == alg.hex_len() => {
                        Ok(ManifestEntry::new(
                            alg,
                            trimmed.to_string(),
                            normalize_manifest_path(target)?,
                        ))
                    }
                    (Some(alg), Some(_)) => Err(format!(
                        "bare digest is not {} hex characters for {}",
                        alg.hex_len(),
                        alg.label()
                    )),
                    _ => Err("bare digest without a target file name".to_string()),
                };
            }
            let (escaped, body) = match line.strip_prefix('\\') {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            // GNU: <hex> <space|*>path, algorithm by digest
            // length, with the manifest-name hint breaking the
            // BLAKE2/SHA-2 length collisions. The digest is the
            // leading hex run; it must be followed by space +
            // marker so a path that merely starts with hex
            // letters is not misread.
            let hex_len = body.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
            if let Some(alg) = ChecksumAlg::from_hex_len_hinted(hex_len, hint_alg).filter(|alg| {
                *alg != ChecksumAlg::Crc32 && body.as_bytes().get(hex_len) == Some(&b' ')
            }) {
                let (hex, rest) = body.split_at(hex_len);
                let mut rest_chars = rest.chars();
                if rest_chars.next() != Some(' ') {
                    return Err("missing space after digest".to_string());
                }
                let marker = rest_chars.next();
                if marker != Some(' ') && marker != Some('*') {
                    return Err("missing text/binary marker after digest".to_string());
                }
                let raw_path = rest_chars.as_str();
                if raw_path.is_empty() {
                    return Err("empty path".to_string());
                }
                let path = if escaped {
                    normalize_escaped_path(raw_path)?
                } else {
                    normalize_manifest_path(raw_path)?
                };
                return Ok(ManifestEntry::new(alg, hex.to_string(), path));
            }
            if escaped {
                return Err("escaped line without a digest".to_string());
            }
            // SFV: <path> <8 hex>. The digest is the final
            // whitespace-separated token; everything before it is
            // the path (spaces included). Only tried when the GNU
            // shape did not match, so `deadbeef *file` style lines
            // are never reinterpreted as SFV.
            if let Some(entry) = parse_sfv_line(line)? {
                return Ok(entry);
            }
            Err("unrecognized checksum line".to_string())
        })();
        match parsed {
            Ok(entry) => {
                if seen.insert((entry.algorithm, entry.path.clone())) {
                    parse.entries.push(entry);
                } else {
                    parse.errors.push(ManifestError {
                        line: line_no,
                        reason: format!(
                            "duplicate {} entry for {}",
                            entry.algorithm.label(),
                            entry.path
                        ),
                    });
                }
            }
            Err(reason) => parse.errors.push(ManifestError {
                line: line_no,
                reason,
            }),
        }
    }
    parse
}

/// BSD tagged line, if this line has that shape. `Ok(None)` =
/// not BSD-shaped (try other forms); `Err` = BSD-shaped but
/// malformed/unsafe, reported rather than reinterpreted.
fn parse_bsd_line(line: &str) -> Result<Option<ManifestEntry>, String> {
    let Some(open) = line.find(" (") else {
        return Ok(None);
    };
    let Some(alg) = ChecksumAlg::from_bsd_tag(&line[..open]) else {
        return Ok(None);
    };
    let rest = &line[open + 2..];
    let Some((path, hex)) = rest.rsplit_once(") = ") else {
        return Err("malformed BSD checksum line".to_string());
    };
    let hex = hex.trim();
    if hex.len() != alg.hex_len() || !is_hex(hex) {
        return Err(format!(
            "digest is not {} hex characters for {}",
            alg.hex_len(),
            alg.label()
        ));
    }
    Ok(Some(ManifestEntry::new(
        alg,
        hex.to_string(),
        normalize_manifest_path(path)?,
    )))
}

/// SFV line (`<path> <8 hex>`), if this line has that shape.
fn parse_sfv_line(line: &str) -> Result<Option<ManifestEntry>, String> {
    let Some((path, hex)) = line.rsplit_once([' ', '\t']) else {
        return Ok(None);
    };
    let hex = hex.trim();
    if hex.len() != ChecksumAlg::Crc32.hex_len() || !is_hex(hex) {
        return Ok(None);
    }
    let path = path.trim_end();
    if path.is_empty() {
        return Err("empty path".to_string());
    }
    Ok(Some(ManifestEntry::new(
        ChecksumAlg::Crc32,
        hex.to_string(),
        normalize_manifest_path(path)?,
    )))
}

/// Target file named by a sidecar manifest name:
/// `ubuntu.iso.sha256` -> `ubuntu.iso`. `None` for conventional
/// whole-folder names (`checksums.sha256`, `SHA256SUMS`,
/// `md5sums.txt`), whose stem names no single target.
fn sidecar_target_name(manifest_name: &str) -> Option<String> {
    let lower = manifest_name.to_ascii_lowercase();
    let stem = [
        ".sha256sum",
        ".sha512sum",
        ".sha384sum",
        ".sha224sum",
        ".blake2b512sum",
        ".blake2s256sum",
        ".blake2bsum",
        ".blake2ssum",
        ".b2ssum",
        ".b2sum",
        ".sha1sum",
        ".md5sum",
        ".sha256",
        ".sha512",
        ".sha384",
        ".sha224",
        ".blake2b512",
        ".blake2s256",
        ".blake2b",
        ".blake2s",
        ".b2s",
        ".b2",
        ".sha1",
        ".md5",
        ".sfv",
    ]
    .iter()
    .find_map(|suffix| {
        lower
            .strip_suffix(suffix)
            .map(|_| &manifest_name[..manifest_name.len() - suffix.len()])
    })?;
    if stem.is_empty() {
        return None;
    }
    match stem.to_ascii_lowercase().as_str() {
        "checksums" | "checksum" | "sums" | "sha256sums" | "sha512sums" | "sha384sums"
        | "sha224sums" | "b2sums" | "blake2sums" | "blake2b512sums" | "blake2s256sums"
        | "sha1sums" | "md5sums" | "crc32sums" => None,
        _ => Some(stem.to_string()),
    }
}

/// Per-entry verification outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyStatus {
    Ok,
    /// File exists but hashes differently (corruption or edit).
    Mismatch {
        actual_hex: String,
    },
    Missing,
    /// Present but a symlink/directory/special file; not hashed.
    NotRegularFile,
    /// Canonical path leaves the root (symlinked parent dir).
    EscapesRoot,
    /// Larger than the per-file cap; not hashed.
    TooLarge {
        size: u64,
    },
    Unreadable(String),
}

impl VerifyStatus {
    pub fn tag(&self) -> &'static str {
        match self {
            VerifyStatus::Ok => "ok",
            VerifyStatus::Mismatch { .. } => "mismatch",
            VerifyStatus::Missing => "missing",
            VerifyStatus::NotRegularFile => "not-regular-file",
            VerifyStatus::EscapesRoot => "escapes-root",
            VerifyStatus::TooLarge { .. } => "too-large",
            VerifyStatus::Unreadable(_) => "unreadable",
        }
    }

    pub fn label(&self) -> String {
        match self {
            VerifyStatus::Ok => "OK".to_string(),
            VerifyStatus::Mismatch { .. } => "checksum mismatch".to_string(),
            VerifyStatus::Missing => "missing".to_string(),
            VerifyStatus::NotRegularFile => "not a regular file".to_string(),
            VerifyStatus::EscapesRoot => "path escapes the folder".to_string(),
            VerifyStatus::TooLarge { size } => format!("file too large ({size} bytes)"),
            VerifyStatus::Unreadable(e) => format!("unreadable: {e}"),
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, VerifyStatus::Ok)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyEntry {
    pub path: String,
    pub algorithm: ChecksumAlg,
    pub status: VerifyStatus,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyOptions {
    /// Per-file byte cap; larger files report `TooLarge`.
    pub max_file_bytes: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub results: Vec<VerifyEntry>,
    pub cancelled: bool,
}

impl VerifyReport {
    pub fn ok_count(&self) -> usize {
        self.results.iter().filter(|r| r.status.is_ok()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.results.len() - self.ok_count()
    }

    /// Entries checked under a weak algorithm (SHA-1/MD5/CRC-32),
    /// whatever their outcome.
    pub fn weak_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.algorithm.is_weak())
            .count()
    }

    /// Entries that verified OK under a weak algorithm. A clean
    /// report with `weak_ok_count() == ok_count()` proves only
    /// accidental-corruption detection; surfaces must say so
    /// instead of presenting it as strong verification.
    pub fn weak_ok_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.algorithm.is_weak() && r.status.is_ok())
            .count()
    }

    /// Distinct algorithms present, strongest first.
    pub fn algorithms(&self) -> Vec<ChecksumAlg> {
        ChecksumAlg::ALL
            .into_iter()
            .filter(|alg| self.results.iter().any(|r| r.algorithm == *alg))
            .collect()
    }

    /// Every entry verified and the run was not cut short. An
    /// empty manifest is not "clean" — it proves nothing.
    pub fn is_clean(&self) -> bool {
        !self.cancelled && !self.results.is_empty() && self.failed_count() == 0
    }

    /// First `n` failures as `path: label` detail lines.
    pub fn failure_examples(&self, n: usize) -> Vec<String> {
        self.results
            .iter()
            .filter(|r| !r.status.is_ok())
            .take(n)
            .map(|r| format!("{}: {}", r.path, r.status.label()))
            .collect()
    }
}

/// Verify `entries` against the tree at `root`. Entries are
/// re-validated here too (a caller may construct them by hand):
/// an unsafe path reports `EscapesRoot` without touching disk
/// outside the root.
pub fn verify_manifest(
    root: &Path,
    entries: &[ManifestEntry],
    options: &VerifyOptions,
    cancel: &AtomicBool,
) -> VerifyReport {
    let mut report = VerifyReport::default();
    let canon_root = std::fs::canonicalize(root).ok();
    for entry in entries {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        let status = verify_one(root, canon_root.as_deref(), entry, options);
        report.results.push(VerifyEntry {
            path: entry.path.clone(),
            algorithm: entry.algorithm,
            status,
        });
    }
    report
}

fn verify_one(
    root: &Path,
    canon_root: Option<&Path>,
    entry: &ManifestEntry,
    options: &VerifyOptions,
) -> VerifyStatus {
    // Re-validate: no absolute, no `..`, no empty. Backslashes in
    // a component are literal Unix name characters here (the
    // parser already normalized separators), so split on `/`.
    let pb = entry.path.as_bytes();
    if entry.path.is_empty()
        || entry.path.starts_with('/')
        || entry.path.starts_with('\\')
        || (pb.len() >= 2 && pb[1] == b':' && pb[0].is_ascii_alphabetic())
        || entry
            .path
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || entry
            .path
            .split(['/', '\\'])
            .any(|seg| seg == ".." || seg == ".")
    {
        return VerifyStatus::EscapesRoot;
    }
    let mut full = root.to_path_buf();
    for part in entry.path.split('/') {
        match part {
            "" | "." => {}
            ".." => return VerifyStatus::EscapesRoot,
            _ => full.push(part),
        }
    }
    if full == root {
        return VerifyStatus::EscapesRoot;
    }
    let meta = match std::fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return VerifyStatus::Missing,
        Err(e) => return VerifyStatus::Unreadable(e.to_string()),
    };
    if !meta.file_type().is_file() {
        return VerifyStatus::NotRegularFile;
    }
    // A symlinked intermediate directory could point outside the
    // root even though the final component is a regular file.
    if let Some(canon_root) = canon_root {
        match std::fs::canonicalize(&full) {
            Ok(canon) if !canon.starts_with(canon_root) => {
                return VerifyStatus::EscapesRoot;
            }
            Ok(_) => {}
            Err(e) => return VerifyStatus::Unreadable(e.to_string()),
        }
    }
    let cap = options.max_file_bytes.unwrap_or(u64::MAX);
    if meta.len() > cap {
        return VerifyStatus::TooLarge { size: meta.len() };
    }
    // A hand-built entry whose digest cannot belong to its
    // algorithm never matches; report mismatch with the actual
    // digest instead of hashing under a wrong-length claim.
    if entry.digest_hex.len() != entry.algorithm.hex_len() || !is_hex(&entry.digest_hex) {
        return VerifyStatus::Mismatch {
            actual_hex: String::new(),
        };
    }
    match hash_file_alg_capped(&full, entry.algorithm, cap) {
        Ok(Some((actual, _))) => {
            if actual.eq_ignore_ascii_case(&entry.digest_hex) {
                VerifyStatus::Ok
            } else {
                VerifyStatus::Mismatch { actual_hex: actual }
            }
        }
        Ok(None) => VerifyStatus::TooLarge { size: meta.len() },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => VerifyStatus::Missing,
        Err(e) => VerifyStatus::Unreadable(e.to_string()),
    }
}

/// True for a conventional whole-folder manifest name at a
/// folder root (`SHA256SUMS`, `sha512sums.txt`, `B2SUMS`,
/// `checksums.md5`, `checksums.sfv`, `CRC32SUMS`, ...), the
/// set [`ManifestOptions::exclude_root_manifests`] leaves
/// out. Per-file sidecars (`release.iso.sha256`) and bare
/// `*.sfv` files are not whole-folder names and return false.
pub fn is_root_manifest_name(name: &str) -> bool {
    MANIFEST_CANDIDATES
        .iter()
        .any(|c| c.eq_ignore_ascii_case(name))
        || ChecksumAlg::ALL
            .iter()
            .any(|alg| alg.manifest_name().eq_ignore_ascii_case(name))
}

/// True for names conventionally holding a checksum manifest
/// of any supported algorithm (`SHA256SUMS`, `B2SUMS`,
/// `SHA224SUMS`, `MD5SUMS`, `release.iso.b2`, `files.sfv`, ...).
pub fn is_manifest_name(name: &str) -> bool {
    MANIFEST_CANDIDATES
        .iter()
        .any(|c| c.eq_ignore_ascii_case(name))
        || ChecksumAlg::from_manifest_name(name).is_some()
}

/// First conventional manifest present in `dir`, if any.
pub fn find_manifest(dir: &Path) -> Option<PathBuf> {
    for candidate in MANIFEST_CANDIDATES {
        let path = dir.join(candidate);
        if std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            return Some(path);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256_hex;
    use std::sync::atomic::AtomicBool;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let dir = std::env::temp_dir()
                .join(format!("crabby-checksum-test-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
            let path = self.0.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, data).unwrap();
            path
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn no_cancel() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn build_hashes_tree_sorted_and_skips_hidden_by_default() {
        let dir = TempDir::new("build");
        dir.write("b.txt", b"bravo");
        dir.write("sub/a.txt", b"alpha");
        dir.write(".hidden", b"secret");
        dir.write("sub/.inner", b"x");
        let build = build_manifest(dir.path(), &ManifestOptions::default(), &no_cancel());
        assert!(!build.truncated && !build.cancelled);
        let paths: Vec<&str> = build.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["b.txt", "sub/a.txt"]);
        assert_eq!(build.entries[0].digest_hex, sha256_hex(b"bravo"));
        assert_eq!(build.entries[1].digest_hex, sha256_hex(b"alpha"));
        assert_eq!(build.total_bytes, 10);
        assert_eq!(build.skipped_by_tag(), [("hidden", 2)]);

        let with_hidden = build_manifest(
            dir.path(),
            &ManifestOptions {
                include_hidden: true,
                ..ManifestOptions::default()
            },
            &no_cancel(),
        );
        assert_eq!(with_hidden.entries.len(), 4);
        assert!(with_hidden.skipped.is_empty());
    }

    #[test]
    fn build_excludes_manifest_itself_and_caps_files() {
        let dir = TempDir::new("exclude");
        dir.write("a.txt", b"a");
        let manifest = dir.write(MANIFEST_NAME, b"old");
        dir.write("big.bin", &[7u8; 100]);
        let build = build_manifest(
            dir.path(),
            &ManifestOptions {
                exclude: Some(manifest),
                max_file_bytes: Some(10),
                ..ManifestOptions::default()
            },
            &no_cancel(),
        );
        let paths: Vec<&str> = build.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["a.txt"]);
        assert_eq!(build.skipped.len(), 1);
        assert_eq!(build.skipped[0].reason, SkipReason::TooLarge { size: 100 });

        let capped = build_manifest(
            dir.path(),
            &ManifestOptions {
                max_files: 1,
                ..ManifestOptions::default()
            },
            &no_cancel(),
        );
        assert_eq!(capped.entries.len(), 1);
        assert!(capped.truncated);
    }

    #[cfg(unix)]
    #[test]
    fn build_never_follows_symlinks() {
        let dir = TempDir::new("symlink");
        dir.write("real.txt", b"real");
        std::os::unix::fs::symlink(dir.path().join("real.txt"), dir.path().join("link.txt"))
            .unwrap();
        std::os::unix::fs::symlink(dir.path(), dir.path().join("loop")).unwrap();
        let build = build_manifest(dir.path(), &ManifestOptions::default(), &no_cancel());
        assert_eq!(build.entries.len(), 1);
        assert_eq!(build.skipped_by_tag(), [("symlink", 2)]);
    }

    #[test]
    fn build_cancelled_is_truncated_not_clean() {
        let dir = TempDir::new("cancel");
        dir.write("a.txt", b"a");
        let build = build_manifest(
            dir.path(),
            &ManifestOptions::default(),
            &AtomicBool::new(true),
        );
        assert!(build.cancelled && build.truncated);
        assert!(build.entries.is_empty());
    }

    #[test]
    fn format_parse_round_trip_with_escapes() {
        let entries = vec![
            ManifestEntry::sha256(sha256_hex(b"a"), "plain.txt".to_string()),
            ManifestEntry::sha256(sha256_hex(b"b"), "with space.txt".to_string()),
            ManifestEntry::sha256(sha256_hex(b"c"), "back\\slash.txt".to_string()),
            ManifestEntry::sha256(sha256_hex(b"d"), "new\nline.txt".to_string()),
        ];
        let text = format_manifest(&entries);
        // GNU shape: binary marker; escaped lines start with `\`.
        assert!(text.contains(&format!("{} *plain.txt\n", sha256_hex(b"a"))));
        assert!(text.contains("\\\\slash.txt"));
        assert!(text.contains("\\new\\nline.txt") || text.contains("new\\nline.txt"));
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries, entries);
    }

    #[test]
    fn parse_accepts_text_marker_crlf_comments_and_bsd() {
        let hex_a = sha256_hex(b"a");
        let hex_b = sha256_hex(b"b");
        let hex_c = sha256_hex(b"c");
        let text = format!(
            "# release checksums\r\n\r\n{hex_a}  text-mode.txt\r\n{} *UPPER.txt\nSHA256 (bsd name.txt) = {hex_c}\n",
            hex_b.to_ascii_uppercase()
        );
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries.len(), 3);
        assert_eq!(parse.entries[0].path, "text-mode.txt");
        assert_eq!(parse.entries[1].digest_hex, hex_b);
        assert_eq!(parse.entries[2].path, "bsd name.txt");
    }

    #[test]
    fn parse_rejects_unsafe_and_malformed_lines_but_keeps_valid() {
        let hex = sha256_hex(b"a");
        let text = format!(
            "{hex} *good.txt\n\
             {hex} */etc/passwd\n\
             {hex} *../escape.txt\n\
             {hex} *sub/../../escape.txt\n\
             {hex} *C:\\\\windows\\\\evil.txt\n\
             nothex *bad.txt\n\
             {hex} missing-marker.txt\n\
             {hex} *good.txt\n\
             garbage line\n"
        );
        let parse = parse_manifest(&text);
        assert_eq!(parse.entries.len(), 1);
        assert_eq!(parse.entries[0].path, "good.txt");
        // absolute, two traversals, drive, bad hex, marker, dup, garbage
        assert_eq!(parse.errors.len(), 8, "{:?}", parse.errors);
        assert_eq!(parse.errors[0].line, 2);
    }

    #[test]
    fn parse_normalizes_windows_separators_and_dot_prefix() {
        let hex = sha256_hex(b"a");
        let text = format!("{hex} *sub\\dir\\file.txt\n{hex} *./other.txt\n");
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries[0].path, "sub/dir/file.txt");
        assert_eq!(parse.entries[1].path, "other.txt");
    }

    #[test]
    fn proof68_escaped_path_hostile() {
        let hex = sha256_hex(b"a");
        let bs = '\\';
        // Escaped (GNU) lines must get the same drive/UNC/
        // traversal/control rejection as plain lines: on Windows
        // a backslash is a separator, so a literal "..\<name>"
        // component escapes the root there even though it is one
        // Unix component. In the manifest text each literal
        // backslash is written doubled.
        for raw_path in [
            format!("..{bs}{bs}evil.txt"),
            format!("sub{bs}{bs}..{bs}{bs}..{bs}{bs}evil.txt"),
            format!("C:{bs}{bs}windows{bs}{bs}evil.txt"),
            format!("{bs}{bs}{bs}{bs}server{bs}{bs}share.txt"),
            "a\u{0}b.txt".to_string(),
            "a\u{1}b.txt".to_string(),
            "a\u{7f}b.txt".to_string(),
        ] {
            let text = format!("{bs}{hex} *{raw_path}\n");
            let parse = parse_manifest(&text);
            assert!(
                parse.entries.is_empty(),
                "accepted {raw_path:?}: {:?}",
                parse.entries
            );
            assert_eq!(parse.errors.len(), 1, "{raw_path:?}");
            assert!(
                !parse.errors[0].reason.contains("digest"),
                "rejected for wrong reason {raw_path:?}: {:?}",
                parse.errors
            );
        }
        // Plain lines: other control characters are not
        // representable either (only \n / \r via escaping).
        let parse = parse_manifest(&format!("{hex} *a\u{1}b.txt\n"));
        assert!(parse.entries.is_empty());
        // Legitimate escaped backslash name still parses.
        let parse = parse_manifest(&format!("{bs}{hex} *back{bs}{bs}slash.txt\n"));
        assert_eq!(parse.entries.len(), 1, "{:?}", parse.errors);
        assert_eq!(parse.entries[0].path, format!("back{bs}slash.txt"));
        // Hand-built entries re-validated in verify: same refusal.
        let dir = TempDir::new("proof68-verify");
        dir.write("real.txt", b"real");
        for path in [
            format!("..{bs}real.txt"),
            format!("C:{bs}real.txt"),
            format!("{bs}{bs}server{bs}share.txt"),
            "a\u{0}b.txt".to_string(),
        ] {
            let entries = vec![ManifestEntry::sha256(sha256_hex(b"real"), path.clone())];
            let report = verify_manifest(
                dir.path(),
                &entries,
                &VerifyOptions::default(),
                &no_cancel(),
            );
            assert_eq!(
                report.results[0].status,
                VerifyStatus::EscapesRoot,
                "{path:?}"
            );
            assert!(!report.is_clean());
        }
    }

    #[test]
    fn verify_ok_mismatch_missing_and_not_regular() {
        let dir = TempDir::new("verify");
        dir.write("ok.txt", b"same");
        dir.write("changed.txt", b"new content");
        std::fs::create_dir_all(dir.path().join("adir")).unwrap();
        let entries = vec![
            ManifestEntry::sha256(sha256_hex(b"same"), "ok.txt".to_string()),
            ManifestEntry::sha256(sha256_hex(b"old content"), "changed.txt".to_string()),
            ManifestEntry::sha256(sha256_hex(b"gone"), "gone.txt".to_string()),
            ManifestEntry::sha256(sha256_hex(b"dir"), "adir".to_string()),
        ];
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.ok_count(), 1);
        assert_eq!(report.failed_count(), 3);
        assert!(!report.is_clean());
        assert_eq!(report.results[1].status.tag(), "mismatch");
        assert_eq!(report.results[2].status, VerifyStatus::Missing);
        assert_eq!(report.results[3].status, VerifyStatus::NotRegularFile);
        let examples = report.failure_examples(2);
        assert_eq!(examples.len(), 2);
        assert!(examples[0].starts_with("changed.txt:"));
    }

    #[cfg(unix)]
    #[test]
    fn verify_refuses_symlink_and_escaping_parent() {
        let dir = TempDir::new("verify-escape");
        let outside = TempDir::new("verify-outside");
        outside.write("secret.txt", b"outside");
        dir.write("real.txt", b"real");
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            dir.path().join("link.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("portal")).unwrap();
        let entries = vec![
            ManifestEntry::sha256(sha256_hex(b"outside"), "link.txt".to_string()),
            ManifestEntry::sha256(sha256_hex(b"outside"), "portal/secret.txt".to_string()),
            ManifestEntry::sha256(sha256_hex(b"real"), "../real.txt".to_string()),
        ];
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.results[0].status, VerifyStatus::NotRegularFile);
        assert_eq!(report.results[1].status, VerifyStatus::EscapesRoot);
        assert_eq!(report.results[2].status, VerifyStatus::EscapesRoot);
        assert_eq!(report.ok_count(), 0);
    }

    #[test]
    fn build_then_verify_round_trip_and_tamper_detection() {
        let dir = TempDir::new("roundtrip");
        dir.write("docs/readme.txt", b"hello");
        dir.write("bin/app.bin", &[1u8, 2, 3, 4]);
        let build = build_manifest(dir.path(), &ManifestOptions::default(), &no_cancel());
        let text = format_manifest(&build.entries);
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty());
        let report = verify_manifest(
            dir.path(),
            &parse.entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert!(report.is_clean(), "{:?}", report.results);

        dir.write("docs/readme.txt", b"tampered");
        let report = verify_manifest(
            dir.path(),
            &parse.entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.ok_count(), 1);
        assert_eq!(report.failed_count(), 1);
        assert!(!report.is_clean());
    }

    #[test]
    fn verify_empty_manifest_is_not_clean_and_cap_reports_too_large() {
        let dir = TempDir::new("empty");
        dir.write("big.bin", &[9u8; 64]);
        let report = verify_manifest(dir.path(), &[], &VerifyOptions::default(), &no_cancel());
        assert!(!report.is_clean());
        let entries = vec![ManifestEntry::sha256(
            sha256_hex(&[9u8; 64]),
            "big.bin".to_string(),
        )];
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions {
                max_file_bytes: Some(10),
            },
            &no_cancel(),
        );
        assert_eq!(
            report.results[0].status,
            VerifyStatus::TooLarge { size: 64 }
        );
    }

    #[test]
    fn manifest_name_detection_and_lookup() {
        assert!(is_manifest_name("SHA256SUMS"));
        assert!(is_manifest_name("release.sha256"));
        assert!(is_manifest_name("checksums.sha256sum"));
        assert!(!is_manifest_name("notes.txt"));
        assert!(!is_manifest_name("sha256.txt"));

        let dir = TempDir::new("find");
        assert_eq!(find_manifest(dir.path()), None);
        dir.write("SHA256SUMS.txt", b"");
        assert_eq!(
            find_manifest(dir.path()),
            Some(dir.path().join("SHA256SUMS.txt"))
        );
        dir.write(MANIFEST_NAME, b"");
        assert_eq!(
            find_manifest(dir.path()),
            Some(dir.path().join(MANIFEST_NAME))
        );
    }

    // --- multi-algorithm manifests (chief lane 1, 2026-12-22) ---

    const MD5_ABC: &str = "900150983cd24fb0d6963f7d28e17f72";
    const SHA1_ABC: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
    const SHA384_ABC: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
    const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    const CRC32_ABC: &str = "352441c2";

    #[test]
    fn parse_mixed_algorithms_gnu_bsd_sfv() {
        let text = format!(
            "{MD5_ABC} *md5.txt\n\
             {SHA1_ABC}  sha1.txt\n\
             {SHA512_ABC} *sha512.txt\n\
             SHA384 (bsd name.txt) = {SHA384_ABC}\n\
             MD5 (bsd-md5.txt) = {MD5_ABC}\n\
             ; sfv comment\n\
             sfv file.txt {CRC32_ABC}\n\
             {MD5_ABC} *md5.txt\n"
        );
        let parse = parse_manifest(&text);
        // Last line repeats the MD5 pair: one duplicate error,
        // every other line parses with its own algorithm.
        assert_eq!(parse.errors.len(), 1, "{:?}", parse.errors);
        assert!(parse.errors[0].reason.contains("duplicate MD5"));
        let algs: Vec<ChecksumAlg> = parse.entries.iter().map(|e| e.algorithm).collect();
        assert_eq!(
            algs,
            [
                ChecksumAlg::Md5,
                ChecksumAlg::Sha1,
                ChecksumAlg::Sha512,
                ChecksumAlg::Sha384,
                ChecksumAlg::Md5,
                ChecksumAlg::Crc32,
            ]
        );
        assert_eq!(parse.entries[3].path, "bsd name.txt");
        assert_eq!(parse.entries[5].path, "sfv file.txt");
        assert!(parse.entries[0].is_weak());
        assert!(!parse.entries[2].is_weak());
    }

    #[test]
    fn same_path_two_algorithms_is_not_a_duplicate() {
        let text = format!("{MD5_ABC} *a.txt\n{} *a.txt\n", sha256_hex(b"abc"));
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries.len(), 2);
    }

    #[test]
    fn verify_each_algorithm_and_weak_accounting() {
        let dir = TempDir::new("algs");
        dir.write("a.txt", b"abc");
        let entries = vec![
            ManifestEntry::new(ChecksumAlg::Md5, MD5_ABC.into(), "a.txt".into()),
            ManifestEntry::new(ChecksumAlg::Sha1, SHA1_ABC.into(), "a.txt".into()),
            ManifestEntry::new(ChecksumAlg::Sha512, SHA512_ABC.into(), "a.txt".into()),
            ManifestEntry::new(ChecksumAlg::Sha384, SHA384_ABC.into(), "a.txt".into()),
            ManifestEntry::new(ChecksumAlg::Crc32, CRC32_ABC.into(), "a.txt".into()),
            ManifestEntry::sha256(sha256_hex(b"abc"), "a.txt".into()),
        ];
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert!(report.is_clean(), "{:?}", report.results);
        assert_eq!(report.ok_count(), 6);
        assert_eq!(report.weak_count(), 3);
        assert_eq!(report.weak_ok_count(), 3);
        assert_eq!(report.algorithms().len(), 6);

        // Tamper: every algorithm mismatches, none passes.
        dir.write("a.txt", b"abd");
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.ok_count(), 0);
        assert_eq!(report.weak_ok_count(), 0);
    }

    #[test]
    fn build_with_algorithm_round_trips_including_sfv() {
        let dir = TempDir::new("build-alg");
        dir.write("a.txt", b"abc");
        dir.write("sub/b.txt", b"123456789");
        for alg in ChecksumAlg::ALL {
            let build = build_manifest(
                dir.path(),
                &ManifestOptions {
                    algorithm: alg,
                    ..ManifestOptions::default()
                },
                &no_cancel(),
            );
            assert_eq!(build.entries.len(), 2, "{alg:?}");
            assert!(build.entries.iter().all(|e| e.algorithm == alg));
            assert!(build
                .entries
                .iter()
                .all(|e| e.digest_hex.len() == alg.hex_len()));
            let text = format_manifest(&build.entries);
            if alg == ChecksumAlg::Crc32 {
                assert!(text.contains("a.txt 352441C2"), "{text}");
                assert!(text.contains("sub/b.txt CBF43926"), "{text}");
            }
            // BLAKE2 GNU lines collide with SHA-512/SHA-256
            // lengths: they round-trip under a BLAKE2 manifest
            // name, everything else unnamed.
            let parse = match alg {
                ChecksumAlg::Blake2b512 => parse_manifest_named(&text, Some("B2SUMS")),
                ChecksumAlg::Blake2s256 => parse_manifest_named(&text, Some("checksums.b2s")),
                _ => parse_manifest(&text),
            };
            assert!(parse.errors.is_empty(), "{alg:?}: {:?}", parse.errors);
            assert_eq!(parse.entries, build.entries, "{alg:?}");
            let report = verify_manifest(
                dir.path(),
                &parse.entries,
                &VerifyOptions::default(),
                &no_cancel(),
            );
            assert!(report.is_clean(), "{alg:?}: {:?}", report.results);
            assert_eq!(report.weak_ok_count(), if alg.is_weak() { 2 } else { 0 });
        }
        // Default build stays SHA-256.
        let build = build_manifest(dir.path(), &ManifestOptions::default(), &no_cancel());
        assert!(build
            .entries
            .iter()
            .all(|e| e.algorithm == ChecksumAlg::Sha256));
    }

    #[test]
    fn bare_digest_sidecar_needs_name_context() {
        let hex = sha256_hex(b"abc");
        // No name: a bare digest names nothing, error.
        let parse = parse_manifest(&format!("{hex}\n"));
        assert!(parse.entries.is_empty());
        assert_eq!(parse.errors.len(), 1);
        // Sidecar name: target + algorithm from the file name.
        let parse = parse_manifest_named(&format!("{hex}\n"), Some("ubuntu.iso.sha256"));
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries[0].path, "ubuntu.iso");
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Sha256);
        // MD5 sidecar, uppercase hex tolerated.
        let parse = parse_manifest_named(
            &format!("{}\n", MD5_ABC.to_ascii_uppercase()),
            Some("setup.exe.md5"),
        );
        assert_eq!(parse.entries[0].path, "setup.exe");
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Md5);
        assert_eq!(parse.entries[0].digest_hex, MD5_ABC);
        // Digest length disagreeing with the name is malformed,
        // never reinterpreted under the other algorithm.
        let parse = parse_manifest_named(&format!("{MD5_ABC}\n"), Some("ubuntu.iso.sha256"));
        assert!(parse.entries.is_empty());
        assert_eq!(parse.errors.len(), 1);
        // Conventional stems name no target.
        for name in ["checksums.sha256", "SHA256SUMS.txt", "md5sums.md5"] {
            let parse = parse_manifest_named(&format!("{hex}\n"), Some(name));
            assert!(parse.entries.is_empty(), "{name}");
        }
        // Traversal in the sidecar stem is refused like any path.
        let parse = parse_manifest_named(&format!("{hex}\n"), Some("../evil.sha256"));
        assert!(parse.entries.is_empty());
    }

    #[test]
    fn hostile_lines_never_reinterpreted() {
        // BSD tag with wrong-length digest, SFV-shaped traversal,
        // GNU line with a digest length no algorithm owns, and a
        // hex-prefixed path are all errors, not reinterpretations.
        let text = format!(
            "MD5 (a.txt) = {SHA1_ABC}\n\
             ../escape.txt {CRC32_ABC}\n\
             {} *a.txt\n\
             deadbeefcafe not-a-manifest.txt\n\
             BLAKE2B512 (a.txt) = {}\n",
            "a".repeat(48),
            "b".repeat(56),
        );
        let parse = parse_manifest(&text);
        assert!(parse.entries.is_empty(), "{:?}", parse.entries);
        assert_eq!(parse.errors.len(), 5, "{:?}", parse.errors);
    }

    #[test]
    fn manifest_names_cover_legacy_and_strongest_wins() {
        for name in [
            "MD5SUMS",
            "SHA1SUMS.txt",
            "SHA512SUMS",
            "release.iso.md5",
            "release.iso.sha1",
            "release.iso.sha512",
            "files.sfv",
            "checksums.md5",
        ] {
            assert!(is_manifest_name(name), "{name}");
        }
        assert!(!is_manifest_name("notes.md5.txt"));
        assert_eq!(
            ChecksumAlg::from_manifest_name("MD5SUMS"),
            Some(ChecksumAlg::Md5)
        );
        assert_eq!(
            ChecksumAlg::from_manifest_name("x.sfv"),
            Some(ChecksumAlg::Crc32)
        );

        let dir = TempDir::new("find-legacy");
        dir.write("MD5SUMS", b"");
        assert_eq!(find_manifest(dir.path()), Some(dir.path().join("MD5SUMS")));
        dir.write("SHA512SUMS", b"");
        assert_eq!(
            find_manifest(dir.path()),
            Some(dir.path().join("SHA512SUMS"))
        );
        dir.write("SHA256SUMS", b"");
        assert_eq!(
            find_manifest(dir.path()),
            Some(dir.path().join("SHA256SUMS"))
        );
    }

    #[test]
    fn streaming_hashes_cross_block_boundaries() {
        // 200_001 bytes: many 64-byte MD5/SHA blocks and several
        // 64 KiB read chunks, odd tail. Streaming digest must
        // equal the one-shot digest for every algorithm.
        let dir = TempDir::new("streaming");
        let data: Vec<u8> = (0..200_001u32).map(|i| (i % 251) as u8).collect();
        dir.write("big.bin", &data);
        for alg in ChecksumAlg::ALL {
            let build = build_manifest(
                dir.path(),
                &ManifestOptions {
                    algorithm: alg,
                    ..ManifestOptions::default()
                },
                &no_cancel(),
            );
            let expected = match alg {
                ChecksumAlg::Sha256 => sha256_hex(&data),
                ChecksumAlg::Sha512 => to_hex(&foundation::crypto::sha512(&data)),
                ChecksumAlg::Sha384 => to_hex(&foundation::crypto::sha384(&data)),
                ChecksumAlg::Sha224 => to_hex(&foundation::crypto::sha224(&data)),
                ChecksumAlg::Blake2b512 => to_hex(&foundation::crypto::blake2b512(&data)),
                ChecksumAlg::Blake2s256 => to_hex(&foundation::crypto::blake2s256(&data)),
                ChecksumAlg::Sha1 => to_hex(&foundation::crypto::sha1(&data)),
                ChecksumAlg::Md5 => to_hex(&crate::smb::md5(&data)),
                ChecksumAlg::Crc32 => format!("{:08x}", crate::archive::crc32(&data)),
            };
            assert_eq!(build.entries[0].digest_hex, expected, "{alg:?}");
            assert_eq!(build.total_bytes, data.len() as u64);
        }
        // MD5 padding edges: lengths around the 56-byte boundary.
        for len in [55usize, 56, 57, 63, 64, 65, 119, 120, 128] {
            let data = vec![b'x'; len];
            let mut hasher = crate::smb::Md5::new();
            hasher.update(&data[..len / 2]);
            hasher.update(&data[len / 2..]);
            assert_eq!(hasher.finalize(), crate::smb::md5(&data), "len {len}");
        }
    }

    // --- SHA-224 / BLAKE2 manifests (chief lane 1, 2026-12-22) ---

    const SHA224_ABC: &str = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";
    const B2B_ABC: &str = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
    const B2S_ABC: &str = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";

    #[test]
    fn sha224_unique_length_parses_unnamed_and_bsd() {
        let text = format!("{SHA224_ABC} *a.txt\nSHA224 (b.txt) = {SHA224_ABC}\n");
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries.len(), 2);
        assert!(parse
            .entries
            .iter()
            .all(|e| e.algorithm == ChecksumAlg::Sha224 && !e.is_weak()));
        assert_eq!(ChecksumAlg::Sha224.tag(), "sha224");
        assert_eq!(ChecksumAlg::Sha224.label(), "SHA-224");
        assert_eq!(ChecksumAlg::from_hex_len(56), Some(ChecksumAlg::Sha224));
    }

    #[test]
    fn blake2_gnu_lines_need_the_manifest_name_hint() {
        // Unnamed: colliding lengths read as SHA-512 / SHA-256,
        // the overwhelmingly common unnamed manifest.
        let text = format!("{B2B_ABC} *a.txt\n{B2S_ABC} *b.txt\n");
        let parse = parse_manifest(&text);
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Sha512);
        assert_eq!(parse.entries[1].algorithm, ChecksumAlg::Sha256);
        // B2SUMS names the 128-hex line BLAKE2b-512; the 64-hex
        // line's length disagrees with the hint, so it is still
        // read by length, never force-fit.
        let parse = parse_manifest_named(&text, Some("B2SUMS"));
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Blake2b512);
        assert_eq!(parse.entries[1].algorithm, ChecksumAlg::Sha256);
        // A BLAKE2s name names the 64-hex line; 128 stays SHA-512.
        let parse = parse_manifest_named(&text, Some("checksums.b2s"));
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Sha512);
        assert_eq!(parse.entries[1].algorithm, ChecksumAlg::Blake2s256);
        // Sidecar-style names hint the same way for GNU lines.
        let parse = parse_manifest_named(&text, Some("release.iso.b2"));
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Blake2b512);
        // A SHA-512 name over a BLAKE2 digest keeps SHA-512: the
        // hint is the publisher's claim, verification decides.
        let parse = parse_manifest_named(&text, Some("SHA512SUMS"));
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Sha512);
        assert!(!ChecksumAlg::Blake2b512.is_weak());
        assert!(!ChecksumAlg::Blake2s256.is_weak());
        assert_eq!(ChecksumAlg::Blake2b512.tag(), "blake2b512");
        assert_eq!(ChecksumAlg::Blake2s256.label(), "BLAKE2s-256");
    }

    #[test]
    fn blake2_bsd_tags_name_the_algorithm_without_a_hint() {
        let text = format!(
            "BLAKE2B512 (a.txt) = {B2B_ABC}\n\
             BLAKE2S256 (b name.txt) = {B2S_ABC}\n\
             BLAKE2b-512 (c.txt) = {B2B_ABC}\n\
             BLAKE2B512 (bad.txt) = {B2S_ABC}\n"
        );
        let parse = parse_manifest(&text);
        assert_eq!(parse.entries.len(), 3, "{:?}", parse.errors);
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Blake2b512);
        assert_eq!(parse.entries[1].algorithm, ChecksumAlg::Blake2s256);
        assert_eq!(parse.entries[1].path, "b name.txt");
        assert_eq!(parse.entries[2].algorithm, ChecksumAlg::Blake2b512);
        // Wrong-length digest for the tag: error, not reinterpreted.
        assert_eq!(parse.errors.len(), 1);
        assert!(parse.errors[0].reason.contains("BLAKE2b-512"));
    }

    #[test]
    fn blake2_and_sha224_sidecars_and_names() {
        for (name, alg) in [
            ("SHA224SUMS", ChecksumAlg::Sha224),
            ("sha224sums.txt", ChecksumAlg::Sha224),
            ("checksums.sha224", ChecksumAlg::Sha224),
            ("B2SUMS", ChecksumAlg::Blake2b512),
            ("b2sums.txt", ChecksumAlg::Blake2b512),
            ("BLAKE2SUMS", ChecksumAlg::Blake2b512),
            ("checksums.b2", ChecksumAlg::Blake2b512),
            ("checksums.blake2s256", ChecksumAlg::Blake2s256),
            ("release.iso.sha224", ChecksumAlg::Sha224),
            ("release.iso.b2", ChecksumAlg::Blake2b512),
            ("release.iso.b2s", ChecksumAlg::Blake2s256),
            ("release.iso.blake2b", ChecksumAlg::Blake2b512),
        ] {
            assert!(is_manifest_name(name), "{name}");
            assert_eq!(ChecksumAlg::from_manifest_name(name), Some(alg), "{name}");
        }
        // Bare-digest sidecars: target + algorithm from the name.
        let parse = parse_manifest_named(&format!("{B2B_ABC}\n"), Some("release.iso.b2"));
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        assert_eq!(parse.entries[0].path, "release.iso");
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Blake2b512);
        let parse = parse_manifest_named(&format!("{SHA224_ABC}\n"), Some("release.iso.sha224"));
        assert_eq!(parse.entries[0].algorithm, ChecksumAlg::Sha224);
        // Length disagreeing with the sidecar name is malformed,
        // even though 64 hex is a real digest length elsewhere.
        let parse = parse_manifest_named(&format!("{B2S_ABC}\n"), Some("release.iso.b2"));
        assert!(parse.entries.is_empty());
        assert_eq!(parse.errors.len(), 1);
        // Conventional BLAKE2/SHA-224 stems name no target.
        for name in ["checksums.b2", "B2SUMS.txt", "checksums.sha224"] {
            let digest = if name.contains("224") {
                SHA224_ABC
            } else {
                B2B_ABC
            };
            let parse = parse_manifest_named(&format!("{digest}\n"), Some(name));
            assert!(parse.entries.is_empty(), "{name}");
        }
        // Lookup: B2SUMS beats legacy, SHA256SUMS still wins.
        let dir = TempDir::new("find-b2");
        dir.write("MD5SUMS", b"");
        dir.write("B2SUMS", b"");
        assert_eq!(find_manifest(dir.path()), Some(dir.path().join("B2SUMS")));
        dir.write("SHA224SUMS", b"");
        assert_eq!(find_manifest(dir.path()), Some(dir.path().join("B2SUMS")));
        dir.write("SHA256SUMS", b"");
        assert_eq!(
            find_manifest(dir.path()),
            Some(dir.path().join("SHA256SUMS"))
        );
    }

    #[test]
    fn verify_sha224_blake2_and_hint_mismatch_fails() {
        let dir = TempDir::new("verify-b2");
        dir.write("a.txt", b"abc");
        let text = format!("{B2B_ABC} *a.txt\n{B2S_ABC} *a.txt\n{SHA224_ABC} *a.txt\n");
        // Same path under three algorithms (hint names only the
        // 128-hex line; BSD-free 64-hex reads SHA-256 here, so
        // verify the BLAKE2s entry via its BSD tag instead).
        let parse = parse_manifest_named(&text, Some("B2SUMS"));
        assert!(parse.errors.is_empty(), "{:?}", parse.errors);
        let bsd = parse_manifest(&format!("BLAKE2S256 (a.txt) = {B2S_ABC}\n"));
        let mut entries = parse.entries.clone();
        entries[1] = bsd.entries[0].clone();
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert!(report.is_clean(), "{:?}", report.results);
        assert_eq!(report.ok_count(), 3);
        assert_eq!(report.weak_ok_count(), 0);
        assert_eq!(
            report.algorithms(),
            [
                ChecksumAlg::Blake2b512,
                ChecksumAlg::Blake2s256,
                ChecksumAlg::Sha224
            ]
        );
        // The unnamed reading of the same text (SHA-512/SHA-256)
        // must mismatch, never silently pass under BLAKE2.
        let unnamed = parse_manifest(&text);
        let report = verify_manifest(
            dir.path(),
            &unnamed.entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.ok_count(), 1, "{:?}", report.results);
        assert!(!report.is_clean());
        // Tamper fails every new algorithm.
        dir.write("a.txt", b"abd");
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.ok_count(), 0);
    }

    #[test]
    fn wrong_length_hand_built_digest_never_matches() {
        let dir = TempDir::new("wrong-len");
        dir.write("a.txt", b"abc");
        let entries = vec![ManifestEntry::new(
            ChecksumAlg::Md5,
            sha256_hex(b"abc"),
            "a.txt".into(),
        )];
        let report = verify_manifest(
            dir.path(),
            &entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert_eq!(report.ok_count(), 0);
        assert_eq!(report.results[0].status.tag(), "mismatch");
    }

    #[test]
    fn chief1111_manifest_name_and_tag_round_trip_every_algorithm() {
        let mut names = std::collections::HashSet::new();
        for alg in ChecksumAlg::ALL {
            let name = alg.manifest_name();
            assert!(names.insert(name), "duplicate manifest name {name}");
            assert_eq!(
                ChecksumAlg::from_manifest_name(name),
                Some(alg),
                "{name} must read back as {alg:?}"
            );
            assert!(is_manifest_name(name), "{name}");
            assert!(
                MANIFEST_CANDIDATES.contains(&name),
                "{name} must be probed by find_manifest"
            );
            assert_eq!(ChecksumAlg::from_tag(alg.tag()), Some(alg));
            assert_eq!(ChecksumAlg::from_tag(alg.label()), Some(alg));
        }
        // Common spellings; unknown tags refuse, never guess.
        assert_eq!(
            ChecksumAlg::from_tag(" SHA-512 "),
            Some(ChecksumAlg::Sha512)
        );
        assert_eq!(ChecksumAlg::from_tag("sha-512"), Some(ChecksumAlg::Sha512));
        assert_eq!(
            ChecksumAlg::from_tag("BLAKE2b"),
            Some(ChecksumAlg::Blake2b512)
        );
        assert_eq!(ChecksumAlg::from_tag("b2s"), Some(ChecksumAlg::Blake2s256));
        assert_eq!(ChecksumAlg::from_tag("sfv"), Some(ChecksumAlg::Crc32));
        assert_eq!(ChecksumAlg::from_tag("sha3-256"), None);
        assert_eq!(ChecksumAlg::from_tag(""), None);
        // Strongest-first probe order is preserved with the new
        // BLAKE2s names: SHA-256 before BLAKE2b before BLAKE2s
        // before SHA-224 before the weak names.
        let pos = |name: &str| MANIFEST_CANDIDATES.iter().position(|c| *c == name).unwrap();
        assert!(pos("SHA256SUMS") < pos("B2SUMS"));
        assert!(pos("B2SUMS") < pos("B2SSUMS"));
        assert!(pos("B2SSUMS") < pos("SHA224SUMS"));
        assert!(pos("SHA224SUMS") < pos("MD5SUMS"));
    }

    #[test]
    fn chief1111_create_manifest_every_algorithm_round_trips() {
        for alg in ChecksumAlg::ALL {
            let dir = TempDir::new(&format!("create-{}", alg.tag()));
            dir.write("a.txt", b"abc");
            dir.write("sub/b.bin", &[0u8, 1, 2, 3]);
            dir.write(".hidden", b"h");
            let created =
                create_manifest(dir.path(), alg, &ManifestOptions::default(), &no_cancel())
                    .unwrap_or_else(|e| panic!("create {alg:?}: {e}"));
            assert_eq!(created.algorithm, alg);
            assert_eq!(created.entries, 2);
            assert_eq!(created.skipped, 1, "hidden file counted, not silent");
            assert_eq!(created.path, dir.path().join(alg.manifest_name()));
            // The created manifest is the one find_manifest
            // discovers, and it verifies clean under its own
            // algorithm (BLAKE2 lengths disambiguated by name).
            let found = find_manifest(dir.path()).expect("created manifest discoverable");
            assert_eq!(found, created.path);
            let text = std::fs::read_to_string(&found).unwrap();
            let parse = parse_manifest_named(&text, Some(alg.manifest_name()));
            assert!(parse.errors.is_empty(), "{alg:?}: {:?}", parse.errors);
            assert_eq!(parse.entries.len(), 2);
            assert!(parse.entries.iter().all(|e| e.algorithm == alg));
            let report = verify_manifest(
                dir.path(),
                &parse.entries,
                &VerifyOptions::default(),
                &no_cancel(),
            );
            assert!(report.is_clean(), "{alg:?}: {:?}", report.results);
            assert_eq!(
                report.weak_ok_count(),
                if alg.is_weak() { 2 } else { 0 },
                "{alg:?} weak accounting"
            );
            // Second create refuses and leaves the file untouched.
            let before = std::fs::read(&found).unwrap();
            assert_eq!(
                create_manifest(dir.path(), alg, &ManifestOptions::default(), &no_cancel()),
                Err(ManifestCreateError::AlreadyExists {
                    path: found.clone()
                })
            );
            assert_eq!(std::fs::read(&found).unwrap(), before);
            // Tampering is caught under the created algorithm.
            dir.write("a.txt", b"abd");
            let report = verify_manifest(
                dir.path(),
                &parse.entries,
                &VerifyOptions::default(),
                &no_cancel(),
            );
            assert!(!report.is_clean(), "{alg:?}");
            assert_eq!(report.ok_count(), 1, "{alg:?}");
        }
    }

    #[test]
    fn chief1111_create_manifest_refusals_write_nothing() {
        // Empty folder.
        let dir = TempDir::new("create-empty");
        assert_eq!(
            create_manifest(
                dir.path(),
                ChecksumAlg::Sha512,
                &ManifestOptions::default(),
                &no_cancel()
            ),
            Err(ManifestCreateError::Empty { skipped: 0 })
        );
        assert!(!dir.path().join("SHA512SUMS").exists());
        // Truncated build (file cap) writes no partial manifest.
        let dir = TempDir::new("create-truncated");
        dir.write("a.txt", b"a");
        dir.write("b.txt", b"b");
        let capped = ManifestOptions {
            max_files: 1,
            ..ManifestOptions::default()
        };
        assert!(matches!(
            create_manifest(dir.path(), ChecksumAlg::Blake2s256, &capped, &no_cancel()),
            Err(ManifestCreateError::Truncated { .. })
        ));
        assert!(!dir.path().join("B2SSUMS").exists());
        // A planted symlink at the manifest name is a conflict,
        // never followed or overwritten.
        #[cfg(unix)]
        {
            let dir = TempDir::new("create-symlink");
            dir.write("a.txt", b"a");
            let outside = dir.write("outside.txt", b"keep");
            std::os::unix::fs::symlink(&outside, dir.path().join("MD5SUMS")).unwrap();
            assert!(matches!(
                create_manifest(
                    dir.path(),
                    ChecksumAlg::Md5,
                    &ManifestOptions::default(),
                    &no_cancel()
                ),
                Err(ManifestCreateError::AlreadyExists { .. })
            ));
            assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        }
        // Options algorithm/exclude are replaced by the call's:
        // asking for MD5 in options still writes SHA512SUMS
        // entries, and the manifest itself is not hashed.
        let dir = TempDir::new("create-options");
        dir.write("a.txt", b"abc");
        let created = create_manifest(
            dir.path(),
            ChecksumAlg::Sha512,
            &ManifestOptions {
                algorithm: ChecksumAlg::Md5,
                exclude: Some(dir.path().join("a.txt")),
                ..ManifestOptions::default()
            },
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(created.entries, 1);
        let text = std::fs::read_to_string(&created.path).unwrap();
        assert!(!text.contains("SHA512SUMS"), "{text}");
        assert_eq!(text.split_whitespace().next().unwrap().len(), 128);
    }

    #[test]
    fn chief1111_seeded_create_verify_model() {
        // Deterministic pseudo-random trees: created manifest
        // covers exactly the non-hidden regular files, sorted,
        // and verifies clean; flipping one byte breaks exactly
        // that entry.
        let mut state = 0x1111_2026u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..24 {
            let alg = ChecksumAlg::ALL[(next() % 9) as usize];
            let dir = TempDir::new(&format!("create-seeded-{round}"));
            let files = 1 + (next() % 12) as usize;
            let mut expected: Vec<String> = Vec::new();
            for i in 0..files {
                let rel = if next() % 3 == 0 {
                    format!("d{}/f{i}.bin", next() % 4)
                } else {
                    format!("f{i}.bin")
                };
                if expected.contains(&rel) {
                    continue;
                }
                let len = (next() % 64) as usize;
                let data: Vec<u8> = (0..len).map(|_| (next() % 251) as u8).collect();
                dir.write(&rel, &data);
                expected.push(rel);
            }
            expected.sort();
            let created =
                create_manifest(dir.path(), alg, &ManifestOptions::default(), &no_cancel())
                    .unwrap();
            assert_eq!(created.entries, expected.len(), "round {round} {alg:?}");
            let text = std::fs::read_to_string(&created.path).unwrap();
            let parse = parse_manifest_named(&text, Some(alg.manifest_name()));
            assert!(parse.errors.is_empty(), "round {round}: {:?}", parse.errors);
            let paths: Vec<&str> = parse.entries.iter().map(|e| e.path.as_str()).collect();
            assert_eq!(paths, expected, "round {round} {alg:?}");
            let report = verify_manifest(
                dir.path(),
                &parse.entries,
                &VerifyOptions::default(),
                &no_cancel(),
            );
            assert!(report.is_clean(), "round {round} {alg:?}");
        }
    }

    #[test]
    fn chief1811_create_excludes_root_sibling_manifests() {
        let dir = TempDir::new("create-siblings");
        dir.write("a.txt", b"abc");
        dir.write("SHA512SUMS", b"stale");
        dir.write("md5sums.txt", b"stale");
        dir.write("checksums.sfv", b"stale");
        dir.write("B2SUMS.txt", b"stale");
        // Alternate spelling of the algorithm being created.
        dir.write("sha256sums.txt", b"stale");
        // Content, not whole-folder manifests: a per-file
        // sidecar, a bare SFV, a lookalike, and a nested
        // folder's manifest are all hashed.
        dir.write("a.txt.sha256", b"sidecar");
        dir.write("release.sfv", b"sfv");
        dir.write("SHA256SUMS.bak", b"backup");
        dir.write("sub/SHA512SUMS", b"nested");
        let created = create_manifest(
            dir.path(),
            ChecksumAlg::Sha256,
            &ManifestOptions::default(),
            &no_cancel(),
        )
        .unwrap();
        assert_eq!(created.entries, 5);
        assert_eq!(
            created.excluded_manifests,
            [
                "B2SUMS.txt",
                "SHA512SUMS",
                "checksums.sfv",
                "md5sums.txt",
                "sha256sums.txt"
            ]
        );
        assert_eq!(created.skipped, 5, "excluded counted, not silent");
        let text = std::fs::read_to_string(&created.path).unwrap();
        for name in &created.excluded_manifests {
            assert!(!text.contains(&format!(" *{name}\n")), "{name} in {text}");
        }
        for kept in [
            "a.txt",
            "a.txt.sha256",
            "release.sfv",
            "SHA256SUMS.bak",
            "sub/SHA512SUMS",
        ] {
            assert!(
                text.contains(&format!(" *{kept}\n")),
                "{kept} missing from {text}"
            );
        }
        // Regenerating a sibling no longer invalidates this
        // manifest: it still verifies clean.
        dir.write("SHA512SUMS", b"regenerated");
        let parse = parse_manifest_named(&text, Some("SHA256SUMS"));
        let report = verify_manifest(
            dir.path(),
            &parse.entries,
            &VerifyOptions::default(),
            &no_cancel(),
        );
        assert!(report.is_clean(), "{:?}", report.results);
        // Bare build_manifest still hashes everything by
        // default; the option opts in with the named skip.
        let build = build_manifest(dir.path(), &ManifestOptions::default(), &no_cancel());
        assert!(build.entries.iter().any(|e| e.path == "SHA512SUMS"));
        let build = build_manifest(
            dir.path(),
            &ManifestOptions {
                exclude_root_manifests: true,
                ..ManifestOptions::default()
            },
            &no_cancel(),
        );
        assert!(!build.entries.iter().any(|e| e.path == "SHA512SUMS"));
        assert_eq!(
            build.skipped_by_tag(),
            [("checksum-manifest", 6)],
            "five siblings plus the created SHA256SUMS"
        );
        // A folder of only sibling manifests is Empty, with
        // the exclusions counted.
        let dir = TempDir::new("create-siblings-only");
        dir.write("MD5SUMS", b"stale");
        dir.write("B2SUMS", b"stale");
        assert_eq!(
            create_manifest(
                dir.path(),
                ChecksumAlg::Sha256,
                &ManifestOptions::default(),
                &no_cancel()
            ),
            Err(ManifestCreateError::Empty { skipped: 2 })
        );
        assert!(!dir.path().join("SHA256SUMS").exists());
        // Name classification boundaries.
        for name in [
            "SHA256SUMS",
            "sha512sums.txt",
            "checksums.b2s",
            "CRC32SUMS",
            "checksums.sfv",
        ] {
            assert!(is_root_manifest_name(name), "{name}");
        }
        for name in [
            "a.txt.sha256",
            "release.sfv",
            "SHA256SUMS.bak",
            "notes.txt",
            "sha256.txt",
        ] {
            assert!(!is_root_manifest_name(name), "{name}");
        }
    }
}
