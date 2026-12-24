//! File-content transfer endpoints for the guest-agent
//! protocol (Leap 8): the sender and receiver state machines
//! behind the `FileOffer`/`FileAccept`/`FileChunk`/
//! `FileComplete`/`FileAbort`/`FileStored` kinds in
//! [`crate::guest_agent`].
//!
//! Safety model, both directions:
//! - The receiver writes only into an operator-configured
//!   inbox directory that already exists as a plain directory
//!   (no symlinked component), under the offered *base name*
//!   only — the sender never dictates a path. Bytes land in a
//!   digest-keyed `.crabby-xfer-<sha256hex>.part` file created
//!   `O_EXCL` at mode 0600, beside a `.crabby-xfer-<sha256hex>
//!   .meta` sidecar recording the offered name/size/digest and
//!   whether the partial is active or suspended; the final
//!   name appears only after the exact size and SHA-256
//!   verify, via a hard link that refuses to overwrite an
//!   existing file. Nothing partial is ever visible under the
//!   offered name — a retained partial is visible only as
//!   those two dotfiles in the inbox.
//! - Resume: [`FileReceiver::suspend`] retains the partial so a
//!   later offer of the same digest can continue from the
//!   retained length (the driver answers `FileResume` instead
//!   of `FileAccept`); abort, drop without suspend, and a
//!   failed finish (digest mismatch / incomplete) all delete
//!   the retained state. Resuming stream-rehashes the retained
//!   prefix to rebuild the digest state, so resume costs a
//!   read of the prefix and never skips verification. Retained
//!   state that is corrupt, mismatched, symlinked, or not a
//!   regular file is refused and nothing is deleted — planted
//!   files are never followed or removed. A partial left
//!   `active` by a crashed receiver refuses later begins for
//!   that digest (it may be a live writer); an operator can
//!   remove the two dotfiles to clear it. A zero-size file has
//!   no resume offset; it stores empty as before.
//! - The sender reads only a regular file (symlinks refused),
//!   hashes it streaming before offering, detects the file
//!   changing size under it, and can seek to a resume offset.
//!   Contents are never printed.
//! - SHA-256 is implemented here because this crate is pure
//!   std with no dependencies (the workspace `crabby-core`
//!   copy is not linkable from here); it is pinned by the
//!   standard test vectors below.
//!
//! Honest limits: fixture files and socketpair/socket hosts
//! only — no live guest channel has carried a file yet.

use crate::guest_agent::{check_drag_name, AgentMessage, MAX_CHUNK_BYTES, MAX_FILE_BYTES};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Streaming SHA-256 (FIPS 180-4), pure std.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl std::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // State is not printed: a hasher mid-transfer is not
        // something logs should carry.
        f.debug_struct("Sha256")
            .field("total_len", &self.total_len)
            .finish_non_exhaustive()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append the length without counting it in total_len:
        // feed the 8 length bytes through the block buffer
        // directly (buf_len is 56, so this completes a block).
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            self.state[0],
            self.state[1],
            self.state[2],
            self.state[3],
            self.state[4],
            self.state[5],
            self.state[6],
            self.state[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// One-shot digest, for tests and small payloads.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Lowercase hex of a digest: the retained-state file key.
fn digest_hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `.meta` sidecar record: a small bounded text form,
/// parsed strictly (exact lines, canonical numbers) so a
/// corrupt or hand-edited record is refused, never guessed at.
struct RetainedMeta {
    name: String,
    size: u64,
    sha256_hex: String,
    active: bool,
    received: u64,
}

/// Hard bound on the sidecar: the longest legitimate record
/// (128-byte name, 64-char digest) is well under this.
const MAX_META_BYTES: u64 = 1024;

fn format_meta(name: &str, size: u64, sha256_hex: &str, active: bool, received: u64) -> String {
    format!(
        "crabby-xfer-meta v1\nname={name}\nsize={size}\nsha256={sha256_hex}\nstate={}\nreceived={received}\n",
        if active { "active" } else { "suspended" }
    )
}

fn parse_meta(text: &str) -> Result<RetainedMeta, String> {
    let corrupt = |why: &str| format!("retained transfer meta is corrupt: {why}");
    let lines: Vec<&str> = text.split('\n').collect();
    if lines.len() != 7 || !lines[6].is_empty() {
        return Err(corrupt("wrong line count"));
    }
    if lines[0] != "crabby-xfer-meta v1" {
        return Err(corrupt("bad header"));
    }
    let field = |line: &str, key: &str| -> Result<String, String> {
        line.strip_prefix(key)
            .map(str::to_string)
            .ok_or_else(|| corrupt("missing or out-of-order field"))
    };
    let name = field(lines[1], "name=")?;
    check_drag_name(&name).map_err(|_| corrupt("bad file name"))?;
    let number = |line: &str, key: &str| -> Result<u64, String> {
        let raw = field(line, key)?;
        let value: u64 = raw.parse().map_err(|_| corrupt("bad number"))?;
        if value.to_string() != raw {
            return Err(corrupt("non-canonical number"));
        }
        Ok(value)
    };
    let size = number(lines[2], "size=")?;
    let sha256_hex = field(lines[3], "sha256=")?;
    if sha256_hex.len() != 64
        || !sha256_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(corrupt("bad digest"));
    }
    let active = match field(lines[4], "state=")?.as_str() {
        "active" => true,
        "suspended" => false,
        _ => return Err(corrupt("bad state")),
    };
    let received = number(lines[5], "received=")?;
    if received > size {
        return Err(corrupt("received past size"));
    }
    Ok(RetainedMeta {
        name,
        size,
        sha256_hex,
        active,
        received,
    })
}

/// `symlink_metadata` as an option: `None` only when the path
/// does not exist; other errors are reported, not hidden.
fn stat_optional(path: &Path) -> Result<Option<std::fs::Metadata>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot stat {}: {e}", path.display())),
    }
}

/// Retained state must be a plain regular file: symlinks,
/// fifos, directories, and devices are refused (and, by the
/// callers, left exactly as found).
fn check_regular(path: &Path, meta: &std::fs::Metadata, what: &str) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{what} {} is a symlink; refusing, nothing deleted",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "{what} {} is not a regular file; refusing, nothing deleted",
            path.display()
        ));
    }
    Ok(())
}

/// Whether two stats name the same file (closes the
/// stat-then-open swap race where the platform exposes it).
#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    true
}

/// `(dev, ino)` identity of an open file / a non-symlink path,
/// for proving a path still names the inode this receiver
/// created before publishing or deleting by that path. A
/// swapped-in symlink or foreign regular file has a different
/// identity (or none) and is left exactly as found. Non-Unix
/// has no stable identity in std, so it reports a sentinel
/// and callers keep the pre-existing path-based behaviour.
fn file_identity(file: &File) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata().ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Some((0, 0))
    }
}

fn path_identity(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| !m.file_type().is_symlink())
            .map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Some((0, 0))
    }
}

/// Remove `path` only while it still names `identity`.
fn remove_if_identity(path: &Path, identity: Option<(u64, u64)>) {
    if identity.is_some() && path_identity(path) == identity {
        let _ = std::fs::remove_file(path);
    }
}

/// Create a new file `O_EXCL` at mode 0600: a planted symlink
/// or stale file at the name fails instead of being followed.
fn create_new_0600(path: &Path) -> Result<File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))
}

/// Fresh retained state: partial first, then the `active`
/// sidecar. If the sidecar cannot be created, the just-created
/// partial is removed so no half-state is left behind.
fn create_retained_fresh(
    temp_path: &Path,
    meta_path: &Path,
    name: &str,
    size: u64,
    hex: &str,
) -> Result<File, String> {
    let file = create_new_0600(temp_path)?;
    let written = create_new_0600(meta_path).and_then(|mut meta_file| {
        meta_file
            .write_all(format_meta(name, size, hex, true, 0).as_bytes())
            .and_then(|()| meta_file.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", meta_path.display()))
    });
    match written {
        Ok(()) => Ok(file),
        Err(e) => {
            drop(file);
            let _ = std::fs::remove_file(temp_path);
            Err(e)
        }
    }
}

/// Read and parse the sidecar without following symlinks,
/// bounded to [`MAX_META_BYTES`].
fn read_meta(meta_path: &Path) -> Result<RetainedMeta, String> {
    let stat = std::fs::symlink_metadata(meta_path)
        .map_err(|e| format!("cannot stat retained meta {}: {e}", meta_path.display()))?;
    check_regular(meta_path, &stat, "retained meta")?;
    if stat.len() > MAX_META_BYTES {
        return Err(format!(
            "retained meta {} is {} bytes, over the {MAX_META_BYTES}-byte bound; \
             refusing, nothing deleted",
            meta_path.display(),
            stat.len()
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc_o_nofollow() | libc_o_nonblock());
    }
    let file = options
        .open(meta_path)
        .map_err(|e| format!("cannot open retained meta {}: {e}", meta_path.display()))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot stat retained meta {}: {e}", meta_path.display()))?;
    if !opened.is_file() || opened.len() != stat.len() || !same_file(&stat, &opened) {
        return Err(format!(
            "retained meta {} changed while opening; refusing, nothing deleted",
            meta_path.display()
        ));
    }
    let mut raw = Vec::new();
    file.take(MAX_META_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read retained meta {}: {e}", meta_path.display()))?;
    if raw.len() as u64 > MAX_META_BYTES {
        return Err(format!(
            "retained meta {} grew past the {MAX_META_BYTES}-byte bound; \
             refusing, nothing deleted",
            meta_path.display()
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "retained transfer meta is corrupt: not UTF-8".to_string())?;
    parse_meta(text)
}

/// Replace the sidecar record: refuse a symlinked/non-regular
/// current sidecar, write the new record to a fresh `O_EXCL`
/// temp at 0600, then rename over our own sidecar (rename
/// replaces the name, never a symlink target).
fn rewrite_meta(meta_path: &Path, meta_tmp_path: &Path, contents: &str) -> Result<(), String> {
    let stat = std::fs::symlink_metadata(meta_path)
        .map_err(|e| format!("cannot stat retained meta {}: {e}", meta_path.display()))?;
    check_regular(meta_path, &stat, "retained meta")?;
    // A planted file at the temp name fails O_EXCL and is
    // left alone; only a temp we created is ever removed.
    let mut tmp = create_new_0600(meta_tmp_path)?;
    if let Err(e) = tmp
        .write_all(contents.as_bytes())
        .and_then(|()| tmp.sync_all())
    {
        drop(tmp);
        let _ = std::fs::remove_file(meta_tmp_path);
        return Err(format!("cannot write {}: {e}", meta_tmp_path.display()));
    }
    drop(tmp);
    std::fs::rename(meta_tmp_path, meta_path).map_err(|e| {
        let _ = std::fs::remove_file(meta_tmp_path);
        format!("cannot replace retained meta {}: {e}", meta_path.display())
    })
}

/// The file operations a chunk write needs, abstracted so
/// the partial-write rollback below is testable with a
/// failing fake (a real file that writes partially, then
/// errors, yet still truncates/seeks is not constructible
/// portably — `/dev/full` fails the truncate too).
trait RollbackFile: Write + Seek {
    fn set_len(&mut self, len: u64) -> std::io::Result<()>;
}

impl RollbackFile for File {
    fn set_len(&mut self, len: u64) -> std::io::Result<()> {
        File::set_len(self, len)
    }
}

/// Write all of `data` at the file's current position
/// (which the caller keeps at `received`). On any write
/// failure — including a partial write — roll back to
/// exactly `received` (truncate stray bytes, seek back) so
/// the chunk can be retried cleanly. `Err((write_err, None))`
/// is a clean rollback; `Err((write_err, Some(rollback_err)))`
/// means the on-disk bytes are unproven and the caller must
/// poison the receiver.
fn write_all_rolling_back<F: RollbackFile>(
    file: &mut F,
    received: u64,
    data: &[u8],
) -> Result<(), (std::io::Error, Option<std::io::Error>)> {
    let mut written = 0usize;
    let write_result = loop {
        if written == data.len() {
            break Ok(());
        }
        match file.write(&data[written..]) {
            Ok(0) => {
                break Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "wrote nothing",
                ))
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(e),
        }
    };
    match write_result {
        Ok(()) => Ok(()),
        Err(e) => {
            let rollback = file
                .set_len(received)
                .and_then(|()| file.seek(SeekFrom::Start(received)).map(|_| ()));
            match rollback {
                Ok(()) => Err((e, None)),
                Err(rollback_err) => Err((e, Some(rollback_err))),
            }
        }
    }
}

/// The receiving half of one transfer. See the module docs for
/// the containment and resume rules; `Drop` removes an
/// unfinished partial unless [`FileReceiver::suspend`] retained
/// it for a later resume.
#[derive(Debug)]
pub struct FileReceiver {
    transfer_id: u32,
    name: String,
    size: u64,
    expected_sha256: [u8; 32],
    received: u64,
    /// Bytes already held when this receiver began (the resume
    /// offset to answer with, 0 for a fresh start).
    resumed_from: u64,
    hasher: Sha256,
    final_path: PathBuf,
    temp_path: PathBuf,
    meta_path: PathBuf,
    meta_tmp_path: PathBuf,
    file: Option<File>,
    /// Identities of the partial/sidecar inodes this receiver
    /// owns, pinned at creation/resume (sidecar re-pinned on
    /// every rewrite, which renames a fresh temp over it).
    /// Publish and cleanup act by path, so both re-prove the
    /// path still names our inode first.
    temp_identity: Option<(u64, u64)>,
    meta_identity: Option<(u64, u64)>,
    finished: bool,
    /// Suspended: retained state survives drop.
    retain: bool,
    /// A chunk write failed and rolling the partial back to
    /// `received` also failed, so the bytes on disk no longer
    /// provably match `received`/the hasher. A poisoned
    /// receiver refuses write/finish/suspend and cleans its
    /// retained state up instead of ever publishing or
    /// resuming from unproven bytes.
    poisoned: bool,
}

impl FileReceiver {
    /// Begin receiving into `inbox`, resuming a retained
    /// partial for the same digest when one is suspended
    /// there. Equivalent to [`FileReceiver::begin_with_resume`]
    /// with `allow_resume = true`; check
    /// [`FileReceiver::resumed_from`] for the offset to answer
    /// the offer with.
    pub fn begin(
        inbox: &Path,
        transfer_id: u32,
        name: &str,
        size: u64,
        sha256: [u8; 32],
        max_file_bytes: u64,
    ) -> Result<Self, String> {
        Self::begin_with_resume(inbox, transfer_id, name, size, sha256, max_file_bytes, true)
    }

    /// Begin receiving into `inbox`. Refuses (before creating
    /// or deleting anything) a missing/symlinked inbox, a
    /// non-base name, a size over `max_file_bytes`, and a final
    /// name that already exists — transfers never overwrite.
    ///
    /// Retained state is the digest-keyed `.part`/`.meta`
    /// dotfile pair in the inbox (see module docs). With
    /// `allow_resume`, a valid suspended partial matching this
    /// offer exactly is resumed: the prefix is stream-rehashed
    /// (that read is the resume cost), `received` starts at
    /// the retained length, and chunks append from there. With
    /// `allow_resume = false` (the peer cannot resume) a valid
    /// suspended partial is removed and the transfer starts
    /// fresh. Corrupt, mismatched, symlinked, non-regular, or
    /// half-present retained state is refused with nothing
    /// deleted, either way; an `active` partial (a live writer
    /// or a crashed receiver's leavings) is likewise refused —
    /// a second concurrent receiver for the same digest never
    /// shares the partial.
    pub fn begin_with_resume(
        inbox: &Path,
        transfer_id: u32,
        name: &str,
        size: u64,
        sha256: [u8; 32],
        max_file_bytes: u64,
        allow_resume: bool,
    ) -> Result<Self, String> {
        check_drag_name(name)?;
        if size > max_file_bytes.min(MAX_FILE_BYTES) {
            return Err(format!(
                "file {name:?} size {size} over the {}-byte receive cap",
                max_file_bytes.min(MAX_FILE_BYTES)
            ));
        }
        crate::detection::refuse_symlinked_dir_components(inbox, "file inbox directory")?;
        let meta = std::fs::symlink_metadata(inbox)
            .map_err(|e| format!("cannot stat file inbox {}: {e}", inbox.display()))?;
        if !meta.is_dir() {
            return Err(format!("file inbox {} is not a directory", inbox.display()));
        }
        let final_path = inbox.join(name);
        if std::fs::symlink_metadata(&final_path).is_ok() {
            return Err(format!(
                "{} already exists in the inbox; refusing to overwrite",
                final_path.display()
            ));
        }
        let hex = digest_hex(&sha256);
        let temp_path = inbox.join(format!(".crabby-xfer-{hex}.part"));
        let meta_path = inbox.join(format!(".crabby-xfer-{hex}.meta"));
        let meta_tmp_path = inbox.join(format!(
            ".crabby-xfer-{hex}.meta.tmp-{}-{transfer_id}",
            std::process::id()
        ));
        let part_stat = stat_optional(&temp_path)?;
        let meta_stat = stat_optional(&meta_path)?;
        let fresh = |received: u64, resumed_from: u64, hasher: Sha256, file: File| -> Self {
            Self {
                transfer_id,
                name: name.to_string(),
                size,
                expected_sha256: sha256,
                received,
                resumed_from,
                hasher,
                final_path: final_path.clone(),
                temp_path: temp_path.clone(),
                meta_path: meta_path.clone(),
                meta_tmp_path: meta_tmp_path.clone(),
                temp_identity: file_identity(&file),
                meta_identity: path_identity(&meta_path),
                file: Some(file),
                finished: false,
                retain: false,
                poisoned: false,
            }
        };
        match (part_stat, meta_stat) {
            (None, None) => {
                let file = create_retained_fresh(&temp_path, &meta_path, name, size, &hex)?;
                Ok(fresh(0, 0, Sha256::new(), file))
            }
            (Some(_), None) | (None, Some(_)) => Err(format!(
                "inconsistent retained transfer state in {}: only one of {} / {} exists; \
                 refusing, nothing deleted",
                inbox.display(),
                temp_path.display(),
                meta_path.display()
            )),
            (Some(part_stat), Some(_)) => {
                // Validate everything before deleting or
                // appending to anything: a planted symlink,
                // fifo, or mismatched record must leave every
                // file exactly as found.
                check_regular(&temp_path, &part_stat, "retained partial")?;
                let record = read_meta(&meta_path)?;
                if record.name != name || record.size != size || record.sha256_hex != hex {
                    return Err(format!(
                        "retained transfer state {} does not match this offer \
                         (name/size/digest); refusing, nothing deleted",
                        meta_path.display()
                    ));
                }
                if part_stat.len() > size {
                    return Err(format!(
                        "retained partial {} is {} bytes, past the offered size {size}; \
                         refusing, nothing deleted",
                        temp_path.display(),
                        part_stat.len()
                    ));
                }
                if record.active {
                    return Err(format!(
                        "retained transfer state for {name:?} is active (a live receiver \
                         or a crashed one's leavings); refusing — an operator may remove \
                         {} and {} to clear it",
                        temp_path.display(),
                        meta_path.display()
                    ));
                }
                if record.received != part_stat.len() {
                    return Err(format!(
                        "retained transfer state {} records {} bytes but {} holds {}; \
                         refusing, nothing deleted",
                        meta_path.display(),
                        record.received,
                        temp_path.display(),
                        part_stat.len()
                    ));
                }
                if !allow_resume {
                    // Valid suspended state and the peer cannot
                    // resume: remove it and start fresh.
                    std::fs::remove_file(&temp_path).map_err(|e| {
                        format!(
                            "cannot remove retained partial {}: {e}",
                            temp_path.display()
                        )
                    })?;
                    std::fs::remove_file(&meta_path).map_err(|e| {
                        format!("cannot remove retained meta {}: {e}", meta_path.display())
                    })?;
                    let file = create_retained_fresh(&temp_path, &meta_path, name, size, &hex)?;
                    return Ok(fresh(0, 0, Sha256::new(), file));
                }
                // Resume: open without following symlinks, prove
                // the opened file is the one just stat'ed, then
                // stream-rehash the retained prefix.
                let mut options = std::fs::OpenOptions::new();
                options.read(true).write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.custom_flags(libc_o_nofollow() | libc_o_nonblock());
                }
                let mut file = options.open(&temp_path).map_err(|e| {
                    format!("cannot open retained partial {}: {e}", temp_path.display())
                })?;
                let opened = file.metadata().map_err(|e| {
                    format!("cannot stat retained partial {}: {e}", temp_path.display())
                })?;
                if !opened.is_file()
                    || opened.len() != record.received
                    || !same_file(&part_stat, &opened)
                {
                    return Err(format!(
                        "retained partial {} changed while opening; refusing, \
                         nothing deleted",
                        temp_path.display()
                    ));
                }
                let mut hasher = Sha256::new();
                let mut remaining = record.received;
                let mut buf = vec![0u8; 64 * 1024];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = file.read(&mut buf[..want]).map_err(|e| {
                        format!("cannot read retained partial {}: {e}", temp_path.display())
                    })?;
                    if n == 0 {
                        return Err(format!(
                            "retained partial {} shrank while rehashing; refusing, \
                             nothing deleted",
                            temp_path.display()
                        ));
                    }
                    hasher.update(&buf[..n]);
                    remaining -= n as u64;
                }
                let mut extra = [0u8; 1];
                if file.read(&mut extra).map_err(|e| {
                    format!("cannot read retained partial {}: {e}", temp_path.display())
                })? != 0
                {
                    return Err(format!(
                        "retained partial {} grew while rehashing; refusing, \
                         nothing deleted",
                        temp_path.display()
                    ));
                }
                file.seek(SeekFrom::Start(record.received)).map_err(|e| {
                    format!("cannot seek retained partial {}: {e}", temp_path.display())
                })?;
                let mut receiver = fresh(record.received, record.received, hasher, file);
                // Mark active so a concurrent begin for this
                // digest is refused. On failure the suspended
                // state is retained untouched for a later try.
                if let Err(e) = receiver.rewrite_meta(true) {
                    receiver.retain = true;
                    return Err(e);
                }
                Ok(receiver)
            }
        }
    }

    /// Rewrite the sidecar record for this receiver's current
    /// `received` count and active/suspended state.
    fn rewrite_meta(&mut self, active: bool) -> Result<(), String> {
        rewrite_meta(
            &self.meta_path,
            &self.meta_tmp_path,
            &format_meta(
                &self.name,
                self.size,
                &digest_hex(&self.expected_sha256),
                active,
                self.received,
            ),
        )?;
        // The rewrite renamed a fresh temp over the sidecar:
        // re-pin to the inode now at the meta path.
        self.meta_identity = path_identity(&self.meta_path);
        Ok(())
    }

    /// Retain the partial for a later resume instead of
    /// deleting it: flush the partial, record
    /// `state=suspended received=<n>` in the sidecar, and drop
    /// without cleanup. On error the partial is still retained
    /// (its sidecar may read `active`, which an operator can
    /// clear as the module docs describe) — suspend never
    /// silently deletes received bytes.
    pub fn suspend(mut self) -> Result<(), String> {
        if self.poisoned {
            // Never retain unproven bytes for a later resume.
            self.retain = false;
            self.cleanup_temp();
            return Err(format!(
                "transfer {} is poisoned by an unrecoverable write failure; \
                 partial removed instead of suspended",
                self.transfer_id
            ));
        }
        self.retain = true;
        let flushed = match self.file.as_mut() {
            Some(file) => file
                .flush()
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("cannot flush {}: {e}", self.temp_path.display())),
            None => Err(format!("transfer {} temp file closed", self.transfer_id)),
        };
        self.file = None;
        flushed.and_then(|()| self.rewrite_meta(false))
    }

    pub fn transfer_id(&self) -> u32 {
        self.transfer_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn received(&self) -> u64 {
        self.received
    }

    /// Bytes retained from an earlier suspended transfer when
    /// this receiver began: the `FileResume` offset to answer
    /// with, or 0 for a fresh start (answer `FileAccept`).
    pub fn resumed_from(&self) -> u64 {
        self.resumed_from
    }

    /// Accept the next in-order chunk. Out-of-order, empty,
    /// oversize, and past-the-declared-size chunks are refused
    /// without writing.
    pub fn write_chunk(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        if self.poisoned {
            return Err(format!(
                "transfer {} is poisoned by an unrecoverable write failure; \
                 refusing further chunks",
                self.transfer_id
            ));
        }
        if self.finished {
            return Err(format!("transfer {} already finished", self.transfer_id));
        }
        if data.is_empty() || data.len() > MAX_CHUNK_BYTES {
            return Err(format!(
                "chunk of {} bytes outside the 1..={MAX_CHUNK_BYTES} rule",
                data.len()
            ));
        }
        if offset != self.received {
            return Err(format!(
                "chunk offset {offset} does not continue transfer {} at {}",
                self.transfer_id, self.received
            ));
        }
        let end = self
            .received
            .checked_add(data.len() as u64)
            .filter(|end| *end <= self.size)
            .ok_or_else(|| {
                format!(
                    "chunk ends past transfer {} size {}",
                    self.transfer_id, self.size
                )
            })?;
        let received = self.received;
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| format!("transfer {} temp file closed", self.transfer_id))?;
        if let Err((e, rollback_err)) = write_all_rolling_back(file, received, data) {
            return match rollback_err {
                None => Err(format!(
                    "cannot write {}: {e}; rolled back to {received} bytes",
                    self.temp_path.display()
                )),
                Some(rollback_err) => {
                    self.poisoned = true;
                    Err(format!(
                        "cannot write {}: {e}; rollback to {received} bytes \
                         also failed ({rollback_err}); transfer poisoned",
                        self.temp_path.display()
                    ))
                }
            };
        }
        self.hasher.update(data);
        self.received = end;
        Ok(())
    }

    /// Verify size + digest and publish the final name. On any
    /// failure (incomplete, digest mismatch, overwrite) the
    /// retained partial and sidecar are removed — a poisoned
    /// or short prefix is never kept for another resume — and
    /// nothing is stored under the offered name. On success
    /// the sidecar is removed with the partial.
    pub fn finish(mut self) -> Result<PathBuf, String> {
        let result = self.finish_inner();
        if result.is_err() {
            self.cleanup_temp();
        }
        result
    }

    fn finish_inner(&mut self) -> Result<PathBuf, String> {
        if self.poisoned {
            return Err(format!(
                "transfer {} is poisoned by an unrecoverable write failure; \
                 refusing to publish, partial removed",
                self.transfer_id
            ));
        }
        if self.received != self.size {
            return Err(format!(
                "transfer {} incomplete: {} of {} bytes",
                self.transfer_id, self.received, self.size
            ));
        }
        let digest = self.hasher.clone().finalize();
        if digest != self.expected_sha256 {
            return Err(format!(
                "transfer {} SHA-256 mismatch; file rejected, nothing stored",
                self.transfer_id
            ));
        }
        let mut file = self
            .file
            .take()
            .ok_or_else(|| format!("transfer {} temp file closed", self.transfer_id))?;
        file.flush()
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("cannot flush {}: {e}", self.temp_path.display()))?;
        let temp_identity = file_identity(&file);
        drop(file);
        // The digest was proven over the open handle; publish
        // acts by path. If the partial path no longer names
        // that inode (swapped symlink/foreign file), publishing
        // would store someone else's bytes under the offered
        // name — refuse and retain, deleting nothing by path.
        if temp_identity.is_none() || path_identity(&self.temp_path) != temp_identity {
            self.retain = true;
            return Err(format!(
                "retained partial {} changed before publish; refusing, nothing stored",
                self.temp_path.display()
            ));
        }
        // Publish without overwriting: hard-link fails if the
        // final name appeared since begin(), where rename
        // would silently replace it. Filesystems without hard
        // links fall back to an existence check + rename (the
        // residual race is documented, not hidden).
        match std::fs::hard_link(&self.temp_path, &self.final_path) {
            Ok(()) => {
                // A swap between the identity check and the
                // link could still have linked a foreign inode:
                // prove the final name is our partial before
                // calling it stored. Removing a mismatched
                // final name unlinks only that name; the
                // foreign inode's other names are untouched.
                if path_identity(&self.final_path) != temp_identity {
                    let _ = std::fs::remove_file(&self.final_path);
                    self.retain = true;
                    return Err(format!(
                        "retained partial {} changed during publish; refusing, nothing stored",
                        self.temp_path.display()
                    ));
                }
                remove_if_identity(&self.temp_path, temp_identity);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(format!(
                    "{} already exists in the inbox; refusing to overwrite",
                    self.final_path.display()
                ));
            }
            Err(_) => {
                if std::fs::symlink_metadata(&self.final_path).is_ok() {
                    return Err(format!(
                        "{} already exists in the inbox; refusing to overwrite",
                        self.final_path.display()
                    ));
                }
                std::fs::rename(&self.temp_path, &self.final_path)
                    .map_err(|e| format!("cannot publish {}: {e}", self.final_path.display()))?;
                if path_identity(&self.final_path) != temp_identity {
                    let _ = std::fs::remove_file(&self.final_path);
                    self.retain = true;
                    return Err(format!(
                        "retained partial {} changed during publish; refusing, nothing stored",
                        self.temp_path.display()
                    ));
                }
            }
        }
        self.finished = true;
        // Stored: the sidecar goes with the partial. A removal
        // failure leaves a lone sidecar that refuses later
        // same-digest begins until an operator clears it; the
        // stored file itself is already published.
        remove_if_identity(&self.meta_path, self.meta_identity);
        Ok(self.final_path.clone())
    }

    /// Abandon the transfer: retained partial and sidecar
    /// removed, nothing stored, nothing left to resume.
    pub fn abort(mut self) {
        self.retain = false;
        self.cleanup_temp();
    }

    fn cleanup_temp(&mut self) {
        self.file = None;
        if !self.finished && !self.retain {
            // Only the inodes this receiver created: a path
            // swapped for a foreign file is not ours to delete.
            remove_if_identity(&self.temp_path, self.temp_identity);
            remove_if_identity(&self.meta_path, self.meta_identity);
        }
    }
}

impl Drop for FileReceiver {
    fn drop(&mut self) {
        self.cleanup_temp();
    }
}

/// The sending half of one transfer: a regular file, hashed
/// before the offer is built so the digest in the offer is
/// the digest of the bytes the chunks will carry (a size
/// change mid-hash or mid-send is detected and refused).
#[derive(Debug)]
pub struct FileSender {
    path: PathBuf,
    name: String,
    size: u64,
    sha256: [u8; 32],
    file: File,
    sent: u64,
}

impl FileSender {
    pub fn open(path: &Path, max_file_bytes: u64) -> Result<Self, String> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "{} is a symlink; refusing to send through it",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{} has no usable file name", path.display()))?
            .to_string();
        check_drag_name(&name)?;
        let size = meta.len();
        if size > max_file_bytes.min(MAX_FILE_BYTES) {
            return Err(format!(
                "file {name:?} size {size} over the {}-byte send cap",
                max_file_bytes.min(MAX_FILE_BYTES)
            ));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // O_NOFOLLOW: the symlink check above and the open
            // must agree even if the path is swapped between.
            options.custom_flags(libc_o_nofollow() | libc_o_nonblock());
        }
        let mut file = options
            .open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let opened = file
            .metadata()
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if !opened.is_file() || opened.len() != size || !same_file(&meta, &opened) {
            return Err(format!(
                "{} changed between stat and open; refusing to send",
                path.display()
            ));
        }
        // Hash streaming; read exactly size bytes, then prove
        // EOF so a growing file is caught before the offer.
        let mut hasher = Sha256::new();
        let mut remaining = size;
        let mut buf = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = file
                .read(&mut buf[..want])
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            if n == 0 {
                return Err(format!(
                    "{} shrank while hashing; refusing to send",
                    path.display()
                ));
            }
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        let mut extra = [0u8; 1];
        if file
            .read(&mut extra)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?
            != 0
        {
            return Err(format!(
                "{} grew while hashing; refusing to send",
                path.display()
            ));
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("cannot rewind {}: {e}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            name,
            size,
            sha256: hasher.finalize(),
            file,
            sent: 0,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    pub fn is_exhausted(&self) -> bool {
        self.sent == self.size
    }

    /// Seek to a resume offset: the next chunk continues from
    /// `offset` instead of 0. `offset` must not pass the file
    /// size; `offset == size` leaves the sender exhausted (the
    /// driver answers the resume with `FileComplete` and no
    /// chunks). A file that shrank under the seek is caught by
    /// the next chunk's short-read check, as mid-send.
    pub fn seek_to(&mut self, offset: u64) -> Result<(), String> {
        if offset > self.size {
            return Err(format!(
                "resume offset {offset} past {} size {}",
                self.path.display(),
                self.size
            ));
        }
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("cannot seek {}: {e}", self.path.display()))?;
        self.sent = offset;
        Ok(())
    }

    pub fn offer(&self, transfer_id: u32, guest_to_host: bool) -> AgentMessage {
        AgentMessage::FileOffer {
            transfer_id,
            guest_to_host,
            name: self.name.clone(),
            size: self.size,
            sha256: self.sha256,
        }
    }

    /// Read the next chunk message, or `None` when every byte
    /// has been sent. A short read before the declared size
    /// (file shrank mid-send) is an error, never a silent
    /// truncation the receiver would reject at complete time.
    pub fn next_chunk(&mut self, transfer_id: u32) -> Option<Result<AgentMessage, String>> {
        if self.is_exhausted() {
            return None;
        }
        let want = (self.size - self.sent).min(MAX_CHUNK_BYTES as u64) as usize;
        let mut data = vec![0u8; want];
        let mut filled = 0;
        while filled < want {
            match self.file.read(&mut data[filled..]) {
                Ok(0) => {
                    return Some(Err(format!(
                        "{} shrank mid-send at {} of {} bytes",
                        self.path.display(),
                        self.sent + filled as u64,
                        self.size
                    )));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Some(Err(format!("cannot read {}: {e}", self.path.display())));
                }
            }
        }
        let offset = self.sent;
        self.sent += want as u64;
        Some(Ok(AgentMessage::FileChunk {
            transfer_id,
            offset,
            data,
        }))
    }
}

/// `O_NOFOLLOW` value per platform (this crate has no libc
/// dependency; the constants are stable kernel ABI).
#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o400000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

/// `O_NONBLOCK` value per platform, ORed with `O_NOFOLLOW` at
/// every guarded open above: a fifo swapped in after the
/// pre-open stat must refuse, not block the open forever
/// before the identity re-check can run. A no-op for the
/// regular files these opens require.
#[cfg(unix)]
fn libc_o_nonblock() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o4000
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0x0004
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_standard_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Streaming in awkward pieces equals one-shot, across
        // block boundaries (55/56/64/119/120-byte edges).
        for len in [55usize, 56, 63, 64, 65, 119, 120, 128, 1000] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut hasher = Sha256::new();
            for piece in data.chunks(7) {
                hasher.update(piece);
            }
            assert_eq!(hasher.finalize(), sha256(&data), "len {len}");
        }
        // One million 'a' (FIPS example).
        let mut hasher = Sha256::new();
        for _ in 0..1000 {
            hasher.update(&[b'a'; 1000]);
        }
        assert_eq!(
            hex(&hasher.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-filexfer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn receiver_round_trip_and_no_overwrite() {
        let inbox = temp_dir("recv");
        let data = b"hello transfer".to_vec();
        let mut rx = FileReceiver::begin(
            &inbox,
            1,
            "a.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        // Out-of-order refused without writing.
        assert!(rx.write_chunk(3, b"lo").is_err());
        rx.write_chunk(0, &data[..5]).unwrap();
        rx.write_chunk(5, &data[5..]).unwrap();
        let stored = rx.finish().unwrap();
        assert_eq!(std::fs::read(&stored).unwrap(), data);
        // No temp left behind.
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 1);
        // Second transfer of the same name refused at begin.
        assert!(
            FileReceiver::begin(&inbox, 2, "a.bin", 1, sha256(b"x"), MAX_FILE_BYTES)
                .unwrap_err()
                .contains("refusing to overwrite")
        );
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn receiver_rejects_digest_mismatch_and_abort_cleans_up() {
        let inbox = temp_dir("digest");
        let mut rx =
            FileReceiver::begin(&inbox, 1, "b.bin", 3, sha256(b"abc"), MAX_FILE_BYTES).unwrap();
        rx.write_chunk(0, b"xyz").unwrap();
        assert!(rx.finish().unwrap_err().contains("SHA-256 mismatch"));
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        // Abort mid-transfer removes the temp.
        let mut rx = FileReceiver::begin(
            &inbox,
            2,
            "c.bin",
            10,
            sha256(b"0123456789"),
            MAX_FILE_BYTES,
        )
        .unwrap();
        rx.write_chunk(0, b"0123").unwrap();
        rx.abort();
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        // Incomplete finish refuses and cleans up.
        let mut rx = FileReceiver::begin(
            &inbox,
            3,
            "d.bin",
            10,
            sha256(b"0123456789"),
            MAX_FILE_BYTES,
        )
        .unwrap();
        rx.write_chunk(0, b"0123").unwrap();
        assert!(rx.finish().unwrap_err().contains("incomplete"));
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        // Zero-length file stores empty.
        let rx = FileReceiver::begin(&inbox, 4, "empty", 0, sha256(b""), MAX_FILE_BYTES).unwrap();
        let stored = rx.finish().unwrap();
        assert_eq!(std::fs::read(&stored).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn partial_write_rolls_back_to_received() {
        // Fake file: holds the 5-byte prefix, accepts 3 more
        // bytes, then fails. The rollback must truncate the
        // stray bytes and seek back to `received`, and a
        // retry with the failure cleared lands exactly.
        struct Flaky {
            buf: Vec<u8>,
            pos: usize,
            fail_after: Option<usize>,
        }
        impl Write for Flaky {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                let allowed = match self.fail_after {
                    Some(limit) => limit.saturating_sub(self.pos),
                    None => data.len(),
                };
                if allowed == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::StorageFull,
                        "simulated ENOSPC",
                    ));
                }
                let n = allowed.min(data.len());
                if self.pos + n > self.buf.len() {
                    self.buf.resize(self.pos + n, 0);
                }
                self.buf[self.pos..self.pos + n].copy_from_slice(&data[..n]);
                self.pos += n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Seek for Flaky {
            fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
                self.pos = match from {
                    SeekFrom::Start(n) => n as usize,
                    _ => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "only Start",
                        ))
                    }
                };
                Ok(self.pos as u64)
            }
        }
        impl RollbackFile for Flaky {
            fn set_len(&mut self, len: u64) -> std::io::Result<()> {
                self.buf.truncate(len as usize);
                Ok(())
            }
        }
        let mut file = Flaky {
            buf: b"hello".to_vec(),
            pos: 5,
            fail_after: Some(8),
        };
        let (err, rollback_err) = write_all_rolling_back(&mut file, 5, b" transfer").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
        assert!(rollback_err.is_none(), "rollback must succeed");
        assert_eq!(file.buf, b"hello", "partial bytes truncated away");
        assert_eq!(file.pos, 5, "seeked back to received");
        file.fail_after = None;
        write_all_rolling_back(&mut file, 5, b" transfer").unwrap();
        assert_eq!(file.buf, b"hello transfer");
    }

    #[cfg(unix)]
    #[test]
    fn receiver_poison_refuses_write_finish_and_suspend() {
        // Poison via a failing handle: writes fail and the
        // rollback truncate fails too, so the receiver is
        // poisoned; write/finish refuse and finish cleans up.
        // /dev/full (ENOSPC) where it exists; macOS has no
        // /dev/full, so there a read-only handle fails both
        // the write and the truncate the same way.
        let data = b"hello transfer".to_vec();
        let inbox = temp_dir("poison-finish");
        let mut rx = FileReceiver::begin(
            &inbox,
            1,
            "b.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        rx.write_chunk(0, &data[..5]).unwrap();
        #[cfg(not(target_os = "macos"))]
        let failing = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        #[cfg(target_os = "macos")]
        let failing = std::fs::File::open(&rx.temp_path).unwrap();
        let _real = rx.file.replace(failing).unwrap();
        let err = rx.write_chunk(5, &data[5..]).unwrap_err();
        assert!(err.contains("poisoned"), "{err}");
        assert!(rx.poisoned);
        assert_eq!(rx.received(), 5, "received never advances on failure");
        assert!(rx
            .write_chunk(5, &data[5..])
            .unwrap_err()
            .contains("poisoned"));
        assert!(rx.finish().unwrap_err().contains("poisoned"));
        assert_eq!(
            std::fs::read_dir(&inbox).unwrap().count(),
            0,
            "poisoned finish cleans up partial + sidecar"
        );
        let _ = std::fs::remove_dir_all(&inbox);

        // Poisoned suspend likewise refuses and cleans up
        // instead of retaining unproven bytes for resume
        // (read-only handle: write and truncate both fail).
        let inbox = temp_dir("poison-suspend");
        let mut rx = FileReceiver::begin(
            &inbox,
            1,
            "c.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        rx.write_chunk(0, &data[..5]).unwrap();
        let _real = rx
            .file
            .replace(std::fs::File::open(&rx.temp_path).unwrap())
            .unwrap();
        assert!(rx
            .write_chunk(5, &data[5..])
            .unwrap_err()
            .contains("poisoned"));
        assert!(rx.suspend().unwrap_err().contains("poisoned"));
        assert_eq!(
            std::fs::read_dir(&inbox).unwrap().count(),
            0,
            "poisoned suspend cleans up instead of retaining"
        );
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[cfg(unix)]
    #[test]
    fn receiver_refuses_symlinked_inbox_and_planted_temp() {
        let base = temp_dir("links");
        let real = base.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(FileReceiver::begin(&link, 1, "a.bin", 1, sha256(b"x"), MAX_FILE_BYTES).is_err());
        // Planted symlink at the digest-keyed partial name:
        // refused (half-present retained state), the victim is
        // untouched, and the planted link is left in place.
        let victim = base.join("victim");
        std::fs::write(&victim, b"precious").unwrap();
        let temp = real.join(format!(".crabby-xfer-{}.part", hex(&sha256(b"x"))));
        std::os::unix::fs::symlink(&victim, &temp).unwrap();
        assert!(FileReceiver::begin(&real, 9, "a.bin", 1, sha256(b"x"), MAX_FILE_BYTES).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        assert!(temp.symlink_metadata().unwrap().file_type().is_symlink());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn receiver_publish_and_abort_never_act_on_swapped_partial() {
        let inbox = temp_dir("swap");
        let victim = inbox.join("victim");
        std::fs::write(&victim, b"precious").unwrap();
        // Finish: partial path swapped for a symlink to the
        // victim after the bytes were proven over the handle.
        // Publishing by path would store the victim's inode
        // under the offered name; it must refuse instead and
        // leave link and victim exactly as found.
        let data = b"payload".to_vec();
        let mut rx = FileReceiver::begin(
            &inbox,
            1,
            "a.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        rx.write_chunk(0, &data).unwrap();
        let (part, _meta) = retained_paths(&inbox, &sha256(&data));
        std::fs::remove_file(&part).unwrap();
        std::os::unix::fs::symlink(&victim, &part).unwrap();
        assert!(rx.finish().is_err());
        assert!(!inbox.join("a.bin").exists(), "nothing stored");
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        assert!(part.symlink_metadata().unwrap().file_type().is_symlink());
        // Abort: partial path swapped for a foreign regular
        // file; cleanup deletes only our inode, so the foreign
        // file survives.
        let data2 = b"second".to_vec();
        let rx2 = FileReceiver::begin(
            &inbox,
            2,
            "b.bin",
            data2.len() as u64,
            sha256(&data2),
            MAX_FILE_BYTES,
        )
        .unwrap();
        let (part2, _meta2) = retained_paths(&inbox, &sha256(&data2));
        std::fs::remove_file(&part2).unwrap();
        std::fs::write(&part2, b"foreign").unwrap();
        rx2.abort();
        assert_eq!(std::fs::read(&part2).unwrap(), b"foreign");
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn sender_hashes_chunks_and_refuses_non_regular() {
        let dir = temp_dir("send");
        let path = dir.join("payload.bin");
        let data: Vec<u8> = (0..(MAX_CHUNK_BYTES + 5))
            .map(|i| (i % 253) as u8)
            .collect();
        std::fs::write(&path, &data).unwrap();
        let mut tx = FileSender::open(&path, MAX_FILE_BYTES).unwrap();
        assert_eq!(tx.size(), data.len() as u64);
        match tx.offer(4, true) {
            AgentMessage::FileOffer {
                name,
                size,
                sha256: digest,
                ..
            } => {
                assert_eq!(name, "payload.bin");
                assert_eq!(size, data.len() as u64);
                assert_eq!(digest, sha256(&data));
            }
            other => panic!("expected offer, got {}", other.describe()),
        }
        let mut reassembled = Vec::new();
        while let Some(chunk) = tx.next_chunk(4) {
            match chunk.unwrap() {
                AgentMessage::FileChunk { offset, data, .. } => {
                    assert_eq!(offset, reassembled.len() as u64);
                    reassembled.extend_from_slice(&data);
                }
                other => panic!("expected chunk, got {}", other.describe()),
            }
        }
        assert_eq!(reassembled, data);
        // Oversize cap, directory, and (unix) symlink refused.
        assert!(FileSender::open(&path, 10).is_err());
        assert!(FileSender::open(&dir, MAX_FILE_BYTES).is_err());
        #[cfg(unix)]
        {
            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(FileSender::open(&link, MAX_FILE_BYTES)
                .unwrap_err()
                .contains("symlink"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn retained_paths(inbox: &Path, digest: &[u8; 32]) -> (PathBuf, PathBuf) {
        (
            inbox.join(format!(".crabby-xfer-{}.part", hex(digest))),
            inbox.join(format!(".crabby-xfer-{}.meta", hex(digest))),
        )
    }

    /// Begin, write `prefix` bytes of `data`, suspend.
    fn suspend_partial(inbox: &Path, name: &str, data: &[u8], prefix: usize) {
        let mut rx = FileReceiver::begin(
            inbox,
            1,
            name,
            data.len() as u64,
            sha256(data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        if prefix > 0 {
            rx.write_chunk(0, &data[..prefix]).unwrap();
        }
        rx.suspend().unwrap();
    }

    #[test]
    fn receiver_suspend_then_begin_resumes_and_finish_cleans_sidecar() {
        let inbox = temp_dir("resume");
        let data = b"hello resumed transfer".to_vec();
        suspend_partial(&inbox, "a.bin", &data, 5);
        // Retained partial visible only as the dotfile pair,
        // never under the offered name.
        let (part, meta) = retained_paths(&inbox, &sha256(&data));
        assert!(part.exists() && meta.exists());
        assert!(!inbox.join("a.bin").exists());
        // A fresh begin for the same digest resumes.
        let mut rx = FileReceiver::begin(
            &inbox,
            2,
            "a.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        assert_eq!(rx.resumed_from(), 5);
        assert_eq!(rx.received(), 5);
        // Chunks continue from the resume offset.
        assert!(rx.write_chunk(0, &data[..5]).is_err());
        rx.write_chunk(5, &data[5..]).unwrap();
        let stored = rx.finish().unwrap();
        assert_eq!(std::fs::read(&stored).unwrap(), data);
        // Sidecar and partial gone; only the stored file.
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 1);
        // Full-prefix resume: suspend with every byte held,
        // finish with no further chunks.
        let data2 = b"complete prefix".to_vec();
        suspend_partial(&inbox, "b.bin", &data2, data2.len());
        let rx = FileReceiver::begin(
            &inbox,
            3,
            "b.bin",
            data2.len() as u64,
            sha256(&data2),
            MAX_FILE_BYTES,
        )
        .unwrap();
        assert_eq!(rx.resumed_from(), data2.len() as u64);
        assert_eq!(std::fs::read(rx.finish().unwrap()).unwrap(), data2);
        // Zero-size: suspend/resume stores empty, offset 0.
        suspend_partial(&inbox, "empty", b"", 0);
        let rx = FileReceiver::begin(&inbox, 4, "empty", 0, sha256(b""), MAX_FILE_BYTES).unwrap();
        assert_eq!(rx.resumed_from(), 0);
        assert_eq!(std::fs::read(rx.finish().unwrap()).unwrap().len(), 0);
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 3);
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn receiver_abort_and_digest_mismatch_delete_retained() {
        let inbox = temp_dir("resume-abort");
        let data = b"0123456789".to_vec();
        // Abort after resuming deletes the retained pair.
        suspend_partial(&inbox, "a.bin", &data, 4);
        let rx = FileReceiver::begin(
            &inbox,
            2,
            "a.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        assert_eq!(rx.resumed_from(), 4);
        rx.abort();
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        // A poisoned prefix is caught by the digest at finish
        // and the retained state is deleted, not kept.
        let mut rx = FileReceiver::begin(
            &inbox,
            3,
            "b.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        rx.write_chunk(0, b"XXXX").unwrap();
        rx.suspend().unwrap();
        let mut rx = FileReceiver::begin(
            &inbox,
            4,
            "b.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        rx.write_chunk(4, &data[4..]).unwrap();
        assert!(rx.finish().unwrap_err().contains("SHA-256 mismatch"));
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        // Incomplete finish after resume also deletes retained.
        suspend_partial(&inbox, "c.bin", &data, 4);
        let rx = FileReceiver::begin(
            &inbox,
            5,
            "c.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap();
        assert!(rx.finish().unwrap_err().contains("incomplete"));
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn receiver_allow_resume_false_starts_fresh_and_active_refused() {
        let inbox = temp_dir("resume-off");
        let data = b"fresh start please".to_vec();
        suspend_partial(&inbox, "a.bin", &data, 5);
        // Peer cannot resume: valid suspended state is removed
        // and the transfer starts at 0.
        let mut rx = FileReceiver::begin_with_resume(
            &inbox,
            2,
            "a.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
            false,
        )
        .unwrap();
        assert_eq!(rx.resumed_from(), 0);
        assert_eq!(rx.received(), 0);
        // Concurrent identical-digest receiver refused while
        // this one is active, resume or not.
        assert!(FileReceiver::begin(
            &inbox,
            3,
            "a.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
        )
        .unwrap_err()
        .contains("active"));
        assert!(FileReceiver::begin_with_resume(
            &inbox,
            3,
            "a.bin",
            data.len() as u64,
            sha256(&data),
            MAX_FILE_BYTES,
            false,
        )
        .is_err());
        rx.write_chunk(0, &data).unwrap();
        assert_eq!(std::fs::read(rx.finish().unwrap()).unwrap(), data);
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[cfg(unix)]
    #[test]
    fn receiver_hostile_retained_state_refused_victim_intact() {
        let data = b"hostile retained state".to_vec();
        let digest = sha256(&data);
        // Each case: suspend a real partial, tamper, then begin
        // must refuse and delete nothing.
        let cases = [
            "meta-mismatch",
            "meta-corrupt",
            "symlink-part",
            "symlink-meta",
            "fifo-part",
            "meta-only",
            "part-only",
            "stale-active",
        ];
        for case in cases {
            let inbox = temp_dir(&format!("hostile-{case}"));
            let victim = inbox.join("victim");
            std::fs::write(&victim, b"precious").unwrap();
            suspend_partial(&inbox, "a.bin", &data, 5);
            let (part, meta) = retained_paths(&inbox, &digest);
            match case {
                "meta-mismatch" => {
                    let text = std::fs::read_to_string(&meta).unwrap();
                    std::fs::write(&meta, text.replace("name=a.bin", "name=other.bin")).unwrap();
                }
                "meta-corrupt" => std::fs::write(&meta, b"not a record\n").unwrap(),
                "symlink-part" => {
                    std::fs::remove_file(&part).unwrap();
                    std::os::unix::fs::symlink(&victim, &part).unwrap();
                }
                "symlink-meta" => {
                    std::fs::remove_file(&meta).unwrap();
                    std::os::unix::fs::symlink(&victim, &meta).unwrap();
                }
                "fifo-part" => {
                    std::fs::remove_file(&part).unwrap();
                    let status = std::process::Command::new("mkfifo")
                        .arg(&part)
                        .status()
                        .unwrap();
                    assert!(status.success());
                }
                "meta-only" => std::fs::remove_file(&part).unwrap(),
                "part-only" => std::fs::remove_file(&meta).unwrap(),
                "stale-active" => {
                    let text = std::fs::read_to_string(&meta).unwrap();
                    std::fs::write(&meta, text.replace("state=suspended", "state=active")).unwrap();
                }
                _ => unreachable!(),
            }
            for allow_resume in [true, false] {
                assert!(
                    FileReceiver::begin_with_resume(
                        &inbox,
                        9,
                        "a.bin",
                        data.len() as u64,
                        digest,
                        MAX_FILE_BYTES,
                        allow_resume,
                    )
                    .is_err(),
                    "case {case} allow_resume={allow_resume}"
                );
            }
            // Victim intact, offered name never appeared, and
            // whatever retained files existed still exist.
            assert_eq!(std::fs::read(&victim).unwrap(), b"precious", "case {case}");
            assert!(!inbox.join("a.bin").exists(), "case {case}");
            if case != "meta-only" {
                assert!(part.symlink_metadata().is_ok(), "case {case}");
            }
            if case != "part-only" {
                assert!(meta.symlink_metadata().is_ok(), "case {case}");
            }
            let _ = std::fs::remove_dir_all(&inbox);
        }
    }

    #[test]
    fn sender_seek_to_resume_offset() {
        let dir = temp_dir("send-seek");
        let path = dir.join("payload.bin");
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let mut tx = FileSender::open(&path, MAX_FILE_BYTES).unwrap();
        // Past size refused, position unchanged.
        assert!(tx.seek_to(1001).is_err());
        assert_eq!(tx.sent(), 0);
        // Seek mid-file: chunks are the exact suffix.
        tx.seek_to(400).unwrap();
        assert_eq!(tx.sent(), 400);
        assert!(!tx.is_exhausted());
        let mut suffix = Vec::new();
        while let Some(chunk) = tx.next_chunk(1) {
            match chunk.unwrap() {
                AgentMessage::FileChunk { offset, data, .. } => {
                    assert_eq!(offset, 400 + suffix.len() as u64);
                    suffix.extend_from_slice(&data);
                }
                other => panic!("expected chunk, got {}", other.describe()),
            }
        }
        assert_eq!(suffix, data[400..]);
        assert!(tx.is_exhausted());
        // Seek to exactly size: exhausted, no chunks.
        tx.seek_to(1000).unwrap();
        assert!(tx.is_exhausted());
        assert!(tx.next_chunk(1).is_none());
        // Seek back to 0 restarts the stream.
        tx.seek_to(0).unwrap();
        match tx.next_chunk(1).unwrap().unwrap() {
            AgentMessage::FileChunk {
                offset,
                data: bytes,
                ..
            } => {
                assert_eq!(offset, 0);
                assert_eq!(bytes, data);
            }
            other => panic!("expected chunk, got {}", other.describe()),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
