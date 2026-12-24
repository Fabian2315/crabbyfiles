//! Content-addressed deduplication for snapshot storage.
//!
//! Layout: a job-level chunk store beside its snapshots,
//!
//! ```text
//! <destination>/<job-id>/chunks/<first-2-hex>/<remaining-62-hex>
//! <destination>/<job-id>/snapshots/<snapshot-id>/manifest.txt
//! ```
//!
//! Each backed-up file is split with content-defined chunking
//! (gear-hash rolling boundary, [`CHUNK_MIN_LEN`]..=[`CHUNK_MAX_LEN`],
//! ~64 KiB average), every chunk is stored once under its SHA-256
//! (foundation's audited pure-Rust `crypto::Sha256`, ADR 0002), and
//! the manifest records the ordered chunk references per file.
//! Identical content — unchanged files across snapshots, duplicate
//! files in one snapshot, and the unchanged regions of an edited
//! large file (boundaries resynchronize after an insertion) — is
//! stored once. This replaces the old hard-link incrementals, which
//! only deduplicated whole unchanged files on one filesystem.
//!
//! Backward compatibility: manifests written before dedup have no
//! `chunk` records; those files live plain under the snapshot's
//! `files/` folder and verify/restore exactly as before. A file
//! with chunk records is assembled from the chunk store; the two
//! forms may coexist across (and within) snapshots of one job.
//! Legacy manifests parse and re-serialize byte-identically, so
//! the parent-digest chain is undisturbed.
//!
//! Honest limits:
//! - A snapshot folder alone is no longer self-contained: copying
//!   it without the job's `chunks/` store loses the chunked files'
//!   bytes (verify reports them missing; it never invents data).
//!   Back up / move the whole `<job-id>/` folder.
//! - All-zero chunks are stored and restored as holes: ingest
//!   `set_len`s a zero chunk instead of writing it, and restore
//!   seeks over zero chunks (and zero runs in legacy plain
//!   files) instead of writing them, so a sparse source (VM
//!   image, database file) does not allocate its zero regions
//!   again on restore. The bytes are still read and
//!   hash-verified chunk by chunk; only the writes are skipped.
//!   Whether a hole actually saves allocation is the
//!   filesystem's call (ext4/APFS yes; NTFS needs a sparse flag
//!   std cannot set, tmpfs stores pages either way), and holes
//!   are chunk-granular (16-256 KiB), not extent-exact.
//! - Chunks are not encrypted; `.crabenc` remains the
//!   encryption layer for exports. Leap-29: a chunk whose
//!   bytes compress smaller is stored as a `CRABCK1` container
//!   (own LZ77 token stream, header carries the plain length);
//!   incompressible and all-zero chunks stay plain (zero chunks
//!   sparse). The chunk name is always the SHA-256 of the
//!   *plain* bytes and every reader decodes through
//!   [`read_chunk_plain`], so manifests, bundles and shared
//!   stores keep carrying plain chunk identity; a pre-Leap-29
//!   plain chunk reads exactly as before, and a compressed
//!   chunk read by a pre-Leap-29 reader fails its hash check
//!   closed instead of restoring wrong bytes.
//! - Chunk existence is trusted by size at ingest time (a present
//!   chunk with the right length is reused without re-hashing);
//!   [`crate::verify_snapshot`] re-hashes every chunk, which is
//!   where bit-rot in the store is caught.
//! - Garbage collection is plan-first and never implicit:
//!   [`plan_gc`] reports unreferenced chunks, [`execute_gc`]
//!   re-plans under the per-job inter-process lock ([`crate::lock`],
//!   shared with backup/restore/retention) and deletes only
//!   chunks still unreferenced then, so a chunk a same-job backup
//!   just ingested or is about to reuse can no longer be
//!   collected from under it. Retention pruning a snapshot does
//!   not delete chunks. Planning itself takes no lock and still
//!   refuses on a `.partial-` snapshot.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use foundation::crypto::Sha256;

use crate::lock::JobLock;
use crate::{
    create_unique_temp, ensure_real_dir, hex, invalid, is_lower_sha256_hex, BackupError, BackupJob,
    Result, SnapshotManifest,
};

/// Smallest chunk the boundary search may emit (the final chunk of
/// a file, and a whole small file, may be smaller; an empty file
/// is one zero-length chunk so "chunked" is never ambiguous with
/// a legacy plain file).
pub const CHUNK_MIN_LEN: usize = 16 * 1024;
/// Hard chunk ceiling, also the manifest-format bound: a `chunk`
/// record claiming more than this is rejected on parse.
pub const CHUNK_MAX_LEN: usize = 256 * 1024;
/// Boundary mask: a boundary is taken when the gear hash's low
/// bits are all set, giving a ~64 KiB average chunk.
const CHUNK_MASK: u64 = 0xFFFF;

/// One content-addressed piece of a file, in manifest order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    pub sha256_hex: String,
    pub len: u32,
}

/// Gear table, generated deterministically (splitmix64 of the byte
/// value) so chunk boundaries are stable across runs and builds
/// without embedding a magic table.
const GEAR: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut z = (i as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
};

/// Streaming content-defined chunker: feed bytes, collect whole
/// chunks. The gear hash resets at every boundary, so an insertion
/// only disturbs chunks near the edit before boundaries resync.
struct Chunker {
    current: Vec<u8>,
    hash: u64,
}

impl Chunker {
    fn new() -> Self {
        Self {
            current: Vec::with_capacity(CHUNK_MAX_LEN),
            hash: 0,
        }
    }

    fn feed(&mut self, bytes: &[u8], emit: &mut impl FnMut(Vec<u8>) -> Result<()>) -> Result<()> {
        for &b in bytes {
            self.current.push(b);
            self.hash = (self.hash << 1).wrapping_add(GEAR[b as usize]);
            let len = self.current.len();
            if len >= CHUNK_MAX_LEN
                || (len >= CHUNK_MIN_LEN && self.hash & CHUNK_MASK == CHUNK_MASK)
            {
                emit(std::mem::replace(
                    &mut self.current,
                    Vec::with_capacity(CHUNK_MAX_LEN),
                ))?;
                self.hash = 0;
            }
        }
        Ok(())
    }

    /// Flush the tail. Always emits at least one chunk, so an
    /// empty input yields one zero-length chunk.
    fn finish(mut self, emit: &mut impl FnMut(Vec<u8>) -> Result<()>) -> Result<()> {
        if self.current.is_empty() {
            // Either empty input, or input ended exactly on a
            // boundary: only the former needs the zero chunk, and
            // the caller distinguishes via `emitted`.
            emit(Vec::new())?;
        } else {
            emit(std::mem::take(&mut self.current))?;
        }
        Ok(())
    }
}

/// Split `data` into chunk byte ranges (test/inspection helper;
/// the backup path streams through [`ingest_file`]).
pub fn chunk_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    let mut chunker = Chunker::new();
    let mut ranges = Vec::new();
    let start = std::cell::Cell::new(0usize);
    let mut collect = |chunk: Vec<u8>| -> Result<()> {
        ranges.push((start.get(), start.get() + chunk.len()));
        start.set(start.get() + chunk.len());
        Ok(())
    };
    // Infallible sink.
    let _ = chunker.feed(data, &mut collect);
    if data.is_empty() || start.get() < data.len() {
        let _ = chunker.finish(&mut collect);
    }
    ranges
}

/// Chunk references for in-memory data, without touching a store.
pub fn chunk_refs(data: &[u8]) -> Vec<ChunkRef> {
    chunk_ranges(data)
        .into_iter()
        .map(|(a, b)| ChunkRef {
            sha256_hex: hex(&foundation::crypto::sha256(&data[a..b])),
            len: (b - a) as u32,
        })
        .collect()
}

/// Where a chunk lives in a store. The hash is validated before
/// it ever becomes a path, so a manifest cannot point the store
/// outside itself.
pub fn chunk_path(store: &Path, sha256_hex: &str) -> Result<PathBuf> {
    // Canonical spelling only (proof153): writers emit lowercase
    // hex, so an uppercase/mixed spelling is a second identity
    // for the same chunk and must not alias the canonical path.
    if !is_lower_sha256_hex(sha256_hex) {
        return invalid(format!(
            "chunk hash {sha256_hex:?} is not canonical lowercase 64 hex digits"
        ));
    }
    Ok(store.join(&sha256_hex[..2]).join(&sha256_hex[2..]))
}

/// The chunk store belonging to a snapshot directory
/// (`<job>/snapshots/<id>` -> `<job>/chunks`, or the Leap-20
/// shared store named by the job's `shared-store.txt`
/// marker), if the snapshot sits in the expected layout.
pub fn store_for_snapshot(snapshot_dir: &Path) -> Option<PathBuf> {
    snapshot_dir
        .parent()
        .and_then(|snapshots| snapshots.parent())
        .map(|job_dir| {
            crate::shared_store::shared_store_for_job_dir(job_dir)
                .unwrap_or_else(|| job_dir.join("chunks"))
        })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestStats {
    pub new_chunks: usize,
    pub reused_chunks: usize,
    /// Plain bytes of newly written chunks.
    pub new_bytes: u64,
    pub reused_bytes: u64,
    /// Bytes actually written for new chunks (Leap-29
    /// compression: <= `new_bytes`, equal when nothing
    /// compressed smaller).
    pub stored_new_bytes: u64,
    /// `new_bytes - stored_new_bytes`: what compression saved
    /// on newly written chunks this ingest.
    pub compression_saved_bytes: u64,
}

/// Leap-29 compressed-chunk container magic. A stored chunk
/// file is either the plain bytes (legacy, incompressible, or
/// all-zero sparse) or `CRABCK1\0` + u32-LE plain length + an
/// LZ77 token stream that is strictly smaller than the plain
/// bytes. The file name stays the plain bytes' SHA-256.
pub const CHUNK_CONTAINER_MAGIC: &[u8; 8] = b"CRABCK1\0";
const CHUNK_CONTAINER_HEADER: usize = 12;
/// Below this a container header cannot pay for itself.
const COMPRESS_MIN_LEN: usize = 1024;

/// Encode plain chunk bytes for storage: the container when it
/// is strictly smaller, otherwise the plain bytes unchanged.
/// All-zero chunks stay plain so they can be stored sparse.
pub fn encode_chunk_for_store(chunk: &[u8]) -> Vec<u8> {
    // Oversized input is not a chunk this store can name in a
    // container (plain length is u32 and chunks are bounded by
    // CHUNK_MAX_LEN); return it plain rather than truncating.
    if chunk.len() < COMPRESS_MIN_LEN
        || chunk.len() > CHUNK_MAX_LEN
        || chunk.iter().all(|&b| b == 0)
    {
        return chunk.to_vec();
    }
    let payload = lz_compress(chunk);
    if payload.len() + CHUNK_CONTAINER_HEADER >= chunk.len() {
        return chunk.to_vec();
    }
    let mut out = Vec::with_capacity(CHUNK_CONTAINER_HEADER + payload.len());
    out.extend_from_slice(CHUNK_CONTAINER_MAGIC);
    out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Decode a stored chunk file back to plain bytes, verifying
/// length and SHA-256 against the chunk name. Plain files are
/// recognised by exact length + hash first, so a plain chunk
/// that happens to start with the container magic still reads
/// as itself; anything else must be a well-formed container
/// whose decoded bytes hash to the name. `None` is corrupt.
pub fn decode_stored_chunk(raw: &[u8], sha256_hex: &str, plain_len: u32) -> Option<Vec<u8>> {
    if !is_lower_sha256_hex(sha256_hex) {
        return None;
    }
    if raw.len() == plain_len as usize && hex(&foundation::crypto::sha256(raw)) == sha256_hex {
        return Some(raw.to_vec());
    }
    if raw.len() >= plain_len as usize
        || raw.len() < CHUNK_CONTAINER_HEADER
        || &raw[..8] != CHUNK_CONTAINER_MAGIC
        || u32::from_le_bytes(raw[8..12].try_into().ok()?) != plain_len
    {
        return None;
    }
    let plain = lz_decompress(&raw[CHUNK_CONTAINER_HEADER..], plain_len as usize)?;
    if hex(&foundation::crypto::sha256(&plain)) != sha256_hex {
        return None;
    }
    Some(plain)
}

/// LZ77 token stream: tag < 128 is a literal run of tag+1
/// bytes; tag >= 128 is a match of (tag-128)+4 bytes at the
/// u16-LE offset-1 that follows (offset 1..=65536 back).
fn lz_compress(data: &[u8]) -> Vec<u8> {
    const HASH_BITS: u32 = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    fn hash4(data: &[u8], at: usize) -> usize {
        let v = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
    }
    let mut table = vec![usize::MAX; HASH_SIZE];
    let mut out = Vec::with_capacity(data.len() / 2);
    let mut literal_start = 0usize;
    let mut i = 0usize;
    let flush_literals = |out: &mut Vec<u8>, from: usize, to: usize| {
        let mut at = from;
        while at < to {
            let run = (to - at).min(128);
            out.push((run - 1) as u8);
            out.extend_from_slice(&data[at..at + run]);
            at += run;
        }
    };
    while i + 4 <= data.len() {
        let h = hash4(data, i);
        let candidate = table[h];
        table[h] = i;
        if candidate != usize::MAX
            && candidate < i
            && i - candidate <= 65536
            && data[candidate..candidate + 4] == data[i..i + 4]
        {
            let max_len = (data.len() - i).min(131);
            let mut len = 4usize;
            while len < max_len && data[candidate + len] == data[i + len] {
                len += 1;
            }
            flush_literals(&mut out, literal_start, i);
            out.push((128 + (len - 4)) as u8);
            out.extend_from_slice(&((i - candidate - 1) as u16).to_le_bytes());
            // Index the tail of the match so following matches
            // can anchor inside it.
            let end = i + len;
            let mut j = i + 1;
            while j + 4 <= end.min(data.len()) {
                table[hash4(data, j)] = j;
                j += 1;
            }
            i = end;
            literal_start = i;
        } else {
            i += 1;
        }
    }
    flush_literals(&mut out, literal_start, data.len());
    out
}

fn lz_decompress(payload: &[u8], plain_len: usize) -> Option<Vec<u8>> {
    if plain_len > CHUNK_MAX_LEN {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(plain_len);
    let mut at = 0usize;
    while at < payload.len() {
        let tag = payload[at];
        at += 1;
        if tag < 128 {
            let run = tag as usize + 1;
            if at + run > payload.len() || out.len() + run > plain_len {
                return None;
            }
            out.extend_from_slice(&payload[at..at + run]);
            at += run;
        } else {
            let len = (tag as usize - 128) + 4;
            if at + 2 > payload.len() || out.len() + len > plain_len {
                return None;
            }
            let offset = u16::from_le_bytes(payload[at..at + 2].try_into().ok()?) as usize + 1;
            at += 2;
            if offset > out.len() {
                return None;
            }
            let start = out.len() - offset;
            for k in 0..len {
                let b = out[start + k];
                out.push(b);
            }
        }
    }
    if out.len() != plain_len {
        return None;
    }
    Some(out)
}

/// True when a stored chunk file plausibly holds the named
/// plain chunk without decoding it: a regular non-symlink
/// file that is either exactly the plain length (legacy /
/// incompressible / sparse) or a container header naming the
/// plain length in a strictly smaller file. This is the
/// trust-by-size ingest check; verify re-hashes decoded bytes.
pub fn chunk_present(store: &Path, sha256_hex: &str, plain_len: u32) -> bool {
    let Ok(path) = chunk_path(store, sha256_hex) else {
        return false;
    };
    let Ok(md) = fs::symlink_metadata(&path) else {
        return false;
    };
    if md.file_type().is_symlink() || !md.is_file() {
        return false;
    }
    if md.len() == u64::from(plain_len) {
        return true;
    }
    if md.len() >= u64::from(plain_len) || md.len() < CHUNK_CONTAINER_HEADER as u64 {
        return false;
    }
    let mut header = [0u8; CHUNK_CONTAINER_HEADER];
    fs::File::open(&path)
        .and_then(|mut f| f.read_exact(&mut header))
        .map(|()| {
            &header[..8] == CHUNK_CONTAINER_MAGIC
                && u32::from_le_bytes(header[8..12].try_into().unwrap()) == plain_len
        })
        .unwrap_or(false)
}

/// Read and hash-verify one chunk's plain bytes (decoding a
/// Leap-29 container when present). `None` covers missing,
/// symlinked, malformed and hash-mismatched alike; callers
/// that must distinguish missing from corrupt check
/// existence first (see `assemble_inner`).
pub fn read_chunk_plain(store: &Path, sha256_hex: &str, plain_len: u32) -> Option<Vec<u8>> {
    let path = chunk_path(store, sha256_hex).ok()?;
    let md = fs::symlink_metadata(&path).ok()?;
    if md.file_type().is_symlink() || !md.is_file() || md.len() > u64::from(plain_len) {
        return None;
    }
    let raw = fs::read(&path).ok()?;
    decode_stored_chunk(&raw, sha256_hex, plain_len)
}

/// Store one chunk if absent, compressing when smaller.
/// A present chunk must pass [`chunk_present`]; anything else
/// is a corrupt store and is reported, never silently
/// overwritten (overwriting could mask the corruption verify
/// should catch). Returns (newly written, stored byte count).
pub fn store_chunk_plain(store: &Path, chunk: &[u8], sha256_hex: &str) -> Result<(bool, u64)> {
    let path = chunk_path(store, sha256_hex)?;
    match fs::symlink_metadata(&path) {
        Ok(md) => {
            if !chunk_present(store, sha256_hex, chunk.len() as u32) {
                return invalid(format!(
                    "chunk store corrupt: {} exists ({} bytes) but is not a plain or compressed {}-byte chunk",
                    path.display(),
                    md.len(),
                    chunk.len()
                ));
            }
            return Ok((false, md.len()));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let encoded = encode_chunk_for_store(chunk);
    let stored_len = encoded.len() as u64;
    let fanout = path.parent().expect("chunk path has a fanout parent");
    if let Some(store_parent) = fanout.parent() {
        ensure_real_dir(store_parent)?;
    }
    ensure_real_dir(fanout)?;
    // Write-then-rename in the same directory: a crash leaves a
    // `.tmp-` file (reported by GC planning, never deleted by it),
    // never a truncated chunk under its final hash name. The
    // temp is create_new (see create_unique_temp): a planted
    // symlink at a guessed name is never followed.
    let (temp, mut f) = create_unique_temp(fanout, &format!("tmp-{sha256_hex}"))?;
    {
        if chunk.iter().all(|&b| b == 0) {
            // Zero chunk as a hole (see crate docs): same length,
            // same bytes on read, no allocation where the
            // filesystem supports sparse files.
            f.set_len(chunk.len() as u64)?;
        } else {
            f.write_all(&encoded)?;
        }
        f.sync_all()?;
    }
    match fs::rename(&temp, &path) {
        Ok(()) => Ok((true, stored_len)),
        Err(e) => {
            let _ = fs::remove_file(&temp);
            // Lost a race with a concurrent ingest of the same
            // chunk: the winner's bytes are the same content.
            if chunk_present(store, sha256_hex, chunk.len() as u32) {
                let len = fs::symlink_metadata(&path).map(|md| md.len()).unwrap_or(0);
                Ok((false, len))
            } else {
                Err(e.into())
            }
        }
    }
}

/// Chunk a source file into the store, returning its ordered
/// chunk references, total size, whole-file SHA-256 and what was
/// newly written vs reused. The caller compares size/hash with
/// its scan record, so a source that changed mid-backup is an
/// error, not a silently different snapshot.
pub fn ingest_file(
    store: &Path,
    source: &Path,
) -> Result<(Vec<ChunkRef>, u64, String, IngestStats)> {
    let mut file = fs::File::open(source)?;
    let mut chunker = Chunker::new();
    let mut refs = Vec::new();
    let mut stats = IngestStats::default();
    let mut file_hasher = Sha256::new();
    let mut total = 0u64;
    let emitted_bytes = std::cell::Cell::new(0u64);
    let mut sink = |chunk: Vec<u8>| -> Result<()> {
        let hash = hex(&foundation::crypto::sha256(&chunk));
        let (is_new, stored_len) = store_chunk_plain(store, &chunk, &hash)?;
        if is_new {
            stats.new_chunks += 1;
            stats.new_bytes += chunk.len() as u64;
            stats.stored_new_bytes += stored_len;
            stats.compression_saved_bytes += (chunk.len() as u64).saturating_sub(stored_len);
        } else {
            stats.reused_chunks += 1;
            stats.reused_bytes += chunk.len() as u64;
        }
        emitted_bytes.set(emitted_bytes.get() + chunk.len() as u64);
        refs.push(ChunkRef {
            sha256_hex: hash,
            len: chunk.len() as u32,
        });
        Ok(())
    };
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        file_hasher.update(&buf[..n]);
        total += n as u64;
        chunker.feed(&buf[..n], &mut sink)?;
    }
    if total == 0 || emitted_bytes.get() < total {
        chunker.finish(&mut sink)?;
    }
    Ok((refs, total, hex(&file_hasher.finalize()), stats))
}

/// True when every referenced chunk is present (plain or
/// Leap-29 compressed). Lets an unchanged file reuse the
/// previous manifest's references without re-reading the
/// source; a missing chunk falls back to ingest, which
/// re-creates it from the source (self-healing).
pub fn chunks_present(store: &Path, refs: &[ChunkRef]) -> bool {
    refs.iter()
        .all(|r| chunk_present(store, &r.sha256_hex, r.len))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkFault {
    Missing,
    Corrupt,
}

/// Read and hash-verify every chunk in order, streaming the bytes
/// to `out` when given. Returns total size and whole-file
/// SHA-256; the caller compares those with the manifest record.
/// A chunk whose bytes do not hash to its name is `Corrupt`
/// (bit-rot or tampering), an absent one is `Missing`.
pub fn assemble_chunks(
    store: &Path,
    refs: &[ChunkRef],
    mut out: Option<&mut dyn Write>,
) -> std::result::Result<(u64, String), ChunkFault> {
    let (total, hash, _) = assemble_inner(store, refs, &mut |bytes| match out.as_deref_mut() {
        Some(w) => w
            .write_all(bytes)
            .map(|()| 0)
            .map_err(|_| ChunkFault::Corrupt),
        None => Ok(0),
    })?;
    Ok((total, hash))
}

/// Like [`assemble_chunks`], but writing to a fresh file with
/// all-zero chunks seek-skipped as holes instead of written
/// (see crate docs). `out` must be empty and positioned at 0;
/// its length is set to the assembled total so a trailing zero
/// chunk still lands at full size. Returns total size,
/// whole-file SHA-256, and the hole bytes skipped. Every chunk
/// is still read and hash-verified exactly as in
/// [`assemble_chunks`] — a corrupt zero chunk (non-zero bytes
/// under a zero chunk's hash) is refused, never skipped.
pub fn assemble_chunks_sparse(
    store: &Path,
    refs: &[ChunkRef],
    out: &mut fs::File,
) -> std::result::Result<(u64, String, u64), ChunkFault> {
    let (total, hash, holes) = assemble_inner(store, refs, &mut |bytes| {
        if !bytes.is_empty() && bytes.iter().all(|&b| b == 0) {
            out.seek(SeekFrom::Current(bytes.len() as i64))
                .map_err(|_| ChunkFault::Corrupt)?;
            Ok(bytes.len() as u64)
        } else {
            out.write_all(bytes).map_err(|_| ChunkFault::Corrupt)?;
            Ok(0)
        }
    })?;
    out.set_len(total).map_err(|_| ChunkFault::Corrupt)?;
    Ok((total, hash, holes))
}

/// Shared assembly: verify each chunk, hand its bytes to `sink`,
/// sum the hole bytes the sink reports skipping.
fn assemble_inner(
    store: &Path,
    refs: &[ChunkRef],
    sink: &mut dyn FnMut(&[u8]) -> std::result::Result<u64, ChunkFault>,
) -> std::result::Result<(u64, String, u64), ChunkFault> {
    let mut file_hasher = Sha256::new();
    let mut total = 0u64;
    let mut holes = 0u64;
    for r in refs {
        // A reference over the format maximum is corrupt by
        // construction, whatever is (or is not) on disk.
        if r.len as usize > CHUNK_MAX_LEN {
            return Err(ChunkFault::Corrupt);
        }
        let path = chunk_path(store, &r.sha256_hex).map_err(|_| ChunkFault::Corrupt)?;
        // Leap-29: decode plain or compressed container; the
        // decoded bytes must hash to the chunk name either way.
        let bytes = match read_chunk_plain(store, &r.sha256_hex, r.len) {
            Some(b) => b,
            None => {
                return Err(match fs::symlink_metadata(&path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => ChunkFault::Missing,
                    _ => ChunkFault::Corrupt,
                });
            }
        };
        file_hasher.update(&bytes);
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or(ChunkFault::Corrupt)?;
        holes = holes
            .checked_add(sink(&bytes)?)
            .ok_or(ChunkFault::Corrupt)?;
    }
    Ok((total, hex(&file_hasher.finalize()), holes))
}

// ---------------------------------------------------------------- GC

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcChunk {
    pub sha256_hex: String,
    pub len: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcPlan {
    pub job_id: String,
    /// Job directory the plan was computed against; execute
    /// refuses a plan made for a different destination that
    /// happens to reuse the same job id.
    pub job_dir: PathBuf,
    pub snapshots_scanned: usize,
    /// Distinct chunks referenced by at least one manifest.
    pub referenced_chunks: usize,
    /// Referenced chunks absent from the store (damage; GC
    /// cannot fix this and never hides it).
    pub missing_referenced: Vec<String>,
    /// On-disk chunks no manifest references: the only deletion
    /// candidates, sorted by hash.
    pub unreferenced: Vec<GcChunk>,
    pub reclaimable_bytes: u64,
    /// Store entries that are not well-formed chunk files
    /// (`.tmp-` leftovers, symlinks, bad names). Reported only;
    /// GC never deletes what it cannot identify.
    pub invalid_entries: Vec<String>,
}

impl GcPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} snapshot(s) scanned, {} referenced chunk(s), {} unreferenced ({} reclaimable), {} missing referenced, {} unrecognized store entr{}",
            self.snapshots_scanned,
            self.referenced_chunks,
            self.unreferenced.len(),
            crate::human_bytes(self.reclaimable_bytes),
            self.missing_referenced.len(),
            self.invalid_entries.len(),
            if self.invalid_entries.len() == 1 { "y" } else { "ies" }
        )
    }
}

/// Referenced chunk hashes across every snapshot manifest of the
/// job, failing closed: a `.partial-` snapshot (backup running or
/// interrupted), a symlinked/non-directory entry, or a snapshot
/// whose manifest is missing/unparseable makes the referenced
/// set unknowable, so GC planning refuses rather than guess.
pub(crate) fn referenced_chunks(job: &BackupJob) -> Result<(usize, BTreeSet<String>)> {
    let snapshots_dir = job.snapshots_dir();
    let mut referenced = BTreeSet::new();
    let mut scanned = 0usize;
    let entries = match fs::read_dir(&snapshots_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, referenced)),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".partial-") {
            return invalid(format!(
                "chunk GC refused: partial snapshot {name:?} present (backup running or interrupted); finish or remove it first"
            ));
        }
        let dir = entry.path();
        if fs::symlink_metadata(&dir)
            .map(|md| md.file_type().is_symlink() || !md.is_dir())
            .unwrap_or(true)
        {
            return invalid(format!(
                "chunk GC refused: unexpected entry {name:?} in snapshots folder"
            ));
        }
        let text = crate::read_manifest_text(&dir).map_err(|e| {
            BackupError::Invalid(format!(
                "chunk GC refused: snapshot {name:?} manifest unreadable ({e}); referenced chunks unknowable"
            ))
        })?;
        let manifest = SnapshotManifest::from_text(&text).map_err(|e| {
            BackupError::Invalid(format!(
                "chunk GC refused: snapshot {name:?} manifest unparseable ({e}); referenced chunks unknowable"
            ))
        })?;
        scanned += 1;
        for f in &manifest.files {
            for c in &f.chunks {
                referenced.insert(c.sha256_hex.clone());
            }
        }
    }
    Ok((scanned, referenced))
}

/// On-disk chunks as hash -> length, plus unrecognized entries.
pub(crate) fn store_chunks(store: &Path) -> Result<(BTreeMap<String, u64>, Vec<String>)> {
    let mut chunks = BTreeMap::new();
    let mut invalid_entries = Vec::new();
    let fanouts = match fs::read_dir(store) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((chunks, invalid_entries)),
        Err(e) => return Err(e.into()),
    };
    for fanout in fanouts {
        let fanout = fanout?;
        let fan_name = fanout.file_name().to_string_lossy().into_owned();
        let fan_path = fanout.path();
        // Canonical lowercase only: an uppercase fanout/name is
        // invalid store content, never folded onto the chunk
        // identity the writers emit (proof153).
        let fan_ok = fan_name.len() == 2
            && fan_name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && fs::symlink_metadata(&fan_path)
                .map(|md| md.is_dir() && !md.file_type().is_symlink())
                .unwrap_or(false);
        if !fan_ok {
            invalid_entries.push(fan_name);
            continue;
        }
        for entry in fs::read_dir(&fan_path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let hash = format!("{fan_name}{name}");
            let md = fs::symlink_metadata(entry.path());
            let ok = name.len() == 62
                && name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && is_lower_sha256_hex(&hash)
                && md
                    .as_ref()
                    .map(|m| m.is_file() && !m.file_type().is_symlink())
                    .unwrap_or(false);
            if ok {
                chunks.insert(hash, md.map(|m| m.len()).unwrap_or(0));
            } else {
                invalid_entries.push(format!("{fan_name}/{name}"));
            }
        }
    }
    invalid_entries.sort();
    Ok((chunks, invalid_entries))
}

/// Plan chunk garbage collection for a job. Deletes nothing.
/// Leap-20: a job repointed at a shared store refuses — its
/// unreferenced set is not the store's, and collecting from
/// one job's references would delete other jobs' chunks.
pub fn plan_gc(job: &BackupJob) -> Result<GcPlan> {
    if let Some(shared) = crate::shared_store::shared_store_for_job_dir(&job.job_dir()) {
        return invalid(format!(
            "chunk GC refused for job {}: it uses shared store {}; collecting a shared store needs every job's references",
            job.id,
            shared.display()
        ));
    }
    let (scanned, referenced) = referenced_chunks(job)?;
    let (on_disk, invalid_entries) = store_chunks(&job.chunk_store_dir())?;
    let missing_referenced: Vec<String> = referenced
        .iter()
        .filter(|h| !on_disk.contains_key(*h))
        .cloned()
        .collect();
    let unreferenced: Vec<GcChunk> = on_disk
        .iter()
        .filter(|(h, _)| !referenced.contains(*h))
        .map(|(h, len)| GcChunk {
            sha256_hex: h.clone(),
            len: *len,
        })
        .collect();
    Ok(GcPlan {
        job_id: job.id.clone(),
        job_dir: job.job_dir(),
        snapshots_scanned: scanned,
        referenced_chunks: referenced.len(),
        missing_referenced,
        reclaimable_bytes: unreferenced.iter().map(|c| c.len).sum(),
        unreferenced,
        invalid_entries,
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub deleted_chunks: usize,
    pub reclaimed_bytes: u64,
    /// Planned candidates kept because a fresh plan found them
    /// referenced again (or already gone).
    pub kept_chunks: usize,
}

/// Execute a previously computed plan. Takes the per-job lock
/// first (refusing, deleting nothing, while a backup/restore/
/// retention of this job holds it), then re-plans against the
/// current manifests and deletes only the intersection — a chunk
/// that became referenced since planning (a new snapshot) is
/// kept, and no cooperating process can ingest/reuse a candidate
/// between the fresh plan and the deletions. Every deletion
/// revalidates the path inside the store and that the entry is
/// still the regular file the fresh plan saw. Never deletes
/// unrecognized store entries.
pub fn execute_gc(job: &BackupJob, plan: &GcPlan) -> Result<GcReport> {
    if plan.job_id != job.id || plan.job_dir != job.job_dir() {
        return invalid(format!(
            "chunk GC refused: plan is for job {:?} at {}, not {:?} at {}",
            plan.job_id,
            plan.job_dir.display(),
            job.id,
            job.job_dir().display()
        ));
    }
    let _job_lock = JobLock::acquire_for_job(job, "gc-execute")?;
    let fresh = plan_gc(job)?;
    let fresh_unreferenced: BTreeMap<&str, u64> = fresh
        .unreferenced
        .iter()
        .map(|c| (c.sha256_hex.as_str(), c.len))
        .collect();
    let store = job.chunk_store_dir();
    let mut report = GcReport::default();
    for candidate in &plan.unreferenced {
        let Some(&len) = fresh_unreferenced.get(candidate.sha256_hex.as_str()) else {
            report.kept_chunks += 1;
            continue;
        };
        let path = chunk_path(&store, &candidate.sha256_hex)?;
        match fs::symlink_metadata(&path) {
            Ok(md) if md.is_file() && !md.file_type().is_symlink() && md.len() == len => {
                fs::remove_file(&path)?;
                report.deleted_chunks += 1;
                report.reclaimed_bytes += len;
            }
            // Changed since the fresh plan: keep it, say so.
            _ => report.kept_chunks += 1,
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{run_backup, verify_snapshot};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-dedup-test-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Deterministic pseudo-random bytes (xorshift), so chunk
    /// boundaries land like real data, not like repeated text.
    fn sample_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect()
    }

    #[test]
    fn chunking_bounds_and_empty_file() {
        assert_eq!(chunk_ranges(b""), vec![(0, 0)]);
        assert_eq!(chunk_refs(b"").len(), 1);
        assert_eq!(chunk_refs(b"")[0].len, 0);
        let data = sample_bytes(2 * 1024 * 1024, 42);
        let ranges = chunk_ranges(&data);
        assert!(ranges.len() > 4, "2 MiB should split: {}", ranges.len());
        for (i, (a, b)) in ranges.iter().enumerate() {
            assert!(b - a <= CHUNK_MAX_LEN, "chunk {i} over max");
            if i + 1 < ranges.len() {
                assert!(b - a >= CHUNK_MIN_LEN, "chunk {i} under min");
            }
            if i > 0 {
                assert_eq!(*a, ranges[i - 1].1, "ranges contiguous");
            }
        }
        assert_eq!(ranges.last().unwrap().1, data.len());
        // Deterministic: same bytes, same boundaries.
        assert_eq!(ranges, chunk_ranges(&data));
    }

    #[test]
    fn insertion_resynchronizes_boundaries() {
        let data = sample_bytes(1024 * 1024, 7);
        let before: BTreeSet<String> = chunk_refs(&data)
            .into_iter()
            .map(|c| c.sha256_hex)
            .collect();
        // Insert 100 bytes near the front: fixed-size chunking
        // would shift every later boundary and dedup nothing.
        let mut edited = data[..1000].to_vec();
        edited.extend_from_slice(&sample_bytes(100, 99));
        edited.extend_from_slice(&data[1000..]);
        let after = chunk_refs(&edited);
        let shared = after
            .iter()
            .filter(|c| before.contains(&c.sha256_hex))
            .count();
        assert!(
            shared * 2 > after.len(),
            "most chunks should survive an insertion: {shared}/{}",
            after.len()
        );
    }

    #[test]
    fn ingest_reuses_and_assemble_verifies() {
        let tmp = TempDir::new("ingest");
        let store = tmp.path().join("chunks");
        let src = tmp.path().join("big.bin");
        let data = sample_bytes(500 * 1024, 3);
        fs::write(&src, &data).unwrap();
        let (refs, size, hash, stats) = ingest_file(&store, &src).unwrap();
        assert_eq!(size, data.len() as u64);
        assert_eq!(hash, hex(&foundation::crypto::sha256(&data)));
        assert_eq!(stats.new_bytes, data.len() as u64);
        assert_eq!(stats.reused_bytes, 0);
        assert!(chunks_present(&store, &refs));

        // Second ingest of identical content writes nothing.
        let (refs2, _, _, stats2) = ingest_file(&store, &src).unwrap();
        assert_eq!(refs, refs2);
        assert_eq!(stats2.new_chunks, 0);
        assert_eq!(stats2.reused_bytes, data.len() as u64);

        let mut out = Vec::new();
        let (size, hash) = assemble_chunks(&store, &refs, Some(&mut out)).unwrap();
        assert_eq!(out, data);
        assert_eq!(size, data.len() as u64);
        assert_eq!(hash, hex(&foundation::crypto::sha256(&data)));

        // Corrupt one chunk in place: assembly must refuse.
        let victim = chunk_path(&store, &refs[0].sha256_hex).unwrap();
        let mut bytes = fs::read(&victim).unwrap();
        bytes[0] ^= 0xFF;
        fs::write(&victim, &bytes).unwrap();
        assert_eq!(
            assemble_chunks(&store, &refs, None),
            Err(ChunkFault::Corrupt)
        );
        // Missing chunk is reported as missing, not corrupt.
        fs::remove_file(&victim).unwrap();
        assert_eq!(
            assemble_chunks(&store, &refs, None),
            Err(ChunkFault::Missing)
        );
        assert!(!chunks_present(&store, &refs));
    }

    fn job_fixture(tag: &str) -> (TempDir, BackupJob, PathBuf) {
        let tmp = TempDir::new(tag);
        let src = tmp.path().join("docs");
        fs::create_dir_all(&src).unwrap();
        let job = BackupJob::new("Docs", vec![src.clone()], tmp.path().join("backups"));
        (tmp, job, src)
    }

    #[test]
    fn duplicate_and_unchanged_content_stored_once() {
        let (_tmp, job, src) = job_fixture("stored-once");
        let data = sample_bytes(300 * 1024, 5);
        fs::write(src.join("a.bin"), &data).unwrap();
        fs::write(src.join("copy-of-a.bin"), &data).unwrap();
        let first = run_backup(&job, 1_765_000_000).unwrap();
        // Two identical 300 KiB files: stored once.
        assert_eq!(first.new_chunk_bytes, data.len() as u64);
        assert_eq!(first.reused_chunk_bytes, data.len() as u64);
        assert_eq!(first.fully_deduped_files, 1);
        assert!(verify_snapshot(&first.snapshot_dir).unwrap().is_healthy());

        // Unchanged second run writes no new chunks at all.
        let second = run_backup(&job, 1_765_086_400).unwrap();
        assert_eq!(second.new_chunks, 0);
        assert_eq!(second.copied_files, 0);
        assert_eq!(second.fully_deduped_files, 2);
        assert!(verify_snapshot(&second.snapshot_dir).unwrap().is_healthy());

        // Small edit to one copy: only nearby chunks are new.
        let mut edited = data.clone();
        edited[150_000] ^= 0xFF;
        fs::write(src.join("a.bin"), &edited).unwrap();
        let third = run_backup(&job, 1_765_172_800).unwrap();
        assert!(third.new_chunk_bytes > 0);
        assert!(
            third.new_chunk_bytes <= CHUNK_MAX_LEN as u64,
            "one-byte edit rewrote {} bytes",
            third.new_chunk_bytes
        );
        assert!(verify_snapshot(&third.snapshot_dir).unwrap().is_healthy());
    }

    #[test]
    fn gc_plan_then_execute_and_fail_closed() {
        let (_tmp, job, src) = job_fixture("gc");
        fs::write(src.join("a.txt"), "alpha").unwrap();
        let first = run_backup(&job, 1_765_000_000).unwrap();
        fs::write(src.join("a.txt"), "alpha changed").unwrap();
        let _second = run_backup(&job, 1_765_086_400).unwrap();

        // Both snapshots present: every chunk referenced.
        let plan = plan_gc(&job).unwrap();
        assert_eq!(plan.snapshots_scanned, 2);
        assert!(plan.unreferenced.is_empty(), "{}", plan.summary());
        assert!(plan.missing_referenced.is_empty());

        // Prune the first snapshot by hand (retention's job):
        // its unique chunk becomes collectable, plan-first.
        fs::remove_dir_all(&first.snapshot_dir).unwrap();
        let plan = plan_gc(&job).unwrap();
        assert_eq!(plan.unreferenced.len(), 1, "{}", plan.summary());
        assert_eq!(plan.reclaimable_bytes, 5);
        // Planning deleted nothing.
        let orphan = chunk_path(&job.chunk_store_dir(), &plan.unreferenced[0].sha256_hex).unwrap();
        assert!(orphan.exists());
        let report = execute_gc(&job, &plan).unwrap();
        assert_eq!(report.deleted_chunks, 1);
        assert_eq!(report.reclaimed_bytes, 5);
        assert!(!orphan.exists());

        // A stale plan cannot delete a chunk referenced again:
        // plan an orphan, then back up content that reuses it.
        fs::write(src.join("a.txt"), "alpha").unwrap();
        let _third = run_backup(&job, 1_765_172_800).unwrap();
        fs::write(src.join("a.txt"), "something else").unwrap();
        let _fourth = run_backup(&job, 1_765_259_200).unwrap();
        // Remove the snapshots referencing "alpha"/"alpha changed"
        // is complex; instead directly test the intersection rule
        // with a hand-made orphan chunk.
        let orphan_data = b"orphan bytes";
        let orphan_hash = hex(&foundation::crypto::sha256(orphan_data));
        let orphan_path = chunk_path(&job.chunk_store_dir(), &orphan_hash).unwrap();
        fs::create_dir_all(orphan_path.parent().unwrap()).unwrap();
        fs::write(&orphan_path, orphan_data).unwrap();
        // An unrecognized entry is reported, never deleted.
        fs::write(job.chunk_store_dir().join("README"), "hi").unwrap();
        let plan = plan_gc(&job).unwrap();
        assert!(plan
            .unreferenced
            .iter()
            .any(|c| c.sha256_hex == orphan_hash));
        assert_eq!(plan.invalid_entries, vec!["README".to_string()]);
        // Now the orphan becomes referenced by a new backup.
        fs::write(src.join("a.txt"), orphan_data).unwrap();
        let _fifth = run_backup(&job, 1_765_345_600).unwrap();
        let report = execute_gc(&job, &plan).unwrap();
        assert!(orphan_path.exists(), "re-referenced chunk kept");
        assert!(report.kept_chunks >= 1);
        assert!(job.chunk_store_dir().join("README").exists());

        // Fail closed: an unparseable manifest blocks GC.
        let snapshots = crate::list_snapshots(&job);
        let victim = snapshots.last().unwrap().dir.join(crate::MANIFEST_NAME);
        fs::write(&victim, "not a manifest\n").unwrap();
        assert!(plan_gc(&job).is_err());
    }

    #[test]
    fn gc_execute_refuses_plan_for_other_destination() {
        // Same job id, different destination: a plan computed
        // against one store must never execute against another.
        let (tmp, job, src) = job_fixture("gc-other-dest");
        fs::write(src.join("a.txt"), "alpha").unwrap();
        run_backup(&job, 1_765_000_000).unwrap();
        let orphan_data = b"orphan bytes";
        let orphan_hash = hex(&foundation::crypto::sha256(orphan_data));
        let orphan_path = chunk_path(&job.chunk_store_dir(), &orphan_hash).unwrap();
        fs::create_dir_all(orphan_path.parent().unwrap()).unwrap();
        fs::write(&orphan_path, orphan_data).unwrap();
        let plan = plan_gc(&job).unwrap();
        assert_eq!(plan.job_dir, job.job_dir());
        let elsewhere = BackupJob::new("Docs", vec![src.clone()], tmp.path().join("other-backups"));
        assert_eq!(elsewhere.id, job.id);
        let err = execute_gc(&elsewhere, &plan).unwrap_err();
        assert!(err.to_string().contains("plan is for job"), "{err}");
        assert!(orphan_path.exists());
        // The right job still executes it.
        assert_eq!(execute_gc(&job, &plan).unwrap().deleted_chunks, 1);
        assert!(!orphan_path.exists());
    }

    #[test]
    fn gc_refuses_partial_snapshot() {
        let (_tmp, job, src) = job_fixture("gc-partial");
        fs::write(src.join("a.txt"), "alpha").unwrap();
        run_backup(&job, 1_765_000_000).unwrap();
        fs::create_dir_all(job.snapshots_dir().join(".partial-20990101-000000")).unwrap();
        assert!(plan_gc(&job).is_err());
    }

    #[test]
    fn sparse_zero_chunks_ingest_and_assemble_as_holes() {
        let tmp = TempDir::new("sparse");
        let store = tmp.path().join("chunks");
        let src = tmp.path().join("vm.img");
        // Data, a long zero region, data, trailing zeros: the
        // trailing hole must still land at full size.
        let mut data = sample_bytes(40 * 1024, 11);
        data.extend(std::iter::repeat(0u8).take(1024 * 1024));
        data.extend(sample_bytes(40 * 1024, 12));
        data.extend(std::iter::repeat(0u8).take(512 * 1024));
        fs::write(&src, &data).unwrap();
        let (refs, size, hash, _) = ingest_file(&store, &src).unwrap();
        assert_eq!(size, data.len() as u64);
        // Zero chunks were stored (readable at full length).
        assert!(refs.iter().any(|r| r.len as usize >= CHUNK_MIN_LEN));
        let out_path = tmp.path().join("restored.img");
        let mut out = fs::File::create(&out_path).unwrap();
        let (total, assembled_hash, holes) =
            assemble_chunks_sparse(&store, &refs, &mut out).unwrap();
        drop(out);
        assert_eq!(total, data.len() as u64);
        assert_eq!(assembled_hash, hash);
        assert!(
            holes >= 1024 * 1024,
            "zero regions should be holes, got {holes}"
        );
        assert_eq!(fs::read(&out_path).unwrap(), data);
        // APFS does not report holes through st_blocks (it
        // reports the full logical allocation), so this
        // assertion only runs where st_blocks reflects holes;
        // on macOS the hole count and byte-exact content above
        // are the evidence.
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::os::unix::fs::MetadataExt;
            // Where the filesystem supports holes, allocated
            // blocks are far below the logical size. tmpfs
            // reports 0 blocks, which also satisfies this.
            let allocated = fs::metadata(&out_path).unwrap().blocks() * 512;
            assert!(
                allocated < data.len() as u64 / 2,
                "allocated {allocated} for {} logical",
                data.len()
            );
        }
        // A corrupt zero chunk is refused, never skipped: write
        // non-zero bytes under a zero chunk's hash name.
        let zero_ref = refs
            .iter()
            .find(|r| {
                fs::read(chunk_path(&store, &r.sha256_hex).unwrap())
                    .map(|b| !b.is_empty() && b.iter().all(|&x| x == 0))
                    .unwrap_or(false)
            })
            .expect("a zero chunk exists")
            .clone();
        let victim = chunk_path(&store, &zero_ref.sha256_hex).unwrap();
        let mut bad = vec![0u8; zero_ref.len as usize];
        bad[0] = 1;
        fs::write(&victim, &bad).unwrap();
        let mut sink = fs::File::create(tmp.path().join("nope.img")).unwrap();
        assert_eq!(
            assemble_chunks_sparse(&store, &refs, &mut sink),
            Err(ChunkFault::Corrupt)
        );
    }

    #[test]
    fn oversized_chunk_file_is_corrupt_without_reading_it_whole() {
        let tmp = TempDir::new("oversized-chunk");
        let store = tmp.path().join("chunks");
        let hash = "ab".repeat(32);
        let path = chunk_path(&store, &hash).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        // Sparse 64 MiB file under a 3-byte chunk reference.
        let f = fs::File::create(&path).unwrap();
        f.set_len(64 * 1024 * 1024).unwrap();
        drop(f);
        let refs = vec![ChunkRef {
            sha256_hex: hash,
            len: 3,
        }];
        assert_eq!(
            assemble_chunks(&store, &refs, None),
            Err(ChunkFault::Corrupt)
        );
        // A reference over the format maximum is corrupt even
        // before touching disk contents.
        let refs = vec![ChunkRef {
            sha256_hex: "cd".repeat(32),
            len: (CHUNK_MAX_LEN + 1) as u32,
        }];
        assert_eq!(
            assemble_chunks(&store, &refs, None),
            Err(ChunkFault::Corrupt)
        );
    }

    #[test]
    fn leap29_compressed_chunks_round_trip_and_fail_closed() {
        let tmp = TempDir::new("compress");
        let store = tmp.path().join("chunks");
        // Highly compressible text: stored far smaller than plain.
        let text = "the quick brown fox jumps over the lazy dog. ".repeat(4000);
        let src = tmp.path().join("fox.txt");
        fs::write(&src, &text).unwrap();
        let (refs, size, _hash, stats) = ingest_file(&store, &src).unwrap();
        assert_eq!(size, text.len() as u64);
        assert_eq!(stats.new_bytes, text.len() as u64);
        assert!(
            stats.stored_new_bytes < stats.new_bytes / 4,
            "stored {} of {}",
            stats.stored_new_bytes,
            stats.new_bytes
        );
        assert_eq!(
            stats.compression_saved_bytes,
            stats.new_bytes - stats.stored_new_bytes
        );
        assert!(chunks_present(&store, &refs));
        let mut out = Vec::new();
        assemble_chunks(&store, &refs, Some(&mut out)).unwrap();
        assert_eq!(out, text.as_bytes());
        // Re-ingest reuses compressed chunks, writes nothing.
        let (_refs2, _, _, stats2) = ingest_file(&store, &src).unwrap();
        assert_eq!(stats2.new_chunks, 0);
        // Corrupt a compressed container payload: corrupt,
        // never wrong bytes.
        let victim = chunk_path(&store, &refs[0].sha256_hex).unwrap();
        let mut raw = fs::read(&victim).unwrap();
        assert_eq!(&raw[..8], CHUNK_CONTAINER_MAGIC);
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&victim, &raw).unwrap();
        assert_eq!(
            assemble_chunks(&store, &refs, None),
            Err(ChunkFault::Corrupt)
        );
        // Incompressible data stays plain (no container).
        let random = sample_bytes(200 * 1024, 11);
        let src2 = tmp.path().join("rand.bin");
        fs::write(&src2, &random).unwrap();
        let (refs3, _, _, stats3) = ingest_file(&store, &src2).unwrap();
        assert_eq!(stats3.stored_new_bytes, stats3.new_bytes);
        assert_eq!(stats3.compression_saved_bytes, 0);
        let mut out3 = Vec::new();
        assemble_chunks(&store, &refs3, Some(&mut out3)).unwrap();
        assert_eq!(out3, random);
        // A plain chunk starting with the container magic
        // still reads as itself (exact length + hash wins).
        let mut magic_plain = CHUNK_CONTAINER_MAGIC.to_vec();
        magic_plain.extend_from_slice(&sample_bytes(4096, 13));
        let hash = hex(&foundation::crypto::sha256(&magic_plain));
        assert_eq!(
            decode_stored_chunk(&magic_plain, &hash, magic_plain.len() as u32),
            Some(magic_plain.clone())
        );
        // Truncated / oversized containers refuse.
        let encoded = encode_chunk_for_store(text.as_bytes());
        assert!(encoded.len() < text.len());
        let text_hash = hex(&foundation::crypto::sha256(text.as_bytes()));
        assert_eq!(
            decode_stored_chunk(&encoded, &text_hash, text.len() as u32),
            Some(text.as_bytes().to_vec())
        );
        assert_eq!(
            decode_stored_chunk(&encoded[..encoded.len() - 2], &text_hash, text.len() as u32),
            None
        );
        assert_eq!(
            decode_stored_chunk(&encoded, &text_hash, (text.len() + 1) as u32),
            None
        );
    }

    #[test]
    fn proof153_dedup_sha256_canonical_spelling_only() {
        let data = b"proof153 chunk bytes";
        let hash = hex(&foundation::crypto::sha256(data));
        let upper = hash.to_ascii_uppercase();
        assert_ne!(hash, upper);
        let store = Path::new("/nonexistent-store");
        // Writers emit lowercase hex only: an uppercase or mixed
        // spelling must not alias the canonical chunk identity.
        assert!(chunk_path(store, &upper).is_err());
        let mixed = format!("{}{}", &hash[..32], &hash[32..].to_ascii_uppercase());
        if mixed != hash {
            assert!(chunk_path(store, &mixed).is_err());
        }
        assert!(chunk_path(store, &format!(" {hash}")).is_err());
        assert!(chunk_path(store, &format!("{hash} ")).is_err());
        assert!(chunk_path(store, &format!("\u{a0}{hash}")).is_err());
        assert!(chunk_path(store, &hash).is_ok());
        // Stored-chunk decode likewise refuses a non-canonical name
        // instead of lowercasing it into a match.
        assert_eq!(decode_stored_chunk(data, &upper, data.len() as u32), None);
        assert_eq!(
            decode_stored_chunk(data, &hash, data.len() as u32),
            Some(data.to_vec())
        );
        // A chunk file planted under an uppercase fanout/name is
        // not the canonical chunk: GC scan reports it invalid
        // instead of folding it onto the lowercase identity.
        let tmp = TempDir::new("proof153-upper");
        let fan = tmp.path().join(&upper[..2]);
        fs::create_dir_all(&fan).unwrap();
        fs::write(fan.join(&upper[2..]), data).unwrap();
        let (chunks, invalid) = store_chunks(tmp.path()).unwrap();
        assert!(!chunks.contains_key(&hash), "{chunks:?}");
        assert_eq!(invalid.len(), 1, "{invalid:?}");
    }
}
