//! ZIP archive support implemented from the ZIP/DEFLATE specifications.
//! Std only: own CRC-32, own inflate (RFC 1951) and own deflate compressor.
//!
//! Extraction hardening (2026-12-15 audit): entry names are rejected
//! when they would escape the destination lexically *or* through a
//! pre-existing symlink/junction inside it, Windows alternate-data
//! streams / reserved device names / trailing dot-or-space components
//! are refused on every platform, and every extractor enforces
//! [`ExtractionLimits`] (entry count, total uncompressed bytes, and
//! compression ratio) against declared sizes *before* inflating or
//! writing. On Linux and macOS extraction is fd-relative: the destination
//! is walked component by component from `/` with
//! `openat(O_DIRECTORY|O_NOFOLLOW)`, directories are created with
//! `mkdirat` and immediately pinned by fd, and the final file is
//! opened with `openat(O_NOFOLLOW)` relative to its pinned parent,
//! then `fstat`-checked (regular file, single link — a pre-existing
//! hardlink to outside the destination is refused) before
//! truncation. A symlink swapped in at any point, including the
//! destination itself after [`prepare_dest`], therefore fails the
//! open instead of redirecting the write; the check-then-open
//! TOCTOU window is closed on those platforms. Residuals: on
//! Windows and other Unixes the path-based checks remain
//! check-then-open (a swap during extraction can still redirect;
//! closing that needs handle-relative `NtCreateFile` on Windows),
//! and an attacker who can *rename* destination ancestors can
//! substitute a different real directory at the same path —
//! extraction into a directory another principal can write to
//! remains unwise.
//! Single-file xz/bzip2/zstd wrappers (and the 7z bzip2 coder) are
//! decoded into memory before the budget check on the result, so
//! their peak RAM is bounded by the decoder, not the budget; ZIP
//! and gzip inflate enforce caps during decoding.
//!
//! Extraction restores each entry's stored modification time
//! (whole Unix seconds; formats that carry no time leave the
//! extracted file/dir untouched). Files are stamped right after
//! writing (before any stored permission mode is applied, so a
//! read-only mode cannot block the stamp); explicit directory
//! entries are stamped deepest-first after all children exist, so
//! creating children cannot re-dirty a parent. Implicit parent
//! directories (no archive entry) keep their extraction time.
//! Symlink/link entries are never created (per-format policy), and
//! the stamp itself never follows a symlink/reparse point at the
//! target. A time the platform/filesystem cannot store exactly
//! (pre-1601 on Windows, beyond the filesystem's range, coarser
//! timestamp granularity) is clamped/rounded and reported in the
//! [`ExtractionReport`] warnings — never silently claimed exact.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub enum ArchiveError {
    Io(io::Error),
    Invalid(&'static str),
    Unsupported(&'static str),
    UnsafePath(String),
    /// Decompression-bomb budget exceeded (entry count, total
    /// uncompressed size, or compression ratio). Message is
    /// user-facing: it names the limit that tripped.
    LimitExceeded(String),
    CrcMismatch {
        expected: u32,
        actual: u32,
    },
    /// A stored cryptographic-strength file hash (RAR5 BLAKE2sp)
    /// did not match the decoded data. Carries both digests so
    /// the failure is diagnosable; the data is never returned.
    HashMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// A multi-volume archive needs another volume file that is
    /// not present (or was not supplied). Carries the expected
    /// volume file name when naming determines it, so the user
    /// knows exactly which file to provide.
    MissingVolume(String),
    /// The progress callback asked to stop (user cancellation).
    /// `written` counts files already fully written before the
    /// stop; they remain on disk (extraction overwrites in
    /// place, so deleting them could destroy pre-existing
    /// files a second time). Cancellation is checked between
    /// entries, never mid-file, so no partial file is left by
    /// the extractors that report this.
    Cancelled {
        written: usize,
    },
}
impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Invalid(m) => write!(f, "invalid archive: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::UnsafePath(p) => write!(f, "unsafe path in archive: {p}"),
            Self::LimitExceeded(m) => write!(f, "archive extraction limit exceeded: {m}"),
            Self::CrcMismatch { expected, actual } => {
                write!(f, "crc mismatch: expected {expected:08x}, got {actual:08x}")
            }
            Self::HashMismatch { expected, actual } => {
                let hex = |digest: &[u8; 32]| {
                    digest
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                };
                write!(
                    f,
                    "hash mismatch: expected {}, got {}",
                    hex(expected),
                    hex(actual)
                )
            }
            Self::MissingVolume(name) => {
                write!(f, "missing archive volume: {name}")
            }
            Self::Cancelled { written } => {
                write!(f, "cancelled after writing {written} file(s)")
            }
        }
    }
}
impl std::error::Error for ArchiveError {}
impl From<io::Error> for ArchiveError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
pub type Result<T> = std::result::Result<T, ArchiveError>;

/// Progress callback for the `*_progress_*` extractors:
/// `progress(done_bytes, total_bytes)` is called between
/// entries (and between verify/decode and write passes where
/// an extractor runs both; each pass then contributes half of
/// the reported bytes, so the numbers stay in uncompressed
/// bytes and never go backwards). Returning `false` requests
/// cancellation: the extractor stops before the next entry
/// and returns [`ArchiveError::Cancelled`] naming how many
/// files were already written. A `total_bytes` of 0 means the
/// total is unknown (indeterminate).
pub type ExtractProgress<'a> = &'a mut dyn FnMut(u64, u64) -> bool;

// ---------- CRC-32 (IEEE 802.3, reflected) ----------
const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC_TABLE: [u32; 256] = make_table();

pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Feed more bytes into a running CRC-32. Start from
/// `0xFFFF_FFFF` and XOR with `0xFFFF_FFFF` at the end (as
/// [`crc32`] does); used to CRC streamed data without holding
/// it all in memory.
pub(crate) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

// ---------- Inflate (RFC 1951) ----------
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
}
impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit: 0,
        }
    }
    fn bits(&mut self, n: u32) -> Result<u32> {
        let mut v = 0u32;
        for i in 0..n {
            if self.pos >= self.data.len() {
                return Err(ArchiveError::Invalid("deflate stream truncated"));
            }
            let b = (self.data[self.pos] >> self.bit) & 1;
            v |= (b as u32) << i;
            self.bit += 1;
            if self.bit == 8 {
                self.bit = 0;
                self.pos += 1;
            }
        }
        Ok(v)
    }
    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}
impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(ArchiveError::Invalid("huffman code too long"));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // Validate not over-subscribed (allow single-code special case).
        let mut left = 1i32;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(ArchiveError::Invalid("over-subscribed huffman code"));
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }
    fn decode(&self, br: &mut BitReader) -> Result<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ArchiveError::Invalid("invalid huffman code"))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_block(
    br: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    max_output: u64,
) -> Result<()> {
    loop {
        let sym = lit.decode(br)?;
        match sym {
            0..=255 => {
                if out.len() as u64 >= max_output {
                    return Err(ArchiveError::LimitExceeded(format!(
                        "decompressed data exceeds {max_output} bytes"
                    )));
                }
                out.push(sym as u8)
            }
            256 => return Ok(()),
            257..=285 => {
                let i = (sym - 257) as usize;
                if i >= 29 {
                    return Err(ArchiveError::Invalid("bad length symbol"));
                }
                let len = LENGTH_BASE[i] as usize + br.bits(LENGTH_EXTRA[i])? as usize;
                let dsym = dist.decode(br)? as usize;
                if dsym >= 30 {
                    return Err(ArchiveError::Invalid("bad distance symbol"));
                }
                let d = DIST_BASE[dsym] as usize + br.bits(DIST_EXTRA[dsym])? as usize;
                if d > out.len() {
                    return Err(ArchiveError::Invalid("distance too far back"));
                }
                if out.len() as u64 + len as u64 > max_output {
                    return Err(ArchiveError::LimitExceeded(format!(
                        "decompressed data exceeds {max_output} bytes"
                    )));
                }
                let start = out.len() - d;
                for k in 0..len {
                    let b = out[start + k];
                    out.push(b);
                }
            }
            _ => return Err(ArchiveError::Invalid("bad literal/length symbol")),
        }
    }
}

pub fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    inflate_capped(data, ExtractionLimits::default().max_total_bytes)
}

/// [`inflate`] with a hard output cap, enforced *during* decoding so
/// a lying header cannot inflate unboundedly in memory first.
pub fn inflate_capped(data: &[u8], max_output: u64) -> Result<Vec<u8>> {
    Ok(inflate_consumed_capped(data, max_output)?.0)
}

/// Like [`inflate`], also returning how many input bytes the DEFLATE
/// stream occupied (rounded up to a byte boundary). Needed by containers
/// with a trailer after the stream, e.g. gzip members.
pub fn inflate_consumed(data: &[u8]) -> Result<(Vec<u8>, usize)> {
    inflate_consumed_capped(data, ExtractionLimits::default().max_total_bytes)
}

/// [`inflate_consumed`] with a hard output cap (see [`inflate_capped`]).
pub fn inflate_consumed_capped(data: &[u8], max_output: u64) -> Result<(Vec<u8>, usize)> {
    inflate_seeded(data, &[], max_output)
}

/// Inflate with a preset dictionary: match distances may reach back
/// into `dictionary` (the MSZIP cabinet block chaining rule, where
/// each block's dictionary is the previous block's output). The cap
/// bounds the *new* output; the dictionary is not returned.
pub(crate) fn inflate_with_dictionary(
    data: &[u8],
    dictionary: &[u8],
    max_output: u64,
) -> Result<Vec<u8>> {
    Ok(inflate_seeded(data, dictionary, max_output)?.0)
}

fn inflate_seeded(data: &[u8], dictionary: &[u8], max_output: u64) -> Result<(Vec<u8>, usize)> {
    let mut br = BitReader::new(data);
    let mut out = dictionary.to_vec();
    // Internal cap includes the seeded dictionary so the per-block
    // checks below bound new output at `max_output`.
    let max_output = max_output.saturating_add(dictionary.len() as u64);
    loop {
        let bfinal = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                if br.pos + 4 > data.len() {
                    return Err(ArchiveError::Invalid("stored block truncated"));
                }
                let len = u16::from_le_bytes([data[br.pos], data[br.pos + 1]]) as usize;
                let nlen = u16::from_le_bytes([data[br.pos + 2], data[br.pos + 3]]);
                if len as u16 != !nlen {
                    return Err(ArchiveError::Invalid("stored block length check"));
                }
                br.pos += 4;
                if out.len() as u64 + len as u64 > max_output {
                    return Err(ArchiveError::LimitExceeded(format!(
                        "decompressed data exceeds {max_output} bytes"
                    )));
                }
                if br.pos + len > data.len() {
                    return Err(ArchiveError::Invalid("stored block truncated"));
                }
                out.extend_from_slice(&data[br.pos..br.pos + len]);
                br.pos += len;
            }
            1 => {
                let mut lit_lengths = [8u8; 288];
                lit_lengths[144..256].fill(9);
                lit_lengths[256..280].fill(7);
                let lit = Huffman::new(&lit_lengths)?;
                let dist = Huffman::new(&[5u8; 30])?;
                inflate_block(&mut br, &lit, &dist, &mut out, max_output)?;
            }
            2 => {
                let hlit = br.bits(5)? as usize + 257;
                let hdist = br.bits(5)? as usize + 1;
                let hclen = br.bits(4)? as usize + 4;
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut code_lengths = [0u8; 19];
                for &idx in ORDER.iter().take(hclen) {
                    code_lengths[idx] = br.bits(3)? as u8;
                }
                let code_huff = Huffman::new(&code_lengths)?;
                let total = hlit + hdist;
                let mut lengths = vec![0u8; total];
                let mut i = 0;
                while i < total {
                    let sym = code_huff.decode(&mut br)?;
                    match sym {
                        0..=15 => {
                            lengths[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return Err(ArchiveError::Invalid("repeat with no previous"));
                            }
                            let prev = lengths[i - 1];
                            let repeat = 3 + br.bits(2)? as usize;
                            if i + repeat > total {
                                return Err(ArchiveError::Invalid("code length repeat overflow"));
                            }
                            for _ in 0..repeat {
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let repeat = 3 + br.bits(3)? as usize;
                            if i + repeat > total {
                                return Err(ArchiveError::Invalid("code length repeat overflow"));
                            }
                            i += repeat;
                        }
                        18 => {
                            let repeat = 11 + br.bits(7)? as usize;
                            if i + repeat > total {
                                return Err(ArchiveError::Invalid("code length repeat overflow"));
                            }
                            i += repeat;
                        }
                        _ => return Err(ArchiveError::Invalid("bad code length symbol")),
                    }
                }
                if lengths[256] == 0 {
                    return Err(ArchiveError::Invalid("missing end-of-block code"));
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new(&lengths[hlit..])?;
                inflate_block(&mut br, &lit, &dist, &mut out, max_output)?;
            }
            _ => return Err(ArchiveError::Invalid("reserved deflate block type")),
        }
        if bfinal == 1 {
            break;
        }
    }
    let consumed = br.pos + usize::from(br.bit != 0);
    out.drain(..dictionary.len());
    Ok((out, consumed))
}

// ---------- Deflate compressor (LZ77 + fixed Huffman) ----------
struct BitWriter {
    out: Vec<u8>,
    cur: u32,
    nbits: u32,
}
impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            cur: 0,
            nbits: 0,
        }
    }
    fn bits(&mut self, value: u32, n: u32) {
        self.cur |= value << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.cur & 0xFF) as u8);
            self.cur >>= 8;
            self.nbits -= 8;
        }
    }
    /// Huffman codes are written most-significant bit first.
    fn huff(&mut self, code: u32, n: u32) {
        let mut rev = 0u32;
        for i in 0..n {
            rev |= ((code >> (n - 1 - i)) & 1) << i;
        }
        self.bits(rev, n);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.cur & 0xFF) as u8);
        }
        self.out
    }
}

fn fixed_lit_code(sym: u16) -> (u32, u32) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xC0 + (sym as u32 - 280), 8),
    }
}

pub fn deflate(data: &[u8]) -> Vec<u8> {
    deflate_level(data, 6)
}

/// DEFLATE at a real effort level: 1 = greedy single-candidate
/// hash lookup, 6 = lazy matching with a 32-deep hash chain,
/// 9 = lazy matching with a 256-deep chain. Levels between map
/// onto those effort tiers. Fixed-Huffman blocks throughout
/// (dynamic Huffman is a separate, larger encoder step); the
/// tiers differ in match search, which is where most of the
/// ratio lives on typical text.
pub fn deflate_level(data: &[u8], level: u8) -> Vec<u8> {
    let max_chain: usize = match level {
        0..=2 => 1,
        3..=6 => 32,
        _ => 256,
    };
    let lazy = level >= 3;
    let mut bw = BitWriter::new();
    bw.bits(1, 1); // BFINAL
    bw.bits(1, 2); // BTYPE = fixed Huffman
    const HASH_SIZE: usize = 1 << 15;
    let mut head = vec![usize::MAX; HASH_SIZE];
    let mut prev = vec![usize::MAX; data.len()];
    let hash = |d: &[u8], i: usize| -> usize {
        let v = (d[i] as usize) << 16 | (d[i + 1] as usize) << 8 | d[i + 2] as usize;
        (v.wrapping_mul(0x9E37_79B1) >> 17) & (HASH_SIZE - 1)
    };
    let insert = |head: &mut Vec<usize>, prev: &mut Vec<usize>, i: usize| {
        if i + 3 <= data.len() {
            let h = hash(data, i);
            prev[i] = head[h];
            head[h] = i;
        }
    };
    // Longest match at `i` searching up to max_chain candidates.
    let find_match = |head: &Vec<usize>, prev: &Vec<usize>, i: usize| -> (usize, usize) {
        if i + 3 > data.len() {
            return (0, 0);
        }
        let max_len = (data.len() - i).min(258);
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let mut cand = head[hash(data, i)];
        let mut chain = 0;
        while cand != usize::MAX && i - cand <= 32768 && chain < max_chain {
            // Cheap reject: a longer match must match at best_len.
            if best_len == 0 || (best_len < max_len && data[cand + best_len] == data[i + best_len])
            {
                let mut len = 0;
                while len < max_len && data[cand + len] == data[i + len] {
                    len += 1;
                }
                if len >= 3 && len > best_len {
                    best_len = len;
                    best_dist = i - cand;
                    if len >= max_len {
                        break;
                    }
                }
            }
            cand = prev[cand];
            chain += 1;
        }
        (best_len, best_dist)
    };
    let emit_match = |bw: &mut BitWriter, best_len: usize, best_dist: usize| {
        let mut sym = 285u16;
        let mut extra_val = 0u32;
        let mut extra_bits = 0u32;
        for idx in 0..29 {
            let base = LENGTH_BASE[idx] as usize;
            let max = if idx == 28 {
                258
            } else {
                LENGTH_BASE[idx + 1] as usize - 1
            };
            if best_len >= base && best_len <= max {
                sym = 257 + idx as u16;
                extra_bits = LENGTH_EXTRA[idx];
                extra_val = (best_len - base) as u32;
                break;
            }
        }
        let (code, n) = fixed_lit_code(sym);
        bw.huff(code, n);
        if extra_bits > 0 {
            bw.bits(extra_val, extra_bits);
        }
        let mut dsym = 0u32;
        let mut dextra_val = 0u32;
        let mut dextra_bits = 0u32;
        for idx in 0..30 {
            let base = DIST_BASE[idx] as usize;
            let max = if idx == 29 {
                32768
            } else {
                DIST_BASE[idx + 1] as usize - 1
            };
            if best_dist >= base && best_dist <= max {
                dsym = idx as u32;
                dextra_bits = DIST_EXTRA[idx];
                dextra_val = (best_dist - base) as u32;
                break;
            }
        }
        bw.huff(dsym, 5);
        if dextra_bits > 0 {
            bw.bits(dextra_val, dextra_bits);
        }
    };
    let mut i = 0usize;
    while i < data.len() {
        let (mut best_len, mut best_dist) = find_match(&head, &prev, i);
        if lazy && best_len >= 3 && best_len < 258 && i + 1 < data.len() {
            // Lazy: a longer match starting one byte later wins
            // over emitting this match now.
            insert(&mut head, &mut prev, i);
            let (next_len, _) = find_match(&head, &prev, i + 1);
            if next_len > best_len {
                let (code, n) = fixed_lit_code(data[i] as u16);
                bw.huff(code, n);
                i += 1;
                continue;
            }
            // Keep the match; positions inside it register below.
            let end = i + best_len;
            emit_match(&mut bw, best_len, best_dist);
            let mut j = i + 1;
            while j < end {
                insert(&mut head, &mut prev, j);
                j += 1;
            }
            i = end;
            continue;
        }
        if best_len >= 3 {
            let end = i + best_len;
            emit_match(&mut bw, best_len, best_dist);
            let mut j = i;
            while j < end {
                insert(&mut head, &mut prev, j);
                j += 1;
            }
            i = end;
        } else {
            insert(&mut head, &mut prev, i);
            let (code, n) = fixed_lit_code(data[i] as u16);
            bw.huff(code, n);
            i += 1;
        }
        best_len = 0;
        best_dist = 0;
        let _ = (best_len, best_dist);
    }
    let (code, n) = fixed_lit_code(256);
    bw.huff(code, n);
    bw.finish()
}

// ---------- ZIP container ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    /// General-purpose bit flags (bit 0 = encrypted, bit 6 =
    /// strong encryption, bit 11 = UTF-8 names).
    pub flags: u16,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub is_dir: bool,
    pub local_header_offset: u64,
    pub external_attrs: u32,
    /// Modification time as Unix seconds: the Info-ZIP extended
    /// timestamp extra field (0x5455) when present, else the DOS
    /// date/time read as UTC. `None` only when the DOS fields are
    /// invalid/zeroed and no UT extra is present.
    pub modified_unix: Option<i64>,
}

impl ZipEntry {
    /// How this entry is protected, from flags/method alone.
    pub fn encryption(&self) -> crate::zipcrypto::ZipEncryption {
        use crate::zipcrypto::ZipEncryption;
        if self.method == 99 {
            ZipEncryption::WinZipAes
        } else if self.flags & 0x0040 != 0 {
            ZipEncryption::Strong
        } else if self.flags & 0x0001 != 0 {
            ZipEncryption::Traditional
        } else {
            ZipEncryption::None
        }
    }
}

/// ZIP DOS date/time -> Unix seconds. DOS times carry no timezone;
/// they are interpreted as UTC (the naive convention most archive
/// tools display), with 2-second granularity and a 1980 epoch.
/// Invalid fields (zeroed dates from some producers, month 13,
/// Feb 30, ...) yield `None` instead of a fabricated timestamp.
pub fn dos_datetime_to_unix(time: u16, date: u16) -> Option<i64> {
    let year = 1980 + ((date >> 9) & 0x7f) as i64;
    let month = ((date >> 5) & 0x0f) as u32;
    let day = (date & 0x1f) as u32;
    let hour = ((time >> 11) & 0x1f) as i64;
    let minute = ((time >> 5) & 0x3f) as i64;
    let second = ((time & 0x1f) as i64) * 2;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][(month - 1) as usize];
    if day == 0 || day > days_in_month {
        return None;
    }
    // Days from civil date (Howard Hinnant's algorithm), relative
    // to 1970-01-01.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((month + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

/// First/last Unix seconds a DOS date/time can hold:
/// 1980-01-01 00:00:00 ..= 2107-12-31 23:59:58 (UTC-naive).
const DOS_MIN_UNIX: i64 = 315_532_800;
const DOS_MAX_UNIX: i64 = 4_354_819_198;

/// Unix seconds -> DOS (time, date), clamped into the DOS range
/// and floored to its 2-second granularity. `None` (unknown mtime)
/// writes the DOS epoch, the reproducible-archive convention;
/// pre-1980 and post-2107 times clamp to the range ends in the
/// DOS fields and are preserved exactly only via the UT extra
/// field when they fit its signed 32-bit seconds.
fn unix_to_dos_datetime(modified_unix: Option<i64>) -> (u16, u16) {
    let t = modified_unix
        .unwrap_or(DOS_MIN_UNIX)
        .clamp(DOS_MIN_UNIX, DOS_MAX_UNIX);
    let t = t - t.rem_euclid(2);
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let time = ((secs / 3600) as u16) << 11
        | (((secs % 3600) / 60) as u16) << 5
        | ((secs % 60) / 2) as u16;
    let date = (((year - 1980) as u16) << 9) | ((month as u16) << 5) | day as u16;
    (time, date)
}

/// Info-ZIP extended timestamp extra field (0x5455) carrying just
/// the modification time, or empty when the time is unknown or
/// outside the field's signed 32-bit Unix-seconds range
/// (1901..=2038); outside that range the DOS fields alone carry
/// the (clamped, 2-second) time.
fn ut_extra_field(modified_unix: Option<i64>) -> Vec<u8> {
    match modified_unix.and_then(|t| i32::try_from(t).ok()) {
        Some(t) => {
            let mut extra = Vec::with_capacity(9);
            extra.extend_from_slice(&0x5455u16.to_le_bytes());
            extra.extend_from_slice(&5u16.to_le_bytes());
            extra.push(1); // bit 0: modification time present
            extra.extend_from_slice(&t.to_le_bytes());
            extra
        }
        None => Vec::new(),
    }
}

/// Modification time from a central-directory extra-field block's
/// 0x5455 entry, if present and well-formed. In the central
/// directory only the mtime may follow the flags byte.
fn ut_extra_mtime(extra: &[u8]) -> Option<i64> {
    let mut pos = 0;
    while pos + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        let body = extra.get(pos + 4..pos + 4 + size)?;
        if id == 0x5455 && body.len() >= 5 && body[0] & 1 != 0 {
            return Some(i32::from_le_bytes(body[1..5].try_into().unwrap()) as i64);
        }
        pos += 4 + size;
    }
    None
}

fn u16le(d: &[u8], o: usize) -> Result<u16> {
    d.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(ArchiveError::Invalid("truncated"))
}
fn u32le(d: &[u8], o: usize) -> Result<u32> {
    d.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(ArchiveError::Invalid("truncated"))
}
fn u64le(d: &[u8], o: usize) -> Result<u64> {
    d.get(o..o + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or(ArchiveError::Invalid("truncated"))
}

/// ZIP64 extended-information extra field (0x0001) values in
/// central-directory order: uncompressed size, compressed size,
/// local-header offset, disk start — each present only when the
/// corresponding classic field is saturated. Returns the values
/// in that order; malformed/truncated fields are `Invalid`.
fn zip64_extra_values(extra: &[u8], want: [bool; 4]) -> Result<[Option<u64>; 4]> {
    let mut out = [None; 4];
    if !want.iter().any(|w| *w) {
        return Ok(out);
    }
    let mut pos = 0;
    while pos + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        let body = extra
            .get(pos + 4..pos + 4 + size)
            .ok_or(ArchiveError::Invalid("truncated entry extra field"))?;
        if id == 0x0001 {
            let mut off = 0;
            for (i, needed) in want.iter().enumerate() {
                if *needed {
                    let width = if i == 3 { 4 } else { 8 };
                    let field = body
                        .get(off..off + width)
                        .ok_or(ArchiveError::Invalid("truncated zip64 extra field"))?;
                    out[i] = Some(if width == 8 {
                        u64::from_le_bytes(field.try_into().unwrap())
                    } else {
                        u32::from_le_bytes(field.try_into().unwrap()) as u64
                    });
                    off += width;
                }
            }
            return Ok(out);
        }
        pos += 4 + size;
    }
    Err(ArchiveError::Invalid("missing zip64 extra field"))
}

pub fn list_zip(data: &[u8]) -> Result<Vec<ZipEntry>> {
    if data.len() < 22 {
        return Err(ArchiveError::Invalid("too small for zip"));
    }
    // Find End Of Central Directory (scan last 64KiB + comment).
    let search_start = data.len().saturating_sub(22 + 65536);
    let mut eocd = None;
    for i in (search_start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16le(data, i + 20)? as usize;
            if i + 22 + comment_len == data.len() {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or(ArchiveError::Invalid("end of central directory not found"))?;
    let disk = u16le(data, eocd + 4)?;
    let cd_disk = u16le(data, eocd + 6)?;
    let mut total = u16le(data, eocd + 10)? as u64;
    let mut cd_size = u32le(data, eocd + 12)? as u64;
    let mut cd_offset = u32le(data, eocd + 16)? as u64;
    // ZIP64: saturated classic fields are resolved through the
    // locator + ZIP64 end-of-central-directory record that sit
    // immediately before the classic EOCD.
    if total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        if eocd < 20 || &data[eocd - 20..eocd - 16] != b"PK\x06\x07" {
            return Err(ArchiveError::Invalid("zip64 locator not found"));
        }
        let locator = eocd - 20;
        if u32le(data, locator + 4)? != 0 || u32le(data, locator + 16)? != 1 {
            return Err(ArchiveError::Unsupported("multi-disk zip"));
        }
        let record = usize::try_from(u64le(data, locator + 8)?)
            .map_err(|_| ArchiveError::Invalid("zip64 record offset"))?;
        if data.get(record..record + 4) != Some(b"PK\x06\x06") {
            return Err(ArchiveError::Invalid("zip64 record not found"));
        }
        if u32le(data, record + 16)? != 0 || u32le(data, record + 20)? != 0 {
            return Err(ArchiveError::Unsupported("multi-disk zip"));
        }
        if total == 0xFFFF {
            total = u64le(data, record + 32)?;
        }
        if cd_size == 0xFFFF_FFFF {
            cd_size = u64le(data, record + 40)?;
        }
        if cd_offset == 0xFFFF_FFFF {
            cd_offset = u64le(data, record + 48)?;
        }
    } else if disk != 0 || cd_disk != 0 {
        return Err(ArchiveError::Unsupported("multi-disk zip"));
    }
    let total = usize::try_from(total).map_err(|_| ArchiveError::Invalid("entry count"))?;
    let cd_offset =
        usize::try_from(cd_offset).map_err(|_| ArchiveError::Invalid("directory offset"))?;
    if cd_offset.checked_add(usize::try_from(cd_size).unwrap_or(usize::MAX)) > Some(data.len()) {
        return Err(ArchiveError::Invalid("central directory past end"));
    }
    let mut entries = Vec::with_capacity(total);
    let mut pos = cd_offset;
    for _ in 0..total {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err(ArchiveError::Invalid("bad central directory signature"));
        }
        let flags = u16le(data, pos + 8)?;
        let method = u16le(data, pos + 10)?;
        let crc = u32le(data, pos + 16)?;
        let compressed = u32le(data, pos + 20)? as u64;
        let uncompressed = u32le(data, pos + 24)? as u64;
        let name_len = u16le(data, pos + 28)? as usize;
        let extra_len = u16le(data, pos + 30)? as usize;
        let comment_len = u16le(data, pos + 32)? as usize;
        let external_attrs = u32le(data, pos + 38)?;
        let mut compressed = compressed;
        let mut uncompressed = uncompressed;
        let mut local_offset = u32le(data, pos + 42)? as u64;
        let disk_start = u16le(data, pos + 34)?;
        let name_bytes = data
            .get(pos + 46..pos + 46 + name_len)
            .ok_or(ArchiveError::Invalid("truncated entry name"))?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let extra = data
            .get(pos + 46 + name_len..pos + 46 + name_len + extra_len)
            .ok_or(ArchiveError::Invalid("truncated entry extra field"))?;
        let z64 = zip64_extra_values(
            extra,
            [
                uncompressed == 0xFFFF_FFFF,
                compressed == 0xFFFF_FFFF,
                local_offset == 0xFFFF_FFFF,
                disk_start == 0xFFFF,
            ],
        )?;
        if let Some(v) = z64[0] {
            uncompressed = v;
        }
        if let Some(v) = z64[1] {
            compressed = v;
        }
        if let Some(v) = z64[2] {
            local_offset = v;
        }
        if disk_start != 0 && disk_start != 0xFFFF || z64[3].is_some_and(|d| d != 0) {
            return Err(ArchiveError::Unsupported("multi-disk zip"));
        }
        let modified_unix = ut_extra_mtime(extra).or_else(|| {
            dos_datetime_to_unix(u16le(data, pos + 12).ok()?, u16le(data, pos + 14).ok()?)
        });
        let is_dir = name.ends_with('/');
        entries.push(ZipEntry {
            name,
            flags,
            method,
            compressed_size: compressed,
            uncompressed_size: uncompressed,
            crc32: crc,
            is_dir,
            local_header_offset: local_offset,
            external_attrs,
            modified_unix,
        });
        pos += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

/// [`read_zip_entry`] with an optional password: encrypted
/// entries (ZipCrypto / WinZip AES) decrypt via
/// [`crate::zipcrypto::decrypt_zip_entry`], refuse as
/// password-required without one, and ZIP strong encryption
/// refuses with its reason either way. The entry is located
/// by identity in the central directory, so a stale entry
/// from another archive cannot decrypt the wrong payload.
pub fn read_zip_entry_with_password(
    data: &[u8],
    entry: &ZipEntry,
    password: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let kind = entry.encryption();
    if kind.is_encrypted() {
        if let Some(refusal) = kind.refusal() {
            return Err(refusal);
        }
        let Some(password) = password else {
            return Err(ArchiveError::Unsupported(
                "password-protected entry (password required)",
            ));
        };
        let entries = list_zip(data)?;
        let index = entries
            .iter()
            .position(|e| e == entry)
            .ok_or(ArchiveError::Invalid("archive entry index"))?;
        return crate::zipcrypto::decrypt_zip_entry(data, index, password);
    }
    read_zip_entry(data, entry)
}

pub fn read_zip_entry(data: &[u8], entry: &ZipEntry) -> Result<Vec<u8>> {
    // Encrypted payloads must never be returned as if plain
    // (stored ciphertext would otherwise surface as a CRC
    // mismatch, deflated ciphertext as an inflate error).
    let kind = entry.encryption();
    if kind.is_encrypted() {
        if let Some(refusal) = kind.refusal() {
            return Err(refusal);
        }
        return Err(ArchiveError::Unsupported(
            "password-protected entry (password required)",
        ));
    }
    // Declared sizes are budget-checked before inflating, and inflate
    // is capped at the declared size so a lying header cannot expand
    // past it in memory.
    ExtractionBudget::default()
        .check_single(entry.uncompressed_size, Some(entry.compressed_size))?;
    let pos = entry.local_header_offset as usize;
    if data.get(pos..pos + 4) != Some(b"PK\x03\x04") {
        return Err(ArchiveError::Invalid("bad local header signature"));
    }
    let name_len = u16le(data, pos + 26)? as usize;
    let extra_len = u16le(data, pos + 28)? as usize;
    let start = pos + 30 + name_len + extra_len;
    let end = start + entry.compressed_size as usize;
    let payload = data
        .get(start..end)
        .ok_or(ArchiveError::Invalid("truncated entry data"))?;
    let out = match entry.method {
        0 => payload.to_vec(),
        8 => inflate_capped(payload, entry.uncompressed_size)?,
        _ => return Err(ArchiveError::Unsupported("compression method")),
    };
    if out.len() as u64 != entry.uncompressed_size {
        return Err(ArchiveError::Invalid("uncompressed size mismatch"));
    }
    let actual = crc32(&out);
    if actual != entry.crc32 {
        return Err(ArchiveError::CrcMismatch {
            expected: entry.crc32,
            actual,
        });
    }
    Ok(out)
}

/// Decompression-bomb budgets enforced by every extractor before any
/// bytes are inflated or written (declared sizes are checked first;
/// inflate additionally enforces its cap while decoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractionLimits {
    /// Maximum entries (files + directories) in one extraction.
    pub max_entries: usize,
    /// Maximum total uncompressed bytes across all file entries.
    pub max_total_bytes: u64,
    /// Maximum uncompressed:compressed ratio for a single entry (or a
    /// whole single-file wrapper). Entries at or below
    /// `ratio_allowance_bytes` are exempt: tiny files legitimately
    /// compress at extreme ratios.
    pub max_ratio: u64,
    pub ratio_allowance_bytes: u64,
}

impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_total_bytes: 10 * 1024 * 1024 * 1024,
            max_ratio: 100,
            ratio_allowance_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Running tally against [`ExtractionLimits`]. Extractors feed every
/// entry (declared sizes) through [`ExtractionBudget::check_entry`]
/// in a pre-pass, so a bomb is refused before anything is written.
#[derive(Clone, Debug)]
pub struct ExtractionBudget {
    limits: ExtractionLimits,
    entries: usize,
    total_bytes: u64,
}

impl Default for ExtractionBudget {
    fn default() -> Self {
        Self::new(ExtractionLimits::default())
    }
}

impl ExtractionBudget {
    pub fn new(limits: ExtractionLimits) -> Self {
        Self {
            limits,
            entries: 0,
            total_bytes: 0,
        }
    }

    pub fn limits(&self) -> ExtractionLimits {
        self.limits
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    fn check_ratio(&self, uncompressed: u64, compressed: Option<u64>) -> Result<()> {
        let Some(compressed) = compressed else {
            return Ok(());
        };
        if uncompressed <= self.limits.ratio_allowance_bytes {
            return Ok(());
        }
        // compressed == 0 with a large declared size is a bomb by
        // construction; saturating_mul keeps the comparison total.
        if uncompressed > compressed.saturating_mul(self.limits.max_ratio) {
            return Err(ArchiveError::LimitExceeded(format!(
                "compression ratio exceeds {}:1 ({uncompressed} bytes from {compressed} compressed bytes); refusing possible decompression bomb",
                self.limits.max_ratio
            )));
        }
        Ok(())
    }

    /// Account one entry. `compressed` is the stored size when the
    /// format records one per entry (ZIP, RAR, TAR sparse payload);
    /// pass `None` when it does not (7z solid folders) and use
    /// [`ExtractionBudget::check_archive_ratio`] for the whole file.
    pub fn check_entry(&mut self, uncompressed: u64, compressed: Option<u64>) -> Result<()> {
        self.entries += 1;
        if self.entries > self.limits.max_entries {
            return Err(ArchiveError::LimitExceeded(format!(
                "more than {} entries; refusing possible decompression bomb",
                self.limits.max_entries
            )));
        }
        self.check_ratio(uncompressed, compressed)?;
        self.total_bytes = self.total_bytes.checked_add(uncompressed).ok_or_else(|| {
            ArchiveError::LimitExceeded("total uncompressed size overflow".to_string())
        })?;
        if self.total_bytes > self.limits.max_total_bytes {
            return Err(ArchiveError::LimitExceeded(format!(
                "total uncompressed size exceeds {} bytes; refusing possible decompression bomb",
                self.limits.max_total_bytes
            )));
        }
        Ok(())
    }

    /// Whole-archive ratio check for formats without per-entry
    /// compressed sizes and for single-file wrappers.
    pub fn check_archive_ratio(&self, uncompressed: u64, compressed: u64) -> Result<()> {
        self.check_ratio(uncompressed, Some(compressed))
    }

    /// Check one declared size against the total cap without
    /// accounting it (single-entry reads into memory).
    pub fn check_single(&self, uncompressed: u64, compressed: Option<u64>) -> Result<()> {
        if uncompressed > self.limits.max_total_bytes {
            return Err(ArchiveError::LimitExceeded(format!(
                "entry size {uncompressed} exceeds {} byte limit",
                self.limits.max_total_bytes
            )));
        }
        self.check_ratio(uncompressed, compressed)
    }
}

/// Reject absolute paths, drive letters, `..`, and empty names (zip-slip).
/// Windows reserved device names (with or without an extension).
fn is_windows_reserved(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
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
            | "COM\u{00b9}"
            | "COM\u{00b2}"
            | "COM\u{00b3}"
            | "LPT\u{00b9}"
            | "LPT\u{00b2}"
            | "LPT\u{00b3}"
    )
}

/// One path component must be safe on Windows too, even when
/// extracting on Unix (the tree may later be copied to NTFS):
/// no `:` (alternate data streams / drive-relative paths), no
/// `<>"|?*` or control characters, no trailing dot/space (Win32
/// strips them, so `evil.txt.` and `evil.txt` collide), and no
/// reserved device names.
fn validate_component(part: &str, entry_name: &str) -> Result<()> {
    if part.is_empty()
        || part.ends_with('.')
        || part.ends_with(' ')
        || part
            .chars()
            .any(|c| {
                matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*')
                    || crate::dup_detect::is_hostile_char(c)
            })
        || is_windows_reserved(part)
    {
        return Err(ArchiveError::UnsafePath(entry_name.to_string()));
    }
    Ok(())
}

pub fn safe_join(dest: &Path, entry_name: &str) -> Result<PathBuf> {
    let normalized = entry_name.replace('\\', "/");
    if normalized.starts_with('/') || normalized.is_empty() {
        return Err(ArchiveError::UnsafePath(entry_name.to_string()));
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(ArchiveError::UnsafePath(entry_name.to_string()));
    }
    let mut out = dest.to_path_buf();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => {
                let part = part
                    .to_str()
                    .ok_or_else(|| ArchiveError::UnsafePath(entry_name.to_string()))?;
                validate_component(part, entry_name)?;
                out.push(part)
            }
            Component::CurDir => {}
            _ => return Err(ArchiveError::UnsafePath(entry_name.to_string())),
        }
    }
    if out == dest && !entry_name.ends_with('/') {
        return Err(ArchiveError::UnsafePath(entry_name.to_string()));
    }
    Ok(out)
}

// ---------- symlink-aware contained extraction ----------

fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT: junctions and other reparse
        // points redirect like symlinks.
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

/// Create `dest` if needed and return its canonical path. If the
/// user deliberately chose a symlinked destination, the canonical
/// target is the containment root; links *inside* it are refused.
pub fn prepare_dest(dest: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dest)?;
    Ok(fs::canonicalize(dest)?)
}

/// [`safe_join`] plus a check of every already-existing component:
/// a pre-existing symlink/junction anywhere in the chain (including
/// the final component) is refused instead of followed. `dest` must
/// come from [`prepare_dest`].
pub fn contained_join(dest: &Path, entry_name: &str) -> Result<PathBuf> {
    let path = safe_join(dest, entry_name)?;
    let mut cur = dest.to_path_buf();
    if let Ok(rel) = path.strip_prefix(dest) {
        for comp in rel.components() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_link_or_reparse(&meta) {
                        return Err(ArchiveError::UnsafePath(entry_name.to_string()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(ArchiveError::Io(e)),
            }
        }
    }
    Ok(path)
}

/// Relative components of `entry_name` under `dest`, lexically
/// validated by [`safe_join`].
fn contained_components(dest: &Path, entry_name: &str) -> Result<Vec<std::ffi::OsString>> {
    let path = safe_join(dest, entry_name)?;
    let rel = path
        .strip_prefix(dest)
        .map_err(|_| ArchiveError::UnsafePath(entry_name.to_string()))?;
    Ok(rel
        .components()
        .map(|comp| comp.as_os_str().to_os_string())
        .collect())
}

/// Create the directory for `entry_name` component by component
/// (never `create_dir_all` through a link), verifying each existing
/// or newly created component is a real directory inside `dest`.
/// On Linux/macOS the walk is fd-relative (see module docs), so a
/// component swapped for a symlink at any point fails the open.
pub fn create_contained_dir(dest: &Path, entry_name: &str) -> Result<PathBuf> {
    let path = contained_join(dest, entry_name)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if dest.is_absolute() {
        let components = contained_components(dest, entry_name)?;
        contained_fd::create_dir(dest, &components, entry_name)?;
        return Ok(path);
    }
    let rel = path
        .strip_prefix(dest)
        .map_err(|_| ArchiveError::UnsafePath(entry_name.to_string()))?
        .to_path_buf();
    let mut cur = dest.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) || !meta.is_dir() {
                    return Err(ArchiveError::UnsafePath(entry_name.to_string()));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                let meta = fs::symlink_metadata(&cur)?;
                if is_link_or_reparse(&meta) || !meta.is_dir() {
                    return Err(ArchiveError::UnsafePath(entry_name.to_string()));
                }
            }
            Err(e) => return Err(ArchiveError::Io(e)),
        }
    }
    // Belt and braces: the resolved directory stays under dest.
    if !fs::canonicalize(&path)?.starts_with(dest) {
        return Err(ArchiveError::UnsafePath(entry_name.to_string()));
    }
    Ok(path)
}

/// Open (create/truncate) the file for `entry_name`, creating parent
/// directories contained-ly. An existing symlink/junction at the
/// final path is refused, as are non-regular files (FIFO/device)
/// and multiply-linked files (a hardlink would let the archive
/// truncate a file outside the destination). On Linux/macOS the
/// whole walk is fd-relative and the opened inode is checked
/// before truncation, closing the check-then-open race; elsewhere
/// the checks are path-based with the residual in the module docs.
pub fn open_contained_file(dest: &Path, entry_name: &str) -> Result<(PathBuf, fs::File)> {
    let path = contained_join(dest, entry_name)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if dest.is_absolute() {
        let components = contained_components(dest, entry_name)?;
        let file = contained_fd::create_file(dest, &components, entry_name)?;
        return Ok((path, file));
    }
    if let Some(parent_rel) = path
        .strip_prefix(dest)
        .ok()
        .and_then(|rel| rel.parent())
        .filter(|p| !p.as_os_str().is_empty())
    {
        let parent_name = parent_rel.to_string_lossy().replace('\\', "/");
        create_contained_dir(dest, &parent_name)?;
    }
    // Re-check the final component after parent creation.
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if is_link_or_reparse(&meta) || meta.is_dir() {
            return Err(ArchiveError::UnsafePath(entry_name.to_string()));
        }
    }
    let mut opts = fs::OpenOptions::new();
    // No truncate yet: the opened inode is verified first, so a
    // hardlink/FIFO/device at the final path is refused without
    // modifying (or blocking on) it.
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK (std exposes no constants; use
        // the platform values). O_NONBLOCK keeps a FIFO at the
        // final path from blocking the open; it is harmless on
        // regular files.
        #[cfg(target_os = "macos")]
        opts.custom_flags(0x0100 | 0x0004);
        #[cfg(not(target_os = "macos"))]
        opts.custom_flags(0x2_0000 | 0x0800);
    }
    let file = match opts.open(&path) {
        Ok(file) => file,
        // ENXIO: FIFO/device at the final path (see contained_fd).
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(6) => {
            return Err(ArchiveError::UnsafePath(entry_name.to_string()));
        }
        Err(err) => return Err(ArchiveError::Io(err)),
    };
    verify_contained_file(&file, entry_name)?;
    file.set_len(0)?;
    Ok((path, file))
}

/// Verify an opened extraction target is a regular file with a
/// single link. Runs on the open fd (`fstat`), so the inode
/// checked is the inode later truncated/written.
fn verify_contained_file(file: &fs::File, entry_name: &str) -> Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ArchiveError::UnsafePath(entry_name.to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(ArchiveError::UnsafePath(entry_name.to_string()));
        }
    }
    Ok(())
}

/// Fd-relative contained extraction for Linux/macOS: every
/// component from `/` down to the final file is opened relative
/// to a pinned parent fd with `O_NOFOLLOW`, so no path component
/// can be swapped for a symlink between check and use — there is
/// no separate check. `openat`/`mkdirat` are libc (OS API)
/// declarations, the same pattern the platform crate uses; no
/// new dependency.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod contained_fd {
    use super::{verify_contained_file, ArchiveError, Result};
    use std::ffi::{CString, OsString};
    use std::fs::File;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::{Component, Path};

    // Flag values differ between Linux and macOS; std exposes no
    // constants for these.
    #[cfg(target_os = "linux")]
    mod flags {
        pub const O_WRONLY: i32 = 1;
        pub const O_CREAT: i32 = 0x40;
        pub const O_NONBLOCK: i32 = 0x800;
        pub const O_DIRECTORY: i32 = 0x1_0000;
        pub const O_NOFOLLOW: i32 = 0x2_0000;
        pub const O_CLOEXEC: i32 = 0x8_0000;
        /// Linux-only: fd usable for `*at` operations without
        /// needing read permission on the directory.
        pub const O_PATH: i32 = 0x20_0000;
    }
    #[cfg(target_os = "macos")]
    mod flags {
        pub const O_RDONLY: i32 = 0;
        pub const O_WRONLY: i32 = 1;
        pub const O_CREAT: i32 = 0x200;
        pub const O_NONBLOCK: i32 = 0x4;
        pub const O_DIRECTORY: i32 = 0x10_0000;
        pub const O_NOFOLLOW: i32 = 0x100;
        pub const O_CLOEXEC: i32 = 0x100_0000;
        /// No O_PATH on macOS; directories are opened read-only
        /// (extraction destinations are readable in practice).
        pub const O_PATH: i32 = O_RDONLY;
    }
    use flags::*;

    extern "C" {
        fn openat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32, ...) -> i32;
        fn mkdirat(dirfd: i32, pathname: *const std::ffi::c_char, mode: u32) -> i32;
    }

    fn c_name(name: &std::ffi::OsStr, entry_name: &str) -> Result<CString> {
        CString::new(name.as_bytes()).map_err(|_| ArchiveError::UnsafePath(entry_name.to_string()))
    }

    /// Map an openat/mkdirat failure: symlink/non-directory
    /// components are unsafe paths, everything else is IO.
    fn map_err(entry_name: &str) -> ArchiveError {
        let err = io::Error::last_os_error();
        // ELOOP (40 Linux / 62 macOS): O_NOFOLLOW met a symlink.
        // ENOTDIR (20 both): a component is not a directory.
        #[cfg(target_os = "linux")]
        const ELOOP: i32 = 40;
        #[cfg(target_os = "macos")]
        const ELOOP: i32 = 62;
        match err.raw_os_error() {
            // ENXIO (6 both): O_WRONLY|O_NONBLOCK on a FIFO with
            // no reader (or an absent device) — a non-regular
            // final path, refused like the fstat check below.
            Some(ELOOP) | Some(20) | Some(6) => ArchiveError::UnsafePath(entry_name.to_string()),
            _ => ArchiveError::Io(err),
        }
    }

    fn open_child_dir(parent: &File, name: &std::ffi::OsStr, entry_name: &str) -> Result<File> {
        let cname = c_name(name, entry_name)?;
        let fd = unsafe {
            openat(
                parent.as_raw_fd(),
                cname.as_ptr(),
                O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(map_err(entry_name));
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Pin `dest` (canonical, absolute) by walking from `/` with
    /// O_NOFOLLOW at every component — including `dest` itself,
    /// so a destination swapped for a symlink after
    /// `prepare_dest` fails here instead of redirecting writes.
    fn open_dest(dest: &Path, entry_name: &str) -> Result<File> {
        let mut cur = File::open("/")?;
        for comp in dest.components() {
            match comp {
                Component::RootDir => {}
                Component::Normal(name) => {
                    cur = open_child_dir(&cur, name, entry_name)?;
                }
                _ => return Err(ArchiveError::UnsafePath(entry_name.to_string())),
            }
        }
        Ok(cur)
    }

    /// Walk/create `components` as directories under `dest`,
    /// returning the pinned fd of the deepest one.
    fn walk_dirs(dest: &Path, components: &[OsString], entry_name: &str) -> Result<File> {
        let mut cur = open_dest(dest, entry_name)?;
        for name in components {
            let cname = c_name(name, entry_name)?;
            let rc = unsafe { mkdirat(cur.as_raw_fd(), cname.as_ptr(), 0o777) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                // EEXIST (17 both): already there; the open below
                // verifies it is a real directory, not a link.
                if err.raw_os_error() != Some(17) {
                    return Err(map_err(entry_name));
                }
            }
            cur = open_child_dir(&cur, name, entry_name)?;
        }
        Ok(cur)
    }

    pub fn create_dir(dest: &Path, components: &[OsString], entry_name: &str) -> Result<()> {
        walk_dirs(dest, components, entry_name)?;
        Ok(())
    }

    pub fn create_file(dest: &Path, components: &[OsString], entry_name: &str) -> Result<File> {
        let (file_name, parent_components) = components
            .split_last()
            .ok_or_else(|| ArchiveError::UnsafePath(entry_name.to_string()))?;
        let parent = walk_dirs(dest, parent_components, entry_name)?;
        let cname = c_name(file_name, entry_name)?;
        // O_NONBLOCK: a FIFO at the final path must not block the
        // open; verify_contained_file then refuses it. Harmless
        // on regular files.
        let fd = unsafe {
            openat(
                parent.as_raw_fd(),
                cname.as_ptr(),
                O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0o666u32,
            )
        };
        if fd < 0 {
            return Err(map_err(entry_name));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        verify_contained_file(&file, entry_name)?;
        file.set_len(0)?;
        Ok(file)
    }
}

/// Write `bytes` to the contained file for `entry_name`.
pub fn write_contained_file(dest: &Path, entry_name: &str, bytes: &[u8]) -> Result<PathBuf> {
    use std::io::Write as _;
    let (path, mut file) = open_contained_file(dest, entry_name)?;
    file.write_all(bytes)?;
    Ok(path)
}

// ---------- modification-time restoration ----------

/// One entry whose stored modification time could not be restored
/// exactly. `applied_unix` is what the filesystem actually holds
/// afterwards when that could be read back (clamped/rounded), or
/// `None` when nothing was applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtimeWarning {
    pub path: PathBuf,
    pub requested_unix: i64,
    pub applied_unix: Option<i64>,
    pub message: String,
}

/// Outcome of an extraction: files written plus modification-time
/// restoration accounting. `mtime_warnings` is empty only when
/// every stored time was restored exactly (or none was stored).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractionReport {
    pub written: Vec<PathBuf>,
    pub mtimes_restored: usize,
    pub mtime_warnings: Vec<MtimeWarning>,
}

impl ExtractionReport {
    /// Short user-facing suffix naming inexact/failed stamps, or
    /// `None` when every stored time landed exactly.
    pub fn mtime_warning_summary(&self) -> Option<String> {
        mtime_warning_summary(&self.mtime_warnings)
    }
}

/// [`ExtractionReport::mtime_warning_summary`] over a bare warning
/// list (for extractors with their own report type).
pub fn mtime_warning_summary(warnings: &[MtimeWarning]) -> Option<String> {
    let first = warnings.first()?;
    Some(format!(
        "{} modification time{} could not be restored exactly (first: {}: {})",
        warnings.len(),
        if warnings.len() == 1 { "" } else { "s" },
        first.path.display(),
        first.message
    ))
}

/// Fallback clamp when the platform/filesystem rejects the exact
/// time: 1901-12-13 (signed 32-bit floor, storable on every
/// filesystem that accepts pre-1970 times at all) through
/// 2100-01-01. Exact times inside the filesystem's own range are
/// always attempted first, so e.g. 1960 and 2112 restore exactly
/// where the filesystem allows.
const MTIME_FALLBACK_MIN_UNIX: i64 = -2_147_483_648;
const MTIME_FALLBACK_MAX_UNIX: i64 = 4_102_444_800;
/// Windows FILETIME epoch (1601-01-01) as Unix seconds: the
/// earliest time `SetFileTime` can represent.
#[cfg(windows)]
const MTIME_WINDOWS_MIN_UNIX: i64 = -11_644_473_600;

fn unix_to_system_time(secs: i64) -> Option<std::time::SystemTime> {
    let dur = std::time::Duration::from_secs(secs.unsigned_abs());
    if secs >= 0 {
        std::time::UNIX_EPOCH.checked_add(dur)
    } else {
        std::time::UNIX_EPOCH.checked_sub(dur)
    }
}

fn system_time_to_unix(time: std::time::SystemTime) -> Option<i64> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
    }
}

/// Open an extracted file/dir for stamping without following a
/// symlink/reparse point at the final component.
fn open_for_mtime(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (a swapped-in symlink fails the open) and
        // O_NONBLOCK (a swapped-in FIFO cannot block it).
        #[cfg(target_os = "macos")]
        opts.custom_flags(0x0100 | 0x0004);
        #[cfg(not(target_os = "macos"))]
        opts.custom_flags(0x2_0000 | 0x0800);
        opts.read(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // SetFileTime needs write access; FILE_FLAG_BACKUP_SEMANTICS
        // lets directories open, FILE_FLAG_OPEN_REPARSE_POINT opens
        // a link itself so the type check below refuses it instead
        // of stamping its target.
        opts.write(true).custom_flags(0x0200_0000 | 0x0020_0000);
    }
    #[cfg(not(any(unix, windows)))]
    opts.read(true);
    opts.open(path)
}

/// Stamp `path` with `requested_unix` (whole Unix seconds).
/// Returns `Ok(())` only when the read-back time matches exactly;
/// every clamp, rounding, refusal, or failure is an
/// [`MtimeWarning`] describing what actually happened.
fn stamp_mtime(
    path: &Path,
    is_dir: bool,
    requested_unix: i64,
) -> std::result::Result<(), MtimeWarning> {
    let warn = |applied_unix: Option<i64>, message: String| MtimeWarning {
        path: path.to_path_buf(),
        requested_unix,
        applied_unix,
        message,
    };
    // Never stamp through a link: the target may live outside the
    // extraction destination.
    match fs::symlink_metadata(path) {
        Ok(meta) if is_link_or_reparse(&meta) => {
            return Err(warn(
                None,
                "refused to follow a symlink/reparse point at the extracted path".into(),
            ));
        }
        Ok(_) => {}
        Err(e) => return Err(warn(None, format!("cannot stat extracted path: {e}"))),
    }
    let file = open_for_mtime(path)
        .map_err(|e| warn(None, format!("cannot open extracted path to stamp it: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| warn(None, format!("cannot stat extracted path: {e}")))?;
    if is_link_or_reparse(&meta) || meta.is_dir() != is_dir || (!is_dir && !meta.is_file()) {
        return Err(warn(
            None,
            "extracted path is not the expected regular file/directory".into(),
        ));
    }
    // First attempt: the exact stored time (on Windows pre-clamped
    // to the FILETIME epoch, which SetFileTime cannot go below).
    #[cfg(windows)]
    let first = requested_unix.max(MTIME_WINDOWS_MIN_UNIX);
    #[cfg(not(windows))]
    let first = requested_unix;
    let attempt = |secs: i64| -> io::Result<Option<i64>> {
        let time = unix_to_system_time(secs).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "time out of representable range",
            )
        })?;
        file.set_modified(time)?;
        Ok(file
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(system_time_to_unix))
    };
    match attempt(first) {
        Ok(Some(applied)) if applied == requested_unix => Ok(()),
        Ok(applied) => Err(warn(
            applied,
            match applied {
                Some(applied) => format!(
                    "filesystem stored Unix time {applied} instead of {requested_unix} (clamped or rounded by the platform/filesystem)"
                ),
                None => "stamped time could not be read back for verification".into(),
            },
        )),
        Err(exact_err) => {
            let clamped = requested_unix.clamp(MTIME_FALLBACK_MIN_UNIX, MTIME_FALLBACK_MAX_UNIX);
            if clamped == first {
                return Err(warn(None, format!("could not set modification time: {exact_err}")));
            }
            match attempt(clamped) {
                Ok(applied) => Err(warn(
                    applied,
                    format!(
                        "Unix time {requested_unix} is outside the range this platform/filesystem stores ({exact_err}); clamped to {}",
                        applied.map_or_else(|| clamped.to_string(), |a| a.to_string())
                    ),
                )),
                Err(clamp_err) => Err(warn(
                    None,
                    format!(
                        "could not set modification time {requested_unix} ({exact_err}) or clamped time {clamped} ({clamp_err})"
                    ),
                )),
            }
        }
    }
}

/// Accumulates modification-time restoration during an extraction:
/// files stamp immediately, explicit directories defer to
/// [`MtimeRestorer::finish`] (deepest first, after all children).
#[derive(Clone, Debug, Default)]
pub struct MtimeRestorer {
    dirs: Vec<(PathBuf, i64)>,
    restored: usize,
    warnings: Vec<MtimeWarning>,
}

impl MtimeRestorer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stamp an extracted file now. `None` (format stored no time)
    /// leaves the file untouched. Call before applying any stored
    /// permission mode, so a read-only mode cannot block the stamp.
    pub fn file(&mut self, path: &Path, modified_unix: Option<i64>) {
        if let Some(secs) = modified_unix {
            match stamp_mtime(path, false, secs) {
                Ok(()) => self.restored += 1,
                Err(w) => self.warnings.push(w),
            }
        }
    }

    /// Queue an explicit directory entry for stamping in
    /// [`MtimeRestorer::finish`]. `None` leaves it untouched.
    pub fn dir(&mut self, path: &Path, modified_unix: Option<i64>) {
        if let Some(secs) = modified_unix {
            self.dirs.push((path.to_path_buf(), secs));
        }
    }

    /// Stamp queued directories deepest-first (stable for duplicate
    /// entries, so a later duplicate wins), then return the totals.
    pub fn finish(mut self) -> (usize, Vec<MtimeWarning>) {
        // Stable sort: equal depths keep archive order.
        self.dirs
            .sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
        for (path, secs) in std::mem::take(&mut self.dirs) {
            match stamp_mtime(&path, true, secs) {
                Ok(()) => self.restored += 1,
                Err(w) => self.warnings.push(w),
            }
        }
        (self.restored, self.warnings)
    }
}

/// [`extract_zip_with_report`] discarding the modification-time
/// warnings; prefer the report form where a status/result is shown.
pub fn extract_zip(data: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    Ok(extract_zip_with_report(data, dest)?.written)
}

/// Extract a ZIP under `dest`, restoring stored modification
/// times (UT extra field preferred, else DOS date/time as UTC;
/// entries with no valid stored time are left untouched).
pub fn extract_zip_with_report(data: &[u8], dest: &Path) -> Result<ExtractionReport> {
    extract_zip_with_password_and_report(data, dest, None)
}

/// [`extract_zip_with_report`] with an optional password for
/// ZipCrypto / WinZip AES entries. Encryption is preflighted
/// (strong encryption and password-required refuse before
/// `dest` is created) and every file entry is decoded once
/// before anything is written, so a wrong password leaves
/// the destination unwritten instead of a partial tree.
pub fn extract_zip_with_password_and_report(
    data: &[u8],
    dest: &Path,
    password: Option<&[u8]>,
) -> Result<ExtractionReport> {
    extract_zip_with_password_progress_and_report(data, dest, password, &mut |_, _| true)
}

/// [`extract_zip_with_password_and_report`] with progress and
/// cooperative cancellation between entries (see
/// [`ExtractProgress`]). With a password the verify pass and
/// the write pass each contribute half of the reported bytes;
/// cancelling during verify leaves `dest` untouched.
pub fn extract_zip_with_password_progress_and_report(
    data: &[u8],
    dest: &Path,
    password: Option<&[u8]>,
    progress: ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    let entries = list_zip(data)?;
    // Pre-pass: symlink entries, unsafe names, encryption
    // refusals, and the bomb budget are all refused before
    // anything is written.
    let mut budget = ExtractionBudget::default();
    for entry in &entries {
        let unix_mode = entry.external_attrs >> 16;
        if unix_mode & 0o170000 == 0o120000 {
            return Err(ArchiveError::UnsafePath(entry.name.clone()));
        }
        safe_join(dest, &entry.name)?;
        let kind = entry.encryption();
        if kind.is_encrypted() && !entry.is_dir {
            if let Some(refusal) = kind.refusal() {
                return Err(refusal);
            }
            if password.is_none() {
                return Err(ArchiveError::Unsupported(
                    "password-protected entry (password required)",
                ));
            }
        }
        budget.check_entry(
            if entry.is_dir {
                0
            } else {
                entry.uncompressed_size
            },
            Some(entry.compressed_size),
        )?;
    }
    // Verify pass: decode (and CRC-check) every file before
    // writing, discarding the bytes; memory stays bounded by
    // the largest single entry. Only needed when a password
    // is in play — plain extraction keeps its single pass.
    let total: u64 = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.uncompressed_size)
        .sum();
    let passes: u64 = if password.is_some() { 2 } else { 1 };
    if password.is_some() {
        let mut verified: u64 = 0;
        for entry in &entries {
            if !entry.is_dir {
                if !progress(verified / passes, total) {
                    return Err(ArchiveError::Cancelled { written: 0 });
                }
                read_zip_entry_with_password(data, entry, password)?;
                verified += entry.uncompressed_size;
            }
        }
    }
    let dest = prepare_dest(dest)?;
    let mut written = Vec::new();
    let mut mtimes = MtimeRestorer::new();
    let mut done: u64 = 0;
    for entry in &entries {
        if entry.is_dir {
            let path = create_contained_dir(&dest, &entry.name)?;
            mtimes.dir(&path, entry.modified_unix);
        } else {
            if !progress((total * (passes - 1) + done) / passes, total) {
                return Err(ArchiveError::Cancelled {
                    written: written.len(),
                });
            }
            let bytes = read_zip_entry_with_password(data, entry, password)?;
            let path = write_contained_file(&dest, &entry.name, &bytes)?;
            mtimes.file(&path, entry.modified_unix);
            written.push(path);
            done += entry.uncompressed_size;
        }
    }
    let _ = progress(total, total);
    let (mtimes_restored, mtime_warnings) = mtimes.finish();
    Ok(ExtractionReport {
        written,
        mtimes_restored,
        mtime_warnings,
    })
}

pub struct ZipWriter {
    // name, method, crc, payload, uncompressed size, modified (Unix s)
    entries: Vec<(String, u16, u32, Vec<u8>, u64, Option<i64>)>,
    force_zip64: bool,
    level: u8,
}
impl Default for ZipWriter {
    fn default() -> Self {
        Self::new()
    }
}
impl ZipWriter {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            force_zip64: false,
            level: 6,
        }
    }
    /// Emit ZIP64 structures even when classic fields would fit
    /// (interop testing / producers that always write ZIP64).
    pub fn set_force_zip64(&mut self, force: bool) {
        self.force_zip64 = force;
    }
    /// DEFLATE effort for compressed entries (1 fast, 6 normal,
    /// 9 maximum; see [`deflate_level`]).
    pub fn set_level(&mut self, level: u8) {
        self.level = level;
    }
    pub fn add_dir(&mut self, name: &str) {
        self.add_dir_with_mtime(name, None);
    }
    /// Directory entry carrying its source modification time
    /// (Unix seconds; see `unix_to_dos_datetime` for how times
    /// outside the DOS range are stored).
    pub fn add_dir_with_mtime(&mut self, name: &str, modified_unix: Option<i64>) {
        let mut n = name.replace('\\', "/");
        if !n.ends_with('/') {
            n.push('/');
        }
        self.entries.push((n, 0, 0, Vec::new(), 0, modified_unix));
    }
    pub fn add_file(&mut self, name: &str, data: &[u8], compress: bool) {
        self.add_file_with_mtime(name, data, compress, None);
    }
    /// File entry carrying its source modification time (Unix
    /// seconds): written as DOS date/time plus, when it fits
    /// signed 32-bit seconds, an Info-ZIP extended timestamp
    /// extra field (0x5455) in both headers, so odd seconds and
    /// pre-1980 times survive exactly.
    pub fn add_file_with_mtime(
        &mut self,
        name: &str,
        data: &[u8],
        compress: bool,
        modified_unix: Option<i64>,
    ) {
        let crc = crc32(data);
        let (method, payload) = if compress && data.len() > 16 {
            let deflated = deflate_level(data, self.level);
            if deflated.len() < data.len() {
                (8, deflated)
            } else {
                (0, data.to_vec())
            }
        } else {
            (0, data.to_vec())
        };
        self.entries.push((
            name.replace('\\', "/"),
            method,
            crc,
            payload,
            data.len() as u64,
            modified_unix,
        ));
    }
    pub fn finish(self) -> Vec<u8> {
        const SAT32: u64 = 0xFFFF_FFFF;
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, method, crc, payload, uncompressed, modified_unix) in &self.entries {
            let offset = out.len() as u64;
            let name_b = name.as_bytes();
            let (dos_time, dos_date) = unix_to_dos_datetime(*modified_unix);
            let compressed = payload.len() as u64;
            let z64 = self.force_zip64
                || compressed >= SAT32
                || *uncompressed >= SAT32
                || offset >= SAT32;
            let version: u16 = if z64 { 45 } else { 20 };
            // ZIP64 extra: local header carries both sizes when
            // either saturates (or forced); central carries each
            // saturated field in spec order.
            let mut local_extra = Vec::new();
            if z64 {
                local_extra.extend_from_slice(&0x0001u16.to_le_bytes());
                local_extra.extend_from_slice(&16u16.to_le_bytes());
                local_extra.extend_from_slice(&uncompressed.to_le_bytes());
                local_extra.extend_from_slice(&compressed.to_le_bytes());
            }
            local_extra.extend_from_slice(&ut_extra_field(*modified_unix));
            let mut central_extra = Vec::new();
            if z64 {
                let mut body = Vec::new();
                if self.force_zip64 || *uncompressed >= SAT32 {
                    body.extend_from_slice(&uncompressed.to_le_bytes());
                }
                if self.force_zip64 || compressed >= SAT32 {
                    body.extend_from_slice(&compressed.to_le_bytes());
                }
                if self.force_zip64 || offset >= SAT32 {
                    body.extend_from_slice(&offset.to_le_bytes());
                }
                central_extra.extend_from_slice(&0x0001u16.to_le_bytes());
                central_extra.extend_from_slice(&(body.len() as u16).to_le_bytes());
                central_extra.extend_from_slice(&body);
            }
            central_extra.extend_from_slice(&ut_extra_field(*modified_unix));
            let sat = |v: u64| -> u32 {
                if self.force_zip64 || v >= SAT32 {
                    0xFFFF_FFFF
                } else {
                    v as u32
                }
            };
            // Local file header.
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&version.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&dos_time.to_le_bytes());
            out.extend_from_slice(&dos_date.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&sat(compressed).to_le_bytes());
            out.extend_from_slice(&sat(*uncompressed).to_le_bytes());
            out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
            out.extend_from_slice(name_b);
            out.extend_from_slice(&local_extra);
            out.extend_from_slice(payload);
            // Central directory entry.
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&version.to_le_bytes()); // version made by
            central.extend_from_slice(&version.to_le_bytes());
            central.extend_from_slice(&0x0800u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&dos_time.to_le_bytes());
            central.extend_from_slice(&dos_date.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&sat(compressed).to_le_bytes());
            central.extend_from_slice(&sat(*uncompressed).to_le_bytes());
            central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            central.extend_from_slice(&(central_extra.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            let is_dir = name.ends_with('/');
            let ext_attrs: u32 = if is_dir {
                0o40775 << 16 | 0x10
            } else {
                0o100644 << 16
            };
            central.extend_from_slice(&ext_attrs.to_le_bytes());
            central.extend_from_slice(&sat(offset).to_le_bytes());
            central.extend_from_slice(name_b);
            central.extend_from_slice(&central_extra);
        }
        let cd_offset = out.len() as u64;
        let cd_size = central.len() as u64;
        let count = self.entries.len() as u64;
        out.extend_from_slice(&central);
        let need64 = self.force_zip64 || count >= 0xFFFF || cd_size >= SAT32 || cd_offset >= SAT32;
        if need64 {
            let record_offset = out.len() as u64;
            // ZIP64 end of central directory record (56 bytes).
            out.extend_from_slice(b"PK\x06\x06");
            out.extend_from_slice(&44u64.to_le_bytes()); // record size - 12
            out.extend_from_slice(&45u16.to_le_bytes()); // version made by
            out.extend_from_slice(&45u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u32.to_le_bytes()); // disk
            out.extend_from_slice(&0u32.to_le_bytes()); // cd disk
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&cd_size.to_le_bytes());
            out.extend_from_slice(&cd_offset.to_le_bytes());
            // ZIP64 locator (20 bytes).
            out.extend_from_slice(b"PK\x06\x07");
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&record_offset.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes()); // total disks
        }
        // Forced ZIP64 saturates the classic fields too, so
        // readers must take the ZIP64 path (as entry extras do).
        let sat16 = |v: u64| -> u16 {
            if need64 && (self.force_zip64 || v >= 0xFFFF) {
                0xFFFF
            } else {
                v as u16
            }
        };
        let sat32 = |v: u64| -> u32 {
            if need64 && (self.force_zip64 || v >= SAT32) {
                0xFFFF_FFFF
            } else {
                v as u32
            }
        };
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&sat16(count).to_le_bytes());
        out.extend_from_slice(&sat16(count).to_le_bytes());
        out.extend_from_slice(&sat32(cd_size).to_le_bytes());
        out.extend_from_slice(&sat32(cd_offset).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

pub fn write_zip_file(path: &Path, files: &[(&str, &[u8])], compress: bool) -> Result<()> {
    let mut writer = ZipWriter::new();
    for (name, data) in files {
        writer.add_file(name, data, compress);
    }
    fs::write(path, writer.finish())?;
    Ok(())
}

// ---------- format dispatch (ZIP / TAR / gzip / xz / bzip2 / zstd / 7z) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveFormat {
    Zip,
    Tar,
    /// Gzip stream; may wrap a tar archive or a single file.
    Gzip,
    /// xz stream; may wrap a tar archive or a single file.
    Xz,
    /// bzip2 stream; may wrap a tar archive or a single file.
    Bzip2,
    /// zstd stream; may wrap a tar archive or a single file.
    Zstd,
    SevenZip,
    /// RAR5 or RAR4 (stored and compressed entries readable;
    /// RAR4 compressed is unpack version 29 LZSS).
    Rar,
    /// `ar` archive (`.a` static libraries, `.deb` packages).
    Ar,
    /// cpio archive (newc/odc; initramfs, RPM payloads).
    Cpio,
    /// ISO 9660 disc image (primary/Joliet/Rock Ridge names).
    Iso,
}

/// Detect the archive format from magic bytes (tar via ustar magic or a
/// valid first-header checksum). Returns `None` for unrecognized data.
///
/// Cabinet (`.cab`), LZ4 (`.lz4`/`.tar.lz4`), RPM (`.rpm`), and Debian
/// packages (`.deb`, an `ar` archive with a `debian-binary` first
/// member) are deliberately not
/// variants yet: [`ArchiveFormat`] is matched exhaustively by the
/// Archive app, so adding variants is that lane's integration step.
/// The list/read/extract facade below handles both by magic today;
/// callers that need a label check [`crate::cab::is_cab`] /
/// [`crate::lz4::is_lz4`] alongside this.
pub fn detect_format(data: &[u8]) -> Option<ArchiveFormat> {
    if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
    {
        Some(ArchiveFormat::Zip)
    } else if crate::rar::is_rar5(data) || crate::rar::is_rar4(data) {
        Some(ArchiveFormat::Rar)
    } else if crate::sevenzip::is_7z(data) {
        Some(ArchiveFormat::SevenZip)
    } else if crate::tar::is_gzip(data) {
        Some(ArchiveFormat::Gzip)
    } else if crate::xz::is_xz(data) {
        Some(ArchiveFormat::Xz)
    } else if crate::bzip2::is_bzip2(data) {
        Some(ArchiveFormat::Bzip2)
    } else if crate::zstd::is_zstd(data) {
        Some(ArchiveFormat::Zstd)
    } else if crate::containers::is_ar(data) {
        Some(ArchiveFormat::Ar)
    } else if crate::containers::is_cpio(data) {
        Some(ArchiveFormat::Cpio)
    } else if crate::containers::is_iso(data) {
        Some(ArchiveFormat::Iso)
    } else if crate::tar::looks_like_tar(data) {
        Some(ArchiveFormat::Tar)
    } else {
        None
    }
}

/// Decompress a single-file wrapper format (gzip/xz/bzip2/zstd).
/// Returns the inner bytes plus the stored filename/mtime when the
/// format carries them (only gzip does).
fn unwrap_single_file(
    format: ArchiveFormat,
    data: &[u8],
) -> Result<(Vec<u8>, Option<String>, Option<i64>)> {
    let (inner, name, mtime) = unwrap_single_file_inner(format, data)?;
    // Single-file wrappers carry no declared size we can trust for
    // every codec; the decompressed result is budget-checked here
    // (gzip additionally caps during inflate). xz/bzip2/zstd decode
    // into memory before this check — see module docs residual.
    let budget = ExtractionBudget::default();
    budget.check_single(inner.len() as u64, None)?;
    budget.check_archive_ratio(inner.len() as u64, data.len() as u64)?;
    Ok((inner, name, mtime))
}

fn unwrap_single_file_inner(
    format: ArchiveFormat,
    data: &[u8],
) -> Result<(Vec<u8>, Option<String>, Option<i64>)> {
    match format {
        ArchiveFormat::Gzip => Ok((
            crate::tar::gunzip_capped(data, ExtractionLimits::default().max_total_bytes)?,
            crate::tar::gzip_filename(data),
            crate::tar::gzip_mtime(data)
                .filter(|&m| m != 0)
                .map(|m| m as i64),
        )),
        ArchiveFormat::Xz => Ok((crate::xz::decode_xz(data)?, None, None)),
        ArchiveFormat::Bzip2 => Ok((crate::bzip2::decode_bzip2(data)?, None, None)),
        ArchiveFormat::Zstd => Ok((crate::zstd::decode_zstd(data)?, None, None)),
        _ => Err(ArchiveError::Unsupported("archive format")),
    }
}

fn is_single_file_wrapper(format: ArchiveFormat) -> bool {
    matches!(
        format,
        ArchiveFormat::Gzip | ArchiveFormat::Xz | ArchiveFormat::Bzip2 | ArchiveFormat::Zstd
    )
}

/// Format-neutral listing entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    pub modified_unix: Option<i64>,
    pub mode: Option<u32>,
    /// The entry's data is password-protected (ZIP
    /// ZipCrypto/WinZip AES/strong, 7z AES folder, RAR
    /// encryption record). Header-encrypted archives do not
    /// list at all without the password, so a listed entry
    /// behind an encrypted header may still read as
    /// password-required when no password is supplied.
    pub encrypted: bool,
    /// A password can actually decrypt this entry here
    /// (false for ZIP strong encryption and unsupported
    /// RAR): callers prompt only
    /// when this is true, never for a password that cannot help.
    pub decryptable: bool,
}

fn tar_entries(data: &[u8]) -> Result<Vec<ArchiveEntry>> {
    Ok(crate::tar::list_tar(data)?
        .into_iter()
        .map(|e| ArchiveEntry {
            is_dir: e.is_dir(),
            name: e.name,
            size: e.size,
            modified_unix: Some(e.mtime),
            mode: Some(e.mode),
            encrypted: false,
            decryptable: false,
        })
        .collect())
}

/// Listing for a single-file wrapper's decoded inner bytes: a tar
/// lists its entries, anything else is the one file it wraps.
fn single_file_entries(
    inner: &[u8],
    name: Option<String>,
    mtime: Option<i64>,
) -> Result<Vec<ArchiveEntry>> {
    if crate::tar::looks_like_tar(inner) {
        tar_entries(inner)
    } else {
        Ok(vec![ArchiveEntry {
            name: name.unwrap_or_else(|| "data".to_string()),
            size: inner.len() as u64,
            is_dir: false,
            modified_unix: mtime,
            mode: None,
            encrypted: false,
            decryptable: false,
        }])
    }
}

fn read_single_file_entry(inner: &[u8], index: usize) -> Result<Vec<u8>> {
    if crate::tar::looks_like_tar(inner) {
        let entries = crate::tar::list_tar(inner)?;
        let entry = entries
            .get(index)
            .ok_or(ArchiveError::Invalid("archive entry index"))?;
        crate::tar::read_tar_entry(inner, entry)
    } else if index == 0 {
        Ok(inner.to_vec())
    } else {
        Err(ArchiveError::Invalid("archive entry index"))
    }
}

/// Decode an LZ4 stream as a single-file wrapper, budget-checked
/// like the other wrappers (see [`unwrap_single_file`]).
fn unwrap_lz4(data: &[u8]) -> Result<Vec<u8>> {
    let inner = crate::lz4::decode_lz4_capped(data, ExtractionLimits::default().max_total_bytes)?;
    let budget = ExtractionBudget::default();
    budget.check_single(inner.len() as u64, None)?;
    budget.check_archive_ratio(inner.len() as u64, data.len() as u64)?;
    Ok(inner)
}

fn cab_entries(data: &[u8]) -> Result<Vec<ArchiveEntry>> {
    Ok(crate::cab::list_cab(data)?
        .into_iter()
        .map(|e| ArchiveEntry {
            name: e.name,
            size: e.size,
            is_dir: e.is_dir,
            modified_unix: e.modified_unix,
            mode: None,
            encrypted: false,
            decryptable: false,
        })
        .collect())
}

/// List any supported archive. A gzip/xz/bzip2/zstd/LZ4 stream wrapping
/// a tar lists the tar's entries; a plain stream lists its single
/// file. Cabinet archives list their folder entries.
pub fn list_archive(data: &[u8]) -> Result<Vec<ArchiveEntry>> {
    list_archive_with_password(data, None)
}

/// [`list_archive`] with an optional password, needed only
/// when the listing itself is encrypted (7z "encrypt file
/// names", RAR header encryption): without one those refuse
/// as password-required instead of listing empty, and a
/// wrong one is wrong-password(-or-corrupt). Plain-header
/// archives list their encrypted entries without a password
/// (see [`ArchiveEntry::encrypted`]).
pub fn list_archive_with_password(
    data: &[u8],
    password: Option<&[u8]>,
) -> Result<Vec<ArchiveEntry>> {
    if crate::cab::is_cab(data) {
        return cab_entries(data);
    }
    if crate::deb::is_deb(data) {
        return Ok(crate::deb::list_deb(data)?
            .into_iter()
            .map(|e| ArchiveEntry {
                is_dir: e.is_dir(),
                name: e.name,
                size: e.size,
                modified_unix: Some(e.mtime),
                mode: Some(e.mode),
                encrypted: false,
                decryptable: false,
            })
            .collect());
    }
    if crate::rpm::is_rpm(data) {
        return Ok(crate::rpm::list_rpm(data)?
            .into_iter()
            .map(|e| ArchiveEntry {
                name: e.name,
                size: e.size,
                is_dir: e.is_dir,
                modified_unix: e.modified_unix,
                mode: e.mode,
                encrypted: false,
                decryptable: false,
            })
            .collect());
    }
    if crate::lz4::is_lz4(data) {
        return single_file_entries(&unwrap_lz4(data)?, None, None);
    }
    match detect_format(data) {
        Some(ArchiveFormat::Zip) => Ok(list_zip(data)?
            .into_iter()
            .map(|e| {
                let kind = e.encryption();
                ArchiveEntry {
                    name: e.name,
                    size: e.uncompressed_size,
                    is_dir: e.is_dir,
                    modified_unix: e.modified_unix,
                    mode: Some(e.external_attrs >> 16),
                    encrypted: kind.is_encrypted(),
                    decryptable: kind.decryptable(),
                }
            })
            .collect()),
        Some(ArchiveFormat::Tar) => tar_entries(data),
        Some(format) if is_single_file_wrapper(format) => {
            let (inner, name, mtime) = unwrap_single_file(format, data)?;
            single_file_entries(&inner, name, mtime)
        }
        Some(ArchiveFormat::Rar) => Ok(crate::rar::list_rar_with_password(data, password)?
            .into_iter()
            .map(|e| ArchiveEntry {
                encrypted: e.encrypted,
                decryptable: e.is_decryptable(),
                name: e.name,
                size: e.size,
                is_dir: e.is_dir,
                modified_unix: e.mtime_unix,
                mode: e.mode,
            })
            .collect()),
        Some(ArchiveFormat::SevenZip) => {
            Ok(crate::sevenzip::list_7z_with_password(data, password)?
                .into_iter()
                .map(|e| ArchiveEntry {
                    encrypted: e.encrypted,
                    decryptable: e.encrypted,
                    name: e.name,
                    size: e.size,
                    is_dir: e.is_dir,
                    modified_unix: e.mtime_unix,
                    mode: e.attrib.map(|a| a >> 16),
                })
                .collect())
        }
        Some(format @ (ArchiveFormat::Ar | ArchiveFormat::Cpio | ArchiveFormat::Iso)) => {
            Ok(list_container(format, data)?
                .into_iter()
                .map(|e| ArchiveEntry {
                    encrypted: false,
                    decryptable: false,
                    name: e.name,
                    size: e.size,
                    is_dir: e.is_dir,
                    modified_unix: e.modified_unix,
                    mode: e.mode,
                })
                .collect())
        }
        _ => Err(ArchiveError::Unsupported("archive format")),
    }
}

/// Entries of an ar/cpio/ISO container (see [`crate::containers`]).
pub fn list_container(
    format: ArchiveFormat,
    data: &[u8],
) -> Result<Vec<crate::containers::ContainerEntry>> {
    match format {
        ArchiveFormat::Ar => crate::containers::list_ar(data),
        ArchiveFormat::Cpio => crate::containers::list_cpio(data),
        ArchiveFormat::Iso => crate::containers::list_iso(data),
        _ => Err(ArchiveError::Unsupported("archive format")),
    }
}

/// Read the entry at `index` (as returned by [`list_archive`]) from any
/// supported archive.
pub fn read_archive_entry(data: &[u8], index: usize) -> Result<Vec<u8>> {
    read_archive_entry_with_password(data, index, None)
}

/// [`read_archive_entry`] with an optional password (raw
/// bytes; for a typed password its UTF-8 encoding).
/// ZipCrypto/WinZip AES ZIP, AES-256 7z (entry or header),
/// and RAR5 AES-256 / RAR4 AES-128 stored and compressed
/// entries (solid included) decrypt
/// with the correct password; without one they refuse as
/// password-required, with a wrong one as
/// wrong-password(-or-corrupt), and undecryptable kinds
/// (ZIP strong, unsupported RAR) refuse with their
/// reason either way. Unencrypted entries ignore the
/// password, so one password can be offered for a mixed
/// archive. The password is used for this call only and
/// never retained.
pub fn read_archive_entry_with_password(
    data: &[u8],
    index: usize,
    password: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if crate::cab::is_cab(data) {
        let entries = crate::cab::list_cab(data)?;
        let entry = entries
            .get(index)
            .ok_or(ArchiveError::Invalid("archive entry index"))?;
        return crate::cab::read_cab_entry(data, entry);
    }
    if crate::lz4::is_lz4(data) {
        return read_single_file_entry(&unwrap_lz4(data)?, index);
    }
    if crate::rpm::is_rpm(data) {
        return crate::rpm::read_rpm_entry(data, index);
    }
    if crate::deb::is_deb(data) {
        return crate::deb::read_deb_entry(data, index);
    }
    match detect_format(data) {
        Some(ArchiveFormat::Zip) => {
            let entries = list_zip(data)?;
            let entry = entries
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            read_zip_entry_with_password(data, entry, password)
        }
        Some(ArchiveFormat::Tar) => {
            let entries = crate::tar::list_tar(data)?;
            let entry = entries
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            crate::tar::read_tar_entry(data, entry)
        }
        Some(format) if is_single_file_wrapper(format) => {
            let (inner, _, _) = unwrap_single_file(format, data)?;
            read_single_file_entry(&inner, index)
        }
        Some(ArchiveFormat::Rar) => {
            crate::rar::read_rar_entry_index_with_password(data, index, password)
        }
        Some(ArchiveFormat::SevenZip) => {
            crate::sevenzip::read_7z_entry_index_with_password(data, index, password)
        }
        Some(format @ (ArchiveFormat::Ar | ArchiveFormat::Cpio | ArchiveFormat::Iso)) => {
            let entries = list_container(format, data)?;
            let entry = entries
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            if entry.is_link() {
                return Err(ArchiveError::Unsupported(
                    "link entry (target listed, never followed)",
                ));
            }
            crate::containers::read_container_entry(data, entry)
        }
        _ => Err(ArchiveError::Unsupported("archive format")),
    }
}

/// Extract an ar/cpio/ISO container with the same containment
/// rules as every other format: budget checked against declared
/// sizes before writing, link/special entries refused before
/// anything is written, contained writes, mtime restoration.
fn extract_container(
    format: ArchiveFormat,
    data: &[u8],
    dest: &Path,
    progress: ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    let entries = list_container(format, data)?;
    extract_container_entries(&entries, data, dest, progress)
}

/// [`extract_container`] over already-listed entries whose
/// extents address `data` (RPM payloads decode to cpio bytes
/// first, then share this path).
fn extract_container_entries(
    entries: &[crate::containers::ContainerEntry],
    data: &[u8],
    dest: &Path,
    progress: ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    let mut budget = ExtractionBudget::default();
    for entry in entries {
        budget.check_entry(entry.size, None)?;
        if entry.is_link() || entry.detail.contains("lists only") {
            return Err(ArchiveError::UnsafePath(entry.name.clone()));
        }
        // Validate every destination before writing anything.
        safe_join(dest, &entry.name)?;
    }
    // Checked: declared sizes are hostile input, and a wrapping
    // total would corrupt progress/cancellation accounting.
    let mut total: u64 = 0;
    for entry in entries.iter().filter(|e| !e.is_dir) {
        total = total
            .checked_add(entry.size)
            .ok_or(ArchiveError::Invalid("container total size overflow"))?;
    }
    let dest = prepare_dest(dest)?;
    let mut written = Vec::new();
    let mut mtimes = MtimeRestorer::new();
    let mut done: u64 = 0;
    for entry in entries {
        if entry.is_dir {
            let path = create_contained_dir(&dest, &entry.name)?;
            mtimes.dir(&path, entry.modified_unix);
        } else {
            if !progress(done, total) {
                return Err(ArchiveError::Cancelled {
                    written: written.len(),
                });
            }
            let bytes = crate::containers::read_container_entry(data, entry)?;
            let path = write_contained_file(&dest, &entry.name, &bytes)?;
            mtimes.file(&path, entry.modified_unix);
            written.push(path);
            done += entry.size;
        }
    }
    let _ = progress(total, total);
    let (mtimes_restored, mtime_warnings) = mtimes.finish();
    Ok(ExtractionReport {
        written,
        mtimes_restored,
        mtime_warnings,
    })
}

/// Extract a cabinet with the same containment rules as every
/// other format. Every entry is validated (budget, destination,
/// decodability) before anything is written, so a Quantum/LZX or
/// multi-cabinet entry refuses the whole extraction up front
/// rather than leaving a partial tree. Each folder is decoded
/// once and its entries sliced from the stream.
fn extract_cab(
    data: &[u8],
    dest: &Path,
    progress: ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    let entries = crate::cab::list_cab(data)?;
    let mut budget = ExtractionBudget::default();
    let mut total: u64 = 0;
    for entry in &entries {
        budget.check_entry(entry.size, None)?;
        if let Some(reason) = entry.unsupported_reason() {
            return Err(ArchiveError::Unsupported(reason));
        }
        safe_join(dest, &entry.name)?;
        if !entry.is_dir {
            total = total
                .checked_add(entry.size)
                .ok_or(ArchiveError::Invalid("cabinet total size overflow"))?;
        }
    }
    let dest = prepare_dest(dest)?;
    let mut written = Vec::new();
    let mut mtimes = MtimeRestorer::new();
    let mut done: u64 = 0;
    let mut folder_streams: std::collections::HashMap<usize, Vec<u8>> =
        std::collections::HashMap::new();
    for entry in &entries {
        if entry.is_dir {
            let path = create_contained_dir(&dest, &entry.name)?;
            mtimes.dir(&path, entry.modified_unix);
            continue;
        }
        if !progress(done, total) {
            return Err(ArchiveError::Cancelled {
                written: written.len(),
            });
        }
        let folder_index = entry
            .folder
            .ok_or(ArchiveError::Unsupported("file continued across cabinets"))?;
        if !folder_streams.contains_key(&folder_index) {
            let stream = crate::cab::decode_cab_folder(data, folder_index)?;
            folder_streams.insert(folder_index, stream);
        }
        let stream = &folder_streams[&folder_index];
        let start = usize::try_from(entry.folder_offset)
            .map_err(|_| ArchiveError::Invalid("cabinet entry offset out of range"))?;
        let end = start
            .checked_add(
                usize::try_from(entry.size)
                    .map_err(|_| ArchiveError::Invalid("cabinet entry size out of range"))?,
            )
            .ok_or(ArchiveError::Invalid("cabinet entry size overflow"))?;
        let bytes = stream.get(start..end).ok_or(ArchiveError::Invalid(
            "cabinet entry extends past its folder",
        ))?;
        let path = write_contained_file(&dest, &entry.name, bytes)?;
        mtimes.file(&path, entry.modified_unix);
        written.push(path);
        done += entry.size;
    }
    let _ = progress(total, total);
    let (mtimes_restored, mtime_warnings) = mtimes.finish();
    Ok(ExtractionReport {
        written,
        mtimes_restored,
        mtime_warnings,
    })
}

/// Extract a single-file wrapper's decoded inner bytes (tar or the
/// one wrapped file) with progress/cancellation.
fn extract_single_file(
    inner: &[u8],
    name: Option<String>,
    mtime: Option<i64>,
    dest: &Path,
    progress: ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    if crate::tar::looks_like_tar(inner) {
        crate::tar::extract_tar_progress_with_report(inner, dest, progress)
    } else {
        let name = name.unwrap_or_else(|| "data".to_string());
        if !progress(0, inner.len() as u64) {
            return Err(ArchiveError::Cancelled { written: 0 });
        }
        let dest = prepare_dest(dest)?;
        let path = write_contained_file(&dest, &name, inner)?;
        let mut mtimes = MtimeRestorer::new();
        mtimes.file(&path, mtime);
        let (mtimes_restored, mtime_warnings) = mtimes.finish();
        let _ = progress(inner.len() as u64, inner.len() as u64);
        Ok(ExtractionReport {
            written: vec![path],
            mtimes_restored,
            mtime_warnings,
        })
    }
}

/// [`extract_archive_with_report`] discarding the
/// modification-time warnings; prefer the report form where a
/// status/result is shown. Returns the paths of files written.
pub fn extract_archive(data: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    Ok(extract_archive_with_report(data, dest)?.written)
}

/// Extract any supported archive under `dest` (zip-slip safe in all
/// formats), restoring stored modification times. A single-file
/// gzip wrapper restores its header mtime when one is stored
/// (non-zero); xz/bzip2/zstd wrappers store none and leave the
/// file untouched.
pub fn extract_archive_with_report(data: &[u8], dest: &Path) -> Result<ExtractionReport> {
    extract_archive_with_password_and_report(data, dest, None)
}

/// [`extract_archive_with_report`] with an optional password
/// for encrypted ZIP/7z/RAR entries and headers (see
/// [`read_archive_entry_with_password`] for which kinds
/// decrypt). Encrypted entries without a password refuse as
/// password-required before writing; ZIP and RAR verify
/// every entry before writing anything, so a wrong password
/// leaves `dest` unwritten there. 7z decodes folder by
/// folder, so a wrong password can leave earlier plain
/// folders written (reported by the error, never claimed as
/// success).
pub fn extract_archive_with_password_and_report(
    data: &[u8],
    dest: &Path,
    password: Option<&[u8]>,
) -> Result<ExtractionReport> {
    extract_archive_with_password_progress_and_report(data, dest, password, &mut |_, _| true)
}

/// [`extract_archive_with_password_and_report`] with progress
/// and cooperative cancellation between entries (see
/// [`ExtractProgress`]) for every format. Cancelling stops
/// before the next entry; files already written remain and
/// are counted in [`ArchiveError::Cancelled`]. A single-file
/// wrapper (gzip/xz/...) is one entry: cancellation is
/// checked after the in-memory unwrap, before writing.
pub fn extract_archive_with_password_progress_and_report(
    data: &[u8],
    dest: &Path,
    password: Option<&[u8]>,
    progress: ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    if crate::cab::is_cab(data) {
        return extract_cab(data, dest, progress);
    }
    if crate::lz4::is_lz4(data) {
        let inner = unwrap_lz4(data)?;
        return extract_single_file(&inner, None, None, dest, progress);
    }
    if crate::deb::is_deb(data) {
        // Payload tar extraction: regular files/dirs written
        // contained, links/devices skipped (tar semantics).
        // Maintainer scripts are never extracted or run.
        let payload = crate::deb::deb_payload(data)?;
        return crate::tar::extract_tar_progress_with_report(&payload, dest, progress);
    }
    if crate::rpm::is_rpm(data) {
        let payload = crate::rpm::rpm_payload(data)?;
        let entries = crate::containers::list_cpio(&payload)?;
        return extract_container_entries(&entries, &payload, dest, progress);
    }
    match detect_format(data) {
        Some(ArchiveFormat::Zip) => {
            extract_zip_with_password_progress_and_report(data, dest, password, progress)
        }
        Some(ArchiveFormat::Tar) => {
            crate::tar::extract_tar_progress_with_report(data, dest, progress)
        }
        Some(format) if is_single_file_wrapper(format) => {
            let (inner, name, mtime) = unwrap_single_file(format, data)?;
            extract_single_file(&inner, name, mtime, dest, progress)
        }
        Some(ArchiveFormat::SevenZip) => {
            crate::sevenzip::extract_7z_with_password_progress_with_report(
                data, dest, password, progress,
            )
        }
        Some(ArchiveFormat::Rar) => crate::rar::extract_rar_with_password_progress_and_report(
            data, dest, password, progress,
        ),
        Some(format @ (ArchiveFormat::Ar | ArchiveFormat::Cpio | ArchiveFormat::Iso)) => {
            extract_container(format, data, dest, progress)
        }
        _ => Err(ArchiveError::Unsupported("archive format")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-archive-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn extract_progress_cancel_between_entries() {
        // ZIP: cancel after the first file lands; the typed
        // error counts written files and they remain on disk.
        let mut w = ZipWriter::new();
        for name in ["a.txt", "b.txt", "c.txt"] {
            w.add_file(name, &vec![7u8; 1000], true);
        }
        let zip = w.finish();
        let dir = tempdir("progress-cancel-zip");
        let mut calls: Vec<(u64, u64)> = Vec::new();
        let err = extract_archive_with_password_progress_and_report(
            &zip,
            &dir,
            None,
            &mut |done, total| {
                calls.push((done, total));
                done == 0 // stop before the second file
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ArchiveError::Cancelled { written: 1 }),
            "{err}"
        );
        assert!(dir.join("a.txt").exists());
        assert!(!dir.join("b.txt").exists());
        assert!(calls.iter().all(|(_, total)| *total == 3000));
        // Full run reports monotonic progress ending at total.
        let dir2 = tempdir("progress-full-zip");
        let mut last = 0;
        let report = extract_archive_with_password_progress_and_report(
            &zip,
            &dir2,
            None,
            &mut |done, total| {
                assert!(done >= last && done <= total);
                last = done;
                true
            },
        )
        .unwrap();
        assert_eq!(report.written.len(), 3);
        assert_eq!(last, 3000);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn extract_progress_cancel_tar_7z_and_single_file() {
        // TAR through the dispatch.
        let mut tw = crate::tar::TarWriter::new();
        tw.add_file("a.txt", &vec![1u8; 500], 0o644, 0);
        tw.add_file("b.txt", &vec![2u8; 500], 0o644, 0);
        let tar = tw.finish();
        let dir = tempdir("progress-cancel-tar");
        let err =
            extract_archive_with_password_progress_and_report(&tar, &dir, None, &mut |done, _| {
                done == 0
            })
            .unwrap_err();
        assert!(
            matches!(err, ArchiveError::Cancelled { written: 1 }),
            "{err}"
        );
        assert!(dir.join("a.txt").exists() && !dir.join("b.txt").exists());
        let _ = fs::remove_dir_all(&dir);

        // 7z through the dispatch.
        let mut sw = crate::sevenzip::SevenZipWriter::new();
        sw.add_file("a.txt", &vec![3u8; 500]);
        sw.add_file("b.txt", &vec![4u8; 500]);
        let seven = sw.finish(true);
        let dir = tempdir("progress-cancel-7z");
        let err = extract_archive_with_password_progress_and_report(
            &seven,
            &dir,
            None,
            &mut |done, _| done == 0,
        )
        .unwrap_err();
        assert!(
            matches!(err, ArchiveError::Cancelled { written: 1 }),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);

        // Single-file gzip: cancel before writing leaves dest
        // uncreated.
        let gz = crate::tar::gzip(b"hello single file", 0, Some("note.txt"));
        let dir = tempdir("progress-cancel-gz");
        let dest = dir.join("out");
        let err =
            extract_archive_with_password_progress_and_report(&gz, &dest, None, &mut |_, _| false)
                .unwrap_err();
        assert!(
            matches!(err, ArchiveError::Cancelled { written: 0 }),
            "{err}"
        );
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn inflate_zlib_vector() {
        // Raw DEFLATE stream produced by zlib level 9 for the text below.
        let hex = "f348cdc9c957c840903a0aa5799969950aa9150539f945a9458a0a1ea34a46950c462500";
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let out = inflate(&bytes).unwrap();
        assert_eq!(out, b"Hello hello hello, unify explorer! ".repeat(20));
    }

    #[test]
    fn deflate_roundtrip() {
        for data in [
            Vec::new(),
            b"a".to_vec(),
            b"abcabcabcabcabcabcabc".to_vec(),
            (0..5000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
            vec![7u8; 100_000],
        ] {
            let compressed = deflate(&data);
            assert_eq!(inflate(&compressed).unwrap(), data);
        }
        let repetitive = vec![b'x'; 10_000];
        assert!(
            deflate(&repetitive).len() < 500,
            "compressor should actually compress"
        );
    }

    #[test]
    fn deflate_levels_are_real_and_ordered() {
        // Corpus with near/far repeats where chain search and
        // lazy matching measurably help.
        let mut data = Vec::new();
        for i in 0..400u32 {
            data.extend_from_slice(
                format!("record {i}: the quick brown fox {}\n", i % 37).as_bytes(),
            );
        }
        let fast = deflate_level(&data, 1);
        let normal = deflate_level(&data, 6);
        let max = deflate_level(&data, 9);
        for packed in [&fast, &normal, &max] {
            assert_eq!(inflate(packed).unwrap(), data);
        }
        assert!(
            normal.len() < fast.len(),
            "normal {} !< fast {}",
            normal.len(),
            fast.len()
        );
        assert!(
            max.len() <= normal.len(),
            "max {} !<= normal {}",
            max.len(),
            normal.len()
        );
    }

    #[test]
    fn zip_write_read_extract() {
        let mut w = ZipWriter::new();
        w.add_dir("docs");
        w.add_file(
            "docs/readme.txt",
            b"hello crabby ".repeat(50).as_slice(),
            true,
        );
        w.add_file("bin.dat", &[0u8, 1, 2, 3, 255], false);
        w.add_file("empty.txt", b"", true);
        let zip = w.finish();
        let entries = list_zip(&zip).unwrap();
        assert_eq!(entries.len(), 4);
        assert!(entries[0].is_dir);
        assert_eq!(entries[1].method, 8);
        assert_eq!(
            read_zip_entry(&zip, &entries[1]).unwrap(),
            b"hello crabby ".repeat(50)
        );
        let dir = tempdir("extract");
        let written = extract_zip(&zip, &dir).unwrap();
        assert_eq!(written.len(), 3);
        assert_eq!(
            fs::read(dir.join("docs/readme.txt")).unwrap(),
            b"hello crabby ".repeat(50)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "emits fixtures for manual extraction with Python zipfile and tarfile"]
    fn emit_zip_tar_interop_fixtures() {
        let large: Vec<u8> = (0..=u8::MAX).cycle().take((1 << 20) + 257).collect();
        let files = [
            (
                "nested/fixtures/café-雪.txt",
                b"Hello from Crabby!\n".as_slice(),
            ),
            ("nested/fixtures/empty.txt", b"".as_slice()),
            ("nested/fixtures/large.bin", large.as_slice()),
        ];
        let mut zip = ZipWriter::new();
        let mut tar = crate::tar::TarWriter::new();
        for name in ["nested", "nested/fixtures", "nested/fixtures/empty-dir"] {
            zip.add_dir(name);
            tar.add_dir(name, 0o755, 0);
        }
        for (name, bytes) in files {
            zip.add_file(name, bytes, true);
            tar.add_file(name, bytes, 0o644, 0);
        }

        let dir = tempdir("zip-tar-interop");
        fs::write(dir.join("interop.zip"), zip.finish()).unwrap();
        fs::write(dir.join("interop.tar"), tar.finish()).unwrap();
        println!("ZIP/TAR fixtures: {}", dir.display());
    }

    #[test]
    fn zip64_forced_write_read_extract() {
        let mut w = ZipWriter::new();
        w.set_force_zip64(true);
        w.add_file("a.txt", b"zip64 hello ".repeat(20).as_slice(), true);
        w.add_file("b.bin", &[9u8; 64], false);
        let zip = w.finish();
        // ZIP64 record + locator present, classic fields saturated.
        assert!(zip.windows(4).any(|w| w == b"PK\x06\x06"));
        assert!(zip.windows(4).any(|w| w == b"PK\x06\x07"));
        let entries = list_zip(&zip).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].uncompressed_size, 240);
        assert_eq!(
            read_zip_entry(&zip, &entries[0]).unwrap(),
            b"zip64 hello ".repeat(20)
        );
        assert_eq!(read_zip_entry(&zip, &entries[1]).unwrap(), vec![9u8; 64]);
        let dir = tempdir("zip64");
        assert_eq!(extract_zip(&zip, &dir).unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip64_many_entries_saturates_count() {
        // 65,536 entries saturate the classic count field; the
        // writer must emit ZIP64 and the reader must resolve it.
        let mut w = ZipWriter::new();
        for i in 0..65_536 {
            w.add_file(&format!("f{i}.txt"), b"", false);
        }
        let zip = w.finish();
        let entries = list_zip(&zip).unwrap();
        assert_eq!(entries.len(), 65_536);
        assert_eq!(entries[65_535].name, "f65535.txt");
    }

    #[test]
    fn zip64_missing_locator_is_invalid_not_guessed() {
        let mut w = ZipWriter::new();
        w.set_force_zip64(true);
        w.add_file("a.txt", b"data", false);
        let mut zip = w.finish();
        // Corrupt the locator signature: saturated classic fields
        // with no readable ZIP64 record must refuse, not guess.
        let loc = zip.windows(4).rposition(|w| w == b"PK\x06\x07").unwrap();
        zip[loc + 3] = 0x09;
        assert!(list_zip(&zip).is_err());
    }

    #[test]
    fn zip_mtime_roundtrip_dos_and_ut_extra() {
        // Fixed instants: odd second (UT extra preserves it, DOS
        // floors to even), pre-1980 (DOS clamps, UT preserves),
        // far future beyond both DOS (2107) and UT (2038) ranges
        // (DOS clamps to its max), and unknown (DOS epoch).
        let mut w = ZipWriter::new();
        w.add_dir_with_mtime("docs", Some(1_700_000_000));
        w.add_file_with_mtime("docs/odd.txt", b"odd", false, Some(1_709_251_199));
        w.add_file_with_mtime("old.txt", b"old", false, Some(-301_233_599)); // 1960-06-15T12:00:01Z
        w.add_file_with_mtime("future.txt", b"f", false, Some(4_500_000_000)); // year 2112
        w.add_file("unknown.txt", b"u", false);
        let zip = w.finish();
        let entries = list_zip(&zip).unwrap();
        let times: Vec<Option<i64>> = entries.iter().map(|e| e.modified_unix).collect();
        assert_eq!(
            times,
            [
                Some(1_700_000_000),
                Some(1_709_251_199),
                Some(-301_233_599),
                Some(DOS_MAX_UNIX),
                Some(DOS_MIN_UNIX),
            ]
        );
        // DOS fields themselves: odd second floored, pre-1980
        // clamped to 1980-01-01, future clamped to 2107-12-31.
        assert_eq!(unix_to_dos_datetime(Some(1_709_251_199)), {
            let (t, d) = unix_to_dos_datetime(Some(1_709_251_198));
            (t, d)
        });
        assert_eq!(dos_datetime_to_unix(0, 0x21), Some(DOS_MIN_UNIX));
        let (t, d) = unix_to_dos_datetime(Some(-301_233_599));
        assert_eq!(dos_datetime_to_unix(t, d), Some(DOS_MIN_UNIX));
        let (t, d) = unix_to_dos_datetime(Some(4_500_000_000));
        assert_eq!(dos_datetime_to_unix(t, d), Some(DOS_MAX_UNIX));
        // Invalid DOS fields are None, never fabricated.
        assert_eq!(dos_datetime_to_unix(0, 0), None);
        assert_eq!(dos_datetime_to_unix(0, (44 << 9) | (13 << 5) | 1), None);
        // Format-neutral listing carries the same times.
        let listed = list_archive(&zip).unwrap();
        assert_eq!(listed[1].modified_unix, Some(1_709_251_199));
        // Payloads still read back through the extra fields.
        assert_eq!(read_zip_entry(&zip, &entries[1]).unwrap(), b"odd");
    }

    #[test]
    fn cab_and_lz4_facade() {
        // Cabinet: list/read/extract through the format-neutral
        // facade, backslash paths contained under dest.
        let cab = hex_fixture(include_str!("cab_fixture_mszip.hex"));
        let entries = list_archive(&cab).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "big.bin");
        assert_eq!(
            read_archive_entry(&cab, 1).unwrap(),
            b"second file in mszip folder\n"
        );
        let dir = tempdir("cab-facade");
        let report = extract_archive_with_report(&cab, &dir).unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(fs::read(dir.join("big.bin")).unwrap().len(), 40_000);
        let _ = fs::remove_dir_all(&dir);

        // LZX folder: lists, but extraction refuses before writing.
        let mut lzx = hex_fixture(include_str!("cab_fixture_stored.hex"));
        lzx[42] = 3; // CFFOLDER.typeCompress low byte
        assert_eq!(list_archive(&lzx).unwrap().len(), 2);
        let dir = tempdir("cab-lzx");
        let err = extract_archive(&lzx, &dir).unwrap_err();
        assert!(err.to_string().contains("LZX"), "{err}");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&dir);

        // tar.lz4: wrapper lists/reads/extracts the tar entries.
        let tar_lz4 = hex_fixture(include_str!("lz4_fixture_tar.hex"));
        let entries = list_archive(&tar_lz4).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "docs/readme.txt");
        assert_eq!(
            read_archive_entry(&tar_lz4, 0).unwrap(),
            b"lz4 tar readme\n"
        );
        assert_eq!(read_archive_entry(&tar_lz4, 1).unwrap().len(), 1024);
        let dir = tempdir("tar-lz4");
        extract_archive(&tar_lz4, &dir).unwrap();
        assert_eq!(
            fs::read(dir.join("docs/readme.txt")).unwrap(),
            b"lz4 tar readme\n"
        );
        let _ = fs::remove_dir_all(&dir);

        // Plain .lz4 single file.
        let plain = hex_fixture(include_str!("lz4_fixture_small.hex"));
        let entries = list_archive(&plain).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "data");
        assert_eq!(
            read_archive_entry(&plain, 0).unwrap(),
            b"hello lz4 world\n".repeat(4)
        );
        assert!(read_archive_entry(&plain, 1).is_err());
    }

    #[test]
    fn rpm_facade() {
        let rpm = hex_fixture(include_str!("rpm_fixture_gzip.hex"));
        let entries = list_archive(&rpm).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].name, "./usr/share/crabby-demo/hello.txt");
        assert_eq!(
            read_archive_entry(&rpm, 1).unwrap(),
            b"hello from an rpm payload\n"
        );
        // The payload carries a symlink: extraction refuses the
        // whole package before writing, like cpio/ISO links.
        let dir = tempdir("rpm-facade");
        assert!(extract_archive(&rpm, &dir).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip_slip_rejected() {
        let mut w = ZipWriter::new();
        w.add_file("../evil.txt", b"pwned", false);
        let zip = w.finish();
        let dir = tempdir("slip");
        assert!(matches!(
            extract_zip(&zip, &dir),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(!dir.parent().unwrap().join("evil.txt").exists());
        let _ = fs::remove_dir_all(&dir);
        assert!(safe_join(Path::new("/tmp/x"), "/etc/passwd").is_err());
        assert!(safe_join(Path::new("/tmp/x"), "C:\\evil").is_err());
        assert!(safe_join(Path::new("/tmp/x"), "a/../../b").is_err());
        assert!(safe_join(Path::new("/tmp/x"), "a/b.txt").is_ok());
    }

    #[test]
    fn dispatch_by_magic() {
        // ZIP
        let mut w = ZipWriter::new();
        w.add_file("a.txt", b"zip content", true);
        let zip = w.finish();
        assert_eq!(detect_format(&zip), Some(ArchiveFormat::Zip));
        assert_eq!(list_archive(&zip).unwrap()[0].name, "a.txt");
        assert_eq!(read_archive_entry(&zip, 0).unwrap(), b"zip content");

        // TAR and TAR.GZ via the tar writer
        let mut tw = crate::tar::TarWriter::new();
        tw.add_file("b.txt", b"tar content", 0o644, 0);
        let tar = tw.finish();
        assert_eq!(detect_format(&tar), Some(ArchiveFormat::Tar));
        assert_eq!(read_archive_entry(&tar, 0).unwrap(), b"tar content");
        let tgz = crate::tar::gzip(&tar, 0, None);
        assert_eq!(detect_format(&tgz), Some(ArchiveFormat::Gzip));
        assert_eq!(list_archive(&tgz).unwrap()[0].name, "b.txt");
        assert_eq!(read_archive_entry(&tgz, 0).unwrap(), b"tar content");

        // Plain gzip single file
        let gz = crate::tar::gzip(b"solo", 0, Some("solo.txt"));
        let entries = list_archive(&gz).unwrap();
        assert_eq!(entries[0].name, "solo.txt");
        assert_eq!(read_archive_entry(&gz, 0).unwrap(), b"solo");
        let dir = tempdir("dispatch-gz");
        let written = extract_archive(&gz, &dir).unwrap();
        assert_eq!(fs::read(&written[0]).unwrap(), b"solo");
        let _ = fs::remove_dir_all(&dir);

        // TAR.XZ (Python tarfile w:xz) and plain xz single file
        let fixture = |hex: &str| -> Vec<u8> {
            let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
            digits
                .chunks(2)
                .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                .collect()
        };
        let txz = fixture(include_str!("xz_fixture_tar.hex"));
        assert_eq!(detect_format(&txz), Some(ArchiveFormat::Xz));
        let entries = list_archive(&txz).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(
            read_archive_entry(&txz, 0).unwrap(),
            b"Hello, unify explorer!\n".repeat(10)
        );
        let expect: Vec<u8> = (0..256).map(|i| i as u8).collect::<Vec<_>>().repeat(4);
        assert_eq!(read_archive_entry(&txz, 1).unwrap(), expect);
        let dir = tempdir("dispatch-txz");
        let written = extract_archive(&txz, &dir).unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(fs::read(dir.join("dir/data.bin")).unwrap(), expect);
        let _ = fs::remove_dir_all(&dir);

        let xz = fixture(include_str!("xz_fixture_crc64.hex"));
        let entries = list_archive(&xz).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            read_archive_entry(&xz, 0).unwrap(),
            b"Hello hello hello, unify explorer! ".repeat(50)
        );

        // TAR.BZ2 (Python tarfile w:bz2) and plain bzip2 single file
        let tbz = fixture(include_str!("bzip2_fixture_tar.hex"));
        assert_eq!(detect_format(&tbz), Some(ArchiveFormat::Bzip2));
        let entries = list_archive(&tbz).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(read_archive_entry(&tbz, 0).unwrap(), b"hello tar bz2\n");
        assert_eq!(
            read_archive_entry(&tbz, 1).unwrap(),
            b"nested content ".repeat(20)
        );
        let dir = tempdir("dispatch-tbz");
        let written = extract_archive(&tbz, &dir).unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(
            fs::read(dir.join("dir/nested.txt")).unwrap(),
            b"nested content ".repeat(20)
        );
        let _ = fs::remove_dir_all(&dir);

        let bz = fixture(include_str!("bzip2_fixture_small.hex"));
        let entries = list_archive(&bz).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "data");
        assert_eq!(
            read_archive_entry(&bz, 0).unwrap(),
            b"hello zstd/bzip2 world\n"
        );

        // TAR.ZST (libzstd over a Python tar) and plain zstd single file
        let tzst = fixture(include_str!("zstd_fixture_tar.hex"));
        assert_eq!(detect_format(&tzst), Some(ArchiveFormat::Zstd));
        let entries = list_archive(&tzst).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(read_archive_entry(&tzst, 0).unwrap(), b"hello tar zstd\n");
        assert_eq!(
            read_archive_entry(&tzst, 1).unwrap(),
            b"nested content ".repeat(20)
        );
        let dir = tempdir("dispatch-tzst");
        let written = extract_archive(&tzst, &dir).unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(
            fs::read(dir.join("dir/nested.txt")).unwrap(),
            b"nested content ".repeat(20)
        );
        let _ = fs::remove_dir_all(&dir);

        let zst = fixture(include_str!("zstd_fixture_small.hex"));
        let entries = list_archive(&zst).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "data");
        assert_eq!(
            read_archive_entry(&zst, 0).unwrap(),
            b"hello zstd/bzip2 world\n"
        );

        assert_eq!(detect_format(b"random bytes, not an archive"), None);
        assert!(list_archive(b"random bytes, not an archive").is_err());
        assert!(read_archive_entry(&zip, 99).is_err());
    }

    #[test]
    fn windows_names_rejected_on_all_platforms() {
        let dest = Path::new("/tmp/x");
        for bad in [
            "file.txt:stream", // NTFS alternate data stream
            "dir/CON",
            "nul.txt",
            "COM1",
            "lpt9.log",
            "trailingdot.",
            "trailingspace ",
            "dir /file.txt",
            "a<b.txt",
            "a|b.txt",
            "a?b.txt",
            "a*b.txt",
            "a\"b.txt",
        ] {
            assert!(safe_join(dest, bad).is_err(), "{bad} must be rejected");
        }
        for good in ["console.txt", "com10.txt", "a.b/c-d_e.txt", "auxiliary"] {
            assert!(safe_join(dest, good).is_ok(), "{good} must be allowed");
        }
    }

    #[cfg(unix)]
    #[test]
    fn preexisting_symlink_escape_rejected() {
        let dir = tempdir("symlink-escape");
        let outside = tempdir("symlink-outside");
        std::os::unix::fs::symlink(&outside, dir.join("link")).unwrap();
        std::os::unix::fs::symlink(outside.join("target.txt"), dir.join("file-link")).unwrap();

        // Entry through a symlinked directory.
        let mut w = ZipWriter::new();
        w.add_file("link/evil.txt", b"pwned", false);
        assert!(matches!(
            extract_zip(&w.finish(), &dir),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(!outside.join("evil.txt").exists());

        // Entry landing exactly on a symlinked file.
        let mut w = ZipWriter::new();
        w.add_file("file-link", b"pwned", false);
        assert!(matches!(
            extract_zip(&w.finish(), &dir),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(!outside.join("target.txt").exists());

        // A normal entry beside the links still extracts.
        let mut w = ZipWriter::new();
        w.add_file("ok.txt", b"fine", false);
        let written = extract_zip(&w.finish(), &dir).unwrap();
        assert_eq!(fs::read(&written[0]).unwrap(), b"fine");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_escape_rejected_and_outside_untouched() {
        let dir = tempdir("hardlink-escape");
        let outside = tempdir("hardlink-outside");
        let victim = outside.join("victim.txt");
        fs::write(&victim, b"original").unwrap();
        fs::hard_link(&victim, dir.join("evil.txt")).unwrap();
        let dest = prepare_dest(&dir).unwrap();
        // Entry landing on the hardlink: refused, victim intact.
        assert!(matches!(
            write_contained_file(&dest, "evil.txt", b"pwned"),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert_eq!(fs::read(&victim).unwrap(), b"original");
        // Overwriting a normal single-link file still works.
        write_contained_file(&dest, "ok.txt", b"one").unwrap();
        write_contained_file(&dest, "ok.txt", b"two").unwrap();
        assert_eq!(fs::read(dir.join("ok.txt")).unwrap(), b"two");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn destination_swapped_for_symlink_after_prepare_rejected() {
        // The TOCTOU case path-based checks cannot see: dest was
        // canonical and real at prepare_dest time, then swapped
        // for a symlink to outside. The fd-relative walk from /
        // must refuse instead of writing through the link.
        let base = tempdir("dest-swap");
        let outside = tempdir("dest-swap-outside");
        let dest_dir = base.join("dest");
        fs::create_dir_all(&dest_dir).unwrap();
        let dest = prepare_dest(&dest_dir).unwrap();
        // Swap: rename the real dest away, link its path outside.
        fs::rename(&dest_dir, base.join("dest-real")).unwrap();
        std::os::unix::fs::symlink(&outside, &dest_dir).unwrap();
        assert!(matches!(
            write_contained_file(&dest, "evil.txt", b"pwned"),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(!outside.join("evil.txt").exists());
        // Same for a swapped intermediate directory.
        let dest2_dir = base.join("dest2");
        fs::create_dir_all(dest2_dir.join("sub")).unwrap();
        let dest2 = prepare_dest(&dest2_dir).unwrap();
        fs::rename(dest2_dir.join("sub"), dest2_dir.join("sub-real")).unwrap();
        std::os::unix::fs::symlink(&outside, dest2_dir.join("sub")).unwrap();
        assert!(matches!(
            write_contained_file(&dest2, "sub/evil.txt", b"pwned"),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(!outside.join("evil.txt").exists());
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_at_final_path_rejected_without_blocking() {
        let dir = tempdir("fifo-escape");
        let fifo = dir.join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let dest = prepare_dest(&dir).unwrap();
        // Would hang forever if the open blocked on the FIFO.
        assert!(matches!(
            write_contained_file(&dest, "pipe", b"pwned"),
            Err(ArchiveError::UnsafePath(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extraction_budget_caps() {
        let limits = ExtractionLimits {
            max_entries: 3,
            max_total_bytes: 1000,
            max_ratio: 10,
            ratio_allowance_bytes: 100,
        };
        // Entry count.
        let mut b = ExtractionBudget::new(limits);
        for _ in 0..3 {
            b.check_entry(1, Some(1)).unwrap();
        }
        assert!(matches!(
            b.check_entry(1, Some(1)),
            Err(ArchiveError::LimitExceeded(_))
        ));
        // Total bytes.
        let mut b = ExtractionBudget::new(limits);
        b.check_entry(600, Some(600)).unwrap();
        assert!(matches!(
            b.check_entry(401, Some(401)),
            Err(ArchiveError::LimitExceeded(_))
        ));
        // Ratio above the allowance; small entries exempt.
        let mut b = ExtractionBudget::new(limits);
        b.check_entry(100, Some(1)).unwrap();
        assert!(matches!(
            b.check_entry(101, Some(10)),
            Err(ArchiveError::LimitExceeded(_))
        ));
        // Zero compressed size with a large declared size.
        let mut b = ExtractionBudget::new(limits);
        assert!(b.check_entry(101, Some(0)).is_err());
        // Whole-archive ratio (7z / wrappers).
        let b = ExtractionBudget::new(limits);
        assert!(b.check_archive_ratio(10_000, 10).is_err());
        assert!(b.check_archive_ratio(1_000, 200).is_ok());
    }

    #[test]
    fn zip_bomb_declared_sizes_rejected_before_inflate() {
        // Forged central-directory sizes: 20 MiB from 100 bytes.
        let entry = ZipEntry {
            name: "bomb.bin".into(),
            flags: 0,
            method: 8,
            compressed_size: 100,
            uncompressed_size: 20 * 1024 * 1024,
            crc32: 0,
            is_dir: false,
            local_header_offset: 0,
            external_attrs: 0,
            modified_unix: None,
        };
        assert!(matches!(
            read_zip_entry(b"not a real zip payload", &entry),
            Err(ArchiveError::LimitExceeded(_))
        ));
        // Inflate itself stops at the cap even if the header lied low.
        let compressed = deflate(&vec![7u8; 100_000]);
        assert!(matches!(
            inflate_capped(&compressed, 1000),
            Err(ArchiveError::LimitExceeded(_))
        ));
        assert_eq!(inflate_capped(&compressed, 100_000).unwrap().len(), 100_000);
    }

    #[test]
    fn corrupt_zip_rejected() {
        assert!(list_zip(b"not a zip at all........").is_err());
        let mut w = ZipWriter::new();
        w.add_file("a.txt", b"some content here", false);
        let mut zip = w.finish();
        let entries = list_zip(&zip).unwrap();
        // Corrupt payload byte -> CRC mismatch.
        let pos = entries[0].local_header_offset as usize + 30 + 5;
        zip[pos] ^= 0xFF;
        assert!(matches!(
            read_zip_entry(&zip, &entries[0]),
            Err(ArchiveError::CrcMismatch { .. })
        ));
    }

    fn mtime_of(path: &Path) -> i64 {
        let modified = fs::metadata(path).unwrap().modified().unwrap();
        match modified.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        }
    }

    #[test]
    fn zip_extract_restores_mtimes() {
        // Nested explicit dirs, an odd-second file, a 1960 file,
        // and an empty file; dirs must keep their stored times
        // even though children are created inside them afterwards.
        let mut w = ZipWriter::new();
        w.add_dir_with_mtime("a", Some(1_600_000_000));
        w.add_dir_with_mtime("a/b", Some(1_650_000_001));
        w.add_file_with_mtime("a/b/odd.txt", b"odd", false, Some(1_709_251_199));
        w.add_file_with_mtime("a/old.txt", b"old", false, Some(-301_233_599)); // 1960
        w.add_file_with_mtime("empty.txt", b"", false, Some(1_700_000_000));
        let dir = tempdir("zip-mtime");
        let report = extract_zip_with_report(&w.finish(), &dir).unwrap();
        assert_eq!(report.written.len(), 3);
        assert_eq!(report.mtimes_restored, 5, "{:?}", report.mtime_warnings);
        assert!(report.mtime_warnings.is_empty());
        assert_eq!(mtime_of(&dir.join("a")), 1_600_000_000);
        assert_eq!(mtime_of(&dir.join("a/b")), 1_650_000_001);
        assert_eq!(mtime_of(&dir.join("a/b/odd.txt")), 1_709_251_199);
        assert_eq!(mtime_of(&dir.join("a/old.txt")), -301_233_599);
        assert_eq!(mtime_of(&dir.join("empty.txt")), 1_700_000_000);
        let _ = fs::remove_dir_all(&dir);

        // Directory entries listed after their children (and a
        // duplicate dir entry) still stamp last, deepest first,
        // with the later duplicate winning.
        let mut w = ZipWriter::new();
        w.add_file_with_mtime("x/y/f.txt", b"f", false, Some(1_700_000_000));
        w.add_dir_with_mtime("x/y", Some(1_600_000_000));
        w.add_dir_with_mtime("x", Some(1_610_000_000));
        w.add_dir_with_mtime("x/y", Some(1_620_000_000));
        let dir = tempdir("zip-mtime-reversed");
        let report = extract_zip_with_report(&w.finish(), &dir).unwrap();
        assert_eq!(report.mtimes_restored, 4, "{:?}", report.mtime_warnings);
        assert_eq!(mtime_of(&dir.join("x")), 1_610_000_000);
        assert_eq!(mtime_of(&dir.join("x/y")), 1_620_000_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip_extract_unknown_time_untouched() {
        // Zeroed DOS fields and no UT extra: no stored time, so
        // the extracted file keeps its extraction time.
        let mut w = ZipWriter::new();
        w.add_file("a.txt", b"data", false);
        let mut zip = w.finish();
        zip[10..14].fill(0); // local header DOS time/date
        let central = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        zip[central + 12..central + 16].fill(0); // central DOS time/date
        assert_eq!(list_zip(&zip).unwrap()[0].modified_unix, None);
        let dir = tempdir("zip-mtime-unknown");
        let report = extract_zip_with_report(&zip, &dir).unwrap();
        assert_eq!(report.mtimes_restored, 0);
        assert!(report.mtime_warnings.is_empty());
        assert!(mtime_of(&dir.join("a.txt")) > 1_700_000_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gzip_single_file_extract_restores_header_mtime() {
        let gz = crate::tar::gzip(b"payload", 1_709_251_199, Some("note.txt"));
        let dir = tempdir("gz-mtime");
        let report = extract_archive_with_report(&gz, &dir).unwrap();
        assert_eq!(report.mtimes_restored, 1, "{:?}", report.mtime_warnings);
        assert_eq!(mtime_of(&dir.join("note.txt")), 1_709_251_199);
        let _ = fs::remove_dir_all(&dir);

        // Zero header mtime means "not stored": left untouched.
        let gz = crate::tar::gzip(b"payload", 0, Some("note.txt"));
        let dir = tempdir("gz-mtime-none");
        let report = extract_archive_with_report(&gz, &dir).unwrap();
        assert_eq!(report.mtimes_restored, 0);
        assert!(mtime_of(&dir.join("note.txt")) > 1_700_000_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn mtime_stamp_refuses_symlink_target() {
        // A symlink swapped in at the stamp target is refused and
        // reported; its target outside is never stamped.
        let dir = tempdir("mtime-symlink");
        let outside = dir.join("outside.txt");
        fs::write(&outside, b"precious").unwrap();
        let before = mtime_of(&outside);
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let mut restorer = MtimeRestorer::new();
        restorer.file(&link, Some(1_600_000_000));
        let (restored, warnings) = restorer.finish();
        assert_eq!(restored, 0);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].applied_unix, None);
        assert_eq!(mtime_of(&outside), before);
        let _ = fs::remove_dir_all(&dir);
    }

    fn hex_fixture(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn password_dispatch_zip_mixed_entries() {
        use crate::zipcrypto::test_fixtures::{build_zip, FixtureEntry};
        // One plain + one ZipCrypto entry: listing flags only
        // the encrypted one, plain reads ignore the password,
        // encrypted reads prompt/refuse/decrypt by password.
        let data = build_zip(&[
            FixtureEntry {
                name: "plain.txt",
                data: b"plain contents",
                compress: false,
                password: None,
                data_descriptor: false,
                header_pad: [0; 11],
            },
            FixtureEntry::encrypted("secret.txt", b"classified contents", b"correct horse"),
        ]);
        let entries = list_archive(&data).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(!entries[0].encrypted && !entries[0].decryptable);
        assert!(entries[1].encrypted && entries[1].decryptable);
        assert_eq!(read_archive_entry(&data, 0).unwrap(), b"plain contents");
        assert_eq!(
            read_archive_entry_with_password(&data, 0, Some(b"ignored")).unwrap(),
            b"plain contents"
        );
        let err = read_archive_entry(&data, 1).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = read_archive_entry_with_password(&data, 1, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert_eq!(
            read_archive_entry_with_password(&data, 1, Some(b"correct horse")).unwrap(),
            b"classified contents"
        );
        // Extract: no password and wrong password both leave
        // the destination unwritten (verify pass), the right
        // password extracts both entries.
        let dir = tempdir("zip-pw-dispatch");
        let dest = dir.join("out");
        let err = extract_archive_with_report(&data, &dest).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        assert!(!dest.exists());
        let err =
            extract_archive_with_password_and_report(&data, &dest, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert!(!dest.exists());
        let report =
            extract_archive_with_password_and_report(&data, &dest, Some(b"correct horse")).unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(
            fs::read(dest.join("secret.txt")).unwrap(),
            b"classified contents"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_dispatch_7z_and_rar_headers() {
        // Header-encrypted 7z: listing itself needs the
        // password through the format-neutral dispatch.
        let data = hex_fixture(include_str!("sevenzip_fixture_aes_header.hex"));
        let err = list_archive(&data).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = list_archive_with_password(&data, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        let entries = list_archive_with_password(&data, Some(b"header-pw")).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].encrypted && entries[0].decryptable);
        let err = read_archive_entry(&data, 0).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        assert_eq!(
            read_archive_entry_with_password(&data, 0, Some(b"header-pw")).unwrap(),
            b"header-encrypted secret file contents\n".repeat(4)
        );
        // Header-encrypted RAR5 through the same dispatch.
        let data = hex_fixture(include_str!("rar5_fixture_header_crypt.hex"));
        let password = "p\u{e4}ssw\u{f6}rd-rar5".as_bytes();
        let err = list_archive(&data).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let entries = list_archive_with_password(&data, Some(password)).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].encrypted && entries[0].decryptable);
        assert_eq!(
            read_archive_entry_with_password(&data, 0, Some(password)).unwrap(),
            b"header-encrypted archive payload 0123456789"
        );
        let dir = tempdir("rar-pw-dispatch");
        let dest = dir.join("out");
        assert!(extract_archive_with_password_and_report(&data, &dest, Some(b"wrong")).is_err());
        assert!(!dest.join("hidden/name.txt").exists());
        let report =
            extract_archive_with_password_and_report(&data, &dest, Some(password)).unwrap();
        assert_eq!(report.written.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_dispatch_truncation_mutation_no_panic() {
        // Parser-like surface: every truncation prefix and
        // strided single-byte mutations of an encrypted ZIP
        // and a header-encrypted 7z must error or succeed,
        // never panic, through list/read with and without a
        // password.
        use crate::zipcrypto::test_fixtures::{build_zip, FixtureEntry};
        let zip = build_zip(&[FixtureEntry::encrypted(
            "secret.txt",
            b"classified contents, long enough to mutate",
            b"correct horse",
        )]);
        let seven = hex_fixture(include_str!("sevenzip_fixture_aes_header.hex"));
        for (data, password) in [(&zip, &b"correct horse"[..]), (&seven, &b"header-pw"[..])] {
            for len in 0..=data.len() {
                let _ = list_archive_with_password(&data[..len], Some(password));
                let _ = read_archive_entry_with_password(&data[..len], 0, Some(password));
                let _ = read_archive_entry_with_password(&data[..len], 0, None);
            }
            for pos in (0..data.len()).step_by(7) {
                for flip in [0xFFu8, 0x00] {
                    let mut mutated = data.clone();
                    mutated[pos] ^= flip;
                    let _ = list_archive_with_password(&mutated, Some(password));
                    let _ = read_archive_entry_with_password(&mutated, 0, Some(password));
                }
            }
        }
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_safe_join_rejects_canonical_format_set() {
        for c in ['\u{00ad}','\u{034f}','\u{061c}','\u{115f}','\u{1160}','\u{17b4}','\u{180b}','\u{180f}','\u{200b}','\u{2028}','\u{202e}','\u{2065}','\u{2800}','\u{3164}','\u{fe0f}','\u{feff}','\u{ffa0}','\u{fff9}','\u{fffc}','\u{1bca0}','\u{1d173}','\u{e0001}','\u{e0100}','\u{13430}','\u{1343f}','\u{fdd0}','\u{fdef}','\u{fff0}','\u{fff8}','\u{fffe}','\u{ffff}','\u{1fffe}','\u{10ffff}'] {
            assert!(safe_join(Path::new("/tmp/dest"), &format!("report{c}.txt")).is_err(), "{c:?} accepted");
        }
        assert!(safe_join(Path::new("/tmp/dest"), "report.txt").is_ok());
    }
}

