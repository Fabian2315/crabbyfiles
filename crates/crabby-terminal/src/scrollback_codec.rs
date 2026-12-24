//! Scrollback compression archive: LZ77 blocks with a line
//! index (Leap-13).
//!
//! `scrollback_index.rs` indexes scrollback for search but the
//! text itself still sits in memory verbatim — 100k lines of
//! build log is tens of megabytes per pane, multiplied by tabs.
//! Real terminals compress cold scrollback (or spill it); this
//! module is the pure codec underneath that: an LZ77 block
//! compressor tuned for log text (hash-chain match search,
//! literal/match/repeat tokens), wrapped in an archive format
//! whose block table gives *random access by line* — rendering
//! or searching a viewport decompresses one ~64 KiB block, not
//! the whole history — and whose per-block CRCs mean one
//! corrupted block is detected and isolated instead of silently
//! garbling every line after it.
//!
//! Hostile-input discipline, as everywhere in this crate:
//! decompression caps (block size, archive size, token count,
//! match offset/length) are checked before allocating, match
//! offsets must point into already-produced output, lengths are
//! checked arithmetic, and a bad archive is an error value,
//! never a panic or a partial line. Compression is
//! deterministic: same input, same bytes (no hash-map iteration
//! order leaks into the output — the match search walks a
//! position chain, newest first, with a fixed candidate budget).
//!
//! The archive stores lines joined by `\n` inside blocks; a line
//! never straddles a block, so the index maps line → block
//! exactly. Lines longer than a block are truncated to
//! [`MAX_LINE_BYTES`] on ingest and counted, matching the
//! scrollback ring's own "a pathological line is not text"
//! stance. Embedded `\n`/`\r`/`\\` in a line are escaped on
//! ingest (`\\n`, `\\r`, `\\\\`) and unescaped on read, so a
//! line containing a newline cannot corrupt line addressing
//! or make the archive's own bytes undecodable (proof
//! round 4).

use crate::grid_codec::crc32;
use std::collections::HashMap;

/// Max uncompressed bytes in one block.
pub const MAX_BLOCK_BYTES: usize = 256 * 1024;
/// Target uncompressed block size when packing lines.
pub const TARGET_BLOCK_BYTES: usize = 64 * 1024;
/// Max lines in one archive.
pub const MAX_LINES: usize = 500_000;
/// Max bytes retained from one ingested line.
pub const MAX_LINE_BYTES: usize = 16 * 1024;
/// Max total uncompressed archive bytes.
pub const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
/// Max encoded archive bytes accepted by the decoder.
pub const MAX_ENCODED_BYTES: usize = 80 * 1024 * 1024;
/// Max blocks in one archive.
pub const MAX_BLOCKS: usize = 16_384;

// CSB2 (proof24): truncated/dropped counters persist
// after the block count; CSB1 archives reloaded claiming
// a lossless history. Old magic is refused, not guessed.
const MAGIC: &[u8; 4] = b"CSB2";
const TOKEN_LITERAL: u8 = 0;
const TOKEN_MATCH: u8 = 1;
const TOKEN_REPEAT: u8 = 2;
const MIN_MATCH: usize = 4;
const MAX_MATCH: usize = 4096;
const WINDOW: usize = 64 * 1024;
const MAX_CANDIDATES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    TooLarge,
    BadMagic,
    BadCrc,
    Truncated,
    BadVarint,
    BadToken,
    /// Match offset reaches before the start of the output.
    BadOffset,
    /// Produced length disagrees with the declared length.
    LengthMismatch,
    LineOutOfRange,
    BlockOutOfRange,
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CodecError::TooLarge => "scrollback archive too large",
            CodecError::BadMagic => "bad scrollback archive magic",
            CodecError::BadCrc => "scrollback block CRC mismatch",
            CodecError::Truncated => "scrollback archive truncated",
            CodecError::BadVarint => "bad varint in scrollback archive",
            CodecError::BadToken => "bad token in compressed block",
            CodecError::BadOffset => "match offset before start of block output",
            CodecError::LengthMismatch => "decompressed length mismatch",
            CodecError::LineOutOfRange => "line out of range",
            CodecError::BlockOutOfRange => "block out of range",
        })
    }
}
impl std::error::Error for CodecError {}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, CodecError> {
        let b = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or(CodecError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }
    fn varint(&mut self) -> Result<u64, CodecError> {
        let mut value: u64 = 0;
        for i in 0..10 {
            let byte = self.byte()?;
            if i == 9 && byte > 1 {
                return Err(CodecError::BadVarint);
            }
            value |= ((byte & 0x7F) as u64) << (7 * i.min(9));
            if byte & 0x80 == 0 {
                if i > 0 && byte == 0 {
                    return Err(CodecError::BadVarint);
                }
                return Ok(value);
            }
        }
        Err(CodecError::BadVarint)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::Truncated)?;
        let slice = self.bytes.get(self.pos..end).ok_or(CodecError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }
}

fn hash3(bytes: &[u8]) -> u32 {
    // FxHash-style multiply over the 3-byte key; deterministic.
    let v = (bytes[0] as u32) | (bytes[1] as u32) << 8 | (bytes[2] as u32) << 16;
    v.wrapping_mul(0x9E37_79B1) >> 16
}

/// Compress one block. Input above [`MAX_BLOCK_BYTES`] is
/// refused (callers pack lines into blocks first).
pub fn compress_block(input: &[u8]) -> Result<Vec<u8>, CodecError> {
    if input.len() > MAX_BLOCK_BYTES {
        return Err(CodecError::TooLarge);
    }
    let mut out = Vec::with_capacity(input.len() / 2 + 16);
    put_varint(&mut out, input.len() as u64);
    // Hash chains: key -> positions, newest last.
    let mut chains: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut literal_start = 0usize;
    let mut i = 0usize;

    let flush_literals = |out: &mut Vec<u8>, from: usize, to: usize| {
        if to > from {
            out.push(TOKEN_LITERAL);
            put_varint(out, (to - from) as u64);
            out.extend_from_slice(&input[from..to]);
        }
    };

    while i < input.len() {
        // Repeat token: long runs of one byte (padding, rules).
        if i + 8 <= input.len() && input[i..i + 8].iter().all(|&b| b == input[i]) {
            let mut j = i + 8;
            while j < input.len() && input[j] == input[i] && j - i < MAX_MATCH {
                j += 1;
            }
            flush_literals(&mut out, literal_start, i);
            out.push(TOKEN_REPEAT);
            put_varint(&mut out, (j - i) as u64);
            out.push(input[i]);
            i = j;
            literal_start = i;
            continue;
        }
        // Match search over the hash chain, newest first.
        let mut best: Option<(usize, usize)> = None; // (offset, len)
        if i + MIN_MATCH <= input.len() {
            if let Some(positions) = chains.get(&hash3(&input[i..i + 3])) {
                for &pos in positions.iter().rev().take(MAX_CANDIDATES) {
                    if pos >= i || i - pos > WINDOW {
                        continue;
                    }
                    let max_len = MAX_MATCH.min(input.len() - i);
                    let mut len = 0usize;
                    while len < max_len && input[pos + len] == input[i + len] {
                        len += 1;
                    }
                    if len >= MIN_MATCH && best.map(|(_, bl)| len > bl).unwrap_or(true) {
                        best = Some((i - pos, len));
                        if len >= 128 {
                            break; // good enough; keep it fast
                        }
                    }
                }
            }
        }
        match best {
            Some((offset, len)) => {
                flush_literals(&mut out, literal_start, i);
                out.push(TOKEN_MATCH);
                put_varint(&mut out, offset as u64);
                put_varint(&mut out, len as u64);
                // Index positions inside the match sparsely so
                // later matches can still anchor mid-run.
                let mut p = i;
                while p < i + len && p + 3 <= input.len() {
                    chains.entry(hash3(&input[p..p + 3])).or_default().push(p);
                    p += 16;
                }
                i += len;
                literal_start = i;
            }
            None => {
                if i + 3 <= input.len() {
                    chains.entry(hash3(&input[i..i + 3])).or_default().push(i);
                }
                i += 1;
            }
        }
    }
    flush_literals(&mut out, literal_start, input.len());
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Decompress one block produced by [`compress_block`]. Total on
/// hostile input; output is capped before it is built.
pub fn decompress_block(bytes: &[u8]) -> Result<Vec<u8>, CodecError> {
    if bytes.len() > MAX_BLOCK_BYTES + MAX_BLOCK_BYTES / 2 + 64 {
        return Err(CodecError::TooLarge);
    }
    if bytes.len() < 5 {
        return Err(CodecError::Truncated);
    }
    let (body, trailer) = bytes.split_at(bytes.len() - 4);
    let stored = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if crc32(body) != stored {
        return Err(CodecError::BadCrc);
    }
    let mut reader = Reader {
        bytes: body,
        pos: 0,
    };
    let declared = reader.varint()?;
    if declared > MAX_BLOCK_BYTES as u64 {
        return Err(CodecError::TooLarge);
    }
    let declared = declared as usize;
    let mut out: Vec<u8> = Vec::with_capacity(declared);
    let mut tokens = 0usize;
    while reader.remaining() > 0 {
        tokens += 1;
        if tokens > MAX_BLOCK_BYTES {
            return Err(CodecError::BadToken);
        }
        match reader.byte()? {
            TOKEN_LITERAL => {
                let len = reader.varint()? as usize;
                if len == 0
                    || out
                        .len()
                        .checked_add(len)
                        .map(|n| n > declared)
                        .unwrap_or(true)
                {
                    return Err(CodecError::LengthMismatch);
                }
                out.extend_from_slice(reader.take(len)?);
            }
            TOKEN_MATCH => {
                let offset = reader.varint()? as usize;
                let len = reader.varint()? as usize;
                if offset == 0 || offset > out.len() || offset > WINDOW {
                    return Err(CodecError::BadOffset);
                }
                if len == 0
                    || len > MAX_MATCH
                    || out
                        .len()
                        .checked_add(len)
                        .map(|n| n > declared)
                        .unwrap_or(true)
                {
                    return Err(CodecError::LengthMismatch);
                }
                // Byte-by-byte: overlapping matches (offset < len)
                // are how runs encode, so copy must see new bytes.
                let start = out.len() - offset;
                for k in 0..len {
                    let b = out[start + k];
                    out.push(b);
                }
            }
            TOKEN_REPEAT => {
                let len = reader.varint()? as usize;
                let byte = reader.byte()?;
                if len == 0
                    || len > MAX_MATCH
                    || out
                        .len()
                        .checked_add(len)
                        .map(|n| n > declared)
                        .unwrap_or(true)
                {
                    return Err(CodecError::LengthMismatch);
                }
                out.resize(out.len() + len, byte);
            }
            _ => return Err(CodecError::BadToken),
        }
    }
    if out.len() != declared {
        return Err(CodecError::LengthMismatch);
    }
    Ok(out)
}

/// One archive block's index entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockInfo {
    pub first_line: usize,
    pub line_count: usize,
    pub orig_bytes: usize,
    pub encoded_bytes: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveStats {
    pub lines: usize,
    pub blocks: usize,
    pub orig_bytes: usize,
    pub encoded_bytes: usize,
    pub truncated_lines: usize,
    pub dropped_lines: usize,
}

impl ArchiveStats {
    pub fn ratio_permille(&self) -> usize {
        if self.orig_bytes == 0 {
            return 0;
        }
        self.encoded_bytes.saturating_mul(1000) / self.orig_bytes
    }
    pub fn saved_bytes(&self) -> usize {
        self.orig_bytes.saturating_sub(self.encoded_bytes)
    }
}

/// A compressed scrollback archive with line random access.
/// Holds the encoded form (what would sit in memory / on disk);
/// [`Archive::to_bytes`] / [`Archive::from_bytes`] round-trip it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Archive {
    blocks: Vec<BlockInfo>,
    /// Encoded block payloads, concatenated.
    data: Vec<u8>,
    /// Byte offset of each block within `data`.
    offsets: Vec<usize>,
    truncated_lines: usize,
    dropped_lines: usize,
}

/// Escape one line for storage: `\\`, `\n` and `\r` become
/// two-byte sequences, so the stored form contains no raw
/// newline but the terminator. Truncates (counted by the
/// caller via the returned flag) so the *stored* form fits
/// [`MAX_LINE_BYTES`] — the decoder's per-line cap — even
/// when escaping expands the line.
fn escape_line(line: &str) -> (String, bool) {
    let mut out = String::with_capacity(line.len().min(MAX_LINE_BYTES));
    let mut truncated = false;
    for ch in line.chars() {
        // Controls (except tab, stored raw) are escaped so
        // the stored form is canonical and a crafted archive
        // carrying raw ESC/C1 can be refused (proof 12).
        let esc: String = match ch {
            '\\' => "\\\\".to_string(),
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            c if (c as u32) < 0x20 && c != '\t' || (0x7F..=0x9F).contains(&(c as u32)) => {
                format!("\\u{{{:x}}}", c as u32)
            }
            _ => String::new(),
        };
        let piece_len = if esc.is_empty() {
            ch.len_utf8()
        } else {
            esc.len()
        };
        if out.len() + piece_len > MAX_LINE_BYTES {
            truncated = true;
            break;
        }
        if esc.is_empty() {
            out.push(ch);
        } else {
            out.push_str(&esc);
        }
    }
    (out, truncated)
}

/// Is `stored` exactly a form [`escape_line`] emits?
fn stored_line_is_canonical(stored: &str) -> bool {
    let mut chars = stored.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some('n' | 'r' | '\\') => {}
                Some('u') => {
                    if chars.next() != Some('{') {
                        return false;
                    }
                    let mut hex = String::new();
                    loop {
                        match chars.next() {
                            Some('}') => break,
                            Some(c) if c.is_ascii_hexdigit() && !c.is_ascii_uppercase() => {
                                hex.push(c);
                                if hex.len() > 6 {
                                    return false;
                                }
                            }
                            _ => return false,
                        }
                    }
                    if hex.is_empty() || (hex.len() > 1 && hex.starts_with('0')) {
                        return false;
                    }
                    let Ok(cp) = u32::from_str_radix(&hex, 16) else {
                        return false;
                    };
                    // Only controls without a short form.
                    if !((cp < 0x20 && cp != 0x09 && cp != 0x0A && cp != 0x0D)
                        || (0x7F..=0x9F).contains(&cp))
                    {
                        return false;
                    }
                }
                _ => return false,
            },
            c if (c as u32) < 0x20 && c != '\t' => return false,
            c if (0x7F..=0x9F).contains(&(c as u32)) => return false,
            _ => {}
        }
    }
    true
}

/// Inverse of [`escape_line`]. Unknown escapes are kept
/// literal here; [`Archive::from_bytes`] refuses them, so
/// this only ever sees canonical stored forms in practice.
fn unescape_line(stored: &str) -> String {
    if !stored.contains('\\') {
        return stored.to_string();
    }
    let mut out = String::with_capacity(stored.len());
    let mut chars = stored.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some('u') if chars.peek() == Some(&'{') => {
                chars.next();
                let mut hex = String::new();
                for c in chars.by_ref() {
                    if c == '}' {
                        break;
                    }
                    hex.push(c);
                }
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(c) => out.push(c),
                    None => {
                        out.push_str("\\u{");
                        out.push_str(&hex);
                        out.push('}');
                    }
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

impl Archive {
    /// Pack lines into blocks. Caps: excess lines/bytes are
    /// dropped from the *end* and counted (the ring keeps the
    /// newest; ingest order here is oldest-first, so callers
    /// evicting should use [`Archive::evict_before`]).
    pub fn from_lines(lines: &[&str]) -> Archive {
        let mut blocks = Vec::new();
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        let mut truncated_lines = 0usize;
        let mut dropped_lines = 0usize;
        let mut total_orig = 0usize;

        let mut current: Vec<u8> = Vec::new();
        let mut current_first = 0usize;
        let mut current_lines = 0usize;

        let flush = |current: &mut Vec<u8>,
                     first: usize,
                     count: usize,
                     blocks: &mut Vec<BlockInfo>,
                     data: &mut Vec<u8>,
                     offsets: &mut Vec<usize>| {
            if count == 0 {
                return;
            }
            // current is capped well under MAX_BLOCK_BYTES by packing.
            if let Ok(encoded) = compress_block(current) {
                offsets.push(data.len());
                blocks.push(BlockInfo {
                    first_line: first,
                    line_count: count,
                    orig_bytes: current.len(),
                    encoded_bytes: encoded.len(),
                });
                data.extend_from_slice(&encoded);
            }
            current.clear();
        };

        for (index, line) in lines.iter().enumerate() {
            if index >= MAX_LINES || blocks.len() >= MAX_BLOCKS {
                dropped_lines += lines.len() - index;
                break;
            }
            let (text, truncated) = escape_line(line);
            if truncated {
                truncated_lines += 1;
            }
            let need = text.len() + 1; // + '\n'
                                       // Charge the cap *before* adding (proof round 4:
                                       // checking `total >= MAX` first let a maximal
                                       // archive overshoot MAX_ARCHIVE_BYTES, and its
                                       // own decoder then refused it).
            if total_orig + need > MAX_ARCHIVE_BYTES {
                dropped_lines += lines.len() - index;
                break;
            }
            if current_lines > 0 && current.len() + need > TARGET_BLOCK_BYTES {
                flush(
                    &mut current,
                    current_first,
                    current_lines,
                    &mut blocks,
                    &mut data,
                    &mut offsets,
                );
                current_first = index;
                current_lines = 0;
            }
            if current_lines == 0 {
                current_first = index;
            }
            current.extend_from_slice(text.as_bytes());
            current.push(b'\n');
            current_lines += 1;
            total_orig += need;
        }
        if blocks.len() >= MAX_BLOCKS && current_lines > 0 {
            // The final flush must not mint block MAX+1,
            // which the decoder would refuse.
            dropped_lines += current_lines;
        } else {
            flush(
                &mut current,
                current_first,
                current_lines,
                &mut blocks,
                &mut data,
                &mut offsets,
            );
        }
        Archive {
            blocks,
            data,
            offsets,
            truncated_lines,
            dropped_lines,
        }
    }

    pub fn stats(&self) -> ArchiveStats {
        ArchiveStats {
            lines: self.blocks.iter().map(|b| b.line_count).sum(),
            blocks: self.blocks.len(),
            orig_bytes: self.blocks.iter().map(|b| b.orig_bytes).sum(),
            encoded_bytes: self.data.len(),
            truncated_lines: self.truncated_lines,
            dropped_lines: self.dropped_lines,
        }
    }

    pub fn line_count(&self) -> usize {
        self.blocks.iter().map(|b| b.line_count).sum()
    }

    pub fn blocks(&self) -> &[BlockInfo] {
        &self.blocks
    }

    fn block_bytes(&self, block: usize) -> Result<&[u8], CodecError> {
        let info = self.blocks.get(block).ok_or(CodecError::BlockOutOfRange)?;
        let start = *self.offsets.get(block).ok_or(CodecError::BlockOutOfRange)?;
        let end = start
            .checked_add(info.encoded_bytes)
            .ok_or(CodecError::Truncated)?;
        self.data.get(start..end).ok_or(CodecError::Truncated)
    }

    /// Decompress one block's text (lines joined by `\n`, with a
    /// trailing newline). Only that block is touched.
    pub fn block_text(&self, block: usize) -> Result<String, CodecError> {
        let raw = decompress_block(self.block_bytes(block)?)?;
        // Ingest was &str, so valid UTF-8; a crafted archive may
        // not be — lossy conversion keeps this total. Stored
        // lines are unescaped; each keeps its trailing '\n'.
        let stored = std::str::from_utf8(&raw).map_err(|_| CodecError::BadToken)?;
        let count = self.blocks.get(block).map(|b| b.line_count).unwrap_or(0);
        let mut out = String::with_capacity(stored.len());
        for stored_line in stored.split('\n').take(count) {
            out.push_str(&unescape_line(stored_line));
            out.push('\n');
        }
        Ok(out)
    }

    /// Which block holds `line` (binary search over the index).
    pub fn block_for_line(&self, line: usize) -> Option<usize> {
        let mut lo = 0usize;
        let mut hi = self.blocks.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let info = &self.blocks[mid];
            if line < info.first_line {
                hi = mid;
            } else if line >= info.first_line + info.line_count {
                lo = mid + 1;
            } else {
                return Some(mid);
            }
        }
        None
    }

    /// One line by absolute index, decompressing only its block.
    pub fn line(&self, line: usize) -> Result<String, CodecError> {
        let block = self
            .block_for_line(line)
            .ok_or(CodecError::LineOutOfRange)?;
        let info = self.blocks[block];
        if line - info.first_line >= info.line_count {
            return Err(CodecError::LineOutOfRange);
        }
        let raw = decompress_block(self.block_bytes(block)?)?;
        let stored = std::str::from_utf8(&raw).map_err(|_| CodecError::BadToken)?;
        // Split on '\n' only: str::lines() also eats a
        // trailing '\r', silently altering the line.
        stored
            .split('\n')
            .take(info.line_count)
            .nth(line - info.first_line)
            .map(unescape_line)
            .ok_or(CodecError::LineOutOfRange)
    }

    /// A bounded range of lines `[start, start+count)`, clamped
    /// to the archive's *absolute* line range (surviving lines
    /// keep their indexes after [`Archive::evict_before`], so
    /// clamping against the surviving count would reject valid
    /// post-eviction ranges); decompresses each touched block
    /// once. Output is capped twice over, so a crafted archive
    /// whose payloads contain far more newlines than the block
    /// table claims cannot amplify into unbounded strings:
    /// at most `line_count` lines are taken from any block, and
    /// at most `count` lines are returned in total.
    pub fn lines(&self, start: usize, count: usize) -> Result<Vec<String>, CodecError> {
        let absolute_end = self
            .blocks
            .iter()
            .map(|b| b.first_line.saturating_add(b.line_count))
            .max()
            .unwrap_or(0);
        if count == 0 {
            return if start < absolute_end || (self.blocks.is_empty() && start == 0) {
                Ok(Vec::new())
            } else {
                Err(CodecError::LineOutOfRange)
            };
        }
        if start >= absolute_end {
            return Err(CodecError::LineOutOfRange);
        }
        let end = start.saturating_add(count).min(absolute_end);
        let mut out = Vec::with_capacity((end - start).min(count).min(MAX_LINES));
        for (block, info) in self.blocks.iter().enumerate() {
            if out.len() >= count {
                break;
            }
            let block_end = info.first_line.saturating_add(info.line_count);
            if block_end <= start || info.first_line >= end {
                continue;
            }
            let raw = decompress_block(self.block_bytes(block)?)?;
            let stored = std::str::from_utf8(&raw).map_err(|_| CodecError::BadToken)?;
            // Cap per block at the claimed line_count: extra
            // newlines in a crafted payload are not lines.
            for (k, text_line) in stored.split('\n').take(info.line_count).enumerate() {
                if out.len() >= count {
                    break;
                }
                let absolute = info.first_line + k;
                if absolute >= start && absolute < end {
                    out.push(unescape_line(text_line));
                }
            }
        }
        if out.is_empty() {
            return Err(CodecError::LineOutOfRange);
        }
        Ok(out)
    }

    /// Evict whole blocks ending at or before `line` (ring
    /// eviction of cold history). Returns lines evicted; the
    /// block containing `line` is kept whole, so eviction is
    /// block-granular and never rewrites surviving blocks.
    /// Remaining lines keep their absolute indexes.
    pub fn evict_before(&mut self, line: usize) -> usize {
        let mut evicted = 0usize;
        let mut keep_from = 0usize;
        for (i, info) in self.blocks.iter().enumerate() {
            if info.first_line + info.line_count <= line {
                evicted += info.line_count;
                keep_from = i + 1;
            } else {
                break;
            }
        }
        if keep_from == 0 {
            return 0;
        }
        let byte_start = if keep_from < self.offsets.len() {
            self.offsets[keep_from]
        } else {
            self.data.len()
        };
        self.data.drain(..byte_start);
        self.blocks.drain(..keep_from);
        self.offsets.drain(..keep_from);
        for offset in self.offsets.iter_mut() {
            *offset -= byte_start;
        }
        evicted
    }

    /// Serialize: magic, block table, then block payloads.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() + self.blocks.len() * 16 + 8);
        out.extend_from_slice(MAGIC);
        put_varint(&mut out, self.blocks.len() as u64);
        put_varint(&mut out, self.truncated_lines as u64);
        put_varint(&mut out, self.dropped_lines as u64);
        for info in &self.blocks {
            put_varint(&mut out, info.first_line as u64);
            put_varint(&mut out, info.line_count as u64);
            put_varint(&mut out, info.orig_bytes as u64);
            put_varint(&mut out, info.encoded_bytes as u64);
        }
        out.extend_from_slice(&self.data);
        out
    }

    /// Parse a serialized archive. The table is fully validated
    /// (caps, monotonic line ranges, payload extents) and every
    /// block payload is decompressed and checked against its
    /// table entry — declared/original length, newline count
    /// versus `line_count`, per-line length cap — before the
    /// archive is accepted. A table that understates its
    /// payloads (the decompression-amplification shape: few
    /// claimed lines, a payload of nothing but newlines) is
    /// refused here rather than exploding on first read.
    pub fn from_bytes(bytes: &[u8]) -> Result<Archive, CodecError> {
        if bytes.len() > MAX_ENCODED_BYTES {
            return Err(CodecError::TooLarge);
        }
        if bytes.len() >= MAGIC.len() && &bytes[..4] != MAGIC {
            return Err(CodecError::BadMagic);
        }
        if bytes.len() < MAGIC.len() + 1 {
            return Err(CodecError::Truncated);
        }
        let mut reader = Reader { bytes, pos: 4 };
        let block_count = reader.varint()?;
        let truncated_lines = reader.varint()?;
        let dropped_lines = reader.varint()?;
        if truncated_lines > MAX_LINES as u64 || dropped_lines > MAX_LINES as u64 {
            return Err(CodecError::TooLarge);
        }
        if block_count > MAX_BLOCKS as u64 {
            return Err(CodecError::TooLarge);
        }
        let mut blocks = Vec::with_capacity(block_count as usize);
        let mut offsets = Vec::with_capacity(block_count as usize);
        let mut data_len = 0usize;
        let mut total_lines = 0usize;
        let mut total_orig = 0usize;
        let mut prev_end: Option<usize> = None;
        for _ in 0..block_count {
            let first_line = reader.varint()? as usize;
            let line_count = reader.varint()? as usize;
            let orig_bytes = reader.varint()? as usize;
            let encoded_bytes = reader.varint()? as usize;
            if line_count == 0
                || orig_bytes > MAX_BLOCK_BYTES
                || encoded_bytes == 0
                || encoded_bytes > MAX_BLOCK_BYTES + MAX_BLOCK_BYTES / 2 + 64
            {
                return Err(CodecError::TooLarge);
            }
            // Each stored line is its text (capped at ingest)
            // plus one '\n': orig_bytes must be consistent with
            // line_count before the payload is even looked at.
            let max_orig = line_count
                .checked_mul(MAX_LINE_BYTES + 1)
                .ok_or(CodecError::TooLarge)?;
            if orig_bytes < line_count || orig_bytes > max_orig {
                return Err(CodecError::LengthMismatch);
            }
            if let Some(end) = prev_end {
                // Internal gaps are not produced by ingest or
                // eviction (only the first block may start
                // above zero); accepting one lets lines()
                // silently compact missing lines away.
                if first_line != end {
                    return Err(CodecError::LengthMismatch);
                }
            }
            prev_end = Some(
                first_line
                    .checked_add(line_count)
                    .ok_or(CodecError::TooLarge)?,
            );
            // Absolute line indices live in the MAX_LINES
            // domain ingest/eviction produce; a block
            // starting past it is crafted (proof25).
            if prev_end.is_some_and(|end| end > MAX_LINES) {
                return Err(CodecError::TooLarge);
            }
            total_lines = total_lines
                .checked_add(line_count)
                .ok_or(CodecError::TooLarge)?;
            total_orig = total_orig
                .checked_add(orig_bytes)
                .ok_or(CodecError::TooLarge)?;
            if total_lines > MAX_LINES || total_orig > MAX_ARCHIVE_BYTES {
                return Err(CodecError::TooLarge);
            }
            offsets.push(data_len);
            data_len = data_len
                .checked_add(encoded_bytes)
                .ok_or(CodecError::TooLarge)?;
            blocks.push(BlockInfo {
                first_line,
                line_count,
                orig_bytes,
                encoded_bytes,
            });
        }
        let data = reader.take(data_len)?.to_vec();
        if reader.remaining() != 0 {
            return Err(CodecError::LengthMismatch);
        }
        // Validate every payload against its table entry: the
        // decompressed length must equal orig_bytes, it must
        // end each of exactly line_count lines with '\n', and
        // no line may exceed the ingest cap. This is what stops
        // a small crafted archive from claiming few lines while
        // its payloads decompress to millions of them.
        for (info, &offset) in blocks.iter().zip(offsets.iter()) {
            let end = offset
                .checked_add(info.encoded_bytes)
                .ok_or(CodecError::Truncated)?;
            let payload = data.get(offset..end).ok_or(CodecError::Truncated)?;
            let raw = decompress_block(payload)?;
            if raw.len() != info.orig_bytes {
                return Err(CodecError::LengthMismatch);
            }
            let mut lines_seen = 0usize;
            let mut line_start = 0usize;
            for (i, &byte) in raw.iter().enumerate() {
                if byte == b'\n' {
                    if i - line_start > MAX_LINE_BYTES {
                        return Err(CodecError::LengthMismatch);
                    }
                    lines_seen += 1;
                    line_start = i + 1;
                }
            }
            if lines_seen != info.line_count || line_start != raw.len() {
                return Err(CodecError::LengthMismatch);
            }
            // Stored form must be canonical UTF-8 with only
            // the escapes ingest emits: raw ESC/C1, invalid
            // UTF-8 and unknown escapes are refused, not
            // lossy-repaired on read (proof 12).
            let text = std::str::from_utf8(&raw).map_err(|_| CodecError::BadToken)?;
            for stored_line in text.split('\n').take(info.line_count) {
                if !stored_line_is_canonical(stored_line) {
                    return Err(CodecError::BadToken);
                }
            }
        }
        Ok(Archive {
            blocks,
            data,
            offsets,
            truncated_lines: truncated_lines as usize,
            dropped_lines: dropped_lines as usize,
        })
    }
}

/// Counts-only summary for agent/audit surfaces.
pub fn summary(stats: &ArchiveStats) -> String {
    format!(
        "scrollback archive: {} line(s) in {} block(s), {} -> {} byte(s) ({} permille, saved {}), {} truncated, {} dropped",
        stats.lines,
        stats.blocks,
        stats.orig_bytes,
        stats.encoded_bytes,
        stats.ratio_permille(),
        stats.saved_bytes(),
        stats.truncated_lines,
        stats.dropped_lines
    )
}

/// Estimate archive stats for `lines` lines averaging
/// `avg_bytes`, without holding any text (planner surface).
/// Assumes log-like compressibility; the estimate says so by
/// being an estimate, and the real codec is the authority.
pub fn estimate(lines: usize, avg_bytes: usize) -> ArchiveStats {
    // Honest retention (proof22): the old estimate
    // claimed impossible retained lines with zero
    // dropped when the archive-byte cap bit, and hid
    // lines past MAX_LINES entirely.
    let avg = avg_bytes.min(MAX_LINE_BYTES);
    let per_line = avg.saturating_add(1);
    let retained = lines
        .min(MAX_LINES)
        .min(MAX_ARCHIVE_BYTES / per_line.max(1));
    let orig = retained.saturating_mul(per_line).min(MAX_ARCHIVE_BYTES);
    let blocks = orig
        .div_ceil(TARGET_BLOCK_BYTES)
        .max(usize::from(retained > 0));
    // ~350 permille is typical for build-log text with this codec.
    let encoded = orig.saturating_mul(350) / 1000 + blocks.saturating_mul(16);
    ArchiveStats {
        lines: retained,
        blocks,
        orig_bytes: orig,
        encoded_bytes: encoded,
        truncated_lines: if avg_bytes > MAX_LINE_BYTES {
            retained
        } else {
            0
        },
        dropped_lines: lines.saturating_sub(retained),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(n: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..n)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            })
            .collect()
    }

    #[test]
    fn block_round_trips() {
        for input in [
            Vec::new(),
            b"a".to_vec(),
            b"hello hello hello hello world".to_vec(),
            vec![b' '; 10_000],
            pseudo_random(5_000, 42),
            (0..20_000).map(|i| b"abcdefgh"[i % 8]).collect::<Vec<u8>>(),
        ] {
            let encoded = compress_block(&input).unwrap();
            assert_eq!(decompress_block(&encoded).unwrap(), input);
        }
    }

    #[test]
    fn repetitive_text_compresses_well() {
        let line = "2026-12-18T23:00:00 INFO  worker: job finished ok in 12ms\n";
        let input = line.repeat(1000);
        let encoded = compress_block(input.as_bytes()).unwrap();
        assert!(
            encoded.len() * 10 < input.len(),
            "{} -> {}",
            input.len(),
            encoded.len()
        );
        // Incompressible data expands only by token overhead.
        let noise = pseudo_random(10_000, 7);
        let encoded = compress_block(&noise).unwrap();
        assert!(encoded.len() < noise.len() + noise.len() / 20 + 64);
    }

    #[test]
    fn compression_is_deterministic() {
        let input = b"the quick brown fox jumps over the lazy dog. ".repeat(50);
        assert_eq!(
            compress_block(&input).unwrap(),
            compress_block(&input).unwrap()
        );
    }

    #[test]
    fn hostile_blocks_refused() {
        let mut encoded = compress_block(b"hello world hello").unwrap();
        encoded[3] ^= 0xFF;
        assert_eq!(decompress_block(&encoded), Err(CodecError::BadCrc));
        assert_eq!(decompress_block(b""), Err(CodecError::Truncated));
        assert_eq!(
            compress_block(&vec![0u8; MAX_BLOCK_BYTES + 1]),
            Err(CodecError::TooLarge)
        );
        // Crafted match offset before output start, valid CRC.
        let mut evil = Vec::new();
        put_varint(&mut evil, 100);
        evil.push(TOKEN_MATCH);
        put_varint(&mut evil, 5);
        put_varint(&mut evil, 10);
        let crc = crc32(&evil);
        evil.extend_from_slice(&crc.to_le_bytes());
        assert_eq!(decompress_block(&evil), Err(CodecError::BadOffset));
        // Declared length beyond the cap.
        let mut evil = Vec::new();
        put_varint(&mut evil, (MAX_BLOCK_BYTES + 1) as u64);
        let crc = crc32(&evil);
        evil.extend_from_slice(&crc.to_le_bytes());
        assert_eq!(decompress_block(&evil), Err(CodecError::TooLarge));
    }

    #[test]
    fn archive_line_random_access() {
        let owned: Vec<String> = (0..5000)
            .map(|i| format!("line {i}: some log text here"))
            .collect();
        let lines: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        let archive = Archive::from_lines(&lines);
        assert_eq!(archive.line_count(), 5000);
        assert!(archive.stats().blocks > 1);
        assert_eq!(archive.line(0).unwrap(), owned[0]);
        assert_eq!(archive.line(4999).unwrap(), owned[4999]);
        assert_eq!(archive.line(2500).unwrap(), owned[2500]);
        assert_eq!(archive.line(5000), Err(CodecError::LineOutOfRange));
        let range = archive.lines(4995, 100).unwrap();
        assert_eq!(range.len(), 5);
        assert_eq!(range[4], owned[4999]);
    }

    #[test]
    fn archive_serializes_and_validates() {
        let owned: Vec<String> = (0..300).map(|i| format!("entry {i}")).collect();
        let lines: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        let archive = Archive::from_lines(&lines);
        let bytes = archive.to_bytes();
        let back = Archive::from_bytes(&bytes).unwrap();
        assert_eq!(back.line(299).unwrap(), owned[299]);
        assert_eq!(Archive::from_bytes(b"XXXX"), Err(CodecError::BadMagic));
        let mut truncated = bytes.clone();
        truncated.pop();
        assert!(Archive::from_bytes(&truncated).is_err());
    }

    #[test]
    fn eviction_is_block_granular_and_keeps_indexes() {
        let owned: Vec<String> = (0..5000)
            .map(|i| format!("line {i}: some log text here"))
            .collect();
        let lines: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        let mut archive = Archive::from_lines(&lines);
        let evicted = archive.evict_before(4000);
        assert!(evicted > 0 && evicted <= 4000);
        assert_eq!(archive.line(4999).unwrap(), owned[4999]);
        assert_eq!(archive.line(0), Err(CodecError::LineOutOfRange));
    }

    #[test]
    fn long_lines_truncated_and_counted() {
        let long = "x".repeat(MAX_LINE_BYTES + 5000);
        let archive = Archive::from_lines(&[long.as_str(), "short"]);
        assert_eq!(archive.stats().truncated_lines, 1);
        assert_eq!(archive.line(0).unwrap().len(), MAX_LINE_BYTES);
        assert_eq!(archive.line(1).unwrap(), "short");
    }

    #[test]
    fn empty_archive() {
        let archive = Archive::from_lines(&[]);
        assert_eq!(archive.line_count(), 0);
        assert_eq!(archive.lines(0, 0).unwrap().len(), 0);
        assert_eq!(archive.line(0), Err(CodecError::LineOutOfRange));
        let back = Archive::from_bytes(&archive.to_bytes()).unwrap();
        assert_eq!(back.line_count(), 0);
    }

    #[test]
    fn crafted_archive_understating_lines_refused() {
        // Regression (Glint #687.1): blocks claiming few lines
        // whose payloads are solid newlines must not amplify.
        // Build a table by hand: 100 blocks, 30 claimed lines
        // each, payload = 262144 newlines compressed small.
        let payload = compress_block(&vec![b'\n'; MAX_BLOCK_BYTES]).unwrap();
        assert!(payload.len() < 1024, "payload {} bytes", payload.len());
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        put_varint(&mut bytes, 100);
        put_varint(&mut bytes, 0); // truncated_lines (proof24)
        put_varint(&mut bytes, 0); // dropped_lines
        for b in 0..100usize {
            put_varint(&mut bytes, (b * 30) as u64);
            put_varint(&mut bytes, 30);
            put_varint(&mut bytes, MAX_BLOCK_BYTES as u64);
            put_varint(&mut bytes, payload.len() as u64);
        }
        for _ in 0..100 {
            bytes.extend_from_slice(&payload);
        }
        assert_eq!(Archive::from_bytes(&bytes), Err(CodecError::LengthMismatch));
        // orig_bytes inconsistent with line_count alone refuses too.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        put_varint(&mut bytes, 1);
        put_varint(&mut bytes, 0); // truncated_lines (proof24)
        put_varint(&mut bytes, 0); // dropped_lines
        put_varint(&mut bytes, 0);
        put_varint(&mut bytes, 1); // one line...
        put_varint(&mut bytes, (MAX_LINE_BYTES + 2) as u64); // ...too many bytes
        put_varint(&mut bytes, payload.len() as u64);
        bytes.extend_from_slice(&payload);
        assert_eq!(Archive::from_bytes(&bytes), Err(CodecError::LengthMismatch));
    }

    #[test]
    fn lines_capped_per_block_and_total() {
        // Even if an Archive value somehow holds an overstated
        // payload (constructed directly here, bypassing
        // from_bytes), lines() takes at most line_count per
        // block and count overall.
        let payload = compress_block(&vec![b'\n'; 10_000]).unwrap();
        let archive = Archive {
            blocks: vec![BlockInfo {
                first_line: 0,
                line_count: 3,
                orig_bytes: 10_000,
                encoded_bytes: payload.len(),
            }],
            data: payload,
            offsets: vec![0],
            truncated_lines: 0,
            dropped_lines: 0,
        };
        assert_eq!(archive.lines(0, 3000).unwrap().len(), 3);
        assert_eq!(archive.lines(0, 2).unwrap().len(), 2);
        assert_eq!(archive.line(2).unwrap(), "");
        assert_eq!(archive.line(3), Err(CodecError::LineOutOfRange));
    }

    #[test]
    fn lines_works_after_eviction() {
        // Regression (Glint #687.5): absolute indexes survive
        // eviction, so lines() must clamp against the absolute
        // end, not the surviving count.
        let owned: Vec<String> = (0..5000)
            .map(|i| format!("line {i}: some log text here"))
            .collect();
        let lines: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        let mut archive = Archive::from_lines(&lines);
        let evicted = archive.evict_before(4000);
        assert!(evicted > 0);
        assert_eq!(archive.line(4500).unwrap(), owned[4500]);
        let range = archive.lines(4500, 2).unwrap();
        assert_eq!(range, vec![owned[4500].clone(), owned[4501].clone()]);
        // Range running past the absolute end clamps.
        assert_eq!(archive.lines(4998, 100).unwrap().len(), 2);
        // Fully evicted / past-end ranges still error.
        assert_eq!(archive.lines(5000, 1), Err(CodecError::LineOutOfRange));
        // A range starting in the evicted prefix returns the
        // surviving overlap.
        let overlap = archive.lines(0, 5000).unwrap();
        assert_eq!(overlap.len(), archive.line_count());
        assert_eq!(overlap[overlap.len() - 1], owned[4999]);
    }

    #[test]
    fn estimate_and_summary_counts_only() {
        let stats = estimate(100_000, 80);
        assert_eq!(stats.lines, 100_000);
        assert!(stats.encoded_bytes < stats.orig_bytes);
        let s = summary(&stats);
        assert!(s.contains("100000 line(s)"));
    }
}
