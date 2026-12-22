//! Leap-13 payload compression: a small self-describing
//! container ("CRBZC1") around three real codecs — stored,
//! LZ77 (hash-chain matcher with lazy evaluation) and
//! canonical Huffman coding with package-merge length
//! limiting — picking whichever candidate is smallest.
//! Huffman is tried over both the raw bytes and the LZ77
//! token stream, so text, repetitive logs and already-dense
//! payloads each land on a sensible mode.
//!
//! Privacy: the byte-level codec is generic (like the other
//! codecs in this crate), but every text/entry/history
//! wrapper refuses sensitive content outright — sensitive
//! entries are never compressed, never counted in history
//! reports, and decompression to text refuses output that
//! looks sensitive, so this module can never become an
//! export path for secrets.
//!
//! Hostile-input stance: hard caps on input, output, token
//! count and match length; every header field is validated
//! before allocation; Kraft sums are checked so a crafted
//! code-length table cannot over-subscribe the code space;
//! all length arithmetic is checked. No panics.

use std::collections::HashMap;

use crate::bundle::crc32;
use crate::model::{looks_sensitive, Entry, History};

pub const MAX_COMPRESS_INPUT_BYTES: usize = 1 << 20;
pub const MAX_DECOMPRESS_OUTPUT_BYTES: usize = 1 << 20;
pub const MAX_COMPRESS_TOKENS: usize = 1 << 19;
pub const MAX_HISTORY_SCAN_ENTRIES: usize = 512;
/// Total input bytes one history report may feed through
/// the codecs. Without it, 512 entries at the 1 MiB input
/// cap meant ~512 MiB of LZ+Huffman work per call.
pub const MAX_HISTORY_SCAN_BYTES: usize = 4 << 20;
/// Total input bytes one history report may feed through
/// sensitivity detection (`Entry::is_sensitive`, i.e.
/// `looks_sensitive` for flag-false entries: dozens of
/// full-text passes plus a lowercase copy). Every entry
/// reaching that check is charged its full length against
/// this budget, whether it turns out sensitive or not;
/// charging only included entries left flag-false
/// secret-looking entries uncharged, so 4096 examined
/// ~1 MiB entries meant ~4 GiB of scan input per call.
/// An entry that would exceed the remaining budget is
/// skipped unscanned and never included unchecked.
pub const MAX_HISTORY_SENSITIVITY_SCAN_BYTES: usize = MAX_HISTORY_SCAN_BYTES;
/// Entries examined (including sensitive/oversized skips)
/// per history report, so a huge history cannot make the
/// scan itself unbounded.
const MAX_HISTORY_EXAMINED_ENTRIES: usize = 4096;
const WINDOW: usize = 32_768;
const MIN_MATCH: usize = 4;
const MAX_MATCH: usize = 8_192;
const MAX_CODE_LEN: u8 = 15;
const HEADER_LEN: usize = 20;
const MAGIC: &[u8; 6] = b"CRBZC1";
const VERSION: u8 = 1;
/// Chain candidates examined per position; bounds worst-case
/// matcher work on adversarial (all-same-byte) input.
const MAX_CHAIN: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressMode {
    Stored,
    Lz77,
    HuffmanRaw,
    HuffmanLz77,
}

impl CompressMode {
    pub fn label(self) -> &'static str {
        match self {
            CompressMode::Stored => "stored",
            CompressMode::Lz77 => "lz77",
            CompressMode::HuffmanRaw => "huffman",
            CompressMode::HuffmanLz77 => "huffman+lz77",
        }
    }
    fn code(self) -> u8 {
        match self {
            CompressMode::Stored => 0,
            CompressMode::Lz77 => 1,
            CompressMode::HuffmanRaw => 2,
            CompressMode::HuffmanLz77 => 3,
        }
    }
    fn from_code(code: u8) -> Option<CompressMode> {
        match code {
            0 => Some(CompressMode::Stored),
            1 => Some(CompressMode::Lz77),
            2 => Some(CompressMode::HuffmanRaw),
            3 => Some(CompressMode::HuffmanLz77),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CompressReport {
    pub mode: CompressMode,
    pub original_bytes: usize,
    pub container_bytes: usize,
    /// container / original in permille (1000 = same size);
    /// 0 for empty input.
    pub ratio_permille: u32,
    /// Shannon entropy of the input, bits per byte x100.
    pub entropy_centibits: u32,
    pub literal_runs: usize,
    pub matches: usize,
    pub longest_match: usize,
    pub distinct_bytes: usize,
    /// Candidate payload sizes considered, for diagnostics.
    pub stored_payload: usize,
    pub lz_payload: usize,
    pub huffman_raw_payload: usize,
    pub huffman_lz_payload: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HistoryCompressionReport {
    /// Non-sensitive entries scanned (sensitive entries are
    /// excluded entirely, never counted here).
    pub scanned: usize,
    pub original_bytes: usize,
    pub container_bytes: usize,
    pub saved_bytes: usize,
    pub ratio_permille: u32,
    /// Entry ids with the largest absolute savings, best
    /// first, at most 10. Ids only — never text.
    pub best_entry_ids: Vec<u64>,
    pub mode_counts: Vec<(CompressMode, usize)>,
}

// ---------------------------------------------------------------- LZ77

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    LiteralRun(usize, usize), // start, len
    Match(usize, usize),      // offset, len
}

fn hash3(data: &[u8], at: usize) -> usize {
    let v = (u32::from(data[at]) << 16) | (u32::from(data[at + 1]) << 8) | u32::from(data[at + 2]);
    ((v.wrapping_mul(0x9E37_79B1)) >> 20) as usize & 0xFFF
}

fn match_len(data: &[u8], cand: usize, at: usize) -> usize {
    let max = MAX_MATCH.min(data.len() - at);
    let mut n = 0;
    while n < max && data[cand + n] == data[at + n] {
        n += 1;
    }
    n
}

/// Longest match at `at` among recent chain candidates.
/// Returns (offset, len); len < MIN_MATCH means none.
fn best_match(data: &[u8], chains: &HashMap<usize, Vec<usize>>, at: usize) -> (usize, usize) {
    if at + MIN_MATCH > data.len() {
        return (0, 0);
    }
    let Some(chain) = chains.get(&hash3(data, at)) else {
        return (0, 0);
    };
    let floor = at.saturating_sub(WINDOW);
    let mut best = (0usize, 0usize);
    for &cand in chain.iter().rev().take(MAX_CHAIN) {
        if cand >= at {
            continue;
        }
        if cand < floor {
            break;
        }
        // Cheap reject: the byte just past the current best
        // must match for this candidate to beat it.
        if best.1 >= MIN_MATCH
            && at + best.1 < data.len()
            && data[cand + best.1] != data[at + best.1]
        {
            continue;
        }
        let len = match_len(data, cand, at);
        if len > best.1 {
            best = (at - cand, len);
            if len >= MAX_MATCH {
                break;
            }
        }
    }
    best
}

fn lz_tokenize(data: &[u8]) -> Result<Vec<Token>, String> {
    let mut chains: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut tokens: Vec<Token> = Vec::new();
    let mut literal_start = 0usize;
    let mut at = 0usize;
    let index = |chains: &mut HashMap<usize, Vec<usize>>, pos: usize| {
        if pos + 2 < data.len() {
            chains.entry(hash3(data, pos)).or_default().push(pos);
        }
    };
    while at < data.len() {
        let (offset, len) = best_match(data, &chains, at);
        if len >= MIN_MATCH {
            // Lazy evaluation: a longer match starting one
            // byte later is worth one extra literal.
            index(&mut chains, at);
            let (_, next_len) = if at + 1 < data.len() {
                best_match(data, &chains, at + 1)
            } else {
                (0, 0)
            };
            if next_len > len + 1 {
                at += 1;
                continue;
            }
            if literal_start < at {
                tokens.push(Token::LiteralRun(literal_start, at - literal_start));
            }
            tokens.push(Token::Match(offset, len));
            if tokens.len() > MAX_COMPRESS_TOKENS {
                return Err("too many compression tokens".into());
            }
            // Index a bounded sample of positions inside the
            // match so later matches can anchor there without
            // quadratic bookkeeping on huge repeats.
            let end = at + len;
            let mut pos = at + 1;
            while pos < end {
                index(&mut chains, pos);
                pos += if len > 64 { 16 } else { 1 };
            }
            at = end;
            literal_start = at;
        } else {
            index(&mut chains, at);
            at += 1;
        }
    }
    if literal_start < data.len() {
        tokens.push(Token::LiteralRun(literal_start, data.len() - literal_start));
    }
    Ok(tokens)
}

fn lz_encode(data: &[u8], tokens: &[Token]) -> Vec<u8> {
    let mut out = Vec::new();
    for token in tokens {
        match *token {
            Token::LiteralRun(start, mut len) => {
                let mut at = start;
                while len > 0 {
                    let chunk = len.min(u16::MAX as usize);
                    out.push(0);
                    out.extend_from_slice(&(chunk as u16).to_le_bytes());
                    out.extend_from_slice(&data[at..at + chunk]);
                    at += chunk;
                    len -= chunk;
                }
            }
            Token::Match(offset, len) => {
                out.push(1);
                out.extend_from_slice(&(offset as u16).to_le_bytes());
                out.extend_from_slice(&(len as u16).to_le_bytes());
            }
        }
    }
    out
}

fn lz_decode(stream: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(expected.min(MAX_DECOMPRESS_OUTPUT_BYTES));
    let mut at = 0usize;
    let mut tokens = 0usize;
    while at < stream.len() {
        tokens += 1;
        if tokens > MAX_COMPRESS_TOKENS {
            return Err("too many compression tokens".into());
        }
        match stream[at] {
            0 => {
                let len = read_u16(stream, at + 1)? as usize;
                let start = at + 3;
                let end = start.checked_add(len).ok_or("literal overrun")?;
                if len == 0 || end > stream.len() {
                    return Err("literal run overruns stream".into());
                }
                if out.len() + len > expected {
                    return Err("decoded output exceeds declared length".into());
                }
                out.extend_from_slice(&stream[start..end]);
                at = end;
            }
            1 => {
                let offset = read_u16(stream, at + 1)? as usize;
                let len = read_u16(stream, at + 3)? as usize;
                if offset == 0 || offset > WINDOW || offset > out.len() {
                    return Err("match offset out of range".into());
                }
                if len < MIN_MATCH || len > MAX_MATCH {
                    return Err("match length out of range".into());
                }
                if out.len() + len > expected {
                    return Err("decoded output exceeds declared length".into());
                }
                for _ in 0..len {
                    let byte = out[out.len() - offset];
                    out.push(byte);
                }
                at += 5;
            }
            _ => return Err("unknown compression token tag".into()),
        }
    }
    if out.len() != expected {
        return Err("decoded length does not match header".into());
    }
    Ok(out)
}

fn read_u16(data: &[u8], at: usize) -> Result<u16, String> {
    let bytes = data
        .get(at..at + 2)
        .ok_or_else(|| "truncated compression stream".to_string())?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], at: usize) -> Result<u32, String> {
    let bytes = data
        .get(at..at + 4)
        .ok_or_else(|| "truncated compression stream".to_string())?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

// -------------------------------------------------------------- Huffman

/// Length-limited Huffman code lengths via package-merge.
/// Returns 0 for unused symbols. Frequencies must be > 0
/// for at least one symbol; a single symbol gets length 1.
fn huffman_lengths(freqs: &[u64; 256]) -> [u8; 256] {
    let mut lengths = [0u8; 256];
    let used: Vec<usize> = (0..256).filter(|&s| freqs[s] > 0).collect();
    if used.is_empty() {
        return lengths;
    }
    if used.len() == 1 {
        lengths[used[0]] = 1;
        return lengths;
    }
    // Package-merge: work with (weight, symbol multiset as
    // counts per symbol via Vec of leaves). Input alphabet
    // is at most 256 and depth 15, so the naive multiset
    // representation is comfortably bounded.
    #[derive(Clone)]
    struct Node {
        weight: u128,
        leaves: Vec<usize>,
    }
    let leaves: Vec<Node> = {
        let mut v: Vec<Node> = used
            .iter()
            .map(|&s| Node {
                weight: u128::from(freqs[s]),
                leaves: vec![s],
            })
            .collect();
        v.sort_by_key(|n| n.weight);
        v
    };
    let mut current = leaves.clone();
    for _ in 1..MAX_CODE_LEN {
        // Package consecutive pairs of the current list.
        let mut packages: Vec<Node> = Vec::new();
        let mut i = 0;
        while i + 1 < current.len() {
            let mut merged = current[i].leaves.clone();
            merged.extend_from_slice(&current[i + 1].leaves);
            packages.push(Node {
                weight: current[i].weight + current[i + 1].weight,
                leaves: merged,
            });
            i += 2;
        }
        // Merge packages back with the original leaves.
        let mut next: Vec<Node> = Vec::with_capacity(leaves.len() + packages.len());
        let (mut a, mut b) = (0usize, 0usize);
        while a < leaves.len() || b < packages.len() {
            let take_leaf =
                b >= packages.len() || (a < leaves.len() && leaves[a].weight <= packages[b].weight);
            if take_leaf {
                next.push(leaves[a].clone());
                a += 1;
            } else {
                next.push(packages[b].clone());
                b += 1;
            }
        }
        current = next;
    }
    // The first 2n-2 items of the final list determine the
    // lengths: each occurrence of a symbol adds one bit.
    let take = 2 * used.len() - 2;
    for node in current.iter().take(take) {
        for &symbol in &node.leaves {
            lengths[symbol] = lengths[symbol].saturating_add(1);
        }
    }
    lengths
}

/// Canonical codes for the given lengths: (code, len) per
/// symbol, codes assigned in (len, symbol) order.
fn canonical_codes(lengths: &[u8; 256]) -> [(u32, u8); 256] {
    let mut codes = [(0u32, 0u8); 256];
    let mut next_code = [0u32; (MAX_CODE_LEN + 1) as usize];
    let mut count = [0u32; (MAX_CODE_LEN + 1) as usize];
    for &len in lengths.iter() {
        if len > 0 {
            count[len as usize] += 1;
        }
    }
    let mut code = 0u32;
    for len in 1..=MAX_CODE_LEN as usize {
        code = (code + count[len - 1]) << 1;
        next_code[len] = code;
    }
    for symbol in 0..256 {
        let len = lengths[symbol];
        if len > 0 {
            codes[symbol] = (next_code[len as usize], len);
            next_code[len as usize] += 1;
        }
    }
    codes
}

fn kraft_ok(lengths: &[u8; 256]) -> bool {
    // Sum 2^(15-len) over used symbols must not exceed 2^15.
    let mut sum: u32 = 0;
    let mut used = 0usize;
    for &len in lengths.iter() {
        if len > MAX_CODE_LEN {
            return false;
        }
        if len > 0 {
            used += 1;
            sum += 1u32 << (MAX_CODE_LEN - len);
            if sum > 1u32 << MAX_CODE_LEN {
                return false;
            }
        }
    }
    used > 0
}

fn huffman_encode(data: &[u8]) -> Vec<u8> {
    let mut freqs = [0u64; 256];
    for &byte in data {
        freqs[byte as usize] += 1;
    }
    let lengths = huffman_lengths(&freqs);
    let codes = canonical_codes(&lengths);
    let mut out: Vec<u8> = Vec::with_capacity(260 + data.len() / 2);
    out.extend_from_slice(&lengths);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for &byte in data {
        let (code, len) = codes[byte as usize];
        acc = (acc << len) | code;
        acc_bits += u32::from(len);
        while acc_bits >= 8 {
            acc_bits -= 8;
            out.push((acc >> acc_bits) as u8);
        }
        acc &= (1u32 << acc_bits) - 1;
    }
    if acc_bits > 0 {
        out.push((acc << (8 - acc_bits)) as u8);
    }
    out
}

fn huffman_decode(payload: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    if payload.len() < 260 {
        return Err("truncated huffman payload".into());
    }
    let mut lengths = [0u8; 256];
    lengths.copy_from_slice(&payload[..256]);
    if !kraft_ok(&lengths) {
        return Err("invalid huffman code lengths".into());
    }
    let raw_len = read_u32(payload, 256)? as usize;
    if raw_len > max_output {
        return Err("huffman output exceeds cap".into());
    }
    // Canonical decode tables.
    let codes = canonical_codes(&lengths);
    let mut by_code: HashMap<(u8, u32), u8> = HashMap::new();
    for symbol in 0..256 {
        let (code, len) = codes[symbol];
        if len > 0 {
            by_code.insert((len, code), symbol as u8);
        }
    }
    let bits = &payload[260..];
    // The bit count must be plausible: at least raw_len bits
    // (min code length 1) and no more than 15 per symbol,
    // plus padding. Rejects absurd declared lengths early.
    if bits.len() > raw_len.saturating_mul(2).saturating_add(1) {
        return Err("huffman payload larger than declared output allows".into());
    }
    let mut out: Vec<u8> = Vec::with_capacity(raw_len);
    let mut code: u32 = 0;
    let mut len: u8 = 0;
    let mut bit_at = 0usize;
    let total_bits = bits.len() * 8;
    while out.len() < raw_len {
        if bit_at >= total_bits {
            return Err("huffman stream ended early".into());
        }
        let bit = (bits[bit_at / 8] >> (7 - (bit_at % 8))) & 1;
        bit_at += 1;
        code = (code << 1) | u32::from(bit);
        len += 1;
        if len > MAX_CODE_LEN {
            return Err("invalid huffman code in stream".into());
        }
        if let Some(&symbol) = by_code.get(&(len, code)) {
            out.push(symbol);
            code = 0;
            len = 0;
        }
    }
    // Exact consumption: no ignored trailing bytes, and
    // the final byte's padding bits are zero. A container
    // that decodes "clean" while carrying megabytes of
    // unread payload is a hidden-data channel.
    if bit_at.div_ceil(8) != bits.len() {
        return Err("huffman payload has trailing bytes".into());
    }
    if bit_at % 8 != 0 {
        let padding = 8 - (bit_at % 8);
        let mask = (1u8 << padding) - 1;
        if bits[bits.len() - 1] & mask != 0 {
            return Err("huffman payload padding is not zero".into());
        }
    }
    Ok(out)
}

// ------------------------------------------------------------- container

fn entropy_centibits(data: &[u8]) -> (u32, usize) {
    if data.is_empty() {
        return (0, 0);
    }
    let mut freqs = [0u64; 256];
    for &byte in data {
        freqs[byte as usize] += 1;
    }
    let n = data.len() as f64;
    let mut entropy = 0f64;
    let mut distinct = 0usize;
    for &freq in freqs.iter() {
        if freq > 0 {
            distinct += 1;
            let p = freq as f64 / n;
            entropy -= p * p.log2();
        }
    }
    ((entropy * 100.0).round() as u32, distinct)
}

/// Compress arbitrary bytes into a CRBZC1 container and
/// report how each candidate mode fared.
pub fn compress_bytes(data: &[u8]) -> Result<(Vec<u8>, CompressReport), String> {
    if data.len() > MAX_COMPRESS_INPUT_BYTES {
        return Err("input exceeds compression cap".into());
    }
    let tokens = lz_tokenize(data)?;
    let lz_stream = lz_encode(data, &tokens);
    let huff_raw = if data.is_empty() {
        Vec::new()
    } else {
        huffman_encode(data)
    };
    let huff_lz = if lz_stream.is_empty() {
        Vec::new()
    } else {
        huffman_encode(&lz_stream)
    };
    let candidates: [(CompressMode, &[u8]); 4] = [
        (CompressMode::Stored, data),
        (CompressMode::Lz77, &lz_stream),
        (CompressMode::HuffmanRaw, &huff_raw),
        (CompressMode::HuffmanLz77, &huff_lz),
    ];
    let (mode, payload) = candidates
        .iter()
        .filter(|(m, p)| *m == CompressMode::Stored || !p.is_empty())
        .min_by_key(|(_, p)| p.len())
        .map(|(m, p)| (*m, *p))
        .ok_or("no compression candidate")?;
    let mut out: Vec<u8> = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(mode.code());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(payload);
    let (entropy, distinct) = entropy_centibits(data);
    let report = CompressReport {
        mode,
        original_bytes: data.len(),
        container_bytes: out.len(),
        ratio_permille: if data.is_empty() {
            0
        } else {
            ((out.len() as u64 * 1000) / data.len() as u64) as u32
        },
        entropy_centibits: entropy,
        literal_runs: tokens
            .iter()
            .filter(|t| matches!(t, Token::LiteralRun(..)))
            .count(),
        matches: tokens
            .iter()
            .filter(|t| matches!(t, Token::Match(..)))
            .count(),
        longest_match: tokens
            .iter()
            .filter_map(|t| match t {
                Token::Match(_, len) => Some(*len),
                _ => None,
            })
            .max()
            .unwrap_or(0),
        distinct_bytes: distinct,
        stored_payload: data.len(),
        lz_payload: lz_stream.len(),
        huffman_raw_payload: huff_raw.len(),
        huffman_lz_payload: huff_lz.len(),
    };
    Ok((out, report))
}

/// Decompress a CRBZC1 container, validating every field.
/// The declared output length is capped before allocation
/// and the CRC must match the decoded bytes.
pub fn decompress_bytes(container: &[u8]) -> Result<Vec<u8>, String> {
    if container.len() < HEADER_LEN {
        return Err("truncated compression container".into());
    }
    if &container[..6] != MAGIC {
        return Err("not a CRBZC1 container".into());
    }
    if container[6] != VERSION {
        return Err("unsupported compression container version".into());
    }
    let mode = CompressMode::from_code(container[7]).ok_or("unknown compression mode")?;
    let original_len = read_u32(container, 8)? as usize;
    let payload_len = read_u32(container, 12)? as usize;
    let expected_crc = read_u32(container, 16)?;
    if original_len > MAX_DECOMPRESS_OUTPUT_BYTES {
        return Err("declared output exceeds decompression cap".into());
    }
    // No legitimate payload exceeds twice the output cap
    // plus the Huffman table; refuse oversized containers
    // before slicing into them.
    if payload_len
        > MAX_DECOMPRESS_OUTPUT_BYTES
            .saturating_mul(2)
            .saturating_add(4096)
    {
        return Err("compression payload exceeds container cap".into());
    }
    let payload = container
        .get(HEADER_LEN..HEADER_LEN + payload_len)
        .ok_or("payload overruns container")?;
    if HEADER_LEN + payload_len != container.len() {
        return Err("trailing bytes after compression payload".into());
    }
    // An LZ stream can exceed the output only by literal-run
    // overhead; anything larger is crafted.
    let lz_cap = original_len
        .checked_add(original_len / 16)
        .and_then(|n| n.checked_add(1024))
        .ok_or("size overflow")?;
    let decoded = match mode {
        CompressMode::Stored => {
            if payload.len() != original_len {
                return Err("stored payload length mismatch".into());
            }
            payload.to_vec()
        }
        CompressMode::Lz77 => {
            if payload.len() > lz_cap {
                return Err("lz payload larger than output allows".into());
            }
            lz_decode(payload, original_len)?
        }
        CompressMode::HuffmanRaw => huffman_decode(payload, original_len)?,
        CompressMode::HuffmanLz77 => {
            let stream = huffman_decode(payload, lz_cap)?;
            lz_decode(&stream, original_len)?
        }
    };
    if decoded.len() != original_len {
        return Err("decoded length does not match header".into());
    }
    if crc32(&decoded) != expected_crc {
        return Err("compression checksum mismatch".into());
    }
    Ok(decoded)
}

/// Compress text; refuses text that looks sensitive so the
/// container can never become a secret-export path.
pub fn compress_text(text: &str) -> Result<(Vec<u8>, CompressReport), String> {
    // Length refusal precedes the sensitivity scan: the
    // error must not be a sensitivity oracle for text too
    // large to compress at all, and the scan itself is
    // unbounded work on oversize input.
    if text.len() > MAX_COMPRESS_INPUT_BYTES {
        return Err("input exceeds compression cap".into());
    }
    if looks_sensitive(text) {
        return Err("refused: sensitive content is never compressed for export".into());
    }
    compress_bytes(text.as_bytes())
}

/// Decompress to text; refuses non-UTF-8 output and output
/// that looks sensitive.
pub fn decompress_to_text(container: &[u8]) -> Result<String, String> {
    let bytes = decompress_bytes(container)?;
    let text = String::from_utf8(bytes).map_err(|_| "decompressed payload is not UTF-8")?;
    if looks_sensitive(&text) {
        return Err("refused: decompressed content looks sensitive".into());
    }
    Ok(text)
}

/// Compress one entry; sensitive entries are refused.
pub fn compress_entry(entry: &Entry) -> Result<(Vec<u8>, CompressReport), String> {
    // Length first, as in `compress_text`: no sensitivity
    // oracle (or unbounded scan) for oversize entries.
    if entry.text.len() > MAX_COMPRESS_INPUT_BYTES {
        return Err("input exceeds compression cap".into());
    }
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never compressed".into());
    }
    compress_bytes(entry.text.as_bytes())
}

/// Aggregate compression potential over the non-sensitive
/// history. Sensitive entries are excluded and never
/// counted; oversized entries are skipped, not truncated.
/// Total codec input and total sensitivity-scan input are
/// each capped (see `MAX_HISTORY_SCAN_BYTES` and
/// `MAX_HISTORY_SENSITIVITY_SCAN_BYTES`); entries past a
/// cap are skipped, never included unchecked, so the
/// report may cover only a prefix-sized subset of a large
/// history.
pub fn history_compression_report(history: &History) -> HistoryCompressionReport {
    let mut scanned = 0usize;
    let mut original = 0usize;
    let mut container = 0usize;
    let mut savings: Vec<(usize, u64)> = Vec::new();
    let mut mode_counts: Vec<(CompressMode, usize)> = Vec::new();
    let mut examined = 0usize;
    let mut sensitivity_scan_bytes = 0usize;
    for entry in history.entries.iter() {
        if scanned >= MAX_HISTORY_SCAN_ENTRIES || examined >= MAX_HISTORY_EXAMINED_ENTRIES {
            break;
        }
        examined += 1;
        // A set flag excludes the entry in O(1):
        // `is_sensitive` short-circuits before any text
        // scan, so flag-true entries are charged nothing.
        if entry.sensitive {
            continue;
        }
        // Length next: oversized entries are skipped
        // without paying a sensitivity scan over them, and
        // the cumulative codec byte budget bounds total
        // codec work. Sensitive entries stay excluded
        // throughout.
        if entry.text.len() > MAX_COMPRESS_INPUT_BYTES
            || original.saturating_add(entry.text.len()) > MAX_HISTORY_SCAN_BYTES
        {
            continue;
        }
        // Charge the sensitivity scan before running it,
        // whatever its outcome: a flag-false secret-looking
        // entry costs a full `looks_sensitive` pass and
        // then is excluded, so charging only included
        // entries left that work unbounded. An entry over
        // the remaining budget is skipped unscanned (a
        // later, smaller entry may still fit) and is never
        // included unchecked.
        if sensitivity_scan_bytes.saturating_add(entry.text.len())
            > MAX_HISTORY_SENSITIVITY_SCAN_BYTES
        {
            continue;
        }
        sensitivity_scan_bytes += entry.text.len();
        if entry.is_sensitive() {
            continue;
        }
        let Ok((bytes, report)) = compress_bytes(entry.text.as_bytes()) else {
            continue;
        };
        scanned += 1;
        original += entry.text.len();
        container += bytes.len();
        if bytes.len() < entry.text.len() {
            savings.push((entry.text.len() - bytes.len(), entry.id));
        }
        match mode_counts.iter_mut().find(|(m, _)| *m == report.mode) {
            Some((_, count)) => *count += 1,
            None => mode_counts.push((report.mode, 1)),
        }
    }
    savings.sort_by(|a, b| b.cmp(a));
    HistoryCompressionReport {
        scanned,
        original_bytes: original,
        container_bytes: container,
        saved_bytes: original.saturating_sub(container),
        ratio_permille: if original == 0 {
            0
        } else {
            ((container as u64 * 1000) / original as u64) as u32
        },
        best_entry_ids: savings.iter().take(10).map(|(_, id)| *id).collect(),
        mode_counts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(text: &str, sensitive: bool) -> Entry {
        Entry {
            id: 7,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive,
            copy_count: 1,
        }
    }

    /// Flag-false but secret-looking entry of exactly `len`
    /// bytes: only a full `looks_sensitive` scan over the
    /// text can exclude it, so it must be charged for that
    /// scan work.
    fn secret_looking_entry(id: u64, len: usize) -> Entry {
        let prefix = "api_key = abc123secret ";
        assert!(len > prefix.len());
        let text = format!("{prefix}{}", "x".repeat(len - prefix.len()));
        assert_eq!(text.len(), len);
        let mut e = entry(&text, false);
        e.id = id;
        assert!(!e.sensitive);
        e
    }

    fn roundtrip(data: &[u8]) -> CompressReport {
        let (container, report) = compress_bytes(data).unwrap();
        assert_eq!(decompress_bytes(&container).unwrap(), data);
        report
    }

    #[test]
    fn empty_and_tiny_roundtrip() {
        assert_eq!(roundtrip(b"").mode, CompressMode::Stored);
        roundtrip(b"a");
        roundtrip(b"ab");
        roundtrip(b"aaaa");
    }

    #[test]
    fn repetitive_text_compresses_well() {
        let data = "the quick brown fox jumps over the lazy dog. ".repeat(200);
        let report = roundtrip(data.as_bytes());
        assert!(report.ratio_permille < 200, "{report:?}");
        assert!(report.matches >= 1);
        assert!(report.longest_match >= 1_000);
    }

    #[test]
    fn skewed_distribution_uses_huffman() {
        // Mostly 'a' with rare others, no long repeats for LZ
        // to exploit beyond short runs.
        let mut data = Vec::new();
        let mut state = 0x1234_5678u32;
        for _ in 0..20_000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push(if state % 16 == 0 {
                b'a' + ((state >> 8) % 26) as u8
            } else {
                b'a'
            });
        }
        let report = roundtrip(&data);
        assert!(report.ratio_permille < 600, "{report:?}");
        assert!(report.entropy_centibits < 200);
    }

    #[test]
    fn incompressible_data_falls_back_to_stored() {
        let mut data = Vec::new();
        let mut state = 0xDEAD_BEEFu32;
        for _ in 0..4096 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            data.push((state >> 24) as u8);
        }
        let report = roundtrip(&data);
        assert_eq!(report.mode, CompressMode::Stored);
        assert_eq!(report.container_bytes, data.len() + HEADER_LEN);
    }

    #[test]
    fn all_byte_values_roundtrip() {
        let data: Vec<u8> = (0..=255u8).cycle().take(8192).collect();
        roundtrip(&data);
    }

    #[test]
    fn fibonacci_frequencies_respect_length_limit() {
        // Fibonacci frequencies force an unbounded Huffman
        // tree far deeper than 15; package-merge must cap it.
        let mut freqs = [0u64; 256];
        let (mut a, mut b) = (1u64, 1u64);
        for slot in freqs.iter_mut().take(24) {
            *slot = a;
            let next = a + b;
            a = b;
            b = next;
        }
        let lengths = huffman_lengths(&freqs);
        assert!(lengths.iter().all(|&l| l <= MAX_CODE_LEN));
        assert!(kraft_ok(&lengths));
        // Rarer symbols never get shorter codes than common
        // ones in this monotone distribution.
        for i in 1..24 {
            assert!(lengths[i] <= lengths[i - 1], "{i}");
        }
    }

    #[test]
    fn single_symbol_huffman_roundtrip() {
        let data = vec![b'z'; 5000];
        let report = roundtrip(&data);
        assert!(report.ratio_permille < 50, "{report:?}");
    }

    #[test]
    fn hostile_containers_refused() {
        let (mut container, _) = compress_bytes(b"hello hello hello hello").unwrap();
        container[0] = b'X';
        assert!(decompress_bytes(&container).is_err());
        let (mut container, _) = compress_bytes(b"hello hello hello hello").unwrap();
        container[6] = 99;
        assert!(decompress_bytes(&container).is_err());
        let (mut container, _) = compress_bytes(b"hello hello hello hello").unwrap();
        container[7] = 42;
        assert!(decompress_bytes(&container).is_err());
        // Declared output beyond cap.
        let (mut container, _) = compress_bytes(b"hello").unwrap();
        container[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decompress_bytes(&container).is_err());
        // Trailing garbage.
        let (mut container, _) = compress_bytes(b"hello").unwrap();
        container.push(0);
        assert!(decompress_bytes(&container).is_err());
        // Truncated.
        let (container, _) = compress_bytes(b"hello hello").unwrap();
        assert!(decompress_bytes(&container[..10]).is_err());
        assert!(decompress_bytes(&container[..container.len() - 1]).is_err());
    }

    #[test]
    fn corrupted_payload_fails_checksum() {
        let data = "some reasonably long text to compress, repeated. ".repeat(20);
        let (mut container, _) = compress_bytes(data.as_bytes()).unwrap();
        let last = container.len() - 1;
        container[last] ^= 0xFF;
        assert!(decompress_bytes(&container).is_err());
    }

    #[test]
    fn crafted_lz_offsets_refused() {
        // Hand-build an LZ container whose match points
        // before the start of the output.
        let payload = [1u8, 5, 0, 10, 0];
        let mut container = Vec::new();
        container.extend_from_slice(MAGIC);
        container.push(VERSION);
        container.push(CompressMode::Lz77.code());
        container.extend_from_slice(&10u32.to_le_bytes());
        container.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        container.extend_from_slice(&0u32.to_le_bytes());
        container.extend_from_slice(&payload);
        assert!(decompress_bytes(&container).is_err());
    }

    #[test]
    fn oversubscribed_huffman_lengths_refused() {
        // Every symbol length 1 grossly over-subscribes.
        let mut payload = vec![1u8; 256];
        payload.extend_from_slice(&4u32.to_le_bytes());
        payload.extend_from_slice(&[0, 0]);
        assert!(huffman_decode(&payload, 16).is_err());
    }

    #[test]
    fn sensitive_text_and_entries_refused() {
        assert!(compress_text("api_key = abc123secret").is_err());
        assert!(compress_entry(&entry("ordinary note", true)).is_err());
        assert!(compress_entry(&entry("api_key = abc123secret", false)).is_err());
        let (container, _) = compress_entry(&entry("ordinary note", false)).unwrap();
        assert_eq!(decompress_to_text(&container).unwrap(), "ordinary note");
    }

    #[test]
    fn decompress_to_text_refuses_sensitive_output() {
        // Even a container built with the generic byte codec
        // cannot be turned back into sensitive text here.
        let (container, _) = compress_bytes(b"api_key = abc123secret").unwrap();
        assert!(decompress_to_text(&container).is_err());
        let (container, _) = compress_bytes(&[0xFF, 0xFE, 0xFD]).unwrap();
        assert!(decompress_to_text(&container).is_err());
    }

    #[test]
    fn input_cap_enforced() {
        let data = vec![b'x'; MAX_COMPRESS_INPUT_BYTES + 1];
        assert!(compress_bytes(&data).is_err());
    }

    #[test]
    fn history_report_excludes_sensitive() {
        let mut history = History::new(10);
        history
            .entries
            .push(entry(&"repeat me ".repeat(100), false));
        let mut secret = entry("api_key = abc123secret", false);
        secret.id = 9;
        history.entries.push(secret);
        let report = history_compression_report(&history);
        assert_eq!(report.scanned, 1);
        assert!(report.saved_bytes > 0);
        assert_eq!(report.best_entry_ids, vec![7]);
    }

    #[test]
    fn history_report_respects_total_byte_budget() {
        // 40 x 256 KiB = 10 MiB of candidates; the report
        // must stop at the cumulative byte budget instead of
        // compressing every entry.
        let mut history = History::new(100);
        for i in 0..40u64 {
            let mut e = entry(&"ab".repeat(131_072), false);
            e.id = i + 1;
            history.entries.push(e);
        }
        let report = history_compression_report(&history);
        assert!(
            report.original_bytes <= MAX_HISTORY_SCAN_BYTES,
            "{report:?}"
        );
        assert_eq!(report.scanned, MAX_HISTORY_SCAN_BYTES / (256 * 1024));
        assert!(report.scanned < 40);
    }

    #[test]
    fn history_report_sensitive_entries_do_not_consume_budget() {
        let mut history = History::new(10);
        let mut secret = entry(&"x".repeat(MAX_COMPRESS_INPUT_BYTES), true);
        secret.id = 99;
        history.entries.push(secret);
        history
            .entries
            .push(entry(&"repeat me ".repeat(100), false));
        let report = history_compression_report(&history);
        assert_eq!(report.scanned, 1);
        assert_eq!(report.best_entry_ids, vec![7]);
    }

    #[test]
    fn history_report_flag_false_sensitive_entries_consume_scan_budget() {
        // Regression: flag-false secret-looking entries were
        // excluded only after a full sensitivity scan, yet
        // charged nothing, so thousands of ~1 MiB entries
        // meant gigabytes of scan input per report. The
        // first entries must exhaust the scan budget; the
        // plain tail entry then cannot be checked, so it is
        // skipped rather than included unchecked (on the old
        // code it was scanned and included: scanned == 1).
        let mut history = History::new(100);
        let secrets = MAX_HISTORY_SENSITIVITY_SCAN_BYTES / MAX_COMPRESS_INPUT_BYTES + 2;
        for i in 0..secrets {
            history
                .entries
                .push(secret_looking_entry(i as u64 + 1, MAX_COMPRESS_INPUT_BYTES));
        }
        let mut plain = entry(&"repeat me ".repeat(100), false);
        plain.id = 999;
        history.entries.push(plain);
        let report = history_compression_report(&history);
        assert_eq!(report.scanned, 0, "{report:?}");
        assert_eq!(report.original_bytes, 0, "{report:?}");
        assert!(report.best_entry_ids.is_empty(), "{report:?}");
    }

    #[test]
    fn history_report_skips_over_scan_budget_entry_but_checks_smaller_later() {
        // Skip, not stop: an entry that would exceed the
        // remaining scan budget is skipped unscanned (and
        // never included), while a later entry that fits the
        // remaining budget is still sensitivity-checked and
        // may be included.
        let mut history = History::new(100);
        for i in 0..3u64 {
            history
                .entries
                .push(secret_looking_entry(i + 1, MAX_COMPRESS_INPUT_BYTES));
        }
        history
            .entries
            .push(secret_looking_entry(4, MAX_COMPRESS_INPUT_BYTES / 2));
        // 3.5 MiB charged; this 1 MiB entry exceeds the
        // 4 MiB scan budget and must be skipped unscanned.
        history
            .entries
            .push(secret_looking_entry(5, MAX_COMPRESS_INPUT_BYTES));
        let mut plain = entry(&"repeat me ".repeat(100), false);
        plain.id = 999;
        history.entries.push(plain);
        let report = history_compression_report(&history);
        assert_eq!(report.scanned, 1, "{report:?}");
        assert_eq!(report.best_entry_ids, vec![999], "{report:?}");
    }

    #[test]
    fn entropy_of_uniform_is_eight_bits() {
        let data: Vec<u8> = (0..=255u8).collect();
        let (entropy, distinct) = entropy_centibits(&data);
        assert_eq!(entropy, 800);
        assert_eq!(distinct, 256);
    }
}
