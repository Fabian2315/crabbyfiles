//! Leap 23: compression and entropy-coding depth, std-only, complementing (not redoing) the
//! DEFLATE/Huffman code elsewhere in this crate: (1) BWT (rotation doubling) + move-to-front +
//! documented RLE pipeline; (2) LZ77 greedy hash-chain matcher, zip-bomb-guarded decode;
//! (3) LZW 9..=16-bit MSB-first codes with RESET/EOF and KwKwK; (4) adaptive order-0
//! arithmetic (range) coder, 256 symbols + EOF, E1/E2/E3 renormalization and rescaling;
//! (5) byte-level BPE tokenizer with deterministic training and validated serialization;
//! (6) Shannon / order-1 entropy and a codec size report. Every entry point caps sizes
//! (`MAX_*`), rejects hostile input instead of panicking, and is deterministic (hash maps are
//! only read through total-order comparisons, never iterated into observable order).
use std::collections::HashMap;
use std::fmt;
/// Size caps enforced by every public function. `MAX_OUTPUT` is the decompression zip-bomb
/// guard (checked before each extension); input caps also bound worst-case work.
pub const MAX_BWT_INPUT: usize = 256 * 1024;
pub const MAX_INPUT: usize = 1024 * 1024;
pub const MAX_OUTPUT: usize = 4 * 1024 * 1024;
pub const MAX_COMPRESSED: usize = 2 * 1024 * 1024;
pub const MAX_LZ77_WINDOW: usize = 32 * 1024;
pub const MAX_LZ77_MATCH: usize = 258;
pub const MAX_LZ77_CHAIN: usize = 4096;
pub const MAX_LZW_CODE: u32 = 0xFFFF;
pub const MAX_RANGE_INPUT: usize = 256 * 1024;
pub const MAX_BPE_CORPUS: usize = 64 * 1024;
pub const MAX_BPE_VOCAB: usize = 4096;
pub const MAX_BPE_TOKEN_BYTES: usize = 4096;
/// Error type for every fallible operation in this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leap23Error {
    pub message: String,
}
impl Leap23Error {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}
impl fmt::Display for Leap23Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "leap23: {}", self.message)
    }
}
impl std::error::Error for Leap23Error {}
/// Result alias used throughout this module.
pub type Result<T> = std::result::Result<T, Leap23Error>;
fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(Leap23Error::new(message))
}
fn check_len(what: &str, len: usize, max: usize) -> Result<()> {
    (len <= max)
        .then_some(())
        .ok_or_else(|| Leap23Error::new(format!("{what} length {len} exceeds cap {max}")))
}

// --- 1. Burrows-Wheeler transform, move-to-front, RLE, and the pipeline ---
/// Counting-sort `sa` by `(rank[i], rank[(i+k)%n])` in two stable radix passes; this
/// makes rotation doubling O(n log n) overall.
fn radix_sort_sa(sa: &mut [usize], rank: &[usize], k: usize, max_rank: usize) {
    let n = sa.len();
    let key = |i: usize, second: bool| rank[if second { (i + k) % n } else { i }] + 1;
    let mut out = vec![0usize; n];
    for second in [true, false] {
        let mut count = vec![0usize; max_rank + 2];
        for &i in sa.iter() {
            count[key(i, second)] += 1;
        }
        let mut sum = 0usize;
        for c in count.iter_mut() {
            let t = *c;
            *c = sum;
            sum += t;
        }
        for &i in sa.iter() {
            let key = key(i, second);
            out[count[key]] = i;
            count[key] += 1;
        }
        sa.copy_from_slice(&out);
    }
}
/// Rotation order by cyclic-shift doubling: sort rotations by their first 1, 2, 4, ...
/// bytes (wrapping), re-ranking until ranks are distinct or the shift covers the string
/// (periodic inputs, whose identical rotations never separate).
fn rotation_order(input: &[u8]) -> Vec<usize> {
    let n = input.len();
    let (mut sa, mut tmp) = ((0..n).collect::<Vec<_>>(), vec![0usize; n]);
    let mut rank: Vec<usize> = input.iter().map(|&b| b as usize).collect();
    let mut k = 1usize;
    loop {
        radix_sort_sa(&mut sa, &rank, k, rank.iter().copied().max().unwrap_or(0));
        tmp[sa[0]] = 0;
        let mut r = 0usize;
        for w in 1..n {
            let (a, b) = (sa[w - 1], sa[w]);
            let pair = |i: usize| (rank[i], rank[(i + k) % n]);
            if pair(a) != pair(b) {
                r += 1;
            }
            tmp[b] = r;
        }
        rank.copy_from_slice(&tmp);
        if r == n - 1 || k >= n {
            return sa;
        }
        k <<= 1;
    }
}
/// Burrows-Wheeler transform: `(last_column, primary_index)` of the sorted rotation
/// matrix (row `i` starts at `sa[i]`; primary row has `sa[i] == 0`). Empty input encodes
/// to `(vec![], 0)`; capped at [`MAX_BWT_INPUT`].
pub fn bwt_encode(input: &[u8]) -> Result<(Vec<u8>, usize)> {
    check_len("bwt input", input.len(), MAX_BWT_INPUT)?;
    let n = input.len();
    if n <= 1 {
        return Ok((input.to_vec(), 0));
    }
    let sa = rotation_order(input);
    let last = sa.iter().map(|&s| input[(s + n - 1) % n]).collect();
    let primary = sa.iter().position(|&s| s == 0).unwrap_or(0);
    Ok((last, primary))
}
/// Inverse BWT via LF-mapping: starting at the primary row, `last[row]` is the input's
/// last byte and each `lf` step moves to the preceding byte, so output is reversed at
/// the end. `primary` must be `< last.len()` (or 0 for empty input).
pub fn bwt_decode(last: &[u8], primary: usize) -> Result<Vec<u8>> {
    check_len("bwt input", last.len(), MAX_BWT_INPUT)?;
    let n = last.len();
    if primary >= n && !(n == 0 && primary == 0) {
        return err(format!(
            "bwt primary index {primary} out of range for length {n}"
        ));
    }
    let mut count = [0usize; 256];
    for &b in last {
        count[b as usize] += 1;
    }
    let (mut start, mut sum) = ([0usize; 256], 0usize);
    for i in 0..256 {
        start[i] = sum;
        sum += count[i];
    }
    let (mut seen, mut lf) = ([0usize; 256], vec![0usize; n]);
    for (i, &b) in last.iter().enumerate() {
        lf[i] = start[b as usize] + seen[b as usize];
        seen[b as usize] += 1;
    }
    let (mut out, mut row) = (Vec::with_capacity(n), primary);
    for _ in 0..n {
        out.push(last[row]);
        row = lf[row];
    }
    out.reverse();
    Ok(out)
}
fn mtf(input: &[u8], encode: bool) -> Result<Vec<u8>> {
    check_len("mtf input", input.len(), MAX_INPUT)?;
    let mut table: Vec<u8> = (0..=255u8).collect();
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        let pos = if encode {
            table.iter().position(|&x| x == b).unwrap_or(0)
        } else {
            b as usize
        };
        let byte = if encode { b } else { table[pos] };
        out.push(if encode { pos as u8 } else { byte });
        table.remove(pos);
        table.insert(0, byte);
    }
    Ok(out)
}
/// Move-to-front encode: each byte becomes its table index (initially `0..=255`), then
/// moves to the front; after BWT, equal-byte runs become zero runs.
pub fn mtf_encode(input: &[u8]) -> Result<Vec<u8>> {
    mtf(input, true)
}
/// Move-to-front decode; exact inverse of [`mtf_encode`].
pub fn mtf_decode(input: &[u8]) -> Result<Vec<u8>> {
    mtf(input, false)
}
/// Run-length encode with this unambiguous tag format: tag `0x00..=0x7F` = literal run of
/// `tag+1` bytes (1..=128) that follow; tag `0x80..=0xFF` = repeat run of `tag-0x80+3` copies
/// (3..=130) of the single following byte. Runs of >= 3 equal bytes become repeat runs (chunked
/// at 130, never leaving a 1-2 remainder a repeat tag cannot express); everything else is
/// packed literal.
pub fn rle_encode(input: &[u8]) -> Result<Vec<u8>> {
    check_len("rle input", input.len(), MAX_INPUT)?;
    let run_at = |i: usize, cap: usize| -> usize {
        let mut run = 1;
        while run < cap && i + run < input.len() && input[i + run] == input[i] {
            run += 1;
        }
        run
    };
    let (mut out, mut i) = (Vec::new(), 0usize);
    while i < input.len() {
        let run = run_at(i, usize::MAX);
        if run >= 3 {
            let mut left = run;
            while left >= 3 {
                let mut chunk = left.min(130);
                if left - chunk == 1 || left - chunk == 2 {
                    chunk -= 3 - (left - chunk);
                }
                out.push(0x80 + (chunk - 3) as u8);
                out.push(input[i]);
                left -= chunk;
            }
            i += run;
        } else {
            let start = i;
            i += run;
            while i < input.len() && i - start < 128 && run_at(i, 3) < 3 {
                i += run_at(i, 3).min(128 - (i - start));
            }
            out.push((i - start - 1) as u8);
            out.extend_from_slice(&input[start..i]);
        }
    }
    Ok(out)
}
/// Run-length decode; rejects truncated runs and output over [`MAX_OUTPUT`].
pub fn rle_decode(input: &[u8]) -> Result<Vec<u8>> {
    check_len("rle input", input.len(), MAX_COMPRESSED)?;
    let (mut out, mut i) = (Vec::new(), 0usize);
    while i < input.len() {
        let tag = input[i];
        i += 1;
        let (len, need) = if tag < 0x80 {
            (tag as usize + 1, tag as usize + 1)
        } else {
            ((tag - 0x80) as usize + 3, 1)
        };
        if i + need > input.len() {
            return err("rle run truncated");
        }
        if out.len() + len > MAX_OUTPUT {
            return err("rle output exceeds cap");
        }
        if tag < 0x80 {
            out.extend_from_slice(&input[i..i + len]);
        } else {
            out.resize(out.len() + len, input[i]);
        }
        i += need;
    }
    Ok(out)
}
/// Pipeline compress: BWT, then MTF, then RLE. Wire format: 4-byte LE primary index,
/// then the RLE payload (length implicit in the decoded last column).
pub fn bwt_pipeline_compress(input: &[u8]) -> Result<Vec<u8>> {
    let (last, primary) = bwt_encode(input)?;
    let mut out = (primary as u32).to_le_bytes().to_vec();
    out.extend_from_slice(&rle_encode(&mtf_encode(&last)?)?);
    Ok(out)
}
/// Full pipeline decompress; validates header, RLE payload, decoded length, and primary index.
pub fn bwt_pipeline_decompress(input: &[u8]) -> Result<Vec<u8>> {
    check_len("bwt pipeline input", input.len(), MAX_COMPRESSED)?;
    if input.len() < 4 {
        return err("bwt pipeline stream missing 4-byte header");
    }
    let primary = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let mtf = rle_decode(&input[4..])?;
    if mtf.len() > MAX_BWT_INPUT {
        return err("bwt pipeline decoded length exceeds cap");
    }
    bwt_decode(&mtf_decode(&mtf)?, primary)
}

// --- 2. LZ77 with a greedy hash-chain matcher ---
/// One LZ77 token; a match copies `length` bytes from `offset` back in the output so
/// far (overlapping matches repeat the pattern).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lz77Token {
    Literal(u8),
    Match { offset: usize, length: usize },
}
/// Tunables for [`lz77_compress`]: window `1..=`[`MAX_LZ77_WINDOW`], lengths
/// `min_match..=`[`MAX_LZ77_MATCH`] with `min_match >= 3`, chain `1..=`[`MAX_LZ77_CHAIN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lz77Params {
    pub window_size: usize,
    pub max_match: usize,
    pub min_match: usize,
    pub max_chain: usize,
}
impl Default for Lz77Params {
    fn default() -> Self {
        Lz77Params {
            window_size: MAX_LZ77_WINDOW,
            max_match: MAX_LZ77_MATCH,
            min_match: 3,
            max_chain: 64,
        }
    }
}
impl Lz77Params {
    fn validate(&self) -> Result<()> {
        let ok = (1..=MAX_LZ77_WINDOW).contains(&self.window_size)
            && (3..=MAX_LZ77_MATCH).contains(&self.max_match)
            && (3..=self.max_match).contains(&self.min_match)
            && (1..=MAX_LZ77_CHAIN).contains(&self.max_chain);
        ok.then_some(())
            .ok_or_else(|| Leap23Error::new("lz77 params out of range"))
    }
}
/// LZ77 token-stream statistics. `packed_len` is a size model, not a wire format:
/// 2 bytes/literal, 4/match; `ratio = packed_len / input_len` (0.0 when empty).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Lz77Stats {
    pub input_len: usize,
    pub packed_len: usize,
    pub literal_count: usize,
    pub match_count: usize,
    pub max_match_len: usize,
    pub ratio: f64,
}
fn lz77_hash(input: &[u8], i: usize) -> usize {
    (((input[i] as u32) << 10) ^ ((input[i + 1] as u32) << 5) ^ input[i + 2] as u32) as usize
        & ((1 << 15) - 1)
}
/// Greedy LZ77: 3-byte hash chains propose in-window positions (newest first, at most
/// `max_chain`); longest match wins, ties keep the smallest offset. Positions inside a
/// match are still inserted. Capped at [`MAX_INPUT`].
pub fn lz77_compress(input: &[u8], params: Lz77Params) -> Result<Vec<Lz77Token>> {
    check_len("lz77 input", input.len(), MAX_INPUT)?;
    params.validate()?;
    let n = input.len();
    let (mut head, mut prev) = (vec![-1i64; 1 << 15], vec![-1i64; n]);
    let insert = |head: &mut [i64], prev: &mut [i64], pos: usize| {
        if pos + 2 < n {
            let h = lz77_hash(input, pos);
            prev[pos] = head[h];
            head[h] = pos as i64;
        }
    };
    let (mut tokens, mut i) = (Vec::new(), 0usize);
    while i < n {
        let (mut best_len, mut best_offset) = (0usize, 0usize);
        if i + params.min_match <= n && i + 2 < n {
            let max_len = params.max_match.min(n - i);
            let (mut cand, mut tried) = (head[lz77_hash(input, i)], 0usize);
            while cand >= 0 && tried < params.max_chain {
                let c = cand as usize;
                if c >= i || i - c > params.window_size {
                    break; // chain is newest-first: only gets older
                }
                // Cheap reject: byte extending the incumbent must agree.
                if best_len == 0
                    || (best_len < max_len && input[c + best_len] == input[i + best_len])
                {
                    let mut len = 0;
                    while len < max_len && input[c + len] == input[i + len] {
                        len += 1;
                    }
                    if len > best_len {
                        best_len = len;
                        best_offset = i - c;
                        if len >= max_len {
                            break;
                        }
                    }
                }
                cand = prev[c];
                tried += 1;
            }
        }
        if best_len >= params.min_match {
            tokens.push(Lz77Token::Match {
                offset: best_offset,
                length: best_len,
            });
            for p in i..i + best_len {
                insert(&mut head, &mut prev, p);
            }
            i += best_len;
        } else {
            tokens.push(Lz77Token::Literal(input[i]));
            insert(&mut head, &mut prev, i);
            i += 1;
        }
    }
    Ok(tokens)
}
/// LZ77 decode with validation: offsets within output so far and [`MAX_LZ77_WINDOW`],
/// lengths `1..=`[`MAX_LZ77_MATCH`], output within [`MAX_OUTPUT`] (checked per token).
pub fn lz77_decompress(tokens: &[Lz77Token]) -> Result<Vec<u8>> {
    check_len("lz77 token count", tokens.len(), MAX_INPUT + 1)?;
    let mut out: Vec<u8> = Vec::new();
    for token in tokens {
        match *token {
            Lz77Token::Literal(b) => {
                if out.len() >= MAX_OUTPUT {
                    return err("lz77 output exceeds cap");
                }
                out.push(b);
            }
            Lz77Token::Match { offset, length } => {
                if offset == 0 || offset > MAX_LZ77_WINDOW || offset > out.len() {
                    return err(format!("lz77 match offset {offset} out of range"));
                }
                if length == 0 || length > MAX_LZ77_MATCH || out.len() + length > MAX_OUTPUT {
                    return err(format!("lz77 match length {length} out of range"));
                }
                let start = out.len() - offset;
                for k in 0..length {
                    let b = out[start + k];
                    out.push(b);
                }
            }
        }
    }
    Ok(out)
}
/// Statistics for a token stream; validates fields as the decoder does.
pub fn lz77_stats(tokens: &[Lz77Token]) -> Result<Lz77Stats> {
    check_len("lz77 token count", tokens.len(), MAX_INPUT + 1)?;
    let mut s = Lz77Stats::default();
    for token in tokens {
        match *token {
            Lz77Token::Literal(_) => {
                if s.input_len >= MAX_OUTPUT {
                    return err("lz77 output exceeds cap");
                }
                s.literal_count += 1;
                s.input_len += 1;
                s.packed_len += 2;
            }
            Lz77Token::Match { offset, length } => {
                // Same checks as the decoder, including offset
                // within output so far and the output cap
                // (proof14): stats claimed to validate as the
                // decoder does but accepted both.
                if offset == 0
                    || offset > MAX_LZ77_WINDOW
                    || offset > s.input_len
                    || length == 0
                    || length > MAX_LZ77_MATCH
                    || s.input_len + length > MAX_OUTPUT
                {
                    return err("lz77 match token out of range");
                }
                s.match_count += 1;
                s.input_len += length;
                s.packed_len += 4;
                s.max_match_len = s.max_match_len.max(length);
            }
        }
    }
    if s.input_len > 0 {
        s.ratio = s.packed_len as f64 / s.input_len as f64;
    }
    Ok(s)
}

// --- 3. LZW with variable-width codes ---
pub const LZW_RESET: u32 = 256;
pub const LZW_EOF: u32 = 257;
const LZW_FIRST_FREE: u32 = 258;
/// Width of the next code from the *decoder's* next free slot, which the code may equal
/// (KwKwK), so the width must represent `decoder_next` itself: 9 bits until 512, then
/// 10, up to 16. The encoder simulates the decoder's counter so both sides agree.
fn lzw_width(decoder_next: u32) -> u32 {
    (32 - decoder_next.leading_zeros()).clamp(9, 16)
}
/// MSB-first bit writer for LZW codes.
#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    acc: u32,
    acc_bits: u32,
}
impl BitWriter {
    fn write(&mut self, code: u32, width: u32) {
        self.acc = (self.acc << width) | (code & ((1u32 << width) - 1));
        self.acc_bits += width;
        while self.acc_bits >= 8 {
            self.acc_bits -= 8;
            self.bytes.push((self.acc >> self.acc_bits) as u8);
        }
        self.acc &= (1u32 << self.acc_bits) - 1;
    }
    fn finish(mut self) -> Vec<u8> {
        if self.acc_bits > 0 {
            self.bytes.push((self.acc << (8 - self.acc_bits)) as u8);
        }
        self.bytes
    }
}
/// Encoder state: bit writer plus simulated decoder counter driving code widths.
struct LzwEncoder {
    writer: BitWriter,
    decoder_next: u32,
    decoder_has_prev: bool,
}
impl LzwEncoder {
    fn new() -> Self {
        LzwEncoder {
            writer: BitWriter::default(),
            decoder_next: LZW_FIRST_FREE,
            decoder_has_prev: false,
        }
    }
    fn emit_data(&mut self, code: u32) {
        self.writer.write(code, lzw_width(self.decoder_next));
        if self.decoder_has_prev {
            self.decoder_next = self.decoder_next.saturating_add(1);
        } else {
            self.decoder_has_prev = true;
        }
    }
    fn emit_reset(&mut self) {
        self.writer.write(LZW_RESET, lzw_width(self.decoder_next));
        self.decoder_next = LZW_FIRST_FREE;
        self.decoder_has_prev = false;
    }
    fn emit_eof(&mut self) {
        self.writer.write(LZW_EOF, lzw_width(self.decoder_next));
    }
}
/// LZW compression. Codes 0..=255 are literals, 256 RESET, 257 EOF, phrases from 258 up, packed
/// MSB-first at width 9..=16 bits (see `lzw_width`). The stream opens with RESET and closes
/// with EOF. Reset policy: when the dictionary fills (next free code would exceed
/// [`MAX_LZW_CODE`]) the encoder emits the pending phrase, emits RESET, and restarts with the
/// current byte as the new pending phrase — widths stay <= 16 bits and decoder memory stays
/// bounded for any input size. Input capped at [`MAX_INPUT`].
pub fn lzw_compress(input: &[u8]) -> Result<Vec<u8>> {
    check_len("lzw input", input.len(), MAX_INPUT)?;
    let mut enc = LzwEncoder::new();
    enc.emit_reset();
    if input.is_empty() {
        enc.emit_eof();
        return Ok(enc.writer.finish());
    }
    let (mut dict, mut next_code) = (HashMap::new(), LZW_FIRST_FREE);
    let mut w: u32 = input[0] as u32;
    for &k in &input[1..] {
        if let Some(&code) = dict.get(&(w, k)) {
            w = code;
        } else if next_code > MAX_LZW_CODE {
            enc.emit_data(w);
            enc.emit_reset();
            dict.clear();
            next_code = LZW_FIRST_FREE;
            w = k as u32;
        } else {
            enc.emit_data(w);
            dict.insert((w, k), next_code);
            next_code += 1;
            w = k as u32;
        }
    }
    enc.emit_data(w);
    enc.emit_eof();
    Ok(enc.writer.finish())
}
/// MSB-first bit reader; `None` when fewer than `width` bits remain.
struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}
impl BitReader<'_> {
    fn read(&mut self, width: u32) -> Option<u32> {
        if self.bit_pos + width as usize > self.bytes.len() * 8 {
            return None;
        }
        let mut value = 0u32;
        for _ in 0..width {
            let bit = (self.bytes[self.bit_pos / 8] >> (7 - self.bit_pos % 8)) & 1;
            value = (value << 1) | bit as u32;
            self.bit_pos += 1;
        }
        Some(value)
    }
    /// Only zero padding (and < 8 bits of it) may follow EOF.
    fn clean_tail(&self) -> bool {
        let total = self.bytes.len() * 8;
        total - self.bit_pos < 8
            && (self.bit_pos..total).all(|p| (self.bytes[p / 8] >> (7 - p % 8)) & 1 == 0)
    }
}
/// LZW decode with hostile-stream rejection: must open with RESET and end with EOF plus
/// zero padding; codes above the next free slot are rejected (equal is KwKwK:
/// `prev + first(prev)`); first code after RESET must be a literal; output capped.
pub fn lzw_decompress(input: &[u8]) -> Result<Vec<u8>> {
    check_len("lzw input", input.len(), MAX_COMPRESSED)?;
    // Dictionary with RESET/EOF placeholder slots at 256/257.
    let fresh = || -> Vec<Vec<u8>> {
        (0..258u32)
            .map(|i| if i < 256 { vec![i as u8] } else { Vec::new() })
            .collect()
    };
    let (mut reader, mut out) = (
        BitReader {
            bytes: input,
            bit_pos: 0,
        },
        Vec::new(),
    );
    let (mut dict, mut next_code, mut prev, mut saw_reset) =
        (fresh(), LZW_FIRST_FREE, None::<Vec<u8>>, false);
    loop {
        let Some(code) = reader.read(lzw_width(next_code)) else {
            return err("lzw stream truncated (missing EOF)");
        };
        if !saw_reset {
            if code != LZW_RESET {
                return err("lzw stream does not start with RESET");
            }
            saw_reset = true;
        } else if code == LZW_EOF {
            if !reader.clean_tail() {
                return err("lzw stream has trailing garbage after EOF");
            }
            return Ok(out);
        } else if code == LZW_RESET {
            dict = fresh();
            next_code = LZW_FIRST_FREE;
            prev = None;
        } else {
            let entry = match &prev {
                None if code >= 256 => return err("lzw first code after RESET is not a literal"),
                None => dict[code as usize].clone(),
                Some(_) if code < next_code => dict[code as usize].clone(),
                Some(p) if code == next_code => {
                    let mut e = p.clone();
                    e.push(p[0]);
                    e
                }
                Some(_) => return err(format!("lzw code {code} > next available {next_code}")),
            };
            if out.len() + entry.len() > MAX_OUTPUT {
                return err("lzw output exceeds cap");
            }
            if let Some(p) = &prev {
                if next_code <= MAX_LZW_CODE {
                    let mut phrase = p.clone();
                    phrase.push(entry[0]);
                    if next_code as usize == dict.len() {
                        dict.push(phrase);
                    } else {
                        dict[next_code as usize] = phrase;
                    }
                    next_code += 1;
                }
            }
            out.extend_from_slice(&entry);
            prev = Some(entry);
        }
    }
}

// --- 4. Adaptive order-0 arithmetic (range) coder ---
const RANGE_SYMBOLS: usize = 257; // 256 bytes + EOF
const RANGE_EOF: usize = 256;
const RANGE_MAX_TOTAL: u32 = 1 << 13;
const RANGE_INCREMENT: u32 = 4;
const RANGE_TOP: u64 = 1 << 32;
const RANGE_HALF: u64 = 1 << 31;
const RANGE_QUARTER: u64 = 1 << 30;
const RANGE_THREE_QUARTER: u64 = 3 << 30;
/// Adaptive order-0 model shared by both sides (start uniform, identical updates, no
/// table transmitted). Frequencies increment by [`RANGE_INCREMENT`]; at
/// [`RANGE_MAX_TOTAL`] they halve first (rounding up, never to zero), keeping the total
/// far below the renormalization range so no sub-interval collapses.
struct AdaptiveModel {
    freq: [u32; RANGE_SYMBOLS],
    total: u32,
}
impl AdaptiveModel {
    fn new() -> Self {
        Self {
            freq: [1; RANGE_SYMBOLS],
            total: RANGE_SYMBOLS as u32,
        }
    }
    /// `cum[s]` = count of symbols `< s`; `cum[257] == total`.
    fn cumulative(&self) -> [u32; RANGE_SYMBOLS + 1] {
        let mut cum = [0u32; RANGE_SYMBOLS + 1];
        for s in 0..RANGE_SYMBOLS {
            cum[s + 1] = cum[s] + self.freq[s];
        }
        cum
    }
    fn update(&mut self, symbol: usize) {
        if self.total >= RANGE_MAX_TOTAL {
            self.total = 0;
            for f in self.freq.iter_mut() {
                *f = (*f + 1) >> 1;
                self.total += *f;
            }
        }
        self.freq[symbol] += RANGE_INCREMENT;
        self.total += RANGE_INCREMENT;
    }
}
/// FNV-1a checksum for the range header: arithmetic decoding alone cannot detect
/// truncation (missing bits look like zero padding), so the checksum rejects it.
fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811C_9DC5u32, |h, &b| {
        (h ^ b as u32).wrapping_mul(0x0100_0193)
    })
}
/// Encoder state: interval `[low, high)` in `[0, 2^32)` plus pending underflow (E3)
/// bits; on settling into a half, the emitted bit is followed by `pending` complements
/// (exact carry propagation).
#[derive(Default)]
struct RangeEncoder {
    low: u64,
    high: u64,
    pending: usize,
    bytes: Vec<u8>,
    cur_byte: u8,
    cur_bits: u32,
}
impl RangeEncoder {
    fn new() -> Self {
        Self {
            high: RANGE_TOP,
            ..Default::default()
        }
    }
    fn emit(&mut self, bit: u8) {
        for b in std::iter::once(bit).chain(std::iter::repeat(bit ^ 1).take(self.pending)) {
            self.cur_byte = (self.cur_byte << 1) | (b & 1);
            self.cur_bits += 1;
            if self.cur_bits == 8 {
                self.bytes.push(self.cur_byte);
                self.cur_byte = 0;
                self.cur_bits = 0;
            }
        }
        self.pending = 0;
    }
    fn encode_symbol(&mut self, cum_low: u32, cum_high: u32, total: u32) {
        let (range, total) = (self.high - self.low, total as u64);
        self.high = self.low + range * cum_high as u64 / total;
        self.low += range * cum_low as u64 / total;
        loop {
            if self.high <= RANGE_HALF {
                self.emit(0);
                self.low <<= 1;
                self.high <<= 1;
            } else if self.low >= RANGE_HALF {
                self.emit(1);
                self.low = (self.low - RANGE_HALF) << 1;
                self.high = (self.high - RANGE_HALF) << 1;
            } else if self.low >= RANGE_QUARTER && self.high <= RANGE_THREE_QUARTER {
                self.pending += 1;
                self.low = (self.low - RANGE_QUARTER) << 1;
                self.high = (self.high - RANGE_QUARTER) << 1;
            } else {
                break;
            }
        }
    }
    fn finish(mut self) -> Vec<u8> {
        self.pending += 1;
        self.emit(if self.low < RANGE_QUARTER { 0 } else { 1 });
        if self.cur_bits > 0 {
            self.bytes.push(self.cur_byte << (8 - self.cur_bits));
        }
        self.bytes
    }
}
/// Adaptive arithmetic encode. Wire format: 4-byte LE length, 4-byte LE FNV-1a
/// checksum, then payload bits (MSB first, zero-padded); symbols are the input bytes
/// plus EOF. Capped at [`MAX_RANGE_INPUT`].
pub fn range_encode(input: &[u8]) -> Result<Vec<u8>> {
    check_len("range input", input.len(), MAX_RANGE_INPUT)?;
    let (mut model, mut enc) = (AdaptiveModel::new(), RangeEncoder::new());
    for &b in input {
        let cum = model.cumulative();
        enc.encode_symbol(cum[b as usize], cum[b as usize + 1], model.total);
        model.update(b as usize);
    }
    let cum = model.cumulative();
    enc.encode_symbol(cum[RANGE_EOF], cum[RANGE_EOF + 1], model.total);
    let mut out = Vec::with_capacity(8 + enc.bytes.len());
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());
    out.extend_from_slice(&fnv1a(input).to_le_bytes());
    out.extend_from_slice(&enc.finish());
    Ok(out)
}
/// Decoder state mirroring [`RangeEncoder`]; `value` is the next 32 payload bits.
#[derive(Default)]
struct RangeDecoder<'a> {
    low: u64,
    high: u64,
    value: u64,
    payload: &'a [u8],
    bit_pos: usize,
}
impl<'a> RangeDecoder<'a> {
    fn new(payload: &'a [u8]) -> Self {
        let mut dec = Self {
            high: RANGE_TOP,
            payload,
            ..Default::default()
        };
        for _ in 0..32 {
            dec.value = (dec.value << 1) | dec.next_bit();
        }
        dec
    }
    /// Next payload bit, 0 past the end (truncation is caught by checksum/EOF checks).
    fn next_bit(&mut self) -> u64 {
        let (byte, shift) = (self.payload.get(self.bit_pos / 8), 7 - self.bit_pos % 8);
        let bit = byte.map_or(0, |b| (b >> shift) & 1) as u64;
        self.bit_pos += 1;
        bit
    }
    fn decode_symbol(&mut self, model: &AdaptiveModel) -> usize {
        let cum = model.cumulative();
        let (range, total) = (self.high - self.low, model.total as u64);
        // Scaled cumulative count; +1/-1 inverts the encoder's floor divisions, and
        // `value < high` keeps scaled < total, so the symbol is always in range.
        let scaled = (((self.value - self.low + 1) * total - 1) / range).min(total - 1) as u32;
        let symbol = cum.partition_point(|&c| c <= scaled) - 1;
        self.high = self.low + range * cum[symbol + 1] as u64 / total;
        self.low += range * cum[symbol] as u64 / total;
        loop {
            if self.high <= RANGE_HALF {
                self.low <<= 1;
                self.high <<= 1;
                self.value = (self.value << 1) | self.next_bit();
            } else if self.low >= RANGE_HALF {
                self.low = (self.low - RANGE_HALF) << 1;
                self.high = (self.high - RANGE_HALF) << 1;
                self.value = ((self.value - RANGE_HALF) << 1) | self.next_bit();
            } else if self.low >= RANGE_QUARTER && self.high <= RANGE_THREE_QUARTER {
                self.low = (self.low - RANGE_QUARTER) << 1;
                self.high = (self.high - RANGE_QUARTER) << 1;
                self.value = ((self.value - RANGE_QUARTER) << 1) | self.next_bit();
            } else {
                break;
            }
            self.value &= RANGE_TOP - 1;
        }
        symbol
    }
}
/// Adaptive arithmetic decode. Validates declared length, decodes exactly that many
/// symbols, then requires EOF and a matching checksum, so truncated/corrupt streams
/// fail instead of returning wrong bytes.
pub fn range_decode(input: &[u8]) -> Result<Vec<u8>> {
    check_len("range input", input.len(), MAX_COMPRESSED)?;
    if input.len() < 9 {
        return err("range stream too short for header and payload");
    }
    let declared = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let checksum = u32::from_le_bytes([input[4], input[5], input[6], input[7]]);
    if declared > MAX_RANGE_INPUT {
        return err(format!("range declared length {declared} over cap"));
    }
    let (mut model, mut dec) = (AdaptiveModel::new(), RangeDecoder::new(&input[8..]));
    let mut out = Vec::with_capacity(declared);
    for _ in 0..declared {
        let symbol = dec.decode_symbol(&model);
        if symbol == RANGE_EOF {
            return err("range stream hit EOF before declared length");
        }
        out.push(symbol as u8);
        model.update(symbol);
    }
    if dec.decode_symbol(&model) != RANGE_EOF {
        return err("range stream missing EOF symbol (truncated or corrupt)");
    }
    if fnv1a(&out) != checksum {
        return err("range stream checksum mismatch (truncated or corrupt)");
    }
    // Trailing garbage was silently accepted (proof16):
    // concatenated/corrupt-tail streams decoded as the
    // first message. The decoder's 32-bit lookahead plus
    // the encoder's final flush/padding account for at
    // most ~40 unconsumed payload bits in a genuine
    // stream; anything beyond is not part of this message.
    if (input.len() - 8).saturating_mul(8) > dec.bit_pos.saturating_add(40) {
        return err("range stream has trailing garbage after EOF");
    }
    Ok(out)
}

// --- 5. Byte-level BPE tokenizer ---
/// Merge every non-overlapping `(a, b)` occurrence in `seq` into `new_id`.
fn apply_merge(seq: &[u32], a: u32, b: u32, new_id: u32) -> Vec<u32> {
    let (mut next, mut i) = (Vec::with_capacity(seq.len()), 0usize);
    while i < seq.len() {
        if i + 1 < seq.len() && seq[i] == a && seq[i + 1] == b {
            next.push(new_id);
            i += 2;
        } else {
            next.push(seq[i]);
            i += 1;
        }
    }
    next
}
/// Byte-level BPE model: ids 0..=255 are raw bytes, merge `i` creates token `256+i`
/// from two earlier ids. Any UTF-8 text encodes (no unknown token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpeModel {
    merges: Vec<(u32, u32)>,
    token_bytes: Vec<Vec<u8>>,
}
impl BpeModel {
    fn from_merges(merges: Vec<(u32, u32)>) -> Result<BpeModel> {
        if merges.len() + 256 > MAX_BPE_VOCAB {
            return err("bpe merge count exceeds vocabulary cap");
        }
        let mut token_bytes: Vec<Vec<u8>> = (0..256u32).map(|i| vec![i as u8]).collect();
        for (i, &(a, b)) in merges.iter().enumerate() {
            if a >= 256 + i as u32 || b >= 256 + i as u32 {
                return err(format!("bpe merge {i} references a not-yet-defined token"));
            }
            if token_bytes[a as usize].len() + token_bytes[b as usize].len() > MAX_BPE_TOKEN_BYTES {
                return err("bpe token byte length exceeds cap");
            }
            let mut bytes = token_bytes[a as usize].clone();
            bytes.extend_from_slice(&token_bytes[b as usize]);
            token_bytes.push(bytes);
        }
        Ok(Self {
            merges,
            token_bytes,
        })
    }
    /// Learned merges in rank order; merge `i` defines token `256+i`.
    pub fn merges(&self) -> &[(u32, u32)] {
        &self.merges
    }
    /// Actual vocabulary size: 256 + merges (may stop short of the requested size).
    pub fn vocab_size(&self) -> usize {
        256 + self.merges.len()
    }
    /// Encode by repeatedly applying the lowest-rank merge present until none applies.
    pub fn encode(&self, text: &str) -> Result<Vec<u32>> {
        check_len("bpe encode input", text.len(), MAX_BPE_CORPUS)?;
        let mut seq: Vec<u32> = text.bytes().map(|b| b as u32).collect();
        let rank: HashMap<_, _> = self
            .merges
            .iter()
            .enumerate()
            .map(|(i, &p)| (p, i))
            .collect();
        loop {
            let best = seq
                .windows(2)
                .filter_map(|w| rank.get(&(w[0], w[1])))
                .min()
                .copied();
            let Some(r) = best else { break };
            seq = apply_merge(&seq, self.merges[r].0, self.merges[r].1, 256 + r as u32);
        }
        check_len("bpe token count", seq.len(), MAX_INPUT / 4)?;
        Ok(seq)
    }
    /// Decode ids; rejects bad ids, oversized expansions, and non-UTF-8 bytes.
    pub fn decode(&self, ids: &[u32]) -> Result<String> {
        check_len("bpe token count", ids.len(), MAX_INPUT / 4)?;
        let mut bytes = Vec::new();
        for &id in ids {
            let Some(piece) = self.token_bytes.get(id as usize) else {
                return err(format!("bpe token id {id} out of vocabulary"));
            };
            if bytes.len() + piece.len() > MAX_OUTPUT {
                return err("bpe decoded output exceeds cap");
            }
            bytes.extend_from_slice(piece);
        }
        String::from_utf8(bytes).map_err(|_| Leap23Error::new("bpe decoded bytes not UTF-8"))
    }
    /// Serialize: magic line, `merges <count>`, then `<left> <right>` per merge.
    pub fn save(&self) -> String {
        let mut out = format!("LEAP23-BPE-1\nmerges {}\n", self.merges.len());
        for &(a, b) in &self.merges {
            out.push_str(&format!("{a} {b}\n"));
        }
        out
    }
    /// Parse [`BpeModel::save`] output with full validation (magic, counts, merge
    /// references, expansion size); trailing blank lines tolerated, other extras rejected.
    pub fn load(text: &str) -> Result<BpeModel> {
        check_len("bpe serialization", text.len(), MAX_COMPRESSED)?;
        let bad = |m: &str| Leap23Error::new(m.to_string());
        let mut lines = text.lines();
        if lines.next() != Some("LEAP23-BPE-1") {
            return err("bpe serialization missing LEAP23-BPE-1 magic");
        }
        let count: usize = lines
            .next()
            .and_then(|h| h.strip_prefix("merges "))
            .and_then(|n| n.trim().parse().ok())
            .ok_or_else(|| bad("bpe serialization bad merges header"))?;
        if count > MAX_BPE_VOCAB - 256 {
            return err("bpe merge count exceeds vocabulary cap");
        }
        let mut merges = Vec::with_capacity(count);
        for _ in 0..count {
            let line = lines
                .next()
                .ok_or_else(|| bad("bpe serialization has fewer merges than declared"))?;
            let mut parts = line.split_whitespace();
            let parse = |p: Option<&str>| p.and_then(|p| p.parse::<u32>().ok());
            match (parse(parts.next()), parse(parts.next()), parts.next()) {
                (Some(a), Some(b), None) => merges.push((a, b)),
                _ => return err("bpe merge line malformed"),
            }
        }
        if lines.any(|l| !l.trim().is_empty()) {
            return err("bpe serialization has trailing data");
        }
        BpeModel::from_merges(merges)
    }
}
/// Train byte-level BPE up to `vocab_size` (`256..=`MAX_BPE_VOCAB). Pre-tokenization:
/// none beyond bytes (merges may cross spaces/punctuation; simpler and total over all
/// text). Each round merges the most frequent adjacent pair; ties break to the smallest
/// pair, so training is hash-order independent. Stops if no pair repeats or the next
/// token would exceed [`MAX_BPE_TOKEN_BYTES`]. Corpus capped at [`MAX_BPE_CORPUS`].
pub fn train_bpe(corpus: &str, vocab_size: usize) -> Result<BpeModel> {
    check_len("bpe corpus", corpus.len(), MAX_BPE_CORPUS)?;
    if !(256..=MAX_BPE_VOCAB).contains(&vocab_size) {
        return err(format!("bpe vocab_size {vocab_size} out of range"));
    }
    let mut seq: Vec<u32> = corpus.bytes().map(|b| b as u32).collect();
    let (mut merges, mut token_len) = (Vec::new(), vec![1usize; 256]);
    while 256 + merges.len() < vocab_size {
        let mut counts: HashMap<(u32, u32), usize> = HashMap::new();
        for w in seq.windows(2) {
            *counts.entry((w[0], w[1])).or_insert(0) += 1;
        }
        // Most frequent pair, tie-break smallest: a total order over
        // distinct pairs, hence deterministic.
        let best = counts
            .into_iter()
            .max_by(|x, y| x.1.cmp(&y.1).then(y.0.cmp(&x.0)));
        let (a, b) = match best {
            Some((pair, count)) if count >= 2 => pair,
            _ => break,
        };
        let new_len = token_len[a as usize] + token_len[b as usize];
        if new_len > MAX_BPE_TOKEN_BYTES {
            break;
        }
        seq = apply_merge(&seq, a, b, 256 + merges.len() as u32);
        merges.push((a, b));
        token_len.push(new_len);
    }
    BpeModel::from_merges(merges)
}

// --- 6. Entropy statistics and the compression report ---
/// Order-0 Shannon entropy, bits/byte: 0.0 empty/constant, 8.0 uniform over 256 values.
pub fn shannon_entropy_bits_per_byte(input: &[u8]) -> f64 {
    if input.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in input {
        counts[b as usize] += 1;
    }
    let n = input.len() as f64;
    let sum: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| c as f64 * (c as f64).log2())
        .sum();
    n.log2() - sum / n
}
/// Order-1 conditional entropy H(X_i|X_{i-1}), bits/byte, from adjacent-pair counts;
/// 0.0 under 2 bytes or for perfectly predictable transitions (`ababab...`).
pub fn order1_conditional_entropy_bits_per_byte(input: &[u8]) -> f64 {
    if input.len() < 2 {
        return 0.0;
    }
    let (mut pair_counts, mut prev_counts) = ([[0usize; 256]; 256], [0usize; 256]);
    for w in input.windows(2) {
        pair_counts[w[0] as usize][w[1] as usize] += 1;
        prev_counts[w[0] as usize] += 1;
    }
    let pairs = (input.len() - 1) as f64;
    pair_counts
        .iter()
        .enumerate()
        .flat_map(|(a, row)| row.iter().map(move |&c| (a, c)))
        .filter(|&(_, c)| c > 0)
        .map(|(a, c)| {
            let p_cond = c as f64 / prev_counts[a] as f64;
            -(c as f64 / pairs) * p_cond.log2()
        })
        .sum()
}
/// Per-codec sizes on one input, headers included (LZ77 via the packed-size model).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompressionReport {
    pub raw_len: usize,
    pub lz77_len: usize,
    pub lzw_len: usize,
    pub range_len: usize,
    pub bwt_pipeline_len: usize,
    pub entropy_bits_per_byte: f64,
    pub order1_entropy_bits_per_byte: f64,
}
/// Run every codec over `input`; capped at [`MAX_BWT_INPUT`] so all accept it.
pub fn compression_report(input: &[u8]) -> Result<CompressionReport> {
    check_len("report input", input.len(), MAX_BWT_INPUT)?;
    let tokens = lz77_compress(input, Lz77Params::default())?;
    Ok(CompressionReport {
        raw_len: input.len(),
        lz77_len: lz77_stats(&tokens)?.packed_len,
        lzw_len: lzw_compress(input)?.len(),
        range_len: range_encode(input)?.len(),
        bwt_pipeline_len: bwt_pipeline_compress(input)?.len(),
        entropy_bits_per_byte: shannon_entropy_bits_per_byte(input),
        order1_entropy_bits_per_byte: order1_conditional_entropy_bits_per_byte(input),
    })
}

#[cfg(test)]
mod tests {
    use super::order1_conditional_entropy_bits_per_byte as cond_entropy;
    use super::shannon_entropy_bits_per_byte as entropy;
    use super::*;
    use Lz77Params as P;
    fn lcg_bytes(n: usize, seed: u32) -> Vec<u8> {
        let mut state = seed;
        (0..n)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }
    fn samples() -> Vec<Vec<u8>> {
        vec![
            Vec::new(),
            vec![42],
            vec![7u8; 1000],
            b"the quick brown fox jumps over the lazy dog. ".repeat(40),
            (0..=255u8).collect(),
            lcg_bytes(4096, 0x1234_5678),
            b"abababababababab".repeat(100),
        ]
    }
    fn approx(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }
    fn m(offset: usize, length: usize) -> Lz77Token {
        Lz77Token::Match { offset, length }
    }
    #[test]
    fn bwt_banana_known_vector() {
        let (last, primary) = bwt_encode(b"banana").unwrap();
        assert_eq!((last.as_slice(), primary), (b"nnbaaa".as_slice(), 3));
        assert_eq!(bwt_decode(&last, primary).unwrap(), b"banana");
    }
    #[test]
    fn bwt_round_trip_samples_and_periodic() {
        for s in samples() {
            let (last, primary) = bwt_encode(&s).unwrap();
            assert_eq!(bwt_decode(&last, primary).unwrap(), s);
        }
        for s in [&b"aaaa"[..], b"ababab", b"abcabcabc", b"x", b"aa"] {
            let (last, primary) = bwt_encode(s).unwrap();
            assert_eq!(bwt_decode(&last, primary).unwrap(), s);
        }
    }
    #[test]
    fn bwt_rejects_bad_index_and_oversized() {
        assert!(bwt_decode(b"abc", 3).is_err() && bwt_decode(b"abc", usize::MAX).is_err());
        assert!(bwt_decode(b"", 1).is_err());
        assert_eq!(bwt_decode(b"", 0).unwrap(), Vec::<u8>::new());
        let big = vec![0u8; MAX_BWT_INPUT + 1];
        assert!(bwt_encode(&big).is_err() && bwt_decode(&big, 0).is_err());
    }
    #[test]
    fn mtf_known_vectors_and_round_trip() {
        assert_eq!(mtf_encode(&[0, 0, 0]).unwrap(), vec![0, 0, 0]);
        assert_eq!(mtf_encode(&[1, 1]).unwrap(), vec![1, 0]);
        assert_eq!(mtf_encode(b"aaab").unwrap(), vec![97, 0, 0, 98]);
        for s in samples() {
            assert_eq!(mtf_decode(&mtf_encode(&s).unwrap()).unwrap(), s);
        }
    }
    #[test]
    fn rle_known_vectors_and_edge_runs() {
        assert_eq!(rle_encode(&[7, 7, 7, 7]).unwrap(), vec![0x81, 7]);
        assert_eq!(rle_encode(&[1, 2, 3]).unwrap(), vec![2, 1, 2, 3]);
        assert_eq!(rle_decode(&[0x81, 7]).unwrap(), vec![7, 7, 7, 7]);
        for run in [1usize, 2, 3, 127, 128, 129, 130, 131, 132, 260, 1000] {
            let mut s = vec![1u8, 2, 3];
            s.extend(vec![9u8; run]);
            s.extend([4, 5]);
            assert_eq!(rle_decode(&rle_encode(&s).unwrap()).unwrap(), s);
        }
        for s in samples() {
            assert_eq!(rle_decode(&rle_encode(&s).unwrap()).unwrap(), s);
        }
    }
    #[test]
    fn rle_and_pipeline_reject_hostile_streams() {
        assert!(rle_decode(&[5, 1, 2]).is_err() && rle_decode(&[0x80]).is_err());
        assert!(rle_decode(&[0]).is_err() && bwt_pipeline_decompress(&[1, 2, 3]).is_err());
        let mut bad = 9999u32.to_le_bytes().to_vec();
        bad.extend(rle_encode(&[0, 0, 0]).unwrap());
        assert!(bwt_pipeline_decompress(&bad).is_err());
        let mut packed = bwt_pipeline_compress(b"hello hello hello").unwrap();
        packed.truncate(packed.len() - 1);
        assert!(bwt_pipeline_decompress(&packed).is_err());
    }
    #[test]
    fn bwt_pipeline_round_trip_and_compresses() {
        for s in samples() {
            assert_eq!(
                bwt_pipeline_decompress(&bwt_pipeline_compress(&s).unwrap()).unwrap(),
                s
            );
        }
        let text = b"mississippi river ".repeat(200);
        assert!(bwt_pipeline_compress(&text).unwrap().len() < text.len() / 2);
    }
    #[test]
    fn lz77_known_tokens() {
        let t = lz77_compress(b"aaaa", P::default()).unwrap();
        assert_eq!(t, vec![Lz77Token::Literal(b'a'), m(1, 3)]);
        let t = lz77_compress(b"abcabc", P::default()).unwrap();
        assert_eq!((t.len(), t[3]), (4, m(3, 3)));
        assert!(lz77_compress(b"", P::default()).unwrap().is_empty());
    }
    #[test]
    fn lz77_round_trip_samples_and_small_window() {
        for s in samples() {
            let t = lz77_compress(&s, P::default()).unwrap();
            assert_eq!(lz77_decompress(&t).unwrap(), s);
        }
        let params = P {
            window_size: 16,
            max_match: 18,
            min_match: 3,
            max_chain: 4,
        };
        let s = b"0123456789abcdef0123456789abcdef".repeat(10);
        let t = lz77_compress(&s, params).unwrap();
        assert_eq!(lz77_decompress(&t).unwrap(), s);
        assert!(t.iter().all(|tok| !matches!(tok,
            Lz77Token::Match { offset, length } if *offset > 16 || *length > 18)));
    }
    #[test]
    fn lz77_rejects_bad_params_tokens_and_oversized() {
        use Lz77Token::Literal;
        let base = P::default();
        assert!(P {
            window_size: 0,
            ..base
        }
        .validate()
        .is_err());
        assert!(P {
            min_match: 2,
            ..base
        }
        .validate()
        .is_err());
        assert!(P {
            max_chain: 0,
            ..base
        }
        .validate()
        .is_err());
        assert!(lz77_compress(&vec![0u8; MAX_INPUT + 1], base).is_err());
        assert!(lz77_decompress(&[m(0, 3)]).is_err() && lz77_decompress(&[m(1, 3)]).is_err());
        assert!(lz77_decompress(&[Literal(b'a'), m(2, 3)]).is_err());
        assert!(lz77_decompress(&[Literal(b'a'), m(1, 0)]).is_err());
        assert!(lz77_decompress(&[Literal(b'a'), m(1, MAX_LZ77_MATCH + 1)]).is_err());
        let overlap = [Literal(b'a'), Literal(b'b'), m(2, 5)];
        assert_eq!(lz77_decompress(&overlap).unwrap(), b"abababa");
    }
    #[test]
    fn lz77_stats_counts_and_ratio() {
        let text = b"abcabcabcabc".repeat(50);
        let t = lz77_compress(&text, P::default()).unwrap();
        let stats = lz77_stats(&t).unwrap();
        assert_eq!(stats.input_len, text.len());
        assert_eq!(stats.literal_count + stats.match_count, t.len());
        assert!(stats.match_count > 0 && stats.max_match_len >= 3 && stats.ratio < 1.0);
        assert_eq!(lz77_stats(&[]).unwrap().ratio, 0.0);
        assert!(lz77_stats(&[m(0, 3)]).is_err());
    }
    #[test]
    fn lzw_round_trip_samples_and_kwkwk() {
        for s in samples() {
            assert_eq!(lzw_decompress(&lzw_compress(&s).unwrap()).unwrap(), s);
        }
        for s in [&b"aaa"[..], b"aaaaaa", b"ababababab", b"abcabcabcabc"] {
            assert_eq!(lzw_decompress(&lzw_compress(s).unwrap()).unwrap(), s);
        }
    }
    #[test]
    fn lzw_code_width_growth() {
        // Enough phrases to cross the 512/1024 boundaries (9->10->11 bits).
        let s = lcg_bytes(20_000, 0xDEAD_BEEF);
        assert_eq!(lzw_decompress(&lzw_compress(&s).unwrap()).unwrap(), s);
        let t: Vec<u8> = (0..30_000u32).map(|i| (i * 7 % 251) as u8).collect();
        assert_eq!(lzw_decompress(&lzw_compress(&t).unwrap()).unwrap(), t);
    }
    #[test]
    fn lzw_dictionary_reset_on_full() {
        // ~200k pseudo-random bytes need far more than 65k phrases.
        let s = lcg_bytes(200_000, 0x0BAD_F00D);
        assert_eq!(lzw_decompress(&lzw_compress(&s).unwrap()).unwrap(), s);
    }
    #[test]
    fn lzw_rejects_hostile_streams() {
        assert!(lzw_decompress(&[]).is_err() && lzw_decompress(&[0, 0, 0]).is_err());
        let packed = lzw_compress(b"hello hello hello hello").unwrap();
        assert!(lzw_decompress(&packed[..packed.len() - 1]).is_err());
        let mut trailing = packed.clone();
        trailing.push(0xFF);
        assert!(lzw_decompress(&trailing).is_err());
        for codes in [
            [LZW_RESET, b'a' as u32, 300, LZW_EOF],
            [LZW_RESET, 258, LZW_EOF, 0],
        ] {
            // Code 300 exceeds next available; 258 first is not a literal.
            let mut w = BitWriter::default();
            for code in codes {
                w.write(code, 9);
            }
            assert!(lzw_decompress(&w.finish()).is_err());
        }
        assert!(lzw_compress(&vec![0u8; MAX_INPUT + 1]).is_err());
    }
    #[test]
    fn range_round_trip_samples() {
        for s in samples() {
            assert_eq!(
                range_decode(&range_encode(&s).unwrap()).unwrap(),
                s,
                "len {}",
                s.len()
            );
        }
    }
    #[test]
    fn range_empty_single_and_all_symbols() {
        assert_eq!(
            range_decode(&range_encode(&[]).unwrap()).unwrap(),
            Vec::<u8>::new()
        );
        for b in [0u8, 1, 65, 255] {
            assert_eq!(range_decode(&range_encode(&[b]).unwrap()).unwrap(), vec![b]);
        }
        let all: Vec<u8> = (0..=255u8).collect::<Vec<_>>().repeat(40);
        assert_eq!(range_decode(&range_encode(&all).unwrap()).unwrap(), all);
    }
    #[test]
    fn range_compresses_repetitive_and_rescales() {
        // 60k symbols force rescaling and a distribution shift to track.
        let mut s = vec![b'a'; 40_000];
        s.extend(vec![b'b'; 20_000]);
        let packed = range_encode(&s).unwrap();
        assert!(
            packed.len() < s.len() / 20,
            "{} vs {}",
            packed.len(),
            s.len()
        );
        assert_eq!(range_decode(&packed).unwrap(), s);
        let mut t: Vec<u8> = lcg_bytes(5_000, 7).iter().map(|b| b % 4).collect();
        t.extend((0..5_000).map(|i| 200 + (i % 4) as u8));
        assert_eq!(range_decode(&range_encode(&t).unwrap()).unwrap(), t);
        let rnd = lcg_bytes(8192, 0xABCD_1234);
        let packed = range_encode(&rnd).unwrap();
        assert_eq!(range_decode(&packed).unwrap(), rnd);
        assert!(packed.len() < rnd.len() + 256, "expansion {}", packed.len());
    }
    #[test]
    fn range_rejects_hostile_streams() {
        assert!(range_decode(&[]).is_err() && range_decode(&[0u8; 8]).is_err());
        let packed = range_encode(&b"some text to encode, some text to encode".repeat(20)).unwrap();
        assert!(range_decode(&packed[..packed.len() / 2]).is_err());
        assert!(range_decode(&packed[..packed.len() - 1]).is_err());
        let mut corrupt = packed.clone();
        corrupt[12] ^= 0xFF;
        assert!(range_decode(&corrupt).is_err());
        let mut huge = packed;
        huge[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(range_decode(&huge).is_err());
        assert!(range_encode(&vec![0u8; MAX_RANGE_INPUT + 1]).is_err());
    }
    #[test]
    fn bpe_train_encode_decode_round_trip() {
        let corpus = "the quick brown fox jumps over the lazy dog. ".repeat(30);
        let model = train_bpe(&corpus, 400).unwrap();
        assert!(!model.merges().is_empty());
        assert_eq!(model.vocab_size(), 256 + model.merges().len());
        for text in ["the quick brown fox", "hello world", "", "x", "the the the"] {
            assert_eq!(model.decode(&model.encode(text).unwrap()).unwrap(), text);
        }
        assert!(model.encode(&corpus).unwrap().len() < corpus.len());
    }
    #[test]
    fn bpe_first_merge_and_tie_break() {
        assert_eq!(train_bpe("abab", 300).unwrap().merges()[0], (97, 98));
        assert_eq!(train_bpe("ababa", 300).unwrap().merges()[0], (97, 98)); // tie: smallest
        assert_eq!(train_bpe("baba", 300).unwrap().merges()[0], (98, 97));
    }
    #[test]
    fn bpe_unicode_and_unseen_text() {
        let model = train_bpe(&"héllo wörld héllo ".repeat(20), 350).unwrap();
        for text in ["héllo", "日本語テスト", "emoji 🦀🦀🦀", "mixed aé日🦀z"] {
            assert_eq!(model.decode(&model.encode(text).unwrap()).unwrap(), text);
        }
    }
    #[test]
    fn bpe_save_load_round_trip() {
        let model = train_bpe(&"banana bandana banana ".repeat(20), 320).unwrap();
        let saved = model.save();
        assert!(saved.starts_with("LEAP23-BPE-1\nmerges "));
        let loaded = BpeModel::load(&saved).unwrap();
        assert_eq!(loaded, model);
        assert_eq!(
            loaded.decode(&model.encode("banana").unwrap()).unwrap(),
            "banana"
        );
        let empty = train_bpe("", 256).unwrap();
        assert_eq!(BpeModel::load(&empty.save()).unwrap(), empty);
    }
    #[test]
    fn bpe_rejects_invalid_ids_serialization_and_params() {
        let model = train_bpe(&"abcabcabc ".repeat(10), 300).unwrap();
        assert!(model.decode(&[model.vocab_size() as u32]).is_err());
        assert!(model.decode(&[u32::MAX]).is_err() && model.decode(&[0xFF]).is_err());
        for bad in [
            "",
            "NOPE\nmerges 0\n",
            "LEAP23-BPE-1\nmerges 2\n97 98\n",
            "LEAP23-BPE-1\nmerges 1\n97 9999\n",
            "LEAP23-BPE-1\nmerges 1\n256 256\n",
            "LEAP23-BPE-1\nmerges 0\nextra\n",
            "LEAP23-BPE-1\nmerges x\n",
            "LEAP23-BPE-1\nmerges 1\n97 98 99\n",
        ] {
            assert!(BpeModel::load(bad).is_err(), "accepted {bad:?}");
        }
        assert!(train_bpe("abc", 255).is_err() && train_bpe("abc", MAX_BPE_VOCAB + 1).is_err());
        assert!(train_bpe(&"a".repeat(MAX_BPE_CORPUS + 1), 300).is_err());
        let m = train_bpe("abcdef", 400).unwrap();
        assert!(m.merges().is_empty());
        assert_eq!(m.decode(&m.encode("abcdef").unwrap()).unwrap(), "abcdef");
    }
    #[test]
    fn entropy_known_values() {
        assert!(approx(entropy(&[]), 0.0));
        assert!(approx(entropy(&[5u8; 100]), 0.0));
        assert!(approx(entropy(b"abababab"), 1.0));
        let uniform: Vec<u8> = (0..=255u8).collect();
        assert!(approx(entropy(&uniform), 8.0));
        assert!(approx(entropy(b"aaab"), 0.8112781244591328));
        assert!(approx(cond_entropy(&[]), 0.0));
        assert!(approx(cond_entropy(b"a"), 0.0));
        assert!(approx(cond_entropy(b"abababab"), 0.0));
        assert!(approx(cond_entropy(&[9u8; 50]), 0.0));
        let text = b"the quick brown fox jumps over the lazy dog. ".repeat(40);
        let h0 = entropy(&text);
        let h1 = cond_entropy(&text);
        assert!(h1 > 0.0 && h1 < h0, "h1 {h1} h0 {h0}");
    }
    #[test]
    fn compression_report_compares_codecs() {
        let text = b"the quick brown fox jumps over the lazy dog. ".repeat(100);
        let r = compression_report(&text).unwrap();
        assert_eq!(r.raw_len, text.len());
        assert!(r.lz77_len < r.raw_len && r.lzw_len < r.raw_len);
        assert!(r.range_len < r.raw_len && r.bwt_pipeline_len < r.raw_len);
        assert!(r.order1_entropy_bits_per_byte < r.entropy_bits_per_byte);
        assert_eq!(compression_report(&[]).unwrap().raw_len, 0);
        assert!(compression_report(&vec![0u8; MAX_BWT_INPUT + 1]).is_err());
    }
    #[test]
    fn determinism_across_codecs() {
        let s = lcg_bytes(3000, 42);
        let text = "deterministic deterministic deterministic ".repeat(10);
        macro_rules! twice {
            ($e:expr) => {
                assert_eq!($e, $e)
            };
        }
        twice!(bwt_encode(&s).unwrap());
        twice!(bwt_pipeline_compress(&s).unwrap());
        twice!(lz77_compress(&s, P::default()).unwrap());
        twice!(lzw_compress(&s).unwrap());
        twice!(range_encode(&s).unwrap());
        twice!(train_bpe(&text, 320).unwrap());
    }
    #[test]
    fn error_type_display_and_trait() {
        let e = bwt_decode(b"a", 5).unwrap_err();
        assert!(e.to_string().contains("primary") && !e.message.is_empty());
        let boxed: Box<dyn std::error::Error> = Box::new(e);
        assert!(boxed.to_string().contains("leap23"));
    }
    #[test]
    fn proof7b_bpe_load_huge_count() {
        for n in [usize::MAX, usize::MAX - 255, 4096] {
            let text = format!("LEAP23-BPE-1\nmerges {n}\n");
            assert!(BpeModel::load(&text).is_err(), "{n}");
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_lz77_stats_validates_like_decoder() {
        assert!(lz77_stats(&[Lz77Token::Match {
            offset: 1,
            length: 1
        }])
        .is_err());
        assert!(lz77_stats(&[
            Lz77Token::Literal(b'a'),
            Lz77Token::Match {
                offset: 2,
                length: 1
            },
        ])
        .is_err());
        let mut tokens = vec![Lz77Token::Literal(b'a')];
        tokens.extend(std::iter::repeat_n(
            Lz77Token::Match {
                offset: 1,
                length: 258,
            },
            MAX_OUTPUT / 258 + 1,
        ));
        assert!(lz77_stats(&tokens).is_err());
    }
}
