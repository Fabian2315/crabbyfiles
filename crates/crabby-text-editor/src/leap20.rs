use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
/// Most bytes one Leap-20 text/byte input may carry by default.
pub const MAX_LEAP20_BYTES: usize = 1024 * 1024;
/// Most bytes one rendered/serialized output may carry.
pub const MAX_LEAP20_OUTPUT: usize = 4 * 1024 * 1024;
/// A Leap-20 error with a byte offset where one is meaningful
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leap20Error {
    pub offset: usize,
    pub message: String,
}
impl Leap20Error {
    fn at(offset: usize, message: impl Into<String>) -> Self {
        Leap20Error {
            offset,
            message: message.into(),
        }
    }
    fn plain(message: impl Into<String>) -> Self {
        Leap20Error::at(usize::MAX, message)
    }
}
impl fmt::Display for Leap20Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.offset == usize::MAX {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} (at byte {})", self.message, self.offset)
        }
    }
}
impl std::error::Error for Leap20Error {}
type Res<T> = Result<T, Leap20Error>;
fn err(message: impl Into<String>) -> Leap20Error {
    Leap20Error::plain(message)
}
fn check_len(len: usize, cap: usize, what: &str) -> Res<()> {
    reject_if(len > cap, format!("{what} exceeds {cap} bytes"))
}
fn check_output_len(len: usize) -> Res<()> {
    check_len(len, MAX_LEAP20_OUTPUT, "output")
}
fn reject_if(cond: bool, message: impl Into<String>) -> Res<()> {
    if cond {
        Err(err(message))
    } else {
        Ok(())
    }
}
fn reject_at_if(cond: bool, offset: usize, message: &str) -> Res<()> {
    if cond {
        Err(Leap20Error::at(offset, message))
    } else {
        Ok(())
    }
}

// 1. DEFLATE / zlib / gzip, CRC-32, Adler-32
/// Most bytes a decompression may produce unless the caller
pub const MAX_INFLATE_OUTPUT: usize = 8 * 1024 * 1024;
const CRC_TABLE: [u32; 256] = {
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
};
/// CRC-32 (IEEE 802.3, as used by gzip/PNG/ZIP).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}
/// Adler-32 (RFC 1950).
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize, // byte position
    bit: u32,   // bits already consumed in data[pos-1] style buffer
    buf: u32,
    nbits: u32,
}
impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            bit: 0,
            buf: 0,
            nbits: 0,
        }
    }
    fn bits(&mut self, n: u32) -> Res<u32> {
        while self.nbits < n {
            reject_at_if(
                self.pos >= self.data.len(),
                self.pos,
                "deflate: unexpected end",
            )?;
            self.buf |= (self.data[self.pos] as u32) << self.nbits;
            self.pos += 1;
            self.nbits += 8;
        }
        let v = self.buf & ((1u32 << n) - 1);
        self.buf >>= n;
        self.nbits -= n;
        self.bit = self.nbits;
        Ok(v)
    }
    fn align_byte(&mut self) {
        let drop = self.nbits % 8;
        self.buf >>= drop;
        self.nbits -= drop;
    }
    /// Byte offset just past the last fully consumed byte.
    fn byte_pos(&self) -> usize {
        self.pos - (self.nbits / 8) as usize
    }
    fn read_aligned(&mut self, out: &mut Vec<u8>, n: usize, cap: usize) -> Res<()> {
        if out.len().checked_add(n).map_or(true, |t| t > cap) {
            return Err(err("deflate: output exceeds cap"));
        }
        let mut remaining = n;
        while remaining > 0 && self.nbits >= 8 {
            out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.nbits -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            if self.data.len() - self.pos < remaining {
                return Err(Leap20Error::at(self.pos, "deflate: truncated stored block"));
            }
            out.extend_from_slice(&self.data[self.pos..self.pos + remaining]);
            self.pos += remaining;
        }
        Ok(())
    }
}
/// Canonical Huffman decoder (puff-style counting decode).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}
impl Huffman {
    fn new(lengths: &[u8]) -> Res<Huffman> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            reject_if(l > 15, "deflate: code length over 15")?;
            counts[l as usize] += 1;
        }
        reject_if(
            counts[0] as usize == lengths.len(),
            "deflate: empty Huffman code",
        )?;
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            reject_if(left < 0, "deflate: over-subscribed Huffman code")?;
        }
        let total: usize = counts[1..].iter().map(|&c| c as usize).sum();
        reject_if(left > 0 && total != 1, "deflate: incomplete Huffman code")?;
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }
    fn decode(&self, br: &mut BitReader) -> Res<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(err("deflate: invalid Huffman code"))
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
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
fn inflate_block(
    br: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    cap: usize,
) -> Res<()> {
    loop {
        let sym = lit.decode(br)?;
        match sym {
            0..=255 => {
                reject_if(out.len() >= cap, "deflate: output exceeds cap")?;
                out.push(sym as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let i = (sym - 257) as usize;
                let len = LENGTH_BASE[i] as usize + br.bits(LENGTH_EXTRA[i])? as usize;
                let dsym = dist.decode(br)?;
                reject_if(dsym > 29, "deflate: invalid distance symbol")?;
                let d = DIST_BASE[dsym as usize] as usize
                    + br.bits(DIST_EXTRA[dsym as usize])? as usize;
                reject_if(d > out.len(), "deflate: distance too far back")?;
                if out.len().checked_add(len).map_or(true, |t| t > cap) {
                    return Err(err("deflate: output exceeds cap"));
                }
                let start = out.len() - d;
                for k in 0..len {
                    let b = out[start + k];
                    out.push(b);
                }
            }
            _ => return Err(err("deflate: invalid literal/length symbol")),
        }
    }
}
fn fixed_tables() -> (Huffman, Huffman) {
    let mut lit = [0u8; 288];
    for (i, l) in lit.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let dist = [5u8; 32];
    (
        Huffman::new(&lit).expect("fixed literal table is valid"),
        Huffman::new(&dist).expect("fixed distance table is valid"),
    )
}
fn dynamic_tables(br: &mut BitReader) -> Res<(Huffman, Huffman)> {
    let hlit = br.bits(5)? as usize + 257;
    let hdist = br.bits(5)? as usize + 1;
    let hclen = br.bits(4)? as usize + 4;
    reject_if(hlit > 286 || hdist > 30, "deflate: bad dynamic table size")?;
    let mut cl = [0u8; 19];
    for &idx in CL_ORDER.iter().take(hclen) {
        cl[idx] = br.bits(3)? as u8;
    }
    let cl_huff = Huffman::new(&cl)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut i = 0;
    while i < total {
        let sym = cl_huff.decode(br)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                reject_if(i == 0, "deflate: repeat with no previous length")?;
                let prev = lengths[i - 1];
                let rep = 3 + br.bits(2)? as usize;
                reject_if(i + rep > total, "deflate: code length repeat overflows")?;
                for _ in 0..rep {
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 => {
                let rep = 3 + br.bits(3)? as usize;
                reject_if(i + rep > total, "deflate: code length repeat overflows")?;
                i += rep;
            }
            18 => {
                let rep = 11 + br.bits(7)? as usize;
                reject_if(i + rep > total, "deflate: code length repeat overflows")?;
                i += rep;
            }
            _ => return Err(err("deflate: bad code-length symbol")),
        }
    }
    reject_if(lengths[256] == 0, "deflate: missing end-of-block code")?;
    let lit = Huffman::new(&lengths[..hlit])?;
    let dist = Huffman::new(&lengths[hlit..])?;
    Ok((lit, dist))
}
/// Inflate a raw DEFLATE stream. Returns the data and the number
pub fn inflate_capped(data: &[u8], cap: usize) -> Res<(Vec<u8>, usize)> {
    check_len(data.len(), MAX_LEAP20_BYTES, "deflate input")?;
    let cap = cap.min(MAX_INFLATE_OUTPUT);
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let mut hdr = Vec::new();
                br.read_aligned(&mut hdr, 4, usize::MAX)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                reject_if(
                    len as u16 != !nlen,
                    "deflate: stored block LEN/NLEN mismatch",
                )?;
                br.read_aligned(&mut out, len, cap)?;
            }
            1 => {
                let (lit, dist) = fixed_tables();
                inflate_block(&mut br, &lit, &dist, &mut out, cap)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut br)?;
                inflate_block(&mut br, &lit, &dist, &mut out, cap)?;
            }
            _ => return Err(err("deflate: reserved block type")),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok((out, br.byte_pos()))
}
/// Inflate a raw DEFLATE stream with the default output cap.
pub fn inflate(data: &[u8]) -> Res<Vec<u8>> {
    Ok(inflate_capped(data, MAX_INFLATE_OUTPUT)?.0)
}
/// Decompress a zlib stream (RFC 1950), verifying the header
pub fn zlib_decompress(data: &[u8]) -> Res<Vec<u8>> {
    check_len(data.len(), MAX_LEAP20_BYTES, "zlib input")?;
    reject_if(data.len() < 6, "zlib: too short")?;
    let (cmf, flg) = (data[0] as u32, data[1] as u32);
    reject_if(
        (cmf * 256 + flg) % 31 != 0,
        "zlib: header check bits mismatch",
    )?;
    reject_if(cmf & 0x0F != 8, "zlib: unknown compression method")?;
    reject_if(cmf >> 4 > 7, "zlib: window larger than 32K")?;
    reject_if(flg & 0x20 != 0, "zlib: preset dictionary not supported")?;
    let (out, used) = inflate_capped(&data[2..], MAX_INFLATE_OUTPUT)?;
    let tail = &data[2 + used..];
    reject_if(
        tail.len() != 4,
        "zlib: missing or trailing bytes after stream",
    )?;
    let want = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]);
    reject_if(adler32(&out) != want, "zlib: Adler-32 mismatch")?;
    Ok(out)
}
/// One gzip member's header facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GzipHeader {
    pub mtime: u32,
    pub filename: Option<String>,
    pub comment: Option<String>,
    pub extra_len: usize,
}
/// Decompress a gzip stream (RFC 1952), possibly multi-member,
pub fn gzip_decompress(data: &[u8]) -> Res<(Vec<u8>, GzipHeader)> {
    check_len(data.len(), MAX_LEAP20_BYTES, "gzip input")?;
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut header = GzipHeader::default();
    let mut members = 0usize;
    while pos < data.len() {
        members += 1;
        reject_if(members > 1024, "gzip: too many members")?;
        reject_at_if(data.len() - pos < 18, pos, "gzip: truncated member")?;
        reject_at_if(
            data[pos] != 0x1F || data[pos + 1] != 0x8B,
            pos,
            "gzip: bad magic",
        )?;
        reject_at_if(data[pos + 2] != 8, pos, "gzip: unknown method")?;
        let flg = data[pos + 3];
        reject_at_if(flg & 0xE0 != 0, pos, "gzip: reserved flag bits set")?;
        let mtime = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
        let mut p = pos + 10;
        let mut extra_len = 0usize;
        if flg & 0x04 != 0 {
            reject_if(data.len() - p < 2, "gzip: truncated FEXTRA")?;
            extra_len = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
            p += 2;
            reject_if(data.len() - p < extra_len, "gzip: truncated FEXTRA")?;
            p += extra_len;
        }
        let read_z = |p: &mut usize| -> Res<String> {
            let start = *p;
            while *p < data.len() && data[*p] != 0 {
                *p += 1;
                reject_if(*p - start > 4096, "gzip: header string too long")?;
            }
            reject_if(*p >= data.len(), "gzip: unterminated header string")?;
            let s: String = data[start..*p].iter().map(|&b| b as char).collect();
            *p += 1;
            Ok(s)
        };
        let filename = (flg & 0x08 != 0).then(|| read_z(&mut p)).transpose()?;
        let comment = (flg & 0x10 != 0).then(|| read_z(&mut p)).transpose()?;
        if flg & 0x02 != 0 {
            reject_if(data.len() - p < 2, "gzip: truncated FHCRC")?;
            let want = u16::from_le_bytes([data[p], data[p + 1]]);
            reject_if(
                (crc32(&data[pos..p]) & 0xFFFF) as u16 != want,
                "gzip: header CRC mismatch",
            )?;
            p += 2;
        }
        let remaining_cap = MAX_INFLATE_OUTPUT.saturating_sub(out.len());
        let (chunk, used) = inflate_capped(&data[p..], remaining_cap)?;
        let tail_start = p + used;
        reject_if(data.len() - tail_start < 8, "gzip: truncated trailer")?;
        let crc = u32::from_le_bytes(data[tail_start..tail_start + 4].try_into().unwrap());
        let isize = u32::from_le_bytes(data[tail_start + 4..tail_start + 8].try_into().unwrap());
        reject_if(crc32(&chunk) != crc, "gzip: CRC-32 mismatch")?;
        reject_if(
            chunk.len() as u64 % (1u64 << 32) != isize as u64,
            "gzip: ISIZE mismatch",
        )?;
        out.extend_from_slice(&chunk);
        header = GzipHeader {
            mtime,
            filename,
            comment,
            extra_len,
        };
        pos = tail_start + 8;
    }
    reject_if(members == 0, "gzip: empty input")?;
    Ok((out, header))
}
struct BitWriter {
    out: Vec<u8>,
    buf: u32,
    nbits: u32,
}
impl BitWriter {
    fn new() -> Self {
        BitWriter {
            out: Vec::new(),
            buf: 0,
            nbits: 0,
        }
    }
    fn bits(&mut self, value: u32, n: u32) {
        self.buf |= (value & ((1u32 << n) - 1)) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.nbits -= 8;
        }
    }
    /// Huffman codes are written most-significant-bit first.
    fn code(&mut self, code: u32, n: u32) {
        let rev = code.reverse_bits() >> (32 - n);
        self.bits(rev, n);
    }
    fn align(&mut self) {
        if self.nbits > 0 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf = 0;
            self.nbits = 0;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        self.align();
        self.out
    }
}
#[derive(Clone, Copy)]
enum Token {
    Lit(u8),
    Match { len: u16, dist: u16 },
}
fn lz77(data: &[u8]) -> Vec<Token> {
    const HASH_BITS: u32 = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const MAX_CHAIN: usize = 128;
    let hash = |i: usize| -> usize {
        let v = (data[i] as u32) << 16 | (data[i + 1] as u32) << 8 | data[i + 2] as u32;
        ((v.wrapping_mul(0x9E37_79B1)) >> (32 - HASH_BITS)) as usize & (HASH_SIZE - 1)
    };
    let mut head = vec![usize::MAX; HASH_SIZE];
    let mut prev = vec![usize::MAX; data.len()];
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let match_len = |a: usize, b: usize, max: usize| -> usize {
        let mut n = 0;
        while n < max && data[a + n] == data[b + n] {
            n += 1;
        }
        n
    };
    while i < data.len() {
        let (mut best_len, mut best_dist) = (0usize, 0usize);
        if i + 3 <= data.len() {
            let h = hash(i);
            let mut cand = head[h];
            let mut chain = 0;
            let max_len = (data.len() - i).min(258);
            while cand != usize::MAX && chain < MAX_CHAIN && i - cand <= 32768 {
                let l = match_len(cand, i, max_len);
                if l > best_len {
                    best_len = l;
                    best_dist = i - cand;
                    if l >= max_len {
                        break;
                    }
                }
                cand = prev[cand];
                chain += 1;
            }
            prev[i] = head[h];
            head[h] = i;
        }
        if best_len >= 3 {
            tokens.push(Token::Match {
                len: best_len as u16,
                dist: best_dist as u16,
            });
            let end = i + best_len;
            let mut j = i + 1;
            while j + 3 <= data.len() && j < end {
                let h = hash(j);
                prev[j] = head[h];
                head[h] = j;
                j += 1;
            }
            i = end;
        } else {
            tokens.push(Token::Lit(data[i]));
            i += 1;
        }
    }
    tokens
}
fn length_symbol(len: u16) -> (usize, u32, u32) {
    for i in (0..29).rev() {
        if len >= LENGTH_BASE[i] {
            return (i, (len - LENGTH_BASE[i]) as u32, LENGTH_EXTRA[i]);
        }
    }
    unreachable!("length at least 3")
}
fn dist_symbol(dist: u16) -> (usize, u32, u32) {
    for i in (0..30).rev() {
        if dist >= DIST_BASE[i] {
            return (i, (dist - DIST_BASE[i]) as u32, DIST_EXTRA[i]);
        }
    }
    unreachable!("distance at least 1")
}
/// Length-limited Huffman code lengths via package-merge.
fn huffman_lengths(freqs: &[u64], limit: u8) -> Vec<u8> {
    let n = freqs.len();
    let mut lengths = vec![0u8; n];
    let used: Vec<usize> = (0..n).filter(|&i| freqs[i] > 0).collect();
    if used.is_empty() {
        return lengths;
    }
    if used.len() == 1 {
        lengths[used[0]] = 1;
        return lengths;
    }
    #[derive(Clone)]
    struct Item {
        weight: u128,
        counts: Vec<u32>,
    }
    let mut leaves: Vec<Item> = used
        .iter()
        .map(|&i| {
            let mut counts = vec![0u32; n];
            counts[i] = 1;
            Item {
                weight: freqs[i] as u128,
                counts,
            }
        })
        .collect();
    leaves.sort_by_key(|it| it.weight);
    let mut list = leaves.clone();
    for _ in 1..limit {
        let mut packaged: Vec<Item> = Vec::new();
        let mut i = 0;
        while i + 1 < list.len() {
            let mut counts = list[i].counts.clone();
            for (c, &o) in counts.iter_mut().zip(&list[i + 1].counts) {
                *c += o;
            }
            packaged.push(Item {
                weight: list[i].weight + list[i + 1].weight,
                counts,
            });
            i += 2;
        }
        let mut merged = Vec::with_capacity(leaves.len() + packaged.len());
        let (mut a, mut b) = (0, 0);
        while a < leaves.len() || b < packaged.len() {
            if b >= packaged.len() || (a < leaves.len() && leaves[a].weight <= packaged[b].weight) {
                merged.push(leaves[a].clone());
                a += 1;
            } else {
                merged.push(packaged[b].clone());
                b += 1;
            }
        }
        list = merged;
    }
    let take = 2 * used.len() - 2;
    for item in list.iter().take(take) {
        for (i, &c) in item.counts.iter().enumerate() {
            lengths[i] += c as u8;
        }
    }
    lengths
}
fn canonical_codes(lengths: &[u8]) -> Vec<u32> {
    let mut bl_count = [0u32; 16];
    for &l in lengths {
        if l > 0 {
            bl_count[l as usize] += 1;
        }
    }
    let mut next = [0u32; 16];
    let mut code = 0u32;
    for bits in 1..16 {
        code = (code + bl_count[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|&l| {
            if l == 0 {
                0
            } else {
                let c = next[l as usize];
                next[l as usize] += 1;
                c
            }
        })
        .collect()
}
fn token_freqs(tokens: &[Token]) -> ([u64; 288], [u64; 30]) {
    let mut lit = [0u64; 288];
    let mut dist = [0u64; 30];
    for t in tokens {
        match *t {
            Token::Lit(b) => lit[b as usize] += 1,
            Token::Match { len, dist: d } => {
                lit[257 + length_symbol(len).0] += 1;
                dist[dist_symbol(d).0] += 1;
            }
        }
    }
    lit[256] += 1;
    (lit, dist)
}
fn block_bit_cost(tokens: &[Token], lit_len: &[u8], dist_len: &[u8]) -> u64 {
    let mut cost = lit_len[256] as u64;
    for t in tokens {
        match *t {
            Token::Lit(b) => cost += lit_len[b as usize] as u64,
            Token::Match { len, dist } => {
                let (li, _, le) = length_symbol(len);
                let (di, _, de) = dist_symbol(dist);
                cost += lit_len[257 + li] as u64 + le as u64 + dist_len[di] as u64 + de as u64;
            }
        }
    }
    cost
}
fn write_tokens(bw: &mut BitWriter, tokens: &[Token], lit_len: &[u8], dist_len: &[u8]) {
    let lit_codes = canonical_codes(lit_len);
    let dist_codes = canonical_codes(dist_len);
    for t in tokens {
        match *t {
            Token::Lit(b) => bw.code(lit_codes[b as usize], lit_len[b as usize] as u32),
            Token::Match { len, dist } => {
                let (li, lv, le) = length_symbol(len);
                bw.code(lit_codes[257 + li], lit_len[257 + li] as u32);
                if le > 0 {
                    bw.bits(lv, le);
                }
                let (di, dv, de) = dist_symbol(dist);
                bw.code(dist_codes[di], dist_len[di] as u32);
                if de > 0 {
                    bw.bits(dv, de);
                }
            }
        }
    }
    bw.code(lit_codes[256], lit_len[256] as u32);
}
/// Compress to a raw DEFLATE stream, choosing per stream the
pub fn deflate(data: &[u8]) -> Res<Vec<u8>> {
    check_len(data.len(), MAX_LEAP20_BYTES, "deflate input")?;
    let tokens = lz77(data);
    let (lit_freq, mut dist_freq) = token_freqs(&tokens);
    if dist_freq.iter().all(|&f| f == 0) {
        dist_freq[0] = 1; // one distance code must exist
    }
    let mut fixed_lit = [0u8; 288];
    for (i, l) in fixed_lit.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let fixed_dist = [5u8; 30];
    let fixed_cost = 3 + block_bit_cost(&tokens, &fixed_lit, &fixed_dist);
    let dyn_lit_full = huffman_lengths(&lit_freq, 15);
    let dyn_dist_full = huffman_lengths(&dist_freq, 15);
    let mut hlit = 286;
    while hlit > 257 && dyn_lit_full[hlit - 1] == 0 {
        hlit -= 1;
    }
    let mut hdist = 30;
    while hdist > 1 && dyn_dist_full[hdist - 1] == 0 {
        hdist -= 1;
    }
    let dyn_lit = &dyn_lit_full[..hlit];
    let dyn_dist = &dyn_dist_full[..hdist];
    let concat: Vec<u8> = dyn_lit.iter().chain(dyn_dist).copied().collect();
    let mut rle: Vec<(u8, u32, u32)> = Vec::new(); // (symbol, extra, extra bits)
    {
        let mut i = 0;
        while i < concat.len() {
            let v = concat[i];
            let mut run = 1;
            while i + run < concat.len() && concat[i + run] == v {
                run += 1;
            }
            if v == 0 {
                let mut left = run;
                while left >= 11 {
                    let take = left.min(138);
                    rle.push((18, (take - 11) as u32, 7));
                    left -= take;
                }
                if left >= 3 {
                    rle.push((17, (left - 3) as u32, 3));
                    left = 0;
                }
                for _ in 0..left {
                    rle.push((0, 0, 0));
                }
            } else {
                rle.push((v, 0, 0));
                let mut left = run - 1;
                while left >= 3 {
                    let take = left.min(6);
                    rle.push((16, (take - 3) as u32, 2));
                    left -= take;
                }
                for _ in 0..left {
                    rle.push((v, 0, 0));
                }
            }
            i += run;
        }
    }
    let mut cl_freq = [0u64; 19];
    for &(sym, _, _) in &rle {
        cl_freq[sym as usize] += 1;
    }
    let cl_len = huffman_lengths(&cl_freq, 7);
    let mut hclen = 19;
    while hclen > 4 && cl_len[CL_ORDER[hclen - 1]] == 0 {
        hclen -= 1;
    }
    let mut dyn_cost = 3 + 5 + 5 + 4 + 3 * hclen as u64;
    for &(sym, _, extra) in &rle {
        dyn_cost += cl_len[sym as usize] as u64 + extra as u64;
    }
    dyn_cost += block_bit_cost(&tokens, &dyn_lit_full, &dyn_dist_full);
    let stored_blocks = (data.len() / 65535 + 1) as u64;
    let stored_cost = stored_blocks * 40 + data.len() as u64 * 8;
    let mut bw = BitWriter::new();
    if stored_cost <= fixed_cost && stored_cost <= dyn_cost {
        if data.is_empty() {
            bw.bits(1, 1);
            bw.bits(0, 2);
            bw.align();
            bw.out.extend_from_slice(&[0, 0, 0xFF, 0xFF]);
        } else {
            let chunks: Vec<&[u8]> = data.chunks(65535).collect();
            for (idx, chunk) in chunks.iter().enumerate() {
                bw.bits(if idx + 1 == chunks.len() { 1 } else { 0 }, 1);
                bw.bits(0, 2);
                bw.align();
                let len = chunk.len() as u16;
                bw.out.extend_from_slice(&len.to_le_bytes());
                bw.out.extend_from_slice(&(!len).to_le_bytes());
                bw.out.extend_from_slice(chunk);
            }
        }
    } else if fixed_cost <= dyn_cost {
        bw.bits(1, 1);
        bw.bits(1, 2);
        write_tokens(&mut bw, &tokens, &fixed_lit, &fixed_dist);
    } else {
        bw.bits(1, 1);
        bw.bits(2, 2);
        bw.bits((hlit - 257) as u32, 5);
        bw.bits((hdist - 1) as u32, 5);
        bw.bits((hclen - 4) as u32, 4);
        for &idx in CL_ORDER.iter().take(hclen) {
            bw.bits(cl_len[idx] as u32, 3);
        }
        let cl_codes = canonical_codes(&cl_len);
        for &(sym, extra_val, extra_bits) in &rle {
            bw.code(cl_codes[sym as usize], cl_len[sym as usize] as u32);
            if extra_bits > 0 {
                bw.bits(extra_val, extra_bits);
            }
        }
        write_tokens(&mut bw, &tokens, &dyn_lit_full, &dyn_dist_full);
    }
    let out = bw.finish();
    check_output_len(out.len())?;
    Ok(out)
}
/// Compress to a zlib stream (32K window header, Adler-32 tail).
pub fn zlib_compress(data: &[u8]) -> Res<Vec<u8>> {
    let mut out = vec![0x78, 0x9C];
    out.extend_from_slice(&deflate(data)?);
    out.extend_from_slice(&adler32(data).to_be_bytes());
    Ok(out)
}
/// Compress to a single-member gzip stream (no name, mtime 0).
pub fn gzip_compress(data: &[u8]) -> Res<Vec<u8>> {
    let mut out = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];
    out.extend_from_slice(&deflate(data)?);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    Ok(out)
}

// 2. MessagePack + Bencode
const MAX_NODES: usize = 100_000;
const MAX_DEPTH: usize = 128;
/// A MessagePack value. Floats keep their exact bit pattern
#[derive(Clone, Debug, PartialEq)]
pub enum MsgValue {
    Nil,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(u64),
    Str(String),
    Bin(Vec<u8>),
    Array(Vec<MsgValue>),
    Map(Vec<(MsgValue, MsgValue)>),
    Ext(i8, Vec<u8>),
}
// Iterative Drop for public recursive value types (see
// leap19): forged deep values must be droppable safely.
impl Drop for MsgValue {
    fn drop(&mut self) {
        fn take(v: &mut MsgValue, stack: &mut Vec<MsgValue>) {
            match v {
                MsgValue::Array(items) => stack.append(items),
                MsgValue::Map(pairs) => {
                    for (k, val) in pairs.drain(..) {
                        stack.push(k);
                        stack.push(val);
                    }
                }
                _ => {}
            }
        }
        let mut stack = Vec::new();
        take(self, &mut stack);
        while let Some(mut v) = stack.pop() {
            take(&mut v, &mut stack);
        }
    }
}
impl MsgValue {
    pub fn float(v: f64) -> MsgValue {
        MsgValue::Float(v.to_bits())
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            MsgValue::Str(s) => Some(s),
            _ => None,
        }
    }
    /// If this is a timestamp extension (type -1), its
    pub fn as_timestamp(&self) -> Option<(i64, u32)> {
        let MsgValue::Ext(-1, data) = self else {
            return None;
        };
        match data.len() {
            4 => Some((
                u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as i64,
                0,
            )),
            8 => {
                let v = u64::from_be_bytes(data[..8].try_into().ok()?);
                Some(((v & ((1u64 << 34) - 1)) as i64, (v >> 34) as u32))
            }
            12 => {
                let nanos = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                let secs = i64::from_be_bytes(data[4..12].try_into().ok()?);
                Some((secs, nanos))
            }
            _ => None,
        }
    }
    /// Build a timestamp extension in the smallest of the
    pub fn timestamp(secs: i64, nanos: u32) -> Res<MsgValue> {
        reject_if(
            nanos >= 1_000_000_000,
            "msgpack: timestamp nanos out of range",
        )?;
        let data = if nanos == 0 && (0..=u32::MAX as i64).contains(&secs) {
            (secs as u32).to_be_bytes().to_vec()
        } else if (0..(1i64 << 34)).contains(&secs) {
            (((nanos as u64) << 34) | secs as u64)
                .to_be_bytes()
                .to_vec()
        } else {
            let mut d = nanos.to_be_bytes().to_vec();
            d.extend_from_slice(&secs.to_be_bytes());
            d
        };
        Ok(MsgValue::Ext(-1, data))
    }
}
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    nodes: usize,
}
impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        reject_at_if(self.data.len() - self.pos < n, self.pos, "unexpected end")?;
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u16be(&mut self) -> Res<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32be(&mut self) -> Res<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64be(&mut self) -> Res<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn node(&mut self) -> Res<()> {
        self.nodes += 1;
        reject_if(self.nodes > MAX_NODES, "too many values")?;
        Ok(())
    }
}
fn msgpack_read(cur: &mut Cursor, depth: usize, strict_keys: bool) -> Res<MsgValue> {
    reject_if(depth > MAX_DEPTH, "msgpack: nesting too deep")?;
    cur.node()?;
    let at = cur.pos;
    let b = cur.byte()?;
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Str,
        Bin,
        Array,
        Map,
        Ext,
    }
    let (kind, n) = match b {
        0x80..=0x8F => (Kind::Map, (b & 0x0F) as usize),
        0x90..=0x9F => (Kind::Array, (b & 0x0F) as usize),
        0xA0..=0xBF => (Kind::Str, (b & 0x1F) as usize),
        0xC4 => (Kind::Bin, cur.byte()? as usize),
        0xC5 => (Kind::Bin, cur.u16be()? as usize),
        0xC6 => (Kind::Bin, cur.u32be()? as usize),
        0xC7 => (Kind::Ext, cur.byte()? as usize),
        0xC8 => (Kind::Ext, cur.u16be()? as usize),
        0xC9 => (Kind::Ext, cur.u32be()? as usize),
        0xD9 => (Kind::Str, cur.byte()? as usize),
        0xDA => (Kind::Str, cur.u16be()? as usize),
        0xDB => (Kind::Str, cur.u32be()? as usize),
        0xDC => (Kind::Array, cur.u16be()? as usize),
        0xDD => (Kind::Array, cur.u32be()? as usize),
        0xDE => (Kind::Map, cur.u16be()? as usize),
        0xDF => (Kind::Map, cur.u32be()? as usize),
        0xD4..=0xD8 => (Kind::Ext, [1, 2, 4, 8, 16][(b - 0xD4) as usize]),
        _ => {
            return match b {
                0x00..=0x7F => Ok(MsgValue::UInt(b as u64)),
                0xC0 => Ok(MsgValue::Nil),
                0xC1 => Err(Leap20Error::at(at, "msgpack: 0xc1 is never used")),
                0xC2 => Ok(MsgValue::Bool(false)),
                0xC3 => Ok(MsgValue::Bool(true)),
                0xCA => Ok(MsgValue::Float(
                    (f32::from_bits(cur.u32be()?) as f64).to_bits(),
                )),
                0xCB => Ok(MsgValue::Float(cur.u64be()?)),
                0xCC => Ok(MsgValue::UInt(cur.byte()? as u64)),
                0xCD => Ok(MsgValue::UInt(cur.u16be()? as u64)),
                0xCE => Ok(MsgValue::UInt(cur.u32be()? as u64)),
                0xCF => Ok(MsgValue::UInt(cur.u64be()?)),
                0xD0 => Ok(MsgValue::Int(cur.byte()? as i8 as i64)),
                0xD1 => Ok(MsgValue::Int(cur.u16be()? as i16 as i64)),
                0xD2 => Ok(MsgValue::Int(cur.u32be()? as i32 as i64)),
                0xD3 => Ok(MsgValue::Int(cur.u64be()? as i64)),
                _ => Ok(MsgValue::Int(b as i8 as i64)),
            }
        }
    };
    match kind {
        Kind::Str => {
            let bytes = cur.take(n)?;
            let s = std::str::from_utf8(bytes)
                .map_err(|_| Leap20Error::at(at, "msgpack: invalid UTF-8 in str"))?;
            Ok(MsgValue::Str(s.to_string()))
        }
        Kind::Bin => Ok(MsgValue::Bin(cur.take(n)?.to_vec())),
        Kind::Ext => {
            let ty = cur.byte()? as i8;
            let data = cur.take(n)?.to_vec();
            if ty == -1 && !matches!(n, 4 | 8 | 12) {
                return Err(Leap20Error::at(at, "msgpack: bad timestamp length"));
            }
            Ok(MsgValue::Ext(ty, data))
        }
        Kind::Array => {
            reject_if(n > MAX_NODES, "msgpack: array too large")?;
            let mut items = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                items.push(msgpack_read(cur, depth + 1, strict_keys)?);
            }
            Ok(MsgValue::Array(items))
        }
        Kind::Map => {
            reject_if(n > MAX_NODES, "msgpack: map too large")?;
            let mut pairs: Vec<(MsgValue, MsgValue)> = Vec::with_capacity(n.min(1024));
            let mut seen_keys: std::collections::HashSet<Vec<u8>> =
                std::collections::HashSet::new();
            for _ in 0..n {
                let k = msgpack_read(cur, depth + 1, strict_keys)?;
                if strict_keys {
                    // Hash the canonical encoding: comparing
                    // against every prior key was quadratic.
                    match msgpack_encode(&k) {
                        Ok(encoded) => {
                            if !seen_keys.insert(encoded) {
                                return Err(Leap20Error::at(at, "msgpack: duplicate map key"));
                            }
                        }
                        Err(_) if pairs.iter().any(|(ek, _)| *ek == k) => {
                            return Err(Leap20Error::at(at, "msgpack: duplicate map key"));
                        }
                        Err(_) => {}
                    }
                }
                let v = msgpack_read(cur, depth + 1, strict_keys)?;
                pairs.push((k, v));
            }
            Ok(MsgValue::Map(pairs))
        }
    }
}
/// Decode one MessagePack value; trailing bytes are an error.
pub fn msgpack_decode(data: &[u8]) -> Res<MsgValue> {
    msgpack_decode_strict(data, false)
}
/// Decode with optional duplicate-map-key rejection.
pub fn msgpack_decode_strict(data: &[u8], reject_dup_keys: bool) -> Res<MsgValue> {
    check_len(data.len(), MAX_LEAP20_BYTES, "msgpack input")?;
    let mut cur = Cursor {
        data,
        pos: 0,
        nodes: 0,
    };
    let v = msgpack_read(&mut cur, 0, reject_dup_keys)?;
    reject_at_if(cur.pos != data.len(), cur.pos, "msgpack: trailing bytes")?;
    Ok(v)
}
fn write_msg_header(out: &mut Vec<u8>, n: usize, fix: Option<(u8, usize)>, tags: [Option<u8>; 3]) {
    if let Some((base, limit)) = fix {
        if n < limit {
            out.push(base | n as u8);
            return;
        }
    }
    if n <= u8::MAX as usize && tags[0].is_some() {
        out.push(tags[0].unwrap());
        out.push(n as u8);
    } else if n <= u16::MAX as usize {
        out.push(tags[1].unwrap());
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(tags[2].unwrap());
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
}
fn msgpack_write(v: &MsgValue, out: &mut Vec<u8>, depth: usize, nodes: &mut usize) -> Res<()> {
    reject_if(depth > MAX_DEPTH, "msgpack: nesting too deep to encode")?;
    *nodes += 1;
    if *nodes > MAX_NODES || out.len() > MAX_LEAP20_OUTPUT {
        return Err(err("msgpack: value too large to encode"));
    }
    match v {
        MsgValue::Nil => out.push(0xC0),
        MsgValue::Bool(false) => out.push(0xC2),
        MsgValue::Bool(true) => out.push(0xC3),
        MsgValue::UInt(u) => write_msg_uint(*u, out),
        MsgValue::Int(i) if *i >= 0 => write_msg_uint(*i as u64, out),
        MsgValue::Int(i) if *i >= -32 => out.push(*i as i8 as u8),
        MsgValue::Int(i) if *i >= i8::MIN as i64 => {
            out.push(0xD0);
            out.push(*i as i8 as u8);
        }
        MsgValue::Int(i) if *i >= i16::MIN as i64 => {
            out.push(0xD1);
            out.extend_from_slice(&(*i as i16).to_be_bytes());
        }
        MsgValue::Int(i) if *i >= i32::MIN as i64 => {
            out.push(0xD2);
            out.extend_from_slice(&(*i as i32).to_be_bytes());
        }
        MsgValue::Int(i) => {
            out.push(0xD3);
            out.extend_from_slice(&i.to_be_bytes());
        }
        MsgValue::Float(bits) => {
            let f = f64::from_bits(*bits);
            if !f.is_nan() && (f as f32) as f64 == f {
                out.push(0xCA);
                out.extend_from_slice(&(f as f32).to_bits().to_be_bytes());
            } else {
                out.push(0xCB);
                out.extend_from_slice(&bits.to_be_bytes());
            }
        }
        MsgValue::Str(s) => {
            write_msg_header(
                out,
                s.len(),
                Some((0xA0, 32)),
                [Some(0xD9), Some(0xDA), Some(0xDB)],
            );
            out.extend_from_slice(s.as_bytes());
        }
        MsgValue::Bin(data) => {
            write_msg_header(out, data.len(), None, [Some(0xC4), Some(0xC5), Some(0xC6)]);
            out.extend_from_slice(data);
        }
        MsgValue::Array(items) => {
            write_msg_header(
                out,
                items.len(),
                Some((0x90, 16)),
                [None, Some(0xDC), Some(0xDD)],
            );
            for item in items {
                msgpack_write(item, out, depth + 1, nodes)?;
            }
        }
        MsgValue::Map(pairs) => {
            write_msg_header(
                out,
                pairs.len(),
                Some((0x80, 16)),
                [None, Some(0xDE), Some(0xDF)],
            );
            for (k, val) in pairs {
                msgpack_write(k, out, depth + 1, nodes)?;
                msgpack_write(val, out, depth + 1, nodes)?;
            }
        }
        MsgValue::Ext(ty, data) => {
            match data.len() {
                1 => out.push(0xD4),
                2 => out.push(0xD5),
                4 => out.push(0xD6),
                8 => out.push(0xD7),
                16 => out.push(0xD8),
                n => write_msg_header(out, n, None, [Some(0xC7), Some(0xC8), Some(0xC9)]),
            }
            out.push(*ty as u8);
            out.extend_from_slice(data);
        }
    }
    Ok(())
}
fn write_msg_uint(u: u64, out: &mut Vec<u8>) {
    if u < 128 {
        out.push(u as u8);
    } else if u <= u8::MAX as u64 {
        out.push(0xCC);
        out.push(u as u8);
    } else if u <= u16::MAX as u64 {
        out.push(0xCD);
        out.extend_from_slice(&(u as u16).to_be_bytes());
    } else if u <= u32::MAX as u64 {
        out.push(0xCE);
        out.extend_from_slice(&(u as u32).to_be_bytes());
    } else {
        out.push(0xCF);
        out.extend_from_slice(&u.to_be_bytes());
    }
}
/// Encode a MessagePack value in smallest-form canonical bytes.
pub fn msgpack_encode(v: &MsgValue) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    msgpack_write(v, &mut out, 0, &mut 0)?;
    check_output_len(out.len())?;
    Ok(out)
}
/// A Bencode value (BitTorrent). Strings are byte strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BenValue {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BenValue>),
    Dict(Vec<(Vec<u8>, BenValue)>),
}
impl Drop for BenValue {
    fn drop(&mut self) {
        fn take(v: &mut BenValue, stack: &mut Vec<BenValue>) {
            match v {
                BenValue::List(items) => stack.append(items),
                BenValue::Dict(pairs) => {
                    stack.extend(pairs.drain(..).map(|(_, val)| val));
                }
                _ => {}
            }
        }
        let mut stack = Vec::new();
        take(self, &mut stack);
        while let Some(mut v) = stack.pop() {
            take(&mut v, &mut stack);
        }
    }
}
impl BenValue {
    pub fn get(&self, key: &[u8]) -> Option<&BenValue> {
        match self {
            BenValue::Dict(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            BenValue::Bytes(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }
}
fn bencode_read(cur: &mut Cursor, depth: usize) -> Res<BenValue> {
    reject_if(depth > MAX_DEPTH, "bencode: nesting too deep")?;
    cur.node()?;
    let at = cur.pos;
    match cur.byte()? {
        b'i' => {
            let start = cur.pos;
            if cur.data.get(cur.pos) == Some(&b'-') {
                cur.pos += 1;
            }
            let digits_start = cur.pos;
            while cur.data.get(cur.pos).map_or(false, u8::is_ascii_digit) {
                cur.pos += 1;
            }
            if cur.pos == digits_start || cur.data.get(cur.pos) != Some(&b'e') {
                return Err(Leap20Error::at(at, "bencode: malformed integer"));
            }
            let text = std::str::from_utf8(&cur.data[start..cur.pos]).unwrap();
            cur.pos += 1; // 'e'
            if text == "-0"
                || (text.len() > 1 && text.starts_with('0'))
                || (text.len() > 2 && text.starts_with("-0"))
            {
                return Err(Leap20Error::at(at, "bencode: non-canonical integer"));
            }
            text.parse::<i64>()
                .map(BenValue::Int)
                .map_err(|_| Leap20Error::at(at, "bencode: integer out of range"))
        }
        b'l' => {
            let mut items = Vec::new();
            loop {
                match cur.data.get(cur.pos) {
                    Some(b'e') => {
                        cur.pos += 1;
                        return Ok(BenValue::List(items));
                    }
                    Some(_) => items.push(bencode_read(cur, depth + 1)?),
                    None => return Err(Leap20Error::at(at, "bencode: unterminated list")),
                }
            }
        }
        b'd' => {
            let mut pairs: Vec<(Vec<u8>, BenValue)> = Vec::new();
            loop {
                match cur.data.get(cur.pos) {
                    Some(b'e') => {
                        cur.pos += 1;
                        return Ok(BenValue::Dict(pairs));
                    }
                    Some(_) => {
                        let key = match &mut bencode_read(cur, depth + 1)? {
                            BenValue::Bytes(k) => std::mem::take(k),
                            _ => return Err(Leap20Error::at(at, "bencode: dict key not a string")),
                        };
                        if let Some((prev, _)) = pairs.last() {
                            if key.as_slice() <= prev.as_slice() {
                                return Err(Leap20Error::at(
                                    at,
                                    "bencode: dict keys not strictly increasing",
                                ));
                            }
                        }
                        let val = bencode_read(cur, depth + 1)?;
                        pairs.push((key, val));
                    }
                    None => return Err(Leap20Error::at(at, "bencode: unterminated dict")),
                }
            }
        }
        b'0'..=b'9' => {
            cur.pos -= 1;
            let start = cur.pos;
            while cur.data.get(cur.pos).map_or(false, u8::is_ascii_digit) {
                cur.pos += 1;
            }
            let text = std::str::from_utf8(&cur.data[start..cur.pos]).unwrap();
            if text.len() > 1 && text.starts_with('0') {
                return Err(Leap20Error::at(at, "bencode: leading zero in length"));
            }
            if cur.data.get(cur.pos) != Some(&b':') {
                return Err(Leap20Error::at(at, "bencode: missing ':' after length"));
            }
            cur.pos += 1;
            let n: usize = text
                .parse()
                .map_err(|_| Leap20Error::at(at, "bencode: length out of range"))?;
            Ok(BenValue::Bytes(cur.take(n)?.to_vec()))
        }
        _ => Err(Leap20Error::at(at, "bencode: unexpected byte")),
    }
}
/// Decode bencode strictly: canonical integers, dict keys in
pub fn bencode_decode(data: &[u8]) -> Res<BenValue> {
    check_len(data.len(), MAX_LEAP20_BYTES, "bencode input")?;
    let mut cur = Cursor {
        data,
        pos: 0,
        nodes: 0,
    };
    let v = bencode_read(&mut cur, 0)?;
    reject_at_if(cur.pos != data.len(), cur.pos, "bencode: trailing bytes")?;
    Ok(v)
}
fn bencode_write(v: &BenValue, out: &mut Vec<u8>, depth: usize, nodes: &mut usize) -> Res<()> {
    reject_if(depth > MAX_DEPTH, "bencode: nesting too deep to encode")?;
    *nodes += 1;
    if *nodes > MAX_NODES || out.len() > MAX_LEAP20_OUTPUT {
        return Err(err("bencode: value too large to encode"));
    }
    match v {
        BenValue::Int(i) => {
            out.push(b'i');
            out.extend_from_slice(i.to_string().as_bytes());
            out.push(b'e');
        }
        BenValue::Bytes(b) => {
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        BenValue::List(items) => {
            out.push(b'l');
            for item in items {
                bencode_write(item, out, depth + 1, nodes)?;
            }
            out.push(b'e');
        }
        BenValue::Dict(pairs) => {
            let mut sorted: Vec<&(Vec<u8>, BenValue)> = pairs.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            for w in sorted.windows(2) {
                reject_if(w[0].0 == w[1].0, "bencode: duplicate dict key")?;
            }
            out.push(b'd');
            for (k, val) in sorted {
                bencode_write(&BenValue::Bytes(k.clone()), out, depth + 1, nodes)?;
                bencode_write(val, out, depth + 1, nodes)?;
            }
            out.push(b'e');
        }
    }
    Ok(())
}
/// Encode bencode canonically (dict keys sorted).
pub fn bencode_encode(v: &BenValue) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    bencode_write(v, &mut out, 0, &mut 0)?;
    check_output_len(out.len())?;
    Ok(out)
}

// 3. Protobuf wire format + prototext subset
/// Largest legal protobuf field number (2^29 - 1).
pub const MAX_PROTO_FIELD: u32 = (1 << 29) - 1;
/// One protobuf field value, wire-typed. Groups (deprecated
#[derive(Clone, Debug, PartialEq)]
pub enum ProtoValue {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    Bytes(Vec<u8>),
    Group(Vec<ProtoField>),
}
impl Drop for ProtoValue {
    fn drop(&mut self) {
        fn take(v: &mut ProtoValue, stack: &mut Vec<ProtoValue>) {
            if let ProtoValue::Group(fields) = v {
                stack.extend(fields.drain(..).map(|f| f.value));
            }
        }
        let mut stack = Vec::new();
        take(self, &mut stack);
        while let Some(mut v) = stack.pop() {
            take(&mut v, &mut stack);
        }
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct ProtoField {
    pub number: u32,
    pub value: ProtoValue,
}
impl ProtoField {
    pub fn wire_type(&self) -> u32 {
        match self.value {
            ProtoValue::Varint(_) => 0,
            ProtoValue::Fixed64(_) => 1,
            ProtoValue::Bytes(_) => 2,
            ProtoValue::Group(_) => 3,
            ProtoValue::Fixed32(_) => 5,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            ProtoValue::Bytes(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }
    /// Decode a packed repeated varint field.
    pub fn packed_varints(&self) -> Res<Vec<u64>> {
        let ProtoValue::Bytes(b) = &self.value else {
            return Err(err("protobuf: not a length-delimited field"));
        };
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < b.len() {
            let (v, n) = read_varint(&b[pos..])?;
            pos += n;
            out.push(v);
            reject_if(out.len() > MAX_NODES, "protobuf: packed field too large")?;
        }
        Ok(out)
    }
}
/// Zigzag encode (sint32/sint64).
pub fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}
pub fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}
/// Append a base-128 varint (minimal form).
pub fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}
/// Read one varint: at most 10 bytes, and the tenth byte may
pub fn read_varint(data: &[u8]) -> Res<(u64, usize)> {
    let mut result: u64 = 0;
    for i in 0..10 {
        let b = *data
            .get(i)
            .ok_or_else(|| Leap20Error::at(i, "protobuf: truncated varint"))?;
        reject_at_if(i == 9 && b > 1, i, "protobuf: varint overflows 64 bits")?;
        result |= ((b & 0x7F) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Ok((result, i + 1));
        }
    }
    Err(err("protobuf: varint too long"))
}
fn check_field_number(number: u32, at: usize) -> Res<()> {
    if number == 0 || number > MAX_PROTO_FIELD {
        return Err(Leap20Error::at(at, "protobuf: field number out of range"));
    }
    if (19000..=19999).contains(&number) {
        return Err(Leap20Error::at(
            at,
            "protobuf: field number in reserved range 19000..=19999",
        ));
    }
    Ok(())
}
fn proto_read(
    data: &[u8],
    pos: &mut usize,
    depth: usize,
    nodes: &mut usize,
    end_group: Option<u32>,
) -> Res<Vec<ProtoField>> {
    reject_if(depth > MAX_DEPTH, "protobuf: group nesting too deep")?;
    let mut fields = Vec::new();
    while *pos < data.len() {
        *nodes += 1;
        reject_if(*nodes > MAX_NODES, "protobuf: too many fields")?;
        let at = *pos;
        let (tag, n) = read_varint(&data[*pos..])?;
        *pos += n;
        let number = (tag >> 3) as u32;
        let wire = (tag & 7) as u32;
        reject_at_if(tag >> 32 != 0, at, "protobuf: tag overflows 32 bits")?;
        check_field_number(number, at)?;
        if wire == 4 {
            if end_group == Some(number) {
                return Ok(fields);
            }
            return Err(Leap20Error::at(at, "protobuf: unmatched end-group"));
        }
        let value = match wire {
            0 => {
                let (v, n) = read_varint(&data[*pos..])?;
                *pos += n;
                ProtoValue::Varint(v)
            }
            1 => {
                reject_at_if(data.len() - *pos < 8, *pos, "protobuf: truncated fixed64")?;
                let v = u64::from_le_bytes(data[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                ProtoValue::Fixed64(v)
            }
            5 => {
                reject_at_if(data.len() - *pos < 4, *pos, "protobuf: truncated fixed32")?;
                let v = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap());
                *pos += 4;
                ProtoValue::Fixed32(v)
            }
            2 => {
                let (len, n) = read_varint(&data[*pos..])?;
                *pos += n;
                let len = usize::try_from(len)
                    .map_err(|_| Leap20Error::at(at, "protobuf: length out of range"))?;
                reject_at_if(
                    data.len() - *pos < len,
                    *pos,
                    "protobuf: truncated bytes field",
                )?;
                let bytes = data[*pos..*pos + len].to_vec();
                *pos += len;
                ProtoValue::Bytes(bytes)
            }
            3 => ProtoValue::Group(proto_read(data, pos, depth + 1, nodes, Some(number))?),
            _ => return Err(Leap20Error::at(at, "protobuf: invalid wire type")),
        };
        fields.push(ProtoField { number, value });
    }
    reject_if(end_group.is_some(), "protobuf: unterminated group")?;
    Ok(fields)
}
/// Decode a protobuf message generically (no schema): every
pub fn proto_decode(data: &[u8]) -> Res<Vec<ProtoField>> {
    check_len(data.len(), MAX_LEAP20_BYTES, "protobuf input")?;
    let mut pos = 0;
    proto_read(data, &mut pos, 0, &mut 0, None)
}
fn proto_write(
    fields: &[ProtoField],
    out: &mut Vec<u8>,
    depth: usize,
    nodes: &mut usize,
) -> Res<()> {
    reject_if(depth > MAX_DEPTH, "protobuf: nesting too deep to encode")?;
    for f in fields {
        *nodes += 1;
        if *nodes > MAX_NODES || out.len() > MAX_LEAP20_OUTPUT {
            return Err(err("protobuf: message too large to encode"));
        }
        check_field_number(f.number, out.len())?;
        write_varint(((f.number as u64) << 3) | f.wire_type() as u64, out);
        match &f.value {
            ProtoValue::Varint(v) => write_varint(*v, out),
            ProtoValue::Fixed64(v) => out.extend_from_slice(&v.to_le_bytes()),
            ProtoValue::Fixed32(v) => out.extend_from_slice(&v.to_le_bytes()),
            ProtoValue::Bytes(b) => {
                write_varint(b.len() as u64, out);
                out.extend_from_slice(b);
            }
            ProtoValue::Group(inner) => {
                proto_write(inner, out, depth + 1, nodes)?;
                write_varint(((f.number as u64) << 3) | 4, out);
            }
        }
    }
    Ok(())
}
/// Encode fields in the given order (minimal varints).
pub fn proto_encode(fields: &[ProtoField]) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    proto_write(fields, &mut out, 0, &mut 0)?;
    check_output_len(out.len())?;
    Ok(out)
}
/// Canonical encoding: stable sort by field number (the order
pub fn proto_encode_canonical(fields: &[ProtoField]) -> Res<Vec<u8>> {
    let mut sorted: Vec<ProtoField> = fields.to_vec();
    sorted.sort_by_key(|f| f.number);
    proto_encode(&sorted)
}
/// A prototext (protobuf text format) value.
#[derive(Clone, Debug, PartialEq)]
pub enum TextValue {
    Int(i128),
    Float(f64),
    Str(Vec<u8>),
    Ident(String),
    List(Vec<TextValue>),
    Message(Vec<(String, TextValue)>),
}
impl Drop for TextValue {
    fn drop(&mut self) {
        fn take(v: &mut TextValue, stack: &mut Vec<TextValue>) {
            match v {
                TextValue::List(items) => stack.append(items),
                TextValue::Message(fields) => {
                    stack.extend(fields.drain(..).map(|(_, val)| val));
                }
                _ => {}
            }
        }
        let mut stack = Vec::new();
        take(self, &mut stack);
        while let Some(mut v) = stack.pop() {
            take(&mut v, &mut stack);
        }
    }
}
/// Parse the prototext subset editors meet in `.textproto`
pub fn prototext_parse(text: &str) -> Res<Vec<(String, TextValue)>> {
    check_len(text.len(), MAX_LEAP20_BYTES, "prototext input")?;
    let mut p = TextParser {
        bytes: text.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    let fields = p.message(None, 0)?;
    p.skip_ws();
    reject_at_if(p.pos != p.bytes.len(), p.pos, "prototext: trailing input")?;
    Ok(fields)
}
struct TextParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}
impl<'a> TextParser<'a> {
    fn skip_ws(&mut self) {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'#' {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                return;
            }
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }
    fn ident(&mut self) -> Res<String> {
        self.skip_ws();
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'[') {
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b']' {
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() {
                return Err(Leap20Error::at(
                    start,
                    "prototext: unterminated extension name",
                ));
            }
            self.pos += 1;
            return Ok(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned());
        }
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'/' {
                self.pos += 1;
            } else {
                break;
            }
        }
        reject_at_if(self.pos == start, start, "prototext: expected field name")?;
        Ok(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned())
    }
    fn message(&mut self, close: Option<u8>, depth: usize) -> Res<Vec<(String, TextValue)>> {
        reject_if(depth > MAX_DEPTH, "prototext: nesting too deep")?;
        let mut fields = Vec::new();
        loop {
            match self.peek() {
                None => {
                    reject_if(close.is_some(), "prototext: unterminated message")?;
                    return Ok(fields);
                }
                Some(b) if Some(b) == close => {
                    self.pos += 1;
                    return Ok(fields);
                }
                Some(b',') | Some(b';') => {
                    self.pos += 1;
                }
                Some(_) => {
                    self.nodes += 1;
                    reject_if(self.nodes > MAX_NODES, "prototext: too many fields")?;
                    let name = self.ident()?;
                    let has_colon = if self.peek() == Some(b':') {
                        self.pos += 1;
                        true
                    } else {
                        false
                    };
                    let value = match self.peek() {
                        Some(b'{') => {
                            self.pos += 1;
                            TextValue::Message(self.message(Some(b'}'), depth + 1)?)
                        }
                        Some(b'<') => {
                            self.pos += 1;
                            TextValue::Message(self.message(Some(b'>'), depth + 1)?)
                        }
                        _ => {
                            if !has_colon {
                                return Err(Leap20Error::at(
                                    self.pos,
                                    "prototext: expected ':' or '{'",
                                ));
                            }
                            self.value(depth)?
                        }
                    };
                    fields.push((name, value));
                }
            }
        }
    }
    fn value(&mut self, depth: usize) -> Res<TextValue> {
        reject_if(depth > MAX_DEPTH, "prototext: nesting too deep")?;
        self.nodes += 1;
        reject_if(self.nodes > MAX_NODES, "prototext: too many values")?;
        match self.peek() {
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(TextValue::List(items));
                        }
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b'{') => {
                            self.pos += 1;
                            items.push(TextValue::Message(self.message(Some(b'}'), depth + 1)?));
                        }
                        Some(b'<') => {
                            self.pos += 1;
                            items.push(TextValue::Message(self.message(Some(b'>'), depth + 1)?));
                        }
                        Some(_) => items.push(self.value(depth + 1)?),
                        None => return Err(err("prototext: unterminated list")),
                    }
                }
            }
            Some(b'"') | Some(b'\'') => {
                let mut out = Vec::new();
                while matches!(self.peek(), Some(b'"') | Some(b'\'')) {
                    out.extend_from_slice(&self.quoted()?);
                }
                Ok(TextValue::Str(out))
            }
            Some(b'{') => {
                self.pos += 1;
                Ok(TextValue::Message(self.message(Some(b'}'), depth + 1)?))
            }
            Some(b'<') => {
                self.pos += 1;
                Ok(TextValue::Message(self.message(Some(b'>'), depth + 1)?))
            }
            Some(_) => {
                let start = self.pos;
                if matches!(self.bytes.get(self.pos), Some(b'-') | Some(b'+')) {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len() {
                    let b = self.bytes[self.pos];
                    if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+') {
                        if (b == b'-' || b == b'+')
                            && !matches!(self.bytes[self.pos - 1], b'e' | b'E')
                        {
                            break;
                        }
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let tok = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("");
                if tok.is_empty() || tok == "-" || tok == "+" {
                    return Err(Leap20Error::at(start, "prototext: expected value"));
                }
                parse_text_scalar(tok)
                    .ok_or_else(|| Leap20Error::at(start, format!("prototext: bad value {tok:?}")))
            }
            None => Err(err("prototext: expected value")),
        }
    }
    fn quoted(&mut self) -> Res<Vec<u8>> {
        let quote = self.bytes[self.pos];
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| err("prototext: unterminated string"))?;
            self.pos += 1;
            match b {
                b if b == quote => return Ok(out),
                b'\n' => return Err(err("prototext: newline in string")),
                b'\\' => {
                    let e = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| err("prototext: unterminated escape"))?;
                    self.pos += 1;
                    match e {
                        b'a' => out.push(7),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'v' => out.push(11),
                        b'\\' => out.push(b'\\'),
                        b'\'' => out.push(b'\''),
                        b'"' => out.push(b'"'),
                        b'?' => out.push(b'?'),
                        b'x' | b'X' => {
                            let mut v = 0u32;
                            let mut n = 0;
                            while n < 2 {
                                match self
                                    .bytes
                                    .get(self.pos)
                                    .and_then(|c| (*c as char).to_digit(16))
                                {
                                    Some(d) => {
                                        v = v * 16 + d;
                                        self.pos += 1;
                                        n += 1;
                                    }
                                    None => break,
                                }
                            }
                            reject_if(n == 0, "prototext: \\x needs hex digits")?;
                            out.push(v as u8);
                        }
                        b'0'..=b'7' => {
                            let mut v = (e - b'0') as u32;
                            for _ in 0..2 {
                                match self.bytes.get(self.pos) {
                                    Some(c @ b'0'..=b'7') => {
                                        v = v * 8 + (c - b'0') as u32;
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            reject_if(v > 255, "prototext: octal escape over 255")?;
                            out.push(v as u8);
                        }
                        b'u' | b'U' => {
                            let digits = if e == b'u' { 4 } else { 8 };
                            let mut v = 0u32;
                            for _ in 0..digits {
                                let d = self
                                    .bytes
                                    .get(self.pos)
                                    .and_then(|c| (*c as char).to_digit(16))
                                    .ok_or_else(|| err("prototext: bad unicode escape"))?;
                                v = v * 16 + d;
                                self.pos += 1;
                            }
                            let c = char::from_u32(v)
                                .ok_or_else(|| err("prototext: invalid unicode scalar"))?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(err("prototext: unknown escape")),
                    }
                }
                _ => out.push(b),
            }
            reject_if(out.len() > MAX_LEAP20_BYTES, "prototext: string too long")?;
        }
    }
}
fn parse_text_scalar(tok: &str) -> Option<TextValue> {
    match tok {
        "true" | "t" | "True" => return Some(TextValue::Ident("true".into())),
        "false" | "f" | "False" => return Some(TextValue::Ident("false".into())),
        "inf" | "+inf" | "infinity" => return Some(TextValue::Float(f64::INFINITY)),
        "-inf" | "-infinity" => return Some(TextValue::Float(f64::NEG_INFINITY)),
        "nan" => return Some(TextValue::Float(f64::NAN)),
        _ => {}
    }
    let (sign, rest) = match tok.strip_prefix('-') {
        Some(r) => (-1i128, r),
        None => (1, tok.strip_prefix('+').unwrap_or(tok)),
    };
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        return i128::from_str_radix(hex, 16)
            .ok()
            .map(|v| TextValue::Int(sign * v));
    }
    if rest.len() > 1 && rest.starts_with('0') && rest.bytes().all(|b| b.is_ascii_digit()) {
        return i128::from_str_radix(rest, 8)
            .ok()
            .map(|v| TextValue::Int(sign * v));
    }
    if let Ok(v) = tok.parse::<i128>() {
        return Some(TextValue::Int(v));
    }
    if tok.bytes().next().map_or(false, |b| b.is_ascii_digit())
        || tok.starts_with('-')
        || tok.starts_with('+')
    {
        if let Ok(v) = tok.parse::<f64>() {
            return Some(TextValue::Float(v));
        }
        return None;
    }
    if tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !tok.bytes().next().unwrap().is_ascii_digit()
    {
        return Some(TextValue::Ident(tok.to_string()));
    }
    None
}
/// Render prototext fields back to text (2-space indent,
pub fn prototext_render(fields: &[(String, TextValue)]) -> Res<String> {
    let mut out = String::new();
    render_fields(fields, 0, 0, &mut out)?;
    check_output_len(out.len())?;
    Ok(out)
}
fn render_fields(
    fields: &[(String, TextValue)],
    indent: usize,
    depth: usize,
    out: &mut String,
) -> Res<()> {
    reject_if(depth > MAX_DEPTH, "prototext: nesting too deep to render")?;
    for (name, value) in fields {
        // Check before copying: forged field names/values
        // otherwise build output far past the cap first.
        reject_if(
            name.len() > MAX_LEAP20_OUTPUT.saturating_sub(out.len()),
            "prototext: output too large",
        )?;
        out.push_str(&"  ".repeat(indent));
        out.push_str(name);
        match value {
            TextValue::Message(inner) => {
                out.push_str(" {\n");
                render_fields(inner, indent + 1, depth + 1, out)?;
                out.push_str(&"  ".repeat(indent));
                out.push_str("}\n");
            }
            _ => {
                out.push_str(": ");
                render_value(value, indent, depth, out)?;
                out.push('\n');
            }
        }
        reject_if(out.len() > MAX_LEAP20_OUTPUT, "prototext: output too large")?;
    }
    Ok(())
}
fn render_value(v: &TextValue, indent: usize, depth: usize, out: &mut String) -> Res<()> {
    // Depth is tracked separately from indent: nested lists
    // previously recursed at the same indent, so a forged
    // List(List(List(...))) overflowed the stack.
    reject_if(depth > MAX_DEPTH, "prototext: nesting too deep to render")?;
    reject_if(out.len() > MAX_LEAP20_OUTPUT, "prototext: output too large")?;
    match v {
        TextValue::Int(i) => out.push_str(&i.to_string()),
        TextValue::Float(f) => {
            if f.is_nan() {
                out.push_str("nan");
            } else if f.is_infinite() {
                out.push_str(if *f > 0.0 { "inf" } else { "-inf" });
            } else {
                out.push_str(&format!("{f:?}"));
            }
        }
        TextValue::Ident(s) => {
            reject_if(
                s.len() > MAX_LEAP20_OUTPUT.saturating_sub(out.len()),
                "prototext: output too large",
            )?;
            out.push_str(s);
        }
        TextValue::Str(bytes) => {
            // Escaped form is at least as long as the input.
            reject_if(
                bytes.len() > MAX_LEAP20_OUTPUT.saturating_sub(out.len()),
                "prototext: output too large",
            )?;
            out.push('"');
            for &b in bytes {
                match b {
                    b'"' => out.push_str("\\\""),
                    b'\\' => out.push_str("\\\\"),
                    b'\n' => out.push_str("\\n"),
                    b'\r' => out.push_str("\\r"),
                    b'\t' => out.push_str("\\t"),
                    0x20..=0x7E => out.push(b as char),
                    _ => out.push_str(&format!("\\x{b:02x}")),
                }
            }
            out.push('"');
        }
        TextValue::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                render_value(item, indent, depth + 1, out)?;
            }
            out.push(']');
        }
        TextValue::Message(inner) => {
            out.push_str("{\n");
            render_fields(inner, indent + 1, depth + 1, out)?;
            out.push_str(&"  ".repeat(indent));
            out.push('}');
        }
    }
    Ok(())
}

// 4. ASN.1 DER + PEM
/// ASN.1 tag class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagClass {
    Universal,
    Application,
    ContextSpecific,
    Private,
}
/// One DER TLV. Primitive content is the raw content octets;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerNode {
    pub class: TagClass,
    pub constructed: bool,
    pub tag: u32,
    pub content: DerContent,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerContent {
    Primitive(Vec<u8>),
    Constructed(Vec<DerNode>),
}
impl Drop for DerNode {
    fn drop(&mut self) {
        let mut stack: Vec<DerNode> = Vec::new();
        if let DerContent::Constructed(children) = &mut self.content {
            stack.append(children);
        }
        while let Some(mut node) = stack.pop() {
            if let DerContent::Constructed(children) = &mut node.content {
                stack.append(children);
            }
        }
    }
}
impl DerNode {
    pub fn universal(tag: u32, content: DerContent) -> DerNode {
        let constructed = matches!(content, DerContent::Constructed(_));
        DerNode {
            class: TagClass::Universal,
            constructed,
            tag,
            content,
        }
    }
    pub fn boolean(v: bool) -> DerNode {
        DerNode::universal(1, DerContent::Primitive(vec![if v { 0xFF } else { 0 }]))
    }
    pub fn null() -> DerNode {
        DerNode::universal(5, DerContent::Primitive(Vec::new()))
    }
    /// INTEGER from an i128 (minimal two's complement).
    pub fn integer(v: i128) -> DerNode {
        let bytes = v.to_be_bytes();
        let mut i = 0;
        while i + 1 < bytes.len()
            && ((bytes[i] == 0 && bytes[i + 1] & 0x80 == 0)
                || (bytes[i] == 0xFF && bytes[i + 1] & 0x80 != 0))
        {
            i += 1;
        }
        DerNode::universal(2, DerContent::Primitive(bytes[i..].to_vec()))
    }
    pub fn sequence(children: Vec<DerNode>) -> DerNode {
        DerNode::universal(16, DerContent::Constructed(children))
    }
    /// SET OF: children are sorted by their DER encoding, as
    pub fn set(mut children: Vec<DerNode>) -> Res<DerNode> {
        let mut encoded: Vec<(Vec<u8>, DerNode)> = Vec::new();
        for child in children.drain(..) {
            encoded.push((der_encode(&child)?, child));
        }
        encoded.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(DerNode::universal(
            17,
            DerContent::Constructed(encoded.into_iter().map(|(_, n)| n).collect()),
        ))
    }
    /// OBJECT IDENTIFIER from arcs (first arc 0..=2, second
    pub fn oid(arcs: &[u64]) -> Res<DerNode> {
        reject_if(arcs.len() < 2, "der: OID needs at least two arcs")?;
        // proof17: arc count was unbounded.
        reject_if(arcs.len() > 256, "der: OID has too many arcs")?;
        if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
            return Err(err("der: OID first arcs out of range"));
        }
        let mut content = Vec::new();
        let first = arcs[0]
            .checked_mul(40)
            .and_then(|v| v.checked_add(arcs[1]))
            .ok_or_else(|| err("der: OID arc overflow"))?;
        write_base128(first, &mut content);
        for &arc in &arcs[2..] {
            write_base128(arc, &mut content);
        }
        Ok(DerNode::universal(6, DerContent::Primitive(content)))
    }
    fn primitive(&self, tag: u32) -> Option<&[u8]> {
        if self.class == TagClass::Universal && self.tag == tag {
            if let DerContent::Primitive(b) = &self.content {
                return Some(b);
            }
        }
        None
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self.primitive(1)? {
            [0] => Some(false),
            [0xFF] => Some(true),
            _ => None,
        }
    }
    /// INTEGER as i128, when it fits.
    pub fn as_i128(&self) -> Option<i128> {
        let b = self.primitive(2)?;
        if b.is_empty() || b.len() > 16 {
            return None;
        }
        // Non-minimal forged INTEGER (proof18).
        if b.len() > 1 && ((b[0] == 0 && b[1] & 0x80 == 0) || (b[0] == 0xFF && b[1] & 0x80 != 0)) {
            return None;
        }
        let mut v: i128 = if b[0] & 0x80 != 0 { -1 } else { 0 };
        for &x in b {
            v = (v << 8) | x as i128;
        }
        Some(v)
    }
    /// OID arcs.
    pub fn as_oid(&self) -> Option<Vec<u64>> {
        let b = self.primitive(6)?;
        if b.is_empty() {
            return None;
        }
        let mut subs = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let (v, n) = read_base128(&b[i..]).ok()?;
            subs.push(v);
            i += n;
        }
        if subs.len() > 256 {
            return None;
        }
        let first = subs[0];
        let (a, b2) = if first < 40 {
            (0, first)
        } else if first < 80 {
            (1, first - 40)
        } else {
            (2, first - 80)
        };
        let mut arcs = vec![a, b2];
        arcs.extend_from_slice(&subs[1..]);
        Some(arcs)
    }
    pub fn oid_string(&self) -> Option<String> {
        self.as_oid().map(|arcs| {
            arcs.iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(".")
        })
    }
    /// String value for UTF8/Printable/IA5/Visible/T61 (Latin-1
    pub fn as_string(&self) -> Option<String> {
        if self.class != TagClass::Universal {
            return None;
        }
        let b = match &self.content {
            DerContent::Primitive(b) => b,
            _ => return None,
        };
        match self.tag {
            12 | 19 | 22 | 26 => std::str::from_utf8(b).ok().map(|s| s.to_string()),
            20 => Some(b.iter().map(|&x| x as char).collect()),
            30 => {
                if b.len() % 2 != 0 {
                    return None;
                }
                let units: Vec<u16> = b
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16(&units).ok()
            }
            28 => {
                if b.len() % 4 != 0 {
                    return None;
                }
                b.chunks_exact(4)
                    .map(|c| char::from_u32(u32::from_be_bytes(c.try_into().unwrap())))
                    .collect()
            }
            _ => None,
        }
    }
    /// UTCTime / GeneralizedTime as (year, month, day, hour,
    pub fn as_time(&self) -> Option<(i32, u32, u32, u32, u32, u32)> {
        let b = match self.tag {
            23 | 24 => self.primitive(self.tag)?,
            _ => return None,
        };
        parse_der_time(std::str::from_utf8(b).ok()?, self.tag == 23).ok()
    }
    pub fn children(&self) -> Option<&[DerNode]> {
        match &self.content {
            DerContent::Constructed(c) => Some(c),
            _ => None,
        }
    }
}
fn write_base128(mut v: u64, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 10];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    for j in i..tmp.len() - 1 {
        tmp[j] |= 0x80;
    }
    out.extend_from_slice(&tmp[i..]);
}
fn read_base128(data: &[u8]) -> Res<(u64, usize)> {
    let mut v: u64 = 0;
    for i in 0..10 {
        let b = *data.get(i).ok_or_else(|| err("der: truncated base-128"))?;
        reject_if(i == 0 && b == 0x80, "der: non-minimal base-128")?;
        v = v
            .checked_shl(7)
            .and_then(|v| v.checked_add((b & 0x7F) as u64))
            .ok_or_else(|| err("der: base-128 overflow"))?;
        if b & 0x80 == 0 {
            return Ok((v, i + 1));
        }
    }
    Err(err("der: base-128 too long"))
}
fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
fn parse_der_time(s: &str, utc: bool) -> Res<(i32, u32, u32, u32, u32, u32)> {
    let b = s.as_bytes();
    let digits = |from: usize, n: usize| -> Res<u32> {
        let part = b
            .get(from..from + n)
            .ok_or_else(|| err("der: truncated time"))?;
        reject_if(
            !part.iter().all(u8::is_ascii_digit),
            "der: non-digit in time",
        )?;
        Ok(part.iter().fold(0u32, |a, d| a * 10 + (d - b'0') as u32))
    };
    let (year, mut pos) = if utc {
        let yy = digits(0, 2)? as i32;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
    } else {
        (digits(0, 4)? as i32, 4)
    };
    let month = digits(pos, 2)?;
    let day = digits(pos + 2, 2)?;
    let hour = digits(pos + 4, 2)?;
    pos += 6;
    let minute = digits(pos, 2)?;
    pos += 2;
    let mut second = 0;
    if b.get(pos).map_or(false, u8::is_ascii_digit) {
        second = digits(pos, 2)?;
        pos += 2;
    } else if utc {
        return Err(err("der: UTCTime missing seconds"));
    }
    if matches!(b.get(pos), Some(b'.') | Some(b',')) {
        reject_if(utc, "der: UTCTime fraction not allowed")?;
        pos += 1;
        let start = pos;
        while b.get(pos).map_or(false, u8::is_ascii_digit) {
            pos += 1;
        }
        reject_if(
            pos == start || b[pos - 1] == b'0',
            "der: bad fractional seconds",
        )?;
    }
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(err("der: time component out of range"));
    }
    let offset_min: i64 = match b.get(pos) {
        Some(b'Z') => {
            pos += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            let oh = digits(pos + 1, 2)? as i64;
            let om = digits(pos + 3, 2)? as i64;
            reject_if(oh > 23 || om > 59, "der: zone offset out of range")?;
            pos += 5;
            let v = oh * 60 + om;
            if *sign == b'-' {
                -v
            } else {
                v
            }
        }
        _ => return Err(err("der: time missing zone")),
    };
    reject_if(pos != b.len(), "der: trailing bytes in time")?;
    let days = days_from_civil(year, month, day);
    let total_min = days * 1440 + hour as i64 * 60 + minute as i64 - offset_min;
    let (d2, rem) = (total_min.div_euclid(1440), total_min.rem_euclid(1440));
    let (y, m, d) = civil_from_days(d2);
    Ok((
        y,
        m,
        d,
        (rem / 60) as u32,
        (rem % 60) as u32,
        second.min(59),
    ))
}
/// Days since 1970-01-01 for a civil date (Howard Hinnant's
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y as i64 - 1 } else { y as i64 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((y + if m <= 2 { 1 } else { 0 }) as i32, m, d)
}
fn der_read(data: &[u8], pos: &mut usize, depth: usize, nodes: &mut usize) -> Res<DerNode> {
    reject_if(depth > MAX_DEPTH, "der: nesting too deep")?;
    *nodes += 1;
    reject_if(*nodes > MAX_NODES, "der: too many nodes")?;
    let at = *pos;
    let first = *data
        .get(*pos)
        .ok_or_else(|| Leap20Error::at(at, "der: truncated tag"))?;
    *pos += 1;
    let class = match first >> 6 {
        0 => TagClass::Universal,
        1 => TagClass::Application,
        2 => TagClass::ContextSpecific,
        _ => TagClass::Private,
    };
    let constructed = first & 0x20 != 0;
    let mut tag = (first & 0x1F) as u32;
    if tag == 0x1F {
        let (v, n) = read_base128(&data[*pos..])?;
        *pos += n;
        reject_at_if(v < 31, at, "der: high-tag form for small tag")?;
        tag = u32::try_from(v).map_err(|_| Leap20Error::at(at, "der: tag too large"))?;
    }
    let len_byte = *data
        .get(*pos)
        .ok_or_else(|| Leap20Error::at(at, "der: truncated length"))?;
    *pos += 1;
    let len: usize = if len_byte < 0x80 {
        len_byte as usize
    } else if len_byte == 0x80 {
        return Err(Leap20Error::at(at, "der: indefinite length not allowed"));
    } else {
        let n = (len_byte & 0x7F) as usize;
        reject_at_if(n > 4, at, "der: length uses too many bytes")?;
        reject_at_if(data.len() - *pos < n, at, "der: truncated length")?;
        reject_at_if(data[*pos] == 0, at, "der: non-minimal length")?;
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | data[*pos + i] as usize;
        }
        *pos += n;
        reject_at_if(v < 128, at, "der: long length for short content")?;
        v
    };
    reject_at_if(data.len() - *pos < len, at, "der: content overruns input")?;
    let content_bytes = &data[*pos..*pos + len];
    let content = if constructed {
        let mut children = Vec::new();
        let mut inner = 0usize;
        while inner < len {
            children.push(der_read(content_bytes, &mut inner, depth + 1, nodes)?);
        }
        if class == TagClass::Universal && tag == 17 {
            let mut prev: Option<Vec<u8>> = None;
            for child in &children {
                let enc = der_encode(child)?;
                if let Some(p) = &prev {
                    if enc.as_slice() < p.as_slice() {
                        return Err(Leap20Error::at(at, "der: SET components not sorted"));
                    }
                }
                prev = Some(enc);
            }
        }
        DerContent::Constructed(children)
    } else {
        DerContent::Primitive(content_bytes.to_vec())
    };
    *pos += len;
    let node = DerNode {
        class,
        constructed,
        tag,
        content,
    };
    validate_der_node(&node, at)?;
    Ok(node)
}
/// Strict DER content rules for the universal types an editor
fn validate_der_node(node: &DerNode, at: usize) -> Res<()> {
    if node.class != TagClass::Universal {
        return Ok(());
    }
    let bad = |m: &str| Leap20Error::at(at, m.to_string());
    // Universal tag 0 is EOC, never a value (proof17).
    if node.tag == 0 {
        return Err(bad("der: universal tag 0 (EOC) is not a value"));
    }
    match node.tag {
        16 | 17 if !node.constructed => return Err(bad("der: SEQUENCE/SET must be constructed")),
        // Constructed BIT/OCTET STRING is BER, not DER
        // (proof17: tags 3/4 were exempted).
        1..=15 | 18..=30 if node.constructed => {
            return Err(bad("der: constructed encoding of primitive type"));
        }
        _ => {}
    }
    let DerContent::Primitive(b) = &node.content else {
        return Ok(());
    };
    match node.tag {
        1 => {
            if b.len() != 1 || !matches!(b[0], 0 | 0xFF) {
                return Err(bad("der: BOOLEAN must be 0x00 or 0xFF"));
            }
        }
        2 | 10 => {
            if b.is_empty()
                || (b.len() > 1
                    && ((b[0] == 0 && b[1] & 0x80 == 0) || (b[0] == 0xFF && b[1] & 0x80 != 0)))
            {
                return Err(bad("der: non-minimal INTEGER"));
            }
        }
        3 => {
            if b.is_empty() || b[0] > 7 || (b.len() == 1 && b[0] != 0) {
                return Err(bad("der: bad BIT STRING unused-bit count"));
            }
            if b[0] > 0 && b[b.len() - 1] & ((1u8 << b[0]) - 1) != 0 {
                return Err(bad("der: BIT STRING padding bits not zero"));
            }
        }
        5 => {
            if !b.is_empty() {
                return Err(bad("der: NULL must be empty"));
            }
        }
        6 => {
            if b.is_empty() {
                return Err(bad("der: empty OID"));
            }
            // Arc cap matches the constructor (proof18: the
            // decoder accepted arbitrarily many arcs).
            let mut arcs = 1usize; // first subidentifier = two arcs
            let mut i = 0;
            while i < b.len() {
                let (_, n) = read_base128(&b[i..]).map_err(|_| bad("der: bad OID arc"))?;
                i += n;
                arcs += 1;
                if arcs > 256 {
                    return Err(bad("der: OID has too many arcs"));
                }
            }
        }
        12 => {
            std::str::from_utf8(b).map_err(|_| bad("der: UTF8String not UTF-8"))?;
        }
        19 => {
            if !b
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c))
            {
                return Err(bad("der: PrintableString charset violation"));
            }
        }
        22 | 26 => {
            if !b.iter().all(|&c| c < 128) {
                return Err(bad("der: IA5/VisibleString not ASCII"));
            }
        }
        23 | 24 => {
            let s = std::str::from_utf8(b).map_err(|_| bad("der: time not ASCII"))?;
            parse_der_time(s, node.tag == 23).map_err(|e| bad(&e.message))?;
        }
        30 => {
            if b.len() % 2 != 0 {
                return Err(bad("der: BMPString odd length"));
            }
        }
        _ => {}
    }
    Ok(())
}
/// Parse exactly one DER value; trailing bytes are an error.
pub fn der_decode(data: &[u8]) -> Res<DerNode> {
    check_len(data.len(), MAX_LEAP20_BYTES, "der input")?;
    let mut pos = 0;
    let node = der_read(data, &mut pos, 0, &mut 0)?;
    reject_at_if(pos != data.len(), pos, "der: trailing bytes")?;
    Ok(node)
}
fn der_header_len(tag: u32, content_len: usize) -> usize {
    let tag_len = if tag < 31 {
        1
    } else {
        // 0x1F plus base-128 tag number.
        let mut n = 1usize;
        let mut v = tag;
        loop {
            n += 1;
            v >>= 7;
            if v == 0 {
                break;
            }
        }
        n
    };
    let len_len = if content_len < 128 {
        1
    } else {
        1 + (usize::BITS as usize - content_len.leading_zeros() as usize).div_ceil(8)
    };
    tag_len + len_len
}

/// (total, content) encoded lengths of `node`, refusing
/// past the output cap before any content is copied
/// (proof18: nested content was copied at every level,
/// then cap-checked).
fn der_encoded_len(node: &DerNode, depth: usize, nodes: &mut usize) -> Res<(usize, usize)> {
    reject_if(depth > MAX_DEPTH, "der: nesting too deep to encode")?;
    *nodes += 1;
    reject_if(*nodes > MAX_NODES, "der: value too large to encode")?;
    let content_len = match &node.content {
        DerContent::Primitive(b) => {
            reject_if(
                node.constructed,
                "der: constructed flag with primitive content",
            )?;
            b.len()
        }
        DerContent::Constructed(children) => {
            reject_if(
                !node.constructed,
                "der: primitive flag with constructed content",
            )?;
            let mut total = 0usize;
            for child in children {
                total = total
                    .checked_add(der_encoded_len(child, depth + 1, nodes)?.0)
                    .ok_or_else(|| err("der: value too large to encode"))?;
                reject_if(total > MAX_LEAP20_OUTPUT, "der: value too large to encode")?;
            }
            total
        }
    };
    let total = der_header_len(node.tag, content_len)
        .checked_add(content_len)
        .ok_or_else(|| err("der: value too large to encode"))?;
    reject_if(total > MAX_LEAP20_OUTPUT, "der: value too large to encode")?;
    Ok((total, content_len))
}

fn der_write(node: &DerNode, out: &mut Vec<u8>, depth: usize, nodes: &mut usize) -> Res<()> {
    reject_if(depth > MAX_DEPTH, "der: nesting too deep to encode")?;
    *nodes += 1;
    if *nodes > MAX_NODES || out.len() > MAX_LEAP20_OUTPUT {
        return Err(err("der: value too large to encode"));
    }
    // Content length first (cap-checked), then write
    // directly into `out` with no intermediate copy. The
    // length walk is O(nodes) per level; node/depth caps
    // bound it, and no bytes are copied by it.
    let mut len_nodes = 0usize;
    let (total, content_len) = der_encoded_len(node, depth, &mut len_nodes)?;
    if out.len().saturating_add(total) > MAX_LEAP20_OUTPUT {
        return Err(err("der: value too large to encode"));
    }
    let class_bits = match node.class {
        TagClass::Universal => 0,
        TagClass::Application => 0x40,
        TagClass::ContextSpecific => 0x80,
        TagClass::Private => 0xC0,
    };
    let cons_bit = if node.constructed { 0x20 } else { 0 };
    if node.tag < 31 {
        out.push(class_bits | cons_bit | node.tag as u8);
    } else {
        out.push(class_bits | cons_bit | 0x1F);
        write_base128(node.tag as u64, out);
    }
    if content_len < 128 {
        out.push(content_len as u8);
    } else {
        let bytes = content_len.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap();
        out.push(0x80 | (bytes.len() - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
    match &node.content {
        DerContent::Primitive(b) => out.extend_from_slice(b),
        DerContent::Constructed(children) => {
            for child in children {
                der_write(child, out, depth + 1, nodes)?;
            }
        }
    }
    Ok(())
}

/// Encode a node as DER. The node is validated first, so a
pub fn der_encode(node: &DerNode) -> Res<Vec<u8>> {
    validate_der_tree(node, 0)?;
    let mut out = Vec::new();
    der_write(node, &mut out, 0, &mut 0)?;
    check_output_len(out.len())?;
    Ok(out)
}
fn validate_der_tree(node: &DerNode, depth: usize) -> Res<()> {
    reject_if(depth > MAX_DEPTH, "der: nesting too deep")?;
    validate_der_node(node, 0)?;
    if let DerContent::Constructed(children) = &node.content {
        if node.class == TagClass::Universal && node.tag == 17 {
            let mut prev: Option<Vec<u8>> = None;
            for child in children {
                validate_der_tree(child, depth + 1)?;
                let mut enc = Vec::new();
                der_write(child, &mut enc, depth + 1, &mut 0)?;
                if let Some(p) = &prev {
                    reject_if(
                        enc.as_slice() < p.as_slice(),
                        "der: SET components not sorted",
                    )?;
                }
                prev = Some(enc);
            }
        } else {
            for child in children {
                validate_der_tree(child, depth + 1)?;
            }
        }
    }
    Ok(())
}
/// One PEM block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PemBlock {
    pub label: String,
    pub headers: Vec<(String, String)>,
    pub data: Vec<u8>,
}
/// Parse all PEM blocks in a text. Text outside blocks is
fn valid_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-')
}
pub fn pem_parse(text: &str) -> Res<Vec<PemBlock>> {
    check_len(text.len(), MAX_LEAP20_BYTES, "pem input")?;
    let mut blocks = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("-----BEGIN ") else {
            continue;
        };
        let Some(label) = rest.strip_suffix("-----") else {
            return Err(err("pem: malformed BEGIN line"));
        };
        reject_if(!valid_pem_label(label), "pem: bad label")?;
        let label = label.to_string();
        let mut headers = Vec::new();
        let mut b64 = String::new();
        let mut in_headers = true;
        let mut ended = false;
        for line in lines.by_ref() {
            let line = line.trim();
            if line.is_empty() {
                in_headers = false;
                continue;
            }
            if let Some(rest) = line.strip_prefix("-----END ") {
                let end_label = rest
                    .strip_suffix("-----")
                    .ok_or_else(|| err("pem: malformed END line"))?;
                reject_if(end_label != label, "pem: END label does not match BEGIN")?;
                ended = true;
                break;
            }
            if in_headers {
                if let Some((k, v)) = line.split_once(':') {
                    if k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !k.is_empty() {
                        headers.push((k.trim().to_string(), v.trim().to_string()));
                        reject_if(headers.len() > 64, "pem: too many headers")?;
                        continue;
                    }
                }
                in_headers = false;
            }
            if !line
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                return Err(err("pem: invalid base64 character"));
            }
            b64.push_str(line);
            reject_if(b64.len() > MAX_LEAP20_BYTES, "pem: block too large")?;
        }
        reject_if(!ended, "pem: unterminated block")?;
        let data =
            crate::leap15::base64_decode(&b64, false).map_err(|e| err(format!("pem: {e}")))?;
        blocks.push(PemBlock {
            label,
            headers,
            data,
        });
        reject_if(blocks.len() > 1024, "pem: too many blocks")?;
    }
    Ok(blocks)
}
/// Render one PEM block (64-column base64, headers first).
pub fn pem_render(block: &PemBlock) -> Res<String> {
    reject_if(!valid_pem_label(&block.label), "pem: bad label")?;
    check_len(block.data.len(), MAX_LEAP20_BYTES, "pem data")?;
    let mut out = format!("-----BEGIN {}-----\n", block.label);
    reject_if(block.headers.len() > 64, "pem: too many headers")?;
    for (k, v) in &block.headers {
        // Match the parser (proof18: empty/control header
        // names rendered output the parser rejects).
        reject_if(
            k.is_empty()
                || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || v.chars().any(|c| c.is_control()),
            "pem: bad header",
        )?;
        out.push_str(&format!("{k}: {v}\n"));
    }
    if !block.headers.is_empty() {
        out.push('\n');
    }
    let b64 = crate::leap15::base64_encode(&block.data, false, true)
        .map_err(|e| err(format!("pem: {e}")))?;
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", block.label));
    check_output_len(out.len())?;
    Ok(out)
}

// 5. Exact-rational expression engine
/// An exact rational, normalized (denominator > 0, coprime).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rational {
    num: i128,
    den: i128,
}
impl PartialOrd for Rational {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Rational {
    fn cmp(&self, o: &Self) -> Ordering {
        fn wide(a: u128, b: u128) -> (u128, u128) {
            let (a1, a0, b1, b0) = (a >> 64, a as u64 as u128, b >> 64, b as u64 as u128);
            let (p, q, r) = (a0 * b0, a0 * b1 + a1 * b0, a1 * b1);
            let lo = p.wrapping_add(q << 64);
            (r + (q >> 64) + u128::from(lo < p), lo)
        }
        let (sa, sb) = (self.num.signum(), o.num.signum());
        if sa != sb {
            return sa.cmp(&sb);
        }
        if sa == 0 {
            return Ordering::Equal;
        }
        let lhs = wide(self.num.unsigned_abs(), o.den as u128);
        let rhs = wide(o.num.unsigned_abs(), self.den as u128);
        if sa > 0 {
            lhs.cmp(&rhs)
        } else {
            rhs.cmp(&lhs)
        }
    }
}
fn gcd_i128(a: i128, b: i128) -> i128 {
    let (mut a, mut b) = (a.unsigned_abs(), b.unsigned_abs());
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a.min(i128::MAX as u128) as i128
}
impl Rational {
    pub fn new(num: i128, den: i128) -> Res<Rational> {
        reject_if(den == 0, "rational: zero denominator")?;
        if num == 0 {
            return Ok(Rational { num: 0, den: 1 });
        }
        let g = gcd_i128(num, den);
        let (mut n, mut d) = (num / g, den / g);
        if d < 0 {
            n = n.checked_neg().ok_or_else(|| err("rational: overflow"))?;
            // d == i128::MIN has no positive form: plain -d
            // panicked in debug and wrapped to a negative
            // denominator in release (proof14).
            d = d.checked_neg().ok_or_else(|| err("rational: overflow"))?;
        }
        Ok(Rational { num: n, den: d })
    }
    pub fn int(v: i128) -> Rational {
        Rational { num: v, den: 1 }
    }
    pub fn is_integer(&self) -> bool {
        self.den == 1
    }
    pub fn to_f64(&self) -> f64 {
        self.num as f64 / self.den as f64
    }
    /// Parse a decimal exactly: `12`, `-3.25`, `1.5e-3`, `.5`.
    pub fn parse_decimal(s: &str) -> Res<Rational> {
        let s = s.trim();
        reject_if(s.is_empty() || s.len() > 64, "rational: bad decimal")?;
        let (sign, rest) = match s.strip_prefix('-') {
            Some(r) => (-1i128, r),
            None => (1, s.strip_prefix('+').unwrap_or(s)),
        };
        let (mantissa, exp) = match rest.split_once(['e', 'E']) {
            Some((m, e)) => (
                m,
                e.parse::<i32>()
                    .map_err(|_| err("rational: bad exponent"))?,
            ),
            None => (rest, 0),
        };
        reject_if(
            !(-38..=38).contains(&exp),
            "rational: exponent out of range",
        )?;
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((a, b)) => (a, b),
            None => (mantissa, ""),
        };
        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(err("rational: bad decimal"));
        }
        let digits = format!("{int_part}{frac_part}");
        let trimmed = digits.trim_start_matches('0');
        let mut num: i128 = if trimmed.is_empty() {
            0
        } else {
            trimmed
                .parse()
                .map_err(|_| err("rational: too many digits"))?
        };
        let mut den: i128 = 1;
        let scale = frac_part.len() as i32 - exp;
        if scale > 0 {
            den = 10i128
                .checked_pow(scale as u32)
                .ok_or_else(|| err("rational: overflow"))?;
        } else if scale < 0 {
            num = num
                .checked_mul(
                    10i128
                        .checked_pow((-scale) as u32)
                        .ok_or_else(|| err("rational: overflow"))?,
                )
                .ok_or_else(|| err("rational: overflow"))?;
        }
        Rational::new(sign * num, den)
    }
    fn checked(
        self,
        other: Rational,
        f: fn(i128, i128) -> Option<i128>,
        op: &str,
    ) -> Res<Rational> {
        let g1 = gcd_i128(self.num, other.den);
        let g2 = gcd_i128(other.num, self.den);
        let n = f(self.num / g1, other.num / g2)
            .ok_or_else(|| err(format!("rational: {op} overflow")))?;
        let d = (self.den / g2)
            .checked_mul(other.den / g1)
            .ok_or_else(|| err(format!("rational: {op} overflow")))?;
        Rational::new(n, d)
    }
    pub fn add(self, o: Rational) -> Res<Rational> {
        let g = gcd_i128(self.den, o.den);
        let n = (self.num)
            .checked_mul(o.den / g)
            .and_then(|a| {
                o.num
                    .checked_mul(self.den / g)
                    .and_then(|b| a.checked_add(b))
            })
            .ok_or_else(|| err("rational: add overflow"))?;
        let d = (self.den / g)
            .checked_mul(o.den)
            .ok_or_else(|| err("rational: add overflow"))?;
        Rational::new(n, d)
    }
    pub fn sub(self, o: Rational) -> Res<Rational> {
        self.add(Rational {
            num: o
                .num
                .checked_neg()
                .ok_or_else(|| err("rational: overflow"))?,
            den: o.den,
        })
    }
    pub fn mul(self, o: Rational) -> Res<Rational> {
        self.checked(o, i128::checked_mul, "multiply")
    }
    pub fn div(self, o: Rational) -> Res<Rational> {
        reject_if(o.num == 0, "rational: division by zero")?;
        self.mul(Rational::new(o.den, o.num)?)
    }
    /// Remainder with truncation toward zero (like `%` on ints):
    pub fn rem(self, o: Rational) -> Res<Rational> {
        reject_if(o.num == 0, "rational: remainder by zero")?;
        let q = self.div(o)?;
        let t = Rational::int(q.num / q.den);
        self.sub(t.mul(o)?)
    }
    pub fn pow(self, exp: i32) -> Res<Rational> {
        reject_if(
            !(-256..=256).contains(&exp),
            "rational: exponent out of range",
        )?;
        if exp == 0 {
            return Ok(Rational::int(1));
        }
        let base = if exp < 0 {
            reject_if(self.num == 0, "rational: zero to a negative power")?;
            Rational::new(self.den, self.num)?
        } else {
            self
        };
        let mut result = Rational::int(1);
        let mut b = base;
        let mut e = exp.unsigned_abs();
        while e > 0 {
            if e & 1 == 1 {
                result = result.mul(b)?;
            }
            e >>= 1;
            if e > 0 {
                b = b.mul(b)?;
            }
        }
        Ok(result)
    }
    pub fn floor(&self) -> i128 {
        self.num.div_euclid(self.den)
    }
    pub fn ceil(&self) -> i128 {
        self.num.div_euclid(self.den) + i128::from(self.num.rem_euclid(self.den) != 0)
    }
    /// Round half away from zero.
    pub fn round(&self) -> Res<i128> {
        let half = Rational::new(1, 2)?;
        if self.num >= 0 {
            Ok(self.add(half)?.floor())
        } else {
            Ok(self.sub(half)?.ceil())
        }
    }
    pub fn abs(&self) -> Rational {
        Rational {
            num: self.num.saturating_abs(),
            den: self.den,
        }
    }
    /// Decimal expansion with the repetend in parentheses:
    pub fn to_decimal_string(&self) -> String {
        let sign = if self.num < 0 { "-" } else { "" };
        let num = self.num.unsigned_abs();
        let den = self.den as u128;
        let int_part = num / den;
        let mut rem = num % den;
        if rem == 0 {
            return format!("{sign}{int_part}");
        }
        let mut digits = String::new();
        let mut seen: HashMap<u128, usize> = HashMap::new();
        let mut cycle_start = None;
        while rem != 0 && digits.len() < 4096 {
            if let Some(&idx) = seen.get(&rem) {
                cycle_start = Some(idx);
                break;
            }
            seen.insert(rem, digits.len());
            // rem < den <= i128::MAX, so rem * 10 overflows
            // u128 near the top of the range. Ten additions
            // with one conditional subtraction each compute
            // floor(10*rem/den) and (10*rem)%den exactly:
            // the accumulator stays below 2*den throughout.
            let mut digit = 0u8;
            let mut acc = 0u128;
            for _ in 0..10 {
                acc += rem;
                if acc >= den {
                    acc -= den;
                    digit += 1;
                }
            }
            digits.push((b'0' + digit) as char);
            rem = acc;
        }
        match cycle_start {
            Some(idx) => format!("{sign}{int_part}.{}({})", &digits[..idx], &digits[idx..]),
            None if rem == 0 => format!("{sign}{int_part}.{digits}"),
            None => format!("{sign}{int_part}.{digits}…"),
        }
    }
}
impl fmt::Display for Rational {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.den == 1 {
            write!(f, "{}", self.num)
        } else {
            write!(f, "{}/{}", self.num, self.den)
        }
    }
}
/// Expression AST. `^` is right-associative and binds tighter
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Num(Rational),
    Var(String),
    Neg(Box<Expr>),
    Factorial(Box<Expr>),
    Binary(char, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
}
impl Drop for Expr {
    fn drop(&mut self) {
        fn take(v: &mut Expr, stack: &mut Vec<Expr>) {
            match v {
                Expr::Neg(inner) | Expr::Factorial(inner) => {
                    stack.push(std::mem::replace(
                        &mut **inner,
                        Expr::Num(Rational { num: 0, den: 1 }),
                    ));
                }
                Expr::Binary(_, lhs, rhs) => {
                    stack.push(std::mem::replace(
                        &mut **lhs,
                        Expr::Num(Rational { num: 0, den: 1 }),
                    ));
                    stack.push(std::mem::replace(
                        &mut **rhs,
                        Expr::Num(Rational { num: 0, den: 1 }),
                    ));
                }
                Expr::Call(_, args) => stack.append(args),
                _ => {}
            }
        }
        let mut stack = Vec::new();
        take(self, &mut stack);
        while let Some(mut v) = stack.pop() {
            take(&mut v, &mut stack);
        }
    }
}
struct ExprParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}
const MAX_EXPR_BYTES: usize = 8192;
/// Parse an arithmetic expression (see [`Expr`]).
pub fn expr_parse(text: &str) -> Res<Expr> {
    check_len(text.len(), MAX_EXPR_BYTES, "expression")?;
    let mut p = ExprParser {
        bytes: text.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    let e = p.addsub(0)?;
    p.skip_ws();
    reject_at_if(p.pos != p.bytes.len(), p.pos, "expression: trailing input")?;
    Ok(e)
}
impl<'a> ExprParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }
    fn node(&mut self) -> Res<()> {
        self.nodes += 1;
        reject_if(self.nodes > 4096, "expression: too many nodes")?;
        Ok(())
    }
    fn addsub(&mut self, depth: usize) -> Res<Expr> {
        let mut lhs = self.muldiv(depth)?;
        loop {
            match self.peek() {
                Some(op @ (b'+' | b'-')) => {
                    self.pos += 1;
                    self.node()?;
                    let rhs = self.muldiv(depth)?;
                    lhs = Expr::Binary(op as char, Box::new(lhs), Box::new(rhs));
                }
                _ => return Ok(lhs),
            }
        }
    }
    fn muldiv(&mut self, depth: usize) -> Res<Expr> {
        let mut lhs = self.unary(depth)?;
        loop {
            match self.peek() {
                Some(op @ (b'*' | b'/' | b'%')) => {
                    self.pos += 1;
                    self.node()?;
                    let rhs = self.unary(depth)?;
                    lhs = Expr::Binary(op as char, Box::new(lhs), Box::new(rhs));
                }
                Some(b'(') | Some(b'a'..=b'z') | Some(b'A'..=b'Z') | Some(b'_') => {
                    self.node()?;
                    let rhs = self.unary(depth)?;
                    lhs = Expr::Binary('*', Box::new(lhs), Box::new(rhs));
                }
                _ => return Ok(lhs),
            }
        }
    }
    fn unary(&mut self, depth: usize) -> Res<Expr> {
        reject_if(depth > MAX_DEPTH, "expression: nesting too deep")?;
        match self.peek() {
            Some(b'-') => {
                self.pos += 1;
                self.node()?;
                Ok(Expr::Neg(Box::new(self.unary(depth + 1)?)))
            }
            Some(b'+') => {
                self.pos += 1;
                self.unary(depth + 1)
            }
            _ => self.power(depth),
        }
    }
    fn power(&mut self, depth: usize) -> Res<Expr> {
        let base = self.postfix(depth)?;
        if self.peek() == Some(b'^') {
            self.pos += 1;
            self.node()?;
            let exp = self.unary(depth + 1)?;
            return Ok(Expr::Binary('^', Box::new(base), Box::new(exp)));
        }
        Ok(base)
    }
    fn postfix(&mut self, depth: usize) -> Res<Expr> {
        let mut e = self.atom(depth)?;
        while self.peek() == Some(b'!') {
            self.pos += 1;
            self.node()?;
            e = Expr::Factorial(Box::new(e));
        }
        Ok(e)
    }
    fn atom(&mut self, depth: usize) -> Res<Expr> {
        reject_if(depth > MAX_DEPTH, "expression: nesting too deep")?;
        self.node()?;
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                let e = self.addsub(depth + 1)?;
                reject_at_if(
                    self.peek() != Some(b')'),
                    self.pos,
                    "expression: expected ')'",
                )?;
                self.pos += 1;
                Ok(e)
            }
            Some(b) if b.is_ascii_digit() || b == b'.' => {
                let start = self.pos;
                let mut dot = false;
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c.is_ascii_digit() {
                        self.pos += 1;
                    } else if c == b'.' && !dot {
                        dot = true;
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if matches!(self.bytes.get(self.pos), Some(b'e') | Some(b'E')) {
                    let mut look = self.pos + 1;
                    if matches!(self.bytes.get(look), Some(b'-') | Some(b'+')) {
                        look += 1;
                    }
                    if self.bytes.get(look).map_or(false, u8::is_ascii_digit) {
                        self.pos = look;
                        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                            self.pos += 1;
                        }
                    }
                }
                let text = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
                Ok(Expr::Num(
                    Rational::parse_decimal(text).map_err(|e| Leap20Error::at(start, e.message))?,
                ))
            }
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => {
                let start = self.pos;
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c.is_ascii_alphanumeric() || c == b'_' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let name = std::str::from_utf8(&self.bytes[start..self.pos])
                    .unwrap()
                    .to_string();
                if self.peek() == Some(b'(') {
                    self.pos += 1;
                    let mut args = Vec::new();
                    if self.peek() != Some(b')') {
                        loop {
                            args.push(self.addsub(depth + 1)?);
                            reject_if(args.len() > 64, "expression: too many arguments")?;
                            match self.peek() {
                                Some(b',') => {
                                    self.pos += 1;
                                }
                                Some(b')') => break,
                                _ => {
                                    return Err(Leap20Error::at(
                                        self.pos,
                                        "expression: expected ',' or ')'",
                                    ))
                                }
                            }
                        }
                    }
                    self.pos += 1; // ')'
                    Ok(Expr::Call(name, args))
                } else {
                    Ok(Expr::Var(name))
                }
            }
            _ => Err(Leap20Error::at(self.pos, "expression: expected a value")),
        }
    }
}
fn factorial_rational(v: Rational) -> Res<Rational> {
    if !v.is_integer() || v.num < 0 || v.num > 34 {
        return Err(err("expression: factorial needs an integer in 0..=34"));
    }
    let mut result: i128 = 1;
    for i in 2..=v.num {
        result = result
            .checked_mul(i)
            .ok_or_else(|| err("expression: factorial overflow"))?;
    }
    Ok(Rational::int(result))
}
/// Evaluate exactly. Variables come from `vars`; functions:
pub fn expr_eval_rational(expr: &Expr, vars: &HashMap<String, Rational>) -> Res<Rational> {
    eval_rat(expr, vars, 0)
}
fn one_arg<T: Copy>(vals: &[T], name: &str) -> Res<T> {
    if vals.len() == 1 {
        Ok(vals[0])
    } else {
        Err(err(format!("expression: {name} takes one argument")))
    }
}
/// Flatten a left-deep binary chain (`1+1+1+...`, which the
/// parser builds without charging nesting depth) into its
/// base and (op, rhs) steps in evaluation order. Evaluating
/// it recursively charged depth per term, so flat expressions
/// the parser accepts were refused as "nesting too deep"
/// (proof14). `None` past a forged-chain cap.
fn binary_chain(e: &Expr) -> Option<(&Expr, Vec<(char, &Expr)>)> {
    let mut steps = Vec::new();
    let mut cur = e;
    while let Expr::Binary(op, lhs, rhs) = cur {
        steps.push((*op, rhs.as_ref()));
        if steps.len() > 8_192 {
            return None;
        }
        cur = lhs;
    }
    steps.reverse();
    Some((cur, steps))
}
fn eval_rat(e: &Expr, vars: &HashMap<String, Rational>, depth: usize) -> Res<Rational> {
    reject_if(depth > MAX_DEPTH, "expression: nesting too deep")?;
    match e {
        Expr::Num(v) => Ok(*v),
        Expr::Var(name) => vars
            .get(name)
            .copied()
            .ok_or_else(|| err(format!("expression: unknown variable {name:?}"))),
        Expr::Neg(inner) => {
            let v = eval_rat(inner, vars, depth + 1)?;
            Ok(Rational {
                num: v
                    .num
                    .checked_neg()
                    .ok_or_else(|| err("expression: overflow"))?,
                den: v.den,
            })
        }
        Expr::Factorial(inner) => factorial_rational(eval_rat(inner, vars, depth + 1)?),
        Expr::Binary(..) => {
            let (base, steps) =
                binary_chain(e).ok_or_else(|| err("expression: nesting too deep"))?;
            let mut a = eval_rat(base, vars, depth + 1)?;
            for (op, rhs) in steps {
                let b = eval_rat(rhs, vars, depth + 1)?;
                a = match op {
                    '+' => a.add(b)?,
                    '-' => a.sub(b)?,
                    '*' => a.mul(b)?,
                    '/' => a.div(b)?,
                    '%' => a.rem(b)?,
                    '^' => {
                        reject_if(
                            !b.is_integer(),
                            "expression: non-integer exponent in exact mode",
                        )?;
                        let exp = i32::try_from(b.num)
                            .map_err(|_| err("expression: exponent out of range"))?;
                        a.pow(exp)?
                    }
                    _ => return Err(err("expression: bad operator")),
                };
            }
            Ok(a)
        }
        Expr::Call(name, args) => {
            let vals: Vec<Rational> = args
                .iter()
                .map(|a| eval_rat(a, vars, depth + 1))
                .collect::<Res<_>>()?;
            match name.as_str() {
                "abs" => Ok(one_arg(&vals, name)?.abs()),
                "floor" => Ok(Rational::int(one_arg(&vals, name)?.floor())),
                "ceil" => Ok(Rational::int(one_arg(&vals, name)?.ceil())),
                "round" => Ok(Rational::int(one_arg(&vals, name)?.round()?)),
                "min" | "max" => {
                    if vals.is_empty() {
                        return Err(err(format!("expression: {name} needs arguments")));
                    }
                    Ok(*if name == "min" {
                        vals.iter().min().unwrap()
                    } else {
                        vals.iter().max().unwrap()
                    })
                }
                "gcd" => {
                    if vals.len() != 2 || !vals.iter().all(|v| v.is_integer()) {
                        return Err(err("expression: gcd takes two integers"));
                    }
                    Ok(Rational::int(gcd_i128(vals[0].num, vals[1].num)))
                }
                "sqrt" => {
                    let v = one_arg(&vals, name)?;
                    reject_if(v.num < 0, "expression: sqrt of negative")?;
                    let rn = isqrt_i128(v.num);
                    let rd = isqrt_i128(v.den);
                    if rn * rn == v.num && rd * rd == v.den {
                        Rational::new(rn, rd)
                    } else {
                        Err(err("expression: sqrt is irrational in exact mode"))
                    }
                }
                _ => Err(err(format!("expression: unknown function {name:?}"))),
            }
        }
    }
}
fn isqrt_i128(v: i128) -> i128 {
    if v <= 0 {
        return 0;
    }
    let mut x = (v as f64).sqrt() as i128 + 1;
    // Compare via division: near i128::MAX, x*x itself
    // overflows before it can be compared with v.
    while x > v / x {
        x -= 1;
    }
    while x + 1 <= v / (x + 1) {
        x += 1;
    }
    x
}
/// Evaluate as f64: everything exact mode has, plus pi/e/tau,
pub fn expr_eval_f64(expr: &Expr, vars: &HashMap<String, f64>) -> Res<f64> {
    eval_f64(expr, vars, 0)
}
fn eval_f64(e: &Expr, vars: &HashMap<String, f64>, depth: usize) -> Res<f64> {
    reject_if(depth > MAX_DEPTH, "expression: nesting too deep")?;
    let finite = |v: f64| -> Res<f64> {
        if v.is_finite() {
            Ok(v)
        } else {
            Err(err("expression: result is not finite"))
        }
    };
    match e {
        Expr::Num(v) => Ok(v.to_f64()),
        Expr::Var(name) => match name.as_str() {
            "pi" => Ok(std::f64::consts::PI),
            "e" => Ok(std::f64::consts::E),
            "tau" => Ok(std::f64::consts::TAU),
            _ => vars
                .get(name)
                .copied()
                .ok_or_else(|| err(format!("expression: unknown variable {name:?}"))),
        },
        Expr::Neg(inner) => Ok(-eval_f64(inner, vars, depth + 1)?),
        Expr::Factorial(inner) => {
            let v = eval_f64(inner, vars, depth + 1)?;
            if v < 0.0 || v.fract() != 0.0 || v > 170.0 {
                return Err(err("expression: factorial needs an integer in 0..=170"));
            }
            finite((1..=v as u32).fold(1.0f64, |a, i| a * i as f64))
        }
        Expr::Binary(..) => {
            let (base, steps) =
                binary_chain(e).ok_or_else(|| err("expression: nesting too deep"))?;
            let mut a = eval_f64(base, vars, depth + 1)?;
            for (op, rhs) in steps {
                let b = eval_f64(rhs, vars, depth + 1)?;
                a = match op {
                    '+' => finite(a + b)?,
                    '-' => finite(a - b)?,
                    '*' => finite(a * b)?,
                    '/' => {
                        if b == 0.0 {
                            return Err(err("expression: division by zero"));
                        }
                        finite(a / b)?
                    }
                    '%' => {
                        if b == 0.0 {
                            return Err(err("expression: remainder by zero"));
                        }
                        finite(a % b)?
                    }
                    '^' => finite(a.powf(b))?,
                    _ => return Err(err("expression: bad operator")),
                };
            }
            Ok(a)
        }
        Expr::Call(name, args) => {
            let vals: Vec<f64> = args
                .iter()
                .map(|a| eval_f64(a, vars, depth + 1))
                .collect::<Res<_>>()?;
            let v = match name.as_str() {
                "abs" => one_arg(&vals, name)?.abs(),
                "floor" => one_arg(&vals, name)?.floor(),
                "ceil" => one_arg(&vals, name)?.ceil(),
                "round" => one_arg(&vals, name)?.round(),
                "sqrt" => one_arg(&vals, name)?.sqrt(),
                "exp" => one_arg(&vals, name)?.exp(),
                "ln" => one_arg(&vals, name)?.ln(),
                "log2" => one_arg(&vals, name)?.log2(),
                "log10" => one_arg(&vals, name)?.log10(),
                "sin" => one_arg(&vals, name)?.sin(),
                "cos" => one_arg(&vals, name)?.cos(),
                "tan" => one_arg(&vals, name)?.tan(),
                "min" | "max" => {
                    if vals.is_empty() {
                        return Err(err(format!("expression: {name} needs arguments")));
                    }
                    vals.iter().copied().fold(
                        if name == "min" {
                            f64::INFINITY
                        } else {
                            f64::NEG_INFINITY
                        },
                        if name == "min" { f64::min } else { f64::max },
                    )
                }
                "atan2" if vals.len() == 2 => vals[0].atan2(vals[1]),
                "hypot" if vals.len() == 2 => vals[0].hypot(vals[1]),
                _ => return Err(err(format!("expression: unknown function {name:?}"))),
            };
            finite(v)
        }
    }
}
/// Convenience: parse + evaluate exactly, no variables.
pub fn expr_eval_exact(text: &str) -> Res<Rational> {
    expr_eval_rational(&expr_parse(text)?, &HashMap::new())
}
/// Convenience: parse + evaluate as f64, no variables.
pub fn expr_eval_float(text: &str) -> Res<f64> {
    expr_eval_f64(&expr_parse(text)?, &HashMap::new())
}

// 6. Arbitrary-precision integers
/// Most bits a [`BigInt`] may hold (parse/arithmetic cap, so a
pub const MAX_BIGINT_BITS: usize = 16384;
/// Sign-magnitude arbitrary-precision integer (little-endian
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigInt {
    neg: bool,
    mag: Vec<u32>,
}
impl BigInt {
    pub fn zero() -> BigInt {
        BigInt {
            neg: false,
            mag: Vec::new(),
        }
    }
    pub fn one() -> BigInt {
        BigInt::from_i64(1)
    }
    pub fn from_i64(v: i64) -> BigInt {
        BigInt::from_i128(v as i128)
    }
    pub fn from_i128(v: i128) -> BigInt {
        let mut mag = Vec::new();
        let mut m = v.unsigned_abs();
        while m > 0 {
            mag.push(m as u32);
            m >>= 32;
        }
        BigInt { neg: v < 0, mag }
    }
    pub fn is_zero(&self) -> bool {
        self.mag.is_empty()
    }
    pub fn signum(&self) -> i32 {
        if self.is_zero() {
            0
        } else if self.neg {
            -1
        } else {
            1
        }
    }
    pub fn bit_len(&self) -> usize {
        match self.mag.last() {
            None => 0,
            Some(&top) => (self.mag.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }
    fn normalized(mut self) -> BigInt {
        while self.mag.last() == Some(&0) {
            self.mag.pop();
        }
        if self.mag.is_empty() {
            self.neg = false;
        }
        self
    }
    fn check_size(&self) -> Res<()> {
        if self.bit_len() > MAX_BIGINT_BITS {
            Err(err("bigint: exceeds size cap"))
        } else {
            Ok(())
        }
    }
    pub fn neg(&self) -> BigInt {
        BigInt {
            neg: !self.neg && !self.is_zero(),
            mag: self.mag.clone(),
        }
    }
    pub fn abs(&self) -> BigInt {
        BigInt {
            neg: false,
            mag: self.mag.clone(),
        }
    }
    fn cmp_mag(a: &[u32], b: &[u32]) -> Ordering {
        if a.len() != b.len() {
            return a.len().cmp(&b.len());
        }
        for i in (0..a.len()).rev() {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        Ordering::Equal
    }
    fn add_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(a.len().max(b.len()) + 1);
        let mut carry = 0u64;
        for i in 0..a.len().max(b.len()) {
            let s = *a.get(i).unwrap_or(&0) as u64 + *b.get(i).unwrap_or(&0) as u64 + carry;
            out.push(s as u32);
            carry = s >> 32;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        out
    }
    /// a - b, requires a >= b.
    fn sub_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(a.len());
        let mut borrow = 0i64;
        for i in 0..a.len() {
            let d = a[i] as i64 - *b.get(i).unwrap_or(&0) as i64 - borrow;
            if d < 0 {
                out.push((d + (1i64 << 32)) as u32);
                borrow = 1;
            } else {
                out.push(d as u32);
                borrow = 0;
            }
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }
    pub fn add(&self, o: &BigInt) -> Res<BigInt> {
        let r = if self.neg == o.neg {
            BigInt {
                neg: self.neg,
                mag: Self::add_mag(&self.mag, &o.mag),
            }
        } else {
            match Self::cmp_mag(&self.mag, &o.mag) {
                Ordering::Equal => BigInt::zero(),
                Ordering::Greater => BigInt {
                    neg: self.neg,
                    mag: Self::sub_mag(&self.mag, &o.mag),
                },
                Ordering::Less => BigInt {
                    neg: o.neg,
                    mag: Self::sub_mag(&o.mag, &self.mag),
                },
            }
        }
        .normalized();
        r.check_size()?;
        Ok(r)
    }
    pub fn sub(&self, o: &BigInt) -> Res<BigInt> {
        self.add(&o.neg())
    }
    pub fn mul(&self, o: &BigInt) -> Res<BigInt> {
        if self.is_zero() || o.is_zero() {
            return Ok(BigInt::zero());
        }
        if self.bit_len() + o.bit_len() > MAX_BIGINT_BITS + 1 {
            return Err(err("bigint: product exceeds size cap"));
        }
        let mut mag = vec![0u32; self.mag.len() + o.mag.len()];
        for (i, &a) in self.mag.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in o.mag.iter().enumerate() {
                let t = mag[i + j] as u64 + a as u64 * b as u64 + carry;
                mag[i + j] = t as u32;
                carry = t >> 32;
            }
            mag[i + o.mag.len()] = carry as u32;
        }
        let r = BigInt {
            neg: self.neg != o.neg,
            mag,
        }
        .normalized();
        r.check_size()?;
        Ok(r)
    }
    fn shl1_mag(mag: &mut Vec<u32>, bit: u32) {
        let mut carry = bit;
        for limb in mag.iter_mut() {
            let next = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if carry > 0 {
            mag.push(carry);
        }
    }
    /// Truncating division (Rust semantics): quotient rounds
    pub fn divmod(&self, o: &BigInt) -> Res<(BigInt, BigInt)> {
        reject_if(o.is_zero(), "bigint: division by zero")?;
        if Self::cmp_mag(&self.mag, &o.mag) == Ordering::Less {
            return Ok((BigInt::zero(), self.clone()));
        }
        let mut rem: Vec<u32> = Vec::new();
        let mut quo = vec![0u32; self.mag.len()];
        for i in (0..self.bit_len()).rev() {
            let bit = (self.mag[i / 32] >> (i % 32)) & 1;
            Self::shl1_mag(&mut rem, bit);
            if Self::cmp_mag(&rem, &o.mag) != Ordering::Less {
                // Subtract in place (proof17: sub_mag
                // allocated a fresh Vec per set quotient bit).
                let mut borrow = 0i64;
                for j in 0..rem.len() {
                    let d = rem[j] as i64 - *o.mag.get(j).unwrap_or(&0) as i64 - borrow;
                    if d < 0 {
                        rem[j] = (d + (1i64 << 32)) as u32;
                        borrow = 1;
                    } else {
                        rem[j] = d as u32;
                        borrow = 0;
                    }
                }
                while rem.last() == Some(&0) {
                    rem.pop();
                }
                quo[i / 32] |= 1 << (i % 32);
            }
        }
        Ok((
            BigInt {
                neg: self.neg != o.neg,
                mag: quo,
            }
            .normalized(),
            BigInt {
                neg: self.neg,
                mag: rem,
            }
            .normalized(),
        ))
    }
    /// Euclidean modulus: always non-negative for positive `o`.
    pub fn mod_euclid(&self, o: &BigInt) -> Res<BigInt> {
        let r = self.divmod(o)?.1;
        if r.neg {
            r.add(&o.abs())
        } else {
            Ok(r)
        }
    }
    pub fn gcd(&self, o: &BigInt) -> Res<BigInt> {
        let (mut a, mut b) = (self.abs(), o.abs());
        while !b.is_zero() {
            let r = a.divmod(&b)?.1;
            a = b;
            b = r;
        }
        Ok(a)
    }
    pub fn pow(&self, mut exp: u32) -> Res<BigInt> {
        reject_if(exp > MAX_BIGINT_BITS as u32, "bigint: exponent too large")?;
        let mut result = BigInt::one();
        let mut base = self.clone();
        while exp > 0 {
            if exp & 1 == 1 {
                result = result.mul(&base)?;
            }
            exp >>= 1;
            if exp > 0 {
                base = base.mul(&base)?;
            }
        }
        Ok(result)
    }
    /// `(self ^ exp) mod modulus`, modulus must be positive.
    pub fn modpow(&self, exp: &BigInt, modulus: &BigInt) -> Res<BigInt> {
        reject_if(modulus.signum() <= 0, "bigint: modulus must be positive")?;
        reject_if(exp.neg, "bigint: negative exponent")?;
        let mut result = BigInt::one().mod_euclid(modulus)?;
        let mut base = self.mod_euclid(modulus)?;
        for i in 0..exp.bit_len() {
            if exp.test_bit(i) {
                result = result.mul(&base)?.mod_euclid(modulus)?;
            }
            if i + 1 < exp.bit_len() {
                base = base.mul(&base)?.mod_euclid(modulus)?;
            }
        }
        Ok(result)
    }
    /// Floor of the square root (Newton iteration).
    pub fn isqrt(&self) -> Res<BigInt> {
        reject_if(self.neg, "bigint: sqrt of negative")?;
        if self.is_zero() {
            return Ok(BigInt::zero());
        }
        let mut x = BigInt::one().shl((self.bit_len() + 1) / 2)?;
        loop {
            let y = x.add(&self.divmod(&x)?.0)?.shr(1);
            if y.cmp(&x) != Ordering::Less {
                while x.mul(&x)?.cmp(self) == Ordering::Greater {
                    x = x.sub(&BigInt::one())?;
                }
                return Ok(x);
            }
            x = y;
        }
    }
    pub fn test_bit(&self, i: usize) -> bool {
        self.mag
            .get(i / 32)
            .map_or(false, |limb| (limb >> (i % 32)) & 1 == 1)
    }
    pub fn shl(&self, bits: usize) -> Res<BigInt> {
        reject_if(bits > MAX_BIGINT_BITS, "bigint: shift too large")?;
        if self.is_zero() {
            return Ok(BigInt::zero());
        }
        let (limbs, rem) = (bits / 32, bits % 32);
        let mut mag = vec![0u32; limbs];
        let mut carry = 0u32;
        for &limb in &self.mag {
            mag.push((limb << rem) | carry);
            carry = if rem == 0 { 0 } else { limb >> (32 - rem) };
        }
        if carry > 0 {
            mag.push(carry);
        }
        let r = BigInt { neg: self.neg, mag }.normalized();
        r.check_size()?;
        Ok(r)
    }
    /// Shift right by `bits`, truncating toward zero.
    pub fn shr(&self, bits: usize) -> BigInt {
        let (limbs, rem) = (bits / 32, bits % 32);
        if limbs >= self.mag.len() {
            return BigInt::zero();
        }
        let mut mag = Vec::with_capacity(self.mag.len() - limbs);
        for i in limbs..self.mag.len() {
            let lo = self.mag[i] >> rem;
            let hi = if rem == 0 {
                0
            } else {
                self.mag.get(i + 1).map_or(0, |&n| n << (32 - rem))
            };
            mag.push(lo | hi);
        }
        BigInt { neg: self.neg, mag }.normalized()
    }
    fn mul_small(&mut self, m: u32) {
        let mut carry = 0u64;
        for limb in self.mag.iter_mut() {
            let t = *limb as u64 * m as u64 + carry;
            *limb = t as u32;
            carry = t >> 32;
        }
        if carry > 0 {
            self.mag.push(carry as u32);
        }
    }
    fn add_small(&mut self, a: u32) {
        let mut carry = a as u64;
        for limb in self.mag.iter_mut() {
            let t = *limb as u64 + carry;
            *limb = t as u32;
            carry = t >> 32;
            if carry == 0 {
                return;
            }
        }
        if carry > 0 {
            self.mag.push(carry as u32);
        }
    }
    fn divmod_small(&mut self, d: u32) -> u32 {
        let mut rem = 0u64;
        for i in (0..self.mag.len()).rev() {
            let cur = (rem << 32) | self.mag[i] as u64;
            self.mag[i] = (cur / d as u64) as u32;
            rem = cur % d as u64;
        }
        while self.mag.last() == Some(&0) {
            self.mag.pop();
        }
        rem as u32
    }
    /// Parse in radix 2..=36 (digits 0-9a-z, case-insensitive,
    pub fn parse_radix(s: &str, radix: u32) -> Res<BigInt> {
        reject_if(!(2..=36).contains(&radix), "bigint: radix out of range")?;
        let s = s.trim();
        reject_if(
            s.is_empty() || s.len() > MAX_BIGINT_BITS,
            "bigint: bad numeral",
        )?;
        let (neg, digits) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s.strip_prefix('+').unwrap_or(s)),
        };
        let mut value = BigInt::zero();
        let mut any = false;
        for c in digits.chars() {
            if c == '_' {
                continue;
            }
            let d = c
                .to_digit(radix)
                .ok_or_else(|| err(format!("bigint: bad digit {c:?} for radix {radix}")))?;
            value.mul_small(radix);
            value.add_small(d);
            any = true;
            reject_if(
                value.bit_len() > MAX_BIGINT_BITS,
                "bigint: exceeds size cap",
            )?;
        }
        reject_if(!any, "bigint: no digits")?;
        value.neg = neg && !value.is_zero();
        Ok(value)
    }
    /// Parse decimal, or `0x`/`0b`/`0o` prefixed.
    pub fn parse(s: &str) -> Res<BigInt> {
        let t = s.trim();
        let (sign, rest) = match t.strip_prefix('-') {
            Some(r) => ("-", r),
            None => ("", t.strip_prefix('+').unwrap_or(t)),
        };
        for (prefix, radix) in [
            ("0x", 16),
            ("0X", 16),
            ("0b", 2),
            ("0B", 2),
            ("0o", 8),
            ("0O", 8),
        ] {
            if let Some(digits) = rest.strip_prefix(prefix) {
                return BigInt::parse_radix(&format!("{sign}{digits}"), radix);
            }
        }
        BigInt::parse_radix(t, 10)
    }
    /// Format in radix 2..=36 (lowercase digits).
    pub fn to_radix(&self, radix: u32) -> Res<String> {
        reject_if(!(2..=36).contains(&radix), "bigint: radix out of range")?;
        if self.is_zero() {
            return Ok("0".to_string());
        }
        let mut mag = self.abs();
        let mut chars = Vec::new();
        while !mag.is_zero() {
            let d = mag.divmod_small(radix);
            chars.push(char::from_digit(d, radix).unwrap());
        }
        let mut out = String::new();
        if self.neg {
            out.push('-');
        }
        out.extend(chars.iter().rev());
        Ok(out)
    }
}
impl Ord for BigInt {
    fn cmp(&self, o: &Self) -> Ordering {
        match self.signum().cmp(&o.signum()) {
            Ordering::Equal => {
                let m = Self::cmp_mag(&self.mag, &o.mag);
                if self.neg {
                    m.reverse()
                } else {
                    m
                }
            }
            other => other,
        }
    }
}
impl PartialOrd for BigInt {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl fmt::Display for BigInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_radix(10).unwrap_or_else(|_| "0".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn lcg(n: usize, mut seed: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 33) as u8
            })
            .collect()
    }
    #[test]
    fn checksums_and_reference_vectors() {
        assert_eq!((crc32(b"123456789"), crc32(b"")), (0xCBF4_3926, 0));
        assert_eq!((adler32(b"Wikipedia"), adler32(b"")), (0x11E6_0398, 1));
        // Streams produced by a reference implementation.
        assert_eq!(
            zlib_decompress(&hex("78dacb48cdc9c95728cf2fca4901001a0b045d")).unwrap(),
            b"hello world"
        );
        let fox = b"The quick brown fox jumps over the lazy dog. ".repeat(4);
        let fox_z = "78da0bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb29840c0ec500fa60409d";
        assert_eq!(zlib_decompress(&hex(fox_z)).unwrap(), fox);
        assert_eq!(
            zlib_decompress(&hex("78da63601805a360140c77000003e80001")).unwrap(),
            vec![0u8; 1000]
        );
        let range: Vec<u8> = (0..512).map(|i| (i % 256) as u8).collect();
        let range_raw = "6360646266616563e7e0e4e2e6e1e5e3171014121611151397909492969195935750545256515553d7d0d4d2d6d1d5d33730343236313533b7b0b4b2b6b1b5b37770747276717573f7f0f4f2f6f1f5f30f080c0a0e090d0b8f888c8a8e898d8b4f484c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8acaaaea9adab6f686c6a6e696d6befe8eceaeee9edeb9f3071d2e42953a74d9f3173d6ec3973e7cd5fb070d1e2254b972d5fb172d5ea356bd7addfb071d3e62d5bb76ddfb173d7ee3d7bf7ed3f70f0d0e123478f1d3f71f2d4e93367cf9dbf70f1d2e52b57af5dbf71f3d6ed3b77efdd7ff0f0d1e3274f9f3d7ff1f2d5eb376fdfbdfff0f1d3e72f5fbf7dfff1f3d7ef3f7ffffd6718e1fe0700";
        assert_eq!(inflate(&hex(range_raw)).unwrap(), range);
        let (data, hdr) = gzip_decompress(&hex(
            "1f8b0808d202964902ff782e74787400cb48cdc9c95748afca2c5028cf2fca4901006b7de8b710000000",
        ))
        .unwrap();
        assert_eq!(data, b"hello gzip world");
        assert_eq!(
            (hdr.filename.as_deref(), hdr.mtime),
            (Some("x.txt"), 1234567890)
        );
        assert_eq!(inflate(&hex("0300")).unwrap(), b"");
        assert_eq!(zlib_decompress(&hex("789c030000000001")).unwrap(), b"");
    }
    #[test]
    fn deflate_roundtrips_and_hostile() {
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"hello world".to_vec(),
            vec![b'x'; 100_000],
            lcg(50_000, 42),
            (0..30_000).map(|i| b"abcdefgh"[(i / 7) % 8]).collect(),
            b"The quick brown fox jumps over the lazy dog. ".repeat(200),
        ];
        for data in &cases {
            assert_eq!(&inflate(&deflate(data).unwrap()).unwrap(), data);
            assert_eq!(
                &zlib_decompress(&zlib_compress(data).unwrap()).unwrap(),
                data
            );
            assert_eq!(
                &gzip_decompress(&gzip_compress(data).unwrap()).unwrap().0,
                data
            );
        }
        assert!(deflate(&vec![b'x'; 100_000]).unwrap().len() < 500);
        let random = lcg(10_000, 7);
        assert!(deflate(&random).unwrap().len() < random.len() + 100);
        let mut two = gzip_compress(b"one ").unwrap();
        two.extend_from_slice(&gzip_compress(b"two").unwrap());
        assert_eq!(gzip_decompress(&two).unwrap().0, b"one two");
        assert!(inflate(&[]).is_err() && inflate(&[0x07]).is_err());
        assert!(inflate(&hex("010500faff68656c6c6f")).is_ok());
        assert!(inflate(&hex("01050000ff68656c6c6f")).is_err());
        assert!(inflate_capped(&deflate(&vec![0u8; 100_000]).unwrap(), 1000).is_err());
        let mut z = zlib_compress(b"hello").unwrap();
        z[1] ^= 1;
        assert!(zlib_decompress(&z).is_err());
        let mut z = zlib_compress(b"hello").unwrap();
        let n = z.len();
        z[n - 1] ^= 1;
        assert!(zlib_decompress(&z).is_err());
        let mut g = gzip_compress(b"hello").unwrap();
        let n = g.len();
        g[n - 5] ^= 1;
        assert!(gzip_decompress(&g).is_err());
        assert!(gzip_decompress(&hex("1f8b0800000000000000")).is_err());
        assert!(deflate(&vec![0u8; MAX_LEAP20_BYTES + 1]).is_err());
    }
    #[test]
    fn msgpack_and_bencode() {
        let v = MsgValue::Map(vec![
            (MsgValue::Str("compact".into()), MsgValue::Bool(true)),
            (MsgValue::Str("schema".into()), MsgValue::UInt(0)),
            (
                MsgValue::Int(-33),
                MsgValue::Array(vec![
                    MsgValue::Nil,
                    MsgValue::float(1.5),
                    MsgValue::Bin(vec![1, 2, 3]),
                ]),
            ),
            (MsgValue::UInt(u64::MAX), MsgValue::Int(i64::MIN)),
        ]);
        assert_eq!(msgpack_decode(&msgpack_encode(&v).unwrap()).unwrap(), v);
        assert_eq!(
            msgpack_decode(&hex("82a7636f6d70616374c3a6736368656d6100")).unwrap(),
            MsgValue::Map(vec![
                (MsgValue::Str("compact".into()), MsgValue::Bool(true)),
                (MsgValue::Str("schema".into()), MsgValue::UInt(0)),
            ])
        );
        assert_eq!(msgpack_encode(&MsgValue::Int(-32)).unwrap(), vec![0xE0]);
        assert_eq!(
            msgpack_encode(&MsgValue::Int(-33)).unwrap(),
            vec![0xD0, 0xDF]
        );
        assert_eq!(
            msgpack_encode(&MsgValue::UInt(128)).unwrap(),
            vec![0xCC, 128]
        );
        assert_eq!(msgpack_encode(&MsgValue::float(1.5)).unwrap()[0], 0xCA);
        for bad in ["c1", "9201", "a1ff", "0102"] {
            assert!(msgpack_decode(&hex(bad)).is_err(), "{bad}");
        }
        assert!(msgpack_decode_strict(&hex("8201010102"), true).is_err());
        assert!(msgpack_decode(&hex("8201010102")).is_ok());
        for (secs, nanos) in [
            (0, 0),
            (1_700_000_000, 0),
            (1_700_000_000, 123),
            (-1, 500),
            (1 << 40, 7),
        ] {
            let ts = MsgValue::timestamp(secs, nanos).unwrap();
            let back = msgpack_decode(&msgpack_encode(&ts).unwrap()).unwrap();
            assert_eq!(back.as_timestamp(), Some((secs, nanos)));
        }
        assert!(MsgValue::timestamp(0, 1_000_000_000).is_err());
        let mut deep = MsgValue::Nil;
        for _ in 0..200 {
            deep = MsgValue::Array(vec![deep]);
        }
        assert!(msgpack_encode(&deep).is_err() && msgpack_decode(&vec![0x91u8; 200]).is_err());
        let v = bencode_decode(b"d3:cow3:moo4:spam4:eggse").unwrap();
        assert_eq!(v.get(b"cow").unwrap().as_str(), Some("moo"));
        assert_eq!(bencode_encode(&v).unwrap(), b"d3:cow3:moo4:spam4:eggse");
        assert_eq!(
            bencode_decode(b"li42e3:abce").unwrap(),
            BenValue::List(vec![BenValue::Int(42), BenValue::Bytes(b"abc".to_vec())])
        );
        for bad in [
            &b"i03e"[..],
            b"i-0e",
            b"ie",
            b"03:abc",
            b"d1:b1:x1:a1:ye",
            b"d1:a1:x1:a1:ye",
            b"l1:a",
            b"5:abc",
            b"i99999999999999999999e",
        ] {
            assert!(bencode_decode(bad).is_err(), "{bad:?}");
        }
        let unsorted = BenValue::Dict(vec![
            (b"b".to_vec(), BenValue::Int(1)),
            (b"a".to_vec(), BenValue::Int(2)),
        ]);
        assert_eq!(bencode_encode(&unsorted).unwrap(), b"d1:ai2e1:bi1ee");
        let dup = BenValue::Dict(vec![
            (b"a".to_vec(), BenValue::Int(1)),
            (b"a".to_vec(), BenValue::Int(2)),
        ]);
        assert!(bencode_encode(&dup).is_err());
    }
    #[test]
    fn protobuf_and_prototext() {
        let fields = proto_decode(&hex("089601")).unwrap();
        assert_eq!(
            fields,
            vec![ProtoField {
                number: 1,
                value: ProtoValue::Varint(150)
            }]
        );
        assert_eq!(proto_encode(&fields).unwrap(), hex("089601"));
        assert_eq!(
            proto_decode(&hex("120774657374696e67")).unwrap()[0].as_str(),
            Some("testing")
        );
        let packed = proto_decode(&hex("2206038e029ea705")).unwrap();
        assert_eq!(packed[0].packed_varints().unwrap(), vec![3, 270, 86942]);
        for v in [0i64, -1, 1, -2, 2, i64::MIN, i64::MAX] {
            assert_eq!(zigzag_decode(zigzag_encode(v)), v);
        }
        assert_eq!(zigzag_encode(-1), 1);
        let msg = vec![
            ProtoField {
                number: 5,
                value: ProtoValue::Bytes(b"keep".to_vec()),
            },
            ProtoField {
                number: 1,
                value: ProtoValue::Group(vec![ProtoField {
                    number: 2,
                    value: ProtoValue::Varint(7),
                }]),
            },
            ProtoField {
                number: 3,
                value: ProtoValue::Fixed32(0xDEAD_BEEF),
            },
        ];
        assert_eq!(proto_decode(&proto_encode(&msg).unwrap()).unwrap(), msg);
        let canon = proto_decode(&proto_encode_canonical(&msg).unwrap()).unwrap();
        assert_eq!(
            canon.iter().map(|f| f.number).collect::<Vec<_>>(),
            vec![1, 3, 5]
        );
        for bad in [
            "00",
            "08",
            "0f",
            "08968080808080808080808001",
            "12056162",
            "0b",
            "0c",
        ] {
            assert!(proto_decode(&hex(bad)).is_err(), "{bad}");
        }
        let mut reserved = Vec::new();
        write_varint((19000u64 << 3) | 0, &mut reserved);
        reserved.push(1);
        assert!(proto_decode(&reserved).is_err());
        let text = "# c\nname: \"a\\n\\x41b\" \"c\"\ncount: -42\nratio: 1.5e3\nhex: 0x1F\noct: 017\nflag: true\nkind: FOO_BAR\nitems: [1, 2, 3]\nnested { x: 1 y: <z: 2> }\n[ext.type]: { a: inf }\n";
        let fields = prototext_parse(text).unwrap();
        assert_eq!(
            prototext_parse(&prototext_render(&fields).unwrap()).unwrap(),
            fields
        );
        let get = |n: &str| {
            fields
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(get("name"), TextValue::Str(b"a\nAbc".to_vec()));
        assert_eq!(
            (get("hex"), get("oct")),
            (TextValue::Int(31), TextValue::Int(15))
        );
        assert_eq!(
            get("items"),
            TextValue::List(vec![
                TextValue::Int(1),
                TextValue::Int(2),
                TextValue::Int(3)
            ])
        );
        for bad in [
            "a: ",
            "a {",
            "a: \"unterminated",
            "a: 1 b",
            ": 3",
            "a: [1,,2]x",
        ] {
            assert!(prototext_parse(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn der_and_pem() {
        let node = DerNode::sequence(vec![
            DerNode::integer(5),
            DerNode::universal(12, DerContent::Primitive(b"hi".to_vec())),
            DerNode::oid(&[1, 2, 840, 113549, 1, 1, 1]).unwrap(),
            DerNode::boolean(true),
            DerNode::null(),
        ]);
        let back = der_decode(&der_encode(&node).unwrap()).unwrap();
        assert_eq!(back, node);
        let kids = back.children().unwrap();
        assert_eq!(kids[0].as_i128(), Some(5));
        assert_eq!(kids[1].as_string().as_deref(), Some("hi"));
        assert_eq!(
            kids[2].oid_string().as_deref(),
            Some("1.2.840.113549.1.1.1")
        );
        assert_eq!(kids[3].as_bool(), Some(true));
        assert_eq!(der_encode(&DerNode::integer(-128)).unwrap(), hex("020180"));
        assert_eq!(der_encode(&DerNode::integer(128)).unwrap(), hex("02020080"));
        assert_eq!(
            der_encode(&DerNode::oid(&[2, 999]).unwrap()).unwrap(),
            hex("06028837")
        );
        for bad in [
            "0202007f",
            "01017f",
            "050100",
            "3000ff",
            "30800201050000",
            "0200",
            "0600",
            "030207ff",
            "170d3235313330313030303030305a",
        ] {
            assert!(der_decode(&hex(bad)).is_err(), "{bad}");
        }
        let t = der_decode(&hex("170d3235303130313030303030305a")).unwrap();
        assert_eq!(t.as_time(), Some((2025, 1, 1, 0, 0, 0)));
        let t2 = DerNode::universal(23, DerContent::Primitive(b"250101053000+0530".to_vec()));
        assert_eq!(t2.as_time(), Some((2025, 1, 1, 0, 0, 0)));
        let set = DerNode::set(vec![DerNode::integer(2), DerNode::integer(1)]).unwrap();
        assert_eq!(der_encode(&set).unwrap(), hex("3106020101020102"));
        assert!(der_decode(&hex("3106020102020101")).is_err());
        let wrapped = DerNode {
            class: TagClass::ContextSpecific,
            constructed: true,
            tag: 0,
            content: DerContent::Constructed(vec![DerNode::integer(9)]),
        };
        assert_eq!(der_decode(&der_encode(&wrapped).unwrap()).unwrap(), wrapped);
        let big = DerNode::universal(4, DerContent::Primitive(vec![7u8; 300]));
        assert_eq!(der_decode(&der_encode(&big).unwrap()).unwrap(), big);
        let block = PemBlock {
            label: "CERTIFICATE".into(),
            headers: vec![("Proc-Type".into(), "4,ENCRYPTED".into())],
            data: lcg(200, 3),
        };
        let text = format!("preamble\n{}", pem_render(&block).unwrap());
        assert_eq!(pem_parse(&text).unwrap(), vec![block]);
        for bad in [
            "-----BEGIN X-----\n@@@\n-----END X-----\n",
            "-----BEGIN X-----\naGk=\n-----END Y-----\n",
            "-----BEGIN X-----\naGk=\n",
        ] {
            assert!(pem_parse(bad).is_err(), "{bad}");
        }
        assert_eq!(pem_parse("no blocks here").unwrap().len(), 0);
    }
    #[test]
    fn rational_and_expression() {
        let r = |s: &str| Rational::parse_decimal(s).unwrap();
        assert_eq!(r("0.1").add(r("0.2")).unwrap(), r("0.3"));
        assert_eq!(r("1.5e-3").to_string(), "3/2000");
        assert_eq!(Rational::new(6, -8).unwrap().to_string(), "-3/4");
        assert_eq!(
            Rational::new(1, 7).unwrap().to_decimal_string(),
            "0.(142857)"
        );
        assert_eq!(Rational::new(1, 6).unwrap().to_decimal_string(), "0.1(6)");
        assert_eq!(
            Rational::new(-22, 7).unwrap().to_decimal_string(),
            "-3.(142857)"
        );
        assert_eq!(Rational::new(3, 8).unwrap().to_decimal_string(), "0.375");
        assert!(Rational::new(1, 2).unwrap() < Rational::new(2, 3).unwrap());
        assert!(Rational::new(2, 3).unwrap() > Rational::new(3, 5).unwrap());
        assert_eq!(r("-7").rem(r("3")).unwrap(), r("-1"));
        assert_eq!(r("2").pow(-3).unwrap().to_string(), "1/8");
        assert_eq!(
            (
                Rational::new(-7, 2).unwrap().floor(),
                Rational::new(-7, 2).unwrap().ceil()
            ),
            (-4, -3)
        );
        assert_eq!(Rational::new(5, 2).unwrap().round().unwrap(), 3);
        assert!(r("1").div(r("0")).is_err() && Rational::parse_decimal("1.2.3").is_err());
        let ev = |s: &str| expr_eval_exact(s).unwrap().to_string();
        for (expr, want) in [
            ("1 + 2 * 3", "7"),
            ("(1 + 2) * 3", "9"),
            ("-2^2", "-4"),
            ("2^3^2", "512"),
            ("2^-2", "1/4"),
            ("0.1 + 0.2", "3/10"),
            ("1/3 + 1/6", "1/2"),
            ("5!", "120"),
            ("3(1+2) + 2(4)", "17"),
            ("min(3, 1, 2) + max(3, 1)", "4"),
            ("gcd(48, 36)", "12"),
            ("sqrt(144/25)", "12/5"),
            ("7 % 3", "1"),
        ] {
            assert_eq!(ev(expr), want, "{expr}");
        }
        let mut vars = HashMap::new();
        vars.insert("x".to_string(), Rational::int(3));
        assert_eq!(
            expr_eval_rational(&expr_parse("2x + 1").unwrap(), &vars).unwrap(),
            Rational::int(7)
        );
        for bad in [
            "1 +", "(1", "1/0", "sqrt(2)", "foo(1)", "x + 1", "2^0.5", "(-1)!", "1 2", "",
        ] {
            assert!(expr_eval_exact(bad).is_err(), "{bad}");
        }
        assert!((expr_eval_float("sqrt(2)^2").unwrap() - 2.0).abs() < 1e-12);
        assert!((expr_eval_float("sin(pi/2)").unwrap() - 1.0).abs() < 1e-12);
        assert!(expr_eval_float("ln(-1)").is_err() && expr_eval_float("1/0").is_err());
        assert!(expr_parse(&"(".repeat(500)).is_err());
    }
    #[test]
    fn bigint_arithmetic() {
        let b = |s: &str| BigInt::parse(s).unwrap();
        assert_eq!(b("0xFF").add(&b("1")).unwrap().to_string(), "256");
        assert_eq!(
            BigInt::from_i64(2).pow(100).unwrap().to_string(),
            "1267650600228229401496703205376"
        );
        let fact50 = (1..=50).fold(BigInt::one(), |a, i| a.mul(&BigInt::from_i64(i)).unwrap());
        assert_eq!(
            fact50.to_string(),
            "30414093201713378043612608166064768844377641568960512000000000000"
        );
        for seed in 1..20u64 {
            let a =
                BigInt::parse(&format!("-{}", seed as u128 * 12345678901234567890u128)).unwrap();
            let d = BigInt::from_i64((seed * 97 + 13) as i64);
            let (q, r) = a.divmod(&d).unwrap();
            assert_eq!(q.mul(&d).unwrap().add(&r).unwrap(), a);
            assert!(r.abs().cmp(&d.abs()) == Ordering::Less && r.signum() <= 0);
        }
        assert_eq!(b("-7").divmod(&b("3")).unwrap(), (b("-2"), b("-1")));
        assert_eq!(b("-7").mod_euclid(&b("3")).unwrap(), b("2"));
        assert_eq!(b("48").gcd(&b("36")).unwrap(), b("12"));
        assert_eq!(b("4").modpow(&b("13"), &b("497")).unwrap(), b("445"));
        assert_eq!(
            b("15241578750190521").isqrt().unwrap().to_string(),
            "123456789"
        );
        assert_eq!(
            b("15241578750190520").isqrt().unwrap().to_string(),
            "123456788"
        );
        assert_eq!(b("255").to_radix(16).unwrap(), "ff");
        assert_eq!(BigInt::parse_radix("zz", 36).unwrap().to_string(), "1295");
        assert_eq!(
            (b("-0").signum(), b("1_000_000").to_string()),
            (0, "1000000".to_string())
        );
        assert_eq!(b("12").shl(1).unwrap().shr(1), b("12"));
        assert_eq!(b("1").shl(64).unwrap().to_string(), "18446744073709551616");
        assert_eq!(b("-16").shr(2).to_string(), "-4");
        assert!(b("1").divmod(&b("0")).is_err() && BigInt::parse("12x").is_err());
        assert!(BigInt::from_i64(2).pow(100_000).is_err() && b("-1").isqrt().is_err());
    }
    #[test]
    fn proof7b_rational_and_isqrt_extremes() {
        let r = Rational::new(i128::MAX - 1, i128::MAX).unwrap();
        let s = r.to_decimal_string();
        assert!(s.starts_with("0.999"), "{s}");
        let r2 = Rational::new(1, i128::MAX).unwrap();
        assert!(r2.to_decimal_string().starts_with("0.000"));
        for v in [i128::MAX, i128::MAX - 1] {
            let out = expr_eval_exact(&format!("sqrt({v})"));
            assert!(out.is_err(), "{v}: {out:?}");
        }
        let sq = (1i128 << 63) * (1i128 << 63);
        assert!(expr_eval_exact(&format!("sqrt({sq})")).is_ok());
    }

    #[test]
    fn proof7b_prototext_deep_and_deep_drops() {
        let mut v = TextValue::Int(1);
        for _ in 0..100_000 {
            v = TextValue::List(vec![v]);
        }
        assert!(prototext_render(&[("f".into(), v)]).is_err());
        let big = TextValue::Str(vec![b'a'; MAX_LEAP20_OUTPUT + 1]);
        assert!(prototext_render(&[("f".into(), big)]).is_err());
        let mut m = MsgValue::Nil;
        for _ in 0..100_000 {
            m = MsgValue::Array(vec![m]);
        }
        drop(m);
        let mut e = Expr::Num(Rational::int(1));
        for _ in 0..100_000 {
            e = Expr::Neg(Box::new(e));
        }
        drop(e);
        let mut d = DerNode::null();
        for _ in 0..50_000 {
            d = DerNode::universal(16, DerContent::Constructed(vec![d]));
        }
        drop(d);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_rational_min_denominator_refused_not_wrapped() {
        assert!(Rational::new(1, i128::MIN).is_err());
        assert!(Rational::new(-1, i128::MIN).is_err());
        let r = Rational::new(2, i128::MIN).unwrap();
        assert_eq!((r.num, r.den), (-1, 1i128 << 126));
    }
    #[test]
    fn proof14_flat_expression_chain_evaluates() {
        let text = vec!["1"; 200].join("+");
        assert_eq!(expr_eval_exact(&text).unwrap().num, 200);
        assert_eq!(expr_eval_float(&text).unwrap(), 200.0);
        let text = vec!["2"; 100].join("*");
        assert!(expr_eval_float(&text).is_ok());
    }
}
