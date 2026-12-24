//! bzip2 encoder (own implementation, std only), the write
//! side core never had: `crabby-core` decodes bzip2 but
//! deliberately ships no encoder, so TAR.BZ2 creation lives
//! here in the archive app layer.
//!
//! Real compression, not stored blocks: RLE1 -> Burrows-Wheeler
//! -> move-to-front + RUNA/RUNB zero-run coding -> canonical
//! Huffman with 2-6 groups of 50 symbols, selectors refined
//! iteratively against per-group frequencies (the reference
//! encoder's shape). Block size follows the level digit
//! (100k-900k of RLE1 output per block). CRCs are the bzip2
//! MSB-first CRC-32, per block and combined, so any standard
//! decoder (and core's) verifies the stream.
//!
//! Honest limits: no randomised blocks (obsolete), Huffman
//! lengths capped at 20 like the format requires, and inputs
//! are already in memory (the create path's own caps apply).

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const EOS_MAGIC: u64 = 0x1772_4538_5090;
const GROUP_SIZE: usize = 50;
const MAX_SELECTORS: usize = 18002;

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
            k += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}
const CRC_TABLE: [u32; 256] = make_crc_table();

fn bz_crc(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = (crc << 8) ^ CRC_TABLE[(((crc >> 24) as u8) ^ b) as usize];
    }
    crc ^ 0xFFFF_FFFF
}

struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    nbits: u32,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            acc: 0,
            nbits: 0,
        }
    }
    fn bits(&mut self, n: u32, value: u64) {
        debug_assert!(n <= 32);
        self.acc = (self.acc << n) | (value & ((1u64 << n) - 1));
        self.nbits += n;
        while self.nbits >= 8 {
            self.nbits -= 8;
            self.out.push((self.acc >> self.nbits) as u8);
        }
        self.acc &= (1u64 << self.nbits) - 1;
    }
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push(((self.acc << (8 - self.nbits)) & 0xFF) as u8);
        }
        self.out
    }
}

/// RLE stage 1: a run of 4 identical bytes is followed by a
/// count byte (0-255 more copies).
fn rle1(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        let mut run = 1usize;
        while i + run < data.len() && data[i + run] == b {
            run += 1;
        }
        i += run;
        while run > 0 {
            let chunk = run.min(259);
            if chunk < 4 {
                out.extend(std::iter::repeat_n(b, chunk));
            } else {
                out.extend(std::iter::repeat_n(b, 4));
                out.push((chunk - 4) as u8);
            }
            run -= chunk;
        }
    }
    out
}

/// Burrows-Wheeler transform via suffix-array doubling with
/// counting sort. Returns (last column, primary index).
fn bwt(data: &[u8]) -> (Vec<u8>, usize) {
    let n = data.len();
    if n == 0 {
        return (Vec::new(), 0);
    }
    // Cyclic rotations: rank doubling over doubled ranks.
    let mut sa: Vec<usize> = (0..n).collect();
    let mut rank: Vec<usize> = data.iter().map(|&b| b as usize).collect();
    let mut tmp = vec![0usize; n];
    let mut k = 1usize;
    loop {
        let max_rank = rank.iter().max().copied().unwrap_or(0) + 1;
        // Counting sort by second key, then first key.
        for pass in 0..2 {
            let key = |i: usize, rank: &[usize]| -> usize {
                if pass == 0 {
                    rank[(i + k) % n] + 1
                } else {
                    rank[i] + 1
                }
            };
            let mut count = vec![0usize; max_rank + 1];
            for &i in &sa {
                count[key(i, &rank)] += 1;
            }
            let mut sum = 0usize;
            for c in count.iter_mut() {
                let t = *c;
                *c = sum;
                sum += t;
            }
            let mut next = vec![0usize; n];
            for &i in &sa {
                let kk = key(i, &rank);
                next[count[kk]] = i;
                count[kk] += 1;
            }
            sa = next;
        }
        tmp[sa[0]] = 0;
        let mut r = 0usize;
        for w in 1..n {
            let (a, b) = (sa[w - 1], sa[w]);
            if rank[a] != rank[b] || rank[(a + k) % n] != rank[(b + k) % n] {
                r += 1;
            }
            tmp[b] = r;
        }
        rank.copy_from_slice(&tmp);
        if r == n - 1 || k >= n {
            break;
        }
        k *= 2;
    }
    let mut last = Vec::with_capacity(n);
    let mut primary = 0usize;
    for (idx, &start) in sa.iter().enumerate() {
        if start == 0 {
            primary = idx;
        }
        last.push(data[(start + n - 1) % n]);
    }
    (last, primary)
}

/// MTF + RUNA/RUNB coding over the BWT last column. Symbols:
/// 0/1 = RUNA/RUNB, 2..=n_in_use = MTF index + 1, and
/// n_in_use + 1 = end of block.
fn mtf_symbols(last: &[u8], used: &[u8]) -> Vec<u16> {
    let mut mtf: Vec<u8> = used.to_vec();
    let mut out = Vec::with_capacity(last.len() + 1);
    let mut zero_run = 0usize;
    let flush_run = |out: &mut Vec<u16>, run: &mut usize| {
        // RUNA/RUNB: decoder sums (sym + 1) * 2^i, so emit
        // least-significant first: digit 1 (RUNA) for odd,
        // 2 (RUNB) for even, then recurse on (run - digit) / 2.
        let mut v = *run;
        while v > 0 {
            if v % 2 == 1 {
                out.push(0); // RUNA = 1
                v = (v - 1) / 2;
            } else {
                out.push(1); // RUNB = 2
                v = (v - 2) / 2;
            }
        }
        *run = 0;
    };
    for &b in last {
        let idx = mtf.iter().position(|&m| m == b).expect("used byte");
        if idx == 0 {
            zero_run += 1;
        } else {
            if zero_run > 0 {
                flush_run(&mut out, &mut zero_run);
            }
            out.push((idx + 1) as u16);
            mtf.remove(idx);
            mtf.insert(0, b);
        }
    }
    if zero_run > 0 {
        flush_run(&mut out, &mut zero_run);
    }
    out.push((used.len() + 1) as u16);
    out
}

/// Length-limited canonical Huffman code lengths (max 20)
/// from symbol frequencies. Zero-frequency symbols still get
/// a length (the format codes every alphabet symbol).
fn huffman_lengths(freq: &[u64]) -> Vec<u8> {
    // Package-merge: exact length-limited Huffman lengths
    // (complete code, Kraft sum exactly 1) for the 20-bit
    // cap. The earlier clamp+repair could stop at Kraft
    // 2^20 - 1 on Fibonacci-shaped frequencies, emitting
    // an incomplete code stricter decoders reject.
    let n = freq.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![1];
    }
    // Items are (weight, symbol counts). Package the two
    // lightest, merge back, repeat for each of 20 levels;
    // a symbol's length is how many selected packages
    // contain it.
    #[derive(Clone)]
    struct Item {
        weight: u128,
        counts: Vec<u32>,
    }
    let leaves: Vec<Item> = freq
        .iter()
        .enumerate()
        .map(|(symbol, &f)| {
            let mut counts = vec![0u32; n];
            counts[symbol] = 1;
            Item {
                weight: f.max(1) as u128,
                counts,
            }
        })
        .collect();
    let mut list: Vec<Item> = leaves.clone();
    list.sort_by_key(|item| item.weight);
    for _ in 1..20 {
        let mut packaged: Vec<Item> = Vec::with_capacity(list.len() / 2);
        let mut i = 0;
        while i + 1 < list.len() {
            let mut counts = list[i].counts.clone();
            for (dst, src) in counts.iter_mut().zip(&list[i + 1].counts) {
                *dst += src;
            }
            packaged.push(Item {
                weight: list[i].weight + list[i + 1].weight,
                counts,
            });
            i += 2;
        }
        // Merge packages with the leaves, lightest first.
        let mut merged: Vec<Item> = Vec::with_capacity(leaves.len() + packaged.len());
        let mut sorted_leaves = leaves.clone();
        sorted_leaves.sort_by_key(|item| item.weight);
        let (mut a, mut b) = (0, 0);
        while a < sorted_leaves.len() || b < packaged.len() {
            if b >= packaged.len()
                || (a < sorted_leaves.len() && sorted_leaves[a].weight <= packaged[b].weight)
            {
                merged.push(sorted_leaves[a].clone());
                a += 1;
            } else {
                merged.push(packaged[b].clone());
                b += 1;
            }
        }
        list = merged;
    }
    let mut lengths = vec![0u8; n];
    for item in list.iter().take(2 * n - 2) {
        for (symbol, &count) in item.counts.iter().enumerate() {
            lengths[symbol] += count as u8;
        }
    }
    lengths
}

fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut bl_count = [0u32; 21];
    for &l in lengths {
        bl_count[l as usize] += 1;
    }
    let mut next_code = [0u32; 21];
    let mut code = 0u32;
    for bits in 1..=20usize {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
    }
    lengths
        .iter()
        .map(|&l| {
            let c = next_code[l as usize];
            next_code[l as usize] += 1;
            (c, l)
        })
        .collect()
}

/// Encode one block (RLE1 output slice) into the bit stream.
/// Returns the block CRC over the *original* bytes the block
/// covers, which the caller supplies.
fn encode_block(w: &mut BitWriter, rle: &[u8], block_crc: u32) {
    let mut in_use = [false; 256];
    for &b in rle {
        in_use[b as usize] = true;
    }
    let used: Vec<u8> = (0..=255u8).filter(|b| in_use[*b as usize]).collect();
    let (last, primary) = bwt(rle);
    let symbols = mtf_symbols(&last, &used);
    let alpha = used.len() + 2;

    let n_groups = match symbols.len() {
        0..=200 => 2,
        201..=600 => 3,
        601..=1200 => 4,
        1201..=2400 => 5,
        _ => 6,
    };
    let n_selectors = symbols.len().div_ceil(GROUP_SIZE).min(MAX_SELECTORS);

    // Iterative refinement: start from overall frequencies,
    // assign each 50-symbol chunk to its cheapest group,
    // recompute group lengths, repeat.
    let mut group_lengths: Vec<Vec<u8>> = (0..n_groups)
        .map(|_| {
            let mut freq = vec![0u64; alpha];
            for &s in &symbols {
                freq[s as usize] += 1;
            }
            huffman_lengths(&freq)
        })
        .collect();
    let mut selectors = vec![0usize; n_selectors];
    for _ in 0..4 {
        for (chunk, sel) in selectors.iter_mut().enumerate() {
            let part = &symbols[chunk * GROUP_SIZE..((chunk + 1) * GROUP_SIZE).min(symbols.len())];
            let mut best = (usize::MAX, 0usize);
            for (g, lengths) in group_lengths.iter().enumerate() {
                let cost: usize = part.iter().map(|&s| lengths[s as usize] as usize).sum();
                if cost < best.0 {
                    best = (cost, g);
                }
            }
            *sel = best.1;
        }
        let mut freqs = vec![vec![0u64; alpha]; n_groups];
        for (chunk, &g) in selectors.iter().enumerate() {
            for &s in &symbols[chunk * GROUP_SIZE..((chunk + 1) * GROUP_SIZE).min(symbols.len())] {
                freqs[g][s as usize] += 1;
            }
        }
        for g in 0..n_groups {
            if freqs[g].iter().any(|&f| f > 0) {
                group_lengths[g] = huffman_lengths(&freqs[g]);
            }
        }
    }
    let group_codes: Vec<Vec<(u32, u8)>> =
        group_lengths.iter().map(|l| canonical_codes(l)).collect();

    w.bits(24, (BLOCK_MAGIC >> 24) as u64);
    w.bits(24, (BLOCK_MAGIC & 0xFF_FFFF) as u64);
    w.bits(32, block_crc as u64);
    w.bits(1, 0); // not randomised
    w.bits(24, primary as u64);
    // Symbol map: 16 group bits, then 16 bits per used group.
    for g in 0..16 {
        w.bits(1, u64::from((0..16).any(|i| in_use[g * 16 + i])));
    }
    for g in 0..16 {
        if (0..16).any(|i| in_use[g * 16 + i]) {
            for i in 0..16 {
                w.bits(1, u64::from(in_use[g * 16 + i]));
            }
        }
    }
    w.bits(3, n_groups as u64);
    w.bits(15, n_selectors as u64);
    // Selectors as unary MTF indices.
    let mut mtf: Vec<usize> = (0..n_groups).collect();
    for &sel in &selectors {
        let idx = mtf.iter().position(|&g| g == sel).expect("group");
        for _ in 0..idx {
            w.bits(1, 1);
        }
        w.bits(1, 0);
        mtf.remove(idx);
        mtf.insert(0, sel);
    }
    // Per-group code lengths: 5-bit start, delta bits.
    for lengths in &group_lengths {
        let mut cur = lengths[0] as i32;
        w.bits(5, cur as u64);
        for &l in lengths {
            while cur < l as i32 {
                w.bits(2, 0b10); // delta +1: continue bit, then 0
                cur += 1;
            }
            while cur > l as i32 {
                w.bits(2, 0b11); // delta -1: continue bit, then 1
                cur -= 1;
            }
            w.bits(1, 0);
        }
    }
    for (i, &s) in symbols.iter().enumerate() {
        let g = selectors[(i / GROUP_SIZE).min(n_selectors - 1)];
        let (code, len) = group_codes[g][s as usize];
        w.bits(len as u32, code as u64);
    }
}

/// Compress `data` as a bzip2 stream. `level` 1-9 sets the
/// block size (100k-900k), like the reference tool.
pub fn encode_bzip2(data: &[u8], level: u8) -> Vec<u8> {
    let level = level.clamp(1, 9);
    let mut w = BitWriter::new();
    // Header is byte-aligned plain text.
    w.out.extend_from_slice(b"BZh");
    w.out.push(b'0' + level);
    let block_cap = level as usize * 100_000;
    let mut combined_crc = 0u32;
    // Split the *original* data so each block's RLE1 output
    // fits the block cap; block CRC covers original bytes.
    let mut offset = 0usize;
    while offset < data.len() {
        // Grow the slice until its RLE1 form would overflow.
        let mut take = (data.len() - offset).min(block_cap);
        let mut rle = rle1(&data[offset..offset + take]);
        while rle.len() > block_cap && take > 1 {
            take = take * block_cap / rle.len().max(1);
            take = take.max(1);
            rle = rle1(&data[offset..offset + take]);
        }
        let crc = bz_crc(&data[offset..offset + take]);
        combined_crc = ((combined_crc << 1) | (combined_crc >> 31)) ^ crc;
        encode_block(&mut w, &rle, crc);
        offset += take;
    }
    w.bits(24, (EOS_MAGIC >> 24) as u64);
    w.bits(24, (EOS_MAGIC & 0xFF_FFFF) as u64);
    w.bits(32, combined_crc as u64);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(data: &[u8], level: u8) {
        let encoded = encode_bzip2(data, level);
        assert!(crabby_core::bzip2::is_bzip2(&encoded));
        let decoded = crabby_core::bzip2::decode_bzip2(&encoded).expect("decode own stream");
        assert_eq!(decoded, data, "level {level}, {} bytes", data.len());
    }

    #[test]
    fn empty_and_tiny() {
        round_trip(b"", 9);
        round_trip(b"a", 1);
        round_trip(b"aaaa", 9);
        round_trip(b"banana banana banana", 6);
    }

    #[test]
    fn runs_and_text_compress() {
        let runs = vec![b'x'; 100_000];
        round_trip(&runs, 9);
        assert!(encode_bzip2(&runs, 9).len() < 200);
        let text: Vec<u8> = (0..50_000)
            .map(|i| b"the quick brown fox jumps over the lazy dog. "[i % 45])
            .collect();
        round_trip(&text, 9);
        assert!(encode_bzip2(&text, 9).len() < text.len() / 4);
    }

    #[test]
    fn all_bytes_and_pseudo_random() {
        let all: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
        round_trip(&all, 9);
        let mut state = 0x1234_5678u32;
        let rand: Vec<u8> = (0..120_000)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        round_trip(&rand, 1);
        round_trip(&rand, 9);
    }

    #[test]
    fn multi_block_small_level() {
        let data: Vec<u8> = (0..250_000u32).map(|i| (i % 251) as u8).collect();
        round_trip(&data, 1);
    }

    #[test]
    fn proof14_huffman_lengths_complete_code() {
        // Fibonacci frequencies force depth past the
        // 20-bit cap; clamp+repair stopped at Kraft sum
        // 2^20 - 1, an incomplete Huffman code stricter
        // decoders reject.
        let mut freq = vec![1u64, 1];
        while freq.len() < 23 {
            let n = freq.len();
            freq.push(freq[n - 1] + freq[n - 2]);
        }
        let lengths = huffman_lengths(&freq);
        assert!(lengths.iter().all(|&l| (1..=20).contains(&l)));
        let kraft: u64 = lengths.iter().map(|&l| 1u64 << (20 - l)).sum();
        assert_eq!(kraft, 1u64 << 20, "incomplete Huffman code: {lengths:?}");
    }
}
