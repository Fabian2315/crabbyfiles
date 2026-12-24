//! Shared PNG encoder for the Crabby suite: headless screenshot
//! QA (`--render`) and real image export (Crabby Paint).
//! Zero dependencies: per-row filter choice plus a fixed-Huffman
//! DEFLATE stream (RFC 1951) with greedy LZ77 matching. This is
//! the compressed encoder formerly in Crabby Browser/Calendar,
//! generalized to RGBA; it replaces the stored-DEFLATE copies in
//! Calculator/Clock/Clipboard/Paint/Notes. Decoded pixels are
//! identical; encoded bytes are smaller.

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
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
    fn bits(&mut self, value: u32, n: u32) {
        self.acc |= value << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }
    /// Huffman codes go out most-significant-bit first.
    fn code(&mut self, code: u32, n: u32) {
        self.bits(code.reverse_bits() >> (32 - n), n);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
        self.out
    }
}

fn lit_code(sym: u16) -> (u32, u32) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xc0 + (sym as u32 - 280), 8),
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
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

fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.bits(1, 1); // BFINAL
    w.bits(0b01, 2); // BTYPE = fixed Huffman

    // Hash chains over 3-byte sequences for LZ77 matches.
    const HASH_BITS: u32 = 15;
    let hash = |i: usize| -> usize {
        let v = (data[i] as u32) << 16 | (data[i + 1] as u32) << 8 | data[i + 2] as u32;
        ((v.wrapping_mul(0x9e37_79b1)) >> (32 - HASH_BITS)) as usize
    };
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; data.len()];

    let emit_literal = |w: &mut BitWriter, b: u8| {
        let (code, n) = lit_code(b as u16);
        w.code(code, n);
    };

    let mut i = 0;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= data.len() {
            let h = hash(i);
            let mut cand = head[h];
            let mut tries = 0;
            while cand != usize::MAX && i - cand <= 32768 && tries < 32 {
                let max_len = (data.len() - i).min(258);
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
                cand = prev[cand];
                tries += 1;
            }
            prev[i] = head[h];
            head[h] = i;
        }
        if best_len >= 3 {
            let sym = (0..29)
                .rev()
                .find(|&s| (LEN_BASE[s] as usize) <= best_len)
                .unwrap_or(0);
            let (code, n) = lit_code(257 + sym as u16);
            w.code(code, n);
            if LEN_EXTRA[sym] > 0 {
                w.bits((best_len - LEN_BASE[sym] as usize) as u32, LEN_EXTRA[sym]);
            }
            let dsym = (0..30)
                .rev()
                .find(|&s| (DIST_BASE[s] as usize) <= best_dist)
                .unwrap_or(0);
            w.code(dsym as u32, 5);
            if DIST_EXTRA[dsym] > 0 {
                w.bits(
                    (best_dist - DIST_BASE[dsym] as usize) as u32,
                    DIST_EXTRA[dsym],
                );
            }
            // Index the positions we skip over.
            let end = (i + best_len).min(data.len().saturating_sub(2));
            let mut j = i + 1;
            while j < end {
                let h = hash(j);
                prev[j] = head[h];
                head[h] = j;
                j += 1;
            }
            i += best_len;
        } else {
            emit_literal(&mut w, data[i]);
            i += 1;
        }
    }
    let (code, n) = lit_code(256);
    w.code(code, n);
    w.finish()
}

fn encode(pixels: &[u32], width: u32, height: u32, bpp: usize, color_type: u8) -> Vec<u8> {
    // Zero or over-cap geometry has no valid PNG encoding:
    // return empty (callers already treat empty as no image)
    // instead of emitting an IHDR no decoder may accept, or
    // overflowing the raw-buffer size math.
    if width == 0
        || height == 0
        || u64::from(width) * u64::from(height) > 100_000_000
        // Exact pixel count only: padding a truncated buffer
        // with invented pixels (or dropping surplus ones)
        // exports a valid-looking image of the wrong content.
        || pixels.len() as u64 != u64::from(width) * u64::from(height)
    {
        return Vec::new();
    }
    let (w, h) = (width as usize, height as usize);
    let stride = w * bpp;
    let mut raw = Vec::with_capacity(h * (1 + stride));
    let mut prev_row = vec![0u8; stride];
    for y in 0..h {
        let mut row = vec![0u8; stride];
        for x in 0..w {
            let px = pixels[y * w + x];
            row[x * bpp] = ((px >> 16) & 0xff) as u8;
            row[x * bpp + 1] = ((px >> 8) & 0xff) as u8;
            row[x * bpp + 2] = (px & 0xff) as u8;
            if bpp == 4 {
                row[x * bpp + 3] = ((px >> 24) & 0xff) as u8;
            }
        }
        let cost = |f: &[u8]| {
            f.iter()
                .map(|b| (*b as i8).unsigned_abs() as u32)
                .sum::<u32>()
        };
        let sub: Vec<u8> = (0..stride)
            .map(|i| row[i].wrapping_sub(if i >= bpp { row[i - bpp] } else { 0 }))
            .collect();
        let up: Vec<u8> = (0..stride)
            .map(|i| row[i].wrapping_sub(prev_row[i]))
            .collect();
        let (kind, data) = [(0u8, &row), (1, &sub), (2, &up)]
            .into_iter()
            .min_by_key(|(_, f)| cost(f))
            .unwrap();
        raw.push(kind);
        raw.extend_from_slice(data);
        prev_row = row;
    }
    let mut zlib = vec![0x78, 0x9c];
    zlib.extend_from_slice(&deflate_fixed(&raw));
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, color_type, 0, 0, 0]);
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &zlib);
    chunk(&mut png, b"IEND", &[]);
    png
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    encode(pixels, width, height, 3, 2)
}

/// Encode an ARGB pixel buffer as an RGBA PNG (alpha preserved).
pub fn encode_png_rgba(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    encode(pixels, width, height, 4, 6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_signature_ihdr_and_compression() {
        let px = vec![0xff12_3456u32; 400 * 300];
        let png = encode_png_argb(&px, 400, 300);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 400);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 300);
        // A flat image must compress far below raw size.
        assert!(png.len() < 400 * 300, "png was {} bytes", png.len());
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    }

    #[test]
    fn png_roundtrips_pixel_exact_rgb_and_rgba() {
        // The render crate's own decoder is the independent check.
        let (w, h) = (64u32, 48u32);
        let mut px = Vec::new();
        for y in 0..h {
            for x in 0..w {
                px.push(0xff00_0000 | (x * 4) << 16 | (y * 5) << 8 | ((x + y) * 2));
            }
        }
        let img = render::decode_image(&encode_png_argb(&px, w, h)).expect("decode rgb");
        assert_eq!((img.width, img.height), (w, h));
        assert_eq!(img.pixels, px);
        let img = render::decode_image(&encode_png_rgba(&px, w, h)).expect("decode rgba");
        assert_eq!(img.pixels, px);
    }

    #[test]
    fn png_roundtrips_incompressible_noise_and_tiny() {
        // Deterministic xorshift noise: exercises literal-heavy
        // DEFLATE paths a flat/gradient image never hits.
        let (w, h) = (173u32, 131u32);
        let mut state = 0x9e37_79b9u32;
        let px: Vec<u32> = (0..w * h)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                0xff00_0000 | (state & 0x00ff_ffff)
            })
            .collect();
        let img = render::decode_image(&encode_png_argb(&px, w, h)).expect("decode noise");
        assert_eq!(img.pixels, px);
        let img = render::decode_image(&encode_png_rgba(&[0x8012_3456], 1, 1)).expect("1x1");
        assert_eq!(img.pixels, vec![0x8012_3456]);
    }

    #[test]
    fn proof42_zero_and_huge_geometry_encode_empty() {
        assert!(encode_png_argb(&[], 0, 10).is_empty());
        assert!(encode_png_rgba(&[0], 10, 0).is_empty());
        assert!(encode_png_argb(&[], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[], 20_000, 20_000).is_empty());
    }

    #[test]
    fn proof61_pixel_count_must_match_geometry() {
        // A truncated framebuffer must not export as a valid
        // full-size image padded with invented black/clear
        // pixels, and surplus pixels must not be silently
        // dropped: both mean caller geometry is wrong.
        assert!(encode_png_argb(&[0xff11_2233], 2, 1).is_empty());
        assert!(encode_png_argb(&[0xff11_2233, 0xff44_5566, 0], 2, 1).is_empty());
        assert!(encode_png_rgba(&[0xff11_2233], 1, 2).is_empty());
        assert!(encode_png_rgba(&[0xff11_2233, 0xff44_5566, 0], 1, 2).is_empty());
        assert!(!encode_png_argb(&[0xff11_2233, 0xff44_5566], 2, 1).is_empty());
    }
}
