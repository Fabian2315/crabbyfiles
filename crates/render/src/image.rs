//! Image decoding from public specifications, std only: PNG (with our own
//! DEFLATE/inflate implementation), BMP, and PPM/PGM. Decoded pixels are
//! ARGB8888 `u32`s matching the framebuffer. Includes bilinear scaling for
//! thumbnails.

use std::fmt;

/// A decoded image: `width * height` ARGB8888 pixels, row-major.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl Image {
    /// Construct, normalising storage to exactly `width*height`
    /// (truncating extras, zero-padding short buffers, and
    /// collapsing over-cap geometry to empty). Fields are public,
    /// so every reader below also guards against a hand-built
    /// inconsistent image instead of panicking.
    pub fn new(width: u32, height: u32, mut pixels: Vec<u32>) -> Image {
        let count = u64::from(width) * u64::from(height);
        if count == 0 || count > MAX_PIXELS {
            return Image {
                width: 0,
                height: 0,
                pixels: Vec::new(),
            };
        }
        pixels.truncate(count as usize);
        if pixels.len() < count as usize {
            // try_reserve first: padding a short buffer to the
            // 100M cap must degrade to empty, not abort on OOM.
            if pixels
                .try_reserve_exact(count as usize - pixels.len())
                .is_err()
            {
                return Image {
                    width: 0,
                    height: 0,
                    pixels: Vec::new(),
                };
            }
            pixels.resize(count as usize, 0);
        }
        Image {
            width,
            height,
            pixels,
        }
    }

    /// Storage for a transform output, or None when geometry is
    /// over cap (hand-built inconsistent image with huge pub-field
    /// geometry and tiny storage must not loop/allocate by it).
    fn transform_storage(&self) -> Option<Vec<u32>> {
        let count = u64::from(self.width) * u64::from(self.height);
        if self.is_empty() || count > MAX_PIXELS {
            return None;
        }
        let mut out = Vec::new();
        out.try_reserve_exact(count as usize).ok()?;
        Some(out)
    }

    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0 || self.pixels.is_empty()
    }

    /// True when storage exactly matches geometry and is in cap.
    pub fn is_consistent(&self) -> bool {
        // Exactly one zero dimension is incoherent geometry,
        // not an empty image: 0 * N == 0 storage must not
        // false-ready it. Only 0x0 (or both positive) counts.
        (self.width == 0) == (self.height == 0)
            && u64::from(self.width) * u64::from(self.height) == self.pixels.len() as u64
            && (self.pixels.len() as u64) <= MAX_PIXELS
    }

    /// Pixel at (x, y); out-of-bounds / inconsistent storage
    /// reads as transparent instead of panicking.
    pub fn pixel(&self, x: u32, y: u32) -> u32 {
        if x >= self.width || y >= self.height {
            return 0;
        }
        let i = u64::from(y) * u64::from(self.width) + u64::from(x);
        self.pixels.get(i as usize).copied().unwrap_or(0)
    }

    /// Crop to a rect, clipped to the image. Empty when the
    /// rect does not intersect.
    pub fn crop(&self, x: u32, y: u32, width: u32, height: u32) -> Image {
        if self.is_empty() || width == 0 || height == 0 || x >= self.width || y >= self.height {
            return Image::new(0, 0, Vec::new());
        }
        let w = width.min(self.width - x);
        let h = height.min(self.height - y);
        if u64::from(w) * u64::from(h) > MAX_PIXELS {
            return Image::new(0, 0, Vec::new());
        }
        let mut out = Vec::new();
        if out
            .try_reserve_exact((u64::from(w) * u64::from(h)) as usize)
            .is_err()
        {
            return Image::new(0, 0, Vec::new());
        }
        for row in 0..h {
            for col in 0..w {
                out.push(self.pixel(x + col, y + row));
            }
        }
        Image::new(w, h, out)
    }

    pub fn flip_horizontal(&self) -> Image {
        let Some(mut out) = self.transform_storage() else {
            return Image::new(0, 0, Vec::new());
        };
        for y in 0..self.height {
            for x in (0..self.width).rev() {
                out.push(self.pixel(x, y));
            }
        }
        Image::new(self.width, self.height, out)
    }

    pub fn flip_vertical(&self) -> Image {
        let Some(mut out) = self.transform_storage() else {
            return Image::new(0, 0, Vec::new());
        };
        for y in (0..self.height).rev() {
            for x in 0..self.width {
                out.push(self.pixel(x, y));
            }
        }
        Image::new(self.width, self.height, out)
    }

    /// Rotate 90 degrees clockwise (EXIF-orientation preview fix).
    pub fn rotate90_cw(&self) -> Image {
        let Some(mut out) = self.transform_storage() else {
            return Image::new(0, 0, Vec::new());
        };
        for x in 0..self.width {
            for y in (0..self.height).rev() {
                out.push(self.pixel(x, y));
            }
        }
        Image::new(self.height, self.width, out)
    }

    /// Bilinear scale to exactly `width` x `height`.
    pub fn scale_bilinear(&self, width: u32, height: u32) -> Image {
        if width == 0
            || height == 0
            || self.is_empty()
            || u64::from(width) * u64::from(height) > MAX_PIXELS
        {
            return Image::new(0, 0, Vec::new());
        }
        let mut out = Vec::new();
        if out
            .try_reserve_exact((u64::from(width) * u64::from(height)) as usize)
            .is_err()
        {
            return Image::new(0, 0, Vec::new());
        }
        let x_ratio = self.width as f32 / width as f32;
        let y_ratio = self.height as f32 / height as f32;
        for dy in 0..height {
            let sy = (dy as f32 + 0.5) * y_ratio - 0.5;
            let y0 = sy.floor().max(0.0) as u32;
            let y1 = (y0 + 1).min(self.height - 1);
            let fy = (sy - y0 as f32).clamp(0.0, 1.0);
            for dx in 0..width {
                let sx = (dx as f32 + 0.5) * x_ratio - 0.5;
                let x0 = sx.floor().max(0.0) as u32;
                let x1 = (x0 + 1).min(self.width - 1);
                let fx = (sx - x0 as f32).clamp(0.0, 1.0);
                let c00 = self.pixel(x0, y0);
                let c10 = self.pixel(x1, y0);
                let c01 = self.pixel(x0, y1);
                let c11 = self.pixel(x1, y1);
                let mut result = 0u32;
                for shift in [24, 16, 8, 0] {
                    let v00 = ((c00 >> shift) & 0xff) as f32;
                    let v10 = ((c10 >> shift) & 0xff) as f32;
                    let v01 = ((c01 >> shift) & 0xff) as f32;
                    let v11 = ((c11 >> shift) & 0xff) as f32;
                    let top = v00 + (v10 - v00) * fx;
                    let bottom = v01 + (v11 - v01) * fx;
                    let v = (top + (bottom - top) * fy).round().clamp(0.0, 255.0) as u32;
                    result |= v << shift;
                }
                out.push(result);
            }
        }
        Image::new(width, height, out)
    }

    /// Scale down (never up) to fit within `max_width` x `max_height`,
    /// preserving aspect ratio. This is the thumbnail operation.
    pub fn thumbnail(&self, max_width: u32, max_height: u32) -> Image {
        if max_width == 0 || max_height == 0 || self.is_empty() {
            return Image::new(0, 0, Vec::new());
        }
        if self.width <= max_width && self.height <= max_height {
            // Normalise hand-built inconsistent storage instead of
            // propagating it; over-cap geometry collapses to empty.
            return if self.is_consistent() {
                self.clone()
            } else {
                Image::new(self.width, self.height, self.pixels.clone())
            };
        }
        let scale =
            (max_width as f32 / self.width as f32).min(max_height as f32 / self.height as f32);
        let w = ((self.width as f32 * scale).round() as u32).max(1);
        let h = ((self.height as f32 * scale).round() as u32).max(1);
        self.scale_bilinear(w, h)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImageError {
    Unsupported(&'static str),
    Corrupt(&'static str),
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImageError::Unsupported(m) => write!(f, "unsupported image: {m}"),
            ImageError::Corrupt(m) => write!(f, "corrupt image: {m}"),
        }
    }
}
impl std::error::Error for ImageError {}

type Result<T> = std::result::Result<T, ImageError>;

/// Pixel cap shared by the still-image decoders in this module,
/// aligned with WebP/QOI/TGA (100M). Checked with u64 math from
/// header geometry BEFORE any allocation sized by that geometry,
/// so a small crafted header cannot force a huge allocation.
/// Note a file-size cap alone would not stop such headers.
pub const MAX_PIXELS: u64 = 100_000_000;

fn check_pixel_cap(what: &'static str, width: u32, height: u32) -> Result<usize> {
    let pixels = width as u64 * height as u64;
    if pixels > MAX_PIXELS {
        return Err(ImageError::Unsupported(what));
    }
    Ok(pixels as usize)
}

/// Decode by sniffing the format (PNG, JPEG, GIF, WebP, BMP,
/// PPM/PGM, SVG subset -- see [`crate::svg`]).
pub fn decode_image(data: &[u8]) -> Result<Image> {
    if data.starts_with(&[0xFF, 0xD8]) {
        crate::jpeg::decode_jpeg(data)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        decode_png(data)
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        crate::gif::decode_gif(data)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        crate::webp::decode_webp(data)
    } else if crate::pdf::is_pdf(data) {
        // First page, bounded so previews stay cheap.
        crate::pdf::render_pdf_first_page(data, 1200, 1600)
    } else if crate::svg::is_svg(data) {
        crate::svg::decode_svg(data)
    } else if data.starts_with(b"BM") {
        decode_bmp(data)
    } else if data.len() >= 2 && data[0] == b'P' && (b'1'..=b'6').contains(&data[1]) {
        decode_ppm(data)
    } else {
        Err(ImageError::Unsupported("unknown image format"))
    }
}

fn argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}

// ------------------------------------------------------------------ inflate
//
// DEFLATE (RFC 1951) + zlib wrapper (RFC 1950), implemented here because
// render cannot depend on other workspace crates for compression.

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_len: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_len: 0,
        }
    }
    fn bits(&mut self, count: u32) -> Result<u32> {
        while self.bit_len < count {
            if self.pos >= self.data.len() {
                return Err(ImageError::Corrupt("deflate stream truncated"));
            }
            self.bit_buf |= (self.data[self.pos] as u32) << self.bit_len;
            self.pos += 1;
            self.bit_len += 8;
        }
        let value = self.bit_buf & ((1u32 << count) - 1);
        self.bit_buf >>= count;
        self.bit_len -= count;
        Ok(value)
    }
    fn align_byte(&mut self) -> Result<()> {
        let drop = self.bit_len % 8;
        // Padding bits to the byte boundary must be zero; nonzero
        // bits are a hidden payload, not alignment.
        if drop > 0 && self.bit_buf & ((1u32 << drop) - 1) != 0 {
            return Err(ImageError::Corrupt("deflate nonzero padding bits"));
        }
        self.bit_buf >>= drop;
        self.bit_len -= drop;
        Ok(())
    }
}

struct Huffman {
    // Canonical codes sorted; decode by walking lengths.
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman> {
        Self::new_inner(lengths, false)
    }

    /// Fixed distance table (30 codes of 5 bits) is incomplete
    /// by construction in RFC 1951; only that table may pass
    /// `allow_incomplete`.
    fn new_inner(lengths: &[u8], allow_incomplete: bool) -> Result<Huffman> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(ImageError::Corrupt("huffman code too long"));
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        // Check over-subscription.
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(ImageError::Corrupt("over-subscribed huffman code"));
            }
        }
        if left > 0 && !allow_incomplete {
            // Incomplete codes refuse, except the two forms
            // RFC 1951 permits: no codes at all (all-literal
            // data, distance table only) and a single 1-bit code.
            let total: u32 = counts[1..].iter().map(|&c| u32::from(c)).sum();
            if total != 0 && !(total == 1 && counts[1] == 1) {
                return Err(ImageError::Corrupt("incomplete huffman code"));
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= reader.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ImageError::Corrupt("invalid huffman code"))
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
    reader: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    max_out: usize,
    window: usize,
) -> Result<()> {
    loop {
        let symbol = lit.decode(reader)?;
        match symbol {
            0..=255 => {
                if out.len() >= max_out {
                    return Err(ImageError::Corrupt("inflated data exceeds limit"));
                }
                out.push(symbol as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let idx = (symbol - 257) as usize;
                let length = LENGTH_BASE[idx] as usize + reader.bits(LENGTH_EXTRA[idx])? as usize;
                let dist_symbol = dist.decode(reader)? as usize;
                if dist_symbol >= 30 {
                    return Err(ImageError::Corrupt("invalid distance symbol"));
                }
                let distance = DIST_BASE[dist_symbol] as usize
                    + reader.bits(DIST_EXTRA[dist_symbol])? as usize;
                if distance > window {
                    return Err(ImageError::Corrupt(
                        "deflate distance beyond declared window",
                    ));
                }
                if distance > out.len() {
                    return Err(ImageError::Corrupt("distance too far back"));
                }
                if out.len() + length > max_out {
                    return Err(ImageError::Corrupt("inflated data exceeds limit"));
                }
                let start = out.len() - distance;
                for i in 0..length {
                    let byte = out[start + i];
                    out.push(byte);
                }
            }
            _ => return Err(ImageError::Corrupt("invalid literal/length symbol")),
        }
    }
}

/// Inflate a zlib stream (RFC 1950 wrapper around DEFLATE).
pub fn inflate_zlib(data: &[u8]) -> Result<Vec<u8>> {
    inflate_zlib_limited(data, usize::MAX)
}

/// Inflate a zlib stream, failing instead of allocating past
/// `max_out` bytes. For payloads whose expanded size is known
/// in advance (PNG scanlines, kitty `o=z` raw pixels) this is
/// the decompression-bomb bound: a small hostile stream must
/// not expand without limit.
pub fn inflate_zlib_limited(data: &[u8], max_out: usize) -> Result<Vec<u8>> {
    inflate_zlib_inner(data, max_out, false)
}

/// PNG IDAT payloads are complete zlib streams: the Adler32
/// trailer must be present, exact, and match.
fn inflate_zlib_strict(data: &[u8], max_out: usize) -> Result<Vec<u8>> {
    inflate_zlib_inner(data, max_out, true)
}

fn inflate_zlib_inner(data: &[u8], max_out: usize, strict_adler: bool) -> Result<Vec<u8>> {
    if data.len() < 2 {
        return Err(ImageError::Corrupt("zlib stream too short"));
    }
    let cmf = data[0];
    let flg = data[1];
    // CINFO (high nibble) above 7 claims a window larger than
    // DEFLATE's 32K maximum and is invalid (RFC 1950).
    if (cmf as u16 * 256 + flg as u16) % 31 != 0 || cmf & 0x0f != 8 || cmf >> 4 > 7 {
        return Err(ImageError::Corrupt("bad zlib header"));
    }
    if flg & 0x20 != 0 {
        return Err(ImageError::Unsupported("preset dictionary"));
    }
    let window = 1usize << (u32::from(cmf >> 4) + 8);
    let mut reader = BitReader::new(&data[2..]);
    let mut out = Vec::new();
    loop {
        let final_block = reader.bits(1)? == 1;
        let block_type = reader.bits(2)?;
        match block_type {
            0 => {
                reader.align_byte()?;
                // Stored: LEN/NLEN then raw bytes. bit_buf may hold bytes.
                let mut bytes = Vec::new();
                while reader.bit_len >= 8 {
                    bytes.push((reader.bit_buf & 0xff) as u8);
                    reader.bit_buf >>= 8;
                    reader.bit_len -= 8;
                }
                let rest = &reader.data[reader.pos..];
                let mut all = bytes;
                all.extend_from_slice(rest);
                if all.len() < 4 {
                    return Err(ImageError::Corrupt("stored block truncated"));
                }
                let len = u16::from_le_bytes([all[0], all[1]]) as usize;
                let nlen = u16::from_le_bytes([all[2], all[3]]);
                if len as u16 != !nlen {
                    return Err(ImageError::Corrupt("stored block length check"));
                }
                if all.len() < 4 + len {
                    return Err(ImageError::Corrupt("stored block truncated"));
                }
                if out.len() + len > max_out {
                    return Err(ImageError::Corrupt("inflated data exceeds limit"));
                }
                out.extend_from_slice(&all[4..4 + len]);
                // Reposition reader after the stored payload.
                let consumed_from_rest = (4 + len).saturating_sub(bytes_len_hint(&all, rest));
                reader.pos += consumed_from_rest;
                reader.bit_buf = 0;
                reader.bit_len = 0;
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                lit_lengths[..144].fill(8);
                lit_lengths[144..256].fill(9);
                lit_lengths[256..280].fill(7);
                lit_lengths[280..].fill(8);
                let lit = Huffman::new(&lit_lengths)?;
                let dist = Huffman::new_inner(&[5u8; 30], true)?;
                inflate_block(&mut reader, &lit, &dist, &mut out, max_out, window)?;
            }
            2 => {
                let hlit = reader.bits(5)? as usize + 257;
                let hdist = reader.bits(5)? as usize + 1;
                let hclen = reader.bits(4)? as usize + 4;
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut code_lengths = [0u8; 19];
                for &idx in ORDER.iter().take(hclen) {
                    code_lengths[idx] = reader.bits(3)? as u8;
                }
                let code_huffman = Huffman::new(&code_lengths)?;
                let total = hlit + hdist;
                let mut lengths = vec![0u8; total];
                let mut i = 0;
                while i < total {
                    let symbol = code_huffman.decode(&mut reader)?;
                    match symbol {
                        0..=15 => {
                            lengths[i] = symbol as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return Err(ImageError::Corrupt("repeat with no previous"));
                            }
                            let prev = lengths[i - 1];
                            let repeat = 3 + reader.bits(2)? as usize;
                            for _ in 0..repeat {
                                if i >= total {
                                    return Err(ImageError::Corrupt("code lengths overflow"));
                                }
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let repeat = 3 + reader.bits(3)? as usize;
                            i += repeat;
                            if i > total {
                                return Err(ImageError::Corrupt("code lengths overflow"));
                            }
                        }
                        18 => {
                            let repeat = 11 + reader.bits(7)? as usize;
                            i += repeat;
                            if i > total {
                                return Err(ImageError::Corrupt("code lengths overflow"));
                            }
                        }
                        _ => return Err(ImageError::Corrupt("bad code length symbol")),
                    }
                }
                // Literal symbols 286-287 and distance symbols
                // 30-31 do not exist; nonzero lengths for them
                // refuse even when never used.
                if lengths[286.min(hlit)..hlit].iter().any(|&l| l != 0)
                    || lengths[hlit + 30.min(hdist)..].iter().any(|&l| l != 0)
                {
                    return Err(ImageError::Corrupt(
                        "deflate invalid symbol in code lengths",
                    ));
                }
                if lengths[256] == 0 {
                    return Err(ImageError::Corrupt("missing end-of-block code"));
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new(&lengths[hlit..])?;
                inflate_block(&mut reader, &lit, &dist, &mut out, max_out, window)?;
            }
            _ => return Err(ImageError::Corrupt("reserved deflate block type")),
        }
        if final_block {
            break;
        }
    }
    // Bytes after the DEFLATE stream: the 4-byte Adler32 of the
    // output, and nothing else. A zero-length remainder is the
    // raw-DEFLATE fallback some PDF streams need (callers prepend
    // a zlib header to a bare stream); PNG passes strict_adler
    // and requires the trailer. A present-but-wrong Adler, or
    // any other trailing junk, is corruption, not a preview.
    // Padding bits in the final partially-used byte must be
    // zero, same as before a stored block.
    let pad = reader.bit_len % 8;
    if pad > 0 && reader.bit_buf & ((1u32 << pad) - 1) != 0 {
        return Err(ImageError::Corrupt("deflate nonzero padding bits"));
    }
    let consumed = 2 + reader.pos - (reader.bit_len / 8) as usize;
    let rest = &data[consumed.min(data.len())..];
    if rest.len() == 4 {
        let stored = u32::from_be_bytes(rest.try_into().unwrap());
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in &out {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        if stored != ((b << 16) | a) {
            return Err(ImageError::Corrupt("zlib Adler32 mismatch"));
        }
    } else if strict_adler || !rest.is_empty() {
        return Err(ImageError::Corrupt(
            "zlib stream trailing/truncated Adler32",
        ));
    }
    Ok(out)
}

fn bytes_len_hint(all: &[u8], rest: &[u8]) -> usize {
    all.len() - rest.len()
}

// ---------------------------------------------------------------------- PNG

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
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

fn paeth(a: i32, b: i32, c: i32) -> u8 {
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// Decode a PNG: color types 0/2/3/4/6, bit depths 1/2/4/8/16,
/// interlaced (Adam7) and non-interlaced.
pub fn decode_png(data: &[u8]) -> Result<Image> {
    if !data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        return Err(ImageError::Corrupt("bad PNG signature"));
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut transparency: Vec<u8> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();
    let mut seen_ihdr = false;
    let mut seen_plte = false;
    let mut seen_trns = false;
    let mut seen_idat = false;
    let mut idat_closed = false;
    let mut seen_iend = false;

    while pos + 8 <= data.len() {
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let kind = &data[pos + 4..pos + 8];
        // Chunk types are ASCII letters; the third letter's case
        // is the reserved bit and must be uppercase (PNG spec).
        if !kind.iter().all(|b| b.is_ascii_alphabetic()) || !kind[2].is_ascii_uppercase() {
            return Err(ImageError::Corrupt("PNG bad chunk type"));
        }
        if pos + 12 + len > data.len() {
            return Err(ImageError::Corrupt("PNG chunk truncated"));
        }
        let chunk = &data[pos + 8..pos + 8 + len];
        let stored_crc =
            u32::from_be_bytes(data[pos + 8 + len..pos + 12 + len].try_into().unwrap());
        let mut crc_data = Vec::with_capacity(4 + len);
        crc_data.extend_from_slice(kind);
        crc_data.extend_from_slice(chunk);
        if crc32(&crc_data) != stored_crc {
            return Err(ImageError::Corrupt("PNG chunk CRC mismatch"));
        }
        if !seen_ihdr && kind != b"IHDR" {
            return Err(ImageError::Corrupt("PNG IHDR is not first"));
        }
        match kind {
            b"IHDR" => {
                if seen_ihdr || len != 13 {
                    return Err(ImageError::Corrupt("bad/duplicate IHDR"));
                }
                width = u32::from_be_bytes(chunk[0..4].try_into().unwrap());
                height = u32::from_be_bytes(chunk[4..8].try_into().unwrap());
                if width > i32::MAX as u32 || height > i32::MAX as u32 {
                    return Err(ImageError::Corrupt("PNG dimensions out of range"));
                }
                bit_depth = chunk[8];
                color_type = chunk[9];
                if chunk[10] != 0 || chunk[11] != 0 {
                    return Err(ImageError::Unsupported("PNG compression/filter method"));
                }
                interlace = chunk[12];
                seen_ihdr = true;
            }
            b"PLTE" => {
                if seen_plte || seen_idat || len == 0 || len % 3 != 0 || len / 3 > 256 {
                    return Err(ImageError::Corrupt("bad/duplicate PLTE"));
                }
                if matches!(color_type, 0 | 4) {
                    return Err(ImageError::Corrupt("PLTE on grayscale PNG"));
                }
                if color_type == 3 && len / 3 > (1usize << bit_depth.min(8)) {
                    return Err(ImageError::Corrupt("PLTE larger than bit depth"));
                }
                seen_plte = true;
                for rgb in chunk.chunks_exact(3) {
                    palette.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                if seen_trns || seen_idat {
                    return Err(ImageError::Corrupt("bad/duplicate tRNS"));
                }
                // Exact lengths per color type; alpha types (4/6)
                // must not carry tRNS at all.
                // Sample values must fit the bit depth: an
                // out-of-range tRNS value can never match a
                // pixel and is a forged transparency claim.
                let max_sample = (1u32 << bit_depth.min(16)) - 1;
                let sample = |i: usize| u32::from(u16::from_be_bytes([chunk[i], chunk[i + 1]]));
                let ok = match color_type {
                    0 => len == 2 && sample(0) <= max_sample,
                    2 => {
                        len == 6
                            && sample(0) <= max_sample
                            && sample(2) <= max_sample
                            && sample(4) <= max_sample
                    }
                    3 => seen_plte && len >= 1 && len <= palette.len(),
                    _ => false,
                };
                if !ok {
                    return Err(ImageError::Corrupt("bad tRNS for color type"));
                }
                seen_trns = true;
                transparency = chunk.to_vec();
            }
            b"IDAT" => {
                if idat_closed {
                    return Err(ImageError::Corrupt("PNG IDAT chunks not consecutive"));
                }
                seen_idat = true;
                idat.extend_from_slice(chunk);
            }
            b"IEND" => {
                if len != 0 {
                    return Err(ImageError::Corrupt("bad IEND"));
                }
                seen_iend = true;
                pos += 12 + len;
                break;
            }
            _ => {
                // Unknown critical chunks (uppercase first letter)
                // must refuse; ancillary chunks are skippable.
                if kind[0].is_ascii_uppercase() {
                    return Err(ImageError::Unsupported("unknown critical PNG chunk"));
                }
                if seen_idat {
                    idat_closed = true;
                }
            }
        }
        pos += 12 + len;
    }
    if !seen_iend || pos != data.len() {
        return Err(ImageError::Corrupt("PNG missing IEND or trailing data"));
    }
    if !seen_idat {
        return Err(ImageError::Corrupt("PNG has no IDAT"));
    }
    if color_type == 3 && !seen_plte {
        return Err(ImageError::Corrupt("palette PNG without PLTE"));
    }
    if !seen_ihdr || width == 0 || height == 0 {
        return Err(ImageError::Corrupt("missing IHDR"));
    }
    let pixel_count = check_pixel_cap("PNG exceeds the 100M-pixel cap", width, height)?;
    let channels: usize = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return Err(ImageError::Unsupported("PNG color type")),
    };
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16) {
        return Err(ImageError::Unsupported("PNG bit depth"));
    }
    let depth_ok = match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => matches!(bit_depth, 8 | 16),
    };
    if !depth_ok {
        return Err(ImageError::Corrupt("invalid PNG depth for color type"));
    }

    // Adam7 pass geometry: (x_start, y_start, x_step, y_step).
    let passes: &[(u32, u32, u32, u32)] = if interlace == 1 {
        &[
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ]
    } else if interlace == 0 {
        &[(0, 0, 1, 1)]
    } else {
        return Err(ImageError::Unsupported("PNG interlace method"));
    };

    let bits_per_pixel = channels * bit_depth as usize;
    // Exact inflated size the IHDR geometry implies; cap the
    // inflate there so a crafted IDAT cannot expand past the
    // scanlines the header declares (decompression bomb).
    let mut expected_raw = 0usize;
    for &(x_start, y_start, x_step, y_step) in passes {
        if width <= x_start || height <= y_start {
            continue;
        }
        let pass_w = (width - x_start).div_ceil(x_step);
        let pass_h = (height - y_start).div_ceil(y_step);
        let row_bytes = (pass_w as usize * bits_per_pixel).div_ceil(8);
        expected_raw = expected_raw
            .checked_add(pass_h as usize * (1 + row_bytes))
            .ok_or(ImageError::Corrupt("PNG dimensions overflow"))?;
    }
    let raw = inflate_zlib_strict(&idat, expected_raw)?;
    let mut pixels = vec![0u32; pixel_count];
    let mut offset = 0usize;
    for &(x_start, y_start, x_step, y_step) in passes {
        if width <= x_start || height <= y_start {
            continue;
        }
        let pass_w = (width - x_start + x_step - 1) / x_step;
        let pass_h = (height - y_start + y_step - 1) / y_step;
        let row_bytes = (pass_w as usize * bits_per_pixel + 7) / 8;
        let filter_bpp = ((bits_per_pixel + 7) / 8).max(1);
        let mut prev_row = vec![0u8; row_bytes];
        for row in 0..pass_h {
            if offset + 1 + row_bytes > raw.len() {
                return Err(ImageError::Corrupt("PNG pixel data truncated"));
            }
            let filter = raw[offset];
            let mut cur = raw[offset + 1..offset + 1 + row_bytes].to_vec();
            offset += 1 + row_bytes;
            for i in 0..row_bytes {
                let left = if i >= filter_bpp {
                    cur[i - filter_bpp]
                } else {
                    0
                };
                let up = prev_row[i];
                let up_left = if i >= filter_bpp {
                    prev_row[i - filter_bpp]
                } else {
                    0
                };
                cur[i] = match filter {
                    0 => cur[i],
                    1 => cur[i].wrapping_add(left),
                    2 => cur[i].wrapping_add(up),
                    3 => cur[i].wrapping_add(((left as u16 + up as u16) / 2) as u8),
                    4 => cur[i].wrapping_add(paeth(left as i32, up as i32, up_left as i32)),
                    _ => return Err(ImageError::Corrupt("bad PNG row filter")),
                };
            }
            // Unused bits in the last packed byte must be zero.
            let used_bits = pass_w as usize * bits_per_pixel;
            if used_bits % 8 != 0 {
                let mask = (1u8 << (8 - used_bits % 8)) - 1;
                if cur[row_bytes - 1] & mask != 0 {
                    return Err(ImageError::Corrupt("PNG packed row nonzero padding"));
                }
            }
            for col in 0..pass_w {
                let samples = read_samples(&cur, col as usize, channels, bit_depth);
                let pixel =
                    samples_to_argb(&samples, color_type, bit_depth, &palette, &transparency)?;
                let x = x_start + col * x_step;
                let y = y_start + row * y_step;
                pixels[(y * width + x) as usize] = pixel;
            }
            prev_row = cur;
        }
    }
    Ok(Image::new(width, height, pixels))
}

fn read_samples(row: &[u8], pixel_index: usize, channels: usize, bit_depth: u8) -> Vec<u16> {
    let mut samples = Vec::with_capacity(channels);
    match bit_depth {
        8 => {
            for c in 0..channels {
                samples.push(row[pixel_index * channels + c] as u16);
            }
        }
        16 => {
            for c in 0..channels {
                let i = (pixel_index * channels + c) * 2;
                samples.push(u16::from_be_bytes([row[i], row[i + 1]]));
            }
        }
        1 | 2 | 4 => {
            // Single channel packed samples.
            let bits = bit_depth as usize;
            let bit_pos = pixel_index * bits;
            let byte = row[bit_pos / 8];
            let shift = 8 - bits - (bit_pos % 8);
            let mask = ((1u16 << bits) - 1) as u8;
            samples.push(((byte >> shift) & mask) as u16);
        }
        _ => unreachable!(),
    }
    samples
}

fn scale_sample(value: u16, bit_depth: u8) -> u8 {
    match bit_depth {
        8 => value as u8,
        16 => (value >> 8) as u8,
        1 => {
            if value == 0 {
                0
            } else {
                255
            }
        }
        2 => (value * 85) as u8,
        4 => (value * 17) as u8,
        _ => value as u8,
    }
}

fn samples_to_argb(
    samples: &[u16],
    color_type: u8,
    bit_depth: u8,
    palette: &[[u8; 3]],
    transparency: &[u8],
) -> Result<u32> {
    Ok(match color_type {
        0 => {
            let g = scale_sample(samples[0], bit_depth);
            let alpha = if transparency.len() >= 2 {
                let t = u16::from_be_bytes([transparency[0], transparency[1]]);
                if samples[0] == t {
                    0
                } else {
                    255
                }
            } else {
                255
            };
            argb(alpha, g, g, g)
        }
        2 => {
            let alpha = if transparency.len() >= 6 {
                let tr = u16::from_be_bytes([transparency[0], transparency[1]]);
                let tg = u16::from_be_bytes([transparency[2], transparency[3]]);
                let tb = u16::from_be_bytes([transparency[4], transparency[5]]);
                if samples[0] == tr && samples[1] == tg && samples[2] == tb {
                    0
                } else {
                    255
                }
            } else {
                255
            };
            argb(
                alpha,
                scale_sample(samples[0], bit_depth),
                scale_sample(samples[1], bit_depth),
                scale_sample(samples[2], bit_depth),
            )
        }
        3 => {
            let idx = samples[0] as usize;
            let rgb = palette
                .get(idx)
                .ok_or(ImageError::Corrupt("palette index out of range"))?;
            let alpha = transparency.get(idx).copied().unwrap_or(255);
            argb(alpha, rgb[0], rgb[1], rgb[2])
        }
        4 => {
            let g = scale_sample(samples[0], bit_depth);
            argb(scale_sample(samples[1], bit_depth), g, g, g)
        }
        6 => argb(
            scale_sample(samples[3], bit_depth),
            scale_sample(samples[0], bit_depth),
            scale_sample(samples[1], bit_depth),
            scale_sample(samples[2], bit_depth),
        ),
        _ => return Err(ImageError::Unsupported("PNG color type")),
    })
}

// ---------------------------------------------------------------------- BMP

/// Decode a BMP: BITMAPINFOHEADER (or later), BI_RGB, 8/24/32 bpp.
pub fn decode_bmp(data: &[u8]) -> Result<Image> {
    if data.len() < 54 || !data.starts_with(b"BM") {
        return Err(ImageError::Corrupt("bad BMP signature"));
    }
    let data_offset = u32::from_le_bytes(data[10..14].try_into().unwrap()) as usize;
    let header_size = u32::from_le_bytes(data[14..18].try_into().unwrap()) as usize;
    if header_size < 40 {
        return Err(ImageError::Unsupported("old BMP header"));
    }
    // Only the defined DIB header sizes; an in-between size is
    // a forged header whose fields readers place differently.
    if !matches!(header_size, 40 | 52 | 56 | 108 | 124) {
        return Err(ImageError::Corrupt("unknown BMP header size"));
    }
    if data[6..10] != [0, 0, 0, 0] {
        return Err(ImageError::Corrupt("BMP reserved bytes nonzero"));
    }
    // Declared file size must describe this file (zero is the
    // streaming-writer placeholder and stays tolerated, as
    // with WebP RIFF size).
    let file_size = u32::from_le_bytes(data[2..6].try_into().unwrap()) as usize;
    if file_size != 0 && file_size != data.len() {
        return Err(ImageError::Corrupt("BMP file size mismatch"));
    }
    let width_i = i32::from_le_bytes(data[18..22].try_into().unwrap());
    let height_i = i32::from_le_bytes(data[22..26].try_into().unwrap());
    let planes = u16::from_le_bytes(data[26..28].try_into().unwrap());
    let bpp = u16::from_le_bytes(data[28..30].try_into().unwrap());
    let compression = u32::from_le_bytes(data[30..34].try_into().unwrap());
    if planes != 1 || compression != 0 {
        return Err(ImageError::Unsupported("compressed BMP"));
    }
    if width_i <= 0 || height_i == 0 {
        return Err(ImageError::Corrupt("bad BMP dimensions"));
    }
    let width = width_i as u32;
    let height = height_i.unsigned_abs();
    let top_down = height_i < 0;
    let pixel_count = check_pixel_cap("BMP exceeds the 100M-pixel cap", width, height)?;

    if data.len() < 14 + header_size {
        return Err(ImageError::Corrupt("BMP header truncated"));
    }
    // Pixel data must start after the header (and palette, for
    // 8bpp): an offset inside the header would decode header
    // bytes as pixels.
    if data_offset < 14 + header_size {
        return Err(ImageError::Corrupt("BMP data offset inside header"));
    }
    let palette: Vec<[u8; 4]> = if bpp == 8 {
        let colors_used = u32::from_le_bytes(data[46..50].try_into().unwrap());
        if colors_used > 256 {
            return Err(ImageError::Corrupt("BMP palette count out of range"));
        }
        let count = if colors_used == 0 {
            256
        } else {
            colors_used as usize
        };
        let start = 14 + header_size;
        let mut pal = Vec::new();
        for i in 0..count {
            let off = start + i * 4;
            if off + 4 > data.len() {
                return Err(ImageError::Corrupt("BMP palette truncated"));
            }
            pal.push([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        }
        if data_offset < start + count * 4 {
            return Err(ImageError::Corrupt("BMP data offset inside palette"));
        }
        pal
    } else {
        // Colors-used names palette entries; on a direct-color
        // BMP a nonzero value is a forged header field.
        if u32::from_le_bytes(data[46..50].try_into().unwrap()) != 0 {
            return Err(ImageError::Corrupt("BMP colors-used on direct-color image"));
        }
        Vec::new()
    };
    // No hidden gap between header/palette and pixel data
    // (V4/V5 headers may carry profile data, so they keep the
    // at-or-after rule enforced above).
    if header_size <= 56 && data_offset != 14 + header_size + palette.len() * 4 {
        return Err(ImageError::Corrupt("BMP data offset gap"));
    }

    if !matches!(bpp, 8 | 24 | 32) {
        return Err(ImageError::Unsupported("BMP bit depth"));
    }
    let row_stride = ((width as u64 * bpp as u64 + 31) / 32 * 4) as usize;
    // Data-length pre-check before allocating the pixel buffer:
    // every row must be present in the input.
    let needed = (height as u64)
        .checked_mul(row_stride as u64)
        .and_then(|n| n.checked_add(data_offset as u64))
        .ok_or(ImageError::Corrupt("BMP dimensions overflow"))?;
    if needed > data.len() as u64 {
        return Err(ImageError::Corrupt("BMP pixel data truncated"));
    }
    if needed < data.len() as u64 {
        return Err(ImageError::Corrupt("BMP trailing data after pixels"));
    }
    // Image-size field, when set, must agree with the geometry.
    let image_size = u32::from_le_bytes(data[34..38].try_into().unwrap()) as u64;
    if image_size != 0 && image_size != height as u64 * row_stride as u64 {
        return Err(ImageError::Corrupt("BMP image size mismatch"));
    }
    let mut pixels = vec![0u32; pixel_count];
    for row in 0..height {
        let src_row = if top_down { row } else { height - 1 - row };
        let row_start = data_offset + src_row as usize * row_stride;
        if row_start + row_stride > data.len() {
            return Err(ImageError::Corrupt("BMP pixel data truncated"));
        }
        for col in 0..width {
            let pixel = match bpp {
                24 => {
                    let i = row_start + col as usize * 3;
                    argb(255, data[i + 2], data[i + 1], data[i])
                }
                32 => {
                    let i = row_start + col as usize * 4;
                    let a = if data[i + 3] == 0 { 255 } else { data[i + 3] };
                    argb(a, data[i + 2], data[i + 1], data[i])
                }
                8 => {
                    let idx = data[row_start + col as usize] as usize;
                    let entry = palette
                        .get(idx)
                        .ok_or(ImageError::Corrupt("BMP palette index"))?;
                    argb(255, entry[2], entry[1], entry[0])
                }
                _ => unreachable!(),
            };
            pixels[row as usize * width as usize + col as usize] = pixel;
        }
    }
    Ok(Image::new(width, height, pixels))
}

// ---------------------------------------------------------------------- PPM

/// Decode PPM/PGM: P6/P3 (color) and P5/P2 (gray), maxval up to 65535.
pub fn decode_ppm(data: &[u8]) -> Result<Image> {
    if data.len() < 2 || data[0] != b'P' {
        return Err(ImageError::Corrupt("bad PPM signature"));
    }
    let kind = data[1];
    let (color, binary) = match kind {
        b'6' => (true, true),
        b'3' => (true, false),
        b'5' => (false, true),
        b'2' => (false, false),
        _ => return Err(ImageError::Unsupported("PPM variant")),
    };
    // Magic must be followed by whitespace (P61 is not P6 + 1).
    if data.len() < 3 || !data[2].is_ascii_whitespace() {
        return Err(ImageError::Corrupt("bad PPM signature"));
    }
    let mut tokens = PpmTokens { data, pos: 2 };
    let width = parse_ppm_u32(&tokens.next_token()?)?;
    let height = parse_ppm_u32(&tokens.next_token()?)?;
    let maxval = parse_ppm_u32(&tokens.next_token()?)?;
    if width == 0 || height == 0 || maxval == 0 || maxval > 65535 {
        return Err(ImageError::Corrupt("bad PPM header values"));
    }
    let channels = if color { 3usize } else { 1 };
    let pixel_count = check_pixel_cap("PPM exceeds the 100M-pixel cap", width, height)?;
    let count = pixel_count * channels;
    let mut samples: Vec<u32> = Vec::new();
    if binary {
        // Single whitespace byte after maxval. Data-length
        // pre-check (u64 math) before allocating samples.
        // The byte after maxval must be the single whitespace
        // separator; a glued comment would shift the raster.
        if tokens.pos >= data.len() || !data[tokens.pos].is_ascii_whitespace() {
            return Err(ImageError::Corrupt(
                "PPM binary separator is not whitespace",
            ));
        }
        let start = tokens.pos + 1;
        let bytes_per = if maxval > 255 { 2u64 } else { 1 };
        if start as u64 + count as u64 * bytes_per != data.len() as u64 {
            return Err(ImageError::Corrupt("PPM pixel data truncated/trailing"));
        }
        samples.reserve(count);
        for i in 0..count {
            let v = if bytes_per == 1 {
                data[start + i] as u32
            } else {
                u16::from_be_bytes([data[start + i * 2], data[start + i * 2 + 1]]) as u32
            };
            samples.push(v);
        }
    } else {
        // ASCII: reserve only what the remaining input could
        // contain (each sample needs at least 2 bytes: digit +
        // separator), so a crafted header cannot pre-allocate.
        samples.reserve(count.min(data.len() / 2 + 1));
        for _ in 0..count {
            samples.push(parse_ppm_u32(&tokens.next_token()?)?);
        }
        if tokens.next_token().is_ok() {
            return Err(ImageError::Corrupt("PPM trailing samples"));
        }
    }
    if samples.iter().any(|&v| v > maxval) {
        return Err(ImageError::Corrupt("PPM sample above maxval"));
    }
    let scale = |v: u32| -> u8 { ((v * 255 + maxval / 2) / maxval) as u8 };
    let mut pixels = Vec::with_capacity(pixel_count);
    if color {
        for rgb in samples.chunks_exact(3) {
            pixels.push(argb(255, scale(rgb[0]), scale(rgb[1]), scale(rgb[2])));
        }
    } else {
        for &g in &samples {
            let g = scale(g);
            pixels.push(argb(255, g, g, g));
        }
    }
    Ok(Image::new(width, height, pixels))
}

/// Canonical decimal only: no sign, no leading zeros (except
/// "0" itself), no format characters -- a hostile header must
/// not alias a different geometry through lenient parsing.
fn parse_ppm_u32(token: &str) -> Result<u32> {
    if token.is_empty()
        || !token.bytes().all(|b| b.is_ascii_digit())
        || (token.len() > 1 && token.starts_with('0'))
    {
        return Err(ImageError::Corrupt("bad PPM number"));
    }
    token
        .parse()
        .map_err(|_| ImageError::Corrupt("bad PPM number"))
}

struct PpmTokens<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PpmTokens<'a> {
    fn next_token(&mut self) -> Result<String> {
        // Skip whitespace and comments.
        loop {
            while self.pos < self.data.len() && self.data[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos < self.data.len() && self.data[self.pos] == b'#' {
                while self.pos < self.data.len() && self.data[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
        let start = self.pos;
        while self.pos < self.data.len()
            && !self.data[self.pos].is_ascii_whitespace()
            && self.data[self.pos] != b'#'
        {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(ImageError::Corrupt("PPM header truncated"));
        }
        // pos now sits on the whitespace after the token; binary decoding
        // relies on that for the single separator byte.
        Ok(String::from_utf8_lossy(&self.data[start..self.pos]).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adler32(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }

    /// Build a PNG with a stored-block zlib stream (no compression).
    fn make_png_stored(
        width: u32,
        height: u32,
        bit_depth: u8,
        color_type: u8,
        extra_chunks: &[(&[u8; 4], Vec<u8>)],
        raw_scanlines: &[u8],
    ) -> Vec<u8> {
        fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            let mut crc_data = kind.to_vec();
            crc_data.extend_from_slice(data);
            out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
        }
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[bit_depth, color_type, 0, 0, 0]);
        chunk(&mut png, b"IHDR", &ihdr);
        for (kind, data) in extra_chunks {
            chunk(&mut png, kind, data);
        }
        // zlib: header 0x78 0x01, stored block, adler32.
        let mut zlib = vec![0x78, 0x01, 0x01];
        zlib.extend_from_slice(&(raw_scanlines.len() as u16).to_le_bytes());
        zlib.extend_from_slice(&(!(raw_scanlines.len() as u16)).to_le_bytes());
        zlib.extend_from_slice(raw_scanlines);
        zlib.extend_from_slice(&adler32(raw_scanlines).to_be_bytes());
        chunk(&mut png, b"IDAT", &zlib);
        chunk(&mut png, b"IEND", &[]);
        png
    }

    #[test]
    fn png_stored_rgba_with_filters() {
        // 2x2 RGBA; row 0 filter None, row 1 filter Up.
        let raw: Vec<u8> = vec![
            0, 255, 0, 0, 255, 0, 255, 0, 255, // red, green
            2, 1, 0, 255, 0, 255, 0, 255, 0, // up-filtered: blue, white
        ];
        let png = make_png_stored(2, 2, 8, 6, &[], &raw);
        let img = decode_png(&png).unwrap();
        assert_eq!(img.pixel(0, 0), 0xffff_0000);
        assert_eq!(img.pixel(1, 0), 0xff00_ff00);
        assert_eq!(img.pixel(0, 1), 0xff00_00ff);
        assert_eq!(img.pixel(1, 1), 0xffff_ffff);
    }

    #[test]
    fn png_compressed_fixture() {
        // 4x2 RGBA compressed with a real DEFLATE stream (zlib level 9):
        // row 0 opaque red, row 1 translucent blue.
        let png: &[u8] = &[
            137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 4, 0, 0, 0, 2,
            8, 6, 0, 0, 0, 127, 168, 125, 99, 0, 0, 0, 20, 73, 68, 65, 84, 120, 218, 99, 248, 207,
            192, 240, 31, 25, 51, 0, 113, 3, 50, 6, 0, 249, 54, 13, 245, 252, 79, 22, 189, 0, 0, 0,
            0, 73, 69, 78, 68, 174, 66, 96, 130,
        ];
        let img = decode_image(png).unwrap();
        assert_eq!((img.width, img.height), (4, 2));
        assert_eq!(img.pixel(0, 0), 0xffff_0000);
        assert_eq!(img.pixel(3, 1), 0x8000_00ff);
    }

    #[test]
    fn png_palette_and_gray() {
        // Palette with tRNS alpha.
        let palette = vec![255, 0, 0, 0, 0, 255];
        let trns = vec![128, 255];
        let raw = vec![0, 0, 1];
        let png = make_png_stored(2, 1, 8, 3, &[(b"PLTE", palette), (b"tRNS", trns)], &raw);
        let img = decode_png(&png).unwrap();
        assert_eq!(img.pixel(0, 0), 0x80ff_0000);
        assert_eq!(img.pixel(1, 0), 0xff00_00ff);

        // 1-bit grayscale: bits 10100000 -> white black white...
        let raw = vec![0, 0b1010_0000];
        let png = make_png_stored(4, 1, 1, 0, &[], &raw);
        let img = decode_png(&png).unwrap();
        assert_eq!(img.pixel(0, 0), 0xffff_ffff);
        assert_eq!(img.pixel(1, 0), 0xff00_0000);
        assert_eq!(img.pixel(2, 0), 0xffff_ffff);
    }

    #[test]
    fn bmp_24bpp_bottom_up() {
        // 2x2, rows padded to 8 bytes.
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&70u32.to_le_bytes()); // file size
        bmp.extend_from_slice(&[0; 4]);
        bmp.extend_from_slice(&54u32.to_le_bytes()); // data offset
        bmp.extend_from_slice(&40u32.to_le_bytes()); // header size
        bmp.extend_from_slice(&2i32.to_le_bytes());
        bmp.extend_from_slice(&2i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&[0; 24]);
        // Bottom row first (BGR): blue, white + padding.
        bmp.extend_from_slice(&[255, 0, 0, 255, 255, 255, 0, 0]);
        // Top row: red, green.
        bmp.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]);
        let img = decode_image(&bmp).unwrap();
        assert_eq!(img.pixel(0, 0), 0xffff_0000);
        assert_eq!(img.pixel(1, 0), 0xff00_ff00);
        assert_eq!(img.pixel(0, 1), 0xff00_00ff);
        assert_eq!(img.pixel(1, 1), 0xffff_ffff);
    }

    #[test]
    fn ppm_binary_and_ascii() {
        let mut ppm = b"P6\n# comment\n2 1\n255\n".to_vec();
        ppm.extend_from_slice(&[255, 0, 0, 0, 0, 255]);
        let img = decode_image(&ppm).unwrap();
        assert_eq!(img.pixel(0, 0), 0xffff_0000);
        assert_eq!(img.pixel(1, 0), 0xff00_00ff);

        let pgm = b"P2 2 1 15 0 15";
        let img = decode_ppm(pgm).unwrap();
        assert_eq!(img.pixel(0, 0), 0xff00_0000);
        assert_eq!(img.pixel(1, 0), 0xffff_ffff);
    }

    #[test]
    fn thumbnail_bilinear() {
        // 4x4: left half black, right half white.
        let mut pixels = Vec::new();
        for _y in 0..4 {
            pixels.extend_from_slice(&[0xff00_0000, 0xff00_0000, 0xffff_ffff, 0xffff_ffff]);
        }
        let img = Image::new(4, 4, pixels);
        let thumb = img.thumbnail(2, 2);
        assert_eq!((thumb.width, thumb.height), (2, 2));
        assert_eq!(thumb.pixel(0, 0), 0xff00_0000);
        assert_eq!(thumb.pixel(1, 0), 0xffff_ffff);
        // No upscale.
        let same = img.thumbnail(100, 100);
        assert_eq!((same.width, same.height), (4, 4));
        // Aspect preserved.
        let wide = Image::new(100, 50, vec![0xff11_2233; 5000]);
        let thumb = wide.thumbnail(40, 40);
        assert_eq!((thumb.width, thumb.height), (40, 20));
    }

    #[test]
    fn crafted_huge_headers_named_error_no_alloc() {
        // PNG 100k x 100k 1-bit: geometry alone exceeds cap.
        let png = make_png_stored(100_000, 100_000, 1, 0, &[], &[0]);
        assert_eq!(
            decode_png(&png),
            Err(ImageError::Unsupported("PNG exceeds the 100M-pixel cap"))
        );
        // BMP huge dimensions, no pixel data.
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&[0; 4]);
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&100_000i32.to_le_bytes());
        bmp.extend_from_slice(&100_000i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&[0; 24]);
        assert_eq!(
            decode_bmp(&bmp),
            Err(ImageError::Unsupported("BMP exceeds the 100M-pixel cap"))
        );
        // BMP within cap but data absent: truncated, pre-alloc.
        let mut bmp2 = bmp.clone();
        bmp2[18..22].copy_from_slice(&1000i32.to_le_bytes());
        bmp2[22..26].copy_from_slice(&1000i32.to_le_bytes());
        assert_eq!(
            decode_bmp(&bmp2),
            Err(ImageError::Corrupt("BMP pixel data truncated"))
        );
        // PPM huge + truncated within cap.
        assert_eq!(
            decode_ppm(b"P6 100000 100000 255\n"),
            Err(ImageError::Unsupported("PPM exceeds the 100M-pixel cap"))
        );
        assert_eq!(
            decode_ppm(b"P6 1000 1000 255\n\x01"),
            Err(ImageError::Corrupt("PPM pixel data truncated/trailing"))
        );
        assert!(decode_ppm(b"P3 100000 100000 255 0").is_err());
    }

    #[test]
    fn corrupt_inputs_error() {
        assert!(decode_image(b"not an image").is_err());
        assert!(decode_png(&[137, 80, 78, 71, 13, 10, 26, 10, 0, 0]).is_err());
        assert!(decode_bmp(b"BMshort").is_err());
        assert!(decode_ppm(b"P6 2 2 255\n\x01\x02").is_err());
    }
    #[test]
    fn inconsistent_and_hostile_images_never_panic() {
        // Short storage pads, long storage truncates, over-cap collapses.
        let img = Image::new(2, 2, vec![0xff112233]);
        assert!(img.is_consistent());
        assert_eq!(img.pixel(0, 0), 0xff112233);
        assert_eq!(img.pixel(1, 1), 0);
        assert_eq!(img.pixel(u32::MAX, u32::MAX), 0);
        assert_eq!(Image::new(1, 1, vec![1, 2, 3]).pixels, vec![1]);
        assert!(Image::new(u32::MAX, u32::MAX, vec![]).is_empty());
        // Hand-built inconsistent image (pub fields) reads safely.
        let bad = Image {
            width: 100,
            height: 100,
            pixels: vec![7],
        };
        assert!(!bad.is_consistent());
        assert_eq!(bad.pixel(50, 50), 0);
        assert!(bad.scale_bilinear(u32::MAX, u32::MAX).is_empty());
        assert!(bad.thumbnail(0, 10).is_empty());
        assert!(bad.crop(200, 0, 10, 10).is_empty());
        // Huge pub-field geometry + tiny storage: transforms must
        // collapse, not iterate by the claimed geometry.
        let huge = Image {
            width: u32::MAX,
            height: u32::MAX,
            pixels: vec![7],
        };
        assert!(huge.flip_horizontal().is_empty());
        assert!(huge.flip_vertical().is_empty());
        assert!(huge.rotate90_cw().is_empty());
        assert!(huge.crop(0, 0, u32::MAX, u32::MAX).is_empty());
        assert!(huge.thumbnail(u32::MAX, u32::MAX).is_empty());
        assert!(bad.thumbnail(200, 200).is_consistent());
    }

    #[test]
    fn crop_flip_rotate_are_exact() {
        // 2x3: rows [1,2] [3,4] [5,6]
        let img = Image::new(2, 3, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(img.crop(1, 1, 9, 9).pixels, vec![4, 6]);
        assert_eq!(img.flip_horizontal().pixels, vec![2, 1, 4, 3, 6, 5]);
        assert_eq!(img.flip_vertical().pixels, vec![5, 6, 3, 4, 1, 2]);
        let r = img.rotate90_cw();
        assert_eq!((r.width, r.height), (3, 2));
        assert_eq!(r.pixels, vec![5, 3, 1, 6, 4, 2]);
        assert_eq!(
            r.rotate90_cw().rotate90_cw().rotate90_cw().pixels,
            img.pixels
        );
    }

    #[test]
    fn decoder_mutation_and_truncation_never_panic() {
        // Deterministic hostile-input sweep over every format the
        // dispatcher sniffs: truncations at every length plus
        // seeded byte mutations. Any Ok must be consistent+capped.
        let seeds: Vec<Vec<u8>> = vec![
            b"\x89PNG\r\n\x1a\n".to_vec(),
            b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x00\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;".to_vec(),
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9".to_vec(),
            b"RIFF\x1a\x00\x00\x00WEBPVP8L\x0d\x00\x00\x00\x2f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            b"BM\x3a\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x18\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\x00\x00\x00".to_vec(),
            b"P6\n2 1\n255\n\xff\x00\x00\x00\xff\x00".to_vec(),
            b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"4\" height=\"4\"><rect width=\"4\" height=\"4\" fill=\"red\"/></svg>".to_vec(),
            b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF".to_vec(),
        ];
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for seed in &seeds {
            for cut in 0..=seed.len() {
                if let Ok(img) = decode_image(&seed[..cut]) {
                    assert!(img.is_consistent(), "truncated seed {cut}");
                }
            }
            for _ in 0..300 {
                let mut mutated = seed.clone();
                for _ in 0..4 {
                    let i = (next() as usize) % mutated.len();
                    mutated[i] = next() as u8;
                }
                if let Ok(img) = decode_image(&mutated) {
                    assert!(img.is_consistent());
                    assert!((img.pixels.len() as u64) <= MAX_PIXELS);
                }
            }
        }
        // Pure garbage of assorted lengths.
        for len in [0usize, 1, 3, 17, 256, 4096] {
            let garbage: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = decode_image(&garbage);
        }
    }

    #[test]
    fn proof42_png_structure_and_zlib_strict() {
        // 1x1 gray, raw scanline filter 0 + 0x80.
        let raw = [0u8, 0x80];
        let good = make_png_stored(1, 1, 8, 0, &[], &raw);
        assert!(decode_png(&good).is_ok());
        // Duplicate IHDR (geometry rewrite), unknown critical chunk,
        // PLTE remainder bytes, tRNS wrong length for gray, and
        // tRNS on an alpha color type must all refuse.
        let mut ihdr2 = Vec::new();
        ihdr2.extend_from_slice(&1u32.to_be_bytes());
        ihdr2.extend_from_slice(&1u32.to_be_bytes());
        ihdr2.extend_from_slice(&[8, 0, 0, 0, 0]);
        assert!(
            decode_png(&make_png_stored(1, 1, 8, 0, &[(b"IHDR", ihdr2)], &raw)).is_err(),
            "dup IHDR"
        );
        assert!(
            decode_png(&make_png_stored(1, 1, 8, 0, &[(b"ABCD", vec![1])], &raw)).is_err(),
            "unknown critical"
        );
        assert!(
            decode_png(&make_png_stored(
                1,
                1,
                8,
                3,
                &[(b"PLTE", vec![9, 9, 9, 9])],
                &raw
            ))
            .is_err(),
            "PLTE remainder"
        );
        assert!(
            decode_png(&make_png_stored(
                1,
                1,
                8,
                0,
                &[(b"tRNS", vec![0, 0x80, 0])],
                &raw
            ))
            .is_err(),
            "tRNS len"
        );
        let raw_rgba = [0u8, 1, 2, 3, 4];
        assert!(
            decode_png(&make_png_stored(
                1,
                1,
                8,
                6,
                &[(b"tRNS", vec![0, 1])],
                &raw_rgba
            ))
            .is_err(),
            "tRNS alpha type"
        );
        // Missing IEND and trailing junk after IEND refuse.
        assert!(decode_png(&good[..good.len() - 12]).is_err(), "no IEND");
        let mut trailing = good.clone();
        trailing.extend_from_slice(b"junk");
        assert!(decode_png(&trailing).is_err(), "trailing");
        // Adler32 mismatch and CINFO>7 zlib headers refuse.
        let mut bad_adler = good.clone();
        let n = bad_adler.len();
        bad_adler[n - 17] ^= 0xff; // last adler byte, before IDAT CRC + IEND
                                   // Fix IDAT CRC so only the adler is wrong: recompute over
                                   // chunk type+data. IDAT starts after sig+IHDR (8+25=33):
                                   // len at 33..37, type 37..41, data 41..41+len, crc after.
        let idat_len = u32::from_be_bytes(bad_adler[33..37].try_into().unwrap()) as usize;
        let crc = crc32(&bad_adler[37..41 + idat_len]);
        bad_adler[41 + idat_len..45 + idat_len].copy_from_slice(&crc.to_be_bytes());
        assert!(decode_png(&bad_adler).is_err(), "adler");
        assert!(
            inflate_zlib(&[0x88, 0x1c, 1, 0, 0, 0xff, 0xff, 0, 0, 0, 1]).is_err(),
            "CINFO"
        );
        // PPM: sample above maxval, signed/leading-zero header
        // numbers, glued magic, trailing extra samples refuse.
        assert!(
            decode_ppm(b"P6 1 1 100\n\xc8\x00\x00").is_err(),
            "ppm over maxval"
        );
        assert!(
            decode_ppm(b"P6 +1 1 255\n\x00\x00\x00").is_err(),
            "ppm signed width"
        );
        assert!(
            decode_ppm(b"P6 01 1 255\n\x00\x00\x00").is_err(),
            "ppm leading zero"
        );
        assert!(
            decode_ppm(b"P61 1 255\n\x00\x00\x00").is_err(),
            "ppm glued magic"
        );
        assert!(
            decode_ppm(b"P6 1 1 255\n\x00\x00\x00\x00").is_err(),
            "ppm trailing"
        );
        assert!(
            decode_ppm(b"P3 1 1 255 0 0 0 9").is_err(),
            "ppm ascii trailing"
        );
        // BMP: pixel data overlapping the header refuses.
        let mut bmp = vec![0u8; 54 + 4];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[10..14].copy_from_slice(&20u32.to_le_bytes()); // inside header
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&1i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&1i32.to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
        assert!(decode_bmp(&bmp).is_err(), "bmp overlap");
    }

    #[test]
    fn proof77_image_inflate_bmp_ppm_png_strict() {
        // Incoherent zero-dimension geometry is not "consistent"
        // (0 * N == 0 storage must not false-ready a hand-built
        // image); only the true 0x0 empty image is.
        assert!(!Image {
            width: 0,
            height: 5,
            pixels: vec![]
        }
        .is_consistent());
        assert!(!Image {
            width: 5,
            height: 0,
            pixels: vec![]
        }
        .is_consistent());
        assert!(Image {
            width: 0,
            height: 0,
            pixels: vec![]
        }
        .is_consistent());

        // PNG tRNS sample values must be in range for the bit
        // depth, and unused padding bits in a packed row must be
        // zero (hidden bits are a second payload).
        assert!(
            decode_png(&make_png_stored(
                1,
                1,
                1,
                0,
                &[(b"tRNS", vec![0, 2])],
                &[0, 0x80]
            ))
            .is_err(),
            "gray tRNS above depth"
        );
        assert!(
            decode_png(&make_png_stored(
                1,
                1,
                8,
                0,
                &[(b"tRNS", vec![1, 0])],
                &[0, 0x80]
            ))
            .is_err(),
            "gray8 tRNS 256"
        );
        assert!(
            decode_png(&make_png_stored(
                1,
                1,
                8,
                2,
                &[(b"tRNS", vec![1, 0, 0, 0, 0, 0])],
                &[0, 1, 2, 3]
            ))
            .is_err(),
            "rgb8 tRNS 256"
        );
        assert!(
            decode_png(&make_png_stored(4, 1, 1, 0, &[], &[0, 0b1010_1111])).is_err(),
            "packed row nonzero padding"
        );
        assert!(decode_png(&make_png_stored(4, 1, 1, 0, &[], &[0, 0b1010_0000])).is_ok());

        // BMP canonical container: exact file size, zero reserved,
        // known header size, no gap/trailing payload, colors-used
        // only for palette depths, image-size agreeing when set.
        let bmp1 = || {
            let mut bmp = vec![0u8; 58];
            bmp[0..2].copy_from_slice(b"BM");
            bmp[2..6].copy_from_slice(&58u32.to_le_bytes());
            bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
            bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
            bmp[18..22].copy_from_slice(&1i32.to_le_bytes());
            bmp[22..26].copy_from_slice(&1i32.to_le_bytes());
            bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
            bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
            bmp[34..38].copy_from_slice(&4u32.to_le_bytes());
            bmp[54..57].copy_from_slice(&[0, 0, 255]);
            bmp
        };
        assert!(decode_bmp(&bmp1()).is_ok(), "bmp canonical");
        let mut trailing = bmp1();
        trailing.push(0);
        assert!(decode_bmp(&trailing).is_err(), "bmp trailing");
        let mut reserved = bmp1();
        reserved[6] = 1;
        assert!(decode_bmp(&reserved).is_err(), "bmp reserved");
        let mut size_lie = bmp1();
        size_lie[2..6].copy_from_slice(&999u32.to_le_bytes());
        assert!(decode_bmp(&size_lie).is_err(), "bmp file size lie");
        let mut gap = bmp1();
        gap[2..6].copy_from_slice(&62u32.to_le_bytes());
        gap[10..14].copy_from_slice(&58u32.to_le_bytes());
        gap.splice(54..54, [9, 9, 9, 9]);
        assert!(decode_bmp(&gap).is_err(), "bmp gap payload");
        let mut colors = bmp1();
        colors[46..50].copy_from_slice(&1u32.to_le_bytes());
        assert!(decode_bmp(&colors).is_err(), "bmp colors-used on 24bpp");
        let mut image_size = bmp1();
        image_size[34..38].copy_from_slice(&999u32.to_le_bytes());
        assert!(decode_bmp(&image_size).is_err(), "bmp image size lie");
        let mut header41 = bmp1();
        header41[2..6].copy_from_slice(&59u32.to_le_bytes());
        header41[10..14].copy_from_slice(&55u32.to_le_bytes());
        header41[14..18].copy_from_slice(&41u32.to_le_bytes());
        header41.splice(54..54, [0]);
        assert!(decode_bmp(&header41).is_err(), "bmp unknown header size");

        // PPM binary raster must start after exactly one
        // whitespace byte: a comment glued to maxval must not be
        // reinterpreted as the separator (pixels would shift).
        assert!(
            decode_ppm(b"P6 1 1 255#abc").is_err(),
            "ppm comment separator"
        );
        assert!(decode_ppm(b"P6 1 1 255\nabc").is_ok(), "ppm canonical");

        // DEFLATE: incomplete Huffman codes refuse (single
        // 1-bit code and the empty distance code stay legal).
        assert!(Huffman::new(&[2, 2, 0]).is_err(), "incomplete huffman");
        assert!(Huffman::new(&[2, 2, 2]).is_err(), "incomplete huffman 3/4");
        assert!(Huffman::new(&[2]).is_err(), "single 2-bit code");
        assert!(Huffman::new(&[1, 1]).is_ok(), "complete huffman");
        assert!(Huffman::new(&[1]).is_ok(), "single 1-bit code");
        assert!(Huffman::new(&[0, 0]).is_ok(), "empty distance code");

        // Nonzero padding bits: before a stored block and after
        // the final block.
        let mut stored = vec![0x78, 0x01, 0xf9, 1, 0, 0xfe, 0xff, b'A'];
        stored.extend_from_slice(&adler32(b"A").to_be_bytes());
        assert!(inflate_zlib(&stored).is_err(), "stored nonzero padding");
        let mut stored_ok = stored.clone();
        stored_ok[2] = 0x01;
        assert_eq!(inflate_zlib(&stored_ok).unwrap(), b"A");
        let mut final_pad = vec![0x78, 0x01, 0x03, 0x04];
        final_pad.extend_from_slice(&adler32(b"").to_be_bytes());
        assert!(inflate_zlib(&final_pad).is_err(), "final nonzero padding");

        // Bit-stream builder for the dynamic/window cases.
        fn pack(bits: &[bool]) -> Vec<u8> {
            let mut out = vec![0u8; bits.len().div_ceil(8)];
            for (i, &b) in bits.iter().enumerate() {
                if b {
                    out[i / 8] |= 1 << (i % 8);
                }
            }
            out
        }
        fn lsb(bits: &mut Vec<bool>, value: u32, count: u32) {
            for i in 0..count {
                bits.push(value >> i & 1 == 1);
            }
        }
        fn code(bits: &mut Vec<bool>, value: u32, count: u32) {
            for i in (0..count).rev() {
                bits.push(value >> i & 1 == 1);
            }
        }
        // Dynamic block whose lit lengths name invalid symbol 286
        // (and, separately, distance symbol 30): unused invalid
        // codes in the header still refuse.
        let dynamic = |hlit: u32, hdist: u32, lengths: &[u8]| {
            let mut bits = Vec::new();
            lsb(&mut bits, 1, 1);
            lsb(&mut bits, 2, 2);
            lsb(&mut bits, hlit, 5);
            lsb(&mut bits, hdist, 5);
            lsb(&mut bits, 14, 4); // HCLEN: 18 entries
            let order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1];
            let mut cl = [0u32; 19];
            cl[0] = 2;
            cl[1] = 2;
            cl[18] = 1;
            for sym in order {
                lsb(&mut bits, cl[sym], 3);
            }
            // Code-length codes: 18 -> 0, 0 -> 10, 1 -> 11.
            let mut i = 0;
            while i < lengths.len() {
                if lengths[i] == 1 {
                    code(&mut bits, 0b11, 2);
                    i += 1;
                } else {
                    let run = lengths[i..].iter().take_while(|&&l| l == 0).count();
                    let mut left = run;
                    while left >= 11 {
                        let chunk = left.min(138);
                        code(&mut bits, 0, 1);
                        lsb(&mut bits, (chunk - 11) as u32, 7);
                        left -= chunk;
                    }
                    for _ in 0..left {
                        code(&mut bits, 0b10, 2);
                    }
                    i += run;
                }
            }
            code(&mut bits, 0, 1); // end-of-block symbol 256, code 0
            let mut stream = vec![0x78, 0x01];
            stream.extend(pack(&bits));
            stream.extend_from_slice(&adler32(b"").to_be_bytes());
            stream
        };
        let mut lit286 = vec![0u8; 288 + 1];
        lit286[256] = 1;
        lit286[286] = 1;
        lit286[288] = 1; // single distance code
        assert!(
            inflate_zlib(&dynamic(29, 0, &lit286)).is_err(),
            "lit symbol 286"
        );
        let mut dist30 = vec![0u8; 257 + 32];
        dist30[256] = 1;
        dist30[257] = 1;
        dist30[257 + 30] = 1;
        assert!(
            inflate_zlib(&dynamic(0, 31, &dist30)).is_err(),
            "dist symbol 30"
        );

        // A distance beyond the window the zlib header declares
        // (CINFO=0 -> 256 bytes) refuses even though the output
        // so far could satisfy it.
        let mut bits = Vec::new();
        lsb(&mut bits, 1, 1);
        lsb(&mut bits, 1, 2); // fixed Huffman
        for _ in 0..300 {
            code(&mut bits, 0x30 + 65, 8); // literal 'A'
        }
        code(&mut bits, 1, 7); // length symbol 257 (3 bytes)
        code(&mut bits, 16, 5); // distance symbol 16: base 257
        lsb(&mut bits, 43, 7); // distance 300 > 256 window
        code(&mut bits, 0, 7); // end of block
        let mut stream = vec![0x08, 0x1d]; // CMF CINFO=0, FCHECK ok
        stream.extend(pack(&bits));
        stream.extend_from_slice(&adler32(&vec![b'A'; 303]).to_be_bytes());
        assert!(inflate_zlib(&stream).is_err(), "distance beyond window");
    }
}
