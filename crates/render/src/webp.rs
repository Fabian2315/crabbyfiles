//! WebP decoding from the public bitstream specifications, std only.
//!
//! Lossless WebP (VP8L) is fully decoded: canonical Huffman prefix codes
//! (simple and normal code-length codes, including the truncated
//! code-length form), LZ77 backward references with the 120-entry plane
//! distance mapping, the color cache, meta prefix codes, and all four
//! transforms (predictor, cross-color, subtract-green, color indexing).
//!
//! Lossy WebP (VP8 key frames, RFC 6386) is decoded: boolean entropy
//! decoder, segmentation, token partitions, intra prediction (16x16,
//! chroma, and 4x4 B_PRED modes), coefficient decoding with the default
//! and updated probability tables, dequantization, inverse WHT/DCT, and
//! YUV 4:2:0 to RGB conversion. An ALPH chunk (raw or VP8L-compressed,
//! with the horizontal/vertical/gradient alpha filters) supplies the
//! alpha channel. Animated WebP (VP8X + ANIM/ANMF) is composited frame
//! by frame with blending and disposal; [`decode_webp`] returns the
//! first composited frame and [`decode_webp_animation`] all of them.
//! The VP8 loop (deblocking) filter is not applied, so lossy output can
//! differ from a reference decoder by a few counts at block edges.

use crate::image::{Image, ImageError};

type Result<T> = std::result::Result<T, ImageError>;

fn corrupt(msg: &'static str) -> ImageError {
    ImageError::Corrupt(msg)
}

/// One composited animation frame.
#[derive(Debug, Clone)]
pub struct WebpFrame {
    pub image: Image,
    pub delay_ms: u32,
}

/// A decoded WebP animation (or a single still image as one frame).
#[derive(Debug, Clone)]
pub struct WebpAnimation {
    pub width: u32,
    pub height: u32,
    pub frames: Vec<WebpFrame>,
    /// Loop count from the ANIM chunk; `None` loops forever. Still
    /// images report `Some(1)`.
    pub loop_count: Option<u32>,
}

fn chunks(data: &[u8]) -> Result<Vec<([u8; 4], &[u8])>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 8 > data.len() {
            return Err(corrupt("WebP trailing bytes after last chunk"));
        }
        let kind: [u8; 4] = data[pos..pos + 4].try_into().unwrap();
        let size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let start = pos + 8;
        if start + size > data.len() {
            return Err(corrupt("WebP chunk truncated"));
        }
        // Odd-sized chunks carry one zero pad byte; a missing or
        // nonzero pad means chunk boundaries cannot be trusted.
        if size & 1 == 1 {
            match data.get(start + size) {
                Some(0) => {}
                Some(_) => return Err(corrupt("WebP chunk pad byte not zero")),
                None => return Err(corrupt("WebP chunk pad byte missing")),
            }
        }
        out.push((kind, &data[start..start + size]));
        pos = start + size + (size & 1);
    }
    Ok(out)
}

fn read24(data: &[u8]) -> u32 {
    data[0] as u32 | (data[1] as u32) << 8 | (data[2] as u32) << 16
}

/// Decode one still image from its sub-chunks (ALPH + VP8 / VP8L).
/// `alpha_flag`: the VP8X alpha bit (`None` when there is no
/// VP8X, where an ALPH chunk is not permitted at all).
/// `require_alpha`: a still lossy image whose flag claims
/// alpha must actually carry ALPH (animation frames may omit
/// it individually).
fn decode_still(
    parts: &[([u8; 4], &[u8])],
    canvas: Option<(u32, u32)>,
    alpha_flag: Option<bool>,
    require_alpha: bool,
) -> Result<Image> {
    let mut alpha: Option<&[u8]> = None;
    let mut image: Option<Image> = None;
    let mut lossless = false;
    for (kind, chunk) in parts {
        match kind {
            b"ALPH" => {
                // ALPH modifies the image chunk after it and is
                // only present when the VP8X alpha flag claims
                // it; otherwise readers disagree on transparency.
                if image.is_some() {
                    return Err(corrupt("ALPH chunk after image chunk"));
                }
                if alpha_flag != Some(true) {
                    return Err(corrupt("ALPH chunk without VP8X alpha flag"));
                }
                if alpha.replace(chunk).is_some() {
                    return Err(corrupt("duplicate ALPH chunk"));
                }
            }
            b"VP8L" | b"VP8 " => {
                if image.is_some() {
                    return Err(corrupt("multiple WebP image chunks"));
                }
                lossless = kind == b"VP8L";
                image = Some(if lossless {
                    decode_vp8l(chunk)?
                } else {
                    decode_vp8(chunk)?
                });
            }
            _ => {}
        }
    }
    if require_alpha && alpha_flag == Some(true) && !lossless && alpha.is_none() {
        return Err(corrupt("VP8X alpha flag without ALPH chunk"));
    }
    if alpha.is_some() && lossless {
        // VP8L carries alpha in-band; an ALPH chunk beside it is
        // ambiguous about which alpha wins.
        return Err(corrupt("ALPH chunk with lossless VP8L image"));
    }
    let mut image = image.ok_or(corrupt("no WebP image chunk"))?;
    if let Some((w, h)) = canvas {
        if image.width != w || image.height != h {
            return Err(corrupt("VP8X canvas size mismatch"));
        }
    }
    if let Some(alph) = alpha {
        let plane = decode_alpha(alph, image.width, image.height)?;
        for (pixel, a) in image.pixels.iter_mut().zip(plane) {
            *pixel = (*pixel & 0x00ff_ffff) | ((a as u32) << 24);
        }
    }
    Ok(image)
}

/// Decode the ALPH chunk: one header byte (compression method in bits
/// 0-1, filter in bits 2-3), then raw alpha bytes or a headerless VP8L
/// stream whose green channel carries alpha.
fn decode_alpha(data: &[u8], width: u32, height: u32) -> Result<Vec<u8>> {
    let header = *data.first().ok_or(corrupt("empty ALPH chunk"))?;
    if header & 0xF0 != 0 {
        return Err(corrupt("ALPH reserved header bits set"));
    }
    let compression = header & 0x03;
    let filter = (header >> 2) & 0x03;
    let payload = &data[1..];
    let mut plane: Vec<u8> = match compression {
        0 => {
            if payload.len() != width as usize * height as usize {
                return Err(corrupt("raw ALPH chunk size mismatch"));
            }
            payload.to_vec()
        }
        1 => {
            let mut reader = BitReader::new(payload);
            let image = decode_vp8l_payload(&mut reader, width, height)?;
            image
                .pixels
                .iter()
                .map(|p| ((p >> 8) & 0xff) as u8)
                .collect()
        }
        _ => return Err(ImageError::Unsupported("ALPH compression method")),
    };
    // Undo the alpha prediction filter.
    let w = width as usize;
    match filter {
        0 => {}
        1 => {
            for y in 0..height as usize {
                for x in 1..w {
                    let i = y * w + x;
                    plane[i] = plane[i].wrapping_add(plane[i - 1]);
                }
            }
        }
        2 => {
            for y in 1..height as usize {
                for x in 0..w {
                    let i = y * w + x;
                    plane[i] = plane[i].wrapping_add(plane[i - w]);
                }
            }
        }
        _ => {
            for y in 0..height as usize {
                for x in 0..w {
                    let i = y * w + x;
                    let left = if x > 0 { plane[i - 1] as i32 } else { 0 };
                    let above = if y > 0 { plane[i - w] as i32 } else { 0 };
                    let above_left = if x > 0 && y > 0 {
                        plane[i - w - 1] as i32
                    } else {
                        0
                    };
                    let pred = (left + above - above_left).clamp(0, 255) as u8;
                    plane[i] = plane[i].wrapping_add(pred);
                }
            }
        }
    }
    Ok(plane)
}

/// Decode a WebP file (RIFF container) to ARGB8888 pixels. Animated
/// files yield the first composited frame; see
/// [`decode_webp_animation`] for all frames.
pub fn decode_webp(data: &[u8]) -> Result<Image> {
    let anim = decode_webp_animation(data)?;
    anim.frames
        .into_iter()
        .next()
        .map(|f| f.image)
        .ok_or(corrupt("no WebP frames"))
}

/// Decode a WebP file, compositing animation frames onto the canvas.
pub fn decode_webp_animation(data: &[u8]) -> Result<WebpAnimation> {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return Err(corrupt("bad WebP RIFF header"));
    }
    // A nonzero RIFF size must describe exactly this file; zero is
    // the streaming-writer placeholder and stays tolerated.
    let riff_size = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    if riff_size != 0 && riff_size + 8 != data.len() {
        return Err(corrupt("WebP RIFF size mismatch"));
    }
    let parts = chunks(&data[12..])?;
    match parts.first() {
        Some((kind, _)) if matches!(kind, b"VP8 " | b"VP8L" | b"VP8X") => {}
        _ => return Err(corrupt("WebP first chunk is not VP8/VP8L/VP8X")),
    }
    let mut canvas: Option<(u32, u32)> = None;
    let mut vp8x_flags: Option<u8> = None;
    let mut animated = false;
    let mut background = 0u32;
    let mut loop_count: Option<u32> = Some(1);
    let mut seen_anim = false;
    let mut seen_anmf = false;
    for (index, (kind, chunk)) in parts.iter().enumerate() {
        match kind {
            b"VP8X" => {
                if index != 0 || canvas.is_some() {
                    return Err(corrupt("duplicate or misplaced VP8X chunk"));
                }
                if chunk.len() != 10 {
                    return Err(corrupt("VP8X chunk is not 10 bytes"));
                }
                if chunk[0] & 0xC1 != 0 || chunk[1..4] != [0, 0, 0] {
                    return Err(corrupt("VP8X reserved bits/bytes set"));
                }
                vp8x_flags = Some(chunk[0]);
                if chunk[0] & 0x02 != 0 {
                    animated = true;
                }
                canvas = Some((read24(&chunk[4..]) + 1, read24(&chunk[7..]) + 1));
            }
            b"ANIM" => {
                if seen_anim {
                    return Err(corrupt("duplicate ANIM chunk"));
                }
                seen_anim = true;
                if chunk.len() != 6 {
                    return Err(corrupt("ANIM chunk is not 6 bytes"));
                }
                // Background color is stored BGRA.
                background = (chunk[3] as u32) << 24
                    | (chunk[2] as u32) << 16
                    | (chunk[1] as u32) << 8
                    | chunk[0] as u32;
                let loops = u16::from_le_bytes(chunk[4..6].try_into().unwrap()) as u32;
                loop_count = if loops == 0 { None } else { Some(loops) };
            }
            b"ANMF" => seen_anmf = true,
            b"VP8 " | b"VP8L" if animated || seen_anim || seen_anmf => {
                return Err(corrupt("still image chunk in animated WebP"));
            }
            _ => {}
        }
    }
    if seen_anmf && !seen_anim {
        return Err(corrupt("ANMF frame without ANIM chunk"));
    }
    if (seen_anim || seen_anmf) && !animated {
        return Err(corrupt("animation chunks without VP8X animation flag"));
    }
    if !animated {
        let image = decode_still(&parts, canvas, vp8x_flags.map(|f| f & 0x10 != 0), true)?;
        return Ok(WebpAnimation {
            width: image.width,
            height: image.height,
            frames: vec![WebpFrame { image, delay_ms: 0 }],
            loop_count: Some(1),
        });
    }
    let (width, height) = canvas.ok_or(corrupt("animated WebP without VP8X"))?;
    if width as u64 * height as u64 > 100_000_000 {
        return Err(ImageError::Unsupported("WebP canvas too large"));
    }
    // The canvas starts transparent; the ANIM background color is only
    // used for disposal. Frames blend alpha-over unless their
    // no-blend flag is set; disposal clears the frame rect to the
    // background color after the frame is shown.
    let mut canvas_pixels = vec![0u32; width as usize * height as usize];
    let mut frames = Vec::new();
    // Frame-count and total composited-pixel caps, mirroring
    // GIF: every frame is a full-canvas clone, so an unbounded
    // ANMF chain is a memory amplification.
    const MAX_FRAMES: usize = 10_000;
    const MAX_COMPOSITED_PIXELS: u64 = 128 * 1024 * 1024;
    let canvas_pixel_count = width as u64 * height as u64;
    for (kind, chunk) in &parts {
        if kind != b"ANMF" {
            continue;
        }
        if frames.len() >= MAX_FRAMES
            || canvas_pixel_count * (frames.len() as u64 + 1) > MAX_COMPOSITED_PIXELS
        {
            return Err(ImageError::Unsupported(
                "WebP exceeds frame/composited-pixel cap",
            ));
        }
        if chunk.len() < 16 {
            return Err(corrupt("short ANMF chunk"));
        }
        let frame_x = read24(&chunk[0..]) * 2;
        let frame_y = read24(&chunk[3..]) * 2;
        let frame_w = read24(&chunk[6..]) + 1;
        let frame_h = read24(&chunk[9..]) + 1;
        let delay_ms = read24(&chunk[12..]);
        let flags = chunk[15];
        if flags & !0x03 != 0 {
            return Err(corrupt("ANMF reserved flag bits set"));
        }
        if frame_x + frame_w > width || frame_y + frame_h > height {
            return Err(corrupt("ANMF frame rect escapes canvas"));
        }
        let dispose = flags & 0x01 != 0;
        let no_blend = flags & 0x02 != 0;
        let sub = chunks(&chunk[16..])?;
        let frame = decode_still(
            &sub,
            Some((frame_w, frame_h)),
            vp8x_flags.map(|f| f & 0x10 != 0),
            false,
        )?;
        for y in 0..frame_h {
            let cy = frame_y + y;
            if cy >= height {
                break;
            }
            for x in 0..frame_w {
                let cx = frame_x + x;
                if cx >= width {
                    break;
                }
                let src = frame.pixel(x, y);
                let dst = &mut canvas_pixels[(cy * width + cx) as usize];
                *dst = if no_blend { src } else { blend_over(src, *dst) };
            }
        }
        frames.push(WebpFrame {
            image: Image::new(width, height, canvas_pixels.clone()),
            delay_ms,
        });
        if dispose {
            for y in 0..frame_h {
                let cy = frame_y + y;
                if cy >= height {
                    break;
                }
                for x in 0..frame_w {
                    let cx = frame_x + x;
                    if cx < width {
                        canvas_pixels[(cy * width + cx) as usize] = background;
                    }
                }
            }
        }
    }
    if frames.is_empty() {
        return Err(corrupt("animated WebP without frames"));
    }
    Ok(WebpAnimation {
        width,
        height,
        frames,
        loop_count,
    })
}

/// Alpha-over compositing of straight-alpha ARGB pixels.
fn blend_over(src: u32, dst: u32) -> u32 {
    let sa = (src >> 24) & 0xff;
    if sa == 0xff {
        return src;
    }
    if sa == 0 {
        return dst;
    }
    let da = (dst >> 24) & 0xff;
    let out_a = sa + da * (255 - sa) / 255;
    if out_a == 0 {
        return 0;
    }
    let mut out = out_a << 24;
    for shift in [16, 8, 0] {
        let s = (src >> shift) & 0xff;
        let d = (dst >> shift) & 0xff;
        let v = (s * sa + d * da * (255 - sa) / 255) / out_a;
        out |= v.min(255) << shift;
    }
    out
}

// ------------------------------------------------------------ bit reader

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize, // bit position
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn read(&mut self, count: u32) -> Result<u32> {
        let mut value = 0u32;
        for i in 0..count {
            let byte = self
                .data
                .get(self.pos / 8)
                .ok_or(corrupt("VP8L stream truncated"))?;
            let bit = (byte >> (self.pos % 8)) & 1;
            value |= (bit as u32) << i;
            self.pos += 1;
        }
        Ok(value)
    }
}

// ------------------------------------------------------------ Huffman

/// Canonical prefix code. Symbols are stored sorted by (length, symbol);
/// decoding walks the canonical code space bit by bit (codes are stored
/// most-significant-bit first in the stream).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
    /// Set when the code has a single symbol, which consumes no bits.
    single: Option<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(corrupt("VP8L huffman code too long"));
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        // The tree must be full (Kraft sum exactly one), except for the
        // single-leaf and empty codes.
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(corrupt("over-subscribed VP8L huffman code"));
            }
        }
        if left > 0 && total > 1 {
            return Err(corrupt("incomplete VP8L huffman code"));
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; total];
        let mut single = None;
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
                single = Some(symbol as u16);
            }
        }
        if total != 1 {
            single = None;
        }
        Ok(Huffman {
            counts,
            symbols,
            single,
        })
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16> {
        if let Some(symbol) = self.single {
            return Ok(symbol);
        }
        if self.symbols.is_empty() {
            return Err(corrupt("empty VP8L huffman code used"));
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code = (code << 1) | reader.read(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(corrupt("invalid VP8L huffman code"))
    }
}

const CODE_LENGTH_ORDER: [usize; 19] = [
    17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
];

/// Read one prefix code (simple or normal code-length code) for an
/// alphabet of `alphabet` symbols.
fn read_huffman(reader: &mut BitReader, alphabet: usize) -> Result<Huffman> {
    if reader.read(1)? == 1 {
        // Simple code: one or two symbols, each with code length 1.
        let num_symbols = reader.read(1)? + 1;
        let is_first_8bits = reader.read(1)?;
        let symbol0 = reader.read(1 + 7 * is_first_8bits)? as usize;
        let mut lengths = vec![0u8; alphabet];
        if symbol0 >= alphabet {
            return Err(corrupt("VP8L simple code symbol out of range"));
        }
        lengths[symbol0] = 1;
        if num_symbols == 2 {
            let symbol1 = reader.read(8)? as usize;
            if symbol1 >= alphabet {
                return Err(corrupt("VP8L simple code symbol out of range"));
            }
            lengths[symbol1] = 1;
        }
        return Huffman::new(&lengths);
    }
    // Normal code: code-length-code lengths, then the code lengths
    // themselves coded with that prefix code.
    let num_code_lengths = reader.read(4)? as usize + 4;
    let mut cl_lengths = [0u8; 19];
    for &idx in CODE_LENGTH_ORDER.iter().take(num_code_lengths) {
        cl_lengths[idx] = reader.read(3)? as u8;
    }
    let cl_code = Huffman::new(&cl_lengths)?;
    // Optional truncation: when the flag bit is set, `max_symbol` bounds
    // the number of code-length symbols read (trailing zero lengths are
    // omitted); otherwise lengths are read for the whole alphabet.
    let truncated = reader.read(1)? == 1;
    let max_symbols = if truncated {
        let length_nbits = 2 + 2 * reader.read(3)?;
        2 + reader.read(length_nbits)? as usize
    } else {
        alphabet
    };
    let mut lengths: Vec<u8> = Vec::with_capacity(alphabet);
    let mut read_symbols = 0usize;
    while lengths.len() < alphabet && (!truncated || read_symbols < max_symbols) {
        read_symbols += 1;
        let symbol = cl_code.decode(reader)?;
        match symbol {
            0..=15 => lengths.push(symbol as u8),
            16 => {
                // Repeat the previous nonzero length (8 if none yet).
                let prev = lengths
                    .iter()
                    .rev()
                    .find(|&&l| l != 0)
                    .copied()
                    .unwrap_or(8);
                let repeat = 3 + reader.read(2)? as usize;
                for _ in 0..repeat {
                    if lengths.len() < alphabet {
                        lengths.push(prev);
                    }
                }
            }
            17 => {
                let repeat = 3 + reader.read(3)? as usize;
                for _ in 0..repeat {
                    if lengths.len() < alphabet {
                        lengths.push(0);
                    }
                }
            }
            18 => {
                let repeat = 11 + reader.read(7)? as usize;
                for _ in 0..repeat {
                    if lengths.len() < alphabet {
                        lengths.push(0);
                    }
                }
            }
            _ => return Err(corrupt("bad VP8L code length symbol")),
        }
    }
    lengths.resize(alphabet, 0);
    Huffman::new(&lengths)
}

/// One prefix code group: green/length/cache, red, blue, alpha, distance.
struct Group {
    codes: [Huffman; 5],
}

fn read_groups(reader: &mut BitReader, cache_bits: u32, count: usize) -> Result<Vec<Group>> {
    let cache_size = if cache_bits == 0 {
        0
    } else {
        1usize << cache_bits
    };
    let mut groups = Vec::new();
    for _ in 0..count {
        let green = read_huffman(reader, 256 + 24 + cache_size)?;
        let red = read_huffman(reader, 256)?;
        let blue = read_huffman(reader, 256)?;
        let alpha = read_huffman(reader, 256)?;
        let dist = read_huffman(reader, 40)?;
        groups.push(Group {
            codes: [green, red, blue, alpha, dist],
        });
    }
    Ok(groups)
}

fn read_cache_bits(reader: &mut BitReader) -> Result<u32> {
    if reader.read(1)? == 0 {
        return Ok(0);
    }
    let bits = reader.read(4)?;
    if !(1..=11).contains(&bits) {
        return Err(corrupt("bad VP8L color cache size"));
    }
    Ok(bits)
}

/// LZ77 length/distance prefix value: small values are coded directly,
/// larger ones with extra bits.
fn prefix_value(reader: &mut BitReader, code: u32) -> Result<u32> {
    if code < 4 {
        return Ok(code + 1);
    }
    let extra_bits = (code - 2) >> 1;
    let offset = (2 + (code & 1)) << extra_bits;
    Ok(offset + reader.read(extra_bits)? + 1)
}

/// Plane distance mapping for distance codes 1..=120: (dx, dy) offsets
/// to a neighboring pixel, from the VP8L specification.
const PLANE: [(i32, i32); 120] = [
    (0, 1),
    (1, 0),
    (1, 1),
    (-1, 1),
    (0, 2),
    (2, 0),
    (1, 2),
    (-1, 2),
    (2, 1),
    (-2, 1),
    (2, 2),
    (-2, 2),
    (0, 3),
    (3, 0),
    (1, 3),
    (-1, 3),
    (3, 1),
    (-3, 1),
    (2, 3),
    (-2, 3),
    (3, 2),
    (-3, 2),
    (0, 4),
    (4, 0),
    (1, 4),
    (-1, 4),
    (4, 1),
    (-4, 1),
    (3, 3),
    (-3, 3),
    (2, 4),
    (-2, 4),
    (4, 2),
    (-4, 2),
    (0, 5),
    (3, 4),
    (-3, 4),
    (4, 3),
    (-4, 3),
    (5, 0),
    (1, 5),
    (-1, 5),
    (5, 1),
    (-5, 1),
    (2, 5),
    (-2, 5),
    (5, 2),
    (-5, 2),
    (4, 4),
    (-4, 4),
    (3, 5),
    (-3, 5),
    (5, 3),
    (-5, 3),
    (0, 6),
    (6, 0),
    (1, 6),
    (-1, 6),
    (6, 1),
    (-6, 1),
    (2, 6),
    (-2, 6),
    (6, 2),
    (-6, 2),
    (4, 5),
    (-4, 5),
    (5, 4),
    (-5, 4),
    (3, 6),
    (-3, 6),
    (6, 3),
    (-6, 3),
    (0, 7),
    (7, 0),
    (1, 7),
    (-1, 7),
    (5, 5),
    (-5, 5),
    (7, 1),
    (-7, 1),
    (4, 6),
    (-4, 6),
    (6, 4),
    (-6, 4),
    (2, 7),
    (-2, 7),
    (7, 2),
    (-7, 2),
    (3, 7),
    (-3, 7),
    (7, 3),
    (-7, 3),
    (5, 6),
    (-5, 6),
    (6, 5),
    (-6, 5),
    (8, 0),
    (4, 7),
    (-4, 7),
    (7, 4),
    (-7, 4),
    (8, 1),
    (8, 2),
    (6, 6),
    (-6, 6),
    (8, 3),
    (5, 7),
    (-5, 7),
    (7, 5),
    (-7, 5),
    (8, 4),
    (6, 7),
    (-6, 7),
    (7, 6),
    (-7, 6),
    (8, 5),
    (7, 7),
    (-7, 7),
    (8, 6),
    (8, 7),
];

/// Meta prefix code assignment for the main image.
struct Meta {
    prefix_bits: u32,
    image: Vec<u32>,
    image_width: u32,
}

/// Decode entropy-coded pixels (literals, backward references, color
/// cache) for a `width` x `height` image.
fn decode_entropy(
    reader: &mut BitReader,
    width: u32,
    height: u32,
    cache_bits: u32,
    groups: &[Group],
    meta: Option<&Meta>,
) -> Result<Vec<u32>> {
    let total = width as usize * height as usize;
    let mut pixels = vec![0u32; total];
    let cache_size = if cache_bits == 0 {
        0
    } else {
        1usize << cache_bits
    };
    let mut cache = vec![0u32; cache_size];
    let insert_cache = |cache: &mut Vec<u32>, pixel: u32| {
        if cache_bits != 0 {
            let idx = (0x1e35_a7bdu32.wrapping_mul(pixel) >> (32 - cache_bits)) as usize;
            cache[idx] = pixel;
        }
    };
    let mut i = 0usize;
    while i < total {
        let group = match meta {
            Some(meta) => {
                let x = (i as u32) % width;
                let y = (i as u32) / width;
                let pos =
                    ((y >> meta.prefix_bits) * meta.image_width + (x >> meta.prefix_bits)) as usize;
                let code = ((meta.image[pos] >> 8) & 0xffff) as usize;
                groups
                    .get(code)
                    .ok_or(corrupt("VP8L meta prefix code out of range"))?
            }
            None => &groups[0],
        };
        let symbol = group.codes[0].decode(reader)? as u32;
        if symbol < 256 {
            let green = symbol;
            let red = group.codes[1].decode(reader)? as u32;
            let blue = group.codes[2].decode(reader)? as u32;
            let alpha = group.codes[3].decode(reader)? as u32;
            let pixel = (alpha << 24) | (red << 16) | (green << 8) | blue;
            pixels[i] = pixel;
            insert_cache(&mut cache, pixel);
            i += 1;
        } else if symbol < 256 + 24 {
            let length = prefix_value(reader, symbol - 256)? as usize;
            let dist_code = group.codes[4].decode(reader)? as u32;
            let distance_code = prefix_value(reader, dist_code)?;
            let distance = if distance_code > 120 {
                (distance_code - 120) as i64
            } else {
                let (dx, dy) = PLANE[(distance_code - 1) as usize];
                let dist = dx as i64 + dy as i64 * width as i64;
                if dist < 1 {
                    1
                } else {
                    dist
                }
            };
            if distance < 1 || distance as usize > i {
                return Err(corrupt("VP8L backward reference out of range"));
            }
            if i + length > total {
                return Err(corrupt("VP8L backward reference overruns image"));
            }
            let distance = distance as usize;
            for _ in 0..length {
                let pixel = pixels[i - distance];
                pixels[i] = pixel;
                insert_cache(&mut cache, pixel);
                i += 1;
            }
        } else {
            let idx = (symbol - 256 - 24) as usize;
            let pixel = *cache
                .get(idx)
                .ok_or(corrupt("VP8L color cache index out of range"))?;
            pixels[i] = pixel;
            insert_cache(&mut cache, pixel);
            i += 1;
        }
    }
    Ok(pixels)
}

/// Decode a subresolution image (transform data, entropy image, color
/// table): color-cache info and one prefix code group, no meta codes
/// and no transforms.
fn decode_subimage(reader: &mut BitReader, width: u32, height: u32) -> Result<Vec<u32>> {
    let cache_bits = read_cache_bits(reader)?;
    let groups = read_groups(reader, cache_bits, 1)?;
    decode_entropy(reader, width, height, cache_bits, &groups, None)
}

enum Transform {
    Predictor {
        size_bits: u32,
        image: Vec<u32>,
        image_width: u32,
        width: u32,
    },
    CrossColor {
        size_bits: u32,
        image: Vec<u32>,
        image_width: u32,
        width: u32,
    },
    SubtractGreen,
    ColorIndex {
        table: Vec<u32>,
        packing: u32,
        prev_width: u32,
    },
}

fn add_pixel(a: u32, b: u32) -> u32 {
    let mut out = 0u32;
    for shift in [24, 16, 8, 0] {
        let v = ((a >> shift) & 0xff).wrapping_add((b >> shift) & 0xff) & 0xff;
        out |= v << shift;
    }
    out
}

fn channel(pixel: u32, shift: u32) -> i32 {
    ((pixel >> shift) & 0xff) as i32
}

fn average2(a: u32, b: u32) -> u32 {
    let mut out = 0u32;
    for shift in [24, 16, 8, 0] {
        out |= ((((channel(a, shift) + channel(b, shift)) / 2) as u32) & 0xff) << shift;
    }
    out
}

fn clamp255(v: i32) -> u32 {
    v.clamp(0, 255) as u32
}

fn predict(mode: u32, l: u32, t: u32, tl: u32, tr: u32) -> Result<u32> {
    Ok(match mode {
        0 => 0xff00_0000,
        1 => l,
        2 => t,
        3 => tr,
        4 => tl,
        5 => average2(average2(l, tr), t),
        6 => average2(l, tl),
        7 => average2(l, t),
        8 => average2(tl, t),
        9 => average2(t, tr),
        10 => average2(average2(l, tl), average2(t, tr)),
        11 => {
            // Select whichever of L/T is closer (Manhattan) to L+T-TL.
            let mut dist_l = 0i32;
            let mut dist_t = 0i32;
            for shift in [24, 16, 8, 0] {
                let p = channel(l, shift) + channel(t, shift) - channel(tl, shift);
                dist_l += (p - channel(l, shift)).abs();
                dist_t += (p - channel(t, shift)).abs();
            }
            if dist_l < dist_t {
                l
            } else {
                t
            }
        }
        12 => {
            let mut out = 0u32;
            for shift in [24, 16, 8, 0] {
                out |=
                    clamp255(channel(l, shift) + channel(t, shift) - channel(tl, shift)) << shift;
            }
            out
        }
        13 => {
            let avg = average2(l, t);
            let mut out = 0u32;
            for shift in [24, 16, 8, 0] {
                let a = channel(avg, shift);
                out |= clamp255(a + (a - channel(tl, shift)) / 2) << shift;
            }
            out
        }
        _ => return Err(corrupt("bad VP8L predictor mode")),
    })
}

/// Decode a VP8L bitstream (the payload of a VP8L chunk).
fn decode_vp8l(data: &[u8]) -> Result<Image> {
    let mut reader = BitReader::new(data);
    if reader.read(8)? != 0x2f {
        return Err(corrupt("bad VP8L signature"));
    }
    let width = reader.read(14)? + 1;
    let height = reader.read(14)? + 1;
    let _alpha_is_used = reader.read(1)?;
    if reader.read(3)? != 0 {
        return Err(corrupt("bad VP8L version"));
    }
    decode_vp8l_payload(&mut reader, width, height)
}

/// Decode a VP8L stream after its header (also used for ALPH data,
/// which omits the signature and dimensions).
fn decode_vp8l_payload(mut reader: &mut BitReader, width: u32, height: u32) -> Result<Image> {
    if width as u64 * height as u64 > 100_000_000 {
        return Err(ImageError::Unsupported("VP8L image too large"));
    }

    // Transforms, in stream order. `cur_width` shrinks when a
    // color-indexing transform packs several pixels into one.
    let mut transforms: Vec<Transform> = Vec::new();
    let mut cur_width = width;
    while reader.read(1)? == 1 {
        let kind = reader.read(2)?;
        match kind {
            0 | 1 => {
                let size_bits = reader.read(3)? + 2;
                let tile = 1u32 << size_bits;
                let image_width = cur_width.div_ceil(tile);
                let image_height = height.div_ceil(tile);
                let image = decode_subimage(&mut reader, image_width, image_height)?;
                if kind == 0 {
                    transforms.push(Transform::Predictor {
                        size_bits,
                        image,
                        image_width,
                        width: cur_width,
                    });
                } else {
                    transforms.push(Transform::CrossColor {
                        size_bits,
                        image,
                        image_width,
                        width: cur_width,
                    });
                }
            }
            2 => transforms.push(Transform::SubtractGreen),
            3 => {
                let count = reader.read(8)? + 1;
                let coded = decode_subimage(&mut reader, count, 1)?;
                // The color table is subtraction-coded: each entry is the
                // previous entry plus the coded delta, per channel.
                let mut table = Vec::with_capacity(count as usize);
                for pixel in coded {
                    let entry = match table.last() {
                        Some(&prev) => add_pixel(prev, pixel),
                        None => pixel,
                    };
                    table.push(entry);
                }
                let packing = if count <= 2 {
                    8
                } else if count <= 4 {
                    4
                } else if count <= 16 {
                    2
                } else {
                    1
                };
                transforms.push(Transform::ColorIndex {
                    table,
                    packing,
                    prev_width: cur_width,
                });
                cur_width = cur_width.div_ceil(packing);
            }
            _ => return Err(corrupt("bad VP8L transform type")),
        }
    }

    // Main image: color cache info, optional meta prefix codes, prefix
    // code groups, then entropy-coded pixels.
    let cache_bits = read_cache_bits(&mut reader)?;
    let mut meta = None;
    let mut num_groups = 1usize;
    if reader.read(1)? == 1 {
        let prefix_bits = reader.read(3)? + 2;
        let tile = 1u32 << prefix_bits;
        let image_width = cur_width.div_ceil(tile);
        let image_height = height.div_ceil(tile);
        let image = decode_subimage(&mut reader, image_width, image_height)?;
        num_groups = image
            .iter()
            .map(|px| ((px >> 8) & 0xffff) as usize)
            .max()
            .unwrap_or(0)
            + 1;
        meta = Some(Meta {
            prefix_bits,
            image,
            image_width,
        });
    }
    let groups = read_groups(&mut reader, cache_bits, num_groups)?;
    let mut pixels = decode_entropy(
        &mut reader,
        cur_width,
        height,
        cache_bits,
        &groups,
        meta.as_ref(),
    )?;

    // Inverse transforms, in reverse stream order.
    for transform in transforms.iter().rev() {
        match transform {
            Transform::SubtractGreen => {
                for pixel in pixels.iter_mut() {
                    let green = (*pixel >> 8) & 0xff;
                    let red = ((*pixel >> 16) & 0xff).wrapping_add(green);
                    let blue = (*pixel & 0xff).wrapping_add(green);
                    *pixel = (*pixel & 0xff00_ff00) | (red << 16) | blue;
                }
            }
            Transform::ColorIndex {
                table,
                packing,
                prev_width,
            } => {
                let mut out = Vec::with_capacity(*prev_width as usize * height as usize);
                let bits = 8 / packing;
                let mask = (1u32 << bits) - 1;
                for y in 0..height {
                    let mut row = Vec::with_capacity(*prev_width as usize);
                    for x in 0..cur_width {
                        let green = (pixels[(y * cur_width + x) as usize] >> 8) & 0xff;
                        if *packing == 1 {
                            row.push(table.get(green as usize).copied().unwrap_or(0));
                        } else {
                            // Indices are packed least-significant first.
                            for k in 0..*packing {
                                let idx = (green >> (bits * k)) & mask;
                                row.push(table.get(idx as usize).copied().unwrap_or(0));
                            }
                        }
                    }
                    row.truncate(*prev_width as usize);
                    out.extend_from_slice(&row);
                }
                pixels = out;
                cur_width = *prev_width;
            }
            Transform::Predictor {
                size_bits,
                image,
                image_width,
                width: transform_width,
            } => {
                let w = *transform_width;
                let mut out = vec![0u32; pixels.len()];
                for y in 0..height {
                    for x in 0..w {
                        let i = (y * w + x) as usize;
                        let mode = (image
                            [((y >> size_bits) * image_width + (x >> size_bits)) as usize]
                            >> 8)
                            & 0xff;
                        let pred = if x == 0 && y == 0 {
                            0xff00_0000
                        } else if y == 0 {
                            out[i - 1]
                        } else if x == 0 {
                            out[i - w as usize]
                        } else {
                            let l = out[i - 1];
                            let t = out[i - w as usize];
                            let tl = out[i - w as usize - 1];
                            // On the rightmost column, TR wraps to the
                            // leftmost pixel of the same row.
                            let tr = if x + 1 < w {
                                out[i - w as usize + 1]
                            } else {
                                out[(y * w) as usize]
                            };
                            predict(mode, l, t, tl, tr)?
                        };
                        out[i] = add_pixel(pred, pixels[i]);
                    }
                }
                pixels = out;
            }
            Transform::CrossColor {
                size_bits,
                image,
                image_width,
                width: transform_width,
            } => {
                let w = *transform_width;
                for y in 0..height {
                    for x in 0..w {
                        let i = (y * w + x) as usize;
                        // Element packing: red = red_to_blue,
                        // green = green_to_blue, blue = green_to_red.
                        let element =
                            image[((y >> size_bits) * image_width + (x >> size_bits)) as usize];
                        let green_to_red = (element & 0xff) as u8 as i8 as i32;
                        let green_to_blue = ((element >> 8) & 0xff) as u8 as i8 as i32;
                        let red_to_blue = ((element >> 16) & 0xff) as u8 as i8 as i32;
                        let pixel = pixels[i];
                        let green = ((pixel >> 8) & 0xff) as u8 as i8 as i32;
                        let mut red = channel(pixel, 16);
                        let mut blue = channel(pixel, 0);
                        red = (red + ((green_to_red * green) >> 5)) & 0xff;
                        blue = (blue + ((green_to_blue * green) >> 5)) & 0xff;
                        let red_signed = red as u8 as i8 as i32;
                        blue = (blue + ((red_to_blue * red_signed) >> 5)) & 0xff;
                        pixels[i] = (pixel & 0xff00_ff00) | ((red as u32) << 16) | blue as u32;
                    }
                }
            }
        }
    }
    if cur_width != width || pixels.len() != width as usize * height as usize {
        return Err(corrupt("VP8L transform width mismatch"));
    }
    Ok(Image::new(width, height, pixels))
}

// ------------------------------------------------------------ VP8 lossy
//
// Key-frame decoding per RFC 6386. Probability tables are the spec
// constants from sections 11.5, 13.4 and 13.5, stored as comma lists
// beside this file and parsed at compile time.

const fn parse_table<const N: usize>(text: &str) -> [u8; N] {
    let bytes = text.as_bytes();
    let mut out = [0u8; N];
    let mut idx = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let mut value = 0u32;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                value = value * 10 + (bytes[i] - b'0') as u32;
                i += 1;
            }
            out[idx] = value as u8;
            idx += 1;
        } else {
            i += 1;
        }
    }
    assert!(idx == N);
    out
}

const KF_BMODE_PROB: [u8; 900] = parse_table(include_str!("vp8_bmode.txt"));
const COEF_UPDATE_PROBS: [u8; 1056] = parse_table(include_str!("vp8_coef_update.txt"));
const COEF_PROBS_DEFAULT: [u8; 1056] = parse_table(include_str!("vp8_coef_default.txt"));

const DC_QLOOKUP: [i32; 128] = [
    4, 5, 6, 7, 8, 9, 10, 10, 11, 12, 13, 14, 15, 16, 17, 17, 18, 19, 20, 20, 21, 21, 22, 22, 23,
    23, 24, 25, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 37, 38, 39, 40, 41, 42, 43, 44,
    45, 46, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67,
    68, 69, 70, 71, 72, 73, 74, 75, 76, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 91,
    93, 95, 96, 98, 100, 101, 102, 104, 106, 108, 110, 112, 114, 116, 118, 122, 124, 126, 128, 130,
    132, 134, 136, 138, 140, 143, 145, 148, 151, 154, 157,
];
const AC_QLOOKUP: [i32; 128] = [
    4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
    29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52,
    53, 54, 55, 56, 57, 58, 60, 62, 64, 66, 68, 70, 72, 74, 76, 78, 80, 82, 84, 86, 88, 90, 92, 94,
    96, 98, 100, 102, 104, 106, 108, 110, 112, 114, 116, 119, 122, 125, 128, 131, 134, 137, 140,
    143, 146, 149, 152, 155, 158, 161, 164, 167, 170, 173, 177, 181, 185, 189, 193, 197, 201, 205,
    209, 213, 217, 221, 225, 229, 234, 239, 245, 249, 254, 259, 264, 269, 274, 279, 284,
];

const ZIGZAG: [usize; 16] = [0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15];
const COEFF_BANDS: [usize; 16] = [0, 1, 2, 3, 6, 4, 5, 6, 6, 6, 6, 6, 6, 6, 6, 7];
const CAT_PROBS: [&[u8]; 6] = [
    &[159],
    &[165, 145],
    &[173, 148, 140],
    &[176, 155, 140, 135],
    &[180, 157, 141, 134, 130],
    &[254, 254, 243, 230, 196, 177, 153, 140, 133, 130, 129],
];
const CAT_BASE: [i32; 6] = [5, 7, 11, 19, 35, 67];

/// VP8 boolean entropy decoder (RFC 6386 section 7).
struct BoolDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    value: u32,
    count: i32,
}

impl<'a> BoolDecoder<'a> {
    fn new(data: &'a [u8]) -> BoolDecoder<'a> {
        let mut d = BoolDecoder {
            data,
            pos: 0,
            range: 255,
            value: 0,
            count: -8,
        };
        for _ in 0..2 {
            d.value = (d.value << 8) | d.next_byte() as u32;
        }
        d
    }
    fn next_byte(&mut self) -> u8 {
        let b = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b
    }
    fn read_bool(&mut self, prob: u8) -> bool {
        let split = 1 + (((self.range - 1) * prob as u32) >> 8);
        let bit = if self.value >= (split << 8) {
            self.range -= split;
            self.value -= split << 8;
            true
        } else {
            self.range = split;
            false
        };
        while self.range < 128 {
            self.value <<= 1;
            self.range <<= 1;
            self.count += 1;
            if self.count == 0 {
                self.count = -8;
                self.value |= self.next_byte() as u32;
            }
        }
        bit
    }
    fn literal(&mut self, bits: u32) -> u32 {
        let mut v = 0u32;
        for _ in 0..bits {
            v = (v << 1) | self.read_bool(128) as u32;
        }
        v
    }
    fn flag(&mut self) -> bool {
        self.read_bool(128)
    }
    /// Optional signed delta: flag, magnitude, sign.
    fn delta(&mut self, bits: u32) -> i32 {
        if self.flag() {
            let mag = self.literal(bits) as i32;
            if self.flag() {
                -mag
            } else {
                mag
            }
        } else {
            0
        }
    }
    fn tree(&mut self, tree: &[i8], probs: &[u8]) -> u8 {
        let mut node = 0i32;
        loop {
            let bit = self.read_bool(probs[(node >> 1) as usize]) as usize;
            node = tree[node as usize + bit] as i32;
            if node <= 0 {
                return (-node) as u8;
            }
        }
    }
}

const KF_YMODE_TREE: [i8; 8] = [-4, 2, 4, 6, 0, -1, -2, -3];
const KF_YMODE_PROBS: [u8; 4] = [145, 156, 163, 128];
const UV_MODE_TREE: [i8; 6] = [0, 2, -1, 4, -2, -3];
const UV_MODE_PROBS: [u8; 3] = [142, 114, 183];
const BMODE_TREE: [i8; 18] = [
    0, 2, -1, 4, -2, 6, 8, 12, -3, 10, -5, -6, -4, 14, -7, 16, -8, -9,
];
const SEGMENT_TREE: [i8; 6] = [2, 4, 0, -1, -2, -3];

#[derive(Clone, Copy, Default)]
struct MbInfo {
    segment: u8,
    skip: bool,
    y_mode: u8,
    b_modes: [u8; 16],
    uv_mode: u8,
}

#[allow(dead_code)] // filter fields parsed for completeness; loop filter not applied
struct Vp8Header {
    width: u32,
    height: u32,
    seg_enabled: bool,
    seg_update_map: bool,
    seg_abs: bool,
    seg_quant: [i32; 4],
    seg_probs: [u8; 3],
    filter_level: i32,
    seg_lf: [i32; 4],
    num_partitions: usize,
    quants: [(i32, i32); 3], // (dc, ac) for Y, Y2, UV at base qi
    quant_deltas: [i32; 5],
    base_qi: i32,
    coef_probs: [u8; 1056],
    skip_prob: Option<u8>,
}

impl Vp8Header {
    fn quants_for(&self, segment: u8) -> [(i32, i32); 3] {
        if !self.seg_enabled {
            return self.quants;
        }
        let qi = if self.seg_abs {
            self.seg_quant[segment as usize]
        } else {
            self.base_qi + self.seg_quant[segment as usize]
        }
        .clamp(0, 127);
        quant_factors(qi, &self.quant_deltas)
    }
}

fn quant_factors(qi: i32, deltas: &[i32; 5]) -> [(i32, i32); 3] {
    let idx = |d: i32| (qi + d).clamp(0, 127) as usize;
    let y_dc = DC_QLOOKUP[idx(deltas[0])];
    let y_ac = AC_QLOOKUP[qi as usize];
    let y2_dc = DC_QLOOKUP[idx(deltas[1])] * 2;
    let y2_ac = (AC_QLOOKUP[idx(deltas[2])] * 155 / 100).max(8);
    let uv_dc = DC_QLOOKUP[idx(deltas[3])].min(132);
    let uv_ac = AC_QLOOKUP[idx(deltas[4])];
    [(y_dc, y_ac), (y2_dc, y2_ac), (uv_dc, uv_ac)]
}

fn decode_vp8(data: &[u8]) -> Result<Image> {
    if data.len() < 10 {
        return Err(corrupt("short VP8 frame"));
    }
    let tag = data[0] as u32 | (data[1] as u32) << 8 | (data[2] as u32) << 16;
    if tag & 1 != 0 {
        return Err(ImageError::Unsupported("VP8 inter frame"));
    }
    let first_part_size = (tag >> 5) as usize;
    if data[3..6] != [0x9d, 0x01, 0x2a] {
        return Err(corrupt("bad VP8 start code"));
    }
    let width = (u16::from_le_bytes(data[6..8].try_into().unwrap()) & 0x3fff) as u32;
    let height = (u16::from_le_bytes(data[8..10].try_into().unwrap()) & 0x3fff) as u32;
    if width == 0 || height == 0 || width as u64 * height as u64 > 100_000_000 {
        return Err(corrupt("bad VP8 dimensions"));
    }
    let part0_end = 10 + first_part_size;
    if part0_end > data.len() {
        return Err(corrupt("VP8 first partition truncated"));
    }
    let mut d = BoolDecoder::new(&data[10..part0_end]);
    let _color_space = d.literal(1);
    let _clamping = d.literal(1);
    let mut header = Vp8Header {
        width,
        height,
        seg_enabled: d.flag(),
        seg_update_map: false,
        seg_abs: false,
        seg_quant: [0; 4],
        seg_probs: [255; 3],
        filter_level: 0,
        seg_lf: [0; 4],
        num_partitions: 1,
        quants: [(0, 0); 3],
        quant_deltas: [0; 5],
        base_qi: 0,
        coef_probs: COEF_PROBS_DEFAULT,
        skip_prob: None,
    };
    if header.seg_enabled {
        header.seg_update_map = d.flag();
        let update_feature = d.flag();
        if update_feature {
            header.seg_abs = d.flag();
            for seg in 0..4 {
                if d.flag() {
                    let mag = d.literal(7) as i32;
                    header.seg_quant[seg] = if d.flag() { -mag } else { mag };
                }
            }
            for seg in 0..4 {
                if d.flag() {
                    let mag = d.literal(6) as i32;
                    header.seg_lf[seg] = if d.flag() { -mag } else { mag };
                }
            }
        }
        if header.seg_update_map {
            for prob in &mut header.seg_probs {
                if d.flag() {
                    *prob = d.literal(8) as u8;
                }
            }
        }
    }
    let _filter_type = d.literal(1);
    header.filter_level = d.literal(6) as i32;
    let _sharpness = d.literal(3);
    if d.flag() {
        // mode/ref loop-filter delta adjustments (parsed, unused: the
        // loop filter itself is not applied).
        if d.flag() {
            for _ in 0..8 {
                if d.flag() {
                    let _mag = d.literal(6);
                    let _sign = d.flag();
                }
            }
        }
    }
    header.num_partitions = 1usize << d.literal(2);
    header.base_qi = d.literal(7) as i32;
    for delta in &mut header.quant_deltas {
        *delta = d.delta(4);
    }
    header.quants = quant_factors(header.base_qi, &header.quant_deltas);
    let _refresh_entropy = d.flag();
    for i in 0..1056 {
        if d.read_bool(COEF_UPDATE_PROBS[i]) {
            header.coef_probs[i] = d.literal(8) as u8;
        }
    }
    if d.flag() {
        header.skip_prob = Some(d.literal(8) as u8);
    }

    // Token partitions follow the first partition, preceded by the
    // 3-byte sizes of all but the last.
    let nparts = header.num_partitions;
    let mut partitions: Vec<BoolDecoder> = Vec::with_capacity(nparts);
    {
        let mut pos = part0_end;
        let mut sizes = Vec::new();
        for _ in 0..nparts.saturating_sub(1) {
            if pos + 3 > data.len() {
                return Err(corrupt("VP8 partition sizes truncated"));
            }
            sizes.push(read24(&data[pos..]) as usize);
            pos += 3;
        }
        for size in sizes {
            let end = pos.saturating_add(size).min(data.len());
            partitions.push(BoolDecoder::new(&data[pos..end]));
            pos = end;
        }
        partitions.push(BoolDecoder::new(&data[pos.min(data.len())..]));
    }

    let mb_cols = width.div_ceil(16) as usize;
    let mb_rows = height.div_ceil(16) as usize;

    // Macroblock modes from the first partition.
    let mut mbs: Vec<MbInfo> = Vec::with_capacity(mb_cols * mb_rows);
    let mut above_bmodes = vec![0u8; mb_cols * 4];
    for _row in 0..mb_rows {
        let mut left_bmodes = [0u8; 4];
        for col in 0..mb_cols {
            let mut mb = MbInfo::default();
            if header.seg_enabled && header.seg_update_map {
                mb.segment = d.tree(&SEGMENT_TREE, &header.seg_probs);
            }
            if let Some(prob) = header.skip_prob {
                mb.skip = d.read_bool(prob);
            }
            mb.y_mode = d.tree(&KF_YMODE_TREE, &KF_YMODE_PROBS);
            if mb.y_mode == 4 {
                for i in 0..16 {
                    let above = if i < 4 {
                        above_bmodes[col * 4 + i]
                    } else {
                        mb.b_modes[i - 4]
                    };
                    let left = if i % 4 == 0 {
                        left_bmodes[i / 4]
                    } else {
                        mb.b_modes[i - 1]
                    };
                    let probs = &KF_BMODE_PROB[(above as usize * 10 + left as usize) * 9..];
                    mb.b_modes[i] = d.tree(&BMODE_TREE, &probs[..9]);
                }
            } else {
                let implied = [0u8, 2, 3, 1][mb.y_mode as usize];
                mb.b_modes = [implied; 16];
            }
            mb.uv_mode = d.tree(&UV_MODE_TREE, &UV_MODE_PROBS);
            above_bmodes[col * 4..col * 4 + 4].copy_from_slice(&mb.b_modes[12..16]);
            left_bmodes = [mb.b_modes[3], mb.b_modes[7], mb.b_modes[11], mb.b_modes[15]];
            mbs.push(mb);
        }
    }

    // Reconstruction planes at macroblock granularity.
    let yw = mb_cols * 16;
    let yh = mb_rows * 16;
    let cw = mb_cols * 8;
    let ch = mb_rows * 8;
    let mut y_plane = vec![0u8; yw * yh];
    let mut u_plane = vec![0u8; cw * ch];
    let mut v_plane = vec![0u8; cw * ch];

    // Non-zero coefficient contexts: above per column, left per row.
    // Layout per macroblock column: Y x4, U x2, V x2, Y2 x1.
    let mut above_ctx = vec![false; mb_cols * 9];
    for row in 0..mb_rows {
        let mut left_ctx = [false; 9];
        for col in 0..mb_cols {
            let mb = mbs[row * mb_cols + col];
            let part = &mut partitions[row % nparts];
            let quants = header.quants_for(mb.segment);
            let mut coeffs = [[0i32; 16]; 25]; // 16 Y, 4 U, 4 V, Y2 at 24
            if !mb.skip {
                let base = col * 9;
                if mb.y_mode != 4 {
                    let ctx = above_ctx[base + 8] as usize + left_ctx[8] as usize;
                    let nz = decode_block(part, &header.coef_probs, 1, 0, ctx, &mut coeffs[24]);
                    above_ctx[base + 8] = nz;
                    left_ctx[8] = nz;
                }
                for i in 0..16 {
                    let (block_type, first) = if mb.y_mode == 4 { (3, 0) } else { (0, 1) };
                    let ctx = above_ctx[base + i % 4] as usize + left_ctx[i / 4] as usize;
                    let nz = decode_block(
                        part,
                        &header.coef_probs,
                        block_type,
                        first,
                        ctx,
                        &mut coeffs[i],
                    );
                    above_ctx[base + i % 4] = nz;
                    left_ctx[i / 4] = nz;
                }
                for plane in 0..2 {
                    for i in 0..4 {
                        let slot = 4 + plane * 2 + i % 2;
                        let ctx = above_ctx[base + slot] as usize
                            + left_ctx[4 + plane * 2 + i / 2] as usize;
                        let nz = decode_block(
                            part,
                            &header.coef_probs,
                            2,
                            0,
                            ctx,
                            &mut coeffs[16 + plane * 4 + i],
                        );
                        above_ctx[base + slot] = nz;
                        left_ctx[4 + plane * 2 + i / 2] = nz;
                    }
                }
            } else {
                let base = col * 9;
                for i in 0..8 {
                    above_ctx[base + i] = false;
                    left_ctx[i] = false;
                }
                // Y2 context persists across skipped/B_PRED macroblocks
                // only when this macroblock has no Y2 block; a skipped
                // non-B_PRED macroblock clears it.
                if mb.y_mode != 4 {
                    above_ctx[base + 8] = false;
                    left_ctx[8] = false;
                }
            }
            reconstruct_mb(
                &mb,
                &coeffs,
                &quants,
                col,
                row,
                &mut y_plane,
                yw,
                &mut u_plane,
                &mut v_plane,
                cw,
            );
        }
    }

    // YUV 4:2:0 (BT.601 limited range) to RGB, nearest chroma.
    let mut pixels = Vec::with_capacity(width as usize * height as usize);
    for y in 0..height as usize {
        for x in 0..width as usize {
            let yy = y_plane[y * yw + x] as i32;
            let u = u_plane[(y / 2) * cw + x / 2] as i32 - 128;
            let v = v_plane[(y / 2) * cw + x / 2] as i32 - 128;
            let yv = (yy - 16).max(0) * 76309;
            let r = (yv + 104597 * v + 32768) >> 16;
            let g = (yv - 25675 * u - 53279 * v + 32768) >> 16;
            let b = (yv + 132252 * u + 32768) >> 16;
            pixels.push(
                0xff00_0000
                    | ((r.clamp(0, 255) as u32) << 16)
                    | ((g.clamp(0, 255) as u32) << 8)
                    | b.clamp(0, 255) as u32,
            );
        }
    }
    Ok(Image::new(width, height, pixels))
}

/// Decode one 4x4 coefficient block; returns whether it has any
/// non-zero coefficient. Coefficients land in raster order.
fn decode_block(
    d: &mut BoolDecoder,
    coef_probs: &[u8; 1056],
    block_type: usize,
    first: usize,
    mut ctx: usize,
    out: &mut [i32; 16],
) -> bool {
    let mut has_coeffs = false;
    let mut prev_zero = false;
    for n in first..16 {
        let band = COEFF_BANDS[n];
        let probs = &coef_probs[((block_type * 8 + band) * 3 + ctx) * 11..];
        // Token tree: EOB is skipped right after a zero coefficient.
        let token = if prev_zero || d.read_bool(probs[0]) {
            if !d.read_bool(probs[1]) {
                0 // DCT_0
            } else if !d.read_bool(probs[2]) {
                1
            } else if !d.read_bool(probs[3]) {
                if !d.read_bool(probs[4]) {
                    2
                } else if !d.read_bool(probs[5]) {
                    3
                } else {
                    4
                }
            } else if !d.read_bool(probs[6]) {
                if !d.read_bool(probs[7]) {
                    10 // cat1
                } else {
                    11 // cat2
                }
            } else if !d.read_bool(probs[8]) {
                if !d.read_bool(probs[9]) {
                    12 // cat3
                } else {
                    13 // cat4
                }
            } else if !d.read_bool(probs[10]) {
                14 // cat5
            } else {
                15 // cat6
            }
        } else {
            return has_coeffs; // EOB
        };
        let value = match token {
            0 => 0,
            1..=4 => token,
            cat => {
                let cat = (cat - 10) as usize;
                let mut extra = 0i32;
                for &prob in CAT_PROBS[cat] {
                    extra = extra * 2 + d.read_bool(prob) as i32;
                }
                CAT_BASE[cat] + extra
            }
        };
        if value != 0 {
            has_coeffs = true;
            let signed = if d.read_bool(128) { -value } else { value };
            out[ZIGZAG[n]] = signed;
        }
        ctx = match value {
            0 => 0,
            1 => 1,
            _ => 2,
        };
        prev_zero = value == 0;
    }
    has_coeffs
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_mb(
    mb: &MbInfo,
    coeffs: &[[i32; 16]; 25],
    quants: &[(i32, i32); 3],
    col: usize,
    row: usize,
    y_plane: &mut [u8],
    yw: usize,
    u_plane: &mut [u8],
    v_plane: &mut [u8],
    cw: usize,
) {
    // Dequantize; Y2 goes through the inverse WHT into Y DCs.
    let mut blocks = [[0i32; 16]; 24];
    if mb.y_mode != 4 {
        let mut y2 = [0i32; 16];
        for i in 0..16 {
            y2[i] = coeffs[24][i] * if i == 0 { quants[1].0 } else { quants[1].1 };
        }
        let dcs = inverse_wht(&y2);
        for i in 0..16 {
            blocks[i][0] = dcs[i];
        }
    }
    for i in 0..16 {
        for j in 1..16 {
            blocks[i][j] = coeffs[i][j] * quants[0].1;
        }
        if mb.y_mode == 4 {
            blocks[i][0] = coeffs[i][0] * quants[0].0;
        }
    }
    for i in 16..24 {
        for j in 0..16 {
            blocks[i][j] = coeffs[i][j] * if j == 0 { quants[2].0 } else { quants[2].1 };
        }
    }

    // Luma prediction + residue, subblock by subblock so B_PRED sees
    // reconstructed neighbors within the macroblock.
    let (mx, my) = (col * 16, row * 16);
    if mb.y_mode == 4 {
        for i in 0..16 {
            let (bx, by) = (mx + (i % 4) * 4, my + (i / 4) * 4);
            let pred = predict_bpred(y_plane, yw, bx, by, mb.b_modes[i], col, row);
            add_residue(y_plane, yw, bx, by, &pred, &blocks[i]);
        }
    } else {
        let pred = predict_block(y_plane, yw, mx, my, 16, mb.y_mode);
        for i in 0..16 {
            let (bx, by) = (mx + (i % 4) * 4, my + (i / 4) * 4);
            let mut sub = [0u8; 16];
            for r in 0..4 {
                for c in 0..4 {
                    sub[r * 4 + c] = pred[(i / 4 * 4 + r) * 16 + i % 4 * 4 + c];
                }
            }
            add_residue(y_plane, yw, bx, by, &sub, &blocks[i]);
        }
    }
    // Chroma.
    let (cx, cy) = (col * 8, row * 8);
    for (plane, offset) in [(&mut *u_plane, 16usize), (&mut *v_plane, 20usize)] {
        let pred = predict_block(plane, cw, cx, cy, 8, mb.uv_mode);
        for i in 0..4 {
            let (bx, by) = (cx + (i % 2) * 4, cy + (i / 2) * 4);
            let mut sub = [0u8; 16];
            for r in 0..4 {
                for c in 0..4 {
                    sub[r * 4 + c] = pred[(i / 2 * 4 + r) * 8 + i % 2 * 4 + c];
                }
            }
            add_residue(plane, cw, bx, by, &sub, &blocks[offset + i]);
        }
    }
}

fn add_residue(
    plane: &mut [u8],
    stride: usize,
    bx: usize,
    by: usize,
    pred: &[u8; 16],
    coeffs: &[i32; 16],
) {
    let residue = inverse_dct(coeffs);
    for r in 0..4 {
        for c in 0..4 {
            let v = pred[r * 4 + c] as i32 + residue[r * 4 + c];
            plane[(by + r) * stride + bx + c] = v.clamp(0, 255) as u8;
        }
    }
}

/// 16x16 luma / 8x8 chroma prediction (DC, V, H, TM).
fn predict_block(
    plane: &[u8],
    stride: usize,
    x: usize,
    y: usize,
    size: usize,
    mode: u8,
) -> Vec<u8> {
    let above: Vec<u8> = (0..size)
        .map(|i| {
            if y == 0 {
                127
            } else {
                plane[(y - 1) * stride + x + i]
            }
        })
        .collect();
    let left: Vec<u8> = (0..size)
        .map(|i| {
            if x == 0 {
                129
            } else {
                plane[(y + i) * stride + x - 1]
            }
        })
        .collect();
    let top_left = if x == 0 {
        129
    } else if y == 0 {
        127
    } else {
        plane[(y - 1) * stride + x - 1]
    } as i32;
    let mut out = vec![0u8; size * size];
    match mode {
        0 => {
            // DC: average of available above/left, 128 at the corner.
            let dc = if x == 0 && y == 0 {
                128
            } else if y == 0 {
                (left.iter().map(|&v| v as u32).sum::<u32>() + size as u32 / 2) / size as u32
            } else if x == 0 {
                (above.iter().map(|&v| v as u32).sum::<u32>() + size as u32 / 2) / size as u32
            } else {
                let sum: u32 = above.iter().chain(&left).map(|&v| v as u32).sum();
                (sum + size as u32) / (2 * size as u32)
            };
            out.fill(dc as u8);
        }
        1 => {
            for r in 0..size {
                out[r * size..(r + 1) * size].copy_from_slice(&above);
            }
        }
        2 => {
            for r in 0..size {
                out[r * size..(r + 1) * size].fill(left[r]);
            }
        }
        _ => {
            for r in 0..size {
                for c in 0..size {
                    out[r * size + c] =
                        (left[r] as i32 + above[c] as i32 - top_left).clamp(0, 255) as u8;
                }
            }
        }
    }
    out
}

/// 4x4 B_PRED prediction (RFC 6386 section 12.3).
fn predict_bpred(
    plane: &[u8],
    stride: usize,
    bx: usize,
    by: usize,
    mode: u8,
    mb_col: usize,
    mb_row: usize,
) -> [u8; 16] {
    // Above row A[0..8] (with top-right extension rules), left column
    // L[0..4], and corner P.
    let mut a = [127u8; 8];
    if by > 0 {
        for i in 0..8 {
            let x = bx + i;
            a[i] = if x < stride {
                // Right-edge subblocks reuse the row above the
                // macroblock's top-right, which is exactly the plane
                // row above when by is inside the macroblock only for
                // the top subblock row; for lower rows the spec says
                // to use the pixels above subblock 3.
                if i >= 4 && bx % 16 == 12 && by % 16 != 0 {
                    if mb_row == 0 {
                        // No row above the top macroblock row: the
                        // spec fills above pixels with 127.
                        127
                    } else {
                        plane[(mb_row * 16 - 1) * stride
                            + (mb_col * 16 + 16 + (i - 4)).min(stride - 1)]
                    }
                } else {
                    plane[(by - 1) * stride + x]
                }
            } else {
                plane[(by - 1) * stride + stride - 1]
            };
        }
        // Rightmost macroblock column: extra pixels replicate the
        // last visible pixel of the row above the macroblock.
        if bx % 16 == 12 && bx + 8 > stride {
            let edge = if mb_row == 0 {
                127
            } else {
                plane[(mb_row * 16 - 1) * stride + stride - 1]
            };
            for i in 4..8 {
                if bx + i >= stride {
                    a[i] = edge;
                }
            }
        }
    }
    let mut l = [129u8; 4];
    if bx > 0 {
        for i in 0..4 {
            l[i] = plane[(by + i) * stride + bx - 1];
        }
    }
    let p = if bx == 0 {
        129
    } else if by == 0 {
        127
    } else {
        plane[(by - 1) * stride + bx - 1]
    };
    // Edge array E: L[3],L[2],L[1],L[0],P,A[0..4].
    let e = [l[3], l[2], l[1], l[0], p, a[0], a[1], a[2], a[3]];
    let avg2 = |x: u8, y: u8| ((x as u32 + y as u32 + 1) >> 1) as u8;
    let avg3 = |x: u8, y: u8, z: u8| ((x as u32 + 2 * y as u32 + z as u32 + 2) >> 2) as u8;
    // avg3p over A (index -1 is P) and over E/L.
    let a3 = |i: i32| -> u8 {
        let get = |j: i32| -> u8 {
            if j < 0 {
                p
            } else if j > 7 {
                a[7]
            } else {
                a[j as usize]
            }
        };
        avg3(get(i - 1), get(i), get(i + 1))
    };
    let e3 = |i: usize| avg3(e[i - 1], e[i], e[i + 1]);
    let mut b = [0u8; 16];
    let set = |b: &mut [u8; 16], r: usize, c: usize, v: u8| b[r * 4 + c] = v;
    match mode {
        0 => {
            let sum: u32 = a[..4].iter().chain(&l).map(|&v| v as u32).sum();
            b.fill(((sum + 4) >> 3) as u8);
        }
        1 => {
            for r in 0..4 {
                for c in 0..4 {
                    set(
                        &mut b,
                        r,
                        c,
                        (l[r] as i32 + a[c] as i32 - p as i32).clamp(0, 255) as u8,
                    );
                }
            }
        }
        2 => {
            for c in 0..4 {
                let v = a3(c as i32);
                for r in 0..4 {
                    set(&mut b, r, c, v);
                }
            }
        }
        3 => {
            let vals = [
                avg3(p, l[0], l[1]),
                avg3(l[0], l[1], l[2]),
                avg3(l[1], l[2], l[3]),
                avg3(l[2], l[3], l[3]),
            ];
            for r in 0..4 {
                for c in 0..4 {
                    set(&mut b, r, c, vals[r]);
                }
            }
        }
        4 => {
            // B_LD
            let v = [
                a3(1),
                a3(2),
                a3(3),
                a3(4),
                a3(5),
                a3(6),
                avg3(a[6], a[7], a[7]),
            ];
            for r in 0..4 {
                for c in 0..4 {
                    set(&mut b, r, c, v[r + c]);
                }
            }
        }
        5 => {
            // B_RD
            for r in 0..4 {
                for c in 0..4 {
                    set(&mut b, r, c, e3(4 + c as i32 as usize - r));
                }
            }
        }
        6 => {
            // B_VR
            set(&mut b, 3, 0, e3(2));
            set(&mut b, 2, 0, e3(3));
            let v = e3(4);
            set(&mut b, 3, 1, v);
            set(&mut b, 1, 0, v);
            let v = avg2(e[4], e[5]);
            set(&mut b, 2, 1, v);
            set(&mut b, 0, 0, v);
            let v = e3(5);
            set(&mut b, 3, 2, v);
            set(&mut b, 1, 1, v);
            let v = avg2(e[5], e[6]);
            set(&mut b, 2, 2, v);
            set(&mut b, 0, 1, v);
            let v = e3(6);
            set(&mut b, 3, 3, v);
            set(&mut b, 1, 2, v);
            let v = avg2(e[6], e[7]);
            set(&mut b, 2, 3, v);
            set(&mut b, 0, 2, v);
            set(&mut b, 1, 3, e3(7));
            set(&mut b, 0, 3, avg2(e[7], e[8]));
        }
        7 => {
            // B_VL
            set(&mut b, 0, 0, avg2(a[0], a[1]));
            set(&mut b, 1, 0, a3(1));
            let v = avg2(a[1], a[2]);
            set(&mut b, 2, 0, v);
            set(&mut b, 0, 1, v);
            let v = a3(2);
            set(&mut b, 1, 1, v);
            set(&mut b, 3, 0, v);
            let v = avg2(a[2], a[3]);
            set(&mut b, 2, 1, v);
            set(&mut b, 0, 2, v);
            let v = a3(3);
            set(&mut b, 3, 1, v);
            set(&mut b, 1, 2, v);
            let v = avg2(a[3], a[4]);
            set(&mut b, 2, 2, v);
            set(&mut b, 0, 3, v);
            let v = a3(4);
            set(&mut b, 3, 2, v);
            set(&mut b, 1, 3, v);
            set(&mut b, 2, 3, a3(5));
            set(&mut b, 3, 3, a3(6));
        }
        8 => {
            // B_HD
            set(&mut b, 3, 0, avg2(e[0], e[1]));
            set(&mut b, 3, 1, e3(1));
            let v = avg2(e[1], e[2]);
            set(&mut b, 2, 0, v);
            set(&mut b, 3, 2, v);
            let v = e3(2);
            set(&mut b, 2, 1, v);
            set(&mut b, 3, 3, v);
            let v = avg2(e[2], e[3]);
            set(&mut b, 2, 2, v);
            set(&mut b, 1, 0, v);
            let v = e3(3);
            set(&mut b, 2, 3, v);
            set(&mut b, 1, 1, v);
            let v = avg2(e[3], e[4]);
            set(&mut b, 1, 2, v);
            set(&mut b, 0, 0, v);
            let v = e3(4);
            set(&mut b, 1, 3, v);
            set(&mut b, 0, 1, v);
            set(&mut b, 0, 2, e3(5));
            set(&mut b, 0, 3, e3(6));
        }
        _ => {
            // B_HU
            set(&mut b, 0, 0, avg2(l[0], l[1]));
            set(&mut b, 0, 1, avg3(l[0], l[1], l[2]));
            let v = avg2(l[1], l[2]);
            set(&mut b, 0, 2, v);
            set(&mut b, 1, 0, v);
            let v = avg3(l[1], l[2], l[3]);
            set(&mut b, 0, 3, v);
            set(&mut b, 1, 1, v);
            let v = avg2(l[2], l[3]);
            set(&mut b, 1, 2, v);
            set(&mut b, 2, 0, v);
            let v = avg3(l[2], l[3], l[3]);
            set(&mut b, 1, 3, v);
            set(&mut b, 2, 1, v);
            for r in 2..4 {
                for c in 0..4 {
                    if !(r == 2 && c < 2) {
                        set(&mut b, r, c, l[3]);
                    }
                }
            }
        }
    }
    b
}

/// Inverse Walsh-Hadamard transform (RFC 6386 section 14.3).
fn inverse_wht(input: &[i32; 16]) -> [i32; 16] {
    let mut tmp = [0i32; 16];
    for i in 0..4 {
        let a1 = input[i] + input[12 + i];
        let b1 = input[4 + i] + input[8 + i];
        let c1 = input[4 + i] - input[8 + i];
        let d1 = input[i] - input[12 + i];
        tmp[i] = a1 + b1;
        tmp[4 + i] = c1 + d1;
        tmp[8 + i] = a1 - b1;
        tmp[12 + i] = d1 - c1;
    }
    let mut out = [0i32; 16];
    for r in 0..4 {
        let ip = &tmp[r * 4..r * 4 + 4];
        let a1 = ip[0] + ip[3];
        let b1 = ip[1] + ip[2];
        let c1 = ip[1] - ip[2];
        let d1 = ip[0] - ip[3];
        out[r * 4] = (a1 + b1 + 3) >> 3;
        out[r * 4 + 1] = (c1 + d1 + 3) >> 3;
        out[r * 4 + 2] = (a1 - b1 + 3) >> 3;
        out[r * 4 + 3] = (d1 - c1 + 3) >> 3;
    }
    out
}

/// Inverse DCT (RFC 6386 section 14.4), exact integer arithmetic.
fn inverse_dct(input: &[i32; 16]) -> [i32; 16] {
    const COS: i32 = 20091; // sqrt(2)*cos(pi/8) - 1, 16.16 fixed point
    const SIN: i32 = 35468; // sqrt(2)*sin(pi/8)
    let mut tmp = [0i32; 16];
    for i in 0..4 {
        let a1 = input[i] + input[8 + i];
        let b1 = input[i] - input[8 + i];
        let c1 = ((input[4 + i] * SIN) >> 16) - (input[12 + i] + ((input[12 + i] * COS) >> 16));
        let d1 = (input[4 + i] + ((input[4 + i] * COS) >> 16)) + ((input[12 + i] * SIN) >> 16);
        tmp[i] = a1 + d1;
        tmp[12 + i] = a1 - d1;
        tmp[4 + i] = b1 + c1;
        tmp[8 + i] = b1 - c1;
    }
    let mut out = [0i32; 16];
    for r in 0..4 {
        let ip = &tmp[r * 4..r * 4 + 4];
        let a1 = ip[0] + ip[2];
        let b1 = ip[0] - ip[2];
        let c1 = ((ip[1] * SIN) >> 16) - (ip[3] + ((ip[3] * COS) >> 16));
        let d1 = (ip[1] + ((ip[1] * COS) >> 16)) + ((ip[3] * SIN) >> 16);
        out[r * 4] = (a1 + d1 + 4) >> 3;
        out[r * 4 + 3] = (a1 - d1 + 4) >> 3;
        out[r * 4 + 1] = (b1 + c1 + 4) >> 3;
        out[r * 4 + 2] = (b1 - c1 + 4) >> 3;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::decode_image;

    fn fixture(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks_exact(2)
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
                let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    fn checksum(image: &Image) -> u64 {
        let mut chk = 0u64;
        for &pixel in &image.pixels {
            chk = chk.wrapping_mul(1_000_003) ^ pixel as u64;
        }
        chk
    }

    #[test]
    fn lossless_gradient() {
        // PIL: 64x48 RGB gradient, lossless method 6, exact.
        let data = fixture(include_str!("webp_fixture_grad.hex"));
        let image = decode_image(&data).unwrap();
        assert_eq!((image.width, image.height), (64, 48));
        for y in 0..48u32 {
            for x in 0..64u32 {
                let expected = 0xff00_0000 | ((x * 4) << 16) | ((y * 5) << 8) | ((x + y) * 2);
                assert_eq!(image.pixel(x, y), expected, "at {x},{y}");
            }
        }
    }

    #[test]
    fn lossless_alpha() {
        // PIL: 40x30 RGBA gradient, lossless method 6, exact (RGB of
        // fully transparent pixels preserved).
        let data = fixture(include_str!("webp_fixture_alpha.hex"));
        let image = decode_webp(&data).unwrap();
        assert_eq!((image.width, image.height), (40, 30));
        for y in 0..30u32 {
            for x in 0..40u32 {
                let expected = ((x * 6) << 24) | ((x * 6) << 16) | ((y * 8) << 8) | 128;
                assert_eq!(image.pixel(x, y), expected, "at {x},{y}");
            }
        }
    }

    #[test]
    fn lossless_color_indexing() {
        // PIL: 32x32 four-color blocks (color-indexing transform) and a
        // 16x16 two-color checkerboard (packed indices).
        let data = fixture(include_str!("webp_fixture_few.hex"));
        let image = decode_webp(&data).unwrap();
        let colors = [0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xffff_ff00];
        for y in 0..32u32 {
            for x in 0..32u32 {
                assert_eq!(
                    image.pixel(x, y),
                    colors[((x / 4 + y / 4) % 4) as usize],
                    "at {x},{y}"
                );
            }
        }
        let data = fixture(include_str!("webp_fixture_checker.hex"));
        let image = decode_webp(&data).unwrap();
        for y in 0..16u32 {
            for x in 0..16u32 {
                let expected = if (x + y) % 2 == 1 {
                    0xffff_0000
                } else {
                    0xff00_00ff
                };
                assert_eq!(image.pixel(x, y), expected, "at {x},{y}");
            }
        }
    }

    #[test]
    fn lossless_photo_meta_and_cache() {
        // PIL: 128x96 synthetic photo, lossless method 3. Exercises
        // predictor + cross-color transforms, meta prefix codes, and
        // the color cache. Expected values from PIL's own decoding.
        let data = fixture(include_str!("webp_fixture_photo.hex"));
        let image = decode_webp(&data).unwrap();
        assert_eq!((image.width, image.height), (128, 96));
        assert_eq!(image.pixels[0], 0xff00_0000);
        assert_eq!(image.pixels[image.pixels.len() / 2], 0xff30_0000);
        assert_eq!(*image.pixels.last().unwrap(), 0xff60_c021);
        assert_eq!(checksum(&image), 0x0eb7_ab30_458c_a600);
    }

    #[test]
    fn lossless_tiny_and_solid() {
        let data = fixture(include_str!("webp_fixture_tiny.hex"));
        let image = decode_webp(&data).unwrap();
        assert_eq!((image.width, image.height), (1, 1));
        assert_eq!(image.pixels[0], 0xff0a_141e);

        let data = fixture(include_str!("webp_fixture_solid.hex"));
        let image = decode_webp(&data).unwrap();
        assert_eq!((image.width, image.height), (50, 50));
        assert!(image.pixels.iter().all(|&p| p == 0xff07_4db1));
    }

    #[test]
    fn vp8x_wrapping_lossless() {
        // Wrap the gradient VP8L chunk in a VP8X container.
        let simple = fixture(include_str!("webp_fixture_grad.hex"));
        let vp8l_chunk = &simple[12..];
        let mut data = Vec::new();
        data.extend_from_slice(b"RIFF");
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(b"WEBP");
        data.extend_from_slice(b"VP8X");
        data.extend_from_slice(&10u32.to_le_bytes());
        data.extend_from_slice(&[0, 0, 0, 0]); // flags + reserved
        data.extend_from_slice(&[63, 0, 0]); // canvas width - 1
        data.extend_from_slice(&[47, 0, 0]); // canvas height - 1
        data.extend_from_slice(vp8l_chunk);
        let image = decode_webp(&data).unwrap();
        assert_eq!((image.width, image.height), (64, 48));
        assert_eq!(image.pixel(63, 47), 0xfffc_ebdc);
    }

    fn channel_sums(image: &Image) -> [u64; 4] {
        let mut sums = [0u64; 4];
        for &p in &image.pixels {
            for (i, shift) in [24, 16, 8, 0].iter().enumerate() {
                sums[i] += ((p >> shift) & 0xff) as u64;
            }
        }
        sums
    }

    fn assert_close(image: &Image, x: u32, y: u32, expected: (i32, i32, i32, i32), tol: i32) {
        let p = image.pixel(x, y);
        let got = (
            ((p >> 24) & 0xff) as i32,
            ((p >> 16) & 0xff) as i32,
            ((p >> 8) & 0xff) as i32,
            (p & 0xff) as i32,
        );
        for (g, e) in [got.0, got.1, got.2, got.3]
            .iter()
            .zip([expected.0, expected.1, expected.2, expected.3])
        {
            assert!(
                (g - e).abs() <= tol,
                "at {x},{y}: got {got:?}, want {expected:?}"
            );
        }
    }

    #[test]
    fn lossy_vp8_decodes() {
        // PIL: lossy quality 80, 64x48 gradient. Reference values are
        // PIL/libwebp's decode; tolerance covers the missing loop
        // filter and chroma upsampling differences.
        let data = fixture(include_str!("webp_fixture_lossy.hex"));
        let image = decode_webp(&data).unwrap();
        assert_eq!((image.width, image.height), (64, 48));
        assert_close(&image, 0, 0, (255, 1, 2, 6), 12);
        assert_close(&image, 32, 24, (255, 127, 122, 112), 12);
        assert_close(&image, 63, 47, (255, 255, 234, 216), 12);
        let sums = channel_sums(&image);
        for (got, want) in sums.iter().zip([783360u64, 386896, 360480, 337256]) {
            assert!((*got as i64 - want as i64).abs() < 20000, "sums {sums:?}");
        }
    }

    #[test]
    fn lossy_vp8_with_alpha() {
        // PIL: VP8X+ALPH+VP8, 40x30, alpha = x*6 exactly.
        let data = fixture(include_str!("webp_fixture_lossy_alpha.hex"));
        let image = decode_webp(&data).unwrap();
        assert_eq!((image.width, image.height), (40, 30));
        for y in 0..30u32 {
            for x in 0..40u32 {
                assert_eq!((image.pixel(x, y) >> 24) & 0xff, x * 6, "alpha at {x},{y}");
            }
        }
        assert_close(&image, 39, 29, (234, 238, 228, 133), 12);
        assert_close(&image, 20, 15, (120, 118, 119, 130), 12);
    }

    #[test]
    fn animated_webp_composites() {
        // PIL: 3 frames, 64x48, orange square moving right on blue,
        // durations 100/200/300 ms, loop forever. Later frames are
        // cropped sub-rectangles composited over the previous canvas.
        let data = fixture(include_str!("webp_fixture_anim.hex"));
        let anim = decode_webp_animation(&data).unwrap();
        assert_eq!((anim.width, anim.height), (64, 48));
        assert_eq!(anim.loop_count, None);
        assert_eq!(anim.frames.len(), 3);
        assert_eq!(
            anim.frames.iter().map(|f| f.delay_ms).collect::<Vec<_>>(),
            vec![100, 200, 300]
        );
        let want_sums = [
            [783360u64, 155909, 148338, 534284],
            [783360, 158193, 147056, 531060],
            [783360, 159579, 147390, 529784],
        ];
        for (frame, want) in anim.frames.iter().zip(want_sums) {
            assert_close(&frame.image, 0, 0, (255, 22, 42, 199), 12);
            let sums = channel_sums(&frame.image);
            for (got, w) in sums.iter().zip(want) {
                assert!(
                    (*got as i64 - w as i64).abs() < 20000,
                    "sums {sums:?} want {want:?}"
                );
            }
        }
        // decode_webp returns the first frame.
        let first = decode_webp(&data).unwrap();
        assert_eq!(first.pixels, anim.frames[0].image.pixels);
    }

    #[test]
    fn corrupt_inputs_error() {
        assert!(decode_webp(b"RIFF\x04\x00\x00\x00WEBP").is_err());
        assert!(decode_webp(b"not a webp file at all").is_err());
        let data = fixture(include_str!("webp_fixture_grad.hex"));
        // Truncations at several points must error, not panic.
        for cut in [12, 20, 24, 30, data.len() - 1] {
            assert!(decode_webp(&data[..cut]).is_err(), "cut {cut}");
        }
        // Corrupt the VP8L signature byte.
        let mut bad = data.clone();
        bad[20] = 0x00;
        assert!(decode_webp(&bad).is_err());
        // Mutations throughout the stream must not panic.
        for i in (20..data.len()).step_by(3) {
            let mut mutated = data.clone();
            mutated[i] ^= 0xff;
            let _ = decode_webp(&mutated);
        }
        // Same for lossy VP8 and animated files.
        for name in [
            include_str!("webp_fixture_lossy.hex"),
            include_str!("webp_fixture_lossy_alpha.hex"),
            include_str!("webp_fixture_anim.hex"),
        ] {
            let data = fixture(name);
            for cut in [12, 20, 30, data.len() / 2, data.len() - 1] {
                let _ = decode_webp(&data[..cut]);
            }
            for i in (12..data.len()).step_by(5) {
                let mut mutated = data.clone();
                mutated[i] ^= 0xff;
                let _ = decode_webp_animation(&mutated);
            }
        }
    }

    fn riff(parts: &[u8]) -> Vec<u8> {
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((parts.len() + 4) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(parts);
        out
    }
    fn chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(0);
        }
        out
    }
    fn vp8l_payload() -> Vec<u8> {
        let tiny = fixture(include_str!("webp_fixture_tiny.hex"));
        tiny[20..].to_vec()
    }
    fn vp8x(flags: u8) -> Vec<u8> {
        chunk(b"VP8X", &[flags, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }
    #[test]
    fn proof44_container_strictness() {
        let tiny = fixture(include_str!("webp_fixture_tiny.hex"));
        // Nonzero RIFF size that disagrees with the file length.
        let mut bad = tiny.clone();
        bad[4] = bad[4].wrapping_add(2);
        assert!(decode_webp(&bad).is_err(), "RIFF size lie");
        // Trailing garbage inside the declared RIFF bounds.
        let mut parts = chunk(b"VP8L", &vp8l_payload());
        parts.push(0xAA);
        assert!(decode_webp(&riff(&parts)).is_err(), "trailing byte");
        // Duplicate image chunk: readers disagree on which wins.
        let mut parts = chunk(b"VP8L", &vp8l_payload());
        parts.extend(chunk(b"VP8L", &vp8l_payload()));
        assert!(decode_webp(&riff(&parts)).is_err(), "duplicate VP8L");
        // VP8X must be first, exactly 10 bytes, reserved bits/bytes zero.
        let mut parts = chunk(b"VP8L", &vp8l_payload());
        parts.extend(vp8x(0));
        assert!(decode_webp(&riff(&parts)).is_err(), "VP8X not first");
        let mut parts = chunk(b"VP8X", &[0u8; 11]);
        parts.extend(chunk(b"VP8L", &vp8l_payload()));
        assert!(decode_webp(&riff(&parts)).is_err(), "VP8X length 11");
        for flags in [0x01u8, 0x40, 0x80] {
            let mut parts = vp8x(flags);
            parts.extend(chunk(b"VP8L", &vp8l_payload()));
            assert!(
                decode_webp(&riff(&parts)).is_err(),
                "VP8X reserved flag {flags:#x}"
            );
        }
        let mut parts = chunk(b"VP8X", &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        parts.extend(chunk(b"VP8L", &vp8l_payload()));
        assert!(decode_webp(&riff(&parts)).is_err(), "VP8X reserved byte");
        // Odd-sized chunk without its pad byte / with nonzero pad.
        assert!(chunks(b"ABCD\x01\0\0\0X").is_err(), "missing pad");
        assert!(chunks(b"ABCD\x01\0\0\0X\xff").is_err(), "nonzero pad");
        // ALPH reserved header bits and raw payload overrun.
        assert!(
            decode_alpha(&[0x10, 7], 1, 1).is_err(),
            "ALPH reserved bits"
        );
        assert!(
            decode_alpha(&[0, 7, 8], 1, 1).is_err(),
            "raw ALPH extra byte"
        );
        // Duplicate ALPH / ALPH paired with VP8L (alpha already in-band).
        let payload = vp8l_payload();
        let alph: &[u8] = &[0, 200];
        assert!(decode_still(&[(*b"ALPH", alph), (*b"VP8L", &payload)], None, None, true).is_err());
    }
    #[test]
    fn proof44_animation_strictness() {
        let frame = |x2: u8, flags: u8| {
            let mut hdr = vec![x2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, flags];
            hdr.extend(chunk(b"VP8L", &vp8l_payload()));
            chunk(b"ANMF", &hdr)
        };
        let anim = chunk(b"ANIM", &[0, 0, 0, 255, 0, 0]);
        let build = |middle: &[u8], fr: &[u8]| {
            let mut parts = vp8x(0x02);
            parts.extend_from_slice(middle);
            parts.extend_from_slice(fr);
            riff(&parts)
        };
        assert!(decode_webp_animation(&build(&anim, &frame(0, 0))).is_ok());
        // Short ANIM must not silently default background/loop.
        assert!(
            decode_webp_animation(&build(&chunk(b"ANIM", &[0, 0, 0]), &frame(0, 0))).is_err(),
            "short ANIM"
        );
        // Duplicate ANIM.
        let mut dup = anim.clone();
        dup.extend(anim.clone());
        assert!(
            decode_webp_animation(&build(&dup, &frame(0, 0))).is_err(),
            "duplicate ANIM"
        );
        // ANMF without ANIM.
        assert!(
            decode_webp_animation(&build(&[], &frame(0, 0))).is_err(),
            "ANMF without ANIM"
        );
        // Frame rect escaping the canvas must not silently clip.
        assert!(
            decode_webp_animation(&build(&anim, &frame(1, 0))).is_err(),
            "frame outside canvas"
        );
        // Reserved ANMF flag bits.
        assert!(
            decode_webp_animation(&build(&anim, &frame(0, 0x04))).is_err(),
            "ANMF reserved flags"
        );
    }

    #[test]
    fn proof77_webp_alpha_coherence_and_frame_cap() {
        // Lossy 64x48 VP8 payload from the fixture.
        let lossy = fixture(include_str!("webp_fixture_lossy.hex"));
        let vp8_size = u32::from_le_bytes(lossy[16..20].try_into().unwrap()) as usize;
        let vp8 = &lossy[20..20 + vp8_size];
        let vp8x64 = |flags: u8| chunk(b"VP8X", &[flags, 0, 0, 0, 63, 0, 0, 47, 0, 0]);
        let alph = chunk(b"ALPH", &{
            let mut a = vec![0u8];
            a.extend_from_slice(&vec![200u8; 64 * 48]);
            a
        });
        // Canonical: alpha flag set, ALPH before VP8.
        let mut parts = vp8x64(0x10);
        parts.extend(alph.clone());
        parts.extend(chunk(b"VP8 ", vp8));
        assert!(decode_webp(&riff(&parts)).is_ok(), "alpha canonical");
        // ALPH present but the VP8X alpha flag is clear: readers
        // disagree on whether the image is transparent.
        let mut parts = vp8x64(0);
        parts.extend(alph.clone());
        parts.extend(chunk(b"VP8 ", vp8));
        assert!(
            decode_webp(&riff(&parts)).is_err(),
            "ALPH without alpha flag"
        );
        // Alpha flag set but no ALPH chunk follows.
        let mut parts = vp8x64(0x10);
        parts.extend(chunk(b"VP8 ", vp8));
        assert!(
            decode_webp(&riff(&parts)).is_err(),
            "alpha flag without ALPH"
        );
        // ALPH after the image chunk it modifies.
        let mut parts = vp8x64(0x10);
        parts.extend(chunk(b"VP8 ", vp8));
        parts.extend(alph);
        assert!(decode_webp(&riff(&parts)).is_err(), "ALPH after VP8");

        // Animated frame count is capped like GIF: each frame is
        // a full-canvas clone, so an unbounded ANMF chain is a
        // memory amplification.
        let frame = {
            let mut hdr = vec![0u8; 16];
            hdr[12] = 100;
            hdr.extend(chunk(b"VP8L", &vp8l_payload()));
            chunk(b"ANMF", &hdr)
        };
        let mut parts = vp8x(0x02);
        parts.extend(chunk(b"ANIM", &[0, 0, 0, 255, 0, 0]));
        for _ in 0..10_001 {
            parts.extend(frame.clone());
        }
        assert!(
            decode_webp_animation(&riff(&parts)).is_err(),
            "animation frame flood"
        );
    }
}
