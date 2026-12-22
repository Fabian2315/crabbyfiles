//! GIF87a/GIF89a decoding from the public specification, std only.
//!
//! Supports global/local color tables, LZW-compressed image data,
//! interlacing, graphic control extensions (transparency, delay, disposal
//! methods 0-3), and the NETSCAPE2.0 looping extension. Animation frames
//! are composited onto the logical screen, so every returned frame is a
//! full-canvas ARGB8888 image ready to display.
//!
//! Disposal method 2 ("restore to background") clears the frame rectangle
//! to transparent, matching browser behavior, rather than to the GIF
//! background color.

use crate::image::{Image, ImageError};

type Result<T> = std::result::Result<T, ImageError>;

fn corrupt(msg: &'static str) -> ImageError {
    ImageError::Corrupt(msg)
}

/// Caps mirroring APNG (viewer anim.rs): canvas pixels aligned
/// with the 100M still-image cap, plus frame-count and total
/// composited-pixel caps so many-frame GIFs cannot force
/// unbounded canvas clones.
const GIF_MAX_PIXELS: u64 = 100_000_000;
const GIF_MAX_FRAMES: usize = 10_000;
const GIF_MAX_COMPOSITED_PIXELS: u64 = 128 * 1024 * 1024;

/// One composited animation frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GifFrame {
    pub image: Image,
    /// Display duration in milliseconds (GIF stores hundredths).
    pub delay_ms: u32,
}

/// A decoded GIF: canvas size plus every composited frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GifAnimation {
    pub width: u32,
    pub height: u32,
    pub frames: Vec<GifFrame>,
    /// `None` if no looping extension, `Some(0)` for loop forever.
    pub loop_count: Option<u16>,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or(corrupt("truncated GIF"))?;
        self.pos += 1;
        Ok(b)
    }
    fn u16le(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes([self.u8()?, self.u8()?]))
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(corrupt("GIF overflow"))?;
        let s = self
            .data
            .get(self.pos..end)
            .ok_or(corrupt("truncated GIF"))?;
        self.pos = end;
        Ok(s)
    }
    /// Read a sub-block chain, returning the concatenated payload.
    fn sub_blocks(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let n = self.u8()? as usize;
            if n == 0 {
                return Ok(out);
            }
            out.extend_from_slice(self.bytes(n)?);
        }
    }
    /// Read a sub-block chain keeping block boundaries: GCE and
    /// application extensions have exact block shapes that a
    /// concatenated payload would let a hostile file forge
    /// across boundaries.
    fn sub_block_list(&mut self) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        loop {
            let n = self.u8()? as usize;
            if n == 0 {
                return Ok(out);
            }
            // Per-block allocations must not amplify a chain of
            // 1-byte blocks without bound.
            if out.len() >= 8192 {
                return Err(corrupt("GIF extension sub-block count cap"));
            }
            out.push(self.bytes(n)?.to_vec());
        }
    }
    fn skip_sub_blocks(&mut self) -> Result<()> {
        loop {
            let n = self.u8()? as usize;
            if n == 0 {
                return Ok(());
            }
            self.bytes(n)?;
        }
    }
}

fn read_color_table(r: &mut Reader, size_code: u8) -> Result<Vec<[u8; 3]>> {
    let count = 1usize << (size_code + 1);
    let raw = r.bytes(count * 3)?;
    Ok(raw.chunks_exact(3).map(|c| [c[0], c[1], c[2]]).collect())
}

/// GIF LZW decompression. `min_code_size` is the initial code width in bits.
fn lzw_decode(data: &[u8], min_code_size: u8, expected: usize) -> Result<Vec<u8>> {
    if !(2..=8).contains(&min_code_size) {
        return Err(corrupt("GIF bad LZW minimum code size"));
    }
    let clear = 1u16 << min_code_size;
    let eoi = clear + 1;
    let mut table: Vec<Vec<u8>> = Vec::with_capacity(4096);
    let reset = |table: &mut Vec<Vec<u8>>| {
        table.clear();
        for i in 0..clear {
            table.push(vec![i as u8]);
        }
        table.push(Vec::new()); // clear code slot
        table.push(Vec::new()); // end-of-information slot
    };
    reset(&mut table);
    let mut code_size = min_code_size as u32 + 1;
    let mut prev: Option<Vec<u8>> = None;
    let mut saw_eoi = false;
    let mut first = true;
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut bit_pos = 0usize;
    let total_bits = data.len() * 8;
    loop {
        if bit_pos + code_size as usize > total_bits {
            break;
        }
        // Codes are packed LSB-first.
        let byte = bit_pos / 8;
        let shift = bit_pos % 8;
        let mut v = 0u32;
        for i in 0..3 {
            if byte + i < data.len() {
                v |= (data[byte + i] as u32) << (8 * i);
            }
        }
        let code = ((v >> shift) & ((1u32 << code_size) - 1)) as u16;
        bit_pos += code_size as usize;
        if first && code != clear {
            // The encoder must open with a clear code; a stream
            // starting mid-dictionary is forged/truncated.
            return Err(corrupt("GIF LZW missing leading clear code"));
        }
        first = false;
        if code == eoi {
            saw_eoi = true;
            break;
        }
        if out.len() == expected {
            return Err(corrupt("GIF LZW data after complete image"));
        }
        if code == clear {
            reset(&mut table);
            code_size = min_code_size as u32 + 1;
            prev = None;
            continue;
        }
        let entry: Vec<u8> = if (code as usize) < table.len() && !table[code as usize].is_empty() {
            table[code as usize].clone()
        } else if code as usize == table.len() {
            // KwKwK case: entry is prev + first byte of prev.
            let p = prev
                .as_ref()
                .ok_or(corrupt("GIF LZW code without prefix"))?;
            let mut e = p.clone();
            e.push(p[0]);
            e
        } else {
            return Err(corrupt("GIF LZW code out of range"));
        };
        out.extend_from_slice(&entry);
        if out.len() > expected {
            return Err(corrupt("GIF LZW output too large"));
        }
        if let Some(p) = &prev {
            if table.len() < 4096 {
                let mut e = p.clone();
                e.push(entry[0]);
                table.push(e);
                // Grow the code width when the next available code no
                // longer fits. The decoder's table lags the encoder's by
                // one entry, hence the comparison against 2^code_size - 1
                // entries... in practice: bump when table length reaches
                // the current width's capacity.
                if table.len() == (1usize << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
        }
        prev = Some(entry);
    }
    if !saw_eoi || out.len() != expected {
        return Err(corrupt("GIF LZW output size mismatch"));
    }
    // Only zero padding bits to the byte boundary may follow
    // EOI; extra bytes are a second, hidden payload.
    let remaining = total_bits - bit_pos;
    if remaining >= 8 {
        return Err(corrupt("GIF LZW bytes after end code"));
    }
    for i in 0..remaining {
        let p = bit_pos + i;
        if data[p / 8] >> (p % 8) & 1 != 0 {
            return Err(corrupt("GIF LZW nonzero padding after end code"));
        }
    }
    Ok(out)
}

#[derive(Default, Clone, Copy)]
struct GraphicControl {
    disposal: u8,
    delay_ms: u32,
    transparent_index: Option<u8>,
}

/// Decode a GIF into its composited animation frames.
pub fn decode_gif_animation(data: &[u8]) -> Result<GifAnimation> {
    let mut r = Reader { data, pos: 0 };
    let header = r.bytes(6)?;
    if header != b"GIF87a" && header != b"GIF89a" {
        return Err(ImageError::Unsupported("not a GIF"));
    }
    let is89 = header == b"GIF89a";
    let width = r.u16le()? as u32;
    let height = r.u16le()? as u32;
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err(corrupt("GIF bad logical screen size"));
    }
    let canvas_pixels = width as u64 * height as u64;
    if canvas_pixels > GIF_MAX_PIXELS {
        return Err(ImageError::Unsupported("GIF exceeds the 100M-pixel cap"));
    }
    let packed = r.u8()?;
    // Sort flag and table-size bits name the global table;
    // set without one they are forged header fields.
    if packed & 0x80 == 0 && packed & 0x0f != 0 {
        return Err(corrupt("GIF logical screen table fields without table"));
    }
    let bg_index = r.u8()?;
    let _aspect = r.u8()?;
    let global_table = if packed & 0x80 != 0 {
        Some(read_color_table(&mut r, packed & 0x07)?)
    } else {
        None
    };
    match &global_table {
        Some(table) if bg_index as usize >= table.len() => {
            return Err(corrupt("GIF background index out of range"));
        }
        // Without a global table the background index names
        // nothing; a nonzero value is a forged header.
        None if bg_index != 0 => {
            return Err(corrupt("GIF background index without global table"));
        }
        _ => {}
    }

    let mut canvas = vec![0u32; canvas_pixels as usize];
    let mut frames: Vec<GifFrame> = Vec::new();
    let mut loop_count: Option<u16> = None;
    let mut gce = GraphicControl::default();
    let mut gce_pending = false;
    // State needed to apply the previous frame's disposal before drawing
    // the next frame.
    let mut prev_rect: Option<(u32, u32, u32, u32)> = None;
    let mut prev_disposal = 0u8;
    let mut saved_canvas: Option<Vec<u32>> = None;

    loop {
        // The trailer is required; EOF without it is a truncated
        // stream, not a complete animation.
        let introducer = r.u8()?;
        match introducer {
            0x3B => {
                if gce_pending {
                    return Err(corrupt("GIF graphic control with no image"));
                }
                break; // trailer
            }
            0x21 => {
                // Extensions were introduced by GIF89a; an 87a
                // stream carrying one is mislabelled/forged.
                if !is89 {
                    return Err(corrupt("GIF87a extension block"));
                }
                let label = r.u8()?;
                match label {
                    0xF9 => {
                        // Graphic control extension: exactly one
                        // 4-byte block, one per image, disposal
                        // 0-3 (4-7 are undefined), reserved bits 0.
                        if gce_pending {
                            return Err(corrupt("GIF duplicate graphic control"));
                        }
                        let blocks = r.sub_block_list()?;
                        if blocks.len() != 1 || blocks[0].len() != 4 {
                            return Err(corrupt("GIF bad graphic control block"));
                        }
                        let block = &blocks[0];
                        let p = block[0];
                        if p & 0xE0 != 0 || (p >> 2) & 0x07 > 3 || (p & 1 == 0 && block[3] != 0) {
                            return Err(corrupt("GIF bad graphic control flags"));
                        }
                        gce = GraphicControl {
                            disposal: (p >> 2) & 0x07,
                            delay_ms: u16::from_le_bytes([block[1], block[2]]) as u32 * 10,
                            transparent_index: if p & 1 != 0 { Some(block[3]) } else { None },
                        };
                        gce_pending = true;
                    }
                    0xFF => {
                        // Application extension: first block is the
                        // exact 11-byte identifier, then sub-blocks.
                        // NETSCAPE2.0 carries one 3-byte loop block
                        // and may appear once.
                        let blocks = r.sub_block_list()?;
                        if blocks.is_empty() || blocks[0].len() != 11 {
                            return Err(corrupt("GIF bad application extension"));
                        }
                        if &blocks[0][..] == b"NETSCAPE2.0" {
                            if !frames.is_empty()
                                || loop_count.is_some()
                                || blocks.len() != 2
                                || blocks[1].len() != 3
                                || blocks[1][0] != 1
                            {
                                return Err(corrupt("GIF bad/duplicate looping extension"));
                            }
                            loop_count = Some(u16::from_le_bytes([blocks[1][1], blocks[1][2]]));
                        }
                    }
                    0xFE => r.skip_sub_blocks()?, // comment
                    0x01 => {
                        // Plain text: first block is the exact
                        // 12-byte text-grid header, then text.
                        // The grid must fit the canvas, cells must
                        // be nonzero, and fg/bg must name global
                        // table entries.
                        let blocks = r.sub_block_list()?;
                        if blocks.is_empty() || blocks[0].len() != 12 {
                            return Err(corrupt("GIF bad plain text extension"));
                        }
                        let h = &blocks[0];
                        let field = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]) as u32;
                        let (left, top, gw, gh) = (field(0), field(2), field(4), field(6));
                        let table_len = global_table.as_ref().map_or(0, |t| t.len());
                        if gw == 0
                            || gh == 0
                            || left + gw > width
                            || top + gh > height
                            || h[8] == 0
                            || h[9] == 0
                            || h[10] as usize >= table_len
                            || h[11] as usize >= table_len
                        {
                            return Err(corrupt("GIF plain text grid out of range"));
                        }
                    }
                    _ => return Err(corrupt("GIF unknown extension label")),
                }
            }
            0x2C => {
                if frames.len() >= GIF_MAX_FRAMES
                    || canvas_pixels * (frames.len() as u64 + 1) > GIF_MAX_COMPOSITED_PIXELS
                {
                    return Err(ImageError::Unsupported(
                        "GIF exceeds frame/composited-pixel cap",
                    ));
                }
                // Image descriptor.
                let left = r.u16le()? as u32;
                let top = r.u16le()? as u32;
                let w = r.u16le()? as u32;
                let h = r.u16le()? as u32;
                let ipacked = r.u8()?;
                if ipacked & 0x18 != 0 || (ipacked & 0x80 == 0 && ipacked & 0x27 != 0) {
                    return Err(corrupt("GIF image descriptor reserved bits"));
                }
                if w == 0 || h == 0 || left + w > width || top + h > height {
                    return Err(corrupt("GIF image rectangle outside canvas"));
                }
                let local_table = if ipacked & 0x80 != 0 {
                    Some(read_color_table(&mut r, ipacked & 0x07)?)
                } else {
                    None
                };
                let table = local_table
                    .as_ref()
                    .or(global_table.as_ref())
                    .ok_or(corrupt("GIF image without color table"))?;
                if let Some(idx) = gce.transparent_index {
                    if idx as usize >= table.len() {
                        return Err(corrupt("GIF transparent index out of range"));
                    }
                }
                let interlaced = ipacked & 0x40 != 0;
                let min_code = r.u8()?;
                // Literal codes 0..2^min_code must be able to
                // name every color-table index.
                let depth = table.len().trailing_zeros() as u8;
                if min_code < depth.max(2) {
                    return Err(corrupt("GIF LZW minimum code below table depth"));
                }
                let compressed = r.sub_blocks()?;
                let indices = lzw_decode(&compressed, min_code, (w * h) as usize)?;

                // Apply previous frame's disposal.
                match prev_disposal {
                    2 => {
                        if let Some((x, y, pw, ph)) = prev_rect {
                            for row in y..y + ph {
                                for col in x..x + pw {
                                    canvas[(row * width + col) as usize] = 0;
                                }
                            }
                        }
                    }
                    3 => {
                        if let Some(saved) = saved_canvas.take() {
                            canvas = saved;
                        }
                    }
                    _ => {}
                }
                if gce.disposal == 3 {
                    saved_canvas = Some(canvas.clone());
                }

                // Row order: interlaced GIFs store rows in four passes.
                let row_order: Vec<u32> = if interlaced {
                    let mut order = Vec::with_capacity(h as usize);
                    for (start, step) in [(0, 8), (4, 8), (2, 4), (1, 2)] {
                        let mut y = start;
                        while y < h {
                            order.push(y);
                            y += step;
                        }
                    }
                    order
                } else {
                    (0..h).collect()
                };
                for (src_row, &dst_row) in row_order.iter().enumerate() {
                    for x in 0..w {
                        let idx = indices[src_row * w as usize + x as usize];
                        if Some(idx) == gce.transparent_index {
                            continue;
                        }
                        let [cr, cg, cb] = *table
                            .get(idx as usize)
                            .ok_or(corrupt("GIF color index out of range"))?;
                        canvas[((top + dst_row) * width + left + x) as usize] =
                            0xFF00_0000 | ((cr as u32) << 16) | ((cg as u32) << 8) | cb as u32;
                    }
                }
                frames.push(GifFrame {
                    image: Image::new(width, height, canvas.clone()),
                    delay_ms: gce.delay_ms,
                });
                prev_rect = Some((left, top, w, h));
                prev_disposal = gce.disposal;
                gce = GraphicControl::default();
                gce_pending = false;
            }
            _ => return Err(corrupt("GIF unknown block introducer")),
        }
    }
    if r.pos != data.len() {
        return Err(corrupt("GIF trailing data after trailer"));
    }
    if frames.is_empty() {
        return Err(corrupt("GIF has no image frames"));
    }
    Ok(GifAnimation {
        width,
        height,
        frames,
        loop_count,
    })
}

/// Decode a GIF to a single image (the first composited frame).
pub fn decode_gif(data: &[u8]) -> Result<Image> {
    Ok(decode_gif_animation(data)?.frames.swap_remove(0).image)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Fixtures generated with PIL (see crate history); expected pixels were
    // read back through PIL as ground truth.
    const SIMPLE: &str = include_str!("gif_fixture_simple.hex");
    const INTERLACED: &str = include_str!("gif_fixture_interlaced.hex");
    const TRANS: &str = include_str!("gif_fixture_trans.hex");
    const ANIM: &str = include_str!("gif_fixture_anim.hex");
    const ANIM3: &str = include_str!("gif_fixture_anim3.hex");

    #[test]
    fn simple_and_interlaced_match() {
        let a = decode_gif(&unhex(SIMPLE)).unwrap();
        let b = decode_gif(&unhex(INTERLACED)).unwrap();
        assert_eq!((a.width, a.height), (16, 12));
        assert_eq!(a, b, "interlace deordering must reproduce the image");
        // Palette entry i is (i, 255-i, 7i mod 256); pixel (x,y) index is
        // (3x+5y) mod 16.
        for y in 0..12u32 {
            for x in 0..16u32 {
                let i = (3 * x + 5 * y) % 16;
                let expect = 0xFF00_0000 | (i << 16) | ((255 - i) << 8) | ((7 * i) % 256);
                assert_eq!(a.pixel(x, y), expect, "pixel {x},{y}");
            }
        }
    }

    #[test]
    fn transparency() {
        let img = decode_gif(&unhex(TRANS)).unwrap();
        assert_eq!((img.width, img.height), (10, 8));
        for y in 0..8u32 {
            for x in 0..10u32 {
                let p = img.pixel(x, y);
                if (x + y) % 2 == 1 {
                    assert_eq!(p, 0xFFFF_0000, "opaque red at {x},{y}");
                } else {
                    assert_eq!(p >> 24, 0, "transparent at {x},{y}");
                }
            }
        }
    }

    #[test]
    fn animation_disposal_and_delays() {
        let anim = decode_gif_animation(&unhex(ANIM)).unwrap();
        assert_eq!(anim.frames.len(), 3);
        assert_eq!(anim.loop_count, Some(0));
        let delays: Vec<u32> = anim.frames.iter().map(|f| f.delay_ms).collect();
        assert_eq!(delays, vec![100, 200, 50]);
        // Frame 0: red square at (2..8, 2..6) on dark gray.
        assert_eq!(anim.frames[0].image.pixel(3, 3), 0xFFFF_0000);
        assert_eq!(anim.frames[0].image.pixel(0, 0), 0xFF14_1414);
        // Frame 1 is a full-canvas frame: green square on gray.
        assert_eq!(anim.frames[1].image.pixel(5, 5), 0xFF00_FF00);
        assert_eq!(anim.frames[1].image.pixel(2, 2), 0xFF14_1414);
        // Frame 2: frame 1 disposal was 2 = clear its (full-canvas)
        // rectangle to transparent; frame 2 itself covers (4,4)-(12,10)
        // with gray plus the blue square.
        assert_eq!(anim.frames[2].image.pixel(7, 7), 0xFF00_00FF);
        assert_eq!(anim.frames[2].image.pixel(5, 5), 0xFF14_1414);
        assert_eq!(anim.frames[2].image.pixel(0, 0) >> 24, 0);
        assert_eq!(anim.frames[2].image.pixel(2, 2) >> 24, 0);
    }

    #[test]
    fn animation_disposal_restore_previous() {
        let anim = decode_gif_animation(&unhex(ANIM3)).unwrap();
        assert_eq!(anim.loop_count, Some(3));
        assert_eq!(anim.frames.len(), 3);
        // Frame 1 disposal 3: frame 2 starts from the canvas as it was
        // before frame 1 (red square on gray), then blue square drawn.
        assert_eq!(anim.frames[2].image.pixel(2, 2), 0xFFFF_0000);
        assert_eq!(anim.frames[2].image.pixel(0, 0), 0xFF14_1414);
        assert_eq!(anim.frames[2].image.pixel(7, 7), 0xFF00_00FF);
        assert_eq!(anim.frames[2].image.pixel(5, 5), 0xFF14_1414);
    }

    #[test]
    fn crafted_huge_canvas_named_error() {
        // 16384x16384 = 268M px > 100M cap, header only.
        let mut d = b"GIF89a".to_vec();
        d.extend_from_slice(&16384u16.to_le_bytes());
        d.extend_from_slice(&16384u16.to_le_bytes());
        d.extend_from_slice(&[0, 0, 0, 0x3B]);
        assert_eq!(
            decode_gif_animation(&d).unwrap_err(),
            ImageError::Unsupported("GIF exceeds the 100M-pixel cap")
        );
    }

    #[test]
    fn corrupt_inputs_error() {
        assert!(decode_gif(b"").is_err());
        assert!(decode_gif(b"GIF89a").is_err());
        assert!(decode_gif(b"NOTGIF123456").is_err());
        let mut d = unhex(SIMPLE);
        d.truncate(40);
        assert!(decode_gif(&d).is_err());
    }

    #[test]
    fn proof42_gif_structure_strict() {
        let good = unhex(SIMPLE);
        assert!(decode_gif(&good).is_ok());
        // Trailing junk after trailer, missing trailer refuse.
        let mut trailing = good.clone();
        trailing.extend_from_slice(b"junk");
        assert!(decode_gif(&trailing).is_err(), "trailing");
        assert!(decode_gif(&good[..good.len() - 1]).is_err(), "no trailer");
        // Minimal 1x1 GIF builder: global table 2 entries.
        let base = |mid: &[u8]| -> Vec<u8> {
            let mut d = b"GIF89a".to_vec();
            d.extend_from_slice(&1u16.to_le_bytes());
            d.extend_from_slice(&1u16.to_le_bytes());
            d.extend_from_slice(&[0x80, 0, 0]); // GCT flag, size 2, bg 0
            d.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
            d.extend_from_slice(mid);
            // Image descriptor 1x1 at 0,0, min code 2, one pixel idx 0:
            // LZW codes clear(4),0,eoi(5) at 3 bits = 0b101_000_100.
            d.extend_from_slice(&[
                0x2c,
                0,
                0,
                0,
                0,
                1,
                0,
                1,
                0,
                0,
                2,
                2,
                0b0100_0100,
                0b0000_0001,
                0,
                0x3b,
            ]);
            d
        };
        assert!(decode_gif(&base(&[])).is_ok(), "minimal");
        // GCE with disposal 7 (undefined), GCE block longer than 4,
        // transparent index outside the color table refuse.
        assert!(
            decode_gif(&base(&[0x21, 0xf9, 4, 0b0001_1100, 0, 0, 0, 0])).is_err(),
            "disposal 7"
        );
        assert!(
            decode_gif(&base(&[0x21, 0xf9, 5, 0, 0, 0, 0, 9, 0])).is_err(),
            "gce len 5"
        );
        assert!(
            decode_gif(&base(&[0x21, 0xf9, 4, 1, 0, 0, 7, 0])).is_err(),
            "transparent idx"
        );
        // NETSCAPE2.0 forged across a short first block, and a
        // duplicate looping extension, refuse.
        let forged = [
            0x21, 0xff, 5, b'N', b'E', b'T', b'S', b'C', 6, b'A', b'P', b'E', b'2', b'.', b'0', 3,
            1, 0, 0, 0,
        ];
        assert!(decode_gif(&base(&forged)).is_err(), "forged netscape");
        let mut dup = vec![0x21, 0xff, 11];
        dup.extend_from_slice(b"NETSCAPE2.0");
        dup.extend_from_slice(&[3, 1, 0, 0, 0]);
        let mut dup2 = dup.clone();
        dup2.extend_from_slice(&dup);
        assert!(decode_gif(&base(&dup2)).is_err(), "dup loop ext");
        assert_eq!(
            decode_gif_animation(&base(&dup)).unwrap().loop_count,
            Some(0)
        );
    }
    #[test]
    fn proof63_gif_extension_and_lzw_strict() {
        let base = |header: &[u8; 6], mid: &[u8], img: &[u8]| -> Vec<u8> {
            let mut d = header.to_vec();
            d.extend_from_slice(&1u16.to_le_bytes());
            d.extend_from_slice(&1u16.to_le_bytes());
            d.extend_from_slice(&[0x80, 0, 0]);
            d.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
            d.extend_from_slice(mid);
            d.extend_from_slice(img);
            d.extend_from_slice(&[0x3b]);
            d
        };
        let img: &[u8] = &[
            0x2c,
            0,
            0,
            0,
            0,
            1,
            0,
            1,
            0,
            0,
            2,
            2,
            0b0100_0100,
            0b0000_0001,
            0,
        ];
        assert!(decode_gif(&base(b"GIF89a", &[], img)).is_ok());
        assert!(decode_gif(&base(b"GIF87a", &[], img)).is_ok(), "87a plain");
        // Extensions are GIF89a-only.
        assert!(
            decode_gif(&base(b"GIF87a", &[0x21, 0xf9, 4, 0, 0, 0, 0, 0], img)).is_err(),
            "87a gce"
        );
        assert!(
            decode_gif(&base(b"GIF87a", &[0x21, 0xfe, 1, b'x', 0], img)).is_err(),
            "87a comment"
        );
        // Unknown extension label and malformed plain-text header refuse.
        assert!(
            decode_gif(&base(b"GIF89a", &[0x21, 0x99, 1, b'x', 0], img)).is_err(),
            "unknown ext"
        );
        assert!(
            decode_gif(&base(b"GIF89a", &[0x21, 0x01, 5, 0, 0, 0, 0, 0, 0], img)).is_err(),
            "plain text hdr"
        );
        assert!(
            decode_gif(&base(
                b"GIF89a",
                &[0x21, 0x01, 12, 0, 0, 0, 0, 1, 0, 1, 0, 8, 8, 0, 0, 1, b'x', 0],
                img
            ))
            .is_ok(),
            "plain text ok"
        );
        // Dangling GCE at trailer (no image follows it) refuses.
        let mut dangling = base(b"GIF89a", &[], img);
        dangling.truncate(dangling.len() - 1);
        dangling.extend_from_slice(&[0x21, 0xf9, 4, 0, 0, 0, 0, 0, 0x3b]);
        assert!(decode_gif(&dangling).is_err(), "dangling gce");
        // Looping extension after the first frame refuses.
        let mut late = base(b"GIF89a", &[], img);
        late.truncate(late.len() - 1);
        late.extend_from_slice(&[0x21, 0xff, 11]);
        late.extend_from_slice(b"NETSCAPE2.0");
        late.extend_from_slice(&[3, 1, 0, 0, 0, 0x3b]);
        assert!(decode_gif(&late).is_err(), "late loop ext");
        // LZW: pixels complete but no EOI code refuses
        // (codes clear,0 at 3 bits = 0b000_100, padded).
        let no_eoi: &[u8] = &[0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 1, 0b0000_0100, 0];
        assert!(
            decode_gif(&base(b"GIF89a", &[], no_eoi)).is_err(),
            "missing eoi"
        );
        // Extra sub-block bytes after EOI refuse.
        let extra: &[u8] = &[
            0x2c,
            0,
            0,
            0,
            0,
            1,
            0,
            1,
            0,
            0,
            2,
            3,
            0b0100_0100,
            0b0000_0001,
            0,
            0,
        ];
        assert!(
            decode_gif(&base(b"GIF89a", &[], extra)).is_err(),
            "bytes after eoi"
        );
        // Nonzero padding bits after EOI in the final byte refuse:
        // clear,0,eoi = 9 bits; set a padding bit in byte 1.
        let pad: &[u8] = &[
            0x2c,
            0,
            0,
            0,
            0,
            1,
            0,
            1,
            0,
            0,
            2,
            2,
            0b0100_0100,
            0b0000_0011,
            0,
        ];
        assert!(
            decode_gif(&base(b"GIF89a", &[], pad)).is_err(),
            "nonzero pad"
        );
        // Minimum code size must cover the color table: 16-entry
        // global table with min code 2 cannot name indices 4..15.
        let mut d = b"GIF89a".to_vec();
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&[0x83, 0, 0]);
        d.extend_from_slice(&[0u8; 48]);
        d.extend_from_slice(img);
        d.push(0x3b);
        assert!(decode_gif(&d).is_err(), "min code below table depth");
        // Background index nonzero with no global table refuses.
        let mut d = b"GIF89a".to_vec();
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&[0x00, 7, 0]);
        // local table 2 entries on the image
        d.extend_from_slice(&[
            0x2c,
            0,
            0,
            0,
            0,
            1,
            0,
            1,
            0,
            0x80,
            0,
            0,
            0,
            255,
            255,
            255,
            2,
            1,
            0b0100_0100,
            0,
            0x3b,
        ]);
        assert!(decode_gif(&d).is_err(), "bg index without gct");
    }

    #[test]
    fn proof77_gif_canonical_fields_and_lzw() {
        // 1x1, global table of 2, one pixel index 0.
        let build = |packed: u8, mid: &[u8], img_packed: u8, lzw: &[u8]| -> Vec<u8> {
            let mut d = b"GIF89a".to_vec();
            d.extend_from_slice(&1u16.to_le_bytes());
            d.extend_from_slice(&1u16.to_le_bytes());
            d.extend_from_slice(&[packed, 0, 0]);
            if packed & 0x80 != 0 {
                d.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
            }
            d.extend_from_slice(mid);
            d.extend_from_slice(&[0x2c, 0, 0, 0, 0, 1, 0, 1, 0, img_packed]);
            if img_packed & 0x80 != 0 {
                d.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
            }
            d.push(2); // LZW minimum code size
            d.push(lzw.len() as u8);
            d.extend_from_slice(lzw);
            d.extend_from_slice(&[0, 0x3b]);
            d
        };
        // clear(4),0,eoi(5) at 3 bits.
        let good_lzw: &[u8] = &[0b0100_0100, 0b0000_0001];
        assert!(
            decode_gif(&build(0x80, &[], 0, good_lzw)).is_ok(),
            "canonical"
        );
        // Sort flag / table-size bits set while the matching
        // color table flag is clear: forged header fields.
        assert!(
            decode_gif(&build(0x08, &[], 0x80, good_lzw)).is_err(),
            "lsd sort without gct"
        );
        assert!(
            decode_gif(&build(0x01, &[], 0x80, good_lzw)).is_err(),
            "lsd size without gct"
        );
        assert!(
            decode_gif(&build(0x80, &[], 0x20, good_lzw)).is_err(),
            "descriptor sort without lct"
        );
        assert!(
            decode_gif(&build(0x80, &[], 0x01, good_lzw)).is_err(),
            "descriptor size without lct"
        );
        // Graphic control: transparent index byte must be zero
        // when the transparency flag is clear.
        assert!(
            decode_gif(&build(0x80, &[0x21, 0xf9, 4, 0, 0, 0, 1, 0], 0, good_lzw)).is_err(),
            "gce transparent index without flag"
        );
        // Plain text grid must fit the canvas, have nonzero cell
        // size, and name real color-table entries.
        let plain = |hdr: [u8; 12]| {
            let mut mid = vec![0x21, 0x01, 12];
            mid.extend_from_slice(&hdr);
            mid.extend_from_slice(&[1, b'x', 0]);
            build(0x80, &mid, 0, good_lzw)
        };
        assert!(
            decode_gif(&plain([0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1])).is_ok(),
            "plain text canonical"
        );
        assert!(
            decode_gif(&plain([0, 0, 0, 0, 2, 0, 1, 0, 1, 1, 0, 1])).is_err(),
            "plain text grid escapes canvas"
        );
        assert!(
            decode_gif(&plain([0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1])).is_err(),
            "plain text zero cell width"
        );
        assert!(
            decode_gif(&plain([0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 7, 1])).is_err(),
            "plain text fg index out of range"
        );
        assert!(
            decode_gif(&plain([0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 7])).is_err(),
            "plain text bg index out of range"
        );
        // LZW stream must open with a clear code, and no code
        // (not even clear) may follow the completed image
        // before the end code.
        assert!(
            decode_gif(&build(0x80, &[], 0, &[0b0010_1000])).is_err(),
            "lzw without leading clear"
        );
        assert!(
            decode_gif(&build(0x80, &[], 0, &[0x04, 0x0b])).is_err(),
            "lzw clear after complete image"
        );
        // Extension sub-block chains are capped: thousands of
        // 1-byte blocks must not amplify into per-block
        // allocations without bound.
        let mut mid = vec![0x21, 0xff, 11];
        mid.extend_from_slice(b"UNKNOWNAPP!");
        for _ in 0..9000 {
            mid.extend_from_slice(&[1, b'x']);
        }
        mid.push(0);
        assert!(
            decode_gif(&build(0x80, &mid, 0, good_lzw)).is_err(),
            "extension sub-block flood"
        );
    }
}
