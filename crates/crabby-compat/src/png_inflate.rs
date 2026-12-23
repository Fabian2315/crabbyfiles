//! Bounded zlib (RFC 1950) / DEFLATE (RFC 1951) validation of
//! a clipboard PNG's concatenated IDAT payload, pure std with
//! no dependencies (this crate carries none, and no flate /
//! inflate crate exists in the workspace to reuse).
//!
//! The structural PNG check in `guest_agent` proves chunk
//! framing and CRCs, but a structurally perfect PNG can still
//! carry an IDAT that no decoder can open — or one that
//! expands far past the raster its IHDR declares. This module
//! closes that gap by actually inflating the IDAT stream,
//! without ever materialising the decoded raster:
//!
//! - Output is streamed through a 32 KiB sliding window (the
//!   most a DEFLATE distance can reach), an incremental
//!   Adler-32, and a row-position tracker. Memory use is
//!   constant however large the declared raster is.
//! - The decoded byte count must match the IHDR-implied size
//!   exactly (per-row filter byte plus packed samples, Adam7
//!   pass rows when interlaced — the caller supplies the row
//!   segments). The first byte past that size refuses, so an
//!   oversize-expanding IDAT is stopped at the declared size,
//!   never at some larger allocation. The caller has already
//!   capped that declared size at
//!   `guest_agent::MAX_PNG_DECODED_BYTES`.
//! - Every row's filter byte must be a legal PNG filter type
//!   (0..=4).
//! - The zlib wrapper is checked in full: header check bits,
//!   DEFLATE method, window size, no preset dictionary (PNG
//!   forbids FDICT), Adler-32 trailer, and no trailing bytes
//!   after the stream inside IDAT. Truncation anywhere —
//!   header, block, Huffman table, stored block, or trailer —
//!   refuses instead of yielding a partial image.
//!
//! For indexed-colour images the rows are also unfiltered
//! (all five PNG filter types, per Adam7 pass) and every
//! reconstructed sample — packed sub-byte samples included,
//! padding bits past the last pixel ignored — must name an
//! entry of the PLTE palette; an index past the palette is
//! refused here, not left for a renderer to trip over.
//! Ancillary chunk contents are validated by the caller
//! (`guest_agent`). A consumer that renders the PNG must
//! still decode defensively. CPU work is bounded by the
//! declared decoded size (itself capped by the caller): a
//! small IDAT declaring a near-cap raster of zeros will be
//! inflated byte by byte up to that cap before it can be
//! accepted or refused on size.

/// Palette bound for an indexed-colour image: reconstructed
/// samples of `bit_depth` must all be `< entries`.
#[derive(Clone, Copy)]
pub(crate) struct PaletteCheck {
    pub entries: u64,
    pub bit_depth: u8,
}

/// Validate the concatenated IDAT payload `idat` as one zlib
/// stream decoding to exactly the rows in `segments`, each
/// `(row_len_including_filter_byte, row_count, pixels_per_row)`.
/// When `palette` is set, rows are unfiltered and every
/// reconstructed sample must name a palette entry.
pub(crate) fn validate_png_idat(
    idat: &[u8],
    segments: &[(u64, u64, u64)],
    palette: Option<PaletteCheck>,
) -> Result<(), String> {
    // Geometry is validated here, not trusted from the caller:
    // unchecked row_len * rows wraps in release (panics in
    // debug), a filter-only or zero-row segment has no raster
    // to validate, and palette pixels that do not fit the
    // packed row would index past the reconstructed row.
    if segments.is_empty() {
        return Err("clipboard PNG IDAT has no row segments".into());
    }
    let mut expected: u64 = 0;
    for &(row_len, rows, pixels) in segments {
        if row_len < 2 || rows == 0 || pixels == 0 {
            return Err("clipboard PNG IDAT row segment geometry is empty".into());
        }
        expected = row_len
            .checked_mul(rows)
            .and_then(|n| expected.checked_add(n))
            .ok_or("clipboard PNG IDAT decoded size overflows")?;
    }
    if expected > 256 * 1024 * 1024 {
        return Err("clipboard PNG IDAT decoded size past the ceiling".into());
    }
    if let Some(palette) = palette {
        if !matches!(palette.bit_depth, 1 | 2 | 4 | 8)
            || palette.entries == 0
            || palette.entries > 256
            || palette.entries > 1u64 << palette.bit_depth
        {
            return Err("clipboard PNG palette geometry is not legal".into());
        }
        for &(row_len, _, pixels) in segments {
            let packed = (pixels * u64::from(palette.bit_depth)).div_ceil(8);
            if row_len - 1 != packed {
                return Err("clipboard PNG indexed row length does not match its pixels".into());
            }
        }
    }
    let mut sink = Sink::new(segments, expected, palette);
    run_zlib(idat, &mut sink, "IDAT")?;
    if sink.produced != expected {
        return Err(format!(
            "clipboard PNG IDAT decodes to {} bytes, not the {expected} \
             bytes its IHDR dimensions require",
            sink.produced
        ));
    }
    Ok(())
}

/// What a compressed ancillary chunk's inflated bytes must be.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum AncillaryKind {
    /// iCCP profile: at least an ICC header (128 bytes).
    IccProfile,
    /// zTXt text: printable Latin-1, like tEXt.
    Latin1Text,
    /// Compressed iTXt text: UTF-8.
    Utf8Text,
}

/// Validate a compressed ancillary chunk payload as one zlib
/// stream (header, DEFLATE, Adler-32, no trailing bytes),
/// inflating at most `max_output` bytes. Text payloads are
/// materialised only up to that cap so their encoding can be
/// checked; profiles are counted, not held.
pub(crate) fn validate_zlib_ancillary(
    data: &[u8],
    max_output: u64,
    kind: AncillaryKind,
    what: &str,
) -> Result<(), String> {
    let mut sink = GenericSink::new(max_output, kind != AncillaryKind::IccProfile);
    run_zlib(data, &mut sink, what)?;
    match kind {
        AncillaryKind::IccProfile => {
            if sink.produced < 128 {
                return Err(format!(
                    "clipboard PNG {what} profile is shorter than an ICC header"
                ));
            }
        }
        AncillaryKind::Latin1Text => {
            if sink
                .collected
                .iter()
                .any(|&b| !(32..=126).contains(&b) && b < 161 && b != b'\n')
            {
                return Err(format!(
                    "clipboard PNG {what} text is not printable Latin-1"
                ));
            }
        }
        AncillaryKind::Utf8Text => {
            if std::str::from_utf8(&sink.collected).is_err() {
                return Err(format!("clipboard PNG {what} text is not valid UTF-8"));
            }
        }
    }
    Ok(())
}

/// One decoded-output sink for the shared zlib runner.
trait ByteSink {
    fn push(&mut self, byte: u8) -> Result<(), String>;
    fn push_match(&mut self, len: usize, distance: usize) -> Result<(), String>;
    fn adler32(&self) -> u32;
    fn set_max_distance(&mut self, max_distance: usize);
}

/// Run one complete zlib stream into `sink`: header checks
/// (including that no distance exceeds the declared CINFO
/// window), DEFLATE blocks, Adler-32 trailer, and nothing
/// after the stream.
fn run_zlib(idat: &[u8], sink: &mut impl ByteSink, what: &str) -> Result<(), String> {
    if idat.len() < 2 {
        return Err(format!(
            "clipboard PNG {what} is truncated before the zlib header"
        ));
    }
    let (cmf, flg) = (idat[0], idat[1]);
    if (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 {
        return Err(format!("clipboard PNG {what} zlib header check failed"));
    }
    if cmf & 0x0f != 8 {
        return Err(format!(
            "clipboard PNG {what} zlib compression method is not DEFLATE"
        ));
    }
    if cmf >> 4 > 7 {
        return Err(format!(
            "clipboard PNG {what} zlib window size (CINFO over 7) is not allowed"
        ));
    }
    if flg & 0x20 != 0 {
        // FDICT: PNG never carries a preset dictionary.
        return Err(format!(
            "clipboard PNG {what} zlib stream names a preset dictionary"
        ));
    }
    // CINFO declares the LZ77 window: a distance past it is a
    // stream no decoder honouring the header can open.
    sink.set_max_distance(1usize << (u32::from(cmf >> 4) + 8));
    let consumed = run_deflate(&idat[2..], sink, what)?;
    let trailer = &idat[2 + consumed..];
    if trailer.len() < 4 {
        return Err(format!(
            "clipboard PNG {what} is truncated before the zlib Adler-32"
        ));
    }
    if trailer.len() > 4 {
        return Err(format!(
            "clipboard PNG {what} has trailing bytes after the zlib stream"
        ));
    }
    let stored_adler = u32::from_be_bytes(trailer.try_into().unwrap());
    if sink.adler32() != stored_adler {
        return Err(format!("clipboard PNG {what} zlib Adler-32 does not match"));
    }
    Ok(())
}

/// Validate `data` as one zlib stream inflating to exactly
/// `expected` bytes, consuming all of `data` (header, DEFLATE,
/// Adler-32, no trailing bytes). For VM-image compressed
/// grains, whose marker size claims the exact stream length.
pub(crate) fn validate_zlib_exact(data: &[u8], expected: u64) -> bool {
    let mut sink = GenericSink::new(expected, false);
    run_zlib(data, &mut sink, "compressed grain").is_ok() && sink.produced == expected
}

/// Validate `data` as one raw DEFLATE stream (RFC 1951, no
/// zlib wrapper -- qcow2 compression type 0) inflating to
/// exactly `expected` bytes. Returns the stream's exact byte
/// length, which may be shorter than `data` (sector padding /
/// a packed neighbouring cluster follows it in the file).
pub(crate) fn validate_raw_deflate_exact(data: &[u8], expected: u64) -> Option<usize> {
    let mut sink = GenericSink::new(expected, false);
    let consumed = run_deflate(data, &mut sink, "compressed cluster").ok()?;
    (sink.produced == expected).then_some(consumed)
}

/// Run DEFLATE blocks from `data` into `sink` until the final
/// block; returns the stream's exact byte length. The bit
/// reader never buffers past the byte holding the final
/// block's last bit, so this is exact, not an upper bound.
fn run_deflate(data: &[u8], sink: &mut impl ByteSink, what: &str) -> Result<usize, String> {
    let mut reader = BitReader::new(data);
    loop {
        let final_block = reader.bits(1)?;
        match reader.bits(2)? {
            0 => {
                reader.align_to_byte();
                let len = reader.u16_le()? as usize;
                let nlen = reader.u16_le()?;
                if len != (!nlen & 0xffff) as usize {
                    return Err(format!(
                        "clipboard PNG {what} stored DEFLATE block LEN/NLEN mismatch"
                    ));
                }
                for _ in 0..len {
                    sink.push(reader.byte()?)?;
                }
            }
            1 => {
                let (lit, dist) = fixed_tables();
                inflate_block(&mut reader, &lit, &dist, sink)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut reader)?;
                inflate_block(&mut reader, &lit, &dist, sink)?;
            }
            _ => {
                return Err(format!(
                    "clipboard PNG {what} uses the reserved DEFLATE block type"
                ))
            }
        }
        if final_block == 1 {
            break;
        }
    }
    Ok(reader.pos - (reader.bit_len as usize / 8))
}

/// Bounded generic sink for compressed ancillary chunks:
/// 32 KiB window, incremental Adler-32, hard output cap, and
/// optional collection (text) up to that cap.
struct GenericSink {
    max_output: u64,
    produced: u64,
    max_distance: usize,
    window: Box<[u8; 32 * 1024]>,
    collected: Vec<u8>,
    collect: bool,
    adler_a: u64,
    adler_b: u64,
    adler_since_mod: u32,
}

impl GenericSink {
    fn new(max_output: u64, collect: bool) -> Self {
        Self {
            max_output,
            produced: 0,
            max_distance: 32 * 1024,
            window: Box::new([0u8; 32 * 1024]),
            collected: Vec::new(),
            collect,
            adler_a: 1,
            adler_b: 0,
            adler_since_mod: 0,
        }
    }
}

impl ByteSink for GenericSink {
    fn push(&mut self, byte: u8) -> Result<(), String> {
        if self.produced >= self.max_output {
            return Err(format!(
                "clipboard PNG compressed ancillary chunk expands past {} bytes",
                self.max_output
            ));
        }
        self.window[(self.produced & 0x7fff) as usize] = byte;
        self.produced += 1;
        if self.collect {
            self.collected.push(byte);
        }
        self.adler_a += u64::from(byte);
        self.adler_b += self.adler_a;
        self.adler_since_mod += 1;
        if self.adler_since_mod == 5552 {
            self.adler_a %= 65521;
            self.adler_b %= 65521;
            self.adler_since_mod = 0;
        }
        Ok(())
    }

    fn push_match(&mut self, len: usize, distance: usize) -> Result<(), String> {
        if distance == 0 || distance as u64 > self.produced {
            return Err(
                "clipboard PNG compressed ancillary DEFLATE distance reaches before the output start"
                    .into(),
            );
        }
        if distance > self.max_distance {
            return Err(
                "clipboard PNG compressed ancillary DEFLATE distance exceeds the declared zlib window"
                    .into(),
            );
        }
        for _ in 0..len {
            let byte = self.window[((self.produced - distance as u64) & 0x7fff) as usize];
            self.push(byte)?;
        }
        Ok(())
    }

    fn adler32(&self) -> u32 {
        let a = (self.adler_a % 65521) as u32;
        let b = (self.adler_b % 65521) as u32;
        (b << 16) | a
    }

    fn set_max_distance(&mut self, max_distance: usize) {
        self.max_distance = max_distance;
    }
}

/// Streaming decoded-output sink: 32 KiB window for
/// back-references, incremental Adler-32, exact-size cap, and
/// per-row filter-byte checking. Never holds the raster.
struct Sink<'a> {
    segments: &'a [(u64, u64, u64)],
    expected: u64,
    produced: u64,
    window: Box<[u8; 32 * 1024]>,
    segment: usize,
    row: u64,
    col: u64,
    max_distance: usize,
    palette: Option<PaletteCheck>,
    /// Unfilter state, only allocated for indexed images
    /// (bpp is 1 there: one channel, depth <= 8). Sized to
    /// the widest segment row; the caller caps width, so
    /// this is bounded by the declared raster geometry.
    filter: u8,
    cur_row: Vec<u8>,
    prev_row: Vec<u8>,
    adler_a: u64,
    adler_b: u64,
    adler_since_mod: u32,
}

impl<'a> Sink<'a> {
    fn new(segments: &'a [(u64, u64, u64)], expected: u64, palette: Option<PaletteCheck>) -> Self {
        let row_bytes = if palette.is_some() {
            segments
                .iter()
                .map(|(len, _, _)| len.saturating_sub(1))
                .max()
                .unwrap_or(0) as usize
        } else {
            0
        };
        Self {
            segments,
            expected,
            produced: 0,
            window: Box::new([0u8; 32 * 1024]),
            segment: 0,
            row: 0,
            col: 0,
            max_distance: 32 * 1024,
            palette,
            filter: 0,
            cur_row: vec![0u8; row_bytes],
            prev_row: vec![0u8; row_bytes],
            adler_a: 1,
            adler_b: 0,
            adler_since_mod: 0,
        }
    }

    #[inline]
    fn push(&mut self, byte: u8) -> Result<(), String> {
        if self.produced >= self.expected {
            return Err(format!(
                "clipboard PNG IDAT expands past the {} decoded bytes \
                 its IHDR dimensions allow",
                self.expected
            ));
        }
        if self.col == 0 {
            if byte > 4 {
                return Err(format!(
                    "clipboard PNG scanline filter type {byte} is not a PNG filter type"
                ));
            }
            self.filter = byte;
        } else if self.palette.is_some() {
            // Unfilter (PNG filter types, bpp = 1): predictors
            // read the reconstructed left/up/up-left bytes;
            // the previous row is zero at a pass start.
            let i = (self.col - 1) as usize;
            let left = if i == 0 { 0 } else { self.cur_row[i - 1] };
            let up = self.prev_row[i];
            let up_left = if i == 0 { 0 } else { self.prev_row[i - 1] };
            let predictor = match self.filter {
                0 => 0,
                1 => left,
                2 => up,
                3 => ((u16::from(left) + u16::from(up)) / 2) as u8,
                _ => {
                    let p = i32::from(left) + i32::from(up) - i32::from(up_left);
                    let (pa, pb, pc) = (
                        (p - i32::from(left)).abs(),
                        (p - i32::from(up)).abs(),
                        (p - i32::from(up_left)).abs(),
                    );
                    if pa <= pb && pa <= pc {
                        left
                    } else if pb <= pc {
                        up
                    } else {
                        up_left
                    }
                }
            };
            self.cur_row[i] = byte.wrapping_add(predictor);
        }
        self.window[(self.produced & 0x7fff) as usize] = byte;
        self.produced += 1;
        self.adler_a += u64::from(byte);
        self.adler_b += self.adler_a;
        self.adler_since_mod += 1;
        if self.adler_since_mod == 5552 {
            self.adler_a %= 65521;
            self.adler_b %= 65521;
            self.adler_since_mod = 0;
        }
        // Advance the row position; segments are non-empty
        // (row_len >= 2, rows >= 1) by construction in the
        // caller, and `produced < expected` above guarantees a
        // current segment exists.
        self.col += 1;
        if self.col == self.segments[self.segment].0 {
            if let Some(palette) = self.palette {
                self.check_palette_row(palette)?;
                // This row becomes the predictor row; at a
                // segment (Adam7 pass) boundary the next pass
                // starts from a zero row again.
                let row_bytes = (self.segments[self.segment].0 - 1) as usize;
                self.prev_row[..row_bytes].copy_from_slice(&self.cur_row[..row_bytes]);
                if self.row + 1 == self.segments[self.segment].1 {
                    self.prev_row.iter_mut().for_each(|b| *b = 0);
                }
            }
            self.col = 0;
            self.row += 1;
            if self.row == self.segments[self.segment].1 {
                self.row = 0;
                self.segment += 1;
            }
        }
        Ok(())
    }

    /// Every reconstructed sample in the just-finished row
    /// must name a palette entry. Sub-byte samples are packed
    /// most-significant-bit first; bits past the last pixel
    /// of the row are padding and ignored.
    fn check_palette_row(&self, palette: PaletteCheck) -> Result<(), String> {
        let pixels = self.segments[self.segment].2;
        let row_bytes = (self.segments[self.segment].0 - 1) as usize;
        let row = &self.cur_row[..row_bytes];
        let bad = |index: u64| {
            Err(format!(
                "clipboard PNG palette index {index} has no PLTE entry                  (palette holds {})",
                palette.entries
            ))
        };
        match palette.bit_depth {
            8 => {
                for &index in row.iter().take(pixels as usize) {
                    if u64::from(index) >= palette.entries {
                        return bad(u64::from(index));
                    }
                }
            }
            depth @ (1 | 2 | 4) => {
                let per_byte = 8 / u64::from(depth);
                let mask = (1u16 << depth) - 1;
                for pixel in 0..pixels {
                    let byte = row[(pixel / per_byte) as usize];
                    let shift = 8 - u64::from(depth) * (pixel % per_byte + 1);
                    let index = u64::from((u16::from(byte) >> shift) & mask);
                    if index >= palette.entries {
                        return bad(index);
                    }
                }
            }
            _ => return Err("clipboard PNG indexed bit depth is not legal".into()),
        }
        Ok(())
    }

    fn push_match(&mut self, len: usize, distance: usize) -> Result<(), String> {
        if distance == 0 || distance as u64 > self.produced {
            return Err(
                "clipboard PNG IDAT DEFLATE distance reaches before the output start".into(),
            );
        }
        if distance > self.max_distance {
            return Err(
                "clipboard PNG IDAT DEFLATE distance exceeds the declared zlib window".into(),
            );
        }
        for _ in 0..len {
            // Read before writing: a distance of exactly
            // 32768 reads the slot this byte is about to fill,
            // and overlapping copies read bytes just written.
            let byte = self.window[((self.produced - distance as u64) & 0x7fff) as usize];
            self.push(byte)?;
        }
        Ok(())
    }

    fn adler32(&self) -> u32 {
        let a = (self.adler_a % 65521) as u32;
        let b = (self.adler_b % 65521) as u32;
        (b << 16) | a
    }
}

impl ByteSink for Sink<'_> {
    fn push(&mut self, byte: u8) -> Result<(), String> {
        Sink::push(self, byte)
    }
    fn push_match(&mut self, len: usize, distance: usize) -> Result<(), String> {
        Sink::push_match(self, len, distance)
    }
    fn adler32(&self) -> u32 {
        Sink::adler32(self)
    }
    fn set_max_distance(&mut self, max_distance: usize) {
        self.max_distance = max_distance;
    }
}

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

    fn bits(&mut self, count: u32) -> Result<u32, String> {
        while self.bit_len < count {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or("clipboard PNG IDAT DEFLATE stream is truncated")?;
            self.pos += 1;
            self.bit_buf |= u32::from(byte) << self.bit_len;
            self.bit_len += 8;
        }
        let value = if count == 0 {
            0
        } else {
            self.bit_buf & ((1u32 << count) - 1)
        };
        self.bit_buf >>= count;
        self.bit_len -= count;
        Ok(value)
    }

    fn align_to_byte(&mut self) {
        let drop = self.bit_len % 8;
        self.bit_buf >>= drop;
        self.bit_len -= drop;
    }

    fn byte(&mut self) -> Result<u8, String> {
        if self.bit_len >= 8 {
            Ok(self.bits(8)? as u8)
        } else {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or("clipboard PNG IDAT DEFLATE stream is truncated")?;
            self.pos += 1;
            Ok(byte)
        }
    }

    fn u16_le(&mut self) -> Result<u16, String> {
        let lo = u16::from(self.byte()?);
        let hi = u16::from(self.byte()?);
        Ok(lo | (hi << 8))
    }
}

/// Which completeness rule a Huffman table must satisfy.
/// DEFLATE permits an incomplete literal or distance code only
/// as a single one-bit code (and a distance table with no
/// codes at all, when no match is ever used); the code-length
/// code must always be complete. This matches zlib's table
/// builder, so streams real encoders produce are accepted and
/// table shapes zlib refuses are refused here too.
#[derive(Clone, Copy, PartialEq)]
enum TableKind {
    CodeLength,
    Literal,
    Distance,
}

/// Canonical Huffman decode table: counts per code length plus
/// symbols sorted by code (the classic zlib puff.c layout).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8], kind: TableKind) -> Result<Huffman, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err("clipboard PNG IDAT Huffman code length over 15".into());
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        let max_len = (1..16).rev().find(|&len| counts[len] > 0).unwrap_or(0);
        // Reject over-subscribed codes, and incomplete codes
        // beyond the DEFLATE-permitted special cases.
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= i32::from(counts[len]);
            if left < 0 {
                return Err("clipboard PNG IDAT has an over-subscribed Huffman code".into());
            }
        }
        if left > 0 {
            let permitted = match kind {
                TableKind::CodeLength => false,
                TableKind::Literal => max_len == 1,
                TableKind::Distance => max_len == 0 || max_len == 1,
            };
            if !permitted {
                return Err("clipboard PNG IDAT has an incomplete Huffman code".into());
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l != 0).count()];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= reader.bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("clipboard PNG IDAT has an invalid Huffman code".into())
    }
}

fn fixed_tables() -> (Huffman, Huffman) {
    let mut lit_lengths = [0u8; 288];
    lit_lengths[0..144].fill(8);
    lit_lengths[144..256].fill(9);
    lit_lengths[256..280].fill(7);
    lit_lengths[280..288].fill(8);
    let dist_lengths = [5u8; 32];
    (
        Huffman::new(&lit_lengths, TableKind::Literal).expect("fixed literal table"),
        Huffman::new(&dist_lengths, TableKind::Distance).expect("fixed distance table"),
    )
}

fn dynamic_tables(reader: &mut BitReader) -> Result<(Huffman, Huffman), String> {
    let hlit = reader.bits(5)? as usize + 257;
    let hdist = reader.bits(5)? as usize + 1;
    let hclen = reader.bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(
            "clipboard PNG IDAT dynamic Huffman table has too many length or distance symbols"
                .into(),
        );
    }
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut code_lengths = [0u8; 19];
    for &slot in ORDER.iter().take(hclen) {
        code_lengths[slot] = reader.bits(3)? as u8;
    }
    let code_table = Huffman::new(&code_lengths, TableKind::CodeLength)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut i = 0;
    while i < total {
        let symbol = code_table.decode(reader)?;
        match symbol {
            0..=15 => {
                lengths[i] = symbol as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(
                        "clipboard PNG IDAT code-length repeat has no previous length".into(),
                    );
                }
                let prev = lengths[i - 1];
                let repeat = 3 + reader.bits(2)? as usize;
                if i + repeat > total {
                    return Err("clipboard PNG IDAT code-length repeat overflows the table".into());
                }
                lengths[i..i + repeat].fill(prev);
                i += repeat;
            }
            17 => {
                let repeat = 3 + reader.bits(3)? as usize;
                if i + repeat > total {
                    return Err("clipboard PNG IDAT code-length repeat overflows the table".into());
                }
                i += repeat;
            }
            18 => {
                let repeat = 11 + reader.bits(7)? as usize;
                if i + repeat > total {
                    return Err("clipboard PNG IDAT code-length repeat overflows the table".into());
                }
                i += repeat;
            }
            _ => return Err("clipboard PNG IDAT has a bad code-length symbol".into()),
        }
    }
    if lengths[256] == 0 {
        return Err("clipboard PNG IDAT dynamic table has no end-of-block code".into());
    }
    Ok((
        Huffman::new(&lengths[..hlit], TableKind::Literal)?,
        Huffman::new(&lengths[hlit..], TableKind::Distance)?,
    ))
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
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
    sink: &mut impl ByteSink,
) -> Result<(), String> {
    loop {
        let symbol = lit.decode(reader)?;
        match symbol {
            0..=255 => sink.push(symbol as u8)?,
            256 => return Ok(()),
            257..=285 => {
                let idx = (symbol - 257) as usize;
                let len = LENGTH_BASE[idx] + reader.bits(LENGTH_EXTRA[idx])? as usize;
                let dist_symbol = dist.decode(reader)? as usize;
                if dist_symbol >= 30 {
                    return Err("clipboard PNG IDAT has an invalid DEFLATE distance code".into());
                }
                let distance =
                    DIST_BASE[dist_symbol] + reader.bits(DIST_EXTRA[dist_symbol])? as usize;
                sink.push_match(len, distance)?;
            }
            _ => {
                return Err("clipboard PNG IDAT has an invalid DEFLATE literal/length code".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_zlib(raw: &[u8]) -> Vec<u8> {
        let mut a = 1u64;
        let mut b = 0u64;
        for &byte in raw {
            a = (a + u64::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        let mut out = vec![0x78, 0x01, 1];
        out.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        out.extend_from_slice(raw);
        out.extend_from_slice(&(((b as u32) << 16) | a as u32).to_be_bytes());
        out
    }

    #[test]
    fn exact_size_filter_and_adler_enforced() {
        let segments = [(9, 3, 2)]; // 27 bytes, filters at 0/9/18
        assert!(validate_png_idat(&stored_zlib(&[0u8; 27]), &segments, None).is_ok());
        let over = validate_png_idat(&stored_zlib(&[0u8; 28]), &segments, None).unwrap_err();
        assert!(over.contains("expands past"), "{over}");
        let under = validate_png_idat(&stored_zlib(&[0u8; 26]), &segments, None).unwrap_err();
        assert!(under.contains("not the 27 bytes"), "{under}");
        let mut bad_filter = [0u8; 27];
        bad_filter[9] = 5;
        let err = validate_png_idat(&stored_zlib(&bad_filter), &segments, None).unwrap_err();
        assert!(err.contains("filter type 5"), "{err}");
        let mut bad_adler = stored_zlib(&[0u8; 27]);
        let last = bad_adler.len() - 1;
        bad_adler[last] ^= 1;
        let err = validate_png_idat(&bad_adler, &segments, None).unwrap_err();
        assert!(err.contains("Adler-32"), "{err}");
        // Multi-segment (Adam7-shaped) filter positions: rows
        // of 3, 3, then 5 — filters at offsets 0, 3, 6.
        let segments = [(3, 2, 2), (5, 1, 4)];
        assert!(validate_png_idat(&stored_zlib(&[0u8; 11]), &segments, None).is_ok());
        let mut raw = [0u8; 11];
        raw[6] = 9;
        assert!(validate_png_idat(&stored_zlib(&raw), &segments, None).is_err());
        raw[6] = 0;
        raw[5] = 9; // data byte, not a filter
        assert!(validate_png_idat(&stored_zlib(&raw), &segments, None).is_ok());
    }

    #[test]
    fn sink_window_wraps_at_32kib() {
        // One huge row: filter byte then a counting pattern.
        // After 32768 bytes a distance-32768 match must read
        // the window's oldest byte (the filter byte), and the
        // following bytes must track the wrap exactly.
        let segments = [(40000, 1, 39999)];
        let mut sink = Sink::new(&segments, 40000, None);
        sink.push(0).unwrap();
        for i in 1..32768u32 {
            sink.push((i % 251) as u8).unwrap();
        }
        assert_eq!(sink.produced, 32768);
        sink.push_match(4, 32768).unwrap();
        // Copied bytes are produced[0..4] = 0, 1, 2, 3, now
        // sitting at window slots 0..4 (overwriting themselves).
        assert_eq!(&sink.window[0..4], &[0, 1, 2, 3]);
        assert_eq!(sink.produced, 32772);
        // Distance past the output start refuses.
        let mut sink = Sink::new(&segments, 40000, None);
        sink.push(0).unwrap();
        assert!(sink.push_match(3, 2).is_err());
        assert!(sink.push_match(3, 0).is_err());
    }

    #[test]
    fn huffman_table_completeness_rules() {
        // Over-subscribed: three 1-bit codes.
        assert!(Huffman::new(&[1, 1, 1], TableKind::Literal).is_err());
        // Incomplete literal/distance beyond the single 1-bit
        // special case refuses; the special cases pass.
        assert!(Huffman::new(&[2, 2], TableKind::Literal).is_err());
        assert!(Huffman::new(&[1], TableKind::Literal).is_ok());
        assert!(Huffman::new(&[2], TableKind::Distance).is_err());
        assert!(Huffman::new(&[1], TableKind::Distance).is_ok());
        assert!(Huffman::new(&[0, 0], TableKind::Distance).is_ok());
        // The code-length code must be complete, no exceptions.
        assert!(Huffman::new(&[1], TableKind::CodeLength).is_err());
        assert!(Huffman::new(&[0, 0], TableKind::CodeLength).is_err());
        assert!(Huffman::new(&[1, 1], TableKind::CodeLength).is_ok());
        // Complete tables pass for every kind.
        for kind in [
            TableKind::CodeLength,
            TableKind::Literal,
            TableKind::Distance,
        ] {
            assert!(Huffman::new(&[2, 2, 2, 2], kind).is_ok());
        }
    }

    #[test]
    fn truncations_and_mutations_never_panic_or_partially_succeed() {
        // Python zlib fixed-Huffman vector for 27 zero bytes.
        let stream: Vec<u8> = (0.."78016360c00900001b0001".len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&"78016360c00900001b0001"[i..i + 2], 16).unwrap())
            .collect();
        let segments = [(9, 3, 2)];
        assert!(validate_png_idat(&stream, &segments, None).is_ok());
        for cut in 0..stream.len() {
            assert!(
                validate_png_idat(&stream[..cut], &segments, None).is_err(),
                "prefix {cut} must refuse"
            );
        }
        // Single-byte mutations may still decode to a valid
        // 27-byte raster by chance (e.g. a data byte), but must
        // never panic.
        for i in 0..stream.len() {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut mutated = stream.clone();
                mutated[i] ^= mask;
                let _ = validate_png_idat(&mutated, &segments, None);
            }
        }
        // Same over a stored stream, where every mutation of
        // the payload is caught by Adler or the filter check
        // unless it lands in a data byte with a fixed-up Adler
        // (which a bare xor never produces).
        let stored = stored_zlib(&[0u8; 27]);
        for cut in 0..stored.len() {
            assert!(validate_png_idat(&stored[..cut], &segments, None).is_err());
        }
        for i in 0..stored.len() {
            let mut mutated = stored.clone();
            mutated[i] ^= 0xff;
            let _ = validate_png_idat(&mutated, &segments, None);
        }
    }
}

#[cfg(test)]
mod proof_kc_tests {
    use super::*;

    struct Bits {
        out: Vec<u8>,
        cur: u32,
        n: u32,
    }
    impl Bits {
        fn push(&mut self, value: u32, count: u32) {
            self.cur |= value << self.n;
            self.n += count;
            while self.n >= 8 {
                self.out.push(self.cur as u8);
                self.cur >>= 8;
                self.n -= 8;
            }
        }
        fn huff(&mut self, code: u32, count: u32) {
            // Huffman codes are packed most-significant-bit first.
            self.push(code.reverse_bits() >> (32 - count), count);
        }
        fn finish(mut self) -> Vec<u8> {
            if self.n > 0 {
                self.out.push(self.cur as u8);
            }
            self.out
        }
    }

    #[test]
    fn distance_past_declared_cinfo_window_refused() {
        // 300 literal zero bytes, then a length-3 match at
        // distance 300: legal DEFLATE, but a stream declaring
        // CINFO=0 (256-byte window) must not use it.
        let mut bits = Bits {
            out: Vec::new(),
            cur: 0,
            n: 0,
        };
        bits.push(1, 1); // BFINAL
        bits.push(1, 2); // fixed Huffman
        for _ in 0..300 {
            bits.huff(0x30, 8); // literal 0
        }
        bits.huff(1, 7); // length symbol 257 = length 3
        bits.huff(16, 5); // distance symbol 16: base 257
        bits.push(43, 7); // 257 + 43 = 300
        bits.huff(0, 7); // end of block
        let deflate = bits.finish();
        let raw = [0u8; 303];
        let mut a = 1u64;
        let mut b = 0u64;
        for &byte in &raw {
            a = (a + u64::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        let adler = (((b as u32) << 16) | a as u32).to_be_bytes();
        let segments = [(303, 1, 302)];
        // CINFO=7 (32 KiB): accepted.
        let mut stream = vec![0x78, 0x01];
        stream.extend_from_slice(&deflate);
        stream.extend_from_slice(&adler);
        assert!(validate_png_idat(&stream, &segments, None).is_ok());
        // CINFO=0 (256-byte window): distance 300 refuses.
        let mut stream = vec![0x08, 0x1d];
        stream.extend_from_slice(&deflate);
        stream.extend_from_slice(&adler);
        let err = validate_png_idat(&stream, &segments, None).unwrap_err();
        assert!(err.contains("window"), "{err}");
    }

    #[test]
    fn hostile_segment_geometry_never_panics_or_wraps() {
        let empty = stored_zlib_for_proof(&[]);
        // No segments / zero rows / filter-only rows.
        assert!(validate_png_idat(&empty, &[], None).is_err());
        assert!(validate_png_idat(&empty, &[(9, 0, 8)], None).is_err());
        assert!(validate_png_idat(&empty, &[(1, 1, 0)], None).is_err());
        assert!(validate_png_idat(&empty, &[(0, 1, 0)], None).is_err());
        // Overflow geometry: row_len * rows wraps in release,
        // panics in debug, if not checked.
        assert!(validate_png_idat(&empty, &[(u64::MAX, 2, 1)], None).is_err());
        assert!(validate_png_idat(&empty, &[(1 << 63, 1, 1), (1 << 63, 1, 1)], None).is_err());
        // Palette geometry inconsistent with the row: pixels
        // that do not fit the packed row, illegal depth, and
        // an empty/oversize palette all refuse, never index
        // past the reconstructed row.
        let raw = stored_zlib_for_proof(&[0, 0]);
        for (segments, entries, depth) in [
            ([(2u64, 1u64, 100u64)], 2u64, 1u8),
            ([(2, 1, 100)], 256, 8),
            ([(2, 1, 1)], 0, 8),
            ([(2, 1, 1)], 257, 8),
            ([(2, 1, 1)], 2, 16),
            ([(2, 1, 1)], 2, 3),
        ] {
            assert!(
                validate_png_idat(
                    &raw,
                    &segments,
                    Some(PaletteCheck {
                        entries,
                        bit_depth: depth
                    })
                )
                .is_err(),
                "segments {segments:?} entries {entries} depth {depth}"
            );
        }
    }

    fn stored_zlib_for_proof(raw: &[u8]) -> Vec<u8> {
        let mut a = 1u64;
        let mut b = 0u64;
        for &byte in raw {
            a = (a + u64::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        let mut out = vec![0x78, 0x01, 1];
        out.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        out.extend_from_slice(raw);
        out.extend_from_slice(&(((b as u32) << 16) | a as u32).to_be_bytes());
        out
    }
}
