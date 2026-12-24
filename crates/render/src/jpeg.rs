//! Baseline and progressive JPEG decoding (ITU T.81), std only.
//!
//! Supports 8-bit Huffman-coded sequential (SOF0/SOF1) and progressive
//! (SOF2) frames, including spectral selection and successive
//! approximation, restart markers, 4:4:4 / 4:2:2 / 4:2:0 (and other
//! sampling factors), grayscale, YCbCr, Adobe YCC/CMYK/YCCK, and RGB.
//! Arithmetic-coded and lossless frames are rejected as unsupported.
//! Coefficients are accumulated per component and rendered with a float
//! IDCT once the scans are done, so baseline and progressive share the
//! same back end.

use crate::image::{Image, ImageError};

type Result<T> = std::result::Result<T, ImageError>;

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

fn corrupt<T>(msg: &'static str) -> Result<T> {
    Err(ImageError::Corrupt(msg))
}
fn unsupported<T>(msg: &'static str) -> Result<T> {
    Err(ImageError::Unsupported(msg))
}

// ------------------------------------------------------------ Huffman table

#[derive(Clone)]
struct HuffTable {
    // Canonical decoding (JPEG Annex C): per code length 1..=16.
    maxcode: [i32; 17],
    mincode: [i32; 17],
    valptr: [i32; 17],
    symbols: Vec<u8>,
}

impl HuffTable {
    fn new(counts: &[u8; 16], symbols: Vec<u8>) -> Result<HuffTable> {
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        if total == 0 || total != symbols.len() || total > 256 {
            return corrupt("bad Huffman table size");
        }
        let mut maxcode = [-1i32; 17];
        let mut mincode = [0i32; 17];
        let mut valptr = [0i32; 17];
        let mut code = 0i32;
        let mut idx = 0i32;
        for len in 1..=16 {
            if counts[len - 1] > 0 {
                valptr[len] = idx;
                mincode[len] = code;
                idx += counts[len - 1] as i32;
                code += counts[len - 1] as i32;
                if code > (1 << len) {
                    return corrupt("over-subscribed Huffman code");
                }
                maxcode[len] = code - 1;
                // The all-ones codeword is reserved (it would be
                // indistinguishable from marker/padding bits).
                if maxcode[len] == (1 << len) - 1 {
                    return corrupt("all-ones Huffman codeword");
                }
            }
            code <<= 1;
        }
        Ok(HuffTable {
            maxcode,
            mincode,
            valptr,
            symbols,
        })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u8> {
        let mut code = br.bit() as i32;
        for len in 1..=16 {
            if self.maxcode[len] >= 0 && code <= self.maxcode[len] {
                let i = (self.valptr[len] + (code - self.mincode[len])) as usize;
                return self
                    .symbols
                    .get(i)
                    .copied()
                    .ok_or(ImageError::Corrupt("Huffman symbol out of range"));
            }
            code = (code << 1) | br.bit() as i32;
        }
        corrupt("invalid Huffman code")
    }
}

// --------------------------------------------------------------- Bit reader

/// Entropy-coded segment reader: handles 0xFF00 byte stuffing, detects
/// markers (which terminate the segment) and supplies 1-bits as padding
/// past the end, per T.81.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u32,
    /// Marker code (byte after 0xFF) already consumed from the stream.
    marker: Option<u8>,
    /// Padding bits past the entropy data (marker or EOF) were
    /// consumed: the scan is truncated, however well they decode.
    padded: bool,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], pos: usize) -> BitReader<'a> {
        BitReader {
            data,
            pos,
            bitbuf: 0,
            bitcnt: 0,
            marker: None,
            padded: false,
        }
    }

    fn next_byte(&mut self) -> u8 {
        if self.marker.is_some() || self.pos >= self.data.len() {
            self.padded = true;
            return 0xFF; // padding bits
        }
        let b = self.data[self.pos];
        if b != 0xFF {
            self.pos += 1;
            return b;
        }
        // 0xFF: skip fill 0xFF bytes, then look at the following byte.
        let mut i = self.pos + 1;
        while i < self.data.len() && self.data[i] == 0xFF {
            i += 1;
        }
        if i >= self.data.len() {
            self.pos = self.data.len();
            self.padded = true;
            return 0xFF;
        }
        let m = self.data[i];
        if m == 0x00 {
            self.pos = i + 1;
            0xFF // stuffed literal
        } else {
            self.marker = Some(m);
            self.pos = i + 1;
            self.padded = true;
            0xFF // padding; the marker ends the entropy segment
        }
    }

    fn fill(&mut self, need: u32) {
        while self.bitcnt < need {
            let b = self.next_byte();
            self.bitbuf = (self.bitbuf << 8) | b as u32;
            self.bitcnt += 8;
        }
    }

    fn bit(&mut self) -> u32 {
        self.fill(1);
        self.bitcnt -= 1;
        (self.bitbuf >> self.bitcnt) & 1
    }

    fn bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.fill(n);
        self.bitcnt -= n;
        (self.bitbuf >> self.bitcnt) & ((1u32 << n) - 1)
    }

    /// Receive `n` bits and sign-extend a magnitude category (EXTEND).
    fn receive_extend(&mut self, n: u32) -> i32 {
        if n == 0 {
            return 0;
        }
        let v = self.bits(n) as i32;
        if v < (1 << (n - 1)) {
            v - ((1 << n) - 1)
        } else {
            v
        }
    }

    /// At a restart boundary: drop partial-byte bits and consume RSTn.
    fn restart(&mut self, expected: u8) -> Result<()> {
        if self.padded {
            return corrupt("entropy data truncated before restart marker");
        }
        self.bitbuf = 0;
        self.bitcnt = 0;
        if let Some(m) = self.marker.take() {
            if m == 0xD0 + expected {
                return Ok(());
            }
            return corrupt("unexpected marker at restart boundary");
        }
        // Marker not read yet: it should be the next bytes in the stream.
        let mut i = self.pos;
        if i >= self.data.len() || self.data[i] != 0xFF {
            return corrupt("missing restart marker");
        }
        while i < self.data.len() && self.data[i] == 0xFF {
            i += 1;
        }
        if i >= self.data.len() || self.data[i] != 0xD0 + expected {
            return corrupt("missing restart marker");
        }
        self.pos = i + 1;
        Ok(())
    }
}

// ------------------------------------------------------------------- Frame

#[derive(Clone)]
struct Component {
    id: u8,
    h: usize,
    v: usize,
    tq: usize,
    dc_table: usize,
    ac_table: usize,
    /// Sample dimensions of this component's plane.
    width: usize,
    height: usize,
    blocks_x: usize,
    blocks_y: usize,
    /// Coefficients in zigzag order, one [i32; 64] per block, raster order.
    coeffs: Vec<[i32; 64]>,
    dc_pred: i32,
    /// A DC-bearing scan has covered this component.
    scanned: bool,
    /// Successive-approximation state per coefficient: -1 = not
    /// yet sent, otherwise the Al of the last scan covering it.
    coeff_al: [i16; 64],
}

struct Frame {
    width: usize,
    height: usize,
    progressive: bool,
    components: Vec<Component>,
    hmax: usize,
    vmax: usize,
}

struct Decoder {
    quant: [Option<[u16; 64]>; 4],
    dc_tables: [Option<HuffTable>; 4],
    ac_tables: [Option<HuffTable>; 4],
    restart_interval: usize,
    adobe_transform: Option<u8>,
    frame: Option<Frame>,
    scans_done: usize,
    /// APPn identity state: identified metadata blocks
    /// (JFIF/JFXX/Exif/XMP/ICC/Adobe) each name one fact
    /// about the image; a second copy, or one arriving
    /// after a scan, is an ambiguity other readers resolve
    /// differently, so it refuses rather than overwriting.
    seen_jfif: bool,
    seen_jfxx: bool,
    seen_exif: bool,
    seen_xmp: bool,
    seen_xmp_ext: bool,
    icc_total: Option<u8>,
    icc_seen: Vec<bool>,
}

/// Decode a JPEG byte stream into an ARGB image.
pub fn decode_jpeg(data: &[u8]) -> Result<Image> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return corrupt("bad JPEG signature");
    }
    let mut dec = Decoder {
        quant: [None, None, None, None],
        dc_tables: [None, None, None, None],
        ac_tables: [None, None, None, None],
        restart_interval: 0,
        adobe_transform: None,
        frame: None,
        scans_done: 0,
        seen_jfif: false,
        seen_jfxx: false,
        seen_exif: false,
        seen_xmp: false,
        seen_xmp_ext: false,
        icc_total: None,
        icc_seen: Vec::new(),
    };
    let mut pos = 2usize;
    let mut pending: Option<u8> = None;
    let mut seen_eoi = false;
    let mut seen_segment = false;
    loop {
        let marker = match pending.take() {
            Some(m) => m,
            None => {
                // Strict framing: the next bytes must be a marker.
                // Stray bytes between segments are not skipped over
                // to find a later valid marker (polyglot/spoof).
                if pos + 1 >= data.len() {
                    break; // ran out of data
                }
                if data[pos] != 0xFF {
                    return corrupt("stray bytes between JPEG segments");
                }
                let mut i = pos + 1;
                while i < data.len() && data[i] == 0xFF {
                    i += 1; // fill bytes
                }
                if i >= data.len() {
                    break;
                }
                if data[i] == 0x00 {
                    return corrupt("stuffed byte outside entropy data");
                }
                pos = i + 1;
                data[i]
            }
        };
        let first_segment = !seen_segment;
        seen_segment = true;
        match marker {
            0xD9 => {
                seen_eoi = true;
                break;
            } // EOI
            0x01 | 0xD0..=0xD7 => return corrupt("stray standalone JPEG marker"),
            0xD8 => return corrupt("repeated SOI"),
            0xC0 | 0xC1 | 0xC2 => {
                let seg = segment(data, &mut pos)?;
                dec.parse_sof(seg, marker == 0xC2)?;
            }
            0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                return unsupported("JPEG coding process (lossless/arithmetic/differential)");
            }
            0xC4 => {
                let seg = segment(data, &mut pos)?;
                dec.parse_dht(seg)?;
            }
            0xCC => return unsupported("arithmetic-coded JPEG"),
            0xDB => {
                if dec.scans_done > 0 {
                    // Coefficients are dequantized at render time;
                    // a late DQT would retroactively requantize them.
                    return corrupt("quant table after JPEG scan");
                }
                let seg = segment(data, &mut pos)?;
                dec.parse_dqt(seg)?;
            }
            0xDD => {
                let seg = segment(data, &mut pos)?;
                if seg.len() < 2 {
                    return corrupt("short DRI segment");
                }
                if seg.len() != 2 {
                    return corrupt("DRI segment is not 2 bytes");
                }
                dec.restart_interval = u16::from_be_bytes([seg[0], seg[1]]) as usize;
            }
            0xDA => {
                let seg = segment(data, &mut pos)?;
                let (next_pos, next_marker) = dec.parse_scan(data, pos, seg)?;
                pos = next_pos;
                pending = next_marker;
            }
            0xE0..=0xEF => {
                let seg = segment(data, &mut pos)?;
                dec.parse_appn(marker, seg, first_segment)?;
            }
            0xFE => {
                // COM: length-prefixed, skip.
                segment(data, &mut pos)?;
            }
            _ => {
                // Reserved markers, DNL (height is already required
                // in SOF), EXP, JPGn: not a stream we can honour.
                return unsupported("JPEG marker");
            }
        }
    }
    if !seen_eoi {
        return corrupt("JPEG has no EOI marker");
    }
    if data[pos..].iter().any(|&b| b != 0xFF) {
        return corrupt("garbage after JPEG EOI");
    }
    if dec.scans_done == 0 {
        return corrupt("JPEG has no scans");
    }
    if let Some(total) = dec.icc_total {
        if dec.icc_seen.iter().filter(|s| **s).count() != total as usize {
            return corrupt("JPEG ICC profile chunks incomplete at EOI");
        }
    }
    if let Some(frame) = &dec.frame {
        ensure_all_scanned(frame)?;
    }
    let frame = dec
        .frame
        .take()
        .ok_or(ImageError::Corrupt("JPEG has no frame"))?;
    render(&frame, &dec.quant, dec.adobe_transform)
}

fn ensure_all_scanned(frame: &Frame) -> Result<()> {
    if frame.components.iter().any(|c| !c.scanned) {
        return corrupt("JPEG component never scanned");
    }
    Ok(())
}

fn segment<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 2 > data.len() {
        return corrupt("truncated JPEG segment");
    }
    let len = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as usize;
    if len < 2 || *pos + len > data.len() {
        return corrupt("JPEG segment length out of range");
    }
    let seg = &data[*pos + 2..*pos + len];
    *pos += len;
    Ok(seg)
}

impl Decoder {
    fn parse_appn(&mut self, marker: u8, seg: &[u8], first_segment: bool) -> Result<()> {
        let after_scan = self.scans_done > 0;
        match marker {
            0xE0 if seg.starts_with(b"JFIF\0") => {
                if after_scan {
                    return corrupt("JFIF APP0 after JPEG scan");
                }
                if self.seen_jfif {
                    return corrupt("duplicate JFIF APP0");
                }
                if !first_segment {
                    return corrupt("JFIF APP0 is not the first JPEG segment");
                }
                // id(5) version(2) units(1) xdensity(2)
                // ydensity(2) thumb w/h(2) thumbnail(w*h*3)
                if seg.len() < 14 {
                    return corrupt("short JFIF APP0 segment");
                }
                if seg[5] != 1 || seg[6] > 2 {
                    return corrupt("unsupported JFIF version");
                }
                if seg[7] > 2 {
                    return corrupt("bad JFIF density units");
                }
                let xdensity = u16::from_be_bytes([seg[8], seg[9]]);
                let ydensity = u16::from_be_bytes([seg[10], seg[11]]);
                if xdensity == 0 || ydensity == 0 {
                    return corrupt("zero JFIF density");
                }
                if (seg[12] == 0) != (seg[13] == 0) {
                    return corrupt("JFIF thumbnail geometry incoherent");
                }
                let thumb = seg[12] as usize * seg[13] as usize * 3;
                if seg.len() != 14 + thumb {
                    return corrupt("JFIF thumbnail size incoherent");
                }
                self.seen_jfif = true;
            }
            0xE0 if seg.starts_with(b"JFXX\0") => {
                if after_scan || !self.seen_jfif {
                    return corrupt("JFXX APP0 without preceding JFIF APP0");
                }
                if self.seen_jfxx {
                    return corrupt("duplicate JFXX APP0");
                }
                if seg.len() < 6 {
                    return corrupt("short JFXX APP0 segment");
                }
                let coherent = match seg[5] {
                    // JPEG thumbnail: a whole SOI..EOI stream.
                    0x10 => {
                        seg.len() >= 10
                            && seg[6..8] == [0xFF, 0xD8]
                            && seg[seg.len() - 2..] == [0xFF, 0xD9]
                    }
                    // 1 byte/pixel and 3 bytes/pixel thumbnails
                    // carry w/h then exactly w*h(*3) bytes.
                    0x11 | 0x13 => {
                        seg.len() >= 8 && {
                            let per = if seg[5] == 0x11 { 1 } else { 3 };
                            seg.len() == 8 + seg[6] as usize * seg[7] as usize * per
                        }
                    }
                    _ => false,
                };
                if !coherent {
                    return corrupt("incoherent JFXX thumbnail");
                }
                self.seen_jfxx = true;
            }
            0xE1 if seg.starts_with(b"Exif\0\0") => {
                if after_scan {
                    return corrupt("Exif APP1 after JPEG scan");
                }
                if self.seen_exif {
                    return corrupt("duplicate Exif APP1");
                }
                // TIFF header + IFD0 must fit the segment:
                // endian(2) magic 42(2) IFD0 offset(4), then
                // count(2) entries(12 each) next-offset(4).
                let tiff = &seg[6..];
                if tiff.len() < 8 {
                    return corrupt("short Exif TIFF header");
                }
                let little = match &tiff[0..2] {
                    b"II" => true,
                    b"MM" => false,
                    _ => return corrupt("bad Exif TIFF byte order"),
                };
                let u16_at = |at: usize| -> Option<u16> {
                    let b = tiff.get(at..at + 2)?;
                    Some(if little {
                        u16::from_le_bytes([b[0], b[1]])
                    } else {
                        u16::from_be_bytes([b[0], b[1]])
                    })
                };
                let u32_at = |at: usize| -> Option<u32> {
                    let b = tiff.get(at..at + 4)?;
                    Some(if little {
                        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                    } else {
                        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
                    })
                };
                if u16_at(2) != Some(42) {
                    return corrupt("bad Exif TIFF magic");
                }
                let ifd = u32_at(4).unwrap_or(0) as usize;
                if ifd < 8 || ifd % 2 != 0 {
                    return corrupt("bad Exif IFD0 offset");
                }
                let count = match u16_at(ifd) {
                    Some(c) => c as usize,
                    None => return corrupt("Exif IFD0 outside segment"),
                };
                if ifd + 2 + count * 12 + 4 > tiff.len() {
                    return corrupt("Exif IFD0 entries outside segment");
                }
                self.seen_exif = true;
            }
            0xE1 if seg.starts_with(b"http://ns.adobe.com/xap/1.0/\0") => {
                if after_scan {
                    return corrupt("XMP APP1 after JPEG scan");
                }
                if self.seen_xmp {
                    return corrupt("duplicate XMP APP1");
                }
                self.seen_xmp = true;
            }
            0xE1 if seg.starts_with(b"http://ns.adobe.com/xmp/extension/\0") => {
                if after_scan {
                    return corrupt("extended XMP APP1 after JPEG scan");
                }
                if self.seen_xmp_ext {
                    return corrupt("duplicate extended XMP APP1");
                }
                self.seen_xmp_ext = true;
            }
            0xE2 if seg.starts_with(b"ICC_PROFILE\0") => {
                if after_scan {
                    return corrupt("ICC APP2 after JPEG scan");
                }
                // id(12) sequence(1) total(1) profile bytes.
                if seg.len() < 15 {
                    return corrupt("short ICC APP2 segment");
                }
                let (seq, total) = (seg[12], seg[13]);
                if total == 0 || seq == 0 || seq > total {
                    return corrupt("bad ICC chunk sequence/total");
                }
                match self.icc_total {
                    None => {
                        self.icc_total = Some(total);
                        self.icc_seen = vec![false; total as usize];
                    }
                    Some(t) if t != total => {
                        return corrupt("ICC chunk total mismatch");
                    }
                    _ => {}
                }
                if self.icc_seen[seq as usize - 1] {
                    return corrupt("duplicate ICC chunk sequence");
                }
                self.icc_seen[seq as usize - 1] = true;
            }
            0xEE if seg.starts_with(b"Adobe") => {
                // APP14: Adobe transform flag lives at offset 11.
                if after_scan {
                    return corrupt("Adobe transform after JPEG scan");
                }
                if self.adobe_transform.is_some() {
                    return corrupt("duplicate Adobe APP14");
                }
                if seg.len() != 12 || seg[11] > 2 {
                    return corrupt("bad Adobe APP14 transform");
                }
                self.adobe_transform = Some(seg[11]);
            }
            _ => {}
        }
        Ok(())
    }

    fn parse_dqt(&mut self, seg: &[u8]) -> Result<()> {
        if seg.is_empty() {
            return corrupt("empty quant table segment");
        }
        let mut i = 0;
        while i < seg.len() {
            let pq = seg[i] >> 4;
            let tq = (seg[i] & 0x0F) as usize;
            i += 1;
            if tq > 3 {
                return corrupt("quant table id out of range");
            }
            let mut table = [0u16; 64];
            match pq {
                0 => {
                    if i + 64 > seg.len() {
                        return corrupt("truncated quant table");
                    }
                    for (j, t) in table.iter_mut().enumerate() {
                        *t = seg[i + j] as u16;
                    }
                    i += 64;
                }
                1 => {
                    if i + 128 > seg.len() {
                        return corrupt("truncated quant table");
                    }
                    for (j, t) in table.iter_mut().enumerate() {
                        *t = u16::from_be_bytes([seg[i + 2 * j], seg[i + 2 * j + 1]]);
                    }
                    i += 128;
                }
                _ => return corrupt("bad quant precision"),
            }
            if table.contains(&0) {
                return corrupt("zero JPEG quantizer value");
            }
            self.quant[tq] = Some(table);
        }
        Ok(())
    }

    fn parse_dht(&mut self, seg: &[u8]) -> Result<()> {
        if seg.is_empty() {
            return corrupt("empty Huffman table segment");
        }
        let mut i = 0;
        while i < seg.len() {
            let class = seg[i] >> 4;
            let id = (seg[i] & 0x0F) as usize;
            i += 1;
            if id > 3 || i + 16 > seg.len() {
                return corrupt("bad Huffman table header");
            }
            let mut counts = [0u8; 16];
            counts.copy_from_slice(&seg[i..i + 16]);
            i += 16;
            let total: usize = counts.iter().map(|&c| c as usize).sum();
            if i + total > seg.len() {
                return corrupt("truncated Huffman table");
            }
            let table = HuffTable::new(&counts, seg[i..i + total].to_vec())?;
            i += total;
            match class {
                0 => self.dc_tables[id] = Some(table),
                1 => self.ac_tables[id] = Some(table),
                _ => return corrupt("bad Huffman table class"),
            }
        }
        Ok(())
    }

    fn parse_sof(&mut self, seg: &[u8], progressive: bool) -> Result<()> {
        if self.frame.is_some() {
            return corrupt("multiple JPEG frames");
        }
        if seg.len() < 6 {
            return corrupt("short SOF segment");
        }
        if seg[0] != 8 {
            return unsupported("JPEG sample precision other than 8");
        }
        let height = u16::from_be_bytes([seg[1], seg[2]]) as usize;
        let width = u16::from_be_bytes([seg[3], seg[4]]) as usize;
        let ncomp = seg[5] as usize;
        if width == 0 || height == 0 {
            return unsupported("JPEG dimensions in DNL segment");
        }
        if width > 16384 || height > 16384 || width * height > 64 * 1024 * 1024 {
            return unsupported("JPEG dimensions too large");
        }
        if ncomp == 2 {
            return unsupported("two-component JPEG");
        }
        if !(1..=4).contains(&ncomp) || seg.len() != 6 + 3 * ncomp {
            return corrupt("bad JPEG component count");
        }
        let mut components = Vec::with_capacity(ncomp);
        let (mut hmax, mut vmax) = (1usize, 1usize);
        for c in 0..ncomp {
            let id = seg[6 + 3 * c];
            let h = (seg[7 + 3 * c] >> 4) as usize;
            let v = (seg[7 + 3 * c] & 0x0F) as usize;
            let tq = seg[8 + 3 * c] as usize;
            if !(1..=4).contains(&h) || !(1..=4).contains(&v) || tq > 3 {
                return corrupt("bad JPEG sampling factor");
            }
            if components.iter().any(|c: &Component| c.id == id) {
                return corrupt("duplicate JPEG component id");
            }
            hmax = hmax.max(h);
            vmax = vmax.max(v);
            components.push(Component {
                id,
                h,
                v,
                tq,
                dc_table: 0,
                ac_table: 0,
                width: 0,
                height: 0,
                blocks_x: 0,
                blocks_y: 0,
                coeffs: Vec::new(),
                dc_pred: 0,
                scanned: false,
                coeff_al: [-1; 64],
            });
        }
        // Colour interpretation is by component id set; an
        // unrecognised set must not silently render in YCbCr order.
        let ids: Vec<u8> = components.iter().map(|c| c.id).collect();
        let ids_ok = match ncomp {
            1 => true,
            3 => ids == [1, 2, 3] || ids == [0, 1, 2] || ids == *b"RGB",
            _ => ids == [1, 2, 3, 4] || ids == *b"CMYK",
        };
        if !ids_ok {
            return unsupported("JPEG component id set");
        }
        // Bound total coefficient storage before allocating it: a
        // header alone must not force unbounded planes (each block
        // is 256 bytes of coefficients).
        let mut total_blocks: usize = 0;
        for comp in &mut components {
            comp.width = (width * comp.h).div_ceil(hmax);
            comp.height = (height * comp.v).div_ceil(vmax);
            comp.blocks_x = comp.width.div_ceil(8);
            comp.blocks_y = comp.height.div_ceil(8);
            total_blocks = total_blocks
                .checked_add(comp.blocks_x * comp.blocks_y)
                .ok_or(ImageError::Unsupported("JPEG dimensions too large"))?;
        }
        if total_blocks > 1_000_000 {
            return unsupported("JPEG coefficient planes too large");
        }
        for comp in &mut components {
            comp.coeffs = vec![[0i32; 64]; comp.blocks_x * comp.blocks_y];
        }
        self.frame = Some(Frame {
            width,
            height,
            progressive,
            components,
            hmax,
            vmax,
        });
        Ok(())
    }

    /// Parse SOS header + entropy data. Returns where marker parsing
    /// resumes and a marker already consumed by the bit reader, if any.
    fn parse_scan(
        &mut self,
        data: &[u8],
        entropy_start: usize,
        seg: &[u8],
    ) -> Result<(usize, Option<u8>)> {
        let frame = match self.frame.as_mut() {
            Some(f) => f,
            None => return corrupt("scan before frame"),
        };
        if seg.is_empty() {
            return corrupt("short SOS segment");
        }
        let ns = seg[0] as usize;
        if ns == 0 || ns > 4 || seg.len() != 1 + 2 * ns + 3 {
            return corrupt("bad scan component count");
        }
        let mut scan: Vec<usize> = Vec::with_capacity(ns);
        for s in 0..ns {
            let id = seg[1 + 2 * s];
            let td = (seg[2 + 2 * s] >> 4) as usize;
            let ta = (seg[2 + 2 * s] & 0x0F) as usize;
            if td > 3 || ta > 3 {
                return corrupt("Huffman table id out of range");
            }
            let idx = frame
                .components
                .iter()
                .position(|c| c.id == id)
                .ok_or(ImageError::Corrupt("scan component not in frame"))?;
            if scan.contains(&idx) {
                return corrupt("duplicate scan component");
            }
            frame.components[idx].dc_table = td;
            frame.components[idx].ac_table = ta;
            scan.push(idx);
        }
        let ss = seg[1 + 2 * ns] as usize;
        let se = seg[2 + 2 * ns] as usize;
        let ah = (seg[3 + 2 * ns] >> 4) as usize;
        let al = (seg[3 + 2 * ns] & 0x0F) as usize;
        if frame.progressive {
            if ss > 63 || se > 63 || ss > se || ah > 13 || al > 13 {
                return corrupt("bad progressive scan parameters");
            }
            if ss == 0 && se != 0 {
                return corrupt("progressive DC scan with Se != 0");
            }
            if ss > 0 && ns != 1 {
                return corrupt("progressive AC scan must be single-component");
            }
        } else if ss != 0 || se != 63 || ah != 0 || al != 0 {
            return corrupt("bad sequential scan parameters");
        }
        if ns > 1 {
            // Interleaved MCU block limit (T.81): sum of Hi*Vi.
            let mcu_blocks: usize = scan
                .iter()
                .map(|&idx| frame.components[idx].h * frame.components[idx].v)
                .sum();
            if mcu_blocks > 10 {
                return corrupt("JPEG MCU has too many blocks");
            }
        }
        // Scan coherence: no coefficient may be sent twice, and a
        // refinement scan must refine exactly the approximation
        // level the previous scan left (Ah = previous Al,
        // Al = Ah - 1). A duplicate or out-of-order scan would
        // silently overwrite/shift coefficients.
        for &idx in &scan {
            let comp = &frame.components[idx];
            if !frame.progressive {
                if comp.scanned {
                    return corrupt("duplicate JPEG scan component");
                }
            } else if ah == 0 {
                if comp.coeff_al[ss..=se].iter().any(|&a| a >= 0) {
                    return corrupt("duplicate progressive JPEG scan band");
                }
            } else {
                if al + 1 != ah || comp.coeff_al[ss..=se].iter().any(|&a| a != ah as i16) {
                    return corrupt("progressive refinement without matching first scan");
                }
            }
        }
        for &idx in &scan {
            let comp = &mut frame.components[idx];
            for a in &mut comp.coeff_al[ss..=se] {
                *a = al as i16;
            }
            if !frame.progressive || ss == 0 {
                comp.scanned = true;
            }
        }

        // Clone the tables this scan needs so the frame can be borrowed
        // mutably while decoding.
        let dc_tables = self.dc_tables.clone();
        let ac_tables = self.ac_tables.clone();
        let restart_interval = self.restart_interval;
        let progressive = frame.progressive;

        let mut br = BitReader::new(data, entropy_start);
        let mut eobrun: usize = 0;
        for comp in &mut frame.components {
            comp.dc_pred = 0;
        }

        if ns == 1 {
            // Non-interleaved: raster order over the component's blocks.
            let ci = scan[0];
            let (bx_count, by_count) = {
                let c = &frame.components[ci];
                (c.blocks_x, c.blocks_y)
            };
            let total = bx_count * by_count;
            for n in 0..total {
                if restart_interval > 0 && n > 0 && n % restart_interval == 0 {
                    br.restart(((n / restart_interval - 1) % 8) as u8)?;
                    frame.components[ci].dc_pred = 0;
                    eobrun = 0;
                }
                let (bx, by) = (n % bx_count, n / bx_count);
                decode_block(
                    frame,
                    ci,
                    bx,
                    by,
                    &dc_tables,
                    &ac_tables,
                    &mut br,
                    progressive,
                    ss,
                    se,
                    ah,
                    al,
                    &mut eobrun,
                )?;
            }
        } else {
            // Interleaved MCUs.
            let mcus_x = frame.width.div_ceil(frame.hmax * 8);
            let mcus_y = frame.height.div_ceil(frame.vmax * 8);
            let total = mcus_x * mcus_y;
            for n in 0..total {
                if restart_interval > 0 && n > 0 && n % restart_interval == 0 {
                    br.restart(((n / restart_interval - 1) % 8) as u8)?;
                    for comp in &mut frame.components {
                        comp.dc_pred = 0;
                    }
                    eobrun = 0;
                }
                let (mx, my) = (n % mcus_x, n / mcus_x);
                for &ci in &scan {
                    let (h, v) = (frame.components[ci].h, frame.components[ci].v);
                    for by in 0..v {
                        for bx in 0..h {
                            decode_block(
                                frame,
                                ci,
                                mx * h + bx,
                                my * v + by,
                                &dc_tables,
                                &ac_tables,
                                &mut br,
                                progressive,
                                ss,
                                se,
                                ah,
                                al,
                                &mut eobrun,
                            )?;
                        }
                    }
                }
            }
        }
        if br.padded {
            return corrupt("JPEG entropy data truncated");
        }
        if eobrun > 0 {
            return corrupt("progressive EOB run past end of scan");
        }
        self.scans_done += 1;
        Ok((br.pos, br.marker))
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_block(
    frame: &mut Frame,
    ci: usize,
    bx: usize,
    by: usize,
    dc_tables: &[Option<HuffTable>; 4],
    ac_tables: &[Option<HuffTable>; 4],
    br: &mut BitReader,
    progressive: bool,
    ss: usize,
    se: usize,
    ah: usize,
    al: usize,
    eobrun: &mut usize,
) -> Result<()> {
    let comp = &mut frame.components[ci];
    if bx >= comp.blocks_x || by >= comp.blocks_y {
        // MCU padding block beyond the component's grid (can happen with
        // odd dimensions/sampling): still entropy-coded, decode into a
        // scratch block.
        let mut scratch = [0i32; 64];
        let mut pred = comp.dc_pred;
        let (dc_id, ac_id) = (comp.dc_table, comp.ac_table);
        decode_coeffs(
            &mut scratch,
            &mut pred,
            dc_tables,
            ac_tables,
            dc_id,
            ac_id,
            br,
            progressive,
            ss,
            se,
            ah,
            al,
            eobrun,
        )?;
        comp.dc_pred = pred;
        return Ok(());
    }
    let bi = by * comp.blocks_x + bx;
    // Split borrows: coefficients and DC predictor of the same component.
    let mut pred = comp.dc_pred;
    let (dc_id, ac_id) = (comp.dc_table, comp.ac_table);
    let block = &mut comp.coeffs[bi];
    let result = decode_coeffs(
        block,
        &mut pred,
        dc_tables,
        ac_tables,
        dc_id,
        ac_id,
        br,
        progressive,
        ss,
        se,
        ah,
        al,
        eobrun,
    );
    frame.components[ci].dc_pred = pred;
    result
}

#[allow(clippy::too_many_arguments)]
fn decode_coeffs(
    block: &mut [i32; 64],
    dc_pred: &mut i32,
    dc_tables: &[Option<HuffTable>; 4],
    ac_tables: &[Option<HuffTable>; 4],
    dc_id: usize,
    ac_id: usize,
    br: &mut BitReader,
    progressive: bool,
    ss: usize,
    se: usize,
    ah: usize,
    al: usize,
    eobrun: &mut usize,
) -> Result<()> {
    if !progressive {
        // Baseline: DC + full AC in one scan.
        let dc = dc_tables[dc_id]
            .as_ref()
            .ok_or(ImageError::Corrupt("missing DC Huffman table"))?;
        let ac = ac_tables[ac_id]
            .as_ref()
            .ok_or(ImageError::Corrupt("missing AC Huffman table"))?;
        let cat = dc.decode(br)? as u32;
        if cat > 11 {
            return corrupt("DC category too large");
        }
        *dc_pred += br.receive_extend(cat);
        if dc_pred.abs() > 2048 {
            return corrupt("DC coefficient out of range");
        }
        block[0] = *dc_pred;
        let mut k = 1usize;
        while k < 64 {
            let rs = ac.decode(br)?;
            let (run, size) = ((rs >> 4) as usize, (rs & 0x0F) as u32);
            if size == 0 {
                if run < 15 {
                    break; // EOB
                }
                if k + 16 > 64 {
                    return corrupt("ZRL run past end of block");
                }
                k += 16; // ZRL
            } else {
                if size > 10 {
                    return corrupt("AC size too large");
                }
                k += run;
                if k >= 64 {
                    return corrupt("AC coefficient out of range");
                }
                block[k] = br.receive_extend(size);
                k += 1;
            }
        }
        return Ok(());
    }

    if ss == 0 {
        // Progressive DC.
        if ah == 0 {
            let dc = dc_tables[dc_id]
                .as_ref()
                .ok_or(ImageError::Corrupt("missing DC Huffman table"))?;
            let cat = dc.decode(br)? as u32;
            if cat > 11 {
                return corrupt("DC category too large");
            }
            *dc_pred += br.receive_extend(cat);
            if dc_pred.abs() > 2048 {
                return corrupt("DC coefficient out of range");
            }
            let shifted = (*dc_pred as i64) << al;
            if shifted.abs() > 8192 {
                return corrupt("DC coefficient out of range");
            }
            block[0] = shifted as i32;
        } else {
            // Refinement bit is the next two's-complement bit.
            if br.bit() == 1 {
                block[0] |= 1 << al;
            }
        }
        return Ok(());
    }

    // Progressive AC.
    let ac = ac_tables[ac_id]
        .as_ref()
        .ok_or(ImageError::Corrupt("missing AC Huffman table"))?;
    let p1: i32 = 1 << al;
    if ah == 0 {
        decode_ac_first(block, ac, br, ss, se, al, eobrun)
    } else {
        decode_ac_refine(block, ac, br, ss, se, p1, eobrun)
    }
}

fn decode_ac_first(
    block: &mut [i32; 64],
    ac: &HuffTable,
    br: &mut BitReader,
    ss: usize,
    se: usize,
    al: usize,
    eobrun: &mut usize,
) -> Result<()> {
    if *eobrun > 0 {
        *eobrun -= 1;
        return Ok(());
    }
    let mut k = ss;
    while k <= se {
        let rs = ac.decode(br)?;
        let (run, size) = ((rs >> 4) as usize, (rs & 0x0F) as u32);
        if size == 0 {
            if run < 15 {
                *eobrun = 1usize << run;
                if run > 0 {
                    *eobrun += br.bits(run as u32) as usize;
                }
                *eobrun -= 1;
                break;
            }
            if k + 16 > se + 1 {
                return corrupt("ZRL run past end of scan band");
            }
            k += 16; // ZRL
        } else {
            if size > 10 {
                return corrupt("AC size too large");
            }
            k += run;
            if k > se {
                return corrupt("AC coefficient out of range");
            }
            // First scan sends the full magnitude category of the
            // coefficient shifted right by Al (T.81 F.12).
            let shifted = (br.receive_extend(size) as i64) << al;
            if shifted.abs() > 8192 {
                return corrupt("AC coefficient out of range");
            }
            block[k] = shifted as i32;
            k += 1;
        }
    }
    Ok(())
}

fn decode_ac_refine(
    block: &mut [i32; 64],
    ac: &HuffTable,
    br: &mut BitReader,
    ss: usize,
    se: usize,
    p1: i32,
    eobrun: &mut usize,
) -> Result<()> {
    // Correction of an already-nonzero coefficient (T.81 F.13).
    fn correct(coeff: &mut i32, br: &mut BitReader, p1: i32) {
        if br.bit() == 1 && (*coeff & p1) == 0 {
            *coeff += if *coeff > 0 { p1 } else { -p1 };
        }
    }
    if *eobrun > 0 {
        for k in ss..=se {
            if block[k] != 0 {
                correct(&mut block[k], br, p1);
            }
        }
        *eobrun -= 1;
        return Ok(());
    }
    let mut k = ss;
    while k <= se {
        let rs = ac.decode(br)?;
        let (run, size) = ((rs >> 4) as usize, rs & 0x0F);
        if size == 0 {
            if run < 15 {
                *eobrun = 1usize << run;
                if run > 0 {
                    *eobrun += br.bits(run as u32) as usize;
                }
                // The EOB run covers the rest of this block: nonzero
                // coefficients there still carry correction bits.
                for kk in k..=se {
                    if block[kk] != 0 {
                        correct(&mut block[kk], br, p1);
                    }
                }
                *eobrun -= 1;
                break;
            }
            // ZRL: skip 16 zero coefficients, correcting nonzero ones.
            let mut remaining = 16usize;
            while remaining > 0 {
                if k > se {
                    return corrupt("AC refinement overrun");
                }
                if block[k] != 0 {
                    correct(&mut block[k], br, p1);
                } else {
                    remaining -= 1;
                }
                k += 1;
            }
        } else if size == 1 {
            let value = if br.bit() == 1 { p1 } else { -p1 };
            let mut remaining = run;
            loop {
                if k > se {
                    return corrupt("AC refinement overrun");
                }
                if block[k] != 0 {
                    correct(&mut block[k], br, p1);
                } else if remaining == 0 {
                    block[k] = value;
                    k += 1;
                    break;
                } else {
                    remaining -= 1;
                }
                k += 1;
            }
        } else {
            return corrupt("bad progressive AC size");
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ Render

fn render(
    frame: &Frame,
    quant: &[Option<[u16; 64]>; 4],
    adobe_transform: Option<u8>,
) -> Result<Image> {
    // IDCT each component into a sample plane.
    let mut planes: Vec<Vec<u8>> = Vec::with_capacity(frame.components.len());
    for comp in &frame.components {
        let q = quant[comp.tq].ok_or(ImageError::Corrupt("missing quant table"))?;
        let mut plane = vec![0u8; comp.width * comp.height];
        for by in 0..comp.blocks_y {
            for bx in 0..comp.blocks_x {
                let block = &comp.coeffs[by * comp.blocks_x + bx];
                let samples = idct_block(block, &q);
                for y in 0..8 {
                    let py = by * 8 + y;
                    if py >= comp.height {
                        break;
                    }
                    for x in 0..8 {
                        let px = bx * 8 + x;
                        if px >= comp.width {
                            break;
                        }
                        plane[py * comp.width + px] = samples[y * 8 + x];
                    }
                }
            }
        }
        planes.push(plane);
    }

    let sample = |ci: usize, x: usize, y: usize| -> f32 {
        let comp = &frame.components[ci];
        let sx = ((x * comp.h) / frame.hmax).min(comp.width - 1);
        let sy = ((y * comp.v) / frame.vmax).min(comp.height - 1);
        planes[ci][sy * comp.width + sx] as f32
    };
    let clamp = |v: f32| -> u32 { v.round().clamp(0.0, 255.0) as u32 };
    let ycbcr = |yy: f32, cb: f32, cr: f32| -> (u32, u32, u32) {
        (
            clamp(yy + 1.402 * (cr - 128.0)),
            clamp(yy - 0.344_14 * (cb - 128.0) - 0.714_14 * (cr - 128.0)),
            clamp(yy + 1.772 * (cb - 128.0)),
        )
    };

    match (adobe_transform, frame.components.len()) {
        (Some(0), 3 | 4) | (Some(1), 3) | (Some(2), 4) | (None, _) => {}
        _ => return corrupt("Adobe transform/component count mismatch"),
    }
    let ids: Vec<u8> = frame.components.iter().map(|c| c.id).collect();
    let mut pixels = Vec::with_capacity(frame.width * frame.height);
    for y in 0..frame.height {
        for x in 0..frame.width {
            let (r, g, b) = match frame.components.len() {
                1 => {
                    let v = clamp(sample(0, x, y));
                    (v, v, v)
                }
                3 => {
                    let (a, b2, c) = (sample(0, x, y), sample(1, x, y), sample(2, x, y));
                    if adobe_transform == Some(0) || ids == [b'R', b'G', b'B'] {
                        (clamp(a), clamp(b2), clamp(c))
                    } else {
                        ycbcr(a, b2, c)
                    }
                }
                _ => {
                    // 4 components: Adobe YCCK (transform 2) or CMYK.
                    // Adobe stores CMYK inverted.
                    let (a, b2, c, k) = (
                        sample(0, x, y),
                        sample(1, x, y),
                        sample(2, x, y),
                        sample(3, x, y),
                    );
                    if adobe_transform == Some(2) {
                        let (r, g, b) = ycbcr(a, b2, c);
                        (r * clamp(k) / 255, g * clamp(k) / 255, b * clamp(k) / 255)
                    } else {
                        (
                            clamp(a) * clamp(k) / 255,
                            clamp(b2) * clamp(k) / 255,
                            clamp(c) * clamp(k) / 255,
                        )
                    }
                }
            };
            pixels.push(0xFF00_0000 | (r << 16) | (g << 8) | b);
        }
    }
    Ok(Image::new(frame.width as u32, frame.height as u32, pixels))
}

/// Float IDCT of one dequantized block (coefficients in zigzag order),
/// with level shift and clamping to 0..=255.
fn idct_block(block: &[i32; 64], quant: &[u16; 64]) -> [u8; 64] {
    // Dequantize into natural order.
    let mut f = [0f32; 64];
    for i in 0..64 {
        f[ZIGZAG[i]] = block[i] as f32 * quant[i] as f32;
    }
    // cos[(2x+1) * u * pi / 16]
    let mut cos = [[0f32; 8]; 8];
    for (x, row) in cos.iter_mut().enumerate() {
        for (u, c) in row.iter_mut().enumerate() {
            *c = ((2 * x + 1) as f32 * u as f32 * std::f32::consts::PI / 16.0).cos();
        }
    }
    let scale = |u: usize| {
        if u == 0 {
            std::f32::consts::FRAC_1_SQRT_2
        } else {
            1.0
        }
    };
    // Rows: tmp[y][x] = sum_u Cu * F[y][u] * cos[x][u]
    let mut tmp = [0f32; 64];
    for y in 0..8 {
        for x in 0..8 {
            let mut sum = 0.0;
            for u in 0..8 {
                sum += scale(u) * f[y * 8 + u] * cos[x][u];
            }
            tmp[y * 8 + x] = sum;
        }
    }
    // Columns + 1/4 factor + level shift.
    let mut out = [0u8; 64];
    for y in 0..8 {
        for x in 0..8 {
            let mut sum = 0.0;
            for v in 0..8 {
                sum += scale(v) * tmp[v * 8 + x] * cos[y][v];
            }
            out[y * 8 + x] = (sum * 0.25 + 128.0).round().clamp(0.0, 255.0) as u8;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::decode_image;

    fn unhex(s: &str) -> Vec<u8> {
        let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        bytes
            .chunks(2)
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
                let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    fn channels(pixel: u32) -> (i32, i32, i32) {
        (
            ((pixel >> 16) & 0xFF) as i32,
            ((pixel >> 8) & 0xFF) as i32,
            (pixel & 0xFF) as i32,
        )
    }

    fn assert_approx(img: &Image, x: u32, y: u32, expected: (i32, i32, i32), tol: i32) {
        let got = channels(img.pixel(x, y));
        assert!(
            (got.0 - expected.0).abs() <= tol
                && (got.1 - expected.1).abs() <= tol
                && (got.2 - expected.2).abs() <= tol,
            "pixel ({x},{y}): got {got:?}, expected approx {expected:?} (tol {tol})"
        );
    }

    // Fixtures generated with PIL 10.2 (libjpeg): 32x24 pattern with a red
    // block at (4..14, 4..12) and a blue block at (18..30, 14..22) over a
    // gradient, quality 92. Expected pixels are PIL's own decode.
    const PTS: [(u32, u32); 6] = [(0, 0), (8, 8), (24, 18), (31, 23), (16, 12), (5, 20)];

    #[test]
    fn baseline_444() {
        let img = decode_jpeg(&unhex(JPEG_444)).unwrap();
        assert_eq!((img.width, img.height), (32, 24));
        let expected = [
            (3, 0, 0),
            (227, 40, 33),
            (25, 54, 218),
            (244, 227, 36),
            (131, 116, 145),
            (40, 200, 126),
        ];
        for (i, &(x, y)) in PTS.iter().enumerate() {
            assert_approx(&img, x, y, expected[i], 6);
        }
    }

    #[test]
    fn baseline_422_and_420() {
        let img = decode_jpeg(&unhex(JPEG_422)).unwrap();
        assert_eq!((img.width, img.height), (32, 24));
        assert_approx(&img, 8, 8, (224, 41, 33), 8);
        assert_approx(&img, 24, 18, (18, 59, 213), 8);
        assert_approx(&img, 31, 23, (253, 226, 13), 8);

        let img = decode_jpeg(&unhex(JPEG_420)).unwrap();
        assert_eq!((img.width, img.height), (32, 24));
        let expected = [
            (0, 3, 2),
            (217, 46, 28),
            (25, 53, 223),
            (252, 228, 8),
            (127, 120, 136),
            (39, 201, 126),
        ];
        for (i, &(x, y)) in PTS.iter().enumerate() {
            assert_approx(&img, x, y, expected[i], 8);
        }
    }

    #[test]
    fn progressive_420_matches_baseline() {
        let prog = decode_jpeg(&unhex(JPEG_PROG)).unwrap();
        let base = decode_jpeg(&unhex(JPEG_420)).unwrap();
        assert_eq!((prog.width, prog.height), (32, 24));
        // Same source/quality: progressive reconstruction should land
        // within a couple of counts of baseline everywhere.
        let mut worst = (0i32, 0usize);
        for (i, (a, b)) in prog.pixels.iter().zip(base.pixels.iter()).enumerate() {
            let (ca, cb) = (channels(*a), channels(*b));
            let d = (ca.0 - cb.0)
                .abs()
                .max((ca.1 - cb.1).abs())
                .max((ca.2 - cb.2).abs());
            if d > worst.0 {
                worst = (d, i);
            }
        }
        assert!(
            worst.0 <= 3,
            "worst progressive/baseline diff {} at pixel {}",
            worst.0,
            worst.1
        );
        assert_approx(&prog, 8, 8, (217, 46, 28), 8);
        assert_approx(&prog, 24, 18, (25, 53, 223), 8);
    }

    #[test]
    fn grayscale_and_solid() {
        let img = decode_jpeg(&unhex(JPEG_GRAY)).unwrap();
        assert_eq!((img.width, img.height), (32, 24));
        let expected = [0, 95, 64, 210, 124, 144];
        for (i, &(x, y)) in PTS.iter().enumerate() {
            assert_approx(&img, x, y, (expected[i], expected[i], expected[i]), 6);
        }
        let img = decode_jpeg(&unhex(JPEG_SOLID)).unwrap();
        assert_eq!((img.width, img.height), (16, 16));
        assert_approx(&img, 8, 8, (200, 100, 50), 4);
        assert_approx(&img, 0, 0, (200, 100, 50), 4);
    }

    #[test]
    fn restart_markers() {
        let img = decode_jpeg(&unhex(JPEG_RST)).unwrap();
        let base = decode_jpeg(&unhex(JPEG_420)).unwrap();
        assert_eq!((img.width, img.height), (32, 24));
        for (a, b) in img.pixels.iter().zip(base.pixels.iter()) {
            let (ca, cb) = (channels(*a), channels(*b));
            assert!(
                (ca.0 - cb.0).abs() <= 3 && (ca.1 - cb.1).abs() <= 3 && (ca.2 - cb.2).abs() <= 3,
                "restart {ca:?} vs baseline {cb:?}"
            );
        }
    }

    #[test]
    fn sniffing_and_corrupt_inputs() {
        // decode_image routes JPEG by SOI magic.
        let img = decode_image(&unhex(JPEG_420)).unwrap();
        assert_eq!((img.width, img.height), (32, 24));
        // Corrupt inputs error, never panic.
        assert!(decode_jpeg(&[]).is_err());
        assert!(decode_jpeg(&[0xFF, 0xD8]).is_err());
        assert!(decode_jpeg(&[0xFF, 0xD8, 0xFF, 0xD9]).is_err()); // no scans
        let mut truncated = unhex(JPEG_420);
        truncated.truncate(120);
        assert!(decode_jpeg(&truncated).is_err());
        let mut garbage = unhex(JPEG_420);
        for b in garbage.iter_mut().skip(400).take(200) {
            *b = b.wrapping_mul(37).wrapping_add(11);
        }
        let _ = decode_jpeg(&garbage); // may error or decode; must not panic
    }

    const JPEG_444: &str = concat!(
        "ffd8ffe000104a46494600010100000100010000ffdb0043000302020202020302020203030303040604040404040806",
        "06050609080a0a090809090a0c0f0c0a0b0e0b09090d110d0e0f101011100a0c12131210130f101010ffdb0043010303",
        "0304030408040408100b090b101010101010101010101010101010101010101010101010101010101010101010101010",
        "1010101010101010101010101010ffc00011080018002003011100021101031101ffc4001f0000010501010101010100",
        "000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d010203000411051221",
        "31410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a",
        "434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a9293949596979899",
        "9aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1",
        "f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100",
        "020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f015",
        "6272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a63646566676869",
        "6a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4",
        "c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00f8",
        "77c01f08a0d792e5e7bdfb27d9bcbc0f277efddbbfda18c6dfd6bc9cc33bfecb506a1cdcd7eb6dade4fb9f6fe1870fcf",
        "8d638894711ecfd8f27d9e6bf3f37f7a36b72f9dee77d1fc25b4d36132457fe7b2e30be46dcf38ebb8d6f93f15bc7e2e",
        "185f65cbcd7d79afb26f6b2eddcfd6f30e12a9c37809e3a589e750b69c96de4a3bf33efd8e9744f027ddfdcfe95fa1d0",
        "aa4e539e6da9dfe89e04fbbfb9fd2bd9a154fd3729cf36d4e57c2fe159ec11d218b1e6edcfe19ff1afc371d97ff69a82",
        "e7e5e5bf4bef6f35d8fe03f097c60870147131961bdbfb6e4fb7c9cbc9cffdc9defcde56b75be9db695e0abbb8952495",
        "b2a3aaedebf8e6ba329c81607150c4fb5bf2df4b5b74d6f77dcfd8738f1ca9f14e59532e8e0fd9b9f2fbded39ad69296",
        "dece37bdadbadcd47d5fc07e18d464d275cd616daee0dbe6466da67dbb9430e5508e841eb5fb2e53c2b9ce67868e2f0b",
        "479a9caf67cd057b369e8e49ee9f43e6b07c6583c14b92bd4b35e4dfe499db781bc51f0dfc4faddaf87743d7d6eb51bb",
        "dfe4c3f649d376d42edf33205185563c9ed5eae2386737cb284b138aa5cb08daef9a2f7692d149bdd9fa0f0ff8819663",
        "3110c250ad79caf65cb25b26dead25b27d44d13c09f77f73fa57e0542a9fe6a6539e6da9dfe89e04fbbfb9fd2bd9a154",
        "fd3329cf36d4f18f8b1fb36fc5ff0014fc44d5757f09f838dee9b702dfc8985f5b45bb6c11ab7caf22b0c3061c8ed5fd",
        "17c13c6991e5991d0c1e2ebf2d48f35d72cddaf3935aa8b5b35d4fb4a78858b7cc9eacdefd9fbf669f8c9e06f8b5a078",
        "b7c6be0b6b0d16c8dd7da2e3fb42d2520bdaca880224a59897651c0e339380091e6f89fe2bf0a649c2f89c5e2713fcaa",
        "31519734e5cc9a84134939349d95d24936da8a6d7d9708e0f134f35a55e31d15eeeeb4bc5aefe67fffd9",
    );

    const JPEG_422: &str = concat!(
        "ffd8ffe000104a46494600010100000100010000ffdb0043000302020202020302020203030303040604040404040806",
        "06050609080a0a090809090a0c0f0c0a0b0e0b09090d110d0e0f101011100a0c12131210130f101010ffdb0043010303",
        "0304030408040408100b090b101010101010101010101010101010101010101010101010101010101010101010101010",
        "1010101010101010101010101010ffc00011080018002003012100021101031101ffc4001f0000010501010101010100",
        "000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d010203000411051221",
        "31410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a",
        "434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a9293949596979899",
        "9aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1",
        "f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100",
        "020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f015",
        "6272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a63646566676869",
        "6a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4",
        "c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00f8",
        "77c01f08a0d792e5e7bdfb27d9bcbc0f277efddbbfda18c6dfd6bbe8fe12da69b09922bff3d97185f236e79c75dc6bcd",
        "a7c46f0d8f8e07d9deee2af7fe6b74b74bf73f65e08e189e2b86e1c44b1164e3397272ff002392b737375e5eda5fa9d2",
        "e89e04fbbfb9fd2bbfd13c09f77f73fa57ea781abb1fa8f09e79f0ea72be17f0acf608e90c58f376e7f0cff8d76da578",
        "2aeee2549256ca8eabb7afe39afc769651f58c7471bed2d67176b7f2dbadfcbb1fcb7c0be34c305c271e18784bbe4a91",
        "f69ed2dfc47377e5e47f0f36dcdadb757d351f57f01f863519349d73585b6bb836f9919b699f6ee50c395423a107ad76",
        "de06f147c37f13eb76be1dd0f5f5bad46ef7f930fd9274ddb50bb7ccc81461558f27b57ee782e17ce238458f747f75cb",
        "cf7e68fc36e6bdb9afb6b6b5fc8fabe18e39cbe8d78616a55b4db514ad2ddbb257b5b7f3b09a27813eefee7f4aeff44f",
        "027ddfdcfe95f8d606aec7f0df09e79f0ea78c7c58fd9b7e2ff8a7e226ababf84fc1c6f74db816fe44c2fada2ddb608d",
        "5be57915861830e476adefd9fbf669f8c9e06f8b5a078b7c6be0b6b0d16c8dd7da2e3fb42d2520bdaca880224a598976",
        "51c0e339380091fd1d8cf11b87327e0da92c5e22ce9619a92e59ef1a76b27cb66dbd16b66ed667ee7c3f1a98bcc2856a",
        "5ada717bafe64cffd9",
    );

    const JPEG_420: &str = concat!(
        "ffd8ffe000104a46494600010100000100010000ffdb0043000302020202020302020203030303040604040404040806",
        "06050609080a0a090809090a0c0f0c0a0b0e0b09090d110d0e0f101011100a0c12131210130f101010ffdb0043010303",
        "0304030408040408100b090b101010101010101010101010101010101010101010101010101010101010101010101010",
        "1010101010101010101010101010ffc00011080018002003012200021101031101ffc4001f0000010501010101010100",
        "000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d010203000411051221",
        "31410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a",
        "434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a9293949596979899",
        "9aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1",
        "f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100",
        "020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f015",
        "6272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a63646566676869",
        "6a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4",
        "c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00f8",
        "77c01f08a0d792e5e7bdfb27d9bcbc0f277efddbbfda18c6dfd6bbe8fe12da69b09922bff3d97185f236e79c75dc6bba",
        "f0bf8567b0474862c79bb73f867fc6bb6d2bc1577712a492b654755dbd7f1cd78b4b139b7d7a3ec1fee6f1bfc3b69cdb",
        "ebdfcfb1f77c0fc67c10f85e12c4d6b661c9534fdf7c5797b3d97b3db97adbf9b5b9e69a27813eefee7f4aeff44f027d",
        "dfdcfe95d03eafe03f0c6a32693ae6b0b6d7706df32336d33eddca1872a847420f5aedbc0de28f86fe27d6ed7c3ba1eb",
        "eb75a8ddeff261fb24e9bb6a176f999028c2ab1e4f6afd8f0581cc5515887427c96e6e6e495ad6bdef6b5adadf6b1f7f",
        "c2de246129d48d29578a93695b995efb5ad7bdefd04d13c09f77f73fa577fa27813eefee7f4a28afc7f03525a1fe65f0",
        "9e6d8af77de3c63e2c7ecdbf17fc53f11355d5fc27e0e37ba6dc0b7f22617d6d16edb046adf2bc8ac30c18723b56f7ec",
        "fdfb34fc64f037c5ad03c5be35f05b5868b646ebed171fda1692905ed6544011252cc4bb28e0719c9c004828afd1b88f",
        "c56ceb25e0fc5470d4e97ee684a316e327f0c2c9bf7d6bf85fa1fd17c27456371746ad46eea49e9dd3b9ffd9",
    );

    const JPEG_PROG: &str = concat!(
        "ffd8ffe000104a46494600010100000100010000ffdb0043000302020202020302020203030303040604040404040806",
        "06050609080a0a090809090a0c0f0c0a0b0e0b09090d110d0e0f101011100a0c12131210130f101010ffdb0043010303",
        "0304030408040408100b090b101010101010101010101010101010101010101010101010101010101010101010101010",
        "1010101010101010101010101010ffc20011080018002003012200021101031101ffc400190000030003000000000000",
        "000000000000000506010407ffc4001801010003010000000000000000000000000604050708ffda000c030100021003",
        "10000001e1cfdebb857b3340c1db1418a001fccb17be08f45fffc4001b10000105010100000000000000000000000400",
        "010203050613ffda00080101000105020321af4d931ada905520a145782a82949fd401ac04acd26ea415482b5b9bd72b",
        "479fe6b641d6ffc400261100010302020b00000000000000000000020001050321115104061213152431526271c1ffda",
        "0008010301013f01839984e16cf50f98c0bbfadf67c72faa2f59290930b9b63ed44e9756d75121beaa0459afffc40025",
        "1100010204040700000000000000000000010203000411120506132122313241517181ffda0008010201013f014b937a",
        "e2ce8dbc7d865898b352c34e75a186146311cd73b2583ba1b4a781040d8f61ee3fffc400211000000602020301000000",
        "0000000000000001020312310411416113214281ffda0008010100063f0256d718eb81b25eff00050a1e8ac6cc1b4fbd",
        "1515944c271d87e4e2a8a26285075dc4c39b6a8e8e692e0bb0c65e6e141944a4af224fe4fb1fffc4001d100100020203",
        "0101000000000000000000010011213141516181c1ffda0008010100013f212d7da6eefdf265e6718fecd73ae474e240",
        "898eaa25253c8d597c101eddc7dd16e52b4335ceb9ed889ca270877714c7ba223059ca4fffda000c0301000200030000",
        "00100628bfffc4001d110101000104030000000000000000000001114100103151216171ffda0008010301013f105c57",
        "0bd980c3b4faba28a4848b7892db71b001d340f8ec6ebfffc4001c110003000203010000000000000000000001112100",
        "41315161a1ffda0008010201013f10b8f26f136bdfbd60a053e8926da4957c2c832c0a824d2099bf1eb3ffc4001e1000",
        "02020203010100000000000000000001110021314181b1f151d1ffda0008010100013f10d77f0e984bb424a71655acb4",
        "f3279911f7370ff63ed067672e5ec1c5501651820e67d989ce6a2088b3a9e64f32136889699084016350cb96c3045c1e",
        "42250a6ca0091fffd9",
    );

    const JPEG_GRAY: &str = concat!(
        "ffd8ffe000104a46494600010100000100010000ffdb0043000302020202020302020203030303040604040404040806",
        "06050609080a0a090809090a0c0f0c0a0b0e0b09090d110d0e0f101011100a0c12131210130f101010ffc0000b080018",
        "002001011100ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b51000020103",
        "03020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f024336272",
        "82090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475",
        "767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9",
        "cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffda0008010100003f00f877c01f08a0d792",
        "e5e7bdfb27d9bcbc0f277efddbbfda18c6dfd6bbe8fe12da69b09922bff3d97185f236e79c75dc6ba5d13c09f77f73fa",
        "577fa27813eefee7f4ae57c2fe159ec11d218b1e6edcfe19ff001aedb4af055ddc4a924ad951d576f5fc735a8fabf80f",
        "c31a8c9a4eb9ac2db5dc1b7cc8cdb4cfb772861caa11d083d6bb6f0378a3e1bf89f5bb5f0ee87afadd6a377bfc987ec9",
        "3a6eda85dbe6640a30aac793da9344f027ddfdcfe95dfe89e04fbbfb9fd2bc63e2c7ecdbf17fc53f11355d5fc27e0e37",
        "ba6dc0b7f22617d6d16edb046adf2bc8ac30c18723b56f7ecfdfb34fc64f037c5ad03c5be35f05b5868b646ebed171fd",
        "a1692905ed6544011252cc4bb28e0719c9c0048fffd9",
    );

    const JPEG_RST: &str = concat!(
        "ffd8ffe000104a46494600010100000100010000ffdb0043000302020202020302020203030303040604040404040806",
        "06050609080a0a090809090a0c0f0c0a0b0e0b09090d110d0e0f101011100a0c12131210130f101010ffdb0043010303",
        "0304030408040408100b090b101010101010101010101010101010101010101010101010101010101010101010101010",
        "1010101010101010101010101010ffc00011080018002003012200021101031101ffc4001f0000010501010101010100",
        "000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d010203000411051221",
        "31410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a",
        "434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a9293949596979899",
        "9aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1",
        "f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100",
        "020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f015",
        "6272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a63646566676869",
        "6a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4",
        "c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffdd00040002ffda000c0301000211",
        "0311003f00f877c01f08a0d792e5e7bdfb27d9bcbc0f277efddbbfda18c6dfd6bbe8fe12da69b09922bff3d97185f236",
        "e79c75dc6bbaf0bf8567b0474862c79bb73f867fc6bb6d2bc1577712a492b654755dbd7f1cd78b4b139b7d7a3ec1fee6",
        "f1bfc3b69cdbebdfcfb1f77c0fc67c10f85e12c4d6b661c9534fdf7c5797b3d97b3db97adbf9b5b9e69a27813eefee7f",
        "4aeff44f027ddfdcfe95d03eafe03f0c6a32693ae6b0b6d7706df32336d33eddca1872a847420f5aedbc0de28f86fe27",
        "d6ed7c3ba1ebeb75a8ddeff261fb24e9bb6a176f999028c2ab1e4f6afd8f0581cc5515887427c96e6e6e495ad6bdef6b",
        "5adadf6b1f7fc2de246129d48d29578a93695b995efb5ad7bdefd0ffd0d5d13c09f77f73fa577fa27813eefee7f4a28a",
        "f2303525a1fc8bc279b62bddf78f18f8b1fb36fc5ff14fc44d5757f09f838dee9b702dfc8985f5b45bb6c11ab7caf22b",
        "0c3061c8ed5bdfb3f7ecd3f193c0df16b40f16f8d7c16d61a2d91bafb45c7f685a4a417b5951004494b312eca381c672",
        "700120a2bf46e23f15b3ac9783f151c353a5fb9a128c5b8c9fc30b26fdf5afe17e87f45f09d158dc5d1ab51bba927a77",
        "4ee7ffd9",
    );

    const JPEG_SOLID: &str = concat!(
        "ffd8ffe000104a46494600010100000100010000ffdb0043000201010101010201010102020202020403020202020504",
        "040304060506060605060606070908060709070606080b08090a0a0a0a0a06080b0c0b0a0c090a0a0affdb0043010202",
        "02020202050303050a0706070a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
        "0a0a0a0a0a0a0a0a0a0a0a0a0a0affc00011080010001003012200021101031101ffc4001f0000010501010101010100",
        "000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d010203000411051221",
        "31410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a",
        "434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a9293949596979899",
        "9aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1",
        "f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100",
        "020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f015",
        "6272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a63646566676869",
        "6a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4",
        "c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00cf",
        "a28a2bf95cfed83fffd9",
    );

    fn find_marker(data: &[u8], marker: u8) -> usize {
        data.windows(2).position(|w| w == [0xFF, marker]).unwrap()
    }
    #[test]
    fn proof44_jpeg_strictness() {
        let base = unhex(JPEG_420);
        assert!(decode_jpeg(&base).is_ok());
        // Missing EOI: entropy padding must not false-ready a truncation.
        assert!(decode_jpeg(&base[..base.len() - 2]).is_err(), "missing EOI");
        // Garbage appended after EOI (polyglot tail).
        let mut tail = base.clone();
        tail.extend_from_slice(b"PK\x03\x04junk");
        assert!(decode_jpeg(&tail).is_err(), "trailing garbage");
        // Duplicate component id in SOF.
        let mut dup = base.clone();
        let sof = find_marker(&dup, 0xC0);
        dup[sof + 4 + 6 + 3] = dup[sof + 4 + 6];
        assert!(decode_jpeg(&dup).is_err(), "duplicate component id");
        // SOF segment with a trailing extra byte.
        // (length bump would shift parsing; instead SOS exactness below)
        // Duplicate scan component + baseline Ss != 0.
        let sos = find_marker(&base, 0xDA);
        let mut dup_scan = base.clone();
        dup_scan[sos + 4 + 3] = dup_scan[sos + 4 + 1];
        assert!(decode_jpeg(&dup_scan).is_err(), "duplicate scan component");
        let ns = base[sos + 4] as usize;
        let mut bad_ss = base.clone();
        bad_ss[sos + 4 + 1 + 2 * ns] = 1;
        assert!(decode_jpeg(&bad_ss).is_err(), "baseline Ss=1");
        let mut bad_se = base.clone();
        bad_se[sos + 4 + 2 + 2 * ns] = 62;
        assert!(decode_jpeg(&bad_se).is_err(), "baseline Se=62");
        // Zero quantizer value.
        let mut zero_q = base.clone();
        let dqt = find_marker(&zero_q, 0xDB);
        zero_q[dqt + 4 + 1] = 0;
        assert!(decode_jpeg(&zero_q).is_err(), "zero quantizer");
        // DRI with wrong segment length inserted after SOI.
        let mut dri = base[..2].to_vec();
        dri.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x03, 0x00]);
        dri.extend_from_slice(&base[2..]);
        assert!(decode_jpeg(&dri).is_err(), "DRI length 3");
        // Adobe APP14 with unknown transform.
        let mut adobe = base[..2].to_vec();
        adobe.extend_from_slice(&[0xFF, 0xEE, 0x00, 0x0E]);
        adobe.extend_from_slice(b"Adobe\x00\x64\x00\x00\x00\x00\x03");
        adobe.extend_from_slice(&base[2..]);
        assert!(decode_jpeg(&adobe).is_err(), "Adobe transform 3");
        // A component no DC scan covered must not render as
        // zero-coefficient gray.
        let comp = |scanned: bool| Component {
            id: 1,
            h: 1,
            v: 1,
            tq: 0,
            dc_table: 0,
            ac_table: 0,
            width: 8,
            height: 8,
            blocks_x: 1,
            blocks_y: 1,
            coeffs: vec![[0; 64]],
            dc_pred: 0,
            scanned,
            coeff_al: [-1; 64],
        };
        let frame = Frame {
            width: 8,
            height: 8,
            progressive: true,
            components: vec![comp(true), comp(false)],
            hmax: 1,
            vmax: 1,
        };
        assert!(ensure_all_scanned(&frame).is_err(), "unscanned component");
    }

    #[test]
    fn proof87_jpeg_hostile_false_ready() {
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check {
            ($cond:expr, $msg:expr) => {
                if !($cond) {
                    fails.push(format!($msg));
                }
            };
        }
        let base = unhex(JPEG_420);
        assert!(decode_jpeg(&base).is_ok());
        // Stray bytes / stray RST / reserved marker / DNL between segments
        // must not be skipped over to find a later valid marker.
        let mut stray = base[..2].to_vec();
        stray.extend_from_slice(b"GARBAGE");
        stray.extend_from_slice(&base[2..]);
        check!(decode_jpeg(&stray).is_err(), "stray bytes between segments");
        for marker in [0xD0u8, 0x01] {
            let mut v = base[..2].to_vec();
            v.extend_from_slice(&[0xFF, marker]);
            v.extend_from_slice(&base[2..]);
            check!(
                decode_jpeg(&v).is_err(),
                "stray standalone marker {marker:#x}"
            );
        }
        for seg in [
            vec![0xFF, 0x02, 0x00, 0x02],             // reserved marker
            vec![0xFF, 0xDC, 0x00, 0x04, 0x00, 0x18], // DNL, height already in SOF
            vec![0xFF, 0xDB, 0x00, 0x02],             // empty DQT
            vec![0xFF, 0xC4, 0x00, 0x02],             // empty DHT
        ] {
            let mut v = base[..2].to_vec();
            v.extend_from_slice(&seg);
            v.extend_from_slice(&base[2..]);
            check!(decode_jpeg(&v).is_err(), "incoherent segment {seg:02x?}");
        }
        // Garbage between the end of entropy data and EOI.
        let mut tail = base[..base.len() - 2].to_vec();
        tail.extend_from_slice(b"XYZ");
        tail.extend_from_slice(&base[base.len() - 2..]);
        check!(decode_jpeg(&tail).is_err(), "garbage before EOI");
        // Entropy truncated after a progressive DC code, EOI
        // present: the category bit comes from all-ones padding
        // past the marker, which must not complete the block.
        let mut trunc: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        trunc.extend_from_slice(&[1u8; 64]);
        trunc.extend_from_slice(&[
            0xFF, 0xC2, 0x00, 0x0B, 8, 0, 8, 0, 8, 1, 1, 0x11, 0, // SOF2 8x8 gray
            0xFF, 0xC4, 0x00, 0x14, 0x00, // DHT DC
            0, 0, 0, 0, 0, 0, 0, 1, // one len-8 code: 00000000
            0, 0, 0, 0, 0, 0, 0, 0, 1, // symbol: category 1
            0xFF, 0xDA, 0x00, 0x08, 1, 1, 0x00, 0, 0, 0,    // SOS, DC scan
            0x00, // DC code byte; category bit is missing
            0xFF, 0xD9,
        ]);
        check!(
            decode_jpeg(&trunc).is_err(),
            "entropy padding completes scan"
        );
        // Duplicate baseline scan re-decodes the same components.
        let sos = find_marker(&base, 0xDA);
        let mut dup = base[..base.len() - 2].to_vec();
        dup.extend_from_slice(&base[sos..base.len() - 2]);
        dup.extend_from_slice(&[0xFF, 0xD9]);
        check!(decode_jpeg(&dup).is_err(), "duplicate baseline scan");
        // DQT after the scan would retroactively requantize coefficients.
        let dqt = find_marker(&base, 0xDB);
        let dqt_len = u16::from_be_bytes([base[dqt + 2], base[dqt + 3]]) as usize;
        let mut late = base[..base.len() - 2].to_vec();
        late.extend_from_slice(&base[dqt..dqt + 2 + dqt_len]);
        late.extend_from_slice(&[0xFF, 0xD9]);
        check!(decode_jpeg(&late).is_err(), "DQT after scan");
        // Duplicate progressive DC initial scan.
        let prog = unhex(JPEG_PROG);
        let sos = find_marker(&prog, 0xDA);
        let next = prog[sos + 2..]
            .windows(2)
            .position(|w| w == [0xFF, 0xC4])
            .map(|i| sos + 2 + i)
            .unwrap();
        let mut dup = prog[..next].to_vec();
        dup.extend_from_slice(&prog[sos..next]);
        dup.extend_from_slice(&prog[next..]);
        check!(decode_jpeg(&dup).is_err(), "duplicate progressive DC scan");
        // Reversed component ids: colour order is not YCbCr any more.
        let mut ids = base.clone();
        let sof = find_marker(&ids, 0xC0);
        ids[sof + 10] = 3;
        ids[sof + 16] = 1;
        let sos = find_marker(&ids, 0xDA);
        ids[sos + 5] = 3;
        ids[sos + 9] = 1;
        check!(decode_jpeg(&ids).is_err(), "reversed component ids");
        // Huffman table: empty, and all-ones codeword.
        check!(
            HuffTable::new(&[0; 16], Vec::new()).is_err(),
            "empty Huffman"
        );
        let mut counts = [0u8; 16];
        counts[0] = 2;
        check!(
            HuffTable::new(&counts, vec![0, 1]).is_err(),
            "all-ones code"
        );
        // DC category 12 / AC size 11 exceed 8-bit coefficient ranges;
        // ZRL run past coefficient 63 is an overrun, not end of block.
        let table = |sym: u8| {
            let mut c = [0u8; 16];
            c[0] = 1;
            HuffTable::new(&c, vec![sym]).unwrap()
        };
        for (dc_sym, ac_sym, label) in [(12u8, 0u8, "DC category 12"), (0, 0xF0, "ZRL overrun")] {
            let dc = [Some(table(dc_sym)), None, None, None];
            let ac = [Some(table(ac_sym)), None, None, None];
            let data = [0u8; 32];
            let mut br = BitReader::new(&data, 0);
            let mut block = [0i32; 64];
            let mut pred = 0i32;
            let mut eobrun = 0usize;
            check!(
                decode_coeffs(
                    &mut block,
                    &mut pred,
                    &dc,
                    &ac,
                    0,
                    0,
                    &mut br,
                    false,
                    0,
                    63,
                    0,
                    0,
                    &mut eobrun
                )
                .is_err(),
                "{label}"
            );
        }
        {
            // AC size 11 followed by a real EOB.
            let mut c = [0u8; 16];
            c[1] = 2;
            let ac = [
                Some(HuffTable::new(&c, vec![0x0B, 0x00]).unwrap()),
                None,
                None,
                None,
            ];
            let dc = [Some(table(0)), None, None, None];
            let data = [0u8, 0x01];
            let mut br = BitReader::new(&data, 0);
            let mut block = [0i32; 64];
            let mut pred = 0i32;
            let mut eobrun = 0usize;
            check!(
                decode_coeffs(
                    &mut block,
                    &mut pred,
                    &dc,
                    &ac,
                    0,
                    0,
                    &mut br,
                    false,
                    0,
                    63,
                    0,
                    0,
                    &mut eobrun
                )
                .is_err(),
                "AC size 11"
            );
        }
        // SOF alone must not allocate unbounded coefficient planes:
        // 4096x4096, four 4x4-sampled components.
        let mut dec = Decoder {
            quant: [None, None, None, None],
            dc_tables: [None, None, None, None],
            ac_tables: [None, None, None, None],
            restart_interval: 0,
            adobe_transform: None,
            frame: None,
            scans_done: 0,
            seen_jfif: false,
            seen_jfxx: false,
            seen_exif: false,
            seen_xmp: false,
            seen_xmp_ext: false,
            icc_total: None,
            icc_seen: Vec::new(),
        };
        let mut seg = vec![8u8, 0x10, 0x00, 0x10, 0x00, 4];
        for id in 1..=4u8 {
            seg.extend_from_slice(&[id, 0x44, 0]);
        }
        check!(dec.parse_sof(&seg, false).is_err(), "coefficient plane cap");
        assert!(fails.is_empty(), "proof87 failures: {fails:?}");
    }

    #[test]
    fn proof91_jpeg_appn_identity_coherence() {
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check {
            ($cond:expr, $msg:expr) => {
                if !($cond) {
                    fails.push(format!($msg));
                }
            };
        }
        fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0xFF, marker];
            out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        let base = unhex(JPEG_420);
        assert!(decode_jpeg(&base).is_ok());
        let insert_after_soi = |extra: &[u8]| {
            let mut v = base[..2].to_vec();
            v.extend_from_slice(extra);
            v.extend_from_slice(&base[2..]);
            v
        };
        let insert_after_app0 = |extra: &[u8]| {
            // SOI + APP0 (18 bytes total in the fixture).
            let mut v = base[..20].to_vec();
            v.extend_from_slice(extra);
            v.extend_from_slice(&base[20..]);
            v
        };
        // Duplicate JFIF APP0: two identities for one image.
        check!(
            decode_jpeg(&insert_after_soi(&base[2..20])).is_err(),
            "duplicate JFIF APP0"
        );
        // JFIF must be the first segment after SOI.
        check!(
            decode_jpeg(&insert_after_soi(&seg(0xFE, b"comment"))).is_err(),
            "JFIF not first segment"
        );
        // JFIF field incoherence: thumbnail geometry, units,
        // version, zero density with stated units.
        for (at, val, label) in [
            (18usize, 1u8, "JFIF thumbnail width without thumbnail bytes"),
            (13, 3, "JFIF density units 3"),
            (11, 2, "JFIF major version 2"),
        ] {
            let mut v = base.clone();
            v[at] = val;
            check!(decode_jpeg(&v).is_err(), "{label}");
        }
        let mut v = base.clone();
        v[13] = 1; // units: dots per inch
        v[14] = 0;
        v[15] = 0; // x density 0
        check!(decode_jpeg(&v).is_err(), "JFIF zero x density");
        // Exif: one coherent block is fine; duplicates, a bad
        // TIFF header, or a block after the scan are not.
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend_from_slice(b"II*\0\x08\0\0\0\0\0\0\0\0\0");
        check!(
            decode_jpeg(&insert_after_app0(&seg(0xE1, &exif))).is_ok(),
            "single coherent Exif"
        );
        let mut two = seg(0xE1, &exif);
        two.extend_from_slice(&seg(0xE1, &exif));
        check!(
            decode_jpeg(&insert_after_app0(&two)).is_err(),
            "duplicate Exif APP1"
        );
        let mut bad_tiff = exif.clone();
        bad_tiff[8] = 0x2B; // TIFF magic 43, not 42
        check!(
            decode_jpeg(&insert_after_app0(&seg(0xE1, &bad_tiff))).is_err(),
            "Exif bad TIFF magic"
        );
        let mut late = base[..base.len() - 2].to_vec();
        late.extend_from_slice(&seg(0xE1, &exif));
        late.extend_from_slice(&base[base.len() - 2..]);
        check!(decode_jpeg(&late).is_err(), "Exif after scan");
        // XMP: duplicate main packet refused.
        let xmp = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>";
        check!(
            decode_jpeg(&insert_after_app0(&seg(0xE1, xmp))).is_ok(),
            "single XMP"
        );
        let mut two_xmp = seg(0xE1, xmp);
        two_xmp.extend_from_slice(&seg(0xE1, xmp));
        check!(
            decode_jpeg(&insert_after_app0(&two_xmp)).is_err(),
            "duplicate XMP APP1"
        );
        // ICC_PROFILE chunks: sequence/total coherence and
        // completeness at EOI.
        let icc = |seq: u8, total: u8| {
            let mut p = b"ICC_PROFILE\0".to_vec();
            p.extend_from_slice(&[seq, total]);
            p.extend_from_slice(b"profile-bytes");
            seg(0xE2, &p)
        };
        check!(
            decode_jpeg(&insert_after_app0(&icc(1, 1))).is_ok(),
            "single ICC chunk"
        );
        let mut icc_two = icc(1, 2);
        icc_two.extend_from_slice(&icc(2, 2));
        check!(
            decode_jpeg(&insert_after_app0(&icc_two)).is_ok(),
            "complete ICC pair"
        );
        for (extra, label) in [
            (icc(1, 2), "ICC incomplete at EOI"),
            (icc(0, 1), "ICC sequence 0"),
            (icc(2, 1), "ICC sequence over total"),
            (icc(1, 0), "ICC total 0"),
        ] {
            check!(decode_jpeg(&insert_after_app0(&extra)).is_err(), "{label}");
        }
        let mut icc_dup = icc(1, 2);
        icc_dup.extend_from_slice(&icc(1, 2));
        check!(
            decode_jpeg(&insert_after_app0(&icc_dup)).is_err(),
            "ICC duplicate sequence"
        );
        let mut icc_mismatch = icc(1, 2);
        icc_mismatch.extend_from_slice(&icc(2, 3));
        check!(
            decode_jpeg(&insert_after_app0(&icc_mismatch)).is_err(),
            "ICC total mismatch"
        );
        // Duplicate Adobe APP14, even agreeing, is two
        // transform identities.
        let adobe = seg(0xEE, b"Adobe\0\x64\0\0\0\0\x01");
        let mut two_adobe = adobe.clone();
        two_adobe.extend_from_slice(&adobe);
        check!(
            decode_jpeg(&insert_after_app0(&two_adobe)).is_err(),
            "duplicate Adobe APP14"
        );
        assert!(fails.is_empty(), "proof91 failures: {fails:?}");
    }
}
