//! Interchange codecs + metadata depth (Paint Leap-7).
//!
//! The crate already exports PNG (shared suite-ui encoder) and
//! BMP, and imports through the engine decoder. What was
//! missing is the long tail paint tools are expected to speak
//! without a decoder dependency, plus any way to *inspect*
//! metadata in files the user already has:
//!
//! - **QOI** ([`encode_qoi`]/[`decode_qoi`]): the Quite OK
//!   Image format, full spec (index/diff/luma/run/RGB/RGBA
//!   ops), alpha-aware, with hostile-header guards.
//! - **TGA** ([`encode_tga`]/[`decode_tga`]): uncompressed
//!   and RLE true-colour (24/32bpp) and greyscale (8bpp),
//!   all four origin corners, colour-mapped files refused
//!   with a clear error rather than mis-decoded.
//! - **Netpbm** ([`encode_ppm`]/[`decode_netpbm`]): P6/P5
//!   binary and P3/P2 ASCII, P4/P1 bitmaps on decode,
//!   comments, 16-bit maxval scaling, `#` comment handling
//!   and whitespace rules per spec.
//! - **PNG metadata** ([`parse_png_metadata`]): chunk walk
//!   with CRC verification, `tEXt`/`iTXt` (uncompressed)
//!   text, `pHYs` physical dimensions -> DPI, `gAMA`,
//!   `cHRM`, `sRGB` rendering intent, `tIME`, `iCCP`
//!   profile name presence, `eXIf` presence/size. No image
//!   data is decoded; this is an inspector.
//! - **Format sniffing** ([`sniff_format`]) by magic bytes
//!   for the formats above plus PNG/BMP/JPEG/GIF/WebP, and a
//!   unified [`decode_interchange`] dispatch for the three
//!   decoders implemented here.
//!
//! Hostile-input rules throughout (matching `imaging` /
//! `pro_tools`): input byte length is capped before parsing,
//! dimensions are checked in `u64` against
//! [`MAX_CANVAS_DIM`] and a pixel-count cap before any
//! allocation, every read is bounds-checked, RLE/run lengths
//! can never write past the pixel buffer, and text metadata
//! is capped in count and per-entry length with control
//! characters stripped. Nothing here panics on hostile
//! input; failures are `Err(String)` with a stable message.

use crate::canvas::{Canvas, MAX_CANVAS_DIM};
use crate::imaging::is_consistent_canvas;

/// Largest input one decoder/inspector will look at. A
/// 8192x8192 RGBA QOI/TGA worst case is ~256 MiB raw, but
/// interchange files that large are not paint documents;
/// 64 MiB keeps a hostile file from forcing huge scans.
pub const MAX_CODEC_BYTES: usize = 64 * 1024 * 1024;
/// Largest pixel count one decode will allocate
/// (4096x4096), matching the resample cap in `imaging`.
pub const MAX_CODEC_PIXELS: u64 = 16_777_216;
/// Most text entries retained from PNG metadata.
pub const MAX_PNG_TEXT_ENTRIES: usize = 64;
/// Longest retained PNG text key/value (chars, after
/// sanitising); longer values are truncated, not refused,
/// because the rest of the metadata is still useful.
pub const MAX_PNG_TEXT_CHARS: usize = 1024;
/// Most PNG chunks walked before the inspector stops
/// (a real PNG has dozens; thousands is a hostile file).
pub const MAX_PNG_CHUNKS: usize = 4096;

fn check_canvas(canvas: &Canvas) -> Result<(), String> {
    if !is_consistent_canvas(canvas) {
        return Err("canvas dimensions do not match its pixel buffer".into());
    }
    // Encoders must not emit files their own decoders
    // refuse: check_dims caps decoded images at
    // MAX_CODEC_PIXELS, so encoding past it is a
    // false-ready success (proof round 7).
    if canvas.pixels.len() as u64 > MAX_CODEC_PIXELS {
        return Err(format!(
            "canvas of {} pixels exceeds the {MAX_CODEC_PIXELS}-pixel codec cap",
            canvas.pixels.len()
        ));
    }
    Ok(())
}

fn check_dims(width: u32, height: u32) -> Result<usize, String> {
    if width == 0 || height == 0 {
        return Err("image has a zero dimension".into());
    }
    if width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
        return Err(format!(
            "image dimension {width}x{height} exceeds the {MAX_CANVAS_DIM}px canvas cap"
        ));
    }
    let pixels = width as u64 * height as u64;
    if pixels > MAX_CODEC_PIXELS {
        return Err(format!(
            "image {width}x{height} exceeds the {MAX_CODEC_PIXELS}-pixel decode cap"
        ));
    }
    Ok(pixels as usize)
}

fn check_input(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_CODEC_BYTES {
        return Err(format!(
            "input of {} bytes exceeds the {MAX_CODEC_BYTES}-byte codec cap",
            bytes.len()
        ));
    }
    Ok(())
}

fn argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}

/// Alpha-0 stored RGB is invisible, not a colour: every
/// codec boundary canonicalises it to transparent black
/// (proof round 14, as PPM/PGM already composited it away).
fn canonical_px(px: u32) -> u32 {
    if px >> 24 == 0 {
        0
    } else {
        px
    }
}

fn channels(px: u32) -> (u8, u8, u8, u8) {
    (
        (px >> 24) as u8,
        (px >> 16) as u8,
        (px >> 8) as u8,
        px as u8,
    )
}

/// Image formats recognisable by magic bytes. Sniffing is
/// identification only: JPEG/GIF/WebP still go through the
/// engine decoder (`canvas::decode_to_canvas`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Bmp,
    Qoi,
    Tga,
    Netpbm,
    Jpeg,
    Gif,
    WebP,
    Unknown,
}

impl ImageFormat {
    pub fn label(self) -> &'static str {
        match self {
            ImageFormat::Png => "png",
            ImageFormat::Bmp => "bmp",
            ImageFormat::Qoi => "qoi",
            ImageFormat::Tga => "tga",
            ImageFormat::Netpbm => "netpbm",
            ImageFormat::Jpeg => "jpeg",
            ImageFormat::Gif => "gif",
            ImageFormat::WebP => "webp",
            ImageFormat::Unknown => "unknown",
        }
    }
    /// Whether [`decode_interchange`] can decode it here.
    pub fn decodable_here(self) -> bool {
        matches!(
            self,
            ImageFormat::Qoi | ImageFormat::Tga | ImageFormat::Netpbm
        )
    }
}

/// Identify a file by magic bytes. TGA has no magic, so it is
/// recognised structurally (plausible header + exact length
/// for uncompressed data, or a footer signature); a random
/// buffer is `Unknown`, never guessed as TGA.
pub fn sniff_format(bytes: &[u8]) -> ImageFormat {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ImageFormat::Png;
    }
    if bytes.starts_with(b"qoif") {
        return ImageFormat::Qoi;
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return ImageFormat::Jpeg;
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return ImageFormat::Gif;
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return ImageFormat::WebP;
    }
    if bytes.len() >= 3
        && bytes[0] == b'P'
        && (b'1'..=b'6').contains(&bytes[1])
        // A comment may follow the magic directly
        // (`P6# comment`); decode_netpbm accepts it, so
        // sniffing must agree (proof round 10).
        && (bytes[2].is_ascii_whitespace() || bytes[2] == b'#')
    {
        return ImageFormat::Netpbm;
    }
    if bytes.starts_with(b"BM") && bytes.len() >= 14 {
        // BMP: reserved bytes must be zero and the data
        // offset must lie inside the file.
        let offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
        if bytes[6..10] == [0, 0, 0, 0] && offset >= 14 && offset <= bytes.len() {
            return ImageFormat::Bmp;
        }
    }
    if looks_like_tga(bytes) {
        return ImageFormat::Tga;
    }
    ImageFormat::Unknown
}

fn looks_like_tga(bytes: &[u8]) -> bool {
    if bytes.len() < 18 {
        return false;
    }
    // A TGA 2.0 footer signature alone does not make a
    // TGA (proof round 14): the header must also be one
    // the decoder accepts, or sniffing and decoding
    // disagree about the same bytes.
    let has_footer = is_tga_footer(&bytes[bytes.len().saturating_sub(26)..]) && bytes.len() >= 26;
    let id_len = bytes[0] as usize;
    let cmap_type = bytes[1];
    let image_type = bytes[2];
    if cmap_type > 1 || !matches!(image_type, 1 | 2 | 3 | 9 | 10 | 11) {
        return false;
    }
    let width = u16::from_le_bytes([bytes[12], bytes[13]]) as usize;
    let height = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
    let bpp = bytes[16] as usize;
    if width == 0 || height == 0 || !matches!(bpp, 8 | 16 | 24 | 32) {
        return false;
    }
    if matches!(image_type, 2 | 10) && !matches!(bpp, 24 | 32) {
        return false;
    }
    if matches!(image_type, 3 | 11) && bpp != 8 {
        return false;
    }
    // Descriptor/cmap-spec agreement, as decode_tga checks:
    // a 24bpp file claiming 8 alpha bits is refused there,
    // so it must not sniff as TGA here.
    let descriptor = bytes[17];
    let want_alpha_bits = if bpp == 32 { 8 } else { 0 };
    if descriptor & 0x0f != want_alpha_bits || descriptor & 0xc0 != 0 {
        return false;
    }
    if cmap_type == 0 && bytes[3..8].iter().any(|&b| b != 0) {
        return false;
    }
    if cmap_type == 1 {
        // Colour-mapped: header plausibility plus footer is
        // the evidence available without walking the map.
        return has_footer;
    }
    // Uncompressed: exact length (plus optional footer) is
    // strong evidence.
    if matches!(image_type, 2 | 3) {
        let want = 18usize
            .checked_add(id_len)
            .and_then(|n| n.checked_add(width.checked_mul(height)?.checked_mul(bpp / 8)?));
        return want == Some(bytes.len()) || (has_footer && want == Some(bytes.len() - 26));
    }
    // RLE without a footer (proof round 10): walk the
    // packet stream exactly as decode_tga validates it —
    // header fields the decoder refuses, packets summing
    // to the declared pixel count, no trailing junk — so
    // sniffing and decoding agree instead of the decoder
    // accepting a file sniffing calls Unknown.
    if matches!(image_type, 10 | 11) && cmap_type == 0 {
        let bytes_per_px = bpp / 8;
        let descriptor = bytes[17];
        let want_alpha_bits = if bpp == 32 { 8 } else { 0 };
        if descriptor & 0x0f != want_alpha_bits
            || descriptor & 0xc0 != 0
            || bytes[3..8].iter().any(|&b| b != 0)
        {
            return false;
        }
        let Some(count) = width.checked_mul(height) else {
            return false;
        };
        let Some(mut i) = 18usize.checked_add(id_len).filter(|&s| s <= bytes.len()) else {
            return false;
        };
        let mut produced = 0usize;
        while produced < count {
            let Some(&packet) = bytes.get(i) else {
                return false;
            };
            i += 1;
            let n = (packet & 0x7f) as usize + 1;
            if produced + n > count {
                return false;
            }
            let want = if packet & 0x80 != 0 {
                bytes_per_px
            } else {
                n * bytes_per_px
            };
            if i.checked_add(want).map_or(true, |end| end > bytes.len()) {
                return false;
            }
            i += want;
            produced += n;
        }
        let trailing = &bytes[i..];
        return trailing.is_empty() || is_tga_footer(trailing);
    }
    false
}

/// Decode QOI/TGA/Netpbm by sniffing; other formats get a
/// clear "use the engine decoder" error naming the format.
pub fn decode_interchange(bytes: &[u8]) -> Result<Canvas, String> {
    check_input(bytes)?;
    match sniff_format(bytes) {
        ImageFormat::Qoi => decode_qoi(bytes),
        ImageFormat::Tga => decode_tga(bytes),
        ImageFormat::Netpbm => decode_netpbm(bytes),
        other => Err(format!(
            "{} input is not decoded by the interchange codecs; use the engine decoder",
            other.label()
        )),
    }
}

// ---------------------------------------------------------------- QOI

const QOI_MAGIC: &[u8; 4] = b"qoif";
const QOI_END: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 1];

fn qoi_hash(r: u8, g: u8, b: u8, a: u8) -> usize {
    (r as usize * 3 + g as usize * 5 + b as usize * 7 + a as usize * 11) % 64
}

/// Encode as QOI. Channels byte is 4 when any pixel is not
/// fully opaque, else 3; colours space byte is 0 (sRGB).
pub fn encode_qoi(canvas: &Canvas) -> Result<Vec<u8>, String> {
    check_canvas(canvas)?;
    let has_alpha = canvas
        .pixels
        .iter()
        .any(|&px| canonical_px(px) >> 24 != 0xff);
    let mut out = Vec::with_capacity(canvas.pixels.len() / 2 + 22);
    out.extend_from_slice(QOI_MAGIC);
    out.extend_from_slice(&canvas.width.to_be_bytes());
    out.extend_from_slice(&canvas.height.to_be_bytes());
    out.push(if has_alpha { 4 } else { 3 });
    out.push(0);
    let mut index = [0u32; 64];
    let mut prev = argb(0xff, 0, 0, 0);
    let mut run: u32 = 0;
    let n = canvas.pixels.len();
    for (i, &raw_px) in canvas.pixels.iter().enumerate() {
        let px = canonical_px(raw_px);
        if px == prev {
            run += 1;
            if run == 62 || i + 1 == n {
                out.push(0xc0 | (run as u8 - 1));
                run = 0;
            }
            continue;
        }
        if run > 0 {
            out.push(0xc0 | (run as u8 - 1));
            run = 0;
        }
        let (a, r, g, b) = channels(px);
        let slot = qoi_hash(r, g, b, a);
        if index[slot] == px {
            out.push(slot as u8);
        } else {
            index[slot] = px;
            let (pa, pr, pg, pb) = channels(prev);
            if a == pa {
                let dr = r.wrapping_sub(pr) as i8;
                let dg = g.wrapping_sub(pg) as i8;
                let db = b.wrapping_sub(pb) as i8;
                let dr_dg = dr.wrapping_sub(dg);
                let db_dg = db.wrapping_sub(dg);
                if (-2..=1).contains(&dr) && (-2..=1).contains(&dg) && (-2..=1).contains(&db) {
                    out.push(
                        0x40 | (((dr + 2) as u8) << 4) | (((dg + 2) as u8) << 2) | ((db + 2) as u8),
                    );
                } else if (-32..=31).contains(&dg)
                    && (-8..=7).contains(&dr_dg)
                    && (-8..=7).contains(&db_dg)
                {
                    out.push(0x80 | (dg + 32) as u8);
                    out.push((((dr_dg + 8) as u8) << 4) | ((db_dg + 8) as u8));
                } else {
                    out.push(0xfe);
                    out.extend_from_slice(&[r, g, b]);
                }
            } else {
                out.push(0xff);
                out.extend_from_slice(&[r, g, b, a]);
            }
        }
        prev = px;
    }
    out.extend_from_slice(&QOI_END);
    Ok(out)
}

/// Decode QOI. The end marker is required (truncated files
/// are refused, not padded), run lengths cannot overrun the
/// declared pixel count, and trailing bytes after the end
/// marker are refused so concatenated junk is not silent.
pub fn decode_qoi(bytes: &[u8]) -> Result<Canvas, String> {
    check_input(bytes)?;
    if bytes.len() < 14 + 8 || &bytes[0..4] != QOI_MAGIC {
        return Err("not a QOI file (bad magic or truncated header)".into());
    }
    let width = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let height = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let channels_byte = bytes[12];
    if channels_byte != 3 && channels_byte != 4 {
        return Err(format!("QOI channels byte {channels_byte} is not 3 or 4"));
    }
    if bytes[13] > 1 {
        return Err(format!("QOI colorspace byte {} is not 0 or 1", bytes[13]));
    }
    if bytes[13] == 1 {
        // Linear colourscape: the canvas is sRGB, so
        // decoding would silently misrender every pixel
        // (proof24), like colour-mapped TGA refusal.
        return Err("QOI linear colorspace is not supported".into());
    }
    let count = check_dims(width, height)?;
    if !bytes.ends_with(&QOI_END) {
        return Err("QOI stream is missing its end marker (truncated?)".into());
    }
    let body = &bytes[14..bytes.len() - 8];
    // Reserve only what the body could produce (a run op
    // yields at most 62 pixels per byte): a tiny file
    // claiming the pixel cap must not force a 64 MiB
    // reservation before a single op is read.
    let mut pixels = Vec::with_capacity(count.min(body.len().saturating_mul(62) + 1));
    let mut index = [0u32; 64];
    let mut px = argb(0xff, 0, 0, 0);
    let mut i = 0usize;
    while pixels.len() < count {
        let Some(&tag) = body.get(i) else {
            return Err("QOI stream ended before all pixels were decoded".into());
        };
        i += 1;
        if tag == 0xfe {
            let rgb = body.get(i..i + 3).ok_or("QOI RGB op is truncated")?;
            px = argb((px >> 24) as u8, rgb[0], rgb[1], rgb[2]);
            i += 3;
            index[qoi_hash(rgb[0], rgb[1], rgb[2], (px >> 24) as u8)] = px;
            pixels.push(px);
        } else if tag == 0xff {
            let rgba = body.get(i..i + 4).ok_or("QOI RGBA op is truncated")?;
            px = argb(rgba[3], rgba[0], rgba[1], rgba[2]);
            i += 4;
            index[qoi_hash(rgba[0], rgba[1], rgba[2], rgba[3])] = px;
            pixels.push(px);
        } else if tag & 0xc0 == 0x00 {
            px = index[tag as usize];
            pixels.push(px);
        } else if tag & 0xc0 == 0x40 {
            let (a, r, g, b) = channels(px);
            let dr = ((tag >> 4) & 0x03) as i8 - 2;
            let dg = ((tag >> 2) & 0x03) as i8 - 2;
            let db = (tag & 0x03) as i8 - 2;
            px = argb(
                a,
                r.wrapping_add(dr as u8),
                g.wrapping_add(dg as u8),
                b.wrapping_add(db as u8),
            );
            let (_, r, g, b) = channels(px);
            index[qoi_hash(r, g, b, a)] = px;
            pixels.push(px);
        } else if tag & 0xc0 == 0x80 {
            let second = *body.get(i).ok_or("QOI luma op is truncated")?;
            i += 1;
            let dg = (tag & 0x3f) as i8 - 32;
            let dr = dg + ((second >> 4) as i8 - 8);
            let db = dg + ((second & 0x0f) as i8 - 8);
            let (a, r, g, b) = channels(px);
            px = argb(
                a,
                r.wrapping_add(dr as u8),
                g.wrapping_add(dg as u8),
                b.wrapping_add(db as u8),
            );
            let (_, r, g, b) = channels(px);
            index[qoi_hash(r, g, b, a)] = px;
            pixels.push(px);
        } else {
            // Run: 1..=62 repeats of the previous pixel.
            let run = (tag & 0x3f) as usize + 1;
            if pixels.len() + run > count {
                return Err("QOI run overruns the declared pixel count".into());
            }
            for _ in 0..run {
                pixels.push(px);
            }
        }
    }
    if i != body.len() {
        return Err("QOI stream has trailing ops after the last pixel".into());
    }
    // A 3-channel stream promises opaque pixels; an RGBA op
    // (or an index entry it seeded) smuggling alpha into it
    // is a self-contradictory file, not a 4-channel one.
    if channels_byte == 3 && pixels.iter().any(|px| px >> 24 != 0xff) {
        return Err("QOI 3-channel stream contains non-opaque pixels".into());
    }
    for px in &mut pixels {
        *px = canonical_px(*px);
    }
    Canvas::from_pixels(width, height, pixels)
        .ok_or_else(|| "decoded QOI geometry is inconsistent".into())
}

// ---------------------------------------------------------------- TGA

/// Encode as uncompressed true-colour TGA (32bpp when the
/// canvas has alpha, else 24bpp), top-left origin.
pub fn encode_tga(canvas: &Canvas) -> Result<Vec<u8>, String> {
    check_canvas(canvas)?;
    if canvas.width > u16::MAX as u32 || canvas.height > u16::MAX as u32 {
        return Err("canvas exceeds TGA's 16-bit dimension fields".into());
    }
    let has_alpha = canvas
        .pixels
        .iter()
        .any(|&px| canonical_px(px) >> 24 != 0xff);
    let bpp: u8 = if has_alpha { 32 } else { 24 };
    let mut out = Vec::with_capacity(18 + canvas.pixels.len() * (bpp as usize / 8));
    out.extend_from_slice(&[
        0, // id length
        0, // no colour map
        2, // uncompressed true-colour
        0, 0, 0, 0, 0, // colour map spec
        0, 0, 0, 0, // x/y origin
    ]);
    out.extend_from_slice(&(canvas.width as u16).to_le_bytes());
    out.extend_from_slice(&(canvas.height as u16).to_le_bytes());
    out.push(bpp);
    out.push(if has_alpha { 0x28 } else { 0x20 }); // top origin + alpha bits
    for &px in &canvas.pixels {
        let (a, r, g, b) = channels(canonical_px(px));
        out.extend_from_slice(&[b, g, r]);
        if has_alpha {
            out.push(a);
        }
    }
    Ok(out)
}

/// A TGA 2.0 footer is exactly 26 bytes ending in the
/// `TRUEVISION-XFILE.\0` signature; 26 arbitrary trailing
/// bytes are junk, not a footer.
fn is_tga_footer(trailing: &[u8]) -> bool {
    trailing.len() == 26 && &trailing[8..] == b"TRUEVISION-XFILE.\0"
}

/// Decode TGA types 2/3 (uncompressed) and 10/11 (RLE),
/// 24/32bpp true-colour and 8bpp greyscale, honouring all
/// four origin corners. Colour-mapped (1/9) and 16bpp
/// files are refused explicitly.
pub fn decode_tga(bytes: &[u8]) -> Result<Canvas, String> {
    check_input(bytes)?;
    if bytes.len() < 18 {
        return Err("TGA file is shorter than its 18-byte header".into());
    }
    let id_len = bytes[0] as usize;
    let cmap_type = bytes[1];
    let image_type = bytes[2];
    if cmap_type != 0 {
        return Err("colour-mapped TGA files are not supported".into());
    }
    if !matches!(image_type, 2 | 3 | 10 | 11) {
        return Err(format!("TGA image type {image_type} is not supported"));
    }
    let width = u16::from_le_bytes([bytes[12], bytes[13]]) as u32;
    let height = u16::from_le_bytes([bytes[14], bytes[15]]) as u32;
    let bpp = bytes[16];
    let descriptor = bytes[17];
    let bytes_per_px = match (image_type, bpp) {
        (2 | 10, 24) => 3usize,
        (2 | 10, 32) => 4usize,
        (3 | 11, 8) => 1usize,
        _ => {
            return Err(format!(
                "TGA type {image_type} at {bpp}bpp is not supported"
            ))
        }
    };
    // Descriptor low nibble is the alpha-bit count and bits
    // 6-7 are interleaving (unsupported): a 32bpp file
    // claiming 0 alpha bits (or a 24bpp file claiming 8)
    // would otherwise be silently reinterpreted.
    let alpha_bits = descriptor & 0x0f;
    let want_alpha_bits = if bpp == 32 { 8 } else { 0 };
    if alpha_bits != want_alpha_bits || descriptor & 0xc0 != 0 {
        return Err(format!(
            "TGA descriptor {descriptor:#04x} disagrees with {bpp}bpp"
        ));
    }
    // Colour-map spec must be zero when there is no colour
    // map; nonzero values mean fields we would silently
    // ignore. (x/y origin is placement metadata and is
    // legitimately nonzero; it does not affect pixels.)
    if bytes[3..8].iter().any(|&b| b != 0) {
        return Err("TGA colour-map spec is nonzero without a colour map".into());
    }
    let count = check_dims(width, height)?;
    let start = 18usize
        .checked_add(id_len)
        .filter(|&s| s <= bytes.len())
        .ok_or("TGA image ID overruns the file")?;
    let data = &bytes[start..];
    // As QOI: bound the reservation by the input (an RLE
    // packet yields at most 128 pixels per 2+ bytes;
    // uncompressed data is checked exactly below).
    let mut raw: Vec<u32> = Vec::with_capacity(count.min(data.len().saturating_mul(64) + 1));
    let read_px = |chunk: &[u8]| -> u32 {
        match bytes_per_px {
            1 => argb(0xff, chunk[0], chunk[0], chunk[0]),
            3 => argb(0xff, chunk[2], chunk[1], chunk[0]),
            _ => canonical_px(argb(chunk[3], chunk[2], chunk[1], chunk[0])),
        }
    };
    if matches!(image_type, 2 | 3) {
        let want = count.checked_mul(bytes_per_px).ok_or("TGA size overflow")?;
        if data.len() < want {
            return Err("TGA pixel data is truncated".into());
        }
        // A TGA 2.0 footer (26 bytes) may follow; anything
        // else trailing is refused.
        let trailing = &data[want..];
        if !trailing.is_empty() && !is_tga_footer(trailing) {
            return Err(format!(
                "TGA has {} unexpected trailing bytes",
                trailing.len()
            ));
        }
        for chunk in data[..want].chunks_exact(bytes_per_px) {
            raw.push(read_px(chunk));
        }
    } else {
        let mut i = 0usize;
        while raw.len() < count {
            let Some(&packet) = data.get(i) else {
                return Err("TGA RLE stream ended early".into());
            };
            i += 1;
            let n = (packet & 0x7f) as usize + 1;
            if raw.len() + n > count {
                return Err("TGA RLE packet overruns the declared pixel count".into());
            }
            if packet & 0x80 != 0 {
                let chunk = data
                    .get(i..i + bytes_per_px)
                    .ok_or("TGA RLE run pixel is truncated")?;
                let px = read_px(chunk);
                i += bytes_per_px;
                raw.resize(raw.len() + n, px);
            } else {
                let want = n * bytes_per_px;
                let chunk = data
                    .get(i..i + want)
                    .ok_or("TGA RLE raw packet is truncated")?;
                for c in chunk.chunks_exact(bytes_per_px) {
                    raw.push(read_px(c));
                }
                i += want;
            }
        }
        let trailing = &data[i..];
        if !trailing.is_empty() && !is_tga_footer(trailing) {
            return Err(format!(
                "TGA RLE stream has {} trailing bytes",
                trailing.len()
            ));
        }
    }
    // Origin: bit 5 = top, bit 4 = right. Normalise to
    // top-left row order.
    let top = descriptor & 0x20 != 0;
    let right = descriptor & 0x10 != 0;
    let (w, h) = (width as usize, height as usize);
    let mut pixels = vec![0u32; count];
    for row in 0..h {
        let src_row = if top { row } else { h - 1 - row };
        for col in 0..w {
            let src_col = if right { w - 1 - col } else { col };
            pixels[row * w + col] = raw[src_row * w + src_col];
        }
    }
    Canvas::from_pixels(width, height, pixels)
        .ok_or_else(|| "decoded TGA geometry is inconsistent".into())
}

// ------------------------------------------------------------- Netpbm

/// Encode as binary PPM (P6, maxval 255). PPM has no
/// alpha, so pixels are composited over white first: a
/// fully transparent pixel (whose stored RGB is not a
/// colour) exports white, never its hidden RGB, and a
/// half-transparent red exports pink, not opaque red.
pub fn encode_ppm(canvas: &Canvas) -> Result<Vec<u8>, String> {
    check_canvas(canvas)?;
    let mut out = format!("P6\n{} {}\n255\n", canvas.width, canvas.height).into_bytes();
    out.reserve(canvas.pixels.len() * 3);
    for &px in &canvas.pixels {
        let (_, r, g, b) = channels(crate::canvas::blend_over(0xffff_ffff, px));
        out.extend_from_slice(&[r, g, b]);
    }
    Ok(out)
}

/// Encode as binary PGM (P5) from Rec.601 luma of the
/// pixel composited over white (see [`encode_ppm`]).
pub fn encode_pgm(canvas: &Canvas) -> Result<Vec<u8>, String> {
    check_canvas(canvas)?;
    let mut out = format!("P5\n{} {}\n255\n", canvas.width, canvas.height).into_bytes();
    out.reserve(canvas.pixels.len());
    for &px in &canvas.pixels {
        let (_, r, g, b) = channels(crate::canvas::blend_over(0xffff_ffff, px));
        out.push(((r as u32 * 299 + g as u32 * 587 + b as u32 * 114 + 500) / 1000) as u8);
    }
    Ok(out)
}

struct NetpbmHeader<'a> {
    kind: u8,
    width: u32,
    height: u32,
    maxval: u32,
    rest: &'a [u8],
}

/// Tokeniser for Netpbm headers/ASCII data: whitespace and
/// `#`-to-end-of-line comments separate tokens. Returns the
/// token and the offset just past it.
fn next_token(bytes: &[u8], mut pos: usize) -> Option<(&[u8], usize)> {
    loop {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < bytes.len() && bytes[pos] == b'#' {
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        break;
    }
    if pos >= bytes.len() {
        return None;
    }
    let start = pos;
    while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'#' {
        pos += 1;
    }
    Some((&bytes[start..pos], pos))
}

fn parse_u32_token(token: &[u8], what: &str) -> Result<u32, String> {
    if token.is_empty() || token.len() > 10 || !token.iter().all(|c| c.is_ascii_digit()) {
        return Err(format!("Netpbm {what} is not a plain decimal number"));
    }
    let mut value: u64 = 0;
    for &c in token {
        value = value * 10 + (c - b'0') as u64;
    }
    u32::try_from(value).map_err(|_| format!("Netpbm {what} is too large"))
}

fn parse_netpbm_header(bytes: &[u8]) -> Result<NetpbmHeader<'_>, String> {
    if bytes.len() < 2 || bytes[0] != b'P' || !(b'1'..=b'6').contains(&bytes[1]) {
        return Err("not a Netpbm file (expected P1-P6)".into());
    }
    let kind = bytes[1];
    // The magic number is a token of its own: `P612 1 ...`
    // is not a P6 with width 12.
    if bytes
        .get(2)
        .is_some_and(|b| !b.is_ascii_whitespace() && *b != b'#')
    {
        return Err("Netpbm magic number is not followed by whitespace".into());
    }
    let mut pos = 2usize;
    let (w_tok, p) = next_token(bytes, pos).ok_or("Netpbm header is missing width")?;
    pos = p;
    let width = parse_u32_token(w_tok, "width")?;
    let (h_tok, p) = next_token(bytes, pos).ok_or("Netpbm header is missing height")?;
    pos = p;
    let height = parse_u32_token(h_tok, "height")?;
    let maxval = if kind == b'1' || kind == b'4' {
        1
    } else {
        let (m_tok, p) = next_token(bytes, pos).ok_or("Netpbm header is missing maxval")?;
        pos = p;
        let m = parse_u32_token(m_tok, "maxval")?;
        if m == 0 || m > 65535 {
            return Err(format!("Netpbm maxval {m} is outside 1..=65535"));
        }
        m
    };
    // Binary kinds: exactly one whitespace byte separates
    // header from raster (spec); ASCII kinds continue with
    // the tokeniser, which skips whitespace itself.
    let rest = if matches!(kind, b'4' | b'5' | b'6') {
        if pos >= bytes.len() || !bytes[pos].is_ascii_whitespace() {
            return Err("Netpbm binary raster must follow one whitespace byte".into());
        }
        &bytes[pos + 1..]
    } else {
        &bytes[pos..]
    };
    Ok(NetpbmHeader {
        kind,
        width,
        height,
        maxval,
        rest,
    })
}

fn scale_sample(value: u32, maxval: u32) -> u8 {
    // Round to nearest; maxval <= 65535 so no overflow.
    ((value as u64 * 255 + (maxval as u64) / 2) / maxval as u64) as u8
}

/// Decode P1-P6. 16-bit samples (maxval > 255) are
/// big-endian per spec and scaled to 8-bit. Bitmaps map
/// 1 -> black, 0 -> white (Netpbm convention).
pub fn decode_netpbm(bytes: &[u8]) -> Result<Canvas, String> {
    check_input(bytes)?;
    let header = parse_netpbm_header(bytes)?;
    let count = check_dims(header.width, header.height)?;
    let channels_per_px = match header.kind {
        b'3' | b'6' => 3usize,
        _ => 1usize,
    };
    let samples = count
        .checked_mul(channels_per_px)
        .ok_or("Netpbm size overflow")?;
    // Bound the reservation by the raster actually
    // present (P4 packs 8 samples per byte); the exact
    // length checks below refuse truncated rasters.
    let mut values: Vec<u8> =
        Vec::with_capacity(samples.min(header.rest.len().saturating_mul(8) + 1));
    match header.kind {
        b'4' => {
            // Packed bits, MSB first, rows padded to bytes.
            let row_bytes = (header.width as usize).div_ceil(8);
            let want = row_bytes
                .checked_mul(header.height as usize)
                .ok_or("Netpbm size overflow")?;
            if header.rest.len() < want {
                return Err("PBM raster is truncated".into());
            }
            if header.rest.len() > want {
                return Err("PBM raster has trailing bytes".into());
            }
            for row in 0..header.height as usize {
                for col in 0..header.width as usize {
                    let byte = header.rest[row * row_bytes + col / 8];
                    let bit = (byte >> (7 - (col % 8))) & 1;
                    values.push(if bit == 1 { 0 } else { 255 });
                }
            }
        }
        b'5' | b'6' => {
            let sample_bytes = if header.maxval > 255 { 2 } else { 1 };
            let want = samples
                .checked_mul(sample_bytes)
                .ok_or("Netpbm size overflow")?;
            if header.rest.len() < want {
                return Err("Netpbm binary raster is truncated".into());
            }
            if header.rest.len() > want {
                return Err("Netpbm binary raster has trailing bytes".into());
            }
            if sample_bytes == 1 {
                for &v in &header.rest[..want] {
                    if v as u32 > header.maxval {
                        return Err("Netpbm sample exceeds maxval".into());
                    }
                    values.push(scale_sample(v as u32, header.maxval));
                }
            } else {
                for pair in header.rest[..want].chunks_exact(2) {
                    let v = u16::from_be_bytes([pair[0], pair[1]]) as u32;
                    if v > header.maxval {
                        return Err("Netpbm sample exceeds maxval".into());
                    }
                    values.push(scale_sample(v, header.maxval));
                }
            }
        }
        _ => {
            // ASCII P1/P2/P3.
            let mut pos = 0usize;
            for _ in 0..samples {
                let (tok, p) =
                    next_token(header.rest, pos).ok_or("Netpbm ASCII raster ended early")?;
                pos = p;
                let v = parse_u32_token(tok, "sample")?;
                if v > header.maxval {
                    return Err("Netpbm sample exceeds maxval".into());
                }
                values.push(if header.kind == b'1' {
                    if v == 1 {
                        0
                    } else {
                        255
                    }
                } else {
                    scale_sample(v, header.maxval)
                });
            }
            // Only whitespace/comments may follow the raster;
            // extra samples or junk are a corrupt file, not
            // a longer image we silently crop.
            if next_token(header.rest, pos).is_some() {
                return Err("Netpbm ASCII raster has trailing data".into());
            }
        }
    }
    let mut pixels = Vec::with_capacity(count);
    if channels_per_px == 3 {
        for rgb in values.chunks_exact(3) {
            pixels.push(argb(0xff, rgb[0], rgb[1], rgb[2]));
        }
    } else {
        for &v in &values {
            pixels.push(argb(0xff, v, v, v));
        }
    }
    Canvas::from_pixels(header.width, header.height, pixels)
        .ok_or_else(|| "decoded Netpbm geometry is inconsistent".into())
}

// --------------------------------------------------------- PNG metadata

/// One sanitised PNG text entry (`tEXt`/`iTXt`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PngTextEntry {
    pub key: String,
    pub value: String,
}

/// What [`parse_png_metadata`] found. All fields optional:
/// a minimal PNG yields dimensions/bit depth/colour type
/// and empty everything else.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PngMetadata {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub interlaced: bool,
    /// Horizontal/vertical DPI from `pHYs` when the unit is
    /// metres; `None` for unknown-unit `pHYs`.
    pub dpi: Option<(f32, f32)>,
    /// `gAMA` gamma value (e.g. 0.4545).
    pub gamma: Option<f32>,
    /// `sRGB` rendering intent byte (0..=3).
    pub srgb_intent: Option<u8>,
    /// `cHRM` white point + primaries (x,y pairs).
    pub chromaticities: Option<[(f32, f32); 4]>,
    /// `tIME` as (year, month, day, hour, minute, second) UTC.
    pub modified: Option<(u16, u8, u8, u8, u8, u8)>,
    /// `iCCP` profile name when present (profile bytes are
    /// not inflated; presence + name is the honest report).
    pub icc_profile_name: Option<String>,
    /// Compressed ICC payload size when `iCCP` is present.
    pub icc_compressed_bytes: Option<usize>,
    /// `eXIf` payload size when present (not parsed further).
    pub exif_bytes: Option<usize>,
    pub text: Vec<PngTextEntry>,
    /// Text entries dropped past [`MAX_PNG_TEXT_ENTRIES`].
    pub text_dropped: usize,
    /// Chunk type names in file order (capped walk).
    pub chunks: Vec<String>,
    /// Chunks whose stored CRC did not match the computed
    /// CRC. Metadata from such chunks is still reported,
    /// but callers should treat it as suspect.
    pub crc_errors: usize,
}

fn crc32(bytes: &[u8]) -> u32 {
    // Bitwise CRC-32 (PNG polynomial); metadata chunks are
    // small and the walk is capped, so no table is needed.
    let mut crc: u32 = 0xffff_ffff;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn sanitize_utf8_text(raw: &str) -> String {
    // iTXt text is UTF-8 by spec (proof24): decode it as
    // such instead of mapping each byte through Latin-1.
    raw.chars()
        .take(MAX_PNG_TEXT_CHARS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_text(raw: &[u8]) -> String {
    // Latin-1-ish: bytes map to chars, controls become
    // spaces (metadata lands in logs/UI), length capped.
    raw.iter()
        .take(MAX_PNG_TEXT_CHARS)
        .map(|&b| {
            let c = b as char;
            if c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Walk PNG chunks and report metadata. Requires the PNG
/// signature and a leading `IHDR`; stops at `IEND`.
/// Compressed text (`zTXt`, compressed `iTXt`) is reported
/// by key only with an empty value note — this inspector
/// does not inflate (no dependency, and zip-bomb surface
/// stays closed); the key still tells the caller it exists.
pub fn parse_png_metadata(bytes: &[u8]) -> Result<PngMetadata, String> {
    check_input(bytes)?;
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("not a PNG file (bad signature)".into());
    }
    let mut meta = PngMetadata::default();
    let mut pos = 8usize;
    let mut seen_ihdr = false;
    // Singleton chunks: a second pHYs/gAMA/... would
    // silently overwrite the first, so the report could
    // describe a different file than a strict reader sees.
    let mut seen_singletons: Vec<&[u8]> = Vec::new();
    // Structural state (proof round 11): an inspector
    // `Ok` must mean a decoder could render the file —
    // IDAT present and consecutive, PLTE present exactly
    // where the colour type requires/allows it, ordering
    // rules for the colour chunks honoured.
    let mut seen_plte = false;
    let mut plte_entries = 0usize;
    let mut seen_idat = false;
    let mut idat_bytes = 0usize;
    let mut idat_head: Vec<u8> = Vec::new();
    let mut idat_ended = false;
    for _ in 0..MAX_PNG_CHUNKS {
        if pos + 8 > bytes.len() {
            return Err("PNG chunk header is truncated".into());
        }
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = &bytes[pos + 4..pos + 8];
        if !kind.iter().all(|c| c.is_ascii_alphabetic()) {
            return Err("PNG chunk type is not alphabetic".into());
        }
        // Reserved bit (third letter) must be uppercase;
        // an unknown critical chunk (first letter
        // uppercase) is one a decoder must refuse, so
        // the inspector must not certify it either.
        if kind[2].is_ascii_lowercase() {
            return Err("PNG chunk type has the reserved bit set".into());
        }
        if kind[0].is_ascii_uppercase() && !matches!(kind, b"IHDR" | b"PLTE" | b"IDAT" | b"IEND") {
            return Err(format!(
                "PNG has unknown critical chunk {}",
                String::from_utf8_lossy(kind)
            ));
        }
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .filter(|&e| e + 4 <= bytes.len())
            .ok_or("PNG chunk overruns the file")?;
        let data = &bytes[data_start..data_end];
        let stored_crc = u32::from_be_bytes([
            bytes[data_end],
            bytes[data_end + 1],
            bytes[data_end + 2],
            bytes[data_end + 3],
        ]);
        if crc32(&bytes[pos + 4..data_end]) != stored_crc {
            meta.crc_errors += 1;
        }
        let name = String::from_utf8_lossy(kind).into_owned();
        meta.chunks.push(name.clone());
        if !seen_ihdr && kind != b"IHDR" {
            return Err("PNG first chunk is not IHDR".into());
        }
        if matches!(
            kind,
            b"pHYs"
                | b"gAMA"
                | b"sRGB"
                | b"cHRM"
                | b"tIME"
                | b"iCCP"
                | b"eXIf"
                | b"PLTE"
                | b"tRNS"
                | b"bKGD"
                | b"sBIT"
                | b"hIST"
        ) {
            if seen_singletons.contains(&kind) {
                return Err(format!("PNG has a duplicate {name} chunk"));
            }
            seen_singletons.push(kind);
        }
        // Ordering: colour chunks precede PLTE and IDAT;
        // pHYs precedes IDAT; IDATs are consecutive.
        if matches!(kind, b"gAMA" | b"cHRM" | b"sRGB" | b"iCCP") && (seen_plte || seen_idat) {
            return Err(format!("PNG {name} chunk is out of order"));
        }
        if kind == b"pHYs" && seen_idat {
            return Err("PNG pHYs chunk is out of order".into());
        }
        // sBIT precedes PLTE/IDAT; bKGD/hIST follow PLTE
        // (when present) and precede IDAT (proof round 14).
        if kind == b"sBIT" && (seen_plte || seen_idat) {
            return Err("PNG sBIT chunk is out of order".into());
        }
        if matches!(kind, b"bKGD" | b"hIST") && seen_idat {
            return Err(format!("PNG {name} chunk is out of order"));
        }
        if kind == b"IDAT" {
            if idat_ended {
                return Err("PNG IDAT chunks are not consecutive".into());
            }
            if meta.color_type == 3 && !seen_plte {
                return Err("PNG palette image has no PLTE chunk".into());
            }
            seen_idat = true;
            idat_bytes += len;
            if idat_head.len() < 2 {
                idat_head.extend_from_slice(&data[..(2 - idat_head.len()).min(len)]);
            }
        } else if seen_idat {
            idat_ended = true;
        }
        match kind {
            b"PLTE" => {
                if seen_idat {
                    return Err("PNG PLTE chunk after IDAT".into());
                }
                if matches!(meta.color_type, 0 | 4) {
                    return Err("PNG greyscale image must not have PLTE".into());
                }
                let entries = len / 3;
                if len % 3 != 0
                    || entries == 0
                    || entries > 256
                    || entries > (1usize << meta.bit_depth)
                {
                    return Err("PNG PLTE length is invalid for the bit depth".into());
                }
                seen_plte = true;
                plte_entries = entries;
            }
            b"tRNS" => {
                // Transparency chunk rules (proof round 13):
                // forbidden on alpha types, fixed length on
                // grey/RGB, bounded by the palette on type 3,
                // and it precedes IDAT.
                if seen_idat {
                    return Err("PNG tRNS chunk after IDAT".into());
                }
                let ok = match meta.color_type {
                    0 => len == 2,
                    2 => len == 6,
                    3 => seen_plte && len >= 1 && len <= plte_entries,
                    _ => false,
                };
                if !ok {
                    return Err("PNG tRNS chunk is invalid for the colour type".into());
                }
            }
            b"bKGD" => {
                // Length is fixed by colour type; palette
                // images name a PLTE entry (proof round 14:
                // a wrong-length bKGD was silently ignored).
                let ok = match meta.color_type {
                    0 | 4 => len == 2,
                    2 | 6 => len == 6,
                    3 => seen_plte && len == 1 && (data[0] as usize) < plte_entries,
                    _ => false,
                };
                if !ok {
                    return Err("PNG bKGD chunk is invalid for the colour type".into());
                }
            }
            b"sBIT" => {
                let want = match meta.color_type {
                    0 => 1,
                    2 | 3 => 3,
                    4 => 2,
                    6 => 4,
                    _ => 0,
                };
                let max_bit = if meta.color_type == 3 {
                    8
                } else {
                    meta.bit_depth
                };
                if len != want || data.iter().any(|&v| v == 0 || v > max_bit) {
                    return Err("PNG sBIT chunk is invalid for the colour type".into());
                }
            }
            b"hIST" => {
                if !seen_plte || len != 2 * plte_entries {
                    return Err("PNG hIST chunk does not match the palette".into());
                }
            }
            b"IDAT" => {}
            b"IHDR" => {
                if seen_ihdr || len != 13 {
                    return Err("PNG has a duplicate or malformed IHDR".into());
                }
                seen_ihdr = true;
                meta.width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                meta.height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                meta.bit_depth = data[8];
                meta.color_type = data[9];
                // IHDR field validity (PNG spec table 11.1):
                // zero dimensions, illegal depth/type pairs,
                // and nonzero compression/filter bytes are a
                // corrupt file, not metadata to report.
                let depth_ok = match meta.color_type {
                    0 => matches!(meta.bit_depth, 1 | 2 | 4 | 8 | 16),
                    2 | 4 | 6 => matches!(meta.bit_depth, 8 | 16),
                    3 => matches!(meta.bit_depth, 1 | 2 | 4 | 8),
                    _ => false,
                };
                if meta.width == 0
                    || meta.height == 0
                    || meta.width > MAX_CANVAS_DIM
                    || meta.height > MAX_CANVAS_DIM
                    || meta.width as u64 * meta.height as u64 > MAX_CODEC_PIXELS
                    || !depth_ok
                    || data[10] != 0
                    || data[11] != 0
                    || data[12] > 1
                {
                    return Err("PNG IHDR fields are invalid".into());
                }
                meta.interlaced = data[12] == 1;
            }
            b"pHYs" if len == 9 => {
                let ppux = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                let ppuy = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                if data[8] > 1 {
                    return Err("PNG pHYs unit is not 0 or 1".into());
                }
                if data[8] == 1 && (ppux == 0 || ppuy == 0) {
                    return Err("PNG pHYs pixels-per-unit is zero".into());
                }
                if data[8] == 1 {
                    meta.dpi = Some((ppux as f32 * 0.0254, ppuy as f32 * 0.0254));
                }
            }
            b"gAMA" if len == 4 => {
                let raw = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                if raw == 0 {
                    return Err("PNG gAMA gamma is zero".into());
                }
                meta.gamma = Some(raw as f32 / 100_000.0);
            }
            b"sRGB" if len == 1 => {
                if seen_singletons.contains(&b"iCCP".as_slice()) {
                    return Err("PNG has both sRGB and iCCP chunks".into());
                }
                if data[0] > 3 {
                    return Err("PNG sRGB rendering intent is outside 0..=3".into());
                }
                meta.srgb_intent = Some(data[0]);
            }
            b"cHRM" if len == 32 => {
                let mut pts = [(0f32, 0f32); 4];
                for (i, pt) in pts.iter_mut().enumerate() {
                    let x = u32::from_be_bytes([
                        data[i * 8],
                        data[i * 8 + 1],
                        data[i * 8 + 2],
                        data[i * 8 + 3],
                    ]);
                    let y = u32::from_be_bytes([
                        data[i * 8 + 4],
                        data[i * 8 + 5],
                        data[i * 8 + 6],
                        data[i * 8 + 7],
                    ]);
                    // A chromaticity has x>0, y>0, x+y<1;
                    // (0,0) is not a white point (proof 14).
                    if x == 0 || y == 0 || x as u64 + y as u64 >= 100_000 {
                        return Err("PNG cHRM chromaticity is impossible".into());
                    }
                    *pt = (x as f32 / 100_000.0, y as f32 / 100_000.0);
                }
                meta.chromaticities = Some(pts);
            }
            b"tIME" if len == 7 => {
                // A real calendar date, not just field ranges:
                // 2023-02-31 never happened (proof round 14).
                let year = u16::from_be_bytes([data[0], data[1]]) as u32;
                let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                let days_in_month = match data[2] {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                    4 | 6 | 9 | 11 => 30,
                    2 if leap => 29,
                    2 => 28,
                    _ => 0,
                };
                if !(1..=12).contains(&data[2])
                    || data[3] == 0
                    || data[3] > days_in_month
                    || data[4] > 23
                    || data[5] > 59
                    || data[6] > 60
                {
                    return Err("PNG tIME fields are out of range".into());
                }
                meta.modified = Some((
                    u16::from_be_bytes([data[0], data[1]]),
                    data[2],
                    data[3],
                    data[4],
                    data[5],
                    data[6],
                ));
            }
            b"iCCP" => {
                if seen_singletons.contains(&b"sRGB".as_slice()) {
                    return Err("PNG has both sRGB and iCCP chunks".into());
                }
                // Malformed framing is an error, never a
                // silently dropped profile (proof 11):
                // keyword NUL, compression method 0, and a
                // non-empty compressed payload are required.
                let nul = data
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or("PNG iCCP has no keyword separator")?;
                if !png_keyword_ok(&data[..nul]) {
                    return Err("PNG iCCP profile name is not a valid keyword".into());
                }
                if data.len() < nul + 3 || data[nul + 1] != 0 {
                    return Err("PNG iCCP compression method/payload is invalid".into());
                }
                meta.icc_profile_name = Some(sanitize_text(&data[..nul]));
                meta.icc_compressed_bytes = Some(data.len() - (nul + 2));
            }
            b"eXIf" => meta.exif_bytes = Some(len),
            b"tEXt" | b"zTXt" => {
                let nul = data
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or("PNG text chunk has no keyword separator")?;
                if !png_keyword_ok(&data[..nul]) {
                    return Err("PNG text keyword is invalid".into());
                }
                let value = if kind == b"tEXt" {
                    sanitize_text(&data[nul + 1..])
                } else {
                    if data.len() < nul + 3 || data[nul + 1] != 0 {
                        return Err("PNG zTXt compression method/payload is invalid".into());
                    }
                    String::new() // compressed; key only
                };
                push_text(&mut meta, sanitize_text(&data[..nul]), value);
            }
            b"iTXt" => {
                // keyword NUL compression-flag compression-method
                // language NUL translated NUL text — every
                // separator and flag validated (proof 11).
                let nul = data
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or("PNG iTXt has no keyword separator")?;
                if !png_keyword_ok(&data[..nul]) {
                    return Err("PNG iTXt keyword is invalid".into());
                }
                let rest = &data[nul + 1..];
                if rest.len() < 2 || rest[0] > 1 || rest[1] != 0 {
                    return Err("PNG iTXt compression flag/method is invalid".into());
                }
                let lang_end = rest[2..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| p + 2)
                    .ok_or("PNG iTXt language is not NUL-terminated")?;
                let translated_end = rest[lang_end + 1..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| lang_end + 1 + p)
                    .ok_or("PNG iTXt translated keyword is not NUL-terminated")?;
                let value = if rest[0] == 0 {
                    let raw = std::str::from_utf8(&rest[translated_end + 1..])
                        .map_err(|_| "PNG iTXt text is not valid UTF-8".to_string())?;
                    // The translated keyword is UTF-8 too.
                    std::str::from_utf8(&rest[lang_end + 1..translated_end])
                        .map_err(|_| "PNG iTXt translated keyword is not UTF-8".to_string())?;
                    sanitize_utf8_text(raw)
                } else {
                    String::new()
                };
                push_text(&mut meta, sanitize_text(&data[..nul]), value);
            }
            b"IEND" => {
                if !seen_ihdr {
                    return Err("PNG has no IHDR".into());
                }
                if !seen_idat || idat_bytes == 0 {
                    // An empty IDAT carries no image data a
                    // decoder could render (proof round 13).
                    return Err("PNG has no IDAT image data".into());
                }
                // The IDAT stream is zlib: at minimum its
                // 2-byte header must be a valid deflate
                // header (CM=8, check bits, no preset
                // dictionary), or no decoder could render
                // the file this inspector certifies (proof24).
                if idat_head.len() < 2
                    || idat_head[0] & 0x0f != 8
                    || (idat_head[0] as u16 * 256 + idat_head[1] as u16) % 31 != 0
                    || idat_head[1] & 0x20 != 0
                {
                    return Err("PNG IDAT is not a zlib stream".into());
                }
                if len != 0 {
                    return Err("PNG IEND chunk is not empty".into());
                }
                if data_end + 4 != bytes.len() {
                    return Err("PNG has trailing bytes after IEND".into());
                }
                return Ok(meta);
            }
            b"pHYs" | b"gAMA" | b"sRGB" | b"cHRM" | b"tIME" => {
                return Err(format!("PNG {name} chunk has the wrong length"));
            }
            _ => {}
        }
        pos = data_end + 4;
    }
    Err(format!("PNG has more than {MAX_PNG_CHUNKS} chunks"))
}

/// PNG keyword grammar: 1..=79 printable Latin-1 bytes,
/// no leading/trailing or consecutive spaces.
fn png_keyword_ok(keyword: &[u8]) -> bool {
    !keyword.is_empty()
        && keyword.len() <= 79
        && keyword.first() != Some(&b' ')
        && keyword.last() != Some(&b' ')
        && keyword.iter().all(|&b| (32..=126).contains(&b) || b >= 161)
        && !keyword.windows(2).any(|w| w == b"  ")
}

fn push_text(meta: &mut PngMetadata, key: String, value: String) {
    if meta.text.len() >= MAX_PNG_TEXT_ENTRIES || key.is_empty() {
        meta.text_dropped += 1;
        return;
    }
    meta.text.push(PngTextEntry { key, value });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Canvas {
        let mut c = Canvas::new(5, 3, 0xff10_2030);
        c.pixels[1] = 0xff10_2031; // diff op
        c.pixels[2] = 0xff14_2838; // luma-ish
        c.pixels[3] = 0x8010_2030; // alpha change
        c.pixels[4] = 0x8010_2030; // run
        c.pixels[5] = 0xff10_2030; // back to index/first colour
        c.pixels[14] = 0xffff_ffff;
        c
    }

    #[test]
    fn qoi_round_trip_with_alpha_and_runs() {
        let c = sample();
        let bytes = encode_qoi(&c).unwrap();
        assert_eq!(sniff_format(&bytes), ImageFormat::Qoi);
        assert_eq!(decode_qoi(&bytes).unwrap(), c);
        assert_eq!(decode_interchange(&bytes).unwrap(), c);
        // Long run crosses the 62 cap.
        let flat = Canvas::new(200, 2, 0xff33_6699);
        assert_eq!(decode_qoi(&encode_qoi(&flat).unwrap()).unwrap(), flat);
        // Opaque canvas declares 3 channels.
        assert_eq!(encode_qoi(&flat).unwrap()[12], 3);
        assert_eq!(encode_qoi(&c).unwrap()[12], 4);
    }

    #[test]
    fn qoi_hostile_inputs_refused() {
        let bytes = encode_qoi(&sample()).unwrap();
        assert!(decode_qoi(&bytes[..bytes.len() - 1]).is_err()); // no end marker
        let mut huge = bytes.clone();
        huge[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode_qoi(&huge).is_err());
        let mut bad_chan = bytes.clone();
        bad_chan[12] = 7;
        assert!(decode_qoi(&bad_chan).is_err());
        // Run overrun: 2x1 header, one run-of-62 op.
        let mut run = b"qoif".to_vec();
        run.extend_from_slice(&2u32.to_be_bytes());
        run.extend_from_slice(&1u32.to_be_bytes());
        run.extend_from_slice(&[3, 0, 0xc0 | 61]);
        run.extend_from_slice(&QOI_END);
        assert!(decode_qoi(&run).is_err());
        // Trailing op after last pixel.
        let mut trail = b"qoif".to_vec();
        trail.extend_from_slice(&1u32.to_be_bytes());
        trail.extend_from_slice(&1u32.to_be_bytes());
        trail.extend_from_slice(&[3, 0, 0xc0, 0xc0]);
        trail.extend_from_slice(&QOI_END);
        assert!(decode_qoi(&trail).is_err());
        assert!(decode_qoi(b"").is_err());
        assert!(decode_qoi(&[0u8; 100]).is_err());
    }

    #[test]
    fn tga_round_trip_and_origins() {
        let c = sample();
        let bytes = encode_tga(&c).unwrap();
        assert_eq!(sniff_format(&bytes), ImageFormat::Tga);
        assert_eq!(decode_tga(&bytes).unwrap(), c);
        // Bottom-left origin: flip descriptor + row order.
        let mut bl =
            encode_tga(&Canvas::from_pixels(1, 2, vec![0xffff_0000, 0xff00_00ff]).unwrap())
                .unwrap();
        bl[17] = 0x00;
        // Swap the two pixel records to bottom-first order.
        let (a, b) = (bl[18..21].to_vec(), bl[21..24].to_vec());
        bl[18..21].copy_from_slice(&b);
        bl[21..24].copy_from_slice(&a);
        let back = decode_tga(&bl).unwrap();
        assert_eq!(back.pixels, vec![0xffff_0000, 0xff00_00ff]);
    }

    #[test]
    fn tga_rle_and_greyscale() {
        // 4x1 RLE true-colour: run of 3 red, raw 1 blue.
        let mut tga = vec![0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        tga.extend_from_slice(&4u16.to_le_bytes());
        tga.extend_from_slice(&1u16.to_le_bytes());
        tga.extend_from_slice(&[24, 0x20]);
        tga.extend_from_slice(&[0x82, 0, 0, 255]); // run 3, BGR red
        tga.extend_from_slice(&[0x00, 255, 0, 0]); // raw 1, BGR blue
        let c = decode_tga(&tga).unwrap();
        assert_eq!(
            c.pixels,
            vec![0xffff_0000, 0xffff_0000, 0xffff_0000, 0xff00_00ff]
        );
        // Greyscale uncompressed.
        let mut grey = vec![0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        grey.extend_from_slice(&2u16.to_le_bytes());
        grey.extend_from_slice(&1u16.to_le_bytes());
        grey.extend_from_slice(&[8, 0x20, 10, 200]);
        assert_eq!(
            decode_tga(&grey).unwrap().pixels,
            vec![0xff0a_0a0a, 0xffc8_c8c8]
        );
        // Hostile: RLE overrun, colour map, truncation.
        let mut over = tga.clone();
        over[18] = 0x83;
        assert!(decode_tga(&over).is_err());
        let mut cmap = tga.clone();
        cmap[1] = 1;
        assert!(decode_tga(&cmap).is_err());
        assert!(decode_tga(&tga[..20]).is_err());
        assert!(decode_tga(&[]).is_err());
    }

    #[test]
    fn netpbm_round_trips_and_ascii() {
        let c = Canvas::from_pixels(
            2,
            2,
            vec![0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xffffffff],
        )
        .unwrap();
        assert_eq!(decode_netpbm(&encode_ppm(&c).unwrap()).unwrap(), c);
        let pgm = decode_netpbm(&encode_pgm(&c).unwrap()).unwrap();
        assert_eq!(pgm.pixels[3], 0xffffffff);
        // P3 with comments and maxval scaling.
        let p3 = b"P3\n# a comment\n2 1\n15\n15 0 0  0 15 0\n";
        assert_eq!(
            decode_netpbm(p3).unwrap().pixels,
            vec![0xffff_0000, 0xff00_ff00]
        );
        // P1 bitmap: 1 = black.
        assert_eq!(
            decode_netpbm(b"P1\n2 1\n1 0\n").unwrap().pixels,
            vec![0xff00_0000, 0xffffffff]
        );
        // P4 packed bitmap, width not a multiple of 8.
        let mut p4 = b"P4\n3 1\n".to_vec();
        p4.push(0b1010_0000);
        assert_eq!(
            decode_netpbm(&p4).unwrap().pixels,
            vec![0xff00_0000, 0xffffffff, 0xff00_0000]
        );
        // 16-bit P6 big-endian.
        let mut p6 = b"P6\n1 1\n65535\n".to_vec();
        p6.extend_from_slice(&[0xff, 0xff, 0x80, 0x00, 0x00, 0x00]);
        assert_eq!(decode_netpbm(&p6).unwrap().pixels, vec![0xffff_8000]);
    }

    #[test]
    fn netpbm_hostile_inputs_refused() {
        assert!(decode_netpbm(b"P6\n99999 99999\n255\n").is_err());
        assert!(decode_netpbm(b"P6\n2 2\n255\n\x01\x02").is_err()); // truncated
        assert!(decode_netpbm(b"P3\n1 1\n15\n16 0 0\n").is_err()); // > maxval
        assert!(decode_netpbm(b"P9\n1 1\n255\n").is_err());
        assert!(decode_netpbm(b"P6\n0 1\n255\n").is_err());
        assert!(decode_netpbm(b"P6\n1 1\n0\n").is_err());
        assert!(decode_netpbm(b"P3\n1 1\n255\n-1 0 0\n").is_err());
        assert!(decode_netpbm(b"").is_err());
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crc32(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    #[test]
    fn png_metadata_inspector() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&640u32.to_be_bytes());
        ihdr.extend_from_slice(&480u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr));
        // pHYs: 2835 px/m ~= 72 dpi.
        let mut phys = Vec::new();
        phys.extend_from_slice(&2835u32.to_be_bytes());
        phys.extend_from_slice(&2835u32.to_be_bytes());
        phys.push(1);
        png.extend(png_chunk(b"pHYs", &phys));
        png.extend(png_chunk(b"gAMA", &45455u32.to_be_bytes()));
        png.extend(png_chunk(b"tEXt", b"Title\x00Hello\x07World"));
        png.extend(png_chunk(b"iCCP", b"sRGB IEC\x00\x00\x78\x9c\x00"));
        png.extend(png_chunk(b"eXIf", &[0u8; 20]));
        // Proof round 11 (chief-call): the inspector now
        // requires a structurally renderable file, so the
        // fixture carries an IDAT like a real PNG.
        png.extend(png_chunk(b"IDAT", &[0x78, 0x9c, 0x00]));
        png.extend(png_chunk(b"IEND", &[]));
        let meta = parse_png_metadata(&png).unwrap();
        assert_eq!((meta.width, meta.height, meta.bit_depth), (640, 480, 8));
        let (dx, dy) = meta.dpi.unwrap();
        assert!((dx - 72.0).abs() < 0.1 && (dy - 72.0).abs() < 0.1);
        assert!((meta.gamma.unwrap() - 0.45455).abs() < 1e-4);
        assert_eq!(meta.text[0].key, "Title");
        assert_eq!(meta.text[0].value, "Hello World"); // control stripped
        assert_eq!(meta.icc_profile_name.as_deref(), Some("sRGB IEC"));
        assert_eq!(meta.exif_bytes, Some(20));
        assert_eq!(meta.crc_errors, 0);
        assert_eq!(sniff_format(&png), ImageFormat::Png);
        // Corrupt a CRC: reported, not fatal.
        let mut bad = png.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert_eq!(parse_png_metadata(&bad).unwrap().crc_errors, 1);
        // Hostile: truncated chunk, no signature.
        assert!(parse_png_metadata(&png[..20]).is_err());
        assert!(parse_png_metadata(b"not a png at all.....").is_err());
    }

    #[test]
    fn sniffing_and_dispatch_errors() {
        assert_eq!(sniff_format(b"\xff\xd8\xff\xe0...."), ImageFormat::Jpeg);
        assert_eq!(sniff_format(b"GIF89a...."), ImageFormat::Gif);
        assert_eq!(sniff_format(&[0u8; 64]), ImageFormat::Unknown);
        assert!(decode_interchange(b"\xff\xd8\xff\xe0....")
            .unwrap_err()
            .contains("jpeg"));
        // Inconsistent canvas refused by every encoder.
        let bad = Canvas {
            width: 4,
            height: 4,
            pixels: vec![0; 3],
        };
        assert!(encode_qoi(&bad).is_err());
        assert!(encode_tga(&bad).is_err());
        assert!(encode_ppm(&bad).is_err());
    }

    // ------------------------------------------------ edge sweeps (#767)

    /// Deterministic xorshift64* so sweeps are reproducible.
    struct SweepRng(u64);

    impl SweepRng {
        fn new(seed: u64) -> Self {
            SweepRng(seed.max(1))
        }
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn byte(&mut self) -> u8 {
            (self.next() >> 56) as u8
        }
    }

    fn canvas_of(width: u32, height: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(width, height, pixels).expect("test canvas geometry")
    }

    /// Edge canvases: 1x1 (opaque, transparent, transparent
    /// with hidden RGB, equal to QOI's implicit start pixel),
    /// runs either side of QOI's 62 cap, odd widths, and
    /// noise/palette/walk content that exercises every QOI op.
    fn edge_canvases() -> Vec<(String, Canvas)> {
        let mut out: Vec<(String, Canvas)> = vec![
            ("1x1 opaque".into(), canvas_of(1, 1, vec![0xff12_3456])),
            ("1x1 transparent black".into(), canvas_of(1, 1, vec![0])),
            (
                "1x1 transparent hidden rgb".into(),
                canvas_of(1, 1, vec![0x00ab_cdef]),
            ),
            (
                "1x1 qoi start pixel".into(),
                canvas_of(1, 1, vec![0xff00_0000]),
            ),
            ("7x3 all transparent".into(), canvas_of(7, 3, vec![0; 21])),
            (
                "1x200 tall".into(),
                canvas_of(1, 200, vec![0x80ff_8000; 200]),
            ),
        ];
        for len in [61u32, 62, 63, 124, 125, 186, 187] {
            out.push((
                format!("run {len}"),
                canvas_of(len, 1, vec![0xff33_6699; len as usize]),
            ));
            out.push((
                format!("start-pixel run {len}"),
                canvas_of(len, 1, vec![0xff00_0000; len as usize]),
            ));
            // A run that ends exactly on the cap and is then
            // broken by a different (alpha) pixel.
            let mut broken = vec![0x40aa_bbcc; len as usize];
            broken.push(0xffaa_bbcc);
            out.push((
                format!("run {len} then break"),
                canvas_of(len + 1, 1, broken),
            ));
        }
        let mut rng = SweepRng::new(0x0767);
        for w in [1u32, 3, 5, 7, 13, 63] {
            let n = (w * 3) as usize;
            let noise = (0..n).map(|_| rng.next() as u32).collect();
            out.push((format!("{w}x3 argb noise"), canvas_of(w, 3, noise)));
        }
        // Small palette with mixed alpha: index ops + runs.
        let palette = [
            0xff00_0000,
            0x0000_0000,
            0x7f10_2030,
            0xffff_ffff,
            0x01ff_00ff,
        ];
        let pal = (0..17 * 9)
            .map(|_| palette[rng.below(palette.len())])
            .collect();
        out.push(("17x9 palette".into(), canvas_of(17, 9, pal)));
        // Random walk: small (diff) and medium (luma) deltas,
        // with occasional alpha steps (RGBA op).
        let mut px: u32 = 0xff80_8080;
        let mut walk = Vec::new();
        for _ in 0..11 * 7 {
            let step = if rng.below(2) == 0 { 2 } else { 20 };
            let mut c = [(px >> 16) as u8, (px >> 8) as u8, px as u8];
            for ch in &mut c {
                let d = rng.below(2 * step + 1) as i32 - step as i32;
                *ch = (*ch as i32 + d).clamp(0, 255) as u8;
            }
            let a = if rng.below(8) == 0 {
                rng.byte()
            } else {
                (px >> 24) as u8
            };
            px = argb(a, c[0], c[1], c[2]);
            walk.push(px);
        }
        out.push(("11x7 walk".into(), canvas_of(11, 7, walk)));
        out
    }

    /// What PPM can carry: RGB composited over white, opaque.
    fn ppm_expected(c: &Canvas) -> Canvas {
        let pixels = c
            .pixels
            .iter()
            .map(|&px| {
                let (_, r, g, b) = channels(crate::canvas::blend_over(0xffff_ffff, px));
                argb(0xff, r, g, b)
            })
            .collect();
        canvas_of(c.width, c.height, pixels)
    }

    /// Proof14 alpha-0 canonicalisation: QOI/TGA round trips
    /// return alpha-0 pixels as 0, never surfacing hidden RGB.
    fn alpha0_canonical(c: &Canvas) -> Canvas {
        let pixels = c
            .pixels
            .iter()
            .map(|&px| if px >> 24 == 0 { 0 } else { px })
            .collect();
        canvas_of(c.width, c.height, pixels)
    }

    #[test]
    fn edge_canvases_round_trip_pixel_exact() {
        for (name, c) in edge_canvases() {
            let want = alpha0_canonical(&c);
            let qoi = encode_qoi(&c).unwrap();
            assert_eq!(decode_qoi(&qoi).unwrap(), want, "QOI {name}");
            assert_eq!(
                decode_interchange(&qoi).unwrap(),
                want,
                "QOI sniffed {name}"
            );
            let tga = encode_tga(&c).unwrap();
            assert_eq!(decode_tga(&tga).unwrap(), want, "TGA {name}");
            assert_eq!(
                decode_interchange(&tga).unwrap(),
                want,
                "TGA sniffed {name}"
            );
            // PPM has no alpha channel: opaque canvases round
            // trip exactly, others come back composited over
            // white (transparent -> white), always opaque.
            let back = decode_netpbm(&encode_ppm(&c).unwrap()).unwrap();
            assert_eq!(back, ppm_expected(&c), "PPM {name}");
            if c.pixels.iter().all(|&px| px >> 24 == 0xff) {
                assert_eq!(back, c, "opaque PPM {name}");
            }
        }
        let clear = decode_netpbm(&encode_ppm(&canvas_of(1, 1, vec![0x00ab_cdef])).unwrap());
        assert_eq!(clear.unwrap().pixels, vec![0xffff_ffff]);
    }

    #[test]
    fn edge_canvas_qoi_uses_every_op_and_honest_channels() {
        // Guard that the edge set really reaches the run,
        // index, diff, luma, RGB and RGBA paths.
        let mut seen = [false; 6];
        for (_, c) in edge_canvases() {
            let bytes = encode_qoi(&c).unwrap();
            let has_alpha = c.pixels.iter().any(|&px| px >> 24 != 0xff);
            assert_eq!(bytes[12], if has_alpha { 4 } else { 3 });
            let body = &bytes[14..bytes.len() - 8];
            let mut i = 0;
            while i < body.len() {
                let tag = body[i];
                let (kind, len) = match tag {
                    0xfe => (4, 4),
                    0xff => (5, 5),
                    t if t & 0xc0 == 0x00 => (1, 1),
                    t if t & 0xc0 == 0x40 => (2, 1),
                    t if t & 0xc0 == 0x80 => (3, 2),
                    _ => (0, 1),
                };
                seen[kind] = true;
                i += len;
            }
        }
        assert_eq!(seen, [true; 6], "run/index/diff/luma/rgb/rgba");
    }

    /// A hand-built RLE TGA (odd width, run + raw packets,
    /// 32bpp, bottom-left origin) for truncation sweeps.
    fn rle_tga_3x2() -> (Vec<u8>, Vec<u32>) {
        let mut tga = vec![0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        tga.extend_from_slice(&3u16.to_le_bytes());
        tga.extend_from_slice(&2u16.to_le_bytes());
        tga.extend_from_slice(&[32, 0x08]);
        tga.extend_from_slice(&[0x83, 1, 2, 3, 0x80]); // run 4 (bottom row + 1)
        tga.extend_from_slice(&[0x01, 9, 8, 7, 0, 6, 5, 4, 255]); // raw 2
        let bottom = argb(0x80, 3, 2, 1);
        let want = vec![
            bottom,
            0, // alpha-0 canonicalised (proof14), hidden RGB dropped
            argb(255, 4, 5, 6),
            bottom,
            bottom,
            bottom,
        ];
        (tga, want)
    }

    #[test]
    fn truncated_encodings_always_error() {
        let (rle, rle_want) = rle_tga_3x2();
        assert_eq!(decode_tga(&rle).unwrap().pixels, rle_want);
        for k in 0..rle.len() {
            assert!(decode_tga(&rle[..k]).is_err(), "RLE TGA cut at {k}");
        }
        for (name, c) in edge_canvases() {
            let qoi = encode_qoi(&c).unwrap();
            let tga = encode_tga(&c).unwrap();
            let ppm = encode_ppm(&c).unwrap();
            let pgm = encode_pgm(&c).unwrap();
            for k in 0..qoi.len() {
                assert!(decode_qoi(&qoi[..k]).is_err(), "QOI {name} cut at {k}");
                assert!(decode_interchange(&qoi[..k]).is_err(), "QOI {name} {k}");
            }
            for k in 0..tga.len() {
                assert!(decode_tga(&tga[..k]).is_err(), "TGA {name} cut at {k}");
                assert!(decode_interchange(&tga[..k]).is_err(), "TGA {name} {k}");
            }
            for k in 0..ppm.len() {
                assert!(decode_netpbm(&ppm[..k]).is_err(), "PPM {name} cut at {k}");
            }
            for k in 0..pgm.len() {
                assert!(decode_netpbm(&pgm[..k]).is_err(), "PGM {name} cut at {k}");
            }
        }
    }

    fn qoi_header(width: u32, height: u32) -> Vec<u8> {
        let mut out = QOI_MAGIC.to_vec();
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[4, 0, 0xc0]);
        out.extend_from_slice(&QOI_END);
        out
    }

    fn tga_header(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[32, 0x28, 1, 2, 3, 4]);
        out
    }

    #[test]
    fn oversized_dimension_claims_hit_the_cap_check() {
        // Each dimension within MAX_CANVAS_DIM but the product
        // over MAX_CODEC_PIXELS, and single dimensions over
        // MAX_CANVAS_DIM. The inputs are a few bytes long, so
        // the error must come from `check_dims` (which runs
        // before any pixel buffer is reserved), not from a
        // later truncation check.
        let over_pixels = (MAX_CODEC_PIXELS / MAX_CANVAS_DIM as u64 + 1) as u32;
        assert!(MAX_CANVAS_DIM as u64 * over_pixels as u64 > MAX_CODEC_PIXELS);
        let claims = [
            (MAX_CANVAS_DIM, over_pixels),
            (over_pixels, MAX_CANVAS_DIM),
            (MAX_CANVAS_DIM + 1, 1),
            (1, MAX_CANVAS_DIM + 1),
            (u16::MAX as u32, u16::MAX as u32),
        ];
        for (w, h) in claims {
            let err = decode_qoi(&qoi_header(w, h)).unwrap_err();
            assert!(err.contains("cap"), "QOI {w}x{h}: {err}");
            let err = decode_tga(&tga_header(w as u16, h as u16)).unwrap_err();
            assert!(err.contains("cap"), "TGA {w}x{h}: {err}");
            for magic in ["P1", "P3", "P4", "P6"] {
                let ppm = format!("{magic}\n{w} {h}\n255\n\x01\x02\x03");
                let err = decode_netpbm(ppm.as_bytes()).unwrap_err();
                assert!(err.contains("cap"), "{magic} {w}x{h}: {err}");
            }
        }
        for (w, h) in [(u32::MAX, u32::MAX), (u32::MAX, 1), (1, u32::MAX)] {
            let err = decode_qoi(&qoi_header(w, h)).unwrap_err();
            assert!(err.contains("cap"), "QOI {w}x{h}: {err}");
            let err = decode_netpbm(format!("P6\n{w} {h}\n255\n\x01").as_bytes()).unwrap_err();
            assert!(err.contains("cap"), "P6 {w}x{h}: {err}");
        }
        // Exactly at the pixel cap is a dimension the decoder
        // accepts; with no pixel data it is then refused as
        // truncated rather than producing a partial canvas.
        let at_cap = (MAX_CODEC_PIXELS / MAX_CANVAS_DIM as u64) as u32;
        assert!(decode_qoi(&qoi_header(MAX_CANVAS_DIM, at_cap))
            .unwrap_err()
            .contains("ended"));
        assert!(
            decode_tga(&tga_header(MAX_CANVAS_DIM as u16, at_cap as u16))
                .unwrap_err()
                .contains("truncated")
        );
    }

    /// Any `Ok` a decoder returns for hostile bytes must be a
    /// self-consistent canvas inside the caps.
    fn assert_sane(result: Result<Canvas, String>, what: &str) {
        if let Ok(c) = result {
            assert!(c.width >= 1 && c.height >= 1, "{what}");
            assert!(
                c.width <= MAX_CANVAS_DIM && c.height <= MAX_CANVAS_DIM,
                "{what}"
            );
            assert!(
                c.width as u64 * c.height as u64 <= MAX_CODEC_PIXELS,
                "{what}"
            );
            assert_eq!(
                c.pixels.len() as u64,
                c.width as u64 * c.height as u64,
                "{what}"
            );
        }
    }

    #[test]
    fn header_mutation_sweep_never_panics() {
        let mut rng = SweepRng::new(0xc0de_0767);
        let samples: Vec<Canvas> = edge_canvases()
            .into_iter()
            .map(|(_, c)| c)
            .filter(|c| c.pixels.len() <= 64)
            .collect();
        for c in &samples {
            let ppm = encode_ppm(c).unwrap();
            let ppm_header = ppm.len() - c.pixels.len() * 3;
            let pgm = encode_pgm(c).unwrap();
            let pgm_header = pgm.len() - c.pixels.len();
            let (rle, _) = rle_tga_3x2();
            let streams: [(&str, Vec<u8>, usize); 5] = [
                ("QOI", encode_qoi(c).unwrap(), 14),
                ("TGA", encode_tga(c).unwrap(), 18),
                ("RLE TGA", rle, 18),
                ("PPM", ppm, ppm_header),
                ("PGM", pgm, pgm_header),
            ];
            for (fmt, bytes, header_len) in &streams {
                for round in 0..200 {
                    let mut m = bytes.clone();
                    for _ in 0..1 + rng.below(3) {
                        let at = rng.below(*header_len);
                        m[at] = match rng.below(4) {
                            0 => m[at] ^ (1 << rng.below(8)),
                            1 => 0,
                            2 => 0xff,
                            _ => rng.byte(),
                        };
                    }
                    let what = format!("{fmt} round {round}");
                    match *fmt {
                        "QOI" => assert_sane(decode_qoi(&m), &what),
                        "PPM" | "PGM" => assert_sane(decode_netpbm(&m), &what),
                        _ => assert_sane(decode_tga(&m), &what),
                    }
                    assert_sane(decode_interchange(&m), &what);
                }
            }
        }
    }
}
