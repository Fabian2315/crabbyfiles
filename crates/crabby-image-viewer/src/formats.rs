//! Additional still formats: QOI and TGA (plus QOI/TGA/GIF/
//! farbfeld/PAM encoders for export), ICO/CUR icons, Netpbm
//! PAM, PFM float maps, farbfeld and PCX (ZSoft Paintbrush: 1/2/4/8 bpp, 1/3/4
//! planes, RLE scanlines, 16-colour header palette and the
//! 256-colour trailer palette; plus a 24-bit PCX encoder). All are bounded and hostile-input safe:
//! dimensions are capped before allocation, every read is checked,
//! and unsupported variants are named errors, never panics.
//!
//! QOI (Quite OK Image, qoiformat.org): 14-byte header, op stream,
//! 8-byte end marker. TGA (Truevision): types 1/2/3 (colormapped /
//! truecolor / grayscale) and 9/10/11 (RLE forms), 8/15/16/24/32
//! bpp, colormaps, all four origins. TGA has no magic, so detection
//! is structural and conservative — it only claims data whose header
//! is fully consistent and whose pixel data fits exactly.

use render::Image;

/// Pixel cap shared with the other decoders' spirit: a hostile
/// header must not force a multi-gigabyte allocation.
const MAX_PIXELS: u64 = 100_000_000;

fn argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}

fn check_dims(w: u32, h: u32, what: &str) -> Result<usize, String> {
    if w == 0 || h == 0 {
        return Err(format!("{what}: zero dimension"));
    }
    let n = w as u64 * h as u64;
    if n > MAX_PIXELS {
        return Err(format!(
            "{what}: {w}x{h} exceeds the {MAX_PIXELS}-pixel cap"
        ));
    }
    Ok(n as usize)
}

// ---------------------------------------------------------------- QOI

pub fn is_qoi(data: &[u8]) -> bool {
    data.starts_with(b"qoif")
}

/// Decode QOI. Channels byte (3=RGB, 4=RGBA) and colorspace byte
/// (0=sRGB, 1=linear) are honoured for alpha; the colorspace is
/// reported by `crate::color` rather than converted here.
pub fn decode_qoi(data: &[u8]) -> Result<Image, String> {
    if !is_qoi(data) || data.len() < 14 + 8 {
        return Err("QOI: truncated header".into());
    }
    let w = u32::from_be_bytes(data[4..8].try_into().unwrap());
    let h = u32::from_be_bytes(data[8..12].try_into().unwrap());
    let channels = data[12];
    if channels != 3 && channels != 4 {
        return Err(format!("QOI: unsupported channel count {channels}"));
    }
    if data[13] > 1 {
        return Err(format!("QOI: unsupported colorspace {}", data[13]));
    }
    let n = check_dims(w, h, "QOI")?;
    // End marker: seven 0x00 then 0x01.
    if data[data.len() - 8..] != [0, 0, 0, 0, 0, 0, 0, 1] {
        return Err("QOI: missing end marker".into());
    }
    let body = &data[14..data.len() - 8];
    // Preflight: the densest op (RUN) yields 62 pixels per
    // body byte, so a header claiming more pixels than the
    // body could ever produce is refused before allocating
    // the output (a 22-byte file once forced a 400 MB
    // with_capacity at the 100 Mpx cap).
    if n > body.len().saturating_mul(62) {
        return Err("QOI: pixel count exceeds what the op stream can produce".into());
    }
    let mut px = [0u8, 0, 0, 255];
    let mut index = [[0u8; 4]; 64];
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    while out.len() < n {
        let op = *body.get(i).ok_or("QOI: op stream ended early")?;
        i += 1;
        let mut run = 1usize;
        match op {
            0xFE => {
                px[0..3].copy_from_slice(body.get(i..i + 3).ok_or("QOI: truncated RGB op")?);
                i += 3;
            }
            0xFF => {
                px.copy_from_slice(body.get(i..i + 4).ok_or("QOI: truncated RGBA op")?);
                i += 4;
            }
            _ if op & 0xC0 == 0x00 => px = index[(op & 0x3F) as usize],
            _ if op & 0xC0 == 0x40 => {
                px[0] = px[0].wrapping_add(((op >> 4) & 3).wrapping_sub(2));
                px[1] = px[1].wrapping_add(((op >> 2) & 3).wrapping_sub(2));
                px[2] = px[2].wrapping_add((op & 3).wrapping_sub(2));
            }
            _ if op & 0xC0 == 0x80 => {
                let b2 = *body.get(i).ok_or("QOI: truncated LUMA op")?;
                i += 1;
                let dg = (op & 0x3F).wrapping_sub(32);
                let dr = dg.wrapping_add((b2 >> 4).wrapping_sub(8));
                let db = dg.wrapping_add((b2 & 0xF).wrapping_sub(8));
                px[0] = px[0].wrapping_add(dr);
                px[1] = px[1].wrapping_add(dg);
                px[2] = px[2].wrapping_add(db);
            }
            _ => run = (op & 0x3F) as usize + 1,
        }
        index[(px[0] as usize * 3
            + px[1] as usize * 5
            + px[2] as usize * 7
            + px[3] as usize * 11)
            % 64] = px;
        if channels == 3 && px[3] != 255 {
            // A 3-channel stream has no alpha to change; an
            // RGBA/index op producing translucency contradicts
            // the header instead of describing the picture.
            return Err("QOI: alpha change in a 3-channel stream".into());
        }
        if run > n - out.len() {
            return Err("QOI: run overruns the image".into());
        }
        for _ in 0..run {
            out.push(argb(px[3], px[0], px[1], px[2]));
        }
    }
    if i != body.len() {
        return Err("QOI: trailing bytes after the last pixel".into());
    }
    Ok(Image::new(w, h, out))
}

/// Encode QOI (RGBA when any pixel is translucent, else RGB),
/// sRGB colorspace byte. Lossless: decode(encode(img)) == img.
pub fn encode_qoi(img: &Image) -> Vec<u8> {
    // A dims/pixels mismatch (pub fields, debug_assert only in
    // Image::new) would write a header the body cannot honour.
    if img.width == 0
        || img.height == 0
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return Vec::new();
    }
    let has_alpha = img.pixels.iter().any(|p| (p >> 24) != 0xFF);
    let mut out = Vec::with_capacity(img.pixels.len() / 2 + 22);
    out.extend_from_slice(b"qoif");
    out.extend_from_slice(&img.width.to_be_bytes());
    out.extend_from_slice(&img.height.to_be_bytes());
    out.push(if has_alpha { 4 } else { 3 });
    out.push(0); // sRGB
    let mut px = [0u8, 0, 0, 255];
    let mut index = [[0u8; 4]; 64];
    let mut run = 0usize;
    let flush = |out: &mut Vec<u8>, run: &mut usize| {
        while *run > 0 {
            let take = (*run).min(62);
            out.push(0xC0 | (take as u8 - 1));
            *run -= take;
        }
    };
    for &p in &img.pixels {
        let cur = [(p >> 16) as u8, (p >> 8) as u8, p as u8, (p >> 24) as u8];
        if cur == px {
            run += 1;
            continue;
        }
        flush(&mut out, &mut run);
        let slot = (cur[0] as usize * 3
            + cur[1] as usize * 5
            + cur[2] as usize * 7
            + cur[3] as usize * 11)
            % 64;
        if index[slot] == cur {
            out.push(slot as u8);
        } else {
            index[slot] = cur;
            if cur[3] == px[3] {
                let dr = cur[0].wrapping_sub(px[0]);
                let dg = cur[1].wrapping_sub(px[1]);
                let db = cur[2].wrapping_sub(px[2]);
                let dr_dg = dr.wrapping_sub(dg);
                let db_dg = db.wrapping_sub(dg);
                if dr.wrapping_add(2) < 4 && dg.wrapping_add(2) < 4 && db.wrapping_add(2) < 4 {
                    out.push(
                        0x40 | (dr.wrapping_add(2) << 4)
                            | (dg.wrapping_add(2) << 2)
                            | db.wrapping_add(2),
                    );
                } else if dg.wrapping_add(32) < 64
                    && dr_dg.wrapping_add(8) < 16
                    && db_dg.wrapping_add(8) < 16
                {
                    out.push(0x80 | dg.wrapping_add(32));
                    out.push((dr_dg.wrapping_add(8) << 4) | db_dg.wrapping_add(8));
                } else {
                    out.push(0xFE);
                    out.extend_from_slice(&cur[0..3]);
                }
            } else {
                out.push(0xFF);
                out.extend_from_slice(&cur);
            }
        }
        px = cur;
    }
    flush(&mut out, &mut run);
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    out
}

// ---------------------------------------------------------------- TGA

struct TgaHead {
    id_len: usize,
    cmap_type: u8,
    img_type: u8,
    cmap_start: u16,
    cmap_len: u16,
    cmap_depth: u8,
    x_origin: u16,
    y_origin: u16,
    w: u16,
    h: u16,
    depth: u8,
    descriptor: u8,
}

fn tga_head(data: &[u8]) -> Option<TgaHead> {
    if data.len() < 18 {
        return None;
    }
    Some(TgaHead {
        id_len: data[0] as usize,
        cmap_type: data[1],
        img_type: data[2],
        cmap_start: u16::from_le_bytes([data[3], data[4]]),
        cmap_len: u16::from_le_bytes([data[5], data[6]]),
        cmap_depth: data[7],
        x_origin: u16::from_le_bytes([data[8], data[9]]),
        y_origin: u16::from_le_bytes([data[10], data[11]]),
        w: u16::from_le_bytes([data[12], data[13]]),
        h: u16::from_le_bytes([data[14], data[15]]),
        depth: data[16],
        descriptor: data[17],
    })
}

/// Conservative structural detection: only claim TGA when the header
/// is fully consistent (type/depth/origin/reserved bits) — random
/// data must not be misread as a photo.
pub fn is_tga(data: &[u8]) -> bool {
    let Some(hd) = tga_head(data) else {
        return false;
    };
    if !matches!(hd.img_type, 1 | 2 | 3 | 9 | 10 | 11) || hd.w == 0 || hd.h == 0 {
        return false;
    }
    if hd.cmap_type > 1 {
        return false;
    }
    // A non-zero origin is a display offset this viewer
    // does not honour; decoding as if it were (0,0)
    // misplaces the picture silently.
    if hd.x_origin != 0 || hd.y_origin != 0 {
        return false;
    }
    if hd.descriptor & 0xC0 != 0 {
        return false; // interleaving bits must be zero in practice
    }
    let alpha_bits = hd.descriptor & 0x0F;
    let depth_ok = match hd.img_type {
        1 | 9 => {
            hd.cmap_type == 1
                && matches!(hd.depth, 8 | 16)
                && matches!(hd.cmap_depth, 15 | 16 | 24 | 32)
        }
        3 | 11 => hd.cmap_type == 0 && matches!(hd.depth, 8 | 16),
        _ => matches!(hd.depth, 8 | 15 | 16 | 24 | 32),
    };
    if !depth_ok || alpha_bits > 8 {
        return false;
    }
    // Alpha bits must match the storage: 32bpp carries an
    // alpha byte (0 or 8 declared), grayscale 16bpp is
    // gray8+alpha8, truecolor 16bpp at most the top bit,
    // everything else none. A descriptor claiming 8 alpha
    // bits in a 24bpp file is forged geometry.
    let alpha_ok = match (hd.img_type, hd.depth) {
        // Colormapped: alpha lives in the map entry, so the
        // descriptor count follows the entry depth (32-bit
        // entry = 8 alpha bits, 16-bit = 1), not the index
        // depth. Keying on the index made a transparent
        // entry both undeclareable and unreadable.
        (1 | 9, _) => match hd.cmap_depth {
            32 => matches!(alpha_bits, 0 | 8),
            // 15-bit entries have no alpha bit to declare
            // (truecolor-15 already refuses it); declaring
            // one silently dropped the claimed channel.
            16 => alpha_bits <= 1,
            _ => alpha_bits == 0,
        },
        (3 | 11, 16) => matches!(alpha_bits, 0 | 8),
        (_, 32) => matches!(alpha_bits, 0 | 8),
        (_, 16) => alpha_bits <= 1,
        _ => alpha_bits == 0,
    };
    if !alpha_ok {
        return false;
    }
    if hd.cmap_type == 1 {
        // The colormap fields must be a real colormap for
        // every image type, not just colormapped ones: a
        // truecolor file carrying a map with a forged entry
        // depth fed short entries to the 32bpp pixel reader
        // and panicked. Start+length must fit the index
        // space the pixel depth can address.
        if hd.cmap_len == 0
            || !matches!(hd.cmap_depth, 15 | 16 | 24 | 32)
            || hd.cmap_start as u32 + hd.cmap_len as u32 > (1u32 << hd.depth.min(16))
        {
            return false;
        }
    } else if hd.cmap_start != 0 || hd.cmap_len != 0 || hd.cmap_depth != 0 {
        return false; // no map: the map fields are defined zero
    }
    // Pixel data must at least start inside the file.
    let cmap_bytes = if hd.cmap_type == 1 {
        hd.cmap_len as usize * (hd.cmap_depth as usize).div_ceil(8)
    } else {
        0
    };
    18 + hd.id_len + cmap_bytes < data.len()
}

fn tga_pixel(raw: &[u8], depth: u8, alpha_bits: u8) -> u32 {
    match depth {
        8 => argb(255, raw[0], raw[0], raw[0]),
        15 | 16 => {
            let v = u16::from_le_bytes([raw[0], raw[1]]);
            let expand = |c: u16| ((c << 3) | (c >> 2)) as u8;
            // Bit 15 is alpha only when the descriptor
            // declares an alpha bit; otherwise opaque.
            let a = if depth == 16 && alpha_bits > 0 && v & 0x8000 == 0 {
                0
            } else {
                255
            };
            argb(
                a,
                expand((v >> 10) & 31),
                expand((v >> 5) & 31),
                expand(v & 31),
            )
        }
        24 => argb(255, raw[2], raw[1], raw[0]),
        // 32: alpha byte counts only when declared.
        _ => argb(
            if alpha_bits > 0 { raw[3] } else { 255 },
            raw[2],
            raw[1],
            raw[0],
        ),
    }
}

pub fn decode_tga(data: &[u8]) -> Result<Image, String> {
    if !is_tga(data) {
        return Err("TGA: header is not a supported TGA variant".into());
    }
    let hd = tga_head(data).unwrap();
    let (w, h) = (hd.w as u32, hd.h as u32);
    let n = check_dims(w, h, "TGA")?;
    let mut pos = 18 + hd.id_len;
    // Colormap entries pre-decoded to ARGB.
    let mut cmap: Vec<u32> = Vec::new();
    if hd.cmap_type == 1 {
        let entry = (hd.cmap_depth as usize).div_ceil(8);
        for i in 0..hd.cmap_len as usize {
            let raw = data
                .get(pos + i * entry..pos + (i + 1) * entry)
                .ok_or("TGA: truncated colormap")?;
            // Map-entry alpha is honoured whether or not the
            // descriptor restates it.
            let cmap_alpha = match hd.cmap_depth {
                32 => 8,
                15 | 16 => 1,
                _ => 0,
            };
            cmap.push(tga_pixel(raw, hd.cmap_depth, cmap_alpha));
        }
        pos += hd.cmap_len as usize * entry;
    }
    let bytes = (hd.depth as usize).div_ceil(8);
    // Preflight against input size before allocating output:
    // uncompressed needs n*bytes; RLE's densest packet is
    // 128 pixels per (1 + bytes) input bytes.
    let remaining = data.len().saturating_sub(pos);
    let plausible = if matches!(hd.img_type, 9 | 10 | 11) {
        n <= remaining.saturating_mul(128) / (1 + bytes)
    } else {
        n.saturating_mul(bytes) <= remaining
    };
    if !plausible {
        return Err("TGA: pixel count exceeds the data present".into());
    }
    let read_px = |data: &[u8], pos: usize| -> Result<u32, String> {
        let raw = data
            .get(pos..pos + bytes)
            .ok_or("TGA: truncated pixel data")?;
        if matches!(hd.img_type, 1 | 9) {
            let idx = if bytes == 1 {
                raw[0] as usize
            } else {
                u16::from_le_bytes([raw[0], raw[1]]) as usize
            };
            let rel = idx
                .checked_sub(hd.cmap_start as usize)
                .ok_or("TGA: colormap index below cmap start")?;
            cmap.get(rel)
                .copied()
                .ok_or_else(|| "TGA: colormap index out of range".into())
        } else if matches!(hd.img_type, 3 | 11) && hd.depth == 16 {
            // Alpha byte counts only when the descriptor
            // declares it, as for truecolor: writers that
            // zero the descriptor rendered invisible.
            let a = if hd.descriptor & 0x0F > 0 {
                raw[1]
            } else {
                255
            };
            Ok(argb(a, raw[0], raw[0], raw[0]))
        } else {
            Ok(tga_pixel(raw, hd.depth, hd.descriptor & 0x0F))
        }
    };
    let mut stored = Vec::with_capacity(n);
    if matches!(hd.img_type, 9 | 10 | 11) {
        while stored.len() < n {
            let packet = *data.get(pos).ok_or("TGA: truncated RLE packet")?;
            pos += 1;
            let count = (packet & 0x7F) as usize + 1;
            if count > n - stored.len() {
                return Err("TGA: RLE packet overruns the image".into());
            }
            if stored.len() % w as usize + count > w as usize {
                // Packets do not cross scanlines (our encoder
                // never emits one); per-row readers would
                // resync and show a different picture.
                return Err("TGA: RLE packet crosses a scanline".into());
            }
            if packet & 0x80 != 0 {
                let px = read_px(data, pos)?;
                pos += bytes;
                stored.resize(stored.len() + count, px);
            } else {
                for _ in 0..count {
                    stored.push(read_px(data, pos)?);
                    pos += bytes;
                }
            }
        }
    } else {
        for _ in 0..n {
            stored.push(read_px(data, pos)?);
            pos += bytes;
        }
    }
    // Past the pixel data only a TGA 2.0 footer (optionally
    // preceded by developer/extension areas it points to)
    // may follow; other trailing bytes are appended junk.
    let remaining = data.len() - pos;
    if remaining != 0 {
        let footer_ok = remaining >= 26
            && &data[data.len() - 18..data.len() - 1] == b"TRUEVISION-XFILE."
            && data[data.len() - 1] == 0;
        if !footer_ok {
            return Err("TGA: trailing bytes after pixel data".into());
        }
        // The footer points at the extension/developer areas
        // between pixel data and footer. Bytes there that no
        // offset accounts for are appended junk smuggled
        // under a valid-looking footer.
        let footer_at = data.len() - 26;
        let ext_off =
            u32::from_le_bytes(data[footer_at..footer_at + 4].try_into().unwrap()) as usize;
        let dev_off =
            u32::from_le_bytes(data[footer_at + 4..footer_at + 8].try_into().unwrap()) as usize;
        for (name, off) in [("extension", ext_off), ("developer", dev_off)] {
            if off != 0 && (off < pos || off >= footer_at) {
                return Err(format!(
                    "TGA: footer {name} offset {off} outside the trailing area"
                ));
            }
        }
        // The areas the footer points to must account for
        // every byte between pixel data and footer: an offset
        // pointing at the last junk byte accounted for
        // nothing and smuggled the rest. Extension area size
        // is its first u16 (495 in TGA 2.0); the developer
        // directory is a u16 count plus 10-byte entries whose
        // data ranges are accounted too.
        let mut areas: Vec<(usize, usize)> = Vec::new();
        if ext_off != 0 {
            let size = data
                .get(ext_off..ext_off + 2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
                .ok_or("TGA: truncated extension area")?;
            if size != 495 {
                // Fixed-size area: a larger declared size
                // accounted for arbitrary junk bytes under a
                // valid-looking footer.
                return Err("TGA: extension area is not the TGA 2.0 495-byte layout".into());
            }
            areas.push((ext_off, ext_off + size));
        }
        if dev_off != 0 {
            let count = data
                .get(dev_off..dev_off + 2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
                .ok_or("TGA: truncated developer directory")?;
            let dir_end = dev_off + 2 + count * 10;
            if dir_end > footer_at {
                return Err("TGA: developer directory overruns the footer".into());
            }
            areas.push((dev_off, dir_end));
            for i in 0..count {
                let at = dev_off + 2 + i * 10;
                let off = u32::from_le_bytes(data[at + 2..at + 6].try_into().unwrap()) as usize;
                let size = u32::from_le_bytes(data[at + 6..at + 10].try_into().unwrap()) as usize;
                if off != 0 || size != 0 {
                    areas.push((off, off + size));
                }
            }
        }
        areas.sort_unstable();
        let mut cursor = pos;
        for (start, stop) in areas {
            if start != cursor || stop > footer_at || stop < start {
                return Err("TGA: unaccounted bytes before the TGA footer".into());
            }
            cursor = stop;
        }
        if cursor != footer_at {
            return Err("TGA: unaccounted bytes before the TGA footer".into());
        }
    }
    // Origin bits: bit5 top/bottom, bit4 right/left.
    let top = hd.descriptor & 0x20 != 0;
    let right = hd.descriptor & 0x10 != 0;
    let mut out = vec![0u32; n];
    for sy in 0..h as usize {
        let dy = if top { sy } else { h as usize - 1 - sy };
        for sx in 0..w as usize {
            let dx = if right { w as usize - 1 - sx } else { sx };
            out[dy * w as usize + dx] = stored[sy * w as usize + sx];
        }
    }
    Ok(Image::new(w, h, out))
}

// ---------------------------------------------------------------- ICO/CUR

/// ICO (type 1) / CUR (type 2) container magic.
pub fn is_ico(data: &[u8]) -> bool {
    data.len() >= 6
        && data[0..2] == [0, 0]
        && (data[2..4] == [1, 0] || data[2..4] == [2, 0])
        && u16::from_le_bytes([data[4], data[5]]) > 0
}

/// Largest entry of an ICO/CUR file: PNG-compressed entries go
/// through the render PNG decoder; BMP/DIB entries (1/4/8/24/32
/// bpp, XOR bitmap + AND mask) decode here. CUR hotspots are
/// parsed but not surfaced — a viewer shows the picture.
pub fn decode_ico(data: &[u8]) -> Result<Image, String> {
    if !is_ico(data) {
        return Err("ICO: bad header".into());
    }
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    if count > 256 {
        return Err(format!("ICO: implausible entry count {count}"));
    }
    // Pick the largest entry (0 byte = 256), preferring more
    // bits per pixel on ties.
    let dir_end = 6 + count * 16;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    // (area, bpp, offset, len, w, h, selection depth) per
    // entry: every entry is validated below, not just the
    // largest. Selection depth is the entry's real depth;
    // for CUR the directory field is hotspot-Y, and
    // maximising it chose a 1bpp entry over a 32bpp one.
    let mut entries: Vec<(u32, u16, usize, usize, u32, u32, u16)> = Vec::new();
    for i in 0..count {
        let e = 6 + i * 16;
        let entry = data.get(e..e + 16).ok_or("ICO: truncated directory")?;
        let w = if entry[0] == 0 { 256 } else { entry[0] as u32 };
        let h = if entry[1] == 0 { 256 } else { entry[1] as u32 };
        let bpp = u16::from_le_bytes([entry[6], entry[7]]);
        let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        // Every directory entry describes this file, not
        // just the largest: an entry pointing past EOF
        // was skipped and the icon reported clean.
        if offset.checked_add(len).is_none_or(|end| end > data.len()) || len == 0 {
            return Err(format!("ICO: entry {i} data is outside the file"));
        }
        if data[2] == 2 {
            // CUR: planes/bpp fields are the hotspot, which
            // must land inside the cursor it belongs to.
            let (hot_x, hot_y) = (u16::from_le_bytes([entry[4], entry[5]]) as u32, bpp as u32);
            if hot_x >= w || hot_y >= h {
                return Err(format!(
                    "CUR: entry {i} hotspot ({hot_x},{hot_y}) outside {w}x{h}"
                ));
            }
        } else {
            // ICO: colour-count byte must agree with the
            // depth (0 means 256), planes is 0 or 1.
            let planes = u16::from_le_bytes([entry[4], entry[5]]);
            if planes > 1 {
                return Err(format!("ICO: entry {i} planes {planes} is not 0 or 1"));
            }
            let colors = entry[2] as u32;
            if !matches!(bpp, 0 | 1 | 2 | 4 | 8 | 24 | 32) {
                return Err(format!(
                    "ICO: entry {i} directory depth {bpp}bpp is not a depth"
                ));
            }
            let colors_ok = match bpp {
                1 | 2 | 4 => colors == (1u32 << bpp),
                8 => colors == 0,
                _ => colors == 0,
            };
            if bpp != 0 && !colors_ok {
                return Err(format!(
                    "ICO: entry {i} colour count {colors} disagrees with {bpp}bpp"
                ));
            }
        }
        // Entry data overlapping the directory, or another
        // entry, is parser-confusion geometry: the directory
        // bytes would be decoded as an icon image.
        if offset < dir_end
            || ranges
                .iter()
                .any(|&(o, l)| offset < o + l && o < offset + len)
        {
            return Err(format!(
                "ICO: entry {i} data overlaps the directory or another entry"
            ));
        }
        ranges.push((offset, len));
        // Colour count / reserved bytes are defined zero;
        // CUR hotspots live in the planes/bpp fields, so
        // only the reserved byte is checked for both.
        if entry[3] != 0 {
            return Err(format!("ICO: entry {i} reserved byte is not zero"));
        }
        let entry_data = &data[offset..offset + len];
        let selection_depth = if entry_data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
            // PNG IHDR: bit depth x channels.
            let channels = match entry_data.get(25) {
                Some(0 | 3) => 1u16,
                Some(2) => 3,
                Some(4) => 2,
                Some(6) => 4,
                _ => 0,
            };
            entry_data.get(24).copied().unwrap_or(0) as u16 * channels
        } else if entry_data.len() >= 16 {
            u16::from_le_bytes([entry_data[14], entry_data[15]])
        } else {
            0
        };
        if data[2] == 2 {
            // CUR carries the same colour-count byte as
            // ICO; validate it against the entry's real
            // depth (the ICO branch checks its directory
            // depth, CUR's field is hotspot-Y).
            let colors = entry[2] as u32;
            // 0 = 256/unspecified, which real CUR writers
            // use at every depth; a nonzero count must
            // agree with the depth.
            let colors_ok = colors == 0
                || match selection_depth {
                    1 | 2 | 4 => colors == (1u32 << selection_depth),
                    _ => false,
                };
            if selection_depth != 0 && !colors_ok {
                return Err(format!(
                    "CUR: entry {i} colour count {colors} disagrees with {selection_depth}bpp"
                ));
            }
        }
        // Duplicate size+depth entries are ambiguous: the
        // first silently won and the second picture was
        // unreachable (audit already errors).
        if entries
            .iter()
            .any(|&(_, prev_bpp, _, _, prev_w, prev_h, _)| {
                (prev_w, prev_h, prev_bpp) == (w, h, bpp)
            })
        {
            return Err(format!(
                "ICO: entry {i} duplicates an earlier {w}x{h} entry"
            ));
        }
        entries.push((w * h, bpp, offset, len, w, h, selection_depth));
    }
    // Entry data must tile the file exactly from the end of
    // the directory: gaps before/between entries (and bytes
    // after the last) are accounted by nobody.
    ranges.sort_unstable();
    let mut cursor = dir_end;
    for (offset, len) in &ranges {
        if *offset != cursor {
            return Err("ICO: unaccounted bytes between directory entries".into());
        }
        cursor += len;
    }
    if cursor != data.len() {
        return Err("ICO: trailing bytes after the last entry".into());
    }
    // Decode every entry, returning the largest: a garbage
    // non-chosen entry rode along in an icon reported clean.
    // Entries are at most 256x256 and at most 256 of them, so
    // validating all is bounded work.
    let mut best: Option<((u32, u16), Image)> = None;
    for (area, dir_bpp, offset, len, entry_w, entry_h, selection_depth) in entries {
        let entry = &data[offset..offset + len];
        let img = decode_ico_entry(data[2] == 1, dir_bpp, entry, entry_w, entry_h)?;
        if best
            .as_ref()
            .is_none_or(|(key, _)| (area, selection_depth) > *key)
        {
            best = Some(((area, selection_depth), img));
        }
    }
    return best
        .map(|(_, img)| img)
        .ok_or("ICO: no readable entry".into());
}

fn decode_ico_entry(
    is_ico: bool,
    dir_bpp: u16,
    entry: &[u8],
    entry_w: u32,
    entry_h: u32,
) -> Result<Image, String> {
    if entry.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        // IHDR preflight before decoding: a 1x1 directory
        // entry wrapping a 10000x10000 PNG forced a 400 MB
        // allocation before the size check below rejected it.
        if entry.len() < 24 || &entry[12..16] != b"IHDR" {
            return Err("ICO: PNG entry has no IHDR".into());
        }
        {
            let pw = u32::from_be_bytes(entry[16..20].try_into().unwrap());
            let ph = u32::from_be_bytes(entry[20..24].try_into().unwrap());
            if pw != entry_w || ph != entry_h {
                return Err(format!(
                    "ICO: PNG entry is {pw}x{ph}, directory says {entry_w}x{entry_h}"
                ));
            }
            // Directory depth must agree with the PNG it
            // describes (IHDR bit depth x channels), as it
            // already must for DIB entries.
            if is_ico && dir_bpp != 0 {
                if entry.len() < 26 {
                    return Err("ICO: PNG entry has a truncated IHDR".into());
                }
                let channels = match entry[25] {
                    0 | 3 => 1u16,
                    2 => 3,
                    4 => 2,
                    6 => 4,
                    other => {
                        return Err(format!("ICO: PNG entry colour type {other} is not valid"));
                    }
                };
                let png_bpp = entry[24] as u16 * channels;
                if dir_bpp != png_bpp {
                    return Err(format!(
                        "ICO: directory says {dir_bpp}bpp, PNG entry is {png_bpp}bpp"
                    ));
                }
            }
        }
        // Entry tiling is exact, but bytes past the PNG
        // IEND inside the entry are unaccounted payload
        // the render decoder accepts silently.
        {
            let mut pos = 8usize;
            let mut exact = false;
            while pos + 8 <= entry.len() {
                let len = u32::from_be_bytes(entry[pos..pos + 4].try_into().unwrap()) as usize;
                let kind = &entry[pos + 4..pos + 8];
                let Some(end) = pos.checked_add(12).and_then(|v| v.checked_add(len)) else {
                    break;
                };
                if end > entry.len() {
                    break;
                }
                if kind == b"IEND" {
                    exact = len == 0 && end == entry.len();
                    break;
                }
                pos = end;
            }
            if !exact {
                return Err("ICO: PNG entry does not end exactly at IEND".into());
            }
        }
        let img = render::decode_image(entry).map_err(|e| format!("ICO PNG entry: {e}"))?;
        // The directory entry is the size contract; a PNG
        // claiming different dimensions is a corrupt icon,
        // not a bigger picture than the entry advertised.
        if img.width != entry_w || img.height != entry_h {
            return Err(format!(
                "ICO: PNG entry is {}x{}, directory says {entry_w}x{entry_h}",
                img.width, img.height
            ));
        }
        return Ok(img);
    }
    let img = decode_ico_dib(entry, entry_w, entry_h)?;
    // Directory bpp (ICO only; CUR stores hotspot Y there)
    // must agree with the DIB it describes.
    if is_ico && dir_bpp != 0 {
        let dib_bpp = u16::from_le_bytes([entry[14], entry[15]]);
        if dir_bpp != dib_bpp {
            return Err(format!(
                "ICO: directory says {dir_bpp}bpp, DIB says {dib_bpp}bpp"
            ));
        }
    }
    Ok(img)
}

fn decode_ico_dib(d: &[u8], entry_w: u32, entry_h: u32) -> Result<Image, String> {
    if d.len() < 40 {
        return Err("ICO: truncated DIB header".into());
    }
    let header_size = u32::from_le_bytes(d[0..4].try_into().unwrap());
    // BITMAPINFOHEADER (40) and its V2-V5 successors;
    // an arbitrary size shifts the palette into bytes
    // that are not a palette.
    if !matches!(header_size, 40 | 52 | 56 | 108 | 124) {
        return Err(format!("ICO: unsupported DIB header size {header_size}"));
    }
    let width = i32::from_le_bytes(d[4..8].try_into().unwrap());
    let height2 = i32::from_le_bytes(d[8..12].try_into().unwrap());
    let planes = u16::from_le_bytes([d[12], d[13]]);
    let bpp = u16::from_le_bytes([d[14], d[15]]);
    let compression = u32::from_le_bytes(d[16..20].try_into().unwrap());
    if planes != 1 || compression != 0 {
        return Err(format!(
            "ICO: unsupported planes {planes} / compression {compression}"
        ));
    }
    if (d.len() as u32) < header_size {
        return Err("ICO: truncated extended DIB header".into());
    }
    // Extended-header fields past byte 40, mirroring
    // BMP audit: negative ppm, bitfield masks under
    // BI_RGB, unknown CSType, negative gamma, bad V5
    // intent/reserved/profile were unchecked payload.
    let le32 = |at: usize| u32::from_le_bytes(d[at..at + 4].try_into().unwrap());
    if (le32(24) as i32) < 0 || (le32(28) as i32) < 0 {
        return Err("ICO: negative pixels-per-metre in DIB".into());
    }
    let mask_fields: &[usize] = match header_size {
        52 => &[40, 44, 48],
        56 | 108 | 124 => &[40, 44, 48, 52],
        _ => &[],
    };
    if mask_fields.iter().any(|&at| le32(at) != 0) {
        return Err("ICO: bitfield masks present under BI_RGB".into());
    }
    if matches!(header_size, 108 | 124) {
        let cstype = &d[56..60];
        if !matches!(cstype, b"sRGB" | b"Win " | [0, 0, 0, 0]) {
            return Err("ICO: DIB CSType is not sRGB/Win/zero (no room for a profile)".into());
        }
        if [96usize, 100, 104].iter().any(|&at| (le32(at) as i32) < 0) {
            return Err("ICO: negative gamma in DIB".into());
        }
    }
    if header_size == 124 {
        if !matches!(le32(108), 0 | 1 | 2 | 4 | 8) {
            return Err("ICO: DIB intent is not an LCS_GM value".into());
        }
        if le32(112) != 0 || le32(116) != 0 || le32(120) != 0 {
            return Err("ICO: DIB profile/reserved fields are not zero".into());
        }
    }
    if width <= 0 || height2 <= 0 || height2 % 2 != 0 {
        return Err("ICO: bad DIB dimensions".into());
    }
    let (w, h) = (width as u32, (height2 / 2) as u32);
    if w != entry_w || h != entry_h {
        return Err(format!(
            "ICO: DIB is {w}x{h}, directory says {entry_w}x{entry_h}"
        ));
    }
    let n = check_dims(w, h, "ICO")?;
    if !matches!(bpp, 1 | 4 | 8 | 24 | 32) {
        return Err(format!("ICO: unsupported bit depth {bpp}"));
    }
    let colors_used = u32::from_le_bytes(d[32..36].try_into().unwrap());
    if bpp <= 8 && colors_used > (1u32 << bpp) {
        return Err(format!(
            "ICO: colors_used {colors_used} exceeds {bpp}bpp palette"
        ));
    }
    if bpp > 8 && colors_used != 0 {
        // No palette follows a truecolor DIB; a nonzero
        // colors_used describes bytes that are not there.
        return Err(format!(
            "ICO: colors_used {colors_used} on a {bpp}bpp DIB with no palette"
        ));
    }
    let important_colors = u32::from_le_bytes(d[36..40].try_into().unwrap());
    let palette_entries = if bpp <= 8 {
        if colors_used == 0 {
            1u32 << bpp
        } else {
            colors_used
        }
    } else {
        0
    };
    if important_colors > palette_entries {
        return Err(format!(
            "ICO: important colors {important_colors} exceeds the palette"
        ));
    }
    let palette_len = if bpp <= 8 {
        if colors_used == 0 {
            1usize << bpp
        } else {
            colors_used as usize
        }
    } else {
        0
    };
    let palette_at = header_size as usize;
    let xor_at = palette_at + palette_len * 4;
    let xor_row = ((w as usize * bpp as usize + 31) / 32) * 4;
    let mask_at = xor_at + xor_row * h as usize;
    let mask_row = ((w as usize + 31) / 32) * 4;
    if d.len() < mask_at {
        return Err("ICO: truncated XOR bitmap".into());
    }
    // Declared image size (0 = unspecified, common in the
    // wild) must otherwise agree with the XOR+AND bitmaps
    // actually present.
    let image_size = u32::from_le_bytes(d[20..24].try_into().unwrap()) as usize;
    let xor_bytes = xor_row * h as usize;
    let mask_bytes = mask_row * h as usize;
    if image_size != 0 && image_size != xor_bytes && image_size != xor_bytes + mask_bytes {
        return Err(format!(
            "ICO: declared image size {image_size} disagrees with the bitmaps"
        ));
    }
    // Reserved/padding bytes are defined zero: nonzero
    // bytes there are smuggled payload in a "clean" icon.
    for i in 0..palette_len {
        let at = palette_at + i * 4 + 3;
        if d.get(at).is_some_and(|&b| b != 0) {
            return Err("ICO: palette reserved byte is not zero".into());
        }
    }
    let xor_used = (w as usize * bpp as usize).div_ceil(8);
    if xor_used < xor_row {
        for y in 0..h as usize {
            let row = xor_at + y * xor_row;
            if d.get(row + xor_used..row + xor_row)
                .is_some_and(|pad| pad.iter().any(|&b| b != 0))
            {
                return Err("ICO: XOR row padding is not zero".into());
            }
        }
    }
    // Sub-byte padding bits inside the final used XOR
    // byte (1bpp/4bpp widths that do not fill it) are
    // padding too, not pixels.
    if bpp < 8 {
        let bits_used = (w as usize * bpp as usize) % 8;
        if bits_used != 0 {
            let pad_mask = (1u8 << (8 - bits_used)) - 1;
            for y in 0..h as usize {
                let row = xor_at + y * xor_row;
                if d.get(row + xor_used - 1).is_some_and(|b| b & pad_mask != 0) {
                    return Err("ICO: XOR sub-byte padding bits are not zero".into());
                }
            }
        }
    }
    let palette = |idx: usize| -> Result<u32, String> {
        // An index past the declared palette is corrupt data,
        // not a black pixel: silently substituting black is a
        // false decode of a truncated/forged icon.
        if idx >= palette_len {
            return Err(format!(
                "ICO: palette index {idx} beyond {palette_len}-entry palette"
            ));
        }
        let at = palette_at + idx * 4;
        match d.get(at..at + 4) {
            Some(c) => Ok(argb(255, c[2], c[1], c[0])),
            None => Err("ICO: truncated palette".into()),
        }
    };
    let mut out = vec![0u32; n];
    let mut any_alpha = false;
    for y in 0..h {
        // DIB rows are bottom-up.
        let row = xor_at + (h - 1 - y) as usize * xor_row;
        for x in 0..w {
            let px = match bpp {
                32 => {
                    let at = row + x as usize * 4;
                    let c = d.get(at..at + 4).ok_or("ICO: truncated pixels")?;
                    if c[3] != 0 {
                        any_alpha = true;
                    }
                    argb(c[3], c[2], c[1], c[0])
                }
                24 => {
                    let at = row + x as usize * 3;
                    let c = d.get(at..at + 3).ok_or("ICO: truncated pixels")?;
                    argb(255, c[2], c[1], c[0])
                }
                8 => palette(d[row + x as usize] as usize)?,
                4 => {
                    let byte = d[row + x as usize / 2];
                    palette(if x % 2 == 0 {
                        (byte >> 4) as usize
                    } else {
                        (byte & 0x0f) as usize
                    })?
                }
                _ => {
                    let byte = d[row + x as usize / 8];
                    palette(((byte >> (7 - x % 8)) & 1) as usize)?
                }
            };
            out[(y * w + x) as usize] = px;
        }
    }
    // Legacy 32bpp icons leave alpha zero everywhere: that
    // means opaque, with the AND mask cutting transparency.
    // (Leap-2 review: mask-only handling left every unmasked
    // pixel transparent too.)
    if bpp == 32 && !any_alpha {
        for px in &mut out {
            *px |= 0xff00_0000;
        }
    }
    // AND mask: 1 = transparent. Applied when present and the
    // XOR bitmap carries no usable alpha of its own.
    // A partially present AND mask is truncation, not an
    // opaque icon: ignoring the rows that are there
    // invents transparency facts. (A wholly absent mask
    // stays tolerated for legacy writers.)
    if d.len() > mask_at && d.len() < mask_at + mask_row * h as usize {
        return Err("ICO: truncated AND mask".into());
    }
    if d.len() > mask_at + mask_row * h as usize {
        return Err("ICO: trailing bytes after AND mask".into());
    }
    if d.len() >= mask_at + mask_row * h as usize {
        let mask_used = (w as usize).div_ceil(8);
        // AND-mask bits past the width inside the final
        // used byte are padding, like the row bytes.
        if w % 8 != 0 {
            let pad_mask = (1u8 << (8 - (w % 8))) - 1;
            for y in 0..h as usize {
                let row = mask_at + y * mask_row;
                if d[row + mask_used - 1] & pad_mask != 0 {
                    return Err("ICO: AND mask padding bits are not zero".into());
                }
            }
        }
        if mask_used < mask_row {
            for y in 0..h as usize {
                let row = mask_at + y * mask_row;
                if d[row + mask_used..row + mask_row].iter().any(|&b| b != 0) {
                    return Err("ICO: AND mask row padding is not zero".into());
                }
            }
        }
    }
    if !any_alpha && d.len() >= mask_at + mask_row * h as usize {
        for y in 0..h {
            let row = mask_at + (h - 1 - y) as usize * mask_row;
            for x in 0..w {
                let byte = d[row + x as usize / 8];
                if (byte >> (7 - x % 8)) & 1 == 1 {
                    out[(y * w + x) as usize] &= 0x00ff_ffff;
                }
            }
        }
    }
    Ok(Image::new(w, h, out))
}

// ---------------------------------------------------------------- PBM

pub fn is_pbm(data: &[u8]) -> bool {
    data.len() >= 3
        && data[0] == b'P'
        && matches!(data[1], b'1' | b'4')
        && data[2].is_ascii_whitespace()
}

/// Netpbm PBM (P1 plain / P4 raw): 1 = black, 0 = white.
/// The gallery listed .pbm and format_name recognised the
/// magic, but no decoder claimed it — every PBM failed to
/// open. Strict like the other own decoders: exact raster
/// length, zero pad bits, no trailing payload.
pub fn decode_pbm(data: &[u8]) -> Result<Image, String> {
    if !is_pbm(data) {
        return Err("PBM: bad magic".into());
    }
    let binary = data[1] == b'4';
    let mut pos = 2usize;
    let next_token = |pos: &mut usize| -> Result<u32, String> {
        loop {
            while *pos < data.len() && data[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            if *pos < data.len() && data[*pos] == b'#' {
                while *pos < data.len() && data[*pos] != b'\n' {
                    *pos += 1;
                }
            } else {
                break;
            }
        }
        let start = *pos;
        while *pos < data.len() && data[*pos].is_ascii_digit() {
            *pos += 1;
        }
        if start == *pos || *pos - start > 10 {
            return Err("PBM: bad header token".into());
        }
        std::str::from_utf8(&data[start..*pos])
            .unwrap()
            .parse::<u32>()
            .map_err(|_| "PBM: bad header token".to_string())
    };
    let w = next_token(&mut pos)?;
    let h = next_token(&mut pos)?;
    let n = check_dims(w, h, "PBM")?;
    // Allocate only after the raster proves its length:
    // a 100M-pixel claim over a tiny file must not
    // materialise the pixel buffer first.
    let mut out: Vec<u32> = Vec::new();
    if binary {
        // Exactly one whitespace separator before the raster.
        if pos >= data.len() || !data[pos].is_ascii_whitespace() {
            return Err("PBM: missing raster separator".into());
        }
        let raster = &data[pos + 1..];
        let row = (w as usize).div_ceil(8);
        if raster.len() != row * h as usize {
            return Err("PBM: raster length disagrees with geometry".into());
        }
        if w % 8 != 0 {
            let pad_mask = (1u8 << (8 - (w % 8))) - 1;
            for y in 0..h as usize {
                if raster[y * row + row - 1] & pad_mask != 0 {
                    return Err("PBM: row padding bits are not zero".into());
                }
            }
        }
        out = vec![0u32; n];
        for y in 0..h {
            for x in 0..w {
                let byte = raster[y as usize * row + x as usize / 8];
                let black = (byte >> (7 - x % 8)) & 1 == 1;
                out[(y * w + x) as usize] = if black { 0xFF00_0000 } else { 0xFFFF_FFFF };
            }
        }
    } else {
        // Push as samples arrive (bounded by input size),
        // never pre-size from the claimed geometry.
        out.reserve(n.min(data.len()));
        let mut count = 0usize;
        while pos < data.len() {
            let b = data[pos];
            pos += 1;
            match b {
                b'0' | b'1' => {
                    if count >= n {
                        return Err("PBM: more samples than geometry".into());
                    }
                    out.push(if b == b'1' { 0xFF00_0000 } else { 0xFFFF_FFFF });
                    count += 1;
                }
                b'#' => {
                    while pos < data.len() && data[pos] != b'\n' {
                        pos += 1;
                    }
                }
                _ if b.is_ascii_whitespace() => {}
                _ => return Err("PBM: sample is not 0/1".into()),
            }
        }
        if count != n {
            return Err("PBM: fewer samples than geometry".into());
        }
    }
    Ok(Image::new(w, h, out))
}

// ---------------------------------------------------------------- PAM/PFM

pub fn is_pam(data: &[u8]) -> bool {
    data.starts_with(b"P7\n") || data.starts_with(b"P7\r\n")
}

/// Netpbm PAM (P7): WIDTH/HEIGHT/DEPTH/MAXVAL/TUPLTYPE header,
/// 1-4 channels (gray, gray+alpha, RGB, RGBA), maxval up to
/// 65535 (two-byte big-endian samples above 255).
pub fn decode_pam(data: &[u8]) -> Result<Image, String> {
    if !is_pam(data) {
        return Err("PAM: bad magic".into());
    }
    // Locate the ENDHDR *line* in bytes first: the binary
    // body that follows is not UTF-8 and must not poison
    // header parsing, and a comment merely mentioning
    // ENDHDR is not the end of the header.
    let scan = &data[..data.len().min(65_536)];
    let mut head_len = None;
    let mut at = 0usize;
    while at < scan.len() {
        let line_end = scan[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| at + i)
            .unwrap_or(scan.len());
        let line = &scan[at..line_end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line == b"ENDHDR" {
            head_len = Some(line_end);
            break;
        }
        at = line_end + 1;
    }
    let head_len = head_len.ok_or("PAM: missing ENDHDR")?;
    let text = std::str::from_utf8(&data[..head_len])
        .map_err(|_| "PAM: header is not text".to_string())?;
    let (mut w, mut h, mut depth, mut maxval) = (0u32, 0u32, 0u32, 0u32);
    let mut tupl = String::new();
    let mut seen: Vec<&str> = Vec::new();
    // Header text hygiene: control/bidi bytes in a comment
    // or value are log injection the writer never emits.
    if text.chars().any(|c| {
        // NBSP & friends are not PAM grammar whitespace;
        // Unicode trim/split_whitespace accepted them.
        (c.is_whitespace() && !matches!(c, ' ' | '\n' | '\r' | '\t'))
            || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(
                c,
                '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}'
                    | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
    }) {
        return Err("PAM: header carries control/bidi text".into());
    }
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line == "ENDHDR" {
            break;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if index == 0 && line == "P7" {
            continue; // the magic itself
        }
        if line == "P7" {
            // The magic is the first line only; a second
            // P7 is a conflicting header, not a comment.
            return Err("PAM: duplicate P7 magic".into());
        }
        let mut parts = line.split_whitespace();
        let (key, value) = (parts.next(), parts.next());
        if let Some(key) = key {
            if matches!(key, "WIDTH" | "HEIGHT" | "DEPTH" | "MAXVAL" | "TUPLTYPE") {
                if seen.contains(&key) {
                    return Err(format!("PAM: duplicate {key}"));
                }
                seen.push(key);
            }
        }
        // Extra tokens on a known line, or a signed/plus
        // number, are not the header the writer claimed.
        if matches!(
            key,
            Some("WIDTH" | "HEIGHT" | "DEPTH" | "MAXVAL" | "TUPLTYPE")
        ) && parts.next().is_some()
        {
            return Err("PAM: extra tokens on header line".into());
        }
        let num = |v: &str| -> Result<u32, String> {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err("PAM: bad numeric header value".into());
            }
            v.parse()
                .map_err(|_| "PAM: bad numeric header value".into())
        };
        match (key, value) {
            (Some("WIDTH"), Some(v)) => w = num(v)?,
            (Some("HEIGHT"), Some(v)) => h = num(v)?,
            (Some("DEPTH"), Some(v)) => depth = num(v)?,
            (Some("MAXVAL"), Some(v)) => maxval = num(v)?,
            (Some("TUPLTYPE"), Some(v)) => tupl = v.to_string(),
            (Some("WIDTH" | "HEIGHT" | "DEPTH" | "MAXVAL" | "TUPLTYPE"), None) => {
                return Err("PAM: header key without a value".into());
            }
            // Unknown keys (including lowercase spellings
            // of known ones, which conflict silently) are
            // not the header the writer claimed: refuse,
            // never silently drop.
            _ => return Err("PAM: unknown header line".into()),
        }
    }
    // Body starts after ENDHDR's line ending (LF or CRLF;
    // counting line lengths undercounts CRLF headers and
    // shifts the binary body — Leap-2 review).
    let mut body_at = head_len;
    if data.get(body_at) == Some(&b'\n') {
        body_at += 1;
    }
    if !(1..=4).contains(&depth) || maxval == 0 || maxval > 65535 {
        return Err(format!("PAM: unsupported DEPTH {depth} / MAXVAL {maxval}"));
    }
    // TUPLTYPE, when present, must agree with DEPTH: a
    // DEPTH 3 / TUPLTYPE GRAYSCALE file decoded as RGB is a
    // silent mis-decode, not a tolerant read.
    if !tupl.is_empty() {
        let want = match tupl.as_str() {
            "BLACKANDWHITE" | "GRAYSCALE" => 1,
            "BLACKANDWHITE_ALPHA" | "GRAYSCALE_ALPHA" => 2,
            "RGB" => 3,
            "RGB_ALPHA" => 4,
            _ => return Err(format!("PAM: unknown TUPLTYPE {tupl}")),
        };
        if want != depth {
            return Err(format!("PAM: TUPLTYPE {tupl} disagrees with DEPTH {depth}"));
        }
        if tupl.starts_with("BLACKANDWHITE") && maxval != 1 {
            return Err(format!("PAM: BLACKANDWHITE with MAXVAL {maxval} (spec: 1)"));
        }
    }
    let n = check_dims(w, h, "PAM")?;
    let bytes_per = if maxval > 255 { 2 } else { 1 };
    let need = n * depth as usize * bytes_per;
    let body = data.get(body_at..).ok_or("PAM: truncated body")?;
    if body.len() < need {
        return Err("PAM: truncated body".into());
    }
    if body.len() > need {
        return Err("PAM: trailing bytes after body".into());
    }
    // A sample above MAXVAL is corrupt data, not a bright
    // pixel to clamp.
    for i in 0..n * depth as usize {
        let v = if bytes_per == 2 {
            u16::from_be_bytes([body[i * 2], body[i * 2 + 1]]) as u32
        } else {
            body[i] as u32
        };
        if v > maxval {
            return Err(format!("PAM: sample {v} exceeds MAXVAL {maxval}"));
        }
    }
    let sample = |i: usize| -> u8 {
        let v = if bytes_per == 2 {
            u16::from_be_bytes([body[i * 2], body[i * 2 + 1]]) as u32
        } else {
            body[i] as u32
        };
        ((v * 255 + maxval / 2) / maxval).min(255) as u8
    };
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let base = i * depth as usize;
        let px = match depth {
            1 => {
                let g = sample(base);
                argb(255, g, g, g)
            }
            2 => {
                let g = sample(base);
                argb(sample(base + 1), g, g, g)
            }
            3 => argb(255, sample(base), sample(base + 1), sample(base + 2)),
            _ => argb(
                sample(base + 3),
                sample(base),
                sample(base + 1),
                sample(base + 2),
            ),
        };
        out.push(px);
    }
    Ok(Image::new(w, h, out))
}

pub fn is_pfm(data: &[u8]) -> bool {
    data.starts_with(b"PF\n")
        || data.starts_with(b"Pf\n")
        || data.starts_with(b"PF\r")
        || data.starts_with(b"Pf\r")
}

/// Portable FloatMap: PF (RGB) / Pf (gray) float32 samples,
/// bottom-up rows, scale sign selects endianness. Values are
/// clamped to 0..=1 for display (no tone mapping claimed).
pub fn decode_pfm(data: &[u8]) -> Result<Image, String> {
    if !is_pfm(data) {
        return Err("PFM: bad magic".into());
    }
    let color = data[1] == b'F';
    // Three whitespace-separated header tokens after the magic;
    // '#' comments may appear between them.
    let mut pos = 2usize;
    let mut tokens: Vec<String> = Vec::new();
    while tokens.len() < 3 {
        // Header scan cap: width/height/scale tokens are a few
        // dozen bytes at most; an unbounded token or comment
        // run is a copy-amplification vector (lossy String of
        // the whole file) before any dimension check runs.
        if pos > 65_536 {
            return Err("PFM: header exceeds 64 KiB".into());
        }
        while pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < data.len() && data[pos] == b'#' {
            while pos < data.len() && data[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        let start = pos;
        while pos < data.len() && !data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if start == pos {
            return Err("PFM: truncated header".into());
        }
        if pos - start > 64 {
            return Err("PFM: header token too long".into());
        }
        tokens.push(String::from_utf8_lossy(&data[start..pos]).into_owned());
    }
    // One whitespace byte separates header from binary body;
    // a CRLF pair is that one separator (Leap-2 review).
    if data.get(pos) == Some(&b'\r') && data.get(pos + 1) == Some(&b'\n') {
        pos += 2;
    } else {
        pos += 1;
    }
    // Exact header grammar (as PAM): unsigned decimal
    // dimensions, and a scale with digits on both sides
    // of any decimal point. `+1` / `-.5` are not headers
    // a PFM writer produced.
    let dim = |t: &str| -> Result<u32, String> {
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return Err("PFM: bad dimension".into());
        }
        t.parse().map_err(|_| "PFM: bad dimension".to_string())
    };
    let w = dim(&tokens[0])?;
    let h = dim(&tokens[1])?;
    let scale_token = tokens[2].strip_prefix('-').unwrap_or(&tokens[2]);
    let (mantissa, exponent) = match scale_token.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (scale_token, None),
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some((int, frac)) => {
            !int.is_empty()
                && int.bytes().all(|b| b.is_ascii_digit())
                && !frac.is_empty()
                && frac.bytes().all(|b| b.is_ascii_digit())
        }
        None => !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit()),
    };
    let exponent_ok = exponent.is_none_or(|e| {
        let e = e.strip_prefix(['-', '+']).unwrap_or(e);
        !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit())
    });
    if !mantissa_ok || !exponent_ok {
        return Err("PFM: bad scale".into());
    }
    let scale: f32 = tokens[2].parse().map_err(|_| "PFM: bad scale")?;
    if scale == 0.0 || !scale.is_finite() {
        return Err("PFM: bad scale".into());
    }
    let n = check_dims(w, h, "PFM")?;
    let channels = if color { 3 } else { 1 };
    let body = data.get(pos..).ok_or("PFM: truncated body")?;
    if body.len() < n * channels * 4 {
        return Err("PFM: truncated body".into());
    }
    if body.len() > n * channels * 4 {
        return Err("PFM: trailing bytes after body".into());
    }
    let little = scale < 0.0;
    let gain = scale.abs();
    // NaN/infinite samples are corrupt float data, not
    // black pixels: rendering them as 0 invents picture
    // content the file does not contain.
    let raw_sample = |i: usize| -> f32 {
        let bytes: [u8; 4] = body[i * 4..i * 4 + 4].try_into().unwrap();
        if little {
            f32::from_le_bytes(bytes)
        } else {
            f32::from_be_bytes(bytes)
        }
    };
    if (0..n * channels).any(|i| !raw_sample(i).is_finite()) {
        return Err("PFM: non-finite sample".into());
    }
    let sample = |i: usize| -> u8 {
        let v = raw_sample(i) * gain;
        (v.clamp(0.0, 1.0) * 255.0).round() as u8
    };
    let mut out = vec![0u32; n];
    for y in 0..h {
        let src_y = h - 1 - y; // PFM rows are bottom-up
        for x in 0..w {
            let base = (src_y as usize * w as usize + x as usize) * channels;
            out[(y * w + x) as usize] = if color {
                argb(255, sample(base), sample(base + 1), sample(base + 2))
            } else {
                let g = sample(base);
                argb(255, g, g, g)
            };
        }
    }
    Ok(Image::new(w, h, out))
}

// ---------------------------------------------------------------- farbfeld

pub fn is_farbfeld(data: &[u8]) -> bool {
    data.starts_with(b"farbfeld")
}

/// farbfeld (suckless): magic + BE u32 dims + RGBA u16 BE
/// samples, shown at 8 bits per channel (high byte).
pub fn decode_farbfeld(data: &[u8]) -> Result<Image, String> {
    if !is_farbfeld(data) || data.len() < 16 {
        return Err("farbfeld: truncated header".into());
    }
    let w = u32::from_be_bytes(data[8..12].try_into().unwrap());
    let h = u32::from_be_bytes(data[12..16].try_into().unwrap());
    let n = check_dims(w, h, "farbfeld")?;
    let body = &data[16..];
    if body.len() < n * 8 {
        return Err("farbfeld: truncated body".into());
    }
    if body.len() > n * 8 {
        return Err("farbfeld: trailing bytes after body".into());
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let c = &body[i * 8..i * 8 + 8];
        out.push(argb(c[6], c[0], c[2], c[4]));
    }
    Ok(Image::new(w, h, out))
}

/// Encode farbfeld: magic + BE dims + RGBA u16 BE samples
/// (8-bit channels replicated into both bytes, so the
/// decoder's high-byte read round-trips exactly; alpha kept).
pub fn encode_farbfeld(img: &Image) -> Vec<u8> {
    if img.width == 0
        || img.height == 0
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(16 + img.pixels.len() * 8);
    out.extend_from_slice(b"farbfeld");
    out.extend_from_slice(&img.width.to_be_bytes());
    out.extend_from_slice(&img.height.to_be_bytes());
    for px in &img.pixels {
        for shift in [16, 8, 0, 24] {
            let c = ((px >> shift) & 0xff) as u8;
            out.extend_from_slice(&[c, c]);
        }
    }
    out
}

/// Encode Netpbm PAM (P7, RGB_ALPHA, MAXVAL 255). Alpha kept.
pub fn encode_pam(img: &Image) -> Vec<u8> {
    if img.width == 0
        || img.height == 0
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return Vec::new();
    }
    let mut out = format!(
        "P7\nWIDTH {}\nHEIGHT {}\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n",
        img.width, img.height
    )
    .into_bytes();
    out.reserve(img.pixels.len() * 4);
    for px in &img.pixels {
        out.extend_from_slice(&[
            ((px >> 16) & 0xff) as u8,
            ((px >> 8) & 0xff) as u8,
            (px & 0xff) as u8,
            ((px >> 24) & 0xff) as u8,
        ]);
    }
    out
}

// ---------------------------------------------------------- TGA encode

/// Encode truecolor RLE TGA (type 10, 32 bpp BGRA, top-left
/// origin). Alpha is preserved; run-length packets never cross
/// a scanline, as the spec requires. Returns empty for a
/// malformed image (zero/mismatched dims, >u16 extents).
pub fn encode_tga(img: &Image) -> Vec<u8> {
    let (w, h) = (img.width, img.height);
    if w == 0
        || h == 0
        || w > u16::MAX as u32
        || h > u16::MAX as u32
        || img.pixels.len() as u64 != w as u64 * h as u64
    {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(18 + img.pixels.len() * 2);
    out.extend_from_slice(&[
        0,  // id length
        0,  // no colormap
        10, // RLE truecolor
        0, 0, // colormap origin
        0, 0, // colormap length
        0, // colormap depth
        0, 0, // x origin
        0, 0, // y origin
    ]);
    out.extend_from_slice(&(w as u16).to_le_bytes());
    out.extend_from_slice(&(h as u16).to_le_bytes());
    out.push(32); // bits per pixel
    out.push(0x28); // 8 alpha bits + top-left origin
    let bgra = |px: u32| {
        [
            (px & 0xff) as u8,
            ((px >> 8) & 0xff) as u8,
            ((px >> 16) & 0xff) as u8,
            ((px >> 24) & 0xff) as u8,
        ]
    };
    for y in 0..h as usize {
        let row = &img.pixels[y * w as usize..(y + 1) * w as usize];
        let mut x = 0;
        while x < row.len() {
            // Run of identical pixels?
            let mut run = 1;
            while x + run < row.len() && row[x + run] == row[x] && run < 128 {
                run += 1;
            }
            if run >= 2 {
                out.push(0x80 | (run as u8 - 1));
                out.extend_from_slice(&bgra(row[x]));
                x += run;
            } else {
                // Raw packet until a run of 2+ starts.
                let start = x;
                x += 1;
                while x < row.len() && x - start < 128 {
                    if x + 1 < row.len() && row[x + 1] == row[x] {
                        break;
                    }
                    x += 1;
                }
                out.push((x - start) as u8 - 1);
                for px in &row[start..x] {
                    out.extend_from_slice(&bgra(*px));
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------- GIF encode

/// Encode a still GIF89a: median-cut palette of at most 255
/// colours plus one transparent index when any pixel is not
/// fully opaque (alpha < 128 maps to transparent, the rest to
/// opaque — GIF has no partial alpha), LZW-compressed image
/// data in 255-byte sub-blocks. Exact when the image uses
/// <=255 opaque colours. Returns empty for malformed dims.
pub fn encode_gif(img: &Image) -> Vec<u8> {
    let (w, h) = (img.width, img.height);
    if w == 0
        || h == 0
        || w > u16::MAX as u32
        || h > u16::MAX as u32
        || img.pixels.len() as u64 != w as u64 * h as u64
    {
        return Vec::new();
    }
    let has_transparent = img.pixels.iter().any(|px| (px >> 24) < 128);
    let max_colors = if has_transparent { 255 } else { 256 };
    let palette = median_cut_palette(img, max_colors);
    // Map each pixel to its nearest palette entry (exact hash
    // hit first; the palette is small so a linear scan with a
    // per-colour cache stays fast on photos).
    // Bounded cache: a photo with millions of distinct
    // colours must not grow an unbounded map (past the cap,
    // nearest-palette is computed uncached, as in colour
    // conversion).
    let mut cache: std::collections::HashMap<u32, u8> = std::collections::HashMap::new();
    let transparent_index = palette.len() as u8;
    let mut indices = Vec::with_capacity(img.pixels.len());
    for &px in &img.pixels {
        if has_transparent && (px >> 24) < 128 {
            indices.push(transparent_index);
            continue;
        }
        let rgb = px & 0x00ff_ffff;
        if cache.len() >= 1 << 16 && !cache.contains_key(&rgb) {
            let (r, g, b) = (
                ((rgb >> 16) & 0xff) as i32,
                ((rgb >> 8) & 0xff) as i32,
                (rgb & 0xff) as i32,
            );
            let best = palette
                .iter()
                .enumerate()
                .min_by_key(|(_, &(pr, pg, pb))| {
                    (r - pr as i32).pow(2) + (g - pg as i32).pow(2) + (b - pb as i32).pow(2)
                })
                .map(|(i, _)| i as u8)
                .unwrap_or(0);
            indices.push(best);
            continue;
        }
        let index = *cache.entry(rgb).or_insert_with(|| {
            let (r, g, b) = (
                ((rgb >> 16) & 0xff) as i32,
                ((rgb >> 8) & 0xff) as i32,
                (rgb & 0xff) as i32,
            );
            let mut best = 0usize;
            let mut best_dist = i32::MAX;
            for (i, &(pr, pg, pb)) in palette.iter().enumerate() {
                let d = (r - pr as i32).pow(2) + (g - pg as i32).pow(2) + (b - pb as i32).pow(2);
                if d < best_dist {
                    best_dist = d;
                    best = i;
                    if d == 0 {
                        break;
                    }
                }
            }
            best as u8
        });
        indices.push(index);
    }
    // Global colour table size: next power of two >= entries.
    let entries = palette.len() + usize::from(has_transparent);
    let mut table_bits = 1u8;
    while (1usize << table_bits) < entries.max(2) {
        table_bits += 1;
    }
    let table_size = 1usize << table_bits;
    let min_code_size = table_bits.max(2);
    let mut out = Vec::new();
    out.extend_from_slice(b"GIF89a");
    out.extend_from_slice(&(w as u16).to_le_bytes());
    out.extend_from_slice(&(h as u16).to_le_bytes());
    // GCT present, 8-bit colour resolution, table size.
    out.push(0x80 | 0x70 | (table_bits - 1));
    out.push(0); // background index
    out.push(0); // aspect
    for i in 0..table_size {
        let (r, g, b) = palette.get(i).copied().unwrap_or((0, 0, 0));
        out.extend_from_slice(&[r, g, b]);
    }
    if has_transparent {
        // Graphic Control Extension: transparent index set.
        out.extend_from_slice(&[0x21, 0xF9, 4, 0x01, 0, 0, transparent_index, 0]);
    }
    out.push(0x2C); // image descriptor
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(w as u16).to_le_bytes());
    out.extend_from_slice(&(h as u16).to_le_bytes());
    out.push(0); // no local table, not interlaced
    out.push(min_code_size);
    let compressed = gif_lzw(&indices, min_code_size);
    for chunk in compressed.chunks(255) {
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }
    out.push(0); // block terminator
    out.push(0x3B); // trailer
    out
}

/// Median-cut quantization over opaque pixels. Exact palette
/// when distinct colours fit; otherwise repeatedly split the
/// box with the widest channel range at its median.
fn median_cut_palette(img: &Image, max_colors: usize) -> Vec<(u8, u8, u8)> {
    let mut distinct: Vec<(u8, u8, u8)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for &px in &img.pixels {
        if (px >> 24) < 128 {
            continue;
        }
        let rgb = px & 0x00ff_ffff;
        if seen.insert(rgb) {
            distinct.push((
                ((rgb >> 16) & 0xff) as u8,
                ((rgb >> 8) & 0xff) as u8,
                (rgb & 0xff) as u8,
            ));
            if distinct.len() > max_colors {
                break;
            }
        }
    }
    if distinct.len() <= max_colors {
        if distinct.is_empty() {
            distinct.push((0, 0, 0));
        }
        return distinct;
    }
    // Sample opaque pixels (bounded) for the cut. The
    // stride runs over the opaque sequence, not all
    // pixels: striding the full buffer can land only on
    // transparent pixels (checkerboard alpha), yielding
    // an empty palette that renders the whole image
    // transparent.
    let opaque = img.pixels.iter().filter(|px| (*px >> 24) >= 128).count();
    let step = (opaque / 65_536).max(1);
    let sample: Vec<(u8, u8, u8)> = img
        .pixels
        .iter()
        .filter(|px| (*px >> 24) >= 128)
        .step_by(step)
        .map(|px| {
            (
                ((px >> 16) & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                (px & 0xff) as u8,
            )
        })
        .collect();
    debug_assert!(!sample.is_empty());
    let mut boxes: Vec<Vec<(u8, u8, u8)>> = vec![sample];
    while boxes.len() < max_colors {
        // Pick the splittable box with the largest range*count.
        let mut best: Option<(usize, usize, u8)> = None; // (box, channel, range)
        for (i, b) in boxes.iter().enumerate() {
            if b.len() < 2 {
                continue;
            }
            for channel in 0..3 {
                let get = |p: &(u8, u8, u8)| [p.0, p.1, p.2][channel];
                let lo = b.iter().map(get).min().unwrap_or(0);
                let hi = b.iter().map(get).max().unwrap_or(0);
                let range = hi - lo;
                if range > 0 && best.map(|(_, _, r)| range > r).unwrap_or(true) {
                    best = Some((i, channel, range));
                }
            }
        }
        let Some((box_index, channel, _)) = best else {
            break;
        };
        let mut b = boxes.remove(box_index);
        b.sort_by_key(|p| [p.0, p.1, p.2][channel]);
        let mid = b.len() / 2;
        let right = b.split_off(mid);
        boxes.push(b);
        boxes.push(right);
    }
    boxes
        .iter()
        .filter(|b| !b.is_empty())
        .map(|b| {
            let n = b.len() as u32;
            let (mut r, mut g, mut bl) = (0u32, 0u32, 0u32);
            for p in b {
                r += p.0 as u32;
                g += p.1 as u32;
                bl += p.2 as u32;
            }
            ((r / n) as u8, (g / n) as u8, (bl / n) as u8)
        })
        .collect()
}

/// GIF-variant LZW: clear code first, code width grows as the
/// dictionary fills, dictionary resets at 4096 entries.
fn gif_lzw(indices: &[u8], min_code_size: u8) -> Vec<u8> {
    let clear = 1u16 << min_code_size;
    let eoi = clear + 1;
    let mut out = Vec::new();
    let mut bit_buffer = 0u32;
    let mut bit_count = 0u32;
    let mut emit = |code: u16, width: u32, out: &mut Vec<u8>| {
        bit_buffer |= (code as u32) << bit_count;
        bit_count += width;
        while bit_count >= 8 {
            out.push((bit_buffer & 0xff) as u8);
            bit_buffer >>= 8;
            bit_count -= 8;
        }
    };
    let mut width = min_code_size as u32 + 1;
    let mut next_code = eoi + 1;
    let mut dict: std::collections::HashMap<(u16, u8), u16> = std::collections::HashMap::new();
    emit(clear, width, &mut out);
    let mut prefix: Option<u16> = None;
    for &index in indices {
        match prefix {
            None => prefix = Some(index as u16),
            Some(p) => {
                if let Some(&code) = dict.get(&(p, index)) {
                    prefix = Some(code);
                } else {
                    emit(p, width, &mut out);
                    if next_code < 4096 {
                        dict.insert((p, index), next_code);
                        next_code += 1;
                        if next_code - 1 == (1u16 << width) && width < 12 {
                            width += 1;
                        }
                    } else {
                        emit(clear, width, &mut out);
                        dict.clear();
                        width = min_code_size as u32 + 1;
                        next_code = eoi + 1;
                    }
                    prefix = Some(index as u16);
                }
            }
        }
    }
    if let Some(p) = prefix {
        emit(p, width, &mut out);
    }
    emit(eoi, width, &mut out);
    if bit_count > 0 {
        out.push((bit_buffer & 0xff) as u8);
    }
    out
}

// ---------------------------------------------------------- PCX

/// Structural PCX sniff: the 0x0A manufacturer byte is weak
/// magic, so every header field must also be consistent
/// (version, RLE encoding, bits/plane, planes, even
/// bytes-per-line covering the width) before we claim it.
pub fn is_pcx(data: &[u8]) -> bool {
    // Versions are 0, 2, 3, 4, 5; 1 was never assigned.
    // Byte 64 is reserved (zero); payload there is not
    // a PCX the writer produced.
    if data.len() < 128
        || data[0] != 0x0A
        || !matches!(data[1], 0 | 2 | 3 | 4 | 5)
        || data[2] != 1
        || data[64] != 0
    {
        return false;
    }
    let bpp = data[3];
    let planes = data[65];
    if !matches!(bpp, 1 | 2 | 4 | 8) || !matches!(planes, 1 | 3 | 4) {
        return false;
    }
    let xmin = u16::from_le_bytes([data[4], data[5]]) as u32;
    let ymin = u16::from_le_bytes([data[6], data[7]]) as u32;
    let xmax = u16::from_le_bytes([data[8], data[9]]) as u32;
    let ymax = u16::from_le_bytes([data[10], data[11]]) as u32;
    if xmax < xmin || ymax < ymin {
        return false;
    }
    let w = xmax - xmin + 1;
    let bpl = u16::from_le_bytes([data[66], data[67]]) as u32;
    let need = (w * bpp as u32).div_ceil(8);
    // Bytes-per-line may legitimately pad far past the
    // packed width (writers align scanlines); the row
    // allocation it sizes is bounded by the u16 field and
    // the RLE preflight, so no multiple-of-need cap.
    // Bits/plane x planes must be a real PCX layout:
    // 1bpp x 1/3/4 planes (mono/EGA), 2/4/8bpp x 1 plane
    // (packed/indexed), 8bpp x 3/4 planes (planar RGB).
    let combo_ok = matches!(
        (bpp, planes),
        (1, 1) | (1, 3) | (1, 4) | (2, 1) | (4, 1) | (8, 1) | (8, 3) | (8, 4)
    );
    combo_ok && bpl >= need && bpl % 2 == 0
}

/// Decode PCX: monochrome / CGA / EGA planar, 256-colour
/// indexed (trailer palette), and 24-bit planar RGB (a 4th
/// plane, when present, is intensity and ignored). PCX has no
/// alpha; every pixel is opaque.
pub fn decode_pcx(data: &[u8]) -> Result<Image, String> {
    if !is_pcx(data) {
        return Err("PCX: not a PCX file (bad header)".into());
    }
    let bpp = data[3] as usize;
    let planes = data[65] as usize;
    let xmin = u16::from_le_bytes([data[4], data[5]]) as u32;
    let ymin = u16::from_le_bytes([data[6], data[7]]) as u32;
    let xmax = u16::from_le_bytes([data[8], data[9]]) as u32;
    let ymax = u16::from_le_bytes([data[10], data[11]]) as u32;
    // A non-zero origin is a canvas placement this
    // viewer does not honour; decoding as if (0,0)
    // silently repositioned the image (proof13 refused
    // the same for TGA).
    if xmin != 0 || ymin != 0 {
        return Err(format!(
            "PCX: non-zero origin ({xmin},{ymin}) is not supported"
        ));
    }
    let (w, h) = (xmax - xmin + 1, ymax - ymin + 1);
    let n = check_dims(w, h, "PCX")?;
    let bpl = u16::from_le_bytes([data[66], data[67]]) as usize;
    // 256-colour palette: 0x0C marker + 768 bytes at EOF.
    let trailer_palette: Option<&[u8]> = if bpp == 8 && planes == 1 {
        if data.len() >= 128 + 769 && data[data.len() - 769] == 0x0C {
            Some(&data[data.len() - 768..])
        } else {
            None
        }
    } else {
        None
    };
    let header_palette = &data[16..64]; // 16 RGB triples
                                        // Palette info (bytes 68-69): 1 = colour, 2 = grayscale.
                                        // A grayscale 8bpp file has no trailer palette and its
                                        // indices are intensities, not palette entries.
                                        // DPI fields (bytes 12..16) are physical resolution:
                                        // zero on either axis is a forged header (every
                                        // writer emits a real density).
    let hdpi = u16::from_le_bytes([data[12], data[13]]);
    let vdpi = u16::from_le_bytes([data[14], data[15]]);
    if hdpi == 0 || vdpi == 0 {
        return Err("PCX: zero DPI in header".into());
    }
    let palette_info = u16::from_le_bytes([data[68], data[69]]);
    if palette_info == 0 || palette_info > 2 {
        return Err(format!("PCX: palette info {palette_info} is not defined"));
    }
    // 8-bit planes (256-colour and 24-bit planar) arrived
    // with version 5 (PC Paintbrush 3.0); earlier versions
    // describing them are forged headers.
    if bpp == 8 && data[1] != 5 {
        return Err(format!(
            "PCX: version {} cannot carry 8-bit planes",
            data[1]
        ));
    }
    let grayscale = palette_info == 2;
    if grayscale && planes >= 3 {
        // Palette-info 2 is a grayscale image; planar
        // RGB planes contradict it (the decoder used to
        // ignore the flag and show colour anyway).
        return Err("PCX: grayscale palette info on a planar colour file".into());
    }
    if data[70..128].iter().any(|&b| b != 0) {
        // The header tail is defined filler (zero); data
        // hidden there is not a PCX the writer produced.
        return Err("PCX: reserved header filler is not zero".into());
    }
    if (bpp == 8 && planes >= 3 || grayscale) && header_palette.iter().any(|&b| b != 0) {
        // The 16-colour header palette is unused in
        // planar RGB / grayscale files: payload there
        // is not a PCX the writer produced.
        return Err("PCX: unused header palette is not zero".into());
    }
    if let Some(trailer) = trailer_palette {
        // With a trailer palette the header palette is
        // redundant: zero, or an exact mirror of the
        // first 16 trailer entries. Anything else is
        // payload readers disagree about.
        if header_palette.iter().any(|&b| b != 0) && header_palette != &trailer[..48] {
            return Err("PCX: header palette disagrees with the trailer palette".into());
        }
    }
    if grayscale && trailer_palette.is_some() {
        return Err("PCX: grayscale file carries a colour trailer palette".into());
    }
    if bpp == 8 && planes == 1 && !grayscale && trailer_palette.is_none() && data[1] == 5 {
        // Version 5 indexed colour without its palette:
        // indices >= 16 have no defined colour; inventing a
        // gray ramp is a false decode. Earlier versions
        // may legitimately use only the 16-colour header
        // palette; an index past it is refused at decode.
        return Err("PCX: 256-colour file is missing its trailer palette".into());
    }
    let palette_color = |index: usize| -> (u8, u8, u8) {
        if grayscale {
            let v = if bpp == 8 {
                index as u8
            } else {
                (index * 255 / ((1usize << bpp) - 1).max(1)) as u8
            };
            (v, v, v)
        } else if let Some(pal) = trailer_palette {
            let i = index.min(255) * 3;
            (pal[i], pal[i + 1], pal[i + 2])
        } else if index < 16 {
            let i = index * 3;
            (
                header_palette[i],
                header_palette[i + 1],
                header_palette[i + 2],
            )
        } else {
            let v = index as u8;
            (v, v, v)
        }
    };
    // RLE-decode scanline by scanline: each row is
    // planes * bytes_per_line bytes of plane data.
    let row_bytes = bpl * planes;
    // Preflight before the pixel allocation: the densest RLE
    // packet fills 63 plane bytes per 2 input bytes, so a
    // header claiming more rows than the body could ever fill
    // is refused here instead of allocating up to the
    // 100 Mpx cap (400 MiB) for a 128-byte file.
    // Scanline data ends where the trailer palette begins:
    // palette bytes are not RLE data, and counting them as
    // such lets a truncated file fabricate its last rows.
    let data_end = if trailer_palette.is_some() {
        data.len() - 769
    } else {
        data.len()
    };
    // Densest encoding: 63-byte runs (2 input bytes each)
    // plus a remainder that costs 1 literal byte when it
    // is a single byte. div_ceil(63)*2 overestimated by
    // one for row_bytes % 63 == 1 and rejected valid
    // maximally-compressed files.
    let min_row_input = (row_bytes / 63) * 2 + (row_bytes % 63).min(2);
    if data_end.saturating_sub(128) < min_row_input.saturating_mul(h as usize) {
        return Err("PCX: pixel count exceeds the data present".into());
    }
    let mut pixels = vec![0u32; n];
    let mut pos = 128usize;
    let mut row = vec![0u8; row_bytes];
    for y in 0..h as usize {
        let mut filled = 0usize;
        while filled < row_bytes {
            if pos >= data_end {
                return Err("PCX: truncated RLE scanline data".into());
            }
            let byte = data[pos];
            pos += 1;
            if byte >= 0xC0 {
                let count = (byte & 0x3F) as usize;
                if pos >= data_end {
                    return Err("PCX: truncated RLE run".into());
                }
                let value = data[pos];
                pos += 1;
                if count == 0 || filled + count > row_bytes {
                    return Err("PCX: RLE run overruns scanline".into());
                }
                if filled % bpl + count > bpl {
                    // Runs do not cross plane boundaries;
                    // per-plane readers resync at each plane.
                    return Err("PCX: RLE run crosses a plane boundary".into());
                }
                row[filled..filled + count].fill(value);
                filled += count;
            } else {
                row[filled] = byte;
                filled += 1;
            }
        }
        // Padding bits inside the final packed byte
        // (width not a whole number of pixels per byte)
        // are defined zero too.
        if bpp < 8 {
            let used_bits = (w as usize * bpp) % 8;
            if used_bits != 0 {
                let pad_mask = (1u8 << (8 - used_bits)) - 1;
                let last = (w as usize * bpp).div_ceil(8) - 1;
                if (0..planes).any(|plane| row[plane * bpl + last] & pad_mask != 0) {
                    return Err("PCX: non-zero padding bits in final packed byte".into());
                }
            }
        }
        // Scanline padding past the packed width is
        // defined zero; payload there was carried clean.
        let need = (w as usize * bpp).div_ceil(8);
        if need < bpl
            && (0..planes).any(|plane| {
                row[plane * bpl + need..(plane + 1) * bpl]
                    .iter()
                    .any(|&b| b != 0)
            })
        {
            return Err("PCX: non-zero scanline padding".into());
        }
        // A 4th plane is intensity: silently dropping a
        // non-zero one flattens data the file carries.
        if bpp == 8 && planes == 4 && row[3 * bpl..4 * bpl].iter().any(|&b| b != 0) {
            return Err("PCX: non-zero fourth (intensity) plane is not supported".into());
        }
        for x in 0..w as usize {
            let px = if bpp == 8 && planes >= 3 {
                // Planar RGB: one scanline per channel.
                argb(255, row[x], row[bpl + x], row[2 * bpl + x])
            } else if bpp == 8 {
                if !grayscale && trailer_palette.is_none() && row[x] >= 16 {
                    return Err(
                        "PCX: colour index past the 16-colour header palette with no trailer palette"
                            .into(),
                    );
                }
                let (r, g, b) = palette_color(row[x] as usize);
                argb(255, r, g, b)
            } else if planes >= 3 {
                // EGA-style bit planes: index bit p comes from
                // plane p at this x (bpp is 1 in practice).
                let mut index = 0usize;
                for plane in 0..planes.min(4) {
                    let byte = row[plane * bpl + x / 8];
                    let bit = (byte >> (7 - (x % 8))) & 1;
                    index |= (bit as usize) << plane;
                }
                let (r, g, b) = palette_color(index);
                argb(255, r, g, b)
            } else {
                // Packed indices, most-significant first.
                let per_byte = 8 / bpp;
                let byte = row[x / per_byte];
                let shift = 8 - bpp * ((x % per_byte) + 1);
                let index = ((byte >> shift) & ((1u8 << bpp) - 1)) as usize;
                if bpp == 1 && header_palette.iter().all(|&v| v == 0) {
                    let v = if index == 1 { 255 } else { 0 };
                    argb(255, v, v, v)
                } else {
                    let (r, g, b) = palette_color(index);
                    argb(255, r, g, b)
                }
            };
            pixels[y * w as usize + x] = px;
        }
    }
    // Anything past the scanlines must be exactly the
    // 256-colour trailer palette; appended junk is not a
    // PCX the writer produced.
    let remaining = data.len() - pos;
    let palette_tail = trailer_palette.is_some() && pos == data_end;
    if remaining != 0 && !palette_tail {
        return Err("PCX: trailing bytes after scanline data".into());
    }
    Ok(Image::new(w, h, pixels))
}

/// Encode 24-bit planar PCX (version 5, RLE). PCX has no alpha
/// channel, so translucency flattens onto white, like JPEG
/// export. Returns empty for malformed/oversized images.
pub fn encode_pcx(img: &Image) -> Vec<u8> {
    let (w, h) = (img.width, img.height);
    // Bytes-per-line is even and stored in a u16: w=65535
    // would need bpl=65536, wrapping the field to 0.
    if w == 0
        || h == 0
        || w > 65534
        || h > u16::MAX as u32
        || img.pixels.len() as u64 != w as u64 * h as u64
    {
        return Vec::new();
    }
    let bpl = (w + 1) & !1; // bytes per line, even
    let mut out = vec![0u8; 128];
    out[0] = 0x0A; // manufacturer
    out[1] = 5; // version (256-colour capable)
    out[2] = 1; // RLE
    out[3] = 8; // bits per plane
    out[8..10].copy_from_slice(&((w - 1) as u16).to_le_bytes());
    out[10..12].copy_from_slice(&((h - 1) as u16).to_le_bytes());
    out[12..14].copy_from_slice(&72u16.to_le_bytes());
    out[14..16].copy_from_slice(&72u16.to_le_bytes());
    out[65] = 3; // planes
    out[66..68].copy_from_slice(&(bpl as u16).to_le_bytes());
    out[68..70].copy_from_slice(&1u16.to_le_bytes()); // colour palette info
    let flatten = |px: u32, shift: u32| -> u8 {
        let a = ((px >> 24) & 0xff) as u32;
        let c = (px >> shift) & 0xff;
        ((c * a + 255 * (255 - a)) / 255) as u8
    };
    for y in 0..h as usize {
        for shift in [16u32, 8, 0] {
            // One RLE scanline per channel plane.
            let mut x = 0usize;
            while x < bpl as usize {
                let value = if x < w as usize {
                    flatten(img.pixels[y * w as usize + x], shift)
                } else {
                    0
                };
                let mut run = 1usize;
                while x + run < bpl as usize && run < 63 {
                    let next = if x + run < w as usize {
                        flatten(img.pixels[y * w as usize + x + run], shift)
                    } else {
                        0
                    };
                    if next != value {
                        break;
                    }
                    run += 1;
                }
                if run > 1 || value >= 0xC0 {
                    out.push(0xC0 | run as u8);
                    out.push(value);
                } else {
                    out.push(value);
                }
                x += run;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qoi_roundtrip_lossless_rgb_and_rgba() {
        let mut pixels = Vec::new();
        for i in 0..500u32 {
            pixels.push(argb(
                if i % 97 == 0 { 128 } else { 255 },
                (i * 37 % 256) as u8,
                (i * 91 % 256) as u8,
                (i * 53 % 256) as u8,
            ));
        }
        pixels.extend([pixels[0]; 200]); // long run
        let img = Image::new(35, 20, pixels);
        let enc = encode_qoi(&img);
        assert!(is_qoi(&enc));
        let dec = decode_qoi(&enc).unwrap();
        assert_eq!(dec.pixels, img.pixels);
        // Decreasing ramp: negative DIFF/LUMA deltas must encode
        // with wrapping bias arithmetic (regression: plain `dr + 2`
        // overflowed for dr = -1/-2).
        let ramp: Vec<u32> = (0..256u32)
            .map(|i| {
                let v = (255 - i) as u8;
                argb(255, v, v.saturating_sub(1), v.saturating_sub(2))
            })
            .collect();
        let img = Image::new(256, 1, ramp);
        assert_eq!(decode_qoi(&encode_qoi(&img)).unwrap().pixels, img.pixels);
        // Hand-built: 1x1 red via RGB op.
        let mut one = b"qoif".to_vec();
        one.extend(1u32.to_be_bytes());
        one.extend(1u32.to_be_bytes());
        one.extend([3, 0, 0xFE, 255, 0, 0]);
        one.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(decode_qoi(&one).unwrap().pixels, vec![argb(255, 255, 0, 0)]);
        // Hostile: run overrun + missing end marker named.
        let mut bad = one.clone();
        bad[14] = 0xC0 | 61;
        assert!(decode_qoi(&bad).is_err());
        assert!(decode_qoi(&one[..one.len() - 1]).is_err());
    }

    fn tga(img_type: u8, depth: u8, descriptor: u8, body: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; 18];
        d[2] = img_type;
        d[12..14].copy_from_slice(&2u16.to_le_bytes());
        d[14..16].copy_from_slice(&2u16.to_le_bytes());
        d[16] = depth;
        d[17] = descriptor;
        d.extend_from_slice(body);
        d
    }

    #[test]
    fn tga_truecolor_origins_rle_and_colormap() {
        // 2x2 24bpp bottom-left origin: stored BL,BR,TL,TR (BGR).
        let body = [
            0, 0, 255, // red (bottom-left)
            0, 255, 0, // green
            255, 0, 0, // blue (top-left)
            255, 255, 255,
        ];
        let img = decode_tga(&tga(2, 24, 0, &body)).unwrap();
        assert_eq!(
            img.pixels,
            vec![
                argb(255, 0, 0, 255),
                argb(255, 255, 255, 255),
                argb(255, 255, 0, 0),
                argb(255, 0, 255, 0)
            ]
        );
        // RLE truecolor top-left: one run packet per scanline.
        let img = decode_tga(&tga(10, 24, 0x20, &[0x81, 10, 20, 30, 0x81, 10, 20, 30])).unwrap();
        assert!(img.pixels.iter().all(|&p| p == argb(255, 30, 20, 10)));
        // Colormapped 8-bit indices into 24-bit palette.
        let mut d = vec![0u8; 18];
        d[1] = 1;
        d[2] = 1;
        d[5..7].copy_from_slice(&2u16.to_le_bytes());
        d[7] = 24;
        d[12..14].copy_from_slice(&2u16.to_le_bytes());
        d[14..16].copy_from_slice(&1u16.to_le_bytes());
        d[16] = 8;
        d[17] = 0x20;
        d.extend([0, 0, 255, 0, 255, 0, 1, 0]);
        let img = decode_tga(&d).unwrap();
        assert_eq!(img.pixels, vec![argb(255, 0, 255, 0), argb(255, 255, 0, 0)]);
        // Grayscale + alpha 16bpp, hostile truncation, non-TGA.
        let img = decode_tga(&tga(3, 16, 0x28, &[200, 128, 100, 255, 50, 0, 0, 255])).unwrap();
        assert_eq!(img.pixels[0], argb(128, 200, 200, 200));
        assert!(decode_tga(&tga(2, 24, 0, &[0, 0])).is_err());
        assert!(!is_tga(b"not an image at all, honestly........"));
        assert!(!is_tga(&[0u8; 64]));
    }
    #[test]
    fn ico_dib_and_mask() {
        // 2x2 32bpp DIB entry, bottom-up, one masked pixel.
        let mut dib = Vec::new();
        dib.extend(40u32.to_le_bytes());
        dib.extend(2i32.to_le_bytes());
        dib.extend(4i32.to_le_bytes()); // height * 2
        dib.extend(1u16.to_le_bytes());
        dib.extend(32u16.to_le_bytes());
        dib.extend(0u32.to_le_bytes());
        dib.extend([0u8; 20]);
        // bottom row (blue, white), top row (red, green) BGRA
        dib.extend([255, 0, 0, 255, 255, 255, 255, 255]);
        dib.extend([0, 0, 255, 255, 0, 255, 0, 255]);
        // AND mask rows (bottom, top): mask top-right pixel.
        dib.extend([0, 0, 0, 0, 0b0100_0000, 0, 0, 0]);
        let mut ico = vec![0, 0, 1, 0, 1, 0];
        ico.extend([2, 2, 0, 0]);
        ico.extend(1u16.to_le_bytes());
        ico.extend(32u16.to_le_bytes());
        ico.extend((dib.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&dib);
        assert!(is_ico(&ico));
        let img = decode_ico(&ico).unwrap();
        assert_eq!((img.width, img.height), (2, 2));
        assert_eq!(img.pixels[0], argb(255, 255, 0, 0));
        assert_eq!(img.pixels[1] >> 24, 255, "real alpha wins over mask");
        assert_eq!(img.pixels[2], argb(255, 0, 0, 255));
        // Legacy zero-alpha 32bpp + AND mask: unmasked pixels
        // are opaque, masked ones transparent (Leap-2 review).
        let mut dib0 = dib.clone();
        for i in 0..4 {
            dib0[40 + i * 4 + 3] = 0;
        }
        let mut ico0 = ico[..22].to_vec();
        ico0.extend(&dib0);
        let img0 = decode_ico(&ico0).unwrap();
        assert_eq!(img0.pixels[0], argb(255, 255, 0, 0), "unmasked opaque");
        assert_eq!(img0.pixels[1] >> 24, 0, "masked transparent");
        assert!(decode_ico(&ico[..10]).is_err());
        assert!(!is_ico(b"not an icon........"));
    }

    #[test]
    fn pam_pfm_farbfeld() {
        let mut pam =
            b"P7\nWIDTH 2\nHEIGHT 1\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n".to_vec();
        pam.extend([255, 0, 0, 128, 0, 255, 0, 255]);
        let img = decode_pam(&pam).unwrap();
        assert_eq!(img.pixels, vec![argb(128, 255, 0, 0), argb(255, 0, 255, 0)]);
        // 16-bit gray PAM scales down.
        let mut pam16 = b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 65535\nENDHDR\n".to_vec();
        pam16.extend([0x80, 0x00]);
        assert_eq!(
            decode_pam(&pam16).unwrap().pixels[0],
            argb(255, 128, 128, 128)
        );
        assert!(decode_pam(b"P7\nWIDTH 2\nENDHDR\n").is_err());
        // CRLF header: body must not shift (Leap-2 review).
        let mut pam_crlf =
            b"P7\r\nWIDTH 2\r\nHEIGHT 1\r\nDEPTH 4\r\nMAXVAL 255\r\nENDHDR\r\n".to_vec();
        pam_crlf.extend([255, 0, 0, 128, 0, 255, 0, 255]);
        assert_eq!(
            decode_pam(&pam_crlf).unwrap().pixels,
            vec![argb(128, 255, 0, 0), argb(255, 0, 255, 0)]
        );

        // PFM gray, little-endian, bottom-up: stored [0.0, 1.0]
        // for a 1x2 image means top row is white.
        let mut pfm = b"Pf\n1 2\n-1.0\n".to_vec();
        pfm.extend(0.0f32.to_le_bytes());
        pfm.extend(1.0f32.to_le_bytes());
        let img = decode_pfm(&pfm).unwrap();
        assert_eq!(
            img.pixels,
            vec![argb(255, 255, 255, 255), argb(255, 0, 0, 0)]
        );
        // CRLF header separator (Leap-2 review).
        let mut pfm_crlf = b"Pf\r\n1 2\r\n-1.0\r\n".to_vec();
        pfm_crlf.extend(0.0f32.to_le_bytes());
        pfm_crlf.extend(1.0f32.to_le_bytes());
        assert_eq!(decode_pfm(&pfm_crlf).unwrap().pixels, img.pixels);
        assert!(decode_pfm(b"Pf\n9 9\n-1.0\nshort").is_err());

        let mut ff = b"farbfeld".to_vec();
        ff.extend(1u32.to_be_bytes());
        ff.extend(1u32.to_be_bytes());
        ff.extend([0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x40, 0x00]);
        assert_eq!(
            decode_farbfeld(&ff).unwrap().pixels[0],
            argb(0x40, 0xff, 0x80, 0x00)
        );
        assert!(decode_farbfeld(&ff[..20]).is_err());
    }

    #[test]
    fn hostile_headers_preflight_and_structural_checks() {
        // QOI header claiming 100 Mpx over a 1-byte body must
        // refuse before allocating the output.
        let mut qoi = b"qoif".to_vec();
        qoi.extend(10_000u32.to_be_bytes());
        qoi.extend(10_000u32.to_be_bytes());
        qoi.extend([3, 0, 0xC0]);
        qoi.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(decode_qoi(&qoi).unwrap_err().contains("op stream"));
        // TGA claiming 2x2 with one pixel of data.
        assert!(decode_tga(&tga(2, 24, 0x20, &[0, 0, 0])).is_err());
        // PAM TUPLTYPE/DEPTH disagreement, duplicate key, and
        // trailing bytes are named errors, not mis-decodes.
        let mut pam =
            b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 3\nMAXVAL 255\nTUPLTYPE GRAYSCALE\nENDHDR\n".to_vec();
        pam.extend([1, 2, 3]);
        assert!(decode_pam(&pam).unwrap_err().contains("TUPLTYPE"));
        let mut pam2 = b"P7\nWIDTH 1\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nENDHDR\n".to_vec();
        pam2.extend([7]);
        assert!(decode_pam(&pam2).unwrap_err().contains("duplicate"));
        let mut pam3 = b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nENDHDR\n".to_vec();
        pam3.extend([7, 8]);
        assert!(decode_pam(&pam3).unwrap_err().contains("trailing"));
        // farbfeld/PFM trailing bytes likewise.
        let mut ff = b"farbfeld".to_vec();
        ff.extend(1u32.to_be_bytes());
        ff.extend(1u32.to_be_bytes());
        ff.extend([0xff; 9]);
        assert!(decode_farbfeld(&ff).is_err());
    }
    #[test]
    fn tga_rle_roundtrip_through_own_decoder() {
        let mut pixels = vec![argb(255, 200, 10, 10); 40];
        pixels.extend((0..40u32).map(|i| argb(128, i as u8, 255 - i as u8, 7)));
        let img = Image::new(16, 5, pixels.clone());
        let encoded = encode_tga(&img);
        assert_eq!(encoded[2], 10);
        let decoded = decode_tga(&encoded).expect("decode own tga");
        assert_eq!(decoded.pixels, pixels);
        assert!(encode_tga(&Image::new(0, 5, vec![])).is_empty());
    }

    #[test]
    fn gif_encode_exact_palette_and_transparency() {
        // 4 colours + transparent, decoded by the render crate.
        let colors = [
            argb(255, 255, 0, 0),
            argb(255, 0, 255, 0),
            argb(255, 0, 0, 255),
            argb(0, 9, 9, 9),
        ];
        let pixels: Vec<u32> = (0..256).map(|i| colors[i % 4]).collect();
        let img = Image::new(16, 16, pixels);
        let encoded = encode_gif(&img);
        assert!(encoded.starts_with(b"GIF89a"));
        let decoded = render::gif::decode_gif(&encoded).expect("decode own gif");
        for (i, px) in decoded.pixels.iter().enumerate() {
            if i % 4 == 3 {
                assert_eq!(px >> 24, 0, "transparent index");
            } else {
                assert_eq!(*px, colors[i % 4]);
            }
        }
    }

    #[test]
    fn gif_encode_quantizes_many_colours() {
        // Gradient with >256 colours: palette caps at 256 and
        // the result still decodes at full size, close colours.
        let mut pixels = Vec::new();
        for y in 0..64u32 {
            for x in 0..64u32 {
                pixels.push(argb(255, (x * 4) as u8, (y * 4) as u8, ((x + y) * 2) as u8));
            }
        }
        let img = Image::new(64, 64, pixels.clone());
        let encoded = encode_gif(&img);
        let decoded = render::gif::decode_gif(&encoded).expect("decode quantized gif");
        assert_eq!((decoded.width, decoded.height), (64, 64));
        let mut total_err = 0u64;
        for (a, b) in pixels.iter().zip(decoded.pixels.iter()) {
            for shift in [16, 8, 0] {
                total_err += (((a >> shift) & 0xff) as i32 - ((b >> shift) & 0xff) as i32)
                    .unsigned_abs() as u64;
            }
        }
        // Mean per-channel error under 12/255.
        assert!(total_err < 64 * 64 * 3 * 12, "err {total_err}");
    }
    #[test]
    fn pcx_24bit_roundtrip_and_alpha_flatten() {
        let img = Image::new(
            5,
            3,
            (0..15u32)
                .map(|i| argb(255, (i * 16) as u8, 0xC8, (255 - i * 8) as u8))
                .collect(),
        );
        let encoded = encode_pcx(&img);
        assert!(is_pcx(&encoded));
        let decoded = decode_pcx(&encoded).expect("decode pcx");
        assert_eq!(decoded.pixels, img.pixels);
        // Translucent red flattens toward white.
        let ghost = Image::new(1, 1, vec![argb(128, 255, 0, 0)]);
        let decoded = decode_pcx(&encode_pcx(&ghost)).unwrap();
        assert_eq!(decoded.pixels[0], argb(255, 255, 127, 127));
    }

    #[test]
    fn pcx_indexed_ega_and_mono() {
        // 256-colour: 2x1 indices 1,2 with trailer palette.
        let mut data = vec![0u8; 128];
        data[0] = 0x0A;
        data[12] = 72; // hdpi (proof16: zero DPI refused)
        data[14] = 72; // vdpi
        data[1] = 5;
        data[2] = 1;
        data[3] = 8;
        data[8] = 1; // xmax
        data[68] = 1; // palette info: colour
        data[65] = 1;
        data[66] = 2; // bytes per line
        data.extend_from_slice(&[1, 2]);
        data.push(0x0C);
        let mut pal = vec![0u8; 768];
        pal[3..6].copy_from_slice(&[255, 0, 0]);
        pal[6..9].copy_from_slice(&[0, 0, 255]);
        data.extend_from_slice(&pal);
        let img = decode_pcx(&data).unwrap();
        assert_eq!(img.pixels, vec![argb(255, 255, 0, 0), argb(255, 0, 0, 255)]);

        // EGA 1bpp 4 planes: pixel0 index 0b0101=5, pixel1 0.
        let mut ega = vec![0u8; 128];
        ega[0] = 0x0A;
        ega[12] = 72; // hdpi (proof16: zero DPI refused)
        ega[14] = 72; // vdpi
        ega[1] = 5;
        ega[2] = 1;
        ega[3] = 1;
        ega[8] = 1;
        ega[68] = 1; // palette info: colour
        ega[65] = 4;
        ega[66] = 2;
        ega[16 + 15..16 + 18].copy_from_slice(&[10, 20, 30]); // palette[5]
                                                              // planes: p0 byte 0x80, p1 0x00, p2 0x80, p3 0x00 (bpl=2)
        ega.extend_from_slice(&[0x80, 0, 0, 0, 0x80, 0, 0, 0]);
        let img = decode_pcx(&ega).unwrap();
        assert_eq!(img.pixels[0], argb(255, 10, 20, 30));
        assert_eq!(img.pixels[1], argb(255, 0, 0, 0));

        // Mono packed, zero header palette means black/white.
        let mut mono = vec![0u8; 128];
        mono[0] = 0x0A;
        mono[12] = 72; // hdpi (proof16: zero DPI refused)
        mono[14] = 72; // vdpi
        mono[1] = 5;
        mono[2] = 1;
        mono[3] = 1;
        mono[8] = 7;
        mono[68] = 1; // palette info: colour
        mono[65] = 1;
        mono[66] = 2;
        mono.extend_from_slice(&[0b1010_0000, 0]);
        let img = decode_pcx(&mono).unwrap();
        assert_eq!(img.pixels[0], argb(255, 255, 255, 255));
        assert_eq!(img.pixels[1], argb(255, 0, 0, 0));
    }

    #[test]
    fn pcx_hostile_inputs_are_named_errors() {
        assert!(!is_pcx(b"\x0a not a pcx at all"));
        let img = Image::new(4, 4, vec![argb(255, 1, 2, 3); 16]);
        let encoded = encode_pcx(&img);
        for cut in 0..encoded.len() {
            // Truncation never panics; header-only cuts refuse.
            let _ = decode_pcx(&encoded[..cut]);
        }
        assert!(decode_pcx(&encoded[..140]).is_err());
        let mut mutated = encoded.clone();
        for i in 0..mutated.len() {
            let orig = mutated[i];
            mutated[i] ^= 0xFF;
            let _ = decode_pcx(&mutated);
            mutated[i] = orig;
        }
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    #[test]
    fn pcx_forged_dimensions_refused_before_allocation() {
        // 10000x10000 header, 128-byte file: must error from
        // the preflight, not allocate the 100 Mpx canvas.
        let mut data = vec![0u8; 128];
        data[0] = 0x0A;
        data[12] = 72; // hdpi (proof16: zero DPI refused)
        data[14] = 72; // vdpi
        data[1] = 5;
        data[2] = 1;
        data[3] = 8;
        data[8..10].copy_from_slice(&9999u16.to_le_bytes());
        data[10..12].copy_from_slice(&9999u16.to_le_bytes());
        data[65] = 3;
        data[68] = 1;
        data[66..68].copy_from_slice(&10000u16.to_le_bytes());
        let err = decode_pcx(&data).unwrap_err();
        assert!(err.contains("exceeds the data present"), "{err}");
    }

    #[test]
    fn ico_palette_index_beyond_palette_is_error_not_black() {
        // 1x1 8bpp ICO, colors_used=1, pixel index 200.
        let mut dib = Vec::new();
        dib.extend(40u32.to_le_bytes());
        dib.extend(1i32.to_le_bytes());
        dib.extend(2i32.to_le_bytes());
        dib.extend(1u16.to_le_bytes());
        dib.extend(8u16.to_le_bytes());
        dib.extend([0u8; 16]); // compression/size/resolution
        dib.extend(1u32.to_le_bytes()); // colors_used = 1
        dib.extend(0u32.to_le_bytes());
        assert_eq!(dib.len(), 40);
        dib.extend([0, 0, 255, 0]); // the one palette entry
        dib.extend([200, 0, 0, 0]); // XOR row (index 200)
        dib.extend([0, 0, 0, 0]); // AND mask row
        let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
        ico.extend(1u16.to_le_bytes());
        ico.extend(8u16.to_le_bytes());
        ico.extend((dib.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&dib);
        let err = decode_ico(&ico).unwrap_err();
        assert!(err.contains("palette index 200"), "{err}");
    }

    #[test]
    fn pfm_unbounded_header_token_refused() {
        let mut data = b"PF\n".to_vec();
        data.extend(vec![b'9'; 100_000]);
        assert!(decode_pfm(&data).unwrap_err().contains("token too long"));
    }

    #[test]
    fn qoi_alpha_change_in_rgb_stream_refused() {
        // 1x1, channels=3, RGBA op with alpha 128.
        let mut data = b"qoif".to_vec();
        data.extend(1u32.to_be_bytes());
        data.extend(1u32.to_be_bytes());
        data.extend([3, 0]);
        data.extend([0xFF, 10, 20, 30, 128]);
        data.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(decode_qoi(&data).is_err());
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn rng(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed | 1;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        }
    }

    fn seeded_image(w: u32, h: u32, seed: u64, alpha: bool) -> Image {
        let mut next = rng(seed);
        let pixels = (0..w * h)
            .map(|_| {
                let v = next();
                argb(
                    if alpha { (v >> 24) as u8 } else { 255 },
                    (v >> 16) as u8,
                    (v >> 8) as u8,
                    v as u8,
                )
            })
            .collect();
        Image::new(w, h, pixels)
    }

    #[test]
    fn pcx_max_width_bpl_overflow_refused() {
        // w=65535 needs bytes-per-line 65536, which does not
        // fit the u16 header field: encoding must refuse
        // (empty) instead of wrapping bpl to 0.
        let img = Image::new(65535, 1, vec![argb(255, 1, 2, 3); 65535]);
        assert!(encode_pcx(&img).is_empty());
        // w=65534 is the widest encodable PCX and round-trips.
        let img = seeded_image(65534, 1, 7, false);
        let enc = encode_pcx(&img);
        assert!(!enc.is_empty() && is_pcx(&enc));
        assert_eq!(decode_pcx(&enc).unwrap().pixels, img.pixels);
    }

    #[test]
    fn pcx_trailing_garbage_refused() {
        let img = seeded_image(9, 4, 11, false);
        let mut enc = encode_pcx(&img);
        enc.extend(b"appended-junk");
        assert!(decode_pcx(&enc).is_err());
    }

    #[test]
    fn pam_sample_above_maxval_refused() {
        let mut pam = b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 100\nENDHDR\n".to_vec();
        pam.push(200);
        assert!(decode_pam(&pam).is_err());
        let mut pam16 = b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 1000\nENDHDR\n".to_vec();
        pam16.extend(5000u16.to_be_bytes());
        assert!(decode_pam(&pam16).is_err());
    }

    #[test]
    fn pfm_nonfinite_samples_refused() {
        for v in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut pfm = b"Pf\n1 1\n-1.0\n".to_vec();
            pfm.extend(v.to_le_bytes());
            assert!(decode_pfm(&pfm).is_err(), "{v}");
        }
    }

    #[test]
    fn tga_trailing_garbage_refused_footer_allowed() {
        let img = seeded_image(7, 3, 13, true);
        let enc = encode_tga(&img);
        let mut junk = enc.clone();
        junk.extend(b"not-a-footer");
        assert!(decode_tga(&junk).is_err());
        // TGA 2.0 footer: extension offset, developer offset,
        // signature, reserved, NUL (26 bytes).
        let mut footed = enc;
        footed.extend([0u8; 8]);
        footed.extend(b"TRUEVISION-XFILE.");
        footed.push(0);
        assert_eq!(footed.len(), encode_tga(&img).len() + 26);
        assert_eq!(decode_tga(&footed).unwrap().pixels, img.pixels);
    }

    #[test]
    fn seeded_export_roundtrips_odd_geometry() {
        for (w, h, seed) in [
            (1, 1, 3u64),
            (3, 2, 5),
            (17, 13, 9),
            (64, 37, 21),
            (129, 65, 33),
        ] {
            let img = seeded_image(w, h, seed, true);
            assert_eq!(
                decode_qoi(&encode_qoi(&img)).unwrap().pixels,
                img.pixels,
                "qoi {w}x{h}"
            );
            assert_eq!(
                decode_tga(&encode_tga(&img)).unwrap().pixels,
                img.pixels,
                "tga {w}x{h}"
            );
            assert_eq!(
                decode_farbfeld(&encode_farbfeld(&img)).unwrap().pixels,
                img.pixels,
                "farbfeld {w}x{h}"
            );
            assert_eq!(
                decode_pam(&encode_pam(&img)).unwrap().pixels,
                img.pixels,
                "pam {w}x{h}"
            );
            // PCX flattens alpha on white; opaque pixels exact.
            let opaque = seeded_image(w, h, seed ^ 0xABCD, false);
            assert_eq!(
                decode_pcx(&encode_pcx(&opaque)).unwrap().pixels,
                opaque.pixels,
                "pcx {w}x{h}"
            );
        }
    }

    #[test]
    fn seeded_gif_dictionary_reset_and_palette_edges() {
        // 256 exact colours, large enough to reset the LZW
        // dictionary several times.
        let mut next = rng(99);
        let palette: Vec<u32> = (0..256u32)
            .map(|i| argb(255, i as u8, (255 - i) as u8, (i * 37 % 256) as u8))
            .collect();
        let pixels: Vec<u32> = (0..256 * 256)
            .map(|_| palette[(next() % 256) as usize])
            .collect();
        let img = Image::new(256, 256, pixels.clone());
        let dec = render::gif::decode_gif(&encode_gif(&img)).expect("gif decodes");
        assert_eq!(dec.pixels, pixels);
        // All-transparent image.
        let img = Image::new(5, 5, vec![argb(0, 9, 9, 9); 25]);
        let dec = render::gif::decode_gif(&encode_gif(&img)).expect("transparent gif");
        assert!(dec.pixels.iter().all(|p| p >> 24 == 0));
        // 255 opaque colours + transparency fits exactly.
        let mut pixels: Vec<u32> = (0..255u32)
            .map(|i| argb(255, i as u8, (i * 3 % 256) as u8, (i * 7 % 256) as u8))
            .collect();
        pixels.push(argb(0, 1, 2, 3));
        let img = Image::new(16, 16, pixels.clone());
        let dec = render::gif::decode_gif(&encode_gif(&img)).expect("255+transp gif");
        for (got, want) in dec.pixels.iter().zip(&pixels) {
            if want >> 24 == 0 {
                assert_eq!(got >> 24, 0);
            } else {
                assert_eq!(got, want);
            }
        }
    }

    #[test]
    fn seeded_decoder_mutations_never_panic() {
        let img = seeded_image(13, 9, 55, true);
        let seeds: Vec<Vec<u8>> = vec![
            encode_qoi(&img),
            encode_tga(&img),
            encode_gif(&img),
            encode_pcx(&seeded_image(13, 9, 56, false)),
            encode_farbfeld(&img),
            encode_pam(&img),
        ];
        let mut next = rng(0xC0FFEE);
        for seed in &seeds {
            for _ in 0..400 {
                let mut case = seed.clone();
                for _ in 0..1 + next() % 5 {
                    if case.is_empty() {
                        case.push(0);
                    }
                    match next() % 3 {
                        0 => {
                            let at = (next() as usize) % case.len();
                            case[at] = next() as u8;
                        }
                        1 => {
                            let cut = (next() as usize) % case.len();
                            case.truncate(cut.max(1));
                        }
                        _ => {
                            let at = (next() as usize) % case.len();
                            case[at] ^= 0xFF;
                        }
                    }
                }
                for decoded in [
                    decode_qoi(&case),
                    decode_tga(&case),
                    decode_ico(&case),
                    decode_pam(&case),
                    decode_pfm(&case),
                    decode_farbfeld(&case),
                    decode_pcx(&case),
                ] {
                    if let Ok(img) = decoded {
                        assert_eq!(
                            img.pixels.len() as u64,
                            img.width as u64 * img.height as u64
                        );
                        assert!(img.width > 0 && img.height > 0);
                    }
                }
                let _ = render::gif::decode_gif(&case);
            }
        }
    }
}

#[cfg(test)]
mod proof_tests2 {
    use super::*;

    #[test]
    fn gif_median_cut_sample_must_include_opaque_pixels() {
        // Even indices transparent, odd indices opaque with
        // >255 colours: stride sampling over all pixels sees
        // only transparent samples and must not produce an
        // empty palette that renders everything transparent.
        let pixels: Vec<u32> = (0..512 * 256u32)
            .map(|i| {
                if i % 2 == 0 {
                    argb(0, 0x11, 0x22, 0x33)
                } else {
                    argb(
                        255,
                        (i % 256) as u8,
                        ((i / 256) % 256) as u8,
                        (i * 37 % 256) as u8,
                    )
                }
            })
            .collect();
        let img = Image::new(512, 256, pixels);
        let dec = render::gif::decode_gif(&encode_gif(&img)).expect("gif decodes");
        let opaque = dec.pixels.iter().filter(|p| *p >> 24 != 0).count();
        assert_eq!(opaque, 512 * 256 / 2, "opaque half must survive");
    }

    #[test]
    fn pcx_trailer_palette_not_scanline_data() {
        // 2x400 indexed PCX with only 50 rows of data plus a
        // trailer palette: palette bytes must not fabricate
        // the missing 350 rows.
        let mut data = vec![0u8; 128];
        data[0] = 0x0A;
        data[12] = 72; // hdpi (proof16: zero DPI refused)
        data[14] = 72; // vdpi
        data[1] = 5;
        data[2] = 1;
        data[3] = 8;
        data[8] = 1; // xmax -> w=2
        data[10..12].copy_from_slice(&399u16.to_le_bytes());
        data[65] = 1;
        data[66] = 2; // bpl
        data.extend([7u8; 100]); // 50 rows
        data.push(0x0C);
        data.extend([7u8; 768]);
        assert!(decode_pcx(&data).is_err());
    }

    #[test]
    fn pam_endhdr_in_comment_and_long_header() {
        let mut pam =
            b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\n# ENDHDR mentioned\nENDHDR\n".to_vec();
        pam.push(42);
        assert_eq!(
            decode_pam(&pam).unwrap().pixels,
            vec![argb(255, 42, 42, 42)]
        );
        // Header past 4 KiB (long comment) is still a header.
        let mut pam = b"P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\n#".to_vec();
        pam.extend(vec![b'x'; 5000]);
        pam.extend(b"\nENDHDR\n");
        pam.push(7);
        assert_eq!(decode_pam(&pam).unwrap().pixels, vec![argb(255, 7, 7, 7)]);
    }

    #[test]
    fn ico_partial_and_mask_refused() {
        // 2x2 24bpp DIB with only one of two AND-mask rows.
        let mut dib = Vec::new();
        dib.extend(40u32.to_le_bytes());
        dib.extend(2i32.to_le_bytes());
        dib.extend(4i32.to_le_bytes());
        dib.extend(1u16.to_le_bytes());
        dib.extend(24u16.to_le_bytes());
        dib.extend([0u8; 24]);
        dib.extend([255u8; 16]); // XOR: 2 rows of 8
        dib.extend([0b0100_0000, 0, 0, 0]); // one mask row only
        let mut ico = vec![0, 0, 1, 0, 1, 0, 2, 2, 0, 0];
        ico.extend(1u16.to_le_bytes());
        ico.extend(24u16.to_le_bytes());
        ico.extend((dib.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&dib);
        assert!(decode_ico(&ico).is_err());
    }

    #[test]
    fn tga_alpha_bits_descriptor_honoured() {
        // 16bpp, descriptor alpha-bits=0, pixel 0x7FFF
        // (white, bit15 clear): no alpha channel declared,
        // so opaque white, not transparent.
        let mut d = vec![0u8; 18];
        d[2] = 2;
        d[12] = 1;
        d[14] = 1;
        d[16] = 16;
        d[17] = 0x20;
        d.extend(0x7FFFu16.to_le_bytes());
        assert_eq!(
            decode_tga(&d).unwrap().pixels,
            vec![argb(255, 255, 255, 255)]
        );
        // 32bpp, alpha-bits=0, alpha byte 0: opaque.
        let mut d = vec![0u8; 18];
        d[2] = 2;
        d[12] = 1;
        d[14] = 1;
        d[16] = 32;
        d[17] = 0x20;
        d.extend([30, 20, 10, 0]);
        assert_eq!(decode_tga(&d).unwrap().pixels, vec![argb(255, 10, 20, 30)]);
    }
}
