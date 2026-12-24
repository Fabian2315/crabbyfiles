//! XMP metadata (title / description / keywords / rating /
//! label / creator) embedded in JPEG APP1, PNG `iTXt`
//! (compressed or not), WebP `XMP ` chunks, TIFF/BigTIFF tag
//! 700, or a raw `.xmp` packet. IPTC-IIM likewise reads TIFF
//! tags 33723 (IIM) and 34377 (Photoshop IRB). EXIF (see
//! [`crate::exif`]) says how the photo was taken; XMP says what
//! the photographer called it — Lightroom/Bridge/DigiKam write
//! it, and the Info panel + library search should honour it.
//!
//! [`embed_xmp`] is the write half: it replaces (or inserts)
//! the XMP packet in a JPEG/PNG/WebP copy without touching
//! image data, EXIF or ICC, so a titled/rated copy can be
//! shared while the original stays untouched.
//!
//! This is a bounded, tolerant extractor, not an XML parser:
//! input is capped, over-cap fields void, entities are
//! decoded, and malformed packets yield whatever parsed (or
//! nothing), never a panic. GPS is deliberately not read here —
//! location stays behind the EXIF location grant.

use crate::exif::Fields;

/// Cap on the XMP packet examined.
pub const MAX_XMP_BYTES: usize = 1024 * 1024;
const MAX_FIELD_CHARS: usize = 512;
const MAX_KEYWORDS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct XmpMetadata {
    pub title: Option<String>,
    pub description: Option<String>,
    pub creator: Option<String>,
    pub rights: Option<String>,
    pub keywords: Vec<String>,
    /// xmp:Rating, -1 (rejected) or 0..=5.
    pub rating: Option<i8>,
    pub label: Option<String>,
    pub create_date: Option<String>,
}

/// One info-panel row value from a possibly forged struct:
/// control characters stripped and length capped, matching
/// what the parsers would ever produce. Forged title/headline
/// text reached the panel/agent report verbatim.
fn field_row(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
        })
        .take(512)
        .collect::<String>()
        .trim()
        .to_string()
}

fn keyword_row(keywords: &[String]) -> String {
    // Filter/dedupe before the cap: 64 blank forged
    // keywords hid the real 65th (and is_empty agreed).
    let mut seen: Vec<String> = Vec::new();
    for keyword in keywords {
        let row = field_row(keyword);
        if !row.is_empty() && !seen.contains(&row) {
            seen.push(row);
        }
        if seen.len() >= 64 {
            break;
        }
    }
    seen.join(", ")
}

impl XmpMetadata {
    pub fn is_empty(&self) -> bool {
        // Blank/control-only forged fields are empty
        // metadata, whatever the struct shape.
        self.fields().is_empty()
    }

    /// Info-panel rows, in display order.
    pub fn fields(&self) -> Fields {
        let mut out = Vec::new();
        for (label, value) in [("Title", &self.title), ("Description", &self.description)] {
            if let Some(v) = value {
                let row = field_row(v);
                if !row.is_empty() {
                    out.push((label.to_string(), row));
                }
            }
        }
        let keywords = keyword_row(&self.keywords);
        if !keywords.is_empty() {
            out.push(("Keywords".into(), keywords));
        }
        if let Some(v) = &self.creator {
            let row = field_row(v);
            if !row.is_empty() {
                out.push(("Creator".into(), row));
            }
        }
        // Only the documented -1 / 0..=5 range displays;
        // a forged 99 is not "5 / 5".
        if let Some(rating) = self.rating.filter(|r| (-1..=5).contains(r)) {
            out.push((
                "XMP rating".into(),
                if rating < 0 {
                    "Rejected".to_string()
                } else {
                    format!("{rating} / 5")
                },
            ));
        }
        if let Some(v) = &self.label {
            let row = field_row(v);
            if !row.is_empty() {
                out.push(("Label".to_string(), row));
            }
        }
        // A forged non-date is not a creation date.
        if let Some(v) = &self.create_date {
            let row = field_row(v);
            if valid_xmp_date(&row) {
                out.push(("Created".to_string(), row));
            }
        }
        for (label, value) in [("Rights", &self.rights)] {
            if let Some(v) = value {
                let row = field_row(v);
                if !row.is_empty() {
                    out.push((label.to_string(), row));
                }
            }
        }
        out
    }
}

/// Every JPEG scan carries at least one entropy byte:
/// SOS immediately followed by the next marker is no
/// MCU and no image, however well-formed the header
/// segments are (strip/embed refuse it; the segment
/// walk alone never sees entropy). Mirrors the strip
/// walk's entropy accounting (stuffed FF and restart
/// markers are entropy, FF padding is not a marker).
fn jpeg_scans_have_entropy(data: &[u8]) -> bool {
    let mut pos = 2usize;
    let mut scans = 0usize;
    loop {
        if data.get(pos) != Some(&0xFF) {
            return false;
        }
        let mut marker_at = pos + 1;
        while data.get(marker_at) == Some(&0xFF) {
            marker_at += 1;
        }
        let Some(&marker) = data.get(marker_at) else {
            return false;
        };
        if marker == 0xD9 {
            return scans > 0 && marker_at + 1 == data.len();
        }
        if marker == 0x00 || marker == 0xD8 {
            return false;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            pos = marker_at + 1;
            continue;
        }
        let len_at = marker_at + 1;
        let (Some(&hi), Some(&lo)) = (data.get(len_at), data.get(len_at + 1)) else {
            return false;
        };
        let len = u16::from_be_bytes([hi, lo]) as usize;
        if len < 2 || len_at.checked_add(len).is_none_or(|end| end > data.len()) {
            return false;
        }
        pos = len_at + len;
        if marker == 0xDA {
            scans += 1;
            let entropy_at = pos;
            let mut i = pos;
            loop {
                if i + 1 >= data.len() {
                    return false;
                }
                if data[i] == 0xFF && !matches!(data[i + 1], 0x00 | 0xD0..=0xD7) {
                    if data[i + 1] == 0xFF {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += if data[i] == 0xFF { 2 } else { 1 };
            }
            if i == entropy_at {
                return false;
            }
            pos = i;
        }
    }
}

/// Locate the embedded XMP packet, if any.
/// A metadata claim needs an image to attach to: header-
/// only stubs (JPEG without frame/scan, PNG without IDAT,
/// WebP without an image chunk) report no EXIF/XMP/IPTC/
/// ICC, matching strip/embed refusal. Other containers
/// (raw TIFF/XMP/IIM) are not gated here.
pub(crate) fn container_has_image(data: &[u8]) -> bool {
    if data.starts_with(&[0xFF, 0xD8]) {
        // Marker presence is not an image: a frame whose
        // quant/Huffman tables were never defined, a
        // baseline frame at 12-bit precision, a
        // differential frame, or a geometry over the
        // pixel cap reported XMP/EXIF/IPTC/ICC while
        // strip/embed and audit refused the same file.
        let (mut sof, mut sos, mut bad) = (false, false, false);
        let mut sof_marker = 0u8;
        let mut sof_ids: Vec<u8> = Vec::new();
        let mut sof_quant: Vec<u8> = Vec::new();
        let mut dqt: Vec<u8> = Vec::new();
        let mut dht: Vec<u8> = Vec::new();
        let mut dac: Vec<u8> = Vec::new();
        let ok = walk_jpeg_segments_pub(data, &mut |marker, seg| {
            match marker {
                0xC8 | 0xDE => bad = true, // JPG / DHP reserved
                0xDB => {
                    let mut at = 0usize;
                    while at < seg.len() {
                        let (precision, id) = (seg[at] >> 4, seg[at] & 0x0F);
                        let table = if precision == 0 { 64 } else { 128 };
                        if precision > 1 || id > 3 || at + 1 + table > seg.len() {
                            bad = true;
                            break;
                        }
                        if !dqt.contains(&id) {
                            dqt.push(id);
                        }
                        at += 1 + table;
                    }
                }
                0xC4 => {
                    let mut at = 0usize;
                    while at < seg.len() {
                        if at + 17 > seg.len() {
                            bad = true;
                            break;
                        }
                        let symbols: usize = seg[at + 1..at + 17].iter().map(|&c| c as usize).sum();
                        if at + 17 + symbols > seg.len() {
                            bad = true;
                            break;
                        }
                        if !dht.contains(&seg[at]) {
                            dht.push(seg[at]);
                        }
                        at += 17 + symbols;
                    }
                }
                0xCC => {
                    for pair in seg.chunks_exact(2) {
                        if !dac.contains(&pair[0]) {
                            dac.push(pair[0]);
                        }
                    }
                }
                0xC0..=0xCF if !matches!(marker, 0xC4 | 0xC8 | 0xCC) => {
                    if sof || seg.len() < 6 || seg[5] == 0 || seg.len() != 6 + 3 * seg[5] as usize {
                        bad = true;
                    }
                    sof = true;
                    sof_marker = marker;
                    let precision_ok = match marker {
                        0xC0 => seg.first() == Some(&8),
                        0xC1 | 0xC2 | 0xC9 | 0xCA => matches!(seg.first(), Some(8 | 12)),
                        0xC3 | 0xCB => seg.first().is_some_and(|p| (2..=16).contains(p)),
                        _ => false, // differential: no DHP process
                    };
                    if !precision_ok {
                        bad = true;
                    }
                    if seg.len() >= 6 {
                        let h = u16::from_be_bytes([seg[1], seg[2]]) as u64;
                        let w = u16::from_be_bytes([seg[3], seg[4]]) as u64;
                        // Height 0 is DNL-pending; width and
                        // the pixel cap still bind.
                        if w == 0
                            || w.checked_mul(h.max(1))
                                .is_none_or(|n| n > crate::hostile::AUDIT_MAX_PIXELS)
                        {
                            bad = true;
                        }
                        sof_ids = (0..seg[5] as usize)
                            .filter_map(|c| seg.get(6 + 3 * c).copied())
                            .collect();
                        sof_quant = (0..seg[5] as usize)
                            .filter_map(|c| seg.get(8 + 3 * c).copied())
                            .collect();
                    }
                }
                0xDA => {
                    if !sof {
                        bad = true; // scan before frame
                    }
                    sos = true;
                    if sof_quant.iter().any(|q| !dqt.contains(q)) {
                        bad = true;
                    }
                    let arithmetic = matches!(sof_marker, 0xC9 | 0xCA | 0xCB);
                    if seg.is_empty() || seg[0] == 0 || seg.len() != 4 + 2 * seg[0] as usize {
                        bad = true;
                    } else {
                        for c in 0..seg[0] as usize {
                            // A scan component the frame never
                            // declared is not a scan of this
                            // image (strip/embed refuse it).
                            if !sof_ids.contains(&seg[1 + 2 * c]) {
                                bad = true;
                            }
                            let selectors = seg[2 + 2 * c];
                            let (dc, ac) = (selectors >> 4, selectors & 0x0F);
                            let defined = if arithmetic {
                                dac.contains(&dc) && dac.contains(&(0x10 | ac))
                            } else {
                                dht.contains(&dc) && dht.contains(&(0x10 | ac))
                            };
                            if !defined {
                                bad = true;
                            }
                        }
                    }
                }
                _ => {}
            }
        });
        ok && sof && sos && !bad && jpeg_scans_have_entropy(data)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        let mut pos = 8usize;
        let (mut ihdr, mut idat, mut iend) = (false, false, false);
        let mut ihdr_facts = (0u32, 0u32, 8u8, 2u8, 0u8);
        let mut idat_stream: Vec<u8> = Vec::new();
        let mut palette_entries: Option<usize> = None;
        let mut seen_any_idat = false;
        while pos + 8 <= data.len() {
            let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            let kind = &data[pos + 4..pos + 8];
            let Some(end) = pos.checked_add(12).and_then(|v| v.checked_add(len)) else {
                return false;
            };
            if end > data.len() {
                return false;
            }
            if pos == 8 {
                // IHDR must be first, exact-sized, CRC-valid
                // and claim a real geometry: IDAT+IEND alone
                // reported metadata for a non-image.
                if kind != b"IHDR" || len != 13 {
                    return false;
                }
                let stored = u32::from_be_bytes(data[end - 4..end].try_into().unwrap());
                if crate::hostile::crc32(&data[pos + 4..pos + 8 + len]) != stored {
                    return false;
                }
                let w = u32::from_be_bytes(data[pos + 8..pos + 12].try_into().unwrap());
                let h = u32::from_be_bytes(data[pos + 12..pos + 16].try_into().unwrap());
                // Legal depth/color combination and the
                // pixel cap bind the claim too: depth-1
                // RGB and a 100000x100000 canvas reported
                // XMP for images no decoder opens.
                if w == 0
                    || h == 0
                    || (w as u64)
                        .checked_mul(h as u64)
                        .is_none_or(|n| n > crate::hostile::AUDIT_MAX_PIXELS)
                    || png_raw_size(w, h, data[pos + 16], data[pos + 17], data[pos + 20]).is_none()
                    || data[pos + 18] != 0
                    || data[pos + 19] != 0
                {
                    return false;
                }
                ihdr_facts = (w, h, data[pos + 16], data[pos + 17], data[pos + 20]);
                ihdr = true;
            }
            // The chunks the gate itself relies on must be
            // CRC-intact: a bad IDAT CRC (or, for a palette
            // image, a bad PLTE CRC) reported XMP for bytes
            // strip/embed/audit refuse.
            if kind == b"IDAT" || (kind == b"PLTE" && ihdr_facts.3 == 3) {
                let stored = u32::from_be_bytes(data[end - 4..end].try_into().unwrap());
                if crate::hostile::crc32(&data[pos + 4..pos + 8 + len]) != stored {
                    return false;
                }
            }
            if kind == b"PLTE" && ihdr_facts.3 == 3 {
                // One well-formed palette before the image
                // data: a late/duplicate/misshapen PLTE
                // leaves the indices below unaccountable.
                if seen_any_idat
                    || palette_entries.is_some()
                    || len == 0
                    || len % 3 != 0
                    || len > 768
                    || len / 3 > 1usize << ihdr_facts.2.min(8)
                {
                    return false;
                }
                palette_entries = Some(len / 3);
            }
            if kind == b"IDAT" {
                seen_any_idat = true;
                if len > 0 {
                    idat = true;
                    idat_stream.extend_from_slice(&data[pos + 8..pos + 8 + len]);
                }
            }
            if kind == b"IEND" {
                // Exact end: bytes after IEND are appended
                // data the claim does not describe.
                iend = len == 0 && end == data.len();
                break;
            }
            pos = end;
        }
        if !(ihdr && idat && iend) {
            return false;
        }
        // The IDAT stream must inflate to exactly the
        // IHDR geometry: junk IDAT bytes reported XMP
        // for a non-image (strip/embed refuse it).
        let (w, h, depth, color_type, interlace) = ihdr_facts;
        let Some(raw_len) = png_raw_size(w, h, depth, color_type, interlace) else {
            return false;
        };
        if color_type == 3 && palette_entries.is_none() {
            return false;
        }
        if raw_len <= 64 * 1024 * 1024 {
            let Some(raw) = inflate_zlib_exact(&idat_stream, raw_len + 1) else {
                return false;
            };
            if raw.len() != raw_len {
                return false;
            }
            // Exact length is not a decodable image: row
            // filter bytes past 4 and palette indices past
            // the PLTE reported XMP for rows no decoder
            // can read (strip/embed already check both).
            let mut at = 0usize;
            for (row_len, repeat) in png_row_lens(w, h, depth, color_type, interlace) {
                for _ in 0..repeat {
                    if raw.get(at).is_none_or(|&filter| filter > 4) {
                        return false;
                    }
                    at += row_len;
                }
            }
            if color_type == 3
                && !png_palette_indices_ok(
                    &raw,
                    w,
                    h,
                    depth,
                    interlace,
                    palette_entries.unwrap_or(0),
                )
            {
                return false;
            }
            true
        } else {
            zlib_exact_len(&idat_stream) == Some(idat_stream.len())
        }
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let Some(end) = webp_exact_end(data) else {
            return false;
        };
        // Walk the whole chunk stream, not to the first
        // image chunk: returning at the first VP8L made a
        // VP8X canvas disagreeing with it, and a second
        // VP8L after it, invisible to the reader gate
        // while strip/embed/audit refuse both.
        let mut canvas: Option<(u64, u64)> = None;
        let mut still: Option<(u64, u64)> = None;
        let mut frames = 0usize;
        let mut pos = 12usize;
        while pos + 8 <= end {
            let kind: [u8; 4] = data[pos..pos + 4].try_into().unwrap();
            let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let Some(body) = data.get(pos + 8..pos + 8 + len) else {
                return false;
            };
            match &kind {
                b"VP8X" => {
                    if canvas.is_some() || pos != 12 || body.len() != 10 {
                        return false;
                    }
                    canvas = webp_canvas(body);
                    if canvas.is_none() {
                        return false;
                    }
                }
                b"VP8 " | b"VP8L" => {
                    // Exactly one still image chunk, and
                    // not beside animation frames: a second
                    // (or mixed-kind) image is ambiguous,
                    // not first-wins.
                    if still.is_some() || frames > 0 {
                        return false;
                    }
                    let Some(dims) = crate::hostile::webp_image_dims(&kind, body) else {
                        return false;
                    };
                    if dims
                        .0
                        .checked_mul(dims.1)
                        .is_none_or(|n| n > crate::hostile::AUDIT_MAX_PIXELS)
                    {
                        return false;
                    }
                    still = Some(dims);
                }
                b"ANMF" => {
                    if still.is_some() || body.len() < 16 {
                        return false;
                    }
                    let (fx, fy, fw, fh) = webp_frame_rect(&body[..16]);
                    if canvas.is_some_and(|(cw, ch)| fx + fw > cw || fy + fh > ch) {
                        return false;
                    }
                    let mut sub = &body[16..];
                    let mut frame_image = false;
                    while sub.len() >= 8 {
                        let sub_kind: [u8; 4] = sub[0..4].try_into().unwrap();
                        let sub_len = u32::from_le_bytes(sub[4..8].try_into().unwrap()) as usize;
                        let Some(sub_body) = sub.get(8..8 + sub_len) else {
                            return false;
                        };
                        if matches!(&sub_kind, b"VP8 " | b"VP8L") {
                            if frame_image
                                || crate::hostile::webp_image_dims(&sub_kind, sub_body)
                                    != Some((fw, fh))
                            {
                                return false;
                            }
                            frame_image = true;
                        }
                        let Some(next) = 8usize
                            .checked_add(sub_len)
                            .and_then(|v| v.checked_add(sub_len & 1))
                        else {
                            return false;
                        };
                        if next > sub.len() {
                            return false;
                        }
                        sub = &sub[next..];
                    }
                    if !sub.is_empty() || !frame_image {
                        return false;
                    }
                    frames += 1;
                }
                _ => {}
            }
            let Some(next) = pos.checked_add(8 + len + (len & 1)) else {
                return false;
            };
            pos = next;
        }
        if pos != end {
            return false;
        }
        match (still, frames, canvas) {
            // A still image must be the canvas the VP8X
            // declares; animation frames live on a canvas.
            (Some(dims), 0, Some(canvas)) => dims == canvas,
            (Some(_), 0, None) => true,
            (None, frames, Some(_)) => frames > 0,
            _ => false,
        }
    } else if data.starts_with(b"BM") {
        // Zero-geometry / pixel-less BMP stub: no image
        // for an ICC claim to describe.
        if data.len() < 14 + 40 {
            return false;
        }
        let dib = u32::from_le_bytes(data[14..18].try_into().unwrap());
        if !matches!(dib, 40 | 52 | 56 | 108 | 124) || data.len() < 14 + dib as usize {
            return false;
        }
        let width = i32::from_le_bytes(data[18..22].try_into().unwrap());
        let height = i32::from_le_bytes(data[22..26].try_into().unwrap());
        let planes = u16::from_le_bytes(data[26..28].try_into().unwrap());
        let bpp = u16::from_le_bytes(data[28..30].try_into().unwrap());
        let compression = u32::from_le_bytes(data[30..34].try_into().unwrap());
        let pixel_offset = u32::from_le_bytes(data[10..14].try_into().unwrap()) as u64;
        if width <= 0
            || height == 0
            || height == i32::MIN
            || planes != 1
            || !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32)
            || compression != 0
        {
            return false;
        }
        let stride = ((width as u64 * bpp as u64).div_ceil(32)) * 4;
        let need = stride.saturating_mul(height.unsigned_abs() as u64);
        pixel_offset >= 14 + dib as u64 && pixel_offset.saturating_add(need) <= data.len() as u64
    } else {
        true
    }
}

/// A TIFF file (not an EXIF blob inside another
/// container) claims XMP/IPTC/ICC only when IFD0 carries
/// an actual image: nonzero geometry plus strip or tile
/// data tags. A metadata-only TIFF stub reported title,
/// headline and profile for a non-image, unlike every
/// other gated container. EXIF field/orientation reads
/// of a raw TIFF stay ungated (that is the EXIF-blob
/// reader's job).
pub(crate) fn tiff_has_image(data: &[u8]) -> bool {
    if !is_tiff_container(data) {
        return false;
    }
    let le = data.starts_with(b"II");
    let u16v = |at: usize| -> Option<u16> {
        let b: [u8; 2] = data.get(at..at + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let u32v = |at: usize| -> Option<u32> {
        let b: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let u64v = |at: usize| -> Option<u64> {
        let b: [u8; 8] = data.get(at..at + 8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };
    let (ifd, big) = match u16v(2) {
        Some(42) => (u32v(4).unwrap_or(0) as usize, false),
        Some(43) => (
            usize::try_from(u64v(8).unwrap_or(0)).unwrap_or(usize::MAX),
            true,
        ),
        _ => return false,
    };
    let (count, entry_size, header) = if big {
        (
            usize::try_from(u64v(ifd).unwrap_or(0)).unwrap_or(usize::MAX),
            20usize,
            8usize,
        )
    } else {
        (u16v(ifd).unwrap_or(0) as usize, 12usize, 2usize)
    };
    if count > 512 {
        return false;
    }
    let (mut w, mut h) = (0u64, 0u64);
    let (mut strip_offsets, mut strip_counts) = (None, None);
    let (mut tile_offsets, mut tile_counts) = (None, None);
    let mut seen_geometry: Vec<u16> = Vec::new();
    // Strip/tile offset and byte-count values, scalar or
    // array form (SHORT/LONG, LONG8 in BigTIFF). Presence
    // alone claimed an image whose strip byte count ran
    // past EOF; the extents are checked below. The array
    // itself must lie in the file, which also bounds the
    // value count by the file size.
    let segment_values = |at: usize, typ: u16, n: u64| -> Option<Vec<u64>> {
        let unit: u64 = match typ {
            3 => 2,
            4 => 4,
            16 if big => 8,
            _ => return None,
        };
        let total = usize::try_from(n.checked_mul(unit)?).ok()?;
        let field_at = at + if big { 12 } else { 8 };
        let bytes_at = if total <= if big { 8 } else { 4 } {
            field_at
        } else if big {
            usize::try_from(u64v(field_at)?).ok()?
        } else {
            u32v(field_at)? as usize
        };
        if bytes_at.checked_add(total)? > data.len() {
            return None;
        }
        let mut out = Vec::with_capacity(usize::try_from(n).ok()?);
        for i in 0..n as usize {
            let v = match unit {
                2 => u16v(bytes_at + i * 2)? as u64,
                4 => u32v(bytes_at + i * 4)? as u64,
                _ => u64v(bytes_at + i * 8)?,
            };
            out.push(v);
        }
        Some(out)
    };
    for i in 0..count {
        let at = ifd + header + i * entry_size;
        let (Some(tag), Some(typ)) = (u16v(at), u16v(at + 2)) else {
            return false;
        };
        let n = if big {
            u64v(at + 4).unwrap_or(0)
        } else {
            u32v(at + 4).unwrap_or(0) as u64
        };
        if n == 0 {
            continue;
        }
        // Duplicate geometry/strip tags are ambiguous:
        // entry order decided the gate (first width 0,
        // second 1 claimed an image audit rejects).
        if matches!(tag, 256 | 257 | 273 | 279 | 324 | 325) {
            if seen_geometry.contains(&tag) {
                return false;
            }
            seen_geometry.push(tag);
        }
        // Inline scalar value (SHORT/LONG/LONG8, count 1).
        // BigTIFF LONG8 geometry is legal and the decoder
        // reads it; the gate read it as zero and reported
        // a real image's metadata as empty.
        let scalar = if n == 1 && typ == 3 {
            u16v(at + if big { 12 } else { 8 }).unwrap_or(0) as u64
        } else if n == 1 && typ == 4 {
            u32v(at + if big { 12 } else { 8 }).unwrap_or(0) as u64
        } else if n == 1 && typ == 16 && big {
            u64v(at + 12).unwrap_or(0)
        } else {
            0 // array form: no inline scalar to trust
        };
        match tag {
            256 => w = scalar,
            257 => h = scalar,
            273 => strip_offsets = segment_values(at, typ, n),
            279 => strip_counts = segment_values(at, typ, n),
            324 => tile_offsets = segment_values(at, typ, n),
            325 => tile_counts = segment_values(at, typ, n),
            _ => {}
        }
    }
    // Every declared segment extent must lie inside the
    // file: offset+byte-count past EOF is a truncated
    // image, not one the metadata describes. A present
    // but unreadable/mismatched pair voids the claim
    // even beside a valid pair of the other kind.
    let segments_ok = |offsets: &Option<Vec<u64>>, counts: &Option<Vec<u64>>| -> bool {
        match (offsets, counts) {
            (Some(offsets), Some(counts)) => {
                !offsets.is_empty()
                    && offsets.len() == counts.len()
                    && offsets.iter().zip(counts).all(|(&off, &len)| {
                        off > 0
                            && len > 0
                            && off
                                .checked_add(len)
                                .is_some_and(|end| end <= data.len() as u64)
                    })
            }
            _ => false,
        }
    };
    let strips_ok = segments_ok(&strip_offsets, &strip_counts);
    let tiles_ok = segments_ok(&tile_offsets, &tile_counts);
    let strips_present = seen_geometry.contains(&273) || seen_geometry.contains(&279);
    let tiles_present = seen_geometry.contains(&324) || seen_geometry.contains(&325);
    w > 0
        && h > 0
        && w.checked_mul(h)
            .is_some_and(|n| n <= crate::hostile::AUDIT_MAX_PIXELS)
        && (strips_ok || tiles_ok)
        && (!strips_present || strips_ok)
        && (!tiles_present || tiles_ok)
}

/// XMP carrier inside the EXIF TIFF blob (tag 700), as
/// IPTC tags 33723/34377 already are: `Some(Some(packet))`
/// one readable carrier, `Some(None)` a carrier present
/// but unreadable/ambiguous (duplicate tag or duplicate
/// EXIF blocks hiding one), `None` no carrier.
fn exif_xmp_carrier(data: &[u8]) -> Option<Option<Vec<u8>>> {
    exif_tag_carrier(data, 700, MAX_XMP_BYTES)
}

/// ICC carrier inside the EXIF TIFF blob (tag 34675):
/// the tag-700 analogue for colour. Alone it is the
/// profile (bytes preserved exactly); beside a primary
/// ICC carrier it is ambiguous, not first-wins; embed
/// cannot rewrite the EXIF blob, so it refuses.
pub(crate) fn exif_icc_carrier(data: &[u8]) -> Option<Option<Vec<u8>>> {
    // Cap matches the colour reader's MAX_PROFILE.
    exif_tag_carrier(data, 34675, 4 * 1024 * 1024)
}

fn exif_tag_carrier(data: &[u8], tag: u16, cap: usize) -> Option<Option<Vec<u8>>> {
    if is_tiff_container(data) {
        return None; // the tag is the primary carrier there
    }
    if let Some(blob) = crate::exif::tiff_blob(data) {
        return match tiff_tag_count(blob, tag) {
            0 => None,
            1 => Some(tiff_tag_bytes(blob, tag, cap)),
            _ => Some(None),
        };
    }
    // No single readable EXIF blob: duplicate EXIF blocks
    // could hide a carrier beside the primary one, so
    // their presence is itself ambiguity.
    let mut blocks = 0usize;
    if data.starts_with(&[0xFF, 0xD8]) {
        walk_jpeg_segments_pub(data, &mut |marker, seg| {
            if marker == 0xE1 && seg.starts_with(b"Exif\0\0") {
                blocks += 1;
            }
        });
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        let mut pos = 8usize;
        while pos + 8 <= data.len() {
            let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            if &data[pos + 4..pos + 8] == b"eXIf" {
                blocks += 1;
            }
            match pos.checked_add(12 + len) {
                Some(next) if next > pos => pos = next,
                _ => break,
            }
        }
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        if let Some(end) = webp_exact_end(data) {
            let mut pos = 12usize;
            while pos + 8 <= end {
                let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
                if &data[pos..pos + 4] == b"EXIF" {
                    blocks += 1;
                }
                match pos.checked_add(8 + len + (len & 1)) {
                    Some(next) if next > pos => pos = next,
                    _ => break,
                }
            }
        }
    }
    (blocks > 1).then_some(None)
}

pub fn extract_xmp(data: &[u8]) -> Option<String> {
    if !container_has_image(data) {
        return None;
    }
    let primary: Option<std::borrow::Cow<'_, [u8]>> = if data.starts_with(&[0xFF, 0xD8]) {
        jpeg_xmp(data).map(Into::into)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        png_xmp(data).map(Into::into)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        webp_xmp(data).map(Into::into)
    } else if is_tiff_container(data) {
        if !tiff_has_image(data) {
            return None;
        }
        tiff_tag_bytes(data, 700, MAX_XMP_BYTES).map(Into::into)
    } else if data.starts_with(b"<?xpacket") || data.starts_with(b"<x:xmpmeta") {
        Some(data.into())
    } else {
        None
    };
    // Tag 700 inside the EXIF blob is a second carrier:
    // beside a primary packet it is ambiguous (not
    // first-wins), alone it is the packet. It was
    // invisible while embed preserved it beside a new
    // packet claiming replaced_existing=false.
    let packet: std::borrow::Cow<'_, [u8]> = match (primary, exif_xmp_carrier(data)) {
        (Some(_), Some(_)) => return None,
        (Some(packet), None) => packet,
        (None, Some(Some(packet))) => packet.into(),
        _ => return None,
    };
    // Over-cap packet: refuse whole rather than report
    // the first MiB's fields as the whole story (the TIFF
    // sibling already refuses over-cap tags).
    if packet.len() > MAX_XMP_BYTES {
        return None;
    }
    // Invalid UTF-8 is not a packet to lossy-repair into
    // a claim (audit sub-audits require UTF-8; IPTC
    // non-UTF8 already voids).
    String::from_utf8(packet.into_owned()).ok()
}

pub(crate) fn is_tiff_container(data: &[u8]) -> bool {
    data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || data.starts_with(b"II+\0")
        || data.starts_with(b"MM\0+")
}

/// Raw bytes of one IFD0 tag in a classic TIFF or BigTIFF,
/// capped at `cap`. Types are read as bytes regardless of the
/// declared type (XMP/IPTC/ICC payloads are BYTE/UNDEFINED);
/// count is the byte count for those types. Bounded and
/// hostile-safe: every offset is checked, entry count capped.
pub(crate) fn tiff_tag_bytes(data: &[u8], want: u16, cap: usize) -> Option<Vec<u8>> {
    let le = match data.get(0..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16v = |b: &[u8]| -> Option<u16> {
        let a: [u8; 2] = b.get(..2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        })
    };
    let u32v = |b: &[u8]| -> Option<u32> {
        let a: [u8; 4] = b.get(..4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    };
    let u64v = |b: &[u8]| -> Option<u64> {
        let a: [u8; 8] = b.get(..8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        })
    };
    let magic = u16v(data.get(2..4)?)?;
    let (big, ifd) = match magic {
        42 => (false, u32v(data.get(4..8)?)? as usize),
        43 => {
            // BigTIFF: offset size 8, reserved 0, u64 IFD offset.
            if u16v(data.get(4..6)?)? != 8 || u16v(data.get(6..8)?)? != 0 {
                return None;
            }
            (true, usize::try_from(u64v(data.get(8..16)?)?).ok()?)
        }
        _ => return None,
    };
    // The IFD must lie inside the file, past the header.
    // Checking this before any `ifd + n` arithmetic is what
    // keeps a forged BigTIFF offset near usize::MAX from
    // overflowing (panic in debug, wrap in release).
    let header_len = if big { 16 } else { 8 };
    if ifd < header_len || ifd >= data.len() {
        return None;
    }
    let (count, entry_len, inline_max) = if big {
        (
            usize::try_from(u64v(data.get(ifd..ifd.checked_add(8)?)?)?).ok()?,
            20usize,
            8usize,
        )
    } else {
        (
            u16v(data.get(ifd..ifd.checked_add(2)?)?)? as usize,
            12usize,
            4usize,
        )
    };
    if count > 4096 {
        return None;
    }
    let entries_at = ifd.checked_add(if big { 8 } else { 2 })?;
    let mut found: Option<Vec<u8>> = None;
    let mut found_range: Option<(usize, usize)> = None;
    for i in 0..count {
        let at = entries_at.checked_add(i.checked_mul(entry_len)?)?;
        let e = data.get(at..at.checked_add(entry_len)?)?;
        if u16v(e)? != want {
            continue;
        }
        // A second entry for the same tag makes the payload
        // ambiguous; first-wins would let entry order decide
        // which ICC/XMP/IPTC the viewer believes.
        if found.is_some() {
            return None;
        }
        let ty = u16v(&e[2..4])?;
        // Payload tags have defined types: XMP (700) is BYTE,
        // ICC (34675) and Photoshop IRB (34377) are UNDEFINED,
        // IPTC-NAA (33723) is LONG (count in 4-byte units).
        // Reading any other type as raw bytes reinterpreted
        // SHORT/LONG arrays in file byte order as metadata.
        let unit: usize = match (want, ty) {
            (700, 1) | (34675, 7) | (34377, 7) => 1,
            (33723, 4) => 4,
            _ => return None,
        };
        let n = if big {
            u64v(&e[4..12])?
        } else {
            u32v(&e[4..8])? as u64
        };
        let total = usize::try_from(n.checked_mul(unit as u64)?).ok()?;
        if total > cap {
            return None;
        }
        found = Some(if total <= inline_max {
            let field = if big { &e[12..20] } else { &e[8..12] };
            field[..total].to_vec()
        } else {
            let off = if big {
                usize::try_from(u64v(&e[12..20])?).ok()?
            } else {
                u32v(&e[8..12])? as usize
            };
            // Payload overlapping the header or its own IFD
            // (next-IFD pointer included), from either side,
            // is parser-confusion geometry, not metadata.
            let ifd_end = entries_at
                .checked_add(count.checked_mul(entry_len)?)?
                .checked_add(if big { 8 } else { 4 })?;
            let payload_end = off.checked_add(total)?;
            if off < header_len || (off < ifd_end && ifd < payload_end) {
                return None;
            }
            found_range = Some((off, payload_end));
            data.get(off..off.checked_add(total)?)?.to_vec()
        });
    }
    // Payload overlapping any reachable directory (next
    // IFD chain, Exif/GPS/Interop/SubIFD pointers) is
    // directory bytes reinterpreted as metadata, as the
    // EXIF reader already refuses for its values.
    if let Some((off, payload_end)) = found_range {
        let mut queue = vec![ifd];
        let mut seen: Vec<usize> = Vec::new();
        while let Some(dir) = queue.pop() {
            if seen.contains(&dir) || seen.len() >= 64 {
                continue;
            }
            seen.push(dir);
            if dir < header_len || dir >= data.len() {
                continue;
            }
            // Even an unparseable directory occupies its
            // count field: payload starting there is
            // directory bytes, whatever the count says.
            if off < dir + if big { 8 } else { 2 } && dir < payload_end {
                return None;
            }
            let Some(dir_count) = (if big {
                data.get(dir..dir + 8)
                    .and_then(u64v)
                    .and_then(|v| usize::try_from(v).ok())
            } else {
                data.get(dir..dir + 2).and_then(u16v).map(|v| v as usize)
            }) else {
                continue;
            };
            if dir_count > 4096 {
                continue;
            }
            let dir_entries = dir + if big { 8 } else { 2 };
            let dir_end = dir_entries
                .saturating_add(dir_count.saturating_mul(entry_len))
                .saturating_add(if big { 8 } else { 4 });
            if off < dir_end && dir < payload_end {
                return None;
            }
            for i in 0..dir_count {
                let at = dir_entries + i * entry_len;
                let Some(e) = data.get(at..at + entry_len) else {
                    break;
                };
                let Some(tag) = u16v(e) else { break };
                if matches!(tag, 330 | 34665 | 34853 | 40965) {
                    // Pointer value(s): inline LONG/LONG8,
                    // or an array of them (SubIFDs).
                    let ty = u16v(&e[2..4]).unwrap_or(0);
                    let n = if big {
                        u64v(&e[4..12]).unwrap_or(0)
                    } else {
                        u32v(&e[4..8]).unwrap_or(0) as u64
                    };
                    let unit = match ty {
                        4 => 4usize,
                        16 => 8,
                        _ => continue,
                    };
                    let total = (n as usize).saturating_mul(unit);
                    let field = if big { &e[12..20] } else { &e[8..12] };
                    let bytes: Vec<u8> = if total <= inline_max {
                        field[..total.min(field.len())].to_vec()
                    } else {
                        let array_at = if big {
                            u64v(field).unwrap_or(0) as usize
                        } else {
                            u32v(field).unwrap_or(0) as usize
                        };
                        match data.get(array_at..array_at.saturating_add(total.min(4096))) {
                            Some(b) => b.to_vec(),
                            None => continue,
                        }
                    };
                    for chunk in bytes.chunks_exact(unit) {
                        let target = if unit == 8 {
                            u64v(chunk).unwrap_or(0) as usize
                        } else {
                            u32v(chunk).unwrap_or(0) as usize
                        };
                        if target != 0 {
                            queue.push(target);
                        }
                    }
                }
            }
            let next_at = dir_entries + dir_count * entry_len;
            let next = if big {
                data.get(next_at..next_at + 8).and_then(u64v).unwrap_or(0) as usize
            } else {
                data.get(next_at..next_at + 4).and_then(u32v).unwrap_or(0) as usize
            };
            if next != 0 {
                queue.push(next);
            }
        }
    }
    found
}

/// How many IFD0 entries carry `want` (0 when the container
/// header/IFD does not parse). Distinguishes "tag absent"
/// from "tag duplicated", which `tiff_tag_bytes` collapses.
fn tiff_tag_count(data: &[u8], want: u16) -> usize {
    let le = match data.get(0..2) {
        Some(b"II") => true,
        Some(b"MM") => false,
        _ => return 0,
    };
    let u16v = |b: &[u8]| -> Option<u16> {
        let a: [u8; 2] = b.get(..2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        })
    };
    let u32v = |b: &[u8]| -> Option<u32> {
        let a: [u8; 4] = b.get(..4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    };
    let u64v = |b: &[u8]| -> Option<u64> {
        let a: [u8; 8] = b.get(..8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        })
    };
    let Some(magic) = data.get(2..4).and_then(u16v) else {
        return 0;
    };
    let (big, ifd) = match magic {
        42 => match data.get(4..8).and_then(u32v) {
            Some(v) => (false, v as usize),
            None => return 0,
        },
        43 => match data
            .get(8..16)
            .and_then(u64v)
            .and_then(|v| usize::try_from(v).ok())
        {
            Some(v) => (true, v),
            None => return 0,
        },
        _ => return 0,
    };
    let header_len = if big { 16 } else { 8 };
    if ifd < header_len || ifd >= data.len() {
        return 0;
    }
    let (count, entry_len) = if big {
        match data
            .get(ifd..ifd + 8)
            .and_then(u64v)
            .and_then(|v| usize::try_from(v).ok())
        {
            Some(v) => (v, 20usize),
            None => return 0,
        }
    } else {
        match data.get(ifd..ifd + 2).and_then(u16v) {
            Some(v) => (v as usize, 12usize),
            None => return 0,
        }
    };
    if count > 4096 {
        return 0;
    }
    let entries_at = ifd + if big { 8 } else { 2 };
    let mut found = 0;
    for i in 0..count {
        let at = entries_at + i * entry_len;
        match data.get(at..at + 2).and_then(u16v) {
            Some(tag) if tag == want => found += 1,
            Some(_) => {}
            None => return 0,
        }
    }
    found
}

/// Walk every JPEG segment in the header *and* between
/// progressive scans, calling `f(marker, payload)` for each
/// length-bearing segment. Returns false on structural
/// breakage. Metadata readers, strip and embed must agree on
/// what segments exist: the old per-reader walks stopped at
/// the first SOS, so interleaved/appended metadata was
/// invisible to readers, reported by the audit, and removed
/// by strip — three answers about one file.
pub(crate) fn walk_jpeg_segments_pub<'a>(data: &'a [u8], f: &mut dyn FnMut(u8, &'a [u8])) -> bool {
    let mut pos = 2usize;
    loop {
        if data.get(pos) != Some(&0xFF) {
            return false;
        }
        let mut marker_at = pos + 1;
        while data.get(marker_at) == Some(&0xFF) {
            marker_at += 1;
        }
        let Some(&marker) = data.get(marker_at) else {
            return false;
        };
        if marker == 0xD9 {
            // Bytes after EOI are appended data. A reader
            // that stops here reports the header metadata
            // as the whole story while a second packet sits
            // appended (strip removes it, audit flags it):
            // the claim is ambiguous, not clean.
            return marker_at + 1 == data.len();
        }
        if marker == 0x00 || marker == 0xD8 {
            return false;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            pos = marker_at + 1;
            continue;
        }
        let len_at = marker_at + 1;
        let (Some(&hi), Some(&lo)) = (data.get(len_at), data.get(len_at + 1)) else {
            return false;
        };
        let len = u16::from_be_bytes([hi, lo]) as usize;
        if len < 2 {
            return false;
        }
        let Some(seg) = data.get(len_at + 2..len_at + len) else {
            return false;
        };
        f(marker, seg);
        pos = len_at + len;
        if marker == 0xDA {
            // Entropy data to the next real marker.
            let mut i = pos;
            loop {
                if i + 1 >= data.len() {
                    return false;
                }
                if data[i] == 0xFF && !matches!(data[i + 1], 0x00 | 0xD0..=0xD7) {
                    if data[i + 1] == 0xFF {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += if data[i] == 0xFF { 2 } else { 1 };
            }
            pos = i;
        }
    }
}

fn jpeg_xmp(data: &[u8]) -> Option<&[u8]> {
    const NS: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
    const EXT_NS: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";
    let mut found: Option<&[u8]> = None;
    let mut ambiguous = false;
    let ok = walk_jpeg_segments_pub(data, &mut |marker, seg| {
        if marker == 0xE1 && seg.starts_with(NS) {
            if found.is_some() {
                ambiguous = true;
            }
            found = Some(&seg[NS.len()..]);
        }
        // A namespace-prefix APP1 without the terminating
        // NUL, or old XMP in an APP13 IRB 0x0424 resource,
        // is a second packet carrier embed removes: the
        // APP1 packet alone is not the whole story.
        if marker == 0xE1
            && !seg.starts_with(NS)
            && (seg.starts_with(&NS[..NS.len() - 1])
                || seg.starts_with(&EXT_NS[..EXT_NS.len() - 1]))
        {
            ambiguous = true;
        }
        if marker == 0xED {
            for header in [&b"Photoshop 3.0\0"[..], b"Adobe_Photoshop2.5:"] {
                if let Some(irb) = seg.strip_prefix(header) {
                    // Tri-state, not is_some(): the plain
                    // lookup returns None on duplicate 0x0424
                    // resources and malformed IRB tails, which
                    // read as "absent" here while embed
                    // removes both packets. Anything but a
                    // proven absence is a second carrier. An
                    // IRB that does not parse whole may also
                    // carry an old packet past the junk: embed
                    // drops it whole, so the APP1 packet alone
                    // is not the whole story.
                    if photoshop_irb_presence(irb, 0x0424) != IrbPresence::Absent
                        || !photoshop_irb_well_formed(irb)
                    {
                        ambiguous = true;
                    }
                }
            }
        }
        if marker == 0xE1 && seg.starts_with(EXT_NS) {
            // Extended XMP carries the overflow of a >64 KiB
            // packet; reading only the main packet reports
            // truncated fields as the whole story.
            ambiguous = true;
        }
    });
    if !ok || ambiguous {
        return None;
    }
    found
}

fn png_xmp(data: &[u8]) -> Option<Vec<u8>> {
    // iTXt: keyword\0 compression-flag compression-method
    // language\0 translated\0 text. Compressed text is a zlib
    // stream, inflated with the render crate's decoder capped
    // at MAX_XMP_BYTES so a zip-bomb packet cannot expand past
    // what the parser would examine anyway. Exactly one XMP
    // iTXt, CRC-verified, after IHDR: duplicates are
    // ambiguous, not first-wins.
    let mut pos = 8usize;
    let mut found: Option<Vec<u8>> = None;
    let mut first = true;
    loop {
        let len = u32::from_be_bytes(data.get(pos..pos + 4)?.try_into().ok()?) as usize;
        let kind = data.get(pos + 4..pos + 8)?;
        let chunk = data.get(pos + 8..pos.checked_add(8)?.checked_add(len)?)?;
        if first && kind != b"IHDR" {
            return None;
        }
        first = false;
        // XMP also lives in tEXt/zTXt under the same
        // keyword (embed removes all three forms): a lone
        // text packet reads, but a second carrier beside
        // the iTXt packet is ambiguous, not invisible.
        if matches!(kind, b"tEXt" | b"zTXt") && chunk.starts_with(b"XML:com.adobe.xmp\0") {
            if found.is_some() {
                return None;
            }
            let stored =
                u32::from_be_bytes(data.get(pos + 8 + len..pos + 12 + len)?.try_into().ok()?);
            if crate::hostile::crc32(&data[pos + 4..pos + 8 + len]) != stored {
                return None;
            }
            let rest = &chunk[b"XML:com.adobe.xmp\0".len()..];
            if rest.len() > MAX_XMP_BYTES {
                return None;
            }
            found = Some(if kind == b"tEXt" {
                rest.to_vec()
            } else {
                // zTXt: compression byte (0 = zlib), then stream.
                if rest.first() != Some(&0) {
                    return None;
                }
                // Exact stream accounting (tail/Adler),
                // as iCCP already had.
                let inflated = inflate_zlib_exact(&rest[1..], MAX_XMP_BYTES + 1)?;
                if inflated.len() > MAX_XMP_BYTES {
                    return None;
                }
                inflated
            });
        }
        if kind == b"iTXt" && chunk.starts_with(b"XML:com.adobe.xmp\0") {
            if found.is_some() {
                return None;
            }
            let stored =
                u32::from_be_bytes(data.get(pos + 8 + len..pos + 12 + len)?.try_into().ok()?);
            if crate::hostile::crc32(&data[pos + 4..pos + 8 + len]) != stored {
                return None;
            }
            let rest = &chunk[b"XML:com.adobe.xmp\0".len()..];
            if rest.len() < 2 || rest[1] != 0 || rest[0] > 1 {
                return None; // unknown compression flag/method
            }
            let compressed = rest[0] != 0;
            let rest = &rest[2..];
            let lang_end = rest.iter().position(|&b| b == 0)?;
            let rest = &rest[lang_end + 1..];
            let translated_end = rest.iter().position(|&b| b == 0)?;
            let text = &rest[translated_end + 1..];
            found = Some(if compressed {
                let inflated = inflate_zlib_exact(text, MAX_XMP_BYTES + 1)?;
                if inflated.len() > MAX_XMP_BYTES {
                    return None;
                }
                inflated
            } else {
                if text.len() > MAX_XMP_BYTES {
                    return None;
                }
                text.to_vec()
            });
        }
        if kind == b"IEND" {
            // Trailing bytes after IEND are appended data;
            // an XMP packet before them is not the whole
            // story (same rule as JPEG EOI).
            return if pos.checked_add(12)?.checked_add(len)? == data.len() {
                found
            } else {
                None
            };
        }
        pos = pos.checked_add(12)?.checked_add(len)?;
    }
}

/// Exact RIFF accounting for metadata readers: a nonzero
/// RIFF size must end exactly at EOF. Trailing bytes, a
/// partial trailing chunk, or a size past EOF make the
/// metadata claim ambiguous (JPEG/PNG readers already void
/// on appended data); strip reports/drops them instead.
pub(crate) fn webp_exact_end(data: &[u8]) -> Option<usize> {
    let riff_len = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?) as usize;
    if riff_len == 0 {
        // Streaming-writer placeholder: unbounded, but the
        // chunk walk must still tile the file exactly.
        return Some(data.len());
    }
    let end = 8usize.checked_add(riff_len)?;
    (end == data.len()).then_some(end)
}

fn webp_xmp(data: &[u8]) -> Option<&[u8]> {
    let end = webp_exact_end(data)?;
    let mut pos = 12usize;
    let mut found: Option<&[u8]> = None;
    // XMP exists only in extended WebP: VP8X must be the
    // first chunk and its XMP flag (0x04) must agree with
    // the chunk's presence, exactly as the ICC reader
    // already required for ICCP. A flag/chunk disagreement
    // is the false-ready shape a privacy UI must not trust.
    let mut vp8x_xmp_flag: Option<bool> = None;
    let mut first = true;
    while pos + 8 <= end {
        let kind = data.get(pos..pos + 4)?;
        let len = u32::from_le_bytes(data.get(pos + 4..pos + 8)?.try_into().ok()?) as usize;
        let chunk = data.get(pos.checked_add(8)?..pos.checked_add(8)?.checked_add(len)?)?;
        if pos + 8 + len > end {
            return None;
        }
        if kind == b"VP8X" {
            if !first || vp8x_xmp_flag.is_some() || len != 10 {
                return None;
            }
            vp8x_xmp_flag = Some(chunk[0] & 0x04 != 0);
        }
        if kind == b"XMP " {
            if found.is_some() {
                return None;
            }
            found = Some(chunk);
        }
        first = false;
        pos = pos.checked_add(8 + len + (len % 2))?;
    }
    if pos != end {
        return None; // partial trailing chunk
    }
    if found.is_some() && vp8x_xmp_flag != Some(true) {
        return None;
    }
    found
}

/// Parse the fields the viewer surfaces from an XMP packet.
/// Handles both attribute form (`xmp:Rating="4"`) and element
/// form (`<xmp:Rating>4</xmp:Rating>`), and rdf:Alt/Bag/Seq
/// `rdf:li` lists for dc:title/description/subject/creator.
pub fn parse_xmp(xml: &str) -> XmpMetadata {
    // Over-cap packet refused whole: fields past the cap
    // (a rating after 1 MiB of padding) made the prefix
    // fields a partial-as-complete report.
    if xml.len() > MAX_XMP_BYTES {
        return XmpMetadata::default();
    }
    let xml = normalize_xml(xml);
    let xml = &xml;
    // A rebound prefix is not Dublin Core / XMP: markup in
    // xmlns:dc="urn:evil" fabricated a title.
    // rdf:Alt/Seq/li structure is part of every dc field:
    // a rebound rdf prefix fabricated titles/keywords
    // from non-RDF markup.
    let dc_ok = namespace_ok(xml, "dc", "http://purl.org/dc/elements/1.1/")
        && namespace_ok(xml, "rdf", "http://www.w3.org/1999/02/22-rdf-syntax-ns#");
    let xmp_ok = namespace_ok(xml, "xmp", "http://ns.adobe.com/xap/1.0/");
    let dc = |tag: &str| if dc_ok { field_value(xml, tag) } else { None };
    XmpMetadata {
        title: dc("dc:title"),
        description: dc("dc:description"),
        creator: if dc_ok { creator_value(xml) } else { None },
        rights: dc("dc:rights"),
        keywords: if dc_ok {
            all_li(xml, "dc:subject")
        } else {
            Vec::new()
        },
        rating: if !xmp_ok {
            None
        } else {
            unique_value(
                attr_values(xml, "xmp:Rating")
                    .into_iter()
                    .chain(element_texts(xml, "xmp:Rating"))
                    .collect(),
            )
            .and_then(|v| v.trim().parse::<i8>().ok())
            .filter(|r| (-1..=5).contains(r))
        },
        label: if !xmp_ok {
            None
        } else {
            unique_value(
                attr_values(xml, "xmp:Label")
                    .into_iter()
                    .chain(element_texts(xml, "xmp:Label"))
                    .collect(),
            )
            // Sole empty/blank label was Some("") (and a
            // read->embed round-trip then errored on it);
            // over-cap voids like other fields.
            .filter(|v| !v.trim().is_empty() && v.chars().count() <= 512)
        },
        create_date: if !xmp_ok {
            None
        } else {
            unique_value(
                attr_values(xml, "xmp:CreateDate")
                    .into_iter()
                    .chain(element_texts(xml, "xmp:CreateDate"))
                    .collect(),
            )
            .filter(|d| valid_xmp_date(d))
        },
    }
}

/// False when `xmlns:<prefix>` is declared to a URI other
/// than the well-known one (undeclared is the tolerant
/// default real packets rely on).
fn namespace_ok(xml: &str, prefix: &str, uri: &str) -> bool {
    // Scope-aware: a declaration binds the prefix only
    // for the element carrying it and its descendants.
    // A correct declaration inside a closed sibling does
    // not validate a later use, and an evil declaration
    // inside a closed sibling does not void one. Only a
    // declaration inside a tag, outside quoted values,
    // counts. Undeclared everywhere stays tolerant (real
    // packets rely on it); declared somewhere but never
    // in scope for a use does not validate that use.
    let decl = format!("xmlns:{prefix}");
    // Stack of (element name, declaration for this
    // prefix on that element; empty string = malformed,
    // declaration-stack length before this element).
    // Name positions are indexed: rposition per closing
    // tag made deep mismatched nesting quadratic, and
    // the in-scope declaration is maintained, not
    // rescanned per use.
    let mut stack: Vec<(String, Option<String>, usize)> = Vec::new();
    let mut positions: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    let mut decl_values: Vec<String> = Vec::new();
    let mut any_declaration = false;
    let mut saw_use = false;
    let mut undeclared_use = false;
    let mut rest = xml;
    loop {
        let Some(at) = rest.find('<') else {
            break;
        };
        let tail = &rest[at + 1..];
        let Some(end) = tag_end(tail) else {
            break;
        };
        let tag = &tail[..end];
        rest = &tail[end + 1..];
        if let Some(close_name) = tag.strip_prefix('/') {
            let name = close_name
                .trim()
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("");
            // Pop to the matching open element. A close
            // naming no open element is mismatched
            // markup: it ends the innermost element's
            // scope rather than leaking its declarations
            // to later siblings.
            let target = positions
                .get(name)
                .and_then(|v| v.last().copied())
                .or_else(|| stack.len().checked_sub(1));
            if let Some(pos) = target {
                if pos < stack.len() {
                    let restore = stack[pos].2;
                    for (popped, _, _) in stack.drain(pos..) {
                        if let Some(v) = positions.get_mut(&popped) {
                            v.pop();
                        }
                    }
                    decl_values.truncate(restore);
                }
            }
            continue;
        }
        if tag.starts_with('!') || tag.starts_with('?') {
            continue;
        }
        let self_closing = tag.trim_end().ends_with('/');
        let name_end = tag
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(tag.len());
        let name = &tag[..name_end];
        // Declaration on this element (well-formed value
        // or a malformed declaration-shaped attribute).
        let values = attr_values_in_tag(tag, &decl);
        let mut declarations = 0usize;
        {
            let mut quote: Option<char> = None;
            let mut pos = 0usize;
            while pos < tag.len() {
                let c = tag[pos..].chars().next().unwrap();
                match quote {
                    Some(q) if c == q => quote = None,
                    Some(_) => {}
                    None if c == '"' || c == '\'' => quote = Some(c),
                    None if tag[pos..].starts_with(&decl)
                        && pos > 0
                        && tag[..pos]
                            .chars()
                            .next_back()
                            .is_some_and(|p| p.is_whitespace())
                        && tag[pos + decl.len()..].trim_start().starts_with('=') =>
                    {
                        declarations += 1;
                    }
                    None => {}
                }
                pos += c.len_utf8();
            }
        }
        if declarations > 0 {
            any_declaration = true;
        }
        let own_decl: Option<String> = if declarations > 1 || declarations > values.len() {
            // Duplicate xmlns:<prefix> on one element is
            // not well-formed; first-wins hid the second.
            Some(String::new()) // malformed: not the namespace
        } else {
            values.into_iter().next()
        };
        // Uses: this element's name, or an attribute name
        // in this tag, carrying the prefix.
        let element_use = name
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(':'));
        let attr_use = {
            let needle = format!("{prefix}:");
            let mut quote: Option<char> = None;
            let mut pos = 0usize;
            let mut found = false;
            while pos < tag.len() {
                let c = tag[pos..].chars().next().unwrap();
                match quote {
                    Some(q) if c == q => quote = None,
                    Some(_) => {}
                    None if c == '"' || c == '\'' => quote = Some(c),
                    None if tag[pos..].starts_with(&needle)
                        && pos > 0
                        && tag[..pos]
                            .chars()
                            .next_back()
                            .is_some_and(|p| p.is_whitespace()) =>
                    {
                        found = true;
                        break;
                    }
                    None => {}
                }
                pos += c.len_utf8();
            }
            found
        };
        if element_use || attr_use {
            saw_use = true;
            // Nearest in-scope declaration: this element,
            // then ancestors innermost-first.
            let in_scope = own_decl.clone().or_else(|| decl_values.last().cloned());
            match in_scope {
                Some(value) => {
                    if value != uri {
                        return false;
                    }
                }
                None => {
                    // Decided after the walk: a declaration
                    // may still sit later in the packet.
                    undeclared_use = true;
                }
            }
        }
        if !self_closing {
            let restore = decl_values.len();
            if let Some(value) = &own_decl {
                decl_values.push(value.clone());
            }
            positions
                .entry(name.to_string())
                .or_default()
                .push(stack.len());
            stack.push((name.to_string(), own_decl, restore));
        }
    }
    // A use with no in-scope declaration validates only
    // when the prefix is declared nowhere in the packet.
    !(saw_use && undeclared_use && any_declaration)
}

/// An XMP date is an ISO-8601 calendar date, optionally with
/// a time and zone: `9999-99-99T99:99:99` reported as
/// "Created" is a false claim, and embedding it writes the
/// lie into the copy. Validate the calendar, not just the
/// shape.
pub(crate) fn valid_xmp_date(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = text.get(range)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if year == 0 || day == 0 || day > days {
        return false;
    }
    if b.len() == 10 {
        return true;
    }
    // Time: THH:MM:SS, optional fraction, optional zone.
    if b[10] != b'T' || b.len() < 19 || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let (Some(h), Some(m), Some(s)) = (digits(11..13), digits(14..16), digits(17..19)) else {
        return false;
    };
    if h > 23 || m > 59 || s > 59 {
        return false;
    }
    let mut rest = &text[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let n = frac.bytes().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return false;
        }
        rest = &frac[n..];
    }
    if rest.is_empty() || rest == "Z" {
        return true;
    }
    // Zone: +HH:MM or +HHMM, within a day of UTC.
    let zone = rest.strip_prefix(['+', '-']).unwrap_or("");
    // Multibyte zone text sliced at byte 2 panicked on a
    // non-char-boundary; a zone is ASCII digits/colon only.
    if !zone.is_ascii() {
        return false;
    }
    let (zh, zm) = if zone.len() == 5 && zone.as_bytes()[2] == b':' {
        (&zone[..2], &zone[3..])
    } else if zone.len() == 4 {
        (&zone[..2], &zone[2..])
    } else {
        return false;
    };
    matches!(
        (zh.parse::<u32>(), zm.parse::<u32>()),
        (Ok(h), Ok(m)) if h <= 14 && m <= 59 && (h < 14 || m == 0)
    )
}

/// The one value a field claims, or `None` when duplicate
/// occurrences disagree: entry order must not decide which
/// rating/title the viewer reports.
/// Every stated value of an xmp:* property (attribute and
/// element forms), for the audit's rating/date checks.
pub(crate) fn xmp_property_values(xml: &str, tag: &str) -> Vec<String> {
    let xml = normalize_xml(xml);
    attr_values(&xml, tag)
        .into_iter()
        .chain(element_texts(&xml, tag))
        .collect()
}

fn unique_value(values: Vec<String>) -> Option<String> {
    let mut iter = values.into_iter();
    let first = iter.next()?;
    if iter.any(|v| v != first) {
        None
    } else {
        Some(first)
    }
}

/// dc:creator is an rdf:Seq: every co-creator counts,
/// joined in order (deduped), not first-li-only. Plain
/// text / Alt forms fall back to the generic field reader.
fn creator_value(xml: &str) -> Option<String> {
    let inners = element_inners(xml, "dc:creator");
    if inners
        .iter()
        .any(|i| i.is_some_and(|t| t.contains("<rdf:Seq")))
    {
        if inners.len() > 128 {
            return None;
        }
        let mut values = Vec::new();
        for inner in inners {
            let inner = inner?;
            let entries = li_entries_limited(inner, 1025);
            if entries.len() > 1024
                || entries.is_empty()
                || entries
                    .iter()
                    .any(|(lang, _)| lang.as_deref() == Some("\u{1}duplicate-lang"))
            {
                return None;
            }
            let mut names: Vec<String> = Vec::new();
            let mut seen_names = std::collections::HashSet::new();
            let mut joined_len = 0usize;
            for (_, text) in entries {
                if text.is_empty() {
                    // Empty repeatable entry voids the
                    // field, as in IPTC.
                    return None;
                }
                if seen_names.insert(text.clone()) {
                    joined_len += text.len() + 2;
                    // Joined creator bounded like the IPTC
                    // byline: 1024 names joined uncapped
                    // (~525 K chars) rode into reports and
                    // search while embed refused it.
                    if joined_len > MAX_FIELD_CHARS + 2 {
                        return None;
                    }
                    names.push(text);
                }
            }
            values.push(names.join("; "));
        }
        return unique_value(values);
    }
    field_value(xml, "dc:creator")
}

/// A dc:* field across every occurrence of its element:
/// language alternatives resolve to `x-default` (not file
/// order), plain text is the fallback, and occurrences
/// that disagree make the field ambiguous.
fn field_value(xml: &str, tag: &str) -> Option<String> {
    let inners = element_inners(xml, tag);
    if inners.len() > 128 {
        return None; // too many occurrences: ambiguous
    }
    let mut values = Vec::new();
    for inner in inners {
        // Nested same-name element: malformed/ambiguous,
        // not concatenated fragments.
        let Some(inner) = inner else {
            return None;
        };
        // Language alternatives are not keywords: the
        // 64-entry keyword cap hid an x-default (or a
        // disagreeing duplicate) past it and file order
        // won. Scan alternatives wider; the packet cap
        // bounds the work.
        // Past the alternative cap a disagreeing x-default
        // could hide: ambiguous, not first-wins.
        let entries = li_entries_limited(inner, 1025);
        if entries.len() > 1024
            || entries
                .iter()
                .any(|(lang, _)| lang.as_deref() == Some("\u{1}duplicate-lang"))
        {
            return None;
        }
        // Duplicate same-language alternatives that
        // disagree are ambiguous, not first-wins (order
        // flipped the reported title).
        {
            // Unless a unique x-default already decides.
            let defaults: std::collections::HashSet<&str> = entries
                .iter()
                .filter(|(lang, _)| lang.as_deref() == Some("x-default"))
                .map(|(_, text)| text.as_str())
                .collect();
            if defaults.len() != 1 {
                let mut by_lang: std::collections::HashMap<Option<&str>, &str> = Default::default();
                for (lang, text) in &entries {
                    match by_lang.get(&lang.as_deref()) {
                        Some(prev) if *prev != text.as_str() => return None,
                        _ => {
                            by_lang.insert(lang.as_deref(), text.as_str());
                        }
                    }
                }
            }
        }
        // Duplicate x-default alternatives that disagree
        // are ambiguous, not first-wins.
        let defaults: Vec<String> = entries
            .iter()
            .filter(|(lang, _)| lang.as_deref() == Some("x-default"))
            .map(|(_, text)| text.clone())
            .collect();
        let value = if defaults.is_empty() {
            entries
                .first()
                .map(|(_, text)| text.clone())
                .or_else(|| clean_markup(inner))
        } else {
            unique_value(defaults)
        };
        // An empty occurrence is a stated value that
        // disagrees with a valued sibling, not an absent
        // field (empty-duplicate evasion).
        values.push(value.unwrap_or_default());
    }
    unique_value(values).filter(|v| !v.is_empty())
}

/// Make the packet safe for the substring readers below:
/// CDATA sections become entity-escaped text (their
/// content is text, not markup), and comments are removed
/// (a rating mentioned in a comment is not a rating).
/// Unterminated constructs drop the rest of the packet
/// rather than leaking their contents as fields.
fn normalize_xml(xml: &str) -> String {
    // Single forward scan (the old two-find version was
    // quadratic on comment/CDATA-dense packets: each
    // iteration searched for the absent construct to EOF).
    // CDATA becomes entity-escaped text; comments,
    // processing instructions and declarations/doctype are
    // removed — a field mentioned inside `<?pi ...?>` or a
    // doctype internal subset is not a packet field.
    // Unterminated constructs drop the rest of the packet
    // rather than leaking their contents as fields.
    // Quoted-attribute context is tracked: markup inside
    // an attribute value is not markup, and a raw '<'
    // there is malformed XML — stripping the "comment"
    // fabricated field values (xmp:Label="Red<!--x-->Blue"
    // read as RedBlue). Malformed input drops the rest.
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    let mut in_tag = false;
    let mut quote: Option<char> = None;
    loop {
        let Some(at) = rest.find('<') else {
            out.push_str(rest);
            return out;
        };
        // Advance tag/quote state over the text before '<'.
        for c in rest[..at].chars() {
            match quote {
                Some(q) => {
                    if c == q {
                        quote = None;
                    }
                }
                None => match c {
                    '>' if in_tag => in_tag = false,
                    '"' | '\'' if in_tag => quote = Some(c),
                    _ => {}
                },
            }
        }
        if quote.is_some() {
            // Raw '<' inside an attribute value.
            out.push_str(&rest[..at]);
            return out;
        }
        let tail = &rest[at..];
        if in_tag {
            // '<' inside a tag but outside quotes is not a
            // construct start; copy it and stay in the tag.
            out.push_str(&rest[..=at]);
            rest = &rest[at + 1..];
            continue;
        }
        let (terminator, is_cdata) = if tail.starts_with("<![CDATA[") {
            ("]]>", true)
        } else if tail.starts_with("<!--") {
            ("-->", false)
        } else if tail.starts_with("<?") {
            ("?>", false)
        } else if tail.starts_with("<!") {
            // Declaration/doctype: an internal subset
            // `[...]` may itself contain '>'.
            // Find '>' first and only look for '[' inside
            // the declaration itself: searching the whole
            // tail for '[' per declaration was quadratic on
            // a packet of `<!>` repeats with one late '['.
            let end = match tail.find('>') {
                Some(gt) if tail[..gt].contains('[') => tail.find("]>").map(|e| e + 2),
                Some(gt) => Some(gt + 1),
                None => None,
            };
            out.push_str(&rest[..at]);
            match end {
                Some(end) => {
                    rest = &tail[end..];
                    continue;
                }
                None => return out,
            }
        } else {
            // A tag start (or stray '<' in text): copy it;
            // quote tracking applies until the closing '>'.
            in_tag = true;
            out.push_str(&rest[..=at]);
            rest = &rest[at + 1..];
            continue;
        };
        out.push_str(&rest[..at]);
        let body_start = if is_cdata {
            9
        } else if terminator == "-->" {
            4
        } else {
            2
        };
        let body = &tail[body_start..];
        let Some(end) = body.find(terminator) else {
            return out;
        };
        if is_cdata {
            for c in body[..end].chars() {
                match c {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    _ => out.push(c),
                }
            }
        }
        rest = &body[end + terminator.len()..];
    }
}

/// Convenience: extract + parse in one call.
pub fn xmp_metadata(data: &[u8]) -> XmpMetadata {
    extract_xmp(data)
        .map(|xml| parse_xmp(&xml))
        .unwrap_or_default()
}

fn clean(raw: &str) -> Option<String> {
    // Bound the work: fields cap at MAX_FIELD_CHARS, so only a
    // bounded prefix (entities are <=10 bytes/char) can matter.
    let raw = raw.trim();
    if raw.len() > MAX_FIELD_CHARS * 16 {
        // Past the bounded prefix the tail was never
        // examined; claiming the prefix as the value
        // hid whatever followed it.
        return None;
    }
    let mut cap = raw.len().min(MAX_FIELD_CHARS * 16);
    while cap > 0 && !raw.is_char_boundary(cap) {
        cap -= 1;
    }
    let decoded = decode_entities(&raw[..cap]);
    // Entity-decoded controls/bidi overrides must not reach
    // the UI/agent reports (&#x202E; in a title reorders the
    // text around it).
    let decoded: String = decoded
        .chars()
        .filter(|c| {
            !matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
                && (!c.is_control() || c.is_whitespace())
        })
        .collect();
    let text = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    // Over the field cap the value voids instead of
    // truncating (IPTC caption / creator precedent):
    // truncation manufactured agreement between values
    // differing only past the cap.
    if text.chars().count() > MAX_FIELD_CHARS {
        return None;
    }
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// clean(strip_tags(..)) over a bounded prefix: fields cap
/// at MAX_FIELD_CHARS, so stripping tags from a megabyte
/// element body (repeatedly, for nested rdf:li opens
/// sharing one close) was quadratic work for 512 chars.
fn clean_markup(s: &str) -> Option<String> {
    if s.trim().len() > MAX_FIELD_CHARS * 32 {
        // Unexamined tail past the bounded prefix: the
        // prefix alone is not the field value.
        return None;
    }
    let mut cap = s.len().min(MAX_FIELD_CHARS * 32);
    while cap > 0 && !s.is_char_boundary(cap) {
        cap -= 1;
    }
    clean(&strip_tags(&s[..cap]))
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        // Search only the entity window: find(';') over the whole
        // tail is quadratic on '&'-dense hostile packets with no
        // semicolons.
        // Window end must land on a char boundary: a
        // multibyte char after '&' straddling byte 11
        // panicked the slice.
        let mut window_end = tail.len().min(11);
        while window_end > 0 && !tail.is_char_boundary(window_end) {
            window_end -= 1;
        }
        let window = &tail[..window_end];
        let Some(semi) = window.find(';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=semi]),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Inner XML of every `<tag ...>...</tag>` occurrence.
fn element_inners<'a>(xml: &'a str, tag: &str) -> Vec<Option<&'a str>> {
    // Occurrence cap (+1 so callers can tell "too many"
    // from "exactly at cap"): a packet of 50k duplicate
    // title elements materialized 50k values to decide
    // uniqueness.
    let mut out = Vec::new();
    let mut rest = xml;
    while out.len() <= 128 {
        let Some((inner, after)) = element_inner_from(rest, tag) else {
            break;
        };
        out.push(inner);
        rest = after;
    }
    out
}

/// First occurrence of `needle` not inside a quoted
/// attribute value of some enclosing tag.
fn find_outside_quotes(haystack: &str, needle: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let mut in_tag = false;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match (in_tag, quote, bytes[i]) {
            (_, Some(q), b) if b == q => quote = None,
            (_, Some(_), _) => {}
            (true, None, b'"' | b'\'') => quote = Some(bytes[i]),
            (true, None, b'>') => in_tag = false,
            (false, None, b'<') => {
                if haystack[i..].starts_with(needle) {
                    return Some(i);
                }
                in_tag = true;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Byte index of the `>` ending a tag whose attribute
/// values may contain `>` (`note="a>b"`): a quote-unaware
/// scan started the element body mid-attribute and
/// fabricated field text.
fn tag_end(after: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (i, &b) in after.as_bytes().iter().enumerate() {
        match (quote, b) {
            (Some(q), b) if b == q => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(b),
            (None, b'>') => return Some(i),
            _ => {}
        }
    }
    None
}

/// `</tag >` is legal XML: locate a close tag allowing
/// whitespace before `>`, returning (start, past-`>`).
fn find_close_tag(body: &str, tag: &str) -> Option<(usize, usize)> {
    let needle = format!("</{tag}");
    let mut rest = body;
    let mut offset = 0usize;
    loop {
        let at = rest.find(&needle)?;
        let after = &rest[at + needle.len()..];
        let ws = after.len() - after.trim_start().len();
        if after[ws..].starts_with('>') {
            return Some((offset + at, offset + at + needle.len() + ws + 1));
        }
        offset += at + needle.len();
        rest = after;
    }
}

fn element_inner_from<'a>(xml: &'a str, tag: &str) -> Option<(Option<&'a str>, &'a str)> {
    let open = format!("<{tag}");
    let mut rest = xml;
    loop {
        // A lookalike (`<dc:titlex>`) before the real element
        // must not veto the search. Markup inside a quoted
        // attribute value is not an element.
        let start = find_outside_quotes(rest, &open)? + open.len();
        let after = &rest[start..];
        // Next char must end the tag name (space, '>' or '/').
        match after.chars().next() {
            Some(c) if c.is_whitespace() || c == '>' || c == '/' => {}
            _ => {
                rest = after;
                continue;
            }
        }
        let Some(gt) = tag_end(after) else {
            return None;
        };
        if after[..gt].ends_with('/') {
            // A self-closing element is a stated empty
            // value, like <tag></tag> and attr="": it
            // must void a valued sibling, not hide.
            return Some((Some(""), &after[gt + 1..]));
        }
        let body = &after[gt + 1..];
        let (end, close_end) = find_close_tag(body, tag)?;
        // A nested same-name open before the close makes
        // first-close matching concatenate fragments and
        // drop the tail: report the occurrence malformed.
        let inner = &body[..end];
        let nested = find_outside_quotes(inner, &open).is_some_and(|at| {
            inner[at + open.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_whitespace() || c == '>' || c == '/')
        });
        return Some((if nested { None } else { Some(inner) }, &body[close_end..]));
    }
}

/// Text of every `<tag>text</tag>` occurrence, nested
/// markup stripped.
fn element_texts(xml: &str, tag: &str) -> Vec<String> {
    let inners = element_inners(xml, tag);
    // Empty/malformed occurrences are sentinel values:
    // filtering them let an empty duplicate hide beside
    // a valued one.
    let mut out: Vec<String> = inners
        .iter()
        .map(|inner| inner.and_then(clean_markup).unwrap_or_default())
        .collect();
    if inners.len() > 128 {
        // Past the occurrence cap a disagreeing duplicate
        // hides (129 agreeing ratings + a 130th): sentinel
        // conflict, as attr_values already emits.
        out.push(String::new());
    }
    out
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// `(xml:lang, text)` for every `rdf:li` in one element
/// body, in file order.
fn li_entries_limited(inner: &str, limit: usize) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    let mut rest = inner;
    while out.len() < limit {
        let Some(at) = rest.find("<rdf:li") else {
            break;
        };
        let after = &rest[at + 7..];
        // `<rdf:lix>` is not an li element.
        match after.chars().next() {
            Some(c) if c.is_whitespace() || c == '>' || c == '/' => {}
            _ => {
                rest = after;
                continue;
            }
        }
        let Some(gt) = tag_end(after) else { break };
        let attrs = &after[..gt];
        // Quote-aware: `xml:lang='x-default'` inside a
        // note value is not the li's language.
        let langs = attr_values_in_tag(attrs, "xml:lang");
        // Language tags are case-insensitive (en vs EN
        // evaded duplicate-disagreement voiding); a
        // duplicate xml:lang attribute is malformed and
        // voids via a sentinel no real tag can spell.
        let lang = if langs.len() > 1 {
            Some("\u{1}duplicate-lang".to_string())
        } else {
            langs.into_iter().next().map(|l| l.to_ascii_lowercase())
        };
        if attrs.ends_with('/') {
            // Self-closing li: a stated empty entry.
            out.push((lang, String::new()));
            rest = &after[gt + 1..];
            continue;
        }
        let body = &after[gt + 1..];
        let Some((end, close_end)) = find_close_tag(body, "rdf:li") else {
            break;
        };
        // Empty entries are stated empty values, not
        // absent ones: skipping them hid an empty
        // x-default/keyword/creator beside valued ones.
        out.push((lang, clean_markup(&body[..end]).unwrap_or_default()));
        rest = &body[close_end..];
    }
    out
}

/// All `rdf:li` texts inside every `<tag>...</tag>`,
/// deduplicated and capped.
fn all_li(xml: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    // HashSet dedup: Vec::contains made a packet of repeated
    // near-identical keywords quadratic in the cap.
    let mut seen = std::collections::HashSet::new();
    let inners = element_inners(xml, tag);
    if inners.len() > 128 {
        return Vec::new(); // occurrence cap: partial list
    }
    for inner in inners {
        let Some(inner) = inner else {
            return Vec::new();
        };
        if inner.trim().is_empty() {
            // Empty occurrence beside a valued one voids
            // the repeatable field (empty-duplicate rule).
            return Vec::new();
        }
        // Dedupe before the keyword cap: 64 copies of one
        // keyword crowded a distinct one out. Scan wider
        // (bounded) and cap unique results. Past the
        // scan cap a distinct keyword could hide: a
        // partial list reported as complete is false, so
        // return none (unless the unique cap already
        // filled, where truncation changes nothing).
        let entries = li_entries_limited(inner, 4097);
        if entries
            .iter()
            .any(|(lang, text)| text.is_empty() || lang.as_deref() == Some("\u{1}duplicate-lang"))
        {
            return Vec::new();
        }
        if entries.len() > 4096 && out.len() < MAX_KEYWORDS {
            // Still scan the capped prefix: it may fill
            // the unique cap, making the list complete.
            let mut prefix_unique = seen.clone();
            let mut count = out.len();
            for (_, text) in &entries[..4096] {
                if prefix_unique.insert(text.clone()) {
                    count += 1;
                }
            }
            if count < MAX_KEYWORDS {
                return Vec::new();
            }
        }
        for (_, text) in entries.into_iter().take(4096) {
            if text.is_empty() {
                return Vec::new();
            }
            if out.len() >= MAX_KEYWORDS {
                return out;
            }
            if seen.insert(text.clone()) {
                out.push(text);
            }
        }
    }
    out
}

/// Every attribute value `name="..."` / `name='...'` in a
/// *tag*. Searching the whole packet fabricated properties
/// from text content: a description quoting
/// `xmp:Rating="5"` reported a 5-star rating.
fn attr_values(xml: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    loop {
        let Some(at) = rest.find('<') else {
            return out;
        };
        let tail = &rest[at + 1..];
        // Tag end, quote-aware (a raw '>' may sit in a
        // quoted attribute value).
        let mut quote: Option<char> = None;
        let mut tag_end = None;
        for (i, c) in tail.char_indices() {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None if c == '"' || c == '\'' => quote = Some(c),
                None if c == '>' => {
                    tag_end = Some(i);
                    break;
                }
                None => {}
            }
        }
        let Some(tag_end) = tag_end else {
            return out;
        };
        let tag = &tail[..tag_end];
        // Closing tags (and declarations) carry no
        // attributes: </rdf:Description xmp:Rating="5">
        // fabricated a rating from non-element markup.
        if tag.starts_with('/') || tag.starts_with('!') || tag.starts_with('?') {
            rest = &tail[tag_end + 1..];
            continue;
        }
        for value in attr_values_in_tag(tag, name) {
            if out.len() > 128 {
                out.push(String::new());
                return out;
            }
            out.push(value);
        }
        rest = &tail[tag_end + 1..];
    }
}

/// Attribute values for `name` inside one tag's text.
/// The search is quote-aware: `xmp:Rating="5"` inside
/// another attribute's value (`note=' xmp:Rating="5"'`)
/// is text, not an attribute, and must not fabricate a
/// rating/label/date.
fn attr_values_in_tag(tag: &str, name: &str) -> Vec<String> {
    // Single forward scan with incremental quote state:
    // recomputing quote state over the tag prefix per
    // occurrence was quadratic on a tag packed with
    // attribute-name mentions.
    let mut out = Vec::new();
    let bytes = tag.as_bytes();
    let mut quote: Option<u8> = None;
    let mut pos = 0usize;
    while pos < tag.len() {
        let b = bytes[pos];
        match quote {
            Some(q) if b == q => {
                quote = None;
                pos += 1;
                continue;
            }
            Some(_) => {
                pos += 1;
                continue;
            }
            None if b == b'"' || b == b'\'' => {
                quote = Some(b);
                pos += 1;
                continue;
            }
            None => {}
        }
        if tag[pos..].starts_with(name) {
            let boundary = pos > 0
                && tag[..pos]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_whitespace());
            let after = &tag[pos + name.len()..];
            if boundary {
                if let Some(v) = after.trim_start().strip_prefix('=') {
                    let v = v.trim_start();
                    if let Some(q) = v.chars().next().filter(|c| *c == '"' || *c == '\'') {
                        let body = &v[q.len_utf8()..];
                        if let Some(end) = body.find(q) {
                            // Empty stated value counts as an
                            // occurrence (sentinel), not absence.
                            out.push(clean(&body[..end]).unwrap_or_default());
                            pos = tag.len() - body.len() + end + q.len_utf8();
                            continue;
                        }
                    }
                }
            }
            pos += name.len();
            continue;
        }
        // Advance by char: byte-wise stepping landed
        // inside multibyte characters and panicked on
        // the next slice.
        pos += tag[pos..].chars().next().map_or(1, |c| c.len_utf8());
    }
    out
}

// ------------------------------------------------------------ IPTC-IIM

/// IPTC-IIM (legacy Photoshop/press metadata): headline,
/// caption, keywords, byline, credit, copyright, city/country
/// and date created, from a JPEG APP13 Photoshop IRB
/// (resource 0x0404), a raw IIM stream, or a TIFF Photoshop
/// tag payload passed through as bytes. Bounded and tolerant
/// like the XMP extractor: malformed records stop the parse,
/// fields are capped, never a panic.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IptcMetadata {
    pub headline: Option<String>,
    pub caption: Option<String>,
    pub keywords: Vec<String>,
    pub byline: Option<String>,
    pub credit: Option<String>,
    pub copyright: Option<String>,
    pub city: Option<String>,
    pub country: Option<String>,
    pub date_created: Option<String>,
}

impl IptcMetadata {
    pub fn is_empty(&self) -> bool {
        self.fields().is_empty()
    }

    /// Info-panel rows, in display order.
    pub fn fields(&self) -> Fields {
        let mut out = Vec::new();
        for (label, value) in [("Headline", &self.headline), ("Caption", &self.caption)] {
            if let Some(v) = value {
                let row = field_row(v);
                if !row.is_empty() {
                    out.push((label.to_string(), row));
                }
            }
        }
        let keywords = keyword_row(&self.keywords);
        if !keywords.is_empty() {
            out.push(("IPTC keywords".into(), keywords));
        }
        for (label, value) in [
            ("Byline", &self.byline),
            ("Credit", &self.credit),
            ("City", &self.city),
            ("Country", &self.country),
            ("Copyright", &self.copyright),
        ] {
            if let Some(v) = value {
                let row = field_row(v);
                if !row.is_empty() {
                    out.push((label.to_string(), row));
                }
            }
        }
        // A forged non-date is not a creation date; the
        // parser only ever produces real YYYY-MM-DD.
        if let Some(v) = &self.date_created {
            let row = field_row(v);
            if format_iim_date(&row.replace('-', "")).as_deref() == Some(row.as_str()) {
                out.push(("Date created".to_string(), row));
            }
        }
        out
    }
}

/// Extract IPTC from a whole file's bytes (JPEG APP13, TIFF
/// tag 33723 IIM / 34377 Photoshop IRB, or a raw IIM stream
/// starting with the 0x1C record tag).
pub fn iptc_metadata(data: &[u8]) -> IptcMetadata {
    if !container_has_image(data) {
        return IptcMetadata::default();
    }
    // IPTC inside a PNG eXIf / WebP EXIF TIFF blob is the
    // same tag-33723/34377 payload as in a TIFF file;
    // dispatching only on TIFF/JPEG/raw read it as empty
    // (city included) while EXIF fields were reported.
    if (data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
        || (data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP"))
        && crate::exif::tiff_blob(data).is_some()
    {
        let blob = crate::exif::tiff_blob(data).unwrap();
        return iptc_from_tiff(blob);
    }
    if is_tiff_container(data) {
        if !tiff_has_image(data) {
            return IptcMetadata::default();
        }
        return iptc_from_tiff(data);
    }
    if data.starts_with(&[0xFF, 0xD8]) {
        // IPTC also rides inside the EXIF TIFF blob (tag
        // 33723/34377), as in PNG/WebP/raw TIFF. Both
        // carriers present is ambiguous, not first-wins.
        let app13 = jpeg_iptc(data);
        let mut app13_carrier = false;
        walk_jpeg_segments_pub(data, &mut |marker, seg| {
            if marker == 0xED
                && (seg.starts_with(b"Photoshop 3.0\0") || seg.starts_with(b"Adobe_Photoshop2.5:"))
            {
                app13_carrier = true;
            }
        });
        let exif_iptc = crate::exif::tiff_blob(data).map(iptc_from_tiff);
        // Carrier presence, not a nonempty parse, decides
        // ambiguity: an EXIF IPTC tag that parses empty
        // (or duplicate EXIF blocks hiding one) beside
        // APP13 is a second carrier, not a clean story.
        let mut exif_segments = 0usize;
        walk_jpeg_segments_pub(data, &mut |marker, seg| {
            if marker == 0xE1 && seg.starts_with(b"Exif\0\0") {
                exif_segments += 1;
            }
        });
        let exif_carrier = exif_segments > 1
            || crate::exif::tiff_blob(data)
                .is_some_and(|blob| tiff_tag_count(blob, 33723) + tiff_tag_count(blob, 34377) > 0);
        if app13_carrier && exif_carrier {
            return IptcMetadata::default();
        }
        if let Some(iim) = app13 {
            return parse_iim(iim);
        }
        if app13_carrier {
            return IptcMetadata::default();
        }
        return exif_iptc.unwrap_or_default();
    }
    if data.first() == Some(&0x1C) {
        return parse_iim(data);
    }
    IptcMetadata::default()
}

fn iptc_from_tiff(data: &[u8]) -> IptcMetadata {
    if is_tiff_container(data) {
        // Both IPTC sources present (or either duplicated)
        // is ambiguous: silently preferring 33723 hid the
        // IRB headline/city, and a duplicate 33723 fell
        // through to report the IRB as clean.
        let (n_iim, n_irb) = (tiff_tag_count(data, 33723), tiff_tag_count(data, 34377));
        if n_iim + n_irb != 1 {
            return IptcMetadata::default();
        }
        if let Some(iim) = tiff_tag_bytes(data, 33723, MAX_XMP_BYTES) {
            return parse_iim(&iim);
        }
        if let Some(irb) = tiff_tag_bytes(data, 34377, MAX_XMP_BYTES) {
            if let Some(iim) = photoshop_irb_iptc(&irb) {
                return parse_iim(iim);
            }
        }
        return IptcMetadata::default();
    }
    IptcMetadata::default()
}

fn jpeg_iptc(data: &[u8]) -> Option<&[u8]> {
    // Both Photoshop headers embed/strip recognise:
    // the legacy Adobe_Photoshop2.5: carrier was
    // invisible here, including as a conflicting
    // second carrier beside a 3.0 block.
    const NS: &[u8] = b"Photoshop 3.0\0";
    const LEGACY: &[u8] = b"Adobe_Photoshop2.5:";
    let mut found: Option<&[u8]> = None;
    let mut ambiguous = false;
    let mut carriers = 0usize;
    let ok = walk_jpeg_segments_pub(data, &mut |marker, seg| {
        let irb = if marker == 0xED && seg.starts_with(NS) {
            Some(&seg[NS.len()..])
        } else if marker == 0xED && seg.starts_with(LEGACY) {
            Some(&seg[LEGACY.len()..])
        } else {
            None
        };
        if let Some(irb) = irb {
            carriers += 1;
            if carriers > 1 {
                ambiguous = true;
            }
            found = photoshop_irb_iptc(irb);
            if found.is_none() {
                ambiguous = true;
            }
        }
    });
    if !ok || ambiguous {
        return None;
    }
    found
}

/// Walk Photoshop Image Resource Blocks to resource 0x0404
/// (IPTC-NAA record). Blocks: "8BIM", u16 id, Pascal name
/// padded to even, u32 size, data padded to even.
fn photoshop_irb_iptc(data: &[u8]) -> Option<&[u8]> {
    photoshop_irb_resource(data, 0x0404)
}

/// Every IRB block parses exactly to the end.
fn photoshop_irb_well_formed(mut data: &[u8]) -> bool {
    while !data.is_empty() {
        if data.len() < 7 || &data[0..4] != b"8BIM" {
            return false;
        }
        let name_len = data[6] as usize;
        let name_field = if name_len == 0 {
            2
        } else {
            (1 + name_len + 1) & !1
        };
        let size_at = 6 + name_field;
        if data.len() < size_at + 4 {
            return false;
        }
        let size = u32::from_be_bytes(data[size_at..size_at + 4].try_into().unwrap()) as usize;
        let advance = match (size_at + 4)
            .checked_add(size)
            .and_then(|v| v.checked_add(size & 1))
        {
            Some(v) => v,
            None => return false,
        };
        match data.get(advance..) {
            Some(rest) => data = rest,
            None => return false,
        }
    }
    true
}

/// Presence of one resource id in a Photoshop IRB stream.
/// `Ambiguous` covers duplicates and any malformed or
/// truncated block: absence cannot be proven past bytes
/// that do not parse, so callers deciding "is there a
/// second carrier?" must not read it as `Absent`.
#[derive(PartialEq, Eq)]
enum IrbPresence<'a> {
    Absent,
    One(&'a [u8]),
    Ambiguous,
}

fn photoshop_irb_resource(data: &[u8], want: u16) -> Option<&[u8]> {
    match photoshop_irb_presence(data, want) {
        IrbPresence::One(block) => Some(block),
        IrbPresence::Absent | IrbPresence::Ambiguous => None,
    }
}

fn photoshop_irb_presence(mut data: &[u8], want: u16) -> IrbPresence<'_> {
    // Iterative, never recursive: the duplicate scan used
    // to recurse once per IPTC block, so a TIFF Photoshop
    // tag packed with tiny 0x0404 resources overflowed the
    // stack (recursion depth as an allocation vector).
    // Exactly one wanted resource, and every block must
    // parse: a malformed tail makes the whole IRB
    // ambiguous rather than leaving the first block clean.
    let mut found: Option<&[u8]> = None;
    while !data.is_empty() {
        if data.len() < 7 || &data[0..4] != b"8BIM" {
            return IrbPresence::Ambiguous;
        }
        let id = u16::from_be_bytes([data[4], data[5]]);
        let name_len = data[6] as usize;
        // Name field is padded to make its total size even
        // (a zero length still occupies one pad byte).
        let name_field = if name_len == 0 {
            2
        } else {
            (1 + name_len + 1) & !1
        };
        let size_at = 6 + name_field;
        if data.len() < size_at + 4 {
            return IrbPresence::Ambiguous;
        }
        let size = match data[size_at..size_at + 4].try_into() {
            Ok(bytes) => u32::from_be_bytes(bytes) as usize,
            Err(_) => return IrbPresence::Ambiguous,
        };
        let start = size_at + 4;
        let Some(end) = start.checked_add(size) else {
            return IrbPresence::Ambiguous;
        };
        let Some(block) = data.get(start..end) else {
            return IrbPresence::Ambiguous;
        };
        if id == want {
            if found.is_some() {
                return IrbPresence::Ambiguous;
            }
            found = Some(block);
        }
        let Some(advance) = end.checked_add(size & 1) else {
            return IrbPresence::Ambiguous;
        };
        // The pad byte is part of the block: a final block
        // missing it is truncated, not complete.
        let Some(rest) = data.get(advance..) else {
            return IrbPresence::Ambiguous;
        };
        data = rest;
    }
    match found {
        Some(block) => IrbPresence::One(block),
        None => IrbPresence::Absent,
    }
}

/// Parse an IIM dataset stream: 0x1C, record, dataset,
/// u16 length (high bit = extended length form).
pub fn parse_iim(data: &[u8]) -> IptcMetadata {
    let mut out = IptcMetadata::default();
    let mut seen_keywords = std::collections::HashSet::new();
    let mut seen_bylines = std::collections::HashSet::new();
    let mut keywords_overflow = false;
    let mut seen_singletons = std::collections::HashSet::new();
    let mut seen_charset = false;
    let mut ambiguous = std::collections::HashSet::new();
    let mut pos = 0usize;
    // A malformed/truncated tail voids the whole stream:
    // partial fields reported as complete hid whatever
    // followed the break (a second headline included).
    if data.len() > MAX_XMP_BYTES {
        return IptcMetadata::default();
    }
    let capped = data;
    while pos + 5 <= capped.len() {
        // TIFF LONG-count / IRB even padding: up to 3
        // trailing zero bytes are container padding, not
        // a truncated record.
        if capped[pos..].iter().all(|&b| b == 0) && capped.len() - pos <= 3 {
            break;
        }
        if capped[pos] != 0x1C {
            return IptcMetadata::default();
        }
        let record = capped[pos + 1];
        let dataset = capped[pos + 2];
        let raw_len = u16::from_be_bytes([capped[pos + 3], capped[pos + 4]]) as usize;
        pos += 5;
        let len = if raw_len & 0x8000 != 0 {
            let len_bytes = raw_len & 0x7fff;
            if len_bytes == 0 || len_bytes > 4 || pos + len_bytes > capped.len() {
                return IptcMetadata::default();
            }
            let mut value = 0usize;
            for &b in &capped[pos..pos + len_bytes] {
                value = (value << 8) | b as usize;
            }
            pos += len_bytes;
            // Canonical form only: extended lengths exist
            // for values past the short form, encoded in
            // the fewest bytes (no leading zeros).
            if value < 0x8000 || capped[pos - len_bytes] == 0 {
                return IptcMetadata::default();
            }
            value
        } else {
            raw_len
        };
        let Some(value) = capped.get(pos..pos.saturating_add(len)) else {
            return IptcMetadata::default();
        };
        pos += len;
        if record == 1 && dataset == 90 {
            // Coded character set: only the UTF-8 escape
            // (ESC % G) is decoded here; another declared
            // charset voided whole rather than lossy-mangled
            // into replacement characters.
            if value != b"\x1b%G" || seen_charset {
                return IptcMetadata::default();
            }
            seen_charset = true;
            continue;
        }
        if record != 2 {
            continue;
        }
        if dataset == 0 {
            // Record version, when present, is exactly
            // [0, 2] once: version 99 / duplicates were
            // ignored and fields reported as IPTC.
            if !seen_singletons.insert(0) || value != [0, 2] {
                return IptcMetadata::default();
            }
            continue;
        }
        // Singleton datasets (everything but the repeatable
        // 20/25/80/85/118): a duplicate makes the field
        // ambiguous, exactly as duplicate EXIF/XMP/ICC
        // blocks already are. First-wins let entry order
        // choose the headline.
        if !matches!(dataset, 20 | 25 | 80 | 85 | 118) && !seen_singletons.insert(dataset) {
            ambiguous.insert(dataset);
            match dataset {
                105 => out.headline = None,
                55 => out.date_created = None,
                80 => out.byline = None,
                90 => out.city = None,
                101 => out.country = None,
                110 => out.credit = None,
                116 => out.copyright = None,
                120 => out.caption = None,
                _ => {}
            }
            continue;
        }
        if ambiguous.contains(&dataset) {
            continue;
        }
        // An interior NUL with non-zero bytes after it
        // voids the field: truncating reported a partial
        // value as the whole field (zero padding is fine).
        if let Some(end) = value.iter().position(|&b| b == 0) {
            if value[end..].iter().any(|&b| b != 0) {
                ambiguous.insert(dataset);
                match dataset {
                    105 => out.headline = None,
                    25 => {
                        out.keywords.clear();
                        keywords_overflow = true;
                    }
                    55 => out.date_created = None,
                    80 => out.byline = None,
                    90 => out.city = None,
                    101 => out.country = None,
                    110 => out.credit = None,
                    116 => out.copyright = None,
                    120 => out.caption = None,
                    _ => {}
                }
                continue;
            }
        }
        let value = match value.iter().position(|&b| b == 0) {
            Some(end) => &value[..end],
            None => value,
        };
        // Per-dataset spec maxima: an oversized field is
        // void, not truncated into a partial-as-complete
        // value (audit errors on the same shapes).
        let max_len = match dataset {
            5 | 25 => Some(64),
            105 => Some(256),
            80 | 90 | 110 => Some(32),
            101 => Some(64),
            116 => Some(128),
            120 => Some(2000),
            _ => None,
        };
        if max_len.is_some_and(|max| value.len() > max) {
            // A malformed repeatable (keyword/byline)
            // voids the field: skipping it reported the
            // remaining list as complete.
            if !matches!(dataset, 20 | 85 | 118) {
                ambiguous.insert(dataset);
            }
            match dataset {
                105 => out.headline = None,
                25 => {
                    out.keywords.clear();
                    keywords_overflow = true;
                }
                80 => out.byline = None,
                90 => out.city = None,
                101 => out.country = None,
                110 => out.credit = None,
                116 => out.copyright = None,
                120 => out.caption = None,
                _ => {}
            }
            continue;
        }
        let Ok(value) = std::str::from_utf8(value) else {
            // Non-UTF8 bytes (undeclared charset) void the
            // field instead of reporting U+FFFD mangling.
            // A malformed repeatable (keyword/byline)
            // voids the field: skipping it reported the
            // remaining list as complete.
            if !matches!(dataset, 20 | 85 | 118) {
                ambiguous.insert(dataset);
            }
            match dataset {
                105 => out.headline = None,
                25 => {
                    out.keywords.clear();
                    keywords_overflow = true;
                }
                55 => out.date_created = None,
                80 => out.byline = None,
                90 => out.city = None,
                101 => out.country = None,
                110 => out.credit = None,
                116 => out.copyright = None,
                120 => out.caption = None,
                _ => {}
            }
            continue;
        };
        let filtered: String = value
            .trim()
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
            })
            .collect();
        // Caption allows 2000 bytes in IIM but fields cap
        // at 512 chars: silently reporting the first 512
        // is partial-as-complete; void instead.
        if filtered.chars().count() > MAX_FIELD_CHARS {
            ambiguous.insert(dataset);
            if dataset == 120 {
                out.caption = None;
            }
            continue;
        }
        let text = filtered;
        if text.is_empty() {
            // An empty/blank repeatable is malformed, not
            // absent: skipping it reported the remaining
            // keyword/byline list as complete.
            match dataset {
                25 => {
                    out.keywords.clear();
                    keywords_overflow = true;
                }
                80 => {
                    ambiguous.insert(80);
                    out.byline = None;
                }
                _ => {}
            }
            continue;
        }
        match dataset {
            105 => {
                // 2:105 is Headline; 2:05 is Object Name,
                // which this reader does not surface.
                out.headline.get_or_insert(text);
            }
            25 => {
                if seen_keywords.insert(text.clone()) {
                    if out.keywords.len() < MAX_KEYWORDS {
                        out.keywords.push(text);
                    } else {
                        // Past the cap the list would be
                        // partial-as-complete; void it
                        // (headline etc. still report).
                        keywords_overflow = true;
                    }
                }
            }
            55 => {
                out.date_created = format_iim_date(&text);
            }
            80 => {
                // Byline repeats legitimately: report all,
                // deduped by set (rescanning the joined
                // string per dataset was quadratic) and
                // bounded like keywords: past the cap the
                // joined value would be partial-as-complete.
                if seen_bylines.insert(text.clone()) {
                    let joined_len = out.byline.as_ref().map_or(0, |b| b.len() + 2) + text.len();
                    if joined_len > 512 {
                        ambiguous.insert(80);
                        out.byline = None;
                    } else {
                        match &mut out.byline {
                            Some(existing) => {
                                existing.push_str("; ");
                                existing.push_str(&text);
                            }
                            None => out.byline = Some(text),
                        }
                    }
                }
            }
            90 => {
                out.city.get_or_insert(text);
            }
            101 => {
                out.country.get_or_insert(text);
            }
            110 => {
                out.credit.get_or_insert(text);
            }
            116 => {
                out.copyright.get_or_insert(text);
            }
            120 => {
                out.caption.get_or_insert(text);
            }
            _ => {}
        }
    }
    let tail = &capped[pos..];
    if !(tail.is_empty() || (tail.len() <= 3 && tail.iter().all(|&b| b == 0))) {
        return IptcMetadata::default();
    }
    if keywords_overflow {
        out.keywords.clear();
    }
    out
}

fn format_iim_date(text: &str) -> Option<String> {
    // CCYYMMDD -> CCYY-MM-DD only for a real calendar
    // date. 99999999 reported verbatim as "Date created"
    // is the same false claim as formatting it 9999-99-99.
    if text.len() == 8 && text.bytes().all(|b| b.is_ascii_digit()) {
        let year: u32 = text[0..4].parse().unwrap_or(0);
        let month: u32 = text[4..6].parse().unwrap_or(0);
        let day: u32 = text[6..8].parse().unwrap_or(0);
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 0,
        };
        if year >= 1 && (1..=days).contains(&day) {
            return Some(format!("{}-{}-{}", &text[0..4], &text[4..6], &text[6..8]));
        }
    }
    None
}

// ------------------------------------------------------ metadata strip

/// What a strip removed, for honest UI/agent reporting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StripReport {
    pub format: &'static str,
    pub removed: Vec<String>,
    pub bytes_before: usize,
    pub bytes_after: usize,
}

/// Remove embedded metadata (EXIF/XMP/IPTC/comments/text and
/// ancillary descriptive chunks) from JPEG, PNG or WebP
/// bytes without touching the image data, for privacy-safe
/// sharing. ICC profiles are kept (they describe colour, not
/// the photographer) unless `strip_icc` is set. Returns the
/// cleaned bytes plus a report; unknown formats are a named
/// error, never a silent copy.
pub fn strip_metadata(data: &[u8], strip_icc: bool) -> Result<(Vec<u8>, StripReport), String> {
    if data.starts_with(&[0xFF, 0xD8]) {
        strip_jpeg(data, strip_icc)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        strip_png(data, strip_icc)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        strip_webp(data, strip_icc)
    } else {
        Err("strip metadata: only JPEG, PNG and WebP containers are supported".into())
    }
}

/// Exact-length validation for JPEG coding segments the
/// strip/embed carry through: SOF/SOS/DQT/DHT payloads are
/// defined by their component/table counts, and a longer
/// payload smuggled arbitrary bytes inside a "clean" copy
/// (the DNL/DRI shape, one marker class over). Reserved
/// JPG (C8) and malformed DAC (CC) refuse too.
fn validate_jpeg_coding_segment(marker: u8, seg: &[u8], what: &str) -> Result<(), String> {
    let bad = |name: &str| Err(format!("{what}: malformed JPEG {name} segment length"));
    match marker {
        0xC0..=0xCF if !matches!(marker, 0xC4 | 0xC8 | 0xCC) => {
            // SOF: precision, height, width, components, then
            // 3 bytes per component. Semantics too: zero
            // precision/dimensions, duplicate ids, sampling
            // outside 1..=4 and quant selectors past 3 are
            // frames no decoder accepts, yet strip/embed
            // certified them.
            if seg.len() < 6 || seg[5] == 0 || seg.len() != 6 + 3 * seg[5] as usize {
                return bad("SOF");
            }
            let (_height, width) = (
                u16::from_be_bytes([seg[1], seg[2]]),
                u16::from_be_bytes([seg[3], seg[4]]),
            );
            // Height 0 is the DNL-pending form; the coding
            // state refuses it at finish if no DNL lands.
            // Per-process precision at audit parity
            // (proof22): baseline 8-bit only, extended/
            // progressive 8|12, lossless 2..=16, and
            // differential frames never (DHP is refused).
            let precision_ok = match marker {
                0xC0 => seg[0] == 8,
                0xC1 | 0xC2 | 0xC9 | 0xCA => matches!(seg[0], 8 | 12),
                0xC3 | 0xCB => (2..=16).contains(&seg[0]),
                _ => false,
            };
            if !precision_ok || width == 0 {
                return Err(format!("{what}: malformed JPEG SOF geometry/precision"));
            }
            let mut ids = std::collections::HashSet::new();
            for c in 0..seg[5] as usize {
                let at = 6 + 3 * c;
                let (hs, vs) = (seg[at + 1] >> 4, seg[at + 1] & 0x0F);
                if !ids.insert(seg[at])
                    || !(1..=4).contains(&hs)
                    || !(1..=4).contains(&vs)
                    || seg[at + 2] > 3
                {
                    return Err(format!("{what}: malformed JPEG SOF component"));
                }
            }
        }
        0xDA => {
            // SOS: Ns, 2 bytes per component, Ss/Se/AhAl.
            if seg.is_empty() || seg[0] == 0 || seg.len() != 4 + 2 * seg[0] as usize {
                return bad("SOS");
            }
            let mut ids = std::collections::HashSet::new();
            for c in 0..seg[0] as usize {
                let (id, selectors) = (seg[1 + 2 * c], seg[2 + 2 * c]);
                if !ids.insert(id) || selectors >> 4 > 3 || selectors & 0x0F > 3 {
                    return Err(format!("{what}: malformed JPEG SOS component"));
                }
            }
            let n = seg[0] as usize;
            let (ss, se, ah_al) = (seg[1 + 2 * n], seg[2 + 2 * n], seg[3 + 2 * n]);
            if ss > se || se > 63 || ah_al >> 4 > 13 || ah_al & 0x0F > 13 {
                return Err(format!("{what}: malformed JPEG SOS spectral selection"));
            }
        }
        0xDB => {
            // DQT: one or more tables, 1 + 64/128 values.
            let mut at = 0usize;
            if seg.is_empty() {
                return bad("DQT");
            }
            while at < seg.len() {
                let precision = seg[at] >> 4;
                if precision > 1 || seg[at] & 0x0F > 3 {
                    return bad("DQT");
                }
                let table = if precision == 0 { 64 } else { 128 };
                if at + 1 + table > seg.len() {
                    return bad("DQT");
                }
                let values = &seg[at + 1..at + 1 + table];
                let zero = if precision == 0 {
                    values.iter().any(|&v| v == 0)
                } else {
                    values.chunks_exact(2).any(|pair| pair == [0, 0])
                };
                if zero {
                    return Err(format!("{what}: JPEG DQT contains a zero quantizer"));
                }
                at += 1 + table;
            }
        }
        0xC4 => {
            // DHT: one or more tables, class/id, 16 counts,
            // then that many symbols.
            let mut at = 0usize;
            if seg.is_empty() {
                return bad("DHT");
            }
            while at < seg.len() {
                if at + 17 > seg.len() || seg[at] >> 4 > 1 || seg[at] & 0x0F > 3 {
                    return bad("DHT");
                }
                let symbols: usize = seg[at + 1..at + 17].iter().map(|&c| c as usize).sum();
                if symbols == 0 || symbols > 256 {
                    return bad("DHT");
                }
                if at + 17 + symbols > seg.len() {
                    return bad("DHT");
                }
                let mut seen_symbols = std::collections::HashSet::new();
                if seg[at + 17..at + 17 + symbols]
                    .iter()
                    .any(|sym| !seen_symbols.insert(*sym))
                {
                    return Err(format!("{what}: JPEG DHT lists a symbol twice"));
                }
                let kraft: f64 = seg[at + 1..at + 17]
                    .iter()
                    .enumerate()
                    .map(|(i, &n)| n as f64 / (1u64 << (i + 1)) as f64)
                    .sum();
                if kraft > 1.0 {
                    return Err(format!("{what}: JPEG DHT counts violate Kraft"));
                }
                at += 17 + symbols;
                if at > seg.len() {
                    return bad("DHT");
                }
            }
        }
        0xCC => {
            // DAC: pairs of (class/id, conditioning value).
            if seg.is_empty()
                || seg.len() % 2 != 0
                || seg.iter().step_by(2).any(|&b| b >> 4 > 1 || b & 0x0F > 3)
            {
                return bad("DAC");
            }
        }
        0xC8 | 0xDE => return Err(format!("{what}: reserved JPEG JPG/DHP segment")),
        0xDC | 0xDD => {
            if seg.len() != 2 {
                return bad("DNL/DRI");
            }
        }
        0xEE if seg.starts_with(b"Adobe") => {
            if !crate::hostile::jpeg_app_shape_ok(marker, seg) {
                return Err(format!("{what}: malformed Adobe APP14 segment"));
            }
        }
        0xE0 if seg.starts_with(b"JFXX\0") => {
            if !crate::hostile::jpeg_app_shape_ok(marker, seg) {
                return Err(format!("{what}: malformed JFXX APP0 segment"));
            }
        }
        0xE0 if seg.starts_with(b"JFIF\0") => {
            // JFIF APP0 shape at parity with audit:
            // version 1.x, density unit 0..=2 with nonzero
            // densities, thumbnail exactly 3*tx*ty bytes.
            let be16 = |at: usize| {
                seg.get(at..at + 2)
                    .map(|b| u16::from_be_bytes([b[0], b[1]]))
                    .unwrap_or(0)
            };
            let ok = seg.len() >= 14
                && seg[5] == 1
                && seg[6] <= 2
                && seg[7] <= 2
                && (seg[7] == 0 || (be16(8) > 0 && be16(10) > 0))
                && seg.len() == 14 + 3 * seg[12] as usize * seg[13] as usize;
            if !ok {
                return Err(format!("{what}: malformed JFIF APP0 segment"));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Cross-segment JPEG coding state for strip/embed,
/// at parity with audit: SOS components are SOF
/// components, every referenced DQT/DHT/DAC table is
/// already defined (tables after a scan serve only a
/// later scan), redefinition with different values
/// refuses, DAC belongs to arithmetic processes and
/// DHT to Huffman ones, spectral selection follows
/// the SOF process, scan coverage is complete, and
/// no defined table is left unreferenced (unaccounted
/// payload a privacy strip carried verbatim).
#[derive(Default)]
struct JpegCodingState {
    sof_marker: Option<u8>,
    sof_ids: Vec<u8>,
    sof_quant: Vec<u8>,
    dqt: std::collections::HashMap<u8, Vec<u8>>,
    dht: std::collections::HashMap<u8, Vec<u8>>,
    dac: std::collections::HashMap<u8, u8>,
    scanned: std::collections::HashSet<u8>,
    referenced_dqt: std::collections::HashSet<u8>,
    referenced_dht: std::collections::HashSet<u8>,
    referenced_dac: std::collections::HashSet<u8>,
    sof_sampling: std::collections::HashMap<u8, (u8, u8)>,
    sof_height: u16,
    sof_width: u16,
    last_scan_ids: Vec<u8>,
    seen_adobe: bool,
    seen_jfxx: bool,
    seen_jfif: bool,
    segments_seen: usize,
    coding_seen: bool,
    adobe_transform: Option<u8>,
    sof_precision: u8,
    dri: Option<u16>,
    seen_sos: bool,
    seen_dnl: bool,
    scan_count: usize,
    after_first_scan: bool,
    first_scan_rst: Option<(u64, Vec<u8>)>,
    coverage: std::collections::HashMap<u8, [Option<u8>; 64]>,
}

impl JpegCodingState {
    fn arithmetic(&self) -> bool {
        matches!(
            self.sof_marker,
            Some(0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF)
        )
    }
    fn progressive(&self) -> bool {
        matches!(self.sof_marker, Some(0xC2 | 0xC6 | 0xCA | 0xCE))
    }
    fn lossless(&self) -> bool {
        matches!(self.sof_marker, Some(0xC3 | 0xC7 | 0xCB | 0xCF))
    }

    fn observe(&mut self, marker: u8, seg: &[u8], what: &str) -> Result<(), String> {
        let was_after_first_scan = self.after_first_scan;
        self.after_first_scan = false;
        let was_coding_seen = self.coding_seen;
        self.segments_seen += 1;
        if !matches!(marker, 0xE0..=0xEF | 0xFE) {
            self.coding_seen = true;
        }
        match marker {
            0xC0..=0xCF if !matches!(marker, 0xC4 | 0xC8 | 0xCC) => {
                self.sof_marker = Some(marker);
                if seg.len() >= 6 {
                    self.sof_height = u16::from_be_bytes([seg[1], seg[2]]);
                    self.sof_width = u16::from_be_bytes([seg[3], seg[4]]);
                    self.sof_precision = seg[0];
                    self.sof_ids = (0..seg[5] as usize)
                        .filter_map(|c| seg.get(6 + 3 * c).copied())
                        .collect();
                    self.sof_quant = (0..seg[5] as usize)
                        .filter_map(|c| seg.get(8 + 3 * c).copied())
                        .collect();
                    self.sof_sampling = (0..seg[5] as usize)
                        .filter_map(|c| {
                            let id = *seg.get(6 + 3 * c)?;
                            let sampling = *seg.get(7 + 3 * c)?;
                            Some((id, (sampling >> 4, sampling & 0x0F)))
                        })
                        .collect();
                }
            }
            0xDB => {
                let mut at = 0usize;
                while at < seg.len() {
                    let (precision, id) = (seg[at] >> 4, seg[at] & 0x0F);
                    let table = if precision == 0 { 64 } else { 128 };
                    let Some(values) = seg.get(at + 1..at + 1 + table) else {
                        break;
                    };
                    if let Some(prev) = self.dqt.get(&id) {
                        if prev != values {
                            return Err(format!(
                                "{what}: JPEG DQT {id} redefined with different values"
                            ));
                        }
                    } else {
                        self.dqt.insert(id, values.to_vec());
                    }
                    at += 1 + table;
                }
            }
            0xC4 => {
                let mut at = 0usize;
                while at + 17 <= seg.len() {
                    let symbols: usize = seg[at + 1..at + 17].iter().map(|&c| c as usize).sum();
                    let Some(table) = seg.get(at..at + 17 + symbols) else {
                        break;
                    };
                    if let Some(prev) = self.dht.get(&seg[at]) {
                        if prev != table {
                            return Err(format!(
                                "{what}: JPEG DHT {:02X} redefined with different values",
                                seg[at]
                            ));
                        }
                    } else {
                        self.dht.insert(seg[at], table.to_vec());
                    }
                    at += 17 + symbols;
                }
            }
            0xCC => {
                for pair in seg.chunks_exact(2) {
                    if let Some(prev) = self.dac.get(&pair[0]) {
                        if *prev != pair[1] {
                            return Err(format!(
                                "{what}: JPEG DAC {:02X} redefined with different values",
                                pair[0]
                            ));
                        }
                    } else {
                        self.dac.insert(pair[0], pair[1]);
                    }
                }
            }
            0xEE if seg.starts_with(b"Adobe") => {
                if self.seen_adobe {
                    return Err(format!("{what}: JPEG has duplicate Adobe APP14 segments"));
                }
                self.seen_adobe = true;
                if seg.len() == 12 {
                    self.adobe_transform = Some(seg[11]);
                }
            }
            0xE0 if seg.starts_with(b"JFIF\0") => {
                if was_coding_seen {
                    return Err(format!(
                        "{what}: JPEG JFIF APP0 appears after a coding segment"
                    ));
                }
                self.seen_jfif = true;
            }
            0xE0 if seg.starts_with(b"JFXX\0") => {
                if !self.seen_jfif {
                    return Err(format!(
                        "{what}: JPEG JFXX APP0 without a preceding JFIF APP0"
                    ));
                }
                if self.seen_jfxx {
                    return Err(format!("{what}: JPEG has duplicate JFXX APP0 segments"));
                }
                self.seen_jfxx = true;
            }
            0xDD if seg.len() == 2 => {
                if self.dri.is_some() {
                    return Err(format!("{what}: JPEG DRI redefines the restart interval"));
                }
                self.dri = Some(u16::from_be_bytes([seg[0], seg[1]]));
            }
            0xDC if seg.len() == 2 => {
                let value = u16::from_be_bytes([seg[0], seg[1]]);
                if self.seen_dnl || !was_after_first_scan || self.sof_height != 0 || value == 0 {
                    return Err(format!("{what}: JPEG DNL outside its one legal position"));
                }
                self.seen_dnl = true;
                self.sof_height = value;
                if self.sof_width as u64 * value as u64 > crate::hostile::AUDIT_MAX_PIXELS {
                    return Err(format!(
                        "{what}: JPEG DNL height claims {}x{value}, over the pixel cap",
                        self.sof_width
                    ));
                }
                // Retroactive RST-count check on scan 1.
                if let (Some(interval), Some((rst_count, ids))) =
                    (self.dri.filter(|v| *v > 0), &self.first_scan_rst)
                {
                    if let Some(mcus) = crate::hostile::jpeg_scan_mcus(
                        self.sof_width as u64,
                        value as u64,
                        &self.sof_sampling,
                        ids,
                        self.lossless(),
                    ) {
                        let want = mcus.saturating_sub(1) / interval as u64;
                        if *rst_count != want {
                            return Err(format!(
                                "{what}: JPEG first scan of {mcus} MCUs at DRI {interval} carries {rst_count} restart markers, not {want} (DNL height)"
                            ));
                        }
                    }
                }
            }
            0xDA if !seg.is_empty() => {
                let n = seg[0] as usize;
                if n > 4 {
                    return Err(format!(
                        "{what}: JPEG scan has {n} components (max 4 interleaved)"
                    ));
                }
                self.last_scan_ids = (0..n).filter_map(|c| seg.get(1 + 2 * c).copied()).collect();
                // Spectral selection by process.
                if seg.len() >= 4 + 2 * n {
                    let (ss, se, ah_al) = (seg[1 + 2 * n], seg[2 + 2 * n], seg[3 + 2 * n]);
                    let ok = if self.lossless() {
                        ss <= 7 && se == 0 && ah_al >> 4 == 0
                    } else if self.progressive() {
                        // DC scan Ss=Se=0 (interleaved
                        // allowed) or single-component AC.
                        (ss == 0 && se == 0) || (ss >= 1 && n == 1)
                    } else {
                        ss == 0 && se == 63 && ah_al == 0
                    };
                    if !ok {
                        return Err(format!(
                            "{what}: JPEG SOS spectral selection does not match its process"
                        ));
                    }
                }
                for selector in &self.sof_quant {
                    if !self.dqt.contains_key(selector) {
                        return Err(format!(
                            "{what}: JPEG SOF quant table {selector} never defined"
                        ));
                    }
                    self.referenced_dqt.insert(*selector);
                }
                if self.arithmetic() && !self.dht.is_empty() && self.dac.is_empty() {
                    return Err(format!(
                        "{what}: arithmetic JPEG scan has no DAC definitions"
                    ));
                }
                if !self.arithmetic() && !self.dac.is_empty() {
                    return Err(format!("{what}: DAC segment in a Huffman JPEG process"));
                }
                for c in 0..n {
                    let (Some(&id), Some(&selectors)) = (seg.get(1 + 2 * c), seg.get(2 + 2 * c))
                    else {
                        continue;
                    };
                    if !self.sof_ids.contains(&id) {
                        return Err(format!("{what}: JPEG SOS component {id} is not in SOF"));
                    }
                    self.scanned.insert(id);
                    for (class, table) in [(0u8, selectors >> 4), (1u8, selectors & 0x0F)] {
                        let key = (class << 4) | table;
                        if self.arithmetic() {
                            if !self.dac.contains_key(&key) {
                                return Err(format!(
                                    "{what}: JPEG arithmetic table {key:02X} never defined"
                                ));
                            }
                            self.referenced_dac.insert(key);
                        } else {
                            if !self.dht.contains_key(&key) {
                                return Err(format!(
                                    "{what}: JPEG Huffman table {key:02X} never defined"
                                ));
                            }
                            if class == 0 && !self.lossless() {
                                // 12-bit samples reach DC
                                // category 12 (audit parity).
                                let dc_cap = if self.sof_precision >= 12 { 12 } else { 11 };
                                if let Some(table) = self.dht.get(&key) {
                                    if table[17..].iter().any(|&sym| sym > dc_cap) {
                                        return Err(format!(
                                            "{what}: JPEG DC Huffman table symbol past {dc_cap}"
                                        ));
                                    }
                                }
                            }
                            if class == 1 && !self.lossless() {
                                // AC symbol size (low nibble)
                                // is 0..=10, and 0 only for
                                // EOB/ZRL (audit parity).
                                if let Some(table) = self.dht.get(&key) {
                                    if table[17..].iter().any(|&sym| {
                                        sym & 0x0F > 10
                                            || (sym & 0x0F == 0 && !matches!(sym, 0x00 | 0xF0))
                                    }) {
                                        return Err(format!(
                                            "{what}: JPEG AC Huffman table symbol out of range"
                                        ));
                                    }
                                }
                            }
                            self.referenced_dht.insert(key);
                        }
                    }
                }
                // MCU block budget + coefficient coverage
                // at parity with audit (proof16).
                if n > 1 {
                    let blocks: u32 = (0..n)
                        .filter_map(|c| seg.get(1 + 2 * c))
                        .filter_map(|id| self.sof_sampling.get(id))
                        .map(|&(hs, vs)| hs as u32 * vs as u32)
                        .sum();
                    if blocks > 10 {
                        return Err(format!(
                            "{what}: JPEG interleaved MCU holds {blocks} blocks (max 10)"
                        ));
                    }
                }
                if seg.len() >= 4 + 2 * n {
                    let (ss, se, ah_al) = (seg[1 + 2 * n], seg[2 + 2 * n], seg[3 + 2 * n]);
                    let (ah, al) = (ah_al >> 4, ah_al & 0x0F);
                    if ss <= se && se <= 63 {
                        for c in 0..n {
                            let Some(&id) = seg.get(1 + 2 * c) else {
                                continue;
                            };
                            let progressive = self.progressive();
                            let state = self.coverage.entry(id).or_insert([None; 64]);
                            if progressive {
                                if ss >= 1 && state[0].is_none() {
                                    return Err(format!(
                                        "{what}: JPEG component {id} AC scan before its DC scan"
                                    ));
                                }
                                for coeff in ss..=se {
                                    match state[coeff as usize] {
                                        None if ah != 0 => {
                                            return Err(format!(
                                                "{what}: JPEG component {id} refinement without initial scan"
                                            ));
                                        }
                                        Some(prev_al) if ah != prev_al || al + 1 != ah => {
                                            return Err(format!(
                                                "{what}: JPEG component {id} bad successive-approximation refinement"
                                            ));
                                        }
                                        _ => {}
                                    }
                                    state[coeff as usize] = Some(al);
                                }
                            } else {
                                if state.iter().any(|v| v.is_some()) {
                                    return Err(format!(
                                        "{what}: JPEG component {id} scanned twice"
                                    ));
                                }
                                *state = [Some(0); 64];
                            }
                        }
                    }
                }
                self.seen_sos = true;
                self.scan_count += 1;
            }
            _ => {}
        }
        Ok(())
    }

    /// Validate restart markers inside one scan's entropy
    /// data: they exist only under a nonzero DRI and cycle
    /// RST0..RST7 from RST0 at each scan.
    fn observe_entropy(&mut self, entropy: &[u8], what: &str) -> Result<(), String> {
        let mut expected = 0u8;
        let mut rst_count = 0u64;
        let mut i = 0usize;
        while i + 1 < entropy.len() {
            if entropy[i] == 0xFF {
                match entropy[i + 1] {
                    0x00 => i += 2,
                    0xD0..=0xD7 => {
                        if self.dri.is_none_or(|v| v == 0) {
                            return Err(format!(
                                "{what}: JPEG restart marker with no restart interval"
                            ));
                        }
                        if entropy[i + 1] != 0xD0 + expected {
                            return Err(format!("{what}: JPEG restart marker sequence broken"));
                        }
                        expected = (expected + 1) % 8;
                        rst_count += 1;
                        i += 2;
                    }
                    0xFF => i += 1,
                    _ => break,
                }
            } else {
                i += 1;
            }
        }
        if self.scan_count == 1 {
            self.after_first_scan = true;
            self.first_scan_rst = Some((rst_count, self.last_scan_ids.clone()));
        }
        // Restart-marker count is exact against MCU
        // geometry (audit parity): RSTn follows every
        // interval except the last.
        if let Some(interval) = self.dri.filter(|v| *v > 0) {
            if let Some(mcus) = crate::hostile::jpeg_scan_mcus(
                self.sof_width as u64,
                self.sof_height as u64,
                &self.sof_sampling,
                &self.last_scan_ids,
                self.lossless(),
            ) {
                let want = mcus.saturating_sub(1) / interval as u64;
                if rst_count != want {
                    return Err(format!(
                        "{what}: JPEG scan of {mcus} MCUs at DRI {interval} carries {rst_count} restart markers, not {want}"
                    ));
                }
            }
        }
        Ok(())
    }

    fn finish(&self, what: &str) -> Result<(), String> {
        if let Some(transform) = self.adobe_transform {
            let comps = self.sof_ids.len();
            let ok = match transform {
                0 => matches!(comps, 1 | 3 | 4),
                1 => comps == 3,
                2 => comps == 4,
                _ => false,
            };
            if self.sof_marker.is_some() && !ok {
                return Err(format!(
                    "{what}: JPEG Adobe transform {transform} disagrees with {comps} frame components"
                ));
            }
        }
        if self.sof_marker.is_some() && self.sof_height == 0 {
            return Err(format!(
                "{what}: JPEG SOF height is zero and no DNL defined it"
            ));
        }
        if self.progressive()
            && self.sof_ids.iter().any(|id| {
                self.coverage
                    .get(id)
                    .is_none_or(|state| state.iter().any(|v| *v != Some(0)))
            })
        {
            return Err(format!(
                "{what}: JPEG progressive scans do not cover every coefficient to Al=0"
            ));
        }
        if self.sof_ids.iter().any(|id| !self.scanned.contains(id)) {
            return Err(format!(
                "{what}: JPEG scan coverage is incomplete (unscanned frame components)"
            ));
        }
        if self.dqt.keys().any(|id| !self.referenced_dqt.contains(id))
            || self.dht.keys().any(|id| !self.referenced_dht.contains(id))
            || self.dac.keys().any(|id| !self.referenced_dac.contains(id))
        {
            return Err(format!("{what}: JPEG defines tables no scan references"));
        }
        Ok(())
    }
}

/// Adler-32 for zlib stream accounting.
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// A PNG IDAT/fdAT zlib stream must inflate to exactly the
/// raw scanline size the header declares and end with its
/// Adler-32: bytes past the stream end are unaccounted
/// payload the decoder ignores and a strip carried through.
fn validate_png_zlib(
    stream: &[u8],
    expected: usize,
    row_lens: &[(usize, u64)],
    palette: Option<(u32, u32, u8, u8, usize)>,
    what: &str,
) -> Result<(), String> {
    if stream.len() < 6
        || stream[0] & 0x0F != 8
        || ((stream[0] as u16) << 8 | stream[1] as u16) % 31 != 0
        || stream[1] & 0x20 != 0
    {
        return Err(format!("{what}: PNG image data is not a zlib stream"));
    }
    let out = render::image::inflate_zlib_limited(stream, expected + 1)
        .map_err(|e| format!("{what}: PNG image data is corrupt: {e}"))?;
    if out.len() != expected {
        return Err(format!(
            "{what}: PNG image data inflates to {} bytes, header declares {expected}",
            out.len()
        ));
    }
    // Every row starts with a filter byte 0..=4: exact
    // length/Adler accounting certified filter 5 rows no
    // decoder can read.
    {
        let mut at = 0usize;
        for &(row_len, repeat) in row_lens {
            for _ in 0..repeat {
                match out.get(at) {
                    Some(&filter) if filter <= 4 => {}
                    _ => {
                        return Err(format!("{what}: PNG row filter byte is not 0..=4"));
                    }
                }
                at += row_len;
            }
        }
    }
    if let Some((w, h, depth, interlace, entries)) = palette {
        if !png_palette_indices_ok(&out, w, h, depth, interlace, entries) {
            return Err(format!(
                "{what}: PNG palette index past the {entries}-entry PLTE"
            ));
        }
    }
    if zlib_exact_len(stream) != Some(stream.len()) {
        return Err(format!(
            "{what}: PNG image data has unaccounted bytes inside its zlib stream"
        ));
    }
    let tail = u32::from_be_bytes(stream[stream.len() - 4..].try_into().unwrap());
    if tail != adler32(&out) {
        return Err(format!(
            "{what}: PNG image data does not end with its Adler-32 (trailing bytes or corrupt stream)"
        ));
    }
    Ok(())
}

/// Exact byte length of a zlib stream (2-byte header +
/// deflate blocks + Adler-32), found by walking the deflate
/// bit stream. `inflate_zlib_limited` ignores everything
/// past the final block, so tail-Adler comparison alone
/// certified payload inserted before a relocated Adler.
pub(crate) fn zlib_exact_len(stream: &[u8]) -> Option<usize> {
    if stream.len() < 6 {
        return None;
    }
    struct Bits<'a> {
        data: &'a [u8],
        pos: usize, // bit position
    }
    impl Bits<'_> {
        fn take(&mut self, n: usize) -> Option<u32> {
            let mut v = 0u32;
            for i in 0..n {
                let byte = *self.data.get((self.pos + i) / 8)?;
                let bit = (byte >> ((self.pos + i) % 8)) & 1;
                v |= (bit as u32) << i;
            }
            self.pos += n;
            Some(v)
        }
        fn align_byte(&mut self) {
            self.pos = self.pos.div_ceil(8) * 8;
        }
    }
    // Canonical Huffman table, built once per block (a
    // per-symbol rebuild would be quadratic in stream size).
    struct Table {
        map: std::collections::HashMap<(usize, u32), u16>,
        max: usize,
    }
    fn build_table(lengths: &[u8]) -> Option<Table> {
        let max = *lengths.iter().max()? as usize;
        if max == 0 || max > 15 {
            return None;
        }
        let mut counts = [0u32; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut left = 1i32;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return None;
            }
        }
        let mut next = [0u32; 16];
        let mut code = 0u32;
        for len in 1..16 {
            code = (code + counts[len - 1]) << 1;
            next[len] = code;
        }
        let mut map = std::collections::HashMap::new();
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                map.insert((l as usize, next[l as usize]), sym as u16);
                next[l as usize] += 1;
            }
        }
        Some(Table { map, max })
    }
    fn decode(bits: &mut Bits, table: &Table) -> Option<u16> {
        let mut cur = 0u32;
        for len in 1..=table.max {
            cur = (cur << 1) | bits.take(1)?;
            if let Some(&sym) = table.map.get(&(len, cur)) {
                return Some(sym);
            }
        }
        None
    }
    const LENGTH_BASE: [u32; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LENGTH_EXTRA: [usize; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_EXTRA: [usize; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    let mut bits = Bits {
        data: stream,
        pos: 16, // zlib header
    };
    loop {
        let bfinal = bits.take(1)?;
        match bits.take(2)? {
            0 => {
                bits.align_byte();
                let at = bits.pos / 8;
                let len = u16::from_le_bytes(stream.get(at..at + 2)?.try_into().ok()?) as usize;
                let nlen =
                    u16::from_le_bytes(stream.get(at + 2..at + 4)?.try_into().ok()?) as usize;
                if len != (!nlen & 0xFFFF) {
                    return None;
                }
                bits.pos += 32 + len * 8;
                if bits.pos / 8 > stream.len() {
                    return None;
                }
            }
            kind @ (1 | 2) => {
                let (lit_lengths, dist_lengths): (Vec<u8>, Vec<u8>) = if kind == 1 {
                    let mut lit = vec![8u8; 288];
                    lit[144..256].fill(9);
                    lit[256..280].fill(7);
                    (lit, vec![5u8; 30])
                } else {
                    let hlit = bits.take(5)? as usize + 257;
                    let hdist = bits.take(5)? as usize + 1;
                    let hclen = bits.take(4)? as usize + 4;
                    const ORDER: [usize; 19] = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                    ];
                    let mut code_lengths = [0u8; 19];
                    for &idx in ORDER.iter().take(hclen) {
                        code_lengths[idx] = bits.take(3)? as u8;
                    }
                    let mut lengths = Vec::with_capacity(hlit + hdist);
                    let code_table = build_table(&code_lengths)?;
                    while lengths.len() < hlit + hdist {
                        match decode(&mut bits, &code_table)? {
                            sym @ 0..=15 => lengths.push(sym as u8),
                            16 => {
                                let prev = *lengths.last()?;
                                let rep = bits.take(2)? as usize + 3;
                                lengths.extend(std::iter::repeat_n(prev, rep));
                            }
                            17 => {
                                let rep = bits.take(3)? as usize + 3;
                                lengths.extend(std::iter::repeat_n(0, rep));
                            }
                            18 => {
                                let rep = bits.take(7)? as usize + 11;
                                lengths.extend(std::iter::repeat_n(0, rep));
                            }
                            _ => return None,
                        }
                    }
                    if lengths.len() != hlit + hdist {
                        return None;
                    }
                    let dist = lengths.split_off(hlit);
                    (lengths, dist)
                };
                let lit_table = build_table(&lit_lengths)?;
                let dist_table = build_table(&dist_lengths)?;
                loop {
                    match decode(&mut bits, &lit_table)? {
                        0..=255 => {}
                        256 => break,
                        sym @ 257..=285 => {
                            let i = (sym - 257) as usize;
                            let _len = LENGTH_BASE[i] + bits.take(LENGTH_EXTRA[i])?;
                            let dist_sym = decode(&mut bits, &dist_table)? as usize;
                            if dist_sym >= 30 {
                                return None;
                            }
                            bits.take(DIST_EXTRA[dist_sym])?;
                        }
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
        if bfinal == 1 {
            break;
        }
    }
    bits.align_byte();
    let end = bits.pos / 8 + 4; // Adler-32
    (end <= stream.len()).then_some(end)
}

/// Raw scanline bytes for a PNG image/frame.
pub(crate) fn png_raw_size(
    w: u32,
    h: u32,
    bit_depth: u8,
    color_type: u8,
    interlace: u8,
) -> Option<usize> {
    let channels: u64 = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    if w == 0 || h == 0 || !matches!(bit_depth, 1 | 2 | 4 | 8 | 16) {
        return None;
    }
    // Legal depth/color combinations only: depth 1 RGB
    // fabricated a row size strip/embed certified.
    let combo_ok = match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(bit_depth, 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => false,
    };
    if !combo_ok {
        return None;
    }
    let row = |width: u64| -> u64 { (width * channels * bit_depth as u64).div_ceil(8) + 1 };
    let total: u64 = if interlace == 1 {
        // Adam7 passes: (x0, y0, dx, dy).
        let mut sum = 0u64;
        for (x0, y0, dx, dy) in [
            (0u64, 0u64, 8u64, 8u64),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ] {
            let pw = (w as u64).saturating_sub(x0).div_ceil(dx);
            let ph = (h as u64).saturating_sub(y0).div_ceil(dy);
            if pw > 0 && ph > 0 {
                sum = sum.checked_add(row(pw).checked_mul(ph)?)?;
            }
        }
        sum
    } else if interlace == 0 {
        row(w as u64).checked_mul(h as u64)?
    } else {
        return None;
    };
    // Decoder pixel cap keeps this bounded in practice; a
    // header claiming more is not an image to certify.
    if total > 512 * 1024 * 1024 {
        return None;
    }
    usize::try_from(total).ok()
}

/// Row lengths (filter byte included) for filter-byte
/// validation, in stream order including Adam7 passes.
/// Palette indices in an inflated IDAT/fdAT stream must
/// name PLTE entries. Unfilters each Adam7 pass (filter
/// bpp is 1 at palette depths) and unpacks sub-byte
/// indices; `raw` is exactly the declared raw size.
pub(crate) fn png_palette_indices_ok(
    raw: &[u8],
    w: u32,
    h: u32,
    bit_depth: u8,
    interlace: u8,
    entries: usize,
) -> bool {
    let passes: &[(u64, u64, u64, u64)] = if interlace == 1 {
        &[
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ]
    } else {
        &[(0, 0, 1, 1)]
    };
    let mut at = 0usize;
    for &(x0, y0, dx, dy) in passes {
        let pw = (w as u64).saturating_sub(x0).div_ceil(dx);
        let ph = (h as u64).saturating_sub(y0).div_ceil(dy);
        if pw == 0 || ph == 0 {
            continue;
        }
        let row_bytes = (pw * bit_depth as u64).div_ceil(8) as usize;
        let mut prev = vec![0u8; row_bytes];
        for _ in 0..ph {
            let Some(filter) = raw.get(at).copied() else {
                return false;
            };
            let Some(row) = raw.get(at + 1..at + 1 + row_bytes) else {
                return false;
            };
            let mut cur = row.to_vec();
            for i in 0..row_bytes {
                let left = if i == 0 { 0 } else { cur[i - 1] };
                let up = prev[i];
                let up_left = if i == 0 { 0 } else { prev[i - 1] };
                let predictor = match filter {
                    0 => 0,
                    1 => left,
                    2 => up,
                    3 => ((left as u16 + up as u16) / 2) as u8,
                    4 => {
                        let p = left as i32 + up as i32 - up_left as i32;
                        let (pa, pb, pc) = (
                            (p - left as i32).abs(),
                            (p - up as i32).abs(),
                            (p - up_left as i32).abs(),
                        );
                        if pa <= pb && pa <= pc {
                            left
                        } else if pb <= pc {
                            up
                        } else {
                            up_left
                        }
                    }
                    _ => return false,
                };
                cur[i] = cur[i].wrapping_add(predictor);
            }
            for x in 0..pw as usize {
                let index = match bit_depth {
                    8 => cur[x] as usize,
                    4 => {
                        let byte = cur[x / 2];
                        if x % 2 == 0 {
                            (byte >> 4) as usize
                        } else {
                            (byte & 0x0F) as usize
                        }
                    }
                    2 => ((cur[x / 4] >> (6 - 2 * (x % 4))) & 0x03) as usize,
                    1 => ((cur[x / 8] >> (7 - x % 8)) & 1) as usize,
                    _ => return false,
                };
                if index >= entries {
                    return false;
                }
            }
            prev = cur;
            at += 1 + row_bytes;
        }
    }
    at == raw.len()
}

/// Row lengths as (length, repeat) runs: materialising
/// one usize per row allocated 1.6 GB for a 1x200M
/// depth-1 header before the IDAT stream was inspected.
pub(crate) fn png_row_lens(
    w: u32,
    h: u32,
    bit_depth: u8,
    color_type: u8,
    interlace: u8,
) -> Vec<(usize, u64)> {
    let channels: u64 = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return Vec::new(),
    };
    let row =
        |width: u64| -> usize { ((width * channels * bit_depth as u64).div_ceil(8) + 1) as usize };
    let mut rows = Vec::new();
    if interlace == 1 {
        for (x0, y0, dx, dy) in [
            (0u64, 0u64, 8u64, 8u64),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ] {
            let pw = (w as u64).saturating_sub(x0).div_ceil(dx);
            let ph = (h as u64).saturating_sub(y0).div_ceil(dy);
            if pw > 0 && ph > 0 {
                rows.push((row(pw), ph));
            }
        }
    } else if h > 0 {
        rows.push((row(w as u64), h as u64));
    }
    rows
}

/// Tracks PNG IDAT/fdAT zlib streams (ranges into the
/// source) across chunk walks for strip/embed validation.
#[derive(Default)]
struct PngStreamCheck {
    ihdr: Option<(u32, u32, u8, u8, u8)>,
    frame: Option<(u32, u32)>,
    ranges: Vec<(usize, usize)>,
    stream_is_fdat: Option<bool>,
    palette_entries: Option<usize>,
}

impl PngStreamCheck {
    fn finish(&mut self, data: &[u8], what: &str) -> Result<(), String> {
        if self.ranges.is_empty() {
            return Ok(());
        }
        let (iw, ih, depth, color, interlace) = self
            .ihdr
            .ok_or_else(|| format!("{what}: PNG image data before IHDR"))?;
        let (w, h, interlace) = match (self.stream_is_fdat, self.frame) {
            (Some(true), Some((fw, fh))) => (fw, fh, interlace),
            (Some(false), Some((fw, fh))) => (fw, fh, interlace),
            _ => (iw, ih, interlace),
        };
        let expected = png_raw_size(w, h, depth, color, interlace)
            .ok_or_else(|| format!("{what}: PNG header geometry is not decodable"))?;
        let mut stream = Vec::new();
        for &(start, end) in &self.ranges {
            stream.extend_from_slice(&data[start..end]);
        }
        self.ranges.clear();
        self.stream_is_fdat = None;
        validate_png_zlib(
            &stream,
            expected,
            &png_row_lens(w, h, depth, color, interlace),
            if color == 3 {
                self.palette_entries
                    .map(|entries| (w, h, depth, interlace, entries))
            } else {
                None
            },
            what,
        )
    }
}

fn strip_jpeg(data: &[u8], strip_icc: bool) -> Result<(Vec<u8>, StripReport), String> {
    // Kept ICC must assemble to exactly one real profile:
    // seq 1..=total each exactly once, one total, payload
    // an exact profile. Validating only single-chunk sets
    // kept arbitrary multi-chunk payload verbatim while
    // the reader rejected the assembly.
    let mut icc_chunks: Vec<(u8, u8, Vec<u8>)> = Vec::new();
    walk_jpeg_segments_pub(data, &mut |marker, seg| {
        if marker == 0xE2 && seg.starts_with(b"ICC_PROFILE\0") && seg.len() >= 14 {
            icc_chunks.push((seg[12], seg[13], seg[14..].to_vec()));
        }
    });
    // A 12-13-byte ICC stub beside a valid set is dropped
    // by the strip arm below (proof23), so it must not void
    // the kept set here (main's icc_stub voiding dropped the
    // valid profile along with the stub).
    let icc_set_valid = {
        let total = icc_chunks.first().map(|c| c.1).unwrap_or(0);
        total >= 1
            && icc_chunks.len() == total as usize
            && icc_chunks.iter().all(|c| c.1 == total && !c.2.is_empty())
            && (1..=total).all(|seq| icc_chunks.iter().filter(|c| c.0 == seq).count() == 1)
            && {
                let mut assembled = Vec::new();
                for seq in 1..=total {
                    assembled.extend_from_slice(&icc_chunks.iter().find(|c| c.0 == seq).unwrap().2);
                }
                profile_privacy_ok(&assembled)
            }
    };
    let mut out = vec![0xFF, 0xD8];
    let mut coding = JpegCodingState::default();
    let mut seen_jfif = false;
    let mut removed = Vec::new();
    let mut pos = 2usize;
    let (mut seen_sof, mut seen_sos, mut seen_eoi) = (false, false, false);
    loop {
        if data.get(pos) != Some(&0xFF) {
            return Err("strip metadata: malformed JPEG (expected marker)".into());
        }
        let mut marker_at = pos + 1;
        while data.get(marker_at) == Some(&0xFF) {
            marker_at += 1;
        }
        let marker = *data
            .get(marker_at)
            .ok_or("strip metadata: truncated JPEG")?;
        if marker == 0xDA {
            if !seen_sof {
                return Err("strip metadata: JPEG scan before any frame".into());
            }
            seen_sos = true;
            let len_at = marker_at + 1;
            let len = u16::from_be_bytes([
                *data.get(len_at).ok_or("strip metadata: truncated JPEG")?,
                *data
                    .get(len_at + 1)
                    .ok_or("strip metadata: truncated JPEG")?,
            ]) as usize;
            if len < 2 || len_at + len > data.len() {
                return Err("strip metadata: truncated JPEG scan header".into());
            }
            validate_jpeg_coding_segment(
                marker,
                &data[len_at + 2..len_at + len],
                "strip metadata",
            )?;
            coding.observe(marker, &data[len_at + 2..len_at + len], "strip metadata")?;
            let entropy_at = len_at + len;
            out.extend_from_slice(&data[pos..entropy_at]);
            let mut i = entropy_at;
            let end = loop {
                if i + 1 >= data.len() {
                    break data.len();
                }
                if data[i] == 0xFF {
                    match data[i + 1] {
                        0x00 | 0xD0..=0xD7 => i += 2,
                        0xFF => i += 1,
                        _ => break i,
                    }
                } else {
                    i += 1;
                }
            };
            coding.observe_entropy(&data[entropy_at..end], "strip metadata")?;
            if end == entropy_at {
                // SOS immediately followed by EOI: no entropy
                // data, no MCU, no image to strip clean.
                return Err("strip metadata: JPEG scan has no entropy data".into());
            }
            out.extend_from_slice(&data[entropy_at..end]);
            if end >= data.len() {
                // Entropy to EOF with no EOI is a truncated
                // file; reporting a clean strip of it is a
                // false-ready claim.
                return Err("strip metadata: JPEG has no EOI (truncated)".into());
            }
            pos = end;
            continue;
        }
        if marker == 0xD9 {
            seen_eoi = true;
            out.extend_from_slice(&[0xFF, 0xD9]);
            if marker_at + 1 < data.len() && !removed.iter().any(|r| r == "trailing data after EOI")
            {
                removed.push("trailing data after EOI".to_string());
            }
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            // Standalone markers outside entropy data are
            // framing junk, not image data to carry through.
            return Err("strip metadata: standalone JPEG marker outside scan".into());
        }
        if marker == 0x00 || marker == 0xD8 {
            return Err("strip metadata: malformed JPEG marker".into());
        }
        let len_at = marker_at + 1;
        let len = u16::from_be_bytes([
            *data.get(len_at).ok_or("strip metadata: truncated JPEG")?,
            *data
                .get(len_at + 1)
                .ok_or("strip metadata: truncated JPEG")?,
        ]) as usize;
        if len < 2 {
            return Err("strip metadata: malformed JPEG segment length".into());
        }
        let seg_end = len_at + len;
        let seg = data
            .get(len_at + 2..seg_end)
            .ok_or("strip metadata: truncated JPEG segment")?;
        if (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            if seen_sof {
                return Err("strip metadata: JPEG has duplicate frame headers".into());
            }
            seen_sof = true;
        }
        validate_jpeg_coding_segment(marker, seg, "strip metadata")?;
        coding.observe(marker, seg, "strip metadata")?;
        let label = match marker {
            // JFIF APP0 is kept only without a thumbnail:
            // thumbnail width/height at bytes 12/13, and the
            // JFXX extension APP0 is a thumbnail outright.
            // Exact 14-byte no-thumbnail form only: extra
            // bytes after a JFIF header are smuggled payload
            // a privacy strip must not carry through.
            0xE0 if seg.starts_with(b"JFIF\0")
                && seg.len() == 14
                && seg[12] == 0
                && seg[13] == 0
                && !seen_jfif =>
            {
                seen_jfif = true;
                None
            }
            0xE0 if seg.starts_with(b"JFIF\0") && seen_jfif => Some("duplicate JFIF APP0"),
            0xE0 => Some("JFIF thumbnail/APP0"),
            0xE1 if seg.starts_with(b"Exif\0\0") => Some("EXIF"),
            0xE1 if seg.starts_with(b"http://ns.adobe.com/xap/1.0/") => Some("XMP"),
            0xE1 => Some("APP1"),
            0xE2 if seg.starts_with(b"ICC_PROFILE\0") => {
                if strip_icc {
                    Some("ICC profile")
                } else if seg.len() < 14 {
                    // Header-only ICC chunk beside a valid
                    // set: keeping it voided the kept
                    // profile in the reader.
                    Some("malformed ICC profile")
                } else if icc_set_valid {
                    None
                } else {
                    Some("malformed ICC profile")
                }
            }
            // Non-ICC APP2 (MP Extension, FlashPix) carries
            // embedded images/metadata, not colour facts.
            0xE2 => Some("APP2 metadata"),
            0xED => Some("Photoshop/IPTC"),
            // Adobe APP14 carries the colour transform flag
            // CMYK/YCCK decoding needs; removing it silently
            // recolours the "clean" copy. Keep the exact
            // 12-byte Adobe form, drop anything else.
            0xEE if seg.len() == 12 && seg.starts_with(b"Adobe") => None,
            0xEE => Some("APP14 metadata"),
            0xFE => Some("comment"),
            0xEA => Some("APP10 metadata"),
            0xEF => Some("APP15 metadata"),
            0xE3..=0xEF => Some("APPn metadata"),
            // Coding segments the decoder needs.
            0xC0..=0xCF | 0xDB | 0xDC | 0xDD => None,
            // Unknown/reserved markers (JPGn, RES, ...) are
            // descriptive payload, not image data.
            _ => Some("unknown JPEG segment"),
        };
        match label {
            Some(name) => {
                if !removed.iter().any(|r| r == name) {
                    removed.push(name.to_string());
                }
            }
            None => out.extend_from_slice(&data[pos..seg_end]),
        }
        pos = seg_end;
    }
    if !seen_sof || !seen_sos || !seen_eoi {
        return Err("strip metadata: JPEG has no complete frame/scan".into());
    }
    coding.finish("strip metadata")?;
    let bytes_after = out.len();
    Ok((
        out,
        StripReport {
            format: "JPEG",
            removed,
            bytes_before: data.len(),
            bytes_after,
        },
    ))
}

/// PNG iCCP profile-name shape: 1..=79 printable Latin-1
/// characters. A longer/control-bearing "name" is payload
/// smuggled inside a chunk strip keeps verbatim.
pub(crate) fn iccp_name_ok(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 79
        && name
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b) || b >= 0xA1)
}

/// Inflate a zlib stream that must account for every byte:
/// exact stream end (deflate bit-walk) plus Adler-32.
/// `inflate_zlib_limited` alone ignores a tail past the
/// final block.
pub(crate) fn inflate_zlib_exact(stream: &[u8], cap: usize) -> Option<Vec<u8>> {
    if zlib_exact_len(stream) != Some(stream.len()) {
        return None;
    }
    let out = render::image::inflate_zlib_limited(stream, cap).ok()?;
    let tail = u32::from_be_bytes(stream[stream.len() - 4..].try_into().ok()?);
    (tail == adler32(&out)).then_some(out)
}

/// A PNG iCCP body (name, compression byte, zlib profile)
/// whose profile is exactly its declared ICC size.
pub(crate) fn png_iccp_profile_exact(body: &[u8]) -> bool {
    let Some(nul) = body.iter().position(|&b| b == 0) else {
        return false;
    };
    if !iccp_name_ok(&body[..nul]) || body.get(nul + 1) != Some(&0) {
        return false;
    }
    let Some(profile) = inflate_zlib_exact(&body[nul + 2..], 4 * 1024 * 1024 + 1) else {
        return false;
    };
    profile_exact(&profile)
}

/// ICC bytes exactly matching the header's declared size
/// (and the acsp signature): a tail past `declared` is
/// not profile data.
pub(crate) fn profile_exact(profile: &[u8]) -> bool {
    if profile.len() < 132
        || &profile[36..40] != b"acsp"
        || u32::from_be_bytes(profile[0..4].try_into().unwrap()) as usize != profile.len()
    {
        return false;
    }
    // Every byte accounted: header + tag table + tag
    // data ranges, zero alignment padding elsewhere.
    // Nonzero gap bytes between table and tag data
    // survived extraction and ICC-keeping strip.
    let count = u32::from_be_bytes(profile[128..132].try_into().unwrap()) as usize;
    if count > 256 || 132 + count * 12 > profile.len() {
        return false;
    }
    let mut ranges: Vec<(usize, usize)> = vec![(0, 132 + count * 12)];
    for i in 0..count {
        let e = &profile[132 + i * 12..144 + i * 12];
        let off = u32::from_be_bytes(e[4..8].try_into().unwrap()) as usize;
        let size = u32::from_be_bytes(e[8..12].try_into().unwrap()) as usize;
        match off.checked_add(size) {
            Some(end) if off >= 132 + count * 12 && end <= profile.len() => {
                ranges.push((off, end));
            }
            _ => return false,
        }
    }
    // Sort and merge the ranges (shared/overlapping tag
    // bodies, e.g. one TRC shared by r/g/b, merge into
    // one span), then sweep the gaps once: work is
    // O(profile + count log count), not profile x count
    // on a crafted many-tag profile.
    ranges.sort_unstable();
    let mut covered_to = 0usize;
    for (start, end) in ranges {
        if start > covered_to && profile[covered_to..start].iter().any(|&b| b != 0) {
            return false;
        }
        covered_to = covered_to.max(end);
    }
    profile[covered_to..].iter().all(|&b| b == 0)
}

/// A profile a keep-ICC strip may carry: only colour-
/// descriptive tags. cprt/meta/dict/private/unknown tags
/// can carry photographer/GPS text verbatim inside a
/// "colour-only" profile, so such a profile is dropped
/// (and reported) instead of kept.
pub(crate) fn profile_privacy_ok(profile: &[u8]) -> bool {
    if !profile_exact(profile) {
        return false;
    }
    let count = u32::from_be_bytes(profile[128..132].try_into().unwrap()) as usize;
    // A desc-only profile carries free text and no colour
    // transform at all: keeping it through a privacy strip
    // preserved the text while describing no colour.
    let desc_only =
        count > 0 && (0..count).all(|i| &profile[132 + i * 12..136 + i * 12] == b"desc");
    !desc_only
        && (0..count).all(|i| {
            let sig = &profile[132 + i * 12..136 + i * 12];
            matches!(
                sig,
                b"desc"
                    | b"wtpt"
                    | b"bkpt"
                    | b"rXYZ"
                    | b"gXYZ"
                    | b"bXYZ"
                    | b"rTRC"
                    | b"gTRC"
                    | b"bTRC"
                    | b"kTRC"
                    | b"A2B0"
                    | b"A2B1"
                    | b"A2B2"
                    | b"B2A0"
                    | b"B2A1"
                    | b"B2A2"
                    | b"gamt"
                    | b"chad"
                    | b"chrm"
                    | b"lumi"
                    | b"meas"
                    | b"tech"
                    | b"view"
                    | b"clro"
            )
        })
}

fn png_iccp_privacy_ok(body: &[u8]) -> bool {
    let Some(nul) = body.iter().position(|&b| b == 0) else {
        return false;
    };
    if body.get(nul + 1) != Some(&0) {
        return false;
    }
    inflate_zlib_exact(&body[nul + 2..], 4 * 1024 * 1024 + 1)
        .is_some_and(|profile| profile_privacy_ok(&profile))
}

/// APNG semantics at parity with audit/player for
/// strip/embed: acTL frame count, fcTL/fdAT sequence,
/// dispose/blend range, frame rect on canvas, first
/// fcTL-before-IDAT full canvas, every frame has data.
/// Chunk lengths alone were checked, so dispose=99 and
/// acTL count lies were certified and carried through.
#[derive(Default)]
struct ApngCheck {
    actl_frames: Option<u32>,
    fctl_count: u32,
    seq_expected: u32,
    seen_idat: bool,
    seen_plte: bool,
    seen_fdat: bool,
    frame_has_data: bool,
    prev_kind: [u8; 4],
    splt_names: Vec<Vec<u8>>,
}

impl ApngCheck {
    fn observe(
        &mut self,
        kind: &[u8],
        body: &[u8],
        canvas: Option<(u32, u32)>,
        what: &str,
    ) -> Result<(), String> {
        let be32 = |at: usize| -> u32 {
            body.get(at..at + 4)
                .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
                .unwrap_or(0)
        };
        match kind {
            b"acTL" => {
                if self.seen_idat {
                    return Err(format!("{what}: PNG acTL after IDAT"));
                }
                if self.seen_plte {
                    return Err(format!("{what}: PNG acTL after PLTE"));
                }
                if body.len() == 8 {
                    let frames = be32(0);
                    if frames == 0 {
                        return Err(format!("{what}: PNG acTL declares zero frames"));
                    }
                    self.actl_frames = Some(frames);
                }
            }
            b"fcTL" if body.len() == 26 => {
                if self.actl_frames.is_none() {
                    return Err(format!("{what}: PNG fcTL without acTL"));
                }
                if self.fctl_count > 0 && !self.frame_has_data {
                    return Err(format!("{what}: PNG APNG frame has no data"));
                }
                self.frame_has_data = false;
                self.fctl_count += 1;
                if body.len() == 26 {
                    if be32(0) != self.seq_expected {
                        return Err(format!("{what}: PNG APNG sequence gap at fcTL"));
                    }
                    self.seq_expected = self.seq_expected.wrapping_add(1);
                    let (w, h, x, y) = (be32(4), be32(8), be32(12), be32(16));
                    if w == 0 || h == 0 {
                        return Err(format!("{what}: PNG fcTL zero dimension"));
                    }
                    if let Some((cw, ch)) = canvas {
                        if x as u64 + w as u64 > cw as u64 || y as u64 + h as u64 > ch as u64 {
                            return Err(format!("{what}: PNG fcTL frame outside canvas"));
                        }
                        if self.fctl_count == 1
                            && !self.seen_idat
                            && (x != 0 || y != 0 || w != cw || h != ch)
                        {
                            return Err(format!(
                                "{what}: PNG first fcTL before IDAT is not the full canvas"
                            ));
                        }
                    }
                    if body[24] > 2 || body[25] > 1 {
                        return Err(format!("{what}: PNG fcTL dispose/blend out of range"));
                    }
                }
            }
            b"fdAT" if body.len() >= 4 => {
                if self.actl_frames.is_none() || self.fctl_count == 0 {
                    return Err(format!("{what}: PNG fdAT without acTL/fcTL"));
                }
                if self.seen_fdat && &self.prev_kind != b"fdAT" && &self.prev_kind != b"fcTL" {
                    return Err(format!("{what}: PNG fdAT chunks are not consecutive"));
                }
                self.seen_fdat = true;
                if body.len() > 4 {
                    self.frame_has_data = true;
                }
                if body.len() >= 4 {
                    if be32(0) != self.seq_expected {
                        return Err(format!("{what}: PNG APNG sequence gap at fdAT"));
                    }
                    self.seq_expected = self.seq_expected.wrapping_add(1);
                }
            }
            b"IDAT" => {
                if self.fctl_count > 0 && !body.is_empty() {
                    self.frame_has_data = true;
                }
                if !body.is_empty() {
                    self.seen_idat = true;
                }
            }
            b"PLTE" => {
                self.seen_plte = true;
            }
            b"sPLT" => {
                if self.seen_idat {
                    return Err(format!("{what}: PNG sPLT after IDAT"));
                }
                if let Some(nul) = body.iter().position(|&b| b == 0) {
                    let name = body[..nul].to_vec();
                    if self.splt_names.contains(&name) {
                        return Err(format!("{what}: PNG duplicate sPLT palette name"));
                    }
                    self.splt_names.push(name);
                }
            }
            b"oFFs" | b"pCAL" | b"sCAL" => {
                if self.seen_idat {
                    return Err(format!(
                        "{what}: PNG {} after IDAT",
                        String::from_utf8_lossy(kind)
                    ));
                }
            }
            _ => {}
        }
        if kind.len() == 4 {
            self.prev_kind = kind.try_into().unwrap();
        }
        Ok(())
    }

    fn finish(&self, what: &str) -> Result<(), String> {
        if let Some(frames) = self.actl_frames {
            if frames != self.fctl_count {
                return Err(format!(
                    "{what}: PNG acTL declares {frames} frames, {} fcTL present",
                    self.fctl_count
                ));
            }
            if self.fctl_count > 0 && !self.frame_has_data {
                return Err(format!("{what}: PNG last APNG frame has no data"));
            }
        }
        Ok(())
    }
}

fn strip_png(data: &[u8], strip_icc: bool) -> Result<(Vec<u8>, StripReport), String> {
    let mut out = data[..8].to_vec();
    let mut removed = Vec::new();
    let mut pos = 8usize;
    let mut first = true;
    let mut seen_idat = false;
    // Any IDAT (even empty) starts image data for
    // ordering, as the colour reader treats it;
    // nonempty IDAT is the has-data fact.
    let mut seen_any_idat = false;
    let mut seen_ihdr = false;
    let mut seen_iccp = false;
    let mut seen_srgb = false;
    let mut seen_cicp = false;
    let mut seen_singletons: Vec<[u8; 4]> = Vec::new();
    let mut prev_was_idat = false;
    let mut stream_check = PngStreamCheck::default();
    let mut apng_check = ApngCheck::default();
    // IHDR facts the fixed-size ancillary chunks are checked
    // against, and the palette size hIST/tRNS must agree with.
    let (mut bit_depth, mut color_type) = (8u8, 2u8);
    let mut palette_entries: Option<usize> = None;
    let mut seen_plte = false;
    let mut trns_bkgd_before_plte = false;
    loop {
        if pos + 8 > data.len() {
            return Err("strip metadata: truncated PNG".into());
        }
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let kind = &data[pos + 4..pos + 8];
        let end = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .filter(|&e| e <= data.len())
            .ok_or("strip metadata: truncated PNG chunk")?;
        // A PNG whose first chunk is not IHDR, or whose CRCs
        // do not verify, is corrupt: reporting a clean strip
        // of it would be a false-ready claim.
        if first && kind != b"IHDR" {
            return Err("strip metadata: PNG does not start with IHDR".into());
        }
        // Chunk types are four ASCII letters with the
        // reserved bit (third letter) uppercase; anything
        // else audits as an error and must not be certified.
        if !kind.iter().all(|b| b.is_ascii_alphabetic()) || kind[2].is_ascii_lowercase() {
            return Err("strip metadata: PNG chunk type is not valid".into());
        }
        first = false;
        let stored_crc = u32::from_be_bytes(data[end - 4..end].try_into().unwrap());
        if png_crc32(kind, &data[pos + 8..end - 4]) != stored_crc {
            return Err("strip metadata: PNG chunk CRC mismatch".into());
        }
        let body = &data[pos + 8..end - 4];
        apng_check.observe(
            kind,
            body,
            stream_check.ihdr.map(|(w, h, _, _, _)| (w, h)),
            "strip metadata",
        )?;
        // Duplicate singleton chunks and split IDAT runs
        // were certified clean; the output was an ambiguous
        // or invalid PNG.
        if matches!(
            kind,
            b"gAMA"
                | b"cHRM"
                | b"sRGB"
                | b"pHYs"
                | b"bKGD"
                | b"hIST"
                | b"tRNS"
                | b"sBIT"
                | b"PLTE"
                | b"acTL"
                | b"cICP"
                | b"mDCv"
                | b"cLLI"
        ) {
            let key: [u8; 4] = kind.try_into().unwrap();
            if seen_singletons.contains(&key) {
                return Err(format!(
                    "strip metadata: PNG has duplicate {} chunk",
                    String::from_utf8_lossy(kind)
                ));
            }
            seen_singletons.push(key);
        }
        if kind == b"IDAT" && seen_any_idat && !prev_was_idat {
            return Err("strip metadata: PNG IDAT chunks are not consecutive".into());
        }
        prev_was_idat = kind == b"IDAT";
        // Kept chunks have defined shapes: a gAMA longer than
        // 4 bytes (etc.) is payload smuggled inside a chunk
        // the strip carries through verbatim. Malformed
        // ancillary chunks are dropped and reported; malformed
        // critical chunks refuse the strip outright.
        let channels = match color_type {
            0 => 1,
            2 => 3,
            3 => 3,
            4 => 2,
            6 => 4,
            _ => 0,
        };
        let malformed_kept = match kind {
            b"IHDR" => {
                if len != 13 {
                    return Err("strip metadata: PNG IHDR is not 13 bytes".into());
                }
                if seen_ihdr {
                    return Err("strip metadata: PNG has duplicate IHDR".into());
                }
                seen_ihdr = true;
                if body[10] != 0 || body[11] != 0 || body[12] > 1 {
                    return Err(
                        "strip metadata: PNG IHDR compression/filter/interlace method is invalid"
                            .into(),
                    );
                }
                bit_depth = body[8];
                color_type = body[9];
                stream_check.ihdr = Some((
                    u32::from_be_bytes(body[0..4].try_into().unwrap()),
                    u32::from_be_bytes(body[4..8].try_into().unwrap()),
                    body[8],
                    body[9],
                    body[12],
                ));
                false
            }
            b"IEND" => {
                if len != 0 {
                    return Err("strip metadata: PNG IEND is not empty".into());
                }
                false
            }
            b"PLTE" => {
                if len == 0
                    || len % 3 != 0
                    || len > 768
                    || (color_type == 3 && len / 3 > 1usize << bit_depth.min(8))
                {
                    return Err("strip metadata: PNG PLTE has an invalid length".into());
                }
                if matches!(color_type, 0 | 4) {
                    // PLTE forbidden in grayscale: malformed,
                    // dropped by strip like other bad shapes.
                    seen_plte = true;
                    true
                } else {
                    if trns_bkgd_before_plte {
                        return Err("strip metadata: PNG tRNS/bKGD appears before PLTE".into());
                    }
                    seen_plte = true;
                    palette_entries = Some(len / 3);
                    stream_check.palette_entries = palette_entries;
                    false
                }
            }
            b"gAMA" | b"cHRM" | b"pHYs" | b"cICP" | b"mDCv" | b"sPLT" | b"oFFs" | b"gIFg"
            | b"gIFt" | b"pCAL" | b"sCAL" | b"cLLI" | b"tIME" => {
                !crate::hostile::png_ancillary_value_ok(kind, body)
            }
            b"sRGB" => len != 1 || body[0] > 3,
            b"acTL" => len != 8,
            b"fcTL" => len != 26,
            b"fdAT" => len < 4,
            b"sBIT" => {
                len != channels
                    || body
                        .iter()
                        .any(|&v| v == 0 || v > if color_type == 3 { 8 } else { bit_depth })
            }
            b"bKGD" => {
                len != match color_type {
                    3 => 1,
                    0 | 4 => 2,
                    2 | 6 => 6,
                    _ => usize::MAX,
                } || (color_type == 3
                    && palette_entries
                        .is_some_and(|n| body.first().is_some_and(|&i| i as usize >= n)))
                    || (color_type != 3
                        && bit_depth < 16
                        && body.chunks_exact(2).any(|pair| {
                            u16::from_be_bytes([pair[0], pair[1]]) as u32 >= (1u32 << bit_depth)
                        }))
            }
            b"tRNS" => {
                (match color_type {
                    3 => len == 0 || palette_entries.is_none_or(|n| len > n),
                    0 => len != 2,
                    2 => len != 6,
                    _ => true,
                }) || (matches!(color_type, 0 | 2)
                    && bit_depth < 16
                    && body.chunks_exact(2).any(|pair| {
                        u16::from_be_bytes([pair[0], pair[1]]) as u32 >= (1u32 << bit_depth)
                    }))
            }
            b"hIST" => palette_entries.is_none_or(|n| len != n * 2),
            _ => false,
        };
        // Image-data stream accounting + colour-claim
        // ambiguity, checked even though chunks are kept.
        match kind {
            b"fcTL" if len == 26 => {
                stream_check.finish(data, "strip metadata")?;
                stream_check.frame = Some((
                    u32::from_be_bytes(body[4..8].try_into().unwrap()),
                    u32::from_be_bytes(body[8..12].try_into().unwrap()),
                ));
            }
            b"IDAT" => {
                if stream_check.stream_is_fdat == Some(true) {
                    stream_check.finish(data, "strip metadata")?;
                }
                stream_check.stream_is_fdat = Some(false);
                if len > 0 {
                    stream_check.ranges.push((pos + 8, end - 4));
                }
            }
            b"fdAT" if len >= 4 => {
                if stream_check.stream_is_fdat == Some(false) {
                    stream_check.finish(data, "strip metadata")?;
                }
                stream_check.stream_is_fdat = Some(true);
                if len > 4 {
                    stream_check.ranges.push((pos + 12, end - 4));
                }
            }
            b"iCCP" => {
                if seen_iccp || seen_srgb || seen_cicp {
                    return Err("strip metadata: PNG colour profile claim is ambiguous".into());
                }
                seen_iccp = true;
            }
            b"sRGB" => {
                if seen_iccp || seen_srgb || seen_cicp {
                    return Err("strip metadata: PNG colour profile claim is ambiguous".into());
                }
                seen_srgb = true;
            }
            b"cICP" => {
                if seen_iccp || seen_srgb || seen_cicp {
                    return Err("strip metadata: PNG colour profile claim is ambiguous".into());
                }
                seen_cicp = true;
            }
            _ => {}
        }
        // A kept iCCP whose profile carries bytes past its
        // declared size is smuggling, not colour: drop it.
        if matches!(kind, b"tRNS" | b"bKGD") && !seen_plte {
            trns_bkgd_before_plte = true;
        }
        let iccp_malformed =
            kind == b"iCCP" && !strip_icc && (!png_iccp_privacy_ok(body) || seen_plte);
        // Colour/rendering chunks after IDAT are out of
        // spec order and the colour reader voids them:
        // keeping them certified a strip output whose
        // colour claim disagreed with the reader.
        let late_colour = (seen_any_idat
            && matches!(
                kind,
                b"iCCP"
                    | b"gAMA"
                    | b"cHRM"
                    | b"sRGB"
                    | b"sBIT"
                    | b"bKGD"
                    | b"hIST"
                    | b"tRNS"
                    | b"PLTE"
                    | b"pHYs"
                    | b"cICP"
                    | b"mDCv"
                    | b"cLLI"
                    | b"sPLT"
                    | b"oFFs"
                    | b"pCAL"
                    | b"sCAL"
            ))
            // Colour chunks after PLTE are out of spec
            // order (audit errors); strip kept gAMA (and
            // mDCv/cLLI/pCAL) there.
            || (seen_plte
                && matches!(
                    kind,
                    b"gAMA" | b"cHRM" | b"sRGB" | b"sBIT" | b"cICP" | b"mDCv" | b"cLLI"
                        | b"pCAL"
                ));
        // A palette image whose only PLTE is late would
        // strip to a colour-type-3 PNG with no PLTE, which
        // own audit/decoder reject: refuse, as embed does.
        if late_colour && kind == b"PLTE" && color_type == 3 {
            return Err("strip metadata: PNG PLTE chunk appears after IDAT".into());
        }
        let label: Option<std::borrow::Cow<'static, str>> = if late_colour {
            Some(format!("late {} chunk", String::from_utf8_lossy(kind)).into())
        } else if iccp_malformed {
            Some("malformed ICC profile".into())
        } else if malformed_kept {
            Some(format!("malformed {} chunk", String::from_utf8_lossy(kind)).into())
        } else {
            match kind {
                b"eXIf" => Some("EXIF".into()),
                b"iTXt" => Some("iTXt text/XMP".into()),
                b"tEXt" | b"zTXt" => Some("text/XMP".into()),
                b"tIME" => Some("timestamp".into()),
                b"iCCP" if strip_icc => Some("ICC profile".into()),
                // Rendering/animation chunks are kept; every
                // other ancillary chunk (private/unknown ones
                // included) is descriptive data a privacy strip
                // must not carry through verbatim.
                b"sPLT" => Some("suggested palette".into()),
                // HDR colour chunks are kept like cICP
                // when valid and in order (malformed/late
                // forms are dropped above): dropping a
                // valid mDCv/cLLI silently recoloured the
                // stripped copy.
                b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"tRNS" | b"gAMA" | b"cHRM" | b"sRGB"
                | b"sBIT" | b"bKGD" | b"hIST" | b"pHYs" | b"acTL" | b"fcTL" | b"fdAT" | b"iCCP"
                | b"cICP" | b"mDCv" | b"cLLI" => None,
                _ if kind[0].is_ascii_lowercase() => Some("ancillary chunk".into()),
                // Unknown critical chunk: audit errors on it and
                // decoders reject it; keeping it would smuggle
                // arbitrary payload through a privacy strip.
                _ => Some("unknown critical chunk".into()),
            }
        };
        match label {
            Some(name) => {
                if !removed.iter().any(|r| r == &*name) {
                    removed.push(name.into_owned());
                }
            }
            None => out.extend_from_slice(&data[pos..end]),
        }
        if kind == b"IDAT" {
            seen_any_idat = true;
            if len > 0 {
                seen_idat = true;
            }
        }
        pos = end;
        if kind == b"IEND" {
            apng_check.finish("strip metadata")?;
            stream_check.finish(data, "strip metadata")?;
            if pos < data.len() {
                removed.push("trailing data after IEND".to_string());
            }
            break;
        }
    }
    if color_type == 3 && palette_entries.is_none() {
        return Err("strip metadata: PNG palette image has no PLTE".into());
    }
    if !seen_idat {
        return Err("strip metadata: PNG has no image data".into());
    }
    let bytes_after = out.len();
    Ok((
        out,
        StripReport {
            format: "PNG",
            removed,
            bytes_before: data.len(),
            bytes_after,
        },
    ))
}

/// VP8X feature flags describing a chunk stream exactly:
/// ICC/alpha/EXIF/XMP/animation bits from the chunks present
/// (alpha also from an ALPH subchunk inside ANMF, and from a
/// VP8L bitstream whose flag the caller already set).
fn webp_vp8x_flags(chunks: &[u8]) -> u8 {
    let mut flags = 0u8;
    let mut has_vp8l = false;
    let mut scan = 0usize;
    while scan + 8 <= chunks.len() {
        let kind = &chunks[scan..scan + 4];
        let len = u32::from_le_bytes(chunks[scan + 4..scan + 8].try_into().unwrap()) as usize;
        match kind {
            b"ICCP" => flags |= 0b0010_0000,
            b"ALPH" => flags |= 0b0001_0000,
            b"EXIF" => flags |= 0b0000_1000,
            b"XMP " => flags |= 0b0000_0100,
            b"ANIM" | b"ANMF" => flags |= 0b0000_0010,
            b"VP8L" => {
                has_vp8l = true;
                // Alpha is a bitstream bit, not a chunk:
                // deriving it only from a pre-set VP8X flag
                // declared no alpha for alpha images whose
                // header flag was clear.
                let body = &chunks[scan + 8..(scan + 8 + len).min(chunks.len())];
                if body.len() >= 5
                    && body[0] == 0x2F
                    && u32::from_le_bytes(body[1..5].try_into().unwrap()) >> 28 & 1 != 0
                {
                    flags |= 0b0001_0000;
                }
            }
            _ => {}
        }
        if kind == b"ANMF" && len >= 16 {
            // Frame alpha lives in a nested ALPH subchunk.
            let mut sub = scan + 8 + 16;
            let stop = (scan + 8 + len).min(chunks.len());
            while sub + 8 <= stop {
                let sub_kind = &chunks[sub..sub + 4];
                let sub_len =
                    u32::from_le_bytes(chunks[sub + 4..sub + 8].try_into().unwrap()) as usize;
                if sub_kind == b"ALPH" {
                    flags |= 0b0001_0000;
                }
                if sub_kind == b"VP8L" {
                    let body = &chunks[sub + 8..(sub + 8 + sub_len).min(stop)];
                    if body.len() >= 5
                        && body[0] == 0x2F
                        && u32::from_le_bytes(body[1..5].try_into().unwrap()) >> 28 & 1 != 0
                    {
                        flags |= 0b0001_0000;
                    }
                }
                match sub.checked_add(8 + sub_len + (sub_len & 1)) {
                    Some(next) if next > sub => sub = next,
                    _ => break,
                }
            }
        }
        match scan.checked_add(8 + len + (len & 1)) {
            Some(next) if next > scan => scan = next,
            _ => break,
        }
    }
    // VP8L alpha is in the bitstream, not a chunk: keep an
    // already-set alpha flag only when a VP8L chunk exists.
    if has_vp8l && chunks.len() > 8 && chunks[8] & 0b0001_0000 != 0 {
        flags |= 0b0001_0000;
    }
    flags
}

/// Copy one WebP chunk with reserved/pad bytes zeroed:
/// VP8X reserved bytes and odd-length pad bytes are
/// payload space audit rejects, not data to carry through.
fn webp_copy_chunk(data: &[u8], pos: usize, end: usize, kind: &[u8], len: usize) -> Vec<u8> {
    let mut chunk = data[pos..end].to_vec();
    if kind == b"VP8X" && chunk.len() >= 12 {
        chunk[9..12].copy_from_slice(&[0, 0, 0]);
    }
    if len % 2 == 1 {
        if let Some(pad) = chunk.last_mut() {
            *pad = 0;
        }
    }
    chunk
}

/// A VP8/VP8L chunk writers may carry: a readable
/// bitstream header whose geometry is inside the pixel
/// cap. Junk/empty headers and 16384x16384 claims were
/// certified by strip/embed while audit and the reader
/// gate refused them.
fn webp_image_chunk_ok(kind: &[u8], body: &[u8]) -> bool {
    let kind4: [u8; 4] = match kind.try_into() {
        Ok(k) => k,
        Err(_) => return false,
    };
    crate::hostile::webp_image_dims(&kind4, body).is_some_and(|(w, h)| {
        w.checked_mul(h)
            .is_some_and(|n| n <= crate::hostile::AUDIT_MAX_PIXELS)
    })
}

fn webp_canvas(body: &[u8]) -> Option<(u64, u64)> {
    if body.len() != 10 {
        return None;
    }
    let w = (body[4] as u64 | (body[5] as u64) << 8 | (body[6] as u64) << 16) + 1;
    let h = (body[7] as u64 | (body[8] as u64) << 8 | (body[9] as u64) << 16) + 1;
    (w.checked_mul(h)
        .is_some_and(|n| n <= crate::hostile::AUDIT_MAX_PIXELS))
    .then_some((w, h))
}

/// ANMF frame rectangle (x, y, w, h) from its 16-byte header.
fn webp_frame_rect(header: &[u8]) -> (u64, u64, u64, u64) {
    let le24 = |at: usize| -> u64 {
        header[at] as u64 | (header[at + 1] as u64) << 8 | (header[at + 2] as u64) << 16
    };
    (le24(0) * 2, le24(3) * 2, le24(6) + 1, le24(9) + 1)
}

fn strip_webp(data: &[u8], strip_icc: bool) -> Result<(Vec<u8>, StripReport), String> {
    let mut chunks: Vec<u8> = Vec::new();
    let mut removed = Vec::new();
    // The RIFF size bounds the container; chunks past it are
    // appended data, reported and dropped.
    let riff_len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    if riff_len != 0 && 8usize.saturating_add(riff_len) > data.len() {
        return Err("strip metadata: WebP RIFF size exceeds the file".into());
    }
    let end_limit = if riff_len == 0 {
        data.len()
    } else {
        8usize.saturating_add(riff_len).min(data.len())
    };
    if end_limit < data.len() {
        removed.push("trailing data past RIFF size".to_string());
    }
    let mut pos = 12usize;
    let mut seen_image = false;
    let mut seen_vp8x = false;
    let mut seen_anim = false;
    let mut seen_anmf = false;
    let mut seen_still = false;
    let mut canvas: Option<(u64, u64)> = None;
    let mut kept_extended = false;
    let mut seen_singletons: Vec<[u8; 4]> = Vec::new();
    while pos + 8 <= end_limit {
        let kind = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let padded = len + (len & 1);
        let end = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(padded))
            .filter(|&e| e <= end_limit)
            .ok_or("strip metadata: truncated WebP chunk")?;
        if kind == b"ANIM" && seen_anmf {
            // ANIM must precede the frames; preserving
            // ANMF->ANIM certified an order audit rejects.
            return Err("strip metadata: WebP ANIM chunk after ANMF".into());
        }
        if kind == b"ANIM" {
            seen_anim = true;
        }
        if kind == b"ANMF" {
            seen_anmf = true;
        }
        // Two image chunks of different kinds (VP8+VP8L)
        // are as ambiguous as two of the same kind.
        if matches!(kind, b"VP8 " | b"VP8L")
            && seen_singletons
                .iter()
                .any(|k| matches!(k, b"VP8 " | b"VP8L") && k != kind)
        {
            return Err("strip metadata: WebP has mixed VP8/VP8L image chunks".into());
        }
        let image_before = seen_image;
        // Fixed-size kept chunks at any other length smuggle
        // their tails; a VP8X that is not first (or duplicated)
        // makes the output a container our own readers reject.
        match kind {
            b"VP8X" => {
                if len != 10 || seen_vp8x || pos != 12 {
                    return Err("strip metadata: WebP VP8X chunk is malformed".into());
                }
                canvas = webp_canvas(&data[pos + 8..pos + 8 + len]);
                if canvas.is_none() {
                    return Err("strip metadata: WebP VP8X canvas is over the pixel cap".into());
                }
                seen_vp8x = true;
            }
            b"ANIM" if len != 6 => {
                return Err("strip metadata: WebP ANIM chunk is not 6 bytes".into());
            }
            b"ANMF" if len < 16 => {
                return Err("strip metadata: WebP ANMF chunk is truncated".into());
            }
            b"ALPH" => {
                if !crate::hostile::webp_alph_ok(&data[pos + 8..pos + 8 + len])
                    || image_before
                    || seen_singletons.iter().any(|k| k == b"VP8L")
                {
                    return Err("strip metadata: WebP ALPH chunk is malformed/misplaced".into());
                }
            }
            b"VP8L" if seen_singletons.iter().any(|k| k == b"ALPH") => {
                return Err("strip metadata: WebP ALPH chunk beside VP8L".into());
            }
            _ => {}
        }
        if matches!(kind, b"VP8 " | b"VP8L") {
            if !webp_image_chunk_ok(kind, &data[pos + 8..pos + 8 + len]) {
                return Err(
                    "strip metadata: WebP image chunk header is unreadable/over the pixel cap"
                        .into(),
                );
            }
            seen_image = true;
            seen_still = true;
        }
        // Duplicate singleton/image chunks: a second VP8
        // carrying a secret was certified clean (audit
        // already flags webp-duplicate-chunk).
        if matches!(kind, b"VP8 " | b"VP8L" | b"ALPH" | b"ANIM" | b"ICCP") {
            let key: [u8; 4] = kind.try_into().unwrap();
            if seen_singletons.contains(&key) {
                return Err(format!(
                    "strip metadata: WebP has duplicate {} chunk",
                    String::from_utf8_lossy(kind)
                ));
            }
            seen_singletons.push(key);
        }
        let label = match kind {
            b"EXIF" => Some("EXIF"),
            b"XMP " => Some("XMP"),
            b"ICCP" if strip_icc => Some("ICC profile"),
            // Kept ICCP must be exactly the declared profile.
            b"ICCP" if !profile_privacy_ok(&data[pos + 8..pos + 8 + len]) => {
                Some("malformed ICC profile")
            }
            // ICCP after the image chunk is out of order
            // and the colour reader voids it; keeping it
            // certified a disagreeing output.
            b"ICCP" if image_before || seen_anim => Some("late ICC profile"),
            // Image/animation/alpha/colour chunks are kept;
            // unknown chunks are descriptive payload a
            // privacy strip must not pass through.
            b"VP8X" | b"VP8 " | b"VP8L" | b"ALPH" | b"ANIM" | b"ANMF" | b"ICCP" => None,
            _ => Some("unknown chunk"),
        };
        match label {
            Some(name) => {
                if !removed.iter().any(|r| r == name) {
                    removed.push(name.to_string());
                }
            }
            None => {
                if matches!(kind, b"ANIM" | b"ANMF" | b"ALPH" | b"ICCP") {
                    kept_extended = true;
                }
                if kind == b"ANMF" {
                    // Nested subchunks after the 16-byte frame
                    // header: only ALPH/VP8 /VP8L belong there.
                    // An EXIF/XMP/unknown subchunk was carried
                    // through uninspected; drop and report it,
                    // and require the subchunks to tile the
                    // frame exactly.
                    let mut frame = data[pos + 8..pos + 8 + 16].to_vec();
                    frame[15] &= 0x03; // dispose/blend only
                    frame[15] &= 0x03; // dispose/blend only
                    let mut frame_has_image = false;
                    let mut frame_alphs = 0usize;
                    let (fx, fy, fw, fh) = webp_frame_rect(&frame);
                    if canvas.is_some_and(|(cw, ch)| fx + fw > cw || fy + fh > ch) {
                        return Err("strip metadata: WebP ANMF frame escapes the canvas".into());
                    }
                    let mut sub = pos + 8 + 16;
                    let stop = pos + 8 + len;
                    while sub < stop {
                        if sub + 8 > stop {
                            return Err("strip metadata: WebP ANMF subchunk is truncated".into());
                        }
                        let sub_kind = &data[sub..sub + 4];
                        let sub_len =
                            u32::from_le_bytes(data[sub + 4..sub + 8].try_into().unwrap()) as usize;
                        let sub_end = sub
                            .checked_add(8)
                            .and_then(|v| v.checked_add(sub_len + (sub_len & 1)))
                            .filter(|&e| e <= stop)
                            .ok_or("strip metadata: WebP ANMF subchunk is truncated")?;
                        if matches!(sub_kind, b"ALPH" | b"VP8 " | b"VP8L") {
                            if matches!(sub_kind, b"VP8 " | b"VP8L") {
                                if frame_has_image {
                                    return Err("strip metadata: WebP ANMF frame has duplicate image subchunks".into());
                                }
                                let sub_kind4: [u8; 4] = sub_kind.try_into().unwrap();
                                if crate::hostile::webp_image_dims(
                                    &sub_kind4,
                                    &data[sub + 8..sub + 8 + sub_len],
                                ) != Some((fw, fh))
                                {
                                    return Err("strip metadata: WebP ANMF image header does not match the frame rectangle".into());
                                }
                                frame_has_image = true;
                            } else {
                                frame_alphs += 1;
                                if frame_alphs > 1 || frame_has_image {
                                    return Err("strip metadata: WebP ANMF frame alpha subchunk is misplaced".into());
                                }
                            }
                            frame.extend_from_slice(&data[sub..sub_end]);
                            if sub_len % 2 == 1 {
                                if let Some(pad) = frame.last_mut() {
                                    *pad = 0;
                                }
                            }
                        } else {
                            // One aggregated, sanitized label:
                            // per-kind labels were unbounded,
                            // quadratic to dedupe, and carried
                            // raw control bytes into agent logs.
                            let name = "ANMF subchunk";
                            if !removed.iter().any(|r| r == name) {
                                removed.push(name.to_string());
                            }
                        }
                        sub = sub_end;
                    }
                    if !frame_has_image {
                        return Err("strip metadata: WebP ANMF frame has no image subchunk".into());
                    }
                    seen_image = true;
                    chunks.extend_from_slice(b"ANMF");
                    chunks.extend_from_slice(&(frame.len() as u32).to_le_bytes());
                    chunks.extend_from_slice(&frame);
                    if frame.len() % 2 == 1 {
                        chunks.push(0);
                    }
                } else {
                    chunks.extend_from_slice(&webp_copy_chunk(data, pos, end, kind, len));
                }
            }
        }
        pos = end;
    }
    if pos < end_limit {
        removed.push("trailing partial chunk".to_string());
    }
    if seen_anim != seen_anmf {
        return Err("strip metadata: WebP ANIM/ANMF chunks do not pair".into());
    }
    if !seen_image {
        return Err("strip metadata: WebP has no image chunk".into());
    }
    // Still+animation and extended chunks without VP8X
    // strip to output own audit rejects.
    if seen_still && seen_anim {
        return Err("strip metadata: WebP has both a still image and animation".into());
    }
    if !seen_vp8x && kept_extended {
        return Err("strip metadata: WebP extended chunk without VP8X".into());
    }
    // VP8X flags must describe the chunks that remain: a
    // header claiming ICC/alpha/animation with no such
    // chunk made the "clean" output audit as flag-without-
    // chunk. Recompute from the kept chunk stream.
    if chunks.len() >= 18 && &chunks[0..4] == b"VP8X" {
        chunks[8] = webp_vp8x_flags(&chunks);
    }
    let mut out = Vec::with_capacity(12 + chunks.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&chunks);
    let bytes_after = out.len();
    Ok((
        out,
        StripReport {
            format: "WebP",
            removed,
            bytes_before: data.len(),
            bytes_after,
        },
    ))
}

// ------------------------------------------------------ XMP embed (write)

/// What an embed did, for honest UI/agent reporting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmbedReport {
    pub format: &'static str,
    /// An existing XMP packet was replaced (vs inserted).
    pub replaced_existing: bool,
    pub bytes_before: usize,
    pub bytes_after: usize,
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

fn bounded_field(value: Option<&str>, name: &str) -> Result<Option<String>, String> {
    let Some(v) = value else {
        return Ok(None);
    };
    // Reject past-cap fields before normalising copies
    // them: the token vec + joined string amplified a
    // huge caller field ~2x before the cap check ran.
    // Non-whitespace characters survive normalisation, so
    // counting them (no allocation) bounds the result.
    if v.chars()
        .filter(|c| !c.is_whitespace())
        .take(MAX_FIELD_CHARS + 1)
        .count()
        > MAX_FIELD_CHARS
    {
        return Err(format!("XMP embed: {name} exceeds {MAX_FIELD_CHARS} chars"));
    }
    // A present-but-blank field, and internal whitespace
    // the reader collapses, must not vanish/change
    // silently: embed reported success for a packet whose
    // re-read differed from what was asked to write.
    let normalized = v.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return Err(format!("XMP embed: {name} is blank"));
    }
    let v = normalized.as_str();
    // Never silently truncate/drop: a packet that claims
    // the caller's metadata while carrying a shortened
    // title or fewer keywords is a false-ready write.
    if v.chars().count() > MAX_FIELD_CHARS {
        return Err(format!("XMP embed: {name} exceeds {MAX_FIELD_CHARS} chars"));
    }
    if v.chars().any(|c| {
        matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{FFFE}' | '\u{FFFF}')
            || (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    }) {
        return Err(format!(
            "XMP embed: {name} contains control/bidi characters"
        ));
    }
    Ok(Some(normalized))
}

/// Serialize metadata as a standard XMP packet (the same shape
/// [`parse_xmp`] and Lightroom/Bridge read). Fields are capped
/// like the parser caps them; an out-of-range rating or an
/// over-cap field is a named error rather than a silently
/// clamped/truncated lie.
pub fn build_xmp_packet(meta: &XmpMetadata) -> Result<String, String> {
    if let Some(rating) = meta.rating {
        if !(-1..=5).contains(&rating) {
            return Err(format!("XMP rating {rating} out of range -1..=5"));
        }
    }
    let mut attrs = String::new();
    if let Some(rating) = meta.rating {
        attrs.push_str(&format!(" xmp:Rating=\"{rating}\""));
    }
    if let Some(label) = bounded_field(meta.label.as_deref(), "label")? {
        attrs.push_str(&format!(" xmp:Label=\"{}\"", xml_escape(&label)));
    }
    let mut body = String::new();
    let mut alt = |tag: &str, value: &Option<String>, name: &str| -> Result<(), String> {
        if let Some(v) = bounded_field(value.as_deref(), name)? {
            body.push_str(&format!(
                "   <{tag}><rdf:Alt><rdf:li xml:lang=\"x-default\">{}</rdf:li></rdf:Alt></{tag}>\n",
                xml_escape(&v)
            ));
        }
        Ok(())
    };
    alt("dc:title", &meta.title, "title")?;
    alt("dc:description", &meta.description, "description")?;
    alt("dc:rights", &meta.rights, "rights")?;
    if let Some(creator) = bounded_field(meta.creator.as_deref(), "creator")? {
        body.push_str(&format!(
            "   <dc:creator><rdf:Seq><rdf:li>{}</rdf:li></rdf:Seq></dc:creator>\n",
            xml_escape(&creator)
        ));
    }
    if meta.keywords.len() > MAX_KEYWORDS {
        return Err(format!(
            "XMP embed: {} keywords exceeds {MAX_KEYWORDS}",
            meta.keywords.len()
        ));
    }
    let mut keywords: Vec<String> = Vec::new();
    for keyword in &meta.keywords {
        // By reference: cloning each keyword to check it
        // copied unbounded caller strings.
        if let Some(k) = bounded_field(Some(keyword.as_str()), "keyword")? {
            if keywords.contains(&k) {
                return Err(format!("XMP embed: duplicate keyword {k:?}"));
            }
            keywords.push(k);
        }
    }
    if !keywords.is_empty() {
        body.push_str("   <dc:subject><rdf:Bag>");
        for k in &keywords {
            body.push_str(&format!("<rdf:li>{}</rdf:li>", xml_escape(k)));
        }
        body.push_str("</rdf:Bag></dc:subject>\n");
    }
    if let Some(date) = bounded_field(meta.create_date.as_deref(), "create_date")? {
        if !valid_xmp_date(&date) {
            return Err(format!(
                "XMP embed: create_date {date:?} is not a valid date"
            ));
        }
        body.push_str(&format!(
            "   <xmp:CreateDate>{}</xmp:CreateDate>\n",
            xml_escape(&date)
        ));
    }
    if body.is_empty() && attrs.is_empty() {
        return Err("XMP embed: no metadata fields to write".into());
    }
    Ok(format!(
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n  <rdf:Description rdf:about=\"\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\"{attrs}>\n{body}  </rdf:Description>\n </rdf:RDF>\n</x:xmpmeta>"
    ))
}

/// Replace or insert the XMP packet in JPEG, PNG or WebP bytes,
/// preserving image data, EXIF and ICC exactly. A simple
/// lossy/lossless WebP is promoted to an extended container:
/// a VP8X chunk is synthesized from the bitstream's own canvas
/// dimensions (and the VP8L alpha flag), which is exactly the
/// wrapping libwebp performs. A WebP whose first chunk is
/// neither VP8, VP8L nor VP8X, or whose header is truncated,
/// is a named error. Returns the new bytes plus a report.
pub fn embed_xmp(data: &[u8], meta: &XmpMetadata) -> Result<(Vec<u8>, EmbedReport), String> {
    let packet = build_xmp_packet(meta)?;
    // An EXIF-blob tag-700 packet would survive beside
    // the new primary packet as a second carrier; embed
    // cannot rewrite the EXIF blob, so refuse rather
    // than certify both (strip drops EXIF whole).
    // Any EXIF tag-700 carrier, readable or not: preserving
    // an unreadable one beside the new packet made the
    // embedded packet itself unreadable.
    if exif_xmp_carrier(data).is_some() {
        return Err("embed XMP: EXIF tag 700 carries an XMP packet embed cannot replace".into());
    }
    // Same for an EXIF-blob ICC profile (tag 34675),
    // readable or not: embed preserves the EXIF blob
    // verbatim, so the hidden carrier would survive
    // beside the new packet as the colour claim embed
    // cannot account for (strip drops EXIF whole).
    if exif_icc_carrier(data).is_some() {
        return Err("embed XMP: EXIF tag 34675 carries an ICC profile embed cannot replace".into());
    }
    if data.starts_with(&[0xFF, 0xD8]) {
        embed_jpeg(data, &packet)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        embed_png(data, &packet)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        embed_webp(data, &packet)
    } else {
        Err("embed XMP: only JPEG, PNG and WebP containers are supported".into())
    }
}

/// Photoshop IRB stream with the XMP resource (0x0424)
/// removed: `(remaining IRB, xmp_was_replaced)`. `None` =
/// keep the segment verbatim, nothing replaced.
fn filter_irb_xmp(mut data: &[u8]) -> Option<(Option<Vec<u8>>, bool)> {
    let mut kept = Vec::new();
    let mut removed = false;
    while !data.is_empty() {
        if data.len() < 7 || &data[0..4] != b"8BIM" {
            // Unparseable IRB: if an XMP resource was
            // already removed, or one hides in the junk,
            // dropping beats keeping an old packet beside
            // the new one. Junk with no XMP anywhere is
            // not a replacement: keep the segment verbatim
            // and report replaced=false (IPTC included).
            return if removed {
                Some(((!kept.is_empty()).then_some(kept), true))
            } else if data.windows(6).any(|w| w == b"8BIM\x04\x24") {
                Some((None, true))
            } else if !kept.is_empty() {
                // Valid resources before a junk tail: keep
                // them (IPTC stays readable), drop the tail,
                // but no XMP was replaced.
                Some((Some(kept), false))
            } else {
                None
            };
        }
        let id = u16::from_be_bytes([data[4], data[5]]);
        let name_len = data[6] as usize;
        let name_field = if name_len == 0 {
            2
        } else {
            (1 + name_len + 1) & !1
        };
        let size_at = 6 + name_field;
        if data.len() < size_at + 4 {
            return if removed {
                Some(((!kept.is_empty()).then_some(kept), true))
            } else if data.windows(6).any(|w| w == b"8BIM\x04\x24") {
                Some((None, true))
            } else if !kept.is_empty() {
                // Valid resources before a junk tail: keep
                // them (IPTC stays readable), drop the tail,
                // but no XMP was replaced.
                Some((Some(kept), false))
            } else {
                None
            };
        }
        let size = u32::from_be_bytes(data[size_at..size_at + 4].try_into().ok()?) as usize;
        let advance = size_at
            .checked_add(4)?
            .checked_add(size)?
            .checked_add(size & 1)?;
        let Some(block) = data.get(..advance) else {
            return if removed {
                Some(((!kept.is_empty()).then_some(kept), true))
            } else if data.windows(6).any(|w| w == b"8BIM\x04\x24") {
                Some((None, true))
            } else if !kept.is_empty() {
                // Valid resources before a junk tail: keep
                // them (IPTC stays readable), drop the tail,
                // but no XMP was replaced.
                Some((Some(kept), false))
            } else {
                None
            };
        };
        if id == 0x0424 {
            removed = true;
        } else {
            kept.extend_from_slice(block);
        }
        data = &data[advance..];
    }
    removed.then_some(((!kept.is_empty()).then_some(kept), true))
}

fn embed_jpeg(data: &[u8], packet: &str) -> Result<(Vec<u8>, EmbedReport), String> {
    const NS: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
    const EXT_NS: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";
    let payload_len = NS.len() + packet.len();
    if payload_len + 2 > u16::MAX as usize {
        return Err("embed XMP: packet too large for one JPEG APP1 segment".into());
    }
    let mut app1 = vec![0xFF, 0xE1];
    app1.extend_from_slice(&((payload_len + 2) as u16).to_be_bytes());
    app1.extend_from_slice(NS);
    app1.extend_from_slice(packet.as_bytes());
    // Single pass, no per-segment slice collection (a file of
    // tiny COM segments amplified into a huge Vec of slices).
    // Old XMP — main and extension packets, before SOS,
    // between progressive scans, or appended after EOI — is
    // dropped wherever it sits; the old walk copied
    // everything from the first SOS verbatim, so the "tagged
    // copy" carried the old packet alongside the new one.
    let mut out = vec![0xFF, 0xD8];
    let mut replaced = false;
    let mut inserted = false;
    let (mut seen_sof, mut seen_sos, mut seen_eoi) = (false, false, false);
    let mut coding = JpegCodingState::default();
    let mut icc_chunks: Vec<(u8, u8, Vec<u8>)> = Vec::new();
    let (mut exif_count, mut jfif_count) = (0usize, 0usize);
    let mut pos = 2usize;
    let mut first_segment = true;
    loop {
        if data.get(pos) != Some(&0xFF) {
            return Err("embed XMP: malformed JPEG (expected marker)".into());
        }
        let mut marker_at = pos + 1;
        while data.get(marker_at) == Some(&0xFF) {
            marker_at += 1;
        }
        let marker = *data.get(marker_at).ok_or("embed XMP: truncated JPEG")?;
        if marker == 0xD9 {
            seen_eoi = true;
            if marker_at + 1 < data.len() {
                // Appended data after EOI: old XMP APP1
                // segments there are replaced (proof2
                // contract), anything else was silently
                // dropped while embed reported success.
                let mut tail = marker_at + 1;
                while tail < data.len() {
                    if data.get(tail) != Some(&0xFF) {
                        return Err("embed XMP: trailing data after JPEG EOI".into());
                    }
                    let mut m_at = tail + 1;
                    while data.get(m_at) == Some(&0xFF) {
                        m_at += 1;
                    }
                    let Some(&m) = data.get(m_at) else {
                        return Err("embed XMP: trailing data after JPEG EOI".into());
                    };
                    let len_at = m_at + 1;
                    let (Some(&hi), Some(&lo)) = (data.get(len_at), data.get(len_at + 1)) else {
                        return Err("embed XMP: trailing data after JPEG EOI".into());
                    };
                    let seg_len = u16::from_be_bytes([hi, lo]) as usize;
                    if seg_len < 2 {
                        return Err("embed XMP: trailing data after JPEG EOI".into());
                    }
                    let Some(seg) = data.get(len_at + 2..len_at + seg_len) else {
                        return Err("embed XMP: trailing data after JPEG EOI".into());
                    };
                    if m != 0xE1
                        || !(seg.starts_with(&NS[..NS.len() - 1])
                            || seg.starts_with(&EXT_NS[..EXT_NS.len() - 1]))
                    {
                        return Err("embed XMP: trailing data after JPEG EOI".into());
                    }
                    replaced = true;
                    tail = len_at + seg_len;
                }
            }
            if !inserted {
                out.extend_from_slice(&app1);
                inserted = true;
            }
            out.extend_from_slice(&[0xFF, 0xD9]);
            break;
        }
        if marker == 0x00 || marker == 0xD8 {
            return Err("embed XMP: malformed JPEG marker".into());
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            return Err("embed XMP: standalone JPEG marker outside scan".into());
        }
        let len_at = marker_at + 1;
        let len = u16::from_be_bytes([
            *data.get(len_at).ok_or("embed XMP: truncated JPEG")?,
            *data.get(len_at + 1).ok_or("embed XMP: truncated JPEG")?,
        ]) as usize;
        if len < 2 {
            return Err("embed XMP: malformed JPEG segment length".into());
        }
        let seg_end = len_at + len;
        let seg = data
            .get(len_at + 2..seg_end)
            .ok_or("embed XMP: truncated JPEG segment")?;
        if (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            if seen_sof {
                return Err("embed XMP: JPEG has duplicate frame headers".into());
            }
            seen_sof = true;
        }
        if marker == 0xDA && !seen_sof {
            return Err("embed XMP: JPEG scan before any frame".into());
        }
        validate_jpeg_coding_segment(marker, seg, "embed XMP")?;
        coding.observe(marker, seg, "embed XMP")?;
        // Kept EXIF must be a well-formed TIFF blob and the
        // kept ICC set one complete sequence (audit parity;
        // strip drops both instead).
        if (0x02..=0xBF).contains(&marker)
            || matches!(marker, 0xDE | 0xDF)
            || (0xF0..=0xFD).contains(&marker)
        {
            return Err(format!(
                "embed XMP: JPEG reserved marker FF{marker:02X} is not image data"
            ));
        }
        if marker == 0xE0 && seg.starts_with(b"JFIF\0") {
            jfif_count += 1;
            if jfif_count > 1 {
                return Err("embed XMP: JPEG has duplicate JFIF APP0 segments".into());
            }
        }
        if marker == 0xE1 && seg.starts_with(b"Exif\0\0") {
            exif_count += 1;
            if exif_count > 1 {
                return Err("embed XMP: JPEG has duplicate EXIF APP1 segments".into());
            }
            if crate::hostile::audit_exif_tiff(&seg[6..]).has_errors() {
                return Err("embed XMP: JPEG EXIF payload is not a well-formed TIFF blob".into());
            }
        }
        if marker == 0xE2 && seg.starts_with(b"ICC_PROFILE\0") {
            if seg.len() < 14 {
                return Err("embed XMP: JPEG ICC APP2 segment is truncated".into());
            }
            icc_chunks.push((seg[12], seg[13], seg[14..].to_vec()));
        }
        // Namespace-prefix APP1 without the terminating
        // NUL is the same old packet in noncanonical dress
        // (strip already removes it as XMP).
        let is_old_xmp = marker == 0xE1
            && (seg.starts_with(&NS[..NS.len() - 1])
                || seg.starts_with(&EXT_NS[..EXT_NS.len() - 1]));
        // Old XMP also hides in APP13 Photoshop IRB resource
        // 0x0424, under both the 3.0 and the legacy
        // Adobe_Photoshop2.5: headers; filter that
        // resource, keep the rest.
        let app13_filtered = if marker == 0xED {
            let irb = seg
                .strip_prefix(&b"Photoshop 3.0\0"[..])
                .or_else(|| seg.strip_prefix(&b"Adobe_Photoshop2.5:"[..]));
            irb.and_then(filter_irb_xmp)
        } else {
            None
        };
        if is_old_xmp {
            replaced = true;
        } else if let Some((filtered, was_xmp)) = app13_filtered {
            replaced = replaced || was_xmp;
            if !inserted && !(first_segment && marker == 0xE0) {
                out.extend_from_slice(&app1);
                inserted = true;
            }
            if let Some(irb) = filtered {
                let mut payload = b"Photoshop 3.0\0".to_vec();
                payload.extend_from_slice(&irb);
                out.extend_from_slice(&[0xFF, 0xED]);
                out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
                out.extend_from_slice(&payload);
            }
            if !inserted {
                out.extend_from_slice(&app1);
                inserted = true;
            }
        } else {
            // Insert after a leading JFIF APP0, else before
            // the first segment.
            if !inserted && !(first_segment && marker == 0xE0) {
                out.extend_from_slice(&app1);
                inserted = true;
            }
            out.extend_from_slice(&data[pos..seg_end]);
            if !inserted {
                out.extend_from_slice(&app1);
                inserted = true;
            }
        }
        first_segment = false;
        pos = seg_end;
        if marker == 0xDA {
            seen_sos = true;
            let mut i = pos;
            let end = loop {
                if i + 1 >= data.len() {
                    return Err("embed XMP: JPEG has no EOI (truncated)".into());
                }
                if data[i] == 0xFF {
                    match data[i + 1] {
                        0x00 | 0xD0..=0xD7 => i += 2,
                        0xFF => i += 1,
                        _ => break i,
                    }
                } else {
                    i += 1;
                }
            };
            coding.observe_entropy(&data[pos..end], "embed XMP")?;
            if end == pos {
                return Err("embed XMP: JPEG scan has no entropy data".into());
            }
            out.extend_from_slice(&data[pos..end]);
            pos = end;
        }
    }
    if !seen_sof || !seen_sos || !seen_eoi {
        return Err("embed XMP: JPEG has no complete frame/scan".into());
    }
    if !icc_chunks.is_empty() {
        let total = icc_chunks[0].1;
        let ok = total >= 1
            && icc_chunks.len() == total as usize
            && icc_chunks.iter().all(|c| c.1 == total && !c.2.is_empty())
            && (1..=total).all(|seq| icc_chunks.iter().filter(|c| c.0 == seq).count() == 1)
            && {
                // The assembled payload must be an exact
                // profile, not arbitrary bytes under an ICC
                // label (strip/colour reader parity).
                let mut assembled = Vec::new();
                for seq in 1..=total {
                    assembled.extend_from_slice(&icc_chunks.iter().find(|c| c.0 == seq).unwrap().2);
                }
                profile_exact(&assembled)
            };
        if !ok {
            return Err("embed XMP: JPEG ICC APP2 sequence does not form one complete set".into());
        }
    }
    coding.finish("embed XMP")?;
    let bytes_after = out.len();
    Ok((
        out,
        EmbedReport {
            format: "JPEG",
            replaced_existing: replaced,
            bytes_before: data.len(),
            bytes_after,
        },
    ))
}

fn png_crc32(kind: &[u8], data: &[u8]) -> u32 {
    // Table-driven via hostile::crc32: the bitwise copy
    // made a strip/embed CRC pass over a large IDAT ~8x
    // the walk (CPU amplification).
    let mut buf = Vec::with_capacity(kind.len() + data.len());
    buf.extend_from_slice(kind);
    buf.extend_from_slice(data);
    crate::hostile::crc32(&buf)
}

fn embed_png(data: &[u8], packet: &str) -> Result<(Vec<u8>, EmbedReport), String> {
    let mut chunk_data = b"XML:com.adobe.xmp\0".to_vec();
    chunk_data.extend([0, 0, 0, 0]); // compression flag/method, language, translated
    chunk_data.extend_from_slice(packet.as_bytes());
    let mut itxt = Vec::new();
    itxt.extend_from_slice(&(chunk_data.len() as u32).to_be_bytes());
    itxt.extend_from_slice(b"iTXt");
    itxt.extend_from_slice(&chunk_data);
    itxt.extend_from_slice(&png_crc32(b"iTXt", &chunk_data).to_be_bytes());

    let mut out = data[..8].to_vec();
    let mut replaced = false;
    let mut inserted = false;
    let mut pos = 8usize;
    let mut first = true;
    let mut seen_ihdr = false;
    let mut seen_singletons: Vec<[u8; 4]> = Vec::new();
    let mut seen_idat = false;
    let mut seen_idat_data = false;
    let mut prev_was_idat = false;
    let mut stream_check = PngStreamCheck::default();
    let mut apng_check = ApngCheck::default();
    // IHDR facts the fixed-size ancillary shapes check
    // against, mirroring strip_png.
    let (mut bit_depth, mut color_type) = (8u8, 2u8);
    let mut palette_entries: Option<usize> = None;
    let mut trns_bkgd_before_plte = false;
    loop {
        if pos + 8 > data.len() {
            return Err("embed XMP: truncated PNG".into());
        }
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let kind = &data[pos + 4..pos + 8];
        let end = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .filter(|&e| e <= data.len())
            .ok_or("embed XMP: truncated PNG chunk")?;
        if first && kind != b"IHDR" {
            return Err("embed XMP: PNG does not start with IHDR".into());
        }
        if !kind.iter().all(|b| b.is_ascii_alphabetic()) || kind[2].is_ascii_lowercase() {
            return Err("embed XMP: PNG chunk type is not valid".into());
        }
        first = false;
        let stored_crc = u32::from_be_bytes(data[end - 4..end].try_into().unwrap());
        if png_crc32(kind, &data[pos + 8..end - 4]) != stored_crc {
            return Err("embed XMP: PNG chunk CRC mismatch".into());
        }
        let body = &data[pos + 8..end - 4];
        apng_check.observe(
            kind,
            body,
            stream_check.ihdr.map(|(w, h, _, _, _)| (w, h)),
            "embed XMP",
        )?;
        // Embed must not certify containers strip refuses:
        // duplicate singleton chunks and split IDAT runs
        // produced output that re-strip rejected.
        if matches!(
            kind,
            b"gAMA"
                | b"cHRM"
                | b"sRGB"
                | b"pHYs"
                | b"bKGD"
                | b"hIST"
                | b"tRNS"
                | b"sBIT"
                | b"PLTE"
                | b"acTL"
                | b"iCCP"
                | b"cICP"
                | b"mDCv"
                | b"cLLI"
                | b"tIME"
                | b"eXIf"
                | b"oFFs"
                | b"pCAL"
                | b"sCAL"
                | b"sTER"
        ) {
            let key: [u8; 4] = kind.try_into().unwrap();
            if seen_singletons.contains(&key) {
                return Err(format!(
                    "embed XMP: PNG has duplicate {} chunk",
                    String::from_utf8_lossy(kind)
                ));
            }
            seen_singletons.push(key);
        }
        if kind == b"IDAT" && seen_idat && !prev_was_idat {
            return Err("embed XMP: PNG IDAT chunks are not consecutive".into());
        }
        prev_was_idat = kind == b"IDAT";
        if kind == b"IDAT" {
            // Any IDAT starts image data for ordering
            // (reader parity); nonempty is has-data.
            seen_idat = true;
            if len > 0 {
                seen_idat_data = true;
            }
        }
        // Kept-chunk shapes strip refuses/drops: embed
        // certifying them produced output re-strip
        // rejected (fat IEND/gAMA, iCCP+sRGB).
        let channels = match color_type {
            0 => 1,
            2 => 3,
            3 => 3,
            4 => 2,
            6 => 4,
            _ => 0,
        };
        let malformed_kept = match kind {
            b"IEND" => len != 0,
            b"PLTE" => {
                len == 0
                    || len % 3 != 0
                    || len > 768
                    || matches!(color_type, 0 | 4)
                    || (color_type == 3 && len / 3 > 1usize << bit_depth.min(8))
            }
            b"gAMA" | b"cHRM" | b"pHYs" | b"cICP" | b"mDCv" | b"tEXt" | b"zTXt" | b"iTXt"
            | b"iCCP" | b"sPLT" | b"oFFs" | b"gIFg" | b"gIFt" | b"gIFx" | b"pCAL" | b"sCAL"
            | b"cLLI" | b"tIME" | b"sTER" => !crate::hostile::png_ancillary_value_ok(kind, body),
            b"sRGB" => len != 1 || body[0] > 3,
            b"acTL" => len != 8,
            b"fcTL" => len != 26,
            b"fdAT" => len < 4,
            b"sBIT" => {
                len != channels
                    || body
                        .iter()
                        .any(|&v| v == 0 || v > if color_type == 3 { 8 } else { bit_depth })
            }
            b"bKGD" => {
                len != match color_type {
                    3 => 1,
                    0 | 4 => 2,
                    2 | 6 => 6,
                    _ => usize::MAX,
                } || (color_type == 3
                    && palette_entries
                        .is_some_and(|n| body.first().is_some_and(|&i| i as usize >= n)))
                    || (color_type != 3
                        && bit_depth < 16
                        && body.chunks_exact(2).any(|pair| {
                            u16::from_be_bytes([pair[0], pair[1]]) as u32 >= (1u32 << bit_depth)
                        }))
            }
            b"tRNS" => {
                (match color_type {
                    3 => len == 0 || palette_entries.is_none_or(|n| len > n),
                    0 => len != 2,
                    2 => len != 6,
                    _ => true,
                }) || (matches!(color_type, 0 | 2)
                    && bit_depth < 16
                    && body.chunks_exact(2).any(|pair| {
                        u16::from_be_bytes([pair[0], pair[1]]) as u32 >= (1u32 << bit_depth)
                    }))
            }
            b"hIST" => palette_entries.is_none_or(|n| len != n * 2),
            _ => false,
        };
        if kind == b"eXIf" && seen_idat {
            return Err("embed XMP: PNG eXIf chunk after IDAT".into());
        }
        if kind == b"eXIf" && crate::hostile::audit_exif_tiff(body).has_errors() {
            return Err("embed XMP: PNG eXIf chunk is not a well-formed TIFF blob".into());
        }
        if seen_idat && matches!(kind, b"sTER" | b"gIFg" | b"gIFt" | b"gIFx") {
            return Err(format!(
                "embed XMP: PNG {} chunk after IDAT",
                String::from_utf8_lossy(kind)
            ));
        }
        if kind == b"iCCP" && (palette_entries.is_some() || seen_idat) {
            return Err("embed XMP: PNG iCCP chunk after PLTE/IDAT".into());
        }
        // Colour chunks after PLTE are audit errors strip
        // drops; embed certified them verbatim (only iCCP
        // placement was checked).
        if palette_entries.is_some()
            && matches!(
                kind,
                b"gAMA" | b"cHRM" | b"sRGB" | b"sBIT" | b"cICP" | b"mDCv" | b"cLLI" | b"pCAL"
            )
        {
            return Err(format!(
                "embed XMP: PNG {} chunk after PLTE",
                String::from_utf8_lossy(kind)
            ));
        }
        if matches!(kind, b"tRNS" | b"bKGD") && palette_entries.is_none() {
            trns_bkgd_before_plte = true;
        }
        if kind == b"PLTE" && trns_bkgd_before_plte {
            return Err("embed XMP: PNG tRNS/bKGD appears before PLTE".into());
        }
        if malformed_kept {
            return Err(format!(
                "embed XMP: PNG {} chunk is malformed",
                String::from_utf8_lossy(kind)
            ));
        }
        if (kind == b"iCCP" && seen_singletons.contains(b"sRGB"))
            || (kind == b"sRGB" && seen_singletons.contains(b"iCCP"))
            || (kind == b"cICP"
                && (seen_singletons.contains(b"iCCP") || seen_singletons.contains(b"sRGB")))
            || (matches!(kind, b"iCCP" | b"sRGB") && seen_singletons.contains(b"cICP"))
        {
            return Err("embed XMP: PNG colour profile claim is ambiguous".into());
        }
        if kind[0].is_ascii_uppercase() && !matches!(kind, b"IHDR" | b"PLTE" | b"IDAT" | b"IEND") {
            return Err(format!(
                "embed XMP: PNG unknown critical chunk {}",
                String::from_utf8_lossy(kind)
            ));
        }
        if seen_idat
            && matches!(
                kind,
                b"gAMA"
                    | b"cHRM"
                    | b"sRGB"
                    | b"sBIT"
                    | b"bKGD"
                    | b"hIST"
                    | b"tRNS"
                    | b"PLTE"
                    | b"pHYs"
                    | b"iCCP"
                    | b"cICP"
                    | b"mDCv"
                    | b"cLLI"
                    | b"sPLT"
                    | b"oFFs"
                    | b"pCAL"
                    | b"sCAL"
            )
        {
            return Err(format!(
                "embed XMP: PNG {} chunk after IDAT",
                String::from_utf8_lossy(kind)
            ));
        }
        if kind == b"PLTE" {
            palette_entries = Some(len / 3);
            stream_check.palette_entries = palette_entries;
        }
        match kind {
            b"IHDR" => {
                if seen_ihdr || len != 13 {
                    return Err("embed XMP: PNG has duplicate/malformed IHDR".into());
                }
                if body[10] != 0 || body[11] != 0 || body[12] > 1 {
                    return Err(
                        "embed XMP: PNG IHDR compression/filter/interlace method is invalid".into(),
                    );
                }
                seen_ihdr = true;
                bit_depth = body[8];
                color_type = body[9];
                stream_check.ihdr = Some((
                    u32::from_be_bytes(body[0..4].try_into().unwrap()),
                    u32::from_be_bytes(body[4..8].try_into().unwrap()),
                    body[8],
                    body[9],
                    body[12],
                ));
            }
            b"fcTL" if len == 26 => {
                stream_check.finish(data, "embed XMP")?;
                stream_check.frame = Some((
                    u32::from_be_bytes(body[4..8].try_into().unwrap()),
                    u32::from_be_bytes(body[8..12].try_into().unwrap()),
                ));
            }
            b"IDAT" => {
                if stream_check.stream_is_fdat == Some(true) {
                    stream_check.finish(data, "embed XMP")?;
                }
                stream_check.stream_is_fdat = Some(false);
                if len > 0 {
                    stream_check.ranges.push((pos + 8, end - 4));
                }
            }
            b"fdAT" if len >= 4 => {
                if stream_check.stream_is_fdat == Some(false) {
                    stream_check.finish(data, "embed XMP")?;
                }
                stream_check.stream_is_fdat = Some(true);
                if len > 4 {
                    stream_check.ranges.push((pos + 12, end - 4));
                }
            }
            _ => {}
        }
        // Old XMP in any text chunk form, not only iTXt.
        let is_old_xmp =
            matches!(kind, b"iTXt" | b"tEXt" | b"zTXt") && body.starts_with(b"XML:com.adobe.xmp\0");
        if is_old_xmp {
            replaced = true;
        } else {
            // Before the first IDAT of any length: inserting
            // before the first non-empty one split the IDAT
            // run around an empty IDAT.
            if kind == b"IDAT" && !inserted {
                out.extend_from_slice(&itxt);
                inserted = true;
            }
            out.extend_from_slice(&data[pos..end]);
        }
        pos = end;
        if kind == b"IEND" {
            apng_check.finish("embed XMP")?;
            stream_check.finish(data, "embed XMP")?;
            if pos < data.len() {
                return Err("embed XMP: trailing data after PNG IEND".into());
            }
            break;
        }
    }
    if color_type == 3 && palette_entries.is_none() {
        return Err("embed XMP: PNG palette image has no PLTE".into());
    }
    if !inserted || !seen_idat_data {
        return Err("embed XMP: PNG has no IDAT (not an image)".into());
    }
    let bytes_after = out.len();
    Ok((
        out,
        EmbedReport {
            format: "PNG",
            replaced_existing: replaced,
            bytes_before: data.len(),
            bytes_after,
        },
    ))
}

fn embed_webp(data: &[u8], packet: &str) -> Result<(Vec<u8>, EmbedReport), String> {
    let mut chunks: Vec<u8> = Vec::new();
    let mut replaced = false;
    let mut has_vp8x = false;
    let mut seen_image = false;
    let riff_len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    let end_limit = if riff_len == 0 {
        data.len()
    } else {
        8usize.saturating_add(riff_len).min(data.len())
    };
    let mut pos = 12usize;
    let mut seen_singletons: Vec<[u8; 4]> = Vec::new();
    let mut seen_anim = false;
    let mut seen_anmf = false;
    let mut seen_still = false;
    let mut canvas: Option<(u64, u64)> = None;
    let mut metadata_after_anmf = false;
    while pos + 8 <= end_limit {
        let kind = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let padded = len + (len & 1);
        let end = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(padded))
            .filter(|&e| e <= end_limit)
            .ok_or("embed XMP: truncated WebP chunk")?;
        // Duplicate singleton/image chunks (and mixed
        // VP8+VP8L) are containers strip refuses; embed
        // certifying them produced disagreeing output.
        if matches!(
            kind,
            b"VP8 " | b"VP8L" | b"ALPH" | b"ANIM" | b"ICCP" | b"EXIF"
        ) {
            let key: [u8; 4] = kind.try_into().unwrap();
            if seen_singletons.contains(&key)
                || (matches!(kind, b"VP8 " | b"VP8L")
                    && seen_singletons
                        .iter()
                        .any(|k| matches!(k, b"VP8 " | b"VP8L") && k != kind))
            {
                return Err(format!(
                    "embed XMP: WebP has duplicate/mixed {} chunk",
                    String::from_utf8_lossy(kind)
                ));
            }
            seen_singletons.push(key);
        }
        if kind == b"EXIF" && !seen_image {
            // Spec order is after the image chunk; embed
            // keeping it early certified a container audit
            // refuses (strip drops it instead).
            return Err("embed XMP: WebP EXIF chunk before the image chunk".into());
        }
        if matches!(kind, b"EXIF" | b"XMP ") && seen_anmf {
            metadata_after_anmf = true;
        }
        if kind == b"ANMF" && metadata_after_anmf {
            return Err("embed XMP: WebP EXIF/XMP chunk between ANMF frames".into());
        }
        if kind == b"ANIM" && seen_anmf {
            return Err("embed XMP: WebP ANIM chunk after ANMF".into());
        }
        if kind == b"ANIM" {
            seen_anim = true;
        }
        if kind == b"ANMF" {
            seen_anmf = true;
        }
        if kind == b"ICCP" && (seen_image || seen_anim || seen_anmf) {
            return Err("embed XMP: WebP ICCP chunk after image/animation".into());
        }
        if kind == b"EXIF"
            && crate::hostile::audit_exif_tiff(&data[pos + 8..pos + 8 + len]).has_errors()
        {
            return Err("embed XMP: WebP EXIF chunk is not a well-formed TIFF blob".into());
        }
        if kind == b"ICCP" && !profile_exact(&data[pos + 8..pos + 8 + len]) {
            return Err("embed XMP: WebP ICCP chunk is not an exact ICC profile".into());
        }
        if matches!(kind, b"VP8 " | b"VP8L") {
            if !webp_image_chunk_ok(kind, &data[pos + 8..pos + 8 + len]) {
                return Err(
                    "embed XMP: WebP image chunk header is unreadable/over the pixel cap".into(),
                );
            }
            seen_image = true;
            seen_still = true;
        }
        if kind == b"ANIM" && len != 6 {
            // Strip refuses this; embed kept it verbatim.
            return Err("embed XMP: WebP ANIM chunk is not 6 bytes".into());
        }
        if kind == b"ALPH"
            && (!crate::hostile::webp_alph_ok(&data[pos + 8..pos + 8 + len])
                || seen_image
                || seen_singletons.iter().any(|k| k == b"VP8L"))
        {
            return Err("embed XMP: WebP ALPH chunk is malformed/misplaced".into());
        }
        if kind == b"VP8L" && seen_singletons.iter().any(|k| k == b"ALPH") {
            return Err("embed XMP: WebP ALPH chunk beside VP8L".into());
        }
        if kind == b"XMP " {
            replaced = true;
        } else if kind == b"VP8X" {
            // A VP8X that is short, duplicated, or not first
            // produces output our own XMP reader rejects;
            // refuse instead of reporting a false embed.
            if len != 10 || has_vp8x || pos != 12 {
                return Err("embed XMP: WebP VP8X chunk is malformed".into());
            }
            canvas = webp_canvas(&data[pos + 8..pos + 8 + len]);
            if canvas.is_none() {
                return Err("embed XMP: WebP VP8X canvas is over the pixel cap".into());
            }
            has_vp8x = true;
            let mut chunk = webp_copy_chunk(data, pos, end, kind, len);
            chunk[8] |= 0b0000_0100; // XMP feature flag
            chunks.extend_from_slice(&chunk);
        } else if kind == b"ANMF" {
            // Old XMP hides in ANMF subchunks too (strip
            // scrubbed them; embed copied ANMF verbatim).
            if len < 16 {
                return Err("embed XMP: WebP ANMF chunk is truncated".into());
            }
            let mut frame = data[pos + 8..pos + 8 + 16].to_vec();
            frame[15] &= 0x03; // dispose/blend only
            let (fx, fy, fw, fh) = webp_frame_rect(&frame);
            if canvas.is_some_and(|(cw, ch)| fx + fw > cw || fy + fh > ch) {
                return Err("embed XMP: WebP ANMF frame escapes the canvas".into());
            }
            let mut frame_has_image = false;
            let mut frame_alphs = 0usize;
            let mut sub = pos + 8 + 16;
            let stop = pos + 8 + len;
            while sub < stop {
                if sub + 8 > stop {
                    return Err("embed XMP: WebP ANMF subchunk is truncated".into());
                }
                let sub_kind = &data[sub..sub + 4];
                let sub_len =
                    u32::from_le_bytes(data[sub + 4..sub + 8].try_into().unwrap()) as usize;
                let sub_end = sub
                    .checked_add(8)
                    .and_then(|v| v.checked_add(sub_len + (sub_len & 1)))
                    .filter(|&e| e <= stop)
                    .ok_or("embed XMP: WebP ANMF subchunk is truncated")?;
                if sub_kind == b"XMP " {
                    replaced = true;
                } else if matches!(sub_kind, b"VP8 " | b"VP8L" | b"ALPH") {
                    if matches!(sub_kind, b"VP8 " | b"VP8L") {
                        if frame_has_image {
                            return Err(
                                "embed XMP: WebP ANMF frame has duplicate image subchunks".into()
                            );
                        }
                        let sub_kind4: [u8; 4] = sub_kind.try_into().unwrap();
                        if crate::hostile::webp_image_dims(
                            &sub_kind4,
                            &data[sub + 8..sub + 8 + sub_len],
                        ) != Some((fw, fh))
                        {
                            return Err("embed XMP: WebP ANMF image header does not match the frame rectangle".into());
                        }
                        frame_has_image = true;
                    } else {
                        frame_alphs += 1;
                        if frame_alphs > 1 || frame_has_image {
                            return Err(
                                "embed XMP: WebP ANMF frame alpha subchunk is misplaced".into()
                            );
                        }
                    }
                    frame.extend_from_slice(&data[sub..sub_end]);
                    if sub_len % 2 == 1 {
                        if let Some(pad) = frame.last_mut() {
                            *pad = 0;
                        }
                    }
                }
                // EXIF/unknown ANMF subchunks are dropped,
                // as strip drops them: keeping nested EXIF
                // leaked GPS through a tagged copy.
                sub = sub_end;
            }
            if !frame_has_image {
                return Err("embed XMP: WebP ANMF frame has no image subchunk".into());
            }
            seen_image = true;
            chunks.extend_from_slice(b"ANMF");
            chunks.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            chunks.extend_from_slice(&frame);
            if frame.len() % 2 == 1 {
                chunks.push(0);
            }
        } else {
            chunks.extend_from_slice(&webp_copy_chunk(data, pos, end, kind, len));
        }
        pos = end;
    }
    if pos < end_limit {
        // Partial trailing chunk inside the RIFF bounds
        // was silently dropped.
        return Err("embed XMP: WebP has a partial trailing chunk".into());
    }
    if end_limit < data.len() {
        return Err("embed XMP: trailing data past WebP RIFF size".into());
    }
    if riff_len != 0 && 8usize.saturating_add(riff_len) > data.len() {
        return Err("embed XMP: WebP RIFF size exceeds the file".into());
    }
    if seen_anim != seen_anmf {
        return Err("embed XMP: WebP ANIM/ANMF chunks do not pair".into());
    }
    if seen_still && seen_anim {
        return Err("embed XMP: WebP has both a still image and animation".into());
    }
    if !seen_image {
        return Err("embed XMP: WebP has no image chunk".into());
    }
    if !has_vp8x && seen_singletons.iter().any(|k| k == b"ALPH") {
        return Err("embed XMP: WebP ALPH chunk without VP8X".into());
    }
    if !has_vp8x {
        // Promote simple -> extended: synthesize VP8X from the
        // first chunk's bitstream header. `chunks` currently
        // holds every original chunk verbatim (XMP excluded,
        // which a simple file cannot validly carry anyway).
        let (width, height, alpha) = webp_simple_canvas(&chunks)
            .ok_or("embed XMP: WebP has no VP8X and its VP8/VP8L header is unreadable")?;
        // Promotion flags must describe every chunk being
        // copied: EXIF/ICCP present with flags clear made
        // output our own readers reject.
        let mut flags = 0b0000_0100 | if alpha { 0b0001_0000 } else { 0 };
        let mut scan = 0usize;
        while scan + 8 <= chunks.len() {
            let kind = &chunks[scan..scan + 4];
            let len = u32::from_le_bytes(chunks[scan + 4..scan + 8].try_into().unwrap()) as usize;
            match kind {
                b"ICCP" => flags |= 0b0010_0000,
                b"EXIF" => flags |= 0b0000_1000,
                b"ALPH" => flags |= 0b0001_0000,
                b"ANIM" | b"ANMF" => flags |= 0b0000_0010,
                _ => {}
            }
            scan += 8 + len + (len & 1);
        }
        let mut vp8x = Vec::with_capacity(18);
        vp8x.extend_from_slice(b"VP8X");
        vp8x.extend_from_slice(&10u32.to_le_bytes());
        vp8x.push(flags);
        vp8x.extend_from_slice(&[0, 0, 0]);
        vp8x.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
        vp8x.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
        vp8x.extend_from_slice(&chunks);
        chunks = vp8x;
    }
    chunks.extend_from_slice(b"XMP ");
    chunks.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    chunks.extend_from_slice(packet.as_bytes());
    if packet.len() % 2 == 1 {
        chunks.push(0);
    }
    // Flags must describe the final chunk stream, not the
    // input header: an EXIF chunk whose flag was clear stayed
    // hidden from flag-checking readers, and flags claiming
    // absent ICC/animation chunks survived the embed.
    if chunks.len() >= 18 && &chunks[0..4] == b"VP8X" {
        chunks[8] = webp_vp8x_flags(&chunks);
    }
    let mut out = Vec::with_capacity(12 + chunks.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&chunks);
    let bytes_after = out.len();
    Ok((
        out,
        EmbedReport {
            format: "WebP",
            replaced_existing: replaced,
            bytes_before: data.len(),
            bytes_after,
        },
    ))
}

/// Canvas size (+ alpha use) from a simple WebP's first chunk
/// payload: VP8 lossy keyframe header (frame tag, start code,
/// 14-bit dimensions) or VP8L header (signature, 14-bit
/// dimensions-minus-one, alpha flag, version). `chunks` is the
/// chunk stream starting at the first chunk header.
fn webp_simple_canvas(chunks: &[u8]) -> Option<(u32, u32, bool)> {
    let kind = chunks.get(0..4)?;
    let len = u32::from_le_bytes(chunks.get(4..8)?.try_into().ok()?) as usize;
    let body = chunks.get(8..8usize.checked_add(len)?)?;
    match kind {
        b"VP8 " => {
            // Keyframe only: frame-type bit clear, start code
            // 9D 01 2A, then scale/dimension pairs.
            if body.len() < 10 || body[0] & 1 != 0 || body[3..6] != [0x9d, 0x01, 0x2a] {
                return None;
            }
            let w = u16::from_le_bytes(body[6..8].try_into().ok()?) & 0x3fff;
            let h = u16::from_le_bytes(body[8..10].try_into().ok()?) & 0x3fff;
            (w > 0 && h > 0).then_some((w as u32, h as u32, false))
        }
        b"VP8L" => {
            if body.len() < 5 || body[0] != 0x2f {
                return None;
            }
            let bits = u32::from_le_bytes(body[1..5].try_into().ok()?);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            let alpha = bits >> 28 & 1 != 0;
            let version = bits >> 29;
            (version == 0).then_some((w, h, alpha))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKET: &str = r#"<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:Rating="4" xmp:Label="Green">
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Dusk &amp; Coast</rdf:li></rdf:Alt></dc:title>
   <dc:description><rdf:Alt><rdf:li xml:lang="x-default">Shot on the pier &#8212; evening</rdf:li></rdf:Alt></dc:description>
   <dc:subject><rdf:Bag><rdf:li>coast</rdf:li><rdf:li>dusk</rdf:li><rdf:li>coast</rdf:li></rdf:Bag></dc:subject>
   <dc:creator><rdf:Seq><rdf:li>Tejaswi</rdf:li></rdf:Seq></dc:creator>
   <xmp:CreateDate>2026-12-15T16:29:22</xmp:CreateDate>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>"#;

    #[test]
    fn parses_lightroom_style_packet() {
        let m = parse_xmp(PACKET);
        assert_eq!(m.title.as_deref(), Some("Dusk & Coast"));
        assert_eq!(
            m.description.as_deref(),
            Some("Shot on the pier \u{2014} evening")
        );
        assert_eq!(m.keywords, vec!["coast", "dusk"]);
        assert_eq!(m.creator.as_deref(), Some("Tejaswi"));
        assert_eq!(m.rating, Some(4));
        assert_eq!(m.label.as_deref(), Some("Green"));
        assert_eq!(m.create_date.as_deref(), Some("2026-12-15T16:29:22"));
        let fields = m.fields();
        assert!(fields
            .iter()
            .any(|(l, v)| l == "Title" && v == "Dusk & Coast"));
        assert!(fields
            .iter()
            .any(|(l, v)| l == "XMP rating" && v == "4 / 5"));
    }

    #[test]
    fn element_form_and_rejected_rating() {
        let m = parse_xmp("<xmp:Rating>-1</xmp:Rating><dc:title>Plain</dc:title>");
        assert_eq!(m.rating, Some(-1));
        assert_eq!(m.title.as_deref(), Some("Plain"));
        assert!(m.fields().iter().any(|(_, v)| v == "Rejected"));
        // Out-of-range rating is dropped, not clamped into a lie.
        assert_eq!(parse_xmp(r#"xmp:Rating="9""#).rating, None);
        assert!(parse_xmp("not xml at all").is_empty());
        assert!(parse_xmp("").is_empty());
    }

    #[test]
    fn extracts_from_jpeg_png_webp() {
        // JPEG APP1.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let payload = [
            b"http://ns.adobe.com/xap/1.0/\0".as_slice(),
            PACKET.as_bytes(),
        ]
        .concat();
        jpeg.extend(((payload.len() + 2) as u16).to_be_bytes());
        jpeg.extend(&payload);
        jpeg.extend([
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        assert_eq!(xmp_metadata(&jpeg).title.as_deref(), Some("Dusk & Coast"));

        // PNG iTXt (uncompressed).
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut chunk = b"XML:com.adobe.xmp\0".to_vec();
        chunk.extend([0, 0]); // compression flag/method
        chunk.push(0); // language
        chunk.push(0); // translated
        chunk.extend(PACKET.as_bytes());
        let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        png.extend((ihdr.len() as u32).to_be_bytes());
        png.extend(b"IHDR");
        png.extend(ihdr);
        png.extend(png_crc32(b"IHDR", &ihdr).to_be_bytes());
        png.extend((chunk.len() as u32).to_be_bytes());
        png.extend(b"iTXt");
        png.extend(&chunk);
        png.extend(png_crc32(b"iTXt", &chunk).to_be_bytes());
        let idat: [u8; 15] = [0x78, 0x01, 0x01, 4, 0, 0xFB, 0xFF, 0, 0, 0, 0, 0, 4, 0, 1];
        png.extend((idat.len() as u32).to_be_bytes());
        png.extend(b"IDAT");
        png.extend(idat);
        png.extend(png_crc32(b"IDAT", &idat).to_be_bytes());
        png.extend(0u32.to_be_bytes());
        png.extend(b"IEND");
        png.extend(png_crc32(b"IEND", &[]).to_be_bytes());
        assert_eq!(xmp_metadata(&png).rating, Some(4));

        // WebP XMP chunk in extended form (VP8X flag set;
        // odd length exercises padding).
        let mut chunks = Vec::new();
        chunks.extend(b"VP8X");
        chunks.extend(10u32.to_le_bytes());
        chunks.extend([0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        chunks.extend(b"VP8 ");
        chunks.extend(11u32.to_le_bytes());
        chunks.extend([0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0]);
        chunks.push(0);
        chunks.extend(b"XMP ");
        chunks.extend((PACKET.len() as u32).to_le_bytes());
        chunks.extend(PACKET.as_bytes());
        if PACKET.len() % 2 == 1 {
            chunks.push(0);
        }
        let mut webp = b"RIFF".to_vec();
        webp.extend(((4 + chunks.len()) as u32).to_le_bytes());
        webp.extend(b"WEBP");
        webp.extend(chunks);
        assert_eq!(xmp_metadata(&webp).keywords.len(), 2);

        assert!(xmp_metadata(b"plain bytes").is_empty());
        assert!(xmp_metadata(&[0xFF, 0xD8, 0xFF, 0xD9]).is_empty());
    }

    #[test]
    fn compressed_itxt_and_tiff_xmp_iptc_read() {
        // Compressed iTXt: zlib stored-block stream of PACKET.
        fn zlib_stored(raw: &[u8]) -> Vec<u8> {
            let mut out = vec![0x78, 0x01, 0x01];
            out.extend((raw.len() as u16).to_le_bytes());
            out.extend((!(raw.len() as u16)).to_le_bytes());
            out.extend(raw);
            let (mut a, mut b) = (1u32, 0u32);
            for &x in raw {
                a = (a + x as u32) % 65521;
                b = (b + a) % 65521;
            }
            out.extend(((b << 16) | a).to_be_bytes());
            out
        }
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut chunk = b"XML:com.adobe.xmp\0".to_vec();
        chunk.extend([1, 0, 0, 0]); // compressed, method 0, lang, translated
        chunk.extend(zlib_stored(PACKET.as_bytes()));
        let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        png.extend((ihdr.len() as u32).to_be_bytes());
        png.extend(b"IHDR");
        png.extend(ihdr);
        png.extend(png_crc32(b"IHDR", &ihdr).to_be_bytes());
        png.extend((chunk.len() as u32).to_be_bytes());
        png.extend(b"iTXt");
        png.extend(&chunk);
        png.extend(png_crc32(b"iTXt", &chunk).to_be_bytes());
        let idat: [u8; 15] = [0x78, 0x01, 0x01, 4, 0, 0xFB, 0xFF, 0, 0, 0, 0, 0, 4, 0, 1];
        png.extend((idat.len() as u32).to_be_bytes());
        png.extend(b"IDAT");
        png.extend(idat);
        png.extend(png_crc32(b"IDAT", &idat).to_be_bytes());
        png.extend(0u32.to_be_bytes());
        png.extend(b"IEND");
        png.extend(png_crc32(b"IEND", &[]).to_be_bytes());
        assert_eq!(xmp_metadata(&png).title.as_deref(), Some("Dusk & Coast"));
        // Corrupt compressed payload degrades to empty, no panic.
        let mut bad = png.clone();
        let at = bad.windows(4).position(|w| w == b"iTXt").unwrap() + 30;
        bad[at] ^= 0xff;
        let _ = xmp_metadata(&bad);

        // Classic TIFF: tag 700 XMP + tag 33723 IIM.
        let iim: &[u8] = b"\x1c\x02\x69\x00\x08Headline\x1c\x02\x19\x00\x05coast";
        let build = |big: bool| -> Vec<u8> {
            // Layout: header, IFD (6 entries incl. image
            // geometry/strips), XMP payload, IIM.
            let (hdr, entry) = if big { (16usize, 20usize) } else { (8, 12) };
            let ifd_len = if big {
                8 + 6 * entry + 8
            } else {
                2 + 6 * entry + 4
            };
            let xmp_at = hdr + ifd_len;
            let iim_at = xmp_at + PACKET.len() + (PACKET.len() & 1);
            let mut out = Vec::new();
            if big {
                out.extend(b"II+\0");
                out.extend(8u16.to_le_bytes());
                out.extend(0u16.to_le_bytes());
                out.extend(16u64.to_le_bytes());
                out.extend(6u64.to_le_bytes());
                // XMP is BYTE; IPTC-NAA (33723) is LONG, count in 4-byte units.
                for (tag, ty, n, at) in [
                    (256u16, 4u16, 1usize, 1usize),
                    (257, 4, 1, 1),
                    (273, 4, 1, iim_at),
                    (279, 4, 1, 1),
                    (700, 1, PACKET.len(), xmp_at),
                    (33723, 4, iim.len().div_ceil(4), iim_at),
                ] {
                    out.extend(tag.to_le_bytes());
                    out.extend(ty.to_le_bytes());
                    out.extend((n as u64).to_le_bytes());
                    out.extend((at as u64).to_le_bytes());
                }
                out.extend(0u64.to_le_bytes());
            } else {
                out.extend(b"II*\0");
                out.extend(8u32.to_le_bytes());
                out.extend(6u16.to_le_bytes());
                for (tag, ty, n, at) in [
                    (256u16, 4u16, 1usize, 1usize),
                    (257, 4, 1, 1),
                    (273, 4, 1, iim_at),
                    (279, 4, 1, 1),
                    (700, 1, PACKET.len(), xmp_at),
                    (33723, 4, iim.len().div_ceil(4), iim_at),
                ] {
                    out.extend(tag.to_le_bytes());
                    out.extend(ty.to_le_bytes());
                    out.extend((n as u32).to_le_bytes());
                    out.extend((at as u32).to_le_bytes());
                }
                out.extend(0u32.to_le_bytes());
            }
            out.extend(PACKET.as_bytes());
            if PACKET.len() & 1 == 1 {
                out.push(0);
            }
            out.extend(iim);
            out.resize(out.len() + (4 - iim.len() % 4) % 4, 0); // LONG padding
            out
        };
        for big in [false, true] {
            let tiff = build(big);
            assert_eq!(xmp_metadata(&tiff).rating, Some(4), "big={big}");
            let iptc = iptc_metadata(&tiff);
            assert_eq!(iptc.headline.as_deref(), Some("Headline"), "big={big}");
            assert_eq!(iptc.keywords, vec!["coast"], "big={big}");
        }
    }

    #[test]
    fn cap_straddling_multibyte_char_does_not_panic() {
        // A 3-byte char straddling the 1 MiB cap (Leap-2 review).
        let mut xml = "x".repeat(MAX_XMP_BYTES - 1);
        xml.push('\u{20ac}');
        xml.push_str("<xmp:Rating>5</xmp:Rating>");
        let _ = parse_xmp(&xml); // must not panic
    }

    #[test]
    fn hostile_packets_are_bounded() {
        let long_title = format!("<dc:title>{}</dc:title>", "x".repeat(10_000));
        let m = parse_xmp(&long_title);
        // Proof24: over-cap fields void rather than
        // truncate (truncation manufactured agreement).
        assert_eq!(m.title, None);
        let many = format!(
            "<dc:subject>{}</dc:subject>",
            (0..500)
                .map(|i| format!("<rdf:li>k{i}</rdf:li>"))
                .collect::<String>()
        );
        assert_eq!(parse_xmp(&many).keywords.len(), MAX_KEYWORDS);
        // Unterminated markup yields nothing, never panics.
        assert!(parse_xmp("<dc:title><rdf:li>oops").title.is_none());
    }
    fn iim_record(dataset: u8, value: &str) -> Vec<u8> {
        let mut out = vec![0x1C, 2, dataset];
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value.as_bytes());
        out
    }

    #[test]
    fn iptc_from_photoshop_irb_and_raw_iim() {
        let mut iim = Vec::new();
        iim.extend(iim_record(105, "Harbour at dawn"));
        iim.extend(iim_record(25, "harbour"));
        iim.extend(iim_record(25, "dawn"));
        iim.extend(iim_record(80, "A. Photographer"));
        iim.extend(iim_record(55, "20261218"));
        iim.extend(iim_record(120, "Boats in the harbour."));
        let raw = iptc_metadata(&iim);
        assert_eq!(raw.headline.as_deref(), Some("Harbour at dawn"));
        assert_eq!(raw.keywords, vec!["harbour", "dawn"]);
        assert_eq!(raw.date_created.as_deref(), Some("2026-12-18"));
        // Wrap in JPEG APP13 Photoshop IRB resource 0x0404.
        let mut irb = b"8BIM".to_vec();
        irb.extend_from_slice(&0x0404u16.to_be_bytes());
        irb.extend_from_slice(&[0, 0]); // empty Pascal name + pad
        irb.extend_from_slice(&(iim.len() as u32).to_be_bytes());
        irb.extend_from_slice(&iim);
        if iim.len() % 2 == 1 {
            irb.push(0);
        }
        let mut seg = b"Photoshop 3.0\0".to_vec();
        seg.extend_from_slice(&irb);
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xED];
        jpeg.extend_from_slice(&((seg.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(&seg);
        jpeg.extend_from_slice(&[
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        assert_eq!(iptc_metadata(&jpeg), raw);
        assert!(iptc_metadata(b"not an image").is_empty());
    }

    #[test]
    fn strip_metadata_jpeg_png_webp() {
        // JPEG: EXIF APP1 + comment removed, JFIF + scan kept.
        let mut jpeg = vec![0xFF, 0xD8];
        let seg = |marker: u8, body: &[u8]| {
            let mut v = vec![0xFF, marker];
            v.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
            v.extend_from_slice(body);
            v
        };
        jpeg.extend(seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"));
        jpeg.extend(seg(0xE1, b"Exif\0\0gps-data-here"));
        jpeg.extend(seg(0xFE, b"a comment"));
        jpeg.extend(seg(0xDB, &{
            let mut b = vec![0u8];
            b.extend([16u8; 64]);
            b
        }));
        jpeg.extend(seg(0xC4, &{
            let mut b = vec![0u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        jpeg.extend(seg(0xC4, &{
            let mut b = vec![0x10u8, 1];
            b.extend([0u8; 15]);
            b.push(0);
            b
        }));
        jpeg.extend(seg(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0])); // SOF0
        jpeg.extend(seg(0xDA, &[1, 1, 0, 0, 63, 0]));
        jpeg.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        let (clean, report) = strip_metadata(&jpeg, false).unwrap();
        assert_eq!(report.removed, vec!["EXIF", "comment"]);
        assert!(!clean.windows(3).any(|w| w == b"gps"));
        assert!(clean.windows(4).any(|w| w == b"JFIF"));
        assert!(clean.ends_with(&[0x11, 0x22, 0xFF, 0xD9]));
        // PNG: tEXt/eXIf removed, IHDR/IDAT/IEND kept.
        let chunk = |kind: &[u8; 4], body: &[u8]| {
            let mut v = (body.len() as u32).to_be_bytes().to_vec();
            v.extend_from_slice(kind);
            v.extend_from_slice(body);
            v.extend_from_slice(&png_crc32(kind, body).to_be_bytes());
            v
        };
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        png.extend(chunk(b"tEXt", b"Author\0Someone"));
        png.extend(chunk(b"eXIf", b"II*\0"));
        png.extend(chunk(
            b"IDAT",
            &[0x78, 0x01, 1, 4, 0, 0xFB, 0xFF, 0, 255, 0, 0, 3, 1, 1, 0],
        ));
        png.extend(chunk(b"IEND", &[]));
        let (clean, report) = strip_metadata(&png, false).unwrap();
        assert_eq!(report.removed, vec!["text/XMP", "EXIF"]);
        assert!(!clean.windows(6).any(|w| w == b"Someone"));
        // WebP: EXIF/XMP removed, RIFF size fixed, VP8X flags cleared.
        let wchunk = |kind: &[u8; 4], body: &[u8]| {
            let mut v = kind.to_vec();
            v.extend_from_slice(&(body.len() as u32).to_le_bytes());
            v.extend_from_slice(body);
            if body.len() % 2 == 1 {
                v.push(0);
            }
            v
        };
        let mut body = b"WEBP".to_vec();
        body.extend(wchunk(b"VP8X", &[0x2C, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        body.extend(wchunk(b"EXIF", b"II*\0gps"));
        body.extend(wchunk(b"XMP ", b"<x/>"));
        body.extend(wchunk(b"VP8 ", &[0x30, 0, 0, 0x9D, 1, 0x2A, 1, 0, 1, 0, 0]));
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&(body.len() as u32).to_le_bytes());
        webp.extend_from_slice(&body);
        let (clean, report) = strip_metadata(&webp, false).unwrap();
        assert_eq!(report.removed, vec!["EXIF", "XMP"]);
        assert_eq!(clean[20] & 0x0C, 0, "EXIF/XMP flags cleared");
        let riff_len = u32::from_le_bytes(clean[4..8].try_into().unwrap()) as usize;
        assert_eq!(riff_len + 8, clean.len());
        assert!(strip_metadata(b"GIF89a....", false).is_err());
    }
    #[test]
    fn embed_xmp_roundtrips_jpeg_png_webp() {
        let meta = XmpMetadata {
            title: Some("Dusk & <Coast>".into()),
            description: Some("Shot on the pier".into()),
            creator: Some("Roshan".into()),
            rights: None,
            keywords: vec!["coast".into(), "dusk".into()],
            rating: Some(5),
            label: Some("Green".into()),
            create_date: Some("2026-12-18T22:00:00".into()),
        };
        // JPEG with JFIF APP0 + EXIF APP1 preserved.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 16];
        jpeg.extend(b"JFIF\0");
        jpeg.extend([1, 1, 0, 0, 1, 0, 1, 0, 0]); // v1.1, no thumbnail
        jpeg.extend([0xFF, 0xE1, 0, 22]);
        jpeg.extend(b"Exif\0\0");
        jpeg.extend(b"II*\0\x08\0\0\0\0\0\0\0\0\0");
        jpeg.extend([0xFF, 0xDB, 0, 67, 0]);
        jpeg.extend([16u8; 64]);
        jpeg.extend([0xFF, 0xC4, 0, 20, 0, 1]);
        jpeg.extend([0u8; 16]);
        jpeg.extend([0xFF, 0xC4, 0, 20, 0x10, 1]);
        jpeg.extend([0u8; 16]);
        jpeg.extend([0xFF, 0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0]); // SOF0
        jpeg.extend([0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0x3F, 0, 0x11, 0xFF, 0xD9]);
        let (out, report) = embed_xmp(&jpeg, &meta).unwrap();
        assert_eq!(report.format, "JPEG");
        assert!(!report.replaced_existing);
        assert!(out.windows(4).any(|w| w == b"Exif"), "EXIF preserved");
        let read = xmp_metadata(&out);
        assert_eq!(read.title.as_deref(), Some("Dusk & <Coast>"));
        assert_eq!(read.keywords, vec!["coast", "dusk"]);
        assert_eq!(read.rating, Some(5));
        // Re-embed replaces, does not duplicate.
        let meta2 = XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        let (out2, report2) = embed_xmp(&out, &meta2).unwrap();
        assert!(report2.replaced_existing);
        assert_eq!(xmp_metadata(&out2).title.as_deref(), Some("New"));
        assert_eq!(xmp_metadata(&out2).rating, None);

        // PNG: iTXt inserted before IDAT with a real CRC.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut chunk = |kind: &[u8; 4], body: &[u8]| {
            png.extend((body.len() as u32).to_be_bytes());
            png.extend(kind);
            png.extend(body);
            png.extend(png_crc32(kind, body).to_be_bytes());
        };
        chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        chunk(
            b"IDAT",
            &[0x78, 0x01, 1, 4, 0, 0xFB, 0xFF, 0, 255, 0, 0, 3, 1, 1, 0],
        );
        chunk(b"IEND", &[]);
        let (out, report) = embed_xmp(&png, &meta).unwrap();
        assert_eq!(report.format, "PNG");
        assert_eq!(xmp_metadata(&out).creator.as_deref(), Some("Roshan"));
        let itxt_at = out.windows(4).position(|w| w == b"iTXt").unwrap();
        let idat_at = out.windows(4).position(|w| w == b"IDAT").unwrap();
        assert!(itxt_at < idat_at);

        // WebP extended: VP8X flag set, XMP appended.
        let mut webp = b"RIFF".to_vec();
        webp.extend([0; 4]);
        webp.extend(b"WEBP");
        webp.extend(b"VP8X");
        webp.extend(10u32.to_le_bytes());
        webp.extend([0; 10]);
        webp.extend(b"VP8L");
        webp.extend(5u32.to_le_bytes());
        webp.extend([0x2F, 0, 0, 0, 0, 0]);
        let riff_len = (webp.len() - 8) as u32;
        webp[4..8].copy_from_slice(&riff_len.to_le_bytes());
        let (out, report) = embed_xmp(&webp, &meta).unwrap();
        assert_eq!(report.format, "WebP");
        assert_eq!(out[20] & 0b100, 0b100, "VP8X XMP flag");
        assert_eq!(xmp_metadata(&out).label.as_deref(), Some("Green"));
        // Simple lossy WebP is promoted: synthesized VP8X
        // carries the keyframe canvas (64x48) + XMP flag, the
        // VP8 chunk survives verbatim, XMP reads back.
        let mut simple = b"RIFF".to_vec();
        simple.extend([0; 4]);
        simple.extend(b"WEBPVP8 ");
        let mut vp8 = vec![0x30, 0, 0, 0x9d, 0x01, 0x2a];
        vp8.extend(64u16.to_le_bytes());
        vp8.extend(48u16.to_le_bytes());
        vp8.extend([0xaa; 6]);
        simple.extend((vp8.len() as u32).to_le_bytes());
        simple.extend(&vp8);
        let (out, _) = embed_xmp(&simple, &meta).unwrap();
        assert_eq!(&out[12..16], b"VP8X");
        assert_eq!(out[20] & 0b100, 0b100, "XMP flag");
        assert_eq!(&out[24..27], &[63, 0, 0], "canvas width-1");
        assert_eq!(&out[27..30], &[47, 0, 0], "canvas height-1");
        assert!(out.windows(vp8.len()).any(|w| w == vp8.as_slice()));
        assert_eq!(xmp_metadata(&out).title.as_deref(), Some("Dusk & <Coast>"));
        assert_eq!(
            u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize,
            out.len() - 8,
            "RIFF size rewritten"
        );
        // Simple lossless with alpha: alpha flag carried over.
        let mut lossless = b"RIFF".to_vec();
        lossless.extend([0; 4]);
        lossless.extend(b"WEBPVP8L");
        let bits: u32 = 9 | (4 << 14) | (1 << 28); // 10x5, alpha
        let mut vp8l = vec![0x2f];
        vp8l.extend(bits.to_le_bytes());
        vp8l.extend([0xbb; 3]);
        lossless.extend((vp8l.len() as u32).to_le_bytes());
        lossless.extend(&vp8l);
        let (out, _) = embed_xmp(&lossless, &meta).unwrap();
        assert_eq!(out[20] & 0b1_0100, 0b1_0100, "XMP+alpha flags");
        assert_eq!(&out[24..27], &[9, 0, 0]);
        // Unreadable simple header still refuses by name.
        let mut broken = b"RIFF".to_vec();
        broken.extend([0; 4]);
        broken.extend(b"WEBPVP8 ");
        broken.extend(4u32.to_le_bytes());
        broken.extend([0; 4]);
        assert!(embed_xmp(&broken, &meta)
            .unwrap_err()
            .contains("unreadable"));
        // Empty metadata and bad rating refuse.
        assert!(embed_xmp(&jpeg, &XmpMetadata::default()).is_err());
        let bad = XmpMetadata {
            rating: Some(9),
            ..Default::default()
        };
        assert!(embed_xmp(&jpeg, &bad).is_err());
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    #[test]
    fn xmp_lookalikes_do_not_veto_real_fields() {
        let xml = "<x:xmpmeta><dc:titlex>Wrong</dc:titlex>\
                   <dc:title><rdf:Alt><rdf:li>Right</rdf:li></rdf:Alt></dc:title>\
                   <rdf:Description xmp:RatingExtra=\"1\" xmp:Rating=\"5\"/></x:xmpmeta>";
        let meta = parse_xmp(xml);
        assert_eq!(meta.title.as_deref(), Some("Right"));
        assert_eq!(meta.rating, Some(5));
        // rdf:lix is not a keyword.
        let xml2 = "<dc:subject><rdf:Bag><rdf:lix>no</rdf:lix>\
                    <rdf:li>yes</rdf:li></rdf:Bag></dc:subject>";
        assert_eq!(parse_xmp(xml2).keywords, vec!["yes"]);
    }

    #[test]
    fn iptc_bad_date_and_duplicate_keywords() {
        let mut stream = Vec::new();
        for (dataset, text) in [(55u8, "99999999"), (25, "dusk"), (25, "dusk")] {
            stream.extend([0x1C, 2, dataset]);
            stream.extend_from_slice(&(text.len() as u16).to_be_bytes());
            stream.extend_from_slice(text.as_bytes());
        }
        let meta = parse_iim(&stream);
        assert_eq!(
            meta.date_created, None,
            "a non-date is not reported as a date (proof3)"
        );
        assert_eq!(meta.keywords, vec!["dusk"]);
        // A real leap date formats.
        let mut stream = Vec::new();
        stream.extend([0x1C, 2, 55]);
        stream.extend_from_slice(&8u16.to_be_bytes());
        stream.extend_from_slice(b"20240229");
        assert_eq!(
            parse_iim(&stream).date_created.as_deref(),
            Some("2024-02-29")
        );
    }

    #[test]
    fn strip_jpeg_drops_appended_and_interleaved_metadata() {
        // EXIF appended after EOI must not survive a strip.
        let img = crate::synthetic_photo(1, 16, 12);
        let mut jpeg = crate::encode_jpeg(&img, 85);
        jpeg.extend_from_slice(b"Exif\0\0gps-appended-after-eoi");
        let (clean, report) = strip_metadata(&jpeg, false).unwrap();
        assert!(
            !clean.windows(3).any(|w| w == b"gps"),
            "appended EXIF dropped"
        );
        assert!(
            report.removed.iter().any(|r| r.contains("trailing")),
            "{report:?}"
        );
        // Re-strip is a no-op.
        let (_, second) = strip_metadata(&clean, false).unwrap();
        assert!(second.removed.is_empty(), "{second:?}");
    }

    #[test]
    fn strip_png_rejects_bad_crc_and_missing_ihdr() {
        let png = crate::hostile::seed_png(4, 4, true);
        let mut bad_crc = png.clone();
        let at = bad_crc.windows(4).position(|w| w == b"tEXt").unwrap_or(20);
        bad_crc[at + 10] ^= 0xFF;
        assert!(strip_metadata(&bad_crc, false).is_err());
        // First chunk not IHDR.
        let mut no_ihdr = vec![137, 80, 78, 71, 13, 10, 26, 10];
        no_ihdr.extend_from_slice(&png[8 + 25..]);
        assert!(strip_metadata(&no_ihdr, false).is_err());
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn bigtiff_ifd_offset_near_usize_max_refused_not_panic() {
        // IFD offset usize::MAX-6: `ifd + 8` overflows in
        // debug builds and wraps in release.
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(43u16.to_le_bytes());
        data.extend(8u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend((u64::MAX - 6).to_le_bytes());
        assert!(tiff_tag_bytes(&data, 34675, 1024).is_none());
        assert!(tiff_tag_bytes(&data, 700, 1024).is_none());
        // Offset into the BigTIFF header itself.
        let mut data2 = data.clone();
        data2[8..16].copy_from_slice(&8u64.to_le_bytes());
        assert!(tiff_tag_bytes(&data2, 34675, 1024).is_none());
        // Nonzero reserved field is not a BigTIFF header.
        let mut data3 = data.clone();
        data3[6..8].copy_from_slice(&1u16.to_le_bytes());
        data3[8..16].copy_from_slice(&16u64.to_le_bytes());
        data3.extend(0u64.to_le_bytes());
        assert!(tiff_tag_bytes(&data3, 34675, 1024).is_none());
    }

    #[test]
    fn duplicate_tiff_metadata_tag_ambiguous() {
        // Two 34675 (ICC) entries with different payloads:
        // first-wins would make colour depend on entry order.
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(42u16.to_le_bytes());
        data.extend(8u32.to_le_bytes());
        data.extend(2u16.to_le_bytes()); // two entries
        for payload in [b"AAAA", b"BBBB"] {
            data.extend(34675u16.to_le_bytes());
            data.extend(7u16.to_le_bytes()); // UNDEFINED
            data.extend(4u32.to_le_bytes());
            data.extend(payload);
        }
        data.extend(0u32.to_le_bytes());
        assert!(tiff_tag_bytes(&data, 34675, 1024).is_none());
    }
}
