//! Colour management: embedded ICC profile extraction and
//! matrix/TRC conversion to sRGB for display.
//!
//! Profiles are read from PNG `iCCP`, JPEG APP2 `ICC_PROFILE`
//! (multi-segment reassembly), WebP `ICCP`, TIFF/BigTIFF tag 34675,
//! and tag 34675 inside an EXIF blob (alone; beside a primary
//! carrier the claim is ambiguous).
//! Display conversion covers the common monitor-profile shape:
//! RGB input, r/g/bXYZ primaries (D50 PCS) and r/g/bTRC tone
//! curves (curveType or parametricType). Conversion is
//! device -> TRC linear -> XYZ (D50) -> Bradford-adapted XYZ
//! (D65) -> linear sRGB -> sRGB gamma. LUT-based A2B0 profiles
//! (lut8/lut16 `mft1`/`mft2`, RGB in, XYZ or Lab PCS) convert via
//! matrix -> input tables -> trilinear CLUT -> output tables.
//! mAB A2B0 profiles (ICC v4: A curves -> CLUT -> M curves ->
//! matrix -> B curves) convert too. mBA (PCS->device, the
//! wrong direction for display), non-RGB and malformed
//! profiles are reported by name and left unconverted — never silently misrendered as
//! if they had been converted. sRGB profiles are recognised and
//! passed through untouched.

use render::Image;

#[derive(Clone, Debug, PartialEq)]
pub struct ColorInfo {
    /// Profile description ("Display P3", "sRGB IEC61966-2.1", ...).
    pub name: String,
    /// Container the profile came from ("PNG iCCP", ...).
    pub source: &'static str,
    /// What display conversion did.
    pub conversion: Conversion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conversion {
    /// Already sRGB; pixels untouched.
    SrgbPassthrough,
    /// Matrix/TRC profile converted to sRGB.
    ConvertedToSrgb,
    /// Named profile present but not convertible here (LUT/non-RGB).
    NotConverted,
}

impl Conversion {
    /// Stable machine-readable label for agent/API consumers.
    pub fn label(self) -> &'static str {
        match self {
            Conversion::SrgbPassthrough => "srgb-passthrough",
            Conversion::ConvertedToSrgb => "converted-to-srgb",
            Conversion::NotConverted => "not-converted",
        }
    }
}

impl ColorInfo {
    pub fn summary(&self) -> String {
        let what = match self.conversion {
            Conversion::SrgbPassthrough => "sRGB, shown as-is",
            Conversion::ConvertedToSrgb => "converted to sRGB for display",
            Conversion::NotConverted => "not converted (unsupported ICC profile)",
        };
        // Forged name/source must not inject controls
        // into the panel/agent summary.
        let clean = |v: &str| {
            v.chars()
                .filter(|c| {
                    !c.is_control()
                        && !matches!(
                            c,
                            '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                        )
                })
                .take(512)
                .collect::<String>()
        };
        let name = clean(&self.name);
        let name = if name.trim().is_empty() {
            "Unnamed ICC profile".to_string()
        } else {
            name.trim().to_string()
        };
        let source = clean(self.source);
        let source = if source.trim().is_empty() {
            "unknown source".to_string()
        } else {
            source.trim().to_string()
        };
        format!("{name} ({source}) · {what}")
    }
}

const MAX_PROFILE: usize = 4 * 1024 * 1024;

/// A primary ICC/colour carrier is present, readable or
/// not: APP2 `ICC_PROFILE`, PNG iCCP/sRGB/cICP, WebP
/// ICCP. Beside an EXIF-blob profile (tag 34675) even an
/// unreadable primary carrier makes the colour claim
/// ambiguous, not EXIF-wins.
fn primary_icc_carrier_present(data: &[u8]) -> bool {
    if data.starts_with(&[0xFF, 0xD8]) {
        let mut present = false;
        crate::metadata::walk_jpeg_segments_pub(data, &mut |marker, seg| {
            if marker == 0xE2 && seg.starts_with(b"ICC_PROFILE") {
                present = true;
            }
        });
        present
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        let mut pos = 8usize;
        while pos + 8 <= data.len() {
            let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            let kind = &data[pos + 4..pos + 8];
            if matches!(kind, b"iCCP" | b"sRGB" | b"cICP") {
                return true;
            }
            match pos.checked_add(12).and_then(|v| v.checked_add(len)) {
                Some(next) if next > pos && next <= data.len() => pos = next,
                _ => return true,
            }
        }
        false
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let Some(end) = crate::metadata::webp_exact_end(data) else {
            return true;
        };
        let mut pos = 12usize;
        while pos + 8 <= end {
            let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            if &data[pos..pos + 4] == b"ICCP" {
                return true;
            }
            match pos.checked_add(8 + len + (len & 1)) {
                Some(next) if next > pos => pos = next,
                _ => return true,
            }
        }
        false
    } else {
        false
    }
}

/// Extract the embedded ICC profile bytes + source label.
pub fn extract_icc(data: &[u8]) -> Option<(Vec<u8>, &'static str)> {
    if !crate::metadata::container_has_image(data) {
        return None;
    }
    let primary = if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        png_iccp(data).map(|p| (p, "PNG iCCP"))
    } else if data.starts_with(&[0xFF, 0xD8]) {
        jpeg_icc(data).map(|p| (p, "JPEG APP2"))
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        webp_iccp(data).map(|p| (p, "WebP ICCP"))
    } else if crate::metadata::is_tiff_container(data) {
        tiff_icc(data).map(|p| (p, "TIFF 34675"))
    } else if data.starts_with(b"BM") {
        bmp_icc(data).map(|p| (p, "BMP V5 profile"))
    } else {
        None
    };
    // Tag 34675 inside the EXIF blob is a second carrier:
    // alone it is the profile, beside any primary carrier
    // (readable or not) the claim is ambiguous. It was
    // invisible while embed preserved it verbatim.
    let found = match (primary, crate::metadata::exif_icc_carrier(data)) {
        (Some(found), None) => found,
        (None, Some(Some(bytes))) if !primary_icc_carrier_present(data) => (bytes, "EXIF 34675"),
        _ => return None,
    };
    // Bytes past the profile's declared size are not ICC:
    // carrying them as "the profile" smuggled payload
    // through extraction and ICC-keeping strips.
    crate::metadata::profile_exact(&found.0).then_some(found)
}

/// BMP V5 embedded (MBED) profile: bV5ProfileData is an
/// offset from the DIB header start (file offset 14).
/// LINK names an external file, never extracted.
fn bmp_icc(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 14 + 124 {
        return None;
    }
    let dib_size = u32::from_le_bytes(data[14..18].try_into().ok()?);
    if dib_size != 124 || &data[14 + 56..14 + 60] != b"MBED" {
        return None;
    }
    // File header must agree: bfSize exact, reserved zero,
    // and the profile must sit between the DIB header and
    // the pixel array (not overlap pixels/palette).
    if u32::from_le_bytes(data[2..6].try_into().ok()?) as usize != data.len()
        || data[6..10] != [0, 0, 0, 0]
    {
        return None;
    }
    let pixel_offset = u32::from_le_bytes(data[10..14].try_into().ok()?) as usize;
    let offset = u32::from_le_bytes(data[14 + 112..14 + 116].try_into().ok()?) as usize;
    let len = u32::from_le_bytes(data[14 + 116..14 + 120].try_into().ok()?) as usize;
    if offset < 124 || len == 0 {
        return None;
    }
    let start = 14usize.checked_add(offset)?;
    let end = start.checked_add(len)?;
    if end > pixel_offset || pixel_offset > data.len() {
        return None;
    }
    data.get(start..end).map(|p| p.to_vec())
}

fn png_crc32(kind: &[u8], body: &[u8]) -> u32 {
    let mut buf = Vec::with_capacity(kind.len() + body.len());
    buf.extend_from_slice(kind);
    buf.extend_from_slice(body);
    crate::hostile::crc32(&buf)
}

fn png_iccp(data: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 8usize;
    let mut found: Option<Vec<u8>> = None;
    let mut first = true;
    let mut seen_srgb = false;
    let mut seen_image = false;
    while pos + 8 <= data.len() {
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let kind = &data[pos + 4..pos + 8];
        let body = data.get(pos + 8..pos.checked_add(8)?.checked_add(len)?)?;
        let crc_at = pos + 8 + len;
        let stored_crc = u32::from_be_bytes(data.get(crc_at..crc_at + 4)?.try_into().ok()?);
        if first && kind != b"IHDR" {
            return None;
        }
        first = false;
        if kind == b"cICP" {
            // cICP is a competing colour description:
            // beside iCCP the claim is ambiguous, and
            // the reader returned the iCCP regardless.
            if found.is_some() || seen_srgb {
                return None;
            }
            seen_srgb = true; // reuse: blocks a later iCCP
        }
        if kind == b"sRGB" {
            // sRGB and iCCP are mutually exclusive; both
            // present makes the colour claim ambiguous —
            // including an sRGB after IDAT, which the old
            // early return never saw.
            if found.is_some() || seen_srgb || seen_image {
                return None;
            }
            seen_srgb = true;
        }
        if kind == b"iCCP" {
            if seen_srgb {
                return None;
            }
            // Exactly one iCCP, before PLTE/IDAT, with a
            // nonempty profile name and a valid CRC: a
            // second or late or corrupt iCCP makes which
            // profile describes the pixels ambiguous.
            if found.is_some() || seen_image || png_crc32(kind, body) != stored_crc {
                return None;
            }
            let nul = body.iter().position(|&b| b == 0)?;
            // Spec-shaped name and exact zlib accounting:
            // a 5 KB "name" or bytes past the Adler are
            // payload, not a profile claim to trust.
            if !crate::metadata::iccp_name_ok(&body[..nul]) {
                return None;
            }
            // name, compression byte (0 = zlib), compressed profile
            if body.get(nul + 1) != Some(&0) {
                return None;
            }
            let raw = crate::metadata::inflate_zlib_exact(&body[nul + 2..], MAX_PROFILE)?;
            if raw.len() > MAX_PROFILE {
                return None;
            }
            found = Some(raw);
        }
        if kind == b"PLTE" || kind == b"IDAT" {
            // iCCP/sRGB after PLTE/IDAT is out of order and
            // ambiguous; keep walking so a late duplicate
            // voids the claim instead of being invisible.
            seen_image = true;
        }
        if kind == b"IEND" {
            // Trailing bytes after IEND are appended data.
            return if crc_at.checked_add(4)? == data.len() {
                found
            } else {
                None
            };
        }
        pos = crc_at.checked_add(4)?;
    }
    None
}

fn jpeg_icc(data: &[u8]) -> Option<Vec<u8>> {
    // Walk every segment, including between progressive
    // scans: stopping at the first SOS made a second ICC
    // profile after the scan (or appended after EOI)
    // invisible while the first was trusted.
    let mut chunks: Vec<(u8, &[u8])> = Vec::new();
    let mut total = 0u8;
    let mut bad = false;
    let ok = crate::metadata::walk_jpeg_segments_pub(data, &mut |marker, segment| {
        if marker != 0xE2 || !segment.starts_with(b"ICC_PROFILE\0") {
            return;
        }
        // An empty chunk in a multi-chunk set assembled
        // into a claim audit/strip/embed all reject.
        if segment.len() <= 14 || chunks.len() >= 255 {
            bad = true;
            return;
        }
        if total != 0 && segment[13] != total {
            bad = true;
            return;
        }
        total = segment[13];
        chunks.push((segment[12], &segment[14..]));
    });
    if !ok || bad || chunks.is_empty() || total == 0 || chunks.len() != total as usize {
        return None;
    }
    chunks.sort_by_key(|(seq, _)| *seq);
    if chunks
        .iter()
        .enumerate()
        .any(|(i, (seq, _))| *seq as usize != i + 1)
    {
        return None;
    }
    let mut out = Vec::new();
    for (_, c) in chunks {
        out.extend_from_slice(c);
        if out.len() > MAX_PROFILE {
            return None;
        }
    }
    Some(out)
}

fn webp_iccp(data: &[u8]) -> Option<Vec<u8>> {
    // The RIFF size field bounds the container: an ICCP chunk
    // appended past it is not part of this image, however
    // well-formed it looks.
    let end = crate::metadata::webp_exact_end(data)?;
    if end < 12 {
        return None;
    }
    let mut pos = 12usize;
    let mut found: Option<Vec<u8>> = None;
    let mut vp8x_icc_flag: Option<bool> = None;
    let mut seen_image = false;
    let mut first = true;
    while pos + 8 <= end {
        let kind = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        let body = data.get(pos + 8..pos.checked_add(8)?.checked_add(len)?)?;
        if pos + 8 + len > end {
            return None;
        }
        match kind {
            b"VP8X" => {
                if vp8x_icc_flag.is_some() || len != 10 || !first {
                    return None;
                }
                vp8x_icc_flag = Some(body[0] & 0x20 != 0);
            }
            // ANIM starts the animation: ICCP after it is
            // late, as strip/embed/audit already treat it.
            b"VP8 " | b"VP8L" | b"ANMF" | b"ANIM" => seen_image = true,
            b"ICCP" => {
                // Exactly one ICCP, before the image data,
                // agreeing with the VP8X flag: order alone
                // must not decide which profile converts.
                if found.is_some() || seen_image || len > MAX_PROFILE {
                    return None;
                }
                found = Some(body.to_vec());
            }
            _ => {}
        }
        first = false;
        pos = pos.checked_add(8 + len + (len & 1))?;
    }
    if pos != end {
        return None; // partial trailing chunk
    }
    // ICCP is only legal in an extended file: no VP8X
    // (or a clear ICC flag) voids the claim, as audit
    // already errors on the same container.
    if vp8x_icc_flag != Some(true) && found.is_some() {
        return None;
    }
    found
}

fn tiff_icc(data: &[u8]) -> Option<Vec<u8>> {
    // Classic and BigTIFF share the bounded tag reader with
    // XMP/IPTC extraction (metadata::tiff_tag_bytes). A
    // metadata-only TIFF stub has no image for the profile
    // to describe.
    if !crate::metadata::tiff_has_image(data) {
        return None;
    }
    crate::metadata::tiff_tag_bytes(data, 34675, MAX_PROFILE)
}

// ------------------------------------------------------------- profile

struct Profile {
    name: String,
    class: [u8; 4],
    space: [u8; 4],
    pcs: [u8; 4],
    /// A tag signature appeared twice: geometry is
    /// ambiguous and must not be resolved first-wins.
    duplicate_tags: bool,
    primaries: Option<[[f64; 3]; 3]>, // rXYZ, gXYZ, bXYZ columns
    trc: Option<[Trc; 3]>,
    lut: Option<LutKind>,
    /// An A2B0 tag is present even if unparseable: it is
    /// the authoritative transform, so name/primaries
    /// passthrough must not fire past it.
    has_a2b0: bool,
    /// Any transform tag at all (XYZ/TRC/A2B*/B2A*), even
    /// partial: name-only sRGB recognition is only for
    /// profiles carrying no transform data.
    has_transform_data: bool,
    /// Header illuminant/reserved fields are sane (D50
    /// or unspecified, reserved zero).
    header_sane: bool,
}

/// Parsed A2B0 lut8/lut16. Table/CLUT values normalized 0..1;
/// PCS decoding (XYZ scale / Lab) happens at evaluation.
struct Lut {
    matrix: [[f64; 3]; 3],
    input: [Vec<f64>; 3],
    grid: usize,
    clut: Vec<[f64; 3]>,
    output: [Vec<f64>; 3],
    pcs_lab: bool,
    sixteen: bool,
}

impl Lut {
    fn eval(&self, rgb: [f64; 3]) -> [f64; 3] {
        let m = [
            self.matrix[0][0] * rgb[0] + self.matrix[0][1] * rgb[1] + self.matrix[0][2] * rgb[2],
            self.matrix[1][0] * rgb[0] + self.matrix[1][1] * rgb[1] + self.matrix[1][2] * rgb[2],
            self.matrix[2][0] * rgb[0] + self.matrix[2][1] * rgb[1] + self.matrix[2][2] * rgb[2],
        ];
        let interp = |t: &[f64], v: f64| -> f64 {
            if t.len() < 2 {
                return t.first().copied().unwrap_or(v);
            }
            let x = v.clamp(0.0, 1.0) * (t.len() - 1) as f64;
            let i = (x.floor() as usize).min(t.len() - 2);
            t[i] + (t[i + 1] - t[i]) * (x - i as f64)
        };
        let c = [
            interp(&self.input[0], m[0]),
            interp(&self.input[1], m[1]),
            interp(&self.input[2], m[2]),
        ];
        // Trilinear CLUT interpolation; first channel slowest.
        let g = self.grid;
        let pos = c.map(|v| v.clamp(0.0, 1.0) * (g - 1) as f64);
        let lo = pos.map(|v| (v.floor() as usize).min(g - 2));
        let fr = [
            pos[0] - lo[0] as f64,
            pos[1] - lo[1] as f64,
            pos[2] - lo[2] as f64,
        ];
        let mut pcs = [0.0; 3];
        for dx in 0..2 {
            for dy in 0..2 {
                for dz in 0..2 {
                    let w = [dx, dy, dz]
                        .iter()
                        .zip(fr.iter())
                        .map(|(d, f)| if *d == 1 { *f } else { 1.0 - f })
                        .product::<f64>();
                    let idx = ((lo[0] + dx) * g + (lo[1] + dy)) * g + (lo[2] + dz);
                    for ch in 0..3 {
                        pcs[ch] += w * self.clut[idx][ch];
                    }
                }
            }
        }
        [
            interp(&self.output[0], pcs[0]),
            interp(&self.output[1], pcs[1]),
            interp(&self.output[2], pcs[2]),
        ]
    }

    /// PCS-encoded triple -> XYZ (D50).
    fn to_xyz50(&self, v: [f64; 3]) -> [f64; 3] {
        if self.pcs_lab {
            let (l, a, b) = if self.sixteen {
                (
                    v[0] * 65535.0 / 65280.0 * 100.0,
                    v[1] * 65535.0 / 256.0 - 128.0,
                    v[2] * 65535.0 / 256.0 - 128.0,
                )
            } else {
                (v[0] * 100.0, v[1] * 255.0 - 128.0, v[2] * 255.0 - 128.0)
            };
            let fy = (l + 16.0) / 116.0;
            let f = [fy + a / 500.0, fy, fy - b / 200.0];
            let inv = |t: f64| {
                if t > 6.0 / 29.0 {
                    t * t * t
                } else {
                    3.0 * (6.0 / 29.0) * (6.0 / 29.0) * (t - 16.0 / 116.0)
                }
            };
            // D50 white point.
            [0.9642 * inv(f[0]), inv(f[1]), 0.8249 * inv(f[2])]
        } else {
            // PCSXYZ: 0x8000 (u16) / 128 (u8) encodes 1.0.
            let scale = if self.sixteen {
                65535.0 / 32768.0
            } else {
                255.0 / 128.0
            };
            [v[0] * scale, v[1] * scale, v[2] * scale]
        }
    }
}

fn parse_lut(t: &[u8], pcs_lab: bool) -> Option<Lut> {
    let sixteen = match t.get(..4)? {
        b"mft1" => false,
        b"mft2" => true,
        _ => return None,
    };
    // lut8/lut16 header: sig, reserved, in, out, grid, pad, matrix.
    if t.len() < 48 || t[8] != 3 || t[9] != 3 {
        return None;
    }
    // Reserved field and pad byte are defined zero.
    if t[4..8].iter().any(|&b| b != 0) || t[11] != 0 {
        return None;
    }
    let grid = t[10] as usize;
    if !(2..=64).contains(&grid) {
        return None;
    }
    let mut matrix = [[0.0; 3]; 3];
    for r in 0..3 {
        for c in 0..3 {
            matrix[r][c] = s15(t.get(12 + (r * 3 + c) * 4..)?)?;
        }
    }
    // For device-RGB input the lut8/lut16 matrix shall be
    // the identity (it only transforms PCSXYZ input, which
    // A2B0 never has). A non-identity matrix is malformed;
    // applying it would permute hues before the CLUT.
    for r in 0..3 {
        for c in 0..3 {
            let want = if r == c { 1.0 } else { 0.0 };
            if (matrix[r][c] - want).abs() > 0.001 {
                return None;
            }
        }
    }
    let (in_entries, out_entries, mut pos) = if sixteen {
        (
            u16::from_be_bytes(t.get(48..50)?.try_into().ok()?) as usize,
            u16::from_be_bytes(t.get(50..52)?.try_into().ok()?) as usize,
            52usize,
        )
    } else {
        (256usize, 256usize, 48usize)
    };
    if in_entries < 2 || in_entries > 4096 || out_entries < 2 || out_entries > 4096 {
        return None;
    }
    let read = |t: &[u8], pos: &mut usize, n: usize| -> Option<Vec<f64>> {
        // Refuse truncated tables before allocating for them: a
        // hostile grid/entry count must not force a large alloc
        // for data the tag does not contain.
        let need = n.checked_mul(if sixteen { 2 } else { 1 })?;
        if pos.checked_add(need)? > t.len() {
            return None;
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if sixteen {
                out.push(
                    u16::from_be_bytes(t.get(*pos..*pos + 2)?.try_into().ok()?) as f64 / 65535.0,
                );
                *pos += 2;
            } else {
                out.push(*t.get(*pos)? as f64 / 255.0);
                *pos += 1;
            }
        }
        Some(out)
    };
    let input = [
        read(t, &mut pos, in_entries)?,
        read(t, &mut pos, in_entries)?,
        read(t, &mut pos, in_entries)?,
    ];
    let nodes = grid.checked_pow(3)?;
    let flat = read(t, &mut pos, nodes.checked_mul(3)?)?;
    let clut: Vec<[f64; 3]> = flat.chunks_exact(3).map(|c| [c[0], c[1], c[2]]).collect();
    let output = [
        read(t, &mut pos, out_entries)?,
        read(t, &mut pos, out_entries)?,
        read(t, &mut pos, out_entries)?,
    ];
    // Exact tag body: a tail past the output tables is
    // unaccounted payload (zero alignment padding aside).
    if t[pos..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(Lut {
        matrix,
        input,
        grid,
        clut,
        output,
        pcs_lab,
        sixteen,
    })
}

/// A2B0 in either ICC generation: lut8/lut16 (`mft1`/`mft2`)
/// or lutAtoB (`mAB `, ICC v4).
enum LutKind {
    Mft(Lut),
    Mab(Mab),
}

impl LutKind {
    fn eval_xyz50(&self, rgb: [f64; 3]) -> [f64; 3] {
        match self {
            LutKind::Mft(lut) => lut.to_xyz50(lut.eval(rgb)),
            LutKind::Mab(mab) => mab.eval_xyz50(rgb),
        }
    }
}

/// Parsed mAB: optional A curves, CLUT, M curves, matrix and
/// B curves, evaluated in spec order. Curve/CLUT values are
/// normalized 0..1; PCS decoding happens at the end.
struct Mab {
    a_curves: Option<[Trc; 3]>,
    clut: Option<(usize, Vec<[f64; 3]>)>, // grid, nodes
    m_curves: Option<[Trc; 3]>,
    matrix: Option<([[f64; 3]; 3], [f64; 3])>,
    b_curves: Option<[Trc; 3]>,
    pcs_lab: bool,
}

impl Mab {
    fn eval_xyz50(&self, rgb: [f64; 3]) -> [f64; 3] {
        let apply = |curves: &Option<[Trc; 3]>, v: [f64; 3]| -> [f64; 3] {
            match curves {
                Some(c) => [
                    c[0].linearize(v[0].clamp(0.0, 1.0)),
                    c[1].linearize(v[1].clamp(0.0, 1.0)),
                    c[2].linearize(v[2].clamp(0.0, 1.0)),
                ],
                None => v,
            }
        };
        let mut v = apply(&self.a_curves, rgb);
        if let Some((grid, nodes)) = &self.clut {
            let g = *grid;
            let pos = v.map(|x| x.clamp(0.0, 1.0) * (g - 1) as f64);
            let lo = pos.map(|x| (x.floor() as usize).min(g - 2));
            let fr = [
                pos[0] - lo[0] as f64,
                pos[1] - lo[1] as f64,
                pos[2] - lo[2] as f64,
            ];
            let mut out = [0.0; 3];
            for dx in 0..2 {
                for dy in 0..2 {
                    for dz in 0..2 {
                        let w = [dx, dy, dz]
                            .iter()
                            .zip(fr.iter())
                            .map(|(d, f)| if *d == 1 { *f } else { 1.0 - f })
                            .product::<f64>();
                        let idx = ((lo[0] + dx) * g + (lo[1] + dy)) * g + (lo[2] + dz);
                        for ch in 0..3 {
                            out[ch] += w * nodes[idx][ch];
                        }
                    }
                }
            }
            v = out;
        }
        v = apply(&self.m_curves, v);
        if let Some((m, offset)) = &self.matrix {
            v = [
                m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2] + offset[0],
                m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2] + offset[1],
                m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2] + offset[2],
            ];
        }
        let v = apply(&self.b_curves, v);
        // PCS decoding (ICC v4): XYZ is 0..1+32767/32768 across
        // the normalized range; Lab is L 0..100, a/b -128..127.
        if self.pcs_lab {
            let (l, a, b) = (
                v[0].clamp(0.0, 1.0) * 100.0,
                v[1].clamp(0.0, 1.0) * 255.0 - 128.0,
                v[2].clamp(0.0, 1.0) * 255.0 - 128.0,
            );
            let fy = (l + 16.0) / 116.0;
            let f = [fy + a / 500.0, fy, fy - b / 200.0];
            let inv = |t: f64| {
                if t > 6.0 / 29.0 {
                    t * t * t
                } else {
                    3.0 * (6.0 / 29.0) * (6.0 / 29.0) * (t - 16.0 / 116.0)
                }
            };
            [0.9642 * inv(f[0]), inv(f[1]), 0.8249 * inv(f[2])]
        } else {
            let scale = 1.0 + 32767.0 / 32768.0;
            [
                v[0].clamp(0.0, 1.0) * scale,
                v[1].clamp(0.0, 1.0) * scale,
                v[2].clamp(0.0, 1.0) * scale,
            ]
        }
    }
}

/// Byte length of one curv/para element (for walking the
/// sequential per-channel curves in mAB), 4-byte aligned.
fn curve_len(t: &[u8]) -> Option<usize> {
    let raw = match t.get(..4)? {
        b"curv" => {
            let n = u32::from_be_bytes(t.get(8..12)?.try_into().ok()?) as usize;
            if n > 65536 {
                return None;
            }
            12 + n * 2
        }
        b"para" => {
            // Reserved pad after the function type.
            if t.get(10..12).is_none_or(|r| r.iter().any(|&b| b != 0)) {
                return None;
            }
            let kind = u16::from_be_bytes(t.get(8..10)?.try_into().ok()?);
            let nparams = [1usize, 3, 4, 5, 7].get(kind as usize).copied()?;
            if t.len() < 12 + 4 * nparams {
                return None;
            }
            // (para bodies are already 4-aligned)
            12 + nparams * 4
        }
        _ => return None,
    };
    Some((raw + 3) & !3)
}

fn parse_curves(t: &[u8], offset: usize) -> Option<(Option<[Trc; 3]>, usize)> {
    if offset == 0 {
        return Some((None, 0));
    }
    let mut curves = Vec::with_capacity(3);
    let mut at = offset;
    for _ in 0..3 {
        let slice = t.get(at..)?;
        let len = curve_len(slice)?;
        curves.push(parse_trc(slice.get(..len)?)?);
        at += len;
    }
    Some((
        Some([curves.remove(0), curves.remove(0), curves.remove(0)]),
        at,
    ))
}

fn parse_mab(t: &[u8], pcs_lab: bool) -> Option<Mab> {
    parse_mab_sig(t, pcs_lab, b"mAB ")
}

/// mAB (A2B) / mBA (B2A) share the stage structure; the
/// signature names the direction and must match the tag.
fn parse_mab_sig(t: &[u8], pcs_lab: bool, sig: &[u8; 4]) -> Option<Mab> {
    if t.get(..4)? != sig || t.len() < 32 || t[8] != 3 || t[9] != 3 {
        return None;
    }
    // Reserved bytes (4..8 and the pad after channel
    // counts) are defined zero.
    if t[4..8].iter().any(|&b| b != 0) || t[10] != 0 || t[11] != 0 {
        return None;
    }
    let offset = |i: usize| -> Option<usize> {
        Some(u32::from_be_bytes(t.get(12 + i * 4..16 + i * 4)?.try_into().ok()?) as usize)
    };
    // A stage offset into the 32-byte header (or past the
    // tag) is forged geometry, not a stage.
    for i in 0..5 {
        let at = offset(i)?;
        // Stage offsets are 4-byte aligned.
        if at != 0 && (!(32..t.len()).contains(&at) || at % 4 != 0) {
            return None;
        }
    }
    // Stage extents for exact accounting: every byte past
    // the header is stage data or zero padding, and
    // stages do not overlap/alias each other.
    let mut extents: Vec<(usize, usize)> = Vec::new();
    // Offsets: B curves, matrix, M curves, CLUT, A curves.
    let (b_curves, b_end) = parse_curves(t, offset(0)?)?;
    if offset(0)? != 0 {
        extents.push((offset(0)?, b_end));
    }
    let matrix = match offset(1)? {
        0 => None,
        at => {
            let mut m = [[0.0; 3]; 3];
            let mut off = [0.0; 3];
            for r in 0..3 {
                for c in 0..3 {
                    m[r][c] = s15(t.get(at + (r * 3 + c) * 4..)?)?;
                }
                off[r] = s15(t.get(at + 36 + r * 4..)?)?;
            }
            extents.push((at, at + 48));
            Some((m, off))
        }
    };
    let (m_curves, m_end) = parse_curves(t, offset(2)?)?;
    if offset(2)? != 0 {
        extents.push((offset(2)?, m_end));
    }
    let clut = match offset(3)? {
        0 => None,
        at => {
            let head = t.get(at..at + 20)?;
            let grid = head[0] as usize;
            // Uniform grid for RGB input; other dimensions and
            // precisions are named not-converted, not guessed.
            if !(2..=64).contains(&grid) || head[1] != grid as u8 || head[2] != grid as u8 {
                return None;
            }
            // Grid bytes for input channels 4..16 must be
            // zero; a nonzero byte declares extra CLUT
            // dimensions we would silently read as 3-D.
            if head[3..16].iter().any(|&b| b != 0) {
                return None;
            }
            let precision = head[16];
            if precision != 1 && precision != 2 {
                return None;
            }
            // CLUT header pad bytes are defined zero.
            if head[17..20].iter().any(|&b| b != 0) {
                return None;
            }
            let nodes = grid.checked_pow(3)?;
            let values = nodes.checked_mul(3)?;
            let need = values.checked_mul(precision as usize)?;
            let body = t.get(at + 20..at + 20 + need)?;
            let mut flat = Vec::with_capacity(values);
            for i in 0..values {
                flat.push(if precision == 1 {
                    body[i] as f64 / 255.0
                } else {
                    u16::from_be_bytes(body[i * 2..i * 2 + 2].try_into().ok()?) as f64 / 65535.0
                });
            }
            extents.push((at, at + 20 + need));
            Some((
                grid,
                flat.chunks_exact(3).map(|c| [c[0], c[1], c[2]]).collect(),
            ))
        }
    };
    let (a_curves, a_end) = parse_curves(t, offset(4)?)?;
    if offset(4)? != 0 {
        extents.push((offset(4)?, a_end));
    }
    // Exact accounting: extents inside the tag, pairwise
    // disjoint, and every other byte past the header is
    // zero padding (a tail/gap payload converted anyway).
    extents.sort_unstable();
    for pair in extents.windows(2) {
        if pair[0].1 > pair[1].0 {
            return None;
        }
    }
    if extents.iter().any(|&(_, end)| end > t.len()) {
        return None;
    }
    for (i, &byte) in t.iter().enumerate().skip(32) {
        if byte != 0 && !extents.iter().any(|&(lo, hi)| i >= lo && i < hi) {
            return None;
        }
    }
    // Only four stage combinations are legal mAB (ICC.1
    // lutAtoBType): B; M+matrix+B; A+CLUT+B;
    // A+CLUT+M+matrix+B. Anything else (A-only, CLUT-only,
    // matrix without M, no B curves, ...) is malformed and
    // must be named not-converted, not evaluated as if the
    // stages present were a complete device->PCS transform.
    let legal = b_curves.is_some()
        && match (
            a_curves.is_some(),
            clut.is_some(),
            m_curves.is_some(),
            matrix.is_some(),
        ) {
            (false, false, false, false) => true,
            (false, false, true, true) => true,
            (true, true, false, false) => true,
            (true, true, true, true) => true,
            _ => false,
        };
    if !legal {
        return None;
    }
    Some(Mab {
        a_curves,
        clut,
        m_curves,
        matrix,
        b_curves,
        pcs_lab,
    })
}

#[derive(Clone)]
enum Trc {
    Gamma(f64),
    Table(Vec<f64>),
    /// parametricType: function type + params (ICC.1 Table 64).
    Parametric(u16, Vec<f64>),
}

impl Trc {
    /// Device value (0..1) -> linear.
    fn linearize(&self, v: f64) -> f64 {
        match self {
            Trc::Gamma(g) => v.powf(*g),
            Trc::Table(t) => {
                if t.is_empty() {
                    return v;
                }
                let x = v.clamp(0.0, 1.0) * (t.len() - 1) as f64;
                let i = x.floor() as usize;
                let f = x - i as f64;
                let a = t[i];
                let b = t[(i + 1).min(t.len() - 1)];
                a + (b - a) * f
            }
            Trc::Parametric(kind, p) => {
                // ICC parametric curves map device -> linear via
                // Y = (aX+b)^g + e etc. (types 0..4).
                let get = |i: usize, d: f64| p.get(i).copied().unwrap_or(d);
                match kind {
                    0 => v.powf(get(0, 1.0)),
                    1 => {
                        if v >= -get(2, 0.0) / get(1, 1.0).max(1e-9) {
                            (get(1, 1.0) * v + get(2, 0.0)).max(0.0).powf(get(0, 1.0))
                        } else {
                            0.0
                        }
                    }
                    2 => {
                        if v >= -get(2, 0.0) / get(1, 1.0).max(1e-9) {
                            (get(1, 1.0) * v + get(2, 0.0)).max(0.0).powf(get(0, 1.0)) + get(3, 0.0)
                        } else {
                            get(3, 0.0)
                        }
                    }
                    3 => {
                        if v >= get(4, 0.0) {
                            (get(1, 1.0) * v + get(2, 0.0)).max(0.0).powf(get(0, 1.0))
                        } else {
                            get(3, 0.0) * v
                        }
                    }
                    _ => {
                        // Params [g,a,b,c,d,e,f]:
                        // Y=(aX+b)^g+e for X>=d, else Y=cX+f.
                        if v >= get(4, 0.0) {
                            (get(1, 1.0) * v + get(2, 0.0)).max(0.0).powf(get(0, 1.0)) + get(5, 0.0)
                        } else {
                            get(3, 0.0) * v + get(6, 0.0)
                        }
                    }
                }
            }
        }
    }
}

fn s15(b: &[u8]) -> Option<f64> {
    let v = i32::from_be_bytes(b.get(..4)?.try_into().ok()?);
    Some(v as f64 / 65536.0)
}

fn parse_profile(p: &[u8]) -> Option<Profile> {
    if p.len() < 132 || &p[36..40] != b"acsp" {
        return None;
    }
    let declared = u32::from_be_bytes(p[0..4].try_into().ok()?) as usize;
    // The header's own size field must fit the bytes present:
    // a profile claiming more than was extracted is truncated,
    // not "close enough" to convert with.
    if declared > p.len() || declared < 132 {
        return None;
    }
    let p = &p[..declared];
    let class: [u8; 4] = p[12..16].try_into().ok()?;
    let space: [u8; 4] = p[16..20].try_into().ok()?;
    let pcs: [u8; 4] = p[20..24].try_into().ok()?;
    let count = u32::from_be_bytes(p[128..132].try_into().ok()?) as usize;
    if count > 256 || 132 + count * 12 > p.len() {
        return None;
    }
    let mut duplicate_tags = false;
    for i in 0..count {
        for j in i + 1..count {
            if p[132 + i * 12..136 + i * 12] == p[132 + j * 12..136 + j * 12] {
                duplicate_tags = true;
            }
        }
    }
    let tag = |sig: &[u8; 4]| -> Option<&[u8]> {
        for i in 0..count {
            let e = p.get(132 + i * 12..144 + i * 12)?;
            if &e[0..4] == sig {
                let off = u32::from_be_bytes(e[4..8].try_into().ok()?) as usize;
                let size = u32::from_be_bytes(e[8..12].try_into().ok()?) as usize;
                // Tag data pointing into the header or tag
                // table is forged geometry (the "profile"
                // describing itself), and off+size must not
                // overflow on 32-bit usize.
                if off < 132 + count * 12 {
                    return None;
                }
                return p.get(off..off.checked_add(size)?);
            }
        }
        None
    };
    let desc_parsed = tag(b"desc").and_then(parse_desc);
    // A desc tag that does not parse exactly (reserved
    // bytes, mluc gap payload, duplicate records) is a
    // profile not describing itself honestly.
    let desc_present = (0..count).any(|i| {
        p.get(132 + i * 12..136 + i * 12)
            .is_some_and(|sig| sig == b"desc")
    });
    let desc_valid = !desc_present || desc_parsed.is_some();
    let name = desc_parsed.unwrap_or_else(|| "ICC profile".into());
    let xyz = |sig: &[u8; 4]| -> Option<[f64; 3]> {
        let t = tag(sig)?;
        if t.len() != 20
            || t.get(..4) != Some(b"XYZ ".as_slice())
            || t[4..8].iter().any(|&b| b != 0)
        {
            return None;
        }
        Some([s15(&t[8..])?, s15(&t[12..])?, s15(&t[16..])?])
    };
    let primaries = match (xyz(b"rXYZ"), xyz(b"gXYZ"), xyz(b"bXYZ")) {
        (Some(r), Some(g), Some(b)) => {
            // Primaries are XYZ tristimulus values: each
            // component is a modest non-negative number and
            // the columns sum to roughly the D50 white.
            // All-zero or +/-1000 "primaries" claimed a
            // conversion and rendered black/saturated.
            let cols = [r, g, b];
            // (Near-)singular primaries (identical columns)
            // collapse every colour to a gray ramp while
            // claiming a conversion.
            let det = cols[0][0] * (cols[1][1] * cols[2][2] - cols[1][2] * cols[2][1])
                - cols[1][0] * (cols[0][1] * cols[2][2] - cols[0][2] * cols[2][1])
                + cols[2][0] * (cols[0][1] * cols[1][2] - cols[0][2] * cols[1][1]);
            let sane = det.abs() > 0.005
                && cols.iter().all(|c| {
                    c.iter().all(|v| v.is_finite() && (-0.25..=2.0).contains(v)) && c[1] > 0.001
                })
                && (0..3).all(|row| {
                    let sum: f64 = cols.iter().map(|c| c[row]).sum();
                    (0.25..=1.75).contains(&sum)
                });
            sane.then_some(cols)
        }
        _ => None,
    };
    let trc = match (tag(b"rTRC"), tag(b"gTRC"), tag(b"bTRC")) {
        (Some(r), Some(g), Some(b)) => match (parse_trc(r), parse_trc(g), parse_trc(b)) {
            (Some(r), Some(g), Some(b)) => Some([r, g, b]),
            _ => None,
        },
        _ => None,
    };
    let pcs_lab = &pcs == b"Lab ";
    // Presence is the tag-table entry, not a readable
    // tag: a malformed A2B0 entry (forged offset/size)
    // is still an authoritative LUT claim, and name-only
    // sRGB passthrough must not fire over it.
    let has_a2b0 = (0..count).any(|i| {
        p.get(132 + i * 12..136 + i * 12)
            .is_some_and(|sig| sig == b"A2B0")
    });
    let lut = tag(b"A2B0").and_then(|t| {
        parse_lut(t, pcs_lab)
            .map(LutKind::Mft)
            .or_else(|| parse_mab(t, pcs_lab).map(LutKind::Mab))
    });
    let has_transform_data = (0..count).any(|i| {
        p.get(132 + i * 12..136 + i * 12).is_some_and(|sig| {
            matches!(
                sig,
                b"rXYZ"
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
            )
        })
    });
    // Conversion assumes the D50 PCS illuminant: a header
    // declaring something else (or garbage in the reserved
    // tail) is not the profile it claims. All-zero is the
    // unspecified form minimal writers emit.
    let illuminant = [s15(&p[68..]), s15(&p[72..]), s15(&p[76..])];
    // Every A2B*/B2A* transform tag body must parse
    // exactly (proof16 checked A2B0 only): a garbage
    // B2A0 beside a valid A2B0 converted anyway.
    let transform_tags_valid = [
        (b"A2B0", b"mAB "),
        (b"A2B1", b"mAB "),
        (b"A2B2", b"mAB "),
        (b"B2A0", b"mBA "),
        (b"B2A1", b"mBA "),
        (b"B2A2", b"mBA "),
    ]
    .iter()
    .all(|(sig, mab_sig)| {
        let present =
            (0..count).any(|i| p.get(132 + i * 12..136 + i * 12).is_some_and(|s| s == *sig));
        !present
            || tag(sig).is_some_and(|t| {
                parse_lut(t, pcs_lab).is_some() || parse_mab_sig(t, pcs_lab, mab_sig).is_some()
            })
    });
    // Every other tag body this viewer can name must parse
    // exactly too: wtpt/bkpt XYZ, chad sf32 matrix, cprt
    // text/desc/mluc, and the matrix/TRC tags were only
    // read when they were the conversion path, so garbage
    // beside a valid LUT still converted.
    let present = |sig: &[u8; 4]| {
        (0..count).any(|i| p.get(132 + i * 12..136 + i * 12).is_some_and(|s| s == sig))
    };
    let xyz_tag_valid = |sig: &[u8; 4]| {
        !present(sig) || xyz(sig).is_some_and(|v| v.iter().all(|c| (-0.25..=2.0).contains(c)))
    };
    let chad_valid = !present(b"chad")
        || tag(b"chad").is_some_and(|t| {
            if t.len() != 44
                || t.get(..4) != Some(b"sf32".as_slice())
                || t[4..8].iter().any(|&b| b != 0)
            {
                return false;
            }
            let m: Vec<f64> = (0..9).filter_map(|i| s15(&t[8 + i * 4..])).collect();
            if m.len() != 9 || m.iter().any(|v| !(-4.0..=4.0).contains(v)) {
                return false;
            }
            let det = m[0] * (m[4] * m[8] - m[5] * m[7]) - m[1] * (m[3] * m[8] - m[5] * m[6])
                + m[2] * (m[3] * m[7] - m[4] * m[6]);
            det.abs() > 0.001
        });
    let cprt_valid = !present(b"cprt")
        || tag(b"cprt").is_some_and(|t| match t.get(..4) {
            Some(b"text") => {
                t.len() > 8
                    && t[4..8].iter().all(|&b| b == 0)
                    && t.last() == Some(&0)
                    && !t[8..t.len() - 1].contains(&0)
            }
            Some(b"desc" | b"mluc") => parse_desc(t).is_some(),
            _ => false,
        });
    // Further named bodies (proof18 candidate): lumi XYZ
    // with Y>0, view/meas fixed structures with enum
    // fields, meta dictType, tech signatureType naming a
    // known technology, chrm chromaticityType, clro
    // colorantOrderType, targ textType.
    let be32 = |t: &[u8], at: usize| -> Option<u32> {
        t.get(at..at + 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    };
    let reserved_zero = |t: &[u8]| t.get(4..8).is_some_and(|b| b.iter().all(|&v| v == 0));
    let lumi_valid = !present(b"lumi")
        || xyz(b"lumi")
            .is_some_and(|v| v[1] > 0.0 && v.iter().all(|c| (-1.0..=10000.0).contains(c)));
    let view_valid = !present(b"view")
        || tag(b"view").is_some_and(|t| {
            t.len() == 36
                && t.get(..4) == Some(b"view".as_slice())
                && reserved_zero(t)
                && be32(t, 32).is_some_and(|v| v <= 8)
                && (0..6).all(|i| s15(&t[8 + i * 4..]).is_some_and(|v| (-1.0..=2.0).contains(&v)))
        });
    let meas_valid = !present(b"meas")
        || tag(b"meas").is_some_and(|t| {
            t.len() == 36
                && t.get(..4) == Some(b"meas".as_slice())
                && reserved_zero(t)
                && be32(t, 8).is_some_and(|v| v <= 2)
                && be32(t, 24).is_some_and(|v| v <= 2)
                && be32(t, 32).is_some_and(|v| v <= 8)
                && s15(&t[28..]).is_some_and(|v| (0.0..=1.0).contains(&v))
        });
    let meta_valid = !present(b"meta")
        || tag(b"meta").is_some_and(|t| {
            // dictType: sig, reserved, count, record size,
            // then records of (name/value/display offsets
            // and sizes) inside the tag.
            if t.len() < 16 || t.get(..4) != Some(b"dict".as_slice()) || !reserved_zero(t) {
                return false;
            }
            let (Some(count), Some(record_size)) = (be32(t, 8), be32(t, 12)) else {
                return false;
            };
            if !matches!(record_size, 16 | 24 | 32) {
                return false;
            }
            let records_end = 16usize.checked_add(
                (count as usize)
                    .checked_mul(record_size as usize)
                    .unwrap_or(usize::MAX),
            );
            records_end.is_some_and(|end| end <= t.len())
        });
    let tech_valid = !present(b"tech")
        || tag(b"tech").is_some_and(|t| {
            t.len() == 12
                && t.get(..4) == Some(b"sig ".as_slice())
                && reserved_zero(t)
                && matches!(
                    &t[8..12],
                    b"fscn"
                        | b"dcam"
                        | b"rscn"
                        | b"ijet"
                        | b"twax"
                        | b"epho"
                        | b"esta"
                        | b"dsub"
                        | b"rpho"
                        | b"fprn"
                        | b"vidm"
                        | b"vidc"
                        | b"pjtv"
                        | b"CRT "
                        | b"PMD "
                        | b"AMD "
                        | b"KPCD"
                        | b"imgs"
                        | b"grav"
                        | b"offs"
                        | b"silk"
                        | b"flex"
                )
        });
    let chrm_valid = !present(b"chrm")
        || tag(b"chrm").is_some_and(|t| {
            if t.len() < 12 || t.get(..4) != Some(b"chrm".as_slice()) || !reserved_zero(t) {
                return false;
            }
            let channels = u16::from_be_bytes([t[8], t[9]]) as usize;
            t.len() == 12 + channels * 8
                && (0..channels * 2)
                    .all(|i| s15(&t[12 + i * 4..]).is_some_and(|v| (0.0..=1.0).contains(&v)))
        });
    let clro_valid = !present(b"clro")
        || tag(b"clro").is_some_and(|t| {
            if t.len() < 12 || t.get(..4) != Some(b"clro".as_slice()) || !reserved_zero(t) {
                return false;
            }
            be32(t, 8).is_some_and(|count| (count as usize) <= 15 && t.len() >= 12 + count as usize)
        });
    let targ_valid = !present(b"targ")
        || tag(b"targ").is_some_and(|t| {
            t.len() > 8
                && t.get(..4) == Some(b"text".as_slice())
                && reserved_zero(t)
                && t.last() == Some(&0)
                && !t[8..t.len() - 1].contains(&0)
        });
    let matrix_tags_valid = [b"rXYZ", b"gXYZ", b"bXYZ", b"wtpt", b"bkpt"]
        .iter()
        .all(|sig| xyz_tag_valid(sig))
        && [b"rTRC", b"gTRC", b"bTRC", b"kTRC"]
            .iter()
            .all(|sig| !present(sig) || tag(sig).is_some_and(|t| parse_trc(t).is_some()))
        && chad_valid
        && cprt_valid
        && lumi_valid
        && view_valid
        && meas_valid
        && meta_valid
        && tech_valid
        && chrm_valid
        && clro_valid
        && targ_valid;
    // Tag extents: 4-byte aligned, inside the profile, and
    // not partially overlapping (identical sharing is the
    // legal dedup form). Unknown tags were never read, so
    // their geometry was never checked at all.
    let mut extents: Vec<(usize, usize)> = Vec::new();
    let mut extents_valid = true;
    for i in 0..count {
        let e = &p[132 + i * 12..144 + i * 12];
        let off = u32::from_be_bytes(e[4..8].try_into().unwrap()) as usize;
        let size = u32::from_be_bytes(e[8..12].try_into().unwrap()) as usize;
        if off % 4 != 0
            || off < 132 + count * 12
            || off.checked_add(size).is_none_or(|end| end > p.len())
        {
            extents_valid = false;
        }
        extents.push((off, off.saturating_add(size)));
    }
    for i in 0..extents.len() {
        for j in i + 1..extents.len() {
            let (a, b) = (extents[i], extents[j]);
            if a.0 < b.1 && b.0 < a.1 && a != b {
                extents_valid = false;
            }
        }
    }
    // Header fields past the illuminant: version is a real
    // ICC version with BCD minor, rendering intent 0..=3,
    // creation date is a date (all-zero is unspecified).
    // All-zero version is the unspecified form minimal
    // writers emit (like the zero illuminant).
    let version_valid = p[8..12] == [0, 0, 0, 0]
        || (matches!(p[8], 2 | 4 | 5)
            && p[9] >> 4 <= 9
            && p[9] & 0x0F <= 9
            && p[10] == 0
            && p[11] == 0);
    let intent_valid = u32::from_be_bytes(p[64..68].try_into().unwrap()) <= 3;
    let date_fields: Vec<u16> = (0..6)
        .map(|i| u16::from_be_bytes([p[24 + i * 2], p[25 + i * 2]]))
        .collect();
    let date_valid = date_fields.iter().all(|&v| v == 0)
        || (date_fields[0] >= 1
            && (1..=12).contains(&date_fields[1])
            && date_fields[2] >= 1
            && date_fields[2]
                <= match date_fields[1] {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                    4 | 6 | 9 | 11 => 30,
                    2 if date_fields[0] % 4 == 0
                        && (date_fields[0] % 100 != 0 || date_fields[0] % 400 == 0) =>
                    {
                        29
                    }
                    _ => 28,
                }
            && date_fields[3] < 24
            && date_fields[4] < 60
            && date_fields[5] <= 60);
    // Class/space/PCS agreement and reserved header bits:
    // flags bits 0..=1 and attributes bits 0..=3 are the
    // defined fields; platform/manufacturer/creator are
    // printable signatures or zero.
    let class_space_valid = {
        let rgb_class = matches!(&class, b"mntr" | b"scnr" | b"spac" | b"abst" | b"nmcl");
        let space_ok = match &class {
            b"mntr" | b"scnr" => matches!(&space, b"RGB " | b"GRAY"),
            b"prtr" => matches!(
                &space,
                b"RGB " | b"CMYK" | b"GRAY" | b"Lab " | b"XYZ " | b"YCbr" | b"Yxy "
            ),
            b"link" => true,
            _ if rgb_class => matches!(&space, b"RGB " | b"GRAY" | b"Lab " | b"XYZ "),
            _ => false,
        };
        let pcs_ok = matches!(&pcs, b"XYZ " | b"Lab ");
        let flags = u32::from_be_bytes(p[44..48].try_into().unwrap());
        let attributes = u64::from_be_bytes(p[56..64].try_into().unwrap());
        let printable_sig = |at: usize| {
            p[at..at + 4]
                .iter()
                .all(|&b| b == 0 || (0x20..=0x7E).contains(&b))
        };
        space_ok
            && pcs_ok
            && flags & !0b011 == 0
            && attributes & !0b1111 == 0
            && printable_sig(4)
            && printable_sig(40)
            && printable_sig(48)
            && printable_sig(52)
            && printable_sig(80)
    };
    let header_sane = class_space_valid
        && desc_valid
        && transform_tags_valid
        && matrix_tags_valid
        && extents_valid
        && version_valid
        && intent_valid
        && date_valid
        && p[100..128].iter().all(|&b| b == 0)
        && match illuminant {
            [Some(x), Some(y), Some(z)] => {
                (x == 0.0 && y == 0.0 && z == 0.0)
                    || ((x - 0.9642).abs() < 0.01
                        && (y - 1.0).abs() < 0.01
                        && (z - 0.8249).abs() < 0.01)
            }
            _ => false,
        };
    Some(Profile {
        name,
        class,
        space,
        pcs,
        duplicate_tags,
        primaries,
        trc,
        lut,
        has_a2b0,
        has_transform_data,
        header_sane,
    })
}

/// Profile names are attacker-controlled text shown in the
/// UI and agent reports: strip control characters and
/// bidi overrides so a name cannot forge log lines or
/// visually reorder the text around it.
fn sanitize_profile_name(raw: &str) -> Option<String> {
    // An interior NUL ends the stated name; the tail
    // after it is hidden text, never concatenated
    // ("Not\0sRGB" is not "NotsRGB"). The head may be
    // reported as the partial name it is, unless the
    // head itself claims sRGB: "sRGB\0Not" read as plain
    // "sRGB" manufactured a name-only passthrough, so an
    // sRGB head with a hidden tail voids whole.
    // Likewise a name past the 512-char display cap must
    // void whole, not truncate: the negation can sit
    // past the cap ("sRGB" + padding + "Not").
    let (raw, hidden_tail) = match raw.split_once('\0') {
        Some((head, tail)) => (head, tail.chars().any(|c| c != '\0' && !c.is_whitespace())),
        None => (raw, false),
    };
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
        })
        .collect();
    let claims_srgb = cleaned
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token == "srgb");
    (cleaned.chars().count() <= 512 && !(hidden_tail && claims_srgb)).then_some(cleaned)
}

fn parse_desc(t: &[u8]) -> Option<String> {
    // Reserved field is defined zero in both forms.
    if t.get(4..8).is_none_or(|r| r.iter().any(|&b| b != 0)) {
        return None;
    }
    match t.get(..4)? {
        b"desc" => {
            // textDescriptionType: ASCII count at 8, then string.
            let n = u32::from_be_bytes(t.get(8..12)?.try_into().ok()?) as usize;
            // The declared count (including the terminating
            // NUL) must fit the tag: a desc declaring 100000
            // bytes with 3000 present was read as its first
            // 2048 and trusted as a name.
            if n == 0 || 12usize.checked_add(n)? > t.len() {
                return None;
            }
            // Over the read cap the name voids whole:
            // reading the first 2048 bytes manufactured
            // "sRGB" from "sRGB" + padding + "Not" past
            // the cap. The declared count includes the
            // terminating NUL, which must actually be
            // there (an interior NUL voids in sanitize).
            if n - 1 > 2048 || t[12 + n - 1] != 0 {
                return None;
            }
            let s = t.get(12..12 + n - 1)?;
            let s: String = sanitize_profile_name(&String::from_utf8_lossy(s))?;
            if s.is_empty() {
                return None;
            }
            // Unicode field after the ASCII text, when
            // present, must agree: ASCII "sRGB" beside
            // Unicode "Display P3" claimed passthrough.
            let tail = &t[12 + n..];
            if tail.len() >= 8 {
                let count = u32::from_be_bytes(tail[4..8].try_into().ok()?) as usize;
                if count > 0 {
                    let raw = tail.get(8..8usize.checked_add(count.checked_mul(2)?)?)?;
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    let unicode = sanitize_profile_name(&String::from_utf16_lossy(&units))?;
                    if !unicode.is_empty() && unicode != s {
                        return None;
                    }
                }
            } else if !tail.is_empty() {
                return None;
            }
            // Past the Unicode field sits the ScriptCode
            // field (code, count, 67 bytes); anything past
            // it but zero alignment padding is payload.
            if tail.len() > 8 {
                let unicode_len = u32::from_be_bytes(tail[4..8].try_into().ok()?) as usize;
                let script_at = 8usize.checked_add(unicode_len.checked_mul(2)?)?;
                if tail.len() > script_at {
                    let script = &tail[script_at..];
                    if script.len() < 70 || script[70..].iter().any(|&b| b != 0) {
                        return None;
                    }
                }
            }
            Some(s)
        }
        b"mluc" => {
            let records = u32::from_be_bytes(t.get(8..12)?.try_into().ok()?);
            let record_size = u32::from_be_bytes(t.get(12..16)?.try_into().ok()?);
            if records == 0 || records > 256 || record_size != 12 {
                return None;
            }
            // Every record validates; an English record
            // decides the name (first-record trust let
            // xxYY "sRGB" hide enUS "Display P3").
            let mut english: Vec<String> = Vec::new();
            let mut first: Option<String> = None;
            let mut seen_records: Vec<([u8; 2], [u8; 2])> = Vec::new();
            let mut string_extents: Vec<(usize, usize)> = Vec::new();
            for i in 0..records as usize {
                let at = 16 + i * 12;
                let lang = t.get(at..at + 2)?;
                let len = u32::from_be_bytes(t.get(at + 4..at + 8)?.try_into().ok()?) as usize;
                let off = u32::from_be_bytes(t.get(at + 8..at + 12)?.try_into().ok()?) as usize;
                if off < 16 + records as usize * 12
                    || len % 2 != 0
                    // Over the read cap the record voids
                    // whole, as in the desc form: a
                    // truncated mluc name manufactured
                    // "sRGB" the same way.
                    || len > 4096
                    || off.checked_add(len)? > t.len()
                {
                    return None;
                }
                let key = ([lang[0], lang[1]], [t[at + 2], t[at + 3]]);
                if seen_records.contains(&key) {
                    return None;
                }
                seen_records.push(key);
                string_extents.push((off, off + len));
                let raw = t.get(off..off + len)?;
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                let name = sanitize_profile_name(&String::from_utf16_lossy(&units))?;
                if name.is_empty() {
                    return None;
                }
                if first.is_none() {
                    first = Some(name.clone());
                }
                if lang == b"en" && !english.contains(&name) {
                    english.push(name);
                }
            }
            // Every byte past the record table is string
            // data or zero padding: gap payload named the
            // profile while riding along unaccounted.
            // Sort/merge extents and sweep once: per-byte
            // extent search was quadratic when extents
            // tiled the tag in reverse record order.
            let table_end = 16 + records as usize * 12;
            string_extents.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::with_capacity(string_extents.len());
            for (start, end) in string_extents {
                match merged.last_mut() {
                    Some((_, last_end)) if start <= *last_end => {
                        *last_end = (*last_end).max(end);
                    }
                    _ => merged.push((start, end)),
                }
            }
            let mut idx = 0usize;
            for (i, &b) in t[table_end..].iter().enumerate() {
                let at = table_end + i;
                while idx < merged.len() && at >= merged[idx].1 {
                    idx += 1;
                }
                let covered = idx < merged.len() && at >= merged[idx].0 && at < merged[idx].1;
                if b != 0 && !covered {
                    return None;
                }
            }
            match english.len() {
                1 => english.into_iter().next(),
                0 => first,
                _ => None,
            }
        }
        _ => None,
    }
}

fn parse_trc(t: &[u8]) -> Option<Trc> {
    if t.get(4..8).is_none_or(|r| r.iter().any(|&b| b != 0)) {
        return None;
    }
    match t.get(..4)? {
        b"curv" => {
            let n = u32::from_be_bytes(t.get(8..12)?.try_into().ok()?) as usize;
            // Exact body: a tail past the curve is
            // unaccounted payload, not tone data.
            let want = match n {
                0 => 12,
                1 => 14,
                _ => 12usize.checked_add(n.checked_mul(2)?)?,
            };
            // Exact, plus zero alignment padding to a
            // 4-byte boundary (embedded mAB curves).
            if t.len() < want || t.len() > (want + 3) & !3 || t[want..].iter().any(|&b| b != 0) {
                return None;
            }
            if n == 0 {
                Some(Trc::Gamma(1.0))
            } else if n == 1 {
                // u8Fixed8 gamma. Zero maps every value
                // (black included) to 1; absurd gammas are
                // forged, not tone curves.
                let v = u16::from_be_bytes(t.get(12..14)?.try_into().ok()?);
                let gamma = v as f64 / 256.0;
                if !(0.05..=10.0).contains(&gamma) {
                    return None;
                }
                Some(Trc::Gamma(gamma))
            } else {
                if n > 65536 {
                    return None;
                }
                // Preflight the byte range before allocating:
                // a 12-byte tag declaring 65536 entries must
                // not force a 512 KiB table allocation.
                if 12usize.checked_add(n.checked_mul(2)?)? > t.len() {
                    return None;
                }
                let mut table = Vec::with_capacity(n);
                for i in 0..n {
                    let v = u16::from_be_bytes(t.get(12 + i * 2..14 + i * 2)?.try_into().ok()?);
                    table.push(v as f64 / 65535.0);
                }
                // A tone curve is non-decreasing from ~0 to
                // ~1; a reversed/constant table inverts or
                // crushes the image while claiming conversion.
                if table.first().is_some_and(|v| *v > 0.05)
                    || table.last().is_some_and(|v| *v < 0.5)
                    || table.windows(2).any(|w| w[1] < w[0] - 1.0 / 65535.0)
                {
                    return None;
                }
                Some(Trc::Table(table))
            }
        }
        b"para" => {
            // Reserved pad after the function type.
            if t.get(10..12).is_none_or(|r| r.iter().any(|&b| b != 0)) {
                return None;
            }
            let kind = u16::from_be_bytes(t.get(8..10)?.try_into().ok()?);
            let nparams = [1usize, 3, 4, 5, 7].get(kind as usize).copied()?;
            let mut params = Vec::new();
            for i in 0..nparams {
                params.push(s15(t.get(12 + i * 4..)?)?);
            }
            // Gamma and slope must be positive and sane:
            // powf of a negative base is NaN, and a NaN
            // "conversion" silently renders black.
            if !(0.05..=10.0).contains(&params[0])
                || (kind >= 1 && !(0.0 < params[1] && params[1] <= 10.0))
                || params.iter().any(|v| !v.is_finite() || v.abs() > 100.0)
            {
                return None;
            }
            // Type 3/4 evaluate (aX+b)^g for X>=d: with a>0
            // the base is smallest at the breakpoint, so a
            // negative base there is a negative base on a
            // whole band of device values. The probes below
            // step over narrow bands (d=0.51, b=-0.54 hid
            // between probes and linearize() was NaN there),
            // so check the breakpoint analytically.
            if kind >= 3 {
                let d = params[4];
                if d <= 1.0 && params[1] * d.clamp(0.0, 1.0) + params[2] < -1e-9 {
                    return None;
                }
                // No downward discontinuity at the breakpoint:
                // probes step over a collapse band just above
                // d (0.45 -> 0 at d=0.53125 looked monotone at
                // 1/16 probes). An upward step is still a
                // non-decreasing curve; a collapse inverts a
                // band of values.
                if (0.0..=1.0).contains(&d) {
                    let (g, a, b, c) = (params[0], params[1], params[2], params[3]);
                    let (e, f) = if kind == 4 {
                        (params[5], params[6])
                    } else {
                        (0.0, 0.0)
                    };
                    let left = c * d + f;
                    let right = (a * d + b).max(0.0).powf(g) + e;
                    if !left.is_finite() || !right.is_finite() || right < left - 0.02 {
                        return None;
                    }
                }
            }
            // Probe the curve: type 3/4 evaluate (aX+b)^g
            // for X>=d with no base check, so b=-0.5, d=0
            // passed validation and linearize(0) was NaN —
            // a "converted" image rendered black. The curve
            // must be finite, non-negative and roughly
            // non-decreasing across the device range.
            let trc = Trc::Parametric(kind, params);
            let probes: Vec<f64> = (0..=16).map(|i| trc.linearize(i as f64 / 16.0)).collect();
            if probes
                .iter()
                .any(|v| !v.is_finite() || *v < -0.01 || *v > 4.0)
                || probes.windows(2).any(|w| w[1] < w[0] - 0.01)
            {
                return None;
            }
            Some(trc)
        }
        _ => None,
    }
}

/// sRGB primaries in D50 XYZ (ICC profile values), for recognising
/// an sRGB profile even when its description is terse.
const SRGB_PRIMARIES: [[f64; 3]; 3] = [
    [0.4360657, 0.2224885, 0.0139160],
    [0.3851471, 0.7168732, 0.0970764],
    [0.1430664, 0.0606079, 0.7140961],
];

fn trc_is_srgb_like(trc: &Trc) -> bool {
    // Compare against the sRGB EOTF at probe points: gamma
    // 2.2, the piecewise parametric form and sampled tables
    // all pass; linear (gamma 1) and print gammas do not.
    let srgb = |x: f64| {
        if x <= 0.04045 {
            x / 12.92
        } else {
            ((x + 0.055) / 1.055).powf(2.4)
        }
    };
    [0.1f64, 0.25, 0.5, 0.75, 1.0]
        .iter()
        .all(|&x| (trc.linearize(x) - srgb(x)).abs() < 0.03)
}

fn is_srgb(profile: &Profile) -> bool {
    // Primaries are authoritative when present: a wide-gamut
    // profile merely *named* "...sRGB..." (or "Not sRGB")
    // must still convert, not pass through as if it were
    // sRGB. The name is only a fallback for profiles with
    // no transform data at all. sRGB primaries with a
    // linear TRC are linear-light, not sRGB, and an A2B0
    // LUT is authoritative over both name and primaries.
    if profile.lut.is_some() || profile.has_a2b0 {
        return false;
    }
    match (&profile.primaries, &profile.trc) {
        (Some(p), Some(trc)) => {
            // sRGB primaries in a CMYK/GRAY data space do
            // not make the pixels sRGB.
            profile.space == *b"RGB "
                && p.iter()
                    .zip(SRGB_PRIMARIES.iter())
                    .all(|(a, b)| a.iter().zip(b.iter()).all(|(x, y)| (x - y).abs() < 0.01))
                && trc.iter().all(trc_is_srgb_like)
        }
        (None, None) if !profile.has_transform_data => {
            // Name-only recognition still requires an RGB
            // data space (a CMYK/GRAY profile named "sRGB"
            // is not shown-as-is sRGB) and no negation.
            // Tokenised name check: "Not  sRGB" (double
            // space), "Anti-sRGB" and "Fake sRGB" bypassed
            // the exact-substring negation list.
            let tokens: Vec<String> = profile
                .name
                .to_ascii_lowercase()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect();
            profile.space == *b"RGB "
                && tokens.iter().any(|t| t == "srgb")
                && !tokens.iter().any(|t| {
                    matches!(
                        t.as_str(),
                        "not" | "non" | "anti" | "fake" | "never" | "pseudo" | "like"
                    )
                })
        }
        _ => false,
    }
}

/// Whether the profile header describes a transform this
/// viewer may honestly apply: input/display/output class,
/// PCS XYZ or Lab, unambiguous tags.
fn profile_applicable(profile: &Profile) -> bool {
    profile.header_sane
        && !profile.duplicate_tags
        && matches!(&profile.class, b"mntr" | b"scnr" | b"prtr")
        && matches!(&profile.pcs, b"XYZ " | b"Lab ")
}

/// Inspect the embedded profile (if any) without touching pixels.
/// Conversion reported is what `apply_color_profile` would do.
/// PNG cICP colour claim: non-sRGB coding is reported
/// not-converted (never implicit sRGB passthrough), and
/// cICP beside iCCP/sRGB is ambiguous. sRGB cICP alone
/// needs no claim.
fn png_cicp_info(data: &[u8]) -> Option<ColorInfo> {
    if !crate::metadata::container_has_image(data) {
        return None;
    }
    let mut pos = 8usize;
    let (mut cicp, mut other_claim, mut seen_idat, mut seen_plte) = (None, false, false, false);
    while pos + 8 <= data.len() {
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let kind = &data[pos + 4..pos + 8];
        let body = data.get(pos + 8..pos.checked_add(8)?.checked_add(len)?)?;
        // Only claim colour from a chunk strip would keep:
        // valid enums, before PLTE/IDAT, CRC intact. An
        // invalid-enum / late / CRC-bad cICP claimed
        // primaries audit errors on and strip drops.
        let crc_ok = data
            .get(pos + 8 + len..pos + 12 + len)
            .is_some_and(|stored| {
                crate::hostile::crc32(&data[pos + 4..pos + 8 + len])
                    == u32::from_be_bytes(stored.try_into().unwrap())
            });
        match kind {
            b"cICP" => {
                if cicp.is_some()
                    || seen_idat
                    || seen_plte
                    || !crc_ok
                    || !crate::hostile::png_ancillary_value_ok(kind, body)
                {
                    return Some(ColorInfo {
                        name: "PNG cICP (malformed)".into(),
                        source: "PNG cICP",
                        conversion: Conversion::NotConverted,
                    });
                }
                cicp = Some([body[0], body[1], body[2], body[3]]);
            }
            b"iCCP" | b"sRGB" => {
                if crc_ok {
                    other_claim = true;
                }
            }
            b"PLTE" => seen_plte = true,
            b"IDAT" => seen_idat = true,
            b"IEND" => break,
            _ => {}
        }
        pos = pos.checked_add(12 + len)?;
    }
    let cicp = cicp?;
    if cicp == [1, 13, 0, 1] && !other_claim {
        return None;
    }
    Some(ColorInfo {
        name: format!("PNG cICP primaries {} transfer {}", cicp[0], cicp[1]),
        source: "PNG cICP",
        conversion: Conversion::NotConverted,
    })
}

pub fn color_info(data: &[u8]) -> Option<ColorInfo> {
    if data.starts_with(b"qoif") {
        // QOI colorspace byte: 0 = sRGB, 1 = linear. The
        // claim needs a QOI header to attach to: magic +
        // a colorspace byte on a stub (or zero dimensions)
        // is not a linear image that was converted.
        if data.len() < 14 + 8 {
            return None;
        }
        let w = u32::from_be_bytes(data[4..8].try_into().ok()?);
        let h = u32::from_be_bytes(data[8..12].try_into().ok()?);
        if w == 0 || h == 0 || !matches!(data[12], 3 | 4) {
            return None;
        }
        // The claim needs a stream the decoder could
        // accept: end marker present and a pixel count
        // the op stream can produce (RUN yields at most
        // 62 pixels per body byte). A header stub claiming
        // gigapixels is not a converted image.
        if data[data.len() - 8..] != [0, 0, 0, 0, 0, 0, 0, 1] {
            return None;
        }
        let pixels = w as u64 * h as u64;
        let body = (data.len() - 14 - 8) as u64;
        if pixels > 100_000_000 || pixels > body.saturating_mul(62) {
            return None;
        }
        // The op stream itself must decode: a truncated
        // RGB op or a run overrunning the image passed
        // the plausibility checks and claimed converted.
        match crate::formats::decode_qoi(data) {
            Ok(img) if img.width == w && img.height == h => {}
            _ => return None,
        }
        return match data.get(13) {
            Some(1) => Some(ColorInfo {
                name: "QOI linear".into(),
                source: "QOI header",
                conversion: Conversion::ConvertedToSrgb,
            }),
            _ => None,
        };
    }
    if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        if let Some(info) = png_cicp_info(data) {
            return Some(info);
        }
    }
    let (bytes, source) = extract_icc(data)?;
    let profile = parse_profile(&bytes)?;
    let conversion = if !profile_applicable(&profile) {
        Conversion::NotConverted
    } else if is_srgb(&profile) {
        Conversion::SrgbPassthrough
    } else if profile.space == *b"RGB "
        && (profile.lut.is_some()
            // An unparseable A2B0 is authoritative: matrix
            // fallback claimed conversion past it.
            || (!profile.has_a2b0
                && profile.pcs == *b"XYZ "
                && profile.primaries.is_some()
                && profile.trc.is_some()))
    {
        Conversion::ConvertedToSrgb
    } else {
        Conversion::NotConverted
    };
    Some(ColorInfo {
        name: profile.name,
        source,
        conversion,
    })
}

/// Convert display pixels to sRGB when an embedded matrix/TRC
/// profile (or QOI-linear) says they are not already sRGB.
/// Returns the (possibly unchanged) image and profile info.
pub fn apply_color_profile(data: &[u8], mut img: Image) -> (Image, Option<ColorInfo>) {
    let Some(info) = color_info(data) else {
        return (img, None);
    };
    match info.conversion {
        Conversion::ConvertedToSrgb if info.source == "QOI header" => {
            for p in &mut img.pixels {
                let enc = |c: u32| -> u32 {
                    let l = c as f64 / 255.0;
                    let s = if l <= 0.0031308 {
                        12.92 * l
                    } else {
                        1.055 * l.powf(1.0 / 2.4) - 0.055
                    };
                    (s.clamp(0.0, 1.0) * 255.0).round() as u32
                };
                *p = (*p & 0xFF00_0000)
                    | (enc((*p >> 16) & 0xFF) << 16)
                    | (enc((*p >> 8) & 0xFF) << 8)
                    | enc(*p & 0xFF);
            }
        }
        Conversion::ConvertedToSrgb => {
            if let Some((bytes, _)) = extract_icc(data) {
                if let Some(profile) = parse_profile(&bytes) {
                    if let Some(lut) = &profile.lut {
                        convert_lut(&mut img, lut);
                    } else if let (Some(prim), Some(trc)) = (profile.primaries, profile.trc) {
                        convert_matrix(&mut img, &prim, &trc);
                    }
                }
            }
        }
        _ => {}
    }
    (img, Some(info))
}

fn xyz50_to_pixel(xyz50: [f64; 3]) -> u32 {
    const ADAPT: [[f64; 3]; 3] = [
        [0.9555766, -0.0230393, 0.0631636],
        [-0.0282895, 1.0099416, 0.0210077],
        [0.0122982, -0.0204830, 1.3299098],
    ];
    const XYZ_TO_SRGB: [[f64; 3]; 3] = [
        [3.2404542, -1.5371385, -0.4985314],
        [-0.9692660, 1.8760108, 0.0415560],
        [0.0556434, -0.2040259, 1.0572252],
    ];
    let mul = |m: &[[f64; 3]; 3], v: [f64; 3]| -> [f64; 3] {
        [
            m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
            m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
            m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
        ]
    };
    let lin = mul(&XYZ_TO_SRGB, mul(&ADAPT, xyz50));
    let enc = |l: f64| -> u32 {
        let l = l.clamp(0.0, 1.0);
        let s = if l <= 0.0031308 {
            12.92 * l
        } else {
            1.055 * l.powf(1.0 / 2.4) - 0.055
        };
        (s.clamp(0.0, 1.0) * 255.0).round() as u32
    };
    (enc(lin[0]) << 16) | (enc(lin[1]) << 8) | enc(lin[2])
}

fn convert_lut(img: &mut Image, lut: &LutKind) {
    // Cache per distinct colour: photos repeat colours, CLUT
    // trilinear per pixel is the expensive path.
    // Bounded cache: a hostile photo can carry millions of
    // distinct colours; past the cap, convert uncached.
    let mut cache = std::collections::HashMap::new();
    for p in &mut img.pixels {
        let rgb = *p & 0x00FF_FFFF;
        if cache.len() >= 1 << 16 && !cache.contains_key(&rgb) {
            let xyz = lut.eval_xyz50([
                ((rgb >> 16) & 0xFF) as f64 / 255.0,
                ((rgb >> 8) & 0xFF) as f64 / 255.0,
                (rgb & 0xFF) as f64 / 255.0,
            ]);
            *p = (*p & 0xFF00_0000) | xyz50_to_pixel(xyz);
            continue;
        }
        let out = *cache.entry(rgb).or_insert_with(|| {
            xyz50_to_pixel(lut.eval_xyz50([
                ((rgb >> 16) & 0xFF) as f64 / 255.0,
                ((rgb >> 8) & 0xFF) as f64 / 255.0,
                (rgb & 0xFF) as f64 / 255.0,
            ]))
        });
        *p = (*p & 0xFF00_0000) | out;
    }
}

fn convert_matrix(img: &mut Image, prim: &[[f64; 3]; 3], trc: &[Trc; 3]) {
    // Bradford D50 -> D65, then XYZ -> linear sRGB (IEC 61966-2-1).
    const ADAPT: [[f64; 3]; 3] = [
        [0.9555766, -0.0230393, 0.0631636],
        [-0.0282895, 1.0099416, 0.0210077],
        [0.0122982, -0.0204830, 1.3299098],
    ];
    const XYZ_TO_SRGB: [[f64; 3]; 3] = [
        [3.2404542, -1.5371385, -0.4985314],
        [-0.9692660, 1.8760108, 0.0415560],
        [0.0556434, -0.2040259, 1.0572252],
    ];
    let mul = |m: &[[f64; 3]; 3], v: [f64; 3]| -> [f64; 3] {
        [
            m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
            m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
            m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
        ]
    };
    // LUT per channel for the TRC so big photos stay fast.
    let luts: [Vec<f64>; 3] = std::array::from_fn(|c| {
        (0..256)
            .map(|i| trc[c].linearize(i as f64 / 255.0))
            .collect()
    });
    for p in &mut img.pixels {
        let lin = [
            luts[0][((*p >> 16) & 0xFF) as usize],
            luts[1][((*p >> 8) & 0xFF) as usize],
            luts[2][(*p & 0xFF) as usize],
        ];
        let xyz50 = [
            prim[0][0] * lin[0] + prim[1][0] * lin[1] + prim[2][0] * lin[2],
            prim[0][1] * lin[0] + prim[1][1] * lin[1] + prim[2][1] * lin[2],
            prim[0][2] * lin[0] + prim[1][2] * lin[1] + prim[2][2] * lin[2],
        ];
        let lin_srgb = mul(&XYZ_TO_SRGB, mul(&ADAPT, xyz50));
        let enc = |l: f64| -> u32 {
            let l = l.clamp(0.0, 1.0);
            let s = if l <= 0.0031308 {
                12.92 * l
            } else {
                1.055 * l.powf(1.0 / 2.4) - 0.055
            };
            (s.clamp(0.0, 1.0) * 255.0).round() as u32
        };
        *p = (*p & 0xFF00_0000)
            | (enc(lin_srgb[0]) << 16)
            | (enc(lin_srgb[1]) << 8)
            | enc(lin_srgb[2]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal matrix/TRC ICC profile with the given
    /// description and primaries, gamma 2.2 TRCs.
    pub(super) fn make_profile(name: &str, prim: [[f64; 3]; 3]) -> Vec<u8> {
        let mut tags: Vec<(&[u8; 4], Vec<u8>)> = Vec::new();
        let mut desc = b"desc".to_vec();
        desc.extend([0; 4]);
        desc.extend(((name.len() + 1) as u32).to_be_bytes());
        desc.extend(name.bytes());
        desc.push(0);
        tags.push((b"desc", desc));
        for (sig, col) in [(b"rXYZ", prim[0]), (b"gXYZ", prim[1]), (b"bXYZ", prim[2])] {
            let mut t = b"XYZ ".to_vec();
            t.extend([0; 4]);
            for v in col {
                t.extend(((v * 65536.0) as i32).to_be_bytes());
            }
            tags.push((sig, t));
        }
        for sig in [b"rTRC", b"gTRC", b"bTRC"] {
            let mut t = b"curv".to_vec();
            t.extend([0; 4]);
            t.extend(1u32.to_be_bytes());
            t.extend((0x0233u16).to_be_bytes()); // 2.199 gamma u8Fixed8
            tags.push((sig, t));
        }
        let header = 128usize;
        let table = 4 + tags.len() * 12;
        let mut out = vec![0u8; header + table];
        out[12..16].copy_from_slice(b"mntr");
        out[16..20].copy_from_slice(b"RGB ");
        out[20..24].copy_from_slice(b"XYZ ");
        out[36..40].copy_from_slice(b"acsp");
        out[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
        let mut off = header + table;
        for (i, (sig, body)) in tags.iter().enumerate() {
            let e = 132 + i * 12;
            out[e..e + 4].copy_from_slice(*sig);
            out[e + 4..e + 8].copy_from_slice(&(off as u32).to_be_bytes());
            out[e + 8..e + 12].copy_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            off += body.len();
            while out.len() % 4 != 0 {
                out.push(0);
                off += 1;
            }
        }
        let size = out.len() as u32;
        out[0..4].copy_from_slice(&size.to_be_bytes());
        out
    }

    fn jpeg_with_icc(profile: &[u8]) -> Vec<u8> {
        let mut d = vec![0xFF, 0xD8];
        let seg_len = 2 + 12 + 2 + profile.len();
        d.extend([0xFF, 0xE2]);
        d.extend((seg_len as u16).to_be_bytes());
        d.extend(b"ICC_PROFILE\0");
        d.extend([1, 1]);
        d.extend(profile);
        d.extend([
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        d
    }

    #[test]
    fn srgb_profile_passthrough_and_p3_converts() {
        let srgb = jpeg_with_icc(&make_profile("sRGB IEC61966-2.1", SRGB_PRIMARIES));
        let info = color_info(&srgb).unwrap();
        assert_eq!(info.conversion, Conversion::SrgbPassthrough);
        let img = Image::new(1, 1, vec![0xFF80_4020]);
        let (out, _) = apply_color_profile(&srgb, img.clone());
        assert_eq!(out.pixels, img.pixels);

        // Display P3 primaries (D50): saturated red maps inside
        // sRGB gamut (clamped), white stays white, gray stays gray.
        let p3 = [
            [0.5151, 0.2412, -0.0011],
            [0.2919, 0.6922, 0.0419],
            [0.1572, 0.0666, 0.7841],
        ];
        let data = jpeg_with_icc(&make_profile("Display P3", p3));
        let info = color_info(&data).unwrap();
        assert_eq!(info.name, "Display P3");
        assert_eq!(info.conversion, Conversion::ConvertedToSrgb);
        let img = Image::new(3, 1, vec![0xFFFF_FFFF, 0xFF80_8080, 0xFFFF_0000]);
        let (out, _) = apply_color_profile(&data, img);
        let ch = |p: u32, s: u32| ((p >> s) & 0xFF) as i32;
        assert!((ch(out.pixels[0], 16) - 255).abs() <= 2);
        assert!((ch(out.pixels[1], 16) - ch(out.pixels[1], 8)).abs() <= 2);
        assert!((ch(out.pixels[1], 8) - ch(out.pixels[1], 0)).abs() <= 2);
        assert!(ch(out.pixels[2], 16) > 240 && ch(out.pixels[2], 8) < 80);
    }

    #[test]
    fn a2b0_lut16_xyz_converts_and_hostile_refused() {
        // Grid-2 CLUT whose corners are the sRGB primaries' XYZ
        // (D50); identity input/output tables, identity matrix.
        let enc = |xyz: [f64; 3]| -> [u16; 3] {
            xyz.map(|v| (v * 32768.0).round().clamp(0.0, 65535.0) as u16)
        };
        let (r, g, b) = (SRGB_PRIMARIES[0], SRGB_PRIMARIES[1], SRGB_PRIMARIES[2]);
        let add = |a: [f64; 3], c: [f64; 3]| [a[0] + c[0], a[1] + c[1], a[2] + c[2]];
        let corners = [
            [0.0, 0.0, 0.0],
            b,
            g,
            add(g, b),
            r,
            add(r, b),
            add(r, g),
            add(add(r, g), b),
        ];
        let mut lut = b"mft2".to_vec();
        lut.extend([0; 4]);
        lut.extend([3, 3, 2, 0]);
        for i in 0..9 {
            let v = if i % 4 == 0 { 65536i32 } else { 0 };
            lut.extend(v.to_be_bytes());
        }
        lut.extend(2u16.to_be_bytes());
        lut.extend(2u16.to_be_bytes());
        for _ in 0..3 {
            lut.extend(0u16.to_be_bytes());
            lut.extend(65535u16.to_be_bytes());
        }
        for c in corners {
            for v in enc(c) {
                lut.extend(v.to_be_bytes());
            }
        }
        for _ in 0..3 {
            lut.extend(0u16.to_be_bytes());
            lut.extend(65535u16.to_be_bytes());
        }
        // Profile: desc + A2B0 only (no primaries/TRC).
        let mut desc = b"desc".to_vec();
        desc.extend([0; 4]);
        desc.extend(9u32.to_be_bytes());
        desc.extend(b"LUT Test\0");
        let tags: [(&[u8; 4], Vec<u8>); 2] = [(b"desc", desc), (b"A2B0", lut)];
        let mut prof = vec![0u8; 128 + 4 + tags.len() * 12];
        prof[12..16].copy_from_slice(b"mntr");
        prof[16..20].copy_from_slice(b"RGB ");
        prof[20..24].copy_from_slice(b"XYZ ");
        prof[36..40].copy_from_slice(b"acsp");
        prof[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
        let mut off = prof.len();
        for (i, (sig, body)) in tags.iter().enumerate() {
            let e = 132 + i * 12;
            prof[e..e + 4].copy_from_slice(*sig);
            prof[e + 4..e + 8].copy_from_slice(&(off as u32).to_be_bytes());
            prof[e + 8..e + 12].copy_from_slice(&(body.len() as u32).to_be_bytes());
            prof.extend_from_slice(body);
            off += body.len();
            while prof.len() % 4 != 0 {
                prof.push(0);
                off += 1;
            }
        }
        let size = prof.len() as u32;
        prof[0..4].copy_from_slice(&size.to_be_bytes());
        let data = jpeg_with_icc(&prof);
        let info = color_info(&data).unwrap();
        assert_eq!(info.conversion, Conversion::ConvertedToSrgb);
        let img = Image::new(2, 1, vec![0xFFFF_FFFF, 0xFF00_0000]);
        let (out, _) = apply_color_profile(&data, img);
        let ch = |p: u32, sh: u32| ((p >> sh) & 0xFF) as i32;
        assert!(
            (ch(out.pixels[0], 16) - 255).abs() <= 3,
            "{:08x}",
            out.pixels[0]
        );
        assert!(ch(out.pixels[1], 16) <= 3 && ch(out.pixels[1], 8) <= 3);
        // Truncated CLUT: named not-converted, never panic.
        let mut bad = prof.clone();
        bad.truncate(bad.len() - 40);
        let size = bad.len() as u32;
        bad[0..4].copy_from_slice(&size.to_be_bytes());
        // Tag table still points past EOF for A2B0 body tail; the
        // parser must refuse rather than slice.
        if let Some(info) = color_info(&jpeg_with_icc(&bad)) {
            assert_eq!(info.conversion, Conversion::NotConverted);
        }
        assert!(parse_lut(b"mft2", false).is_none());
        assert!(parse_lut(b"mAB ", false).is_none());
    }

    #[test]
    fn mab_a2b0_xyz_and_lab_convert() {
        // mAB with identity A/M/B curves, identity matrix and
        // a 2^3 CLUT whose nodes are the sRGB primaries' D50
        // XYZ (encoded /2), so red/white/black round-trip.
        let identity_curves = |out: &mut Vec<u8>| {
            for _ in 0..3 {
                out.extend(b"curv");
                out.extend([0; 4]);
                out.extend(0u32.to_be_bytes()); // identity
            }
        };
        let build = |pcs_lab: bool| -> Vec<u8> {
            let mut mab = vec![0u8; 32];
            mab[0..4].copy_from_slice(b"mAB ");
            mab[8] = 3;
            mab[9] = 3;
            let mut offsets = [0u32; 5];
            // B curves, matrix, M curves, CLUT, A curves.
            offsets[0] = mab.len() as u32;
            identity_curves(&mut mab);
            offsets[1] = mab.len() as u32;
            for r in 0..3 {
                for c in 0..3 {
                    let v: i32 = if r == c { 65536 } else { 0 };
                    mab.extend(v.to_be_bytes());
                }
            }
            mab.extend([0; 12]); // offsets
            offsets[2] = mab.len() as u32;
            identity_curves(&mut mab);
            offsets[3] = mab.len() as u32;
            let mut grid = [0u8; 16];
            grid[0] = 2;
            grid[1] = 2;
            grid[2] = 2;
            mab.extend(grid);
            mab.push(1); // precision u8
            mab.extend([0; 3]);
            for r in 0..2 {
                for g in 0..2 {
                    for b in 0..2 {
                        if pcs_lab {
                            // Only black/white corners matter
                            // for this test; others mid-gray.
                            let l = if r + g + b == 3 {
                                255
                            } else if r + g + b == 0 {
                                0
                            } else {
                                128
                            };
                            mab.extend([l, 128, 128]);
                        } else {
                            let xyz = [
                                r as f64 * SRGB_PRIMARIES[0][0]
                                    + g as f64 * SRGB_PRIMARIES[1][0]
                                    + b as f64 * SRGB_PRIMARIES[2][0],
                                r as f64 * SRGB_PRIMARIES[0][1]
                                    + g as f64 * SRGB_PRIMARIES[1][1]
                                    + b as f64 * SRGB_PRIMARIES[2][1],
                                r as f64 * SRGB_PRIMARIES[0][2]
                                    + g as f64 * SRGB_PRIMARIES[1][2]
                                    + b as f64 * SRGB_PRIMARIES[2][2],
                            ];
                            for v in xyz {
                                mab.push((v / 2.0 * 255.0).round() as u8);
                            }
                        }
                    }
                }
            }
            offsets[4] = mab.len() as u32;
            identity_curves(&mut mab);
            for (i, off) in offsets.iter().enumerate() {
                mab[12 + i * 4..16 + i * 4].copy_from_slice(&off.to_be_bytes());
            }
            // Profile: desc + A2B0(mAB).
            let mut desc = b"desc".to_vec();
            desc.extend([0; 4]);
            desc.extend(9u32.to_be_bytes());
            desc.extend(b"mAB Test\0");
            let tags: [(&[u8; 4], Vec<u8>); 2] = [(b"desc", desc), (b"A2B0", mab)];
            let mut prof = vec![0u8; 128 + 4 + tags.len() * 12];
            prof[12..16].copy_from_slice(b"mntr");
            prof[16..20].copy_from_slice(b"RGB ");
            prof[20..24].copy_from_slice(if pcs_lab { b"Lab " } else { b"XYZ " });
            prof[36..40].copy_from_slice(b"acsp");
            prof[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
            let mut off = prof.len();
            for (i, (sig, body)) in tags.iter().enumerate() {
                let e = 132 + i * 12;
                prof[e..e + 4].copy_from_slice(*sig);
                prof[e + 4..e + 8].copy_from_slice(&(off as u32).to_be_bytes());
                prof[e + 8..e + 12].copy_from_slice(&(body.len() as u32).to_be_bytes());
                prof.extend_from_slice(body);
                off += body.len();
                while prof.len() % 4 != 0 {
                    prof.push(0);
                    off += 1;
                }
            }
            let size = prof.len() as u32;
            prof[0..4].copy_from_slice(&size.to_be_bytes());
            prof
        };
        for pcs_lab in [false, true] {
            let data = jpeg_with_icc(&build(pcs_lab));
            let info = color_info(&data).unwrap();
            assert_eq!(
                info.conversion,
                Conversion::ConvertedToSrgb,
                "lab={pcs_lab}"
            );
            let img = Image::new(3, 1, vec![0xFFFF_FFFF, 0xFF00_0000, 0xFFFF_0000]);
            let (out, _) = apply_color_profile(&data, img);
            let ch = |p: u32, sh: u32| ((p >> sh) & 0xFF) as i32;
            assert!(
                (ch(out.pixels[0], 16) - 255).abs() <= 4,
                "white {:08x} lab={pcs_lab}",
                out.pixels[0]
            );
            assert!(ch(out.pixels[1], 16) <= 4, "black {:08x}", out.pixels[1]);
            if !pcs_lab {
                assert!(
                    (ch(out.pixels[2], 16) - 255).abs() <= 6,
                    "red {:08x}",
                    out.pixels[2]
                );
                assert!(
                    ch(out.pixels[2], 8) <= 16 && ch(out.pixels[2], 0) <= 16,
                    "red {:08x}",
                    out.pixels[2]
                ); // u8 CLUT quantization
            }
        }
        // Hostile mAB headers refuse, never panic.
        assert!(parse_mab(b"mAB ", false).is_none());
        let mut bad = build(false);
        bad.truncate(bad.len() / 2);
        let size = bad.len() as u32;
        bad[0..4].copy_from_slice(&size.to_be_bytes());
        if let Some(info) = color_info(&jpeg_with_icc(&bad)) {
            assert_eq!(info.conversion, Conversion::NotConverted);
        }
    }

    #[test]
    fn extraction_containers_and_hostile() {
        let profile = make_profile("Test RGB", SRGB_PRIMARIES);
        // WebP ICCP (extended file: VP8X first, ICC flag).
        let mut webp = b"RIFF".to_vec();
        webp.extend(0u32.to_le_bytes());
        webp.extend(b"WEBP");
        webp.extend(b"VP8X");
        webp.extend(10u32.to_le_bytes());
        webp.extend([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        webp.extend(b"ICCP");
        webp.extend((profile.len() as u32).to_le_bytes());
        webp.extend(&profile);
        if profile.len() % 2 == 1 {
            webp.push(0);
        }
        webp.extend(b"VP8L");
        webp.extend(5u32.to_le_bytes());
        webp.extend([0x2f, 0, 0, 0, 0, 0]);
        assert_eq!(extract_icc(&webp).unwrap().0, profile);
        // No profile / garbage: None, never panic.
        assert!(color_info(b"plain bytes").is_none());
        assert!(color_info(&[0xFF, 0xD8, 0xFF, 0xE2, 0, 3, 1]).is_none());
        let mut bad = jpeg_with_icc(&profile);
        bad.truncate(bad.len() / 2);
        assert!(color_info(&bad).is_none());
        // Hostile short tags: named None, never a slicing panic.
        assert!(parse_desc(&[1, 2]).is_none());
        assert!(parse_trc(&[1]).is_none());
        assert!(parse_trc(b"curv").is_none());
        // QOI linear reported + converted (mid linear -> brighter sRGB).
        let mut qoi = b"qoif".to_vec();
        qoi.extend([0, 0, 0, 1, 0, 0, 0, 1, 3, 1]);
        qoi.push(0xC0); // RUN of 1 pixel
        qoi.extend([0, 0, 0, 0, 0, 0, 0, 1]); // end marker
        let info = color_info(&qoi).unwrap();
        assert_eq!(info.conversion, Conversion::ConvertedToSrgb);
        let (out, _) = apply_color_profile(&qoi, Image::new(1, 1, vec![0xFF80_8080]));
        assert!(((out.pixels[0] >> 16) & 0xFF) > 0x80);
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    #[test]
    fn srgb_name_does_not_override_wide_gamut_primaries() {
        // Display-P3 primaries with a name containing "sRGB":
        // primaries are authoritative, so this must convert,
        // not pass through as if it were sRGB.
        let p3 = [
            [0.5151, 0.2412, -0.0011],
            [0.2919, 0.6922, 0.0419],
            [0.1572, 0.0666, 0.7841],
        ];
        let profile = tests::make_profile("Not sRGB (Display P3)", p3);
        let parsed = parse_profile(&profile).unwrap();
        assert!(!is_srgb(&parsed));
    }

    #[test]
    fn truncated_profile_declared_size_refused() {
        let srgb = [
            [0.4360657, 0.2224885, 0.0139160],
            [0.3851471, 0.7168732, 0.0970764],
            [0.1430664, 0.0606079, 0.7140961],
        ];
        let mut profile = tests::make_profile("sRGB", srgb);
        // Claim 4 more bytes than are present.
        let declared = u32::from_be_bytes(profile[0..4].try_into().unwrap()) + 4;
        profile[0..4].copy_from_slice(&declared.to_be_bytes());
        assert!(parse_profile(&profile).is_none());
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn desc_tag(name: &str) -> Vec<u8> {
        let mut t = b"desc".to_vec();
        t.extend([0; 4]);
        t.extend(((name.len() + 1) as u32).to_be_bytes());
        t.extend(name.bytes());
        t.push(0);
        t
    }

    fn curv_gamma(gamma_x256: u16) -> Vec<u8> {
        let mut t = b"curv".to_vec();
        t.extend([0; 4]);
        t.extend(1u32.to_be_bytes());
        t.extend(gamma_x256.to_be_bytes());
        t
    }

    fn xyz_tag(col: [f64; 3]) -> Vec<u8> {
        let mut t = b"XYZ ".to_vec();
        t.extend([0; 4]);
        for v in col {
            t.extend(((v * 65536.0) as i32).to_be_bytes());
        }
        t
    }

    /// Generic profile builder: class/space/PCS are parameters
    /// so forged-header cases can be expressed directly.
    fn profile(
        class: &[u8; 4],
        space: &[u8; 4],
        pcs: &[u8; 4],
        tags: Vec<(&[u8; 4], Vec<u8>)>,
    ) -> Vec<u8> {
        let mut out = vec![0u8; 128 + 4 + tags.len() * 12];
        out[12..16].copy_from_slice(class);
        out[16..20].copy_from_slice(space);
        out[20..24].copy_from_slice(pcs);
        out[36..40].copy_from_slice(b"acsp");
        out[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
        let mut off = out.len();
        for (i, (sig, body)) in tags.iter().enumerate() {
            let e = 132 + i * 12;
            out[e..e + 4].copy_from_slice(*sig);
            out[e + 4..e + 8].copy_from_slice(&(off as u32).to_be_bytes());
            out[e + 8..e + 12].copy_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            off += body.len();
            while out.len() % 4 != 0 {
                out.push(0);
                off += 1;
            }
        }
        let size = out.len() as u32;
        out[0..4].copy_from_slice(&size.to_be_bytes());
        out
    }

    fn jpeg(profile: &[u8]) -> Vec<u8> {
        let mut d = vec![0xFF, 0xD8, 0xFF, 0xE2];
        d.extend(((2 + 12 + 2 + profile.len()) as u16).to_be_bytes());
        d.extend(b"ICC_PROFILE\0");
        d.extend([1, 1]);
        d.extend(profile);
        d.extend([
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        d
    }

    fn matrix_tags(
        name: &str,
        prim: [[f64; 3]; 3],
        gamma_x256: u16,
    ) -> Vec<(&'static [u8; 4], Vec<u8>)> {
        vec![
            (b"desc", desc_tag(name)),
            (b"rXYZ", xyz_tag(prim[0])),
            (b"gXYZ", xyz_tag(prim[1])),
            (b"bXYZ", xyz_tag(prim[2])),
            (b"rTRC", curv_gamma(gamma_x256)),
            (b"gTRC", curv_gamma(gamma_x256)),
            (b"bTRC", curv_gamma(gamma_x256)),
        ]
    }

    fn identity_curves() -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..3 {
            out.extend(b"curv");
            out.extend([0; 4]);
            out.extend(0u32.to_be_bytes());
        }
        out
    }

    /// mAB with caller-chosen stages present. Stage order in
    /// the header is B, matrix, M, CLUT, A.
    fn mab(stages: [bool; 5]) -> Vec<u8> {
        let mut t = vec![0u8; 32];
        t[0..4].copy_from_slice(b"mAB ");
        t[8] = 3;
        t[9] = 3;
        let mut offsets = [0u32; 5];
        for (i, present) in stages.iter().enumerate() {
            if !present {
                continue;
            }
            offsets[i] = t.len() as u32;
            match i {
                0 | 2 | 4 => t.extend(identity_curves()),
                1 => {
                    for r in 0..3 {
                        for c in 0..3 {
                            let v: i32 = if r == c { 65536 } else { 0 };
                            t.extend(v.to_be_bytes());
                        }
                    }
                    t.extend([0; 12]);
                }
                _ => {
                    let mut grid = [0u8; 16];
                    grid[0] = 2;
                    grid[1] = 2;
                    grid[2] = 2;
                    t.extend(grid);
                    t.push(1);
                    t.extend([0; 3]);
                    t.extend([128u8; 24]);
                }
            }
        }
        for (i, off) in offsets.iter().enumerate() {
            t[12 + i * 4..16 + i * 4].copy_from_slice(&off.to_be_bytes());
        }
        t
    }

    fn mab_profile(stages: [bool; 5]) -> Vec<u8> {
        jpeg(&profile(
            b"mntr",
            b"RGB ",
            b"XYZ ",
            vec![(b"desc", desc_tag("mAB proof")), (b"A2B0", mab(stages))],
        ))
    }

    #[test]
    fn parametric_type4_parameter_order() {
        // ICC.1 parametricType 4: params [g,a,b,c,d,e,f],
        // Y=(aX+b)^g+e for X>=d, else Y=cX+f.
        let mut t = b"para".to_vec();
        t.extend([0; 4]);
        t.extend(4u16.to_be_bytes());
        t.extend([0; 2]);
        for v in [2.0f64, 1.0, 0.0, 0.1, 0.5, 0.2, 0.3] {
            t.extend(((v * 65536.0) as i32).to_be_bytes());
        }
        let trc = parse_trc(&t).expect("para type 4 parses");
        assert!(
            (trc.linearize(0.25) - 0.325).abs() < 1e-4,
            "{}",
            trc.linearize(0.25)
        );
        assert!(
            (trc.linearize(0.75) - 0.7625).abs() < 1e-4,
            "{}",
            trc.linearize(0.75)
        );
        assert!(
            (trc.linearize(0.5) - 0.45).abs() < 1e-4,
            "{}",
            trc.linearize(0.5)
        );
    }

    #[test]
    fn parametric_all_types_known_values() {
        let para = |kind: u16, params: &[f64]| {
            let mut t = b"para".to_vec();
            t.extend([0; 4]);
            t.extend(kind.to_be_bytes());
            t.extend([0; 2]);
            for v in params {
                t.extend(((v * 65536.0) as i32).to_be_bytes());
            }
            parse_trc(&t).unwrap()
        };
        // Type 0: Y=X^g. Type 1: Y=(aX+b)^g for X>=-b/a else 0.
        assert!((para(0, &[2.0]).linearize(0.5) - 0.25).abs() < 1e-4);
        assert!((para(1, &[2.0, 1.0, 0.0]).linearize(0.5) - 0.25).abs() < 1e-4);
        assert_eq!(para(1, &[2.0, 1.0, -0.5]).linearize(0.25), 0.0);
        // Type 2: Y=(aX+b)^g+c. Type 3: piecewise at d.
        assert!((para(2, &[2.0, 1.0, 0.0, 0.1]).linearize(0.5) - 0.35).abs() < 1e-4);
        let t3 = para(3, &[2.0, 1.0, 0.0, 0.1, 0.5]);
        assert!((t3.linearize(0.25) - 0.025).abs() < 1e-4);
        assert!((t3.linearize(0.75) - 0.5625).abs() < 1e-4);
    }

    #[test]
    fn srgb_primaries_with_linear_trc_must_convert() {
        // sRGB primaries + gamma 1.0 is linear-light, not sRGB:
        // passthrough would show mid gray far too dark.
        let data = jpeg(&profile(
            b"mntr",
            b"RGB ",
            b"XYZ ",
            matrix_tags("Linear sRGB primaries", SRGB_PRIMARIES, 0x0100),
        ));
        let info = color_info(&data).unwrap();
        assert_eq!(info.conversion, Conversion::ConvertedToSrgb);
        let (out, _) = apply_color_profile(&data, Image::new(1, 1, vec![0xFF80_8080]));
        let gray = (out.pixels[0] >> 16) & 0xFF;
        assert!(gray > 170, "linear 128 should brighten, got {gray}");
    }

    #[test]
    fn srgb_name_with_lut_must_not_pass_through() {
        // No primaries, name says sRGB, but an A2B0 LUT is the
        // authoritative transform and must run.
        let data = jpeg(&profile(
            b"mntr",
            b"RGB ",
            b"XYZ ",
            vec![
                (b"desc", desc_tag("sRGB-ish LUT")),
                (b"A2B0", mab([true, false, false, false, false])),
            ],
        ));
        assert_eq!(
            color_info(&data).unwrap().conversion,
            Conversion::ConvertedToSrgb
        );
    }

    #[test]
    fn mab_illegal_stage_combinations_refused() {
        // Legal: B; M+matrix+B; A+CLUT+B; A+CLUT+M+matrix+B.
        for stages in [
            [true, false, false, false, false],
            [true, true, true, false, false],
            [true, false, false, true, true],
            [true, true, true, true, true],
        ] {
            assert_eq!(
                color_info(&mab_profile(stages)).unwrap().conversion,
                Conversion::ConvertedToSrgb,
                "legal {stages:?}"
            );
        }
        // Illegal: anything without B, A without CLUT, CLUT
        // without A, matrix without M (or M without matrix).
        for stages in [
            [false, false, false, false, true],
            [false, false, false, true, false],
            [false, true, false, false, false],
            [false, false, true, false, false],
            [false, false, false, true, true],
            [true, true, false, false, false],
            [true, false, true, false, false],
            [true, false, false, false, true],
            [true, false, false, true, false],
            [false, false, false, false, false],
        ] {
            assert_eq!(
                color_info(&mab_profile(stages)).unwrap().conversion,
                Conversion::NotConverted,
                "illegal {stages:?}"
            );
        }
    }

    #[test]
    fn pcs_and_profile_class_validated() {
        let p3 = [
            [0.5151, 0.2412, -0.0011],
            [0.2919, 0.6922, 0.0419],
            [0.1572, 0.0666, 0.7841],
        ];
        for (class, pcs) in [
            (b"mntr", b"CMYK"),
            (b"mntr", b"RGB "),
            (b"link", b"XYZ "),
            (b"spac", b"XYZ "),
            (b"nmcl", b"XYZ "),
            (b"abst", b"Lab "),
        ] {
            let data = jpeg(&profile(
                class,
                b"RGB ",
                pcs,
                matrix_tags("Forged", p3, 0x0233),
            ));
            assert_eq!(
                color_info(&data).unwrap().conversion,
                Conversion::NotConverted,
                "class {:?} pcs {:?}",
                std::str::from_utf8(class),
                std::str::from_utf8(pcs)
            );
        }
        // Input/output/display classes with XYZ PCS convert.
        for class in [b"mntr", b"scnr", b"prtr"] {
            let data = jpeg(&profile(
                class,
                b"RGB ",
                b"XYZ ",
                matrix_tags("P3", p3, 0x0233),
            ));
            assert_eq!(
                color_info(&data).unwrap().conversion,
                Conversion::ConvertedToSrgb
            );
        }
    }

    #[test]
    fn duplicate_icc_tags_are_ambiguous_not_first_wins() {
        let p3_red = [0.5151, 0.2412, -0.0011];
        let mut tags = matrix_tags("Dup", SRGB_PRIMARIES, 0x0233);
        // Second rXYZ (P3 red) after the sRGB one: order must
        // not decide passthrough vs conversion.
        tags.push((b"rXYZ", xyz_tag(p3_red)));
        let data = jpeg(&profile(b"mntr", b"RGB ", b"XYZ ", tags));
        assert_eq!(
            color_info(&data).unwrap().conversion,
            Conversion::NotConverted
        );
        let img = Image::new(1, 1, vec![0xFF80_4020]);
        let (out, _) = apply_color_profile(&data, img.clone());
        assert_eq!(out.pixels, img.pixels);
    }

    #[test]
    fn hostile_trc_parameters_refused() {
        // Gamma 0 maps every value (incl. black) to 1.
        assert!(parse_trc(&curv_gamma(0)).is_none());
        // Absurd gamma.
        assert!(parse_trc(&curv_gamma(0xFFFF)).is_none());
        // Table claiming 65536 entries in a 12-byte tag.
        let mut t = b"curv".to_vec();
        t.extend([0; 4]);
        t.extend(65536u32.to_be_bytes());
        assert!(parse_trc(&t).is_none());
        // Parametric with negative slope / negative gamma:
        // powf of a negative base is NaN, not a conversion.
        let para = |params: &[f64]| {
            let mut t = b"para".to_vec();
            t.extend([0; 4]);
            t.extend(3u16.to_be_bytes());
            t.extend([0; 2]);
            for v in params {
                t.extend(((v * 65536.0) as i32).to_be_bytes());
            }
            t
        };
        assert!(parse_trc(&para(&[-2.0, 1.0, 0.0, 0.1, 0.5])).is_none());
        assert!(parse_trc(&para(&[2.0, -1.0, 0.0, 0.1, 0.5])).is_none());
        assert!(parse_trc(&para(&[0.0, 1.0, 0.0, 0.1, 0.5])).is_none());
    }

    #[test]
    fn mft_non_identity_matrix_refused() {
        // lut16 with an R/B-swap matrix: for device-RGB input
        // the spec mandates identity; applying it swaps hues.
        let mut lut = b"mft2".to_vec();
        lut.extend([0; 4]);
        lut.extend([3, 3, 2, 0]);
        // Matrix rows: (0,0,1) (0,1,0) (1,0,0).
        for v in [0i32, 0, 65536, 0, 65536, 0, 65536, 0, 0] {
            lut.extend(v.to_be_bytes());
        }
        lut.extend(2u16.to_be_bytes());
        lut.extend(2u16.to_be_bytes());
        for _ in 0..3 {
            lut.extend(0u16.to_be_bytes());
            lut.extend(65535u16.to_be_bytes());
        }
        lut.extend([0u8; 8 * 3 * 2]); // CLUT
        for _ in 0..3 {
            lut.extend(0u16.to_be_bytes());
            lut.extend(65535u16.to_be_bytes());
        }
        assert!(parse_lut(&lut, false).is_none());
    }

    #[test]
    fn mab_clut_extra_grid_dimensions_refused() {
        // Grid bytes for channels 4..16 must be zero for RGB
        // input; a nonzero byte declares a 4-D CLUT we would
        // silently read as 3-D.
        let mut t = mab([true, false, false, true, true]);
        // Locate the CLUT stage via its header offset.
        let clut_at = u32::from_be_bytes(t[24..28].try_into().unwrap()) as usize;
        t[clut_at + 3] = 2;
        assert!(parse_mab(&t, false).is_none());
        // Stage offset pointing into the mAB header itself.
        let mut t2 = mab([true, false, false, false, false]);
        t2[12..16].copy_from_slice(&8u32.to_be_bytes());
        assert!(parse_mab(&t2, false).is_none());
    }

    #[test]
    fn webp_iccp_beyond_riff_size_ignored() {
        let prof = tests::make_profile("sRGB", SRGB_PRIMARIES);
        let mut webp = b"RIFF".to_vec();
        // RIFF size declares only the WEBP tag: everything
        // after is appended data, not part of the image.
        webp.extend(4u32.to_le_bytes());
        webp.extend(b"WEBP");
        webp.extend(b"ICCP");
        webp.extend((prof.len() as u32).to_le_bytes());
        webp.extend(&prof);
        assert!(extract_icc(&webp).is_none());
    }
}

#[cfg(test)]
mod proof_tests2 {
    use super::*;

    fn zlib_stored(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        for (i, block) in raw.chunks(65_535).enumerate() {
            let last = (i + 1) * 65_535 >= raw.len();
            out.push(last as u8);
            out.extend((block.len() as u16).to_le_bytes());
            out.extend((!(block.len() as u16)).to_le_bytes());
            out.extend(block);
        }
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in raw {
            a = (a + byte as u32) % 65_521;
            b = (b + a) % 65_521;
        }
        out.extend(((b << 16) | a).to_be_bytes());
        out
    }

    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
        out.extend((body.len() as u32).to_be_bytes());
        out.extend(kind);
        out.extend(body);
        out.extend(png_crc32(kind, body).to_be_bytes());
    }

    fn png_with_iccp(profile: &[u8], name: &[u8]) -> Vec<u8> {
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend(1u32.to_be_bytes());
        ihdr.extend(1u32.to_be_bytes());
        ihdr.extend([8, 6, 0, 0, 0]);
        chunk(&mut png, b"IHDR", &ihdr);
        let mut iccp = name.to_vec();
        iccp.push(0);
        iccp.push(0);
        iccp.extend(zlib_stored(profile));
        chunk(&mut png, b"iCCP", &iccp);
        chunk(&mut png, b"IDAT", &zlib_stored(&[0, 0, 0, 0, 0]));
        chunk(&mut png, b"IEND", &[]);
        png
    }

    #[test]
    fn png_iccp_strictness() {
        let prof = tests::make_profile("sRGB", SRGB_PRIMARIES);
        let png = png_with_iccp(&prof, b"profile");
        assert_eq!(extract_icc(&png).unwrap().0, prof);
        // Empty profile name.
        assert!(extract_icc(&png_with_iccp(&prof, b"")).is_none());
        // Corrupt iCCP CRC.
        let mut bad = png.clone();
        let at = bad.windows(4).position(|w| w == b"iCCP").unwrap();
        bad[at + 10] ^= 0xFF;
        assert!(extract_icc(&bad).is_none());
        // Duplicate iCCP: splice a second chunk before IEND.
        let mut dup = png[..png.len() - 12].to_vec();
        let iccp_chunk = &png[8 + 25..png.len() - 12];
        dup.extend(iccp_chunk);
        dup.extend(&png[png.len() - 12..]);
        assert!(extract_icc(&dup).is_none());
        // iCCP after PLTE is out of order and ignored.
        let mut late = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut ihdr = Vec::new();
        ihdr.extend(1u32.to_be_bytes());
        ihdr.extend(1u32.to_be_bytes());
        ihdr.extend([8, 3, 0, 0, 0]);
        chunk(&mut late, b"IHDR", &ihdr);
        chunk(&mut late, b"PLTE", &[0, 0, 0]);
        let mut iccp = b"profile\0\0".to_vec();
        iccp.extend(zlib_stored(&prof));
        chunk(&mut late, b"iCCP", &iccp);
        chunk(&mut late, b"IEND", &[]);
        assert!(extract_icc(&late).is_none());
    }

    #[test]
    fn profile_name_sanitized() {
        let prof = tests::make_profile("Evil\nName\u{202E}gpj.esc\u{1b}[31m", SRGB_PRIMARIES);
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE2];
        jpeg.extend(((2 + 12 + 2 + prof.len()) as u16).to_be_bytes());
        jpeg.extend(b"ICC_PROFILE\0");
        jpeg.extend([1, 1]);
        jpeg.extend(&prof);
        jpeg.extend([
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        let info = color_info(&jpeg).unwrap();
        assert!(
            !info.name.chars().any(|c| c.is_control()),
            "{:?}",
            info.name
        );
        assert!(!info.name.contains('\u{202E}'), "{:?}", info.name);
        assert!(info.name.contains("Evil"), "{:?}", info.name);
    }

    #[test]
    fn seeded_profile_mutations_consistent() {
        // Mutated profiles: reported conversion and applied
        // conversion must agree; passthrough/not-converted
        // never touch pixels; names stay bounded and clean.
        let prof = tests::make_profile(
            "Display P3",
            [
                [0.5151, 0.2412, -0.0011],
                [0.2919, 0.6922, 0.0419],
                [0.1572, 0.0666, 0.7841],
            ],
        );
        let mut state = 0x1234_5678_9ABC_DEF1u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let img = Image::new(2, 1, vec![0xFF80_4020, 0x7F10_2030]);
        for _ in 0..800 {
            let mut case = prof.clone();
            for _ in 0..1 + next() % 5 {
                let at = (next() as usize) % case.len();
                case[at] = next() as u8;
            }
            // Keep the container framing and declared size
            // valid so mutations hit profile semantics.
            case[36..40].copy_from_slice(b"acsp");
            let size = case.len() as u32;
            case[0..4].copy_from_slice(&size.to_be_bytes());
            let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE2];
            jpeg.extend(((2 + 12 + 2 + case.len()) as u16).to_be_bytes());
            jpeg.extend(b"ICC_PROFILE\0");
            jpeg.extend([1, 1]);
            jpeg.extend(&case);
            jpeg.extend([
                0xFF, 0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63,
                0, 0x11, 0xFF, 0xD9,
            ]);
            let Some(info) = color_info(&jpeg) else {
                continue;
            };
            assert!(info.name.chars().count() <= 512);
            assert!(!info.name.chars().any(|c| c.is_control()));
            let (out, applied) = apply_color_profile(&jpeg, img.clone());
            assert_eq!(applied.unwrap().conversion, info.conversion);
            if info.conversion != Conversion::ConvertedToSrgb {
                assert_eq!(out.pixels, img.pixels, "{info:?}");
            }
            // Alpha is never touched by colour conversion.
            assert_eq!(out.pixels[1] >> 24, 0x7F);
        }
    }
}
