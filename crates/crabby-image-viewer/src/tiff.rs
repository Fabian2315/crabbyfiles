//! Baseline TIFF decoding (TIFF 6.0), own implementation, std only.
//!
//! The gallery deliberately excluded `.tif`/`.tiff` while nothing in
//! the suite could decode them (EXIF could be read from a TIFF, the
//! pixels could not). This module closes that gap for the still-image
//! subset cameras, scanners and exporters actually write:
//!
//! - both byte orders (`II` little-endian, `MM` big-endian) and
//!   both container generations: classic TIFF (magic 42) and
//!   BigTIFF (magic 43, 64-bit offsets/counts, LONG8/SLONG8/IFD8
//!   tag values);
//! - strip- and tile-organised data, chunky (interleaved) and planar
//!   (per-channel) sample layouts;
//! - compression: none (1), LZW (5, TIFF early-change variant,
//!   horizontal predictor tag 317 honoured), PackBits (32773),
//!   Deflate (8 Adobe / 32946, zlib streams via the render
//!   crate's own inflate, predictor honoured, output capped at
//!   the expected segment size), and JPEG (7, abbreviated
//!   strips/tiles with the JPEGTables tag 347 spliced back in,
//!   decoded by the render crate's own JPEG decoder);
//! - predictors: none (1), horizontal differencing (2), and the
//!   floating-point predictor (3, byte-plane shuffle +
//!   differencing, libtiff file-order convention);
//! - photometrics: WhiteIsZero (0), BlackIsZero (1), RGB (2),
//!   palette (3, ColorMap tag), CMYK (5, per spec 0 = maximum ink),
//!   YCbCr (6, chunky 4:4:4 and subsampled 2x1/2x2/4x1/...
//!   block packing with YCbCrCoefficients/ReferenceBlackWhite
//!   honoured), CIELAB (8) and ICCLAB (9, ICC PCS Lab
//!   encoding), both D50 Lab converted to sRGB;
//! - 1/2/4/8/12/16/32-bit unsigned and signed integer samples
//!   (any width 1..=64 unpacks), 16/32/64-bit float samples,
//!   FillOrder 1 and 2, extra samples treated as alpha
//!   (associated/premultiplied alpha is un-premultiplied);
//! - multi-page files: every page in the IFD chain decodes
//!   (`decode_tiff_page` / `tiff_page_info`); `decode_tiff` and
//!   `tiff_info` remain page 0 for thumbnails and first-open.
//!
//! Honest limits, all reported as named errors rather than a generic
//! "unknown format": CCITT/JBIG/old-style-JPEG (6) compression,
//! planar or predictor-coded subsampled YCbCr, LogLuv and
//! Color Filter Array photometrics, and images over
//! [`MAX_PIXELS`] pixels.
//! EXIF orientation is *not* applied here; the caller applies it
//! exactly as for JPEG/PNG (see `exif::parse_orientation`), and the
//! file itself is never rewritten.

use render::Image;

/// Pixel cap for one decoded page (ARGB output is 4 bytes/pixel, so
/// this bounds the canvas at 256 MiB before thumbnails).
pub const MAX_PIXELS: u64 = 64 * 1024 * 1024;
/// Cap on one decompressed strip/tile segment.
const MAX_SEGMENT_BYTES: u64 = 512 * 1024 * 1024;
/// Aggregate normalised-sample cap (pixels x samples-per-pixel):
/// the pixel cap alone allows 64 Mpx x 8 spp = 512M u16 samples
/// (1 GiB) before any segment is read.
const MAX_TOTAL_SAMPLES: u64 = 256 * 1024 * 1024;
/// Tile dimension cap: tile geometry is attacker-declared and
/// padding rows/columns are decompressed even when the image is
/// tiny, so an unbounded tile forces unbounded segment work.
const MAX_TILE_DIM: u32 = 65_536;
/// Cap on IFD entries / array values we will read from a hostile file.
const MAX_ENTRIES: usize = 512;
const MAX_ARRAY: u32 = 1_000_000;
/// Cap on the page chain we walk for `TiffInfo::pages`.
const MAX_PAGES: usize = 1024;

/// True when the bytes carry a TIFF (or BigTIFF) header.
pub fn is_tiff(data: &[u8]) -> bool {
    data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || data.starts_with(b"II+\0")
        || data.starts_with(b"MM\0+")
}

/// Facts about one TIFF page, for the Info panel / `--info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TiffInfo {
    pub width: u32,
    pub height: u32,
    /// Zero-based index of the page these facts describe.
    pub page: usize,
    /// Pages in the IFD chain.
    pub pages: usize,
    pub compression: &'static str,
    pub photometric: &'static str,
    pub bits_per_sample: Vec<u16>,
    pub samples_per_pixel: u16,
    pub tiled: bool,
    /// BigTIFF container (magic 43, 64-bit offsets).
    pub big: bool,
}

impl TiffInfo {
    /// One-line summary, e.g. `LZW · RGB · 8-bit` (short enough
    /// for the Info panel's value column).
    pub fn summary(&self) -> String {
        let bits = self
            .bits_per_sample
            .first()
            .map(|b| format!("{b}-bit"))
            .unwrap_or_else(|| "?-bit".into());
        let layout = if self.tiled { " · tiled" } else { "" };
        // "Uncompressed" truncates in the Info value column.
        let compression = if self.compression == "Uncompressed" {
            "Raw"
        } else {
            self.compression
        };
        let container = if self.big { "BigTIFF · " } else { "" };
        format!(
            "{}{} · {} · {}{}",
            container, compression, self.photometric, bits, layout
        )
    }
}

fn compression_name(code: u16) -> &'static str {
    match code {
        1 => "Uncompressed",
        2 => "CCITT RLE",
        3 => "CCITT Group 3",
        4 => "CCITT Group 4",
        5 => "LZW",
        6 => "JPEG (old-style)",
        7 => "JPEG",
        8 | 32946 => "Deflate",
        9 => "JBIG (T.85)",
        10 => "JBIG (T.43)",
        32773 => "PackBits",
        32809 => "ThunderScan",
        34712 => "JPEG 2000",
        _ => "Unknown compression",
    }
}

fn photometric_name(code: u16) -> &'static str {
    match code {
        0 => "Grayscale (W=0)",
        1 => "Grayscale",
        2 => "RGB",
        3 => "Palette",
        4 => "Transparency mask",
        5 => "CMYK",
        6 => "YCbCr",
        8 => "CIELAB",
        9 => "ICCLAB",
        10 => "ITULAB",
        32803 => "Color Filter Array",
        32844 => "LogLuv",
        32845 => "LogLuv (u'v')",
        _ => "Unknown photometric",
    }
}

// ------------------------------------------------------------------
// Container parsing
// ------------------------------------------------------------------

struct Tiff<'a> {
    data: &'a [u8],
    le: bool,
    /// BigTIFF: 64-bit IFD counts/offsets, 8-byte inline values.
    big: bool,
}

#[derive(Clone, Copy)]
struct Entry {
    tag: u16,
    typ: u16,
    count: u64,
    /// Offset of the value bytes (inline field or pointed-to array).
    value_at: usize,
}

fn type_size(typ: u16) -> Option<u64> {
    Some(match typ {
        1 | 2 | 6 | 7 => 1,   // BYTE, ASCII, SBYTE, UNDEFINED
        3 | 8 => 2,           // SHORT, SSHORT
        4 | 9 | 11 | 13 => 4, // LONG, SLONG, FLOAT, IFD
        5 | 10 | 12 => 8,     // RATIONAL, SRATIONAL, DOUBLE
        16 | 17 | 18 => 8,    // LONG8, SLONG8, IFD8 (BigTIFF)
        _ => return None,
    })
}

impl<'a> Tiff<'a> {
    fn open(data: &'a [u8]) -> Result<(Self, usize), String> {
        let le = if data.starts_with(b"II") {
            true
        } else if data.starts_with(b"MM") {
            false
        } else {
            return Err("not a TIFF file".into());
        };
        let mut t = Tiff {
            data,
            le,
            big: false,
        };
        let ifd0 = match t.u16(2) {
            Some(42) => t
                .u32(4)
                .filter(|&o| o != 0)
                .ok_or("TIFF has no image directory")? as usize,
            Some(43) => {
                // BigTIFF header: offset size (must be 8),
                // reserved, then the 64-bit first-IFD offset.
                match t.u16(4) {
                    Some(8) => {}
                    Some(other) => {
                        return Err(format!(
                            "BigTIFF offset size {other} is not supported (only 8)"
                        ))
                    }
                    None => return Err("BigTIFF header is truncated".into()),
                }
                if t.u16(6) != Some(0) {
                    return Err("BigTIFF reserved header field is not zero".into());
                }
                t.big = true;
                let offset = t
                    .u64(8)
                    .filter(|&o| o != 0)
                    .ok_or("BigTIFF has no image directory")?;
                usize::try_from(offset)
                    .map_err(|_| "BigTIFF image directory offset is out of range".to_string())?
            }
            _ => return Err("not a TIFF file (bad magic)".into()),
        };
        // A first-IFD offset past EOF (or into the header)
        // is corrupt; without this, offset arithmetic on a
        // near-usize::MAX BigTIFF offset can overflow.
        let header_len = if t.big { 16 } else { 8 };
        if ifd0 < header_len || ifd0 >= data.len() {
            return Err("TIFF image directory offset is outside the file".into());
        }
        Ok((t, ifd0))
    }

    fn u16(&self, at: usize) -> Option<u16> {
        let b = self.data.get(at..at + 2)?;
        Some(if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    }

    fn u32(&self, at: usize) -> Option<u32> {
        let b = self.data.get(at..at + 4)?;
        Some(if self.le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    }

    fn u64(&self, at: usize) -> Option<u64> {
        let b = self.data.get(at..at + 8)?;
        let bytes: [u8; 8] = b.try_into().ok()?;
        Some(if self.le {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    }

    /// A pointed-to offset clamped into the file: reads past
    /// the end then fail cleanly as missing values instead of
    /// overflowing address arithmetic on hostile offsets.
    fn clamp_offset(&self, offset: u64) -> usize {
        usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.data.len())
    }

    /// Entries of the IFD at `at`, plus the next-IFD offset.
    fn ifd(&self, at: usize) -> Result<(Vec<Entry>, usize), String> {
        // Classic: u16 count, 12-byte entries, u32 next.
        // BigTIFF: u64 count, 20-byte entries (u64 count,
        // 8-byte value/offset field), u64 next.
        let (count, entry_size, header_size, inline_cap) = if self.big {
            let count = self.u64(at).ok_or("BigTIFF image directory is truncated")?;
            if count > MAX_ENTRIES as u64 {
                return Err(format!(
                    "BigTIFF image directory has {count} entries (cap {MAX_ENTRIES})"
                ));
            }
            (count as usize, 20usize, 8usize, 8u64)
        } else {
            let count = self.u16(at).ok_or("TIFF image directory is truncated")? as usize;
            if count > MAX_ENTRIES {
                return Err(format!(
                    "TIFF image directory has {count} entries (cap {MAX_ENTRIES})"
                ));
            }
            (count, 12usize, 2usize, 4u64)
        };
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let e = at + header_size + i * entry_size;
            let tag = self.u16(e).ok_or("TIFF image directory is truncated")?;
            let typ = self.u16(e + 2).ok_or("TIFF image directory is truncated")?;
            let n = if self.big {
                self.u64(e + 4)
                    .ok_or("BigTIFF image directory is truncated")?
            } else {
                self.u32(e + 4).ok_or("TIFF image directory is truncated")? as u64
            };
            let size = type_size(typ).unwrap_or(1);
            let total = size.saturating_mul(n);
            let value_field = e + if self.big { 12 } else { 8 };
            let value_at = if total <= inline_cap {
                value_field
            } else if self.big {
                let offset = self
                    .u64(value_field)
                    .ok_or("BigTIFF image directory is truncated")?;
                self.clamp_offset(offset)
            } else {
                self.u32(value_field)
                    .ok_or("TIFF image directory is truncated")? as usize
            };
            entries.push(Entry {
                tag,
                typ,
                count: n,
                value_at,
            });
        }
        let next_at = at + header_size + count * entry_size;
        // The next-IFD pointer is part of the IFD: an IFD
        // whose entries fit but whose pointer is missing
        // is truncated, not a complete final page. The
        // raw value is returned unclamped so the chain
        // walk can name a forged pointer instead of
        // silently ending the chain at it.
        let next = if self.big {
            let raw = self
                .u64(next_at)
                .ok_or("BigTIFF image directory is truncated (no next-IFD pointer)")?;
            usize::try_from(raw)
                .map_err(|_| "BigTIFF next-IFD offset is out of range".to_string())?
        } else {
            self.u32(next_at)
                .ok_or("TIFF image directory is truncated (no next-IFD pointer)")?
                as usize
        };
        Ok((entries, next))
    }

    /// Numeric values of an entry (BYTE/SHORT/LONG and signed kin),
    /// widened to i64. Non-numeric or oversized entries yield empty.
    fn values(&self, e: &Entry) -> Vec<i64> {
        if e.count > MAX_ARRAY as u64 {
            return Vec::new();
        }
        // Preflight the byte range before allocating: a count
        // of 1M pointing at EOF must not force an 8 MiB Vec
        // per queried tag before the first read fails.
        let unit = type_size(e.typ).unwrap_or(1);
        let total = unit.saturating_mul(e.count);
        if e.value_at
            .checked_add(total as usize)
            .is_none_or(|end| end > self.data.len())
        {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(e.count as usize);
        for i in 0..e.count as usize {
            let v = match e.typ {
                1 | 7 => self.data.get(e.value_at + i).map(|&b| b as i64),
                6 => self.data.get(e.value_at + i).map(|&b| b as i8 as i64),
                3 => self.u16(e.value_at + i * 2).map(|v| v as i64),
                8 => self.u16(e.value_at + i * 2).map(|v| v as i16 as i64),
                4 | 13 => self.u32(e.value_at + i * 4).map(|v| v as i64),
                9 => self.u32(e.value_at + i * 4).map(|v| v as i32 as i64),
                // BigTIFF LONG8/IFD8 (clamped: a value past
                // i64 range cannot address this file anyway)
                // and SLONG8.
                16 | 18 => self
                    .u64(e.value_at + i * 8)
                    .map(|v| v.min(i64::MAX as u64) as i64),
                17 => self.u64(e.value_at + i * 8).map(|v| v as i64),
                _ => None,
            };
            match v {
                Some(v) => out.push(v),
                None => return Vec::new(),
            }
        }
        out
    }

    /// A present-yet-unreadable entry
    /// (value array past EOF, zero count, non-numeric type)
    /// is a named error instead of looking absent: falling
    /// back to defaults would fabricate geometry (1-bit
    /// samples, uncompressed, 4:4:4) the file never said.
    fn tag_checked(&self, entries: &[Entry], tag: u16) -> Result<Option<Vec<i64>>, String> {
        match entries.iter().find(|e| e.tag == tag) {
            None => Ok(None),
            Some(e) => {
                let v = self.values(e);
                if v.is_empty() {
                    Err(format!(
                        "TIFF tag {tag} is present but its value is unreadable"
                    ))
                } else {
                    Ok(Some(v))
                }
            }
        }
    }

    fn tag1_checked(&self, entries: &[Entry], tag: u16) -> Result<Option<i64>, String> {
        match self.tag_checked(entries, tag)? {
            None => Ok(None),
            // Scalar tag with count > 1 is ambiguous (the
            // duplicate-tag rationale): ImageWidth [2, 999]
            // must not silently decode as 2-wide.
            Some(v) if v.len() != 1 => Err(format!("TIFF scalar tag {tag} has {} values", v.len())),
            Some(v) => Ok(v.into_iter().next()),
        }
    }

    fn rationals_checked(&self, entries: &[Entry], tag: u16) -> Result<Vec<f64>, String> {
        if entries.iter().any(|e| e.tag == tag) {
            let v = self.rationals(entries, tag);
            if v.is_empty() {
                return Err(format!(
                    "TIFF tag {tag} is present but its value is unreadable"
                ));
            }
            Ok(v)
        } else {
            Ok(Vec::new())
        }
    }

    /// RATIONAL (type 5) / SRATIONAL (type 10) values as f64.
    /// A zero denominator yields 0, matching libtiff's
    /// tolerance for the coefficient tags that use these.
    fn rationals(&self, entries: &[Entry], tag: u16) -> Vec<f64> {
        let Some(e) = entries.iter().find(|e| e.tag == tag) else {
            return Vec::new();
        };
        // Coefficient/reference tags carry 3/6 values; a
        // count of a million is forged geometry that made
        // header parsing allocate megabytes to read three.
        if e.count > 64 || !matches!(e.typ, 5 | 10) {
            return Vec::new();
        }
        if e.value_at
            .checked_add((e.count as usize).saturating_mul(8))
            .is_none_or(|end| end > self.data.len())
        {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(e.count as usize);
        for i in 0..e.count as usize {
            let at = e.value_at + i * 8;
            let (num, den) = match (self.u32(at), self.u32(at + 4)) {
                (Some(n), Some(d)) => (n, d),
                _ => return Vec::new(),
            };
            out.push(if den == 0 {
                0.0
            } else if e.typ == 10 {
                num as i32 as f64 / den as i32 as f64
            } else {
                num as f64 / den as f64
            });
        }
        out
    }

    /// Raw value bytes of an entry (JPEGTables), capped. A
    /// present-but-unreadable/oversized/wrong-type entry is
    /// an error, not an absent tag: silently dropping the
    /// tables made segments fail (or decode table-less)
    /// with no named cause.
    fn raw_bytes_checked(
        &self,
        entries: &[Entry],
        tag: u16,
        cap: usize,
    ) -> Result<Vec<u8>, String> {
        let Some(e) = entries.iter().find(|e| e.tag == tag) else {
            return Ok(Vec::new());
        };
        if !matches!(e.typ, 1 | 7) {
            return Err(format!(
                "TIFF tag {tag} has type {}, not BYTE/UNDEFINED",
                e.typ
            ));
        }
        let total = e.count;
        if total > cap as u64 {
            return Err(format!(
                "TIFF tag {tag} is {total} bytes, over the {cap}-byte cap"
            ));
        }
        self.data
            .get(e.value_at..e.value_at + total as usize)
            .map(|b| b.to_vec())
            .ok_or_else(|| format!("TIFF tag {tag} value is outside the file"))
    }

    /// IFD offsets of every page, in chain order. The
    /// chain must terminate cleanly: a cycle, a pointer
    /// into the header or past EOF, a truncated IFD, or
    /// a chain past [`MAX_PAGES`] is corrupt geometry,
    /// not a shorter page count. (The audit already
    /// errors on every one of these; the decoder used to
    /// truncate the chain and report the prefix as the
    /// page count, so info/decode disagreed with audit.)
    fn page_offsets(&self, ifd0: usize) -> Result<Vec<usize>, String> {
        let header_len = if self.big { 16 } else { 8 };
        let mut seen: Vec<usize> = Vec::new();
        let mut at = ifd0;
        loop {
            if seen.contains(&at) {
                return Err(format!(
                    "TIFF image directory chain cycles back to offset {at}"
                ));
            }
            if seen.len() >= MAX_PAGES {
                return Err(format!(
                    "TIFF image directory chain exceeds {MAX_PAGES} pages"
                ));
            }
            let (_, next) = self.ifd(at)?;
            seen.push(at);
            if next == 0 {
                return Ok(seen);
            }
            if next < header_len || next >= self.data.len() {
                return Err(format!(
                    "TIFF next image directory offset {next} is outside the file"
                ));
            }
            at = next;
        }
    }

    fn page_ifd(&self, ifd0: usize, page: usize) -> Result<(Vec<Entry>, usize, usize), String> {
        let offsets = self.page_offsets(ifd0)?;
        let at = offsets.get(page).copied().ok_or_else(|| {
            format!(
                "TIFF has {} page(s); page {} does not exist",
                offsets.len(),
                page.saturating_add(1)
            )
        })?;
        let (entries, _) = self.ifd(at)?;
        Ok((entries, offsets.len(), at))
    }
}

// ------------------------------------------------------------------
// Header model
// ------------------------------------------------------------------

struct Header {
    width: u32,
    height: u32,
    bits: Vec<u16>,
    compression: u16,
    photometric: u16,
    spp: usize,
    planar: u16,
    fill_order: u16,
    predictor: u16,
    sample_format: Vec<u16>,
    extra_samples: Vec<u16>,
    color_map: Vec<u16>,
    rows_per_strip: u32,
    tile: Option<(u32, u32)>, // (tile width, tile length)
    offsets: Vec<u64>,
    byte_counts: Vec<u64>,
    /// Strip/TileByteCounts tag was present (a present-but-
    /// zero/short count is corrupt; an absent tag is the
    /// tolerant-writer case).
    byte_counts_present: bool,
    /// IFD + external tag-value ranges segment data must
    /// not overlap, checked again with the actual read
    /// length (an under-reported byte count expands).
    protected: Vec<(usize, usize)>,
    /// JPEGTables (347): abbreviated JPEG tables to splice
    /// into compression-7 segments that omit them.
    jpeg_tables: Vec<u8>,
    /// YCbCrSubSampling (530); (1, 1) when absent.
    ycbcr_subsampling: (u16, u16),
    /// YCbCrCoefficients (529); BT.601 when absent/short.
    ycbcr_coefficients: [f64; 3],
    /// ReferenceBlackWhite (532), six values in sample
    /// units; TIFF defaults when absent/short.
    reference_bw: [f64; 6],
}

fn header(t: &Tiff, entries: &[Entry], ifd_at: usize) -> Result<Header, String> {
    // IFD tags are unique by spec. A duplicate makes every
    // fact it carries ambiguous; resolving first-wins would
    // let entry order decide the geometry.
    for i in 0..entries.len() {
        for j in i + 1..entries.len() {
            if entries[i].tag == entries[j].tag {
                return Err(format!(
                    "TIFF image directory has duplicate tag {}",
                    entries[i].tag
                ));
            }
        }
    }
    // Tag types are part of the geometry: a BYTE-typed
    // ImageWidth/StripOffsets/... read through the numeric
    // widening in values() decoded a file no TIFF writer
    // produces and the audit (now) errors on, and a
    // classic-TIFF LONG8 width split decoder from audit.
    // Every tag the header consumes must carry its spec
    // type (LONG8 forms only in BigTIFF); unknown/private
    // tags stay ignored.
    for e in entries {
        let allowed: &[u16] = match e.tag {
            256 | 257 | 273 | 278 | 279 | 322 | 323 | 324 | 325 => {
                if t.big {
                    &[3, 4, 16]
                } else {
                    &[3, 4]
                }
            }
            258 | 259 | 262 | 266 | 277 | 284 | 317 | 320 | 338 | 339 | 530 => &[3],
            // 347 JPEGTables and 529/532 rationals are
            // type-checked by their own readers below.
            _ => continue,
        };
        if !allowed.contains(&e.typ) {
            return Err(format!(
                "TIFF tag {} has type {}, not {}",
                e.tag,
                e.typ,
                allowed
                    .iter()
                    .map(|ty| match ty {
                        3 => "SHORT",
                        4 => "LONG",
                        _ => "LONG8",
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            ));
        }
    }
    // Checked narrowing throughout the header: a LONG8 width
    // of 2^32+2 truncating to 2 (or compression 65537 to 1 =
    // uncompressed) is a forged geometry, not a small image.
    let width = t
        .tag1_checked(entries, 256)?
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
        .ok_or("TIFF ImageWidth is missing or out of range")?;
    let height = t
        .tag1_checked(entries, 257)?
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
        .ok_or("TIFF ImageLength is missing or out of range")?;
    if width as u64 * height as u64 > MAX_PIXELS {
        return Err(format!(
            "TIFF is {width}x{height}, over the {}-megapixel decode cap",
            MAX_PIXELS / (1024 * 1024)
        ));
    }
    let spp = t.tag1_checked(entries, 277)?.unwrap_or(1);
    if !(1..=8).contains(&spp) {
        return Err(format!("TIFF SamplesPerPixel {spp} is not supported (1-8)"));
    }
    let spp = spp as usize;
    let mut bits: Vec<u16> = match t.tag_checked(entries, 258)? {
        Some(v) => {
            let mut out = Vec::with_capacity(v.len());
            for &x in &v {
                if !(1..=64).contains(&x) {
                    return Err(format!("TIFF BitsPerSample {x} is not supported (1-64)"));
                }
                out.push(x as u16);
            }
            out
        }
        None => vec![1],
    };
    if bits.len() == 1 && spp > 1 {
        bits = vec![bits[0]; spp];
    }
    if bits.len() < spp || bits.iter().any(|&b| b == 0) {
        return Err("TIFF BitsPerSample does not cover every sample".into());
    }
    if bits.len() > spp {
        return Err(format!(
            "TIFF BitsPerSample has {} values for {spp} samples",
            bits.len()
        ));
    }
    let compression = u16::try_from(t.tag1_checked(entries, 259)?.unwrap_or(1))
        .map_err(|_| "TIFF Compression value is out of range".to_string())?;
    let photometric = t
        .tag1_checked(entries, 262)?
        .and_then(|v| u16::try_from(v).ok())
        .ok_or("TIFF PhotometricInterpretation is missing or out of range")?;
    let planar = u16::try_from(t.tag1_checked(entries, 284)?.unwrap_or(1))
        .map_err(|_| "TIFF PlanarConfiguration value is out of range".to_string())?;
    if planar != 1 && planar != 2 {
        return Err(format!(
            "TIFF PlanarConfiguration {planar} is not supported"
        ));
    }
    let mut sample_format: Vec<u16> = match t.tag_checked(entries, 339)? {
        Some(v) => v
            .iter()
            .map(|&x| u16::try_from(x).unwrap_or(u16::MAX))
            .collect(),
        None => vec![1],
    };
    if sample_format.len() == 1 && spp > 1 {
        sample_format = vec![sample_format[0]; spp];
    }
    if sample_format.len() != spp {
        // Padding a short SampleFormat with unsigned-int
        // defaults fabricates the missing samples' meaning.
        return Err(format!(
            "TIFF SampleFormat has {} values for {spp} samples",
            sample_format.len()
        ));
    }
    for (i, &fmt) in sample_format.iter().enumerate() {
        match fmt {
            1 | 2 => {}
            // 4 is "undefined": decoding it as unsigned is
            // guesswork about the sample encoding.
            4 => return Err("TIFF SampleFormat 4 (undefined) is not supported".into()),
            3 if matches!(bits[i], 16 | 32 | 64) => {}
            3 => {
                return Err(format!(
                    "TIFF float samples of {} bits are not supported",
                    bits[i]
                ))
            }
            other => return Err(format!("TIFF SampleFormat {other} is not supported")),
        }
    }
    let extra_samples: Vec<u16> = match t.tag_checked(entries, 338)? {
        Some(v) => {
            let mut out = Vec::with_capacity(v.len());
            for &x in &v {
                if !(0..=2).contains(&x) {
                    return Err(format!(
                        "TIFF ExtraSamples value {x} is not 0 (unspecified), 1 (associated alpha) or 2 (unassociated alpha)"
                    ));
                }
                out.push(x as u16);
            }
            out
        }
        None => Vec::new(),
    };
    // ColorMap is SHORT by spec; a BYTE map read as u16
    // values rendered every palette colour near-black
    // (high byte), and clamping signed values hid the lie.
    let color_map: Vec<u16> = match entries.iter().find(|e| e.tag == 320) {
        Some(e) => {
            if e.typ != 3 {
                return Err(format!("TIFF ColorMap has type {}, not SHORT", e.typ));
            }
            t.tag_checked(entries, 320)?
                .unwrap_or_default()
                .iter()
                .map(|&x| x.clamp(0, 65535) as u16)
                .collect()
        }
        None => Vec::new(),
    };
    let tile = match (t.tag1_checked(entries, 322)?, t.tag1_checked(entries, 323)?) {
        (Some(w), Some(h)) => {
            if w <= 0 || h <= 0 {
                return Err(format!("TIFF tile dimensions {w}x{h} are not positive"));
            }
            if w > MAX_TILE_DIM as i64 || h > MAX_TILE_DIM as i64 {
                return Err(format!(
                    "TIFF tile {w}x{h} exceeds the {MAX_TILE_DIM} tile-dimension cap"
                ));
            }
            Some((w as u32, h as u32))
        }
        (None, None) => None,
        // Half a tile geometry is corrupt, not a strip file
        // that happens to carry a stray TileWidth.
        _ => return Err("TIFF has only one of TileWidth/TileLength".into()),
    };
    // Strip and tile layouts are mutually exclusive.
    let has = |tag: u16| entries.iter().any(|e| e.tag == tag);
    if tile.is_some() && has(273) {
        return Err("TIFF has both StripOffsets and tile tags".into());
    }
    if tile.is_none() && has(324) {
        return Err("TIFF has TileOffsets without tile dimensions".into());
    }
    let (off_tag, count_tag) = if tile.is_some() {
        (324, 325) // TileOffsets / TileByteCounts
    } else {
        (273, 279) // StripOffsets / StripByteCounts
    };
    let raw_offsets = t.tag_checked(entries, off_tag)?.unwrap_or_default();
    // A negative (SLONG/SLONG8) offset clamped to 0 would
    // decode the TIFF header as pixels; an offset into the
    // header is likewise forged.
    let header_len: i64 = if t.big { 16 } else { 8 };
    if raw_offsets.iter().any(|&x| x < header_len) {
        return Err("TIFF segment offset is negative or inside the header".into());
    }
    let offsets: Vec<u64> = raw_offsets.iter().map(|&x| x as u64).collect();
    if offsets.is_empty() {
        return Err(if tile.is_some() {
            "TIFF is missing TileOffsets".into()
        } else {
            "TIFF is missing StripOffsets".into()
        });
    }
    let raw_counts = t.tag_checked(entries, count_tag)?;
    let byte_counts_present = raw_counts.is_some();
    let raw_counts = raw_counts.unwrap_or_default();
    // A negative byte count clamped to 0 used to mean "read
    // to EOF"; it is corrupt, full stop.
    if raw_counts.iter().any(|&x| x < 0) {
        return Err("TIFF segment byte count is negative".into());
    }
    let byte_counts: Vec<u64> = raw_counts.iter().map(|&x| x as u64).collect();
    // Segment data must not overlap the IFD or the tag
    // value arrays it is described by: a strip offset into
    // the directory decoded the entry-count byte as a
    // pixel (parser-confusion geometry, cf. ICO entries
    // overlapping their directory). Shared/repeated
    // segment offsets remain allowed.
    let protected = {
        let (entry_size, ifd_header, inline_cap, next_size) = if t.big {
            (20usize, 8usize, 8u64, 8usize)
        } else {
            (12usize, 2usize, 4u64, 4usize)
        };
        let mut protected: Vec<(usize, usize)> = vec![(
            ifd_at,
            ifd_at + ifd_header + entries.len() * entry_size + next_size,
        )];
        for e in entries {
            let total = type_size(e.typ).unwrap_or(1).saturating_mul(e.count);
            if total > inline_cap {
                protected.push((e.value_at, e.value_at.saturating_add(total as usize)));
            }
        }
        for (i, &offset) in offsets.iter().enumerate() {
            let len = if byte_counts_present {
                byte_counts.get(i).copied().unwrap_or(1).max(1)
            } else {
                1
            };
            // Checked: BigTIFF LONG8 offset+count at
            // i64::MAX overflowed (panic in debug, wrap
            // in release) before any bounds check.
            let Some(end_u64) = offset.checked_add(len) else {
                return Err("TIFF segment offset + byte count overflows".into());
            };
            if offset > t.data.len() as u64 || end_u64 > t.data.len() as u64 {
                return Err("TIFF segment runs past the end of the file".into());
            }
            let (start, end) = (offset as usize, end_u64 as usize);
            if protected.iter().any(|&(ps, pe)| start < pe && ps < end) {
                return Err("TIFF segment data overlaps the image directory or tag values".into());
            }
        }
        protected
    };
    // RowsPerStrip present-but-unreadable/zero/negative is
    // corrupt geometry, not "one strip for the whole image"
    // (2^32-1, the spec's own default, stays valid).
    let rows_per_strip = match t.tag1_checked(entries, 278)? {
        None => height,
        Some(v) if v > 0 => {
            u32::try_from(v).map_err(|_| "TIFF RowsPerStrip is out of range".to_string())?
        }
        Some(v) => return Err(format!("TIFF RowsPerStrip {v} is not positive")),
    };
    let subsampling = t.tag_checked(entries, 530)?.unwrap_or_default();
    let coefficients = t.rationals_checked(entries, 529)?;
    let reference = t.rationals_checked(entries, 532)?;
    // Reference defaults are stated for 8-bit samples; scale
    // them to this file's sample range when the tag is absent.
    let full = ((1u64 << bits[0].min(32)) - 1) as f64;
    if !reference.is_empty()
        && !(reference.len() == 6
            && reference[1] > reference[0]
            && reference[3] > reference[2]
            && reference[5] > reference[4]
            && reference.iter().all(|v| v.is_finite()))
    {
        return Err("TIFF ReferenceBlackWhite is present but invalid".into());
    }
    let reference_bw = if reference.len() == 6 {
        [
            reference[0],
            reference[1],
            reference[2],
            reference[3],
            reference[4],
            reference[5],
        ]
    } else {
        [
            0.0,
            full,
            full * 128.0 / 255.0,
            full,
            full * 128.0 / 255.0,
            full,
        ]
    };
    Ok(Header {
        width,
        height,
        bits,
        compression,
        photometric,
        spp,
        planar,
        fill_order: match t.tag1_checked(entries, 266)?.unwrap_or(1) {
            1 => 1,
            2 => 2,
            other => return Err(format!("TIFF FillOrder {other} is not supported")),
        },
        predictor: u16::try_from(t.tag1_checked(entries, 317)?.unwrap_or(1)).unwrap_or(u16::MAX),
        sample_format,
        extra_samples,
        color_map,
        rows_per_strip: rows_per_strip.max(1),
        tile,
        offsets,
        byte_counts,
        byte_counts_present,
        protected,
        jpeg_tables: t.raw_bytes_checked(entries, 347, 1024 * 1024)?,
        ycbcr_subsampling: if subsampling.is_empty() {
            (1, 1)
        } else if subsampling.len() == 2 && subsampling.iter().all(|&v| matches!(v, 1 | 2 | 4)) {
            (subsampling[0] as u16, subsampling[1] as u16)
        } else {
            // Clamping 0->1 or 5->4 would silently change
            // the block geometry and mis-decode every pixel.
            // (Never format the whole attacker-sized vec
            // into the error string.)
            return Err(format!(
                "TIFF YCbCrSubSampling ({} value(s), first {:?}) is not supported",
                subsampling.len(),
                subsampling.first()
            ));
        },
        ycbcr_coefficients: if coefficients.is_empty() {
            [0.299, 0.587, 0.114]
        } else if coefficients.len() == 3
            && coefficients.iter().all(|c| *c > 0.0 && *c < 1.0)
            && (coefficients.iter().sum::<f64>() - 1.0).abs() < 0.05
        {
            [coefficients[0], coefficients[1], coefficients[2]]
        } else {
            // Present-but-invalid coefficients silently
            // replaced with BT.601 recolours every pixel.
            return Err("TIFF YCbCrCoefficients is present but invalid".into());
        },
        reference_bw,
    })
}

/// Facts about the first page without decoding pixels.
pub fn tiff_info(data: &[u8]) -> Result<TiffInfo, String> {
    tiff_page_info(data, 0)
}

/// Facts about page `page` (zero-based) without decoding pixels.
/// Errors by name when the page does not exist.
pub fn tiff_page_info(data: &[u8], page: usize) -> Result<TiffInfo, String> {
    let (t, ifd0) = Tiff::open(data)?;
    let (entries, pages, ifd_at) = t.page_ifd(ifd0, page)?;
    let h = header(&t, &entries, ifd_at)?;
    Ok(TiffInfo {
        width: h.width,
        height: h.height,
        page,
        pages,
        compression: compression_name(h.compression),
        photometric: photometric_name(h.photometric),
        bits_per_sample: h.bits,
        samples_per_pixel: h.spp as u16,
        tiled: h.tile.is_some(),
        big: t.big,
    })
}

// ------------------------------------------------------------------
// Segment decompression
// ------------------------------------------------------------------

/// `exact` is true when a Strip/TileByteCounts tag declared
/// this segment's length: bytes past the stream's own end are
/// then unaccounted payload, not padding. Without declared
/// counts `raw` runs to EOF and trailing bytes are the next
/// segment, so exactness cannot be judged.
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

fn decompress(
    compression: u16,
    raw: &[u8],
    expected: usize,
    exact: bool,
) -> Result<Vec<u8>, String> {
    match compression {
        1 => {
            if raw.len() < expected {
                return Err(format!(
                    "TIFF strip is truncated ({} of {expected} bytes)",
                    raw.len()
                ));
            }
            if exact && raw.len() > expected {
                return Err(format!(
                    "TIFF strip declares {} bytes for {expected} bytes of pixels",
                    raw.len()
                ));
            }
            Ok(raw[..expected].to_vec())
        }
        32773 => packbits(raw, expected, exact),
        5 => lzw(raw, expected, exact),
        // Adobe Deflate (8) and Deflate (32946) are both zlib
        // streams in files writers actually produce (libtiff and
        // Pillow agree). Inflate with the render crate's own
        // decoder, capped at the segment's expected size so a
        // hostile strip cannot expand past its declared geometry.
        8 | 32946 => {
            let out = render::image::inflate_zlib_limited(raw, expected)
                .map_err(|e| format!("TIFF Deflate strip is corrupt: {e}"))?;
            if out.len() < expected {
                return Err(format!(
                    "TIFF Deflate strip is truncated ({} of {expected} bytes)",
                    out.len()
                ));
            }
            if exact {
                // The inflater stops at the final block and
                // never checks the zlib Adler-32: declared
                // trailing bytes, a truncated Adler and a
                // flipped Adler all decoded clean. With a
                // declared count the stream must end with
                // the Adler of the bytes it produced.
                let adler = adler32(&out);
                let tail = raw
                    .len()
                    .checked_sub(4)
                    .and_then(|at| raw.get(at..))
                    .map(|b| u32::from_be_bytes(b.try_into().unwrap()));
                if tail != Some(adler) || crate::metadata::zlib_exact_len(raw) != Some(raw.len()) {
                    return Err(
                        "TIFF Deflate segment does not end with its Adler-32                          (trailing bytes or corrupt stream)"
                            .into(),
                    );
                }
            }
            Ok(out)
        }
        other => Err(format!(
            "TIFF {} compression ({other}) is not supported yet \
             (supported: uncompressed, LZW, PackBits, Deflate, JPEG)",
            compression_name(other)
        )),
    }
}

fn packbits(raw: &[u8], expected: usize, exact: bool) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(expected)
        .map_err(|_| "TIFF segment is too large to decode".to_string())?;
    let mut i = 0usize;
    while out.len() < expected {
        let Some(&head) = raw.get(i) else {
            return Err("TIFF PackBits stream ended early".into());
        };
        i += 1;
        match head as i8 {
            -128 => {} // no-op
            n @ -127..=-1 => {
                let byte = *raw.get(i).ok_or("TIFF PackBits stream ended early")?;
                i += 1;
                let run = (1 - n as isize) as usize;
                if out.len() + run > expected {
                    return Err("TIFF PackBits stream overruns the segment".into());
                }
                out.resize(out.len() + run, byte);
            }
            n => {
                let run = n as usize + 1;
                let chunk = raw
                    .get(i..i + run)
                    .ok_or("TIFF PackBits stream ended early")?;
                if out.len() + run > expected {
                    return Err("TIFF PackBits stream overruns the segment".into());
                }
                out.extend_from_slice(chunk);
                i += run;
            }
        }
    }
    if exact && i != raw.len() {
        return Err(format!(
            "TIFF PackBits segment has {} trailing bytes past its stream",
            raw.len() - i
        ));
    }
    Ok(out)
}

/// TIFF LZW: MSB-first codes, ClearCode 256, EOI 257, first free
/// entry 258, code width grows one code earlier than GIF ("early
/// change"), table resets on ClearCode and stops growing at 4096.
fn lzw(raw: &[u8], expected: usize, exact: bool) -> Result<Vec<u8>, String> {
    struct Bits<'a> {
        data: &'a [u8],
        pos: usize, // bit position
    }
    impl Bits<'_> {
        fn read(&mut self, width: u32) -> Option<u32> {
            if self.pos + width as usize > self.data.len() * 8 {
                return None;
            }
            let mut v = 0u32;
            for _ in 0..width {
                let byte = self.data[self.pos / 8];
                let bit = (byte >> (7 - (self.pos % 8))) & 1;
                v = (v << 1) | bit as u32;
                self.pos += 1;
            }
            Some(v)
        }
    }

    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(expected)
        .map_err(|_| "TIFF segment is too large to decode".to_string())?;
    // Dictionary as prefix/suffix chains; literals 0..=255.
    let mut prefix = [-1i32; 4096];
    let mut suffix = [0u8; 4096];
    let mut length = [1u16; 4096];
    for i in 0..256 {
        suffix[i] = i as u8;
    }
    let first_byte = |prefix: &[i32; 4096], suffix: &[u8; 4096], mut code: usize| -> u8 {
        while prefix[code] >= 0 {
            code = prefix[code] as usize;
        }
        suffix[code]
    };

    let mut bits = Bits { data: raw, pos: 0 };
    let mut saw_eoi = false;
    let mut code_size = 9u32;
    let mut next = 258usize;
    let mut prev: Option<usize> = None;
    let mut stack: Vec<u8> = Vec::with_capacity(4096);

    while out.len() < expected {
        let Some(code) = bits.read(code_size) else {
            return Err("TIFF LZW stream ended early".into());
        };
        let code = code as usize;
        if code == 256 {
            code_size = 9;
            next = 258;
            prev = None;
            continue;
        }
        if code == 257 {
            saw_eoi = true;
            break;
        }
        let Some(prev_code) = prev else {
            // First code after a clear must be a literal.
            if code > 255 {
                return Err("TIFF LZW stream starts with a non-literal code".into());
            }
            out.push(code as u8);
            prev = Some(code);
            continue;
        };
        // Entry to emit: an existing code, or prev + its first byte
        // (the KwKwK case, code == next free entry).
        let (entry, extra): (usize, Option<u8>) = if code < next {
            (code, None)
        } else if code == next {
            (prev_code, Some(first_byte(&prefix, &suffix, prev_code)))
        } else {
            return Err(format!("TIFF LZW code {code} exceeds the dictionary"));
        };
        let entry_first = first_byte(&prefix, &suffix, entry);
        if out.len() + length[entry] as usize + extra.is_some() as usize > expected {
            return Err("TIFF LZW stream overruns the segment".into());
        }
        stack.clear();
        let mut cur = entry;
        loop {
            stack.push(suffix[cur]);
            if prefix[cur] < 0 {
                break;
            }
            cur = prefix[cur] as usize;
        }
        out.extend(stack.iter().rev());
        if let Some(b) = extra {
            out.push(b);
        }
        if next < 4096 {
            prefix[next] = prev_code as i32;
            suffix[next] = entry_first;
            length[next] = length[prev_code] + 1;
            next += 1;
            // Early change: widen when the next free entry reaches
            // one below the current width's limit.
            if next == (1usize << code_size) - 1 && code_size < 12 {
                code_size += 1;
            }
        }
        prev = Some(code);
    }
    if out.len() != expected {
        return Err(format!(
            "TIFF LZW stream produced {} of {expected} bytes",
            out.len()
        ));
    }
    if exact {
        // Past the last data code only an EOI code and
        // sub-byte padding may remain in a declared segment.
        if !saw_eoi {
            let save = bits.pos;
            if bits.read(code_size) == Some(257) {
                saw_eoi = true;
            } else {
                bits.pos = save;
            }
        }
        // An exact segment must end with EOI and zero
        // pad bits: a stream that merely produced the
        // expected bytes was truncated-or-padded data
        // reported as a clean decode.
        if !saw_eoi {
            return Err("TIFF LZW segment has no EOI code".into());
        }
        if raw.len() * 8 - bits.pos >= 8 {
            return Err("TIFF LZW segment has trailing bytes past its stream".into());
        }
        for pos in bits.pos..raw.len() * 8 {
            if (raw[pos / 8] >> (7 - (pos % 8))) & 1 != 0 {
                return Err("TIFF LZW segment has non-zero pad bits".into());
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------
// Sample unpacking
// ------------------------------------------------------------------

/// Raw sample bit patterns of one segment row. `channels` lists the
/// sample index of each value in the row (chunky: repeating
/// 0..spp, planar: the plane index).
fn unpack_row(
    row: &[u8],
    count: usize,
    bits: &[u16],
    channels: &[usize],
    le: bool,
    fill_order: u16,
) -> Result<Vec<u64>, String> {
    // A row of values is bounded by the pixel/sample caps
    // in every legitimate geometry; past this, the count
    // is forged geometry and the infallible allocation
    // (8 bytes/value) would OOM instead of erroring.
    if count > 128 * 1024 * 1024 {
        return Err("TIFF row has too many samples to decode".into());
    }
    let mut out: Vec<u64> = Vec::new();
    out.try_reserve_exact(count)
        .map_err(|_| "TIFF row is too large to decode".to_string())?;
    if bits.iter().any(|b| b % 8 != 0) {
        // Mixed widths pack as one continuous bit stream:
        // a byte-multiple sample following a sub-byte sample
        // starts mid-byte, not at the next byte boundary.
        // (Byte-aligning it, as a per-width reader does,
        // shifts every following sample.)
        let mut bit_pos = 0usize;
        for i in 0..count {
            let b = bits[channels[i % channels.len()]] as usize;
            let mut v = 0u64;
            if fill_order == 2 {
                for k in 0..b {
                    let byte = row.get(bit_pos / 8).copied().unwrap_or(0);
                    let bit = (byte >> (bit_pos % 8)) & 1;
                    v |= (bit as u64) << k;
                    bit_pos += 1;
                }
            } else {
                for _ in 0..b {
                    let byte = row.get(bit_pos / 8).copied().unwrap_or(0);
                    let bit = (byte >> (7 - (bit_pos % 8))) & 1;
                    v = (v << 1) | bit as u64;
                    bit_pos += 1;
                }
            }
            out.push(v);
        }
        return Ok(out);
    }
    let mut bit_pos = 0usize; // for sub-byte / non-multiple widths
    let mut byte_pos = 0usize; // for byte-multiple widths
    for i in 0..count {
        let b = bits[channels[i % channels.len()]] as usize;
        let value = if b % 8 == 0 {
            let n = b / 8;
            let mut v = 0u64;
            for k in 0..n {
                let byte = row.get(byte_pos + k).copied().unwrap_or(0) as u64;
                if le {
                    v |= byte << (8 * k);
                } else {
                    v = (v << 8) | byte;
                }
            }
            byte_pos += n;
            bit_pos = byte_pos * 8;
            v
        } else if fill_order == 2 && b < 8 {
            // Lower column values in lower-order bits of each byte.
            let mut v = 0u64;
            for k in 0..b {
                let byte = row.get(bit_pos / 8).copied().unwrap_or(0);
                let bit = (byte >> (bit_pos % 8)) & 1;
                v |= (bit as u64) << k;
                bit_pos += 1;
            }
            byte_pos = bit_pos.div_ceil(8);
            v
        } else {
            let mut v = 0u64;
            for _ in 0..b {
                let byte = row.get(bit_pos / 8).copied().unwrap_or(0);
                let bit = (byte >> (7 - (bit_pos % 8))) & 1;
                v = (v << 1) | bit as u64;
                bit_pos += 1;
            }
            byte_pos = bit_pos.div_ceil(8);
            v
        };
        out.push(value);
    }
    Ok(out)
}

fn half_to_f32(bits: u16) -> f32 {
    let sign = ((bits >> 15) & 1) as u32;
    let exp = ((bits >> 10) & 0x1f) as i32;
    let frac = (bits & 0x3ff) as u32;
    let v = if exp == 0 {
        (frac as f32) * (1.0 / 1024.0) * (1.0 / 16384.0)
    } else if exp == 31 {
        if frac == 0 {
            f32::INFINITY
        } else {
            f32::NAN
        }
    } else {
        (1.0 + frac as f32 / 1024.0) * (2.0f32).powi(exp - 15)
    };
    if sign == 1 {
        -v
    } else {
        v
    }
}

/// Normalise a raw sample to 0..=65535.
fn normalize(raw: u64, bits: u16, format: u16) -> u16 {
    let unit: f64 = match format {
        3 => {
            let v = match bits {
                16 => half_to_f32(raw as u16) as f64,
                32 => f32::from_bits(raw as u32) as f64,
                _ => f64::from_bits(raw),
            };
            if v.is_nan() {
                0.0
            } else {
                v.clamp(0.0, 1.0)
            }
        }
        2 => {
            // Sign-extend from `bits`, map [min, max] onto
            // [0, 1]. i128 arithmetic: at 64 bits the i64
            // form overflows (min is -2^63, not -2^62).
            let signed: i128 = if bits >= 1 && (raw >> (bits - 1)) & 1 == 1 {
                raw as i128 - (1i128 << bits)
            } else {
                raw as i128
            };
            let min = -(1i128 << (bits - 1));
            let max = (1i128 << (bits - 1)) - 1;
            (signed - min) as f64 / (max - min) as f64
        }
        _ => {
            let max = if bits >= 64 {
                u64::MAX as f64
            } else {
                ((1u64 << bits) - 1) as f64
            };
            raw as f64 / max
        }
    };
    (unit.clamp(0.0, 1.0) * 65535.0).round() as u16
}

fn to_u8(v: u16) -> u32 {
    // High byte, matching libtiff-ecosystem handling of 16-bit
    // samples and ColorMap entries (writers commonly store an
    // 8-bit value shifted left 8; rescaling would darken it by 1).
    (v >> 8) as u32
}

// ------------------------------------------------------------------
// Decode
// ------------------------------------------------------------------

/// Segment layout shared by the sample pipeline and the
/// JPEG-segment path.
struct SegmentGrid {
    seg_w: usize,
    seg_h: usize,
    across: usize,
    per_plane: usize,
    total: usize,
}

fn segment_grid(h: &Header) -> SegmentGrid {
    let (w, ht) = (h.width as usize, h.height as usize);
    let planes = if h.planar == 2 { h.spp } else { 1 };
    let (seg_w, seg_h, across, down) = match h.tile {
        Some((tw, th)) => (
            tw as usize,
            th as usize,
            w.div_ceil(tw as usize),
            ht.div_ceil(th as usize),
        ),
        None => (
            w,
            h.rows_per_strip as usize,
            1,
            ht.div_ceil(h.rows_per_strip as usize),
        ),
    };
    SegmentGrid {
        seg_w,
        seg_h,
        across,
        per_plane: across * down,
        total: across * down * planes,
    }
}

/// Aggregate decompressed-segment budget: tile padding is
/// decompressed even where it falls outside the image, and
/// offsets may repeat one small segment, so per-segment caps
/// alone allow gigabytes of churn from a small file. Bound
/// total expected segment bytes by a multiple of the image's
/// own sample bytes — but floor the cap by one full segment
/// (all planes of one tile/strip position): a small image in
/// one large tile is a valid file whose single segment is
/// mostly padding, and it must not be rejected for geometry
/// the writer chose. Repetition past that one segment is
/// what the budget exists to stop.
fn aggregate_segment_cap(image_sample_bytes: u64, one_full_segment_bytes: u64) -> u64 {
    image_sample_bytes
        .saturating_mul(4)
        .max(16 * 1024 * 1024)
        .max(one_full_segment_bytes)
}

/// Expected decompressed size of one segment: (row_bytes,
/// total_bytes, effective_rows). `None` when the segment is
/// past [`MAX_SEGMENT_BYTES`]. Subsampled YCbCr stores block
/// rows (vsub image rows per stored row); planar segments
/// carry one plane's samples.
fn segment_expected_bytes(
    h: &Header,
    seg_w: usize,
    stored_rows: usize,
    plane: usize,
) -> Option<(u64, u64, usize)> {
    let subsampled = h.photometric == 6 && h.ycbcr_subsampling != (1, 1);
    let (hsub, vsub) = (
        h.ycbcr_subsampling.0 as usize,
        h.ycbcr_subsampling.1 as usize,
    );
    let eff_rows = if subsampled {
        stored_rows.div_ceil(vsub)
    } else {
        stored_rows
    };
    let row_bits: u64 = if subsampled {
        (seg_w.div_ceil(hsub) * (hsub * vsub + 2)) as u64 * h.bits[0] as u64
    } else if h.planar == 2 {
        seg_w as u64 * h.bits[plane] as u64
    } else {
        seg_w as u64 * h.bits.iter().map(|&b| b as u64).sum::<u64>()
    };
    let row_bytes = row_bits.div_ceil(8);
    let expected = row_bytes
        .checked_mul(eff_rows as u64)
        .filter(|&n| n <= MAX_SEGMENT_BYTES)?;
    Some((row_bytes, expected, eff_rows))
}

/// Decompressed bytes of one full segment position: a full
/// tile (padding included) or a full first strip, summed
/// over planes for planar layout. Zero when a segment is
/// already past the per-segment cap (the decode loop names
/// that error; the budget floor must not mask it).
fn one_full_segment_bytes(h: &Header, grid: &SegmentGrid) -> u64 {
    let stored_rows = if h.tile.is_some() {
        grid.seg_h
    } else {
        grid.seg_h.min(h.height as usize)
    };
    let planes = if h.planar == 2 { h.spp } else { 1 };
    (0..planes)
        .map(|plane| {
            segment_expected_bytes(h, grid.seg_w, stored_rows, plane)
                .map(|(_, expected, _)| expected)
                .unwrap_or(0)
        })
        .sum()
}

/// YCbCr (photometric 6, 4:4:4) to RGB. Coefficients and
/// reference black/white come from tags 529/532 (BT.601 and
/// full-range defaults); the conversion is the TIFF-spec
/// form, verified against libtiff-written fixtures.
fn ycbcr_to_rgb(h: &Header, px: &[u16]) -> (u16, u16, u16) {
    let [lr, lg, lb] = h.ycbcr_coefficients;
    let full = ((1u64 << h.bits[0].min(32)) - 1) as f64;
    // Samples are normalised to 0..=65535; reference values
    // are in file sample units, so scale them to match.
    let scale = 65535.0 / full;
    let reference: Vec<f64> = h.reference_bw.iter().map(|v| v * scale).collect();
    let norm = |value: u16, black: f64, white: f64| -> f64 {
        if white > black {
            (value as f64 - black) / (white - black)
        } else {
            value as f64 / 65535.0
        }
    };
    let y = norm(px[0], reference[0], reference[1]);
    // Chroma: reference black is the zero point, and the
    // black..white span is the positive half-range, so the
    // normalised value halves into [-0.5, 0.5].
    let cb = norm(px[1], reference[2], reference[3]) / 2.0;
    let cr = norm(px[2], reference[4], reference[5]) / 2.0;
    let r = y + (2.0 - 2.0 * lr) * cr;
    let b = y + (2.0 - 2.0 * lb) * cb;
    let g = if lg > 0.0 {
        y - (2.0 - 2.0 * lb) * (lb / lg) * cb - (2.0 - 2.0 * lr) * (lr / lg) * cr
    } else {
        y
    };
    let to_u16 = |v: f64| (v.clamp(0.0, 1.0) * 65535.0).round() as u16;
    (to_u16(r), to_u16(g), to_u16(b))
}

/// CIELAB (photometric 8) to sRGB. L* is unsigned
/// 0..full = 0..100; a*/b* are signed sample values
/// (-128..127 at 8 bits, scaled by 2^(bits-8) above that),
/// whether the writer declared them signed (SampleFormat 2,
/// already normalised around the midpoint) or unsigned
/// two's-complement bytes (the libtiff/Pillow form).
/// Conversion is D50 Lab -> XYZ -> Bradford D65 -> sRGB.
fn lab_to_rgb(h: &Header, px: &[u16]) -> (u16, u16, u16) {
    lab_to_rgb_icc(h, px, false)
}

/// ICCLAB (photometric 9) shares the CIELAB conversion; only
/// the a*/b* encoding differs (ICC PCS: unsigned, zero at the
/// midpoint, -128..127 across the full sample range).
fn lab_to_rgb_icc(h: &Header, px: &[u16], icc: bool) -> (u16, u16, u16) {
    let l_star = px[0] as f64 / 65535.0 * 100.0;
    let ab = |channel: usize| -> f64 {
        if icc {
            return px[channel] as f64 / 65535.0 * 255.0 - 128.0;
        }
        let bits = h.bits[channel].clamp(8, 32);
        if h.sample_format[channel] == 2 {
            // Normalised [min, max] -> [0, 65535].
            px[channel] as f64 / 65535.0 * 255.0 - 128.0
        } else {
            let full = ((1u64 << bits) - 1) as f64;
            let raw = px[channel] as f64 / 65535.0 * full;
            let signed = if raw >= full / 2.0 {
                raw - (full + 1.0)
            } else {
                raw
            };
            signed / (1u64 << (bits - 8)) as f64
        }
    };
    let (a_star, b_star) = (ab(1), ab(2));
    let fy = (l_star + 16.0) / 116.0;
    let fx = fy + a_star / 500.0;
    let fz = fy - b_star / 200.0;
    let finv = |t: f64| {
        if t > 6.0 / 29.0 {
            t * t * t
        } else {
            3.0 * (6.0 / 29.0) * (6.0 / 29.0) * (t - 4.0 / 29.0)
        }
    };
    // D50 reference white.
    let (x, y, z) = (0.96422 * finv(fx), finv(fy), 0.82521 * finv(fz));
    // Bradford adaptation D50 -> D65.
    let (x, y, z) = (
        0.9555766 * x - 0.0230393 * y + 0.0631636 * z,
        -0.0282895 * x + 1.0099416 * y + 0.0210077 * z,
        0.0122982 * x - 0.0204830 * y + 1.3299098 * z,
    );
    let linear = [
        3.2404542 * x - 1.5371385 * y - 0.4985314 * z,
        -0.9692660 * x + 1.8760108 * y + 0.0415560 * z,
        0.0556434 * x - 0.2040259 * y + 1.0572252 * z,
    ];
    let to_u16 = |c: f64| {
        let c = c.clamp(0.0, 1.0);
        let srgb = if c <= 0.0031308 {
            12.92 * c
        } else {
            1.055 * c.powf(1.0 / 2.4) - 0.055
        };
        (srgb.clamp(0.0, 1.0) * 65535.0).round() as u16
    };
    (to_u16(linear[0]), to_u16(linear[1]), to_u16(linear[2]))
}

/// JPEG compression (7): each strip/tile is a JPEG stream,
/// usually abbreviated (SOI + SOF + SOS, with quantization
/// and Huffman tables in the JPEGTables tag). Splice the
/// tables back in when the segment omits them, decode with
/// the render crate's JPEG decoder, and place the segment.
/// The decoder already returns RGB, so this path composes
/// pixels directly instead of feeding the sample pipeline
/// (which would double-convert YCbCr/CMYK).
/// A present Strip/TileByteCounts tag must cover every
/// segment with a nonzero count. (An absent tag is the
/// tolerant case: segments are bounded by expected size
/// and EOF instead.)
/// Does the actual segment read `offset..offset+take`
/// overlap the IFD or tag value arrays? The header check
/// used the declared byte count, but an under-reported
/// uncompressed count expands to the expected size, so
/// the read could still run into the directory.
fn segment_overlaps_protected(h: &Header, offset: usize, take: usize) -> bool {
    let end = offset.saturating_add(take);
    h.protected.iter().any(|&(ps, pe)| offset < pe && ps < end)
}

fn check_byte_counts(h: &Header, total_segments: usize) -> Result<(), String> {
    if h.offsets.len() > total_segments {
        return Err(format!(
            "TIFF has {} segment offsets for {total_segments} segments",
            h.offsets.len()
        ));
    }
    if !h.byte_counts_present {
        // Absent counts read to EOF and silently
        // truncated unaccounted tail payload; the tag
        // is required, so refuse rather than guess the
        // segment extent.
        return Err("TIFF is missing Strip/TileByteCounts".into());
    }
    if h.byte_counts.len() > total_segments {
        return Err(format!(
            "TIFF has {} segment byte counts for {total_segments} segments",
            h.byte_counts.len()
        ));
    }
    if h.byte_counts.len() < total_segments {
        return Err(format!(
            "TIFF has {} segment byte counts for {total_segments} segments",
            h.byte_counts.len()
        ));
    }
    if h.byte_counts[..total_segments].iter().any(|&c| c == 0) {
        return Err("TIFF segment byte count is zero".into());
    }
    Ok(())
}

fn decode_jpeg_segments(data: &[u8], h: &Header) -> Result<Image, String> {
    match h.photometric {
        0 | 1 if h.spp == 1 => {}
        2 | 6 if h.spp >= 3 => {}
        5 if h.spp >= 4 => {}
        other => {
            return Err(format!(
                "TIFF JPEG compression with {} photometric ({other}) / {} samples \
                 is not supported",
                photometric_name(other),
                h.spp
            ))
        }
    }
    if h.planar != 1 {
        return Err("TIFF JPEG compression with planar sample layout is not supported".into());
    }
    if h.bits.iter().any(|&b| b != 8) {
        return Err("TIFF JPEG compression with non-8-bit samples is not supported".into());
    }
    if h.predictor != 1 {
        return Err("TIFF JPEG compression with a predictor tag is not supported".into());
    }
    let (w, ht) = (h.width as usize, h.height as usize);
    let grid = segment_grid(h);
    if h.offsets.len() < grid.total {
        return Err(format!(
            "TIFF has {} segment offsets for {} segments",
            h.offsets.len(),
            grid.total
        ));
    }
    check_byte_counts(h, grid.total)?;
    // JPEG segments carry no alpha channel: extra samples
    // past the colour channels would be silently dropped.
    let color_channels = match h.photometric {
        0 | 1 => 1,
        2 | 6 => 3,
        5 => 4,
        _ => unreachable!(),
    };
    if h.spp > color_channels {
        return Err("TIFF JPEG compression with extra (alpha) samples is not supported".into());
    }
    // Same aggregate budget as the sample pipeline: JPEG
    // tiles are decoded at full tile geometry, padding
    // included, and offsets may repeat one segment, so a
    // small image with many tall tiles is the same
    // decompression bomb in compression 7. Checked up
    // front, before any segment is decoded. (8-bit samples
    // only here, so sample bytes = w*ht*spp; one full
    // segment floors the cap for the valid large-tile case.
    // Strips partition the image rows, so they never trip it.)
    let one_segment = (grid.seg_w as u64)
        .saturating_mul(if h.tile.is_some() {
            grid.seg_h
        } else {
            grid.seg_h.min(ht)
        } as u64)
        .saturating_mul(color_channels as u64);
    let aggregate_cap = aggregate_segment_cap(w as u64 * ht as u64 * h.spp as u64, one_segment);
    let mut aggregate_expected: u64 = 0;
    // Declared segment bytes are copied and handed to the JPEG
    // decoder per segment, and offsets may repeat one segment:
    // the pixel budget alone let 1M tiles each declaring a
    // 1 MiB stream (mostly junk after EOI) force ~1 TiB of
    // copying from a 9 MiB file. Bound total declared bytes,
    // and validate every segment before the pixel allocation.
    let mut aggregate_declared: u64 = 0;
    // Proof15: identical shared segments are decoded
    // once (memoised), so the declared-byte budget
    // counts unique extents, not repetitions.
    let mut seen_extents = std::collections::HashSet::new();
    for seg in 0..grid.total {
        let y0 = (seg / grid.across) * grid.seg_h;
        let stored_rows = if h.tile.is_some() {
            grid.seg_h
        } else {
            grid.seg_h.min(ht - y0)
        };
        aggregate_expected = aggregate_expected.saturating_add(
            (grid.seg_w as u64)
                .saturating_mul(stored_rows as u64)
                .saturating_mul(color_channels as u64),
        );
        if aggregate_expected > aggregate_cap {
            return Err("TIFF aggregate segment size exceeds the decode budget".into());
        }
        let offset = h.offsets[seg] as usize;
        let declared = h.byte_counts.get(seg).copied().unwrap_or(0) as usize;
        let available = data.len().saturating_sub(offset);
        if offset > data.len() || (h.byte_counts_present && declared > available) {
            return Err(format!(
                "TIFF JPEG segment {seg} byte count {declared} runs past the end of the file"
            ));
        }
        if h.byte_counts_present {
            if seen_extents.insert((offset, declared)) {
                aggregate_declared = aggregate_declared.saturating_add(declared as u64);
            }
            if aggregate_declared > 1024 * 1024 * 1024 {
                return Err(
                    "TIFF aggregate declared segment bytes exceed the decode budget".into(),
                );
            }
            if segment_overlaps_protected(h, offset, declared.min(available)) {
                return Err("TIFF segment data overlaps the image directory or tag values".into());
            }
        }
    }
    // JPEGTables is copied into every segment stream: cap
    // segments x tables materialisation work (a 1 MiB table
    // over 1M tiny tiles is ~1 TiB of copying).
    let tables_work = (grid.total as u64).saturating_mul(h.jpeg_tables.len() as u64);
    if tables_work > 1024 * 1024 * 1024 {
        return Err("TIFF JPEG tables work exceeds the decode budget".into());
    }
    let mut pixels = vec![0xff00_0000u32; w * ht];
    // Repeated segment offsets decode once: 10000 tiles
    // sharing one stream rescanned/redecoded it per tile.
    let mut segment_cache: std::collections::HashMap<(usize, usize, usize, usize), Image> =
        std::collections::HashMap::new();
    let mut cache_bytes = 0usize;
    for seg in 0..grid.total {
        let (gx, gy) = (seg % grid.across, seg / grid.across);
        let (x0, y0) = (gx * grid.seg_w, gy * grid.seg_h);
        let stored_rows = if h.tile.is_some() {
            grid.seg_h
        } else {
            grid.seg_h.min(ht - y0)
        };
        let offset = h.offsets[seg] as usize;
        let declared = h.byte_counts.get(seg).copied().unwrap_or(0) as usize;
        let available = data.len().saturating_sub(offset);
        if h.byte_counts_present && declared > available {
            return Err(format!(
                "TIFF JPEG segment {seg} byte count {declared} runs past the end of the file"
            ));
        }
        let take = if declared == 0 {
            available
        } else {
            declared.min(available)
        };
        let raw = data
            .get(offset..offset + take)
            .ok_or("TIFF JPEG segment offset is outside the file")?;
        if let Some(cached) = segment_cache.get(&(offset, take, grid.seg_w, stored_rows)) {
            let decoded = cached.clone();
            for row in 0..stored_rows {
                let y = y0 + row;
                if y >= ht {
                    break;
                }
                for col in 0..grid.seg_w {
                    let x = x0 + col;
                    if x >= w {
                        break;
                    }
                    let mut pixel = decoded
                        .pixels
                        .get(row * decoded.width as usize + col)
                        .copied()
                        .unwrap_or(0xff00_0000);
                    if h.photometric == 0 {
                        pixel = 0xff00_0000 | (!pixel & 0x00ff_ffff);
                    }
                    pixels[y * w + x] = pixel | 0xff00_0000;
                }
            }
            continue;
        }
        let stream = jpeg_segment_stream(raw, &h.jpeg_tables, h.byte_counts_present)?;
        // The stream's component count must match the
        // photometric: a colour JPEG in a grayscale TIFF
        // (or an RGB stream in a CMYK TIFF) decoded with
        // no ink conversion and reported clean.
        match jpeg_component_count(&stream) {
            Some(n) if n == color_channels => {}
            Some(n) => {
                return Err(format!(
                    "TIFF JPEG segment {seg} has {n} components, photometric needs {color_channels}"
                ));
            }
            None => {
                return Err(format!("TIFF JPEG segment {seg} has no frame header"));
            }
        }
        let decoded = render::decode_image(&stream)
            .map_err(|e| format!("TIFF JPEG segment {seg} is corrupt: {e}"))?;
        // The segment's SOF dimensions are its cell
        // geometry: a larger stream cropped to the cell (or
        // a smaller one padded) is a forged segment, not
        // this tile/strip.
        if decoded.width as usize != grid.seg_w || decoded.height as usize != stored_rows {
            return Err(format!(
                "TIFF JPEG segment {seg} decoded to {}x{}, not its {}x{} cell",
                decoded.width, decoded.height, grid.seg_w, stored_rows
            ));
        }
        cache_bytes = cache_bytes.saturating_add(decoded.pixels.len() * 4);
        if cache_bytes > 128 * 1024 * 1024 {
            segment_cache.clear();
            cache_bytes = decoded.pixels.len() * 4;
        }
        segment_cache.insert((offset, take, grid.seg_w, stored_rows), decoded.clone());
        for row in 0..stored_rows {
            let y = y0 + row;
            if y >= ht {
                break;
            }
            for col in 0..grid.seg_w {
                let x = x0 + col;
                if x >= w {
                    break;
                }
                let mut pixel = decoded
                    .pixels
                    .get(row * decoded.width as usize + col)
                    .copied()
                    .unwrap_or(0xff00_0000);
                if h.photometric == 0 {
                    // WhiteIsZero inverts the decoded gray.
                    pixel = 0xff00_0000 | (!pixel & 0x00ff_ffff);
                }
                pixels[y * w + x] = pixel | 0xff00_0000;
            }
        }
    }
    Ok(Image::new(h.width, h.height, pixels))
}

/// Build a decodable JPEG stream from a compression-7
/// segment: verbatim when it carries its own tables,
/// otherwise SOI + JPEGTables body + segment body.
/// End offset (just past EOI) of the JPEG stream in `raw`,
/// walking markers and entropy data properly. `None` when no
/// EOI is present (the decoder then names the corruption).
fn jpeg_stream_end(raw: &[u8]) -> Option<usize> {
    let mut i = 2usize;
    loop {
        if raw.get(i) != Some(&0xff) {
            return None;
        }
        let mut marker_at = i + 1;
        while raw.get(marker_at) == Some(&0xff) {
            marker_at += 1;
        }
        let marker = *raw.get(marker_at)?;
        if marker == 0xd9 {
            return Some(marker_at + 1);
        }
        if marker == 0xd8 || marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            i = marker_at + 1;
            continue;
        }
        let len = u16::from_be_bytes([*raw.get(marker_at + 1)?, *raw.get(marker_at + 2)?]) as usize;
        if len < 2 {
            return None;
        }
        i = marker_at + 1 + len;
        if marker == 0xda {
            // Entropy data: FF00 is a stuffed byte, FFD0-D7
            // restart markers, anything else ends the scan.
            loop {
                if i + 1 >= raw.len() {
                    return None;
                }
                if raw[i] == 0xff {
                    match raw[i + 1] {
                        0x00 | 0xd0..=0xd7 => i += 2,
                        0xff => i += 1,
                        _ => break,
                    }
                } else {
                    i += 1;
                }
            }
        }
    }
}

/// Component count from the first SOF marker, walking
/// segments properly (fill bytes, standalone markers).
fn jpeg_component_count(raw: &[u8]) -> Option<usize> {
    let mut i = 2usize;
    loop {
        if raw.get(i) != Some(&0xff) {
            return None;
        }
        let mut marker_at = i + 1;
        while raw.get(marker_at) == Some(&0xff) {
            marker_at += 1;
        }
        let marker = *raw.get(marker_at)?;
        if marker == 0xda || marker == 0xd9 {
            return None;
        }
        if marker == 0xd8 || marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            i = marker_at + 1;
            continue;
        }
        let len = u16::from_be_bytes([*raw.get(marker_at + 1)?, *raw.get(marker_at + 2)?]) as usize;
        if len < 2 {
            return None;
        }
        // SOF0-15 except DHT (C4), JPG (C8), DAC (CC):
        // payload is precision, height, width, components.
        if matches!(
            marker,
            0xc0 | 0xc1
                | 0xc2
                | 0xc3
                | 0xc5
                | 0xc6
                | 0xc7
                | 0xc9
                | 0xca
                | 0xcb
                | 0xcd
                | 0xce
                | 0xcf
        ) {
            return raw.get(marker_at + 8).map(|&n| n as usize);
        }
        i = marker_at + 1 + len;
    }
}

fn jpeg_segment_stream(raw: &[u8], tables: &[u8], exact: bool) -> Result<Vec<u8>, String> {
    if !raw.starts_with(&[0xff, 0xd8]) {
        return Err("TIFF JPEG segment does not start with a JPEG SOI marker".into());
    }
    // Bytes past EOI are not part of the segment stream: with
    // a declared byte count they are unaccounted payload
    // (refused); without one they are the following segments
    // and must not be copied into every tile's stream.
    let raw = match jpeg_stream_end(raw) {
        Some(end) if exact && end < raw.len() => {
            return Err(format!(
                "TIFF JPEG segment has {} trailing bytes past EOI",
                raw.len() - end
            ));
        }
        Some(end) => &raw[..end],
        None => raw,
    };
    // Walk markers properly (fill bytes, standalone markers):
    // a segment is self-contained only with both DQT and DHT
    // before SOS. The old scan stopped at the first DQT and
    // called it table-complete, so a DQT-only segment was
    // handed to the decoder without Huffman tables.
    let (mut has_dqt, mut has_dht) = (false, false);
    let mut i = 2usize;
    loop {
        if raw.get(i) != Some(&0xff) {
            break;
        }
        let mut marker_at = i + 1;
        while raw.get(marker_at) == Some(&0xff) {
            marker_at += 1;
        }
        let Some(&marker) = raw.get(marker_at) else {
            break;
        };
        if marker == 0xda || marker == 0xd9 {
            break;
        }
        if marker == 0xdb {
            has_dqt = true;
        }
        if marker == 0xc4 {
            has_dht = true;
        }
        if marker == 0xd8 || marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            i = marker_at + 1;
            continue;
        }
        let (Some(&hi), Some(&lo)) = (raw.get(marker_at + 1), raw.get(marker_at + 2)) else {
            break;
        };
        let len = u16::from_be_bytes([hi, lo]) as usize;
        if len < 2 {
            break;
        }
        i = marker_at + 1 + len;
    }
    if has_dqt && has_dht {
        return Ok(raw.to_vec());
    }
    if tables.is_empty() {
        return Err("TIFF JPEG segment omits its tables and no JPEGTables tag is present".into());
    }
    // JPEGTables is an abbreviated stream: SOI, table
    // segments, EOI. Anything else spliced into the segment
    // is forged table data.
    let body = tables
        .strip_prefix(&[0xff, 0xd8])
        .and_then(|b| b.strip_suffix(&[0xff, 0xd9]))
        .ok_or("TIFF JPEGTables is not an abbreviated JPEG stream (SOI..EOI)")?;
    // Only table segments may splice: APPn/SOF/SOS in
    // JPEGTables injected metadata/frame headers into
    // every segment stream. Walk markers exactly; a
    // literal FFDA inside a table payload is data, not
    // a scan, so substring search is wrong both ways.
    {
        let mut i = 0usize;
        while i < body.len() {
            if body.get(i) != Some(&0xff) {
                return Err("TIFF JPEGTables is not whole table segments".into());
            }
            let mut marker_at = i + 1;
            while body.get(marker_at) == Some(&0xff) {
                marker_at += 1;
            }
            let Some(&marker) = body.get(marker_at) else {
                return Err("TIFF JPEGTables is truncated".into());
            };
            if !matches!(marker, 0xdb | 0xc4 | 0xcc | 0xdd) {
                return Err(format!(
                    "TIFF JPEGTables carries a non-table segment FF{marker:02X}"
                ));
            }
            let (Some(&hi), Some(&lo)) = (body.get(marker_at + 1), body.get(marker_at + 2)) else {
                return Err("TIFF JPEGTables is truncated".into());
            };
            let len = u16::from_be_bytes([hi, lo]) as usize;
            if len < 2 || marker_at + 1 + len > body.len() {
                return Err("TIFF JPEGTables segment overruns the tag".into());
            }
            i = marker_at + 1 + len;
        }
    }
    let mut stream = Vec::with_capacity(2 + body.len() + raw.len() - 2);
    stream.extend_from_slice(&[0xff, 0xd8]);
    stream.extend_from_slice(body);
    stream.extend_from_slice(&raw[2..]);
    Ok(stream)
}

/// Encode a classic little-endian TIFF: uncompressed RGBA8,
/// one strip, ExtraSamples=2 (unassociated alpha). The exact
/// inverse of the common decode path, so exports round-trip
/// through `decode_tiff` pixel-for-pixel including alpha.
/// Empty for malformed dims or a strip past the classic
/// 4 GiB offset limit (BigTIFF writing is not claimed).
pub fn encode_tiff(img: &Image) -> Vec<u8> {
    let (w, h) = (img.width, img.height);
    if w == 0 || h == 0 || img.pixels.len() as u64 != w as u64 * h as u64 {
        return Vec::new();
    }
    let strip_len = img.pixels.len() as u64 * 4;
    // Header 8 + IFD (2 + 11*12 + 4) + BitsPerSample array 8.
    let strip_at = 8u64 + 2 + 11 * 12 + 4 + 8;
    if strip_at + strip_len > u32::MAX as u64 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity((strip_at + strip_len) as usize);
    out.extend_from_slice(b"II");
    out.extend(42u16.to_le_bytes());
    out.extend(8u32.to_le_bytes());
    // (tag, type, count, value-or-offset); SHORT=3, LONG=4.
    let bits_at = (8 + 2 + 11 * 12 + 4) as u32;
    let entries: [(u16, u16, u32, u32); 11] = [
        (256, 4, 1, w),                // ImageWidth
        (257, 4, 1, h),                // ImageLength
        (258, 3, 4, bits_at),          // BitsPerSample 8,8,8,8
        (259, 3, 1, 1),                // Compression none
        (262, 3, 1, 2),                // Photometric RGB
        (273, 4, 1, strip_at as u32),  // StripOffsets
        (277, 3, 1, 4),                // SamplesPerPixel
        (278, 4, 1, h),                // RowsPerStrip
        (279, 4, 1, strip_len as u32), // StripByteCounts
        (284, 3, 1, 1),                // PlanarConfiguration chunky
        (338, 3, 1, 2),                // ExtraSamples unassociated alpha
    ];
    out.extend((entries.len() as u16).to_le_bytes());
    for (tag, ty, count, value) in entries {
        out.extend(tag.to_le_bytes());
        out.extend(ty.to_le_bytes());
        out.extend(count.to_le_bytes());
        if ty == 3 && count == 1 {
            out.extend((value as u16).to_le_bytes());
            out.extend([0, 0]);
        } else {
            out.extend(value.to_le_bytes());
        }
    }
    out.extend(0u32.to_le_bytes()); // next IFD
    for _ in 0..4 {
        out.extend(8u16.to_le_bytes());
    }
    debug_assert_eq!(out.len() as u64, strip_at);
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

/// Decode the first page of a TIFF to ARGB8888.
pub fn decode_tiff(data: &[u8]) -> Result<Image, String> {
    decode_tiff_page(data, 0)
}

/// Decode page `page` (zero-based) of a TIFF to ARGB8888. Each
/// page carries its own geometry/compression/photometric, so a
/// scanned-document TIFF whose pages differ still decodes page
/// by page; a page past the end of the IFD chain is a named
/// error, never a wrap to page 0.
pub fn decode_tiff_page(data: &[u8], page: usize) -> Result<Image, String> {
    let (t, ifd0) = Tiff::open(data)?;
    let (entries, _, ifd_at) = t.page_ifd(ifd0, page)?;
    let h = header(&t, &entries, ifd_at)?;
    match h.photometric {
        0 | 1 => {}
        2 if h.spp >= 3 => {}
        2 => return Err("TIFF RGB image has fewer than 3 samples".into()),
        3 => {
            let need = 3usize << h.bits[0].min(16);
            if h.bits[0] > 16 || h.color_map.len() < need {
                return Err("TIFF palette image has a missing or short ColorMap".into());
            }
        }
        5 if h.spp >= 4 => {}
        5 => return Err("TIFF CMYK image has fewer than 4 samples".into()),
        6 if h.spp >= 3 => {
            // Raw subsampled YCbCr packs blocks of
            // hsub*vsub Y samples + one Cb + one Cr (chunky
            // only, exactly 3 samples, no predictor — the
            // differencing order over packed blocks is not
            // defined by writers in practice). JPEG segments
            // carry their own subsampling inside the stream.
            if h.compression != 7 && h.ycbcr_subsampling != (1, 1) {
                if h.planar != 1 || h.spp != 3 || h.predictor != 1 {
                    return Err(format!(
                        "TIFF YCbCr subsampling {}x{} with planar={} spp={} predictor={} \
                         is not supported (supported: chunky, 3 samples, no predictor)",
                        h.ycbcr_subsampling.0, h.ycbcr_subsampling.1, h.planar, h.spp, h.predictor
                    ));
                }
                if h.bits.iter().any(|&b| b != h.bits[0]) {
                    return Err(
                        "TIFF subsampled YCbCr with unequal BitsPerSample is not supported".into(),
                    );
                }
            }
        }
        6 => return Err("TIFF YCbCr image has fewer than 3 samples".into()),
        8 | 9 if h.spp >= 3 => {}
        8 => return Err("TIFF CIELAB image has fewer than 3 samples".into()),
        9 => return Err("TIFF ICCLAB image has fewer than 3 samples".into()),
        other => {
            return Err(format!(
                "TIFF {} photometric ({other}) is not supported yet \
                 (supported: grayscale, RGB, palette, CMYK, YCbCr, CIELAB)",
                photometric_name(other)
            ))
        }
    }
    match h.predictor {
        1 => {}
        2 => {
            // Horizontal differencing is defined on integer
            // samples; on float bit patterns it is a corrupt
            // tag, not a transform to apply blindly.
            if h.sample_format.iter().any(|&f| f == 3) {
                return Err("TIFF horizontal predictor (317=2) on float samples".into());
            }
        }
        3 => {
            // The floating-point predictor is defined on
            // float samples; anything else is a corrupt tag,
            // named rather than silently mis-decoded.
            if h.sample_format.iter().any(|&f| f != 3)
                || h.bits.iter().any(|&b| !matches!(b, 16 | 32 | 64))
            {
                return Err("TIFF floating-point predictor (317=3) on non-float samples".into());
            }
            // The byte-plane shuffle groups by one sample
            // width; chunky samples of unequal width have no
            // defined shuffle (and indexing by the first
            // width overruns the row).
            if h.planar == 1 && h.bits.iter().any(|&b| b != h.bits[0]) {
                return Err(
                    "TIFF floating-point predictor (317=3) with unequal BitsPerSample \
                     is not supported"
                        .into(),
                );
            }
        }
        other => return Err(format!("TIFF Predictor {other} is not supported")),
    }
    // ExtraSamples must describe exactly the samples past
    // the colour channels (or be absent, the tolerant
    // writer case). A count mismatch means the alpha
    // interpretation is guesswork.
    let color_channels = match h.photometric {
        0 | 1 | 3 => 1,
        2 | 6 | 8 | 9 => 3,
        5 => 4,
        _ => unreachable!(),
    };
    // checked_sub: the photometric guards above already
    // require spp >= color_channels for every supported
    // photometric, but the subtraction must stay panic-free
    // even if a future photometric slips past them.
    let extra_count = h.spp.checked_sub(color_channels).ok_or_else(|| {
        format!(
            "TIFF {} image has {} samples, fewer than its {color_channels} colour channels",
            photometric_name(h.photometric),
            h.spp
        )
    })?;
    if !h.extra_samples.is_empty() && h.extra_samples.len() != extra_count {
        return Err(format!(
            "TIFF ExtraSamples has {} values for {extra_count} extra sample(s)",
            h.extra_samples.len()
        ));
    }
    if h.photometric == 3 && h.sample_format[0] != 1 {
        return Err("TIFF palette index samples must be unsigned integers".into());
    }
    if h.compression == 7 {
        return decode_jpeg_segments(data, &h);
    }

    let (w, ht, spp) = (h.width as usize, h.height as usize, h.spp);
    if (w as u64) * (ht as u64) * (spp as u64) > MAX_TOTAL_SAMPLES {
        return Err(format!(
            "TIFF is {}x{} with {spp} samples/pixel, over the aggregate sample cap",
            h.width, h.height
        ));
    }
    // Segment grid: (x0, y0, seg_w, seg_h, plane) per segment index.
    let grid = segment_grid(&h);
    let (seg_w, seg_h, across, per_plane, total_segments) = (
        grid.seg_w,
        grid.seg_h,
        grid.across,
        grid.per_plane,
        grid.total,
    );
    if h.offsets.len() < total_segments {
        return Err(format!(
            "TIFF has {} segment offsets for {total_segments} segments",
            h.offsets.len()
        ));
    }
    check_byte_counts(&h, total_segments)?;
    // A subsampled block row covers vsub image rows; when
    // segments advance by a height that is not a multiple
    // of vsub, later segments overwrite rows the previous
    // segment's blocks already claimed.
    if h.photometric == 6
        && h.ycbcr_subsampling.1 > 1
        && seg_h % h.ycbcr_subsampling.1 as usize != 0
        && ht > seg_h
    {
        return Err(format!(
            "TIFF YCbCr subsampling {}x{} does not divide the segment height {seg_h}",
            h.ycbcr_subsampling.0, h.ycbcr_subsampling.1
        ));
    }

    // Validate compression and segment presence before the
    // normalised-sample allocation: a 512 MiB buffer must
    // not be committed for a file that fails on its first
    // header fact.
    if !matches!(h.compression, 1 | 5 | 8 | 32773 | 32946) {
        return Err(format!(
            "TIFF compression {} is not supported yet",
            h.compression
        ));
    }
    // Aggregate decompressed-segment budget (see
    // aggregate_segment_cap): bounded by a multiple of the
    // image's own sample bytes, floored by one full segment
    // so a valid small image in one large tile decodes.
    let max_bps = h.bits.iter().max().copied().unwrap_or(8).div_ceil(8) as u64;
    let aggregate_cap = aggregate_segment_cap(
        w as u64 * ht as u64 * spp as u64 * max_bps,
        one_full_segment_bytes(&h, &grid),
    );
    // Preflight every segment (geometry, presence, aggregate
    // expected and declared bytes) before allocating the
    // sample buffer: a 200-byte header claiming 8192x8192 RGB
    // with its strip past EOF allocated and zero-touched
    // 402 MiB before the first segment check failed. Declared
    // bytes are bounded in aggregate too: offsets may repeat
    // one segment, and decompression work follows the
    // declared stream, not the pixels it yields.
    {
        let mut aggregate_expected: u64 = 0;
        let mut aggregate_declared: u64 = 0;
        let mut seen_extents = std::collections::HashSet::new();
        for seg in 0..total_segments {
            let plane = seg / per_plane;
            let within = seg % per_plane;
            let gy = within / across;
            let y0 = gy * seg_h;
            let stored_rows = if h.tile.is_some() {
                seg_h
            } else {
                seg_h.min(ht - y0)
            };
            let (_, expected, _) = segment_expected_bytes(&h, seg_w, stored_rows, plane)
                .ok_or("TIFF segment is too large to decode")?;
            aggregate_expected = aggregate_expected.saturating_add(expected);
            if aggregate_expected > aggregate_cap {
                return Err("TIFF aggregate segment size exceeds the decode budget".into());
            }
            let offset = h.offsets[seg] as usize;
            let declared = h.byte_counts.get(seg).copied().unwrap_or(0) as usize;
            let available = data.len().saturating_sub(offset);
            if offset > data.len() || (h.byte_counts_present && declared > available) {
                return Err(format!(
                    "TIFF segment {seg} byte count {declared} runs past the end of the file"
                ));
            }
            if h.byte_counts_present {
                if seen_extents.insert((offset, declared)) {
                    aggregate_declared = aggregate_declared.saturating_add(declared as u64);
                }
                if aggregate_declared > 1024 * 1024 * 1024 {
                    return Err(
                        "TIFF aggregate declared segment bytes exceed the decode budget".into(),
                    );
                }
            }
            // Actual read length: absent counts read the
            // expected size, an under-reported uncompressed
            // count expands to it.
            let take = if declared == 0 {
                (expected as usize).min(available)
            } else if h.compression == 1 && (declared as u64) < expected {
                (expected as usize).min(available)
            } else {
                declared.min(available)
            };
            if segment_overlaps_protected(&h, offset, take) {
                return Err("TIFF segment data overlaps the image directory or tag values".into());
            }
        }
    }
    // Normalised samples, w*h*spp.
    let mut samples: Vec<u16> = Vec::new();
    samples
        .try_reserve_exact(w * ht * spp)
        .map_err(|_| "TIFF is too large to decode".to_string())?;
    samples.resize(w * ht * spp, 0);

    let mut aggregate_expected: u64 = 0;
    // Repeated segment offsets decompress once (see the
    // JPEG path): a PackBits segment of 600k no-op bytes
    // shared by 2000 tiles was rescanned per tile.
    let mut segment_cache: std::collections::HashMap<(usize, usize, usize), Vec<u8>> =
        std::collections::HashMap::new();
    let mut cache_bytes = 0usize;
    for seg in 0..total_segments {
        let plane = seg / per_plane;
        let within = seg % per_plane;
        let (gx, gy) = (within % across, within / across);
        let x0 = gx * seg_w;
        let y0 = gy * seg_h;
        // Rows actually stored: tiles are padded to full tile size,
        // the last strip may be short.
        let stored_rows = if h.tile.is_some() {
            seg_h
        } else {
            seg_h.min(ht - y0)
        };
        let channels: Vec<usize> = if h.planar == 2 {
            vec![plane]
        } else {
            (0..spp).collect()
        };
        // Subsampled YCbCr: a stored "row" is one block row
        // (vsub image rows): blocks_across blocks of
        // hsub*vsub Y + Cb + Cr samples each.
        let subsampled = h.photometric == 6 && h.ycbcr_subsampling != (1, 1);
        let (hsub, vsub) = (
            h.ycbcr_subsampling.0 as usize,
            h.ycbcr_subsampling.1 as usize,
        );
        let (row_bytes, expected, eff_rows) = segment_expected_bytes(&h, seg_w, stored_rows, plane)
            .ok_or("TIFF segment is too large to decode")?;
        aggregate_expected = aggregate_expected.saturating_add(expected);
        if aggregate_expected > aggregate_cap {
            return Err("TIFF aggregate segment size exceeds the decode budget".into());
        }
        let expected = expected as usize;
        let offset = h.offsets[seg] as usize;
        let declared = h.byte_counts.get(seg).copied().unwrap_or(0) as usize;
        let available = data.len().saturating_sub(offset);
        if h.byte_counts_present && declared > available {
            return Err(format!(
                "TIFF segment {seg} byte count {declared} runs past the end of the file"
            ));
        }
        let take = if declared == 0 {
            available
        } else if h.compression == 1 && declared < expected {
            // Some writers under-report uncompressed byte counts;
            // the pixels are there, use them.
            expected.min(available)
        } else {
            declared.min(available)
        };
        let raw = data
            .get(offset..offset + take)
            .ok_or("TIFF segment offset is outside the file")?;
        let mut bytes = match segment_cache.get(&(offset, take, expected)) {
            Some(cached) => cached.clone(),
            None => {
                let decoded = decompress(h.compression, raw, expected, h.byte_counts_present)?;
                cache_bytes = cache_bytes.saturating_add(decoded.len());
                if cache_bytes > 128 * 1024 * 1024 {
                    segment_cache.clear();
                    cache_bytes = decoded.len();
                }
                segment_cache.insert((offset, take, expected), decoded.clone());
                decoded
            }
        };
        let row_bytes = row_bytes as usize;
        if h.predictor == 3 {
            // Floating-point predictor, per stored row:
            // undo byte differencing (stride = samples per
            // pixel chunky, 1 planar), then unshuffle the
            // byte planes. The shuffle groups bytes by file
            // position from the end of each sample (libtiff
            // convention, verified against libtiff in both
            // byte orders): group j holds byte bps-1-j of
            // every sample in the row.
            let bps = (h.bits[channels[0]] / 8) as usize;
            let wc = seg_w * channels.len();
            let stride = channels.len();
            let mut tmp = vec![0u8; row_bytes];
            for r in 0..stored_rows {
                let row = &mut bytes[r * row_bytes..(r + 1) * row_bytes];
                for i in stride..row.len() {
                    row[i] = row[i].wrapping_add(row[i - stride]);
                }
                for i in 0..wc {
                    for k in 0..bps {
                        tmp[i * bps + k] = row[(bps - 1 - k) * wc + i];
                    }
                }
                row.copy_from_slice(&tmp);
            }
        }
        let values_per_row = seg_w * channels.len();
        for r in 0..eff_rows {
            if subsampled {
                let row = &bytes[r * row_bytes..(r + 1) * row_bytes];
                let blocks = seg_w.div_ceil(hsub);
                let count = blocks * (hsub * vsub + 2);
                let values = unpack_row(row, count, &h.bits, &[0, 1, 2], t.le, h.fill_order)?;
                // Float NaN rejection must cover the subsampled
                // path too (it normalises straight past the
                // non-subsampled NaN check).
                if h.sample_format.iter().take(3).any(|&f| f == 3) {
                    for (i, &raw_v) in values.iter().enumerate() {
                        let ch = if i % (hsub * vsub + 2) < hsub * vsub {
                            0
                        } else if i % (hsub * vsub + 2) == hsub * vsub {
                            1
                        } else {
                            2
                        };
                        if h.sample_format[ch] == 3 {
                            let v = match h.bits[ch] {
                                16 => half_to_f32(raw_v as u16) as f64,
                                32 => f32::from_bits(raw_v as u32) as f64,
                                _ => f64::from_bits(raw_v),
                            };
                            if !v.is_finite() {
                                return Err("TIFF float sample is not finite".into());
                            }
                        }
                    }
                }
                let mut at = 0usize;
                for bx in 0..blocks {
                    let ys = &values[at..at + hsub * vsub];
                    let cb = normalize(values[at + hsub * vsub], h.bits[1], h.sample_format[1]);
                    let cr = normalize(values[at + hsub * vsub + 1], h.bits[2], h.sample_format[2]);
                    at += hsub * vsub + 2;
                    for dy in 0..vsub {
                        for dx in 0..hsub {
                            let (x, y) = (x0 + bx * hsub + dx, y0 + r * vsub + dy);
                            if x >= w || y >= ht {
                                continue;
                            }
                            let base = (y * w + x) * spp;
                            samples[base] =
                                normalize(ys[dy * hsub + dx], h.bits[0], h.sample_format[0]);
                            samples[base + 1] = cb;
                            samples[base + 2] = cr;
                        }
                    }
                }
                continue;
            }
            let y = y0 + r;
            if y >= ht {
                break;
            }
            let row = &bytes[r * row_bytes..(r + 1) * row_bytes];
            // Only columns inside the image are unpacked: tile
            // padding past the right edge is attacker-declared
            // width that must not size the row allocation.
            let needed = values_per_row.min(w.saturating_sub(x0) * channels.len());
            let mut raw_row = unpack_row(row, needed, &h.bits, &channels, t.le, h.fill_order)?;
            if h.predictor == 2 {
                // Horizontal differencing, modulo 2^bits per channel.
                let stride = channels.len();
                for i in stride..raw_row.len() {
                    let ch = channels[i % stride];
                    let bits = h.bits[ch] as u32;
                    let mask = if bits >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << bits) - 1
                    };
                    raw_row[i] = raw_row[i].wrapping_add(raw_row[i - stride]) & mask;
                }
            }
            for (i, &raw_v) in raw_row.iter().enumerate() {
                let x = x0 + i / channels.len();
                if x >= w {
                    continue;
                }
                let ch = channels[i % channels.len()];
                if h.sample_format[ch] == 3 {
                    let v = match h.bits[ch] {
                        16 => half_to_f32(raw_v as u16) as f64,
                        32 => f32::from_bits(raw_v as u32) as f64,
                        _ => f64::from_bits(raw_v),
                    };
                    if !v.is_finite() {
                        return Err("TIFF float sample is not finite".into());
                    }
                }
                samples[(y * w + x) * spp + ch] = normalize(raw_v, h.bits[ch], h.sample_format[ch]);
            }
        }
    }

    // Compose ARGB. First extra sample (if any) is alpha.
    let color_channels = match h.photometric {
        0 | 1 | 3 => 1,
        2 | 6 | 8 | 9 => 3,
        5 => 4,
        _ => unreachable!(),
    };
    // ExtraSamples 0 = unspecified: that sample is not
    // declared alpha and must not cut transparency into the
    // picture. Absent tag keeps the tolerant alpha reading.
    // Alpha may be any extra sample: ExtraSamples [0, 2]
    // declares the second extra as alpha; reading only the
    // first forced opacity. Absent tag keeps the tolerant
    // first-extra reading.
    let alpha_at = if spp <= color_channels {
        None
    } else if h.extra_samples.is_empty() {
        Some(color_channels)
    } else {
        h.extra_samples
            .iter()
            .position(|&v| v == 1 || v == 2)
            .map(|i| color_channels + i)
    };
    let premultiplied = alpha_at.and_then(|i| h.extra_samples.get(i - color_channels)) == Some(&1);
    let mut pixels: Vec<u32> = Vec::new();
    pixels
        .try_reserve_exact(w * ht)
        .map_err(|_| "TIFF is too large to decode".to_string())?;
    for px in samples.chunks_exact(spp) {
        let alpha = alpha_at.map(|i| px[i]).unwrap_or(65535);
        let unpremultiply = |v: u16| -> u16 {
            if premultiplied && alpha > 0 && alpha < 65535 {
                ((v as u32 * 65535) / alpha as u32).min(65535) as u16
            } else {
                v
            }
        };
        let (r, g, b) = match h.photometric {
            0 => {
                let v = 65535 - unpremultiply(px[0]);
                (v, v, v)
            }
            1 => {
                let v = unpremultiply(px[0]);
                (v, v, v)
            }
            2 => (
                unpremultiply(px[0]),
                unpremultiply(px[1]),
                unpremultiply(px[2]),
            ),
            3 => {
                // Recover the palette index from the normalised value.
                let max = ((1u32 << h.bits[0]) - 1) as u32;
                let idx = ((px[0] as u32 * max + 32767) / 65535) as usize;
                let n = 1usize << h.bits[0];
                (
                    h.color_map[idx],
                    h.color_map[n + idx],
                    h.color_map[2 * n + idx],
                )
            }
            5 => {
                // Spec: 0 = maximum ink. r = max(0, c + k - full).
                let (c, m, y, k) = (px[0] as i32, px[1] as i32, px[2] as i32, px[3] as i32);
                (
                    (c + k - 65535).max(0) as u16,
                    (m + k - 65535).max(0) as u16,
                    (y + k - 65535).max(0) as u16,
                )
            }
            6 => ycbcr_to_rgb(&h, px),
            8 => lab_to_rgb(&h, px),
            9 => lab_to_rgb_icc(&h, px, true),
            _ => unreachable!(),
        };
        // Associated alpha applies to every photometric:
        // palette/CMYK/YCbCr/Lab output was left premultiplied
        // (darkened) while gray/RGB were corrected.
        let (r, g, b) = if matches!(h.photometric, 0 | 1 | 2) {
            (r, g, b)
        } else {
            (unpremultiply(r), unpremultiply(g), unpremultiply(b))
        };
        pixels.push((to_u8(alpha) << 24) | (to_u8(r) << 16) | (to_u8(g) << 8) | to_u8(b));
    }
    Ok(Image::new(h.width, h.height, pixels))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal TIFF builder for fixtures: tags (shorts and longs),
    /// segment payloads; Strip/Tile offset+count tags are inserted.
    /// `tile` selects TileOffsets (324/325) over StripOffsets (273/279).
    pub(super) fn build(
        le: bool,
        shorts: Vec<(u16, Vec<u16>)>,
        longs: Vec<(u16, Vec<u32>)>,
        segments: &[&[u8]],
        tile: bool,
    ) -> Vec<u8> {
        let (off_tag, count_tag) = if tile { (324, 325) } else { (273, 279) };
        // Layout: header(8) IFD, external values, segments. Two passes
        // because segment offsets depend on the external-value size.
        let mut seg_offsets = vec![0u32; segments.len()];
        for _ in 0..2 {
            let mut tags: Vec<(u16, u16, u32, Vec<u8>)> = Vec::new(); // tag,type,count,bytes
            let enc16 = |vals: &[u16]| -> Vec<u8> {
                vals.iter()
                    .flat_map(|v| if le { v.to_le_bytes() } else { v.to_be_bytes() })
                    .collect()
            };
            let enc32 = |vals: &[u32]| -> Vec<u8> {
                vals.iter()
                    .flat_map(|v| if le { v.to_le_bytes() } else { v.to_be_bytes() })
                    .collect()
            };
            for (tag, vals) in &shorts {
                tags.push((*tag, 3, vals.len() as u32, enc16(vals)));
            }
            for (tag, vals) in &longs {
                tags.push((*tag, 4, vals.len() as u32, enc32(vals)));
            }
            tags.push((off_tag, 4, segments.len() as u32, enc32(&seg_offsets)));
            let counts: Vec<u32> = segments.iter().map(|s| s.len() as u32).collect();
            tags.push((count_tag, 4, counts.len() as u32, enc32(&counts)));
            tags.sort_by_key(|t| t.0);
            let ifd_len = 2 + tags.len() * 12 + 4;
            let ext_at = 8 + ifd_len;
            let mut ext_len = 0usize;
            for (_, _, _, bytes) in &tags {
                if bytes.len() > 4 {
                    ext_len += bytes.len() + (bytes.len() % 2);
                }
            }
            let mut at = ext_at + ext_len;
            let mut new_offsets = Vec::new();
            for seg in segments {
                new_offsets.push(at as u32);
                at += seg.len() + (seg.len() % 2);
            }
            if new_offsets == seg_offsets {
                // Emit.
                let mut out: Vec<u8> = Vec::new();
                let p16 = |out: &mut Vec<u8>, v: u16| {
                    out.extend(if le { v.to_le_bytes() } else { v.to_be_bytes() })
                };
                let p32 = |out: &mut Vec<u8>, v: u32| {
                    out.extend(if le { v.to_le_bytes() } else { v.to_be_bytes() })
                };
                out.extend(if le { b"II" as &[u8] } else { b"MM" });
                p16(&mut out, 42);
                p32(&mut out, 8);
                p16(&mut out, tags.len() as u16);
                let mut ext_cursor = ext_at;
                let mut ext_blob: Vec<u8> = Vec::new();
                for (tag, typ, count, bytes) in &tags {
                    p16(&mut out, *tag);
                    p16(&mut out, *typ);
                    p32(&mut out, *count);
                    if bytes.len() <= 4 {
                        let mut field = bytes.clone();
                        field.resize(4, 0);
                        out.extend(field);
                    } else {
                        p32(&mut out, ext_cursor as u32);
                        ext_blob.extend(bytes);
                        if bytes.len() % 2 == 1 {
                            ext_blob.push(0);
                        }
                        ext_cursor += bytes.len() + (bytes.len() % 2);
                    }
                }
                p32(&mut out, 0); // next IFD
                out.extend(ext_blob);
                for seg in segments {
                    out.extend(*seg);
                    if seg.len() % 2 == 1 {
                        out.push(0);
                    }
                }
                return out;
            }
            seg_offsets = new_offsets;
        }
        unreachable!()
    }

    pub(super) fn rgb_tags(w: u32, h: u32) -> (Vec<(u16, Vec<u16>)>, Vec<(u16, Vec<u32>)>) {
        (
            vec![
                (258, vec![8, 8, 8]),
                (259, vec![1]),
                (262, vec![2]),
                (277, vec![3]),
                (284, vec![1]),
            ],
            vec![(256, vec![w]), (257, vec![h]), (278, vec![h])],
        )
    }

    #[test]
    fn little_endian_rgb_strips() {
        let (shorts, longs) = rgb_tags(2, 2);
        let px: &[u8] = &[255, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30];
        let data = build(true, shorts, longs, &[px], false);
        assert!(is_tiff(&data));
        let img = decode_tiff(&data).unwrap();
        assert_eq!((img.width, img.height), (2, 2));
        assert_eq!(
            img.pixels,
            vec![0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff0a_141e]
        );
        let info = tiff_info(&data).unwrap();
        assert_eq!(info.pages, 1);
        assert_eq!(info.compression, "Uncompressed");
        assert_eq!(info.summary(), "Raw · RGB · 8-bit");
        assert_eq!(info.photometric, "RGB");
        assert!(!info.tiled);
    }

    #[test]
    fn big_endian_gray16_and_white_is_zero() {
        // 3x1, 16-bit big-endian samples 0, 32768, 65535.
        let strip: &[u8] = &[0x00, 0x00, 0x80, 0x00, 0xff, 0xff];
        let data = build(
            false,
            vec![
                (258, vec![16]),
                (259, vec![1]),
                (262, vec![1]),
                (277, vec![1]),
            ],
            vec![(256, vec![3]), (257, vec![1])],
            &[strip],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!(img.pixels, vec![0xff00_0000, 0xff80_8080, 0xffff_ffff]);
        // Same bytes, WhiteIsZero inverts.
        let data = build(
            false,
            vec![
                (258, vec![16]),
                (259, vec![1]),
                (262, vec![0]),
                (277, vec![1]),
            ],
            vec![(256, vec![3]), (257, vec![1])],
            &[strip],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!(img.pixels, vec![0xffff_ffff, 0xff7f_7f7f, 0xff00_0000]);
    }

    #[test]
    fn one_bit_fill_orders() {
        // 8x1 bilevel: pixels 1 0 1 1 0 0 0 1.
        let shorts = |fill: u16| {
            vec![
                (258, vec![1]),
                (259, vec![1]),
                (262, vec![1]),
                (266, vec![fill]),
                (277, vec![1]),
            ]
        };
        let longs = vec![(256, vec![8]), (257, vec![1])];
        let msb = build(true, shorts(1), longs.clone(), &[&[0b1011_0001]], false);
        let img = decode_tiff(&msb).unwrap();
        let expect: Vec<u32> = [1, 0, 1, 1, 0, 0, 0, 1]
            .iter()
            .map(|&v| if v == 1 { 0xffff_ffff } else { 0xff00_0000 })
            .collect();
        assert_eq!(img.pixels, expect);
        // FillOrder 2 stores the same row LSB-first.
        let lsb = build(true, shorts(2), longs, &[&[0b1000_1101]], false);
        assert_eq!(decode_tiff(&lsb).unwrap().pixels, expect);
    }

    #[test]
    fn palette_with_alpha() {
        // 2x1 palette+alpha: index 1 (green), index 2 (blue, half alpha).
        let mut cmap = vec![0u16; 3 * 256];
        cmap[1 + 256] = 65535; // index1 green
        cmap[2 + 512] = 65535; // index2 blue
        let data = build(
            true,
            vec![
                (258, vec![8, 8]),
                (259, vec![1]),
                (262, vec![3]),
                (277, vec![2]),
                (320, cmap),
                (338, vec![2]),
            ],
            vec![(256, vec![2]), (257, vec![1])],
            &[&[1, 255, 2, 128]],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!(img.pixels, vec![0xff00_ff00, 0x8000_00ff]);
    }

    #[test]
    fn cmyk_spec_inversion() {
        // Stored 0 = max ink: (7,5,13,255) is RGB (7,5,13) with no K ink;
        // (0,0,0,0) is full ink everywhere = black; all-255 is white.
        let data = build(
            true,
            vec![
                (258, vec![8, 8, 8, 8]),
                (259, vec![1]),
                (262, vec![5]),
                (277, vec![4]),
            ],
            vec![(256, vec![3]), (257, vec![1])],
            &[&[7, 5, 13, 255, 0, 0, 0, 0, 255, 255, 255, 255]],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!(img.pixels, vec![0xff07_050d, 0xff00_0000, 0xffff_ffff]);
    }

    #[test]
    fn planar_and_tiles() {
        // Planar RGB 2x1: three one-channel strips.
        let (mut shorts, longs) = rgb_tags(2, 1);
        shorts.retain(|(t, _)| *t != 284);
        shorts.push((284, vec![2]));
        let data = build(true, shorts, longs, &[&[255, 0], &[0, 255], &[0, 0]], false);
        assert_eq!(
            decode_tiff(&data).unwrap().pixels,
            vec![0xffff_0000, 0xff00_ff00]
        );

        // Tiled gray 20x20, 16x16 tiles (padded), value = x + y.
        let mut tiles: Vec<Vec<u8>> = Vec::new();
        for ty in 0..2 {
            for tx in 0..2 {
                let mut tile = Vec::new();
                for r in 0..16 {
                    for c in 0..16 {
                        tile.push(((tx * 16 + c) + (ty * 16 + r)) as u8);
                    }
                }
                tiles.push(tile);
            }
        }
        let segs: Vec<&[u8]> = tiles.iter().map(|t| t.as_slice()).collect();
        let data = build(
            true,
            vec![
                (258, vec![8]),
                (259, vec![1]),
                (262, vec![1]),
                (277, vec![1]),
            ],
            vec![
                (256, vec![20]),
                (257, vec![20]),
                (322, vec![16]),
                (323, vec![16]),
            ],
            &segs,
            true,
        );
        let img = decode_tiff(&data).unwrap();
        assert!(tiff_info(&data).unwrap().tiled);
        assert_eq!(img.pixel(19, 19), 0xff26_2626); // 38
        assert_eq!(img.pixel(16, 0), 0xff10_1010);
        assert_eq!(img.pixel(0, 16), 0xff10_1010);
    }

    #[test]
    fn packbits_and_predictor() {
        // PackBits gray 6x1: repeat 0x40 four times, then literals 1,2.
        let data = build(
            true,
            vec![
                (258, vec![8]),
                (259, vec![32773]),
                (262, vec![1]),
                (277, vec![1]),
            ],
            vec![(256, vec![6]), (257, vec![1])],
            &[&[0xFD, 0x40, 0x01, 1, 2]], // -3 => 4 repeats; 1 => 2 literals
            false,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!(img.pixel(0, 0), 0xff40_4040);
        assert_eq!(img.pixel(5, 0), 0xff02_0202);

        // Predictor 2 on RGB: stored deltas reconstruct the row.
        let (mut shorts, longs) = rgb_tags(3, 1);
        shorts.push((317, vec![2]));
        // Pixels (10,20,30) (15,25,40) (15,30,40): deltas per channel.
        let strip: &[u8] = &[10, 20, 30, 5, 5, 10, 0, 5, 0];
        let data = build(true, shorts, longs, &[strip], false);
        assert_eq!(
            decode_tiff(&data).unwrap().pixels,
            vec![0xff0a_141e, 0xff0f_1928, 0xff0f_1e28]
        );
    }

    /// Tiny TIFF-LZW encoder for fixtures (literal/dictionary codes,
    /// early-change width growth mirroring the decoder contract).
    fn lzw_encode(data: &[u8]) -> Vec<u8> {
        use std::collections::HashMap;
        let mut out_bits: Vec<bool> = Vec::new();
        let push = |code: u32, width: u32, out_bits: &mut Vec<bool>| {
            for i in (0..width).rev() {
                out_bits.push((code >> i) & 1 == 1);
            }
        };
        let mut table: HashMap<Vec<u8>, u32> = (0..256u32).map(|i| (vec![i as u8], i)).collect();
        let mut next = 258u32;
        let mut width = 9u32;
        push(256, width, &mut out_bits);
        let mut cur: Vec<u8> = Vec::new();
        for &byte in data {
            let mut trial = cur.clone();
            trial.push(byte);
            if table.contains_key(&trial) {
                cur = trial;
            } else {
                push(table[&cur], width, &mut out_bits);
                if next < 4096 {
                    table.insert(trial, next);
                    next += 1;
                    // Encoder widens when the next assignable code no
                    // longer fits; decoder early-change compensates.
                    if next == (1 << width) && width < 12 {
                        width += 1;
                    }
                }
                cur = vec![byte];
            }
        }
        if !cur.is_empty() {
            push(table[&cur], width, &mut out_bits);
        }
        push(257, width, &mut out_bits);
        let mut out = vec![0u8; out_bits.len().div_ceil(8)];
        for (i, bit) in out_bits.iter().enumerate() {
            if *bit {
                out[i / 8] |= 1 << (7 - (i % 8));
            }
        }
        out
    }

    #[test]
    fn lzw_round_trip_grows_past_9_bits() {
        // 64x64 gray gradient: enough dictionary growth to widen codes.
        let raw: Vec<u8> = (0..64 * 64)
            .map(|i| ((i % 64) * 3 + (i / 64)) as u8)
            .collect();
        let encoded = lzw_encode(&raw);
        assert!(encoded.len() < raw.len());
        let data = build(
            true,
            vec![
                (258, vec![8]),
                (259, vec![5]),
                (262, vec![1]),
                (277, vec![1]),
            ],
            vec![(256, vec![64]), (257, vec![64])],
            &[&encoded],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        for (i, &v) in raw.iter().enumerate() {
            let expect = 0xff00_0000 | (v as u32) << 16 | (v as u32) << 8 | v as u32;
            assert_eq!(img.pixels[i], expect, "pixel {i}");
        }
        assert_eq!(tiff_info(&data).unwrap().compression, "LZW");
    }

    #[test]
    fn float_and_signed_samples() {
        // Float32 gray: 0.0, 0.5, 1.0, 2.0 (clamped).
        let mut strip = Vec::new();
        for v in [0.0f32, 0.5, 1.0, 2.0] {
            strip.extend(v.to_le_bytes());
        }
        let data = build(
            true,
            vec![
                (258, vec![32]),
                (259, vec![1]),
                (262, vec![1]),
                (277, vec![1]),
                (339, vec![3]),
            ],
            vec![(256, vec![4]), (257, vec![1])],
            &[&strip],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!(
            img.pixels,
            vec![0xff00_0000, 0xff80_8080, 0xffff_ffff, 0xffff_ffff]
        );

        // Signed 16-bit: -32768 -> black, 0 -> mid, 32767 -> white.
        let mut strip = Vec::new();
        for v in [-32768i16, 0, 32767] {
            strip.extend(v.to_le_bytes());
        }
        let data = build(
            true,
            vec![
                (258, vec![16]),
                (259, vec![1]),
                (262, vec![1]),
                (277, vec![1]),
                (339, vec![2]),
            ],
            vec![(256, vec![3]), (257, vec![1])],
            &[&strip],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!(img.pixels, vec![0xff00_0000, 0xff80_8080, 0xffff_ffff]);
    }

    /// Little-endian multi-page TIFF of 8-bit grayscale pages:
    /// (width, height, compression, strip bytes) per page, each
    /// page with its own IFD chained by next-IFD offsets.
    fn build_multipage(pages: &[(u32, u32, u16, &[u8])]) -> Vec<u8> {
        const IFD_LEN: usize = 2 + 9 * 12 + 4;
        let mut ifd_at = Vec::new();
        let mut strip_at = Vec::new();
        let mut cursor = 8usize;
        for (_, _, _, strip) in pages {
            ifd_at.push(cursor);
            cursor += IFD_LEN;
            strip_at.push(cursor);
            cursor += strip.len() + (strip.len() % 2);
        }
        let mut out: Vec<u8> = Vec::new();
        out.extend(b"II");
        out.extend(42u16.to_le_bytes());
        out.extend(8u32.to_le_bytes());
        for (i, (w, h, comp, strip)) in pages.iter().enumerate() {
            assert_eq!(out.len(), ifd_at[i]);
            let shorts: [(u16, u16); 4] = [(258, 8), (259, *comp), (262, 1), (277, 1)];
            let longs: [(u16, u32); 5] = [
                (256, *w),
                (257, *h),
                (273, strip_at[i] as u32),
                (278, *h),
                (279, strip.len() as u32),
            ];
            let mut tags: Vec<(u16, u16, u32, [u8; 4])> = Vec::new();
            for (tag, v) in shorts {
                let mut field = [0u8; 4];
                field[..2].copy_from_slice(&v.to_le_bytes());
                tags.push((tag, 3, 1, field));
            }
            for (tag, v) in longs {
                tags.push((tag, 4, 1, v.to_le_bytes()));
            }
            tags.sort_by_key(|t| t.0);
            out.extend((tags.len() as u16).to_le_bytes());
            for (tag, typ, count, field) in tags {
                out.extend(tag.to_le_bytes());
                out.extend(typ.to_le_bytes());
                out.extend(count.to_le_bytes());
                out.extend(field);
            }
            let next = ifd_at.get(i + 1).copied().unwrap_or(0) as u32;
            out.extend(next.to_le_bytes());
            assert_eq!(out.len(), strip_at[i]);
            out.extend(*strip);
            if strip.len() % 2 == 1 {
                out.push(0);
            }
        }
        out
    }

    #[test]
    fn multipage_decodes_every_page() {
        // Three grayscale pages, each with its own geometry.
        let data = build_multipage(&[
            (2, 1, 1, &[0, 255]),
            (1, 2, 1, &[64, 192]),
            (3, 1, 1, &[10, 20, 30]),
        ]);
        assert_eq!(tiff_info(&data).unwrap().pages, 3);
        assert_eq!(
            decode_tiff(&data).unwrap().pixels,
            vec![0xff00_0000, 0xffff_ffff]
        );
        let p1 = decode_tiff_page(&data, 1).unwrap();
        assert_eq!((p1.width, p1.height), (1, 2));
        assert_eq!(p1.pixels, vec![0xff40_4040, 0xffc0_c0c0]);
        let p2 = decode_tiff_page(&data, 2).unwrap();
        assert_eq!(p2.pixels, vec![0xff0a_0a0a, 0xff14_1414, 0xff1e_1e1e]);
        let info = tiff_page_info(&data, 2).unwrap();
        assert_eq!((info.page, info.pages, info.width), (2, 3, 3));
        // Past the end is a named error, never a wrap to page 0.
        assert!(decode_tiff_page(&data, 3)
            .unwrap_err()
            .contains("does not exist"));
        assert!(tiff_page_info(&data, 3).is_err());
        // A next-IFD cycle back to page 0 is corrupt
        // geometry (the audit errors on it), not a chain
        // that politely ends at 3 (proof3).
        let mut cyclic = data.clone();
        let last_next = cyclic.len() - 4 - 4; // strip(3+pad) then next field before it
        cyclic[last_next..last_next + 4].copy_from_slice(&8u32.to_le_bytes());
        assert!(tiff_info(&cyclic).unwrap_err().contains("cycles"));
        assert!(decode_tiff_page(&cyclic, 2).is_err());
    }

    #[test]
    fn deflate_compression_both_codes_and_predictor() {
        // 8x4 RGB, rows of red/green/blue/(10,20,30) twice.
        // zlib streams produced by Python zlib (level 9) over the
        // raw rows and over predictor-2 differenced rows.
        let plain: &[u8] = &[
            120, 218, 251, 207, 192, 192, 240, 31, 132, 185, 68, 228, 254, 211, 128, 13, 0, 253,
            204, 25, 201,
        ];
        let pred: &[u8] = &[
            120, 218, 251, 207, 192, 192, 248, 31, 132, 185, 68, 228, 191, 190, 121, 4, 103, 255,
            167, 146, 56, 0, 74, 146, 32, 241,
        ];
        let row = [
            0xffff_0000,
            0xff00_ff00,
            0xff00_00ff,
            0xff0a_141e,
            0xffff_0000,
            0xff00_ff00,
            0xff00_00ff,
            0xff0a_141e,
        ];
        let expect: Vec<u32> = row.iter().copied().cycle().take(32).collect();
        for (code, strip, predictor) in [(8u16, plain, 1u16), (32946, pred, 2)] {
            let (mut shorts, longs) = rgb_tags(8, 4);
            shorts.retain(|(t, _)| *t != 259);
            shorts.push((259, vec![code]));
            shorts.push((317, vec![predictor]));
            let data = build(true, shorts, longs, &[strip], false);
            assert_eq!(tiff_info(&data).unwrap().compression, "Deflate");
            assert_eq!(decode_tiff(&data).unwrap().pixels, expect, "code {code}");
        }
        // Corrupt and short Deflate strips are named errors.
        let (mut shorts, longs) = rgb_tags(8, 4);
        shorts.retain(|(t, _)| *t != 259);
        shorts.push((259, vec![8]));
        let data = build(
            true,
            shorts.clone(),
            longs.clone(),
            &[&[0x78, 0x9c, 1, 2, 3]],
            false,
        );
        assert!(decode_tiff(&data).unwrap_err().contains("Deflate"));
        // Valid stream, but the header promises twice the rows.
        let (mut shorts, longs) = rgb_tags(8, 8);
        shorts.retain(|(t, _)| *t != 259);
        shorts.push((259, vec![32946]));
        let data = build(true, shorts, longs, &[plain], false);
        assert!(decode_tiff(&data).unwrap_err().contains("Deflate"));
    }

    #[test]
    fn multipage_counts_pages_decodes_first() {
        let (shorts, longs) = rgb_tags(1, 1);
        let mut data = build(true, shorts, longs, &[&[9, 8, 7]], false);
        // Append a second (empty) IFD and point the first IFD at it.
        let second_at = data.len() as u32;
        let next_field = 8 + 2 + (data[8] as usize) * 12; // entry count at IFD start (LE, small)
        data[next_field..next_field + 4].copy_from_slice(&second_at.to_le_bytes());
        data.extend(0u16.to_le_bytes()); // 0 entries
        data.extend(0u32.to_le_bytes()); // no third page
        assert_eq!(tiff_info(&data).unwrap().pages, 2);
        assert_eq!(decode_tiff(&data).unwrap().pixels, vec![0xff09_0807]);
    }

    #[test]
    fn unsupported_and_hostile_inputs_are_named_errors() {
        assert!(decode_tiff(b"not a tiff").is_err());
        assert!(decode_tiff(b"II+\0\x08\0\0\0\0\0\0\0\0\0\0\0")
            .unwrap_err()
            .contains("BigTIFF"));
        // JPEG compression is named, not "unknown format".
        let (mut shorts, longs) = rgb_tags(1, 1);
        shorts.retain(|(t, _)| *t != 259);
        shorts.push((259, vec![7]));
        let data = build(true, shorts, longs, &[&[0, 0, 0]], false);
        assert!(decode_tiff(&data).unwrap_err().contains("JPEG"));
        // Subsampled raw YCbCr decodes chunky; a truncated
        // block is a named truncation, not a partial image.
        let (mut shorts, longs) = rgb_tags(1, 1);
        shorts.retain(|(t, _)| *t != 262);
        shorts.push((262, vec![6]));
        shorts.push((530, vec![2, 2]));
        let data = build(true, shorts, longs, &[&[0, 0, 0]], false);
        assert!(decode_tiff(&data).unwrap_err().contains("truncated"));
        // Every truncation of a valid file: error or image, never panic.
        let (shorts, longs) = rgb_tags(4, 4);
        let strip = vec![128u8; 4 * 4 * 3];
        let data = build(true, shorts, longs, &[&strip], false);
        for cut in 0..data.len() {
            let _ = decode_tiff(&data[..cut]);
            let _ = tiff_info(&data[..cut]);
        }
        // Absurd dimensions hit the pixel cap before allocating.
        let (shorts, mut longs) = rgb_tags(1, 1);
        longs.retain(|(t, _)| *t != 256 && *t != 257);
        longs.push((256, vec![100_000]));
        longs.push((257, vec![100_000]));
        let data = build(true, shorts, longs, &[&[0, 0, 0]], false);
        assert!(decode_tiff(&data).unwrap_err().contains("cap"));
    }

    // Producer fixtures: 4x2 RGB (255,0,0) (0,255,0) (0,0,255)
    // (10,20,30) / (200,100,50) (1,2,3) (90,80,70)
    // (255,255,255), written 2026-12-18 on the build VM.
    // Pillow 10.2 (libtiff) compression="jpeg": abbreviated
    // strip (SOI+SOF+SOS) + JPEGTables tag.
    const PILLOW_JPEG_TIFF: &[u8] = &[
        73, 73, 42, 0, 152, 0, 0, 0, 255, 216, 255, 192, 0, 17, 8, 0, 2, 0, 4, 3, 82, 17, 0, 71,
        17, 0, 66, 17, 0, 255, 218, 0, 12, 3, 82, 0, 71, 0, 66, 0, 0, 63, 0, 236, 62, 30, 120, 111,
        66, 214, 44, 181, 235, 189, 79, 69, 211, 111, 110, 78, 187, 122, 12, 215, 54, 169, 43, 145,
        230, 116, 220, 192, 154, 233, 126, 18, 248, 127, 69, 214, 188, 47, 123, 115, 170, 233, 22,
        23, 211, 166, 163, 52, 9, 45, 213, 178, 74, 203, 26, 5, 84, 64, 88, 18, 21, 84, 0, 7, 64,
        0, 2, 183, 254, 11, 232, 90, 70, 177, 224, 89, 31, 83, 210, 172, 111, 94, 11, 249, 225,
        133, 174, 109, 210, 83, 28, 121, 13, 177, 119, 3, 133, 220, 204, 112, 56, 203, 19, 222,
        191, 255, 217, 0, 11, 0, 0, 1, 3, 0, 1, 0, 0, 0, 4, 0, 0, 0, 1, 1, 3, 0, 1, 0, 0, 0, 2, 0,
        0, 0, 2, 1, 3, 0, 3, 0, 0, 0, 34, 1, 0, 0, 3, 1, 3, 0, 1, 0, 0, 0, 7, 0, 0, 0, 6, 1, 3, 0,
        1, 0, 0, 0, 2, 0, 0, 0, 17, 1, 4, 0, 1, 0, 0, 0, 8, 0, 0, 0, 21, 1, 3, 0, 1, 0, 0, 0, 3, 0,
        0, 0, 22, 1, 3, 0, 1, 0, 0, 0, 2, 0, 0, 0, 23, 1, 4, 0, 1, 0, 0, 0, 143, 0, 0, 0, 28, 1, 3,
        0, 1, 0, 0, 0, 1, 0, 0, 0, 91, 1, 7, 0, 33, 1, 0, 0, 40, 1, 0, 0, 0, 0, 0, 0, 8, 0, 8, 0,
        8, 0, 255, 216, 255, 219, 0, 67, 0, 8, 6, 6, 7, 6, 5, 8, 7, 7, 7, 9, 9, 8, 10, 12, 20, 13,
        12, 11, 11, 12, 25, 18, 19, 15, 20, 29, 26, 31, 30, 29, 26, 28, 28, 32, 36, 46, 39, 32, 34,
        44, 35, 28, 28, 40, 55, 41, 44, 48, 49, 52, 52, 52, 31, 39, 57, 61, 56, 50, 60, 46, 51, 52,
        50, 255, 196, 0, 31, 0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5,
        6, 7, 8, 9, 10, 11, 255, 196, 0, 181, 16, 0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125,
        1, 2, 3, 0, 4, 17, 5, 18, 33, 49, 65, 6, 19, 81, 97, 7, 34, 113, 20, 50, 129, 145, 161, 8,
        35, 66, 177, 193, 21, 82, 209, 240, 36, 51, 98, 114, 130, 9, 10, 22, 23, 24, 25, 26, 37,
        38, 39, 40, 41, 42, 52, 53, 54, 55, 56, 57, 58, 67, 68, 69, 70, 71, 72, 73, 74, 83, 84, 85,
        86, 87, 88, 89, 90, 99, 100, 101, 102, 103, 104, 105, 106, 115, 116, 117, 118, 119, 120,
        121, 122, 131, 132, 133, 134, 135, 136, 137, 138, 146, 147, 148, 149, 150, 151, 152, 153,
        154, 162, 163, 164, 165, 166, 167, 168, 169, 170, 178, 179, 180, 181, 182, 183, 184, 185,
        186, 194, 195, 196, 197, 198, 199, 200, 201, 202, 210, 211, 212, 213, 214, 215, 216, 217,
        218, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 241, 242, 243, 244, 245, 246, 247,
        248, 249, 250, 255, 217,
    ];
    // ImageMagick 6.9 TIFF64: BigTIFF, Deflate + predictor 2,
    // LONG8 strip offset/count.
    pub(super) const IMAGEMAGICK_BIGTIFF: &[u8] = &[
        73, 73, 43, 0, 8, 0, 0, 0, 46, 0, 0, 0, 0, 0, 0, 0, 120, 218, 251, 207, 192, 192, 248, 31,
        132, 185, 68, 228, 79, 164, 24, 89, 206, 187, 24, 233, 231, 188, 116, 253, 78, 0, 100, 57,
        9, 58, 16, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 1, 3, 0, 3, 0, 0, 0, 0, 0,
        0, 0, 8, 0, 8, 0, 8, 0, 0, 0, 3, 1, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0,
        6, 1, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 10, 1, 3, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 17, 1, 16, 0, 1, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0,
        0, 18, 1, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 21, 1, 3, 0, 1, 0, 0, 0, 0,
        0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 22, 1, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0,
        0, 23, 1, 16, 0, 1, 0, 0, 0, 0, 0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 28, 1, 3, 0, 1, 0, 0, 0,
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 41, 1, 3, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
        0, 0, 61, 1, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 62, 1, 5, 0, 2, 0, 0, 0,
        0, 0, 0, 0, 174, 1, 0, 0, 0, 0, 0, 0, 63, 1, 5, 0, 6, 0, 0, 0, 0, 0, 0, 0, 126, 1, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 133, 235, 81, 0, 0, 0, 128, 0, 195, 245, 168, 0, 0, 0, 0,
        2, 205, 204, 76, 0, 0, 0, 0, 1, 205, 204, 76, 0, 0, 0, 128, 0, 205, 204, 76, 0, 0, 0, 0, 2,
        143, 194, 245, 0, 0, 0, 0, 16, 55, 26, 160, 0, 0, 0, 0, 2, 43, 135, 10, 0, 0, 0, 32, 0,
    ];

    #[test]
    fn bigtiff_producer_fixture_decodes() {
        let info = tiff_info(IMAGEMAGICK_BIGTIFF).unwrap();
        assert!(info.big);
        assert_eq!((info.width, info.height), (4, 2));
        assert!(info.summary().starts_with("BigTIFF"), "{}", info.summary());
        let img = decode_tiff(IMAGEMAGICK_BIGTIFF).unwrap();
        assert_eq!(
            img.pixels,
            vec![
                0xffff_0000,
                0xff00_ff00,
                0xff00_00ff,
                0xff0a_141e,
                0xffc8_6432,
                0xff01_0203,
                0xff5a_5046,
                0xffff_ffff
            ]
        );
        // Every truncation: error or image, never panic.
        for cut in 0..IMAGEMAGICK_BIGTIFF.len() {
            let _ = decode_tiff(&IMAGEMAGICK_BIGTIFF[..cut]);
            let _ = tiff_info(&IMAGEMAGICK_BIGTIFF[..cut]);
        }
    }

    #[test]
    fn jpeg_compression_producer_fixture_decodes() {
        let info = tiff_info(PILLOW_JPEG_TIFF).unwrap();
        assert_eq!(info.compression, "JPEG");
        let img = decode_tiff(PILLOW_JPEG_TIFF).unwrap();
        assert_eq!((img.width, img.height), (4, 2));
        // libtiff/Pillow decode of the same file, first row:
        // (255,0,3) (5,255,0) (0,5,255) (34,21,35). JPEG is
        // lossy and decoders round differently; allow slack.
        let expected: [(i32, i32, i32); 4] = [(255, 0, 3), (5, 255, 0), (0, 5, 255), (34, 21, 35)];
        for (pixel, (er, eg, eb)) in img.pixels[..4].iter().zip(expected) {
            let (r, g, b) = (
                ((pixel >> 16) & 0xff) as i32,
                ((pixel >> 8) & 0xff) as i32,
                (pixel & 0xff) as i32,
            );
            assert!(
                (r - er).abs() <= 4 && (g - eg).abs() <= 4 && (b - eb).abs() <= 4,
                "pixel {r},{g},{b} vs libtiff {er},{eg},{eb}"
            );
        }
        for cut in 0..PILLOW_JPEG_TIFF.len() {
            let _ = decode_tiff(&PILLOW_JPEG_TIFF[..cut]);
        }
    }

    #[test]
    fn jpeg_segment_stream_splicing() {
        // Self-contained segment passes through.
        let full = [
            0xff, 0xd8, 0xff, 0xdb, 0, 4, 0, 0, 0xff, 0xc4, 0, 4, 0, 0, 0xff, 0xda,
        ];
        assert_eq!(jpeg_segment_stream(&full, &[], true).unwrap(), full);
        // Abbreviated segment + tables splice.
        let abbreviated = [0xff, 0xd8, 0xff, 0xc0, 0, 4, 8, 0];
        let tables = [0xff, 0xd8, 0xff, 0xdb, 0, 4, 0, 0, 0xff, 0xd9];
        assert_eq!(
            jpeg_segment_stream(&abbreviated, &tables, true).unwrap(),
            vec![0xff, 0xd8, 0xff, 0xdb, 0, 4, 0, 0, 0xff, 0xc0, 0, 4, 8, 0]
        );
        // Abbreviated without tables is a named error.
        assert!(jpeg_segment_stream(&abbreviated, &[], true)
            .unwrap_err()
            .contains("JPEGTables"));
        assert!(jpeg_segment_stream(&[0, 1, 2], &tables, true).is_err());
    }

    /// Encode one row with the floating-point predictor
    /// (byte-plane shuffle + differencing), the inverse of
    /// the decoder transform; verified against libtiff
    /// (Pillow/ImageMagick) in both byte orders.
    fn predictor3_encode(samples: &[u8], bps: usize, stride: usize) -> Vec<u8> {
        let wc = samples.len() / bps;
        let mut buf = vec![0u8; samples.len()];
        for i in 0..wc {
            for j in 0..bps {
                buf[j * wc + i] = samples[i * bps + (bps - 1 - j)];
            }
        }
        for i in (stride..buf.len()).rev() {
            buf[i] = buf[i].wrapping_sub(buf[i - stride]);
        }
        buf
    }

    #[test]
    fn float_predictor3_gray_and_rgb() {
        // 4x2 float32 gray, deflate-free (compression 1):
        // predictor applies to the stored rows either way.
        let values = [0.0f32, 0.25, 0.5, 1.0, 0.125, 0.75, 0.0625, 0.375];
        let mut strip = Vec::new();
        for row in values.chunks(4) {
            let raw: Vec<u8> = row.iter().flat_map(|v| v.to_le_bytes()).collect();
            strip.extend(predictor3_encode(&raw, 4, 1));
        }
        let data = build(
            true,
            vec![
                (258, vec![32]),
                (259, vec![1]),
                (262, vec![1]),
                (277, vec![1]),
                (317, vec![3]),
                (339, vec![3]),
            ],
            vec![(256, vec![4]), (257, vec![2]), (278, vec![2])],
            &[&strip],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        let expected: Vec<u32> = values
            .iter()
            .map(|v| {
                let g = (v * 255.0).round() as u32;
                0xff00_0000 | (g << 16) | (g << 8) | g
            })
            .collect();
        assert_eq!(img.pixels, expected);

        // RGB float, stride = 3 (chunky spp).
        let rgb = [(0.0f32, 0.25, 0.5), (1.0, 0.125, 0.75)];
        let raw: Vec<u8> = rgb
            .iter()
            .flat_map(|(r, g, b)| [r, g, b])
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let strip = predictor3_encode(&raw, 4, 3);
        let data = build(
            true,
            vec![
                (258, vec![32, 32, 32]),
                (259, vec![1]),
                (262, vec![2]),
                (277, vec![3]),
                (284, vec![1]),
                (317, vec![3]),
                (339, vec![3, 3, 3]),
            ],
            vec![(256, vec![2]), (257, vec![1]), (278, vec![1])],
            &[&strip],
            false,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!(img.pixels, vec![0xff00_4080, 0xffff_20bf]);

        // Predictor 3 on integer samples is a named error.
        let (mut shorts, longs) = rgb_tags(1, 1);
        shorts.push((317, vec![3]));
        let data = build(true, shorts, longs, &[&[0, 0, 0]], false);
        assert!(decode_tiff(&data)
            .unwrap_err()
            .contains("floating-point predictor"));
    }

    #[test]
    fn ycbcr_and_lab_photometrics() {
        // Strip bytes written by libtiff (Pillow YCbCr mode /
        // LAB mode) for the 4x2 producer image above.
        let ycbcr: &[u8] = &[
            76, 84, 255, 149, 43, 21, 29, 255, 107, 18, 134, 122, 124, 86, 182, 1, 128, 127, 81,
            121, 133, 255, 128, 128,
        ];
        let (mut shorts, longs) = rgb_tags(4, 2);
        shorts.retain(|(t, _)| *t != 262);
        shorts.push((262, vec![6]));
        shorts.push((530, vec![1, 1]));
        let data = build(true, shorts, longs, &[ycbcr], false);
        let img = decode_tiff(&data).unwrap();
        let expected = [
            0xffff_0000u32,
            0xff00_ff00,
            0xff00_00ff,
            0xff0a_141e,
            0xffc8_6432,
            0xff01_0203,
            0xff5a_5046,
            0xffff_ffff,
        ];
        for (pixel, want) in img.pixels.iter().zip(expected) {
            for shift in [16, 8, 0] {
                let got = ((pixel >> shift) & 0xff) as i32;
                let want_channel = ((want >> shift) & 0xff) as i32;
                assert!((got - want_channel).abs() <= 2, "{pixel:08x} vs {want:08x}");
            }
        }

        let lab: &[u8] = &[
            138, 81, 70, 224, 177, 81, 75, 68, 144, 15, 254, 248, 138, 38, 46, 1, 0, 0, 89, 3, 8,
            255, 0, 0,
        ];
        let (mut shorts, longs) = rgb_tags(4, 2);
        shorts.retain(|(t, _)| *t != 262);
        shorts.push((262, vec![8]));
        let data = build(true, shorts, longs, &[lab], false);
        let img = decode_tiff(&data).unwrap();
        for (pixel, want) in img.pixels.iter().zip(expected) {
            for shift in [16, 8, 0] {
                let got = ((pixel >> shift) & 0xff) as i32;
                let want_channel = ((want >> shift) & 0xff) as i32;
                assert!(
                    (got - want_channel).abs() <= 12,
                    "{pixel:08x} vs {want:08x}"
                );
            }
        }
        assert_eq!(tiff_info(&data).unwrap().photometric, "CIELAB");
    }
    #[test]
    fn ycbcr_subsampled_and_icclab() {
        // 4x2, 2x2 subsampling: two blocks, neutral chroma,
        // so each pixel is gray at its Y. Block packing is
        // Y00 Y10 Y01 Y11 Cb Cr per block.
        let strip: &[u8] = &[
            10, 20, 30, 40, 128, 128, // block x=0
            50, 60, 70, 80, 128, 128, // block x=2
        ];
        let (mut shorts, longs) = rgb_tags(4, 2);
        shorts.retain(|(t, _)| *t != 262);
        shorts.push((262, vec![6]));
        shorts.push((530, vec![2, 2]));
        let data = build(true, shorts.clone(), longs.clone(), &[strip], false);
        let img = decode_tiff(&data).unwrap();
        let grays: Vec<u32> = img.pixels.iter().map(|p| p & 0xff).collect();
        assert_eq!(
            grays,
            vec![10, 20, 50, 60, 30, 40, 70, 80],
            "{:08x?}",
            img.pixels
        );
        // 2x1: Y0 Y1 Cb Cr per pair, one row.
        let strip: &[u8] = &[90, 100, 128, 128, 110, 120, 128, 128];
        let (mut shorts, longs) = rgb_tags(4, 1);
        shorts.retain(|(t, _)| *t != 262);
        shorts.push((262, vec![6]));
        shorts.push((530, vec![2, 1]));
        let data = build(true, shorts, longs, &[strip], false);
        let img = decode_tiff(&data).unwrap();
        let grays: Vec<u32> = img.pixels.iter().map(|p| p & 0xff).collect();
        assert_eq!(grays, vec![90, 100, 110, 120]);
        // Odd width 3x1 at 2x1: second block's second Y is
        // padding, consumed but not shown.
        let strip: &[u8] = &[90, 100, 128, 128, 110, 0, 128, 128];
        let (mut shorts, longs) = rgb_tags(3, 1);
        shorts.retain(|(t, _)| *t != 262);
        shorts.push((262, vec![6]));
        shorts.push((530, vec![2, 1]));
        let data = build(true, shorts, longs, &[strip], false);
        let img = decode_tiff(&data).unwrap();
        let grays: Vec<u32> = img.pixels.iter().map(|p| p & 0xff).collect();
        assert_eq!(grays, vec![90, 100, 110]);
        // Planar subsampled is a named error, not a guess.
        let (mut shorts, longs) = rgb_tags(4, 2);
        shorts.retain(|(t, _)| *t != 262 && *t != 284);
        shorts.push((262, vec![6]));
        shorts.push((284, vec![2]));
        shorts.push((530, vec![2, 2]));
        let data = build(true, shorts, longs, &[strip], false);
        assert!(decode_tiff(&data).unwrap_err().contains("subsampling"));

        // ICCLAB: L=255,a=b=128 is white; L=0 is black.
        let strip: &[u8] = &[255, 128, 128, 0, 128, 128];
        let (mut shorts, longs) = rgb_tags(2, 1);
        shorts.retain(|(t, _)| *t != 262);
        shorts.push((262, vec![9]));
        let data = build(true, shorts, longs, &[strip], false);
        let img = decode_tiff(&data).unwrap();
        assert_eq!(img.pixels[0], 0xffff_ffff, "{:08x}", img.pixels[0]);
        assert_eq!(img.pixels[1], 0xff00_0000, "{:08x}", img.pixels[1]);
        assert_eq!(tiff_info(&data).unwrap().photometric, "ICCLAB");
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    #[test]
    fn forged_long8_width_does_not_truncate() {
        // BigTIFF with ImageWidth as LONG8 = 2^32+2: narrowing
        // to u32 would silently decode a 2-wide image.
        let mut data = Vec::new();
        data.extend_from_slice(b"II");
        data.extend_from_slice(&43u16.to_le_bytes());
        data.extend_from_slice(&8u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&16u64.to_le_bytes()); // IFD at 16
        data.extend_from_slice(&1u64.to_le_bytes()); // 1 entry
        data.extend_from_slice(&256u16.to_le_bytes()); // ImageWidth
        data.extend_from_slice(&16u16.to_le_bytes()); // LONG8
        data.extend_from_slice(&1u64.to_le_bytes());
        data.extend_from_slice(&((1u64 << 32) + 2).to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        let err = tiff_info(&data).unwrap_err();
        assert!(err.contains("ImageWidth"), "{err}");
    }

    #[test]
    fn ifd_offset_outside_file_is_named_error() {
        let mut data = Vec::new();
        data.extend_from_slice(b"II");
        data.extend_from_slice(&42u16.to_le_bytes());
        data.extend_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        assert!(tiff_info(&data).is_err());
        assert!(decode_tiff(&data).is_err());
    }

    #[test]
    fn bits_per_sample_over_64_is_named_error() {
        // Seed TIFF with BitsPerSample forged to 1000: clamping
        // to 64 would mis-decode; it must be named.
        let mut data = crate::hostile::seed_tiff();
        let bits_at = 8 + 2 + 9 * 12 + 4;
        data[bits_at..bits_at + 2].copy_from_slice(&1000u16.to_le_bytes());
        let err = decode_tiff(&data).unwrap_err();
        assert!(err.contains("BitsPerSample"), "{err}");
    }
}

#[cfg(test)]
mod proof_tests {
    use super::tests::{build, rgb_tags};
    use super::*;

    /// Raw classic-LE TIFF from explicit (tag, type, count,
    /// value-bytes) entries plus a tail blob (segment data).
    /// External values sit between the IFD and the tail.
    fn raw_tiff(entries: &[(u16, u16, u32, Vec<u8>)], tail: &[u8]) -> Vec<u8> {
        let ifd_len = 2 + entries.len() * 12 + 4;
        let ext_at = 8 + ifd_len;
        let mut out = Vec::new();
        out.extend(b"II");
        out.extend(42u16.to_le_bytes());
        out.extend(8u32.to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        let mut ext: Vec<u8> = Vec::new();
        for (tag, typ, count, bytes) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(typ.to_le_bytes());
            out.extend(count.to_le_bytes());
            if bytes.len() <= 4 {
                let mut field = bytes.clone();
                field.resize(4, 0);
                out.extend(field);
            } else {
                out.extend(((ext_at + ext.len()) as u32).to_le_bytes());
                ext.extend(bytes);
                if bytes.len() % 2 == 1 {
                    ext.push(0);
                }
            }
        }
        out.extend(0u32.to_le_bytes());
        out.extend(ext);
        out.extend(tail);
        out
    }

    fn tail_at(entries: &[(u16, u16, u32, Vec<u8>)]) -> u32 {
        let mut at = 8 + 2 + entries.len() * 12 + 4;
        for (_, _, _, bytes) in entries {
            if bytes.len() > 4 {
                at += bytes.len() + (bytes.len() % 2);
            }
        }
        at as u32
    }

    fn shorts(vals: &[u16]) -> Vec<u8> {
        vals.iter().flat_map(|v| v.to_le_bytes()).collect()
    }
    fn longs(vals: &[u32]) -> Vec<u8> {
        vals.iter().flat_map(|v| v.to_le_bytes()).collect()
    }
    fn slongs(vals: &[i32]) -> Vec<u8> {
        vals.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    /// 2x1 RGB8 entries with caller-chosen strip offset/count
    /// entries (type included, so SLONG forgeries fit).
    fn rgb2_entries(
        offset_entry: (u16, u32, Vec<u8>),
        count_entry: (u16, u32, Vec<u8>),
    ) -> Vec<(u16, u16, u32, Vec<u8>)> {
        vec![
            (256, 4, 1, longs(&[2])),
            (257, 4, 1, longs(&[1])),
            (258, 3, 3, shorts(&[8, 8, 8])),
            (259, 3, 1, shorts(&[1])),
            (262, 3, 1, shorts(&[2])),
            (273, offset_entry.0, offset_entry.1, offset_entry.2),
            (277, 3, 1, shorts(&[3])),
            (278, 4, 1, longs(&[1])),
            (279, count_entry.0, count_entry.1, count_entry.2),
            (284, 3, 1, shorts(&[1])),
        ]
    }

    #[test]
    fn predictor3_unequal_float_widths_refused_not_panic() {
        // Chunky RGB float with BitsPerSample 32/16/16: the
        // byte-plane shuffle assumes one width; indexing it
        // with the first channel's width overruns the row.
        let strip = [0u8; 16]; // 2 px * (4+2+2) bytes
        let data = build(
            true,
            vec![
                (258, vec![32, 16, 16]),
                (259, vec![1]),
                (262, vec![2]),
                (277, vec![3]),
                (284, vec![1]),
                (317, vec![3]),
                (339, vec![3, 3, 3]),
            ],
            vec![(256, vec![2]), (257, vec![1]), (278, vec![1])],
            &[&strip],
            false,
        );
        let err = decode_tiff(&data).unwrap_err();
        assert!(err.contains("predictor"), "{err}");
    }

    #[test]
    fn mixed_sample_widths_unpack_as_one_bit_stream() {
        // BitsPerSample 4/8/8, two pixels packed MSB-first as
        // a continuous stream: (15,0xAB,0xCD) (0,0x12,0x34).
        let mut bits: Vec<bool> = Vec::new();
        let push = |v: u32, n: u32, bits: &mut Vec<bool>| {
            for i in (0..n).rev() {
                bits.push((v >> i) & 1 == 1);
            }
        };
        push(15, 4, &mut bits);
        push(0xAB, 8, &mut bits);
        push(0xCD, 8, &mut bits);
        push(0, 4, &mut bits);
        push(0x12, 8, &mut bits);
        push(0x34, 8, &mut bits);
        let mut strip = vec![0u8; bits.len().div_ceil(8)];
        for (i, b) in bits.iter().enumerate() {
            if *b {
                strip[i / 8] |= 1 << (7 - (i % 8));
            }
        }
        let data = build(
            true,
            vec![
                (258, vec![4, 8, 8]),
                (259, vec![1]),
                (262, vec![2]),
                (277, vec![3]),
                (284, vec![1]),
            ],
            vec![(256, vec![2]), (257, vec![1]), (278, vec![1])],
            &[&strip],
            false,
        );
        assert_eq!(
            decode_tiff(&data).unwrap().pixels,
            vec![0xFFFF_ABCD, 0xFF00_1234]
        );
    }

    #[test]
    fn signed_and_unsigned_64_bit_normalize() {
        assert_eq!(normalize(i64::MIN as u64, 64, 2), 0);
        assert_eq!(normalize(i64::MAX as u64, 64, 2), 65535);
        let mid = normalize(0, 64, 2);
        assert!((32760..=32775).contains(&mid), "{mid}");
        assert_eq!(normalize(u64::MAX, 64, 1), 65535);
        assert_eq!(normalize(0, 64, 1), 0);
        // 63-bit signed extremes.
        assert_eq!(normalize(1u64 << 62, 63, 2), 0); // -2^62 sign-extended pattern
        assert_eq!(normalize((1u64 << 62) - 1, 63, 2), 65535);
    }

    #[test]
    fn negative_segment_offset_and_count_refused() {
        let strip: &[u8] = &[255, 0, 0, 0, 255, 0];
        // SLONG strip offset -8 must not clamp to the header.
        let entries = rgb2_entries((9, 1, slongs(&[-8])), (4, 1, longs(&[6])));
        let data = raw_tiff(&entries, strip);
        assert!(decode_tiff(&data).is_err());
        // SLONG byte count -1 must not become "to EOF".
        let mut entries = rgb2_entries((4, 1, longs(&[0])), (9, 1, slongs(&[-1])));
        let at = tail_at(&entries);
        entries[5].3 = longs(&[at]);
        let data = raw_tiff(&entries, strip);
        assert!(decode_tiff(&data).is_err());
        // Offset 0 points into the TIFF header itself.
        let entries = rgb2_entries((4, 1, longs(&[0])), (4, 1, longs(&[6])));
        let data = raw_tiff(&entries, strip);
        assert!(decode_tiff(&data).is_err());
    }

    #[test]
    fn zero_and_overlong_byte_counts_refused() {
        let strip: &[u8] = &[255, 0, 0, 0, 255, 0];
        // Declared count 0 with a real offset: corrupt, not
        // "read to EOF".
        let mut entries = rgb2_entries((4, 1, longs(&[0])), (4, 1, longs(&[0])));
        let at = tail_at(&entries);
        entries[5].3 = longs(&[at]);
        let data = raw_tiff(&entries, strip);
        assert!(decode_tiff(&data).is_err());
        // PackBits strip that decodes fully but declares a
        // count running past EOF: the count is a lie.
        let packed: &[u8] = &[0xFB, 0x40]; // repeat 0x40 x6
        let mut entries = rgb2_entries((4, 1, longs(&[0])), (4, 1, longs(&[10_000])));
        entries[3].3 = shorts(&[32773]);
        let at = tail_at(&entries);
        entries[5].3 = longs(&[at]);
        let data = raw_tiff(&entries, packed);
        assert!(decode_tiff(&data).is_err());
    }

    #[test]
    fn duplicate_tags_refused_not_first_wins() {
        let (shorts, mut longs) = rgb_tags(2, 1);
        longs.push((256, vec![1])); // second ImageWidth
        let data = build(true, shorts, longs, &[&[255, 0, 0, 0, 255, 0]], false);
        let err = decode_tiff(&data).unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
    }

    #[test]
    fn partial_or_ambiguous_tile_tags_refused() {
        // TileWidth without TileLength, strips present: the
        // tile tag must not be silently ignored.
        let (shorts, mut longs) = rgb_tags(2, 1);
        longs.push((322, vec![16]));
        let data = build(
            true,
            shorts.clone(),
            longs,
            &[&[255, 0, 0, 0, 255, 0]],
            false,
        );
        assert!(decode_tiff(&data).unwrap_err().contains("Tile"));
        // Both strip and tile offset tags: ambiguous layout.
        let (shorts, mut longs) = rgb_tags(2, 1);
        longs.push((322, vec![2]));
        longs.push((323, vec![1]));
        longs.push((273, vec![8])); // StripOffsets alongside tiles
        let data = build(true, shorts, longs, &[&[255, 0, 0, 0, 255, 0]], true);
        assert!(decode_tiff(&data).is_err());
    }

    #[test]
    fn fill_order_and_extra_samples_validated() {
        let (mut shorts, longs) = rgb_tags(1, 1);
        shorts.push((266, vec![3]));
        let data = build(true, shorts, longs.clone(), &[&[9, 9, 9]], false);
        assert!(decode_tiff(&data).unwrap_err().contains("FillOrder"));
        // RGB + alpha (spp 4) with two ExtraSamples values.
        let data = build(
            true,
            vec![
                (258, vec![8, 8, 8, 8]),
                (259, vec![1]),
                (262, vec![2]),
                (277, vec![4]),
                (284, vec![1]),
                (338, vec![2, 2]),
            ],
            vec![(256, vec![1]), (257, vec![1]), (278, vec![1])],
            &[&[255, 0, 0, 128]],
            false,
        );
        assert!(decode_tiff(&data).unwrap_err().contains("ExtraSamples"));
        // ExtraSamples with no extra sample at all.
        let (mut shorts, longs) = rgb_tags(1, 1);
        shorts.push((338, vec![2]));
        let data = build(true, shorts, longs, &[&[9, 9, 9]], false);
        assert!(decode_tiff(&data).is_err());
    }

    #[test]
    fn ycbcr_subsampling_values_and_strip_geometry_validated() {
        for sub in [[0u16, 0], [5, 1], [1, 9]] {
            let (mut shorts, longs) = rgb_tags(4, 2);
            shorts.retain(|(t, _)| *t != 262);
            shorts.push((262, vec![6]));
            shorts.push((530, sub.to_vec()));
            let strip = [128u8; 64];
            let data = build(true, shorts, longs, &[&strip], false);
            assert!(decode_tiff(&data).is_err(), "subsampling {sub:?}");
        }
        // 2x2 subsampling with RowsPerStrip=1: a block row
        // covers 2 image rows but strips advance 1, so rows
        // would be overwritten by the next strip's blocks.
        let (mut shorts, mut longs) = rgb_tags(2, 4);
        shorts.retain(|(t, _)| *t != 262);
        shorts.push((262, vec![6]));
        shorts.push((530, vec![2, 2]));
        longs.retain(|(t, _)| *t != 278);
        longs.push((278, vec![1]));
        let strip: &[u8] = &[10, 20, 30, 40, 128, 128];
        let data = build(true, shorts, longs, &[strip, strip, strip, strip], false);
        assert!(decode_tiff(&data).is_err());
    }

    #[test]
    fn truncated_next_page_not_counted() {
        let (shorts, longs) = rgb_tags(1, 1);
        let mut data = build(true, shorts, longs, &[&[255, 0, 0]], false);
        // 10 tags: next-IFD field at 8+2+10*12 = 130.
        let fake_ifd_at = data.len() as u32;
        data[130..134].copy_from_slice(&fake_ifd_at.to_le_bytes());
        data.extend(10u16.to_le_bytes()); // claims 10 entries, none follow
                                          // Proof3: a truncated next page corrupts the
                                          // chain; reporting "1 page" hid it. Named error.
        assert!(tiff_info(&data).unwrap_err().contains("truncated"));
        assert!(decode_tiff_page(&data, 1).is_err());
        assert!(decode_tiff(&data).is_err());
    }

    #[test]
    fn palette_signed_samples_refused() {
        let mut cmap = vec![0u16; 3 * 256];
        cmap[256] = 65535;
        let data = build(
            true,
            vec![
                (258, vec![8]),
                (259, vec![1]),
                (262, vec![3]),
                (277, vec![1]),
                (320, cmap),
                (339, vec![2]), // signed index samples
            ],
            vec![(256, vec![1]), (257, vec![1]), (278, vec![1])],
            &[&[1]],
            false,
        );
        assert!(decode_tiff(&data).is_err());
    }

    #[test]
    fn seeded_mutations_of_bigtiff_and_classic_never_panic() {
        // Deterministic xorshift corpus over the producer
        // BigTIFF fixture and a classic strip file: every
        // outcome is an image with consistent geometry, a
        // named error, or info whose dims match a decode.
        let (shorts, longs) = rgb_tags(4, 3);
        let classic = build(true, shorts, longs, &[&[77u8; 36]], false);
        let seeds: Vec<Vec<u8>> = vec![classic, super::tests::IMAGEMAGICK_BIGTIFF.to_vec()];
        let mut state = 0x243F_6A88_85A3_08D3u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut decoded = 0usize;
        for seed in &seeds {
            for _ in 0..150 {
                let mut case = seed.clone();
                for _ in 0..1 + (next() % 6) {
                    match next() % 4 {
                        0 => {
                            let at = (next() as usize) % case.len();
                            case[at] = next() as u8;
                        }
                        1 if case.len() >= 4 => {
                            let at = (next() as usize) % (case.len() - 3);
                            let v =
                                [0u32, 1, 0xFFFF, 0x7FFF_FFFF, 0xFFFF_FFFF][(next() % 5) as usize];
                            case[at..at + 4].copy_from_slice(&v.to_le_bytes());
                        }
                        2 => {
                            let cut = (next() as usize) % case.len();
                            case.truncate(cut.max(1));
                        }
                        _ => {
                            let at = (next() as usize) % case.len();
                            case[at] ^= 0xFF;
                        }
                    }
                    if case.is_empty() {
                        case.push(0);
                    }
                }
                // Skip forged huge geometries: the caps are
                // covered elsewhere, and decoding a mutated
                // 64-Mpx claim per case would dominate the
                // suite without adding signal.
                let huge = tiff_info(&case)
                    .map(|i| i.width as u64 * i.height as u64 > 1_000_000)
                    .unwrap_or(false);
                if !huge {
                    if let Ok(img) = decode_tiff(&case) {
                        decoded += 1;
                        assert_eq!(
                            img.pixels.len() as u64,
                            img.width as u64 * img.height as u64
                        );
                        assert!(img.width > 0 && img.height > 0);
                        let info = tiff_info(&case).expect("decoded page has info");
                        assert_eq!((info.width, info.height), (img.width, img.height));
                    }
                }
                let _ = tiff_page_info(&case, 1);
                let _ = decode_tiff_page(&case, 1);
            }
        }
        assert!(decoded > 0, "corpus should still decode some cases");
    }
}

#[cfg(test)]
mod proof_tests2 {
    use super::*;

    #[test]
    fn bigtiff_reserved_field_refused() {
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(43u16.to_le_bytes());
        data.extend(8u16.to_le_bytes());
        data.extend(1u16.to_le_bytes()); // reserved != 0
        data.extend(16u64.to_le_bytes());
        data.extend(0u64.to_le_bytes());
        assert!(decode_tiff(&data).unwrap_err().contains("reserved"));
        assert!(tiff_info(&data).is_err());
    }

    #[test]
    fn encode_tiff_seeded_roundtrip_alpha_odd_dims() {
        let mut state = 0x0BAD_5EEDu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for (w, h) in [(1u32, 1u32), (3, 2), (17, 13), (64, 37)] {
            let pixels: Vec<u32> = (0..w * h).map(|_| next() as u32).collect();
            let img = Image::new(w, h, pixels.clone());
            let enc = encode_tiff(&img);
            assert!(!enc.is_empty());
            let dec = decode_tiff(&enc).unwrap();
            assert_eq!((dec.width, dec.height), (w, h));
            assert_eq!(dec.pixels, pixels, "{w}x{h}");
            let info = tiff_info(&enc).unwrap();
            assert_eq!(info.pages, 1);
            assert!(!info.big);
        }
        // Mismatched buffer refuses instead of writing a
        // header the strip cannot honour.
        let bad = Image {
            width: 4,
            height: 4,
            pixels: vec![0; 3],
        };
        assert!(encode_tiff(&bad).is_empty());
    }
}

#[cfg(test)]
mod proof_tests3 {
    use super::tests::{build, rgb_tags};
    use super::*;

    #[test]
    fn bigtiff_ifd_inside_header_refused() {
        // First-IFD offset 8 points into the BigTIFF header
        // (the offset field itself would read as a count).
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(43u16.to_le_bytes());
        data.extend(8u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend(8u64.to_le_bytes());
        data.extend([0u8; 64]);
        assert!(decode_tiff(&data).is_err());
        assert!(tiff_info(&data).is_err());
    }

    #[test]
    fn corrupt_present_tags_do_not_become_defaults() {
        // BitsPerSample present but pointing past EOF must
        // not silently become 1-bit.
        let (shorts, longs) = rgb_tags(1, 1);
        let mut data = build(true, shorts, longs, &[&[0xE0, 0, 0]], false);
        // Find BitsPerSample entry (tag 258) in the IFD and
        // point its external array past EOF. IFD at 8, count
        // at 8..10, entries from 10.
        let count = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
        let mut patched = false;
        for i in 0..count {
            let e = 10 + i * 12;
            if u16::from_le_bytes(data[e..e + 2].try_into().unwrap()) == 258 {
                data[e + 8..e + 12].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
                patched = true;
            }
        }
        assert!(patched);
        assert!(decode_tiff(&data).is_err());
        assert!(tiff_info(&data).is_err());
    }

    #[test]
    fn unpack_row_huge_count_refused_without_allocating() {
        let row = [0u8; 16];
        assert!(unpack_row(&row, 200_000_000, &[1], &[0], true, 1).is_err());
    }

    #[test]
    fn aggregate_tile_padding_work_capped() {
        // 16000x64 gray8, tiles 16x65536: 1000 tiles each
        // decompressing 1 MiB of padding, all sharing one
        // PackBits segment. Aggregate segment work must be
        // capped, not ~1 GiB from a small file.
        let tiles = 1000u32;
        let segment: Vec<u8> = {
            // PackBits: repeat 0x40; 1 MiB = 8192 runs of 128.
            let mut s = Vec::new();
            for _ in 0..8192 {
                s.extend([0x81, 0x40]);
            }
            s
        };
        let shorts = |vals: &[u16]| {
            vals.iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<u8>>()
        };
        let longs = |vals: &[u32]| {
            vals.iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<u8>>()
        };
        let mut entries: Vec<(u16, u16, u32, Vec<u8>)> = vec![
            (256, 4, 1, longs(&[16000])),
            (257, 4, 1, longs(&[64])),
            (258, 3, 1, shorts(&[8])),
            (259, 3, 1, shorts(&[32773])),
            (262, 3, 1, shorts(&[1])),
            (277, 3, 1, shorts(&[1])),
            (322, 4, 1, longs(&[16])),
            (323, 4, 1, longs(&[65536])),
            (324, 4, tiles, vec![0u8; tiles as usize * 4]),
            (
                325,
                4,
                tiles,
                longs(&vec![segment.len() as u32; tiles as usize]),
            ),
        ];
        // Layout: header 8 + IFD + external arrays + segment.
        let ext: usize = entries
            .iter()
            .filter(|e| e.3.len() > 4)
            .map(|e| e.3.len() + (e.3.len() % 2))
            .sum();
        let seg_at = (8 + 2 + entries.len() * 12 + 4 + ext) as u32;
        entries[8].3 = longs(&vec![seg_at; tiles as usize]);
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(42u16.to_le_bytes());
        data.extend(8u32.to_le_bytes());
        data.extend((entries.len() as u16).to_le_bytes());
        let ext_at = 8 + 2 + entries.len() * 12 + 4;
        let mut ext_blob: Vec<u8> = Vec::new();
        for (tag, typ, count, bytes) in &entries {
            data.extend(tag.to_le_bytes());
            data.extend(typ.to_le_bytes());
            data.extend(count.to_le_bytes());
            if bytes.len() <= 4 {
                let mut f = bytes.clone();
                f.resize(4, 0);
                data.extend(f);
            } else {
                data.extend(((ext_at + ext_blob.len()) as u32).to_le_bytes());
                ext_blob.extend(bytes);
                if bytes.len() % 2 == 1 {
                    ext_blob.push(0);
                }
            }
        }
        data.extend(0u32.to_le_bytes());
        data.extend(ext_blob);
        assert_eq!(data.len() as u32, seg_at);
        data.extend(&segment);
        let err = decode_tiff(&data).unwrap_err();
        assert!(
            err.contains("aggregate") || err.contains("segment"),
            "{err}"
        );
    }

    #[test]
    fn aggregate_cap_floored_by_one_full_segment() {
        // 100x100 RGB8 in one 4096x4096 tile: expected
        // segment bytes 48 MiB, image sample bytes 30_000.
        // The 16 MiB floor alone rejected this valid file.
        let one_segment = 4096u64 * 4096 * 3;
        assert_eq!(one_segment, 48 * 1024 * 1024);
        assert_eq!(
            aggregate_segment_cap(100 * 100 * 3, one_segment),
            one_segment
        );
        // Repetition is still bounded: the bomb geometry's
        // cap stays at the 16 MiB floor, not 1000 segments.
        assert_eq!(
            aggregate_segment_cap(16000 * 64, 16 * 65536),
            16 * 1024 * 1024
        );
        // Large images keep the 4x-image bound.
        assert_eq!(aggregate_segment_cap(10_000_000, 1), 40_000_000);
    }

    #[test]
    fn large_tile_small_image_decodes() {
        // The valid case above end to end: PackBits keeps
        // the fixture small while the one tile decompresses
        // to 48 MiB of padding around a 100x100 image.
        let expected = 4096usize * 4096 * 3;
        let mut segment = Vec::new();
        for _ in 0..expected / 128 {
            segment.extend([0x81, 0x2a]); // PackBits run of 128
        }
        let data = build(
            true,
            vec![
                (258, vec![8, 8, 8]),
                (259, vec![32773]),
                (262, vec![2]),
                (277, vec![3]),
                (284, vec![1]),
            ],
            vec![
                (256, vec![100]),
                (257, vec![100]),
                (322, vec![4096]),
                (323, vec![4096]),
            ],
            &[&segment],
            true,
        );
        let img = decode_tiff(&data).unwrap();
        assert_eq!((img.width, img.height), (100, 100));
        assert!(img.pixels.iter().all(|&p| p == 0xff2a_2a2a));
    }

    #[test]
    fn jpeg_segment_tile_padding_work_capped() {
        // Same bomb geometry as aggregate_tile_padding_work_
        // capped (16000x64 gray, 1000 tiles of 16x65536,
        // ~1 Gpx of padding) under compression 7: the
        // budget must reject it before any segment decodes,
        // so the dummy segment bytes never reach the JPEG
        // decoder and the error names the budget.
        let dummy: &[u8] = &[0xff, 0xd8, 0xff, 0xd9];
        let segments: Vec<&[u8]> = vec![dummy; 1000];
        let data = build(
            true,
            vec![
                (258, vec![8]),
                (259, vec![7]),
                (262, vec![1]),
                (277, vec![1]),
                (284, vec![1]),
            ],
            vec![
                (256, vec![16000]),
                (257, vec![64]),
                (322, vec![16]),
                (323, vec![65536]),
            ],
            &segments,
            true,
        );
        let err = decode_tiff(&data).unwrap_err();
        assert!(err.contains("aggregate"), "{err}");
    }

    #[test]
    fn extra_samples_with_too_few_colour_samples_named_not_panic() {
        // Photometric RGB (2) with spp=1 and ExtraSamples=[0]:
        // spp - color_channels would underflow if it were
        // reached; the named error must come first.
        let data = build(
            true,
            vec![
                (258, vec![8]),
                (259, vec![1]),
                (262, vec![2]),
                (277, vec![1]),
                (284, vec![1]),
                (338, vec![0]),
            ],
            vec![(256, vec![1]), (257, vec![1]), (278, vec![1])],
            &[&[9]],
            false,
        );
        let err = decode_tiff(&data).unwrap_err();
        assert!(err.contains("fewer than 3"), "{err}");
    }

    #[test]
    fn geometry_tag_types_enforced() {
        // BYTE-typed geometry and classic-TIFF LONG8 width
        // refuse; the SHORT/LONG spec forms decode. (The
        // proof25 guard fixture points its strip past EOF;
        // here the strip offset matches the 6-entry layout.)
        let entry = |tag: u16, typ: u16, value: u32| {
            let mut out = Vec::new();
            out.extend(tag.to_le_bytes());
            out.extend(typ.to_le_bytes());
            out.extend(1u32.to_le_bytes());
            out.extend(value.to_le_bytes());
            out
        };
        let build = |width: (u16, u16, u32)| {
            let strip_at = 8 + 2 + 6 * 12 + 4;
            let mut out = b"II*\0".to_vec();
            out.extend(8u32.to_le_bytes());
            out.extend(6u16.to_le_bytes());
            out.extend(entry(width.0, width.1, width.2));
            out.extend(entry(257, 4, 1));
            out.extend(entry(258, 3, 8));
            out.extend(entry(262, 3, 1));
            out.extend(entry(273, 4, strip_at));
            out.extend(entry(279, 4, 1));
            out.extend(0u32.to_le_bytes());
            out.push(0x7F);
            out
        };
        assert!(
            decode_tiff(&build((256, 3, 1))).is_ok(),
            "SHORT width guard"
        );
        assert!(decode_tiff(&build((256, 4, 1))).is_ok(), "LONG width guard");
        assert!(decode_tiff(&build((256, 1, 1))).is_err(), "BYTE width");
        assert!(
            decode_tiff(&build((256, 16, 1))).is_err(),
            "classic LONG8 width"
        );
    }
}
