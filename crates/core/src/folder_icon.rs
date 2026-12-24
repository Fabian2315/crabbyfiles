//! Folder custom-icon loading: the rendering half of
//! [`crate::folder_custom`].
//!
//! `folder_custom` parses `desktop.ini` / `.directory` and
//! *classifies* the icon reference without opening it. This module
//! turns a classified reference into pixels, under a strict trust
//! rule: a folder's customization file is untrusted input (it can
//! arrive inside a downloaded archive), so only a **relative path
//! that stays inside the folder** is ever read. Absolute, UNC,
//! environment-variable, escaping, `@module,-id` resource, and KDE
//! theme-name references are refused by name and never resolved —
//! browsing a folder must not read arbitrary local files, trigger
//! a network (UNC) fetch, expand environment variables, or ask the
//! OS to load a resource. The resolved target must additionally
//! canonicalize inside the canonicalized folder (a symlinked icon
//! file or intermediate directory cannot smuggle the read out),
//! be a regular file, and fit [`MAX_ICON_BYTES`].
//!
//! Formats, dispatched by magic bytes rather than extension:
//!
//! - **ICO / CUR** containers: the entry nearest the requested
//!   target size is chosen (smallest entry at or above the target,
//!   else the largest; ties break to higher bit depth, then to a
//!   PNG entry). Entries are either PNG-compressed (passed through
//!   as [`FolderIconData::Encoded`] for the caller's image decoder,
//!   since core carries no PNG codec) or BMP/DIB, decoded here.
//! - **BMP** files and bare DIBs: decoded here at 1/4/8/16/24/32
//!   bpp with palette, `BI_BITFIELDS`, top-down and bottom-up row
//!   order, and (for icon entries) the 1-bpp AND transparency mask.
//!   A 32-bpp alpha channel wins over the mask when any alpha byte
//!   is non-zero; an all-zero alpha channel is treated as opaque
//!   (the common legacy encoding) and the mask decides.
//! - **PNG / GIF / JPEG / WebP / SVG** files (the usual
//!   `.directory` icon targets): passed through encoded, with
//!   dimensions sniffed from the header where the format allows.
//!
//! PE/DLL/EXE icon resources (`shell32.dll,3`) are refused: that
//! extraction surface does not exist yet and is named honestly
//! instead of faked. A negative icon index is a resource id and is
//! likewise refused; a non-negative index into an image file is
//! ignored (an `.ico` holds one icon at several sizes, and the
//! size nearest the target is the correct image).
//!
//! Everything is bounded: file size, entry count, dimensions, and
//! pixel count are capped before allocation, and every offset and
//! length from the file is checked before it is sliced.

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::folder_custom::{IconKind, IconRef};

/// Largest icon file read from disk. Real `.ico` files with a
/// 256x256 PNG entry run to a few hundred KiB; 4 MiB is generous
/// headroom while keeping a hostile folder cheap to browse.
pub const MAX_ICON_BYTES: u64 = 4 * 1024 * 1024;
/// Largest entry count accepted in an ICO/CUR directory.
pub const MAX_ICON_ENTRIES: usize = 256;
/// Largest width/height accepted from any decoded source.
pub const MAX_ICON_DIMENSION: u32 = 1024;
/// Largest decoded pixel count (1024x1024).
pub const MAX_ICON_PIXELS: u64 = 1024 * 1024;

/// Decoded or encoded icon image data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderIconData {
    /// Row-major top-down ARGB pixels (`0xAARRGGBB`), exactly
    /// `width * height` entries.
    Pixels { argb: Vec<u32> },
    /// A complete encoded image (PNG/GIF/JPEG/WebP/SVG) for the
    /// caller's image decoder. Core deliberately carries no codec
    /// for these; the app's render crate does.
    Encoded {
        format: &'static str,
        bytes: Vec<u8>,
    },
}

/// One loaded folder icon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderIcon {
    /// Source width in pixels; 0 when the encoded format's header
    /// does not state it cheaply (JPEG/SVG sniffing is not done).
    pub width: u32,
    /// Source height in pixels; 0 when unknown (see `width`).
    pub height: u32,
    pub data: FolderIconData,
    /// Number of images the container held (1 for a plain image).
    pub entry_count: usize,
    /// Ordinal of the chosen container entry (0 for a plain image).
    pub chosen_entry: usize,
}

/// Why an icon reference could not be loaded. Every refusal is
/// named so the UI can keep the badge and Properties can explain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderIconError {
    /// The reference kind is never loaded (absolute/UNC/env-var/
    /// escaping/resource/theme-name, or a negative resource id).
    NotLoadable(&'static str),
    /// The target is a PE/DLL/EXE icon resource, not an image.
    Unsupported(&'static str),
    /// The bytes are not a well-formed icon/image.
    Corrupt(&'static str),
    /// The file exceeds [`MAX_ICON_BYTES`].
    TooLarge(u64),
    /// Filesystem failure (missing file, not a regular file, the
    /// canonical target escapes the folder, ...).
    Io(String),
}

impl fmt::Display for FolderIconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FolderIconError::NotLoadable(why) => write!(f, "icon not loaded: {why}"),
            FolderIconError::Unsupported(why) => write!(f, "icon unsupported: {why}"),
            FolderIconError::Corrupt(why) => write!(f, "icon corrupt: {why}"),
            FolderIconError::TooLarge(n) => {
                write!(f, "icon too large: {n} bytes (cap {MAX_ICON_BYTES})")
            }
            FolderIconError::Io(why) => write!(f, "icon unreadable: {why}"),
        }
    }
}

impl std::error::Error for FolderIconError {}

type Result<T> = std::result::Result<T, FolderIconError>;

fn corrupt<T>(why: &'static str) -> Result<T> {
    Err(FolderIconError::Corrupt(why))
}

/// Resolve `icon` against `dir` to the file that may be read, or
/// refuse. Lexical containment first (relative, no `..`, no root),
/// then canonical containment so symlinks cannot escape, then a
/// regular-file and size check. The returned path is canonical.
pub fn resolve_icon_path(dir: &Path, icon: &IconRef) -> Result<PathBuf> {
    if icon.index < 0 {
        return Err(FolderIconError::NotLoadable(
            "negative index is a PE resource id",
        ));
    }
    match icon.kind {
        IconKind::RelativeFile => {}
        IconKind::EscapingFile => {
            return Err(FolderIconError::NotLoadable("path escapes the folder"))
        }
        IconKind::AbsoluteFile => {
            return Err(FolderIconError::NotLoadable(
                "absolute paths are not read for folder icons",
            ))
        }
        IconKind::UncFile => {
            return Err(FolderIconError::NotLoadable(
                "UNC paths are not read for folder icons",
            ))
        }
        IconKind::EnvVarFile => {
            return Err(FolderIconError::NotLoadable(
                "environment variables are not expanded for folder icons",
            ))
        }
        IconKind::Resource => {
            return Err(FolderIconError::NotLoadable(
                "resource references are not resolved",
            ))
        }
        IconKind::ThemeName => {
            return Err(FolderIconError::NotLoadable(
                "theme icon names are not resolved",
            ))
        }
    }
    // Windows separators are data on every host: a desktop.ini
    // written on Windows names `icons\family.ico` and must resolve
    // the same on Linux.
    let mut normalized = PathBuf::new();
    for component in Path::new(&icon.path.replace('\\', "/")).components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            _ => return Err(FolderIconError::NotLoadable("path escapes the folder")),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(FolderIconError::NotLoadable("empty icon path"));
    }
    let candidate = dir.join(&normalized);
    let canonical_dir = fs::canonicalize(dir)
        .map_err(|e| FolderIconError::Io(format!("folder {}: {e}", dir.display())))?;
    let canonical = fs::canonicalize(&candidate)
        .map_err(|e| FolderIconError::Io(format!("{}: {e}", candidate.display())))?;
    if !canonical.starts_with(&canonical_dir) {
        return Err(FolderIconError::NotLoadable(
            "icon target resolves outside the folder",
        ));
    }
    let meta = fs::metadata(&canonical)
        .map_err(|e| FolderIconError::Io(format!("{}: {e}", canonical.display())))?;
    if !meta.is_file() {
        return Err(FolderIconError::Io(format!(
            "{} is not a regular file",
            canonical.display()
        )));
    }
    if meta.len() > MAX_ICON_BYTES {
        return Err(FolderIconError::TooLarge(meta.len()));
    }
    Ok(canonical)
}

/// Load and decode the icon `icon` references inside `dir`,
/// choosing the container entry nearest `target` pixels (the size
/// it will be drawn at; 0 means the largest entry).
pub fn load_folder_icon(dir: &Path, icon: &IconRef, target: u32) -> Result<FolderIcon> {
    let path = resolve_icon_path(dir, icon)?;
    let file = fs::File::open(&path)
        .map_err(|e| FolderIconError::Io(format!("{}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    // Read one byte past the cap so a file that grew between the
    // metadata check and the read is still refused, not truncated.
    file.take(MAX_ICON_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| FolderIconError::Io(format!("{}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_ICON_BYTES {
        return Err(FolderIconError::TooLarge(bytes.len() as u64));
    }
    decode_icon_bytes(&bytes, target)
}

/// Decode icon/image bytes by magic. `target` picks the ICO/CUR
/// entry nearest that pixel size (0 = largest).
pub fn decode_icon_bytes(bytes: &[u8], target: u32) -> Result<FolderIcon> {
    if bytes.len() as u64 > MAX_ICON_BYTES {
        return Err(FolderIconError::TooLarge(bytes.len() as u64));
    }
    if bytes.len() >= 4
        && bytes[0] == 0
        && bytes[1] == 0
        && (bytes[2] == 1 || bytes[2] == 2)
        && bytes[3] == 0
    {
        return decode_ico(bytes, target);
    }
    if bytes.starts_with(b"BM") {
        let (width, height, argb) = decode_bmp_file(bytes)?;
        return Ok(FolderIcon {
            width,
            height,
            data: FolderIconData::Pixels { argb },
            entry_count: 1,
            chosen_entry: 0,
        });
    }
    if bytes.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        let (width, height) = sniff_png(bytes);
        return Ok(encoded("png", bytes, width, height));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        let (width, height) = sniff_gif(bytes);
        return Ok(encoded("gif", bytes, width, height));
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Ok(encoded("jpeg", bytes, 0, 0));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let (width, height) = sniff_webp(bytes);
        return Ok(encoded("webp", bytes, width, height));
    }
    if looks_like_svg(bytes) {
        return Ok(encoded("svg", bytes, 0, 0));
    }
    if bytes.starts_with(b"MZ") {
        return Err(FolderIconError::Unsupported(
            "PE/DLL/EXE icon resources are not extracted",
        ));
    }
    corrupt("unrecognized icon format")
}

fn encoded(format: &'static str, bytes: &[u8], width: u32, height: u32) -> FolderIcon {
    FolderIcon {
        width,
        height,
        data: FolderIconData::Encoded {
            format,
            bytes: bytes.to_vec(),
        },
        entry_count: 1,
        chosen_entry: 0,
    }
}

fn sniff_png(bytes: &[u8]) -> (u32, u32) {
    // IHDR is the first chunk: length(4) type(4) width(4) height(4).
    if bytes.len() >= 24 && &bytes[12..16] == b"IHDR" {
        (
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        )
    } else {
        (0, 0)
    }
}

fn sniff_gif(bytes: &[u8]) -> (u32, u32) {
    if bytes.len() >= 10 {
        (
            u16::from_le_bytes([bytes[6], bytes[7]]) as u32,
            u16::from_le_bytes([bytes[8], bytes[9]]) as u32,
        )
    } else {
        (0, 0)
    }
}

fn sniff_webp(bytes: &[u8]) -> (u32, u32) {
    // Lossless (VP8L): 14-bit width-1/height-1 after the signature
    // byte. Lossy/extended headers are left unsniffed.
    if bytes.len() >= 25 && &bytes[12..16] == b"VP8L" && bytes[20] == 0x2f {
        let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
        ((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1)
    } else {
        (0, 0)
    }
}

fn looks_like_svg(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(1024)];
    let text = String::from_utf8_lossy(head);
    let text = text.trim_start_matches('\u{feff}').trim_start();
    (text.starts_with('<') && text.contains("<svg"))
        || (text.starts_with("<?xml") && text.contains("<svg"))
}

// ---------------------------------------------------------------------
// ICO / CUR container
// ---------------------------------------------------------------------

struct IcoEntry {
    width: u32,
    height: u32,
    bit_count: u32,
    bytes: std::ops::Range<usize>,
    is_png: bool,
}

fn decode_ico(bytes: &[u8], target: u32) -> Result<FolderIcon> {
    if bytes.len() < 6 {
        return corrupt("truncated ICO header");
    }
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if count == 0 || count > MAX_ICON_ENTRIES {
        return corrupt("ICO entry count out of range");
    }
    let dir_end = 6usize
        .checked_add(
            count
                .checked_mul(16)
                .ok_or(FolderIconError::Corrupt("ICO directory overflow"))?,
        )
        .ok_or(FolderIconError::Corrupt("ICO directory overflow"))?;
    if dir_end > bytes.len() {
        return corrupt("truncated ICO directory");
    }
    // Entry layout (16 bytes): width, height, colors, reserved,
    // planes u16 (hotspot X for CUR), bit count u16 (hotspot Y
    // for CUR; tie-breaker only), bytes-in-resource u32, offset
    // u32. Width/height byte 0 means 256.
    let mut real: Vec<IcoEntry> = Vec::with_capacity(count);
    for i in 0..count {
        let at = 6 + i * 16;
        let e = &bytes[at..at + 16];
        let width = if e[0] == 0 { 256 } else { e[0] as u32 };
        let height = if e[1] == 0 { 256 } else { e[1] as u32 };
        let bit_count = u16::from_le_bytes([e[6], e[7]]) as u32;
        let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        if size == 0 {
            return corrupt("ICO entry has zero size");
        }
        let end = offset
            .checked_add(size)
            .ok_or(FolderIconError::Corrupt("ICO entry range overflow"))?;
        if offset < dir_end || end > bytes.len() {
            return corrupt("ICO entry range outside file");
        }
        let is_png = bytes[offset..end].starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]);
        real.push(IcoEntry {
            width,
            height,
            bit_count,
            bytes: offset..end,
            is_png,
        });
    }
    let chosen = choose_entry(&real, target);
    let entry = &real[chosen];
    let slice = &bytes[entry.bytes.clone()];
    if entry.is_png {
        let (width, height) = sniff_png(slice);
        let (width, height) = if width == 0 {
            (entry.width, entry.height)
        } else {
            (width, height)
        };
        return Ok(FolderIcon {
            width,
            height,
            data: FolderIconData::Encoded {
                format: "png",
                bytes: slice.to_vec(),
            },
            entry_count: count,
            chosen_entry: chosen,
        });
    }
    let (width, height, argb) = decode_dib(slice, true)?;
    Ok(FolderIcon {
        width,
        height,
        data: FolderIconData::Pixels { argb },
        entry_count: count,
        chosen_entry: chosen,
    })
}

/// Entry nearest `target`: smallest entry at or above the target
/// wins (downscaling beats upscaling), else the largest. Ties:
/// higher bit depth, then PNG, then earliest ordinal.
fn choose_entry(entries: &[IcoEntry], target: u32) -> usize {
    let mut best = 0usize;
    for (i, e) in entries.iter().enumerate().skip(1) {
        let b = &entries[best];
        let better = if target == 0 {
            (e.width, e.bit_count, e.is_png) > (b.width, b.bit_count, b.is_png)
        } else {
            let e_over = e.width >= target;
            let b_over = b.width >= target;
            match (e_over, b_over) {
                (true, false) => true,
                (false, true) => false,
                (true, true) => {
                    e.width < b.width
                        || (e.width == b.width && (e.bit_count, e.is_png) > (b.bit_count, b.is_png))
                }
                (false, false) => {
                    e.width > b.width
                        || (e.width == b.width && (e.bit_count, e.is_png) > (b.bit_count, b.is_png))
                }
            }
        };
        if better {
            best = i;
        }
    }
    best
}

// ---------------------------------------------------------------------
// BMP file + DIB decoding
// ---------------------------------------------------------------------

fn decode_bmp_file(bytes: &[u8]) -> Result<(u32, u32, Vec<u32>)> {
    if bytes.len() < 14 + 4 {
        return corrupt("truncated BMP header");
    }
    let data_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    // The DIB starts right after the 14-byte file header; the
    // pixel array offset is relative to the file start, so hand
    // the DIB decoder the whole tail plus the adjusted offset.
    decode_dib_at(&bytes[14..], false, Some(data_offset.saturating_sub(14)))
}

/// Decode a DIB. `icon_entry` means the stored height covers the
/// XOR image plus the AND mask (twice the real height) and the
/// mask follows the pixel array.
fn decode_dib(dib: &[u8], icon_entry: bool) -> Result<(u32, u32, Vec<u32>)> {
    decode_dib_at(dib, icon_entry, None)
}

fn decode_dib_at(
    dib: &[u8],
    icon_entry: bool,
    pixel_offset_override: Option<usize>,
) -> Result<(u32, u32, Vec<u32>)> {
    if dib.len() < 4 {
        return corrupt("truncated DIB header");
    }
    let header_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]) as usize;
    // BITMAPCOREHEADER (12) and BITMAPINFOHEADER..V5 (40..=124).
    if header_size != 12 && !(40..=124).contains(&header_size) {
        return Err(FolderIconError::Unsupported("unknown DIB header size"));
    }
    if header_size > dib.len() {
        return corrupt("DIB header exceeds data");
    }
    let (width_i, height_i, planes, bpp, compression, colors_used);
    if header_size == 12 {
        if dib.len() < 12 {
            return corrupt("truncated DIB core header");
        }
        width_i = u16::from_le_bytes([dib[4], dib[5]]) as i32;
        height_i = u16::from_le_bytes([dib[6], dib[7]]) as i32;
        planes = u16::from_le_bytes([dib[8], dib[9]]);
        bpp = u16::from_le_bytes([dib[10], dib[11]]);
        compression = 0;
        colors_used = 0;
    } else {
        width_i = i32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]);
        height_i = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]);
        planes = u16::from_le_bytes([dib[12], dib[13]]);
        bpp = u16::from_le_bytes([dib[14], dib[15]]);
        compression = u32::from_le_bytes([dib[16], dib[17], dib[18], dib[19]]);
        colors_used = u32::from_le_bytes([dib[32], dib[33], dib[34], dib[35]]);
    }
    if planes != 1 {
        return corrupt("DIB plane count is not 1");
    }
    if !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32) {
        return Err(FolderIconError::Unsupported("DIB bit depth"));
    }
    if compression != 0 && compression != 3 {
        // BI_RLE8/BI_RLE4/BI_JPEG/BI_PNG icon entries do not occur
        // in practice; refuse rather than mis-decode.
        return Err(FolderIconError::Unsupported("compressed DIB"));
    }
    if width_i <= 0 || height_i == 0 {
        return corrupt("DIB dimensions out of range");
    }
    let width = width_i as u32;
    let stored_height = height_i.unsigned_abs();
    let top_down = height_i < 0;
    if icon_entry && top_down {
        return corrupt("icon DIB height must be positive (XOR+AND)");
    }
    let height = if icon_entry {
        if stored_height % 2 != 0 {
            return corrupt("icon DIB height is not twice the image height");
        }
        stored_height / 2
    } else {
        stored_height
    };
    if width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION || height == 0 {
        return corrupt("icon dimensions out of range");
    }
    if u64::from(width) * u64::from(height) > MAX_ICON_PIXELS {
        return corrupt("icon pixel count out of range");
    }

    // Bitfield masks (16/32 bpp): explicit in the header area for
    // BI_BITFIELDS, defaults otherwise (555 / BGRA).
    let mut masks = if bpp == 16 {
        (0x7c00u32, 0x03e0, 0x001f, 0)
    } else {
        (0x00ff_0000, 0x0000_ff00, 0x0000_00ff, 0xff00_0000)
    };
    let mut palette_at = header_size;
    if compression == 3 {
        if header_size >= 56 {
            // V4/V5 carry masks inside the header.
            masks = (
                u32::from_le_bytes([dib[40], dib[41], dib[42], dib[43]]),
                u32::from_le_bytes([dib[44], dib[45], dib[46], dib[47]]),
                u32::from_le_bytes([dib[48], dib[49], dib[50], dib[51]]),
                if header_size >= 60 {
                    u32::from_le_bytes([dib[52], dib[53], dib[54], dib[55]])
                } else {
                    0
                },
            );
        } else {
            if dib.len() < header_size + 12 {
                return corrupt("truncated DIB bitfield masks");
            }
            masks = (
                u32::from_le_bytes([
                    dib[header_size],
                    dib[header_size + 1],
                    dib[header_size + 2],
                    dib[header_size + 3],
                ]),
                u32::from_le_bytes([
                    dib[header_size + 4],
                    dib[header_size + 5],
                    dib[header_size + 6],
                    dib[header_size + 7],
                ]),
                u32::from_le_bytes([
                    dib[header_size + 8],
                    dib[header_size + 9],
                    dib[header_size + 10],
                    dib[header_size + 11],
                ]),
                0,
            );
            palette_at = header_size + 12;
        }
        if masks.0 == 0 || masks.1 == 0 || masks.2 == 0 {
            return corrupt("DIB bitfield mask is zero");
        }
    }

    // Palette for indexed depths. Core-header entries are 3 bytes
    // (BGR), info-header entries 4 (BGRA, alpha reserved).
    let palette: Vec<u32> = if bpp <= 8 {
        let max_colors = 1usize << bpp;
        let count = if colors_used == 0 {
            max_colors
        } else {
            (colors_used as usize).min(max_colors)
        };
        let entry_size = if header_size == 12 { 3 } else { 4 };
        let end = palette_at
            .checked_add(count * entry_size)
            .ok_or(FolderIconError::Corrupt("palette range overflow"))?;
        if end > dib.len() {
            return corrupt("truncated DIB palette");
        }
        (0..count)
            .map(|i| {
                let at = palette_at + i * entry_size;
                0xff00_0000
                    | (u32::from(dib[at + 2]) << 16)
                    | (u32::from(dib[at + 1]) << 8)
                    | u32::from(dib[at])
            })
            .collect()
    } else {
        Vec::new()
    };
    let palette_end = palette_at
        + if bpp <= 8 {
            palette.len() * if header_size == 12 { 3 } else { 4 }
        } else {
            0
        };

    let row_stride = ((width as usize * bpp as usize + 31) / 32) * 4;
    let pixel_bytes = row_stride
        .checked_mul(height as usize)
        .ok_or(FolderIconError::Corrupt("pixel array overflow"))?;
    let pixel_at = match pixel_offset_override {
        Some(offset) => {
            if offset < palette_end {
                return corrupt("BMP pixel offset overlaps header/palette");
            }
            offset
        }
        None => palette_end,
    };
    let pixel_end = pixel_at
        .checked_add(pixel_bytes)
        .ok_or(FolderIconError::Corrupt("pixel array overflow"))?;
    if pixel_end > dib.len() {
        return corrupt("truncated DIB pixel array");
    }
    let mask_stride = ((width as usize + 31) / 32) * 4;
    let mask: Option<&[u8]> = if icon_entry {
        let mask_end = pixel_end
            .checked_add(mask_stride * height as usize)
            .ok_or(FolderIconError::Corrupt("mask range overflow"))?;
        if mask_end > dib.len() {
            return corrupt("truncated icon AND mask");
        }
        Some(&dib[pixel_end..mask_end])
    } else {
        None
    };

    let mut argb = vec![0u32; (width * height) as usize];
    let mut any_alpha = false;
    for row in 0..height as usize {
        // Stored rows are bottom-up unless top_down.
        let stored_row = if top_down {
            row
        } else {
            height as usize - 1 - row
        };
        let line =
            &dib[pixel_at + stored_row * row_stride..pixel_at + (stored_row + 1) * row_stride];
        for col in 0..width as usize {
            let pixel = match bpp {
                1 | 4 | 8 => {
                    let index = match bpp {
                        1 => (line[col / 8] >> (7 - (col % 8))) & 1,
                        4 => {
                            let byte = line[col / 2];
                            if col % 2 == 0 {
                                byte >> 4
                            } else {
                                byte & 0x0f
                            }
                        }
                        _ => line[col],
                    } as usize;
                    // An out-of-palette index renders as opaque
                    // black (the palette was truncated by the
                    // writer); refusing the whole icon for one
                    // index would be worse than Explorer's result.
                    palette.get(index).copied().unwrap_or(0xff00_0000)
                }
                16 => {
                    let v = u16::from_le_bytes([line[col * 2], line[col * 2 + 1]]) as u32;
                    apply_masks(v, masks)
                }
                24 => {
                    let at = col * 3;
                    0xff00_0000
                        | (u32::from(line[at + 2]) << 16)
                        | (u32::from(line[at + 1]) << 8)
                        | u32::from(line[at])
                }
                _ => {
                    let at = col * 4;
                    let v =
                        u32::from_le_bytes([line[at], line[at + 1], line[at + 2], line[at + 3]]);
                    if compression == 3 {
                        apply_masks(v, masks)
                    } else {
                        v
                    }
                }
            };
            // Only a real 32-bpp alpha channel counts; palette
            // and 24-bpp pixels carry a synthetic opaque alpha
            // here and must not suppress the AND mask.
            if bpp == 32 && pixel >> 24 != 0 {
                any_alpha = true;
            }
            argb[row * width as usize + col] = pixel;
        }
    }
    if !any_alpha {
        // Legacy encoding: alpha byte unused. Make opaque, then
        // let the AND mask carve transparency.
        for pixel in &mut argb {
            *pixel |= 0xff00_0000;
        }
    }
    if let Some(mask) = mask {
        if !any_alpha {
            for row in 0..height as usize {
                let stored_row = height as usize - 1 - row;
                let line = &mask[stored_row * mask_stride..(stored_row + 1) * mask_stride];
                for col in 0..width as usize {
                    if (line[col / 8] >> (7 - (col % 8))) & 1 == 1 {
                        argb[row * width as usize + col] &= 0x00ff_ffff;
                    }
                }
            }
        }
    }
    Ok((width, height, argb))
}

fn apply_masks(value: u32, masks: (u32, u32, u32, u32)) -> u32 {
    fn channel(value: u32, mask: u32) -> u32 {
        if mask == 0 {
            return 0;
        }
        let shift = mask.trailing_zeros();
        let bits = mask.count_ones();
        let raw = (value & mask) >> shift;
        // Scale to 8 bits by bit replication.
        match bits {
            0 => 0,
            1..=7 => (raw << (8 - bits)) | (raw >> (2 * bits).saturating_sub(8).max(1)),
            8 => raw,
            _ => raw >> (bits - 8),
        }
        .min(255)
    }
    let alpha = if masks.3 == 0 {
        0xff
    } else {
        channel(value, masks.3)
    };
    (alpha << 24)
        | (channel(value, masks.0) << 16)
        | (channel(value, masks.1) << 8)
        | channel(value, masks.2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder_custom::parse_desktop_ini;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-folder-icon-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Build a DIB (BITMAPINFOHEADER) for an icon entry or BMP.
    /// `rows` are top-down ARGB; stored bottom-up, height doubled
    /// for icons, with an AND mask from alpha==0.
    fn dib(width: u32, rows: &[u32], bpp: u16, icon: bool, palette: &[(u8, u8, u8)]) -> Vec<u8> {
        let height = (rows.len() as u32) / width;
        let mut out = Vec::new();
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&(width as i32).to_le_bytes());
        let stored_h = if icon { height * 2 } else { height };
        out.extend_from_slice(&(stored_h as i32).to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&bpp.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&(palette.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for (r, g, b) in palette {
            out.extend_from_slice(&[*b, *g, *r, 0]);
        }
        let stride = ((width as usize * bpp as usize + 31) / 32) * 4;
        for stored in 0..height as usize {
            let row = height as usize - 1 - stored;
            let mut line = vec![0u8; stride];
            for col in 0..width as usize {
                let px = rows[row * width as usize + col];
                match bpp {
                    32 => line[col * 4..col * 4 + 4].copy_from_slice(&px.to_le_bytes()),
                    24 => {
                        line[col * 3] = px as u8;
                        line[col * 3 + 1] = (px >> 8) as u8;
                        line[col * 3 + 2] = (px >> 16) as u8;
                    }
                    8 => line[col] = px as u8, // palette index in low byte
                    _ => unreachable!(),
                }
            }
            out.extend_from_slice(&line);
        }
        if icon {
            let mask_stride = ((width as usize + 31) / 32) * 4;
            for stored in 0..height as usize {
                let row = height as usize - 1 - stored;
                let mut line = vec![0u8; mask_stride];
                for col in 0..width as usize {
                    if rows[row * width as usize + col] >> 24 == 0 {
                        line[col / 8] |= 1 << (7 - (col % 8));
                    }
                }
                out.extend_from_slice(&line);
            }
        }
        out
    }

    fn ico(entries: &[(u32, u32, u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 0];
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        let mut offset = 6 + entries.len() * 16;
        for (w, h, bpp, data) in entries {
            out.push(if *w >= 256 { 0 } else { *w as u8 });
            out.push(if *h >= 256 { 0 } else { *h as u8 });
            out.push(0);
            out.push(0);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&bpp.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += data.len();
        }
        for (_, _, _, data) in entries {
            out.extend_from_slice(data);
        }
        out
    }

    fn pixels(icon: &FolderIcon) -> &[u32] {
        match &icon.data {
            FolderIconData::Pixels { argb } => argb,
            other => panic!("expected pixels, got {other:?}"),
        }
    }

    #[test]
    fn chief0111_ico_32bpp_alpha_wins_over_mask() {
        // 2x2, one semi-transparent, one fully transparent. The
        // mask marks the transparent pixel; alpha must win and
        // the semi-transparent pixel must keep its alpha.
        let rows = [0xffff_0000, 0x8000_ff00, 0x0000_00ff, 0xff00_00ff];
        let bytes = ico(&[(2, 2, 32, dib(2, &rows, 32, true, &[]))]);
        let icon = decode_icon_bytes(&bytes, 32).unwrap();
        assert_eq!((icon.width, icon.height, icon.entry_count), (2, 2, 1));
        assert_eq!(pixels(&icon), &rows);
    }

    #[test]
    fn chief0111_ico_legacy_zero_alpha_uses_and_mask() {
        // All alpha bytes zero (legacy): opaque except mask bits.
        let rows = [0x00ff_0000, 0x0000_ff00, 0x0000_00ff, 0x00ff_ff00];
        // Build manually: mask only pixel 1.
        let mut entry = dib(2, &rows, 32, true, &[]);
        // AND mask is the last 8 bytes (2 rows x 4-byte stride);
        // bottom stored row first. Clear all, set top row col 1.
        let n = entry.len();
        entry[n - 8..].copy_from_slice(&[0, 0, 0, 0, 0b0100_0000, 0, 0, 0]);
        let bytes = ico(&[(2, 2, 32, entry)]);
        let icon = decode_icon_bytes(&bytes, 32).unwrap();
        assert_eq!(
            pixels(&icon),
            &[0xffff_0000, 0x0000_ff00, 0xff00_00ff, 0xffff_ff00]
        );
    }

    #[test]
    fn chief0111_ico_8bpp_palette_and_24bpp() {
        let palette = [(255, 0, 0), (0, 255, 0), (0, 0, 255)];
        let rows = [0u32, 1, 2, 1]; // indices in low byte, alpha 0
        let bytes = ico(&[(2, 2, 8, dib(2, &rows, 8, true, &palette))]);
        let icon = decode_icon_bytes(&bytes, 16).unwrap();
        // Mask marks every pixel (alpha==0 in fixture) -> alpha 0,
        // colors from palette.
        assert_eq!(
            pixels(&icon),
            &[0x00ff_0000, 0x0000_ff00, 0x0000_00ff, 0x0000_ff00]
        );
        let rows24 = [0xff11_2233, 0xff44_5566];
        let bytes = ico(&[(2, 1, 24, dib(2, &rows24, 24, true, &[]))]);
        let icon = decode_icon_bytes(&bytes, 16).unwrap();
        assert_eq!(pixels(&icon), &rows24);
    }

    #[test]
    fn chief0111_ico_entry_selection_nearest_size() {
        let mk = |size: u32, color: u32| {
            let rows = vec![color; (size * size) as usize];
            (size, size, 32u16, dib(size, &rows, 32, true, &[]))
        };
        let bytes = ico(&[
            mk(16, 0xff10_0000),
            mk(48, 0xff30_0000),
            mk(32, 0xff20_0000),
        ]);
        // Target 24: smallest at/above is 32.
        let icon = decode_icon_bytes(&bytes, 24).unwrap();
        assert_eq!((icon.width, icon.chosen_entry), (32, 2));
        // Target 64: none above, largest wins.
        let icon = decode_icon_bytes(&bytes, 64).unwrap();
        assert_eq!((icon.width, icon.chosen_entry), (48, 1));
        // Target 0: largest.
        let icon = decode_icon_bytes(&bytes, 0).unwrap();
        assert_eq!(icon.width, 48);
        assert_eq!(icon.entry_count, 3);
    }

    #[test]
    fn chief0111_ico_png_entry_passthrough() {
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&256u32.to_be_bytes());
        png.extend_from_slice(&256u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        let small = dib(16, &vec![0xff00_0000; 256], 32, true, &[]);
        let bytes = ico(&[(16, 16, 32, small), (256, 256, 32, png.clone())]);
        let icon = decode_icon_bytes(&bytes, 64).unwrap();
        assert_eq!((icon.width, icon.height, icon.chosen_entry), (256, 256, 1));
        match &icon.data {
            FolderIconData::Encoded { format, bytes } => {
                assert_eq!(*format, "png");
                assert_eq!(bytes, &png);
            }
            other => panic!("expected encoded png, got {other:?}"),
        }
    }

    #[test]
    fn chief0111_standalone_bmp_and_encoded_passthrough() {
        let rows = [0xffaa_bbcc, 0xff11_2233, 0xff44_5566, 0xff77_8899];
        let dib_bytes = dib(2, &rows, 32, false, &[]);
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&((14 + dib_bytes.len()) as u32).to_le_bytes());
        bmp.extend_from_slice(&[0, 0, 0, 0]);
        bmp.extend_from_slice(&54u32.to_le_bytes()); // 14 + 40 header
        bmp.extend_from_slice(&dib_bytes);
        let icon = decode_icon_bytes(&bmp, 32).unwrap();
        assert_eq!(pixels(&icon), &rows);

        let gif = b"GIF89a\x10\x00\x10\x00\x00\x00\x00;".to_vec();
        let icon = decode_icon_bytes(&gif, 32).unwrap();
        assert_eq!((icon.width, icon.height), (16, 16));
        assert!(matches!(
            icon.data,
            FolderIconData::Encoded { format: "gif", .. }
        ));
        let svg = b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
        let icon = decode_icon_bytes(svg, 32).unwrap();
        assert!(matches!(
            icon.data,
            FolderIconData::Encoded { format: "svg", .. }
        ));
        // PE resources refuse by name, never fake pixels.
        assert!(matches!(
            decode_icon_bytes(b"MZ\x90\x00", 32),
            Err(FolderIconError::Unsupported(_))
        ));
    }

    #[test]
    fn chief0111_hostile_ico_refused() {
        // Count overflow / truncated directory.
        assert!(decode_icon_bytes(&[0, 0, 1, 0, 0xff, 0xff], 32).is_err());
        assert!(decode_icon_bytes(&[0, 0, 1, 0, 0, 0], 32).is_err());
        // Entry offset outside file.
        let mut bytes = ico(&[(2, 2, 32, dib(2, &[0xff00_0000; 4], 32, true, &[]))]);
        let n = bytes.len();
        bytes[6 + 12..6 + 16].copy_from_slice(&((n + 100) as u32).to_le_bytes());
        assert!(decode_icon_bytes(&bytes, 32).is_err());
        // Entry overlapping the directory.
        let mut bytes = ico(&[(2, 2, 32, dib(2, &[0xff00_0000; 4], 32, true, &[]))]);
        bytes[6 + 12..6 + 16].copy_from_slice(&6u32.to_le_bytes());
        assert!(decode_icon_bytes(&bytes, 32).is_err());
        // Truncated DIB pixel array / mask.
        let full = dib(4, &vec![0xff00_0000; 16], 32, true, &[]);
        let bytes = ico(&[(4, 4, 32, full[..full.len() - 4].to_vec())]);
        assert!(decode_icon_bytes(&bytes, 32).is_err());
        // Odd icon height (not XOR+AND).
        let mut entry = dib(2, &[0xff00_0000; 4], 32, true, &[]);
        entry[8..12].copy_from_slice(&3i32.to_le_bytes());
        let bytes = ico(&[(2, 2, 32, entry)]);
        assert!(decode_icon_bytes(&bytes, 32).is_err());
        // Unknown format.
        assert!(decode_icon_bytes(b"not an icon at all", 32).is_err());
    }

    #[test]
    fn chief0111_load_only_relative_inside_folder() {
        let dir = temp_dir("load");
        let rows = [0xffff_0000; 4];
        fs::write(
            dir.join("family.ico"),
            ico(&[(2, 2, 32, dib(2, &rows, 32, true, &[]))]),
        )
        .unwrap();
        fs::create_dir_all(dir.join("icons")).unwrap();
        fs::write(
            dir.join("icons/family.ico"),
            ico(&[(2, 2, 32, dib(2, &rows, 32, true, &[]))]),
        )
        .unwrap();

        let parsed = parse_desktop_ini(b"[.ShellClassInfo]\nIconResource=icons\\family.ico,0\n");
        let icon = load_folder_icon(&dir, parsed.icon.as_ref().unwrap(), 32).unwrap();
        assert_eq!(pixels(&icon), &rows);

        // Every leaving-folder kind refuses without reading.
        for text in [
            "[.ShellClassInfo]\nIconResource=C:\\Icons\\family.ico,0\n",
            "[.ShellClassInfo]\nIconResource=\\\\server\\share\\family.ico,0\n",
            "[.ShellClassInfo]\nIconResource=%SystemRoot%\\family.ico,0\n",
            "[.ShellClassInfo]\nIconResource=..\\family.ico,0\n",
            "[.ShellClassInfo]\nIconResource=@shell32.dll,-3\n",
            "[.ShellClassInfo]\nIconResource=family.ico,-3\n",
        ] {
            let parsed = parse_desktop_ini(text.as_bytes());
            let icon_ref = parsed.icon.as_ref().unwrap();
            assert!(
                matches!(
                    load_folder_icon(&dir, icon_ref, 32),
                    Err(FolderIconError::NotLoadable(_))
                ),
                "{text} must refuse"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn chief0111_symlinked_icon_cannot_escape_folder() {
        let dir = temp_dir("symlink");
        let outside = temp_dir("outside");
        let rows = [0xffff_0000; 4];
        fs::write(
            outside.join("evil.ico"),
            ico(&[(2, 2, 32, dib(2, &rows, 32, true, &[]))]),
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.join("evil.ico"), dir.join("link.ico")).unwrap();
        let parsed = parse_desktop_ini(b"[.ShellClassInfo]\nIconResource=link.ico,0\n");
        assert!(matches!(
            load_folder_icon(&dir, parsed.icon.as_ref().unwrap(), 32),
            Err(FolderIconError::NotLoadable(_))
        ));
        // A symlink that stays inside the folder is fine.
        fs::write(
            dir.join("real.ico"),
            ico(&[(2, 2, 32, dib(2, &rows, 32, true, &[]))]),
        )
        .unwrap();
        std::os::unix::fs::symlink(dir.join("real.ico"), dir.join("alias.ico")).unwrap();
        let parsed = parse_desktop_ini(b"[.ShellClassInfo]\nIconResource=alias.ico,0\n");
        assert!(load_folder_icon(&dir, parsed.icon.as_ref().unwrap(), 32).is_ok());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }
    #[test]
    fn chief0111_truncation_and_mutation_never_panic() {
        let palette = [(255, 0, 0), (0, 255, 0)];
        let bytes = ico(&[
            (4, 4, 32, dib(4, &vec![0x80aa_bbcc; 16], 32, true, &[])),
            (2, 2, 8, dib(2, &[0, 1, 1, 0], 8, true, &palette)),
        ]);
        for cut in 0..bytes.len() {
            let _ = decode_icon_bytes(&bytes[..cut], 32);
        }
        // Seeded single-byte mutations across the whole file.
        let mut state = 0x1234_5678u32;
        for _ in 0..2000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (state >> 8) as usize % bytes.len();
            let mut mutated = bytes.clone();
            mutated[at] ^= (state >> 24) as u8 | 1;
            if let Ok(icon) = decode_icon_bytes(&mutated, 32) {
                if let FolderIconData::Pixels { argb } = &icon.data {
                    assert_eq!(argb.len(), (icon.width * icon.height) as usize);
                    assert!(icon.width <= MAX_ICON_DIMENSION);
                }
            }
        }
    }
}
