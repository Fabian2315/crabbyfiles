//! Crabby Image Viewer — standalone photo viewer on the Crabby UI
//! engine (own platform/render/text/theme crates, pure Rust, no
//! frameworks, no webview).
//!
//! The library half is window-free and fully unit-tested:
//! - [`anim`]: animated GIF/WebP/APNG playback model (composited
//!   frames, loop counts, pause/replay) over the render decoders
//!   plus an own APNG compositor (dispose/blend ops).
//! - [`gallery`]: sibling-image discovery, natural sort, navigation.
//! - [`view`]: zoom/pan/rotate transform + bilinear blitter.
//! - [`exif`]: camera/lens/exposure/GPS from JPEG/PNG/WebP/
//!   TIFF/BigTIFF.
//! - [`edit`]: non-destructive edit stack (crop/rotate/straighten/
//!   adjustments/vignette) with labeled undo/redo, histogram,
//!   auto-enhance, text sidecar, PNG/JPEG/PPM/BMP export.
//! - [`jpeg_encode`]: own baseline JPEG encoder (ITU T.81/JFIF,
//!   4:2:0 or 4:4:4, quality 1..=100, alpha flattened on white).
//! - [`filters`]: convolution filters (blur/sharpen/edge/median/
//!   pixelate/posterize), resampling (nearest/bilinear/bicubic/area),
//!   and the composed edit->filter->resize->encode export pipeline.
//! - [`library`]: albums (folder/month/favorites/top-rated/user),
//!   ratings, tags, favorites, search, curation sidecar.
//! - [`analysis`]: palette, perceptual hashes, sharpness and
//!   exposure summaries for Info/duplicates/agent reads.
//! - [`metadata`]: XMP title/description/keywords/rating from
//!   JPEG/PNG (compressed iTXt too)/WebP/TIFF containers,
//!   IPTC-IIM, metadata strip and XMP embed (simple WebP is
//!   promoted to VP8X).
//! - [`color`]: ICC extraction (PNG/JPEG/WebP/TIFF/BigTIFF) and
//!   matrix/TRC, lut8/lut16 and mAB A2B0 conversion to sRGB.
//! - [`formats`]: QOI/TGA/ICO/PAM/PFM/farbfeld/PCX decoders
//!   plus QOI/TGA/GIF/farbfeld/PAM/PCX export encoders.
//! - [`agent`]: permissioned, audited agent facade (see its
//!   module docs); [`i18n`], [`prefs`], [`recents`],
//!   [`slideshow`] and [`safeio`] are the chrome's support
//!   models.
//! - [`tools`]: duplicate detection with keeper recommendation,
//!   batch export and contact sheets (Leap-3 library tools).
//! - [`proof2`]: cross-surface consistency harness (audit vs
//!   decoder vs metadata readers vs strip/embed vs colour
//!   claims must agree; disagreement is a viewer bug).
//! - [`proof3`]: hostile/false-ready depth round 3
//!   (recursion-as-allocation, duplicate singletons,
//!   container-flag disagreement, chunk/chain order).
//! - [`proof5`]: hostile/false-ready depth round 5.
//! - [`proof6`]: hostile/false-ready depth round 6.
//! - [`proof7`]: hostile/false-ready depth round 7.
//! - [`proof10`]: hostile/false-ready depth round 10.
//! - [`proof11`]: hostile/false-ready depth round 11.
//! - [`proof12`]: hostile/false-ready depth round 12.
//! - [`proof13`]: hostile/false-ready depth round 13.
//! - [`proof14`]: hostile/false-ready depth round 14.
//! - [`proof15`]: hostile/false-ready depth round 15.
//! - [`proof16`]: hostile/false-ready depth round 16.
//! - [`proof17`]: hostile/false-ready depth round 17.
//! - [`proof18`]: hostile/false-ready depth round 18.
//! - [`proof19`]: hostile/false-ready depth round 19.
//! - [`proof20`]: hostile/false-ready depth round 20.
//! - [`proof21`]: hostile/false-ready depth round 21.
//! - [`proof22`]: hostile/false-ready depth round 22.
//! - [`proof23`]: hostile/false-ready depth round 23.
//! - [`proof24`]: hostile/false-ready depth round 24.
//! - [`proof25`]: hostile/false-ready depth round 25.
//! - [`hostile`]: strict structural audit (false-ready /
//!   hostile-input findings per container) plus the seeded
//!   mutation/truncation corpus harness over every parser.
//! - [`tiff`]: TIFF/BigTIFF decoding (strips/tiles,
//!   LZW/PackBits/Deflate/JPEG, predictors 1/2/3,
//!   palette/gray/RGB/CMYK/YCbCr incl. subsampled chunky
//!   blocks/CIELAB/ICCLAB, every page of multi-page files)
//!   plus an uncompressed RGBA TIFF encoder for export.
//!
//! The binary (`src/main.rs`) is the chrome: toolbar, filmstrip,
//! grid gallery, albums surface, editor panel, EXIF panel,
//! slideshow, drag-and-drop, paste.

pub mod agent;
pub mod analysis;
pub mod anim;
pub mod color;
pub mod edit;
pub mod exif;
pub mod filters;
pub mod formats;
pub mod gallery;
pub mod hostile;
pub mod i18n;
pub mod jpeg_encode;
pub mod library;
pub mod metadata;
pub mod prefs;
pub mod proof10;
pub mod proof11;
pub mod proof12;
pub mod proof13;
pub mod proof14;
pub mod proof15;
pub mod proof16;
pub mod proof17;
pub mod proof18;
pub mod proof19;
pub mod proof2;
pub mod proof20;
pub mod proof21;
pub mod proof22;
pub mod proof23;
pub mod proof24;
pub mod proof25;
pub mod proof3;
pub mod proof4;
pub mod proof5;
pub mod proof6;
pub mod proof7;
pub mod proof8;
pub mod proof9;
pub mod recents;
pub mod safeio;
pub mod slideshow;
pub mod tiff;
pub mod tools;
pub mod view;

pub use agent::{
    ActionInfo as AgentActionInfo, AgentApi, AgentPermissions, AnalysisReport,
    AuditEntry as AgentAuditEntry, EditOutcome, EmbedOutcome, ExifReport, HealthReport,
    ImageSummary, MetadataReport, StripOutcome, ViewState,
};
pub use analysis::{
    analyze, duplicate_groups, duplicate_groups_checked, hamming, similarity_label, ImageAnalysis,
    PaletteColor,
};
pub use anim::{decode_animation, AnimFrame, AnimKind, Animation, Player};
pub use color::{apply_color_profile, color_info, ColorInfo, Conversion};
pub use edit::{
    auto_enhance, encode_bmp, encode_ppm, write_export_new, Adjustments, AspectPreset, CropRect,
    EditHistory, EditStack, ExportFormat, Histogram,
};
pub use exif::{
    apply_orientation, format_name, human_bytes, orientation_label, parse_exif_fields,
    parse_orientation,
};
pub use filters::{
    apply_filter, convolve3, fit_dims, gaussian_blur, render_export, render_export_with_quality,
    resize_image, Filter, Resample,
};
pub use formats::{
    decode_farbfeld, decode_ico, decode_pam, decode_pbm, decode_pcx, decode_pfm, decode_qoi,
    decode_tga, encode_farbfeld, encode_gif, encode_pam, encode_pcx, encode_qoi, encode_tga,
    is_farbfeld, is_ico, is_pam, is_pbm, is_pcx, is_pfm, is_qoi, is_tga,
};
pub use gallery::{is_image_path, scan_gallery, scan_gallery_capped, Gallery, MAX_GALLERY};
pub use hostile::{
    audit_image, byte_mutation_sweep, corpus_sweep, run_parsers, seed_corpus, truncation_sweep,
    AuditReport, CorpusStats, Finding, ParserOutcomes, Severity,
};
pub use jpeg_encode::{
    encode_jpeg, encode_jpeg_with_options, JpegOptions, JpegSubsampling, DEFAULT_JPEG_QUALITY,
};
pub use library::{Album, AlbumKind, PhotoEntry, PhotoLibrary, PhotoQuery, PhotoSort};
pub use metadata::{
    build_xmp_packet, embed_xmp, iptc_metadata, parse_iim, parse_xmp, strip_metadata, xmp_metadata,
    EmbedReport, IptcMetadata, StripReport, XmpMetadata,
};
pub use prefs::{default_prefs_path, ViewerPrefs};
pub use proof2::{cross_check_sweep, hard_violations};
pub use recents::{default_recents_path, Recents, MAX_RECENTS};
pub use tiff::{
    decode_tiff, decode_tiff_page, encode_tiff, is_tiff, tiff_info, tiff_page_info, TiffInfo,
};
pub use tools::{
    contact_sheet, contact_sheet_capacity, contact_sheet_checked, ensure_export_dir, export_batch,
    export_batch_paths, facts_for_path, find_duplicate_groups, find_duplicate_groups_checked,
    group_signature, load_for_export, scan_paths, write_contact_sheet, BatchReport, BatchScope,
    BatchSettings, DismissedGroups, DuplicateGroup, DuplicateKind, DuplicateScan, PhotoFacts,
};
pub use view::{blit_fit, blit_transformed, fit_scale, Rotation, ViewTransform};

use render::Image;

/// Decode a still image in any format the viewer supports: TIFF via
/// the own [`tiff`] decoder, everything else via the render crate's
/// sniffing decoder (PNG/JPEG/GIF/WebP/BMP/PPM/PGM/SVG).
pub fn decode_still(data: &[u8]) -> Result<Image, String> {
    decode_still_page(data, 0)
}

/// Decode page `page` (zero-based) of a still image. Only TIFF
/// carries pages; asking another format for page 1+ is a named
/// error rather than silently re-showing page 0.
pub fn decode_still_page(data: &[u8], page: usize) -> Result<Image, String> {
    // Display pixels are sRGB: embedded ICC matrix/TRC profiles
    // (and QOI-linear) convert here so canvas, thumbnails and
    // exports all agree; sRGB/no-profile files pass through.
    decode_still_page_raw(data, page).map(|img| color::apply_color_profile(data, img).0)
}

/// Named refusal for ISO-BMFF stills we cannot decode (AV1/HEVC
/// codecs are a hard wall): an explicit open says so instead of a
/// generic unknown-format error, and the gallery never lists them.
pub fn unsupported_bmff_brand(data: &[u8]) -> Option<&'static str> {
    // JPEG XL container signature box, and the raw
    // codestream signature: named like AVIF/HEIC instead
    // of a generic unknown-format error.
    if data.starts_with(&[0xFF, 0x0A]) || data.starts_with(b"\x00\x00\x00\x0cJXL \r\n\x87\n") {
        return Some("JPEG XL");
    }
    if data.len() < 12 || &data[4..8] != b"ftyp" {
        return None;
    }
    // The declared box shape decides where the brands
    // live: size 1 is the 64-bit largesize form (brands
    // after it), size 0 extends to EOF, and a box too
    // small to hold major+minor contains no brand at all,
    // whatever bytes follow it.
    let size32 = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let (brand_at, box_end) = match size32 {
        0 => (8usize, data.len()),
        1 => {
            if data.len() < 24 {
                return None;
            }
            let largesize = u64::from_be_bytes(data[8..16].try_into().ok()?);
            if largesize < 24 {
                return None;
            }
            (16usize, (largesize as usize).min(data.len()))
        }
        size if size < 16 => return None,
        size => (8usize, (size as usize).min(data.len())),
    };
    let brand_name = |brand: &[u8]| -> Option<&'static str> {
        match brand {
            b"avif" | b"avis" | b"avci" => Some("AVIF"),
            b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"hevm" | b"hevs"
            | b"mif1" | b"mif2" | b"msf1" => Some("HEIC/HEIF"),
            b"jxl " => Some("JPEG XL"),
            _ => None,
        }
    };
    // Major brand first, then compatible brands: an isom
    // file declaring avif compatibility is still an AVIF
    // this viewer cannot decode.
    let mut at = brand_at;
    while at + 4 <= box_end {
        if let Some(kind) = brand_name(&data[at..at + 4]) {
            return Some(kind);
        }
        // Skip the minor version between major and
        // compatible brands.
        at += if at == brand_at { 8 } else { 4 };
    }
    None
}

fn decode_still_page_raw(data: &[u8], page: usize) -> Result<Image, String> {
    if let Some(kind) = unsupported_bmff_brand(data) {
        return Err(format!(
            "{kind} is not supported yet (no decoder for it); convert to JPEG/PNG to view"
        ));
    }
    if formats::is_ico(data) {
        if page == 0 {
            formats::decode_ico(data)
        } else {
            Err(format!("ICO has no page {}", page.saturating_add(1)))
        }
    } else if formats::is_pbm(data) {
        if page == 0 {
            formats::decode_pbm(data)
        } else {
            Err(format!("PBM has no page {}", page.saturating_add(1)))
        }
    } else if formats::is_pam(data) {
        if page == 0 {
            formats::decode_pam(data)
        } else {
            Err(format!("PAM has no page {}", page.saturating_add(1)))
        }
    } else if formats::is_pfm(data) {
        if page == 0 {
            formats::decode_pfm(data)
        } else {
            Err(format!("PFM has no page {}", page.saturating_add(1)))
        }
    } else if formats::is_farbfeld(data) {
        if page == 0 {
            formats::decode_farbfeld(data)
        } else {
            Err(format!("farbfeld has no page {}", page.saturating_add(1)))
        }
    } else if formats::is_pcx(data) {
        if page == 0 {
            formats::decode_pcx(data)
        } else {
            Err(format!("PCX has no page {}", page.saturating_add(1)))
        }
    } else if formats::is_qoi(data) {
        if page == 0 {
            formats::decode_qoi(data)
        } else {
            Err(format!("QOI has no page {}", page.saturating_add(1)))
        }
    } else if tiff::is_tiff(data) {
        tiff::decode_tiff_page(data, page)
    } else if page == 0 {
        // TGA has no magic: only claim it after every magic
        // format has declined, so nothing else is misread.
        render::decode_image(data)
            .map_err(|e| e.to_string())
            .or_else(|e| {
                if formats::is_tga(data) {
                    formats::decode_tga(data)
                } else {
                    Err(e)
                }
            })
    } else {
        Err(format!(
            "{} has no page {} (only TIFF is multi-page)",
            exif::format_name(data),
            page.saturating_add(1)
        ))
    }
}

/// Deterministic synthetic "photo" for `--demo` and screenshot QA:
/// gradient sky, sun, layered hills and a crab-orange accent, varied
/// by seed so a demo gallery looks like distinct shots. Also used by
/// tests that need a non-trivial image without fixture files.
pub fn synthetic_photo(seed: u32, width: u32, height: u32) -> Image {
    // Over-cap geometry: width*height overflowed u32 and
    // the push loop ran billions of iterations.
    if width as u64 * height as u64 > 100_000_000 {
        return Image::new(0, 0, Vec::new());
    }
    let palettes: [((u8, u8, u8), (u8, u8, u8), (u8, u8, u8)); 6] = [
        ((0x2b, 0x5e, 0xa7), (0xf2, 0xa6, 0x5a), (0x1e, 0x3a, 0x5f)), // dusk coast
        ((0x7e, 0xc8, 0xe3), (0xff, 0xf3, 0xb0), (0x2d, 0x6a, 0x4f)), // alpine noon
        ((0x3a, 0x2e, 0x5c), (0xf0, 0x64, 0x23), (0x16, 0x2c, 0x47)), // crab sunset
        ((0x0f, 0x4c, 0x5c), (0x9a, 0xe6, 0xb8), (0x08, 0x2f, 0x3a)), // lagoon
        ((0xc9, 0x7b, 0x4a), (0xff, 0xd9, 0xa0), (0x5c, 0x33, 0x17)), // desert
        ((0x48, 0x5a, 0x8a), (0xe8, 0xec, 0xf5), (0x24, 0x2e, 0x4a)), // overcast peak
    ];
    let (sky, glow, hill) = palettes[(seed as usize) % palettes.len()];
    let sun_x = width as f32 * (0.22 + 0.11 * (seed % 5) as f32);
    let sun_y = height as f32 * (0.24 + 0.05 * (seed % 3) as f32);
    let sun_r = height as f32 * 0.11;
    let phase = seed as f32 * 1.7;
    let mut pixels = Vec::with_capacity((width as u64 * height as u64) as usize);
    for y in 0..height {
        let t = y as f32 / height.max(1) as f32;
        for x in 0..width {
            let fx = x as f32 / width.max(1) as f32;
            // Sky gradient toward the glow colour near the horizon.
            let mut r = sky.0 as f32 + (glow.0 as f32 - sky.0 as f32) * t * t;
            let mut g = sky.1 as f32 + (glow.1 as f32 - sky.1 as f32) * t * t;
            let mut b = sky.2 as f32 + (glow.2 as f32 - sky.2 as f32) * t * t;
            // Sun disc + halo.
            let d = ((x as f32 - sun_x).powi(2) + (y as f32 - sun_y).powi(2)).sqrt();
            if d < sun_r {
                r = 255.0;
                g = 244.0;
                b = 214.0;
            } else if d < sun_r * 2.6 {
                let halo = 1.0 - (d - sun_r) / (sun_r * 1.6);
                r += (255.0 - r) * halo * 0.35;
                g += (230.0 - g) * halo * 0.35;
                b += (180.0 - b) * halo * 0.35;
            }
            // Two sine hill layers.
            let ridge1 = 0.62 + 0.07 * (fx * 6.0 + phase).sin() + 0.03 * (fx * 13.0).cos();
            let ridge2 = 0.78 + 0.05 * (fx * 4.0 - phase).cos();
            if t > ridge2 {
                r = hill.0 as f32 * 0.72;
                g = hill.1 as f32 * 0.72;
                b = hill.2 as f32 * 0.72;
            } else if t > ridge1 {
                r = hill.0 as f32;
                g = hill.1 as f32;
                b = hill.2 as f32;
            }
            pixels.push(
                0xff00_0000
                    | ((r.clamp(0.0, 255.0) as u32) << 16)
                    | ((g.clamp(0.0, 255.0) as u32) << 8)
                    | (b.clamp(0.0, 255.0) as u32),
            );
        }
    }
    Image::new(width, height, pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avif_heic_named_refusal() {
        for (brand, kind) in [(b"avif", "AVIF"), (b"heic", "HEIC/HEIF")] {
            let mut d = vec![0, 0, 0, 24];
            d.extend(b"ftyp");
            d.extend(brand);
            d.extend([0; 8]);
            assert_eq!(unsupported_bmff_brand(&d), Some(kind));
            assert!(decode_still(&d).unwrap_err().contains(kind));
        }
        assert_eq!(unsupported_bmff_brand(b"not bmff at all"), None);
    }

    #[test]
    fn synthetic_photo_is_deterministic_and_varied() {
        let a = synthetic_photo(2, 64, 48);
        let b = synthetic_photo(2, 64, 48);
        let c = synthetic_photo(3, 64, 48);
        assert_eq!(a.pixels, b.pixels);
        assert_ne!(a.pixels, c.pixels);
        assert_eq!(a.pixels.len(), 64 * 48);
    }
    #[test]
    fn hostile_input_sweep_never_panics() {
        // Deterministic pseudo-random mutations/truncations of
        // container headers fed to every parser the viewer runs
        // on untrusted bytes. Any Ok/Err/None is fine; a panic
        // (or unbounded alloc, which would abort) is not.
        let seeds: Vec<Vec<u8>> = vec![
            b"II*\0\x08\0\0\0".to_vec(),
            b"MM\0*\0\0\0\x08".to_vec(),
            vec![0xFF, 0xD8, 0xFF, 0xE1, 0xFF, 0xFF],
            b"\x89PNG\r\n\x1a\n".to_vec(),
            b"GIF89a".to_vec(),
            b"RIFF\xff\xff\xff\xffWEBP".to_vec(),
            b"qoif".to_vec(),
            b"P7\nWIDTH 999999999\n".to_vec(),
            b"PF\n999999999 999999999\n-1.0\n".to_vec(),
            b"farbfeld".to_vec(),
            vec![0, 0, 1, 0, 0xFF, 0xFF],
        ];
        let mut state = 0x9E37_79B9u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for seed in &seeds {
            for _ in 0..300 {
                let mut data = seed.clone();
                let extra = (next() % 512) as usize;
                data.extend((0..extra).map(|_| next() as u8));
                for _ in 0..8 {
                    if !data.is_empty() {
                        let at = (next() as usize) % data.len();
                        data[at] = next() as u8;
                    }
                }
                let _ = decode_still(&data);
                let _ = decode_animation(&data);
                let _ = parse_exif_fields(&data);
                let _ = parse_orientation(&data);
                let _ = xmp_metadata(&data);
                let _ = color_info(&data);
                let _ = tiff_info(&data);
            }
            for cut in 0..seed.len() {
                let _ = decode_still(&seed[..cut]);
                let _ = parse_exif_fields(&seed[..cut]);
            }
        }
        // Entity-dense XMP with no semicolons (quadratic before
        // the windowed search) and a huge single field.
        let packet = format!("<dc:title>{}</dc:title>", "&".repeat(200_000));
        let m = parse_xmp(&packet);
        assert!(m.title.is_none_or(|t| t.chars().count() <= 512));
    }

    #[test]
    fn mutation_sweep_of_valid_seeds_never_panics() {
        // Every-byte mutation (zero / 0xFF / flip) and every
        // truncation of small *valid* files for each own
        // parser, fed through every untrusted-bytes entry
        // point. Bounded: seeds are tiny, and decoders must
        // preflight allocations against input size so a mutated
        // dimension cannot force a giant allocation either.
        let img = synthetic_photo(1, 16, 12);
        let mut pam =
            b"P7\nWIDTH 2\nHEIGHT 2\nDEPTH 3\nMAXVAL 255\nTUPLTYPE RGB\nENDHDR\n".to_vec();
        pam.extend([255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 9, 9]);
        let mut pfm = b"PF\n2 2\n-1.0\n".to_vec();
        for v in [0.0f32, 0.5, 1.0, 0.25] {
            pfm.extend(v.to_le_bytes());
            pfm.extend(v.to_le_bytes());
            pfm.extend(v.to_le_bytes());
        }
        let mut ff = b"farbfeld".to_vec();
        ff.extend(2u32.to_be_bytes());
        ff.extend(1u32.to_be_bytes());
        ff.extend([0xff; 16]);
        // 2x2 24bpp TGA, top-left origin.
        let mut tga = vec![0u8; 18];
        tga[2] = 2;
        tga[12..14].copy_from_slice(&2u16.to_le_bytes());
        tga[14..16].copy_from_slice(&2u16.to_le_bytes());
        tga[16] = 24;
        tga[17] = 0x20;
        tga.extend([0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255]);
        // 2x2 32bpp ICO/DIB with AND mask.
        let mut dib = Vec::new();
        dib.extend(40u32.to_le_bytes());
        dib.extend(2i32.to_le_bytes());
        dib.extend(4i32.to_le_bytes());
        dib.extend(1u16.to_le_bytes());
        dib.extend(32u16.to_le_bytes());
        dib.extend([0u8; 24]);
        dib.extend([255, 0, 0, 255, 255, 255, 255, 255]);
        dib.extend([0, 0, 255, 255, 0, 255, 0, 255]);
        dib.extend([0u8; 8]);
        let mut ico = vec![0, 0, 1, 0, 1, 0, 2, 2, 0, 0];
        ico.extend(1u16.to_le_bytes());
        ico.extend(32u16.to_le_bytes());
        ico.extend((dib.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(&dib);
        let jpeg = encode_jpeg(&img, 85);
        let seeds: Vec<Vec<u8>> = vec![
            encode_qoi(&img),
            pam,
            pfm,
            ff,
            tga,
            ico,
            jpeg,
            b"<x:xmpmeta><dc:title>Hi</dc:title><xmp:Rating>4</xmp:Rating></x:xmpmeta>".to_vec(),
        ];
        for seed in &seeds {
            for cut in 0..seed.len() {
                let data = &seed[..cut];
                let _ = decode_still(data);
                let _ = decode_animation(data);
                let _ = parse_exif_fields(data);
                let _ = xmp_metadata(data);
                let _ = color_info(data);
                let _ = tiff_info(data);
            }
            for at in 0..seed.len() {
                for value in [0u8, 0xFF, seed[at] ^ 0xFF] {
                    if value == seed[at] {
                        continue;
                    }
                    let mut data = seed.clone();
                    data[at] = value;
                    let _ = decode_still(&data);
                    let _ = decode_animation(&data);
                    let _ = parse_exif_fields(&data);
                    let _ = parse_orientation(&data);
                    let _ = xmp_metadata(&data);
                    let _ = color_info(&data);
                    let _ = tiff_info(&data);
                }
            }
        }
    }
}
