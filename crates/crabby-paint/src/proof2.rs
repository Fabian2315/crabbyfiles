//! Proof/depth round 2: hostile and false-ready surfaces
//! outside proof round 1's canvas/document/project scope.
//!
//! The recurring failure this round closes is the
//! *non-canonical transparent pixel*: alpha 0 with nonzero
//! stored RGB. That RGB is not a colour, yet straight-alpha
//! pipelines kept treating it as one — filters and morphology
//! bled it into opaque neighbours, pyramids averaged it into
//! visible halos, PPM/PGM exports printed it, palette/LUT/
//! tone/CMYK paths transformed or resurrected it, and SVG
//! opacity-0 paint exported it. The rule now, across those
//! modules: alpha-0 RGB never influences a visible result,
//! and outputs canonicalise alpha-0 pixels to `0`.
//! (Lossless codecs — QOI/TGA/project — still round-trip the
//! stored bits exactly; canonicalisation happens where a
//! colour is *interpreted*, not where bytes are preserved.)
//!
//! The rest of the round is parser/planner honesty:
//! interchange decoders refuse trailing junk and
//! self-contradictory headers instead of cropping silently,
//! PNG/ICC/EXIF/JPEG inspectors validate the fields they
//! report, SVG script/style/group-transform content is not
//! drawn, hand-built pub-field structs (edge maps, Laplacian
//! levels, label maps, seams, atlas plans) cannot smuggle
//! inconsistent geometry into a success result, work caps
//! are total budgets rather than per-subcall allowances, and
//! non-finite parameters clamp to the near bound instead of
//! inverting to the opposite extreme.
//!
//! This module carries the alpha-audit helpers plus the
//! cross-module regression corpus; the fixes themselves
//! live in the modules they belong to.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// True when `px` is in canonical form: either it has some
/// alpha, or it is exactly `0` (transparent black). An
/// alpha-0 pixel with stored RGB is non-canonical — legal
/// in files, but its RGB must never be read as a colour.
pub fn is_canonical_argb(px: u32) -> bool {
    px >> 24 != 0 || px == 0
}

/// Canonicalise one pixel: alpha-0 becomes `0`, anything
/// else is unchanged.
pub fn canonical_argb(px: u32) -> u32 {
    if px >> 24 == 0 {
        0
    } else {
        px
    }
}

/// Alpha census of a canvas, for pre-flight checks before
/// handing art to a straight-alpha pipeline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlphaAudit {
    pub pixels: usize,
    pub opaque: usize,
    pub semi_transparent: usize,
    pub transparent: usize,
    /// Alpha-0 pixels carrying stored RGB.
    pub noncanonical: usize,
}

impl AlphaAudit {
    /// True when every transparent pixel is canonical.
    pub fn is_canonical(&self) -> bool {
        self.noncanonical == 0
    }
}

/// Audit a canvas's alpha channel. `None` for an
/// inconsistent canvas.
pub fn audit_alpha(canvas: &Canvas) -> Option<AlphaAudit> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let mut audit = AlphaAudit {
        pixels: canvas.pixels.len(),
        ..AlphaAudit::default()
    };
    for &px in &canvas.pixels {
        match px >> 24 {
            0xff => audit.opaque += 1,
            0 => {
                audit.transparent += 1;
                if px != 0 {
                    audit.noncanonical += 1;
                }
            }
            _ => audit.semi_transparent += 1,
        }
    }
    Some(audit)
}

/// Canonicalise every alpha-0 pixel in place; returns how
/// many pixels changed. `None` (unmutated) for an
/// inconsistent canvas.
pub fn canonicalize_canvas(canvas: &mut Canvas) -> Option<usize> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let mut changed = 0;
    for px in &mut canvas.pixels {
        let next = canonical_argb(*px);
        if next != *px {
            *px = next;
            changed += 1;
        }
    }
    Some(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::{
        plan_batch, plan_poster, plan_print, BatchInput, BatchOp, EdgeMap, PaperSize, PrintFit,
    };
    use crate::atlas::{manifest_text, parse_manifest, render_atlas, AtlasPlan, PlacedSprite};
    use crate::cmyk::{
        halftone_plate, limit_total_ink, rgb_to_cmyk, separate, Cmyk, HalftoneMethod,
    };
    use crate::codecs::{
        decode_netpbm, decode_qoi, decode_tga, encode_pgm, encode_ppm, encode_qoi, encode_tga,
        parse_png_metadata,
    };
    use crate::color_mgmt::{gamut_warning_mask, list_jpeg_segments, parse_exif_tiff, parse_icc};
    use crate::effects::{apply_blend_if, apply_clipping_mask, drop_shadow, BlendIf};
    use crate::filters::{bilateral, convolve, kuwahara, motion_blur_kernel, EdgeMode};
    use crate::lut3d::{parse_cube, Lut3d, LutMethod};
    use crate::morphology::{dilate, reconstruct_by_dilation, skeletonize, StructuringElement};
    use crate::palette::Palette;
    use crate::pyramid::{gaussian_pyramid, pyramid_blend, reconstruct_laplacian, LapLevel};
    use crate::quantize::{
        index_map, merge_close_colors, octree_palette, sort_palette, PaletteSort,
    };
    use crate::seam_carve::{energy_map, insert_vertical_seam, remove_vertical_seam, Seam};
    use crate::segment::{
        colorize_labels, convex_hull, foreground_solidity, polygon_area, ComponentMap,
    };
    use crate::svg::{export_svg, parse_svg, rasterize_svg, SvgDocument, SvgShape};
    use crate::tone_curve::{
        apply_channel_luts, apply_gains, tone_map_rgb, ToneCurve, ToneMapOperator,
    };

    const CLEAR_RED: u32 = 0x00ff_0000;
    const CLEAR_WHITE: u32 = 0x00ff_ffff;

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    #[test]
    fn alpha_audit_and_canonicalize() {
        let mut c = canvas(4, 1, vec![0xffff_0000, 0x80ff_0000, CLEAR_RED, 0]);
        let audit = audit_alpha(&c).unwrap();
        assert_eq!(
            (
                audit.opaque,
                audit.semi_transparent,
                audit.transparent,
                audit.noncanonical
            ),
            (1, 1, 2, 1)
        );
        assert!(!audit.is_canonical());
        assert_eq!(canonicalize_canvas(&mut c), Some(1));
        assert_eq!(c.pixels[2], 0);
        assert!(audit_alpha(&c).unwrap().is_canonical());
        let bad = Canvas {
            width: 4,
            height: 4,
            pixels: vec![0; 3],
        };
        assert!(audit_alpha(&bad).is_none());
        let mut bad2 = bad.clone();
        assert!(canonicalize_canvas(&mut bad2).is_none());
        assert_eq!(bad2.pixels.len(), 3, "unmutated on refusal");
    }

    #[test]
    fn filters_do_not_bleed_transparent_rgb() {
        // Transparent white beside opaque black: a box blur
        // must not lighten the black, and the transparent
        // pixel must come back canonical.
        let c = canvas(2, 1, vec![CLEAR_WHITE, 0xff00_0000]);
        let (kernel, side) = crate::filters::box_kernel(1);
        let out = convolve(&c, &kernel, side, side, 0.0, 0.0, EdgeMode::Clamp).unwrap();
        assert_eq!(out.pixels[0], 0);
        assert_eq!(out.pixels[1], 0xff00_0000);
        let out = bilateral(&c, 1, 1.0, 32.0).unwrap();
        assert_eq!(out.pixels[0], 0);
        assert_eq!(out.pixels[1] & 0x00ff_ffff, 0);
        let out = kuwahara(&c, 1).unwrap();
        assert_eq!(out.pixels[0], 0);
        // Radius/iterations 0 is identity, not radius 1.
        assert_eq!(bilateral(&c, 0, 1.0, 32.0).unwrap().pixels, c.pixels);
        assert_eq!(kuwahara(&c, 0).unwrap().pixels, c.pixels);
        // EdgeMode::Constant transparent colour is not a colour.
        let flat = Canvas::new(3, 3, 0xff00_0000);
        let out = convolve(
            &flat,
            &kernel,
            side,
            side,
            0.0,
            0.0,
            EdgeMode::Constant(CLEAR_WHITE),
        )
        .unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xff00_0000));
    }

    #[test]
    fn filter_kernel_scale_and_angle_are_honest() {
        let c = canvas(2, 1, vec![0xff10_2030, 0xff40_5060]);
        // Huge finite kernel = scaled identity, not bias-only/black.
        let huge = [0.0, 0.0, 0.0, 0.0, 3.0e38, 0.0, 0.0, 0.0, 0.0];
        let out = convolve(&c, &huge, 3, 3, 0.0, 0.0, EdgeMode::Clamp).unwrap();
        assert_eq!(out.pixels, c.pixels);
        let tiny = [0.0, 0.0, 0.0, 0.0, 1.0e-38, 0.0, 0.0, 0.0, 0.0];
        let out = convolve(&c, &tiny, 3, 3, 0.0, 0.0, EdgeMode::Clamp).unwrap();
        assert_eq!(out.pixels, c.pixels);
        // Motion angle reduces modulo 360 instead of NaN-ing.
        let (k1, s1) = motion_blur_kernel(5, 1.0e38);
        let (k2, s2) = motion_blur_kernel(5, 1.0e38f32.rem_euclid(360.0));
        assert_eq!((k1, s1), (k2, s2));
    }

    #[test]
    fn morphology_alpha_and_budgets() {
        let c = canvas(2, 1, vec![CLEAR_WHITE, 0xff00_0000]);
        let out = dilate(&c, StructuringElement::Cross, 1, 1).unwrap();
        assert_eq!(out.pixels[0], 0, "transparent stays canonical");
        assert_eq!(out.pixels[1], 0xff00_0000, "no white bleed");
        assert_eq!(
            dilate(&c, StructuringElement::Cross, 1, 0).unwrap().pixels,
            c.pixels,
            "0 iterations is identity"
        );
        // Reconstruction: seeded opaque block returns opaque.
        let mut marker = Canvas::new(8, 8, 0);
        marker.pixels[0] = 0xffff_ffff;
        let mask = Canvas::new(8, 8, 0xffff_ffff);
        let out = reconstruct_by_dilation(&marker, &mask).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xffff_ffff));
        // Transparent mask: nothing resurrects.
        let mask = Canvas::new(8, 8, CLEAR_WHITE);
        let out = reconstruct_by_dilation(&marker, &mask).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0));
        // Skeleton of a solid block still works at small size.
        let solid = Canvas::new(15, 15, 0xffff_ffff);
        assert!(skeletonize(&solid, 128).is_some());
    }

    #[test]
    fn effects_colour_alpha_blur_edges_and_canonical_clip() {
        // 1x1 layer: blur must not eat the silhouette.
        let layer = Canvas::new(1, 1, 0xffff_0000);
        let bg = Canvas::new(1, 1, 0xffff_ffff);
        let out = drop_shadow(&layer, &bg, 0, 0, 8, 0xff00_0000, 1.0).unwrap();
        assert_eq!(out.pixels[0], 0xffff_0000);
        // Transparent shadow colour paints nothing.
        let layer = canvas(3, 1, vec![0xffff_0000, 0, 0]);
        let bg = Canvas::new(3, 1, 0xffff_ffff);
        let out = drop_shadow(&layer, &bg, 1, 0, 0, CLEAR_RED, 1.0).unwrap();
        assert_eq!(out.pixels[1], 0xffff_ffff);
        // Clipping to zero canonicalises.
        let layer = canvas(1, 1, vec![0xffff_0000]);
        let base = canvas(1, 1, vec![0]);
        assert_eq!(
            apply_clipping_mask(&layer, &base, false).unwrap().pixels[0],
            0
        );
        // Blend-if: transparent-white underlying gates as black.
        let underlying = canvas(1, 1, vec![CLEAR_WHITE]);
        let hide_dark = BlendIf {
            current: (0, 0, 255, 255),
            underlying: (200, 200, 255, 255),
        };
        assert_eq!(
            apply_blend_if(&layer, &underlying, hide_dark)
                .unwrap()
                .pixels[0],
            0
        );
    }

    #[test]
    fn pyramid_premultiplies_and_validates_levels() {
        let c = canvas(2, 1, vec![CLEAR_WHITE, 0xff00_0000]);
        let pyr = gaussian_pyramid(&c, 2).unwrap();
        let px = pyr[1].pixels[0];
        assert!(px >> 24 < 255 && px >> 24 > 0, "alpha averaged: {px:#x}");
        assert_eq!(px & 0x00ff_ffff, 0, "no grey halo from transparent white");
        // Hand-built oversized level is refused, not truncated.
        let level = LapLevel {
            width: 20_000,
            height: 1,
            planes: vec![[255.0; 4]; 20_000],
        };
        assert!(reconstruct_laplacian(&[level]).is_none());
        let huge = LapLevel {
            width: 1,
            height: 1,
            planes: vec![[3.0e38; 4]],
        };
        assert!(reconstruct_laplacian(&[huge]).is_none());
        // Mask strength is luma x alpha.
        let a = Canvas::new(4, 4, 0xffff_0000);
        let b = Canvas::new(4, 4, 0xff00_00ff);
        let clear_mask = Canvas::new(4, 4, CLEAR_WHITE);
        let out = pyramid_blend(&a, &b, &clear_mask, 2).unwrap();
        assert_eq!(out.pixels[0], 0xff00_00ff, "transparent mask takes b");
        let red_mask = Canvas::new(4, 4, 0xffff_0000);
        let out = pyramid_blend(&a, &b, &red_mask, 1).unwrap();
        assert_ne!(out.pixels[0], 0xff00_00ff, "opaque red mask is not blue=0");
    }

    #[test]
    fn seam_validation_and_premultiplied_average() {
        let c = Canvas::new(4, 4, 0xff80_8080);
        let jumping = Seam {
            path: vec![0, 3, 0, 3],
            cost: 0.0,
            mean_energy: 0.0,
        };
        assert!(remove_vertical_seam(&c, &jumping).is_none());
        assert!(insert_vertical_seam(&c, &jumping).is_none());
        let nan_cost = Seam {
            path: vec![0, 0, 0, 0],
            cost: f32::NAN,
            mean_energy: 0.0,
        };
        assert!(remove_vertical_seam(&c, &nan_cost).is_none());
        // Transparent checkerboard has no visible energy.
        let check = canvas(2, 2, vec![CLEAR_WHITE, CLEAR_RED, CLEAR_RED, CLEAR_WHITE]);
        assert!(energy_map(&check).unwrap().iter().all(|&e| e == 0.0));
        // Inserted average of transparent white + opaque black.
        let c = canvas(2, 1, vec![CLEAR_WHITE, 0xff00_0000]);
        let seam = Seam {
            path: vec![0],
            cost: 0.0,
            mean_energy: 0.0,
        };
        let out = insert_vertical_seam(&c, &seam).unwrap();
        assert_eq!(out.pixels[1] & 0x00ff_ffff, 0);
        assert_eq!(out.pixels[1] >> 24, 128);
    }

    #[test]
    fn segment_hand_built_and_solidity() {
        let map = ComponentMap {
            width: 1_000_000,
            height: 1,
            labels: vec![1; 1_000_000],
            count: 1,
            components: Vec::new(),
        };
        assert!(colorize_labels(&map).is_none());
        assert_eq!(
            polygon_area(&[(0.0, 0.0), (f32::NAN, 1.0), (1.0, 1.0)]),
            0.0
        );
        let hull = convex_hull(&[
            (0.0, 0.0),
            (1.0e30, 0.0),
            (1.0e30, 1.0e30),
            (0.0, 1.0e30),
            (5.0e29, 5.0e29),
        ]);
        assert_eq!(hull.len(), 4);
        // Large L-shape solidity is honest, not prefix-hull 1.0.
        let mut c = Canvas::new(400, 400, 0xff00_0000);
        for y in 0..400usize {
            for x in 0..400usize {
                if y < 100 || x < 100 {
                    c.pixels[y * 400 + x] = 0xffff_ffff;
                }
            }
        }
        let s = foreground_solidity(&c, 128, false).unwrap();
        assert!(s < 0.75, "solidity {s}");
    }

    #[test]
    fn analyze_hand_built_and_planners() {
        let map = EdgeMap {
            width: 2,
            height: 2,
            edges: vec![true],
            edge_count: 1,
            density: 0.25,
        };
        assert!(map.to_canvas(false).is_none());
        let map = EdgeMap {
            width: 2,
            height: 1,
            edges: vec![true, false],
            edge_count: 1,
            density: 0.5,
        };
        assert_eq!(
            map.to_canvas(false).unwrap().pixels,
            vec![0xff00_0000, 0xffff_ffff]
        );
        // Fill DPI is uniform (visible pixels only).
        let plan = plan_print(1000, 1000, PaperSize::A4, false, 10.0, PrintFit::Fill).unwrap();
        assert!((plan.effective_dpi.0 - plan.effective_dpi.1).abs() < 0.01);
        // Poster beyond the sheet cap is refused, not clamped.
        assert!(plan_poster(1000, 1000, PaperSize::A5, 10.0, 100_000.0, 10.0).is_none());
        // Batch ops past the cap are an error, not a
        // silent truncation (proof round 10).
        let inputs = vec![BatchInput {
            name: "a.png".into(),
            width: 10,
            height: 10,
        }];
        let ops: Vec<BatchOp> = (0..10_000)
            .map(|_| BatchOp::Convert {
                format: "png".into(),
            })
            .collect();
        assert_eq!(plan_batch(&inputs, &ops, "{name}").failed, 1);
    }

    #[test]
    fn codecs_trailing_and_contradictions() {
        // PPM/PGM composite over white.
        let c = canvas(2, 1, vec![CLEAR_RED, 0x80ff_0000]);
        let ppm = decode_netpbm(&encode_ppm(&c).unwrap()).unwrap();
        assert_eq!(ppm.pixels, vec![0xffff_ffff, 0xffff_7f7f]);
        let pgm = decode_netpbm(&encode_pgm(&c).unwrap()).unwrap();
        assert_eq!(pgm.pixels[0], 0xffff_ffff);
        // Netpbm trailing junk / glued magic refused.
        assert!(decode_netpbm(b"P6\n1 1\n255\n\x01\x02\x03junk").is_err());
        assert!(decode_netpbm(b"P3\n1 1\n255\n1 2 3 4\n").is_err());
        assert!(decode_netpbm(b"P61 1\n255\n\x01\x02\x03").is_err());
        assert!(decode_netpbm(b"P3\n1 1\n255\n1 2 3 # ok\n").is_ok());
        // QOI 3-channel stream with an RGBA op refused.
        // Alpha-0 RGB canonicalises on encode/decode
        // (proof round 14, superseding lossless alpha-0 RGB).
        let c = canvas(1, 1, vec![CLEAR_RED]);
        assert_eq!(
            decode_qoi(&encode_qoi(&c).unwrap()).unwrap().pixels,
            vec![0]
        );
        let mut qoi = b"qoif".to_vec();
        qoi.extend_from_slice(&1u32.to_be_bytes());
        qoi.extend_from_slice(&1u32.to_be_bytes());
        qoi.extend_from_slice(&[3, 0, 0xff, 255, 0, 0, 0]);
        qoi.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(decode_qoi(&qoi).is_err());
        // TGA: 26 junk trailing bytes are not a footer;
        // descriptor alpha bits must match bpp.
        let c = Canvas::new(2, 2, 0xffff_0000);
        let mut tga = encode_tga(&c).unwrap();
        let mut junk = tga.clone();
        junk.extend_from_slice(&[7u8; 26]);
        assert!(decode_tga(&junk).is_err());
        let mut footer = tga.clone();
        footer.extend_from_slice(&[0u8; 8]);
        footer.extend_from_slice(b"TRUEVISION-XFILE.\0");
        assert!(decode_tga(&footer).is_ok());
        tga[17] = 0x28; // claims 8 alpha bits at 24bpp
        assert!(decode_tga(&tga).is_err());
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        // CRC is reported, not fatal, so zero CRCs are fine here.
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out
    }

    fn ihdr(w: u32, h: u32, depth: u8, colour: u8) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&w.to_be_bytes());
        d.extend_from_slice(&h.to_be_bytes());
        d.extend_from_slice(&[depth, colour, 0, 0, 0]);
        png_chunk(b"IHDR", &d)
    }

    #[test]
    fn png_metadata_validates_what_it_reports() {
        let sig = b"\x89PNG\r\n\x1a\n".to_vec();
        // IHDR must be first, dimensions nonzero, depth/type legal.
        let mut png = sig.clone();
        png.extend(png_chunk(b"tEXt", b"K\0V"));
        png.extend(ihdr(1, 1, 8, 6));
        png.extend(png_chunk(b"IEND", &[]));
        assert!(parse_png_metadata(&png).is_err());
        let mut png = sig.clone();
        png.extend(ihdr(0, 1, 8, 6));
        png.extend(png_chunk(b"IEND", &[]));
        assert!(parse_png_metadata(&png).is_err());
        let mut png = sig.clone();
        png.extend(ihdr(1, 1, 4, 6)); // depth 4 illegal for RGBA
        png.extend(png_chunk(b"IEND", &[]));
        assert!(parse_png_metadata(&png).is_err());
        // Duplicate singleton, bad sRGB intent, trailing junk.
        let mut png = sig.clone();
        png.extend(ihdr(1, 1, 8, 6));
        png.extend(png_chunk(b"gAMA", &45455u32.to_be_bytes()));
        png.extend(png_chunk(b"gAMA", &45455u32.to_be_bytes()));
        png.extend(png_chunk(b"IEND", &[]));
        assert!(parse_png_metadata(&png).is_err());
        let mut png = sig.clone();
        png.extend(ihdr(1, 1, 8, 6));
        png.extend(png_chunk(b"sRGB", &[9]));
        png.extend(png_chunk(b"IEND", &[]));
        assert!(parse_png_metadata(&png).is_err());
        let mut png = sig;
        png.extend(ihdr(1, 1, 8, 6));
        png.extend(png_chunk(b"IEND", &[]));
        png.push(0);
        assert!(parse_png_metadata(&png).is_err());
    }

    #[test]
    fn svg_script_groups_hidden_and_opacity_percent() {
        let doc = parse_svg(
            r##"<svg viewBox="0 0 10 10"><script><rect width="5" height="5"/></script>
               <style><rect width="5" height="5"/></style>
               <g transform="rotate(45)"><rect width="5" height="5"/></g>
               <rect width="5" height="5" display="none"/>
               <rect width="5" height="5" fill="#ff0000" fill-opacity="50%"/></svg>"##,
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
        assert_eq!(doc.shapes[0].fill.map(|c| c >> 24), Some(128));
        // Explicit 100x100 viewBox is not overridden by width/height.
        let doc = parse_svg(
            r#"<svg viewBox="0 0 100 100" width="50" height="50"><rect width="5" height="5"/></svg>"#,
        )
        .unwrap();
        assert_eq!(doc.view_box, (0.0, 0.0, 100.0, 100.0));
        // Opacity 0 paint canonicalises; export says none.
        let doc = parse_svg(
            r##"<svg viewBox="0 0 10 10"><rect width="5" height="5" fill="#ff0000" opacity="0"/></svg>"##,
        )
        .unwrap();
        assert_eq!(doc.shapes[0].fill, Some(0));
        assert!(export_svg(&doc).contains("fill=\"none\""));
        // Long attribute values with multi-byte chars do not panic.
        let filler = "é".repeat(6000);
        let svg = format!(
            r#"<svg viewBox="0 0 10 10"><rect width="5" height="5" data-x="{filler}"/></svg>"#
        );
        assert!(parse_svg(&svg).is_ok());
        // Hand-built document over the point cap is refused.
        let shape = SvgShape {
            contours: vec![vec![(0.0, 0.0); 70_000]],
            closed: true,
            fill: Some(0xffff_0000),
            stroke: None,
            stroke_width: 1.0,
        };
        let doc = SvgDocument {
            view_box: (0.0, 0.0, 10.0, 10.0),
            shapes: vec![shape],
            skipped_elements: 0,
            title: None,
        };
        assert!(rasterize_svg(&doc, 10, 10, 0xffff_ffff).is_err());
        // Non-finite export geometry sanitises to parseable text.
        let doc = SvgDocument {
            view_box: (f32::NAN, 0.0, f32::INFINITY, 10.0),
            shapes: vec![SvgShape {
                contours: vec![vec![(0.0, 0.0), (f32::NAN, 1.0)]],
                closed: false,
                fill: Some(CLEAR_RED),
                stroke: None,
                stroke_width: f32::INFINITY,
            }],
            skipped_elements: 0,
            title: None,
        };
        let text = export_svg(&doc);
        assert!(!text.contains("NaN") && !text.contains("inf"));
        assert!(parse_svg(&text).is_ok());
    }

    #[test]
    fn palette_lut_tone_alpha_and_domain() {
        // Palette swatches are opaque; transparent red is not red.
        let p = Palette::new("x", vec![CLEAR_RED, 0x80ff_0000]);
        assert_eq!(p.colors[0], 0xff00_0000);
        assert!(p.to_gpl().contains("  0   0   0"));
        assert_eq!(p.nearest(CLEAR_RED), Some(0xff00_0000));
        // GPL: BOM ok, duplicate/invalid headers refused.
        assert!(Palette::from_gpl("\u{feff}GIMP Palette\nName: a\n255 0 0\n").is_ok());
        assert!(Palette::from_gpl("GIMP Palette\nName: a\nName: b\n255 0 0\n").is_err());
        assert!(Palette::from_gpl("GIMP Palette\nColumns: many\n255 0 0\n").is_err());
        // LUT alpha-0 canonicalises.
        let lut = Lut3d::identity(2);
        assert_eq!(lut.apply_pixel(CLEAR_RED, 1.0, LutMethod::Trilinear), 0);
        // Domain-aware blend/report/compose.
        let text = "LUT_3D_SIZE 2\nDOMAIN_MIN 0 0 0\nDOMAIN_MAX 2 2 2\n\
                    0 0 0\n2 0 0\n0 2 0\n2 2 0\n0 0 2\n2 0 2\n0 2 2\n2 2 2\n";
        let lut = parse_cube(text).unwrap();
        assert!(lut.report().is_identity, "identity over its domain");
        let zero = lut.blended(0.0);
        assert!(zero.report().is_identity);
        let composed = lut.compose(&lut, 2);
        let out = composed.sample([1.0, 0.5, 0.25], LutMethod::Trilinear);
        assert!(
            (out[0] - 1.0).abs() < 1e-6 && (out[1] - 0.5).abs() < 1e-6,
            "{out:?}"
        );
        // Cube strictness.
        assert!(parse_cube(&format!("LUT_1D_SIZE 2\n{text}")).is_err());
        assert!(parse_cube(&text.replace("DOMAIN_MAX 2 2 2", "DOMAIN_MAX 2 2 2 2")).is_err());
        // Tone: hostile points refuse the whole curve
        // (proof21); they are not dropped to reveal another.
        let mut pts = vec![(f32::NAN, f32::NAN); 64];
        pts.extend([(0.0, 0.0), (1.0, 0.5)]);
        let curve = ToneCurve::new(&pts);
        assert!(curve.points().is_empty() && curve.eval(1.0).is_nan());
        let mut c = canvas(1, 1, vec![CLEAR_RED]);
        let invert: [[u8; 256]; 3] =
            std::array::from_fn(|_| std::array::from_fn(|i| 255 - i as u8));
        assert_eq!(apply_channel_luts(&mut c, &invert), Some(1));
        assert_eq!(c.pixels[0], 0);
        let mut bad = Canvas {
            width: 0,
            height: 0,
            pixels: vec![0xff00_0000],
        };
        assert!(apply_channel_luts(&mut bad, &invert).is_none());
        assert_eq!(bad.pixels[0], 0xff00_0000, "unmutated");
        let mut c = canvas(1, 1, vec![0xff40_4040]);
        assert!(apply_gains(&mut c, [f32::INFINITY, 1.0, 1.0]).is_none());
        assert_eq!(c.pixels[0], 0xff40_4040, "inf gain refuses");
        // Huge finite HDR maps near white; inf refuses.
        let mapped = tone_map_rgb([3.0e38, 1.0e30, 0.5], ToneMapOperator::Reinhard(8.0));
        assert!(mapped
            .iter()
            .all(|v| v.is_finite() && (0.0..=1.0).contains(v)));
        assert!(mapped[0] > 0.99 && mapped[1] > 0.99);
        assert!(
            tone_map_rgb([f32::INFINITY, 0.5, 0.5], ToneMapOperator::Reinhard(8.0))
                .iter()
                .all(|v| v.is_nan())
        );
    }

    #[test]
    fn cmyk_quantize_atlas_alpha_and_overlap() {
        // Transparent red lays down no ink.
        assert_eq!(rgb_to_cmyk(CLEAR_RED, 1.0).total(), 0.0);
        assert_eq!(rgb_to_cmyk(0xffff_0000, f32::NEG_INFINITY).k, 0.0);
        let limited = limit_total_ink(
            Cmyk {
                c: 1.0,
                m: 1.0,
                y: 1.0,
                k: 1.0,
            },
            f32::NEG_INFINITY,
        );
        assert_eq!(limited.total(), 0.0);
        let sep = separate(&Canvas::new(2, 2, CLEAR_RED), 1.0, 4.0).unwrap();
        assert_eq!(sep.coverage.mean_total, 0.0);
        // Halftone: transparent plate = paper; huge angle reduces.
        let plate = Canvas::new(8, 8, CLEAR_WHITE);
        let out = halftone_plate(&plate, 4, 45.0, HalftoneMethod::ClusteredDot).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xffff_ffff));
        let full = Canvas::new(8, 8, 0xffff_ffff);
        let out = halftone_plate(&full, 4, 1.0e38, HalftoneMethod::ClusteredDot).unwrap();
        assert!(out.pixels.iter().any(|&p| p == 0xff00_0000));
        // Quantize: transparent indexes by display colour,
        // palette alpha canonicalises, octree entries unique.
        let c = canvas(1, 1, vec![CLEAR_RED]);
        let (indices, _, _) = index_map(&c, &[0xffff_0000, 0xffff_ffff]).unwrap();
        assert_eq!(indices[0], 1);
        assert_eq!(merge_close_colors(&[CLEAR_RED, 0xffff_ffff], 0.0).len(), 1);
        let sorted = sort_palette(&[CLEAR_RED], PaletteSort::Value);
        assert_eq!(sorted[0], 0xffff_ffff);
        let mut grad = Canvas::new(64, 64, 0xff00_0000);
        for (i, px) in grad.pixels.iter_mut().enumerate() {
            let v = (i % 256) as u32;
            *px = 0xff00_0000 | (v << 16) | (v << 8) | v;
        }
        let oct = octree_palette(&grad, 16).unwrap();
        let mut dedup = oct.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(oct.len(), dedup.len());
        // Atlas: overlaps and name injection refused/sanitised.
        let manifest = "# crabby-atlas 1 10x10 padding=0\na 0 0 5 5\nb 2 2 5 5\n";
        assert!(parse_manifest(manifest).is_err());
        let plan = AtlasPlan {
            width: 10,
            height: 10,
            padding: 0,
            placements: vec![PlacedSprite {
                name: "evil\ninjected 0 0 1 1".into(),
                x: 0,
                y: 0,
                width: 5,
                height: 5,
            }],
        };
        // Unsanitised name: empty refusal, no injection.
        let text = manifest_text(&plan);
        assert!(text.is_empty());
        let sprites = vec![(
            "evil_injected_0_0_1_1".to_string(),
            Canvas::new(5, 5, 0xffff_0000),
        )];
        let overlap_plan = AtlasPlan {
            placements: vec![
                PlacedSprite {
                    name: "a".into(),
                    x: 0,
                    y: 0,
                    width: 5,
                    height: 5,
                },
                PlacedSprite {
                    name: "b".into(),
                    x: 2,
                    y: 2,
                    width: 5,
                    height: 5,
                },
            ],
            ..plan.clone()
        };
        assert!(render_atlas(&sprites, &overlap_plan, 0).is_none());
    }

    #[test]
    fn metadata_inspectors_validate() {
        // ICC declared size must match; tag data after table.
        let mut icc = vec![0u8; 132 + 12 + 16];
        let size = icc.len() as u32;
        icc[0..4].copy_from_slice(&size.to_be_bytes());
        // Proof round 11 (chief-call): header signatures
        // must be printable, so the fixture carries real
        // class/space/PCS signatures like a real profile.
        icc[8..12].copy_from_slice(&0x0430_0000u32.to_be_bytes()); // v4.3 (proof24)
        icc[12..16].copy_from_slice(b"mntr");
        icc[16..20].copy_from_slice(b"RGB ");
        icc[20..24].copy_from_slice(b"XYZ ");
        icc[36..40].copy_from_slice(b"acsp");
        icc[128..132].copy_from_slice(&1u32.to_be_bytes());
        icc[132..136].copy_from_slice(b"desc");
        icc[136..140].copy_from_slice(&144u32.to_be_bytes());
        icc[140..144].copy_from_slice(&16u32.to_be_bytes());
        assert!(parse_icc(&icc).is_ok());
        let mut bad = icc.clone();
        bad[0..4].copy_from_slice(&9999u32.to_be_bytes());
        assert!(parse_icc(&bad).is_err());
        let mut bad = icc.clone();
        bad[136..140].copy_from_slice(&10u32.to_be_bytes());
        assert!(parse_icc(&bad).is_err());
        // JPEG trailing after EOI refused.
        assert!(list_jpeg_segments(&[0xff, 0xd8, 0xff, 0xd9]).is_ok());
        assert!(list_jpeg_segments(&[0xff, 0xd8, 0xff, 0xd9, 0x00]).is_err());
        // EXIF: duplicate known tag / wrong type / bad next-IFD.
        let make_exif = |entries: &[(u16, u16, u32, [u8; 4])], next: u32| -> Vec<u8> {
            let mut b = b"II".to_vec();
            b.extend_from_slice(&42u16.to_le_bytes());
            b.extend_from_slice(&8u32.to_le_bytes());
            b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            for (tag, ty, count, value) in entries {
                b.extend_from_slice(&tag.to_le_bytes());
                b.extend_from_slice(&ty.to_le_bytes());
                b.extend_from_slice(&count.to_le_bytes());
                b.extend_from_slice(value);
            }
            b.extend_from_slice(&next.to_le_bytes());
            b
        };
        let orient = (0x0112u16, 3u16, 1u32, [1, 0, 0, 0]);
        assert_eq!(
            parse_exif_tiff(&make_exif(&[orient], 0))
                .unwrap()
                .orientation,
            Some(1)
        );
        assert!(parse_exif_tiff(&make_exif(&[orient, orient], 0)).is_err());
        let wrong_type = (0x0112u16, 2u16, 1u32, [1, 0, 0, 0]);
        assert!(parse_exif_tiff(&make_exif(&[wrong_type], 0)).is_err());
        assert!(
            parse_exif_tiff(&make_exif(&[orient], 8)).is_err(),
            "next-IFD cycle"
        );
        let bad_orient = (0x0112u16, 3u16, 1u32, [9, 0, 0, 0]);
        assert_eq!(
            parse_exif_tiff(&make_exif(&[bad_orient], 0))
                .unwrap()
                .orientation,
            None
        );
        // Gamut mask refuses oversized hand-built canvas.
        let wide = Canvas {
            width: 10_000,
            height: 1,
            pixels: vec![0xffff_ffff; 10_000],
        };
        assert!(gamut_warning_mask(&wide, 3.0).is_none());
    }

    #[test]
    fn seeded_hostile_corpus_never_panics() {
        // Deterministic pseudo-random bytes through every
        // byte parser; truncated/mutated valid files too.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let valid_qoi = encode_qoi(&Canvas::new(4, 4, 0xff10_2030)).unwrap();
        let valid_tga = encode_tga(&Canvas::new(4, 4, 0xff10_2030)).unwrap();
        for round in 0..2000 {
            let len = (next() % 300) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = decode_qoi(&bytes);
            let _ = decode_tga(&bytes);
            let _ = decode_netpbm(&bytes);
            let _ = parse_png_metadata(&bytes);
            let _ = parse_icc(&bytes);
            let _ = parse_exif_tiff(&bytes);
            let _ = list_jpeg_segments(&bytes);
            let text = String::from_utf8_lossy(&bytes);
            let _ = parse_svg(&text);
            let _ = parse_cube(&text);
            let _ = Palette::from_gpl(&text);
            let _ = parse_manifest(&text);
            // Mutations of valid files.
            for valid in [&valid_qoi, &valid_tga] {
                let mut mutated = valid.clone();
                let at = (next() as usize) % mutated.len();
                mutated[at] = next() as u8;
                let _ = decode_qoi(&mutated);
                let _ = decode_tga(&mutated);
                let cut = (next() as usize) % mutated.len();
                let _ = decode_qoi(&mutated[..cut]);
                let _ = decode_tga(&mutated[..cut]);
            }
            let _ = round;
        }
    }
}
