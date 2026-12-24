//! Proof round 3: hostile-input / false-ready depth over
//! surfaces earlier rounds did not cover — frequency,
//! selection masks, multi-frame fusion, triangulation,
//! Poisson cloning/matting, and the brush preset parser.
//!
//! Invariants pinned here:
//! - no panics on hand-built pub-field structs or extreme
//!   (but finite) coordinates;
//! - alpha-0 stored RGB never influences a visible result
//!   (the round-2 rule, extended to these modules);
//! - non-finite values are refused, not silently turned
//!   into a plausible-looking success.

#[cfg(test)]
mod tests {
    use crate::brush_engine::{plan_stroke, BrushPreset};
    use crate::canvas::Canvas;
    use crate::frequency::{fft_1d, spectrum_canvas, spectrum_of_field, Spectrum};
    use crate::fusion::{mean_stack, median_stack, render_hdr, stack_report, HdrImage};
    use crate::poisson::{composite_matte, membrane_fill, seamless_clone, PoissonMode};
    use crate::selection_mask::SelectionMask;
    use crate::triangulate::{sample_barycentric, voronoi_cells, Triangle, Triangulation};

    fn canvas(w: u32, h: u32, pixels: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, pixels).expect("test canvas")
    }

    // --- frequency -------------------------------------------------

    #[test]
    fn fft_single_point_and_non_finite() {
        // n = 1 is a power of two: identity, not a shift panic.
        let mut one = [(3.0, -2.0)];
        assert!(fft_1d(&mut one, false));
        assert_eq!(one, [(3.0, -2.0)]);
        assert!(fft_1d(&mut one, true));
        assert_eq!(one, [(3.0, -2.0)]);
        // A 1x1 field spectrum must work end to end.
        let spec = spectrum_of_field(&[0.5], 1, 1).expect("1x1 spectrum");
        assert_eq!(spec.inverse_field().expect("inverse"), vec![0.5]);
        // Non-finite samples are refused untouched, not smeared.
        let mut bad = [(1.0, 0.0), (f64::NAN, 0.0)];
        assert!(!fft_1d(&mut bad, false));
        assert_eq!(bad[0], (1.0, 0.0));
        assert!(bad[1].0.is_nan());
    }

    #[test]
    fn hand_built_spectrum_never_panics_or_fakes() {
        // Bins shorter than width*height: magnitude/phase are 0.
        let short = Spectrum {
            width: 4,
            height: 4,
            source_width: 4,
            source_height: 4,
            bins: vec![],
        };
        assert_eq!(short.magnitude(0, 0), 0.0);
        assert_eq!(short.magnitude(3, 3), 0.0);
        assert_eq!(short.phase(3, 3), 0.0);
        assert!(spectrum_canvas(&short).is_none());
        // Infinite/NaN bins are refused, not rendered as black
        // (inf/inf) or silently dropped.
        for bin in [(f64::INFINITY, 0.0), (f64::NAN, 0.0)] {
            let spec = Spectrum {
                width: 2,
                height: 2,
                source_width: 2,
                source_height: 2,
                bins: vec![bin, (0.0, 0.0), (0.0, 0.0), (0.0, 0.0)],
            };
            assert!(spectrum_canvas(&spec).is_none(), "bin {bin:?}");
            assert!(spec.inverse_field().is_none(), "bin {bin:?}");
        }
    }

    // --- selection mask ---------------------------------------------

    #[test]
    fn polygon_extreme_coordinates_do_not_panic() {
        // Crossings far outside i32 range used to overflow
        // `as i32 + 1` / `- 1` in the scanline fill.
        let huge =
            SelectionMask::polygon(8, 8, &[(1.0e30, -1.0e30), (1.0e30, 1.0e30), (-1.0e30, 0.0)]);
        // The triangle covers the whole canvas.
        assert_eq!(huge.selected_count(), 64);
        let away = SelectionMask::polygon(
            8,
            8,
            &[(1.0e30, 1.0e30), (2.0e30, 1.0e30), (1.0e30, 2.0e30)],
        );
        assert_eq!(away.selected_count(), 0);
        // Both scanline crossings beyond i32::MAX while the
        // bounding box still overlaps the canvas rows.
        let shifted = SelectionMask::polygon(8, 8, &[(3.0e9, 0.0), (4.0e9, 10.0), (-3.0e9, 100.0)]);
        assert_eq!(shifted.selected_count(), 0);
        let shifted_neg =
            SelectionMask::polygon(8, 8, &[(-3.0e9, 0.0), (-4.0e9, 10.0), (3.0e9, 100.0)]);
        assert_eq!(shifted_neg.selected_count(), 0);
    }

    #[test]
    fn selection_ignores_transparent_rgb_and_junk_coverage() {
        // Visually identical transparent pixels select together
        // regardless of stored RGB, contiguous or not.
        let c = canvas(3, 1, vec![0x00ff_0000, 0x0000_ff00, 0x0000_00ff]);
        for contiguous in [true, false] {
            let m = SelectionMask::from_color(&c, 0, 0, 0, contiguous);
            assert_eq!(m.selected_count(), 3, "contiguous={contiguous}");
        }
        // replace_color_global matches canonical transparent and
        // never writes stored-RGB residue for a transparent
        // replacement.
        let mut c2 = canvas(2, 1, vec![0x00ff_0000, 0xff00_0000]);
        assert_eq!(c2.replace_color_global(0x0000_ff00, 0x0012_3456, 0), 1);
        assert_eq!(c2.pixels, vec![0, 0xff00_0000]);
        // Hand-built mask with coverage past width*height:
        // counts/area/emptiness describe the mask rectangle,
        // not the junk tail.
        let junk = SelectionMask {
            width: 1,
            height: 1,
            coverage: vec![0, 255, 255, 255],
        };
        assert_eq!(junk.selected_count(), 0);
        assert_eq!(junk.effective_area(), 0.0);
        assert!(junk.is_empty());
        assert!(junk.bounds().is_none());
    }

    // --- fusion ------------------------------------------------------

    #[test]
    fn fusion_stacks_ignore_transparent_rgb() {
        let opaque = canvas(2, 1, vec![0xff10_2030, 0xff40_5060]);
        let ghost = canvas(2, 1, vec![0x00ff_ffff, 0x00ff_ffff]);
        let clear = canvas(2, 1, vec![0, 0]);
        // A transparent frame contributes black, whatever RGB
        // it stores; results equal the canonical-clear stack.
        assert_eq!(
            mean_stack(&[opaque.clone(), ghost.clone()])
                .expect("mean")
                .pixels,
            mean_stack(&[opaque.clone(), clear.clone()])
                .expect("mean")
                .pixels
        );
        assert_eq!(
            median_stack(&[opaque.clone(), ghost.clone(), opaque.clone()])
                .expect("median")
                .pixels,
            median_stack(&[opaque.clone(), clear.clone(), opaque.clone()])
                .expect("median")
                .pixels
        );
        assert_eq!(
            stack_report(&[opaque.clone(), ghost]).expect("report"),
            stack_report(&[opaque, clear]).expect("report")
        );
        // Output alpha-0 pixels are canonical transparent.
        let t = canvas(1, 1, vec![0x00ff_0000]);
        let out = mean_stack(&[t.clone(), t]).expect("mean");
        assert_eq!(out.pixels, vec![0]);
    }

    #[test]
    fn hdr_non_finite_radiance_refused() {
        for v in [f32::INFINITY, f32::NAN, -1.0] {
            let hdr = HdrImage {
                width: 1,
                height: 1,
                radiance: vec![v, 0.5, 0.5],
            };
            assert!(render_hdr(&hdr, 0.18).is_none(), "radiance {v}");
            assert!(hdr.log_average_luminance().is_nan());
        }
        let ok = HdrImage {
            width: 1,
            height: 1,
            radiance: vec![0.5, 0.5, 0.5],
        };
        assert!(render_hdr(&ok, 0.18).is_some());
    }

    // --- triangulate -------------------------------------------------

    #[test]
    fn hand_built_triangulation_never_panics() {
        let tri = Triangulation {
            points: vec![(0.0, 0.0), (10.0, 0.0), (0.0, 10.0)],
            triangles: vec![
                Triangle { a: 0, b: 1, c: 2 },
                Triangle { a: 0, b: 1, c: 99 },
                Triangle { a: 7, b: 7, c: 7 },
            ],
        };
        // Only the valid triangle counts.
        assert_eq!(tri.edges(), vec![(0, 1), (0, 2), (1, 2)]);
        assert_eq!(tri.hull_edges(), vec![(0, 1), (0, 2), (1, 2)]);
        assert_eq!(tri.neighbours(0), vec![1, 2]);
        assert!(tri.neighbours(99).is_empty());
        assert!((tri.total_area() - 50.0).abs() < 1e-4);
        assert!(tri.min_angle_degrees().is_some());
        let cells = voronoi_cells(&tri, (0.0, 0.0, 10.0, 10.0));
        assert_eq!(cells.len(), 3);
        let total: f32 = cells.iter().map(|c| c.area).sum();
        assert!((total - 100.0).abs() < 1.0, "voronoi area {total}");
        assert_eq!(
            sample_barycentric(&tri, &[1.0, 2.0, 3.0], (1.0, 1.0)).map(|v| (v * 10.0).round()),
            Some(13.0)
        );
        // Non-finite values are refused, not returned as NaN.
        assert_eq!(
            sample_barycentric(&tri, &[f32::NAN, 2.0, 3.0], (1.0, 1.0)),
            None
        );
        // Non-finite hand-built points do not poison voronoi.
        let bad = Triangulation {
            points: vec![(f32::NAN, 0.0), (10.0, 0.0)],
            triangles: vec![],
        };
        let cells = voronoi_cells(&bad, (0.0, 0.0, 10.0, 10.0));
        assert!(cells.iter().all(|c| c.area.is_finite()));
        // Gradient mesh: a transparent vertex's stored RGB
        // does not bleed into interpolated pixels.
        let pts = [(0.0, 0.0), (9.0, 0.0), (0.0, 9.0)];
        let mut a = canvas(10, 10, vec![0xff00_0000; 100]);
        let mut b = a.clone();
        crate::triangulate::render_gradient_mesh(
            &mut a,
            &pts,
            &[0x00ff_0000, 0xff00_0000, 0xff00_0000],
        )
        .expect("mesh");
        crate::triangulate::render_gradient_mesh(&mut b, &pts, &[0, 0xff00_0000, 0xff00_0000])
            .expect("mesh");
        assert_eq!(a.pixels, b.pixels);
    }

    // --- poisson ------------------------------------------------------

    #[test]
    fn poisson_ignores_transparent_rgb() {
        // Membrane fill from transparent neighbours fills with
        // canonical black, not their stored RGB.
        let mut ghost = canvas(3, 3, vec![0x00ff_0000; 9]);
        let mut clear = canvas(3, 3, vec![0; 9]);
        let mut mask = vec![false; 9];
        mask[4] = true;
        membrane_fill(&mut ghost, &mask, 100).expect("fill");
        membrane_fill(&mut clear, &mask, 100).expect("fill");
        assert_eq!(ghost.pixels[4], clear.pixels[4]);
        // Seamless clone: transparent source gradients are flat.
        let mut dst_a = canvas(4, 4, vec![0xff20_2020; 16]);
        let mut dst_b = dst_a.clone();
        let src_ghost = canvas(4, 4, vec![0x00ff_ffff; 16]);
        let src_clear = canvas(4, 4, vec![0; 16]);
        let mut m = vec![false; 16];
        m[5] = true;
        m[6] = true;
        m[9] = true;
        m[10] = true;
        seamless_clone(
            &mut dst_a,
            &src_ghost,
            &m,
            PoissonMode::ImportGradients,
            200,
        )
        .expect("clone");
        seamless_clone(
            &mut dst_b,
            &src_clear,
            &m,
            PoissonMode::ImportGradients,
            200,
        )
        .expect("clone");
        assert_eq!(dst_a.pixels, dst_b.pixels);
        // Composite: transparent background/spill colours are
        // canonical black, whatever RGB they store.
        let fg = canvas(1, 1, vec![0xffff_ffff]);
        let a = composite_matte(&fg, &[0.0], 0x00ff_0000, 0x0000_ff00).expect("composite");
        let b = composite_matte(&fg, &[0.0], 0, 0).expect("composite");
        assert_eq!(a.pixels, b.pixels);
    }

    // --- brush preset -------------------------------------------------

    #[test]
    fn brush_preset_parser_and_plan_honesty() {
        // Non-finite numbers are errors, not silent defaults.
        for text in ["radius=NaN\n", "opacity=inf\n", "scatter=-inf\n"] {
            assert!(BrushPreset::from_text(text).is_err(), "{text:?}");
        }
        // A name containing '#' is not a valid preset:
        // to_text refuses (empty) instead of emitting a
        // sanitised name (proof21). The sanitized form
        // round-trips.
        let p = BrushPreset {
            name: "A#B".into(),
            ..BrushPreset::default()
        };
        assert!(p.to_text().is_empty());
        let clean = p.clone().sanitized();
        let parsed = BrushPreset::from_text(&clean.to_text()).expect("round trip");
        assert_eq!(parsed.name, clean.name);
        // Extreme finite path segment refuses whole: no
        // stamp flood, no truncated plan (proof21).
        let stamps = plan_stroke(
            &BrushPreset::default(),
            &[(-3.0e38, 0.0), (3.0e38, 0.0)],
            0xffff_0000,
        );
        assert!(stamps.is_empty());
    }

    #[test]
    fn seeded_hostile_corpus_never_panics() {
        // Deterministic LCG corpus over the round-3 surfaces.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..200 {
            let w = (next() % 8 + 1) as u32;
            let h = (next() % 8 + 1) as u32;
            let px: Vec<u32> = (0..w * h).map(|_| next()).collect();
            let c = canvas(w, h, px);
            let _ = mean_stack(&[c.clone(), c.clone()]);
            let mut m = c.clone();
            let mask: Vec<bool> = (0..w * h).map(|_| next() % 2 == 0).collect();
            let _ = membrane_fill(&mut m, &mask, next() as usize);
            let pts: Vec<(f32, f32)> = (0..next() % 12)
                .map(|_| {
                    (
                        (next() % 2000) as f32 - 1000.0,
                        (next() % 2000) as f32 - 1000.0,
                    )
                })
                .collect();
            let _ = SelectionMask::polygon(w, h, &pts);
            let _ = plan_stroke(&BrushPreset::default(), &pts, next());
        }
    }
}
