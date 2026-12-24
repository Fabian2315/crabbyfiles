//! Proof round 23: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-22):
//! - filters/restore/segment clamp-or-default parameter
//!   surfaces: kernel factories, bilateral/Kuwahara/
//!   diffusion/unsharp/high-pass, PSF factories,
//!   Richardson-Lucy/Wiener/NLM/TV/adaptive-median and
//!   adaptive threshold reported success for parameters
//!   outside their documented ranges by clamping or
//!   substituting a default;
//! - poisson iteration counts and composite-matte alpha
//!   values clamping/defaulting into a reported solve;
//! - CMYK `separate`/`halftone_*` (the `Option` surfaces)
//!   clamping GCR/ink-limit/cell and defaulting a
//!   non-finite screen angle;
//! - `imaging::scaled_with` clamping destination size
//!   where `Canvas::scaled` refuses, `tile_preview`
//!   clamping tile counts, and triangulate IDW/nearest
//!   clamping power and silently dropping invalid samples.
//! A parameter outside its documented range is refused
//! (unmutated / `None` / empty kernel), never clamped,
//! defaulted, truncated or repaired into a different
//! request that reports success. Periodic angles keep
//! reducing modulo 360 (proof round 2); only non-finite
//! angles refuse.

#[cfg(test)]
mod tests {
    use crate::canvas::{Canvas, MAX_CANVAS_DIM};
    use crate::cmyk::{
        halftone_plate, halftone_preview, separate, HalftoneMethod, MAX_HALFTONE_CELL,
    };
    use crate::filters::{
        anisotropic_diffusion, bilateral, box_kernel, convolve, gaussian_kernel_1d, high_pass,
        kuwahara, motion_blur_kernel, unsharp_mask, EdgeMode, MAX_DIFFUSION_ITERATIONS,
        MAX_FILTER_RADIUS, MAX_KERNEL_SIDE,
    };
    use crate::imaging::{scaled_with, ResampleKernel};
    use crate::poisson::{
        alpha_matte, composite_matte, membrane_fill, seamless_clone, PoissonMode, Trimap,
        MAX_POISSON_ITERATIONS,
    };
    use crate::pro_tools::tile_preview;
    use crate::restore::{
        adaptive_median, non_local_means, richardson_lucy, tv_denoise, wiener_deconvolve, Psf,
        MAX_NLM_PATCH, MAX_NLM_SEARCH, MAX_PSF_SIDE, MAX_RL_ITERATIONS, MAX_TV_ITERATIONS,
    };
    use crate::segment::{adaptive_threshold, AdaptiveMethod, MAX_ADAPTIVE_RADIUS};
    use crate::triangulate::{nearest_point, sample_idw};

    const WHITE: u32 = 0xffff_ffff;
    const BLACK: u32 = 0xff00_0000;
    const GREY: u32 = 0xff80_8080;

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }

    fn half() -> Canvas {
        let mut c = flat(8, 8, BLACK);
        for y in 0..8usize {
            for x in 4..8usize {
                c.pixels[y * 8 + x] = WHITE;
            }
        }
        c
    }

    // --- filters: kernel factories ---

    #[test]
    fn proof23_box_kernel_refuses_over_cap_radius() {
        for radius in [8, 100, u32::MAX] {
            let (kernel, side) = box_kernel(radius);
            assert!(kernel.is_empty() && side == 0, "radius {radius} clamped");
        }
        let (kernel, side) = box_kernel(7);
        assert_eq!((kernel.len(), side), (225, 15));
        let (kernel, side) = box_kernel(0);
        assert_eq!((kernel.len(), side), (1, 1));
    }

    #[test]
    fn proof23_gaussian_kernel_refuses_out_of_range_sigma() {
        for sigma in [
            0.0,
            -1.0,
            0.09,
            8.01,
            100.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            assert!(
                gaussian_kernel_1d(sigma).is_empty(),
                "sigma {sigma} clamped/defaulted"
            );
        }
        assert_eq!(gaussian_kernel_1d(0.1).len(), 3);
        assert_eq!(gaussian_kernel_1d(8.0).len(), 15);
        assert_eq!(gaussian_kernel_1d(1.0).len(), 7);
    }

    #[test]
    fn proof23_motion_kernel_refuses_out_of_range_length_or_angle() {
        for (length, angle) in [
            (0, 0.0),
            (MAX_KERNEL_SIDE as u32 + 1, 0.0),
            (u32::MAX, 0.0),
            (5, f32::NAN),
            (5, f32::INFINITY),
            (5, f32::NEG_INFINITY),
        ] {
            let (kernel, side) = motion_blur_kernel(length, angle);
            assert!(
                kernel.is_empty() && side == 0,
                "length {length} angle {angle} repaired"
            );
        }
        // Periodic angles still reduce (proof round 2).
        assert_eq!(motion_blur_kernel(5, 360.0), motion_blur_kernel(5, 0.0));
        assert_eq!(motion_blur_kernel(15, 45.0).1, 15);
        assert_eq!(motion_blur_kernel(1, 0.0).1, 1);
    }

    #[test]
    fn proof23_convolve_refuses_out_of_range_bias() {
        let c = flat(4, 4, GREY);
        let kernel = [1.0f32];
        for bias in [
            255.01,
            1_000.0,
            -255.01,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            assert!(
                convolve(&c, &kernel, 1, 1, 1.0, bias, EdgeMode::Clamp).is_none(),
                "bias {bias} clamped/defaulted"
            );
        }
        assert!(convolve(&c, &kernel, 1, 1, 1.0, 255.0, EdgeMode::Clamp).is_some());
        assert!(convolve(&c, &kernel, 1, 1, 1.0, -255.0, EdgeMode::Clamp).is_some());
    }

    #[test]
    fn proof23_bilateral_kuwahara_refuse_clamped_params() {
        let c = half();
        for radius in [MAX_FILTER_RADIUS + 1, 100, u32::MAX] {
            assert!(
                bilateral(&c, radius, 3.0, 32.0).is_none(),
                "bilateral radius {radius}"
            );
            assert!(kuwahara(&c, radius).is_none(), "kuwahara radius {radius}");
        }
        for sigma_space in [0.0, -1.0, 0.09, 64.01, f32::NAN, f32::INFINITY] {
            assert!(
                bilateral(&c, 2, sigma_space, 32.0).is_none(),
                "sigma_space {sigma_space} clamped/defaulted"
            );
        }
        for sigma_color in [0.0, 0.99, 512.01, 10_000.0, f32::NAN, f32::INFINITY] {
            assert!(
                bilateral(&c, 2, 3.0, sigma_color).is_none(),
                "sigma_color {sigma_color} clamped/defaulted"
            );
        }
        // Radius 0 stays the identity (proof round 2), and
        // in-range parameters still run.
        assert_eq!(bilateral(&c, 0, 3.0, 32.0).unwrap().pixels, c.pixels);
        assert_eq!(kuwahara(&c, 0).unwrap().pixels, c.pixels);
        assert!(bilateral(&c, MAX_FILTER_RADIUS, 64.0, 512.0).is_some());
        assert!(kuwahara(&c, MAX_FILTER_RADIUS).is_some());
    }

    #[test]
    fn proof23_anisotropic_diffusion_refuses_clamped_params() {
        let c = half();
        for iterations in [MAX_DIFFUSION_ITERATIONS + 1, u32::MAX] {
            assert!(
                anisotropic_diffusion(&c, iterations, 30.0, 0.2).is_none(),
                "iterations {iterations} clamped"
            );
        }
        for kappa in [
            0.0,
            0.99,
            255.01,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            assert!(
                anisotropic_diffusion(&c, 5, kappa, 0.2).is_none(),
                "kappa {kappa} clamped/defaulted"
            );
        }
        for gamma in [0.0, -0.1, 0.009, 0.251, 1.0, f32::NAN, f32::INFINITY] {
            assert!(
                anisotropic_diffusion(&c, 5, 30.0, gamma).is_none(),
                "gamma {gamma} clamped/defaulted"
            );
        }
        assert_eq!(
            anisotropic_diffusion(&c, 0, 30.0, 0.2).unwrap().pixels,
            c.pixels
        );
        assert!(anisotropic_diffusion(&c, MAX_DIFFUSION_ITERATIONS, 255.0, 0.25).is_some());
        assert!(anisotropic_diffusion(&c, 1, 1.0, 0.01).is_some());
    }

    #[test]
    fn proof23_unsharp_high_pass_refuse_clamped_params() {
        let c = half();
        for radius in [0, MAX_FILTER_RADIUS + 1, u32::MAX] {
            assert!(
                unsharp_mask(&c, radius, 1.0, 0.0).is_none(),
                "unsharp radius {radius}"
            );
            assert!(high_pass(&c, radius).is_none(), "high_pass radius {radius}");
        }
        for amount in [-0.01, -1.0, 10.01, 100.0, f32::NAN, f32::INFINITY] {
            assert!(
                unsharp_mask(&c, 2, amount, 0.0).is_none(),
                "amount {amount} clamped/defaulted"
            );
        }
        for threshold in [-0.01, 255.01, 1_000.0, f32::NAN, f32::INFINITY] {
            assert!(
                unsharp_mask(&c, 2, 1.0, threshold).is_none(),
                "threshold {threshold} clamped/defaulted"
            );
        }
        assert!(unsharp_mask(&c, 1, 0.0, 255.0).is_some());
        assert!(unsharp_mask(&c, MAX_FILTER_RADIUS, 10.0, 0.0).is_some());
        assert!(high_pass(&c, MAX_FILTER_RADIUS).is_some());
    }

    // --- restore: PSF factories and solvers ---

    #[test]
    fn proof23_psf_factories_refuse_clamped_params() {
        for sigma in [0.01, 0.09, 16.01, 100.0] {
            assert!(
                Psf::gaussian(sigma).is_none(),
                "gaussian sigma {sigma} clamped"
            );
        }
        assert!(Psf::gaussian(0.1).is_some());
        assert!(Psf::gaussian(16.0).is_some());
        for length in [MAX_PSF_SIDE as f32 + 0.01, 1_000.0] {
            assert!(
                Psf::motion(length, 0.0).is_none(),
                "motion length {length} clamped"
            );
        }
        for angle in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(Psf::motion(9.0, angle).is_none(), "motion angle {angle}");
        }
        assert!(Psf::motion(MAX_PSF_SIDE as f32, 720.0).is_some());
        for radius in [(MAX_PSF_SIDE / 2) as f32 + 0.01, 100.0] {
            assert!(Psf::disk(radius).is_none(), "disk radius {radius} clamped");
        }
        assert!(Psf::disk(0.5).is_some());
        assert!(Psf::disk((MAX_PSF_SIDE / 2) as f32).is_some());
        for scale in [0.01, 0.19, 8.01, 100.0] {
            assert!(Psf::airy(scale).is_none(), "airy scale {scale} clamped");
        }
        assert!(Psf::airy(0.2).is_some());
        assert!(Psf::airy(8.0).is_some());
    }

    #[test]
    fn proof23_richardson_lucy_refuses_clamped_iterations() {
        let c = half();
        let psf = Psf::box_psf(3).unwrap();
        for iterations in [0, MAX_RL_ITERATIONS + 1, u32::MAX] {
            assert!(
                richardson_lucy(&c, &psf, iterations).is_none(),
                "iterations {iterations} clamped"
            );
        }
        assert!(richardson_lucy(&c, &psf, 1).is_some());
        assert!(richardson_lucy(&c, &psf, MAX_RL_ITERATIONS).is_some());
    }

    #[test]
    fn proof23_wiener_refuses_clamped_noise_ratio() {
        let c = half();
        let psf = Psf::box_psf(3).unwrap();
        for k in [1e-9, 1.01, 10.0, 1e30] {
            assert!(
                wiener_deconvolve(&c, &psf, k).is_none(),
                "noise_to_signal {k} clamped"
            );
        }
        assert!(wiener_deconvolve(&c, &psf, 1e-8).is_some());
        assert!(wiener_deconvolve(&c, &psf, 1.0).is_some());
    }

    #[test]
    fn proof23_non_local_means_refuses_clamped_params() {
        let c = flat(4, 4, GREY);
        for patch in [MAX_NLM_PATCH + 1, u32::MAX] {
            assert!(
                non_local_means(&c, patch, 2, 0.1).is_none(),
                "patch {patch} clamped"
            );
        }
        for search in [MAX_NLM_SEARCH + 1, u32::MAX] {
            assert!(
                non_local_means(&c, 1, search, 0.1).is_none(),
                "search {search} clamped"
            );
        }
        for h in [1e-5, 2.01, 100.0] {
            assert!(non_local_means(&c, 1, 2, h).is_none(), "h {h} clamped");
        }
        assert!(non_local_means(&c, MAX_NLM_PATCH, 1, 2.0).is_some());
        assert!(non_local_means(&c, 0, 0, 1e-4).is_some());
    }

    #[test]
    fn proof23_tv_denoise_refuses_clamped_params() {
        let c = half();
        for iterations in [0, MAX_TV_ITERATIONS + 1, u32::MAX] {
            assert!(
                tv_denoise(&c, 0.1, iterations).is_none(),
                "iterations {iterations}"
            );
        }
        for lambda in [1e-5, 10.01, 1_000.0] {
            assert!(
                tv_denoise(&c, lambda, 5).is_none(),
                "lambda {lambda} clamped"
            );
        }
        assert!(tv_denoise(&c, 1e-4, 1).is_some());
        assert!(tv_denoise(&c, 10.0, MAX_TV_ITERATIONS).is_some());
    }

    #[test]
    fn proof23_adaptive_median_refuses_clamped_radius() {
        let c = half();
        for radius in [0, 9, 100, u32::MAX] {
            assert!(
                adaptive_median(&c, radius).is_none(),
                "radius {radius} clamped"
            );
        }
        assert!(adaptive_median(&c, 1).is_some());
        assert!(adaptive_median(&c, 8).is_some());
    }

    // --- poisson ---

    fn masked4() -> (Canvas, Vec<bool>) {
        let mut mask = vec![false; 16];
        mask[5] = true;
        mask[6] = true;
        mask[9] = true;
        mask[10] = true;
        (flat(4, 4, GREY), mask)
    }

    #[test]
    fn proof23_poisson_solves_refuse_clamped_iterations_unmutated() {
        let (base, mask) = masked4();
        let src = flat(4, 4, WHITE);
        for iterations in [0, MAX_POISSON_ITERATIONS + 1, usize::MAX] {
            let mut dst = base.clone();
            assert!(
                seamless_clone(
                    &mut dst,
                    &src,
                    &mask,
                    PoissonMode::ImportGradients,
                    iterations
                )
                .is_none(),
                "seamless_clone iterations {iterations} clamped"
            );
            assert_eq!(dst.pixels, base.pixels, "seamless_clone mutated on refusal");
            let mut canvas = base.clone();
            assert!(
                membrane_fill(&mut canvas, &mask, iterations).is_none(),
                "membrane_fill iterations {iterations} clamped"
            );
            assert_eq!(
                canvas.pixels, base.pixels,
                "membrane_fill mutated on refusal"
            );
        }
        let mut canvas = base.clone();
        assert!(membrane_fill(&mut canvas, &mask, 1).is_some());
        let mut dst = base.clone();
        assert!(seamless_clone(&mut dst, &src, &mask, PoissonMode::MixedGradients, 10).is_some());
    }

    #[test]
    fn proof23_alpha_matte_refuses_clamped_iterations() {
        let c = flat(4, 4, GREY);
        let mut trimap = vec![Trimap::Unknown; 16];
        trimap[0] = Trimap::Foreground;
        trimap[15] = Trimap::Background;
        for iterations in [0, MAX_POISSON_ITERATIONS + 1, usize::MAX] {
            assert!(
                alpha_matte(&c, &trimap, iterations).is_none(),
                "iterations {iterations} clamped"
            );
        }
        assert!(alpha_matte(&c, &trimap, 1).is_some());
    }

    #[test]
    fn proof23_composite_matte_refuses_invalid_alpha() {
        let c = flat(2, 2, GREY);
        for bad in [-0.01, 1.01, 2.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let alpha = [0.5, bad, 0.5, 0.5];
            assert!(
                composite_matte(&c, &alpha, BLACK, WHITE).is_none(),
                "alpha {bad} clamped/defaulted"
            );
        }
        assert!(composite_matte(&c, &[0.0, 0.5, 1.0, 0.25], BLACK, WHITE).is_some());
    }

    // --- cmyk Option surfaces ---

    #[test]
    fn proof23_separate_refuses_clamped_gcr_and_ink_limit() {
        let c = flat(2, 2, GREY);
        for gcr in [-0.01, 1.01, 2.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(
                separate(&c, gcr, 4.0).is_none(),
                "gcr {gcr} clamped/defaulted"
            );
        }
        for limit in [
            -0.01,
            4.01,
            100.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            assert!(
                separate(&c, 1.0, limit).is_none(),
                "limit {limit} clamped/defaulted"
            );
        }
        assert!(separate(&c, 0.0, 0.0).is_some());
        assert!(separate(&c, 1.0, 4.0).is_some());
    }

    #[test]
    fn proof23_halftone_refuses_clamped_cell_and_nonfinite_angle() {
        let plate = flat(8, 8, GREY);
        for cell in [0, 1, MAX_HALFTONE_CELL + 1, u32::MAX] {
            assert!(
                halftone_plate(&plate, cell, 45.0, HalftoneMethod::ClusteredDot).is_none(),
                "cell {cell} clamped"
            );
            assert!(
                halftone_preview(&plate, cell, HalftoneMethod::DispersedDot, 1.0, 4.0).is_none(),
                "preview cell {cell} clamped"
            );
        }
        for angle in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(
                halftone_plate(&plate, 4, angle, HalftoneMethod::ClusteredDot).is_none(),
                "angle {angle} defaulted"
            );
        }
        // Huge finite angles still reduce (proof round 2);
        // preview propagates separate's refusal too.
        assert!(halftone_plate(&plate, 2, 1.0e38, HalftoneMethod::ClusteredDot).is_some());
        assert!(halftone_plate(
            &plate,
            MAX_HALFTONE_CELL,
            45.0,
            HalftoneMethod::DispersedDot
        )
        .is_some());
        assert!(halftone_preview(&plate, 4, HalftoneMethod::ClusteredDot, f32::NAN, 4.0).is_none());
        assert!(halftone_preview(&plate, 4, HalftoneMethod::ClusteredDot, 1.0, 4.0).is_some());
    }

    // --- segment / imaging / pro_tools / triangulate ---

    #[test]
    fn proof23_adaptive_threshold_refuses_clamped_params() {
        let c = half();
        for radius in [0, MAX_ADAPTIVE_RADIUS + 1, u32::MAX] {
            for method in [AdaptiveMethod::Mean, AdaptiveMethod::Gaussian] {
                assert!(
                    adaptive_threshold(&c, radius, 0.0, method).is_none(),
                    "radius {radius} clamped"
                );
            }
        }
        for offset in [
            -255.01,
            255.01,
            1_000.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            assert!(
                adaptive_threshold(&c, 2, offset, AdaptiveMethod::Mean).is_none(),
                "offset {offset} clamped/defaulted"
            );
        }
        assert!(adaptive_threshold(&c, 1, -255.0, AdaptiveMethod::Mean).is_some());
        assert!(adaptive_threshold(&c, MAX_ADAPTIVE_RADIUS, 255.0, AdaptiveMethod::Mean).is_some());
    }

    #[test]
    fn proof23_scaled_with_refuses_clamped_destination() {
        let c = half();
        for (w, h) in [
            (0, 4),
            (4, 0),
            (MAX_CANVAS_DIM + 1, 2),
            (2, MAX_CANVAS_DIM + 1),
            (u32::MAX, 2),
        ] {
            assert!(
                scaled_with(&c, w, h, ResampleKernel::Bilinear).is_none(),
                "destination {w}x{h} clamped"
            );
        }
        let out = scaled_with(&c, 4, 4, ResampleKernel::Bilinear).unwrap();
        assert_eq!((out.width, out.height), (4, 4));
    }

    #[test]
    fn proof23_tile_preview_refuses_clamped_counts() {
        let c = flat(2, 2, GREY);
        for (cols, rows) in [(0, 2), (2, 0), (17, 2), (2, 17), (u32::MAX, 1)] {
            assert!(
                tile_preview(&c, cols, rows).is_none(),
                "tiles {cols}x{rows} clamped"
            );
        }
        let out = tile_preview(&c, 16, 16).unwrap();
        assert_eq!((out.width, out.height), (32, 32));
        assert!(tile_preview(&c, 1, 1).is_some());
    }

    #[test]
    fn proof23_sample_idw_refuses_clamped_power_and_dropped_samples() {
        let points = [(0.0, 0.0), (10.0, 0.0), (0.0, 10.0)];
        let values = [0.0, 10.0, 20.0];
        for power in [0.0, 0.49, 8.01, 100.0, f32::NAN, f32::INFINITY] {
            assert!(
                sample_idw(&points, &values, (5.0, 5.0), power).is_none(),
                "power {power} clamped/defaulted"
            );
        }
        // Invalid samples refuse whole instead of being
        // silently dropped from the interpolation.
        let bad_points = [(0.0, 0.0), (f32::NAN, 0.0), (0.0, 10.0)];
        assert!(sample_idw(&bad_points, &values, (5.0, 5.0), 2.0).is_none());
        let bad_values = [0.0, f32::INFINITY, 20.0];
        assert!(sample_idw(&points, &bad_values, (5.0, 5.0), 2.0).is_none());
        assert!(sample_idw(&points, &values, (5.0, 5.0), 0.5).is_some());
        assert!(sample_idw(&points, &values, (5.0, 5.0), 8.0).is_some());
    }

    #[test]
    fn proof23_nearest_point_refuses_dropped_samples() {
        let points = [(0.0, 0.0), (10.0, 0.0)];
        for bad in [
            (f32::NAN, 0.0),
            (0.0, f32::INFINITY),
            (f32::NEG_INFINITY, 5.0),
        ] {
            let forged = [points[0], bad, points[1]];
            assert!(
                nearest_point(&forged, (9.0, 0.0)).is_none(),
                "invalid sample {bad:?} dropped"
            );
        }
        assert_eq!(nearest_point(&points, (9.0, 0.0)), Some(1));
    }
}
