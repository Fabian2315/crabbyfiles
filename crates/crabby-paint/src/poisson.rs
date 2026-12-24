//! Poisson blending and alpha matting (Paint Leap-12).
//!
//! `studio` has a fixed-offset clone stamp and `pro_tools` a
//! diffusion inpaint, but the gradient-domain tools were
//! missing — the ones that make pasted content actually sit
//! in a scene:
//!
//! - **Seamless clone** ([`seamless_clone`]): Pérez et al.
//!   Poisson image editing. The pasted region keeps the
//!   source's gradients but is re-solved so its boundary
//!   matches the destination exactly, so a cut-out object
//!   takes on the destination's lighting instead of showing
//!   a seam. [`PoissonMode::MixedGradients`] picks the
//!   stronger of source/destination gradient per edge (the
//!   mode for inserting text/texture over a background).
//! - **Membrane interpolation** ([`membrane_fill`]): the
//!   same solver with zero guidance gradients — harmonic
//!   inpainting of a masked hole from its boundary, smoother
//!   than diffusion inpaint for large holes.
//! - **Alpha matting** ([`alpha_matte`]): from a trimap
//!   (definite foreground / definite background / unknown),
//!   propagate alpha through the unknown band with
//!   colour-affinity weights (a simplified closed-form
//!   matting Laplacian), then [`composite_matte`] over a new
//!   background with foreground colour decontamination.
//!
//! Solver: Gauss–Seidel with successive over-relaxation on
//! the masked pixels only, iteration- and work-capped, with
//! a residual report so callers can tell converged from
//! capped. Hostile-input rules: mask lengths must match the
//! canvas exactly, pixel/work caps checked before solving,
//! no panics.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most pixels one Poisson/matting solve touches.
pub const MAX_POISSON_PIXELS: usize = 4_194_304;
/// Most solver iterations.
pub const MAX_POISSON_ITERATIONS: usize = 4_000;
/// Most pixel-updates (masked pixels x iterations) per solve.
pub const MAX_POISSON_WORK: u64 = 2_000_000_000;

/// Guidance-field choice for seamless cloning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoissonMode {
    /// Keep the source region's gradients (object insertion).
    ImportGradients,
    /// Per edge, keep whichever of source/destination has the
    /// larger gradient magnitude (text/texture insertion).
    MixedGradients,
}

/// Outcome of a Poisson solve.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PoissonReport {
    /// Masked pixels that were solved for.
    pub solved_pixels: usize,
    /// Iterations actually run.
    pub iterations: usize,
    /// Largest absolute per-pixel update on the final pass
    /// (0..=255 scale); small means converged.
    pub residual: f32,
    /// True when the residual fell below the tolerance.
    pub converged: bool,
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_POISSON_PIXELS
}

fn rgb_f(px: u32) -> [f32; 3] {
    // Alpha-0 stored RGB is invisible: boundary, source,
    // matte and background colours all canonicalise here.
    let px = if px >> 24 == 0 { 0 } else { px };
    [
        ((px >> 16) & 0xff) as f32,
        ((px >> 8) & 0xff) as f32,
        (px & 0xff) as f32,
    ]
}

fn pack(alpha: u32, rgb: [f32; 3]) -> u32 {
    let mut out = alpha & 0xff00_0000;
    for ch in 0..3 {
        let v = if rgb[ch].is_finite() {
            rgb[ch].round().clamp(0.0, 255.0) as u32
        } else {
            0
        };
        out |= v << (16 - 8 * ch);
    }
    out
}

/// Core solver. `guidance[i]` is the divergence of the
/// guidance field at masked pixel `i` (per channel); pixels
/// outside the mask are Dirichlet boundary taken from
/// `boundary`. Returns solved RGB (0..=255 floats) for every
/// pixel plus the report. Initial guess is the boundary
/// image, which converges far faster than starting at zero
/// for photographic content.
fn solve(
    width: usize,
    height: usize,
    mask: &[bool],
    boundary: &[[f32; 3]],
    guidance: &[[f32; 3]],
    max_iterations: usize,
) -> (Vec<[f32; 3]>, PoissonReport) {
    let mut field: Vec<[f32; 3]> = boundary.to_vec();
    let masked: Vec<usize> = (0..width * height).filter(|&i| mask[i]).collect();
    let iterations_cap = max_iterations.clamp(1, MAX_POISSON_ITERATIONS);
    // Work cap: shrink iterations rather than refusing, so a
    // huge mask still gets a partial (reported) solve.
    let work_cap_iters = if masked.is_empty() {
        iterations_cap
    } else {
        ((MAX_POISSON_WORK / masked.len() as u64) as usize).clamp(1, iterations_cap)
    };
    let omega = 1.7f32; // SOR relaxation factor
    let tolerance = 0.05f32;
    let mut residual = f32::INFINITY;
    let mut iterations = 0usize;
    for iter in 0..work_cap_iters {
        iterations = iter + 1;
        residual = 0.0;
        // Alternate sweep direction each pass so information
        // propagates both ways (red-black would need two
        // half-passes; direction alternation is nearly as good
        // and keeps the code single-loop).
        let order: Box<dyn Iterator<Item = &usize>> = if iter % 2 == 0 {
            Box::new(masked.iter())
        } else {
            Box::new(masked.iter().rev())
        };
        for &i in order {
            let x = i % width;
            let y = i / width;
            let mut sum = [0.0f32; 3];
            let mut neighbours = 0.0f32;
            // 4-neighbourhood; neighbours outside the canvas
            // are dropped (Neumann edge), neighbours outside
            // the mask contribute their boundary value.
            let visit = |j: usize, sum: &mut [f32; 3], n: &mut f32| {
                for ch in 0..3 {
                    sum[ch] += field[j][ch];
                }
                *n += 1.0;
            };
            if x > 0 {
                visit(i - 1, &mut sum, &mut neighbours);
            }
            if x + 1 < width {
                visit(i + 1, &mut sum, &mut neighbours);
            }
            if y > 0 {
                visit(i - width, &mut sum, &mut neighbours);
            }
            if y + 1 < height {
                visit(i + width, &mut sum, &mut neighbours);
            }
            if neighbours == 0.0 {
                continue;
            }
            for ch in 0..3 {
                // Discrete Poisson: neighbours - n*self =
                // divergence  =>  self = (sum - div) / n.
                let target = (sum[ch] - guidance[i][ch]) / neighbours;
                let delta = (target - field[i][ch]) * omega;
                field[i][ch] += delta;
                residual = residual.max(delta.abs());
            }
        }
        if residual < tolerance {
            break;
        }
    }
    if masked.is_empty() {
        residual = 0.0;
        iterations = 0;
    }
    (
        field,
        PoissonReport {
            solved_pixels: masked.len(),
            iterations,
            residual,
            converged: residual < tolerance,
        },
    )
}

/// Seamlessly clone the masked region of `source` into
/// `destination` (same dimensions; mask length must match).
/// The destination is modified in place inside the mask;
/// alpha there becomes opaque. Returns the solve report, or
/// `None` on hostile geometry.
pub fn seamless_clone(
    destination: &mut Canvas,
    source: &Canvas,
    mask: &[bool],
    mode: PoissonMode,
    max_iterations: usize,
) -> Option<PoissonReport> {
    if !canvas_ok(destination)
        || !canvas_ok(source)
        || destination.width != source.width
        || destination.height != source.height
        || mask.len() != destination.pixels.len()
    {
        return None;
    }
    // All-masked has no Dirichlet boundary: the solve is
    // unanchored yet reported converged (proof16).
    if mask.iter().all(|&m| m) || max_iterations == 0 || max_iterations > MAX_POISSON_ITERATIONS {
        return None;
    }
    let (w, h) = (destination.width as usize, destination.height as usize);
    let boundary: Vec<[f32; 3]> = destination.pixels.iter().map(|p| rgb_f(*p)).collect();
    let src: Vec<[f32; 3]> = source.pixels.iter().map(|p| rgb_f(*p)).collect();
    // Guidance divergence: sum over neighbours of the chosen
    // gradient (self - neighbour) along each edge.
    let mut guidance = vec![[0.0f32; 3]; w * h];
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if !mask[i] {
                continue;
            }
            let mut div = [0.0f32; 3];
            let edges: [(bool, usize); 4] = [
                (x > 0, i.wrapping_sub(1)),
                (x + 1 < w, i + 1),
                (y > 0, i.wrapping_sub(w)),
                (y + 1 < h, i + w),
            ];
            for (inside, j) in edges {
                if !inside {
                    continue;
                }
                for ch in 0..3 {
                    let g_src = src[i][ch] - src[j][ch];
                    let g = match mode {
                        PoissonMode::ImportGradients => g_src,
                        PoissonMode::MixedGradients => {
                            let g_dst = boundary[i][ch] - boundary[j][ch];
                            if g_dst.abs() > g_src.abs() {
                                g_dst
                            } else {
                                g_src
                            }
                        }
                    };
                    // Guidance is the source Laplacian:
                    // sum(src_j - src_i) = -sum of gradients.
                    div[ch] -= g;
                }
            }
            guidance[i] = div;
        }
    }
    let (field, report) = solve(w, h, mask, &boundary, &guidance, max_iterations);
    for i in 0..w * h {
        if mask[i] {
            destination.pixels[i] = pack(0xff00_0000, field[i]);
        }
    }
    Some(report)
}

/// Harmonic (membrane) fill: replace masked pixels with the
/// smoothest interpolation of the surrounding boundary —
/// zero guidance gradients. Good for removing small objects
/// on smooth backgrounds.
pub fn membrane_fill(
    canvas: &mut Canvas,
    mask: &[bool],
    max_iterations: usize,
) -> Option<PoissonReport> {
    if !canvas_ok(canvas) || mask.len() != canvas.pixels.len() {
        return None;
    }
    if mask.iter().all(|&m| m) || max_iterations == 0 || max_iterations > MAX_POISSON_ITERATIONS {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let boundary: Vec<[f32; 3]> = canvas.pixels.iter().map(|p| rgb_f(*p)).collect();
    let guidance = vec![[0.0f32; 3]; w * h];
    let (field, report) = solve(w, h, mask, &boundary, &guidance, max_iterations);
    for i in 0..w * h {
        if mask[i] {
            canvas.pixels[i] = pack(0xff00_0000, field[i]);
        }
    }
    Some(report)
}

/// Trimap label for alpha matting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trimap {
    /// Definitely foreground (alpha 1).
    Foreground,
    /// Definitely background (alpha 0).
    Background,
    /// Unknown; alpha is solved for.
    Unknown,
}

/// Solve an alpha matte from a trimap. Unknown pixels relax
/// toward the affinity-weighted average of their neighbours,
/// where affinity falls off with colour difference — alpha
/// therefore propagates along same-colour regions and stops
/// at colour edges, which is the essence of closed-form
/// matting without the full Laplacian eigen-solve. Returns
/// per-pixel alpha in `0.0..=1.0` plus the solve report
/// (residual on the alpha scale).
pub fn alpha_matte(
    canvas: &Canvas,
    trimap: &[Trimap],
    max_iterations: usize,
) -> Option<(Vec<f32>, PoissonReport)> {
    if !canvas_ok(canvas)
        || trimap.len() != canvas.pixels.len()
        || max_iterations == 0
        || max_iterations > MAX_POISSON_ITERATIONS
    {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let colors: Vec<[f32; 3]> = canvas.pixels.iter().map(|p| rgb_f(*p)).collect();
    let mut alpha = vec![0.5f32; w * h];
    let mut unknown: Vec<usize> = Vec::new();
    let mut has_fg = false;
    let mut has_bg = false;
    for (i, t) in trimap.iter().enumerate() {
        match t {
            Trimap::Foreground => {
                alpha[i] = 1.0;
                has_fg = true;
            }
            Trimap::Background => {
                alpha[i] = 0.0;
                has_bg = true;
            }
            Trimap::Unknown => unknown.push(i),
        }
    }
    if !has_fg || !has_bg {
        return None; // nothing to propagate between
    }
    let iterations_cap = max_iterations.clamp(1, MAX_POISSON_ITERATIONS);
    let work_cap_iters = if unknown.is_empty() {
        iterations_cap
    } else {
        ((MAX_POISSON_WORK / unknown.len() as u64) as usize).clamp(1, iterations_cap)
    };
    // Affinity scale: colour differences are on the 0..=255
    // scale; sigma 25 keeps same-surface neighbours strongly
    // coupled while edges decouple.
    let sigma2 = 2.0 * 25.0f32 * 25.0;
    let mut residual = 0.0f32;
    let mut iterations = 0usize;
    for iter in 0..work_cap_iters {
        iterations = iter + 1;
        residual = 0.0;
        let order: Box<dyn Iterator<Item = &usize>> = if iter % 2 == 0 {
            Box::new(unknown.iter())
        } else {
            Box::new(unknown.iter().rev())
        };
        for &i in order {
            let x = i % w;
            let y = i / w;
            let mut weighted = 0.0f32;
            let mut weights = 0.0f32;
            let mut visit = |j: usize| {
                let d2 = (0..3)
                    .map(|ch| (colors[i][ch] - colors[j][ch]).powi(2))
                    .sum::<f32>();
                let affinity = (-d2 / sigma2).exp() + 1e-4;
                weighted += affinity * alpha[j];
                weights += affinity;
            };
            if x > 0 {
                visit(i - 1);
            }
            if x + 1 < w {
                visit(i + 1);
            }
            if y > 0 {
                visit(i - w);
            }
            if y + 1 < h {
                visit(i + w);
            }
            if weights > 0.0 {
                let target = weighted / weights;
                let delta = target - alpha[i];
                alpha[i] += delta;
                residual = residual.max(delta.abs());
            }
        }
        if residual < 1e-4 {
            break;
        }
    }
    for a in &mut alpha {
        *a = a.clamp(0.0, 1.0);
    }
    Some((
        alpha,
        PoissonReport {
            solved_pixels: unknown.len(),
            iterations,
            residual,
            converged: residual < 1e-4,
        },
    ))
}

/// Composite `canvas` over a solid `background` colour using
/// a solved alpha matte, with foreground decontamination:
/// the observed colour is unmixed against the *original*
/// background estimate `spill` before recompositing, so
/// fringes of the old background do not halo. Where alpha is
/// near zero the decontamination is skipped (division would
/// explode) and the new background shows.
pub fn composite_matte(
    canvas: &Canvas,
    alpha: &[f32],
    background: u32,
    spill: u32,
) -> Option<Canvas> {
    if !canvas_ok(canvas)
        || alpha.len() != canvas.pixels.len()
        || alpha.iter().any(|a| !(0.0..=1.0).contains(a))
    {
        return None;
    }
    let bg = rgb_f(background);
    let spill_rgb = rgb_f(spill);
    let mut pixels = Vec::with_capacity(canvas.pixels.len());
    for (px, &a) in canvas.pixels.iter().zip(alpha) {
        let observed = rgb_f(*px);
        let mut out = [0.0f32; 3];
        for ch in 0..3 {
            let fg = if a > 0.05 {
                ((observed[ch] - (1.0 - a) * spill_rgb[ch]) / a).clamp(0.0, 255.0)
            } else {
                observed[ch]
            };
            out[ch] = fg * a + bg[ch] * (1.0 - a);
        }
        pixels.push(pack(0xff00_0000, out));
    }
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gradient_canvas(w: u32, h: u32) -> Canvas {
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for y in 0..h {
            for x in 0..w {
                let v = (x * 255 / w.max(1)) as u32;
                c.pixels[(y * w + x) as usize] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        c
    }

    #[test]
    fn seamless_clone_matches_boundary_and_keeps_texture() {
        // Destination: smooth horizontal gradient. Source: a
        // flat bright patch with a dark dot. After cloning a
        // centred square, boundary pixels must be continuous
        // with the destination (no step), and the dot (source
        // gradient) must survive.
        let mut dst = gradient_canvas(32, 32);
        let mut src = Canvas::new(32, 32, 0xfff0_f0f0);
        src.pixels[16 * 32 + 16] = 0xff00_0000;
        let mut mask = vec![false; 32 * 32];
        for y in 8..24 {
            for x in 8..24 {
                mask[y * 32 + x] = true;
            }
        }
        let before_edge = dst.pixels[16 * 32 + 7];
        let report =
            seamless_clone(&mut dst, &src, &mask, PoissonMode::ImportGradients, 500).unwrap();
        assert_eq!(report.solved_pixels, 16 * 16);
        assert!(report.converged, "residual {}", report.residual);
        // Just inside the left boundary vs just outside: the
        // destination gradient steps ~8 per pixel; a seam
        // would step by ~100 (flat 0xf0 against gradient).
        let inside = ((dst.pixels[16 * 32 + 8] >> 16) & 0xff) as i32;
        let outside = ((before_edge >> 16) & 0xff) as i32;
        assert!(
            (inside - outside).abs() < 24,
            "seam step {}",
            inside - outside
        );
        // The dark dot's gradient survives as a local dip.
        let dot = ((dst.pixels[16 * 32 + 16] >> 16) & 0xff) as i32;
        let near = ((dst.pixels[16 * 32 + 14] >> 16) & 0xff) as i32;
        assert!(dot < near - 20, "dot {dot} near {near}");
        // Outside the mask untouched.
        assert_eq!(dst.pixels[0], 0xff00_0000);
    }

    #[test]
    fn membrane_fill_interpolates_hole() {
        let mut canvas = gradient_canvas(24, 24);
        let original = canvas.clone();
        let mut mask = vec![false; 24 * 24];
        for y in 9..15 {
            for x in 9..15 {
                mask[y * 24 + x] = true;
                canvas.pixels[y * 24 + x] = 0xffff_00ff; // magenta hole
            }
        }
        let report = membrane_fill(&mut canvas, &mask, 500).unwrap();
        assert!(report.converged);
        // Harmonic fill of a linear gradient is the gradient.
        for y in 9..15 {
            for x in 9..15 {
                let got = ((canvas.pixels[y * 24 + x] >> 16) & 0xff) as i32;
                let want = ((original.pixels[y * 24 + x] >> 16) & 0xff) as i32;
                assert!((got - want).abs() <= 3, "({x},{y}) got {got} want {want}");
            }
        }
    }

    #[test]
    fn mixed_gradients_keeps_destination_texture() {
        // Flat source over a checkerboard destination: mixed
        // mode keeps the stronger (destination) gradients, so
        // the checker survives inside the mask; import mode
        // flattens it.
        let mut dst = Canvas::new(16, 16, 0xff00_0000);
        for y in 0..16 {
            for x in 0..16 {
                if (x + y) % 2 == 0 {
                    dst.pixels[y * 16 + x] = 0xffff_ffff;
                }
            }
        }
        let src = Canvas::new(16, 16, 0xff80_8080);
        let mut mask = vec![false; 256];
        for y in 4..12 {
            for x in 4..12 {
                mask[y * 16 + x] = true;
            }
        }
        let mut mixed = dst.clone();
        seamless_clone(&mut mixed, &src, &mask, PoissonMode::MixedGradients, 300).unwrap();
        let centre_a = ((mixed.pixels[8 * 16 + 8] >> 16) & 0xff) as i32;
        let centre_b = ((mixed.pixels[8 * 16 + 9] >> 16) & 0xff) as i32;
        assert!(
            (centre_a - centre_b).abs() > 60,
            "checker lost: {centre_a} {centre_b}"
        );
    }

    #[test]
    fn alpha_matte_propagates_along_colour() {
        // Left half red (fg), right half blue (bg), trimap
        // knows only the outer columns.
        let mut canvas = Canvas::new(20, 10, 0xffff_0000);
        for y in 0..10 {
            for x in 10..20 {
                canvas.pixels[y * 20 + x] = 0xff00_00ff;
            }
        }
        let mut trimap = vec![Trimap::Unknown; 200];
        for y in 0..10 {
            trimap[y * 20] = Trimap::Foreground;
            trimap[y * 20 + 19] = Trimap::Background;
        }
        let (alpha, report) = alpha_matte(&canvas, &trimap, 500).unwrap();
        assert!(report.converged, "residual {}", report.residual);
        assert!(alpha[5 * 20 + 5] > 0.9, "red side {}", alpha[5 * 20 + 5]);
        assert!(alpha[5 * 20 + 15] < 0.1, "blue side {}", alpha[5 * 20 + 15]);
        // Composite over green: red side stays red, blue side
        // becomes green.
        let out = composite_matte(&canvas, &alpha, 0xff00_ff00, 0xff00_00ff).unwrap();
        assert_eq!(out.pixels[5 * 20 + 2], 0xffff_0000);
        assert_eq!(out.pixels[5 * 20 + 17], 0xff00_ff00);
    }

    #[test]
    fn hostile_inputs_refused() {
        let mut a = Canvas::new(8, 8, 0xff00_0000);
        let b = Canvas::new(4, 4, 0xff00_0000);
        assert!(
            seamless_clone(&mut a, &b, &[true; 64], PoissonMode::ImportGradients, 10).is_none()
        );
        let a_clone = a.clone();
        assert!(seamless_clone(
            &mut a,
            &a_clone,
            &[true; 10],
            PoissonMode::ImportGradients,
            10
        )
        .is_none());
        assert!(membrane_fill(&mut a, &[true; 3], 10).is_none());
        // Trimap with no background seed.
        assert!(alpha_matte(&a, &[Trimap::Foreground; 64], 10).is_none());
        assert!(composite_matte(&a, &[0.5; 3], 0, 0).is_none());
        // Empty mask solves trivially and converges.
        let report = membrane_fill(&mut a, &[false; 64], 10).unwrap();
        assert_eq!(report.solved_pixels, 0);
        assert!(report.converged);
    }
}
