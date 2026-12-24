//! Content-aware resize by seam carving (Paint Leap-8).
//!
//! `studio` measures tile seams; nothing resized an image
//! by *content*. Seam carving (Avidan & Shamir) removes or
//! duplicates the lowest-energy connected path ("seam")
//! across the image, so flat areas absorb the size change
//! and detailed subjects survive.
//!
//! - **Energy** ([`energy_map`]): gradient magnitude over
//!   colour (central differences per channel), the classic
//!   backward energy; [`EnergyMode::Forward`] charges the
//!   new edges a removal would create, which usually looks
//!   better on strong diagonals.
//! - **Seams** ([`find_vertical_seam`] /
//!   [`find_horizontal_seam`]): dynamic-programming optimum
//!   with an optional protection mask (protected pixels get
//!   a prohibitive energy, so faces/text are steered
//!   around — not guaranteed if every path is protected).
//! - **Resize** ([`carve_resize`]): remove/insert seams one
//!   at a time, recomputing energy after each (correct but
//!   O(delta × pixels); the delta is capped, see below).
//!   Insertion averages the seam pixel with its right
//!   neighbour instead of duplicating, avoiding stretched
//!   stripes. Horizontal seams are handled by transposing.
//!
//! Honest limits: backward/forward gradient energy only
//! (no saliency/face detection — use the protection mask);
//! one seam at a time with full energy recompute, so this
//! is a library operation, not a real-time drag; enlarging
//! past 2× in an axis is refused rather than smearing;
//! alpha is treated as a colour channel for energy and is
//! averaged on insertion like RGB.
//!
//! Hostile-input rules: inconsistent canvases/masks
//! refused, target size and seam delta capped
//! ([`MAX_CARVE_DELTA`], [`MAX_CARVE_WORK`]), no panics,
//! deterministic tie-breaking (leftmost cheapest seam).

use crate::canvas::{Canvas, MAX_CANVAS_DIM};
use crate::imaging::is_consistent_canvas;

/// Largest canvas (pixels) carving will process.
pub const MAX_CARVE_PIXELS: usize = 16_777_216;
/// Most seams removed/inserted per axis in one call.
pub const MAX_CARVE_DELTA: u32 = 1024;
/// Bound on delta × pixels (energy recomputes per seam).
pub const MAX_CARVE_WORK: u64 = 400_000_000;
/// Energy added to protected pixels: large but finite, so
/// a fully-protected row still yields a seam.
pub const PROTECT_ENERGY: f32 = 1.0e7;

/// Which energy function drives seam choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnergyMode {
    /// Gradient magnitude of the current image.
    Backward,
    /// Cost of the new adjacencies removal would create
    /// (Avidan's forward energy).
    Forward,
}

fn usable(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_CARVE_PIXELS
}

/// Premultiplied channels: invisible RGB differences are
/// not energy a seam should avoid.
fn channels(px: u32) -> [f32; 4] {
    let a = (px >> 24) as f32;
    let k = a / 255.0;
    [
        a,
        ((px >> 16) & 0xff) as f32 * k,
        ((px >> 8) & 0xff) as f32 * k,
        (px & 0xff) as f32 * k,
    ]
}

fn seam_valid(canvas: &Canvas, seam: &Seam) -> bool {
    // A seam steps at most one column per row; a jumping
    // path tears the image and is not a seam. The metadata
    // must also match producer invariants (proof24):
    // energies are non-negative, mean is cost/length, and
    // cost cannot exceed per-pixel energy (gradient plus
    // protection) summed over the path.
    let len = seam.path.len() as f32;
    seam.cost.is_finite()
        && seam.mean_energy.is_finite()
        && seam.cost >= 0.0
        && seam.mean_energy >= 0.0
        && seam.cost <= len * (PROTECT_ENERGY + 4096.0)
        && (seam.mean_energy - seam.cost / len.max(1.0)).abs()
            <= 0.001 * (1.0 + seam.cost / len.max(1.0))
        && seam.path.len() == canvas.height as usize
        && seam
            .path
            .iter()
            .all(|&x| (x as usize) < canvas.width as usize)
        && seam.path.windows(2).all(|p| p[0].abs_diff(p[1]) <= 1)
}

fn colour_diff(a: u32, b: u32) -> f32 {
    let (ca, cb) = (channels(a), channels(b));
    (0..4).map(|i| (ca[i] - cb[i]).abs()).sum()
}

/// Backward energy map: per-pixel sum of absolute forward
/// differences across channels. Row-major, same size as
/// the canvas.
pub fn energy_map(canvas: &Canvas) -> Option<Vec<f32>> {
    if !usable(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let px = |x: usize, y: usize| canvas.pixels[y * w + x];
    let mut out = vec![0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            // Forward differences: central differences are
            // blind to checkerboard-frequency detail (both
            // neighbours share a colour), forward ones are not.
            let xr = (x + 1).min(w - 1);
            let yd = (y + 1).min(h - 1);
            out[y * w + x] = colour_diff(px(x, y), px(xr, y)) + colour_diff(px(x, y), px(x, yd));
        }
    }
    Some(out)
}

/// A found seam: one x per row (vertical) or one y per
/// column (horizontal), plus its total energy cost.
#[derive(Clone, Debug, PartialEq)]
pub struct Seam {
    pub path: Vec<u32>,
    pub cost: f32,
    /// Mean energy per seam pixel (cost / length).
    pub mean_energy: f32,
}

fn check_mask(canvas: &Canvas, protect: Option<&[bool]>) -> bool {
    protect.map_or(true, |m| m.len() == canvas.pixels.len())
}

/// Cheapest vertical seam (top→bottom, 8-connected steps).
/// `protect` is a row-major mask the same size as the
/// canvas; protected pixels are avoided when possible.
pub fn find_vertical_seam(
    canvas: &Canvas,
    mode: EnergyMode,
    protect: Option<&[bool]>,
) -> Option<Seam> {
    if !usable(canvas) || !check_mask(canvas, protect) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut energy = energy_map(canvas)?;
    if let Some(mask) = protect {
        for (e, &p) in energy.iter_mut().zip(mask.iter()) {
            if p {
                *e += PROTECT_ENERGY;
            }
        }
    }
    // Cumulative cost DP. For forward energy the step cost
    // depends on the predecessor, handled inside the loop.
    let px = |x: usize, y: usize| canvas.pixels[y * w + x];
    let mut cost = energy[..w].to_vec();
    let mut parent = vec![0i32; w * h]; // dx from parent, per cell (row 0 unused)
    for y in 1..h {
        let mut next = vec![f32::INFINITY; w];
        for x in 0..w {
            for dx in -1i32..=1 {
                let px_ = x as i32 + dx;
                if px_ < 0 || px_ as usize >= w {
                    continue;
                }
                let step = match mode {
                    EnergyMode::Backward => energy[y * w + x],
                    EnergyMode::Forward => {
                        // New horizontal edge (left,right) plus
                        // the diagonal the step creates.
                        let xl = x.saturating_sub(1);
                        let xr = (x + 1).min(w - 1);
                        let horiz = colour_diff(px(xl, y), px(xr, y));
                        let diag = match dx {
                            -1 => colour_diff(px(x, y - 1), px(xl, y)),
                            1 => colour_diff(px(x, y - 1), px(xr, y)),
                            _ => 0.0,
                        };
                        let prot = if protect.map_or(false, |m| m[y * w + x]) {
                            PROTECT_ENERGY
                        } else {
                            0.0
                        };
                        horiz + diag + prot
                    }
                };
                let total = cost[px_ as usize] + step;
                if total < next[x] {
                    next[x] = total;
                    parent[y * w + x] = dx;
                }
            }
        }
        cost = next;
    }
    let mut x = (0..w).min_by(|&a, &b| cost[a].total_cmp(&cost[b]))?;
    let total = cost[x];
    let mut path = vec![0u32; h];
    for y in (0..h).rev() {
        path[y] = x as u32;
        if y > 0 {
            x = (x as i32 + parent[y * w + x]) as usize;
        }
    }
    Some(Seam {
        mean_energy: total / h as f32,
        path,
        cost: total,
    })
}

fn transpose(canvas: &Canvas) -> Canvas {
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut out = Canvas::new(canvas.height, canvas.width, 0);
    for y in 0..h {
        for x in 0..w {
            out.pixels[x * h + y] = canvas.pixels[y * w + x];
        }
    }
    out
}

fn transpose_mask(mask: &[bool], w: usize, h: usize) -> Vec<bool> {
    let mut out = vec![false; w * h];
    for y in 0..h {
        for x in 0..w {
            out[x * h + y] = mask[y * w + x];
        }
    }
    out
}

/// Cheapest horizontal seam (left→right), via transpose.
pub fn find_horizontal_seam(
    canvas: &Canvas,
    mode: EnergyMode,
    protect: Option<&[bool]>,
) -> Option<Seam> {
    if !usable(canvas) || !check_mask(canvas, protect) {
        return None;
    }
    let t = transpose(canvas);
    let mask = protect.map(|m| transpose_mask(m, canvas.width as usize, canvas.height as usize));
    find_vertical_seam(&t, mode, mask.as_deref())
}

/// Remove a vertical seam (path length must equal height,
/// entries within width). Width shrinks by 1; a 1-wide
/// canvas is refused.
pub fn remove_vertical_seam(canvas: &Canvas, seam: &Seam) -> Option<Canvas> {
    if !usable(canvas) || canvas.width < 2 || !seam_valid(canvas, seam) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut out = Canvas::new(canvas.width - 1, canvas.height, 0);
    for y in 0..h {
        let skip = seam.path[y] as usize;
        let mut ox = 0;
        for x in 0..w {
            if x == skip {
                continue;
            }
            out.pixels[y * (w - 1) + ox] = canvas.pixels[y * w + x];
            ox += 1;
        }
    }
    Some(out)
}

fn average_px(a: u32, b: u32) -> u32 {
    // Premultiplied average, un-premultiplied on pack:
    // transparent white + opaque black is alpha-128
    // black, not visible grey.
    let (ca, cb) = (channels(a), channels(b));
    let alpha = (ca[0] + cb[0]) / 2.0;
    if alpha < 0.5 {
        return 0;
    }
    let mut out = (alpha.round() as u32) << 24;
    for i in 1..4 {
        let premul = (ca[i] + cb[i]) / 2.0;
        let v = (premul * 255.0 / alpha).round().clamp(0.0, 255.0) as u32;
        out |= v << (24 - 8 * i);
    }
    out
}

/// Insert a vertical seam: each seam pixel gains a new
/// neighbour averaged with its right neighbour (left at the
/// right edge). Width grows by 1.
pub fn insert_vertical_seam(canvas: &Canvas, seam: &Seam) -> Option<Canvas> {
    if !usable(canvas) || canvas.width >= MAX_CANVAS_DIM || !seam_valid(canvas, seam) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut out = Canvas::new(canvas.width + 1, canvas.height, 0);
    for y in 0..h {
        let at = seam.path[y] as usize;
        let mut ox = 0;
        for x in 0..w {
            out.pixels[y * (w + 1) + ox] = canvas.pixels[y * w + x];
            ox += 1;
            if x == at {
                let other = if x + 1 < w {
                    canvas.pixels[y * w + x + 1]
                } else if x > 0 {
                    canvas.pixels[y * w + x - 1]
                } else {
                    canvas.pixels[y * w + x]
                };
                out.pixels[y * (w + 1) + ox] = average_px(canvas.pixels[y * w + x], other);
                ox += 1;
            }
        }
    }
    Some(out)
}

/// Report from [`carve_resize`].
#[derive(Clone, Debug, PartialEq)]
pub struct CarveReport {
    pub from: (u32, u32),
    pub to: (u32, u32),
    pub seams_removed: u32,
    pub seams_inserted: u32,
    /// Mean energy of removed seams (0 if none): how much
    /// detail the shrink had to eat.
    pub mean_removed_energy: f32,
}

/// Content-aware resize to `target_w × target_h`. Width is
/// carved first, then height (via transpose). Refused when:
/// a target axis is 0, growth exceeds 2× in an axis, the
/// per-axis delta exceeds [`MAX_CARVE_DELTA`], or the work
/// bound [`MAX_CARVE_WORK`] would be exceeded. The
/// protection mask is in source coordinates; it is carved
/// alongside the image so it stays registered.
pub fn carve_resize(
    canvas: &Canvas,
    target_w: u32,
    target_h: u32,
    mode: EnergyMode,
    protect: Option<&[bool]>,
) -> Option<(Canvas, CarveReport)> {
    if !usable(canvas) || !check_mask(canvas, protect) {
        return None;
    }
    if target_w == 0 || target_h == 0 || target_w > MAX_CANVAS_DIM || target_h > MAX_CANVAS_DIM {
        return None;
    }
    if target_w > canvas.width.saturating_mul(2) || target_h > canvas.height.saturating_mul(2) {
        return None;
    }
    let dw = target_w.abs_diff(canvas.width);
    let dh = target_h.abs_diff(canvas.height);
    if dw > MAX_CARVE_DELTA || dh > MAX_CARVE_DELTA {
        return None;
    }
    if (dw as u64 + dh as u64) * canvas.pixels.len() as u64 > MAX_CARVE_WORK {
        return None;
    }
    let mut report = CarveReport {
        from: (canvas.width, canvas.height),
        to: (target_w, target_h),
        seams_removed: 0,
        seams_inserted: 0,
        mean_removed_energy: 0.0,
    };
    let mut removed_energy_sum = 0f32;
    // Carve one axis on (image, mask) pairs.
    fn carve_axis(
        mut img: Canvas,
        mut mask: Option<Vec<bool>>,
        target: u32,
        mode: EnergyMode,
        report: &mut CarveReport,
        energy_sum: &mut f32,
    ) -> Option<(Canvas, Option<Vec<bool>>)> {
        while img.width != target {
            let seam = find_vertical_seam(&img, mode, mask.as_deref())?;
            if img.width > target {
                *energy_sum += seam.mean_energy;
                report.seams_removed += 1;
                if let Some(m) = &mask {
                    let mcanvas = mask_to_canvas(m, img.width, img.height);
                    let carved = remove_vertical_seam(&mcanvas, &seam)?;
                    mask = Some(canvas_to_mask(&carved));
                }
                img = remove_vertical_seam(&img, &seam)?;
            } else {
                report.seams_inserted += 1;
                if let Some(m) = &mask {
                    let mcanvas = mask_to_canvas(m, img.width, img.height);
                    let grown = insert_vertical_seam(&mcanvas, &seam)?;
                    mask = Some(canvas_to_mask(&grown));
                }
                img = insert_vertical_seam(&img, &seam)?;
            }
        }
        Some((img, mask))
    }
    fn mask_to_canvas(mask: &[bool], w: u32, h: u32) -> Canvas {
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for (px, &m) in c.pixels.iter_mut().zip(mask.iter()) {
            if m {
                *px = 0xffff_ffff;
            }
        }
        c
    }
    fn canvas_to_mask(c: &Canvas) -> Vec<bool> {
        // Inserted mask pixels average white/black to grey;
        // anything at least half-white counts as protected.
        c.pixels.iter().map(|&p| (p & 0xff) >= 128).collect()
    }
    let mask0: Option<Vec<bool>> = protect.map(|m| m.to_vec());
    let (img, mask) = carve_axis(
        canvas.clone(),
        mask0,
        target_w,
        mode,
        &mut report,
        &mut removed_energy_sum,
    )?;
    // Height via transpose.
    let t = transpose(&img);
    let tmask = mask.map(|m| transpose_mask(&m, img.width as usize, img.height as usize));
    let (t, _) = carve_axis(
        t,
        tmask,
        target_h,
        mode,
        &mut report,
        &mut removed_energy_sum,
    )?;
    let out = transpose(&t);
    if report.seams_removed > 0 {
        report.mean_removed_energy = removed_energy_sum / report.seams_removed as f32;
    }
    Some((out, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Flat left half, busy checkerboard right half.
    fn scene() -> Canvas {
        let mut c = Canvas::new(20, 12, 0xff80_8080);
        for y in 0..12usize {
            for x in 10..20usize {
                c.pixels[y * 20 + x] = if (x + y) % 2 == 0 {
                    0xff00_0000
                } else {
                    0xffff_ffff
                };
            }
        }
        c
    }

    #[test]
    fn energy_flat_vs_busy() {
        let e = energy_map(&scene()).unwrap();
        assert_eq!(e[6 * 20 + 2], 0.0);
        assert!(e[6 * 20 + 15] > 500.0);
    }

    #[test]
    fn seam_avoids_busy_half() {
        let seam = find_vertical_seam(&scene(), EnergyMode::Backward, None).unwrap();
        assert_eq!(seam.path.len(), 12);
        assert!(seam.path.iter().all(|&x| x < 10), "{:?}", seam.path);
        assert!(seam.cost < 1.0);
    }

    #[test]
    fn protection_steers_seam() {
        let c = Canvas::new(10, 6, 0xff80_8080);
        let mut mask = vec![false; 60];
        for y in 0..6 {
            for x in 0..5 {
                mask[y * 10 + x] = true;
            }
        }
        let seam = find_vertical_seam(&c, EnergyMode::Backward, Some(&mask)).unwrap();
        assert!(seam.path.iter().all(|&x| x >= 5), "{:?}", seam.path);
    }

    #[test]
    fn remove_and_insert_roundtrip_size() {
        let c = scene();
        let seam = find_vertical_seam(&c, EnergyMode::Forward, None).unwrap();
        let smaller = remove_vertical_seam(&c, &seam).unwrap();
        assert_eq!((smaller.width, smaller.height), (19, 12));
        let bigger = insert_vertical_seam(&c, &seam).unwrap();
        assert_eq!((bigger.width, bigger.height), (21, 12));
        // Bad seam refused.
        let bad = Seam {
            path: vec![99; 12],
            cost: 0.0,
            mean_energy: 0.0,
        };
        assert!(remove_vertical_seam(&c, &bad).is_none());
        let short = Seam {
            path: vec![0; 3],
            cost: 0.0,
            mean_energy: 0.0,
        };
        assert!(insert_vertical_seam(&c, &short).is_none());
    }

    #[test]
    fn carve_shrink_and_grow() {
        let (out, report) = carve_resize(&scene(), 14, 9, EnergyMode::Backward, None).unwrap();
        assert_eq!((out.width, out.height), (14, 9));
        assert_eq!(report.seams_removed, 9);
        assert_eq!(report.from, (20, 12));
        let (out, report) = carve_resize(&scene(), 26, 12, EnergyMode::Forward, None).unwrap();
        assert_eq!((out.width, out.height), (26, 12));
        assert_eq!(report.seams_inserted, 6);
        // Identity resize is a no-op copy.
        let (out, report) = carve_resize(&scene(), 20, 12, EnergyMode::Backward, None).unwrap();
        assert_eq!(out.pixels, scene().pixels);
        assert_eq!(report.seams_removed + report.seams_inserted, 0);
    }

    #[test]
    fn horizontal_seam_shape() {
        let seam = find_horizontal_seam(&scene(), EnergyMode::Backward, None).unwrap();
        assert_eq!(seam.path.len(), 20);
        assert!(seam.path.iter().all(|&y| y < 12));
    }

    #[test]
    fn hostile_requests_refused() {
        let c = scene();
        assert!(carve_resize(&c, 0, 12, EnergyMode::Backward, None).is_none());
        assert!(
            carve_resize(&c, 100, 12, EnergyMode::Backward, None).is_none(),
            ">2x growth"
        );
        assert!(carve_resize(&c, 14, 12, EnergyMode::Backward, Some(&[true; 3])).is_none());
        let bad = Canvas {
            width: 5,
            height: 5,
            pixels: vec![0; 1],
        };
        assert!(find_vertical_seam(&bad, EnergyMode::Backward, None).is_none());
        let one = Canvas::new(1, 4, 0xff00_0000);
        let seam = find_vertical_seam(&one, EnergyMode::Backward, None).unwrap();
        assert!(remove_vertical_seam(&one, &seam).is_none());
    }
}
