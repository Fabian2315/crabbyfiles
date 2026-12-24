//! PatchMatch nearest-neighbour fields and exemplar fill
//! (Paint Leap-13).
//!
//! `pro_tools` inpaints by diffusion (smooth, but blurry
//! over texture) and `poisson` fills harmonically; neither
//! can continue a *texture* into a hole. This module adds
//! the patch-based family:
//!
//! - **[`patchmatch`]**: the Barnes et al. randomised
//!   nearest-neighbour field algorithm — random
//!   initialisation, neighbour propagation in alternating
//!   scan order, and exponentially shrinking random search.
//!   Finds near-exact patch matches orders of magnitude
//!   faster than exhaustive search, deterministically for a
//!   given seed.
//! - **[`reconstruct`]**: vote-average reconstruction of a
//!   target from a field (the other half of texture
//!   optimisation / retargeting).
//! - **[`synthesize_texture`]**: texture synthesis by
//!   alternating PatchMatch against a sample with vote
//!   reconstruction (Wexler-style texture optimisation).
//! - **[`exemplar_inpaint`]**: Criminisi exemplar-based
//!   inpainting — fill-front priority from confidence and
//!   isophote data terms, best-matching source patch copied
//!   in, so stripes/edges/texture continue into the hole
//!   instead of smearing.
//! - **[`nearest_patch`]**: exhaustive single-patch search,
//!   the ground truth PatchMatch approximates.
//!
//! Hostile-input rules: canvases must be consistent, pixel
//! / patch / iteration work capped, masks length-checked,
//! seeds make every randomised step reproducible, no
//! panics.

use crate::canvas::{Canvas, MAX_CANVAS_DIM};
use crate::imaging::is_consistent_canvas;

/// Most pixels in a PatchMatch target or source.
pub const MAX_PATCH_PIXELS: usize = 1_048_576;
/// Largest patch radius.
pub const MAX_PATCH_RADIUS: u32 = 16;
/// Most PatchMatch iterations.
pub const MAX_PATCH_ITERATIONS: u32 = 64;

/// A nearest-neighbour field: for every target pixel, the
/// centre of its best-matching patch in the source, and
/// that patch distance (mean squared premultiplied-RGBA
/// difference, `0..=1`).
#[derive(Clone, Debug, PartialEq)]
pub struct Nnf {
    pub target_width: u32,
    pub target_height: u32,
    pub source_width: u32,
    pub source_height: u32,
    pub radius: u32,
    pub matches: Vec<(u32, u32)>,
    pub distances: Vec<f32>,
}

impl Nnf {
    /// Mean patch distance over the field. Forged
    /// distances outside the producer range `0..=1` (or
    /// non-finite) are excluded rather than laundered
    /// into a NaN/inf/negative mean (proof17).
    pub fn mean_distance(&self) -> f32 {
        let (mut sum, mut n) = (0.0f64, 0usize);
        for &d in &self.distances {
            if valid_distance(d) {
                sum += d as f64;
                n += 1;
            }
        }
        if n == 0 {
            0.0
        } else {
            (sum / n as f64) as f32
        }
    }

    /// Fraction of patches matched essentially exactly.
    /// Invalid forged distances never count as exact.
    pub fn exact_fraction(&self) -> f32 {
        if self.distances.is_empty() {
            return 0.0;
        }
        self.distances
            .iter()
            .filter(|&&d| valid_distance(d) && d < 1e-6)
            .count() as f32
            / self.distances.len() as f32
    }

    /// Match for a target pixel, if in range and the
    /// forged-field invariants hold (match inside the
    /// source, distance in `0..=1`).
    pub fn at(&self, x: u32, y: u32) -> Option<((u32, u32), f32)> {
        if x >= self.target_width || y >= self.target_height {
            return None;
        }
        let i = y as usize * self.target_width as usize + x as usize;
        let m = *self.matches.get(i)?;
        let d = *self.distances.get(i)?;
        if m.0 >= self.source_width || m.1 >= self.source_height || !valid_distance(d) {
            return None;
        }
        Some((m, d))
    }
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1) ^ 0x9e37_79b9_7f4a_7c15)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    /// Uniform in `0..n` (n > 0).
    fn below(&mut self, n: u32) -> u32 {
        (self.next() % n.max(1) as u64) as u32
    }
    /// Uniform in `-range..=range`.
    fn signed(&mut self, range: i32) -> i32 {
        if range <= 0 {
            return 0;
        }
        self.below((2 * range + 1) as u32) as i32 - range
    }
}

fn valid_distance(d: f32) -> bool {
    d.is_finite() && (0.0..=1.0).contains(&d)
}

/// Premultiplied RGBA fields (alpha is a real channel:
/// discarding it resurrects transparent pixels as opaque
/// and makes opaque black distance-identical to
/// transparent white — proof17).
fn rgb(canvas: &Canvas) -> Option<[Vec<f32>; 4]> {
    if !is_consistent_canvas(canvas) || canvas.pixels.len() > MAX_PATCH_PIXELS {
        return None;
    }
    let n = canvas.pixels.len();
    let mut out = [
        vec![0.0f32; n],
        vec![0.0f32; n],
        vec![0.0f32; n],
        vec![0.0f32; n],
    ];
    for (i, &px) in canvas.pixels.iter().enumerate() {
        // Premultiplied: invisible stored RGB must not match,
        // vote, or inpaint as if it were visible colour.
        let a = ((px >> 24) & 0xff) as f32 / 255.0;
        out[0][i] = ((px >> 16) & 0xff) as f32 / 255.0 * a;
        out[1][i] = ((px >> 8) & 0xff) as f32 / 255.0 * a;
        out[2][i] = (px & 0xff) as f32 / 255.0 * a;
        out[3][i] = a;
    }
    Some(out)
}

/// Pack premultiplied RGBA (`0..=1`) to straight ARGB,
/// canonicalising alpha 0 to `0`.
fn pack_premultiplied(c: [f64; 4]) -> u32 {
    let a = (c[3].clamp(0.0, 1.0) * 255.0).round() as u32;
    if a == 0 {
        return 0;
    }
    let inv = 1.0 / c[3].max(1e-9);
    let q = |v: f64| ((v * inv).clamp(0.0, 1.0) * 255.0).round() as u32;
    (a << 24) | (q(c[0]) << 16) | (q(c[1]) << 8) | q(c[2])
}

/// Patch distance between the patch at `(ax, ay)` in `a`
/// and `(bx, by)` in `b`: mean squared premultiplied-RGBA difference over
/// the `(2r+1)^2` patch, edge-clamped sampling. `None` for
/// inconsistent canvases or out-of-range centres.
pub fn patch_distance(
    a: &Canvas,
    ax: u32,
    ay: u32,
    b: &Canvas,
    bx: u32,
    by: u32,
    radius: u32,
) -> Option<f32> {
    if ax >= a.width || ay >= a.height || bx >= b.width || by >= b.height {
        return None;
    }
    if radius > MAX_PATCH_RADIUS {
        return None;
    }
    let ra = rgb(a)?;
    let rb = rgb(b)?;
    Some(distance_fields(
        &ra,
        a.width as usize,
        a.height as usize,
        ax as i32,
        ay as i32,
        &rb,
        b.width as usize,
        b.height as usize,
        bx as i32,
        by as i32,
        radius as i32,
        f32::INFINITY,
    ))
}

#[allow(clippy::too_many_arguments)]
fn distance_fields(
    a: &[Vec<f32>; 4],
    aw: usize,
    ah: usize,
    ax: i32,
    ay: i32,
    b: &[Vec<f32>; 4],
    bw: usize,
    bh: usize,
    bx: i32,
    by: i32,
    r: i32,
    cutoff: f32,
) -> f32 {
    let side = (2 * r + 1) as f32;
    let norm = side * side * 4.0;
    let mut sum = 0.0f32;
    for dy in -r..=r {
        let ya = (ay + dy).clamp(0, ah as i32 - 1) as usize;
        let yb = (by + dy).clamp(0, bh as i32 - 1) as usize;
        for dx in -r..=r {
            let xa = (ax + dx).clamp(0, aw as i32 - 1) as usize;
            let xb = (bx + dx).clamp(0, bw as i32 - 1) as usize;
            for ch in 0..4 {
                let d = a[ch][ya * aw + xa] - b[ch][yb * bw + xb];
                sum += d * d;
            }
            // Early termination: already worse than the
            // incumbent (normalised comparison).
            if sum / norm > cutoff {
                return sum / norm;
            }
        }
    }
    sum / norm
}

/// Exhaustive best match in `source` for the target patch
/// at `(tx, ty)`. Returns `(source_x, source_y, distance)`.
pub fn nearest_patch(
    source: &Canvas,
    target: &Canvas,
    tx: u32,
    ty: u32,
    radius: u32,
) -> Option<(u32, u32, f32)> {
    if tx >= target.width || ty >= target.height || radius > MAX_PATCH_RADIUS {
        return None;
    }
    let rs = rgb(source)?;
    let rt = rgb(target)?;
    let r = radius as i32;
    let work = (source.width as usize)
        .checked_mul(source.height as usize)?
        .checked_mul((2 * r as usize + 1).pow(2))?;
    if work > 536_870_912 {
        return None;
    }
    let mut best = (0u32, 0u32, f32::INFINITY);
    for sy in 0..source.height as i32 {
        for sx in 0..source.width as i32 {
            let d = distance_fields(
                &rt,
                target.width as usize,
                target.height as usize,
                tx as i32,
                ty as i32,
                &rs,
                source.width as usize,
                source.height as usize,
                sx,
                sy,
                r,
                best.2,
            );
            if d < best.2 {
                best = (sx as u32, sy as u32, d);
            }
        }
    }
    Some(best)
}

/// PatchMatch: approximate nearest patch in `source` for
/// every pixel of `target`. `iterations` propagation/search
/// rounds (5 is the paper default) alternate scan
/// direction; `seed` makes it reproducible.
pub fn patchmatch(
    source: &Canvas,
    target: &Canvas,
    radius: u32,
    iterations: u32,
    seed: u64,
) -> Option<Nnf> {
    if radius > MAX_PATCH_RADIUS || iterations == 0 || iterations > MAX_PATCH_ITERATIONS {
        return None;
    }
    let rs = rgb(source)?;
    let rt = rgb(target)?;
    let (sw, sh) = (source.width as usize, source.height as usize);
    let (tw, th) = (target.width as usize, target.height as usize);
    let r = radius as i32;
    let iters = iterations as usize;
    // Work estimate: per iteration each pixel tries ~log
    // search candidates + 2 propagations, each a patch.
    let patch_area = (2 * r as usize + 1).pow(2);
    let work = tw
        .checked_mul(th)?
        .checked_mul(iters)?
        .checked_mul(patch_area)?
        .checked_mul(16)?;
    if work > 4_294_967_296 {
        return None;
    }
    let mut rng = Rng::new(seed);
    let n = tw * th;
    let mut matches: Vec<(u32, u32)> = Vec::with_capacity(n);
    let mut distances: Vec<f32> = Vec::with_capacity(n);
    for y in 0..th as i32 {
        for x in 0..tw as i32 {
            let sx = rng.below(source.width) as i32;
            let sy = rng.below(source.height) as i32;
            matches.push((sx as u32, sy as u32));
            distances.push(distance_fields(
                &rt,
                tw,
                th,
                x,
                y,
                &rs,
                sw,
                sh,
                sx,
                sy,
                r,
                f32::INFINITY,
            ));
        }
    }
    let try_candidate = |x: i32,
                         y: i32,
                         sx: i32,
                         sy: i32,
                         matches: &mut Vec<(u32, u32)>,
                         distances: &mut Vec<f32>| {
        if sx < 0 || sy < 0 || sx >= sw as i32 || sy >= sh as i32 {
            return;
        }
        let i = y as usize * tw + x as usize;
        if matches[i] == (sx as u32, sy as u32) {
            return;
        }
        let d = distance_fields(&rt, tw, th, x, y, &rs, sw, sh, sx, sy, r, distances[i]);
        if d < distances[i] {
            matches[i] = (sx as u32, sy as u32);
            distances[i] = d;
        }
    };
    for iter in 0..iters {
        let forward = iter % 2 == 0;
        let ys: Vec<i32> = if forward {
            (0..th as i32).collect()
        } else {
            (0..th as i32).rev().collect()
        };
        let xs: Vec<i32> = if forward {
            (0..tw as i32).collect()
        } else {
            (0..tw as i32).rev().collect()
        };
        let (step_x, step_y) = if forward { (-1, -1) } else { (1, 1) };
        for &y in &ys {
            for &x in &xs {
                // Propagation from already-scanned neighbours:
                // their matches, shifted by the pixel offset,
                // are strong candidates (coherence).
                for (nx, ny) in [(x + step_x, y), (x, y + step_y)] {
                    if nx >= 0 && ny >= 0 && nx < tw as i32 && ny < th as i32 {
                        let (msx, msy) = matches[ny as usize * tw + nx as usize];
                        try_candidate(
                            x,
                            y,
                            msx as i32 + (x - nx),
                            msy as i32 + (y - ny),
                            &mut matches,
                            &mut distances,
                        );
                    }
                }
                // Random search at exponentially shrinking
                // radii around the current best.
                let mut search_radius = (sw.max(sh)) as i32;
                while search_radius >= 1 {
                    let (bsx, bsy) = matches[y as usize * tw + x as usize];
                    let sx = bsx as i32 + rng.signed(search_radius);
                    let sy = bsy as i32 + rng.signed(search_radius);
                    try_candidate(x, y, sx, sy, &mut matches, &mut distances);
                    search_radius /= 2;
                }
            }
        }
    }
    Some(Nnf {
        target_width: target.width,
        target_height: target.height,
        source_width: source.width,
        source_height: source.height,
        radius,
        matches,
        distances,
    })
}

/// Vote-average reconstruction: every target patch votes
/// its matched source patch into the output; overlapping
/// votes average. With an exact field this returns the
/// target; with a synthesised field it produces texture.
pub fn reconstruct(source: &Canvas, nnf: &Nnf) -> Option<Canvas> {
    let rs = rgb(source)?;
    if source.width != nnf.source_width || source.height != nnf.source_height {
        return None;
    }
    if nnf.target_width > MAX_CANVAS_DIM || nnf.target_height > MAX_CANVAS_DIM {
        // Canvas::new would clamp the axis and the vote loop
        // would index past the clamped buffer.
        return None;
    }
    let (tw, th) = (nnf.target_width as usize, nnf.target_height as usize);
    let n = tw.checked_mul(th)?;
    if n == 0 || n > MAX_PATCH_PIXELS || nnf.matches.len() != n || nnf.distances.len() != n {
        return None;
    }
    // The fields are public: a hand-forged field may carry
    // match centres outside the source. Reject those rather
    // than clamping — `sx as i32 + dx` overflows for sx near
    // u32::MAX (debug panic, silently wrong sample in
    // release), and an out-of-range centre is a corrupt
    // field, not a vote to salvage.
    if nnf
        .matches
        .iter()
        .any(|&(sx, sy)| sx >= source.width || sy >= source.height)
    {
        return None;
    }
    // Forged radius/distances refuse instead of clamping /
    // being ignored (proof17).
    if nnf.radius > MAX_PATCH_RADIUS || nnf.distances.iter().any(|&d| !valid_distance(d)) {
        return None;
    }
    let (sw, sh) = (source.width as usize, source.height as usize);
    let r = nnf.radius as i32;
    let mut acc = [
        vec![0.0f64; n],
        vec![0.0f64; n],
        vec![0.0f64; n],
        vec![0.0f64; n],
    ];
    let mut count = vec![0.0f64; n];
    for y in 0..th as i32 {
        for x in 0..tw as i32 {
            let (sx, sy) = nnf.matches[y as usize * tw + x as usize];
            for dy in -r..=r {
                let oy = y + dy;
                if oy < 0 || oy >= th as i32 {
                    continue;
                }
                let iy = (sy as i32 + dy).clamp(0, sh as i32 - 1) as usize;
                for dx in -r..=r {
                    let ox = x + dx;
                    if ox < 0 || ox >= tw as i32 {
                        continue;
                    }
                    let ix = (sx as i32 + dx).clamp(0, sw as i32 - 1) as usize;
                    let oi = oy as usize * tw + ox as usize;
                    for ch in 0..4 {
                        acc[ch][oi] += rs[ch][iy * sw + ix] as f64;
                    }
                    count[oi] += 1.0;
                }
            }
        }
    }
    let mut out = Canvas::new(nnf.target_width, nnf.target_height, 0);
    for i in 0..n {
        out.pixels[i] = if count[i] > 0.0 {
            pack_premultiplied([
                acc[0][i] / count[i],
                acc[1][i] / count[i],
                acc[2][i] / count[i],
                acc[3][i] / count[i],
            ])
        } else {
            0
        };
    }
    Some(out)
}

/// Synthesise a `width`x`height` texture from `sample` by
/// texture optimisation: seed the output with random sample
/// patches, then alternate PatchMatch (output patches ->
/// sample) with vote reconstruction for `rounds` rounds.
/// Deterministic for a given `seed`.
pub fn synthesize_texture(
    sample: &Canvas,
    width: u32,
    height: u32,
    radius: u32,
    rounds: u32,
    seed: u64,
) -> Option<Canvas> {
    if width == 0 || height == 0 || width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
        // Refuse rather than silently synthesising a clamped
        // (smaller) texture than requested.
        return None;
    }
    if (width as u64) * (height as u64) > MAX_PATCH_PIXELS as u64 {
        return None;
    }
    if radius > MAX_PATCH_RADIUS || rounds == 0 || rounds > 32 {
        return None;
    }
    rgb(sample)?;
    let mut rng = Rng::new(seed);
    // Seed: tile random sample patches (with the vote step
    // smoothing the seams in later rounds).
    let mut current = Canvas::new(width, height, 0);
    for px in current.pixels.iter_mut() {
        let sx = rng.below(sample.width);
        let sy = rng.below(sample.height);
        *px = sample.pixels[(sy * sample.width + sx) as usize];
    }
    for round in 0..rounds {
        let nnf = patchmatch(
            sample,
            &current,
            radius,
            5,
            seed.wrapping_add(round as u64 * 0x2545),
        )?;
        current = reconstruct(sample, &nnf)?;
    }
    Some(current)
}

/// Criminisi exemplar-based inpainting. `hole` marks pixels
/// to fill (`true` = hole), same length as the pixel
/// buffer. Each step picks the fill-front pixel with the
/// highest confidence x data priority and copies the
/// best-matching fully-known source patch over its hole
/// pixels. Returns `None` when the hole covers everything
/// (no source material) or work caps trip; a hole-free
/// mask returns a copy.
pub fn exemplar_inpaint(canvas: &Canvas, hole: &[bool], patch_radius: u32) -> Option<Canvas> {
    let fields = rgb(canvas)?;
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let n = w * h;
    if hole.len() != n {
        return None;
    }
    // Validate before the hole-free shortcut (proof25):
    // it accepted any radius and returned alpha-0 stored
    // RGB residue verbatim.
    if patch_radius == 0 || patch_radius > MAX_PATCH_RADIUS {
        return None;
    }
    let hole_count = hole.iter().filter(|&&x| x).count();
    if hole_count == 0 {
        let mut out = canvas.clone();
        for px in out.pixels.iter_mut() {
            if *px >> 24 == 0 {
                *px = 0;
            }
        }
        return Some(out);
    }
    if hole_count == n {
        return None;
    }
    // No visible source material: filling from fully
    // transparent known pixels would fabricate opaque
    // content from nothing (proof17).
    if canvas
        .pixels
        .iter()
        .zip(hole.iter())
        .all(|(&px, &is_hole)| is_hole || px >> 24 == 0)
    {
        return None;
    }
    let r = patch_radius as i32;
    let patch_area = (2 * r as usize + 1).pow(2);
    // Each fill step searches all source centres and
    // compares a whole patch at each, and there can be up
    // to hole_count steps (each fills at least one pixel).
    // Charge hole * n * patch_area: dividing patch_area
    // back out understated the work by up to 1089x at
    // radius 16.
    let work = hole_count.checked_mul(n)?.checked_mul(patch_area)?;
    if work > 1_073_741_824 {
        return None;
    }
    let mut image = fields;
    let mut known: Vec<bool> = hole.iter().map(|&x| !x).collect();
    let mut confidence: Vec<f32> = known.iter().map(|&k| if k { 1.0 } else { 0.0 }).collect();
    let idx = |x: i32, y: i32| y as usize * w + x as usize;
    let mut remaining = hole_count;
    while remaining > 0 {
        // Choose the highest-priority fill-front pixel.
        let mut best: Option<(f32, i32, i32, f32)> = None; // (priority, x, y, confidence)
        for y in 0..h as i32 {
            for x in 0..w as i32 {
                if known[idx(x, y)] {
                    continue;
                }
                // Fill front: a known 4-neighbour.
                let on_front = [(1, 0), (-1, 0), (0, 1), (0, -1)].iter().any(|&(dx, dy)| {
                    let (nx, ny) = (x + dx, y + dy);
                    nx >= 0 && ny >= 0 && nx < w as i32 && ny < h as i32 && known[idx(nx, ny)]
                });
                if !on_front {
                    continue;
                }
                // Confidence: mean confidence over the patch.
                let (mut csum, mut ccnt) = (0.0f32, 0usize);
                for dy in -r..=r {
                    for dx in -r..=r {
                        let (nx, ny) = (x + dx, y + dy);
                        if nx >= 0 && ny >= 0 && nx < w as i32 && ny < h as i32 {
                            csum += confidence[idx(nx, ny)];
                            ccnt += 1;
                        }
                    }
                }
                let conf = csum / ccnt.max(1) as f32;
                // Data term: |isophote . front normal|. The
                // normal is the gradient of the known mask;
                // the isophote is perpendicular to the image
                // gradient estimated from known neighbours.
                let known_at = |xx: i32, yy: i32| -> f32 {
                    if xx < 0 || yy < 0 || xx >= w as i32 || yy >= h as i32 {
                        0.0
                    } else if known[idx(xx, yy)] {
                        1.0
                    } else {
                        0.0
                    }
                };
                let (mut nx, mut ny) = (
                    known_at(x + 1, y) - known_at(x - 1, y),
                    known_at(x, y + 1) - known_at(x, y - 1),
                );
                let nlen = nx.hypot(ny);
                if nlen > 0.0 {
                    nx /= nlen;
                    ny /= nlen;
                }
                let luma_at = |xx: i32, yy: i32| -> f32 {
                    let cx = xx.clamp(0, w as i32 - 1);
                    let cy = yy.clamp(0, h as i32 - 1);
                    let i = idx(cx, cy);
                    0.299 * image[0][i] + 0.587 * image[1][i] + 0.114 * image[2][i]
                };
                let gx = luma_at(x + 1, y) - luma_at(x - 1, y);
                let gy = luma_at(x, y + 1) - luma_at(x, y - 1);
                // Isophote direction: (-gy, gx).
                let data = ((-gy) * nx + gx * ny).abs() + 0.001;
                let priority = conf * data;
                if best.map_or(true, |(bp, _, _, _)| priority > bp) {
                    best = Some((priority, x, y, conf));
                }
            }
        }
        let (_, px, py, conf) = best?;
        // Best fully-known source patch by SSD over the
        // known part of the target patch.
        let mut best_source: Option<(f32, i32, i32)> = None;
        for sy in 0..h as i32 {
            for sx in 0..w as i32 {
                // Source patch must be fully known and inside.
                if sx - r < 0 || sy - r < 0 || sx + r >= w as i32 || sy + r >= h as i32 {
                    continue;
                }
                let mut fully_known = true;
                'check: for dy in -r..=r {
                    for dx in -r..=r {
                        if !known[idx(sx + dx, sy + dy)] {
                            fully_known = false;
                            break 'check;
                        }
                    }
                }
                if !fully_known {
                    continue;
                }
                let mut ssd = 0.0f32;
                let mut compared = 0usize;
                for dy in -r..=r {
                    for dx in -r..=r {
                        let (tx, ty) = (px + dx, py + dy);
                        if tx < 0 || ty < 0 || tx >= w as i32 || ty >= h as i32 {
                            continue;
                        }
                        if !known[idx(tx, ty)] {
                            continue;
                        }
                        for ch in 0..4 {
                            let d = image[ch][idx(tx, ty)] - image[ch][idx(sx + dx, sy + dy)];
                            ssd += d * d;
                        }
                        compared += 1;
                    }
                }
                if compared == 0 {
                    continue;
                }
                let score = ssd / compared as f32;
                if best_source.map_or(true, |(bs, _, _)| score < bs) {
                    best_source = Some((score, sx, sy));
                }
            }
        }
        let (_, sx, sy) = best_source?;
        // Copy hole pixels of the patch from the source.
        for dy in -r..=r {
            for dx in -r..=r {
                let (tx, ty) = (px + dx, py + dy);
                if tx < 0 || ty < 0 || tx >= w as i32 || ty >= h as i32 {
                    continue;
                }
                let ti = idx(tx, ty);
                if !known[ti] {
                    let si = idx(sx + dx, sy + dy);
                    for ch in 0..4 {
                        image[ch][ti] = image[ch][si];
                    }
                    known[ti] = true;
                    confidence[ti] = conf;
                    remaining -= 1;
                }
            }
        }
    }
    // Known pixels are never rewritten (rewriting them
    // through premultiplied fields double-premultiplied
    // semi-transparent pixels); hole pixels take the
    // copied premultiplied RGBA including alpha.
    let mut out = canvas.clone();
    for i in 0..n {
        if hole[i] {
            out.pixels[i] = pack_premultiplied([
                image[0][i] as f64,
                image[1][i] as f64,
                image[2][i] as f64,
                image[3][i] as f64,
            ]);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texture(w: u32, h: u32, seed: u32) -> Canvas {
        // Blotchy deterministic texture: random 4x4 blocks
        // smoothed by averaging with neighbours is overkill;
        // block texture has distinctive patches.
        let mut state = seed.max(1);
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 24) as u32
        };
        let blocks_x = w.div_ceil(4);
        let blocks: Vec<u32> = (0..blocks_x * h.div_ceil(4)).map(|_| next()).collect();
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for y in 0..h {
            for x in 0..w {
                let g = blocks[((y / 4) * blocks_x + x / 4) as usize];
                c.pixels[(y * w + x) as usize] =
                    0xff00_0000 | (g << 16) | (((g * 5) & 0xff) << 8) | (255 - g);
            }
        }
        c
    }

    #[test]
    fn patchmatch_finds_crop_offset() {
        let source = texture(64, 64, 1234);
        // Target = crop at (10, 7), 32x32.
        let mut target = Canvas::new(32, 32, 0);
        for y in 0..32 {
            for x in 0..32 {
                target.pixels[(y * 32 + x) as usize] =
                    source.pixels[((y + 7) * 64 + x + 10) as usize];
            }
        }
        let nnf = patchmatch(&source, &target, 3, 6, 42).unwrap();
        assert!(nnf.mean_distance() < 0.01, "mean {}", nnf.mean_distance());
        // Most interior matches point at the true offset.
        let mut correct = 0;
        let mut total = 0;
        for y in 6..26 {
            for x in 6..26 {
                let ((sx, sy), _) = nnf.at(x, y).unwrap();
                total += 1;
                if sx == x + 10 && sy == y + 7 {
                    correct += 1;
                }
            }
        }
        assert!(correct > total / 2, "{correct}/{total} exact offsets");
        // Reconstruction reproduces the target closely.
        let rebuilt = reconstruct(&source, &nnf).unwrap();
        let diff: u32 = rebuilt
            .pixels
            .iter()
            .zip(&target.pixels)
            .map(|(&a, &b)| {
                let d = ((a >> 8) & 0xff) as i32 - ((b >> 8) & 0xff) as i32;
                d.unsigned_abs()
            })
            .sum();
        assert!(diff / (32 * 32) < 12, "mean diff {}", diff / 1024);
        // Deterministic for a fixed seed.
        let again = patchmatch(&source, &target, 3, 6, 42).unwrap();
        assert_eq!(nnf.matches, again.matches);
        // Exhaustive search agrees at the centre.
        let (sx, sy, d) = nearest_patch(&source, &target, 16, 16, 3).unwrap();
        assert_eq!((sx, sy), (26, 23));
        assert!(d < 1e-9);
        assert!(patch_distance(&target, 16, 16, &source, 26, 23, 3).unwrap() < 1e-9);
        assert!(patch_distance(&target, 16, 16, &source, 0, 0, 3).unwrap() > 0.001);
    }

    #[test]
    fn exemplar_inpaint_continues_stripes() {
        // Horizontal stripes, 8px period, with a hole.
        let mut c = Canvas::new(64, 64, 0xff00_0000);
        for y in 0..64 {
            let g = if (y / 4) % 2 == 0 { 230u32 } else { 30 };
            for x in 0..64 {
                c.pixels[(y * 64 + x) as usize] = 0xff00_0000 | (g << 16) | (g << 8) | g;
            }
        }
        let original = c.clone();
        let mut hole = vec![false; 64 * 64];
        for y in 24..40 {
            for x in 24..40 {
                hole[y * 64 + x] = true;
                c.pixels[y * 64 + x] = 0xffff_00ff; // magenta hole
            }
        }
        let filled = exemplar_inpaint(&c, &hole, 3).unwrap();
        // No magenta left; stripe pattern mostly restored.
        let mut correct = 0;
        for y in 24..40 {
            for x in 24..40 {
                let px = filled.pixels[y * 64 + x];
                assert_ne!(px, 0xffff_00ff);
                if px == original.pixels[y * 64 + x] {
                    correct += 1;
                }
            }
        }
        assert!(correct > 16 * 16 / 2, "{correct}/256 stripe-correct");
        // Outside the hole untouched; empty hole is a copy.
        assert_eq!(filled.pixels[0], original.pixels[0]);
        assert_eq!(
            exemplar_inpaint(&original, &vec![false; 64 * 64], 3).unwrap(),
            original
        );
    }

    #[test]
    fn texture_synthesis_resembles_sample() {
        // Two-colour checker sample.
        let mut sample = Canvas::new(32, 32, 0xff00_0000);
        for y in 0..32 {
            for x in 0..32 {
                let g = if (x / 4 + y / 4) % 2 == 0 { 220u32 } else { 40 };
                sample.pixels[(y * 32 + x) as usize] = 0xff00_0000 | (g << 16) | (g << 8) | g;
            }
        }
        let out = synthesize_texture(&sample, 48, 48, 3, 4, 7).unwrap();
        assert_eq!((out.width, out.height), (48, 48));
        // Output is bimodal like the sample, not grey mush.
        let bright = out
            .pixels
            .iter()
            .filter(|&&p| ((p >> 8) & 0xff) > 180)
            .count();
        let dark = out
            .pixels
            .iter()
            .filter(|&&p| ((p >> 8) & 0xff) < 80)
            .count();
        assert!(bright > 48 * 48 / 5, "bright {bright}");
        assert!(dark > 48 * 48 / 5, "dark {dark}");
        // Deterministic.
        assert_eq!(synthesize_texture(&sample, 48, 48, 3, 4, 7).unwrap(), out);
    }

    #[test]
    fn hostile_inputs_refused_not_panicking() {
        let a = texture(32, 32, 9);
        let mut broken = a.clone();
        broken.pixels.truncate(3);
        assert!(patchmatch(&broken, &a, 3, 5, 1).is_none());
        assert!(patchmatch(&a, &broken, 3, 5, 1).is_none());
        assert!(nearest_patch(&a, &a, 99, 0, 3).is_none());
        assert!(patch_distance(&a, 0, 0, &a, 99, 0, 3).is_none());
        assert!(exemplar_inpaint(&a, &vec![true; 32 * 32], 3).is_none()); // all hole
        assert!(exemplar_inpaint(&a, &vec![false; 10], 3).is_none()); // wrong mask
        assert!(synthesize_texture(&a, 0, 32, 3, 2, 1).is_none());
        assert!(synthesize_texture(&a, 4096, 4096, 3, 2, 1).is_none());
        let nnf = patchmatch(&a, &a, 2, 3, 5).unwrap();
        assert!(nnf.mean_distance() < 0.05);
        let wrong_source = texture(16, 16, 3);
        assert!(reconstruct(&wrong_source, &nnf).is_none());
    }

    #[test]
    fn forged_nnf_refused_not_panicking() {
        // Regression (Glint Leap-13 review): Nnf fields are
        // public; match centres outside the source must be
        // refused. sx near u32::MAX used to overflow
        // `sx as i32 + dx` (debug panic / wrong sample).
        let source = texture(32, 32, 9);
        let base = patchmatch(&source, &source, 2, 3, 5).unwrap();
        assert!(reconstruct(&source, &base).is_some());
        for bad in [(u32::MAX, 0), (0, u32::MAX), (32, 0), (0, 32), (1000, 1000)] {
            let mut nnf = base.clone();
            nnf.matches[0] = bad;
            assert!(reconstruct(&source, &nnf).is_none(), "match {bad:?}");
        }
        // Length-mismatched distances are a corrupt field too.
        let mut nnf = base.clone();
        nnf.distances.truncate(3);
        assert!(reconstruct(&source, &nnf).is_none());
        // Forged radius refuses (proof17; was clamped).
        let mut nnf = base;
        nnf.radius = u32::MAX;
        assert!(reconstruct(&source, &nnf).is_none());
    }

    #[test]
    fn exemplar_work_cap_includes_patch_area() {
        // Regression (Glint Leap-13 review): the work
        // estimate used to divide patch_area back out,
        // understating by up to 1089x at radius 16. This
        // hole passed the old estimate (1024 x 16384) but is
        // ~18B patch comparisons at radius 16.
        let c = texture(128, 128, 3);
        let mut hole = vec![false; 128 * 128];
        for y in 48..80 {
            for x in 48..80 {
                hole[y * 128 + x] = true;
            }
        }
        assert!(exemplar_inpaint(&c, &hole, 16).is_none());
        // The same hole at a small radius is within budget.
        assert!(exemplar_inpaint(&c, &hole, 2).is_some());
    }
}
