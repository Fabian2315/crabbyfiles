//! Superpixels, watershed & region growing (Paint Leap-11).
//!
//! `segment` thresholds and labels connected components, and
//! `selection_mask` has a magic wand — but there was no
//! over-segmentation into perceptually coherent regions, no
//! marker-based watershed, and no adaptive region growing
//! (the wand compares against the seed colour, fixed).
//! Those are the standard pre-processing steps for
//! content-aware selection, background removal and
//! region-based editing, so this module adds them:
//!
//! - **SLIC superpixels** ([`slic`]): k-means in
//!   colour+space with the Achanta et al. local search
//!   window, `compactness` trading colour adherence against
//!   spatial regularity. [`SuperpixelMap`] carries labels
//!   and per-region centres; [`superpixel_mean_canvas`]
//!   renders the mosaic and [`superpixel_boundaries`] the
//!   boundary overlay.
//! - **Region adjacency** ([`region_adjacency`]) and
//!   **similarity merging** ([`merge_similar`]): union-find
//!   over the adjacency graph, collapsing regions whose mean
//!   colours are within a threshold — superpixels to
//!   segments in one step.
//! - **Marker watershed** ([`watershed`]): priority-flood
//!   from caller seeds over the gradient magnitude, the
//!   classic interactive-segmentation primitive.
//! - **Adaptive region growing** ([`region_grow`]): grows
//!   from a seed accepting pixels within tolerance of the
//!   *running region mean* (not just the seed), reporting
//!   count, bounds and mean colour.
//!
//! Hostile-input rules: inconsistent canvases refused,
//! pixel counts capped at [`MAX_SUPERPIXEL_PIXELS`], region
//! and seed counts/iterations refused past caps, no panics.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use crate::canvas::{Canvas, MAX_CANVAS_DIM};
use crate::imaging::is_consistent_canvas;

/// Most pixels one superpixel/watershed pass processes.
pub const MAX_SUPERPIXEL_PIXELS: usize = 4_194_304;
/// Most superpixels requested at once.
pub const MAX_SUPERPIXELS: usize = 16_384;
/// Most SLIC iterations.
pub const MAX_SLIC_ITERATIONS: usize = 50;
/// Most watershed seeds.
pub const MAX_WATERSHED_SEEDS: usize = 65_536;

fn rgb(px: u32) -> [f32; 3] {
    // Premultiplied: stored RGB under alpha 0 is invisible and
    // must not steer clustering, watershed gradients, region
    // growing, or mean colours.
    let a = ((px >> 24) & 0xff) as f32 / 255.0;
    [
        ((px >> 16) & 0xff) as f32 * a,
        ((px >> 8) & 0xff) as f32 * a,
        (px & 0xff) as f32 * a,
    ]
}

fn luma(px: u32) -> f32 {
    let [r, g, b] = rgb(px);
    0.299 * r + 0.587 * g + 0.114 * b
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_SUPERPIXEL_PIXELS
}

/// One superpixel's summary.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SuperpixelCenter {
    pub x: f32,
    pub y: f32,
    /// Mean colour, opaque ARGB.
    pub color: u32,
    pub count: usize,
}

/// A labelled over-segmentation.
#[derive(Clone, Debug, PartialEq)]
pub struct SuperpixelMap {
    pub width: u32,
    pub height: u32,
    /// Row-major region label per pixel, `0..centers.len()`.
    pub labels: Vec<u32>,
    pub centers: Vec<SuperpixelCenter>,
}

impl SuperpixelMap {
    pub fn region_count(&self) -> usize {
        self.centers.len()
    }

    fn consistent(&self) -> bool {
        self.width >= 1
            && self.height >= 1
            && self.width <= MAX_CANVAS_DIM
            && self.height <= MAX_CANVAS_DIM
            && self.labels.len() as u64 == self.width as u64 * self.height as u64
            && self.labels.len() <= MAX_SUPERPIXEL_PIXELS
    }

    /// Label histogram, or `None` when a label points
    /// past the centre list. Forged labels were rendered
    /// black inside a `Some` and clamped into the last
    /// region on merge (proof round 11); adjacency /
    /// boundaries keep the loose `consistent` check so
    /// watershed label maps still work there.
    fn label_histogram(&self) -> Option<Vec<usize>> {
        let mut hist = vec![0usize; self.centers.len()];
        for &label in &self.labels {
            *hist.get_mut(label as usize)? += 1;
        }
        Some(hist)
    }

    /// Centres agree with the label map: every label in
    /// range, each centre's `count` equal to its label
    /// histogram (a forged count saturated merged
    /// colours), positions finite.
    fn centers_consistent(&self) -> bool {
        self.consistent()
            && !self.centers.is_empty()
            && self
                .centers
                .iter()
                .all(|c| c.x.is_finite() && c.y.is_finite())
            && self
                .label_histogram()
                .is_some_and(|hist| hist.iter().zip(&self.centers).all(|(n, c)| *n == c.count))
    }
}

/// SLIC superpixels: approximately `k` regions
/// (`1..=`[`MAX_SUPERPIXELS`], capped by the pixel count),
/// `compactness` in `0.1..=100` (typical 5–20; higher
/// = more regular shapes, lower = tighter colour adherence),
/// `iterations` in `1..=`[`MAX_SLIC_ITERATIONS`]
/// (10 is plenty); outside is refused (proof20).
/// Centres start on a regular grid nudged
/// to the lowest-gradient pixel in their 3×3 neighbourhood,
/// per the original paper. Empty regions are dropped and
/// labels compacted, so the returned count may be under `k`
/// on tiny/flat images. `None` on an inconsistent or
/// oversized canvas.
pub fn slic(
    canvas: &Canvas,
    k: usize,
    compactness: f32,
    iterations: usize,
) -> Option<SuperpixelMap> {
    if !canvas_ok(canvas)
        || !(1..=MAX_SUPERPIXELS).contains(&k)
        || !(0.1..=100.0).contains(&compactness)
        || !(1..=MAX_SLIC_ITERATIONS).contains(&iterations)
    {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let n = w * h;
    let k = k.min(n);
    // Work cap: pixels x iterations bounded (the search
    // windows revisit each pixel a few times per round).
    let iterations = iterations.min((67_108_864usize / n.max(1)).max(1));
    // Grid step for ~k centres.
    let step = ((n as f32 / k as f32).sqrt()).max(1.0);
    let cols = ((w as f32 / step).ceil() as usize).max(1);
    let rows = ((h as f32 / step).ceil() as usize).max(1);
    // Gradient magnitude for centre nudging.
    let gradient = |x: usize, y: usize| -> f32 {
        let xm = x.saturating_sub(1);
        let xp = (x + 1).min(w - 1);
        let ym = y.saturating_sub(1);
        let yp = (y + 1).min(h - 1);
        let dx = luma(canvas.pixels[y * w + xp]) - luma(canvas.pixels[y * w + xm]);
        let dy = luma(canvas.pixels[yp * w + x]) - luma(canvas.pixels[ym * w + x]);
        dx * dx + dy * dy
    };
    // Centre state: x, y, r, g, b.
    let mut centers: Vec<[f32; 5]> = Vec::new();
    for row in 0..rows {
        for col in 0..cols {
            if centers.len() >= MAX_SUPERPIXELS {
                break;
            }
            let cx = (((col as f32 + 0.5) * step) as usize).min(w - 1);
            let cy = (((row as f32 + 0.5) * step) as usize).min(h - 1);
            let (mut bx, mut by, mut bg) = (cx, cy, f32::INFINITY);
            for yy in cy.saturating_sub(1)..=(cy + 1).min(h - 1) {
                for xx in cx.saturating_sub(1)..=(cx + 1).min(w - 1) {
                    let g = gradient(xx, yy);
                    if g < bg {
                        bg = g;
                        bx = xx;
                        by = yy;
                    }
                }
            }
            let [r, g, b] = rgb(canvas.pixels[by * w + bx]);
            centers.push([bx as f32, by as f32, r, g, b]);
        }
    }
    let region_count = centers.len();
    let mut labels = vec![u32::MAX; n];
    let mut distances = vec![f32::INFINITY; n];
    // Spatial weight: (compactness / step)^2 folded into the
    // squared-distance comparison.
    let spatial_weight = (compactness / step) * (compactness / step);
    let search = (2.0 * step).ceil() as i32;
    for _ in 0..iterations {
        distances.fill(f32::INFINITY);
        for (ci, centre) in centers.iter().enumerate() {
            let x0 = ((centre[0] as i32) - search).max(0) as usize;
            let x1 = ((centre[0] as i32) + search).min(w as i32 - 1) as usize;
            let y0 = ((centre[1] as i32) - search).max(0) as usize;
            let y1 = ((centre[1] as i32) + search).min(h as i32 - 1) as usize;
            for y in y0..=y1 {
                for x in x0..=x1 {
                    let [r, g, b] = rgb(canvas.pixels[y * w + x]);
                    let dc =
                        (r - centre[2]).powi(2) + (g - centre[3]).powi(2) + (b - centre[4]).powi(2);
                    let ds = (x as f32 - centre[0]).powi(2) + (y as f32 - centre[1]).powi(2);
                    let d = dc + ds * spatial_weight;
                    let idx = y * w + x;
                    if d < distances[idx] {
                        distances[idx] = d;
                        labels[idx] = ci as u32;
                    }
                }
            }
        }
        // Any pixel outside every search window (possible at
        // corners with a coarse grid) takes its nearest
        // centre by the same metric, exhaustively but rarely.
        for idx in 0..n {
            if labels[idx] == u32::MAX {
                let (x, y) = (idx % w, idx / w);
                let [r, g, b] = rgb(canvas.pixels[idx]);
                let mut best = 0usize;
                let mut best_d = f32::INFINITY;
                for (ci, centre) in centers.iter().enumerate() {
                    let dc =
                        (r - centre[2]).powi(2) + (g - centre[3]).powi(2) + (b - centre[4]).powi(2);
                    let ds = (x as f32 - centre[0]).powi(2) + (y as f32 - centre[1]).powi(2);
                    let d = dc + ds * spatial_weight;
                    if d < best_d {
                        best_d = d;
                        best = ci;
                    }
                }
                labels[idx] = best as u32;
            }
        }
        // Recompute centres as cluster means.
        let mut sums = vec![[0f64; 5]; region_count];
        let mut counts = vec![0usize; region_count];
        for idx in 0..n {
            let ci = labels[idx] as usize;
            let [r, g, b] = rgb(canvas.pixels[idx]);
            sums[ci][0] += (idx % w) as f64;
            sums[ci][1] += (idx / w) as f64;
            sums[ci][2] += r as f64;
            sums[ci][3] += g as f64;
            sums[ci][4] += b as f64;
            counts[ci] += 1;
        }
        for ci in 0..region_count {
            if counts[ci] > 0 {
                for ch in 0..5 {
                    centers[ci][ch] = (sums[ci][ch] / counts[ci] as f64) as f32;
                }
            }
        }
    }
    // Compact labels, dropping empty regions.
    let mut remap = vec![u32::MAX; region_count];
    let mut out_centers: Vec<SuperpixelCenter> = Vec::new();
    let mut counts = vec![0usize; region_count];
    for &label in &labels {
        counts[label as usize] += 1;
    }
    for ci in 0..region_count {
        if counts[ci] > 0 {
            remap[ci] = out_centers.len() as u32;
            let c = centers[ci];
            let ch = |v: f32| v.round().clamp(0.0, 255.0) as u32;
            out_centers.push(SuperpixelCenter {
                x: c[0],
                y: c[1],
                color: 0xff00_0000 | (ch(c[2]) << 16) | (ch(c[3]) << 8) | ch(c[4]),
                count: counts[ci],
            });
        }
    }
    for label in &mut labels {
        *label = remap[*label as usize];
    }
    Some(SuperpixelMap {
        width: canvas.width,
        height: canvas.height,
        labels,
        centers: out_centers,
    })
}

/// Mosaic render: every pixel replaced by its region's mean
/// colour. `None` on an inconsistent map.
pub fn superpixel_mean_canvas(map: &SuperpixelMap) -> Option<Canvas> {
    if !map.consistent() || map.label_histogram().is_none() {
        return None;
    }
    let mut out = Canvas::new(map.width, map.height, 0xff00_0000);
    for (i, &label) in map.labels.iter().enumerate() {
        let color = map.centers[label as usize].color;
        // Alpha-0 centre RGB is invisible, never a colour.
        out.pixels[i] = if color >> 24 == 0 { 0 } else { color };
    }
    Some(out)
}

/// Boundary overlay: `canvas` with region-boundary pixels
/// (a pixel whose right or lower neighbour has a different
/// label) painted `boundary_color`. `None` when sizes
/// disagree or either input is inconsistent.
pub fn superpixel_boundaries(
    canvas: &Canvas,
    map: &SuperpixelMap,
    boundary_color: u32,
) -> Option<Canvas> {
    if !canvas_ok(canvas)
        || !map.consistent()
        || canvas.width != map.width
        || canvas.height != map.height
    {
        return None;
    }
    let (w, h) = (map.width as usize, map.height as usize);
    let mut out = canvas.clone();
    for y in 0..h {
        for x in 0..w {
            let label = map.labels[y * w + x];
            let right = x + 1 < w && map.labels[y * w + x + 1] != label;
            let down = y + 1 < h && map.labels[(y + 1) * w + x] != label;
            if right || down {
                out.pixels[y * w + x] = boundary_color;
            }
        }
    }
    Some(out)
}

/// One adjacency between two regions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adjacency {
    pub a: u32,
    pub b: u32,
    /// Shared border length in pixel edges.
    pub border: usize,
}

/// Region adjacency graph of a label map: every pair of
/// regions sharing a 4-connected border, with border length,
/// sorted by `(a, b)`. Works on any label map (superpixels,
/// watershed output wrapped in a map, components), not just
/// SLIC output.
pub fn region_adjacency(map: &SuperpixelMap) -> Vec<Adjacency> {
    if !map.consistent() {
        return Vec::new();
    }
    let (w, h) = (map.width as usize, map.height as usize);
    let mut borders: HashMap<(u32, u32), usize> = HashMap::new();
    let mut add = |a: u32, b: u32| {
        if a != b {
            let key = if a < b { (a, b) } else { (b, a) };
            *borders.entry(key).or_insert(0) += 1;
        }
    };
    for y in 0..h {
        for x in 0..w {
            let label = map.labels[y * w + x];
            if x + 1 < w {
                add(label, map.labels[y * w + x + 1]);
            }
            if y + 1 < h {
                add(label, map.labels[(y + 1) * w + x]);
            }
        }
    }
    let mut out: Vec<Adjacency> = borders
        .into_iter()
        .map(|((a, b), border)| Adjacency { a, b, border })
        .collect();
    out.sort_by_key(|e| (e.a, e.b));
    out
}

/// Merge adjacent regions whose mean colours are within
/// `threshold` (RGB Euclidean distance, `0..=442`):
/// union-find over the adjacency graph, then relabel
/// compactly and recompute centres as count-weighted
/// means. Returns the merged map; region count only ever
/// shrinks. An inconsistent map or out-of-range threshold
/// yields the empty refusal map (proof20).
pub fn merge_similar(map: &SuperpixelMap, threshold: f32) -> SuperpixelMap {
    if !map.centers_consistent() || !(0.0..=442.0).contains(&threshold) {
        return SuperpixelMap {
            width: 0,
            height: 0,
            labels: Vec::new(),
            centers: Vec::new(),
        };
    }
    let n = map.centers.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    for edge in region_adjacency(map) {
        let (a, b) = (edge.a as usize, edge.b as usize);
        if a >= n || b >= n {
            continue;
        }
        let ca = rgb(map.centers[a].color);
        let cb = rgb(map.centers[b].color);
        let d =
            ((ca[0] - cb[0]).powi(2) + (ca[1] - cb[1]).powi(2) + (ca[2] - cb[2]).powi(2)).sqrt();
        if d <= threshold {
            let (ra, rb) = (find(&mut parent, a), find(&mut parent, b));
            if ra != rb {
                parent[rb.max(ra)] = rb.min(ra);
            }
        }
    }
    // Compact roots in first-seen order.
    let mut root_to_new: HashMap<usize, u32> = HashMap::new();
    let mut labels = Vec::with_capacity(map.labels.len());
    for &label in &map.labels {
        let root = find(&mut parent, (label as usize).min(n - 1));
        let next = root_to_new.len() as u32;
        labels.push(*root_to_new.entry(root).or_insert(next));
    }
    let merged_count = root_to_new.len();
    let mut sums = vec![[0f64; 5]; merged_count];
    let mut counts = vec![0usize; merged_count];
    let w = map.width as usize;
    // Colour sums come from region means weighted by count;
    // position sums from the label map directly.
    for (i, &label) in labels.iter().enumerate() {
        let li = label as usize;
        sums[li][0] += (i % w) as f64;
        sums[li][1] += (i / w) as f64;
        counts[li] += 1;
    }
    let mut colour_sums = vec![[0f64; 3]; merged_count];
    for (old, centre) in map.centers.iter().enumerate() {
        let root = find(&mut parent, old);
        if let Some(&new) = root_to_new.get(&root) {
            let c = rgb(centre.color);
            for ch in 0..3 {
                colour_sums[new as usize][ch] += c[ch] as f64 * centre.count as f64;
            }
        }
    }
    let centers = (0..merged_count)
        .map(|i| {
            let count = counts[i].max(1);
            let ch = |v: f64| (v / count as f64).round().clamp(0.0, 255.0) as u32;
            SuperpixelCenter {
                x: (sums[i][0] / count as f64) as f32,
                y: (sums[i][1] / count as f64) as f32,
                color: 0xff00_0000
                    | (ch(colour_sums[i][0]) << 16)
                    | (ch(colour_sums[i][1]) << 8)
                    | ch(colour_sums[i][2]),
                count: counts[i],
            }
        })
        .collect();
    SuperpixelMap {
        width: map.width,
        height: map.height,
        labels,
        centers,
    }
}

/// Marker watershed: flood from `seeds` (`(x, y, label)`,
/// labels are caller's, any `u32`) over the gradient
/// magnitude surface, lowest gradient first (priority
/// flood), 4-connected. Every pixel takes the label of the
/// seed whose flood reaches it first, so boundaries settle
/// on gradient ridges. Returns row-major labels, or `None`
/// on an inconsistent canvas, no seeds, seeds past
/// [`MAX_WATERSHED_SEEDS`], an out-of-bounds seed, or a
/// duplicate seed coordinate (proof24: none of these are
/// truncated/dropped into a complete-looking flood).
pub fn watershed(canvas: &Canvas, seeds: &[(u32, u32, u32)]) -> Option<Vec<u32>> {
    if !canvas_ok(canvas) || seeds.len() > MAX_WATERSHED_SEEDS {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    if seeds
        .iter()
        .any(|&(x, y, _)| x as usize >= w || y as usize >= h)
    {
        return None;
    }
    // Gradient magnitude (Sobel on luma), scaled to u32 keys.
    let field: Vec<f32> = canvas.pixels.iter().map(|&px| luma(px)).collect();
    let gradient = |x: usize, y: usize| -> u32 {
        let xm = x.saturating_sub(1);
        let xp = (x + 1).min(w - 1);
        let ym = y.saturating_sub(1);
        let yp = (y + 1).min(h - 1);
        let gx = (field[ym * w + xp] + 2.0 * field[y * w + xp] + field[yp * w + xp])
            - (field[ym * w + xm] + 2.0 * field[y * w + xm] + field[yp * w + xm]);
        let gy = (field[yp * w + xm] + 2.0 * field[yp * w + x] + field[yp * w + xp])
            - (field[ym * w + xm] + 2.0 * field[ym * w + x] + field[ym * w + xp]);
        ((gx * gx + gy * gy).sqrt() * 16.0) as u32
    };
    let mut labels = vec![u32::MAX; w * h];
    // Visited is tracked separately: u32::MAX is a legitimate
    // caller label, not only the unfilled sentinel.
    let mut visited = vec![false; w * h];
    // (gradient, insertion order, index, label) min-heap via Reverse.
    let mut heap: BinaryHeap<Reverse<(u32, u64, usize, u32)>> = BinaryHeap::new();
    let mut order = 0u64;
    let mut seeded = 0usize;
    for &(x, y, label) in seeds {
        let idx = y as usize * w + x as usize;
        if visited[idx] {
            return None;
        }
        visited[idx] = true;
        labels[idx] = label;
        heap.push(Reverse((
            gradient(x as usize, y as usize),
            order,
            idx,
            label,
        )));
        order += 1;
        seeded += 1;
    }
    if seeded == 0 {
        return None;
    }
    while let Some(Reverse((_, _, idx, label))) = heap.pop() {
        if labels[idx] != label {
            continue;
        }
        let (x, y) = (idx % w, idx / w);
        for (nx, ny) in [
            (x.wrapping_sub(1), y),
            (x + 1, y),
            (x, y.wrapping_sub(1)),
            (x, y + 1),
        ] {
            if nx >= w || ny >= h {
                continue;
            }
            let nidx = ny * w + nx;
            if !visited[nidx] {
                visited[nidx] = true;
                labels[nidx] = label;
                heap.push(Reverse((gradient(nx, ny), order, nidx, label)));
                order += 1;
            }
        }
    }
    Some(labels)
}

/// Outcome of [`region_grow`].
#[derive(Clone, Debug, PartialEq)]
pub struct GrownRegion {
    /// Row-major membership mask.
    pub mask: Vec<bool>,
    pub count: usize,
    /// Inclusive bounds `(min_x, min_y, max_x, max_y)`.
    pub bounds: (u32, u32, u32, u32),
    /// Mean colour of the region, opaque ARGB.
    pub mean_color: u32,
}

/// Adaptive region growing from `(seed_x, seed_y)`: a
/// neighbour joins when its RGB distance to the region's
/// *running mean* is within `tolerance` (
/// `0..=442`), so the region can follow a gradual ramp the
/// fixed-seed wand would stop on — and, honestly, can also
/// leak across a soft edge for the same reason; tolerance
/// is the control. 4- or 8-connectivity. `None` on an
/// inconsistent canvas, out-of-bounds seed, or tolerance
/// outside `0..=442` (proof20).
pub fn region_grow(
    canvas: &Canvas,
    seed_x: u32,
    seed_y: u32,
    tolerance: f32,
    eight_connected: bool,
) -> Option<GrownRegion> {
    if !canvas_ok(canvas) || seed_x >= canvas.width || seed_y >= canvas.height {
        return None;
    }
    if !(0.0..=442.0).contains(&tolerance) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut mask = vec![false; w * h];
    let seed_idx = seed_y as usize * w + seed_x as usize;
    mask[seed_idx] = true;
    let mut stack = vec![seed_idx];
    let mut sum = {
        let c = rgb(canvas.pixels[seed_idx]);
        [c[0] as f64, c[1] as f64, c[2] as f64]
    };
    let mut count = 1usize;
    let (mut min_x, mut min_y) = (seed_x, seed_y);
    let (mut max_x, mut max_y) = (seed_x, seed_y);
    // Rejected neighbours are re-examined when another
    // neighbour joins (the mean has moved by then); each
    // accepted pixel checks its neighbourhood once, so
    // total checks stay O(n) with a degree-sized constant.
    while let Some(idx) = stack.pop() {
        let (x, y) = (idx % w, idx / w);
        let mean = [
            (sum[0] / count as f64) as f32,
            (sum[1] / count as f64) as f32,
            (sum[2] / count as f64) as f32,
        ];
        let neighbours: [(i32, i32); 8] = [
            (-1, 0),
            (1, 0),
            (0, -1),
            (0, 1),
            (-1, -1),
            (-1, 1),
            (1, -1),
            (1, 1),
        ];
        let take = if eight_connected { 8 } else { 4 };
        for &(dx, dy) in neighbours.iter().take(take) {
            let nx = x as i32 + dx;
            let ny = y as i32 + dy;
            if nx < 0 || ny < 0 || nx >= w as i32 || ny >= h as i32 {
                continue;
            }
            let nidx = ny as usize * w + nx as usize;
            if mask[nidx] {
                continue;
            }
            let c = rgb(canvas.pixels[nidx]);
            let d =
                ((c[0] - mean[0]).powi(2) + (c[1] - mean[1]).powi(2) + (c[2] - mean[2]).powi(2))
                    .sqrt();
            if d <= tolerance {
                mask[nidx] = true;
                count += 1;
                for ch in 0..3 {
                    sum[ch] += c[ch] as f64;
                }
                min_x = min_x.min(nx as u32);
                max_x = max_x.max(nx as u32);
                min_y = min_y.min(ny as u32);
                max_y = max_y.max(ny as u32);
                stack.push(nidx);
            }
        }
    }
    let ch = |v: f64| (v / count as f64).round().clamp(0.0, 255.0) as u32;
    Some(GrownRegion {
        mask,
        count,
        bounds: (min_x, min_y, max_x, max_y),
        mean_color: 0xff00_0000 | (ch(sum[0]) << 16) | (ch(sum[1]) << 8) | ch(sum[2]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn halves() -> Canvas {
        let mut c = Canvas::new(40, 30, 0xffff_0000);
        for y in 0..30 {
            for x in 20..40 {
                c.pixels[(y * 40 + x) as usize] = 0xff00_00ff;
            }
        }
        c
    }

    #[test]
    fn slic_labels_cover_and_respect_colour_edge() {
        let c = halves();
        let map = slic(&c, 20, 10.0, 10).unwrap();
        assert!(map.region_count() >= 8 && map.region_count() <= 40);
        assert_eq!(map.labels.len(), 40 * 30);
        assert_eq!(map.centers.iter().map(|c| c.count).sum::<usize>(), 40 * 30);
        // No region should straddle the red/blue edge much:
        // each centre colour is near-pure red or blue.
        for centre in &map.centers {
            let [r, _g, b] = rgb(centre.color);
            assert!(r > 200.0 || b > 200.0, "{centre:?}");
        }
        let mosaic = superpixel_mean_canvas(&map).unwrap();
        assert_eq!(mosaic.pixels.len(), 40 * 30);
        let overlay = superpixel_boundaries(&c, &map, 0xff00_ff00).unwrap();
        assert!(overlay.pixels.iter().any(|&p| p == 0xff00_ff00));
    }

    #[test]
    fn slic_flat_and_tiny() {
        let flat = Canvas::new(16, 16, 0xff80_8080);
        let map = slic(&flat, 9, 10.0, 5).unwrap();
        assert!(map.region_count() >= 1);
        let tiny = Canvas::new(1, 1, 0xffff_ffff);
        assert!(slic(&tiny, 100, f32::NAN, 0).is_none());
        let map = slic(&tiny, 100, 10.0, 5).unwrap();
        assert_eq!(map.region_count(), 1);
        let bad = Canvas {
            width: 5,
            height: 5,
            pixels: vec![0; 3],
        };
        assert!(slic(&bad, 4, 10.0, 5).is_none());
    }

    #[test]
    fn adjacency_and_merge() {
        let c = halves();
        let map = slic(&c, 20, 10.0, 10).unwrap();
        let edges = region_adjacency(&map);
        assert!(!edges.is_empty());
        assert!(edges.iter().all(|e| e.a < e.b && e.border >= 1));
        // Merging with a generous threshold collapses each
        // half to one region: exactly 2 remain.
        let merged = merge_similar(&map, 60.0);
        assert_eq!(merged.region_count(), 2, "{:?}", merged.centers);
        // Zero threshold merges only identical means.
        let unmerged = merge_similar(&map, 0.0);
        assert!(unmerged.region_count() <= map.region_count());
        assert_eq!(
            merged.centers.iter().map(|c| c.count).sum::<usize>(),
            40 * 30
        );
    }

    #[test]
    fn watershed_splits_on_edge() {
        let c = halves();
        let labels = watershed(&c, &[(5, 15, 1), (35, 15, 2)]).unwrap();
        assert_eq!(labels.len(), 40 * 30);
        // Boundary near x=20.
        assert_eq!(labels[15 * 40 + 2], 1);
        assert_eq!(labels[15 * 40 + 37], 2);
        let boundary_x = (0..40).find(|&x| labels[15 * 40 + x] == 2).unwrap();
        assert!((18..=22).contains(&boundary_x), "boundary {boundary_x}");
        assert!(watershed(&c, &[]).is_none());
        assert!(watershed(&c, &[(999, 999, 1)]).is_none());
    }

    #[test]
    fn region_grow_adaptive_and_bounded() {
        let c = halves();
        let region = region_grow(&c, 5, 15, 30.0, false).unwrap();
        assert_eq!(region.count, 20 * 30);
        assert_eq!(region.bounds, (0, 0, 19, 29));
        assert_eq!(region.mean_color, 0xffff_0000);
        // Zero tolerance on a flat area still grows it all.
        assert_eq!(region_grow(&c, 35, 15, 0.0, true).unwrap().count, 600);
        assert!(region_grow(&c, 40, 0, 10.0, false).is_none());
        // Gradient ramp: adaptive mean follows further than a
        // fixed seed comparison would (tolerance 40 vs ramp
        // of 4/px over 60px = 240 total).
        let mut ramp = Canvas::new(60, 4, 0xff00_0000);
        for y in 0..4 {
            for x in 0..60u32 {
                let v = (x * 4).min(255);
                ramp.pixels[(y * 60 + x) as usize] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let grown = region_grow(&ramp, 0, 0, 40.0, false).unwrap();
        // Fixed-seed comparison would stop at x=5
        // (sqrt(3)*4x <= 40); the running mean follows
        // roughly twice as far before lagging too much.
        assert!(grown.bounds.2 >= 9, "bounds {:?}", grown.bounds);
    }
}
