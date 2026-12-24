//! Segmentation & region analysis (Paint Leap-8).
//!
//! The magic wand (`imaging`) finds one region from a seed;
//! nothing analysed the whole image's regions. This module
//! adds:
//!
//! - **Global thresholds**: Otsu ([`otsu_threshold`], max
//!   between-class variance) and the triangle method
//!   ([`triangle_threshold`], for skewed histograms where
//!   Otsu fails), plus an effectiveness score so a caller
//!   can tell a bimodal image from a flat one.
//! - **Adaptive threshold** ([`adaptive_threshold`]): local
//!   mean (summed-area table) or Gaussian-weighted mean
//!   minus an offset — the document-scan workhorse.
//! - **Connected components** ([`connected_components`]):
//!   two-pass union-find labelling, 4- or 8-connectivity,
//!   with per-region area / bbox / centroid / perimeter /
//!   mean luma, sorted largest first, plus a deterministic
//!   colourised label view ([`colorize_labels`]).
//! - **Boundary tracing** ([`trace_boundary`]):
//!   Moore–Neighbour outer contour of the first foreground
//!   region in scan order.
//! - **Convex hull** ([`convex_hull`], monotone chain) with
//!   area/perimeter and region **solidity**
//!   ([`foreground_solidity`]).
//! - **Exact Euclidean distance transform**
//!   ([`distance_transform`], Felzenszwalb–Huttenlocher
//!   separable parabola envelope) — distance from every
//!   foreground pixel to the nearest background, the basis
//!   for watershed seeds, stroke-width estimation and
//!   glow/feather falloffs.
//!
//! Honest limits: foreground is luma-over-black above a
//! threshold (colour segmentation is the wand's job);
//! component stats are capped at [`MAX_REPORTED_COMPONENTS`]
//! (the total count is still exact); the boundary is the
//! outer contour only (holes are not traced); distances
//! are pixel-centre Euclidean, capped at the canvas
//! diagonal when there is no background at all.
//!
//! Hostile-input rules: inconsistent canvases refused,
//! parameters clamped, allocations bounded by
//! [`MAX_SEGMENT_PIXELS`], no panics, deterministic.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;
use crate::morphology::luma;

/// Largest canvas (pixels) segmentation will process.
pub const MAX_SEGMENT_PIXELS: usize = 33_554_432;
/// Most component stat rows returned (count stays exact).
pub const MAX_REPORTED_COMPONENTS: usize = 4096;
/// Most boundary points returned.
pub const MAX_BOUNDARY_POINTS: usize = 262_144;
/// Largest adaptive-threshold radius.
pub const MAX_ADAPTIVE_RADIUS: u32 = 256;

fn usable(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_SEGMENT_PIXELS
}

fn luma_hist(canvas: &Canvas) -> [u64; 256] {
    let mut hist = [0u64; 256];
    for &px in &canvas.pixels {
        hist[(luma(px).round() as i32).clamp(0, 255) as usize] += 1;
    }
    hist
}

/// Otsu threshold and its effectiveness η ∈ [0, 1]
/// (between-class variance / total variance; near 1 means
/// cleanly bimodal, near 0 means thresholding is guessing).
pub fn otsu_threshold(canvas: &Canvas) -> Option<(u8, f32)> {
    if !usable(canvas) {
        return None;
    }
    let hist = luma_hist(canvas);
    let total = canvas.pixels.len() as f64;
    let sum: f64 = hist
        .iter()
        .enumerate()
        .map(|(i, &n)| i as f64 * n as f64)
        .sum();
    let mean = sum / total;
    let var_total: f64 = hist
        .iter()
        .enumerate()
        .map(|(i, &n)| n as f64 * (i as f64 - mean).powi(2))
        .sum::<f64>()
        / total;
    let (mut w0, mut sum0) = (0f64, 0f64);
    let (mut best_t, mut best_between) = (0u8, -1f64);
    for (t, &n) in hist.iter().enumerate() {
        w0 += n as f64;
        sum0 += t as f64 * n as f64;
        let w1 = total - w0;
        if w0 == 0.0 || w1 == 0.0 {
            continue;
        }
        let (m0, m1) = (sum0 / w0, (sum - sum0) / w1);
        let between = (w0 / total) * (w1 / total) * (m0 - m1).powi(2);
        if between > best_between {
            best_between = between;
            best_t = t as u8;
        }
    }
    if best_between < 0.0 {
        // Single luma value: no split exists.
        return Some((mean.round() as u8, 0.0));
    }
    let eta = if var_total > 0.0 {
        (best_between / var_total).clamp(0.0, 1.0) as f32
    } else {
        0.0
    };
    Some((best_t, eta))
}

/// Triangle threshold (Zack et al.): the histogram bin
/// farthest from the line joining the peak to the far end
/// of the histogram. Better than Otsu when one class is a
/// small bump on a dominant peak (e.g. sparse ink on paper).
pub fn triangle_threshold(canvas: &Canvas) -> Option<u8> {
    if !usable(canvas) {
        return None;
    }
    let hist = luma_hist(canvas);
    let peak = (0..256).max_by_key(|&i| hist[i])?;
    // Far end: last non-empty bin on the longer side.
    let first = (0..256).find(|&i| hist[i] > 0)?;
    let last = (0..256).rev().find(|&i| hist[i] > 0)?;
    let end = if peak - first > last - peak {
        first
    } else {
        last
    };
    if end == peak {
        return Some(peak as u8);
    }
    let (x1, y1) = (peak as f64, hist[peak] as f64);
    let (x2, y2) = (end as f64, hist[end] as f64);
    let denom = ((y2 - y1).powi(2) + (x2 - x1).powi(2)).sqrt();
    let (lo, hi) = if peak < end { (peak, end) } else { (end, peak) };
    let mut best = peak;
    let mut best_d = -1f64;
    for i in lo..=hi {
        // Perpendicular distance from (i, hist[i]) to the line.
        let d =
            ((y2 - y1) * i as f64 - (x2 - x1) * hist[i] as f64 + x2 * y1 - y2 * x1).abs() / denom;
        if d > best_d {
            best_d = d;
            best = i;
        }
    }
    Some(best as u8)
}

/// Which local statistic adaptive thresholding compares to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdaptiveMethod {
    /// Box mean over the window (summed-area table).
    Mean,
    /// Gaussian-weighted mean (separable, σ = radius/2).
    Gaussian,
}

/// Adaptive threshold: white where `luma > local_mean -
/// offset`. `offset` may be negative (stricter). Radius
/// must be in 1..=[`MAX_ADAPTIVE_RADIUS`] and offset in
/// -255..=255 (out-of-range refuses); windows shrink at
/// borders rather than padding.
pub fn adaptive_threshold(
    canvas: &Canvas,
    radius: u32,
    offset: f32,
    method: AdaptiveMethod,
) -> Option<Canvas> {
    if !usable(canvas) || radius == 0 || radius > MAX_ADAPTIVE_RADIUS {
        return None;
    }
    let radius = radius as i32;
    // Gaussian path is O(pixels x radius) per axis; the
    // Mean path is O(pixels) via the summed-area table.
    if method == AdaptiveMethod::Gaussian
        && canvas.pixels.len() as u64 * (2 * radius as u64 + 1) * 2 > 400_000_000
    {
        return None;
    }
    if !(-255.0..=255.0).contains(&offset) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let lumas: Vec<f32> = canvas.pixels.iter().map(|&p| luma(p)).collect();
    let means: Vec<f32> = match method {
        AdaptiveMethod::Mean => {
            // Summed-area table with a zero border.
            let mut sat = vec![0f64; (w + 1) * (h + 1)];
            for y in 0..h {
                let mut row = 0f64;
                for x in 0..w {
                    row += lumas[y * w + x] as f64;
                    sat[(y + 1) * (w + 1) + x + 1] = sat[y * (w + 1) + x + 1] + row;
                }
            }
            let mut out = vec![0f32; w * h];
            for y in 0..h as i32 {
                for x in 0..w as i32 {
                    let x0 = (x - radius).max(0) as usize;
                    let y0 = (y - radius).max(0) as usize;
                    let x1 = ((x + radius + 1) as usize).min(w);
                    let y1 = ((y + radius + 1) as usize).min(h);
                    let s =
                        sat[y1 * (w + 1) + x1] - sat[y0 * (w + 1) + x1] - sat[y1 * (w + 1) + x0]
                            + sat[y0 * (w + 1) + x0];
                    out[y as usize * w + x as usize] = (s / ((x1 - x0) * (y1 - y0)) as f64) as f32;
                }
            }
            out
        }
        AdaptiveMethod::Gaussian => {
            let sigma = (radius as f32 / 2.0).max(0.5);
            let kernel: Vec<f32> = (-radius..=radius)
                .map(|i| (-(i as f32).powi(2) / (2.0 * sigma * sigma)).exp())
                .collect();
            let blur = |src: &[f32], horizontal: bool| -> Vec<f32> {
                let mut out = vec![0f32; w * h];
                for y in 0..h as i32 {
                    for x in 0..w as i32 {
                        let (mut acc, mut wsum) = (0f32, 0f32);
                        for (ki, &kw) in kernel.iter().enumerate() {
                            let d = ki as i32 - radius;
                            let (sx, sy) = if horizontal { (x + d, y) } else { (x, y + d) };
                            if sx >= 0 && sy >= 0 && (sx as usize) < w && (sy as usize) < h {
                                acc += kw * src[sy as usize * w + sx as usize];
                                wsum += kw;
                            }
                        }
                        out[y as usize * w + x as usize] = acc / wsum.max(1e-9);
                    }
                }
                out
            };
            blur(&blur(&lumas, true), false)
        }
    };
    let mut out = canvas.clone();
    for (px, (&l, &m)) in out.pixels.iter_mut().zip(lumas.iter().zip(means.iter())) {
        *px = if l > m - offset {
            0xffff_ffff
        } else {
            0xff00_0000
        };
    }
    Some(out)
}

/// Foreground connectivity for labelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connectivity {
    /// Edge neighbours only.
    Four,
    /// Edge + diagonal neighbours.
    Eight,
}

/// Per-region statistics from [`connected_components`].
#[derive(Clone, Debug, PartialEq)]
pub struct ComponentStats {
    /// Label id (1-based; 0 is background in the label map).
    pub id: u32,
    /// Foreground pixel count.
    pub area: u32,
    /// Inclusive bounding box `(x0, y0, x1, y1)`.
    pub bbox: (u32, u32, u32, u32),
    /// Area centroid in pixel coordinates.
    pub centroid: (f32, f32),
    /// Boundary edge count (4-neighbour edges to background
    /// or outside the canvas).
    pub perimeter: u32,
    /// Mean luma of the region's pixels.
    pub mean_luma: f32,
    /// Whether the region touches the canvas border.
    pub touches_border: bool,
}

/// Result of [`connected_components`].
#[derive(Clone, Debug)]
pub struct ComponentMap {
    pub width: u32,
    pub height: u32,
    /// Row-major labels; 0 = background.
    pub labels: Vec<u32>,
    /// Exact total region count.
    pub count: usize,
    /// Stats for the largest regions (≤
    /// [`MAX_REPORTED_COMPONENTS`]), largest first. Ids
    /// refer to `labels`, so a truncated list still maps.
    pub components: Vec<ComponentStats>,
}

/// Label foreground (luma `> threshold`, or `<= threshold`
/// when `dark_foreground`) into connected regions.
pub fn connected_components(
    canvas: &Canvas,
    threshold: u8,
    dark_foreground: bool,
    connectivity: Connectivity,
) -> Option<ComponentMap> {
    if !usable(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let fg: Vec<bool> = canvas
        .pixels
        .iter()
        .map(|&p| {
            let l = luma(p);
            if dark_foreground {
                l <= threshold as f32
            } else {
                l > threshold as f32
            }
        })
        .collect();
    // Two-pass union-find.
    let mut labels = vec![0u32; w * h];
    let mut parent: Vec<u32> = vec![0]; // index 0 unused
    fn find(parent: &mut [u32], mut a: u32) -> u32 {
        while parent[a as usize] != a {
            parent[a as usize] = parent[parent[a as usize] as usize];
            a = parent[a as usize];
        }
        a
    }
    let neighbours: &[(i32, i32)] = match connectivity {
        Connectivity::Four => &[(-1, 0), (0, -1)],
        Connectivity::Eight => &[(-1, 0), (-1, -1), (0, -1), (1, -1)],
    };
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let i = y as usize * w + x as usize;
            if !fg[i] {
                continue;
            }
            let mut chosen = 0u32;
            for &(dx, dy) in neighbours {
                let (nx, ny) = (x + dx, y + dy);
                if nx < 0 || ny < 0 || nx as usize >= w {
                    continue;
                }
                let nl = labels[ny as usize * w + nx as usize];
                if nl == 0 {
                    continue;
                }
                if chosen == 0 {
                    chosen = nl;
                } else {
                    let (ra, rb) = (find(&mut parent, chosen), find(&mut parent, nl));
                    if ra != rb {
                        parent[rb.max(ra) as usize] = ra.min(rb);
                    }
                    chosen = chosen.min(nl);
                }
            }
            if chosen == 0 {
                chosen = parent.len() as u32;
                parent.push(chosen);
            }
            labels[i] = chosen;
        }
    }
    // Resolve roots and compact ids in first-seen order.
    let mut remap = vec![0u32; parent.len()];
    let mut next_id = 1u32;
    for label in &mut labels {
        if *label == 0 {
            continue;
        }
        let root = find(&mut parent, *label);
        if remap[root as usize] == 0 {
            remap[root as usize] = next_id;
            next_id += 1;
        }
        *label = remap[root as usize];
    }
    let count = (next_id - 1) as usize;
    // Areas first (one u32 per component), then full stats
    // only for the largest MAX_REPORTED_COMPONENTS. A
    // checkerboard has ~pixels/2 components; building a
    // full accumulator + stats row for each was ~1.7 GB
    // before the truncate that threw almost all away.
    let mut areas = vec![0u32; count];
    for &id in &labels {
        if id != 0 {
            areas[(id - 1) as usize] += 1;
        }
    }
    let mut ranked: Vec<u32> = (1..=count as u32).collect();
    ranked.sort_by(|&a, &b| {
        areas[(b - 1) as usize]
            .cmp(&areas[(a - 1) as usize])
            .then(a.cmp(&b))
    });
    ranked.truncate(MAX_REPORTED_COMPONENTS);
    let mut wanted = vec![false; count];
    for &id in &ranked {
        wanted[(id - 1) as usize] = true;
    }
    struct Acc {
        area: u32,
        bbox: (u32, u32, u32, u32),
        sx: f64,
        sy: f64,
        perimeter: u32,
        luma_sum: f64,
        border: bool,
    }
    let mut accs: std::collections::HashMap<u32, Acc> = std::collections::HashMap::new();
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            let id = labels[i];
            if id == 0 || !wanted[(id - 1) as usize] {
                continue;
            }
            let a = accs.entry(id).or_insert(Acc {
                area: 0,
                bbox: (u32::MAX, u32::MAX, 0, 0),
                sx: 0.0,
                sy: 0.0,
                perimeter: 0,
                luma_sum: 0.0,
                border: false,
            });
            a.area += 1;
            a.bbox.0 = a.bbox.0.min(x as u32);
            a.bbox.1 = a.bbox.1.min(y as u32);
            a.bbox.2 = a.bbox.2.max(x as u32);
            a.bbox.3 = a.bbox.3.max(y as u32);
            a.sx += x as f64;
            a.sy += y as f64;
            a.luma_sum += luma(canvas.pixels[i]) as f64;
            if x == 0 || y == 0 || x + 1 == w || y + 1 == h {
                a.border = true;
            }
            for (nx, ny) in [
                (x as i32 - 1, y as i32),
                (x as i32 + 1, y as i32),
                (x as i32, y as i32 - 1),
                (x as i32, y as i32 + 1),
            ] {
                if nx < 0
                    || ny < 0
                    || nx as usize >= w
                    || ny as usize >= h
                    || labels[ny as usize * w + nx as usize] != id
                {
                    a.perimeter += 1;
                }
            }
        }
    }
    let components: Vec<ComponentStats> = ranked
        .into_iter()
        .filter_map(|id| {
            accs.remove(&id).map(|a| ComponentStats {
                id,
                area: a.area,
                bbox: a.bbox,
                centroid: (
                    (a.sx / a.area.max(1) as f64) as f32,
                    (a.sy / a.area.max(1) as f64) as f32,
                ),
                perimeter: a.perimeter,
                mean_luma: (a.luma_sum / a.area.max(1) as f64) as f32,
                touches_border: a.border,
            })
        })
        .collect();
    Some(ComponentMap {
        width: canvas.width,
        height: canvas.height,
        labels,
        count,
        components,
    })
}

/// Deterministic colourised view of a label map (golden-ratio
/// hue walk; background black).
/// A component map whose metadata agrees with its labels
/// (proof25): ids are exactly `1..=count`, and every
/// reported component's area/bbox/centroid/perimeter/
/// border flag is the one the labels produce (mean_luma
/// cannot be re-derived without the source, so it is only
/// range-checked).
fn component_map_honest(map: &ComponentMap) -> bool {
    if map.labels.len() as u64 != map.width as u64 * map.height as u64
        || map.width == 0
        || map.height == 0
        || map.width > crate::canvas::MAX_CANVAS_DIM
        || map.height > crate::canvas::MAX_CANVAS_DIM
        || map.labels.len() > MAX_SEGMENT_PIXELS
        || map.count > map.labels.len()
        || map.components.len() > map.count.min(MAX_REPORTED_COMPONENTS)
    {
        return false;
    }
    let (w, h) = (map.width as usize, map.height as usize);
    // Per-id (area, minx, miny, maxx, maxy, sumx, sumy,
    // perimeter, touches_border), index 0 unused.
    let mut stats = vec![
        (
            0usize,
            usize::MAX,
            usize::MAX,
            0usize,
            0usize,
            0u64,
            0u64,
            0usize,
            false
        );
        map.count + 1
    ];
    for y in 0..h {
        for x in 0..w {
            let id = map.labels[y * w + x] as usize;
            if id > map.count {
                return false;
            }
            if id == 0 {
                continue;
            }
            let s = &mut stats[id];
            s.0 += 1;
            s.1 = s.1.min(x);
            s.2 = s.2.min(y);
            s.3 = s.3.max(x);
            s.4 = s.4.max(y);
            s.5 += x as u64;
            s.6 += y as u64;
            if x == 0 || y == 0 || x + 1 == w || y + 1 == h {
                s.8 = true;
            }
            for (nx, ny) in [
                (x.wrapping_sub(1), y),
                (x + 1, y),
                (x, y.wrapping_sub(1)),
                (x, y + 1),
            ] {
                if nx >= w || ny >= h || map.labels[ny * w + nx] as usize != id {
                    s.7 += 1;
                }
            }
        }
    }
    if stats[1..].iter().any(|s| s.0 == 0) {
        return false; // count claims a component no label has
    }
    let mut seen = vec![false; map.count + 1];
    for c in &map.components {
        let id = c.id as usize;
        if id == 0 || id > map.count || seen[id] {
            return false;
        }
        seen[id] = true;
        let s = stats[id];
        let centroid = (s.5 as f32 / s.0 as f32, s.6 as f32 / s.0 as f32);
        if c.area as usize != s.0
            || c.bbox != (s.1 as u32, s.2 as u32, s.3 as u32, s.4 as u32)
            || (c.centroid.0 - centroid.0).abs() > 0.01
            || (c.centroid.1 - centroid.1).abs() > 0.01
            || c.perimeter as usize != s.7
            || c.touches_border != s.8
            || !c.mean_luma.is_finite()
            || !(0.0..=255.0).contains(&c.mean_luma)
        {
            return false;
        }
    }
    true
}

pub fn colorize_labels(map: &ComponentMap) -> Option<Canvas> {
    if !component_map_honest(map) {
        return None;
    }
    let mut out = Canvas::new(map.width, map.height, 0xff00_0000);
    for (px, &id) in out.pixels.iter_mut().zip(map.labels.iter()) {
        if id == 0 {
            continue;
        }
        let hue = (id as f32 * 0.618_034).fract();
        *px = crate::canvas::hsv_to_argb(hue * 360.0, 0.65, 0.95);
    }
    Some(out)
}

/// Moore–Neighbour outer boundary of the first foreground
/// region (scan order), as pixel coordinates in tracing
/// order. Empty when there is no foreground. Capped at
/// [`MAX_BOUNDARY_POINTS`].
pub fn trace_boundary(
    canvas: &Canvas,
    threshold: u8,
    dark_foreground: bool,
) -> Option<Vec<(i32, i32)>> {
    if !usable(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let fg = |x: i32, y: i32| -> bool {
        if x < 0 || y < 0 || x >= w || y >= h {
            return false;
        }
        let l = luma(canvas.pixels[(y * w + x) as usize]);
        if dark_foreground {
            l <= threshold as f32
        } else {
            l > threshold as f32
        }
    };
    let mut start = None;
    'scan: for y in 0..h {
        for x in 0..w {
            if fg(x, y) {
                start = Some((x, y));
                break 'scan;
            }
        }
    }
    let Some(start) = start else {
        return Some(Vec::new());
    };
    // 8 directions clockwise from west (the entry direction
    // for a scan-order start: west/north are background).
    const DIRS: [(i32, i32); 8] = [
        (-1, 0),
        (-1, -1),
        (0, -1),
        (1, -1),
        (1, 0),
        (1, 1),
        (0, 1),
        (-1, 1),
    ];
    let mut boundary = vec![start];
    let (mut cx, mut cy) = start;
    let mut backtrack = 0usize; // direction index we came from (west)
    loop {
        // Search clockwise starting just after the backtrack dir.
        let mut found = None;
        for step in 1..=8 {
            let dir = (backtrack + step) % 8;
            let (nx, ny) = (cx + DIRS[dir].0, cy + DIRS[dir].1);
            if fg(nx, ny) {
                found = Some((nx, ny, dir));
                break;
            }
        }
        let Some((nx, ny, dir)) = found else { break }; // isolated pixel
        if (nx, ny) == start && boundary.len() > 1 {
            break;
        }
        boundary.push((nx, ny));
        if boundary.len() >= MAX_BOUNDARY_POINTS {
            break;
        }
        // New backtrack: direction from the new pixel back to
        // the background pixel examined just before `dir`.
        let prev_dir = (dir + 7) % 8;
        let bg = (cx + DIRS[prev_dir].0, cy + DIRS[prev_dir].1);
        backtrack = DIRS
            .iter()
            .position(|&(dx, dy)| (nx + dx, ny + dy) == bg)
            .unwrap_or((dir + 4) % 8);
        cx = nx;
        cy = ny;
    }
    Some(boundary)
}

/// Convex hull (Andrew's monotone chain), counter-clockwise
/// in mathematical orientation (y-up), no duplicate last
/// point. Collinear interior points are dropped. Over-cap
/// input or non-finite points refuse (empty vec): a hull of
/// a stride-sampled subset is not the hull of the input
/// (proof16).
pub fn convex_hull(points: &[(f32, f32)]) -> Vec<(f32, f32)> {
    if points.len() > MAX_BOUNDARY_POINTS
        || points.iter().any(|p| !p.0.is_finite() || !p.1.is_finite())
    {
        return Vec::new();
    }
    let mut pts: Vec<(f32, f32)> = points.to_vec();
    pts.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.total_cmp(&b.1)));
    pts.dedup();
    if pts.len() <= 1 {
        return pts;
    }
    // f64 cross: f32 products of large coordinates
    // overflow to inf-inf=NaN and keep interior points.
    let cross = |o: (f32, f32), a: (f32, f32), b: (f32, f32)| {
        (a.0 as f64 - o.0 as f64) * (b.1 as f64 - o.1 as f64)
            - (a.1 as f64 - o.1 as f64) * (b.0 as f64 - o.0 as f64)
    };
    let mut lower: Vec<(f32, f32)> = Vec::new();
    for &p in &pts {
        while lower.len() >= 2 && cross(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0.0 {
            lower.pop();
        }
        lower.push(p);
    }
    let mut upper: Vec<(f32, f32)> = Vec::new();
    for &p in pts.iter().rev() {
        while upper.len() >= 2 && cross(upper[upper.len() - 2], upper[upper.len() - 1], p) <= 0.0 {
            upper.pop();
        }
        upper.push(p);
    }
    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower
}

/// Polygon area (absolute shoelace).
pub fn polygon_area(points: &[(f32, f32)]) -> f32 {
    if points.len() < 3 || points.iter().any(|p| !p.0.is_finite() || !p.1.is_finite()) {
        return 0.0;
    }
    let mut sum = 0f64;
    for i in 0..points.len() {
        let (x1, y1) = points[i];
        let (x2, y2) = points[(i + 1) % points.len()];
        sum += x1 as f64 * y2 as f64 - x2 as f64 * y1 as f64;
    }
    let area = sum.abs() / 2.0;
    // Past f32 range refuse (0, the invalid-input
    // convention, as polygon_area22), not a saturated
    // finite-looking f32::MAX (proof16).
    if area.is_finite() && area <= f32::MAX as f64 {
        area as f32
    } else {
        0.0
    }
}

/// Solidity of the whole foreground: foreground area /
/// convex-hull area of foreground pixel centres (+1 fudge
/// for the pixel footprint). 1.0 = convex blob; low values
/// mean concave/sparse. `None` when no foreground.
pub fn foreground_solidity(canvas: &Canvas, threshold: u8, dark_foreground: bool) -> Option<f32> {
    if !usable(canvas) {
        return None;
    }
    let mut pts = Vec::new();
    let mut area = 0usize;
    for y in 0..canvas.height {
        for x in 0..canvas.width {
            let l = luma(canvas.pixels[(y * canvas.width + x) as usize]);
            let on = if dark_foreground {
                l <= threshold as f32
            } else {
                l > threshold as f32
            };
            if on {
                area += 1;
            }
        }
    }
    if area == 0 {
        return None;
    }
    // Hull vertices of a pixel set are row extremes, so
    // collect per-row min/max x: exact hull at any size,
    // unlike the first-N-points prefix (which reported
    // solidity 1.0 for a large L-shape).
    for y in 0..canvas.height {
        let (mut lo, mut hi) = (None, None);
        for x in 0..canvas.width {
            let l = luma(canvas.pixels[(y * canvas.width + x) as usize]);
            let on = if dark_foreground {
                l <= threshold as f32
            } else {
                l > threshold as f32
            };
            if on {
                if lo.is_none() {
                    lo = Some(x);
                }
                hi = Some(x);
            }
        }
        if let (Some(lo), Some(hi)) = (lo, hi) {
            pts.push((lo as f32, y as f32));
            if hi != lo {
                pts.push((hi as f32, y as f32));
            }
        }
    }
    // Hull of pixel corners, not centres: two isolated
    // pixels have a degenerate centre hull (area 0) and
    // reported solidity 1.0, a perfectly convex blob
    // (proof16). Corner hull area of a solid block is its
    // pixel count; of a sparse diagonal, ~the bounding
    // square.
    let mut corners: Vec<(f32, f32)> = Vec::with_capacity(pts.len() * 2);
    for &(x, y) in &pts {
        corners.push((x, y));
        corners.push((x + 1.0, y));
        corners.push((x, y + 1.0));
        corners.push((x + 1.0, y + 1.0));
    }
    let hull_area = polygon_area(&convex_hull(&corners));
    if hull_area <= 0.0 {
        return None;
    }
    Some((area as f32 / hull_area).clamp(0.0, 1.0))
}

/// Exact Euclidean distance transform: for each foreground
/// pixel, distance to the nearest background pixel centre
/// (background = 0). Returns row-major distances and the
/// maximum. With no background, distances are capped at
/// the canvas diagonal (documented, not infinity).
pub fn distance_transform(
    canvas: &Canvas,
    threshold: u8,
    dark_foreground: bool,
) -> Option<(Vec<f32>, f32)> {
    if !usable(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    const INF: f32 = 1e20;
    // Squared-distance field, seeded 0 at background.
    let mut d: Vec<f32> = canvas
        .pixels
        .iter()
        .map(|&p| {
            let l = luma(p);
            let fg = if dark_foreground {
                l <= threshold as f32
            } else {
                l > threshold as f32
            };
            if fg {
                INF
            } else {
                0.0
            }
        })
        .collect();
    // 1D squared EDT (Felzenszwalb–Huttenlocher).
    fn edt_1d(f: &mut [f32], tmp: &mut [f32], v: &mut [usize], z: &mut [f32]) {
        let n = f.len();
        if n == 0 {
            return;
        }
        let mut k = 0usize;
        v[0] = 0;
        z[0] = f32::NEG_INFINITY;
        z[1] = f32::INFINITY;
        for q in 1..n {
            let mut s = ((f[q] + (q * q) as f32) - (f[v[k]] + (v[k] * v[k]) as f32))
                / (2.0 * (q - v[k]) as f32);
            while s <= z[k] {
                k -= 1;
                s = ((f[q] + (q * q) as f32) - (f[v[k]] + (v[k] * v[k]) as f32))
                    / (2.0 * (q - v[k]) as f32);
            }
            k += 1;
            v[k] = q;
            z[k] = s;
            z[k + 1] = f32::INFINITY;
        }
        let mut k = 0usize;
        for q in 0..n {
            while z[k + 1] < q as f32 {
                k += 1;
            }
            tmp[q] = ((q as f32 - v[k] as f32).powi(2) + f[v[k]]).min(1e20);
        }
        f.copy_from_slice(tmp);
    }
    let max_dim = w.max(h);
    let (mut tmp, mut v, mut z) = (
        vec![0f32; max_dim],
        vec![0usize; max_dim],
        vec![0f32; max_dim + 1],
    );
    // Columns then rows.
    let mut col = vec![0f32; h];
    for x in 0..w {
        for y in 0..h {
            col[y] = d[y * w + x];
        }
        edt_1d(&mut col, &mut tmp[..h], &mut v, &mut z);
        for y in 0..h {
            d[y * w + x] = col[y];
        }
    }
    for y in 0..h {
        let row = &mut d[y * w..(y + 1) * w];
        // Borrow-split: copy through tmp.
        let mut owned: Vec<f32> = row.to_vec();
        edt_1d(&mut owned, &mut tmp[..w], &mut v, &mut z);
        row.copy_from_slice(&owned);
    }
    let cap = ((w * w + h * h) as f32).sqrt();
    let mut max_d = 0f32;
    for v in &mut d {
        *v = v.sqrt().min(cap);
        max_d = max_d.max(*v);
    }
    Some((d, max_d))
}

/// Visualise the distance transform as a grayscale canvas
/// (bright = deep inside foreground), normalised by the max.
pub fn distance_canvas(canvas: &Canvas, threshold: u8, dark_foreground: bool) -> Option<Canvas> {
    let (dist, max_d) = distance_transform(canvas, threshold, dark_foreground)?;
    let mut out = canvas.clone();
    for (px, &d) in out.pixels.iter_mut().zip(dist.iter()) {
        let g = if max_d > 0.0 {
            (d / max_d * 255.0).round() as u32
        } else {
            0
        };
        *px = 0xff00_0000 | (g << 16) | (g << 8) | g;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_tone() -> Canvas {
        let mut c = Canvas::new(20, 10, 0xff1e_1e1e);
        for y in 0..10 {
            for x in 10..20 {
                c.pixels[y * 20 + x] = 0xffdc_dcdc;
            }
        }
        c
    }

    #[test]
    fn otsu_splits_bimodal() {
        let (t, eta) = otsu_threshold(&two_tone()).unwrap();
        assert!((30..220).contains(&(t as i32 + 1)), "t={t}");
        assert!(eta > 0.9, "eta={eta}");
        let flat = Canvas::new(4, 4, 0xff80_8080);
        let (_, eta) = otsu_threshold(&flat).unwrap();
        assert_eq!(eta, 0.0);
    }

    #[test]
    fn triangle_finds_small_bump() {
        // Mostly paper-white, a little ink.
        let mut c = Canvas::new(50, 50, 0xfff0_f0f0);
        for i in 0..100 {
            c.pixels[i] = 0xff28_2828;
        }
        let t = triangle_threshold(&c).unwrap();
        assert!(t > 40 && t < 240, "t={t}");
    }

    #[test]
    fn adaptive_handles_gradient_background() {
        // Background ramps 60..200; a dark stripe down the middle.
        let mut c = Canvas::new(40, 20, 0);
        for y in 0..20usize {
            for x in 0..40usize {
                let mut v = 60 + (x as u32 * 140 / 39);
                if (18..22).contains(&x) {
                    v = v.saturating_sub(50);
                }
                c.pixels[y * 40 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        for method in [AdaptiveMethod::Mean, AdaptiveMethod::Gaussian] {
            let out = adaptive_threshold(&c, 6, 12.0, method).unwrap();
            assert_eq!(
                out.get(20, 10),
                Some(0xff00_0000),
                "stripe is foreground-dark {method:?}"
            );
            assert_eq!(out.get(2, 10), Some(0xffff_ffff));
            assert_eq!(out.get(38, 10), Some(0xffff_ffff));
        }
    }

    #[test]
    fn components_count_and_stats() {
        let mut c = Canvas::new(12, 8, 0xff00_0000);
        for y in 1..4 {
            for x in 1..5 {
                c.pixels[y * 12 + x] = 0xffff_ffff; // 4x3 = 12
            }
        }
        c.pixels[6 * 12 + 10] = 0xffff_ffff; // single
        let map = connected_components(&c, 128, false, Connectivity::Four).unwrap();
        assert_eq!(map.count, 2);
        let big = &map.components[0];
        assert_eq!(big.area, 12);
        assert_eq!(big.bbox, (1, 1, 4, 3));
        assert!((big.centroid.0 - 2.5).abs() < 0.01);
        assert_eq!(big.perimeter, 14);
        assert!(!big.touches_border);
        let view = colorize_labels(&map).unwrap();
        assert_ne!(view.get(2, 2), view.get(10, 6));
        assert_eq!(view.get(0, 0), Some(0xff00_0000));
    }

    #[test]
    fn diagonal_connectivity_differs() {
        let mut c = Canvas::new(4, 4, 0xff00_0000);
        c.pixels[0] = 0xffff_ffff;
        c.pixels[1 * 4 + 1] = 0xffff_ffff;
        assert_eq!(
            connected_components(&c, 128, false, Connectivity::Four)
                .unwrap()
                .count,
            2
        );
        assert_eq!(
            connected_components(&c, 128, false, Connectivity::Eight)
                .unwrap()
                .count,
            1
        );
    }

    #[test]
    fn boundary_traces_rectangle() {
        let mut c = Canvas::new(10, 10, 0xff00_0000);
        for y in 2..6 {
            for x in 3..8 {
                c.pixels[y * 10 + x] = 0xffff_ffff;
            }
        }
        let b = trace_boundary(&c, 128, false).unwrap();
        // Perimeter pixels of a 5x4 block: 2*(5+4)-4 = 14.
        assert_eq!(b.len(), 14, "{b:?}");
        assert!(b
            .iter()
            .all(|&(x, y)| (3..8).contains(&x) && (2..6).contains(&y)));
        let empty = Canvas::new(4, 4, 0xff00_0000);
        assert!(trace_boundary(&empty, 128, false).unwrap().is_empty());
    }

    #[test]
    fn hull_and_solidity() {
        let pts = vec![
            (0.0, 0.0),
            (10.0, 0.0),
            (10.0, 10.0),
            (0.0, 10.0),
            (5.0, 5.0),
        ];
        let hull = convex_hull(&pts);
        assert_eq!(hull.len(), 4);
        assert!((polygon_area(&hull) - 100.0).abs() < 0.01);
        // L-shape is less solid than a block.
        let mut block = Canvas::new(10, 10, 0xff00_0000);
        let mut ell = Canvas::new(10, 10, 0xff00_0000);
        for y in 0..10 {
            for x in 0..10 {
                block.pixels[y * 10 + x] = 0xffff_ffff;
                if x < 2 || y >= 8 {
                    ell.pixels[y * 10 + x] = 0xffff_ffff;
                }
            }
        }
        let sb = foreground_solidity(&block, 128, false).unwrap();
        let sl = foreground_solidity(&ell, 128, false).unwrap();
        assert!(sb > 0.95 && sl < sb - 0.2, "{sb} vs {sl}");
    }

    #[test]
    fn distance_transform_exact() {
        let mut c = Canvas::new(11, 11, 0xff00_0000);
        for y in 3..8 {
            for x in 3..8 {
                c.pixels[y * 11 + x] = 0xffff_ffff;
            }
        }
        let (d, max_d) = distance_transform(&c, 128, false).unwrap();
        assert!(
            (max_d - 3.0).abs() < 0.01,
            "centre 3px from bg, got {max_d}"
        );
        assert_eq!(d[0], 0.0);
        assert!((d[3 * 11 + 3] - 1.0).abs() < 0.01);
        let view = distance_canvas(&c, 128, false).unwrap();
        assert_eq!(view.get(5, 5), Some(0xffff_ffff));
    }

    #[test]
    fn hostile_inputs() {
        let bad = Canvas {
            width: 9,
            height: 9,
            pixels: vec![0; 2],
        };
        assert!(otsu_threshold(&bad).is_none());
        assert!(connected_components(&bad, 1, false, Connectivity::Four).is_none());
        assert!(distance_transform(&bad, 1, false).is_none());
        let c = Canvas::new(4, 4, 0xffff_ffff);
        assert!(adaptive_threshold(&c, u32::MAX, f32::NAN, AdaptiveMethod::Mean).is_none());
        // All foreground: distance capped, not inf/nan.
        let (_, max_d) = distance_transform(&c, 128, false).unwrap();
        assert!(max_d.is_finite());
    }
}
