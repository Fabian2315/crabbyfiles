//! Palette-extraction depth (Paint Leap-11).
//!
//! `palette::extract_palette` is median-cut only — one
//! algorithm, no quality measure, no way to ask for the
//! perceptually best small palette or to compare strategies.
//! This module adds the other classic quantisers and the
//! measurement tools around them:
//!
//! - **k-means** ([`kmeans_palette`]): deterministic
//!   k-means++ seeding (seeded PRNG, same seed = same
//!   palette), Lloyd iterations to convergence, reporting
//!   inertia and per-cluster counts. Usually the lowest
//!   error of the three for a given palette size.
//! - **Octree** ([`octree_palette`]): the Gervautz–Purgathofer
//!   octree quantiser — single pass, reducible nodes merged
//!   shallowest-first. Fast and streaming-friendly.
//! - **Popularity** ([`popularity_palette`]): exact
//!   most-frequent colours. Perfect when the image already
//!   uses few colours; poor on photographs, which is itself
//!   useful signal.
//! - **Measurement** ([`palette_quality`],
//!   [`quantize_report`]): MSE/RMSE, mean and worst ΔE2000
//!   against the nearest palette colour, changed fraction —
//!   so a caller can pick a palette size by error budget.
//! - **Application**: [`index_map`] (palette indices for
//!   indexed formats), [`merge_close_colors`] (collapse
//!   near-duplicates), [`sort_palette`] by luma or hue.
//!
//! Shared conventions with `palette`: colours are opaque
//! ARGB, pixels under half alpha are ignored for extraction
//! (their RGB is not display colour), and sampling is
//! stride-based over at most [`MAX_QUANT_SAMPLES`] pixels so
//! huge canvases stay bounded. Hostile-input rules:
//! inconsistent canvases refused, `k` refused past
//! `1..=`[`MAX_QUANT_COLORS`], iterations capped, no panics.

use std::collections::HashMap;

use crate::canvas::Canvas;
use crate::imaging::{argb_to_lab, delta_e_2000, is_consistent_canvas};

/// Most palette colours one extraction returns.
pub const MAX_QUANT_COLORS: usize = 256;
/// Most pixels sampled for extraction.
pub const MAX_QUANT_SAMPLES: usize = 65_536;
/// Most Lloyd iterations k-means runs.
pub const MAX_KMEANS_ITERATIONS: usize = 100;
/// Most pixels one quality/index pass processes.
pub const MAX_QUANT_PIXELS: usize = 16_777_216;

/// Palette colours are opaque; transparent entries have
/// no colour and canonicalise to black, semi-transparent
/// entries composite over white (display colour).
fn opaque_swatch(c: u32) -> u32 {
    crate::canvas::blend_over(0xffff_ffff, c)
}

fn samples(canvas: &Canvas) -> Option<Vec<[f32; 3]>> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let total = canvas.pixels.len();
    let stride = total.div_ceil(MAX_QUANT_SAMPLES).max(1);
    let mut out = Vec::new();
    let mut i = 0;
    while i < total {
        let px = canvas.pixels[i];
        if (px >> 24) & 0xff >= 128 {
            // Display colour (over white), not straight RGB:
            // alpha-128 red is pink, not opaque red.
            let px = opaque_swatch(px);
            out.push([
                ((px >> 16) & 0xff) as f32,
                ((px >> 8) & 0xff) as f32,
                (px & 0xff) as f32,
            ]);
        }
        i += stride;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn to_argb(c: [f32; 3]) -> u32 {
    let ch = |v: f32| v.round().clamp(0.0, 255.0) as u32;
    0xff00_0000 | (ch(c[0]) << 16) | (ch(c[1]) << 8) | ch(c[2])
}

fn dist2(a: [f32; 3], b: [f32; 3]) -> f32 {
    let (dr, dg, db) = (a[0] - b[0], a[1] - b[1], a[2] - b[2]);
    dr * dr + dg * dg + db * db
}

/// Small deterministic PRNG (splitmix64) for k-means++
/// seeding: same seed, same palette, on every platform.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Outcome of [`kmeans_palette`].
#[derive(Clone, Debug, PartialEq)]
pub struct KMeansResult {
    /// Cluster centres as opaque ARGB, sorted by count
    /// descending (ties by colour for determinism).
    pub palette: Vec<u32>,
    /// Sample count per palette entry, same order.
    pub counts: Vec<usize>,
    /// Lloyd iterations actually run.
    pub iterations: usize,
    /// Whether assignments stopped changing before the cap.
    pub converged: bool,
    /// Mean squared RGB distance to the assigned centre.
    pub inertia: f32,
    /// Samples the clustering ran over.
    pub samples: usize,
}

/// k-means palette extraction with k-means++ seeding.
/// `k` in `1..=256` (capped by the number of distinct
/// sampled colours, reported in the palette) and
/// `max_iterations` in `1..=`[`MAX_KMEANS_ITERATIONS`],
/// else refused (proof20). Empty clusters are
/// re-seeded at the worst-served sample. `None` when the
/// canvas is inconsistent or has no sufficiently opaque
/// pixels.
pub fn kmeans_palette(
    canvas: &Canvas,
    k: usize,
    seed: u64,
    max_iterations: usize,
) -> Option<KMeansResult> {
    if !(1..=MAX_QUANT_COLORS).contains(&k)
        || !(1..=MAX_KMEANS_ITERATIONS).contains(&max_iterations)
    {
        return None;
    }
    let data = samples(canvas)?;
    // Distinct cap: asking for more clusters than colours
    // just returns the colours.
    let mut distinct: Vec<u32> = data.iter().map(|&c| to_argb(c)).collect();
    distinct.sort_unstable();
    distinct.dedup();
    let k = k.min(distinct.len());
    // Work cap: samples x k x iterations bounded, so a
    // hostile (k=256, iterations=100) request on a full
    // sample cannot run for minutes; iterations shrink
    // instead (convergence is reported honestly).
    let max_iterations = max_iterations.min((268_435_456usize / (data.len() * k).max(1)).max(1));
    let mut rng = Rng(seed ^ 0xa076_1d64_78bd_642f);
    // k-means++ seeding.
    let mut centres: Vec<[f32; 3]> = vec![data[rng.below(data.len())]];
    let mut nearest: Vec<f32> = data.iter().map(|&p| dist2(p, centres[0])).collect();
    while centres.len() < k {
        let total: f64 = nearest.iter().map(|&d| d as f64).sum();
        if total <= 0.0 {
            break;
        }
        let mut pick = rng.unit() * total;
        let mut chosen = data.len() - 1;
        for (i, &d) in nearest.iter().enumerate() {
            pick -= d as f64;
            if pick <= 0.0 {
                chosen = i;
                break;
            }
        }
        centres.push(data[chosen]);
        for (i, &p) in data.iter().enumerate() {
            let d = dist2(p, data[chosen]);
            if d < nearest[i] {
                nearest[i] = d;
            }
        }
    }
    let k = centres.len();
    let mut assignments = vec![usize::MAX; data.len()];
    let mut iterations = 0usize;
    let mut converged = false;
    for iter in 0..max_iterations {
        iterations = iter + 1;
        let mut changed = false;
        for (i, &p) in data.iter().enumerate() {
            let mut best = 0usize;
            let mut best_d = f32::INFINITY;
            for (ci, &c) in centres.iter().enumerate() {
                let d = dist2(p, c);
                if d < best_d {
                    best_d = d;
                    best = ci;
                }
            }
            if assignments[i] != best {
                assignments[i] = best;
                changed = true;
            }
        }
        // Recompute centres; re-seed empty clusters at the
        // sample with the largest current error.
        let mut sums = vec![[0f64; 3]; k];
        let mut counts = vec![0usize; k];
        for (i, &p) in data.iter().enumerate() {
            let a = assignments[i];
            counts[a] += 1;
            for ch in 0..3 {
                sums[a][ch] += p[ch] as f64;
            }
        }
        for ci in 0..k {
            if counts[ci] > 0 {
                centres[ci] = [
                    (sums[ci][0] / counts[ci] as f64) as f32,
                    (sums[ci][1] / counts[ci] as f64) as f32,
                    (sums[ci][2] / counts[ci] as f64) as f32,
                ];
            } else {
                let mut worst = 0usize;
                let mut worst_d = -1f32;
                for (i, &p) in data.iter().enumerate() {
                    let d = dist2(p, centres[assignments[i]]);
                    if d > worst_d {
                        worst_d = d;
                        worst = i;
                    }
                }
                centres[ci] = data[worst];
                changed = true;
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    let mut counts = vec![0usize; k];
    let mut inertia_sum = 0f64;
    for (i, &p) in data.iter().enumerate() {
        counts[assignments[i]] += 1;
        inertia_sum += dist2(p, centres[assignments[i]]) as f64;
    }
    let mut entries: Vec<(u32, usize)> = centres
        .iter()
        .zip(counts.iter())
        .filter(|(_, &n)| n > 0)
        .map(|(&c, &n)| (to_argb(c), n))
        .collect();
    // Distinct centres can round to the same ARGB; merge.
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut merged: Vec<(u32, usize)> = Vec::new();
    for e in entries {
        if let Some(last) = merged.last_mut().filter(|l| l.0 == e.0) {
            last.1 += e.1;
        } else {
            merged.push(e);
        }
    }
    let mut entries = merged;
    entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    Some(KMeansResult {
        palette: entries.iter().map(|e| e.0).collect(),
        counts: entries.iter().map(|e| e.1).collect(),
        iterations,
        converged,
        inertia: (inertia_sum / data.len() as f64) as f32,
        samples: data.len(),
    })
}

struct OctreeNode {
    children: [Option<usize>; 8],
    count: u64,
    sum: [u64; 3],
    leaf: bool,
}

impl OctreeNode {
    fn new() -> Self {
        Self {
            children: [None; 8],
            count: 0,
            sum: [0; 3],
            leaf: false,
        }
    }
}

/// Octree palette extraction (Gervautz–Purgathofer): colours
/// are inserted into an octree keyed by RGB bits; when the
/// leaf count exceeds `max_colors` (`1..=256`, else refused), the
/// deepest reducible nodes are merged into their parent,
/// which becomes a leaf averaging its subtree. Returns
/// colours sorted by population descending. `None` under
/// the same conditions as [`kmeans_palette`].
pub fn octree_palette(canvas: &Canvas, max_colors: usize) -> Option<Vec<u32>> {
    if !(1..=MAX_QUANT_COLORS).contains(&max_colors) {
        return None;
    }
    let data = samples(canvas)?;
    const DEPTH: usize = 8;
    let mut nodes: Vec<OctreeNode> = vec![OctreeNode::new()];
    let mut leaves = 0usize;
    let mut inserted = 0usize;
    // Reducible internal nodes by depth, for merging.
    for &px in &data {
        let rgb = [px[0] as u32, px[1] as u32, px[2] as u32];
        let mut node = 0usize;
        for level in 0..DEPTH {
            let shift = 7 - level;
            let idx = (((rgb[0] >> shift) & 1) << 2
                | ((rgb[1] >> shift) & 1) << 1
                | ((rgb[2] >> shift) & 1)) as usize;
            if nodes[node].leaf {
                break;
            }
            let child = match nodes[node].children[idx] {
                Some(c) => c,
                None => {
                    nodes.push(OctreeNode::new());
                    let c = nodes.len() - 1;
                    nodes[node].children[idx] = Some(c);
                    if level == DEPTH - 1 {
                        nodes[c].leaf = true;
                        leaves += 1;
                    }
                    c
                }
            };
            node = child;
            if level == DEPTH - 1 {
                break;
            }
        }
        nodes[node].count += 1;
        for ch in 0..3 {
            nodes[node].sum[ch] += rgb[ch] as u64;
        }
        inserted += 1;
        // Reduce periodically (and when the tree grows
        // large) rather than after every insertion:
        // reduction scans the tree, so per-insertion
        // reduction is quadratic on hostile input. The
        // final pass below restores the exact budget.
        if leaves > max_colors && (inserted % 512 == 0 || nodes.len() > 200_000) {
            while leaves > max_colors {
                if !reduce_octree(&mut nodes, &mut leaves) {
                    break;
                }
            }
        }
    }
    while leaves > max_colors {
        if !reduce_octree(&mut nodes, &mut leaves) {
            break;
        }
    }
    let mut colours: Vec<(u32, u64)> = nodes
        .iter()
        .filter(|n| n.leaf && n.count > 0)
        .map(|n| {
            let ch = |i: usize| ((n.sum[i] + n.count / 2) / n.count) as u32;
            (0xff00_0000 | (ch(0) << 16) | (ch(1) << 8) | ch(2), n.count)
        })
        .collect();
    // Dedup by colour wherever it sits in count order
    // (adjacent-only dedup kept separated duplicates).
    colours.sort_by(|a, b| a.0.cmp(&b.0));
    let mut merged: Vec<(u32, u64)> = Vec::new();
    for e in colours {
        if let Some(last) = merged.last_mut().filter(|l| l.0 == e.0) {
            last.1 += e.1;
        } else {
            merged.push(e);
        }
    }
    let mut colours = merged;
    colours.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    if colours.is_empty() {
        None
    } else {
        Some(colours.into_iter().map(|c| c.0).collect())
    }
}

/// Merge one reducible node: the internal node with leaf
/// children at the greatest depth. Returns false when the
/// tree is a single leaf already.
fn reduce_octree(nodes: &mut Vec<OctreeNode>, leaves: &mut usize) -> bool {
    // Breadth walk recording depth; pick deepest reducible.
    let mut best: Option<(usize, usize)> = None; // (depth, node)
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    while let Some((node, depth)) = stack.pop() {
        if nodes[node].leaf {
            continue;
        }
        let mut has_leaf_child = false;
        for child in nodes[node].children.iter().flatten() {
            if nodes[*child].leaf {
                has_leaf_child = true;
            } else {
                stack.push((*child, depth + 1));
            }
        }
        if has_leaf_child && best.is_none_or(|(d, _)| depth >= d) {
            best = Some((depth, node));
        }
    }
    let Some((_, node)) = best else {
        return false;
    };
    let children: Vec<usize> = nodes[node].children.iter().flatten().copied().collect();
    let mut merged_leaves = 0usize;
    for child in children {
        // Fold the child's whole subtree aggregate up. Only
        // leaf children carry counts in this implementation
        // (internal nodes aggregate at merge time), but a
        // previously merged child is itself a leaf.
        if nodes[child].leaf {
            merged_leaves += 1;
        }
        nodes[node].count += nodes[child].count;
        for ch in 0..3 {
            nodes[node].sum[ch] += nodes[child].sum[ch];
        }
        nodes[child].count = 0;
        nodes[child].sum = [0; 3];
        nodes[child].leaf = false;
    }
    nodes[node].children = [None; 8];
    nodes[node].leaf = true;
    *leaves = leaves.saturating_sub(merged_leaves) + 1;
    true
}

/// Exact popularity palette: the `k` most frequent opaque
/// colours in the sample, with counts, most frequent first
/// (ties by colour). Exact for images that already use few
/// colours.
pub fn popularity_palette(canvas: &Canvas, k: usize) -> Option<Vec<(u32, usize)>> {
    if !(1..=MAX_QUANT_COLORS).contains(&k) {
        return None;
    }
    let data = samples(canvas)?;
    let mut counts: HashMap<u32, usize> = HashMap::new();
    for &px in &data {
        *counts.entry(to_argb(px)).or_insert(0) += 1;
    }
    let mut entries: Vec<(u32, usize)> = counts.into_iter().collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    entries.truncate(k);
    Some(entries)
}

/// How well a palette represents a canvas.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PaletteQuality {
    /// Mean squared RGB distance to nearest palette colour.
    pub mse: f32,
    pub rmse: f32,
    /// Mean ΔE2000 to nearest palette colour (perceptual).
    pub mean_delta_e: f32,
    /// Worst ΔE2000 over sampled pixels.
    pub max_delta_e: f32,
    /// Fraction of sampled pixels already exactly in palette.
    pub exact_fraction: f32,
    pub samples: usize,
}

/// Measure `palette` against `canvas` over the standard
/// sample. Palettes past [`MAX_QUANT_COLORS`] are refused
/// whole (proof20); alpha is ignored (colours opaque).
/// `None` on inconsistent canvas, empty palette, or no
/// opaque pixels.
pub fn palette_quality(canvas: &Canvas, palette: &[u32]) -> Option<PaletteQuality> {
    if palette.len() > MAX_QUANT_COLORS {
        return None;
    }
    let data = samples(canvas)?;
    let palette: Vec<u32> = palette.iter().map(|&c| opaque_swatch(c)).collect();
    if palette.is_empty() {
        return None;
    }
    let palette_rgb: Vec<[f32; 3]> = palette
        .iter()
        .map(|&c| {
            [
                ((c >> 16) & 0xff) as f32,
                ((c >> 8) & 0xff) as f32,
                (c & 0xff) as f32,
            ]
        })
        .collect();
    let palette_lab: Vec<_> = palette.iter().map(|&c| argb_to_lab(c)).collect();
    let (mut mse_sum, mut de_sum) = (0f64, 0f64);
    let mut max_de = 0f32;
    let mut exact = 0usize;
    for &px in &data {
        let mut best = 0usize;
        let mut best_d = f32::INFINITY;
        for (i, &c) in palette_rgb.iter().enumerate() {
            let d = dist2(px, c);
            if d < best_d {
                best_d = d;
                best = i;
            }
        }
        mse_sum += best_d as f64;
        if best_d < 0.5 {
            exact += 1;
        }
        let de = delta_e_2000(argb_to_lab(to_argb(px)), palette_lab[best]);
        if de.is_finite() {
            de_sum += de as f64;
            max_de = max_de.max(de);
        }
    }
    let n = data.len() as f64;
    let mse = (mse_sum / n) as f32;
    Some(PaletteQuality {
        mse,
        rmse: mse.sqrt(),
        mean_delta_e: (de_sum / n) as f32,
        max_delta_e: max_de,
        exact_fraction: (exact as f64 / n) as f32,
        samples: data.len(),
    })
}

/// Map every pixel to its nearest palette index (RGB
/// distance; alpha preserved by callers, not encoded here).
/// Returns `(indices, width, height)` with indices row-major
/// `u16`. `None` on inconsistent/oversized canvas or empty
/// palette.
pub fn index_map(canvas: &Canvas, palette: &[u32]) -> Option<(Vec<u16>, u32, u32)> {
    if !is_consistent_canvas(canvas)
        || canvas.pixels.len() > MAX_QUANT_PIXELS
        || palette.len() > MAX_QUANT_COLORS
    {
        return None;
    }
    let palette: Vec<[f32; 3]> = palette
        .iter()
        .map(|&c| opaque_swatch(c))
        .map(|c| {
            [
                ((c >> 16) & 0xff) as f32,
                ((c >> 8) & 0xff) as f32,
                (c & 0xff) as f32,
            ]
        })
        .collect();
    if palette.is_empty() {
        return None;
    }
    // Work cap: pixels x palette comparisons bounded.
    if canvas.pixels.len() as u64 * palette.len() as u64 > 268_435_456 {
        return None;
    }
    let indices = canvas
        .pixels
        .iter()
        .map(|&px| {
            // Transparent pixels index by display colour
            // (white), never by hidden RGB.
            let px = opaque_swatch(px);
            let rgb = [
                ((px >> 16) & 0xff) as f32,
                ((px >> 8) & 0xff) as f32,
                (px & 0xff) as f32,
            ];
            let mut best = 0usize;
            let mut best_d = f32::INFINITY;
            for (i, &c) in palette.iter().enumerate() {
                let d = dist2(rgb, c);
                if d < best_d {
                    best_d = d;
                    best = i;
                }
            }
            best as u16
        })
        .collect();
    Some((indices, canvas.width, canvas.height))
}

/// Collapse palette entries within `threshold` ΔE2000 of an
/// earlier kept entry (greedy, order-preserving).
/// Threshold outside `0..=100` or input past 1024 entries
/// is an empty refusal, never clamped/truncated (proof20).
pub fn merge_close_colors(palette: &[u32], threshold: f32) -> Vec<u32> {
    if !(0.0..=100.0).contains(&threshold) || palette.len() > 1024 {
        return Vec::new();
    }
    let mut kept: Vec<u32> = Vec::new();
    let mut kept_lab = Vec::new();
    for &raw in palette {
        let colour = opaque_swatch(raw);
        let lab = argb_to_lab(colour);
        let close = kept_lab
            .iter()
            .any(|&other| delta_e_2000(lab, other) <= threshold);
        if !close {
            kept.push(colour);
            kept_lab.push(lab);
        }
    }
    kept
}

/// Palette ordering for display/export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaletteSort {
    /// Dark to light.
    Luma,
    /// Around the hue wheel (achromatic colours first).
    Hue,
    /// Numeric ARGB.
    Value,
}

impl PaletteSort {
    pub fn label(self) -> &'static str {
        match self {
            PaletteSort::Luma => "Luma",
            PaletteSort::Hue => "Hue",
            PaletteSort::Value => "Value",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        if name.len() > 16 {
            return None;
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "luma" => Some(PaletteSort::Luma),
            "hue" => Some(PaletteSort::Hue),
            "value" => Some(PaletteSort::Value),
            _ => None,
        }
    }
}

/// Sorted copy of `palette` (duplicates kept). Input past
/// 4096 entries is an empty refusal, not a truncation
/// (proof20).
pub fn sort_palette(palette: &[u32], sort: PaletteSort) -> Vec<u32> {
    if palette.len() > 4096 {
        return Vec::new();
    }
    let mut out: Vec<u32> = palette.iter().map(|&c| opaque_swatch(c)).collect();
    let luma = |c: u32| {
        0.299 * ((c >> 16) & 0xff) as f32
            + 0.587 * ((c >> 8) & 0xff) as f32
            + 0.114 * (c & 0xff) as f32
    };
    match sort {
        PaletteSort::Value => out.sort_unstable(),
        PaletteSort::Luma => out.sort_by(|&a, &b| {
            luma(a)
                .partial_cmp(&luma(b))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.cmp(&b))
        }),
        PaletteSort::Hue => {
            let key = |c: u32| {
                let (h, s, _) =
                    crate::canvas::rgb_to_hsv((c >> 16) & 0xff, (c >> 8) & 0xff, c & 0xff);
                // Achromatic first, then hue, then luma.
                (if s < 0.05 { 0.0 } else { 1.0 + h }, luma(c))
            };
            out.sort_by(|&a, &b| {
                let (ka, kb) = (key(a), key(b));
                ka.0.partial_cmp(&kb.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(ka.1.partial_cmp(&kb.1).unwrap_or(std::cmp::Ordering::Equal))
                    .then(a.cmp(&b))
            });
        }
    }
    out
}

/// Convenience comparison: run all three extractors at size
/// `k` and report each palette's quality, so a caller can
/// choose by measured error rather than folklore.
#[derive(Clone, Debug, PartialEq)]
pub struct QuantizerComparison {
    pub kmeans: Option<PaletteQuality>,
    pub octree: Option<PaletteQuality>,
    pub popularity: Option<PaletteQuality>,
    pub median_cut: Option<PaletteQuality>,
}

pub fn compare_quantizers(canvas: &Canvas, k: usize, seed: u64) -> QuantizerComparison {
    let quality_of = |palette: Option<Vec<u32>>| palette.and_then(|p| palette_quality(canvas, &p));
    QuantizerComparison {
        kmeans: quality_of(kmeans_palette(canvas, k, seed, 32).map(|r| r.palette)),
        octree: quality_of(octree_palette(canvas, k)),
        popularity: quality_of(
            popularity_palette(canvas, k).map(|v| v.into_iter().map(|e| e.0).collect()),
        ),
        median_cut: if (1..=MAX_QUANT_COLORS).contains(&k) {
            quality_of(Some(crate::palette::extract_palette(canvas, k).colors))
        } else {
            None
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gradient(w: u32, h: u32) -> Canvas {
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for y in 0..h {
            for x in 0..w {
                let r = (x * 255 / w.max(1)) as u32;
                let g = (y * 255 / h.max(1)) as u32;
                let b = ((x + y) * 255 / (w + h).max(1)) as u32;
                c.pixels[(y * w + x) as usize] = 0xff00_0000 | (r << 16) | (g << 8) | b;
            }
        }
        c
    }

    fn two_colour() -> Canvas {
        let mut c = Canvas::new(20, 20, 0xffff_0000);
        for y in 0..20 {
            for x in 10..20 {
                c.pixels[(y * 20 + x) as usize] = 0xff00_00ff;
            }
        }
        c
    }

    #[test]
    fn kmeans_recovers_two_colours_exactly() {
        let c = two_colour();
        let r = kmeans_palette(&c, 2, 42, 50).unwrap();
        assert_eq!(r.palette.len(), 2);
        assert!(r.palette.contains(&0xffff_0000));
        assert!(r.palette.contains(&0xff00_00ff));
        assert!(r.inertia < 0.01);
        assert_eq!(r.counts.iter().sum::<usize>(), r.samples);
        // Deterministic for a fixed seed.
        let again = kmeans_palette(&c, 2, 42, 50).unwrap();
        assert_eq!(r.palette, again.palette);
    }

    #[test]
    fn kmeans_gradient_quality_improves_with_k() {
        let c = gradient(64, 64);
        let small = kmeans_palette(&c, 4, 7, 50).unwrap();
        let large = kmeans_palette(&c, 32, 7, 50).unwrap();
        assert_eq!(small.palette.len(), 4);
        assert_eq!(large.palette.len(), 32);
        assert!(large.inertia < small.inertia);
        let q = palette_quality(&c, &large.palette).unwrap();
        assert!(q.mean_delta_e < 12.0, "de {}", q.mean_delta_e);
        assert!(q.max_delta_e >= q.mean_delta_e);
    }

    #[test]
    fn octree_and_popularity_bounds() {
        let c = gradient(48, 48);
        let oct = octree_palette(&c, 16).unwrap();
        assert!(oct.len() <= 16 && !oct.is_empty());
        let pop = popularity_palette(&two_colour(), 8).unwrap();
        assert_eq!(pop.len(), 2);
        assert_eq!(pop[0].1, 200);
        // k larger than distinct colours.
        let km = kmeans_palette(&two_colour(), 256, 1, 10).unwrap();
        assert_eq!(km.palette.len(), 2);
        // Transparent canvas has nothing to extract.
        let clear = Canvas::new(8, 8, 0);
        assert!(kmeans_palette(&clear, 4, 1, 10).is_none());
        assert!(octree_palette(&clear, 4).is_none());
        assert!(popularity_palette(&clear, 4).is_none());
    }

    #[test]
    fn index_map_and_quality_exact_palette() {
        let c = two_colour();
        let palette = vec![0xffff_0000, 0xff00_00ff];
        let (indices, w, h) = index_map(&c, &palette).unwrap();
        assert_eq!((w, h), (20, 20));
        assert_eq!(indices[0], 0);
        assert_eq!(indices[19], 1);
        let q = palette_quality(&c, &palette).unwrap();
        assert_eq!(q.mse, 0.0);
        assert_eq!(q.exact_fraction, 1.0);
        assert!(index_map(&c, &[]).is_none());
        assert!(palette_quality(&c, &[]).is_none());
    }

    #[test]
    fn merge_and_sort_palette() {
        let palette = vec![0xffff_0000, 0xfffe_0101, 0xff00_00ff, 0xffff_0000];
        let merged = merge_close_colors(&palette, 2.0);
        assert_eq!(merged.len(), 2);
        assert!(merge_close_colors(&palette, f32::NAN).is_empty());
        let sorted = sort_palette(&[0xffff_ffff, 0xff00_0000, 0xff80_8080], PaletteSort::Luma);
        assert_eq!(sorted[0], 0xff00_0000);
        assert_eq!(sorted[2], 0xffff_ffff);
        let hues = sort_palette(
            &[0xff00_00ff, 0xffff_0000, 0xff80_8080, 0xff00_ff00],
            PaletteSort::Hue,
        );
        assert_eq!(hues[0], 0xff80_8080);
        assert_eq!(PaletteSort::from_name("hue"), Some(PaletteSort::Hue));
    }

    #[test]
    fn compare_quantizers_all_present() {
        let c = gradient(40, 40);
        let cmp = compare_quantizers(&c, 8, 3);
        assert!(cmp.kmeans.is_some());
        assert!(cmp.octree.is_some());
        assert!(cmp.popularity.is_some());
        assert!(cmp.median_cut.is_some());
        // k-means should not be dramatically worse than others.
        let km = cmp.kmeans.unwrap().mse;
        assert!(km <= cmp.popularity.unwrap().mse * 1.5 + 1.0);
    }

    #[test]
    fn hostile_inputs_refused() {
        let bad = Canvas {
            width: 9,
            height: 9,
            pixels: vec![0; 4],
        };
        assert!(kmeans_palette(&bad, 4, 1, 10).is_none());
        assert!(octree_palette(&bad, 4).is_none());
        assert!(index_map(&bad, &[0xff00_0000]).is_none());
        // Absurd k/iterations refused, not clamped.
        let c = gradient(16, 16);
        assert!(kmeans_palette(&c, usize::MAX, 0, usize::MAX).is_none());
    }
}
