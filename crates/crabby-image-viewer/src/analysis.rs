//! Image analysis for the Info panel, duplicate detection and
//! the agent facade: dominant-colour palette, perceptual hashes
//! (dHash/aHash), sharpness, exposure and entropy summaries.
//!
//! Everything is aggregate statistics over sampled pixels — the
//! agent verb built on this never returns pixel data. Sampling is
//! stride-based with a hard cap, so analysing a 100-megapixel
//! scan costs the same as a phone photo. Pure functions over
//! [`Image`], unit-tested without a window.

use render::Image;
use std::collections::HashMap;

/// Hard cap on pixels sampled for statistics/palette.
pub const MAX_SAMPLES: usize = 262_144;
/// Palette colours reported.
pub const PALETTE_SIZE: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PaletteColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    /// Fraction of sampled opaque pixels, 0..=1.
    pub share: f32,
}

impl PaletteColor {
    pub fn hex(&self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ImageAnalysis {
    pub width: u32,
    pub height: u32,
    pub megapixels: f64,
    /// width / height (0 for an empty image).
    pub aspect_ratio: f32,
    /// "landscape" / "portrait" / "square" / "empty".
    pub orientation: &'static str,
    /// Mean Rec.601 luma of sampled pixels, 0..=255.
    pub mean_luma: f32,
    /// Mean channel values of sampled pixels, 0..=255.
    pub mean_rgb: [f32; 3],
    /// Fraction of sampled pixels at luma <= 2 / >= 253.
    pub clipped_black: f32,
    pub clipped_white: f32,
    /// Fraction of sampled pixels with alpha == 0
    /// (fully transparent; semi-transparent pixels are
    /// visible and count in the colour statistics).
    pub transparent_fraction: f32,
    /// Variance of the discrete Laplacian over a sampled grid,
    /// normalised to 0..=1-ish (flat = 0, busy/edge-rich -> 1).
    /// A focus/detail indicator, not a quality judgement.
    pub sharpness: f32,
    /// Shannon entropy of the sampled luma histogram, bits.
    pub entropy_bits: f32,
    pub palette: Vec<PaletteColor>,
    /// 64-bit difference hash (gradient) — near-duplicates and
    /// re-encodes land within a few bits.
    pub dhash: u64,
    /// 64-bit average hash.
    pub ahash: u64,
}

fn luma(px: u32) -> f32 {
    // Alpha-weighted (premultiplied over black): a fully
    // transparent pixel displays as nothing whatever its RGB
    // payload, so transparent white and transparent black
    // must hash and average identically.
    let a = ((px >> 24) & 0xff) as f32 / 255.0;
    a * (0.299 * ((px >> 16) & 0xff) as f32
        + 0.587 * ((px >> 8) & 0xff) as f32
        + 0.114 * (px & 0xff) as f32)
}

/// Box-averaged luma grid `gw x gh` over the whole image. Each
/// cell averages a bounded sample of its rectangle so huge
/// images stay cheap and small images stay exact-ish.
fn luma_grid(img: &Image, gw: u32, gh: u32) -> Vec<f32> {
    let mut out = Vec::with_capacity((gw as u64 * gh as u64) as usize);
    for gy in 0..gh {
        // u64 cell math: a 1 x 100M image (inside the decoder
        // pixel cap) overflowed u32 in `gy * img.height`.
        let y0 = (gy as u64 * img.height as u64 / gh as u64) as u32;
        let y1 = (((gy as u64 + 1) * img.height as u64 / gh as u64) as u32)
            .max(y0 + 1)
            .min(img.height);
        for gx in 0..gw {
            let x0 = (gx as u64 * img.width as u64 / gw as u64) as u32;
            let x1 = (((gx as u64 + 1) * img.width as u64 / gw as u64) as u32)
                .max(x0 + 1)
                .min(img.width);
            let step_x = ((x1 - x0) / 16).max(1);
            let step_y = ((y1 - y0) / 16).max(1);
            let (mut sum, mut n) = (0f64, 0u64);
            let mut y = y0;
            while y < y1 {
                let mut x = x0;
                while x < x1 {
                    sum += luma(img.pixel(x, y)) as f64;
                    n += 1;
                    x += step_x;
                }
                y += step_y;
            }
            out.push(if n == 0 { 0.0 } else { (sum / n as f64) as f32 });
        }
    }
    out
}

fn pixels_match_dims(img: &Image) -> bool {
    img.pixels.len() as u64 == img.width as u64 * img.height as u64
}

/// 64-bit dHash: horizontal gradient of a 9x8 luma grid.
pub fn dhash(img: &Image) -> u64 {
    if img.width == 0 || img.height == 0 || !pixels_match_dims(img) {
        return 0;
    }
    let grid = luma_grid(img, 9, 8);
    let mut hash = 0u64;
    for row in 0..8 {
        for col in 0..8 {
            hash <<= 1;
            if grid[row * 9 + col] > grid[row * 9 + col + 1] {
                hash |= 1;
            }
        }
    }
    hash
}

/// 64-bit aHash: 8x8 luma grid thresholded at its mean.
pub fn ahash(img: &Image) -> u64 {
    if img.width == 0 || img.height == 0 || !pixels_match_dims(img) {
        return 0;
    }
    let grid = luma_grid(img, 8, 8);
    let mean = grid.iter().sum::<f32>() / grid.len() as f32;
    let mut hash = 0u64;
    for v in grid {
        hash <<= 1;
        if v > mean {
            hash |= 1;
        }
    }
    hash
}

pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Human label for a dHash distance. Thresholds are the usual
/// perceptual-hash rules of thumb, labelled as estimates.
pub fn similarity_label(distance: u32) -> &'static str {
    match distance {
        65.. => "unknown",
        0 => "identical hash",
        1..=5 => "near-duplicate",
        6..=10 => "very similar",
        11..=20 => "somewhat similar",
        _ => "different",
    }
}

/// Group ids whose hashes are within `max_distance` bits of each
/// other (union-find, so chains group together). Only groups of
/// 2+ are returned, each sorted, groups ordered by first id.
/// Input is capped by the caller; this is O(n^2) pairwise.
/// Like [`duplicate_groups`], but an error past the pairwise
/// cap instead of silently grouping only the first 5000
/// pairs ("0 groups" was false past the cap).
pub fn duplicate_groups_checked(
    ids_hashes: &[(u64, u64)],
    max_distance: u32,
) -> Result<Vec<Vec<u64>>, String> {
    if ids_hashes.len() > 5_000 {
        return Err(format!(
            "{} pairs exceeds the 5000-pair duplicate-grouping cap",
            ids_hashes.len()
        ));
    }
    if max_distance > 64 {
        return Err(format!(
            "max_distance {max_distance} exceeds the 64-bit hash width"
        ));
    }
    // One id with two hashes is conflicting input, not a
    // first-wins coin flip.
    let mut by_id: HashMap<u64, u64> = HashMap::new();
    for &(id, hash) in ids_hashes {
        if by_id.insert(id, hash).is_some_and(|prev| prev != hash) {
            return Err(format!("duplicate id {id} with conflicting hashes"));
        }
    }
    Ok(duplicate_groups(ids_hashes, max_distance))
}

pub fn duplicate_groups(ids_hashes: &[(u64, u64)], max_distance: u32) -> Vec<Vec<u64>> {
    // O(n^2) pairwise: enforce the cap here, not just in
    // callers, so a direct call cannot force unbounded work.
    let ids_hashes = &ids_hashes[..ids_hashes.len().min(5_000)];
    // A repeated id is one photo, not a group with itself.
    let mut seen_ids = std::collections::HashSet::new();
    let deduped: Vec<(u64, u64)> = ids_hashes
        .iter()
        .copied()
        .filter(|(id, _)| seen_ids.insert(*id))
        .collect();
    let ids_hashes = &deduped[..];
    let n = ids_hashes.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    for i in 0..n {
        for j in (i + 1)..n {
            if hamming(ids_hashes[i].1, ids_hashes[j].1) <= max_distance {
                let (a, b) = (find(&mut parent, i), find(&mut parent, j));
                if a != b {
                    parent[a] = b;
                }
            }
        }
    }
    let mut groups: HashMap<usize, Vec<u64>> = HashMap::new();
    for (i, (id, _)) in ids_hashes.iter().enumerate() {
        groups.entry(find(&mut parent, i)).or_default().push(*id);
    }
    let mut out: Vec<Vec<u64>> = groups
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|mut g| {
            g.sort_unstable();
            g
        })
        .collect();
    out.sort_by_key(|g| g[0]);
    out
}

pub fn sharpness_label(sharpness: f32) -> &'static str {
    if !sharpness.is_finite() || !(0.0..=1.0).contains(&sharpness) {
        "unknown"
    } else if sharpness < 0.02 {
        "soft / flat"
    } else if sharpness < 0.10 {
        "moderate detail"
    } else if sharpness < 0.30 {
        "detailed"
    } else {
        "very detailed"
    }
}

pub fn exposure_label(mean_luma: f32, clipped_black: f32, clipped_white: f32) -> &'static str {
    if !(0.0..=255.0).contains(&mean_luma)
        || !(0.0..=1.0).contains(&clipped_black)
        || !(0.0..=1.0).contains(&clipped_white)
        // The fractions share one denominator: past 100%
        // together is forged, not clipped both ways.
        || clipped_black + clipped_white > 1.000_001
        // Mean/clipping consistency: clipped-black pixels
        // are luma <= 2, clipped-white >= 253, the rest in
        // between. Mean 255 with 100% shadows is forged.
        || mean_luma > 2.0 * clipped_black + 255.0 * (1.0 - clipped_black) + 0.01
        || mean_luma < 253.0 * clipped_white - 0.01
        // Non-clipped pixels are 3..=252: with no clipping
        // the mean cannot sit in the clipped bands.
        || mean_luma < 3.0 * (1.0 - clipped_black) - 0.01
        || mean_luma > 252.0 * (1.0 - clipped_white) + 255.0 * clipped_white + 0.01
        // Endpoints: mean 0 is every pixel black (all
        // clipped), mean 255 every pixel white; the
        // inequalities above let (0,0,0)/(255,0,0) through
        // as merely dark/bright.
        || (mean_luma <= 0.01 && clipped_black < 0.999)
        || (mean_luma >= 254.99 && clipped_white < 0.999)
    {
        // NaN comparisons are all false: NaN exposure
        // fell through to "balanced".
        "unknown"
    } else if clipped_white > 0.25 {
        "highlights clipped"
    } else if clipped_black > 0.25 {
        "shadows clipped"
    } else if mean_luma < 45.0 {
        "dark"
    } else if mean_luma > 210.0 {
        "bright"
    } else {
        "balanced"
    }
}

/// Full aggregate analysis of one decoded image.
pub fn analyze(img: &Image) -> ImageAnalysis {
    let (w, h) = (img.width, img.height);
    if w == 0 || h == 0 || img.pixels.is_empty() || !pixels_match_dims(img) {
        // Forged dims with no matching pixels report 0x0,
        // not the claimed geometry with 0 megapixels.
        return ImageAnalysis {
            width: 0,
            height: 0,
            megapixels: 0.0,
            aspect_ratio: 0.0,
            orientation: "empty",
            mean_luma: 0.0,
            mean_rgb: [0.0; 3],
            clipped_black: 0.0,
            clipped_white: 0.0,
            transparent_fraction: 0.0,
            sharpness: 0.0,
            entropy_bits: 0.0,
            palette: Vec::new(),
            dhash: 0,
            ahash: 0,
        };
    }
    let total = img.pixels.len();
    // Ceiling division: total/MAX sampled nearly twice
    // the cap just under 2x it.
    let stride = total.div_ceil(MAX_SAMPLES).max(1);
    let mut samples = 0u64;
    let mut visible = 0u64;
    let mut sum_rgb = [0f64; 3];
    let mut sum_luma = 0f64;
    let (mut black, mut white, mut transparent) = (0u64, 0u64, 0u64);
    let mut hist = [0u64; 256];
    // 4 bits/channel buckets; keep running sums so the reported
    // colour is the bucket's true mean, not its centre.
    let mut buckets: HashMap<u16, (u64, [u64; 3])> = HashMap::new();
    let mut i = 0usize;
    while i < total {
        let px = img.pixels[i];
        let (a, r, g, b) = (
            (px >> 24) & 0xff,
            (px >> 16) & 0xff,
            (px >> 8) & 0xff,
            px & 0xff,
        );
        samples += 1;
        if a == 0 {
            transparent += 1;
        }
        // Fully transparent pixels contribute nothing visible:
        // counting their RGB payload reported transparent
        // white as clipped highlights with a white mean.
        // Semi-transparent pixels count at their premultiplied
        // (over-black) colour, matching the hashes.
        if a > 0 {
            visible += 1;
            let (r, g, b) = (r * a / 255, g * a / 255, b * a / 255);
            let l = luma(px);
            sum_luma += l as f64;
            sum_rgb[0] += r as f64;
            sum_rgb[1] += g as f64;
            sum_rgb[2] += b as f64;
            if l <= 2.0 {
                black += 1;
            }
            if l >= 253.0 {
                white += 1;
            }
            hist[(l.round() as usize).min(255)] += 1;
            let key = (((r >> 4) as u16) << 8) | (((g >> 4) as u16) << 4) | (b >> 4) as u16;
            let entry = buckets.entry(key).or_insert((0, [0; 3]));
            entry.0 += 1;
            entry.1[0] += r as u64;
            entry.1[1] += g as u64;
            entry.1[2] += b as u64;
        }
        i += stride;
    }
    // Visible-sample denominator for colour statistics;
    // transparent_fraction keeps the all-samples one below.
    let n = visible.max(1) as f64;
    let mut palette: Vec<PaletteColor> = buckets
        .into_values()
        .map(|(count, sums)| PaletteColor {
            r: (sums[0] / count.max(1)) as u8,
            g: (sums[1] / count.max(1)) as u8,
            b: (sums[2] / count.max(1)) as u8,
            share: count as f32 / visible.max(1) as f32,
        })
        .collect();
    palette.sort_by(|a, b| {
        b.share
            .partial_cmp(&a.share)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| (a.r, a.g, a.b).cmp(&(b.r, b.g, b.b)))
    });
    palette.truncate(PALETTE_SIZE);

    let entropy_bits = hist
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum::<f64>() as f32;

    // Sharpness: Laplacian variance on a bounded luma grid
    // (interior cells), normalised by the theoretical max.
    let (gw, gh) = (64u32.min(w), 64u32.min(h));
    let sharpness = if gw >= 3 && gh >= 3 {
        let grid = luma_grid(img, gw, gh);
        let mut values = Vec::new();
        for y in 1..(gh - 1) as usize {
            for x in 1..(gw - 1) as usize {
                let c = grid[y * gw as usize + x];
                let lap = 4.0 * c
                    - grid[y * gw as usize + x - 1]
                    - grid[y * gw as usize + x + 1]
                    - grid[(y - 1) * gw as usize + x]
                    - grid[(y + 1) * gw as usize + x];
                values.push(lap as f64);
            }
        }
        let mean = values.iter().sum::<f64>() / values.len().max(1) as f64;
        let var = values.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>()
            / values.len().max(1) as f64;
        // sqrt(var) is in luma units; ~90+ is extremely busy.
        ((var.sqrt() / 90.0) as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };

    ImageAnalysis {
        width: w,
        height: h,
        megapixels: w as f64 * h as f64 / 1_000_000.0,
        aspect_ratio: w as f32 / h as f32,
        orientation: if w > h {
            "landscape"
        } else if h > w {
            "portrait"
        } else {
            "square"
        },
        mean_luma: (sum_luma / n) as f32,
        mean_rgb: [
            (sum_rgb[0] / n) as f32,
            (sum_rgb[1] / n) as f32,
            (sum_rgb[2] / n) as f32,
        ],
        clipped_black: black as f32 / n as f32,
        clipped_white: white as f32 / n as f32,
        transparent_fraction: transparent as f32 / samples.max(1) as f32,
        sharpness,
        entropy_bits,
        palette,
        dhash: dhash(img),
        ahash: ahash(img),
    }
}

impl ImageAnalysis {
    /// One-line accessible summary (Info panel / AT label).
    pub fn summary(&self) -> String {
        // Forged fields (pub struct) must not reach the
        // panel/agent verbatim: geometry and orientation
        // are derived from the dimensions, fractions are
        // range-checked.
        if self.width == 0 || self.height == 0 {
            return "No image to analyse".to_string();
        }
        let orientation = if self.width > self.height {
            "landscape"
        } else if self.height > self.width {
            "portrait"
        } else {
            "square"
        };
        let megapixels = self.width as f64 * self.height as f64 / 1_000_000.0;
        if self.transparent_fraction == 1.0 {
            return format!(
                "{} {}x{} ({:.1} MP), fully transparent",
                orientation, self.width, self.height, megapixels
            );
        }
        // Forged palette totals must agree: shares are
        // fractions of one denominator (sum <= 1), the
        // palette is capped and share-sorted, colours are
        // distinct. Anything else is not a palette.
        // Invalid entries (NaN/0/past-1 shares) drop out
        // first, as before; the survivors must still agree
        // as fractions of one denominator.
        let entries: Vec<&PaletteColor> = self
            .palette
            .iter()
            .filter(|c| c.share.is_finite() && c.share > 0.0 && c.share <= 1.0)
            .collect();
        let palette_valid = entries.len() <= PALETTE_SIZE
            && entries.iter().map(|c| c.share).sum::<f32>() <= 1.000_001
            && entries.windows(2).all(|w| w[0].share >= w[1].share)
            && {
                let mut seen = std::collections::HashSet::new();
                entries.iter().all(|c| seen.insert((c.r, c.g, c.b)))
            };
        let palette = if palette_valid {
            entries
                .iter()
                .take(3)
                .map(|c| c.hex())
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            String::new()
        };
        let palette = if palette.is_empty() {
            String::new()
        } else {
            format!(", palette {palette}")
        };
        let mean_luma = if (0.0..=255.0).contains(&self.mean_luma) {
            format!("{:.0}", self.mean_luma)
        } else {
            "unknown".to_string()
        };
        format!(
            "{} {}x{} ({:.1} MP), {}, mean luma {}, {}{}",
            orientation,
            self.width,
            self.height,
            megapixels,
            sharpness_label(self.sharpness),
            mean_luma,
            exposure_label(self.mean_luma, self.clipped_black, self.clipped_white),
            palette
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(w: u32, h: u32, px: impl Fn(u32, u32) -> u32) -> Image {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                pixels.push(px(x, y));
            }
        }
        Image::new(w, h, pixels)
    }

    #[test]
    fn flat_and_gradient_analysis() {
        let flat = img(32, 24, |_, _| 0xff80_8080);
        let a = analyze(&flat);
        assert_eq!(a.orientation, "landscape");
        assert!((a.mean_luma - 128.0).abs() < 1.0);
        assert_eq!(a.palette.len(), 1);
        assert_eq!(a.palette[0].hex(), "#808080");
        assert!((a.palette[0].share - 1.0).abs() < 0.001);
        assert!(a.sharpness < 0.01);
        assert!(a.entropy_bits < 0.1);
        assert_eq!(a.dhash, 0, "flat image has no gradients");

        let grad = img(64, 64, |x, _| {
            let v = (x * 4).min(255);
            0xff00_0000 | (v << 16) | (v << 8) | v
        });
        let g = analyze(&grad);
        assert_eq!(g.orientation, "square");
        assert!(g.entropy_bits > 4.0);
        assert_eq!(g.dhash, 0, "left-dark gradient: no falling edges");
        let inv = img(64, 64, |x, _| {
            let v = 255 - (x * 4).min(255);
            0xff00_0000 | (v << 16) | (v << 8) | v
        });
        assert_eq!(dhash(&inv), u64::MAX);
        assert!(hamming(dhash(&grad), dhash(&inv)) == 64);
    }

    #[test]
    fn palette_shares_and_transparency() {
        let half = img(40, 10, |x, _| {
            if x < 30 {
                0xffff_0000
            } else if x < 35 {
                0xff00_ff00
            } else {
                0x0000_00ff // transparent blue: excluded from palette
            }
        });
        let a = analyze(&half);
        assert_eq!(a.palette[0].hex(), "#FF0000");
        assert!((a.palette[0].share - 30.0 / 35.0).abs() < 0.02);
        assert!((a.transparent_fraction - 0.125).abs() < 0.01);
    }

    #[test]
    fn hashes_stable_under_resize_and_reencode_noise() {
        let scene = |w: u32, h: u32| {
            img(w, h, |x, y| {
                let r = if x < w / 2 { 200 } else { 40 };
                let g = if y < h / 2 { 180 } else { 60 };
                0xff00_0000 | (r << 16) | (g << 8) | 90
            })
        };
        let big = dhash(&scene(160, 120));
        let small = dhash(&scene(40, 30));
        assert!(hamming(big, small) <= 5, "distance {}", hamming(big, small));
        assert_eq!(similarity_label(0), "identical hash");
        assert_eq!(similarity_label(30), "different");
    }

    #[test]
    fn duplicate_groups_union_find() {
        let groups = duplicate_groups(
            &[
                (1, 0b0000),
                (2, 0b0001),
                (3, 0b0011),
                (4, u64::MAX),
                (5, u64::MAX - 1),
            ],
            1,
        );
        assert_eq!(groups, vec![vec![1, 2, 3], vec![4, 5]]);
        assert!(duplicate_groups(&[(1, 0), (2, u64::MAX)], 5).is_empty());
        assert!(duplicate_groups(&[], 5).is_empty());
    }

    #[test]
    fn empty_and_tiny_images() {
        let a = analyze(&Image::new(0, 0, Vec::new()));
        assert_eq!(a.orientation, "empty");
        assert!(a.palette.is_empty());
        let tiny = analyze(&img(1, 1, |_, _| 0xffffffff));
        assert_eq!(tiny.clipped_white, 1.0);
        assert_eq!(exposure_label(255.0, 0.0, 1.0), "highlights clipped");
    }

    #[test]
    fn checkerboard_is_sharp() {
        let check = img(64, 64, |x, y| {
            if (x / 4 + y / 4) % 2 == 0 {
                0xffffffff
            } else {
                0xff00_0000
            }
        });
        let a = analyze(&check);
        assert!(a.sharpness > 0.3, "sharpness {}", a.sharpness);
        assert!(a.summary().contains("square"));
    }
}
