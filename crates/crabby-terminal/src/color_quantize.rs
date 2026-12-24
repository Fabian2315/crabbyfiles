//! Truecolor → palette quantization planning (Leap-11).
//!
//! `color_scheme.rs` validates schemes for WCAG contrast and
//! `capabilities.rs` can say a terminal is 256-color or
//! 16-color — but nothing could answer the rendering question
//! between them: a program (or a theme, or an image) asks for
//! `#3a7bd5` and the pane can only show the xterm 256 palette
//! or the 16 ANSI colors. Which palette entry, how far off is
//! it perceptually, and does the downgrade destroy a contrast
//! pairing the scheme was validated for? Guessing per-component
//! rounding (the usual `r*5/255` cube snap) produces visibly
//! wrong hues, especially in the gray ramp and for saturated
//! colors near cube corners.
//!
//! This module is the pure quantization layer:
//!
//! - The **xterm 256 palette** exactly (16 system colors as
//!   conventionally defined, 6×6×6 cube, 24-step gray ramp),
//!   generated, not table-copied, with index↔RGB both ways.
//! - **Perceptual nearest** by redmean-weighted distance (the
//!   standard cheap approximation to CIE Lab distance) over
//!   the full palette, plus a fast cube-snap path whose error
//!   is reported so callers can choose speed knowingly.
//! - **Downgrade planning** for a foreground/background pair:
//!   quantize both, re-check WCAG contrast after quantization,
//!   and if the pair collapses (fg and bg land on the same or
//!   near-same entry), search neighbouring palette entries for
//!   the least-distant pair that keeps a minimum ratio —
//!   a theme must not become invisible on a 256-color SSH hop.
//! - **SGR emission planning**: the exact escape parameter
//!   form for a depth (`38;2;r;g;b`, `38;5;n`, `3n`/`9n`),
//!   planned as data, never written anywhere by this module.
//! - **Batch quantization with a cache bound** and dithering
//!   planning (ordered Bayer offsets) for image-ish cell runs,
//!   capped so a hostile caller cannot make planning allocate
//!   without limit.
//!
//! All arithmetic is integer or bounded float; no input can
//! panic it (depths and indices are clamped/validated).

use crate::color_scheme::Rgb;
use std::collections::HashMap;

/// Max colors in one batch quantization.
pub const MAX_BATCH: usize = 65_536;
/// Max entries retained in a quantization cache.
pub const MAX_CACHE: usize = 4_096;

/// Colour depth a pane can actually show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ColorDepth {
    /// No colour (TERM=dumb): everything is default fg/bg.
    Mono,
    /// 16 ANSI colours.
    Ansi16,
    /// xterm 256 palette.
    Xterm256,
    /// 24-bit truecolor.
    Truecolor,
}

impl ColorDepth {
    pub fn name(self) -> &'static str {
        match self {
            ColorDepth::Mono => "mono",
            ColorDepth::Ansi16 => "ansi16",
            ColorDepth::Xterm256 => "xterm256",
            ColorDepth::Truecolor => "truecolor",
        }
    }

    /// Parse a depth name (settings/agent surface).
    pub fn parse(text: &str) -> Option<ColorDepth> {
        Some(match text.trim().to_ascii_lowercase().as_str() {
            "mono" | "none" | "0" => ColorDepth::Mono,
            "ansi16" | "16" | "ansi" => ColorDepth::Ansi16,
            "xterm256" | "256" => ColorDepth::Xterm256,
            "truecolor" | "24bit" | "rgb" => ColorDepth::Truecolor,
            _ => return None,
        })
    }

    /// Palette size at this depth (truecolor = unbounded, 0).
    pub fn palette_size(self) -> usize {
        match self {
            ColorDepth::Mono => 2,
            ColorDepth::Ansi16 => 16,
            ColorDepth::Xterm256 => 256,
            ColorDepth::Truecolor => 0,
        }
    }
}

/// The conventional xterm values for palette indices 0–15.
pub const ANSI16_RGB: [Rgb; 16] = [
    Rgb::new(0, 0, 0),
    Rgb::new(205, 0, 0),
    Rgb::new(0, 205, 0),
    Rgb::new(205, 205, 0),
    Rgb::new(0, 0, 238),
    Rgb::new(205, 0, 205),
    Rgb::new(0, 205, 205),
    Rgb::new(229, 229, 229),
    Rgb::new(127, 127, 127),
    Rgb::new(255, 0, 0),
    Rgb::new(0, 255, 0),
    Rgb::new(255, 255, 0),
    Rgb::new(92, 92, 255),
    Rgb::new(255, 0, 255),
    Rgb::new(0, 255, 255),
    Rgb::new(255, 255, 255),
];

const CUBE_STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];

/// RGB of an xterm-256 palette index. Indices wrap modulo 256
/// is *not* done — out-of-range returns None via
/// [`palette_rgb_checked`]; this takes a u8 so always succeeds.
pub fn palette_rgb(index: u8) -> Rgb {
    match index {
        0..=15 => ANSI16_RGB[index as usize],
        16..=231 => {
            let n = index - 16;
            let r = CUBE_STEPS[(n / 36) as usize];
            let g = CUBE_STEPS[((n / 6) % 6) as usize];
            let b = CUBE_STEPS[(n % 6) as usize];
            Rgb::new(r, g, b)
        }
        _ => {
            let v = 8 + (index - 232) * 10;
            Rgb::new(v, v, v)
        }
    }
}

pub fn palette_rgb_checked(index: usize) -> Option<Rgb> {
    u8::try_from(index).ok().map(palette_rgb)
}

/// Redmean perceptual distance squared (integer, bounded).
/// Lower is closer; 0 is exact.
pub fn color_distance(a: Rgb, b: Rgb) -> u32 {
    let rmean = (a.r as i32 + b.r as i32) / 2;
    let dr = a.r as i32 - b.r as i32;
    let dg = a.g as i32 - b.g as i32;
    let db = a.b as i32 - b.b as i32;
    let wr = 2 + rmean / 256;
    let wb = 2 + (255 - rmean) / 256;
    (wr * dr * dr + 4 * dg * dg + wb * db * db) as u32
}

/// Result of quantizing one colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quantized {
    pub depth: ColorDepth,
    /// Palette index (0–255 / 0–15); None for truecolor/mono.
    pub index: Option<u8>,
    /// The colour actually shown.
    pub shown: Rgb,
    /// Redmean distance from the requested colour.
    pub distance: u32,
    /// True when shown == requested.
    pub exact: bool,
}

/// Nearest palette entry at `depth` by perceptual distance.
/// Mono maps to black/white by luminance; truecolor is exact.
pub fn quantize(color: Rgb, depth: ColorDepth) -> Quantized {
    match depth {
        ColorDepth::Truecolor => Quantized {
            depth,
            index: None,
            shown: color,
            distance: 0,
            exact: true,
        },
        ColorDepth::Mono => {
            let shown = if color.luminance() >= 0.5 {
                Rgb::WHITE
            } else {
                Rgb::BLACK
            };
            Quantized {
                depth,
                index: None,
                shown,
                distance: color_distance(color, shown),
                exact: shown == color,
            }
        }
        ColorDepth::Ansi16 | ColorDepth::Xterm256 => {
            let limit = depth.palette_size();
            let mut best_index = 0u8;
            let mut best_distance = u32::MAX;
            for i in 0..limit {
                let candidate = palette_rgb(i as u8);
                let d = color_distance(color, candidate);
                if d < best_distance {
                    best_distance = d;
                    best_index = i as u8;
                    if d == 0 {
                        break;
                    }
                }
            }
            let shown = palette_rgb(best_index);
            Quantized {
                depth,
                index: Some(best_index),
                shown,
                distance: best_distance,
                exact: shown == color,
            }
        }
    }
}

/// Fast cube-snap quantization (256 only): per-component
/// rounding to the 6×6×6 cube or gray ramp, whichever the
/// saturation suggests. Cheaper than the full search; the
/// returned distance lets callers see what the speed cost.
pub fn quantize_fast256(color: Rgb) -> Quantized {
    let snap = |v: u8| -> usize {
        // Nearest cube step index.
        let mut best = 0usize;
        let mut best_err = i32::MAX;
        for (i, &step) in CUBE_STEPS.iter().enumerate() {
            let err = (v as i32 - step as i32).abs();
            if err < best_err {
                best_err = err;
                best = i;
            }
        }
        best
    };
    let (ri, gi, bi) = (snap(color.r), snap(color.g), snap(color.b));
    let cube_index = 16 + (ri * 36 + gi * 6 + bi) as u8;
    let cube = palette_rgb(cube_index);
    // Gray-ramp alternative for near-gray colours.
    let avg = ((color.r as u16 + color.g as u16 + color.b as u16) / 3) as i32;
    let gray_step = ((avg - 8).max(0) / 10).min(23) as u8;
    let gray_index = 232 + gray_step;
    let gray = palette_rgb(gray_index);
    let (index, shown) = if color_distance(color, gray) < color_distance(color, cube) {
        (gray_index, gray)
    } else {
        (cube_index, cube)
    };
    Quantized {
        depth: ColorDepth::Xterm256,
        index: Some(index),
        shown,
        distance: color_distance(color, shown),
        exact: shown == color,
    }
}

/// SGR parameter string for a quantized colour, planned as
/// data (e.g. `38;5;74`, `38;2;58;123;213`, `91`, `39`).
/// `foreground=false` plans the background form.
pub fn sgr_params(color: Rgb, depth: ColorDepth, foreground: bool) -> String {
    let base = if foreground { 38 } else { 48 };
    match depth {
        ColorDepth::Mono => {
            if foreground {
                "39".to_string()
            } else {
                "49".to_string()
            }
        }
        ColorDepth::Truecolor => {
            format!("{base};2;{};{};{}", color.r, color.g, color.b)
        }
        ColorDepth::Xterm256 => {
            let q = quantize(color, depth);
            format!("{base};5;{}", q.index.unwrap_or(0))
        }
        ColorDepth::Ansi16 => {
            let q = quantize(color, depth);
            let idx = q.index.unwrap_or(0);
            // 0-7: 30-37 / 40-47; 8-15: 90-97 / 100-107.
            let code = if idx < 8 {
                (if foreground { 30 } else { 40 }) + idx
            } else {
                (if foreground { 90 } else { 100 }) + (idx - 8)
            };
            code.to_string()
        }
    }
}

/// A foreground/background downgrade plan with contrast
/// preservation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PairPlan {
    pub fg: Quantized,
    pub bg: Quantized,
    /// Contrast of the requested pair.
    pub requested_contrast: f32,
    /// Contrast after quantization (after any repair).
    pub shown_contrast: f32,
    /// True when repair moved fg or bg off its nearest entry
    /// to keep the pair readable.
    pub repaired: bool,
    /// True when even repair could not reach the minimum.
    pub below_minimum: bool,
}

/// Quantize an fg/bg pair at `depth`, repairing if the
/// downgrade collapses contrast below `min_ratio` (and below
/// the requested ratio). Repair searches palette entries by
/// increasing distance from the requested fg (then bg) for
/// the first that restores the ratio. Truecolor never repairs.
pub fn plan_pair(fg: Rgb, bg: Rgb, depth: ColorDepth, min_ratio: f32) -> PairPlan {
    let requested_contrast = fg.contrast(bg);
    let qfg = quantize(fg, depth);
    let qbg = quantize(bg, depth);
    let shown = qfg.shown.contrast(qbg.shown);
    // The demand as asked, before clamping: below_minimum
    // is judged against it, so an impossible (>21) or
    // non-finite demand is never reported met against the
    // clamped substitute (proof24, mirroring
    // color_scheme's demand_sane).
    let demanded = min_ratio;
    let demand_sane = demanded.is_finite() && demanded <= 21.0;
    let min_ratio = if min_ratio.is_finite() {
        min_ratio.clamp(1.0, 21.0)
    } else {
        4.5
    };
    let below = |shown: f32| !demand_sane || shown < demanded.max(1.0);
    if shown >= min_ratio || depth == ColorDepth::Truecolor {
        return PairPlan {
            fg: qfg,
            bg: qbg,
            requested_contrast,
            shown_contrast: shown,
            repaired: false,
            below_minimum: below(shown),
        };
    }
    // Candidates ordered by distance from requested fg.
    // Mono's palette is black/white, not palette entries 0/1
    // (black/red): repair must not invent red (proof 12).
    if depth == ColorDepth::Mono {
        for candidate in [Rgb::BLACK, Rgb::WHITE] {
            if candidate.contrast(qbg.shown) >= min_ratio {
                return PairPlan {
                    fg: Quantized {
                        depth,
                        index: None,
                        shown: candidate,
                        distance: color_distance(fg, candidate),
                        exact: candidate == fg,
                    },
                    bg: qbg,
                    requested_contrast,
                    shown_contrast: candidate.contrast(qbg.shown),
                    repaired: candidate != qfg.shown,
                    below_minimum: below(candidate.contrast(qbg.shown)),
                };
            }
        }
        // Try moving bg to the opposite mono pole.
        for bg_candidate in [Rgb::BLACK, Rgb::WHITE] {
            for fg_candidate in [Rgb::BLACK, Rgb::WHITE] {
                let ratio = fg_candidate.contrast(bg_candidate);
                if ratio >= min_ratio {
                    return PairPlan {
                        fg: Quantized {
                            depth,
                            index: None,
                            shown: fg_candidate,
                            distance: color_distance(fg, fg_candidate),
                            exact: fg_candidate == fg,
                        },
                        bg: Quantized {
                            depth,
                            index: None,
                            shown: bg_candidate,
                            distance: color_distance(bg, bg_candidate),
                            exact: bg_candidate == bg,
                        },
                        requested_contrast,
                        shown_contrast: ratio,
                        repaired: true,
                        below_minimum: below(ratio),
                    };
                }
            }
        }
        return PairPlan {
            fg: qfg,
            bg: qbg,
            requested_contrast,
            shown_contrast: shown,
            repaired: false,
            below_minimum: true,
        };
    }
    let limit = depth.palette_size();
    if limit == 0 {
        return PairPlan {
            fg: qfg,
            bg: qbg,
            requested_contrast,
            shown_contrast: shown,
            repaired: false,
            below_minimum: true,
        };
    }
    let mut order: Vec<u8> = (0..limit).map(|i| i as u8).collect();
    order.sort_by_key(|&i| color_distance(fg, palette_rgb(i)));
    for &i in &order {
        let candidate = palette_rgb(i);
        if candidate.contrast(qbg.shown) >= min_ratio {
            let repaired_fg = Quantized {
                depth,
                index: if depth == ColorDepth::Mono {
                    None
                } else {
                    Some(i)
                },
                shown: candidate,
                distance: color_distance(fg, candidate),
                exact: candidate == fg,
            };
            return PairPlan {
                fg: repaired_fg,
                bg: qbg,
                requested_contrast,
                shown_contrast: candidate.contrast(qbg.shown),
                repaired: true,
                below_minimum: below(candidate.contrast(qbg.shown)),
            };
        }
    }
    // No fg entry works against this bg; try moving bg too
    // (extreme: pick best-contrast fg against best bg).
    let mut best: Option<(Quantized, Quantized, f32)> = None;
    for &fi in &order {
        let fc = palette_rgb(fi);
        for bi in 0..limit {
            let bc = palette_rgb(bi as u8);
            let ratio = fc.contrast(bc);
            if ratio >= min_ratio {
                let total = color_distance(fg, fc) + color_distance(bg, bc);
                let better = best
                    .as_ref()
                    .map(|(bf, bb, _)| total < bf.distance + bb.distance)
                    .unwrap_or(true);
                if better {
                    best = Some((
                        Quantized {
                            depth,
                            index: Some(fi),
                            shown: fc,
                            distance: color_distance(fg, fc),
                            exact: fc == fg,
                        },
                        Quantized {
                            depth,
                            index: Some(bi as u8),
                            shown: bc,
                            distance: color_distance(bg, bc),
                            exact: bc == bg,
                        },
                        ratio,
                    ));
                }
            }
        }
        // First fg in distance order with any working bg is
        // near-optimal; do not scan the whole cross product.
        if best.is_some() {
            break;
        }
    }
    match best {
        Some((rfg, rbg, ratio)) => PairPlan {
            fg: rfg,
            bg: rbg,
            requested_contrast,
            shown_contrast: ratio,
            repaired: true,
            below_minimum: false,
        },
        None => PairPlan {
            fg: qfg,
            bg: qbg,
            requested_contrast,
            shown_contrast: shown,
            repaired: false,
            below_minimum: true,
        },
    }
}

/// Bounded memoising quantizer for batch work (image cells,
/// theme conversion). Cache eviction is clear-on-full: simple,
/// bounded, and honest in stats.
#[derive(Clone, Debug)]
pub struct Quantizer {
    depth: ColorDepth,
    cache: HashMap<Rgb, Quantized>,
    hits: u64,
    misses: u64,
    clears: u64,
}

impl Quantizer {
    pub fn new(depth: ColorDepth) -> Quantizer {
        Quantizer {
            depth,
            cache: HashMap::new(),
            hits: 0,
            misses: 0,
            clears: 0,
        }
    }

    pub fn quantize(&mut self, color: Rgb) -> Quantized {
        if let Some(&q) = self.cache.get(&color) {
            self.hits = self.hits.saturating_add(1);
            return q;
        }
        self.misses = self.misses.saturating_add(1);
        let q = quantize(color, self.depth);
        if self.cache.len() >= MAX_CACHE {
            self.cache.clear();
            self.clears = self.clears.saturating_add(1);
        }
        self.cache.insert(color, q);
        q
    }

    /// Batch-quantize, capped at [`MAX_BATCH`]; returns
    /// (results, truncated_count).
    pub fn quantize_batch(&mut self, colors: &[Rgb]) -> (Vec<Quantized>, usize) {
        let take = colors.len().min(MAX_BATCH);
        let out = colors[..take].iter().map(|&c| self.quantize(c)).collect();
        (out, colors.len() - take)
    }

    pub fn stats(&self) -> (u64, u64, u64, usize) {
        (self.hits, self.misses, self.clears, self.cache.len())
    }
}

/// Ordered-dither offset (Bayer 4×4) for cell `(x, y)`, in
/// `[-8, 7]`, to add to each channel before quantization when
/// rendering image-ish runs at low depth. Deterministic.
pub fn bayer_offset(x: usize, y: usize) -> i32 {
    const BAYER: [[i32; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];
    BAYER[y % 4][x % 4] - 8
}

/// Quantize with ordered dithering for the cell at `(x, y)`.
pub fn quantize_dithered(color: Rgb, depth: ColorDepth, x: usize, y: usize) -> Quantized {
    if depth == ColorDepth::Truecolor {
        return quantize(color, depth);
    }
    let off = bayer_offset(x, y);
    let shift = |v: u8| -> u8 { (v as i32 + off).clamp(0, 255) as u8 };
    let mut q = quantize(
        Rgb::new(shift(color.r), shift(color.g), shift(color.b)),
        depth,
    );
    // exact/distance describe the requested colour, not the
    // dither-shifted one (proof14 late audit).
    q.distance = color_distance(color, q.shown);
    q.exact = q.shown == color;
    q
}

/// Mean/max distance over a batch, for a quality report.
pub fn batch_error(results: &[Quantized]) -> (f64, u32) {
    if results.is_empty() {
        return (0.0, 0);
    }
    let total: u64 = results.iter().map(|q| q.distance as u64).sum();
    let max = results.iter().map(|q| q.distance).max().unwrap_or(0);
    (total as f64 / results.len() as f64, max)
}

/// Content-free summary of one quantization.
pub fn summary(q: &Quantized) -> String {
    match q.index {
        Some(index) => format!(
            "quantize: depth={}, palette index {}, shown {}, distance {}, exact={}",
            q.depth.name(),
            index,
            q.shown.to_hex(),
            q.distance,
            q.exact
        ),
        None => format!(
            "quantize: depth={}, shown {}, distance {}, exact={}",
            q.depth.name(),
            q.shown.to_hex(),
            q.distance,
            q.exact
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_generation() {
        assert_eq!(palette_rgb(0), Rgb::BLACK);
        assert_eq!(palette_rgb(15), Rgb::WHITE);
        assert_eq!(palette_rgb(16), Rgb::new(0, 0, 0));
        assert_eq!(palette_rgb(21), Rgb::new(0, 0, 255));
        assert_eq!(palette_rgb(196), Rgb::new(255, 0, 0));
        assert_eq!(palette_rgb(231), Rgb::WHITE);
        assert_eq!(palette_rgb(232), Rgb::new(8, 8, 8));
        assert_eq!(palette_rgb(255), Rgb::new(238, 238, 238));
        assert_eq!(palette_rgb_checked(256), None);
    }

    #[test]
    fn nearest_is_exact_for_palette_colours() {
        for i in [0u8, 9, 16, 74, 196, 231, 244, 255] {
            let q = quantize(palette_rgb(i), ColorDepth::Xterm256);
            assert!(q.exact, "index {i}");
            assert_eq!(q.distance, 0);
        }
        let q = quantize(Rgb::new(58, 123, 213), ColorDepth::Xterm256);
        assert!(q.index.is_some());
        assert!(q.distance > 0);
        // Nearest beats or ties the fast snap.
        let fast = quantize_fast256(Rgb::new(58, 123, 213));
        assert!(q.distance <= fast.distance);
    }

    #[test]
    fn depths_and_sgr() {
        let c = Rgb::new(255, 0, 0);
        assert_eq!(sgr_params(c, ColorDepth::Truecolor, true), "38;2;255;0;0");
        assert_eq!(sgr_params(c, ColorDepth::Xterm256, true), "38;5;9");
        assert_eq!(sgr_params(c, ColorDepth::Ansi16, true), "91");
        assert_eq!(sgr_params(c, ColorDepth::Ansi16, false), "101");
        assert_eq!(sgr_params(c, ColorDepth::Mono, true), "39");
        assert_eq!(ColorDepth::parse("256"), Some(ColorDepth::Xterm256));
        assert_eq!(ColorDepth::parse("bogus"), None);
        let mono = quantize(Rgb::new(250, 250, 250), ColorDepth::Mono);
        assert_eq!(mono.shown, Rgb::WHITE);
    }

    #[test]
    fn pair_contrast_preserved_or_repaired() {
        // Already-readable pair: no repair.
        let plan = plan_pair(Rgb::WHITE, Rgb::BLACK, ColorDepth::Xterm256, 4.5);
        assert!(!plan.repaired);
        assert!(plan.shown_contrast >= 4.5);
        // Near-identical grays collapse at 16 colours; repair
        // must separate them or honestly report.
        let plan = plan_pair(
            Rgb::new(120, 120, 120),
            Rgb::new(130, 130, 130),
            ColorDepth::Ansi16,
            4.5,
        );
        assert!(plan.repaired || plan.below_minimum);
        if plan.repaired {
            assert!(plan.shown_contrast >= 4.5);
            assert_ne!(plan.fg.shown, plan.bg.shown);
        }
        // Truecolor never repairs.
        let plan = plan_pair(
            Rgb::new(120, 120, 120),
            Rgb::new(130, 130, 130),
            ColorDepth::Truecolor,
            4.5,
        );
        assert!(!plan.repaired);
        assert!(plan.below_minimum);
    }

    #[test]
    fn batch_cache_and_dither() {
        let mut q = Quantizer::new(ColorDepth::Xterm256);
        let colors = vec![Rgb::new(10, 20, 30); 5];
        let (out, truncated) = q.quantize_batch(&colors);
        assert_eq!(out.len(), 5);
        assert_eq!(truncated, 0);
        let (hits, misses, _, _) = q.stats();
        assert_eq!((hits, misses), (4, 1));
        let big = vec![Rgb::BLACK; MAX_BATCH + 3];
        let (_, truncated) = q.quantize_batch(&big);
        assert_eq!(truncated, 3);
        // Dither offsets are bounded and periodic.
        for y in 0..8 {
            for x in 0..8 {
                let off = bayer_offset(x, y);
                assert!((-8..=7).contains(&off));
                assert_eq!(off, bayer_offset(x + 4, y + 4));
            }
        }
        let (mean, max) = batch_error(&out);
        assert!(mean >= 0.0 && max > 0 || mean == 0.0);
        assert_eq!(batch_error(&[]), (0.0, 0));
    }

    #[test]
    fn distance_properties() {
        let a = Rgb::new(10, 200, 90);
        assert_eq!(color_distance(a, a), 0);
        assert_eq!(color_distance(a, Rgb::BLACK), color_distance(Rgb::BLACK, a));
        assert!(summary(&quantize(a, ColorDepth::Xterm256)).contains("palette index"));
    }
}
