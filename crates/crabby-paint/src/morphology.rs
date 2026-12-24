//! Mathematical morphology (Paint Leap-8).
//!
//! Earlier leaps cover selection-mask grow/shrink (a binary
//! mask operation in `selection_mask`) but not morphology as
//! an image operation. This module adds:
//!
//! - **Grayscale erosion/dilation** ([`erode`], [`dilate`])
//!   with rect/cross/ellipse/diamond/line structuring
//!   elements, plus the derived **opening, closing,
//!   morphological gradient, top-hat and black-hat**
//!   ([`morphology`]).
//! - **Binary morphology** ([`binary_morphology`]): luma is
//!   thresholded first, then the same operations run on the
//!   two-level image — the classic speckle-removal /
//!   hole-filling workflow.
//! - **Skeletonisation** ([`skeletonize`]): Zhang–Suen
//!   thinning of the thresholded foreground to a 1px-wide
//!   medial skeleton.
//! - **Morphological reconstruction by dilation**
//!   ([`reconstruct_by_dilation`]): geodesic dilation of a
//!   marker under a mask until stable — keeps whole
//!   connected components that touch the marker, removes
//!   everything else without distorting kept shapes.
//!
//! Honest limits: operations act on the R, G and B channels
//! independently (the centre pixel's alpha is preserved, so
//! a transparent region is not eroded into existence);
//! borders use clamped (replicated) edge pixels, which
//! slightly favours edge features over zero-padding;
//! skeletonisation is 8-connected Zhang–Suen, so diagonal
//! junctions can leave 2px knots; reconstruction is
//! grayscale (per-channel min with the mask).
//!
//! Hostile-input rules: inconsistent canvases refused,
//! radius/iterations clamped, work bounded by
//! [`MAX_MORPH_PIXELS`] and [`MAX_MORPH_WORK`], no panics,
//! deterministic.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest structuring-element radius.
pub const MAX_MORPH_RADIUS: u32 = 32;
/// Most erosion/dilation iterations per call.
pub const MAX_MORPH_ITERATIONS: u32 = 16;
/// Largest canvas (pixels) morphology will process.
pub const MAX_MORPH_PIXELS: usize = 33_554_432;
/// Bound on pixels × offsets × iterations for one call, so
/// a 32-radius rect on a huge canvas cannot hang the host.
pub const MAX_MORPH_WORK: u64 = 2_000_000_000;
/// Most thinning passes before giving up (a pathological
/// solid block thins roughly radius-many passes).
pub const MAX_SKELETON_PASSES: u32 = 4096;

/// Shape of the structuring element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructuringElement {
    /// Filled square `(2r+1)²`.
    Rect,
    /// Plus shape: centre row + centre column.
    Cross,
    /// Filled ellipse inscribed in the square.
    Ellipse,
    /// Manhattan ball `|dx| + |dy| <= r`.
    Diamond,
    /// Horizontal line segment.
    HLine,
    /// Vertical line segment.
    VLine,
}

impl StructuringElement {
    /// Stable label for UIs/agent verbs.
    pub fn label(self) -> &'static str {
        match self {
            Self::Rect => "rect",
            Self::Cross => "cross",
            Self::Ellipse => "ellipse",
            Self::Diamond => "diamond",
            Self::HLine => "hline",
            Self::VLine => "vline",
        }
    }

    /// Parse a label (case-insensitive); `None` if unknown.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "rect" | "square" => Some(Self::Rect),
            "cross" | "plus" => Some(Self::Cross),
            "ellipse" | "disc" | "disk" | "circle" => Some(Self::Ellipse),
            "diamond" => Some(Self::Diamond),
            "hline" | "horizontal" => Some(Self::HLine),
            "vline" | "vertical" => Some(Self::VLine),
            _ => None,
        }
    }

    /// The `(dx, dy)` offsets for `radius` (at most
    /// [`MAX_MORPH_RADIUS`]; empty past it; radius 0 is
    /// just the centre).
    pub fn offsets(self, radius: u32) -> Vec<(i32, i32)> {
        if radius > MAX_MORPH_RADIUS {
            return Vec::new();
        }
        let r = radius as i32;
        let mut out = Vec::new();
        for dy in -r..=r {
            for dx in -r..=r {
                let inside = match self {
                    Self::Rect => true,
                    Self::Cross => dx == 0 || dy == 0,
                    Self::Ellipse => {
                        r == 0 || (dx * dx + dy * dy) as f32 <= (r as f32 + 0.5).powi(2)
                    }
                    Self::Diamond => dx.abs() + dy.abs() <= r,
                    Self::HLine => dy == 0,
                    Self::VLine => dx == 0,
                };
                if inside {
                    out.push((dx, dy));
                }
            }
        }
        out
    }
}

/// Which morphological operation to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MorphOp {
    /// Per-channel minimum over the element (shrinks bright).
    Erode,
    /// Per-channel maximum over the element (grows bright).
    Dilate,
    /// Erode then dilate: removes bright speckle/thin lines.
    Open,
    /// Dilate then erode: fills dark holes/gaps.
    Close,
    /// Dilate minus erode: edge outline.
    Gradient,
    /// Original minus opening: bright features smaller than
    /// the element.
    TopHat,
    /// Closing minus original: dark features smaller than
    /// the element.
    BlackHat,
}

impl MorphOp {
    /// Stable label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Erode => "erode",
            Self::Dilate => "dilate",
            Self::Open => "open",
            Self::Close => "close",
            Self::Gradient => "gradient",
            Self::TopHat => "top-hat",
            Self::BlackHat => "black-hat",
        }
    }

    /// Parse a label (case-insensitive, `_`/`-` tolerant).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "erode" | "erosion" => Some(Self::Erode),
            "dilate" | "dilation" => Some(Self::Dilate),
            "open" | "opening" => Some(Self::Open),
            "close" | "closing" => Some(Self::Close),
            "gradient" => Some(Self::Gradient),
            "top-hat" | "tophat" => Some(Self::TopHat),
            "black-hat" | "blackhat" => Some(Self::BlackHat),
            _ => None,
        }
    }
}

fn usable(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_MORPH_PIXELS
}

fn rgb(px: u32) -> [u32; 3] {
    // Transparent pixels have no colour to erode/dilate.
    if px >> 24 == 0 {
        return [0; 3];
    }
    [(px >> 16) & 0xff, (px >> 8) & 0xff, px & 0xff]
}

fn pack(alpha: u32, c: [u32; 3]) -> u32 {
    if alpha == 0 {
        return 0;
    }
    (alpha << 24) | (c[0] << 16) | (c[1] << 8) | c[2]
}

/// One erosion (`min=true`) or dilation pass.
fn pass(canvas: &Canvas, offsets: &[(i32, i32)], min: bool) -> Canvas {
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let mut out = canvas.clone();
    for y in 0..h {
        for x in 0..w {
            let centre = canvas.pixels[(y * w + x) as usize];
            let mut acc = if min { [255u32; 3] } else { [0u32; 3] };
            for &(dx, dy) in offsets {
                let sx = (x + dx).clamp(0, w - 1);
                let sy = (y + dy).clamp(0, h - 1);
                let c = rgb(canvas.pixels[(sy * w + sx) as usize]);
                for ch in 0..3 {
                    acc[ch] = if min {
                        acc[ch].min(c[ch])
                    } else {
                        acc[ch].max(c[ch])
                    };
                }
            }
            out.pixels[(y * w + x) as usize] = pack(centre >> 24, acc);
        }
    }
    out
}

fn iterated(
    canvas: &Canvas,
    se: StructuringElement,
    radius: u32,
    iters: u32,
    min: bool,
) -> Option<Canvas> {
    if !usable(canvas) || radius > MAX_MORPH_RADIUS || iters > MAX_MORPH_ITERATIONS {
        return None;
    }
    if iters == 0 {
        return Some(canvas.clone());
    }
    let offsets = se.offsets(radius);
    let work = canvas.pixels.len() as u64 * offsets.len() as u64 * iters as u64;
    if work > MAX_MORPH_WORK {
        return None;
    }
    let mut cur = canvas.clone();
    for _ in 0..iters {
        cur = pass(&cur, &offsets, min);
    }
    Some(cur)
}

/// Grayscale erosion: per-channel minimum over the element.
pub fn erode(
    canvas: &Canvas,
    se: StructuringElement,
    radius: u32,
    iterations: u32,
) -> Option<Canvas> {
    iterated(canvas, se, radius, iterations, true)
}

/// Grayscale dilation: per-channel maximum over the element.
pub fn dilate(
    canvas: &Canvas,
    se: StructuringElement,
    radius: u32,
    iterations: u32,
) -> Option<Canvas> {
    iterated(canvas, se, radius, iterations, false)
}

fn combine(a: &Canvas, b: &Canvas, f: impl Fn(u32, u32) -> u32) -> Canvas {
    let mut out = a.clone();
    for (o, (&pa, &pb)) in out
        .pixels
        .iter_mut()
        .zip(a.pixels.iter().zip(b.pixels.iter()))
    {
        let (ca, cb) = (rgb(pa), rgb(pb));
        *o = pack(
            pa >> 24,
            [f(ca[0], cb[0]), f(ca[1], cb[1]), f(ca[2], cb[2])],
        );
    }
    out
}

/// Run any [`MorphOp`]. `iterations` repeats the whole
/// operation (for open/close that means erode+dilate each
/// round, which is the standard iterated opening).
pub fn morphology(
    canvas: &Canvas,
    op: MorphOp,
    se: StructuringElement,
    radius: u32,
    iterations: u32,
) -> Option<Canvas> {
    if !usable(canvas) || radius > MAX_MORPH_RADIUS || iterations > MAX_MORPH_ITERATIONS {
        return None;
    }
    if iterations == 0 {
        return Some(canvas.clone());
    }
    // Composite ops multiply passes: Open/Close run
    // 2 x iterations passes, Gradient 2 x iterations,
    // TopHat/BlackHat inherit Open/Close. Charge the
    // whole operation against MAX_MORPH_WORK up front —
    // per-call charging let composites reach 32x the cap.
    {
        let passes: u64 = match op {
            MorphOp::Erode | MorphOp::Dilate => iterations as u64,
            _ => 2 * iterations as u64,
        };
        let offsets = se.offsets(radius).len() as u64;
        let work = (canvas.pixels.len() as u64)
            .saturating_mul(offsets)
            .saturating_mul(passes);
        if work > MAX_MORPH_WORK {
            return None;
        }
    }
    match op {
        MorphOp::Erode => erode(canvas, se, radius, iterations),
        MorphOp::Dilate => dilate(canvas, se, radius, iterations),
        MorphOp::Open | MorphOp::Close => {
            let mut cur = canvas.clone();
            for _ in 0..iterations {
                cur = if op == MorphOp::Open {
                    dilate(&erode(&cur, se, radius, 1)?, se, radius, 1)?
                } else {
                    erode(&dilate(&cur, se, radius, 1)?, se, radius, 1)?
                };
            }
            Some(cur)
        }
        MorphOp::Gradient => {
            let d = dilate(canvas, se, radius, iterations)?;
            let e = erode(canvas, se, radius, iterations)?;
            Some(combine(&d, &e, |a, b| a.saturating_sub(b)))
        }
        MorphOp::TopHat => {
            let opened = morphology(canvas, MorphOp::Open, se, radius, iterations)?;
            Some(combine(canvas, &opened, |a, b| a.saturating_sub(b)))
        }
        MorphOp::BlackHat => {
            let closed = morphology(canvas, MorphOp::Close, se, radius, iterations)?;
            Some(combine(&closed, canvas, |a, b| a.saturating_sub(b)))
        }
    }
}

/// Luma (Rec. 601, composited over black by alpha so a
/// transparent pixel reads dark, matching mask intuition).
pub(crate) fn luma(px: u32) -> f32 {
    let a = (px >> 24) as f32 / 255.0;
    let c = rgb(px);
    (0.299 * c[0] as f32 + 0.587 * c[1] as f32 + 0.114 * c[2] as f32) * a
}

/// Threshold to a two-level canvas: luma `> threshold` is
/// opaque white, otherwise opaque black.
pub fn binarize(canvas: &Canvas, threshold: u8) -> Option<Canvas> {
    if !usable(canvas) {
        return None;
    }
    let mut out = canvas.clone();
    for px in &mut out.pixels {
        *px = if luma(*px) > threshold as f32 {
            0xffff_ffff
        } else {
            0xff00_0000
        };
    }
    Some(out)
}

/// Binary morphology: [`binarize`] then [`morphology`].
pub fn binary_morphology(
    canvas: &Canvas,
    threshold: u8,
    op: MorphOp,
    se: StructuringElement,
    radius: u32,
    iterations: u32,
) -> Option<Canvas> {
    morphology(&binarize(canvas, threshold)?, op, se, radius, iterations)
}

/// Zhang–Suen thinning of the thresholded foreground.
/// Output: opaque white skeleton on opaque black. A solid
/// foreground thins to its medial axis; already-thin
/// strokes are returned (nearly) unchanged. Bounded by
/// [`MAX_SKELETON_PASSES`] and a total pixel-pass work
/// budget; exceeding either returns `None` rather than a
/// partial skeleton presented as finished.
pub fn skeletonize(canvas: &Canvas, threshold: u8) -> Option<Canvas> {
    if !usable(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut fg: Vec<bool> = canvas
        .pixels
        .iter()
        .map(|&p| luma(p) > threshold as f32)
        .collect();
    let at = |fg: &[bool], x: i32, y: i32| -> bool {
        x >= 0 && y >= 0 && (x as usize) < w && (y as usize) < h && fg[y as usize * w + x as usize]
    };
    // Work budget: passes x pixels, not passes alone (a
    // solid 33M-pixel foreground would otherwise scan
    // billions of cells).
    let max_passes = (200_000_000u64 / (canvas.pixels.len() as u64).max(1))
        .min(MAX_SKELETON_PASSES as u64) as usize;
    let mut converged = false;
    for _ in 0..max_passes {
        let mut changed = false;
        for step in 0..2 {
            let mut remove = Vec::new();
            for y in 0..h as i32 {
                for x in 0..w as i32 {
                    if !at(&fg, x, y) {
                        continue;
                    }
                    // P2..P9 clockwise from north.
                    let p = [
                        at(&fg, x, y - 1),
                        at(&fg, x + 1, y - 1),
                        at(&fg, x + 1, y),
                        at(&fg, x + 1, y + 1),
                        at(&fg, x, y + 1),
                        at(&fg, x - 1, y + 1),
                        at(&fg, x - 1, y),
                        at(&fg, x - 1, y - 1),
                    ];
                    let neighbours = p.iter().filter(|&&v| v).count();
                    if !(2..=6).contains(&neighbours) {
                        continue;
                    }
                    let transitions = (0..8).filter(|&i| !p[i] && p[(i + 1) % 8]).count();
                    if transitions != 1 {
                        continue;
                    }
                    // Step 1 deletes SE-ish border, step 2 NW.
                    let (a, b) = if step == 0 {
                        (p[0] && p[2] && p[4], p[2] && p[4] && p[6])
                    } else {
                        (p[0] && p[2] && p[6], p[0] && p[4] && p[6])
                    };
                    if !a && !b {
                        remove.push((x as usize, y as usize));
                    }
                }
            }
            if !remove.is_empty() {
                changed = true;
                for (x, y) in remove {
                    fg[y * w + x] = false;
                }
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    if !converged {
        return None;
    }
    let mut out = canvas.clone();
    for (px, &on) in out.pixels.iter_mut().zip(fg.iter()) {
        *px = if on { 0xffff_ffff } else { 0xff00_0000 };
    }
    Some(out)
}

/// Morphological reconstruction by dilation: repeatedly
/// dilate `marker` (3×3 cross) and take the per-channel
/// minimum with `mask` until stable. The marker must be
/// `<= mask` pointwise for the classic guarantee; if it is
/// not, it is first clipped by the mask. Same-size canvases
/// required. Iteration is bounded by the pixel count (each
/// pass either stabilises or grows the support), with a
/// hard cap so hostile geometry cannot loop forever.
pub fn reconstruct_by_dilation(marker: &Canvas, mask: &Canvas) -> Option<Canvas> {
    if !usable(marker) || !usable(mask) {
        return None;
    }
    if marker.width != mask.width || marker.height != mask.height {
        return None;
    }
    // Alpha participates: the reconstruction's alpha is
    // min(marker, mask) dilated with the colour, so a
    // seeded opaque block comes back opaque instead of
    // alpha-0 white, and transparent mask areas stay
    // transparent. `combine` alone kept marker alpha.
    let clip = |a: &Canvas, b: &Canvas| -> Canvas {
        let mut out = combine(a, b, |x, y| x.min(y));
        for (o, (&pa, &pb)) in out
            .pixels
            .iter_mut()
            .zip(a.pixels.iter().zip(b.pixels.iter()))
        {
            let alpha = (pa >> 24).min(pb >> 24);
            *o = pack(alpha, rgb(*o));
        }
        out
    };
    let mut cur = clip(marker, mask);
    // Total-work budget, not pass count alone: each pass
    // is a full-canvas dilate, so 65k passes over a large
    // canvas is trillions of operations. Not converging
    // inside the budget is `None`, never a partial result
    // presented as the reconstruction.
    let cap = ((200_000_000u64 / (marker.pixels.len() as u64).max(1)).min(65_536) + 1) as u32;
    for _ in 0..cap {
        let mut grown = dilate(&cur, StructuringElement::Cross, 1, 1)?;
        // Dilate alpha alongside RGB (centre-alpha
        // preservation in `pass` would pin it to the seed).
        let src = cur.clone();
        let (w, h) = (cur.width as i32, cur.height as i32);
        for y in 0..h {
            for x in 0..w {
                let mut a = 0u32;
                for (dx, dy) in [(0, 0), (1, 0), (-1, 0), (0, 1), (0, -1)] {
                    let sx = (x + dx).clamp(0, w - 1);
                    let sy = (y + dy).clamp(0, h - 1);
                    a = a.max(src.pixels[(sy * w + sx) as usize] >> 24);
                }
                let idx = (y * w + x) as usize;
                grown.pixels[idx] = pack(a, rgb(grown.pixels[idx]));
            }
        }
        let next = clip(&grown, mask);
        if next.pixels == cur.pixels {
            return Some(next);
        }
        cur = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canvas(w: u32, h: u32, fill: u32) -> Canvas {
        Canvas::new(w, h, fill)
    }
    fn set(c: &mut Canvas, x: u32, y: u32, px: u32) {
        c.pixels[(y * c.width + x) as usize] = px;
    }
    fn white_count(c: &Canvas) -> usize {
        c.pixels.iter().filter(|&&p| p == 0xffff_ffff).count()
    }

    #[test]
    fn offsets_shapes() {
        assert_eq!(StructuringElement::Rect.offsets(1).len(), 9);
        assert_eq!(StructuringElement::Cross.offsets(2).len(), 9);
        assert_eq!(StructuringElement::Diamond.offsets(2).len(), 13);
        assert_eq!(StructuringElement::HLine.offsets(3).len(), 7);
        assert_eq!(StructuringElement::Rect.offsets(0).len(), 1);
        assert_eq!(
            StructuringElement::from_name(" Disc "),
            Some(StructuringElement::Ellipse)
        );
        assert_eq!(StructuringElement::from_name("nope"), None);
        assert_eq!(MorphOp::from_name("top_hat"), Some(MorphOp::TopHat));
    }

    #[test]
    fn erode_shrinks_dilate_grows() {
        let mut c = canvas(7, 7, 0xff00_0000);
        for y in 2..5 {
            for x in 2..5 {
                set(&mut c, x, y, 0xffff_ffff);
            }
        }
        let e = erode(&c, StructuringElement::Rect, 1, 1).unwrap();
        assert_eq!(white_count(&e), 1, "3x3 erodes to centre");
        let d = dilate(&c, StructuringElement::Rect, 1, 1).unwrap();
        assert_eq!(white_count(&d), 25, "3x3 dilates to 5x5");
    }

    #[test]
    fn open_removes_speckle_close_fills_hole() {
        let mut c = canvas(9, 9, 0xff00_0000);
        set(&mut c, 4, 4, 0xffff_ffff);
        let opened = morphology(&c, MorphOp::Open, StructuringElement::Rect, 1, 1).unwrap();
        assert_eq!(white_count(&opened), 0);
        let mut c2 = canvas(9, 9, 0xffff_ffff);
        set(&mut c2, 4, 4, 0xff00_0000);
        let closed = morphology(&c2, MorphOp::Close, StructuringElement::Rect, 1, 1).unwrap();
        assert_eq!(white_count(&closed), 81);
    }

    #[test]
    fn gradient_is_outline_tophat_is_speckle() {
        let mut c = canvas(9, 9, 0xff00_0000);
        for y in 3..6 {
            for x in 3..6 {
                set(&mut c, x, y, 0xffff_ffff);
            }
        }
        let g = morphology(&c, MorphOp::Gradient, StructuringElement::Cross, 1, 1).unwrap();
        // Outline ring around/inside the 3x3 block, centre dark.
        assert_eq!(g.get(4, 4), Some(0xff00_0000));
        assert_eq!(g.get(3, 4), Some(0xffff_ffff));
        let th = morphology(&c, MorphOp::TopHat, StructuringElement::Rect, 2, 1).unwrap();
        assert_eq!(
            th.get(4, 4),
            Some(0xffff_ffff),
            "block smaller than element"
        );
        let bh = morphology(&c, MorphOp::BlackHat, StructuringElement::Rect, 2, 1).unwrap();
        assert_eq!(white_count(&bh), 0, "no dark feature inside bright");
    }

    #[test]
    fn alpha_preserved_and_channels_independent() {
        let c = canvas(3, 3, 0x80ff_0000);
        let e = erode(&c, StructuringElement::Rect, 1, 1).unwrap();
        assert!(e.pixels.iter().all(|&p| p >> 24 == 0x80));
    }

    #[test]
    fn binary_morphology_thresholds_first() {
        let mut c = canvas(5, 5, 0xff10_1010);
        set(&mut c, 2, 2, 0xffc8_c8c8);
        let out =
            binary_morphology(&c, 100, MorphOp::Dilate, StructuringElement::Cross, 1, 1).unwrap();
        assert_eq!(white_count(&out), 5);
    }

    #[test]
    fn skeleton_thins_block_to_centre() {
        let mut c = canvas(9, 9, 0xff00_0000);
        for y in 2..7 {
            for x in 2..7 {
                set(&mut c, x, y, 0xffff_ffff);
            }
        }
        let s = skeletonize(&c, 128).unwrap();
        let n = white_count(&s);
        assert!((1..=5).contains(&n), "skeleton pixels {n}");
        assert_eq!(s.get(4, 4), Some(0xffff_ffff));
    }

    #[test]
    fn skeleton_keeps_thin_line() {
        let mut c = canvas(9, 5, 0xff00_0000);
        for x in 1..8 {
            set(&mut c, x, 2, 0xffff_ffff);
        }
        let s = skeletonize(&c, 128).unwrap();
        assert!(white_count(&s) >= 5);
    }

    #[test]
    fn reconstruction_keeps_touched_component_only() {
        let mut mask = canvas(12, 5, 0xff00_0000);
        for y in 1..4 {
            for x in 1..4 {
                set(&mut mask, x, y, 0xffff_ffff);
            }
            for x in 8..11 {
                set(&mut mask, x, y, 0xffff_ffff);
            }
        }
        let mut marker = canvas(12, 5, 0xff00_0000);
        set(&mut marker, 2, 2, 0xffff_ffff);
        let out = reconstruct_by_dilation(&marker, &mask).unwrap();
        assert_eq!(white_count(&out), 9, "only the seeded block survives");
        assert_eq!(out.get(9, 2), Some(0xff00_0000));
    }

    #[test]
    fn hostile_inputs_refused() {
        let bad = Canvas {
            width: 4,
            height: 4,
            pixels: vec![0; 3],
        };
        assert!(erode(&bad, StructuringElement::Rect, 1, 1).is_none());
        let c = canvas(4, 4, 0xffff_ffff);
        // Absurd radius/iterations refuse (proof22), do
        // not clamp, hang or panic.
        assert!(dilate(&c, StructuringElement::Rect, u32::MAX, u32::MAX).is_none());
        let other = canvas(5, 4, 0);
        assert!(reconstruct_by_dilation(&c, &other).is_none());
    }

    #[test]
    fn iterations_compound() {
        let mut c = canvas(11, 11, 0xff00_0000);
        set(&mut c, 5, 5, 0xffff_ffff);
        let once = dilate(&c, StructuringElement::Diamond, 1, 1).unwrap();
        let twice = dilate(&c, StructuringElement::Diamond, 1, 2).unwrap();
        assert_eq!(white_count(&once), 5);
        assert_eq!(white_count(&twice), 13);
    }
}
