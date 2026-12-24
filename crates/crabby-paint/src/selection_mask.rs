//! Per-pixel selection masks: the non-rectangular selection
//! depth the rectangular [`Selection`] cannot express.
//!
//! A [`SelectionMask`] is a coverage buffer (0 = unselected,
//! 255 = fully selected, in between = feathered edge) the
//! same size as a canvas. It can be built from a rectangle,
//! an ellipse, a freehand polygon (lasso), or a magic-wand
//! colour pick (contiguous region or every matching pixel),
//! combined with another mask (add / subtract / intersect),
//! inverted, grown, shrunk and feathered, and then used to
//! fill, clear or extract pixels with coverage-weighted
//! alpha. That is the model the GUI needs for ellipse/lasso/
//! wand tools; the rectangular selection and its transforms
//! in `document`/`canvas` are unchanged.
//!
//! Honest limits: coverage is 8-bit (no float mask), grow/
//! shrink are square (Chebyshev) morphology rather than a
//! true Euclidean distance transform, feathering is a box
//! blur (three passes approximate a Gaussian), and a mask
//! does not move text objects or layer masks the way a
//! rectangular selection transform does — it acts on pixels
//! of one canvas only.
//!
//! Hostile inputs are contained: dimensions clamp to the
//! canvas cap, a coverage buffer of the wrong length is
//! refused, non-finite polygon vertices select nothing,
//! polygon vertex counts and morphology radii are capped,
//! and combining masks of different sizes mutates nothing.

use crate::canvas::{blend_over, Canvas, MAX_CANVAS_DIM};
use crate::document::Selection;

/// Most vertices a lasso polygon may carry. A freehand drag
/// sampled per pointer event stays far below this; the cap
/// only bites on hostile/runaway point lists, whose
/// point-in-polygon test is O(pixels * vertices).
pub const MAX_POLYGON_POINTS: usize = 4096;

/// Largest grow/shrink/feather radius, in pixels.
pub const MAX_MASK_RADIUS: u32 = 64;

/// Largest eyedropper sample-average radius, in pixels.
pub const MAX_SAMPLE_RADIUS: u32 = 32;

/// How a new mask combines with the current selection, the
/// standard Shift/Alt selection-modifier semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombineOp {
    /// Discard the old selection.
    Replace,
    /// Union (coverage = max).
    Add,
    /// Difference (coverage saturating-subtracts).
    Subtract,
    /// Intersection (coverage = min).
    Intersect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectionMask {
    pub width: u32,
    pub height: u32,
    /// Row-major coverage, `width * height` entries.
    pub coverage: Vec<u8>,
}

impl SelectionMask {
    fn blank(width: u32, height: u32, value: u8) -> Self {
        // Invalid dimensions refuse as the 0x0 sentinel,
        // like Canvas::new, instead of clamping to 1x1.
        if width == 0 || height == 0 || width > MAX_CANVAS_DIM || height > MAX_CANVAS_DIM {
            return Self {
                width: 0,
                height: 0,
                coverage: Vec::new(),
            };
        }
        Self {
            width,
            height,
            coverage: vec![value; (width as u64 * height as u64) as usize],
        }
    }

    /// Nothing selected on a `width` x `height` canvas
    /// (invalid dimensions give the 0x0 refusal mask).
    pub fn empty(width: u32, height: u32) -> Self {
        Self::blank(width, height, 0)
    }

    /// Everything selected.
    pub fn full(width: u32, height: u32) -> Self {
        Self::blank(width, height, 255)
    }

    /// Wrap an existing coverage buffer. Refused (`None`)
    /// when the dimensions are zero/past the canvas cap or
    /// the buffer length is not exactly `width * height`
    /// (checked in u64, like [`Canvas::from_pixels`]).
    pub fn from_coverage(width: u32, height: u32, coverage: Vec<u8>) -> Option<Self> {
        if width == 0
            || height == 0
            || width > MAX_CANVAS_DIM
            || height > MAX_CANVAS_DIM
            || coverage.len() as u64 != width as u64 * height as u64
        {
            return None;
        }
        Some(Self {
            width,
            height,
            coverage,
        })
    }

    /// True when this mask lines up with `canvas` pixel for
    /// pixel (including a hostile canvas whose buffer length
    /// disagrees with its dimensions).
    pub fn matches(&self, canvas: &Canvas) -> bool {
        // Both buffers must actually hold width*height
        // entries: a forged 8192x8192 pair with 1 entry
        // each "matched" and extract_masked allocated a
        // full canvas from it (proof round 7).
        self.width == canvas.width
            && self.height == canvas.height
            && self.width >= 1
            && self.height >= 1
            && self.width <= MAX_CANVAS_DIM
            && self.height <= MAX_CANVAS_DIM
            && self.coverage.len() as u64 == self.width as u64 * self.height as u64
            && canvas.pixels.len() == self.coverage.len()
    }

    /// Coverage at a point; 0 outside the mask.
    pub fn coverage_at(&self, x: i32, y: i32) -> u8 {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            return 0;
        }
        self.coverage
            .get((y as u64 * self.width as u64 + x as u64) as usize)
            .copied()
            .unwrap_or(0)
    }

    /// True when coverage at the point is at least half.
    pub fn contains(&self, x: i32, y: i32) -> bool {
        self.coverage_at(x, y) >= 128
    }

    /// Number of pixels at least half selected.
    /// Coverage inside the mask rectangle; a hand-built
    /// buffer longer than `width * height` has its junk tail
    /// ignored by every count/area/emptiness report.
    fn bounded_coverage(&self) -> &[u8] {
        let area = (self.width as u64).saturating_mul(self.height as u64);
        let n = (self.coverage.len() as u64).min(area) as usize;
        &self.coverage[..n]
    }

    pub fn selected_count(&self) -> u64 {
        self.bounded_coverage()
            .iter()
            .filter(|&&c| c >= 128)
            .count() as u64
    }

    /// Sum of coverage / 255: the effective selected area,
    /// counting feathered edges fractionally.
    pub fn effective_area(&self) -> f64 {
        self.bounded_coverage()
            .iter()
            .map(|&c| c as f64)
            .sum::<f64>()
            / 255.0
    }

    pub fn is_empty(&self) -> bool {
        self.bounded_coverage().iter().all(|&c| c == 0)
    }

    /// Bounding box of pixels with any coverage, or `None`
    /// when nothing is selected. This is the rectangle a
    /// rectangular-selection consumer (crop, copy) can use.
    pub fn bounds(&self) -> Option<Selection> {
        // Iterate the coverage actually present, deriving
        // coordinates from the index: declared dimensions
        // alone drove billions of iterations on a forged
        // empty mask (and width as i32 goes negative past
        // i32::MAX).
        if self.width == 0 || self.width > MAX_CANVAS_DIM || self.height > MAX_CANVAS_DIM {
            return None;
        }
        let (mut x0, mut y0) = (i32::MAX, i32::MAX);
        let (mut x1, mut y1) = (i32::MIN, i32::MIN);
        for (i, &cov) in self.bounded_coverage().iter().enumerate() {
            if cov > 0 {
                let x = (i as u64 % self.width as u64) as i32;
                let y = (i as u64 / self.width as u64) as i32;
                x0 = x0.min(x);
                y0 = y0.min(y);
                x1 = x1.max(x);
                y1 = y1.max(y);
            }
        }
        if x1 < x0 {
            return None;
        }
        Some(Selection {
            x: x0,
            y: y0,
            width: (x1 - x0 + 1) as u32,
            height: (y1 - y0 + 1) as u32,
        })
    }

    /// Rectangular mask (the existing selection, as coverage).
    pub fn from_selection(width: u32, height: u32, sel: Selection) -> Self {
        let mut mask = Self::empty(width, height);
        if let Some(r) = sel.clipped(mask.width, mask.height) {
            for y in r.y..r.y + r.height as i32 {
                for x in r.x..r.x + r.width as i32 {
                    let i = (y as u32 * mask.width + x as u32) as usize;
                    mask.coverage[i] = 255;
                }
            }
        }
        mask
    }

    /// Elliptical mask inscribed in the corner box (corners
    /// may be given in any order, partly off-canvas). A
    /// degenerate box selects the single row/column it spans.
    pub fn ellipse(width: u32, height: u32, x0: i32, y0: i32, x1: i32, y1: i32) -> Self {
        let mut mask = Self::empty(width, height);
        let (xa, xb) = (x0.min(x1) as f64, x0.max(x1) as f64);
        let (ya, yb) = (y0.min(y1) as f64, y0.max(y1) as f64);
        let (cx, cy) = ((xa + xb + 1.0) / 2.0, (ya + yb + 1.0) / 2.0);
        let (rx, ry) = (
            ((xb - xa + 1.0) / 2.0).max(0.5),
            ((yb - ya + 1.0) / 2.0).max(0.5),
        );
        let (w, h) = (mask.width as i32, mask.height as i32);
        for y in (ya as i32).max(0)..=(yb as i32).min(h - 1) {
            for x in (xa as i32).max(0)..=(xb as i32).min(w - 1) {
                let nx = (x as f64 + 0.5 - cx) / rx;
                let ny = (y as f64 + 0.5 - cy) / ry;
                if nx * nx + ny * ny <= 1.0 {
                    let i = (y as u32 * mask.width + x as u32) as usize;
                    mask.coverage[i] = 255;
                }
            }
        }
        mask
    }

    /// Freehand lasso: pixels whose centre is inside the
    /// polygon (even-odd rule, so a self-crossing lasso
    /// leaves the crossed lobe unselected, as in mainstream
    /// editors). Fewer than 3 points, a non-finite vertex, or
    /// more than [`MAX_POLYGON_POINTS`] vertices select
    /// nothing rather than guessing.
    pub fn polygon(width: u32, height: u32, points: &[(f32, f32)]) -> Self {
        let mut mask = Self::empty(width, height);
        if mask.width == 0 || mask.height == 0 {
            // Invalid dimensions: the 0x0 refusal sentinel.
            // Scanning would clamp against w-1/h-1 = -1 and
            // panic (proof24).
            return mask;
        }
        if points.len() < 3
            || points.len() > MAX_POLYGON_POINTS
            || !points.iter().all(|(x, y)| x.is_finite() && y.is_finite())
        {
            return mask;
        }
        // Only scan the polygon's bounding box, clipped.
        let (mut min_x, mut min_y) = (f32::MAX, f32::MAX);
        let (mut max_x, mut max_y) = (f32::MIN, f32::MIN);
        for &(x, y) in points {
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x);
            max_y = max_y.max(y);
        }
        let (w, h) = (mask.width as i32, mask.height as i32);
        let x_lo = (min_x.floor() as i32).clamp(0, w - 1);
        let x_hi = (max_x.ceil() as i32).clamp(0, w - 1);
        let y_lo = (min_y.floor() as i32).clamp(0, h - 1);
        let y_hi = (max_y.ceil() as i32).clamp(0, h - 1);
        if max_x < 0.0 || max_y < 0.0 || min_x >= w as f32 || min_y >= h as f32 {
            return mask;
        }
        // Scanline even-odd fill: per row, collect the
        // edge crossings at the row centre, sort them, and
        // fill between crossing pairs. O(rows * vertices +
        // pixels), not O(pixels * vertices).
        let mut crossings: Vec<f64> = Vec::with_capacity(points.len());
        for y in y_lo..=y_hi {
            let py = y as f64 + 0.5;
            crossings.clear();
            let mut j = points.len() - 1;
            for i in 0..points.len() {
                let (xi, yi) = (points[i].0 as f64, points[i].1 as f64);
                let (xj, yj) = (points[j].0 as f64, points[j].1 as f64);
                if (yi > py) != (yj > py) {
                    crossings.push(xi + (py - yi) / (yj - yi) * (xj - xi));
                }
                j = i;
            }
            crossings.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            for pair in crossings.chunks_exact(2) {
                // Pixel centres strictly between the pair.
                // Clamp in f64 first: crossings can lie far
                // outside i32 range for extreme vertices, and
                // `as i32 + 1` overflowed there.
                let start =
                    ((pair[0] - 0.5).floor() + 1.0).clamp(x_lo as f64, x_hi as f64 + 1.0) as i32;
                let end =
                    ((pair[1] - 0.5).ceil() - 1.0).clamp(x_lo as f64 - 1.0, x_hi as f64) as i32;
                for x in start..=end {
                    let idx = (y as u32 * mask.width + x as u32) as usize;
                    mask.coverage[idx] = 255;
                }
            }
        }
        mask
    }

    /// Magic wand: select pixels within `tolerance` (per
    /// channel, alpha included, measured against the seed
    /// colour exactly as [`Canvas::flood_fill`] measures it,
    /// so a slow gradient cannot leak). `contiguous` selects
    /// only the connected region around the seed (4-connected,
    /// matching flood fill); otherwise every matching pixel
    /// on the canvas is selected ("select by colour"). A seed
    /// outside the canvas selects nothing.
    pub fn from_color(canvas: &Canvas, x: i32, y: i32, tolerance: u8, contiguous: bool) -> Self {
        let mut mask = Self::empty(canvas.width, canvas.height);
        if !mask.matches(canvas) {
            return mask;
        }
        let Some(seed) = canvas.get(x, y) else {
            return mask;
        };
        // Alpha-0 stored RGB is invisible: canonicalise both
        // sides so transparent pixels match each other.
        let canon = |px: u32| if px >> 24 == 0 { 0 } else { px };
        let seed = canon(seed);
        let close = |px: u32| -> bool {
            let px = canon(px);
            [24u32, 16, 8, 0].iter().all(|shift| {
                let a = ((px >> shift) & 0xff) as i32;
                let b = ((seed >> shift) & 0xff) as i32;
                (a - b).abs() <= tolerance as i32
            })
        };
        if !contiguous {
            for (cov, &px) in mask.coverage.iter_mut().zip(&canvas.pixels) {
                if close(px) {
                    *cov = 255;
                }
            }
            return mask;
        }
        let (w, h) = (canvas.width as i32, canvas.height as i32);
        let mut stack = vec![(x, y)];
        while let Some((cx, cy)) = stack.pop() {
            if cx < 0 || cy < 0 || cx >= w || cy >= h {
                continue;
            }
            let i = (cy * w + cx) as usize;
            if mask.coverage[i] != 0 || !close(canvas.pixels[i]) {
                continue;
            }
            mask.coverage[i] = 255;
            stack.push((cx + 1, cy));
            stack.push((cx - 1, cy));
            stack.push((cx, cy + 1));
            stack.push((cx, cy - 1));
        }
        mask
    }

    /// Combine `other` into this mask. Returns false and
    /// mutates nothing when either mask is forged/invalid
    /// or the sizes differ.
    fn is_valid(&self) -> bool {
        self.width >= 1
            && self.height >= 1
            && self.width <= MAX_CANVAS_DIM
            && self.height <= MAX_CANVAS_DIM
            && self.coverage.len() as u64 == self.width as u64 * self.height as u64
    }

    pub fn combine(&mut self, other: &SelectionMask, op: CombineOp) -> bool {
        if !self.is_valid()
            || !other.is_valid()
            || self.width != other.width
            || self.height != other.height
        {
            return false;
        }
        for (a, &b) in self.coverage.iter_mut().zip(&other.coverage) {
            *a = match op {
                CombineOp::Replace => b,
                CombineOp::Add => (*a).max(b),
                CombineOp::Subtract => a.saturating_sub(b),
                CombineOp::Intersect => (*a).min(b),
            };
        }
        true
    }

    pub fn invert(&mut self) {
        for c in &mut self.coverage {
            *c = 255 - *c;
        }
    }

    /// Dilate by `radius` pixels (square structuring
    /// element, radius at most [`MAX_MASK_RADIUS`]):
    /// every pixel within Chebyshev distance `radius` of a
    /// selected pixel takes the strongest nearby coverage.
    /// Separable sliding-window max-filter, O(pixels)
    /// regardless of radius.
    pub fn grow(&mut self, radius: u32) {
        self.morph(radius, true);
    }

    /// Erode by `radius` pixels: a pixel keeps only the
    /// weakest coverage within Chebyshev distance `radius`,
    /// so thin selections vanish and edges retreat. Pixels
    /// near the canvas edge erode as if outside were
    /// unselected (a full-canvas selection shrinks inward).
    pub fn shrink(&mut self, radius: u32) {
        self.morph(radius, false);
    }

    fn morph(&mut self, radius: u32, dilate: bool) {
        if radius > MAX_MASK_RADIUS {
            return;
        }
        let radius = radius as i32;
        if radius == 0 || self.coverage.is_empty() {
            return;
        }
        let (w, h) = (self.width as i32, self.height as i32);
        if w <= 0 || h <= 0 || self.coverage.len() as u64 != w as u64 * h as u64 {
            return;
        }
        // Separable sliding-window extremum (proof round
        // 8): the naive per-pixel window scan was
        // O(pixels * radius) -- an 8192x8192 mask at
        // radius 64 ran ~17B neighbour visits. A monotonic
        // deque makes each pass O(pixels). Outside the
        // mask counts as 0, as before.
        let mut tmp = vec![0u8; self.coverage.len()];
        // Rows: line = y, i = x, index = y*w + x.
        slide_rows(&self.coverage, &mut tmp, w, h, radius, dilate);
        slide_cols(&tmp, &mut self.coverage, w, h, radius, dilate);
        fn slide_rows(src: &[u8], dst: &mut [u8], w: i32, h: i32, radius: i32, dilate: bool) {
            for y in 0..h {
                let row = &src[(y * w) as usize..((y + 1) * w) as usize];
                let out = &mut dst[(y * w) as usize..((y + 1) * w) as usize];
                slide_line(row, out, radius, dilate);
            }
        }
        fn slide_cols(src: &[u8], dst: &mut [u8], w: i32, h: i32, radius: i32, dilate: bool) {
            use std::collections::VecDeque;
            let value = |x: i32, y: i32| -> u8 {
                if y < 0 || y >= h {
                    0
                } else {
                    src[(y * w + x) as usize]
                }
            };
            let better = |a: u8, b: u8| if dilate { a >= b } else { a <= b };
            for x in 0..w {
                let mut deque: VecDeque<i32> = VecDeque::new();
                for i in -radius..=radius {
                    while deque
                        .back()
                        .is_some_and(|&b| better(value(x, i), value(x, b)))
                    {
                        deque.pop_back();
                    }
                    deque.push_back(i);
                }
                for y in 0..h {
                    while deque.front().is_some_and(|&f| f < y - radius) {
                        deque.pop_front();
                    }
                    dst[(y * w + x) as usize] = deque.front().map_or(0, |&f| value(x, f));
                    let i = y + radius + 1;
                    while deque
                        .back()
                        .is_some_and(|&b| better(value(x, i), value(x, b)))
                    {
                        deque.pop_back();
                    }
                    deque.push_back(i);
                }
            }
        }
        fn slide_line(src: &[u8], dst: &mut [u8], radius: i32, dilate: bool) {
            use std::collections::VecDeque;
            let len = src.len() as i32;
            let value = |i: i32| -> u8 {
                if i < 0 || i >= len {
                    0
                } else {
                    src[i as usize]
                }
            };
            let better = |a: u8, b: u8| if dilate { a >= b } else { a <= b };
            let mut deque: VecDeque<i32> = VecDeque::new();
            for i in -radius..=radius {
                while deque.back().is_some_and(|&b| better(value(i), value(b))) {
                    deque.pop_back();
                }
                deque.push_back(i);
            }
            for x in 0..len {
                while deque.front().is_some_and(|&f| f < x - radius) {
                    deque.pop_front();
                }
                dst[x as usize] = deque.front().map_or(0, |&f| value(f));
                let i = x + radius + 1;
                while deque.back().is_some_and(|&b| better(value(i), value(b))) {
                    deque.pop_back();
                }
                deque.push_back(i);
            }
        }
    }

    /// Feather the edge: three separable box-blur passes of
    /// the given radius (at most [`MAX_MASK_RADIUS`]),
    /// approximating a Gaussian
    /// falloff. Total coverage is roughly preserved; a hard
    /// edge becomes a smooth ramp whose support extends up
    /// to `3 * radius` pixels either side of the edge.
    /// Radius 0 is a no-op.
    pub fn feather(&mut self, radius: u32) {
        if radius > MAX_MASK_RADIUS {
            return;
        }
        let radius = radius as i32;
        if radius == 0 || self.coverage.is_empty() {
            return;
        }
        let (w, h) = (self.width as i32, self.height as i32);
        if w <= 0 || h <= 0 || self.coverage.len() as u64 != w as u64 * h as u64 {
            return;
        }
        for _ in 0..3 {
            let src = self.coverage.clone();
            // Horizontal.
            let mut tmp = vec![0u8; src.len()];
            for y in 0..h {
                // Sliding window sum for O(1) per pixel.
                let mut sum: u32 = 0;
                for dx in -radius..=radius {
                    sum += src[(y * w + dx.clamp(0, w - 1)) as usize] as u32;
                }
                let n = (2 * radius + 1) as u32;
                for x in 0..w {
                    tmp[(y * w + x) as usize] = ((sum + n / 2) / n).min(255) as u8;
                    let out_x = (x - radius).clamp(0, w - 1);
                    let in_x = (x + radius + 1).clamp(0, w - 1);
                    sum = sum - src[(y * w + out_x) as usize] as u32
                        + src[(y * w + in_x) as usize] as u32;
                }
            }
            // Vertical.
            for x in 0..w {
                let mut sum: u32 = 0;
                for dy in -radius..=radius {
                    sum += tmp[(dy.clamp(0, h - 1) * w + x) as usize] as u32;
                }
                let n = (2 * radius + 1) as u32;
                for y in 0..h {
                    self.coverage[(y * w + x) as usize] = ((sum + n / 2) / n).min(255) as u8;
                    let out_y = (y - radius).clamp(0, h - 1);
                    let in_y = (y + radius + 1).clamp(0, h - 1);
                    sum = sum - tmp[(out_y * w + x) as usize] as u32
                        + tmp[(in_y * w + x) as usize] as u32;
                }
            }
        }
    }
}

impl Canvas {
    /// Fill the masked region with `color`, alpha scaled by
    /// coverage so feathered edges blend. Returns pixels
    /// whose coverage was non-zero. A mask that does not
    /// match this canvas fills nothing.
    pub fn fill_masked(&mut self, mask: &SelectionMask, color: u32) -> usize {
        if !mask.matches(self) {
            return 0;
        }
        let base_a = (color >> 24) & 0xff;
        if base_a == 0 {
            return 0;
        }
        let mut changed = 0;
        for (px, &cov) in self.pixels.iter_mut().zip(&mask.coverage) {
            if cov == 0 {
                continue;
            }
            let a = (base_a * cov as u32 + 127) / 255;
            if a > 0 {
                *px = blend_over(*px, (color & 0x00ff_ffff) | (a << 24));
                changed += 1;
            }
        }
        changed
    }

    /// Erase the masked region towards transparency: alpha
    /// scales by `1 - coverage/255`, and a fully erased
    /// pixel becomes transparent black (no stored-RGB
    /// residue). Returns pixels changed.
    pub fn clear_masked(&mut self, mask: &SelectionMask) -> usize {
        if !mask.matches(self) {
            return 0;
        }
        let mut changed = 0;
        for (px, &cov) in self.pixels.iter_mut().zip(&mask.coverage) {
            if cov == 0 || *px == 0 {
                continue;
            }
            let a = (*px >> 24) & 0xff;
            let new_a = (a * (255 - cov as u32) + 127) / 255;
            *px = if new_a == 0 {
                0
            } else {
                (*px & 0x00ff_ffff) | (new_a << 24)
            };
            changed += 1;
        }
        changed
    }

    /// Copy the masked region into a new canvas of the same
    /// size: coverage scales alpha, everything else is
    /// transparent. `None` when the mask does not match.
    pub fn extract_masked(&self, mask: &SelectionMask) -> Option<Canvas> {
        if !mask.matches(self) {
            return None;
        }
        let mut out = Canvas::new(self.width, self.height, 0);
        for (dst, (&px, &cov)) in out
            .pixels
            .iter_mut()
            .zip(self.pixels.iter().zip(&mask.coverage))
        {
            let a = (((px >> 24) & 0xff) * cov as u32 + 127) / 255;
            *dst = if a == 0 {
                0
            } else {
                (px & 0x00ff_ffff) | (a << 24)
            };
        }
        Some(out)
    }

    /// Replace every pixel within `tolerance` (per channel,
    /// alpha included) of `target` with `replacement`,
    /// wherever it is — the non-contiguous counterpart of
    /// [`Canvas::flood_fill`]. Returns pixels changed; a
    /// replacement identical to a matched pixel still counts
    /// as matched only when it actually differs.
    pub fn replace_color_global(&mut self, target: u32, replacement: u32, tolerance: u8) -> usize {
        if !self.is_consistent() {
            // Forged geometry: iterating the raw buffer
            // mutated pixels no canvas holds (proof24).
            return 0;
        }
        // Alpha-0 stored RGB is invisible on both sides, and a
        // transparent replacement writes canonical transparent.
        let canon = |px: u32| if px >> 24 == 0 { 0 } else { px };
        let (target, replacement) = (canon(target), canon(replacement));
        let mut changed = 0;
        for px in &mut self.pixels {
            let cur = canon(*px);
            let close = [24u32, 16, 8, 0].iter().all(|shift| {
                let a = ((cur >> shift) & 0xff) as i32;
                let b = ((target >> shift) & 0xff) as i32;
                (a - b).abs() <= tolerance as i32
            });
            if close && *px != replacement {
                *px = replacement;
                changed += 1;
            }
        }
        changed
    }

    /// Average colour (premultiplied) of the square
    /// neighbourhood of radius `radius` (at most
    /// [`MAX_SAMPLE_RADIUS`]; past it, `None` rather than a
    /// clamped neighbourhood, proof24) around
    /// a point — an eyedropper with a sample size, so picking
    /// from a noisy/photo area gives the local tone instead
    /// of one stray pixel. `None` when the point is outside
    /// the canvas or the neighbourhood is fully transparent.
    pub fn sample_average(&self, x: i32, y: i32, radius: u32) -> Option<u32> {
        // Pub fields: a truncated pixel buffer made the
        // neighbourhood index panic even though get(x, y)
        // succeeded (proof round 7).
        if !self.is_consistent() {
            return None;
        }
        self.get(x, y)?;
        if radius > MAX_SAMPLE_RADIUS {
            return None;
        }
        let radius = radius as i32;
        let (w, h) = (self.width as i32, self.height as i32);
        // [sum a, sum r*a, sum g*a, sum b*a, count]
        let mut sums = [0u64; 5];
        for sy in (y - radius).max(0)..=(y + radius).min(h - 1) {
            for sx in (x - radius).max(0)..=(x + radius).min(w - 1) {
                let px = self.pixels[(sy * w + sx) as usize];
                let a = ((px >> 24) & 0xff) as u64;
                sums[0] += a;
                for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                    sums[i + 1] += ((px >> shift) & 0xff) as u64 * a;
                }
                sums[4] += 1;
            }
        }
        if sums[0] == 0 {
            return None;
        }
        let a = ((sums[0] + sums[4] / 2) / sums[4]).min(255) as u32;
        if a == 0 {
            // Averaged alpha rounded to zero: canonical
            // transparent, never alpha-0 with stored RGB
            // riding along as a colour (proof round 11).
            return Some(0);
        }
        let chan = |v: u64| (((v + sums[0] / 2) / sums[0]).min(255)) as u32;
        Some((a << 24) | (chan(sums[1]) << 16) | (chan(sums[2]) << 8) | chan(sums[3]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLACK: u32 = 0xff00_0000;
    const WHITE: u32 = 0xffff_ffff;
    const RED: u32 = 0xffff_0000;

    #[test]
    fn ellipse_and_rect_masks() {
        let m = SelectionMask::ellipse(20, 20, 2, 2, 17, 17);
        assert!(m.contains(10, 10));
        assert!(!m.contains(2, 2), "corner outside ellipse");
        assert!(!m.contains(0, 10));
        let b = m.bounds().unwrap();
        assert_eq!((b.x, b.y, b.width, b.height), (2, 2, 16, 16));
        // Reversed corners and off-canvas boxes are fine.
        let m2 = SelectionMask::ellipse(20, 20, 17, 17, -5, -5);
        assert!(m2.contains(5, 5));
        let r = SelectionMask::from_selection(
            10,
            10,
            Selection {
                x: 8,
                y: 8,
                width: 10,
                height: 10,
            },
        );
        assert_eq!(r.selected_count(), 4, "clipped to canvas");
        assert!(SelectionMask::empty(4, 4).bounds().is_none());
        assert_eq!(SelectionMask::full(4, 3).selected_count(), 12);
    }

    #[test]
    fn polygon_lasso_even_odd_and_hostile() {
        // Right triangle covering the top-left half.
        let m = SelectionMask::polygon(20, 20, &[(0.0, 0.0), (20.0, 0.0), (0.0, 20.0)]);
        assert!(m.contains(2, 2));
        assert!(!m.contains(17, 17));
        // Bowtie: even-odd leaves top/bottom lobes unselected.
        let bow = SelectionMask::polygon(
            20,
            20,
            &[(0.0, 0.0), (20.0, 20.0), (20.0, 0.0), (0.0, 20.0)],
        );
        assert!(bow.contains(2, 10), "left lobe");
        assert!(!bow.contains(10, 2), "top lobe unselected");
        // Hostile: too few, non-finite, too many, off-canvas.
        assert!(SelectionMask::polygon(8, 8, &[(0.0, 0.0), (4.0, 4.0)]).is_empty());
        assert!(
            SelectionMask::polygon(8, 8, &[(0.0, 0.0), (f32::NAN, 4.0), (0.0, 8.0)]).is_empty()
        );
        let many = vec![(1.0f32, 1.0f32); MAX_POLYGON_POINTS + 1];
        assert!(SelectionMask::polygon(8, 8, &many).is_empty());
        assert!(SelectionMask::polygon(
            8,
            8,
            &[(-100.0, -100.0), (-50.0, -100.0), (-100.0, -50.0)]
        )
        .is_empty());
    }

    #[test]
    fn magic_wand_contiguous_vs_global() {
        // Two red squares separated by white.
        let mut c = Canvas::new(20, 10, WHITE);
        c.rect_shape(0, 0, 4, 9, 1.0, RED, true);
        c.rect_shape(15, 0, 19, 9, 1.0, RED, true);
        let wand = SelectionMask::from_color(&c, 2, 5, 0, true);
        assert_eq!(wand.selected_count(), 50, "one square only");
        let global = SelectionMask::from_color(&c, 2, 5, 0, false);
        assert_eq!(global.selected_count(), 100, "both squares");
        // Tolerance matches near colours; seed outside = empty.
        let near = SelectionMask::from_color(&c, 10, 5, 255, false);
        assert_eq!(near.selected_count(), 200);
        assert!(SelectionMask::from_color(&c, -1, 5, 0, true).is_empty());
        // Diagonal contact does not connect (4-connected).
        let mut d = Canvas::new(3, 3, WHITE);
        d.set(0, 0, RED);
        d.set(1, 1, RED);
        assert_eq!(
            SelectionMask::from_color(&d, 0, 0, 0, true).selected_count(),
            1
        );
    }

    #[test]
    fn combine_invert_grow_shrink_feather() {
        let mut a = SelectionMask::from_selection(
            20,
            20,
            Selection {
                x: 5,
                y: 5,
                width: 10,
                height: 10,
            },
        );
        let b = SelectionMask::from_selection(
            20,
            20,
            Selection {
                x: 10,
                y: 5,
                width: 10,
                height: 10,
            },
        );
        let mut u = a.clone();
        assert!(u.combine(&b, CombineOp::Add));
        assert_eq!(u.selected_count(), 150);
        let mut i = a.clone();
        assert!(i.combine(&b, CombineOp::Intersect));
        assert_eq!(i.selected_count(), 50);
        let mut s = a.clone();
        assert!(s.combine(&b, CombineOp::Subtract));
        assert_eq!(s.selected_count(), 50);
        // Size mismatch refuses and mutates nothing.
        let wrong = SelectionMask::empty(10, 10);
        let before = a.clone();
        assert!(!a.combine(&wrong, CombineOp::Add));
        assert_eq!(a, before);

        let mut g = a.clone();
        g.grow(2);
        assert_eq!(g.bounds().unwrap().width, 14);
        let mut sh = a.clone();
        sh.shrink(2);
        assert_eq!(sh.selected_count(), 36);
        // Full selection shrinks away from the canvas edge.
        let mut full = SelectionMask::full(10, 10);
        full.shrink(1);
        assert_eq!(full.selected_count(), 64);
        // Feather makes a ramp, roughly preserving area.
        let mut f = SelectionMask::from_selection(
            40,
            40,
            Selection {
                x: 10,
                y: 10,
                width: 20,
                height: 20,
            },
        );
        let area_before = f.effective_area();
        f.feather(3);
        assert!(f.coverage_at(10, 20) > 0 && f.coverage_at(10, 20) < 255);
        assert_eq!(f.coverage_at(20, 20), 255);
        assert!((f.effective_area() - area_before).abs() < 12.0);
        f.feather(0);
        // Invert.
        let mut inv = SelectionMask::empty(4, 4);
        inv.invert();
        assert_eq!(inv.selected_count(), 16);
        // Huge radius caps instead of hanging.
        let mut capped = SelectionMask::full(8, 8);
        capped.grow(u32::MAX);
        capped.feather(u32::MAX);
    }

    #[test]
    fn masked_fill_clear_extract_and_replace() {
        let mut c = Canvas::new(20, 20, WHITE);
        let m = SelectionMask::ellipse(20, 20, 5, 5, 14, 14);
        let n = c.fill_masked(&m, BLACK);
        assert!(n > 50);
        assert_eq!(c.get(10, 10), Some(BLACK));
        assert_eq!(c.get(0, 0), Some(WHITE));
        // Mismatched mask fills nothing.
        assert_eq!(c.fill_masked(&SelectionMask::full(5, 5), RED), 0);
        // Extract: selected keeps colour, rest transparent.
        let ex = c.extract_masked(&m).unwrap();
        assert_eq!(ex.get(10, 10), Some(BLACK));
        assert_eq!(ex.get(0, 0), Some(0));
        assert!(c.extract_masked(&SelectionMask::full(5, 5)).is_none());
        // Clear erases to transparent black, no RGB residue.
        let cleared = c.clear_masked(&m);
        assert_eq!(cleared, n);
        assert_eq!(c.get(10, 10), Some(0));
        assert_eq!(c.get(0, 0), Some(WHITE));
        // Feathered fill blends at the edge.
        let mut c2 = Canvas::new(60, 60, WHITE);
        let mut fm = SelectionMask::from_selection(
            60,
            60,
            Selection {
                x: 20,
                y: 20,
                width: 20,
                height: 20,
            },
        );
        fm.feather(2);
        c2.fill_masked(&fm, BLACK);
        let edge = c2.get(20, 30).unwrap() & 0xff;
        assert!(edge > 10 && edge < 245, "blended edge {edge}");
        assert_eq!(c2.get(30, 30), Some(BLACK));

        // Global replace honours tolerance and counts changes.
        let mut c3 = Canvas::new(4, 1, WHITE);
        c3.pixels[0] = RED;
        c3.pixels[1] = 0xfffe_0101;
        c3.pixels[2] = BLACK;
        assert_eq!(c3.replace_color_global(RED, 0xff00_00ff, 4), 2);
        assert_eq!(c3.pixels[2], BLACK);
        assert_eq!(c3.replace_color_global(RED, RED, 0), 0);
    }

    #[test]
    fn sample_average_and_coverage_validation() {
        let mut c = Canvas::new(5, 5, BLACK);
        c.pixels[12] = WHITE;
        // Radius 0 = the pixel itself; radius 1 averages 3x3.
        assert_eq!(c.sample_average(2, 2, 0), Some(WHITE));
        let avg = c.sample_average(2, 2, 1).unwrap();
        assert_eq!(avg & 0xff, 28, "255/9 rounded");
        assert_eq!(c.sample_average(-1, 2, 1), None);
        // Fully transparent neighbourhood = None, and stored
        // RGB in transparent pixels does not tint the sample.
        let t = Canvas::new(3, 3, 0x00ff_0000);
        assert_eq!(t.sample_average(1, 1, 1), None);
        // Coverage buffer validation.
        assert!(SelectionMask::from_coverage(2, 2, vec![0; 3]).is_none());
        assert!(SelectionMask::from_coverage(0, 2, vec![]).is_none());
        assert!(SelectionMask::from_coverage(65536, 65536, vec![]).is_none());
        assert!(SelectionMask::from_coverage(2, 2, vec![9; 4]).is_some());
    }
}
