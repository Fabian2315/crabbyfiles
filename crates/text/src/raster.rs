//! Glyph rasterization: quadratic outlines → alpha coverage bitmap.
//!
//! Outlines are flattened to polygons (implied on-curve midpoints inserted,
//! Bézier curves subdivided), then scanline-filled with the nonzero winding
//! rule and 4×4 supersampling for antialiasing.

use crate::font::{Font, GlyphId, Outline, Point};

/// An 8-bit alpha-coverage bitmap for one glyph.
///
/// `left` is the x offset (in pixels) of the bitmap's left edge from the
/// glyph origin; `top` is the distance (in pixels) from the baseline to the
/// bitmap's top edge. To draw at pen position `(x, baseline_y)`, blit at
/// `(x + left, baseline_y - top)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlphaBitmap {
    pub width: u32,
    pub height: u32,
    pub left: i32,
    pub top: i32,
    /// Row-major coverage, `width * height` bytes, 0 = transparent.
    pub data: Vec<u8>,
}

impl AlphaBitmap {
    pub fn empty() -> Self {
        Self {
            width: 0,
            height: 0,
            left: 0,
            top: 0,
            data: Vec::new(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }
    /// Coverage at pixel `(x, y)`, 0 when out of bounds.
    pub fn at(&self, x: u32, y: u32) -> u8 {
        if x >= self.width || y >= self.height {
            return 0;
        }
        // Public fields may be inconsistent; never panic.
        let idx = (y as u64 * self.width as u64 + x as u64) as usize;
        self.data.get(idx).copied().unwrap_or(0)
    }
    /// Fraction of pixels with any coverage, 0..=1.
    pub fn ink_ratio(&self) -> f32 {
        if self.data.is_empty() {
            return 0.0;
        }
        self.data.iter().filter(|&&a| a > 0).count() as f32 / self.data.len() as f32
    }
    /// Mean coverage 0..=1 (total ink).
    pub fn mean_coverage(&self) -> f32 {
        if self.data.is_empty() {
            return 0.0;
        }
        self.data.iter().map(|&a| a as f32).sum::<f32>() / (255.0 * self.data.len() as f32)
    }
    /// Tight bounding box `(x, y, width, height)` of nonzero pixels.
    pub fn ink_bounds(&self) -> Option<(u32, u32, u32, u32)> {
        if self.width == 0 || self.height == 0 {
            return None;
        }
        // Iterate the data actually present, not width*height: the
        // public fields may be inconsistent (hostile dimensions must
        // not turn this into an effectively unbounded loop).
        let (mut x0, mut y0, mut x1, mut y1) = (u32::MAX, u32::MAX, 0u32, 0u32);
        let width = self.width as usize;
        for (idx, &a) in self.data.iter().enumerate() {
            if a == 0 {
                continue;
            }
            let (x, y) = ((idx % width) as u32, (idx / width) as u32);
            if y >= self.height {
                break;
            }
            x0 = x0.min(x);
            y0 = y0.min(y);
            x1 = x1.max(x + 1);
            y1 = y1.max(y + 1);
        }
        (x0 != u32::MAX).then(|| (x0, y0, x1 - x0, y1 - y0))
    }
    /// Crop to ink, adjusting left/top accordingly.
    pub fn cropped(&self) -> AlphaBitmap {
        let Some((x, y, w, h)) = self.ink_bounds() else {
            return AlphaBitmap::empty();
        };
        let mut data = Vec::with_capacity((w as u64 * h as u64) as usize);
        for row in y..y + h {
            for col in x..x + w {
                data.push(self.at(col, row));
            }
        }
        AlphaBitmap {
            width: w,
            height: h,
            left: self.left.saturating_add(x as i32),
            top: self.top.saturating_sub(y as i32),
            data,
        }
    }
}

const SUPERSAMPLE: u32 = 4;

impl Font {
    /// Rasterize a glyph at `pixel_size` (em size in pixels) into an
    /// alpha-coverage bitmap. Empty glyphs return an empty bitmap.
    pub fn rasterize(&self, glyph: GlyphId, pixel_size: f32) -> AlphaBitmap {
        if !pixel_size.is_finite() || pixel_size <= 0.0 {
            return AlphaBitmap::empty();
        }
        let outline = self.outline(glyph);
        rasterize_outline(&outline, pixel_size / self.units_per_em() as f32)
    }
}

/// Rasterize an outline given a font-units→pixels scale.
/// Hard caps so a hostile font / absurd pixel size cannot force a
/// multi-gigabyte allocation: 8192px per side, 16M pixels total
/// (far beyond any UI glyph; display-size text still fits).
pub const MAX_BITMAP_DIM: u32 = 8192;
pub const MAX_BITMAP_PIXELS: u64 = 16 * 1024 * 1024;
/// Cap on total polygon points after Bézier flattening.
pub const MAX_FLATTENED_POINTS: usize = 262_144;

pub fn rasterize_outline(outline: &Outline, scale: f32) -> AlphaBitmap {
    if !scale.is_finite() || scale <= 0.0 {
        return AlphaBitmap::empty();
    }
    // A non-finite point anywhere poisons the outline: bounds()
    // skips it, which would silently reshape the glyph.
    if outline
        .contours
        .iter()
        .flat_map(|c| &c.points)
        .any(|p| !p.x.is_finite() || !p.y.is_finite())
    {
        return AlphaBitmap::empty();
    }
    let Some((x_min, y_min, x_max, y_max)) = outline.bounds() else {
        return AlphaBitmap::empty();
    };
    if ![x_min, y_min, x_max, y_max].iter().all(|v| v.is_finite()) {
        return AlphaBitmap::empty();
    }
    let left_f = (x_min * scale).floor();
    let right_f = (x_max * scale).ceil();
    let top_f = (y_max * scale).ceil();
    let bottom_f = (y_min * scale).floor();
    let width_f = right_f - left_f;
    let height_f = top_f - bottom_f;
    if !(width_f > 0.0 && height_f > 0.0)
        || width_f > MAX_BITMAP_DIM as f32
        || height_f > MAX_BITMAP_DIM as f32
        || width_f as u64 * height_f as u64 > MAX_BITMAP_PIXELS
        // Offset must be representable; a far-away tiny outline
        // would otherwise saturate left/top to a wrong position.
        || left_f.abs() > i32::MAX as f32
        || top_f.abs() > i32::MAX as f32
        // Flattening work cap for hostile outlines.
        || outline.point_count() > 262_144
        || outline.contours.len() > 16_384
    {
        return AlphaBitmap::empty();
    }
    let left = left_f as i32;
    let top = top_f as i32;
    let width = width_f as u32;
    let height = height_f as u32;

    // Flatten to polygons in bitmap pixel coordinates (y down),
    // under a total flattened-point budget: subdivision can expand
    // a hostile outline far beyond its input point count.
    let mut budget = MAX_FLATTENED_POINTS;
    let mut polygons: Vec<Vec<(f32, f32)>> = Vec::new();
    for c in &outline.contours {
        match flatten_contour(&c.points, scale, left as f32, top as f32, &mut budget) {
            Some(p) if p.len() >= 2 => polygons.push(p),
            Some(_) => {}
            None => return AlphaBitmap::empty(),
        }
    }
    if polygons.is_empty() {
        return AlphaBitmap::empty();
    }

    // Coverage accumulation at supersampled resolution.
    let ss = SUPERSAMPLE;
    let mut coverage = vec![0u16; (width * height) as usize];
    let sub_rows = height * ss;
    let mut crossings: Vec<(f32, i32)> = Vec::new();

    for sub_y in 0..sub_rows {
        let y = (sub_y as f32 + 0.5) / ss as f32;
        crossings.clear();
        for poly in &polygons {
            let n = poly.len();
            for i in 0..n {
                let (x0, y0) = poly[i];
                let (x1, y1) = poly[(i + 1) % n];
                if y0 == y1 {
                    continue;
                }
                // Half-open edge rule avoids double-counting vertices.
                let (lo, hi, winding) = if y0 < y1 { (y0, y1, 1) } else { (y1, y0, -1) };
                if y >= lo && y < hi {
                    let t = (y - y0) / (y1 - y0);
                    crossings.push((x0 + t * (x1 - x0), winding));
                }
            }
        }
        if crossings.is_empty() {
            continue;
        }
        crossings.sort_by(|a, b| a.0.total_cmp(&b.0));
        let row = (sub_y / ss) as usize;
        let mut winding = 0i32;
        for pair in crossings.windows(2) {
            winding += pair[0].1;
            if winding == 0 {
                continue;
            }
            let (xa, xb) = (pair[0].0, pair[1].0);
            // Subpixels whose centers lie within [xa, xb).
            let first = (xa * ss as f32 - 0.5).ceil() as i32;
            let last = (xb * ss as f32 - 0.5).ceil() as i32; // exclusive
            let mut sx = first.max(0);
            let end = last.min((width * ss) as i32);
            while sx < end {
                coverage[row * width as usize + (sx as u32 / ss) as usize] += 1;
                sx += 1;
            }
        }
    }

    let max = (ss * ss) as u32;
    let data: Vec<u8> = coverage
        .into_iter()
        .map(|c| ((c as u32 * 255 + max / 2) / max) as u8)
        .collect();
    if data.iter().all(|&a| a == 0) {
        return AlphaBitmap::empty();
    }
    AlphaBitmap {
        width,
        height,
        left,
        top,
        data,
    }
}

/// Flatten one contour (with implied on-curve points) into a polygon in
/// bitmap pixel coordinates: `px = x*scale - left`, `py = top - y*scale`.
fn flatten_contour(
    points: &[Point],
    scale: f32,
    left: f32,
    top: f32,
    budget: &mut usize,
) -> Option<Vec<(f32, f32)>> {
    if points.is_empty() {
        return Some(Vec::new());
    }
    let conv = |p: Point| {
        let x = p.x * scale - left;
        let y = top - p.y * scale;
        (
            if x.is_finite() { x } else { 0.0 },
            if y.is_finite() { y } else { 0.0 },
        )
    };

    // Build the segment list: sequence of (start, Option<control>, end),
    // inserting implied on-curve midpoints between consecutive off-curve
    // points, and handling contours that start off-curve.
    let n = points.len();
    let first_on = points.iter().position(|p| p.on_curve);
    let start_point = match first_on {
        Some(i) => points[i],
        None => Point {
            x: (points[n - 1].x + points[0].x) / 2.0,
            y: (points[n - 1].y + points[0].y) / 2.0,
            on_curve: true,
        },
    };
    let start_index = first_on.unwrap_or(0);

    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    let mut polygon = vec![conv(start_point)];
    let mut current = start_point;
    let mut i = 0usize;
    while i < n {
        let p = points[(start_index + 1 + i) % n];
        i += 1;
        if p.on_curve {
            if *budget == 0 {
                return None;
            }
            *budget -= 1;
            polygon.push(conv(p));
            current = p;
        } else {
            // Quadratic segment current -> p (control) -> next on-curve,
            // or implied midpoint if the next point is also off-curve.
            let next = points[(start_index + 1 + i) % n];
            let end = if next.on_curve {
                i += 1;
                next
            } else {
                Point {
                    x: (p.x + next.x) / 2.0,
                    y: (p.y + next.y) / 2.0,
                    on_curve: true,
                }
            };
            if !subdivide_quadratic(conv(current), conv(p), conv(end), 0, &mut polygon, budget) {
                return None;
            }
            current = end;
        }
    }
    Some(polygon)
}

fn subdivide_quadratic(
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    depth: u32,
    out: &mut Vec<(f32, f32)>,
    budget: &mut usize,
) -> bool {
    // Flatness: distance from control point to chord midpoint.
    let mx = (p0.0 + p2.0) / 2.0;
    let my = (p0.1 + p2.1) / 2.0;
    let dx = p1.0 - mx;
    let dy = p1.1 - my;
    if depth >= 10 || dx * dx + dy * dy < 0.05 {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        out.push(p2);
        return true;
    }
    let q0 = ((p0.0 + p1.0) / 2.0, (p0.1 + p1.1) / 2.0);
    let q1 = ((p1.0 + p2.0) / 2.0, (p1.1 + p2.1) / 2.0);
    let m = ((q0.0 + q1.0) / 2.0, (q0.1 + q1.1) / 2.0);
    subdivide_quadratic(p0, q0, m, depth + 1, out, budget)
        && subdivide_quadratic(m, q1, p2, depth + 1, out, budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::font::{Contour, Point};

    fn square() -> Outline {
        Outline {
            contours: vec![Contour {
                points: vec![
                    Point {
                        x: 0.0,
                        y: 0.0,
                        on_curve: true,
                    },
                    Point {
                        x: 100.0,
                        y: 0.0,
                        on_curve: true,
                    },
                    Point {
                        x: 100.0,
                        y: 100.0,
                        on_curve: true,
                    },
                    Point {
                        x: 0.0,
                        y: 100.0,
                        on_curve: true,
                    },
                ],
            }],
        }
    }

    #[test]
    fn hostile_raster_inputs() {
        for scale in [f32::NAN, f32::INFINITY, -1.0, 0.0, 1e30] {
            assert!(rasterize_outline(&square(), scale).is_empty(), "{scale}");
        }
        let nan_outline = Outline {
            contours: vec![Contour {
                points: vec![
                    Point {
                        x: f32::NAN,
                        y: 0.0,
                        on_curve: true,
                    },
                    Point {
                        x: 10.0,
                        y: 10.0,
                        on_curve: true,
                    },
                ],
            }],
        };
        let _ = rasterize_outline(&nan_outline, 1.0); // no panic
                                                      // Inconsistent public bitmap.
        let bad = AlphaBitmap {
            width: u32::MAX,
            height: u32::MAX,
            left: 0,
            top: 0,
            data: vec![7],
        };
        assert_eq!(bad.at(100, 100), 0);
        assert_eq!(bad.at(0, 0), 7);
        // ink_bounds/crop on hostile dimensions terminate.
        assert_eq!(bad.ink_bounds(), Some((0, 0, 1, 1)));
        assert_eq!(bad.cropped().data, vec![7]);
    }

    #[test]
    fn coverage_helpers() {
        let bmp = rasterize_outline(&square(), 0.1);
        assert_eq!((bmp.width, bmp.height), (10, 10));
        assert!(bmp.ink_ratio() > 0.9);
        assert!(bmp.mean_coverage() > 0.9);
        assert_eq!(bmp.ink_bounds(), Some((0, 0, 10, 10)));
        assert_eq!(bmp.cropped().data.len(), 100);
        assert!(AlphaBitmap::empty().ink_bounds().is_none());
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    use crate::font::{Contour, Point};
    fn pt(x: f32, y: f32, on: bool) -> Point {
        Point { x, y, on_curve: on }
    }
    #[test]
    fn proof82_degenerate_and_nan_outlines_empty() {
        let point = Outline {
            contours: vec![Contour {
                points: vec![pt(0.5, 0.5, true)],
            }],
        };
        assert!(rasterize_outline(&point, 10.0).is_empty());
        let line = Outline {
            contours: vec![Contour {
                points: vec![pt(0.0, 0.0, true), pt(10.0, 0.0, true)],
            }],
        };
        assert!(rasterize_outline(&line, 1.0).is_empty());
        let mut square = Outline {
            contours: vec![Contour {
                points: vec![
                    pt(0.0, 0.0, true),
                    pt(100.0, 0.0, true),
                    pt(100.0, 100.0, true),
                    pt(0.0, 100.0, true),
                ],
            }],
        };
        square.contours[0].points.push(pt(f32::NAN, 0.0, true));
        assert!(rasterize_outline(&square, 0.1).is_empty());
    }
    #[test]
    fn proof82_flatten_budget_refused() {
        let contour = Contour {
            points: vec![
                pt(0.0, 0.0, true),
                pt(50_000.0, 100_000.0, false),
                pt(100_000.0, 0.0, true),
            ],
        };
        let outline = Outline {
            contours: vec![contour; 10_000],
        };
        assert!(rasterize_outline(&outline, 0.001).is_empty());
    }
}
