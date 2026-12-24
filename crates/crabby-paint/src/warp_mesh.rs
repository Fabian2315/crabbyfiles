//! Mesh / liquify warp depth (Paint Leap-10).
//!
//! `pro_tools` warps by a single homography (four corners)
//! and radial lens distortion. What retouching actually
//! reaches for is a *local* warp: push pixels around with a
//! brush, pinch/bulge a feature, swirl, wave, or drag a grid
//! of control points (the classic mesh-warp / liquify tool).
//! This module adds those as pure, bounded functions:
//!
//! - **[`MeshWarp`]**: a grid of control points over the
//!   canvas, each with a displacement. Sampling uses
//!   Catmull-Rom bicubic interpolation of the displacement
//!   field, so moving one point deforms its neighbourhood
//!   smoothly. Includes fold detection ([`MeshWarp::folded_cells`],
//!   Jacobian sign per cell) so a GUI can warn before a mesh
//!   turns inside-out, displacement energy, and a text
//!   interchange format with a defensive parser.
//! - **Liquify brushes** ([`liquify`]): forward-warp,
//!   pinch, bulge, swirl (both directions) and reconstruct
//!   (relax displacements toward zero), applied to a mesh
//!   with a smooth radial falloff — the state a liquify
//!   session accumulates, separate from rendering.
//! - **Analytic warps** rendered directly: [`swirl`],
//!   [`pinch_bulge`], [`wave`], [`spherize`] and
//!   [`displacement_map`] (offset by another canvas's
//!   channels, the texture-displacement staple).
//!
//! All rendering is inverse-mapped (each destination pixel
//! asks where it came from) with bilinear sampling and
//! clamp-to-edge, so warps never leave holes. Hostile-input
//! rules: inconsistent canvases refused, grid/brush
//! parameters sanitised and capped, non-finite displacements
//! treated as zero, no panics or unwraps on caller data.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest mesh grid edge (control points per axis).
pub const MAX_MESH_POINTS: usize = 65;
/// Largest displacement magnitude, in pixels.
pub const MAX_DISPLACEMENT: f32 = 8192.0;
/// Pixel cap for warp rendering.
pub const MAX_WARP_PIXELS: u64 = 16_777_216;
/// Byte cap for the mesh text interchange format.
pub const MAX_MESH_TEXT_BYTES: usize = 262_144;

fn sane(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

fn sane_disp(v: f32) -> f32 {
    sane(v, -MAX_DISPLACEMENT, MAX_DISPLACEMENT, 0.0)
}

fn disp_ok(v: f32) -> bool {
    v.is_finite() && v.abs() <= MAX_DISPLACEMENT
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.width as u64 * canvas.height as u64 <= MAX_WARP_PIXELS
}

/// Bilinear sample with clamp-to-edge, premultiplied alpha so
/// transparent pixels do not bleed their stored RGB.
fn sample_bilinear(canvas: &Canvas, x: f32, y: f32) -> u32 {
    let w = canvas.width as i32;
    let h = canvas.height as i32;
    let x = sane(x, -1.0e6, 1.0e6, 0.0);
    let y = sane(y, -1.0e6, 1.0e6, 0.0);
    let x0 = x.floor() as i32;
    let y0 = y.floor() as i32;
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let mut acc = [0.0f32; 4];
    for (dx, dy, weight) in [
        (0, 0, (1.0 - fx) * (1.0 - fy)),
        (1, 0, fx * (1.0 - fy)),
        (0, 1, (1.0 - fx) * fy),
        (1, 1, fx * fy),
    ] {
        let sx = (x0 + dx).clamp(0, w - 1) as usize;
        let sy = (y0 + dy).clamp(0, h - 1) as usize;
        let px = canvas.pixels[sy * canvas.width as usize + sx];
        let a = (px >> 24) & 0xff;
        acc[3] += a as f32 * weight;
        let premul = a as f32 / 255.0;
        acc[0] += ((px >> 16) & 0xff) as f32 * premul * weight;
        acc[1] += ((px >> 8) & 0xff) as f32 * premul * weight;
        acc[2] += (px & 0xff) as f32 * premul * weight;
    }
    let alpha = acc[3].round().clamp(0.0, 255.0) as u32;
    if alpha == 0 {
        return 0;
    }
    let un = |v: f32| -> u32 { (v * 255.0 / acc[3].max(1.0)).round().clamp(0.0, 255.0) as u32 };
    (alpha << 24) | (un(acc[0]) << 16) | (un(acc[1]) << 8) | un(acc[2])
}

/// Render `canvas` through an inverse map: destination pixel
/// `(x, y)` samples the source at `map(x, y)`.
fn render_inverse<F: Fn(f32, f32) -> (f32, f32)>(canvas: &Canvas, map: F) -> Option<Canvas> {
    if !canvas_ok(canvas) {
        return None;
    }
    let mut pixels = Vec::with_capacity(canvas.pixels.len());
    for y in 0..canvas.height {
        for x in 0..canvas.width {
            let (sx, sy) = map(x as f32, y as f32);
            pixels.push(sample_bilinear(canvas, sx, sy));
        }
    }
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// A mesh-warp control grid. Points are laid out row-major,
/// `cols` x `rows`, spanning the canvas; each holds a
/// displacement in pixels. Identity when all displacements
/// are zero.
#[derive(Clone, Debug, PartialEq)]
pub struct MeshWarp {
    pub cols: usize,
    pub rows: usize,
    /// Row-major `(dx, dy)` per control point.
    pub displacements: Vec<(f32, f32)>,
}

impl MeshWarp {
    /// An identity mesh for a grid in `2..=MAX` per axis.
    /// An out-of-range grid is stored as given with no
    /// displacements (an invalid mesh every entry point
    /// refuses), never clamped into a different mesh and
    /// never allocated at the hostile size.
    pub fn new(cols: usize, rows: usize) -> Self {
        if (2..=MAX_MESH_POINTS).contains(&cols) && (2..=MAX_MESH_POINTS).contains(&rows) {
            Self {
                cols,
                rows,
                displacements: vec![(0.0, 0.0); cols * rows],
            }
        } else {
            Self {
                cols,
                rows,
                displacements: Vec::new(),
            }
        }
    }

    /// Build from caller displacements; grid must be in
    /// range, length must match exactly, and values must
    /// already be in displacement range. Out-of-range grids
    /// were silently reinterpreted at the clamp and hostile
    /// values sanitised into a different mesh (proof18).
    pub fn from_displacements(
        cols: usize,
        rows: usize,
        displacements: Vec<(f32, f32)>,
    ) -> Option<Self> {
        if !(2..=MAX_MESH_POINTS).contains(&cols)
            || !(2..=MAX_MESH_POINTS).contains(&rows)
            || displacements.len() != cols * rows
            || displacements
                .iter()
                .any(|&(dx, dy)| !disp_ok(dx) || !disp_ok(dy))
        {
            return None;
        }
        Some(Self {
            cols,
            rows,
            displacements,
        })
    }

    fn consistent(&self) -> bool {
        self.cols >= 2
            && self.rows >= 2
            && self.cols <= MAX_MESH_POINTS
            && self.rows <= MAX_MESH_POINTS
            && self.displacements.len() == self.cols * self.rows
    }

    /// Consistent shape and every displacement in producer
    /// range (forged pub-field values are not a mesh).
    fn valid(&self) -> bool {
        self.consistent()
            && self
                .displacements
                .iter()
                .all(|&(dx, dy)| disp_ok(dx) && disp_ok(dy))
    }

    /// Displacement of one control point (zero out of range).
    pub fn point(&self, col: usize, row: usize) -> (f32, f32) {
        if col >= self.cols || row >= self.rows {
            return (0.0, 0.0);
        }
        // Checked: forged grid dims (pub fields) overflowed
        // row * cols + col in debug builds.
        let Some(index) = row.checked_mul(self.cols).and_then(|i| i.checked_add(col)) else {
            return (0.0, 0.0);
        };
        match self.displacements.get(index).copied() {
            Some((dx, dy)) if disp_ok(dx) && disp_ok(dy) => (dx, dy),
            _ => (0.0, 0.0),
        }
    }

    /// Set one control point's displacement. Out-of-range
    /// positions and invalid displacements are ignored
    /// (the mesh is left unmutated), never sanitised into
    /// a different displacement.
    pub fn set_point(&mut self, col: usize, row: usize, dx: f32, dy: f32) {
        if !disp_ok(dx) || !disp_ok(dy) {
            return;
        }
        if col < self.cols && row < self.rows {
            let index = row.checked_mul(self.cols).and_then(|i| i.checked_add(col));
            if let Some(slot) = index.and_then(|i| self.displacements.get_mut(i)) {
                *slot = (dx, dy);
            }
        }
    }

    /// True when every displacement is (near) zero.
    pub fn is_identity(&self) -> bool {
        // A forged empty/inconsistent mesh is not identity
        // by vacuous truth (proof18).
        self.valid()
            && self
                .displacements
                .iter()
                .all(|(dx, dy)| dx.abs() < 1e-6 && dy.abs() < 1e-6)
    }

    /// Mean squared displacement: a one-number "how warped"
    /// measure for UI/history labels.
    pub fn energy(&self) -> f32 {
        if !self.valid() {
            // NaN, not 0: a forged mesh is not identity.
            return f32::NAN;
        }
        let sum: f32 = self
            .displacements
            .iter()
            .map(|(dx, dy)| dx * dx + dy * dy)
            .sum();
        sum / self.displacements.len() as f32
    }

    /// Largest single displacement magnitude, pixels.
    pub fn max_displacement(&self) -> f32 {
        if !self.valid() {
            return f32::NAN;
        }
        self.displacements
            .iter()
            .map(|(dx, dy)| (dx.powi(2) + dy.powi(2)).sqrt())
            .fold(0.0f32, f32::max)
    }

    /// Reset every displacement to zero.
    pub fn reset(&mut self) {
        for slot in &mut self.displacements {
            *slot = (0.0, 0.0);
        }
    }

    /// Scale all displacements (0 = identity, 1 = as-is,
    /// negative inverts; factor in `-4..=4`). An invalid
    /// factor, a forged mesh, or a result past the
    /// displacement cap yields an invalid mesh (dims kept,
    /// no displacements) that entry points refuse, never
    /// a clamped/padded mesh or a false identity.
    pub fn scaled(&self, factor: f32) -> MeshWarp {
        let invalid = MeshWarp {
            cols: self.cols,
            rows: self.rows,
            displacements: Vec::new(),
        };
        if !self.valid() || !(-4.0..=4.0).contains(&factor) {
            return invalid;
        }
        let mut displacements = Vec::with_capacity(self.displacements.len());
        for &(dx, dy) in &self.displacements {
            let (dx, dy) = (dx * factor, dy * factor);
            if !disp_ok(dx) || !disp_ok(dy) {
                return invalid;
            }
            displacements.push((dx, dy));
        }
        MeshWarp {
            cols: self.cols,
            rows: self.rows,
            displacements,
        }
    }

    /// Displacement at normalised canvas position `(u, v)`
    /// (0..1 across), Catmull-Rom bicubic over the grid so
    /// the field is C1-smooth. Out-of-range positions
    /// return `(NaN, NaN)`.
    pub fn displacement_at(&self, u: f32, v: f32) -> (f32, f32) {
        if !self.valid() {
            return (f32::NAN, f32::NAN);
        }
        if !(0.0..=1.0).contains(&u) || !(0.0..=1.0).contains(&v) {
            // Outside the normalised canvas there is no
            // displacement to report; NaN signals it
            // instead of clamping to a border value.
            return (f32::NAN, f32::NAN);
        }
        let gx = u * (self.cols - 1) as f32;
        let gy = v * (self.rows - 1) as f32;
        let x1 = (gx.floor() as i32).clamp(0, self.cols as i32 - 2);
        let y1 = (gy.floor() as i32).clamp(0, self.rows as i32 - 2);
        let fx = (gx - x1 as f32).clamp(0.0, 1.0);
        let fy = (gy - y1 as f32).clamp(0.0, 1.0);
        // Catmull-Rom weights for offsets -1, 0, 1, 2.
        let weights = |t: f32| -> [f32; 4] {
            let t2 = t * t;
            let t3 = t2 * t;
            [
                -0.5 * t3 + t2 - 0.5 * t,
                1.5 * t3 - 2.5 * t2 + 1.0,
                -1.5 * t3 + 2.0 * t2 + 0.5 * t,
                0.5 * t3 - 0.5 * t2,
            ]
        };
        let wx = weights(fx);
        let wy = weights(fy);
        let (mut dx, mut dy) = (0.0f32, 0.0f32);
        for j in 0..4i32 {
            let row = (y1 + j - 1).clamp(0, self.rows as i32 - 1) as usize;
            for i in 0..4i32 {
                let col = (x1 + i - 1).clamp(0, self.cols as i32 - 1) as usize;
                let (px, py) = self.point(col, row);
                let w = wx[i as usize] * wy[j as usize];
                dx += sane_disp(px) * w;
                dy += sane_disp(py) * w;
            }
        }
        (sane_disp(dx), sane_disp(dy))
    }

    /// Cells whose Jacobian determinant is negative: the mesh
    /// folds over itself there (pixels mirror). Returned as
    /// `(col, row)` cell indices, capped at the cell count.
    /// `width`/`height` are the canvas size the mesh spans
    /// (2..=canvas cap); an invalid mesh or size reads as
    /// `[(usize::MAX, usize::MAX)]`, not "no folds" (proof21).
    pub fn folded_cells(&self, width: u32, height: u32) -> Vec<(usize, usize)> {
        // Invalid mesh/dimensions read as the
        // `(usize::MAX, usize::MAX)` sentinel (proof21),
        // never as an empty "no folds" report.
        if !self.valid()
            || width < 2
            || height < 2
            || width > crate::canvas::MAX_CANVAS_DIM
            || height > crate::canvas::MAX_CANVAS_DIM
        {
            return vec![(usize::MAX, usize::MAX)];
        }
        let mut out = Vec::new();
        let cell_w = (width - 1) as f32 / (self.cols - 1) as f32;
        let cell_h = (height - 1) as f32 / (self.rows - 1) as f32;
        // Warped position of a control point.
        let pos = |col: usize, row: usize| -> (f32, f32) {
            let (dx, dy) = self.point(col, row);
            (
                col as f32 * cell_w + sane_disp(dx),
                row as f32 * cell_h + sane_disp(dy),
            )
        };
        for row in 0..self.rows - 1 {
            for col in 0..self.cols - 1 {
                let (x0, y0) = pos(col, row);
                let (x1, y1) = pos(col + 1, row);
                let (x2, y2) = pos(col, row + 1);
                // Jacobian columns: dP/dcol, dP/drow.
                let det = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
                if det < 0.0 {
                    out.push((col, row));
                }
            }
        }
        out
    }

    /// Render the warp: destination pixels sample the source
    /// displaced by the (negated) field, i.e. a control point
    /// dragged right pulls image content right.
    pub fn render(&self, canvas: &Canvas) -> Option<Canvas> {
        if !self.valid() {
            return None;
        }
        let w = canvas.width.max(1) as f32;
        let h = canvas.height.max(1) as f32;
        render_inverse(canvas, |x, y| {
            let (dx, dy) = self.displacement_at(x / (w - 1.0).max(1.0), y / (h - 1.0).max(1.0));
            (x - dx, y - dy)
        })
    }

    /// Text interchange: header + one `dx dy` line per point,
    /// milli-pixel integers so round-trips are exact.
    pub fn to_text(&self) -> String {
        // A forged/invalid mesh has no text form; empty
        // signals it instead of normalising dims, padding
        // displacements or sanitising values into the text
        // of a different mesh.
        if !self.valid() {
            return String::new();
        }
        let (cols, rows) = (self.cols, self.rows);
        let mut out = format!("crabby-mesh-warp 1\n{cols} {rows}\n");
        for &(dx, dy) in &self.displacements {
            out.push_str(&format!(
                "{} {}\n",
                (dx * 1000.0).round() as i64,
                (dy * 1000.0).round() as i64
            ));
        }
        out
    }

    /// Parse [`MeshWarp::to_text`] output defensively: size,
    /// grid and per-value caps, exact point count required.
    pub fn from_text(text: &str) -> Option<MeshWarp> {
        if text.len() > MAX_MESH_TEXT_BYTES {
            return None;
        }
        // Canonical text only (proof18): no trimmed header,
        // blank lines or padded fields — accepting those
        // made two different texts the same mesh.
        if text.contains('\r') {
            return None;
        }
        let mut lines = text.lines();
        if lines.next()? != "crabby-mesh-warp 1" {
            return None;
        }
        let dims_line = lines.next()?;
        if dims_line.trim() != dims_line {
            return None;
        }
        let mut dims = dims_line.split(' ');
        let cols: usize = crate::canonical::parse_canonical_u64(dims.next()?)?
            .try_into()
            .ok()?;
        let rows: usize = crate::canonical::parse_canonical_u64(dims.next()?)?
            .try_into()
            .ok()?;
        if dims.next().is_some()
            || !(2..=MAX_MESH_POINTS).contains(&cols)
            || !(2..=MAX_MESH_POINTS).contains(&rows)
        {
            return None;
        }
        let mut displacements = Vec::with_capacity(cols * rows);
        for line in lines {
            if line.is_empty() || line.trim() != line {
                return None;
            }
            if displacements.len() >= cols * rows {
                return None;
            }
            let mut parts = line.split(' ');
            let dx: i64 = crate::canonical::parse_canonical_i64(parts.next()?)?;
            let dy: i64 = crate::canonical::parse_canonical_i64(parts.next()?)?;
            if parts.next().is_some() {
                return None;
            }
            let cap = (MAX_DISPLACEMENT * 1000.0) as i64;
            // Range test, not abs(): i64::MIN.abs() overflows
            // (debug panic; release wrap bypasses the cap).
            if !(-cap..=cap).contains(&dx) || !(-cap..=cap).contains(&dy) {
                return None;
            }
            displacements.push((dx as f32 / 1000.0, dy as f32 / 1000.0));
        }
        if displacements.len() != cols * rows || !text.ends_with('\n') {
            return None;
        }
        Some(MeshWarp {
            cols,
            rows,
            displacements,
        })
    }
}

/// Liquify brush kinds, applied to a [`MeshWarp`] so a
/// session accumulates displacements before rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiquifyBrush {
    /// Push points along `(dx, dy)` (the drag vector).
    Forward,
    /// Pull points toward the brush centre.
    Pinch,
    /// Push points away from the brush centre.
    Bulge,
    /// Rotate points around the centre (sign of strength
    /// picks direction).
    Swirl,
    /// Relax points back toward identity.
    Reconstruct,
}

/// Apply one liquify brush stamp to `mesh` over a canvas of
/// `width`x`height`. `(cx, cy)` and `radius` are pixels,
/// `strength` is `0..1` (sanitised), `(dx, dy)` is the drag
/// vector for [`LiquifyBrush::Forward`]. Falloff is a smooth
/// cosine bump, so repeated stamps accumulate naturally.
/// Returns how many control points moved.
pub fn liquify(
    mesh: &mut MeshWarp,
    width: u32,
    height: u32,
    brush: LiquifyBrush,
    cx: f32,
    cy: f32,
    radius: f32,
    strength: f32,
    drag: (f32, f32),
) -> usize {
    // Refuse invalid brush parameters whole and unmutated
    // (proof18): NaN centre/radius/strength previously
    // invented a brush at the origin and moved points.
    // Strength sign is direction only for Swirl.
    let strength_ok = if brush == LiquifyBrush::Swirl {
        (-1.0..=1.0).contains(&strength)
    } else {
        (0.0..=1.0).contains(&strength)
    };
    if !mesh.valid()
        || width < 2
        || height < 2
        // Past the canvas cap the mesh coordinates are for
        // a canvas that cannot exist; displacements then
        // clamped into a different warp (proof25).
        || width > crate::canvas::MAX_CANVAS_DIM
        || height > crate::canvas::MAX_CANVAS_DIM
        || !(-1.0e6..=1.0e6).contains(&cx)
        || !(-1.0e6..=1.0e6).contains(&cy)
        || !(radius > 0.0 && radius <= 8192.0)
        || !strength_ok
        || !disp_ok(drag.0)
        || !disp_ok(drag.1)
    {
        return 0;
    }
    let cell_w = (width - 1) as f32 / (mesh.cols - 1) as f32;
    let cell_h = (height - 1) as f32 / (mesh.rows - 1) as f32;
    let mut moved = 0usize;
    for row in 0..mesh.rows {
        for col in 0..mesh.cols {
            let px = col as f32 * cell_w;
            let py = row as f32 * cell_h;
            let (ox, oy) = (px - cx, py - cy);
            let dist = (ox * ox + oy * oy).sqrt();
            if dist >= radius {
                continue;
            }
            // Cosine falloff: 1 at centre, 0 at rim, smooth.
            let falloff = 0.5 + 0.5 * (std::f32::consts::PI * dist / radius).cos();
            let (cur_dx, cur_dy) = mesh.point(col, row);
            let (new_dx, new_dy) = match brush {
                LiquifyBrush::Forward => (
                    cur_dx + drag.0 * strength.abs() * falloff,
                    cur_dy + drag.1 * strength.abs() * falloff,
                ),
                LiquifyBrush::Pinch | LiquifyBrush::Bulge => {
                    let sign = if brush == LiquifyBrush::Pinch {
                        -1.0
                    } else {
                        1.0
                    };
                    let k = sign * strength.abs() * falloff * 0.25;
                    (cur_dx + ox * k, cur_dy + oy * k)
                }
                LiquifyBrush::Swirl => {
                    // Tangential push, strength sign = direction.
                    let k = strength * falloff * 0.25;
                    (cur_dx - oy * k, cur_dy + ox * k)
                }
                LiquifyBrush::Reconstruct => {
                    let k = (strength.abs() * falloff).clamp(0.0, 1.0);
                    (cur_dx * (1.0 - k), cur_dy * (1.0 - k))
                }
            };
            let (new_dx, new_dy) = (sane_disp(new_dx), sane_disp(new_dy));
            if (new_dx - cur_dx).abs() > 1e-6 || (new_dy - cur_dy).abs() > 1e-6 {
                mesh.set_point(col, row, new_dx, new_dy);
                moved += 1;
            }
        }
    }
    moved
}

/// Swirl the canvas around `(cx, cy)`: rotation angle falls
/// off smoothly to zero at `radius`. `angle` in radians at
/// the centre (sanitised to +-4pi).
pub fn swirl(canvas: &Canvas, cx: f32, cy: f32, radius: f32, angle: f32) -> Option<Canvas> {
    if !(-1.0e6..=1.0e6).contains(&cx)
        || !(-1.0e6..=1.0e6).contains(&cy)
        || !(radius > 0.0 && radius <= 16384.0)
        || !(-12.57..=12.57).contains(&angle)
    {
        return None;
    }
    render_inverse(canvas, |x, y| {
        let (ox, oy) = (x - cx, y - cy);
        let dist = (ox * ox + oy * oy).sqrt();
        if dist >= radius || dist < 1e-6 {
            return (x, y);
        }
        let falloff = 0.5 + 0.5 * (std::f32::consts::PI * dist / radius).cos();
        let a = -angle * falloff; // inverse map rotates back
        let (sin, cos) = a.sin_cos();
        (cx + ox * cos - oy * sin, cy + ox * sin + oy * cos)
    })
}

/// Pinch (`strength > 0`, features shrink toward centre) or
/// bulge (`strength < 0`) around `(cx, cy)` within `radius`.
pub fn pinch_bulge(
    canvas: &Canvas,
    cx: f32,
    cy: f32,
    radius: f32,
    strength: f32,
) -> Option<Canvas> {
    if !(-1.0e6..=1.0e6).contains(&cx)
        || !(-1.0e6..=1.0e6).contains(&cy)
        || !(radius > 0.0 && radius <= 16384.0)
        || !(-1.0..=1.0).contains(&strength)
    {
        return None;
    }
    render_inverse(canvas, |x, y| {
        let (ox, oy) = (x - cx, y - cy);
        let dist = (ox * ox + oy * oy).sqrt();
        if dist >= radius || dist < 1e-6 {
            return (x, y);
        }
        // Inverse-map scale: pinch samples from farther out.
        let t = dist / radius;
        let scale = 1.0 + strength * (1.0 - t * t);
        (cx + ox * scale, cy + oy * scale)
    })
}

/// Sine wave displacement: `amplitude` pixels, `wavelength`
/// pixels per cycle, wave travelling along `angle` radians,
/// `phase` in radians. Displacement is perpendicular to the
/// travel direction.
pub fn wave(
    canvas: &Canvas,
    amplitude: f32,
    wavelength: f32,
    angle: f32,
    phase: f32,
) -> Option<Canvas> {
    if !(-1024.0..=1024.0).contains(&amplitude)
        || !(2.0..=16384.0).contains(&wavelength)
        || !(-12.57..=12.57).contains(&angle)
        || !(-12.57..=12.57).contains(&phase)
    {
        return None;
    }
    let (sin, cos) = angle.sin_cos();
    render_inverse(canvas, |x, y| {
        let along = x * cos + y * sin;
        let offset = amplitude * (std::f32::consts::TAU * along / wavelength + phase).sin();
        // Inverse map: sample from the opposite offset.
        (x + sin * offset, y - cos * offset)
    })
}

/// Spherize: map the disc around `(cx, cy)` of `radius` as
/// if wrapped on a sphere (`strength` 0..1 blends identity
/// to full spherical mapping); outside the disc is identity.
pub fn spherize(canvas: &Canvas, cx: f32, cy: f32, radius: f32, strength: f32) -> Option<Canvas> {
    if !(-1.0e6..=1.0e6).contains(&cx)
        || !(-1.0e6..=1.0e6).contains(&cy)
        || !(radius > 0.0 && radius <= 16384.0)
        || !(0.0..=1.0).contains(&strength)
    {
        return None;
    }
    render_inverse(canvas, |x, y| {
        let (ox, oy) = (x - cx, y - cy);
        let dist = (ox * ox + oy * oy).sqrt();
        if dist >= radius || dist < 1e-6 {
            return (x, y);
        }
        let t = dist / radius;
        // Spherical inverse: sample radius asin(t)/ (pi/2).
        let sphere_t = t.asin() / std::f32::consts::FRAC_PI_2;
        let mapped = (t + (sphere_t - t) * strength) * radius;
        let k = mapped / dist;
        (cx + ox * k, cy + oy * k)
    })
}

/// Displacement map: each pixel of `canvas` is offset by
/// `map`'s red/green channels (128 = neutral) scaled by
/// `scale_x`/`scale_y` pixels. The map is sampled at the
/// same normalised position, so sizes may differ.
pub fn displacement_map(
    canvas: &Canvas,
    map: &Canvas,
    scale_x: f32,
    scale_y: f32,
) -> Option<Canvas> {
    if !canvas_ok(map) {
        return None;
    }
    if !(-1024.0..=1024.0).contains(&scale_x) || !(-1024.0..=1024.0).contains(&scale_y) {
        return None;
    }
    let (cw, ch) = (canvas.width.max(1) as f32, canvas.height.max(1) as f32);
    let (mw, mh) = (map.width.max(1) as f32, map.height.max(1) as f32);
    render_inverse(canvas, |x, y| {
        let mx = (x / cw * mw).clamp(0.0, mw - 1.0) as usize;
        let my = (y / ch * mh).clamp(0.0, mh - 1.0) as usize;
        let px = map.pixels[my * map.width as usize + mx];
        // Blend toward neutral 128 by alpha (proof round
        // 12): a transparent map pixel is neutral, and
        // alpha-0 stored RGB must not drive geometry.
        let a = (px >> 24) as f32 / 255.0;
        let chan = |shift: u32| 128.0 + (((px >> shift) & 0xff) as f32 - 128.0) * a;
        let dx = (chan(16) - 128.0) / 128.0 * scale_x;
        let dy = (chan(8) - 128.0) / 128.0 * scale_y;
        (x + dx, y + dy)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gradient_canvas(w: u32, h: u32) -> Canvas {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                pixels.push(0xff00_0000 | (x * 255 / w.max(1)) << 16 | (y * 255 / h.max(1)) << 8);
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    #[test]
    fn identity_mesh_renders_source() {
        let canvas = gradient_canvas(32, 24);
        let mesh = MeshWarp::new(5, 4);
        assert!(mesh.is_identity());
        assert_eq!(mesh.energy(), 0.0);
        let out = mesh.render(&canvas).unwrap();
        assert_eq!(out.pixels, canvas.pixels);
        assert!(mesh.folded_cells(32, 24).is_empty());
    }

    #[test]
    fn mesh_displacement_is_smooth_and_local() {
        let mut mesh = MeshWarp::new(5, 5);
        mesh.set_point(2, 2, 10.0, 0.0);
        let (dx, dy) = mesh.displacement_at(0.5, 0.5);
        assert!((dx - 10.0).abs() < 0.01 && dy.abs() < 0.01);
        // Corners barely move; halfway is between.
        assert!(mesh.displacement_at(0.0, 0.0).0.abs() < 0.5);
        let mid = mesh.displacement_at(0.625, 0.5).0;
        assert!(mid > 1.0 && mid < 10.0, "mid {mid}");
        // Hostile writes sanitised / ignored.
        mesh.set_point(99, 99, 1.0, 1.0);
        mesh.set_point(0, 0, f32::NAN, f32::INFINITY);
        assert_eq!(mesh.point(0, 0), (0.0, 0.0));
        assert_eq!(mesh.point(99, 0), (0.0, 0.0));
    }

    #[test]
    fn folded_cells_detect_inversion() {
        let mut mesh = MeshWarp::new(3, 3);
        // Drag centre far past its right neighbour: folds.
        mesh.set_point(1, 1, 100.0, 0.0);
        let folded = mesh.folded_cells(100, 100);
        assert!(!folded.is_empty(), "expected folds, got none");
        // A gentle mesh does not fold.
        let mut gentle = MeshWarp::new(3, 3);
        gentle.set_point(1, 1, 5.0, 5.0);
        assert!(gentle.folded_cells(100, 100).is_empty());
    }

    #[test]
    fn mesh_text_round_trip_and_hostile_parse() {
        let mut mesh = MeshWarp::new(4, 3);
        mesh.set_point(1, 1, 12.345, -6.789);
        mesh.set_point(3, 2, -100.0, 0.001);
        let text = mesh.to_text();
        let parsed = MeshWarp::from_text(&text).unwrap();
        assert_eq!(parsed.cols, 4);
        assert!((parsed.point(1, 1).0 - 12.345).abs() < 0.001);
        assert!((parsed.point(1, 1).1 + 6.789).abs() < 0.001);
        assert!(MeshWarp::from_text("nope").is_none());
        assert!(MeshWarp::from_text("crabby-mesh-warp 1\n999 2\n").is_none());
        assert!(MeshWarp::from_text("crabby-mesh-warp 1\n2 2\n0 0\n").is_none());
        assert!(MeshWarp::from_text(&"x".repeat(MAX_MESH_TEXT_BYTES + 1)).is_none());
        let extra = format!("{}0 0\n", text);
        assert!(MeshWarp::from_text(&extra).is_none());
    }

    #[test]
    fn liquify_brushes_move_and_reconstruct() {
        let mut mesh = MeshWarp::new(9, 9);
        let moved = liquify(
            &mut mesh,
            100,
            100,
            LiquifyBrush::Forward,
            50.0,
            50.0,
            40.0,
            1.0,
            (10.0, 0.0),
        );
        assert!(moved > 0);
        assert!(mesh.point(4, 4).0 > 5.0);
        assert_eq!(mesh.point(0, 0), (0.0, 0.0));
        let energy_before = mesh.energy();
        liquify(
            &mut mesh,
            100,
            100,
            LiquifyBrush::Reconstruct,
            50.0,
            50.0,
            200.0,
            1.0,
            (0.0, 0.0),
        );
        assert!(mesh.energy() < energy_before * 0.1);
        // Pinch pulls toward centre, bulge pushes away.
        let mut pinch = MeshWarp::new(9, 9);
        liquify(
            &mut pinch,
            100,
            100,
            LiquifyBrush::Pinch,
            50.0,
            50.0,
            60.0,
            1.0,
            (0.0, 0.0),
        );
        assert!(pinch.point(6, 4).0 < 0.0, "right point pulled left");
        let mut bulge = MeshWarp::new(9, 9);
        liquify(
            &mut bulge,
            100,
            100,
            LiquifyBrush::Bulge,
            50.0,
            50.0,
            60.0,
            1.0,
            (0.0, 0.0),
        );
        assert!(bulge.point(6, 4).0 > 0.0);
        let mut swirl_mesh = MeshWarp::new(9, 9);
        liquify(
            &mut swirl_mesh,
            100,
            100,
            LiquifyBrush::Swirl,
            50.0,
            50.0,
            60.0,
            1.0,
            (0.0, 0.0),
        );
        assert!(swirl_mesh.point(6, 4).1 > 0.0, "tangential push");
    }

    #[test]
    fn analytic_warps_identity_at_zero_strength() {
        let canvas = gradient_canvas(40, 30);
        assert_eq!(
            swirl(&canvas, 20.0, 15.0, 20.0, 0.0).unwrap().pixels,
            canvas.pixels
        );
        assert_eq!(
            pinch_bulge(&canvas, 20.0, 15.0, 20.0, 0.0).unwrap().pixels,
            canvas.pixels
        );
        assert_eq!(
            wave(&canvas, 0.0, 32.0, 0.0, 0.0).unwrap().pixels,
            canvas.pixels
        );
        assert_eq!(
            spherize(&canvas, 20.0, 15.0, 20.0, 0.0).unwrap().pixels,
            canvas.pixels
        );
        // Non-zero warps change pixels but keep geometry.
        for out in [
            swirl(&canvas, 20.0, 15.0, 25.0, 1.5).unwrap(),
            pinch_bulge(&canvas, 20.0, 15.0, 25.0, 0.8).unwrap(),
            wave(&canvas, 4.0, 16.0, 0.3, 0.0).unwrap(),
            spherize(&canvas, 20.0, 15.0, 25.0, 1.0).unwrap(),
        ] {
            assert_eq!((out.width, out.height), (40, 30));
            assert_ne!(out.pixels, canvas.pixels);
        }
    }

    #[test]
    fn displacement_map_neutral_is_identity() {
        let canvas = gradient_canvas(24, 18);
        let neutral = Canvas::new(8, 8, 0xff80_8000);
        let out = displacement_map(&canvas, &neutral, 10.0, 10.0).unwrap();
        assert_eq!(out.pixels, canvas.pixels);
        let shifted = Canvas::new(8, 8, 0xffff_8000);
        let out2 = displacement_map(&canvas, &shifted, 5.0, 0.0).unwrap();
        assert_ne!(out2.pixels, canvas.pixels);
    }

    #[test]
    fn hostile_canvases_and_params_refused_or_sanitised() {
        let bad = Canvas {
            width: 10,
            height: 10,
            pixels: vec![0; 3],
        };
        assert!(swirl(&bad, 0.0, 0.0, 10.0, 1.0).is_none());
        assert!(MeshWarp::new(3, 3).render(&bad).is_none());
        let canvas = gradient_canvas(16, 16);
        // NaN/inf parameters refuse instead of sanitising
        // into a different warp (proof18).
        assert!(swirl(&canvas, f32::NAN, f32::INFINITY, f32::NAN, f32::NAN).is_none());
        assert!(wave(&canvas, f32::INFINITY, 0.0, f32::NAN, f32::NAN).is_none());
        assert!(MeshWarp::from_displacements(3, 3, vec![(0.0, 0.0); 8]).is_none());
        assert!(MeshWarp::from_displacements(3, 3, vec![(f32::NAN, 1.0); 9]).is_none());
    }

    #[test]
    fn scaled_mesh_and_max_displacement() {
        let mut mesh = MeshWarp::new(3, 3);
        mesh.set_point(1, 1, 3.0, 4.0);
        assert!((mesh.max_displacement() - 5.0).abs() < 1e-5);
        assert!(mesh.scaled(0.0).is_identity());
        assert!((mesh.scaled(2.0).max_displacement() - 10.0).abs() < 1e-5);
        assert!((mesh.scaled(-1.0).point(1, 1).0 + 3.0).abs() < 1e-5);
        mesh.reset();
        assert!(mesh.is_identity());
    }
}
