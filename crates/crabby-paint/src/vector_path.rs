//! Vector path editing model: anchor/handle nodes (corner,
//! smooth, symmetric), cubic flattening, de Casteljau segment
//! splitting, transforms, fill/stroke rasterisation, convex
//! polygon clipping, and raster boolean ops between two
//! closed paths (union/intersect/difference/xor as a
//! [`SelectionMask`]).
//!
//! `studio` draws one-off Bézier strokes and `svg` imports a
//! shape subset; neither keeps an editable node model. This
//! module is that model, pure and bounded. No dependencies.
//!
//! Honest limits: booleans are rasterised at canvas
//! resolution (not exact vector clipping — only the convex
//! clip is exact), fill is scanline point sampling without
//! antialiasing, and there is no text-on-path here (that is
//! `pro_tools`).

use crate::canvas::{blend_over, Canvas, MAX_CANVAS_DIM};
use crate::selection_mask::SelectionMask;

/// Most nodes in one path.
pub const MAX_PATH_NODES: usize = 4_096;
/// Most flattened points produced at once.
pub const MAX_FLATTENED_POINTS: usize = 65_536;
/// Coordinate bound for path geometry.
pub const MAX_PATH_COORD: f32 = 65_536.0;
/// Most pixels a raster boolean may evaluate.
pub const MAX_BOOLEAN_PIXELS: u64 = 16_777_216;
/// Edge tests one boolean mask may run
/// (pixels x flattened points of both paths).
pub const MAX_BOOLEAN_WORK: u64 = 16_777_216;
/// Stamp pixel visits one [`stroke_path`] may run
/// (segments x stamps per segment x stamp bbox area).
pub const MAX_STROKE_WORK: u64 = 268_435_456;

fn finite_pt(p: (f32, f32)) -> bool {
    p.0.is_finite() && p.1.is_finite() && p.0.abs() <= MAX_PATH_COORD && p.1.abs() <= MAX_PATH_COORD
}

/// How a node's handles relate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    /// Handles independent (sharp corner possible).
    Corner,
    /// Handles collinear with the anchor, lengths independent.
    Smooth,
    /// Handles mirrored through the anchor (collinear, equal).
    Symmetric,
}

impl NodeKind {
    pub fn label(self) -> &'static str {
        match self {
            NodeKind::Corner => "corner",
            NodeKind::Smooth => "smooth",
            NodeKind::Symmetric => "symmetric",
        }
    }
}

/// One anchor with incoming/outgoing Bézier handles (absolute
/// coordinates; a handle equal to the anchor = straight side).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathNode {
    pub anchor: (f32, f32),
    pub handle_in: (f32, f32),
    pub handle_out: (f32, f32),
    pub kind: NodeKind,
}

impl PathNode {
    pub fn corner(anchor: (f32, f32)) -> Self {
        Self {
            anchor,
            handle_in: anchor,
            handle_out: anchor,
            kind: NodeKind::Corner,
        }
    }

    fn is_finite(&self) -> bool {
        finite_pt(self.anchor) && finite_pt(self.handle_in) && finite_pt(self.handle_out)
    }

    /// Move the anchor, carrying both handles with it.
    pub fn translated(&self, dx: f32, dy: f32) -> Self {
        let shift = |p: (f32, f32)| (p.0 + dx, p.1 + dy);
        Self {
            anchor: shift(self.anchor),
            handle_in: shift(self.handle_in),
            handle_out: shift(self.handle_out),
            kind: self.kind,
        }
    }
}

/// Fill rule for self-intersecting paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillRule {
    EvenOdd,
    NonZero,
}

/// Boolean operation between two closed paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoolOp {
    Union,
    Intersect,
    Difference,
    Xor,
}

impl BoolOp {
    pub fn label(self) -> &'static str {
        match self {
            BoolOp::Union => "union",
            BoolOp::Intersect => "intersect",
            BoolOp::Difference => "difference",
            BoolOp::Xor => "xor",
        }
    }

    pub fn from_label(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "union" => Some(BoolOp::Union),
            "intersect" | "intersection" => Some(BoolOp::Intersect),
            "difference" | "subtract" => Some(BoolOp::Difference),
            "xor" => Some(BoolOp::Xor),
            _ => None,
        }
    }

    fn apply(self, a: bool, b: bool) -> bool {
        match self {
            BoolOp::Union => a || b,
            BoolOp::Intersect => a && b,
            BoolOp::Difference => a && !b,
            BoolOp::Xor => a != b,
        }
    }
}

/// An editable vector path.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VectorPath {
    pub nodes: Vec<PathNode>,
    pub closed: bool,
}

impl VectorPath {
    pub fn new(closed: bool) -> Self {
        Self {
            nodes: Vec::new(),
            closed,
        }
    }

    /// Path from straight-line polygon points (corner nodes).
    /// An invalid or over-cap point list refuses whole
    /// (empty path) instead of dropping/truncating points
    /// and joining neighbours that were never adjacent.
    pub fn from_polygon(points: &[(f32, f32)], closed: bool) -> Self {
        if points.len() > MAX_PATH_NODES || points.iter().any(|p| !finite_pt(*p)) {
            return Self::new(closed);
        }
        Self {
            nodes: points.iter().map(|&p| PathNode::corner(p)).collect(),
            closed,
        }
    }

    /// Axis-aligned rectangle path (closed, corner nodes).
    pub fn rectangle(x: f32, y: f32, width: f32, height: f32) -> Self {
        if !width.is_finite() || !height.is_finite() || width < 0.0 || height < 0.0 {
            return Self::new(true);
        }
        Self::from_polygon(
            &[
                (x, y),
                (x + width, y),
                (x + width, y + height),
                (x, y + height),
            ],
            true,
        )
    }

    /// Ellipse approximated by four cubic segments (kappa
    /// constant), symmetric nodes.
    pub fn ellipse(cx: f32, cy: f32, rx: f32, ry: f32) -> Self {
        const K: f32 = 0.552_284_8;
        if ![cx, cy, rx, ry].iter().all(|v| v.is_finite()) || rx < 0.0 || ry < 0.0 {
            return Self::new(true);
        }
        let node = |anchor: (f32, f32), hin: (f32, f32), hout: (f32, f32)| PathNode {
            anchor,
            handle_in: hin,
            handle_out: hout,
            kind: NodeKind::Symmetric,
        };
        let path = Self {
            nodes: vec![
                node(
                    (cx + rx, cy),
                    (cx + rx, cy - K * ry),
                    (cx + rx, cy + K * ry),
                ),
                node(
                    (cx, cy + ry),
                    (cx + K * rx, cy + ry),
                    (cx - K * rx, cy + ry),
                ),
                node(
                    (cx - rx, cy),
                    (cx - rx, cy + K * ry),
                    (cx - rx, cy - K * ry),
                ),
                node(
                    (cx, cy - ry),
                    (cx - K * rx, cy - ry),
                    (cx + K * rx, cy - ry),
                ),
            ],
            closed: true,
        };
        if path.is_valid() {
            path
        } else {
            Self::new(true)
        }
    }

    pub fn is_valid(&self) -> bool {
        self.nodes.len() <= MAX_PATH_NODES && self.nodes.iter().all(|n| n.is_finite())
    }

    /// Append a node; false when full or non-finite.
    pub fn push(&mut self, node: PathNode) -> bool {
        if self.nodes.len() >= MAX_PATH_NODES || !node.is_finite() {
            return false;
        }
        self.nodes.push(node);
        true
    }

    /// Remove node `index`, returning it.
    pub fn remove_node(&mut self, index: usize) -> Option<PathNode> {
        if index < self.nodes.len() {
            Some(self.nodes.remove(index))
        } else {
            None
        }
    }

    /// Move a node's anchor (handles follow).
    pub fn move_node(&mut self, index: usize, to: (f32, f32)) -> bool {
        if !finite_pt(to) {
            return false;
        }
        match self.nodes.get_mut(index) {
            Some(node) => {
                let dx = to.0 - node.anchor.0;
                let dy = to.1 - node.anchor.1;
                let candidate = node.translated(dx, dy);
                if !candidate.is_finite() {
                    return false;
                }
                *node = candidate;
                true
            }
            None => false,
        }
    }

    /// Set one handle, enforcing the node's kind: Symmetric
    /// mirrors the other handle through the anchor; Smooth
    /// rotates the other handle to stay collinear, keeping its
    /// length. `outgoing` selects handle_out vs handle_in.
    pub fn set_handle(&mut self, index: usize, outgoing: bool, to: (f32, f32)) -> bool {
        if !finite_pt(to) {
            return false;
        }
        let Some(slot) = self.nodes.get_mut(index) else {
            return false;
        };
        let mut owned = *slot;
        let node = &mut owned;
        if outgoing {
            node.handle_out = to;
        } else {
            node.handle_in = to;
        }
        match node.kind {
            NodeKind::Corner => {}
            NodeKind::Symmetric => {
                let mirror = (2.0 * node.anchor.0 - to.0, 2.0 * node.anchor.1 - to.1);
                if outgoing {
                    node.handle_in = mirror;
                } else {
                    node.handle_out = mirror;
                }
            }
            NodeKind::Smooth => {
                let dir = (node.anchor.0 - to.0, node.anchor.1 - to.1);
                let dir_len = (dir.0 * dir.0 + dir.1 * dir.1).sqrt();
                if dir_len > f32::EPSILON {
                    let other = if outgoing {
                        node.handle_in
                    } else {
                        node.handle_out
                    };
                    let olen = ((other.0 - node.anchor.0).powi(2)
                        + (other.1 - node.anchor.1).powi(2))
                    .sqrt();
                    let placed = (
                        node.anchor.0 + dir.0 / dir_len * olen,
                        node.anchor.1 + dir.1 / dir_len * olen,
                    );
                    if outgoing {
                        node.handle_in = placed;
                    } else {
                        node.handle_out = placed;
                    }
                }
            }
        }
        if !owned.is_finite() {
            return false;
        }
        *slot = owned;
        true
    }

    /// Number of segments (closed paths wrap).
    pub fn segment_count(&self) -> usize {
        if self.nodes.len() < 2 {
            0
        } else if self.closed {
            self.nodes.len()
        } else {
            self.nodes.len() - 1
        }
    }

    fn segment(&self, index: usize) -> Option<(PathNode, PathNode)> {
        let n = self.nodes.len();
        if n < 2 || index >= self.segment_count() {
            return None;
        }
        Some((self.nodes[index], self.nodes[(index + 1) % n]))
    }

    /// Point on segment `index` at parameter `t` (0..=1),
    /// cubic Bézier through the handles. `None` out of range.
    pub fn point_on_segment(&self, index: usize, t: f32) -> Option<(f32, f32)> {
        if !(0.0..=1.0).contains(&t) || !self.is_valid() {
            return None;
        }
        let (a, b) = self.segment(index)?;
        Some(cubic(a.anchor, a.handle_out, b.handle_in, b.anchor, t))
    }

    /// Split segment `index` at `t` (de Casteljau), inserting
    /// a smooth node; the curve shape is preserved exactly.
    /// False for a bad index, `t` outside (0,1), or a full path.
    pub fn split_segment(&mut self, index: usize, t: f32) -> bool {
        if !(0.0 < t && t < 1.0) || self.nodes.len() >= MAX_PATH_NODES {
            return false;
        }
        let Some((a, b)) = self.segment(index) else {
            return false;
        };
        let lerp = |p: (f32, f32), q: (f32, f32)| (p.0 + (q.0 - p.0) * t, p.1 + (q.1 - p.1) * t);
        let p1 = lerp(a.anchor, a.handle_out);
        let p2 = lerp(a.handle_out, b.handle_in);
        let p3 = lerp(b.handle_in, b.anchor);
        let q1 = lerp(p1, p2);
        let q2 = lerp(p2, p3);
        let mid = lerp(q1, q2);
        if ![p1, p2, p3, q1, q2, mid].iter().all(|p| finite_pt(*p)) {
            return false;
        }
        let n = self.nodes.len();
        self.nodes[index].handle_out = p1;
        self.nodes[(index + 1) % n].handle_in = p3;
        let inserted = PathNode {
            anchor: mid,
            handle_in: q1,
            handle_out: q2,
            kind: NodeKind::Smooth,
        };
        self.nodes.insert(index + 1, inserted);
        true
    }

    /// Flatten to a polyline: `segments_per_curve` samples per
    /// cubic (1..=256; empty out of range), total capped.
    /// Closed paths do not repeat the first point at the end.
    pub fn flatten(&self, segments_per_curve: u32) -> Vec<(f32, f32)> {
        if !(1..=256).contains(&segments_per_curve) {
            return Vec::new();
        }
        // Adaptive resolution: a max-size path at the requested
        // resolution would exceed the point cap and silently
        // lose its tail (length/fill then describe a different
        // shape). Scale per-curve samples so the whole path
        // always fits.
        let segments = self.segment_count().max(1);
        let per = (segments_per_curve as usize).min((MAX_FLATTENED_POINTS / segments).max(1));
        let mut out: Vec<(f32, f32)> = Vec::new();
        if self.nodes.is_empty() || !self.is_valid() {
            return out;
        }
        if self.nodes.len() == 1 {
            return vec![self.nodes[0].anchor];
        }
        for seg in 0..self.segment_count() {
            let Some((a, b)) = self.segment(seg) else {
                break;
            };
            for i in 0..per {
                if out.len() >= MAX_FLATTENED_POINTS {
                    return out;
                }
                let t = i as f32 / per as f32;
                out.push(cubic(a.anchor, a.handle_out, b.handle_in, b.anchor, t));
            }
        }
        if !self.closed {
            if let Some(last) = self.nodes.last() {
                if out.len() < MAX_FLATTENED_POINTS {
                    out.push(last.anchor);
                }
            }
        }
        out
    }

    /// Bounds of the flattened path (min_x, min_y, max_x,
    /// max_y); handles may overshoot the true curve slightly.
    pub fn bounds(&self) -> Option<(f32, f32, f32, f32)> {
        let pts = self.flatten(16);
        let first = *pts.first()?;
        let mut bounds = (first.0, first.1, first.0, first.1);
        for p in pts {
            bounds.0 = bounds.0.min(p.0);
            bounds.1 = bounds.1.min(p.1);
            bounds.2 = bounds.2.max(p.0);
            bounds.3 = bounds.3.max(p.1);
        }
        Some(bounds)
    }

    /// Signed area of the closed flattened path (shoelace);
    /// sign follows winding. Open paths report 0.
    pub fn signed_area(&self) -> f32 {
        if !self.closed {
            return 0.0;
        }
        polygon_signed_area(&self.flatten(16))
    }

    /// Approximate curve length from the flattened polyline.
    pub fn length(&self) -> f32 {
        let pts = self.flatten(32);
        let mut total = 0.0f32;
        for pair in pts.windows(2) {
            total += dist(pair[0], pair[1]);
        }
        if self.closed && pts.len() > 2 {
            total += dist(pts[pts.len() - 1], pts[0]);
        }
        total
    }

    /// Is `point` inside the closed path under `rule`?
    /// Open paths contain nothing.
    pub fn contains(&self, point: (f32, f32), rule: FillRule) -> bool {
        if !self.closed || !finite_pt(point) {
            return false;
        }
        point_in_polygon(point, &self.flatten(16), rule)
    }

    pub fn translated(&self, dx: f32, dy: f32) -> Self {
        if !dx.is_finite() || !dy.is_finite() || !self.is_valid() {
            return Self::new(self.closed);
        }
        let out = Self {
            nodes: self.nodes.iter().map(|n| n.translated(dx, dy)).collect(),
            closed: self.closed,
        };
        if out.is_valid() {
            out
        } else {
            Self::new(self.closed)
        }
    }

    /// Scale about `centre` (factors within ±1000; an
    /// invalid request or result is the empty path).
    pub fn scaled(&self, centre: (f32, f32), sx: f32, sy: f32) -> Self {
        if !finite_pt(centre)
            || !(-1000.0..=1000.0).contains(&sx)
            || !(-1000.0..=1000.0).contains(&sy)
            || !self.is_valid()
        {
            return Self::new(self.closed);
        }
        let out = self.map_points(|p| {
            (
                centre.0 + (p.0 - centre.0) * sx,
                centre.1 + (p.1 - centre.1) * sy,
            )
        });
        if out.is_valid() {
            out
        } else {
            Self::new(self.closed)
        }
    }

    /// Rotate about `centre` by `degrees` (screen coords:
    /// positive turns clockwise).
    pub fn rotated(&self, centre: (f32, f32), degrees: f32) -> Self {
        if !degrees.is_finite() || !finite_pt(centre) || !self.is_valid() {
            return Self::new(self.closed);
        }
        let (sin, cos) = degrees.to_radians().sin_cos();
        let out = self.map_points(|p| {
            let (dx, dy) = (p.0 - centre.0, p.1 - centre.1);
            (
                centre.0 + dx * cos - dy * sin,
                centre.1 + dx * sin + dy * cos,
            )
        });
        if out.is_valid() {
            out
        } else {
            Self::new(self.closed)
        }
    }

    fn map_points(&self, f: impl Fn((f32, f32)) -> (f32, f32)) -> Self {
        Self {
            nodes: self
                .nodes
                .iter()
                .map(|n| PathNode {
                    anchor: f(n.anchor),
                    handle_in: f(n.handle_in),
                    handle_out: f(n.handle_out),
                    kind: n.kind,
                })
                .collect(),
            closed: self.closed,
        }
    }

    /// Reverse node order (flips winding; handles swap sides).
    pub fn reversed(&self) -> Self {
        Self {
            nodes: self
                .nodes
                .iter()
                .rev()
                .map(|n| PathNode {
                    anchor: n.anchor,
                    handle_in: n.handle_out,
                    handle_out: n.handle_in,
                    kind: n.kind,
                })
                .collect(),
            closed: self.closed,
        }
    }
}

fn cubic(p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), p3: (f32, f32), t: f32) -> (f32, f32) {
    let u = 1.0 - t;
    let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
    (
        a * p0.0 + b * p1.0 + c * p2.0 + d * p3.0,
        a * p0.1 + b * p1.1 + c * p2.1 + d * p3.1,
    )
}

fn dist(a: (f32, f32), b: (f32, f32)) -> f32 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt()
}

/// Shoelace signed area of a polygon (implicitly closed).
pub fn polygon_signed_area(points: &[(f32, f32)]) -> f32 {
    if points.len() < 3 {
        return 0.0;
    }
    let mut sum = 0.0f32;
    for i in 0..points.len() {
        let (x1, y1) = points[i];
        let (x2, y2) = points[(i + 1) % points.len()];
        if finite_pt((x1, y1)) && finite_pt((x2, y2)) {
            sum += x1 * y2 - x2 * y1;
        }
    }
    sum / 2.0
}

/// Point-in-polygon under a fill rule (ray casting for
/// even-odd, winding number for non-zero).
pub fn point_in_polygon(point: (f32, f32), polygon: &[(f32, f32)], rule: FillRule) -> bool {
    if polygon.len() < 3 || !finite_pt(point) {
        return false;
    }
    let (x, y) = point;
    match rule {
        FillRule::EvenOdd => {
            let mut inside = false;
            for i in 0..polygon.len() {
                let (x1, y1) = polygon[i];
                let (x2, y2) = polygon[(i + 1) % polygon.len()];
                if (y1 > y) != (y2 > y) {
                    let x_cross = x1 + (y - y1) / (y2 - y1) * (x2 - x1);
                    if x < x_cross {
                        inside = !inside;
                    }
                }
            }
            inside
        }
        FillRule::NonZero => {
            let mut winding = 0i32;
            for i in 0..polygon.len() {
                let (x1, y1) = polygon[i];
                let (x2, y2) = polygon[(i + 1) % polygon.len()];
                let cross = (x2 - x1) * (y - y1) - (x - x1) * (y2 - y1);
                if y1 <= y {
                    if y2 > y && cross > 0.0 {
                        winding += 1;
                    }
                } else if y2 <= y && cross < 0.0 {
                    winding -= 1;
                }
            }
            winding != 0
        }
    }
}

/// Sutherland–Hodgman clip of a subject polygon by a *convex*
/// clip polygon (either winding). Exact vector result; empty
/// when nothing survives or inputs are degenerate.
pub fn clip_polygon_convex(subject: &[(f32, f32)], clip: &[(f32, f32)]) -> Vec<(f32, f32)> {
    if subject.len() < 3 || clip.len() < 3 {
        return Vec::new();
    }
    // Charge clip x subject (proof round 8): neither
    // length was capped, and a subject wholly inside the
    // clip never grows the output, so the output cap
    // never fired while ~4.3B side tests ran.
    const MAX_CLIP_WORK: u64 = 16_777_216;
    if (subject.len() as u64).saturating_mul(clip.len() as u64) > MAX_CLIP_WORK {
        return Vec::new();
    }
    if !subject.iter().chain(clip).all(|p| finite_pt(*p)) {
        return Vec::new();
    }
    // Inside test sign follows the clip winding.
    let winding = polygon_signed_area(clip).signum();
    if winding == 0.0 {
        return Vec::new();
    }
    let mut output: Vec<(f32, f32)> = subject.to_vec();
    for i in 0..clip.len() {
        if output.is_empty() {
            break;
        }
        let a = clip[i];
        let b = clip[(i + 1) % clip.len()];
        let edge = (b.0 - a.0, b.1 - a.1);
        let side = |p: (f32, f32)| (edge.0 * (p.1 - a.1) - edge.1 * (p.0 - a.0)) * winding;
        let input = std::mem::take(&mut output);
        for j in 0..input.len() {
            let cur = input[j];
            let prev = input[(j + input.len() - 1) % input.len()];
            let (cur_side, prev_side) = (side(cur), side(prev));
            let cur_in = cur_side >= 0.0;
            let prev_in = prev_side >= 0.0;
            if cur_in != prev_in {
                let t = prev_side / (prev_side - cur_side);
                output.push((prev.0 + (cur.0 - prev.0) * t, prev.1 + (cur.1 - prev.1) * t));
            }
            if cur_in {
                output.push(cur);
            }
            if output.len() > MAX_FLATTENED_POINTS {
                return Vec::new();
            }
        }
    }
    output
}

/// Raster boolean between two closed paths over a
/// `width` x `height` grid, as a coverage mask (255 inside).
/// `None` for open/degenerate paths or an oversized grid.
pub fn boolean_mask(
    a: &VectorPath,
    b: &VectorPath,
    op: BoolOp,
    width: u32,
    height: u32,
    rule: FillRule,
) -> Option<SelectionMask> {
    if !a.closed || !b.closed || width == 0 || height == 0 {
        return None;
    }
    if width > MAX_CANVAS_DIM
        || height > MAX_CANVAS_DIM
        || width as u64 * height as u64 > MAX_BOOLEAN_PIXELS
    {
        return None;
    }
    let poly_a = a.flatten(16);
    let poly_b = b.flatten(16);
    if poly_a.len() < 3 || poly_b.len() < 3 {
        return None;
    }
    // Product budget: per-pixel point-in-polygon over both
    // flattened paths. Grid and node caps alone allowed
    // ~10^12 edge tests.
    let work = (width as u64 * height as u64)
        .checked_mul((poly_a.len() + poly_b.len()) as u64)
        .unwrap_or(u64::MAX);
    if work > MAX_BOOLEAN_WORK {
        return None;
    }
    let mut coverage = vec![0u8; (width * height) as usize];
    for y in 0..height {
        for x in 0..width {
            let centre = (x as f32 + 0.5, y as f32 + 0.5);
            let inside = op.apply(
                point_in_polygon(centre, &poly_a, rule),
                point_in_polygon(centre, &poly_b, rule),
            );
            if inside {
                coverage[(y * width + x) as usize] = 255;
            }
        }
    }
    SelectionMask::from_coverage(width, height, coverage)
}

/// Fill a closed path on `canvas` (scanline point sampling,
/// source-over blend). Returns pixels changed.
pub fn fill_path(canvas: &mut Canvas, path: &VectorPath, color: u32, rule: FillRule) -> usize {
    if !path.closed || canvas.pixels.len() as u64 != canvas.width as u64 * canvas.height as u64 {
        return 0;
    }
    let polygon = path.flatten(24);
    if polygon.len() < 3 {
        return 0;
    }
    let Some((min_x, min_y, max_x, max_y)) = path.bounds() else {
        return 0;
    };
    let x0 = (min_x.floor() as i32).max(0);
    let x1 = (max_x.ceil() as i32).min(canvas.width as i32 - 1);
    let y0 = (min_y.floor() as i32).max(0);
    let y1 = (max_y.ceil() as i32).min(canvas.height as i32 - 1);
    // Bounds area x polygon length work budget, like
    // boolean_mask: point_in_polygon is linear in the
    // flattened polygon per pixel (~1e12 tests at caps).
    let area =
        (x1 as i64 - x0 as i64 + 1).max(0) as u64 * (y1 as i64 - y0 as i64 + 1).max(0) as u64;
    if area.saturating_mul(polygon.len() as u64) > MAX_BOOLEAN_WORK {
        return 0;
    }
    let mut changed = 0;
    for y in y0..=y1 {
        for x in x0..=x1 {
            if point_in_polygon((x as f32 + 0.5, y as f32 + 0.5), &polygon, rule) {
                let idx = (y as u32 * canvas.width + x as u32) as usize;
                let after = blend_over(canvas.pixels[idx], color);
                if after != canvas.pixels[idx] {
                    canvas.pixels[idx] = after;
                    changed += 1;
                }
            }
        }
    }
    changed
}

/// Stroke a path's flattened polyline with round joins
/// (canvas line segments). Returns segments drawn (those
/// intersecting the canvas). Non-finite/out-of-range
/// width, alpha-0 colour, and work past
/// [`MAX_STROKE_WORK`] refuse whole: 0, canvas unmutated
/// (proof17; width was silently sanitised, off-canvas
/// segments counted as drawn, and the segment x stamp x
/// bbox product was uncharged).
pub fn stroke_path(canvas: &mut Canvas, path: &VectorPath, width: f32, color: u32) -> usize {
    if canvas.pixels.len() as u64 != canvas.width as u64 * canvas.height as u64 {
        return 0;
    }
    if !width.is_finite() || width <= 0.0 || width > 512.0 || color >> 24 == 0 {
        return 0;
    }
    let pts = path.flatten(24);
    if pts.len() < 2 {
        return 0;
    }
    let mut segments: Vec<((f32, f32), (f32, f32))> =
        pts.windows(2).map(|pair| (pair[0], pair[1])).collect();
    if path.closed {
        segments.push((pts[pts.len() - 1], pts[0]));
    }
    let radius = (width / 2.0).max(0.5) as f64;
    let (cw, ch) = (canvas.width as f64, canvas.height as f64);
    // Charge stamps x clipped stamp-bbox area per segment
    // before mutating (Canvas::stroke steps at
    // max(0.35*radius, 0.6) along the clipped segment).
    let stamp_w = (2.0 * radius + 3.0).ceil().min(cw);
    let stamp_h = (2.0 * radius + 3.0).ceil().min(ch);
    let stamp_area = stamp_w * stamp_h;
    let step = (radius * 0.35).max(0.6);
    let max_clipped =
        ((cw + 2.0 * radius + 2.0).powi(2) + (ch + 2.0 * radius + 2.0).powi(2)).sqrt();
    let mut work = 0f64;
    let mut drawn = 0usize;
    for &((ax, ay), (bx, by)) in &segments {
        let (ax, ay, bx, by) = (ax as f64, ay as f64, bx as f64, by as f64);
        // Segment bbox grown by the radius vs the canvas.
        if ax.min(bx) - radius > cw
            || ax.max(bx) + radius < 0.0
            || ay.min(by) - radius > ch
            || ay.max(by) + radius < 0.0
        {
            continue;
        }
        drawn += 1;
        let len = (bx - ax).hypot(by - ay).min(max_clipped);
        let stamps = (len / step).ceil() + 1.0;
        work += stamps * stamp_area;
        if work > MAX_STROKE_WORK as f64 {
            return 0;
        }
    }
    if drawn == 0 {
        return 0;
    }
    for &((ax, ay), (bx, by)) in &segments {
        canvas.line_shape(ax, ay, bx, by, width, color);
    }
    drawn
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: u32 = 0xffff_0000;
    const WHITE: u32 = 0xffff_ffff;

    #[test]
    fn rectangle_geometry() {
        let r = VectorPath::rectangle(10.0, 20.0, 30.0, 40.0);
        assert_eq!(r.segment_count(), 4);
        assert_eq!(r.bounds(), Some((10.0, 20.0, 40.0, 60.0)));
        assert_eq!(r.signed_area().abs(), 1200.0);
        assert_eq!(r.length(), 140.0);
        assert!(r.contains((25.0, 40.0), FillRule::EvenOdd));
        assert!(!r.contains((5.0, 40.0), FillRule::EvenOdd));
        assert!(r.contains((25.0, 40.0), FillRule::NonZero));
    }

    #[test]
    fn ellipse_area_and_bounds() {
        let e = VectorPath::ellipse(50.0, 50.0, 40.0, 20.0);
        let (x0, y0, x1, y1) = e.bounds().unwrap();
        assert!((x0 - 10.0).abs() < 1.0 && (x1 - 90.0).abs() < 1.0);
        assert!((y0 - 30.0).abs() < 1.0 && (y1 - 70.0).abs() < 1.0);
        let expected = std::f32::consts::PI * 40.0 * 20.0;
        assert!((e.signed_area().abs() - expected).abs() < expected * 0.03);
        assert!(e.contains((50.0, 50.0), FillRule::EvenOdd));
        assert!(!e.contains((89.0, 69.0), FillRule::EvenOdd));
    }

    #[test]
    fn split_preserves_curve() {
        let mut path = VectorPath::ellipse(0.0, 0.0, 50.0, 50.0);
        let before = path.point_on_segment(0, 0.5).unwrap();
        assert!(path.split_segment(0, 0.5));
        assert_eq!(path.nodes.len(), 5);
        // Inserted anchor sits exactly on the old curve.
        let inserted = path.nodes[1].anchor;
        assert!((inserted.0 - before.0).abs() < 0.01);
        assert!((inserted.1 - before.1).abs() < 0.01);
        assert!(!path.split_segment(0, 0.0));
        assert!(!path.split_segment(99, 0.5));
        assert!(!path.split_segment(0, f32::NAN));
    }

    #[test]
    fn handle_kinds_enforced() {
        let mut path = VectorPath::ellipse(50.0, 50.0, 40.0, 40.0);
        // Symmetric: setting out mirrors in.
        assert!(path.set_handle(0, true, (100.0, 70.0)));
        assert_eq!(path.nodes[0].handle_in, (80.0, 30.0));
        // Smooth: other handle rotates to collinear, same length.
        path.nodes[0].kind = NodeKind::Smooth;
        let in_len_before = dist(path.nodes[0].handle_in, path.nodes[0].anchor);
        assert!(path.set_handle(0, true, (90.0, 90.0)));
        let node = path.nodes[0];
        let in_len_after = dist(node.handle_in, node.anchor);
        assert!((in_len_before - in_len_after).abs() < 0.01);
        // Collinear: cross product ~0.
        let v1 = (
            node.handle_out.0 - node.anchor.0,
            node.handle_out.1 - node.anchor.1,
        );
        let v2 = (
            node.handle_in.0 - node.anchor.0,
            node.handle_in.1 - node.anchor.1,
        );
        assert!((v1.0 * v2.1 - v1.1 * v2.0).abs() < 0.1);
        assert!(!path.set_handle(99, true, (0.0, 0.0)));
        assert!(!path.set_handle(0, true, (f32::NAN, 0.0)));
    }

    #[test]
    fn transforms_and_reverse() {
        let r = VectorPath::rectangle(0.0, 0.0, 10.0, 10.0);
        assert_eq!(
            r.translated(5.0, -5.0).bounds(),
            Some((5.0, -5.0, 15.0, 5.0))
        );
        assert_eq!(
            r.scaled((0.0, 0.0), 2.0, 3.0).bounds(),
            Some((0.0, 0.0, 20.0, 30.0))
        );
        let rotated = r.rotated((5.0, 5.0), 90.0);
        let (x0, y0, x1, y1) = rotated.bounds().unwrap();
        assert!((x1 - x0 - 10.0).abs() < 0.01 && (y1 - y0 - 10.0).abs() < 0.01);
        assert_eq!(r.reversed().signed_area(), -r.signed_area());
        // Invalid scale refuses as the empty path (proof22).
        assert_eq!(r.scaled((0.0, 0.0), f32::NAN, 1.0).bounds(), None);
    }

    #[test]
    fn node_editing_bounds() {
        let mut path = VectorPath::new(false);
        assert!(path.push(PathNode::corner((0.0, 0.0))));
        assert!(!path.push(PathNode::corner((f32::INFINITY, 0.0))));
        assert!(path.move_node(0, (3.0, 4.0)));
        assert_eq!(path.nodes[0].anchor, (3.0, 4.0));
        assert!(!path.move_node(5, (0.0, 0.0)));
        assert!(path.remove_node(0).is_some());
        assert!(path.remove_node(0).is_none());
        // Polygon constructor refuses hostile points whole
        // (proof22), never drops and joins neighbours.
        let p = VectorPath::from_polygon(&[(0.0, 0.0), (f32::NAN, 1.0), (2.0, 2.0)], false);
        assert!(p.nodes.is_empty());
    }

    #[test]
    fn fill_rules_differ_on_double_wound() {
        // Square wound twice: even-odd empties it, non-zero fills.
        let square = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        let mut doubled = square.to_vec();
        doubled.extend(square);
        assert!(!point_in_polygon((5.0, 5.0), &doubled, FillRule::EvenOdd));
        assert!(point_in_polygon((5.0, 5.0), &doubled, FillRule::NonZero));
        assert!(!point_in_polygon((50.0, 5.0), &square, FillRule::NonZero));
    }

    #[test]
    fn convex_clip_exact() {
        let subject = [(0.0, 0.0), (20.0, 0.0), (20.0, 20.0), (0.0, 20.0)];
        let clip = [(10.0, 10.0), (30.0, 10.0), (30.0, 30.0), (10.0, 30.0)];
        let out = clip_polygon_convex(&subject, &clip);
        assert_eq!(polygon_signed_area(&out).abs(), 100.0);
        // Reversed clip winding works too.
        let mut clip_rev = clip;
        clip_rev.reverse();
        let out2 = clip_polygon_convex(&subject, &clip_rev);
        assert_eq!(polygon_signed_area(&out2).abs(), 100.0);
        assert!(clip_polygon_convex(&subject, &[(0.0, 0.0)]).is_empty());
        assert!(clip_polygon_convex(&[(f32::NAN, 0.0); 3], &clip).is_empty());
    }

    #[test]
    fn boolean_masks() {
        let a = VectorPath::rectangle(0.0, 0.0, 20.0, 20.0);
        let b = VectorPath::rectangle(10.0, 10.0, 20.0, 20.0);
        let count = |op| {
            boolean_mask(&a, &b, op, 40, 40, FillRule::EvenOdd)
                .unwrap()
                .selected_count()
        };
        assert_eq!(count(BoolOp::Intersect), 100);
        assert_eq!(count(BoolOp::Difference), 300);
        assert_eq!(count(BoolOp::Union), 700);
        assert_eq!(count(BoolOp::Xor), 600);
        assert_eq!(BoolOp::from_label("subtract"), Some(BoolOp::Difference));
        assert_eq!(BoolOp::from_label("nand"), None);
        // Open path / oversized grid refused.
        let open = VectorPath::from_polygon(&[(0.0, 0.0), (9.0, 9.0)], false);
        assert!(boolean_mask(&open, &b, BoolOp::Union, 40, 40, FillRule::EvenOdd).is_none());
        assert!(boolean_mask(&a, &b, BoolOp::Union, 8192, 8192, FillRule::EvenOdd).is_none());
    }

    #[test]
    fn fill_and_stroke_paint() {
        let mut c = Canvas::new(40, 40, WHITE);
        let r = VectorPath::rectangle(10.0, 10.0, 20.0, 20.0);
        let changed = fill_path(&mut c, &r, RED, FillRule::EvenOdd);
        assert_eq!(changed, 400);
        assert_eq!(c.get(20, 20), Some(RED));
        assert_eq!(c.get(5, 5), Some(WHITE));

        let mut c2 = Canvas::new(40, 40, WHITE);
        let e = VectorPath::ellipse(20.0, 20.0, 15.0, 15.0);
        assert!(stroke_path(&mut c2, &e, 3.0, RED) > 0);
        assert_ne!(c2.get(35, 20), Some(WHITE));

        let mut broken = Canvas::new(10, 10, WHITE);
        broken.pixels.clear();
        assert_eq!(fill_path(&mut broken, &r, RED, FillRule::EvenOdd), 0);
        assert_eq!(stroke_path(&mut broken, &e, 3.0, RED), 0);
    }

    #[test]
    fn flatten_caps() {
        let path = VectorPath::ellipse(0.0, 0.0, 10.0, 10.0);
        assert_eq!(path.flatten(8).len(), 32);
        assert!(path.flatten(100_000).len() <= MAX_FLATTENED_POINTS);
        let single = VectorPath::from_polygon(&[(1.0, 2.0)], false);
        assert_eq!(single.flatten(8), vec![(1.0, 2.0)]);
        assert_eq!(VectorPath::new(true).bounds(), None);
        assert_eq!(VectorPath::new(true).signed_area(), 0.0);
    }
}
