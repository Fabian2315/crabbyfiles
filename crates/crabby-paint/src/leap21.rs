//! Leap-21 depth: recursive ray tracing with a BVH,
//! wave-function-collapse tile synthesis, terrain erosion and
//! drainage, Verlet cloth / particle physics, spectral and
//! Louvain graph segmentation, and Gaussian-process (kriging)
//! interpolation with uncertainty.
//!
//! Not repeated: SLIC/watershed (`superpixels`), GrabCut
//! graph-cut (`leap14`), guided filtering (`leap15`),
//! non-local means (`restore`), seam carving (`seam_carve`),
//! the Leap-18 rasterising mesh renderer, procedural noise
//! (`procedural`), normal maps (`surface_maps`), and
//! k-means/mean-shift/DBSCAN clustering.
//!
//!
//! - **Ray tracing**: sphere / plane / triangle primitives,
//!   a median-split bounding-volume hierarchy over the bounded
//!   primitives (planes tested separately), Phong shading,
//!   hard shadows, mirror reflection to a capped depth,
//!   checkerboard plane option, and Halton-sequence
//!   supersampling. A brute-force path is kept public so the
//!   BVH can be audited against it.
//! - **Wave function collapse**: tile weights plus right/down
//!   adjacency rules (learnable from an example grid), entropy
//!   -guided cell choice, arc-consistency propagation, and
//!   explicit-stack backtracking under a node budget, so an
//!   unsatisfiable rule set fails cleanly instead of looping.
//! - **Terrain**: priority-flood pit filling, D8 flow
//!   accumulation, thermal (talus) erosion, droplet hydraulic
//!   erosion with sediment transport, slope/aspect/hillshade,
//!   hypsometric tinting, and relief statistics.
//! - **Physics**: Verlet cloth with structural + shear
//!   constraints, pins, wind, gravity, sphere collision and
//!   shaded/wireframe rendering; plus a ballistic particle
//!   fountain with drag and floor bounce.
//! - **Graph segmentation**: a validated weighted undirected
//!   graph, PageRank, modularity, Louvain community detection
//!   with aggregation, and spectral bisection (Fiedler vector
//!   by deflated power iteration on the normalised Laplacian)
//!   with its normalised-cut value; canvas grid graphs turn
//!   both into segmentations.
//! - **Gaussian processes**: RBF / Matern-3/2 / rational
//!   -quadratic kernels, Cholesky factorisation with jitter
//!   escalation, posterior mean and variance, log marginal
//!   likelihood, length-scale selection by grid search, and
//!   mean/uncertainty renders (ordinary kriging is the
//!   zero-mean case).
//!
//! Hardening as in earlier leaps: every public entry point
//! re-validates its inputs (forged canvases, mismatched field
//! lengths, out-of-range indices, non-finite floats are all
//! refused with `None`), dimension / iteration / allocation
//! caps are charged *before* the work they bound, arithmetic
//! on sizes is checked or saturating, recursion depth is
//! capped, seeds are explicit and deterministic, pure std,
//! no network.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

pub const MAX_LEAP21_PIXELS: usize = 4_194_304;
/// Work budget: checked products of cost factors must stay
pub const MAX_LEAP21_WORK: usize = 536_870_912;
pub const MAX_RAY_PRIMITIVES: usize = 65_536;
pub const MAX_RAY_LIGHTS: usize = 64;
pub const MAX_RAY_DEPTH: u32 = 8;
pub const MAX_RAY_SAMPLES: u32 = 64;
pub const MAX_WFC_TILES: usize = 256;
pub const MAX_WFC_CELLS: usize = 16_384;
pub const MAX_WFC_NODES: usize = 200_000;
pub const MAX_TERRAIN_CELLS: usize = 4_194_304;
pub const MAX_EROSION_DROPLETS: u32 = 200_000;
pub const MAX_THERMAL_PASSES: u32 = 10_000;
pub const MAX_CLOTH_PARTICLES: usize = 262_144;
pub const MAX_PHYSICS_STEPS: u32 = 100_000;
pub const MAX_CLOTH_ITERATIONS: u32 = 64;
pub const MAX_FOUNTAIN_PARTICLES: usize = 65_536;
pub const MAX_GRAPH_NODES: usize = 65_536;
pub const MAX_GRAPH_EDGES: usize = 2_097_152;
pub const MAX_GP_SAMPLES: usize = 512;
pub const MAX_GP_QUERIES: usize = 262_144;

/// Checked product of work factors against [`MAX_LEAP21_WORK`].
fn work_ok(factors: &[usize]) -> bool {
    let mut acc: usize = 1;
    for &f in factors {
        match acc.checked_mul(f.max(1)) {
            Some(v) if v <= MAX_LEAP21_WORK => acc = v,
            _ => return false,
        }
    }
    true
}

fn valid_canvas(canvas: &Canvas) -> Option<(usize, usize)> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    if w.checked_mul(h).map_or(true, |n| n > MAX_LEAP21_PIXELS) {
        return None;
    }
    Some((w, h))
}

/// Validate a width/height pair against a cell cap.
fn valid_dims(width: u32, height: u32, cap: usize) -> Option<(usize, usize, usize)> {
    if width == 0 || height == 0 {
        return None;
    }
    let (w, h) = (width as usize, height as usize);
    let n = w.checked_mul(h)?;
    if n > cap {
        return None;
    }
    Some((w, h, n))
}

fn finite3(v: [f64; 3]) -> bool {
    v.iter().all(|&x| x.is_finite())
}

/// A world position: finite and within the same 1e6 bound
/// the SDF shapes use. Unbounded ray-scene coordinates
/// overflowed the intersection quadratics into false
/// misses (proof19). Directions are not positions and
/// stay scale-free via [`vnorm`].
fn bounded3(v: [f64; 3]) -> bool {
    v.iter().all(|&x| x.is_finite() && x.abs() <= 1.0e6)
}

fn clamp01(v: f64) -> f64 {
    if v.is_nan() {
        0.0
    } else {
        v.clamp(0.0, 1.0)
    }
}

fn pack_rgb(r: f64, g: f64, b: f64) -> u32 {
    let q = |v: f64| (clamp01(v) * 255.0).round() as u32;
    0xFF00_0000 | (q(r) << 16) | (q(g) << 8) | q(b)
}

fn channels(color: u32) -> (u8, u8, u8, u8) {
    (
        (color >> 24) as u8,
        (color >> 16) as u8,
        (color >> 8) as u8,
        color as u8,
    )
}

fn luma(color: u32) -> f64 {
    // Premultiplied: alpha-0 stored RGB is invisible and
    // must not raise terrain / graph weights (proof 7).
    let (a, r, g, b) = channels(color);
    let a = a as f64 / 255.0;
    a * (0.2126 * r as f64 + 0.7152 * g as f64 + 0.0722 * b as f64)
}

/// Deterministic xorshift64* generator; seed 0 is remapped.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in [0, 1).
    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

// ---------------------------------------------------------------------
// Small 3-vector helpers (plain arrays keep the API allocation-free).
// ---------------------------------------------------------------------

fn vadd(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}
fn vsub(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}
fn vscale(a: [f64; 3], s: f64) -> [f64; 3] {
    [a[0] * s, a[1] * s, a[2] * s]
}
fn vdot(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}
fn vcross(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}
fn vlen(a: [f64; 3]) -> f64 {
    vdot(a, a).sqrt()
}
fn vnorm(a: [f64; 3]) -> Option<[f64; 3]> {
    // Scale first: a huge-but-finite direction overflowed
    // the raw length to inf and was refused (proof19).
    let scale = a[0].abs().max(a[1].abs()).max(a[2].abs());
    if !scale.is_finite() || scale == 0.0 {
        return None;
    }
    let scaled = vscale(a, 1.0 / scale);
    let l = vlen(scaled);
    if !l.is_finite() || l == 0.0 {
        return None;
    }
    Some(vscale(scaled, 1.0 / l))
}
fn vmul(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] * b[0], a[1] * b[1], a[2] * b[2]]
}

/// Radical-inverse Halton sequence value: `index` (>= 1 for the
/// classic sequence; 0 yields 0) in the given prime `base`.
/// Returns `None` for a base outside 2..=64 or a huge index.
pub fn halton(index: u32, base: u32) -> Option<f64> {
    if !(2..=64).contains(&base) || index > 16_777_216 {
        return None;
    }
    let mut f = 1.0f64;
    let mut r = 0.0f64;
    let mut i = index;
    while i > 0 {
        f /= base as f64;
        r += f * (i % base) as f64;
        i /= base;
    }
    Some(r)
}

// =====================================================================
// 1. Ray tracing with a bounding-volume hierarchy
// =====================================================================

/// Surface material for ray tracing. Colour components and the
/// Phong coefficients are expected in [0, 1]; `shininess` is
/// the specular exponent (1..=1024).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RayMaterial {
    pub color: [f64; 3],
    pub ambient: f64,
    pub diffuse: f64,
    pub specular: f64,
    pub shininess: f64,
    /// Mirror reflectivity in [0, 1].
    pub reflectivity: f64,
    /// Alternate checker colour for planes (ignored elsewhere).
    pub checker: Option<[f64; 3]>,
    /// Checker square size in world units (planes only).
    pub checker_scale: f64,
}

impl Default for RayMaterial {
    fn default() -> Self {
        RayMaterial {
            color: [0.8, 0.8, 0.8],
            ambient: 0.15,
            diffuse: 0.85,
            specular: 0.4,
            shininess: 32.0,
            reflectivity: 0.0,
            checker: None,
            checker_scale: 1.0,
        }
    }
}

impl RayMaterial {
    fn valid(&self) -> bool {
        finite3(self.color)
            && self.color.iter().all(|&c| (0.0..=1.0).contains(&c))
            && [self.ambient, self.diffuse, self.specular, self.reflectivity]
                .iter()
                .all(|&c| c.is_finite() && (0.0..=1.0).contains(&c))
            && self.shininess.is_finite()
            && (1.0..=1024.0).contains(&self.shininess)
            && self.checker_scale.is_finite()
            && (1.0e-6..=1.0e6).contains(&self.checker_scale)
            && self.checker.map_or(true, |c| {
                finite3(c) && c.iter().all(|&x| (0.0..=1.0).contains(&x))
            })
    }
}

/// A ray-traceable primitive.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RayPrimitive {
    Sphere {
        center: [f64; 3],
        radius: f64,
        material: RayMaterial,
    },
    /// Infinite plane through `point` with the given normal.
    Plane {
        point: [f64; 3],
        normal: [f64; 3],
        material: RayMaterial,
    },
    Triangle {
        a: [f64; 3],
        b: [f64; 3],
        c: [f64; 3],
        material: RayMaterial,
    },
}

impl RayPrimitive {
    fn material(&self) -> &RayMaterial {
        match self {
            RayPrimitive::Sphere { material, .. }
            | RayPrimitive::Plane { material, .. }
            | RayPrimitive::Triangle { material, .. } => material,
        }
    }
    fn valid(&self) -> bool {
        if !self.material().valid() {
            return false;
        }
        match *self {
            RayPrimitive::Sphere { center, radius, .. } => {
                bounded3(center) && radius.is_finite() && radius > 0.0 && radius <= 1e6
            }
            RayPrimitive::Plane { point, normal, .. } => bounded3(point) && vnorm(normal).is_some(),
            RayPrimitive::Triangle { a, b, c, .. } => {
                bounded3(a)
                    && bounded3(b)
                    && bounded3(c)
                    && vlen(vcross(vsub(b, a), vsub(c, a))) > 1e-12
            }
        }
    }
    /// Axis-aligned bounds; `None` for the unbounded plane.
    fn bounds(&self) -> Option<([f64; 3], [f64; 3])> {
        match *self {
            RayPrimitive::Sphere { center, radius, .. } => Some((
                vsub(center, [radius, radius, radius]),
                vadd(center, [radius, radius, radius]),
            )),
            RayPrimitive::Plane { .. } => None,
            RayPrimitive::Triangle { a, b, c, .. } => {
                let mut lo = a;
                let mut hi = a;
                for p in [b, c] {
                    for i in 0..3 {
                        lo[i] = lo[i].min(p[i]);
                        hi[i] = hi[i].max(p[i]);
                    }
                }
                // Pad degenerate axes so slab tests stay sane.
                for i in 0..3 {
                    if hi[i] - lo[i] < 1e-9 {
                        lo[i] -= 5e-10;
                        hi[i] += 5e-10;
                    }
                }
                Some((lo, hi))
            }
        }
    }
    fn centroid(&self) -> [f64; 3] {
        match self.bounds() {
            Some((lo, hi)) => vscale(vadd(lo, hi), 0.5),
            None => [0.0; 3],
        }
    }
}

/// A point light with RGB intensity (components in [0, 4]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RayLight {
    pub position: [f64; 3],
    pub color: [f64; 3],
}

impl RayLight {
    fn valid(&self) -> bool {
        bounded3(self.position)
            && finite3(self.color)
            && self.color.iter().all(|&c| (0.0..=4.0).contains(&c))
    }
}

/// A complete ray-tracing scene.
#[derive(Clone, Debug, Default)]
pub struct RayScene {
    pub primitives: Vec<RayPrimitive>,
    pub lights: Vec<RayLight>,
    /// Background colour returned for rays that miss.
    pub background: [f64; 3],
}

impl RayScene {
    fn valid(&self) -> bool {
        self.primitives.len() <= MAX_RAY_PRIMITIVES
            && self.lights.len() <= MAX_RAY_LIGHTS
            && finite3(self.background)
            && self.background.iter().all(|&c| (0.0..=1.0).contains(&c))
            && self.primitives.iter().all(|p| p.valid())
            && self.lights.iter().all(|l| l.valid())
    }
}

/// Pinhole camera: looks from `eye` toward `target`, `up`
/// orients the frame, `fov_degrees` is the vertical field of
/// view (1..=179).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RayCamera {
    pub eye: [f64; 3],
    pub target: [f64; 3],
    pub up: [f64; 3],
    pub fov_degrees: f64,
}

impl Default for RayCamera {
    fn default() -> Self {
        RayCamera {
            eye: [0.0, 1.5, 6.0],
            target: [0.0, 0.5, 0.0],
            up: [0.0, 1.0, 0.0],
            fov_degrees: 50.0,
        }
    }
}

impl RayCamera {
    fn frame(&self) -> Option<([f64; 3], [f64; 3], [f64; 3])> {
        if !bounded3(self.eye)
            || !bounded3(self.target)
            || !finite3(self.up)
            || !self.fov_degrees.is_finite()
            || !(1.0..=179.0).contains(&self.fov_degrees)
        {
            return None;
        }
        let forward = vnorm(vsub(self.target, self.eye))?;
        // Normalise up first so a huge up vector cannot
        // overflow the cross product.
        let right = vnorm(vcross(forward, vnorm(self.up)?))?;
        let true_up = vcross(right, forward);
        Some((forward, right, true_up))
    }
}

/// One ray/primitive intersection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RayHit {
    /// Distance along the (unit) ray direction.
    pub t: f64,
    pub point: [f64; 3],
    /// Unit surface normal, oriented against the incoming ray.
    pub normal: [f64; 3],
    /// Index into `RayScene::primitives`.
    pub primitive: usize,
}

const RAY_EPS: f64 = 1e-9;

fn intersect_primitive(
    prim: &RayPrimitive,
    origin: [f64; 3],
    dir: [f64; 3],
    t_max: f64,
) -> Option<(f64, [f64; 3])> {
    match *prim {
        RayPrimitive::Sphere { center, radius, .. } => {
            let oc = vsub(origin, center);
            let b = vdot(oc, dir);
            let c = vdot(oc, oc) - radius * radius;
            let disc = b * b - c;
            if disc < 0.0 {
                return None;
            }
            let sq = disc.sqrt();
            for t in [-b - sq, -b + sq] {
                if t > RAY_EPS && t < t_max {
                    let p = vadd(origin, vscale(dir, t));
                    let n = vscale(vsub(p, center), 1.0 / radius);
                    return Some((t, n));
                }
            }
            None
        }
        RayPrimitive::Plane { point, normal, .. } => {
            let n = vnorm(normal)?;
            let denom = vdot(n, dir);
            if denom.abs() < 1e-12 {
                return None;
            }
            let t = vdot(vsub(point, origin), n) / denom;
            if t > RAY_EPS && t < t_max {
                Some((t, n))
            } else {
                None
            }
        }
        RayPrimitive::Triangle { a, b, c, .. } => {
            // Moeller-Trumbore, double-sided.
            let e1 = vsub(b, a);
            let e2 = vsub(c, a);
            let pvec = vcross(dir, e2);
            let det = vdot(e1, pvec);
            if det.abs() < 1e-12 {
                return None;
            }
            let inv = 1.0 / det;
            let tvec = vsub(origin, a);
            let u = vdot(tvec, pvec) * inv;
            if !(0.0..=1.0).contains(&u) {
                return None;
            }
            let qvec = vcross(tvec, e1);
            let v = vdot(dir, qvec) * inv;
            if v < 0.0 || u + v > 1.0 {
                return None;
            }
            let t = vdot(e2, qvec) * inv;
            if t > RAY_EPS && t < t_max {
                let n = vnorm(vcross(e1, e2))?;
                Some((t, n))
            } else {
                None
            }
        }
    }
}

fn orient_normal(n: [f64; 3], dir: [f64; 3]) -> [f64; 3] {
    if vdot(n, dir) > 0.0 {
        vscale(n, -1.0)
    } else {
        n
    }
}

/// Brute-force closest hit over every primitive. Kept public
/// as the audit path for the BVH. `dir` need not be unit; it
/// is normalised internally and `t` is in world units.
pub fn ray_cast_bruteforce(scene: &RayScene, origin: [f64; 3], dir: [f64; 3]) -> Option<RayHit> {
    if !scene.valid() || !bounded3(origin) {
        return None;
    }
    let dir = vnorm(dir)?;
    let mut best: Option<RayHit> = None;
    for (i, prim) in scene.primitives.iter().enumerate() {
        let t_max = best.map_or(f64::INFINITY, |h| h.t);
        if let Some((t, n)) = intersect_primitive(prim, origin, dir, t_max) {
            best = Some(RayHit {
                t,
                point: vadd(origin, vscale(dir, t)),
                normal: orient_normal(n, dir),
                primitive: i,
            });
        }
    }
    best
}

#[derive(Clone, Copy, Debug)]
struct BvhNode {
    lo: [f64; 3],
    hi: [f64; 3],
    /// Left child node index, or `usize::MAX` for a leaf.
    left: usize,
    right: usize,
    /// Leaf range into the reordered index list.
    start: usize,
    count: usize,
}

/// Bounding-volume hierarchy over the bounded primitives of a
/// scene (planes are tested separately at query time).
#[derive(Clone, Debug)]
pub struct Bvh {
    nodes: Vec<BvhNode>,
    /// Primitive indices in leaf order.
    order: Vec<usize>,
    /// Indices of unbounded primitives (planes).
    unbounded: Vec<usize>,
    /// Fingerprint of the scene this BVH was built from:
    /// casting against a different scene silently missed
    /// primitives the hierarchy never indexed
    /// (proof round 13).
    scene_fingerprint: u64,
}

/// FNV-1a over primitive count, kinds, geometry and
/// material bits. Lights/background do not affect hits.
fn scene_fingerprint(scene: &RayScene) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |v: u64| {
        hash ^= v;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    mix(scene.primitives.len() as u64);
    for prim in &scene.primitives {
        match prim {
            RayPrimitive::Sphere {
                center,
                radius,
                material,
            } => {
                mix(1);
                for v in center {
                    mix(v.to_bits());
                }
                mix(radius.to_bits());
                mix_material(&mut mix, material);
            }
            RayPrimitive::Plane {
                point,
                normal,
                material,
            } => {
                mix(2);
                for v in point.iter().chain(normal.iter()) {
                    mix(v.to_bits());
                }
                mix_material(&mut mix, material);
            }
            RayPrimitive::Triangle { a, b, c, material } => {
                mix(3);
                for v in a.iter().chain(b.iter()).chain(c.iter()) {
                    mix(v.to_bits());
                }
                mix_material(&mut mix, material);
            }
        }
    }
    hash
}

fn mix_material(mix: &mut impl FnMut(u64), m: &RayMaterial) {
    for v in m.color {
        mix(v.to_bits());
    }
    for v in [
        m.ambient,
        m.diffuse,
        m.specular,
        m.shininess,
        m.reflectivity,
        m.checker_scale,
    ] {
        mix(v.to_bits());
    }
    match m.checker {
        None => mix(0),
        Some(c) => {
            mix(1);
            for v in c {
                mix(v.to_bits());
            }
        }
    }
}

const BVH_LEAF: usize = 4;

impl Bvh {
    /// Build a BVH for `scene`; `None` if the scene is invalid.
    pub fn build(scene: &RayScene) -> Option<Bvh> {
        if !scene.valid() {
            return None;
        }
        let mut order: Vec<usize> = Vec::new();
        let mut unbounded: Vec<usize> = Vec::new();
        for (i, prim) in scene.primitives.iter().enumerate() {
            if prim.bounds().is_some() {
                order.push(i);
            } else {
                unbounded.push(i);
            }
        }
        let mut nodes: Vec<BvhNode> = Vec::new();
        if !order.is_empty() {
            let n = order.len();
            build_node(scene, &mut order, 0, n, &mut nodes, 0);
        }
        Some(Bvh {
            nodes,
            order,
            unbounded,
            scene_fingerprint: scene_fingerprint(scene),
        })
    }

    /// Number of BVH nodes (0 when the scene has no bounded
    /// primitives).
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Closest hit using the hierarchy; must agree with
    /// [`ray_cast_bruteforce`] on the same scene.
    pub fn cast(&self, scene: &RayScene, origin: [f64; 3], dir: [f64; 3]) -> Option<RayHit> {
        if !scene.valid() || !bounded3(origin) {
            return None;
        }
        // The BVH indexes into the scene it was built from;
        // refuse any other scene, even a superset whose
        // extra primitives would be silently missed.
        if scene_fingerprint(scene) != self.scene_fingerprint {
            return None;
        }
        if self
            .order
            .iter()
            .chain(self.unbounded.iter())
            .any(|&i| i >= scene.primitives.len())
        {
            return None;
        }
        self.cast_unchecked(scene, origin, dir)
    }

    /// Cast without revalidating the scene: render paths
    /// validate once, then cast per pixel/light/depth —
    /// revalidating every primitive per cast was ~1e11
    /// validations at the caps (proof round 7). Callers
    /// must have validated `scene` and built this BVH
    /// from it.
    fn cast_unchecked(&self, scene: &RayScene, origin: [f64; 3], dir: [f64; 3]) -> Option<RayHit> {
        if !bounded3(origin) {
            return None;
        }
        let dir = vnorm(dir)?;
        let inv = [1.0 / dir[0], 1.0 / dir[1], 1.0 / dir[2]];
        let mut best: Option<RayHit> = None;
        // Iterative traversal with an explicit stack; depth is
        // bounded by construction (median splits).
        let mut stack: Vec<usize> = Vec::new();
        if !self.nodes.is_empty() {
            stack.push(0);
        }
        while let Some(ni) = stack.pop() {
            let node = match self.nodes.get(ni) {
                Some(n) => *n,
                None => continue,
            };
            let t_max = best.map_or(f64::INFINITY, |h| h.t);
            if !slab_hit(node.lo, node.hi, origin, inv, t_max) {
                continue;
            }
            if node.left == usize::MAX {
                for k in 0..node.count {
                    let pi = match self.order.get(node.start + k) {
                        Some(&pi) => pi,
                        None => continue,
                    };
                    let prim = match scene.primitives.get(pi) {
                        Some(p) => p,
                        None => continue,
                    };
                    let t_max = best.map_or(f64::INFINITY, |h| h.t);
                    if let Some((t, n)) = intersect_primitive(prim, origin, dir, t_max) {
                        best = Some(RayHit {
                            t,
                            point: vadd(origin, vscale(dir, t)),
                            normal: orient_normal(n, dir),
                            primitive: pi,
                        });
                    }
                }
            } else {
                stack.push(node.left);
                stack.push(node.right);
            }
        }
        for &pi in &self.unbounded {
            if let Some(prim) = scene.primitives.get(pi) {
                let t_max = best.map_or(f64::INFINITY, |h| h.t);
                if let Some((t, n)) = intersect_primitive(prim, origin, dir, t_max) {
                    best = Some(RayHit {
                        t,
                        point: vadd(origin, vscale(dir, t)),
                        normal: orient_normal(n, dir),
                        primitive: pi,
                    });
                }
            }
        }
        best
    }

    /// Any-hit query (shadow rays): true when something blocks
    /// the segment `origin + t*dir` for `t` in (eps, max_t).
    fn occluded(&self, scene: &RayScene, origin: [f64; 3], dir: [f64; 3], max_t: f64) -> bool {
        // Internal path: scene already validated by the
        // renderer (see cast_unchecked).
        match self.cast_unchecked(scene, origin, dir) {
            Some(hit) => hit.t < max_t,
            None => false,
        }
    }
}

fn slab_hit(lo: [f64; 3], hi: [f64; 3], origin: [f64; 3], inv: [f64; 3], t_max: f64) -> bool {
    let mut t0 = 0.0f64;
    let mut t1 = t_max;
    for i in 0..3 {
        if inv[i].is_infinite() {
            if origin[i] < lo[i] || origin[i] > hi[i] {
                return false;
            }
            continue;
        }
        let mut a = (lo[i] - origin[i]) * inv[i];
        let mut b = (hi[i] - origin[i]) * inv[i];
        if a > b {
            std::mem::swap(&mut a, &mut b);
        }
        t0 = t0.max(a);
        t1 = t1.min(b);
        if t1 < t0 {
            return false;
        }
    }
    t1 > RAY_EPS
}

fn build_node(
    scene: &RayScene,
    order: &mut [usize],
    start: usize,
    end: usize,
    nodes: &mut Vec<BvhNode>,
    depth: usize,
) -> usize {
    let mut lo = [f64::INFINITY; 3];
    let mut hi = [f64::NEG_INFINITY; 3];
    let mut clo = [f64::INFINITY; 3];
    let mut chi = [f64::NEG_INFINITY; 3];
    for &pi in &order[start..end] {
        if let Some(prim) = scene.primitives.get(pi) {
            if let Some((plo, phi)) = prim.bounds() {
                for i in 0..3 {
                    lo[i] = lo[i].min(plo[i]);
                    hi[i] = hi[i].max(phi[i]);
                }
            }
            let c = prim.centroid();
            for i in 0..3 {
                clo[i] = clo[i].min(c[i]);
                chi[i] = chi[i].max(c[i]);
            }
        }
    }
    let idx = nodes.len();
    nodes.push(BvhNode {
        lo,
        hi,
        left: usize::MAX,
        right: usize::MAX,
        start,
        count: end - start,
    });
    let count = end - start;
    if count <= BVH_LEAF || depth >= 48 {
        return idx;
    }
    // Split at the median centroid along the widest axis.
    let mut axis = 0usize;
    let mut widest = 0.0f64;
    for i in 0..3 {
        let ext = chi[i] - clo[i];
        if ext > widest {
            widest = ext;
            axis = i;
        }
    }
    if widest < 1e-12 {
        return idx;
    }
    let mid = start + count / 2;
    order[start..end].sort_by(|&a, &b| {
        let ca = scene.primitives.get(a).map_or(0.0, |p| p.centroid()[axis]);
        let cb = scene.primitives.get(b).map_or(0.0, |p| p.centroid()[axis]);
        ca.partial_cmp(&cb).unwrap_or(Ordering::Equal)
    });
    let left = build_node(scene, order, start, mid, nodes, depth + 1);
    let right = build_node(scene, order, mid, end, nodes, depth + 1);
    if let Some(node) = nodes.get_mut(idx) {
        node.left = left;
        node.right = right;
        node.count = 0;
    }
    idx
}

fn surface_color(prim: &RayPrimitive, point: [f64; 3]) -> [f64; 3] {
    let m = prim.material();
    if let (RayPrimitive::Plane { .. }, Some(checker)) = (prim, m.checker) {
        let s = m.checker_scale;
        let cx = (point[0] / s).floor() as i64;
        let cz = (point[2] / s).floor() as i64;
        if (cx.wrapping_add(cz)) % 2 != 0 {
            return checker;
        }
    }
    m.color
}

fn trace(
    scene: &RayScene,
    bvh: &Bvh,
    origin: [f64; 3],
    dir: [f64; 3],
    depth: u32,
    max_depth: u32,
    stats: &mut (u64, f64),
) -> [f64; 3] {
    let hit = match bvh.cast_unchecked(scene, origin, dir) {
        Some(h) => h,
        None => return scene.background,
    };
    if depth == 0 {
        stats.0 += 1;
        stats.1 += hit.t;
    }
    let prim = match scene.primitives.get(hit.primitive) {
        Some(p) => p,
        None => return scene.background,
    };
    let mat = *prim.material();
    let base = surface_color(prim, hit.point);
    let mut col = vscale(base, mat.ambient);
    let view = vscale(dir, -1.0);
    for light in &scene.lights {
        let to_light = vsub(light.position, hit.point);
        let dist = vlen(to_light);
        if dist < 1e-9 {
            continue;
        }
        let ldir = vscale(to_light, 1.0 / dist);
        let ndl = vdot(hit.normal, ldir);
        if ndl <= 0.0 {
            continue;
        }
        let shadow_origin = vadd(hit.point, vscale(hit.normal, 1e-6));
        if bvh.occluded(scene, shadow_origin, ldir, dist - 1e-6) {
            continue;
        }
        // Mild inverse-square falloff, normalised at d = 4.
        let atten = 16.0 / (16.0 + dist * dist);
        let diffuse = vscale(vmul(base, light.color), mat.diffuse * ndl * atten);
        col = vadd(col, diffuse);
        let half = match vnorm(vadd(ldir, view)) {
            Some(h) => h,
            None => continue,
        };
        let spec = vdot(hit.normal, half).max(0.0).powf(mat.shininess);
        col = vadd(col, vscale(light.color, mat.specular * spec * atten));
    }
    if mat.reflectivity > 0.0 && depth < max_depth {
        let refl = vsub(dir, vscale(hit.normal, 2.0 * vdot(dir, hit.normal)));
        if let Some(refl) = vnorm(refl) {
            let r_origin = vadd(hit.point, vscale(hit.normal, 1e-6));
            let reflected = trace(scene, bvh, r_origin, refl, depth + 1, max_depth, stats);
            col = vadd(
                vscale(col, 1.0 - mat.reflectivity),
                vscale(reflected, mat.reflectivity),
            );
        }
    }
    col
}

/// Summary of a ray-traced render.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RayReport {
    pub width: u32,
    pub height: u32,
    /// Fraction of primary rays that hit something, in [0, 1].
    pub hit_fraction: f64,
    /// Mean primary-hit distance (0 when nothing was hit).
    pub mean_depth: f64,
    pub bvh_nodes: usize,
    pub primitives: usize,
}

/// Render `scene` from `camera` at `width` x `height`, with
/// `samples` Halton supersamples per pixel (1 = pixel centre)
/// and mirror recursion to `max_depth` (at most
/// [`MAX_RAY_DEPTH`]; deeper requests refuse).
pub fn render_raytraced(
    scene: &RayScene,
    camera: &RayCamera,
    width: u32,
    height: u32,
    samples: u32,
    max_depth: u32,
) -> Option<(Canvas, RayReport)> {
    let (w, h, n) = valid_dims(width, height, MAX_LEAP21_PIXELS)?;
    if !scene.valid() || samples == 0 || samples > MAX_RAY_SAMPLES || max_depth > MAX_RAY_DEPTH {
        return None;
    }
    let (forward, right, up) = camera.frame()?;
    let depth = max_depth;
    // Charge pixels * samples * casts: each reflection
    // level casts a primary ray plus one shadow ray per
    // light, so the factor is (depth + 1) * (lights + 1),
    // not lights + depth + 1 (proof round 7). The
    // per-cast factor also prices primitives (proof
    // round 8): concentric/overlapping primitives defeat
    // BVH pruning (65,536 spheres at one centre collapse
    // to a single leaf tested by every ray), so assume
    // at best ~2x pruning over a linear scan.
    let prim_factor = (scene.primitives.len().div_ceil(2)).max(16);
    if !work_ok(&[
        n,
        samples as usize,
        depth as usize + 1,
        scene.lights.len() + 1,
        prim_factor,
    ]) {
        return None;
    }
    let bvh = Bvh::build(scene)?;
    let aspect = w as f64 / h as f64;
    let tan_half = (camera.fov_degrees.to_radians() * 0.5).tan();
    let mut pixels = vec![0u32; n];
    let mut stats = (0u64, 0.0f64);
    for y in 0..h {
        for x in 0..w {
            let mut acc = [0.0f64; 3];
            for s in 0..samples {
                let (ox, oy) = if samples == 1 {
                    (0.5, 0.5)
                } else {
                    (
                        halton(s + 1, 2).unwrap_or(0.5),
                        halton(s + 1, 3).unwrap_or(0.5),
                    )
                };
                let u = ((x as f64 + ox) / w as f64 * 2.0 - 1.0) * aspect * tan_half;
                let v = (1.0 - (y as f64 + oy) / h as f64 * 2.0) * tan_half;
                let dir = vadd(forward, vadd(vscale(right, u), vscale(up, v)));
                let dir = match vnorm(dir) {
                    Some(d) => d,
                    None => continue,
                };
                let mut one = (0u64, 0.0f64);
                let col = trace(scene, &bvh, camera.eye, dir, 0, depth, &mut one);
                if s == 0 {
                    stats.0 += one.0;
                    stats.1 += one.1;
                }
                acc = vadd(acc, col);
            }
            let inv = 1.0 / samples as f64;
            if let Some(px) = pixels.get_mut(y * w + x) {
                *px = pack_rgb(acc[0] * inv, acc[1] * inv, acc[2] * inv);
            }
        }
    }
    let canvas = Canvas::from_pixels(width, height, pixels)?;
    let report = RayReport {
        width,
        height,
        hit_fraction: stats.0 as f64 / n as f64,
        mean_depth: if stats.0 > 0 {
            stats.1 / stats.0 as f64
        } else {
            0.0
        },
        bvh_nodes: bvh.node_count(),
        primitives: scene.primitives.len(),
    };
    Some((canvas, report))
}

/// A small built-in demo scene: three spheres (one mirror) on
/// a checkerboard plane under two lights. Handy for smoke
/// tests and previews.
pub fn demo_ray_scene() -> RayScene {
    let sphere = |center: [f64; 3], radius: f64, color: [f64; 3], refl: f64| RayPrimitive::Sphere {
        center,
        radius,
        material: RayMaterial {
            color,
            reflectivity: refl,
            ..RayMaterial::default()
        },
    };
    RayScene {
        primitives: vec![
            RayPrimitive::Plane {
                point: [0.0, 0.0, 0.0],
                normal: [0.0, 1.0, 0.0],
                material: RayMaterial {
                    color: [0.9, 0.9, 0.9],
                    checker: Some([0.25, 0.25, 0.3]),
                    specular: 0.05,
                    ..RayMaterial::default()
                },
            },
            sphere([-1.1, 0.7, 0.0], 0.7, [0.85, 0.25, 0.2], 0.0),
            sphere([0.35, 0.55, 0.45], 0.55, [0.2, 0.45, 0.9], 0.15),
            sphere([1.35, 0.45, -0.3], 0.45, [0.95, 0.95, 0.95], 0.85),
            RayPrimitive::Triangle {
                a: [-2.2, 0.0, -1.6],
                b: [2.2, 0.0, -1.6],
                c: [0.0, 2.4, -1.6],
                material: RayMaterial {
                    color: [0.3, 0.7, 0.4],
                    ..RayMaterial::default()
                },
            },
        ],
        lights: vec![
            RayLight {
                position: [4.0, 6.0, 4.0],
                color: [1.0, 1.0, 1.0],
            },
            RayLight {
                position: [-5.0, 3.0, 2.0],
                color: [0.35, 0.4, 0.55],
            },
        ],
        background: [0.08, 0.1, 0.16],
    }
}

// =====================================================================
// 2. Wave function collapse (tiled model)
// =====================================================================

/// Tile rules for wave function collapse: per-tile sampling
/// `weights`, plus adjacency matrices where `right[a][b]` says
/// tile `b` may sit immediately right of tile `a`, and
/// `down[a][b]` says `b` may sit immediately below `a`.
/// Left/up relations are derived by inversion.
#[derive(Clone, Debug)]
pub struct WfcTiles {
    pub weights: Vec<f64>,
    pub right: Vec<Vec<bool>>,
    pub down: Vec<Vec<bool>>,
}

impl WfcTiles {
    fn valid(&self) -> Option<usize> {
        let t = self.weights.len();
        if t == 0 || t > MAX_WFC_TILES {
            return None;
        }
        if self.weights.iter().any(|&w| !w.is_finite() || w < 0.0)
            || self.weights.iter().all(|&w| w == 0.0)
        {
            return None;
        }
        for m in [&self.right, &self.down] {
            if m.len() != t || m.iter().any(|row| row.len() != t) {
                return None;
            }
        }
        Some(t)
    }

    /// Build rules from explicit allowed pairs: `(a, b)` in
    /// `right_pairs` allows `b` right of `a`; likewise down.
    /// Unlisted pairs are forbidden.
    pub fn from_pairs(
        weights: Vec<f64>,
        right_pairs: &[(usize, usize)],
        down_pairs: &[(usize, usize)],
    ) -> Option<WfcTiles> {
        let t = weights.len();
        if t == 0 || t > MAX_WFC_TILES {
            return None;
        }
        let mut right = vec![vec![false; t]; t];
        let mut down = vec![vec![false; t]; t];
        for &(a, b) in right_pairs {
            *right.get_mut(a)?.get_mut(b)? = true;
        }
        for &(a, b) in down_pairs {
            *down.get_mut(a)?.get_mut(b)? = true;
        }
        let tiles = WfcTiles {
            weights,
            right,
            down,
        };
        tiles.valid()?;
        Some(tiles)
    }

    /// Learn adjacency (and frequency weights) from an example
    /// grid of tile ids, row-major `width` x `height`, with
    /// `tile_count` distinct tiles. Tiles absent from the
    /// example get weight 0 and no adjacencies.
    pub fn learn(
        example: &[usize],
        width: u32,
        height: u32,
        tile_count: usize,
    ) -> Option<WfcTiles> {
        let (w, h, n) = valid_dims(width, height, MAX_WFC_CELLS)?;
        if example.len() != n || tile_count == 0 || tile_count > MAX_WFC_TILES {
            return None;
        }
        if example.iter().any(|&t| t >= tile_count) {
            return None;
        }
        let mut weights = vec![0.0f64; tile_count];
        let mut right = vec![vec![false; tile_count]; tile_count];
        let mut down = vec![vec![false; tile_count]; tile_count];
        for y in 0..h {
            for x in 0..w {
                let t = example[y * w + x];
                weights[t] += 1.0;
                if x + 1 < w {
                    right[t][example[y * w + x + 1]] = true;
                }
                if y + 1 < h {
                    down[t][example[(y + 1) * w + x]] = true;
                }
            }
        }
        let tiles = WfcTiles {
            weights,
            right,
            down,
        };
        tiles.valid()?;
        Some(tiles)
    }
}

/// Result of a successful WFC solve.
#[derive(Clone, Debug, PartialEq)]
pub struct WfcResult {
    pub width: u32,
    pub height: u32,
    /// Row-major tile ids.
    pub grid: Vec<usize>,
    /// Search nodes spent (collapses tried, incl. backtracks).
    pub nodes: usize,
    /// Times the search backtracked.
    pub backtracks: usize,
}

impl WfcResult {
    /// Re-check every adjacency in the grid against `tiles`.
    pub fn validate(&self, tiles: &WfcTiles) -> bool {
        let t = match tiles.valid() {
            Some(t) => t,
            None => return false,
        };
        let (w, h) = (self.width as usize, self.height as usize);
        // A 0x0 result, an over-cap grid, or a zero-weight
        // tile can never come out of wfc_solve (proof 7).
        if w == 0
            || h == 0
            || w.checked_mul(h)
                .map_or(true, |n| n != self.grid.len() || n > MAX_WFC_CELLS)
            || self.grid.iter().any(|&a| a >= t || tiles.weights[a] <= 0.0)
        {
            return false;
        }
        for y in 0..h {
            for x in 0..w {
                let a = self.grid[y * w + x];
                if a >= t {
                    return false;
                }
                if x + 1 < w && !tiles.right[a][self.grid[y * w + x + 1]] {
                    return false;
                }
                if y + 1 < h && !tiles.down[a][self.grid[(y + 1) * w + x]] {
                    return false;
                }
            }
        }
        true
    }

    /// Count of each tile id used (length = max id + 1,
    /// capped at [`MAX_WFC_TILES`]: a forged grid holding
    /// `usize::MAX` overflowed `m + 1` and panicked).
    pub fn histogram(&self) -> Vec<usize> {
        let max = self
            .grid
            .iter()
            .max()
            .map_or(0, |&m| m.saturating_add(1).min(MAX_WFC_TILES));
        let mut hist = vec![0usize; max];
        for &t in &self.grid {
            if let Some(c) = hist.get_mut(t) {
                *c += 1;
            }
        }
        hist
    }
}

/// Arc-consistency propagation. `possible[cell]` is a bitset
/// over tiles (Vec<bool> for clarity; sizes are capped).
/// Returns false on contradiction.
fn wfc_propagate(
    tiles: &WfcTiles,
    w: usize,
    h: usize,
    possible: &mut [Vec<bool>],
    seeds: &[usize],
) -> bool {
    let t = tiles.weights.len();
    let mut queue: Vec<usize> = seeds.to_vec();
    let mut in_queue = vec![false; w * h];
    for &s in seeds {
        if let Some(f) = in_queue.get_mut(s) {
            *f = true;
        }
    }
    while let Some(cell) = queue.pop() {
        if let Some(f) = in_queue.get_mut(cell) {
            *f = false;
        }
        let (cx, cy) = (cell % w, cell / w);
        // For each neighbour, keep only tiles that have at
        // least one supporting tile in `cell`.
        let neighbours: [(bool, usize, usize); 4] = [
            (cx + 1 < w, cx + 1, cy),         // right: rel = right[a][b]
            (cx > 0, cx.wrapping_sub(1), cy), // left: rel = right[b][a]
            (cy + 1 < h, cx, cy + 1),         // down: rel = down[a][b]
            (cy > 0, cx, cy.wrapping_sub(1)), // up: rel = down[b][a]
        ];
        for (dir, (inside, nx, ny)) in neighbours.iter().enumerate() {
            if !inside {
                continue;
            }
            let ncell = ny * w + nx;
            let mut changed = false;
            for b in 0..t {
                if !possible[ncell][b] {
                    continue;
                }
                let supported = (0..t).any(|a| {
                    possible[cell][a]
                        && match dir {
                            0 => tiles.right[a][b],
                            1 => tiles.right[b][a],
                            2 => tiles.down[a][b],
                            _ => tiles.down[b][a],
                        }
                });
                if !supported {
                    possible[ncell][b] = false;
                    changed = true;
                }
            }
            if possible[ncell].iter().all(|&p| !p) {
                return false;
            }
            if changed && !in_queue[ncell] {
                in_queue[ncell] = true;
                queue.push(ncell);
            }
        }
    }
    true
}

struct WfcFrame {
    possible: Vec<Vec<bool>>,
    cell: usize,
    /// Candidate tiles for `cell`, in try order.
    candidates: Vec<usize>,
    next: usize,
}

/// Solve a `width` x `height` WFC grid. Deterministic for a
/// given `seed`. Returns `None` when the rules are invalid,
/// the grid is over cap, the rule set is unsatisfiable, or
/// the node budget ([`MAX_WFC_NODES`], further limited by
/// `node_budget` when smaller) is exhausted.
pub fn wfc_solve(
    tiles: &WfcTiles,
    width: u32,
    height: u32,
    seed: u64,
    node_budget: usize,
) -> Option<WfcResult> {
    let t = tiles.valid()?;
    let (w, h, n) = valid_dims(width, height, MAX_WFC_CELLS)?;
    if !work_ok(&[n, t, t]) {
        return None;
    }
    let budget = node_budget.min(MAX_WFC_NODES);
    if budget == 0 {
        return None;
    }
    // Snapshot budget (proof round 7): every decision
    // pushes a full clone of the possibility grid and
    // frames stay retained until backtracking pops them,
    // so depth (up to the cell count) x grid size was
    // gigabytes inside every cap — even on a greedy
    // no-backtrack solve. Refuse past a retained-bytes
    // cap, and charge clone copying against the work
    // budget, instead of OOMing/hanging.
    const MAX_WFC_SNAPSHOT_BYTES: usize = 268_435_456;
    let frame_bytes = n.saturating_mul(t + 24);
    let mut clone_work: usize = 0;
    let mut rng = Rng::new(seed);
    // Zero-weight tiles start excluded.
    let initial: Vec<bool> = tiles.weights.iter().map(|&x| x > 0.0).collect();
    let mut possible: Vec<Vec<bool>> = vec![initial; n];
    let all: Vec<usize> = (0..n).collect();
    if !wfc_propagate(tiles, w, h, &mut possible, &all) {
        return None;
    }
    let mut nodes = 0usize;
    let mut backtracks = 0usize;
    let mut stack: Vec<WfcFrame> = Vec::new();
    loop {
        // Pick the undecided cell with lowest weighted entropy
        // (ties: lowest index, jittered deterministically).
        let mut best: Option<(usize, f64)> = None;
        for cell in 0..n {
            let opts: Vec<usize> = (0..t).filter(|&i| possible[cell][i]).collect();
            if opts.len() <= 1 {
                continue;
            }
            let total: f64 = opts.iter().map(|&i| tiles.weights[i]).sum();
            if total <= 0.0 {
                continue;
            }
            let entropy: f64 = opts
                .iter()
                .map(|&i| {
                    let p = tiles.weights[i] / total;
                    -p * p.ln()
                })
                .sum();
            let jittered = entropy + rng.unit() * 1e-6;
            if best.map_or(true, |(_, e)| jittered < e) {
                best = Some((cell, jittered));
            }
        }
        let cell = match best {
            None => {
                // Every cell decided: read out the grid.
                let mut grid = Vec::with_capacity(n);
                for cell in 0..n {
                    let chosen = (0..t).find(|&i| possible[cell][i])?;
                    grid.push(chosen);
                }
                return Some(WfcResult {
                    width,
                    height,
                    grid,
                    nodes,
                    backtracks,
                });
            }
            Some((c, _)) => c,
        };
        // Candidate order: weighted sampling without
        // replacement (Efraimidis-Spirakis keys).
        let mut cand: Vec<(f64, usize)> = (0..t)
            .filter(|&i| possible[cell][i])
            .map(|i| {
                let u = rng.unit().max(1e-12);
                (u.powf(1.0 / tiles.weights[i].max(1e-12)), i)
            })
            .collect();
        cand.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(Ordering::Equal));
        let candidates: Vec<usize> = cand.into_iter().map(|(_, i)| i).collect();
        if (stack.len() + 1).saturating_mul(frame_bytes) > MAX_WFC_SNAPSHOT_BYTES {
            return None;
        }
        clone_work = clone_work.saturating_add(frame_bytes);
        if clone_work > MAX_LEAP21_WORK {
            return None;
        }
        stack.push(WfcFrame {
            possible: possible.clone(),
            cell,
            candidates,
            next: 0,
        });
        // Try candidates, backtracking on contradiction.
        loop {
            let frame = stack.last_mut()?;
            if frame.next >= frame.candidates.len() {
                stack.pop();
                backtracks += 1;
                if stack.is_empty() {
                    return None; // unsatisfiable
                }
                continue;
            }
            let choice = frame.candidates[frame.next];
            frame.next += 1;
            nodes += 1;
            if nodes > budget {
                return None;
            }
            clone_work = clone_work.saturating_add(frame_bytes);
            if clone_work > MAX_LEAP21_WORK {
                return None;
            }
            possible = frame.possible.clone();
            for i in 0..t {
                possible[frame.cell][i] = i == choice;
            }
            let seed_cell = frame.cell;
            if wfc_propagate(tiles, w, h, &mut possible, &[seed_cell]) {
                break;
            }
            // Contradiction: loop tries the next candidate.
        }
    }
}

/// Render a WFC grid by mapping each tile id to a colour
/// (ids beyond the palette wrap). Each cell becomes a
/// `cell_px` square.
pub fn wfc_render(result: &WfcResult, palette: &[u32], cell_px: u32) -> Option<Canvas> {
    if palette.is_empty() || cell_px == 0 || cell_px > 256 {
        return None;
    }
    let (gw, gh) = (result.width as usize, result.height as usize);
    if gw.checked_mul(gh).map_or(true, |n| n != result.grid.len()) {
        return None;
    }
    let w = gw.checked_mul(cell_px as usize)?;
    let h = gh.checked_mul(cell_px as usize)?;
    if w.checked_mul(h).map_or(true, |n| n > MAX_LEAP21_PIXELS) {
        return None;
    }
    let mut pixels = vec![0u32; w * h];
    for gy in 0..gh {
        for gx in 0..gw {
            let tile = result.grid[gy * gw + gx];
            let color = palette[tile % palette.len()];
            for dy in 0..cell_px as usize {
                for dx in 0..cell_px as usize {
                    pixels[(gy * cell_px as usize + dy) * w + gx * cell_px as usize + dx] = color;
                }
            }
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Render a WFC grid by stamping square tile images: `tiles`
/// are `tile_px` x `tile_px` canvases indexed by tile id.
pub fn wfc_render_tiles(result: &WfcResult, tiles: &[Canvas], tile_px: u32) -> Option<Canvas> {
    if tiles.is_empty() || tile_px == 0 || tile_px > 512 {
        return None;
    }
    for tile in tiles {
        let (tw, th) = valid_canvas(tile)?;
        if tw != tile_px as usize || th != tile_px as usize {
            return None;
        }
    }
    let (gw, gh) = (result.width as usize, result.height as usize);
    if gw.checked_mul(gh).map_or(true, |n| n != result.grid.len()) {
        return None;
    }
    if result.grid.iter().any(|&t| t >= tiles.len()) {
        return None;
    }
    let tp = tile_px as usize;
    let w = gw.checked_mul(tp)?;
    let h = gh.checked_mul(tp)?;
    if w.checked_mul(h).map_or(true, |n| n > MAX_LEAP21_PIXELS) {
        return None;
    }
    let mut pixels = vec![0u32; w * h];
    for gy in 0..gh {
        for gx in 0..gw {
            let tile = &tiles[result.grid[gy * gw + gx]];
            for dy in 0..tp {
                let src = dy * tp;
                let dst = (gy * tp + dy) * w + gx * tp;
                pixels[dst..dst + tp].copy_from_slice(&tile.pixels[src..src + tp]);
            }
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

// =====================================================================
// 3. Terrain: pit filling, drainage, erosion, shading
// =====================================================================

/// A validated height field, row-major, finite heights.
#[derive(Clone, Debug, PartialEq)]
pub struct HeightField {
    pub width: u32,
    pub height: u32,
    pub heights: Vec<f64>,
}

impl HeightField {
    pub fn new(width: u32, height: u32, heights: Vec<f64>) -> Option<HeightField> {
        let (_, _, n) = valid_dims(width, height, MAX_TERRAIN_CELLS)?;
        if heights.len() != n || heights.iter().any(|v| !v.is_finite()) {
            return None;
        }
        Some(HeightField {
            width,
            height,
            heights,
        })
    }

    /// Heights from canvas luma, scaled to [0, `scale`].
    pub fn from_canvas(canvas: &Canvas, scale: f64) -> Option<HeightField> {
        let (w, h) = valid_canvas(canvas)?;
        if !scale.is_finite() || scale <= 0.0 {
            return None;
        }
        let heights: Vec<f64> = canvas
            .pixels
            .iter()
            .map(|&p| luma(p) / 255.0 * scale)
            .collect();
        HeightField::new(w as u32, h as u32, heights)
    }

    fn dims(&self) -> Option<(usize, usize, usize)> {
        let (w, h, n) = valid_dims(self.width, self.height, MAX_TERRAIN_CELLS)?;
        if self.heights.len() != n || self.heights.iter().any(|v| !v.is_finite()) {
            return None;
        }
        Some((w, h, n))
    }

    /// (min, max, mean) height.
    pub fn range(&self) -> Option<(f64, f64, f64)> {
        self.dims()?;
        let mut lo = f64::INFINITY;
        let mut hi = f64::NEG_INFINITY;
        for &v in &self.heights {
            lo = lo.min(v);
            hi = hi.max(v);
        }
        // Scale-aware incremental mean (proof16): the
        // unscaled update overflowed on opposing extremes
        // [1e308, -1e308] (v - mean = -inf).
        let scale = lo.abs().max(hi.abs());
        let mean = if scale == 0.0 {
            0.0
        } else {
            let mut scaled = 0.0;
            for (i, &v) in self.heights.iter().enumerate() {
                scaled += (v / scale - scaled) / (i + 1) as f64;
            }
            scaled * scale
        };
        mean.is_finite().then_some((lo, hi, mean))
    }

    /// Bilinear sample at fractional grid coordinates, clamped
    /// to the border. `None` for non-finite coordinates.
    pub fn sample(&self, x: f64, y: f64) -> Option<f64> {
        let (w, h, _) = self.dims()?;
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        let cx = x.clamp(0.0, (w - 1) as f64);
        let cy = y.clamp(0.0, (h - 1) as f64);
        let x0 = cx.floor() as usize;
        let y0 = cy.floor() as usize;
        let x1 = (x0 + 1).min(w - 1);
        let y1 = (y0 + 1).min(h - 1);
        let (fx, fy) = (cx - x0 as f64, cy - y0 as f64);
        let v = |xx: usize, yy: usize| self.heights[yy * w + xx];
        Some(
            v(x0, y0) * (1.0 - fx) * (1.0 - fy)
                + v(x1, y0) * fx * (1.0 - fy)
                + v(x0, y1) * (1.0 - fx) * fy
                + v(x1, y1) * fx * fy,
        )
    }
}

/// Relief / slope summary of a height field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TerrainStats {
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    /// Root-mean-square height about the mean.
    pub rms: f64,
    /// Mean slope magnitude (rise per cell).
    pub mean_slope: f64,
    pub max_slope: f64,
    /// Fraction of cells that are local minima (pits).
    pub pit_fraction: f64,
}

pub fn terrain_stats(field: &HeightField) -> Option<TerrainStats> {
    let (w, h, n) = field.dims()?;
    let (lo, hi, mean) = field.range()?;
    // Scaled RMS: squared deviations of extreme heights
    // overflow f64 even when the RMS itself is finite.
    let scale = field
        .heights
        .iter()
        .map(|&v| (v - mean).abs())
        .fold(0.0f64, f64::max);
    let rms = if scale == 0.0 {
        0.0
    } else {
        scale
            * (field
                .heights
                .iter()
                .map(|&v| ((v - mean) / scale).powi(2))
                .sum::<f64>()
                / n as f64)
                .sqrt()
    };
    let mut slope_sum = 0.0;
    let mut slope_max = 0.0f64;
    let mut pits = 0usize;
    for y in 0..h {
        for x in 0..w {
            let (gx, gy) = gradient(field, w, h, x, y);
            let s = (gx * gx + gy * gy).sqrt();
            slope_sum += s;
            slope_max = slope_max.max(s);
            let c = field.heights[y * w + x];
            let mut is_pit = true;
            for (nx, ny) in neighbours8(w, h, x, y) {
                if field.heights[ny * w + nx] < c {
                    is_pit = false;
                    break;
                }
            }
            if is_pit && w > 1 && h > 1 {
                pits += 1;
            }
        }
    }
    let stats = TerrainStats {
        min: lo,
        max: hi,
        mean,
        rms,
        mean_slope: slope_sum / n as f64,
        max_slope: slope_max,
        pit_fraction: pits as f64 / n as f64,
    };
    // Extreme opposing heights make slope differences
    // overflow: refuse rather than report inf statistics.
    if [stats.mean, stats.rms, stats.mean_slope, stats.max_slope]
        .iter()
        .any(|v| !v.is_finite())
    {
        return None;
    }
    Some(stats)
}

fn neighbours8(w: usize, h: usize, x: usize, y: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(8);
    for dy in -1i64..=1 {
        for dx in -1i64..=1 {
            if dx == 0 && dy == 0 {
                continue;
            }
            let nx = x as i64 + dx;
            let ny = y as i64 + dy;
            if nx >= 0 && ny >= 0 && (nx as usize) < w && (ny as usize) < h {
                out.push((nx as usize, ny as usize));
            }
        }
    }
    out
}

/// Central-difference gradient (per cell), one-sided at edges.
fn gradient(field: &HeightField, w: usize, h: usize, x: usize, y: usize) -> (f64, f64) {
    let at = |xx: usize, yy: usize| field.heights[yy * w + xx];
    let gx = if w == 1 {
        0.0
    } else if x == 0 {
        at(1, y) - at(0, y)
    } else if x + 1 == w {
        at(x, y) - at(x - 1, y)
    } else {
        (at(x + 1, y) - at(x - 1, y)) * 0.5
    };
    let gy = if h == 1 {
        0.0
    } else if y == 0 {
        at(x, 1) - at(x, 0)
    } else if y + 1 == h {
        at(x, y) - at(x, y - 1)
    } else {
        (at(x, y + 1) - at(x, y - 1)) * 0.5
    };
    (gx, gy)
}

/// Priority-flood pit filling (Barnes): raise every cell to
/// the lowest spill elevation on a path to the border, so the
/// result drains everywhere. Filled heights are >= original.
pub fn fill_pits(field: &HeightField) -> Option<HeightField> {
    let (w, h, n) = field.dims()?;
    // Min-heap via reversed ordering on (height, index).
    #[derive(PartialEq)]
    struct Entry(f64, usize);
    impl Eq for Entry {}
    impl PartialOrd for Entry {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Entry {
        fn cmp(&self, other: &Self) -> Ordering {
            other
                .0
                .partial_cmp(&self.0)
                .unwrap_or(Ordering::Equal)
                .then(other.1.cmp(&self.1))
        }
    }
    let mut filled = vec![f64::INFINITY; n];
    let mut heap = BinaryHeap::new();
    let push = |heap: &mut BinaryHeap<Entry>, filled: &mut [f64], idx: usize, v: f64| {
        if v < filled[idx] {
            filled[idx] = v;
            heap.push(Entry(v, idx));
        }
    };
    for x in 0..w {
        push(&mut heap, &mut filled, x, field.heights[x]);
        push(
            &mut heap,
            &mut filled,
            (h - 1) * w + x,
            field.heights[(h - 1) * w + x],
        );
    }
    for y in 0..h {
        push(&mut heap, &mut filled, y * w, field.heights[y * w]);
        push(
            &mut heap,
            &mut filled,
            y * w + w - 1,
            field.heights[y * w + w - 1],
        );
    }
    while let Some(Entry(level, idx)) = heap.pop() {
        if level > filled[idx] {
            continue;
        }
        let (x, y) = (idx % w, idx / w);
        for (nx, ny) in neighbours8(w, h, x, y) {
            let nidx = ny * w + nx;
            let spill = level.max(field.heights[nidx]);
            push(&mut heap, &mut filled, nidx, spill);
        }
    }
    HeightField::new(field.width, field.height, filled)
}

/// D8 flow accumulation: each cell drains to its steepest
/// -descent neighbour (diagonals weighted by 1/sqrt(2));
/// returns upstream cell counts including the cell itself.
/// Run on a pit-filled field for a fully connected network.
pub fn flow_accumulation(field: &HeightField) -> Option<Vec<f64>> {
    let (w, h, n) = field.dims()?;
    // Process cells in descending height order so upstream
    // contributions are final before they flow onward.
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| {
        field.heights[b]
            .partial_cmp(&field.heights[a])
            .unwrap_or(Ordering::Equal)
            .then(a.cmp(&b))
    });
    let mut accum = vec![1.0f64; n];
    for &idx in &order {
        let (x, y) = (idx % w, idx / w);
        let c = field.heights[idx];
        let mut best: Option<(f64, usize)> = None;
        for (nx, ny) in neighbours8(w, h, x, y) {
            let drop = c - field.heights[ny * w + nx];
            if drop <= 0.0 {
                continue;
            }
            let dist = if nx != x && ny != y {
                std::f64::consts::SQRT_2
            } else {
                1.0
            };
            let slope = drop / dist;
            if best.map_or(true, |(s, _)| slope > s) {
                best = Some((slope, ny * w + nx));
            }
        }
        if let Some((_, target)) = best {
            accum[target] += accum[idx];
        }
    }
    Some(accum)
}

/// Thermal (talus) erosion: material slides downhill wherever
/// the height difference to a neighbour exceeds `talus`
/// (rise per cell), `rate` in (0, 1] of the excess moving per
/// pass. Total material is conserved (border cells only
/// exchange with in-grid neighbours).
pub fn thermal_erosion(
    field: &HeightField,
    talus: f64,
    rate: f64,
    passes: u32,
) -> Option<HeightField> {
    let (w, h, n) = field.dims()?;
    if !talus.is_finite() || talus < 0.0 || !rate.is_finite() || rate <= 0.0 || rate > 1.0 {
        return None;
    }
    if passes > MAX_THERMAL_PASSES || !work_ok(&[n, passes.max(1) as usize, 8]) {
        return None;
    }
    let mut heights = field.heights.clone();
    for _ in 0..passes {
        let mut delta = vec![0.0f64; n];
        for y in 0..h {
            for x in 0..w {
                let idx = y * w + x;
                // Steepest downhill neighbour only (classic
                // talus relaxation), excess above talus moves.
                let mut steepest: Option<(f64, usize)> = None;
                for (nx, ny) in neighbours8(w, h, x, y) {
                    let dist = if nx != x && ny != y {
                        std::f64::consts::SQRT_2
                    } else {
                        1.0
                    };
                    let diff = (heights[idx] - heights[ny * w + nx]) / dist;
                    if steepest.map_or(true, |(d, _)| diff > d) {
                        steepest = Some((diff, ny * w + nx));
                    }
                }
                if let Some((diff, target)) = steepest {
                    if diff > talus {
                        let move_amt = (diff - talus) * 0.5 * rate;
                        delta[idx] -= move_amt;
                        delta[target] += move_amt;
                    }
                }
            }
        }
        for i in 0..n {
            heights[i] += delta[i];
        }
    }
    HeightField::new(field.width, field.height, heights)
}

/// Parameters for droplet hydraulic erosion.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HydraulicSpec {
    pub droplets: u32,
    /// Steps each droplet may live.
    pub lifetime: u32,
    /// Direction inertia in [0, 1): 0 = follow gradient.
    pub inertia: f64,
    /// Sediment capacity factor.
    pub capacity: f64,
    /// Erosion rate in (0, 1].
    pub erode_rate: f64,
    /// Deposition rate in (0, 1].
    pub deposit_rate: f64,
    /// Water evaporation per step in [0, 1).
    pub evaporate: f64,
    /// Gravity scaling for droplet speed.
    pub gravity: f64,
}

impl Default for HydraulicSpec {
    fn default() -> Self {
        HydraulicSpec {
            droplets: 20_000,
            lifetime: 30,
            inertia: 0.3,
            capacity: 4.0,
            erode_rate: 0.3,
            deposit_rate: 0.3,
            evaporate: 0.01,
            gravity: 4.0,
        }
    }
}

impl HydraulicSpec {
    fn valid(&self) -> bool {
        self.droplets <= MAX_EROSION_DROPLETS
            && self.lifetime >= 1
            && self.lifetime <= 1024
            && self.inertia.is_finite()
            && (0.0..1.0).contains(&self.inertia)
            && self.capacity.is_finite()
            && self.capacity > 0.0
            && self.capacity <= 1e6
            && self.erode_rate.is_finite()
            && self.erode_rate > 0.0
            && self.erode_rate <= 1.0
            && self.deposit_rate.is_finite()
            && self.deposit_rate > 0.0
            && self.deposit_rate <= 1.0
            && self.evaporate.is_finite()
            && (0.0..1.0).contains(&self.evaporate)
            && self.gravity.is_finite()
            && self.gravity > 0.0
            && self.gravity <= 1e4
    }
}

/// Droplet hydraulic erosion (Beyer / Mei et al. style):
/// seeded droplets flow downhill carrying sediment, eroding
/// where under capacity and depositing where over it or
/// flowing uphill. Deterministic for a given `seed`.
/// Returns the eroded field and total sediment moved.
pub fn hydraulic_erosion(
    field: &HeightField,
    spec: &HydraulicSpec,
    seed: u64,
) -> Option<(HeightField, f64)> {
    let (w, h, _) = field.dims()?;
    if !spec.valid() || !work_ok(&[spec.droplets.max(1) as usize, spec.lifetime as usize, 16]) {
        return None;
    }
    let mut heights = field.heights.clone();
    let mut rng = Rng::new(seed);
    let mut moved = 0.0f64;
    // Bilinear height+gradient on the working field.
    let sample_grad = |heights: &[f64], x: f64, y: f64| -> (f64, f64, f64) {
        let x0 = x.floor().clamp(0.0, (w - 1) as f64) as usize;
        let y0 = y.floor().clamp(0.0, (h - 1) as f64) as usize;
        let x1 = (x0 + 1).min(w - 1);
        let y1 = (y0 + 1).min(h - 1);
        let fx = (x - x0 as f64).clamp(0.0, 1.0);
        let fy = (y - y0 as f64).clamp(0.0, 1.0);
        let h00 = heights[y0 * w + x0];
        let h10 = heights[y0 * w + x1];
        let h01 = heights[y1 * w + x0];
        let h11 = heights[y1 * w + x1];
        let gx = (h10 - h00) * (1.0 - fy) + (h11 - h01) * fy;
        let gy = (h01 - h00) * (1.0 - fx) + (h11 - h10) * fx;
        let height = h00 * (1.0 - fx) * (1.0 - fy)
            + h10 * fx * (1.0 - fy)
            + h01 * (1.0 - fx) * fy
            + h11 * fx * fy;
        (height, gx, gy)
    };
    for _ in 0..spec.droplets {
        let mut x = rng.unit() * (w - 1) as f64;
        let mut y = rng.unit() * (h - 1) as f64;
        let (mut dir_x, mut dir_y) = (0.0f64, 0.0f64);
        let mut speed = 1.0f64;
        let mut water = 1.0f64;
        let mut sediment = 0.0f64;
        for _step in 0..spec.lifetime {
            let (old_h, gx, gy) = sample_grad(&heights, x, y);
            dir_x = dir_x * spec.inertia - gx * (1.0 - spec.inertia);
            dir_y = dir_y * spec.inertia - gy * (1.0 - spec.inertia);
            let len = (dir_x * dir_x + dir_y * dir_y).sqrt();
            if len < 1e-12 {
                break;
            }
            dir_x /= len;
            dir_y /= len;
            let (prev_x, prev_y) = (x, y);
            x += dir_x;
            y += dir_y;
            if x < 0.0 || y < 0.0 || x > (w - 1) as f64 || y > (h - 1) as f64 {
                break;
            }
            let (new_h, _, _) = sample_grad(&heights, x, y);
            let dh = new_h - old_h;
            let capacity = (-dh * speed * water * spec.capacity).max(0.01);
            // Deposit / erode at the four cells around the
            // droplet's previous position (the classic form),
            // so sediment is never dumped uphill onto a peak
            // the droplet merely climbed.
            let cx = prev_x.floor().clamp(0.0, (w - 1) as f64) as usize;
            let cy = prev_y.floor().clamp(0.0, (h - 1) as f64) as usize;
            let cx1 = (cx + 1).min(w - 1);
            let cy1 = (cy + 1).min(h - 1);
            let fx = (prev_x - cx as f64).clamp(0.0, 1.0);
            let fy = (prev_y - cy as f64).clamp(0.0, 1.0);
            let corners = [
                (cx, cy, (1.0 - fx) * (1.0 - fy)),
                (cx1, cy, fx * (1.0 - fy)),
                (cx, cy1, (1.0 - fx) * fy),
                (cx1, cy1, fx * fy),
            ];
            if sediment > capacity || dh > 0.0 {
                let amount = if dh > 0.0 {
                    dh.min(sediment)
                } else {
                    (sediment - capacity) * spec.deposit_rate
                };
                sediment -= amount;
                moved += amount.abs();
                for (px, py, weight) in corners {
                    heights[py * w + px] += amount * weight;
                }
            } else {
                let amount = ((capacity - sediment) * spec.erode_rate).min(-dh);
                if amount > 0.0 {
                    sediment += amount;
                    moved += amount;
                    for (px, py, weight) in corners {
                        heights[py * w + px] -= amount * weight;
                    }
                }
            }
            speed = (speed * speed + (-dh) * spec.gravity).max(0.0).sqrt();
            water *= 1.0 - spec.evaporate;
            if water < 1e-6 {
                break;
            }
        }
    }
    Some((HeightField::new(field.width, field.height, heights)?, moved))
}

/// Hillshade in [0, 1]: Lambertian shading of the height
/// field under a sun at `azimuth_deg` / `altitude_deg`,
/// with vertical exaggeration `z_scale`.
pub fn hillshade(
    field: &HeightField,
    azimuth_deg: f64,
    altitude_deg: f64,
    z_scale: f64,
) -> Option<Vec<f64>> {
    let (w, h, n) = field.dims()?;
    if !azimuth_deg.is_finite()
        || !altitude_deg.is_finite()
        || !(0.0..=90.0).contains(&altitude_deg)
        || !z_scale.is_finite()
        || z_scale < 0.0
    {
        return None;
    }
    let az = azimuth_deg.to_radians();
    let alt = altitude_deg.to_radians();
    // Sun direction (x east, y south in image space, z up).
    let sun = [alt.cos() * az.sin(), -alt.cos() * az.cos(), alt.sin()];
    let mut out = vec![0.0f64; n];
    for y in 0..h {
        for x in 0..w {
            let (gx, gy) = gradient(field, w, h, x, y);
            let normal = vnorm([-gx * z_scale, -gy * z_scale, 1.0]).unwrap_or([0.0, 0.0, 1.0]);
            out[y * w + x] = clamp01(vdot(normal, sun));
        }
    }
    Some(out)
}

/// Hypsometric tint render: colour ramp by normalised height
/// (deep water -> shore -> lowland -> forest -> rock -> snow)
/// modulated by hillshade. `sea_level` is in normalised
/// [0, 1] height units.
pub fn render_terrain(field: &HeightField, sea_level: f64) -> Option<Canvas> {
    let (w, h, n) = field.dims()?;
    if !sea_level.is_finite() || !(0.0..=1.0).contains(&sea_level) {
        return None;
    }
    let (lo, hi, _) = field.range()?;
    let shade = hillshade(field, 315.0, 45.0, 1.0)?;
    // (position, rgb) stops in normalised height.
    let stops: [(f64, [f64; 3]); 7] = [
        (0.0, [0.05, 0.15, 0.45]),
        (0.45, [0.15, 0.4, 0.75]),
        (0.5, [0.9, 0.85, 0.6]),
        (0.58, [0.35, 0.65, 0.3]),
        (0.72, [0.15, 0.45, 0.2]),
        (0.88, [0.55, 0.45, 0.38]),
        (1.0, [0.97, 0.97, 0.98]),
    ];
    // Normalise in scaled units: hi - lo overflowed to
    // inf for opposing extremes, making t_raw NaN and
    // rendering mid heights as snow (proof16).
    let scale = lo.abs().max(hi.abs()).max(1e-12);
    let (lo_s, span_s) = (lo / scale, (hi / scale - lo / scale).max(1e-12));
    let mut pixels = vec![0u32; n];
    for i in 0..n {
        // Remap so sea_level lands on the shore stop (0.5).
        let t_raw = (field.heights[i] / scale - lo_s) / span_s;
        let t = if t_raw < sea_level {
            if sea_level > 0.0 {
                t_raw / sea_level * 0.5
            } else {
                0.5
            }
        } else if sea_level < 1.0 {
            0.5 + (t_raw - sea_level) / (1.0 - sea_level) * 0.5
        } else {
            0.5
        };
        let mut rgb = stops[stops.len() - 1].1;
        for pair in stops.windows(2) {
            let (t0, c0) = pair[0];
            let (t1, c1) = pair[1];
            if t >= t0 && t <= t1 {
                let f = if t1 > t0 { (t - t0) / (t1 - t0) } else { 0.0 };
                rgb = [
                    c0[0] + (c1[0] - c0[0]) * f,
                    c0[1] + (c1[1] - c0[1]) * f,
                    c0[2] + (c1[2] - c0[2]) * f,
                ];
                break;
            }
        }
        let light = 0.35 + 0.65 * shade[i];
        pixels[i] = pack_rgb(rgb[0] * light, rgb[1] * light, rgb[2] * light);
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Render flow accumulation as a river map: log-scaled
/// accumulation over a dim hillshade. `threshold` is the
/// minimum accumulation drawn as water.
pub fn render_rivers(field: &HeightField, threshold: f64) -> Option<Canvas> {
    let (w, h, n) = field.dims()?;
    if !threshold.is_finite() || threshold < 1.0 {
        return None;
    }
    let filled = fill_pits(field)?;
    let accum = flow_accumulation(&filled)?;
    let shade = hillshade(field, 315.0, 45.0, 1.0)?;
    let max_log = accum
        .iter()
        .map(|&a| a.ln())
        .fold(0.0f64, f64::max)
        .max(1e-9);
    let mut pixels = vec![0u32; n];
    for i in 0..n {
        let base = 0.25 + 0.55 * shade[i];
        if accum[i] >= threshold {
            let f = (accum[i].ln() / max_log).clamp(0.0, 1.0);
            pixels[i] = pack_rgb(0.1, 0.3 + 0.3 * f, 0.75);
        } else {
            pixels[i] = pack_rgb(base * 0.9, base, base * 0.85);
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

// =====================================================================
// 4. Verlet cloth and ballistic particles
// =====================================================================

/// Cloth simulation parameters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClothSpec {
    pub steps: u32,
    /// Time step in seconds, (0, 0.1].
    pub dt: f64,
    pub gravity: [f64; 3],
    /// Constant wind acceleration.
    pub wind: [f64; 3],
    /// Velocity retention per step in [0, 1].
    pub damping: f64,
    /// Constraint relaxation iterations per step.
    pub iterations: u32,
    /// Rest length between adjacent particles.
    pub spacing: f64,
    /// Optional collision sphere (centre, radius); particles
    /// are pushed out of it.
    pub sphere: Option<([f64; 3], f64)>,
}

impl Default for ClothSpec {
    fn default() -> Self {
        ClothSpec {
            steps: 120,
            dt: 1.0 / 60.0,
            gravity: [0.0, -9.8, 0.0],
            wind: [0.0, 0.0, 2.0],
            damping: 0.99,
            iterations: 3,
            spacing: 0.1,
            sphere: None,
        }
    }
}

impl ClothSpec {
    fn valid(&self) -> bool {
        self.steps <= MAX_PHYSICS_STEPS
            && self.dt.is_finite()
            && self.dt > 0.0
            && self.dt <= 0.1
            && self.gravity.iter().all(|v| v.is_finite() && v.abs() <= 1e6)
            && self.wind.iter().all(|v| v.is_finite() && v.abs() <= 1e6)
            && self.damping.is_finite()
            && (0.0..=1.0).contains(&self.damping)
            && self.iterations >= 1
            && self.iterations <= MAX_CLOTH_ITERATIONS
            && self.spacing.is_finite()
            && self.spacing > 0.0
            && self.spacing <= 1e4
            && self.sphere.map_or(true, |(c, r)| {
                finite3(c) && r.is_finite() && r > 0.0 && r <= 1e6
            })
    }
}

/// A simulated cloth grid.
#[derive(Clone, Debug, PartialEq)]
pub struct ClothResult {
    pub width: u32,
    pub height: u32,
    /// Final particle positions, row-major.
    pub positions: Vec<[f64; 3]>,
    pub pinned: Vec<bool>,
    /// Mean structural-constraint strain |len/rest - 1|.
    pub mean_strain: f64,
    /// Largest structural-constraint strain.
    pub max_strain: f64,
    /// Mean particle speed (units/second) at the end.
    pub mean_speed: f64,
}

impl ClothResult {
    fn dims(&self) -> Option<(usize, usize, usize)> {
        let (w, h, n) = valid_dims(self.width, self.height, MAX_CLOTH_PARTICLES)?;
        if self.positions.len() != n
            || self.pinned.len() != n
            || self.positions.iter().any(|p| !finite3(*p))
        {
            return None;
        }
        Some((w, h, n))
    }
}

/// Simulate a cloth grid hanging in the XY plane (top row at
/// y = 0, extending downward), pinned where `pinned` is true.
/// Structural and shear constraints are relaxed each step;
/// an optional sphere collides. Deterministic.
pub fn simulate_cloth(
    width: u32,
    height: u32,
    pinned: &[bool],
    spec: &ClothSpec,
) -> Option<ClothResult> {
    let (w, h, n) = valid_dims(width, height, MAX_CLOTH_PARTICLES)?;
    if pinned.len() != n || !spec.valid() {
        return None;
    }
    if !work_ok(&[n, spec.steps.max(1) as usize, spec.iterations as usize, 8]) {
        return None;
    }
    let s = spec.spacing;
    let mut pos: Vec<[f64; 3]> = (0..n)
        .map(|i| [(i % w) as f64 * s, -((i / w) as f64) * s, 0.0])
        .collect();
    let mut prev = pos.clone();
    // Constraints: (a, b, rest length).
    let mut constraints: Vec<(usize, usize, f64)> = Vec::new();
    let diag = s * std::f64::consts::SQRT_2;
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if x + 1 < w {
                constraints.push((i, i + 1, s));
            }
            if y + 1 < h {
                constraints.push((i, i + w, s));
            }
            if x + 1 < w && y + 1 < h {
                constraints.push((i, i + w + 1, diag));
                constraints.push((i + 1, i + w, diag));
            }
        }
    }
    let accel = vadd(spec.gravity, spec.wind);
    for _step in 0..spec.steps {
        for i in 0..n {
            if pinned[i] {
                prev[i] = pos[i];
                continue;
            }
            let velocity = vscale(vsub(pos[i], prev[i]), spec.damping);
            prev[i] = pos[i];
            pos[i] = vadd(vadd(pos[i], velocity), vscale(accel, spec.dt * spec.dt));
        }
        for _ in 0..spec.iterations {
            for &(a, b, rest) in &constraints {
                let delta = vsub(pos[b], pos[a]);
                let dist = vlen(delta);
                if dist < 1e-12 {
                    continue;
                }
                let diff = (dist - rest) / dist;
                let (wa, wb) = match (pinned[a], pinned[b]) {
                    (true, true) => continue,
                    (true, false) => (0.0, 1.0),
                    (false, true) => (1.0, 0.0),
                    (false, false) => (0.5, 0.5),
                };
                pos[a] = vadd(pos[a], vscale(delta, diff * wa));
                pos[b] = vsub(pos[b], vscale(delta, diff * wb));
            }
            if let Some((centre, radius)) = spec.sphere {
                for i in 0..n {
                    if pinned[i] {
                        continue;
                    }
                    let offset = vsub(pos[i], centre);
                    let dist = vlen(offset);
                    if dist < radius {
                        let dir = if dist < 1e-12 {
                            [0.0, 1.0, 0.0]
                        } else {
                            vscale(offset, 1.0 / dist)
                        };
                        pos[i] = vadd(centre, vscale(dir, radius));
                    }
                }
            }
        }
    }
    // Strain over structural constraints only.
    let mut strain_sum = 0.0;
    let mut strain_max = 0.0f64;
    let mut strain_count = 0usize;
    for &(a, b, rest) in &constraints {
        if (rest - s).abs() > 1e-12 {
            continue;
        }
        let strain = (vlen(vsub(pos[b], pos[a])) / rest - 1.0).abs();
        strain_sum += strain;
        strain_max = strain_max.max(strain);
        strain_count += 1;
    }
    let mean_speed = if spec.steps == 0 || n == 0 {
        0.0
    } else {
        pos.iter()
            .zip(prev.iter())
            .map(|(p, q)| vlen(vsub(*p, *q)) / spec.dt)
            .sum::<f64>()
            / n as f64
    };
    // Extreme-but-finite forces overflowed to inf/NaN
    // positions reported as success (proof round 7).
    if pos.iter().any(|p| !finite3(*p))
        || !strain_sum.is_finite()
        || !strain_max.is_finite()
        || !mean_speed.is_finite()
    {
        return None;
    }
    Some(ClothResult {
        width,
        height,
        positions: pos,
        pinned: pinned.to_vec(),
        mean_strain: if strain_count > 0 {
            strain_sum / strain_count as f64
        } else {
            0.0
        },
        max_strain: strain_max,
        mean_speed,
    })
}

/// Render a cloth result as a shaded sheet (orthographic,
/// looking down -Z at the XY plane) with optional wireframe
/// overlay. The sheet is auto-fitted to the canvas.
pub fn render_cloth(
    cloth: &ClothResult,
    width: u32,
    height: u32,
    base_color: [f64; 3],
    wireframe: bool,
) -> Option<Canvas> {
    let (gw, gh, _) = cloth.dims()?;
    let (w, h, n) = valid_dims(width, height, MAX_LEAP21_PIXELS)?;
    if !finite3(base_color) || base_color.iter().any(|&c| !(0.0..=1.0).contains(&c)) {
        return None;
    }
    if !work_ok(&[gw * gh, 64]) {
        return None;
    }
    let mut lo = [f64::INFINITY; 2];
    let mut hi = [f64::NEG_INFINITY; 2];
    for p in &cloth.positions {
        for i in 0..2 {
            lo[i] = lo[i].min(p[i]);
            hi[i] = hi[i].max(p[i]);
        }
    }
    let span_x = (hi[0] - lo[0]).max(1e-9);
    let span_y = (hi[1] - lo[1]).max(1e-9);
    let scale = ((w as f64 - 8.0) / span_x)
        .min((h as f64 - 8.0) / span_y)
        .max(0.0);
    let project = |p: [f64; 3]| -> (f64, f64) {
        (4.0 + (p[0] - lo[0]) * scale, 4.0 + (hi[1] - p[1]) * scale)
    };
    // Charge cumulative rasterisation (proof round 8):
    // only particle count was charged, but a forged
    // cloth whose particles alternate across the sheet
    // makes every quad's triangles scan a full-canvas
    // bbox (~2e12 iterations). Sum clipped triangle
    // bbox areas (plus wireframe steps) before drawing.
    {
        let projected: Vec<(f64, f64)> = cloth.positions.iter().map(|&p| project(p)).collect();
        let tri_area = |a: (f64, f64), b: (f64, f64), c: (f64, f64)| -> u64 {
            let min_x = a.0.min(b.0).min(c.0).floor().max(0.0);
            let max_x = a.0.max(b.0).max(c.0).ceil().min(w as f64 - 1.0);
            let min_y = a.1.min(b.1).min(c.1).floor().max(0.0);
            let max_y = a.1.max(b.1).max(c.1).ceil().min(h as f64 - 1.0);
            ((max_x - min_x + 1.0).max(0.0) * (max_y - min_y + 1.0).max(0.0)) as u64
        };
        let mut work = 0u64;
        for y in 0..gh.saturating_sub(1) {
            for x in 0..gw.saturating_sub(1) {
                let a = projected[y * gw + x];
                let b = projected[y * gw + x + 1];
                let c = projected[(y + 1) * gw + x];
                let d = projected[(y + 1) * gw + x + 1];
                work = work
                    .saturating_add(tri_area(a, b, d))
                    .saturating_add(tri_area(a, d, c));
                if work > MAX_LEAP21_WORK as u64 {
                    return None;
                }
            }
        }
        if wireframe {
            // Charge actual wireframe steps per grid edge
            // (each clamped to 4096 in the draw loop).
            let steps = |a: (f64, f64), b: (f64, f64)| -> u64 {
                ((b.0 - a.0).abs().max((b.1 - a.1).abs()).ceil() as i64).clamp(1, 4096) as u64
            };
            for y in 0..gh {
                for x in 0..gw {
                    let i = y * gw + x;
                    if x + 1 < gw {
                        work = work.saturating_add(steps(projected[i], projected[i + 1]));
                    }
                    if y + 1 < gh {
                        work = work.saturating_add(steps(projected[i], projected[i + gw]));
                    }
                    if work > MAX_LEAP21_WORK as u64 {
                        return None;
                    }
                }
            }
        }
    }
    let mut pixels = vec![pack_rgb(0.07, 0.08, 0.12); n];
    let light = vnorm([0.4, 0.6, 0.75]).unwrap_or([0.0, 0.0, 1.0]);
    // Filled triangles (two per quad), barycentric fill over
    // the bounding box; quads are small so this stays cheap.
    let draw_tri = |pixels: &mut [u32], a: [f64; 3], b: [f64; 3], c: [f64; 3]| {
        let normal = vnorm(vcross(vsub(b, a), vsub(c, a))).unwrap_or([0.0, 0.0, 1.0]);
        let shade = 0.25 + 0.75 * vdot(normal, light).abs();
        let color = pack_rgb(
            base_color[0] * shade,
            base_color[1] * shade,
            base_color[2] * shade,
        );
        let (ax, ay) = project(a);
        let (bx, by) = project(b);
        let (cx, cy) = project(c);
        let min_x = ax.min(bx).min(cx).floor().max(0.0) as i64;
        let max_x = ax.max(bx).max(cx).ceil().min(w as f64 - 1.0) as i64;
        let min_y = ay.min(by).min(cy).floor().max(0.0) as i64;
        let max_y = ay.max(by).max(cy).ceil().min(h as f64 - 1.0) as i64;
        let denom = (by - cy) * (ax - cx) + (cx - bx) * (ay - cy);
        if denom.abs() < 1e-12 {
            return;
        }
        for py in min_y..=max_y {
            for px in min_x..=max_x {
                let (fx, fy) = (px as f64 + 0.5, py as f64 + 0.5);
                let w0 = ((by - cy) * (fx - cx) + (cx - bx) * (fy - cy)) / denom;
                let w1 = ((cy - ay) * (fx - cx) + (ax - cx) * (fy - cy)) / denom;
                let w2 = 1.0 - w0 - w1;
                if w0 >= -0.01 && w1 >= -0.01 && w2 >= -0.01 {
                    pixels[py as usize * w + px as usize] = color;
                }
            }
        }
    };
    for y in 0..gh.saturating_sub(1) {
        for x in 0..gw.saturating_sub(1) {
            let a = cloth.positions[y * gw + x];
            let b = cloth.positions[y * gw + x + 1];
            let c = cloth.positions[(y + 1) * gw + x];
            let d = cloth.positions[(y + 1) * gw + x + 1];
            draw_tri(&mut pixels, a, b, d);
            draw_tri(&mut pixels, a, d, c);
        }
    }
    if wireframe {
        let ink = pack_rgb(0.05, 0.05, 0.08);
        let line = |pixels: &mut [u32], a: [f64; 3], b: [f64; 3]| {
            let (ax, ay) = project(a);
            let (bx, by) = project(b);
            let steps = ((bx - ax).abs().max((by - ay).abs()).ceil() as i64).clamp(1, 4096);
            for i in 0..=steps {
                let f = i as f64 / steps as f64;
                let px = (ax + (bx - ax) * f).round() as i64;
                let py = (ay + (by - ay) * f).round() as i64;
                if px >= 0 && py >= 0 && (px as usize) < w && (py as usize) < h {
                    pixels[py as usize * w + px as usize] = ink;
                }
            }
        };
        for y in 0..gh {
            for x in 0..gw {
                let i = y * gw + x;
                if x + 1 < gw {
                    line(&mut pixels, cloth.positions[i], cloth.positions[i + 1]);
                }
                if y + 1 < gh {
                    line(&mut pixels, cloth.positions[i], cloth.positions[i + gw]);
                }
            }
        }
    }
    Canvas::from_pixels(width, height, pixels)
}

/// Ballistic particle fountain parameters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FountainSpec {
    pub particles: usize,
    pub steps: u32,
    pub dt: f64,
    pub origin: [f64; 3],
    /// Mean launch velocity.
    pub velocity: [f64; 3],
    /// Random spread added per axis (uniform, +/- spread).
    pub spread: f64,
    pub gravity: f64,
    /// Quadratic drag coefficient (>= 0).
    pub drag: f64,
    /// Floor plane y = floor; bounce restitution in [0, 1].
    pub floor: f64,
    pub restitution: f64,
}

impl Default for FountainSpec {
    fn default() -> Self {
        FountainSpec {
            particles: 2_000,
            steps: 240,
            dt: 1.0 / 60.0,
            origin: [0.0, 0.0, 0.0],
            velocity: [0.0, 6.0, 0.0],
            spread: 1.2,
            gravity: -9.8,
            drag: 0.05,
            floor: 0.0,
            restitution: 0.45,
        }
    }
}

/// Simulated fountain trajectories (sampled every step).
#[derive(Clone, Debug, PartialEq)]
pub struct FountainResult {
    /// `trails[p]` is particle p's positions over time.
    pub trails: Vec<Vec<[f64; 3]>>,
    pub max_height: f64,
    pub mean_final_speed: f64,
    pub bounces: usize,
}

pub fn simulate_fountain(spec: &FountainSpec, seed: u64) -> Option<FountainResult> {
    if spec.particles == 0
        || spec.particles > MAX_FOUNTAIN_PARTICLES
        || spec.steps > MAX_PHYSICS_STEPS
        || !spec.dt.is_finite()
        || spec.dt <= 0.0
        || spec.dt > 0.1
        || spec.origin.iter().any(|v| !v.is_finite() || v.abs() > 1e6)
        || spec
            .velocity
            .iter()
            .any(|v| !v.is_finite() || v.abs() > 1e6)
        || !spec.spread.is_finite()
        || spec.spread < 0.0
        || spec.spread > 1e6
        || !spec.gravity.is_finite()
        || spec.gravity.abs() > 1e6
        || !spec.drag.is_finite()
        || spec.drag < 0.0
        || spec.drag > 1e6
        || !spec.floor.is_finite()
        || spec.floor.abs() > 1e9
        || !spec.restitution.is_finite()
        || !(0.0..=1.0).contains(&spec.restitution)
    {
        return None;
    }
    if !work_ok(&[spec.particles, spec.steps.max(1) as usize, 8]) {
        return None;
    }
    // Trail storage cap: particles * (steps + 1) positions.
    let trail_len = (spec.steps as usize).checked_add(1)?;
    if spec
        .particles
        .checked_mul(trail_len)
        .map_or(true, |v| v > 8_388_608)
    {
        return None;
    }
    let mut rng = Rng::new(seed);
    let mut trails: Vec<Vec<[f64; 3]>> = Vec::with_capacity(spec.particles);
    let mut max_height = f64::NEG_INFINITY;
    let mut final_speed_sum = 0.0;
    let mut bounces = 0usize;
    for _ in 0..spec.particles {
        let mut pos = spec.origin;
        let mut vel = [
            spec.velocity[0] + (rng.unit() * 2.0 - 1.0) * spec.spread,
            spec.velocity[1] + (rng.unit() * 2.0 - 1.0) * spec.spread,
            spec.velocity[2] + (rng.unit() * 2.0 - 1.0) * spec.spread,
        ];
        let mut trail = Vec::with_capacity(trail_len);
        trail.push(pos);
        for _ in 0..spec.steps {
            let speed = vlen(vel);
            let drag_accel = vscale(vel, -spec.drag * speed);
            vel = vadd(
                vel,
                vscale(vadd(drag_accel, [0.0, spec.gravity, 0.0]), spec.dt),
            );
            pos = vadd(pos, vscale(vel, spec.dt));
            if pos[1] < spec.floor {
                pos[1] = spec.floor;
                if vel[1] < 0.0 {
                    vel[1] = -vel[1] * spec.restitution;
                    vel[0] *= 0.8;
                    vel[2] *= 0.8;
                    bounces += 1;
                }
            }
            max_height = max_height.max(pos[1]);
            trail.push(pos);
        }
        final_speed_sum += vlen(vel);
        trails.push(trail);
    }
    let mean_final_speed = final_speed_sum / spec.particles as f64;
    if !max_height.is_finite()
        || !mean_final_speed.is_finite()
        || trails.iter().flatten().any(|p| !finite3(*p))
    {
        return None;
    }
    Some(FountainResult {
        trails,
        max_height,
        mean_final_speed,
        bounces,
    })
}

/// Render fountain trails (XY projection, auto-fitted) with
/// per-particle hue variation and fading along the trail.
pub fn render_fountain(result: &FountainResult, width: u32, height: u32) -> Option<Canvas> {
    let (w, h, n) = valid_dims(width, height, MAX_LEAP21_PIXELS)?;
    if result.trails.is_empty() || result.trails.len() > MAX_FOUNTAIN_PARTICLES {
        return None;
    }
    let mut lo = [f64::INFINITY; 2];
    let mut hi = [f64::NEG_INFINITY; 2];
    let mut points = 0usize;
    for trail in &result.trails {
        points = points.checked_add(trail.len())?;
        if points > 8_388_608 {
            return None;
        }
        for p in trail {
            if !finite3(*p) {
                return None;
            }
            lo[0] = lo[0].min(p[0]);
            lo[1] = lo[1].min(p[1]);
            hi[0] = hi[0].max(p[0]);
            hi[1] = hi[1].max(p[1]);
        }
    }
    let span_x = (hi[0] - lo[0]).max(1e-9);
    let span_y = (hi[1] - lo[1]).max(1e-9);
    let scale = ((w as f64 - 8.0) / span_x)
        .min((h as f64 - 8.0) / span_y)
        .max(0.0);
    let mut pixels = vec![pack_rgb(0.04, 0.05, 0.1); n];
    for (pi, trail) in result.trails.iter().enumerate() {
        // Golden-ratio hue walk per particle.
        let hue = (pi as f64 * 0.618_034) % 1.0;
        let (r, g, b) = hsv_to_rgb(hue, 0.75, 1.0);
        let len = trail.len().max(1) as f64;
        for (i, p) in trail.iter().enumerate() {
            let fade = 0.25 + 0.75 * (i as f64 / len);
            let px = (4.0 + (p[0] - lo[0]) * scale).round() as i64;
            let py = (4.0 + (hi[1] - p[1]) * scale).round() as i64;
            if px >= 0 && py >= 0 && (px as usize) < w && (py as usize) < h {
                pixels[py as usize * w + px as usize] = pack_rgb(r * fade, g * fade, b * fade);
            }
        }
    }
    Canvas::from_pixels(width, height, pixels)
}

fn hsv_to_rgb(h: f64, s: f64, v: f64) -> (f64, f64, f64) {
    let h = h.rem_euclid(1.0) * 6.0;
    let c = v * s;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let m = v - c;
    let (r, g, b) = match h as i64 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    (r + m, g + m, b + m)
}

// =====================================================================
// 5. Weighted-graph analytics: PageRank, Louvain, spectral cut
// =====================================================================

/// A validated weighted undirected graph (no self-loops in
/// the edge list; Louvain aggregation handles those
/// internally). Adjacency is stored symmetric.
#[derive(Clone, Debug)]
pub struct WeightedGraph {
    pub nodes: usize,
    /// `adjacency[i]` = (neighbour, weight) pairs.
    pub adjacency: Vec<Vec<(usize, f64)>>,
    /// Sum of incident weights per node.
    pub degree: Vec<f64>,
    /// Total edge weight (each undirected edge counted once).
    pub total_weight: f64,
}

impl WeightedGraph {
    /// Build from an undirected edge list. Parallel edges are
    /// merged by summing weights. Refuses self-loops,
    /// out-of-range endpoints, and non-finite or non-positive
    /// weights.
    pub fn from_edges(nodes: usize, edges: &[(usize, usize, f64)]) -> Option<WeightedGraph> {
        if nodes == 0 || nodes > MAX_GRAPH_NODES || edges.len() > MAX_GRAPH_EDGES {
            return None;
        }
        // Merge parallels via a sorted copy.
        let mut norm: Vec<(usize, usize, f64)> = Vec::with_capacity(edges.len());
        for &(a, b, w) in edges {
            if a >= nodes || b >= nodes || a == b || !w.is_finite() || w <= 0.0 {
                return None;
            }
            norm.push(if a < b { (a, b, w) } else { (b, a, w) });
        }
        norm.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.cmp(&y.1)));
        let mut adjacency: Vec<Vec<(usize, f64)>> = vec![Vec::new(); nodes];
        let mut degree = vec![0.0f64; nodes];
        let mut total = 0.0f64;
        let mut i = 0;
        while i < norm.len() {
            let (a, b, mut w) = norm[i];
            i += 1;
            while i < norm.len() && norm[i].0 == a && norm[i].1 == b {
                w += norm[i].2;
                i += 1;
            }
            if !w.is_finite() {
                return None;
            }
            adjacency[a].push((b, w));
            adjacency[b].push((a, w));
            degree[a] += w;
            degree[b] += w;
            total += w;
        }
        // Degree/total overflow: the producer returned a
        // graph its own consumers reject as invalid
        // (proof round 14).
        if !total.is_finite() || degree.iter().any(|d| !d.is_finite()) {
            return None;
        }
        Some(WeightedGraph {
            nodes,
            adjacency,
            degree,
            total_weight: total,
        })
    }

    fn valid(&self) -> bool {
        if self.nodes < 1
            || self.nodes > MAX_GRAPH_NODES
            || self.adjacency.len() != self.nodes
            || self.degree.len() != self.nodes
            || !self.total_weight.is_finite()
            || self.total_weight < 0.0
        {
            return false;
        }
        // Bound total adjacency before the quadratic
        // duplicate/symmetry scans below.
        if self
            .adjacency
            .iter()
            .map(|n| n.len())
            .fold(0usize, usize::saturating_add)
            > MAX_GRAPH_EDGES * 2
        {
            return false;
        }
        // Degree/total must agree with the adjacency, and
        // adjacency must be symmetric without duplicates:
        // a forged degree of 1e-300 made PageRank return
        // [inf, inf] (proof round 7).
        let mut total = 0.0f64;
        let mut edges = 0usize;
        // Near-linear validation (proof16): hash-indexed
        // duplicate/symmetry checks instead of quadratic
        // scans (a complete graph within the edge cap took
        // billions of comparisons before any work charge).
        let mut directed: std::collections::HashMap<(usize, usize), f64> =
            std::collections::HashMap::new();
        for (i, nbrs) in self.adjacency.iter().enumerate() {
            let mut deg = 0.0f64;
            for &(j, w) in nbrs {
                if j >= self.nodes || j == i || !w.is_finite() || w <= 0.0 {
                    return false;
                }
                if directed.insert((i, j), w).is_some() {
                    return false;
                }
                deg += w;
                edges += 1;
                if i < j {
                    total += w;
                }
            }
            if !deg.is_finite() || (self.degree[i] - deg).abs() > 1e-6 * deg.max(1.0) {
                return false;
            }
        }
        for (&(i, j), &w) in &directed {
            match directed.get(&(j, i)) {
                Some(&w2) if (w2 - w).abs() <= 1e-9 * w.max(1.0) => {}
                _ => return false,
            }
        }
        edges <= MAX_GRAPH_EDGES * 2 && (self.total_weight - total).abs() <= 1e-6 * total.max(1.0)
    }

    /// Number of undirected edges.
    pub fn edge_count(&self) -> usize {
        self.adjacency.iter().map(|n| n.len()).sum::<usize>() / 2
    }

    /// Connected components (isolated nodes are singletons),
    /// labels assigned in first-seen order.
    pub fn components(&self) -> Option<(Vec<usize>, usize)> {
        if !self.valid() {
            return None;
        }
        let mut label = vec![usize::MAX; self.nodes];
        let mut count = 0usize;
        for start in 0..self.nodes {
            if label[start] != usize::MAX {
                continue;
            }
            let mut stack = vec![start];
            label[start] = count;
            while let Some(u) = stack.pop() {
                for &(v, _) in &self.adjacency[u] {
                    if label[v] == usize::MAX {
                        label[v] = count;
                        stack.push(v);
                    }
                }
            }
            count += 1;
        }
        Some((label, count))
    }
}

/// PageRank with damping `d` in [0, 1): power iteration to
/// `tolerance` L1 change (max 10,000 iterations). Dangling
/// nodes redistribute uniformly. The result sums to 1.
pub fn pagerank(graph: &WeightedGraph, damping: f64, tolerance: f64) -> Option<Vec<f64>> {
    if !graph.valid()
        || !damping.is_finite()
        || !(0.0..1.0).contains(&damping)
        || !tolerance.is_finite()
        || tolerance <= 0.0
    {
        return None;
    }
    let n = graph.nodes;
    // Charge the iterations convergence can actually take
    // and refuse when tolerance is unreachable within the
    // iteration cap, instead of returning unconverged
    // ranks as success (proof16). L1 delta contracts by
    // ~damping per iteration from at most 2.
    let needed = if damping == 0.0 {
        1usize
    } else {
        ((tolerance / 2.0).ln() / damping.ln()).ceil().max(1.0) as usize
    };
    if needed > 10_000 || !work_ok(&[graph.edge_count().max(1), needed.max(200)]) {
        return None;
    }
    let mut rank = vec![1.0 / n as f64; n];
    let mut converged = false;
    for _ in 0..10_000 {
        let dangling: f64 = (0..n)
            .filter(|&i| graph.degree[i] == 0.0)
            .map(|i| rank[i])
            .sum();
        let base = (1.0 - damping) / n as f64 + damping * dangling / n as f64;
        let mut next = vec![base; n];
        for u in 0..n {
            if graph.degree[u] == 0.0 {
                continue;
            }
            let share = damping * rank[u] / graph.degree[u];
            for &(v, w) in &graph.adjacency[u] {
                next[v] += share * w;
            }
        }
        let delta: f64 = rank
            .iter()
            .zip(next.iter())
            .map(|(a, b)| (a - b).abs())
            .sum();
        rank = next;
        if delta < tolerance {
            converged = true;
            break;
        }
    }
    if !converged
        || rank.iter().any(|r| !r.is_finite())
        || (rank.iter().sum::<f64>() - 1.0).abs() > 1e-6
    {
        return None;
    }
    Some(rank)
}

/// Modularity Q of a partition (labels per node) at
/// resolution `gamma` (> 0; 1 is classic Newman-Girvan).
pub fn modularity(graph: &WeightedGraph, labels: &[usize], gamma: f64) -> Option<f64> {
    if !graph.valid()
        || labels.len() != graph.nodes
        || !gamma.is_finite()
        || gamma <= 0.0
        || gamma > 100.0
        || graph.total_weight <= 0.0
    {
        return None;
    }
    let m2 = 2.0 * graph.total_weight;
    // Per-community total degree.
    let max_label = labels.iter().max().map_or(0, |&m| m);
    if max_label > MAX_GRAPH_NODES {
        return None;
    }
    let mut comm_degree = vec![0.0f64; max_label + 1];
    for i in 0..graph.nodes {
        comm_degree[labels[i]] += graph.degree[i];
    }
    let mut internal = 0.0f64;
    for u in 0..graph.nodes {
        for &(v, w) in &graph.adjacency[u] {
            if labels[u] == labels[v] {
                internal += w;
            }
        }
    }
    // `internal` counts each undirected edge twice.
    let expected: f64 = comm_degree.iter().map(|&d| (d / m2) * (d / m2)).sum();
    let q = internal / m2 - gamma * expected;
    q.is_finite().then_some(q)
}

/// Louvain community detection result.
#[derive(Clone, Debug, PartialEq)]
pub struct LouvainResult {
    /// Community label per node, compacted to 0..communities.
    pub labels: Vec<usize>,
    pub communities: usize,
    pub modularity: f64,
    /// Aggregation levels performed.
    pub levels: usize,
}

/// Louvain modularity maximisation (Blondel et al.) with
/// resolution `gamma`. Deterministic node order; aggregation
/// repeats until a level merges nothing (max 32 levels).
pub fn louvain(graph: &WeightedGraph, gamma: f64) -> Option<LouvainResult> {
    if !graph.valid() || !gamma.is_finite() || gamma <= 0.0 || gamma > 100.0 {
        return None;
    }
    if graph.total_weight <= 0.0 {
        // No edges: every node its own community.
        return Some(LouvainResult {
            labels: (0..graph.nodes).collect(),
            communities: graph.nodes,
            modularity: 0.0,
            levels: 0,
        });
    }
    if !work_ok(&[graph.edge_count().max(1), 64]) {
        return None;
    }
    // Working graph at the current aggregation level, with
    // self-loop weights kept separately.
    struct Level {
        nodes: usize,
        adjacency: Vec<Vec<(usize, f64)>>,
        self_loop: Vec<f64>,
        degree: Vec<f64>, // includes 2*self_loop
    }
    let mut level = Level {
        nodes: graph.nodes,
        adjacency: graph.adjacency.clone(),
        self_loop: vec![0.0; graph.nodes],
        degree: graph.degree.clone(),
    };
    // Map original node -> node at current level.
    let mut membership: Vec<usize> = (0..graph.nodes).collect();
    let m2 = 2.0 * graph.total_weight;
    let mut levels = 0usize;
    loop {
        levels += 1;
        if levels > 32 {
            break;
        }
        let n = level.nodes;
        let mut comm: Vec<usize> = (0..n).collect();
        let mut comm_degree: Vec<f64> = level.degree.clone();
        let mut improved = true;
        let mut passes = 0;
        while improved && passes < 100 {
            improved = false;
            passes += 1;
            for u in 0..n {
                let cu = comm[u];
                // Weight from u to each neighbouring community.
                let mut to_comm: Vec<(usize, f64)> = Vec::new();
                for &(v, w) in &level.adjacency[u] {
                    let cv = comm[v];
                    match to_comm.iter_mut().find(|(c, _)| *c == cv) {
                        Some(entry) => entry.1 += w,
                        None => to_comm.push((cv, w)),
                    }
                }
                let k_u = level.degree[u];
                let w_self = to_comm.iter().find(|(c, _)| *c == cu).map_or(0.0, |e| e.1);
                // Gain of staying (relative baseline).
                let gain_stay = w_self - gamma * k_u * (comm_degree[cu] - k_u) / m2;
                let mut best_comm = cu;
                let mut best_gain = gain_stay;
                for &(c, w_in) in &to_comm {
                    if c == cu {
                        continue;
                    }
                    let gain = w_in - gamma * k_u * comm_degree[c] / m2;
                    if gain > best_gain + 1e-12 {
                        best_gain = gain;
                        best_comm = c;
                    }
                }
                if best_comm != cu {
                    comm_degree[cu] -= k_u;
                    comm_degree[best_comm] += k_u;
                    comm[u] = best_comm;
                    improved = true;
                }
            }
        }
        // Compact community ids.
        let mut remap = vec![usize::MAX; n];
        let mut next_id = 0usize;
        let mut compact = vec![0usize; n];
        for u in 0..n {
            if remap[comm[u]] == usize::MAX {
                remap[comm[u]] = next_id;
                next_id += 1;
            }
            compact[u] = remap[comm[u]];
        }
        for m in membership.iter_mut() {
            *m = compact[*m];
        }
        if next_id == n {
            break; // no merge this level
        }
        // Aggregate: communities become nodes.
        let mut new_adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); next_id];
        let mut new_self = vec![0.0f64; next_id];
        let mut new_degree = vec![0.0f64; next_id];
        for u in 0..n {
            new_degree[compact[u]] += level.degree[u];
            new_self[compact[u]] += level.self_loop[u];
            for &(v, w) in &level.adjacency[u] {
                if compact[u] == compact[v] && u < v {
                    new_self[compact[u]] += w;
                }
            }
        }
        // Inter-community edges: accumulate in a map keyed by
        // ordered pair, using a sorted edge list.
        let mut inter: Vec<(usize, usize, f64)> = Vec::new();
        for u in 0..n {
            for &(v, w) in &level.adjacency[u] {
                let (cu, cv) = (compact[u], compact[v]);
                if cu < cv {
                    inter.push((cu, cv, w));
                }
            }
        }
        inter.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.cmp(&y.1)));
        let mut i = 0;
        while i < inter.len() {
            let (a, b, mut w) = inter[i];
            i += 1;
            while i < inter.len() && inter[i].0 == a && inter[i].1 == b {
                w += inter[i].2;
                i += 1;
            }
            new_adj[a].push((b, w));
            new_adj[b].push((a, w));
        }
        level = Level {
            nodes: next_id,
            adjacency: new_adj,
            self_loop: new_self,
            degree: new_degree,
        };
        if level.nodes == 1 {
            break;
        }
    }
    // Compact final labels.
    let mut remap = vec![usize::MAX; graph.nodes.max(1)];
    let mut labels = vec![0usize; graph.nodes];
    let mut communities = 0usize;
    for i in 0..graph.nodes {
        let m = membership[i];
        if m >= remap.len() {
            remap.resize(m + 1, usize::MAX);
        }
        if remap[m] == usize::MAX {
            remap[m] = communities;
            communities += 1;
        }
        labels[i] = remap[m];
    }
    let q = modularity(graph, &labels, gamma).unwrap_or(0.0);
    Some(LouvainResult {
        labels,
        communities,
        modularity: q,
        levels,
    })
}

/// Spectral bisection result.
#[derive(Clone, Debug, PartialEq)]
pub struct SpectralCut {
    /// Fiedler vector (second eigenvector of the normalised
    /// Laplacian), unit norm.
    pub fiedler: Vec<f64>,
    /// Side assignment by sign of the Fiedler vector.
    pub side: Vec<bool>,
    /// Normalised cut value of the sign partition.
    pub ncut: f64,
    /// Rayleigh quotient (approx. Fiedler value lambda2).
    pub lambda2: f64,
}

/// Normalised cut of a bipartition: cut(A,B) * (1/vol(A) +
/// 1/vol(B)). `None` for a trivial (empty-side) partition.
pub fn normalized_cut(graph: &WeightedGraph, side: &[bool]) -> Option<f64> {
    if !graph.valid() || side.len() != graph.nodes {
        return None;
    }
    let mut vol = [0.0f64; 2];
    for i in 0..graph.nodes {
        vol[side[i] as usize] += graph.degree[i];
    }
    if vol[0] <= 0.0 || vol[1] <= 0.0 {
        return None;
    }
    let mut cut = 0.0;
    for u in 0..graph.nodes {
        for &(v, w) in &graph.adjacency[u] {
            if side[u] != side[v] {
                cut += w;
            }
        }
    }
    cut *= 0.5;
    Some(cut * (1.0 / vol[0] + 1.0 / vol[1]))
}

/// Spectral bisection via the Fiedler vector of the symmetric
/// normalised Laplacian, found by deflated power iteration
/// on (I - L/2) — deterministic seeded start, orthogonalised
/// against the trivial eigenvector sqrt(degree) each step.
/// Needs a connected graph with at least 2 nodes.
pub fn spectral_bisection(graph: &WeightedGraph, seed: u64) -> Option<SpectralCut> {
    if !graph.valid() || graph.nodes < 2 || graph.total_weight <= 0.0 {
        return None;
    }
    let (_, comp_count) = graph.components()?;
    if comp_count != 1 {
        return None;
    }
    let n = graph.nodes;
    if !work_ok(&[graph.edge_count().max(1), 2_000]) {
        return None;
    }
    let sqrt_d: Vec<f64> = graph.degree.iter().map(|d| d.sqrt()).collect();
    let norm_sd = sqrt_d.iter().map(|v| v * v).sum::<f64>().sqrt();
    if norm_sd < 1e-12 {
        return None;
    }
    let trivial: Vec<f64> = sqrt_d.iter().map(|v| v / norm_sd).collect();
    let mut rng = Rng::new(seed);
    let mut v: Vec<f64> = (0..n).map(|_| rng.unit() * 2.0 - 1.0).collect();
    // Apply (I - L_sym/2): (Lv)_i = v_i - sum_j w_ij v_j /
    // sqrt(d_i d_j). Isolated nodes cannot occur (connected).
    let apply = |v: &[f64]| -> Vec<f64> {
        let mut out = vec![0.0f64; n];
        for i in 0..n {
            let mut s = 0.0;
            for &(j, w) in &graph.adjacency[i] {
                s += w * v[j] / (graph.degree[i] * graph.degree[j]).sqrt();
            }
            out[i] = v[i] - 0.5 * (v[i] - s);
        }
        out
    };
    for _ in 0..2_000 {
        // Deflate the trivial eigenvector.
        let proj: f64 = v.iter().zip(trivial.iter()).map(|(a, b)| a * b).sum();
        for i in 0..n {
            v[i] -= proj * trivial[i];
        }
        let norm = v.iter().map(|x| x * x).sum::<f64>().sqrt();
        if norm < 1e-12 {
            return None;
        }
        for x in v.iter_mut() {
            *x /= norm;
        }
        let next = apply(&v);
        let delta: f64 = v.iter().zip(next.iter()).map(|(a, b)| (a - b).abs()).sum();
        v = next;
        if delta < 1e-12 {
            break;
        }
    }
    // Final deflate + normalise.
    let proj: f64 = v.iter().zip(trivial.iter()).map(|(a, b)| a * b).sum();
    for i in 0..n {
        v[i] -= proj * trivial[i];
    }
    let norm = v.iter().map(|x| x * x).sum::<f64>().sqrt();
    if norm < 1e-12 {
        return None;
    }
    for x in v.iter_mut() {
        *x /= norm;
    }
    // Rayleigh quotient v^T L v.
    let mut lambda2 = 0.0;
    for i in 0..n {
        let mut s = 0.0;
        for &(j, w) in &graph.adjacency[i] {
            s += w * v[j] / (graph.degree[i] * graph.degree[j]).sqrt();
        }
        lambda2 += v[i] * (v[i] - s);
    }
    let side: Vec<bool> = v.iter().map(|&x| x >= 0.0).collect();
    let ncut = normalized_cut(graph, &side).unwrap_or(f64::INFINITY);
    Some(SpectralCut {
        fiedler: v,
        side,
        ncut,
        lambda2,
    })
}

/// Build a pixel grid graph from a canvas: 4-neighbour edges
/// weighted by colour similarity exp(-|dluma|^2 / (2 sigma^2))
/// plus a small floor so the graph stays connected. Capped
/// at 256x256 pixels (downsample first for larger images).
pub fn canvas_grid_graph(canvas: &Canvas, sigma: f64) -> Option<WeightedGraph> {
    let (w, h) = valid_canvas(canvas)?;
    if w.checked_mul(h).map_or(true, |n| n > 65_536) || !sigma.is_finite() || sigma <= 0.0 {
        return None;
    }
    let mut edges: Vec<(usize, usize, f64)> = Vec::new();
    let weight = |a: u32, b: u32| -> f64 {
        let d = (luma(a) - luma(b)) / 255.0;
        (-d * d / (2.0 * sigma * sigma)).exp() + 1e-4
    };
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if x + 1 < w {
                edges.push((i, i + 1, weight(canvas.pixels[i], canvas.pixels[i + 1])));
            }
            if y + 1 < h {
                edges.push((i, i + w, weight(canvas.pixels[i], canvas.pixels[i + w])));
            }
        }
    }
    WeightedGraph::from_edges(w * h, &edges)
}

/// Colourise a per-pixel label map with a deterministic
/// golden-ratio palette.
pub fn render_labels21(labels: &[usize], width: u32, height: u32) -> Option<Canvas> {
    let (_, _, n) = valid_dims(width, height, MAX_LEAP21_PIXELS)?;
    if labels.len() != n {
        return None;
    }
    let pixels: Vec<u32> = labels
        .iter()
        .map(|&label| {
            let hue = (label as f64 * 0.618_034) % 1.0;
            let (r, g, b) = hsv_to_rgb(hue, 0.65, 0.92);
            pack_rgb(r, g, b)
        })
        .collect();
    Canvas::from_pixels(width, height, pixels)
}

/// Segment a canvas by Louvain communities on its grid graph.
/// Returns the colourised segmentation and the raw result.
pub fn segment_canvas_louvain(
    canvas: &Canvas,
    sigma: f64,
    gamma: f64,
) -> Option<(Canvas, LouvainResult)> {
    let graph = canvas_grid_graph(canvas, sigma)?;
    let result = louvain(&graph, gamma)?;
    let rendered = render_labels21(&result.labels, canvas.width, canvas.height)?;
    Some((rendered, result))
}

// =====================================================================
// 6. Gaussian-process regression / kriging
// =====================================================================

/// Covariance kernel for Gaussian-process regression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpKernel {
    /// Squared-exponential (RBF): infinitely smooth.
    Rbf,
    /// Matern with nu = 3/2: once differentiable.
    Matern32,
    /// Rational quadratic: scale mixture of RBFs.
    RationalQuadratic,
}

/// Gaussian-process hyperparameters. `length_scale` is in
/// input-coordinate units, `signal_variance` scales the
/// kernel, `noise_variance` is the observation noise (0 =
/// exact interpolation / kriging).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GpSpec {
    pub kernel: GpKernel,
    pub length_scale: f64,
    pub signal_variance: f64,
    pub noise_variance: f64,
    /// Prior mean (subtracted before fitting).
    pub mean: f64,
}

impl Default for GpSpec {
    fn default() -> Self {
        GpSpec {
            kernel: GpKernel::Rbf,
            length_scale: 1.0,
            signal_variance: 1.0,
            noise_variance: 1e-6,
            mean: 0.0,
        }
    }
}

impl GpSpec {
    fn valid(&self) -> bool {
        self.length_scale.is_finite()
            && self.length_scale > 0.0
            && self.signal_variance.is_finite()
            && self.signal_variance > 0.0
            && self.noise_variance.is_finite()
            && self.noise_variance >= 0.0
            && self.mean.is_finite()
    }
    fn kernel(&self, dist: f64) -> f64 {
        let r = dist / self.length_scale;
        // A finite-but-huge query distance overflows to
        // infinity; (1+inf)*exp(-inf) is NaN, which
        // poisoned the posterior mean while .max(0.0)
        // masked the variance as perfect confidence
        // (proof round 11). Infinitely far is prior-only.
        if !r.is_finite() {
            return 0.0;
        }
        match self.kernel {
            GpKernel::Rbf => self.signal_variance * (-0.5 * r * r).exp(),
            GpKernel::Matern32 => {
                let a = 3.0f64.sqrt() * r;
                self.signal_variance * (1.0 + a) * (-a).exp()
            }
            GpKernel::RationalQuadratic => {
                // alpha = 1 fixed.
                self.signal_variance * (1.0 + 0.5 * r * r).powf(-1.0)
            }
        }
    }
}

/// A fitted Gaussian process: training inputs, Cholesky
/// factor of (K + noise I), and solved weights alpha.
#[derive(Clone, Debug)]
pub struct GpModel {
    spec: GpSpec,
    xs: Vec<[f64; 2]>,
    /// Lower-triangular Cholesky factor, row-major n x n.
    chol: Vec<f64>,
    alpha: Vec<f64>,
    /// Log marginal likelihood of the training data.
    pub log_marginal_likelihood: f64,
    /// Diagonal jitter that was needed for factorisation.
    pub jitter: f64,
}

impl GpModel {
    /// Number of training samples.
    pub fn samples(&self) -> usize {
        self.xs.len()
    }

    /// Posterior (mean, variance) at each query point.
    /// Variance is clamped at 0 (numerical noise).
    pub fn predict(&self, queries: &[[f64; 2]]) -> Option<Vec<(f64, f64)>> {
        let n = self.xs.len();
        if n == 0
            || self.chol.len() != n * n
            || self.alpha.len() != n
            || queries.len() > MAX_GP_QUERIES
            || queries
                .iter()
                .any(|q| !q[0].is_finite() || !q[1].is_finite())
        {
            return None;
        }
        // Forward substitution is O(n^2) per query, not
        // O(n): charge queries * n * n (proof round 7).
        if !work_ok(&[queries.len().max(1), n, n]) {
            return None;
        }
        let mut out = Vec::with_capacity(queries.len());
        for q in queries {
            let k: Vec<f64> = self
                .xs
                .iter()
                .map(|x| {
                    let d = ((x[0] - q[0]).powi(2) + (x[1] - q[1]).powi(2)).sqrt();
                    self.spec.kernel(d)
                })
                .collect();
            let mean = self.spec.mean
                + k.iter()
                    .zip(self.alpha.iter())
                    .map(|(a, b)| a * b)
                    .sum::<f64>();
            // v = L^{-1} k by forward substitution.
            let mut v = vec![0.0f64; n];
            for i in 0..n {
                let mut s = k[i];
                for j in 0..i {
                    s -= self.chol[i * n + j] * v[j];
                }
                let diag = self.chol[i * n + i];
                if diag.abs() < 1e-300 {
                    return None;
                }
                v[i] = s / diag;
            }
            let var = (self.spec.signal_variance - v.iter().map(|x| x * x).sum::<f64>()).max(0.0);
            if !mean.is_finite() || !var.is_finite() {
                return None;
            }
            out.push((mean, var));
        }
        Some(out)
    }
}

/// Cholesky factorisation of a symmetric positive-definite
/// matrix (row-major). `None` when not PD.
fn cholesky(matrix: &[f64], n: usize) -> Option<Vec<f64>> {
    if matrix.len() != n.checked_mul(n)? {
        return None;
    }
    let mut l = vec![0.0f64; n * n];
    for i in 0..n {
        for j in 0..=i {
            let mut s = matrix[i * n + j];
            for k in 0..j {
                s -= l[i * n + k] * l[j * n + k];
            }
            if i == j {
                if !s.is_finite() || s <= 0.0 {
                    return None;
                }
                l[i * n + j] = s.sqrt();
            } else {
                l[i * n + j] = s / l[j * n + j];
            }
        }
    }
    Some(l)
}

/// Fit a Gaussian process to scattered samples
/// `(x, y, value)`. Jitter is escalated geometrically if the
/// covariance matrix is not numerically positive definite
/// (e.g. duplicate inputs with zero noise).
pub fn gp_fit(samples: &[[f64; 3]], spec: &GpSpec) -> Option<GpModel> {
    let n = samples.len();
    if n == 0 || n > MAX_GP_SAMPLES || !spec.valid() {
        return None;
    }
    if samples.iter().any(|s| s.iter().any(|v| !v.is_finite())) {
        return None;
    }
    if !work_ok(&[n, n, n]) {
        return None;
    }
    let xs: Vec<[f64; 2]> = samples.iter().map(|s| [s[0], s[1]]).collect();
    let ys: Vec<f64> = samples.iter().map(|s| s[2] - spec.mean).collect();
    let mut base = vec![0.0f64; n * n];
    for i in 0..n {
        for j in 0..n {
            let d = ((xs[i][0] - xs[j][0]).powi(2) + (xs[i][1] - xs[j][1]).powi(2)).sqrt();
            base[i * n + j] = spec.kernel(d);
        }
        base[i * n + i] += spec.noise_variance;
    }
    let mut jitter = 0.0f64;
    let chol = loop {
        let mut m = base.clone();
        if jitter > 0.0 {
            for i in 0..n {
                m[i * n + i] += jitter;
            }
        }
        match cholesky(&m, n) {
            Some(l) => break l,
            None => {
                jitter = if jitter == 0.0 { 1e-10 } else { jitter * 10.0 };
                if jitter > 1e-2 {
                    return None;
                }
            }
        }
    };
    // alpha = (K + noise I)^{-1} y via two triangular solves.
    let mut z = vec![0.0f64; n];
    for i in 0..n {
        let mut s = ys[i];
        for j in 0..i {
            s -= chol[i * n + j] * z[j];
        }
        z[i] = s / chol[i * n + i];
    }
    let mut alpha = vec![0.0f64; n];
    for i in (0..n).rev() {
        let mut s = z[i];
        for j in i + 1..n {
            s -= chol[j * n + i] * alpha[j];
        }
        alpha[i] = s / chol[i * n + i];
    }
    let data_fit: f64 = ys.iter().zip(alpha.iter()).map(|(a, b)| a * b).sum();
    let log_det: f64 = (0..n).map(|i| chol[i * n + i].ln()).sum::<f64>() * 2.0;
    let lml = -0.5 * data_fit - 0.5 * log_det - 0.5 * n as f64 * (2.0 * std::f64::consts::PI).ln();
    if !lml.is_finite() || alpha.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(GpModel {
        spec: *spec,
        xs,
        chol,
        alpha,
        log_marginal_likelihood: lml,
        jitter,
    })
}

/// Choose the length scale maximising log marginal likelihood
/// over a geometric grid around the spec's scale
/// (x 2^-4 .. x 2^4, 17 points). Returns the fitted model at
/// the best scale.
pub fn gp_select_length_scale(samples: &[[f64; 3]], spec: &GpSpec) -> Option<GpModel> {
    if !spec.valid() {
        return None;
    }
    let mut best: Option<GpModel> = None;
    for k in -8i32..=8 {
        let mut candidate = *spec;
        candidate.length_scale = spec.length_scale * 2.0f64.powf(k as f64 * 0.5);
        if let Some(model) = gp_fit(samples, &candidate) {
            if best.as_ref().map_or(true, |b| {
                model.log_marginal_likelihood > b.log_marginal_likelihood
            }) {
                best = Some(model);
            }
        }
    }
    best
}

/// Predict on a regular grid over `[x0, x1] x [y0, y1]`
/// (row 0 = y1, image orientation). Returns (means,
/// variances), each `width * height`.
pub fn gp_grid(
    model: &GpModel,
    x0: f64,
    x1: f64,
    y0: f64,
    y1: f64,
    width: u32,
    height: u32,
) -> Option<(Vec<f64>, Vec<f64>)> {
    let (w, h, n) = valid_dims(width, height, MAX_GP_QUERIES)?;
    if ![x0, x1, y0, y1].iter().all(|v| v.is_finite()) || x1 <= x0 || y1 <= y0 {
        return None;
    }
    let mut queries = Vec::with_capacity(n);
    for row in 0..h {
        let y = if h == 1 {
            (y0 + y1) * 0.5
        } else {
            y1 - (y1 - y0) * row as f64 / (h - 1) as f64
        };
        for col in 0..w {
            let x = if w == 1 {
                (x0 + x1) * 0.5
            } else {
                x0 + (x1 - x0) * col as f64 / (w - 1) as f64
            };
            queries.push([x, y]);
        }
    }
    let preds = model.predict(&queries)?;
    let means: Vec<f64> = preds.iter().map(|p| p.0).collect();
    let vars: Vec<f64> = preds.iter().map(|p| p.1).collect();
    Some((means, vars))
}

/// Render GP posterior mean (left) — a diverging blue-white
/// -red ramp normalised to the grid range — or, with
/// `uncertainty`, posterior standard deviation as heat.
/// Returns the canvas plus (min, max) of the rendered field.
pub fn render_gp(
    model: &GpModel,
    x0: f64,
    x1: f64,
    y0: f64,
    y1: f64,
    width: u32,
    height: u32,
    uncertainty: bool,
) -> Option<(Canvas, f64, f64)> {
    let (means, vars) = gp_grid(model, x0, x1, y0, y1, width, height)?;
    let field: Vec<f64> = if uncertainty {
        vars.iter().map(|v| v.sqrt()).collect()
    } else {
        means
    };
    let lo = field.iter().cloned().fold(f64::INFINITY, f64::min);
    let hi = field.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let span = (hi - lo).max(1e-12);
    let pixels: Vec<u32> = field
        .iter()
        .map(|&v| {
            let t = ((v - lo) / span).clamp(0.0, 1.0);
            if uncertainty {
                // Black -> red -> yellow heat.
                pack_rgb(t * 1.6, (t - 0.4).max(0.0) * 1.4, (t - 0.8).max(0.0) * 2.0)
            } else if t < 0.5 {
                let f = t * 2.0;
                pack_rgb(f, f, 0.55 + 0.45 * f)
            } else {
                let f = (t - 0.5) * 2.0;
                pack_rgb(1.0, 1.0 - 0.75 * f, 1.0 - f)
            }
        })
        .collect();
    let canvas = Canvas::from_pixels(width, height, pixels)?;
    Some((canvas, lo, hi))
}

/// Leave-one-out cross-validation RMSE of a GP fit, using
/// the closed form mu_i = y_i - alpha_i / [K^-1]_ii. The
/// inverse diagonal comes from the Cholesky factor.
pub fn gp_loo_rmse(samples: &[[f64; 3]], spec: &GpSpec) -> Option<f64> {
    // Leave-one-out with fewer than two samples validates
    // nothing: the held-out point would be predicted from
    // the prior alone (proof round 5).
    if samples.len() < 2 {
        return None;
    }
    let model = gp_fit(samples, spec)?;
    let n = model.xs.len();
    // Invert L (lower triangular), then diag(K^-1) =
    // sum_k (L^-1)_{k,i}^2 over k >= i.
    let mut linv = vec![0.0f64; n * n];
    for i in 0..n {
        linv[i * n + i] = 1.0 / model.chol[i * n + i];
        for j in 0..i {
            let mut s = 0.0;
            for k in j..i {
                s += model.chol[i * n + k] * linv[k * n + j];
            }
            linv[i * n + j] = -s / model.chol[i * n + i];
        }
    }
    let mut sq = 0.0;
    for i in 0..n {
        let inv_diag: f64 = (i..n).map(|k| linv[k * n + i].powi(2)).sum();
        if inv_diag < 1e-300 {
            return None;
        }
        let residual = model.alpha[i] / inv_diag;
        sq += residual * residual;
    }
    Some((sq / n as f64).sqrt())
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn gray(w: u32, h: u32, f: impl Fn(u32, u32) -> u32) -> Canvas {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let v = f(x, y) % 256;
                pixels.push(0xFF00_0000 | (v << 16) | (v << 8) | v);
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    #[test]
    fn halton_sequence_values() {
        assert_eq!(halton(0, 2), Some(0.0));
        assert_eq!(halton(1, 2), Some(0.5));
        assert_eq!(halton(2, 2), Some(0.25));
        assert_eq!(halton(3, 2), Some(0.75));
        assert!((halton(1, 3).unwrap() - 1.0 / 3.0).abs() < 1e-12);
        assert!(halton(5, 1).is_none());
        assert!(halton(5, 65).is_none());
        assert!(halton(u32::MAX, 2).is_none());
        // Low discrepancy: 1024 points fill [0,1) evenly.
        let mut buckets = [0usize; 16];
        for i in 1..=1024 {
            let v = halton(i, 2).unwrap();
            buckets[(v * 16.0) as usize] += 1;
        }
        assert!(buckets.iter().all(|&c| c == 64), "{buckets:?}");
    }

    #[test]
    fn ray_bvh_matches_bruteforce() {
        // Random sphere field + plane + triangle.
        let mut rng = Rng::new(42);
        let mut prims = vec![RayPrimitive::Plane {
            point: [0.0, -1.0, 0.0],
            normal: [0.0, 1.0, 0.0],
            material: RayMaterial::default(),
        }];
        for _ in 0..200 {
            prims.push(RayPrimitive::Sphere {
                center: [
                    rng.unit() * 10.0 - 5.0,
                    rng.unit() * 6.0 - 1.0,
                    rng.unit() * 10.0 - 5.0,
                ],
                radius: 0.2 + rng.unit() * 0.8,
                material: RayMaterial::default(),
            });
        }
        prims.push(RayPrimitive::Triangle {
            a: [-3.0, 0.0, -4.0],
            b: [3.0, 0.0, -4.0],
            c: [0.0, 3.0, -4.0],
            material: RayMaterial::default(),
        });
        let scene = RayScene {
            primitives: prims,
            lights: vec![],
            background: [0.0; 3],
        };
        let bvh = Bvh::build(&scene).unwrap();
        assert!(bvh.node_count() > 10);
        let mut hits = 0;
        for _ in 0..2_000 {
            let origin = [rng.unit() * 8.0 - 4.0, rng.unit() * 4.0, 8.0];
            let dir = [rng.unit() - 0.5, rng.unit() - 0.5, -1.0];
            let brute = ray_cast_bruteforce(&scene, origin, dir);
            let fast = bvh.cast(&scene, origin, dir);
            match (brute, fast) {
                (None, None) => {}
                (Some(a), Some(b)) => {
                    hits += 1;
                    assert_eq!(a.primitive, b.primitive);
                    assert!((a.t - b.t).abs() < 1e-9);
                }
                (a, b) => panic!("mismatch: brute {a:?} vs bvh {b:?}"),
            }
        }
        assert!(hits > 500, "only {hits} hits");
    }

    #[test]
    fn ray_render_demo_scene() {
        let scene = demo_ray_scene();
        let camera = RayCamera::default();
        let (canvas, report) = render_raytraced(&scene, &camera, 96, 72, 4, 3).unwrap();
        assert_eq!((canvas.width, canvas.height), (96, 72));
        assert!(report.hit_fraction > 0.5, "{report:?}");
        assert!(report.mean_depth > 1.0 && report.mean_depth < 30.0);
        assert!(report.bvh_nodes >= 1);
        // Not a flat image: many distinct colours.
        let mut colours: Vec<u32> = canvas.pixels.clone();
        colours.sort_unstable();
        colours.dedup();
        assert!(colours.len() > 100, "{} colours", colours.len());
        // Deterministic.
        let (again, _) = render_raytraced(&scene, &camera, 96, 72, 4, 3).unwrap();
        assert_eq!(canvas.pixels, again.pixels);
        // Supersampling changes edge pixels vs 1 sample.
        let (single, _) = render_raytraced(&scene, &camera, 96, 72, 1, 3).unwrap();
        assert_ne!(canvas.pixels, single.pixels);
    }

    #[test]
    fn ray_shadows_and_reflection() {
        // Sphere between light and plane: the plane point in
        // its shadow must be darker than a lit point.
        let scene = RayScene {
            primitives: vec![
                RayPrimitive::Plane {
                    point: [0.0, 0.0, 0.0],
                    normal: [0.0, 1.0, 0.0],
                    material: RayMaterial {
                        color: [1.0, 1.0, 1.0],
                        ambient: 0.05,
                        specular: 0.0,
                        ..RayMaterial::default()
                    },
                },
                RayPrimitive::Sphere {
                    center: [0.0, 1.0, 0.0],
                    radius: 0.6,
                    material: RayMaterial::default(),
                },
            ],
            lights: vec![RayLight {
                position: [0.0, 6.0, 0.0],
                color: [1.0, 1.0, 1.0],
            }],
            background: [0.0; 3],
        };
        let camera = RayCamera {
            eye: [0.0, 5.0, 5.0],
            target: [0.0, 0.0, 0.0],
            ..RayCamera::default()
        };
        let (canvas, _) = render_raytraced(&scene, &camera, 64, 64, 1, 0).unwrap();
        // Same scene without the occluder: a patch of plane
        // must get darker (the cast shadow), beyond the
        // sphere's own silhouette.
        let mut unoccluded = scene.clone();
        unoccluded.primitives.remove(1);
        let (lit, _) = render_raytraced(&unoccluded, &camera, 64, 64, 1, 0).unwrap();
        let darker = canvas
            .pixels
            .iter()
            .zip(lit.pixels.iter())
            .filter(|(a, b)| luma(**b) - luma(**a) > 25.0)
            .count();
        assert!(darker > 30, "only {darker} shadowed pixels");
        // Mirror sphere reflects the red sphere: with depth 0
        // vs depth 2 the render must differ.
        let demo = demo_ray_scene();
        let (flat, _) = render_raytraced(&demo, &RayCamera::default(), 64, 48, 1, 0).unwrap();
        let (mirrored, _) = render_raytraced(&demo, &RayCamera::default(), 64, 48, 1, 3).unwrap();
        assert_ne!(flat.pixels, mirrored.pixels);
    }

    #[test]
    fn ray_hostile_inputs() {
        let scene = demo_ray_scene();
        let cam = RayCamera::default();
        assert!(render_raytraced(&scene, &cam, 0, 10, 1, 1).is_none());
        assert!(render_raytraced(&scene, &cam, 10, 10, 0, 1).is_none());
        assert!(render_raytraced(&scene, &cam, 10, 10, MAX_RAY_SAMPLES + 1, 1).is_none());
        // Degenerate camera (eye == target, up parallel).
        let bad_cam = RayCamera {
            eye: [0.0; 3],
            target: [0.0; 3],
            ..cam
        };
        assert!(render_raytraced(&scene, &bad_cam, 10, 10, 1, 1).is_none());
        let bad_fov = RayCamera {
            fov_degrees: f64::NAN,
            ..cam
        };
        assert!(render_raytraced(&scene, &bad_fov, 10, 10, 1, 1).is_none());
        // Invalid primitives.
        let mut bad = demo_ray_scene();
        bad.primitives.push(RayPrimitive::Sphere {
            center: [f64::INFINITY, 0.0, 0.0],
            radius: 1.0,
            material: RayMaterial::default(),
        });
        assert!(Bvh::build(&bad).is_none());
        assert!(ray_cast_bruteforce(&bad, [0.0; 3], [0.0, 0.0, -1.0]).is_none());
        let mut bad2 = demo_ray_scene();
        bad2.primitives.push(RayPrimitive::Sphere {
            center: [0.0; 3],
            radius: -1.0,
            material: RayMaterial::default(),
        });
        assert!(Bvh::build(&bad2).is_none());
        // Zero / non-finite ray direction.
        assert!(ray_cast_bruteforce(&scene, [0.0; 3], [0.0; 3]).is_none());
        assert!(ray_cast_bruteforce(&scene, [f64::NAN; 3], [0.0, 0.0, -1.0]).is_none());
        // Empty scene renders pure background.
        let empty = RayScene {
            background: [0.2, 0.4, 0.6],
            ..RayScene::default()
        };
        let (canvas, report) = render_raytraced(&empty, &cam, 8, 8, 1, 1).unwrap();
        assert_eq!(report.hit_fraction, 0.0);
        assert!(canvas.pixels.iter().all(|&p| p == canvas.pixels[0]));
    }

    fn pipe_tiles() -> WfcTiles {
        // 0 = empty, 1 = horizontal, 2 = vertical, 3 = cross.
        // Right adjacency: horizontal/cross connect east-west.
        let right = vec![
            vec![true, false, true, false],
            vec![false, true, false, true],
            vec![true, false, true, false],
            vec![false, true, false, true],
        ];
        let down = vec![
            vec![true, true, false, false],
            vec![true, true, false, false],
            vec![false, false, true, true],
            vec![false, false, true, true],
        ];
        WfcTiles {
            weights: vec![3.0, 1.0, 1.0, 0.5],
            right,
            down,
        }
    }

    #[test]
    fn wfc_solves_pipe_rules() {
        let tiles = pipe_tiles();
        let result = wfc_solve(&tiles, 24, 18, 7, MAX_WFC_NODES).unwrap();
        assert!(result.validate(&tiles));
        assert_eq!(result.grid.len(), 24 * 18);
        let hist = result.histogram();
        assert_eq!(hist.iter().sum::<usize>(), 24 * 18);
        // Deterministic per seed; different seed, still valid.
        let again = wfc_solve(&tiles, 24, 18, 7, MAX_WFC_NODES).unwrap();
        assert_eq!(result.grid, again.grid);
        let other = wfc_solve(&tiles, 24, 18, 99, MAX_WFC_NODES).unwrap();
        assert!(other.validate(&tiles));
        // Renders.
        let palette = [0xFF101018, 0xFF3FA7FF, 0xFFFFC53F, 0xFFFF5F8F];
        let canvas = wfc_render(&result, &palette, 4).unwrap();
        assert_eq!((canvas.width, canvas.height), (96, 72));
        let tile_imgs: Vec<Canvas> = palette
            .iter()
            .map(|&c| Canvas::from_pixels(3, 3, vec![c; 9]).unwrap())
            .collect();
        let stamped = wfc_render_tiles(&result, &tile_imgs, 3).unwrap();
        assert_eq!((stamped.width, stamped.height), (72, 54));
    }

    #[test]
    fn wfc_learn_and_unsatisfiable() {
        // Learn from a checkerboard: only alternating allowed.
        let mut example = Vec::new();
        for y in 0..6 {
            for x in 0..6 {
                example.push((x + y) % 2);
            }
        }
        let tiles = WfcTiles::learn(&example, 6, 6, 2).unwrap();
        assert!(tiles.right[0][1] && tiles.right[1][0]);
        assert!(!tiles.right[0][0] && !tiles.down[1][1]);
        let result = wfc_solve(&tiles, 10, 10, 3, MAX_WFC_NODES).unwrap();
        assert!(result.validate(&tiles));
        // Every cell alternates with its right neighbour.
        for y in 0..10 {
            for x in 0..9 {
                assert_ne!(result.grid[y * 10 + x], result.grid[y * 10 + x + 1]);
            }
        }
        // Unsatisfiable: tile 0 may not sit right of itself and
        // it is the only tile.
        let impossible = WfcTiles::from_pairs(vec![1.0], &[], &[(0, 0)]).unwrap();
        assert!(wfc_solve(&impossible, 4, 1, 1, MAX_WFC_NODES).is_none());
        // Budget exhaustion is a clean None.
        let pipes = pipe_tiles();
        assert!(wfc_solve(&pipes, 24, 18, 7, 1).is_none());
        // Hostile rules.
        assert!(WfcTiles::from_pairs(vec![1.0], &[(0, 5)], &[]).is_none());
        assert!(WfcTiles::learn(&[0, 9], 2, 1, 2).is_none());
        assert!(WfcTiles::learn(&[0, 1], 3, 1, 2).is_none());
        let bad_weights = WfcTiles {
            weights: vec![f64::NAN],
            right: vec![vec![true]],
            down: vec![vec![true]],
        };
        assert!(wfc_solve(&bad_weights, 2, 2, 1, 100).is_none());
        assert!(wfc_solve(&pipes, 0, 4, 1, 100).is_none());
        assert!(wfc_solve(&pipes, 200, 200, 1, 100).is_none()); // over cell cap
    }

    fn cone_field(size: u32) -> HeightField {
        let mut heights = Vec::new();
        let c = (size - 1) as f64 / 2.0;
        for y in 0..size {
            for x in 0..size {
                let d = ((x as f64 - c).powi(2) + (y as f64 - c).powi(2)).sqrt();
                heights.push((c - d).max(0.0));
            }
        }
        HeightField::new(size, size, heights).unwrap()
    }

    #[test]
    fn terrain_stats_and_sample() {
        let field = cone_field(33);
        let stats = terrain_stats(&field).unwrap();
        assert!(stats.max > 15.0 && stats.min == 0.0);
        assert!(stats.mean_slope > 0.3 && stats.mean_slope < 1.2);
        assert!(stats.max_slope <= 1.5);
        let centre = field.sample(16.0, 16.0).unwrap();
        assert!((centre - stats.max).abs() < 1e-9);
        assert!(field.sample(f64::NAN, 0.0).is_none());
        // Clamped sampling at the border.
        assert!(field.sample(-100.0, 999.0).is_some());
        // From canvas.
        let img = gray(16, 16, |x, y| x * 8 + y * 4);
        let from_img = HeightField::from_canvas(&img, 10.0).unwrap();
        assert_eq!(from_img.heights.len(), 256);
        assert!(HeightField::from_canvas(&img, -1.0).is_none());
        assert!(HeightField::new(2, 2, vec![0.0, f64::INFINITY, 1.0, 2.0]).is_none());
        assert!(HeightField::new(2, 2, vec![0.0; 3]).is_none());
    }

    #[test]
    fn terrain_fill_pits_and_flow() {
        // Bowl with a pit in the middle of a slope: filling
        // raises the pit to its spill level.
        let mut heights = vec![0.0f64; 25];
        for y in 0..5 {
            for x in 0..5 {
                heights[y * 5 + x] = 10.0 - x as f64; // slopes down east
            }
        }
        heights[2 * 5 + 2] = 0.0; // deep pit
        let field = HeightField::new(5, 5, heights).unwrap();
        let filled = fill_pits(&field).unwrap();
        for (a, b) in filled.heights.iter().zip(field.heights.iter()) {
            assert!(a >= b, "filled {a} < original {b}");
        }
        // Spill is through the eastern rim at height 7 (x=3).
        assert!((filled.heights[2 * 5 + 2] - 7.0).abs() < 1e-9);
        // Flow on a plane sloping east: the east edge collects.
        let plane =
            HeightField::new(10, 4, (0..40).map(|i| 20.0 - (i % 10) as f64).collect()).unwrap();
        let accum = flow_accumulation(&plane).unwrap();
        // Each row: west cell accumulates 1, east cell 10.
        assert!((accum[0] - 1.0).abs() < 1e-9);
        assert!((accum[9] - 10.0).abs() < 1e-9);
        // Cone: centre is a peak, accumulation there is 1 and
        // border cells collect more.
        let cone = cone_field(33);
        let accum = flow_accumulation(&cone).unwrap();
        assert!((accum[16 * 33 + 16] - 1.0).abs() < 1e-9);
        assert!(accum.iter().cloned().fold(0.0, f64::max) > 5.0);
        // Rivers render.
        let rivers = render_rivers(&cone, 20.0).unwrap();
        assert_eq!((rivers.width, rivers.height), (33, 33));
    }

    #[test]
    fn terrain_erosion() {
        let cone = cone_field(41);
        let before = terrain_stats(&cone).unwrap();
        // Thermal: conserves material, reduces max slope.
        let thermal = thermal_erosion(&cone, 0.2, 0.5, 60).unwrap();
        let sum_before: f64 = cone.heights.iter().sum();
        let sum_after: f64 = thermal.heights.iter().sum();
        assert!((sum_before - sum_after).abs() < 1e-6);
        let after = terrain_stats(&thermal).unwrap();
        assert!(after.max_slope < before.max_slope);
        assert!(after.max < before.max);
        // Hydraulic: moves sediment, lowers the peak, and is
        // deterministic.
        let spec = HydraulicSpec {
            droplets: 4_000,
            ..HydraulicSpec::default()
        };
        let (eroded, moved) = hydraulic_erosion(&cone, &spec, 11).unwrap();
        assert!(moved > 0.0);
        let eroded_stats = terrain_stats(&eroded).unwrap();
        // Deposition only returns eroded sediment, so total
        // material cannot increase (droplets carry some away).
        let eroded_sum: f64 = eroded.heights.iter().sum();
        assert!(
            eroded_sum <= sum_before + 1e-6,
            "{eroded_sum} > {sum_before}"
        );
        assert!(eroded_stats.max <= before.max + 1.0);
        assert!(eroded
            .heights
            .iter()
            .zip(cone.heights.iter())
            .any(|(a, b)| (a - b).abs() > 1e-6));
        let (again, _) = hydraulic_erosion(&cone, &spec, 11).unwrap();
        assert_eq!(eroded.heights, again.heights);
        // Hillshade + tint render.
        let shade = hillshade(&cone, 315.0, 45.0, 1.0).unwrap();
        assert!(shade.iter().all(|&s| (0.0..=1.0).contains(&s)));
        // NW-facing slope brighter than SE-facing under NW sun.
        assert!(shade[16 * 41 + 8] > shade[16 * 41 + 32]);
        let tint = render_terrain(&cone, 0.1).unwrap();
        assert_eq!((tint.width, tint.height), (41, 41));
        // Hostile parameters.
        assert!(thermal_erosion(&cone, -1.0, 0.5, 10).is_none());
        assert!(thermal_erosion(&cone, 0.2, 0.0, 10).is_none());
        assert!(thermal_erosion(&cone, 0.2, 0.5, MAX_THERMAL_PASSES + 1).is_none());
        let bad_spec = HydraulicSpec {
            inertia: 1.5,
            ..spec
        };
        assert!(hydraulic_erosion(&cone, &bad_spec, 1).is_none());
        assert!(hillshade(&cone, 0.0, 91.0, 1.0).is_none());
        assert!(render_terrain(&cone, 1.5).is_none());
    }

    #[test]
    fn cloth_hangs_and_stretches_little() {
        let (w, h) = (16u32, 12u32);
        let mut pinned = vec![false; (w * h) as usize];
        for x in 0..w as usize {
            pinned[x] = true; // pin the top row
        }
        let spec = ClothSpec {
            steps: 240,
            wind: [0.0, 0.0, 0.0],
            iterations: 4,
            ..ClothSpec::default()
        };
        let cloth = simulate_cloth(w, h, &pinned, &spec).unwrap();
        assert!(cloth.mean_strain < 0.05, "strain {}", cloth.mean_strain);
        assert!(cloth.max_strain < 0.2, "max strain {}", cloth.max_strain);
        // Pinned row unmoved; bottom row hangs below start
        // plane extent but not through the floor of physics:
        // it stays near rest length (11 * spacing below top).
        assert_eq!(cloth.positions[0], [0.0, 0.0, 0.0]);
        let bottom_y = cloth.positions[((h - 1) * w) as usize][1];
        assert!(bottom_y < -0.9 && bottom_y > -1.3, "bottom {bottom_y}");
        // Wind blows the free edge in +z.
        let windy = ClothSpec {
            wind: [0.0, 0.0, 6.0],
            ..spec
        };
        let blown = simulate_cloth(w, h, &pinned, &windy).unwrap();
        let mean_z: f64 =
            blown.positions.iter().map(|p| p[2]).sum::<f64>() / blown.positions.len() as f64;
        assert!(mean_z > 0.05, "mean z {mean_z}");
        // Sphere collision keeps particles outside.
        let draped = ClothSpec {
            sphere: Some(([0.75, -0.55, 0.0], 0.45)),
            steps: 240,
            ..spec
        };
        let over = simulate_cloth(w, h, &pinned, &draped).unwrap();
        for (i, p) in over.positions.iter().enumerate() {
            if !over.pinned[i] {
                let d = vlen(vsub(*p, [0.75, -0.55, 0.0]));
                assert!(d >= 0.45 - 1e-6, "particle {i} inside sphere d={d}");
            }
        }
        // Render.
        let img = render_cloth(&blown, 128, 96, [0.8, 0.3, 0.35], true).unwrap();
        assert_eq!((img.width, img.height), (128, 96));
        let mut colours: Vec<u32> = img.pixels.clone();
        colours.sort_unstable();
        colours.dedup();
        assert!(colours.len() > 5);
        // Hostile.
        assert!(simulate_cloth(w, h, &pinned[..10], &spec).is_none());
        let bad = ClothSpec { dt: 0.0, ..spec };
        assert!(simulate_cloth(w, h, &pinned, &bad).is_none());
        let bad2 = ClothSpec {
            damping: f64::NAN,
            ..spec
        };
        assert!(simulate_cloth(w, h, &pinned, &bad2).is_none());
    }

    #[test]
    fn fountain_physics() {
        let spec = FountainSpec {
            particles: 300,
            steps: 300,
            ..FountainSpec::default()
        };
        let result = simulate_fountain(&spec, 5).unwrap();
        assert_eq!(result.trails.len(), 300);
        assert_eq!(result.trails[0].len(), 301);
        // Launch ~6 u/s against gravity: apex near v^2/2g ~ 1.8
        // minus drag/spread; must be well above origin and
        // below the no-drag bound with max spread.
        assert!(result.max_height > 0.8, "apex {}", result.max_height);
        assert!(result.max_height < 3.2, "apex {}", result.max_height);
        // Floor respected; bounces happened over 5 seconds.
        for trail in &result.trails {
            for p in trail {
                assert!(p[1] >= spec.floor - 1e-9);
            }
        }
        assert!(result.bounces > 0);
        // Deterministic.
        let again = simulate_fountain(&spec, 5).unwrap();
        assert_eq!(result.trails[0], again.trails[0]);
        // No-drag, no-spread particle matches projectile math:
        // apex = v^2/(2g) within discretisation error.
        let clean = FountainSpec {
            particles: 1,
            steps: 240,
            spread: 0.0,
            drag: 0.0,
            velocity: [0.0, 9.8, 0.0],
            ..FountainSpec::default()
        };
        let shot = simulate_fountain(&clean, 1).unwrap();
        let expected = 9.8 * 9.8 / (2.0 * 9.8);
        assert!(
            (shot.max_height - expected).abs() < 0.15,
            "apex {} vs {expected}",
            shot.max_height
        );
        let img = render_fountain(&result, 128, 96).unwrap();
        assert_eq!((img.width, img.height), (128, 96));
        // Hostile.
        let bad = FountainSpec {
            particles: 0,
            ..spec
        };
        assert!(simulate_fountain(&bad, 1).is_none());
        let bad2 = FountainSpec {
            restitution: 1.5,
            ..spec
        };
        assert!(simulate_fountain(&bad2, 1).is_none());
    }

    fn two_cliques() -> WeightedGraph {
        // Two 8-cliques joined by one weak bridge.
        let mut edges = Vec::new();
        for a in 0..8 {
            for b in a + 1..8 {
                edges.push((a, b, 1.0));
                edges.push((a + 8, b + 8, 1.0));
            }
        }
        edges.push((7, 8, 0.05));
        WeightedGraph::from_edges(16, &edges).unwrap()
    }

    #[test]
    fn graph_pagerank_and_components() {
        // Star: centre must rank first.
        let mut edges = Vec::new();
        for leaf in 1..11 {
            edges.push((0, leaf, 1.0));
        }
        let star = WeightedGraph::from_edges(11, &edges).unwrap();
        let rank = pagerank(&star, 0.85, 1e-10).unwrap();
        let sum: f64 = rank.iter().sum();
        assert!((sum - 1.0).abs() < 1e-9);
        assert!(rank[0] > rank[1] * 2.0, "{rank:?}");
        assert!(rank[1..].iter().all(|&r| (r - rank[1]).abs() < 1e-12));
        // Dangling node handled.
        let with_isolated = WeightedGraph::from_edges(3, &[(0, 1, 1.0)]).unwrap();
        let rank = pagerank(&with_isolated, 0.85, 1e-12).unwrap();
        assert!((rank.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        assert!(rank[2] > 0.0 && rank[2] < rank[0]);
        let (labels, count) = with_isolated.components().unwrap();
        assert_eq!(count, 2);
        assert_eq!(labels[0], labels[1]);
        assert_ne!(labels[0], labels[2]);
        // Parallel edges merge.
        let merged = WeightedGraph::from_edges(2, &[(0, 1, 1.0), (1, 0, 2.0)]).unwrap();
        assert_eq!(merged.edge_count(), 1);
        assert!((merged.total_weight - 3.0).abs() < 1e-12);
        // Hostile edges.
        assert!(WeightedGraph::from_edges(2, &[(0, 0, 1.0)]).is_none());
        assert!(WeightedGraph::from_edges(2, &[(0, 5, 1.0)]).is_none());
        assert!(WeightedGraph::from_edges(2, &[(0, 1, f64::NAN)]).is_none());
        assert!(WeightedGraph::from_edges(2, &[(0, 1, -1.0)]).is_none());
        assert!(WeightedGraph::from_edges(0, &[]).is_none());
        assert!(pagerank(&star, 1.0, 1e-6).is_none());
    }

    #[test]
    fn graph_louvain_finds_cliques() {
        let graph = two_cliques();
        let result = louvain(&graph, 1.0).unwrap();
        assert_eq!(result.communities, 2, "{result:?}");
        assert!(result.labels[..8].iter().all(|&l| l == result.labels[0]));
        assert!(result.labels[8..].iter().all(|&l| l == result.labels[8]));
        assert_ne!(result.labels[0], result.labels[8]);
        assert!(result.modularity > 0.4, "Q {}", result.modularity);
        // Modularity of the trivial one-community partition is
        // ~0 and worse than Louvain's.
        let trivial = vec![0usize; 16];
        let q_trivial = modularity(&graph, &trivial, 1.0).unwrap();
        assert!(q_trivial.abs() < 1e-9, "Q trivial {q_trivial}");
        assert!(result.modularity > q_trivial);
        // Ring of cliques at higher resolution splits more.
        let fine = louvain(&graph, 4.0).unwrap();
        assert!(fine.communities >= 2);
        // Edgeless graph: singletons.
        let empty = WeightedGraph::from_edges(5, &[]).unwrap();
        let result = louvain(&empty, 1.0).unwrap();
        assert_eq!(result.communities, 5);
        assert!(louvain(&graph, 0.0).is_none());
        assert!(modularity(&graph, &[0; 3], 1.0).is_none());
    }

    #[test]
    fn graph_spectral_bisection() {
        let graph = two_cliques();
        let cut = spectral_bisection(&graph, 9).unwrap();
        // Sign partition separates the cliques.
        assert!(cut.side[..8].iter().all(|&s| s == cut.side[0]));
        assert!(cut.side[8..].iter().all(|&s| s == cut.side[8]));
        assert_ne!(cut.side[0], cut.side[8]);
        // Only the weak bridge is cut: ncut is tiny.
        assert!(cut.ncut < 0.01, "ncut {}", cut.ncut);
        assert!(cut.lambda2 > 0.0 && cut.lambda2 < 0.1);
        // Fiedler vector unit norm.
        let norm: f64 = cut.fiedler.iter().map(|v| v * v).sum::<f64>().sqrt();
        assert!((norm - 1.0).abs() < 1e-9);
        // Path graph: bisection splits near the middle.
        let path_edges: Vec<(usize, usize, f64)> = (0..19).map(|i| (i, i + 1, 1.0)).collect();
        let path = WeightedGraph::from_edges(20, &path_edges).unwrap();
        let cut = spectral_bisection(&path, 3).unwrap();
        let left = cut.side.iter().filter(|&&s| s).count();
        assert!((8..=12).contains(&left), "left side {left}");
        // Disconnected graph refused.
        let split = WeightedGraph::from_edges(4, &[(0, 1, 1.0), (2, 3, 1.0)]).unwrap();
        assert!(spectral_bisection(&split, 1).is_none());
        // ncut of trivial partition refused.
        assert!(normalized_cut(&graph, &[true; 16]).is_none());
    }

    #[test]
    fn graph_canvas_segmentation() {
        // Left half dark, right half bright.
        let img = gray(32, 24, |x, _| if x < 16 { 30 } else { 220 });
        let (rendered, result) = segment_canvas_louvain(&img, 0.05, 0.05).unwrap();
        assert_eq!((rendered.width, rendered.height), (32, 24));
        assert!(result.communities >= 2);
        // The two halves mostly carry different labels.
        let left_label = result.labels[12 * 32 + 4];
        let right_label = result.labels[12 * 32 + 28];
        assert_ne!(left_label, right_label);
        let left_purity = (0..24)
            .flat_map(|y| (0..16).map(move |x| (x, y)))
            .filter(|&(x, y)| result.labels[y * 32 + x] == left_label)
            .count();
        assert!(left_purity > 300, "purity {left_purity}/384");
        // Oversized canvas refused for grid graph.
        let big = gray(300, 300, |x, y| x + y);
        assert!(canvas_grid_graph(&big, 0.1).is_none());
        assert!(canvas_grid_graph(&img, 0.0).is_none());
        // Label render hostile.
        assert!(render_labels21(&[0, 1], 4, 4).is_none());
    }

    fn gp_samples() -> Vec<[f64; 3]> {
        // y = sin(x) * cos(y) on a jittered grid.
        let mut rng = Rng::new(21);
        let mut samples = Vec::new();
        for i in 0..6 {
            for j in 0..6 {
                let x = i as f64 * 0.8 + rng.unit() * 0.2;
                let y = j as f64 * 0.8 + rng.unit() * 0.2;
                samples.push([x, y, x.sin() * y.cos()]);
            }
        }
        samples
    }

    #[test]
    fn gp_interpolates_and_quantifies_uncertainty() {
        let samples = gp_samples();
        let spec = GpSpec {
            length_scale: 1.2,
            noise_variance: 1e-8,
            ..GpSpec::default()
        };
        let model = gp_fit(&samples, &spec).unwrap();
        assert_eq!(model.samples(), 36);
        // Near-exact at training points, low variance there.
        let queries: Vec<[f64; 2]> = samples.iter().map(|s| [s[0], s[1]]).collect();
        let preds = model.predict(&queries).unwrap();
        for (pred, sample) in preds.iter().zip(samples.iter()) {
            assert!(
                (pred.0 - sample[2]).abs() < 0.02,
                "pred {} vs {}",
                pred.0,
                sample[2]
            );
            assert!(pred.1 < 0.01, "var at data {}", pred.1);
        }
        // Far away: mean reverts to prior, variance to signal.
        let far = model.predict(&[[100.0, 100.0]]).unwrap();
        assert!(far[0].0.abs() < 0.05);
        assert!((far[0].1 - 1.0).abs() < 0.05);
        // Held-out accuracy on a fresh grid.
        let mut sq = 0.0;
        let mut count = 0;
        for i in 0..10 {
            for j in 0..10 {
                let x = 0.3 + i as f64 * 0.42;
                let y = 0.3 + j as f64 * 0.42;
                let pred = model.predict(&[[x, y]]).unwrap()[0].0;
                sq += (pred - x.sin() * y.cos()).powi(2);
                count += 1;
            }
        }
        let rmse = (sq / count as f64).sqrt();
        assert!(rmse < 0.15, "held-out rmse {rmse}");
        // LOO RMSE is in the same ballpark.
        let loo = gp_loo_rmse(&samples, &spec).unwrap();
        assert!(loo > 0.0 && loo < 0.5, "loo {loo}");
        // Other kernels fit too.
        for kernel in [GpKernel::Matern32, GpKernel::RationalQuadratic] {
            let m = gp_fit(&samples, &GpSpec { kernel, ..spec }).unwrap();
            assert!(m.log_marginal_likelihood.is_finite());
        }
    }

    #[test]
    fn gp_length_scale_selection_and_render() {
        let samples = gp_samples();
        let spec = GpSpec {
            length_scale: 0.3,
            noise_variance: 1e-6,
            ..GpSpec::default()
        };
        let base = gp_fit(&samples, &spec).unwrap();
        let selected = gp_select_length_scale(&samples, &spec).unwrap();
        assert!(
            selected.log_marginal_likelihood >= base.log_marginal_likelihood - 1e-9,
            "selected {} < base {}",
            selected.log_marginal_likelihood,
            base.log_marginal_likelihood
        );
        // Grid + renders.
        let (means, vars) = gp_grid(&selected, 0.0, 4.4, 0.0, 4.4, 32, 32).unwrap();
        assert_eq!(means.len(), 1024);
        assert!(vars.iter().all(|&v| v >= 0.0));
        let (mean_img, lo, hi) = render_gp(&selected, 0.0, 4.4, 0.0, 4.4, 48, 48, false).unwrap();
        assert_eq!((mean_img.width, mean_img.height), (48, 48));
        assert!(lo < 0.0 && hi > 0.0);
        let (unc_img, ulo, uhi) = render_gp(&selected, -2.0, 6.4, -2.0, 6.4, 48, 48, true).unwrap();
        assert_eq!((unc_img.width, unc_img.height), (48, 48));
        assert!(uhi > ulo);
        // Duplicate inputs with zero noise: jitter saves us.
        let dup = vec![[0.0, 0.0, 1.0], [0.0, 0.0, 1.0], [1.0, 0.0, 2.0]];
        let model = gp_fit(
            &dup,
            &GpSpec {
                noise_variance: 0.0,
                ..GpSpec::default()
            },
        )
        .unwrap();
        assert!(model.jitter > 0.0);
        // Hostile.
        assert!(gp_fit(&[], &spec).is_none());
        assert!(gp_fit(&[[0.0, 0.0, f64::NAN]], &spec).is_none());
        assert!(gp_fit(
            &samples,
            &GpSpec {
                length_scale: -1.0,
                ..spec
            }
        )
        .is_none());
        assert!(selected.predict(&[[f64::INFINITY, 0.0]]).is_none());
        assert!(gp_grid(&selected, 1.0, 1.0, 0.0, 1.0, 8, 8).is_none());
        let too_many: Vec<[f64; 3]> = (0..MAX_GP_SAMPLES + 1)
            .map(|i| [i as f64, 0.0, 0.0])
            .collect();
        assert!(gp_fit(&too_many, &spec).is_none());
    }

    #[test]
    fn hostile_canvases_and_caps() {
        let forged = Canvas {
            width: 100,
            height: 100,
            pixels: vec![0; 10],
        };
        assert!(HeightField::from_canvas(&forged, 1.0).is_none());
        assert!(canvas_grid_graph(&forged, 0.1).is_none());
        assert!(segment_canvas_louvain(&forged, 0.1, 1.0).is_none());
        // Work-cap arithmetic refuses absurd products.
        assert!(!work_ok(&[4096 * 4096, 64, 64]));
        assert!(work_ok(&[1024, 1024]));
        // Cloth over particle cap.
        let pinned = vec![false; 600 * 600];
        assert!(simulate_cloth(600, 600, &pinned, &ClothSpec::default()).is_none());
        // Fountain trail-storage cap.
        let huge = FountainSpec {
            particles: MAX_FOUNTAIN_PARTICLES,
            steps: MAX_PHYSICS_STEPS,
            ..FountainSpec::default()
        };
        assert!(simulate_fountain(&huge, 1).is_none());
    }
}
