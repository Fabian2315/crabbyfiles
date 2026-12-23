//! Leap-23 agents: agent-based generative systems — Reynolds
//! boids flocking, the Jones Physarum (slime mould) agent /
//! trail model, and diffusion-limited aggregation (DLA).
//!
//! Not repeated: Gray-Scott reaction-diffusion and Life-like
//! cellular automata (`leap20`), Verlet cloth / particles
//! (`leap21`), Poisson-disk stippling (`leap15`), procedural
//! noise (`procedural`). Those evolve fields, constraints,
//! point sets, or noise; nothing in the crate simulated
//! autonomous agents with local sensing rules, a deposit /
//! decay trail steered by its own agents, or random-walk
//! aggregation onto a growing cluster.
//!
//! - **Boids**: separation / alignment / cohesion, toroidal
//!   (minimum-image) distances when wrapping, soft wall
//!   steering plus reflective folding otherwise, clamped
//!   speed, flock metrics.
//! - **Physarum**: central-disc agents sense heading ± sensor
//!   angle, steer to the strongest reading (random left/right
//!   when both sides beat the centre), move, deposit; trail
//!   optionally diffuses (3×3 blur) and decays; toroidal wrap.
//! - **DLA**: walkers spawn around a centre seed, random-walk
//!   the 4-neighbour lattice, stick with configurable
//!   probability; insertion order (`age`) recorded for
//!   growth-gradient rendering; mass–radius dimension estimate.
//!
//! Hardening as in earlier leaps: public entries re-validate
//! inputs (forged structs, mismatched lengths, non-finite /
//! out-of-range floats refused with `None` / `false`), caps
//! charged *before* the work they bound (boids `count²·steps`,
//! Physarum `agents·steps + pixels·steps`, DLA walk budget),
//! checked size arithmetic, explicit iteration, deterministic
//! seeds (own xorshift64*), pure std, no network.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

pub const MAX_LEAP23_AGENTS_PIXELS: usize = 4_194_304; // grid/canvas pixel cap
pub const MAX_LEAP23_AGENTS_WORK: usize = 134_217_728; // checked work budget
pub const MAX_LEAP23_AGENTS_DIM: u32 = 8192; // matches the canvas dimension cap
pub const MAX_BOIDS: usize = 4096;
pub const MAX_BOID_STEPS: u32 = 100_000;
pub const MAX_BOID_COORD: f64 = 1_000_000.0; // world extent / coordinate cap
pub const MAX_BOID_WEIGHT: f64 = 1000.0;
pub const MAX_BOID_SPEED: f64 = 1_000_000.0;
pub const MAX_PHYSARUM_AGENTS: usize = 262_144;
pub const MAX_PHYSARUM_STEPS: u32 = 100_000;
pub const MAX_PHYSARUM_TRAIL: f64 = 1_000_000_000.0; // trail clamp (no overflow)
pub const MAX_DLA_PARTICLES: usize = MAX_LEAP23_AGENTS_PIXELS;
pub const MAX_DLA_STEPS: u64 = MAX_LEAP23_AGENTS_WORK as u64;

/// Finite and within `[lo, hi]` (NaN fails both comparisons).
fn between(v: f64, lo: f64, hi: f64) -> bool {
    v.is_finite() && v >= lo && v <= hi
}

/// Checked product of work factors against the work budget.
fn work_ok(factors: &[usize]) -> bool {
    let mut acc: usize = 1;
    for &f in factors {
        match acc.checked_mul(f.max(1)) {
            Some(v) if v <= MAX_LEAP23_AGENTS_WORK => acc = v,
            _ => return false,
        }
    }
    true
}

/// Validate a grid / canvas size against the pixel cap.
fn valid_dims(width: u32, height: u32) -> Option<(usize, usize, usize)> {
    if !(1..=MAX_LEAP23_AGENTS_DIM).contains(&width)
        || !(1..=MAX_LEAP23_AGENTS_DIM).contains(&height)
    {
        return None;
    }
    let (w, h) = (width as usize, height as usize);
    let n = w.checked_mul(h)?;
    (n <= MAX_LEAP23_AGENTS_PIXELS).then_some((w, h, n))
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

/// Wrap a coordinate into `[0, extent)` (toroidal world).
fn wrap_coord(v: f64, extent: f64) -> f64 {
    let r = v.rem_euclid(extent);
    // rem_euclid can round up to the extent itself.
    if r >= extent {
        r - extent
    } else {
        r.max(0.0)
    }
}

/// Fold into `[0, extent]` by reflection, flipping the
/// velocity component on odd crossings; keeps bounded boids
/// in bounds even for huge `dt · speed`.
fn fold_coord(v: f64, vel: f64, extent: f64) -> (f64, f64) {
    let period = 2.0 * extent;
    let r = v.rem_euclid(period);
    if r <= extent {
        (r, vel)
    } else {
        (period - r, -vel)
    }
}

/// Per-channel ARGB blend; `t` is clamped to `[0, 1]`.
fn blend(a: u32, b: u32, t: f64) -> u32 {
    // Premultiplied interpolation: stored RGB under alpha 0
    // is invisible and must not lighten the result, and an
    // alpha-0 result is canonical transparent black.
    let t = if t.is_nan() { 0.0 } else { t.clamp(0.0, 1.0) };
    let premul = |c: u32| -> [f64; 4] {
        let alpha = (c >> 24) as f64;
        [
            alpha,
            ((c >> 16) & 0xff) as f64 * alpha / 255.0,
            ((c >> 8) & 0xff) as f64 * alpha / 255.0,
            (c & 0xff) as f64 * alpha / 255.0,
        ]
    };
    let (pa, pb) = (premul(a), premul(b));
    let mut mixed = [0f64; 4];
    for i in 0..4 {
        mixed[i] = pa[i] + (pb[i] - pa[i]) * t;
    }
    let alpha = mixed[0].round().clamp(0.0, 255.0) as u32;
    if alpha == 0 {
        return 0;
    }
    let channel = |v: f64| (v * 255.0 / mixed[0]).round().clamp(0.0, 255.0) as u32;
    (alpha << 24) | (channel(mixed[1]) << 16) | (channel(mixed[2]) << 8) | channel(mixed[3])
}

/// Final consistency gate for rendered canvases.
fn finish_canvas(mut canvas: Canvas) -> Option<Canvas> {
    // Rendered alpha-0 pixels are canonical transparent
    // black whatever bg/colour they came from.
    for px in &mut canvas.pixels {
        if *px >> 24 == 0 {
            *px = 0;
        }
    }
    (is_consistent_canvas(&canvas) && canvas.pixels.len() <= MAX_LEAP23_AGENTS_PIXELS)
        .then_some(canvas)
}

// --- Reynolds boids ---

/// Boid parameters: `count` boids in a `width` × `height`
/// world; neighbours within `perception_radius` drive
/// alignment/cohesion, those within `separation_radius` also
/// separation (each scaled by its weight). Speeds clamp to
/// `[min_speed, max_speed]`, `dt` is the step, `wrap` selects
/// toroidal boundaries over bounded walls.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BoidSpec {
    pub count: usize,
    pub width: f64,
    pub height: f64,
    pub perception_radius: f64,
    pub separation_radius: f64,
    pub separation_weight: f64,
    pub alignment_weight: f64,
    pub cohesion_weight: f64,
    pub max_speed: f64,
    pub min_speed: f64,
    pub dt: f64,
    pub steps: u32,
    pub wrap: bool,
}

impl BoidSpec {
    /// Ranges finite and in bounds, and `count² · steps`
    /// (the O(n²) neighbour search) within the work budget.
    pub fn validate(&self) -> bool {
        let pos = |v: f64, hi: f64| between(v, f64::MIN_POSITIVE, hi);
        (1..=MAX_BOIDS).contains(&self.count)
            && pos(self.width, MAX_BOID_COORD)
            && pos(self.height, MAX_BOID_COORD)
            && pos(self.perception_radius, 2.0 * MAX_BOID_COORD)
            && pos(self.separation_radius, 2.0 * MAX_BOID_COORD)
            && between(self.separation_weight, 0.0, MAX_BOID_WEIGHT)
            && between(self.alignment_weight, 0.0, MAX_BOID_WEIGHT)
            && between(self.cohesion_weight, 0.0, MAX_BOID_WEIGHT)
            && between(self.min_speed, 0.0, MAX_BOID_SPEED)
            && between(self.max_speed, self.min_speed, MAX_BOID_SPEED)
            && between(self.dt, 1e-6, 1000.0)
            && self.steps <= MAX_BOID_STEPS
            && work_ok(&[self.count, self.count, self.steps.max(1) as usize])
    }
}

/// A flock snapshot: parallel `positions` / `velocities`
/// (x, y pairs) inside a `width` × `height` world.
#[derive(Clone, Debug, PartialEq)]
pub struct BoidFlock {
    pub positions: Vec<(f64, f64)>,
    pub velocities: Vec<(f64, f64)>,
    pub width: f64,
    pub height: f64,
}

impl BoidFlock {
    /// Equal non-empty lengths within the boid cap, finite
    /// extents, positions inside the world (small border
    /// tolerance), velocity components within the speed cap.
    pub fn validate(&self) -> bool {
        let n = self.positions.len();
        if n == 0
            || n > MAX_BOIDS
            || n != self.velocities.len()
            || !between(self.width, f64::MIN_POSITIVE, MAX_BOID_COORD)
            || !between(self.height, f64::MIN_POSITIVE, MAX_BOID_COORD)
        {
            return false;
        }
        let tol = 1e-6;
        self.positions.iter().all(|&(x, y)| {
            between(x, -tol, self.width + tol) && between(y, -tol, self.height + tol)
        }) && self.velocities.iter().all(|&(vx, vy)| {
            between(vx, -MAX_BOID_SPEED, MAX_BOID_SPEED)
                && between(vy, -MAX_BOID_SPEED, MAX_BOID_SPEED)
        })
    }
}

/// One integration step, in place; inputs pre-validated and
/// sharing world dimensions.
fn step_boids_inner(flock: &mut BoidFlock, spec: &BoidSpec) {
    let n = flock.positions.len();
    let (w, h) = (spec.width, spec.height);
    let perception2 = spec.perception_radius * spec.perception_radius;
    let separation2 = spec.separation_radius * spec.separation_radius;
    let mut accel = vec![(0.0f64, 0.0f64); n];
    for i in 0..n {
        let (xi, yi) = flock.positions[i];
        let (mut sep, mut ali, mut coh) = ((0.0, 0.0), (0.0, 0.0), (0.0, 0.0));
        let mut neighbours = 0usize;
        for j in 0..n {
            if j == i {
                continue;
            }
            let (mut dx, mut dy) = (flock.positions[j].0 - xi, flock.positions[j].1 - yi);
            if spec.wrap {
                // Minimum-image convention on the torus.
                dx -= w * (dx / w).round();
                dy -= h * (dy / h).round();
            }
            let d2 = dx * dx + dy * dy;
            if d2 > perception2 {
                continue;
            }
            neighbours += 1;
            ali.0 += flock.velocities[j].0;
            ali.1 += flock.velocities[j].1;
            coh.0 += dx;
            coh.1 += dy;
            if d2 <= separation2 {
                if d2 > 1e-12 {
                    sep.0 -= dx / d2; // inverse-square repulsion
                    sep.1 -= dy / d2;
                } else {
                    // Coincident boids: deterministic
                    // pseudo-direction. Denominator floored
                    // (proof round 8): a MIN_POSITIVE
                    // separation radius times a large
                    // weight overflowed accel to inf, and
                    // the speed clamp turned inf into NaN
                    // velocities returned as Some.
                    let angle = 2.399_963 * (i * n + j) as f64;
                    let push = 1.0 / spec.separation_radius.max(1e-6);
                    sep.0 += angle.cos() * push;
                    sep.1 += angle.sin() * push;
                }
            }
        }
        let mut a = (
            spec.separation_weight * sep.0,
            spec.separation_weight * sep.1,
        );
        if neighbours > 0 {
            let inv = 1.0 / neighbours as f64;
            a.0 += spec.alignment_weight * (ali.0 * inv - flock.velocities[i].0)
                + spec.cohesion_weight * coh.0 * inv;
            a.1 += spec.alignment_weight * (ali.1 * inv - flock.velocities[i].1)
                + spec.cohesion_weight * coh.1 * inv;
        }
        if !spec.wrap {
            // Soft wall steering ramping up inside a margin;
            // the reflective fold below is the hard guarantee.
            let margin = (0.25 * w.min(h)).min(spec.perception_radius).max(1e-9);
            let strength = spec.max_speed.max(1.0) / spec.dt;
            let steer = |p: f64, extent: f64| -> f64 {
                if p < margin {
                    strength * ((margin - p) / margin).clamp(0.0, 1.0)
                } else if p > extent - margin {
                    -strength * ((p - (extent - margin)) / margin).clamp(0.0, 1.0)
                } else {
                    0.0
                }
            };
            a.0 += steer(xi, w);
            a.1 += steer(yi, h);
        }
        // Never let a non-finite acceleration reach the
        // integrator (inverse-square separation at tiny
        // distances can still overflow with max weight).
        accel[i] = (
            if a.0.is_finite() { a.0 } else { 0.0 },
            if a.1.is_finite() { a.1 } else { 0.0 },
        );
    }
    for i in 0..n {
        let (mut vx, mut vy) = flock.velocities[i];
        vx += accel[i].0 * spec.dt;
        vy += accel[i].1 * spec.dt;
        if !vx.is_finite() || !vy.is_finite() {
            vx = 0.0;
            vy = 0.0;
        }
        let speed = vx.hypot(vy);
        if speed > spec.max_speed {
            vx *= spec.max_speed / speed;
            vy *= spec.max_speed / speed;
        } else if speed < spec.min_speed {
            if speed > 1e-12 {
                vx *= spec.min_speed / speed;
                vy *= spec.min_speed / speed;
            } else {
                // Stationary but a minimum speed is required:
                // relaunch along a deterministic heading.
                let angle = 2.399_963 * i as f64;
                vx = angle.cos() * spec.min_speed;
                vy = angle.sin() * spec.min_speed;
            }
        }
        let (x, y) = flock.positions[i];
        let (nx, ny) = (x + vx * spec.dt, y + vy * spec.dt);
        if spec.wrap {
            flock.positions[i] = (wrap_coord(nx, w), wrap_coord(ny, h));
            flock.velocities[i] = (vx, vy);
        } else {
            let (fx, fvx) = fold_coord(nx, vx, w);
            let (fy, fvy) = fold_coord(ny, vy, h);
            flock.positions[i] = (fx, fy);
            flock.velocities[i] = (fvx, fvy);
        }
    }
}

/// Simulate from a seeded random start: uniform positions and
/// headings, speeds uniform in `[min_speed, max_speed]`.
/// Deterministic for `(spec, seed)`; `None` if spec invalid.
pub fn simulate_boids(spec: &BoidSpec, seed: u64) -> Option<BoidFlock> {
    if !spec.validate() {
        return None;
    }
    let mut rng = Rng::new(seed);
    let mut positions = Vec::with_capacity(spec.count);
    let mut velocities = Vec::with_capacity(spec.count);
    for _ in 0..spec.count {
        positions.push((rng.unit() * spec.width, rng.unit() * spec.height));
        let angle = rng.unit() * std::f64::consts::TAU;
        let speed = spec.min_speed + rng.unit() * (spec.max_speed - spec.min_speed);
        velocities.push((angle.cos() * speed, angle.sin() * speed));
    }
    let mut flock = BoidFlock {
        positions,
        velocities,
        width: spec.width,
        height: spec.height,
    };
    for _ in 0..spec.steps {
        step_boids_inner(&mut flock, spec);
    }
    flock.validate().then_some(flock)
}

/// Advance a caller flock by one step. Both inputs are
/// re-validated and world dimensions must match.
/// `spec.count` / `spec.steps` are validated but ignored:
/// the flock's own length is what steps.
pub fn step_boids(flock: &BoidFlock, spec: &BoidSpec) -> Option<BoidFlock> {
    if !flock.validate()
        || !spec.validate()
        || (flock.width, flock.height) != (spec.width, spec.height)
    {
        return None;
    }
    let mut next = flock.clone();
    step_boids_inner(&mut next, spec);
    next.validate().then_some(next)
}

/// Flock summary: `polarisation` is |mean unit velocity| in
/// `[0, 1]` (stationary boids contribute zero),
/// `mean_nearest_neighbour` is 0 for a lone boid,
/// `cluster_count` counts components linked within the query
/// radius, `spread` is RMS distance to the centroid.
/// Distances are plain Euclidean (not toroidal).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FlockMetrics {
    pub polarisation: f64,
    pub mean_speed: f64,
    pub mean_nearest_neighbour: f64,
    pub cluster_count: usize,
    pub spread: f64,
}

/// Compute [`FlockMetrics`], linking clusters within
/// `cluster_radius`. O(n²), capped by the boid cap.
pub fn flock_metrics(flock: &BoidFlock, cluster_radius: f64) -> Option<FlockMetrics> {
    if !flock.validate() || !between(cluster_radius, 0.0, 2.0 * MAX_BOID_COORD) {
        return None;
    }
    let n = flock.positions.len();
    let (mut unit, mut speed_sum) = ((0.0, 0.0), 0.0);
    for &(vx, vy) in &flock.velocities {
        let speed = vx.hypot(vy);
        speed_sum += speed;
        if speed > 1e-12 {
            unit.0 += vx / speed;
            unit.1 += vy / speed;
        }
    }
    let centroid = (
        flock.positions.iter().map(|p| p.0).sum::<f64>() / n as f64,
        flock.positions.iter().map(|p| p.1).sum::<f64>() / n as f64,
    );
    let spread = (flock
        .positions
        .iter()
        .map(|p| (p.0 - centroid.0).powi(2) + (p.1 - centroid.1).powi(2))
        .sum::<f64>()
        / n as f64)
        .sqrt();
    // Pairwise nearest neighbours + union-find clusters.
    let mut nearest = vec![f64::INFINITY; n];
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    for i in 0..n {
        for j in (i + 1)..n {
            let d = (flock.positions[j].0 - flock.positions[i].0)
                .hypot(flock.positions[j].1 - flock.positions[i].1);
            nearest[i] = nearest[i].min(d);
            nearest[j] = nearest[j].min(d);
            if d <= cluster_radius {
                let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
                if ri != rj {
                    parent[ri] = rj;
                }
            }
        }
    }
    Some(FlockMetrics {
        polarisation: (unit.0.hypot(unit.1) / n as f64).clamp(0.0, 1.0),
        mean_speed: speed_sum / n as f64,
        mean_nearest_neighbour: if n > 1 {
            nearest.iter().sum::<f64>() / n as f64
        } else {
            0.0
        },
        cluster_count: (0..n).filter(|&i| find(&mut parent, i) == i).count(),
        spread,
    })
}

/// Plot one pixel if inside the canvas.
fn plot(canvas: &mut Canvas, x: i64, y: i64, colour: u32) {
    if x >= 0 && y >= 0 && x < canvas.width as i64 && y < canvas.height as i64 {
        canvas.pixels[y as usize * canvas.width as usize + x as usize] = colour;
    }
}

/// Render dots with a short heading line along each velocity,
/// scaled from flock bounds onto a `width` × `height` canvas.
pub fn render_boids(flock: &BoidFlock, w: u32, h: u32, bg: u32, colour: u32) -> Option<Canvas> {
    if !flock.validate() {
        return None;
    }
    let (cw, ch, _) = valid_dims(w, h)?;
    let mut canvas = Canvas::new(w, h, bg);
    for (i, &(x, y)) in flock.positions.iter().enumerate() {
        let px = (x / flock.width * (cw - 1) as f64).round() as i64;
        let py = (y / flock.height * (ch - 1) as f64).round() as i64;
        let (vx, vy) = flock.velocities[i];
        let speed = vx.hypot(vy);
        if speed > 1e-12 {
            let (hx, hy) = (px as f64 + vx / speed * 6.0, py as f64 + vy / speed * 6.0);
            let steps = ((hx - px as f64).abs().max((hy - py as f64).abs()).ceil() as i64).max(1);
            for s in 0..=steps {
                let t = s as f64 / steps as f64;
                let lx = (px as f64 + (hx - px as f64) * t).round() as i64;
                let ly = (py as f64 + (hy - py as f64) * t).round() as i64;
                plot(&mut canvas, lx, ly, colour);
            }
        }
        plot(&mut canvas, px, py, colour);
    }
    finish_canvas(canvas)
}

// --- Physarum (Jones agent / trail model) ---

/// Physarum parameters on a `width` × `height` trail grid:
/// agents sense at `sensor_distance` ahead at heading and
/// heading ± `sensor_angle_deg`, turn by `turn_angle_deg`,
/// move `step_size`, add `deposit` to their landing cell;
/// each step the trail optionally diffuses and is multiplied
/// by `decay` in `[0, 1]` (1 keeps it forever).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PhysarumSpec {
    pub width: u32,
    pub height: u32,
    pub agents: usize,
    pub steps: u32,
    pub sensor_angle_deg: f64,
    pub sensor_distance: f64,
    pub turn_angle_deg: f64,
    pub step_size: f64,
    pub deposit: f64,
    pub decay: f64,
    pub diffuse: bool,
}

impl PhysarumSpec {
    /// Ranges in bounds and `agents · steps + pixels · steps`
    /// within the work budget.
    pub fn validate(&self) -> bool {
        let Some((_, _, pixels)) = valid_dims(self.width, self.height) else {
            return false;
        };
        let work = self.agents.checked_mul(self.steps as usize).and_then(|a| {
            pixels
                .checked_mul(self.steps as usize)
                .and_then(|g| a.checked_add(g))
        });
        (1..=MAX_PHYSARUM_AGENTS).contains(&self.agents)
            && self.steps <= MAX_PHYSARUM_STEPS
            && between(self.sensor_angle_deg, 0.0, 180.0)
            && between(self.turn_angle_deg, 0.0, 180.0)
            && between(self.sensor_distance, f64::MIN_POSITIVE, 4096.0)
            && between(self.step_size, f64::MIN_POSITIVE, 1024.0)
            && between(self.deposit, 0.0, 1_000_000.0)
            && between(self.decay, 0.0, 1.0)
            && work.map_or(false, |s| s <= MAX_LEAP23_AGENTS_WORK)
    }
}

/// Physarum outcome: row-major `trail` field (finite,
/// non-negative) and final agents `(x, y, heading_rad)`.
#[derive(Clone, Debug, PartialEq)]
pub struct PhysarumResult {
    pub width: u32,
    pub height: u32,
    pub trail: Vec<f64>,
    pub agents: Vec<(f64, f64, f64)>,
}

impl PhysarumResult {
    /// Grid within caps, trail length/values consistent,
    /// agents inside the grid with finite headings.
    pub fn validate(&self) -> bool {
        let Some((w, h, pixels)) = valid_dims(self.width, self.height) else {
            return false;
        };
        self.trail.len() == pixels
            && (1..=MAX_PHYSARUM_AGENTS).contains(&self.agents.len())
            && self
                .trail
                .iter()
                .all(|&v| between(v, 0.0, MAX_PHYSARUM_TRAIL))
            && self.agents.iter().all(|&(x, y, heading)| {
                between(x, -1e-6, w as f64 + 1e-6)
                    && between(y, -1e-6, h as f64 + 1e-6)
                    && between(heading, -1_000_000.0, 1_000_000.0)
            })
    }
}

/// Simulate Physarum. Agents start in a central disc of
/// radius `min(width, height) / 4` with uniform headings.
/// Per step agents act sequentially (later agents sense
/// earlier same-step deposits): sense nearest trail cell at
/// heading ± sensor angle (toroidal wrap), steer by the
/// Jones rule, move with wrap, deposit; then diffuse (if
/// enabled) and decay. Headings stay in `[0, 2π)`.
/// Deterministic for `(spec, seed)`; `None` if invalid.
pub fn simulate_physarum(spec: &PhysarumSpec, seed: u64) -> Option<PhysarumResult> {
    if !spec.validate() {
        return None;
    }
    let (w, h, pixels) = valid_dims(spec.width, spec.height)?;
    let mut rng = Rng::new(seed);
    let centre = (w as f64 / 2.0, h as f64 / 2.0);
    let disc_radius = (w.min(h) as f64 / 4.0).max(0.25);
    let mut agents: Vec<(f64, f64, f64)> = Vec::with_capacity(spec.agents);
    for _ in 0..spec.agents {
        let angle = rng.unit() * std::f64::consts::TAU;
        let r = disc_radius * rng.unit().sqrt();
        agents.push((
            wrap_coord(centre.0 + angle.cos() * r, w as f64),
            wrap_coord(centre.1 + angle.sin() * r, h as f64),
            rng.unit() * std::f64::consts::TAU,
        ));
    }
    let mut trail = vec![0.0f64; pixels];
    let mut scratch = if spec.diffuse {
        vec![0.0f64; pixels]
    } else {
        Vec::new()
    };
    let sensor_angle = spec.sensor_angle_deg.to_radians();
    let turn_angle = spec.turn_angle_deg.to_radians();
    // Nearest-cell toroidal trail sample.
    let sample = |trail: &[f64], x: f64, y: f64, heading: f64| -> f64 {
        let sx = wrap_coord(x + heading.cos() * spec.sensor_distance, w as f64);
        let sy = wrap_coord(y + heading.sin() * spec.sensor_distance, h as f64);
        trail[(sy.floor() as usize % h) * w + (sx.floor() as usize % w)]
    };
    for _ in 0..spec.steps {
        for agent in agents.iter_mut() {
            let (x, y, heading) = *agent;
            let centre_v = sample(&trail, x, y, heading);
            let left_v = sample(&trail, x, y, heading + sensor_angle);
            let right_v = sample(&trail, x, y, heading - sensor_angle);
            let mut new_heading = heading;
            if centre_v > left_v && centre_v > right_v {
                // Straight ahead strongest: keep heading.
            } else if centre_v < left_v && centre_v < right_v {
                // Both sides beat the centre: random turn.
                new_heading += if rng.unit() < 0.5 {
                    turn_angle
                } else {
                    -turn_angle
                };
            } else if left_v > right_v {
                new_heading += turn_angle;
            } else if right_v > left_v {
                new_heading -= turn_angle;
            }
            let nx = wrap_coord(x + new_heading.cos() * spec.step_size, w as f64);
            let ny = wrap_coord(y + new_heading.sin() * spec.step_size, h as f64);
            *agent = (nx, ny, new_heading.rem_euclid(std::f64::consts::TAU));
            let cell = &mut trail[(ny.floor() as usize % h) * w + (nx.floor() as usize % w)];
            *cell = (*cell + spec.deposit).min(MAX_PHYSARUM_TRAIL);
        }
        if spec.diffuse {
            for y in 0..h {
                let (y_up, y_down) = ((y + h - 1) % h, (y + 1) % h);
                for x in 0..w {
                    let (x_left, x_right) = ((x + w - 1) % w, (x + 1) % w);
                    let mut sum = 0.0;
                    for row in [y_up, y, y_down] {
                        sum +=
                            trail[row * w + x_left] + trail[row * w + x] + trail[row * w + x_right];
                    }
                    scratch[y * w + x] = sum / 9.0;
                }
            }
            std::mem::swap(&mut trail, &mut scratch);
        }
        if spec.decay != 1.0 {
            for v in trail.iter_mut() {
                *v *= spec.decay;
            }
        }
    }
    Some(PhysarumResult {
        width: spec.width,
        height: spec.height,
        trail,
        agents,
    })
}

/// Trail summary: `coverage_fraction` / `occupied_cells`
/// count cells above the caller's threshold.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PhysarumStats {
    pub coverage_fraction: f64,
    pub max_trail: f64,
    pub mean_trail: f64,
    pub occupied_cells: usize,
}

/// Compute [`PhysarumStats`] for cells with `trail > threshold`.
pub fn physarum_stats(result: &PhysarumResult, threshold: f64) -> Option<PhysarumStats> {
    if !result.validate() || !between(threshold, 0.0, MAX_PHYSARUM_TRAIL) {
        return None;
    }
    let (mut max_trail, mut sum, mut occupied_cells) = (0.0f64, 0.0f64, 0usize);
    for &v in &result.trail {
        max_trail = max_trail.max(v);
        sum += v;
        occupied_cells += (v > threshold) as usize;
    }
    Some(PhysarumStats {
        coverage_fraction: occupied_cells as f64 / result.trail.len() as f64,
        max_trail,
        mean_trail: sum / result.trail.len() as f64,
        occupied_cells,
    })
}

/// Render the trail at the grid's dimensions, blending
/// `bg` toward `colour` by `sqrt(trail / max_trail)`
/// so faint tendrils stay visible; zero trail is background.
pub fn render_physarum(result: &PhysarumResult, bg: u32, colour: u32) -> Option<Canvas> {
    if !result.validate() {
        return None;
    }
    let mut canvas = Canvas::new(result.width, result.height, bg);
    let max_trail = result.trail.iter().fold(0.0f64, |a, &v| a.max(v));
    if max_trail > 0.0 {
        for (px, &v) in canvas.pixels.iter_mut().zip(result.trail.iter()) {
            if v > 0.0 {
                *px = blend(bg, colour, (v / max_trail).sqrt());
            }
        }
    }
    finish_canvas(canvas)
}

// --- Diffusion-limited aggregation ---

/// DLA parameters: grow from the centre seed to
/// `target_particles` (including the seed) on a
/// `width` × `height` grid, sticking on contact with
/// probability `stickiness` per contact step, within a total
/// random-walk budget of `max_walker_steps`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DlaSpec {
    pub width: u32,
    pub height: u32,
    pub target_particles: usize,
    pub stickiness: f64,
    pub max_walker_steps: u64,
}

impl DlaSpec {
    /// Grid within caps, `1 <= target_particles <= pixels`,
    /// stickiness in `[0, 1]`, budget within the DLA cap.
    pub fn validate(&self) -> bool {
        let Some((_, _, pixels)) = valid_dims(self.width, self.height) else {
            return false;
        };
        (1..=pixels.min(MAX_DLA_PARTICLES)).contains(&self.target_particles)
            && between(self.stickiness, 0.0, 1.0)
            && self.max_walker_steps <= MAX_DLA_STEPS
    }
}

/// DLA outcome. `age` is row-major: `-1` empty, otherwise the
/// insertion index (`0` is the seed at `(seed_x, seed_y)`).
/// `radius_of_gyration` is the RMS particle distance from
/// the seed, `max_radius` the farthest, `steps_used` the
/// walk steps consumed.
#[derive(Clone, Debug, PartialEq)]
pub struct DlaResult {
    pub width: u32,
    pub height: u32,
    pub age: Vec<i64>,
    pub particle_count: usize,
    pub seed_x: u32,
    pub seed_y: u32,
    pub radius_of_gyration: f64,
    pub max_radius: f64,
    pub steps_used: u64,
}

/// Recompute `(count, radius_of_gyration, max_radius)`.
fn dla_radii(age: &[i64], w: usize, seed_x: u32, seed_y: u32) -> (usize, f64, f64) {
    let (mut count, mut sum_d2, mut max_d2) = (0usize, 0.0f64, 0.0f64);
    for (idx, &a) in age.iter().enumerate() {
        if a >= 0 {
            let d2 = ((idx % w) as f64 - seed_x as f64).powi(2)
                + ((idx / w) as f64 - seed_y as f64).powi(2);
            count += 1;
            sum_d2 += d2;
            max_d2 = max_d2.max(d2);
        }
    }
    let rg = if count > 0 {
        (sum_d2 / count as f64).sqrt()
    } else {
        0.0
    };
    (count, rg, max_d2.sqrt())
}

impl DlaResult {
    /// Age length matches, ages are exactly the permutation
    /// `0..particle_count` with `0` at the seed, and reported
    /// radii match a recomputation from the grid.
    pub fn validate(&self) -> bool {
        let Some((w, h, pixels)) = valid_dims(self.width, self.height) else {
            return false;
        };
        if self.age.len() != pixels
            || !(1..=pixels).contains(&self.particle_count)
            || self.seed_x as usize >= w
            || self.seed_y as usize >= h
            || self.steps_used > MAX_DLA_STEPS
            || !between(self.radius_of_gyration, 0.0, f64::MAX)
            || !between(self.max_radius, 0.0, f64::MAX)
            || self.age[self.seed_y as usize * w + self.seed_x as usize] != 0
        {
            return false;
        }
        let mut seen = vec![false; self.particle_count];
        for &a in &self.age {
            if a == -1 {
                continue;
            }
            if a < 0 || a >= self.particle_count as i64 || seen[a as usize] {
                return false;
            }
            seen[a as usize] = true;
        }
        // Age-order realizability (proof round 13): each
        // particle after the seed stuck to an existing
        // cluster, so it must touch a strictly earlier
        // age. Connectivity alone allowed a forged order
        // where age 1 teleported far from the seed and
        // later ages filled the gap.
        for (idx, &a) in self.age.iter().enumerate() {
            if a <= 0 {
                continue;
            }
            let (x, y) = (idx % w, idx / w);
            let touches_earlier = [
                (x.wrapping_add(1), y),
                (x.wrapping_sub(1), y),
                (x, y.wrapping_add(1)),
                (x, y.wrapping_sub(1)),
            ]
            .iter()
            .any(|&(nx, ny)| {
                nx < w && ny < h && self.age[ny * w + nx] >= 0 && self.age[ny * w + nx] < a
            });
            if !touches_earlier {
                return false;
            }
        }
        // Producer realizability (proof round 15): the
        // seed is the grid centre, and each particle
        // after the seed consumes at least one walker
        // step, so steps_used >= particle_count - 1.
        if self.seed_x != self.width / 2 || self.seed_y != self.height / 2 {
            return false;
        }
        if self.steps_used < (self.particle_count - 1) as u64 {
            return false;
        }
        let (count, rg, max_r) = dla_radii(&self.age, w, self.seed_x, self.seed_y);
        if count != self.particle_count
            || (rg - self.radius_of_gyration).abs() > 1e-6 + 1e-9 * rg
            || (max_r - self.max_radius).abs() > 1e-6 + 1e-9 * max_r
        {
            return false;
        }
        // Connectivity to the seed is the defining DLA
        // invariant: scattered particles with recomputed
        // radii validated and earned a dimension estimate
        // while dla_is_connected said false (proof 11).
        let seed_idx = self.seed_y as usize * w + self.seed_x as usize;
        let mut visited = vec![false; pixels];
        let mut stack = vec![seed_idx];
        visited[seed_idx] = true;
        let mut reached = 0usize;
        while let Some(idx) = stack.pop() {
            reached += 1;
            let (x, y) = (idx % w, idx / w);
            for (nx, ny) in [
                (x.wrapping_add(1), y),
                (x.wrapping_sub(1), y),
                (x, y.wrapping_add(1)),
                (x, y.wrapping_sub(1)),
            ] {
                if nx < w && ny < h {
                    let nidx = ny * w + nx;
                    if !visited[nidx] && self.age[nidx] >= 0 {
                        visited[nidx] = true;
                        stack.push(nidx);
                    }
                }
            }
        }
        reached == self.particle_count
    }

    /// Whether `(x, y)` holds a particle; out-of-range or an
    /// inconsistent grid reports `false`.
    pub fn is_occupied(&self, x: u32, y: u32) -> bool {
        if x >= self.width || y >= self.height {
            return false;
        }
        self.age
            .get(y as usize * self.width as usize + x as usize)
            .map_or(false, |&a| a >= 0)
    }
}

/// Simulate DLA from the centre seed. Walkers spawn on a
/// circle of radius `max_radius + 5` (falling back to uniform
/// empty cells when the circle mostly leaves the grid; if no
/// spawn cell is found the partial cluster is returned),
/// random-walk 4-neighbour steps (staying put when a step
/// would leave the grid or enter the cluster), and are
/// discarded beyond the kill radius `max(2·spawn, spawn+10)`.
/// In contact they stick with probability `stickiness`,
/// checked per step in contact. Stops at the target or when
/// the budget is exhausted — a partial cluster is success,
/// not `None`. Deterministic for `(spec, seed)`.
pub fn simulate_dla(spec: &DlaSpec, seed: u64) -> Option<DlaResult> {
    if !spec.validate() {
        return None;
    }
    let (w, h, pixels) = valid_dims(spec.width, spec.height)?;
    let (seed_x, seed_y) = (spec.width / 2, spec.height / 2);
    let mut age = vec![-1i64; pixels];
    age[seed_y as usize * w + seed_x as usize] = 0;
    let (mut particle_count, mut max_radius, mut steps_used) = (1usize, 0.0f64, 0u64);
    let mut rng = Rng::new(seed);
    let inside_empty = |age: &[i64], x: i64, y: i64| {
        x >= 0
            && y >= 0
            && (x as usize) < w
            && (y as usize) < h
            && age[y as usize * w + x as usize] < 0
    };
    while particle_count < spec.target_particles && steps_used < spec.max_walker_steps {
        let spawn_radius = max_radius + 5.0;
        let kill_radius = (2.0 * spawn_radius).max(spawn_radius + 10.0);
        let mut walker: Option<(i64, i64)> = None;
        for _ in 0..32 {
            let angle = rng.unit() * std::f64::consts::TAU;
            let x = (seed_x as f64 + angle.cos() * spawn_radius).round() as i64;
            let y = (seed_y as f64 + angle.sin() * spawn_radius).round() as i64;
            if inside_empty(&age, x, y) {
                walker = Some((x, y));
                break;
            }
        }
        if walker.is_none() {
            for _ in 0..32 {
                let x = ((rng.unit() * w as f64) as usize).min(w - 1) as i64;
                let y = ((rng.unit() * h as f64) as usize).min(h - 1) as i64;
                if inside_empty(&age, x, y) {
                    walker = Some((x, y));
                    break;
                }
            }
        }
        let Some((mut x, mut y)) = walker else { break }; // partial cluster
        while steps_used < spec.max_walker_steps {
            steps_used += 1;
            let adjacent = [(1, 0), (-1, 0), (0, 1), (0, -1)].iter().any(|&(dx, dy)| {
                let (nx, ny) = (x + dx, y + dy);
                nx >= 0
                    && ny >= 0
                    && (nx as usize) < w
                    && (ny as usize) < h
                    && age[ny as usize * w + nx as usize] >= 0
            });
            if adjacent && rng.unit() < spec.stickiness {
                age[y as usize * w + x as usize] = particle_count as i64;
                particle_count += 1;
                max_radius =
                    max_radius.max((x as f64 - seed_x as f64).hypot(y as f64 - seed_y as f64));
                break;
            }
            let (dx, dy) = match rng.next_u64() % 4 {
                0 => (1, 0),
                1 => (-1, 0),
                2 => (0, 1),
                _ => (0, -1),
            };
            if inside_empty(&age, x + dx, y + dy) {
                x += dx;
                y += dy;
            }
            if (x as f64 - seed_x as f64).hypot(y as f64 - seed_y as f64) > kill_radius {
                break; // wandered too far: respawn
            }
        }
    }
    let (_, radius_of_gyration, max_r) = dla_radii(&age, w, seed_x, seed_y);
    Some(DlaResult {
        width: spec.width,
        height: spec.height,
        age,
        particle_count,
        seed_x,
        seed_y,
        radius_of_gyration,
        max_radius: max_r,
        steps_used,
    })
}

/// Mass–radius fractal dimension: particle counts within
/// geometrically growing radii around the seed, log–log
/// slope. 2D DLA ≈1.71, filled disc ≈2, line ≈1. `None` for
/// invalid or too-small clusters (< 32 particles or
/// `max_radius < 8`); returned unclamped.
pub fn dla_dimension_estimate(result: &DlaResult) -> Option<f64> {
    if !result.validate() || result.particle_count < 32 || result.max_radius < 8.0 {
        return None;
    }
    let w = result.width as usize;
    let mut distances: Vec<f64> = Vec::with_capacity(result.particle_count);
    for (idx, &a) in result.age.iter().enumerate() {
        if a >= 0 {
            distances.push(
                ((idx % w) as f64 - result.seed_x as f64)
                    .hypot((idx / w) as f64 - result.seed_y as f64),
            );
        }
    }
    distances.sort_by(|a, b| a.total_cmp(b));
    let mut points: Vec<(f64, f64)> = Vec::new();
    let mut r = 2.0f64;
    while r <= 0.9 * result.max_radius {
        let count = distances.partition_point(|&d| d <= r);
        if count >= 4 {
            points.push((r.ln(), (count as f64).ln()));
        }
        r *= std::f64::consts::SQRT_2;
    }
    if points.len() < 4 {
        return None;
    }
    let n = points.len() as f64;
    let mean_x = points.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = points.iter().map(|p| p.1).sum::<f64>() / n;
    let cov: f64 = points.iter().map(|p| (p.0 - mean_x) * (p.1 - mean_y)).sum();
    let var: f64 = points.iter().map(|p| (p.0 - mean_x).powi(2)).sum();
    if var <= 0.0 {
        return None;
    }
    let slope = cov / var;
    (slope.is_finite() && slope >= 0.0).then_some(slope)
}

/// Whether every particle is 4-connected to the seed
/// (iterative flood fill); invalid results report `false`.
pub fn dla_is_connected(result: &DlaResult) -> bool {
    if !result.validate() {
        return false;
    }
    let (w, h) = (result.width as usize, result.height as usize);
    let mut visited = vec![false; w * h];
    let seed_idx = result.seed_y as usize * w + result.seed_x as usize;
    let mut stack = vec![seed_idx];
    visited[seed_idx] = true;
    let mut reached = 0usize;
    while let Some(idx) = stack.pop() {
        reached += 1;
        let (x, y) = (idx % w, idx / w);
        for (nx, ny) in [
            (x + 1, y),
            (x.wrapping_sub(1), y),
            (x, y + 1),
            (x, y.wrapping_sub(1)),
        ] {
            if nx < w && ny < h {
                let nidx = ny * w + nx;
                if !visited[nidx] && result.age[nidx] >= 0 {
                    visited[nidx] = true;
                    stack.push(nidx);
                }
            }
        }
    }
    reached == result.particle_count
}

/// Render the cluster flat `colour` on `bg`.
pub fn render_dla(result: &DlaResult, bg: u32, colour: u32) -> Option<Canvas> {
    if !result.validate() {
        return None;
    }
    let mut canvas = Canvas::new(result.width, result.height, bg);
    for (px, &a) in canvas.pixels.iter_mut().zip(result.age.iter()) {
        if a >= 0 {
            *px = colour;
        }
    }
    finish_canvas(canvas)
}

/// Render shaded by growth order: seed `from`, newest `to`,
/// blended by `age / (particle_count - 1)`, on `bg`.
pub fn render_dla_shaded(result: &DlaResult, bg: u32, from: u32, to: u32) -> Option<Canvas> {
    if !result.validate() {
        return None;
    }
    let mut canvas = Canvas::new(result.width, result.height, bg);
    let denom = (result.particle_count - 1).max(1) as f64;
    for (px, &a) in canvas.pixels.iter_mut().zip(result.age.iter()) {
        if a >= 0 {
            *px = blend(from, to, a as f64 / denom);
        }
    }
    finish_canvas(canvas)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rustfmt::skip]
    fn boid_spec() -> BoidSpec {
        BoidSpec { count: 60, width: 200.0, height: 200.0, perception_radius: 60.0,
            separation_radius: 10.0, separation_weight: 2.0, alignment_weight: 2.0,
            cohesion_weight: 0.01, max_speed: 4.0, min_speed: 2.0, dt: 0.5, steps: 300, wrap: true }
    }

    #[rustfmt::skip]
    fn physarum_spec() -> PhysarumSpec {
        PhysarumSpec { width: 100, height: 100, agents: 100, steps: 50, sensor_angle_deg: 22.5,
            sensor_distance: 9.0, turn_angle_deg: 45.0, step_size: 1.0, deposit: 5.0, decay: 0.9, diffuse: true }
    }

    fn dla_spec() -> DlaSpec {
        DlaSpec {
            width: 101,
            height: 101,
            target_particles: 300,
            stickiness: 1.0,
            max_walker_steps: 5_000_000,
        }
    }

    fn flock(positions: Vec<(f64, f64)>, velocities: Vec<(f64, f64)>, extent: f64) -> BoidFlock {
        BoidFlock {
            positions,
            velocities,
            width: extent,
            height: extent,
        }
    }

    fn assert_flock_sane(flock: &BoidFlock, spec: &BoidSpec) {
        assert!(flock.validate());
        assert!(
            flock
                .positions
                .iter()
                .all(|&(x, y)| (0.0..=spec.width).contains(&x) && (0.0..=spec.height).contains(&y)),
            "positions out of bounds"
        );
        assert!(
            flock.velocities.iter().all(|&(vx, vy)| {
                let speed = vx.hypot(vy);
                speed >= spec.min_speed - 1e-9 && speed <= spec.max_speed + 1e-9
            }),
            "speeds out of range"
        );
    }

    #[test]
    fn boids_deterministic_bounded_speeds() {
        let spec = BoidSpec {
            count: 30,
            steps: 80,
            ..boid_spec()
        };
        let a = simulate_boids(&spec, 42).unwrap();
        assert_eq!(a, simulate_boids(&spec, 42).unwrap());
        assert_ne!(a, simulate_boids(&spec, 43).unwrap());
        assert_flock_sane(&a, &spec);
    }

    #[test]
    fn boids_bounded_world_stays_in_bounds() {
        let spec = BoidSpec {
            count: 40,
            steps: 200,
            wrap: false,
            ..boid_spec()
        };
        assert_flock_sane(&simulate_boids(&spec, 7).unwrap(), &spec);
    }

    #[test]
    fn boids_flock_polarises() {
        // Alignment-dominant spec in a small world.
        let flock = simulate_boids(&boid_spec(), 1234).unwrap();
        let metrics = flock_metrics(&flock, 30.0).unwrap();
        assert!(
            metrics.polarisation > 0.5,
            "polarisation={}",
            metrics.polarisation
        );
        assert!((2.0..=4.0).contains(&metrics.mean_speed));
        assert!(metrics.cluster_count >= 1);
    }

    #[test]
    fn flock_metrics_hand_built() {
        let aligned = flock(
            vec![(10.0, 10.0), (20.0, 10.0), (30.0, 10.0)],
            vec![(1.0, 0.0), (2.0, 0.0), (1.0, 0.0)],
            100.0,
        );
        let m = flock_metrics(&aligned, 15.0).unwrap();
        assert!((m.polarisation - 1.0).abs() < 1e-12);
        assert!((m.mean_nearest_neighbour - 10.0).abs() < 1e-12);
        assert_eq!(m.cluster_count, 1);
        assert!((m.spread - (200.0f64 / 3.0).sqrt()).abs() < 1e-9);
        let opposed = flock(
            vec![(10.0, 10.0), (90.0, 90.0)],
            vec![(1.0, 0.0), (-1.0, 0.0)],
            100.0,
        );
        let m = flock_metrics(&opposed, 15.0).unwrap();
        assert!(m.polarisation.abs() < 1e-12);
        assert_eq!(m.cluster_count, 2);
        let single = flock(vec![(50.0, 50.0)], vec![(0.0, 3.0)], 100.0);
        let m = flock_metrics(&single, 15.0).unwrap();
        assert!((m.polarisation - 1.0).abs() < 1e-12);
        assert_eq!(
            (m.mean_nearest_neighbour, m.cluster_count, m.spread),
            (0.0, 1, 0.0)
        );
    }

    #[test]
    fn step_boids_uses_flock_length() {
        let flock = flock(
            vec![(50.0, 50.0), (60.0, 50.0), (55.0, 60.0)],
            vec![(2.0, 0.0); 3],
            200.0,
        );
        // count/steps validated but ignored by step_boids.
        let spec = BoidSpec {
            count: 7,
            steps: 999,
            ..boid_spec()
        };
        let next = step_boids(&flock, &spec).unwrap();
        assert_eq!(next.positions.len(), 3);
        assert!(next.validate());
        let mismatched = BoidSpec {
            width: 201.0,
            ..spec
        };
        assert!(step_boids(&flock, &mismatched).is_none());
    }

    #[test]
    fn boids_hostile_inputs_refused() {
        for mutate in [
            |s: &mut BoidSpec| {
                s.count = 0;
            },
            |s: &mut BoidSpec| {
                s.alignment_weight = f64::NAN;
            },
            |s: &mut BoidSpec| {
                s.min_speed = 5.0;
            },
            |s: &mut BoidSpec| {
                s.count = MAX_BOIDS;
                s.steps = MAX_BOID_STEPS;
            }, // work cap
        ] {
            let mut spec = boid_spec();
            mutate(&mut spec);
            assert!(simulate_boids(&spec, 1).is_none());
        }
        let forged = flock(vec![(10.0, 10.0), (f64::NAN, 0.0)], vec![(1.0, 0.0)], 100.0);
        assert!(flock_metrics(&forged, 10.0).is_none());
        assert!(render_boids(&forged, 64, 64, 0, 0xFFFF_FFFF).is_none());
        let out_of_bounds = flock(vec![(150.0, 10.0)], vec![(1.0, 0.0)], 100.0);
        assert!(!out_of_bounds.validate());
    }

    #[test]
    fn render_boids_canvas() {
        let spec = BoidSpec {
            count: 20,
            steps: 10,
            ..boid_spec()
        };
        let flock = simulate_boids(&spec, 5).unwrap();
        let canvas = render_boids(&flock, 64, 48, 0xFF00_0000, 0xFFFF_FFFF).unwrap();
        assert_eq!((canvas.width, canvas.height), (64, 48));
        assert!(canvas.pixels.iter().any(|&p| p == 0xFFFF_FFFF));
        assert!(render_boids(&flock, 0, 48, 0, 0).is_none());
    }

    #[test]
    fn physarum_deterministic_and_sane() {
        let spec = PhysarumSpec {
            steps: 30,
            ..physarum_spec()
        };
        let a = simulate_physarum(&spec, 99).unwrap();
        assert_eq!(a, simulate_physarum(&spec, 99).unwrap());
        assert!(a.validate());
        assert!(a.trail.iter().all(|&v| v.is_finite() && v >= 0.0));
        for &(x, y, heading) in &a.agents {
            assert!(
                (0.0..100.0).contains(&x) && (0.0..100.0).contains(&y),
                "pos=({x},{y})"
            );
            assert!((0.0..std::f64::consts::TAU).contains(&heading));
        }
        let stats = physarum_stats(&a, 0.1).unwrap();
        assert!(stats.max_trail > 0.0);
        assert!(stats.coverage_fraction > 0.0 && stats.coverage_fraction <= 1.0);
    }

    #[test]
    fn physarum_coverage_grows() {
        let base = PhysarumSpec {
            diffuse: false,
            decay: 1.0,
            deposit: 1.0,
            ..physarum_spec()
        };
        let early = simulate_physarum(&PhysarumSpec { steps: 1, ..base }, 3).unwrap();
        let late = simulate_physarum(&PhysarumSpec { steps: 200, ..base }, 3).unwrap();
        let early_cov = physarum_stats(&early, 0.5).unwrap().coverage_fraction;
        let late_cov = physarum_stats(&late, 0.5).unwrap().coverage_fraction;
        assert!(
            late_cov > 3.0 * early_cov,
            "early={early_cov} late={late_cov}"
        );
    }

    #[test]
    fn physarum_decay_lowers_mean_trail() {
        let base = PhysarumSpec {
            steps: 60,
            ..physarum_spec()
        };
        let persistent = simulate_physarum(
            &PhysarumSpec {
                decay: 0.99,
                ..base
            },
            11,
        )
        .unwrap();
        let fading = simulate_physarum(&PhysarumSpec { decay: 0.5, ..base }, 11).unwrap();
        let mean_p = physarum_stats(&persistent, 0.0).unwrap().mean_trail;
        let mean_f = physarum_stats(&fading, 0.0).unwrap().mean_trail;
        assert!(mean_f < mean_p, "fading={mean_f} persistent={mean_p}");
    }

    #[test]
    fn physarum_hostile_and_render() {
        for mutate in [
            |s: &mut PhysarumSpec| {
                s.decay = 1.5;
            },
            |s: &mut PhysarumSpec| {
                s.agents = 0;
            },
            |s: &mut PhysarumSpec| {
                s.sensor_angle_deg = f64::NAN;
            },
            |s: &mut PhysarumSpec| {
                s.agents = MAX_PHYSARUM_AGENTS;
                s.steps = MAX_PHYSARUM_STEPS;
            }, // work cap
        ] {
            let mut spec = physarum_spec();
            mutate(&mut spec);
            assert!(simulate_physarum(&spec, 1).is_none());
        }
        let spec = PhysarumSpec {
            width: 60,
            height: 40,
            agents: 50,
            steps: 20,
            ..physarum_spec()
        };
        let result = simulate_physarum(&spec, 8).unwrap();
        let canvas = render_physarum(&result, 0xFF00_0000, 0xFFFF_FF00).unwrap();
        assert_eq!((canvas.width, canvas.height), (60, 40));
        assert!(canvas.pixels.iter().any(|&p| p != 0xFF00_0000));
        let mut forged = result.clone();
        forged.trail.pop();
        assert!(physarum_stats(&forged, 0.0).is_none());
        assert!(render_physarum(&forged, 0, 0).is_none());
        forged = result;
        forged.trail[0] = -1.0;
        assert!(!forged.validate());
    }

    #[test]
    fn dla_grows_connected_cluster() {
        let spec = dla_spec();
        let a = simulate_dla(&spec, 7).unwrap();
        assert_eq!(a, simulate_dla(&spec, 7).unwrap());
        assert!(a.validate());
        assert_eq!(a.particle_count, spec.target_particles);
        assert!(a.is_occupied(a.seed_x, a.seed_y));
        assert_eq!(a.age[a.seed_y as usize * 101 + a.seed_x as usize], 0);
        assert!(dla_is_connected(&a));
        assert!(a.max_radius > 5.0 && a.radius_of_gyration > 0.0);
        assert!(a.steps_used <= spec.max_walker_steps);
    }

    #[test]
    fn dla_zero_stickiness_never_sticks() {
        let spec = DlaSpec {
            stickiness: 0.0,
            max_walker_steps: 10_000,
            ..dla_spec()
        };
        let result = simulate_dla(&spec, 7).unwrap();
        assert_eq!((result.particle_count, result.steps_used), (1, 10_000));
        assert!(dla_dimension_estimate(&result).is_none());
    }

    /// Synthetic result from an occupancy predicate; ages
    /// in breadth-first order from the seed so the growth
    /// order is realizable (proof round 13 validate).
    fn synthetic_dla(seed: (u32, u32), occupied: impl Fn(u32, u32) -> bool) -> DlaResult {
        let (width, height) = (101u32, 101u32);
        let w = width as usize;
        let mut age = vec![-1i64; w * height as usize];
        age[seed.1 as usize * w + seed.0 as usize] = 0;
        let mut queue = vec![seed];
        let mut next_age = 1i64;
        let mut head = 0usize;
        while head < queue.len() {
            let (x, y) = queue[head];
            head += 1;
            for (nx, ny) in [
                (x.wrapping_add(1), y),
                (x.wrapping_sub(1), y),
                (x, y.wrapping_add(1)),
                (x, y.wrapping_sub(1)),
            ] {
                if nx < width
                    && ny < height
                    && age[ny as usize * w + nx as usize] == -1
                    && occupied(nx, ny)
                {
                    age[ny as usize * w + nx as usize] = next_age;
                    next_age += 1;
                    queue.push((nx, ny));
                }
            }
        }
        let (count, rg, max_r) = dla_radii(&age, w, seed.0, seed.1);
        DlaResult {
            width,
            height,
            age,
            particle_count: count,
            seed_x: seed.0,
            seed_y: seed.1,
            radius_of_gyration: rg,
            max_radius: max_r,
            steps_used: count as u64,
        }
    }

    #[test]
    fn dla_dimension_disc_and_line() {
        let disc = synthetic_dla((50, 50), |x, y| {
            (x as f64 - 50.0).hypot(y as f64 - 50.0) <= 40.0
        });
        assert!(disc.validate());
        let d = dla_dimension_estimate(&disc).unwrap();
        assert!((1.8..2.15).contains(&d), "disc dimension={d}");
        let line = synthetic_dla((50, 50), |x, y| y == 50 && (10..=90).contains(&x));
        assert!(line.validate());
        let d = dla_dimension_estimate(&line).unwrap();
        assert!((0.8..1.2).contains(&d), "line dimension={d}");
    }

    #[test]
    fn dla_dimension_of_grown_cluster() {
        let spec = DlaSpec {
            width: 301,
            height: 301,
            target_particles: 1200,
            stickiness: 1.0,
            max_walker_steps: 20_000_000,
        };
        let result = simulate_dla(&spec, 42).unwrap();
        assert_eq!(result.particle_count, 1200);
        let d = dla_dimension_estimate(&result).unwrap();
        assert!((1.3..2.0).contains(&d), "DLA dimension={d}");
    }

    #[test]
    fn dla_hostile_and_render() {
        for mutate in [
            |s: &mut DlaSpec| {
                s.stickiness = 1.5;
            },
            |s: &mut DlaSpec| {
                s.target_particles = 101 * 101 + 1;
            },
            |s: &mut DlaSpec| {
                s.max_walker_steps = MAX_DLA_STEPS + 1;
            },
        ] {
            let mut spec = dla_spec();
            mutate(&mut spec);
            assert!(simulate_dla(&spec, 1).is_none());
        }
        let result = simulate_dla(
            &DlaSpec {
                target_particles: 100,
                ..dla_spec()
            },
            2,
        )
        .unwrap();
        let seed_idx = result.seed_y as usize * 101 + result.seed_x as usize;
        let canvas = render_dla(&result, 0xFF00_0000, 0xFFFF_FFFF).unwrap();
        assert_eq!((canvas.width, canvas.height), (101, 101));
        assert_eq!(canvas.pixels[seed_idx], 0xFFFF_FFFF);
        let shaded = render_dla_shaded(&result, 0xFF00_0000, 0xFFFF_0000, 0xFF00_00FF).unwrap();
        assert_eq!(shaded.pixels[seed_idx], 0xFFFF_0000);
        assert!(shaded
            .pixels
            .iter()
            .any(|&p| p != 0xFF00_0000 && p != 0xFFFF_0000));
        let mut forged = result;
        let empty = forged.age.iter().position(|&a| a == -1).unwrap();
        forged.age[empty] = 0; // duplicate age: permutation broken
        assert!(!forged.validate());
        assert!(render_dla(&forged, 0, 0).is_none());
        assert!(!dla_is_connected(&forged));
    }
}
