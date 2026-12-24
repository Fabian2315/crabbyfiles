//! Leap-23 depth: engineering computation and the remaining
//! classical ML / interpolation gaps. Structural mechanics
//! (section properties incl. polygon shoelace moments, Mohr's
//! circle and plane-stress transformation, von Mises, Euler/
//! Johnson columns, a 2-D truss finite-element solver and an
//! Euler-Bernoulli beam finite-element solver), fluid mechanics
//! and heat transfer (Reynolds regimes, Colebrook/Haaland
//! friction, Darcy-Weisbach and minor losses, Manning open
//! channels with a normal-depth solver, weirs/orifices, pump
//! operating points; composite-wall and cylindrical conduction,
//! Dittus-Boelter convection, gray-plate radiation, straight
//! fins, epsilon-NTU exchangers), thermodynamics and
//! psychrometrics (ideal gas, isentropic relations, Carnot/
//! Otto/Diesel/Brayton/Rankine cycles, compressor/turbine
//! efficiencies, nozzle choking, normal shocks; Magnus
//! saturation pressure, humidity ratio, dew/wet-bulb points,
//! moist-air enthalpy, adiabatic mixing, coil loads),
//! electrical power and RF (three-phase power, transformer
//! regulation and efficiency, ABCD transmission lines, DC
//! power flow, three-phase faults; Friis/free-space path loss,
//! VSWR/reflection, lossless-line input impedance, cascaded
//! noise figure), classifiers and clustering beyond Leap-22's
//! trees (Gaussian/multinomial naive Bayes, DBSCAN,
//! agglomerative hierarchical clustering with single/complete/
//! average/Ward linkage, LDA with Fisher direction, QDA,
//! one-hidden-layer MLP classifier, Pegasos linear SVM, feature
//! standardisation), and shape-preserving / scattered
//! interpolation (PCHIP monotone cubics with derivative and
//! integral, inverse-distance weighting, RBF interpolation
//! incl. thin-plate splines, ordinary kriging with spherical/
//! exponential/Gaussian variograms). None duplicate Leap-2..22
//! (checked by grepping headers and function names: no
//! structural/fluid/heat/thermo/psychrometric/electrical-power/
//! RF code existed beyond unit conversions; ML had trees/GMM/
//! k-means/k-NN/logistic but no naive Bayes, DBSCAN, hierarchical
//! clustering, LDA/QDA, MLP or SVM; interpolation had natural
//! cubic and B-splines but no PCHIP/IDW/RBF/kriging).
//!
//! Pure and deterministic: no clock, OS RNG, I/O, or new
//! dependencies; randomness is seeded [`SplitMix64`]. Hostile
//! inputs -- non-finite or out-of-domain values, ragged or
//! oversized data, singular stiffness/kriging/covariance
//! systems, mechanisms, disconnected power networks, duplicate
//! interpolation nodes -- are refused (`None`/`false`), never
//! panics or unbounded loops; every solver and search carries
//! an explicit iteration or work cap. Honest limits: truss and
//! beam FE are linear-elastic small-deflection models (beam FE
//! takes nodal loads only); Colebrook refuses the transitional
//! Reynolds band rather than interpolating it; fin efficiency
//! is the adiabatic-tip form; psychrometric saturation uses the
//! Magnus form and wet-bulb Stull's approximation; Rankine
//! takes caller-supplied enthalpies (no steam tables); DC power
//! flow is the lossless flat-voltage linearisation; MLP training
//! is full-batch gradient descent, so convergence depends on
//! the caller's learning rate and epoch budget.

use crate::leap8::SplitMix64;
use crate::numeric::ScaledFloat;

fn fin(x: f64) -> bool {
    x.is_finite()
}

fn pos(x: f64) -> bool {
    x.is_finite() && x > 0.0
}

fn nonneg(x: f64) -> bool {
    x.is_finite() && x >= 0.0
}

fn ok(x: f64) -> Option<f64> {
    if x.is_finite() {
        Some(x)
    } else {
        None
    }
}

/// Gaussian elimination with partial pivoting. Refuses ragged,
/// non-finite, empty, or (numerically) singular systems.
fn solve_linear(a: Vec<Vec<f64>>, b: Vec<f64>) -> Option<Vec<f64>> {
    if b.iter().any(|v| !v.is_finite()) || a.iter().flatten().any(|v| !v.is_finite()) {
        return None;
    }
    let a: Vec<Vec<ScaledFloat>> = a
        .iter()
        .map(|row| row.iter().map(|v| ScaledFloat::from_f64(*v)).collect())
        .collect();
    let b: Vec<ScaledFloat> = b.iter().map(|v| ScaledFloat::from_f64(*v)).collect();
    solve_linear_scaled(a, b)
}

fn solve_linear_scaled(a: Vec<Vec<ScaledFloat>>, b: Vec<ScaledFloat>) -> Option<Vec<f64>> {
    let n = b.len();
    if n == 0 || n > 512 || a.len() != n {
        return None;
    }
    // ScaledFloat entries: raw susceptances 1/x overflowed
    // for subnormal reactance in the DC power flow (and
    // stiffness entries underflowed at tiny scale),
    // refusing systems whose solution is representable.
    let mut m: Vec<Vec<ScaledFloat>> = Vec::with_capacity(n);
    for (row, &rhs) in a.iter().zip(b.iter()) {
        if row.len() != n || !rhs.is_finite() || row.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let mut r = row.clone();
        r.push(rhs);
        m.push(r);
    }
    let scale =
        m.iter()
            .flat_map(|r| r.iter().take(n))
            .copied()
            .fold(ScaledFloat::zero(), |s, v| {
                if v.cmp_abs(s) == std::cmp::Ordering::Greater {
                    v.abs()
                } else {
                    s
                }
            });
    if scale.is_zero() {
        return None;
    }
    let pivot_floor = scale.mul_f64(1e-12);
    for col in 0..n {
        let mut pivot = col;
        for r in col + 1..n {
            if m[r][col].cmp_abs(m[pivot][col]) == std::cmp::Ordering::Greater {
                pivot = r;
            }
        }
        if m[pivot][col].cmp_abs(pivot_floor) != std::cmp::Ordering::Greater {
            return None;
        }
        m.swap(col, pivot);
        let d = m[col][col];
        for r in col + 1..n {
            let f = m[r][col].div(d);
            if !f.is_zero() {
                for c in col..=n {
                    let term = f.mul(m[col][c]);
                    m[r][c] = m[r][c].sub(term);
                }
            }
        }
    }
    let mut x = vec![0.0; n];
    for i in (0..n).rev() {
        let mut s = m[i][n];
        for j in i + 1..n {
            s = s.sub(m[i][j].mul(ScaledFloat::from_f64(x[j])));
        }
        x[i] = s.div(m[i][i]).to_f64()?;
        if !x[i].is_finite() {
            return None;
        }
    }
    Some(x)
}

// Leap-23 fragment A: structural mechanics, fluid mechanics, heat transfer. All quantities are SI unless a doc comment says otherwise (m, kg, s, Pa,
// N, W, K; angles in radians). Every public function validates its inputs: non-finite, out-of-domain, or over-cap inputs return `None`. Loads given
// as magnitudes are documented as such; signed quantities keep their sign. This fragment relies on the shared header helpers `fin`, `pos`, `nonneg`,
// `ok`, and `solve_linear`, and defines no imports of its own.
const SF_PI: f64 = std::f64::consts::PI;
/// Cap on polygon vertices accepted by [`section_polygon`].
pub const MAX_SECTION_POLYGON_VERTICES: usize = 512;
/// Cap on truss nodes accepted by [`solve_truss`].
pub const MAX_TRUSS_NODES: usize = 64;
/// Cap on truss members accepted by [`solve_truss`].
pub const MAX_TRUSS_MEMBERS: usize = 256;
/// Cap on beam finite elements accepted by [`beam_fe_solve`].
pub const MAX_BEAM_ELEMENTS: usize = 128;
/// Cap on layers in a composite wall.
pub const MAX_WALL_LAYERS: usize = 32;
/// Standard gravity, m/s^2.
pub const FLUID_STANDARD_GRAVITY_M_S2: f64 = 9.806_65;
/// Stefan-Boltzmann constant, W/(m^2 K^4).
pub const HEAT_STEFAN_BOLTZMANN_W_M2_K4: f64 = 5.670_374_419e-8;
/// True when `x` is finite and `|x| <= limit`.
fn sf_bounded(x: f64, limit: f64) -> bool {
    fin(x) && x.abs() <= limit
}
/// True when `x` is positive and not absurdly large (overflow guard).
fn sf_pos_bounded(x: f64) -> bool {
    pos(x) && x <= 1.0e12
}

// ---- Structural mechanics: cross-section properties ----
/// Cross-section properties about centroidal axes parallel to the global x/y axes. `i_x = integral(y^2 dA)`, `i_y = integral(x^2 dA)`,
/// `i_xy = integral(x y dA)`, `polar_j = i_x + i_y` (all m^4), area in m^2, centroid coordinates and radii of gyration in m.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SectionProps {
    pub area: f64,
    pub centroid_x: f64,
    pub centroid_y: f64,
    pub i_x: f64,
    pub i_y: f64,
    pub i_xy: f64,
    pub polar_j: f64,
    pub radius_gyration_x: f64,
    pub radius_gyration_y: f64,
}
impl SectionProps {
    fn sf_new(area: f64, cx: f64, cy: f64, i_x: f64, i_y: f64, i_xy: f64) -> Option<Self> {
        if !pos(area) || !fin(cx) || !fin(cy) || !nonneg(i_x) || !nonneg(i_y) || !fin(i_xy) {
            return None;
        }
        let s = Self {
            area,
            centroid_x: cx,
            centroid_y: cy,
            i_x,
            i_y,
            i_xy,
            polar_j: i_x + i_y,
            radius_gyration_x: (i_x / area).sqrt(),
            radius_gyration_y: (i_y / area).sqrt(),
        };
        if fin(s.polar_j) && fin(s.radius_gyration_x) && fin(s.radius_gyration_y) {
            Some(s)
        } else {
            None
        }
    }
    /// Like `sf_new` but with caller-supplied radii of
    /// gyration: i_x/i_y themselves can underflow to 0 at
    /// tiny scale although sqrt(i/area) is representable
    /// (circle d = 1e-160: radius d/4).
    fn sf_new_radii(
        area: f64,
        cx: f64,
        cy: f64,
        i_x: f64,
        i_y: f64,
        i_xy: f64,
        radius_gyration_x: f64,
        radius_gyration_y: f64,
    ) -> Option<Self> {
        let mut s = Self::sf_new(area, cx, cy, i_x, i_y, i_xy)?;
        if !nonneg(radius_gyration_x) || !nonneg(radius_gyration_y) {
            return None;
        }
        s.radius_gyration_x = radius_gyration_x;
        s.radius_gyration_y = radius_gyration_y;
        Some(s)
    }
    /// Elastic section modulus about x, `i_x / c` (m^3), `c` = distance from centroidal x-axis to the extreme fibre (m, positive).
    pub fn section_modulus_x(&self, c: f64) -> Option<f64> {
        // Public fields: a forged negative second moment must
        // not dress up as a (negative) section modulus.
        if sf_pos_bounded(c) && nonneg(self.i_x) {
            ok(self.i_x / c)
        } else {
            None
        }
    }
    /// Elastic section modulus about y, `i_y / c` (m^3).
    pub fn section_modulus_y(&self, c: f64) -> Option<f64> {
        if sf_pos_bounded(c) && nonneg(self.i_y) {
            ok(self.i_y / c)
        } else {
            None
        }
    }
}
/// Solid rectangle, width `b` (x) by height `h` (y), centroid at origin. `i_x = b h^3 / 12`, `i_y = h b^3 / 12`.
pub fn section_rectangle(b: f64, h: f64) -> Option<SectionProps> {
    if !sf_pos_bounded(b) || !sf_pos_bounded(h) {
        return None;
    }
    SectionProps::sf_new_radii(
        b * h,
        0.0,
        0.0,
        b * h.powi(3) / 12.0,
        h * b.powi(3) / 12.0,
        0.0,
        h / 12.0f64.sqrt(),
        b / 12.0f64.sqrt(),
    )
}
/// Solid circle of diameter `d`, centroid at origin. `i_x = i_y = pi d^4 / 64`, `polar_j = pi d^4 / 32`.
pub fn section_circle(d: f64) -> Option<SectionProps> {
    if !sf_pos_bounded(d) {
        return None;
    }
    let i = SF_PI * d.powi(4) / 64.0;
    SectionProps::sf_new_radii(SF_PI * d * d / 4.0, 0.0, 0.0, i, i, 0.0, d / 4.0, d / 4.0)
}
/// Simple polygon section from vertices `(x, y)` in order (either winding; the closing vertex may be repeated or omitted). Area, centroid and
/// second moments use the shoelace / line-integral formulas, then the parallel-axis theorem shifts moments to the centroid. Degenerate
/// (zero-area) polygons are refused. Self-intersecting polygons are not detected and give the signed line-integral result.
pub fn section_polygon(vertices: &[(f64, f64)]) -> Option<SectionProps> {
    let mut pts: &[(f64, f64)] = vertices;
    if pts.len() > MAX_SECTION_POLYGON_VERTICES + 1 {
        return None;
    }
    if pts.len() >= 2 && pts.first() == pts.last() {
        pts = &pts[..pts.len() - 1];
    }
    if pts.len() < 3 || pts.len() > MAX_SECTION_POLYGON_VERTICES {
        return None;
    }
    // Translate to the first vertex before accumulating:
    // raw line-integral moments cancel catastrophically
    // for a small section far from the origin (a unit
    // square at 1e6 reported i_x = 21.08, not 1/12). The
    // centroid is shifted back at the end; centroidal
    // moments are translation-invariant.
    let (ox, oy) = pts[0];
    if !sf_bounded(ox, 1.0e7) || !sf_bounded(oy, 1.0e7) {
        return None;
    }
    let (mut cross_sum, mut cx_sum, mut cy_sum) = (0.0_f64, 0.0_f64, 0.0_f64);
    let (mut ix_sum, mut iy_sum, mut ixy_sum) = (0.0_f64, 0.0_f64, 0.0_f64);
    for i in 0..pts.len() {
        let (x1, y1) = (pts[i].0 - ox, pts[i].1 - oy);
        let (x2, y2) = (
            pts[(i + 1) % pts.len()].0 - ox,
            pts[(i + 1) % pts.len()].1 - oy,
        );
        if !sf_bounded(pts[i].0, 1.0e7) || !sf_bounded(pts[i].1, 1.0e7) {
            return None;
        }
        let cross = x1 * y2 - x2 * y1;
        cross_sum += cross;
        cx_sum += cross * (x1 + x2);
        cy_sum += cross * (y1 + y2);
        ix_sum += cross * (y1 * y1 + y1 * y2 + y2 * y2);
        iy_sum += cross * (x1 * x1 + x1 * x2 + x2 * x2);
        ixy_sum += cross * (x1 * y2 + 2.0 * x1 * y1 + 2.0 * x2 * y2 + x2 * y1);
    }
    let signed_area = 0.5 * cross_sum;
    if !fin(signed_area) || signed_area.abs() <= 1.0e-300 {
        return None;
    }
    let cx = cx_sum / (6.0 * signed_area);
    let cy = cy_sum / (6.0 * signed_area);
    // Centroid in the original frame (moments below use the
    // translated cx/cy, as the parallel-axis shift requires).
    let (centroid_x, centroid_y) = (cx + ox, cy + oy);
    // Raw moments carry the winding sign; normalise after the axis shift.
    let sign = signed_area.signum();
    let i_x = sign * (ix_sum / 12.0 - signed_area * cy * cy);
    let i_y = sign * (iy_sum / 12.0 - signed_area * cx * cx);
    let i_xy = sign * (ixy_sum / 24.0 - signed_area * cx * cy);
    if i_x < 0.0 || i_y < 0.0 {
        return None;
    }
    SectionProps::sf_new(signed_area.abs(), centroid_x, centroid_y, i_x, i_y, i_xy)
}

// ---- Structural mechanics: stress state, buckling, torsion, axial ----
/// Mohr's circle for plane stress: centre/radius, principal stresses `sigma1 >= sigma2`, in-plane maximum shear `radius`, absolute maximum
/// shear (including the zero out-of-plane principal stress), and the principal angle `theta_p` (rad, rotation from x to the sigma1 face).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MohrCircle {
    pub center: f64,
    pub radius: f64,
    pub sigma1: f64,
    pub sigma2: f64,
    pub tau_max_in_plane: f64,
    pub tau_max_absolute: f64,
    pub theta_p_rad: f64,
}
/// Mohr's circle from `sigma_x`, `sigma_y`, `tau_xy` (Pa, signed).
pub fn mohr_circle(sigma_x: f64, sigma_y: f64, tau_xy: f64) -> Option<MohrCircle> {
    if !sf_bounded(sigma_x, 1.0e15) || !sf_bounded(sigma_y, 1.0e15) || !sf_bounded(tau_xy, 1.0e15) {
        return None;
    }
    let center = 0.5 * (sigma_x + sigma_y);
    // hypot: squared terms underflowed at 1e-200 stress.
    let radius = (0.5 * (sigma_x - sigma_y)).hypot(tau_xy);
    // Smaller-magnitude principal stress via the product
    // sigma1 * sigma2 = sigma_x sigma_y - tau^2: center +/-
    // radius cancelled to exactly 0 for (-1e15, 0, 1),
    // whose sigma1 is 1e-15.
    let (s1, s2) = if center >= 0.0 {
        let s1 = center + radius;
        let s2 = if s1 != 0.0 {
            ScaledFloat::from_f64(sigma_x)
                .mul(ScaledFloat::from_f64(sigma_y))
                .sub(ScaledFloat::from_f64(tau_xy).mul(ScaledFloat::from_f64(tau_xy)))
                .div(ScaledFloat::from_f64(s1))
                .to_f64()
                .unwrap_or(center - radius)
        } else {
            center - radius
        };
        (s1, s2)
    } else {
        let s2 = center - radius;
        let s1 = if s2 != 0.0 {
            ScaledFloat::from_f64(sigma_x)
                .mul(ScaledFloat::from_f64(sigma_y))
                .sub(ScaledFloat::from_f64(tau_xy).mul(ScaledFloat::from_f64(tau_xy)))
                .div(ScaledFloat::from_f64(s2))
                .to_f64()
                .unwrap_or(center + radius)
        } else {
            center + radius
        };
        (s1, s2)
    };
    let tau_abs = radius.max(s1.abs() / 2.0).max(s2.abs() / 2.0);
    let m = MohrCircle {
        center,
        radius,
        sigma1: s1,
        sigma2: s2,
        tau_max_in_plane: radius,
        tau_max_absolute: tau_abs,
        theta_p_rad: 0.5 * (2.0 * tau_xy).atan2(sigma_x - sigma_y),
    };
    if fin(m.sigma1) && fin(m.sigma2) && fin(m.theta_p_rad) {
        Some(m)
    } else {
        None
    }
}
/// Plane-stress transformation: stresses on a face rotated `theta` rad counter-clockwise from the x face. Returns `(sigma_x', sigma_y', tau_x'y')`.
pub fn plane_stress_transform(
    sigma_x: f64,
    sigma_y: f64,
    tau_xy: f64,
    theta_rad: f64,
) -> Option<(f64, f64, f64)> {
    if !sf_bounded(sigma_x, 1.0e15)
        || !sf_bounded(sigma_y, 1.0e15)
        || !sf_bounded(tau_xy, 1.0e15)
        || !sf_bounded(theta_rad, 1.0e6)
    {
        return None;
    }
    let avg = 0.5 * (sigma_x + sigma_y);
    let half_diff = 0.5 * (sigma_x - sigma_y);
    let (c, s) = ((2.0 * theta_rad).cos(), (2.0 * theta_rad).sin());
    let sx = avg + half_diff * c + tau_xy * s;
    let sy = avg - half_diff * c - tau_xy * s;
    let txy = -half_diff * s + tau_xy * c;
    if fin(sx) && fin(sy) && fin(txy) {
        Some((sx, sy, txy))
    } else {
        None
    }
}
/// Von Mises equivalent stress for plane stress (Pa, >= 0): `sqrt(sx^2 - sx sy + sy^2 + 3 tau_xy^2)`.
pub fn von_mises_plane(sigma_x: f64, sigma_y: f64, tau_xy: f64) -> Option<f64> {
    if !sf_bounded(sigma_x, 1.0e15) || !sf_bounded(sigma_y, 1.0e15) || !sf_bounded(tau_xy, 1.0e15) {
        return None;
    }
    // Prescale: squares underflowed at 1e-200 stress,
    // reporting zero equivalent stress.
    let scale = sigma_x.abs().max(sigma_y.abs()).max(tau_xy.abs());
    if scale == 0.0 {
        return Some(0.0);
    }
    let (a, b, t) = (sigma_x / scale, sigma_y / scale, tau_xy / scale);
    ok(scale * (a * a - a * b + b * b + 3.0 * t * t).sqrt())
}
/// Slenderness ratio `K L / r` (dimensionless): effective-length factor `k_factor`, length `length` (m), radius of gyration `r` (m).
pub fn slenderness_ratio(k_factor: f64, length: f64, r: f64) -> Option<f64> {
    if sf_pos_bounded(k_factor) && sf_pos_bounded(length) && sf_pos_bounded(r) {
        // ScaledFloat: k*length underflowed before the
        // division at tiny scale.
        ScaledFloat::from_f64(k_factor)
            .mul(ScaledFloat::from_f64(length))
            .div(ScaledFloat::from_f64(r))
            .to_f64()
    } else {
        None
    }
}
/// Euler buckling load `pi^2 E I / (K L)^2` (N). `e_modulus` Pa, `i_moment` m^4, `length` m, `k_factor` effective-length factor.
pub fn euler_buckling_load(
    e_modulus: f64,
    i_moment: f64,
    length: f64,
    k_factor: f64,
) -> Option<f64> {
    if !sf_pos_bounded(e_modulus)
        || !sf_pos_bounded(i_moment)
        || !sf_pos_bounded(length)
        || !sf_pos_bounded(k_factor)
    {
        return None;
    }
    // ScaledFloat: pi^2 E I and (K L)^2 both underflowed to
    // 0 at tiny scale, refusing a representable load (0/0).
    let eff = ScaledFloat::from_f64(k_factor).mul(ScaledFloat::from_f64(length));
    ScaledFloat::from_f64(SF_PI * SF_PI)
        .mul(ScaledFloat::from_f64(e_modulus))
        .mul(ScaledFloat::from_f64(i_moment))
        .div(eff.mul(eff))
        .to_f64()
}
/// `lambda / lambda_c` for the Johnson/Euler tangent point
/// `lambda_c = sqrt(2 pi^2 E / yield)`, in ScaledFloat:
/// yield^2 underflowed to 0 while slenderness^2 overflowed
/// to inf (0 * inf refused a representable stress), and
/// lambda_c itself overflowed for subnormal yield.
fn johnson_ratio(yield_strength: f64, e_modulus: f64, slenderness: f64) -> ScaledFloat {
    ScaledFloat::from_f64(slenderness)
        .mul(ScaledFloat::from_f64(yield_strength).sqrt())
        .div(ScaledFloat::from_f64(SF_PI).mul(ScaledFloat::from_f64(2.0 * e_modulus).sqrt()))
}
/// Johnson parabolic critical stress (Pa) for intermediate columns: `sigma_y - (sigma_y^2 / (4 pi^2 E)) lambda^2`. Refused beyond the
/// tangent slenderness `sqrt(2 pi^2 E / sigma_y)`, where Euler governs.
pub fn johnson_parabolic_critical_stress(
    yield_strength: f64,
    e_modulus: f64,
    slenderness: f64,
) -> Option<f64> {
    if !sf_pos_bounded(yield_strength) || !sf_pos_bounded(e_modulus) || !nonneg(slenderness) {
        return None;
    }
    // sigma = yield (1 - r^2/2), r = lambda/lambda_c;
    // r > 1 is past the tangent point.
    let r = johnson_ratio(yield_strength, e_modulus, slenderness);
    if r.cmp_abs(ScaledFloat::from_f64(1.0)) == std::cmp::Ordering::Greater {
        return None;
    }
    let r = r.to_f64()?;
    ok(yield_strength * (1.0 - 0.5 * r * r))
}
/// Column critical stress (Pa) selecting Johnson below the tangent slenderness and Euler above it; the two agree at the transition (both equal `sigma_y / 2`).
pub fn column_critical_stress(
    yield_strength: f64,
    e_modulus: f64,
    slenderness: f64,
) -> Option<f64> {
    if !sf_pos_bounded(yield_strength) || !sf_pos_bounded(e_modulus) || !nonneg(slenderness) {
        return None;
    }
    // Ratio form, as in Johnson: lambda_c overflowed to
    // inf for subnormal yield, routing every slenderness
    // to Johnson (which then refused past the tangent
    // point instead of Euler governing).
    let r = johnson_ratio(yield_strength, e_modulus, slenderness);
    if r.cmp_abs(ScaledFloat::from_f64(1.0)) != std::cmp::Ordering::Greater {
        johnson_parabolic_critical_stress(yield_strength, e_modulus, slenderness)
    } else {
        // Euler pi^2 E / lambda^2 in ScaledFloat: lambda^2
        // overflowed before the division could shrink it.
        let lambda = ScaledFloat::from_f64(slenderness);
        ScaledFloat::from_f64(SF_PI * SF_PI)
            .mul(ScaledFloat::from_f64(e_modulus))
            .div(lambda.mul(lambda))
            .to_f64()
    }
}
// ---- Structural mechanics: 2D truss finite-element solver ----
/// Truss node coordinates (m).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrussNode {
    pub x: f64,
    pub y: f64,
}
/// Two-force member between node indices, axial rigidity `ea` (N).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrussMember {
    pub node_a: usize,
    pub node_b: usize,
    pub ea: f64,
}
/// Support restraint at a node (pin = both true, roller = one true).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrussSupport {
    pub node: usize,
    pub fix_x: bool,
    pub fix_y: bool,
}
/// Nodal load (N, signed in global x/y).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrussLoad {
    pub node: usize,
    pub fx: f64,
    pub fy: f64,
}
/// Truss solution: nodal displacements (m), member axial forces (N, tensile positive), and support reactions per node (N; zero at unrestrained components).
#[derive(Clone, Debug, PartialEq)]
pub struct TrussSolution {
    pub displacements: Vec<(f64, f64)>,
    pub member_forces: Vec<f64>,
    pub reactions: Vec<(f64, f64)>,
}
/// Solve a planar pin-jointed truss by the direct stiffness method. Assembles the global stiffness matrix, eliminates restrained DOFs and
/// solves the reduced system with `solve_linear`; mechanisms and other singular structures return `None`, as do invalid indices, zero-length
/// members, non-positive `ea`, and over-cap inputs.
pub fn solve_truss(
    nodes: &[TrussNode],
    members: &[TrussMember],
    supports: &[TrussSupport],
    loads: &[TrussLoad],
) -> Option<TrussSolution> {
    let n = nodes.len();
    if n == 0
        || n > MAX_TRUSS_NODES
        || members.is_empty()
        || members.len() > MAX_TRUSS_MEMBERS
        || supports.len() > n
        || loads.len() > 4 * n
    {
        return None;
    }
    if nodes
        .iter()
        .any(|p| !sf_bounded(p.x, 1.0e9) || !sf_bounded(p.y, 1.0e9))
    {
        return None;
    }
    let ndof = 2 * n;
    let mut k = vec![vec![0.0_f64; ndof]; ndof];
    // Precompute member geometry for assembly and force recovery.
    let mut geom: Vec<(f64, f64, f64)> = Vec::with_capacity(members.len()); // (len, cos, sin)
    for m in members {
        if m.node_a >= n || m.node_b >= n || m.node_a == m.node_b || !sf_pos_bounded(m.ea) {
            return None;
        }
        let dx = nodes[m.node_b].x - nodes[m.node_a].x;
        let dy = nodes[m.node_b].y - nodes[m.node_a].y;
        let len = (dx * dx + dy * dy).sqrt();
        if !pos(len) {
            return None;
        }
        let (c, s) = (dx / len, dy / len);
        geom.push((len, c, s));
        let ke = m.ea / len;
        let dofs = [
            2 * m.node_a,
            2 * m.node_a + 1,
            2 * m.node_b,
            2 * m.node_b + 1,
        ];
        let local = [
            [c * c, c * s, -c * c, -c * s],
            [c * s, s * s, -c * s, -s * s],
            [-c * c, -c * s, c * c, c * s],
            [-c * s, -s * s, c * s, s * s],
        ];
        for (i, &di) in dofs.iter().enumerate() {
            for (j, &dj) in dofs.iter().enumerate() {
                k[di][dj] += ke * local[i][j];
                if !fin(k[di][dj]) {
                    return None;
                }
            }
        }
    }
    let mut fixed = vec![false; ndof];
    for sup in supports {
        if sup.node >= n {
            return None;
        }
        if sup.fix_x {
            fixed[2 * sup.node] = true;
        }
        if sup.fix_y {
            fixed[2 * sup.node + 1] = true;
        }
    }
    let mut force = vec![0.0_f64; ndof];
    for ld in loads {
        if ld.node >= n || !sf_bounded(ld.fx, 1.0e15) || !sf_bounded(ld.fy, 1.0e15) {
            return None;
        }
        force[2 * ld.node] += ld.fx;
        force[2 * ld.node + 1] += ld.fy;
    }
    let free: Vec<usize> = (0..ndof).filter(|&d| !fixed[d]).collect();
    let mut u = vec![0.0_f64; ndof];
    if !free.is_empty() {
        let a: Vec<Vec<f64>> = free
            .iter()
            .map(|&i| free.iter().map(|&j| k[i][j]).collect())
            .collect();
        let b: Vec<f64> = free.iter().map(|&i| force[i]).collect();
        let sol = solve_linear(a, b)?;
        if sol.len() != free.len() || sol.iter().any(|&x| !fin(x)) {
            return None;
        }
        for (idx, &d) in free.iter().enumerate() {
            u[d] = sol[idx];
        }
    }
    let mut member_forces = Vec::with_capacity(members.len());
    for (m, &(len, c, s)) in members.iter().zip(geom.iter()) {
        let dux = u[2 * m.node_b] - u[2 * m.node_a];
        let duy = u[2 * m.node_b + 1] - u[2 * m.node_a + 1];
        let f = m.ea / len * (dux * c + duy * s);
        member_forces.push(ok(f)?);
    }
    // Reactions R = K u - F, kept only at restrained components.
    let mut reactions = vec![(0.0_f64, 0.0_f64); n];
    for d in 0..ndof {
        if !fixed[d] {
            continue;
        }
        let mut r = -force[d];
        for j in 0..ndof {
            r += k[d][j] * u[j];
        }
        if !fin(r) {
            return None;
        }
        if d % 2 == 0 {
            reactions[d / 2].0 = r;
        } else {
            reactions[d / 2].1 = r;
        }
    }
    Some(TrussSolution {
        displacements: (0..n).map(|i| (u[2 * i], u[2 * i + 1])).collect(),
        member_forces,
        reactions,
    })
}

// ---- Structural mechanics: Euler-Bernoulli beam finite elements ----
/// Beam nodal support: restrain deflection and/or rotation at `node` (nodes are `0..=element_count`, left to right).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BeamSupport {
    pub node: usize,
    pub fix_deflection: bool,
    pub fix_rotation: bool,
}
/// Beam nodal load: vertical `force` (N, upward positive) and `moment` (N m, counter-clockwise positive).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BeamNodalLoad {
    pub node: usize,
    pub force: f64,
    pub moment: f64,
}
/// Beam FE solution: nodal deflections (m, upward positive), rotations (rad, counter-clockwise positive), and reactions per node as
/// `(force, moment)` (zero at unrestrained components).
#[derive(Clone, Debug, PartialEq)]
pub struct BeamFeSolution {
    pub deflections: Vec<f64>,
    pub rotations: Vec<f64>,
    pub reactions: Vec<(f64, f64)>,
}
/// Solve an Euler-Bernoulli beam with prismatic elements: element `i` has length `element_lengths[i]` (m) and flexural rigidity `ei[i]`
/// (N m^2), connecting nodes `i` and `i + 1`. Only nodal loads are applied (convert distributed loads to equivalent nodal loads first). Unrestrained mechanisms return `None`.
pub fn beam_fe_solve(
    element_lengths: &[f64],
    ei: &[f64],
    supports: &[BeamSupport],
    loads: &[BeamNodalLoad],
) -> Option<BeamFeSolution> {
    let ne = element_lengths.len();
    if ne == 0 || ne > MAX_BEAM_ELEMENTS || ei.len() != ne {
        return None;
    }
    let n_nodes = ne + 1;
    if supports.len() > n_nodes || loads.len() > 4 * n_nodes {
        return None;
    }
    let ndof = 2 * n_nodes;
    let mut k = vec![vec![0.0_f64; ndof]; ndof];
    for e in 0..ne {
        let (l, ei_e) = (element_lengths[e], ei[e]);
        if !sf_pos_bounded(l) || !sf_pos_bounded(ei_e) {
            return None;
        }
        let c = ei_e / l.powi(3);
        let local = [
            [12.0, 6.0 * l, -12.0, 6.0 * l],
            [6.0 * l, 4.0 * l * l, -6.0 * l, 2.0 * l * l],
            [-12.0, -6.0 * l, 12.0, -6.0 * l],
            [6.0 * l, 2.0 * l * l, -6.0 * l, 4.0 * l * l],
        ];
        let dofs = [2 * e, 2 * e + 1, 2 * e + 2, 2 * e + 3];
        for (i, &di) in dofs.iter().enumerate() {
            for (j, &dj) in dofs.iter().enumerate() {
                k[di][dj] += c * local[i][j];
                if !fin(k[di][dj]) {
                    return None;
                }
            }
        }
    }
    let mut fixed = vec![false; ndof];
    for sup in supports {
        if sup.node >= n_nodes {
            return None;
        }
        if sup.fix_deflection {
            fixed[2 * sup.node] = true;
        }
        if sup.fix_rotation {
            fixed[2 * sup.node + 1] = true;
        }
    }
    let mut force = vec![0.0_f64; ndof];
    for ld in loads {
        if ld.node >= n_nodes || !sf_bounded(ld.force, 1.0e15) || !sf_bounded(ld.moment, 1.0e15) {
            return None;
        }
        force[2 * ld.node] += ld.force;
        force[2 * ld.node + 1] += ld.moment;
    }
    let free: Vec<usize> = (0..ndof).filter(|&d| !fixed[d]).collect();
    let mut u = vec![0.0_f64; ndof];
    if !free.is_empty() {
        let a: Vec<Vec<f64>> = free
            .iter()
            .map(|&i| free.iter().map(|&j| k[i][j]).collect())
            .collect();
        let b: Vec<f64> = free.iter().map(|&i| force[i]).collect();
        let sol = solve_linear(a, b)?;
        if sol.len() != free.len() || sol.iter().any(|&x| !fin(x)) {
            return None;
        }
        for (idx, &d) in free.iter().enumerate() {
            u[d] = sol[idx];
        }
    }
    let mut reactions = vec![(0.0_f64, 0.0_f64); n_nodes];
    for d in 0..ndof {
        if !fixed[d] {
            continue;
        }
        let mut r = -force[d];
        for j in 0..ndof {
            r += k[d][j] * u[j];
        }
        if !fin(r) {
            return None;
        }
        if d % 2 == 0 {
            reactions[d / 2].0 = r;
        } else {
            reactions[d / 2].1 = r;
        }
    }
    Some(BeamFeSolution {
        deflections: (0..n_nodes).map(|i| u[2 * i]).collect(),
        rotations: (0..n_nodes).map(|i| u[2 * i + 1]).collect(),
        reactions,
    })
}

// ---- Fluid mechanics: pipe flow ----
/// Flow regime by Reynolds number (pipe-flow thresholds 2300 / 4000).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowRegime {
    Laminar,
    Transitional,
    Turbulent,
}
/// Reynolds number `rho v D / mu` (dimensionless): density kg/m^3, velocity m/s (magnitude), diameter/length m, dynamic viscosity Pa s.
pub fn fluid_reynolds_number(
    density: f64,
    velocity: f64,
    diameter: f64,
    dynamic_viscosity: f64,
) -> Option<f64> {
    if !sf_pos_bounded(density)
        || !nonneg(velocity)
        || velocity > 1.0e9
        || !sf_pos_bounded(diameter)
        || !sf_pos_bounded(dynamic_viscosity)
    {
        return None;
    }
    ok(density * velocity * diameter / dynamic_viscosity)
}
/// Regime for a Reynolds number: laminar below 2300, transitional 2300..4000, turbulent at or above 4000.
pub fn fluid_flow_regime(reynolds: f64) -> Option<FlowRegime> {
    if !nonneg(reynolds) {
        return None;
    }
    Some(if reynolds < 2300.0 {
        FlowRegime::Laminar
    } else if reynolds < 4000.0 {
        FlowRegime::Transitional
    } else {
        FlowRegime::Turbulent
    })
}
/// Darcy friction factor from the Colebrook equation, solved by fixed-point iteration seeded with the Haaland approximation.
/// Laminar flow (`Re < 2300`) returns `64 / Re`; the transitional band `2300 <= Re < 4000` is refused (no reliable correlation), as are
/// relative roughness `roughness / diameter >= 0.1` and non-convergence. `roughness` is the absolute roughness height (m, >= 0).
pub fn pipe_friction_factor_colebrook(reynolds: f64, roughness: f64, diameter: f64) -> Option<f64> {
    if !pos(reynolds) || !nonneg(roughness) || roughness > 1.0e9 || !sf_pos_bounded(diameter) {
        return None;
    }
    let rel = roughness / diameter;
    if rel >= 0.1 {
        return None;
    }
    if reynolds < 2300.0 {
        return ok(64.0 / reynolds);
    }
    if reynolds < 4000.0 {
        return None;
    }
    let mut f = pipe_friction_factor_haaland(reynolds, roughness, diameter)?;
    for _ in 0..100 {
        let inv_sqrt = -2.0 * (rel / 3.7 + 2.51 / (reynolds * f.sqrt())).log10();
        if !pos(inv_sqrt) {
            return None;
        }
        let f_new = 1.0 / (inv_sqrt * inv_sqrt);
        if (f_new - f).abs() <= 1.0e-13 * f_new {
            return ok(f_new);
        }
        f = f_new;
    }
    None // failed to converge
}
/// Darcy friction factor from the explicit Haaland approximation to Colebrook. Same domain rules as [`pipe_friction_factor_colebrook`].
pub fn pipe_friction_factor_haaland(reynolds: f64, roughness: f64, diameter: f64) -> Option<f64> {
    if !pos(reynolds) || !nonneg(roughness) || roughness > 1.0e9 || !sf_pos_bounded(diameter) {
        return None;
    }
    let rel = roughness / diameter;
    if rel >= 0.1 {
        return None;
    }
    if reynolds < 2300.0 {
        return ok(64.0 / reynolds);
    }
    if reynolds < 4000.0 {
        return None;
    }
    let inv_sqrt = -1.8 * ((rel / 3.7).powf(1.11) + 6.9 / reynolds).log10();
    if pos(inv_sqrt) {
        ok(1.0 / (inv_sqrt * inv_sqrt))
    } else {
        None
    }
}
/// Darcy-Weisbach friction head loss `f (L/D) v^2/(2g)` (m of fluid).
pub fn pipe_head_loss_darcy(
    friction_factor: f64,
    length: f64,
    diameter: f64,
    velocity: f64,
) -> Option<f64> {
    if !nonneg(friction_factor)
        || friction_factor > 10.0
        || !nonneg(length)
        || length > 1.0e12
        || !sf_pos_bounded(diameter)
        || !sf_bounded(velocity, 1.0e9)
    {
        return None;
    }
    ok(friction_factor * (length / diameter) * velocity * velocity
        / (2.0 * FLUID_STANDARD_GRAVITY_M_S2))
}
/// Minor-loss head `K v^2/(2g)` (m) for loss coefficient `k_total` (sum of fitting coefficients, >= 0).
pub fn pipe_minor_head_loss(k_total: f64, velocity: f64) -> Option<f64> {
    if nonneg(k_total) && k_total <= 1.0e9 && sf_bounded(velocity, 1.0e9) {
        ok(k_total * velocity * velocity / (2.0 * FLUID_STANDARD_GRAVITY_M_S2))
    } else {
        None
    }
}
// ---- Fluid mechanics: open channels, weirs, orifices, Bernoulli ----
/// Open-channel flow state (SI): area m^2, wetted perimeter / top width / hydraulic radius / hydraulic depth m, mean velocity m/s, flow m^3/s,
/// Froude number `v / sqrt(g * hydraulic_depth)`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpenChannelFlow {
    pub area: f64,
    pub wetted_perimeter: f64,
    pub hydraulic_radius: f64,
    pub top_width: f64,
    pub hydraulic_depth: f64,
    pub velocity: f64,
    pub flow_rate: f64,
    pub froude: f64,
}
/// Manning mean velocity `(1/n) R^(2/3) S^(1/2)` (m/s): roughness coefficient `n`, hydraulic radius `r` (m), bed slope `slope` (m/m).
pub fn manning_velocity(n: f64, hydraulic_radius: f64, slope: f64) -> Option<f64> {
    if sf_pos_bounded(n) && sf_pos_bounded(hydraulic_radius) && nonneg(slope) && slope <= 10.0 {
        ok(hydraulic_radius.powf(2.0 / 3.0) * slope.sqrt() / n)
    } else {
        None
    }
}
/// Manning flow rate `A v` (m^3/s).
pub fn manning_flow_rate(n: f64, area: f64, hydraulic_radius: f64, slope: f64) -> Option<f64> {
    if sf_pos_bounded(area) {
        ok(area * manning_velocity(n, hydraulic_radius, slope)?)
    } else {
        None
    }
}
fn sf_open_channel(
    area: f64,
    wetted: f64,
    top_width: f64,
    n: f64,
    slope: f64,
) -> Option<OpenChannelFlow> {
    if !pos(area) || !pos(wetted) || !pos(top_width) {
        return None;
    }
    let r = area / wetted;
    let v = manning_velocity(n, r, slope)?;
    let hyd_depth = area / top_width;
    let flow = OpenChannelFlow {
        area,
        wetted_perimeter: wetted,
        hydraulic_radius: r,
        top_width,
        hydraulic_depth: hyd_depth,
        velocity: v,
        flow_rate: area * v,
        froude: v / (FLUID_STANDARD_GRAVITY_M_S2 * hyd_depth).sqrt(),
    };
    if fin(flow.flow_rate) && fin(flow.froude) {
        Some(flow)
    } else {
        None
    }
}
/// Rectangular channel, width `width`, flow depth `depth` (m).
pub fn open_channel_rectangular_flow(
    width: f64,
    depth: f64,
    n: f64,
    slope: f64,
) -> Option<OpenChannelFlow> {
    if !sf_pos_bounded(width) || !sf_pos_bounded(depth) {
        return None;
    }
    sf_open_channel(width * depth, width + 2.0 * depth, width, n, slope)
}
/// Normal (uniform-flow) depth in a rectangular channel for a target flow rate, by bisection on the monotone Manning relation. Returns depth (m).
pub fn open_channel_rectangular_normal_depth(
    width: f64,
    target_flow: f64,
    n: f64,
    slope: f64,
) -> Option<f64> {
    if !sf_pos_bounded(width) || !sf_pos_bounded(target_flow) || !sf_pos_bounded(n) || !pos(slope) {
        return None;
    }
    sf_normal_depth(target_flow, |y| {
        open_channel_rectangular_flow(width, y, n, slope).map(|f| f.flow_rate)
    })
}
fn sf_normal_depth<F: Fn(f64) -> Option<f64>>(target_flow: f64, flow_at: F) -> Option<f64> {
    // Bracket: double the upper depth until it carries the
    // target flow. lo starts at 0 (zero depth, zero flow):
    // an absolute 1e-12 floor returned depths carrying
    // orders of magnitude more than a tiny target flow.
    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    loop {
        let q_hi = flow_at(hi)?;
        if q_hi >= target_flow {
            break;
        }
        hi *= 2.0;
        if hi > 1.0e7 {
            return None;
        }
    }
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if flow_at(mid)? < target_flow {
            lo = mid;
        } else {
            hi = mid;
        }
        if hi - lo <= 1.0e-12 * hi {
            break;
        }
    }
    ok(0.5 * (lo + hi))
}
fn sf_discharge_coeff(cd: f64) -> bool {
    pos(cd) && cd <= 1.0
}
/// Rectangular sharp-crested weir (Francis form): `Q = (2/3) Cd sqrt(2g) L H^(3/2)` (m^3/s), crest length `crest_length` and head `head` above the crest (m), `0 < Cd <= 1`.
pub fn weir_rectangular_flow(cd: f64, crest_length: f64, head: f64) -> Option<f64> {
    if sf_discharge_coeff(cd) && sf_pos_bounded(crest_length) && nonneg(head) && head <= 1.0e9 {
        ok(2.0 / 3.0
            * cd
            * (2.0 * FLUID_STANDARD_GRAVITY_M_S2).sqrt()
            * crest_length
            * head.powf(1.5))
    } else {
        None
    }
}
/// Orifice flow `Q = Cd A sqrt(2 g H)` (m^3/s): orifice area `area` (m^2), head difference `head` (m).
pub fn orifice_flow(cd: f64, area: f64, head: f64) -> Option<f64> {
    if sf_discharge_coeff(cd) && sf_pos_bounded(area) && nonneg(head) && head <= 1.0e12 {
        ok(cd * area * (2.0 * FLUID_STANDARD_GRAVITY_M_S2 * head).sqrt())
    } else {
        None
    }
}
// ---- Fluid mechanics: pumps, water hammer, cavitation ----
/// Pump operating point where a quadratic pump curve `H = shutoff_head - pump_k Q^2` meets a system curve `H = static_head + system_k Q^2`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PumpOperatingPoint {
    pub flow: f64,
    pub head: f64,
}
/// Solve the pump/system operating point (flow m^3/s, head m). Refused when the shutoff head cannot overcome the static head, or
/// when both quadratic coefficients are zero (no defined intersection).
pub fn pump_operating_point(
    shutoff_head: f64,
    pump_k: f64,
    static_head: f64,
    system_k: f64,
) -> Option<PumpOperatingPoint> {
    if !sf_bounded(shutoff_head, 1.0e12)
        || !sf_bounded(static_head, 1.0e12)
        || !nonneg(pump_k)
        || pump_k > 1.0e15
        || !nonneg(system_k)
        || system_k > 1.0e15
        || shutoff_head <= static_head
        || pump_k + system_k <= 0.0
    {
        return None;
    }
    // Scaled ratio: (shutoff - static)/(pump_k + system_k)
    // overflowed for system_k ~ 1e-297 although q and head
    // are ordinary. head = static + diff * system_k/(sum)
    // avoids q^2 entirely.
    let diff = ScaledFloat::from_f64(shutoff_head).sub(ScaledFloat::from_f64(static_head));
    let k_sum = ScaledFloat::from_f64(pump_k).add(ScaledFloat::from_f64(system_k));
    let q = diff.div(k_sum).sqrt().to_f64().unwrap_or(f64::INFINITY);
    let head = ScaledFloat::from_f64(static_head)
        .add(diff.mul(ScaledFloat::from_f64(system_k).div(k_sum)))
        .to_f64()
        .unwrap_or(f64::INFINITY);
    if fin(q) && fin(head) {
        Some(PumpOperatingPoint { flow: q, head })
    } else {
        None
    }
}
// ---- Heat transfer: conduction ----
/// One layer of a composite plane wall: thermal conductivity `conductivity` (W/(m K)) and `thickness` (m).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WallLayer {
    pub conductivity: f64,
    pub thickness: f64,
}
fn sf_wall_layers_valid(layers: &[WallLayer]) -> bool {
    !layers.is_empty()
        && layers.len() <= MAX_WALL_LAYERS
        && layers
            .iter()
            .all(|l| sf_pos_bounded(l.conductivity) && sf_pos_bounded(l.thickness))
}
/// Heat rate (W) through a composite plane wall of `layers` in series, area `area` (m^2), overall temperature drop `delta_t` (K, signed).
pub fn heat_composite_wall_heat_rate(layers: &[WallLayer], area: f64, delta_t: f64) -> Option<f64> {
    if !sf_wall_layers_valid(layers) || !sf_pos_bounded(area) || !sf_bounded(delta_t, 1.0e7) {
        return None;
    }
    // ScaledFloat: conductivity * area underflowed to 0,
    // reading the layer resistance as inf and q as 0
    // instead of a representable subnormal.
    let mut r_total = ScaledFloat::zero();
    for l in layers {
        r_total = r_total.add(
            ScaledFloat::from_f64(l.thickness)
                .div(ScaledFloat::from_f64(l.conductivity).mul(ScaledFloat::from_f64(area))),
        );
    }
    if r_total.is_zero() || r_total.is_negative() {
        None
    } else {
        ScaledFloat::from_f64(delta_t).div(r_total).to_f64()
    }
}
/// Heat rate (W) through a cylindrical shell (pipe wall / insulation): `2 pi k L delta_t / ln(r_outer/r_inner)`, signed with `delta_t` (K).
pub fn heat_cylindrical_shell(
    conductivity: f64,
    length: f64,
    r_inner: f64,
    r_outer: f64,
    delta_t: f64,
) -> Option<f64> {
    if !sf_bounded(delta_t, 1.0e7) {
        return None;
    }
    ok(delta_t / heat_thermal_resistance_cylindrical(conductivity, length, r_inner, r_outer)?)
}
// ---- Heat transfer: convection correlations ----
/// Dittus-Boelter Nusselt number for turbulent internal flow: `Nu = 0.023 Re^0.8 Pr^n`, `n = 0.4` when the wall heats the fluid,
/// `0.3` when it cools it. Valid `Re >= 10000`, `0.6 <= Pr <= 250`.
pub fn heat_dittus_boelter_nusselt(reynolds: f64, prandtl: f64, heating: bool) -> Option<f64> {
    if !fin(reynolds)
        || reynolds < 10_000.0
        || reynolds > 1.0e12
        || !(0.6..=250.0).contains(&prandtl)
    {
        return None;
    }
    let n = if heating { 0.4 } else { 0.3 };
    ok(0.023 * reynolds.powf(0.8) * prandtl.powf(n))
}
// ---- Heat transfer: radiation, fins, heat exchangers, transients ----
fn sf_emissivity(e: f64) -> bool {
    pos(e) && e <= 1.0
}
fn sf_temperature_k(t: f64) -> bool {
    nonneg(t) && t <= 1.0e7
}
/// Net radiative exchange between two large parallel gray plates (W, positive from plate 1 to plate 2): `sigma A (T1^4 - T2^4) / (1/e1 + 1/e2 - 1)`, temperatures in kelvin.
pub fn heat_radiation_exchange_gray_plates(
    area: f64,
    emissivity1: f64,
    emissivity2: f64,
    t1_k: f64,
    t2_k: f64,
) -> Option<f64> {
    if !sf_pos_bounded(area)
        || !sf_emissivity(emissivity1)
        || !sf_emissivity(emissivity2)
        || !sf_temperature_k(t1_k)
        || !sf_temperature_k(t2_k)
    {
        return None;
    }
    // Factored T1^4 - T2^4: the direct difference cancelled
    // for near-equal plate temperatures. Denominator as
    // (e1 + e2 - e1 e2)/(e1 e2) in scaled arithmetic:
    // 1/e overflowed for subnormal emissivities although
    // sigma A T^4 e/2 is representable.
    let e1 = ScaledFloat::from_f64(emissivity1);
    let e2 = ScaledFloat::from_f64(emissivity2);
    let denom = e1.add(e2).sub(e1.mul(e2)).div(e1.mul(e2));
    ScaledFloat::from_f64(HEAT_STEFAN_BOLTZMANN_W_M2_K4)
        .mul(ScaledFloat::from_f64(area))
        .mul(ScaledFloat::from_f64(t1_k - t2_k))
        .mul(ScaledFloat::from_f64(t1_k + t2_k))
        .mul(ScaledFloat::from_f64(t1_k * t1_k + t2_k * t2_k))
        .div(denom)
        .to_f64()
        .and_then(ok)
}
/// Straight-fin efficiency with adiabatic tip, `tanh(m L) / (m L)` (dimensionless, in `(0, 1]`).
pub fn heat_fin_efficiency(
    h: f64,
    k: f64,
    perimeter: f64,
    cross_area: f64,
    length: f64,
) -> Option<f64> {
    if !sf_pos_bounded(length)
        || !sf_pos_bounded(h)
        || !sf_pos_bounded(k)
        || !sf_pos_bounded(perimeter)
        || !sf_pos_bounded(cross_area)
    {
        return None;
    }
    // Scaled m*L: m itself can overflow/underflow f64 while
    // tanh(mL)/(mL) is representable (1 at tiny mL, ~1/(mL)
    // at huge mL).
    let m = ScaledFloat::from_f64(h)
        .mul(ScaledFloat::from_f64(perimeter))
        .div(ScaledFloat::from_f64(k).mul(ScaledFloat::from_f64(cross_area)))
        .sqrt();
    let ml = m.mul(ScaledFloat::from_f64(length));
    // Branch on the scaled magnitude, not to_f64: tiny mL
    // (1e-640) underflows to_f64() to 0 and fell into the
    // huge-mL 1/(mL) fallback, refusing an efficiency of 1.
    if ml.cmp_abs(ScaledFloat::from_f64(1e-8)) == std::cmp::Ordering::Less {
        // tanh(v)/v = 1 - v^2/3 + ...; v^2 < 1e-16 here.
        return Some(1.0);
    }
    match ml.to_f64() {
        // mL > 0 mathematically (all inputs positive), so
        // an f64 0 is underflow below the smallest
        // subnormal, where tanh(mL) / (mL) is 1 to f64
        // precision — not the 1 / (mL) huge-mL route, which
        // refused.
        Some(0.0) => Some(1.0),
        Some(v) if pos(v) && v <= 20.0 => ok(v.tanh() / v),
        _ => ScaledFloat::from_f64(1.0).div(ml).to_f64(),
    }
}
/// Heat-exchanger result from the epsilon-NTU method.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HeatExchangerResult {
    pub effectiveness: f64,
    pub ntu: f64,
    pub capacity_ratio: f64,
    pub heat_rate: f64,
    pub t_hot_out: f64,
    pub t_cold_out: f64,
}
/// Effectiveness from NTU and capacity ratio `cr = C_min / C_max` (`0 <= cr <= 1`), counterflow or parallel flow.
pub fn hx_effectiveness_from_ntu(ntu: f64, cr: f64, counterflow: bool) -> Option<f64> {
    if !nonneg(ntu) || ntu > 1.0e9 || !nonneg(cr) || cr > 1.0 {
        return None;
    }
    // expm1 forms: 1 - exp(-tiny NTU) cancelled to 0.
    // Counterflow denominator 1 - cr*e = (1 - cr) + cr*(1 - e).
    let eps = if counterflow {
        if (1.0 - cr).abs() <= 1.0e-12 {
            ntu / (1.0 + ntu)
        } else {
            let one_minus_e = -(-ntu * (1.0 - cr)).exp_m1();
            one_minus_e / ((1.0 - cr) + cr * one_minus_e)
        }
    } else {
        -(-ntu * (1.0 + cr)).exp_m1() / (1.0 + cr)
    };
    if fin(eps) && (0.0..=1.0).contains(&eps) {
        ok(eps)
    } else {
        None
    }
}
/// Rate a heat exchanger by epsilon-NTU: overall conductance `ua` (W/K), hot/cold capacity rates `c_hot`, `c_cold` (W/K), inlet
/// temperatures (K or degC, consistently; only differences and the returned outlets use the scale). Requires `t_hot_in > t_cold_in`.
pub fn heat_exchanger_epsilon_ntu(
    ua: f64,
    c_hot: f64,
    c_cold: f64,
    t_hot_in: f64,
    t_cold_in: f64,
    counterflow: bool,
) -> Option<HeatExchangerResult> {
    if !sf_pos_bounded(ua)
        || !sf_pos_bounded(c_hot)
        || !sf_pos_bounded(c_cold)
        || !sf_bounded(t_hot_in, 1.0e7)
        || !sf_bounded(t_cold_in, 1.0e7)
        || t_hot_in <= t_cold_in
    {
        return None;
    }
    let c_min = c_hot.min(c_cold);
    let c_max = c_hot.max(c_cold);
    let ntu = ua / c_min;
    let cr = c_min / c_max;
    let eps = hx_effectiveness_from_ntu(ntu, cr, counterflow)?;
    let q = eps * c_min * (t_hot_in - t_cold_in);
    let r = HeatExchangerResult {
        effectiveness: eps,
        ntu,
        capacity_ratio: cr,
        heat_rate: q,
        t_hot_out: t_hot_in - q / c_hot,
        t_cold_out: t_cold_in + q / c_cold,
    };
    if fin(r.heat_rate) && fin(r.t_hot_out) && fin(r.t_cold_out) {
        Some(r)
    } else {
        None
    }
}
/// Thermal resistance of a cylindrical shell `ln(r_outer/r_inner) / (2 pi k L)` (K/W).
pub fn heat_thermal_resistance_cylindrical(
    conductivity: f64,
    length: f64,
    r_inner: f64,
    r_outer: f64,
) -> Option<f64> {
    if !sf_pos_bounded(conductivity)
        || !sf_pos_bounded(length)
        || !sf_pos_bounded(r_inner)
        || !sf_pos_bounded(r_outer)
        || r_outer <= r_inner
    {
        return None;
    }
    // ln(r_outer) - ln(r_inner): the ratio itself overflows
    // for radii at opposite ends of the accepted domain;
    // ln_1p keeps precision when the radii are close.
    let ratio_minus_one = (r_outer - r_inner) / r_inner;
    let log_ratio = if ratio_minus_one < 0.5 {
        ratio_minus_one.ln_1p()
    } else {
        r_outer.ln() - r_inner.ln()
    };
    ok(log_ratio / (2.0 * SF_PI * conductivity * length))
}

/// Fin parameter `m = sqrt(h P / (k A_c))` (1/m) for a straight fin of uniform cross-section: perimeter `perimeter` (m), cross-sectional
/// area `cross_area` (m^2), conductivity `k` (W/(m K)), film coefficient `h` (W/(m^2 K)).
pub fn heat_fin_parameter_m(h: f64, k: f64, perimeter: f64, cross_area: f64) -> Option<f64> {
    if sf_pos_bounded(h)
        && sf_pos_bounded(k)
        && sf_pos_bounded(perimeter)
        && sf_pos_bounded(cross_area)
    {
        // ScaledFloat: h*P and k*A each underflowed to 0 at
        // opposite ends of the accepted domain.
        ScaledFloat::from_f64(h)
            .mul(ScaledFloat::from_f64(perimeter))
            .div(ScaledFloat::from_f64(k).mul(ScaledFloat::from_f64(cross_area)))
            .sqrt()
            .to_f64()
    } else {
        None
    }
}

/// Temperature, degC, recovered from enthalpy (kJ/kg dry air) and humidity ratio W by inverting [`psychro_enthalpy_kj_per_kg_da`]: `T =
/// (h - 2501 W)/(1.006 + 1.86 W)`.
pub fn psychro_temperature_from_enthalpy_c(h_kj_per_kg_da: f64, w: f64) -> Option<f64> {
    if !partb_bounded(h_kj_per_kg_da, 1.0e4) || !partb_unit_interval(w) {
        return None;
    }
    let t = (h_kj_per_kg_da - 2501.0 * w) / (1.006 + 1.86 * w);
    if fin(t) && (-100.0..=200.0).contains(&t) {
        Some(t)
    } else {
        None
    }
}

/// Wavelength, m, at frequency `freq_hz`: `lambda = c/f`.
pub fn rf_wavelength_m(freq_hz: f64) -> Option<f64> {
    if !pos(freq_hz) || freq_hz > RF_MAX_FREQUENCY_HZ {
        return None;
    }
    ok(RF_SPEED_OF_LIGHT_M_PER_S / freq_hz)
}

/// Linear power ratio from decibels: `10^(dB/10)`.
pub fn rf_db_to_power_ratio(db: f64) -> Option<f64> {
    if !partb_bounded(db, 3000.0) {
        return None;
    }
    ok(10.0_f64.powf(db / 10.0))
}

/// Power ratio in decibels from a linear power ratio > 0: `10 log10(x)`.
pub fn rf_power_ratio_to_db(ratio: f64) -> Option<f64> {
    if !pos(ratio) || ratio > 1.0e300 {
        return None;
    }
    ok(10.0 * ratio.log10())
}

#[cfg(test)]
mod tests_part_a {
    use super::*;
    fn approx(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() <= tol, "{a} vs {b} (tol {tol})");
    }
    #[test]
    fn section_polygon_square_both_windings() {
        for pts in [
            [(0.0, 0.0), (2.0, 0.0), (2.0, 2.0), (0.0, 2.0)],
            [(0.0, 0.0), (0.0, 2.0), (2.0, 2.0), (2.0, 0.0)],
        ] {
            let s = section_polygon(&pts).unwrap();
            approx(s.area, 4.0, 1e-12);
            approx(s.centroid_x, 1.0, 1e-12);
            approx(s.centroid_y, 1.0, 1e-12);
            approx(s.i_x, 4.0 / 3.0, 1e-12); // b h^3/12 = 2*8/12
            approx(s.i_y, 4.0 / 3.0, 1e-12);
            approx(s.i_xy, 0.0, 1e-12);
        }
        // Right triangle: centroid at (b/3, h/3).
        let t = section_polygon(&[(0.0, 0.0), (3.0, 0.0), (0.0, 3.0)]).unwrap();
        approx(t.area, 4.5, 1e-12);
        approx(t.centroid_x, 1.0, 1e-12);
        approx(t.centroid_y, 1.0, 1e-12);
    }
    #[test]
    fn buckling_euler_johnson() {
        // pi^2 E I/(KL)^2 = pi^2*200e9*1e-6/4
        approx(
            euler_buckling_load(200.0e9, 1.0e-6, 2.0, 1.0).unwrap(),
            493_480.22,
            1.0,
        );
        approx(slenderness_ratio(1.0, 2.0, 0.02).unwrap(), 100.0, 1e-12);
        // Johnson at lambda=50, sy=250 MPa, E=200 GPa: ~230.2 MPa.
        approx(
            johnson_parabolic_critical_stress(250.0e6, 200.0e9, 50.0).unwrap(),
            230.21e6,
            0.05e6,
        );
        // At the tangent slenderness both formulas give sy/2.
        let lambda_c = (2.0 * std::f64::consts::PI.powi(2) * 200.0e9 / 250.0e6).sqrt();
        approx(
            column_critical_stress(250.0e6, 200.0e9, lambda_c).unwrap(),
            125.0e6,
            1.0,
        );
        // Long column: Euler governs and is below sy/2.
        let long = column_critical_stress(250.0e6, 200.0e9, 200.0).unwrap();
        approx(long, std::f64::consts::PI.powi(2) * 200.0e9 / 40_000.0, 1.0);
        assert!(johnson_parabolic_critical_stress(250.0e6, 200.0e9, 200.0).is_none());
    }
    #[test]
    fn truss_triangle_known_forces() {
        // Apex load 10 kN down; diagonals sqrt(13) long, reactions 5 kN.
        let nodes = [
            TrussNode { x: 0.0, y: 0.0 },
            TrussNode { x: 4.0, y: 0.0 },
            TrussNode { x: 2.0, y: 3.0 },
        ];
        let members = [
            TrussMember {
                node_a: 0,
                node_b: 2,
                ea: 1.0e8,
            },
            TrussMember {
                node_a: 1,
                node_b: 2,
                ea: 1.0e8,
            },
            TrussMember {
                node_a: 0,
                node_b: 1,
                ea: 1.0e8,
            },
        ];
        let supports = [
            TrussSupport {
                node: 0,
                fix_x: true,
                fix_y: true,
            },
            TrussSupport {
                node: 1,
                fix_x: false,
                fix_y: true,
            },
        ];
        let loads = [TrussLoad {
            node: 2,
            fx: 0.0,
            fy: -10_000.0,
        }];
        let sol = solve_truss(&nodes, &members, &supports, &loads).unwrap();
        approx(sol.member_forces[0], -6009.25, 0.01); // compression
        approx(sol.member_forces[1], -6009.25, 0.01);
        approx(sol.member_forces[2], 10_000.0 / 3.0, 0.01); // tension
        approx(sol.reactions[0].1, 5000.0, 1e-6);
        approx(sol.reactions[1].1, 5000.0, 1e-6);
        approx(sol.reactions[0].0, 0.0, 1e-6);
        assert!(sol.displacements[2].1 < 0.0);
        assert!(sol.displacements[1].0 > 0.0); // bottom chord stretches
    }
    #[test]
    fn beam_fe_matches_analytic() {
        let (e, i) = (200.0e9, 1.0e-5);
        let ei = e * i;
        // Simply supported, two elements, centre point load.
        let sol = beam_fe_solve(
            &[2.0, 2.0],
            &[ei, ei],
            &[
                BeamSupport {
                    node: 0,
                    fix_deflection: true,
                    fix_rotation: false,
                },
                BeamSupport {
                    node: 2,
                    fix_deflection: true,
                    fix_rotation: false,
                },
            ],
            &[BeamNodalLoad {
                node: 1,
                force: -1000.0,
                moment: 0.0,
            }],
        )
        .unwrap();
        approx(sol.deflections[1], -1000.0 * 64.0 / (48.0 * ei), 1e-12);
        approx(sol.reactions[0].0, 500.0, 1e-6);
        approx(sol.reactions[2].0, 500.0, 1e-6);
        approx(sol.rotations[0], -sol.rotations[2], 1e-15);
        // Cantilever, one element, tip load: exact nodal solution.
        let cant = beam_fe_solve(
            &[2.0],
            &[ei],
            &[BeamSupport {
                node: 0,
                fix_deflection: true,
                fix_rotation: true,
            }],
            &[BeamNodalLoad {
                node: 1,
                force: -1000.0,
                moment: 0.0,
            }],
        )
        .unwrap();
        approx(cant.deflections[1], -1000.0 * 8.0 / (3.0 * ei), 1e-12);
        approx(cant.rotations[1], -1000.0 * 4.0 / (2.0 * ei), 1e-12);
        approx(cant.reactions[0].0, 1000.0, 1e-6);
        approx(cant.reactions[0].1, 2000.0, 1e-6);
    }
    #[test]
    fn reynolds_and_friction_factor() {
        let re = fluid_reynolds_number(1000.0, 2.0, 0.1, 0.001).unwrap();
        approx(re, 200_000.0, 1e-6);
        assert_eq!(fluid_flow_regime(re), Some(FlowRegime::Turbulent));
        assert_eq!(fluid_flow_regime(1000.0), Some(FlowRegime::Laminar));
        assert_eq!(fluid_flow_regime(3000.0), Some(FlowRegime::Transitional));
        // Moody-chart value: Re=1e5, eps/D=0.001 -> f = 0.02217.
        approx(
            pipe_friction_factor_colebrook(1.0e5, 5.0e-5, 0.05).unwrap(),
            0.022_175,
            2.0e-6,
        );
        approx(
            pipe_friction_factor_haaland(1.0e5, 5.0e-5, 0.05).unwrap(),
            0.021_966,
            2.0e-6,
        );
        approx(
            pipe_friction_factor_colebrook(1000.0, 0.0, 0.05).unwrap(),
            0.064,
            1e-15,
        );
        assert!(pipe_friction_factor_colebrook(3000.0, 0.0, 0.05).is_none()); // transitional
                                                                              // Smooth pipe at Re=1e5: f ~ 0.0180.
        approx(
            pipe_friction_factor_colebrook(1.0e5, 0.0, 0.05).unwrap(),
            0.0180,
            2.0e-4,
        );
    }
    #[test]
    fn singular_structures_refused() {
        // Truss with no supports: rigid-body mechanism.
        let nodes = [TrussNode { x: 0.0, y: 0.0 }, TrussNode { x: 1.0, y: 0.0 }];
        let members = [TrussMember {
            node_a: 0,
            node_b: 1,
            ea: 1.0e8,
        }];
        let loads = [TrussLoad {
            node: 1,
            fx: 100.0,
            fy: 0.0,
        }];
        assert!(solve_truss(&nodes, &members, &[], &loads).is_none());
        // Bad member index and zero-length member.
        let bad = [TrussMember {
            node_a: 0,
            node_b: 7,
            ea: 1.0e8,
        }];
        assert!(solve_truss(&nodes, &bad, &[], &loads).is_none());
        let zero = [TrussMember {
            node_a: 0,
            node_b: 0,
            ea: 1.0e8,
        }];
        assert!(solve_truss(&nodes, &zero, &[], &loads).is_none());
        // Oversized truss.
        let big_nodes: Vec<TrussNode> = (0..65)
            .map(|i| TrussNode {
                x: i as f64,
                y: 0.0,
            })
            .collect();
        assert!(solve_truss(&big_nodes, &members, &[], &loads).is_none());
        // Beam FE with no supports, and mismatched element data.
        assert!(beam_fe_solve(
            &[1.0],
            &[1.0e6],
            &[],
            &[BeamNodalLoad {
                node: 1,
                force: -100.0,
                moment: 0.0
            }]
        )
        .is_none());
        assert!(beam_fe_solve(&[1.0, 1.0], &[1.0e6], &[], &[]).is_none());
    }
}
// Leap-23, part B: thermodynamics + psychrometrics, electrical power + RF.
// Conventions: SI units unless a name/doc says otherwise (psychrometrics uses
// degC for air temperature; cycle enthalpies are kJ/kg). Absolute temperatures
// are kelvin and must be > 0 where the physics requires it. Every public
// function validates inputs (finite, in physical domain, below the caps
// below) and returns `None` on violation instead of panicking or producing a
// non-finite result. Angles are radians; power factor is a magnitude in
// [0, 1] with lagging reactive power positive. Complex quantities (phasors,
// impedances, ABCD entries) are `(re, im)` tuples; see [`ElecPhasor`]. This
// fragment uses only the shared header helpers (`fin`, `pos`, `nonneg`, `ok`,
// `solve_linear`, `SplitMix64`, `normal_cdf`) and std; it defines no imports.
pub const THERMO_R_UNIVERSAL_J_PER_MOL_K: f64 = 8.314_462_618; // Universal gas constant, J/(mol*K) (CODATA exact-ish value).
pub const THERMO_R_AIR_J_PER_KG_K: f64 = 287.05; // Specific gas constant of dry air, J/(kg*K).
pub const PSYCHRO_MOLAR_MASS_RATIO: f64 = 0.621_945; // Ratio of molar masses, water vapour to dry air (dimensionless).
pub const PSYCHRO_STANDARD_PRESSURE_PA: f64 = 101_325.0; // Standard atmospheric pressure, Pa.
pub const RF_SPEED_OF_LIGHT_M_PER_S: f64 = 299_792_458.0; // Speed of light in vacuum, m/s (exact, SI).
pub const RF_BOLTZMANN_J_PER_K: f64 = 1.380_649e-23; // Boltzmann constant, J/K (exact, SI).
pub const RF_MU0_H_PER_M: f64 = 1.256_637_061_4e-6; // Permeability of free space, H/m (approx. 4*pi*1e-7).
pub const THERMO_MAX_TEMP_K: f64 = 20_000.0; // Largest absolute temperature accepted anywhere in this fragment, K.
pub const THERMO_MAX_PRESSURE_PA: f64 = 1.0e10; // Largest pressure magnitude accepted anywhere in this fragment, Pa.
pub const THERMO_MAX_MAGNITUDE: f64 = 1.0e15; // Largest generic magnitude (volumes, masses, energies, ...) accepted.
pub const ELEC_MAX_MAGNITUDE: f64 = 1.0e12; // Largest voltage / current magnitude accepted in the electrical section.
pub const RF_MAX_FREQUENCY_HZ: f64 = 1.0e15; // Largest frequency accepted in the RF section, Hz.
pub const ELEC_MAX_BUSES: usize = 256; // Largest bus count accepted by the DC power-flow solver.
pub const ELEC_MAX_BRANCHES: usize = 4_096; // Largest branch / stage count accepted by list-taking functions.
/// True when `x` is finite and `|x| <= cap`.
fn partb_bounded(x: f64, cap: f64) -> bool {
    fin(x) && x.abs() <= cap
}
/// True when `x` is a usable absolute temperature: finite, `0 < x <= cap`.
fn partb_temp_k(x: f64) -> bool {
    pos(x) && x <= THERMO_MAX_TEMP_K
}
/// True when `x` is a usable absolute pressure: finite, `0 < x <= cap`.
fn partb_pressure_pa(x: f64) -> bool {
    pos(x) && x <= THERMO_MAX_PRESSURE_PA
}
/// True when `gamma` is a physical ratio of specific heats, `1 < gamma <= 5/3` (the monatomic ideal-gas limit), with a hair of
/// tolerance at the top.
fn partb_gamma_ok(gamma: f64) -> bool {
    fin(gamma) && gamma > 1.0 && gamma <= 5.0 / 3.0 + 1.0e-9
}
/// True when `x` is a power-factor / efficiency / ratio magnitude in `[0, 1]`.
fn partb_unit_interval(x: f64) -> bool {
    fin(x) && (0.0..=1.0).contains(&x)
}

// Ideal gas
/// Pressure of an ideal gas, Pa, from amount `n_mol` (mol), volume `v_m3` (m^3) and temperature `t_k` (K): `p = n R T / V`.
pub fn thermo_ideal_gas_pressure_pa(n_mol: f64, v_m3: f64, t_k: f64) -> Option<f64> {
    if !pos(n_mol) || n_mol > THERMO_MAX_MAGNITUDE || !pos(v_m3) || !partb_temp_k(t_k) {
        return None;
    }
    ok(n_mol * THERMO_R_UNIVERSAL_J_PER_MOL_K * t_k / v_m3)
}
// Isentropic (reversible adiabatic) relations for a calorically perfect gas
/// Exit temperature, K, after an isentropic change from `t1_k` with pressure ratio `p2_over_p1 = p2/p1 > 0`: `T2 = T1
/// (p2/p1)^((gamma-1)/gamma)`.
pub fn thermo_isentropic_temp_from_pressure_ratio_k(
    t1_k: f64,
    p2_over_p1: f64,
    gamma: f64,
) -> Option<f64> {
    if !partb_temp_k(t1_k) || !pos(p2_over_p1) || p2_over_p1 > 1.0e6 || !partb_gamma_ok(gamma) {
        return None;
    }
    let t2 = t1_k * p2_over_p1.powf((gamma - 1.0) / gamma);
    if partb_temp_k(t2) {
        Some(t2)
    } else {
        None
    }
}
/// Exit temperature, K, after isentropic compression/expansion with volume ratio `v1_over_v2 = V1/V2 > 0` (greater than 1 for
/// compression): `T2 = T1 (V1/V2)^(gamma-1)`.
pub fn thermo_isentropic_temp_from_volume_ratio_k(
    t1_k: f64,
    v1_over_v2: f64,
    gamma: f64,
) -> Option<f64> {
    if !partb_temp_k(t1_k) || !pos(v1_over_v2) || v1_over_v2 > 1.0e6 || !partb_gamma_ok(gamma) {
        return None;
    }
    let t2 = t1_k * v1_over_v2.powf(gamma - 1.0);
    if partb_temp_k(t2) {
        Some(t2)
    } else {
        None
    }
}
// Polytropic processes: p V^n = const
// Carnot, Otto, Diesel cycles
/// Carnot (maximum) thermal efficiency between hot reservoir `t_hot_k` and cold reservoir `t_cold_k`, both kelvin with `0 < T_cold <
/// T_hot`: `eta = 1 - T_cold/T_hot`.
pub fn cycle_carnot_efficiency(t_hot_k: f64, t_cold_k: f64) -> Option<f64> {
    if !partb_temp_k(t_hot_k) || !partb_temp_k(t_cold_k) || t_cold_k >= t_hot_k {
        return None;
    }
    // (Th - Tc)/Th: 1 - Tc/Th cancelled for near-equal
    // temperatures.
    ok((t_hot_k - t_cold_k) / t_hot_k)
}
/// Carnot coefficient of performance of a refrigerator between `t_cold_k` (refrigerated space) and `t_hot_k` (heat sink): `COP_R =
/// T_cold/(T_hot - T_cold)`.
pub fn cycle_carnot_cop_refrigerator(t_hot_k: f64, t_cold_k: f64) -> Option<f64> {
    if !partb_temp_k(t_hot_k) || !partb_temp_k(t_cold_k) || t_cold_k >= t_hot_k {
        return None;
    }
    ok(t_cold_k / (t_hot_k - t_cold_k))
}
/// Air-standard Otto-cycle thermal efficiency for compression ratio `r = V_max/V_min >= 1` and ratio of specific heats `gamma`: `eta =
/// 1 - r^(1-gamma)`. (r = 8, gamma = 1.4 gives 0.5647.)
pub fn cycle_otto_efficiency(compression_ratio: f64, gamma: f64) -> Option<f64> {
    if !fin(compression_ratio)
        || !(1.0..=1.0e4).contains(&compression_ratio)
        || !partb_gamma_ok(gamma)
    {
        return None;
    }
    // -expm1((1-gamma) ln r): 1 - r^(1-gamma) cancelled
    // for r barely above 1.
    ok(-((1.0 - gamma) * (compression_ratio - 1.0).ln_1p()).exp_m1())
}
/// Full air-standard Otto-cycle state points, per kg of working fluid.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OttoCycle {
    pub t2_k: f64,           // Temperature after isentropic compression, K.
    pub t3_k: f64,           // Peak temperature after constant-volume heat addition, K.
    pub t4_k: f64,           // Temperature after isentropic expansion, K.
    pub p2_pa: f64,          // Pressure after compression, Pa.
    pub p3_pa: f64,          // Peak pressure after heat addition, Pa.
    pub p4_pa: f64,          // Pressure after expansion, Pa.
    pub w_net_j_per_kg: f64, // Net specific work output, J/kg.
    pub efficiency: f64,     // Thermal efficiency, dimensionless in `[0, 1)`.
}
/// Analyse an air-standard Otto cycle from inlet temperature `t1_k` (K), inlet pressure `p1_pa` (Pa), compression ratio `r >= 1`, ratio
/// of specific heats `gamma`, constant-volume specific heat `cv_j_per_kg_k` (J/(kg*K)) and heat added `q_in_j_per_kg` (J/kg, > 0).
pub fn cycle_otto_analysis(
    t1_k: f64,
    p1_pa: f64,
    compression_ratio: f64,
    gamma: f64,
    cv_j_per_kg_k: f64,
    q_in_j_per_kg: f64,
) -> Option<OttoCycle> {
    if !partb_temp_k(t1_k)
        || !partb_pressure_pa(p1_pa)
        || !pos(cv_j_per_kg_k)
        || cv_j_per_kg_k > 1.0e5
        || !pos(q_in_j_per_kg)
        || q_in_j_per_kg > THERMO_MAX_MAGNITUDE
    {
        return None;
    }
    let efficiency = cycle_otto_efficiency(compression_ratio, gamma)?;
    let t2 = thermo_isentropic_temp_from_volume_ratio_k(t1_k, compression_ratio, gamma)?;
    let t3 = t2 + q_in_j_per_kg / cv_j_per_kg_k;
    if !partb_temp_k(t3) {
        return None;
    }
    // Expansion back over the same volume ratio: T4 = T3 / r^(gamma-1).
    let t4 = t3 / compression_ratio.powf(gamma - 1.0);
    let p2 = p1_pa * compression_ratio.powf(gamma);
    let p3 = p2 * t3 / t2;
    let p4 = p1_pa * t4 / t1_k;
    if !partb_temp_k(t4)
        || !partb_pressure_pa(p2)
        || !partb_pressure_pa(p3)
        || !partb_pressure_pa(p4)
    {
        return None;
    }
    Some(OttoCycle {
        t2_k: t2,
        t3_k: t3,
        t4_k: t4,
        p2_pa: p2,
        p3_pa: p3,
        p4_pa: p4,
        w_net_j_per_kg: ok(efficiency * q_in_j_per_kg)?,
        efficiency,
    })
}
/// Air-standard Diesel-cycle thermal efficiency for compression ratio `r >= 1`, cutoff ratio `rc = V3/V2 >= 1` (volume at end of
/// constant- pressure heat addition over volume at its start, must satisfy `rc <= r`) and ratio of specific heats `gamma`: `eta = 1 -
/// r^(1-gamma) * (rc^gamma - 1)/(gamma (rc - 1))`. The `rc -> 1` limit recovers the Otto efficiency.
pub fn cycle_diesel_efficiency(
    compression_ratio: f64,
    cutoff_ratio: f64,
    gamma: f64,
) -> Option<f64> {
    if !fin(compression_ratio)
        || !(1.0..=1.0e4).contains(&compression_ratio)
        || !fin(cutoff_ratio)
        || cutoff_ratio < 1.0
        || cutoff_ratio > compression_ratio
        || !partb_gamma_ok(gamma)
    {
        return None;
    }
    if cutoff_ratio == 1.0 {
        return cycle_otto_efficiency(compression_ratio, gamma);
    }
    // ln factor where factor = (rc^gamma - 1)/(gamma (rc - 1)).
    // An absolute rc - 1 < 1e-12 Otto shortcut returned twice
    // the true efficiency when r - 1 was equally small (the
    // correction is O(rc - 1) absolutely but O(1) relative
    // to eta). Series in w = rc - 1 for small w:
    // ln factor = ln(expm1(u)/u) + ln(ln_1p(w)/w), u = gamma
    // ln_1p(w), with ln(expm1(u)/u) = u/2 - u^2/24 + u^4/2880
    // and ln(ln_1p(w)/w) = -w/2 + 5w^2/24 - w^3/8 + ...;
    // direct log form otherwise.
    let w = cutoff_ratio - 1.0;
    let ln_factor = if w < 1e-4 {
        let l = w.ln_1p();
        let u = gamma * l;
        (u / 2.0 - u * u / 24.0 + u.powi(4) / 2880.0)
            + (-w / 2.0 + 5.0 * w * w / 24.0 - w * w * w / 8.0)
    } else {
        (gamma * w.ln_1p()).exp_m1().ln() - (gamma * w).ln()
    };
    let eta = -(((1.0 - gamma) * (compression_ratio - 1.0).ln_1p()) + ln_factor).exp_m1();
    if fin(eta) && (0.0..1.0).contains(&eta) {
        Some(eta)
    } else {
        None
    }
}

// Brayton (gas turbine) and Rankine (steam) cycles
/// Brayton-cycle analysis with real (non-isentropic) compressor and turbine. All specific works/heats are J/kg of air; temperatures are
/// kelvin.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BraytonCycle {
    pub t2_k: f64,                  // Actual compressor exit temperature, K.
    pub t4_k: f64,                  // Actual turbine exit temperature, K.
    pub w_compressor_j_per_kg: f64, // Compressor specific work input, J/kg.
    pub w_turbine_j_per_kg: f64,    // Turbine specific work output, J/kg.
    pub w_net_j_per_kg: f64, // Net specific work output, J/kg (may be <= 0 for a poor cycle).
    pub q_in_j_per_kg: f64,  // Heat added in the combustor, J/kg.
    pub efficiency: f64, // Thermal efficiency `w_net/q_in` (negative if the cycle is a net load).
    pub back_work_ratio: f64, // Back-work ratio `w_compressor/w_turbine`.
}
/// Analyse a simple Brayton cycle: inlet temperature `t1_k` (K), compressor pressure ratio `rp >= 1`, turbine inlet temperature `t3_k`
/// (K, must exceed the compressor exit temperature), compressor and turbine isentropic efficiencies in `(0, 1]`, constant-pressure
/// specific heat `cp_j_per_kg_k` (J/(kg*K)) and `gamma`. Pressure losses in the combustor and exhaust are neglected, so the turbine
/// expands over the same ratio.
pub fn cycle_brayton_analysis(
    t1_k: f64,
    pressure_ratio: f64,
    t3_k: f64,
    eta_compressor: f64,
    eta_turbine: f64,
    cp_j_per_kg_k: f64,
    gamma: f64,
) -> Option<BraytonCycle> {
    if !partb_temp_k(t1_k)
        || !partb_temp_k(t3_k)
        || !fin(pressure_ratio)
        || !(1.0..=1.0e4).contains(&pressure_ratio)
        || !pos(eta_compressor)
        || eta_compressor > 1.0
        || !pos(eta_turbine)
        || eta_turbine > 1.0
        || !pos(cp_j_per_kg_k)
        || cp_j_per_kg_k > 1.0e5
        || !partb_gamma_ok(gamma)
    {
        return None;
    }
    let t2s = thermo_isentropic_temp_from_pressure_ratio_k(t1_k, pressure_ratio, gamma)?;
    let t2 = t1_k + (t2s - t1_k) / eta_compressor;
    if !partb_temp_k(t2) || t3_k <= t2 {
        return None;
    }
    let t4s = t3_k / pressure_ratio.powf((gamma - 1.0) / gamma);
    let t4 = t3_k - eta_turbine * (t3_k - t4s);
    if !partb_temp_k(t4) {
        return None;
    }
    let w_c = cp_j_per_kg_k * (t2 - t1_k);
    let w_t = cp_j_per_kg_k * (t3_k - t4);
    let q_in = cp_j_per_kg_k * (t3_k - t2);
    if !fin(w_c) || !fin(w_t) || !pos(q_in) || !pos(w_t) {
        return None;
    }
    Some(BraytonCycle {
        t2_k: t2,
        t4_k: t4,
        w_compressor_j_per_kg: w_c,
        w_turbine_j_per_kg: w_t,
        w_net_j_per_kg: ok(w_t - w_c)?,
        q_in_j_per_kg: q_in,
        efficiency: ok((w_t - w_c) / q_in)?,
        back_work_ratio: ok(w_c / w_t)?,
    })
}
/// Actual compressor exit temperature, K, for inlet temperature `t1_k`, pressure ratio `rp = p2/p1 >= 1`, isentropic efficiency `eta_c
/// in (0, 1]` and `gamma`: `T2 = T1 + (T2s - T1)/eta_c`.
pub fn thermo_compressor_exit_temp_k(
    t1_k: f64,
    pressure_ratio: f64,
    gamma: f64,
    eta_compressor: f64,
) -> Option<f64> {
    if !pos(eta_compressor) || eta_compressor > 1.0 {
        return None;
    }
    if !fin(pressure_ratio) || pressure_ratio < 1.0 {
        return None;
    }
    let t2s = thermo_isentropic_temp_from_pressure_ratio_k(t1_k, pressure_ratio, gamma)?;
    let t2 = t1_k + (t2s - t1_k) / eta_compressor;
    if partb_temp_k(t2) {
        Some(t2)
    } else {
        None
    }
}
/// Actual turbine exit temperature, K, for inlet temperature `t1_k`, expansion ratio `rp = p_inlet/p_exit >= 1`, isentropic efficiency
/// `eta_t in (0, 1]` and `gamma`: `T2 = T1 - eta_t (T1 - T2s)`.
pub fn thermo_turbine_exit_temp_k(
    t1_k: f64,
    expansion_ratio: f64,
    gamma: f64,
    eta_turbine: f64,
) -> Option<f64> {
    if !partb_temp_k(t1_k)
        || !fin(expansion_ratio)
        || !(1.0..=1.0e6).contains(&expansion_ratio)
        || !partb_gamma_ok(gamma)
        || !pos(eta_turbine)
        || eta_turbine > 1.0
    {
        return None;
    }
    let t2s = t1_k / expansion_ratio.powf((gamma - 1.0) / gamma);
    let t2 = t1_k - eta_turbine * (t1_k - t2s);
    if partb_temp_k(t2) {
        Some(t2)
    } else {
        None
    }
}
/// Steam-table-free Rankine-cycle result. Enthalpies are supplied by the caller (from steam tables / property software); this type only
/// does the cycle bookkeeping. All specific quantities are kJ/kg.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RankineCycle {
    pub w_turbine_kj_per_kg: f64, // Turbine specific work output `h1 - h2`, kJ/kg.
    pub w_pump_kj_per_kg: f64,    // Pump specific work input `h4 - h3`, kJ/kg.
    pub w_net_kj_per_kg: f64,     // Net specific work output, kJ/kg.
    pub q_in_kj_per_kg: f64,      // Boiler heat input `h1 - h4`, kJ/kg.
    pub q_out_kj_per_kg: f64,     // Condenser heat rejection `h2 - h3`, kJ/kg.
    pub efficiency: f64,          // Thermal efficiency `w_net/q_in`.
    pub back_work_ratio: f64,     // Back-work ratio `w_pump/w_turbine` (typically ~0.01).
}
/// Rankine cycle from state-point enthalpies (kJ/kg): `h1` turbine inlet, `h2` turbine exit, `h3` condenser exit / pump inlet, `h4`
/// pump exit / boiler inlet. Requires `h1 > h2 > h3`, `h4 >= h3` and `h1 > h4`, which any physically sensible set of steam-table values
/// satisfies.
pub fn cycle_rankine_from_enthalpies(
    h1_kj_per_kg: f64,
    h2_kj_per_kg: f64,
    h3_kj_per_kg: f64,
    h4_kj_per_kg: f64,
) -> Option<RankineCycle> {
    let hs = [h1_kj_per_kg, h2_kj_per_kg, h3_kj_per_kg, h4_kj_per_kg];
    if hs.iter().any(|h| !partb_bounded(*h, 1.0e6)) {
        return None;
    }
    if !(h1_kj_per_kg > h2_kj_per_kg
        && h2_kj_per_kg > h3_kj_per_kg
        && h4_kj_per_kg >= h3_kj_per_kg
        && h1_kj_per_kg > h4_kj_per_kg)
    {
        return None;
    }
    let w_t = h1_kj_per_kg - h2_kj_per_kg;
    let w_p = h4_kj_per_kg - h3_kj_per_kg;
    let q_in = h1_kj_per_kg - h4_kj_per_kg;
    let efficiency = (w_t - w_p) / q_in;
    if !fin(efficiency) || !(0.0..1.0).contains(&efficiency) {
        return None;
    }
    Some(RankineCycle {
        w_turbine_kj_per_kg: w_t,
        w_pump_kj_per_kg: w_p,
        w_net_kj_per_kg: w_t - w_p,
        q_in_kj_per_kg: q_in,
        q_out_kj_per_kg: h2_kj_per_kg - h3_kj_per_kg,
        efficiency,
        back_work_ratio: ok(w_p / w_t)?,
    })
}
// Compressible flow: sound speed, stagnation state, nozzles, normal shocks
/// Speed of sound, m/s, in an ideal gas: `a = sqrt(gamma R_specific T)` with `r_j_per_kg_k` in J/(kg*K) and `t_k` in kelvin.
pub fn gas_speed_of_sound_m_per_s(gamma: f64, r_j_per_kg_k: f64, t_k: f64) -> Option<f64> {
    if !partb_gamma_ok(gamma) || !pos(r_j_per_kg_k) || r_j_per_kg_k > 1.0e5 || !partb_temp_k(t_k) {
        return None;
    }
    ok((gamma * r_j_per_kg_k * t_k).sqrt())
}
/// Stagnation (total) temperature, K, from static temperature `t_k` and Mach number `mach >= 0`: `T0 = T (1 + (gamma-1)/2 M^2)`.
pub fn gas_stagnation_temperature_k(t_k: f64, mach: f64, gamma: f64) -> Option<f64> {
    if !partb_temp_k(t_k) || !nonneg(mach) || mach > 1.0e3 || !partb_gamma_ok(gamma) {
        return None;
    }
    let t0 = t_k * (1.0 + 0.5 * (gamma - 1.0) * mach * mach);
    if partb_temp_k(t0) {
        Some(t0)
    } else {
        None
    }
}
/// Critical (sonic throat) pressure ratio `p*/p0` for isentropic nozzle flow: `(2/(gamma+1))^(gamma/(gamma-1))` — 0.5283 for gamma =
/// 1.4. The nozzle chokes when the back pressure falls to or below `p*`.
pub fn nozzle_critical_pressure_ratio(gamma: f64) -> Option<f64> {
    if !partb_gamma_ok(gamma) {
        return None;
    }
    // exp(-gamma/(gamma-1) * ln_1p((gamma-1)/2)): the base
    // 2/(gamma+1) rounds to exactly 1 for gamma = 1 + 2^-52,
    // returning 1 instead of ~e^-1/2.
    ok((-gamma / (gamma - 1.0) * ((gamma - 1.0) / 2.0).ln_1p()).exp())
}
/// Choked (maximum) mass flux, kg/(s*m^2) of throat area, for stagnation pressure `p0_pa`, stagnation temperature `t0_k` and specific
/// gas constant `r_j_per_kg_k`: `G = p0/sqrt(T0) * sqrt(gamma/R) * (1 + (gamma-1)/2)^(-(gamma+1)/(2(gamma-1)))`.
pub fn nozzle_choked_mass_flux_kg_per_s_m2(
    p0_pa: f64,
    t0_k: f64,
    r_j_per_kg_k: f64,
    gamma: f64,
) -> Option<f64> {
    if !partb_pressure_pa(p0_pa)
        || !partb_temp_k(t0_k)
        || !pos(r_j_per_kg_k)
        || r_j_per_kg_k > 1.0e5
        || !partb_gamma_ok(gamma)
    {
        return None;
    }
    // Log form for the same gamma -> 1 base rounding.
    ok(p0_pa / t0_k.sqrt()
        * (gamma / r_j_per_kg_k).sqrt()
        * (-(gamma + 1.0) / (2.0 * (gamma - 1.0)) * (0.5 * (gamma - 1.0)).ln_1p()).exp())
}
/// Ratios across a normal shock wave (state 2 downstream / state 1 upstream).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NormalShock {
    pub pressure_ratio: f64,            // Static pressure ratio `p2/p1`.
    pub temperature_ratio: f64,         // Static temperature ratio `T2/T1`.
    pub density_ratio: f64,             // Density ratio `rho2/rho1`.
    pub mach2: f64, // Downstream Mach number `M2` (always subsonic for `M1 > 1`).
    pub stagnation_pressure_ratio: f64, // Stagnation pressure ratio `p02/p01` (always <= 1; the shock loss).
}
/// Normal-shock relations for upstream Mach number `mach1 >= 1` and `gamma`. At `M1 = 2`, `gamma = 1.4`: `p2/p1 = 4.5`, `T2/T1 =
/// 1.6875`, `rho2/rho1 = 8/3`, `M2 = 0.5774`.
pub fn gas_normal_shock(mach1: f64, gamma: f64) -> Option<NormalShock> {
    if !fin(mach1) || !(1.0..=1.0e3).contains(&mach1) || !partb_gamma_ok(gamma) {
        return None;
    }
    let m2_sq = mach1 * mach1;
    let p_ratio = 1.0 + 2.0 * gamma / (gamma + 1.0) * (m2_sq - 1.0);
    let rho_ratio = (gamma + 1.0) * m2_sq / ((gamma - 1.0) * m2_sq + 2.0);
    let t_ratio = p_ratio / rho_ratio;
    let mach2 = (((gamma - 1.0) * m2_sq + 2.0) / (2.0 * gamma * m2_sq - (gamma - 1.0))).sqrt();
    // Rayleigh pitot formula for p02/p01 in log form: at
    // gamma = 1.001 the two factors overflow/underflow to
    // inf * 0 and refused the whole shock. ln p0 =
    // [gamma ln A + ln B] / (gamma - 1) with ln A / ln B by
    // ln_1p; series in eps = gamma - 1 below 1e-4, where
    // the numerator cancels (it vanishes at eps = 0).
    let eps = gamma - 1.0;
    let ln_p0 = if eps < 1e-4 {
        let m2 = m2_sq;
        let c = 1.0 - 1.0 / (2.0 * m2);
        let a1 = (1.0 - m2) / 2.0;
        let b1 = -0.5 + 1.0 / (2.0 * m2);
        let a2 = (m2 * m2 - 1.0) / 8.0;
        let b2 = -1.0 / 8.0 + c * c / 2.0;
        let a3 = (1.0 - m2 * m2 * m2) / 24.0;
        let b3 = 1.0 / 24.0 - c * c * c / 3.0;
        m2.ln() + (a1 + b1) + eps * (a2 + b2 + a1) + eps * eps * (a3 + b3 + a2)
    } else {
        let ln_a = ((2.0 * m2_sq - 2.0) / (eps * m2_sq + 2.0)).ln_1p();
        let ln_b = -(2.0 * gamma * (m2_sq - 1.0) / (gamma + 1.0)).ln_1p();
        (gamma * ln_a + ln_b) / eps
    };
    let p0_ratio = ln_p0.exp();
    if [p_ratio, t_ratio, rho_ratio, mach2, p0_ratio]
        .iter()
        .any(|x| !fin(*x) || *x <= 0.0)
    {
        return None;
    }
    Some(NormalShock {
        pressure_ratio: p_ratio,
        temperature_ratio: t_ratio,
        density_ratio: rho_ratio,
        mach2,
        stagnation_pressure_ratio: p0_ratio,
    })
}

// Psychrometrics (moist air). Temperatures in degC, pressures in Pa, humidity ratio W in kg vapour per kg dry air, RH as a fraction in
// [0, 1]. Saturation pressure uses the Magnus form (Alduchov-Eskridge coefficients), documented accurate to ~0.1% over liquid water
// for -40..50 degC; inputs outside -60..80 degC are refused rather than extrapolated.
/// Saturation vapour pressure over water, Pa, at `t_c` degC (Magnus): `610.94 exp(17.625 T/(T + 243.04))`. At 25 degC this is ~3.17
/// kPa.
pub fn psychro_saturation_vapour_pressure_pa(t_c: f64) -> Option<f64> {
    if !fin(t_c) || !(-60.0..=80.0).contains(&t_c) {
        return None;
    }
    ok(610.94 * (17.625 * t_c / (t_c + 243.04)).exp())
}
/// Actual vapour partial pressure, Pa, from temperature (degC) and relative humidity fraction `rh in [0, 1]`: `pv = rh * psat(T)`.
pub fn psychro_vapour_pressure_pa(t_c: f64, rh: f64) -> Option<f64> {
    if !partb_unit_interval(rh) {
        return None;
    }
    ok(rh * psychro_saturation_vapour_pressure_pa(t_c)?)
}
/// Humidity ratio W (kg/kg dry air) from temperature (degC), RH fraction and total pressure `p_pa`: `W = 0.621945 pv/(p - pv)`.
pub fn psychro_humidity_ratio(t_c: f64, rh: f64, p_pa: f64) -> Option<f64> {
    if !partb_pressure_pa(p_pa) {
        return None;
    }
    let pv = psychro_vapour_pressure_pa(t_c, rh)?;
    if pv >= p_pa {
        return None;
    }
    ok(PSYCHRO_MOLAR_MASS_RATIO * pv / (p_pa - pv))
}
/// Relative humidity fraction from temperature (degC), humidity ratio W (kg/kg dry air, `0 <= W <= 1`) and total pressure (Pa). Inverts
/// [`psychro_humidity_ratio`]; refuses supersaturated states (RH > 1).
pub fn psychro_relative_humidity(t_c: f64, w: f64, p_pa: f64) -> Option<f64> {
    if !partb_unit_interval(w) || !partb_pressure_pa(p_pa) {
        return None;
    }
    let psat = psychro_saturation_vapour_pressure_pa(t_c)?;
    let pv = p_pa * w / (PSYCHRO_MOLAR_MASS_RATIO + w);
    let rh = pv / psat;
    if fin(rh) && rh <= 1.0 + 1.0e-9 {
        Some(rh.min(1.0))
    } else {
        None
    }
}
/// Dew-point temperature, degC, from air temperature (degC) and RH fraction in `(0, 1]` (Magnus inverse). At RH = 1 the dew point
/// equals `t_c`.
pub fn psychro_dew_point_c(t_c: f64, rh: f64) -> Option<f64> {
    if !fin(t_c) || !(-60.0..=80.0).contains(&t_c) || !pos(rh) || rh > 1.0 {
        return None;
    }
    let alpha = rh.ln() + 17.625 * t_c / (243.04 + t_c);
    let denom = 17.625 - alpha;
    if denom <= 0.0 {
        return None;
    }
    ok(243.04 * alpha / denom)
}
/// Wet-bulb temperature, degC, by Stull's (2011) empirical approximation, valid roughly for -20..50 degC and RH 5..99% at
/// near-sea-level pressure. Inputs outside -20..50 degC or RH outside `[0, 1]` are refused; treat the result as approximate (+/- ~1
/// degC), not a thermodynamic identity.
pub fn psychro_wet_bulb_c(t_c: f64, rh: f64) -> Option<f64> {
    if !fin(t_c) || !(-20.0..=50.0).contains(&t_c) || !partb_unit_interval(rh) {
        return None;
    }
    let rh_pct = rh * 100.0;
    ok(
        t_c * (0.151_977 * (rh_pct + 8.313_659).sqrt()).atan() + (t_c + rh_pct).atan()
            - (rh_pct - 1.676_331).atan()
            + 0.003_918_38 * rh_pct.powf(1.5) * (0.023_101 * rh_pct).atan()
            - 4.686_035,
    )
}
/// Moist-air specific enthalpy, kJ per kg dry air, from temperature (degC) and humidity ratio W: `h = 1.006 T + W (2501 + 1.86 T)`,
/// datum liquid water / dry air at 0 degC.
pub fn psychro_enthalpy_kj_per_kg_da(t_c: f64, w: f64) -> Option<f64> {
    if !fin(t_c) || !(-60.0..=80.0).contains(&t_c) || !partb_unit_interval(w) {
        return None;
    }
    ok(1.006 * t_c + w * (2501.0 + 1.86 * t_c))
}
/// A moist-air state after mixing or a coil process.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsychroState {
    pub t_c: f64,                   // Dry-bulb temperature, degC.
    pub humidity_ratio: f64,        // Humidity ratio, kg vapour per kg dry air.
    pub enthalpy_kj_per_kg_da: f64, // Specific enthalpy, kJ per kg dry air.
}
/// Adiabatic mixing of two moist-air streams. Stream i has dry-air mass flow `m_i` (kg dry air/s, > 0), temperature `t_i_c` (degC) and
/// humidity ratio `w_i`. Dry-air mass, water mass and energy balances give the mixed W and h as flow-weighted means; T follows from h
/// and W. No condensation is modelled: if the mixture would be supersaturated the (metastable) state is still returned, so callers
/// should check RH of the result.
pub fn psychro_mix_streams(
    m1_kg_da_per_s: f64,
    t1_c: f64,
    w1: f64,
    m2_kg_da_per_s: f64,
    t2_c: f64,
    w2: f64,
) -> Option<PsychroState> {
    if !pos(m1_kg_da_per_s)
        || !pos(m2_kg_da_per_s)
        || m1_kg_da_per_s > 1.0e9
        || m2_kg_da_per_s > 1.0e9
    {
        return None;
    }
    let h1 = psychro_enthalpy_kj_per_kg_da(t1_c, w1)?;
    let h2 = psychro_enthalpy_kj_per_kg_da(t2_c, w2)?;
    // Flow weights formed as ratios first: m_i * h_i
    // quantised to subnormal steps for subnormal flows,
    // shifting the mixed state.
    let (weight1, weight2) = if m1_kg_da_per_s >= m2_kg_da_per_s {
        let r = m2_kg_da_per_s / m1_kg_da_per_s;
        (1.0 / (1.0 + r), r / (1.0 + r))
    } else {
        let r = m1_kg_da_per_s / m2_kg_da_per_s;
        (r / (1.0 + r), 1.0 / (1.0 + r))
    };
    let w = weight1 * w1 + weight2 * w2;
    let h = weight1 * h1 + weight2 * h2;
    Some(PsychroState {
        t_c: psychro_temperature_from_enthalpy_c(h, w)?,
        humidity_ratio: w,
        enthalpy_kj_per_kg_da: h,
    })
}
/// Heating/cooling coil load split, kW. Positive means heat/moisture removed from the air (cooling/dehumidifying); negative means added
/// (heating/ humidifying).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsychroCoilLoad {
    pub sensible_kw: f64, // Sensible load, kW (temperature change at the mean humidity).
    pub latent_kw: f64,   // Latent load, kW (moisture change, at 2501 kJ/kg).
    pub total_kw: f64,    // Total load, kW; exactly `sensible_kw + latent_kw`.
}
/// Coil load for dry-air mass flow `m_kg_da_per_s` (kg/s) taking air from (`t_in_c`, `w_in`) to (`t_out_c`, `w_out`). Total load is the
/// enthalpy balance `m (h_in - h_out)`; latent load is `m * 2501 * (w_in - w_out)`; sensible load is the remainder, so the three always
/// balance.
pub fn psychro_coil_load(
    m_kg_da_per_s: f64,
    t_in_c: f64,
    w_in: f64,
    t_out_c: f64,
    w_out: f64,
) -> Option<PsychroCoilLoad> {
    if !pos(m_kg_da_per_s) || m_kg_da_per_s > 1.0e9 {
        return None;
    }
    let h_in = psychro_enthalpy_kj_per_kg_da(t_in_c, w_in)?;
    let h_out = psychro_enthalpy_kj_per_kg_da(t_out_c, w_out)?;
    let total = m_kg_da_per_s * (h_in - h_out);
    let latent = m_kg_da_per_s * 2501.0 * (w_in - w_out);
    if !fin(total) || !fin(latent) {
        return None;
    }
    Some(PsychroCoilLoad {
        sensible_kw: total - latent,
        latent_kw: latent,
        total_kw: total,
    })
}

// Electrical power. Voltages/currents are RMS. Phasors and impedances are `(re, im)` tuples; reactive power is positive for lagging
// (inductive) load.
/// A complex phasor / impedance as `(real, imaginary)`.
pub type ElecPhasor = (f64, f64);
/// Complex addition of two phasors.
fn elec_c_add(a: ElecPhasor, b: ElecPhasor) -> ElecPhasor {
    (a.0 + b.0, a.1 + b.1)
}
/// Complex multiplication of two phasors.
fn elec_c_mul(a: ElecPhasor, b: ElecPhasor) -> ElecPhasor {
    (a.0 * b.0 - a.1 * b.1, a.0 * b.1 + a.1 * b.0)
}
/// Complex division `a/b`; `None` if `b` is (near-)zero or inputs non-finite.
fn elec_c_div(a: ElecPhasor, b: ElecPhasor) -> Option<ElecPhasor> {
    // Scale both phasors by their largest component first:
    // the raw denominator squared underflowed at 1e-200
    // (refusing Zin = ZL at zero length) and overflowed
    // at 1e200; an absolute threshold cannot serve both.
    if !fin(a.0) || !fin(a.1) || !fin(b.0) || !fin(b.1) {
        return None;
    }
    let mb = b.0.abs().max(b.1.abs());
    if mb == 0.0 {
        return None;
    }
    let ma = a.0.abs().max(a.1.abs());
    if ma == 0.0 {
        return Some((0.0, 0.0));
    }
    let (as0, as1) = (a.0 / ma, a.1 / ma);
    let (bs0, bs1) = (b.0 / mb, b.1 / mb);
    let den = bs0 * bs0 + bs1 * bs1;
    let scale = ma / mb;
    let q = (
        scale * ((as0 * bs0 + as1 * bs1) / den),
        scale * ((as1 * bs0 - as0 * bs1) / den),
    );
    if fin(q.0) && fin(q.1) {
        Some(q)
    } else {
        None
    }
}
/// Magnitude `|z|` of a phasor.
fn elec_c_abs(z: ElecPhasor) -> f64 {
    z.0.hypot(z.1)
}
/// True when both components are finite and below the electrical cap.
fn elec_c_ok(z: ElecPhasor) -> bool {
    partb_bounded(z.0, ELEC_MAX_MAGNITUDE) && partb_bounded(z.1, ELEC_MAX_MAGNITUDE)
}
/// AC power triangle: active P (W), reactive Q (var, + lagging), apparent S (VA) and power-factor magnitude `|P|/S`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AcPower {
    pub active_w: f64,     // Active power, W.
    pub reactive_var: f64, // Reactive power, var (positive = lagging/inductive).
    pub apparent_va: f64,  // Apparent power magnitude, VA.
    pub power_factor: f64, // Power-factor magnitude in `[0, 1]`.
}
/// Balanced three-phase power from line-line voltage `v_ll` (V), line current `i_l` (A) and power-factor magnitude `pf in [0, 1]`
/// (lagging): `S = sqrt(3) V_LL I_L`, `P = S pf`, `Q = S sqrt(1-pf^2)`. (400 V, 10 A, pf 0.8 gives P = 5542.6 W, Q = 4156.9 var, S =
/// 6928.2 VA.)
pub fn elec_three_phase_power(v_ll: f64, i_l: f64, pf: f64) -> Option<AcPower> {
    if !nonneg(v_ll)
        || !nonneg(i_l)
        || v_ll > ELEC_MAX_MAGNITUDE
        || i_l > ELEC_MAX_MAGNITUDE
        || !partb_unit_interval(pf)
    {
        return None;
    }
    let s = 3.0_f64.sqrt() * v_ll * i_l;
    Some(AcPower {
        active_w: ok(s * pf)?,
        reactive_var: ok(s * (1.0 - pf * pf).sqrt())?,
        apparent_va: ok(s)?,
        power_factor: pf,
    })
}
/// Approximate transformer voltage regulation, percent, at load power factor `pf in [0, 1]` (lagging) with per-unit resistance `r_pu`
/// and reactance `x_pu` (both >= 0) at rated load: `reg% ~ 100 (r pf + x sqrt(1-pf^2))`. First-order approximation; the quadrature term
/// is neglected.
pub fn xfmr_voltage_regulation_percent(pf: f64, r_pu: f64, x_pu: f64) -> Option<f64> {
    if !partb_unit_interval(pf) || !nonneg(r_pu) || !nonneg(x_pu) || r_pu > 1.0 || x_pu > 1.0 {
        return None;
    }
    ok(100.0 * (r_pu * pf + x_pu * (1.0 - pf * pf).sqrt()))
}
/// Transformer efficiency (0..1) at `load_fraction` of rated apparent power `rated_kva`, load power factor `pf`, constant iron (core)
/// loss `iron_loss_kw` and full-load copper loss `copper_loss_full_kw` (kW): `eta = P_out/(P_out + P_iron + load_fraction^2
/// P_cu,full)`.
pub fn xfmr_efficiency(
    rated_kva: f64,
    load_fraction: f64,
    pf: f64,
    iron_loss_kw: f64,
    copper_loss_full_kw: f64,
) -> Option<f64> {
    if !pos(rated_kva)
        || rated_kva > ELEC_MAX_MAGNITUDE
        || !nonneg(load_fraction)
        || load_fraction > 10.0
        || !partb_unit_interval(pf)
        || !nonneg(iron_loss_kw)
        || !nonneg(copper_loss_full_kw)
        || iron_loss_kw > ELEC_MAX_MAGNITUDE
        || copper_loss_full_kw > ELEC_MAX_MAGNITUDE
    {
        return None;
    }
    let p_out = rated_kva * load_fraction * pf;
    let losses = iron_loss_kw + load_fraction * load_fraction * copper_loss_full_kw;
    if p_out + losses <= 0.0 {
        return None;
    }
    ok(p_out / (p_out + losses))
}
/// ABCD (chain) parameters of a two-port line model, complex `(re, im)`: `Vs = A Vr + B Ir`, `Is = C Vr + D Ir` (per-phase, Vr/Ir at
/// receiving end, Ir flowing out of the line into the load).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AbcdLine {
    pub a: ElecPhasor, // A parameter (dimensionless).
    pub b: ElecPhasor, // B parameter (ohm).
    pub c: ElecPhasor, // C parameter (siemens).
    pub d: ElecPhasor, // D parameter (dimensionless).
}
/// ABCD parameters of a short line with series impedance `z_ohm` (shunt admittance neglected): `A = D = 1`, `B = Z`, `C = 0`.
pub fn tline_abcd_short(z_ohm: ElecPhasor) -> Option<AbcdLine> {
    if !elec_c_ok(z_ohm) {
        return None;
    }
    Some(AbcdLine {
        a: (1.0, 0.0),
        b: z_ohm,
        c: (0.0, 0.0),
        d: (1.0, 0.0),
    })
}
/// ABCD parameters of a nominal-pi line with total series impedance `z_ohm` and total shunt admittance `y_siemens` (split Y/2 at each
/// end): `A = D = 1 + ZY/2`, `B = Z`, `C = Y(1 + ZY/4)`.
pub fn tline_abcd_nominal_pi(z_ohm: ElecPhasor, y_siemens: ElecPhasor) -> Option<AbcdLine> {
    if !elec_c_ok(z_ohm) || !elec_c_ok(y_siemens) {
        return None;
    }
    let zy = elec_c_mul(z_ohm, y_siemens);
    let a = elec_c_add((1.0, 0.0), (zy.0 / 2.0, zy.1 / 2.0));
    let c = elec_c_mul(y_siemens, elec_c_add((1.0, 0.0), (zy.0 / 4.0, zy.1 / 4.0)));
    if elec_c_ok(a) && elec_c_ok(c) {
        Some(AbcdLine {
            a,
            b: z_ohm,
            c,
            d: a,
        })
    } else {
        None
    }
}
/// Sending-end voltage (V) and current (A), per phase, from ABCD parameters and receiving-end phasors `v_r`, `i_r`. Returns `(Vs, Is)`.
pub fn tline_sending_end(
    line: &AbcdLine,
    v_r: ElecPhasor,
    i_r: ElecPhasor,
) -> Option<(ElecPhasor, ElecPhasor)> {
    if !elec_c_ok(line.a)
        || !elec_c_ok(line.b)
        || !elec_c_ok(line.c)
        || !elec_c_ok(line.d)
        || !elec_c_ok(v_r)
        || !elec_c_ok(i_r)
    {
        return None;
    }
    let vs = elec_c_add(elec_c_mul(line.a, v_r), elec_c_mul(line.b, i_r));
    let is = elec_c_add(elec_c_mul(line.c, v_r), elec_c_mul(line.d, i_r));
    if elec_c_ok(vs) && elec_c_ok(is) {
        Some((vs, is))
    } else {
        None
    }
}
/// DC power-flow result: bus voltage angles and branch active-power flows.
#[derive(Debug, Clone, PartialEq)]
pub struct DcPowerFlow {
    pub angles_rad: Vec<f64>, // Bus voltage angles, rad, in bus order; the slack bus angle is 0.
    /// Branch flows, per-unit, in input branch order; positive from `from`
    pub branch_flows_pu: Vec<f64>, // to `to`.
}
/// DC (linearised, lossless) power flow. `n_buses` buses indexed `0..n`, `slack` is the angle-reference bus, `branches` are `(from, to,
/// reactance_pu)` with reactance > 0, and `injections_pu` are net active-power injections per bus (generation positive; the slack
/// injection is ignored and implicitly balances the rest). Solves `B' theta = P` for the non-slack buses with the shared
/// `solve_linear`. Refuses out-of-range indices, self-loops, non-positive reactances, and disconnected networks (singular `B'`).
pub fn elec_dc_power_flow(
    n_buses: usize,
    slack: usize,
    branches: &[(usize, usize, f64)],
    injections_pu: &[f64],
) -> Option<DcPowerFlow> {
    if n_buses < 2
        || n_buses > ELEC_MAX_BUSES
        || slack >= n_buses
        || branches.is_empty()
        || branches.len() > ELEC_MAX_BRANCHES
        || injections_pu.len() != n_buses
    {
        return None;
    }
    if injections_pu.iter().any(|p| !partb_bounded(*p, 1.0e9)) {
        return None;
    }
    // Reduced susceptance matrix over non-slack buses, in bus order.
    let idx = |bus: usize| -> Option<usize> {
        if bus == slack {
            None
        } else if bus < slack {
            Some(bus)
        } else {
            Some(bus - 1)
        }
    };
    let m = n_buses - 1;
    // Scaled susceptances: 1/x overflowed to inf for
    // subnormal reactance although the angles are tiny.
    let mut b_mat = vec![vec![ScaledFloat::zero(); m]; m];
    for &(from, to, x) in branches {
        if from >= n_buses || to >= n_buses || from == to || !pos(x) || x > 1.0e9 {
            return None;
        }
        let susceptance = ScaledFloat::from_f64(1.0).div(ScaledFloat::from_f64(x));
        if let Some(i) = idx(from) {
            b_mat[i][i] = b_mat[i][i].add(susceptance);
        }
        if let Some(j) = idx(to) {
            b_mat[j][j] = b_mat[j][j].add(susceptance);
        }
        if let (Some(i), Some(j)) = (idx(from), idx(to)) {
            b_mat[i][j] = b_mat[i][j].sub(susceptance);
            b_mat[j][i] = b_mat[j][i].sub(susceptance);
        }
    }
    let p_reduced: Vec<ScaledFloat> = (0..n_buses)
        .filter(|&bus| bus != slack)
        .map(|bus| ScaledFloat::from_f64(injections_pu[bus]))
        .collect();
    let theta_reduced = solve_linear_scaled(b_mat, p_reduced)?;
    let mut angles = vec![0.0_f64; n_buses];
    for bus in 0..n_buses {
        if let Some(i) = idx(bus) {
            angles[bus] = *theta_reduced.get(i)?;
        }
    }
    if angles.iter().any(|t| !fin(*t)) {
        return None;
    }
    let mut flows = Vec::with_capacity(branches.len());
    for &(from, to, x) in branches {
        flows.push(
            ScaledFloat::from_f64(angles[from])
                .sub(ScaledFloat::from_f64(angles[to]))
                .div(ScaledFloat::from_f64(x))
                .to_f64()?,
        );
    }
    Some(DcPowerFlow {
        angles_rad: angles,
        branch_flows_pu: flows,
    })
}
/// Three-phase fault level at a bus.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThreePhaseFault {
    pub fault_current_a: f64, // Symmetrical fault current magnitude, A.
    pub fault_mva: f64,       // Fault level (short-circuit apparent power), MVA.
}
/// Bolted three-phase fault from line-line voltage `v_ll` (V) and per-phase Thevenin impedance `z_th_ohm` (complex, ohm): `I_f =
/// (V_LL/sqrt(3))/|Z_th|`, `S_f = sqrt(3) V_LL I_f`.
pub fn elec_three_phase_fault(v_ll: f64, z_th_ohm: ElecPhasor) -> Option<ThreePhaseFault> {
    if !pos(v_ll) || v_ll > ELEC_MAX_MAGNITUDE || !elec_c_ok(z_th_ohm) {
        return None;
    }
    let z_mag = elec_c_abs(z_th_ohm);
    if !pos(z_mag) {
        return None;
    }
    let i_f = v_ll / 3.0_f64.sqrt() / z_mag;
    Some(ThreePhaseFault {
        fault_current_a: ok(i_f)?,
        fault_mva: ok(3.0_f64.sqrt() * v_ll * i_f / 1.0e6)?,
    })
}

// RF / antennas / transmission-line (RF) quantities. Frequencies in Hz, distances in metres, gains in dBi / losses in dB where names
// say so.
/// Free-space path loss, dB, over distance `distance_m` at `freq_hz`: `20 log10(4 pi d f/c)`. (1 km at 2.4 GHz is ~100.0 dB.)
pub fn rf_free_space_path_loss_db(distance_m: f64, freq_hz: f64) -> Option<f64> {
    if !pos(distance_m) || distance_m > 1.0e15 || !pos(freq_hz) || freq_hz > RF_MAX_FREQUENCY_HZ {
        return None;
    }
    // Log-sum: distance * freq overflowed to inf at the
    // caps although the loss is only ~452 dB.
    ok(20.0
        * ((4.0 * std::f64::consts::PI / RF_SPEED_OF_LIGHT_M_PER_S).log10()
            + distance_m.log10()
            + freq_hz.log10()))
}
/// Friis received power, W: `Pr = Pt Gt Gr (lambda/(4 pi d))^2`, with linear antenna gains `gt_linear`, `gr_linear` (> 0) and distance
/// in metres.
pub fn rf_friis_received_power_w(
    pt_w: f64,
    gt_linear: f64,
    gr_linear: f64,
    distance_m: f64,
    freq_hz: f64,
) -> Option<f64> {
    if !nonneg(pt_w)
        || pt_w > ELEC_MAX_MAGNITUDE
        || !pos(gt_linear)
        || !pos(gr_linear)
        || gt_linear > 1.0e12
        || gr_linear > 1.0e12
        || !pos(distance_m)
        || distance_m > 1.0e15
    {
        return None;
    }
    if !pos(freq_hz) || freq_hz > RF_MAX_FREQUENCY_HZ {
        return None;
    }
    if pt_w == 0.0 {
        // Zero transmit power is zero received power even
        // when lambda/(4 pi d) overflows.
        return Some(0.0);
    }
    let lambda = rf_wavelength_m(freq_hz)?;
    // ScaledFloat product: the raw chain over/underflowed
    // at opposite ends of the accepted domain.
    let ratio = ScaledFloat::from_f64(lambda).div(
        ScaledFloat::from_f64(4.0 * std::f64::consts::PI).mul(ScaledFloat::from_f64(distance_m)),
    );
    ScaledFloat::from_f64(pt_w)
        .mul(ScaledFloat::from_f64(gt_linear))
        .mul(ScaledFloat::from_f64(gr_linear))
        .mul(ratio)
        .mul(ratio)
        .to_f64()
}
/// VSWR from reflection-coefficient magnitude `|Gamma| in [0, 1)`: `(1+|Gamma|)/(1-|Gamma|)`. (|Gamma| = 1/3 gives VSWR = 2.)
pub fn rf_vswr_from_gamma(gamma_mag: f64) -> Option<f64> {
    if !nonneg(gamma_mag) || gamma_mag >= 1.0 {
        return None;
    }
    ok((1.0 + gamma_mag) / (1.0 - gamma_mag))
}
/// Input impedance (ohm, complex) of a lossless transmission line with real characteristic impedance `z0_ohm`, load `z_load_ohm`
/// (complex) and electrical length `beta_l_rad`: computed in sin/cos form, `Zin = Z0 (ZL cos + j Z0 sin)/(Z0 cos + j ZL sin)`, which
/// stays finite at quarter-wave lengths. Refuses a (near-)zero denominator.
pub fn tline_input_impedance_ohm(
    z0_ohm: f64,
    z_load_ohm: ElecPhasor,
    beta_l_rad: f64,
) -> Option<ElecPhasor> {
    if !pos(z0_ohm)
        || z0_ohm > ELEC_MAX_MAGNITUDE
        || !elec_c_ok(z_load_ohm)
        || !partb_bounded(beta_l_rad, 1.0e9)
    {
        return None;
    }
    let (s, c) = beta_l_rad.sin_cos();
    let num = (z_load_ohm.0 * c, z_load_ohm.1 * c + z0_ohm * s);
    let den = (z0_ohm * c - z_load_ohm.1 * s, z_load_ohm.0 * s);
    let q = elec_c_div(num, den)?;
    let zin = (z0_ohm * q.0, z0_ohm * q.1);
    if elec_c_ok(zin) {
        Some(zin)
    } else {
        None
    }
}
/// Cascaded noise figure, dB, by the Friis formula for stages given as `(noise_figure_db, gain_db)` in signal order: `F = F1 +
/// (F2-1)/G1 + (F3-1)/(G1 G2) + ...` in linear terms. Noise figures must be >= 0 dB; gains may be negative (lossy stages). At most 64
/// stages; an empty cascade is refused.
pub fn rf_noise_figure_cascade_db(stages: &[(f64, f64)]) -> Option<f64> {
    if stages.is_empty() || stages.len() > 64 {
        return None;
    }
    // Log-domain Friis sum: cumulative linear gain over- or
    // underflowed after a few +-1000 dB stages, refusing
    // even a noiseless cascade, and (F - 1) cancelled for
    // tiny noise figures amplified by a lossy first stage.
    // Terms are log10 of F1 and of (Fi - 1)/G_before.
    let mut log_terms: Vec<f64> = Vec::with_capacity(stages.len());
    let mut gain_log10_before = 0.0f64;
    for (i, &(nf_db, gain_db)) in stages.iter().enumerate() {
        if !nonneg(nf_db) || nf_db > 1000.0 || !partb_bounded(gain_db, 1000.0) {
            return None;
        }
        if i == 0 {
            log_terms.push(nf_db / 10.0);
        } else if nf_db > 0.0 {
            let f_minus_one = (std::f64::consts::LN_10 * nf_db / 10.0).exp_m1();
            log_terms.push(f_minus_one.log10() - gain_log10_before);
        }
        gain_log10_before += gain_db / 10.0;
    }
    let m = log_terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if !fin(m) {
        return None;
    }
    let s: f64 = log_terms.iter().map(|t| 10.0f64.powf(t - m)).sum();
    ok(10.0 * (m + s.log10()))
}
#[cfg(test)]
mod tests_part_b {
    use super::*;
    fn approx(actual: f64, expected: f64, tol: f64) {
        assert!(
            (actual - expected).abs() <= tol,
            "expected {expected} +/- {tol}, got {actual}"
        );
    }
    #[test]
    fn otto_and_diesel() {
        approx(cycle_otto_efficiency(8.0, 1.4).unwrap(), 0.5647, 0.0002);
        let otto = cycle_otto_analysis(300.0, 100_000.0, 8.0, 1.4, 718.0, 1_000_000.0).unwrap();
        approx(otto.t2_k, 689.2, 0.5);
        approx(otto.w_net_j_per_kg, 564_725.0, 200.0);
        approx(
            cycle_diesel_efficiency(18.0, 2.0, 1.4).unwrap(),
            0.6316,
            0.0005,
        );
        // Diesel with cutoff ratio 1 reduces to Otto.
        approx(
            cycle_diesel_efficiency(8.0, 1.0, 1.4).unwrap(),
            cycle_otto_efficiency(8.0, 1.4).unwrap(),
            1.0e-12,
        );
    }
    #[test]
    fn psychro_mixing_and_coil_balance() {
        let mix = psychro_mix_streams(1.0, 30.0, 0.01, 1.0, 10.0, 0.005).unwrap();
        approx(mix.humidity_ratio, 0.0075, 1.0e-12);
        approx(mix.enthalpy_kj_per_kg_da, 39.203, 0.01);
        approx(mix.t_c, 20.05, 0.05);
        let coil = psychro_coil_load(1.0, 30.0, 0.012, 12.0, 0.008).unwrap();
        approx(coil.total_kw, 28.60, 0.05);
        approx(coil.latent_kw, 10.004, 0.01);
        approx(coil.sensible_kw + coil.latent_kw, coil.total_kw, 1.0e-12);
    }

    #[test]
    fn dc_power_flow_three_bus() {
        // Slack 0; loads/generation P = [-, -1, +0.5] pu. Hand solution:
        // theta = [0, -0.05, 0] rad, flows 0->1 = 0.5, 1->2 = -0.5, 0->2 = 0.
        let flow = elec_dc_power_flow(
            3,
            0,
            &[(0, 1, 0.1), (1, 2, 0.1), (0, 2, 0.2)],
            &[0.0, -1.0, 0.5],
        )
        .unwrap();
        approx(flow.angles_rad[1], -0.05, 1.0e-12);
        approx(flow.angles_rad[2], 0.0, 1.0e-12);
        approx(flow.branch_flows_pu[0], 0.5, 1.0e-12);
        approx(flow.branch_flows_pu[1], -0.5, 1.0e-12);
        approx(flow.branch_flows_pu[2], 0.0, 1.0e-12);
    }
}
// ---------- Leap 23 (part C): ML classifiers/clustering + interpolation ----------
// Conventions: data matrices are `&[Vec<f64>]` (one row per sample, rectangular,
// finite); labels are `&[usize]`, one per row, any values. Classifiers store the
// sorted distinct labels (`classes()`); `predict` returns an original label and
// score/probability vectors align with `classes()` order. Every entry point
// returns `None` for empty/ragged/non-finite/oversized/invalid input instead of
// panicking; sizes and iterative work are capped by the `MAX_*23_*` constants.
// All randomness is from a caller-seeded `SplitMix64` (deterministic per seed).
/// Maximum training rows accepted by the ML routines in this fragment.
pub const MAX_ML23_ROWS: usize = 4_096;
/// Maximum features (columns) accepted by the ML routines in this fragment.
pub const MAX_ML23_FEATURES: usize = 128;
/// Maximum distinct class labels accepted by the classifiers here.
pub const MAX_ML23_CLASSES: usize = 64;
/// Maximum points accepted by DBSCAN (O(n^2) neighbourhoods).
pub const MAX_CLUSTER23_POINTS: usize = 1_024;
/// Maximum points accepted by hierarchical clustering (O(n^3) merge scan).
pub const MAX_HIER23_POINTS: usize = 256;
pub const MAX_MLP23_HIDDEN: usize = 128; // Maximum hidden units in the one-hidden-layer MLPs here.
/// Maximum training epochs for the iterative learners (MLP, SVM) here.
pub const MAX_MLP23_EPOCHS: usize = 5_000;
/// Total multiply-add budget for one iterative fit (MLP / SVM).
pub const MAX_ML23_WORK: u64 = 400_000_000;
/// Maximum nodes/points accepted by the interpolation routines here.
pub const MAX_INTERP23_POINTS: usize = 2_048;
/// Maximum scattered points for RBF interpolation (dense O(n^3) solve).
pub const MAX_RBF23_POINTS: usize = 512;
/// Maximum scattered points for ordinary kriging (dense O(n^3) solve).
pub const MAX_KRIGING23_POINTS: usize = 256;
/// Validate a data matrix: non-empty, rectangular, finite, within caps.
/// Returns `(rows, cols)` on success.
fn ml23_check_matrix(x: &[Vec<f64>], max_rows: usize) -> Option<(usize, usize)> {
    if x.is_empty() || x.len() > max_rows {
        return None;
    }
    let d = x[0].len();
    if d == 0 || d > MAX_ML23_FEATURES {
        return None;
    }
    for row in x {
        if row.len() != d || row.iter().any(|v| !fin(*v)) {
            return None;
        }
    }
    Some((x.len(), d))
}
/// Validate one query row against an expected feature count.
fn ml23_check_row(row: &[f64], d: usize) -> Option<()> {
    if row.len() != d || row.iter().any(|v| !fin(*v)) {
        None
    } else {
        Some(())
    }
}
/// Sorted distinct labels; refuses length mismatch, a single class where
/// `need_two` holds, and more than [`MAX_ML23_CLASSES`] classes.
fn ml23_classes(y: &[usize], n: usize, need_two: bool) -> Option<Vec<usize>> {
    if y.len() != n || n == 0 {
        return None;
    }
    let mut classes: Vec<usize> = Vec::new();
    for &label in y {
        if !classes.contains(&label) {
            classes.push(label);
            if classes.len() > MAX_ML23_CLASSES {
                return None;
            }
        }
    }
    classes.sort_unstable();
    if need_two && classes.len() < 2 {
        None
    } else {
        Some(classes)
    }
}
/// Index of `label` within sorted `classes` (must be present).
fn ml23_class_index(classes: &[usize], label: usize) -> usize {
    classes.iter().position(|&c| c == label).unwrap_or(0)
}
/// Per-class counts, means, covariances (unbiased where possible), and the
/// pooled within-class covariance. Caller has validated `x`/`y`.
fn ml23_class_stats(
    x: &[Vec<f64>],
    y: &[usize],
    classes: &[usize],
) -> Option<(Vec<usize>, Vec<Vec<f64>>, Vec<Vec<Vec<f64>>>, Vec<Vec<f64>>)> {
    let (n, d, k) = (x.len(), x[0].len(), classes.len());
    let mut counts = vec![0usize; k];
    let mut means = vec![vec![0.0; d]; k];
    for (row, &label) in x.iter().zip(y) {
        let c = ml23_class_index(classes, label);
        counts[c] += 1;
        for j in 0..d {
            means[c][j] += row[j];
        }
    }
    for c in 0..k {
        if counts[c] == 0 {
            return None;
        }
        for v in &mut means[c] {
            *v /= counts[c] as f64;
            if !fin(*v) {
                return None;
            }
        }
    }
    let mut covs = vec![vec![vec![0.0; d]; d]; k];
    let mut pooled = vec![vec![0.0; d]; d];
    for (row, &label) in x.iter().zip(y) {
        let c = ml23_class_index(classes, label);
        for i in 0..d {
            let di = row[i] - means[c][i];
            for j in 0..d {
                let s = di * (row[j] - means[c][j]);
                covs[c][i][j] += s;
                pooled[i][j] += s;
            }
        }
    }
    for c in 0..k {
        let denom = if counts[c] > 1 {
            (counts[c] - 1) as f64
        } else {
            1.0
        };
        for i in 0..d {
            for j in 0..d {
                covs[c][i][j] /= denom;
                if !fin(covs[c][i][j]) {
                    return None;
                }
            }
        }
    }
    let denom = if n > k { (n - k) as f64 } else { n as f64 };
    for i in 0..d {
        for j in 0..d {
            pooled[i][j] /= denom;
            if !fin(pooled[i][j]) {
                return None;
            }
        }
    }
    Some((counts, means, covs, pooled))
}
/// Log-sum-exp normalisation of unnormalised log scores.
fn ml23_normalize_log(scores: &[f64]) -> Option<Vec<f64>> {
    let m = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if !fin(m) {
        return None;
    }
    let s: f64 = scores.iter().map(|v| (v - m).exp()).sum();
    if !pos(s) {
        return None;
    }
    // (v - m) - ln s, not v - (m + ln s): at m ~ -5e307
    // the sum rounded back to m and every probability
    // read exp(0) = 1.
    let log_s = s.ln();
    let out: Vec<f64> = scores.iter().map(|v| (v - m) - log_s).collect();
    if out.iter().any(|v| !fin(*v)) {
        None
    } else {
        Some(out)
    }
}
/// Label of the largest score (first maximum wins ties, deterministically).
fn ml23_argmax_label(classes: &[usize], scores: &[f64]) -> Option<usize> {
    if classes.len() != scores.len() || scores.is_empty() {
        return None;
    }
    let mut best = 0usize;
    for i in 1..scores.len() {
        if !fin(scores[i]) {
            return None;
        }
        if scores[i] > scores[best] {
            best = i;
        }
    }
    if fin(scores[best]) {
        Some(classes[best])
    } else {
        None
    }
}
/// Uniform in `[0, 1)` from `SplitMix64::next_u64` (53 bits), so this fragment
/// does not depend on a `next_f64` method existing on the type.
fn ml23_uniform(rng: &mut SplitMix64) -> f64 {
    (rng.next_u64() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
}
/// Euclidean distance; `None` if the squared sum overflows to non-finite.
fn ml23_distance(a: &[f64], b: &[f64]) -> Option<f64> {
    // hypot accumulation: d*d overflows at |d| ~ 1e200
    // though the distance itself is representable.
    let mut dist = 0.0f64;
    for i in 0..a.len() {
        dist = dist.hypot(a[i] - b[i]);
    }
    ok(dist)
}
/// Feature standardiser: per-column mean / population standard deviation.
/// Zero-variance columns get scale 1 (so they map to 0 after centring).
#[derive(Clone, Debug, PartialEq)]
pub struct FeatureStandardizer {
    mean: Vec<f64>,
    scale: Vec<f64>,
}
impl FeatureStandardizer {
    /// Fit on a validated data matrix.
    pub fn fit(x: &[Vec<f64>]) -> Option<Self> {
        let (n, d) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        let mut mean = vec![0.0; d];
        for row in x {
            for j in 0..d {
                mean[j] += row[j];
            }
        }
        for v in &mut mean {
            *v /= n as f64;
            if !fin(*v) {
                return None;
            }
        }
        let mut var = vec![0.0; d];
        for row in x {
            for j in 0..d {
                let diff = row[j] - mean[j];
                var[j] += diff * diff;
            }
        }
        let mut scale = vec![0.0; d];
        for j in 0..d {
            let sd = (var[j] / n as f64).sqrt();
            if !fin(sd) {
                return None;
            }
            scale[j] = if sd > 0.0 { sd } else { 1.0 };
        }
        Some(Self { mean, scale })
    }
    /// Number of features this standardiser expects.
    pub fn n_features(&self) -> usize {
        self.mean.len()
    }
    /// Transform one row: `(x - mean) / scale` per column.
    pub fn transform_row(&self, row: &[f64]) -> Option<Vec<f64>> {
        ml23_check_row(row, self.mean.len())?;
        let out: Vec<f64> = (0..row.len())
            .map(|j| (row[j] - self.mean[j]) / self.scale[j])
            .collect();
        if out.iter().any(|v| !fin(*v)) {
            None
        } else {
            Some(out)
        }
    }
    /// Transform every row of a matrix.
    pub fn transform(&self, x: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
        let (_, d) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        if d != self.mean.len() {
            return None;
        }
        x.iter().map(|r| self.transform_row(r)).collect()
    }
}

// ---------- Naive Bayes ----------
/// Shared `classes` / `predict_log_proba` / `predict` for naive-Bayes types
/// that provide `joint_log_likelihood(&self, row) -> Option<Vec<f64>>`.
macro_rules! ml23_nb_predictors {
    () => {
        /// Sorted distinct training labels; score vectors align with this order.
        pub fn classes(&self) -> &[usize] {
            &self.classes
        }
        /// Normalised log posterior per class (exp sums to 1).
        pub fn predict_log_proba(&self, row: &[f64]) -> Option<Vec<f64>> {
            ml23_normalize_log(&self.joint_log_likelihood(row)?)
        }
        /// Most likely class label for `row`.
        pub fn predict(&self, row: &[f64]) -> Option<usize> {
            ml23_argmax_label(&self.classes, &self.joint_log_likelihood(row)?)
        }
    };
}
/// Gaussian naive Bayes: per-class, per-feature independent Gaussians.
/// `var_smoothing >= 0` adds `var_smoothing * max overall feature variance`
/// to every per-class variance (scikit-learn convention); a fit whose smoothed
/// variance is still zero for some class/feature is refused.
#[derive(Clone, Debug, PartialEq)]
pub struct GaussianNaiveBayes {
    classes: Vec<usize>,
    log_prior: Vec<f64>,
    mean: Vec<Vec<f64>>,
    var: Vec<Vec<f64>>,
}
impl GaussianNaiveBayes {
    /// Fit on rows `x` with labels `y` (at least two classes required).
    pub fn fit(x: &[Vec<f64>], y: &[usize], var_smoothing: f64) -> Option<Self> {
        if !nonneg(var_smoothing) {
            return None;
        }
        let (n, d) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        let classes = ml23_classes(y, n, true)?;
        let (counts, means, covs, _) = ml23_class_stats(x, y, &classes)?;
        let mut overall_mean = vec![0.0; d];
        for row in x {
            for j in 0..d {
                overall_mean[j] += row[j];
            }
        }
        for v in &mut overall_mean {
            *v /= n as f64;
        }
        let mut max_var = 0.0f64;
        for j in 0..d {
            let mut s = 0.0;
            for row in x {
                let diff = row[j] - overall_mean[j];
                s += diff * diff;
            }
            max_var = max_var.max(s / n as f64);
        }
        if !fin(max_var) {
            return None;
        }
        let eps = var_smoothing * max_var;
        let k = classes.len();
        let mut var = vec![vec![0.0; d]; k];
        for c in 0..k {
            for j in 0..d {
                // Population variance within the class (divide by count).
                let pop = covs[c][j][j] * (counts[c].saturating_sub(1) as f64) / counts[c] as f64;
                var[c][j] = pop + eps;
                if !pos(var[c][j]) {
                    return None;
                }
            }
        }
        let log_prior: Vec<f64> = counts.iter().map(|&c| (c as f64 / n as f64).ln()).collect();
        Some(Self {
            classes,
            log_prior,
            mean: means,
            var,
        })
    }
    fn joint_log_likelihood(&self, row: &[f64]) -> Option<Vec<f64>> {
        ml23_check_row(row, self.mean[0].len())?;
        let mut out = Vec::with_capacity(self.classes.len());
        for c in 0..self.classes.len() {
            let mut s = self.log_prior[c];
            for j in 0..row.len() {
                let diff = row[j] - self.mean[c][j];
                s += -0.5
                    * ((2.0 * std::f64::consts::PI * self.var[c][j]).ln()
                        + diff * diff / self.var[c][j]);
            }
            out.push(ok(s)?);
        }
        Some(out)
    }
    ml23_nb_predictors!();
    /// Posterior probabilities per class.
    pub fn predict_proba(&self, row: &[f64]) -> Option<Vec<f64>> {
        Some(
            self.predict_log_proba(row)?
                .iter()
                .map(|v| v.exp())
                .collect(),
        )
    }
}
/// Multinomial naive Bayes for non-negative count features, with Laplace
/// (add-`alpha`, `alpha > 0`) smoothing of the per-class feature rates.
#[derive(Clone, Debug, PartialEq)]
pub struct MultinomialNaiveBayes {
    classes: Vec<usize>,
    log_prior: Vec<f64>,
    log_rate: Vec<Vec<f64>>,
}
impl MultinomialNaiveBayes {
    /// Fit; refuses negative counts and `alpha <= 0`.
    pub fn fit(x: &[Vec<f64>], y: &[usize], alpha: f64) -> Option<Self> {
        if !pos(alpha) {
            return None;
        }
        let (n, d) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        if x.iter().flatten().any(|v| *v < 0.0) {
            return None;
        }
        let classes = ml23_classes(y, n, true)?;
        let k = classes.len();
        let mut counts = vec![0usize; k];
        let mut sums = vec![vec![alpha; d]; k];
        for (row, &label) in x.iter().zip(y) {
            let c = ml23_class_index(&classes, label);
            counts[c] += 1;
            for j in 0..d {
                sums[c][j] += row[j];
            }
        }
        let mut log_rate = vec![vec![0.0; d]; k];
        for c in 0..k {
            let total: f64 = sums[c].iter().sum();
            if !pos(total) {
                return None;
            }
            for j in 0..d {
                log_rate[c][j] = ok((sums[c][j] / total).ln())?;
            }
        }
        let log_prior: Vec<f64> = counts.iter().map(|&c| (c as f64 / n as f64).ln()).collect();
        Some(Self {
            classes,
            log_prior,
            log_rate,
        })
    }
    fn joint_log_likelihood(&self, row: &[f64]) -> Option<Vec<f64>> {
        ml23_check_row(row, self.log_rate[0].len())?;
        if row.iter().any(|v| *v < 0.0) {
            return None;
        }
        let mut out = Vec::with_capacity(self.classes.len());
        for c in 0..self.classes.len() {
            let mut s = self.log_prior[c];
            for j in 0..row.len() {
                s += row[j] * self.log_rate[c][j];
            }
            out.push(ok(s)?);
        }
        Some(out)
    }
    ml23_nb_predictors!();
}
// ---------- Clustering: DBSCAN and hierarchical agglomerative ----------
/// Result of [`dbscan`]: `labels[i]` is `Some(cluster)` (ids in discovery
/// order from 0) or `None` for noise; `core[i]` marks core points (at least
/// `min_pts` neighbours within `eps`, counting the point itself).
#[derive(Clone, Debug, PartialEq)]
pub struct DbscanResult {
    pub labels: Vec<Option<usize>>, // Cluster id per point, `None` = noise.
    pub n_clusters: usize,          // Number of clusters found.
    pub core: Vec<bool>,            // Whether each point is a core point.
}
/// DBSCAN density clustering (Euclidean). Refuses `eps <= 0`, `min_pts == 0`,
/// and empty/ragged/non-finite/oversized point sets. Deterministic: points
/// are scanned in input order, neighbourhoods expanded in index order.
pub fn dbscan(points: &[Vec<f64>], eps: f64, min_pts: usize) -> Option<DbscanResult> {
    if !pos(eps) || min_pts == 0 || min_pts > MAX_CLUSTER23_POINTS {
        return None;
    }
    let (n, _) = ml23_check_matrix(points, MAX_CLUSTER23_POINTS)?;
    let mut neighbours: Vec<Vec<usize>> = Vec::with_capacity(n);
    for i in 0..n {
        let mut nb = Vec::new();
        for j in 0..n {
            if ml23_distance(&points[i], &points[j])? <= eps {
                nb.push(j);
            }
        }
        neighbours.push(nb);
    }
    let core: Vec<bool> = neighbours.iter().map(|nb| nb.len() >= min_pts).collect();
    let mut labels: Vec<Option<usize>> = vec![None; n];
    let mut visited = vec![false; n];
    let mut cluster = 0usize;
    for i in 0..n {
        if visited[i] {
            continue;
        }
        visited[i] = true;
        if !core[i] {
            continue;
        } // noise for now; may be claimed as border
        labels[i] = Some(cluster);
        let mut stack: Vec<usize> = neighbours[i].clone();
        while let Some(j) = stack.pop() {
            if labels[j].is_none() {
                labels[j] = Some(cluster);
            }
            if visited[j] {
                continue;
            }
            visited[j] = true;
            if core[j] {
                for &m in &neighbours[j] {
                    if labels[m].is_none() {
                        stack.push(m);
                    }
                }
            }
        }
        cluster += 1;
    }
    Some(DbscanResult {
        labels,
        n_clusters: cluster,
        core,
    })
}
/// Linkage criterion for [`hierarchical_clustering`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linkage23 {
    Single,   // Minimum pairwise distance between the two clusters.
    Complete, // Maximum pairwise distance between the two clusters.
    Average,  // Mean pairwise distance between the two clusters (UPGMA).
    /// Ward minimum-variance criterion; merge height is
    Ward, // `sqrt(2 * na * nb / (na + nb)) * ||centroid_a - centroid_b||`.
}
/// One agglomerative merge. Leaves are `0..n`; the cluster formed by merge
/// step `s` (0-based) gets id `n + s`. `height` is the linkage distance of
/// the merge, `size` the leaf count of the new cluster.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MergeStep23 {
    pub left: usize,  // Id of one merged cluster.
    pub right: usize, // Id of the other merged cluster.
    pub height: f64,  // Linkage distance of this merge.
    pub size: usize,  // Number of original points in the merged cluster.
}
/// A full agglomerative dendrogram: `n - 1` merges for `n` points, in order.
#[derive(Clone, Debug, PartialEq)]
pub struct Dendrogram23 {
    merges: Vec<MergeStep23>,
    n: usize,
}
impl Dendrogram23 {
    /// The merge steps, in the order they were performed.
    pub fn merges(&self) -> &[MergeStep23] {
        &self.merges
    }
    /// Number of original points.
    pub fn n_points(&self) -> usize {
        self.n
    }
    /// Cut the tree to exactly `k` clusters (`1 <= k <= n`). Labels are
    /// `0..k`, assigned in order of each cluster's smallest member index.
    pub fn cut(&self, k: usize) -> Option<Vec<usize>> {
        if k == 0 || k > self.n {
            return None;
        }
        fn find(parent: &mut [usize], mut a: usize) -> usize {
            while parent[a] != a {
                parent[a] = parent[parent[a]];
                a = parent[a];
            }
            a
        }
        let mut parent: Vec<usize> = (0..self.n).collect();
        let mut rep: Vec<usize> = (0..self.n).collect(); // rep leaf per cluster id
        for m in self.merges.iter().take(self.n - k) {
            let (ra, rb) = (
                find(&mut parent, rep[m.left]),
                find(&mut parent, rep[m.right]),
            );
            if ra != rb {
                parent[rb] = ra;
            }
            rep.push(rep[m.left]);
        }
        let mut roots: Vec<usize> = Vec::new();
        let mut labels = vec![0usize; self.n];
        for i in 0..self.n {
            let r = find(&mut parent, i);
            labels[i] = match roots.iter().position(|&v| v == r) {
                Some(p) => p,
                None => {
                    roots.push(r);
                    roots.len() - 1
                }
            };
        }
        if roots.len() == k {
            Some(labels)
        } else {
            None
        }
    }
}
/// Distance between two clusters (member index lists) under `linkage`.
fn ml23_linkage_distance(
    points: &[Vec<f64>],
    a: &[usize],
    b: &[usize],
    linkage: Linkage23,
) -> Option<f64> {
    match linkage {
        Linkage23::Ward => {
            let d = points[0].len();
            let centroid = |members: &[usize]| -> Option<Vec<f64>> {
                let mut c = vec![0.0; d];
                for &i in members {
                    for j in 0..d {
                        c[j] += points[i][j];
                    }
                }
                for v in &mut c {
                    *v /= members.len() as f64;
                    if !fin(*v) {
                        return None;
                    }
                }
                Some(c)
            };
            let (ca, cb) = (centroid(a)?, centroid(b)?);
            let (na, nb) = (a.len() as f64, b.len() as f64);
            ok((2.0 * na * nb / (na + nb)).sqrt() * ml23_distance(&ca, &cb)?)
        }
        _ => {
            let mut acc = if linkage == Linkage23::Single {
                f64::INFINITY
            } else {
                0.0
            };
            // Average linkage summed in scaled arithmetic:
            // 16384 pairwise distances of 1e308 overflowed
            // the f64 accumulator before the division,
            // refusing a representable mean height.
            let mut acc_scaled = ScaledFloat::zero();
            for &i in a {
                for &j in b {
                    let dist = ml23_distance(&points[i], &points[j])?;
                    acc = match linkage {
                        Linkage23::Single => acc.min(dist),
                        Linkage23::Complete => acc.max(dist),
                        _ => acc,
                    };
                    if linkage == Linkage23::Average {
                        acc_scaled = acc_scaled.add(ScaledFloat::from_f64(dist));
                    }
                }
            }
            if linkage == Linkage23::Average {
                return acc_scaled
                    .div_f64((a.len() * b.len()) as f64)
                    .to_f64()
                    .and_then(ok);
            }
            ok(acc)
        }
    }
}
/// Hierarchical agglomerative clustering of `points` (Euclidean) under the
/// given linkage; ties break by smallest cluster-id pair (deterministic).
/// At most [`MAX_HIER23_POINTS`] points are accepted.
pub fn hierarchical_clustering(points: &[Vec<f64>], linkage: Linkage23) -> Option<Dendrogram23> {
    let (n, _) = ml23_check_matrix(points, MAX_HIER23_POINTS)?;
    let mut active: Vec<(usize, Vec<usize>)> = (0..n).map(|i| (i, vec![i])).collect();
    let mut merges: Vec<MergeStep23> = Vec::with_capacity(n.saturating_sub(1));
    while active.len() > 1 {
        let mut best: Option<(f64, usize, usize)> = None; // (dist, pos_a, pos_b)
        for a in 0..active.len() {
            for b in (a + 1)..active.len() {
                let dist = ml23_linkage_distance(points, &active[a].1, &active[b].1, linkage)?;
                if best.map_or(true, |(bd, _, _)| dist < bd) {
                    best = Some((dist, a, b));
                }
            }
        }
        let (height, pa, pb) = best?;
        let (id_b, members_b) = active.remove(pb);
        let (id_a, mut members_a) = active.remove(pa);
        members_a.extend(members_b);
        let size = members_a.len();
        merges.push(MergeStep23 {
            left: id_a.min(id_b),
            right: id_a.max(id_b),
            height,
            size,
        });
        active.push((n + merges.len() - 1, members_a));
    }
    Some(Dendrogram23 { merges, n })
}

// ---------- Linear / quadratic discriminant analysis ----------
/// Linear discriminant analysis: shared pooled within-class covariance with
/// ridge regularisation `reg >= 0` on its diagonal (`Sigma + reg * I`).
/// With `reg == 0` a singular pooled covariance makes the fit fail (`None`).
#[derive(Clone, Debug, PartialEq)]
pub struct LinearDiscriminant {
    classes: Vec<usize>,
    weights: Vec<Vec<f64>>, // w_c = Sigma^-1 mu_c
    offsets: Vec<f64>,      // -0.5 * mu_c . w_c + log prior_c
    means: Vec<Vec<f64>>,
}
impl LinearDiscriminant {
    /// Fit on rows `x` with labels `y` (at least two classes required).
    pub fn fit(x: &[Vec<f64>], y: &[usize], reg: f64) -> Option<Self> {
        if !nonneg(reg) {
            return None;
        }
        let (n, d) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        let classes = ml23_classes(y, n, true)?;
        let (counts, means, _, mut pooled) = ml23_class_stats(x, y, &classes)?;
        for i in 0..d {
            pooled[i][i] += reg;
        }
        let k = classes.len();
        let mut weights = Vec::with_capacity(k);
        let mut offsets = Vec::with_capacity(k);
        for c in 0..k {
            let w = solve_linear(pooled.clone(), means[c].clone())?;
            if w.iter().any(|v| !fin(*v)) {
                return None;
            }
            let quad: f64 = means[c].iter().zip(&w).map(|(m, wi)| m * wi).sum();
            offsets.push(ok(-0.5 * quad + (counts[c] as f64 / n as f64).ln())?);
            weights.push(w);
        }
        Some(Self {
            classes,
            weights,
            offsets,
            means,
        })
    }
    /// Sorted distinct training labels; score vectors align with this order.
    pub fn classes(&self) -> &[usize] {
        &self.classes
    }
    /// Discriminant score per class, `x . w_c + offset_c` (larger is better;
    /// differences are log posterior ratios under the LDA model).
    pub fn discriminant_scores(&self, row: &[f64]) -> Option<Vec<f64>> {
        ml23_check_row(row, self.means[0].len())?;
        let mut out = Vec::with_capacity(self.classes.len());
        for c in 0..self.classes.len() {
            let s: f64 = row
                .iter()
                .zip(&self.weights[c])
                .map(|(a, b)| a * b)
                .sum::<f64>()
                + self.offsets[c];
            out.push(ok(s)?);
        }
        Some(out)
    }
    /// Normalised log posterior per class, from the discriminant scores.
    pub fn predict_log_proba(&self, row: &[f64]) -> Option<Vec<f64>> {
        ml23_normalize_log(&self.discriminant_scores(row)?)
    }
    /// Most likely class label for `row`.
    pub fn predict(&self, row: &[f64]) -> Option<usize> {
        ml23_argmax_label(&self.classes, &self.discriminant_scores(row)?)
    }
    /// Binary Fisher direction `w_1 - w_0`, unit-normalised; `None` unless
    /// exactly two classes were fitted.
    pub fn fisher_direction(&self) -> Option<Vec<f64>> {
        if self.classes.len() != 2 {
            return None;
        }
        let diff: Vec<f64> = self.weights[1]
            .iter()
            .zip(&self.weights[0])
            .map(|(a, b)| a - b)
            .collect();
        let norm = diff.iter().map(|v| v * v).sum::<f64>().sqrt();
        if !pos(norm) {
            return None;
        }
        Some(diff.iter().map(|v| v / norm).collect())
    }
}
/// Cholesky log-determinant of a symmetric positive-definite matrix;
/// `None` if a non-positive pivot shows it is not positive definite.
fn ml23_logdet_spd(a: &[Vec<f64>]) -> Option<f64> {
    let d = a.len();
    let mut l = vec![vec![0.0; d]; d];
    for i in 0..d {
        for j in 0..=i {
            let mut s = a[i][j];
            for t in 0..j {
                s -= l[i][t] * l[j][t];
            }
            if i == j {
                if !pos(s) {
                    return None;
                }
                l[i][j] = s.sqrt();
            } else {
                l[i][j] = s / l[j][j];
            }
            if !fin(l[i][j]) {
                return None;
            }
        }
    }
    ok((0..d).map(|i| 2.0 * l[i][i].ln()).sum())
}
/// Quadratic discriminant analysis: per-class covariance plus ridge
/// regularisation `reg >= 0` on the diagonal. Refused if any regularised
/// class covariance is not positive definite.
#[derive(Clone, Debug, PartialEq)]
pub struct QuadraticDiscriminant {
    classes: Vec<usize>,
    log_prior: Vec<f64>,
    means: Vec<Vec<f64>>,
    inv_covs: Vec<Vec<Vec<f64>>>,
    log_dets: Vec<f64>,
}
impl QuadraticDiscriminant {
    /// Fit on rows `x` with labels `y` (at least two classes required).
    pub fn fit(x: &[Vec<f64>], y: &[usize], reg: f64) -> Option<Self> {
        if !nonneg(reg) {
            return None;
        }
        let (n, d) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        let classes = ml23_classes(y, n, true)?;
        let (counts, means, mut covs, _) = ml23_class_stats(x, y, &classes)?;
        let k = classes.len();
        let mut inv_covs = Vec::with_capacity(k);
        let mut log_dets = Vec::with_capacity(k);
        for c in 0..k {
            for i in 0..d {
                covs[c][i][i] += reg;
            }
            log_dets.push(ml23_logdet_spd(&covs[c])?);
            let mut inv = vec![vec![0.0; d]; d]; // inverse via identity columns
            for col in 0..d {
                let mut e = vec![0.0; d];
                e[col] = 1.0;
                let sol = solve_linear(covs[c].clone(), e)?;
                for row in 0..d {
                    if !fin(sol[row]) {
                        return None;
                    }
                    inv[row][col] = sol[row];
                }
            }
            inv_covs.push(inv);
        }
        let log_prior: Vec<f64> = counts.iter().map(|&c| (c as f64 / n as f64).ln()).collect();
        Some(Self {
            classes,
            log_prior,
            means,
            inv_covs,
            log_dets,
        })
    }
    /// Sorted distinct training labels; score vectors align with this order.
    pub fn classes(&self) -> &[usize] {
        &self.classes
    }
    /// Unnormalised log posterior per class:
    /// `log prior - 0.5 * (log|Sigma_c| + (x-mu_c)^T Sigma_c^-1 (x-mu_c))`.
    pub fn log_posterior(&self, row: &[f64]) -> Option<Vec<f64>> {
        ml23_check_row(row, self.means[0].len())?;
        let d = row.len();
        let mut out = Vec::with_capacity(self.classes.len());
        for c in 0..self.classes.len() {
            let diff: Vec<f64> = (0..d).map(|j| row[j] - self.means[c][j]).collect();
            let mut quad = 0.0;
            for i in 0..d {
                let mut s = 0.0;
                for j in 0..d {
                    s += self.inv_covs[c][i][j] * diff[j];
                }
                quad += diff[i] * s;
            }
            out.push(ok(self.log_prior[c] - 0.5 * (self.log_dets[c] + quad))?);
        }
        Some(out)
    }
    /// Normalised log posterior per class.
    pub fn predict_log_proba(&self, row: &[f64]) -> Option<Vec<f64>> {
        ml23_normalize_log(&self.log_posterior(row)?)
    }
    /// Most likely class label for `row`.
    pub fn predict(&self, row: &[f64]) -> Option<usize> {
        ml23_argmax_label(&self.classes, &self.log_posterior(row)?)
    }
}

// ---------- One-hidden-layer MLP (classifier + regressor) ----------
/// Hidden-unit activation for the MLP models here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation23 {
    Tanh, // Hyperbolic tangent.
    Relu, // Rectified linear unit, `max(0, z)`.
}
impl Activation23 {
    fn apply(self, z: f64) -> f64 {
        match self {
            Activation23::Tanh => z.tanh(),
            Activation23::Relu => z.max(0.0),
        }
    }
    fn derivative(self, z: f64) -> f64 {
        match self {
            Activation23::Tanh => {
                let t = z.tanh();
                1.0 - t * t
            }
            Activation23::Relu => {
                if z > 0.0 {
                    1.0
                } else {
                    0.0
                }
            }
        }
    }
}
/// Shared one-hidden-layer network core; inputs are standardised with the
/// stored [`FeatureStandardizer`] before the forward pass.
#[derive(Clone, Debug, PartialEq)]
struct Mlp23Core {
    standardizer: FeatureStandardizer,
    activation: Activation23,
    w1: Vec<Vec<f64>>,
    b1: Vec<f64>, // w1[hidden][input], b1[hidden]
    w2: Vec<Vec<f64>>,
    b2: Vec<f64>, // w2[output][hidden], b2[output]
    loss_history: Vec<f64>,
}
impl Mlp23Core {
    /// Full-batch gradient descent. With `softmax` the loss is mean
    /// cross-entropy over one-hot targets, else mean squared error.
    #[allow(clippy::too_many_arguments)]
    fn train(
        x: &[Vec<f64>],
        targets: &[Vec<f64>],
        hidden: usize,
        activation: Activation23,
        lr: f64,
        epochs: usize,
        seed: u64,
        softmax: bool,
    ) -> Option<Self> {
        let (n, d) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        if targets.len() != n
            || hidden == 0
            || hidden > MAX_MLP23_HIDDEN
            || epochs == 0
            || epochs > MAX_MLP23_EPOCHS
            || !pos(lr)
            || lr > 10.0
        {
            return None;
        }
        let out_dim = targets[0].len();
        if out_dim == 0 || out_dim > MAX_ML23_CLASSES {
            return None;
        }
        if targets
            .iter()
            .any(|t| t.len() != out_dim || t.iter().any(|v| !fin(*v)))
        {
            return None;
        }
        // Total-work cap: epochs * n * (d*hidden + hidden*out_dim).
        let per = (d as u64)
            .checked_mul(hidden as u64)?
            .checked_add((hidden as u64).checked_mul(out_dim as u64)?)?;
        if (epochs as u64).checked_mul(n as u64)?.checked_mul(per)? > MAX_ML23_WORK {
            return None;
        }
        let standardizer = FeatureStandardizer::fit(x)?;
        let xs = standardizer.transform(x)?;
        let mut rng = SplitMix64::new(seed); // Xavier/Glorot uniform init
        let init = |rng: &mut SplitMix64, fan_in: usize, fan_out: usize| -> f64 {
            let bound = (6.0 / (fan_in + fan_out) as f64).sqrt();
            (2.0 * ml23_uniform(rng) - 1.0) * bound
        };
        let mut w1: Vec<Vec<f64>> = (0..hidden)
            .map(|_| (0..d).map(|_| init(&mut rng, d, hidden)).collect())
            .collect();
        let mut b1 = vec![0.0; hidden];
        let mut w2: Vec<Vec<f64>> = (0..out_dim)
            .map(|_| {
                (0..hidden)
                    .map(|_| init(&mut rng, hidden, out_dim))
                    .collect()
            })
            .collect();
        let mut b2 = vec![0.0; out_dim];
        let mut loss_history = Vec::with_capacity(epochs);
        for _epoch in 0..epochs {
            let mut gw1 = vec![vec![0.0; d]; hidden];
            let mut gb1 = vec![0.0; hidden];
            let mut gw2 = vec![vec![0.0; hidden]; out_dim];
            let mut gb2 = vec![0.0; out_dim];
            let mut loss = 0.0;
            for (row, target) in xs.iter().zip(targets) {
                let mut z1 = vec![0.0; hidden];
                let mut h = vec![0.0; hidden];
                for u in 0..hidden {
                    let mut s = b1[u];
                    for j in 0..d {
                        s += w1[u][j] * row[j];
                    }
                    z1[u] = s;
                    h[u] = activation.apply(s);
                }
                let mut logits = vec![0.0; out_dim];
                for o in 0..out_dim {
                    let mut s = b2[o];
                    for u in 0..hidden {
                        s += w2[o][u] * h[u];
                    }
                    logits[o] = s;
                }
                // Output deltas: d(per-sample loss)/d(logits).
                let mut delta = vec![0.0; out_dim];
                if softmax {
                    let m = logits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                    if !fin(m) {
                        return None;
                    }
                    let exps: Vec<f64> = logits.iter().map(|v| (v - m).exp()).collect();
                    let sum: f64 = exps.iter().sum();
                    if !pos(sum) {
                        return None;
                    }
                    for o in 0..out_dim {
                        let p = exps[o] / sum;
                        delta[o] = p - target[o];
                        if target[o] > 0.0 {
                            loss -= target[o] * ok(p.max(1e-300).ln())?;
                        }
                    }
                } else {
                    for o in 0..out_dim {
                        let diff = logits[o] - target[o];
                        loss += diff * diff;
                        delta[o] = 2.0 * diff;
                    }
                }
                let mut dh = vec![0.0; hidden];
                for o in 0..out_dim {
                    gb2[o] += delta[o];
                    for u in 0..hidden {
                        gw2[o][u] += delta[o] * h[u];
                        dh[u] += delta[o] * w2[o][u];
                    }
                }
                for u in 0..hidden {
                    let dz = dh[u] * activation.derivative(z1[u]);
                    gb1[u] += dz;
                    for j in 0..d {
                        gw1[u][j] += dz * row[j];
                    }
                }
            }
            loss /= n as f64;
            if !fin(loss) {
                return None;
            }
            loss_history.push(loss);
            let step = lr / n as f64;
            for u in 0..hidden {
                b1[u] -= step * gb1[u];
                for j in 0..d {
                    w1[u][j] -= step * gw1[u][j];
                }
            }
            for o in 0..out_dim {
                b2[o] -= step * gb2[o];
                for u in 0..hidden {
                    w2[o][u] -= step * gw2[o][u];
                }
            }
            if w1
                .iter()
                .flatten()
                .chain(w2.iter().flatten())
                .any(|v| !fin(*v))
            {
                return None;
            }
        }
        Some(Self {
            standardizer,
            activation,
            w1,
            b1,
            w2,
            b2,
            loss_history,
        })
    }
    /// Raw output logits for one (unstandardised) row.
    fn forward(&self, row: &[f64]) -> Option<Vec<f64>> {
        let xs = self.standardizer.transform_row(row)?;
        let hidden = self.b1.len();
        let mut h = vec![0.0; hidden];
        for u in 0..hidden {
            let mut s = self.b1[u];
            for j in 0..xs.len() {
                s += self.w1[u][j] * xs[j];
            }
            h[u] = self.activation.apply(ok(s)?);
        }
        let mut out = Vec::with_capacity(self.b2.len());
        for o in 0..self.b2.len() {
            let mut s = self.b2[o];
            for u in 0..hidden {
                s += self.w2[o][u] * h[u];
            }
            out.push(ok(s)?);
        }
        Some(out)
    }
}
/// MLP classifier: one hidden layer, softmax output, mean cross-entropy,
/// full-batch gradient descent, inputs standardised internally.
/// Deterministic for a given `seed` (weight initialisation).
#[derive(Clone, Debug, PartialEq)]
pub struct MlpClassifier {
    core: Mlp23Core,
    classes: Vec<usize>,
}
impl MlpClassifier {
    /// Fit with `hidden` units, `lr` in `(0, 10]`, `epochs` full-batch
    /// passes (all capped; see the `MAX_*23_*` constants).
    #[allow(clippy::too_many_arguments)]
    pub fn fit(
        x: &[Vec<f64>],
        y: &[usize],
        hidden: usize,
        activation: Activation23,
        lr: f64,
        epochs: usize,
        seed: u64,
    ) -> Option<Self> {
        let (n, _) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        let classes = ml23_classes(y, n, true)?;
        let mut targets = vec![vec![0.0; classes.len()]; n];
        for (i, &label) in y.iter().enumerate() {
            targets[i][ml23_class_index(&classes, label)] = 1.0;
        }
        let core = Mlp23Core::train(x, &targets, hidden, activation, lr, epochs, seed, true)?;
        Some(Self { core, classes })
    }
    /// Sorted distinct training labels; probability vectors align with it.
    pub fn classes(&self) -> &[usize] {
        &self.classes
    }
    /// Mean cross-entropy after each epoch (length = epochs trained).
    pub fn loss_history(&self) -> &[f64] {
        &self.core.loss_history
    }
    /// Softmax class probabilities for `row`.
    pub fn predict_proba(&self, row: &[f64]) -> Option<Vec<f64>> {
        let logp = ml23_normalize_log(&self.core.forward(row)?)?;
        Some(logp.iter().map(|v| v.exp()).collect())
    }
    /// Most likely class label for `row`.
    pub fn predict(&self, row: &[f64]) -> Option<usize> {
        ml23_argmax_label(&self.classes, &self.core.forward(row)?)
    }
}
// ---------- Binary linear SVM (Pegasos) ----------
/// Binary linear SVM via the Pegasos subgradient method (step
/// `1 / (lambda * t)`, `lambda > 0`), minimising
/// `(lambda/2)||w||^2 + mean hinge loss` over standardised inputs. Sample
/// order is shuffled per epoch with the seeded generator (deterministic).
/// Exactly two classes; the smaller label is the negative class.
#[derive(Clone, Debug, PartialEq)]
pub struct LinearSvmPegasos {
    classes: [usize; 2],
    standardizer: FeatureStandardizer,
    weights: Vec<f64>,
    bias: f64,
}
impl LinearSvmPegasos {
    /// Fit with regularisation `lambda > 0` for `epochs` passes.
    pub fn fit(x: &[Vec<f64>], y: &[usize], lambda: f64, epochs: usize, seed: u64) -> Option<Self> {
        if !pos(lambda) || epochs == 0 || epochs > MAX_MLP23_EPOCHS {
            return None;
        }
        let (n, d) = ml23_check_matrix(x, MAX_ML23_ROWS)?;
        let classes = ml23_classes(y, n, true)?;
        if classes.len() != 2 {
            return None;
        }
        let work = (epochs as u64)
            .checked_mul(n as u64)?
            .checked_mul(d as u64)?;
        if work > MAX_ML23_WORK {
            return None;
        }
        let standardizer = FeatureStandardizer::fit(x)?;
        let xs = standardizer.transform(x)?;
        let signs: Vec<f64> = y
            .iter()
            .map(|&l| if l == classes[1] { 1.0 } else { -1.0 })
            .collect();
        let mut w = vec![0.0; d];
        let mut bias = 0.0f64;
        let mut rng = SplitMix64::new(seed);
        let mut order: Vec<usize> = (0..n).collect();
        let mut t: u64 = 0;
        for _epoch in 0..epochs {
            for i in (1..n).rev() {
                // Fisher-Yates shuffle
                let j = (rng.next_u64() % (i as u64 + 1)) as usize;
                order.swap(i, j);
            }
            for &idx in &order {
                t += 1;
                let eta = 1.0 / (lambda * t as f64);
                let row = &xs[idx];
                let score: f64 = w.iter().zip(row).map(|(a, b)| a * b).sum::<f64>() + bias;
                if !fin(score) {
                    return None;
                }
                let shrink = 1.0 - eta * lambda;
                for v in &mut w {
                    *v *= shrink;
                }
                if signs[idx] * score < 1.0 {
                    for j in 0..d {
                        w[j] += eta * signs[idx] * row[j];
                    }
                    bias += eta * signs[idx];
                }
                if w.iter().any(|v| !fin(*v)) || !fin(bias) {
                    return None;
                }
            }
        }
        Some(Self {
            classes: [classes[0], classes[1]],
            standardizer,
            weights: w,
            bias,
        })
    }
    /// The two training labels, `[negative, positive]`.
    pub fn classes(&self) -> [usize; 2] {
        self.classes
    }
    /// Signed decision value `w . standardise(row) + bias`; positive means
    /// the larger label, magnitude scales with the margin.
    pub fn decision_function(&self, row: &[f64]) -> Option<f64> {
        let xs = self.standardizer.transform_row(row)?;
        ok(self
            .weights
            .iter()
            .zip(&xs)
            .map(|(a, b)| a * b)
            .sum::<f64>()
            + self.bias)
    }
    /// Predicted label for `row` (sign of the decision function).
    pub fn predict(&self, row: &[f64]) -> Option<usize> {
        let s = self.decision_function(row)?;
        Some(if s >= 0.0 {
            self.classes[1]
        } else {
            self.classes[0]
        })
    }
    /// Geometric margin `1 / ||w||` in standardised space (`None` if `w = 0`).
    pub fn margin(&self) -> Option<f64> {
        let norm = self.weights.iter().map(|v| v * v).sum::<f64>().sqrt();
        if pos(norm) {
            ok(1.0 / norm)
        } else {
            None
        }
    }
}

// ---------- Shape-preserving & scattered interpolation ----------
/// Validate 1-D nodes: at least `min`, matching lengths, finite, strictly
/// increasing `xs` (duplicates refused).
fn interp23_check_nodes(xs: &[f64], ys: &[f64], min: usize) -> Option<()> {
    if xs.len() != ys.len() || xs.len() < min || xs.len() > MAX_INTERP23_POINTS {
        return None;
    }
    if xs.iter().chain(ys).any(|v| !fin(*v)) {
        return None;
    }
    if xs.windows(2).any(|w| !(w[1] > w[0])) {
        return None;
    }
    Some(())
}
/// Validate scattered points + values (rectangular, finite, capped).
fn interp23_check_scattered(
    points: &[Vec<f64>],
    values: &[f64],
    max_points: usize,
) -> Option<(usize, usize)> {
    let (n, d) = ml23_check_matrix(points, max_points)?;
    if values.len() != n || values.iter().any(|v| !fin(*v)) {
        return None;
    }
    Some((n, d))
}
/// Cubic Hermite spline core for PCHIP. Evaluation outside
/// the node range is refused (`None`), never extrapolated
/// or clamped. Nodes are original and slopes are
/// `ScaledFloat` (proof21): power-of-two node scaling
/// flushed the middle node of [0, 1e-300, 1e300] onto 0,
/// and a slope like 1/5e-324 is itself past f64 range
/// although h*slope in the interpolant is ordinary.
#[derive(Clone, Debug, PartialEq)]
struct Hermite23 {
    xs: Vec<f64>,
    ys: Vec<f64>,
    slopes: Vec<ScaledFloat>,
}

impl Hermite23 {
    fn segment(&self, x: f64) -> Option<usize> {
        if !fin(x) || x < self.xs[0] || x > self.xs[self.xs.len() - 1] {
            return None;
        }
        match self
            .xs
            .binary_search_by(|v| v.partial_cmp(&x).unwrap_or(std::cmp::Ordering::Equal))
        {
            Ok(i) => Some(i.min(self.xs.len() - 2)),
            Err(i) => Some(i - 1),
        }
    }

    /// `(t, h)` for segment `i` at `x`: `t` in [0, 1] as f64
    /// (a ratio, always representable), `h` scaled.
    fn t_h(&self, i: usize, x: f64) -> (f64, ScaledFloat) {
        let sf = ScaledFloat::from_f64;
        let h = sf(self.xs[i + 1]).sub(sf(self.xs[i]));
        let t = sf(x).sub(sf(self.xs[i])).div(h).to_f64().unwrap_or(0.0);
        (t, h)
    }

    fn eval(&self, x: f64) -> Option<f64> {
        let i = self.segment(x)?;
        let (t, h) = self.t_h(i, x);
        let (t2, t3) = (t * t, t * t * t);
        let sf = ScaledFloat::from_f64;
        sf(2.0 * t3 - 3.0 * t2 + 1.0)
            .mul_f64(self.ys[i])
            .add(h.mul(self.slopes[i]).mul_f64(t3 - 2.0 * t2 + t))
            .add(sf(-2.0 * t3 + 3.0 * t2).mul_f64(self.ys[i + 1]))
            .add(h.mul(self.slopes[i + 1]).mul_f64(t3 - t2))
            .to_f64()
    }

    fn derivative(&self, x: f64) -> Option<f64> {
        let i = self.segment(x)?;
        let (t, h) = self.t_h(i, x);
        let sf = ScaledFloat::from_f64;
        sf(6.0 * t * t - 6.0 * t)
            .mul_f64(self.ys[i])
            .div(h)
            .add(self.slopes[i].mul_f64(3.0 * t * t - 4.0 * t + 1.0))
            .add(sf(-6.0 * t * t + 6.0 * t).mul_f64(self.ys[i + 1]).div(h))
            .add(self.slopes[i + 1].mul_f64(3.0 * t * t - 2.0 * t))
            .to_f64()
    }

    /// Antiderivative from `xs[0]` to `x` (exact for the cubic pieces).
    fn integral_to(&self, x: f64) -> Option<f64> {
        let seg = self.segment(x)?;
        let sf = ScaledFloat::from_f64;
        let mut total = ScaledFloat::zero();
        for i in 0..=seg {
            let (t, h) = if i == seg {
                self.t_h(i, x)
            } else {
                (1.0, sf(self.xs[i + 1]).sub(sf(self.xs[i])))
            };
            let (t2, t3, t4) = (t * t, t * t * t, t * t * t * t);
            total = total.add(
                h.mul(
                    sf(0.5 * t4 - t3 + t)
                        .mul_f64(self.ys[i])
                        .add(
                            h.mul(self.slopes[i])
                                .mul_f64(0.25 * t4 - (2.0 / 3.0) * t3 + 0.5 * t2),
                        )
                        .add(sf(-0.5 * t4 + t3).mul_f64(self.ys[i + 1]))
                        .add(h.mul(self.slopes[i + 1]).mul_f64(0.25 * t4 - t3 / 3.0)),
                ),
            );
            if !total.is_finite() {
                return None;
            }
        }
        total.to_f64()
    }
}

/// PCHIP: monotone piecewise cubic Hermite interpolation with
/// Fritsch-Carlson slopes. Monotone data give a monotone interpolant (no
/// overshoot). Evaluation outside the node range is refused.
#[derive(Clone, Debug, PartialEq)]
pub struct Pchip(Hermite23);
impl Pchip {
    /// Build from strictly increasing nodes `xs` and values `ys` (>= 2).
    pub fn new(xs: &[f64], ys: &[f64]) -> Option<Self> {
        interp23_check_nodes(xs, ys, 2)?;
        let n = xs.len();
        let sf = ScaledFloat::from_f64;
        let h: Vec<ScaledFloat> = (0..n - 1).map(|i| sf(xs[i + 1]).sub(sf(xs[i]))).collect();
        let delta: Vec<ScaledFloat> = (0..n - 1)
            .map(|i| sf(ys[i + 1]).sub(sf(ys[i])).div(h[i]))
            .collect();
        if delta.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let mut slopes = vec![ScaledFloat::zero(); n];
        if n == 2 {
            slopes[0] = delta[0];
            slopes[1] = delta[0];
        } else {
            for i in 1..n - 1 {
                // weighted harmonic mean; 0 at local extrema
                if delta[i - 1].is_zero()
                    || delta[i].is_zero()
                    || delta[i - 1].is_negative() != delta[i].is_negative()
                {
                    slopes[i] = ScaledFloat::zero();
                } else {
                    let w1 = h[i].mul_f64(2.0).add(h[i - 1]);
                    let w2 = h[i].add(h[i - 1].mul_f64(2.0));
                    slopes[i] = w1.add(w2).div(w1.div(delta[i - 1]).add(w2.div(delta[i])));
                }
            }
            slopes[0] = Self::endpoint_slope(h[0], h[1], delta[0], delta[1]);
            slopes[n - 1] = Self::endpoint_slope(h[n - 2], h[n - 3], delta[n - 2], delta[n - 3]);
        }
        if slopes.iter().any(|v| !v.is_finite()) {
            return None;
        }
        Some(Self(Hermite23 {
            xs: xs.to_vec(),
            ys: ys.to_vec(),
            slopes,
        }))
    }

    /// One-sided endpoint slope with the Fritsch-Carlson limiter.
    fn endpoint_slope(
        h0: ScaledFloat,
        h1: ScaledFloat,
        d0: ScaledFloat,
        d1: ScaledFloat,
    ) -> ScaledFloat {
        let mut m = h0
            .mul_f64(2.0)
            .add(h1)
            .mul(d0)
            .sub(h0.mul(d1))
            .div(h0.add(h1));
        if m.is_zero() || m.is_negative() != d0.is_negative() {
            m = ScaledFloat::zero();
        } else if !d1.is_zero()
            && d0.is_negative() != d1.is_negative()
            && m.abs().cmp_abs(d0.abs().mul_f64(3.0)) == std::cmp::Ordering::Greater
        {
            m = d0.mul_f64(3.0);
        }
        m
    }

    /// Interpolated value at `x`; `None` outside `[xs[0], xs[last]]`.
    pub fn eval(&self, x: f64) -> Option<f64> {
        self.0.eval(x)
    }

    /// Derivative at `x`; `None` outside the node range.
    pub fn derivative(&self, x: f64) -> Option<f64> {
        self.0.derivative(x)
    }

    /// Definite integral from `a` to `b`, both within the node range
    /// (`a > b` gives the negated integral, as usual).
    pub fn integral(&self, a: f64, b: f64) -> Option<f64> {
        // Scaled difference: each antiderivative may overflow
        // f64 although their difference is ordinary.
        let sf = ScaledFloat::from_f64;
        sf(self.0.integral_to(b)?)
            .sub(sf(self.0.integral_to(a)?))
            .to_f64()
    }
}

/// Inverse-distance weighting (Shepard): `sum(v_i / d_i^power) /
/// sum(1 / d_i^power)`. Exact at data points (coinciding query returns that
/// point's value; first such point wins). Requires `power > 0`.
pub fn idw_interpolate(
    points: &[Vec<f64>],
    values: &[f64],
    query: &[f64],
    power: f64,
) -> Option<f64> {
    if !pos(power) {
        return None;
    }
    let (n, d) = interp23_check_scattered(points, values, MAX_INTERP23_POINTS)?;
    ml23_check_row(query, d)?;
    // Scale weights by the nearest distance: raw d^-power
    // overflows for a very close point and underflows to
    // all-zero for very far ones, though the weighted
    // average is representable either way.
    let mut dists = Vec::with_capacity(n);
    let mut d_min = f64::INFINITY;
    for i in 0..n {
        let dist = ml23_distance(&points[i], query)?;
        if dist == 0.0 {
            return ok(values[i]);
        }
        d_min = d_min.min(dist);
        dists.push(dist);
    }
    // Scale values by their magnitude too: w * 1e308 summed
    // over two points overflows although the average is
    // 1e308 (and cancelling extremes gave inf - inf).
    let scale = values.iter().fold(0.0_f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return Some(0.0);
    }
    let (mut num, mut den) = (0.0, 0.0);
    for i in 0..n {
        // Log form when the ratio underflows: d_min/d = 0
        // zeroed a far point whose weight is ~1 at tiny
        // power (exp(power * ln(d_min/d)) ~ 1).
        let ratio = d_min / dists[i];
        let w = if ratio < 1e-8 {
            (power * (d_min.ln() - dists[i].ln())).exp()
        } else {
            ratio.powf(power)
        };
        if !fin(w) {
            return None;
        }
        num += w * (values[i] / scale);
        den += w;
    }
    if pos(den) {
        ok(num / den * scale)
    } else {
        None
    }
}
/// Radial basis kernel for [`RbfInterpolator`], in `r = distance` and shape parameter `epsilon`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RbfKernel23 {
    Gaussian,            // `exp(-(epsilon r)^2)`.
    Multiquadric,        // `sqrt(1 + (epsilon r)^2)`.
    InverseMultiquadric, // `1 / sqrt(1 + (epsilon r)^2)`.
    ThinPlateSpline,     // `r^2 ln r` (0 at `r = 0`) with an added affine term; `epsilon` ignored.
}
impl RbfKernel23 {
    fn apply(self, r: f64, epsilon: f64) -> Option<f64> {
        ok(match self {
            RbfKernel23::Gaussian => (-(epsilon * r).powi(2)).exp(),
            RbfKernel23::Multiquadric => (1.0 + (epsilon * r).powi(2)).sqrt(),
            RbfKernel23::InverseMultiquadric => 1.0 / (1.0 + (epsilon * r).powi(2)).sqrt(),
            RbfKernel23::ThinPlateSpline => {
                if r == 0.0 {
                    0.0
                } else {
                    r * r * r.ln()
                }
            }
        })
    }
}
/// RBF interpolation of scattered data: weights are solved so the
/// interpolant matches every data value. Duplicate points make the system
/// singular and the build is refused. Thin-plate spline adds an affine term
/// `a0 + a . x` with the usual side conditions; other kernels require `epsilon > 0`.
#[derive(Clone, Debug, PartialEq)]
pub struct RbfInterpolator {
    points: Vec<Vec<f64>>,
    weights: Vec<f64>,
    affine: Vec<f64>, // empty, or [a0, a_1..a_d] for thin-plate spline
    kernel: RbfKernel23,
    epsilon: f64,
}
impl RbfInterpolator {
    /// Build and solve for the interpolation weights.
    pub fn new(
        points: &[Vec<f64>],
        values: &[f64],
        kernel: RbfKernel23,
        epsilon: f64,
    ) -> Option<Self> {
        let tps = kernel == RbfKernel23::ThinPlateSpline;
        if tps {
            if !nonneg(epsilon) {
                return None;
            }
        } else if !pos(epsilon) {
            return None;
        }
        let (n, d) = interp23_check_scattered(points, values, MAX_RBF23_POINTS)?;
        let size = n + if tps { d + 1 } else { 0 };
        let mut a = vec![vec![0.0; size]; size];
        for i in 0..n {
            for j in 0..n {
                a[i][j] = kernel.apply(ml23_distance(&points[i], &points[j])?, epsilon)?;
            }
            if tps {
                a[i][n] = 1.0;
                a[n][i] = 1.0;
                for j in 0..d {
                    a[i][n + 1 + j] = points[i][j];
                    a[n + 1 + j][i] = points[i][j];
                }
            }
        }
        let mut b: Vec<f64> = values.to_vec();
        b.resize(size, 0.0);
        let sol = solve_linear(a, b)?;
        if sol.iter().any(|v| !fin(*v)) {
            return None;
        }
        let (weights, affine) = sol.split_at(n);
        Some(Self {
            points: points.to_vec(),
            weights: weights.to_vec(),
            affine: affine.to_vec(),
            kernel,
            epsilon,
        })
    }
    /// Interpolated value at `query`.
    pub fn eval(&self, query: &[f64]) -> Option<f64> {
        ml23_check_row(query, self.points[0].len())?;
        let mut s = 0.0;
        for (p, w) in self.points.iter().zip(&self.weights) {
            s += w * self.kernel.apply(ml23_distance(p, query)?, self.epsilon)?;
        }
        if !self.affine.is_empty() {
            s += self.affine[0];
            for j in 0..query.len() {
                s += self.affine[j + 1] * query[j];
            }
        }
        ok(s)
    }
}
/// Variogram model shape for ordinary kriging / [`variogram_value`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VariogramModel23 {
    Spherical,   // Spherical: reaches the sill at `range`.
    Exponential, // Exponential: correlation `exp(-3h/range)` (practical range ~`range`).
    Gaussian,    // Gaussian: correlation `exp(-3 (h/range)^2)`, very smooth near 0.
}
/// Semivariogram `gamma(h)`: `gamma(0) = 0`; for `h > 0`,
/// `nugget + sill * (1 - rho(h))` where `sill` is the *partial* sill and
/// `rho` the model correlation at `range > 0`. Requires `h >= 0`,
/// `nugget >= 0`, `sill > 0`, all finite.
pub fn variogram_value(
    model: VariogramModel23,
    h: f64,
    nugget: f64,
    sill: f64,
    range: f64,
) -> Option<f64> {
    if !nonneg(h) || !nonneg(nugget) || !pos(sill) || !pos(range) {
        return None;
    }
    if h == 0.0 {
        return Some(0.0);
    }
    // 1 - rho formed without cancellation: rho rounded to
    // exactly 1 at tiny h/range, zeroing the semivariance
    // however large the sill. At tiny t the product
    // sill * (1 - rho) is formed in scaled arithmetic from
    // h and range separately: t itself underflows to 0 for
    // h = 1e-300, range = 1e308 although sill * 3h/range
    // is representable.
    let t = h / range;
    if t < 1e-8 {
        let hs = ScaledFloat::from_f64(h);
        let rs = ScaledFloat::from_f64(range);
        let sill_sf = ScaledFloat::from_f64(sill);
        let term = match model {
            VariogramModel23::Spherical => sill_sf.mul(hs).div(rs).mul_f64(1.5),
            VariogramModel23::Exponential => sill_sf.mul(hs).div(rs).mul_f64(3.0 * (1.0 - 1.5 * t)),
            VariogramModel23::Gaussian => sill_sf.mul(hs).mul(hs).div(rs).div(rs).mul_f64(3.0),
        };
        return ScaledFloat::from_f64(nugget)
            .add(term)
            .to_f64()
            .and_then(ok);
    }
    let one_minus_rho = match model {
        VariogramModel23::Spherical => {
            if t >= 1.0 {
                1.0
            } else {
                t * (1.5 - 0.5 * t * t)
            }
        }
        VariogramModel23::Exponential => -(-3.0 * t).exp_m1(),
        VariogramModel23::Gaussian => {
            if t < 1e-100 {
                // 3t^2 itself underflows; sill * 3t^2 is
                // still representable in scaled arithmetic.
                return ScaledFloat::from_f64(nugget)
                    .add(
                        ScaledFloat::from_f64(sill)
                            .mul_f64(3.0)
                            .mul(ScaledFloat::from_f64(t))
                            .mul(ScaledFloat::from_f64(t)),
                    )
                    .to_f64();
            }
            -(-3.0 * t * t).exp_m1()
        }
    };
    ok(nugget + sill * one_minus_rho)
}
/// Covariance implied by a variogram: `C(0) = nugget + sill`,
/// `C(h) = sill * rho(h)` for `h > 0` (the nugget cancels).
fn interp23_covariance(
    model: VariogramModel23,
    h: f64,
    nugget: f64,
    sill: f64,
    range: f64,
) -> Option<f64> {
    if h == 0.0 {
        return ok(nugget + sill);
    }
    // Direct sill * rho: (nugget + sill) - gamma cancelled
    // to 0 when the nugget dwarfed the sill.
    let t = h / range;
    let rho = match model {
        VariogramModel23::Spherical => {
            if t >= 1.0 {
                0.0
            } else {
                (1.0 - t) * (1.0 - t) * (1.0 + 0.5 * t)
            }
        }
        VariogramModel23::Exponential => (-3.0 * t).exp(),
        VariogramModel23::Gaussian => (-3.0 * t * t).exp(),
    };
    ok(sill * rho)
}
/// Ordinary kriging with a known variogram (unknown constant mean). With
/// `nugget == 0` it interpolates the data exactly and the kriging variance
/// at data points is (numerically) zero.
#[derive(Clone, Debug, PartialEq)]
pub struct OrdinaryKriging {
    points: Vec<Vec<f64>>,
    values: Vec<f64>,
    model: VariogramModel23,
    nugget: f64,
    sill: f64,
    range: f64,
}
impl OrdinaryKriging {
    /// Build from scattered `points`/`values` and variogram parameters
    /// (`nugget >= 0`, partial `sill > 0`, `range > 0`). Duplicate points
    /// are refused (singular system at zero nugget, ambiguous regardless).
    pub fn new(
        points: &[Vec<f64>],
        values: &[f64],
        model: VariogramModel23,
        nugget: f64,
        sill: f64,
        range: f64,
    ) -> Option<Self> {
        if !nonneg(nugget) || !pos(sill) || !pos(range) {
            return None;
        }
        let (n, _) = interp23_check_scattered(points, values, MAX_KRIGING23_POINTS)?;
        for i in 0..n {
            for j in (i + 1)..n {
                if ml23_distance(&points[i], &points[j])? == 0.0 {
                    return None;
                }
            }
        }
        Some(Self {
            points: points.to_vec(),
            values: values.to_vec(),
            model,
            nugget,
            sill,
            range,
        })
    }
    /// Prediction and kriging variance at `query`, from the augmented system
    /// `[[C, 1], [1^T, 0]] [w, mu] = [c, 1]`; variance `C(0) - w.c - mu`
    /// (tiny negative round-off clamped to zero).
    pub fn predict(&self, query: &[f64]) -> Option<(f64, f64)> {
        ml23_check_row(query, self.points[0].len())?;
        let n = self.points.len();
        let cov = |h: f64| interp23_covariance(self.model, h, self.nugget, self.sill, self.range);
        let mut a = vec![vec![0.0; n + 1]; n + 1];
        let mut c = vec![0.0; n];
        for i in 0..n {
            for j in 0..n {
                a[i][j] = cov(ml23_distance(&self.points[i], &self.points[j])?)?;
            }
            a[i][n] = 1.0;
            a[n][i] = 1.0;
            c[i] = cov(ml23_distance(&self.points[i], query)?)?;
        }
        let mut b = c.clone();
        b.push(1.0);
        let sol = solve_linear(a, b)?;
        if sol.iter().any(|v| !fin(*v)) {
            return None;
        }
        let (w, mu) = sol.split_at(n);
        let pred: f64 = w.iter().zip(&self.values).map(|(wi, v)| wi * v).sum();
        let wc: f64 = w.iter().zip(&c).map(|(wi, ci)| wi * ci).sum();
        let mut var = cov(0.0)? - wc - mu[0];
        if var < 0.0 && var > -1e-9 {
            var = 0.0;
        }
        if !fin(pred) || !nonneg(var) {
            return None;
        }
        Some((pred, var))
    }
}
#[cfg(test)]
mod tests_part_c {
    use super::*;
    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }
    fn blobs() -> (Vec<Vec<f64>>, Vec<usize>) {
        (
            vec![
                vec![0.0, 0.0],
                vec![0.1, -0.1],
                vec![-0.1, 0.1],
                vec![0.2, 0.0],
                vec![5.0, 5.0],
                vec![5.1, 4.9],
                vec![4.9, 5.1],
                vec![5.0, 5.2],
            ],
            vec![7, 7, 7, 7, 3, 3, 3, 3],
        )
    }
    #[test]
    fn standardizer_centres_and_scales() {
        let s = FeatureStandardizer::fit(&vec![vec![1.0, 2.0], vec![3.0, 2.0]]).unwrap();
        assert_eq!(s.n_features(), 2);
        assert_eq!(s.transform_row(&[3.0, 2.0]).unwrap(), vec![1.0, 0.0]);
        assert!(s.transform_row(&[1.0]).is_none());
        assert!(FeatureStandardizer::fit(&vec![vec![f64::NAN]]).is_none());
    }
    #[test]
    fn gaussian_nb_separable_and_log_proba_sums() {
        let (x, y) = blobs();
        let m = GaussianNaiveBayes::fit(&x, &y, 1e-9).unwrap();
        assert_eq!(m.classes(), &[3, 7]);
        assert_eq!(m.predict(&[0.0, 0.1]).unwrap(), 7);
        assert_eq!(m.predict(&[5.2, 5.0]).unwrap(), 3);
        let lp = m.predict_log_proba(&[0.0, 0.0]).unwrap();
        assert!(approx(lp.iter().map(|v| v.exp()).sum(), 1.0, 1e-12));
        assert!(m.predict_proba(&[0.0, 0.0]).unwrap()[1] > 0.99);
    }
    #[test]
    fn dbscan_two_blobs_and_noise() {
        let pts = vec![
            vec![0.0, 0.0],
            vec![0.1, 0.0],
            vec![0.0, 0.1],
            vec![0.1, 0.1],
            vec![5.0, 5.0],
            vec![5.1, 5.0],
            vec![5.0, 5.1],
            vec![5.1, 5.1],
            vec![2.5, 0.0],
        ];
        let r = dbscan(&pts, 0.3, 3).unwrap();
        assert_eq!(r.n_clusters, 2);
        assert_eq!(r.labels[8], None);
        assert!(r.labels[..4].iter().all(|l| *l == Some(0)));
        assert!(r.labels[4..8].iter().all(|l| *l == Some(1)));
        assert!(r.core[0] && !r.core[8]);
        assert!(dbscan(&pts, 0.0, 3).is_none());
        assert!(dbscan(&pts, 0.3, 0).is_none());
    }
    #[test]
    fn hierarchical_merge_order_hand_case() {
        // 1-D points 0, 1, 4, 6: single linkage merges (0,1)@1, (2,3)@2, then @3.
        let pts = vec![vec![0.0], vec![1.0], vec![4.0], vec![6.0]];
        let d = hierarchical_clustering(&pts, Linkage23::Single).unwrap();
        let m = d.merges();
        assert_eq!(m.len(), 3);
        assert_eq!((m[0].left, m[0].right), (0, 1));
        assert!(approx(m[0].height, 1.0, 1e-12));
        assert_eq!((m[1].left, m[1].right), (2, 3));
        assert!(approx(m[1].height, 2.0, 1e-12));
        assert!(approx(m[2].height, 3.0, 1e-12) && m[2].size == 4);
        assert_eq!(d.cut(2).unwrap(), vec![0, 0, 1, 1]);
        assert_eq!(d.cut(1).unwrap(), vec![0, 0, 0, 0]);
        assert_eq!(d.cut(4).unwrap(), vec![0, 1, 2, 3]);
        assert!(d.cut(0).is_none() && d.cut(5).is_none());
        for linkage in [Linkage23::Complete, Linkage23::Average, Linkage23::Ward] {
            let dd = hierarchical_clustering(&pts, linkage).unwrap();
            assert_eq!(dd.cut(2).unwrap(), vec![0, 0, 1, 1], "{linkage:?}");
            assert!(dd
                .merges()
                .windows(2)
                .all(|w| w[1].height >= w[0].height - 1e-12));
        }
    }
    #[test]
    fn lda_and_qda_separable() {
        let (x, y) = blobs();
        let lda = LinearDiscriminant::fit(&x, &y, 1e-6).unwrap();
        assert_eq!(lda.predict(&[0.0, 0.0]).unwrap(), 7);
        assert_eq!(lda.predict(&[5.0, 5.0]).unwrap(), 3);
        let dir = lda.fisher_direction().unwrap();
        assert!(approx(
            dir.iter().map(|v| v * v).sum::<f64>().sqrt(),
            1.0,
            1e-12
        ));
        assert!(dir[0] < 0.0 && dir[1] < 0.0); // class 3 mean exceeds class 7, w1-w0 < 0
        let lp = lda.predict_log_proba(&[2.5, 2.5]).unwrap();
        assert!(approx(lp.iter().map(|v| v.exp()).sum(), 1.0, 1e-12));
        let qda = QuadraticDiscriminant::fit(&x, &y, 1e-6).unwrap();
        assert_eq!(qda.predict(&[0.1, -0.1]).unwrap(), 7);
        assert_eq!(qda.predict(&[4.9, 5.0]).unwrap(), 3);
        let lp = qda.predict_log_proba(&[0.0, 0.0]).unwrap();
        assert!(approx(lp.iter().map(|v| v.exp()).sum(), 1.0, 1e-12));
    }
    #[test]
    fn lda_qda_singular_without_regularisation() {
        // Collinear features: pooled/per-class covariance singular at reg = 0.
        let x = vec![
            vec![0.0, 0.0],
            vec![1.0, 1.0],
            vec![2.0, 2.0],
            vec![5.0, 5.0],
            vec![6.0, 6.0],
            vec![7.0, 7.0],
        ];
        let y = vec![0, 0, 0, 1, 1, 1];
        assert!(LinearDiscriminant::fit(&x, &y, 0.0).is_none());
        assert!(QuadraticDiscriminant::fit(&x, &y, 0.0).is_none());
        assert!(
            LinearDiscriminant::fit(&x, &y, 0.1)
                .unwrap()
                .predict(&[6.0, 6.0])
                == Some(1)
        );
        assert!(
            QuadraticDiscriminant::fit(&x, &y, 0.1)
                .unwrap()
                .predict(&[1.0, 1.0])
                == Some(0)
        );
    }
    #[test]
    fn mlp_classifier_learns_xor() {
        let x = vec![
            vec![-1.0, -1.0],
            vec![-1.0, 1.0],
            vec![1.0, -1.0],
            vec![1.0, 1.0],
        ];
        let y = vec![0, 1, 1, 0];
        let m = MlpClassifier::fit(&x, &y, 8, Activation23::Tanh, 0.5, 1500, 42).unwrap();
        let correct = x
            .iter()
            .zip(&y)
            .filter(|(r, l)| m.predict(r) == Some(**l))
            .count();
        assert_eq!(
            correct,
            4,
            "loss history tail: {:?}",
            &m.loss_history()[1490..]
        );
        assert_eq!(m.loss_history().len(), 1500);
        assert!(m.loss_history()[1499] < m.loss_history()[0]);
        let p = m.predict_proba(&x[1]).unwrap();
        assert!(approx(p.iter().sum(), 1.0, 1e-12) && p[1] > 0.8);
        // Deterministic for a fixed seed.
        let m2 = MlpClassifier::fit(&x, &y, 8, Activation23::Tanh, 0.5, 1500, 42).unwrap();
        assert_eq!(m.loss_history(), m2.loss_history());
    }
    #[test]
    fn svm_pegasos_separable() {
        let (x, y) = blobs();
        let m = LinearSvmPegasos::fit(&x, &y, 0.01, 200, 11).unwrap();
        assert_eq!(m.classes(), [3, 7]);
        assert!(x.iter().zip(&y).all(|(r, l)| m.predict(r) == Some(*l)));
        assert!(m.decision_function(&[5.0, 5.0]).unwrap() < 0.0); // label 3 is negative
        assert!(m.decision_function(&[0.0, 0.0]).unwrap() > 0.0);
        assert!(m.margin().unwrap() > 0.0);
        assert!(LinearSvmPegasos::fit(&x, &y, 0.0, 10, 1).is_none());
        let y3 = vec![0, 0, 0, 0, 1, 1, 2, 2];
        assert!(LinearSvmPegasos::fit(&x, &y3, 0.01, 10, 1).is_none());
    }
    #[test]
    fn pchip_nodes_monotone_and_integral() {
        let xs = [0.0, 1.0, 2.0, 3.0, 4.0];
        let ys = [0.0, 1.0, 1.5, 1.75, 1.875];
        let p = Pchip::new(&xs, &ys).unwrap();
        for i in 0..5 {
            assert!(approx(p.eval(xs[i]).unwrap(), ys[i], 1e-12));
        }
        let mut prev = f64::NEG_INFINITY;
        for i in 0..=80 {
            let v = p.eval(i as f64 * 0.05).unwrap();
            assert!(
                v >= prev - 1e-12 && v <= 1.875 + 1e-12,
                "not monotone at {i}"
            );
            prev = v;
        }
        // Integral of the linear interpolant of y = 2x + 1 over [0, 3] is 12.
        let lin = Pchip::new(&[0.0, 1.0, 3.0], &[1.0, 3.0, 7.0]).unwrap();
        assert!(approx(lin.integral(0.0, 3.0).unwrap(), 12.0, 1e-12));
        assert!(approx(lin.derivative(1.5).unwrap(), 2.0, 1e-12));
        assert!(p.eval(-0.1).is_none() && p.eval(4.1).is_none());
        assert!(Pchip::new(&[0.0, 0.0], &[1.0, 2.0]).is_none()); // duplicate x
        assert!(Pchip::new(&[1.0, 0.0], &[1.0, 2.0]).is_none()); // unsorted
    }
    #[test]
    fn idw_exact_at_node_and_midpoint_symmetry() {
        let pts = vec![vec![0.0, 0.0], vec![2.0, 0.0]];
        let vals = [10.0, 20.0];
        assert_eq!(
            idw_interpolate(&pts, &vals, &[0.0, 0.0], 2.0).unwrap(),
            10.0
        );
        assert!(approx(
            idw_interpolate(&pts, &vals, &[1.0, 0.0], 2.0).unwrap(),
            15.0,
            1e-12
        ));
        // Closer to the first point pulls the value toward 10.
        let v = idw_interpolate(&pts, &vals, &[0.5, 0.0], 2.0).unwrap();
        assert!(v > 10.0 && v < 15.0);
        assert!(idw_interpolate(&pts, &vals, &[1.0, 0.0], 0.0).is_none());
        assert!(idw_interpolate(&pts, &vals, &[1.0], 2.0).is_none());
    }
    #[test]
    fn rbf_interpolates_nodes_all_kernels() {
        let pts = vec![
            vec![0.0, 0.0],
            vec![1.0, 0.0],
            vec![0.0, 1.0],
            vec![1.0, 1.0],
            vec![0.5, 0.5],
        ];
        let vals = [1.0, 2.0, 3.0, 5.0, 2.5];
        for kernel in [
            RbfKernel23::Gaussian,
            RbfKernel23::Multiquadric,
            RbfKernel23::InverseMultiquadric,
            RbfKernel23::ThinPlateSpline,
        ] {
            let r = RbfInterpolator::new(&pts, &vals, kernel, 1.0).unwrap();
            for (p, v) in pts.iter().zip(&vals) {
                assert!(approx(r.eval(p).unwrap(), *v, 1e-6), "{kernel:?} at {p:?}");
            }
        }
        // Duplicate points: singular system refused.
        let dup = vec![vec![0.0], vec![0.0]];
        assert!(RbfInterpolator::new(&dup, &[1.0, 2.0], RbfKernel23::Gaussian, 1.0).is_none());
        assert!(RbfInterpolator::new(&pts, &vals, RbfKernel23::Gaussian, 0.0).is_none());
    }
    #[test]
    fn kriging_exact_at_data_zero_nugget() {
        let pts = vec![
            vec![0.0, 0.0],
            vec![1.0, 0.0],
            vec![0.0, 1.0],
            vec![1.0, 1.0],
        ];
        let vals = [1.0, 2.0, 3.0, 4.0];
        for model in [
            VariogramModel23::Spherical,
            VariogramModel23::Exponential,
            VariogramModel23::Gaussian,
        ] {
            let k = OrdinaryKriging::new(&pts, &vals, model, 0.0, 1.0, 2.0).unwrap();
            for (p, v) in pts.iter().zip(&vals) {
                let (pred, var) = k.predict(p).unwrap();
                assert!(approx(pred, *v, 1e-6), "{model:?} pred {pred} vs {v}");
                assert!(var.abs() < 1e-6, "{model:?} var {var}");
            }
            let (pred, var) = k.predict(&[0.5, 0.5]).unwrap();
            assert!(approx(pred, 2.5, 1e-6) && var > 0.0);
        }
        assert!(
            OrdinaryKriging::new(&pts, &vals, VariogramModel23::Spherical, -0.1, 1.0, 2.0)
                .is_none()
        );
        let dup = vec![vec![0.0], vec![0.0]];
        assert!(OrdinaryKriging::new(
            &dup,
            &[1.0, 2.0],
            VariogramModel23::Spherical,
            0.0,
            1.0,
            1.0
        )
        .is_none());
    }
}

#[cfg(test)]
mod tests_leap23_extra {
    use super::*;

    fn approx(got: f64, want: f64, tol: f64) {
        assert!((got - want).abs() <= tol, "got {got}, want {want}");
    }

    #[test]
    fn sections_mohr_and_columns() {
        let r = section_rectangle(0.1, 0.2).unwrap();
        approx(r.area, 0.02, 1e-15);
        approx(r.i_x, 6.666_667e-5, 1e-11);
        approx(section_circle(0.1).unwrap().area, 0.007_853_98, 1e-8);
        let m = mohr_circle(100.0, 0.0, 0.0).unwrap();
        approx(m.sigma1, 100.0, 1e-12);
        approx(m.tau_max_absolute, 50.0, 1e-12);
        approx(von_mises_plane(0.0, 0.0, 50.0).unwrap(), 86.602_54, 1e-5);
        let (sx, sy, _) =
            plane_stress_transform(100.0, 0.0, 0.0, std::f64::consts::FRAC_PI_4).unwrap();
        approx(sx, 50.0, 1e-10);
        approx(sy, 50.0, 1e-10);
        approx(
            euler_buckling_load(200.0e9, 1.0e-6, 2.0, 1.0).unwrap(),
            493_480.22,
            1.0,
        );
        approx(
            column_critical_stress(250.0e6, 200.0e9, 200.0).unwrap(),
            49.348e6,
            1.0e3,
        );
        approx(slenderness_ratio(1.0, 2.0, 0.02).unwrap(), 100.0, 1e-12);
    }

    #[test]
    fn fluid_pipe_channel_weir_pump() {
        approx(
            pipe_friction_factor_colebrook(1.0e5, 5.0e-5, 0.05).unwrap(),
            0.022_175,
            2e-6,
        );
        approx(
            pipe_head_loss_darcy(0.02, 100.0, 0.1, 2.0).unwrap(),
            4.078_86,
            1e-4,
        );
        approx(pipe_minor_head_loss(5.0, 2.0).unwrap(), 1.019_72, 1e-4);
        let f = open_channel_rectangular_flow(2.0, 1.0, 0.013, 0.001).unwrap();
        approx(f.velocity, 1.532_39, 1e-4);
        approx(
            open_channel_rectangular_normal_depth(2.0, f.flow_rate, 0.013, 0.001).unwrap(),
            1.0,
            1e-9,
        );
        approx(
            weir_rectangular_flow(0.62, 3.0, 0.5).unwrap(),
            1.941_57,
            1e-4,
        );
        approx(orifice_flow(0.62, 0.01, 2.0).unwrap(), 0.038_831, 1e-5);
        let op = pump_operating_point(50.0, 0.02, 10.0, 0.03).unwrap();
        approx(op.flow, 28.284_27, 1e-4);
        approx(op.head, 34.0, 1e-9);
        assert_eq!(fluid_flow_regime(500.0), Some(FlowRegime::Laminar));
        assert!(pipe_friction_factor_colebrook(3_000.0, 0.0, 0.05).is_none());
    }

    #[test]
    fn heat_wall_cylinder_convection_radiation_fin_hx() {
        let layers = [
            WallLayer {
                conductivity: 1.0,
                thickness: 0.1,
            },
            WallLayer {
                conductivity: 0.5,
                thickness: 0.05,
            },
        ];
        approx(
            heat_composite_wall_heat_rate(&layers, 10.0, 50.0).unwrap(),
            2_500.0,
            1e-9,
        );
        approx(
            heat_cylindrical_shell(50.0, 2.0, 0.1, 0.2, 100.0).unwrap(),
            90_647.2,
            1.0,
        );
        approx(
            heat_dittus_boelter_nusselt(1.0e5, 7.0, true).unwrap(),
            500.92,
            0.1,
        );
        approx(
            heat_radiation_exchange_gray_plates(1.0, 1.0, 1.0, 400.0, 300.0).unwrap(),
            992.32,
            0.1,
        );
        approx(
            heat_fin_efficiency(10.0, 200.0, 0.1, 0.001, 0.2).unwrap(),
            0.938_267,
            1e-5,
        );
        let hx = heat_exchanger_epsilon_ntu(1_000.0, 1_000.0, 2_000.0, 100.0, 20.0, true).unwrap();
        approx(hx.effectiveness, 0.564_733, 1e-5);
        approx(hx.t_hot_out, 54.821, 1e-3);
        approx(hx.t_cold_out, 42.589, 1e-3);
    }

    #[test]
    fn thermo_cycles_and_compressible_flow() {
        approx(
            thermo_ideal_gas_pressure_pa(1.0, 0.025, 300.0).unwrap(),
            99_773.6,
            1.0,
        );
        approx(
            thermo_isentropic_temp_from_pressure_ratio_k(300.0, 8.0, 1.4).unwrap(),
            543.434,
            1e-3,
        );
        approx(cycle_carnot_efficiency(600.0, 300.0).unwrap(), 0.5, 1e-15);
        approx(
            cycle_carnot_cop_refrigerator(600.0, 300.0).unwrap(),
            1.0,
            1e-15,
        );
        approx(cycle_otto_efficiency(8.0, 1.4).unwrap(), 0.564_725, 1e-5);
        let b = cycle_brayton_analysis(300.0, 8.0, 1_400.0, 1.0, 1.0, 1_005.0, 1.4).unwrap();
        approx(b.efficiency, 0.447_955, 1e-5);
        let r = cycle_rankine_from_enthalpies(3_200.0, 2_200.0, 200.0, 210.0).unwrap();
        approx(r.efficiency, 0.331_104, 1e-5);
        approx(
            thermo_compressor_exit_temp_k(300.0, 8.0, 1.4, 0.8).unwrap(),
            604.293,
            1e-3,
        );
        approx(
            gas_speed_of_sound_m_per_s(1.4, 287.0, 300.0).unwrap(),
            347.189,
            1e-3,
        );
        approx(
            gas_stagnation_temperature_k(300.0, 2.0, 1.4).unwrap(),
            540.0,
            1e-12,
        );
        approx(
            nozzle_critical_pressure_ratio(1.4).unwrap(),
            0.528_282,
            1e-5,
        );
        let s = gas_normal_shock(2.0, 1.4).unwrap();
        approx(s.pressure_ratio, 4.5, 1e-12);
        approx(s.temperature_ratio, 1.6875, 1e-12);
        approx(s.mach2, 0.577_350, 1e-5);
    }

    #[test]
    fn psychrometrics_known_state() {
        approx(
            psychro_saturation_vapour_pressure_pa(25.0).unwrap(),
            3_161.7,
            2.0,
        );
        let w = psychro_humidity_ratio(25.0, 0.5, 101_325.0).unwrap();
        approx(w, 0.009_857, 2e-5);
        approx(
            psychro_relative_humidity(25.0, w, 101_325.0).unwrap(),
            0.5,
            1e-9,
        );
        approx(psychro_dew_point_c(25.0, 0.5).unwrap(), 13.86, 0.05);
        let wb = psychro_wet_bulb_c(25.0, 0.5).unwrap();
        assert!((17.0..19.0).contains(&wb), "wet bulb {wb}");
        approx(
            psychro_enthalpy_kj_per_kg_da(25.0, 0.01).unwrap(),
            50.625,
            1e-9,
        );
    }

    #[test]
    fn electrical_power_transformer_line_fault() {
        let p = elec_three_phase_power(400.0, 10.0, 0.8).unwrap();
        approx(p.active_w, 5_542.56, 0.1);
        approx(p.reactive_var, 4_156.92, 0.1);
        approx(
            xfmr_voltage_regulation_percent(0.8, 0.01, 0.05).unwrap(),
            3.8,
            1e-12,
        );
        approx(
            xfmr_efficiency(1_000.0, 1.0, 0.8, 2.0, 8.0).unwrap(),
            0.987_654,
            1e-5,
        );
        let line = tline_abcd_short((1.0, 2.0)).unwrap();
        let (vs, is) = tline_sending_end(&line, (100.0, 0.0), (10.0, 0.0)).unwrap();
        approx(vs.0, 110.0, 1e-12);
        approx(vs.1, 20.0, 1e-12);
        approx(is.0, 10.0, 1e-12);
        let pi = tline_abcd_nominal_pi((0.0, 10.0), (0.0, 0.01)).unwrap();
        approx(pi.a.0, 0.95, 1e-12);
        approx(pi.c.1, 0.009_75, 1e-12);
        let fault = elec_three_phase_fault(11_000.0, (0.0, 2.0)).unwrap();
        approx(fault.fault_current_a, 3_175.43, 0.1);
        approx(fault.fault_mva, 60.5, 1e-9);
        assert!(elec_dc_power_flow(3, 0, &[(0, 1, 0.1)], &[0.0, -1.0, 0.0]).is_none());
    }

    #[test]
    fn rf_link_vswr_line_impedance_noise() {
        approx(
            rf_free_space_path_loss_db(1_000.0, 2.4e9).unwrap(),
            100.052,
            0.01,
        );
        approx(
            rf_friis_received_power_w(1.0, 10.0, 10.0, 1_000.0, 2.4e9).unwrap(),
            9.881e-9,
            1e-11,
        );
        approx(rf_vswr_from_gamma(1.0 / 3.0).unwrap(), 2.0, 1e-12);
        let matched = tline_input_impedance_ohm(50.0, (50.0, 0.0), 0.7).unwrap();
        approx(matched.0, 50.0, 1e-9);
        let qw =
            tline_input_impedance_ohm(50.0, (100.0, 0.0), std::f64::consts::FRAC_PI_2).unwrap();
        approx(qw.0, 25.0, 1e-6);
        approx(
            rf_noise_figure_cascade_db(&[(3.0, 10.0), (6.0, 10.0)]).unwrap(),
            3.604_74,
            1e-4,
        );
        approx(rf_wavelength_m(299_792_458.0).unwrap(), 1.0, 1e-12);
    }

    #[test]
    fn multinomial_nb_and_hostile_inputs() {
        let x = vec![
            vec![3.0, 0.0],
            vec![2.0, 1.0],
            vec![0.0, 3.0],
            vec![1.0, 2.0],
        ];
        let nb = MultinomialNaiveBayes::fit(&x, &[0, 0, 1, 1], 1.0).unwrap();
        assert_eq!(nb.predict(&[5.0, 0.0]), Some(0));
        assert_eq!(nb.predict(&[0.0, 5.0]), Some(1));
        assert!(mohr_circle(f64::NAN, 0.0, 0.0).is_none());
        assert!(section_rectangle(-1.0, 2.0).is_none());
        assert!(cycle_otto_efficiency(8.0, 1.0).is_none());
        assert!(psychro_humidity_ratio(25.0, 1.5, 101_325.0).is_none());
        assert!(elec_three_phase_power(400.0, 10.0, 1.5).is_none());
        assert!(rf_vswr_from_gamma(1.0).is_none());
        assert!(gas_normal_shock(0.5, 1.4).is_none());
        assert!(heat_fin_efficiency(10.0, 200.0, 0.1, 0.001, -1.0).is_none());
    }
}
