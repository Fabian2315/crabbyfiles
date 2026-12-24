//! Leap-7 depth: quaternion algebra and 3-D rotation, dual
//! numbers (forward-mode automatic differentiation), modular
//! arithmetic depth (inverses, Tonelli–Shanks square roots,
//! primitive roots, linear congruences), linear Diophantine
//! equations and bounded dynamic programming (coin systems,
//! 0/1 knapsack, subset sum), a tableau simplex solver for
//! small linear programs, triangular/trapezoidal fuzzy
//! numbers, exact combinatorics (Stirling/Bell/Catalan/
//! partitions/derangements/Eulerian numbers), and string
//! metrics (Levenshtein, Damerau, Jaro–Winkler, LCS).
//!
//! Everything is pure and deterministic. Hostile inputs —
//! non-finite floats, overflow-sized integers, oversized
//! tables/text — are refused (`None`) or capped instead of
//! panicking; every DP table and list result is bounded by
//! the `MAX_*` constants below. Honest limits: the simplex
//! solver handles the standard form max c·x s.t. Ax ≤ b,
//! x ≥ 0 with b ≥ 0 only (no phase-I for negative b, no
//! equality constraints); fuzzy multiplication/division are
//! the usual triangular approximations, not exact extension
//! -principle results; Tonelli–Shanks and primitive roots
//! are capped to moduli where trial division is cheap.

/// Largest modulus for modular helpers (products fit `u128`).
pub const MAX_MODULUS: u64 = 1 << 62;
/// Largest prime for Tonelli–Shanks / primitive-root search.
pub const MAX_MOD_SQRT_PRIME: u64 = 1_000_000_000_000;
/// Most items in a knapsack / subset-sum instance.
pub const MAX_DP_ITEMS: usize = 256;
/// Largest knapsack capacity / subset-sum target (table cells
/// are additionally bounded by items × capacity).
pub const MAX_DP_CAPACITY: u64 = 200_000;
/// Largest coin amount for change-making DP.
pub const MAX_COIN_AMOUNT: u64 = 200_000;
/// Most denominations in a coin system.
pub const MAX_DENOMINATIONS: usize = 64;
/// Most variables / constraints in a simplex program.
pub const MAX_LP_DIM: usize = 32;
/// Largest n for exact combinatorics tables.
pub const MAX_COMBINATORIC_N: u32 = 1_000;
/// Most chars in a string-metric input.
pub const MAX_METRIC_CHARS: usize = 512;
/// Most coordinates in a dual-number gradient.
pub const MAX_GRADIENT_DIM: usize = 64;

fn fin(v: f64) -> bool {
    v.is_finite()
}

// ---------- Quaternions and 3-D rotation ----------

/// Quaternion `w + xi + yj + zk`. Hamilton convention:
/// `ij = k`, `ji = -k`, etc. Rotation quaternions are unit
/// norm; [`Quaternion::rotate_vec`] normalises first, so a
/// scaled rotation quaternion still rotates correctly.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Quaternion {
    pub w: f64,
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl Quaternion {
    pub fn new(w: f64, x: f64, y: f64, z: f64) -> Option<Self> {
        if [w, x, y, z].iter().all(|v| fin(*v)) {
            Some(Self { w, x, y, z })
        } else {
            None
        }
    }

    pub fn identity() -> Self {
        Self {
            w: 1.0,
            x: 0.0,
            y: 0.0,
            z: 0.0,
        }
    }

    /// Unit quaternion for rotating `angle_rad` about `axis`
    /// (right-hand rule). `None` for a zero/non-finite axis.
    pub fn from_axis_angle(axis: [f64; 3], angle_rad: f64) -> Option<Self> {
        if !fin(angle_rad) || !axis.iter().all(|v| fin(*v)) {
            return None;
        }
        // Scale the axis first: its squared norm over/
        // underflows at 1e200 / 1e-200 though the unit axis
        // is perfectly representable.
        let scale = axis.iter().fold(0.0f64, |s, v| s.max(v.abs()));
        if scale == 0.0 {
            return None;
        }
        let unit = [axis[0] / scale, axis[1] / scale, axis[2] / scale];
        let n = (unit[0] * unit[0] + unit[1] * unit[1] + unit[2] * unit[2]).sqrt();
        let s = (angle_rad / 2.0).sin() / n;
        Self::new(
            (angle_rad / 2.0).cos(),
            unit[0] * s,
            unit[1] * s,
            unit[2] * s,
        )
    }

    /// Inverse of [`Quaternion::from_axis_angle`]: returns
    /// `(axis, angle)` with angle in `[0, π]` (the double
    /// cover is folded, so `q` and `-q` agree).
    pub fn to_axis_angle(self) -> Option<([f64; 3], f64)> {
        let q = self.normalized()?;
        let (w, x, y, z) = if q.w < 0.0 {
            (-q.w, -q.x, -q.y, -q.z)
        } else {
            (q.w, q.x, q.y, q.z)
        };
        let s = (x * x + y * y + z * z).sqrt();
        let angle = 2.0 * s.atan2(w);
        if s == 0.0 {
            return Some(([1.0, 0.0, 0.0], 0.0));
        }
        // No small-angle snap: atan2 already resolves angles
        // ~1e-15 accurately, and powf amplifies them into
        // ordinary rotations (snapping read identity).
        Some(([x / s, y / s, z / s], angle))
    }

    /// Euler angles (roll about x, pitch about y, yaw about
    /// z) applied yaw→pitch→roll (intrinsic ZYX, the usual
    /// aerospace convention).
    pub fn from_euler_zyx(roll: f64, pitch: f64, yaw: f64) -> Option<Self> {
        let qx = Self::from_axis_angle([1.0, 0.0, 0.0], roll)?;
        let qy = Self::from_axis_angle([0.0, 1.0, 0.0], pitch)?;
        let qz = Self::from_axis_angle([0.0, 0.0, 1.0], yaw)?;
        Some(qz.mul(qy).mul(qx))
    }

    /// `(roll, pitch, yaw)` for the ZYX convention; pitch is
    /// clamped to `[-π/2, π/2]` (gimbal lock folds into yaw
    /// only through the `asin` clamp — roll/yaw are still
    /// returned from the standard formulas).
    pub fn to_euler_zyx(self) -> Option<(f64, f64, f64)> {
        let q = self.normalized()?;
        let roll = (2.0 * (q.w * q.x + q.y * q.z)).atan2(1.0 - 2.0 * (q.x * q.x + q.y * q.y));
        let pitch = (2.0 * (q.w * q.y - q.z * q.x)).clamp(-1.0, 1.0).asin();
        let yaw = (2.0 * (q.w * q.z + q.x * q.y)).atan2(1.0 - 2.0 * (q.y * q.y + q.z * q.z));
        Some((roll, pitch, yaw))
    }

    pub fn add(self, o: Self) -> Option<Self> {
        Self::new(self.w + o.w, self.x + o.x, self.y + o.y, self.z + o.z)
    }

    pub fn sub(self, o: Self) -> Option<Self> {
        Self::new(self.w - o.w, self.x - o.x, self.y - o.y, self.z - o.z)
    }

    pub fn scale(self, s: f64) -> Option<Self> {
        if !self.is_finite() || !fin(s) {
            return None;
        }
        Self::new(self.w * s, self.x * s, self.y * s, self.z * s)
    }

    /// Hamilton product. `a.mul(b)` applies `b`'s rotation
    /// first, then `a`'s, matching rotation-matrix order.
    pub fn mul(self, o: Self) -> Self {
        // Components are finite by construction; products of
        // huge-but-finite inputs may overflow to infinity,
        // which callers detect via `is_finite`.
        Self {
            w: self.w * o.w - self.x * o.x - self.y * o.y - self.z * o.z,
            x: self.w * o.x + self.x * o.w + self.y * o.z - self.z * o.y,
            y: self.w * o.y - self.x * o.z + self.y * o.w + self.z * o.x,
            z: self.w * o.z + self.x * o.y - self.y * o.x + self.z * o.w,
        }
    }

    pub fn is_finite(self) -> bool {
        [self.w, self.x, self.y, self.z].iter().all(|v| fin(*v))
    }

    pub fn conjugate(self) -> Self {
        Self {
            w: self.w,
            x: -self.x,
            y: -self.y,
            z: -self.z,
        }
    }

    pub fn norm_sq(self) -> f64 {
        self.w * self.w + self.x * self.x + self.y * self.y + self.z * self.z
    }

    pub fn norm(self) -> f64 {
        // Scaled: norm_sq over/underflows at extreme scale
        // though the norm itself is representable.
        let scale = [self.w, self.x, self.y, self.z]
            .iter()
            .fold(0.0f64, |s, v| s.max(v.abs()));
        if scale == 0.0 || !fin(scale) {
            return scale;
        }
        scale
            * ((self.w / scale).powi(2)
                + (self.x / scale).powi(2)
                + (self.y / scale).powi(2)
                + (self.z / scale).powi(2))
            .sqrt()
    }

    pub fn normalized(self) -> Option<Self> {
        let scale = [self.w, self.x, self.y, self.z]
            .iter()
            .fold(0.0f64, |s, v| s.max(v.abs()));
        if scale == 0.0 || !fin(scale) {
            return None;
        }
        let unit = Self {
            w: self.w / scale,
            x: self.x / scale,
            y: self.y / scale,
            z: self.z / scale,
        };
        let n = unit.norm();
        unit.scale(1.0 / n)
    }

    /// Multiplicative inverse `conj(q) / |q|²`.
    pub fn inverse(self) -> Option<Self> {
        // conj(unit) / |q|, formed without |q|^2 (which
        // over/underflows at extreme scale).
        let scale = [self.w, self.x, self.y, self.z]
            .iter()
            .fold(0.0f64, |s, v| s.max(v.abs()));
        if scale == 0.0 || !fin(scale) {
            return None;
        }
        let unit = Self {
            w: self.w / scale,
            x: self.x / scale,
            y: self.y / scale,
            z: self.z / scale,
        };
        let n = unit.norm();
        // conj(q)/|q|^2 = conj(unit) / (scale * n^2); divide
        // stepwise so no intermediate over/underflows.
        unit.conjugate()
            .scale(1.0 / n)?
            .scale(1.0 / n)?
            .scale(1.0 / scale)
    }

    pub fn dot(self, o: Self) -> f64 {
        self.w * o.w + self.x * o.x + self.y * o.y + self.z * o.z
    }

    /// Rotate a 3-vector by this (normalised) quaternion.
    pub fn rotate_vec(self, v: [f64; 3]) -> Option<[f64; 3]> {
        if !v.iter().all(|c| fin(*c)) {
            return None;
        }
        let q = self.normalized()?;
        let p = Self {
            w: 0.0,
            x: v[0],
            y: v[1],
            z: v[2],
        };
        let r = q.mul(p).mul(q.conjugate());
        if r.is_finite() {
            Some([r.x, r.y, r.z])
        } else {
            None
        }
    }

    /// Row-major 3×3 rotation matrix for this quaternion
    /// (normalised first).
    pub fn to_rotation_matrix(self) -> Option<[[f64; 3]; 3]> {
        let q = self.normalized()?;
        let (w, x, y, z) = (q.w, q.x, q.y, q.z);
        Some([
            [
                1.0 - 2.0 * (y * y + z * z),
                2.0 * (x * y - z * w),
                2.0 * (x * z + y * w),
            ],
            [
                2.0 * (x * y + z * w),
                1.0 - 2.0 * (x * x + z * z),
                2.0 * (y * z - x * w),
            ],
            [
                2.0 * (x * z - y * w),
                2.0 * (y * z + x * w),
                1.0 - 2.0 * (x * x + y * y),
            ],
        ])
    }

    /// Quaternion for a rotation matrix (Shepperd's method:
    /// pick the largest diagonal branch for stability). The
    /// matrix is trusted to be a rotation; a grossly
    /// non-orthogonal matrix yields some unit quaternion
    /// rather than an error, so validate upstream if needed.
    pub fn from_rotation_matrix(m: [[f64; 3]; 3]) -> Option<Self> {
        if !m.iter().flatten().all(|v| fin(*v)) {
            return None;
        }
        let tr = m[0][0] + m[1][1] + m[2][2];
        let q = if tr > m[0][0] && tr > m[1][1] && tr > m[2][2] {
            let s = (1.0 + tr).max(0.0).sqrt() * 2.0;
            if s == 0.0 {
                return None;
            }
            Self {
                w: s / 4.0,
                x: (m[2][1] - m[1][2]) / s,
                y: (m[0][2] - m[2][0]) / s,
                z: (m[1][0] - m[0][1]) / s,
            }
        } else if m[0][0] > m[1][1] && m[0][0] > m[2][2] {
            let s = (1.0 + m[0][0] - m[1][1] - m[2][2]).max(0.0).sqrt() * 2.0;
            if s == 0.0 {
                return None;
            }
            Self {
                w: (m[2][1] - m[1][2]) / s,
                x: s / 4.0,
                y: (m[0][1] + m[1][0]) / s,
                z: (m[0][2] + m[2][0]) / s,
            }
        } else if m[1][1] > m[2][2] {
            let s = (1.0 + m[1][1] - m[0][0] - m[2][2]).max(0.0).sqrt() * 2.0;
            if s == 0.0 {
                return None;
            }
            Self {
                w: (m[0][2] - m[2][0]) / s,
                x: (m[0][1] + m[1][0]) / s,
                y: s / 4.0,
                z: (m[1][2] + m[2][1]) / s,
            }
        } else {
            let s = (1.0 + m[2][2] - m[0][0] - m[1][1]).max(0.0).sqrt() * 2.0;
            if s == 0.0 {
                return None;
            }
            Self {
                w: (m[1][0] - m[0][1]) / s,
                x: (m[0][2] + m[2][0]) / s,
                y: (m[1][2] + m[2][1]) / s,
                z: s / 4.0,
            }
        };
        q.normalized()
    }

    /// Spherical linear interpolation between unit
    /// quaternions, shortest arc, `t` clamped to `[0, 1]`.
    pub fn slerp(self, o: Self, t: f64) -> Option<Self> {
        if !fin(t) {
            return None;
        }
        let a = self.normalized()?;
        let mut b = o.normalized()?;
        let mut dot = a.dot(b).clamp(-1.0, 1.0);
        if dot < 0.0 {
            b = b.scale(-1.0)?;
            dot = -dot;
        }
        let t = t.clamp(0.0, 1.0);
        if dot > 0.9995 {
            // Nearly parallel: normalised lerp is accurate.
            return a.scale(1.0 - t)?.add(b.scale(t)?)?.normalized();
        }
        let theta = dot.acos();
        let sin_theta = theta.sin();
        let wa = ((1.0 - t) * theta).sin() / sin_theta;
        let wb = (t * theta).sin() / sin_theta;
        a.scale(wa)?.add(b.scale(wb)?)?.normalized()
    }

    /// Smallest rotation angle between two orientations, in
    /// `[0, π]`.
    pub fn angular_distance(self, o: Self) -> Option<f64> {
        let a = self.normalized()?;
        let mut b = o.normalized()?;
        // 4*atan2(|a-b|, |a+b|) after sign alignment:
        // 2*acos(|dot|) read exactly 0 for rotations
        // below ~2e-8, where dot rounds to 1 (proof25).
        // The 4D angle between a and b is half the
        // rotation angle, and atan2(|a-b|, |a+b|) is
        // half of that again.
        if a.dot(b) < 0.0 {
            b = b.scale(-1.0)?;
        }
        let diff = a.sub(b)?;
        let sum = a.add(b)?;
        let norm = |q: Self| q.w.hypot(q.x).hypot(q.y).hypot(q.z);
        Some((4.0 * norm(diff).atan2(norm(sum))).min(std::f64::consts::PI))
    }

    /// Integrate a constant body-frame angular velocity
    /// (rad/s) for `dt` seconds: `q' = q ⊗ Δq(ω·dt)`.
    pub fn integrate_angular_velocity(self, omega: [f64; 3], dt: f64) -> Option<Self> {
        if !fin(dt) || !omega.iter().all(|v| fin(*v)) {
            return None;
        }
        // Scale before squaring: |omega|^2 underflowed for a
        // tiny omega over a huge dt (a 1-radian rotation read
        // as identity) and overflowed for the mirror case.
        let scale = omega.iter().fold(0.0f64, |s, v| s.max(v.abs()));
        if scale == 0.0 || dt == 0.0 {
            return self.normalized();
        }
        let unit = [omega[0] / scale, omega[1] / scale, omega[2] / scale];
        let speed_unit = (unit[0] * unit[0] + unit[1] * unit[1] + unit[2] * unit[2]).sqrt();
        let angle = scale * dt * speed_unit;
        let dq = Self::from_axis_angle(omega, angle)?;
        self.normalized()?.mul(dq).normalized()
    }

    /// Quaternion power `q^t` for a unit quaternion (scales
    /// the rotation angle by `t`).
    pub fn powf(self, t: f64) -> Option<Self> {
        if !fin(t) {
            return None;
        }
        let (axis, angle) = self.to_axis_angle()?;
        // to_axis_angle folds the sign; rebuild from the
        // folded form so q and -q give the same power.
        Self::from_axis_angle(axis, angle * t)
    }
}

// ---------- Dual numbers: forward-mode autodiff ----------

/// Dual number `v + d·ε` with `ε² = 0`. Seeding `d = 1`
/// for the input variable makes every elementary operation
/// propagate the exact derivative alongside the value —
/// forward-mode automatic differentiation, no finite
/// differences and no step-size error.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Dual {
    pub v: f64,
    pub d: f64,
}

impl Dual {
    pub fn constant(v: f64) -> Option<Self> {
        fin(v).then_some(Self { v, d: 0.0 })
    }

    /// The independent variable at `v` (derivative seed 1).
    pub fn variable(v: f64) -> Option<Self> {
        fin(v).then_some(Self { v, d: 1.0 })
    }

    fn ok(self) -> Option<Self> {
        (fin(self.v) && fin(self.d)).then_some(self)
    }

    pub fn add(self, o: Self) -> Option<Self> {
        Self {
            v: self.v + o.v,
            d: self.d + o.d,
        }
        .ok()
    }

    pub fn sub(self, o: Self) -> Option<Self> {
        Self {
            v: self.v - o.v,
            d: self.d - o.d,
        }
        .ok()
    }

    pub fn neg(self) -> Self {
        Self {
            v: -self.v,
            d: -self.d,
        }
    }

    pub fn mul(self, o: Self) -> Option<Self> {
        Self {
            v: self.v * o.v,
            d: self.d * o.v + self.v * o.d,
        }
        .ok()
    }

    pub fn div(self, o: Self) -> Option<Self> {
        if o.v == 0.0 {
            return None;
        }
        // Quotient-rule form without o.v^2, which overflows
        // (silently zeroing the derivative) at 1e200 and
        // underflows to a refusal at 1e-200.
        let v = self.v / o.v;
        Self {
            v,
            d: (self.d - v * o.d) / o.v,
        }
        .ok()
    }

    pub fn recip(self) -> Option<Self> {
        Self::constant(1.0)?.div(self)
    }

    pub fn scale(self, s: f64) -> Option<Self> {
        fin(s)
            .then_some(Self {
                v: self.v * s,
                d: self.d * s,
            })
            .and_then(|r| r.ok())
    }

    pub fn powi(self, n: i32) -> Option<Self> {
        if self.v == 0.0 && n <= 0 {
            return None;
        }
        let v = self.v.powi(n);
        // Direct v^(n-1): the v^n / v form was 0/0 at v = 0
        // (refusing even x^1 there) and lost the derivative
        // when v^n underflowed but v^(n-1) did not. Only
        // n = i32::MIN needs the quotient form, since n - 1
        // would overflow.
        let d = if n == 0 {
            0.0
        } else if n == i32::MIN {
            n as f64 * (v / self.v) * self.d
        } else {
            n as f64 * self.v.powi(n - 1) * self.d
        };
        Self { v, d }.ok()
    }

    pub fn powf(self, p: f64) -> Option<Self> {
        if !fin(p) || self.v < 0.0 || (self.v == 0.0 && p < 1.0) {
            return None;
        }
        Self {
            v: self.v.powf(p),
            d: p * self.v.powf(p - 1.0) * self.d,
        }
        .ok()
    }

    /// `self^other` for a positive base.
    pub fn pow_dual(self, o: Self) -> Option<Self> {
        if self.v <= 0.0 {
            return None;
        }
        let v = self.v.powf(o.v);
        Self {
            v,
            d: v * (o.d * self.v.ln() + o.v * self.d / self.v),
        }
        .ok()
    }

    pub fn sqrt(self) -> Option<Self> {
        if self.v < 0.0 {
            return None;
        }
        let s = self.v.sqrt();
        if s == 0.0 {
            // Derivative is singular at 0 unless d is also 0.
            return (self.d == 0.0).then_some(Self { v: 0.0, d: 0.0 });
        }
        Self {
            v: s,
            d: self.d / (2.0 * s),
        }
        .ok()
    }

    pub fn exp(self) -> Option<Self> {
        let e = self.v.exp();
        Self {
            v: e,
            d: e * self.d,
        }
        .ok()
    }

    pub fn ln(self) -> Option<Self> {
        if self.v <= 0.0 {
            return None;
        }
        Self {
            v: self.v.ln(),
            d: self.d / self.v,
        }
        .ok()
    }

    pub fn log10(self) -> Option<Self> {
        if self.v <= 0.0 {
            return None;
        }
        Self {
            v: self.v.log10(),
            // (d/v)/ln10: v * ln10 overflowed at v = 1e308.
            d: self.d / self.v / std::f64::consts::LN_10,
        }
        .ok()
    }

    pub fn sin(self) -> Option<Self> {
        Self {
            v: self.v.sin(),
            d: self.v.cos() * self.d,
        }
        .ok()
    }

    pub fn cos(self) -> Option<Self> {
        Self {
            v: self.v.cos(),
            d: -self.v.sin() * self.d,
        }
        .ok()
    }

    pub fn tan(self) -> Option<Self> {
        let c = self.v.cos();
        if c == 0.0 {
            return None;
        }
        Self {
            v: self.v.tan(),
            d: self.d / (c * c),
        }
        .ok()
    }

    pub fn asin(self) -> Option<Self> {
        if !(-1.0..=1.0).contains(&self.v) {
            return None;
        }
        let denom = (1.0 - self.v * self.v).sqrt();
        if denom == 0.0 {
            return (self.d == 0.0).then_some(Self {
                v: self.v.asin(),
                d: 0.0,
            });
        }
        Self {
            v: self.v.asin(),
            d: self.d / denom,
        }
        .ok()
    }

    pub fn acos(self) -> Option<Self> {
        if !(-1.0..=1.0).contains(&self.v) {
            return None;
        }
        let denom = (1.0 - self.v * self.v).sqrt();
        if denom == 0.0 {
            return (self.d == 0.0).then_some(Self {
                v: self.v.acos(),
                d: 0.0,
            });
        }
        Self {
            v: self.v.acos(),
            d: -self.d / denom,
        }
        .ok()
    }

    pub fn atan(self) -> Option<Self> {
        // d/(1+v^2) overflowed the denominator at |v| =
        // 1e200, zeroing a representable derivative; divide
        // through by v^2 there instead.
        let d = if self.v.abs() <= 1.0 {
            self.d / (1.0 + self.v * self.v)
        } else {
            ((self.d / self.v) / self.v) / (1.0 + 1.0 / (self.v * self.v))
        };
        Self {
            v: self.v.atan(),
            d,
        }
        .ok()
    }

    pub fn atan2(self, x: Self) -> Option<Self> {
        // Scale by the larger magnitude first: y^2 + x^2
        // underflowed at 1e-200 (refusing a representable
        // derivative) and overflowed at 1e200 (zeroing it).
        // With ys = y/m, xs = x/m the derivative is
        // ((xs*y' - ys*x') / (ys^2 + xs^2)) / m.
        let m = self.v.abs().max(x.v.abs());
        if m == 0.0 {
            return None;
        }
        let (ys, xs) = (self.v / m, x.v / m);
        let denom = ys * ys + xs * xs;
        Self {
            v: self.v.atan2(x.v),
            d: ((xs * self.d - ys * x.d) / denom) / m,
        }
        .ok()
    }

    pub fn sinh(self) -> Option<Self> {
        Self {
            v: self.v.sinh(),
            d: self.v.cosh() * self.d,
        }
        .ok()
    }

    pub fn cosh(self) -> Option<Self> {
        Self {
            v: self.v.cosh(),
            d: self.v.sinh() * self.d,
        }
        .ok()
    }

    pub fn tanh(self) -> Option<Self> {
        let t = self.v.tanh();
        // sech^2(v) = 4e/(1+e)^2 with e = exp(-2|v|): the
        // 1 - t*t form read 0 in the tail (t rounds to 1)
        // although the derivative is representable.
        let e = (-2.0 * self.v.abs()).exp();
        Self {
            v: t,
            d: 4.0 * e / (1.0 + e).powi(2) * self.d,
        }
        .ok()
    }

    pub fn abs(self) -> Option<Self> {
        // Subgradient: sign(v), 0 at the kink.
        let s = if self.v > 0.0 {
            1.0
        } else if self.v < 0.0 {
            -1.0
        } else {
            0.0
        };
        Self {
            v: self.v.abs(),
            d: s * self.d,
        }
        .ok()
    }
}

/// Value and exact derivative of `f` at `x` by dual seeding.
pub fn derivative_of<F: Fn(Dual) -> Option<Dual>>(f: F, x: f64) -> Option<(f64, f64)> {
    let y = f(Dual::variable(x)?)?;
    // Same finite-result invariant as gradient_of: a closure
    // can construct a Dual with non-finite fields directly.
    (fin(y.v) && fin(y.d)).then_some((y.v, y.d))
}

/// Gradient of a scalar function of up to
/// [`MAX_GRADIENT_DIM`] variables, one seeded pass per
/// coordinate (forward mode). Returns `(value, gradient)`.
pub fn gradient_of<F: Fn(&[Dual]) -> Option<Dual>>(f: F, point: &[f64]) -> Option<(f64, Vec<f64>)> {
    if point.is_empty() || point.len() > MAX_GRADIENT_DIM || !point.iter().all(|v| fin(*v)) {
        return None;
    }
    let mut value = None;
    let mut grad = Vec::with_capacity(point.len());
    for i in 0..point.len() {
        let seeded: Vec<Dual> = point
            .iter()
            .enumerate()
            .map(|(j, v)| Dual {
                v: *v,
                d: if i == j { 1.0 } else { 0.0 },
            })
            .collect();
        let y = f(&seeded)?;
        if !fin(y.v) || !fin(y.d) {
            return None;
        }
        value = Some(y.v);
        grad.push(y.d);
    }
    Some((value?, grad))
}

/// Directional derivative of `f` at `point` along
/// `direction` (need not be unit; the result scales with
/// its length, as the definition requires).
pub fn directional_derivative<F: Fn(&[Dual]) -> Option<Dual>>(
    f: F,
    point: &[f64],
    direction: &[f64],
) -> Option<(f64, f64)> {
    if point.is_empty()
        || point.len() > MAX_GRADIENT_DIM
        || point.len() != direction.len()
        || !point.iter().chain(direction).all(|v| fin(*v))
    {
        return None;
    }
    let seeded: Vec<Dual> = point
        .iter()
        .zip(direction)
        .map(|(v, d)| Dual { v: *v, d: *d })
        .collect();
    let y = f(&seeded)?;
    (fin(y.v) && fin(y.d)).then_some((y.v, y.d))
}

// ---------- Modular arithmetic depth ----------

fn valid_modulus(m: u64) -> bool {
    (2..=MAX_MODULUS).contains(&m)
}

/// `a mod m` in `[0, m)` for a signed `a`.
pub fn mod_norm(a: i128, m: u64) -> Option<u64> {
    if !valid_modulus(m) {
        return None;
    }
    Some(a.rem_euclid(m as i128) as u64)
}

pub fn mod_add(a: u64, b: u64, m: u64) -> Option<u64> {
    if !valid_modulus(m) {
        return None;
    }
    Some(((a % m) as u128 + (b % m) as u128) as u64 % m)
}

pub fn mod_sub(a: u64, b: u64, m: u64) -> Option<u64> {
    if !valid_modulus(m) {
        return None;
    }
    Some(((a % m) as u128 + m as u128 - (b % m) as u128) as u64 % m)
}

pub fn mod_mul(a: u64, b: u64, m: u64) -> Option<u64> {
    if !valid_modulus(m) {
        return None;
    }
    Some(((a % m) as u128 * (b % m) as u128 % m as u128) as u64)
}

/// `base^exp mod m` by square-and-multiply.
pub fn mod_pow(base: u64, mut exp: u64, m: u64) -> Option<u64> {
    if !valid_modulus(m) {
        return None;
    }
    let mut result: u128 = 1 % m as u128;
    let mut b = (base % m) as u128;
    let mm = m as u128;
    while exp > 0 {
        if exp & 1 == 1 {
            result = result * b % mm;
        }
        b = b * b % mm;
        exp >>= 1;
    }
    Some(result as u64)
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn gcd_i128(a: i128, b: i128) -> i128 {
    let (mut a, mut b) = (a.abs(), b.abs());
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Extended gcd: `(g, x, y)` with `a·x + b·y = g = gcd(a,b)`,
/// `g ≥ 0`. Inputs are capped so Bézout coefficients (which
/// can reach the size of the inputs) stay in `i128`.
pub fn extended_gcd(a: i64, b: i64) -> (i128, i128, i128) {
    let (mut old_r, mut r) = (a as i128, b as i128);
    let (mut old_s, mut s) = (1i128, 0i128);
    let (mut old_t, mut t) = (0i128, 1i128);
    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r - q * r);
        (old_s, s) = (s, old_s - q * s);
        (old_t, t) = (t, old_t - q * t);
    }
    if old_r < 0 {
        (-old_r, -old_s, -old_t)
    } else {
        (old_r, old_s, old_t)
    }
}

/// Modular inverse of `a` modulo `m`, in `[0, m)`. `None`
/// when `gcd(a, m) ≠ 1`.
pub fn mod_inverse(a: i128, m: u64) -> Option<u64> {
    if !valid_modulus(m) {
        return None;
    }
    let a_mod = mod_norm(a, m)? as i128;
    // Extended Euclid on (a_mod, m), both < 2^62.
    let (mut old_r, mut r) = (a_mod, m as i128);
    let (mut old_s, mut s) = (1i128, 0i128);
    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r - q * r);
        (old_s, s) = (s, old_s - q * s);
    }
    if old_r != 1 {
        return None;
    }
    mod_norm(old_s, m)
}

/// All solutions of `a·x ≡ b (mod m)` as
/// `(first, step, count)`: solutions are
/// `first + k·step` for `k in 0..count`, all in `[0, m)`.
/// `None` when unsolvable.
pub fn linear_congruence(a: i128, b: i128, m: u64) -> Option<(u64, u64, u64)> {
    if !valid_modulus(m) {
        return None;
    }
    let a_mod = mod_norm(a, m)?;
    let b_mod = mod_norm(b, m)?;
    let g = gcd_i128(a_mod as i128, m as i128) as u64;
    if b_mod % g != 0 {
        return None;
    }
    let step = m / g;
    if step == 1 {
        return Some((0, 1, m));
    }
    let inv = mod_inverse((a_mod / g) as i128, step)?;
    let first = mod_mul(inv, b_mod / g, step)?;
    Some((first, step, g))
}

/// Multiplicative order of `a` modulo `m` (smallest `k ≥ 1`
/// with `a^k ≡ 1`), by factoring φ(m) — capped to
/// `m ≤ MAX_MOD_SQRT_PRIME` so trial division is cheap.
/// `None` when `gcd(a, m) ≠ 1`.
pub fn multiplicative_order(a: u64, m: u64) -> Option<u64> {
    if !valid_modulus(m) || m > MAX_MOD_SQRT_PRIME {
        return None;
    }
    let a = a % m;
    if gcd_i128(a as i128, m as i128) != 1 {
        return None;
    }
    let mut order = euler_totient_small(m)?;
    for (p, _) in factor_small(order) {
        while order % p == 0 && mod_pow(a, order / p, m) == Some(1) {
            order /= p;
        }
    }
    Some(order)
}

fn factor_small(mut n: u64) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    let mut p = 2u64;
    while p.saturating_mul(p) <= n {
        if n % p == 0 {
            let mut e = 0;
            while n % p == 0 {
                n /= p;
                e += 1;
            }
            out.push((p, e));
        }
        p += if p == 2 { 1 } else { 2 };
    }
    if n > 1 {
        out.push((n, 1));
    }
    out
}

fn euler_totient_small(n: u64) -> Option<u64> {
    if n == 0 || n > MAX_MOD_SQRT_PRIME {
        return None;
    }
    let mut result = n;
    for (p, _) in factor_small(n) {
        result = result / p * (p - 1);
    }
    Some(result)
}

/// Carmichael function λ(n): the exponent of the
/// multiplicative group mod n. Capped like
/// [`multiplicative_order`].
pub fn carmichael_lambda(n: u64) -> Option<u64> {
    if !(1..=MAX_MOD_SQRT_PRIME).contains(&n) {
        return None;
    }
    if n == 1 {
        return Some(1);
    }
    let mut result = 1u64;
    for (p, e) in factor_small(n) {
        let part = if p == 2 && e >= 3 {
            1u64 << (e - 2)
        } else {
            euler_totient_small(p.pow(e))?
        };
        result = lcm_u64(result, part)?;
    }
    Some(result)
}

fn lcm_u64(a: u64, b: u64) -> Option<u64> {
    let g = gcd_i128(a as i128, b as i128) as u64;
    (a / g).checked_mul(b)
}

fn is_prime_small(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n % 2 == 0 {
        return n == 2;
    }
    let mut p = 3u64;
    while p.saturating_mul(p) <= n {
        if n % p == 0 {
            return false;
        }
        p += 2;
    }
    true
}

/// Legendre symbol `(a/p)` for an odd prime `p`:
/// 0 if `p | a`, 1 if `a` is a quadratic residue, -1 else.
pub fn legendre_symbol(a: i128, p: u64) -> Option<i32> {
    if p < 3 || p > MAX_MOD_SQRT_PRIME || !is_prime_small(p) {
        return None;
    }
    let a_mod = mod_norm(a, p)?;
    if a_mod == 0 {
        return Some(0);
    }
    match mod_pow(a_mod, (p - 1) / 2, p)? {
        1 => Some(1),
        v if v == p - 1 => Some(-1),
        _ => None,
    }
}

/// Square root of `a` modulo an odd prime `p`
/// (Tonelli–Shanks): returns the smaller root `r` with
/// `r² ≡ a (mod p)`, `None` for non-residues / non-primes.
pub fn mod_sqrt_prime(a: i128, p: u64) -> Option<u64> {
    if p < 3 || p > MAX_MOD_SQRT_PRIME || !is_prime_small(p) {
        return None;
    }
    let a = mod_norm(a, p)?;
    if a == 0 {
        return Some(0);
    }
    if legendre_symbol(a as i128, p)? != 1 {
        return None;
    }
    let root = if p % 4 == 3 {
        mod_pow(a, (p + 1) / 4, p)?
    } else {
        // Factor p - 1 = q · 2^s with q odd.
        let mut q = p - 1;
        let mut s = 0u32;
        while q % 2 == 0 {
            q /= 2;
            s += 1;
        }
        // Find a quadratic non-residue z.
        let mut z = 2u64;
        while legendre_symbol(z as i128, p)? != -1 {
            z += 1;
        }
        let mut c = mod_pow(z, q, p)?;
        let mut r = mod_pow(a, (q + 1) / 2, p)?;
        let mut t = mod_pow(a, q, p)?;
        let mut m = s;
        while t != 1 {
            // Least i in 1..m with t^(2^i) = 1.
            let mut t2 = mod_mul(t, t, p)?;
            let mut i = 1u32;
            while t2 != 1 {
                t2 = mod_mul(t2, t2, p)?;
                i += 1;
                if i >= m {
                    return None;
                }
            }
            let b = mod_pow(c, 1u64 << (m - i - 1), p)?;
            r = mod_mul(r, b, p)?;
            c = mod_mul(b, b, p)?;
            t = mod_mul(t, c, p)?;
            m = i;
        }
        r
    };
    if mod_mul(root, root, p)? != a {
        return None;
    }
    Some(root.min(p - root))
}

/// Smallest primitive root modulo a prime `p` (generator of
/// the multiplicative group), capped like
/// [`mod_sqrt_prime`].
pub fn primitive_root_prime(p: u64) -> Option<u64> {
    if p < 2 || p > MAX_MOD_SQRT_PRIME || !is_prime_small(p) {
        return None;
    }
    if p == 2 {
        return Some(1);
    }
    let phi = p - 1;
    let factors: Vec<u64> = factor_small(phi).into_iter().map(|(q, _)| q).collect();
    (2..p).find(|&g| factors.iter().all(|&q| mod_pow(g, phi / q, p) != Some(1)))
}

/// Sorted quadratic residues mod `m` (squares of `0..m`),
/// capped to `m ≤ 100_000` so the list stays small.
pub fn quadratic_residues(m: u64) -> Option<Vec<u64>> {
    if !(2..=100_000).contains(&m) {
        return None;
    }
    let mut seen = vec![false; m as usize];
    for x in 0..m {
        seen[mod_mul(x, x, m)? as usize] = true;
    }
    Some((0..m).filter(|&v| seen[v as usize]).collect())
}

// ---------- Diophantine equations and bounded DP ----------

/// General integer solution of `a·x + b·y = c`:
/// `x = x0 + dx·t`, `y = y0 + dy·t` for any integer `t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiophantineSolution {
    pub x0: i128,
    pub y0: i128,
    pub dx: i128,
    pub dy: i128,
}

pub fn linear_diophantine(a: i64, b: i64, c: i64) -> Option<DiophantineSolution> {
    if a == 0 && b == 0 {
        return None;
    }
    let (g, x, y) = extended_gcd(a, b);
    if c as i128 % g != 0 {
        return None;
    }
    let k = c as i128 / g;
    Some(DiophantineSolution {
        x0: x.checked_mul(k)?,
        y0: y.checked_mul(k)?,
        dx: b as i128 / g,
        dy: -(a as i128) / g,
    })
}

/// Frobenius (coin) number for two coprime denominations:
/// the largest amount NOT formable as `a·x + b·y` with
/// `x, y ≥ 0`, namely `a·b - a - b`. `None` when not coprime
/// (then arbitrarily large amounts are unformable).
pub fn frobenius_number(a: u64, b: u64) -> Option<i128> {
    if a == 0 || b == 0 || gcd_i128(a as i128, b as i128) != 1 {
        return None;
    }
    // Checked: a*b overflows i128 for coprime u64 extremes
    // (panic in debug, wrapped negative in release).
    (a as i128)
        .checked_mul(b as i128)?
        .checked_sub(a as i128)?
        .checked_sub(b as i128)
}

fn valid_denominations(denoms: &[u64]) -> Option<Vec<u64>> {
    if denoms.is_empty() || denoms.len() > MAX_DENOMINATIONS {
        return None;
    }
    if denoms.iter().any(|&d| d == 0 || d > MAX_COIN_AMOUNT) {
        return None;
    }
    let mut sorted = denoms.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    Some(sorted)
}

/// Fewest coins (unlimited supply) summing to `amount`, as
/// `(coin_count, coins_descending)`. Classic DP; `None`
/// when the amount cannot be formed.
pub fn optimal_change(denoms: &[u64], amount: u64) -> Option<(usize, Vec<u64>)> {
    let denoms = valid_denominations(denoms)?;
    if amount > MAX_COIN_AMOUNT {
        return None;
    }
    let n = amount as usize;
    const INF: u32 = u32::MAX;
    let mut best = vec![INF; n + 1];
    let mut pick = vec![0u64; n + 1];
    best[0] = 0;
    for amt in 1..=n {
        for &d in &denoms {
            if d as usize <= amt && best[amt - d as usize] != INF {
                let cand = best[amt - d as usize] + 1;
                if cand < best[amt] {
                    best[amt] = cand;
                    pick[amt] = d;
                }
            }
        }
    }
    if best[n] == INF {
        return None;
    }
    let mut coins = Vec::new();
    let mut rest = n;
    while rest > 0 {
        let d = pick[rest];
        coins.push(d);
        rest -= d as usize;
    }
    coins.sort_unstable_by(|a, b| b.cmp(a));
    Some((coins.len(), coins))
}

/// Greedy change (largest denomination first), for
/// comparison against [`optimal_change`]. `None` when
/// greedy gets stuck with a remainder.
pub fn greedy_change(denoms: &[u64], amount: u64) -> Option<Vec<u64>> {
    let mut denoms = valid_denominations(denoms)?;
    if amount > MAX_COIN_AMOUNT {
        return None;
    }
    denoms.sort_unstable_by(|a, b| b.cmp(a));
    let mut rest = amount;
    let mut coins = Vec::new();
    for d in denoms {
        while rest >= d {
            coins.push(d);
            rest -= d;
            if coins.len() > MAX_COIN_AMOUNT as usize {
                return None;
            }
        }
    }
    (rest == 0).then_some(coins)
}

/// Is this coin system canonical (greedy always optimal)?
/// Checked exhaustively up to the Kozen–Zaks bound (sum of
/// the two largest denominations) — requires a 1-unit coin
/// so every amount is formable.
pub fn coin_system_is_canonical(denoms: &[u64]) -> Option<bool> {
    let denoms = valid_denominations(denoms)?;
    if denoms[0] != 1 {
        return None;
    }
    if denoms.len() < 3 {
        return Some(true);
    }
    let bound = denoms[denoms.len() - 1] + denoms[denoms.len() - 2];
    if bound > MAX_COIN_AMOUNT {
        return None;
    }
    // One DP table for every amount, not optimal_change
    // recomputed per amount (quadratic: ~6e10 cells at the
    // bound cap), and greedy counted by division.
    let bound = bound as usize;
    const INF: u32 = u32::MAX;
    let mut optimal = vec![INF; bound + 1];
    optimal[0] = 0;
    for amount in 1..=bound {
        for &d in &denoms {
            let d = d as usize;
            if d <= amount && optimal[amount - d] != INF {
                optimal[amount] = optimal[amount].min(optimal[amount - d] + 1);
            }
        }
    }
    for amount in 1..=bound {
        let mut rest = amount as u64;
        let mut greedy = 0u64;
        for &d in denoms.iter().rev() {
            greedy += rest / d;
            rest %= d;
        }
        if greedy != optimal[amount] as u64 {
            return Some(false);
        }
    }
    Some(true)
}

/// 0/1 knapsack: `(best_value, chosen_indices)`. Weights
/// and values are capped; the DP table is bounded by
/// [`MAX_DP_ITEMS`] × [`MAX_DP_CAPACITY`] cells.
pub fn knapsack01(weights: &[u64], values: &[u64], capacity: u64) -> Option<(u64, Vec<usize>)> {
    if weights.len() != values.len()
        || weights.len() > MAX_DP_ITEMS
        || capacity > MAX_DP_CAPACITY
        || weights.iter().chain(values).any(|&v| v > 1_000_000_000)
    {
        return None;
    }
    let cap = capacity as usize;
    // Full table for reconstruction; 257 x 200k u64 worst
    // case is large, so bound total cells too.
    if (weights.len() + 1).checked_mul(cap + 1)? > 8_000_000 {
        return None;
    }
    let mut dp = vec![vec![0u64; cap + 1]; weights.len() + 1];
    for i in 1..=weights.len() {
        let (w, v) = (weights[i - 1] as usize, values[i - 1]);
        for c in 0..=cap {
            dp[i][c] = dp[i - 1][c];
            if w <= c {
                dp[i][c] = dp[i][c].max(dp[i - 1][c - w].saturating_add(v));
            }
        }
    }
    let mut chosen = Vec::new();
    let mut c = cap;
    for i in (1..=weights.len()).rev() {
        if dp[i][c] != dp[i - 1][c] {
            chosen.push(i - 1);
            c -= weights[i - 1] as usize;
        }
    }
    chosen.reverse();
    Some((dp[weights.len()][cap], chosen))
}

/// Subset of `items` summing exactly to `target`, as
/// indices; `None` when impossible. Bounded like
/// [`knapsack01`].
pub fn subset_sum(items: &[u64], target: u64) -> Option<Vec<usize>> {
    if items.len() > MAX_DP_ITEMS
        || target > MAX_DP_CAPACITY
        || items.iter().any(|&v| v > MAX_DP_CAPACITY)
    {
        return None;
    }
    let t = target as usize;
    if (items.len() + 1).checked_mul(t + 1)? > 8_000_000 {
        return None;
    }
    let mut dp = vec![vec![false; t + 1]; items.len() + 1];
    dp[0][0] = true;
    for i in 1..=items.len() {
        let w = items[i - 1] as usize;
        for c in 0..=t {
            dp[i][c] = dp[i - 1][c] || (w <= c && dp[i - 1][c - w]);
        }
    }
    if !dp[items.len()][t] {
        return None;
    }
    let mut chosen = Vec::new();
    let mut c = t;
    for i in (1..=items.len()).rev() {
        if !dp[i - 1][c] {
            chosen.push(i - 1);
            c -= items[i - 1] as usize;
        }
    }
    chosen.reverse();
    Some(chosen)
}

/// Can `items` be split into two subsets of equal sum?
/// Returns one side's indices when possible.
pub fn equal_partition(items: &[u64]) -> Option<Vec<usize>> {
    let total: u64 = items.iter().try_fold(0u64, |acc, v| acc.checked_add(*v))?;
    if total % 2 != 0 {
        return None;
    }
    subset_sum(items, total / 2)
}

/// Longest increasing subsequence (strictly), as values.
/// O(n²) DP capped at 4,096 elements.
pub fn longest_increasing_subsequence(values: &[f64]) -> Option<Vec<f64>> {
    if values.len() > 4_096 || !values.iter().all(|v| fin(*v)) {
        return None;
    }
    if values.is_empty() {
        return Some(Vec::new());
    }
    let n = values.len();
    let mut len = vec![1usize; n];
    let mut prev = vec![usize::MAX; n];
    let mut best_end = 0;
    for i in 0..n {
        for j in 0..i {
            if values[j] < values[i] && len[j] + 1 > len[i] {
                len[i] = len[j] + 1;
                prev[i] = j;
            }
        }
        if len[i] > len[best_end] {
            best_end = i;
        }
    }
    let mut out = Vec::new();
    let mut cur = best_end;
    loop {
        out.push(values[cur]);
        if prev[cur] == usize::MAX {
            break;
        }
        cur = prev[cur];
    }
    out.reverse();
    Some(out)
}

// ---------- Linear programming (tableau simplex) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LpStatus {
    Optimal,
    Unbounded,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LpSolution {
    pub status: LpStatus,
    /// Objective value at the optimum (for `Unbounded`, the
    /// value at the last feasible vertex found).
    pub objective: f64,
    /// Primal variable values (length = number of variables).
    pub x: Vec<f64>,
    /// Slack per constraint, `b - Ax` (length = constraints).
    pub slack: Vec<f64>,
    /// Shadow prices: marginal objective gain per unit of
    /// each constraint's right-hand side, at the optimum.
    pub shadow_prices: Vec<f64>,
    pub iterations: usize,
}

/// Maximise `c·x` subject to `A·x ≤ b`, `x ≥ 0`, with
/// `b ≥ 0` (so the slack basis is initially feasible; no
/// phase I). Tableau simplex with Bland's rule (smallest
/// index entering/leaving) so degenerate problems cannot
/// cycle. Dimensions capped at [`MAX_LP_DIM`]; all inputs
/// must be finite. `None` for malformed input.
pub fn simplex_max(c: &[f64], a: &[Vec<f64>], b: &[f64]) -> Option<LpSolution> {
    let n = c.len();
    let m = b.len();
    if n == 0 || n > MAX_LP_DIM || m == 0 || m > MAX_LP_DIM {
        return None;
    }
    if a.len() != m
        || a.iter().any(|row| row.len() != n)
        || !c.iter().chain(b).all(|v| fin(*v))
        || !a.iter().flatten().all(|v| fin(*v))
        || b.iter().any(|&v| v < 0.0)
    {
        return None;
    }
    // Equilibrate before the tableau: the absolute pivot eps
    // below read a 1e-12 constraint coefficient as no
    // constraint (false Unbounded) and a 1e-12 objective as
    // zero (false Optimal at x = 0). Row/objective scaling
    // alone still missed a small objective coefficient
    // whose variable has a huge bound (c = [1, 1e-12],
    // y <= 1e12 read Optimal at y = 0, proof25), so columns
    // are equilibrated too: x_j = 2^e_j * y_j with e_j
    // chosen so every nonzero scaled objective coefficient
    // is ~1 in magnitude, and each row is then scaled by a
    // power of two so its largest scaled entry is ~1.
    // Powers of two keep every rescaling exact; objective,
    // x and shadow prices are unscaled at the end
    // (shadow_i scales by c_scale / 2^row_e_i).
    fn scale_pow2(v: f64, mut k: i32) -> f64 {
        let mut v = v;
        while k > 0 {
            let step = k.min(500);
            v *= f64::exp2(step as f64);
            k -= step;
        }
        while k < 0 {
            let step = (-k).min(500);
            v *= f64::exp2(-(step as f64));
            k += step;
        }
        v
    }
    let c_scale = c.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    let c_scale = if c_scale > 0.0 { c_scale } else { 1.0 };
    let col_e: Vec<i32> = c
        .iter()
        .map(|&cj| {
            if cj == 0.0 {
                0
            } else {
                (c_scale.log2() - cj.abs().log2())
                    .round()
                    .clamp(-1000.0, 1000.0) as i32
            }
        })
        .collect();
    let row_e: Vec<i32> = a
        .iter()
        .map(|row| {
            let mut top: Option<f64> = None;
            for (j, &aij) in row.iter().enumerate() {
                if aij != 0.0 {
                    let e = aij.abs().log2() + col_e[j] as f64;
                    top = Some(top.map_or(e, |t: f64| t.max(e)));
                }
            }
            top.map_or(0, |e| e.ceil().clamp(-2000.0, 2000.0) as i32)
        })
        .collect();
    // Tableau rows: m constraint rows + 1 objective row.
    // Columns: n vars + m slacks + RHS.
    let cols = n + m + 1;
    let rhs = cols - 1;
    let mut t = vec![vec![0.0f64; cols]; m + 1];
    for i in 0..m {
        for j in 0..n {
            t[i][j] = scale_pow2(a[i][j], col_e[j] - row_e[i]);
        }
        t[i][n + i] = 1.0;
        t[i][rhs] = scale_pow2(b[i], -row_e[i]);
        if !fin(t[i][rhs]) {
            return None;
        }
    }
    for j in 0..n {
        t[m][j] = -scale_pow2(c[j], col_e[j]) / c_scale;
    }
    // basis[i] = column index basic in row i.
    let mut basis: Vec<usize> = (0..m).map(|i| n + i).collect();
    let eps = 1e-9;
    let mut iterations = 0usize;
    let status = loop {
        iterations += 1;
        if iterations > 10_000 {
            return None; // Bland's rule should prevent this.
        }
        // Entering: smallest index with negative reduced cost.
        let entering = (0..n + m).find(|&j| t[m][j] < -eps);
        let Some(enter) = entering else {
            break LpStatus::Optimal;
        };
        // Leaving: min ratio, ties broken by smallest basic
        // variable index (Bland).
        let mut leave: Option<usize> = None;
        let mut best_ratio = f64::INFINITY;
        for i in 0..m {
            if t[i][enter] > eps {
                let ratio = t[i][rhs] / t[i][enter];
                // Tie window relative to the ratio itself:
                // an absolute eps made every tiny ratio a
                // tie and could leave on a non-minimal row.
                let tie = eps * best_ratio.abs();
                // First candidate always leaves: with
                // best_ratio = inf the tie window is inf
                // and no ratio is ever "better".
                let better = leave.is_none()
                    || ratio < best_ratio - tie
                    || ((ratio - best_ratio).abs() <= tie
                        && leave.is_some_and(|l| basis[i] < basis[l]));
                if better {
                    best_ratio = ratio;
                    leave = Some(i);
                }
            }
        }
        let Some(leave) = leave else {
            break LpStatus::Unbounded;
        };
        // Pivot.
        let pivot = t[leave][enter];
        for j in 0..cols {
            t[leave][j] /= pivot;
        }
        for i in 0..=m {
            if i != leave && t[i][enter] != 0.0 {
                let factor = t[i][enter];
                for j in 0..cols {
                    let v = factor * t[leave][j];
                    t[i][j] -= v;
                }
            }
        }
        basis[leave] = enter;
    };
    let mut x = vec![0.0f64; n];
    let mut slack = vec![0.0f64; m];
    for i in 0..m {
        if basis[i] < n {
            x[basis[i]] = scale_pow2(t[i][rhs], col_e[basis[i]]);
        }
    }
    // Recompute slack from x for numerical honesty (in
    // scaled arithmetic: a_ij * x_j overflowed for a
    // tightly constrained huge variable), clamping tiny
    // negatives relative to the row's own scale.
    for i in 0..m {
        let mut used = crate::numeric::ScaledFloat::zero();
        for j in 0..n {
            used = used.add(
                crate::numeric::ScaledFloat::from_f64(a[i][j])
                    .mul(crate::numeric::ScaledFloat::from_f64(x[j])),
            );
        }
        let rest = crate::numeric::ScaledFloat::from_f64(b[i]).sub(used);
        slack[i] = rest.to_f64()?;
        if slack[i] < 0.0 && slack[i] > -1e-9 * b[i].abs().max(1.0) {
            slack[i] = 0.0;
        }
    }
    // Relative cleanup only: an absolute 1e-12 floor
    // zeroed a legitimately tiny optimal x / shadow price.
    // Finite scale required: with an infinite entry the
    // window is infinite and would zero everything,
    // laundering inf into a finite-looking solution.
    let x_scale = x.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    for v in x.iter_mut() {
        if x_scale.is_finite() && v.abs() <= 1e-13 * x_scale {
            *v = 0.0;
        }
    }
    let mut objective_sf = crate::numeric::ScaledFloat::zero();
    for j in 0..n {
        objective_sf = objective_sf.add(
            crate::numeric::ScaledFloat::from_f64(c[j])
                .mul(crate::numeric::ScaledFloat::from_f64(x[j])),
        );
    }
    let objective = objective_sf.to_f64()?;
    // Shadow prices are the objective-row entries under the
    // slack columns at optimality, unscaled (see above).
    let mut shadow_prices: Vec<f64> = (0..m)
        .map(|i| {
            crate::numeric::ScaledFloat::from_f64(t[m][n + i])
                .mul(crate::numeric::ScaledFloat::from_f64(c_scale))
                .shifted(-(row_e[i] as i64))
                .to_f64()
                .unwrap_or(f64::INFINITY)
        })
        .collect();
    let shadow_scale = shadow_prices.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    for v in shadow_prices.iter_mut() {
        if shadow_scale.is_finite() && v.abs() <= 1e-13 * shadow_scale {
            *v = 0.0;
        }
    }
    // Every field finite: a shadow price past f64 range used
    // to ride along as inf inside an Optimal solution.
    if !fin(objective)
        || !x.iter().all(|v| fin(*v))
        || !slack.iter().all(|v| fin(*v))
        || !shadow_prices.iter().all(|v| fin(*v))
    {
        return None;
    }
    Some(LpSolution {
        status,
        objective,
        x,
        slack,
        shadow_prices,
        iterations,
    })
}

// ---------- Fuzzy numbers ----------

/// Triangular fuzzy number `(a, b, c)`, `a ≤ b ≤ c`:
/// membership rises linearly a→b and falls b→c.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TriangularFuzzy {
    pub a: f64,
    pub b: f64,
    pub c: f64,
}

impl TriangularFuzzy {
    pub fn new(a: f64, b: f64, c: f64) -> Option<Self> {
        if [a, b, c].iter().all(|v| fin(*v)) && a <= b && b <= c {
            Some(Self { a, b, c })
        } else {
            None
        }
    }

    /// Crisp number as a degenerate triangle.
    pub fn crisp(v: f64) -> Option<Self> {
        Self::new(v, v, v)
    }

    fn valid(self) -> bool {
        [self.a, self.b, self.c].iter().all(|v| fin(*v)) && self.a <= self.b && self.b <= self.c
    }

    pub fn membership(self, x: f64) -> f64 {
        // Public fields: a forged NaN/inverted triangle
        // must not certify membership.
        if !self.valid() || !fin(x) || x < self.a || x > self.c {
            return 0.0;
        }
        if x == self.b {
            return 1.0;
        }
        // Scale by the largest magnitude before
        // subtracting: b - a overflows for opposite-signed
        // extremes, and halving flushed subnormal endpoints
        // to zero (membership read 0/0 = NaN).
        let m = x
            .abs()
            .max(self.a.abs())
            .max(self.b.abs())
            .max(self.c.abs());
        if m == 0.0 {
            return 1.0;
        }
        if x < self.b {
            (x / m - self.a / m) / (self.b / m - self.a / m)
        } else {
            (self.c / m - x / m) / (self.c / m - self.b / m)
        }
    }

    /// α-cut interval `[lo, hi]` for `α ∈ [0, 1]`.
    pub fn alpha_cut(self, alpha: f64) -> Option<(f64, f64)> {
        if !self.valid() || !fin(alpha) || !(0.0..=1.0).contains(&alpha) {
            return None;
        }
        // Lerp form: a + alpha*(b - a) overflows when b - a
        // does, returning an infinite endpoint.
        Some((
            self.a * (1.0 - alpha) + self.b * alpha,
            self.c * (1.0 - alpha) + self.b * alpha,
        ))
    }

    pub fn add(self, o: Self) -> Option<Self> {
        // Forged (NaN/inverted) operands must not be
        // annihilated into a valid result (proof25).
        if !self.valid() || !o.valid() {
            return None;
        }
        Self::new(self.a + o.a, self.b + o.b, self.c + o.c)
    }

    pub fn sub(self, o: Self) -> Option<Self> {
        if !self.valid() || !o.valid() {
            return None;
        }
        Self::new(self.a - o.c, self.b - o.b, self.c - o.a)
    }

    pub fn neg(self) -> Self {
        Self {
            a: -self.c,
            b: -self.b,
            c: -self.a,
        }
    }

    pub fn scale(self, s: f64) -> Option<Self> {
        if !self.valid() || !fin(s) {
            return None;
        }
        if s >= 0.0 {
            Self::new(self.a * s, self.b * s, self.c * s)
        } else {
            Self::new(self.c * s, self.b * s, self.a * s)
        }
    }

    /// Triangular approximation to the product (exact at the
    /// core and support endpoints).
    pub fn mul(self, o: Self) -> Option<Self> {
        // min/max folds ignore NaN: forged NaN times
        // crisp 0 read Some(crisp 0) (proof25).
        if !self.valid() || !o.valid() {
            return None;
        }
        let ends = [self.a * o.a, self.a * o.c, self.c * o.a, self.c * o.c];
        let lo = ends.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = ends.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        Self::new(lo, self.b * o.b, hi)
    }

    /// Triangular approximation to the quotient; `None`
    /// when the divisor's support contains 0.
    pub fn div(self, o: Self) -> Option<Self> {
        if !self.valid() || !o.valid() {
            return None;
        }
        if o.a <= 0.0 && o.c >= 0.0 {
            return None;
        }
        let ends = [self.a / o.a, self.a / o.c, self.c / o.a, self.c / o.c];
        let lo = ends.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = ends.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        Self::new(lo, self.b / o.b, hi)
    }

    /// Centroid (centre-of-gravity) defuzzification,
    /// `(a + b + c) / 3` for a triangle.
    pub fn centroid(self) -> f64 {
        // Divide first: a + b + c overflows for a crisp
        // 1e308 triangle whose centroid is 1e308.
        self.a / 3.0 + self.b / 3.0 + self.c / 3.0
    }

    /// Mean-of-maxima defuzzification (the core point).
    pub fn mean_of_maxima(self) -> f64 {
        self.b
    }

    /// Graded-mean integration value `(a + 4b + c) / 6`.
    pub fn graded_mean(self) -> f64 {
        self.a / 6.0 + self.b / 3.0 * 2.0 + self.c / 6.0
    }

    pub fn support_width(self) -> f64 {
        self.c - self.a
    }

    /// Possibility that `self ≥ o` (Dubois–Prade): 1 when
    /// the core of self is at/above o's core, else the
    /// height of the overlap of self's right slope with
    /// o's left slope.
    pub fn possibility_ge(self, o: Self) -> f64 {
        if !self.valid() || !o.valid() {
            return 0.0;
        }
        if self.b >= o.b {
            return 1.0;
        }
        // Scale by the largest endpoint magnitude before
        // differencing: raw differences overflow at
        // opposite extremes, and halving flushed subnormal
        // supports to zero (ratio read 0 for 2/3, proof25).
        let m = [self.a, self.b, self.c, o.a, o.b, o.c]
            .iter()
            .fold(0.0f64, |s, v| s.max(v.abs()));
        if m == 0.0 {
            return 0.0;
        }
        let denom = (o.b / m - o.a / m) + (self.c / m - self.b / m);
        if denom <= 0.0 {
            return 0.0;
        }
        ((self.c / m - o.a / m) / denom).clamp(0.0, 1.0)
    }
}

/// Trapezoidal fuzzy number `(a, b, c, d)`, `a ≤ b ≤ c ≤ d`:
/// membership 1 on the core `[b, c]`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrapezoidalFuzzy {
    pub a: f64,
    pub b: f64,
    pub c: f64,
    pub d: f64,
}

impl TrapezoidalFuzzy {
    pub fn new(a: f64, b: f64, c: f64, d: f64) -> Option<Self> {
        if [a, b, c, d].iter().all(|v| fin(*v)) && a <= b && b <= c && c <= d {
            Some(Self { a, b, c, d })
        } else {
            None
        }
    }

    fn valid(self) -> bool {
        [self.a, self.b, self.c, self.d].iter().all(|v| fin(*v))
            && self.a <= self.b
            && self.b <= self.c
            && self.c <= self.d
    }

    pub fn membership(self, x: f64) -> f64 {
        if !self.valid() || !fin(x) || x < self.a || x > self.d {
            return 0.0;
        }
        if (self.b..=self.c).contains(&x) {
            return 1.0;
        }
        // Scaled ratio, as in TriangularFuzzy::membership.
        let m = x
            .abs()
            .max(self.a.abs())
            .max(self.b.abs())
            .max(self.c.abs())
            .max(self.d.abs());
        if m == 0.0 {
            return 1.0;
        }
        if x < self.b {
            (x / m - self.a / m) / (self.b / m - self.a / m)
        } else {
            (self.d / m - x / m) / (self.d / m - self.c / m)
        }
    }

    pub fn alpha_cut(self, alpha: f64) -> Option<(f64, f64)> {
        if !self.valid() || !fin(alpha) || !(0.0..=1.0).contains(&alpha) {
            return None;
        }
        Some((
            self.a * (1.0 - alpha) + self.b * alpha,
            self.d * (1.0 - alpha) + self.c * alpha,
        ))
    }

    pub fn add(self, o: Self) -> Option<Self> {
        if !self.valid() || !o.valid() {
            return None;
        }
        Self::new(self.a + o.a, self.b + o.b, self.c + o.c, self.d + o.d)
    }

    pub fn sub(self, o: Self) -> Option<Self> {
        if !self.valid() || !o.valid() {
            return None;
        }
        Self::new(self.a - o.d, self.b - o.c, self.c - o.b, self.d - o.a)
    }

    /// Exact centroid of the trapezoid membership polygon.
    pub fn centroid(self) -> f64 {
        // Polygon (a,0) (b,1) (c,1) (d,0); shoelace centroid,
        // scaled by the largest endpoint: unscaled cross
        // terms overflow to inf - inf = NaN at 1e308.
        let scale = [self.a, self.b, self.c, self.d]
            .iter()
            .fold(0.0f64, |s, v| s.max(v.abs()));
        if scale == 0.0 {
            return 0.0;
        }
        let pts = [
            (self.a / scale, 0.0),
            (self.b / scale, 1.0),
            (self.c / scale, 1.0),
            (self.d / scale, 0.0),
        ];
        let mut area2 = 0.0;
        let mut cx = 0.0;
        for i in 0..4 {
            let (x1, y1) = pts[i];
            let (x2, y2) = pts[(i + 1) % 4];
            let cross = x1 * y2 - x2 * y1;
            area2 += cross;
            cx += (x1 + x2) * cross;
        }
        if area2 == 0.0 {
            // Degenerate (crisp) trapezoid.
            return self.b;
        }
        cx / (3.0 * area2) * scale
    }
}

// ---------- Exact combinatorics ----------

/// Stirling numbers of the second kind S(n, k): partitions
/// of n labelled items into k non-empty unlabelled groups.
/// Exact in `u128`; `None` on overflow / oversized n.
pub fn stirling_second(n: u32, k: u32) -> Option<u128> {
    if n > MAX_COMBINATORIC_N || k > n {
        return if k == 0 && n == 0 { Some(1) } else { None };
    }
    if k == 0 {
        return Some(u128::from(n == 0));
    }
    let mut row = vec![0u128; (k + 1) as usize];
    row[0] = 1;
    for i in 1..=n {
        let hi = i.min(k);
        // Only j that can still reach k in the remaining
        // steps: smaller entries (huge near the diagonal,
        // e.g. S(100, 50) while computing S(100, 99) = 4950)
        // overflowed the whole computation.
        let lo = k.saturating_sub(n - i).max(1);
        for j in (lo..=hi).rev() {
            row[j as usize] = row[j as usize]
                .checked_mul(j as u128)?
                .checked_add(row[(j - 1) as usize])?;
        }
        row[0] = 0;
    }
    Some(row[k as usize])
}

/// Unsigned Stirling numbers of the first kind |s(n, k)|:
/// permutations of n with k cycles.
pub fn stirling_first_unsigned(n: u32, k: u32) -> Option<u128> {
    if n > MAX_COMBINATORIC_N || k > n {
        return if k == 0 && n == 0 { Some(1) } else { None };
    }
    if k == 0 {
        return Some(u128::from(n == 0));
    }
    let mut row = vec![0u128; (k + 1) as usize];
    row[0] = 1;
    for i in 1..=n {
        let hi = i.min(k);
        // Same near-diagonal pruning as stirling_second.
        let lo = k.saturating_sub(n - i).max(1);
        for j in (lo..=hi).rev() {
            row[j as usize] = row[j as usize]
                .checked_mul((i - 1) as u128)?
                .checked_add(row[(j - 1) as usize])?;
        }
        row[0] = 0;
    }
    Some(row[k as usize])
}

/// Bell number B(n): total partitions of an n-set.
pub fn bell_number(n: u32) -> Option<u128> {
    if n > MAX_COMBINATORIC_N {
        return None;
    }
    if n == 0 {
        return Some(1);
    }
    // Bell triangle.
    let mut row = vec![1u128];
    for _ in 1..=n {
        let mut next = Vec::with_capacity(row.len() + 1);
        next.push(*row.last()?);
        for &v in &row {
            next.push(next.last()?.checked_add(v)?);
        }
        row = next;
    }
    Some(row[0])
}

/// Catalan number C(n) = binom(2n, n) / (n + 1), exact.
pub fn catalan_number(n: u32) -> Option<u128> {
    if n > MAX_COMBINATORIC_N {
        return None;
    }
    // Multiplicative form with division at each step to
    // stay integral: C(i) = C(i-1) * 2(2i-1) / (i+1).
    let mut c: u128 = 1;
    for i in 1..=n {
        // Divide out gcd factors before multiplying: the
        // raw product overflows at n = 69 although C(69)
        // itself fits in u128.
        let mut num = 2 * (2 * i as u128 - 1);
        let mut den = i as u128 + 1;
        let g = gcd_u128(num, den);
        num /= g;
        den /= g;
        let g = gcd_u128(c, den);
        c /= g;
        den /= g;
        debug_assert_eq!(den, 1);
        c = c.checked_mul(num)?;
    }
    Some(c)
}

/// Integer partition count p(n) by coin-change DP
/// (order-independent), exact in `u128`.
pub fn partition_count(n: u32) -> Option<u128> {
    if n > MAX_COMBINATORIC_N {
        return None;
    }
    let n = n as usize;
    let mut dp = vec![0u128; n + 1];
    dp[0] = 1;
    for coin in 1..=n {
        for amt in coin..=n {
            dp[amt] = dp[amt].checked_add(dp[amt - coin])?;
        }
    }
    Some(dp[n])
}

/// Derangements !n: permutations with no fixed point.
pub fn derangements(n: u32) -> Option<u128> {
    if n > MAX_COMBINATORIC_N {
        return None;
    }
    let (mut prev2, mut prev1) = (1u128, 0u128); // !0, !1
    if n == 0 {
        return Some(prev2);
    }
    if n == 1 {
        return Some(prev1);
    }
    for i in 2..=n {
        let cur = (i as u128 - 1).checked_mul(prev1.checked_add(prev2)?)?;
        prev2 = prev1;
        prev1 = cur;
    }
    Some(prev1)
}

/// Eulerian number A(n, m): permutations of n with m
/// ascents, `0 ≤ m < n` (A(0,0) = 1).
pub fn eulerian_number(n: u32, m: u32) -> Option<u128> {
    if n > MAX_COMBINATORIC_N {
        return None;
    }
    if n == 0 {
        return (m == 0).then_some(1);
    }
    if m >= n {
        return None;
    }
    // Symmetry A(n, m) = A(n, n-1-m), then prune the DP to
    // columns that can still reach m: the full row's middle
    // entries overflow around n = 35 even when the asked-for
    // edge entry is 1.
    let m = m.min(n - 1 - m);
    let mut row = vec![1u128]; // n = 1
    for i in 2..=n {
        let hi = (i - 1).min(m) as usize;
        let mut next = vec![0u128; hi + 1];
        for j in 0..=hi {
            let mut v = 0u128;
            if j < row.len() {
                v = v.checked_add((j as u128 + 1).checked_mul(row[j])?)?;
            }
            if j > 0 && j - 1 < row.len() {
                v = v.checked_add((i as u128 - j as u128).checked_mul(row[j - 1])?)?;
            }
            next[j] = v;
        }
        row = next;
    }
    row.get(m as usize).copied()
}

/// Exact harmonic number H(n) as a reduced fraction
/// `(num, den)`, capped where `u128` stays exact.
pub fn harmonic_fraction(n: u32) -> Option<(u128, u128)> {
    if n == 0 || n > 34 {
        return None;
    }
    let (mut num, mut den) = (0u128, 1u128);
    for i in 1..=n as u128 {
        num = num.checked_mul(i)?.checked_add(den)?;
        den = den.checked_mul(i)?;
        let g = gcd_i128(num as i128, den as i128) as u128;
        if g > 1 {
            num /= g;
            den /= g;
        }
    }
    Some((num, den))
}

// ---------- String metrics ----------

fn metric_chars(s: &str) -> Option<Vec<char>> {
    // Collect at most cap + 1 chars: collecting the whole
    // input first made a hostile megabyte string allocate
    // 4 bytes per char just to be refused.
    let chars: Vec<char> = s.chars().take(MAX_METRIC_CHARS + 1).collect();
    (chars.len() <= MAX_METRIC_CHARS).then_some(chars)
}

/// Levenshtein edit distance (insert/delete/substitute).
pub fn levenshtein(a: &str, b: &str) -> Option<usize> {
    let a = metric_chars(a)?;
    let b = metric_chars(b)?;
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    Some(prev[b.len()])
}

/// Damerau–Levenshtein distance (optimal string alignment
/// variant: adjacent transposition costs 1).
pub fn damerau_levenshtein(a: &str, b: &str) -> Option<usize> {
    let a = metric_chars(a)?;
    let b = metric_chars(b)?;
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, v) in d[0].iter_mut().enumerate() {
        *v = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    Some(d[n][m])
}

/// Jaro similarity in `[0, 1]`.
pub fn jaro(a: &str, b: &str) -> Option<f64> {
    let a = metric_chars(a)?;
    let b = metric_chars(b)?;
    if a.is_empty() && b.is_empty() {
        return Some(1.0);
    }
    if a.is_empty() || b.is_empty() {
        return Some(0.0);
    }
    let window = (a.len().max(b.len()) / 2).saturating_sub(1);
    let mut a_matched = vec![false; a.len()];
    let mut b_matched = vec![false; b.len()];
    let mut matches = 0usize;
    for i in 0..a.len() {
        let lo = i.saturating_sub(window);
        let hi = (i + window + 1).min(b.len());
        for j in lo..hi {
            if !b_matched[j] && a[i] == b[j] {
                a_matched[i] = true;
                b_matched[j] = true;
                matches += 1;
                break;
            }
        }
    }
    if matches == 0 {
        return Some(0.0);
    }
    let mut transpositions = 0usize;
    let mut j = 0usize;
    for i in 0..a.len() {
        if a_matched[i] {
            while !b_matched[j] {
                j += 1;
            }
            if a[i] != b[j] {
                transpositions += 1;
            }
            j += 1;
        }
    }
    let m = matches as f64;
    Some((m / a.len() as f64 + m / b.len() as f64 + (m - transpositions as f64 / 2.0) / m) / 3.0)
}

/// Jaro–Winkler similarity (prefix boost up to 4 chars,
/// applied only when Jaro > 0.7, standard parameters).
pub fn jaro_winkler(a: &str, b: &str) -> Option<f64> {
    let j = jaro(a, b)?;
    if j <= 0.7 {
        return Some(j);
    }
    let prefix = a
        .chars()
        .zip(b.chars())
        .take(4)
        .take_while(|(x, y)| x == y)
        .count();
    Some(j + prefix as f64 * 0.1 * (1.0 - j))
}

/// Longest common subsequence, returned as a string.
pub fn longest_common_subsequence(a: &str, b: &str) -> Option<String> {
    let a = metric_chars(a)?;
    let b = metric_chars(b)?;
    let (n, m) = (a.len(), b.len());
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in 1..=n {
        for j in 1..=m {
            dp[i][j] = if a[i - 1] == b[j - 1] {
                dp[i - 1][j - 1] + 1
            } else {
                dp[i - 1][j].max(dp[i][j - 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (n, m);
    while i > 0 && j > 0 {
        if a[i - 1] == b[j - 1] {
            out.push(a[i - 1]);
            i -= 1;
            j -= 1;
        } else if dp[i - 1][j] >= dp[i][j - 1] {
            i -= 1;
        } else {
            j -= 1;
        }
    }
    out.reverse();
    Some(out.into_iter().collect())
}

/// Hamming distance; `None` for unequal lengths.
pub fn hamming_distance(a: &str, b: &str) -> Option<usize> {
    let a = metric_chars(a)?;
    let b = metric_chars(b)?;
    if a.len() != b.len() {
        return None;
    }
    Some(a.iter().zip(&b).filter(|(x, y)| x != y).count())
}

/// Normalised similarity `1 - lev/max_len` in `[0, 1]`.
pub fn edit_similarity(a: &str, b: &str) -> Option<f64> {
    let dist = levenshtein(a, b)?;
    let max_len = a.chars().count().max(b.chars().count());
    if max_len == 0 {
        return Some(1.0);
    }
    Some(1.0 - dist as f64 / max_len as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-9, "{a} != {b}");
    }

    fn vec_close(a: [f64; 3], b: [f64; 3]) {
        for i in 0..3 {
            close(a[i], b[i]);
        }
    }

    #[test]
    fn quaternion_quarter_turn_about_z() {
        let q = Quaternion::from_axis_angle([0.0, 0.0, 2.0], std::f64::consts::FRAC_PI_2).unwrap();
        vec_close(q.rotate_vec([1.0, 0.0, 0.0]).unwrap(), [0.0, 1.0, 0.0]);
        vec_close(q.rotate_vec([0.0, 1.0, 0.0]).unwrap(), [-1.0, 0.0, 0.0]);
        // Scaled quaternion rotates the same.
        let scaled = q.scale(5.0).unwrap();
        vec_close(scaled.rotate_vec([1.0, 0.0, 0.0]).unwrap(), [0.0, 1.0, 0.0]);
    }

    #[test]
    fn quaternion_composition_order() {
        let qz = Quaternion::from_axis_angle([0.0, 0.0, 1.0], std::f64::consts::FRAC_PI_2).unwrap();
        let qx = Quaternion::from_axis_angle([1.0, 0.0, 0.0], std::f64::consts::FRAC_PI_2).unwrap();
        // qz after qx: (0,1,0) -> qx -> (0,0,1) -> qz -> (0,0,1)
        vec_close(
            qz.mul(qx).rotate_vec([0.0, 1.0, 0.0]).unwrap(),
            [0.0, 0.0, 1.0],
        );
        // qx after qz: (0,1,0) -> qz -> (-1,0,0) -> qx -> (-1,0,0)
        vec_close(
            qx.mul(qz).rotate_vec([0.0, 1.0, 0.0]).unwrap(),
            [-1.0, 0.0, 0.0],
        );
    }

    #[test]
    fn quaternion_inverse_and_norm() {
        let q = Quaternion::new(1.0, 2.0, 3.0, 4.0).unwrap();
        close(q.norm_sq(), 30.0);
        let prod = q.mul(q.inverse().unwrap());
        close(prod.w, 1.0);
        close(prod.x, 0.0);
        close(prod.y, 0.0);
        close(prod.z, 0.0);
        assert!(Quaternion::new(0.0, 0.0, 0.0, 0.0)
            .unwrap()
            .inverse()
            .is_none());
        assert!(Quaternion::new(f64::NAN, 0.0, 0.0, 0.0).is_none());
        assert!(Quaternion::from_axis_angle([0.0, 0.0, 0.0], 1.0).is_none());
    }

    #[test]
    fn quaternion_axis_angle_roundtrip() {
        let axis = [1.0, 2.0, 3.0];
        let q = Quaternion::from_axis_angle(axis, 1.1).unwrap();
        let (ax, ang) = q.to_axis_angle().unwrap();
        close(ang, 1.1);
        let n = (14.0f64).sqrt();
        vec_close(ax, [1.0 / n, 2.0 / n, 3.0 / n]);
        // -q folds to the same axis/angle.
        let (ax2, ang2) = q.scale(-1.0).unwrap().to_axis_angle().unwrap();
        vec_close(ax2, ax);
        close(ang2, ang);
        let (ax3, ang3) = Quaternion::identity().to_axis_angle().unwrap();
        vec_close(ax3, [1.0, 0.0, 0.0]);
        close(ang3, 0.0);
    }

    #[test]
    fn quaternion_euler_roundtrip() {
        let q = Quaternion::from_euler_zyx(0.3, -0.2, 1.0).unwrap();
        let (r, p, y) = q.to_euler_zyx().unwrap();
        close(r, 0.3);
        close(p, -0.2);
        close(y, 1.0);
        // Pure yaw 90° sends x to y.
        let yaw = Quaternion::from_euler_zyx(0.0, 0.0, std::f64::consts::FRAC_PI_2).unwrap();
        vec_close(yaw.rotate_vec([1.0, 0.0, 0.0]).unwrap(), [0.0, 1.0, 0.0]);
    }

    #[test]
    fn quaternion_matrix_roundtrip() {
        let q = Quaternion::from_axis_angle([0.2, -0.5, 0.84], 2.0).unwrap();
        let m = q.to_rotation_matrix().unwrap();
        let back = Quaternion::from_rotation_matrix(m).unwrap();
        close(q.angular_distance(back).unwrap(), 0.0);
        // Matrix acts like rotate_vec.
        let v = [1.0, 2.0, 3.0];
        let mv = [
            m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
            m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
            m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
        ];
        vec_close(mv, q.rotate_vec(v).unwrap());
        // 180° rotations hit the diagonal branches.
        for axis in [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]] {
            let half = Quaternion::from_axis_angle(axis, std::f64::consts::PI).unwrap();
            let back =
                Quaternion::from_rotation_matrix(half.to_rotation_matrix().unwrap()).unwrap();
            close(half.angular_distance(back).unwrap(), 0.0);
        }
    }

    #[test]
    fn quaternion_slerp_and_pow() {
        let a = Quaternion::identity();
        let b = Quaternion::from_axis_angle([0.0, 0.0, 1.0], std::f64::consts::PI).unwrap();
        let mid = a.slerp(b, 0.5).unwrap();
        vec_close(mid.rotate_vec([1.0, 0.0, 0.0]).unwrap(), [0.0, 1.0, 0.0]);
        vec_close(
            a.slerp(b, 0.0)
                .unwrap()
                .rotate_vec([1.0, 0.0, 0.0])
                .unwrap(),
            [1.0, 0.0, 0.0],
        );
        // t clamps.
        close(a.slerp(b, 7.0).unwrap().angular_distance(b).unwrap(), 0.0);
        let half = b.powf(0.5).unwrap();
        vec_close(half.rotate_vec([1.0, 0.0, 0.0]).unwrap(), [0.0, 1.0, 0.0]);
        close(a.angular_distance(b).unwrap(), std::f64::consts::PI);
    }

    #[test]
    fn quaternion_angular_velocity_integration() {
        // Spin about z at π/2 rad/s for 1 s from identity.
        let q = Quaternion::identity()
            .integrate_angular_velocity([0.0, 0.0, std::f64::consts::FRAC_PI_2], 1.0)
            .unwrap();
        vec_close(q.rotate_vec([1.0, 0.0, 0.0]).unwrap(), [0.0, 1.0, 0.0]);
        // Two half steps agree with one full step.
        let step = Quaternion::identity()
            .integrate_angular_velocity([0.0, 0.0, std::f64::consts::FRAC_PI_2], 0.5)
            .unwrap()
            .integrate_angular_velocity([0.0, 0.0, std::f64::consts::FRAC_PI_2], 0.5)
            .unwrap();
        close(q.angular_distance(step).unwrap(), 0.0);
    }

    #[test]
    fn dual_derivatives_are_exact() {
        // f(x) = x^3 - 2x + sin(x); f'(2) = 12 - 2 + cos(2)
        let (v, d) = derivative_of(|x| x.powi(3)?.sub(x.scale(2.0)?)?.add(x.sin()?), 2.0).unwrap();
        close(v, 8.0 - 4.0 + 2.0f64.sin());
        close(d, 10.0 + 2.0f64.cos());
        // f(x) = exp(x^2) / ln(x) at x = e
        let e = std::f64::consts::E;
        let (v, d) = derivative_of(|x| x.powi(2)?.exp()?.div(x.ln()?), e).unwrap();
        close(v, (e * e).exp());
        // quotient: (2e*exp(e^2)*1 - exp(e^2)/e) / 1
        close(d, (e * e).exp() * (2.0 * e - 1.0 / e));
    }

    #[test]
    fn dual_elementary_functions() {
        let x = Dual::variable(0.5).unwrap();
        close(x.tan().unwrap().d, 1.0 / 0.5f64.cos().powi(2));
        close(x.asin().unwrap().d, 1.0 / (1.0f64 - 0.25).sqrt());
        close(x.atan().unwrap().d, 1.0 / 1.25);
        close(x.tanh().unwrap().d, 1.0 - 0.5f64.tanh().powi(2));
        close(x.sqrt().unwrap().d, 1.0 / (2.0 * 0.5f64.sqrt()));
        close(x.powf(2.5).unwrap().d, 2.5 * 0.5f64.powf(1.5));
        close(x.log10().unwrap().d, 1.0 / (0.5 * std::f64::consts::LN_10));
        // x^x at 2: derivative x^x (ln x + 1) = 4 (ln2 + 1)
        let two = Dual::variable(2.0).unwrap();
        close(two.pow_dual(two).unwrap().d, 4.0 * (2.0f64.ln() + 1.0));
        assert!(Dual::variable(-1.0).unwrap().ln().is_none());
        assert!(Dual::variable(0.0).unwrap().recip().is_none());
        assert!(Dual::variable(2.0).unwrap().asin().is_none());
    }

    #[test]
    fn dual_gradient_and_directional() {
        // f(x,y) = x^2 y + sin(y); grad at (3, 0) = (0, 9 + 1)
        let f = |p: &[Dual]| p[0].powi(2)?.mul(p[1])?.add(p[1].sin()?);
        let (v, g) = gradient_of(f, &[3.0, 0.0]).unwrap();
        close(v, 0.0);
        close(g[0], 0.0);
        close(g[1], 10.0);
        let (_, dd) = directional_derivative(f, &[3.0, 0.0], &[1.0, 1.0]).unwrap();
        close(dd, 10.0);
        assert!(gradient_of(f, &[]).is_none());
        assert!(gradient_of(f, &[f64::NAN, 0.0]).is_none());
    }

    #[test]
    fn modular_basics() {
        assert_eq!(mod_norm(-3, 7), Some(4));
        assert_eq!(mod_add(5, 4, 7), Some(2));
        assert_eq!(mod_sub(2, 5, 7), Some(4));
        assert_eq!(mod_mul(6, 6, 7), Some(1));
        assert_eq!(mod_pow(2, 10, 1000), Some(24));
        assert_eq!(mod_pow(3, 0, 7), Some(1));
        assert_eq!(mod_inverse(3, 7), Some(5));
        assert_eq!(mod_inverse(2, 4), None);
        assert_eq!(mod_inverse(-1, 7), Some(6));
        assert_eq!(mod_add(1, 1, 1), None);
        // Fermat little theorem.
        assert_eq!(mod_pow(5, 96, 97), Some(1));
    }

    #[test]
    fn extended_gcd_bezout() {
        let (g, x, y) = extended_gcd(30, 18);
        assert_eq!(g, 6);
        assert_eq!(30 * x + 18 * y, 6);
        let (g, x, y) = extended_gcd(-7, 0);
        assert_eq!(g, 7);
        assert_eq!(-7 * x, 7);
        let _ = y;
    }

    #[test]
    fn linear_congruence_solutions() {
        // 6x ≡ 4 (mod 10): x = 4, 9
        assert_eq!(linear_congruence(6, 4, 10), Some((4, 5, 2)));
        assert_eq!(linear_congruence(6, 3, 10), None);
        // 3x ≡ 6 (mod 7): x = 2
        assert_eq!(linear_congruence(3, 6, 7), Some((2, 7, 1)));
        // 0x ≡ 0 (mod 5): everything
        assert_eq!(linear_congruence(0, 0, 5), Some((0, 1, 5)));
    }

    #[test]
    fn orders_and_carmichael() {
        assert_eq!(multiplicative_order(2, 7), Some(3));
        assert_eq!(multiplicative_order(3, 7), Some(6));
        assert_eq!(multiplicative_order(2, 4), None);
        assert_eq!(carmichael_lambda(8), Some(2));
        assert_eq!(carmichael_lambda(15), Some(4));
        assert_eq!(carmichael_lambda(7), Some(6));
        // a^lambda = 1 mod n for coprime a.
        assert_eq!(mod_pow(2, carmichael_lambda(15).unwrap(), 15), Some(1));
    }

    #[test]
    fn tonelli_shanks_roots() {
        // 5^2 = 25 ≡ 4 mod 7; smaller root is 2? 2^2=4 yes.
        assert_eq!(mod_sqrt_prime(4, 7), Some(2));
        // p ≡ 1 mod 4 path: 3^2=9 mod 13, smaller root 3? 10^2=100≡9, so 3.
        assert_eq!(mod_sqrt_prime(9, 13), Some(3));
        // 2 is a residue mod 17 (6^2=36≡2); smaller root 6.
        assert_eq!(mod_sqrt_prime(2, 17), Some(6));
        // 3 is a non-residue mod 7.
        assert_eq!(mod_sqrt_prime(3, 7), None);
        assert_eq!(mod_sqrt_prime(0, 7), Some(0));
        assert_eq!(mod_sqrt_prime(4, 9), None); // not prime
        assert_eq!(legendre_symbol(2, 7), Some(1));
        assert_eq!(legendre_symbol(3, 7), Some(-1));
        assert_eq!(legendre_symbol(14, 7), Some(0));
        for a in 0..50 {
            if let Some(r) = mod_sqrt_prime(a, 101) {
                assert_eq!(mod_mul(r, r, 101), Some((a % 101) as u64));
            }
        }
    }

    #[test]
    fn primitive_roots_and_residues() {
        assert_eq!(primitive_root_prime(7), Some(3));
        assert_eq!(primitive_root_prime(5), Some(2));
        assert_eq!(primitive_root_prime(2), Some(1));
        assert_eq!(primitive_root_prime(9), None);
        let g = primitive_root_prime(101).unwrap();
        assert_eq!(multiplicative_order(g, 101), Some(100));
        assert_eq!(quadratic_residues(7), Some(vec![0, 1, 2, 4]));
        assert_eq!(quadratic_residues(1), None);
    }

    #[test]
    fn diophantine_and_frobenius() {
        let s = linear_diophantine(6, 10, 4).unwrap();
        for t in -3..=3 {
            assert_eq!(6 * (s.x0 + s.dx * t) + 10 * (s.y0 + s.dy * t), 4);
        }
        assert!(linear_diophantine(6, 10, 3).is_none());
        assert!(linear_diophantine(0, 0, 0).is_none());
        assert_eq!(frobenius_number(6, 35), Some(6 * 35 - 41));
        assert_eq!(frobenius_number(4, 6), None);
        // McNugget: 6, 9, 20 not pairwise; 6 & 35 largest gap 169.
        assert_eq!(frobenius_number(3, 5), Some(7));
    }

    #[test]
    fn coin_change_optimal_vs_greedy() {
        let us = [1, 5, 10, 25];
        let (n, coins) = optimal_change(&us, 41).unwrap();
        assert_eq!(n, 4);
        assert_eq!(coins, vec![25, 10, 5, 1]);
        assert_eq!(coin_system_is_canonical(&us), Some(true));
        // Classic non-canonical system.
        let weird = [1, 3, 4];
        assert_eq!(greedy_change(&weird, 6).unwrap().len(), 3);
        assert_eq!(optimal_change(&weird, 6).unwrap().0, 2);
        assert_eq!(coin_system_is_canonical(&weird), Some(false));
        assert!(optimal_change(&[5, 10], 7).is_none());
        assert!(greedy_change(&[5, 10], 7).is_none());
        assert_eq!(optimal_change(&us, 0), Some((0, vec![])));
        assert!(coin_system_is_canonical(&[5, 10]).is_none());
    }

    #[test]
    fn knapsack_and_subset_sum() {
        let (value, chosen) = knapsack01(&[2, 3, 4, 5], &[3, 4, 5, 6], 5).unwrap();
        assert_eq!(value, 7);
        assert_eq!(chosen, vec![0, 1]);
        let (value, chosen) = knapsack01(&[10], &[5], 5).unwrap();
        assert_eq!((value, chosen.len()), (0, 0));
        assert!(knapsack01(&[1], &[1, 2], 5).is_none());
        assert_eq!(subset_sum(&[3, 34, 4, 12, 5, 2], 9), Some(vec![2, 4]));
        assert!(subset_sum(&[2, 4], 3).is_none());
        assert_eq!(subset_sum(&[5], 0), Some(vec![]));
        let side = equal_partition(&[1, 5, 11, 5]).unwrap();
        assert_eq!(side.iter().map(|&i| [1, 5, 11, 5][i]).sum::<u64>(), 11);
        assert!(equal_partition(&[1, 2, 3, 5]).is_none());
    }

    #[test]
    fn longest_increasing_subsequence_works() {
        // Length 4 is optimal; several witnesses exist
        // ([2,5,7,101] and [2,3,7,101] among them).
        let lis =
            longest_increasing_subsequence(&[10.0, 9.0, 2.0, 5.0, 3.0, 7.0, 101.0, 18.0]).unwrap();
        assert_eq!(lis.len(), 4);
        assert!(lis.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(longest_increasing_subsequence(&[]), Some(vec![]));
        assert_eq!(
            longest_increasing_subsequence(&[3.0, 2.0, 1.0]),
            Some(vec![3.0])
        );
        assert!(longest_increasing_subsequence(&[f64::NAN]).is_none());
    }

    #[test]
    fn simplex_textbook_problem() {
        // max 3x + 5y s.t. x ≤ 4, 2y ≤ 12, 3x + 2y ≤ 18
        // Optimum x=2, y=6, objective 36 (CLRS example).
        let sol = simplex_max(
            &[3.0, 5.0],
            &[vec![1.0, 0.0], vec![0.0, 2.0], vec![3.0, 2.0]],
            &[4.0, 12.0, 18.0],
        )
        .unwrap();
        assert_eq!(sol.status, LpStatus::Optimal);
        close(sol.objective, 36.0);
        close(sol.x[0], 2.0);
        close(sol.x[1], 6.0);
        close(sol.slack[0], 2.0);
        close(sol.slack[1], 0.0);
        close(sol.slack[2], 0.0);
        // Shadow prices: constraint 2 worth 1.5/unit
        // (y = b2/2, objective gain 5/2 - (3/2)(2/3)... )
        // verified by perturbation below instead.
        let bumped = simplex_max(
            &[3.0, 5.0],
            &[vec![1.0, 0.0], vec![0.0, 2.0], vec![3.0, 2.0]],
            &[4.0, 13.0, 18.0],
        )
        .unwrap();
        close(bumped.objective - sol.objective, sol.shadow_prices[1]);
    }

    #[test]
    fn simplex_unbounded_and_degenerate() {
        // max x s.t. -x ≤ 5: unbounded.
        let sol = simplex_max(&[1.0], &[vec![-1.0]], &[5.0]).unwrap();
        assert_eq!(sol.status, LpStatus::Unbounded);
        // Degenerate: max x+y s.t. x+y ≤ 1, x ≤ 1, y ≤ 1.
        let sol = simplex_max(
            &[1.0, 1.0],
            &[vec![1.0, 1.0], vec![1.0, 0.0], vec![0.0, 1.0]],
            &[1.0, 1.0, 1.0],
        )
        .unwrap();
        assert_eq!(sol.status, LpStatus::Optimal);
        close(sol.objective, 1.0);
        // Malformed inputs.
        assert!(simplex_max(&[1.0], &[vec![1.0]], &[-1.0]).is_none());
        assert!(simplex_max(&[], &[], &[]).is_none());
        assert!(simplex_max(&[f64::NAN], &[vec![1.0]], &[1.0]).is_none());
        // Zero objective: optimum 0 at origin.
        let sol = simplex_max(&[0.0, 0.0], &[vec![1.0, 1.0]], &[3.0]).unwrap();
        close(sol.objective, 0.0);
    }

    #[test]
    fn fuzzy_triangular_arithmetic() {
        let a = TriangularFuzzy::new(1.0, 2.0, 3.0).unwrap();
        let b = TriangularFuzzy::new(2.0, 3.0, 4.0).unwrap();
        assert_eq!(
            a.add(b).unwrap(),
            TriangularFuzzy::new(3.0, 5.0, 7.0).unwrap()
        );
        assert_eq!(
            a.sub(b).unwrap(),
            TriangularFuzzy::new(-3.0, -1.0, 1.0).unwrap()
        );
        assert_eq!(
            a.mul(b).unwrap(),
            TriangularFuzzy::new(2.0, 6.0, 12.0).unwrap()
        );
        close(a.membership(1.5), 0.5);
        close(a.membership(2.0), 1.0);
        close(a.membership(2.5), 0.5);
        close(a.membership(5.0), 0.0);
        assert_eq!(a.alpha_cut(0.5), Some((1.5, 2.5)));
        close(a.centroid(), 2.0);
        close(a.graded_mean(), 2.0);
        assert!(TriangularFuzzy::new(3.0, 2.0, 1.0).is_none());
        assert!(a
            .div(TriangularFuzzy::new(-1.0, 0.0, 1.0).unwrap())
            .is_none());
        let q = b.div(a).unwrap();
        close(q.b, 1.5);
    }

    #[test]
    fn fuzzy_possibility_and_trapezoid() {
        let small = TriangularFuzzy::new(0.0, 1.0, 2.0).unwrap();
        let big = TriangularFuzzy::new(2.0, 3.0, 4.0).unwrap();
        close(big.possibility_ge(small), 1.0);
        close(small.possibility_ge(big), 0.0);
        let overlap = TriangularFuzzy::new(1.0, 2.0, 3.0).unwrap();
        // (3-0)/((1-0)+(3-2)) capped... core 2 >= 1 so 1.
        close(overlap.possibility_ge(small), 1.0);
        let t = TrapezoidalFuzzy::new(0.0, 1.0, 3.0, 4.0).unwrap();
        close(t.membership(2.0), 1.0);
        close(t.membership(0.5), 0.5);
        close(t.centroid(), 2.0);
        assert_eq!(t.alpha_cut(1.0), Some((1.0, 3.0)));
        let crisp = TrapezoidalFuzzy::new(2.0, 2.0, 2.0, 2.0).unwrap();
        close(crisp.centroid(), 2.0);
    }

    #[test]
    fn combinatorics_known_values() {
        assert_eq!(stirling_second(5, 2), Some(15));
        assert_eq!(stirling_second(5, 3), Some(25));
        assert_eq!(stirling_second(0, 0), Some(1));
        assert_eq!(stirling_first_unsigned(4, 2), Some(11));
        assert_eq!(stirling_first_unsigned(4, 1), Some(6));
        assert_eq!(bell_number(5), Some(52));
        assert_eq!(bell_number(0), Some(1));
        assert_eq!(catalan_number(5), Some(42));
        assert_eq!(catalan_number(10), Some(16796));
        assert_eq!(partition_count(10), Some(42));
        assert_eq!(partition_count(20), Some(627));
        assert_eq!(partition_count(0), Some(1));
        assert_eq!(derangements(4), Some(9));
        assert_eq!(derangements(5), Some(44));
        assert_eq!(eulerian_number(4, 1), Some(11));
        assert_eq!(eulerian_number(4, 0), Some(1));
        assert_eq!(eulerian_number(5, 2), Some(66));
        assert_eq!(harmonic_fraction(4), Some((25, 12)));
        assert_eq!(harmonic_fraction(1), Some((1, 1)));
        assert!(harmonic_fraction(0).is_none());
        // Bell = sum of Stirling second row.
        let sum: u128 = (0..=6).map(|k| stirling_second(6, k).unwrap()).sum();
        assert_eq!(sum, bell_number(6).unwrap());
    }

    #[test]
    fn string_metrics_known_values() {
        assert_eq!(levenshtein("kitten", "sitting"), Some(3));
        assert_eq!(levenshtein("", "abc"), Some(3));
        assert_eq!(levenshtein("same", "same"), Some(0));
        // OSA variant: "ca"->"abc" is 3 here (true
        // Damerau-Levenshtein would give 2).
        assert_eq!(damerau_levenshtein("ca", "abc"), Some(3));
        assert_eq!(damerau_levenshtein("ab", "ba"), Some(1));
        assert_eq!(levenshtein("ab", "ba"), Some(2));
        // Classic Jaro example MARTHA/MARHTA = 0.944...
        let j = jaro("MARTHA", "MARHTA").unwrap();
        assert!((j - 0.9444).abs() < 1e-3, "{j}");
        let jw = jaro_winkler("MARTHA", "MARHTA").unwrap();
        assert!(jw > j && jw <= 1.0);
        assert_eq!(jaro("", ""), Some(1.0));
        assert_eq!(jaro("abc", ""), Some(0.0));
        // Length 2 is optimal ("GA", "GC", "AC" all qualify).
        assert_eq!(longest_common_subsequence("AGCAT", "GAC").unwrap().len(), 2);
        assert_eq!(
            longest_common_subsequence("ABCBDAB", "BDCABA")
                .unwrap()
                .len(),
            4
        );
        assert_eq!(hamming_distance("karolin", "kathrin"), Some(3));
        assert!(hamming_distance("abc", "abcd").is_none());
        close(edit_similarity("abc", "abc").unwrap(), 1.0);
        close(edit_similarity("abc", "abd").unwrap(), 2.0 / 3.0);
        // Unicode is char-based, not byte-based.
        assert_eq!(levenshtein("héllo", "hello"), Some(1));
        assert!(levenshtein(&"x".repeat(600), "y").is_none());
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        assert!(mod_pow(u64::MAX, u64::MAX, MAX_MODULUS).is_some());
        assert!(mod_sqrt_prime(i128::MIN, 7).is_some() || mod_sqrt_prime(i128::MIN, 7).is_none());
        assert!(knapsack01(&vec![1; 300], &vec![1; 300], 10).is_none());
        assert!(subset_sum(&[u64::MAX], 1).is_none());
        assert!(optimal_change(&[0], 5).is_none());
        assert!(optimal_change(&[1], MAX_COIN_AMOUNT + 1).is_none());
        assert!(simplex_max(&vec![1.0; 40], &[vec![1.0; 40]], &[1.0]).is_none());
        assert!(stirling_second(1000, 500).is_none()); // overflow, not panic
        assert!(partition_count(1001).is_none());
        let q = Quaternion::new(1e308, 1e308, 0.0, 0.0).unwrap();
        assert!(q.normalized().is_none() || q.normalized().unwrap().is_finite());
    }
}
