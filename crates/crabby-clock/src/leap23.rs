//! Leap-23 depth: fluid and hydraulic timing (Reynolds
//! number and flow regime, pipe transit and residence times,
//! Torricelli draining and orifice flow, Darcy-Weisbach and
//! Hagen-Poiseuille head loss with Haaland/Swamee-Jain/
//! Colebrook friction factors, Manning and Chezy open
//! channels, weirs, venturi/pitot metering, water-hammer
//! wave speed and the Joukowsky surge, vortex shedding);
//! diffusion and separation timing (Fick flux, Einstein
//! mean-squared displacement in 1/2/3 dimensions,
//! Stokes-Einstein and rotational diffusion, membrane lag
//! time and osmotic pressure, Stokes sedimentation,
//! centrifuge RCF and Svedberg pelleting, electrophoretic
//! migration, chromatography retention/selectivity/plate
//! number/resolution with the van Deemter optimum, kinetic
//! theory speeds and Knudsen diffusion); chemical and
//! enzyme kinetics (integrated zero/first/second/nth-order
//! rate laws and half-lives, consecutive and reversible and
//! parallel reactions, Eyring transition-state rates,
//! Michaelis-Menten rates with the integrated equation
//! solved both ways, competitive/noncompetitive/
//! uncompetitive inhibition, Cheng-Prusoff, Hill response,
//! van't Hoff equilibrium shifts, Beer-Lambert); population
//! and epidemic dynamics (exponential/logistic/Gompertz
//! growth, Lotka-Volterra period, Euler-Lotka generation
//! time, SIR/SEIR integration with final-size, peak and
//! herd-threshold results, branching-process extinction,
//! Gompertz-Makeham mortality, Wright-Fisher drift,
//! selection sweeps, Hardy-Weinberg and coalescent times);
//! astrophysical timescales (gravitational-wave chirp mass,
//! inspiral time/frequency/separation and strain, ISCO and
//! photon sphere, Hawking temperature and evaporation,
//! Eddington and Salpeter accretion, free-fall/Jeans/
//! Kelvin-Helmholtz/cooling times, Bondi accretion, Roche
//! and Hill radii, synchrotron/inverse-Compton cooling,
//! gyro/plasma/Alfven scales); and geophysical wave timing
//! (seismic P/S travel and S-P distance, elastic moduli
//! from wave speeds, Gutenberg-Richter recurrence, Omori
//! aftershocks, moment/energy/stress-drop, tsunami and
//! ocean-wave dispersion with a solved wavenumber, seiche
//! periods, Coriolis/inertial/Foucault periods, Rossby and
//! Ekman scales, consolidation and groundwater travel,
//! Brunt-Vaisala period and geostrophic wind).
//!
//! Earlier leaps covered none of these: Leap-22 did
//! pharmacokinetic compartments (not chemical reaction
//! orders or enzyme kinetics), thermal diffusion lengths
//! (not mass diffusion, sedimentation or chromatography),
//! and batteries; Leap-22b did acoustics and radar/sonar
//! ranging (not seismic, tsunami or ocean-wave dispersion);
//! Leap-21 did pulsar spin-down and cosmology (not
//! gravitational-wave inspiral or Hawking evaporation);
//! Leap-20 did relativity and orbital transfers; Leap-18
//! did flow-shop scheduling and periodograms. No earlier
//! leap did hydraulics, population/epidemic dynamics, or
//! population genetics.
//!
//! Everything is pure and deterministic: callers pass
//! physical parameters in SI units (stated per function
//! where a conventional unit such as Svedbergs, RCF, or
//! magnitude is used instead); hostile inputs (oversized
//! slices, non-finite floats, overflow-sized counts,
//! integer arguments near the `i64` extremes — range
//! checks before any cast, so `i64::MIN` is refused, never
//! wrapped) are refused or capped instead of panicking,
//! and every solver loop and list result is bounded.
//! Honest limits: hydraulics uses the standard
//! one-dimensional textbook models (fully developed pipe
//! flow, quasi-steady draining, the elastic water-hammer
//! wave speed without pipe-constraint factors); kinetics
//! assumes well-mixed elementary steps and the
//! Michaelis-Menten steady state; SIR/SEIR results are the
//! deterministic mean-field ODEs, not agent-based forecasts,
//! and the final-size relation assumes a closed population
//! with homogeneous mixing; gravitational-wave inspiral is
//! the leading-order (Newtonian chirp) circular-orbit
//! formula, Hawking figures use the greybody-free textbook
//! constants, and Jeans/Bondi figures carry the usual
//! order-unity convention choices stated on each function;
//! seismic speeds, Omori parameters, and Gutenberg-Richter
//! `a`/`b` values are the caller's regional values, and
//! ocean-wave results are linear (Airy) theory.

/// Gravitational constant, m^3 kg^-1 s^-2 (CODATA 2018).
pub const GRAVITATIONAL_CONSTANT23: f64 = 6.674_30e-11;
/// Speed of light in vacuum, m/s (exact, SI).
pub const SPEED_OF_LIGHT23: f64 = 299_792_458.0;
/// Reduced Planck constant, J s (exact via SI definitions).
pub const HBAR23: f64 = 1.054_571_817e-34;
/// Boltzmann constant, J/K (exact, SI).
pub const BOLTZMANN23: f64 = 1.380_649e-23;
/// Gas constant, J/(mol K) (exact via SI definitions).
pub const GAS_CONSTANT23: f64 = 8.314_462_618_153_24;
/// Elementary charge, C (exact, SI).
pub const ELEMENTARY_CHARGE23: f64 = 1.602_176_634e-19;
/// Vacuum permittivity, F/m (CODATA 2018).
pub const VACUUM_PERMITTIVITY23: f64 = 8.854_187_812_8e-12;
/// Vacuum permeability, H/m (CODATA 2018).
pub const VACUUM_PERMEABILITY23: f64 = 1.256_637_062_12e-6;
/// Electron mass, kg (CODATA 2018).
pub const ELECTRON_MASS23: f64 = 9.109_383_701_5e-31;
/// Proton mass, kg (CODATA 2018).
pub const PROTON_MASS23: f64 = 1.672_621_923_69e-27;
/// Thomson cross-section, m^2 (CODATA 2018).
pub const THOMSON_CROSS_SECTION23: f64 = 6.652_458_732_1e-29;
/// Solar mass, kg (IAU nominal conversion).
pub const SOLAR_MASS23: f64 = 1.988_47e30;
/// Standard gravity, m/s^2 (exact conventional value).
pub const STANDARD_GRAVITY23: f64 = 9.806_65;
/// Earth rotation rate, rad/s (sidereal).
pub const EARTH_ROTATION_RAD_S23: f64 = 7.292_115_9e-5;
/// Earth mean radius, m.
pub const EARTH_RADIUS23: f64 = 6.371_0e6;
/// Seconds in a Julian year (365.25 days).
pub const JULIAN_YEAR_SECS23: f64 = 365.25 * 86_400.0;
/// Largest slice (samples, cohorts, points) considered.
pub const MAX_ITEMS23: usize = 10_000;
/// Most ODE integration steps in one epidemic simulation.
pub const MAX_SIM_STEPS23: i64 = 200_000;

fn finite_in23(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn positive23(value: f64, hi: f64) -> bool {
    finite_in23(value, f64::MIN_POSITIVE, hi)
}

fn nonnegative23(value: f64, hi: f64) -> bool {
    finite_in23(value, 0.0, hi)
}

fn fraction23(value: f64) -> bool {
    finite_in23(value, 0.0, 1.0)
}

fn ok23(value: f64) -> Option<f64> {
    if value.is_finite() {
        Some(value)
    } else {
        None
    }
}

/// Product of `numerators` over product of `denominators`,
/// computed on mantissas with a summed binary exponent so
/// intermediates neither underflow to a false 0 nor
/// overflow to a false inf/None when the true quotient is
/// representable (proof 25). `exp_offset` adds a further
/// power of two (for exp(-y) factors decomposed by the
/// caller). A zero numerator yields 0; a zero denominator
/// yields infinity, matching plain division.
fn scaled_prod_div23(numerators: &[f64], denominators: &[f64]) -> f64 {
    scaled_prod_div_exp23(numerators, denominators, 0)
}

#[allow(dead_code)]
fn scaled_prod_div_exp23(numerators: &[f64], denominators: &[f64], exp_offset: i32) -> f64 {
    fn decompose(value: f64) -> (f64, i32) {
        // (mantissa in [1, 2), exponent) for finite nonzero.
        let mut value = value;
        let mut adjust = 0i32;
        if value.abs() < f64::MIN_POSITIVE {
            value *= 1.844_674_407_370_955_2e19; // 2^64, exact
            adjust = -64;
        }
        let bits = value.abs().to_bits();
        let exponent = ((bits >> 52) & 0x7ff) as i32 - 1023 + adjust;
        let mantissa = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52));
        (mantissa, exponent)
    }
    let mut sign = 1.0f64;
    let mut mantissa = 1.0f64;
    let mut exponent = exp_offset;
    for &value in numerators {
        if value == 0.0 {
            return 0.0;
        }
        if !value.is_finite() {
            return value;
        }
        sign *= value.signum();
        let (m, e) = decompose(value);
        mantissa *= m;
        exponent += e;
        if mantissa >= 2.0 {
            mantissa /= 2.0;
            exponent += 1;
        }
    }
    for &value in denominators {
        if value == 0.0 {
            return sign * f64::INFINITY;
        }
        if !value.is_finite() {
            return 0.0;
        }
        sign *= value.signum();
        let (m, e) = decompose(value);
        mantissa /= m;
        exponent -= e;
        if mantissa < 1.0 {
            mantissa *= 2.0;
            exponent -= 1;
        }
    }
    // Split the power of two so subnormal results round
    // correctly instead of flushing through powi's 0.
    sign * mantissa * 2f64.powi(exponent / 2) * 2f64.powi(exponent - exponent / 2)
}

/// `exp(-y)` decomposed as `(mantissa, exponent)` with
/// value `mantissa * 2^exponent`, for `y >= 0`: the plain
/// exponential underflows to 0 past y ~ 745 although a
/// large prefactor can bring the product back into range.
#[allow(dead_code)]
fn exp_neg_parts23(y: f64) -> (f64, i32) {
    if y == 0.0 {
        return (1.0, 0);
    }
    if !(y < 1.0e6) {
        // Decay beyond any prefactor's range: exactly 0
        // after scaling, never NaN from an infinite y.
        return (1.0, -2_000_000);
    }
    let q = -y / std::f64::consts::LN_2;
    let exponent = q.floor();
    ((q - exponent).exp2(), exponent as i32)
}

/// `ln(a / b)` for positive, capped `a`/`b`, without
/// forming the ratio: `a / b` can overflow to infinity
/// (or underflow to zero) while the log ratio is a tame
/// few hundred, and when `a` is near `b` the difference
/// form through `ln_1p` keeps the small log ratio that
/// `ln(a) - ln(b)` would cancel away. Callers cap both
/// arguments far below `f64::MAX / 2`, so `2.0 * b` and
/// the Sterbenz-exact `a - b` in the near branch are safe.
fn log_ratio23(a: f64, b: f64) -> f64 {
    if a >= 0.5 * b && a <= 2.0 * b {
        ((a - b) / b).ln_1p()
    } else {
        a.ln() - b.ln()
    }
}

/// A bounded integer argument, checked before any cast so
/// `i64::MIN` and other extremes are refused, not wrapped.
fn count_in23(value: i64, lo: i64, hi: i64) -> Option<i64> {
    if value >= lo && value <= hi {
        Some(value)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Fluid and hydraulic timing.
// ---------------------------------------------------------------------

/// Pipe-flow regime from the Reynolds number, using the
/// conventional 2300 / 4000 transition band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowRegime23 {
    Laminar,
    Transitional,
    Turbulent,
}

/// Reynolds number `rho v D / mu`.
pub fn reynolds_number23(
    velocity_m_s: f64,
    diameter_m: f64,
    density_kg_m3: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6)
        || !positive23(diameter_m, 1.0e6)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
    {
        return None;
    }
    ok23(density_kg_m3 * velocity_m_s * diameter_m / dynamic_viscosity_pa_s)
}

/// Reynolds number from kinematic viscosity: `v D / nu`.
pub fn reynolds_kinematic23(
    velocity_m_s: f64,
    diameter_m: f64,
    kinematic_viscosity_m2_s: f64,
) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6)
        || !positive23(diameter_m, 1.0e6)
        || !positive23(kinematic_viscosity_m2_s, 1.0e3)
    {
        return None;
    }
    ok23(velocity_m_s * diameter_m / kinematic_viscosity_m2_s)
}

/// Flow regime for a Reynolds number (2300 / 4000 band).
pub fn flow_regime23(reynolds: f64) -> Option<FlowRegime23> {
    if !nonnegative23(reynolds, 1.0e15) {
        return None;
    }
    Some(if reynolds < 2_300.0 {
        FlowRegime23::Laminar
    } else if reynolds <= 4_000.0 {
        FlowRegime23::Transitional
    } else {
        FlowRegime23::Turbulent
    })
}

/// Cross-sectional area of a circular pipe, m^2.
pub fn pipe_area23(diameter_m: f64) -> Option<f64> {
    if !positive23(diameter_m, 1.0e6) {
        return None;
    }
    ok23(std::f64::consts::PI * diameter_m * diameter_m / 4.0)
}

/// Mean velocity from volumetric flow in a circular pipe.
pub fn mean_velocity_from_flow23(flow_m3_s: f64, diameter_m: f64) -> Option<f64> {
    if !nonnegative23(flow_m3_s, 1.0e12) || !positive23(diameter_m, 1.0e6) {
        return None;
    }
    // Sequential division: the area pi d^2/4 is subnormal
    // for tiny d and its rounding poisoned the quotient.
    ok23(4.0 * flow_m3_s / std::f64::consts::PI / diameter_m / diameter_m)
}

/// Volumetric flow from mean velocity in a circular pipe.
pub fn flow_from_velocity23(velocity_m_s: f64, diameter_m: f64) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6) || !positive23(diameter_m, 1.0e6) {
        return None;
    }
    // Sequential multiplication, as in
    // mean_velocity_from_flow23: no subnormal area.
    ok23(std::f64::consts::PI / 4.0 * velocity_m_s * diameter_m * diameter_m)
}

/// Hydraulic diameter of a rectangular duct, `2ab/(a+b)`.
pub fn hydraulic_diameter_rect23(width_m: f64, height_m: f64) -> Option<f64> {
    if !positive23(width_m, 1.0e6) || !positive23(height_m, 1.0e6) {
        return None;
    }
    // Scaled harmonic form: 2ab underflows for tiny ducts.
    let (small, large) = (width_m.min(height_m), width_m.max(height_m));
    ok23(2.0 * small / (1.0 + small / large))
}

/// Plug-flow transit time through a pipe of given length
/// at the given volumetric flow, seconds.
pub fn pipe_transit_time23(length_m: f64, flow_m3_s: f64, diameter_m: f64) -> Option<f64> {
    if !nonnegative23(length_m, 1.0e9) {
        return None;
    }
    let v = mean_velocity_from_flow23(flow_m3_s, diameter_m)?;
    if v <= 0.0 {
        return None;
    }
    ok23(length_m / v)
}

/// Mean residence time of a vessel, `V / Q`, seconds.
pub fn residence_time23(volume_m3: f64, flow_m3_s: f64) -> Option<f64> {
    if !nonnegative23(volume_m3, 1.0e15) || !positive23(flow_m3_s, 1.0e12) {
        return None;
    }
    ok23(volume_m3 / flow_m3_s)
}

/// Well-mixed tank washout: time for a tracer concentration
/// to fall to `fraction` of its start under clean inflow,
/// `-(V/Q) ln(fraction)`, seconds.
pub fn washout_time23(volume_m3: f64, flow_m3_s: f64, fraction: f64) -> Option<f64> {
    if !positive23(fraction, 1.0) {
        return None;
    }
    ok23(-residence_time23(volume_m3, flow_m3_s)? * fraction.ln())
}

/// Torricelli efflux velocity under a head, `sqrt(2 g h)`.
pub fn torricelli_velocity23(head_m: f64) -> Option<f64> {
    if !nonnegative23(head_m, 1.0e6) {
        return None;
    }
    ok23((2.0 * STANDARD_GRAVITY23 * head_m).sqrt())
}

/// Orifice flow `Cd A sqrt(2 g h)`, m^3/s.
pub fn orifice_flow23(discharge_coeff: f64, orifice_area_m2: f64, head_m: f64) -> Option<f64> {
    if !positive23(discharge_coeff, 1.0) || !positive23(orifice_area_m2, 1.0e9) {
        return None;
    }
    ok23(discharge_coeff * orifice_area_m2 * torricelli_velocity23(head_m)?)
}

/// Time for a prismatic tank (cross-section `tank_area_m2`)
/// to drain through an orifice from head `h0_m` down to
/// `h1_m`: `2 A (sqrt(h0)-sqrt(h1)) / (Cd a sqrt(2g))`.
pub fn tank_drain_time23(
    tank_area_m2: f64,
    orifice_area_m2: f64,
    discharge_coeff: f64,
    h0_m: f64,
    h1_m: f64,
) -> Option<f64> {
    if !positive23(tank_area_m2, 1.0e12)
        || !positive23(orifice_area_m2, 1.0e12)
        || !positive23(discharge_coeff, 1.0)
        || !nonnegative23(h0_m, 1.0e6)
        || !nonnegative23(h1_m, h0_m)
    {
        return None;
    }
    if h0_m == h1_m {
        return Some(0.0);
    }
    // sqrt(h0)-sqrt(h1) factored as
    // (h0-h1)/(sqrt(h0)+sqrt(h1)): the direct difference
    // cancels for close heads. Sequential division keeps
    // the denominator product from underflowing.
    ok23(
        2.0 * tank_area_m2 * (h0_m - h1_m)
            / (h0_m.sqrt() + h1_m.sqrt())
            / discharge_coeff
            / orifice_area_m2
            / (2.0 * STANDARD_GRAVITY23).sqrt(),
    )
}

/// Head remaining after draining a prismatic tank for
/// `elapsed_secs` (zero once empty), the inverse of
/// [`tank_drain_time23`].
pub fn tank_head_after23(
    tank_area_m2: f64,
    orifice_area_m2: f64,
    discharge_coeff: f64,
    h0_m: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !positive23(tank_area_m2, 1.0e12)
        || !positive23(orifice_area_m2, 1.0e12)
        || !positive23(discharge_coeff, 1.0)
        || !nonnegative23(h0_m, 1.0e6)
        || !nonnegative23(elapsed_secs, 1.0e12)
    {
        return None;
    }
    let drop = discharge_coeff * orifice_area_m2 * (2.0 * STANDARD_GRAVITY23).sqrt() * elapsed_secs
        / (2.0 * tank_area_m2);
    let root = (h0_m.sqrt() - drop).max(0.0);
    ok23(root * root)
}

/// Time to fill (or empty) a volume at constant inflow and
/// outflow; refuses when the net rate has the wrong sign
/// for the requested direction (`fill` true needs net > 0).
pub fn fill_time23(volume_m3: f64, inflow_m3_s: f64, outflow_m3_s: f64, fill: bool) -> Option<f64> {
    if !nonnegative23(volume_m3, 1.0e15)
        || !nonnegative23(inflow_m3_s, 1.0e12)
        || !nonnegative23(outflow_m3_s, 1.0e12)
    {
        return None;
    }
    let net = if fill {
        inflow_m3_s - outflow_m3_s
    } else {
        outflow_m3_s - inflow_m3_s
    };
    if net <= 0.0 {
        return None;
    }
    ok23(volume_m3 / net)
}

/// Hydraulic pump power `rho g Q H / eta`, watts.
pub fn pump_power23(
    density_kg_m3: f64,
    flow_m3_s: f64,
    head_m: f64,
    efficiency: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6)
        || !nonnegative23(flow_m3_s, 1.0e12)
        || !nonnegative23(head_m, 1.0e6)
        || !positive23(efficiency, 1.0)
    {
        return None;
    }
    ok23(density_kg_m3 * STANDARD_GRAVITY23 * flow_m3_s * head_m / efficiency)
}

/// Head a pump of given shaft power can sustain at a flow.
pub fn pump_head_from_power23(
    power_w: f64,
    density_kg_m3: f64,
    flow_m3_s: f64,
    efficiency: f64,
) -> Option<f64> {
    if !nonnegative23(power_w, 1.0e15)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(flow_m3_s, 1.0e12)
        || !positive23(efficiency, 1.0)
    {
        return None;
    }
    ok23(power_w * efficiency / (density_kg_m3 * STANDARD_GRAVITY23 * flow_m3_s))
}

/// Velocity head `v^2 / (2g)`, metres.
pub fn velocity_head23(velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6) {
        return None;
    }
    ok23(velocity_m_s * velocity_m_s / (2.0 * STANDARD_GRAVITY23))
}

/// Dynamic (stagnation) pressure `rho v^2 / 2`, pascals.
pub fn dynamic_pressure23(density_kg_m3: f64, velocity_m_s: f64) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) || !nonnegative23(velocity_m_s, 1.0e6) {
        return None;
    }
    ok23(0.5 * density_kg_m3 * velocity_m_s * velocity_m_s)
}

/// Pitot velocity from a stagnation-minus-static pressure.
pub fn pitot_velocity23(delta_p_pa: f64, density_kg_m3: f64) -> Option<f64> {
    if !nonnegative23(delta_p_pa, 1.0e12) || !positive23(density_kg_m3, 1.0e6) {
        return None;
    }
    ok23((2.0 * delta_p_pa / density_kg_m3).sqrt())
}

/// Venturi flow from the throat pressure drop:
/// `Cd A2 sqrt(2 dp / (rho (1 - (A2/A1)^2)))`.
pub fn venturi_flow23(
    discharge_coeff: f64,
    inlet_area_m2: f64,
    throat_area_m2: f64,
    delta_p_pa: f64,
    density_kg_m3: f64,
) -> Option<f64> {
    if !positive23(discharge_coeff, 1.0)
        || !positive23(inlet_area_m2, 1.0e9)
        || !positive23(throat_area_m2, inlet_area_m2)
        || throat_area_m2 >= inlet_area_m2
        || !nonnegative23(delta_p_pa, 1.0e12)
        || !positive23(density_kg_m3, 1.0e6)
    {
        return None;
    }
    let beta2 = (throat_area_m2 / inlet_area_m2).powi(2);
    ok23(
        discharge_coeff
            * throat_area_m2
            * (2.0 * delta_p_pa / (density_kg_m3 * (1.0 - beta2))).sqrt(),
    )
}

/// Darcy-Weisbach head loss `f (L/D) v^2/(2g)`, metres.
pub fn darcy_head_loss23(
    friction_factor: f64,
    length_m: f64,
    diameter_m: f64,
    velocity_m_s: f64,
) -> Option<f64> {
    if !nonnegative23(friction_factor, 10.0)
        || !nonnegative23(length_m, 1.0e9)
        || !positive23(diameter_m, 1.0e6)
    {
        return None;
    }
    ok23(friction_factor * (length_m / diameter_m) * velocity_head23(velocity_m_s)?)
}

/// Darcy-Weisbach pressure drop, pascals.
pub fn darcy_pressure_drop23(
    friction_factor: f64,
    length_m: f64,
    diameter_m: f64,
    velocity_m_s: f64,
    density_kg_m3: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) {
        return None;
    }
    ok23(
        density_kg_m3
            * STANDARD_GRAVITY23
            * darcy_head_loss23(friction_factor, length_m, diameter_m, velocity_m_s)?,
    )
}

/// Minor (fitting) head loss `K v^2/(2g)`, metres.
pub fn minor_loss23(loss_coeff: f64, velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(loss_coeff, 1.0e6) {
        return None;
    }
    ok23(loss_coeff * velocity_head23(velocity_m_s)?)
}

/// Laminar Darcy friction factor `64 / Re`.
pub fn friction_factor_laminar23(reynolds: f64) -> Option<f64> {
    if !positive23(reynolds, 1.0e15) {
        return None;
    }
    ok23(64.0 / reynolds)
}

/// Haaland explicit approximation to the Colebrook friction
/// factor for relative roughness `roughness/diameter`.
pub fn friction_factor_haaland23(reynolds: f64, relative_roughness: f64) -> Option<f64> {
    if !positive23(reynolds, 1.0e15) || !nonnegative23(relative_roughness, 1.0) {
        return None;
    }
    let inner = (relative_roughness / 3.7).powf(1.11) + 6.9 / reynolds;
    if inner <= 0.0 {
        return None;
    }
    let inv_sqrt = -1.8 * inner.log10();
    if inv_sqrt <= 0.0 {
        return None;
    }
    ok23(1.0 / (inv_sqrt * inv_sqrt))
}

/// Swamee-Jain explicit friction factor (turbulent range).
/// Below the turbulent threshold the correlation fabricates
/// a factor (12.6 at Re = 10, where laminar truth is 6.4),
/// so laminar/transitional Reynolds numbers are refused;
/// use friction_factor_laminar23 / colebrook there.
pub fn friction_factor_swamee_jain23(reynolds: f64, relative_roughness: f64) -> Option<f64> {
    if !positive23(reynolds, 1.0e15)
        || reynolds < 4_000.0
        || !nonnegative23(relative_roughness, 1.0)
    {
        return None;
    }
    let denom = (relative_roughness / 3.7 + 5.74 / reynolds.powf(0.9)).log10();
    if denom == 0.0 {
        return None;
    }
    ok23(0.25 / (denom * denom))
}

/// Colebrook friction factor by bounded fixed-point
/// iteration seeded with the Haaland value.
pub fn friction_factor_colebrook23(reynolds: f64, relative_roughness: f64) -> Option<f64> {
    if !positive23(reynolds, 1.0e15) || !nonnegative23(relative_roughness, 1.0) {
        return None;
    }
    // Colebrook is a turbulent-flow correlation; below the
    // transition band the exact laminar factor is 64/Re.
    if reynolds < 2300.0 {
        return ok23(64.0 / reynolds);
    }
    let mut inv_sqrt = 1.0 / friction_factor_haaland23(reynolds, relative_roughness)?.sqrt();
    for _ in 0..100 {
        let arg = relative_roughness / 3.7 + 2.51 * inv_sqrt / reynolds;
        if arg <= 0.0 {
            return None;
        }
        let next = -2.0 * arg.log10();
        if next <= 0.0 || !next.is_finite() {
            return None;
        }
        if (next - inv_sqrt).abs() < 1.0e-12 {
            inv_sqrt = next;
            break;
        }
        inv_sqrt = next;
    }
    ok23(1.0 / (inv_sqrt * inv_sqrt))
}

/// Hagen-Poiseuille laminar flow in a circular pipe:
/// `pi D^4 dp / (128 mu L)`, m^3/s.
pub fn hagen_poiseuille_flow23(
    diameter_m: f64,
    delta_p_pa: f64,
    dynamic_viscosity_pa_s: f64,
    length_m: f64,
) -> Option<f64> {
    if !positive23(diameter_m, 1.0e3)
        || !nonnegative23(delta_p_pa, 1.0e12)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || !positive23(length_m, 1.0e9)
    {
        return None;
    }
    ok23(
        std::f64::consts::PI * diameter_m.powi(4) * delta_p_pa
            / (128.0 * dynamic_viscosity_pa_s * length_m),
    )
}

/// Hagen-Poiseuille pressure drop at a given flow, pascals.
pub fn hagen_poiseuille_pressure_drop23(
    diameter_m: f64,
    flow_m3_s: f64,
    dynamic_viscosity_pa_s: f64,
    length_m: f64,
) -> Option<f64> {
    if !positive23(diameter_m, 1.0e3)
        || !nonnegative23(flow_m3_s, 1.0e12)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || !positive23(length_m, 1.0e9)
    {
        return None;
    }
    ok23(
        128.0 * dynamic_viscosity_pa_s * length_m * flow_m3_s
            / (std::f64::consts::PI * diameter_m.powi(4)),
    )
}

/// Wall shear stress in a pipe from the pressure gradient,
/// `dp D / (4 L)`, pascals.
pub fn pipe_wall_shear23(delta_p_pa: f64, diameter_m: f64, length_m: f64) -> Option<f64> {
    if !nonnegative23(delta_p_pa, 1.0e12)
        || !positive23(diameter_m, 1.0e6)
        || !positive23(length_m, 1.0e9)
    {
        return None;
    }
    ok23(delta_p_pa * diameter_m / (4.0 * length_m))
}

/// Laminar entrance length, about `0.05 Re D`, metres.
pub fn entrance_length_laminar23(reynolds: f64, diameter_m: f64) -> Option<f64> {
    if !nonnegative23(reynolds, 1.0e15) || !positive23(diameter_m, 1.0e6) {
        return None;
    }
    ok23(0.05 * reynolds * diameter_m)
}

/// Manning mean velocity `(1/n) R^(2/3) S^(1/2)`, m/s.
pub fn manning_velocity23(manning_n: f64, hydraulic_radius_m: f64, slope: f64) -> Option<f64> {
    if !positive23(manning_n, 10.0)
        || !positive23(hydraulic_radius_m, 1.0e6)
        || !nonnegative23(slope, 10.0)
    {
        return None;
    }
    ok23(hydraulic_radius_m.powf(2.0 / 3.0) * slope.sqrt() / manning_n)
}

/// Manning flow for a channel cross-section, m^3/s.
pub fn manning_flow23(
    manning_n: f64,
    area_m2: f64,
    hydraulic_radius_m: f64,
    slope: f64,
) -> Option<f64> {
    if !nonnegative23(area_m2, 1.0e12) {
        return None;
    }
    ok23(area_m2 * manning_velocity23(manning_n, hydraulic_radius_m, slope)?)
}

/// Hydraulic radius of a rectangular open channel of width
/// `b` flowing at depth `y`: `b y / (b + 2y)`.
pub fn hydraulic_radius_rect_channel23(width_m: f64, depth_m: f64) -> Option<f64> {
    if !positive23(width_m, 1.0e6) || !positive23(depth_m, 1.0e6) {
        return None;
    }
    ok23(width_m * depth_m / (width_m + 2.0 * depth_m))
}

/// Chezy velocity `C sqrt(R S)`, m/s.
pub fn chezy_velocity23(chezy_c: f64, hydraulic_radius_m: f64, slope: f64) -> Option<f64> {
    if !positive23(chezy_c, 1.0e4)
        || !positive23(hydraulic_radius_m, 1.0e6)
        || !nonnegative23(slope, 10.0)
    {
        return None;
    }
    ok23(chezy_c * (hydraulic_radius_m * slope).sqrt())
}

/// Critical depth in a rectangular channel for discharge
/// per unit width `q`: `(q^2/g)^(1/3)`, metres.
pub fn critical_depth_rect23(flow_per_width_m2_s: f64) -> Option<f64> {
    if !nonnegative23(flow_per_width_m2_s, 1.0e9) {
        return None;
    }
    ok23((flow_per_width_m2_s * flow_per_width_m2_s / STANDARD_GRAVITY23).cbrt())
}

/// Froude number `v / sqrt(g depth)` for open-channel flow.
pub fn froude_number23(velocity_m_s: f64, depth_m: f64) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6) || !positive23(depth_m, 1.0e6) {
        return None;
    }
    ok23(velocity_m_s / (STANDARD_GRAVITY23 * depth_m).sqrt())
}

/// Specific energy `y + v^2/(2g)` in an open channel, m.
pub fn specific_energy23(depth_m: f64, velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(depth_m, 1.0e6) {
        return None;
    }
    ok23(depth_m + velocity_head23(velocity_m_s)?)
}

/// Rectangular sharp-crested weir flow `Cw L H^1.5` with
/// the caller's weir coefficient (about 1.84 SI), m^3/s.
pub fn rect_weir_flow23(weir_coeff: f64, crest_length_m: f64, head_m: f64) -> Option<f64> {
    if !positive23(weir_coeff, 100.0)
        || !positive23(crest_length_m, 1.0e6)
        || !nonnegative23(head_m, 1.0e6)
    {
        return None;
    }
    ok23(weir_coeff * crest_length_m * head_m.powf(1.5))
}

/// V-notch weir flow
/// `(8/15) Cd sqrt(2g) tan(theta/2) H^2.5`, m^3/s.
pub fn v_notch_weir_flow23(discharge_coeff: f64, notch_angle_deg: f64, head_m: f64) -> Option<f64> {
    if !positive23(discharge_coeff, 1.0)
        || !positive23(notch_angle_deg, 179.0)
        || !nonnegative23(head_m, 1.0e6)
    {
        return None;
    }
    let half = (notch_angle_deg.to_radians() / 2.0).tan();
    ok23(
        (8.0 / 15.0)
            * discharge_coeff
            * (2.0 * STANDARD_GRAVITY23).sqrt()
            * half
            * head_m.powf(2.5),
    )
}

/// Elastic water-hammer wave speed in a thin-walled pipe:
/// `sqrt(K/rho) / sqrt(1 + K D/(E t))`, m/s, with fluid
/// bulk modulus `K`, pipe modulus `E`, wall thickness `t`.
pub fn water_hammer_wave_speed23(
    bulk_modulus_pa: f64,
    density_kg_m3: f64,
    diameter_m: f64,
    pipe_modulus_pa: f64,
    wall_thickness_m: f64,
) -> Option<f64> {
    if !positive23(bulk_modulus_pa, 1.0e13)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(diameter_m, 1.0e6)
        || !positive23(pipe_modulus_pa, 1.0e14)
        || !positive23(wall_thickness_m, 1.0e6)
    {
        return None;
    }
    // 1/a^2 = rho/K + rho D/(E t). Forming the flex term
    // K D/(E t) overflows (and E t underflows) for extreme
    // flexibility although a itself is representable; the
    // hypot of the two root terms does not.
    let rigid_term = density_kg_m3.sqrt() / bulk_modulus_pa.sqrt();
    let flex_term =
        density_kg_m3.sqrt() / pipe_modulus_pa.sqrt() * diameter_m.sqrt() / wall_thickness_m.sqrt();
    if !flex_term.is_finite() {
        // Flexibility dominates utterly; a is the reciprocal
        // product, which stays representable.
        return ok23(
            pipe_modulus_pa.sqrt() * wall_thickness_m.sqrt()
                / density_kg_m3.sqrt()
                / diameter_m.sqrt(),
        );
    }
    ok23(1.0 / rigid_term.hypot(flex_term))
}

/// Joukowsky pressure surge `rho a delta_v`, pascals.
pub fn joukowsky_pressure_rise23(
    density_kg_m3: f64,
    wave_speed_m_s: f64,
    velocity_change_m_s: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6)
        || !positive23(wave_speed_m_s, 1.0e7)
        || !nonnegative23(velocity_change_m_s, 1.0e6)
    {
        return None;
    }
    ok23(density_kg_m3 * wave_speed_m_s * velocity_change_m_s)
}

/// Joukowsky head surge `a delta_v / g`, metres.
pub fn joukowsky_head_rise23(wave_speed_m_s: f64, velocity_change_m_s: f64) -> Option<f64> {
    if !positive23(wave_speed_m_s, 1.0e7) || !nonnegative23(velocity_change_m_s, 1.0e6) {
        return None;
    }
    ok23(wave_speed_m_s * velocity_change_m_s / STANDARD_GRAVITY23)
}

/// Pipe period `2L/a`: a valve closing faster than this
/// sees the full Joukowsky surge, seconds.
pub fn pipe_period23(length_m: f64, wave_speed_m_s: f64) -> Option<f64> {
    if !nonnegative23(length_m, 1.0e9) || !positive23(wave_speed_m_s, 1.0e7) {
        return None;
    }
    ok23(2.0 * length_m / wave_speed_m_s)
}

/// Whether a valve closure counts as rapid (full surge):
/// closure time at or below the pipe period.
pub fn valve_closure_is_rapid23(
    closure_secs: f64,
    length_m: f64,
    wave_speed_m_s: f64,
) -> Option<bool> {
    if !nonnegative23(closure_secs, 1.0e9) {
        return None;
    }
    Some(closure_secs <= pipe_period23(length_m, wave_speed_m_s)?)
}

/// Vortex-shedding frequency `St v / D`, Hz (St ~ 0.2 for
/// a circular cylinder in the subcritical range).
pub fn vortex_shedding_freq23(strouhal: f64, velocity_m_s: f64, diameter_m: f64) -> Option<f64> {
    if !positive23(strouhal, 10.0)
        || !nonnegative23(velocity_m_s, 1.0e6)
        || !positive23(diameter_m, 1.0e6)
    {
        return None;
    }
    ok23(strouhal * velocity_m_s / diameter_m)
}

/// Capillary rise `2 sigma cos(theta) / (rho g r)`, m;
/// negative for a non-wetting contact angle above 90 deg.
pub fn capillary_rise23(
    surface_tension_n_m: f64,
    contact_angle_deg: f64,
    density_kg_m3: f64,
    tube_radius_m: f64,
) -> Option<f64> {
    if !nonnegative23(surface_tension_n_m, 100.0)
        || !finite_in23(contact_angle_deg, 0.0, 180.0)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(tube_radius_m, 1.0e6)
    {
        return None;
    }
    ok23(
        2.0 * surface_tension_n_m * contact_angle_deg.to_radians().cos()
            / (density_kg_m3 * STANDARD_GRAVITY23 * tube_radius_m),
    )
}

/// Quadratic-drag terminal velocity of a sphere:
/// `sqrt(4 g d (rho_p - rho_f) / (3 Cd rho_f))`, m/s.
pub fn terminal_velocity_sphere23(
    diameter_m: f64,
    particle_density_kg_m3: f64,
    fluid_density_kg_m3: f64,
    drag_coeff: f64,
) -> Option<f64> {
    if !positive23(diameter_m, 1.0e6)
        || !positive23(particle_density_kg_m3, 1.0e7)
        || !positive23(fluid_density_kg_m3, 1.0e6)
        || particle_density_kg_m3 <= fluid_density_kg_m3
        || !positive23(drag_coeff, 100.0)
    {
        return None;
    }
    ok23(
        (4.0 * STANDARD_GRAVITY23 * diameter_m * (particle_density_kg_m3 - fluid_density_kg_m3)
            / (3.0 * drag_coeff * fluid_density_kg_m3))
            .sqrt(),
    )
}

/// Cavitation number `(p - p_vapour) / (rho v^2 / 2)`.
pub fn cavitation_number23(
    pressure_pa: f64,
    vapour_pressure_pa: f64,
    density_kg_m3: f64,
    velocity_m_s: f64,
) -> Option<f64> {
    if !nonnegative23(pressure_pa, 1.0e12)
        || !nonnegative23(vapour_pressure_pa, 1.0e12)
        || !positive23(velocity_m_s, 1.0e6)
    {
        return None;
    }
    ok23((pressure_pa - vapour_pressure_pa) / dynamic_pressure23(density_kg_m3, velocity_m_s)?)
}

/// Peclet number for plug-flow dispersion, `v L / D_ax`.
pub fn peclet_number23(velocity_m_s: f64, length_m: f64, dispersion_m2_s: f64) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6)
        || !nonnegative23(length_m, 1.0e9)
        || !positive23(dispersion_m2_s, 1.0e9)
    {
        return None;
    }
    ok23(velocity_m_s * length_m / dispersion_m2_s)
}

// ---------------------------------------------------------------------
// Diffusion, sedimentation, and separation timing.
// ---------------------------------------------------------------------

/// Fick's first law flux `-D dC/dx`, mol/(m^2 s) when the
/// concentration gradient is in mol/m^4.
pub fn fick_flux23(diffusivity_m2_s: f64, gradient_per_m: f64) -> Option<f64> {
    if !nonnegative23(diffusivity_m2_s, 1.0e3) || !finite_in23(gradient_per_m, -1.0e15, 1.0e15) {
        return None;
    }
    ok23(-diffusivity_m2_s * gradient_per_m)
}

/// Einstein root-mean-square displacement in `dimensions`
/// (1, 2, or 3): `sqrt(2 d D t)`, metres.
pub fn diffusion_rms_displacement23(
    diffusivity_m2_s: f64,
    elapsed_secs: f64,
    dimensions: i64,
) -> Option<f64> {
    let d = count_in23(dimensions, 1, 3)? as f64;
    if !nonnegative23(diffusivity_m2_s, 1.0e3) || !nonnegative23(elapsed_secs, 1.0e15) {
        return None;
    }
    ok23((2.0 * d * diffusivity_m2_s * elapsed_secs).sqrt())
}

/// Characteristic diffusion time over a length in one
/// dimension, `L^2 / (2D)`, seconds.
pub fn diffusion_time23(length_m: f64, diffusivity_m2_s: f64) -> Option<f64> {
    if !nonnegative23(length_m, 1.0e9) || !positive23(diffusivity_m2_s, 1.0e3) {
        return None;
    }
    // Sequential: L^2 underflows for tiny L.
    ok23(length_m / diffusivity_m2_s * length_m / 2.0)
}

/// Time for the RMS displacement to reach a length in
/// `dimensions` dimensions, `L^2 / (2 d D)`, seconds.
pub fn time_to_rms_displacement23(
    length_m: f64,
    diffusivity_m2_s: f64,
    dimensions: i64,
) -> Option<f64> {
    let d = count_in23(dimensions, 1, 3)? as f64;
    if !nonnegative23(length_m, 1.0e9) || !positive23(diffusivity_m2_s, 1.0e3) {
        return None;
    }
    ok23(length_m / diffusivity_m2_s * length_m / (2.0 * d))
}

/// Stokes-Einstein diffusivity `k_B T / (6 pi mu r)`, m^2/s.
pub fn stokes_einstein_diffusivity23(
    temperature_k: f64,
    dynamic_viscosity_pa_s: f64,
    particle_radius_m: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || !positive23(particle_radius_m, 1.0)
    {
        return None;
    }
    ok23(
        BOLTZMANN23 * temperature_k
            / (6.0 * std::f64::consts::PI * dynamic_viscosity_pa_s * particle_radius_m),
    )
}

/// Hydrodynamic radius implied by a measured diffusivity,
/// the inverse of [`stokes_einstein_diffusivity23`], m.
pub fn hydrodynamic_radius23(
    diffusivity_m2_s: f64,
    temperature_k: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !positive23(diffusivity_m2_s, 1.0e3)
        || !positive23(temperature_k, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
    {
        return None;
    }
    ok23(
        BOLTZMANN23 * temperature_k
            / (6.0 * std::f64::consts::PI * dynamic_viscosity_pa_s * diffusivity_m2_s),
    )
}

/// Rotational diffusivity of a sphere,
/// `k_B T / (8 pi mu r^3)`, rad^2/s.
pub fn rotational_diffusivity23(
    temperature_k: f64,
    dynamic_viscosity_pa_s: f64,
    particle_radius_m: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || !positive23(particle_radius_m, 1.0)
    {
        return None;
    }
    // Sequential division: r^3 underflows for tiny r.
    ok23(
        BOLTZMANN23 * temperature_k
            / (8.0 * std::f64::consts::PI)
            / dynamic_viscosity_pa_s
            / particle_radius_m
            / particle_radius_m
            / particle_radius_m,
    )
}

/// Rotational correlation time `1 / (6 D_r)`, seconds.
pub fn rotational_correlation_time23(rotational_diffusivity: f64) -> Option<f64> {
    if !positive23(rotational_diffusivity, 1.0e15) {
        return None;
    }
    ok23(1.0 / (6.0 * rotational_diffusivity))
}

/// Membrane permeability `K D_m / thickness`, m/s, from a
/// partition coefficient and in-membrane diffusivity.
pub fn membrane_permeability23(
    partition_coeff: f64,
    membrane_diffusivity_m2_s: f64,
    thickness_m: f64,
) -> Option<f64> {
    if !nonnegative23(partition_coeff, 1.0e9)
        || !nonnegative23(membrane_diffusivity_m2_s, 1.0e3)
        || !positive23(thickness_m, 1.0e3)
    {
        return None;
    }
    ok23(partition_coeff * membrane_diffusivity_m2_s / thickness_m)
}

/// Membrane flux `P delta_C`, mol/(m^2 s) for a molar
/// concentration difference.
pub fn membrane_flux23(permeability_m_s: f64, delta_conc_mol_m3: f64) -> Option<f64> {
    if !nonnegative23(permeability_m_s, 1.0e3) || !finite_in23(delta_conc_mol_m3, -1.0e9, 1.0e9) {
        return None;
    }
    ok23(permeability_m_s * delta_conc_mol_m3)
}

/// Diffusion time lag through a membrane slab,
/// `L^2 / (6D)`, seconds.
pub fn membrane_lag_time23(thickness_m: f64, diffusivity_m2_s: f64) -> Option<f64> {
    if !nonnegative23(thickness_m, 1.0e3) || !positive23(diffusivity_m2_s, 1.0e3) {
        return None;
    }
    ok23(thickness_m / diffusivity_m2_s * thickness_m / 6.0)
}

/// van't Hoff osmotic pressure `c R T`, pascals, for a
/// molar concentration in mol/m^3.
pub fn osmotic_pressure23(conc_mol_m3: f64, temperature_k: f64) -> Option<f64> {
    if !nonnegative23(conc_mol_m3, 1.0e9) || !positive23(temperature_k, 1.0e6) {
        return None;
    }
    ok23(conc_mol_m3 * GAS_CONSTANT23 * temperature_k)
}

/// Dialysis half-time for a well-mixed volume exchanging
/// through area `A` at permeability `P` against a sink:
/// `ln2 V / (P A)`, seconds.
pub fn dialysis_half_time23(volume_m3: f64, permeability_m_s: f64, area_m2: f64) -> Option<f64> {
    if !positive23(volume_m3, 1.0e9)
        || !positive23(permeability_m_s, 1.0e3)
        || !positive23(area_m2, 1.0e9)
    {
        return None;
    }
    ok23(std::f64::consts::LN_2 * volume_m3 / (permeability_m_s * area_m2))
}

/// Stokes sedimentation velocity
/// `2 r^2 (rho_p - rho_f) g / (9 mu)`, m/s; negative when
/// the particle is buoyant and rises.
pub fn stokes_settling_velocity23(
    particle_radius_m: f64,
    particle_density_kg_m3: f64,
    fluid_density_kg_m3: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !positive23(particle_radius_m, 1.0)
        || !positive23(particle_density_kg_m3, 1.0e7)
        || !positive23(fluid_density_kg_m3, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
    {
        return None;
    }
    // Sequential: r^2 underflows to a false zero for tiny
    // r against a tiny viscosity.
    ok23(
        2.0 * STANDARD_GRAVITY23 / 9.0 * particle_radius_m / dynamic_viscosity_pa_s
            * (particle_density_kg_m3 - fluid_density_kg_m3)
            * particle_radius_m,
    )
}

/// Time to settle (or rise) a given height at the Stokes
/// velocity, seconds; refuses a neutrally buoyant particle.
pub fn settling_time23(
    height_m: f64,
    particle_radius_m: f64,
    particle_density_kg_m3: f64,
    fluid_density_kg_m3: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !nonnegative23(height_m, 1.0e9) {
        return None;
    }
    let v = stokes_settling_velocity23(
        particle_radius_m,
        particle_density_kg_m3,
        fluid_density_kg_m3,
        dynamic_viscosity_pa_s,
    )?;
    if v == 0.0 {
        return None;
    }
    ok23(height_m / v.abs())
}

/// Relative centrifugal force (multiples of g) from rotor
/// radius in centimetres and speed in rpm:
/// `1.118e-5 r_cm rpm^2`.
pub fn centrifuge_rcf23(rotor_radius_cm: f64, rpm: f64) -> Option<f64> {
    if !positive23(rotor_radius_cm, 1.0e4) || !nonnegative23(rpm, 1.0e7) {
        return None;
    }
    ok23(1.118e-5 * rotor_radius_cm * rpm * rpm)
}

/// Rotor speed in rpm for a target RCF at a radius in cm.
pub fn centrifuge_rpm23(rcf: f64, rotor_radius_cm: f64) -> Option<f64> {
    if !nonnegative23(rcf, 1.0e9) || !positive23(rotor_radius_cm, 1.0e4) {
        return None;
    }
    // Root of a ratio, split: the ratio itself overflows
    // for a tiny radius although the root is tame.
    ok23(rcf.sqrt() / (1.118e-5_f64).sqrt() / rotor_radius_cm.sqrt())
}

/// Angular velocity in rad/s from rpm.
pub fn angular_velocity_from_rpm23(rpm: f64) -> Option<f64> {
    if !nonnegative23(rpm, 1.0e7) {
        return None;
    }
    ok23(rpm * 2.0 * std::f64::consts::PI / 60.0)
}

/// Sedimentation coefficient in Svedbergs (1 S = 1e-13 s)
/// from drift velocity at radius `r` spinning at `omega`:
/// `s = v / (omega^2 r)`.
pub fn sedimentation_coefficient_svedberg23(
    velocity_m_s: f64,
    angular_velocity_rad_s: f64,
    radius_m: f64,
) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6)
        || !positive23(angular_velocity_rad_s, 1.0e7)
        || !positive23(radius_m, 1.0e3)
    {
        return None;
    }
    ok23(velocity_m_s / (angular_velocity_rad_s * angular_velocity_rad_s * radius_m) / 1.0e-13)
}

/// Time to pellet from radius `r1` to `r2` for a particle
/// of sedimentation coefficient `s_svedberg` spinning at
/// `omega`: `ln(r2/r1) / (s omega^2)`, seconds.
pub fn pelleting_time23(
    s_svedberg: f64,
    angular_velocity_rad_s: f64,
    r1_m: f64,
    r2_m: f64,
) -> Option<f64> {
    if !positive23(s_svedberg, 1.0e9)
        || !positive23(angular_velocity_rad_s, 1.0e7)
        || !positive23(r1_m, 1.0e3)
        || !positive23(r2_m, 1.0e3)
        || r2_m <= r1_m
    {
        return None;
    }
    // log_ratio23 keeps ln(r2/r1) when the ratio rounds to
    // 1 + epsilon; sequential division for the rest.
    ok23(
        log_ratio23(r2_m, r1_m)
            / s_svedberg
            / 1.0e-13
            / angular_velocity_rad_s
            / angular_velocity_rad_s,
    )
}

/// Smoluchowski electrophoretic mobility
/// `epsilon zeta / mu`, m^2/(V s).
pub fn electrophoretic_mobility23(
    permittivity_f_m: f64,
    zeta_potential_v: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !positive23(permittivity_f_m, 1.0)
        || !finite_in23(zeta_potential_v, -10.0, 10.0)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
    {
        return None;
    }
    ok23(permittivity_f_m * zeta_potential_v / dynamic_viscosity_pa_s)
}

/// Migration time over a distance at mobility `mu` in a
/// field `E`: `L / |mu E|`, seconds.
pub fn electrophoresis_time23(
    distance_m: f64,
    mobility_m2_v_s: f64,
    field_v_m: f64,
) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e6)
        || !finite_in23(mobility_m2_v_s, -1.0, 1.0)
        || mobility_m2_v_s == 0.0
        || !positive23(field_v_m, 1.0e9)
    {
        return None;
    }
    ok23(distance_m / (mobility_m2_v_s * field_v_m).abs())
}

/// Chromatographic retention factor `k' = (t_R - t_M)/t_M`.
pub fn retention_factor23(retention_secs: f64, dead_time_secs: f64) -> Option<f64> {
    if !nonnegative23(retention_secs, 1.0e12)
        || !positive23(dead_time_secs, 1.0e12)
        || retention_secs < dead_time_secs
    {
        return None;
    }
    ok23((retention_secs - dead_time_secs) / dead_time_secs)
}

/// Retention time from retention factor, `t_M (1 + k')`.
pub fn retention_time23(dead_time_secs: f64, retention_factor: f64) -> Option<f64> {
    if !positive23(dead_time_secs, 1.0e12) || !nonnegative23(retention_factor, 1.0e12) {
        return None;
    }
    ok23(dead_time_secs * (1.0 + retention_factor))
}

/// Selectivity `alpha = k2' / k1'` (later peak over earlier).
pub fn selectivity23(k_earlier: f64, k_later: f64) -> Option<f64> {
    if !positive23(k_earlier, 1.0e12) || !positive23(k_later, 1.0e12) {
        return None;
    }
    ok23(k_later / k_earlier)
}

/// Plate number from half-height width: `5.54 (t_R/w_1/2)^2`.
pub fn plate_number_half_height23(retention_secs: f64, half_height_width_secs: f64) -> Option<f64> {
    if !positive23(retention_secs, 1.0e12) || !positive23(half_height_width_secs, 1.0e12) {
        return None;
    }
    ok23(5.54 * (retention_secs / half_height_width_secs).powi(2))
}

/// Plate number from base width: `16 (t_R/w_b)^2`.
pub fn plate_number_base_width23(retention_secs: f64, base_width_secs: f64) -> Option<f64> {
    if !positive23(retention_secs, 1.0e12) || !positive23(base_width_secs, 1.0e12) {
        return None;
    }
    ok23(16.0 * (retention_secs / base_width_secs).powi(2))
}

/// Height equivalent to a theoretical plate, `L / N`, m.
pub fn hetp23(column_length_m: f64, plate_number: f64) -> Option<f64> {
    if !positive23(column_length_m, 1.0e6) || !positive23(plate_number, 1.0e15) {
        return None;
    }
    ok23(column_length_m / plate_number)
}

/// Peak base width implied by a plate number,
/// `4 t_R / sqrt(N)`, seconds.
pub fn peak_base_width23(retention_secs: f64, plate_number: f64) -> Option<f64> {
    if !positive23(retention_secs, 1.0e12) || !positive23(plate_number, 1.0e15) {
        return None;
    }
    ok23(4.0 * retention_secs / plate_number.sqrt())
}

/// Resolution of two peaks from times and base widths:
/// `2 (t2 - t1) / (w1 + w2)`.
pub fn resolution23(t1_secs: f64, t2_secs: f64, w1_secs: f64, w2_secs: f64) -> Option<f64> {
    if !nonnegative23(t1_secs, 1.0e12)
        || !nonnegative23(t2_secs, 1.0e12)
        || t2_secs < t1_secs
        || !positive23(w1_secs, 1.0e12)
        || !positive23(w2_secs, 1.0e12)
    {
        return None;
    }
    ok23(2.0 * (t2_secs - t1_secs) / (w1_secs + w2_secs))
}

/// Resolution predicted from plate number, selectivity,
/// and the later peak's retention factor:
/// `(sqrt(N)/4) ((alpha-1)/alpha) (k'/(1+k'))`.
pub fn resolution_from_plates23(plate_number: f64, selectivity: f64, k_later: f64) -> Option<f64> {
    if !positive23(plate_number, 1.0e15)
        || !positive23(selectivity, 1.0e12)
        || selectivity < 1.0
        || !positive23(k_later, 1.0e12)
    {
        return None;
    }
    ok23(
        (plate_number.sqrt() / 4.0)
            * ((selectivity - 1.0) / selectivity)
            * (k_later / (1.0 + k_later)),
    )
}

/// Plate number required for a target resolution, the
/// inverse of [`resolution_from_plates23`].
pub fn plates_required23(target_resolution: f64, selectivity: f64, k_later: f64) -> Option<f64> {
    if !positive23(target_resolution, 1.0e6)
        || !positive23(selectivity, 1.0e12)
        || selectivity <= 1.0
        || !positive23(k_later, 1.0e12)
    {
        return None;
    }
    let factor =
        4.0 * target_resolution * (selectivity / (selectivity - 1.0)) * ((1.0 + k_later) / k_later);
    ok23(factor * factor)
}

/// van Deemter plate height `H = A + B/u + C u`, metres,
/// at linear velocity `u` m/s.
pub fn van_deemter_h23(a_m: f64, b_m2_s: f64, c_s: f64, velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(a_m, 1.0)
        || !nonnegative23(b_m2_s, 1.0)
        || !nonnegative23(c_s, 1.0e6)
        || !positive23(velocity_m_s, 1.0e6)
    {
        return None;
    }
    ok23(a_m + b_m2_s / velocity_m_s + c_s * velocity_m_s)
}

/// van Deemter optimum velocity `sqrt(B/C)`, m/s.
pub fn van_deemter_optimum_velocity23(b_m2_s: f64, c_s: f64) -> Option<f64> {
    if !positive23(b_m2_s, 1.0) || !positive23(c_s, 1.0e6) {
        return None;
    }
    ok23(b_m2_s.sqrt() / c_s.sqrt())
}

/// Minimum plate height `A + 2 sqrt(B C)`, metres.
pub fn van_deemter_min_h23(a_m: f64, b_m2_s: f64, c_s: f64) -> Option<f64> {
    if !nonnegative23(a_m, 1.0) || !nonnegative23(b_m2_s, 1.0) || !nonnegative23(c_s, 1.0e6) {
        return None;
    }
    // sqrt(B) sqrt(C): the product B C underflows for
    // tiny B and C although its root does not.
    ok23(a_m + 2.0 * b_m2_s.sqrt() * c_s.sqrt())
}

/// Column void (dead) volume from geometry and porosity:
/// `porosity pi r^2 L`, m^3.
pub fn column_void_volume23(radius_m: f64, length_m: f64, porosity: f64) -> Option<f64> {
    if !positive23(radius_m, 1.0e3) || !positive23(length_m, 1.0e6) || !positive23(porosity, 1.0) {
        return None;
    }
    ok23(porosity * std::f64::consts::PI * radius_m * radius_m * length_m)
}

/// Gaussian peak height from area and standard deviation:
/// `area / (sigma sqrt(2 pi))`.
pub fn gaussian_peak_height23(area: f64, sigma_secs: f64) -> Option<f64> {
    if !nonnegative23(area, 1.0e15) || !positive23(sigma_secs, 1.0e12) {
        return None;
    }
    ok23(area / (sigma_secs * (2.0 * std::f64::consts::PI).sqrt()))
}

/// Peak tailing factor at 5% height, `(a + b) / (2a)` with
/// front width `a` and back width `b` at that height.
pub fn tailing_factor23(front_width_secs: f64, back_width_secs: f64) -> Option<f64> {
    if !positive23(front_width_secs, 1.0e12) || !positive23(back_width_secs, 1.0e12) {
        return None;
    }
    ok23((front_width_secs + back_width_secs) / (2.0 * front_width_secs))
}

/// Root-mean-square molecular speed `sqrt(3 R T / M)`, m/s,
/// for molar mass in kg/mol.
pub fn rms_molecular_speed23(temperature_k: f64, molar_mass_kg_mol: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e7) || !positive23(molar_mass_kg_mol, 10.0) {
        return None;
    }
    ok23((3.0 * GAS_CONSTANT23 * temperature_k).sqrt() / molar_mass_kg_mol.sqrt())
}

/// Mean molecular speed `sqrt(8 R T / (pi M))`, m/s.
pub fn mean_molecular_speed23(temperature_k: f64, molar_mass_kg_mol: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e7) || !positive23(molar_mass_kg_mol, 10.0) {
        return None;
    }
    ok23(
        (8.0 * GAS_CONSTANT23 * temperature_k / std::f64::consts::PI).sqrt()
            / molar_mass_kg_mol.sqrt(),
    )
}

/// Most probable molecular speed `sqrt(2 R T / M)`, m/s.
pub fn most_probable_speed23(temperature_k: f64, molar_mass_kg_mol: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e7) || !positive23(molar_mass_kg_mol, 10.0) {
        return None;
    }
    ok23((2.0 * GAS_CONSTANT23 * temperature_k).sqrt() / molar_mass_kg_mol.sqrt())
}

/// Graham's law effusion-rate ratio of gas 1 to gas 2,
/// `sqrt(M2 / M1)`.
pub fn graham_effusion_ratio23(molar_mass1_kg_mol: f64, molar_mass2_kg_mol: f64) -> Option<f64> {
    if !positive23(molar_mass1_kg_mol, 10.0) || !positive23(molar_mass2_kg_mol, 10.0) {
        return None;
    }
    ok23(molar_mass2_kg_mol.sqrt() / molar_mass1_kg_mol.sqrt())
}

/// Knudsen diffusivity in a cylindrical pore,
/// `(2r/3) sqrt(8 R T / (pi M))`, m^2/s.
pub fn knudsen_diffusivity23(
    pore_radius_m: f64,
    temperature_k: f64,
    molar_mass_kg_mol: f64,
) -> Option<f64> {
    if !positive23(pore_radius_m, 1.0) {
        return None;
    }
    ok23((2.0 * pore_radius_m / 3.0) * mean_molecular_speed23(temperature_k, molar_mass_kg_mol)?)
}

/// Mean free path `k_B T / (sqrt(2) pi d^2 p)`, metres, for
/// collision diameter `d` at pressure `p`.
pub fn mean_free_path23(
    temperature_k: f64,
    collision_diameter_m: f64,
    pressure_pa: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e7)
        || !positive23(collision_diameter_m, 1.0e-6)
        || !positive23(pressure_pa, 1.0e12)
    {
        return None;
    }
    ok23(
        BOLTZMANN23 * temperature_k
            / (std::f64::consts::SQRT_2
                * std::f64::consts::PI
                * collision_diameter_m
                * collision_diameter_m
                * pressure_pa),
    )
}

// ---------------------------------------------------------------------
// Chemical and enzyme kinetics.
// ---------------------------------------------------------------------

/// Zero-order concentration `[A]0 - k t`, floored at zero.
pub fn zero_order_conc23(initial: f64, rate_constant: f64, elapsed_secs: f64) -> Option<f64> {
    if !nonnegative23(initial, 1.0e15)
        || !nonnegative23(rate_constant, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    ok23((initial - rate_constant * elapsed_secs).max(0.0))
}

/// Zero-order half-life `[A]0 / (2k)`, seconds.
pub fn zero_order_half_life23(initial: f64, rate_constant: f64) -> Option<f64> {
    if !positive23(initial, 1.0e15) || !positive23(rate_constant, 1.0e15) {
        return None;
    }
    ok23(initial / (2.0 * rate_constant))
}

/// First-order concentration `[A]0 exp(-k t)`.
pub fn first_order_conc23(initial: f64, rate_constant: f64, elapsed_secs: f64) -> Option<f64> {
    if !nonnegative23(initial, 1.0e15)
        || !nonnegative23(rate_constant, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    ok23(initial * (-rate_constant * elapsed_secs).exp())
}

/// First-order half-life `ln2 / k`, seconds.
pub fn first_order_half_life23(rate_constant: f64) -> Option<f64> {
    if !positive23(rate_constant, 1.0e15) {
        return None;
    }
    ok23(std::f64::consts::LN_2 / rate_constant)
}

/// Second-order concentration (single reactant, or equal
/// initial concentrations): `[A]0 / (1 + [A]0 k t)`.
pub fn second_order_conc23(initial: f64, rate_constant: f64, elapsed_secs: f64) -> Option<f64> {
    if !nonnegative23(initial, 1.0e15)
        || !nonnegative23(rate_constant, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    ok23(initial / (1.0 + initial * rate_constant * elapsed_secs))
}

/// Second-order half-life `1 / (k [A]0)`, seconds.
pub fn second_order_half_life23(initial: f64, rate_constant: f64) -> Option<f64> {
    if !positive23(initial, 1.0e15) || !positive23(rate_constant, 1.0e15) {
        return None;
    }
    ok23(1.0 / (rate_constant * initial))
}

/// General nth-order concentration for `n != 1`:
/// `[A]^(1-n) = [A]0^(1-n) + (n-1) k t`; `n = 1` reduces
/// to the first-order exponential.
pub fn nth_order_conc23(
    initial: f64,
    rate_constant: f64,
    order: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !positive23(initial, 1.0e15)
        || !nonnegative23(rate_constant, 1.0e15)
        || !nonnegative23(order, 10.0)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    if (order - 1.0).abs() < 1.0e-12 {
        return first_order_conc23(initial, rate_constant, elapsed_secs);
    }
    if rate_constant == 0.0 || elapsed_secs == 0.0 {
        return Some(initial);
    }
    // Log form: [A] = [A]0 * exp(-ln1p(x)/(n-1)) with
    // x = (n-1) k t [A]0^(n-1). The direct inner^(1/(1-n))
    // amplified rounding by 1/|1-n| near n = 1 and
    // overflowed initial^(1-n) for tiny initial at large
    // order, reporting 0 for an unchanged concentration
    // (proof round 12).
    let d = order - 1.0;
    let log_abs_x = d.abs().ln() + rate_constant.ln() + elapsed_secs.ln() + d * initial.ln();
    if d < 0.0 && log_abs_x >= 0.0 {
        // x <= -1: zero-order-like depletion.
        return Some(0.0);
    }
    let ln1p_x = if d > 0.0 {
        if log_abs_x > 40.0 {
            log_abs_x
        } else if log_abs_x < -40.0 {
            log_abs_x.exp()
        } else {
            log_abs_x.exp().ln_1p()
        }
    } else {
        (-log_abs_x.exp()).ln_1p()
    };
    ok23((initial.ln() - ln1p_x / d).exp())
}

/// General nth-order half-life. For `n != 1`:
/// `(2^(n-1) - 1) / ((n-1) k [A]0^(n-1))`.
pub fn nth_order_half_life23(initial: f64, rate_constant: f64, order: f64) -> Option<f64> {
    if !positive23(initial, 1.0e15)
        || !positive23(rate_constant, 1.0e15)
        || !nonnegative23(order, 10.0)
    {
        return None;
    }
    if (order - 1.0).abs() < 1.0e-12 {
        return first_order_half_life23(rate_constant);
    }
    // expm1((n-1) ln2) instead of 2^(n-1) - 1, which
    // cancelled near n = 1; log domain for the power of
    // the initial concentration (proof round 12).
    let d = order - 1.0;
    let numerator = (d * std::f64::consts::LN_2).exp_m1();
    ok23((numerator.abs().ln() - d.abs().ln() - rate_constant.ln() - d * initial.ln()).exp())
}

/// Time for a first-order decay to reach `fraction` of
/// its initial concentration, `-ln(fraction)/k`, seconds.
pub fn first_order_time_to_fraction23(rate_constant: f64, fraction: f64) -> Option<f64> {
    if !positive23(rate_constant, 1.0e15) || !positive23(fraction, 1.0) {
        return None;
    }
    ok23(-fraction.ln() / rate_constant)
}

/// Time for a second-order decay to reach `fraction` of
/// its initial concentration, `(1/fraction - 1)/(k [A]0)`.
pub fn second_order_time_to_fraction23(
    initial: f64,
    rate_constant: f64,
    fraction: f64,
) -> Option<f64> {
    if !positive23(initial, 1.0e15)
        || !positive23(rate_constant, 1.0e15)
        || !positive23(fraction, 1.0)
    {
        return None;
    }
    // (1 - f)/f, not 1/f - 1: the latter cancels at
    // fraction near 1 (proof round 12).
    ok23((1.0 - fraction) / rate_constant / initial / fraction)
}

/// First-order rate constant from two concentrations a
/// known interval apart: `ln(c1/c2) / dt`, 1/s.
pub fn first_order_k_from_two_points23(conc1: f64, conc2: f64, interval_secs: f64) -> Option<f64> {
    if !positive23(conc1, 1.0e15)
        || !positive23(conc2, 1.0e15)
        || conc2 > conc1
        || !positive23(interval_secs, 1.0e15)
    {
        return None;
    }
    // ln1p form when the drop is small; the formed ratio
    // rounds before the log (proof round 12).
    let log_ratio = if conc1 <= 2.0 * conc2 {
        ((conc1 - conc2) / conc2).ln_1p()
    } else {
        conc1.ln() - conc2.ln()
    };
    ok23(log_ratio / interval_secs)
}

/// Second-order rate constant from two concentrations:
/// `(1/c2 - 1/c1) / dt`.
pub fn second_order_k_from_two_points23(conc1: f64, conc2: f64, interval_secs: f64) -> Option<f64> {
    if !positive23(conc1, 1.0e15)
        || !positive23(conc2, 1.0e15)
        || conc2 > conc1
        || !positive23(interval_secs, 1.0e15)
    {
        return None;
    }
    // (c1 - c2)/(c1 c2 dt) as sequential divisions:
    // 1/c2 - 1/c1 cancels for close concentrations.
    ok23((conc1 - conc2) / conc1 / conc2 / interval_secs)
}

/// Concentrations in a consecutive first-order chain
/// A -> B -> C starting from pure A.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConsecutiveChain23 {
    pub a: f64,
    pub b: f64,
    pub c: f64,
}

/// Consecutive-chain concentrations at time `t` for rates
/// `k1` (A->B) and `k2` (B->C); the equal-rate limit
/// `B = A0 k t exp(-k t)` is used when `k1 == k2`.
pub fn consecutive_chain23(
    initial_a: f64,
    k1: f64,
    k2: f64,
    elapsed_secs: f64,
) -> Option<ConsecutiveChain23> {
    if !nonnegative23(initial_a, 1.0e15)
        || !nonnegative23(k1, 1.0e15)
        || !nonnegative23(k2, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    let a = initial_a * (-k1 * elapsed_secs).exp();
    // B = A0 k1 (exp(-k1 t) - exp(-k2 t)) / (k2 - k1), in
    // the expm1 form that stays accurate for near-equal
    // rates at any scale. The old absolute 1e-15 threshold
    // treated k1=9e-16, k2=0 as "equal" and fabricated
    // product C that can never form (proof round 7).
    let d = k2 - k1;
    let b = if d == 0.0 {
        initial_a * k1 * elapsed_secs * (-k1 * elapsed_secs).exp()
    } else if d > 0.0 {
        initial_a * k1 * (-k1 * elapsed_secs).exp() * (-(-d * elapsed_secs).exp_m1()) / d
    } else {
        initial_a * k1 * (-k2 * elapsed_secs).exp() * (d * elapsed_secs).exp_m1() / d
    };
    let c = (initial_a - a - b).max(0.0);
    if a.is_finite() && b.is_finite() && c.is_finite() {
        Some(ConsecutiveChain23 { a, b, c })
    } else {
        None
    }
}

/// Time of maximum intermediate B in a consecutive chain,
/// `ln(k2/k1) / (k2 - k1)` (`1/k` when the rates are equal).
pub fn consecutive_b_peak_time23(k1: f64, k2: f64) -> Option<f64> {
    if !positive23(k1, 1.0e15) || !positive23(k2, 1.0e15) {
        return None;
    }
    // ln(k2/k1)/(k2-k1) without the absolute near-equal
    // threshold (k1=1e-16, k2=2e-16 are not equal) and
    // without forming k2/k1 when it would overflow.
    let d = k2 - k1;
    if d == 0.0 {
        return ok23(1.0 / k1);
    }
    let ln_ratio = if (d / k1).abs() < 0.5 {
        (d / k1).ln_1p()
    } else {
        k2.ln() - k1.ln()
    };
    ok23(ln_ratio / d)
}

/// Peak intermediate concentration in a consecutive chain.
pub fn consecutive_b_peak_conc23(initial_a: f64, k1: f64, k2: f64) -> Option<f64> {
    if !nonnegative23(initial_a, 1.0e15) || !positive23(k1, 1.0e15) || !positive23(k2, 1.0e15) {
        return None;
    }
    // Closed form B_max = A0 * exp(ln(k1/k2) / (1 - k1/k2)),
    // written -(k2/(k2-k1)) * ln1p((k2-k1)/k1) so near-equal
    // rates keep precision. Evaluating the chain at the
    // peak time refused when that time overflowed (tiny
    // equal rates) although B_max = A0/e is tame (proof 25).
    let exponent = if k1 == k2 {
        -1.0
    } else {
        let d = k2 - k1;
        -(k2 / d) * (d / k1).ln_1p()
    };
    ok23(initial_a * exponent.exp())
}

/// Reversible first-order A <-> B: equilibrium fraction
/// present as B, `kf / (kf + kr)`.
pub fn reversible_equilibrium_fraction_b23(k_forward: f64, k_reverse: f64) -> Option<f64> {
    if !nonnegative23(k_forward, 1.0e15)
        || !nonnegative23(k_reverse, 1.0e15)
        || k_forward + k_reverse <= 0.0
    {
        return None;
    }
    ok23(k_forward / (k_forward + k_reverse))
}

/// Reversible A <-> B relaxation rate `kf + kr`, 1/s; the
/// approach to equilibrium is exponential at this rate.
pub fn reversible_relaxation_rate23(k_forward: f64, k_reverse: f64) -> Option<f64> {
    if !nonnegative23(k_forward, 1.0e15) || !nonnegative23(k_reverse, 1.0e15) {
        return None;
    }
    ok23(k_forward + k_reverse)
}

/// Concentration of B over time in reversible A <-> B
/// starting from pure A at `initial_a`:
/// `B_eq (1 - exp(-(kf+kr) t))`.
pub fn reversible_b_conc23(
    initial_a: f64,
    k_forward: f64,
    k_reverse: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !nonnegative23(initial_a, 1.0e15) || !nonnegative23(elapsed_secs, 1.0e15) {
        return None;
    }
    let frac = reversible_equilibrium_fraction_b23(k_forward, k_reverse)?;
    let rate = reversible_relaxation_rate23(k_forward, k_reverse)?;
    ok23(initial_a * frac * (-(-rate * elapsed_secs).exp_m1()))
}

/// Branching fraction of one channel among parallel
/// first-order reactions with the given rate constants;
/// `index` selects the channel. The slice is bounded.
pub fn parallel_branching_fraction23(rates: &[f64], index: i64) -> Option<f64> {
    if rates.is_empty() || rates.len() > MAX_ITEMS23 {
        return None;
    }
    let idx = count_in23(index, 0, rates.len() as i64 - 1)? as usize;
    let mut total = 0.0_f64;
    for &r in rates {
        if !nonnegative23(r, 1.0e15) {
            return None;
        }
        total += r;
    }
    if total <= 0.0 {
        return None;
    }
    ok23(rates[idx] / total)
}

/// Eyring transition-state rate
/// `(k_B T / h) exp(-dG‡ / (R T))`, 1/s, with the
/// activation free energy in J/mol.
pub fn eyring_rate23(temperature_k: f64, delta_g_activation_j_mol: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6) || !finite_in23(delta_g_activation_j_mol, -1.0e7, 1.0e7) {
        return None;
    }
    // Log domain: the prefactor underflows at tiny T
    // although the Boltzmann factor brings the rate back
    // into range (proof 25).
    let ln_prefactor =
        (BOLTZMANN23 / (2.0 * std::f64::consts::PI * HBAR23)).ln() + temperature_k.ln();
    ok23((ln_prefactor - delta_g_activation_j_mol / (GAS_CONSTANT23 * temperature_k)).exp())
}

/// Activation free energy implied by an Eyring rate, J/mol.
pub fn eyring_delta_g23(temperature_k: f64, rate_per_sec: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6) || !positive23(rate_per_sec, 1.0e30) {
        return None;
    }
    // Log domain: rate/prefactor overflowed (prefactor
    // underflows at tiny T) although the log ratio and
    // dG are representable (proof 25).
    let ln_prefactor =
        (BOLTZMANN23 / (2.0 * std::f64::consts::PI * HBAR23)).ln() + temperature_k.ln();
    ok23(-GAS_CONSTANT23 * temperature_k * (rate_per_sec.ln() - ln_prefactor))
}

/// Activation free energy from enthalpy and entropy,
/// `dH - T dS`, J/mol.
pub fn activation_delta_g23(
    delta_h_j_mol: f64,
    delta_s_j_mol_k: f64,
    temperature_k: f64,
) -> Option<f64> {
    if !finite_in23(delta_h_j_mol, -1.0e7, 1.0e7)
        || !finite_in23(delta_s_j_mol_k, -1.0e5, 1.0e5)
        || !positive23(temperature_k, 1.0e6)
    {
        return None;
    }
    ok23(delta_h_j_mol - temperature_k * delta_s_j_mol_k)
}

/// Michaelis-Menten rate `Vmax S / (Km + S)`.
pub fn michaelis_menten_rate23(vmax: f64, km: f64, substrate: f64) -> Option<f64> {
    if !nonnegative23(vmax, 1.0e15) || !positive23(km, 1.0e15) || !nonnegative23(substrate, 1.0e15)
    {
        return None;
    }
    ok23(scaled_prod_div23(&[vmax, substrate], &[km + substrate]))
}

/// Integrated Michaelis-Menten time to consume substrate
/// from `s0` down to `s`:
/// `t = ((s0 - s) + Km ln(s0/s)) / Vmax`, seconds when
/// `Vmax` is per second.
pub fn michaelis_menten_time23(vmax: f64, km: f64, s0: f64, s: f64) -> Option<f64> {
    if !positive23(vmax, 1.0e15)
        || !positive23(km, 1.0e15)
        || !positive23(s0, 1.0e15)
        || !positive23(s, s0)
    {
        return None;
    }
    ok23(((s0 - s) + km * log_ratio23(s0, s)) / vmax)
}

/// Substrate remaining after a given time under
/// Michaelis-Menten kinetics, by bounded bisection on the
/// integrated equation.
pub fn michaelis_menten_substrate_after23(
    vmax: f64,
    km: f64,
    s0: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !positive23(vmax, 1.0e15)
        || !positive23(km, 1.0e15)
        || !positive23(s0, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    if elapsed_secs == 0.0 {
        return Some(s0);
    }
    // Bisect on u = ln(s/s0) over [-800, 0] instead of on s
    // over [s0*1e-15, s0]: the old bracket floor was
    // returned as a clamped answer when the true substrate
    // had decayed far below it (proof round 7). At
    // u = -800 the substrate underflows f64 for every
    // admitted s0, so a longer elapsed time is honestly 0.
    // t(u) = ((s0 - s0 e^u) + km (-u)) / vmax, decreasing
    // in u.
    let time_at = |u: f64| ((s0 - s0 * u.exp()) + km * (-u)) / vmax;
    if time_at(-800.0) <= elapsed_secs {
        return Some(0.0);
    }
    let (mut lo, mut hi) = (-800.0f64, 0.0f64);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if time_at(mid) > elapsed_secs {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ok23(s0 * (0.5 * (lo + hi)).exp())
}

/// Turnover number `kcat = Vmax / [E]_total`, 1/s.
pub fn kcat23(vmax: f64, enzyme_total: f64) -> Option<f64> {
    if !nonnegative23(vmax, 1.0e15) || !positive23(enzyme_total, 1.0e15) {
        return None;
    }
    ok23(vmax / enzyme_total)
}

/// Catalytic efficiency `kcat / Km`.
pub fn catalytic_efficiency23(kcat: f64, km: f64) -> Option<f64> {
    if !nonnegative23(kcat, 1.0e15) || !positive23(km, 1.0e15) {
        return None;
    }
    ok23(kcat / km)
}

/// Apparent Km under competitive inhibition,
/// `Km (1 + I/Ki)`; Vmax is unchanged.
pub fn competitive_apparent_km23(km: f64, inhibitor: f64, ki: f64) -> Option<f64> {
    if !positive23(km, 1.0e15) || !nonnegative23(inhibitor, 1.0e15) || !positive23(ki, 1.0e15) {
        return None;
    }
    // km + km*I/ki: forming I/ki overflowed for tiny ki
    // even when the apparent Km is finite (proof 14). The
    // direct product is exact in the normal range; the
    // log form covers the extremes (including I = 0 with
    // a subnormal ki, where km/ki * 0 would be NaN).
    if inhibitor == 0.0 {
        return ok23(km);
    }
    let term = km / ki * inhibitor;
    if term.is_finite() {
        ok23(km + term)
    } else {
        ok23(km + (km.ln() + inhibitor.ln() - ki.ln()).exp())
    }
}

/// Apparent Vmax under pure noncompetitive inhibition,
/// `Vmax / (1 + I/Ki)`; Km is unchanged.
pub fn noncompetitive_apparent_vmax23(vmax: f64, inhibitor: f64, ki: f64) -> Option<f64> {
    if !nonnegative23(vmax, 1.0e15) || !nonnegative23(inhibitor, 1.0e15) || !positive23(ki, 1.0e15)
    {
        return None;
    }
    // vmax*ki/(ki + I): forming 1 + I/ki overflowed to
    // inf for tiny ki and collapsed the result to 0.
    ok23(scaled_prod_div23(&[vmax, ki], &[ki + inhibitor]))
}

/// Apparent Vmax and Km under uncompetitive inhibition:
/// both divided by `(1 + I/Ki)`. Returns `(vmax_app, km_app)`.
pub fn uncompetitive_apparent23(vmax: f64, km: f64, inhibitor: f64, ki: f64) -> Option<(f64, f64)> {
    if !nonnegative23(vmax, 1.0e15)
        || !positive23(km, 1.0e15)
        || !nonnegative23(inhibitor, 1.0e15)
        || !positive23(ki, 1.0e15)
    {
        return None;
    }
    // Both scaled by ki/(ki + I); the formed factor
    // 1 + I/ki overflowed to inf for tiny ki, collapsing
    // both apparent values to 0 (proof round 12).
    // Scaled: vmax*ki / km*ki underflowed to 0 although
    // the apparent values are representable (proof 25).
    let vmax_app = scaled_prod_div23(&[vmax, ki], &[ki + inhibitor]);
    let km_app = scaled_prod_div23(&[km, ki], &[ki + inhibitor]);
    (vmax_app.is_finite() && km_app.is_finite()).then_some((vmax_app, km_app))
}

/// Cheng-Prusoff Ki from a competitive IC50:
/// `Ki = IC50 / (1 + S/Km)`.
pub fn cheng_prusoff_ki23(ic50: f64, substrate: f64, km: f64) -> Option<f64> {
    if !positive23(ic50, 1.0e15) || !nonnegative23(substrate, 1.0e15) || !positive23(km, 1.0e15) {
        return None;
    }
    ok23(scaled_prod_div23(&[ic50, km], &[km + substrate]))
}

/// Hill response `Vmax S^n / (K^n + S^n)`; `K` is the
/// half-maximal concentration (EC50/K0.5).
pub fn hill_response23(vmax: f64, k_half: f64, hill_n: f64, substrate: f64) -> Option<f64> {
    if !nonnegative23(vmax, 1.0e15)
        || !positive23(k_half, 1.0e15)
        || !positive23(hill_n, 100.0)
        || !nonnegative23(substrate, 1.0e15)
    {
        return None;
    }
    if substrate == 0.0 || vmax == 0.0 {
        return Some(0.0);
    }
    // Log-sigmoid form: the fraction is
    // 1 / (1 + exp(-n * ln(S/K))). Forming the ratio
    // (S/K)^n first overflowed in `vmax * ratio` for a
    // finite-but-huge ratio (1e300), giving inf/inf, and
    // S/K itself can overflow/underflow for extreme K
    // even when n * ln(S/K) is moderate. The sigmoid
    // saturates to exactly 0 or 1 at the extremes.
    let z = hill_n * log_ratio23(substrate, k_half);
    let fraction = if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let e = z.exp();
        e / (1.0 + e)
    };
    ok23(vmax * fraction)
}

/// Hill coefficient from two fractional responses
/// `f1, f2` at concentrations `s1, s2`:
/// `n = ln( (f2/(1-f2)) / (f1/(1-f1)) ) / ln(s2/s1)`.
pub fn hill_coefficient23(f1: f64, s1: f64, f2: f64, s2: f64) -> Option<f64> {
    if !positive23(f1, 1.0)
        || f1 >= 1.0
        || !positive23(f2, 1.0)
        || f2 >= 1.0
        || !positive23(s1, 1.0e15)
        || !positive23(s2, 1.0e15)
        || s1 == s2
    {
        return None;
    }
    // Log-ratio form: the odds ratio and s2/s1 each
    // overflow/underflow although their logs are tame
    // (proof 25).
    ok23(log_ratio23(f2 / (1.0 - f2), f1 / (1.0 - f1)) / log_ratio23(s2, s1))
}

/// Lineweaver-Burk estimates from `(substrate, rate)`
/// points by least squares on the reciprocals. Returns
/// `(vmax, km)`; the slice is bounded and every point must
/// be positive.
pub fn lineweaver_burk23(points: &[(f64, f64)]) -> Option<(f64, f64)> {
    if points.len() < 2 || points.len() > MAX_ITEMS23 {
        return None;
    }
    let n = points.len() as f64;
    // Centered sums on reciprocals shifted by the first
    // point. The uncentered normal equations cancel
    // catastrophically when the reciprocals are large and
    // close (substrate ~1e-12 gives 1/s ~1e12 with
    // differences ~1e6: n*Sxx - Sx^2 subtracted ~1e25
    // terms to recover a ~1e13 difference). Shifting by
    // the first point first keeps the mean itself exact
    // at the scale of the differences.
    let (s0, v0) = points[0];
    if !positive23(s0, 1.0e15) || !positive23(v0, 1.0e15) {
        return None;
    }
    let (x0, y0) = (1.0 / s0, 1.0 / v0);
    let (mut mean_dx, mut mean_dy) = (0.0, 0.0);
    for &(s, v) in points {
        if !positive23(s, 1.0e15) || !positive23(v, 1.0e15) {
            return None;
        }
        // Accumulate dx/n so a huge reciprocal cannot
        // overflow the running sum before the division.
        mean_dx += (1.0 / s - x0) / n;
        mean_dy += (1.0 / v - y0) / n;
    }
    let (mut sxx, mut sxy) = (0.0, 0.0);
    for &(s, v) in points {
        let dx = (1.0 / s - x0) - mean_dx;
        let dy = (1.0 / v - y0) - mean_dy;
        sxx += dx * dx;
        sxy += dx * dy;
    }
    if sxx <= 0.0 || !sxx.is_finite() || !sxy.is_finite() {
        return None;
    }
    let slope = sxy / sxx;
    // Intercept grouped so the small centered correction
    // is not rounded away against y0 - slope*x0.
    let intercept = (y0 - slope * x0) + (mean_dy - slope * mean_dx);
    if !slope.is_finite() || !intercept.is_finite() || intercept <= 0.0 || slope < 0.0 {
        return None;
    }
    let vmax = 1.0 / intercept;
    let km = slope * vmax;
    if vmax.is_finite() && km.is_finite() {
        Some((vmax, km))
    } else {
        None
    }
}

/// Equilibrium constant from standard free energy,
/// `K = exp(-dG / (R T))`.
pub fn equilibrium_constant23(delta_g_j_mol: f64, temperature_k: f64) -> Option<f64> {
    if !finite_in23(delta_g_j_mol, -1.0e7, 1.0e7) || !positive23(temperature_k, 1.0e6) {
        return None;
    }
    ok23((-delta_g_j_mol / (GAS_CONSTANT23 * temperature_k)).exp())
}

/// Standard free energy from an equilibrium constant,
/// `dG = -R T ln K`, J/mol.
pub fn delta_g_from_equilibrium23(k_eq: f64, temperature_k: f64) -> Option<f64> {
    if !positive23(k_eq, 1.0e300) || !positive23(temperature_k, 1.0e6) {
        return None;
    }
    ok23(-GAS_CONSTANT23 * temperature_k * k_eq.ln())
}

/// van't Hoff shift of an equilibrium constant from `t1`
/// to `t2` at constant reaction enthalpy (J/mol):
/// `ln(K2/K1) = -(dH/R)(1/T2 - 1/T1)`.
pub fn vant_hoff_k23(k1: f64, delta_h_j_mol: f64, t1_k: f64, t2_k: f64) -> Option<f64> {
    if !positive23(k1, 1.0e300)
        || !finite_in23(delta_h_j_mol, -1.0e7, 1.0e7)
        || !positive23(t1_k, 1.0e6)
        || !positive23(t2_k, 1.0e6)
    {
        return None;
    }
    ok23(k1 * (-(delta_h_j_mol / GAS_CONSTANT23) * (1.0 / t2_k - 1.0 / t1_k)).exp())
}

/// Beer-Lambert absorbance `A = epsilon c l`.
pub fn beer_lambert_absorbance23(
    epsilon_per_mol_m: f64,
    conc_mol_m3: f64,
    path_m: f64,
) -> Option<f64> {
    if !nonnegative23(epsilon_per_mol_m, 1.0e12)
        || !nonnegative23(conc_mol_m3, 1.0e12)
        || !nonnegative23(path_m, 1.0e6)
    {
        return None;
    }
    ok23(epsilon_per_mol_m * conc_mol_m3 * path_m)
}

/// Transmittance from absorbance, `10^-A`.
pub fn transmittance_from_absorbance23(absorbance: f64) -> Option<f64> {
    if !nonnegative23(absorbance, 1.0e6) {
        return None;
    }
    ok23(10.0_f64.powf(-absorbance))
}

/// Absorbance from transmittance, `-log10(T)`.
pub fn absorbance_from_transmittance23(transmittance: f64) -> Option<f64> {
    if !positive23(transmittance, 1.0) {
        return None;
    }
    ok23(-transmittance.log10())
}

/// Fraction of a weak acid in its deprotonated form at a
/// given pH: `1 / (1 + 10^(pKa - pH))`.
pub fn acid_deprotonated_fraction23(ph: f64, pka: f64) -> Option<f64> {
    if !finite_in23(ph, -10.0, 30.0) || !finite_in23(pka, -10.0, 30.0) {
        return None;
    }
    ok23(1.0 / (1.0 + 10.0_f64.powf(pka - ph)))
}

/// Henderson-Hasselbalch pH from pKa and the
/// base/acid concentration ratio.
pub fn henderson_hasselbalch_ph23(pka: f64, base_to_acid_ratio: f64) -> Option<f64> {
    if !finite_in23(pka, -10.0, 30.0) || !positive23(base_to_acid_ratio, 1.0e30) {
        return None;
    }
    ok23(pka + base_to_acid_ratio.log10())
}

/// Catalyst turnover frequency: moles of product per mole
/// of catalyst per second, from a production rate.
pub fn turnover_frequency23(product_rate_mol_s: f64, catalyst_mol: f64) -> Option<f64> {
    if !nonnegative23(product_rate_mol_s, 1.0e15) || !positive23(catalyst_mol, 1.0e15) {
        return None;
    }
    ok23(product_rate_mol_s / catalyst_mol)
}

/// Shared logistic core `K / (1 + ((K - x0)/x0) exp(-r t))`
/// for already-validated inputs (`0 < x0 <= K`, `r, t >= 0`).
/// Evaluated through the log-odds: the odds `(K - x0)/x0`
/// overflow to infinity for a tiny `x0`, and `inf * exp(-r t)`
/// is NaN once the exponential underflows, even though the
/// true value has simply saturated at `K`. With
/// `log_q = ln(odds) - r t` the result is `K / (1 + e^log_q)`,
/// branched so the exponential argument is never positive.
fn logistic_core23(carrying: f64, initial: f64, rate: f64, elapsed: f64) -> Option<f64> {
    if initial == carrying || rate == 0.0 || elapsed == 0.0 {
        return Some(initial);
    }
    let log_odds = (carrying - initial).ln() - initial.ln();
    let log_q = log_odds - rate * elapsed;
    if log_q > 0.0 {
        let inv_q = (-log_q).exp();
        ok23(carrying * inv_q / (1.0 + inv_q))
    } else {
        ok23(carrying / (1.0 + log_q.exp()))
    }
}

/// Autocatalytic logistic concentration
/// `K / (1 + ((K - x0)/x0) exp(-r t))`, the solution of
/// `dx/dt = r x (1 - x/K)`; shared with population growth
/// but stated here for A + X -> 2X style kinetics.
pub fn autocatalytic_conc23(
    carrying: f64,
    initial: f64,
    rate: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !positive23(carrying, 1.0e15)
        || !positive23(initial, carrying)
        || !nonnegative23(rate, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    logistic_core23(carrying, initial, rate, elapsed_secs)
}

// ---------------------------------------------------------------------
// Population and epidemic dynamics.
// ---------------------------------------------------------------------

/// Exponential growth `N0 exp(r t)`; `r` may be negative.
pub fn exponential_growth23(initial: f64, rate: f64, elapsed: f64) -> Option<f64> {
    if !nonnegative23(initial, 1.0e18)
        || !finite_in23(rate, -1.0e6, 1.0e6)
        || !nonnegative23(elapsed, 1.0e12)
    {
        return None;
    }
    ok23(initial * (rate * elapsed).exp())
}

/// Doubling time `ln2 / r` for a positive growth rate.
pub fn doubling_time23(rate: f64) -> Option<f64> {
    if !positive23(rate, 1.0e6) {
        return None;
    }
    ok23(std::f64::consts::LN_2 / rate)
}

/// Halving time `ln2 / |r|` for a negative growth rate.
pub fn halving_time23(rate: f64) -> Option<f64> {
    if !finite_in23(rate, -1.0e6, -f64::MIN_POSITIVE) {
        return None;
    }
    ok23(std::f64::consts::LN_2 / rate.abs())
}

/// Growth rate implied by a doubling time, `ln2 / T_d`.
pub fn rate_from_doubling_time23(doubling_time: f64) -> Option<f64> {
    if !positive23(doubling_time, 1.0e12) {
        return None;
    }
    ok23(std::f64::consts::LN_2 / doubling_time)
}

/// Continuous growth rate from two counts an interval
/// apart, `ln(N2/N1) / dt`.
pub fn growth_rate_from_counts23(n1: f64, n2: f64, interval: f64) -> Option<f64> {
    if !positive23(n1, 1.0e18) || !positive23(n2, 1.0e18) || !positive23(interval, 1.0e12) {
        return None;
    }
    ok23(log_ratio23(n2, n1) / interval)
}

/// Compound annual growth rate `(N2/N1)^(1/years) - 1`.
pub fn cagr23(n1: f64, n2: f64, years: f64) -> Option<f64> {
    if !positive23(n1, 1.0e18) || !positive23(n2, 1.0e18) || !positive23(years, 1.0e9) {
        return None;
    }
    // expm1 of the log ratio: forming the power first
    // rounds a tiny growth rate onto the f64 grid at 1
    // (spacing 2.2e-16), and N2/N1 itself can overflow.
    ok23((log_ratio23(n2, n1) / years).exp_m1())
}

/// Logistic population `K / (1 + ((K-N0)/N0) exp(-r t))`.
/// Carrying capacity up to 1e18, matching the other
/// logistic population functions; this previously
/// delegated to the 1e15-capped autocatalytic form and
/// refused large populations the rest of the family
/// accepts. Rate/elapsed caps are the ones the
/// delegation previously imposed.
pub fn logistic_population23(
    carrying_capacity: f64,
    initial: f64,
    rate: f64,
    elapsed: f64,
) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18)
        || !positive23(initial, carrying_capacity)
        || !nonnegative23(rate, 1.0e15)
        || !nonnegative23(elapsed, 1.0e15)
    {
        return None;
    }
    logistic_core23(carrying_capacity, initial, rate, elapsed)
}

/// Logistic inflection time `ln((K-N0)/N0) / r`, when the
/// population passes `K/2` growing fastest; negative if it
/// started above `K/2`.
pub fn logistic_inflection_time23(carrying_capacity: f64, initial: f64, rate: f64) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18)
        || !positive23(initial, carrying_capacity)
        || initial >= carrying_capacity
        || !positive23(rate, 1.0e6)
    {
        return None;
    }
    // Log-ratio form: (K - N0)/N0 overflows for tiny N0
    // although its logarithm is tame.
    ok23(log_ratio23(carrying_capacity - initial, initial) / rate)
}

/// Maximum logistic growth rate `r K / 4`, at `N = K/2`.
pub fn logistic_max_growth_rate23(carrying_capacity: f64, rate: f64) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18) || !positive23(rate, 1.0e6) {
        return None;
    }
    ok23(rate * carrying_capacity / 4.0)
}

/// Time for a logistic population to reach `fraction` of
/// carrying capacity.
pub fn logistic_time_to_fraction23(
    carrying_capacity: f64,
    initial: f64,
    rate: f64,
    fraction: f64,
) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18)
        || !positive23(initial, carrying_capacity)
        || initial >= carrying_capacity
        || !positive23(rate, 1.0e6)
        || !positive23(fraction, 1.0)
        || fraction >= 1.0
    {
        return None;
    }
    // Log-odds throughout: the formed odds overflow when
    // the initial population is subnormal (proof 14).
    let log_odds0 = log_ratio23(carrying_capacity - initial, initial);
    let log_odds_target = log_ratio23(fraction, 1.0 - fraction);
    ok23((log_odds0 + log_odds_target) / rate)
}

/// Gompertz population `K exp(-b exp(-r t))`.
pub fn gompertz_population23(
    carrying_capacity: f64,
    b: f64,
    rate: f64,
    elapsed: f64,
) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18)
        || !positive23(b, 1.0e9)
        || !nonnegative23(rate, 1.0e6)
        || !nonnegative23(elapsed, 1.0e12)
    {
        return None;
    }
    ok23(carrying_capacity * (-b * (-rate * elapsed).exp()).exp())
}

/// Gompertz inflection time `ln(b) / r`, where the
/// population is `K/e`.
pub fn gompertz_inflection_time23(b: f64, rate: f64) -> Option<f64> {
    if !positive23(b, 1.0e9) || !positive23(rate, 1.0e6) {
        return None;
    }
    ok23(b.ln() / rate)
}

/// Lotka-Volterra coexistence equilibrium
/// `(gamma/delta, alpha/beta)` for prey growth `alpha`,
/// predation `beta`, predator death `gamma`, conversion
/// `delta`. Returns `(prey, predator)`.
pub fn lotka_volterra_equilibrium23(
    alpha: f64,
    beta: f64,
    gamma: f64,
    delta: f64,
) -> Option<(f64, f64)> {
    if !positive23(alpha, 1.0e9)
        || !positive23(beta, 1.0e9)
        || !positive23(gamma, 1.0e9)
        || !positive23(delta, 1.0e9)
    {
        return None;
    }
    let prey = gamma / delta;
    let predator = alpha / beta;
    (prey.is_finite() && predator.is_finite()).then_some((prey, predator))
}

/// Linearised Lotka-Volterra oscillation period near
/// coexistence, `2 pi / sqrt(alpha gamma)`.
pub fn lotka_volterra_period23(alpha: f64, gamma: f64) -> Option<f64> {
    if !positive23(alpha, 1.0e9) || !positive23(gamma, 1.0e9) {
        return None;
    }
    ok23(2.0 * std::f64::consts::PI / (alpha * gamma).sqrt())
}

/// Euler-Lotka approximation `r = ln(R0) / T` from net
/// reproductive rate and mean generation time.
pub fn euler_lotka_rate23(r0: f64, generation_time: f64) -> Option<f64> {
    if !positive23(r0, 1.0e12) || !positive23(generation_time, 1.0e12) {
        return None;
    }
    ok23(r0.ln() / generation_time)
}

/// Net reproductive rate from growth rate and generation
/// time, `R0 = exp(r T)`.
pub fn r0_from_rate_and_generation23(rate: f64, generation_time: f64) -> Option<f64> {
    if !finite_in23(rate, -1.0e6, 1.0e6) || !positive23(generation_time, 1.0e12) {
        return None;
    }
    ok23((rate * generation_time).exp())
}

/// Basic reproduction number of an SIR model,
/// `R0 = beta / gamma`.
pub fn sir_r0_23(beta: f64, gamma: f64) -> Option<f64> {
    if !nonnegative23(beta, 1.0e9) || !positive23(gamma, 1.0e9) {
        return None;
    }
    ok23(beta / gamma)
}

/// Herd-immunity threshold `1 - 1/R0` (zero when R0 <= 1).
pub fn herd_immunity_threshold23(r0: f64) -> Option<f64> {
    if !nonnegative23(r0, 1.0e12) {
        return None;
    }
    if r0 <= 1.0 {
        return Some(0.0);
    }
    // (R0 - 1)/R0, not 1 - 1/R0: at R0 = 1 + EPSILON the
    // latter rounds 1/R0 to 1 and reports a zero threshold
    // for a threshold of EPSILON. The subtraction is exact
    // (Sterbenz) for R0 in [1, 2], where it matters.
    ok23((r0 - 1.0) / r0)
}

/// Critical vaccination coverage for a vaccine of given
/// efficacy, `(1 - 1/R0) / efficacy`; can exceed 1, meaning
/// elimination by that vaccine alone is impossible.
pub fn critical_vaccination_coverage23(r0: f64, efficacy: f64) -> Option<f64> {
    if !positive23(efficacy, 1.0) {
        return None;
    }
    ok23(herd_immunity_threshold23(r0)? / efficacy)
}

/// Effective reproduction number under an immune fraction,
/// `R0 (1 - immune)`.
pub fn effective_r23(r0: f64, immune_fraction: f64) -> Option<f64> {
    if !nonnegative23(r0, 1.0e12) || !fraction23(immune_fraction) {
        return None;
    }
    ok23(r0 * (1.0 - immune_fraction))
}

/// SIR final attack rate: the nonzero root of
/// `z = 1 - exp(-R0 z)`, by bounded bisection (zero when
/// `R0 <= 1` and the initial infected fraction is ignored).
pub fn sir_final_size23(r0: f64) -> Option<f64> {
    if !nonnegative23(r0, 1.0e12) {
        return None;
    }
    if r0 <= 1.0 {
        return Some(0.0);
    }
    let (mut lo, mut hi) = (0.0_f64, 1.0_f64);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        // expm1 form: 1 - exp(-R0 z) is rounding noise at
        // the z ~ 2(R0-1) scale near R0 = 1 (proof 12).
        if -(-r0 * mid).exp_m1() > mid {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ok23(0.5 * (lo + hi))
}

/// Peak infected fraction in an SIR epidemic starting
/// essentially fully susceptible:
/// `I_max = 1 - (1 + ln R0) / R0` (zero when R0 <= 1).
pub fn sir_peak_prevalence23(r0: f64) -> Option<f64> {
    if !nonnegative23(r0, 1.0e12) {
        return None;
    }
    if r0 <= 1.0 {
        return Some(0.0);
    }
    // (R0 - 1 - ln R0)/R0, not 1 - (1 + ln R0)/R0: near
    // R0 = 1 the peak is ~(R0-1)^2/2, far below the f64
    // spacing at 1, so the latter rounds to exactly 0.
    // For small x = R0 - 1 even x - ln_1p(x) cancels, so
    // use its series x^2/2 - x^3/3 + x^4/4 - ... there.
    let x = r0 - 1.0;
    let numerator = if x <= 0.01 {
        // Horner form of x^2 * (1/2 - x/3 + x^2/4 - ...);
        // at x <= 0.01 the first omitted term is below
        // 1e-18 relative.
        let series = 1.0 / 2.0
            + x * (-1.0 / 3.0
                + x * (1.0 / 4.0
                    + x * (-1.0 / 5.0
                        + x * (1.0 / 6.0
                            + x * (-1.0 / 7.0
                                + x * (1.0 / 8.0 + x * (-1.0 / 9.0 + x * (1.0 / 10.0))))))));
        x * x * series
    } else if r0 <= 2.0 {
        x - x.ln_1p()
    } else {
        x - r0.ln()
    };
    ok23(numerator / r0)
}

/// Early exponential growth rate of an SIR epidemic,
/// `gamma (R0 - 1)`.
pub fn sir_early_growth_rate23(beta: f64, gamma: f64) -> Option<f64> {
    if !nonnegative23(beta, 1.0e9) || !positive23(gamma, 1.0e9) {
        return None;
    }
    ok23(beta - gamma)
}

/// Epidemic doubling time from `R` and a fixed generation
/// interval, `Tg ln2 / ln R` (needs R > 1).
pub fn epidemic_doubling_time23(r: f64, generation_interval: f64) -> Option<f64> {
    if !positive23(r, 1.0e12) || r <= 1.0 || !positive23(generation_interval, 1.0e12) {
        return None;
    }
    ok23(generation_interval * std::f64::consts::LN_2 / r.ln())
}

/// `R` implied by an observed doubling time and a fixed
/// generation interval, `exp(Tg ln2 / T_d)`.
pub fn r_from_doubling_time23(doubling_time: f64, generation_interval: f64) -> Option<f64> {
    if !positive23(doubling_time, 1.0e12) || !positive23(generation_interval, 1.0e12) {
        return None;
    }
    ok23((generation_interval * std::f64::consts::LN_2 / doubling_time).exp())
}

/// Summary of a deterministic SIR/SEIR integration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EpidemicSummary23 {
    pub peak_infected_fraction: f64,
    pub peak_time: f64,
    pub final_attack_rate: f64,
    pub final_susceptible_fraction: f64,
}

/// Integrate the SIR ODEs (fractions, RK4, bounded steps)
/// from `initial_infected` with the rest susceptible, over
/// `duration` in the same time unit as `1/gamma`.
pub fn simulate_sir23(
    beta: f64,
    gamma: f64,
    initial_infected: f64,
    duration: f64,
    steps: i64,
) -> Option<EpidemicSummary23> {
    if !nonnegative23(beta, 1.0e9)
        || !positive23(gamma, 1.0e9)
        || !positive23(initial_infected, 1.0)
        || initial_infected >= 1.0
        || !positive23(duration, 1.0e12)
    {
        return None;
    }
    let n = count_in23(steps, 1, MAX_SIM_STEPS23)? as usize;
    let dt = duration / n as f64;
    // Refuse step sizes RK4 cannot integrate honestly;
    // clamping an exploded step into [0,1] fabricates a
    // plausible summary (R0=10 in 1 step read as no spread).
    if dt * (beta + gamma) > 1.0 {
        return None;
    }
    let (mut s, mut i) = (1.0 - initial_infected, initial_infected);
    let deriv = |s: f64, i: f64| (-beta * s * i, beta * s * i - gamma * i);
    let (mut peak_i, mut peak_t) = (i, 0.0);
    for step in 1..=n {
        let (ds1, di1) = deriv(s, i);
        let (ds2, di2) = deriv(s + 0.5 * dt * ds1, i + 0.5 * dt * di1);
        let (ds3, di3) = deriv(s + 0.5 * dt * ds2, i + 0.5 * dt * di2);
        let (ds4, di4) = deriv(s + dt * ds3, i + dt * di3);
        s += dt * (ds1 + 2.0 * ds2 + 2.0 * ds3 + ds4) / 6.0;
        i += dt * (di1 + 2.0 * di2 + 2.0 * di3 + di4) / 6.0;
        if !s.is_finite() || !i.is_finite() {
            return None;
        }
        s = s.clamp(0.0, 1.0);
        i = i.clamp(0.0, 1.0);
        if i > peak_i {
            peak_i = i;
            peak_t = step as f64 * dt;
        }
    }
    Some(EpidemicSummary23 {
        peak_infected_fraction: peak_i,
        peak_time: peak_t,
        final_attack_rate: 1.0 - s,
        final_susceptible_fraction: s,
    })
}

/// Integrate the SEIR ODEs (fractions, RK4, bounded steps)
/// with latent rate `sigma` (1/incubation period).
pub fn simulate_seir23(
    beta: f64,
    sigma: f64,
    gamma: f64,
    initial_infected: f64,
    duration: f64,
    steps: i64,
) -> Option<EpidemicSummary23> {
    if !nonnegative23(beta, 1.0e9)
        || !positive23(sigma, 1.0e9)
        || !positive23(gamma, 1.0e9)
        || !positive23(initial_infected, 1.0)
        || initial_infected >= 1.0
        || !positive23(duration, 1.0e12)
    {
        return None;
    }
    let n = count_in23(steps, 1, MAX_SIM_STEPS23)? as usize;
    let dt = duration / n as f64;
    if dt * (beta + sigma + gamma) > 1.0 {
        return None;
    }
    let (mut s, mut e, mut i) = (1.0 - initial_infected, 0.0, initial_infected);
    let deriv = |s: f64, e: f64, i: f64| {
        (
            -beta * s * i,
            beta * s * i - sigma * e,
            sigma * e - gamma * i,
        )
    };
    let (mut peak_i, mut peak_t) = (i, 0.0);
    for step in 1..=n {
        let (ds1, de1, di1) = deriv(s, e, i);
        let (ds2, de2, di2) = deriv(s + 0.5 * dt * ds1, e + 0.5 * dt * de1, i + 0.5 * dt * di1);
        let (ds3, de3, di3) = deriv(s + 0.5 * dt * ds2, e + 0.5 * dt * de2, i + 0.5 * dt * di2);
        let (ds4, de4, di4) = deriv(s + dt * ds3, e + dt * de3, i + dt * di3);
        s += dt * (ds1 + 2.0 * ds2 + 2.0 * ds3 + ds4) / 6.0;
        e += dt * (de1 + 2.0 * de2 + 2.0 * de3 + de4) / 6.0;
        i += dt * (di1 + 2.0 * di2 + 2.0 * di3 + di4) / 6.0;
        if !s.is_finite() || !e.is_finite() || !i.is_finite() {
            return None;
        }
        s = s.clamp(0.0, 1.0);
        e = e.clamp(0.0, 1.0);
        i = i.clamp(0.0, 1.0);
        if i > peak_i {
            peak_i = i;
            peak_t = step as f64 * dt;
        }
    }
    Some(EpidemicSummary23 {
        peak_infected_fraction: peak_i,
        peak_time: peak_t,
        final_attack_rate: 1.0 - s,
        final_susceptible_fraction: s,
    })
}

/// Branching-process extinction probability for Poisson
/// offspring with mean `R`: the smallest root of
/// `q = exp(R (q - 1))` when R > 1, else 1. (`1/R` is the
/// geometric-offspring answer; proof round 7.)
pub fn branching_extinction_probability23(r: f64) -> Option<f64> {
    if !nonnegative23(r, 1.0e12) {
        return None;
    }
    if r <= 1.0 {
        return Some(1.0);
    }
    // Bisection on f(q) = exp(R(q-1)) - q over [0, 1/R]:
    // f(0) = exp(-R) > 0 (or underflows to the honest 0
    // root at huge R) and f(1/R) = exp(1-R) - 1/R < 0.
    let (mut lo, mut hi) = (0.0f64, 1.0 / r);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if (r * (mid - 1.0)).exp() > mid {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ok23(0.5 * (lo + hi))
}

/// Expected total progeny (including the ancestor) of a
/// subcritical branching process, `1 / (1 - R)`, R < 1.
pub fn branching_expected_total23(r: f64) -> Option<f64> {
    if !nonnegative23(r, 1.0) || r >= 1.0 {
        return None;
    }
    ok23(1.0 / (1.0 - r))
}

/// Expected cases in generation `generation` from one
/// ancestor, `R^generation` (generation 0 is the ancestor).
pub fn branching_generation_size23(r: f64, generation: i64) -> Option<f64> {
    let g = count_in23(generation, 0, 10_000)?;
    if !nonnegative23(r, 1.0e12) {
        return None;
    }
    ok23(r.powi(g as i32))
}

/// Gompertz-Makeham mortality hazard `c + a exp(b x)` at
/// age `x`.
pub fn gompertz_makeham_hazard23(a: f64, b: f64, c: f64, age: f64) -> Option<f64> {
    if !nonnegative23(a, 1.0e9)
        || !finite_in23(b, -10.0, 10.0)
        || !nonnegative23(c, 1.0e9)
        || !nonnegative23(age, 1.0e6)
    {
        return None;
    }
    ok23(c + a * (b * age).exp())
}

/// Gompertz survival from birth to age `x`:
/// `exp(-(a/b)(exp(b x) - 1))` (Makeham term excluded).
pub fn gompertz_survival23(a: f64, b: f64, age: f64) -> Option<f64> {
    if !nonnegative23(a, 1.0e9) || !positive23(b, 10.0) || !nonnegative23(age, 1.0e6) {
        return None;
    }
    if a == 0.0 || age == 0.0 {
        return Some(1.0);
    }
    // Exponent (a/b)(exp(b*age) - 1), rewritten as
    // a*age * expm1(u)/u with u = b*age: exp(u) - 1
    // vanishes for tiny u (b*age = 1e-18 read as survival
    // 1 instead of exp(-1) when a/b = 1e18), and a/b
    // itself overflows for tiny b. expm1(u)/u -> 1 as
    // u -> 0, and overflow of expm1 at huge u honestly
    // saturates the survival to 0 (a, age > 0 here).
    let u = b * age;
    let exponent = if u == 0.0 {
        a * age
    } else {
        a * age * (u.exp_m1() / u)
    };
    ok23((-exponent).exp())
}

/// Life expectancy from a survivorship curve sampled at
/// equally spaced ages `dt` apart, trapezoidal integral of
/// `l(x)` (starting at `l = 1`). The slice is bounded.
pub fn life_expectancy_from_survival23(survival: &[f64], dt: f64) -> Option<f64> {
    if survival.len() < 2 || survival.len() > MAX_ITEMS23 || !positive23(dt, 1.0e9) {
        return None;
    }
    // A survivorship curve starts at l = 1 and cannot
    // increase; impossible curves integrated to plausible
    // life expectancies (proof 18).
    if !fraction23(survival[0]) || (survival[0] - 1.0).abs() > 1e-9 {
        return None;
    }
    let mut area = 0.0_f64;
    for pair in survival.windows(2) {
        if !fraction23(pair[0]) || !fraction23(pair[1]) || pair[1] > pair[0] {
            return None;
        }
        area += 0.5 * (pair[0] + pair[1]) * dt;
    }
    ok23(area)
}

/// Wright-Fisher one-generation drift variance of an allele
/// frequency, `p (1-p) / (2 Ne)`.
pub fn drift_variance23(p: f64, effective_population: f64) -> Option<f64> {
    if !fraction23(p) || !positive23(effective_population, 1.0e18) {
        return None;
    }
    ok23(p * (1.0 - p) / (2.0 * effective_population))
}

/// Expected heterozygosity after `generations` of drift,
/// `H0 (1 - 1/(2Ne))^t`.
pub fn heterozygosity_after_drift23(
    h0: f64,
    effective_population: f64,
    generations: f64,
) -> Option<f64> {
    if !fraction23(h0)
        || !positive23(effective_population, 1.0e18)
        || !nonnegative23(generations, 1.0e15)
    {
        return None;
    }
    // ln_1p form: 1 - 1/(2Ne) rounds to 1 for Ne > ~4e15
    // and the drift vanished entirely (proof round 7).
    ok23(h0 * (generations * (-1.0 / (2.0 * effective_population)).ln_1p()).exp())
}

/// Generations for heterozygosity to halve under drift,
/// `ln(1/2) / ln(1 - 1/(2Ne))` (about `1.386 Ne`).
pub fn heterozygosity_half_life_generations23(effective_population: f64) -> Option<f64> {
    if !positive23(effective_population, 1.0e18) || effective_population <= 0.5 {
        return None;
    }
    ok23(std::f64::consts::LN_2 / -(-1.0 / (2.0 * effective_population)).ln_1p())
}

/// Allele frequency under genic selection
/// `dp/dt = s p (1-p)`, solved in closed form.
pub fn selection_allele_frequency23(
    p0: f64,
    selection_coeff: f64,
    generations: f64,
) -> Option<f64> {
    if !positive23(p0, 1.0)
        || p0 >= 1.0
        || !finite_in23(selection_coeff, -100.0, 100.0)
        || !nonnegative23(generations, 1.0e12)
    {
        return None;
    }
    // Logistic of log-odds: forming odds overflowed to
    // inf and saturated p to exactly 1 (or 0) for a
    // representable frequency (proof round 12).
    let log_odds = p0.ln() - (1.0 - p0).ln() + selection_coeff * generations;
    let p = if log_odds >= 0.0 {
        1.0 / (1.0 + (-log_odds).exp())
    } else {
        let e = log_odds.exp();
        e / (1.0 + e)
    };
    ok23(p)
}

/// Generations for a selected allele to move from `p0` to
/// `p1` under genic selection.
pub fn selection_sweep_time23(p0: f64, p1: f64, selection_coeff: f64) -> Option<f64> {
    if !positive23(p0, 1.0)
        || p0 >= 1.0
        || !positive23(p1, 1.0)
        || p1 >= 1.0
        || !finite_in23(selection_coeff, -100.0, 100.0)
        || selection_coeff == 0.0
    {
        return None;
    }
    // Difference of log-odds, not log of formed odds.
    let logit = |p: f64| p.ln() - (1.0 - p).ln();
    let generations = (logit(p1) - logit(p0)) / selection_coeff;
    // A negative time means the requested direction is
    // impossible for the sign of the selection coefficient.
    if generations < 0.0 {
        return None;
    }
    ok23(generations)
}

/// Mutation-selection balance frequency for a deleterious
/// recessive allele, `sqrt(mu / s)`.
pub fn mutation_selection_balance_recessive23(
    mutation_rate: f64,
    selection_coeff: f64,
) -> Option<f64> {
    if !nonnegative23(mutation_rate, 1.0) || !positive23(selection_coeff, 100.0) {
        return None;
    }
    // A balance above 1 is not a frequency (proof 23).
    let balance = (mutation_rate / selection_coeff).sqrt();
    (balance <= 1.0).then(|| ok23(balance)).flatten()
}

/// Mutation-selection balance for a deleterious dominant
/// allele, `mu / s`.
pub fn mutation_selection_balance_dominant23(
    mutation_rate: f64,
    selection_coeff: f64,
) -> Option<f64> {
    if !nonnegative23(mutation_rate, 1.0) || !positive23(selection_coeff, 100.0) {
        return None;
    }
    let balance = mutation_rate / selection_coeff;
    (balance <= 1.0).then(|| ok23(balance)).flatten()
}

/// Hardy-Weinberg genotype frequencies `(AA, Aa, aa)` for
/// allele frequency `p` of A.
pub fn hardy_weinberg23(p: f64) -> Option<(f64, f64, f64)> {
    if !fraction23(p) {
        return None;
    }
    let q = 1.0 - p;
    Some((p * p, 2.0 * p * q, q * q))
}

/// Expected time to the most recent common ancestor of a
/// pair of gene copies, `2 Ne` generations.
pub fn coalescent_pair_tmrca23(effective_population: f64) -> Option<f64> {
    if !positive23(effective_population, 1.0e18) {
        return None;
    }
    ok23(2.0 * effective_population)
}

/// Expected total branch length of a coalescent tree for
/// `sample_size` copies, `4 Ne H_{n-1}` generations.
pub fn coalescent_total_branch_length23(
    effective_population: f64,
    sample_size: i64,
) -> Option<f64> {
    let n = count_in23(sample_size, 2, 1_000_000)?;
    if !positive23(effective_population, 1.0e18) {
        return None;
    }
    let harmonic: f64 = (1..n).map(|k| 1.0 / k as f64).sum();
    ok23(4.0 * effective_population * harmonic)
}

/// Dependency ratio `(young + old) / working_age`.
pub fn dependency_ratio23(young: f64, old: f64, working_age: f64) -> Option<f64> {
    if !nonnegative23(young, 1.0e18)
        || !nonnegative23(old, 1.0e18)
        || !positive23(working_age, 1.0e18)
    {
        return None;
    }
    ok23((young + old) / working_age)
}

// ---------------------------------------------------------------------
// Astrophysical timescales.
// ---------------------------------------------------------------------

/// Schwarzschild radius `2 G M / c^2`, metres.
pub fn schwarzschild_radius23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(2.0 * GRAVITATIONAL_CONSTANT23 * mass_kg / (SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23))
}

/// Photon-sphere radius `3 G M / c^2`, metres.
pub fn photon_sphere_radius23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(3.0 * GRAVITATIONAL_CONSTANT23 * mass_kg / (SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23))
}

/// ISCO radius for a non-spinning black hole, `6 G M / c^2`.
pub fn isco_radius23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(6.0 * GRAVITATIONAL_CONSTANT23 * mass_kg / (SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23))
}

/// Orbital frequency at the ISCO of a non-spinning hole,
/// `c^3 / (6^1.5 2 pi G M)`, Hz.
pub fn isco_orbital_freq23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(
        SPEED_OF_LIGHT23.powi(3)
            / (6.0_f64.powf(1.5) * 2.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * mass_kg),
    )
}

/// Hawking temperature `hbar c^3 / (8 pi G M k_B)`, kelvin.
pub fn hawking_temperature23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(
        HBAR23 * SPEED_OF_LIGHT23.powi(3)
            / (8.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * mass_kg * BOLTZMANN23),
    )
}

/// Hawking evaporation lifetime
/// `5120 pi G^2 M^3 / (hbar c^4)`, seconds (greybody-free
/// textbook constant).
pub fn hawking_evaporation_time23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    // Constant folded first, then M thrice: M^3 overflows
    // at the mass cap although the lifetime does not.
    let coeff = 5120.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * GRAVITATIONAL_CONSTANT23
        / HBAR23
        / SPEED_OF_LIGHT23.powi(4);
    ok23(coeff * mass_kg * mass_kg * mass_kg)
}

/// Mass remaining after Hawking evaporation for a given
/// time, from `M^3(t) = M0^3 (1 - t/t_evap)`, kg.
pub fn hawking_mass_after23(mass_kg: f64, elapsed_secs: f64) -> Option<f64> {
    if !nonnegative23(elapsed_secs, 1.0e100) {
        return None;
    }
    let t_evap = hawking_evaporation_time23(mass_kg)?;
    if elapsed_secs >= t_evap {
        return Some(0.0);
    }
    ok23(mass_kg * (1.0 - elapsed_secs / t_evap).cbrt())
}

/// Hawking luminosity `hbar c^6 / (15360 pi G^2 M^2)`, watts.
pub fn hawking_luminosity23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(
        HBAR23 * SPEED_OF_LIGHT23.powi(6)
            / (15360.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23.powi(2) * mass_kg.powi(2)),
    )
}

/// Chirp mass `(m1 m2)^(3/5) / (m1 + m2)^(1/5)`, kg.
pub fn chirp_mass23(m1_kg: f64, m2_kg: f64) -> Option<f64> {
    if !positive23(m1_kg, 1.0e45) || !positive23(m2_kg, 1.0e45) {
        return None;
    }
    // Interleaved: m1 m2 overflows at the cap and
    // underflows for tiny masses.
    ok23(m1_kg.powf(0.6) / (m1_kg + m2_kg).powf(0.2) * m2_kg.powf(0.6))
}

/// Symmetric mass ratio `m1 m2 / (m1 + m2)^2` (max 0.25).
pub fn symmetric_mass_ratio23(m1_kg: f64, m2_kg: f64) -> Option<f64> {
    if !positive23(m1_kg, 1.0e45) || !positive23(m2_kg, 1.0e45) {
        return None;
    }
    let total = m1_kg + m2_kg;
    ok23(m1_kg / total * (m2_kg / total))
}

/// Leading-order time to merger from gravitational-wave
/// frequency `f` for chirp mass `Mc`:
/// `(5/256) (G Mc/c^3)^(-5/3) (pi f)^(-8/3)`, seconds.
pub fn gw_time_to_merger_from_freq23(chirp_mass_kg: f64, gw_freq_hz: f64) -> Option<f64> {
    if !positive23(chirp_mass_kg, 1.0e45) || !positive23(gw_freq_hz, 1.0e12) {
        return None;
    }
    let tau = GRAVITATIONAL_CONSTANT23 * chirp_mass_kg / SPEED_OF_LIGHT23.powi(3);
    ok23(
        (5.0 / 256.0) * tau.powf(-5.0 / 3.0) * (std::f64::consts::PI * gw_freq_hz).powf(-8.0 / 3.0),
    )
}

/// Gravitational-wave frequency a given time before merger,
/// the inverse of [`gw_time_to_merger_from_freq23`], Hz.
pub fn gw_freq_before_merger23(chirp_mass_kg: f64, secs_before_merger: f64) -> Option<f64> {
    if !positive23(chirp_mass_kg, 1.0e45) || !positive23(secs_before_merger, 1.0e30) {
        return None;
    }
    // tau = G Mc/c^3 underflows for a tiny chirp mass.
    // Split the powers: f = ((5/256)/t)^(3/8) *
    // (G/c^3)^(-5/8) * Mc^(-5/8) / pi.
    ok23(
        ((5.0 / 256.0) / secs_before_merger).powf(3.0 / 8.0)
            * (GRAVITATIONAL_CONSTANT23 / SPEED_OF_LIGHT23.powi(3)).powf(-5.0 / 8.0)
            * chirp_mass_kg.powf(-5.0 / 8.0)
            / std::f64::consts::PI,
    )
}

/// Frequency derivative (chirp rate) of the GW signal:
/// `(96/5) pi^(8/3) (G Mc/c^3)^(5/3) f^(11/3)`, Hz/s.
pub fn gw_chirp_rate23(chirp_mass_kg: f64, gw_freq_hz: f64) -> Option<f64> {
    if !positive23(chirp_mass_kg, 1.0e45) || !positive23(gw_freq_hz, 1.0e12) {
        return None;
    }
    let tau = GRAVITATIONAL_CONSTANT23 * chirp_mass_kg / SPEED_OF_LIGHT23.powi(3);
    ok23(
        (96.0 / 5.0)
            * std::f64::consts::PI.powf(8.0 / 3.0)
            * tau.powf(5.0 / 3.0)
            * gw_freq_hz.powf(11.0 / 3.0),
    )
}

/// Orbital separation at a GW frequency (Kepler):
/// `a = (G M / (pi f)^2)^(1/3)`, metres, total mass `M`.
pub fn gw_separation_from_freq23(total_mass_kg: f64, gw_freq_hz: f64) -> Option<f64> {
    if !positive23(total_mass_kg, 1.0e45) || !positive23(gw_freq_hz, 1.0e12) {
        return None;
    }
    let omega_orb = std::f64::consts::PI * gw_freq_hz;
    ok23((GRAVITATIONAL_CONSTANT23 * total_mass_kg / (omega_orb * omega_orb)).cbrt())
}

/// Peters circular-orbit inspiral time from separation `a`:
/// `5 c^5 a^4 / (256 G^3 m1 m2 (m1+m2))`, seconds.
pub fn gw_inspiral_time_from_separation23(
    m1_kg: f64,
    m2_kg: f64,
    separation_m: f64,
) -> Option<f64> {
    if !positive23(m1_kg, 1.0e45) || !positive23(m2_kg, 1.0e45) || !positive23(separation_m, 1.0e30)
    {
        return None;
    }
    // Interleaved: the denominator product overflows at
    // the mass cap although the time does not.
    let coeff = 5.0 * SPEED_OF_LIGHT23.powi(5) / (256.0 * GRAVITATIONAL_CONSTANT23.powi(3));
    ok23(
        coeff / m1_kg * separation_m / m2_kg * separation_m / (m1_kg + m2_kg)
            * separation_m
            * separation_m,
    )
}

/// Order-of-magnitude GW strain amplitude at distance `D`:
/// `h = 4 (G Mc)^(5/3) (pi f)^(2/3) / (c^4 D)`.
pub fn gw_strain_amplitude23(chirp_mass_kg: f64, gw_freq_hz: f64, distance_m: f64) -> Option<f64> {
    if !positive23(chirp_mass_kg, 1.0e45)
        || !positive23(gw_freq_hz, 1.0e12)
        || !positive23(distance_m, 1.0e30)
    {
        return None;
    }
    ok23(
        4.0 * (GRAVITATIONAL_CONSTANT23 * chirp_mass_kg).powf(5.0 / 3.0)
            * (std::f64::consts::PI * gw_freq_hz).powf(2.0 / 3.0)
            / (SPEED_OF_LIGHT23.powi(4) * distance_m),
    )
}

/// Eddington luminosity `4 pi G M m_p c / sigma_T`, watts
/// (pure hydrogen, Thomson opacity).
pub fn eddington_luminosity23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    // Constant folded first: the sequential product
    // underflowed to zero for a tiny mass.
    let coeff =
        4.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * PROTON_MASS23 * SPEED_OF_LIGHT23
            / THOMSON_CROSS_SECTION23;
    ok23(coeff * mass_kg)
}

/// Eddington accretion rate `L_Edd / (eta c^2)`, kg/s.
pub fn eddington_accretion_rate23(mass_kg: f64, efficiency: f64) -> Option<f64> {
    if !positive23(efficiency, 1.0) {
        return None;
    }
    ok23(eddington_luminosity23(mass_kg)? / (efficiency * SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23))
}

/// Salpeter e-folding time for Eddington-limited growth:
/// `(sigma_T c / (4 pi G m_p)) eta/(1-eta)`, seconds
/// (about 50 Myr at eta = 0.1).
pub fn salpeter_time23(efficiency: f64) -> Option<f64> {
    if !positive23(efficiency, 1.0) || efficiency >= 1.0 {
        return None;
    }
    let base = THOMSON_CROSS_SECTION23 * SPEED_OF_LIGHT23
        / (4.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * PROTON_MASS23);
    ok23(base * efficiency / (1.0 - efficiency))
}

/// Free-fall (collapse) time of a uniform sphere,
/// `sqrt(3 pi / (32 G rho))`, seconds.
pub fn free_fall_time23(density_kg_m3: f64) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e20) {
        return None;
    }
    ok23(
        (3.0 * std::f64::consts::PI / (32.0 * GRAVITATIONAL_CONSTANT23)).sqrt()
            / density_kg_m3.sqrt(),
    )
}

/// Dynamical time `sqrt(R^3 / (G M))`, seconds.
pub fn dynamical_time23(radius_m: f64, mass_kg: f64) -> Option<f64> {
    if !positive23(radius_m, 1.0e30) || !positive23(mass_kg, 1.0e45) {
        return None;
    }
    // Root split: R^3/(G M) overflows (and G M is
    // subnormal) for a tiny mass.
    ok23(radius_m * radius_m.sqrt() / GRAVITATIONAL_CONSTANT23.sqrt() / mass_kg.sqrt())
}

/// Jeans length `c_s sqrt(pi / (G rho))`, metres.
pub fn jeans_length23(sound_speed_m_s: f64, density_kg_m3: f64) -> Option<f64> {
    if !positive23(sound_speed_m_s, 1.0e9) || !positive23(density_kg_m3, 1.0e20) {
        return None;
    }
    ok23(
        sound_speed_m_s
            * (std::f64::consts::PI / (GRAVITATIONAL_CONSTANT23 * density_kg_m3)).sqrt(),
    )
}

/// Jeans mass `pi^(5/2) c_s^3 / (6 G^(3/2) rho^(1/2))`, kg
/// (the common textbook convention).
pub fn jeans_mass23(sound_speed_m_s: f64, density_kg_m3: f64) -> Option<f64> {
    if !positive23(sound_speed_m_s, 1.0e9) || !positive23(density_kg_m3, 1.0e20) {
        return None;
    }
    ok23(
        std::f64::consts::PI.powf(2.5) * sound_speed_m_s.powi(3)
            / (6.0 * GRAVITATIONAL_CONSTANT23.powf(1.5) * density_kg_m3.sqrt()),
    )
}

/// Kelvin-Helmholtz (gravitational contraction) time
/// `G M^2 / (R L)`, seconds.
pub fn kelvin_helmholtz_time23(mass_kg: f64, radius_m: f64, luminosity_w: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45)
        || !positive23(radius_m, 1.0e30)
        || !positive23(luminosity_w, 1.0e45)
    {
        return None;
    }
    // Interleaved: M^2 and R L both overflow at the caps.
    ok23(GRAVITATIONAL_CONSTANT23 * mass_kg / radius_m / luminosity_w * mass_kg)
}

/// Nuclear fuel timescale `eta M c^2 / L`, seconds, for a
/// mass-to-energy conversion fraction `eta`.
pub fn nuclear_timescale23(mass_kg: f64, luminosity_w: f64, eta: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) || !positive23(luminosity_w, 1.0e45) || !positive23(eta, 1.0) {
        return None;
    }
    ok23(eta * mass_kg * SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23 / luminosity_w)
}

/// Bondi radius `2 G M / c_s^2`, metres (the convention
/// where the escape speed equals the sound speed).
pub fn bondi_radius23(mass_kg: f64, sound_speed_m_s: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) || !positive23(sound_speed_m_s, 1.0e9) {
        return None;
    }
    ok23(2.0 * GRAVITATIONAL_CONSTANT23 * mass_kg / (sound_speed_m_s * sound_speed_m_s))
}

/// Bondi-Hoyle accretion rate
/// `4 pi lambda G^2 M^2 rho / (c_s^2 + v^2)^(3/2)`, kg/s.
pub fn bondi_accretion_rate23(
    mass_kg: f64,
    density_kg_m3: f64,
    sound_speed_m_s: f64,
    relative_velocity_m_s: f64,
    lambda: f64,
) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45)
        || !nonnegative23(density_kg_m3, 1.0e20)
        || !positive23(sound_speed_m_s, 1.0e9)
        || !nonnegative23(relative_velocity_m_s, 1.0e9)
        || !positive23(lambda, 100.0)
    {
        return None;
    }
    if density_kg_m3 == 0.0 {
        return Some(0.0);
    }
    // hypot + sequential division: c_s^2 underflows for a
    // tiny sound speed (0/0 at zero density), and M^2
    // overflows at the mass cap.
    let speed = sound_speed_m_s.hypot(relative_velocity_m_s);
    let gm_over_speed = GRAVITATIONAL_CONSTANT23 * mass_kg / speed;
    ok23(
        4.0 * std::f64::consts::PI * lambda * gm_over_speed * gm_over_speed * density_kg_m3 / speed,
    )
}

/// Radiative cooling time `1.5 k_B T / (n Lambda)`, seconds,
/// for number density `n` (1/m^3) and cooling function
/// `Lambda` in W m^3.
pub fn cooling_time23(
    temperature_k: f64,
    number_density_per_m3: f64,
    cooling_function_w_m3: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e12)
        || !positive23(number_density_per_m3, 1.0e40)
        || !positive23(cooling_function_w_m3, 1.0e-20)
    {
        return None;
    }
    ok23(1.5 * BOLTZMANN23 * temperature_k / (number_density_per_m3 * cooling_function_w_m3))
}

/// Recombination time `1 / (n_e alpha)`, seconds.
pub fn recombination_time23(
    electron_density_per_m3: f64,
    recombination_coeff_m3_s: f64,
) -> Option<f64> {
    if !positive23(electron_density_per_m3, 1.0e40)
        || !positive23(recombination_coeff_m3_s, 1.0e-10)
    {
        return None;
    }
    ok23(1.0 / (electron_density_per_m3 * recombination_coeff_m3_s))
}

/// Rigid-body Roche limit
/// `1.26 R_primary (rho_primary/rho_satellite)^(1/3)`, m.
pub fn roche_limit_rigid23(
    primary_radius_m: f64,
    primary_density_kg_m3: f64,
    satellite_density_kg_m3: f64,
) -> Option<f64> {
    if !positive23(primary_radius_m, 1.0e15)
        || !positive23(primary_density_kg_m3, 1.0e9)
        || !positive23(satellite_density_kg_m3, 1.0e9)
    {
        return None;
    }
    ok23(1.26 * primary_radius_m * primary_density_kg_m3.cbrt() / satellite_density_kg_m3.cbrt())
}

/// Fluid Roche limit
/// `2.44 R_primary (rho_primary/rho_satellite)^(1/3)`, m.
pub fn roche_limit_fluid23(
    primary_radius_m: f64,
    primary_density_kg_m3: f64,
    satellite_density_kg_m3: f64,
) -> Option<f64> {
    if !positive23(primary_radius_m, 1.0e15)
        || !positive23(primary_density_kg_m3, 1.0e9)
        || !positive23(satellite_density_kg_m3, 1.0e9)
    {
        return None;
    }
    ok23(2.44 * primary_radius_m * primary_density_kg_m3.cbrt() / satellite_density_kg_m3.cbrt())
}

/// Hill radius `a (m / (3 M))^(1/3)`, metres.
pub fn hill_radius23(
    semimajor_axis_m: f64,
    body_mass_kg: f64,
    central_mass_kg: f64,
) -> Option<f64> {
    if !positive23(semimajor_axis_m, 1.0e30)
        || !positive23(body_mass_kg, 1.0e45)
        || !positive23(central_mass_kg, 1.0e45)
    {
        return None;
    }
    ok23(semimajor_axis_m * body_mass_kg.cbrt() / (3.0 * central_mass_kg).cbrt())
}

/// Tidal disruption radius
/// `R_star (M_hole / m_star)^(1/3)`, metres.
pub fn tidal_disruption_radius23(
    star_radius_m: f64,
    star_mass_kg: f64,
    hole_mass_kg: f64,
) -> Option<f64> {
    if !positive23(star_radius_m, 1.0e15)
        || !positive23(star_mass_kg, 1.0e45)
        || !positive23(hole_mass_kg, 1.0e45)
    {
        return None;
    }
    ok23(star_radius_m * hole_mass_kg.cbrt() / star_mass_kg.cbrt())
}

/// Breakup (critical) rotation period of a self-gravitating
/// sphere, `2 pi sqrt(R^3 / (G M))`, seconds.
pub fn breakup_period23(radius_m: f64, mass_kg: f64) -> Option<f64> {
    ok23(2.0 * std::f64::consts::PI * dynamical_time23(radius_m, mass_kg)?)
}

/// Synchrotron cooling time of a relativistic electron,
/// `3 mu0 m_e c / (2 sigma_T gamma B^2)`, seconds.
pub fn synchrotron_cooling_time23(lorentz_gamma: f64, magnetic_field_t: f64) -> Option<f64> {
    if !positive23(lorentz_gamma, 1.0e15) || !positive23(magnetic_field_t, 1.0e12) {
        return None;
    }
    ok23(
        3.0 * VACUUM_PERMEABILITY23 * ELECTRON_MASS23 * SPEED_OF_LIGHT23
            / (2.0 * THOMSON_CROSS_SECTION23 * lorentz_gamma * magnetic_field_t * magnetic_field_t),
    )
}

/// Inverse-Compton cooling time
/// `3 m_e c / (4 sigma_T gamma U_rad)`, seconds.
pub fn inverse_compton_cooling_time23(
    lorentz_gamma: f64,
    radiation_energy_density_j_m3: f64,
) -> Option<f64> {
    if !positive23(lorentz_gamma, 1.0e15) || !positive23(radiation_energy_density_j_m3, 1.0e30) {
        return None;
    }
    ok23(
        3.0 * ELECTRON_MASS23 * SPEED_OF_LIGHT23
            / (4.0 * THOMSON_CROSS_SECTION23 * lorentz_gamma * radiation_energy_density_j_m3),
    )
}

/// Gyro (cyclotron) frequency `|q| B / (2 pi m)`, Hz.
pub fn gyro_frequency23(charge_c: f64, magnetic_field_t: f64, mass_kg: f64) -> Option<f64> {
    if !finite_in23(charge_c, -1.0, 1.0)
        || charge_c == 0.0
        || !nonnegative23(magnetic_field_t, 1.0e12)
        || !positive23(mass_kg, 1.0)
    {
        return None;
    }
    ok23(charge_c.abs() * magnetic_field_t / (2.0 * std::f64::consts::PI * mass_kg))
}

/// Gyroradius `m v_perp / (|q| B)`, metres.
pub fn gyroradius23(
    mass_kg: f64,
    perpendicular_velocity_m_s: f64,
    charge_c: f64,
    magnetic_field_t: f64,
) -> Option<f64> {
    if !positive23(mass_kg, 1.0)
        || !nonnegative23(perpendicular_velocity_m_s, 1.0e9)
        || !finite_in23(charge_c, -1.0, 1.0)
        || charge_c == 0.0
        || !positive23(magnetic_field_t, 1.0e12)
    {
        return None;
    }
    ok23(mass_kg * perpendicular_velocity_m_s / (charge_c.abs() * magnetic_field_t))
}

/// Electron plasma frequency
/// `sqrt(n e^2 / (epsilon0 m_e)) / (2 pi)`, Hz.
pub fn plasma_frequency23(electron_density_per_m3: f64) -> Option<f64> {
    if !nonnegative23(electron_density_per_m3, 1.0e40) {
        return None;
    }
    // Root split: n e^2 underflows for a tiny density
    // although the frequency does not.
    ok23(
        electron_density_per_m3.sqrt() * ELEMENTARY_CHARGE23
            / (VACUUM_PERMITTIVITY23 * ELECTRON_MASS23).sqrt()
            / (2.0 * std::f64::consts::PI),
    )
}

/// Debye length `sqrt(epsilon0 k_B T / (n e^2))`, metres.
pub fn debye_length23(temperature_k: f64, electron_density_per_m3: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e12) || !positive23(electron_density_per_m3, 1.0e40) {
        return None;
    }
    ok23(
        (VACUUM_PERMITTIVITY23 * BOLTZMANN23 * temperature_k
            / (electron_density_per_m3 * ELEMENTARY_CHARGE23 * ELEMENTARY_CHARGE23))
            .sqrt(),
    )
}

/// Alfven speed `B / sqrt(mu0 rho)`, m/s.
pub fn alfven_speed23(magnetic_field_t: f64, density_kg_m3: f64) -> Option<f64> {
    if !nonnegative23(magnetic_field_t, 1.0e12) || !positive23(density_kg_m3, 1.0e20) {
        return None;
    }
    // Root split: mu0 rho is subnormal for tiny rho and
    // its root lost precision.
    ok23(magnetic_field_t / VACUUM_PERMEABILITY23.sqrt() / density_kg_m3.sqrt())
}

// ---------------------------------------------------------------------
// Geophysical wave timing.
// ---------------------------------------------------------------------

/// Seismic phase travel time `distance / velocity`, seconds.
pub fn seismic_travel_time23(distance_m: f64, velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e9) || !positive23(velocity_m_s, 1.0e6) {
        return None;
    }
    ok23(distance_m / velocity_m_s)
}

/// S-minus-P interval at a distance for P and S speeds,
/// `d (1/vs - 1/vp)`, seconds (needs vp > vs).
pub fn sp_interval23(distance_m: f64, vp_m_s: f64, vs_m_s: f64) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e9)
        || !positive23(vp_m_s, 1.0e6)
        || !positive23(vs_m_s, 1.0e6)
        || vp_m_s <= vs_m_s
    {
        return None;
    }
    // Factored (vp-vs)/(vs vp): the reciprocal
    // difference cancels for close speeds.
    ok23(distance_m * (vp_m_s - vs_m_s) / vs_m_s / vp_m_s)
}

/// Hypocentral distance from an S-P interval,
/// `dt / (1/vs - 1/vp)`, metres.
pub fn distance_from_sp_interval23(sp_interval_secs: f64, vp_m_s: f64, vs_m_s: f64) -> Option<f64> {
    if !nonnegative23(sp_interval_secs, 1.0e9)
        || !positive23(vp_m_s, 1.0e6)
        || !positive23(vs_m_s, 1.0e6)
        || vp_m_s <= vs_m_s
    {
        return None;
    }
    ok23(sp_interval_secs * vs_m_s / (vp_m_s - vs_m_s) * vp_m_s)
}

/// Vp/Vs ratio from Poisson's ratio,
/// `sqrt(2 (1-nu) / (1-2nu))` (sqrt(3) at nu = 0.25).
pub fn vp_vs_ratio_from_poisson23(poisson_ratio: f64) -> Option<f64> {
    if !finite_in23(poisson_ratio, -0.9, 0.499) {
        return None;
    }
    ok23((2.0 * (1.0 - poisson_ratio) / (1.0 - 2.0 * poisson_ratio)).sqrt())
}

/// Poisson's ratio from the Vp/Vs ratio `r`:
/// `(r^2 - 2) / (2 (r^2 - 1))`.
pub fn poisson_from_vp_vs_ratio23(ratio: f64) -> Option<f64> {
    // nu >= -1 needs ratio >= 2/sqrt(3); below that the
    // implied Poisson ratio is physically impossible.
    if !positive23(ratio, 1.0e6) || ratio < 2.0 / 3.0_f64.sqrt() {
        return None;
    }
    let r2 = ratio * ratio;
    ok23((r2 - 2.0) / (2.0 * (r2 - 1.0)))
}

/// Shear modulus from S-wave speed, `mu = rho vs^2`, Pa.
pub fn shear_modulus_from_vs23(density_kg_m3: f64, vs_m_s: f64) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) || !positive23(vs_m_s, 1.0e6) {
        return None;
    }
    ok23(density_kg_m3 * vs_m_s * vs_m_s)
}

/// Bulk modulus from wave speeds,
/// `K = rho (vp^2 - 4/3 vs^2)`, Pa.
pub fn bulk_modulus_from_wave_speeds23(
    density_kg_m3: f64,
    vp_m_s: f64,
    vs_m_s: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) || !positive23(vp_m_s, 1.0e6) || !positive23(vs_m_s, 1.0e6)
    {
        return None;
    }
    let value = density_kg_m3 * (vp_m_s * vp_m_s - (4.0 / 3.0) * vs_m_s * vs_m_s);
    if value < 0.0 {
        return None;
    }
    ok23(value)
}

/// Young's modulus `E = 2 mu (1 + nu)`, Pa.
pub fn youngs_modulus23(shear_modulus_pa: f64, poisson_ratio: f64) -> Option<f64> {
    if !nonnegative23(shear_modulus_pa, 1.0e15) || !finite_in23(poisson_ratio, -0.9, 0.5) {
        return None;
    }
    ok23(2.0 * shear_modulus_pa * (1.0 + poisson_ratio))
}

/// Rayleigh-wave speed approximation
/// `vs (0.862 + 1.14 nu) / (1 + nu)`, m/s.
pub fn rayleigh_wave_speed23(vs_m_s: f64, poisson_ratio: f64) -> Option<f64> {
    if !positive23(vs_m_s, 1.0e6) || !finite_in23(poisson_ratio, -0.9, 0.499) {
        return None;
    }
    let factor = (0.862 + 1.14 * poisson_ratio) / (1.0 + poisson_ratio);
    if factor <= 0.0 {
        // Strongly auxetic nu drives the approximation
        // negative; refuse rather than report it.
        return None;
    }
    ok23(vs_m_s * factor)
}

/// Gutenberg-Richter annual rate of events at or above a
/// magnitude, `10^(a - b M)`.
pub fn gutenberg_richter_rate23(a_value: f64, b_value: f64, magnitude: f64) -> Option<f64> {
    if !finite_in23(a_value, -100.0, 100.0)
        || !finite_in23(b_value, -10.0, 10.0)
        || !finite_in23(magnitude, -10.0, 15.0)
    {
        return None;
    }
    ok23(10.0_f64.powf(a_value - b_value * magnitude))
}

/// Mean return period (years) for events at or above a
/// magnitude under Gutenberg-Richter.
pub fn gutenberg_richter_return_period23(
    a_value: f64,
    b_value: f64,
    magnitude: f64,
) -> Option<f64> {
    let rate = gutenberg_richter_rate23(a_value, b_value, magnitude)?;
    if rate <= 0.0 {
        return None;
    }
    ok23(1.0 / rate)
}

/// Probability of at least one event in `years` at a
/// Poisson annual rate, `1 - exp(-lambda T)`.
pub fn poisson_event_probability23(annual_rate: f64, years: f64) -> Option<f64> {
    if !nonnegative23(annual_rate, 1.0e12) || !nonnegative23(years, 1.0e12) {
        return None;
    }
    ok23(-(-annual_rate * years).exp_m1())
}

/// Omori aftershock rate `K / (t + c)^p` at time `t` after
/// the mainshock (same time unit as `c`).
pub fn omori_rate23(k: f64, c: f64, p: f64, elapsed: f64) -> Option<f64> {
    if !nonnegative23(k, 1.0e15)
        || !positive23(c, 1.0e12)
        || !finite_in23(p, -10.0, 10.0)
        || !nonnegative23(elapsed, 1.0e12)
    {
        return None;
    }
    if k == 0.0 {
        return Some(0.0);
    }
    ok23(k / (elapsed + c).powf(p))
}

/// Cumulative Omori aftershocks from 0 to `t`:
/// `K/(1-p) ((t+c)^(1-p) - c^(1-p))`, or `K ln((t+c)/c)`
/// when `p = 1`.
pub fn omori_cumulative23(k: f64, c: f64, p: f64, elapsed: f64) -> Option<f64> {
    if !nonnegative23(k, 1.0e15)
        || !positive23(c, 1.0e12)
        || !finite_in23(p, -10.0, 10.0)
        || !nonnegative23(elapsed, 1.0e12)
    {
        return None;
    }
    if k == 0.0 {
        return Some(0.0);
    }
    // K c^(1-p) expm1((1-p) ln((t+c)/c)) / (1-p): the
    // power difference cancels as p -> 1, and the log
    // ratio keeps t << c honest.
    let q = 1.0 - p;
    let log_ratio = log_ratio23(elapsed + c, c);
    if q == 0.0 {
        return ok23(k * log_ratio);
    }
    ok23(k * (q * log_ratio).exp_m1() / q * c.powf(q))
}

/// Seismic moment from moment magnitude,
/// `M0 = 10^(1.5 Mw + 9.1)` N m.
pub fn seismic_moment23(moment_magnitude: f64) -> Option<f64> {
    if !finite_in23(moment_magnitude, -10.0, 15.0) {
        return None;
    }
    ok23(10.0_f64.powf(1.5 * moment_magnitude + 9.1))
}

/// Moment magnitude from seismic moment,
/// `Mw = (2/3) (log10 M0 - 9.1)`.
pub fn moment_magnitude23(seismic_moment_n_m: f64) -> Option<f64> {
    if !positive23(seismic_moment_n_m, 1.0e35) {
        return None;
    }
    ok23((2.0 / 3.0) * (seismic_moment_n_m.log10() - 9.1))
}

/// Radiated seismic energy from magnitude,
/// `log10 E = 1.5 M + 4.8` (joules, Gutenberg-Richter).
pub fn seismic_energy23(magnitude: f64) -> Option<f64> {
    if !finite_in23(magnitude, -10.0, 15.0) {
        return None;
    }
    ok23(10.0_f64.powf(1.5 * magnitude + 4.8))
}

/// Circular-crack stress drop `7 M0 / (16 r^3)`, Pa.
pub fn stress_drop23(seismic_moment_n_m: f64, rupture_radius_m: f64) -> Option<f64> {
    if !positive23(seismic_moment_n_m, 1.0e35) || !positive23(rupture_radius_m, 1.0e9) {
        return None;
    }
    // Sequential: r^3 underflows for a tiny radius.
    ok23(7.0 * seismic_moment_n_m / 16.0 / rupture_radius_m / rupture_radius_m / rupture_radius_m)
}

/// Brune corner frequency
/// `0.49 vs (stress_drop / M0)^(1/3)`, Hz.
pub fn brune_corner_freq23(
    vs_m_s: f64,
    stress_drop_pa: f64,
    seismic_moment_n_m: f64,
) -> Option<f64> {
    if !positive23(vs_m_s, 1.0e6)
        || !positive23(stress_drop_pa, 1.0e15)
        || !positive23(seismic_moment_n_m, 1.0e35)
    {
        return None;
    }
    ok23(0.49 * vs_m_s * stress_drop_pa.cbrt() / seismic_moment_n_m.cbrt())
}

/// Rupture duration estimate `length / (0.8 vs)`, seconds,
/// for a rupture propagating at 80% of the S-wave speed.
pub fn rupture_duration23(rupture_length_m: f64, vs_m_s: f64) -> Option<f64> {
    if !nonnegative23(rupture_length_m, 1.0e9) || !positive23(vs_m_s, 1.0e6) {
        return None;
    }
    ok23(rupture_length_m / (0.8 * vs_m_s))
}

/// Shallow-water (tsunami) wave speed `sqrt(g h)`, m/s.
pub fn tsunami_speed23(depth_m: f64) -> Option<f64> {
    if !nonnegative23(depth_m, 1.0e6) {
        return None;
    }
    ok23((STANDARD_GRAVITY23 * depth_m).sqrt())
}

/// Tsunami travel time over a distance at uniform depth.
pub fn tsunami_travel_time23(distance_m: f64, depth_m: f64) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e9) {
        return None;
    }
    let speed = tsunami_speed23(depth_m)?;
    if speed <= 0.0 {
        return None;
    }
    ok23(distance_m / speed)
}

/// Green's-law shoaling: amplitude ratio between depths
/// `h1` (offshore) and `h2` (inshore), `(h1/h2)^(1/4)`.
pub fn shoaling_amplitude_ratio23(depth_offshore_m: f64, depth_inshore_m: f64) -> Option<f64> {
    if !positive23(depth_offshore_m, 1.0e6) || !positive23(depth_inshore_m, 1.0e6) {
        return None;
    }
    // Fourth root split: the depth ratio overflows for
    // a tiny inshore depth.
    ok23(depth_offshore_m.sqrt().sqrt() / depth_inshore_m.sqrt().sqrt())
}

/// Deep-water wave phase speed `sqrt(g lambda / (2 pi))`.
pub fn deep_water_phase_speed23(wavelength_m: f64) -> Option<f64> {
    if !positive23(wavelength_m, 1.0e9) {
        return None;
    }
    ok23((STANDARD_GRAVITY23 * wavelength_m / (2.0 * std::f64::consts::PI)).sqrt())
}

/// Deep-water wave period `sqrt(2 pi lambda / g)`, seconds.
pub fn deep_water_period23(wavelength_m: f64) -> Option<f64> {
    if !positive23(wavelength_m, 1.0e9) {
        return None;
    }
    ok23((2.0 * std::f64::consts::PI * wavelength_m / STANDARD_GRAVITY23).sqrt())
}

/// Solve the linear dispersion relation
/// `omega^2 = g k tanh(k h)` for wavenumber `k` (rad/m)
/// given period and depth, by bounded bisection.
pub fn ocean_wavenumber23(period_secs: f64, depth_m: f64) -> Option<f64> {
    if !positive23(period_secs, 1.0e9) || !positive23(depth_m, 1.0e6) {
        return None;
    }
    let omega = 2.0 * std::f64::consts::PI / period_secs;
    let target = omega * omega;
    // k lies between the shallow and deep limits scaled up.
    let mut lo = 1.0e-12_f64;
    let mut hi = (target / STANDARD_GRAVITY23).max(omega / (STANDARD_GRAVITY23 * depth_m).sqrt());
    hi = hi.max(1.0e-9) * 4.0 + 1.0e-9;
    let f = |k: f64| STANDARD_GRAVITY23 * k * (k * depth_m).tanh();
    if f(hi) < target {
        return None;
    }
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if f(mid) < target {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ok23(0.5 * (lo + hi))
}

/// Ocean wavelength from period and depth via the solved
/// dispersion relation, metres.
pub fn ocean_wavelength23(period_secs: f64, depth_m: f64) -> Option<f64> {
    let k = ocean_wavenumber23(period_secs, depth_m)?;
    ok23(2.0 * std::f64::consts::PI / k)
}

/// Ocean phase speed from period and depth, m/s.
pub fn ocean_phase_speed23(period_secs: f64, depth_m: f64) -> Option<f64> {
    let lambda = ocean_wavelength23(period_secs, depth_m)?;
    ok23(lambda / period_secs)
}

/// Ocean group speed from period and depth:
/// `cg = (c/2) (1 + 2kh / sinh(2kh))`, m/s.
pub fn ocean_group_speed23(period_secs: f64, depth_m: f64) -> Option<f64> {
    let k = ocean_wavenumber23(period_secs, depth_m)?;
    let c = ocean_phase_speed23(period_secs, depth_m)?;
    let kh = k * depth_m;
    let factor = if kh > 20.0 {
        0.5
    } else {
        0.5 * (1.0 + 2.0 * kh / (2.0 * kh).sinh())
    };
    ok23(c * factor)
}

/// Wave steepness `H / lambda`.
pub fn wave_steepness23(height_m: f64, wavelength_m: f64) -> Option<f64> {
    if !nonnegative23(height_m, 1.0e6) || !positive23(wavelength_m, 1.0e9) {
        return None;
    }
    ok23(height_m / wavelength_m)
}

/// Depth-limited breaker height ratio: breaking when
/// `H` reaches about `0.78 h`; returns that limiting `H`.
pub fn breaker_height_limit23(depth_m: f64) -> Option<f64> {
    if !nonnegative23(depth_m, 1.0e6) {
        return None;
    }
    ok23(0.78 * depth_m)
}

/// Mean wave energy density `rho g H^2 / 8`, J/m^2.
pub fn wave_energy_density23(density_kg_m3: f64, height_m: f64) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) || !nonnegative23(height_m, 1.0e6) {
        return None;
    }
    ok23(density_kg_m3 * STANDARD_GRAVITY23 * height_m * height_m / 8.0)
}

/// Wave power per metre of crest, `E cg`, W/m.
pub fn wave_power_per_crest23(
    density_kg_m3: f64,
    height_m: f64,
    group_speed_m_s: f64,
) -> Option<f64> {
    if !nonnegative23(group_speed_m_s, 1.0e6) {
        return None;
    }
    ok23(wave_energy_density23(density_kg_m3, height_m)? * group_speed_m_s)
}

/// Seiche (Merian) period of a closed basin,
/// `2 L / (n sqrt(g h))` for mode `n`, seconds.
pub fn seiche_period23(length_m: f64, depth_m: f64, mode: i64) -> Option<f64> {
    let n = count_in23(mode, 1, 10_000)? as f64;
    if !positive23(length_m, 1.0e9) {
        return None;
    }
    let speed = tsunami_speed23(depth_m)?;
    if speed <= 0.0 {
        return None;
    }
    ok23(2.0 * length_m / (n * speed))
}

/// Coriolis parameter `f = 2 Omega sin(latitude)`, 1/s.
pub fn coriolis_parameter23(latitude_deg: f64) -> Option<f64> {
    if !finite_in23(latitude_deg, -90.0, 90.0) {
        return None;
    }
    ok23(2.0 * EARTH_ROTATION_RAD_S23 * latitude_deg.to_radians().sin())
}

/// Inertial period `2 pi / |f|`, seconds; refuses the
/// equator where it diverges.
pub fn inertial_period23(latitude_deg: f64) -> Option<f64> {
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    ok23(2.0 * std::f64::consts::PI / f.abs())
}

/// Foucault pendulum precession period: one sidereal day
/// divided by `|sin(latitude)|`, seconds.
pub fn foucault_period23(latitude_deg: f64) -> Option<f64> {
    if !finite_in23(latitude_deg, -90.0, 90.0) {
        return None;
    }
    let s = latitude_deg.to_radians().sin().abs();
    if s == 0.0 {
        return None;
    }
    ok23(2.0 * std::f64::consts::PI / EARTH_ROTATION_RAD_S23 / s)
}

/// Foucault precession rate, degrees per hour
/// (about `15.041 sin(latitude)`, signed by hemisphere).
pub fn foucault_rate_deg_per_hour23(latitude_deg: f64) -> Option<f64> {
    if !finite_in23(latitude_deg, -90.0, 90.0) {
        return None;
    }
    ok23(EARTH_ROTATION_RAD_S23.to_degrees() * 3_600.0 * latitude_deg.to_radians().sin())
}

/// Beta-plane parameter `2 Omega cos(latitude) / R_earth`,
/// 1/(m s).
pub fn beta_parameter23(latitude_deg: f64) -> Option<f64> {
    if !finite_in23(latitude_deg, -90.0, 90.0) {
        return None;
    }
    ok23(2.0 * EARTH_ROTATION_RAD_S23 * latitude_deg.to_radians().cos() / EARTH_RADIUS23)
}

/// Rossby deformation radius `c / |f|` for a gravity-wave
/// speed `c` (e.g. `sqrt(g h)` barotropic, `N H` internal).
pub fn rossby_deformation_radius23(wave_speed_m_s: f64, latitude_deg: f64) -> Option<f64> {
    if !positive23(wave_speed_m_s, 1.0e6) {
        return None;
    }
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    ok23(wave_speed_m_s / f.abs())
}

/// Long Rossby-wave phase speed `-beta / (k^2 + 1/Ld^2)`,
/// m/s (westward, hence negative in the northern
/// hemisphere); pass `deformation_radius_m` as `f64::INFINITY`
/// is refused — use a very large finite value instead.
pub fn rossby_wave_phase_speed23(
    latitude_deg: f64,
    zonal_wavenumber_per_m: f64,
    deformation_radius_m: f64,
) -> Option<f64> {
    if !nonnegative23(zonal_wavenumber_per_m, 1.0) || !positive23(deformation_radius_m, 1.0e12) {
        return None;
    }
    let beta = beta_parameter23(latitude_deg)?;
    let denom = zonal_wavenumber_per_m * zonal_wavenumber_per_m
        + 1.0 / (deformation_radius_m * deformation_radius_m);
    ok23(-beta / denom)
}

/// Ekman layer depth `sqrt(2 nu / |f|)`, metres.
pub fn ekman_depth23(eddy_viscosity_m2_s: f64, latitude_deg: f64) -> Option<f64> {
    if !nonnegative23(eddy_viscosity_m2_s, 1.0e9) {
        return None;
    }
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    ok23((2.0 * eddy_viscosity_m2_s / f.abs()).sqrt())
}

/// Ekman volume transport per unit width
/// `tau / (rho |f|)`, m^2/s.
pub fn ekman_transport23(
    wind_stress_pa: f64,
    density_kg_m3: f64,
    latitude_deg: f64,
) -> Option<f64> {
    if !nonnegative23(wind_stress_pa, 1.0e6) || !positive23(density_kg_m3, 1.0e6) {
        return None;
    }
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    ok23(wind_stress_pa / (density_kg_m3 * f.abs()))
}

/// Geostrophic wind speed from a pressure gradient,
/// `(1/(rho |f|)) dp/dx`, m/s.
pub fn geostrophic_wind23(
    pressure_gradient_pa_m: f64,
    density_kg_m3: f64,
    latitude_deg: f64,
) -> Option<f64> {
    if !finite_in23(pressure_gradient_pa_m, -1.0e6, 1.0e6) || !positive23(density_kg_m3, 1.0e6) {
        return None;
    }
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    ok23(pressure_gradient_pa_m.abs() / (density_kg_m3 * f.abs()))
}

/// Brunt-Vaisala frequency
/// `N = sqrt((g/theta) dtheta/dz)`, rad/s; refuses a
/// convectively unstable (negative) gradient.
pub fn brunt_vaisala_freq23(potential_temperature_k: f64, dtheta_dz_k_m: f64) -> Option<f64> {
    if !positive23(potential_temperature_k, 1.0e6) || !nonnegative23(dtheta_dz_k_m, 1.0e6) {
        return None;
    }
    ok23((STANDARD_GRAVITY23 / potential_temperature_k * dtheta_dz_k_m).sqrt())
}

/// Brunt-Vaisala period `2 pi / N`, seconds.
pub fn brunt_vaisala_period23(potential_temperature_k: f64, dtheta_dz_k_m: f64) -> Option<f64> {
    let n = brunt_vaisala_freq23(potential_temperature_k, dtheta_dz_k_m)?;
    if n <= 0.0 {
        return None;
    }
    ok23(2.0 * std::f64::consts::PI / n)
}

/// Dry adiabatic lapse rate `g / cp`, K/m.
pub fn dry_adiabatic_lapse_rate23(cp_j_kg_k: f64) -> Option<f64> {
    if !positive23(cp_j_kg_k, 1.0e6) {
        return None;
    }
    ok23(STANDARD_GRAVITY23 / cp_j_kg_k)
}

/// Potential temperature `T (p0/p)^(R/cp)`, kelvin.
pub fn potential_temperature23(
    temperature_k: f64,
    pressure_pa: f64,
    reference_pressure_pa: f64,
    gas_constant_j_kg_k: f64,
    cp_j_kg_k: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6)
        || !positive23(pressure_pa, 1.0e12)
        || !positive23(reference_pressure_pa, 1.0e12)
        || !positive23(gas_constant_j_kg_k, 1.0e6)
        || !positive23(cp_j_kg_k, 1.0e6)
    {
        return None;
    }
    // Extreme exponent overflowed to inf and the power
    // underflowed to exactly 0 K inside Some (proof 16).
    ok23(
        temperature_k * (reference_pressure_pa / pressure_pa).powf(gas_constant_j_kg_k / cp_j_kg_k),
    )
    .filter(|theta| *theta > 0.0)
}

/// Atmospheric scale height `R_specific T / g`, metres.
pub fn scale_height23(gas_constant_j_kg_k: f64, temperature_k: f64) -> Option<f64> {
    if !positive23(gas_constant_j_kg_k, 1.0e6) || !positive23(temperature_k, 1.0e6) {
        return None;
    }
    ok23(gas_constant_j_kg_k * temperature_k / STANDARD_GRAVITY23)
}

/// Richardson number `(N / (dU/dz))^2`; values above about
/// 0.25 suppress Kelvin-Helmholtz instability.
pub fn richardson_number23(brunt_vaisala_rad_s: f64, wind_shear_per_s: f64) -> Option<f64> {
    if !nonnegative23(brunt_vaisala_rad_s, 1.0e6) || !positive23(wind_shear_per_s, 1.0e6) {
        return None;
    }
    ok23((brunt_vaisala_rad_s / wind_shear_per_s).powi(2))
}

/// Terzaghi time factor `Tv = cv t / H_dr^2`.
pub fn consolidation_time_factor23(
    coeff_consolidation_m2_s: f64,
    elapsed_secs: f64,
    drainage_path_m: f64,
) -> Option<f64> {
    if !nonnegative23(coeff_consolidation_m2_s, 1.0e9)
        || !nonnegative23(elapsed_secs, 1.0e15)
        || !positive23(drainage_path_m, 1.0e6)
    {
        return None;
    }
    ok23(coeff_consolidation_m2_s * elapsed_secs / (drainage_path_m * drainage_path_m))
}

/// Average degree of consolidation from the time factor,
/// early-time `sqrt(4 Tv/pi)` and late-time first-term
/// series, blended at their crossing.
pub fn degree_of_consolidation23(time_factor: f64) -> Option<f64> {
    if !nonnegative23(time_factor, 1.0e12) {
        return None;
    }
    let early = (4.0 * time_factor / std::f64::consts::PI).sqrt();
    let late = 1.0
        - (8.0 / (std::f64::consts::PI * std::f64::consts::PI))
            * (-std::f64::consts::PI * std::f64::consts::PI * time_factor / 4.0).exp();
    ok23(early.min(late).clamp(0.0, 1.0))
}

/// Time to a target degree of consolidation (0.5 -> Tv
/// about 0.197, 0.9 -> about 0.848), by bounded bisection
/// on [`degree_of_consolidation23`].
pub fn consolidation_time23(
    coeff_consolidation_m2_s: f64,
    drainage_path_m: f64,
    target_degree: f64,
) -> Option<f64> {
    if !positive23(coeff_consolidation_m2_s, 1.0e9)
        || !positive23(drainage_path_m, 1.0e6)
        || !positive23(target_degree, 1.0)
        || target_degree >= 1.0
    {
        return None;
    }
    let (mut lo, mut hi) = (0.0_f64, 10.0_f64);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if degree_of_consolidation23(mid)? < target_degree {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let tv = 0.5 * (lo + hi);
    ok23(tv * drainage_path_m * drainage_path_m / coeff_consolidation_m2_s)
}

/// Darcy specific discharge `q = K i`, m/s.
pub fn darcy_flux23(hydraulic_conductivity_m_s: f64, gradient: f64) -> Option<f64> {
    if !nonnegative23(hydraulic_conductivity_m_s, 1.0e9) || !finite_in23(gradient, -1.0e6, 1.0e6) {
        return None;
    }
    ok23(hydraulic_conductivity_m_s * gradient)
}

/// Groundwater seepage (pore) velocity `K i / n_e`, m/s.
pub fn seepage_velocity23(
    hydraulic_conductivity_m_s: f64,
    gradient: f64,
    effective_porosity: f64,
) -> Option<f64> {
    if !positive23(effective_porosity, 1.0) {
        return None;
    }
    ok23(darcy_flux23(hydraulic_conductivity_m_s, gradient)? / effective_porosity)
}

/// Groundwater travel time over a distance at the seepage
/// velocity, seconds.
pub fn groundwater_travel_time23(
    distance_m: f64,
    hydraulic_conductivity_m_s: f64,
    gradient: f64,
    effective_porosity: f64,
) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e9) {
        return None;
    }
    let v = seepage_velocity23(hydraulic_conductivity_m_s, gradient, effective_porosity)?;
    if v <= 0.0 {
        return None;
    }
    ok23(distance_m / v)
}

/// Aquifer transmissivity `T = K b`, m^2/s.
pub fn transmissivity23(hydraulic_conductivity_m_s: f64, thickness_m: f64) -> Option<f64> {
    if !nonnegative23(hydraulic_conductivity_m_s, 1.0e9) || !nonnegative23(thickness_m, 1.0e6) {
        return None;
    }
    ok23(hydraulic_conductivity_m_s * thickness_m)
}

/// Shields parameter
/// `theta = tau / ((rho_s - rho) g d)` for sediment motion.
pub fn shields_parameter23(
    bed_shear_pa: f64,
    sediment_density_kg_m3: f64,
    fluid_density_kg_m3: f64,
    grain_diameter_m: f64,
) -> Option<f64> {
    if !nonnegative23(bed_shear_pa, 1.0e12)
        || !positive23(sediment_density_kg_m3, 1.0e7)
        || !positive23(fluid_density_kg_m3, 1.0e6)
        || sediment_density_kg_m3 <= fluid_density_kg_m3
        || !positive23(grain_diameter_m, 1.0e6)
    {
        return None;
    }
    ok23(
        bed_shear_pa
            / ((sediment_density_kg_m3 - fluid_density_kg_m3)
                * STANDARD_GRAVITY23
                * grain_diameter_m),
    )
}

/// Rouse number `w_s / (kappa u_*)` for suspended sediment
/// (kappa about 0.41).
pub fn rouse_number23(
    settling_velocity_m_s: f64,
    shear_velocity_m_s: f64,
    von_karman: f64,
) -> Option<f64> {
    if !nonnegative23(settling_velocity_m_s, 1.0e6)
        || !positive23(shear_velocity_m_s, 1.0e6)
        || !positive23(von_karman, 10.0)
    {
        return None;
    }
    ok23(settling_velocity_m_s / (von_karman * shear_velocity_m_s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(actual: f64, expected: f64, tol: f64) {
        assert!(
            (actual - expected).abs() <= tol,
            "expected {expected} +/- {tol}, got {actual}"
        );
    }

    #[test]
    fn hydraulics_basics() {
        close(
            reynolds_number23(2.0, 0.1, 1000.0, 0.001).unwrap(),
            200_000.0,
            1.0,
        );
        assert_eq!(flow_regime23(200_000.0), Some(FlowRegime23::Turbulent));
        assert_eq!(flow_regime23(1_000.0), Some(FlowRegime23::Laminar));
        assert_eq!(flow_regime23(3_000.0), Some(FlowRegime23::Transitional));
        // D=0.1 m pipe at Q=area*1 m/s: 10 m transit is 10 s.
        close(
            pipe_transit_time23(10.0, pipe_area23(0.1).unwrap(), 0.1).unwrap(),
            10.0,
            1e-9,
        );
        close(residence_time23(100.0, 0.5).unwrap(), 200.0, 1e-12);
        close(torricelli_velocity23(5.0).unwrap(), 9.903, 0.001);
        // Tank A=1, orifice 0.01, Cd=1, h0=1: full drain ~45.15 s,
        // and at half that time the head is a quarter (sqrt law).
        let drain = tank_drain_time23(1.0, 0.01, 1.0, 1.0, 0.0).unwrap();
        close(drain, 45.16, 0.01);
        close(
            tank_head_after23(1.0, 0.01, 1.0, 1.0, drain / 2.0).unwrap(),
            0.25,
            1e-9,
        );
        close(
            tank_head_after23(1.0, 0.01, 1.0, 1.0, drain * 2.0).unwrap(),
            0.0,
            1e-12,
        );
        close(fill_time23(10.0, 3.0, 1.0, true).unwrap(), 5.0, 1e-12);
        assert_eq!(fill_time23(10.0, 1.0, 3.0, true), None);
        close(pump_power23(1000.0, 0.1, 10.0, 0.8).unwrap(), 12_258.3, 0.1);
        close(pitot_velocity23(500.0, 1000.0).unwrap(), 1.0, 1e-12);
        close(
            venturi_flow23(1.0, 0.01, 0.005, 3750.0, 1000.0).unwrap(),
            0.01581,
            1e-5,
        );
    }

    #[test]
    fn friction_and_open_channel() {
        close(
            darcy_head_loss23(0.02, 100.0, 0.1, 2.0).unwrap(),
            4.079,
            0.001,
        );
        close(friction_factor_laminar23(1000.0).unwrap(), 0.064, 1e-12);
        // Smooth pipe at Re=1e5: all three correlations near 0.018.
        for f in [
            friction_factor_haaland23(1.0e5, 0.0).unwrap(),
            friction_factor_swamee_jain23(1.0e5, 0.0).unwrap(),
            friction_factor_colebrook23(1.0e5, 0.0).unwrap(),
        ] {
            close(f, 0.018, 0.0005);
        }
        // Rough pipe has a higher factor than smooth at same Re.
        assert!(
            friction_factor_colebrook23(1.0e5, 0.01).unwrap()
                > friction_factor_colebrook23(1.0e5, 0.0).unwrap()
        );
        // Hagen-Poiseuille round trip.
        let q = hagen_poiseuille_flow23(0.01, 1000.0, 0.001, 10.0).unwrap();
        close(
            hagen_poiseuille_pressure_drop23(0.01, q, 0.001, 10.0).unwrap(),
            1000.0,
            1e-6,
        );
        close(pipe_wall_shear23(1000.0, 0.1, 10.0).unwrap(), 2.5, 1e-12);
        close(manning_velocity23(0.013, 1.0, 0.001).unwrap(), 2.433, 0.001);
        close(critical_depth_rect23(1.0).unwrap(), 0.467, 0.001);
        close(froude_number23(3.0, 1.0).unwrap(), 0.958, 0.001);
        close(rect_weir_flow23(1.84, 2.0, 0.5).unwrap(), 1.301, 0.001);
        close(
            v_notch_weir_flow23(0.58, 90.0, 0.2).unwrap(),
            0.02451,
            0.0001,
        );
    }

    #[test]
    fn water_hammer_and_misc_fluids() {
        // Steel pipe: rigid-column speed 1483 m/s reduced to ~1191.
        let a = water_hammer_wave_speed23(2.2e9, 1000.0, 0.5, 2.0e11, 0.01).unwrap();
        close(a, 1191.0, 2.0);
        close(
            joukowsky_pressure_rise23(1000.0, 1200.0, 1.0).unwrap(),
            1.2e6,
            1.0,
        );
        close(joukowsky_head_rise23(1200.0, 1.0).unwrap(), 122.37, 0.01);
        close(pipe_period23(1200.0, 1200.0).unwrap(), 2.0, 1e-12);
        assert_eq!(valve_closure_is_rapid23(1.0, 1200.0, 1200.0), Some(true));
        assert_eq!(valve_closure_is_rapid23(5.0, 1200.0, 1200.0), Some(false));
        close(vortex_shedding_freq23(0.2, 10.0, 0.1).unwrap(), 20.0, 1e-12);
        close(
            capillary_rise23(0.0728, 0.0, 1000.0, 0.001).unwrap(),
            0.01485,
            0.0001,
        );
        assert!(capillary_rise23(0.0728, 120.0, 1000.0, 0.001).unwrap() < 0.0);
        close(
            terminal_velocity_sphere23(0.01, 2500.0, 1000.0, 0.44).unwrap(),
            0.668,
            0.001,
        );
    }

    #[test]
    fn diffusion_and_sedimentation() {
        close(
            diffusion_rms_displacement23(1e-9, 100.0, 1).unwrap(),
            4.472e-4,
            1e-7,
        );
        close(
            diffusion_rms_displacement23(1e-9, 100.0, 3).unwrap(),
            7.746e-4,
            1e-7,
        );
        close(diffusion_time23(1e-3, 1e-9).unwrap(), 500.0, 1e-9);
        // 1 nm particle in water at 300 K: D ~ 2.2e-10 m^2/s.
        let d = stokes_einstein_diffusivity23(300.0, 0.001, 1e-9).unwrap();
        close(d, 2.197e-10, 1e-12);
        close(hydrodynamic_radius23(d, 300.0, 0.001).unwrap(), 1e-9, 1e-21);
        close(membrane_lag_time23(1e-4, 1e-10).unwrap(), 16.667, 0.001);
        close(osmotic_pressure23(100.0, 300.0).unwrap(), 249_434.0, 10.0);
        close(
            stokes_settling_velocity23(1e-5, 2000.0, 1000.0, 0.001).unwrap(),
            2.179e-4,
            1e-7,
        );
        // Buoyant particle rises (negative velocity).
        assert!(stokes_settling_velocity23(1e-5, 500.0, 1000.0, 0.001).unwrap() < 0.0);
        close(centrifuge_rcf23(10.0, 10_000.0).unwrap(), 11_180.0, 1.0);
        close(centrifuge_rpm23(11_180.0, 10.0).unwrap(), 10_000.0, 1.0);
        let omega = angular_velocity_from_rpm23(10_000.0).unwrap();
        close(
            pelleting_time23(70.0, omega, 0.05, 0.10).unwrap(),
            90_257.0,
            100.0,
        );
    }

    #[test]
    fn chromatography_and_kinetic_theory() {
        close(retention_factor23(600.0, 60.0).unwrap(), 9.0, 1e-12);
        close(retention_time23(60.0, 9.0).unwrap(), 600.0, 1e-12);
        close(
            plate_number_half_height23(600.0, 10.0).unwrap(),
            19_944.0,
            1.0,
        );
        close(resolution23(600.0, 660.0, 20.0, 20.0).unwrap(), 3.0, 1e-12);
        let rs = resolution_from_plates23(10_000.0, 1.1, 9.0).unwrap();
        close(rs, 2.045, 0.001);
        close(plates_required23(rs, 1.1, 9.0).unwrap(), 10_000.0, 1.0);
        close(
            van_deemter_optimum_velocity23(0.01, 0.01).unwrap(),
            1.0,
            1e-12,
        );
        close(van_deemter_min_h23(0.0, 0.01, 0.01).unwrap(), 0.02, 1e-12);
        close(van_deemter_h23(0.0, 0.01, 0.01, 1.0).unwrap(), 0.02, 1e-12);
        // N2 at 300 K: rms speed ~517 m/s, mean ~476 m/s.
        close(rms_molecular_speed23(300.0, 0.028).unwrap(), 517.0, 1.0);
        close(mean_molecular_speed23(300.0, 0.028).unwrap(), 476.0, 1.0);
        close(graham_effusion_ratio23(0.002, 0.032).unwrap(), 4.0, 1e-12);
        close(
            mean_free_path23(300.0, 3.7e-10, 101_325.0).unwrap(),
            6.7e-8,
            0.2e-8,
        );
    }

    #[test]
    fn reaction_orders() {
        close(zero_order_half_life23(10.0, 0.5).unwrap(), 10.0, 1e-12);
        close(zero_order_conc23(10.0, 0.5, 30.0).unwrap(), 0.0, 1e-12);
        close(first_order_half_life23(0.1).unwrap(), 6.931, 0.001);
        close(
            first_order_conc23(10.0, 0.1, 6.931_471_8).unwrap(),
            5.0,
            1e-6,
        );
        close(second_order_half_life23(2.0, 0.5).unwrap(), 1.0, 1e-12);
        // nth-order reduces to the special cases.
        close(
            nth_order_conc23(2.0, 0.5, 2.0, 3.0).unwrap(),
            second_order_conc23(2.0, 0.5, 3.0).unwrap(),
            1e-12,
        );
        close(nth_order_conc23(10.0, 0.5, 0.0, 4.0).unwrap(), 8.0, 1e-12);
        close(nth_order_half_life23(1.0, 1.0, 3.0).unwrap(), 1.5, 1e-12);
        close(
            first_order_k_from_two_points23(10.0, 5.0, 6.931_471_8).unwrap(),
            0.1,
            1e-9,
        );
        close(
            second_order_time_to_fraction23(2.0, 0.5, 0.25).unwrap(),
            3.0,
            1e-12,
        );
    }

    #[test]
    fn consecutive_reversible_parallel() {
        // k1=1, k2=2: B peaks at ln2 with B = A0/4.
        close(consecutive_b_peak_time23(1.0, 2.0).unwrap(), 0.6931, 0.0001);
        close(
            consecutive_b_peak_conc23(100.0, 1.0, 2.0).unwrap(),
            25.0,
            1e-9,
        );
        let chain = consecutive_chain23(100.0, 1.0, 2.0, 0.693_147_2).unwrap();
        close(chain.a + chain.b + chain.c, 100.0, 1e-9);
        // Equal rates: B peaks at 1/k with B = A0/e.
        close(
            consecutive_b_peak_conc23(100.0, 1.0, 1.0).unwrap(),
            36.788,
            0.001,
        );
        close(
            reversible_equilibrium_fraction_b23(3.0, 1.0).unwrap(),
            0.75,
            1e-12,
        );
        close(
            reversible_b_conc23(100.0, 3.0, 1.0, 100.0).unwrap(),
            75.0,
            1e-9,
        );
        close(
            parallel_branching_fraction23(&[1.0, 3.0], 1).unwrap(),
            0.75,
            1e-12,
        );
        assert_eq!(parallel_branching_fraction23(&[1.0, 3.0], i64::MIN), None);
        assert_eq!(parallel_branching_fraction23(&[], 0), None);
    }

    #[test]
    fn enzyme_kinetics() {
        close(michaelis_menten_rate23(10.0, 2.0, 2.0).unwrap(), 5.0, 1e-12);
        let t = michaelis_menten_time23(10.0, 2.0, 10.0, 5.0).unwrap();
        close(t, 0.6386, 0.0001);
        close(
            michaelis_menten_substrate_after23(10.0, 2.0, 10.0, t).unwrap(),
            5.0,
            1e-9,
        );
        close(
            competitive_apparent_km23(2.0, 1.0, 1.0).unwrap(),
            4.0,
            1e-12,
        );
        close(
            noncompetitive_apparent_vmax23(10.0, 1.0, 1.0).unwrap(),
            5.0,
            1e-12,
        );
        assert_eq!(
            uncompetitive_apparent23(10.0, 2.0, 1.0, 1.0),
            Some((5.0, 1.0))
        );
        close(cheng_prusoff_ki23(10.0, 2.0, 2.0).unwrap(), 5.0, 1e-12);
        close(hill_response23(10.0, 10.0, 2.0, 10.0).unwrap(), 5.0, 1e-12);
        close(hill_coefficient23(0.1, 1.0, 0.9, 9.0).unwrap(), 2.0, 1e-12);
        // Lineweaver-Burk recovers Vmax=10, Km=2 from exact points.
        let pts = [(1.0, 10.0 / 3.0), (2.0, 5.0), (4.0, 40.0 / 6.0)];
        let (vmax, km) = lineweaver_burk23(&pts).unwrap();
        close(vmax, 10.0, 1e-9);
        close(km, 2.0, 1e-9);
        // Eyring prefactor at 300 K is kT/h ~ 6.25e12 /s.
        close(eyring_rate23(300.0, 0.0).unwrap(), 6.25e12, 0.01e12);
        close(
            eyring_delta_g23(300.0, eyring_rate23(300.0, 50_000.0).unwrap()).unwrap(),
            50_000.0,
            1.0,
        );
    }

    #[test]
    fn equilibrium_and_spectroscopy() {
        close(equilibrium_constant23(0.0, 300.0).unwrap(), 1.0, 1e-12);
        close(
            delta_g_from_equilibrium23(10.0, 300.0).unwrap(),
            -5_743.0,
            1.0,
        );
        // Exothermic reaction: K falls as T rises.
        assert!(vant_hoff_k23(10.0, -50_000.0, 300.0, 350.0).unwrap() < 10.0);
        assert!(vant_hoff_k23(10.0, 50_000.0, 300.0, 350.0).unwrap() > 10.0);
        close(transmittance_from_absorbance23(2.0).unwrap(), 0.01, 1e-12);
        close(absorbance_from_transmittance23(0.01).unwrap(), 2.0, 1e-12);
        close(
            acid_deprotonated_fraction23(4.76, 4.76).unwrap(),
            0.5,
            1e-12,
        );
        close(henderson_hasselbalch_ph23(4.76, 10.0).unwrap(), 5.76, 1e-12);
    }

    #[test]
    fn population_growth() {
        close(doubling_time23(0.1).unwrap(), 6.931, 0.001);
        close(rate_from_doubling_time23(6.931_471_8).unwrap(), 0.1, 1e-9);
        close(cagr23(100.0, 200.0, 10.0).unwrap(), 0.07177, 0.0001);
        let t_inf = logistic_inflection_time23(1000.0, 10.0, 0.5).unwrap();
        close(t_inf, 9.190, 0.001);
        close(
            logistic_population23(1000.0, 10.0, 0.5, t_inf).unwrap(),
            500.0,
            1e-9,
        );
        close(
            logistic_max_growth_rate23(1000.0, 0.5).unwrap(),
            125.0,
            1e-12,
        );
        close(
            gompertz_inflection_time23(std::f64::consts::E, 1.0).unwrap(),
            1.0,
            1e-12,
        );
        close(
            gompertz_population23(1000.0, std::f64::consts::E, 1.0, 1.0).unwrap(),
            1000.0 / std::f64::consts::E,
            1e-9,
        );
        close(lotka_volterra_period23(1.1, 0.5).unwrap(), 8.47, 0.01);
        assert_eq!(
            lotka_volterra_equilibrium23(1.1, 0.02, 0.5, 0.01),
            Some((50.0, 55.0))
        );
        close(euler_lotka_rate23(2.0, 25.0).unwrap(), 0.02773, 0.0001);
    }

    #[test]
    fn epidemic_models() {
        close(herd_immunity_threshold23(4.0).unwrap(), 0.75, 1e-12);
        close(
            critical_vaccination_coverage23(4.0, 0.9).unwrap(),
            0.8333,
            0.0001,
        );
        close(sir_final_size23(2.0).unwrap(), 0.7968, 0.0001);
        close(sir_final_size23(3.0).unwrap(), 0.9405, 0.0001);
        assert_eq!(sir_final_size23(0.9), Some(0.0));
        close(sir_peak_prevalence23(2.0).unwrap(), 0.1534, 0.0001);
        close(epidemic_doubling_time23(2.0, 5.0).unwrap(), 5.0, 1e-12);
        close(r_from_doubling_time23(5.0, 5.0).unwrap(), 2.0, 1e-12);
        // SIR integration agrees with the analytic final size/peak.
        let sir = simulate_sir23(0.3, 0.1, 0.001, 300.0, 30_000).unwrap();
        close(sir.final_attack_rate, 0.9405, 0.001);
        close(sir.peak_infected_fraction, 0.3005, 0.002);
        // SEIR with a latent period peaks later and lower.
        let seir = simulate_seir23(0.3, 0.2, 0.1, 0.001, 300.0, 30_000).unwrap();
        assert!(seir.peak_time > sir.peak_time);
        assert!(seir.peak_infected_fraction < sir.peak_infected_fraction);
        close(seir.final_attack_rate, 0.9405, 0.002);
        assert_eq!(simulate_sir23(0.3, 0.1, 0.001, 300.0, i64::MIN), None);
        assert_eq!(
            simulate_sir23(0.3, 0.1, 0.001, 300.0, MAX_SIM_STEPS23 + 1),
            None
        );
    }

    #[test]
    fn branching_mortality_genetics() {
        // Poisson offspring root of q = exp(2(q-1)), not 1/R.
        close(
            branching_extinction_probability23(2.0).unwrap(),
            0.203_187_87,
            1e-8,
        );
        assert_eq!(branching_extinction_probability23(0.8), Some(1.0));
        close(branching_expected_total23(0.5).unwrap(), 2.0, 1e-12);
        close(branching_generation_size23(2.0, 10).unwrap(), 1024.0, 1e-9);
        assert_eq!(branching_generation_size23(2.0, i64::MIN), None);
        close(
            life_expectancy_from_survival23(&[1.0, 0.9, 0.7, 0.0], 10.0).unwrap(),
            21.0,
            1e-12,
        );
        close(drift_variance23(0.5, 100.0).unwrap(), 0.00125, 1e-12);
        close(
            heterozygosity_half_life_generations23(100.0).unwrap(),
            138.3,
            0.1,
        );
        close(selection_sweep_time23(0.01, 0.99, 0.1).unwrap(), 91.9, 0.1);
        close(
            selection_allele_frequency23(0.01, 0.1, 91.902).unwrap(),
            0.99,
            0.001,
        );
        let (aa, ab, bb) = hardy_weinberg23(0.6).unwrap();
        close(aa, 0.36, 1e-12);
        close(ab, 0.48, 1e-12);
        close(bb, 0.16, 1e-12);
        close(coalescent_pair_tmrca23(1000.0).unwrap(), 2000.0, 1e-9);
        close(
            coalescent_total_branch_length23(1000.0, 3).unwrap(),
            6000.0,
            1e-9,
        );
        assert_eq!(coalescent_total_branch_length23(1000.0, i64::MIN), None);
        close(
            mutation_selection_balance_recessive23(1e-6, 0.01).unwrap(),
            0.01,
            1e-12,
        );
    }

    #[test]
    fn black_holes_and_gravitational_waves() {
        close(schwarzschild_radius23(SOLAR_MASS23).unwrap(), 2953.0, 2.0);
        close(
            isco_radius23(SOLAR_MASS23).unwrap(),
            3.0 * schwarzschild_radius23(SOLAR_MASS23).unwrap(),
            1.0,
        );
        // 10 solar masses: ISCO orbital frequency ~220 Hz.
        close(
            isco_orbital_freq23(10.0 * SOLAR_MASS23).unwrap(),
            220.0,
            3.0,
        );
        close(
            hawking_temperature23(SOLAR_MASS23).unwrap(),
            6.17e-8,
            0.05e-8,
        );
        let t_evap = hawking_evaporation_time23(SOLAR_MASS23).unwrap();
        assert!(t_evap / JULIAN_YEAR_SECS23 > 1.0e66);
        close(
            hawking_mass_after23(SOLAR_MASS23, t_evap / 2.0).unwrap(),
            SOLAR_MASS23 * 0.7937,
            SOLAR_MASS23 * 0.001,
        );
        // Equal 30+30 solar masses: chirp mass 26.1 solar.
        let mc = chirp_mass23(30.0 * SOLAR_MASS23, 30.0 * SOLAR_MASS23).unwrap();
        close(mc / SOLAR_MASS23, 26.12, 0.01);
        close(symmetric_mass_ratio23(30.0, 30.0).unwrap(), 0.25, 1e-12);
        // From 30 Hz the merger is a few tenths of a second away,
        // and the inverse function round-trips.
        let t_merge = gw_time_to_merger_from_freq23(mc, 30.0).unwrap();
        assert!(t_merge > 0.1 && t_merge < 0.4, "t_merge={t_merge}");
        close(gw_freq_before_merger23(mc, t_merge).unwrap(), 30.0, 1e-9);
        // Peters separation formula agrees with the chirp formula.
        let sep = gw_separation_from_freq23(60.0 * SOLAR_MASS23, 30.0).unwrap();
        let t_peters =
            gw_inspiral_time_from_separation23(30.0 * SOLAR_MASS23, 30.0 * SOLAR_MASS23, sep)
                .unwrap();
        close(t_peters, t_merge, t_merge * 0.001);
        // Strain at 400 Mpc, 100 Hz is of order 1e-21.
        let h = gw_strain_amplitude23(mc, 100.0, 400.0 * 3.085_677_581e22).unwrap();
        assert!(h > 1.0e-22 && h < 1.0e-20, "h={h}");
    }

    #[test]
    fn accretion_and_collapse_timescales() {
        close(
            eddington_luminosity23(SOLAR_MASS23).unwrap(),
            1.26e31,
            0.02e31,
        );
        // Salpeter time at eta=0.1 is about 50 Myr.
        close(
            salpeter_time23(0.1).unwrap() / JULIAN_YEAR_SECS23 / 1.0e6,
            50.0,
            2.0,
        );
        // Free-fall at Earth's mean density is about 15 minutes.
        close(free_fall_time23(5514.0).unwrap(), 894.0, 5.0);
        // Solar Kelvin-Helmholtz time is about 31 Myr.
        let t_kh = kelvin_helmholtz_time23(SOLAR_MASS23, 6.957e8, 3.828e26).unwrap();
        close(t_kh / JULIAN_YEAR_SECS23 / 1.0e6, 31.0, 1.0);
        // Earth's Hill radius is about 1.5 million km.
        close(
            hill_radius23(1.496e11, 5.972e24, SOLAR_MASS23).unwrap(),
            1.496e9,
            0.01e9,
        );
        let ratio = roche_limit_fluid23(6.371e6, 5514.0, 3344.0).unwrap()
            / roche_limit_rigid23(6.371e6, 5514.0, 3344.0).unwrap();
        close(ratio, 2.44 / 1.26, 1e-12);
        // Plasma frequency at n=1e12/m^3 is about 9 MHz.
        close(plasma_frequency23(1.0e12).unwrap(), 8.98e6, 0.05e6);
        close(alfven_speed23(1.0e-9, 1.0e-21).unwrap(), 28_210.0, 100.0);
        // Synchrotron cooling: gamma=1000 in 1 nT takes ~10^16 s.
        let t_sync = synchrotron_cooling_time23(1000.0, 1.0e-9).unwrap();
        assert!(t_sync > 1.0e15 && t_sync < 1.0e17, "t_sync={t_sync}");
    }

    #[test]
    fn seismology() {
        let dt = sp_interval23(100_000.0, 6000.0, 3500.0).unwrap();
        close(dt, 11.90, 0.01);
        close(
            distance_from_sp_interval23(dt, 6000.0, 3500.0).unwrap(),
            100_000.0,
            1.0,
        );
        close(vp_vs_ratio_from_poisson23(0.25).unwrap(), 1.732, 0.001);
        close(poisson_from_vp_vs_ratio23(1.732_050_8).unwrap(), 0.25, 1e-6);
        close(
            shear_modulus_from_vs23(2700.0, 3500.0).unwrap(),
            3.3075e10,
            1e7,
        );
        close(
            bulk_modulus_from_wave_speeds23(2700.0, 6000.0, 3500.0).unwrap(),
            5.31e10,
            1e8,
        );
        close(rayleigh_wave_speed23(3500.0, 0.25).unwrap(), 3212.0, 2.0);
        close(gutenberg_richter_rate23(5.0, 1.0, 6.0).unwrap(), 0.1, 1e-12);
        close(
            gutenberg_richter_return_period23(5.0, 1.0, 6.0).unwrap(),
            10.0,
            1e-9,
        );
        close(
            poisson_event_probability23(0.1, 10.0).unwrap(),
            0.6321,
            0.0001,
        );
        close(
            omori_cumulative23(10.0, 0.1, 1.0, 0.9).unwrap(),
            23.026,
            0.001,
        );
        close(
            moment_magnitude23(seismic_moment23(7.0).unwrap()).unwrap(),
            7.0,
            1e-12,
        );
        close(seismic_moment23(7.0).unwrap(), 3.98e19, 0.02e19);
        close(stress_drop23(1.0e19, 10_000.0).unwrap(), 4.375e6, 1e3);
    }

    #[test]
    fn ocean_and_atmosphere_waves() {
        close(tsunami_speed23(4000.0).unwrap(), 198.1, 0.1);
        close(tsunami_travel_time23(1.0e6, 4000.0).unwrap(), 5048.0, 2.0);
        close(
            shoaling_amplitude_ratio23(4000.0, 10.0).unwrap(),
            4.472,
            0.001,
        );
        close(deep_water_period23(100.0).unwrap(), 8.0, 0.05);
        close(deep_water_phase_speed23(100.0).unwrap(), 12.49, 0.01);
        // Dispersion solve: deep water 10 s period -> ~156 m;
        // in 10 m depth the wavelength is shorter and group
        // speed approaches phase speed.
        close(ocean_wavelength23(10.0, 4000.0).unwrap(), 156.0, 1.0);
        let shallow_lambda = ocean_wavelength23(10.0, 10.0).unwrap();
        assert!(shallow_lambda > 80.0 && shallow_lambda < 120.0);
        let c = ocean_phase_speed23(10.0, 10.0).unwrap();
        let cg = ocean_group_speed23(10.0, 10.0).unwrap();
        assert!(cg < c && cg > 0.5 * c);
        // The solved wavenumber satisfies the dispersion relation.
        let k = ocean_wavenumber23(10.0, 10.0).unwrap();
        let omega2 = STANDARD_GRAVITY23 * k * (k * 10.0).tanh();
        close(omega2, (2.0 * std::f64::consts::PI / 10.0).powi(2), 1e-9);
        close(seiche_period23(10_000.0, 10.0, 1).unwrap(), 2019.0, 2.0);
        assert_eq!(seiche_period23(10_000.0, 10.0, i64::MIN), None);
        close(coriolis_parameter23(45.0).unwrap(), 1.031e-4, 0.002e-4);
        close(inertial_period23(45.0).unwrap() / 3600.0, 16.93, 0.02);
        close(foucault_rate_deg_per_hour23(45.0).unwrap(), 10.64, 0.01);
        assert_eq!(inertial_period23(0.0), None);
        assert_eq!(foucault_period23(0.0), None);
        close(brunt_vaisala_period23(300.0, 0.003).unwrap(), 634.0, 2.0);
        close(
            potential_temperature23(280.0, 85_000.0, 101_325.0, 287.0, 1004.0).unwrap(),
            294.4,
            0.2,
        );
        close(scale_height23(287.0, 288.0).unwrap(), 8428.0, 5.0);
    }

    #[test]
    fn consolidation_and_groundwater() {
        close(degree_of_consolidation23(0.197).unwrap(), 0.5, 0.01);
        close(degree_of_consolidation23(0.848).unwrap(), 0.9, 0.01);
        // Time to 90% with cv=1e-7 m^2/s, H=1 m: Tv=0.848.
        close(
            consolidation_time23(1.0e-7, 1.0, 0.9).unwrap(),
            0.848e7,
            0.01e7,
        );
        close(
            seepage_velocity23(1.0e-4, 0.01, 0.25).unwrap(),
            4.0e-6,
            1e-12,
        );
        close(
            groundwater_travel_time23(100.0, 1.0e-4, 0.01, 0.25).unwrap(),
            2.5e7,
            1e3,
        );
        close(transmissivity23(1.0e-4, 10.0).unwrap(), 1.0e-3, 1e-12);
    }

    #[test]
    fn hostile_inputs_refused() {
        assert_eq!(reynolds_number23(f64::NAN, 0.1, 1000.0, 0.001), None);
        assert_eq!(torricelli_velocity23(-1.0), None);
        assert_eq!(torricelli_velocity23(f64::INFINITY), None);
        assert_eq!(diffusion_rms_displacement23(1e-9, 100.0, i64::MIN), None);
        assert_eq!(diffusion_rms_displacement23(1e-9, 100.0, 4), None);
        assert_eq!(michaelis_menten_rate23(10.0, 0.0, 1.0), None);
        assert_eq!(sir_final_size23(f64::NAN), None);
        assert_eq!(chirp_mass23(-1.0, 1.0), None);
        assert_eq!(gw_time_to_merger_from_freq23(1.0e30, 0.0), None);
        assert_eq!(ocean_wavenumber23(-10.0, 10.0), None);
        assert_eq!(coriolis_parameter23(91.0), None);
        assert_eq!(hill_response23(10.0, 1.0, 2.0, f64::NAN), None);
        let oversized = vec![0.5_f64; MAX_ITEMS23 + 1];
        assert_eq!(life_expectancy_from_survival23(&oversized, 1.0), None);
        assert_eq!(lineweaver_burk23(&[(1.0, 1.0)]), None);
        // Extreme-but-finite values refuse or stay finite, never panic.
        assert!(exponential_growth23(1.0, 1.0e6, 1.0e12).is_none());
        assert!(hawking_evaporation_time23(1.0e45).is_some());
    }
}
