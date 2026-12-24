//! Leap-22 depth (part A): pharmacokinetic timing (one- and
//! two-compartment concentration curves, half-life and
//! clearance relations, repeated-dose accumulation, steady-
//! state peak/trough, IV infusion approach to steady state,
//! oral Bateman absorption with `Tmax`/`Cmax`, loading and
//! maintenance doses, washout, Cockcroft-Gault / Mosteller /
//! Devine body-size estimates, and a checked dose schedule);
//! thermal-process timing (Newton heating/cooling solved in
//! every direction, lumped-capacitance time constants with
//! Biot/Fourier numbers, microbial `D`- and `z`-value log
//! reductions, `F0` and pasteurisation-unit lethality
//! integrals over a temperature profile, Arrhenius and `Q10`
//! rate scaling, mean kinetic temperature, conduction and
//! radiation heat rates); and battery charge/discharge
//! timing (C-rate currents, Peukert effective capacity and
//! exponent fitting, constant-current / constant-voltage
//! taper charge times, Coulomb counting over a current
//! profile, self-discharge, cycle fade, series/parallel pack
//! metrics, and specific-energy/power timing).
//!
//! Earlier leaps covered none of these: the suggested cron
//! depth is Leap-7/14/16, business-day and holiday rules
//! Leap-13/14, computus Leap-6, planetary positions and
//! eclipse/Saros projection Leap-12/14, TZif Leap-9/14, NTP
//! discipline Leap-13/16, stopwatch statistics Leap-3/10,
//! ISO week dates Leap-14, and sunrise/solar position
//! Leap-6/10, so Leap-22 deliberately does not repeat them.
//! Part B (`leap22b`) adds acoustics, radar/sonar ranging,
//! and control-system step-response timing.
//!
//! Everything is pure and deterministic: callers pass doses,
//! rates, temperatures and profiles in; hostile inputs
//! (oversized slices, non-finite floats, overflow-sized
//! counts, instants near the `i64` extremes —
//! `unsigned_abs` bound checks so `i64::MIN` is refused,
//! never wrapped, and checked multiplication/addition in
//! the dose schedule) are refused or capped instead of
//! panicking, and every list result is bounded. Honest
//! limits: the pharmacokinetics are the textbook linear
//! compartment models (no saturable elimination, no
//! protein binding, no patient-specific advice — the
//! body-size formulas are the published population
//! estimates); thermal lethality uses the caller's `D`/`z`
//! or reference temperature and a trapezoidal integral of
//! the supplied profile, so profile resolution is the
//! caller's responsibility; battery figures are the
//! idealised Peukert / exponential-taper models and ignore
//! temperature, ageing history, and charger losses beyond
//! the efficiency the caller supplies.

/// Gas constant, J/(mol K) (exact via SI defining constants).
pub const GAS_CONSTANT22: f64 = 8.314_462_618_153_24;
/// Stefan-Boltzmann constant, W/(m^2 K^4) (exact, SI).
pub const STEFAN_BOLTZMANN22: f64 = 5.670_374_419e-8;
/// Reference temperature for `F0` sterilisation lethality, C.
pub const F0_REFERENCE_C22: f64 = 121.1;
/// Conventional `z`-value for `F0`, C.
pub const F0_Z_C22: f64 = 10.0;
/// Reference temperature for pasteurisation units, C.
pub const PU_REFERENCE_C22: f64 = 60.0;
/// Conventional `z`-value for pasteurisation units, C.
pub const PU_Z_C22: f64 = 6.94;
/// Largest slice (profile samples, temperatures) considered.
pub const MAX_ITEMS22: usize = 10_000;
/// Largest number of doses in a generated schedule.
pub const MAX_DOSES22: usize = 1_000;
/// Largest Unix-instant magnitude (seconds) accepted.
pub const MAX_UNIX_MAGNITUDE22: i64 = 1_000_000_000_000;

fn finite_in22(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn positive22(value: f64, hi: f64) -> bool {
    finite_in22(value, f64::MIN_POSITIVE, hi)
}

fn nonnegative22(value: f64, hi: f64) -> bool {
    finite_in22(value, 0.0, hi)
}

fn fraction22(value: f64) -> bool {
    finite_in22(value, 0.0, 1.0)
}

fn ok22(value: f64) -> Option<f64> {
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
fn scaled_prod_div22(numerators: &[f64], denominators: &[f64]) -> f64 {
    scaled_prod_div_exp22(numerators, denominators, 0)
}

#[allow(dead_code)]
fn scaled_prod_div_exp22(numerators: &[f64], denominators: &[f64], exp_offset: i32) -> f64 {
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
fn exp_neg_parts22(y: f64) -> (f64, i32) {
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

/// `ln(a / b)` for positive capped `a`/`b` without forming
/// the ratio: it can overflow while the log ratio is a tame
/// few hundred, and near `a == b` the `ln_1p` form keeps
/// the small difference `ln(a) - ln(b)` would cancel.
fn log_ratio22(a: f64, b: f64) -> f64 {
    if a >= 0.5 * b && a <= 2.0 * b {
        ((a - b) / b).ln_1p()
    } else {
        a.ln() - b.ln()
    }
}

// ---------------------------------------------------------------------
// Pharmacokinetic timing. Concentrations are mg/L when doses
// are mg and volumes are litres; times are hours unless the
// name says otherwise. `ke` is the elimination rate constant
// (1/h), `ka` the absorption rate constant (1/h).
// ---------------------------------------------------------------------

/// Elimination rate constant from half-life: `ke = ln 2 / t_half`.
pub fn elimination_rate_from_half_life22(half_life_h: f64) -> Option<f64> {
    if !positive22(half_life_h, 1.0e7) {
        return None;
    }
    ok22(std::f64::consts::LN_2 / half_life_h)
}

/// Half-life from the elimination rate constant.
pub fn half_life_from_rate22(ke_per_h: f64) -> Option<f64> {
    if !positive22(ke_per_h, 1.0e7) {
        return None;
    }
    ok22(std::f64::consts::LN_2 / ke_per_h)
}

/// Clearance from volume of distribution and `ke`: `CL = Vd * ke` (L/h).
pub fn clearance_from_vd_ke22(vd_l: f64, ke_per_h: f64) -> Option<f64> {
    if !positive22(vd_l, 1.0e7) || !positive22(ke_per_h, 1.0e7) {
        return None;
    }
    ok22(vd_l * ke_per_h)
}

/// Volume of distribution from clearance and `ke`.
pub fn vd_from_clearance_ke22(clearance_l_h: f64, ke_per_h: f64) -> Option<f64> {
    if !positive22(clearance_l_h, 1.0e9) || !positive22(ke_per_h, 1.0e7) {
        return None;
    }
    ok22(clearance_l_h / ke_per_h)
}

/// Elimination rate constant from clearance and volume.
pub fn ke_from_clearance_vd22(clearance_l_h: f64, vd_l: f64) -> Option<f64> {
    if !positive22(clearance_l_h, 1.0e9) || !positive22(vd_l, 1.0e7) {
        return None;
    }
    ok22(clearance_l_h / vd_l)
}

/// Concentration after an IV bolus: `(dose / Vd) * exp(-ke t)`.
pub fn iv_bolus_conc22(dose_mg: f64, vd_l: f64, ke_per_h: f64, t_h: f64) -> Option<f64> {
    if !positive22(dose_mg, 1.0e9)
        || !positive22(vd_l, 1.0e7)
        || !positive22(ke_per_h, 1.0e7)
        || !nonnegative22(t_h, 1.0e7)
    {
        return None;
    }
    let (decay_m, decay_e) = exp_neg_parts22(ke_per_h * t_h);
    ok22(scaled_prod_div_exp22(&[dose_mg, decay_m], &[vd_l], decay_e))
}

/// Total area under the curve for an IV dose: `AUC = dose / CL`.
pub fn iv_bolus_auc22(dose_mg: f64, clearance_l_h: f64) -> Option<f64> {
    if !positive22(dose_mg, 1.0e9) || !positive22(clearance_l_h, 1.0e9) {
        return None;
    }
    ok22(dose_mg / clearance_l_h)
}

/// Partial AUC from 0 to `t_h` after an IV bolus.
pub fn iv_bolus_auc_to_time22(dose_mg: f64, vd_l: f64, ke_per_h: f64, t_h: f64) -> Option<f64> {
    if !positive22(dose_mg, 1.0e9)
        || !positive22(vd_l, 1.0e7)
        || !positive22(ke_per_h, 1.0e7)
        || !nonnegative22(t_h, 1.0e7)
    {
        return None;
    }
    ok22(scaled_prod_div22(
        &[dose_mg, -(-ke_per_h * t_h).exp_m1()],
        &[vd_l, ke_per_h],
    ))
}

/// Time for an exponentially decaying concentration to fall
/// from `c0` to `c_target`. `None` if the target is above
/// the start (decay never rises to it).
pub fn time_to_conc_decay22(c0: f64, c_target: f64, ke_per_h: f64) -> Option<f64> {
    if !positive22(c0, 1.0e12) || !positive22(c_target, 1.0e12) || !positive22(ke_per_h, 1.0e7) {
        return None;
    }
    if c_target > c0 {
        return None;
    }
    ok22(log_ratio22(c0, c_target) / ke_per_h)
}

/// Washout time until only `fraction_remaining` (in `(0, 1]`)
/// of a concentration is left: `-ln(f) / ke`. Five half-lives
/// is the usual "effectively gone" rule (`f = 1/32`).
pub fn washout_time22(ke_per_h: f64, fraction_remaining: f64) -> Option<f64> {
    if !positive22(ke_per_h, 1.0e7) || !finite_in22(fraction_remaining, f64::MIN_POSITIVE, 1.0) {
        return None;
    }
    ok22(-fraction_remaining.ln() / ke_per_h)
}

/// Accumulation ratio at steady state for dosing every
/// `tau_h`: `R = 1 / (1 - exp(-ke tau))`. Dosing once per
/// half-life gives exactly 2.
pub fn accumulation_ratio22(ke_per_h: f64, tau_h: f64) -> Option<f64> {
    if !positive22(ke_per_h, 1.0e7) || !positive22(tau_h, 1.0e7) {
        return None;
    }
    ok22(1.0 / (-(-ke_per_h * tau_h).exp_m1()))
}

/// Concentration `t_h` after the most recent of `doses`
/// identical IV boluses given every `tau_h` (superposition,
/// summed as a geometric series). With many doses this
/// approaches the steady-state curve.
pub fn conc_after_doses22(
    dose_mg: f64,
    vd_l: f64,
    ke_per_h: f64,
    tau_h: f64,
    doses: u32,
    t_h: f64,
) -> Option<f64> {
    if !positive22(dose_mg, 1.0e9)
        || !positive22(vd_l, 1.0e7)
        || !positive22(ke_per_h, 1.0e7)
        || !positive22(tau_h, 1.0e7)
        || doses == 0
        || doses > MAX_ITEMS22 as u32
        || !nonnegative22(t_h, 1.0e7)
    {
        return None;
    }
    // Geometric series in expm1 form: for ke*tau below
    // ~1e-16 the decay factor rounds to 1 and the series
    // was 0/0 (proof round 7).
    let x = ke_per_h * tau_h;
    // x underflowing to exactly 0 still made the expm1
    // series 0/0; decay per interval is then negligible
    // and the series is exactly the dose count.
    let series = if x == 0.0 {
        doses as f64
    } else {
        (-(-x * doses as f64).exp_m1()) / (-(-x).exp_m1())
    };
    let (decay_m, decay_e) = exp_neg_parts22(ke_per_h * t_h);
    ok22(scaled_prod_div_exp22(
        &[dose_mg, series, decay_m],
        &[vd_l],
        decay_e,
    ))
}

/// Steady-state peak, trough, and time-averaged concentration
/// for repeated IV bolus dosing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PeakTrough22 {
    /// Concentration just after a dose at steady state.
    pub peak: f64,
    /// Concentration just before the next dose.
    pub trough: f64,
    /// Time-averaged concentration over one interval.
    pub average: f64,
}

/// Steady-state peak/trough/average for `dose_mg` every
/// `tau_h` with bioavailability `f` (1 for IV).
pub fn steady_state_peak_trough22(
    dose_mg: f64,
    vd_l: f64,
    ke_per_h: f64,
    tau_h: f64,
    bioavailability: f64,
) -> Option<PeakTrough22> {
    if !positive22(dose_mg, 1.0e9)
        || !positive22(vd_l, 1.0e7)
        || !positive22(ke_per_h, 1.0e7)
        || !positive22(tau_h, 1.0e7)
        || !finite_in22(bioavailability, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    let x = ke_per_h * tau_h;
    let decay = (-x).exp();
    // Peak = average * x / (1 - exp(-x)); ke*tau
    // underflowing to 0 made the direct form divide by
    // -expm1(0) = 0 although the peak is finite.
    // Scaled product/quotient: F*dose underflowed to 0
    // (and vd*ke*tau likewise) although the average is
    // representable (proof 25).
    let average = scaled_prod_div22(&[bioavailability, dose_mg], &[vd_l, ke_per_h, tau_h]);
    let peak = if x == 0.0 {
        average
    } else {
        scaled_prod_div22(&[average, x], &[-(-x).exp_m1()])
    };
    let trough = peak * decay;
    if peak.is_finite() && trough.is_finite() && average.is_finite() {
        Some(PeakTrough22 {
            peak,
            trough,
            average,
        })
    } else {
        None
    }
}

/// Peak-to-trough ratio over one interval: `exp(ke tau)`.
pub fn peak_trough_ratio22(ke_per_h: f64, tau_h: f64) -> Option<f64> {
    if !positive22(ke_per_h, 1.0e7) || !positive22(tau_h, 1.0e7) {
        return None;
    }
    ok22((ke_per_h * tau_h).exp())
}

/// Dosing interval that yields a given peak-to-trough ratio:
/// `tau = ln(ratio) / ke`. The ratio must exceed 1.
pub fn dosing_interval_for_ratio22(ke_per_h: f64, ratio: f64) -> Option<f64> {
    if !positive22(ke_per_h, 1.0e7) || !finite_in22(ratio, 1.0 + f64::EPSILON, 1.0e12) {
        return None;
    }
    ok22(ratio.ln() / ke_per_h)
}

/// Dose that makes the steady-state peak equal `target_peak`
/// (inverse of [`steady_state_peak_trough22`]).
pub fn dose_for_target_peak22(
    target_peak: f64,
    vd_l: f64,
    ke_per_h: f64,
    tau_h: f64,
    bioavailability: f64,
) -> Option<f64> {
    if !positive22(target_peak, 1.0e12)
        || !positive22(vd_l, 1.0e7)
        || !positive22(ke_per_h, 1.0e7)
        || !positive22(tau_h, 1.0e7)
        || !finite_in22(bioavailability, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    ok22(scaled_prod_div22(
        &[target_peak, vd_l, -(-ke_per_h * tau_h).exp_m1()],
        &[bioavailability],
    ))
}

/// Average steady-state concentration: `F * dose / (CL * tau)`.
pub fn average_css22(
    dose_mg: f64,
    bioavailability: f64,
    clearance_l_h: f64,
    tau_h: f64,
) -> Option<f64> {
    if !positive22(dose_mg, 1.0e9)
        || !finite_in22(bioavailability, f64::MIN_POSITIVE, 1.0)
        || !positive22(clearance_l_h, 1.0e9)
        || !positive22(tau_h, 1.0e7)
    {
        return None;
    }
    ok22(scaled_prod_div22(
        &[bioavailability, dose_mg],
        &[clearance_l_h, tau_h],
    ))
}

/// AUC over one dosing interval at steady state: `F * dose / CL`.
pub fn auc_tau_steady22(dose_mg: f64, bioavailability: f64, clearance_l_h: f64) -> Option<f64> {
    if !positive22(dose_mg, 1.0e9)
        || !finite_in22(bioavailability, f64::MIN_POSITIVE, 1.0)
        || !positive22(clearance_l_h, 1.0e9)
    {
        return None;
    }
    ok22(scaled_prod_div22(
        &[bioavailability, dose_mg],
        &[clearance_l_h],
    ))
}

/// Loading dose to reach `target_conc` immediately:
/// `LD = target * Vd / F`.
pub fn loading_dose22(target_conc: f64, vd_l: f64, bioavailability: f64) -> Option<f64> {
    if !positive22(target_conc, 1.0e12)
        || !positive22(vd_l, 1.0e7)
        || !finite_in22(bioavailability, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    ok22(scaled_prod_div22(&[target_conc, vd_l], &[bioavailability]))
}

/// Maintenance dose rate (mg/h) to hold `target_css`:
/// `rate = target * CL / F`.
pub fn maintenance_dose_rate22(
    target_css: f64,
    clearance_l_h: f64,
    bioavailability: f64,
) -> Option<f64> {
    if !positive22(target_css, 1.0e12)
        || !positive22(clearance_l_h, 1.0e9)
        || !finite_in22(bioavailability, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    ok22(scaled_prod_div22(
        &[target_css, clearance_l_h],
        &[bioavailability],
    ))
}

/// Steady-state concentration during a constant IV infusion:
/// `Css = rate / CL`.
pub fn infusion_css22(rate_mg_h: f64, clearance_l_h: f64) -> Option<f64> {
    if !positive22(rate_mg_h, 1.0e12) || !positive22(clearance_l_h, 1.0e9) {
        return None;
    }
    ok22(rate_mg_h / clearance_l_h)
}

/// Concentration `t_h` after starting a constant infusion
/// from zero: `Css * (1 - exp(-ke t))`.
pub fn infusion_conc22(rate_mg_h: f64, clearance_l_h: f64, ke_per_h: f64, t_h: f64) -> Option<f64> {
    if !positive22(rate_mg_h, 1.0e12)
        || !positive22(clearance_l_h, 1.0e9)
        || !positive22(ke_per_h, 1.0e7)
        || !nonnegative22(t_h, 1.0e7)
    {
        return None;
    }
    ok22(scaled_prod_div22(
        &[rate_mg_h, -(-ke_per_h * t_h).exp_m1()],
        &[clearance_l_h],
    ))
}

/// Concentration after an infusion that ran for `infusion_h`
/// and then stopped, measured `t_after_h` after the stop.
pub fn infusion_stop_conc22(
    rate_mg_h: f64,
    clearance_l_h: f64,
    ke_per_h: f64,
    infusion_h: f64,
    t_after_h: f64,
) -> Option<f64> {
    if !positive22(rate_mg_h, 1.0e12)
        || !positive22(clearance_l_h, 1.0e9)
        || !positive22(ke_per_h, 1.0e7)
        || !nonnegative22(infusion_h, 1.0e7)
        || !nonnegative22(t_after_h, 1.0e7)
    {
        return None;
    }
    // Formed directly, not via the at-stop concentration:
    // that can overflow (or its decay underflow) although
    // the measured concentration is representable.
    let (decay_m, decay_e) = exp_neg_parts22(ke_per_h * t_after_h);
    ok22(scaled_prod_div_exp22(
        &[rate_mg_h, -(-ke_per_h * infusion_h).exp_m1(), decay_m],
        &[clearance_l_h],
        decay_e,
    ))
}

/// Fraction of steady state reached after `t_h` of constant
/// input (infusion or regular dosing, envelope):
/// `1 - exp(-ke t)`.
pub fn fraction_steady_state_at22(ke_per_h: f64, t_h: f64) -> Option<f64> {
    if !positive22(ke_per_h, 1.0e7) || !nonnegative22(t_h, 1.0e7) {
        return None;
    }
    ok22(-(-ke_per_h * t_h).exp_m1())
}

/// Time to reach `fraction` of steady state. 90% takes about
/// 3.32 half-lives; 100% is never reached (`None`).
pub fn time_to_fraction_steady_state22(ke_per_h: f64, fraction: f64) -> Option<f64> {
    if !positive22(ke_per_h, 1.0e7) || !finite_in22(fraction, 0.0, 1.0 - f64::EPSILON) {
        return None;
    }
    // -ln(1 - f) via ln1p: 1 - f rounds to 1 at tiny f.
    ok22(-(-fraction).ln_1p() / ke_per_h)
}

/// Oral (first-order absorption) concentration, the Bateman
/// function. The `ka == ke` limit
/// `F D ka t exp(-ka t) / Vd` is used when the rates are
/// equal to within a relative `1e-12`, avoiding the 0/0 form.
pub fn oral_conc22(
    dose_mg: f64,
    bioavailability: f64,
    vd_l: f64,
    ka_per_h: f64,
    ke_per_h: f64,
    t_h: f64,
) -> Option<f64> {
    if !nonnegative22(t_h, 1.0e7) {
        return None;
    }
    oral_conc_inner22(dose_mg, bioavailability, vd_l, ka_per_h, ke_per_h, t_h)
}

/// Bateman concentration without the caller-input time cap
/// (the cap guards caller-supplied `t_h`, not a model
/// instant like Tmax, which can legitimately exceed it).
fn oral_conc_inner22(
    dose_mg: f64,
    bioavailability: f64,
    vd_l: f64,
    ka_per_h: f64,
    ke_per_h: f64,
    t_h: f64,
) -> Option<f64> {
    if !positive22(dose_mg, 1.0e9)
        || !finite_in22(bioavailability, f64::MIN_POSITIVE, 1.0)
        || !positive22(vd_l, 1.0e7)
        || !positive22(ka_per_h, 1.0e7)
        || !positive22(ke_per_h, 1.0e7)
        || !nonnegative22(t_h, f64::MAX)
    {
        return None;
    }
    // Scaled product/quotient with the decay decomposed:
    // F*dose underflowed (and exp(-k t) likewise) although
    // the concentration is representable (proof 25).
    if (ka_per_h - ke_per_h).abs() <= 1.0e-12 * ka_per_h.max(ke_per_h) {
        let (decay_m, decay_e) = exp_neg_parts22(ka_per_h * t_h);
        return ok22(scaled_prod_div_exp22(
            &[bioavailability, dose_mg, ka_per_h, t_h, decay_m],
            &[vd_l],
            decay_e,
        ));
    }
    // Stable Bateman form factored on the slower rate:
    // exp(-min(ka,ke) t) * (1 - exp(-|ka-ke| t)) with the
    // expm1 factor, so near-equal rates do not
    // catastrophically cancel and no exponential of a
    // positive argument is formed for ka < ke.
    let d = (ka_per_h - ke_per_h).abs();
    let (decay_m, decay_e) = exp_neg_parts22(ka_per_h.min(ke_per_h) * t_h);
    ok22(scaled_prod_div_exp22(
        &[
            bioavailability,
            dose_mg,
            ka_per_h,
            -(-d * t_h).exp_m1(),
            decay_m,
        ],
        &[vd_l, d],
        decay_e,
    ))
}

/// Time of peak concentration after an oral dose:
/// `Tmax = ln(ka / ke) / (ka - ke)` (`1 / ka` when equal).
pub fn oral_tmax22(ka_per_h: f64, ke_per_h: f64) -> Option<f64> {
    if !positive22(ka_per_h, 1.0e7) || !positive22(ke_per_h, 1.0e7) {
        return None;
    }
    if (ka_per_h - ke_per_h).abs() <= 1.0e-12 * ka_per_h.max(ke_per_h) {
        return ok22(1.0 / ka_per_h);
    }
    ok22(log_ratio22(ka_per_h, ke_per_h) / (ka_per_h - ke_per_h))
}

/// Peak concentration after an oral dose (Bateman at `Tmax`).
pub fn oral_cmax22(
    dose_mg: f64,
    bioavailability: f64,
    vd_l: f64,
    ka_per_h: f64,
    ke_per_h: f64,
) -> Option<f64> {
    let tmax = oral_tmax22(ka_per_h, ke_per_h)?;
    oral_conc_inner22(dose_mg, bioavailability, vd_l, ka_per_h, ke_per_h, tmax)
}

/// Whether absorption is rate-limiting ("flip-flop"
/// kinetics): the terminal slope then reflects `ka`, not `ke`.
pub fn flip_flop22(ka_per_h: f64, ke_per_h: f64) -> Option<bool> {
    if !positive22(ka_per_h, 1.0e7) || !positive22(ke_per_h, 1.0e7) {
        return None;
    }
    Some(ka_per_h < ke_per_h)
}

/// Elimination rate estimated from two concentrations on the
/// decay phase: `ke = ln(c1 / c2) / (t2 - t1)`. The second
/// sample must be later and lower.
pub fn ke_from_two_concs22(c1: f64, t1_h: f64, c2: f64, t2_h: f64) -> Option<f64> {
    if !positive22(c1, 1.0e12)
        || !positive22(c2, 1.0e12)
        || !nonnegative22(t1_h, 1.0e7)
        || !nonnegative22(t2_h, 1.0e7)
        || t2_h <= t1_h
        || c2 >= c1
    {
        return None;
    }
    // ln(c1/c2) without forming the ratio first: near-equal
    // concentrations round the ratio to 1 (or a whole ulp
    // away), and distant ones overflow it.
    let log_ratio = if c1 <= 2.0 * c2 {
        ((c1 - c2) / c2).ln_1p()
    } else {
        c1.ln() - c2.ln()
    };
    ok22(log_ratio / (t2_h - t1_h))
}

/// Half-life estimated from two decay-phase concentrations.
pub fn half_life_from_two_concs22(c1: f64, t1_h: f64, c2: f64, t2_h: f64) -> Option<f64> {
    half_life_from_rate22(ke_from_two_concs22(c1, t1_h, c2, t2_h)?)
}

/// Absolute bioavailability from dose-normalised AUCs:
/// `F = (AUC_oral / dose_oral) / (AUC_iv / dose_iv)`.
/// Values modestly above 1 from noisy data are returned
/// as-is (capped at 10 to refuse nonsense).
pub fn bioavailability_from_auc22(
    auc_oral: f64,
    dose_oral_mg: f64,
    auc_iv: f64,
    dose_iv_mg: f64,
) -> Option<f64> {
    if !positive22(auc_oral, 1.0e15)
        || !positive22(dose_oral_mg, 1.0e9)
        || !positive22(auc_iv, 1.0e15)
        || !positive22(dose_iv_mg, 1.0e9)
    {
        return None;
    }
    // Log domain: each dose-normalised AUC can overflow
    // although their ratio is tame (inf/inf was NaN).
    let f = (auc_oral.ln() - dose_oral_mg.ln() - auc_iv.ln() + dose_iv_mg.ln()).exp();
    if finite_in22(f, 0.0, 10.0) {
        Some(f)
    } else {
        None
    }
}

/// Hepatic clearance from hepatic blood flow and extraction
/// ratio: `CLh = Q * E`.
pub fn hepatic_clearance22(blood_flow_l_h: f64, extraction: f64) -> Option<f64> {
    if !positive22(blood_flow_l_h, 1.0e6) || !fraction22(extraction) {
        return None;
    }
    ok22(blood_flow_l_h * extraction)
}

/// Two-compartment IV bolus concentration:
/// `A exp(-alpha t) + B exp(-beta t)`.
pub fn two_compartment_conc22(
    a: f64,
    alpha_per_h: f64,
    b: f64,
    beta_per_h: f64,
    t_h: f64,
) -> Option<f64> {
    if !nonnegative22(a, 1.0e12)
        || !nonnegative22(b, 1.0e12)
        || !positive22(alpha_per_h, 1.0e7)
        || !positive22(beta_per_h, 1.0e7)
        || !nonnegative22(t_h, 1.0e7)
        || (a == 0.0 && b == 0.0)
    {
        return None;
    }
    let (a_m, a_e) = exp_neg_parts22(alpha_per_h * t_h);
    let (b_m, b_e) = exp_neg_parts22(beta_per_h * t_h);
    ok22(scaled_prod_div_exp22(&[a, a_m], &[], a_e) + scaled_prod_div_exp22(&[b, b_m], &[], b_e))
}

/// Two-compartment AUC: `A / alpha + B / beta`.
pub fn two_compartment_auc22(a: f64, alpha_per_h: f64, b: f64, beta_per_h: f64) -> Option<f64> {
    if !nonnegative22(a, 1.0e12)
        || !nonnegative22(b, 1.0e12)
        || !positive22(alpha_per_h, 1.0e7)
        || !positive22(beta_per_h, 1.0e7)
        || (a == 0.0 && b == 0.0)
    {
        return None;
    }
    ok22(a / alpha_per_h + b / beta_per_h)
}

/// Mean residence time for a two-compartment IV bolus:
/// `MRT = AUMC / AUC` with `AUMC = A/alpha^2 + B/beta^2`.
pub fn two_compartment_mrt22(a: f64, alpha_per_h: f64, b: f64, beta_per_h: f64) -> Option<f64> {
    // MRT is the AUC-weighted mean of 1/alpha and 1/beta
    // with weights A/alpha and B/beta. Forming AUMC
    // directly overflowed/underflowed (alpha^2 underflows
    // for tiny alpha) although the mean is representable
    // (proof 25); the weight ratio is a scaled quotient.
    if !nonnegative22(a, 1.0e12)
        || !nonnegative22(b, 1.0e12)
        || !positive22(alpha_per_h, 1.0e7)
        || !positive22(beta_per_h, 1.0e7)
        || (a == 0.0 && b == 0.0)
    {
        return None;
    }
    if a == 0.0 {
        return ok22(1.0 / beta_per_h);
    }
    if b == 0.0 {
        return ok22(1.0 / alpha_per_h);
    }
    // r = (B/beta) / (A/alpha); r overflowing/underflowing
    // means one weight dominates beyond f64 resolution.
    let r = scaled_prod_div22(&[b, alpha_per_h], &[a, beta_per_h]);
    let (w_alpha, w_beta) = if r.is_infinite() {
        (0.0, 1.0)
    } else {
        (1.0 / (1.0 + r), r / (1.0 + r))
    };
    ok22(w_alpha / alpha_per_h + w_beta / beta_per_h)
}

/// Terminal half-life of a two-compartment curve (the slower
/// exponent governs the tail).
pub fn terminal_half_life22(alpha_per_h: f64, beta_per_h: f64) -> Option<f64> {
    if !positive22(alpha_per_h, 1.0e7) || !positive22(beta_per_h, 1.0e7) {
        return None;
    }
    half_life_from_rate22(alpha_per_h.min(beta_per_h))
}

/// Volume of distribution at steady state from MRT and
/// clearance: `Vss = MRT * CL`.
pub fn vss_from_mrt_clearance22(mrt_h: f64, clearance_l_h: f64) -> Option<f64> {
    if !positive22(mrt_h, 1.0e7) || !positive22(clearance_l_h, 1.0e9) {
        return None;
    }
    ok22(mrt_h * clearance_l_h)
}

/// Cockcroft-Gault creatinine clearance estimate, mL/min:
/// `((140 - age) * weight_kg) / (72 * Scr_mg_dL)`, times
/// 0.85 for female patients. A population estimate, not a
/// measurement.
pub fn cockcroft_gault22(
    age_years: f64,
    weight_kg: f64,
    scr_mg_dl: f64,
    female: bool,
) -> Option<f64> {
    if !finite_in22(age_years, 1.0, 139.0)
        || !positive22(weight_kg, 1_000.0)
        || !positive22(scr_mg_dl, 100.0)
    {
        return None;
    }
    let base = (140.0 - age_years) * weight_kg / (72.0 * scr_mg_dl);
    ok22(if female { base * 0.85 } else { base })
}

/// Body-surface area by the Mosteller formula, m^2:
/// `sqrt(height_cm * weight_kg / 3600)`.
pub fn bsa_mosteller22(height_cm: f64, weight_kg: f64) -> Option<f64> {
    if !positive22(height_cm, 300.0) || !positive22(weight_kg, 1_000.0) {
        return None;
    }
    ok22((height_cm * weight_kg / 3600.0).sqrt())
}

/// Devine ideal body weight, kg: 50 kg (male) or 45.5 kg
/// (female) at 5 ft (152.4 cm), plus 2.3 kg per inch above
/// (or minus per inch below).
pub fn ideal_body_weight_devine22(height_cm: f64, female: bool) -> Option<f64> {
    if !finite_in22(height_cm, 50.0, 300.0) {
        return None;
    }
    let base = if female { 45.5 } else { 50.0 };
    let inches_over = (height_cm - 152.4) / 2.54;
    let weight = base + 2.3 * inches_over;
    if positive22(weight, 1_000.0) {
        Some(weight)
    } else {
        None
    }
}

/// Adjusted body weight: `IBW + factor * (actual - IBW)`,
/// with the conventional factor around 0.4.
pub fn adjusted_body_weight22(ideal_kg: f64, actual_kg: f64, factor: f64) -> Option<f64> {
    if !positive22(ideal_kg, 1_000.0) || !positive22(actual_kg, 1_000.0) || !fraction22(factor) {
        return None;
    }
    ok22(ideal_kg + factor * (actual_kg - ideal_kg))
}

/// A regular dose schedule as Unix seconds: `count` doses
/// starting at `start_unix`, every `interval_secs`. Checked
/// arithmetic throughout; instants beyond
/// [`MAX_UNIX_MAGNITUDE22`] (including `i64::MIN`) refuse.
pub fn dose_schedule22(start_unix: i64, interval_secs: i64, count: usize) -> Option<Vec<i64>> {
    if start_unix.unsigned_abs() > MAX_UNIX_MAGNITUDE22 as u64
        || interval_secs <= 0
        || interval_secs > MAX_UNIX_MAGNITUDE22
        || count == 0
        || count > MAX_DOSES22
    {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let offset = interval_secs.checked_mul(i as i64)?;
        let at = start_unix.checked_add(offset)?;
        if at.unsigned_abs() > MAX_UNIX_MAGNITUDE22 as u64 {
            return None;
        }
        out.push(at);
    }
    Some(out)
}

/// Concentration remaining when a dose is taken `delay_h`
/// late, relative to the usual trough: the trough decays by
/// `exp(-ke * delay)` over the delay.
pub fn delayed_trough22(trough: f64, ke_per_h: f64, delay_h: f64) -> Option<f64> {
    if !nonnegative22(trough, 1.0e12)
        || !positive22(ke_per_h, 1.0e7)
        || !nonnegative22(delay_h, 1.0e7)
    {
        return None;
    }
    ok22(trough * (-ke_per_h * delay_h).exp())
}

// ---------------------------------------------------------------------
// Thermal-process timing: Newton heating/cooling, lumped
// capacitance, microbial lethality (D/z, F0, pasteurisation
// units), Arrhenius/Q10 scaling, mean kinetic temperature,
// and conduction/radiation heat rates. Temperatures are
// Celsius unless the name says kelvin.
// ---------------------------------------------------------------------

fn temp_c22(value: f64) -> bool {
    finite_in22(value, -273.15, 5_000.0)
}

/// Newton heating/cooling temperature after `t_min`:
/// `T_env + (T0 - T_env) exp(-k t)`.
pub fn newton_temp22(t0_c: f64, t_env_c: f64, k_per_min: f64, t_min: f64) -> Option<f64> {
    if !temp_c22(t0_c)
        || !temp_c22(t_env_c)
        || !positive22(k_per_min, 1.0e7)
        || !nonnegative22(t_min, 1.0e9)
    {
        return None;
    }
    ok22(t_env_c + (t0_c - t_env_c) * (-k_per_min * t_min).exp())
}

/// Time for Newton cooling/heating to reach `target_c`.
/// The target must lie strictly between the start and the
/// environment (the environment itself is an asymptote,
/// reached only in infinite time); a target equal to the
/// start takes zero time.
pub fn newton_time_to_temp22(
    t0_c: f64,
    t_env_c: f64,
    target_c: f64,
    k_per_min: f64,
) -> Option<f64> {
    if !temp_c22(t0_c) || !temp_c22(t_env_c) || !temp_c22(target_c) || !positive22(k_per_min, 1.0e7)
    {
        return None;
    }
    if target_c == t0_c {
        return Some(0.0);
    }
    let start_gap = t0_c - t_env_c;
    let target_gap = target_c - t_env_c;
    // Same side of the environment, and strictly closer to it.
    if start_gap == 0.0
        || target_gap == 0.0
        || start_gap.signum() != target_gap.signum()
        || target_gap.abs() >= start_gap.abs()
    {
        return None;
    }
    ok22((start_gap / target_gap).ln() / k_per_min)
}

/// Newton coefficient fitted from one later reading:
/// `k = -ln((T1 - T_env) / (T0 - T_env)) / t1`. The reading
/// must be on the same side of the environment and closer
/// to it than the start.
pub fn newton_k_from_reading22(t0_c: f64, t_env_c: f64, t1_min: f64, temp1_c: f64) -> Option<f64> {
    if !temp_c22(t0_c) || !temp_c22(t_env_c) || !temp_c22(temp1_c) || !positive22(t1_min, 1.0e9) {
        return None;
    }
    let start_gap = t0_c - t_env_c;
    let later_gap = temp1_c - t_env_c;
    if start_gap == 0.0
        || later_gap == 0.0
        || start_gap.signum() != later_gap.signum()
        || later_gap.abs() >= start_gap.abs()
    {
        return None;
    }
    ok22(-(later_gap / start_gap).ln() / t1_min)
}

/// Half-cooling time (gap to the environment halves):
/// `ln 2 / k`.
pub fn half_cooling_time22(k_per_min: f64) -> Option<f64> {
    if !positive22(k_per_min, 1.0e7) {
        return None;
    }
    ok22(std::f64::consts::LN_2 / k_per_min)
}

/// Lumped-capacitance time constant, seconds:
/// `tau = m c_p / (h A)`. The Newton coefficient is `1/tau`.
pub fn lumped_tau_secs22(mass_kg: f64, cp_j_kg_k: f64, h_w_m2_k: f64, area_m2: f64) -> Option<f64> {
    if !positive22(mass_kg, 1.0e9)
        || !positive22(cp_j_kg_k, 1.0e7)
        || !positive22(h_w_m2_k, 1.0e7)
        || !positive22(area_m2, 1.0e9)
    {
        return None;
    }
    ok22(mass_kg * cp_j_kg_k / (h_w_m2_k * area_m2))
}

/// Biot number `Bi = h L_c / k_solid`; lumped capacitance is
/// the usual approximation when `Bi < 0.1`.
pub fn biot_number22(h_w_m2_k: f64, char_length_m: f64, k_solid_w_m_k: f64) -> Option<f64> {
    if !positive22(h_w_m2_k, 1.0e7)
        || !positive22(char_length_m, 1.0e6)
        || !positive22(k_solid_w_m_k, 1.0e7)
    {
        return None;
    }
    ok22(h_w_m2_k * char_length_m / k_solid_w_m_k)
}

/// Whether lumped-capacitance analysis is conventionally
/// acceptable for this Biot number (`Bi < 0.1`).
pub fn lumped_valid22(biot: f64) -> Option<bool> {
    if !nonnegative22(biot, 1.0e9) {
        return None;
    }
    Some(biot < 0.1)
}

/// Thermal diffusivity `alpha = k / (rho c_p)`, m^2/s.
pub fn thermal_diffusivity22(k_w_m_k: f64, density_kg_m3: f64, cp_j_kg_k: f64) -> Option<f64> {
    if !positive22(k_w_m_k, 1.0e7)
        || !positive22(density_kg_m3, 1.0e7)
        || !positive22(cp_j_kg_k, 1.0e7)
    {
        return None;
    }
    ok22(k_w_m_k / (density_kg_m3 * cp_j_kg_k))
}

/// Fourier number `Fo = alpha t / L^2` (dimensionless time
/// for conduction across length `L`).
pub fn fourier_number22(alpha_m2_s: f64, t_secs: f64, length_m: f64) -> Option<f64> {
    if !positive22(alpha_m2_s, 1.0)
        || !nonnegative22(t_secs, 1.0e12)
        || !positive22(length_m, 1.0e6)
    {
        return None;
    }
    ok22(alpha_m2_s * t_secs / (length_m * length_m))
}

/// Time for conduction to reach a given Fourier number:
/// `t = Fo L^2 / alpha`.
pub fn conduction_time_secs22(alpha_m2_s: f64, length_m: f64, fourier: f64) -> Option<f64> {
    if !positive22(alpha_m2_s, 1.0) || !positive22(length_m, 1.0e6) || !positive22(fourier, 1.0e9) {
        return None;
    }
    ok22(fourier * length_m * length_m / alpha_m2_s)
}

/// Thermal penetration (diffusion) length `sqrt(alpha t)`,
/// the order-of-magnitude depth a temperature step reaches
/// in time `t`.
pub fn penetration_depth_m22(alpha_m2_s: f64, t_secs: f64) -> Option<f64> {
    if !positive22(alpha_m2_s, 1.0) || !nonnegative22(t_secs, 1.0e12) {
        return None;
    }
    ok22((alpha_m2_s * t_secs).sqrt())
}

/// Centre temperature ratio for an infinite-Biot slab
/// (surface pinned at the environment), first-term Heisler
/// approximation: `(4/pi) exp(-(pi/2)^2 Fo)`. Valid for
/// `Fo > ~0.2`; smaller `Fo` refuses rather than extrapolating.
pub fn slab_centre_ratio22(fourier: f64) -> Option<f64> {
    if !finite_in22(fourier, 0.2, 1.0e6) {
        return None;
    }
    let zeta = std::f64::consts::FRAC_PI_2;
    ok22(4.0 / std::f64::consts::PI * (-zeta * zeta * fourier).exp())
}

/// Instantaneous Newton cooling/heating rate, C/min:
/// `-k (T(t) - T_env)`.
pub fn newton_rate22(t0_c: f64, t_env_c: f64, k_per_min: f64, t_min: f64) -> Option<f64> {
    let temp = newton_temp22(t0_c, t_env_c, k_per_min, t_min)?;
    ok22(-k_per_min * (temp - t_env_c))
}

/// Time at a temperature for a given log10 reduction, given
/// the decimal reduction time `D` (minutes per log).
pub fn d_value_time22(d_minutes: f64, log_reduction: f64) -> Option<f64> {
    if !positive22(d_minutes, 1.0e9) || !nonnegative22(log_reduction, 1.0e6) {
        return None;
    }
    ok22(d_minutes * log_reduction)
}

/// Log10 reduction achieved in `minutes` at decimal
/// reduction time `D`.
pub fn log_reduction22(minutes: f64, d_minutes: f64) -> Option<f64> {
    if !nonnegative22(minutes, 1.0e12) || !positive22(d_minutes, 1.0e9) {
        return None;
    }
    ok22(minutes / d_minutes)
}

/// Expected survivors after a log reduction:
/// `N = N0 * 10^(-LR)`. Fractional values are expectations,
/// the usual sterility-assurance reading.
pub fn survivors22(initial_count: f64, log_reduction: f64) -> Option<f64> {
    if !nonnegative22(initial_count, 1.0e18) || !nonnegative22(log_reduction, 1.0e6) {
        return None;
    }
    // Log domain when 10^-LR underflows before the
    // compensating multiply (proof round 12).
    let factor = 10f64.powf(-log_reduction);
    if factor > 0.0 {
        return ok22(initial_count * factor);
    }
    if initial_count == 0.0 {
        return Some(0.0);
    }
    ok22((initial_count.ln() - log_reduction * std::f64::consts::LN_10).exp())
}

/// `D`-value at a new temperature from the reference `D`
/// and `z`-value: `D(T) = D_ref * 10^((T_ref - T) / z)`.
pub fn d_at_temp22(d_ref_min: f64, t_ref_c: f64, t_c: f64, z_c: f64) -> Option<f64> {
    if !positive22(d_ref_min, 1.0e9)
        || !temp_c22(t_ref_c)
        || !temp_c22(t_c)
        || !positive22(z_c, 1_000.0)
    {
        return None;
    }
    let exponent = (t_ref_c - t_c) / z_c;
    let factor = 10f64.powf(exponent);
    if factor > 0.0 && factor.is_finite() {
        return ok22(d_ref_min * factor);
    }
    ok22((d_ref_min.ln() + exponent * std::f64::consts::LN_10).exp())
}

/// Lethality rate relative to a reference temperature:
/// `10^((T - T_ref) / z)`. One minute at rate 1 is one
/// equivalent minute at the reference.
pub fn lethality_rate22(temp_c: f64, ref_c: f64, z_c: f64) -> Option<f64> {
    if !temp_c22(temp_c) || !temp_c22(ref_c) || !positive22(z_c, 1_000.0) {
        return None;
    }
    ok22(10f64.powf((temp_c - ref_c) / z_c))
}

/// Equivalent minutes at the reference temperature for
/// `minutes` spent at `temp_c`.
pub fn equivalent_time_at_ref22(minutes: f64, temp_c: f64, ref_c: f64, z_c: f64) -> Option<f64> {
    if !nonnegative22(minutes, 1.0e12) {
        return None;
    }
    ok22(minutes * lethality_rate22(temp_c, ref_c, z_c)?)
}

/// Lethality integral over a temperature profile given as
/// `(minutes, temp_c)` samples with strictly increasing
/// times, trapezoid-integrated in lethality-rate space.
/// Equivalent minutes at `ref_c` with `z`-value `z_c`.
pub fn lethality_integral22(profile: &[(f64, f64)], ref_c: f64, z_c: f64) -> Option<f64> {
    if profile.len() < 2 || profile.len() > MAX_ITEMS22 {
        return None;
    }
    let mut total = 0.0;
    for pair in profile.windows(2) {
        let (t0, temp0) = pair[0];
        let (t1, temp1) = pair[1];
        if !nonnegative22(t0, 1.0e12) || !nonnegative22(t1, 1.0e12) || t1 <= t0 {
            return None;
        }
        let r0 = lethality_rate22(temp0, ref_c, z_c)?;
        let r1 = lethality_rate22(temp1, ref_c, z_c)?;
        total += (t1 - t0) * 0.5 * (r0 + r1);
        if !total.is_finite() {
            return None;
        }
    }
    ok22(total)
}

/// `F0` sterilisation lethality of a profile: equivalent
/// minutes at 121.1 C with `z = 10` C.
pub fn f0_integral22(profile: &[(f64, f64)]) -> Option<f64> {
    lethality_integral22(profile, F0_REFERENCE_C22, F0_Z_C22)
}

/// Pasteurisation units of a profile: equivalent minutes
/// at 60 C with `z = 6.94` C.
pub fn pasteurization_units22(profile: &[(f64, f64)]) -> Option<f64> {
    lethality_integral22(profile, PU_REFERENCE_C22, PU_Z_C22)
}

/// Degree-minutes above a threshold over a `(minutes,
/// temp_c)` profile, trapezoid-integrated on the clipped
/// excess (endpoint clipping; a documented approximation
/// when a segment crosses the threshold mid-way).
pub fn degree_minutes_above22(profile: &[(f64, f64)], threshold_c: f64) -> Option<f64> {
    if profile.len() < 2 || profile.len() > MAX_ITEMS22 || !temp_c22(threshold_c) {
        return None;
    }
    let mut total = 0.0;
    for pair in profile.windows(2) {
        let (t0, temp0) = pair[0];
        let (t1, temp1) = pair[1];
        if !nonnegative22(t0, 1.0e12)
            || !nonnegative22(t1, 1.0e12)
            || t1 <= t0
            || !temp_c22(temp0)
            || !temp_c22(temp1)
        {
            return None;
        }
        let e0 = (temp0 - threshold_c).max(0.0);
        let e1 = (temp1 - threshold_c).max(0.0);
        total += (t1 - t0) * 0.5 * (e0 + e1);
        if !total.is_finite() {
            return None;
        }
    }
    ok22(total)
}

/// Arrhenius rate constant `k = A exp(-Ea / (R T))`.
pub fn arrhenius_k22(pre_exponential: f64, ea_j_mol: f64, temp_k: f64) -> Option<f64> {
    if !positive22(pre_exponential, 1.0e300)
        || !nonnegative22(ea_j_mol, 1.0e7)
        || !finite_in22(temp_k, f64::MIN_POSITIVE, 100_000.0)
    {
        return None;
    }
    // Log domain: exp(-Ea/RT) underflows against a huge
    // pre-exponential although the rate is representable.
    ok22((pre_exponential.ln() - ea_j_mol / (GAS_CONSTANT22 * temp_k)).exp())
}

/// Ratio of Arrhenius rates at two temperatures:
/// `k2/k1 = exp(-Ea/R (1/T2 - 1/T1))`.
pub fn arrhenius_rate_ratio22(ea_j_mol: f64, t1_k: f64, t2_k: f64) -> Option<f64> {
    if !nonnegative22(ea_j_mol, 1.0e7)
        || !finite_in22(t1_k, f64::MIN_POSITIVE, 100_000.0)
        || !finite_in22(t2_k, f64::MIN_POSITIVE, 100_000.0)
    {
        return None;
    }
    ok22((-ea_j_mol / GAS_CONSTANT22 * (1.0 / t2_k - 1.0 / t1_k)).exp())
}

/// Activation energy fitted from rates at two temperatures:
/// `Ea = R ln(k2/k1) / (1/T1 - 1/T2)`.
pub fn activation_energy_from_rates22(k1: f64, t1_k: f64, k2: f64, t2_k: f64) -> Option<f64> {
    if !positive22(k1, 1.0e300)
        || !positive22(k2, 1.0e300)
        || !finite_in22(t1_k, f64::MIN_POSITIVE, 100_000.0)
        || !finite_in22(t2_k, f64::MIN_POSITIVE, 100_000.0)
        || t1_k == t2_k
    {
        return None;
    }
    ok22(GAS_CONSTANT22 * (k2 / k1).ln() / (1.0 / t1_k - 1.0 / t2_k))
}

/// `Q10` (rate multiplier per 10 C) fitted from rates at two
/// Celsius temperatures: `(k2/k1)^(10 / (T2 - T1))`.
pub fn q10_from_rates22(k1: f64, t1_c: f64, k2: f64, t2_c: f64) -> Option<f64> {
    if !positive22(k1, 1.0e300)
        || !positive22(k2, 1.0e300)
        || !temp_c22(t1_c)
        || !temp_c22(t2_c)
        || t1_c == t2_c
    {
        return None;
    }
    ok22((k2 / k1).powf(10.0 / (t2_c - t1_c)))
}

/// Shelf life at a new temperature under a `Q10` model:
/// `life(T) = life_ref / Q10^((T - T_ref) / 10)`.
pub fn shelf_life_at_temp_q10_22(
    life_ref_days: f64,
    t_ref_c: f64,
    t_c: f64,
    q10: f64,
) -> Option<f64> {
    if !positive22(life_ref_days, 1.0e9)
        || !temp_c22(t_ref_c)
        || !temp_c22(t_c)
        || !positive22(q10, 1_000.0)
    {
        return None;
    }
    // Log domain when the q10 power under/overflows
    // before the division (proof round 12).
    let exponent = (t_c - t_ref_c) / 10.0;
    let denominator = q10.powf(exponent);
    if denominator > 0.0 && denominator.is_finite() {
        return ok22(life_ref_days / denominator);
    }
    ok22((life_ref_days.ln() - exponent * q10.ln()).exp())
}

/// Accelerated-ageing factor: how many use-temperature days
/// one accelerated-temperature day represents under `Q10`.
pub fn accelerated_aging_factor22(q10: f64, t_acc_c: f64, t_use_c: f64) -> Option<f64> {
    if !positive22(q10, 1_000.0) || !temp_c22(t_acc_c) || !temp_c22(t_use_c) {
        return None;
    }
    ok22(q10.powf((t_acc_c - t_use_c) / 10.0))
}

/// Mean kinetic temperature of a set of Celsius readings,
/// returned in Celsius:
/// `MKT = -(Ea/R) / ln(mean(exp(-Ea/(R T_i))))` in kelvin.
/// Equal readings return that temperature; a hot spike
/// pulls the MKT above the arithmetic mean.
pub fn mean_kinetic_temp_c22(temps_c: &[f64], ea_j_mol: f64) -> Option<f64> {
    if temps_c.is_empty() || temps_c.len() > MAX_ITEMS22 || !positive22(ea_j_mol, 1.0e7) {
        return None;
    }
    // Log-sum-exp: exp(-Ea/(R T)) underflows to 0 for
    // large Ea even for a single ordinary reading, and the
    // old code then refused a temperature it was handed
    // verbatim (proof round 7).
    let exponent = |temp_c: f64| -ea_j_mol / (GAS_CONSTANT22 * (temp_c + 273.15));
    let mut max_e = f64::NEG_INFINITY;
    let mut min_e = f64::INFINITY;
    for &temp_c in temps_c {
        if !finite_in22(temp_c, -272.0, 1_000.0) {
            return None;
        }
        max_e = max_e.max(exponent(temp_c));
        min_e = min_e.min(exponent(temp_c));
    }
    // Tiny Ea: every exponent is ~0, exp(e - max_e) rounds
    // to exactly 1 and the LSE form collapses to the
    // hottest reading instead of the harmonic-mean limit.
    // The expm1/ln_1p form is accurate in that regime.
    let ln_mean = if min_e > -0.5 {
        (temps_c
            .iter()
            .map(|&temp_c| exponent(temp_c).exp_m1())
            .sum::<f64>()
            / temps_c.len() as f64)
            .ln_1p()
    } else {
        let scaled_mean = temps_c
            .iter()
            .map(|&temp_c| (exponent(temp_c) - max_e).exp())
            .sum::<f64>()
            / temps_c.len() as f64;
        max_e + scaled_mean.ln()
    };
    ok22(-ea_j_mol / GAS_CONSTANT22 / ln_mean - 273.15)
}

/// Sensible-heat energy `Q = m c_p delta_T`, joules.
pub fn sensible_heat_j22(mass_kg: f64, cp_j_kg_k: f64, delta_t_k: f64) -> Option<f64> {
    if !positive22(mass_kg, 1.0e9)
        || !positive22(cp_j_kg_k, 1.0e7)
        || !finite_in22(delta_t_k, -10_000.0, 10_000.0)
    {
        return None;
    }
    ok22(mass_kg * cp_j_kg_k * delta_t_k)
}

/// Heating time at constant power with an efficiency:
/// `t = Q / (eta P)`, seconds. `energy_j` must be positive.
pub fn heating_time_secs22(energy_j: f64, power_w: f64, efficiency: f64) -> Option<f64> {
    if !positive22(energy_j, 1.0e18)
        || !positive22(power_w, 1.0e12)
        || !finite_in22(efficiency, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    ok22(energy_j / (efficiency * power_w))
}

/// Fourier conduction heat flux `q = k (T_hot - T_cold) / L`,
/// W/m^2 (positive hot to cold).
pub fn conduction_flux_w_m2_22(
    k_w_m_k: f64,
    t_hot_c: f64,
    t_cold_c: f64,
    thickness_m: f64,
) -> Option<f64> {
    if !positive22(k_w_m_k, 1.0e7)
        || !temp_c22(t_hot_c)
        || !temp_c22(t_cold_c)
        || !positive22(thickness_m, 1.0e6)
    {
        return None;
    }
    ok22(k_w_m_k * (t_hot_c - t_cold_c) / thickness_m)
}

/// Thermal resistance per unit area of a layer, m^2 K/W:
/// `R'' = L / k`.
pub fn layer_resistance22(thickness_m: f64, k_w_m_k: f64) -> Option<f64> {
    if !positive22(thickness_m, 1.0e6) || !positive22(k_w_m_k, 1.0e7) {
        return None;
    }
    ok22(thickness_m / k_w_m_k)
}

/// Overall heat-transfer coefficient `U = 1 / sum(R'')` for
/// layers in series, W/(m^2 K).
pub fn u_value22(resistances_m2_k_w: &[f64]) -> Option<f64> {
    if resistances_m2_k_w.is_empty() || resistances_m2_k_w.len() > MAX_ITEMS22 {
        return None;
    }
    let mut total = 0.0;
    for &r in resistances_m2_k_w {
        if !positive22(r, 1.0e9) {
            return None;
        }
        total += r;
        if !total.is_finite() {
            return None;
        }
    }
    ok22(1.0 / total)
}

/// Net radiative heat rate from a surface to surroundings,
/// watts: `eps sigma A (T_s^4 - T_env^4)` (kelvin inside).
pub fn radiative_power_w22(
    emissivity: f64,
    area_m2: f64,
    surface_c: f64,
    env_c: f64,
) -> Option<f64> {
    if !fraction22(emissivity)
        || !positive22(area_m2, 1.0e9)
        || !temp_c22(surface_c)
        || !temp_c22(env_c)
    {
        return None;
    }
    let ts = surface_c + 273.15;
    let te = env_c + 273.15;
    ok22(emissivity * STEFAN_BOLTZMANN22 * area_m2 * (ts.powi(4) - te.powi(4)))
}

// ---------------------------------------------------------------------
// Battery charge/discharge timing. Capacities are amp-hours,
// currents amps, times hours unless the name says otherwise.
// State of charge (SOC) is a fraction in [0, 1].
// ---------------------------------------------------------------------

/// Current at a given C-rate: `I = C_rate * capacity_Ah`.
/// 1C discharges the nominal capacity in one hour.
pub fn c_rate_current22(capacity_ah: f64, c_rate: f64) -> Option<f64> {
    if !positive22(capacity_ah, 1.0e9) || !positive22(c_rate, 1.0e6) {
        return None;
    }
    ok22(capacity_ah * c_rate)
}

/// C-rate of a current for a given capacity.
pub fn c_rate_of_current22(capacity_ah: f64, current_a: f64) -> Option<f64> {
    if !positive22(capacity_ah, 1.0e9) || !positive22(current_a, 1.0e9) {
        return None;
    }
    ok22(current_a / capacity_ah)
}

/// Ideal discharge time at constant current: `Ah / A` hours.
pub fn discharge_time_hours22(capacity_ah: f64, current_a: f64) -> Option<f64> {
    if !positive22(capacity_ah, 1.0e9) || !positive22(current_a, 1.0e9) {
        return None;
    }
    ok22(capacity_ah / current_a)
}

/// Peukert effective capacity at `current_a` for a battery
/// rated `rated_ah` over `rated_hours` with Peukert exponent
/// `k >= 1`: `C_eff = C_rated (I_rated / I)^(k-1)`.
/// `k = 1` is the ideal battery.
pub fn peukert_capacity_ah22(
    rated_ah: f64,
    rated_hours: f64,
    current_a: f64,
    peukert_k: f64,
) -> Option<f64> {
    if !positive22(rated_ah, 1.0e9)
        || !positive22(rated_hours, 1.0e7)
        || !positive22(current_a, 1.0e9)
        || !finite_in22(peukert_k, 1.0, 3.0)
    {
        return None;
    }
    let rated_current = rated_ah / rated_hours;
    ok22(rated_ah * (rated_current / current_a).powf(peukert_k - 1.0))
}

/// Peukert runtime at constant current, hours.
pub fn peukert_runtime_hours22(
    rated_ah: f64,
    rated_hours: f64,
    current_a: f64,
    peukert_k: f64,
) -> Option<f64> {
    let effective = peukert_capacity_ah22(rated_ah, rated_hours, current_a, peukert_k)?;
    ok22(effective / current_a)
}

/// Peukert exponent fitted from two constant-current
/// discharge tests: `k = ln(t2/t1) / ln(I1/I2)`, from
/// `I^k t = const`. Currents and times must differ, and the
/// fitted exponent must land in `[1, 3]`.
pub fn peukert_exponent_from_tests22(i1_a: f64, t1_h: f64, i2_a: f64, t2_h: f64) -> Option<f64> {
    if !positive22(i1_a, 1.0e9)
        || !positive22(t1_h, 1.0e9)
        || !positive22(i2_a, 1.0e9)
        || !positive22(t2_h, 1.0e9)
        || i1_a == i2_a
        || t1_h == t2_h
    {
        return None;
    }
    let k = log_ratio22(t2_h, t1_h) / log_ratio22(i1_a, i2_a);
    if finite_in22(k, 1.0, 3.0) {
        Some(k)
    } else {
        None
    }
}

/// Nominal energy `Wh = Ah * V_nominal`.
pub fn energy_wh22(capacity_ah: f64, nominal_v: f64) -> Option<f64> {
    if !positive22(capacity_ah, 1.0e9) || !positive22(nominal_v, 1.0e6) {
        return None;
    }
    ok22(capacity_ah * nominal_v)
}

/// Runtime powering a constant load through a converter of
/// the given efficiency: `t = eta * Wh / P` hours.
pub fn runtime_from_power22(energy_wh: f64, load_w: f64, efficiency: f64) -> Option<f64> {
    if !positive22(energy_wh, 1.0e15)
        || !positive22(load_w, 1.0e12)
        || !finite_in22(efficiency, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    ok22(efficiency * energy_wh / load_w)
}

/// Constant-current charge time between two states of
/// charge: `t = capacity (soc_to - soc_from) / (eta I)`.
pub fn charge_time_cc22(
    capacity_ah: f64,
    soc_from: f64,
    soc_to: f64,
    current_a: f64,
    efficiency: f64,
) -> Option<f64> {
    if !positive22(capacity_ah, 1.0e9)
        || !fraction22(soc_from)
        || !fraction22(soc_to)
        || soc_to <= soc_from
        || !positive22(current_a, 1.0e9)
        || !finite_in22(efficiency, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    ok22(capacity_ah * (soc_to - soc_from) / (efficiency * current_a))
}

/// Current during the constant-voltage taper, modelled as
/// exponential decay from `i0_a` with time constant `tau_h`.
pub fn cv_taper_current22(i0_a: f64, tau_h: f64, t_h: f64) -> Option<f64> {
    if !positive22(i0_a, 1.0e9) || !positive22(tau_h, 1.0e7) || !nonnegative22(t_h, 1.0e9) {
        return None;
    }
    ok22(i0_a * (-t_h / tau_h).exp())
}

/// Charge delivered by a CV taper up to `t_h`, amp-hours:
/// `I0 tau (1 - exp(-t/tau))`.
pub fn cv_charge_added_ah22(i0_a: f64, tau_h: f64, t_h: f64) -> Option<f64> {
    if !positive22(i0_a, 1.0e9) || !positive22(tau_h, 1.0e7) || !nonnegative22(t_h, 1.0e9) {
        return None;
    }
    ok22(i0_a * tau_h * (-(-t_h / tau_h).exp_m1()))
}

/// Time for a CV taper current to fall to `i_target_a`
/// (the usual charge-termination criterion):
/// `tau ln(I0 / I_target)`.
pub fn cv_time_to_current22(i0_a: f64, i_target_a: f64, tau_h: f64) -> Option<f64> {
    if !positive22(i0_a, 1.0e9)
        || !positive22(i_target_a, 1.0e9)
        || !positive22(tau_h, 1.0e7)
        || i_target_a > i0_a
    {
        return None;
    }
    ok22(tau_h * (i0_a / i_target_a).ln())
}

/// Total CC-CV charge time: constant current from
/// `soc_from` to `soc_switch`, then an exponential CV taper
/// starting at the CC current, ending when the taper reaches
/// `cutoff_a`. Hours.
pub fn cc_cv_total_time22(
    capacity_ah: f64,
    soc_from: f64,
    soc_switch: f64,
    cc_current_a: f64,
    efficiency: f64,
    cv_tau_h: f64,
    cutoff_a: f64,
) -> Option<f64> {
    let cc = charge_time_cc22(capacity_ah, soc_from, soc_switch, cc_current_a, efficiency)?;
    let cv = cv_time_to_current22(cc_current_a, cutoff_a, cv_tau_h)?;
    ok22(cc + cv)
}

/// SOC under exponential approach to full (a simple taper
/// model in SOC space): `1 - (1 - soc0) exp(-t/tau)`.
pub fn soc_exponential_charge22(soc0: f64, tau_h: f64, t_h: f64) -> Option<f64> {
    if !fraction22(soc0) || !positive22(tau_h, 1.0e7) || !nonnegative22(t_h, 1.0e9) {
        return None;
    }
    // soc0 + (1-soc0)(1 - exp(-t/tau)) via expm1: the
    // direct form reads exactly soc0 at tiny t/tau.
    ok22(soc0 + (1.0 - soc0) * (-(-t_h / tau_h).exp_m1()))
}

/// Time to reach `soc_target` under exponential charging:
/// `tau ln((1 - soc0) / (1 - soc_target))`. A target of
/// exactly 1 is an asymptote (`None`).
pub fn time_to_soc_exponential22(soc0: f64, soc_target: f64, tau_h: f64) -> Option<f64> {
    if !fraction22(soc0)
        || !finite_in22(soc_target, 0.0, 1.0 - f64::EPSILON)
        || soc_target < soc0
        || !positive22(tau_h, 1.0e7)
    {
        return None;
    }
    // ln((1-soc0)/(1-target)) in ln1p form when close.
    let a = 1.0 - soc0;
    let b = 1.0 - soc_target;
    let log_ratio = if a <= 2.0 * b {
        ((soc_target - soc0) / b).ln_1p()
    } else {
        a.ln() - b.ln()
    };
    ok22(tau_h * log_ratio)
}

/// SOC after constant-current discharge. Refuses (rather
/// than clamping) if the discharge would take SOC below 0,
/// so callers notice an impossible schedule.
pub fn soc_after_discharge22(
    soc0: f64,
    current_a: f64,
    hours: f64,
    capacity_ah: f64,
) -> Option<f64> {
    if !fraction22(soc0)
        || !nonnegative22(current_a, 1.0e9)
        || !nonnegative22(hours, 1.0e9)
        || !positive22(capacity_ah, 1.0e9)
    {
        return None;
    }
    let soc = soc0 - current_a * hours / capacity_ah;
    if fraction22(soc) {
        Some(soc)
    } else {
        None
    }
}

/// Coulomb counting over a current profile of
/// `(dt_secs, current_a)` samples, current positive when
/// charging. The result is clamped to `[0, 1]` (a real
/// gauge saturates), unlike [`soc_after_discharge22`].
pub fn coulomb_count_soc22(soc0: f64, capacity_ah: f64, profile: &[(f64, f64)]) -> Option<f64> {
    if !fraction22(soc0)
        || !positive22(capacity_ah, 1.0e9)
        || profile.is_empty()
        || profile.len() > MAX_ITEMS22
    {
        return None;
    }
    // Saturate after each sample, as a real gauge does:
    // summing net amp-hours first let an overcharge then
    // discharge read as full instead of empty (proof 18).
    let mut soc = soc0;
    for &(dt_secs, current_a) in profile {
        if !nonnegative22(dt_secs, 1.0e9) || !finite_in22(current_a, -1.0e9, 1.0e9) {
            return None;
        }
        soc = (soc + current_a * dt_secs / 3600.0 / capacity_ah).clamp(0.0, 1.0);
        if !soc.is_finite() {
            return None;
        }
    }
    ok22(soc)
}

/// SOC after self-discharge at a fractional rate per month:
/// `soc0 (1 - r)^months`.
pub fn self_discharge_soc22(soc0: f64, rate_per_month: f64, months: f64) -> Option<f64> {
    if !fraction22(soc0)
        || !finite_in22(rate_per_month, 0.0, 1.0 - f64::EPSILON)
        || !nonnegative22(months, 1.0e6)
    {
        return None;
    }
    // exp(months * ln1p(-r)): 1 - r rounds to 1 at tiny
    // rates and the discharge vanished (proof round 12).
    ok22(soc0 * (months * (-rate_per_month).ln_1p()).exp())
}

/// Months for self-discharge alone to halve the stored
/// charge at the given monthly fractional rate.
pub fn self_discharge_half_life_months22(rate_per_month: f64) -> Option<f64> {
    if !finite_in22(rate_per_month, f64::MIN_POSITIVE, 1.0 - f64::EPSILON) {
        return None;
    }
    ok22(0.5f64.ln() / (-rate_per_month).ln_1p())
}

/// Terminal voltage under load: `V = OCV - I R` (discharge
/// current positive). May legitimately go negative for an
/// absurd load, which is returned rather than hidden.
pub fn terminal_voltage22(ocv_v: f64, current_a: f64, resistance_ohm: f64) -> Option<f64> {
    if !finite_in22(ocv_v, -1.0e6, 1.0e6)
        || !finite_in22(current_a, -1.0e9, 1.0e9)
        || !nonnegative22(resistance_ohm, 1.0e9)
    {
        return None;
    }
    ok22(ocv_v - current_a * resistance_ohm)
}

/// Internal-resistance heating power `I^2 R`, watts.
pub fn internal_heating_w22(current_a: f64, resistance_ohm: f64) -> Option<f64> {
    if !finite_in22(current_a, -1.0e9, 1.0e9) || !nonnegative22(resistance_ohm, 1.0e9) {
        return None;
    }
    ok22(current_a * current_a * resistance_ohm)
}

/// Round-trip (charge-to-discharge) energy efficiency.
pub fn round_trip_efficiency22(energy_out_wh: f64, energy_in_wh: f64) -> Option<f64> {
    if !nonnegative22(energy_out_wh, 1.0e15) || !positive22(energy_in_wh, 1.0e15) {
        return None;
    }
    let eff = energy_out_wh / energy_in_wh;
    if finite_in22(eff, 0.0, 1.0) {
        Some(eff)
    } else {
        None
    }
}

/// Capacity after `cycles` at a fractional fade per cycle:
/// `C0 (1 - fade)^cycles`.
pub fn capacity_after_cycles22(initial_ah: f64, fade_per_cycle: f64, cycles: u32) -> Option<f64> {
    if !positive22(initial_ah, 1.0e9)
        || !finite_in22(fade_per_cycle, 0.0, 1.0 - f64::EPSILON)
        || cycles > 10_000_000
    {
        return None;
    }
    ok22(initial_ah * (f64::from(cycles) * (-fade_per_cycle).ln_1p()).exp())
}

/// Cycles until capacity fades to `target_fraction` of its
/// initial value (0.8 is the usual end-of-life line).
pub fn cycles_to_capacity_fraction22(fade_per_cycle: f64, target_fraction: f64) -> Option<f64> {
    if !finite_in22(fade_per_cycle, f64::MIN_POSITIVE, 1.0 - f64::EPSILON)
        || !finite_in22(target_fraction, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    // ln_1p forms: (1 - 1e-17).ln() is exactly 0.
    let ln_target = if target_fraction > 0.5 {
        (target_fraction - 1.0).ln_1p()
    } else {
        target_fraction.ln()
    };
    ok22(ln_target / (-fade_per_cycle).ln_1p())
}

/// Depth of discharge for a drawn charge.
pub fn depth_of_discharge22(used_ah: f64, capacity_ah: f64) -> Option<f64> {
    if !nonnegative22(used_ah, 1.0e12) || !positive22(capacity_ah, 1.0e9) {
        return None;
    }
    let dod = used_ah / capacity_ah;
    if fraction22(dod) {
        Some(dod)
    } else {
        None
    }
}

/// Equivalent full cycles from total discharge throughput:
/// `throughput_Ah / capacity_Ah` (discharge throughput
/// only; charge throughput would double-count).
pub fn equivalent_full_cycles22(discharge_throughput_ah: f64, capacity_ah: f64) -> Option<f64> {
    if !nonnegative22(discharge_throughput_ah, 1.0e15) || !positive22(capacity_ah, 1.0e9) {
        return None;
    }
    ok22(discharge_throughput_ah / capacity_ah)
}

/// Metrics of a series/parallel cell pack.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatteryPack22 {
    /// Pack voltage (series cells add).
    pub voltage_v: f64,
    /// Pack capacity in amp-hours (parallel strings add).
    pub capacity_ah: f64,
    /// Pack energy, watt-hours.
    pub energy_wh: f64,
    /// Pack current limit from the per-cell limit (parallel
    /// strings add), amps.
    pub max_current_a: f64,
    /// Total cell count.
    pub cells: u64,
}

/// Series/parallel pack metrics from identical cells.
pub fn battery_pack22(
    cell_v: f64,
    cell_ah: f64,
    series: u32,
    parallel: u32,
    cell_max_current_a: f64,
) -> Option<BatteryPack22> {
    if !positive22(cell_v, 1.0e4)
        || !positive22(cell_ah, 1.0e6)
        || series == 0
        || series > 100_000
        || parallel == 0
        || parallel > 100_000
        || !positive22(cell_max_current_a, 1.0e9)
    {
        return None;
    }
    let voltage_v = cell_v * series as f64;
    let capacity_ah = cell_ah * parallel as f64;
    let energy_wh = voltage_v * capacity_ah;
    let max_current_a = cell_max_current_a * parallel as f64;
    if voltage_v.is_finite()
        && capacity_ah.is_finite()
        && energy_wh.is_finite()
        && max_current_a.is_finite()
    {
        Some(BatteryPack22 {
            voltage_v,
            capacity_ah,
            energy_wh,
            max_current_a,
            cells: series as u64 * parallel as u64,
        })
    } else {
        None
    }
}

/// Specific energy, Wh/kg.
pub fn specific_energy_wh_kg22(energy_wh: f64, mass_kg: f64) -> Option<f64> {
    if !positive22(energy_wh, 1.0e15) || !positive22(mass_kg, 1.0e9) {
        return None;
    }
    ok22(energy_wh / mass_kg)
}

/// Energy density, Wh/L.
pub fn energy_density_wh_l22(energy_wh: f64, volume_l: f64) -> Option<f64> {
    if !positive22(energy_wh, 1.0e15) || !positive22(volume_l, 1.0e12) {
        return None;
    }
    ok22(energy_wh / volume_l)
}

/// Specific power, W/kg.
pub fn specific_power_w_kg22(power_w: f64, mass_kg: f64) -> Option<f64> {
    if !positive22(power_w, 1.0e15) || !positive22(mass_kg, 1.0e9) {
        return None;
    }
    ok22(power_w / mass_kg)
}

/// Discharge time implied by a Ragone point: specific
/// energy over specific power, hours.
pub fn ragone_time_hours22(specific_energy_wh_kg: f64, specific_power_w_kg: f64) -> Option<f64> {
    if !positive22(specific_energy_wh_kg, 1.0e9) || !positive22(specific_power_w_kg, 1.0e12) {
        return None;
    }
    ok22(specific_energy_wh_kg / specific_power_w_kg)
}

/// Charge time from a charger power limit and a battery
/// energy window: `t = Wh_window / (eta P)` hours.
pub fn charge_time_from_power22(
    energy_window_wh: f64,
    charger_w: f64,
    efficiency: f64,
) -> Option<f64> {
    if !positive22(energy_window_wh, 1.0e15)
        || !positive22(charger_w, 1.0e12)
        || !finite_in22(efficiency, f64::MIN_POSITIVE, 1.0)
    {
        return None;
    }
    ok22(energy_window_wh / (efficiency * charger_w))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(actual: f64, expected: f64, tol: f64) {
        assert!(
            (actual - expected).abs() <= tol,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn half_life_and_clearance_relations() {
        // ke for an 8 h half-life, and back.
        let ke = elimination_rate_from_half_life22(8.0).unwrap();
        close(ke, 0.086_643_4, 1.0e-7);
        close(half_life_from_rate22(ke).unwrap(), 8.0, 1.0e-12);
        // CL = Vd * ke; both inverses agree.
        let cl = clearance_from_vd_ke22(50.0, ke).unwrap();
        close(cl, 4.332_17, 1.0e-5);
        close(vd_from_clearance_ke22(cl, ke).unwrap(), 50.0, 1.0e-9);
        close(ke_from_clearance_vd22(cl, 50.0).unwrap(), ke, 1.0e-12);
        // Five half-lives of washout leave 1/32.
        close(washout_time22(ke, 1.0 / 32.0).unwrap(), 40.0, 1.0e-9);
        close(washout_time22(ke, 1.0).unwrap(), 0.0, 0.0);
        assert_eq!(washout_time22(ke, 0.0), None);
    }

    #[test]
    fn iv_bolus_curve_and_auc() {
        // 500 mg into 50 L: C0 = 10 mg/L, halving every 8 h.
        let ke = elimination_rate_from_half_life22(8.0).unwrap();
        close(
            iv_bolus_conc22(500.0, 50.0, ke, 0.0).unwrap(),
            10.0,
            1.0e-12,
        );
        close(iv_bolus_conc22(500.0, 50.0, ke, 8.0).unwrap(), 5.0, 1.0e-9);
        close(
            iv_bolus_conc22(500.0, 50.0, ke, 24.0).unwrap(),
            1.25,
            1.0e-9,
        );
        // AUC = dose / CL; half of it accrues in the first
        // half-life... exactly: AUC(0..t_half) = AUC * 1/2.
        let cl = clearance_from_vd_ke22(50.0, ke).unwrap();
        let auc = iv_bolus_auc22(500.0, cl).unwrap();
        close(auc, 115.415, 0.01);
        close(
            iv_bolus_auc_to_time22(500.0, 50.0, ke, 8.0).unwrap(),
            auc / 2.0,
            1.0e-9,
        );
        // Decay from 10 to 2.5 takes two half-lives.
        close(time_to_conc_decay22(10.0, 2.5, ke).unwrap(), 16.0, 1.0e-9);
        assert_eq!(time_to_conc_decay22(2.5, 10.0, ke), None);
        close(time_to_conc_decay22(10.0, 10.0, ke).unwrap(), 0.0, 0.0);
    }

    #[test]
    fn accumulation_and_steady_state() {
        let ke = elimination_rate_from_half_life22(8.0).unwrap();
        // Dosing once per half-life accumulates exactly 2x.
        close(accumulation_ratio22(ke, 8.0).unwrap(), 2.0, 1.0e-12);
        // Peak/trough: C0 = 10, so peak 20, trough 10.
        let pt = steady_state_peak_trough22(500.0, 50.0, ke, 8.0, 1.0).unwrap();
        close(pt.peak, 20.0, 1.0e-9);
        close(pt.trough, 10.0, 1.0e-9);
        // Average = F dose / (CL tau) = 500 / (4.332 * 8).
        close(pt.average, 14.4269, 0.001);
        assert!(pt.trough < pt.average && pt.average < pt.peak);
        close(peak_trough_ratio22(ke, 8.0).unwrap(), 2.0, 1.0e-12);
        close(dosing_interval_for_ratio22(ke, 2.0).unwrap(), 8.0, 1.0e-9);
        assert_eq!(dosing_interval_for_ratio22(ke, 1.0), None);
        // Inverse dose calculation recovers 500 mg.
        close(
            dose_for_target_peak22(20.0, 50.0, ke, 8.0, 1.0).unwrap(),
            500.0,
            1.0e-9,
        );
        close(
            average_css22(500.0, 1.0, 4.332_169, 8.0).unwrap(),
            pt.average,
            0.001,
        );
        // AUC over one interval at steady state = dose / CL.
        close(
            auc_tau_steady22(500.0, 1.0, 4.332_169).unwrap(),
            115.415,
            0.01,
        );
        // Superposition of many doses converges to steady state.
        let many = conc_after_doses22(500.0, 50.0, ke, 8.0, 60, 0.0).unwrap();
        close(many, pt.peak, 1.0e-6);
        let one = conc_after_doses22(500.0, 50.0, ke, 8.0, 1, 0.0).unwrap();
        close(one, 10.0, 1.0e-12);
        // A dose taken one half-life late: trough halves.
        close(delayed_trough22(10.0, ke, 8.0).unwrap(), 5.0, 1.0e-9);
    }

    #[test]
    fn infusion_and_approach_to_steady_state() {
        let ke = elimination_rate_from_half_life22(8.0).unwrap();
        // 43.32 mg/h into CL 4.332 L/h holds Css = 10 mg/L.
        close(infusion_css22(43.321_69, 4.332_169).unwrap(), 10.0, 0.001);
        // Half of Css after one half-life, 90% after ~3.32.
        close(
            infusion_conc22(43.321_69, 4.332_169, ke, 8.0).unwrap(),
            5.0,
            0.001,
        );
        close(fraction_steady_state_at22(ke, 8.0).unwrap(), 0.5, 1.0e-12);
        let t90 = time_to_fraction_steady_state22(ke, 0.9).unwrap();
        close(t90, 26.575, 0.01);
        close(t90 / 8.0, 3.321_9, 0.001);
        assert_eq!(time_to_fraction_steady_state22(ke, 1.0), None);
        // Stopping after reaching Css, one half-life halves it.
        let stopped = infusion_stop_conc22(43.321_69, 4.332_169, ke, 400.0, 8.0).unwrap();
        close(stopped, 5.0, 0.01);
        // Loading and maintenance doses.
        close(loading_dose22(10.0, 50.0, 1.0).unwrap(), 500.0, 1.0e-12);
        close(loading_dose22(10.0, 50.0, 0.5).unwrap(), 1_000.0, 1.0e-9);
        close(
            maintenance_dose_rate22(10.0, 4.332_169, 1.0).unwrap(),
            43.321_69,
            1.0e-5,
        );
    }

    #[test]
    fn oral_bateman_curve() {
        // ka = 1/h, ke = 0.1/h: Tmax = ln(10) / 0.9 = 2.558 h.
        close(oral_tmax22(1.0, 0.1).unwrap(), 2.558_43, 1.0e-5);
        // Cmax for 500 mg, F = 0.8, Vd = 50 L.
        let cmax = oral_cmax22(500.0, 0.8, 50.0, 1.0, 0.1).unwrap();
        close(cmax, 6.194, 0.01);
        // Curve starts at zero and peaks at Tmax.
        close(
            oral_conc22(500.0, 0.8, 50.0, 1.0, 0.1, 0.0).unwrap(),
            0.0,
            0.0,
        );
        let before = oral_conc22(500.0, 0.8, 50.0, 1.0, 0.1, 1.0).unwrap();
        let after = oral_conc22(500.0, 0.8, 50.0, 1.0, 0.1, 6.0).unwrap();
        assert!(before < cmax && after < cmax);
        // ka == ke limit: Tmax = 1/ka, finite Cmax.
        close(oral_tmax22(0.5, 0.5).unwrap(), 2.0, 1.0e-12);
        let equal = oral_cmax22(500.0, 1.0, 50.0, 0.5, 0.5).unwrap();
        // 10 * 0.5 * 2 * exp(-1) = 10/e.
        close(equal, 10.0 / std::f64::consts::E, 1.0e-9);
        // Flip-flop when absorption is slower.
        assert_eq!(flip_flop22(0.05, 0.1), Some(true));
        assert_eq!(flip_flop22(1.0, 0.1), Some(false));
        // Two-point ke estimate recovers the half-life.
        close(
            ke_from_two_concs22(10.0, 0.0, 5.0, 8.0).unwrap(),
            0.086_643_4,
            1.0e-7,
        );
        close(
            half_life_from_two_concs22(10.0, 2.0, 2.5, 18.0).unwrap(),
            8.0,
            1.0e-9,
        );
        assert_eq!(ke_from_two_concs22(5.0, 0.0, 10.0, 8.0), None);
        assert_eq!(ke_from_two_concs22(10.0, 8.0, 5.0, 8.0), None);
        // Bioavailability from AUCs.
        close(
            bioavailability_from_auc22(80.0, 500.0, 100.0, 500.0).unwrap(),
            0.8,
            1.0e-12,
        );
        close(hepatic_clearance22(90.0, 0.2).unwrap(), 18.0, 1.0e-12);
    }

    #[test]
    fn two_compartment_and_body_size() {
        // A=8 alpha=0.5, B=2 beta=0.05: C(0)=10.
        close(
            two_compartment_conc22(8.0, 0.5, 2.0, 0.05, 0.0).unwrap(),
            10.0,
            1.0e-12,
        );
        // AUC = 8/0.5 + 2/0.05 = 16 + 40 = 56.
        close(
            two_compartment_auc22(8.0, 0.5, 2.0, 0.05).unwrap(),
            56.0,
            1.0e-12,
        );
        // AUMC = 8/0.25 + 2/0.0025 = 32 + 800; MRT = 832/56.
        close(
            two_compartment_mrt22(8.0, 0.5, 2.0, 0.05).unwrap(),
            832.0 / 56.0,
            1.0e-9,
        );
        close(terminal_half_life22(0.5, 0.05).unwrap(), 13.862_9, 0.001);
        close(vss_from_mrt_clearance22(10.0, 5.0).unwrap(), 50.0, 1.0e-12);
        // Cockcroft-Gault: 40 y, 70 kg, Scr 1.0 -> 97.2 mL/min.
        close(
            cockcroft_gault22(40.0, 70.0, 1.0, false).unwrap(),
            97.222_2,
            0.001,
        );
        close(
            cockcroft_gault22(40.0, 70.0, 1.0, true).unwrap(),
            82.638_9,
            0.001,
        );
        // Mosteller: sqrt(170*70/3600) = 1.818 m^2.
        close(bsa_mosteller22(170.0, 70.0).unwrap(), 1.818_1, 0.001);
        // Devine at 5 ft is the base; 6 ft adds 12 * 2.3.
        close(
            ideal_body_weight_devine22(152.4, false).unwrap(),
            50.0,
            1.0e-9,
        );
        close(
            ideal_body_weight_devine22(182.88, false).unwrap(),
            77.6,
            1.0e-9,
        );
        close(
            ideal_body_weight_devine22(152.4, true).unwrap(),
            45.5,
            1.0e-9,
        );
        close(
            adjusted_body_weight22(60.0, 100.0, 0.4).unwrap(),
            76.0,
            1.0e-12,
        );
        // Dose schedule: every 8 h from a start instant.
        let schedule = dose_schedule22(1_700_000_000, 8 * 3600, 3).unwrap();
        assert_eq!(schedule, vec![1_700_000_000, 1_700_028_800, 1_700_057_600]);
        assert_eq!(dose_schedule22(i64::MIN, 3600, 3), None);
        assert_eq!(dose_schedule22(0, 3600, MAX_DOSES22 + 1), None);
        assert_eq!(dose_schedule22(MAX_UNIX_MAGNITUDE22, 3600, 2), None);
        assert_eq!(dose_schedule22(0, -3600, 2), None);
    }

    #[test]
    fn newton_cooling_all_directions() {
        // Coffee at 90 C in a 20 C room, k = 0.05/min: after
        // the half-cooling time (13.86 min) it is at 55 C.
        let half = half_cooling_time22(0.05).unwrap();
        close(half, 13.862_9, 0.001);
        close(newton_temp22(90.0, 20.0, 0.05, half).unwrap(), 55.0, 1.0e-9);
        close(newton_temp22(90.0, 20.0, 0.05, 0.0).unwrap(), 90.0, 0.0);
        // Time to 40 C: ln(70/20)/0.05 = 25.06 min.
        close(
            newton_time_to_temp22(90.0, 20.0, 40.0, 0.05).unwrap(),
            25.055_9,
            0.001,
        );
        // Heating works too (cold drink warming up).
        let warm = newton_time_to_temp22(5.0, 20.0, 15.0, 0.05).unwrap();
        close(newton_temp22(5.0, 20.0, 0.05, warm).unwrap(), 15.0, 1.0e-9);
        // Asymptote and wrong-side targets refuse.
        assert_eq!(newton_time_to_temp22(90.0, 20.0, 20.0, 0.05), None);
        assert_eq!(newton_time_to_temp22(90.0, 20.0, 10.0, 0.05), None);
        assert_eq!(newton_time_to_temp22(90.0, 20.0, 95.0, 0.05), None);
        close(
            newton_time_to_temp22(90.0, 20.0, 90.0, 0.05).unwrap(),
            0.0,
            0.0,
        );
        // Fitting k from a reading recovers it.
        let temp1 = newton_temp22(90.0, 20.0, 0.05, 10.0).unwrap();
        close(
            newton_k_from_reading22(90.0, 20.0, 10.0, temp1).unwrap(),
            0.05,
            1.0e-12,
        );
        // Initial cooling rate: -0.05 * 70 = -3.5 C/min.
        close(newton_rate22(90.0, 20.0, 0.05, 0.0).unwrap(), -3.5, 1.0e-12);
    }

    #[test]
    fn lumped_and_conduction_numbers() {
        // 1 kg water-like lump, h A = 10 W/K: tau = 418.6 s.
        close(
            lumped_tau_secs22(1.0, 4186.0, 10.0, 1.0).unwrap(),
            418.6,
            1.0e-9,
        );
        // Biot: h=10, Lc=0.01, k=200 (metal) -> 0.0005, lumped ok.
        let bi = biot_number22(10.0, 0.01, 200.0).unwrap();
        close(bi, 0.0005, 1.0e-12);
        assert_eq!(lumped_valid22(bi), Some(true));
        assert_eq!(lumped_valid22(0.5), Some(false));
        // Water diffusivity ~1.43e-7 m^2/s.
        let alpha = thermal_diffusivity22(0.6, 1000.0, 4186.0).unwrap();
        close(alpha, 1.433e-7, 0.01e-7);
        // Fo for 1 cm in water after 100 s.
        let fo = fourier_number22(alpha, 100.0, 0.01).unwrap();
        close(fo, 0.143_3, 0.001);
        close(
            conduction_time_secs22(alpha, 0.01, fo).unwrap(),
            100.0,
            1.0e-9,
        );
        // Penetration in 100 s ~ 3.8 mm.
        close(
            penetration_depth_m22(alpha, 100.0).unwrap(),
            0.003_786,
            0.000_01,
        );
        // Slab centre ratio at Fo = 0.5: (4/pi) exp(-1.234) = 0.371.
        close(slab_centre_ratio22(0.5).unwrap(), 0.370_9, 0.001);
        assert_eq!(slab_centre_ratio22(0.1), None);
    }

    #[test]
    fn lethality_d_z_and_integrals() {
        // D = 1.5 min, 12-log reduction needs 18 min.
        close(d_value_time22(1.5, 12.0).unwrap(), 18.0, 1.0e-12);
        close(log_reduction22(18.0, 1.5).unwrap(), 12.0, 1.0e-12);
        close(survivors22(1.0e6, 12.0).unwrap(), 1.0e-6, 1.0e-15);
        // 10 C below the reference with z = 10: D grows 10x,
        // lethality rate falls to 0.1.
        close(d_at_temp22(1.5, 121.1, 111.1, 10.0).unwrap(), 15.0, 1.0e-9);
        close(lethality_rate22(111.1, 121.1, 10.0).unwrap(), 0.1, 1.0e-12);
        close(lethality_rate22(131.1, 121.1, 10.0).unwrap(), 10.0, 1.0e-9);
        close(
            equivalent_time_at_ref22(10.0, 111.1, 121.1, 10.0).unwrap(),
            1.0,
            1.0e-12,
        );
        // Constant 121.1 C for 10 min is F0 = 10 exactly.
        close(
            f0_integral22(&[(0.0, 121.1), (10.0, 121.1)]).unwrap(),
            10.0,
            1.0e-9,
        );
        // Ramp 111.1 -> 121.1 over 10 min: trapezoid of rates
        // 0.1 and 1.0 gives 5.5 equivalent minutes.
        close(
            f0_integral22(&[(0.0, 111.1), (10.0, 121.1)]).unwrap(),
            5.5,
            1.0e-9,
        );
        // 60 C for 15 min is 15 PU; 66.94 C is 10x the rate.
        close(
            pasteurization_units22(&[(0.0, 60.0), (15.0, 60.0)]).unwrap(),
            15.0,
            1.0e-9,
        );
        close(
            pasteurization_units22(&[(0.0, 66.94), (1.5, 66.94)]).unwrap(),
            15.0,
            0.01,
        );
        // Degree-minutes above 100 C: triangle-ish profile.
        close(
            degree_minutes_above22(&[(0.0, 100.0), (10.0, 120.0), (20.0, 100.0)], 100.0).unwrap(),
            200.0,
            1.0e-9,
        );
        assert_eq!(f0_integral22(&[(10.0, 121.1), (0.0, 121.1)]), None);
        assert_eq!(f0_integral22(&[(0.0, 121.1)]), None);
    }

    #[test]
    fn arrhenius_q10_and_mkt() {
        // Ea = 83 kJ/mol (typical MKT value): rate roughly
        // doubles from 25 C to 35 C... ratio about 2.97? Use
        // the formula's own landmarks instead: ratio at equal
        // temperatures is 1, and hotter is faster.
        close(
            arrhenius_rate_ratio22(83_000.0, 298.15, 298.15).unwrap(),
            1.0,
            1.0e-12,
        );
        let ratio = arrhenius_rate_ratio22(83_000.0, 298.15, 308.15).unwrap();
        close(ratio, 2.97, 0.02);
        // Fitting Ea from those rates recovers it.
        let k1 = arrhenius_k22(1.0e10, 83_000.0, 298.15).unwrap();
        let k2 = arrhenius_k22(1.0e10, 83_000.0, 308.15).unwrap();
        close(
            activation_energy_from_rates22(k1, 298.15, k2, 308.15).unwrap(),
            83_000.0,
            1.0,
        );
        // Q10 from a doubling over 10 C is 2.
        close(
            q10_from_rates22(1.0, 25.0, 2.0, 35.0).unwrap(),
            2.0,
            1.0e-12,
        );
        // Shelf life halves 10 C hotter at Q10 = 2.
        close(
            shelf_life_at_temp_q10_22(730.0, 25.0, 35.0, 2.0).unwrap(),
            365.0,
            1.0e-9,
        );
        close(
            accelerated_aging_factor22(2.0, 45.0, 25.0).unwrap(),
            4.0,
            1.0e-12,
        );
        // MKT of equal readings is that temperature; a hot
        // spike pulls it above the mean (25.5 C mean here).
        close(
            mean_kinetic_temp_c22(&[25.0, 25.0, 25.0], 83_144.0).unwrap(),
            25.0,
            1.0e-9,
        );
        let spiked = mean_kinetic_temp_c22(&[20.0, 20.0, 20.0, 42.0], 83_144.0).unwrap();
        assert!(spiked > 25.5 && spiked < 42.0, "MKT {spiked}");
        assert_eq!(mean_kinetic_temp_c22(&[], 83_144.0), None);
        assert_eq!(mean_kinetic_temp_c22(&[-300.0], 83_144.0), None);
    }

    #[test]
    fn heat_rates() {
        // Heating 1 kg of water by 80 K: 334,880 J.
        close(
            sensible_heat_j22(1.0, 4186.0, 80.0).unwrap(),
            334_880.0,
            1.0e-6,
        );
        // At 2 kW, 90% efficient: about 186 s.
        close(
            heating_time_secs22(334_880.0, 2_000.0, 0.9).unwrap(),
            186.04,
            0.01,
        );
        // Insulation k=0.04, 20 K across 0.1 m: 8 W/m^2.
        close(
            conduction_flux_w_m2_22(0.04, 20.0, 0.0, 0.1).unwrap(),
            8.0,
            1.0e-12,
        );
        close(layer_resistance22(0.1, 0.04).unwrap(), 2.5, 1.0e-12);
        // Two layers R=2.5 and 0.5: U = 1/3.
        close(u_value22(&[2.5, 0.5]).unwrap(), 1.0 / 3.0, 1.0e-12);
        // Blackbody at 100 C vs 0 C surroundings, 1 m^2:
        // sigma (373.15^4 - 273.15^4) = 784 W approx.
        close(
            radiative_power_w22(1.0, 1.0, 100.0, 0.0).unwrap(),
            784.0,
            2.0,
        );
        close(
            radiative_power_w22(1.0, 1.0, 20.0, 20.0).unwrap(),
            0.0,
            1.0e-9,
        );
    }

    #[test]
    fn battery_rates_and_peukert() {
        // 100 Ah at 0.2C is 20 A; ideal runtime 5 h there.
        close(c_rate_current22(100.0, 0.2).unwrap(), 20.0, 1.0e-12);
        close(c_rate_of_current22(100.0, 20.0).unwrap(), 0.2, 1.0e-12);
        close(discharge_time_hours22(100.0, 20.0).unwrap(), 5.0, 1.0e-12);
        // Peukert k=1.2, rated 100 Ah at the 20 h rate (5 A):
        // at 20 A effective capacity is 100*(5/20)^0.2 = 75.8.
        let eff = peukert_capacity_ah22(100.0, 20.0, 20.0, 1.2).unwrap();
        close(eff, 75.786, 0.01);
        close(
            peukert_runtime_hours22(100.0, 20.0, 20.0, 1.2).unwrap(),
            eff / 20.0,
            1.0e-12,
        );
        // At the rated current the full capacity is available.
        close(
            peukert_capacity_ah22(100.0, 20.0, 5.0, 1.2).unwrap(),
            100.0,
            1.0e-9,
        );
        // k = 1 is ideal at any current.
        close(
            peukert_capacity_ah22(100.0, 20.0, 50.0, 1.0).unwrap(),
            100.0,
            1.0e-12,
        );
        // Fitting k from the two tests above recovers 1.2.
        let t_fast = peukert_runtime_hours22(100.0, 20.0, 20.0, 1.2).unwrap();
        close(
            peukert_exponent_from_tests22(5.0, 20.0, 20.0, t_fast).unwrap(),
            1.2,
            1.0e-9,
        );
        assert_eq!(peukert_capacity_ah22(100.0, 20.0, 20.0, 0.9), None);
        // Energy and load runtime.
        close(energy_wh22(100.0, 12.0).unwrap(), 1_200.0, 1.0e-12);
        close(
            runtime_from_power22(1_200.0, 100.0, 0.9).unwrap(),
            10.8,
            1.0e-12,
        );
    }

    #[test]
    fn battery_charging() {
        // CC: 50 Ah from 20% to 80% at 25 A, 95% eff: 1.263 h.
        close(
            charge_time_cc22(50.0, 0.2, 0.8, 25.0, 0.95).unwrap(),
            30.0 / (0.95 * 25.0),
            1.0e-12,
        );
        assert_eq!(charge_time_cc22(50.0, 0.8, 0.2, 25.0, 0.95), None);
        // CV taper: I0 = 25 A, tau = 0.5 h; after tau, 9.2 A.
        close(
            cv_taper_current22(25.0, 0.5, 0.5).unwrap(),
            25.0 / std::f64::consts::E,
            1.0e-9,
        );
        // Charge added in the first tau: 25*0.5*(1-1/e) Ah.
        close(
            cv_charge_added_ah22(25.0, 0.5, 0.5).unwrap(),
            12.5 * (1.0 - 1.0 / std::f64::consts::E),
            1.0e-9,
        );
        // Time to taper to 2.5 A (C/20): 0.5 ln 10 = 1.151 h.
        close(
            cv_time_to_current22(25.0, 2.5, 0.5).unwrap(),
            1.151_3,
            0.001,
        );
        // CC-CV total is the sum of the phases.
        let total = cc_cv_total_time22(50.0, 0.2, 0.8, 25.0, 0.95, 0.5, 2.5).unwrap();
        close(total, 30.0 / (0.95 * 25.0) + 0.5 * 10f64.ln(), 1.0e-12);
        // Exponential SOC model and its inverse.
        let soc = soc_exponential_charge22(0.2, 1.0, 1.0).unwrap();
        close(soc, 1.0 - 0.8 / std::f64::consts::E, 1.0e-12);
        close(
            time_to_soc_exponential22(0.2, soc, 1.0).unwrap(),
            1.0,
            1.0e-12,
        );
        assert_eq!(time_to_soc_exponential22(0.2, 1.0, 1.0), None);
        // Power-limited charging: 40 kWh window at 50 kW, 92%.
        close(
            charge_time_from_power22(40_000.0, 50_000.0, 0.92).unwrap(),
            40_000.0 / 46_000.0,
            1.0e-12,
        );
    }

    #[test]
    fn battery_soc_fade_and_pack() {
        // Discharge 10 A for 2 h from full 50 Ah: SOC 0.6.
        close(
            soc_after_discharge22(1.0, 10.0, 2.0, 50.0).unwrap(),
            0.6,
            1.0e-12,
        );
        assert_eq!(soc_after_discharge22(0.1, 10.0, 2.0, 50.0), None);
        // Coulomb counting: +25 A for 1 h, -10 A for 1 h on
        // 50 Ah from 0.5 -> 0.5 + 15/50 = 0.8.
        close(
            coulomb_count_soc22(0.5, 50.0, &[(3600.0, 25.0), (3600.0, -10.0)]).unwrap(),
            0.8,
            1.0e-12,
        );
        // Saturates instead of exceeding 1.
        close(
            coulomb_count_soc22(0.9, 50.0, &[(3600.0, 100.0)]).unwrap(),
            1.0,
            0.0,
        );
        // Self-discharge 3%/month for a year: 0.97^12 = 0.694.
        close(
            self_discharge_soc22(1.0, 0.03, 12.0).unwrap(),
            0.693_8,
            0.001,
        );
        close(
            self_discharge_half_life_months22(0.03).unwrap(),
            22.76,
            0.01,
        );
        // Terminal voltage and heating.
        close(terminal_voltage22(12.6, 20.0, 0.01).unwrap(), 12.4, 1.0e-12);
        close(internal_heating_w22(20.0, 0.01).unwrap(), 4.0, 1.0e-12);
        close(round_trip_efficiency22(90.0, 100.0).unwrap(), 0.9, 1.0e-12);
        assert_eq!(round_trip_efficiency22(110.0, 100.0), None);
        // Fade 0.05%/cycle: 80% at about 446 cycles.
        let cycles = cycles_to_capacity_fraction22(0.0005, 0.8).unwrap();
        close(cycles, 446.2, 0.5);
        close(
            capacity_after_cycles22(50.0, 0.0005, 446).unwrap(),
            40.0,
            0.05,
        );
        close(depth_of_discharge22(40.0, 50.0).unwrap(), 0.8, 1.0e-12);
        assert_eq!(depth_of_discharge22(60.0, 50.0), None);
        close(
            equivalent_full_cycles22(5_000.0, 50.0).unwrap(),
            100.0,
            1.0e-12,
        );
        // 4s2p pack of 3.7 V 3 Ah cells, 10 A cell limit.
        let pack = battery_pack22(3.7, 3.0, 4, 2, 10.0).unwrap();
        close(pack.voltage_v, 14.8, 1.0e-12);
        close(pack.capacity_ah, 6.0, 1.0e-12);
        close(pack.energy_wh, 88.8, 1.0e-9);
        close(pack.max_current_a, 20.0, 1.0e-12);
        assert_eq!(pack.cells, 8);
        assert_eq!(battery_pack22(3.7, 3.0, 0, 2, 10.0), None);
        // Specifics and Ragone time: 250 Wh/kg at 500 W/kg
        // is a 30-minute discharge.
        close(specific_energy_wh_kg22(88.8, 0.4).unwrap(), 222.0, 1.0e-9);
        close(energy_density_wh_l22(88.8, 0.3).unwrap(), 296.0, 1.0e-9);
        close(specific_power_w_kg22(200.0, 0.4).unwrap(), 500.0, 1.0e-12);
        close(ragone_time_hours22(250.0, 500.0).unwrap(), 0.5, 1.0e-12);
    }

    #[test]
    fn hostile_inputs_refused() {
        assert_eq!(elimination_rate_from_half_life22(f64::NAN), None);
        assert_eq!(iv_bolus_conc22(500.0, -50.0, 0.1, 1.0), None);
        assert_eq!(oral_conc22(500.0, 1.5, 50.0, 1.0, 0.1, 1.0), None);
        assert_eq!(
            conc_after_doses22(500.0, 50.0, 0.1, 8.0, u32::MAX, 0.0),
            None
        );
        assert_eq!(cockcroft_gault22(200.0, 70.0, 1.0, false), None);
        assert_eq!(newton_temp22(f64::INFINITY, 20.0, 0.05, 1.0), None);
        assert_eq!(newton_temp22(90.0, 20.0, 0.05, -1.0), None);
        assert_eq!(f0_integral22(&vec![(0.0, 121.1); MAX_ITEMS22 + 1]), None);
        assert_eq!(
            mean_kinetic_temp_c22(&vec![25.0; MAX_ITEMS22 + 1], 83_144.0),
            None
        );
        assert_eq!(arrhenius_k22(1.0e10, 83_000.0, 0.0), None);
        assert_eq!(u_value22(&[]), None);
        assert_eq!(coulomb_count_soc22(0.5, 50.0, &[(3600.0, f64::NAN)]), None);
        assert_eq!(
            coulomb_count_soc22(0.5, 50.0, &vec![(1.0, 1.0); MAX_ITEMS22 + 1]),
            None
        );
        assert_eq!(capacity_after_cycles22(50.0, 0.001, u32::MAX), None);
        assert_eq!(battery_pack22(3.7, 3.0, u32::MAX, 2, 10.0), None);
        assert_eq!(dose_schedule22(0, i64::MAX, 2), None);
        assert_eq!(self_discharge_soc22(1.0, 1.0, 12.0), None);
        assert_eq!(peukert_exponent_from_tests22(5.0, 20.0, 5.0, 10.0), None);
    }
}
